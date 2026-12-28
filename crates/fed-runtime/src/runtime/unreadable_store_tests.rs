// The store can't say for a moment whether a device was removed. That is no
// removal: nothing new is let in meanwhile, and nothing that is there is taken
// away.

use super::*;
use crate::blocking::fault;

const GATE: &str = "manager turn gate lookup";

/// The device's task has asked the store, and got no answer.
async fn gate_failed() {
    timeout(Duration::from_secs(30), async {
        while fault::pending(GATE) > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the task never asked the store");
}

#[tokio::test]
async fn a_failed_read_leaves_the_session_the_modules_and_the_agents_alone() {
    let (root, shared) = catalog_test_shared("unreadable-store", Vec::new());
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let peer_key = DeviceKeypair::generate().unwrap();
    let peer = peer_key.public();
    let paired = shared
        .store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let runtime = registry.add_peer_runtime(
        Peer {
            address: Some(listener.local_addr().unwrap().to_string()),
            ..peer_for_tombstone_test(peer)
        },
        PeerOrigin::StaticProfile,
    );
    let admission = Arc::clone(&runtime.admission);
    let control = registry.peers.lock().unwrap()[&peer].control.clone();
    let dialed_soon = || timeout(Duration::from_millis(200), listener.accept());

    // Without a session, nobody is dialed until the store answers.
    fault::arm_panic(GATE);
    registry.spawn_peer_runtime(runtime);
    gate_failed().await;
    assert!(dialed_soon().await.is_err(), "dialed without an answer");
    assert!(!admission.is_tombstoned());
    control.send(PeerControl::CandidatesRefreshed).await;
    let (mut stream, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("the peer wasn't dialed")
        .unwrap();
    let mut noise = respond(&mut stream, Arc::new(peer_key), &[shared.keypair.public()])
        .await
        .unwrap();
    let ours = params("peer", INC_B, &[], 60_000);
    fed_core::session::exchange_hello(&mut stream, &mut noise, &ours)
        .await
        .unwrap();
    let tunnel = || shared.health.peer_snapshot(peer)["tunnel"].clone();
    timeout(Duration::from_secs(30), async {
        while tunnel() != "established" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session didn't open");

    // It's a computer whose modules an agent uses.
    let path = shared.store.data_dir().join("store.db");
    crate::store::roster_cli_set_class(&path, peer, paired.roster_version, None, "computer")
        .unwrap();
    let entry = shared.store.roster_entry(peer).unwrap().unwrap();
    assert!(shared
        .store
        .save_peer_catalog(peer, entry.roster_version, b"{}", 1)
        .unwrap());
    admission.publish_roster_entry(entry);
    admission.track_machine_route(
        1,
        subc_client_rs::RouteHandle::detached(1, 1),
        Some(&away_test_scope(0)),
    );
    let notices = Arc::new(AwayNoticeClient {
        posts: StdMutex::default(),
        entered: Notify::new(),
        release_post: StdMutex::new(None),
        returned: Notify::new(),
    });
    admission.machine_scopes.lock().unwrap().notice_client = Some(notices.clone());

    fault::arm_panic(GATE);
    control.send(PeerControl::CandidatesRefreshed).await;
    gate_failed().await;
    assert!(dialed_soon().await.is_err(), "the session was lost");
    assert_eq!(tunnel(), "established");
    assert!(!admission.is_tombstoned() && admission.new_session_allowed());
    assert!(shared.store.peer_catalog(peer).unwrap().is_some());
    assert!(notices.posts.lock().unwrap().is_empty());

    // A removal takes all of that away.
    let removed = LocalTombstoneRecord {
        x25519_pubkey_hex: peer.to_hex(),
        enrollment_id: "removed".into(),
        generation: 1.into(),
        supersession_generation: Some(1.into()),
        issued_at_ms: 1.into(),
    };
    assert!(registry.apply_tombstone(&removed).await);
    timeout(Duration::from_secs(30), notices.returned.notified())
        .await
        .expect("the agents weren't told");
    let text = notices.posts.lock().unwrap()[0]["params"]["notice"]["content"]["text"].clone();
    assert!(text
        .as_str()
        .unwrap()
        .ends_with("was unpaired from this computer."));
    timeout(Duration::from_secs(30), async {
        while tunnel() != "closed:tombstoned" {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the removed device stayed connected");
    assert!(admission.is_tombstoned());
    assert!(shared.store.peer_catalog(peer).unwrap().is_none());

    shared.shutdown.cancel();
    registry.await_peer_shutdown(Duration::from_secs(10)).await;
    std::fs::remove_dir_all(root).ok();
}

/// When a device's task is made, it reads whether the device was removed. A failed
/// read must not mark it as removed in memory: that mark would stay, because the
/// store isn't asked any more once it is there.
#[tokio::test]
async fn a_device_whose_removal_cannot_be_read_at_the_start_is_not_marked() {
    let (root, shared) = catalog_test_shared("unreadable-at-start", Vec::new());
    let registry = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let store = &shared.store;
    let peer = DeviceKeypair::generate().unwrap().public();
    store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    store.corrupt_rdv_supersession_for_test(peer);
    assert!(store.rdv_is_tombstoned(peer).is_err());
    let mut runtime =
        registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    let admission = Arc::clone(&runtime.admission);
    assert!(!admission.is_tombstoned());
    let told = std::iter::from_fn(|| runtime.control_rx.try_recv().ok())
        .any(|command| matches!(command, PeerControl::Tombstone));
    assert!(!told, "the task was told of a removal");

    // That a restored device isn't confirmed yet is known in memory, so it counts
    // also while the store doesn't answer.
    let manager = ConnectionManager::new(runtime);
    assert_eq!(manager.turn_gate_async().await, TurnGate::Unreadable);
    shared.roster.set_restore_unconfirmed(HashSet::from([peer]));
    assert_eq!(
        manager.turn_gate_async().await,
        TurnGate::RestoreUnconfirmed
    );
    shared.roster.set_restore_unconfirmed(HashSet::new());

    let dials = async || ConnectionManager::dial_admitted_async(store, peer, &admission).await;
    assert!(!dials().await, "dialed without an answer");
    rusqlite::Connection::open(store.data_dir().join("store.db"))
        .unwrap()
        .execute(
            "UPDATE rdv_supersession SET superseded_through_generation = '9'",
            [],
        )
        .unwrap();
    assert!(dials().await, "still refused, although the store answers");

    shared.shutdown.cancel();
    drop((manager, registry));
    std::fs::remove_dir_all(root).ok();
}

/// A paired device knows this computer and its copy by the same key. As long as
/// the copy goes on, the device must not change over to this one.
#[tokio::test]
async fn no_device_connects_until_the_account_has_told_the_copy() {
    use crate::{roster::DeviceClass, secret_source::SecretSource, store::NewReplacement};

    let (root, shared) = catalog_test_shared("copy-hold", Vec::new());
    let router = AcceptRouter::new(Arc::clone(&shared.store));
    let registry = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router));
    let store = Arc::clone(&shared.store);
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    store.roster_commit(peer, entry.clone()).unwrap();
    store
        .record_replacement(&NewReplacement {
            own_x25519_hex: shared.keypair.public().to_hex(),
            by: None,
            at_ms: 5,
            same_key: true,
            own_counts_since_ms: None,
        })
        .unwrap();
    assert!(store.copy_not_told().unwrap());
    shared.roster.set_held_for_copy(true);

    let mut runtime =
        registry.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
    while runtime.control_rx.try_recv().is_ok() {}
    let secrets = SecretSource::from_keypair(Arc::clone(&shared.keypair), Arc::clone(&store));
    let hold = registry.spawn_copy_hold(&secrets);
    let fresh = || {
        shared
            .roster
            .org_session_admission_fresh(peer, &entry, fed_core::time::now_ms())
    };
    assert!(!fresh(), "a device came in while the copy still counts");

    secrets.account_contact_succeeded();
    timeout(Duration::from_secs(30), hold)
        .await
        .unwrap()
        .unwrap();
    assert!(fresh());
    assert!(!store.copy_not_told().unwrap(), "the next start holds again");
    assert!(
        std::iter::from_fn(|| runtime.control_rx.try_recv().ok())
            .any(|command| matches!(command, PeerControl::CandidatesRefreshed)),
        "the dialer wasn't woken"
    );
    shared.shutdown.cancel();
    drop((runtime, registry));
    std::fs::remove_dir_all(root).ok();
}
