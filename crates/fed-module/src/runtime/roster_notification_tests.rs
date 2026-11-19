use super::*;
use std::io::Write;

#[tokio::test]
async fn pairing_revision_waits_for_admission_publication() {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };

    let (root, shared) = catalog_test_shared("peer-keys-pairing-wake", Vec::new());
    let runtime = Arc::new(RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    ));
    let peer = DeviceKeypair::generate().unwrap().public();
    let _peer = runtime.add_peer_runtime(
        synthetic_peer_from_registry(&shared, peer, &snapshot_registry_row(peer)),
        PeerOrigin::RendezvousDiscovered,
    );
    let path = root.join("store.db");
    let id = subc_protocol::MachineId::parse("853ecdb6e1681c3dc8c1c578d14c23a2").unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, i64::MAX as u64, Some(&id)).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, Some(&id), "computer").unwrap(),
        RdvPairingConfirmationOutcome::Granted,
    );

    let mut changes = runtime.management_signals().subscribe_pairing();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    shared.sharing.set_work_hook("register", move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    });
    let worker = Arc::clone(&runtime);
    let refresh = tokio::spawn(async move { worker.refresh_roster_entry_from_store(peer).await });
    tokio::time::timeout(Duration::from_secs(30), entered_rx)
        .await
        .unwrap()
        .unwrap();
    let woke_before_admission = changes.has_changed().unwrap();
    release_tx.send(()).unwrap();
    assert!(
        !woke_before_admission,
        "pairing revision woke before admission was installed"
    );
    tokio::time::timeout(Duration::from_secs(30), changes.changed())
        .await
        .unwrap()
        .unwrap();
    let reading = Arc::clone(&runtime);
    let keys = run_blocking("peer keys after roster publication", move || {
        reading.peer_keys_read()
    })
    .await
    .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].public_key, peer);
    refresh.await.unwrap();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn security_downgrades_survive_a_full_control_queue() {
    let mut suspended = test_org_member_entry(1, unix_now_ms());
    suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
    let commands = [
        PeerControl::RosterChanged(RosterEntry::local(LocalTrust::Revoked, 2)),
        PeerControl::RosterChanged(RosterEntry::local(LocalTrust::Pending, 2)),
        PeerControl::RosterChanged(suspended),
        PeerControl::LocalMembershipChanged { hard_fence: false },
        PeerControl::LocalMembershipChanged { hard_fence: true },
    ];
    for command in commands {
        let expected = format!("{command:?}");
        let (tx, mut rx) = mpsc::channel(16);
        let control = PeerControlHandle { tx };
        for _ in 0..16 {
            control.try_send(PeerControl::CandidatesRefreshed);
        }
        control.try_send(command);
        for _ in 0..16 {
            assert!(matches!(
                rx.recv().await,
                Some(PeerControl::CandidatesRefreshed)
            ));
        }
        let delivered = tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("a full control queue must delay, not drop, a security downgrade")
            .expect("the manager receiver remains open");
        assert_eq!(format!("{delivered:?}"), expected);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

#[derive(Clone)]
struct LogBuffer(Arc<StdMutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn dropped_wakes_report_full_and_closed_queues() {
    let output = LogBuffer(Arc::new(StdMutex::new(Vec::new())));
    let writer = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let (tx, rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx };
        control.try_send(PeerControl::CandidatesRefreshed);
        assert!(output.0.lock().unwrap().is_empty());
        control.try_send(PeerControl::TombstoneCleared);
        drop(rx);
        control.try_send(PeerControl::TombstoneCleared);
    });
    let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logs.matches("peer control wake not queued").count(),
        2,
        "both full and closed wake queues must report dropped notifications: {logs}"
    );
    assert!(logs.contains("no available capacity"), "{logs}");
    assert!(logs.contains("channel closed"), "{logs}");
}

#[tokio::test]
async fn self_revoke_notifies_on_the_first_poll_only() {
    let mut harness = Harness::new(&["effects.v1"]).await;
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    let shared = Arc::clone(&session.shared);
    let (tx, mut rx) = mpsc::channel(16);
    let runtime = snapshot_runtime_for_test(
        Arc::clone(&shared),
        &session.peer,
        Arc::clone(&harness.admission),
        tx,
    );
    let own = shared.keypair.public();
    let verified = shared
        .store
        .roster_commit(own, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    runtime.publish_roster_entry_startup(own, verified);
    let revoked = shared
        .store
        .roster_commit(own, RosterEntry::local(LocalTrust::Revoked, 2))
        .unwrap();

    runtime.refresh_roster_from_store().await;
    assert!(!shared.local_membership.allows_new());
    assert_eq!(shared.local_membership.snapshot().entry, Some(revoked));
    assert!(
        matches!(
            rx.try_recv(),
            Ok(PeerControl::LocalMembershipChanged { hard_fence: false })
        ),
        "the first self-revoke poll must notify every peer immediately"
    );
    for _ in 0..2 {
        runtime.refresh_roster_from_store().await;
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "equal denied self rows must not repeatedly close every peer"
        );
    }
    harness.cleanup();
}

#[test]
fn equal_self_row_skips_publication_but_changed_and_uninstalled_rows_do_not() {
    let (root, shared) = catalog_test_shared("equal-self-roster", vec![]);
    let runtime = RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    );
    let own = shared.keypair.public();
    let revoked = RosterEntry::local(LocalTrust::Revoked, 2);
    // A shared roster entry alone is not proof that the local gate was installed.
    shared.roster.publish(own, revoked.clone());
    runtime.reconcile_refreshed_roster_entry_blocking(own, revoked.clone());
    assert_eq!(
        shared.local_membership.snapshot().entry,
        Some(revoked.clone())
    );

    // An equal replay must not enter the publication barrier. Holding the real
    // barrier detects the otherwise invisible redundant publication without
    // adding a counter or hook to production code.
    let barrier = shared.local_membership.admission_barrier();
    let skipped = std::thread::scope(|scope| {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let runtime = &runtime;
        let revoked = &revoked;
        let thread = scope.spawn(move || {
            started_tx.send(()).unwrap();
            let result = runtime.reconcile_refreshed_roster_entry_blocking(own, revoked.clone());
            done_tx.send(result).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let completed = done_rx.recv_timeout(Duration::from_secs(30));
        drop(barrier);
        thread.join().unwrap();
        completed
    });
    assert_eq!(
        skipped.ok(),
        Some(false),
        "equal installed self rows must skip publication"
    );

    let mut changed = revoked.clone();
    changed.provenance = Provenance::Local(LocalTrust::Verified);
    runtime.reconcile_refreshed_roster_entry_blocking(own, changed.clone());
    assert_eq!(
        shared.local_membership.snapshot().entry,
        Some(changed.clone())
    );
    assert!(shared.local_membership.allows_new());
    runtime
        .reconcile_refreshed_roster_entry_blocking(own, RosterEntry::local(LocalTrust::Revoked, 1));
    assert_eq!(shared.local_membership.snapshot().entry, Some(changed));
    drop(runtime);
    drop(shared);
    let _ = std::fs::remove_dir_all(root);
}
