use super::*;
use crate::store::{PairedDevice, PermissionGroup};

fn commit_test_policy(store: &FedStore, key: Option<PublicKey>, widened: bool) {
    store
        .edit_device_configuration(|state| {
            state.groups.clear();
            state.devices.clear();
            if let Some(key) = key {
                let mut expose = vec![serde_json::json!({"module":"remote","tool":"read"})];
                if widened {
                    expose.push(serde_json::json!({"module":"remote","tool":"hidden"}));
                }
                state.groups.insert(
                    "sim".into(),
                    PermissionGroup {
                        expose,
                        share_operations: Vec::new(),
                    },
                );
                state.devices.push(PairedDevice {
                    name: "iPhone".into(),
                    public_key: key,
                    address: None,
                    bind_session: "paired-phone".into(),
                    permission_group: Some("sim".into()),
                });
            }
            Ok(())
        })
        .unwrap();
}

async fn reload(runtime: &Arc<RendezvousRuntime>, key: Option<PublicKey>, widened: bool) {
    let runtime = Arc::clone(runtime);
    tokio::task::spawn_blocking(move || {
        let revision = runtime
            .shared
            .store
            .device_configuration_revision()
            .unwrap();
        commit_test_policy(&runtime.shared.store, key, widened);
        assert!(runtime
            .reload_device_configuration(revision)
            .unwrap()
            .is_some());
    })
    .await
    .unwrap();
}

async fn connect_peer(runtime: &RendezvousRuntime, phone: &DeviceKeypair) -> ActivationPeer {
    let (mut local, mut remote) = tokio::io::duplex(1 << 20);
    let pinned = [phone.public()];
    let (local_noise, remote_noise) = tokio::join!(
        respond(&mut local, runtime.shared.keypair.clone(), &pinned),
        initiate(
            &mut remote,
            std::sync::Arc::new(phone.clone()),
            runtime.shared.keypair.public()
        ),
    );
    let accepted = runtime.router.inner.senders.lock().unwrap()[&phone.public()].clone();
    accepted
        .send(RawConnection::accepted_tcp(
            Box::new(local),
            local_noise.unwrap(),
            RemoteEndpoint::Unknown,
            TEST_HUB_ATTEMPT,
        ))
        .await
        .unwrap();
    let mut noise = remote_noise.unwrap();
    let negotiated = exchange_hello(
        &mut remote,
        &mut noise,
        &params("phone", INC_B, &[FEATURE_EFFECTS_V1], 60_000),
    )
    .await
    .unwrap();
    ActivationPeer {
        stream: remote,
        noise,
        records: RecordReader::new(),
        assembler: FrameAssembler::new(negotiated.peer_max_body_bytes as usize),
        pending: VecDeque::new(),
    }
}

async fn next_frame(peer: &mut ActivationPeer) -> FedFrame {
    timeout(Duration::from_secs(30), async {
        loop {
            let frame = peer.next_frame(Duration::from_secs(30)).await;
            if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                return frame;
            }
        }
    })
    .await
    .expect("reload peer did not receive a frame")
}

fn assert_configured(runtime: &RendezvousRuntime, key: PublicKey) -> Arc<PeerAdmission> {
    let admission = {
        let peers = runtime.peers.lock().unwrap();
        assert_eq!(
            peers[&key].origin,
            PeerOrigin::StaticProfile,
            "discovered peer must become configured"
        );
        assert!(!peers[&key].withdrawing);
        Arc::clone(&peers[&key].admission)
    };
    assert_eq!(
        admission.authority_snapshot().static_expose.as_ref(),
        &[exposure_entry("remote", "read")]
    );
    let health = runtime.shared.health.peers.lock().unwrap();
    assert_eq!(health.get(&key).unwrap().name, "iPhone");
    assert!(!health.values().any(|entry| entry.name == "rdv-iPhone"));
    admission
}

async fn discover(runtime: &RendezvousRuntime, key: PublicKey) {
    let mut row = snapshot_registry_row(key);
    row.name = "iPhone".into();
    assert!(runtime.apply_registry_snapshot(&[row.clone()], 1).await);
    runtime.notify_registry_row(&row).await;
}

async fn stop_peers(runtime: &RendezvousRuntime) {
    let peers = runtime
        .peers
        .lock()
        .unwrap()
        .iter()
        .map(|(key, entry)| (*key, Arc::clone(&entry.admission), entry.control.clone()))
        .collect::<Vec<_>>();
    for (key, admission, control) in peers {
        let (done, finished) = oneshot::channel();
        control
            .tx
            .send(PeerControl::ProfileWithdrawn(done))
            .await
            .unwrap();
        timeout(Duration::from_secs(30), finished)
            .await
            .unwrap()
            .unwrap();
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .withdrawing = true;
        runtime.retire_peer_runtime(key, &admission);
    }
}

#[tokio::test]
async fn committed_device_configuration_wakes_peer_admission() {
    let (root, shared) = catalog_test_shared("store-configuration-wake", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    // The local commit must reach admission even with the external-writer
    // backstop kept out of the way for the full duration of this test.
    let worker = runtime.watch_device_configuration(0, Duration::from_secs(3600));
    let key = DeviceKeypair::generate().unwrap().public();
    commit_test_policy(&shared.store, Some(key), false);
    timeout(Duration::from_secs(30), async {
        while !runtime.peers.lock().unwrap().contains_key(&key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("store mutation did not reach admission");
    let admission = assert_configured(&runtime, key);
    shared
        .store
        .edit_device_configuration(|state| {
            state.groups.get_mut("sim").unwrap().expose.clear();
            Ok(())
        })
        .unwrap();
    timeout(Duration::from_secs(30), async {
        while !admission.authority_snapshot().static_expose.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("permission group change did not reach admission");
    shared
        .store
        .edit_device_configuration(|state| {
            state.devices.clear();
            Ok(())
        })
        .unwrap();
    timeout(Duration::from_secs(30), async {
        while runtime.peers.lock().unwrap().contains_key(&key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("store removal did not retire admission");
    shared.shutdown.cancel();
    worker.await.unwrap();
    // Windows refuses to delete the store while any handle to it is open.
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop(admission);
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn paired_registry_name_collision_keeps_both_peers_admitted_after_reload() {
    let (root, shared) = catalog_test_shared("paired-rename-collision-reload", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let peers = [
        (
            DeviceKeypair::generate().unwrap().public(),
            "Desk",
            "desk-session",
        ),
        (
            DeviceKeypair::generate().unwrap().public(),
            "Shelf",
            "shelf-session",
        ),
    ];
    for (peer, _, _) in peers {
        let entry = shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        crate::store::roster_cli_set_class(
            &root.join("store.db"),
            peer,
            entry.roster_version,
            None,
            "computer",
        )
        .unwrap();
        runtime
            .publish_roster_entry_startup(peer, shared.store.roster_entry(peer).unwrap().unwrap());
    }
    let initial_revision = shared.store.device_configuration_revision().unwrap();
    shared
        .store
        .edit_device_configuration(|state| {
            state
                .devices
                .extend(peers.map(|(public_key, name, bind_session)| PairedDevice {
                    public_key,
                    name: name.into(),
                    address: None,
                    bind_session: bind_session.into(),
                    permission_group: None,
                }));
            Ok(())
        })
        .unwrap();

    let reload = |revision| {
        let runtime = Arc::clone(&runtime);
        tokio::task::spawn_blocking(move || {
            runtime
                .reload_device_configuration(revision)
                .unwrap()
                .unwrap()
                .0
        })
    };
    let revision = reload(initial_revision).await.unwrap();
    let admissions = peers.map(|(peer, _, _)| {
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));
        Arc::clone(&runtime.peers.lock().unwrap()[&peer].admission)
    });
    let rows = peers.map(|(peer, _, _)| {
        let mut row = snapshot_registry_row(peer);
        row.name = "Studio".into();
        row
    });
    assert!(runtime.apply_registry_snapshot(&rows, 1).await);
    let renamed_revision = reload(revision).await.unwrap();

    let configuration = shared.store.device_configuration().unwrap();
    let inventory = runtime.devices_read().unwrap();
    for (((peer, _, bind_session), admission), expected) in peers
        .into_iter()
        .zip(admissions)
        .zip(["Studio", "Studio-2"])
    {
        let saved = configuration
            .devices
            .iter()
            .find(|saved| saved.public_key == peer)
            .unwrap();
        assert_eq!(
            (saved.name.as_str(), saved.bind_session.as_str()),
            (expected, bind_session)
        );
        let listed = inventory["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|listed| listed["fingerprint"] == peer.fingerprint())
            .unwrap();
        assert_eq!(listed["name"], expected);
        let question = runtime.hub_target(Some(peer.fingerprint())).unwrap();
        assert_eq!(question.name, expected, "the person is asked by this name");
        assert_eq!(runtime.new_session_allowed_for_test(peer), Some(true));
        assert!(Arc::ptr_eq(
            &runtime.peers.lock().unwrap()[&peer].admission,
            &admission
        ));
    }
    assert!(runtime.apply_registry_snapshot(&rows, 2).await);
    assert_eq!(
        shared.store.device_configuration_revision().unwrap(),
        renamed_revision
    );

    shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// The lists answer with the devices of now, not with those of the start: a phone
/// that was paired since has the same name everywhere, and the address of an
/// unpaired device isn't dialled any more.
#[tokio::test]
async fn a_phone_paired_since_the_start_has_its_name_and_address_in_every_list() {
    let (root, shared) = catalog_test_shared("phone-paired-since-start", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let key = DeviceKeypair::generate().unwrap().public();
    let entry = shared
        .store
        .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    // An upsert never writes the class; only a pairing does.
    let store_path = root.join("store.db");
    crate::store::roster_cli_set_class(&store_path, key, entry.roster_version, None, "phone")
        .unwrap();
    let entry = shared.store.roster_entry(key).unwrap().unwrap();
    runtime.publish_roster_entry_startup(key, entry);
    let reload = |devices: Vec<PairedDevice>| {
        let runtime = Arc::clone(&runtime);
        tokio::task::spawn_blocking(move || {
            let store = &runtime.shared.store;
            let revision = store.device_configuration_revision().unwrap();
            store
                .edit_device_configuration(|state| {
                    state.devices = devices;
                    Ok(())
                })
                .unwrap();
            runtime
                .reload_device_configuration(revision)
                .unwrap()
                .unwrap();
        })
    };
    reload(vec![PairedDevice {
        public_key: key,
        name: "Ana's phone".into(),
        address: Some("127.0.0.1:9".into()),
        bind_session: "phone-session".into(),
        permission_group: None,
    }])
    .await
    .unwrap();

    assert_eq!(
        runtime.push_targets_read().unwrap().targets,
        vec![PushTarget {
            public_key: key,
            name: "Ana's phone".into(),
        }]
    );
    let inventory = runtime.devices_read().unwrap();
    assert_eq!(inventory["devices"][0]["fingerprint"], key.fingerprint());
    assert_eq!(inventory["devices"][0]["name"], "Ana's phone");
    let addresses = || {
        runtime
            .peer_direct_candidates(key)
            .unwrap()
            .into_iter()
            .filter_map(|candidate| candidate.addr)
            .collect::<Vec<_>>()
    };
    assert_eq!(addresses(), ["127.0.0.1:9"]);

    reload(Vec::new()).await.unwrap();
    assert!(addresses().is_empty());
    assert!(runtime.configured_peer(key).is_none());

    shared.shutdown.cancel();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// Another process can unpair a device by writing the store. Until
/// the next check of the roster, this process still has the old row in memory. A
/// runtime that is created for the device in between must not trust it: this
/// computer would dial a device that the person has just unpaired.
#[tokio::test]
async fn a_runtime_created_right_after_an_unpair_does_not_trust_the_device() {
    let (root, shared) = catalog_test_shared("unpaired-before-creation", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let key = DeviceKeypair::generate().unwrap().public();
    assert!(
        runtime
            .apply_roster_change(key, RosterEntry::local(LocalTrust::Verified, 1))
            .await
    );
    crate::store::rdv_cli_unpair_device(&root.join("store.db"), key).unwrap();
    assert!(
        shared.roster.entry(key).unwrap().effective_verified(),
        "memory hasn't heard of the unpair yet"
    );
    discover(&runtime, key).await;
    assert_eq!(runtime.effective_verified(key), Some(false));

    stop_peers(&runtime).await;
    shared.shutdown.cancel();
    let _ = std::fs::remove_dir_all(root);
}

/// It comes back as the paired device that it was, although its settings haven't
/// changed, and the watcher looks at them only once an hour here.
#[tokio::test]
async fn a_device_whose_task_panicked_runs_again_with_its_permissions() {
    let (root, shared) = catalog_test_shared("peer-panic-restart", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let key = DeviceKeypair::generate().unwrap().public();
    *runtime.before_peer_run.lock().unwrap() = Some(Box::new(|| panic!("injected peer panic")));
    let worker = runtime.watch_device_configuration(0, Duration::from_secs(3600));
    commit_test_policy(&shared.store, Some(key), true);
    let until = async |done: &dyn Fn() -> bool, what: &str| {
        timeout(Duration::from_secs(30), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    };
    let known = || runtime.peers.lock().unwrap().contains_key(&key);
    until(
        &|| runtime.panicked_peers.waits(key) && !known(),
        "the task didn't panic",
    )
    .await;

    // A row of the account must not start it without its permissions, as it starts
    // a device that isn't paired.
    runtime
        .notify_registry_row(&snapshot_registry_row(key))
        .await;
    if runtime.panicked_peers.waits(key) {
        assert!(!known(), "started before its pause was over");
    }
    until(&known, "the device never came back").await;
    {
        let peers = runtime.peers.lock().unwrap();
        assert_eq!(peers[&key].origin, PeerOrigin::StaticProfile);
        assert_eq!(peers[&key].admission.lock_state().static_expose.len(), 2);
    }

    shared.shutdown.cancel();
    worker.await.unwrap();
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    let _ = std::fs::remove_dir_all(root);
}

/// Two devices get new settings while the class of the first can't be read. An app
/// mustn't get what only a phone may use, and a computer gets it once its class can
/// be read. What was taken away from either of them counts at once.
#[tokio::test]
async fn a_device_whose_class_cannot_be_read_gets_nothing_new_and_is_tried_again() {
    for (class, allowed) in [("app", false), ("computer", true)] {
        let (root, shared) = catalog_test_shared("unread-class", Vec::new());
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let [first, second] = [(); 2].map(|()| DeviceKeypair::generate().unwrap().public());
        let path = shared.store.data_dir().join("store.db");
        let paired = shared
            .store
            .roster_commit(first, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        crate::store::roster_cli_set_class(&path, first, paired.roster_version, None, class)
            .unwrap();
        let set_class = |class: &str| {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.pragma_update(None, "ignore_check_constraints", true)
                .unwrap();
            let changed = conn
                .execute(
                    "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
                    [first.to_hex(), class.to_owned()],
                )
                .unwrap();
            assert_eq!(changed, 1);
        };
        let commit = |first_may: &[&str], second_may: &[&str]| {
            let group = |tools: &[&str]| PermissionGroup {
                expose: tools
                    .iter()
                    .map(|tool| match *tool {
                        "secret.list" => {
                            serde_json::json!({"module":"claustrum","operation":tool})
                        }
                        tool => serde_json::json!({"module":"remote","tool":tool}),
                    })
                    .collect(),
                share_operations: Vec::new(),
            };
            let device = |public_key, name: &str| PairedDevice {
                public_key,
                name: name.into(),
                address: None,
                bind_session: format!("{name}-session"),
                permission_group: Some(name.into()),
            };
            shared
                .store
                .edit_device_configuration(|state| {
                    state.groups.insert("first".into(), group(first_may));
                    state.groups.insert("second".into(), group(second_may));
                    state.devices = vec![device(first, "first"), device(second, "second")];
                    Ok(())
                })
                .unwrap();
        };
        let look = async |last: u64| {
            let runtime = Arc::clone(&runtime);
            tokio::task::spawn_blocking(move || runtime.reload_device_configuration(last))
                .await
                .unwrap()
        };
        let may = |key: PublicKey| {
            let peers = runtime.peers.lock().unwrap();
            let state = peers[&key].admission.lock_state();
            state.static_expose.len()
        };

        commit(&["read", "write"], &["read"]);
        let (revision, _) = look(0).await.unwrap().unwrap();
        assert_eq!((may(first), may(second)), (2, 1), "{class}");

        set_class("unknown");
        assert!(shared.store.roster_entry(first).is_err());
        commit(&["read", "secret.list"], &[]);
        let report = look(revision).await.expect_err("counted as applied");
        let waits = crate::runtime::device_configuration::StoredPolicyStatus::Deferred;
        assert_eq!(report.status, waits, "{class}");
        assert_eq!((may(first), may(second)), (1, 0), "{class}");

        set_class(class);
        let applied = look(revision).await;
        assert_eq!(applied.is_ok(), allowed, "{class}");
        assert_eq!(may(first), if allowed { 2 } else { 1 }, "{class}");

        stop_peers(&runtime).await;
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn the_pause_after_a_panic_grows_until_the_task_has_run_for_a_while() {
    let panicked = crate::runtime::peer_restart::PanickedPeers::default();
    let key = DeviceKeypair::generate().unwrap().public();
    let pause = |ran| panicked.panicked(key, Duration::from_secs(ran)).as_secs();
    assert_eq!([0; 10].map(pause), [1, 2, 4, 8, 16, 32, 64, 128, 256, 300]);
    assert_eq!([299, 300, 0].map(pause), [300, 1, 2]);
}

#[tokio::test]
async fn deferred_device_policy_reports_health_until_the_store_update_applies() {
    let (root, shared) = catalog_test_shared("deferred-device-policy", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let backstop = Duration::from_millis(200);
    let worker = runtime.watch_device_configuration(0, backstop);
    let key = DeviceKeypair::generate().unwrap().public();
    commit_test_policy(&shared.store, Some(key), false);
    timeout(Duration::from_secs(30), async {
        while shared.health.expose_profiles() != Some(vec![("sim".into(), 1, 1)]) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial permission group not applied");
    let admission = assert_configured(&runtime, key);
    let guard = admission.reconcile_lock.lock().await;
    commit_test_policy(&shared.store, Some(key), true);
    timeout(Duration::from_secs(30), async {
        while shared.health.snapshot()["profile"]["status"] != "deferred" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("blocked policy did not report deferred health");
    assert_eq!(
        shared.health.snapshot()["profile"],
        serde_json::json!({
            "status":"deferred", "error":"device sharing changes not yet applied: iPhone",
        })
    );
    // Keep an unrelated transport failure from masking the policy's severity.
    shared.health.set_for_peer(key, "iPhone", "established");
    assert_eq!(shared.health.status(), (false, true));
    assert_eq!(
        admission.authority_snapshot().static_expose.as_ref(),
        &[exposure_entry("remote", "read")]
    );

    // Let the look for other processes' writes see the last commit first. From
    // then on nothing but the time can bring the change back.
    tokio::time::sleep(backstop * 5).await;
    drop(guard);
    timeout(Duration::from_secs(30), async {
        while shared.health.expose_profiles() != Some(vec![("sim".into(), 2, 1)]) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("pending permission group did not apply on retry");
    assert_eq!(
        shared.health.snapshot()["profile"],
        serde_json::json!({"status":"current"})
    );
    assert_eq!(admission.authority_snapshot().static_expose.len(), 2);
    let reloads = || crate::lock_poison::lock(&shared.health.stored_policy).reloads;
    tokio::time::sleep(backstop * 2).await;
    let applied = reloads();
    tokio::time::sleep(backstop * 5).await;
    assert_eq!(reloads(), applied, "an applied policy isn't tried again");
    shared.shutdown.cancel();
    worker.await.unwrap();
    // Windows refuses to delete the store while any handle to it is open.
    runtime.await_peer_shutdown(Duration::from_secs(30)).await;
    drop(admission);
    drop(runtime);
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

/// A person who hears "declined" pairs again, so only a successful look into the store may
/// say that the pairing was withdrawn.
#[tokio::test]
async fn a_pairing_counts_as_withdrawn_only_if_the_store_says_so() {
    let (root, shared) = catalog_test_shared("grant-publication-unreadable", Vec::new());
    let key = DeviceKeypair::generate().unwrap().public();
    shared
        .store
        .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let publisher = GrantPublisher::default();

    crate::blocking::fault::arm_panic("check current pairing grant");
    assert_eq!(
        publisher.publish_granted_peer(&shared.store, key).await,
        GrantPublication::TimedOut,
        "nobody could look"
    );
    let database = rusqlite::Connection::open(shared.store.data_dir().join("store.db")).unwrap();
    let rename = |from: &str, to: &str| {
        database
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("rdv_tombstones", "hidden_tombstones");
    assert_eq!(
        publisher.publish_granted_peer(&shared.store, key).await,
        GrantPublication::TimedOut,
        "the read failed"
    );
    rename("hidden_tombstones", "rdv_tombstones");

    shared
        .store
        .roster_commit(key, RosterEntry::local(LocalTrust::Revoked, 0))
        .unwrap();
    assert_eq!(
        publisher.publish_granted_peer(&shared.store, key).await,
        GrantPublication::Withdrawn,
        "it was unpaired"
    );
    drop(database);
    shared.shutdown.cancel();
    drop(shared);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn grant_publication_waits_for_configured_replacement_of_discovered_peer() {
    let (root, shared) = catalog_test_shared("grant-publication-promotion", Vec::new());
    let (_, router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let worker = runtime.watch_device_configuration(0, Duration::from_secs(3600));

    let key = DeviceKeypair::generate().unwrap().public();
    discover(&runtime, key).await;
    assert_eq!(runtime.effective_verified(key), Some(false));
    let discovered = Arc::clone(&runtime.peers.lock().unwrap()[&key].admission);
    shared
        .store
        .roster_upsert(key, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let lifecycle = runtime.peer_lifecycle.lock().await;
    commit_test_policy(&shared.store, Some(key), false);
    let publish = router
        .inner
        .grant_publisher
        .publish_granted_peer(&shared.store, key);
    tokio::pin!(publish);
    // Refreshing this peer verifies the old runtime while policy reconciliation
    // is blocked. A verified admission plus the old sender is not sufficient.
    tokio::select! {
        result = &mut publish => panic!("reported grant before applying stored policy: {result:?}"),
        _ = timeout(Duration::from_secs(30), async {
            while !discovered.effective_verified() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }) => assert!(discovered.effective_verified(), "point refresh did not reach the discovered runtime"),
    }
    assert!(router.pinned_keys().contains(&key));
    assert_eq!(
        runtime.peers.lock().unwrap()[&key].origin,
        PeerOrigin::RendezvousDiscovered
    );
    assert!(
        timeout(Duration::from_millis(100), &mut publish)
            .await
            .is_err(),
        "the discovered runtime is not the configured handoff"
    );
    drop(lifecycle);
    assert_eq!(publish.await, GrantPublication::Published);
    let configured = assert_configured(&runtime, key);
    assert!(!Arc::ptr_eq(&discovered, &configured));
    stop_peers(&runtime).await;
    shared.shutdown.cancel();
    worker.await.unwrap();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovered_peer_reload_retires_redials_and_dispatches_configured_identity() {
    let (root, shared) = catalog_test_shared("discovered-profile-reload", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let phone = DeviceKeypair::generate().unwrap();
    let key = phone.public();
    discover(&runtime, key).await;
    let discovered = Arc::clone(&runtime.peers.lock().unwrap()[&key].admission);
    assert_eq!(
        runtime.peers.lock().unwrap()[&key].origin,
        PeerOrigin::RendezvousDiscovered
    );
    assert!(discovered.authority_snapshot().static_expose.is_empty());
    // Verification alone leaves the discovered peer unconfigured; the later
    // stored policy must also replace its identity and exposure.
    assert!(
        runtime
            .apply_roster_change(key, RosterEntry::local(LocalTrust::Verified, 1))
            .await
    );
    shared
        .catalog_tx
        .send_replace(Some(Ok(Arc::new(sender_local_catalog(
            7,
            vec![sender_local_module(
                "remote".into(),
                vec!["read".into(), "hidden".into()],
                Vec::new(),
            )],
        )))));
    let mut old_wire = connect_peer(&runtime, &phone).await;
    let (_, empty) = catalog_frame(next_frame(&mut old_wire).await);
    assert!(empty["modules"].as_array().unwrap().is_empty());

    reload(&runtime, Some(key), false).await;
    let configured = assert_configured(&runtime, key);
    assert!(!Arc::ptr_eq(&discovered, &configured));
    assert!(
        discovered.pure_facts().is_none(),
        "old session admission must be fenced"
    );
    assert!(
        matches!(next_frame(&mut old_wire).await.header, FedHeader::Bye { code, .. } if code == SNAPSHOT_ABSENT_BYE)
    );
    let mut wire = connect_peer(&runtime, &phone).await;
    let (_, catalog) = catalog_frame(next_frame(&mut wire).await);
    assert_eq!(catalog["modules"][0]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(catalog["modules"][0]["tools"][0]["name"], "read");

    shared
        .dispatch
        .set_scripted_outcome(crate::forwarder::DispatchOutcome::Response {
            body: b"ok".to_vec(),
            binary: false,
        });
    let header = call_header(
        INC_B,
        1,
        "remote",
        Some(&CallSurface::Tool),
        Some(false),
        None,
        30_000,
    );
    wire.noise
        .send_all(
            &mut wire.stream,
            &encode_frame(&header, &call_body("read")).unwrap(),
        )
        .await
        .unwrap();
    let response = next_frame(&mut wire).await;
    assert!(
        matches!(response.header, FedHeader::CallFrame { .. }),
        "{response:?}"
    );
    assert_eq!(response.body, b"ok");
    let identities = shared.dispatch.dispatched_identities();
    assert_eq!(identities.len(), 1);
    assert!(serde_json::to_value(&identities[0])
        .unwrap()
        .get("project_root")
        .is_none());
    assert_eq!(identities[0].session, "paired-phone");

    reload(&runtime, Some(key), true).await;
    let (_, widened_catalog) = catalog_frame(next_frame(&mut wire).await);
    assert_eq!(
        widened_catalog["modules"][0]["tools"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(Arc::ptr_eq(
        &configured,
        &runtime.peers.lock().unwrap()[&key].admission
    ));

    let trust = shared.store.roster_entry(key).unwrap();
    reload(&runtime, None, false).await;
    assert!(
        matches!(next_frame(&mut wire).await.header, FedHeader::Bye { code, .. } if code == SNAPSHOT_ABSENT_BYE)
    );
    let fallback = Arc::clone(&runtime.peers.lock().unwrap()[&key].admission);
    assert_eq!(
        runtime.peers.lock().unwrap()[&key].origin,
        PeerOrigin::RendezvousDiscovered
    );
    assert!(fallback.authority_snapshot().static_expose.is_empty());
    assert!(configured.pure_facts().is_none());
    let mut unconfigured_wire = connect_peer(&runtime, &phone).await;
    let (_, empty) = catalog_frame(next_frame(&mut unconfigured_wire).await);
    assert!(empty["modules"].as_array().unwrap().is_empty());
    assert_eq!(shared.store.roster_entry(key).unwrap(), trust);
    assert!(!shared.store.rdv_is_tombstoned(key).unwrap());
    assert_eq!(shared.dispatch.dispatched_calls(), 1);
    stop_peers(&runtime).await;
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_peer_reload_before_discovery_keeps_owner_and_removes_without_revoking() {
    let (root, shared) = catalog_test_shared("configured-profile-reload", Vec::new());
    let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let key = DeviceKeypair::generate().unwrap().public();
    reload(&runtime, Some(key), false).await;
    let configured = assert_configured(&runtime, key);
    assert!(
        runtime
            .apply_roster_change(key, RosterEntry::local(LocalTrust::Verified, 1))
            .await
    );
    discover(&runtime, key).await;
    assert!(Arc::ptr_eq(&configured, &assert_configured(&runtime, key)));
    assert_eq!(runtime.peer_count(), 1);
    assert!(runtime.apply_registry_snapshot(&[], 2).await);
    let trust = shared.store.roster_entry(key).unwrap();
    reload(&runtime, None, false).await;
    assert_eq!(runtime.peer_count(), 0);
    assert!(!runtime.router.pinned_keys().contains(&key));
    assert!(shared.health.snapshot()["peers"].get("iPhone").is_none());
    assert_eq!(shared.store.roster_entry(key).unwrap(), trust);
    assert!(!shared.store.rdv_is_tombstoned(key).unwrap());
    stop_peers(&runtime).await;
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}
