fn remote_providers_test_runtime(shared: Arc<Shared>) -> Arc<RendezvousRuntime> {
    Arc::new(RendezvousRuntime::new(
        Arc::clone(&shared),
        AcceptRouter::new(Arc::clone(&shared.store)),
    ))
}

fn remote_providers_register_test_peer(
    runtime: &RendezvousRuntime,
    key: PublicKey,
    admission: Arc<PeerAdmission>,
) {
    let (tx, _rx) = mpsc::channel(1);
    runtime.peers.lock().unwrap().insert(
        key,
        RendezvousPeerEntry {
            admission,
            control: PeerControlHandle { tx },
            origin: PeerOrigin::StaticProfile,
            withdrawing: false,
            withdrawal_answer: None,
            retired: CancellationToken::new(),
            hub_live_candidates: vec![],
            last_notified_candidates: None,
            last_notified_online: None,
            last_scope_registry_facts: None,
        },
    );
    // Production announces a peer-runtime change the same way.
    runtime.management_signals().pairing_changed();
}

async fn remote_providers_next(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> serde_json::Value {
    let body = timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("remote providers watch snapshot timed out")
        .expect("watch ended");
    serde_json::from_slice(&body).unwrap()
}

async fn remote_providers_away_fixture() -> (Harness, Arc<RendezvousRuntime>, ConnectionManager) {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    session.shared.roster.publish(harness.peer_public, entry);
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    remote_providers_register_test_peer(
        &runtime,
        harness.peer_public,
        Arc::clone(&harness.admission),
    );
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let mut manager = ConnectionManager::new(PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&harness.admission),
        mutating_lane: Arc::clone(&harness.lane),
        accepted_rx,
        control_rx,
    });
    manager.link = link;
    manager.link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "aft".into(),
        serde_json::json!({"type":"object"}),
    )]);
    manager
        .link
        .process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    manager.link.wait_for_provider_reconcile_quiescence().await;
    remote_providers_test_reachable(&runtime, harness.peer_public, true);
    (harness, runtime, manager)
}

fn remote_providers_test_reachable(runtime: &RendezvousRuntime, key: PublicKey, reachable: bool) {
    // The harness installs the session directly, bypassing the connection manager's active map.
    let mut active = runtime.shared.active_peers.lock().unwrap();
    if reachable {
        active.insert(key.fingerprint(), (0, 1000));
    } else {
        active.remove(&key.fingerprint());
    }
}

async fn remote_providers_drop_computer(
    harness: &Harness,
    runtime: &RendezvousRuntime,
    manager: &ConnectionManager,
) -> DormantPeerState {
    remote_providers_test_reachable(runtime, harness.peer_public, false);
    assert!(matches!(
        manager
            .after_session_close(&CloseReason::Stale, CarrierKind::Tcp)
            .await,
        SessionCloseClass::Dormant
    ));
    manager.enter_dormant(harness.negotiated.clone())
}

async fn remote_providers_expire_grace(manager: &mut ConnectionManager, dormant: DormantPeerState) {
    // The grace counts on the real clock, which a paused test doesn't move.
    let over = DormantPeerState {
        deadline: Instant::now(),
        ..dormant
    };
    assert!(matches!(
        manager.run_dormant_turn(over).await,
        DormantTransition::Cleared
    ));
}

async fn remote_providers_reconnect_computer(
    harness: &Harness,
    runtime: &RendezvousRuntime,
    manager: &ConnectionManager,
) -> Harness {
    let successor = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (generation, _, _) = harness
        .admission
        .bind_session(successor.handle.clone(), &successor.negotiated, false)
        .unwrap();
    assert!(
        manager
            .link
            .activate_session(generation, DEFAULT_MAX_IN_FLIGHT as usize)
            .await
    );
    remote_providers_test_reachable(runtime, harness.peer_public, true);
    successor
}

#[tokio::test(start_paused = true)]
async fn remote_providers_runtime_away_adds_disconnect_time_and_revision_after_grace() {
    let (harness, runtime, mut manager) = remote_providers_away_fixture().await;
    let before = runtime.remote_providers_read().unwrap();
    assert_eq!(before["computers"][0]["reachable"], true);
    assert!(before["computers"][0].get("away_since_ms").is_none());

    let dormant = remote_providers_drop_computer(&harness, &runtime, &manager).await;
    let within_grace = runtime.remote_providers_read().unwrap();
    assert_eq!(within_grace["computers"][0]["reachable"], false);
    assert!(within_grace["computers"][0].get("away_since_ms").is_none());
    assert_eq!(within_grace["version"], before["version"]);

    remote_providers_expire_grace(&mut manager, dormant).await;
    let provider = manager.link.provider_snapshot()[0].1;
    let Some(subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. }) =
        harness.admission.away_error(provider, "peer")
    else {
        panic!("expired reconnect grace must report fed_peer_away");
    };
    assert_eq!(code, "fed_peer_away");
    let away = runtime.remote_providers_read().unwrap();
    assert_eq!(
        away["computers"][0]["away_since_ms"],
        detail["away_since_ms"].as_u64().unwrap().to_string()
    );
    assert_eq!(away["version"], "2");
    manager.link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn remote_providers_runtime_away_reconnect_removes_time_and_advances_revision() {
    let (harness, runtime, mut manager) = remote_providers_away_fixture().await;
    let dormant = remote_providers_drop_computer(&harness, &runtime, &manager).await;
    remote_providers_expire_grace(&mut manager, dormant).await;
    let away = runtime.remote_providers_read().unwrap();

    let successor = remote_providers_reconnect_computer(&harness, &runtime, &manager).await;
    let back = runtime.remote_providers_read().unwrap();
    assert!(back["computers"][0].get("away_since_ms").is_none());
    assert_eq!(back["computers"][0]["reachable"], true);
    assert_ne!(
        back["version"], away["version"],
        "a reconnect from away must advance the revision"
    );
    assert_eq!(back["version"], "2");
    manager.link.teardown_providers().await;
    successor.cleanup();
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn remote_providers_runtime_away_watch_emits_away_and_back_but_not_a_short_drop() {
    let (harness, runtime, mut manager) = remote_providers_away_fixture().await;
    let stop = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let interval = crate::devices_watch::NOTICE_INTERVAL;
    let task =
        tokio::spawn({
            let runtime = Arc::clone(&runtime);
            let stop = stop.clone();
            async move {
                crate::remote_providers::serve_watch(
                Some(&runtime),
                Some(&subc_protocol::Principal::Reserved { module_id: "prefrontal".into() }),
                &serde_json::json!({"method":crate::REMOTE_PROVIDERS_WATCH_OPERATION,"params":{}}),
                |body| {
                    let sent = tx.send(body).is_ok();
                    async move { sent }
                },
                stop.cancelled(),
                interval,
                // No backstop within the test: each notice must come from a change signal.
                Duration::from_secs(3600),
            )
            .await
            }
        });
    let first = remote_providers_next(&mut rx).await;
    assert_eq!(first["version"], "1");
    assert!(first["computers"][0].get("away_since_ms").is_none());

    let dormant = remote_providers_drop_computer(&harness, &runtime, &manager).await;
    assert!(
        timeout(interval * 2, rx.recv()).await.is_err(),
        "a drop inside the grace must not emit"
    );
    assert!(Instant::now() < dormant.deadline);
    let successor = remote_providers_reconnect_computer(&harness, &runtime, &manager).await;
    assert!(
        timeout(interval * 2, rx.recv()).await.is_err(),
        "a reconnect inside the grace must not emit"
    );

    let dormant = remote_providers_drop_computer(&harness, &runtime, &manager).await;
    successor.cleanup();
    remote_providers_expire_grace(&mut manager, dormant).await;
    let away = remote_providers_next(&mut rx).await;
    assert_eq!(away["version"], "2");
    assert!(away["computers"][0]["away_since_ms"].as_str().is_some());
    assert_eq!(away["computers"][0]["reachable"], false);

    let successor = remote_providers_reconnect_computer(&harness, &runtime, &manager).await;
    let back = remote_providers_next(&mut rx).await;
    assert_eq!(back["version"], "3");
    assert!(back["computers"][0].get("away_since_ms").is_none());
    assert_eq!(back["computers"][0]["reachable"], true);
    stop.cancel();
    assert!(matches!(
        task.await.unwrap(),
        subc_client_rs::HandlerOutcome::Streamed
    ));
    manager.link.teardown_providers().await;
    successor.cleanup();
    harness.cleanup();
}

#[tokio::test]
async fn remote_provider_poll_reads_only_inventory_facts_in_one_transaction() {
    use rusqlite::hooks::AuthAction;

    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let computer = away_test_computer(&harness);
    let (session, _, _, _) = harness.peer_session(None, None);
    session.shared.roster.publish(harness.peer_public, computer);
    let second = PublicKey::from_hex(&"37".repeat(32)).unwrap();
    let entry = harness
        .store
        .roster_commit(second, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    crate::store::roster_cli_set_class(
        &harness.root.join("store.db"),
        second,
        entry.roster_version,
        None,
        "computer",
    )
    .unwrap();
    session
        .shared
        .roster
        .publish(second, harness.store.roster_entry(second).unwrap().unwrap());
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    let poll = || {
        let reply = runtime.remote_providers_read().unwrap();
        assert_eq!(reply["computers"].as_array().unwrap().len(), 2);
    };
    poll();
    assert_eq!(
        crate::store::prepared_actions(
            &harness.store,
            |action| matches!(action, AuthAction::Transaction { .. }),
            poll
        ),
        2,
        "one unchanged poll should prepare one BEGIN and one COMMIT for both computers"
    );
    assert_eq!(
        crate::store::prepared_actions(
            &harness.store,
            |action| matches!(
                action,
                AuthAction::Read {
                    table_name: "peer_keys" | "peer_facts",
                    ..
                }
            ),
            poll
        ),
        0,
        "the inventory doesn't use peer keys or learned-name policy"
    );
    harness.cleanup();
}

#[tokio::test]
async fn remote_providers_runtime_filters_classes_trust_and_bound_id() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let computer = away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    session
        .shared
        .roster
        .publish(harness.peer_public, computer.clone());
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    for (index, class, trust) in [
        (1, Some(DeviceClass::Phone), LocalTrust::Verified),
        (2, Some(DeviceClass::Sim), LocalTrust::Verified),
        (3, None, LocalTrust::Verified),
        (4, Some(DeviceClass::Computer), LocalTrust::Pending),
    ] {
        let key = PublicKey::from_hex(&format!("{index:02x}").repeat(32)).unwrap();
        let mut entry = harness
            .store
            .roster_commit(key, RosterEntry::local(trust, 1))
            .unwrap();
        if let Some(class) = class {
            crate::store::roster_cli_set_class(
                &harness.root.join("store.db"),
                key,
                entry.roster_version,
                None,
                class.as_str(),
            )
            .unwrap();
            entry = harness.store.roster_entry(key).unwrap().unwrap();
        }
        session.shared.roster.publish(key, entry);
    }
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    conn.execute(
        "UPDATE roster SET peer_machine_id=?1 WHERE peer_pubkey_hex=?2",
        rusqlite::params!["aa".repeat(16), harness.peer_public.to_hex()],
    )
    .unwrap();
    drop(conn);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![
        provider_catalog_module("occipital".into(), serde_json::json!({"type":"object"})),
        provider_catalog_module("aft".into(), serde_json::json!({"type":"object"})),
    ]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let reply = runtime.remote_providers_read().unwrap();
    assert_eq!(
        reply["computers"],
        serde_json::json!([{
            "fingerprint":harness.peer_public.fingerprint(), "box_id":"aa".repeat(16),
            "name":session.shared.profile.peer_by_key(&harness.peer_public).unwrap().name,
            "reachable":false, "modules":["aft","occipital"]
        }])
    );
    session
        .shared
        .active_peers
        .lock()
        .unwrap()
        .insert(harness.peer_public.fingerprint(), (0, 1000));
    let reachable = runtime.remote_providers_read().unwrap();
    assert_eq!(reachable["version"], reply["version"]);
    assert_eq!(reachable["computers"][0]["reachable"], true);
    let revoked = harness
        .store
        .roster_commit(
            harness.peer_public,
            RosterEntry::local(LocalTrust::Revoked, computer.roster_version + 1),
        )
        .unwrap();
    session.shared.roster.publish(harness.peer_public, revoked);
    assert_eq!(
        runtime.remote_providers_read().unwrap()["computers"],
        serde_json::json!([])
    );
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn noncomputer_catalogs_never_register_providers() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "occipital".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let generation = harness.admission.session_generation().unwrap();
    for (index, class) in [
        Some(DeviceClass::App),
        None,
        Some(DeviceClass::Phone),
        Some(DeviceClass::Sim),
        Some(DeviceClass::Computer),
    ]
    .into_iter()
    .enumerate()
    {
        let version = index as u64 + 2;
        let mut entry = RosterEntry::local(LocalTrust::Verified, version);
        entry.device_class = class;
        assert!(harness.admission.publish_roster_entry(entry));
        link.process_catalog(generation, version, &body)
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let expected = usize::from(class == Some(DeviceClass::Computer));
        assert_eq!(link.provider_registration_attempts(), expected, "{class:?}");
        assert_eq!(harness.admission.provider_count(), expected, "{class:?}");
    }
    let old_generation = link.provider_snapshot()[0].1;
    let mut app = RosterEntry::local(LocalTrust::Verified, 7);
    app.device_class = Some(DeviceClass::App);
    assert!(harness.admission.publish_roster_entry(app.clone()));
    assert!(harness.admission.handler_permit(old_generation).is_none());
    link.invalidate_roster(app).await;
    assert!(link.provider_snapshot().is_empty());
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn remote_providers_runtime_uses_registered_not_preflight_refused_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let computer = away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    session.shared.roster.publish(harness.peer_public, computer);
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    link.enable_fake_provider_spawn();
    let generation = harness.admission.session_generation().unwrap();
    let accepted = provider_catalog_body(vec![provider_catalog_module(
        "aft".into(),
        serde_json::json!({"type":"object"}),
    )]);
    link.process_catalog(generation, 1, &accepted)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let before = runtime.remote_providers_read().unwrap();
    let refused = provider_catalog_body(vec![provider_catalog_module(
        "refused".into(),
        serde_json::json!({"type":"object", "padding":"x".repeat(CLASS_B_MANIFEST_BYTES_PER_PEER)}),
    )]);
    // Exercise manifest preflight without first hitting the durable catalog
    // byte cap, which independently refuses oversized stored snapshots.
    let modules = link
        .translate_catalog(
            &refused,
            CatalogSource::Session(CatalogNegotiation {
                subscriptions: false,
            }),
        )
        .await
        .unwrap();
    link.enqueue_provider_reconcile(generation, 2, modules);
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(
        link.provider_registration_attempts(),
        1,
        "preflight must refuse before registration"
    );
    assert!(
        harness.health.peer_snapshot(harness.peer_public)["catalog_refusal_reason"]
            .as_str()
            .unwrap()
            .contains("translated_manifest_bytes")
    );
    assert_eq!(
        before["computers"][0]["modules"],
        serde_json::json!(["aft"])
    );
    assert_eq!(
        runtime.remote_providers_read().unwrap(),
        before,
        "desired-but-refused exports must not change inventory"
    );
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn remote_providers_runtime_restores_asleep_computer_from_stored_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let body = provider_catalog_body(vec![provider_catalog_module(
        "aft".into(),
        serde_json::json!({"type":"object"}),
    )]);
    assert!(harness
        .store
        .save_peer_catalog(harness.peer_public, entry.roster_version, &body, 1234)
        .unwrap());
    harness
        .store
        .mark_peer_catalog_away(harness.peer_public, 5678)
        .unwrap();
    let (session, _events, _dispatch, _live) = harness.peer_session(None, None);
    session
        .shared
        .roster
        .publish(harness.peer_public, entry.clone());
    let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
        Arc::clone(&harness.store),
        harness.peer_public,
        Arc::clone(&harness.health),
        "peer".into(),
        DEFAULT_MAX_BODY_BYTES,
    );
    admission.publish_roster_entry(entry);
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let peer = PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission,
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    };
    let restarted = PeerLink::new(&peer);
    restarted.enable_fake_provider_spawn();
    restarted.restore_away_catalog().await.unwrap();
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    remote_providers_register_test_peer(&runtime, harness.peer_public, Arc::clone(&peer.admission));
    let snapshot = runtime.remote_providers_read().unwrap();
    assert_eq!(
        snapshot["computers"][0]["modules"],
        serde_json::json!(["aft"])
    );
    assert_eq!(snapshot["computers"][0]["reachable"], false);
    assert_eq!(snapshot["computers"][0]["away_since_ms"], "5678");
    assert!(snapshot["computers"][0].get("box_id").is_none());
    restarted.teardown_providers().await;
    harness.cleanup();
}

/// The Spending Tracker asks right after a start. If every computer then seemed to offer
/// nothing, it would store the day without them.
#[tokio::test]
async fn remote_providers_tells_an_unknown_module_list_from_an_empty_one() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let peer_key = harness.peer_public;
    let body = provider_catalog_body(vec![provider_catalog_module(
        "aft".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let store = Arc::clone(&harness.store);
    let save = |body: &[u8]| {
        assert!(store
            .save_peer_catalog(peer_key, entry.roster_version, body, 1234)
            .unwrap());
    };
    save(&body);
    let (session, _events, _dispatch, live) = harness.peer_session(None, None);
    session.shared.roster.publish(peer_key, entry.clone());
    let new_admission = || {
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&store),
            peer_key,
            Arc::clone(&harness.health),
            "peer".into(),
            DEFAULT_MAX_BODY_BYTES,
        );
        admission.publish_roster_entry(entry.clone());
        admission
    };
    let link = |admission: &Arc<PeerAdmission>| {
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        PeerLink::new(&PeerRuntime {
            shared: Arc::clone(&session.shared),
            peer: Arc::clone(&session.peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(admission),
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        })
    };
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    let read = || async {
        crate::remote_providers::handle_value(
            Some(&runtime),
            Some(&subc_protocol::Principal::Reserved {
                module_id: "astrocyte".into(),
            }),
            &serde_json::json!({"method":crate::REMOTE_PROVIDERS_READ_OPERATION, "params":{}}),
        )
        .await
    };
    let row = || async {
        let subc_client_rs::HandlerOutcome::Response(reply) = read().await else {
            panic!("the inventory is ready");
        };
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        let row = &reply["computers"][0];
        (row["modules"].clone(), row.get("modules_known").cloned())
    };
    let unknown = (serde_json::json!([]), Some(serde_json::json!(false)));

    let admission = new_admission();
    remote_providers_register_test_peer(&runtime, peer_key, Arc::clone(&admission));
    let early = read().await;
    assert!(
        matches!(&early, subc_client_rs::HandlerOutcome::Error { code, .. } if code == "fed_not_ready"),
        "{early:?}"
    );

    // Without the fake spawner the modules can't be registered here.
    let restarted = link(&admission);
    let first = restarted.restore_away_catalog().await.unwrap();
    assert_eq!(first, away::AwayRestore::RetryLater);
    assert_eq!(row().await, unknown);
    restarted.enable_fake_provider_spawn();
    restarted.restore_away_catalog().await.unwrap();
    assert_eq!(row().await, (serde_json::json!(["aft"]), None));
    restarted.teardown_providers().await;
    assert_eq!(row().await, unknown);

    // A computer that is paired while the service runs doesn't take the answer away. It
    // has never sent a list, and then one that this version doesn't accept.
    store.delete_peer_catalog(peer_key).unwrap();
    for stored in [None, Some(b"not a list")] {
        if let Some(stored) = stored {
            save(stored);
        }
        let admission = new_admission();
        remote_providers_register_test_peer(&runtime, peer_key, Arc::clone(&admission));
        assert_eq!(row().await, unknown);
        let settled = link(&admission).restore_away_catalog().await.unwrap();
        assert_eq!(settled, away::AwayRestore::Settled);
        assert_eq!(row().await, unknown);
    }

    // A computer that says that it offers nothing is known.
    let admission = Arc::clone(&harness.admission);
    remote_providers_register_test_peer(&runtime, peer_key, admission);
    let generation = harness.admission.session_generation().unwrap();
    let nothing = provider_catalog_body(vec![]);
    live.process_catalog(generation, 1, &nothing)
        .await
        .unwrap();
    live.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(row().await, (serde_json::json!([]), None));
    harness.cleanup();
}

#[tokio::test]
async fn remote_providers_runtime_watch_emits_registered_add_and_remove() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    session.shared.roster.publish(harness.peer_public, entry);
    let runtime = remote_providers_test_runtime(Arc::clone(&session.shared));
    link.enable_fake_provider_spawn();
    let generation = harness.admission.session_generation().unwrap();
    let stop = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let stop = stop.clone();
        async move {
            crate::remote_providers::serve_watch(
                Some(&runtime),
                Some(&subc_protocol::Principal::Reserved {
                    module_id: "prefrontal".into(),
                }),
                &serde_json::json!({"method":crate::REMOTE_PROVIDERS_WATCH_OPERATION,"params":{}}),
                |body| {
                    let sent = tx.send(body).is_ok();
                    async move { sent }
                },
                stop.cancelled(),
                Duration::from_millis(20),
                // No backstop within the test: each notice must come from a change signal.
                Duration::from_secs(3600),
            )
            .await
        }
    });
    let mut latest = remote_providers_next(&mut rx).await;
    assert_eq!(latest["computers"][0]["modules"], serde_json::json!([]));
    for (catalog_generation, modules) in [(1, vec!["aft", "occipital"]), (2, vec!["occipital"])] {
        let body = provider_catalog_body(
            modules
                .iter()
                .map(|module| {
                    provider_catalog_module((*module).into(), serde_json::json!({"type":"object"}))
                })
                .collect(),
        );
        link.process_catalog(generation, catalog_generation, &body)
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        latest = remote_providers_next(&mut rx).await;
        assert_eq!(
            latest["computers"][0]["modules"],
            serde_json::json!(modules)
        );
    }
    let read = crate::remote_providers::handle_value(
        Some(&runtime),
        Some(&subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        }),
        &serde_json::json!({"method":crate::REMOTE_PROVIDERS_READ_OPERATION,"params":{}}),
    )
    .await;
    let subc_client_rs::HandlerOutcome::Response(read) = read else {
        panic!("read refused")
    };
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&read).unwrap(),
        latest,
        "read and watch share the revision"
    );
    session
        .shared
        .active_peers
        .lock()
        .unwrap()
        .insert(harness.peer_public.fingerprint(), (0, 1000));
    assert!(
        timeout(Duration::from_millis(60), rx.recv()).await.is_err(),
        "reachability alone must not emit"
    );
    stop.cancel();
    assert!(matches!(
        task.await.unwrap(),
        subc_client_rs::HandlerOutcome::Streamed
    ));
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn committed_pairing_rename_updates_inventory_reads_and_wakes_the_watch() {
    let (harness, runtime, manager) = remote_providers_away_fixture().await;
    let key = harness.peer_public;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let task =
        tokio::spawn({
            let runtime = Arc::clone(&runtime);
            let stop = stop.clone();
            async move {
                crate::remote_providers::serve_watch(
                Some(&runtime),
                Some(&subc_protocol::Principal::Reserved { module_id: "prefrontal".into() }),
                &serde_json::json!({"method":crate::REMOTE_PROVIDERS_WATCH_OPERATION,"params":{}}),
                |body| std::future::ready(tx.send(body).is_ok()),
                stop.cancelled(),
                Duration::ZERO,
                Duration::from_secs(3600),
            ).await
            }
        });
    let before = remote_providers_next(&mut rx).await;
    let previous_name = before["computers"][0]["name"].as_str().unwrap().to_string();
    let worker = Arc::clone(&runtime);
    tokio::task::spawn_blocking(move || {
        worker
            .shared
            .store
            .edit_device_configuration(|state| {
                state.devices.retain(|device| device.public_key != key);
                state.devices.push(crate::store::PairedDevice {
                    public_key: key,
                    name: previous_name,
                    address: None,
                    bind_session: "same-session".into(),
                    permission_group: None,
                });
                Ok(())
            })
            .unwrap();
        let revision = worker.shared.store.device_configuration_revision().unwrap();
        worker
            .shared
            .store
            .edit_device_configuration(|state| {
                state
                    .devices
                    .iter_mut()
                    .find(|device| device.public_key == key)
                    .unwrap()
                    .name = "Fixture renamed computer".into();
                Ok(())
            })
            .unwrap();
        assert!(worker
            .reload_device_configuration(revision)
            .unwrap()
            .is_some());
    })
    .await
    .unwrap();
    assert!(Arc::ptr_eq(
        &runtime.peers.lock().unwrap()[&key].admission,
        &harness.admission
    ));
    let after = runtime.remote_providers_read().unwrap();
    assert_eq!(after["computers"][0]["name"], "Fixture renamed computer");
    assert_eq!(
        runtime.devices_read().unwrap()["devices"][0]["name"],
        "Fixture renamed computer"
    );
    assert_eq!(
        before["computers"][0]["modules"],
        after["computers"][0]["modules"]
    );
    assert_ne!(before["version"], after["version"]);
    assert_eq!(remote_providers_next(&mut rx).await, after);
    stop.cancel();
    task.await.unwrap();
    manager.link.teardown_providers().await;
    harness.cleanup();
}

/// The watch re-reads when the inventory may have changed, not on a timer:
/// with nothing changing it does not read again, however short its notice
/// interval.
#[tokio::test]
async fn remote_providers_watch_does_not_reread_while_nothing_changes() {
    let (harness, runtime, manager) = remote_providers_away_fixture().await;
    let stop = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let stop = stop.clone();
        async move {
            crate::remote_providers::serve_watch(
                Some(&runtime),
                Some(&subc_protocol::Principal::Reserved {
                    module_id: "prefrontal".into(),
                }),
                &serde_json::json!({"method":crate::REMOTE_PROVIDERS_WATCH_OPERATION,"params":{}}),
                |body| {
                    let sent = tx.send(body).is_ok();
                    async move { sent }
                },
                stop.cancelled(),
                Duration::from_millis(25),
                crate::devices_watch::SIGNALLED_BACKSTOP,
            )
            .await
        }
    });
    remote_providers_next(&mut rx).await;
    let after_first = runtime.inventory_read_count();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads = runtime.inventory_read_count() - after_first;
    assert!(reads <= 1, "an idle watch read {reads} times in 500 ms");
    stop.cancel();
    assert!(matches!(
        task.await.unwrap(),
        subc_client_rs::HandlerOutcome::Streamed
    ));
    manager.link.teardown_providers().await;
    harness.cleanup();
}
