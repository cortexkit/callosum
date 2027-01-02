fn away_test_computer(harness: &Harness) -> RosterEntry {
    let entry = harness
        .store
        .roster_commit(
            harness.peer_public,
            RosterEntry::local(LocalTrust::Verified, 1),
        )
        .unwrap();
    crate::store::roster_cli_set_class(
        &harness.root.join("store.db"),
        harness.peer_public,
        entry.roster_version,
        None,
        "computer",
    )
    .unwrap();
    let entry = harness
        .store
        .roster_entry(harness.peer_public)
        .unwrap()
        .unwrap();
    harness.admission.publish_roster_entry(entry.clone());
    entry
}

fn away_test_scope(index: usize) -> subc_protocol::scope::ScopeStamp {
    subc_protocol::scope::ScopeStamp::new(
        subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        format!("head-{index}"),
        1,
        subc_protocol::scope::ScopeKind::Head,
    )
    .with_owner_authorized(true)
}

#[tokio::test]
async fn away_catalog_accept_retries_a_racing_roster_rename() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "rename-race".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let generation = harness.admission.session_generation().unwrap();
    let parse_permits = Arc::clone(&link.catalog_parse_permits)
        .acquire_many_owned(link.catalog_parse_permits.available_permits() as u32)
        .await
        .unwrap();
    let mut accept = Box::pin(link.process_catalog(generation, 1, &body));
    // Translation waits after acceptance has sampled the old roster version.
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(accept.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms, registry_name)
                 VALUES (?1, 'computer', 1, 'Renamed computer') ON CONFLICT(peer_pubkey_hex)
                 DO UPDATE SET registry_name=excluded.registry_name",
        [harness.peer_public.to_hex()],
    )
    .unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE roster SET roster_version=roster_version+1 WHERE peer_pubkey_hex=?1",
            [harness.peer_public.to_hex()],
        )
        .unwrap(),
        1
    );
    drop(conn);
    let renamed = harness
        .store
        .roster_entry(harness.peer_public)
        .unwrap()
        .unwrap();
    assert!(renamed.roster_version > entry.roster_version);
    harness.admission.publish_roster_entry(renamed);
    drop(parse_permits);
    accept.await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(link.provider_snapshot().len(), 1);
    assert_eq!(link.provider_snapshot()[0].0, "rename-race");
    assert_eq!(
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .map(|saved| saved.0),
        Some(body),
        "the stored catalog must match the live re-export after a rename race"
    );
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn away_catalog_accepted_before_computer_classification_is_persisted() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "class-race".into(),
        serde_json::json!({"type":"object"}),
    )]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let live = link.provider_snapshot();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].0, "class-race");
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_none());

    let computer = away_test_computer(&harness);
    link.invalidate_roster(computer).await;
    assert_eq!(link.provider_snapshot(), live);
    assert_eq!(
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .map(|saved| saved.0),
        Some(body),
        "classification must persist the already-live catalog without a new snapshot"
    );
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn round_18_class_promotion_applies_the_only_received_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let mut app = RosterEntry::local(LocalTrust::Verified, 1);
    app.device_class = Some(DeviceClass::App);
    assert!(harness.admission.publish_roster_entry(app));
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "promoted".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let session_generation = harness.admission.session_generation().unwrap();
    link.process_catalog(session_generation, 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert!(link.provider_snapshot().is_empty());

    let computer = away_test_computer(&harness);
    link.invalidate_roster(computer).await;
    link.wait_for_provider_reconcile_quiescence().await;
    let providers = link.provider_snapshot();
    assert_eq!(
        providers.len(),
        1,
        "promotion did not apply the retained catalog"
    );
    assert_eq!(providers[0].0, "promoted");
    assert_eq!(
        harness.admission.session_generation(),
        Some(session_generation)
    );
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn away_errors_preserve_detail_with_a_legacy_stored_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let roster_version = entry.roster_version;
    let catalog = serde_json::json!({"modules":[
        {"module_id":"remote", "module_version":"1", "concurrency":"serial",
         "tools":[
             {"name":"shared", "execution_mode":"pure", "schema":{}, "deferrable":true},
             {"name":"plain", "execution_mode":"pure", "schema":{}},
             {"name":"false", "execution_mode":"pure", "schema":{}, "deferrable":false},
             {"name":"string", "execution_mode":"pure", "schema":{}, "deferrable":"true"}
         ],
         "management":{"operations":[
             {"name":"shared", "kind":"query"},
             {"name":"later", "kind":"mutate", "deferrable":true},
             {"name":"false", "kind":"query", "deferrable":false},
             {"name":"string", "kind":"query", "deferrable":"true"}
         ]}},
        {"module_id":"other", "module_version":"1", "concurrency":"serial",
         "tools":[{"name":"elsewhere", "execution_mode":"pure", "schema":{}, "deferrable":true}]}
    ]});
    let body = serde_json::to_vec(&catalog).unwrap();
    assert!(harness
        .store
        .save_peer_catalog(harness.peer_public, roster_version, &body, 1234,)
        .unwrap());
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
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
    let runtime = PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&admission),
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    };
    let restarted = PeerLink::new(&runtime);
    restarted.enable_fake_provider_spawn();
    restarted.restore_away_catalog().await.unwrap();
    let generation = restarted
        .provider_snapshot()
        .into_iter()
        .find(|(module, _)| module == "remote")
        .unwrap()
        .1;
    let mut handler = harness.handler(true, 30_000);
    let handler = Arc::get_mut(&mut handler).unwrap();
    handler.admission = Arc::clone(&admission);
    handler.provider_generation = generation;
    let subc_client_rs::HandlerOutcome::ErrorWithDetail {
        code,
        message,
        detail,
    } = admission.away_error(generation, "peer").unwrap()
    else {
        panic!("restored provider must be away")
    };
    assert_eq!(code, "fed_peer_away");
    assert_eq!(detail["machine"], "peer");
    assert!(detail["away_since_ms"].as_u64().is_some());
    assert_eq!(detail.as_object().unwrap().len(), 2);
    let before = harness.store.next_seq().unwrap();
    for (surface, request) in [
        (
            CallSurfaceKind::Tool,
            serde_json::json!({"name":"shared", "arguments":{}}),
        ),
        (
            CallSurfaceKind::Management,
            serde_json::json!({"method":"later", "params":{}}),
        ),
        (
            CallSurfaceKind::Tool,
            serde_json::json!({"name":"plain", "arguments":{}}),
        ),
        (CallSurfaceKind::Tool, serde_json::json!({"arguments":{}})),
    ] {
        let outcome = handler
            .handle_provider_request(
                CancellationToken::new(),
                surface,
                serde_json::to_vec(&request).unwrap(),
            )
            .await;
        let subc_client_rs::HandlerOutcome::ErrorWithDetail {
            code: actual_code,
            message: actual_message,
            detail: actual_detail,
        } = outcome
        else {
            panic!("away request {request} must retain its detailed error")
        };
        assert_eq!(actual_code, code);
        assert_eq!(actual_message, message);
        assert_eq!(actual_detail, detail, "{surface:?}: {request}");
    }
    // An unreadable saved catalog does not change the refusal from a route
    // already registered as away.
    for stored in [body, b"not JSON".to_vec()] {
        assert!(harness
            .store
            .save_peer_catalog(harness.peer_public, roster_version, &stored, 1234)
            .unwrap());
        let outcome = handler
            .handle_provider_request(
                CancellationToken::new(),
                CallSurfaceKind::Tool,
                call_body("shared"),
            )
            .await;
        assert!(matches!(outcome,
            subc_client_rs::HandlerOutcome::ErrorWithDetail { detail: actual, .. }
            if actual == detail));
    }
    assert_eq!(harness.store.next_seq().unwrap(), before + 1);
    assert!(harness.store.send_log_unsettled().unwrap().is_empty());
    assert!(harness.no_call_for(Duration::from_millis(50)).await);
    harness.cleanup();
}

#[tokio::test]
async fn away_catalog_restart_answers_detail_without_seq_or_send_log_and_unpair_withdraws() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "remote".into(),
        serde_json::json!({"type":"object"}),
    )]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .unwrap()
            .0,
        body
    );
    link.teardown_reachable_close().await;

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
    let runtime = PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&admission),
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    };
    let restarted = PeerLink::new(&runtime);
    restarted.enable_fake_provider_spawn();
    restarted.restore_away_catalog().await.unwrap();
    let generation = restarted.provider_snapshot()[0].1;
    let mut handler = harness.handler(true, 30_000);
    let handler = Arc::get_mut(&mut handler).unwrap();
    handler.admission = Arc::clone(&admission);
    handler.provider_generation = generation;
    let before = harness.store.next_seq().unwrap();
    let outcome = handler
        .handle_provider_request(
            CancellationToken::new(),
            CallSurfaceKind::Tool,
            call_body("mutate"),
        )
        .await;
    match outcome {
        subc_client_rs::HandlerOutcome::ErrorWithDetail { code, detail, .. } => {
            assert_eq!(code, "fed_peer_away");
            assert_eq!(detail["machine"], "peer");
            assert!(detail["away_since_ms"].as_u64().is_some());
        }
        other => panic!("away call did not fail locally with detail: {other:?}"),
    }
    assert_eq!(harness.store.next_seq().unwrap(), before + 1);
    assert!(harness.store.send_log_unsettled().unwrap().is_empty());
    assert!(harness.no_call_for(Duration::from_millis(50)).await);
    let revoked = harness
        .store
        .roster_commit(
            harness.peer_public,
            RosterEntry::local(LocalTrust::Revoked, 0),
        )
        .unwrap();
    admission.publish_roster_downgrade(revoked.clone());
    restarted.invalidate_roster(revoked).await;
    assert!(restarted.provider_snapshot().is_empty());
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_none());
    harness.cleanup();
}

#[tokio::test]
async fn away_grace_retains_computers_reconnect_clears_and_phones_withdraw() {
    for computer in [true, false] {
        let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
        if computer {
            away_test_computer(&harness);
        } else {
            let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
            entry.device_class = Some(DeviceClass::Phone);
            assert!(harness.admission.publish_roster_entry(entry));
        }
        let (session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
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
        manager.link = Arc::clone(&link);
        manager.partition_dormant("test grace expiry").await;
        assert_eq!(link.provider_snapshot().len(), usize::from(computer));
        if computer {
            let generation = link.provider_snapshot()[0].1;
            assert!(harness.admission.away_error(generation, "peer").is_some());
            let (session_generation, _, _) = harness
                .admission
                .bind_session(harness.handle.clone(), &harness.negotiated, false)
                .unwrap();
            assert!(
                link.activate_session(session_generation, DEFAULT_MAX_IN_FLIGHT as usize)
                    .await
            );
            assert!(harness.admission.away_error(generation, "peer").is_none());
            assert!(harness.admission.handler_permit(generation).is_some());
        } else {
            assert!(harness
                .store
                .peer_catalog(harness.peer_public)
                .unwrap()
                .is_none());
        }
        link.teardown_providers().await;
        harness.cleanup();
    }
}

/// A session with a computer broke in a fault, so nothing has marked the computer
/// as away yet when its modules are kept as away.
#[tokio::test]
async fn away_time_is_the_same_in_health_the_answer_and_the_store() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let peer = harness.peer_public;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    harness.health.set_computer_for_peer(peer, "peer", true);
    harness
        .health
        .set_established_for_peer(peer, "peer", CarrierKind::Tcp, true);

    link.mark_catalog_away(peer).await;
    let since = harness.admission.computer_away_since_ms(None);
    assert!(since.is_some());
    tokio::time::sleep(Duration::from_millis(20)).await;
    harness.health.set_for_peer(peer, "peer", "dialing");
    assert_eq!(
        harness.health.peer_entry(peer).unwrap().away_since_ms,
        since
    );
    assert_eq!(
        harness
            .store
            .peer_catalog(peer)
            .unwrap()
            .map(|saved| saved.1),
        since
    );
    link.teardown_providers().await;
    harness.cleanup();
}

/// A full or busy disk when a computer goes away costs a line in the log, not the
/// connections of all other devices.
#[tokio::test]
async fn away_write_failure_leaves_the_process_running_and_is_made_up_for() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let peer = harness.peer_public;
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    harness.health.set_computer_for_peer(peer, "peer", true);
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_away_update BEFORE UPDATE ON peer_catalogs
             BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;
         CREATE TRIGGER fail_away_delete BEFORE DELETE ON peer_catalogs
             BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;",
    )
    .unwrap();

    link.mark_catalog_away(peer).await;
    assert!(!session.shared.shutdown.is_cancelled());
    let since = harness.admission.computer_away_since_ms(None);
    assert!(since.is_some(), "the time is kept in memory");
    link.forget_catalog().await;
    assert!(!session.shared.shutdown.is_cancelled());
    assert!(harness.store.peer_catalog(peer).unwrap().is_some());

    conn.execute_batch("DROP TRIGGER fail_away_update; DROP TRIGGER fail_away_delete;")
        .unwrap();
    drop(conn);
    link.mark_catalog_away(peer).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        harness
            .store
            .peer_catalog(peer)
            .unwrap()
            .map(|saved| saved.1),
        since
    );
    link.forget_catalog().await;
    assert!(harness.store.peer_catalog(peer).unwrap().is_none());
    link.teardown_providers().await;
    harness.cleanup();
}

/// The stored row of a connected computer changes, and its modules can't be stored
/// again. They stay in use, no other device loses its connection, and the next list is
/// stored.
#[tokio::test]
async fn a_module_list_that_cannot_be_stored_after_a_pairing_change_ends_no_connection() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let computer = away_test_computer(&harness);
    let peer = harness.peer_public;
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let session_generation = harness.admission.session_generation().unwrap();
    let body = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    link.process_catalog(session_generation, 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let live = link.provider_snapshot();
    assert_eq!(live.len(), 1);
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    conn.execute_batch(
        "DELETE FROM peer_catalogs;
         CREATE TRIGGER fail_catalog_insert BEFORE INSERT ON peer_catalogs
             BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;",
    )
    .unwrap();

    link.invalidate_roster(computer).await;
    assert!(!session.shared.shutdown.is_cancelled());
    assert_eq!(link.provider_snapshot(), live);
    assert!(harness.store.peer_catalog(peer).unwrap().is_none());

    conn.execute_batch("DROP TRIGGER fail_catalog_insert;")
        .unwrap();
    drop(conn);
    link.process_catalog(session_generation, 2, &body)
        .await
        .unwrap();
    assert_eq!(
        harness
            .store
            .peer_catalog(peer)
            .unwrap()
            .map(|saved| saved.0),
        Some(body)
    );
    link.wait_for_provider_reconcile_quiescence().await;
    link.teardown_providers().await;
    harness.cleanup();
}

#[test]
fn away_health_is_neutral_but_poison_closed_gates_and_faults_stay_loud() {
    let health = HealthState::default();
    let peer = DeviceKeypair::generate().unwrap().public();
    health.set_for_peer(peer, "computer", "dialing");
    health.set_computer_for_peer(peer, "computer", true);
    assert_eq!(health.status(), (false, false));
    assert_eq!(health.peer_snapshot(peer)["tunnel"], "away");
    assert!(health.peer_snapshot(peer)["away_since_ms"]
        .as_u64()
        .is_some());
    health.set_gate_closed_for_peer(
        peer,
        "computer",
        GateCloseReason::Other("store recovery pending".into()),
    );
    assert!(health.status().1);
    health.set_gate_open_for_peer(peer, "computer");
    health.set_gate_closed_for_peer(peer, "computer", GateCloseReason::poisoned_epoch());
    assert!(health.status().1);
    health.set_gate_open_for_peer(peer, "computer");
    health.set_poisoned_epoch_for_peer(peer, "computer", Some("poisoned".into()));
    assert!(health.status().1);
    health.set_established_for_peer(peer, "computer", CarrierKind::Tcp, true);
    assert!(health.peer_snapshot(peer)["away_since_ms"].is_null());
    health.set_poisoned_epoch_for_peer(peer, "computer", None);
    health.set_gate_open_for_peer(peer, "computer");
    assert_eq!(health.status(), (false, false));
    health.set_session_ended_for_peer(
        peer,
        "computer",
        &CloseReason::Violation {
            what: "bad frame".into(),
        },
    );
    health.set_for_peer(peer, "computer", "dialing");
    assert!(health.status().1, "retry must not hide a session fault");
    health.set_established_for_peer(peer, "computer", CarrierKind::Tcp, true);
    assert_eq!(health.status(), (false, false));
}

#[tokio::test]
async fn away_tracker_is_lru_bounded_and_excludes_non_agent_scopes() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    harness.admission.publish_roster_entry(entry);
    for index in 0..64 {
        harness.admission.track_machine_route(
            1,
            subc_client_rs::RouteHandle::detached(index as u16, 1),
            Some(&away_test_scope(index)),
        );
    }
    harness
        .admission
        .touch_machine_route(1, subc_client_rs::RouteHandle::detached(0, 1));
    let mut worker = away_test_scope(64);
    worker.kind = subc_protocol::scope::ScopeKind::Worker;
    harness.admission.track_machine_route(
        1,
        subc_client_rs::RouteHandle::detached(64, 1),
        Some(&worker),
    );
    let mut scopes = vec![];
    let mut ephemeral = away_test_scope(99);
    ephemeral.kind = subc_protocol::scope::ScopeKind::Ephemeral;
    scopes.push(ephemeral);
    let mut flow = away_test_scope(100);
    flow.attributes.flow_id = Some("flow".into());
    scopes.push(flow);
    let mut run = away_test_scope(101);
    run.attributes.run_id = Some("run".into());
    scopes.push(run);
    let unauthorized = away_test_scope(102).with_owner_authorized(false);
    scopes.push(unauthorized);
    for scope in scopes {
        harness.admission.track_machine_route(
            1,
            subc_client_rs::RouteHandle::detached(99, 1),
            Some(&scope),
        );
    }
    let tracked = harness.admission.machine_scopes.lock().unwrap();
    assert_eq!(tracked.scopes.len(), 64);
    assert!(tracked
        .scopes
        .iter()
        .any(|scope| scope.kind == subc_protocol::scope::ScopeKind::Worker));
    assert!(tracked
        .scopes
        .iter()
        .any(|scope| scope.scope_ref == "head-0"));
    assert!(!tracked
        .scopes
        .iter()
        .any(|scope| scope.scope_ref == "head-1"));
    for index in 99..103 {
        assert!(!tracked
            .scopes
            .iter()
            .any(|scope| scope.scope_ref == format!("head-{index}")));
    }
    drop(tracked);
    harness.cleanup();
}

struct AwayNoticeClient {
    posts: StdMutex<Vec<serde_json::Value>>,
    entered: Notify,
    release_post: StdMutex<Option<oneshot::Receiver<()>>>,
    returned: Notify,
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for AwayNoticeClient {
    async fn call_management_with_error(
        &self,
        module: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, crate::subc::LocalManagementCallError> {
        self.call_management(module, body, deadline)
            .await
            .map_err(|message| crate::subc::LocalManagementCallError {
                code: Some("scope_ended".into()),
                message,
                detail: None,
            })
    }

    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "prefrontal");
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        self.posts.lock().unwrap().push(value.clone());
        self.entered.notify_one();
        let release_post = self.release_post.lock().unwrap().take();
        if let Some(release_post) = release_post {
            release_post.await.unwrap();
        }
        self.returned.notify_one();
        if value["params"]["scope"]["scope_ref"] == "head-1" {
            return Err("module error scope_ended: scope ended".into());
        }
        Ok(serde_json::json!({"result":{"status":"posted"}})
            .to_string()
            .into_bytes())
    }
}

#[tokio::test]
async fn away_notices_use_live_scope_contract_replace_per_machine_and_drop_ended_epochs() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    harness.admission.publish_roster_entry(entry);
    let client = Arc::new(AwayNoticeClient {
        posts: StdMutex::default(),
        entered: Notify::new(),
        release_post: StdMutex::new(None),
        returned: Notify::new(),
    });
    let (_modules, registration) = watch::channel(None);
    for index in 0..2 {
        harness.admission.track_machine_route(
            1,
            subc_client_rs::RouteHandle::detached(index as u16, 1),
            Some(&away_test_scope(index)),
        );
    }
    harness.admission.spawn_machine_notice(
        client.clone(),
        registration.clone(),
        "fingerprint",
        "Studio".into(),
        "away",
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if client.posts.lock().unwrap().len() == 2
                && harness
                    .admission
                    .machine_scopes
                    .lock()
                    .unwrap()
                    .scopes
                    .len()
                    == 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    harness.admission.spawn_machine_notice(
        client.clone(),
        registration.clone(),
        "fingerprint",
        "Studio".into(),
        "back",
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        while client.posts.lock().unwrap().len() < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let posts = client.posts.lock().unwrap();
    assert_eq!(posts[0]["method"], "inbox.post");
    assert_eq!(
        posts[0]["params"]["scope"],
        serde_json::json!({"scope_ref":"head-0","epoch":1})
    );
    for post in posts.iter() {
        assert_eq!(post["params"]["notice"]["attention"], "ride");
        assert_eq!(
            post["params"]["notice"]["replace_key"],
            "callosum:machine:fingerprint"
        );
        assert!(post["params"].get("target_agent").is_none());
    }
    assert_eq!(
        posts[2]["params"]["notice"]["content"]["text"],
        "“Studio” is back."
    );
    drop(posts);
    harness.cleanup();
}

/// Agent Coordination while it can be busy. Keeps the text and the key of each post, and
/// whether it was taken.
#[derive(Default)]
struct BusyNoticeClient {
    busy: std::sync::atomic::AtomicBool,
    posts: StdMutex<Vec<(String, String, bool)>>,
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for BusyNoticeClient {
    async fn call_management(
        &self,
        _: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        let post: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let notice = &post["params"]["notice"];
        let taken = !self.busy.load(Ordering::SeqCst);
        self.posts.lock().unwrap().push((
            notice["content"]["text"].as_str().unwrap().into(),
            notice["idempotency_key"].as_str().unwrap().into(),
            taken,
        ));
        if taken {
            Ok(br#"{"result":{"status":"posted"}}"#.to_vec())
        } else {
            Err("not running".into())
        }
    }
}

impl BusyNoticeClient {
    /// Wait for this many posts, and return them.
    async fn posts(&self, count: usize) -> Vec<(String, String, bool)> {
        timeout(Duration::from_secs(20), async {
            loop {
                let posts = self.posts.lock().unwrap().clone();
                if posts.len() >= count {
                    return posts;
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("too few posts")
    }
}

/// An agent that was told "away" hears "back", also if Agent Coordination was restarting when
/// the computer came back.
#[tokio::test]
async fn an_agent_is_told_later_what_could_not_be_posted() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
    entry.device_class = Some(DeviceClass::Computer);
    harness.admission.publish_roster_entry(entry);
    harness.admission.track_machine_route(
        1,
        subc_client_rs::RouteHandle::detached(0, 1),
        Some(&away_test_scope(0)),
    );
    let client = Arc::new(BusyNoticeClient::default());
    let (modules, registration) = watch::channel(None);
    let happens = |change| {
        harness.admission.spawn_machine_notice(
            client.clone(),
            registration.clone(),
            "fingerprint",
            "Studio".into(),
            change,
        );
    };
    let appears =
        |state: &str| modules.send_replace(Some(serde_json::json!({"state": state}).into()));
    let back = "“Studio” is back.";

    happens("away");
    assert!(client.posts(1).await[0].2);
    client.busy.store(true, Ordering::SeqCst);
    happens("back");
    let failed = client.posts(2).await[1].clone();
    assert_eq!((failed.0.as_str(), failed.2), (back, false));
    client.busy.store(false, Ordering::SeqCst);
    appears("running");
    let told = client.posts(3).await[2].clone();
    assert_eq!(told, (failed.0, failed.1, true), "the same post again");

    // It goes and comes back before the first of the two could be told. Only the present
    // state is told, although "back" is also what the agent heard last.
    client.busy.store(true, Ordering::SeqCst);
    happens("away");
    assert!(!client.posts(4).await[3].2);
    client.busy.store(false, Ordering::SeqCst);
    happens("back");
    let posts = client.posts(5).await;
    assert_eq!((posts[4].0.as_str(), posts[4].2), (back, true));
    appears("restarted");
    sleep(Duration::from_millis(100)).await;
    assert_eq!(client.posts(5).await.len(), 5, "nothing is left to tell");
    harness.cleanup();
}

#[tokio::test(start_paused = true)]
async fn away_unpaired_notice_never_delays_provider_withdrawal() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "remote".into(),
        serde_json::json!({"type":"object"}),
    )]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert!(!link.provider_snapshot().is_empty());
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_some());
    harness.admission.track_machine_route(
        1,
        subc_client_rs::RouteHandle::detached(1, 1),
        Some(&away_test_scope(0)),
    );
    let (release_post, post_gate) = oneshot::channel();
    let client = Arc::new(AwayNoticeClient {
        posts: StdMutex::default(),
        entered: Notify::new(),
        release_post: StdMutex::new(Some(post_gate)),
        returned: Notify::new(),
    });
    harness
        .admission
        .machine_scopes
        .lock()
        .unwrap()
        .notice_client = Some(client.clone());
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
    manager.link = Arc::clone(&link);
    let revoked = harness
        .store
        .roster_commit(
            harness.peer_public,
            RosterEntry::local(LocalTrust::Revoked, 0),
        )
        .unwrap();
    harness.admission.publish_roster_downgrade(revoked.clone());
    tokio::time::timeout(
        Duration::from_secs(30),
        manager.apply_control(PeerControl::RosterChanged(revoked), &mut None, &mut None),
    )
    .await
    .expect("notice delivery held revocation");
    tokio::time::timeout(Duration::from_secs(30), client.entered.notified())
        .await
        .unwrap();
    assert!(link.provider_snapshot().is_empty());
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_none());
    assert!(
        !release_post.is_closed(),
        "notice post must remain blocked until withdrawal and catalog deletion finish"
    );
    assert_eq!(
        client.posts.lock().unwrap()[0]["params"]["notice"]["content"]["text"],
        "“peer” was unpaired from this computer."
    );
    release_post.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), client.returned.notified())
        .await
        .unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn away_class_a_catalog_violation_discards_stored_catalog_and_providers() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "remote".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let generation = harness.admission.session_generation().unwrap();
    link.process_catalog(generation, 1, &body).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_some());
    assert!(!link.provider_snapshot().is_empty());
    let oversized = provider_catalog_body(
        (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                provider_catalog_module(
                    format!("candidate-{index}"),
                    serde_json::json!({"type":"object"}),
                )
            })
            .collect(),
    );
    assert!(link
        .process_catalog(generation, 2, &oversized)
        .await
        .is_err());
    // Withdrawal is serialized with reconciliation, not with the session's BYE.
    timeout(Duration::from_secs(30), async {
        loop {
            if link.provider_snapshot().is_empty()
                && harness
                    .store
                    .peer_catalog(harness.peer_public)
                    .unwrap()
                    .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Class-A violation did not withdraw the computer catalog");
    assert!(link.provider_snapshot().is_empty());
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_none());
    harness.cleanup();
}

#[tokio::test]
async fn away_unusable_catalog_preserves_computer_snapshot_and_stored_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "incumbent".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let generation = harness.admission.session_generation().unwrap();
    link.process_catalog(generation, 1, &body).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let providers = link.provider_snapshot();
    for invalid in [b"{".as_slice(), b"null", b"{}"] {
        assert!(link.process_catalog(generation, 2, invalid).await.is_err());
        assert_eq!(link.provider_snapshot(), providers);
        assert_eq!(link.last_applied_generation(), Some(1));
        assert_eq!(
            harness
                .store
                .peer_catalog(harness.peer_public)
                .unwrap()
                .unwrap()
                .0,
            body
        );
    }
    link.teardown_providers().await;
    harness.cleanup();
}

#[tokio::test]
async fn away_invalid_stored_catalog_does_not_stop_the_connection_manager() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    assert!(harness
        .store
        .save_peer_catalog(
            harness.peer_public,
            entry.roster_version,
            b"{}",
            unix_now_ms(),
        )
        .unwrap());
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
    harness.admission.down("restart");
    let (accepted_tx, accepted_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let manager = ConnectionManager::new(PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&harness.admission),
        mutating_lane: Arc::clone(&harness.lane),
        accepted_rx,
        control_rx,
    });
    let link = Arc::clone(&manager.link);
    let task = tokio::spawn(manager.run());
    timeout(Duration::from_secs(30), async {
        loop {
            assert!(
                !session.shared.shutdown.is_cancelled(),
                "catalog restore stopped callosum"
            );
            if harness
                .store
                .peer_catalog(harness.peer_public)
                .unwrap()
                .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("invalid stored catalog was not discarded");
    assert!(!accepted_tx.is_closed());
    assert!(!task.is_finished());
    assert!(link.provider_snapshot().is_empty());
    assert!(harness.admission.lock_state().away_since_ms.is_none());
    session.shared.shutdown.cancel();
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    harness.cleanup();
}

#[tokio::test]
async fn away_class_a_catalog_byes_while_reconcile_worker_is_draining() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (session, events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    let generation = harness.admission.session_generation().unwrap();
    link.process_catalog(generation, 1, &body).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let (drain_entered_tx, drain_entered_rx) = oneshot::channel();
    let (drain_release_tx, drain_release_rx) = oneshot::channel();
    link.set_provider_drain_wait(drain_entered_tx, drain_release_rx);
    let session_task = tokio::spawn(session.run(events));
    let mut replacement = provider_reconcile_test_module_value();
    replacement["concurrency"] = serde_json::json!("stateless_parallel");
    harness
        .send_catalog(2, provider_catalog_body(vec![replacement]))
        .await;
    timeout(Duration::from_secs(30), drain_entered_rx)
        .await
        .unwrap()
        .unwrap();
    let oversized = provider_catalog_body(
        (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                provider_catalog_module(
                    format!("candidate-{index}"),
                    serde_json::json!({"type":"object"}),
                )
            })
            .collect(),
    );
    harness.send_catalog(3, oversized).await;
    loop {
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        if let FedHeader::Bye { code, .. } = frame.header {
            assert_eq!(code, "fed_protocol_violation");
            break;
        }
    }
    timeout(Duration::from_secs(30), session_task)
        .await
        .unwrap()
        .unwrap();
    harness.admission.down("test session closed");
    drain_release_tx.send(()).unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    timeout(Duration::from_secs(30), async {
        loop {
            if link.provider_snapshot().is_empty()
                && harness
                    .store
                    .peer_catalog(harness.peer_public)
                    .unwrap()
                    .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Class-A cleanup did not finish after the drain");
    harness.cleanup();
}

fn provider_reconcile_test_module_value() -> serde_json::Value {
    provider_catalog_module(
        "registration-race".into(),
        serde_json::json!({"type":"object"}),
    )
}

#[tokio::test]
async fn away_generic_protocol_violation_preserves_last_verified_computer_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    link.process_catalog(harness.admission.session_generation().unwrap(), 1, &body)
        .await
        .unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    let providers = link.provider_snapshot();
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
    manager.link = Arc::clone(&link);
    harness
        .health
        .set_for_peer(harness.peer_public, "peer", "closed:protocol_violation");
    assert_eq!(
        manager
            .after_session_close(
                &CloseReason::Violation {
                    what: "declared body_len over negotiated cap".into(),
                },
                CarrierKind::Tcp
            )
            .await,
        SessionCloseClass::Partition
    );
    assert_eq!(link.provider_snapshot(), providers);
    assert_eq!(
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .unwrap()
            .0,
        body
    );
    assert!(harness
        .admission
        .away_error(providers[0].1, "peer")
        .is_some());
    assert!(
        harness.health.status().1,
        "away retention must not hide a protocol fault"
    );
    link.teardown_providers().await;
    harness.cleanup();
}

/// A stored catalog is the last one the peer verified. A local provider
/// registration failure at startup says nothing about it, so restoration keeps
/// it and a later retry restores the away providers.
#[tokio::test]
async fn away_restore_keeps_the_stored_catalog_when_local_registration_fails() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let roster_version = entry.roster_version;
    let catalog = serde_json::json!({"modules":[
        {"module_id":"remote", "module_version":"1", "concurrency":"serial",
         "tools":[{"name":"shared", "execution_mode":"pure", "schema":{}}]}
    ]});
    let body = serde_json::to_vec(&catalog).unwrap();
    let stored = body;
    assert!(harness
        .store
        .save_peer_catalog(harness.peer_public, roster_version, &stored, 1234)
        .unwrap());
    let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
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
    let runtime = PeerRuntime {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        origin: PeerOrigin::StaticProfile,
        admission: Arc::clone(&admission),
        mutating_lane: Arc::new(Mutex::new(())),
        accepted_rx,
        control_rx,
    };
    let restarted = PeerLink::new(&runtime);
    // Without the fake spawner, registration needs the daemon connection file,
    // which this harness leaves missing: a local failure.
    let first = tokio::time::timeout(Duration::from_secs(30), restarted.restore_away_catalog())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .map(|saved| saved.0),
        Some(stored),
        "a local registration failure must not delete the peer's verified catalog"
    );
    assert_eq!(first, away::AwayRestore::RetryLater);
    restarted.enable_fake_provider_spawn();
    assert_eq!(
        restarted.restore_away_catalog().await.unwrap(),
        away::AwayRestore::Settled
    );
    let generation = restarted
        .provider_snapshot()
        .into_iter()
        .find(|(module, _)| module == "remote")
        .expect("the retry restores the stored providers")
        .1;
    assert!(
        admission.away_error(generation, "peer").is_some(),
        "the restored provider answers as away"
    );
    restarted.teardown_providers().await;
    harness.cleanup();
}

/// Every re-exported call asks whether its peer is away, and the answer is
/// almost always no. That answer must not wait on the health lock that every
/// health writer shares.
#[tokio::test]
async fn away_check_for_a_present_peer_does_not_take_the_health_lock() {
    let harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    let entry = away_test_computer(&harness);
    let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
        Arc::clone(&harness.store),
        harness.peer_public,
        Arc::clone(&harness.health),
        "peer".into(),
        DEFAULT_MAX_BODY_BYTES,
    );
    admission.publish_roster_entry(entry);
    // Any generation will do: the peer is not away whether or not it has a
    // live provider.
    let generation = 1;
    let (answered, answer) = std::sync::mpsc::channel();
    let health_writer = harness.health.peers.lock().unwrap();
    let asking = Arc::clone(&admission);
    let asker = std::thread::spawn(move || {
        answered
            .send(asking.away_error(generation, "peer").is_none())
            .unwrap();
    });
    let present = answer.recv_timeout(Duration::from_secs(30));
    drop(health_writer);
    asker.join().unwrap();
    assert_eq!(
        present,
        Ok(true),
        "a present peer's away check must answer while a health writer holds its lock"
    );
    harness.cleanup();
}

/// A computer's valid catalog that this computer fails to record is a local
/// fault, not the peer's: the session must stay up instead of answering with
/// a protocol-violation bye, and a later snapshot is accepted normally. The
/// peer sends its list only once, so its modules are used all the same.
#[tokio::test]
async fn away_catalog_store_failure_keeps_the_session_and_uses_the_modules() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (session, events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let session_task = tokio::spawn(session.run(events));
    let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    // Fail only the first snapshot's write, so the second shows whether the
    // session is still accepting snapshots.
    conn.execute_batch(
        "CREATE TRIGGER fail_catalog_insert BEFORE INSERT ON peer_catalogs
             WHEN CAST(NEW.catalog AS TEXT) LIKE '%unrecorded%'
             BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;
         CREATE TRIGGER fail_catalog_update BEFORE UPDATE ON peer_catalogs
             WHEN CAST(NEW.catalog AS TEXT) LIKE '%unrecorded%'
             BEGIN SELECT RAISE(ABORT,'disk unavailable'); END;",
    )
    .unwrap();
    drop(conn);
    harness
        .send_catalog(
            1,
            provider_catalog_body(vec![provider_catalog_module(
                "unrecorded".into(),
                serde_json::json!({"type":"object"}),
            )]),
        )
        .await;
    link.wait_for_provider_reconcile_attempts(1).await;
    assert!(
        link.provider_snapshot()
            .iter()
            .any(|(module, _)| module == "unrecorded"),
        "modules whose list could not be stored must still be registered"
    );
    assert_eq!(
        harness.store.peer_catalog(harness.peer_public).unwrap(),
        None,
        "the write of the first list must have failed"
    );
    // The session handles frames in order, so once the next snapshot is
    // stored the failed one has been handled.
    let recorded = provider_catalog_body(vec![provider_reconcile_test_module_value()]);
    harness.send_catalog(2, recorded.clone()).await;
    timeout(Duration::from_secs(30), async {
        loop {
            let stored = harness
                .store
                .peer_catalog(harness.peer_public)
                .unwrap()
                .map(|saved| saved.0);
            if stored.as_ref() == Some(&recorded) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the session stopped accepting snapshots after a local store failure");
    assert!(
        !session_task.is_finished(),
        "a local store failure must not close the session"
    );
    session_task.abort();
    link.teardown_providers().await;
    harness.cleanup();
}

/// Catalog generations are ordered per peer incarnation. A warm reconnect
/// from the same incarnation that sends an older generation must not replace
/// the stored snapshot, or a restart would restore the older surface; a new
/// incarnation starts a new baseline and any generation is accepted.
#[tokio::test]
async fn away_catalog_stale_generation_after_warm_reconnect_keeps_the_stored_catalog() {
    let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
    away_test_computer(&harness);
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let stored = |harness: &Harness| {
        harness
            .store
            .peer_catalog(harness.peer_public)
            .unwrap()
            .map(|saved| saved.0)
    };
    let newer = provider_catalog_body(vec![provider_catalog_module(
        "newer".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let older = provider_catalog_body(vec![provider_catalog_module(
        "older".into(),
        serde_json::json!({"type":"object"}),
    )]);
    let first = harness.admission.session_generation().unwrap();
    link.process_catalog(first, 100, &newer).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(stored(&harness), Some(newer.clone()));

    // A new session from the same incarnation sends an older generation.
    let (second, _, _) = harness
        .admission
        .bind_session(harness.handle.clone(), &harness.negotiated, false)
        .unwrap();
    link.process_catalog(second, 99, &older).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(
        stored(&harness),
        Some(newer.clone()),
        "a stale generation from the same incarnation replaced the stored catalog"
    );

    // A recreated peer store is a new incarnation and a new baseline.
    let mut recreated = harness.negotiated.clone();
    recreated.peer_incarnation = "0b9f3f5e-7c1a-4f4e-9d61-2f0c3a8e5b11".into();
    let (third, _, _) = harness
        .admission
        .bind_session(harness.handle.clone(), &recreated, false)
        .unwrap();
    link.process_catalog(third, 1, &older).await.unwrap();
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(stored(&harness), Some(older));
    link.teardown_providers().await;
    harness.cleanup();
}
