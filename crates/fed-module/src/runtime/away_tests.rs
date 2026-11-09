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
            module_id: "prefrontal-core".into(),
        },
        format!("head-{index}"),
        1,
        subc_protocol::scope::ScopeKind::Head,
    )
    .with_owner_authorized(true)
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
    health.set_established_for_peer(peer, "computer", CarrierKind::Tcp);
    assert!(health.peer_snapshot(peer)["away_since_ms"].is_null());
    health.set_poisoned_epoch_for_peer(peer, "computer", None);
    health.set_gate_open_for_peer(peer, "computer");
    assert_eq!(health.status(), (false, false));
    health.set_for_peer(peer, "computer", "closed:handshake_refused");
    health.set_for_peer(peer, "computer", "dialing");
    assert!(health.status().1, "retry must not hide a handshake fault");
    health.set_established_for_peer(peer, "computer", CarrierKind::Tcp);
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
            })
    }

    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        _: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "prefrontal-core");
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
    for index in 0..2 {
        harness.admission.track_machine_route(
            1,
            subc_client_rs::RouteHandle::detached(index as u16, 1),
            Some(&away_test_scope(index)),
        );
    }
    harness
        .admission
        .spawn_machine_notice(client.clone(), "fingerprint", "Studio".into(), "away");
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
    harness
        .admission
        .spawn_machine_notice(client.clone(), "fingerprint", "Studio".into(), "back");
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
    let oversized = vec![b' '; MAX_CATALOG_BODY_BYTES as usize + 1];
    assert!(link
        .process_catalog(generation, 2, &oversized)
        .await
        .is_err());
    assert!(link.provider_snapshot().is_empty());
    assert!(harness
        .store
        .peer_catalog(harness.peer_public)
        .unwrap()
        .is_none());
    harness.cleanup();
}
