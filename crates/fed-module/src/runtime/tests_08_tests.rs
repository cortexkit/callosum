
    #[cfg(test)]
    #[test]
    fn effect_status_answer_stamps_the_serving_store_epoch() {
        let dir = temp_dir("effect-status-ledger-epoch");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };

        let (header_json, body) = effect_status_answer(&store, "peer-status", &effect, 100);
        assert!(body.is_empty());
        assert!(matches!(
            parse_header(&header_json).unwrap(),
            FedHeader::EffectStatusResult { ledger_epoch, .. }
                if ledger_epoch == store.ledger_epoch()
        ));

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn effect_status_blocking_lookup_preserves_frames_and_releases_join_failure_permit() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let recorded = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 19) % 251) as u8)
            .collect::<Vec<_>>();
        harness
            .store
            .ledger_admit_typed(
                &harness.peer_fp,
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        harness
            .store
            .ledger_record(&harness.peer_fp, &recorded, "response", &body, false, 0)
            .unwrap();
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let limiter = Arc::clone(&session.effect_status_limiter);

        session.on_effect_status(recorded.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert_eq!(frame.body, body);
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Recorded,
                k: Some(CallFrameKind::Response),
                body_omitted: false,
                ledger_complete: true,
                ..
            } if effect == recorded
        ));
        timeout(Duration::from_secs(30), async {
            loop {
                if limiter.lock().await.outstanding == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("successful lookup must release its effect-status permit");

        session
            .test_effect_status_lookup_panics
            .store(true, Ordering::SeqCst);
        let failed = EffectRef {
            incarnation: recorded.incarnation.clone(),
            seq: 2,
        };
        session.on_effect_status(failed.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(frame.body.is_empty());
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Busy,
                body_omitted: false,
                ledger_complete: true,
                ..
            } if effect == failed
        ));
        timeout(Duration::from_secs(30), async {
            loop {
                if limiter.lock().await.outstanding == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a failed blocking lookup must release its effect-status permit");

        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    mod serving_effects_v2 {
        use super::*;
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/runtime/serving_effects_v2_tests.rs"
        ));
        serving_effects_v2_tests!();
    }
    #[cfg(test)]
    #[test]
    fn effect_status_limiter_busy_then_drops_over_rate_queries() {
        let mut limiter = EffectStatusLimiter::new();
        limiter.tokens = 0.0;
        limiter.last_refill = Instant::now();
        assert!(matches!(limiter.admit(1), EffectStatusAdmission::Busy));
        assert!(matches!(limiter.admit(1), EffectStatusAdmission::Drop));

        limiter.tokens = EFFECT_STATUS_RATE_BURST;
        limiter.rate_limited_once = false;
        limiter.outstanding = EFFECT_STATUS_CONCURRENT_LIMIT;
        assert!(matches!(limiter.admit(1), EffectStatusAdmission::Busy));
    }
    #[cfg(test)]
    #[tokio::test]
    async fn peer_link_handle_dispatch_swaps_live_session() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let handler = first.handler(true, 300_000);

        let first_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let first_frame = first.next_peer_call_frame(Duration::from_secs(30)).await;
        let (first_effect, _, _) = take_call(first_frame);
        assert!(
            second.no_call_for(Duration::from_millis(100)).await,
            "the second session must not receive traffic before the slot is swapped"
        );
        first_task.abort();
        let _ = first_task.await;
        first.outbound.lock().await.remove(&first_effect);

        first.link_handle.install(second.handle.clone());
        let second_task = tokio::spawn({
            let handler = Arc::clone(&handler);
            async move {
                handler
                    .handle_request(CancellationToken::new(), call_body("pure"))
                    .await
            }
        });
        let second_frame = second.next_peer_call_frame(Duration::from_secs(30)).await;
        let (second_effect, _, _) = take_call(second_frame);
        assert!(
            first.no_call_for(Duration::from_millis(100)).await,
            "the old session must not receive traffic after the slot is swapped"
        );
        second_task.abort();
        let _ = second_task.await;
        first.outbound.lock().await.remove(&second_effect);

        first.link_handle.clear();
        let outcome = handler
            .handle_request(CancellationToken::new(), call_body("pure"))
            .await;
        match outcome {
            subc_client_rs::HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "fed_partition");
                assert_eq!(message, "session to peer is down");
            }
            other => panic!("cleared peer-link slot must fail as a partition, got {other:?}"),
        }

        first.cleanup();
        second.cleanup();
    }
    #[cfg(test)]
    fn provider_reconcile_test_module() -> RemoteModule {
        RemoteModule {
            operation_delivery: Default::default(),
            module_id: "registration-race".to_string(),
            module_version: "1".to_string(),
            concurrency: Some(fed_core::catalog::WireConcurrency::Serial),
            tools: vec![fed_core::catalog::RemoteTool {
                name: "read".to_string(),
                description: None,
                execution_mode: WireExecutionMode::Pure,
                schema: serde_json::json!({"type": "object"}),
            }],
            management: None,
        }
    }
    #[cfg(test)]
    fn provider_catalog_body(modules: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "modules": modules })).unwrap()
    }
    #[cfg(test)]
    fn provider_catalog_module(module_id: String, schema: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "module_id": module_id,
            "module_version": "1",
            "concurrency": "serial",
            "tools": [{
                "name": "read",
                "execution_mode": "pure",
                "schema": schema,
            }],
        })
    }
    #[cfg(test)]
    fn sender_local_module(
        module_id: String,
        tool_names: Vec<String>,
        operation_names: Vec<String>,
    ) -> fed_core::catalog::LocalModule {
        fed_core::catalog::LocalModule {
            module_id,
            management_concurrency: fed_core::catalog::WireConcurrency::Serial,
            operation_payload: Default::default(),
            operation_delivery: Default::default(),
            module_version: "1".to_string(),
            concurrency: (!tool_names.is_empty())
                .then_some(fed_core::catalog::WireConcurrency::Serial),
            tools: tool_names
                .into_iter()
                .map(|name| fed_core::catalog::LocalTool {
                    name,
                    description: None,
                    execution_mode: WireExecutionMode::Pure,
                    schema: serde_json::json!({"type": "object"}),
                })
                .collect(),
            management: (!operation_names.is_empty()).then(|| {
                fed_core::catalog::ManagementSurface {
                    operations: operation_names
                        .into_iter()
                        .map(|name| fed_core::catalog::ManagementOp {
                            payload_max_bytes: None,
                            name,
                            kind: WireOpKind::Query,
                        })
                        .collect(),
                    config_schema: serde_json::json!({"type": "object"}),
                }
            }),
        }
    }
    #[cfg(test)]
    fn sender_local_catalog(
        generation: u64,
        modules: Vec<fed_core::catalog::LocalModule>,
    ) -> LocalCatalog {
        LocalCatalog {
            outbound_projection_revision: None,
            phone_declarations: Default::default(),
            operation_metadata: Default::default(),
            drain_offers: None,
            sharing: Default::default(),
            generation,
            modules,
        }
    }
    #[cfg(test)]
    fn catalog_frame(frame: FedFrame) -> (u64, serde_json::Value) {
        let generation = match frame.header {
            FedHeader::Catalog { generation } => generation,
            header => panic!("expected catalog frame, got {header:?}"),
        };
        let body = serde_json::from_slice(&frame.body).expect("catalog body is JSON");
        (generation, body)
    }
    /// A catalog body's modules without callosum's entry when that entry holds
    /// only the own-declared read and watch. Every verified phone- or
    /// simulator-class session is offered those two, whatever else it may use.
    #[cfg(test)]
    fn modules_without_own_declared(body: &serde_json::Value) -> serde_json::Value {
        let only_own_declared = |module: &serde_json::Value| {
            module["module_id"] == "callosum"
                && module["management"]["operations"]
                    .as_array()
                    .is_some_and(|operations| {
                        operations.iter().all(|operation| {
                            operation["name"]
                                .as_str()
                                .is_some_and(|name| name.starts_with("callosum.own_declared_operations_"))
                        })
                    })
        };
        serde_json::Value::Array(
            body["modules"]
                .as_array()
                .expect("catalog modules")
                .iter()
                .filter(|module| !only_own_declared(module))
                .cloned()
                .collect(),
        )
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_watch_visibility_follows_negotiated_subscribe() {
        for features in [
            vec![FEATURE_MGMT_V1],
            vec![FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1],
        ] {
            let exposure = [ExposeEntry::Operation {
                module: "quota".into(),
                operation: "usage.watch".into(),
            }];
            let mut module =
                sender_local_module("quota".into(), vec![], vec!["usage.watch".into()]);
            module.management_concurrency = fed_core::catalog::WireConcurrency::ModuleManaged;
            module
                .operation_delivery
                .insert("usage.watch".into(), "watch".into());
            let mut harness = Harness::new(&features).await;
            let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
            let (session, _events, _dispatch, _link) =
                harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
            session
                .send_snapshot(&sender_local_catalog(1, vec![module]), &mut None)
                .await;
            let (_, body) = catalog_frame(harness.next_peer_catalog_frame().await);
            if features.contains(&fed_core::session::FEATURE_SUBSCRIBE_V1) {
                assert_eq!(
                    body["modules"][0]["management"]["operations"][0]["delivery"],
                    "watch"
                );
            } else {
                assert_eq!(
                    body,
                    serde_json::json!({"modules": []}),
                    "watch catalog requires negotiated subscribe-v1"
                );
            }
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn subscribe_and_unsubscribe_frames_reach_the_subscription_relay() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        // The default test exposure names only the `remote` module.
        for header in [
            FedHeader::Subscribe {
                id: 1,
                module: "quota".into(),
                op: "usage.watch".into(),
            },
            FedHeader::Unsubscribe { id: 1 },
        ] {
            let state = session
                .on_frame(
                    FedFrame {
                        header,
                        body: br#"{"cursor":1}"#.to_vec(),
                    },
                    &forwarder,
                    &retention,
                    &mut incoming,
                )
                .await;
            assert!(matches!(state, PeerSessionState::Active));
        }
        let frame = harness.next_peer_catalog_frame().await;
        assert_eq!(
            frame.header,
            FedHeader::SubscriptionRefused {
                id: 1,
                code: "fed_unknown_module".into()
            }
        );
        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn watch_route_identity_keeps_the_call_harness_with_its_own_session() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let peer = session.peer();
        let calls = peer_bind_identity(
            peer,
            Arc::clone(&session.link.admission),
            Arc::clone(&session.release_build),
        )();
        let watches = watch_bind_identity(
            peer,
            Arc::clone(&session.link.admission),
            Arc::clone(&session.release_build),
        )();
        for identity in [&watches, &calls] {
            assert!(serde_json::to_value(identity).unwrap().get("project_root").is_none());
        }
        assert_eq!(watches.harness, calls.harness);
        assert!(watches.harness.starts_with("fed-"));
        assert_ne!(
            watches.session, calls.session,
            "held watches must not share the call route"
        );
        assert_eq!(
            watches.session,
            format!(
                "{}{}",
                calls.session,
                crate::subscription::WATCH_ROUTE_SESSION_SUFFIX
            )
        );
        drop(session);
        harness.cleanup();
    }
    // After the module accepts, the subscription's authority is rechecked
    // against the live peer admission. An org grant that withdraws the watch
    // while the module decides makes that recheck fail, so the subscription is
    // refused instead of opened.
    #[cfg(test)]
    #[tokio::test]
    async fn withdrawn_admission_authority_during_acceptance_refuses_not_exposed() {
        use crate::subscription::test_support::ScriptedRoutes;
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let exposure = [ExposeEntry::Operation {
            module: "quota".into(),
            operation: "usage.watch".into(),
        }];
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut module = sender_local_module("quota".into(), vec![], vec!["usage.watch".into()]);
        module
            .operation_delivery
            .insert("usage.watch".into(), "watch".into());
        module.management_concurrency = fed_core::catalog::WireConcurrency::ModuleManaged;
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(sender_local_catalog(1, vec![module])))));
        let routes = ScriptedRoutes::new();
        let accept = routes.hold();
        let relay = session_subscription_relay_with_routes(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &session.link.admission,
            session.admission_generation,
            routes.clone(),
        );
        relay
            .on_subscribe(
                3,
                "quota".into(),
                "usage.watch".into(),
                br#"{"cursor":1}"#.to_vec(),
            )
            .await;
        routes.wait_requests(1).await;
        assert!(harness
            .admission
            .set_org_grant_exposure(Some(Vec::new()), crate::store::ExposureProvenance::OrgGrant));
        accept.add_permits(1);
        let frame = harness.next_peer_catalog_frame().await;
        assert_eq!(
            frame.header,
            FedHeader::SubscriptionRefused {
                id: 3,
                code: "fed_not_exposed".into()
            }
        );
        assert!(routes.watch(0).unsubscribed());
        assert_eq!(
            session
                .shared
                .health
                .serving_subscriptions()
                .live(&harness.peer_fp),
            0
        );
        drop(relay);
        drop(session);
        harness.cleanup();
    }
    // Two sessions of one peer draw on the same process-wide limits, so the
    // second session cannot open past the peer's max_subscriptions.
    #[cfg(test)]
    #[tokio::test]
    async fn a_peers_sessions_share_its_subscription_limits() {
        use crate::subscription::test_support::ScriptedRoutes;
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let exposure = [ExposeEntry::Operation {
            module: "quota".into(),
            operation: "usage.watch".into(),
        }];
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut module = sender_local_module("quota".into(), vec![], vec!["usage.watch".into()]);
        module
            .operation_delivery
            .insert("usage.watch".into(), "watch".into());
        module.management_concurrency = fed_core::catalog::WireConcurrency::StatelessParallel;
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(sender_local_catalog(1, vec![module])))));
        let max = session.peer.max_subscriptions;
        let relays: Vec<_> = (0..2)
            .map(|_| {
                session_subscription_relay_with_routes(
                    &session.shared,
                    &session.peer,
                    &session.negotiated,
                    &session.handle,
                    &session.link.admission,
                    session.admission_generation,
                    ScriptedRoutes::new(),
                )
            })
            .collect();
        for id in 0..max {
            relays[0]
                .on_subscribe(id, "quota".into(), "usage.watch".into(), b"{}".to_vec())
                .await;
            assert_eq!(
                harness.next_peer_catalog_frame().await.header,
                FedHeader::Open { id }
            );
        }
        relays[1]
            .on_subscribe(0, "quota".into(), "usage.watch".into(), b"{}".to_vec())
            .await;
        assert_eq!(
            harness.next_peer_catalog_frame().await.header,
            FedHeader::SubscriptionRefused {
                id: 0,
                code: "fed_subscription_limit".into()
            }
        );
        drop(relays);
        drop(session);
        harness.cleanup();
    }
    /// A session that exposes the `quota` module's `usage.watch` and sends
    /// its subscriptions to a scripted module.
    #[cfg(test)]
    fn watch_session(
        harness: &mut Harness,
    ) -> (
        PeerSession,
        mpsc::Receiver<SessionEvent>,
        Arc<ConsumerDispatchShared>,
        Arc<crate::subscription::test_support::ScriptedRoutes>,
    ) {
        let exposure = [ExposeEntry::Operation {
            module: "quota".into(),
            operation: "usage.watch".into(),
        }];
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, events, dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut module = sender_local_module("quota".into(), vec![], vec!["usage.watch".into()]);
        module
            .operation_delivery
            .insert("usage.watch".into(), "watch".into());
        module.management_concurrency = fed_core::catalog::WireConcurrency::ModuleManaged;
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(sender_local_catalog(1, vec![module])))));
        let routes = crate::subscription::test_support::ScriptedRoutes::new();
        session.subscriptions = session_subscription_relay_with_routes(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &session.link.admission,
            session.admission_generation,
            routes.clone(),
        );
        (session, events, dispatch, routes)
    }
    /// The next frame about subscriptions, skipping keepalives and catalogs.
    #[cfg(test)]
    async fn next_subscription_frame(harness: &mut Harness) -> FedFrame {
        loop {
            let frame = harness.next_peer_catalog_frame().await;
            if !matches!(frame.header, FedHeader::Catalog { .. }) {
                return frame;
            }
        }
    }
    #[cfg(test)]
    async fn open_watch(harness: &mut Harness, session: &PeerSession, id: u64) {
        session
            .subscriptions
            .on_subscribe(id, "quota".into(), "usage.watch".into(), b"{}".to_vec())
            .await;
        assert_eq!(
            next_subscription_frame(harness).await.header,
            FedHeader::Open { id }
        );
    }

    #[tokio::test]
    async fn origin_watch_callosum_serves_a_leaf_without_a_serving_cap() {
        let features = &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1];
        let mut harness = Harness::new_with_phone_hello(
            features,
            false,
            PhoneHello::Leaf(params("leaf", INC_B, features, 60_000)),
        )
        .await;
        assert!(harness.negotiated.peer_supports_subscriptions());
        assert_eq!(harness.negotiated.peer_max_subscriptions, None);
        let (session, events, _, routes) = watch_session(&mut harness);
        let task = tokio::spawn(session.run(events));
        let subscribe = fed_core::frame::encode_frame(
            br#"{"type":"subscribe","id":1,"module":"quota","op":"usage.watch"}"#,
            b"{}",
        )
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(30),
            harness.peer_noise.send_all(&mut harness.peer_stream, &subscribe),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(next_subscription_frame(&mut harness).await.header, FedHeader::Open { id: 1 });
        routes.wait_requests(1).await;
        harness.handle.fence();
        tokio::time::timeout(Duration::from_secs(30), task).await.unwrap().unwrap();
        harness.cleanup();
    }
    /// Close a session with one open watch and return whether the module side
    /// was told that the connection was lost.
    #[cfg(test)]
    async fn watch_lost_when(peer_says_goodbye: bool) -> bool {
        use tokio::io::AsyncWriteExt;

        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, events, _dispatch, routes) = watch_session(&mut harness);
        let task = tokio::spawn(session.run(events));
        let mut frames = vec![fed_core::frame::encode_frame(
            br#"{"type":"subscribe","id":1,"module":"quota","op":"usage.watch"}"#,
            b"{}",
        )
        .unwrap()];
        if peer_says_goodbye {
            frames.push(
                fed_core::frame::encode_frame(br#"{"type":"bye","code":"fed_shutdown"}"#, b"")
                    .unwrap(),
            );
        }
        for (sent, frame) in frames.iter().enumerate() {
            if sent == 1 {
                routes.wait_requests(1).await;
                assert_eq!(
                    next_subscription_frame(&mut harness).await.header,
                    FedHeader::Open { id: 1 }
                );
            }
            harness
                .peer_noise
                .send_all(&mut harness.peer_stream, frame)
                .await
                .unwrap();
        }
        if !peer_says_goodbye {
            assert_eq!(
                next_subscription_frame(&mut harness).await.header,
                FedHeader::Open { id: 1 }
            );
            harness.peer_stream.shutdown().await.unwrap();
        }
        let reason = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            matches!(reason, CloseReason::PeerBye { .. }),
            peer_says_goodbye,
            "{reason:?}"
        );
        assert!(routes.watch(0).unsubscribed());
        let lost = routes.watch(0).session_lost();
        harness.cleanup();
        lost
    }

    #[tokio::test]
    async fn a_watch_learns_that_its_connection_was_lost() {
        assert!(watch_lost_when(false).await);
        assert!(!watch_lost_when(true).await);
        for (reason, lost) in [
            (CloseReason::Stale, true),
            (CloseReason::TransportClosed { code: None }, true),
            (CloseReason::LocalOverload { queue: "events" }, false),
            (CloseReason::Violation { what: "test".into() }, false),
            (CloseReason::LocalBye { code: "fed_shutdown".into() }, false),
            (CloseReason::LocalClose { code: "fed_admission_fenced".into() }, false),
        ] {
            assert_eq!(connection_lost(&reason), lost, "{reason:?}");
        }
    }

    #[cfg(test)]
    fn subscription_rows(harness: &Harness, id: u64) -> Vec<(String, Option<String>)> {
        let conn = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
        let mut statement = conn
            .prepare(
                "SELECT decision, outcome FROM fed_audit
                 WHERE peer_fingerprint = ?1 AND seq = ?2 ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map(rusqlite::params![harness.peer_fp, id as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }
    #[cfg(test)]
    fn end_frame(id: u64, reason: &str) -> FedHeader {
        FedHeader::End {
            id,
            reason: reason.to_string(),
        }
    }
    // A live profile reload that removes the watch from the peer's exposure
    // ends its subscription `not_exposed`, through the peer admission's
    // authority-change notification.
    #[cfg(test)]
    #[tokio::test]
    async fn profile_reload_ends_a_withdrawn_subscription_not_exposed() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, _events, _dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let mut candidate = runtime.shared.profile.clone();
        candidate.peers[0].expose = vec![ExposeEntry::Operation {
            module: "quota".into(),
            operation: "usage.get".into(),
        }];
        assert_eq!(runtime.apply(&candidate), Ok(()));
        assert_eq!(
            next_subscription_frame(&mut harness).await.header,
            end_frame(1, crate::subscription::END_NOT_EXPOSED)
        );
        assert!(routes.watch(0).unsubscribed());
        runtime.shared.shutdown.cancel();
        drop(session);
        harness.cleanup();
    }
    // An org-grant reconcile that narrows the peer's exposure away from the
    // watch ends its subscription `not_exposed`.
    #[cfg(test)]
    #[tokio::test]
    async fn org_grant_reconcile_ends_a_withdrawn_subscription_not_exposed() {
        let mut harness = Harness::new_with_exposure_context(
            &[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1],
            true,
        )
        .await;
        let (session, _events, _dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        harness
            .admission
            .reconcile_exposure(MemberExposureClaims::from_claim(Some(Vec::new()), true))
            .await;
        assert_eq!(
            harness
                .admission
                .authority_snapshot()
                .org_grant_exposure
                .as_deref(),
            Some(&[][..]),
            "the reconcile published an empty grant"
        );
        assert_eq!(
            next_subscription_frame(&mut harness).await.header,
            end_frame(1, crate::subscription::END_NOT_EXPOSED)
        );
        assert!(routes.watch(0).unsubscribed());
        harness.admission.cancel_exposure_retry_for_test();
        drop(session);
        harness.cleanup();
    }
    // A soft membership downgrade closes the gate but keeps the session, so
    // its subscriptions end `revoked` on the wire.
    #[cfg(test)]
    #[tokio::test]
    async fn soft_membership_downgrade_ends_subscriptions_revoked() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, _events, _dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        assert!(harness.admission.publish_roster_downgrade(RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Suspended),
            ..RosterEntry::local(LocalTrust::Verified, 1)
        }));
        assert!(harness.admission.soft_membership_refused());
        assert_eq!(
            next_subscription_frame(&mut harness).await.header,
            end_frame(1, crate::subscription::END_REVOKED)
        );
        assert!(routes.watch(0).unsubscribed());
        drop(session);
        harness.cleanup();
    }
    // RekeyDue ends every subscription `rotating` before the rotation is
    // told to start: the notice to the connection manager waits behind the
    // ends, so the rotation drain never waits on a subscription.
    #[cfg(test)]
    #[tokio::test]
    async fn rekey_due_ends_subscriptions_rotating_before_the_rotation_starts() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, _events, dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        open_watch(&mut harness, &session, 2).await;
        let (session, forwarder, retention, mut incoming) = serving_parts(session, dispatch);
        // The notice channel is full, so the rekey notice cannot be handed
        // over until the test reads it. Both `end {rotating}` frames must
        // reach the peer before that read.
        let (notice_tx, mut notice_rx) = mpsc::channel(1);
        notice_tx
            .send(SessionNotice::RekeyDue(tokio::time::Instant::now()))
            .await
            .unwrap();
        let handled = tokio::spawn(async move {
            let mut state = PeerSessionState::Active;
            let reason = session
                .handle_session_event(
                    Some(SessionEvent::RekeyDue {
                        triggered_at: tokio::time::Instant::now(),
                    }),
                    &forwarder,
                    &retention,
                    &mut incoming,
                    &mut state,
                    Some(&notice_tx),
                )
                .await;
            forwarder.shutdown();
            (reason, session)
        });
        for id in 1..=2 {
            assert_eq!(
                next_subscription_frame(&mut harness).await.header,
                end_frame(id, crate::subscription::END_ROTATING)
            );
            assert!(routes.watch(id as usize - 1).unsubscribed());
        }
        assert!(
            !handled.is_finished(),
            "the rekey notice was handed over before the subscriptions ended"
        );
        assert!(matches!(
            notice_rx.recv().await,
            Some(SessionNotice::RekeyDue(_))
        ));
        assert!(matches!(
            notice_rx.recv().await,
            Some(SessionNotice::RekeyDue(_))
        ));
        let (reason, session) = handled.await.unwrap();
        assert!(reason.is_none());
        drop(session);
        harness.cleanup();
    }
    // A tombstone tears the session down without a terminal: the session's
    // subscriptions get no `end`, but their module sides are released and
    // each gets a `session_closed` row when the session closes.
    #[cfg(test)]
    #[tokio::test]
    async fn tombstone_closes_subscriptions_without_frames() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, events, _dispatch, routes) = watch_session(&mut harness);
        let relay = Arc::clone(&session.subscriptions);
        let running = tokio::spawn(session.run(events));
        relay
            .on_subscribe(1, "quota".into(), "usage.watch".into(), b"{}".to_vec())
            .await;
        assert_eq!(
            next_subscription_frame(&mut harness).await.header,
            FedHeader::Open { id: 1 }
        );
        harness.admission.publish_tombstone();
        tokio::time::timeout(Duration::from_secs(30), running)
            .await
            .expect("the session loop ends on a tombstone")
            .unwrap();
        assert!(routes.watch(0).unsubscribed());
        assert_eq!(
            subscription_rows(&harness, 1).last(),
            Some(&(
                "subscription_ended".to_string(),
                Some(crate::subscription::END_SESSION_CLOSED.to_string())
            ))
        );
        // Every byte the session wrote has arrived; none of it is an `end`.
        loop {
            let mut plaintext = Vec::new();
            let received = futures_util::FutureExt::now_or_never(harness.peer_records.recv_chunk(
                &mut harness.peer_noise,
                &mut harness.peer_stream,
                &mut plaintext,
            ));
            let Some(Ok(_)) = received else {
                break;
            };
            harness
                .peer_pending
                .extend(harness.peer_assembler.feed(&plaintext).unwrap());
        }
        assert!(
            !harness
                .peer_pending
                .iter()
                .any(|frame| matches!(frame.header, FedHeader::End { .. })),
            "a closed session wrote an end"
        );
        drop(relay);
        harness.cleanup();
    }
    /// The peer's `subscriptions_live` gauge in the health snapshot.
    #[cfg(test)]
    fn health_subscriptions_live(shared: &Shared) -> Option<u64> {
        shared.health.snapshot()["peers"]["peer"]["subscriptions_live"].as_u64()
    }
    /// Every frame the phone receives up to and including the `bye` with
    /// `code`. A closing session writes nothing after its `bye`.
    #[cfg(test)]
    async fn frames_until_bye(harness: &mut Harness, code: &str) -> Vec<FedFrame> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut frames = Vec::new();
        loop {
            let frame = harness
                .next_peer_frame(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            let bye = matches!(&frame.header, FedHeader::Bye { code: sent, .. } if sent == code);
            frames.push(frame);
            if bye {
                return frames;
            }
        }
    }
    /// Apply a profile reload made by `edit` while the peer's running session
    /// holds two live subscriptions, the way a profile edit reaches a running
    /// daemon: `RendezvousRuntime::apply` on a blocking thread, with the
    /// session owned by its connection manager. The reload must close that
    /// session with every subscription released on the module side, its
    /// slot and health count given back, and a `session_closed` row written,
    /// and the phone must receive no `end`. `after_reload` then inspects the
    /// runtime's peer map once the reload has returned.
    #[cfg(test)]
    async fn profile_reload_closes_subscriptions_without_frames(
        edit: impl FnOnce(&mut Profile) + Send + 'static,
        after_reload: impl FnOnce(&RendezvousRuntime, PublicKey),
    ) {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, events, _dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        open_watch(&mut harness, &session, 2).await;
        let relay = Arc::clone(&session.subscriptions);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let limits = Arc::clone(shared.health.serving_subscriptions());
        assert_eq!(limits.live(&harness.peer_fp), 2);
        assert_eq!(health_subscriptions_live(&shared), Some(2));
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (mut manager, mut active) = snapshot_manager_for_test(
            PeerRuntime {
                shared: Arc::clone(&shared),
                peer: Arc::clone(&peer),
                origin: PeerOrigin::StaticProfile,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        // The manager applies the withdrawal but holds back the reload's
        // acknowledgement until the checks below have run. Once acknowledged,
        // the reload retires the peer, which removes its health row.
        let mut manager_task = tokio::spawn(async move {
            let reload_ack = match manager.runtime.control_rx.recv().await {
                Some(PeerControl::ProfileWithdrawn(reload_ack)) => reload_ack,
                other => panic!("expected a profile withdrawal, got {other:?}"),
            };
            let (applied, acknowledged) = oneshot::channel();
            manager
                .apply_control(
                    PeerControl::ProfileWithdrawn(applied),
                    &mut active,
                    &mut None,
                )
                .await;
            acknowledged
                .await
                .expect("the manager acknowledges a profile withdrawal");
            (active.is_none(), reload_ack)
        });
        let mut candidate = shared.profile.clone();
        edit(&mut candidate);
        let applier = runtime.clone();
        let mut reload = tokio::task::spawn_blocking(move || applier.apply(&candidate));
        let (closed, reload_ack) = tokio::select! {
            withdrawn = &mut manager_task => withdrawn.unwrap(),
            applied = &mut reload => {
                panic!("the reload returned {applied:?} without withdrawing the old key's session")
            }
            () = tokio::time::sleep(Duration::from_secs(30)) => {
                panic!("the reload did not withdraw the old key's session")
            }
        };
        assert!(closed, "the withdrawal ended the old key's session");
        for (index, id) in [1, 2].into_iter().enumerate() {
            assert!(
                routes.watch(index).unsubscribed(),
                "subscription {id} kept its module side"
            );
            let ended: Vec<_> = subscription_rows(&harness, id)
                .into_iter()
                .filter(|(decision, _)| decision == "subscription_ended")
                .collect();
            assert_eq!(
                ended,
                vec![(
                    "subscription_ended".to_string(),
                    Some(crate::subscription::END_SESSION_CLOSED.to_string())
                )],
                "subscription {id} needs exactly one session_closed row"
            );
        }
        assert_eq!(limits.live(&harness.peer_fp), 0);
        assert_eq!(health_subscriptions_live(&shared), Some(0));
        let frames = frames_until_bye(&mut harness, SNAPSHOT_ABSENT_BYE).await;
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame.header, FedHeader::End { .. })),
            "the withdrawn session wrote an end: {:?}",
            frames.iter().map(|frame| &frame.header).collect::<Vec<_>>()
        );
        reload_ack.send(()).unwrap();
        let applied = timeout(Duration::from_secs(30), reload)
            .await
            .expect("the reload returns once the withdrawal is acknowledged")
            .unwrap();
        assert_eq!(applied, Ok(()));
        after_reload(&runtime, peer.public_key);
        shared.shutdown.cancel();
        drop(relay);
        harness.cleanup();
    }
    // A reload that changes the peer's pinned key revokes the old key at
    // once: its session closes, and its subscriptions are released on the
    // module side and recorded `session_closed` without any `end`.
    #[cfg(test)]
    #[tokio::test]
    async fn pinned_key_change_closes_subscriptions_without_frames() {
        let replacement = DeviceKeypair::generate().unwrap().public();
        profile_reload_closes_subscriptions_without_frames(
            move |profile| profile.peers[0].public_key = replacement,
            move |runtime, old_key| {
                let peers = runtime.peers.lock().unwrap();
                assert!(!peers.contains_key(&old_key), "the old key was retired");
                assert!(
                    peers.contains_key(&replacement),
                    "the new key runs as the peer"
                );
            },
        )
        .await;
    }
    // A reload that removes the peer from the profile closes its session the
    // same way: subscriptions released and recorded `session_closed`, no
    // `end` on the wire.
    #[cfg(test)]
    #[tokio::test]
    async fn peer_removal_closes_subscriptions_without_frames() {
        profile_reload_closes_subscriptions_without_frames(
            |profile| profile.peers.clear(),
            |runtime, old_key| {
                assert!(
                    runtime.peers.lock().unwrap().is_empty(),
                    "the removed peer {} was retired",
                    old_key.fingerprint()
                );
            },
        )
        .await;
    }
    // The relay's authority watcher wakes on the admission gate's `changed`
    // as well as on `catalog_authority_changed`. The gate also wakes for
    // every dispatch guard, so a gate wake counts only when membership
    // refusal flipped: a guard's release ends nothing, while a local soft
    // membership downgrade, which is announced on the gate alone, ends every
    // subscription `revoked`.
    #[cfg(test)]
    #[tokio::test]
    async fn gate_wake_ends_subscriptions_only_when_membership_refusal_flips() {
        let mut harness =
            Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
        let (session, _events, _dispatch, routes) = watch_session(&mut harness);
        open_watch(&mut harness, &session, 1).await;
        open_watch(&mut harness, &session, 2).await;
        let limits = Arc::clone(session.shared.health.serving_subscriptions());
        let admission = Arc::clone(&harness.admission);
        let decisions = |harness: &Harness, id: u64| -> Vec<String> {
            subscription_rows(harness, id)
                .into_iter()
                .map(|(decision, _)| decision)
                .collect()
        };

        // A dispatch guard's release wakes the gate and leaves membership as
        // it was.
        let gate = admission.changed.notified();
        tokio::pin!(gate);
        gate.as_mut().enable();
        let authority = admission.catalog_authority_changed.notified();
        tokio::pin!(authority);
        authority.as_mut().enable();
        let guard = admission
            .final_start(
                session.peer(),
                CallSurfaceKind::Management,
                "quota",
                "usage.watch",
                &admission.authority_snapshot(),
            )
            .expect("the exposed watch admits a dispatch");
        drop(guard);
        assert!(
            futures_util::FutureExt::now_or_never(gate.as_mut()).is_some(),
            "releasing the guard wakes the gate"
        );
        assert!(
            futures_util::FutureExt::now_or_never(authority.as_mut()).is_none(),
            "releasing the guard is not an authority change"
        );
        assert!(!admission.membership_refused());
        // Let the watcher act on the wake before looking.
        tokio::task::yield_now().await;
        for (index, id) in [1, 2].into_iter().enumerate() {
            assert!(
                !routes.watch(index).unsubscribed(),
                "a gate wake without a membership flip ended subscription {id}"
            );
            assert_eq!(decisions(&harness, id), vec!["subscription_opened"]);
        }
        assert_eq!(limits.live(&harness.peer_fp), 2);

        // A local soft downgrade flips membership refusal through the gate
        // alone.
        let authority = admission.catalog_authority_changed.notified();
        tokio::pin!(authority);
        authority.as_mut().enable();
        latch_test_local_membership(&harness, false);
        assert!(admission.membership_refused());
        assert!(
            futures_util::FutureExt::now_or_never(authority.as_mut()).is_none(),
            "a local membership downgrade is announced on the gate only"
        );
        // Anything the guard's wake had written would arrive first.
        for id in [1, 2] {
            assert_eq!(
                next_subscription_frame(&mut harness).await.header,
                end_frame(id, crate::subscription::END_REVOKED)
            );
        }
        for (index, id) in [1, 2].into_iter().enumerate() {
            assert!(routes.watch(index).unsubscribed());
            assert_eq!(
                subscription_rows(&harness, id),
                vec![
                    ("subscription_opened".to_string(), None),
                    (
                        "subscription_ended".to_string(),
                        Some(crate::subscription::END_REVOKED.to_string())
                    ),
                ]
            );
        }
        assert_eq!(limits.live(&harness.peer_fp), 0);
        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_suppresses_module_cap() {
        let modules: Vec<_> = (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                sender_local_module(
                    format!("module-{index}"),
                    vec!["tool".to_string()],
                    Vec::new(),
                )
            })
            .collect();
        let exposure: Vec<_> = modules
            .iter()
            .map(|module| ExposeEntry::Tool {
                module: module.module_id.clone(),
                tool: "tool".to_string(),
            })
            .collect();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut last_sent = None;
        session
            .send_snapshot(&sender_local_catalog(1, modules), &mut last_sent)
            .await;

        let (generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let next_generation = session.shared.store.next_catalog_generation().unwrap();
        assert!(
            next_generation > generation,
            "suppression must mint a fresh generation"
        );
        assert_eq!(body["modules"].as_array().unwrap().len(), 0);
        let reason = session.shared.health.snapshot()["peers"]["peer"]["catalog_refusal_reason"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(reason.contains("modules_per_peer"), "reason was {reason}");
        assert!(reason.contains("observed=65"), "reason was {reason}");
        assert!(reason.contains("limit=64"), "reason was {reason}");
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_suppresses_tools_per_module_cap() {
        let tool_names: Vec<_> = (0..=crate::reexport::CLASS_A_TOOLS_PER_MODULE)
            .map(|index| format!("tool-{index}"))
            .collect();
        let exposure: Vec<_> = tool_names
            .iter()
            .map(|tool| ExposeEntry::Tool {
                module: "remote".to_string(),
                tool: tool.clone(),
            })
            .collect();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut last_sent = None;
        session
            .send_snapshot(
                &sender_local_catalog(
                    1,
                    vec![sender_local_module(
                        "remote".to_string(),
                        tool_names,
                        Vec::new(),
                    )],
                ),
                &mut last_sent,
            )
            .await;

        let (generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let next_generation = session.shared.store.next_catalog_generation().unwrap();
        assert!(next_generation > generation);
        assert_eq!(body["modules"].as_array().unwrap().len(), 0);
        let reason = session.shared.health.snapshot()["peers"]["peer"]["catalog_refusal_reason"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(reason.contains("tools_per_module"), "reason was {reason}");
        assert!(reason.contains("observed=257"), "reason was {reason}");
        assert!(reason.contains("limit=256"), "reason was {reason}");
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_suppresses_operations_per_module_cap() {
        let operation_names: Vec<_> = (0..=crate::reexport::CLASS_A_OPERATIONS_PER_MODULE)
            .map(|index| format!("operation-{index}"))
            .collect();
        let exposure: Vec<_> = operation_names
            .iter()
            .map(|operation| ExposeEntry::Operation {
                module: "remote".to_string(),
                operation: operation.clone(),
            })
            .collect();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_MGMT_V1]).await;
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut last_sent = None;
        session
            .send_snapshot(
                &sender_local_catalog(
                    1,
                    vec![sender_local_module(
                        "remote".to_string(),
                        Vec::new(),
                        operation_names,
                    )],
                ),
                &mut last_sent,
            )
            .await;

        let (generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let next_generation = session.shared.store.next_catalog_generation().unwrap();
        assert!(next_generation > generation);
        assert_eq!(body["modules"].as_array().unwrap().len(), 0);
        let reason = session.shared.health.snapshot()["peers"]["peer"]["catalog_refusal_reason"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            reason.contains("operations_per_module"),
            "reason was {reason}"
        );
        assert!(reason.contains("observed=257"), "reason was {reason}");
        assert!(reason.contains("limit=256"), "reason was {reason}");
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_resumes_with_a_fresh_full_snapshot_after_suppression() {
        let modules: Vec<_> = (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                sender_local_module(
                    format!("module-{index}"),
                    vec!["tool".to_string()],
                    Vec::new(),
                )
            })
            .collect();
        let exposure: Vec<_> = modules
            .iter()
            .map(|module| ExposeEntry::Tool {
                module: module.module_id.clone(),
                tool: "tool".to_string(),
            })
            .collect();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        link.enable_fake_provider_spawn();
        let mut last_sent = None;
        session
            .send_snapshot(&sender_local_catalog(1, modules), &mut last_sent)
            .await;
        let (empty_generation, empty_body) = catalog_frame(harness.next_peer_catalog_frame().await);
        let empty_body_bytes = serde_json::to_vec(&empty_body).unwrap();
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            empty_generation,
            &empty_body_bytes,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        // Distinct daemon catalogs always have distinct generations; this
        // transition must therefore use a new generation rather than fabricate
        // an unreachable same-generation content change.
        let under_cap = sender_local_catalog(
            2,
            vec![sender_local_module(
                "module-0".to_string(),
                vec!["tool".to_string()],
                Vec::new(),
            )],
        );
        session.send_snapshot(&under_cap, &mut last_sent).await;
        let (full_generation, full_body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert!(full_generation > empty_generation);
        assert_eq!(full_body["modules"].as_array().unwrap().len(), 1);
        assert_eq!(full_body["modules"][0]["module_id"], "module-0");
        let full_body_bytes = serde_json::to_vec(&full_body).unwrap();
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            full_generation,
            &full_body_bytes,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(full_generation));
            assert!(providers.providers.contains_key("module-0"));
        });
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_under_cap_is_transmitted_unchanged() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let mut last_sent = None;
        session
            .send_snapshot(
                &sender_local_catalog(
                    1,
                    vec![sender_local_module(
                        "remote".to_string(),
                        vec!["mutate".to_string()],
                        Vec::new(),
                    )],
                ),
                &mut last_sent,
            )
            .await;

        let (_generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(body["modules"].as_array().unwrap().len(), 1);
        assert_eq!(body["modules"][0]["module_id"], "remote");
        assert_eq!(body["modules"][0]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(body["modules"][0]["tools"][0]["name"], "mutate");
        assert!(
            session.shared.health.snapshot()["peers"]["peer"]["catalog_refusal_reason"].is_null()
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_skips_rebuild_when_dedup_key_is_unchanged() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let catalog = sender_local_catalog(
            1,
            vec![sender_local_module(
                "remote".to_string(),
                vec!["mutate".to_string()],
                Vec::new(),
            )],
        );
        let mut last_sent = None;

        session.send_snapshot(&catalog, &mut last_sent).await;
        let _ = harness.next_peer_frame(Duration::from_secs(30)).await;
        session.send_snapshot(&catalog, &mut last_sent).await;

        assert_eq!(
            session.snapshot_build_attempts.load(Ordering::Relaxed),
            1,
            "a repeated dedup key must skip snapshot construction"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_changed_key_rebuilds_and_sends() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let mut modules = vec![sender_local_module(
            "remote".to_string(),
            vec!["mutate".to_string()],
            Vec::new(),
        )];
        let mut last_sent = None;

        session
            .send_snapshot(&sender_local_catalog(1, modules.clone()), &mut last_sent)
            .await;
        let (first_generation, _) = catalog_frame(harness.next_peer_catalog_frame().await);
        modules[0].module_version = "2".into();
        session
            .send_snapshot(&sender_local_catalog(2, modules), &mut last_sent)
            .await;
        let (second_generation, _) = catalog_frame(harness.next_peer_catalog_frame().await);

        assert_eq!(session.snapshot_build_attempts.load(Ordering::Relaxed), 2);
        assert!(second_generation > first_generation);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn round_18_daemon_only_catalog_generation_does_not_send_a_snapshot() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _, _) = harness.peer_session(None, None);
        let mut modules = vec![sender_local_module(
            "remote".into(), vec!["mutate".into()], Vec::new(),
        )];
        let mut last_sent = None;
        let catalog = || session.shared.catalog_tx.borrow().as_ref().unwrap().as_ref().unwrap().clone();
        publish_catalog_if_changed(&session.shared, sender_local_catalog(1, modules.clone()))
            .await.unwrap();
        session.send_snapshot(&catalog(), &mut last_sent).await;
        let (first, _) = catalog_frame(harness.next_peer_catalog_frame().await);

        publish_catalog_if_changed(&session.shared, sender_local_catalog(2, modules.clone()))
            .await.unwrap();
        assert_eq!(catalog().generation, 2, "the local readers still see the daemon change");
        session.send_snapshot(&catalog(), &mut last_sent).await;
        assert_eq!(session.snapshot_send_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(session.snapshot_build_attempts.load(Ordering::Relaxed), 1);

        modules.push(sender_local_module("not-exposed".into(), vec!["read".into()], Vec::new()));
        publish_catalog_if_changed(&session.shared, sender_local_catalog(3, modules.clone()))
            .await.unwrap();
        session.send_snapshot(&catalog(), &mut last_sent).await;
        assert_eq!(session.snapshot_send_attempts.load(Ordering::Relaxed), 1);

        modules[0].module_version = "2".into();
        publish_catalog_if_changed(&session.shared, sender_local_catalog(4, modules))
            .await.unwrap();
        session.send_snapshot(&catalog(), &mut last_sent).await;
        let (second, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(second, first + 1);
        assert_eq!(body["modules"][0]["module_version"], "2");
        harness.cleanup();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn sender_catalog_suppression_logs_only_enter_and_leave_edges() {
        let modules: Vec<_> = (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                sender_local_module(
                    format!("module-{index}"),
                    vec!["tool".to_string()],
                    Vec::new(),
                )
            })
            .collect();
        let exposure: Vec<_> = modules
            .iter()
            .map(|module| ExposeEntry::Tool {
                module: module.module_id.clone(),
                tool: "tool".to_string(),
            })
            .collect();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, _dispatch, _link) =
            harness.peer_session_with_catalog_and_exposure(None, None, &exposure, catalog);
        let mut last_sent = None;
        let over_cap = sender_local_catalog(1, modules);
        session.send_snapshot(&over_cap, &mut last_sent).await;
        let _ = harness.next_peer_frame(Duration::from_secs(30)).await;
        session.send_snapshot(&over_cap, &mut last_sent).await;
        assert_eq!(
            session.shared.health.sender_catalog_suppression_log_count(),
            1
        );

        // Distinct daemon catalogs always have distinct generations; this
        // transition must therefore use a new generation rather than fabricate
        // an unreachable same-generation content change.
        let under_cap = sender_local_catalog(
            2,
            vec![sender_local_module(
                "module-0".to_string(),
                vec!["tool".to_string()],
                Vec::new(),
            )],
        );
        session.send_snapshot(&under_cap, &mut last_sent).await;
        let _ = harness.next_peer_frame(Duration::from_secs(30)).await;
        session.send_snapshot(&under_cap, &mut last_sent).await;
        assert_eq!(
            session.shared.health.sender_catalog_suppression_log_count(),
            2
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn catalog_credit_is_released_after_translation_and_validation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let shutdown = session.shared.shutdown.clone();
        let session_task = harness.spawn_production_session(session, events);
        let body = provider_catalog_body(Vec::new());

        harness.send_catalog(1, body.clone()).await;
        timeout(Duration::from_secs(30), async {
            loop {
                if link.last_applied_generation() == Some(1) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first catalog was not translated and applied");

        harness.send_catalog(2, body).await;
        timeout(Duration::from_secs(30), async {
            loop {
                if link.last_applied_generation() == Some(2) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("catalog credit was not released for the subsequent snapshot");

        shutdown.cancel();
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("session did not stop after catalog credit test")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn catalog_parse_waits_for_a_process_wide_permit() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let body = provider_catalog_body(vec![provider_catalog_module(
            "permit-bound".to_string(),
            serde_json::json!({"type": "object"}),
        )]);

        // Drain every process-wide parse permit. process_catalog must now WAIT
        // (proving the limiter sits on the parse path, not merely constructed):
        // with the permits held, the parse cannot start within the window.
        let held: Vec<_> = (0..CATALOG_PARSE_CONCURRENCY)
            .map(|_| {
                Arc::clone(&link.catalog_parse_permits)
                    .try_acquire_owned()
                    .expect("fresh limiter has all permits available")
            })
            .collect();
        let blocked = tokio::time::timeout(
            Duration::from_millis(200),
            link.process_catalog(
                link.admission
                    .session_generation()
                    .expect("test catalog processing requires a live session"),
                1,
                &body,
            ),
        )
        .await;
        assert!(
            blocked.is_err(),
            "catalog parse proceeded while every process-wide permit was held"
        );
        assert_eq!(link.provider_registration_attempts(), 0);

        // Releasing the permits unblocks parsing end-to-end.
        drop(held);
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            1,
            &body,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.provider_registration_attempts(), 1);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn roster_version_exhaustion_refuses_without_panicking() {
        let (root, shared) = catalog_test_shared("roster-exhaustion", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let peer = DeviceKeypair::generate().unwrap().public();
        let current = RosterEntry::local(LocalTrust::Verified, u64::MAX);
        shared.roster.publish(peer, current);
        let peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        assert!(
            !runtime
                .apply_roster_change(peer, RosterEntry::local(LocalTrust::Revoked, 0))
                .await
        );
        assert!(peer_runtime.admission.membership_refused());
        assert!(shared.store.roster_entry(peer).unwrap().is_none());
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn local_epoch_push_fans_out_one_membership_transition() {
        let (root, shared) = catalog_test_shared("local-push-fanout", Vec::new());
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let local = shared.keypair.public();
        let current = test_org_member_entry(1, unix_now_ms());
        shared.store.roster_upsert(local, current.clone()).unwrap();
        shared.roster.publish(local, current.clone());
        shared.local_membership.publish_entry(current);
        let before = shared.local_membership.generation();
        let peer = DeviceKeypair::generate().unwrap().public();
        shared
            .store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let mut peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);
        assert_eq!(
            apply_epoch_push_for(&runtime, local, "acct", 2, EpochPushReason::Revoked).await,
            EpochPushDisposition::Applied
        );
        assert_eq!(shared.local_membership.generation(), before + 1);
        assert!(matches!(
            peer_runtime.control_rx.try_recv(),
            Ok(PeerControl::LocalMembershipChanged { hard_fence: false })
        ));
        assert!(
            matches!(
                peer_runtime.control_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "one epoch push must fan out one membership transition"
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn roster_downgrade_latches_before_durable_commit() {
        let (root, shared) = catalog_test_shared("roster-order", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router));
        let peer_public = DeviceKeypair::generate().unwrap().public();
        runtime.add_peer_runtime(
            peer_for_tombstone_test(peer_public),
            PeerOrigin::StaticProfile,
        );
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let runtime_for_hook = Arc::clone(&runtime);
        shared
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::RosterCommit, move || {
                observed_tx
                    .send(runtime_for_hook.effective_verified(peer_public))
                    .unwrap();
            });

        assert!(
            !runtime
                .apply_roster_change(peer_public, RosterEntry::local(LocalTrust::Revoked, 0))
                .await
        );
        assert_eq!(observed_rx.recv().unwrap(), Some(false));
        shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(root);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn periodic_roster_refresh_withdraws_retired_active_peer_and_refuses_next_call() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        let verified = shared
            .store
            .roster_commit(peer.public_key, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        shared.roster.publish(peer.public_key, verified.clone());
        harness.admission.publish_roster_entry(verified);
        shared.store.roster_delete(peer.public_key).unwrap();

        runtime.refresh_roster_from_store().await;

        assert!(matches!(
            control_rx.try_recv(),
            Ok(PeerControl::RosterChanged(entry)) if !entry.effective_verified()
        ));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 45,
        };
        harness.send_mutating_call(&effect).await;
        let refusal = timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
                if matches!(
                    &frame.header,
                    FedHeader::CallFrame { effect: observed, .. } if observed == &effect
                ) {
                    break frame;
                }
            }
        })
        .await
        .expect("the retired peer's next call was not refused");
        assert!(matches!(
            refusal.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Error,
                ..
            }
        ));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refusal.body).unwrap()["code"],
            FED_SUSPENDED_BYE
        );
        assert_eq!(dispatch.dispatched_calls(), 0);

        harness.send_peer_bye("test_complete").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("the test session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn periodic_roster_refresh_preserves_present_peer_admission() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness.admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        let verified = shared
            .store
            .roster_commit(peer.public_key, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        shared.roster.publish(peer.public_key, verified.clone());
        harness.admission.publish_roster_entry(verified);

        runtime.refresh_roster_from_store().await;

        assert!(
            session
                .link
                .admission
                .inbound_permit_with_local_generation(
                    session.admission_generation,
                    session.authority_generation,
                    session.local_membership_generation,
                )
                .is_some(),
            "a present durable roster row must continue to admit calls"
        );
        assert!(matches!(
            control_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    async fn advance_one_roster_retry(router: &AcceptRouter) {
        let before = router.inner.retry_passes.load(Ordering::SeqCst);
        // Arm the retry's timer before advancing time, then wait for its actual
        // store and publication pass rather than a fixed number of task yields.
        tokio::task::yield_now().await;
        tokio::time::advance(TOMBSTONE_RETRY_INITIAL).await;
        super::async_progress_probe::wait_until(&router.inner.retry_pass_finished, || {
            router.inner.retry_passes.load(Ordering::SeqCst) > before
        })
        .await;
    }
    #[cfg(test)]
    fn seed_org_member(shared: &Arc<Shared>, peer: PublicKey, epoch: u64) -> RosterEntry {
        let entry = shared
            .store
            .roster_commit_with_exposure(peer, test_org_member_entry(epoch, 100))
            .unwrap()
            .0;
        shared.roster.publish(peer, entry.clone());
        entry
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn stale_roster_retry_cannot_rollback_newer_dissolution_or_publish_side_effects() {
        let (root, shared) = catalog_test_shared("roster-retry-superseded", Vec::new());
        let router = AcceptRouter::new(Arc::clone(&shared.store));
        let runtime = RendezvousRuntime::new(Arc::clone(&shared), router.clone());
        let peer = DeviceKeypair::generate().unwrap().public();
        seed_org_member(&shared, peer, 1);
        let mut peer_runtime =
            runtime.add_peer_runtime(peer_for_tombstone_test(peer), PeerOrigin::StaticProfile);

        shared.store.fault_hooks().arm(FaultPoint::RosterCommit);
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 2,
                        reason: EpochPushReason::Revoked,
                    },
                )
                .await,
            EpochPushDisposition::Refused
        );
        assert_eq!(
            runtime
                .apply_epoch_push(
                    peer,
                    EpochPushClaims {
                        org: "org".into(),
                        account: "account".into(),
                        new_epoch: 3,
                        reason: EpochPushReason::OrgDissolved,
                    },
                )
                .await,
            EpochPushDisposition::Applied
        );
        let dissolved = shared.store.roster_entry(peer).unwrap().unwrap();
        assert!(matches!(
            dissolved.provenance,
            Provenance::OrgGrant(OrgMembership::Dissolved)
        ));
        while peer_runtime.control_rx.try_recv().is_ok() {}

        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 7,
            authority_generation: 11,
        };
        shared
            .store
            .exposure_record_set_for_test(peer, &exposure)
            .unwrap();
        shared
            .store
            .rdv_record_supersession(peer, 2, "replacement", 9)
            .unwrap();
        router.publish_tombstone(peer, Some(1), "old-enrollment");

        advance_one_roster_retry(&runtime.router).await;

        assert_eq!(
            shared.store.roster_entry(peer).unwrap(),
            Some(dissolved.clone())
        );
        assert_eq!(shared.roster.entry(peer), Some(dissolved.clone()));
        let admission_entry = runtime
            .peers
            .lock()
            .unwrap()
            .get(&peer)
            .unwrap()
            .admission
            .roster_entry();
        assert_eq!(admission_entry, Some(dissolved));
        assert_eq!(shared.store.exposure_record(peer).unwrap(), Some(exposure));
        assert!(router.transiently_tombstoned(peer));
        assert!(matches!(
            peer_runtime.control_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert!(router.inner.roster_retries.lock().unwrap().is_empty());

        assert_eq!(
            runtime
                .ingest_org_grant(
                    peer,
                    "org".into(),
                    "account".into(),
                    3,
                    "grant-3".into(),
                    200,
                )
                .await,
            EpochPushDisposition::Refused
        );
        shared.shutdown.cancel();
        std::fs::remove_dir_all(root).ok();
    }

    /// Every status answer the serving side sends leaves one DEBUG line with
    /// the peer's short fingerprint, the effect id and the answer word, and
    /// the first status query on a session leaves exactly one INFO line
    /// saying the peer is checking call outcomes. The recorded body travels
    /// in the answer frame but must never reach a log line.
    #[tokio::test]
    async fn effect_status_answers_log_fp8_effect_and_answer_with_one_outcome_check_line() {
        let mark = crate::rdv_control::install_test_logger();
        let mut harness =
            Harness::new(&[FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2]).await;
        let incarnation = "33333333-3333-4333-8333-333333333333";
        let recorded = EffectRef {
            incarnation: incarnation.into(),
            seq: 1,
        };
        let missing = EffectRef {
            incarnation: incarnation.into(),
            seq: 2,
        };
        let body = br#"{"shadow-body-marker-effect-status-logging":true}"#.to_vec();
        harness
            .store
            .ledger_admit_typed(
                &harness.peer_fp,
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        harness
            .store
            .ledger_record(&harness.peer_fp, &recorded, "response", &body, false, 0)
            .unwrap();
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);

        session.on_effect_status(recorded.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                ..
            }
        ));
        session.on_effect_status(missing.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ..
            }
        ));
        session
            .on_effect_status_list(7, vec![recorded.clone(), missing.clone()])
            .await;
        let frame = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusListResult {
                query_id: 7,
                busy: false,
                ..
            }
        ));
        timeout(Duration::from_secs(30), async {
            while session.effect_status_limiter.lock().await.outstanding != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("status queries must release their limiter slots");
        let fp8 = harness_peer_fp8(&harness);
        drop(session);
        harness.cleanup();

        let records = crate::rdv_control::test_records_since(mark);
        // One DEBUG line per answered effect: the two singles plus the two
        // list items.
        for (effect, answer) in [(&recorded, "recorded"), (&missing, "not_found")] {
            let id = format!("{}/{}", effect.incarnation, effect.seq);
            let lines: Vec<_> = records
                .iter()
                .filter(|record| {
                    record.target == "runtime"
                        && record.level == tracing::Level::DEBUG
                        && record.message.contains(&fp8)
                        && record.message.contains(&id)
                        && record.message.contains(answer)
                })
                .collect();
            assert_eq!(
                lines.len(),
                2,
                "the single and the list query each answer {id} as {answer}"
            );
        }
        // Exactly one INFO line for the session saying the peer is checking
        // call outcomes, naming the first query's effect count: the
        // session's two singles came first.
        let checking: Vec<_> = records
            .iter()
            .filter(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::INFO
                    && record.message.contains(&format!("session with peer ({fp8})"))
                    && record.message.contains("call outcome")
            })
            .collect();
        assert_eq!(
            checking.len(),
            1,
            "one session leaves one outcome-check line: {checking:?}"
        );
        assert!(
            checking[0]
                .message
                .contains("peer is checking 1 call outcome(s)"),
            "the line names the first query's effect count: {}",
            checking[0].message
        );
        assert!(
            records
                .iter()
                .all(|record| !record.message.contains("shadow-body-marker-effect-status-logging")),
            "an outcome body must never reach a log line"
        );
    }

    /// A session whose first status query is a list reconciles with that
    /// list's effect count, and later queries add no second INFO line.
    #[tokio::test]
    async fn effect_status_list_first_query_logs_the_outcome_check_with_the_list_count() {
        let mark = crate::rdv_control::install_test_logger();
        let mut harness =
            Harness::new(&[FEATURE_EFFECTS_V1, fed_core::session::FEATURE_EFFECTS_V2]).await;
        let first = EffectRef {
            incarnation: "44444444-4444-4434-8444-444444444444".into(),
            seq: 1,
        };
        let second = EffectRef {
            incarnation: "44444444-4444-4434-8444-444444444444".into(),
            seq: 2,
        };
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        session
            .on_effect_status_list(11, vec![first.clone(), second.clone()])
            .await;
        let frame = harness.next_peer_non_keepalive().await;
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusListResult {
                query_id: 11,
                busy: false,
                ..
            }
        ));
        session.on_effect_status(first.clone()).await;
        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            frame.header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ..
            }
        ));
        timeout(Duration::from_secs(30), async {
            while session.effect_status_limiter.lock().await.outstanding != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("status queries must release their limiter slots");
        let fp8 = harness_peer_fp8(&harness);
        drop(session);
        harness.cleanup();

        let records = crate::rdv_control::test_records_since(mark);
        let checking: Vec<_> = records
            .iter()
            .filter(|record| {
                record.target == "runtime"
                    && record.level == tracing::Level::INFO
                    && record.message.contains(&format!("session with peer ({fp8})"))
                    && record.message.contains("call outcome")
            })
            .collect();
        assert_eq!(
            checking.len(),
            1,
            "later queries add no second outcome-check line: {checking:?}"
        );
        assert!(
            checking[0]
                .message
                .contains("peer is checking 2 call outcome(s)"),
            "the line names the first list query's effect count: {}",
            checking[0].message
        );
        for effect in [&first, &second] {
            let id = format!("{}/{}", effect.incarnation, effect.seq);
            assert!(
                records.iter().any(|record| {
                    record.target == "runtime"
                        && record.level == tracing::Level::DEBUG
                        && record.message.contains(&fp8)
                        && record.message.contains(&id)
                        && record.message.contains("not_found")
                }),
                "each listed effect is answered in the log: {id}"
            );
        }
    }

    fn harness_peer_fp8(harness: &Harness) -> String {
        harness.peer_fp[..8].to_string()
    }
    #[test]
    fn non_dispatch_status_is_complete_after_restart_and_preserves_single_list_precedence() {
        let dir = temp_dir("non-dispatch-status");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "proof-peer";
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 1,
        };
        store
            .ledger_admit_typed(peer, &effect, 64, 10, 1000, 0, None, &mut || true)
            .unwrap();
        store
            .ledger_record_not_dispatched_audited(store.ledger_test_peer_key(peer).unwrap(), peer, &effect, 0, &[])
            .unwrap();
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for v2 in [false, true] {
            let (header, body) = effect_status_answer_for_session(&store, peer, &effect, 0, v2);
            let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
            assert_eq!(header["status"], "not_found");
            assert_eq!(header["ledger_complete"], true);
            assert_eq!(header["ledger_epoch"], store.ledger_epoch());
            assert!(body.is_empty());
        }
        let list_status = |expected: &str| {
            let frame = crate::effect_status_list::pack_effect_status_list(
                7,
                store.ledger_epoch(),
                std::slice::from_ref(&effect),
                64,
                peer,
                |effect, cap| store.ledger_lookup_capped(peer, effect, cap),
            )
            .unwrap();
            let header: serde_json::Value = serde_json::from_slice(&frame.header_json).unwrap();
            assert_eq!(header["items"][0]["status"], expected);
            assert_eq!(header["items"][0]["ledger_complete"], true);
            assert!(frame.body.is_empty());
        };
        list_status("not_found");
        store
            .ledger_apply_confirmed_ranges(
                peer,
                &[fed_core::frame::ConfirmedRange {
                    incarnation: effect.incarnation.clone(),
                    from: 1,
                    to: 1,
                }],
            )
            .unwrap();
        list_status("confirmed");
        for (v2, expected) in [(false, "expired"), (true, "confirmed")] {
            let (header, _) = effect_status_answer_for_session(&store, peer, &effect, 0, v2);
            let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
            assert_eq!(header["status"], expected);
        }
        let mut meta = store
            .ledger_meta_get(peer, &effect.incarnation)
            .unwrap()
            .unwrap();
        meta.expired_floor_seq = Some(1);
        store
            .ledger_meta_set(peer, &effect.incarnation, &meta)
            .unwrap();
        list_status("expired");
        let (header, _) = effect_status_answer_for_session(&store, peer, &effect, 0, true);
        let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
        assert_eq!(header["status"], "expired");
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
