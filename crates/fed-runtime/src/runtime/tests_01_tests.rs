
    #[cfg(test)]
    mod share_serving_tests {
        include!("share_serving_tests.rs");
    }
    #[cfg(test)]
    include!("relay_manager_progress_tests.rs");
    #[cfg(test)]
    #[tokio::test]
    async fn wan_listener_does_not_handoff_after_shutdown() {
        let peer = DeviceKeypair::generate().unwrap();
        let listener_key = Arc::new(DeviceKeypair::generate().unwrap());
        let (root, store) = store_with_reenrolled_peer("listener-handoff-shutdown", peer.public());
        store
            .roster_commit(peer.public(), RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let router = Arc::new(AcceptRouter::new(store));
        let routing_limit = router.inner.routing_permits.available_permits() as u32;
        let (tx, mut rx) = mpsc::channel(1);
        router.register(peer.public(), tx);
        let (entered_tx, reached_store) = oneshot::channel();
        let (continue_store, parked) = std::sync::mpsc::channel();
        *router.inner.before_route_store.lock().unwrap() = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = parked.recv();
        }));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let listener_public = listener_key.public();
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(run_listener(
            listener,
            listener_key,
            vec![peer.public()],
            router.clone(),
            ProbeWatch::default(),
            shutdown.clone(),
            Arc::new(HealthState::default()),
        ));
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _noise = initiate(&mut stream, Arc::new(peer), listener_public)
            .await
            .unwrap();
        timeout(Duration::from_secs(30), reached_store)
            .await
            .unwrap()
            .unwrap();
        shutdown.cancel();
        timeout(Duration::from_secs(30), running)
            .await
            .unwrap()
            .unwrap();
        continue_store.send(()).unwrap();

        // All routing permits cannot be acquired until the parked routing job
        // has passed its final handoff decision and returned.
        let _idle = timeout(
            Duration::from_secs(30),
            router.inner.routing_permits.acquire_many(routing_limit),
        )
        .await
        .unwrap()
        .unwrap();
        let received = rx.try_recv();
        std::fs::remove_dir_all(root).ok();
        assert!(
            matches!(received, Err(mpsc::error::TryRecvError::Empty)),
            "a completed handshake handed off after the listener stopped"
        );
    }

    /// The stream the listener hands to the peer runtime counts as an outside
    /// session for exactly as long as the runtime keeps it.
    #[cfg(test)]
    #[tokio::test]
    async fn an_accepted_outside_session_counts_until_its_stream_is_dropped() {
        let peer = DeviceKeypair::generate().unwrap();
        let listener_key = Arc::new(DeviceKeypair::generate().unwrap());
        let (root, store) = store_with_reenrolled_peer("listener-outside-count", peer.public());
        let entry = store
            .roster_commit(peer.public(), RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let database = root.join("store.db");
        crate::store::roster_cli_set_class(
            &database,
            peer.public(),
            entry.roster_version,
            None,
            "computer",
        )
        .unwrap();
        let captured = store.hub_hello_attempt(peer.public()).unwrap();
        assert!(captured.pairing.is_some());
        let router = Arc::new(AcceptRouter::new(store));
        *router.inner.before_route_store.lock().unwrap() = Some(Box::new(move || {
            rusqlite::Connection::open(database)
                .unwrap()
                .execute(
                    "UPDATE hub_local_state SET role_revision = role_revision + 1",
                    [],
                )
                .unwrap();
        }));
        let (tx, mut rx) = mpsc::channel(1);
        router.register(peer.public(), tx);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let listener_public = listener_key.public();
        let shutdown = CancellationToken::new();
        let watch = ProbeWatch::counting_loopback();
        let running = tokio::spawn(run_listener(
            listener,
            listener_key,
            vec![peer.public()],
            router,
            watch.clone(),
            shutdown.clone(),
            Arc::new(HealthState::default()),
        ));
        assert!(!watch.outside_sessions().any());
        let mut stream = TcpStream::connect(address).await.unwrap();
        let _noise = initiate(&mut stream, Arc::new(peer), listener_public)
            .await
            .unwrap();
        let RawConnection {
            stream: accepted,
            hub_attempt,
            ..
        } = timeout(Duration::from_secs(30), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            hub_attempt, captured,
            "routing cannot resample the handshake's hub facts"
        );
        assert!(watch.outside_sessions().any());
        drop(accepted);
        assert!(!watch.outside_sessions().any());
        shutdown.cancel();
        timeout(Duration::from_secs(30), running)
            .await
            .unwrap()
            .unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn accept_store_wait_does_not_block_async_heartbeat() {
        let key = DeviceKeypair::generate().unwrap();
        let (root, store) = store_with_reenrolled_peer("accept-async-progress", key.public());
        store
            .roster_commit(key.public(), RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        let ledger_effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                "hold-store",
                &ledger_effect,
                1,
                10,
                1000,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        let (held_tx, held_rx) = oneshot::channel();
        let (store_release_tx, store_release_rx) = std::sync::mpsc::channel();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, move || {
                let _ = held_tx.send(());
                store_release_rx.recv().unwrap();
            });
        let held_store = Arc::clone(&store);
        let holder = tokio::task::spawn_blocking(move || {
            held_store.ledger_flush_reachable_time("hold-store", 1)
        });
        held_rx.await.unwrap();
        let router = AcceptRouter::new_with_roster(
            store,
            RosterAuthority::new(),
            Some(LocalMembershipAuthority::new()),
        );
        let (tx, mut rx) = mpsc::channel(2);
        router.register(key.public(), tx);
        let (park, progress) = super::async_progress_probe::probe();
        *router.inner.before_route_store.lock().unwrap() = Some(Box::new(park));
        let work = tokio::spawn(async move {
            accept_router_admits(&router, &mut rx, &key, Duration::from_secs(30)).await
        });
        let progressed = progress.await.unwrap();
        store_release_tx.send(()).unwrap();
        holder.await.unwrap().unwrap_err();
        let admitted = work.await.unwrap();
        assert!(
            progressed,
            "accept blocked the async heartbeat until the store was released"
        );
        assert!(
            admitted,
            "verified peer must still be routed after the store resumes"
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn exposure_commit_wait_does_not_block_async_heartbeat() {
        let (root, store, admission, _) = exposure_test_authority();
        let (park, progress) = super::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::ExposureAfterLatch, park);
        let worker_admission = Arc::clone(&admission);
        let work = tokio::spawn(async move {
            worker_admission
                .reconcile_exposure(MemberExposureClaims::from_claim(
                    Some(vec![exposure_entry("stub", "read")]),
                    true,
                ))
                .await
        });
        let progressed = progress.await.unwrap();
        assert!(work.await.unwrap());
        assert!(
            progressed,
            "exposure commit blocked the async heartbeat until the store was released"
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[exposure_entry("stub", "read")][..])
        );
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn origin_intent_and_terminal_waits_do_not_block_async_heartbeat() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let _pump = harness.spawn_origin_pump();
        let handler = harness.handler(true, 300_000);
        let store = Arc::clone(&handler.store);
        let (park, intent_progress) = super::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::AfterIntentFsyncBeforeSend, park);
        let task = tokio::spawn(async move {
            handler
                .handle_request(CancellationToken::new(), call_body("mutate"))
                .await
        });
        let intent_progressed = intent_progress.await.unwrap();
        assert!(
            intent_progressed,
            "origin intent blocked the async heartbeat until the store was released"
        );
        let (effect, _, _) = take_call(harness.next_peer_call_frame(Duration::from_secs(30)).await);
        let (park, terminal_progress) = super::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::AfterTerminalBeforeSettle, park);
        harness
            .send_terminal(&effect, "response", b"mutated".to_vec())
            .await;
        let terminal_progressed = terminal_progress.await.unwrap();
        assert!(
            terminal_progressed,
            "origin terminal blocked the async heartbeat until the store was released"
        );
        assert!(
            matches!(task.await.unwrap(), subc_client_rs::HandlerOutcome::Response(body) if body == b"mutated")
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn device_policy_health_snapshot_does_not_block_async_heartbeat() {
        let health = Arc::new(HealthState::default());
        let (park, progress) = super::async_progress_probe::probe();
        *health.before_policy_snapshot.lock().unwrap() = Some(Box::new(park));
        let work = tokio::spawn(async move { health.report_async().await });
        let progressed = progress.await.unwrap();
        work.await.unwrap();
        assert!(
            progressed,
            "device policy health blocked the async heartbeat"
        );
    }
    #[cfg(test)]
    use super::*;
    #[cfg(test)]
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    #[cfg(test)]
    #[tokio::test]
    async fn binary_reply_reaches_peer_call_frame_with_raw_body() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let (consumer, mut daemon) = crate::subc::scripted_daemon::start("binary-peer-relay").await;
        let (session, forwarder, _retention, mut outputs) = serving_parts(session, consumer);
        for (seq, binary, error) in [(123, true, false), (124, false, false), (125, false, true)] {
            let body = if error {
                br#"{"code":"executor_failed","message":"failure"}"#.to_vec()
            } else {
                vec![255, 0, 128, 42]
            };
            let mut call = pure_inbound(
                EffectRef {
                    incarnation: INC_B.to_string(),
                    seq,
                },
                session.peer(),
            );
            call.mutating = Some(false);
            forwarder.on_call(session.peer(), call).await;
            let request = daemon.next_of(subc_protocol::FrameType::Request).await;
            daemon.send(
                subc_protocol::Frame::build(
                    if error {
                        subc_protocol::FrameType::Error
                    } else {
                        subc_protocol::FrameType::Response
                    },
                    subc_protocol::Flags::new(binary, subc_protocol::Priority::Interactive, false),
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    body.clone(),
                )
                .unwrap(),
            );
            let output = tokio::time::timeout(Duration::from_secs(30), outputs.recv())
                .await
                .unwrap()
                .unwrap();
            session.send_forwarder_output(output).await;
            let frame = harness.next_peer_non_keepalive().await;
            let expected_kind = if error {
                CallFrameKind::Error
            } else {
                CallFrameKind::Response
            };
            assert!(
                matches!(frame.header, FedHeader::CallFrame {
                kind, binary: received, ..
            } if kind == expected_kind && received == binary),
                "peer must receive the module binary declaration"
            );
            assert_eq!(frame.body, body);
        }
        harness.cleanup();
    }
    /// A valid X25519 public key that belongs to no real device, so the
    /// committed harness vectors can be reproduced by anyone.
    #[cfg(test)]
    const HARNESS_VECTOR_KEY_HEX: &str =
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    #[cfg(test)]
    fn generated_device_class_harness_vectors() -> Vec<serde_json::Value> {
        let key = PublicKey::from_hex(HARNESS_VECTOR_KEY_HEX).unwrap();
        [
            Some(DeviceClass::Phone),
            Some(DeviceClass::Sim),
            Some(DeviceClass::Computer),
            None,
            Some(DeviceClass::App),
        ]
        .into_iter()
        .map(|class| {
            serde_json::json!({
                "class": class.map(DeviceClass::as_str),
                "public_key_hex": HARNESS_VECTOR_KEY_HEX,
                "harness": device_class_harness(class, &key),
            })
        })
        .collect()
    }
    #[cfg(test)]
    #[test]
    #[ignore = "prints the published harness vectors"]
    fn print_generated_device_class_harness_vectors() {
        for row in generated_device_class_harness_vectors() {
            println!("{row}");
        }
    }
    #[cfg(test)]
    #[test]
    fn device_class_harness_vectors_match_the_production_builder() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-vectors/device-class-harness/harness-v3.jsonl"),
        )
        .expect("device-class harness vectors must be present");
        let vectors: Vec<serde_json::Value> = raw
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("harness vector must parse"))
            .collect();
        assert_eq!(
            vectors.len(),
            5,
            "vector count is pinned so a truncated file fails loudly"
        );
        assert_eq!(vectors, generated_device_class_harness_vectors());
        // Only the operator-declared phone class may carry the prefix modules
        // gate user authority on.
        let phone: Vec<_> = vectors
            .iter()
            .filter(|row| row["harness"].as_str().unwrap().starts_with("fed-phone:"))
            .collect();
        assert_eq!(phone.len(), 1);
        assert_eq!(phone[0]["class"], "phone");
    }
    #[cfg(test)]
    use fed_core::{
        frame::{parse_header, FrameAssembler},
        identity::DeviceKeypair,
        profile::{DEFAULT_AUDIT_MAX_ROWS, DEFAULT_AUDIT_RETENTION_MS},
        rdv::DecimalString,
        session::{exchange_hello, FEATURE_EFFECTS_V1, FEATURE_MGMT_V1},
        transport::{initiate, respond, NoiseSession, RecordReader, WsCarrier},
    };
    #[cfg(test)]
    use serde_json::json;
    #[cfg(test)]
    use crate::{
        forwarder::{DispatchOutcome, InboundCall, LocalDispatch, OutboundCallFrame},
        store::{
            AuditChainState, AuditEvent, AuthorityAccountFence, AuthorityAccountStandingWrite,
            AuthorityBootAccount, AuthorityCeiling, AuthorityDeviceBinding, AuthorityLocalOrg,
            AuthorityPolicyInput, AuthoritySeverity, FaultPoint, LedgerMeta,
        },
        subc::ScriptedCatalogResult,
    };
    #[cfg(test)]
    mod exposure_conformance {
        include!("exposure_conformance.rs");
    }
    #[cfg(test)]
    mod peer_reload {
        include!("peer_reload_tests.rs");
    }
    #[cfg(test)]
    mod registry_snapshot {
        include!("registry_snapshot_tests.rs");
    }
    #[cfg(test)]
    mod exposure_reload {
        include!("exposure_reload_tests.rs");
    }
    #[cfg(test)]
    mod subscription_session_replay {
        include!("subscription_session_replay_tests.rs");
    }
    #[cfg(test)]
    mod pure_call_force_cancel {
        include!("pure_call_force_cancel_tests.rs");
    }
    #[cfg(test)]
    mod peer_supervision {
        include!("peer_supervision_tests.rs");
    }
    #[cfg(test)]
    mod project_root {
        include!("project_root_tests.rs");
    }
    #[cfg(test)]
    mod profile_reload_withdraw {
        include!("profile_reload_withdraw_tests.rs");
    }
    #[cfg(test)]
    mod roster_notifications {
        include!("roster_notification_tests.rs");
    }
    #[cfg(test)]
    mod poisoned_admission {
        include!("poisoned_admission_tests.rs");
    }
    #[cfg(test)]
    mod health_keyed {
        include!("health_keyed_tests.rs");
    }
    #[cfg(test)]
    mod call_authority_fences {
        include!("call_authority_fence_tests.rs");
    }
    #[cfg(test)]
    mod catalog_send_cap {
        include!("catalog_send_cap_tests.rs");
    }
    #[cfg(test)]
    mod framed_calls {
        include!("runtime_framed_call_tests.rs");
    }
    #[cfg(test)]
    mod pure_call_terminal {
        include!("pure_call_terminal_tests.rs");
    }
    #[cfg(test)]
    mod pure_call_session_loss {
        include!("pure_call_session_loss_tests.rs");
    }
    #[cfg(test)]
    mod peer_dial_liveness {
        include!("peer_dial_liveness_tests.rs");
    }
    #[cfg(test)]
    mod wake {
        include!("wake_tests.rs");
    }
    #[cfg(test)]
    mod unreadable_store {
        include!("unreadable_store_tests.rs");
    }
    #[cfg(test)]
    mod tombstone_durability {
        include!("tombstone_durability_tests.rs");
    }
    #[cfg(test)]
    mod roster_retry_coalescing {
        include!("roster_retry_coalescing_tests.rs");
    }
    #[cfg(test)]
    mod account_change {
        include!("account_change_tests.rs");
    }
    #[cfg(test)]
    mod registry_batching {
        include!("registry_batching_tests.rs");
    }
    #[cfg(test)]
    mod retention_worker {
        include!("runtime_retention_tests.rs");
    }
    #[cfg(test)]
    mod admission_accounting {
        include!("admission_accounting_tests.rs");
    }
    #[cfg(test)]
    mod dial_planning_churn {
        include!("dial_planning_churn_tests.rs");
    }
    #[cfg(test)]
    mod peer_manager {
        include!("peer_manager_tests.rs");
    }
    #[cfg(test)]
    mod runtime_cleanup {
        include!("runtime_cleanup_tests.rs");
    }
    #[cfg(test)]
    mod serving_session_close {
        include!("serving_session_close_tests.rs");
    }
    #[cfg(test)]
    mod effect_status_hold {
        include!("effect_status_hold_tests.rs");
    }
    #[cfg(test)]
    mod admission_internals {
        include!("admission_internals_tests.rs");
    }
    #[cfg(test)]
    mod runtime_cleanup_5k {
        include!("runtime_cleanup_5k_tests.rs");
    }
    #[cfg(test)]
    mod transmit_token_busy {
        include!("transmit_token_busy_tests.rs");
    }
    #[cfg(test)]
    mod call_receipt_deadline {
        include!("call_receipt_deadline_tests.rs");
    }
    #[cfg(test)]
    mod join_error {
        include!("join_error_tests.rs");
    }
    #[cfg(test)]
    use std::{
        collections::VecDeque,
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };
    #[cfg(test)]
    use tokio::{
        io::{AsyncWriteExt, DuplexStream},
        net::TcpListener,
        time::timeout,
    };
    #[cfg(test)]
    use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};
    #[cfg(test)]
    const INC_B: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";
    #[cfg(test)]
    #[test]
    fn terminal_usage_is_computed_once() {
        let admission = PeerAdmission::new();
        let guard = admission.mint_guard(0);
        let effect = EffectRef {
            incarnation: "origin".into(),
            seq: 1,
        };
        {
            let mut state = admission.state.lock().unwrap();
            state.guards.get_mut(&guard.id).unwrap().effect = Some(effect.clone());
            state.origin_usage_scans.store(0, Ordering::Relaxed);
        }
        admission.record_origin_terminal(&effect, 8);
        let state = admission.state.lock().unwrap();
        assert_eq!(
            state.origin_usage_scans.load(Ordering::Relaxed),
            1,
            "terminal accounting must compute usage once"
        );
        assert_eq!(state.origin_send_log.recorded_body_bytes, 8);
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn guard_only_notifications_do_not_take_catalog_authority_snapshot() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(local_catalog(1)))));
        let mut passes = session.snapshot_passes_completed.subscribe();
        enum Drive {
            // Poll the session once, then report the authority read count.
            Once(oneshot::Sender<u64>),
            // Run the session until this many snapshot passes have finished,
            // then report the authority read count.
            UntilPasses(u64, oneshot::Sender<u64>),
        }
        let (drive_tx, mut drive_rx) = mpsc::channel::<Drive>(1);
        let admission = Arc::clone(&link.admission);
        let task = tokio::spawn(async move {
            let run = session.run(events);
            tokio::pin!(run);
            while let Some(drive) = drive_rx.recv().await {
                let done = match drive {
                    Drive::Once(done) => {
                        assert!(futures_util::poll!(run.as_mut()).is_pending());
                        done
                    }
                    Drive::UntilPasses(target, done) => {
                        tokio::select! {
                            biased;
                            reached = passes.wait_for(|finished| *finished >= target) => {
                                reached.expect("snapshot pass counter closed");
                            }
                            reason = run.as_mut() => {
                                panic!("session ended before its startup snapshots: {reason:?}")
                            }
                        }
                        done
                    }
                };
                let _ = done.send(
                    admission
                        .authority_snapshot_attempts
                        .load(Ordering::Relaxed),
                );
            }
        });
        async fn drive(
            tx: &mpsc::Sender<Drive>,
            request: fn(oneshot::Sender<u64>) -> Drive,
        ) -> u64 {
            let (done, wait) = oneshot::channel();
            tx.send(request(done)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(30), wait)
                .await
                .unwrap()
                .unwrap()
        }
        // Startup takes two snapshot passes: one sends the retained catalog
        // before the session loop starts, and the maintenance interval's
        // immediate first tick takes another. Each pass's store work runs on the
        // blocking pool, so a single manual poll of the session does not finish
        // it; run the session until both passes report completion before taking
        // the baseline. The paused clock keeps a later maintenance tick from
        // adding passes while the guard-only wakes are measured.
        let before = drive(&drive_tx, |done| Drive::UntilPasses(2, done)).await;
        for _ in 0..8 {
            drop(link.admission.mint_guard(0));
            assert_eq!(
                drive(&drive_tx, Drive::Once).await,
                before,
                "guard-only wakes must not take the catalog authority snapshot"
            );
        }
        link.admission
            .set_org_grant_exposure(Some(vec![]), ExposureProvenance::OrgGrant);
        // The woken snapshot pass also crosses the blocking pool, so one poll may
        // not reach its authority read on a loaded host. Poll until it does; the
        // real-time bound only stops a hang and never advances the paused clock,
        // so no maintenance tick can stand in for the authority wake.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while drive(&drive_tx, Drive::Once).await <= before {
            assert!(
                std::time::Instant::now() < deadline,
                "exposure authority must still wake catalog publication"
            );
            tokio::task::yield_now().await;
        }
        drop(drive_tx);
        task.await.unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn mutation_guard_drop_after_poison_permanently_fences_admission() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let guard = harness.admission.mint_guard(0);
        let admission = Arc::clone(&harness.admission);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = admission.state.lock().unwrap();
            panic!("poison admission state");
        }))
        .is_err());
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(guard))).is_ok(),
            "poisoned mutation guard drop must not panic"
        );
        admission.clear_tombstone();
        let rebound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            admission.bind_session(harness.handle.clone(), &harness.negotiated, false)
        }));
        assert!(
            matches!(rebound, Ok(None)),
            "poison must permanently refuse session admission without panicking"
        );
        assert!(!admission.authority_snapshot().effective_verified);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_persistent_error_schedules_retry_without_three_immediate_writes() {
        let (root, store, admission, _peer) = exposure_test_authority();
        admission.state.lock().unwrap().static_expose = vec![exposure_entry("mod", "read")].into();
        store.fault_hooks().arm_times(FaultPoint::ExposureCas, 100);
        assert!(
            !admission
                .reconcile_exposure(MemberExposureClaims::from_claim(Some(vec![]), true))
                .await
        );
        assert_eq!(
            admission.exposure_cas_attempts.load(Ordering::Relaxed),
            1,
            "persistent CAS error must make one immediate attempt"
        );
        assert_eq!(
            admission.authority_snapshot().org_grant_exposure.as_deref(),
            Some(&[][..])
        );
        assert!(admission.exposure_retry_state().0);
        tokio::task::yield_now().await;
        tokio::time::advance(EXPOSURE_RECOVERY_RETRY_INITIAL).await;
        // The retry's CAS runs on the blocking pool, so wait for that attempt to
        // land rather than assuming one yield is enough. Yielding keeps the paused
        // clock from advancing to a later backoff; the real-time bound only stops
        // a hang.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while admission.exposure_cas_attempts.load(Ordering::Relaxed) < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "the backoff owner must perform the later retry"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(
            admission.exposure_cas_attempts.load(Ordering::Relaxed),
            2,
            "the backoff owner must perform exactly one later retry"
        );
        admission.cancel_exposure_retry_for_test();
        let retry = admission
            .exposure_retry_task
            .lock()
            .unwrap()
            .take()
            .unwrap();
        retry.await.unwrap();
        // Close every SQLite owner before deleting the fixture on Windows.
        drop((admission, store));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn provider_preflight_and_registration_build_one_manifest_per_module() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let before = crate::reexport::manifest_builds_for_test();
        let generation = link.admission.session_generation().unwrap();
        assert_eq!(
            link.reconcile_providers_serialized(
                generation, 1, &[Arc::new(provider_reconcile_test_module())],
            ).await,
            ProviderReconcileResult::Applied
        );
        assert_eq!(
            crate::reexport::manifest_builds_for_test() - before,
            1,
            "preflight and registration must build one manifest per module"
        );
        assert_eq!(
            link.reconcile_providers_serialized(
                generation, 2, &[Arc::new(provider_reconcile_test_module())],
            ).await,
            ProviderReconcileResult::Applied
        );
        assert_eq!(
            crate::reexport::manifest_builds_for_test() - before, 1,
            "an unchanged module needs no new manifest"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn independent_provider_registrations_overlap_with_bounded_parallelism() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let mut providers = link.providers.lock().unwrap().take().unwrap();
        providers.fake_provider_spawn.store(true, Ordering::Relaxed);
        let probe = Arc::new(TestRegistrationProbe {
            entered: AtomicU64::new(0),
            release: Semaphore::new(0),
        });
        providers.registration_probe = Some(Arc::clone(&probe));
        let modules = (0..9)
            .map(|id| {
                let mut module = provider_reconcile_test_module();
                module.module_id = format!("module-{id}");
                Arc::new(module)
            })
            .collect::<Vec<_>>();
        {
            let stage = providers.stage_reconcile(1, &modules);
            tokio::pin!(stage);
            assert!(futures_util::poll!(stage.as_mut()).is_pending());
            assert_eq!(
                probe.entered.load(Ordering::Relaxed),
                4,
                "independent registrations must overlap up to the four-provider bound"
            );
            probe.release.add_permits(4);
            assert!(futures_util::poll!(stage.as_mut()).is_pending());
            assert_eq!(probe.entered.load(Ordering::Relaxed), 8);
            probe.release.add_permits(5);
            let ProviderReconcileStage::Prepared(staged) = stage.await else {
                panic!("expected prepared providers")
            };
            assert_eq!(staged.spawned.len(), 9);
            assert_eq!(probe.entered.load(Ordering::Relaxed), 9);
        }
        assert!(
            providers.providers.is_empty(),
            "staging must not publish providers"
        );
        *link.providers.lock().unwrap() = Some(providers);
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn retry_worker_owner_drop_preserves_replacement() {
        let authority = PeerAdmission::new();
        let old_token = Arc::new(());
        let replacement = Arc::new(());
        {
            let mut state = authority.state.lock().unwrap();
            state.exposure_retry_worker_active = true;
            state.exposure_retry_owner = Some(Arc::clone(&replacement));
        }
        drop(ExposureRetryOwner {
            authority: Arc::clone(&authority),
            token: old_token,
        });
        assert!(authority.exposure_retry_state().0);
        drop(ExposureRetryOwner {
            authority: Arc::clone(&authority),
            token: replacement,
        });
        assert!(!authority.exposure_retry_state().0);
        let (root, shared) = catalog_test_shared("retry-owner-replacement", vec![]);
        let manager = registry_test_manager(shared);
        let link = Arc::clone(&manager.link);
        let old_token = Arc::new(());
        let replacement = Arc::new(());
        {
            let mut state = link.provider_reconcile_retry.lock().unwrap();
            state.worker_active = true;
            state.worker_owner = Some(Arc::clone(&replacement));
        }
        drop(ProviderRetryOwner {
            link: Arc::clone(&link),
            token: old_token,
        });
        assert!(link.provider_reconcile_retry.lock().unwrap().worker_active);
        drop(ProviderRetryOwner {
            link: Arc::clone(&link),
            token: replacement,
        });
        assert!(!link.provider_reconcile_retry.lock().unwrap().worker_active);
        // Both the manager and its link retain the SQLite store.
        drop((link, manager));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn retry_worker_panic_releases_owner() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        *link.provider_retry_dependency.lock().unwrap() =
            Some(Box::new(|| panic!("fake provider dependency panic")));
        let session_generation = link.admission.session_generation().unwrap();
        link.enqueue_provider_reconcile(
            session_generation,
            1,
            vec![provider_reconcile_test_module()],
        );
        let task = link.provider_retry_task.lock().unwrap().take().unwrap();
        assert!(task.await.unwrap_err().is_panic());
        assert!(
            !link.provider_reconcile_retry.lock().unwrap().worker_active,
            "provider panic stranded retry ownership"
        );
        link.enqueue_provider_reconcile(
            session_generation,
            2,
            vec![provider_reconcile_test_module()],
        );
        link.wait_for_provider_reconcile_attempts(1).await;
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.last_applied_generation(), Some(2));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_retry_worker_panic_releases_owner() {
        let (root, store, authority, _peer) = exposure_test_authority();
        let request = ExposureRetryRequest {
            token: 1,
            cas_base: 0,
            phase2_authority: 1,
            target: None,
            record: DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 1,
                authority_generation: 1,
            },
        };
        {
            let mut state = authority.state.lock().unwrap();
            state.authority_generation = 1;
            state.latch_owner = Some(1);
        }
        *authority.exposure_retry_dependency.lock().unwrap() =
            Some(Box::new(|| panic!("fake exposure dependency panic")));
        authority.enqueue_exposure_retry(request);
        let task = authority
            .exposure_retry_task
            .lock()
            .unwrap()
            .take()
            .unwrap();
        task.await.unwrap();
        assert!(
            !authority.exposure_retry_state().0,
            "exposure panic stranded retry ownership"
        );
        // A panic leaves the durable publication outcome unknown. Releasing
        // the retry owner must not make the same admission object usable again.
        assert!(authority.publication_failed.load(Ordering::Acquire));
        assert!(
            !authority.new_session_allowed(),
            "publication failure must keep the peer fenced"
        );
        // Close every SQLite owner before deleting the fixture on Windows.
        drop((authority, store));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn poisoned_authority_drop_does_not_abort_process() {
        if let Ok(kind) = std::env::var("CALLOSUM_TEST_POISON_DROP") {
            let authority = PeerAdmission::new();
            let owned: Box<dyn std::any::Any> = match kind.as_str() {
                "handler" => Box::new(HandlerPermit {
                    authority: Arc::clone(&authority),
                    provider_generation: 0,
                    watch: false,
                    force_cancel: CancellationToken::new(),
                    drain_started: CancellationToken::new(),
                    facts: SessionFacts {
                        peer_incarnation: "probe".into(),
                        peer_ledger_epoch: "probe".into(),
                        peer_effects_v1: true,
                        peer_on_behalf_v1: false,
                        peer_call_origin_v1: false,
                        session_generation: 1,
                        peer_max_body: 1024,
                    },
                }),
                "inbound" => {
                    authority.state.lock().unwrap().inbound_dispatches = 1;
                    Box::new(InboundDispatchGuard {
                        authority: Arc::downgrade(&authority),
                        scope: false,
                    })
                }
                "mutation-preintent" => Box::new(authority.mint_guard(0)),
                "mutation-committing" => {
                    let mut guard = authority.mint_guard(0);
                    guard.set_effect(EffectRef {
                        incarnation: "probe".into(),
                        seq: 1,
                    });
                    Box::new(guard)
                }
                "mutation-recovery" => {
                    let mut guard = authority.mint_guard(0);
                    guard.set_effect(EffectRef {
                        incarnation: "probe".into(),
                        seq: 1,
                    });
                    assert!(!guard.commit_succeeded());
                    Box::new(guard)
                }
                _ => panic!("unknown drop guard"),
            };
            authority.state.lock().unwrap().gate = MutationGateState::Open;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _lock = authority.state.lock().unwrap();
                panic!("poison authority state");
            }));
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _owned = owned;
                panic!("first handled unwind");
            }));
            assert!(result.is_err());
            let state = authority.state.lock().unwrap_or_else(|p| p.into_inner());
            assert!(
                matches!(state.gate, MutationGateState::Closed(_)),
                "poisoned authority did not fail closed"
            );
            return;
        }
        let mut failed = Vec::new();
        for kind in [
            "handler",
            "inbound",
            "mutation-preintent",
            "mutation-committing",
            "mutation-recovery",
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::tests::poisoned_authority_drop_does_not_abort_process",
                    "--nocapture",
                ])
                .env("CALLOSUM_TEST_POISON_DROP", kind)
                .output()
                .unwrap();
            if !output.status.success() {
                failed.push(format!("{kind}: {}", output.status));
            }
        }
        assert!(
            failed.is_empty(),
            "poisoned authority guard aborted during unwind: {failed:?}"
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn snapshot_withdrawal_removes_discovered_health_and_router_rows() {
        for tunnel in ["established", "DOWN"] {
            let (root, shared) = catalog_test_shared("withdrawal-cleanup", vec![]);
            let registry = RendezvousRuntime::new(
                Arc::clone(&shared),
                AcceptRouter::new(Arc::clone(&shared.store)),
            );
            let fixed = registry.add_peer_runtime(
                peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public()),
                PeerOrigin::StaticProfile,
            );
            let peer = DeviceKeypair::generate().unwrap().public();
            registry
                .notify_registry_row_with_pubkey(&snapshot_registry_row(peer), peer, None, false)
                .await;
            let (control, name) = {
                let peers = registry.peers.lock().unwrap();
                let entry = peers.get(&peer).unwrap();
                (
                    entry.control.clone(),
                    entry.admission.health.as_ref().unwrap().2.clone(),
                )
            };
            shared.health.set_for_peer(peer, &name, tunnel);
            let (entered, retired) = oneshot::channel();
            let (release, released) = oneshot::channel();
            *registry.before_peer_retire.lock().unwrap() = Some(TestStageWait {
                entered,
                release: released,
            });
            assert!(registry.apply_registry_snapshot(&[], 1).await);
            retired.await.unwrap();
            release.send(()).unwrap();
            control.tx.closed().await;
            for _ in 0..3 {
                tokio::task::yield_now().await;
            }
            assert!(
                shared.health.snapshot()["peers"].get(&name).is_none(),
                "withdrawn discovered health row retained"
            );
            assert!(
                !registry.router.pinned_keys().contains(&peer),
                "withdrawn dynamic Noise pin retained"
            );
            assert!(shared.health.snapshot()["peers"]
                .get(&fixed.peer.name)
                .is_some());
            assert!(registry
                .router
                .pinned_keys()
                .contains(&fixed.peer.public_key));
            shared.shutdown.cancel();
            drop((fixed, registry, shared));
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn registry_readd_waits_for_withdrawal_owner() {
        let (root, shared) = catalog_test_shared("withdrawal-readd", vec![]);
        let registry = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let peer = DeviceKeypair::generate().unwrap().public();
        registry
            .notify_registry_row_with_pubkey(&snapshot_registry_row(peer), peer, None, false)
            .await;
        let old = Arc::clone(&registry.peers.lock().unwrap().get(&peer).unwrap().admission);
        let (entered, waiting) = oneshot::channel();
        let (release, released) = oneshot::channel();
        *registry.before_peer_retire.lock().unwrap() = Some(TestStageWait {
            entered,
            release: released,
        });
        assert!(registry.apply_registry_snapshot(&[], 1).await);
        waiting.await.unwrap();
        let readd_registry = registry.clone();
        let readd = tokio::spawn(async move {
            readd_registry
                .notify_registry_row_with_pubkey(&snapshot_registry_row(peer), peer, None, false)
                .await;
        });
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert!(
            !readd.is_finished(),
            "re-add overlapped the withdrawing runtime owner"
        );
        assert!(Arc::ptr_eq(
            &old,
            &registry.peers.lock().unwrap().get(&peer).unwrap().admission
        ));
        release.send(()).unwrap();
        readd.await.unwrap();
        let replacement = Arc::clone(&registry.peers.lock().unwrap().get(&peer).unwrap().admission);
        assert!(!Arc::ptr_eq(&old, &replacement));
        registry.retire_peer_runtime(peer, &old);
        assert!(registry.router.pinned_keys().contains(&peer));
        assert!(Arc::ptr_eq(
            &replacement,
            &registry.peers.lock().unwrap().get(&peer).unwrap().admission
        ));
        // Cancellation requests exit but does not join detached peer owners.
        // Retain one store owner and wait until every other SQLite owner leaves.
        let store = Arc::clone(&shared.store);
        shared.shutdown.cancel();
        let retry_tasks = [&old, &replacement]
            .into_iter()
            .filter_map(|admission| admission.exposure_retry_task.lock().unwrap().take())
            .collect::<Vec<_>>();
        drop((old, replacement, registry, shared));
        // Detached shutdown can include timer-bound work; leave scheduling
        // headroom while still failing teardown if an owner never exits.
        let store = tokio::time::timeout(Duration::from_secs(90), async move {
            for task in retry_tasks {
                task.await
                    .expect("exposure retry task failed during teardown");
            }
            let mut store = store;
            loop {
                match Arc::try_unwrap(store) {
                    Ok(store) => break store,
                    Err(still_owned) => {
                        store = still_owned;
                        tokio::task::yield_now().await;
                    }
                }
            }
        })
        .await
        .expect("SQLite owners did not drain during test teardown");
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn active_registry_retirement_cannot_remove_a_replacement_owner() {
        let (root, shared) = catalog_test_shared("active-owner", vec![]);
        let old = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let new = clone_profile_peer(&old);
        shared.register_active_peer(&old);
        shared.unregister_active_peer(&old);
        shared.register_active_peer(&new);
        // Simulate an old manager's teardown arriving after its replacement has
        // registered the same peer fingerprint.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            shared.unregister_active_peer(&old)
        }));
        assert!(
            result.is_ok() && active_registry_len(&shared) == 1,
            "old active owner removed its replacement"
        );
        shared.unregister_active_peer(&new);
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn listener_accept_errors_are_backed_off() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let counted = Arc::clone(&attempts);
        let stop = shutdown.clone();
        let task = tokio::spawn(async move {
            accept_with_backoff(
                || {
                    counted.fetch_add(1, Ordering::Relaxed);
                    async {
                        tokio::task::yield_now().await;
                        Err::<(), _>(std::io::Error::other("persistent accept error"))
                    }
                },
                &stop,
            )
            .await
        });
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "accept errors retried without backoff"
        );
        tokio::time::advance(Duration::from_millis(99)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        shutdown.cancel();
        assert!(task.await.unwrap().is_none());
    }
    #[cfg(test)]
    #[tokio::test]
    async fn failed_registry_snapshot_has_no_partial_withdrawal() {
        let (root, shared) = catalog_test_shared("snapshot-no-partial", vec![]);
        let registry = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        let discovered = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let static_peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let mut dynamic = registry.add_peer_runtime(discovered, PeerOrigin::RendezvousDiscovered);
        let mut fixed = registry.add_peer_runtime(static_peer, PeerOrigin::StaticProfile);
        for runtime in [&mut dynamic, &mut fixed] {
            while let Ok(command) = runtime.control_rx.try_recv() {
                assert!(!matches!(command, PeerControl::SnapshotWithdrawn));
            }
        }
        let candidate = Candidate {
            kind: CandidateKind::Public,
            provenance: CandidateProvenance::Observed,
            addr: Some("8.8.8.9:7841".into()),
            generation: DecimalString::from(1),
            observed_at_ms: DecimalString::from(1),
            expires_at_ms: DecimalString::from(100_000),
        };
        shared
            .store
            .rdv_apply_authoritative_registry_snapshot(
                &[
                    (
                        dynamic.peer.public_key,
                        &[candidate.clone()][..],
                        None,
                        None,
                        false,
                    ),
                    (fixed.peer.public_key, &[candidate][..], None, None, false),
                ],
                1,
            )
            .unwrap();
        shared
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvApplyAuthoritativeSnapshot);
        assert!(!registry.apply_registry_snapshot(&[], 2).await);
        assert_eq!(
            registry.peer_count(),
            2,
            "failed snapshot partially withdrew peer map"
        );
        assert!(
            dynamic.control_rx.try_recv().is_err(),
            "failed snapshot sent withdrawal"
        );
        assert!(fixed.control_rx.try_recv().is_err());
        assert!(!shared
            .store
            .rdv_candidates_with_timing(fixed.peer.public_key)
            .unwrap()
            .is_empty());
        assert!(registry.apply_registry_snapshot(&[], 2).await);
        assert!(matches!(
            dynamic.control_rx.recv().await,
            Some(PeerControl::SnapshotWithdrawn)
        ));
        assert!(
            fixed.control_rx.try_recv().is_err(),
            "a paired device that this account never named keeps its session"
        );
        assert!(shared
            .store
            .rdv_candidates_with_timing(fixed.peer.public_key)
            .unwrap()
            .is_empty());
        assert!(dynamic.control_rx.try_recv().is_err());
        shared.shutdown.cancel();
        drop((dynamic, fixed, registry, shared));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    async fn unpolled_session() -> (SessionDriver<DuplexStream>, SessionHandle, DuplexStream) {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut local, mut remote) = tokio::io::duplex(1 << 20);
        let pins = [alice.public()];
        let (noise, _) = tokio::join!(
            initiate(&mut local, std::sync::Arc::new(alice.clone()), bob.public()),
            respond(&mut remote, std::sync::Arc::new(bob.clone()), &pins)
        );
        let (driver, handle, _events) = SessionDriver::new(
            local,
            noise.unwrap(),
            negotiated_for_incarnation(INC_B),
            params("origin", INC_B, &[FEATURE_EFFECTS_V1], 1000),
        );
        (driver, handle, remote)
    }
    #[cfg(test)]
    #[tokio::test]
    async fn pure_call_stamp_is_unset_while_session_queue_is_full() {
        let (driver, handle, _remote) = unpolled_session().await;
        let (root, shared) = catalog_test_shared("pure-enqueue-stamp", vec![]);
        let manager = registry_test_manager(shared);
        let link = &manager.link;
        link.session.install_with_generation(handle.clone(), 9);
        let frame = OutboundFrame {
            header_json: br#"{"type":"call"}"#.to_vec(),
            body: vec![],
        };
        let sent_stamp = Arc::new(std::sync::OnceLock::new());
        link.session
            .send_stamped(
                OutboundFrame {
                    header_json: frame.header_json.clone(),
                    body: frame.body.clone(),
                },
                None,
                Duration::from_secs(10),
                Some(&sent_stamp),
            )
            .await
            .unwrap();
        let unsent_stamp = Arc::new(std::sync::OnceLock::new());
        for (seq, stamp) in [(1, sent_stamp.clone()), (2, unsent_stamp.clone())] {
            let (reply, _rx) = oneshot::channel();
            link.outbound.lock().await.insert(
                EffectRef {
                    incarnation: "probe".into(),
                    seq,
                },
                OutboundEffect {
                    peer_fp: manager.peer().public_key.fingerprint(),
                    reply,
                    mutating: false,
                    written_on: stamp,
                    caller: None,
                },
            );
        }
        loop {
            let send = handle.send(outbound_catalog(1));
            tokio::pin!(send);
            if futures_util::poll!(send.as_mut()).is_pending() {
                break;
            }
        }
        {
            let send =
                link.session
                    .send_stamped(frame, None, Duration::from_secs(10), Some(&unsent_stamp));
            tokio::pin!(send);
            assert!(futures_util::poll!(send.as_mut()).is_pending());
            assert!(
                unsent_stamp.get().is_none(),
                "pure call stamped before command enqueue succeeded"
            );
            link.admission.set_rotating(&link.session, 5);
            link.complete_rotation().await;
            let pending = link.outbound.lock().await;
            assert!(!pending.contains_key(&EffectRef {
                incarnation: "probe".into(),
                seq: 1
            }));
            assert!(pending.contains_key(&EffectRef {
                incarnation: "probe".into(),
                seq: 2
            }));
            drop(pending);
        }
        drop(driver);
        // The pending send must drop before its manager, which owns SQLite.
        drop(manager);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn local_and_peer_initiated_rotation_use_same_parking_bound() {
        for locally_initiated in [true, false] {
            let (driver, handle, _remote) = unpolled_session().await;
            let (root, shared) = catalog_test_shared("rotation-parking-bound", vec![]);
            let mut manager = registry_test_manager(shared);
            let mut peer = clone_profile_peer(manager.peer());
            peer.max_in_flight = 2;
            manager.runtime.peer = Arc::new(peer);
            let mut negotiated = negotiated_for_incarnation(INC_B);
            negotiated.peer_max_in_flight = 5;
            manager
                .link
                .admission
                .publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 1));
            let (generation, _, _) = manager
                .link
                .admission
                .bind_session(handle.clone(), &negotiated, false)
                .unwrap();
            manager
                .link
                .session
                .install_with_generation(handle, generation);
            if locally_initiated {
                manager
                    .link
                    .admission
                    .set_rotating(&manager.link.session, 5);
            } else {
                manager
                    .after_session_close(
                        &CloseReason::PeerBye {
                            code: FED_REKEY_BYE.into(),
                        },
                        CarrierKind::Tcp,
                    )
                    .await;
            }
            let gate = match &*manager.link.session.state.lock().unwrap() {
                PeerLinkState::Draining { gate, .. } => Arc::clone(gate),
                _ => panic!("rotation must enter draining"),
            };
            let mut parked = Vec::new();
            for _ in 0..5 {
                parked.push(
                    gate.permits
                        .clone()
                        .try_acquire_owned()
                        .expect("rotation used the opposite-direction parking limit"),
                );
            }
            assert!(gate.permits.clone().try_acquire_owned().is_err());
            let dormant = manager.enter_dormant(negotiated);
            assert!(Arc::ptr_eq(&gate, &dormant.demand_gate));
            drop(driver);
            // The dormant state and manager both retain the SQLite store.
            drop((dormant, manager));
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn unchanged_byte_over_cap_catalog_is_suppressed_once() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (mut session, _events, _dispatch, _link) = harness.peer_session(None, None);
        session.negotiated.peer_max_body_bytes = 32;
        let catalog = sender_local_catalog(
            1,
            vec![sender_local_module(
                "remote".into(),
                vec!["mutate".into()],
                vec![],
            )],
        );
        let before = harness.store.next_catalog_generation().unwrap();
        let mut last_sent = None;
        for _ in 0..3 {
            session.send_snapshot(&catalog, &mut last_sent).await;
        }
        assert_eq!(
            session.snapshot_build_attempts.load(Ordering::Relaxed),
            1,
            "unchanged byte-over-cap catalog rebuilt"
        );
        // The over-cap catalog is replaced by one empty snapshot, which takes
        // exactly one wire generation; the repeats are deduplicated.
        let (suppressed_generation, suppressed_body) =
            catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(suppressed_generation, before + 1);
        assert_eq!(suppressed_body, serde_json::json!({"modules": []}));
        let after = harness.store.next_catalog_generation().unwrap();
        assert_eq!(
            after,
            before + 2,
            "byte suppression must send exactly one empty snapshot"
        );
        assert_eq!(
            session.shared.health.sender_catalog_suppression_log_count(),
            1
        );
        session
            .send_snapshot(&sender_local_catalog(2, vec![]), &mut last_sent)
            .await;
        let (generation, body) = catalog_frame(harness.next_peer_catalog_frame().await);
        assert_eq!(generation, after + 1);
        assert_eq!(body["modules"].as_array().unwrap().len(), 0);
        assert_eq!(
            session.shared.health.sender_catalog_suppression_log_count(),
            2
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn health_established_update_preserves_authority_closure() {
        let (health, authority) = open_health_authority();
        let peer_key = authority.health.as_ref().unwrap().1;
        authority.close("peer ledger epoch is poisoned");
        health.set_poisoned_epoch_for_peer(peer_key, "probe", Some("poisoned".into()));
        health.set_established_for_peer(peer_key, "probe", CarrierKind::Tcp, true);
        let snapshot = health.snapshot();
        assert_eq!(
            snapshot["peers"]["probe"]["gate_closed"], true,
            "transport update erased authority closure"
        );
        assert_eq!(
            snapshot["peers"]["probe"]["gate_closed_reason"],
            "peer ledger epoch is poisoned"
        );
        authority.mirror_gate(&MutationGateState::Open);
        health.set_established_for_peer(peer_key, "probe", CarrierKind::Tcp, true);
        assert_eq!(health.snapshot()["peers"]["probe"]["gate_closed"], false);
        let fresh = HealthState::default();
        fresh.set("fresh", "awaiting_dial");
        assert_eq!(fresh.snapshot()["peers"]["fresh"]["gate_closed"], true);
        fresh.set_established("fresh", CarrierKind::Tcp);
        assert_eq!(fresh.snapshot()["peers"]["fresh"]["gate_closed"], false);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn poisoned_gate_reopen_is_independent_of_display_text() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let admission = PeerAdmission::new_for_peer_with_exposure_seeding_verified(
            Arc::clone(&harness.store),
            harness.peer_public,
            Arc::clone(&harness.health),
            "peer".into(),
            DEFAULT_MAX_BODY_BYTES,
        );
        let (generation, _, fence) = admission
            .bind_session(harness.handle.clone(), &harness.negotiated, true)
            .unwrap();
        let slot = PeerLinkHandle::new();
        let budget = ExecutionBudget::new(DEFAULT_MAX_IN_FLIGHT as usize);
        for display in [
            "peer ledger epoch is poisoned",
            "ledger requires operator repair",
        ] {
            {
                let mut state = admission.state.lock().unwrap();
                let MutationGateState::Closed(GateCloseReason::PoisonedEpoch(text)) =
                    &mut state.gate
                else {
                    panic!("binding a poisoned epoch must retain a typed poison reason");
                };
                *text = display.into();
                admission.mirror_gate(&state.gate);
            }
            assert!(
                !fence.is_cancelled(),
                "the poison reason, not an unrelated session fence, must refuse reopening"
            );
            assert!(
                !admission.final_install(
                    generation,
                    &slot,
                    &budget,
                    DEFAULT_MAX_IN_FLIGHT as usize
                ),
                "poisoned gate reopened after changing only display text"
            );
            assert!(!admission.state.lock().unwrap().generations[&generation].minting);
            assert_eq!(
                harness.health.snapshot()["peers"]["peer"]["gate_closed_reason"],
                display
            );
        }
        // Positive control: a gate closed for a reopenable reason, even with the
        // poisoned-epoch wording as its text, must still reopen.
        admission.state.lock().unwrap().gate = MutationGateState::Closed(GateCloseReason::Other(
            "peer ledger epoch is poisoned".into(),
        ));
        assert!(admission.final_install(
            generation,
            &slot,
            &budget,
            DEFAULT_MAX_IN_FLIGHT as usize
        ));
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn catalog_hub_churn_does_not_postpone_poll() {
        let (root, shared) = catalog_test_shared(
            "catalog-churn",
            vec![
                ScriptedCatalogResult::Catalog(local_catalog(1)),
                ScriptedCatalogResult::Catalog(local_catalog(2)),
                ScriptedCatalogResult::Catalog(local_catalog(3)),
            ],
        );
        seed_catalog_hub(&shared).await.unwrap();
        let mut stable = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        stable.keepalive_interval_ms = 1_000;
        let mut churn = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        churn.keepalive_interval_ms = 2_000;
        shared.register_active_peer(&stable);
        let hub = tokio::spawn(run_catalog_hub_loop(Arc::clone(&shared), None));
        tokio::task::yield_now().await;
        for step in 1..=4 {
            tokio::time::advance(Duration::from_millis(500)).await;
            if step % 2 == 1 {
                shared.register_active_peer(&churn);
            } else {
                shared.unregister_active_peer(&churn);
            }
            // Each publish runs its store work on the blocking pool, which a
            // paused clock doesn't drive, so yield until the expected poll
            // has happened, bounded by real time against a hang. Paused time
            // doesn't advance while waiting, so no extra poll can fire.
            let expected = 1 + step / 2;
            let started = std::time::Instant::now();
            while shared.catalog.poll_count() < expected {
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "session churn postponed the scheduled catalog poll"
                );
                tokio::task::yield_now().await;
            }
            assert_eq!(
                shared.catalog.poll_count(),
                expected,
                "session churn postponed the scheduled catalog poll"
            );
        }
        // The last poll's publication finishes on the blocking pool after the
        // poll count moves, so wait for it the same bounded way.
        let started = std::time::Instant::now();
        while !matches!(&*shared.catalog_tx.borrow(), Some(Ok(catalog)) if catalog.generation == 3) {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the third catalog was never published"
            );
            tokio::task::yield_now().await;
        }
        shared.shutdown.cancel();
        hub.await.unwrap();
        drop(shared);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn exposure_equality_distinguishes_different_distinct_sets() {
        let a = exposure_entry("module", "a");
        let b = exposure_entry("module", "b");
        assert!(
            !exposure_entries_equal(&[a.clone(), a.clone()], &[a.clone(), b.clone()]),
            "duplicate entries hid a different distinct exposure set"
        );
        assert!(!exposure_entries_equal(
            &[a.clone(), b.clone()],
            &[a.clone(), a.clone()]
        ));
        assert!(exposure_entries_equal(
            &[a.clone(), b.clone()],
            &[b.clone(), a.clone()]
        ));
        assert_eq!(
            exposure_intersection(&[a.clone(), a.clone(), b.clone()], std::slice::from_ref(&a)),
            vec![a]
        );
        let op = ExposeEntry::Operation {
            module: "module".into(),
            operation: "b".into(),
        };
        assert!(!exposure_entries_equal(&[b], &[op]));
    }
    #[cfg(test)]
    async fn start_guard_drain(authority: &Arc<PeerAdmission>) -> tokio::task::JoinHandle<bool> {
        let entered = Arc::clone(authority);
        let authority = Arc::clone(authority);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let task = tokio::spawn(async move { authority.wait_for_drain(deadline).await });
        entered.drain_wait_entered.notified().await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        task
    }
    #[cfg(test)]
    async fn expect_prompt_guard_drain(
        authority: &PeerAdmission,
        task: tokio::task::JoinHandle<bool>,
    ) {
        assert!(authority.drain_quiescent());
        tokio::task::yield_now().await;
        let prompt = task.is_finished();
        if !prompt {
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        let result = task.await.unwrap();
        assert!(prompt && result, "quiescent drain slept to its deadline");
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn commit_failed_wakes_drain() {
        let authority = PeerAdmission::new();
        let mut guard = authority.mint_guard(0);
        let drain = start_guard_drain(&authority).await;
        guard.commit_failed();
        expect_prompt_guard_drain(&authority, drain).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn effectless_handoff_wakes_drain() {
        let authority = PeerAdmission::new();
        let mut guard = authority.mint_guard(0);
        let drain = start_guard_drain(&authority).await;
        guard.handoff("pre-intent task exit");
        expect_prompt_guard_drain(&authority, drain).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn disarm_wakes_drain() {
        let authority = PeerAdmission::new();
        let mut guard = authority.mint_guard(0);
        guard.set_effect(EffectRef {
            incarnation: "probe".into(),
            seq: 1,
        });
        assert!(!guard.commit_succeeded());
        let drain = start_guard_drain(&authority).await;
        guard.disarm();
        // A watermark update waits for a slot when the session's command queue
        // is full. Holding the guard here models it remaining alive throughout
        // that wait in the terminal settlement task.
        expect_prompt_guard_drain(&authority, drain).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn effectless_guard_drop_wakes_drain() {
        let authority = PeerAdmission::new();
        let guard = authority.mint_guard(0);
        let drain = start_guard_drain(&authority).await;
        drop(guard);
        expect_prompt_guard_drain(&authority, drain).await;
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn handler_permit_drop_wakes_drain_control() {
        let authority = PeerAdmission::new();
        let mut guard = authority.mint_guard(0);
        let permit = HandlerPermit {
            authority: Arc::clone(&authority),
            provider_generation: 0,
            watch: false,
            force_cancel: CancellationToken::new(),
            drain_started: CancellationToken::new(),
            facts: SessionFacts {
                peer_incarnation: "probe".into(),
                peer_ledger_epoch: "probe".into(),
                peer_effects_v1: true,
                peer_on_behalf_v1: false,
                peer_call_origin_v1: false,
                session_generation: 1,
                peer_max_body: 1024,
            },
        };
        let drain = start_guard_drain(&authority).await;
        guard.commit_failed();
        drop(permit);
        expect_prompt_guard_drain(&authority, drain).await;
    }
    #[cfg(test)]
    fn open_health_authority() -> (Arc<HealthState>, Arc<PeerAdmission>) {
        let health = Arc::new(HealthState::default());
        let peer_key = DeviceKeypair::generate().unwrap().public();
        health.set_established_for_peer(peer_key, "probe", CarrierKind::Tcp, true);
        let authority = PeerAdmission::seed_verified_fixture(PeerAdmission::new_for_peer(
            peer_key,
            Arc::clone(&health),
            "probe".into(),
            1024,
        ));
        authority.state.lock().unwrap().gate = MutationGateState::Open;
        authority.mirror_gate(&MutationGateState::Open);
        (health, authority)
    }
    #[cfg(test)]
    fn expect_published_gate_closure(
        health: &HealthState,
        authority: &PeerAdmission,
        notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    ) {
        assert!(matches!(
            authority.state.lock().unwrap().gate,
            MutationGateState::Closed(_)
        ));
        let wake = futures_util::FutureExt::now_or_never(notified).is_some();
        let mirror = health.snapshot()["peers"]["probe"]["gate_closed"]
            .as_bool()
            .unwrap();
        assert!(
            wake && mirror,
            "gate closure did not publish its wakeup and health mirror"
        );
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn stale_commit_publishes_gate_closure() {
        let (health, authority) = open_health_authority();
        let mut guard = authority.mint_guard(0);
        guard.set_effect(EffectRef {
            incarnation: "probe".into(),
            seq: 1,
        });
        let notified = authority.changed.notified();
        tokio::pin!(notified);
        assert!(futures_util::poll!(notified.as_mut()).is_pending());
        assert!(!guard.commit_succeeded());
        expect_published_gate_closure(&health, &authority, notified.as_mut());
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_overflow_publishes_gate_closure() {
        for authority_overflow in [true, false] {
            let (health, authority) = open_health_authority();
            {
                let mut state = authority.state.lock().unwrap();
                state.authority_generation = if authority_overflow { u64::MAX } else { 1 };
                state.exposure_generation = if authority_overflow { 1 } else { u64::MAX };
                state.org_grant_exposure = Some(Arc::from([]));
                state.exposure_provenance = ExposureProvenance::OrgGrant;
            }
            let notified = authority.changed.notified();
            tokio::pin!(notified);
            assert!(futures_util::poll!(notified.as_mut()).is_pending());
            assert!(!authority.prime_exposure_retry_from_roster(
                &RosterEntry::local(LocalTrust::Verified, 1),
                &[]
            ));
            expect_published_gate_closure(&health, &authority, notified.as_mut());
        }
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn exposure_cas_winner_overflow_publishes_gate_closure() {
        let (root, store, authority, peer) = exposure_test_authority();
        let (health, peer_key, peer_name) = authority.health.as_ref().unwrap();
        health.set_established_for_peer(*peer_key, peer_name, CarrierKind::Tcp, true);
        let request = ExposureRetryRequest {
            token: 1,
            cas_base: 0,
            phase2_authority: u64::MAX,
            target: None,
            record: DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            },
        };
        {
            let mut state = authority.state.lock().unwrap();
            state.gate = MutationGateState::Open;
            state.org_grant_exposure = Some(Arc::from([]));
            state.authority_generation = u64::MAX;
            state.latch_owner = Some(1);
            state.pending_exposure_retry = Some(request.clone());
        }
        authority.mirror_gate(&MutationGateState::Open);
        {
            let notified = authority.changed.notified();
            tokio::pin!(notified);
            assert!(futures_util::poll!(notified.as_mut()).is_pending());
            assert!(!authority.install_exposure_cas_winner(peer, &store, &request));
            assert!(matches!(
                authority.state.lock().unwrap().gate,
                MutationGateState::Closed(_)
            ));
            assert!(
                futures_util::FutureExt::now_or_never(notified.as_mut()).is_some(),
                "CAS winner closure omitted notification"
            );
            assert!(
                health.snapshot()["peers"][peer_name]["gate_closed"]
                    .as_bool()
                    .unwrap(),
                "CAS winner closure omitted health mirror"
            );
        }
        // The notification borrows authority; release it before closing SQLite.
        drop((authority, store));
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    const DOMAIN_TEST_ORG: &str = "org";
    #[cfg(test)]
    const DOMAIN_TEST_ACCOUNT: &str = "account";
    #[cfg(test)]
    const DOMAIN_TEST_PEER: &str = "peer-static";
    #[cfg(test)]
    const DOMAIN_TEST_LOCAL_GENERATION: u64 = 17;
    #[cfg(test)]
    const DOMAIN_TEST_ACCOUNT_GENERATION: u64 = 11;
    #[cfg(test)]
    const DOMAIN_TEST_DEVICE_GENERATION: u64 = 13;
    #[cfg(test)]
    fn authority_domain_fixture(
        local_severity: AuthoritySeverity,
        account_severity: AuthoritySeverity,
        account_conflict: bool,
        device_present: bool,
        regression: bool,
        legacy_unattributed_fence: bool,
    ) -> Arc<AuthorityDomains> {
        let authority = Arc::new(AuthorityDomains::default());
        authority.install_boot_snapshot(AuthorityBootSnapshot {
            accounts: vec![AuthorityBootAccount {
                org: DOMAIN_TEST_ORG.to_string(),
                account: DOMAIN_TEST_ACCOUNT.to_string(),
                conflict_at_version: account_conflict.then_some(7),
                severity: account_severity,
                generation: DOMAIN_TEST_ACCOUNT_GENERATION,
            }],
            devices: device_present
                .then(|| AuthorityDeviceBinding {
                    peer_static: DOMAIN_TEST_PEER.to_string(),
                    account: DOMAIN_TEST_ACCOUNT.to_string(),
                    device_epoch: 1,
                    generation: DOMAIN_TEST_DEVICE_GENERATION,
                    last_seen_ms: 1,
                    retain_until_ms: 2,
                })
                .into_iter()
                .collect(),
            local_orgs: vec![AuthorityLocalOrg {
                org: DOMAIN_TEST_ORG.to_string(),
                membership_epoch: 1,
                authority_version: 7,
                authority_version_floor: 7,
                severity: local_severity,
                generation: DOMAIN_TEST_LOCAL_GENERATION,
                fenced_at_ms: (local_severity != AuthoritySeverity::Member).then_some(1),
            }],
            org_floors: vec![(DOMAIN_TEST_ORG.to_string(), 7)],
            regressions: regression
                .then(|| AuthorityRegressionLatch {
                    org: DOMAIN_TEST_ORG.to_string(),
                    observed_version: 6,
                    required_floor: 7,
                    latched_at_ms: 1,
                })
                .into_iter()
                .collect(),
            legacy_unattributed_fence: legacy_unattributed_fence.then_some(1),
        });
        authority
    }
