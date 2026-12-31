
    /// Teardown runs on drop so that a test which forgets to call `cleanup`
    /// (or returns early) still stops the session driver and removes its
    /// store directory. A panicking test keeps the directory so the store
    /// can be inspected after the failure.
    #[cfg(test)]
    impl Drop for Harness {
        fn drop(&mut self) {
            self.driver_task.abort();
        }
    }
    // This guard is the last harness field so SQLite closes before deletion.
    #[cfg(test)]
    struct StoreDirectoryCleanup(PathBuf);
    #[cfg(test)]
    impl Drop for StoreDirectoryCleanup {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                std::fs::remove_dir_all(&self.0).ok();
            }
        }
    }
    /// A test that never calls `cleanup` must not leak its store directory.
    #[cfg(test)]
    #[tokio::test]
    async fn dropped_harness_removes_its_store_directory() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let root = harness.root.clone();
        assert!(
            root.is_dir(),
            "the harness store directory exists while in use"
        );
        drop(harness);
        assert!(
            !root.exists(),
            "dropping the harness must remove {}",
            root.display()
        );
    }
    #[cfg(test)]
    fn hold_first_call_event(
        mut driver_events: mpsc::Receiver<SessionEvent>,
    ) -> (
        mpsc::Receiver<SessionEvent>,
        oneshot::Receiver<()>,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (session_events_tx, session_events_rx) = mpsc::channel(64);
        let (queued_tx, queued_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let bridge = tokio::spawn(async move {
            let mut queued_tx = Some(queued_tx);
            let mut release_rx = Some(release_rx);
            while let Some(event) = driver_events.recv().await {
                if queued_tx.is_some()
                    && matches!(
                        &event,
                        SessionEvent::Frame(FedFrame {
                            header: FedHeader::Call { .. },
                            ..
                        })
                    )
                {
                    let _ = queued_tx.take().unwrap().send(());
                    let _ = release_rx.take().unwrap().await;
                }
                if session_events_tx.send(event).await.is_err() {
                    return;
                }
            }
        });
        (session_events_rx, queued_rx, release_tx, bridge)
    }
    #[cfg(test)]
    fn snapshot_runtime_for_test(
        shared: Arc<Shared>,
        peer: &Arc<Peer>,
        admission: Arc<PeerAdmission>,
        control_tx: mpsc::Sender<PeerControl>,
    ) -> RendezvousRuntime {
        let runtime = RendezvousRuntime::new(
            Arc::clone(&shared),
            AcceptRouter::new(Arc::clone(&shared.store)),
        );
        runtime
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                peer.public_key,
                RendezvousPeerEntry {
                    hub_live_candidates: Vec::new(),
                    last_notified_candidates: None,
                    last_notified_online: None,
                    last_scope_registry_facts: None,
                    admission,
                    control: PeerControlHandle { tx: control_tx },
                    origin: PeerOrigin::StaticProfile,
                    withdrawing: false,
                    withdrawal_answer: None,
                    retired: CancellationToken::new(),
                },
            );
        runtime
    }
    /// Make the peer one that has a runtime only because the account lists it.
    #[cfg(test)]
    fn only_listed_by_the_account(runtime: &RendezvousRuntime, peer: PublicKey) {
        let mut peers = runtime.peers.lock().unwrap();
        peers.get_mut(&peer).unwrap().origin = PeerOrigin::RendezvousDiscovered;
    }
    #[cfg(test)]
    fn snapshot_manager_for_test(
        runtime: PeerRuntime,
        handle: SessionHandle,
        negotiated: NegotiatedSession,
        task: tokio::task::JoinHandle<CloseReason>,
    ) -> (ConnectionManager, Option<ActivePeerSession>) {
        let initiator_pubkey = runtime.shared.keypair.public();
        runtime.shared.register_active_peer(&runtime.peer);
        let manager = ConnectionManager::new(runtime);
        let active = Some(ActivePeerSession {
            hub_pairing: None,
            candidate: SessionCandidate {
                connection_attempt_id_hex: None,
                initiator_pubkey,
            },
            handle,
            last_heard: just_heard(),
            task,
            notices: mpsc::channel(1).1,
            carrier: CarrierKind::Tcp,
            negotiated,
        });
        (manager, active)
    }
    #[cfg(test)]
    fn snapshot_registry_row(peer: PublicKey) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: peer.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: "peer".to_string(),
            platform: "test".to_string(),
            capabilities: Vec::new(),
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: String::new(),
            supersession_generation: None,
        }
    }
    #[cfg(test)]
    async fn apply_one_snapshot_control(
        mut manager: ConnectionManager,
        mut active: Option<ActivePeerSession>,
    ) -> bool {
        let command = manager
            .runtime
            .control_rx
            .recv()
            .await
            .expect("snapshot control channel closed");
        manager.apply_control(command, &mut active, &mut None).await;
        active.is_none()
    }
    #[cfg(test)]
    struct CountingPureDispatch {
        calls: AtomicUsize,
    }
    #[cfg(test)]
    #[async_trait::async_trait]
    impl LocalDispatch for CountingPureDispatch {
        async fn call(
            &self,
            _effect: &EffectRef,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
            _framed: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            DispatchOutcome::Response {
                body: b"ok".to_vec(),
                binary: false,
            }
        }

        async fn cancel(&self, _effect: &EffectRef) {}
    }
    #[cfg(test)]
    fn pure_inbound(effect: EffectRef, peer: &Peer) -> InboundCall {
        InboundCall {
            on_behalf_of: None,
            origin: None,
            peer_call_origin_v1: false,
            effect,
            module: "remote".to_string(),
            surface: CallSurface::Tool,
            mutating: None,
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            authority_snapshot: DispatchAuthoritySnapshot {
                device_class: None,
                effective_verified: true,
                org_grant_exposure: None,
                static_expose: peer.expose.clone().into(),
                exposure_indeterminate: false,
                session_generation: 1,
                authority_generation: 0,
                capability_generation: 0,
                local_membership_generation: 0,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                unavailable_modules: Default::default(),
                restart_offers: None,
                declared_grants: None,
                device_access_pending: false,
                device_enabled: None,
                grant_lease: None,
            },
            deadline_ms: 5_000,
            framed: false,
            body: br#"{"name":"mutate","arguments":{}}"#.to_vec(),
        }
    }
    #[cfg(test)]
    fn frame_error_code(frame: &OutboundCallFrame) -> String {
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string()
    }
    #[cfg(test)]
    #[tokio::test]
    async fn winning_replacement_uses_peer_link_pure_authority() {
        let mut harness = Harness::new(&[]).await;
        let (session, _events, _dispatch, link) = harness.peer_session(None, None);
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 17,
        };
        let first = session.serving_admission(Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
        )));
        let replacement = session.serving_admission(Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
        )));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (first_out, mut first_rx) = mpsc::channel(2);
        let first_forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            first,
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
            2,
            Duration::from_secs(30),
            false,
            u64::MAX,
            first_out,
        );
        let (replacement_out, mut replacement_rx) = mpsc::channel(2);
        let replacement_forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            replacement,
            Arc::clone(&session.shared.store),
            link.peer_fp.clone(),
            2,
            Duration::from_secs(30),
            false,
            u64::MAX,
            replacement_out,
        );
        let initiator = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            choose_session_winner(
                &SessionCandidate {

                    connection_attempt_id_hex: Some(
                        "0000000000000000000000000000000b".to_string(),
                    ),
                    initiator_pubkey: initiator,
                },
                &SessionCandidate {

                    connection_attempt_id_hex: Some(
                        "0000000000000000000000000000000a".to_string(),
                    ),
                    initiator_pubkey: initiator,
                },
            )
            .unwrap(),
            SessionWinner::Second
        );

        first_forwarder
            .on_call(&session.peer, pure_inbound(effect.clone(), &session.peer))
            .await;
        assert_eq!(first_rx.recv().await.unwrap().kind, "response");
        replacement_forwarder
            .on_call(&session.peer, pure_inbound(effect, &session.peer))
            .await;
        assert_eq!(
            frame_error_code(&replacement_rx.recv().await.unwrap()),
            "fed_duplicate_effect"
        );
        assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 1);
        harness.cleanup();
    }
    #[cfg(test)]
    fn serving_path(
        harness: &mut Harness,
    ) -> (
        PeerSession,
        Arc<Forwarder<PeerDispatch>>,
        Arc<LedgerRetention>,
        mpsc::Receiver<OutboundCallFrame>,
    ) {
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (session, _events, dispatch, _link) =
            harness.peer_session_with_catalog(None, None, catalog);
        serving_parts(session, dispatch)
    }
    #[cfg(test)]
    fn serving_parts(
        session: PeerSession,
        dispatch: Arc<ConsumerDispatchShared>,
    ) -> (
        PeerSession,
        Arc<Forwarder<PeerDispatch>>,
        Arc<LedgerRetention>,
        mpsc::Receiver<OutboundCallFrame>,
    ) {
        let peer = session.peer();
        let fingerprint = peer.public_key.fingerprint();
        let bind_identity = peer_bind_identity(
            peer,
            Arc::clone(&session.link.admission),
            Arc::clone(&session.release_build),
        );
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            fingerprint.clone(),
        ));
        let retention = Arc::new(LedgerRetention::with_reachability(
            Arc::clone(&session.shared.store),
            fingerprint.clone(),
            peer.ledger_retention_grace_ms,
            Arc::clone(&reachability),
        ));
        session.shared.health.set_ledger_capacity_for_peer(
            peer.public_key,
            &peer.name,
            (
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
            ),
            session.negotiated.peer_max_body_bytes,
            peer.max_in_flight,
        );
        let admission: Arc<dyn EffectAdmission> = Arc::new(
            LedgerAdmission::with_reachability(
                Arc::clone(&session.shared.store),
                session.shared.store.ledger_test_peer_key("ledger-admission").unwrap(),
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
                reachability,
                Arc::clone(&session.link.effect_registry),
            )
            .with_quota_observer(
                session
                    .shared
                    .health
                    .ledger_quota_observer(peer.public_key, &peer.name),
            ),
        );
        let (out, incoming) = mpsc::channel(8);
        let forwarder = Arc::new(Forwarder::with_execution_budget(
            Arc::new(PeerDispatch::with_identity_provider(
                dispatch,
                bind_identity,
            )),
            admission,
            Arc::clone(&session.shared.store),
            fingerprint,
            Arc::clone(&session.link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            session.negotiated.peer_supports_effects(),
            session.negotiated.peer_max_body_bytes,
            out,
        ));
        (session, forwarder, retention, incoming)
    }
    #[cfg(test)]
    fn inbound_call_frame(
        effect: EffectRef,
        module: &str,
        mutating: bool,
        confirmed_watermark: EffectRef,
    ) -> FedFrame {
        FedFrame {
            header: FedHeader::Call {
                deferred: None,
                origin: None,
                on_behalf_of: None,
                effect,
                module: module.to_string(),
                surface: CallSurface::Tool,
                mutating: Some(mutating),
                confirmed_watermark: Some(confirmed_watermark),
                confirmed_effects: None,
                deadline_ms: 30_000,
                framed: false,
            },
            body: call_body("mutate"),
        }
    }

    #[cfg(test)]
    async fn receive_call_with_legacy_marker(
        harness: &mut Harness,
        events: &mut mpsc::Receiver<SessionEvent>,
        effect: &EffectRef,
        marker: Option<serde_json::Value>,
        body: &[u8],
    ) -> SessionEvent {
        let mut header: serde_json::Value = serde_json::from_slice(&fed_core::session::call_header(
            &effect.incarnation,
            effect.seq,
            "remote",
            None,
            Some(true),
            Some(effect),
            30_000,
        ))
        .unwrap();
        if let Some(marker) = marker {
            header["deferred"] = marker;
        }
        let frame = encode_frame(&serde_json::to_vec(&header).unwrap(), body).unwrap();
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frame)
            .await
            .unwrap();
        let event = timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, SessionEvent::Frame(..)), "{event:?}");
        event
    }

    #[cfg(test)]
    #[tokio::test]
    async fn retired_waiting_call_marker_refuses_before_admission() {
        let on_behalf = fed_core::session::FEATURE_ON_BEHALF_V1;
        let mut harness = Harness::new_with_phone_hello(
            &[FEATURE_MGMT_V1, on_behalf],
            false,
            PhoneHello::Params(params(
                "peer",
                INC_B,
                &[
                    FEATURE_MGMT_V1,
                    FEATURE_EFFECTS_V1,
                    on_behalf,
                    "deferred-v1",
                ],
                60_000,
            )),
        )
        .await;
        let (session, mut events, dispatch, _link) = harness.peer_session(None, None);
        assert!(session.negotiated.peer_supports_on_behalf());
        assert!(session
            .negotiated
            .peer_offered_features
            .iter()
            .any(|f| f == "deferred-v1"));
        assert!(!session
            .negotiated
            .peer_features
            .iter()
            .any(|f| f == "deferred-v1"));
        let (session, forwarder, retention, mut incoming) = serving_parts(session, dispatch.clone());
        let mut state = PeerSessionState::Active;

        for (index, marker) in [json!(true), json!(false), json!(null)]
            .into_iter()
            .enumerate()
        {
            let effect = EffectRef {
                incarnation: INC_B.into(),
                seq: index as u64 + 1,
            };
            let event = receive_call_with_legacy_marker(
                &mut harness,
                &mut events,
                &effect,
                Some(marker),
                &call_body("mutate"),
            )
            .await;
            assert!(session
                .handle_session_event(
                    Some(event),
                    &forwarder,
                    &retention,
                    &mut incoming,
                    &mut state,
                    None,
                )
                .await
                .is_none());
            let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
            assert!(
                matches!(frame.header, FedHeader::CallFrame {
                    effect: ref returned, kind: CallFrameKind::Error, last: true, ..
                } if returned == &effect),
                "{frame:?}"
            );
            let body: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(body.code, "fed_bad_call");
            assert_eq!(
                cortexkit_fed_client::ledgered_terminal_disposition(
                    &effect,
                    CallFrameKind::Error,
                    &frame.body,
                ),
                cortexkit_fed_client::LedgeredTerminalDisposition::NotSent
            );
            assert_eq!(
                harness.store.ledger_quota_usage(&harness.peer_fp).unwrap(),
                (0, 0)
            );
            assert!(harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .is_none());
            assert_eq!(dispatch.dispatched_calls(), 0);
        }
        forwarder.shutdown();
        harness.cleanup();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn retired_waiting_call_marker_replays_a_recorded_effect() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 5,
        };
        assert!(
            harness
                .store
                .ledger_admit_typed(
                    &harness.peer_fp,
                    &effect,
                    64,
                    64,
                    4096,
                    0,
                    None,
                    &mut || true,
                )
                .unwrap()
                .committed
        );
        let recorded = [0_u8, 255, 17];
        harness
            .store
            .ledger_record(&harness.peer_fp, &effect, "response", &recorded, true, 0)
            .unwrap();
        let usage = harness.store.ledger_usage(&harness.peer_fp).unwrap();
        let (session, mut events, dispatch, _link) = harness.peer_session(None, None);
        let (session, forwarder, retention, mut incoming) = serving_parts(session, dispatch.clone());
        let mut state = PeerSessionState::Active;
        for marker in [None, Some(json!(true))] {
            // Drive both calls through the session driver: it must know the
            // request is outstanding before it can send a terminal for it.
            let event = receive_call_with_legacy_marker(
                &mut harness,
                &mut events,
                &effect,
                marker,
                b"not an ordinary call body",
            )
            .await;
            assert!(session
                .handle_session_event(
                    Some(event),
                    &forwarder,
                    &retention,
                    &mut incoming,
                    &mut state,
                    None,
                )
                .await
                .is_none());
            // This test drives individual session events rather than the run loop,
            // so it must also send any reply that the event queued for that loop.
            // A replay waits on the audit queue for its row before it is queued.
            session
                .flush_audited_forwarder_outputs(&forwarder, &mut incoming)
                .await;
            let reply = harness.next_peer_call_frame(Duration::from_secs(30)).await;
            assert!(
                matches!(reply.header, FedHeader::CallFrame {
                effect: ref returned, kind: CallFrameKind::Response, binary: true, last: true, ..
            } if returned == &effect),
                "{reply:?}"
            );
            assert_eq!(reply.body, recorded);
        }
        assert_eq!(harness.store.ledger_usage(&harness.peer_fp).unwrap(), usage);
        assert_eq!(dispatch.dispatched_calls(), 0);
        forwarder.shutdown();
        harness.cleanup();
    }

    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admitted_call_folds_accrual_and_watermark_in_one_durable_transaction() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 11,
        };
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 7,
        };
        harness
            .store
            .ledger_meta_set(
                &harness.peer_fp,
                INC_B,
                &LedgerMeta {
                    expired_floor_seq: Some(2),
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(0);
        harness.store.fault_hooks().arm_callback(
            FaultPoint::AfterAdmittedFsyncBeforeDispatch,
            move || {
                let _ = entered_tx.send(());
                resume_rx.recv().expect("admission resume dropped");
            },
        );
        let frame = inbound_call_frame(effect, "remote", true, watermark);
        let forwarder_for_call = Arc::clone(&forwarder);
        let retention_for_call = Arc::clone(&retention);
        let call_task = tokio::spawn(async move {
            session
                .on_frame(
                    frame,
                    &forwarder_for_call,
                    &retention_for_call,
                    &mut incoming,
                )
                .await;
        });
        // The armed hook keeps `entered_tx` alive, so if admission never
        // reaches the hook (the call was not ledgered), this wait would never
        // end. The deadline is generous for a loaded machine and only turns
        // that hang into a named failure; nothing asserts how long it took.
        if let Ok(entered) = tokio::time::timeout(Duration::from_secs(10), entered_rx).await {
            entered.unwrap();
        } else {
            call_task.abort();
            forwarder.shutdown();
            panic!("admission never reached the after-admitted-fsync hook");
        }

        let admission_commits = harness.store.durable_transaction_commit_count() - commits_before;
        let meta = harness
            .store
            .ledger_meta_get(&harness.peer_fp, INC_B)
            .unwrap()
            .unwrap();
        resume_tx.send(()).unwrap();
        call_task.await.unwrap();

        assert_eq!(
            admission_commits, 1,
            "admitted row, reachability accrual, and watermark must use one commit"
        );
        assert_eq!(meta.high_water_seq, Some(11));
        assert_eq!(meta.expired_floor_seq, Some(2));
        assert_eq!(meta.confirmed_watermark_seq, Some(7));
        assert!(
            meta.reachable_time_ms >= 4,
            "the folded watermark must not clobber accrued reachable time"
        );
        forwarder.shutdown();
        drop(retention);
        drop(forwarder);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn keepalive_watermark_still_advances_without_a_call() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 3,
        };
        // A watermark is recorded only for an incarnation the server already
        // holds ledger state for.
        harness
            .store
            .ledger_meta_set(&harness.peer_fp, INC_B, &crate::store::LedgerMeta::default())
            .unwrap();
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let mut state = PeerSessionState::Active;

        assert!(session
            .handle_session_event(
                Some(SessionEvent::Keepalive {
                    confirmed_watermark: Some(watermark),
                    confirmed_effects: None
                }),
                &forwarder,
                &retention,
                &mut incoming,
                &mut state,
                None,
            )
            .await
            .is_none());
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            commits_before,
            "a confirmation alone waits for the next write of the ledger"
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(3)
        );

        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn repeated_keepalive_watermark_stays_off_the_blocking_pool() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .store
            .ledger_meta_set(&harness.peer_fp, INC_B, &crate::store::LedgerMeta::default())
            .unwrap();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let mut state = PeerSessionState::Active;
        let watermark = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 3,
        };
        retention.note_watermark_async(watermark.clone()).await;
        let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let recorded = Arc::clone(&visits);
        *session.before_confirmation_store.lock().unwrap() = Some(Box::new(move || {
            recorded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));

        assert!(session
            .handle_session_event(
                Some(SessionEvent::Keepalive {
                    confirmed_watermark: Some(watermark),
                    confirmed_effects: None,
                }),
                &forwarder,
                &retention,
                &mut incoming,
                &mut state,
                None,
            )
            .await
            .is_none());
        assert_eq!(visits.load(std::sync::atomic::Ordering::SeqCst), 0);
        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn confirmation_store_wait_does_not_block_async_heartbeat() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        harness
            .store
            .ledger_admit_typed(&harness.peer_fp, &effect, 1, 10, 1000, 0, None, &mut || {
                true
            })
            .unwrap();
        // Recorded, so confirming it changes the stored ranges: a confirmation
        // that leaves them as they are is answered without a commit. The
        // empty body fits the one-byte reservation above.
        harness
            .store
            .ledger_record(&harness.peer_fp, &effect, "response", b"", false, 0)
            .unwrap();
        let commits = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        let (held_tx, held_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        harness
            .store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, move || {
                let _ = held_tx.send(());
                release_rx.recv().unwrap();
            });
        let store = Arc::clone(&harness.store);
        let peer_fp = harness.peer_fp.clone();
        let holder =
            tokio::task::spawn_blocking(move || store.ledger_flush_reachable_time(&peer_fp, 1));
        held_rx.await.unwrap();
        let (park, progress) = super::async_progress_probe::probe();
        *session.before_confirmation_store.lock().unwrap() = Some(Box::new(park));
        let task = tokio::spawn(async move {
            let event = SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: Some(vec![fed_core::frame::ConfirmedRange {
                    incarnation: INC_B.to_string(),
                    from: 1,
                    to: 1,
                }]),
            };
            let mut state = PeerSessionState::Active;
            assert!(session
                .handle_session_event(
                    Some(event),
                    &forwarder,
                    &retention,
                    &mut incoming,
                    &mut state,
                    None
                )
                .await
                .is_none());
            forwarder.shutdown();
        });
        let progressed = progress.await.unwrap();
        release_tx.send(()).unwrap();
        holder.await.unwrap().unwrap_err();
        task.await.unwrap();
        assert!(
            progressed,
            "confirmation blocked the async heartbeat until the store was released"
        );
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            commits + 1,
            "the confirmation must commit once after the store is released"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn pure_call_watermark_is_kept_without_a_commit_of_its_own() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 8,
        };
        // A watermark is recorded only for an incarnation the server already
        // holds ledger state for.
        harness
            .store
            .ledger_meta_set(&harness.peer_fp, INC_B, &crate::store::LedgerMeta::default())
            .unwrap();
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);
        session.shared.dispatch.enable_scripted_target_pins();

        session
            .on_frame(
                inbound_call_frame(
                    effect.clone(),
                    "remote",
                    false,
                    EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 4,
                    },
                ),
                &forwarder,
                &retention,
                &mut incoming,
            )
            .await;
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            commits_before
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(4)
        );
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );

        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn admission_fenced_call_enters_closing_and_ignores_buffered_catalog() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, forwarder, retention, mut outputs) = serving_path(&mut harness);
        session
            .link
            .admission
            .state
            .lock()
            .unwrap()
            .authority_generation += 1;
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 99_100,
        };
        let mut state = PeerSessionState::Active;
        let call = SessionEvent::Frame(inbound_call_frame(effect.clone(), "remote", false, effect));
        assert!(session
            .handle_session_event(
                Some(call),
                &forwarder,
                &retention,
                &mut outputs,
                &mut state,
                None
            )
            .await
            .is_none());
        assert_eq!(
            state,
            PeerSessionState::Closing,
            "admission-fenced call must enter closing"
        );
        let catalog = SessionEvent::Frame(FedFrame {
            header: FedHeader::Catalog { generation: 99 },
            body: b"{}".to_vec(),
        });
        assert!(session
            .handle_session_event(
                Some(catalog),
                &forwarder,
                &retention,
                &mut outputs,
                &mut state,
                None
            )
            .await
            .is_none());
        assert_eq!(session.link.provider_reconcile_completed_attempts(), 0);
        harness
            .wait_for_peer_bye("fed_admission_fenced", Duration::from_secs(30))
            .await;
        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn refused_mutating_call_keeps_its_watermark_via_fallback() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 9,
        };
        // A watermark is recorded only for an incarnation the server already
        // holds ledger state for.
        harness
            .store
            .ledger_meta_set(&harness.peer_fp, INC_B, &crate::store::LedgerMeta::default())
            .unwrap();
        let commits_before = harness.store.durable_transaction_commit_count();
        let (session, forwarder, retention, mut incoming) = serving_path(&mut harness);

        session
            .on_frame(
                inbound_call_frame(
                    effect.clone(),
                    "not-exposed",
                    true,
                    EffectRef {
                        incarnation: INC_B.to_string(),
                        seq: 5,
                    },
                ),
                &forwarder,
                &retention,
                &mut incoming,
            )
            .await;
        assert_eq!(incoming.recv().await.unwrap().kind, "error");
        assert_eq!(
            harness.store.durable_transaction_commit_count(),
            commits_before,
            "the watermark of a refused mutation waits for the next write of the ledger"
        );
        assert_eq!(
            harness
                .store
                .ledger_meta_get(&harness.peer_fp, INC_B)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(5)
        );
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );

        forwarder.shutdown();
        harness.cleanup();
    }
    #[cfg(test)]
    fn params(
        name: &str,
        incarnation: &str,
        features: &[&str],
        keepalive_interval_ms: u64,
    ) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: features
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }
    #[cfg(test)]
    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-runtime-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }
    #[cfg(test)]
    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-runtime-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[cfg(test)]
    fn audit_retention_event(seq: u64, ts_unix_ms: u64) -> AuditEvent {
        AuditEvent {
            ts_unix_ms,
            peer_fingerprint: "audit-retention-test-peer".to_string(),
            incarnation: "audit-retention-test-incarnation".to_string(),
            seq,
            module: "test".to_string(),
            tool: "audit_retention".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        }
    }
    #[cfg(test)]
    fn append_audit_retention_rows(store: &FedStore, count: usize, ts_unix_ms: u64) {
        let events = (0..count as u64)
            .map(|seq| audit_retention_event(seq, ts_unix_ms + seq))
            .collect::<Vec<_>>();
        store.append_audit_batch(&events).unwrap();
    }
    /// Wait on the REAL clock while yielding, because neither obvious wait
    /// works here.
    ///
    /// The prune runs through `spawn_blocking` into fsync-bound SQLite
    /// transactions, so it needs wall-clock milliseconds on a thread this task
    /// does not drive. A fixed count of `yield_now()` calls is a scheduler
    /// budget, not a time budget: it can be exhausted in microseconds, which
    /// passes on an idle machine and fails on a loaded runner.
    ///
    /// But `tokio::time` cannot supply the deadline either, because callers use
    /// `start_paused` for the worker's long poll interval. Under a paused clock
    /// the runtime auto-advances virtual time whenever it goes idle — and it is
    /// idle precisely while the blocking prune runs — so a `sleep` or `timeout`
    /// would expire instantly without the pruner having had any real time.
    ///
    /// So the deadline comes from `std::time::Instant`, which no test clock
    /// virtualizes, and progress comes from yielding, which does not advance
    /// the paused clock.
    #[cfg(test)]
    async fn wait_for_audit_count(store: &FedStore, expected_max: u64) {
        const DEADLINE: Duration = Duration::from_secs(30);
        let started = std::time::Instant::now();
        loop {
            if store.audit_len().unwrap() <= expected_max {
                return;
            }
            assert!(
                started.elapsed() < DEADLINE,
                "audit retention did not reach {expected_max} rows within {DEADLINE:?}; found {}",
                store.audit_len().unwrap()
            );
            tokio::task::yield_now().await;
        }
    }
    #[cfg(test)]
    fn spawn_test_audit_retention_worker(
        store: Arc<FedStore>,
        retention_ms: u64,
        max_rows: u64,
        shutdown: CancellationToken,
        wake: Arc<Notify>,
        poll_interval: Duration,
        max_batches_per_wake: usize,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(run_audit_retention_task(
            store,
            Arc::new(HealthState::default()),
            retention_ms,
            max_rows,
            shutdown,
            wake,
            poll_interval,
            max_batches_per_wake,
            None,
        ))
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_chain_fault_latches_pruning_and_degrades_without_fencing_federation() {
        let root = temp_dir("audit-corruption-latch");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 1200, 1);
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])
            .unwrap();
        // The latch is for a break whose evidence cannot be preserved; a file
        // where the evidence folder belongs makes that write fail.
        let breaks = root.join(crate::store::AUDIT_BREAKS_DIR);
        std::fs::remove_dir(&breaks).unwrap();
        std::fs::write(&breaks, b"").unwrap();
        let health = Arc::new(HealthState::default());
        health.set("peer", "established");
        let shutdown = CancellationToken::new();
        let wake = Arc::new(Notify::new());
        let worker = tokio::spawn(run_audit_retention_task(
            Arc::clone(&store),
            Arc::clone(&health),
            0,
            1000,
            shutdown.clone(),
            Arc::clone(&wake),
            Duration::from_millis(10),
            2,
            None,
        ));
        // Wait for events, not a fixed time: on a loaded build server the first
        // prune pass can take longer than any sleep. First the pass must select
        // its rows. Then give it time to report the broken chain; if it never
        // does, fall through and let the health assertion below fail by name.
        tokio::time::timeout(Duration::from_secs(30), async {
            while store.audit_prune_target_selection_count() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("retention never selected rows to prune");
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            while health.snapshot()["audit"]["reason"] != "audit_chain_broken" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert_eq!(
            store.audit_len().unwrap(),
            1200,
            "corrupt audit evidence must survive retention"
        );
        assert_eq!(
            health.status(),
            (false, true),
            "audit fault degrades, never fails federation"
        );
        assert_eq!(health.snapshot()["audit"]["reason"], "audit_chain_broken");
        assert_eq!(health.snapshot()["audit"]["row_id"], 2);
        assert!(health.snapshot()["audit"]["evidence_file"].is_null());
        let selections = store.audit_prune_target_selection_count();
        // A pass that reads the retention snapshot ends by writing the oldest
        // retained row into health, so a
        // sentinel there that a pass overwrites marks a finished pass. The
        // first overwrite may come from a pass already running; the second
        // comes from a pass that started after the latch, and only such a
        // pass shows whether the latch holds.
        for _ in 0..2 {
            *health.audit_oldest_retained_ms.lock().unwrap() = Some(u64::MAX);
            wake.notify_one();
            tokio::time::timeout(Duration::from_secs(30), async {
                while *health.audit_oldest_retained_ms.lock().unwrap() == Some(u64::MAX) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("retention stopped running passes after the fault latched");
        }
        assert_eq!(
            store.audit_prune_target_selection_count(),
            selections,
            "fault latch stops further prune attempts"
        );
        store.append_audit(&audit_retention_event(1201, 2)).unwrap();
        assert_eq!(
            store.audit_len().unwrap(),
            1201,
            "audit fault must not fence normal appends"
        );
        shutdown.cancel();
        worker.await.unwrap();
        drop(conn);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn audit_low_water_preserves_normal_caps() {
        assert_eq!(audit_low_water(DEFAULT_AUDIT_MAX_ROWS), 375_000);
        assert_eq!(audit_low_water(4_000), 3_000);
    }
    #[cfg(test)]
    #[test]
    fn audit_low_water_at_sqlite_row_limit_is_finite() {
        let max_rows = i64::MAX as u64;
        let low_water = audit_low_water(max_rows);

        assert_eq!(low_water, 6_917_529_027_641_081_855);
        assert_ne!(low_water, 0);
        assert!(low_water < max_rows);
    }
    #[cfg(test)]
    async fn run_audit_retention_to_quiescence(
        store: &Arc<FedStore>,
        retention_ms: u64,
        max_rows: u64,
        max_batches_per_wake: usize,
    ) -> usize {
        let shutdown = CancellationToken::new();
        let mut continuation_target = None;
        for wake_count in 1..=100 {
            let outcome = run_audit_retention_wake(
                store,
                retention_ms,
                max_rows,
                &shutdown,
                max_batches_per_wake,
                continuation_target,
            )
            .await;
            continuation_target = outcome.continuation_target;
            if !outcome.self_reschedule {
                assert!(
                    continuation_target.is_none(),
                    "a quiescent worker must not retain an unfinished target"
                );
                return wake_count;
            }
        }
        panic!("audit retention did not quiesce within 100 wakes");
    }
    #[cfg(test)]
    fn audit_row_span(root: &Path) -> (Option<i64>, Option<i64>, u64) {
        let connection = rusqlite::Connection::open(root.join("store.db")).unwrap();
        connection
            .query_row(
                "SELECT MIN(row_id), MAX(row_id), COUNT(*) FROM fed_audit",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? as u64)),
            )
            .unwrap()
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_cap_cycle_carries_target_to_low_water_without_new_appends() {
        const MAX_ROWS: u64 = 4_000;
        const LOW_WATER: u64 = 3_000;
        const TOTAL_ROWS: usize = 4_001;
        const ROWS_TO_DELETE: u64 = TOTAL_ROWS as u64 - LOW_WATER;

        let root = temp_dir("audit-retention-cap-continuation");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, unix_now_ms().saturating_add(60_000));

        let wakes = run_audit_retention_to_quiescence(&store, u64::MAX, MAX_ROWS, 1).await;
        let expected_batches = ROWS_TO_DELETE.div_ceil(AUDIT_PRUNE_BATCH_ROWS);
        assert_eq!(
            wakes, expected_batches as usize,
            "one-batch wakes must match the exact number of bounded batches"
        );
        assert_eq!(
            store.audit_prune_target_selection_count(),
            1,
            "continuation batches must reuse the cap target selected by the first batch"
        );
        assert_eq!(store.audit_len().unwrap(), LOW_WATER);

        let (min_row_id, max_row_id, count) = audit_row_span(&root);
        assert_eq!(count, LOW_WATER);
        assert_eq!(
            max_row_id.unwrap() - min_row_id.unwrap() + 1,
            count as i64,
            "the retained suffix must remain contiguous"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_continuation_keeps_age_target_below_cap() {
        const TOTAL_ROWS: usize = 1_025;
        let root = temp_dir("audit-retention-age-continuation");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, 1);

        let wakes = run_audit_retention_to_quiescence(&store, 0, 10_000, 1).await;
        assert_eq!(
            wakes,
            (TOTAL_ROWS as u64).div_ceil(AUDIT_PRUNE_BATCH_ROWS) as usize
        );
        assert_eq!(
            store.audit_prune_target_selection_count(),
            1,
            "age-driven continuation must retain its initial logical target"
        );
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_backward_clock_reselects_age_target() {
        const ROWS_AFTER_FIRST_WAKE: u64 = 903;
        const TOTAL_ROWS: usize = (AUDIT_PRUNE_BATCH_ROWS * AUDIT_MAX_BATCHES_PER_WAKE as u64
            + ROWS_AFTER_FIRST_WAKE) as usize;
        const INITIAL_NOW_MS: u64 = 10_000;
        const BACKWARD_NOW_MS: u64 = 1_000;

        let root = temp_dir("audit-retention-backward-age");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, 2_000);
        let shutdown = CancellationToken::new();

        let first_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            10_000,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            INITIAL_NOW_MS,
            None,
        )
        .await;
        assert!(first_wake.self_reschedule);
        assert_eq!(store.audit_len().unwrap(), ROWS_AFTER_FIRST_WAKE);

        let second_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            10_000,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            BACKWARD_NOW_MS,
            first_wake.continuation_target,
        )
        .await;
        assert!(!second_wake.self_reschedule);
        assert_eq!(second_wake.continuation_target, None);
        assert_eq!(
            store.audit_len().unwrap(),
            ROWS_AFTER_FIRST_WAKE,
            "rows that re-entered the retention window must survive"
        );
        assert_eq!(
            store.audit_prune_target_selection_count(),
            2,
            "only the age component is selected again after the lower cutoff"
        );

        let (min_row_id, max_row_id, count) = audit_row_span(&root);
        assert_eq!(count, ROWS_AFTER_FIRST_WAKE);
        assert_eq!(
            max_row_id.unwrap() - min_row_id.unwrap() + 1,
            count as i64,
            "the retained rows must remain one contiguous suffix"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_steady_clock_age_drain_reuses_target_to_low_water() {
        const MAX_ROWS: u64 = 1_000;
        const LOW_WATER: u64 = 750;
        const OLD_ROWS: usize = 4_249;
        const RECENT_ROWS: usize = LOW_WATER as usize;
        const NOW_MS: u64 = 10_000;

        let root = temp_dir("audit-retention-steady-age");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, OLD_ROWS, 1_000);
        let recent = (0..RECENT_ROWS as u64)
            .map(|offset| audit_retention_event(OLD_ROWS as u64 + offset, 20_000_u64 + offset))
            .collect::<Vec<_>>();
        store.append_audit_batch(&recent).unwrap();
        let shutdown = CancellationToken::new();

        let first_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            MAX_ROWS,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            NOW_MS,
            None,
        )
        .await;
        assert!(first_wake.self_reschedule);
        let second_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            MAX_ROWS,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            NOW_MS,
            first_wake.continuation_target,
        )
        .await;

        assert!(!second_wake.self_reschedule);
        assert_eq!(second_wake.continuation_target, None);
        assert_eq!(store.audit_len().unwrap(), LOW_WATER);
        assert_eq!(
            store.audit_prune_target_selection_count(),
            1,
            "an unchanged cutoff must reuse the original target across both wakes"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_backward_clock_preserves_cap_target() {
        const MAX_ROWS: u64 = 1_000;
        const LOW_WATER: u64 = 750;
        const TOTAL_ROWS: usize = 1_300;

        let root = temp_dir("audit-retention-backward-cap");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, 20_000);
        let shutdown = CancellationToken::new();

        let first_wake =
            run_audit_retention_wake_with_clock(&store, 1, MAX_ROWS, &shutdown, 1, 10_000, None)
                .await;
        assert!(first_wake.self_reschedule);
        assert_eq!(
            store.audit_len().unwrap(),
            TOTAL_ROWS as u64 - AUDIT_PRUNE_BATCH_ROWS
        );
        assert!(
            store.audit_len().unwrap() <= MAX_ROWS,
            "the first batch must drop below the cap before the carried boundary is exhausted"
        );

        let second_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            MAX_ROWS,
            &shutdown,
            1,
            1_000,
            first_wake.continuation_target,
        )
        .await;
        assert!(!second_wake.self_reschedule);
        assert_eq!(second_wake.continuation_target, None);
        assert_eq!(
            store.audit_len().unwrap(),
            LOW_WATER,
            "the carried cap boundary must finish after a backward clock step"
        );

        let (min_row_id, max_row_id, count) = audit_row_span(&root);
        assert_eq!(count, LOW_WATER);
        assert_eq!(max_row_id.unwrap() - min_row_id.unwrap() + 1, count as i64);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_forward_clock_reuses_age_target() {
        const ROWS_AFTER_FIRST_WAKE: u64 = 903;
        const TOTAL_ROWS: usize = (AUDIT_PRUNE_BATCH_ROWS * AUDIT_MAX_BATCHES_PER_WAKE as u64
            + ROWS_AFTER_FIRST_WAKE) as usize;

        let root = temp_dir("audit-retention-forward-age");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, 2_000);
        let shutdown = CancellationToken::new();

        let first_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            10_000,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            10_000,
            None,
        )
        .await;
        assert!(first_wake.self_reschedule);
        assert_eq!(store.audit_len().unwrap(), ROWS_AFTER_FIRST_WAKE);

        let second_wake = run_audit_retention_wake_with_clock(
            &store,
            1,
            10_000,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            11_000,
            first_wake.continuation_target,
        )
        .await;
        assert!(!second_wake.self_reschedule);
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.audit_prune_target_selection_count(),
            1,
            "a higher cutoff must keep the original age target"
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// One retention wake with the bounded age clock the worker uses.
    #[cfg(test)]
    async fn bounded_age_wake(store: &Arc<FedStore>, now_ms: u64, clock: &mut AuditAgeClock) {
        let limits = (
            fed_core::profile::DEFAULT_AUDIT_RETENTION_MS,
            fed_core::profile::DEFAULT_AUDIT_MAX_ROWS,
        );
        let mut previous = limits;
        run_audit_retention_batches(
            store,
            || limits,
            &mut previous,
            &CancellationToken::new(),
            AUDIT_MAX_BATCHES_PER_WAKE,
            now_ms,
            None,
            clock,
            &mut PruneLog::default(),
        )
        .await;
    }
    #[cfg(test)]
    fn first_retained_ts(root: &std::path::Path) -> i64 {
        // A short-lived connection, closed before the test removes its
        // directory (Windows refuses to delete an open file).
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.query_row(
            "SELECT ts_unix_ms FROM fed_audit ORDER BY row_id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }
    /// Age pruning may not move faster than real time. With the clock stepped
    /// 31 days ahead every row is older than `now - retention`, but a process
    /// that has just started has measured no time, so it prunes nothing; after
    /// an hour of uptime it may move the cutoff four hours past its base.
    #[cfg(test)]
    #[tokio::test]
    async fn a_forward_clock_step_prunes_audit_rows_no_faster_than_real_time() {
        const HOUR_MS: u64 = 3_600_000;
        let root = temp_dir("audit-retention-clock-step");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let now = unix_now_ms();
        let oldest = now - 72 * HOUR_MS;
        // One row an hour for the last three days, the oldest first.
        let rows = (0..72_u64)
            .map(|hour| audit_retention_event(hour, oldest + hour * HOUR_MS))
            .collect::<Vec<_>>();
        store.append_audit_batch(&rows).unwrap();
        // Half an hour before the oldest row, so the few milliseconds a test
        // takes cannot carry the cutoff past a row on the first wake.
        store
            .audit_age_cutoff_advance((oldest - HOUR_MS / 2) as i64)
            .unwrap();
        let stepped = now + 31 * 24 * HOUR_MS;

        bounded_age_wake(&store, stepped, &mut AuditAgeClock::default()).await;
        assert_eq!(store.audit_len().unwrap(), 72, "a fresh start grants nothing");

        let mut clock = AuditAgeClock::with_elapsed(Duration::from_secs(3_600));
        bounded_age_wake(&store, stepped, &mut clock).await;
        assert_eq!(
            store.audit_len().unwrap(),
            68,
            "an hour of uptime moves the cutoff four hours, past four hourly rows"
        );
        assert!(first_retained_ts(&root) as u64 >= oldest + 4 * HOUR_MS);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// An age pass stores how far it advanced even when it deletes nothing.
    /// A stored base days behind the oldest row used to stay there forever,
    /// since only a deleting prune moved it.
    #[cfg(test)]
    #[tokio::test]
    async fn an_age_pass_that_deletes_nothing_still_advances_the_stored_base() {
        const DAY_MS: i64 = 86_400_000;
        let root = temp_dir("audit-retention-age-stall");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let now = unix_now_ms();
        let oldest = now as i64 - 40 * DAY_MS;
        store
            .append_audit_batch(&[audit_retention_event(0, oldest as u64)])
            .unwrap();
        let base = oldest - 10 * DAY_MS;
        store.audit_age_cutoff_advance(base).unwrap();

        let mut clock = AuditAgeClock::with_elapsed(Duration::from_secs(86_400));
        bounded_age_wake(&store, now, &mut clock).await;
        assert_eq!(store.audit_len().unwrap(), 1, "the row is still past the cutoff");
        let stored = store.audit_age_cutoff_base_or_init(0).unwrap();
        assert!(
            stored >= base + 4 * DAY_MS,
            "the base advanced four days for one day of uptime: {stored} vs {base}"
        );
        assert!(stored < oldest);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// An idle wake on a young store commits nothing. The cutoff moves 30
    /// seconds a wake, nothing is old enough to prune, and the stored base is
    /// written again only once the cutoff has moved an hour past it.
    #[cfg(test)]
    #[tokio::test]
    async fn idle_retention_wakes_on_a_young_store_leave_the_age_base_alone() {
        const HOUR_MS: u64 = 3_600_000;
        let root = temp_dir("audit-retention-idle-age-base");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let now = unix_now_ms();
        store
            .append_audit_batch(&[audit_retention_event(0, now)])
            .unwrap();
        // A process that has run for a day: the bound no longer holds the cutoff.
        let mut clock = AuditAgeClock::with_elapsed(Duration::from_secs(86_400));
        bounded_age_wake(&store, now, &mut clock).await;
        let first = store.audit_age_cutoff_base_or_init(0).unwrap();
        let mut bases = Vec::new();
        for wake in 1..=4_u64 {
            // The worker's 30 s poll with nothing appended in between.
            bounded_age_wake(&store, now + wake * 30_000, &mut clock).await;
            bases.push(store.audit_age_cutoff_base_or_init(0).unwrap());
        }
        assert_eq!(bases, vec![first; 4], "an idle wake wrote the age base");
        bounded_age_wake(&store, now + HOUR_MS, &mut clock).await;
        assert_eq!(
            store.audit_age_cutoff_base_or_init(0).unwrap(),
            first + HOUR_MS as i64,
            "an hour of cutoff movement is written"
        );
        assert_eq!(store.audit_len().unwrap(), 1, "nothing was pruned");
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// A cutoff that is about to delete rows by age is written first, however
    /// little it moved.
    #[cfg(test)]
    #[tokio::test]
    async fn an_age_cutoff_that_prunes_rows_is_written_even_when_it_moved_little() {
        let root = temp_dir("audit-retention-age-base-prune");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let now = unix_now_ms();
        let wall_cutoff = (now - fed_core::profile::DEFAULT_AUDIT_RETENTION_MS) as i64;
        let old = (wall_cutoff - 10_000) as u64;
        store
            .append_audit_batch(&[
                audit_retention_event(0, old),
                audit_retention_event(1, now),
            ])
            .unwrap();
        store.audit_age_cutoff_advance(old as i64 - 1).unwrap();
        let mut clock = AuditAgeClock::with_elapsed(Duration::from_secs(86_400));
        bounded_age_wake(&store, now, &mut clock).await;
        assert_eq!(store.audit_len().unwrap(), 1, "the old row was pruned");
        assert_eq!(store.audit_age_cutoff_base_or_init(0).unwrap(), wall_cutoff);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_below_low_water_is_idle_without_self_reschedule() {
        let root = temp_dir("audit-retention-idle-positive-control");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 100, unix_now_ms().saturating_add(60_000));

        let wakes = run_audit_retention_to_quiescence(&store, u64::MAX, 1_000, 1).await;
        assert_eq!(wakes, 1, "an idle worker must not self-reschedule");
        assert_eq!(store.audit_len().unwrap(), 100);
        assert_eq!(
            store.audit_prune_target_selection_count(),
            0,
            "the idle status check must not start a drain cycle"
        );

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_wake_never_exceeds_eight_batches() {
        const MAX_ROWS: u64 = 4_000;
        const LOW_WATER: u64 = 3_000;
        const TOTAL_ROWS: usize = 8_200;
        const FIRST_WAKE_DELETES: u64 = AUDIT_PRUNE_BATCH_ROWS * AUDIT_MAX_BATCHES_PER_WAKE as u64;

        let root = temp_dir("audit-retention-eight-batch-ceiling");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, TOTAL_ROWS, unix_now_ms().saturating_add(60_000));
        let shutdown = CancellationToken::new();

        let first_wake = run_audit_retention_wake(
            &store,
            u64::MAX,
            MAX_ROWS,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            None,
        )
        .await;
        assert!(first_wake.self_reschedule);
        assert!(first_wake.continuation_target.is_some());
        assert_eq!(
            store.audit_len().unwrap(),
            TOTAL_ROWS as u64 - FIRST_WAKE_DELETES,
            "one wake must stop after exactly eight bounded batches"
        );

        let second_wake = run_audit_retention_wake(
            &store,
            u64::MAX,
            MAX_ROWS,
            &shutdown,
            AUDIT_MAX_BATCHES_PER_WAKE,
            first_wake.continuation_target,
        )
        .await;
        assert!(!second_wake.self_reschedule);
        assert_eq!(second_wake.continuation_target, None);
        assert_eq!(store.audit_len().unwrap(), LOW_WATER);
        assert_eq!(store.audit_prune_target_selection_count(), 1);

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_worker_failure_is_fail_open_and_recovers() {
        let root = temp_dir("audit-retention-fail-open");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let wake = Arc::new(Notify::new());
        let append_wake = Arc::clone(&wake);
        store.register_audit_prune_wake(move || append_wake.notify_one());
        append_audit_retention_rows(&store, 1_200, 1);
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failed_hook = Arc::clone(&failed);
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeAuditPruneCheckpointUpsert, move || {
                failed_hook.store(true, AtomicOrdering::SeqCst);
            });

        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            wake,
            Duration::from_secs(60),
            2,
        );
        // The failed prune gives the store back first and only then asks to be
        // woken by the next append. An append in between wakes nobody, and the
        // worker tries again after its poll interval.
        tokio::time::timeout(Duration::from_secs(30), async {
            while !(failed.load(AtomicOrdering::SeqCst) && store.next_audit_append_wakes()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the prune did not fail");
        assert_eq!(store.audit_len().unwrap(), 1_200);

        // A notifier or prune failure cannot make the next committed append
        // fail; the append also provides a fresh best-effort worker wake.
        store
            .append_audit(&audit_retention_event(2_000, 2_000))
            .unwrap();
        wait_for_audit_count(&store, 750).await;
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_converges_across_bounded_wakes() {
        let root = temp_dir("audit-retention-convergence");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let wake = Arc::new(Notify::new());
        let append_wake = Arc::clone(&wake);
        store.register_audit_prune_wake(move || append_wake.notify_one());
        append_audit_retention_rows(&store, 2_000, 1);

        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            wake,
            Duration::from_secs(60),
            2,
        );
        wait_for_audit_count(&store, 750).await;
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_self_reschedules_without_new_appends() {
        const MAX_ROWS: u64 = 4_000;
        const LOW_WATER: u64 = 3_000;
        let root = temp_dir("audit-retention-self-reschedule");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 4_001, unix_now_ms().saturating_add(60_000));
        let wake = Arc::new(Notify::new());
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            u64::MAX,
            MAX_ROWS,
            shutdown.clone(),
            Arc::clone(&wake),
            Duration::from_secs(60),
            1,
        );
        wake.notify_one();
        wait_for_audit_count(&store, LOW_WATER).await;
        assert_eq!(store.audit_len().unwrap(), LOW_WATER);
        assert_eq!(store.audit_prune_target_selection_count(), 1);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn audit_retention_worker_poll_recovers_a_lost_append_signal() {
        let root = temp_dir("audit-retention-poll-recovery");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 1_200, 1);
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            1_000,
            shutdown.clone(),
            Arc::new(Notify::new()),
            Duration::from_millis(5),
            2,
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        wait_for_audit_count(&store, 750).await;
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn audit_retention_worker_age_backlog_stays_bounded_and_drains() {
        let root = temp_dir("audit-retention-age-backlog");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        append_audit_retention_rows(&store, 2_000, 1);
        // Age pruning may advance only four times faster than real time from
        // its stored base, so a base at the oldest row (1970 here) would take
        // decades to reach the cutoff. Start from a base already at the
        // cutoff, as a store that has kept pruning would have.
        store
            .audit_age_cutoff_advance(unix_now_ms() as i64 - 3_600_000)
            .unwrap();
        let wake = Arc::new(Notify::new());
        let shutdown = CancellationToken::new();
        let worker = spawn_test_audit_retention_worker(
            Arc::clone(&store),
            3_600_000,
            3_000,
            shutdown.clone(),
            Arc::clone(&wake),
            Duration::from_secs(60),
            1,
        );
        wake.notify_one();
        wait_for_audit_count(&store, 0).await;
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );
        shutdown.cancel();
        worker.await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    fn peer_for_tombstone_test(public_key: PublicKey) -> Peer {
        Peer {
            name: "tombstone-test-peer".to_string(),
            public_key,
            address: None,
            expose: Vec::new(),
            share_operations: Vec::new(),
            expose_profile: None,
            bind_identity: BindIdentityConfig {
                session: "tombstone-test".to_string(),
            },
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
            default_deadline_ms: DEFAULT_DEADLINE_MS,
            ledger_retention_grace_ms: DEFAULT_LEDGER_RETENTION_GRACE_MS,
            max_ledger_rows_per_peer: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            max_ledger_bytes_per_peer: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            ledger_dispatch_max_ms: DEFAULT_DEADLINE_MS.saturating_mul(2).min(7_200_000),
            reconnect_grace_ms: DEFAULT_RECONNECT_GRACE_MS,
        }
    }
    #[cfg(test)]
    fn store_with_malformed_tombstone(peer: PublicKey) -> (PathBuf, Arc<FedStore>) {
        let root = temp_dir("tombstone-lookup-error");
        let store_descriptor = descriptor(&root);
        drop(FedStore::open(&store_descriptor).unwrap());
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute(
            "INSERT INTO rdv_tombstones
                (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms, record_json, created_ms)
             VALUES (?1, 'enrollment', '1', '1', 'not-json', 0)",
            rusqlite::params![peer.to_hex()],
        )
        .unwrap();
        (root, Arc::new(FedStore::open(&store_descriptor).unwrap()))
    }
    #[cfg(test)]
    fn startup_call_event(seq: u64, body_len: usize) -> SessionEvent {
        SessionEvent::Frame(FedFrame {
            header: FedHeader::Call {
                deferred: None,
                origin: None,
                on_behalf_of: None,
                effect: EffectRef {
                    incarnation: INC_B.to_string(),
                    seq,
                },
                module: "remote".to_string(),
                surface: CallSurface::Tool,
                mutating: Some(false),
                confirmed_watermark: None,
                confirmed_effects: None,
                deadline_ms: 30_000,
                framed: false,
            },
            body: vec![b'x'; body_len],
        })
    }
    #[cfg(test)]
    fn startup_event_seq(event: SessionEvent) -> u64 {
        match event {
            SessionEvent::Frame(FedFrame {
                header: FedHeader::Call { on_behalf_of: None, effect, .. },
                ..
            }) => effect.seq,
            other => panic!("expected buffered call, got {other:?}"),
        }
    }
    #[cfg(test)]
    async fn send_peer_wire_frame(harness: &mut Harness, header: Vec<u8>, body: &[u8]) {
        harness
            .peer_noise
            .send_all(
                &mut harness.peer_stream,
                &encode_frame(&header, body).unwrap(),
            )
            .await
            .unwrap();
    }
    #[cfg(test)]
    async fn send_peer_effect_status(harness: &mut Harness, effect: &EffectRef) {
        send_peer_wire_frame(
            harness,
            effect_status_header(&effect.incarnation, effect.seq),
            &[],
        )
        .await;
    }
    #[cfg(test)]
    async fn send_peer_effect_status_result(harness: &mut Harness, frame: FedFrame) {
        let FedFrame {
            header:
                FedHeader::EffectStatusResult {
                    effect,
                    status,
                    k,
                    body_omitted,
                    ledger_complete,
                    running: _,
                    ledger_epoch,
                },
            body,
        } = frame
        else {
            panic!("expected effect_status_result frame");
        };
        send_peer_wire_frame(
            harness,
            effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                &ledger_epoch,
                status,
                k,
                body_omitted,
                ledger_complete,
            ),
            &body,
        )
        .await;
    }
    #[cfg(test)]
    async fn next_effect_status_frame(harness: &mut Harness, within: Duration) -> FedFrame {
        let deadline = Instant::now() + within;
        loop {
            let frame = harness
                .next_peer_frame(deadline.saturating_duration_since(Instant::now()))
                .await;
            if matches!(
                &frame.header,
                FedHeader::EffectStatus { .. } | FedHeader::EffectStatusResult { .. }
            ) {
                return frame;
            }
        }
    }
    #[cfg(test)]
    async fn wait_for_dispatched_calls(
        dispatch: &ConsumerDispatchShared,
        expected: usize,
        message: &str,
    ) {
        timeout(Duration::from_secs(30), async {
            while dispatch.dispatched_calls() != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(message);
    }
    #[cfg(test)]
    fn insert_recovery_effect_for_responder(
        origin: &Harness,
        responder: &Harness,
        seq: u64,
        body: &[u8],
    ) -> EffectRef {
        let effect = EffectRef {
            incarnation: origin.store.incarnation().to_string(),
            seq,
        };
        origin
            .store
            .send_log_intent(
                &origin.peer_fp,
                "peer-incarnation",
                responder.store.ledger_epoch(),
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        origin
            .store
            .send_log_settle(&effect, "response", body)
            .unwrap();
        responder
            .store
            .ledger_admit_typed(
                &responder.peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        responder
            .store
            .ledger_record(&responder.peer_fp, &effect, "response", body, false, 0)
            .unwrap();
        effect
    }
    #[cfg(test)]
    #[test]
    fn startup_watermarks_consume_the_event_count_budget() {
        let aggregate = Arc::new(StartupBufferBudget::new(1024));
        let mut queue = StartupEventQueue::with_policy(
            StartupBufferPolicy {
                event_limit: 1,
                session_byte_limit: 1024,
            },
            aggregate,
        );
        let first = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        let second = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 2,
        };

        assert!(queue
            .try_push(SessionEvent::Keepalive {
                confirmed_watermark: Some(first),
                confirmed_effects: None
            })
            .is_ok());
        assert_eq!(
            queue.try_push(SessionEvent::Keepalive {
                confirmed_watermark: Some(second),
                confirmed_effects: None
            }),
            Err(StartupBufferOverflow::EventCount)
        );
        assert_eq!(queue.events.len(), 1);
        assert_eq!(queue.retained_body_bytes, 0);
    }
    #[cfg(test)]
    #[test]
    fn startup_process_byte_quota_is_shared_and_released() {
        let aggregate = Arc::new(StartupBufferBudget::new(6));
        let policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 8,
        };
        let mut first = StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        let mut second = StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));

        assert!(first.try_push(startup_call_event(1, 4)).is_ok());
        assert!(second.try_push(startup_call_event(2, 2)).is_ok());
        assert_eq!(aggregate.retained_body_bytes(), 6);
        assert_eq!(
            second.try_push(startup_call_event(3, 1)),
            Err(StartupBufferOverflow::ProcessBytes)
        );
        assert_eq!(second.events.len(), 1);

        assert_eq!(startup_event_seq(first.pop_front().unwrap()), 1);
        assert_eq!(aggregate.retained_body_bytes(), 2);
        assert!(second.try_push(startup_call_event(3, 1)).is_ok());
        assert_eq!(aggregate.retained_body_bytes(), 3);
        drop(first);
        drop(second);
        assert_eq!(aggregate.retained_body_bytes(), 0);
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_process_quota_exhaustion_closes_the_second_session() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, mut driver_events, _dispatch, _link) = harness.peer_session(None, None);
        let aggregate = Arc::new(StartupBufferBudget::new(6));
        let policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 8,
        };
        let mut first_session_queue =
            StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        assert!(first_session_queue
            .try_push(startup_call_event(1, 4))
            .is_ok());

        let mut second_session_queue =
            StartupEventQueue::with_policy(policy, Arc::clone(&aggregate));
        let pending = pending_status_queries();
        let (pending_tx, pending_rx) = oneshot::channel();
        pending.lock().await.insert(
            EffectRef {
                incarnation: INC_B.to_string(),
                seq: 99,
            },
            pending_tx,
        );
        let (event_tx, mut event_rx) = mpsc::channel(1);
        event_tx.send(startup_call_event(2, 3)).await.unwrap();
        // After the synthetic overflow, forward the real driver's terminal
        // event so the owner can wait for its graceful close to finish.
        let forward_events = tokio::spawn(async move {
            while let Some(event) = driver_events.recv().await {
                if event_tx.send(event).await.is_err() {
                    break;
                }
            }
        });
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let catalog_rx = session.shared.catalog_tx.subscribe();

        let reason = timeout(
            Duration::from_secs(30),
            session.wait_for_startup_barrier(
                &mut event_rx,
                &mut second_session_queue,
                StartupBarrier {
                    done: barrier_rx,
                    pending_status: Arc::clone(&pending),
                },
                &catalog_rx,
            ),
        )
        .await
        .expect("process quota overflow must finish closing the driver");

        harness
            .wait_for_peer_bye(STARTUP_BUFFER_OVERFLOW_BYE, Duration::from_secs(30))
            .await;
        assert!(matches!(
            reason,
            Some(CloseReason::LocalBye { code }) if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert_eq!(aggregate.retained_body_bytes(), 4);
        assert!(second_session_queue.events.is_empty());
        assert!(pending.lock().await.is_empty());
        assert!(pending_rx.await.is_err());
        assert!(barrier_tx.send(()).is_err());
        drop(first_session_queue);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        forward_events.await.unwrap();
        harness.cleanup();
    }
