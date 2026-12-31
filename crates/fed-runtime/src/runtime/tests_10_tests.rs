
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn soft_membership_drain_deadline_bounds_a_missing_terminal() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let drain_budget = Duration::from_millis(session.peer.ledger_dispatch_max_ms)
            + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let held_dispatch = hold_test_inbound_dispatch(&harness.admission);
        assert_eq!(harness.admission.inbound_dispatches(), 1);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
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
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let started = Instant::now();

        latch_test_local_membership(&harness, false);
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: false })
            .await;
        assert!(manager_task.await.unwrap());
        let elapsed = started.elapsed();
        assert!(
            elapsed <= drain_budget + Duration::from_secs(1),
            "closure exceeded the bounded drain: {elapsed:?}"
        );

        drop(held_dispatch);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn hard_membership_fence_closes_without_waiting_for_dispatch_drain() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let drain_budget = Duration::from_millis(session.peer.ledger_dispatch_max_ms)
            + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let held_dispatch = hold_test_inbound_dispatch(&harness.admission);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let control = PeerControlHandle { tx: control_tx };
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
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
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let started = Instant::now();

        latch_test_local_membership(&harness, true);
        control
            .send(PeerControl::LocalMembershipChanged { hard_fence: true })
            .await;
        harness
            .wait_for_peer_bye(
                SENDER_MEMBERSHIP_FENCED_BYE,
                drain_budget + Duration::from_secs(1),
            )
            .await;
        assert!(manager_task.await.unwrap());
        assert!(
            started.elapsed() < drain_budget,
            "a hard fence must not advance through the dispatch-drain timer"
        );

        drop(held_dispatch);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn snapshot_withdrawal_drops_queued_mutation_without_ledger_row() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, driver_events, dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let (session_events, queued, release, bridge) = hold_first_call_event(driver_events);
        let session_task = harness.spawn_production_session(session, session_events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let snapshot_runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        only_listed_by_the_account(&snapshot_runtime, peer.public_key);
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::RendezvousDiscovered,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 41,
        };

        harness.send_mutating_call(&effect).await;
        timeout(Duration::from_secs(30), queued)
            .await
            .expect("the driver did not decode the queued mutation")
            .unwrap();
        assert!(snapshot_runtime.apply_registry_snapshot(&[], 1).await);
        harness
            .wait_for_peer_bye(SNAPSHOT_ABSENT_BYE, Duration::from_secs(30))
            .await;
        release.send(()).unwrap();

        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("snapshot withdrawal did not close the session")
            .unwrap());
        bridge.await.unwrap();
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &effect)
                .unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a call decoded before withdrawal but dispatched after it must never execute"
        );
        assert_eq!(dispatch.dispatched_calls(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn authoritative_snapshot_withdrawal_sends_bye_and_closes_session() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let session_task = harness.spawn_production_session(session, events);
        let (control_tx, control_rx) = mpsc::channel(1);
        let snapshot_runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        only_listed_by_the_account(&snapshot_runtime, peer.public_key);
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (manager, active) = snapshot_manager_for_test(
            PeerRuntime {
                shared,
                peer,
                origin: PeerOrigin::RendezvousDiscovered,
                admission: Arc::clone(&harness.admission),
                mutating_lane: Arc::clone(&harness.lane),
                accepted_rx,
                control_rx,
            },
            harness.handle.clone(),
            harness.negotiated.clone(),
            session_task,
        );
        let manager_task = tokio::spawn(apply_one_snapshot_control(manager, active));

        assert!(snapshot_runtime.apply_registry_snapshot(&[], 1).await);
        harness
            .wait_for_peer_bye(SNAPSHOT_ABSENT_BYE, Duration::from_secs(30))
            .await;
        assert!(timeout(Duration::from_secs(30), manager_task)
            .await
            .expect("snapshot withdrawal left the session task running")
            .unwrap());
        harness.cleanup();
    }
    /// A signed snapshot releases every restored device it lists, including a
    /// device whose row the client could not accept (`retained`), but only
    /// when it is bound to this computer's account. The daemon's in-memory
    /// hold follows at once, the released device's dialer is woken, and a
    /// device the snapshot omits stays refused new sessions.
    #[cfg(test)]
    #[tokio::test]
    async fn a_committed_registry_snapshot_releases_listed_restored_devices() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let shared = Arc::clone(&session.shared);
        let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("restore-hold", [9; 32]).pin();
        shared
            .store
            .set_enrollment_field("account_id", &serde_json::json!("account-restore"))
            .unwrap();
        shared
            .store
            .set_enrollment_field("account_signing_key", &serde_json::json!(pin))
            .unwrap();
        shared
            .store
            .qr_select_vault_credential(true, unix_now_ms())
            .unwrap();
        let binding =
            cortexkit_fed_client::control::account_binding_for_pin("account-restore", &pin);
        let omitted = DeviceKeypair::generate().unwrap().public();
        for key in [peer.public_key, omitted] {
            shared.store.hold_restored_device_for_test(key);
        }
        shared
            .roster
            .set_restore_unconfirmed(shared.store.trust_restore_unconfirmed_keys().unwrap());
        // The roster row's content does not matter here; only the hold does.
        let entry = RosterEntry::local(LocalTrust::Verified, 1);
        let (control_tx, mut control_rx) = mpsc::channel(4);
        let snapshot_runtime = snapshot_runtime_for_test(
            Arc::clone(&shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        assert!(!shared
            .roster
            .org_session_admission_fresh(peer.public_key, &entry, unix_now_ms()));
        let retained = std::collections::HashSet::from([peer.public_key]);

        // A snapshot bound to no account, or another one, releases nothing.
        for wrong in [None, Some("another-account".to_string())] {
            snapshot_runtime
                .apply_registry_snapshot_retaining(&[], 1, wrong, &retained)
                .await;
            assert!(shared.roster.restore_unconfirmed(peer.public_key));
        }

        snapshot_runtime
            .apply_registry_snapshot_retaining(&[], 2, Some(binding), &retained)
            .await;
        assert!(!shared.roster.restore_unconfirmed(peer.public_key));
        assert!(shared.roster.restore_unconfirmed(omitted));
        assert!(shared
            .roster
            .org_session_admission_fresh(peer.public_key, &entry, unix_now_ms()));
        let mut woken = false;
        while let Ok(command) = control_rx.try_recv() {
            woken |= matches!(command, PeerControl::CandidatesRefreshed);
        }
        assert!(woken, "the released device's dialer is woken");
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn authoritative_snapshot_present_peer_keeps_serving_and_ledgers_mutation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let snapshot_runtime = snapshot_runtime_for_test(
            Arc::clone(&session.shared),
            &peer,
            Arc::clone(&harness.admission),
            control_tx,
        );
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 42,
        };

        assert!(
            snapshot_runtime
                .apply_registry_snapshot(&[snapshot_registry_row(peer.public_key)], 1)
                .await
        );
        assert!(
            control_rx.try_recv().is_err(),
            "a present peer must not receive snapshot-withdrawal control"
        );

        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            harness.peer_fp.clone(),
        ));
        let ledger_admission: Arc<dyn EffectAdmission> =
            Arc::new(LedgerAdmission::with_reachability(
                Arc::clone(&session.shared.store),
                session.shared.store.ledger_test_peer_key("ledger-admission").unwrap(),
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
                reachability,
                Arc::clone(&link.effect_registry),
            ));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut terminals) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
            Arc::clone(&dispatch),
            ledger_admission,
            Arc::clone(&session.shared.store),
            harness.peer_fp.clone(),
            Arc::clone(&link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            true,
            session.negotiated.peer_max_body_bytes,
            Some(Arc::clone(&harness.admission)),
            session.shared.catalog_tx.subscribe(),
            out,
        ));
        let permit = harness
            .admission
            .inbound_permit(session.admission_generation, session.authority_generation)
            .expect("present peer retains inbound admission");
        let _dispatch_guard = permit
            .admit_dispatch()
            .expect("present peer retains dispatch admission");
        forwarder
            .on_call(
                &peer,
                InboundCall {
                    on_behalf_of: None,
                    origin: None,
                    peer_call_origin_v1: false,
                    effect: effect.clone(),
                    module: "remote".to_string(),
                    surface: CallSurface::Tool,
                    mutating: Some(true),
                    confirmed_watermark: None,
                    peer_mgmt_v1: false,
                    authority_snapshot: permit.snapshot.clone(),
                    deadline_ms: 30_000,
                    framed: false,
                    body: call_body("mutate"),
                },
            )
            .await;
        timeout(Duration::from_secs(30), terminals.recv())
            .await
            .expect("the present peer's mutation did not produce a terminal")
            .expect("the present peer's terminal channel closed");

        assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 1);
        assert!(matches!(
            harness.store.ledger_lookup(&harness.peer_fp, &effect),
            Ok(LedgerAnswer::Recorded { .. })
        ));
        forwarder.shutdown();
        harness.cleanup();
    }
    /// The forwarder's early checks read the authority snapshot taken when the
    /// call arrived; the final-start fence re-reads the live authority just
    /// before a ledgered call is admitted. A peer tombstoned after the snapshot
    /// (the snapshot carries no tombstone bit, so every early check passes)
    /// must be refused by that fence, and nothing may be admitted or run.
    #[cfg(test)]
    #[tokio::test]
    async fn forwarder_refuses_a_ledgered_call_when_the_final_start_fence_fails() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, link) = harness.peer_session(None, None);
        let peer = Arc::clone(&session.peer);
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&session.shared.store),
            harness.peer_fp.clone(),
        ));
        let ledger_admission: Arc<dyn EffectAdmission> =
            Arc::new(LedgerAdmission::with_reachability(
                Arc::clone(&session.shared.store),
                session.shared.store.ledger_test_peer_key("ledger-admission").unwrap(),
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
                reachability,
                Arc::clone(&link.effect_registry),
            ));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut terminals) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
            Arc::clone(&dispatch),
            ledger_admission,
            Arc::clone(&session.shared.store),
            harness.peer_fp.clone(),
            Arc::clone(&link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            true,
            session.negotiated.peer_max_body_bytes,
            Some(Arc::clone(&harness.admission)),
            session.shared.catalog_tx.subscribe(),
            out,
        ));
        let permit = harness
            .admission
            .inbound_permit(session.admission_generation, session.authority_generation)
            .expect("an admitted peer has an inbound permit");
        let _dispatch_guard = permit
            .admit_dispatch()
            .expect("an admitted peer has dispatch admission");
        harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .tombstoned = true;
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 43,
        };
        forwarder
            .on_call(
                &peer,
                InboundCall {
                    on_behalf_of: None,
                    origin: None,
                    peer_call_origin_v1: false,
                    effect: effect.clone(),
                    module: "remote".to_string(),
                    surface: CallSurface::Tool,
                    mutating: Some(true),
                    confirmed_watermark: None,
                    peer_mgmt_v1: false,
                    authority_snapshot: permit.snapshot.clone(),
                    deadline_ms: 30_000,
                    framed: false,
                    body: call_body("mutate"),
                },
            )
            .await;
        let terminal = timeout(Duration::from_secs(30), terminals.recv())
            .await
            .expect("the fenced call did not produce a terminal")
            .expect("the terminal channel closed");

        assert_eq!(
            terminal.kind, "error",
            "a call whose final-start fence fails must be refused, not dispatched"
        );
        // The wire names a terminal by effect, not by attempt. Another copy of
        // the same effect may be running on a replacement session, so this
        // refusal must not tell the calling machine the effect never ran.
        // The removal ends the session, so the caller waits for the answer it
        // gets after reconnecting instead of settling this one.
        assert_eq!(frame_error_code(&terminal), "fed_session_closed");
        assert!(cortexkit_fed_client::nonsettling_terminal(
            CallFrameKind::Error,
            &terminal.body,
            false
        )
        .is_some());
        assert_eq!(
            cortexkit_fed_client::ledgered_terminal_disposition(
                &effect,
                CallFrameKind::Error,
                &terminal.body
            ),
            LedgeredTerminalDisposition::Ambiguous
        );
        assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 0);
        assert!(matches!(
            harness.store.ledger_lookup(&harness.peer_fp, &effect),
            Ok(LedgerAnswer::NotFound { .. })
        ));
        forwarder.shutdown();
        harness.cleanup();
    }
    #[tokio::test]
    async fn rename_paused_calls_are_busy_and_live_watch_authority_is_unchanged() {
        use crate::subscription::SubscriptionAuthority;
        for mutating in [false, true] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let exposure = vec![ExposeEntry::Tool { module: "remote".into(), tool: "mutate".into() },
                ExposeEntry::Operation { module: "remote".into(), operation: "watch".into() }];
            let (session, _events, _, link) = harness.peer_session_with_catalog_and_exposure(
                None, None, &exposure, CatalogClient::new(&harness.root.join("missing-connection.json")));
            let peer = Arc::clone(&session.peer);
            let reachability = Arc::new(LedgerReachability::new(Arc::clone(&harness.store), harness.peer_fp.clone()));
            let ledger_admission: Arc<dyn EffectAdmission> = Arc::new(LedgerAdmission::with_reachability(
                Arc::clone(&harness.store), harness.store.ledger_test_peer_key("ledger-admission").unwrap(),
                peer.max_ledger_rows_per_peer, peer.max_ledger_bytes_per_peer,
                reachability, Arc::clone(&link.effect_registry)));
            let dispatch = Arc::new(CountingPureDispatch { calls: AtomicUsize::new(0) });
            let (out, mut terminals) = mpsc::channel(1);
            let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
                Arc::clone(&dispatch), ledger_admission, Arc::clone(&harness.store), harness.peer_fp.clone(),
                Arc::clone(&link.execution_budget), Duration::from_millis(peer.ledger_dispatch_max_ms), true,
                session.negotiated.peer_max_body_bytes, Some(Arc::clone(&harness.admission)),
                crate::forwarder::test_catalog_watch(), out));
            let permit = harness.admission.inbound_permit(session.admission_generation, session.authority_generation).unwrap();
            let watch = SessionSubscriptionAuthority { admission: Arc::clone(&harness.admission), session_generation: session.admission_generation };
            assert!(watch.still_exposed(&peer, "remote", "watch", &permit.snapshot).is_ok());
            harness.admission.lock_state().scope_rename_pending = true;
            assert!(watch.still_exposed(&peer, "remote", "watch", &permit.snapshot).is_ok(),
                "a rename pause must not revoke a live subscription");
            let effect = EffectRef { incarnation: INC_B.into(), seq: 47 };
            forwarder.on_call(&peer, InboundCall {
                on_behalf_of: None,
                origin: None,
                peer_call_origin_v1: false,
                effect: effect.clone(), module: "remote".into(), surface: CallSurface::Tool, mutating: Some(mutating),
                confirmed_watermark: None, peer_mgmt_v1: false, authority_snapshot: permit.snapshot.clone(),
                deadline_ms: 30_000, framed: false, body: call_body("mutate"),
            }).await;
            let terminal = timeout(Duration::from_secs(30), terminals.recv()).await.unwrap().unwrap();
            assert_eq!(frame_error_code(&terminal), "fed_busy", "mutating={mutating}");
            assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 0);
            assert!(matches!(harness.store.ledger_lookup(&harness.peer_fp, &effect), Ok(LedgerAnswer::NotFound { .. })));
            harness.admission.lock_state().scope_rename_pending = false;
            assert!(harness.admission.final_start(&peer, CallSurfaceKind::Tool, "remote", "mutate", &permit.snapshot).is_some());
            harness.admission.lock_state().tombstoned = true;
            assert_eq!(watch.still_exposed(&peer, "remote", "watch", &permit.snapshot), Err(crate::subscription::FED_NOT_EXPOSED), "real revocation must still end a watch");
            forwarder.shutdown();
            harness.cleanup();
        }
    }

    /// A refusal the calling machine reads as "never ran" is checked against
    /// another copy of the same effect first. Here a copy is recorded while
    /// this call waits at its final start, and the rename that pauses new
    /// calls makes the final start refuse: the call must be answered with the
    /// recorded outcome, not `fed_busy`.
    #[tokio::test]
    async fn never_ran_refusal_answers_for_a_copy_recorded_meanwhile() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let exposure = vec![ExposeEntry::Tool {
            module: "remote".into(),
            tool: "mutate".into(),
        }];
        let (session, _events, _, link) = harness.peer_session_with_catalog_and_exposure(
            None,
            None,
            &exposure,
            CatalogClient::new(&harness.root.join("missing-connection.json")),
        );
        let peer = Arc::clone(&session.peer);
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
        ));
        let ledger_admission: Arc<dyn EffectAdmission> =
            Arc::new(LedgerAdmission::with_reachability(
                Arc::clone(&harness.store),
                harness
                    .store
                    .ledger_test_peer_key("ledger-admission")
                    .unwrap(),
                peer.max_ledger_rows_per_peer,
                peer.max_ledger_bytes_per_peer,
                reachability,
                Arc::clone(&link.effect_registry),
            ));
        let dispatch = Arc::new(CountingPureDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut terminals) = mpsc::channel(1);
        let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
            Arc::clone(&dispatch),
            ledger_admission,
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            Arc::clone(&link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            true,
            session.negotiated.peer_max_body_bytes,
            Some(Arc::clone(&harness.admission)),
            crate::forwarder::test_catalog_watch(),
            out,
        ));
        let permit = harness
            .admission
            .inbound_permit(session.admission_generation, session.authority_generation)
            .unwrap();
        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release) = tokio::sync::oneshot::channel();
        forwarder.install_final_start_wait(crate::forwarder::TestInlineOutputWait {
            entered,
            release,
        });
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 48,
        };
        let serving = tokio::spawn({
            let forwarder = Arc::clone(&forwarder);
            let peer = Arc::clone(&peer);
            let call = InboundCall {
                on_behalf_of: None,
                origin: None,
                peer_call_origin_v1: false,
                effect: effect.clone(),
                module: "remote".into(),
                surface: CallSurface::Tool,
                mutating: Some(true),
                confirmed_watermark: None,
                peer_mgmt_v1: false,
                authority_snapshot: permit.snapshot.clone(),
                deadline_ms: 30_000,
                framed: false,
                body: call_body("mutate"),
            };
            async move { forwarder.on_call(&peer, call).await }
        });
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .unwrap()
            .unwrap();

        // Another copy of the effect is admitted and recorded meanwhile.
        assert!(
            harness
                .store
                .ledger_admit_typed(
                    &harness.peer_fp,
                    &effect,
                    1024,
                    100,
                    1 << 30,
                    0,
                    None,
                    &mut || true,
                )
                .unwrap()
                .committed
        );
        harness
            .store
            .ledger_record(&harness.peer_fp, &effect, "response", b"done", false, 0)
            .unwrap();
        harness.admission.lock_state().scope_rename_pending = true;
        release_tx.send(()).unwrap();

        let terminal = timeout(Duration::from_secs(30), terminals.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (terminal.kind, terminal.body.as_slice()),
            ("response", b"done".as_slice()),
            "the copy's recorded outcome must answer, not a never-ran refusal"
        );
        assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 0);
        serving.await.unwrap();
        forwarder.shutdown();
        harness.cleanup();
    }

    /// fed-wire §8.3 makes `mutating` REQUIRED on every call once effects-v1 is
    /// negotiated, and §10.5 classes a header-schema violation as fail-loud:
    /// `fed_protocol_violation` and close, never a per-call refusal.
    ///
    /// The failure direction is ACCEPTANCE, which is why this is worth a test at
    /// the session layer rather than trusting the field's type. `mutating` is
    /// `Option<bool>` because r3 peers legitimately omit it, so absence is a
    /// SEMANTIC violation that no deserializer can catch. Every downstream
    /// decision matches on `Some(true)`, so an omitted field reads as a PURE
    /// call: a mutating request would bypass the durable ledger entirely — no
    /// intent row, no dedup, no exactly-once — while still executing against
    /// local tools and returning success. Nothing downstream can recover the
    /// distinction, because the wire never carried it.
    ///
    /// The check must live here rather than in the forwarder: only the session
    /// owns the handle that can send `bye` and close. A forwarder-layer refusal
    /// would be the wrong code AND structurally unable to close the session.
    #[cfg(test)]
    #[tokio::test]
    async fn effects_violation_drops_queued_call_but_sends_bye_and_closes() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let session_task = harness.spawn_production_session(session, events);
        let queued_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 2,
        };

        // Build the violating header directly so the wire document has no
        // `mutating` member, then place a valid mutation in the same driver read.
        let violating_header = serde_json::to_vec(&serde_json::json!({
            "type": "call",
            "effect": {"incarnation": INC_B, "seq": 1},
            "module": "remote",
            "surface": "tool",
            "deadline_ms": 30_000,
        }))
        .unwrap();
        let queued_header = call_header(
            &queued_effect.incarnation,
            queued_effect.seq,
            "remote",
            Some(&CallSurface::Tool),
            Some(true),
            None,
            30_000,
        );
        let mut frames = encode_frame(&violating_header, &call_body("mutate")).unwrap();
        frames.extend_from_slice(&encode_frame(&queued_header, &call_body("mutate")).unwrap());
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frames)
            .await
            .unwrap();

        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(
            matches!(
                frame.header,
                FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
            ),
            "an effects-v1 call omitting `mutating` must send the fail-loud bye: {:?}",
            frame.header
        );
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("the protocol violation did not close the peer session")
            .unwrap();
        assert_eq!(
            harness
                .store
                .ledger_lookup(&harness.peer_fp, &queued_effect)
                .unwrap(),
            crate::store::LedgerAnswer::NotFound {
                ledger_complete: true,
            },
            "a mutation queued after a protocol violation must have no dedup-ledger row"
        );
        assert_eq!(dispatch.dispatched_calls(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn back_to_back_valid_calls_both_execute() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        let session_task = harness.spawn_production_session(session, events);
        let first = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 11,
        };
        let second = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 12,
        };
        let mut frames = encode_frame(
            &call_header(
                &first.incarnation,
                first.seq,
                "remote",
                Some(&CallSurface::Tool),
                Some(true),
                None,
                30_000,
            ),
            &call_body("mutate"),
        )
        .unwrap();
        frames.extend_from_slice(
            &encode_frame(
                &call_header(
                    &second.incarnation,
                    second.seq,
                    "remote",
                    Some(&CallSurface::Tool),
                    Some(true),
                    None,
                    30_000,
                ),
                &call_body("mutate"),
            )
            .unwrap(),
        );
        harness
            .peer_noise
            .send_all(&mut harness.peer_stream, &frames)
            .await
            .unwrap();

        // Anti-hang bounds only: each mutating call commits ledger rows on the
        // blocking pool before it dispatches, which takes seconds on a loaded
        // build server.
        timeout(Duration::from_secs(30), async {
            while dispatch.dispatched_calls() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both valid back-to-back calls were not dispatched");
        assert_eq!(dispatch.dispatched_calls(), 2);

        harness.send_peer_bye("test_complete").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("the positive-control session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn class_a_catalog_cap_sends_protocol_violation_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let session_task = tokio::spawn(session.run(events));
        let oversized = provider_catalog_body(
            (0..=crate::reexport::CLASS_A_MODULES_PER_PEER)
                .map(|index| {
                    provider_catalog_module(
                        format!("candidate-{index}"),
                        serde_json::json!({"type": "object"}),
                    )
                })
                .collect(),
        );
        harness.send_catalog(1, oversized).await;

        let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
        assert!(matches!(
            frame.header,
            FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
        ));
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("protocol violation did not close the peer session")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn class_b_refusal_preserves_incumbent_providers() {
        let mut harness = Harness::new_with_exposure_context(&[FEATURE_EFFECTS_V1], true).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let incumbent = provider_catalog_body(vec![provider_catalog_module(
            "incumbent".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            1,
            &incumbent,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(harness.health.catalog_module_total(), 1);

        let oversized_manifest = provider_catalog_body(vec![provider_catalog_module(
            "replacement".to_string(),
            serde_json::json!({
                "type": "object",
                "padding": "x".repeat(CLASS_B_MANIFEST_BYTES_PER_PEER),
            }),
        )]);
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            2,
            &oversized_manifest,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert!(providers.providers.contains_key("incumbent"));
            assert_eq!(providers.providers.len(), 1);
        });
        assert_eq!(link.provider_registration_attempts(), 1);
        assert_eq!(harness.health.catalog_module_total(), 1);
        let snapshot = harness.health.snapshot();
        let reason = snapshot["peers"]["peer"]["catalog_refusal_reason"]
            .as_str()
            .unwrap();
        assert!(reason.contains("dimension"), "reason was {reason}");
        assert!(reason.contains("translated_manifest_bytes"));
        assert!(reason.contains("observed="));
        assert!(reason.contains("limit=1048576"));
        link.teardown_providers().await;
        harness.cleanup();
    }
    /// The handler that the daemon's routes to this registered module use: it
    /// goes by the same offer and counts on the same registration.
    #[cfg(test)]
    fn handler_of_registration(
        harness: &Harness,
        link: &PeerLink,
        module: &str,
    ) -> Arc<ReexportHandler> {
        let mut handler = harness.handler(true, 60_000);
        let configured = Arc::get_mut(&mut handler).expect("new handler has one owner");
        configured.session = link.session.clone();
        configured.outbound = Arc::clone(&link.outbound);
        link.with_provider_set(|providers| {
            let entry = &providers.providers[module];
            configured.offer = Arc::clone(&entry.offer);
            configured.provider_generation = entry.authority_generation;
        });
        handler
    }
    /// The list of a peer with one module that has these tools.
    #[cfg(test)]
    fn tools_catalog(version: &str, tools: &[(&str, &str)]) -> Vec<u8> {
        let mut module = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        module["module_version"] = version.into();
        module["tools"] = tools
            .iter()
            .map(|(name, mode)| {
                serde_json::json!({"name": name, "execution_mode": mode, "schema": {}})
            })
            .collect();
        provider_catalog_body(vec![module])
    }
    /// The next call that this computer sends, whatever else it sends before.
    #[cfg(test)]
    async fn next_call(harness: &mut Harness) -> FedFrame {
        loop {
            let frame = harness.next_peer_non_keepalive().await;
            if matches!(frame.header, FedHeader::Call { .. }) {
                return frame;
            }
        }
    }
    /// The names of the tools that the daemon lists now.
    #[cfg(test)]
    fn listed_tools(link: &PeerLink) -> Vec<String> {
        let mut listed = Vec::new();
        link.with_provider_set(|providers| {
            let lists = providers.fake_daemon.lists.lock().unwrap();
            for role in lists.last().unwrap() {
                if let subc_protocol::manifest::ProviderRole::ToolProvider { tools, .. } = role {
                    listed.extend(tools.iter().map(|tool| tool.name.clone()));
                }
            }
        });
        listed
    }
    /// Keeps a paused clock from jumping while other threads work, for example
    /// on the store. The clock then moves only when the test says so.
    #[cfg(test)]
    fn hold_paused_clock() -> tokio_util::task::AbortOnDropHandle<()> {
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        }))
    }
    /// Somebody lets this computer use one more tool of a module while a call to
    /// that module runs. The call goes on for longer than a drain would last.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn a_new_tool_in_the_list_leaves_a_running_call_alone() {
        let _clock = hold_paused_clock();
        for name in ["pure", "mutate"] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let (session, events, _dispatch, link) = harness.peer_session(None, None);
            link.enable_fake_provider_spawn();
            let session_task = tokio::spawn(session.run(events));
            let before = [("pure", "pure"), ("mutate", "mutating")];
            harness.send_catalog(1, tools_catalog("1", &before)).await;
            link.wait_for_provider_reconcile_attempts(1).await;
            let registered = link.provider_snapshot();
            let handler = handler_of_registration(&harness, &link, "registration-race");
            let call = |name: &'static str| {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    handler
                        .handle_provider_request(
                            CancellationToken::new(),
                            CallSurfaceKind::Tool,
                            call_body(name),
                        )
                        .await
                })
            };
            let running = call(name);
            let (effect, _, _) = take_call(next_call(&mut harness).await);

            let after = [before[0], before[1], ("search", "pure")];
            harness.send_catalog(2, tools_catalog("1", &after)).await;
            link.wait_for_provider_reconcile_attempts(2).await;
            tokio::time::advance(PROVIDER_DRAIN_DEADLINE + Duration::from_secs(1)).await;
            link.wait_for_provider_reconcile_quiescence().await;
            assert_eq!(link.last_applied_generation(), Some(2));
            assert_eq!(link.provider_snapshot(), registered);
            assert_eq!(link.provider_registration_attempts(), 1);
            assert_eq!(listed_tools(&link), ["pure", "mutate", "search"]);

            // The new tool is known as a read at once.
            let new = call("search");
            let (new_effect, mutating, _) = take_call(next_call(&mut harness).await);
            assert_eq!(mutating, Some(false));
            for (effect, call) in [(new_effect, new), (effect, running)] {
                harness
                    .send_terminal(&effect, "response", b"done".to_vec())
                    .await;
                assert_eq!(
                    call.await.unwrap(),
                    subc_client_rs::HandlerOutcome::Response(b"done".to_vec()),
                    "{name}"
                );
            }
            assert!(!harness.handle.is_closed(), "{name}: the session must stay");
            session_task.abort();
            link.teardown_providers().await;
            harness.cleanup();
        }
    }
    /// The daemon can't take another kind for a name on the same registration. So
    /// a read that becomes a change isn't listed until the registration is
    /// replaced, but it is sent as a change from the first moment. If the next
    /// list takes it back, nothing is replaced.
    #[cfg(test)]
    #[tokio::test]
    async fn a_read_that_becomes_a_change_is_sent_as_one_before_the_replacement() {
        for taken_back in [true, false] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
            link.enable_fake_provider_spawn();
            let epoch = link.admission.session_generation().unwrap();
            let before = tools_catalog("1", &[("read", "pure"), ("write", "mutating")]);
            let after = tools_catalog("1", &[("read", "mutating"), ("write", "mutating")]);
            link.process_catalog(epoch, 1, &before).await.unwrap();
            link.wait_for_provider_reconcile_quiescence().await;
            let registered = link.provider_snapshot();
            let handler = handler_of_registration(&harness, &link, "registration-race");
            let is_change = || {
                let offer = handler.offer.get();
                handler
                    .origin_call_mutability(&offer, CallSurfaceKind::Tool, &call_body("read"))
                    .1
            };
            assert!(!is_change());
            let running = harness.admission.handler_permit(registered[0].1).unwrap();

            link.process_catalog(epoch, 2, &after).await.unwrap();
            link.wait_for_provider_reconcile_attempts(2).await;
            assert!(is_change());
            assert_eq!(listed_tools(&link), ["write"]);
            assert_eq!(link.provider_snapshot(), registered);

            if taken_back {
                link.process_catalog(epoch, 3, &before).await.unwrap();
                link.wait_for_provider_reconcile_quiescence().await;
                assert!(!is_change());
                assert_eq!(link.last_applied_generation(), Some(3));
                drop(running);
                link.wait_for_provider_reconcile_quiescence().await;
                assert_eq!(link.provider_snapshot(), registered);
                assert_eq!(link.provider_registration_attempts(), 1);
            } else {
                drop(running);
                link.wait_for_provider_reconcile_quiescence().await;
                assert_eq!(link.last_applied_generation(), Some(2));
                assert_ne!(link.provider_snapshot(), registered);
                assert_eq!(link.provider_registration_attempts(), 2);
            }
            assert_eq!(listed_tools(&link), ["read", "write"]);
            link.teardown_providers().await;
            harness.cleanup();
        }
    }
    /// A call that never ends holds up a new version for as long as a call may
    /// take: the limit for the wait, the limit for the answer and the grace. A
    /// newer list doesn't start that time again.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn a_replacement_waits_no_longer_than_a_call_may_take() {
        let _clock = hold_paused_clock();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let epoch = link.admission.session_generation().unwrap();
        let mut limit = Duration::ZERO;
        link.with_provider_set(|providers| {
            limit = Duration::from_millis(providers.default_deadline_ms);
        });
        let longest = limit * 2 + ANSWER_GRACE;
        let tools = [("read", "pure")];
        link.process_catalog(epoch, 1, &tools_catalog("1", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let old = link.provider_snapshot()[0].1;
        let stuck = harness.admission.handler_permit(old).unwrap();

        link.process_catalog(epoch, 2, &tools_catalog("2", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_attempts(2).await;
        tokio::time::advance(longest / 2).await;
        link.process_catalog(
            epoch,
            3,
            &tools_catalog("3", &[tools[0], ("search", "pure")]),
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_attempts(3).await;
        assert_eq!(listed_tools(&link), ["read", "search"]);
        tokio::time::advance(longest / 2 - Duration::from_millis(10)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(link.provider_snapshot()[0].1, old);
        assert!(!stuck.force_cancel.is_cancelled());

        // The time is up. What follows is the drain that ends the call.
        tokio::time::advance(Duration::from_millis(20)).await;
        stuck.drain_started.cancelled().await;
        assert!(!stuck.force_cancel.is_cancelled());
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(PROVIDER_DRAIN_DEADLINE + Duration::from_millis(10)).await;
        stuck.force_cancel.cancelled().await;
        drop(stuck);
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.last_applied_generation(), Some(3));
        link.with_provider_set(|providers| {
            let entry = &providers.providers["registration-race"];
            assert_ne!(entry.authority_generation, old);
            assert_eq!(entry.module_version, "3");
        });
        link.teardown_providers().await;
        harness.cleanup();
    }
    /// A watch never ends by itself, so waiting for one would hold up every new
    /// version. It ends with the old registration, and its reader opens it again.
    #[cfg(test)]
    #[tokio::test]
    async fn an_open_watch_does_not_hold_up_a_replacement() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let epoch = link.admission.session_generation().unwrap();
        let tools = [("read", "pure")];
        link.process_catalog(epoch, 1, &tools_catalog("1", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let old = link.provider_snapshot()[0].1;
        let watch = harness.admission.watch_permit(old).unwrap();
        let watch = tokio::spawn(async move {
            watch.drain_started.cancelled().await;
            assert!(!watch.force_cancel.is_cancelled());
        });
        link.process_catalog(epoch, 2, &tools_catalog("2", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        watch.await.unwrap();
        assert_ne!(link.provider_snapshot()[0].1, old);
        assert_eq!(link.last_applied_generation(), Some(2));
        link.teardown_providers().await;
        harness.cleanup();
    }
    /// The wait belongs to the session that sent the list. The next session sends
    /// its own, and the wait for that one starts anew.
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn a_waiting_replacement_ends_with_its_session() {
        let _clock = hold_paused_clock();
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let epoch = link.admission.session_generation().unwrap();
        let tools = [("read", "pure")];
        link.process_catalog(epoch, 1, &tools_catalog("1", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let registered = link.provider_snapshot();
        let running = harness.admission.handler_permit(registered[0].1).unwrap();
        link.process_catalog(epoch, 2, &tools_catalog("2", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_attempts(2).await;
        let first_wait = {
            let mut waiting = Vec::new();
            link.with_provider_set(|providers| waiting = providers.waiting_replacements());
            waiting
        };
        assert_eq!(first_wait.len(), 1);

        tokio::time::advance(Duration::from_secs(60)).await;
        let (next, _, _) = harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.provider_snapshot(), registered);
        assert_eq!(link.provider_registration_attempts(), 1);

        link.process_catalog(next, 3, &tools_catalog("2", &tools))
            .await
            .unwrap();
        link.wait_for_provider_reconcile_attempts(3).await;
        link.with_provider_set(|providers| {
            let waiting = providers.waiting_replacements();
            assert_eq!(waiting.len(), 1);
            assert_eq!(waiting[0].1, first_wait[0].1 + Duration::from_secs(60));
        });
        drop(running);
        link.wait_for_provider_reconcile_quiescence().await;
        assert_ne!(link.provider_snapshot(), registered);
        link.teardown_providers().await;
        harness.cleanup();
    }
    /// The daemon refuses an update for a reason of its own. Running calls go on,
    /// and the list is tried again before the registration is given up.
    #[cfg(test)]
    #[tokio::test]
    async fn a_refused_update_waits_for_running_calls_too() {
        for still_refused in [true, false] {
            let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
            link.enable_fake_provider_spawn();
            let mut daemon = None;
            link.with_provider_set(|providers| daemon = Some(Arc::clone(&providers.fake_daemon)));
            let daemon = daemon.unwrap();
            let epoch = link.admission.session_generation().unwrap();
            link.process_catalog(epoch, 1, &tools_catalog("1", &[("read", "pure")]))
                .await
                .unwrap();
            link.wait_for_provider_reconcile_quiescence().await;
            let registered = link.provider_snapshot();
            let running = harness.admission.handler_permit(registered[0].1).unwrap();
            daemon.refuses.store(true, Ordering::Relaxed);
            link.process_catalog(
                epoch,
                2,
                &tools_catalog("1", &[("read", "pure"), ("search", "pure")]),
            )
            .await
            .unwrap();
            link.wait_for_provider_reconcile_attempts(2).await;
            assert_eq!(link.provider_snapshot(), registered);
            assert_eq!(listed_tools(&link), ["read"]);
            assert!(!running.force_cancel.is_cancelled());

            daemon.refuses.store(still_refused, Ordering::Relaxed);
            drop(running);
            link.wait_for_provider_reconcile_quiescence().await;
            assert_eq!(link.last_applied_generation(), Some(2));
            assert_eq!(listed_tools(&link), ["read", "search"]);
            assert_eq!(link.provider_snapshot() != registered, still_refused);
            link.teardown_providers().await;
            harness.cleanup();
        }
    }
    #[cfg(test)]
    #[tokio::test]
    async fn session_delivers_terminal_while_a_replacement_waits_for_it() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let old_generation = link.provider_snapshot()[0].1;
        let force_cancel = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .providers[&old_generation]
            .force_cancel
            .clone();

        let handler = handler_of_registration(&harness, &link, "registration-race");

        let loop_task_id = Arc::clone(&session.session_loop_task_id);
        let terminal_task_id = Arc::clone(&session.terminal_delivery_task_id);
        let close_task_id = Arc::clone(&session.session_close_task_id);
        let shutdown = session.shared.shutdown.clone();
        let session_task = tokio::spawn(session.run(events));
        let request = tokio::spawn(async move {
            handler
                .handle_provider_request(
                    CancellationToken::new(),
                    CallSurfaceKind::Tool,
                    call_body("read"),
                )
                .await
        });
        let (effect, mutating, _) = take_call(next_call(&mut harness).await);
        assert_eq!(mutating, Some(false));

        let mut replacement = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        replacement["concurrency"] = serde_json::json!("stateless_parallel");
        let another = provider_catalog_module(
            "another".to_string(),
            serde_json::json!({"type": "object"}),
        );
        harness
            .send_catalog(2, provider_catalog_body(vec![replacement, another]))
            .await;
        link.wait_for_provider_reconcile_attempts(1).await;

        // The old registration goes on, and the wait for it holds up nobody.
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Draining),
            0,
            "a registration must not drain while a call runs on it"
        );
        let waiting = link.provider_snapshot();
        assert_eq!(
            waiting.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            ["another", "registration-race"]
        );
        assert_eq!(waiting[1].1, old_generation);
        assert!(
            harness.admission.handler_permit(old_generation).is_some(),
            "new calls must be taken while the replacement waits"
        );
        assert_eq!(link.last_applied_generation(), Some(1));

        let real_body = b"real-peer-response".to_vec();
        harness
            .send_terminal(&effect, "response", real_body.clone())
            .await;
        assert_eq!(
            timeout(Duration::from_secs(30), request)
                .await
                .expect("the session loop did not deliver the peer terminal")
                .unwrap(),
            subc_client_rs::HandlerOutcome::Response(real_body)
        );
        assert!(
            !force_cancel.is_cancelled(),
            "a healthy terminal must complete the drain without force cancellation"
        );
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(link.last_applied_generation(), Some(2));
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            2
        );
        assert_ne!(
            link.provider_snapshot()[1].1,
            old_generation,
            "the call has ended, so the replacement must have gone ahead"
        );
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Registering),
            0
        );

        shutdown.cancel();
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("session did not close after test shutdown")
            .unwrap();
        let loop_id = *loop_task_id.lock().expect("session task-id lock poisoned");
        assert_eq!(
            *terminal_task_id
                .lock()
                .expect("terminal task-id lock poisoned"),
            loop_id,
            "terminal delivery must remain on the session loop task"
        );
        assert_eq!(
            *close_task_id
                .lock()
                .expect("session close task-id lock poisoned"),
            loop_id,
            "terminal delivery and session close must remain ordered on one task"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn queued_catalog_is_cleared_before_provider_teardown() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let initial_next_generation = harness.admission.next_provider_generation();
        let (worker_entered_tx, worker_entered_rx) = oneshot::channel();
        let (worker_release_tx, worker_release_rx) = oneshot::channel();
        link.set_provider_reconcile_wait(worker_entered_tx, worker_release_rx);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "queued-before-close".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(link.admission.session_generation().unwrap(), 1, &body)
            .await
            .unwrap();
        worker_entered_rx.await.unwrap();

        harness.admission.down("test session closed");
        link.teardown_providers().await;
        worker_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(harness.admission.provider_count(), 0);
        assert_eq!(
            harness.admission.next_provider_generation(),
            initial_next_generation,
            "teardown must clear queued work before it can mint a provider generation"
        );
        assert_eq!(link.last_applied_generation(), None);
        assert_eq!(
            link.provider_revalidation_count(),
            0,
            "the stale wakeup must recheck the cleared slot before reconciling"
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn catalog_queued_before_rebind_is_refused_without_provider_mutation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let before_snapshot = link.provider_snapshot();
        let before_next_generation = harness.admission.next_provider_generation();
        let before_revalidations = link.provider_revalidation_count();

        let (worker_entered_tx, worker_entered_rx) = oneshot::channel();
        let (worker_release_tx, worker_release_rx) = oneshot::channel();
        link.set_provider_reconcile_wait(worker_entered_tx, worker_release_rx);
        let mut replacement = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        replacement["concurrency"] = serde_json::json!("stateless_parallel");
        let body = provider_catalog_body(vec![replacement]);
        let old_session_generation = link.admission.session_generation().unwrap();
        link.process_catalog(old_session_generation, 2, &body)
            .await
            .unwrap();
        worker_entered_rx.await.unwrap();
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        worker_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(link.provider_snapshot(), before_snapshot);
        assert_eq!(
            harness.admission.next_provider_generation(),
            before_next_generation
        );
        assert_eq!(link.last_applied_generation(), Some(1));
        assert_eq!(
            link.provider_revalidation_count(),
            before_revalidations + 1,
            "the mutating snapshot must survive translation and queueing to reach epoch revalidation"
        );
        assert_eq!(link.provider_commit_refusals(), 0);
        assert!(!link.has_pending_provider_retry());
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn rebind_during_reconcile_refuses_commit_without_fencing_new_session() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let before_commit_attempts = link.provider_commit_attempts();
        let old_session_generation = link.admission.session_generation().unwrap();

        let (drain_entered_tx, drain_entered_rx) = oneshot::channel();
        let (drain_release_tx, drain_release_rx) = oneshot::channel();
        link.set_provider_drain_wait(drain_entered_tx, drain_release_rx);
        let mut replacement = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        replacement["concurrency"] = serde_json::json!("stateless_parallel");
        let body = provider_catalog_body(vec![replacement]);
        link.process_catalog(old_session_generation, 2, &body)
            .await
            .unwrap();
        drain_entered_rx.await.unwrap();
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Draining),
            1,
            "a non-empty drain proves the worker passed its initial epoch check"
        );

        let (new_session_generation, _, _) = harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("replacement session should bind without provider teardown");
        drain_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if harness.admission.provider_count() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(harness.admission.provider_count(), 0);

        assert_eq!(link.last_applied_generation(), Some(1));
        assert!(
            link.provider_snapshot().is_empty(),
            "the drained provider is expected to remain absent until the replacement session resends its catalog"
        );
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Registering),
            0,
            "a refused staged registration must be retired"
        );
        assert_eq!(link.provider_commit_attempts(), before_commit_attempts + 1);
        assert_eq!(link.provider_commit_refusals(), 1);
        assert!(!link.has_pending_provider_retry());
        assert!(harness
            .admission
            .catalog_session_current(new_session_generation));
        let probe_generation = harness.admission.register_provider();
        assert!(
            harness.admission.activate_provider(probe_generation),
            "stale staged-provider cleanup must leave the replacement session admitting providers"
        );
        harness.admission.abandon_provider(probe_generation);
        harness.cleanup();

        let mut positive = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, positive_link) = positive.peer_session(None, None);
        positive_link.enable_fake_provider_spawn();
        positive_link
            .reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let (positive_drain_entered_tx, positive_drain_entered_rx) = oneshot::channel();
        let (positive_drain_release_tx, positive_drain_release_rx) = oneshot::channel();
        positive_link.set_provider_drain_wait(positive_drain_entered_tx, positive_drain_release_rx);
        let mut positive_replacement = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        positive_replacement["concurrency"] = serde_json::json!("stateless_parallel");
        let positive_body = provider_catalog_body(vec![positive_replacement]);
        positive_link
            .process_catalog(
                positive_link.admission.session_generation().unwrap(),
                2,
                &positive_body,
            )
            .await
            .unwrap();
        positive_drain_entered_rx.await.unwrap();
        positive_drain_release_tx.send(()).unwrap();
        positive_link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(positive_link.last_applied_generation(), Some(2));
        assert_eq!(
            positive
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the same drain arm must activate when no rebind invalidates its commit"
        );
        assert_eq!(positive_link.provider_commit_refusals(), 0);
        positive_link.teardown_providers().await;
        positive.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn malformed_catalog_byes_while_reconcile_worker_is_draining() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let (drain_entered_tx, drain_entered_rx) = oneshot::channel();
        let (drain_release_tx, drain_release_rx) = oneshot::channel();
        link.set_provider_drain_wait(drain_entered_tx, drain_release_rx);
        let session_task = tokio::spawn(session.run(events));

        let mut replacement = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        replacement["concurrency"] = serde_json::json!("stateless_parallel");
        harness
            .send_catalog(2, provider_catalog_body(vec![replacement]))
            .await;
        timeout(Duration::from_secs(30), drain_entered_rx)
            .await
            .expect("valid catalog did not occupy the reconcile worker")
            .unwrap();
        harness.send_catalog(3, b"{".to_vec()).await;
        let bye = loop {
            let frame = harness.next_peer_frame(Duration::from_secs(30)).await;
            if matches!(frame.header, FedHeader::Bye { .. }) {
                break frame;
            }
        };
        assert!(matches!(
            bye.header,
            FedHeader::Bye { ref code, .. } if code == "fed_protocol_violation"
        ));
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("malformed catalog bye did not close the session task")
            .unwrap();
        harness.admission.down("test session closed");
        drain_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn local_provider_registration_failure_does_not_send_bye() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, _dispatch, link) = harness.peer_session(None, None);
        let shutdown = session.shared.shutdown.clone();
        let session_task = tokio::spawn(session.run(events));
        let body = provider_catalog_body(vec![provider_catalog_module(
            "local-registration-failure".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        harness.send_catalog(1, body).await;
        link.wait_for_provider_reconcile_attempts(1).await;
        assert!(link.has_pending_provider_retry());
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "a local provider registration failure must not emit a protocol bye"
        );

        shutdown.cancel();
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("session did not close after test shutdown")
            .unwrap();
        harness.admission.down("test session closed");
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn queued_catalog_burst_coalesces_without_generation_regression() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        link.reconcile_providers(1, vec![provider_reconcile_test_module()])
            .await;
        let session_generation = link.admission.session_generation().unwrap();
        let (drain_entered_tx, drain_entered_rx) = oneshot::channel();
        let (drain_release_tx, drain_release_rx) = oneshot::channel();
        link.set_provider_drain_wait(drain_entered_tx, drain_release_rx);

        let mut generation_two = provider_catalog_module(
            "registration-race".to_string(),
            serde_json::json!({"type": "object"}),
        );
        generation_two["concurrency"] = serde_json::json!("stateless_parallel");
        link.process_catalog(
            session_generation,
            2,
            &provider_catalog_body(vec![generation_two]),
        )
        .await
        .unwrap();
        drain_entered_rx.await.unwrap();
        let generation_three = provider_catalog_body(vec![provider_catalog_module(
            "generation-three".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        let generation_four = provider_catalog_body(vec![provider_catalog_module(
            "generation-four".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(session_generation, 3, &generation_three)
            .await
            .unwrap();
        link.process_catalog(session_generation, 4, &generation_four)
            .await
            .unwrap();
        link.process_catalog(session_generation, 3, &generation_three)
            .await
            .unwrap();
        drain_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(link.provider_reconcile_generations(), vec![1, 2, 4]);
        assert_eq!(link.last_applied_generation(), Some(4));
        assert_eq!(
            link.provider_snapshot()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec!["generation-four".to_string()]
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn replacement_session_catalog_supersedes_older_epoch_queue() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let old_session_generation = link.admission.session_generation().unwrap();
        let (worker_entered_tx, worker_entered_rx) = oneshot::channel();
        let (worker_release_tx, worker_release_rx) = oneshot::channel();
        link.set_provider_reconcile_wait(worker_entered_tx, worker_release_rx);
        let old_body = provider_catalog_body(vec![provider_catalog_module(
            "old-session".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(old_session_generation, 5, &old_body)
            .await
            .unwrap();
        worker_entered_rx.await.unwrap();

        let (new_session_generation, _, _) = harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .expect("replacement session should bind");
        let new_body = provider_catalog_body(vec![provider_catalog_module(
            "new-session".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        // Same incarnation as the old session, so the replacement's catalog
        // must carry a later generation to be applied: generations are
        // ordered per peer incarnation, and the sender's counter is durable.
        link.process_catalog(new_session_generation, 6, &new_body)
            .await
            .unwrap();
        worker_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(link.last_applied_generation(), Some(6));
        assert_eq!(
            link.provider_snapshot()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec!["new-session".to_string()]
        );
        assert_eq!(
            link.provider_revalidation_count(),
            1,
            "the stale worker wake must recheck its token before epoch validation"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn catalog_worker_rejects_a_cancelled_session_fence() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let session_generation = link.admission.session_generation().unwrap();
        let initial_next_generation = harness.admission.next_provider_generation();
        let (worker_entered_tx, worker_entered_rx) = oneshot::channel();
        let (worker_release_tx, worker_release_rx) = oneshot::channel();
        link.set_provider_reconcile_wait(worker_entered_tx, worker_release_rx);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "cancelled-session".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(session_generation, 1, &body)
            .await
            .unwrap();
        worker_entered_rx.await.unwrap();
        harness.admission.close("test session fence");
        worker_release_tx.send(()).unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(link.provider_revalidation_count(), 1);
        assert_eq!(link.last_applied_generation(), None);
        assert!(link.provider_snapshot().is_empty());
        assert_eq!(
            harness.admission.next_provider_generation(),
            initial_next_generation
        );
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provider_commit_holds_epoch_lock_through_provider_set_publication() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let session_generation = link.admission.session_generation().unwrap();
        let (commit_entered_tx, commit_entered_rx) = oneshot::channel();
        let (commit_release_tx, commit_release_rx) = std::sync::mpsc::channel();
        link.set_provider_commit_pause(commit_entered_tx, commit_release_rx);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "atomic-commit".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        link.process_catalog(session_generation, 1, &body)
            .await
            .unwrap();
        timeout(Duration::from_secs(30), commit_entered_rx)
            .await
            .expect("provider commit did not reach its epoch linearization point")
            .unwrap();

        let local_membership = Arc::clone(&harness.admission.local_membership);
        let (barrier_acquired_tx, barrier_acquired_rx) = std::sync::mpsc::channel();
        let barrier_thread = std::thread::spawn(move || {
            let _barrier = local_membership.admission_barrier();
            barrier_acquired_tx.send(()).unwrap();
        });
        assert!(
            matches!(
                barrier_acquired_rx.recv_timeout(Duration::from_millis(50)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "the commit pause must remain inside the shared local-membership barrier"
        );

        let admission = Arc::clone(&harness.admission);
        let handle = harness.handle.clone();
        let negotiated = harness.negotiated.clone();
        let (bind_done_tx, bind_done_rx) = std::sync::mpsc::channel();
        let bind_thread = std::thread::spawn(move || {
            bind_done_tx
                .send(admission.bind_session(handle, &negotiated, false))
                .unwrap();
        });
        assert!(
            matches!(
                bind_done_rx.recv_timeout(Duration::from_millis(50)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "bind_session must block while the old epoch publishes its provider set"
        );
        commit_release_tx.send(()).unwrap();
        tokio::task::spawn_blocking(move || {
            barrier_thread.join().unwrap();
            bind_thread.join().unwrap();
        })
        .await
        .unwrap();
        barrier_acquired_rx.recv().unwrap();
        assert!(bind_done_rx.recv().unwrap().is_some());
        link.wait_for_provider_reconcile_quiescence().await;

        assert_eq!(link.last_applied_generation(), Some(1));
        assert_eq!(
            link.provider_snapshot()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec!["atomic-commit".to_string()]
        );
        assert_eq!(link.provider_commit_refusals(), 0);
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn class_b_total_cap_preflight_never_evicts_incumbents() {
        let health = Arc::new(HealthState::default());
        for index in 0..8 {
            health
                .reserve_catalog_modules(&format!("incumbent-{index}"), 64)
                .unwrap()
                .commit(64);
        }
        assert_eq!(health.catalog_module_total(), CLASS_B_TOTAL_MODULES);

        assert_eq!(
            health
                .reserve_catalog_modules("candidate", 1)
                .err()
                .unwrap(),
            CatalogCapViolation {
                dimension: "total_modules",
                observed: CLASS_B_TOTAL_MODULES + 1,
                limit: CLASS_B_TOTAL_MODULES,
            }
        );
        assert_eq!(
            health.catalog_module_total(),
            CLASS_B_TOTAL_MODULES,
            "aggregate refusal must preserve every incumbent reservation"
        );
    }
    #[cfg(test)]
    #[tokio::test]
    async fn catalog_reconcile_shares_one_drain_window_and_freezes_batch_before_waiting() {
        // Real time, because this guards against windows that add up one after
        // another, and it measures the whole reconcile.
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let modules: Vec<_> = (0..3)
            .map(|index| {
                let mut module = provider_reconcile_test_module();
                module.module_id = format!("drain-{index}");
                module
            })
            .collect();
        link.reconcile_providers(1, modules).await;

        let mut generations = Vec::new();
        link.with_provider_set(|providers| {
            generations.extend(
                providers
                    .providers
                    .values()
                    .map(|entry| entry.authority_generation),
            );
        });
        assert_eq!(generations.len(), 3);
        let permits: Vec<_> = generations
            .iter()
            .map(|generation| {
                harness
                    .admission
                    .handler_permit(*generation)
                    .expect("active provider must admit the held request")
            })
            .collect();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        link.set_provider_drain_wait(entered_tx, release_rx);
        let started = Instant::now();
        let removal = tokio::spawn({
            let link = Arc::clone(&link);
            async move { link.reconcile_providers(2, Vec::new()).await }
        });
        entered_rx.await.unwrap();
        let all_frozen_before_first_wait = harness
            .admission
            .provider_lifecycle_count(ProviderLifecycle::Draining)
            == generations.len();
        release_tx.send(()).unwrap();
        removal.await.unwrap();
        let elapsed = started.elapsed();
        eprintln!(
            "three-provider catalog drain elapsed {elapsed:?}; all frozen before wait: {all_frozen_before_first_wait}"
        );

        let single_window = PROVIDER_DRAIN_DEADLINE + PROVIDER_FORCE_CANCEL_SETTLE_BUDGET;
        assert!(
            elapsed < single_window.saturating_mul(2),
            "one reconcile used serial provider drain windows: {elapsed:?}"
        );
        assert!(
            all_frozen_before_first_wait,
            "every removed generation must be frozen before reconciliation starts waiting"
        );
        assert!(
            permits
                .iter()
                .all(|permit| permit.force_cancel.is_cancelled()),
            "every held provider request must reach force cancellation"
        );

        drop(permits);
        tokio::time::timeout(Duration::from_secs(30), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("deferred provider retirement did not complete");
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn cancelled_removed_provider_hands_generation_to_retirement() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let module = provider_reconcile_test_module();
        link.reconcile_providers(1, vec![module.clone()]).await;
        assert_eq!(harness.admission.provider_count(), 1);

        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        link.set_provider_drain_wait(entered_tx, release_rx);
        let removal = tokio::spawn({
            let link = Arc::clone(&link);
            async move { link.reconcile_providers(2, Vec::new()).await }
        });
        entered_rx.await.unwrap();
        removal.abort();
        assert!(removal.await.unwrap_err().is_cancelled());

        tokio::time::timeout(Duration::from_secs(30), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled removed generation was not retired");
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Draining),
            0,
            "cancelled removal must leave no draining generation behind"
        );
        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        link.reconcile_providers(2, vec![module]).await;
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the same-generation replay must activate the replacement"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn cancelled_staged_registration_retires_before_same_generation_replay() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let module = provider_reconcile_test_module();
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel();
        link.set_provider_attachment_wait(entered_tx, release_rx);
        let first = tokio::spawn({
            let link = Arc::clone(&link);
            let module = module.clone();
            async move { link.reconcile_providers(1, vec![module]).await }
        });
        entered_rx.await.unwrap();
        let generation = harness
            .admission
            .latest_provider_generation()
            .expect("attached registration must have an authority generation");
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Registering),
            1,
            "an attached provider must remain inert until the epoch-bound commit"
        );
        assert!(
            harness.admission.handler_permit(generation).is_none(),
            "a staged provider must not admit work before its atomic activation"
        );
        let force_cancel = harness
            .admission
            .state
            .lock()
            .expect("peer admission lock poisoned")
            .providers[&generation]
            .force_cancel
            .clone();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(
            force_cancel.is_cancelled(),
            "cancelled staged registration must cancel its attached serve task"
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            while harness.admission.provider_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled attached registration was not retired");
        assert_eq!(
            crate::lock_poison::lock(&link.providers)
                .as_ref()
                .expect("provider set must be restored")
                .last_applied_generation,
            None,
            "cancelled reconciliation must not consume the catalog generation"
        );

        assert!(harness
            .admission
            .bind_session(harness.handle.clone(), &harness.negotiated, false)
            .is_some());
        link.reconcile_providers(1, vec![module]).await;
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1,
            "the same-generation replay must activate after attached-work retirement"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn handled_spawn_failure_does_not_consume_catalog_generation() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let module = provider_reconcile_test_module();

        link.reconcile_providers(7, vec![module.clone()]).await;
        assert_eq!(link.provider_registration_attempts(), 1);
        assert_eq!(
            crate::lock_poison::lock(&link.providers)
                .as_ref()
                .expect("provider set must remain installed")
                .last_applied_generation,
            None,
            "handled provider registration failure must not consume its snapshot"
        );
        link.reconcile_providers(7, vec![module]).await;
        assert_eq!(
            link.provider_registration_attempts(),
            2,
            "the same catalog generation must retry after a handled spawn failure"
        );
        assert_eq!(harness.admission.provider_count(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    async fn advance_provider_reconcile_retry(link: &PeerLink, attempt: usize) {
        for _ in 0..64 {
            if link.provider_retry_sleeps() > attempt {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            link.provider_retry_sleeps() > attempt,
            "retry worker did not arm sleep for attempt {}",
            attempt + 1
        );
        tokio::time::advance(provider_reconcile_retry_delay(attempt) + Duration::from_millis(1))
            .await;
        link.wait_for_provider_reconcile_attempts(attempt + 2).await;
    }
    #[cfg(test)]
    #[tokio::test]
    async fn provider_registration_retry_converges_after_transient_failure() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "retry-converges".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        tokio::time::pause();

        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            7,
            &body,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_attempts(1).await;
        assert_eq!(link.provider_registration_attempts(), 1);
        assert!(link.has_pending_provider_retry());
        link.enable_fake_provider_spawn();

        advance_provider_reconcile_retry(&link, 0).await;

        assert_eq!(link.provider_retry_attempts(), 1);
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(7));
            assert!(providers.providers.contains_key("retry-converges"));
        });
        assert!(!link.has_pending_provider_retry());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn newer_catalog_drops_stale_provider_registration_retry() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let stale = provider_catalog_body(vec![provider_catalog_module(
            "stale".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        let current = provider_catalog_body(vec![provider_catalog_module(
            "current".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        tokio::time::pause();

        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            8,
            &stale,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_attempts(1).await;
        assert!(link.has_pending_provider_retry());
        link.enable_fake_provider_spawn();
        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            9,
            &current,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_quiescence().await;

        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        assert_eq!(link.provider_registration_attempts(), 2);
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(9));
            assert_eq!(providers.providers.len(), 1);
            assert!(providers.providers.contains_key("current"));
            assert!(!providers.providers.contains_key("stale"));
            assert_eq!(
                *providers
                    .reconcile_generations
                    .lock()
                    .expect("provider reconcile generation lock poisoned"),
                vec![8, 9],
                "the provider set must never execute the superseded generation"
            );
        });
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn provider_registration_retry_rereads_revoked_authority() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "revoked-before-retry".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        tokio::time::pause();

        link.process_catalog(
            link.admission
                .session_generation()
                .expect("test catalog processing requires a live session"),
            10,
            &body,
        )
        .await
        .unwrap();
        link.wait_for_provider_reconcile_attempts(1).await;
        assert!(link.has_pending_provider_retry());
        link.enable_fake_provider_spawn();
        assert!(harness
            .admission
            .publish_roster_downgrade(RosterEntry::local(LocalTrust::Revoked, 2)));

        advance_provider_reconcile_retry(&link, 0).await;

        assert_eq!(link.provider_retry_attempts(), 1);
        assert!(!link.has_pending_provider_retry());
        link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(10));
            assert!(providers.providers.is_empty());
        });
        assert_eq!(harness.admission.provider_count(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn provider_registration_retry_goes_on_and_success_never_schedules() {
        let mut failing_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, failing_link) = failing_harness.peer_session(None, None);
        let mut successful_harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, successful_link) =
            successful_harness.peer_session(None, None);
        successful_link.enable_fake_provider_spawn();
        let failing_body = provider_catalog_body(vec![provider_catalog_module(
            "bounded".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        let successful_body = provider_catalog_body(vec![provider_catalog_module(
            "positive-control".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        tokio::time::pause();

        successful_link
            .process_catalog(
                successful_link
                    .admission
                    .session_generation()
                    .expect("test catalog processing requires a live session"),
                1,
                &successful_body,
            )
            .await
            .unwrap();
        successful_link
            .wait_for_provider_reconcile_quiescence()
            .await;
        assert_eq!(successful_link.provider_registration_attempts(), 1);
        assert_eq!(successful_link.provider_retry_attempts(), 0);
        assert!(!successful_link.has_pending_provider_retry());
        successful_link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(1));
            assert!(providers.providers.contains_key("positive-control"));
        });

        failing_link
            .process_catalog(
                failing_link
                    .admission
                    .session_generation()
                    .expect("test catalog processing requires a live session"),
                11,
                &failing_body,
            )
            .await
            .unwrap();
        failing_link.wait_for_provider_reconcile_attempts(1).await;
        // Far enough for the pauses to reach their longest value and stay there.
        const ATTEMPTS: usize = 10;
        assert_eq!(
            provider_reconcile_retry_delay(ATTEMPTS - 1),
            Duration::from_secs(60)
        );
        assert_eq!(
            provider_reconcile_retry_delay(usize::MAX),
            Duration::from_secs(60)
        );
        for attempt in 0..ATTEMPTS {
            advance_provider_reconcile_retry(&failing_link, attempt).await;
        }

        assert_eq!(failing_link.provider_retry_attempts(), ATTEMPTS);
        assert_eq!(failing_link.provider_registration_attempts(), ATTEMPTS + 1);
        assert!(failing_link.has_pending_provider_retry());
        failing_link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, None);
            assert!(providers.providers.is_empty());
        });

        // A pause is never cut short.
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(failing_link.provider_registration_attempts(), ATTEMPTS + 1);
        // The daemon takes registrations again.
        failing_link.enable_fake_provider_spawn();
        tokio::time::advance(Duration::from_secs(31)).await;
        failing_link.wait_for_provider_reconcile_quiescence().await;
        failing_link.with_provider_set(|providers| {
            assert_eq!(providers.last_applied_generation, Some(11));
            assert!(providers.providers.contains_key("bounded"));
        });
        assert_eq!(successful_link.provider_retry_attempts(), 0);
        failing_harness.cleanup();
        successful_harness.cleanup();
    }
    /// The retries end with the session, at once and not at the end of a pause.
    #[cfg(test)]
    #[tokio::test]
    async fn provider_registration_retry_ends_with_its_session() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        let body = provider_catalog_body(vec![provider_catalog_module(
            "session-ends".to_string(),
            serde_json::json!({"type": "object"}),
        )]);
        tokio::time::pause();
        link.process_catalog(link.admission.session_generation().unwrap(), 1, &body)
            .await
            .unwrap();
        link.wait_for_provider_reconcile_attempts(1).await;
        for attempt in 0..6 {
            advance_provider_reconcile_retry(&link, attempt).await;
        }
        assert!(link.has_pending_provider_retry());
        let before = tokio::time::Instant::now();
        harness.admission.down("test session closed");
        link.wait_for_provider_reconcile_quiescence().await;
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert_eq!(link.provider_registration_attempts(), 7);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn version_only_upgrade_re_registers_provider_with_new_manifest_version() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let old = provider_reconcile_test_module();
        link.reconcile_providers(1, vec![old.clone()]).await;
        let old_authority_generation = link.provider_snapshot()[0].1;

        let mut upgraded = old;
        upgraded.module_version = "2.0.0".to_string();
        let upgraded_hash = module_hash(&upgraded);
        link.reconcile_providers(2, vec![upgraded]).await;

        assert_eq!(
            link.provider_registration_attempts(),
            2,
            "a version-only upgrade must register a replacement provider"
        );
        link.with_provider_set(|providers| {
            let entry = &providers.providers["registration-race"];
            assert_ne!(
                entry.authority_generation, old_authority_generation,
                "the upgraded manifest must belong to a replacement provider"
            );
            assert_eq!(entry.module_version, "2.0.0");
            assert_eq!(entry.modules_hash, upgraded_hash);
            assert_eq!(providers.last_applied_generation, Some(2));
        });
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Active),
            1
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn description_only_update_stays_in_place_without_provider_drain() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
        link.enable_fake_provider_spawn();
        let old = provider_reconcile_test_module();
        link.reconcile_providers(1, vec![old.clone()]).await;
        let old_authority_generation = link.provider_snapshot()[0].1;

        let mut described = old;
        described.tools[0].description = Some("updated description".to_string());
        let described_hash = module_hash(&described);
        link.reconcile_providers(2, vec![described]).await;

        assert_eq!(
            link.provider_registration_attempts(),
            1,
            "a description-only update must not register a replacement provider"
        );
        link.with_provider_set(|providers| {
            let entry = &providers.providers["registration-race"];
            assert_eq!(
                entry.authority_generation, old_authority_generation,
                "an in-place update must retain the active provider generation"
            );
            assert_eq!(entry.module_version, "1");
            assert_eq!(entry.modules_hash, described_hash);
            assert_eq!(providers.last_applied_generation, Some(2));
        });
        assert_eq!(
            harness
                .admission
                .provider_lifecycle_count(ProviderLifecycle::Draining),
            0,
            "a description-only update must not drain its provider"
        );
        link.teardown_providers().await;
        harness.cleanup();
    }
