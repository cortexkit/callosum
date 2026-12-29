
    #[cfg(test)]
    #[tokio::test]
    async fn startup_count_overflow_closes_clears_recovery_and_never_dispatches() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let pending_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 99,
        };
        let (pending_tx, pending_rx) = oneshot::channel();
        pending.lock().await.insert(pending_effect, pending_tx);
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (mut session, mut events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: Arc::clone(&pending),
            }),
            Some(Arc::clone(&buffered)),
        );
        session.startup_buffer_policy = StartupBufferPolicy {
            event_limit: 1,
            session_byte_limit: 1024,
        };
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let recovery_handle = session.handle.clone();
        let (event_tx, event_rx) = mpsc::channel(1);
        let (closed_tx, closed_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let forward_events = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if matches!(event, SessionEvent::Closed(_)) {
                    closed_tx.send(()).unwrap();
                    release_rx.await.unwrap();
                    let _ = event_tx.send(event).await;
                    break;
                }
                if event_tx.send(event).await.is_err() {
                    break;
                }
            }
        });
        // Production aborts the driver as soon as the owner returns.
        let driver_abort = harness.driver_task.abort_handle();
        let session_task = tokio::spawn(async move {
            let reason = session.run(event_rx).await;
            driver_abort.abort();
            reason
        });

        harness
            .send_mutating_call(&EffectRef {
                incarnation: INC_B.to_string(),
                seq: 1,
            })
            .await;
        timeout(Duration::from_secs(30), buffered_signal)
            .await
            .expect("first call must fill the one-event startup queue");
        assert!(aggregate.retained_body_bytes() > 0);
        harness
            .send_mutating_call(&EffectRef {
                incarnation: INC_B.to_string(),
                seq: 2,
            })
            .await;

        timeout(Duration::from_secs(30), closed_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(!session_task.is_finished(), "the owner must wait for Closed");
        // A recovery query may insert after the first clear, then pause before
        // sending. Delay terminal-event delivery to exercise the final clear.
        let (late_tx, late_rx) = oneshot::channel();
        pending.lock().await.insert(
            EffectRef {
                incarnation: INC_B.to_string(),
                seq: 101,
            },
            late_tx,
        );
        release_tx.send(()).unwrap();
        harness
            .wait_for_peer_bye(STARTUP_BUFFER_OVERFLOW_BYE, Duration::from_secs(30))
            .await;
        let reason = timeout(Duration::from_secs(30), session_task)
            .await
            .expect("count overflow must close the session")
            .unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { code } if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert!(pending.lock().await.is_empty());
        assert!(late_rx.await.is_err());
        forward_events.await.unwrap();
        assert!(recovery_handle
            .set_watermark(EffectRef {
                incarnation: INC_B.to_string(),
                seq: 100,
            })
            .await
            .is_err());
        assert!(timeout(Duration::from_secs(30), pending_rx)
            .await
            .expect("pending status query was not cancelled when the session closed")
            .is_err());
        assert_eq!(dispatch.dispatched_calls(), 0);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        assert!(barrier_tx.send(()).is_err());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_byte_overflow_closes_after_exact_quota_body() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (mut session, events, _dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        session.startup_buffer_policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 64,
        };
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let session_task = tokio::spawn(session.run(events));

        harness.send_call_body(1, vec![b'a'; 64]).await;
        timeout(Duration::from_secs(30), buffered_signal)
            .await
            .expect("body at the exact byte quota must remain buffered");
        assert_eq!(aggregate.retained_body_bytes(), 64);
        harness.send_call_body(2, vec![b'b'; 65]).await;

        harness
            .wait_for_peer_bye(STARTUP_BUFFER_OVERFLOW_BYE, Duration::from_secs(30))
            .await;
        let reason = timeout(Duration::from_secs(30), session_task)
            .await
            .expect("body above the byte quota must close the session")
            .unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { code } if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert_eq!(aggregate.retained_body_bytes(), 0);
        assert!(barrier_tx.send(()).is_err());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn startup_catalog_buffer_handoff_remains_session_byte_bounded() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let first_buffered = buffered.notified();
        let (mut session, events, _dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        session.startup_buffer_policy = StartupBufferPolicy {
            event_limit: 8,
            session_byte_limit: 64,
        };
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let session_task = tokio::spawn(session.run(events));

        harness.send_catalog(1, vec![b'a'; 40]).await;
        timeout(Duration::from_secs(30), first_buffered)
            .await
            .expect("first startup catalog was not accepted by the bounded queue");
        assert_eq!(
            aggregate.retained_body_bytes(),
            40,
            "startup accounting must own a catalog after its transport credit is released"
        );

        harness.send_catalog(2, vec![b'b'; 30]).await;
        let reason = timeout(Duration::from_secs(30), session_task)
            .await
            .expect("catalogs beyond the startup byte limit did not close the session")
            .unwrap();
        assert!(matches!(
            reason,
            CloseReason::LocalBye { code } if code == STARTUP_BUFFER_OVERFLOW_BYE
        ));
        assert_eq!(aggregate.retained_body_bytes(), 0);
        assert!(barrier_tx.send(()).is_err());
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_recovery_result_bypasses_full_queue_then_calls_replay_fifo() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _driver_events, _dispatch, _link) = harness.peer_session(None, None);
        let pending = pending_status_queries();
        let status_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 99,
        };
        let (status_tx, status_rx) = oneshot::channel();
        pending
            .lock()
            .await
            .insert(status_effect.clone(), status_tx);
        let aggregate = Arc::new(StartupBufferBudget::new(128));
        let mut queue = StartupEventQueue::with_policy(
            StartupBufferPolicy {
                event_limit: 2,
                session_byte_limit: 128,
            },
            Arc::clone(&aggregate),
        );
        let (event_tx, mut event_rx) = mpsc::channel(3);
        event_tx.send(startup_call_event(1, 5)).await.unwrap();
        event_tx.send(startup_call_event(2, 7)).await.unwrap();
        event_tx
            .send(SessionEvent::Frame(FedFrame {
                header: FedHeader::EffectStatusResult {
                    effect: status_effect,
                    status: EffectStatusKind::NotFound,
                    k: None,
                    body_omitted: false,
                    ledger_complete: true,
                    running: false,
                    ledger_epoch: "peer-ledger-epoch".to_string(),
                },
                body: Vec::new(),
            }))
            .await
            .unwrap();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let barrier_opener = tokio::spawn(async move {
            let answer = status_rx
                .await
                .expect("matching recovery result must reach its pending query");
            assert!(matches!(
                answer,
                StatusQueryAnswer::NotFound {
                    ledger_complete: true,
                    ..
                }
            ));
            barrier_tx.send(()).unwrap();
        });
        // The sender must outlive the barrier wait: dropping it inside the
        // opener races the closed event channel against barrier.done in the
        // unbiased select, letting the wait observe a spurious close.
        let catalog_rx = session.shared.catalog_tx.subscribe();

        let reason = session
            .wait_for_startup_barrier(
                &mut event_rx,
                &mut queue,
                StartupBarrier {
                    done: barrier_rx,
                    pending_status: Arc::clone(&pending),
                },
                &catalog_rx,
            )
            .await;
        barrier_opener.await.unwrap();

        assert_eq!(reason, None);
        assert!(pending.lock().await.is_empty());
        assert_eq!(
            queue.events.len(),
            2,
            "status result must bypass the full queue"
        );
        assert_eq!(startup_event_seq(queue.pop_front().unwrap()), 1);
        assert_eq!(startup_event_seq(queue.pop_front().unwrap()), 2);
        assert_eq!(aggregate.retained_body_bytes(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    #[test]
    fn forwarder_output_channel_remains_bounded_at_64() {
        let (tx, mut rx) = forwarder_output_channel();
        assert_eq!(tx.capacity(), FORWARDER_OUTPUT_CHANNEL_CAPACITY);

        let terminal = |seq| OutboundCallFrame {
            binary: false,
            effect: EffectRef {
                incarnation: INC_B.to_string(),
                seq,
            },
            kind: "error",
            body: Vec::new(),
            body_omitted: false,
            wire_handoff: None,
            pending_audit: None,
        };
        for seq in 0..FORWARDER_OUTPUT_CHANNEL_CAPACITY as u64 {
            tx.try_send(terminal(seq)).unwrap();
        }
        assert_eq!(rx.len(), FORWARDER_OUTPUT_CHANNEL_CAPACITY);
        assert!(matches!(
            tx.try_send(terminal(FORWARDER_OUTPUT_CHANNEL_CAPACITY as u64)),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        assert_eq!(rx.try_recv().unwrap().effect.seq, 0);
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn startup_replay_over_capacity_delivers_every_refusal_in_order_and_activates() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let (session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            None,
        );
        // The activating call below is declared pure, which the forwarder
        // dispatches only against a read local catalog.
        session
            .shared
            .catalog_tx
            .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        let session_task = tokio::spawn(session.run(events));
        let call_count = FORWARDER_OUTPUT_CHANNEL_CAPACITY as u64 + 1;

        for seq in 1..=call_count {
            harness
                .send_call_to_module(seq, "unconfigured", call_body("mutate"))
                .await;
        }
        let barrier_probe = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 10_000,
        };
        send_peer_effect_status(&mut harness, &barrier_probe).await;
        let probe_result = timeout(
            Duration::from_secs(30),
            next_effect_status_frame(&mut harness, Duration::from_secs(60)),
        )
        .await
        .expect("startup barrier did not consume the ordered probe after buffered calls");
        assert!(matches!(
            probe_result.header,
            FedHeader::EffectStatusResult { effect, .. } if effect == barrier_probe
        ));
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "ordinary calls crossed the startup barrier before recovery completed"
        );

        barrier_tx.send(()).unwrap();
        let refusal_seqs = timeout(Duration::from_secs(30), async {
            let mut seqs = Vec::new();
            while seqs.len() < call_count as usize {
                let frame = harness.next_peer_frame(Duration::from_secs(60)).await;
                match frame.header {
                    FedHeader::CallFrame {
                        effect,
                        kind: CallFrameKind::Error,
                        body_omitted,
                        ..
                    } => {
                        assert!(!body_omitted);
                        let error: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
                        assert_eq!(error["code"], "fed_unknown_module");
                        seqs.push(effect.seq);
                    }
                    // The session's snapshot of the local catalog.
                    FedHeader::Keepalive { .. } | FedHeader::Catalog { .. } => {}
                    other => panic!("expected startup refusal, got {other:?}"),
                }
            }
            seqs
        })
        .await
        .expect("startup replay stalled while draining the bounded forwarder output channel");
        assert_eq!(refusal_seqs, (1..=call_count).collect::<Vec<_>>());

        let active_seq = call_count + 1;
        harness
            .send_call_body(active_seq, call_body("mutate"))
            .await;
        wait_for_dispatched_calls(
            &dispatch,
            1,
            "session did not activate after startup replay",
        )
        .await;
        let active_terminal = timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(60)).await;
                match frame.header {
                    FedHeader::CallFrame { effect, .. } => break effect,
                    FedHeader::Keepalive { .. } | FedHeader::Catalog { .. } => {}
                    other => panic!("expected activated call terminal, got {other:?}"),
                }
            }
        })
        .await
        .expect("activated call did not receive its terminal");
        assert_eq!(
            active_terminal.seq, active_seq,
            "a replayed refusal was duplicated after the ordered refusal set"
        );

        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("startup replay session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn active_call_drains_full_terminal_queue_before_inline_refusal() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, events, dispatch, _link) = harness.peer_session(None, None);
        dispatch.enable_scripted_target_pins();
        let dispatch_gate = dispatch.gate_dispatches();
        let output_attempt_order = Arc::clone(&session.forwarder_output_attempt_order);
        let (inline_entered_tx, inline_entered_rx) = oneshot::channel();
        let (inline_release_tx, inline_release_rx) = oneshot::channel();
        *session
            .inline_forwarder_output_wait
            .lock()
            .expect("inline forwarder output wait lock poisoned") = Some(TestInlineOutputWait {
            entered: inline_entered_tx,
            release: inline_release_rx,
        });
        // The completion calls below are declared pure, which the forwarder
        // dispatches only against a read local catalog.
        session
            .shared
            .catalog_tx
            .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        let session_task = tokio::spawn(session.run(events));
        let completion_count = FORWARDER_OUTPUT_CHANNEL_CAPACITY as u64;

        for seq in 1..=completion_count {
            harness.send_call_body(seq, call_body("mutate")).await;
        }
        wait_for_dispatched_calls(
            &dispatch,
            completion_count as usize,
            "completion pressure calls did not all enter dispatch",
        )
        .await;

        let refusal_seq = completion_count + 1;
        harness
            .send_call_to_module(refusal_seq, "unconfigured", call_body("mutate"))
            .await;
        timeout(Duration::from_secs(30), inline_entered_rx)
            .await
            .expect("active zero-dispatch call did not reach its inline refusal")
            .unwrap();

        dispatch_gate.add_permits(completion_count as usize);
        timeout(Duration::from_secs(30), async {
            while output_attempt_order
                .lock()
                .expect("output attempt order lock poisoned")
                .len()
                < completion_count as usize
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completion terminals did not fill the forwarder output queue");
        inline_release_tx.send(()).unwrap();

        let observed = timeout(Duration::from_secs(30), async {
            let mut effects = Vec::new();
            while effects.len() < refusal_seq as usize {
                let frame = harness.next_peer_frame(Duration::from_secs(60)).await;
                match frame.header {
                    FedHeader::CallFrame { effect, .. } => effects.push(effect.seq),
                    // The session's snapshot of the local catalog.
                    FedHeader::Keepalive { .. } | FedHeader::Catalog { .. } => {}
                    other => panic!("expected a completion or refusal terminal, got {other:?}"),
                }
            }
            effects
        })
        .await
        .expect("active event handling stopped draining the full terminal queue");
        let expected_order = output_attempt_order
            .lock()
            .expect("output attempt order lock poisoned")
            .clone();
        assert_eq!(
            observed, expected_order,
            "the bounded drain changed the terminal producer's FIFO order"
        );
        assert_eq!(
            observed.last(),
            Some(&refusal_seq),
            "the inline refusal overtook an earlier completion terminal"
        );
        let mut completions = observed[..completion_count as usize].to_vec();
        completions.sort_unstable();
        assert_eq!(
            completions,
            (1..=completion_count).collect::<Vec<_>>(),
            "completion pressure reordered, duplicated, or dropped a terminal"
        );

        let responsive_seq = refusal_seq + 1;
        harness
            .send_call_to_module(responsive_seq, "unconfigured", call_body("mutate"))
            .await;
        let responsive = timeout(Duration::from_secs(30), async {
            loop {
                let frame = harness.next_peer_frame(Duration::from_secs(60)).await;
                match frame.header {
                    FedHeader::CallFrame { effect, .. } => break effect.seq,
                    FedHeader::Keepalive { .. } | FedHeader::Catalog { .. } => {}
                    other => panic!("expected responsive refusal, got {other:?}"),
                }
            }
        })
        .await
        .expect("session did not remain responsive after terminal pressure");
        assert_eq!(responsive, responsive_seq);

        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("active pressure session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_bilateral_recoveries_complete_and_activate_both_sessions() {
        let mut first = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let mut second = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let first_effect =
            insert_recovery_effect_for_responder(&first, &second, 71, b"recorded-by-second");
        let second_effect =
            insert_recovery_effect_for_responder(&second, &first, 72, b"recorded-by-first");
        let first_pending = pending_status_queries();
        let second_pending = pending_status_queries();
        let (first_barrier_tx, first_barrier_rx) = oneshot::channel();
        let (second_barrier_tx, second_barrier_rx) = oneshot::channel();
        let (first_session, first_events, first_dispatch, _first_link) = first.peer_session(
            Some(StartupBarrier {
                done: first_barrier_rx,
                pending_status: Arc::clone(&first_pending),
            }),
            None,
        );
        let (second_session, second_events, second_dispatch, _second_link) = second.peer_session(
            Some(StartupBarrier {
                done: second_barrier_rx,
                pending_status: Arc::clone(&second_pending),
            }),
            None,
        );
        // The calls below are declared pure, which the forwarder dispatches
        // only against a read local catalog.
        for session in [&first_session, &second_session] {
            session
                .shared
                .catalog_tx
                .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        }
        let first_session_task = tokio::spawn(first_session.run(first_events));
        let second_session_task = tokio::spawn(second_session.run(second_events));
        let first_recovery = spawn_test_reconciliation(
            Arc::clone(&first.store),
            first.peer_fp.clone(),
            second.store.ledger_epoch().to_string(),
            first.handle.clone(),
            Arc::clone(&first_pending),
            None,
        );
        let second_recovery = spawn_test_reconciliation(
            Arc::clone(&second.store),
            second.peer_fp.clone(),
            first.store.ledger_epoch().to_string(),
            second.handle.clone(),
            Arc::clone(&second_pending),
            None,
        );

        let (first_query, second_query) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                next_effect_status_frame(&mut first, Duration::from_secs(60)),
                next_effect_status_frame(&mut second, Duration::from_secs(60)),
            )
        })
        .await
        .expect("both startup recoveries must issue their sentinel queries");
        let first_queried = match first_query.header {
            FedHeader::EffectStatus { effect } => effect,
            other => panic!("expected first sentinel query, got {other:?}"),
        };
        let second_queried = match second_query.header {
            FedHeader::EffectStatus { effect } => effect,
            other => panic!("expected second sentinel query, got {other:?}"),
        };
        assert_eq!(first_queried, first_effect);
        assert_eq!(second_queried, second_effect);

        send_peer_effect_status(&mut second, &first_queried).await;
        send_peer_effect_status(&mut first, &second_queried).await;
        let (first_response, second_response) = timeout(Duration::from_secs(30), async {
            tokio::join!(
                next_effect_status_frame(&mut first, Duration::from_secs(60)),
                next_effect_status_frame(&mut second, Duration::from_secs(60)),
            )
        })
        .await
        .expect(
            "two recovering peers must answer effect_status before either startup barrier opens",
        );
        send_peer_effect_status_result(&mut second, first_response).await;
        send_peer_effect_status_result(&mut first, second_response).await;

        let (first_result, second_result) = timeout(Duration::from_secs(30), async {
            tokio::join!(first_recovery, second_recovery)
        })
        .await
        .expect("bilateral startup recovery deadlocked waiting for status responses");
        assert_eq!(first_result.unwrap(), ReconcileResult::Complete);
        assert_eq!(second_result.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            first
                .store
                .send_log_get(&first_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );
        assert_eq!(
            second
                .store
                .send_log_get(&second_effect)
                .unwrap()
                .unwrap()
                .state,
            "recorded"
        );

        first_barrier_tx.send(()).unwrap();
        second_barrier_tx.send(()).unwrap();
        first.send_call_body(171, call_body("mutate")).await;
        second.send_call_body(172, call_body("mutate")).await;
        wait_for_dispatched_calls(&first_dispatch, 1, "first session did not activate").await;
        wait_for_dispatched_calls(&second_dispatch, 1, "second session did not activate").await;

        first.send_peer_bye("test_done").await;
        second.send_peer_bye("test_done").await;
        // Hang guards only: closing now waits on store work that runs off the
        // connection threads, which a loaded build server can delay.
        timeout(Duration::from_secs(30), async {
            let (first_reason, second_reason) =
                tokio::join!(first_session_task, second_session_task);
            first_reason.unwrap();
            second_reason.unwrap();
        })
        .await
        .expect("activated bilateral sessions did not close");
        first.cleanup();
        second.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_barrier_failure_flushes_elapsed_reachable_time() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let effect = EffectRef {
            incarnation: INC_B.into(),
            seq: 99_001,
        };
        harness
            .store
            .ledger_admit_typed(
                &harness.peer_fp,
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
        harness
            .store
            .ledger_record(&harness.peer_fp, &effect, "response", b"done", false, 0)
            .unwrap();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let signal = buffered.notified();
        let (session, events, _, _) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        let task = tokio::spawn(session.run(events));
        harness.send_call_body(99_002, call_body("pure")).await;
        // Both waits below are hang guards only: the barrier failure path
        // writes the ledger on the blocking pool, which can take seconds
        // on a loaded build server.
        timeout(Duration::from_secs(30), signal).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        harness.send_peer_bye("startup-failed").await;
        timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        drop(barrier_tx);
        let meta = harness
            .store
            .ledger_meta_get(&harness.peer_fp, INC_B)
            .unwrap()
            .unwrap();
        assert!(
            meta.reachable_time_ms >= 25,
            "failed startup barrier must flush reachable time: {}",
            meta.reachable_time_ms
        );
        harness.cleanup();
    }
    /// A confirmation is taken in, and the next pass over the call ledger is
    /// planned, while somebody else's write holds the store. The session answers
    /// its next frame without waiting for that write.
    #[cfg(test)]
    #[tokio::test]
    async fn a_busy_store_writer_does_not_hold_up_the_next_frame() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        harness
            .store
            .ledger_meta_set(&harness.peer_fp, INC_B, &crate::store::LedgerMeta::default())
            .unwrap();
        let effect = |seq| EffectRef {
            incarnation: INC_B.into(),
            seq,
        };
        let (session, events, _dispatch, _link) = harness.peer_session(None, None);
        let session_task = harness.spawn_production_session(session, events);
        // The first answer shows that the session has started.
        send_peer_effect_status(&mut harness, &effect(1)).await;
        next_effect_status_frame(&mut harness, Duration::from_secs(30)).await;

        let busy = harness.store.occupy_writer_for_test();
        harness.send_confirmed_watermark(&effect(1)).await;
        // Time for the session to begin planning, which waits for the writer.
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_peer_effect_status(&mut harness, &effect(2)).await;
        let answer = next_effect_status_frame(&mut harness, Duration::from_secs(30)).await;
        assert!(
            matches!(&answer.header, FedHeader::EffectStatusResult { effect: asked, .. } if *asked == effect(2)),
            "{answer:?}"
        );
        drop(busy);
        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("the session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_ordinary_call_frames_remain_buffered_until_barrier_opens() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        // The call below is declared pure, which the forwarder dispatches
        // only against a read local catalog.
        session
            .shared
            .catalog_tx
            .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        let session_task = tokio::spawn(session.run(events));

        harness.send_call_body(181, call_body("mutate")).await;
        // Both waits are hang guards only: the replayed mutating call records
        // to the ledger on the blocking pool, which can take seconds under load.
        timeout(Duration::from_secs(30), buffered_signal)
            .await
            .expect("ordinary startup call was not buffered behind the barrier");
        assert_eq!(
            dispatch.dispatched_calls(),
            0,
            "ordinary startup call dispatched before the barrier opened"
        );

        barrier_tx.send(()).unwrap();
        wait_for_dispatched_calls(&dispatch, 1, "buffered call was not replayed").await;
        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("startup buffering session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn background_activation_buffers_calls_until_admission_opens() {
        for phase in 0..3 {
            let fail_activation = phase == 1;
            let close_before_activation = phase == 2;
            let (root, store, mut manager, prepared, mut peer_wire, _) =
                first_clean_activation_fixture().await;
            let admission = Arc::clone(&manager.link.admission);
            let dispatch = Arc::clone(&manager.runtime.shared.dispatch);
            let shutdown = manager.runtime.shared.shutdown.clone();
            let peer_fp = manager.peer().public_key.fingerprint();
            let buffered = Arc::new(Notify::new());
            let buffered_signal = buffered.notified();
            manager.activation_buffered = Some(Arc::clone(&buffered));
            let closed = Arc::new(Notify::new());
            let closed_signal = closed.notified();
            manager.activation_session_closed = Some(Arc::clone(&closed));
            let (entered_tx, entered_rx) = oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *manager.before_final_activation_scan.lock().unwrap() = Some(Box::new(move || {
                let _ = entered_tx.send(());
                release_rx.recv().unwrap();
            }));
            let activation = tokio::spawn(async move {
                let active = manager
                    .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
                    .await;
                (manager, active)
            });
            timeout(Duration::from_secs(30), entered_rx)
                .await
                .expect("background final scan was not reached")
                .unwrap();
            assert!(
                !admission
                    .state
                    .lock()
                    .unwrap()
                    .session
                    .as_ref()
                    .unwrap()
                    .serving_admission_open
            );
            let header = call_header(
                INC_B,
                181,
                "remote",
                Some(&CallSurface::Tool),
                Some(false),
                None,
                30_000,
            );
            peer_wire
                .noise
                .send_all(
                    &mut peer_wire.stream,
                    &encode_frame(&header, &call_body("mutate")).unwrap(),
                )
                .await
                .unwrap();
            let early_close = timeout(Duration::from_secs(30), async {
                tokio::select! {
                    () = buffered_signal => None,
                    frame = async {
                        loop {
                            let frame = peer_wire.next_frame(Duration::from_secs(30)).await;
                            if matches!(frame.header, FedHeader::Bye { .. } | FedHeader::CallFrame { .. }) { return frame; }
                        }
                    } => Some(frame),
                }
            }).await.expect("early call was neither buffered nor refused");
            if fail_activation {
                let store = Arc::clone(&store);
                let peer_fp = peer_fp.clone();
                tokio::task::spawn_blocking(move || {
                    store
                        .send_log_intent(
                            &peer_fp,
                            INC_B,
                            "new-obligation",
                            &EffectRef {
                                incarnation: store.incarnation().to_string(),
                                seq: 1,
                            },
                            "remote",
                            "mutate",
                        )
                        .unwrap();
                })
                .await
                .unwrap();
            }
            if close_before_activation {
                peer_wire.send_bye().await;
                timeout(Duration::from_secs(30), closed_signal)
                    .await
                    .expect("session did not close behind the activation barrier");
            }
            let _ = release_tx.send(());
            assert!(early_close.is_none(), "clean activation must buffer calls instead of returning fed_admission_fenced: {:?}", early_close.map(|frame| frame.header));
            assert_eq!(
                dispatch.dispatched_calls(),
                0,
                "buffered activation call must not dispatch under closed admission"
            );
            let (_manager, active) = activation.await.unwrap();
            if close_before_activation {
                assert!(
                    active.is_none(),
                    "a session closed during activation must not reopen admission"
                );
                assert_eq!(dispatch.dispatched_calls(), 0);
                shutdown.cancel();
                std::fs::remove_dir_all(root).ok();
                continue;
            }
            let terminal = loop {
                let frame = peer_wire.next_frame_with_message(Duration::from_secs(30), "failed activation must explicitly refuse buffered calls before closing the wire").await;
                if matches!(
                    frame.header,
                    FedHeader::Bye { .. } | FedHeader::CallFrame { .. }
                ) {
                    break frame;
                }
            };
            if fail_activation {
                assert!(active.is_none());
                assert!(
                    matches!(terminal.header, FedHeader::Bye { ref code, .. } if code == "fed_recovery_incomplete"),
                    "failed activation must explicitly refuse buffered calls, got {:?}",
                    terminal.header
                );
                assert_eq!(dispatch.dispatched_calls(), 0);
            } else {
                assert!(
                    matches!(terminal.header, FedHeader::CallFrame { ref effect, kind: CallFrameKind::Error, .. } if effect.seq == 181),
                    "buffered call must reach ordinary post-activation refusal, got {:?}",
                    terminal.header
                );
                assert_ne!(
                    serde_json::from_slice::<serde_json::Value>(&terminal.body).unwrap()["error"]
                        ["code"],
                    "fed_admission_fenced"
                );
                peer_wire.send_bye().await;
                timeout(Duration::from_secs(30), active.unwrap().task)
                    .await
                    .expect("activated session did not close")
                    .unwrap();
            }
            shutdown.cancel();
            std::fs::remove_dir_all(root).ok();
        }
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn startup_effect_status_requests_use_the_active_session_rate_limiter() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (session, _events, _dispatch, _link) = harness.peer_session(None, None);
        {
            let mut limiter = session.effect_status_limiter.lock().await;
            limiter.tokens = 0.0;
            limiter.last_refill = Instant::now();
            limiter.rate_limited_once = false;
        }
        let startup_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 191,
        };

        assert!(
            session
                .route_startup_frame(
                    FedFrame {
                        header: FedHeader::EffectStatus {
                            effect: startup_effect.clone(),
                        },
                        body: Vec::new(),
                    },
                    &pending_status_queries(),
                )
                .await
                .is_none(),
            "startup effect_status must be consumed after routing"
        );
        let startup_response =
            next_effect_status_frame(&mut harness, Duration::from_secs(30)).await;
        assert!(matches!(
            startup_response.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Busy,
                ..
            } if effect == startup_effect
        ));
        assert!(session
            .route_startup_frame(
                FedFrame {
                    header: FedHeader::EffectStatus {
                        effect: EffectRef {
                            incarnation: INC_B.to_string(),
                            seq: 193,
                        },
                    },
                    body: Vec::new(),
                },
                &pending_status_queries(),
            )
            .await
            .is_none());
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "the startup limiter must drop the second consecutive over-rate query"
        );

        {
            let mut limiter = session.effect_status_limiter.lock().await;
            limiter.tokens = 0.0;
            limiter.last_refill = Instant::now();
            limiter.rate_limited_once = false;
        }
        let active_effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 192,
        };
        session.on_effect_status(active_effect.clone()).await;
        let active_response = next_effect_status_frame(&mut harness, Duration::from_secs(30)).await;
        assert!(matches!(
            active_response.header,
            FedHeader::EffectStatusResult {
                effect,
                status: EffectStatusKind::Busy,
                ..
            } if effect == active_effect
        ));
        session
            .on_effect_status(EffectRef {
                incarnation: INC_B.to_string(),
                seq: 194,
            })
            .await;
        assert!(
            harness.no_peer_frame_for(Duration::from_millis(100)).await,
            "the active-session limiter must drop the second consecutive over-rate query"
        );

        drop(session);
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn startup_one_sided_recovery_still_completes_and_activates() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let recovery_effect = insert_unsettled_effect(&harness, 201);
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let (session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: Arc::clone(&pending),
            }),
            None,
        );
        // The call below is declared pure, which the forwarder dispatches
        // only against a read local catalog.
        session
            .shared
            .catalog_tx
            .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        let session_task = tokio::spawn(session.run(events));
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            harness.handle.clone(),
            pending,
            None,
        );

        let query = timeout(
            Duration::from_secs(30),
            next_effect_status_frame(&mut harness, Duration::from_secs(60)),
        )
        .await
        .expect("one-sided startup recovery did not issue its query");
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect } if effect == recovery_effect
        ));
        send_not_found_status(&mut harness, &recovery_effect, true).await;
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("one-sided startup recovery did not complete")
                .unwrap(),
            ReconcileResult::Complete
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&recovery_effect)
                .unwrap()
                .unwrap()
                .state,
            "not_sent"
        );

        barrier_tx.send(()).unwrap();
        harness.send_call_body(202, call_body("mutate")).await;
        wait_for_dispatched_calls(&dispatch, 1, "one-sided recovery session did not activate")
            .await;
        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("one-sided recovery session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn startup_recovery_with_two_buffered_catalogs_completes_and_activates() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let recovery_effect = insert_unsettled_effect(&harness, 203);
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let first_buffered = buffered.notified();
        let (session, events, dispatch, link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: Arc::clone(&pending),
            }),
            Some(Arc::clone(&buffered)),
        );
        link.enable_fake_provider_spawn();
        // The activating call below is declared pure, which the forwarder
        // dispatches only against a read local catalog.
        session
            .shared
            .catalog_tx
            .send_replace(crate::forwarder::test_catalog_watch().borrow().clone());
        let session_task = tokio::spawn(session.run(events));
        let catalog_body = provider_catalog_body(Vec::new());

        harness.send_catalog(1, catalog_body.clone()).await;
        timeout(Duration::from_secs(30), first_buffered)
            .await
            .expect("first catalog did not enter the startup buffer");
        harness.send_catalog(2, catalog_body).await;
        tokio::task::yield_now().await;

        // Start recovery only after both catalogs are on the ordered transport.
        // Its outbound query proves the pump did not wait on a slot retained by
        // the startup queue.
        let recovery = spawn_test_reconciliation(
            Arc::clone(&harness.store),
            harness.peer_fp.clone(),
            "peer-ledger-epoch".to_string(),
            harness.handle.clone(),
            pending,
            None,
        );
        let query = timeout(
            Duration::from_secs(30),
            next_effect_status_frame(&mut harness, Duration::from_secs(60)),
        )
        .await
        .expect("catalog backpressure stalled the recovery status query");
        assert!(matches!(
            query.header,
            FedHeader::EffectStatus { effect } if effect == recovery_effect
        ));

        send_not_found_status(&mut harness, &recovery_effect, true).await;
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("two buffered catalogs stalled one-sided recovery")
                .unwrap(),
            ReconcileResult::Complete
        );
        barrier_tx.send(()).unwrap();

        timeout(Duration::from_secs(30), async {
            while link.last_applied_generation() != Some(2) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("buffered catalogs did not drain after recovery");
        harness.send_call_body(204, call_body("mutate")).await;
        wait_for_dispatched_calls(
            &dispatch,
            1,
            "session did not activate after catalog-buffered recovery",
        )
        .await;

        harness.send_peer_bye("test_done").await;
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("recovered session did not close")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn startup_buffered_catalog_reacquires_credit_before_parse() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (session, events, _dispatch, link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending_status_queries(),
            }),
            Some(Arc::clone(&buffered)),
        );
        link.enable_fake_provider_spawn();
        let shutdown = session.shared.shutdown.clone();
        let aggregate = Arc::clone(&session.shared.startup_buffer_budget);
        let held_parse_permits: Vec<_> = (0..CATALOG_PARSE_CONCURRENCY)
            .map(|_| {
                Arc::clone(&session.shared.catalog_parse_permits)
                    .try_acquire_owned()
                    .expect("fresh parse limiter has all permits")
            })
            .collect();
        let mut session_task = harness.spawn_production_session(session, events);
        let body = provider_catalog_body(Vec::new());

        harness.send_catalog(1, body.clone()).await;
        timeout(Duration::from_secs(30), buffered_signal)
            .await
            .expect("catalog did not enter the startup buffer");
        assert_eq!(aggregate.retained_body_bytes(), body.len() as u64);
        barrier_tx.send(()).unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            link.last_applied_generation(),
            None,
            "buffered catalog parsed while every parse permit was held"
        );
        assert_eq!(
            aggregate.retained_body_bytes(),
            0,
            "startup budget must release only after the body credit is restored"
        );

        drop(held_parse_permits);
        let applied = timeout(Duration::from_secs(30), async {
            while link.last_applied_generation() != Some(1) {
                tokio::task::yield_now().await;
            }
        });
        tokio::pin!(applied);
        tokio::select! {
            result = &mut session_task => {
                panic!("session ended before buffered catalog parsing completed: {result:?}");
            }
            result = &mut applied => {
                result.expect("buffered catalog did not parse under its reacquired credit");
            }
        }

        shutdown.cancel();
        timeout(Duration::from_secs(30), &mut session_task)
            .await
            .expect("session did not stop after buffered parse test")
            .unwrap();
        harness.cleanup();
    }
    #[cfg(test)]
    #[tokio::test]
    async fn apply_tombstone_returns_durable_disposition_when_control_channel_is_full() {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let pending = pending_status_queries();
        let (barrier_tx, barrier_rx) = oneshot::channel();
        let buffered = Arc::new(Notify::new());
        let buffered_signal = buffered.notified();
        let (session, events, dispatch, _link) = harness.peer_session(
            Some(StartupBarrier {
                done: barrier_rx,
                pending_status: pending,
            }),
            Some(Arc::clone(&buffered)),
        );
        let session_task = tokio::spawn(session.run(events));
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        harness.send_mutating_call(&effect).await;
        buffered_signal.await;

        let (control_tx, mut control_rx) = mpsc::channel(16);
        for _ in 0..16 {
            control_tx
                .send(PeerControl::CandidatesRefreshed)
                .await
                .unwrap();
        }
        let peers = Arc::new(StdMutex::new(HashMap::from([(
            harness.peer_public,
            RendezvousPeerEntry {
                hub_live_candidates: Vec::new(),
                last_notified_candidates: None,
                last_notified_online: None,
                last_scope_registry_facts: None,
                admission: Arc::clone(&harness.admission),
                control: PeerControlHandle { tx: control_tx },
                origin: PeerOrigin::StaticProfile,
                withdrawing: false,
                withdrawal_answer: None,
                retired: CancellationToken::new(),
            },
        )])));
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: harness.peer_public.to_hex(),
            enrollment_id: "enrollment".to_string(),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("1").unwrap(),
        };
        let store = Arc::clone(&harness.store);
        let router = AcceptRouter::new(Arc::clone(&store));
        let shutdown = CancellationToken::new();

        let durable = timeout(
            Duration::from_secs(30),
            apply_tombstone_inner(&store, &peers, &router, &shutdown, &record, None, None),
        )
        .await
        .expect("a full control channel must not stall tombstone disposition");
        assert!(durable);
        assert!(harness.admission.is_tombstoned());
        assert!(harness
            .store
            .rdv_is_tombstoned(harness.peer_public)
            .unwrap());
        for _ in 0..16 {
            assert!(matches!(
                control_rx.try_recv(),
                Ok(PeerControl::CandidatesRefreshed)
            ));
        }
        assert!(matches!(
            timeout(Duration::from_secs(30), control_rx.recv())
                .await
                .expect("the terminal control was dropped behind a full channel"),
            Some(PeerControl::Tombstone)
        ));

        harness.handle.bye(RECIPIENT_TOMBSTONED_BYE).await.unwrap();
        harness
            .wait_for_peer_bye(RECIPIENT_TOMBSTONED_BYE, Duration::from_secs(30))
            .await;
        let _ = barrier_tx.send(());
        timeout(Duration::from_secs(30), session_task)
            .await
            .expect("tombstoned peer session did not close")
            .unwrap();
        harness.admission.publish_tombstone();
        assert_eq!(dispatch.dispatched_calls(), 0);
        harness.cleanup();
    }
    #[cfg(test)]
    async fn run_peer_insert_tombstone_race(fail_append: bool) {
        let root = temp_dir("peer-insert-tombstone-race");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let local_key = Arc::new(DeviceKeypair::generate().unwrap());
        let profile = Profile::parse(
            r#"{
              "device_key_path": "/tmp/fed-test.key",
              "listen_addr": "127.0.0.1:7841",
              "peers": []
            }"#,
            local_key.public(),
        )
        .unwrap();
        let shutdown = CancellationToken::new();
        let health = Arc::new(HealthState::default());
        let shared = Arc::new(Shared {
            settings: None,
            remote_pairing: Default::default(),
            secrets: Default::default(),
            health,
            shutdown: shutdown.clone(),
            ..Shared::for_test(local_key, profile, Arc::clone(&store), &root)
        });
        let router = AcceptRouter::new(Arc::clone(&store));
        let control = RendezvousRuntime::new(shared, router.clone());
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.public_key.to_hex(),
            enrollment_id: "insert-race".to_string(),
            generation: fed_core::rdv::DecimalString::new("3").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("3").unwrap(),
        };
        if fail_append {
            store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        control.set_before_peer_insert_hook(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        let add = tokio::task::spawn_blocking({
            let control = control.clone();
            move || control.add_peer_runtime(peer, PeerOrigin::StaticProfile)
        });
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        apply_tombstone_inner(&store, &control.peers, &router, &shutdown, &record, None, None).await;
        assert_eq!(
            store
                .rdv_is_tombstoned(PublicKey::from_hex(&record.x25519_pubkey_hex).unwrap())
                .unwrap(),
            !fail_append,
            "test setup must exercise the selected append disposition"
        );
        release_tx.send(()).unwrap();

        let runtime = add.await.unwrap();
        assert!(
            runtime.admission.is_tombstoned(),
            "post-insert checks must revoke an admission created during publication"
        );
        shutdown.cancel();
        drop(runtime);
        drop(control);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_insert_rechecks_transient_tombstone_after_failed_append() {
        run_peer_insert_tombstone_race(true).await;
    }
    #[cfg(test)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_insert_rechecks_durable_tombstone_after_successful_append() {
        run_peer_insert_tombstone_race(false).await;
    }
    #[cfg(test)]
    #[tokio::test]
    async fn tombstone_append_failure_refuses_immediately_and_retry_persists_the_row() {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (control_tx, mut control_rx) = mpsc::channel(1);
        let peers = Arc::new(StdMutex::new(HashMap::from([(
            harness.peer_public,
            RendezvousPeerEntry {
                hub_live_candidates: Vec::new(),
                last_notified_candidates: None,
                last_notified_online: None,
                last_scope_registry_facts: None,
                admission: Arc::clone(&harness.admission),
                control: PeerControlHandle { tx: control_tx },
                origin: PeerOrigin::StaticProfile,
                withdrawing: false,
                withdrawal_answer: None,
                retired: CancellationToken::new(),
            },
        )])));
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: harness.peer_public.to_hex(),
            enrollment_id: "append-failure".to_string(),
            generation: fed_core::rdv::DecimalString::new("2").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("2").unwrap(),
        };
        let router = AcceptRouter::new(Arc::clone(&harness.store));
        let shutdown = CancellationToken::new();
        harness
            .store
            .fault_hooks()
            .arm(FaultPoint::RdvAppendTombstone);

        apply_tombstone_inner(&harness.store, &peers, &router, &shutdown, &record, None, None).await;
        assert!(matches!(
            control_rx.recv().await,
            Some(PeerControl::Tombstone)
        ));
        assert!(
            !harness
                .store
                .rdv_is_tombstoned(harness.peer_public)
                .unwrap(),
            "the injected first append must leave no durable tombstone"
        );
        assert!(router.transiently_tombstoned(harness.peer_public));
        assert!(
            harness.admission.is_tombstoned(),
            "the peer authority must be revoked before the failed append returns"
        );
        let outcome = harness
            .handler(true, 30_000)
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await;
        assert_eq!(
            outcome,
            subc_client_rs::HandlerOutcome::Error {
                code: "fed_tombstoned".to_string(),
                message: "peer admission was revoked".to_string(),
            },
            "a failed tombstone write must still revoke mutation admission"
        );

        timeout(Duration::from_secs(30), async {
            loop {
                if harness
                    .store
                    .rdv_is_tombstoned(harness.peer_public)
                    .unwrap()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bounded-backoff retry did not persist the tombstone");
        // The retry writes the row first and clears the in-memory tombstone
        // after, so there is a moment where the row exists and the flag is
        // still set. Wait for the flag too, bounded so a retry that never
        // clears it still fails.
        timeout(Duration::from_secs(30), async {
            while router.transiently_tombstoned(harness.peer_public) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("persisted retry must clear the transient tombstone");
        harness.cleanup();
    }
    #[cfg(test)]
    fn supersession_tombstone_for_retry_test(
        peer: PublicKey,
        enrollment_id: &str,
        revoke_generation: u64,
        supersession_generation: u64,
    ) -> LocalTombstoneRecord {
        LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: enrollment_id.to_string(),
            generation: DecimalString::new(revoke_generation.to_string()).unwrap(),
            supersession_generation: Some(
                DecimalString::new(supersession_generation.to_string()).unwrap(),
            ),
            issued_at_ms: DecimalString::new(revoke_generation.to_string()).unwrap(),
        }
    }
    #[cfg(test)]
    #[test]
    fn tombstone_retry_queue_coalesces_identical_records_and_releases_after_drain() {
        let root = temp_dir("tombstone-retry-queue-shape");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);
        let second = supersession_tombstone_for_retry_test(peer, "enrollment-2", 2, 30);

        assert!(router.enqueue_tombstone_retry(peer, (first.clone(), None, None)));
        assert!(!router.enqueue_tombstone_retry(peer, (first.clone(), None, None)));
        assert!(!router.enqueue_tombstone_retry(peer, (second.clone(), None, None)));
        assert!(!router.enqueue_tombstone_retry(peer, (second.clone(), None, Some(false))));
        assert_eq!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&peer)
                .cloned(),
            Some(VecDeque::from([(first.clone(), None, None), (second.clone(), None, None), (second.clone(), None, Some(false))])),
            "a distinct generation or a replay with new origin must remain queued"
        );

        assert_eq!(
            router.next_tombstone_retry(peer, &(first, None, None)),
            Some((second.clone(), None, None)),
            "completing T1 must coalesce its byte-identical replay and retain distinct T2"
        );
        assert!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "ownership must remain held while T2 is outstanding"
        );
        assert_eq!(router.next_tombstone_retry(peer, &(second.clone(), None, None)), Some((second.clone(), None, Some(false))));
        assert_eq!(router.next_tombstone_retry(peer, &(second, None, Some(false))), None);
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "ownership may be released only after every distinct record drains"
        );

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn queued_re_revocation_survives_reenrollment_and_restart() {
        let root = temp_dir("tombstone-retry-rerevocation");
        let store_descriptor = descriptor(&root);
        let store = Arc::new(FedStore::open(&store_descriptor).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peers = Arc::new(StdMutex::new(HashMap::new()));
        let shutdown = CancellationToken::new();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);
        let second = supersession_tombstone_for_retry_test(peer, "enrollment-2", 2, 30);

        store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        assert!(
            !apply_tombstone_inner(&store, &peers, &router, &shutdown, &first, None, None).await,
            "T1 must enter the retry owner after its initial append fails"
        );
        tokio::task::yield_now().await;
        assert!(router
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&peer));

        assert!(
            apply_tombstone_inner(&store, &peers, &router, &shutdown, &first, None, None).await,
            "control replay must persist T1 while its old retry remains asleep"
        );
        assert!(store
            .rdv_record_supersession(peer, 20, "enrollment-2", 20)
            .unwrap());
        let mut repaired = RosterEntry::local(LocalTrust::Verified, 1);
        repaired.reenrollment_enrollment_id = Some("enrollment-2".to_string());
        store.roster_commit(peer, repaired).unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "the re-enrollment watermark must supersede only T1"
        );

        store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
        assert!(
            !apply_tombstone_inner(&store, &peers, &router, &shutdown, &second, None, None).await,
            "T2 must take the failed-append path while T1 still owns retry"
        );
        assert_eq!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&peer)
                .cloned(),
            Some(VecDeque::from([(second.clone(), None, None)])),
            "the newer re-revocation must be queued instead of discarded"
        );

        advance_one_roster_retry(&router).await;
        assert!(
            router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "the owner must remain registered after T1 while queued T2 is pending"
        );
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "T1 alone must remain superseded before T2's retry runs"
        );

        advance_one_roster_retry(&router).await;
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store.rdv_tombstones(peer).unwrap(),
            vec![first.clone(), second.clone()],
            "the idempotent T1 replay and distinct T2 must leave exactly two durable rows"
        );
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "the owner must release only after T2 is durable"
        );

        shutdown.cancel();
        drop(router);
        drop(peers);
        drop(store);
        let reopened = FedStore::open(&store_descriptor).unwrap();
        assert!(
            reopened.rdv_is_tombstoned(peer).unwrap(),
            "T2 must survive restart and override the re-enrollment watermark"
        );
        assert_eq!(reopened.rdv_tombstones(peer).unwrap().len(), 2);
        drop(reopened);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[tokio::test(start_paused = true)]
    async fn tombstone_retry_shutdown_releases_queued_ownership() {
        let root = temp_dir("tombstone-retry-shutdown");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peers = Arc::new(StdMutex::new(HashMap::new()));
        let shutdown = CancellationToken::new();
        let peer = DeviceKeypair::generate().unwrap().public();
        let record = supersession_tombstone_for_retry_test(peer, "enrollment-1", 1, 10);

        spawn_tombstone_retry(
            Arc::clone(&store),
            peers,
            router.clone(),
            shutdown.clone(),
            peer,
            (record, None, None),
        );
        tokio::task::yield_now().await;
        assert!(router
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(&peer));

        shutdown.cancel();
        for _ in 0..10 {
            if !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            !router
                .inner
                .tombstone_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&peer),
            "shutdown must release retry ownership"
        );
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());

        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn connection_manager_malformed_tombstone_summary_fails_closed() {
        let peer = peer_for_tombstone_test(DeviceKeypair::generate().unwrap().public());
        let (root, store) = store_with_malformed_tombstone(peer.public_key);
        assert!(
            store.rdv_is_tombstoned(peer.public_key).unwrap(),
            "malformed tombstone history must be represented as a permanent ban"
        );

        // Invariant: malformed durable history fails closed, so the peer is refused.
        assert!(
            ConnectionManager::is_tombstoned(&store, &peer, &PeerAdmission::new()),
            "malformed history must refuse a possibly-revoked peer"
        );

        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    #[test]
    fn transient_tombstones_reconcile_by_generation_not_pubkey_membership() {
        let root = temp_dir("transient-generation-accounting");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peer = DeviceKeypair::generate().unwrap().public();
        let admission = PeerAdmission::new();
        admission.publish_tombstone();
        router.publish_tombstone(peer, Some(3), "enrollment-a");
        router.publish_tombstone(peer, Some(7), "enrollment-b");
        router.confirm_tombstone_durable(peer, Some(3), "enrollment-a");
        assert!(router.transiently_tombstoned(peer));
        assert_eq!(
            router.reconcile_tombstone_and_admission(peer, Some(5), &admission),
            TombstoneOutcome::Kept
        );
        assert!(
            router.transiently_tombstoned(peer),
            "a newer pending generation must keep the transient gate closed"
        );
        assert_eq!(
            router.reconcile_tombstone_and_admission(peer, Some(7), &admission),
            TombstoneOutcome::Cleared
        );
        assert!(!router.transiently_tombstoned(peer));
        assert!(!admission.is_tombstoned());
        assert_eq!(
            router.reconcile_tombstone_and_admission(peer, Some(7), &admission),
            TombstoneOutcome::NothingToClear
        );
        // A tombstone that isn't stored yet refuses the peer on its own.
        router.publish_tombstone(peer, Some(8), "enrollment-c");
        assert_eq!(
            router.reconcile_tombstone_and_admission(peer, Some(8), &admission),
            TombstoneOutcome::Cleared
        );
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    /// A tombstone is enforced in memory before its store write. The watches
    /// that hide tombstoned devices (`paired_devices_watch`,
    /// `remote_providers_watch`) re-read on the pairing signal, and the store
    /// write raises it only when it succeeds. Publishing the in-memory refusal
    /// must raise it too, so a failed or refused write is not left to the
    /// watches' 30-second backstop.
    #[cfg(test)]
    #[test]
    fn publishing_a_transient_tombstone_raises_the_pairing_signal() {
        let root = temp_dir("transient-tombstone-signal");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let router = AcceptRouter::new(Arc::clone(&store));
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut pairing = store.management_signals.subscribe_pairing();
        pairing.borrow_and_update();

        router.publish_tombstone(peer, Some(3), "enrollment-a");
        assert!(
            pairing.has_changed().unwrap(),
            "a transient supersession tombstone must wake the pairing watches"
        );
        pairing.borrow_and_update();

        router.publish_tombstone(peer, None, "");
        assert!(
            pairing.has_changed().unwrap(),
            "a transient permanent tombstone must wake the pairing watches"
        );
        pairing.borrow_and_update();

        // Publishing a refusal that is already in force changes nothing a
        // watch shows.
        router.publish_tombstone(peer, Some(3), "enrollment-a");
        assert!(!pairing.has_changed().unwrap());
        assert!(store.rdv_is_tombstoned(peer).is_ok_and(|durable| !durable));
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
    #[cfg(test)]
    fn accept_queue_router_for_test(
        tag: &str,
    ) -> (
        PathBuf,
        Arc<FedStore>,
        DeviceKeypair,
        AcceptRouter,
        mpsc::Receiver<AcceptedConnection>,
    ) {
        let root = temp_dir(tag);
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let peer_key = DeviceKeypair::generate().unwrap();
        let peer_public = peer_key.public();
        let roster_entry = RosterEntry::local(LocalTrust::Verified, 0);
        store
            .roster_commit(peer_public, roster_entry.clone())
            .unwrap();
        let local_membership = LocalMembershipAuthority::new();
        local_membership.publish_entry(roster_entry);
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&store),
            RosterAuthority::new(),
            Some(local_membership),
        );
        let (accepted_tx, accepted_rx) = mpsc::channel(2);
        router.register(peer_public, accepted_tx);
        (root, store, peer_key, router, accepted_rx)
    }
    #[cfg(test)]
    async fn route_authenticated_connection_for_test(
        router: &AcceptRouter,
        peer_key: &DeviceKeypair,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let listener_key = DeviceKeypair::generate().unwrap();
        let listener_public = listener_key.public();
        let peer_public = peer_key.public();
        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let session = respond(&mut stream, std::sync::Arc::new(listener_key.clone()), &[peer_public])
                .await
                .unwrap();
            router.route_checked(stream, session);
        };
        let dial = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let _session = initiate(&mut stream, std::sync::Arc::new(peer_key.clone()), listener_public)
                .await
                .unwrap();
        };
        tokio::join!(accept, dial);
    }
    /// A trust import into an account-enrolled store holds every restored
    /// device, and accepting a connection checks the hold. Before any signed
    /// registry snapshot no restored device gets a session; a snapshot that
    /// lists Y releases Y while X stays refused on every later attempt; a later
    /// snapshot listing X releases it. The reloads mirror what the daemon does
    /// at startup and after it commits each registry snapshot.
    #[cfg(test)]
    #[tokio::test]
    async fn restored_devices_are_refused_until_the_account_registry_lists_them() {
        let source = temp_dir("restore-hold-accept-source");
        let source_store = FedStore::open(&descriptor(&source)).unwrap();
        source_store
            .set_enrollment_field("account_id", &serde_json::json!("account-restore"))
            .unwrap();
        source_store
            .set_enrollment_field(
                "account_signing_key",
                &serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed(
                    "restore-hold",
                    [9; 32]
                )
                .pin()),
            )
            .unwrap();
        let x = DeviceKeypair::generate().unwrap();
        let y = DeviceKeypair::generate().unwrap();
        for peer in [&x, &y] {
            source_store
                .roster_commit(peer.public(), RosterEntry::local(LocalTrust::Verified, 0))
                .unwrap();
        }
        drop(source_store);
        let backup = crate::store::export_trust_document(&source.join("store.db")).unwrap();
        let root = temp_dir("restore-hold-accept-target");
        crate::store::import_trust_document(&backup.bytes, &root, None).unwrap();

        // An import writes the store under callosum's own module identity.
        let store = Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let roster = RosterAuthority::new();
        let reload = || {
            roster.set_restore_unconfirmed(store.trust_restore_unconfirmed_keys().unwrap());
        };
        reload();
        // A snapshot releases only when it is bound to this computer's account.
        store
            .qr_select_vault_credential(true, fed_core::time::now_ms())
            .unwrap();
        let binding = crate::store::enrollment_cli_account_binding(&root.join("store.db"))
            .unwrap()
            .expect("the restored enrollment binds an account");
        let local_membership = LocalMembershipAuthority::new();
        local_membership.publish_entry(RosterEntry::local(LocalTrust::Verified, 0));
        let router = AcceptRouter::new_with_roster(
            Arc::clone(&store),
            Arc::clone(&roster),
            Some(local_membership),
        );
        let (x_tx, x_rx) = mpsc::channel(8);
        let (y_tx, y_rx) = mpsc::channel(8);
        router.register(x.public(), x_tx);
        router.register(y.public(), y_tx);

        route_authenticated_connection_for_test(&router, &x).await;
        route_authenticated_connection_for_test(&router, &y).await;
        assert_eq!(
            (x_rx.len(), y_rx.len()),
            (0, 0),
            "no restored device is admitted before a registry snapshot"
        );

        store
            .trust_restore_release_listed(Some(&binding), &[y.public()])
            .unwrap();
        reload();
        for _ in 0..3 {
            route_authenticated_connection_for_test(&router, &x).await;
        }
        route_authenticated_connection_for_test(&router, &y).await;
        assert_eq!(x_rx.len(), 0, "a device the snapshot omits stays refused");
        assert_eq!(y_rx.len(), 1, "a device the snapshot lists is admitted");

        store
            .trust_restore_release_listed(Some(&binding), &[x.public(), y.public()])
            .unwrap();
        reload();
        route_authenticated_connection_for_test(&router, &x).await;
        assert_eq!(x_rx.len(), 1, "a later snapshot listing the device releases it");

        drop((x_rx, y_rx, router, store));
        for path in [source, root] {
            std::fs::remove_dir_all(path).ok();
        }
    }
    #[cfg(test)]
    #[test]
    fn accept_drop_log_decision_logs_once_per_interval_per_peer() {
        let peer = DeviceKeypair::generate().unwrap().public();
        let other = DeviceKeypair::generate().unwrap().public();
        let mut states = InboundAcceptDropLogs::default();
        let start = tokio::time::Instant::now();
        assert_eq!(accept_drop_log_decision(&mut states, peer, start), Some(0));
        assert_eq!(
            accept_drop_log_decision(&mut states, peer, start + Duration::from_secs(9)),
            None,
            "a drop inside the interval is only counted"
        );
        assert_eq!(
            accept_drop_log_decision(&mut states, other, start + Duration::from_secs(9)),
            Some(0),
            "the interval is per peer"
        );
        assert_eq!(
            accept_drop_log_decision(&mut states, peer, start + ACCEPT_DROP_LOG_INTERVAL),
            Some(1),
            "the first drop after the interval logs and reports the counted one"
        );
        assert_eq!(
            accept_drop_log_decision(
                &mut states,
                peer,
                start + ACCEPT_DROP_LOG_INTERVAL + Duration::from_secs(1)
            ),
            None,
            "the interval restarts from the last logged drop"
        );
    }
    #[cfg(test)]
    #[test]
    fn accept_drop_log_cache_evicts_the_least_recently_used_key() {
        let mut states = InboundAcceptDropLogs::default();
        let now = tokio::time::Instant::now();
        let keys: Vec<_> = (0..=ACCEPT_DROP_LOG_LIMIT)
            .map(|_| DeviceKeypair::generate().unwrap().public())
            .collect();
        for &peer in &keys[..ACCEPT_DROP_LOG_LIMIT] {
            assert_eq!(accept_drop_log_decision(&mut states, peer, now), Some(0));
        }
        assert_eq!(accept_drop_log_decision(&mut states, keys[0], now), None);
        accept_drop_log_decision(&mut states, keys[ACCEPT_DROP_LOG_LIMIT], now);
        assert_eq!(states.entries.len(), ACCEPT_DROP_LOG_LIMIT);
        assert_eq!(states.overflow, 1);
        assert!(states.entries.contains_key(&keys[0]));
        assert!(!states.entries.contains_key(&keys[1]));
    }
    // Real time on purpose: these connections do real socket I/O, and a paused
    // tokio clock auto-advances while the runtime waits on it, which can make
    // the ten-second interval appear to pass between two immediate drops. The
    // interval itself is covered with exact instants in the test above.
    #[cfg(test)]
    #[tokio::test]
    async fn full_accept_queue_warns_once_per_peer_and_reports_suppressed_drops() {
        crate::rdv_control::install_test_logger();
        let (root, store, peer_key, router, accepted_rx) =
            accept_queue_router_for_test("accept-queue-full-log");
        let peer_fingerprint = peer_key.public().fingerprint();
        let mark = crate::rdv_control::install_test_logger();

        route_authenticated_connection_for_test(&router, &peer_key).await;
        route_authenticated_connection_for_test(&router, &peer_key).await;
        assert_eq!(
            accepted_rx.len(),
            2,
            "the accept queue should hold two sessions"
        );

        route_authenticated_connection_for_test(&router, &peer_key).await;
        let warnings = || {
            crate::rdv_control::test_records_since(mark)
                .into_iter()
                .filter(|record| {
                    record.target == "runtime"
                        && record.level == tracing::Level::WARN
                        && record.message.contains(&peer_fingerprint)
                })
                .collect::<Vec<_>>()
        };
        let first_warnings = warnings();
        assert_eq!(
            first_warnings.len(),
            1,
            "one full-queue drop should log one WARN"
        );
        assert!(first_warnings[0]
            .message
            .contains("closed an authenticated connection from a peer"));
        assert!(first_warnings[0].message.contains("accept queue was full"));

        route_authenticated_connection_for_test(&router, &peer_key).await;
        assert_eq!(
            warnings().len(),
            1,
            "an immediate second drop should only be counted"
        );

        drop(accepted_rx);
        drop(router);
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
