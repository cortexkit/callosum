use super::*;

#[test]
fn poisoned_quiescence_waiters_yield_and_observe_completion() {
    for provider_wait in [true, false] {
        let (_, admission) = open_health_authority();
        let provider = admission.register_provider();
        let guard = (!provider_wait).then(|| admission.mint_guard(0));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = admission.state.lock().unwrap();
            panic!("poison admission state");
        }))
        .is_err());
        let (yielded_tx, yielded_rx) = std::sync::mpsc::channel();
        let authority = Arc::clone(&admission);
        let worker = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async move {
                    let wait = async {
                        if provider_wait {
                            authority.wait_provider_fully_quiescent(provider).await;
                            true
                        } else {
                            authority
                                .wait_for_drain(
                                    tokio::time::Instant::now() + Duration::from_secs(30),
                                )
                                .await
                        }
                    };
                    tokio::pin!(wait);
                    let yielded = timeout(Duration::from_millis(50), &mut wait).await.is_err();
                    let _ = yielded_tx.send(yielded);
                    yielded && timeout(Duration::from_secs(30), wait).await == Ok(true)
                })
        });

        // A wall-clock observer can release the obligation even if the runtime
        // worker spins without ever polling its own timeout. Always clean up
        // before asserting so a deliberate regression leaves no runaway thread.
        let yielded = yielded_rx.recv_timeout(Duration::from_secs(30));
        if provider_wait {
            admission.provider_task_terminated(provider);
        }
        drop(guard);
        let completed = worker.join().unwrap();
        assert_eq!(
            yielded,
            Ok(true),
            "poisoned quiescence wait must yield to its runtime timer (provider={provider_wait})"
        );
        assert!(
            completed,
            "real completion must still wake the poisoned waiter"
        );
        assert!(
            admission.state.is_poisoned(),
            "poison must never be cleared"
        );
    }
}

#[tokio::test]
async fn obligation_underflow_fences_without_poisoning() {
    for operation in [
        "commit_succeeded",
        "commit_failed",
        "effectless_handoff",
        "committing_handoff",
        "armed_handoff",
        "close_gate",
        "disarm_armed",
        "disarm_recovery",
        "resolve_recovery",
        "drop_committing",
        "drop_armed",
        "drop_recovery",
        "drop_handler",
        "drop_inbound",
    ] {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let authority = &harness.admission;
        let generation = authority.session_generation().unwrap();
        let mut guard = authority.mint_guard(generation);
        let effect = EffectRef {
            incarnation: "counter-probe".into(),
            seq: 1,
        };
        if !matches!(
            operation,
            "effectless_handoff" | "drop_committing" | "drop_recovery"
        ) {
            guard.set_effect(effect.clone());
        }
        let initial = match operation {
            "armed_handoff" | "close_gate" | "disarm_armed" | "drop_armed" => {
                MutationGuardState::Armed
            }
            "disarm_recovery" | "resolve_recovery" | "drop_recovery" => {
                MutationGuardState::HandedOff
            }
            _ => MutationGuardState::Committing,
        };
        {
            let mut state = authority.state.lock().unwrap();
            state.guards.get_mut(&guard.id).unwrap().state = initial;
            let counts = state.generations.get_mut(&generation).unwrap();
            counts.committing = 0;
            counts.armed = 0;
            counts.recovery_owned = 0;
        }
        let changed = authority.changed.notified();
        let mut guard = Some(guard);
        match operation {
            "commit_succeeded" => assert!(!guard.as_mut().unwrap().commit_succeeded()),
            "commit_failed" => guard.as_mut().unwrap().commit_failed(),
            "effectless_handoff" | "committing_handoff" | "armed_handoff" => {
                guard.as_mut().unwrap().handoff("counter probe")
            }
            "close_gate" => authority.close("counter probe"),
            "disarm_armed" | "disarm_recovery" => guard.as_mut().unwrap().disarm(),
            "resolve_recovery" => authority.resolve_recovery(&effect),
            "drop_committing" | "drop_armed" | "drop_recovery" => drop(guard.take()),
            "drop_handler" => {
                let provider = authority.register_provider();
                assert!(authority.activate_provider(provider));
                let permit = authority.handler_permit(provider).unwrap();
                authority
                    .state
                    .lock()
                    .unwrap()
                    .providers
                    .get_mut(&provider)
                    .unwrap()
                    .accepted_futures = 0;
                drop(permit);
            }
            "drop_inbound" => {
                authority.state.lock().unwrap().rotating = true;
                let dispatch = authority.hold_rotating_inbound_dispatch().unwrap();
                authority.state.lock().unwrap().inbound_dispatches = 0;
                drop(dispatch);
            }
            _ => unreachable!(),
        }
        assert!(
            futures_util::poll!(Box::pin(changed)).is_ready(),
            "counter fault must wake drain: {operation}"
        );
        assert!(
            !authority.state.is_poisoned(),
            "counter fault poisoned the lock: {operation}"
        );
        let state = authority.state.lock().unwrap();
        assert!(
            matches!(state.gate, MutationGateState::Closed(_)),
            "counter fault left gate open: {operation}"
        );
        assert!(
            state.tombstoned,
            "counter fault must fence admission: {operation}"
        );
        assert!(
            state.session.as_ref().unwrap().fence.is_cancelled(),
            "counter fault left session writable: {operation}"
        );
        drop(state);
        assert!(
            authority.health.as_ref().unwrap().0.snapshot()["peers"]["peer"]["gate_closed"]
                .as_bool()
                .unwrap_or(false),
            "counter fault must publish health: {operation}"
        );
        drop(guard);
        harness.cleanup();
    }
}

#[tokio::test]
async fn obligation_overflow_fences_without_poisoning() {
    for operation in [
        "commit_armed",
        "commit_recovery",
        "handoff_recovery",
        "close_recovery",
        "drop_recovery",
        "rotating_inbound",
        "inbound_permit",
    ] {
        let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let authority = &harness.admission;
        let generation = authority.session_generation().unwrap();
        let mut guard = authority.mint_guard(generation);
        guard.set_effect(EffectRef {
            incarnation: "counter-probe".into(),
            seq: 1,
        });
        if operation == "close_recovery" {
            assert!(guard.commit_succeeded());
        }
        if operation == "commit_recovery" {
            // Keep the gate open so the assertion observes the accounting fence,
            // not an earlier administrative closure.
            authority
                .state
                .lock()
                .unwrap()
                .session
                .as_ref()
                .unwrap()
                .fence
                .cancel();
        }
        let permit = authority.inbound_permit(
            generation,
            authority.authority_snapshot().authority_generation,
        );
        {
            let mut state = authority.state.lock().unwrap();
            let counts = state.generations.get_mut(&generation).unwrap();
            if operation == "commit_armed" {
                counts.armed = usize::MAX;
            } else {
                counts.recovery_owned = usize::MAX;
            }
            state.inbound_dispatches = usize::MAX;
            state.rotating = true;
        }
        let mut guard = Some(guard);
        match operation {
            "commit_armed" | "commit_recovery" => {
                assert!(!guard.as_mut().unwrap().commit_succeeded())
            }
            "handoff_recovery" => guard.as_mut().unwrap().handoff("counter probe"),
            "close_recovery" => authority.close("counter probe"),
            "drop_recovery" => drop(guard.take()),
            "rotating_inbound" => assert!(authority.hold_rotating_inbound_dispatch().is_none()),
            "inbound_permit" => assert!(permit.unwrap().admit_dispatch().is_none()),
            _ => unreachable!(),
        }
        assert!(
            !authority.state.is_poisoned(),
            "counter fault poisoned the lock: {operation}"
        );
        let state = authority.state.lock().unwrap();
        assert!(
            state.tombstoned && matches!(state.gate, MutationGateState::Closed(_)),
            "overflow must fence admission: {operation}"
        );
        drop(state);
        assert_eq!(
            harness.health.snapshot()["peers"]["peer"]["gate_closed"],
            true,
            "overflow must publish health: {operation}"
        );
        drop(guard);
        harness.cleanup();
    }
}

#[tokio::test]
async fn generation_retirement_preserves_live_obligations_and_allows_disarmed_drops() {
    for epoch in [None, Some("retained-epoch")] {
        for kind in [
            MutationGuardState::Committing,
            MutationGuardState::Armed,
            MutationGuardState::HandedOff,
        ] {
            for retirement in [
                "commit_failed",
                "effectless_handoff",
                "disarm",
                "recovery",
                "drop",
            ] {
                let (_, authority) = open_health_authority();
                let effect = EffectRef {
                    incarnation: "retirement-probe".into(),
                    seq: 1,
                };
                let mut guard = {
                    let mut state = authority.state.lock().unwrap();
                    let id = PeerAdmission::mint_guard_locked(
                        &mut state,
                        0,
                        None,
                        epoch.map(str::to_owned),
                    )
                    .unwrap();
                    // Isolate the retention predicate from teardown: an old,
                    // non-minting generation must survive on each counter alone.
                    state.session_generation = 1;
                    assert!(!state.generations[&0].minting);
                    assert!(PeerAdmission::transition_obligation_locked(
                        &mut state,
                        0,
                        MutationGuardState::Committing,
                        kind,
                    ));
                    let mut entry = state.guards.get_mut(&id).unwrap();
                    entry.state = kind;
                    entry.effect = Some(effect.clone());
                    MutationGuard {
                        authority: Arc::clone(&authority),
                        id,
                    }
                };
                let mut control = authority.mint_guard(1);
                match retirement {
                    "commit_failed" => control.commit_failed(),
                    "effectless_handoff" => control.handoff("retirement probe"),
                    "disarm" | "recovery" => {
                        control.set_effect(EffectRef {
                            incarnation: "retirement-control".into(),
                            seq: 2,
                        });
                        {
                            let mut state = authority.state.lock().unwrap();
                            assert!(PeerAdmission::transition_obligation_locked(
                                &mut state,
                                1,
                                MutationGuardState::Committing,
                                MutationGuardState::HandedOff,
                            ));
                            state.guards.get_mut(&control.id).unwrap().state =
                                MutationGuardState::HandedOff;
                        }
                        if retirement == "disarm" {
                            control.disarm();
                        } else {
                            authority.resolve_recovery(&EffectRef {
                                incarnation: "retirement-control".into(),
                                seq: 2,
                            });
                        }
                    }
                    "drop" => drop(control),
                    _ => unreachable!(),
                }
                {
                    let state = authority.state.lock().unwrap();
                    let counts = state
                        .generations
                        .get(&0)
                        .expect("retirement removed a generation with an outstanding obligation");
                    assert_eq!(
                        counts.committing,
                        usize::from(kind == MutationGuardState::Committing)
                    );
                    assert_eq!(counts.armed, usize::from(kind == MutationGuardState::Armed));
                    assert_eq!(
                        counts.recovery_owned,
                        usize::from(kind == MutationGuardState::HandedOff)
                    );
                }
                assert!(authority.try_begin_compaction("retained-epoch").is_none());
                assert!(authority.state.lock().unwrap().generations.contains_key(&0));
                match kind {
                    MutationGuardState::Committing => guard.commit_failed(),
                    MutationGuardState::Armed | MutationGuardState::HandedOff => guard.disarm(),
                    MutationGuardState::Disarmed => unreachable!(),
                }
                assert!(!authority.state.lock().unwrap().generations.contains_key(&0));
                assert_eq!(
                    authority.state.lock().unwrap().guards[&guard.id].state,
                    MutationGuardState::Disarmed
                );
                assert!(authority.try_begin_compaction("retained-epoch").is_some());
                // The local object can survive retirement, but every later
                // settlement path is already disarmed and must be a no-op.
                guard.commit_failed();
                guard.handoff("late local cleanup");
                guard.disarm();
                authority.resolve_recovery(&effect);
                drop(guard);
                let state = authority.state.lock().unwrap();
                assert!(!state.tombstoned, "retired disarmed guard fenced admission");
                assert!(matches!(state.gate, MutationGateState::Open));
            }
        }
    }

    for epoch in [None, Some("retained-epoch")] {
        for armed in [false, true] {
            let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
            let authority = &harness.admission;
            let previous = authority.session_generation().unwrap();
            let mut guard = {
                let mut state = authority.state.lock().unwrap();
                let id = PeerAdmission::mint_guard_locked(
                    &mut state,
                    previous,
                    None,
                    epoch.map(str::to_owned),
                )
                .unwrap();
                MutationGuard {
                    authority: Arc::clone(authority),
                    id,
                }
            };
            let effect = EffectRef {
                incarnation: "rotation-retirement".into(),
                seq: 1,
            };
            guard.set_effect(effect.clone());
            if armed {
                assert!(guard.commit_succeeded());
            }
            authority.close("rotation retirement probe");
            authority.set_rotating(&harness.link_handle, 1);
            let (_driver, handle, _stream) = unpolled_session().await;
            let (successor, _, _) = authority
                .bind_session(handle, &harness.negotiated, false)
                .unwrap();
            assert!(successor > previous);
            assert!(authority.final_install(
                successor,
                &harness.link_handle,
                &ExecutionBudget::new(1),
                1,
            ));
            let mut control = authority.mint_guard(successor);
            control.commit_failed();
            assert!(
                authority
                    .state
                    .lock()
                    .unwrap()
                    .generations
                    .contains_key(&previous),
                "rotation retired outstanding work"
            );
            assert!(authority.try_begin_compaction("retained-epoch").is_none());
            if armed {
                assert_eq!(
                    authority.state.lock().unwrap().guards[&guard.id].state,
                    MutationGuardState::HandedOff
                );
                authority.resolve_recovery(&effect);
            } else {
                guard.commit_failed();
            }
            assert!(!authority
                .state
                .lock()
                .unwrap()
                .generations
                .contains_key(&previous));
            guard.disarm();
            drop(guard);
            let state = authority.state.lock().unwrap();
            assert!(!state.tombstoned, "old guard fenced its successor session");
            assert!(matches!(state.gate, MutationGateState::Open));
            drop(state);
            assert!(authority.try_begin_compaction("retained-epoch").is_some());
            harness.cleanup();
        }
    }
}
