use super::*;

fn probe_effect(incarnation: &str, seq: u64) -> EffectRef {
    EffectRef {
        incarnation: incarnation.into(),
        seq,
    }
}

fn mint_probe_guard(admission: &Arc<PeerAdmission>) -> MutationGuard {
    let mut state = admission.state.lock().unwrap();
    let id = PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into()))
        .expect("probe capacity admits the guard");
    MutationGuard {
        authority: Arc::clone(admission),
        id,
    }
}

/// Usage as the capacity check reports it, and the same figure recounted from
/// recorded body bytes, every guard that is not disarmed, and every restarted
/// reservation, independently of the running totals the check reads.
fn usage_and_recount(admission: &PeerAdmission) -> (u64, u64) {
    let state = admission.state.lock().unwrap();
    let live: u128 = state
        .guards
        .entries
        .values()
        .filter(|guard| guard.state != MutationGuardState::Disarmed)
        .map(|guard| u128::from(guard.origin_reservation_bytes))
        .sum();
    let restarted: u128 = state
        .origin_send_log
        .restarted_reservations
        .by_effect
        .values()
        .map(|bytes| u128::from(*bytes))
        .sum();
    let recount = u128::from(state.origin_send_log.recorded_body_bytes) + live + restarted;
    (
        PeerAdmission::origin_send_log_usage_locked(&state),
        u64::try_from(recount).unwrap_or(u64::MAX),
    )
}

fn assert_usage(admission: &PeerAdmission, expected: u64, step: &str) {
    assert_eq!(
        usage_and_recount(admission),
        (expected, expected),
        "usage after {step}"
    );
}

#[test]
fn origin_capacity_paths_do_not_walk_open_guards() {
    let admission = PeerAdmission::new();
    admission.configure_origin_send_log_capacity_for_test(1 << 20, 1 << 19, 10);
    let mut held: Vec<MutationGuard> = (0..8)
        .map(|seq| {
            let mut guard = mint_probe_guard(&admission);
            guard.set_effect(probe_effect("held", seq));
            guard
        })
        .collect();
    let scans = || {
        admission
            .state
            .lock()
            .unwrap()
            .guards
            .full_scans
            .load(Ordering::Relaxed)
    };
    admission
        .state
        .lock()
        .unwrap()
        .guards
        .full_scans
        .store(0, Ordering::Relaxed);

    let mut probe = mint_probe_guard(&admission);
    assert_eq!(
        scans(),
        0,
        "the capacity check during mint walked every open guard"
    );
    probe.set_effect(probe_effect("probe", 0));
    admission.record_origin_terminal(&probe_effect("probe", 0), 4);
    admission.release_origin_reservation(&probe_effect("held", 3));
    assert_eq!(scans(), 0, "reservation release walked every open guard");
    assert_usage(&admission, 4 + 7 * 10, "one terminal and one release");

    probe.commit_failed();
    for guard in &mut held {
        guard.commit_failed();
    }
}

#[test]
fn reservation_totals_follow_every_guard_transition() {
    let admission = PeerAdmission::new();
    admission.configure_origin_send_log_capacity_for_test(1000, 500, 10);

    // Stays committing to the end, so generation 1 outlives every step.
    let mut anchor = mint_probe_guard(&admission);
    anchor.set_effect(probe_effect("anchor", 0));
    assert_usage(&admission, 10, "the first mint");
    admission.record_origin_terminal(&probe_effect("anchor", 0), 3);
    assert_usage(&admission, 3, "a terminal replaced the reservation");

    // Disarming drops the reservation from the total even though the entry
    // keeps its byte count; a later release then finds the disarmed guard.
    let mut disarmed = mint_probe_guard(&admission);
    disarmed.set_effect(probe_effect("disarmed", 0));
    assert_usage(&admission, 13, "a second mint");
    assert!(
        !disarmed.commit_succeeded(),
        "no session, so the guard is handed off"
    );
    assert_usage(&admission, 13, "a handoff");
    disarmed.disarm();
    assert_usage(&admission, 3, "a disarm");
    admission.release_origin_reservation(&probe_effect("disarmed", 0));
    assert_eq!(
        admission.state.lock().unwrap().guards[&disarmed.id].origin_reservation_bytes,
        0,
        "release clears the disarmed guard's bytes, as a full scan would"
    );
    assert_usage(&admission, 3, "releasing a disarmed guard");

    // A dropped handed-off guard is re-inserted for recovery, still reserved.
    let mut recovered = mint_probe_guard(&admission);
    recovered.set_effect(probe_effect("recovered", 0));
    assert!(!recovered.commit_succeeded());
    drop(recovered);
    assert_usage(&admission, 13, "dropping a handed-off guard");
    admission.resolve_recovery(&probe_effect("recovered", 0));
    assert_usage(&admission, 3, "resolving recovery");

    let mut effectless = mint_probe_guard(&admission);
    assert_usage(&admission, 13, "an effectless mint");
    effectless.handoff("effectless probe");
    assert_usage(&admission, 3, "an effectless handoff");
    drop(effectless);

    admission
        .state
        .lock()
        .unwrap()
        .origin_send_log
        .restarted_reservations = RestartedReservations::new(HashMap::from([
        (probe_effect("restarted", 0), 10),
        (probe_effect("restarted", 1), 10),
    ]));
    assert_usage(&admission, 23, "restoring two restarted reservations");
    admission.release_origin_reservation(&probe_effect("restarted", 0));
    assert_usage(&admission, 13, "releasing a restarted reservation");
    admission.release_origin_reservation(&probe_effect("restarted", 0));
    assert_usage(&admission, 13, "releasing it twice");

    // Two guards with one effect release lowest id first, one per release.
    let mut first = mint_probe_guard(&admission);
    let mut second = mint_probe_guard(&admission);
    first.set_effect(probe_effect("shared", 0));
    second.set_effect(probe_effect("shared", 0));
    assert_usage(&admission, 33, "two guards sharing an effect");
    admission.release_origin_reservation(&probe_effect("shared", 0));
    {
        let state = admission.state.lock().unwrap();
        assert_eq!(state.guards[&first.id].origin_reservation_bytes, 0);
        assert_eq!(state.guards[&second.id].origin_reservation_bytes, 10);
    }
    admission.release_origin_reservation(&probe_effect("shared", 0));
    assert_usage(&admission, 13, "releasing both shared guards");
    first.commit_failed();
    second.commit_failed();
    drop((first, second));
    assert!(
        !admission
            .state
            .lock()
            .unwrap()
            .guards
            .ids_by_effect
            .contains_key(&probe_effect("shared", 0)),
        "dropped guards leave no effect index entry"
    );

    anchor.commit_failed();
    drop((anchor, disarmed));
    assert_usage(&admission, 13, "every guard settled");
}

fn unpair(harness: &Harness) {
    assert_eq!(
        crate::store::rdv_cli_unpair_device(&harness.root.join("store.db"), harness.peer_public)
            .unwrap(),
        crate::store::RosterRetirementOutcome::Retired
    );
}

#[tokio::test]
async fn an_answer_after_the_unpair_reaches_the_caller_and_holds_no_capacity() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let _pump = harness.spawn_origin_pump();
    let handler = harness.handler(true, 300_000);
    let waiting = tokio::spawn(async move {
        handler
            .handle_request(CancellationToken::new(), call_body("mutate"))
            .await
    });
    let frame = harness.next_peer_call_frame(Duration::from_secs(30)).await;
    let (effect, _, _) = take_call(frame);
    unpair(&harness);
    harness
        .send_terminal(&effect, "response", b"late".to_vec())
        .await;
    assert_eq!(
        waiting.await.unwrap(),
        subc_client_rs::HandlerOutcome::Response(b"late".to_vec())
    );
    let row = harness.store.send_log_get(&effect).unwrap().unwrap();
    assert_eq!((row.state.as_str(), row.outcome_body), ("recorded", None));
    assert_usage(&harness.admission, 0, "an answer that was not kept");
    harness.cleanup();
}

#[tokio::test]
async fn a_recovery_after_the_unpair_holds_no_capacity() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let effect = probe_effect("before-the-restart", 1);
    harness
        .store
        .send_log_intent(&harness.peer_fp, "peer", "epoch", &effect, "mod", "op")
        .unwrap();
    harness
        .admission
        .configure_origin_send_log_capacity_for_test(100, 60, 10);
    harness
        .admission
        .reconstruct_origin_send_log_capacity(&harness.store, &harness.peer_fp);
    assert_usage(&harness.admission, 10, "the call before the restart");
    unpair(&harness);
    assert!(cortexkit_fed_client::test_probes::settle_recorded(
        &harness.store,
        &harness.admission,
        &effect,
        CallFrameKind::Response,
        b"late",
    ));
    let row = harness.store.send_log_get(&effect).unwrap().unwrap();
    assert_eq!((row.state.as_str(), row.outcome_body), ("recorded", None));
    assert_usage(
        &harness.admission,
        0,
        "a recovered answer that was not kept",
    );
    harness.cleanup();
}

/// The unpair drops the bodies in the store and can't tell the running count.
/// If the computer is paired again at once, the same runtime goes on, and the
/// bytes that are gone must not refuse its calls until the next start.
#[tokio::test]
async fn bodies_dropped_by_an_unpair_give_their_capacity_back() {
    let harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    harness
        .admission
        .configure_origin_send_log_capacity_for_test(100, 60, 10);
    let effect = probe_effect("answered", 1);
    harness
        .store
        .send_log_intent(&harness.peer_fp, "peer", "epoch", &effect, "mod", "op")
        .unwrap();
    let mut open = mint_probe_guard(&harness.admission);
    harness
        .store
        .send_log_settle(&effect, "response", &[1; 95])
        .unwrap();
    unpair(&harness);
    harness
        .store
        .pair_device_for_test(harness.peer_public)
        .unwrap();

    // The settlement counts its body after the removal has already dropped it.
    // Until the call is over, a recount could miss a body, so there is none.
    harness.admission.record_origin_terminal(&effect, 95);
    let counted = usage_and_recount(&harness.admission).0;
    harness
        .admission
        .recount_origin_bodies(&harness.store, &harness.peer_fp);
    assert_usage(&harness.admission, counted, "a recount during a call");
    assert!(matches!(
        PeerAdmission::mint_guard_locked(
            &mut harness.admission.state.lock().unwrap(),
            1,
            None,
            Some("epoch".into())
        ),
        Err(MutationAdmissionError::Busy)
    ));
    open.commit_failed();
    drop(open);

    let shutdown = CancellationToken::new();
    let worker = tokio::spawn(run_origin_compaction_task(
        Arc::clone(&harness.store),
        harness.peer_fp.clone(),
        Arc::clone(&harness.admission),
        shutdown.clone(),
        Duration::from_millis(5),
    ));
    timeout(Duration::from_secs(30), async {
        while harness
            .admission
            .state
            .lock()
            .unwrap()
            .origin_send_log
            .drained
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the dropped bodies give their capacity back");
    shutdown.cancel();
    worker.await.unwrap();
    assert_usage(&harness.admission, 0, "the recount");
    drop(mint_probe_guard(&harness.admission));
    harness.cleanup();
}

#[tokio::test]
async fn catalog_translation_runs_off_the_calling_thread() {
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    let (_session, _events, _dispatch, link) = harness.peer_session(None, None);
    link.enable_fake_provider_spawn();
    let body = provider_catalog_body(vec![provider_catalog_module(
        "off-thread".to_string(),
        serde_json::json!({"type": "object"}),
    )]);
    let on_this_thread = || CATALOG_TRANSLATIONS_ON_THREAD.with(std::cell::Cell::get);
    let before = on_this_thread();
    link.process_catalog(
        link.admission
            .session_generation()
            .expect("test catalog processing requires a live session"),
        1,
        &body,
    )
    .await
    .unwrap();
    assert_eq!(
        on_this_thread(),
        before,
        "catalog translation ran on the async worker thread"
    );
    link.wait_for_provider_reconcile_quiescence().await;
    assert_eq!(
        link.provider_registration_attempts(),
        1,
        "the translated catalog reached provider reconcile"
    );
    assert!(
        link.process_catalog(1, 2, b"not a catalog").await.is_err(),
        "a translation error still rejects the catalog"
    );
}
