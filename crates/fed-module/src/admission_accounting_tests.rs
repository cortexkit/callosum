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

/// Timing probe for the origin send-log admission path, run by hand with
/// `--ignored --nocapture`. It holds `LIVE_GUARDS` committing guards open and
/// then times full mint, intent, terminal and release cycles, which is the
/// per-call work a mutating peer call does under the authority lock.
#[test]
#[ignore = "timing probe; run explicitly to measure admission accounting cost"]
fn admission_accounting_timing_probe() {
    const LIVE_GUARDS: u64 = 2_000;
    const CYCLES: u64 = 20_000;
    let admission = PeerAdmission::new();
    admission.configure_origin_send_log_capacity_for_test(1 << 50, 1 << 49, 1);
    // The per-change recount is a test-build check; leave it out of the timing.
    admission.state.lock().unwrap().guards.skip_recount = true;
    let mint = |admission: &Arc<PeerAdmission>| {
        let mut state = admission.state.lock().unwrap();
        let id = PeerAdmission::mint_guard_locked(&mut state, 1, None, Some("epoch".into()))
            .expect("probe capacity admits every guard");
        MutationGuard {
            authority: Arc::clone(admission),
            id,
        }
    };
    let mut held = Vec::new();
    for seq in 0..LIVE_GUARDS {
        let mut guard = mint(&admission);
        guard.set_effect(EffectRef {
            incarnation: "held".into(),
            seq,
        });
        held.push(guard);
    }
    let started = std::time::Instant::now();
    for seq in 0..CYCLES {
        let mut guard = mint(&admission);
        let effect = EffectRef {
            incarnation: "probe".into(),
            seq,
        };
        guard.set_effect(effect.clone());
        admission.record_origin_terminal(&effect, 1);
        guard.commit_failed();
        drop(guard);
    }
    let elapsed = started.elapsed();
    println!(
        "admission accounting probe: {CYCLES} cycles with {LIVE_GUARDS} live guards in {:?} ({:.2} us per cycle)",
        elapsed,
        elapsed.as_secs_f64() * 1e6 / CYCLES as f64
    );
    drop(held);
}

/// Timing probe for one near-maximum catalog translation, run by hand with
/// `--ignored --nocapture`. Before translation moved to the blocking pool, the
/// async worker was blocked for the whole parse; now it is blocked only for
/// the body copy handed to the blocking task.
#[test]
#[ignore = "timing probe; run explicitly to measure catalog translation cost"]
fn catalog_translation_timing_probe() {
    const ROUNDS: u32 = 20;
    let properties: serde_json::Map<String, serde_json::Value> = (0..8)
        .map(|field| {
            (
                format!("field_{field}"),
                serde_json::json!({
                    "type": "string",
                    "description": "a probe field with a description of ordinary length",
                }),
            )
        })
        .collect();
    let tools: Vec<serde_json::Value> = (0..16)
        .map(|tool| {
            serde_json::json!({
                "name": format!("tool_{tool}"),
                "execution_mode": "pure",
                "schema": {"type": "object", "properties": properties},
            })
        })
        .collect();
    let modules = (0..64)
        .map(|module| {
            serde_json::json!({
                "module_id": format!("module_{module}"),
                "module_version": "1",
                "concurrency": "serial",
                "tools": tools,
            })
        })
        .collect();
    let body = provider_catalog_body(modules);
    assert!(body.len() <= MAX_CATALOG_BODY_BYTES as usize);
    translate_and_validate_catalog(&body).expect("probe catalog is valid");

    let started = std::time::Instant::now();
    for _ in 0..ROUNDS {
        std::hint::black_box(translate_and_validate_catalog(&body).unwrap());
    }
    let parse = started.elapsed() / ROUNDS;
    let started = std::time::Instant::now();
    for _ in 0..ROUNDS {
        std::hint::black_box(body.to_vec());
    }
    let copy = started.elapsed() / ROUNDS;
    println!(
        "catalog translation probe: {} byte body, translate and validate {parse:?}, body copy {copy:?}",
        body.len()
    );
}
