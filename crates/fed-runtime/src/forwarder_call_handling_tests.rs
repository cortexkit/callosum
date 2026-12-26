// Serving-side call handling details that have no wire vector of their own:
// a pure reservation is released even when the terminal task panics, a unary
// call to a watch operation says how to reach it instead, and the deadline
// budget runs from the receipt instant the session passes in. Included into
// `forwarder::tests`, so the parent's helpers are in scope through `super`.

use super::*;

#[tokio::test]
async fn a_panic_before_a_pure_terminal_settles_releases_its_reservation() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response { body: b"ok".to_vec(), binary: false }));
    let (store, dir) = temp_store("pure-panic-release");
    let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

    // The terminal task panics after dispatch, before it settles the effect.
    store
        .fault_hooks()
        .arm(FaultPoint::AfterTerminalBeforeSettle);
    fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
    wait_for_in_flight_drain(&fwd).await;
    assert!(
        !fwd.effect_registry.contains(&effect(1)),
        "the panicked call must not stay reserved in the peer-wide tracker"
    );

    // Nothing settled it, so the origin's retry of the same effect runs.
    fwd.on_call(peer, call(1, "stub", "stub_echo")).await;
    let frame = recv_frame(&mut rx, "the retried call's terminal").await;
    assert_eq!(frame.kind, "response", "retry: {frame:?}");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 2);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn a_unary_watch_refusal_points_at_subscribe() {
    let profile = profile_with_expose(r#"{ "module": "quota", "operation": "usage.set" }"#);
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response { body: Vec::new(), binary: false }));
    let (store, dir) = temp_store("unary-watch-message");
    let mut catalog = management_catalog(1, WireOpKind::Query);
    catalog.modules[0]
        .operation_delivery
        .insert("usage.set".into(), "watch".into());
    let (forwarder, mut incoming, _budget, _catalog_tx) = catalog_forwarder(
        Arc::clone(&dispatch),
        Arc::new(RingAdmission::new()),
        Arc::clone(&store),
        1,
        false,
        catalog,
    );
    forwarder
        .on_call(
            peer,
            management_call_with_boot_snapshot(peer, 1, "quota", "usage.set"),
        )
        .await;
    let refused = recv_frame(&mut incoming, "unary watch refusal").await;
    assert_eq!(error_code(&refused), "fed_not_exposed");
    // The refusal is the same whether or not the session negotiated
    // subscribe-v1, so it must not name the feature as the missing piece.
    let message = error_message(&refused);
    assert!(
        message.contains("subscribe") && !message.contains("subscribe-v1"),
        "{message}"
    );
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
    drop(forwarder);
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn the_deadline_runs_from_the_receipt_instant_passed_in() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response { body: b"ok".to_vec(), binary: false }));
    let (store, dir) = temp_store("receipt-instant");
    let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

    // Received 6 s ago with a 5 s budget: nothing is left, so the call is
    // refused before dispatch even though the forwarder only sees it now.
    let received_at = tokio::time::Instant::now()
        .checked_sub(Duration::from_secs(6))
        .expect("the monotonic clock is more than 6 s old");
    let refused = fwd
        .on_session_call_at(peer, call(1, "stub", "stub_echo"), received_at)
        .await
        .expect("an expired call must be refused fed_deadline inline");
    assert_eq!(error_code(&refused), "fed_deadline");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

    // Positive control: received just now, the same call runs.
    let fresh = fwd
        .on_session_call_at(
            peer,
            call(2, "stub", "stub_echo"),
            tokio::time::Instant::now(),
        )
        .await;
    assert!(fresh.is_none(), "a fresh call is dispatched: {fresh:?}");
    let frame = recv_frame(&mut rx, "the fresh call's terminal").await;
    assert_eq!(frame.kind, "response");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(&dir).ok();
}
