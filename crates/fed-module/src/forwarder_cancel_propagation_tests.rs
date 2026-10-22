// Cancel propagation between the wire and the local module (fed-wire.md
// §8.4, §8.6, §8.7 and §9).
//
// A ledgered (mutating) call that was admitted must run to its real outcome.
// The peer's cancel, its deadline and session close end only the wire arm:
// they send no loopback CANCEL, and the module's later answer is recorded.

use super::*;

/// The event that ends the wire arm of a ledgered call while its module is
/// still running.
#[derive(Clone, Copy, Debug)]
enum WireArmEnd {
    Deadline,
    PeerCancel,
    SessionClose,
}

/// Runs one ledgered call whose module is held inside dispatch, ends the
/// wire arm with `end`, and then lets the module answer. Asserts that the
/// peer got exactly the advisory `expected_code`, that the module was never
/// told to cancel, and that the module's own answer is the recorded outcome.
async fn assert_ledgered_call_outlives_its_wire_arm(end: WireArmEnd, expected_code: &str) {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response(
        b"truth".to_vec(),
    )));
    let (store, dir) = temp_store(&format!("ledgered-outlives-{end:?}"));
    // The bound is far away so that only `end` can end the wire arm.
    let (fwd, mut rx, drain) = drained_ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        Duration::from_secs(600),
    );
    let mut inbound = effects_call(1, "stub", "stub_echo", true);
    inbound.deadline_ms = match end {
        WireArmEnd::Deadline => 2_000,
        WireArmEnd::PeerCancel | WireArmEnd::SessionClose => 600_000,
    };
    fwd.on_call(peer, inbound).await;
    dispatch.wait_call_entered().await;

    match end {
        WireArmEnd::Deadline => {}
        WireArmEnd::PeerCancel => fwd.on_cancel(&effect(1)).await,
        WireArmEnd::SessionClose => fwd.shutdown(),
    }
    let advisory = recv_frame(&mut rx, "the wire arm's advisory").await;
    assert_eq!(error_code(&advisory), expected_code);
    // The arm queues its advisory only after any CANCEL it sends, so the
    // count is already final for this arm here.
    assert_eq!(
        dispatch.cancels.load(Ordering::SeqCst),
        0,
        "{end:?} must not cancel an admitted mutation"
    );

    // The module is still inside dispatch; its answer is the truth.
    dispatch.release_call();
    wait_for_gauge(&drain, 0).await;
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::Recorded {
            kind: "response".to_string(),
            body: b"truth".to_vec(),
        },
        "the module's own answer must be the recorded outcome after {end:?}"
    );
    assert_eq!(
        audit_decisions(&dir, &effect(1)),
        vec!["allowed", "settled"]
    );
    assert!(
        matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the recorded outcome must not be sent as a second call_frame"
    );
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn ledgered_deadline_neither_cancels_nor_loses_the_mutation() {
    assert_ledgered_call_outlives_its_wire_arm(WireArmEnd::Deadline, "fed_deadline").await;
}

#[tokio::test]
async fn ledgered_peer_cancel_neither_cancels_nor_loses_the_mutation() {
    assert_ledgered_call_outlives_its_wire_arm(WireArmEnd::PeerCancel, "fed_cancelled").await;
}

#[tokio::test]
async fn ledgered_session_close_neither_cancels_nor_loses_the_mutation() {
    assert_ledgered_call_outlives_its_wire_arm(WireArmEnd::SessionClose, "fed_session_closed")
        .await;
}
