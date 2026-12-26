// How long the forwarder reports a ledgered dispatch as running to the
// effect-status queries that wait for it (fed-wire.md §8.8): from the start of
// the dispatch until its outcome row is durable, or until none can come.

use super::*;
use crate::effect_status_hold::{OutcomeHold, SessionHolds};

/// Which way a dispatch reaches the ledger write that ends it.
#[derive(Clone, Copy, Debug)]
enum WireArm {
    Open,
    PastDeadline,
    Cancelled,
    SessionClosed,
}

const ARMS: [WireArm; 4] = [
    WireArm::Open,
    WireArm::PastDeadline,
    WireArm::Cancelled,
    WireArm::SessionClosed,
];

/// The wait of one query for `effect(1)`, from a session of its own as after
/// a reconnect. The session is returned too: dropping it would end the wait.
fn ask(drain: &Arc<ServingDrain>) -> (SessionHolds, OutcomeHold) {
    let session = SessionHolds::default();
    let hold = session.register(drain, &CancellationToken::new(), "fp", &[effect(1)]);
    (session, hold)
}

/// Start a ledgered call, let `arm` happen to its wire side, and leave its
/// module running.
async fn start(
    fwd: &Forwarder<ControlledDispatch>,
    rx: &mut mpsc::Receiver<OutboundCallFrame>,
    dispatch: &ControlledDispatch,
    arm: WireArm,
) {
    let mut inbound = effects_call(1, "stub", "stub_echo", true);
    inbound.deadline_ms = match arm {
        WireArm::PastDeadline => 2_000,
        _ => 600_000,
    };
    fwd.on_call(&test_peer().peers[0], inbound).await;
    dispatch.wait_call_entered().await;
    match arm {
        WireArm::Open => return,
        WireArm::PastDeadline => {}
        WireArm::Cancelled => fwd.on_cancel(&effect(1)),
        WireArm::SessionClosed => fwd.shutdown(),
    }
    // The advisory ends this call for the wire and for the effect registry.
    recv_frame(rx, "the wire arm's advisory").await;
}

fn answer() -> Arc<ControlledDispatch> {
    Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
        body: b"truth".to_vec(),
        binary: false,
    }))
}

#[tokio::test(start_paused = true)]
async fn a_dispatch_runs_until_its_outcome_row_is_durable() {
    for arm in ARMS {
        let dispatch = answer();
        let (store, dir) = temp_store(&format!("running-until-recorded-{arm:?}"));
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(600),
        );
        start(&fwd, &mut rx, &dispatch, arm).await;
        assert_eq!(
            drain.running_dispatches().waiting("fp", &effect(1)),
            Some(0),
            "{arm:?}: the module is still running"
        );

        let (_session, hold) = ask(&drain);
        let asked_at = tokio::time::Instant::now();
        dispatch.release_call();
        assert!(hold.wait().await);
        assert!(
            asked_at.elapsed() < Duration::from_secs(3),
            "{arm:?}: the recorded outcome must end the wait, not its limit"
        );
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".to_string(),
                body: b"truth".to_vec(),
            },
            "{arm:?}: the outcome must be readable once the wait ends"
        );
        assert_eq!(drain.running_dispatches().waiting("fp", &effect(1)), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// The dispatch must still count as running just before its outcome commits,
/// or a query could read the ledger too early. The commit then fails, and the
/// wait must end all the same: no outcome is coming.
#[tokio::test(start_paused = true)]
async fn a_dispatch_still_runs_at_its_ledger_commit_and_ends_when_that_fails() {
    for arm in ARMS {
        let dispatch = answer();
        let (store, dir) = temp_store(&format!("running-at-commit-{arm:?}"));
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(600),
        );
        start(&fwd, &mut rx, &dispatch, arm).await;
        let (_session, hold) = ask(&drain);
        let asked_at = tokio::time::Instant::now();
        let at_commit = Arc::new(StdMutex::new(None));
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, {
                let (drain, at_commit) = (Arc::clone(&drain), Arc::clone(&at_commit));
                move || {
                    *at_commit.lock().unwrap() =
                        Some(drain.running_dispatches().waiting("fp", &effect(1)));
                }
            });
        dispatch.release_call();
        assert!(hold.wait().await);
        assert_eq!(
            *at_commit.lock().unwrap(),
            Some(Some(1)),
            "{arm:?}: the query still waits when the outcome commits"
        );
        assert!(asked_at.elapsed() < Duration::from_secs(3), "{arm:?}");
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            },
            "{arm:?}"
        );
        assert_eq!(drain.running_dispatches().waiting("fp", &effect(1)), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[tokio::test(start_paused = true)]
async fn the_dispatch_bound_ends_the_wait_without_an_outcome() {
    for arm in [WireArm::Open, WireArm::SessionClosed] {
        let dispatch = answer();
        let (store, dir) = temp_store(&format!("running-until-bound-{arm:?}"));
        let (fwd, mut rx, drain) = drained_ledger_forwarder(
            Arc::clone(&dispatch),
            Arc::clone(&store),
            Duration::from_secs(1),
        );
        start(&fwd, &mut rx, &dispatch, arm).await;
        let (_session, hold) = ask(&drain);
        let asked_at = tokio::time::Instant::now();
        assert!(hold.wait().await);
        assert!(
            asked_at.elapsed() < Duration::from_secs(2),
            "{arm:?}: the bound at 1 s must end the wait"
        );
        assert_eq!(drain.running_dispatches().waiting("fp", &effect(1)), None);
        assert_eq!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            },
            "{arm:?}"
        );
        wait_for_gauge(&drain, 0).await;
        std::fs::remove_dir_all(&dir).ok();
    }
}
