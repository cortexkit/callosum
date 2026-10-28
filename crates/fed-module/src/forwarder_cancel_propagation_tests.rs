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
    let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response { body: b"truth".to_vec(), binary: false }));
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
        WireArmEnd::PeerCancel => fwd.on_cancel(&effect(1)),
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
            binary: false,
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

// ---- Pure calls and the dispatch bound: the loopback CANCEL ----
//
// The subc consumer can cancel a call only while its reply future is alive:
// once the future is dropped there is nothing left to cancel. So whenever
// the forwarder abandons a dispatch it must send the CANCEL first and drop
// the dispatch only afterwards.

/// A dispatch that, like the subc consumer, can cancel a call only while
/// the call's future is alive. It counts the cancels that reached a pending
/// call and the ones that came after the call was gone.
struct LiveCallDispatch {
    live: StdMutex<HashSet<EffectRef>>,
    entered: Semaphore,
    release: Semaphore,
    cancels_reaching_live_call: AtomicUsize,
    cancels_too_late: AtomicUsize,
    outcome: DispatchOutcome,
}

impl LiveCallDispatch {
    fn new(outcome: DispatchOutcome) -> Self {
        Self {
            live: StdMutex::new(HashSet::new()),
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
            cancels_reaching_live_call: AtomicUsize::new(0),
            cancels_too_late: AtomicUsize::new(0),
            outcome,
        }
    }

    async fn wait_call_entered(&self) {
        tokio::time::timeout(TEST_EVENT_DEADLINE, self.entered.acquire())
            .await
            .expect("timed out waiting for the dispatch to be entered")
            .expect("dispatch entry gate must remain open")
            .forget();
    }

    fn live_cancels(&self) -> usize {
        self.cancels_reaching_live_call.load(Ordering::SeqCst)
    }

    fn late_cancels(&self) -> usize {
        self.cancels_too_late.load(Ordering::SeqCst)
    }
}

/// Marks a call as gone when its future ends or is dropped.
struct LiveCall<'a> {
    live: &'a StdMutex<HashSet<EffectRef>>,
    effect: EffectRef,
}

impl Drop for LiveCall<'_> {
    fn drop(&mut self) {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.effect);
    }
}

#[async_trait::async_trait]
impl LocalDispatch for LiveCallDispatch {
    async fn call(
        &self,
        effect: &EffectRef,
        _module: &str,
        _surface: CallSurfaceKind,
        _body: Vec<u8>,
        _framed: bool,
    ) -> DispatchOutcome {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(effect.clone());
        let _live = LiveCall {
            live: &self.live,
            effect: effect.clone(),
        };
        self.entered.add_permits(1);
        self.release
            .acquire()
            .await
            .expect("dispatch release gate must remain open")
            .forget();
        self.outcome.clone()
    }

    async fn cancel(&self, effect: &EffectRef) {
        let live = self
            .live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(effect);
        if live {
            self.cancels_reaching_live_call
                .fetch_add(1, Ordering::SeqCst);
        } else {
            self.cancels_too_late.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The event that abandons a pure call while its module is still running.
#[derive(Clone, Copy, Debug)]
enum PureAbandon {
    Deadline,
    PeerCancel,
    SessionClose,
}

async fn assert_pure_abandon_cancels_the_live_call(end: PureAbandon, expected_code: &str) {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(LiveCallDispatch::new(DispatchOutcome::Response { body: b"never sent".to_vec(), binary: false }));
    let (store, dir) = temp_store(&format!("pure-abandon-{end:?}"));
    let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);
    let mut inbound = call(1, "stub", "stub_echo");
    inbound.deadline_ms = match end {
        PureAbandon::Deadline => 2_000,
        PureAbandon::PeerCancel | PureAbandon::SessionClose => 600_000,
    };
    fwd.on_call(peer, inbound).await;
    dispatch.wait_call_entered().await;

    match end {
        PureAbandon::Deadline => {}
        PureAbandon::PeerCancel => fwd.on_cancel(&effect(1)),
        PureAbandon::SessionClose => fwd.shutdown(),
    }
    let terminal = recv_frame(&mut rx, "the abandoned pure call's terminal").await;
    assert_eq!(error_code(&terminal), expected_code);
    assert_eq!(
        (dispatch.live_cancels(), dispatch.late_cancels()),
        (1, 0),
        "{end:?} must send one CANCEL while the module call is still pending"
    );
    wait_for_in_flight_drain(&fwd).await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pure_deadline_cancels_the_module_call_before_dropping_it() {
    assert_pure_abandon_cancels_the_live_call(PureAbandon::Deadline, "fed_deadline").await;
}

#[tokio::test]
async fn pure_peer_cancel_cancels_the_module_call_before_dropping_it() {
    assert_pure_abandon_cancels_the_live_call(PureAbandon::PeerCancel, "fed_cancelled").await;
}

#[tokio::test]
async fn pure_session_close_cancels_the_module_call_before_dropping_it() {
    assert_pure_abandon_cancels_the_live_call(PureAbandon::SessionClose, "fed_session_closed")
        .await;
}

/// The bound abandons a ledgered call no advisory has been sent for. The
/// module gets one CANCEL while its call is pending, the peer gets one
/// non-settling `fed_dispatch_ambiguous`, and the row stays an orphan.
#[tokio::test]
async fn ledgered_bound_cancels_the_module_call_and_sends_one_ambiguous_advisory() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(LiveCallDispatch::new(DispatchOutcome::Response { body: b"never recorded".to_vec(), binary: false }));
    let (store, dir) = temp_store("ledgered-bound-live-cancel");
    let (fwd, mut rx, drain) = drained_ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        Duration::from_secs(1),
    );
    let mut inbound = effects_call(1, "stub", "stub_echo", true);
    inbound.deadline_ms = 600_000;
    fwd.on_call(peer, inbound).await;
    dispatch.wait_call_entered().await;

    let advisory = recv_frame(&mut rx, "the advisory at the dispatch bound").await;
    assert_eq!(error_code(&advisory), FED_DISPATCH_AMBIGUOUS);
    assert_eq!(
        (dispatch.live_cancels(), dispatch.late_cancels()),
        (1, 0),
        "the bound must send one CANCEL while the module call is still pending"
    );
    wait_for_gauge(&drain, 0).await;
    assert!(
        matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the bound sends exactly one frame"
    );
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false,
        }
    );
    assert_eq!(store.queued_orphan_releases("fp"), 1);
    assert_eq!(audit_decisions(&dir, &effect(1)), vec!["allowed"]);
    std::fs::remove_dir_all(&dir).ok();
}

/// The peer cancels a ledgered call first, so its advisory is already sent
/// and the module is not cancelled. When the bound later abandons the call,
/// the module gets one CANCEL while its call is pending, and the peer gets
/// nothing more.
#[tokio::test]
async fn ledgered_bound_after_an_advisory_cancels_the_module_call_without_a_second_frame() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(LiveCallDispatch::new(DispatchOutcome::Response { body: b"never recorded".to_vec(), binary: false }));
    let (store, dir) = temp_store("ledgered-late-bound-live-cancel");
    let (fwd, mut rx, drain) = drained_ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        Duration::from_secs(2),
    );
    let mut inbound = effects_call(1, "stub", "stub_echo", true);
    inbound.deadline_ms = 600_000;
    fwd.on_call(peer, inbound).await;
    dispatch.wait_call_entered().await;

    fwd.on_cancel(&effect(1));
    let advisory = recv_frame(&mut rx, "the peer-cancel advisory").await;
    assert_eq!(error_code(&advisory), "fed_cancelled");
    assert_eq!(
        (dispatch.live_cancels(), dispatch.late_cancels()),
        (0, 0),
        "a peer cancel must not cancel an admitted mutation"
    );

    wait_for_gauge(&drain, 0).await;
    assert_eq!(
        (dispatch.live_cancels(), dispatch.late_cancels()),
        (1, 0),
        "the bound must send one CANCEL while the module call is still pending"
    );
    assert!(
        matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the bound must not send a second frame after the advisory"
    );
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false,
        }
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---- Through the real subc consumer ----
//
// These drive `PeerDispatch` against the scripted daemon in subc.rs, so the
// CANCEL they look for is a real frame on the consumer's connection. A frame
// the consumer writes later on the same connection (a second call, the
// sentinel) proves by its arrival whether a CANCEL was written before it.

/// A forwarder over a real `PeerDispatch` connected to a scripted daemon,
/// with `module` exposed. `ledgered` picks the ledger-backed forwarder with
/// the dispatch bound `bound`; otherwise a pure one.
async fn real_wire_forwarder(
    label: &str,
    ledgered: Option<Duration>,
) -> (
    Forwarder<crate::subc::PeerDispatch>,
    mpsc::Receiver<OutboundCallFrame>,
    crate::subc::scripted_daemon::ScriptedDaemon,
    Arc<FedStore>,
    std::path::PathBuf,
) {
    let (consumer, daemon) = crate::subc::scripted_daemon::start(label).await;
    let identity = subc_protocol::BindIdentity::new(
        std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
        "fed".to_string(),
        format!("{label}-test"),
    );
    let dispatch = Arc::new(crate::subc::PeerDispatch::new(consumer, identity));
    let (store, dir) = temp_store(label);
    let (fwd, rx) = match ledgered {
        Some(bound) => ledger_forwarder(dispatch, Arc::clone(&store), 4, 64, u64::MAX, bound),
        None => forwarder(dispatch, Arc::clone(&store), 4),
    };
    (fwd, rx, daemon, store, dir)
}

const REAL_WIRE_MODULE: &str = "cancel-propagation-module";

fn real_wire_call(seq: u64, mutating: Option<bool>) -> InboundCall {
    let mut inbound = match mutating {
        Some(mutating) => effects_call(seq, REAL_WIRE_MODULE, "stub_echo", mutating),
        None => call(seq, REAL_WIRE_MODULE, "stub_echo"),
    };
    inbound.authority_snapshot.static_expose = Arc::from([ExposeEntry::Tool {
        module: REAL_WIRE_MODULE.to_string(),
        tool: "stub_echo".to_string(),
    }]);
    inbound
}

fn real_wire_profile() -> Profile {
    profile_with_expose(&format!(
        r#"{{ "module": "{REAL_WIRE_MODULE}", "tool": "stub_echo" }}"#
    ))
}

fn module_reply(request: &subc_protocol::Frame, error: bool, binary: bool, body: &[u8]) -> subc_protocol::Frame {
    subc_protocol::Frame::build(
        if error { subc_protocol::FrameType::Error } else { subc_protocol::FrameType::Response },
        subc_protocol::Flags::new(binary, subc_protocol::Priority::Interactive, false),
        request.header.channel, request.header.epoch, request.header.corr, body.to_vec(),
    ).unwrap()
}

#[tokio::test]
async fn binary_reply_relay_preserves_module_bytes_and_flag() {
    let (fwd, mut rx, mut daemon, _store, dir) = real_wire_forwarder("binary-relay", None).await;
    let profile = real_wire_profile();
    for (seq, binary) in [(1, true), (2, false)] {
        fwd.on_call(&profile.peers[0], real_wire_call(seq, None)).await;
        let request = daemon.next_of(subc_protocol::FrameType::Request).await;
        daemon.send(module_reply(&request, false, binary, &[0, 255, 128, 42]));
        let terminal = recv_frame(&mut rx, "binary reply terminal").await;
        assert_eq!(terminal.kind, "response");
        assert_eq!(terminal.binary, binary, "module binary declaration must survive dispatch");
        assert_eq!(terminal.body, [0, 255, 128, 42]);
    }
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn binary_reply_module_error_is_never_binary() {
    let (fwd, mut rx, mut daemon, _store, dir) = real_wire_forwarder("binary-error", None).await;
    let profile = real_wire_profile();
    fwd.on_call(&profile.peers[0], real_wire_call(1, None)).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;
    let body = br#"{"code":"executor_failed","message":"failure"}"#;
    daemon.send(module_reply(&request, true, false, body));
    let terminal = recv_frame(&mut rx, "binary reply terminal").await;
    assert_eq!(terminal.kind, "error");
    assert!(!terminal.binary, "module error terminals must never be binary");
    assert_eq!(terminal.body, body);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn binary_reply_pure_duplicate_is_a_non_binary_refusal() {
    let (fwd, mut rx, mut daemon, store, dir) = real_wire_forwarder("binary-pure-dedup", None).await;
    let profile = real_wire_profile();
    let peer = &profile.peers[0];
    fwd.on_call(peer, real_wire_call(1, None)).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;
    daemon.send(module_reply(&request, false, true, &[0, 255]));
    assert!(recv_frame(&mut rx, "binary reply terminal").await.binary);
    fwd.on_call(peer, real_wire_call(1, None)).await;
    let duplicate = recv_frame(&mut rx, "binary reply terminal").await;
    assert_eq!(duplicate.kind, "error");
    assert_eq!(error_code(&duplicate), "fed_duplicate_effect");
    assert!(!duplicate.binary, "pure duplicate refusal must never be binary");
    assert!(matches!(store.ledger_lookup("fp", &effect(1)).unwrap(), LedgerAnswer::NotFound { .. }));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn binary_reply_ledger_resend_preserves_flag_after_reopen() {
    let (fwd, mut rx, mut daemon, store, dir) =
        real_wire_forwarder("binary-ledger-replay", Some(Duration::from_secs(600))).await;
    let profile = real_wire_profile();
    let peer = &profile.peers[0];
    fwd.on_call(peer, real_wire_call(1, Some(true))).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;
    let body = vec![0, 255, 128, 42];
    daemon.send(module_reply(&request, false, true, &body));
    let first = recv_frame(&mut rx, "binary reply terminal").await;
    assert!(first.binary);
    assert_eq!(first.body, body);
    drop(fwd);
    drop(store);
    let reopened = Arc::new(reopen_after_blocking_work(&dir, Duration::from_secs(30)).await);
    assert_eq!(reopened.ledger_lookup("fp", &effect(1)).unwrap(), LedgerAnswer::Recorded {
        kind: "response".into(), body: body.clone(), binary: true,
    });
    let dispatch = Arc::new(FakeDispatch::panics());
    let (fwd, mut rx) = ledger_forwarder(dispatch, Arc::clone(&reopened), 4, 64, u64::MAX, Duration::from_secs(600));
    // Both admission paths must honor a durable hit, even if a resend changes its class.
    for mutating in [true, false] {
        fwd.on_call(peer, real_wire_call(1, Some(mutating))).await;
        let replay = recv_frame(&mut rx, "binary reply terminal").await;
        assert_eq!(replay.kind, "response");
        assert_eq!(replay.body, body);
        assert!(replay.binary, "ledger resend must preserve binary=true");
    }
    let dispatch = Arc::new(FakeDispatch::panics());
    let (small, mut rx) = ledger_forwarder_with_cap(dispatch, reopened, 4, 64, u64::MAX, Duration::from_secs(600), 1);
    small.on_call(peer, real_wire_call(1, Some(true))).await;
    let omitted = recv_frame(&mut rx, "binary reply terminal").await;
    assert!(omitted.body_omitted);
    assert!(omitted.body.is_empty());
    assert!(!omitted.binary, "a body-omitted replay must never be binary");
    std::fs::remove_dir_all(dir).ok();
}

const REQUEST_OR_CANCEL: [subc_protocol::FrameType; 2] = [
    subc_protocol::FrameType::Request,
    subc_protocol::FrameType::Cancel,
];

/// Asserts that `frame` is the CANCEL for the call `request` started.
fn assert_cancels(frame: &subc_protocol::Frame, request: &subc_protocol::Frame) {
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Cancel,
        "the module must get a CANCEL before anything the consumer writes later"
    );
    assert_eq!(
        (frame.header.channel, frame.header.epoch, frame.header.corr),
        (
            request.header.channel,
            request.header.epoch,
            request.header.corr
        ),
        "the CANCEL must name the abandoned call"
    );
}

/// Abandons a pure call on the real wire, by the peer's cancel or (when
/// `peer_cancels` is false) by its deadline, and asserts that the module got
/// one CANCEL for exactly that call.
async fn assert_pure_abandon_sends_a_real_cancel(peer_cancels: bool, expected_code: &str) {
    let label = if peer_cancels {
        "pure-real-cancel-peer"
    } else {
        "pure-real-cancel-deadline"
    };
    let (fwd, mut rx, mut daemon, _store, dir) = real_wire_forwarder(label, None).await;
    let profile = real_wire_profile();
    let peer = &profile.peers[0];
    let mut inbound = real_wire_call(1, None);
    inbound.deadline_ms = if peer_cancels { 600_000 } else { 2_000 };
    fwd.on_call(peer, inbound).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;

    if peer_cancels {
        fwd.on_cancel(&effect(1));
    }
    let terminal = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
        .await
        .expect("the abandoned call's terminal reaches the peer")
        .expect("the forwarder writes one terminal");
    assert_eq!(error_code(&terminal), expected_code);

    // The sentinel: a second call on the same consumer connection. The
    // forwarder answered the peer only after its CANCEL was written, so a
    // CANCEL, if any, reaches the daemon before the sentinel's request.
    fwd.on_call(peer, real_wire_call(2, None)).await;
    let next = daemon.next_of_any(&REQUEST_OR_CANCEL).await;
    assert_cancels(&next, &request);
    let sentinel = daemon.next_of_any(&REQUEST_OR_CANCEL).await;
    assert_eq!(sentinel.header.ty, subc_protocol::FrameType::Request);
    assert_ne!(
        sentinel.header.corr, request.header.corr,
        "exactly one CANCEL, then the sentinel's own request"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pure_peer_cancel_sends_one_loopback_cancel_to_the_module() {
    assert_pure_abandon_sends_a_real_cancel(true, "fed_cancelled").await;
}

#[tokio::test]
async fn pure_deadline_sends_one_loopback_cancel_to_the_module() {
    assert_pure_abandon_sends_a_real_cancel(false, "fed_deadline").await;
}

/// A peer cancel of a ledgered call reaches the wire as `fed_cancelled` but
/// never reaches the module: no CANCEL is written, the module's later
/// answer is recorded, and a sentinel call's request is the next frame.
#[tokio::test]
async fn ledgered_peer_cancel_sends_no_loopback_cancel_and_records_the_answer() {
    let (fwd, mut rx, mut daemon, store, dir) =
        real_wire_forwarder("ledgered-real-no-cancel", Some(Duration::from_secs(600))).await;
    let profile = real_wire_profile();
    let peer = &profile.peers[0];
    let mut inbound = real_wire_call(1, Some(true));
    inbound.deadline_ms = 600_000;
    fwd.on_call(peer, inbound).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;

    fwd.on_cancel(&effect(1));
    let advisory = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
        .await
        .expect("the advisory reaches the peer")
        .expect("the forwarder writes the advisory");
    assert_eq!(error_code(&advisory), "fed_cancelled");

    // The module answers after the advisory; that answer is the truth.
    daemon.send(module_reply(&request, false, true, b"truth"));
    tokio::time::timeout(TERMINAL_HANG_GUARD, async {
        while !matches!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded { .. }
        ) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the module's answer is recorded");
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::Recorded {
            binary: true,
            kind: "response".to_string(),
            body: b"truth".to_vec(),
        }
    );

    fwd.on_call(peer, real_wire_call(2, Some(false))).await;
    let next = daemon.next_of_any(&REQUEST_OR_CANCEL).await;
    assert_eq!(
        next.header.ty,
        subc_protocol::FrameType::Request,
        "a ledgered peer cancel must not send a CANCEL to the module"
    );
    assert_ne!(next.header.corr, request.header.corr);
    assert!(
        matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the recorded answer must not be sent as a second call_frame"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The bound abandons a ledgered call: the module gets one real CANCEL for
/// that call and the peer one `fed_dispatch_ambiguous` advisory.
#[tokio::test]
async fn ledgered_bound_sends_one_loopback_cancel_to_the_module() {
    let (fwd, mut rx, mut daemon, store, dir) =
        real_wire_forwarder("ledgered-real-bound", Some(Duration::from_secs(1))).await;
    let profile = real_wire_profile();
    let peer = &profile.peers[0];
    let mut inbound = real_wire_call(1, Some(true));
    inbound.deadline_ms = 600_000;
    fwd.on_call(peer, inbound).await;
    let request = daemon.next_of(subc_protocol::FrameType::Request).await;

    let advisory = tokio::time::timeout(TERMINAL_HANG_GUARD, rx.recv())
        .await
        .expect("the bound's advisory reaches the peer")
        .expect("the forwarder writes the advisory");
    assert_eq!(error_code(&advisory), FED_DISPATCH_AMBIGUOUS);

    fwd.on_call(peer, real_wire_call(2, Some(false))).await;
    let next = daemon.next_of_any(&REQUEST_OR_CANCEL).await;
    assert_cancels(&next, &request);
    assert_bound_orphan(&store);
    std::fs::remove_dir_all(&dir).ok();
}

/// The bound leaves the row an orphan: not recorded, still incomplete.
fn assert_bound_orphan(store: &FedStore) {
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false,
        }
    );
    assert_eq!(store.queued_orphan_releases("fp"), 1);
}
