#![forbid(unsafe_code)]
//! Serving-side execution-budget, ledger-quota, effect_status, floor and
//! revocation vectors (fed-wire §14 7, §14 12, §14b 11, §14b 12, §14c 6,
//! §14c 13, §14c 14, §14c 20) against one real serving daemon, driven by the
//! dial-only `ConformancePeer`. Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_budget -- --ignored --nocapture`
//!
//! Evidence instruments (controls in `conformance_controls.md`):
//! - channel 1 (wire): frames read through the C1 reader;
//! - channel 2a: the stub's events file, kind `tool_call` (the kind the smoke
//!   test calibrates), used only for `stub_echo` calls;
//! - channel 2b: the test-hosted `modeflip` fixture's entered/completed
//!   journal. Every ledgered dispatch claim is scored on 2b against a count
//!   RECORDED after setup, never an absolute zero;
//! - channel 3: the serving store, read only after the daemon's exit was
//!   observed (C10).
//!
//! The serving execution budget's capacity is the SERVING side's advertised
//! `max_in_flight` (fed-wire §6, §8.7), which the rig sets through the
//! serving profile's peer entry and each vector reads back from
//! `NegotiatedSession` (C22). The peer's own hello value does not size it.
//!
//! Not-checkable rows owned by this file (no test function ships for them):
//! - §14c 20 budget resize across sessions — missing control **C16**. The
//!   capacity is the serving side's own advertised `max_in_flight`, taken from
//!   its profile; changing it between two sessions while permits stay
//!   outstanding needs a live profile reload, and C16 is absent (a respawn
//!   kills every held dispatch). Not checkable from a peer. The property
//!   itself (grandfathered permits never revoked, no new acquisition until
//!   usage falls below the new capacity, capacity replaced rather than
//!   summed) is covered at unit level by
//!   `execution_budget_resize_grandfathers_existing_dispatches` in
//!   `crates/fed-module/src/forwarder.rs`.
//! - §14 7 catalog freshness — missing control **C9**. No existing control
//!   restarts the serving module with a CHANGED provides list while the fed
//!   session stays up; `FAKE_AFT_TOOLS` is fixed at spawn, and re-spawning the
//!   same list would pass vacuously.
//! - §14b 12 busy arm — **C13** records the defining section's numbers
//!   (16 concurrent, 32/s) but no external rate knob; shipped separately if at
//!   all, not here. §14b 12 coalescing arm — missing control **C14**.
//! - §14b 11 count-quota (C17) and watermark-frees-quota (C18) arms, and the
//!   §14 12 teardown and GOODBYE arms (C16), are separate rows not shipped in
//!   this file.

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::{
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use common::{
    modeflip::{self, Registration},
    serving_peer::{
        start_serving_peer_rig, start_serving_peer_rig_with_extra_peers, ServingPeerRig,
    },
    stub_event_count,
};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, EffectStatusKind, FedFrame, FedHeader},
    identity::{DeviceKeypair, PublicKey},
    session::{call_header, HelloParams, FEATURE_EFFECTS_V1},
    transport::initiate,
};
use serde_json::{json, Value};
use subc_protocol::manifest::ExecutionMode;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::Instant,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// The peer's advertised keepalive cadence. The serving side's staleness
/// window is 3x this (§9: "Staleness window per direction = `3 × peer's
/// advertised keepalive_interval_ms`"), and `ConformancePeer::read` sends a
/// keepalive at this interval whenever `keepalives_during_hold` is enabled.
const KEEPALIVE_MS: u64 = 1000;
/// Longer than any hold in this file, so a call deadline is never what fires
/// unless a vector sets a shorter one on purpose.
const CALL_DEADLINE_MS: u64 = 120_000;
const STUB_RESULT: &str = "serving-stub-answered";
const INCARNATION: &str = "c3c3c3c3-c3c3-43c3-83c3-c3c3c3c3c3c3";
const MIB: u64 = 1024 * 1024;

// ---- rig and wire helpers --------------------------------------------------

fn effects_hello(max_body_bytes: u64) -> HelloParams {
    HelloParams {
        max_body_bytes,
        max_in_flight: 64,
        keepalive_interval_ms: KEEPALIVE_MS,
        incarnation: INCARNATION.into(),
        ledger_epoch: "conformance-peer-epoch".into(),
        device_name: "scripted-peer".into(),
        features: vec![FEATURE_EFFECTS_V1.into()],
        connection_attempt_id: None,
    }
}

fn stub_env() -> Value {
    json!({
        "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
        "FAKE_AFT_TOOLCALL_RESULT": STUB_RESULT
    })
}

fn exposure() -> Vec<Value> {
    vec![
        json!({"module": "stub", "tool": "stub_echo"}),
        json!({"module": "modeflip", "tool": "write"}),
    ]
}

/// One serving daemon exposing `stub_echo` and the `modeflip` fixture's
/// `write` tool, with the fixture registered against THAT daemon's
/// connection file (C2). `gated` installs the fixture's barrier (C3).
async fn ledgered_rig(
    peer_knobs: Value,
    gated: bool,
    response_bytes: Option<usize>,
) -> (ServingPeerRig, Registration) {
    let rig = start_serving_peer_rig(exposure(), stub_env(), peer_knobs).await;
    // Registered Pure: the serving side ledgers by the CALLER's declaration,
    // so `mutating:true` calls are still ledgered, and a pure `stub_echo`
    // call is never refused as a stale mutability declaration.
    let registration = modeflip::register_with_response_bytes(
        &rig.daemon.as_ref().expect("serving daemon").connection_file,
        ExecutionMode::Pure,
        gated,
        response_bytes,
    )
    .await;
    (rig, registration)
}

/// Dial, hello, and assert `effects-v1` from `NegotiatedSession` (C22)
/// BEFORE anything is scored. Keepalives are sent at `KEEPALIVE_MS` for the
/// rest of the session so a hold never becomes a §14 4 partition.
async fn dial_effects(rig: &ServingPeerRig, hello: HelloParams) -> ConformancePeer {
    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        hello,
    )
    .await;
    let negotiated = peer.hello().await;
    assert!(
        negotiated.peer_supports_effects(),
        "C22 precondition: serving side must negotiate effects-v1, got {:?}",
        negotiated.peer_features
    );
    peer.keepalives_during_hold(true);
    peer
}

async fn send_modeflip(peer: &mut ConformancePeer, seq: u64, deadline_ms: u64) {
    let header = call_header(
        INCARNATION,
        seq,
        "modeflip",
        Some(&CallSurface::Tool),
        Some(true),
        None,
        deadline_ms,
    );
    let body = json!({"name": "write", "arguments": {}});
    peer.send_frame(&header, &serde_json::to_vec(&body).unwrap())
        .await;
}

async fn send_stub(peer: &mut ConformancePeer, seq: u64) {
    peer.call(
        seq,
        "stub",
        Some(&CallSurface::Tool),
        Some(false),
        None,
        CALL_DEADLINE_MS,
        &json!({"name": "stub_echo", "arguments": {}}),
    )
    .await;
}

fn effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INCARNATION.into(),
        seq,
    }
}

/// Read until the first frame `pick` accepts, logging every frame. A typed
/// close, EOF or silence before it fails the vector (channel 1).
async fn read_until(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    what: &str,
    mut pick: impl FnMut(&FedFrame) -> bool,
) -> FedFrame {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                log.push((*frame).clone());
                if pick(&frame) {
                    return *frame;
                }
            }
            other => panic!("expected {what}, read {other:?}; frames read: {log:?}"),
        }
    }
}

fn is_terminal_for(frame: &FedFrame, wanted: &EffectRef) -> bool {
    matches!(&frame.header, FedHeader::CallFrame { effect, kind, .. }
        if effect == wanted && kind.is_terminal())
}

async fn terminal_for(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    wanted: &EffectRef,
) -> FedFrame {
    read_until(peer, log, &format!("a terminal for {wanted:?}"), |frame| {
        is_terminal_for(frame, wanted)
    })
    .await
}

/// Keep reading (and so keep sending keepalives) until `done` holds, bounded
/// by the setup deadline. Frames that arrive meanwhile are logged.
async fn pump_until(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    what: &str,
    mut done: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while !done() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; frames read: {log:?}"
        );
        match peer.read(Duration::from_millis(50)).await {
            ReadOutcome::Frame(frame) => log.push(*frame),
            ReadOutcome::Silence => {}
            other => panic!("session closed while waiting for {what}: {other:?}"),
        }
    }
}

fn error_code(frame: &FedFrame) -> Option<String> {
    match frame.header {
        FedHeader::CallFrame {
            kind: CallFrameKind::Error,
            ..
        } => serde_json::from_slice::<Value>(&frame.body)
            .ok()
            .and_then(|body| body["code"].as_str().map(str::to_string)),
        _ => None,
    }
}

fn is_response(frame: &FedFrame) -> bool {
    matches!(
        frame.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Response,
            ..
        }
    )
}

/// Whether any terminal for one of `seqs` appears in `log`.
fn answered(log: &[FedFrame], seqs: &[u64]) -> bool {
    seqs.iter().any(|seq| {
        log.iter()
            .any(|frame| is_terminal_for(frame, &effect(*seq)))
    })
}

async fn effect_status(peer: &mut ConformancePeer, log: &mut Vec<FedFrame>, seq: u64) -> FedFrame {
    peer.effect_status(seq).await;
    read_until(peer, log, "an effect_status_result", |frame| {
        matches!(&frame.header, FedHeader::EffectStatusResult { effect: e, .. } if *e == effect(seq))
    })
    .await
}

/// Send a pure `stub_echo` call per attempt until one is answered with the
/// stub result, bounded by `bound`; every other answer must be `fed_busy`.
/// Returns the seq that succeeded.
async fn stub_until_admitted(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    first_seq: u64,
    bound: Duration,
) -> u64 {
    let deadline = Instant::now() + bound;
    let mut seq = first_seq;
    loop {
        send_stub(peer, seq).await;
        let frame = terminal_for(peer, log, &effect(seq)).await;
        if is_response(&frame) {
            assert!(String::from_utf8_lossy(&frame.body).contains(STUB_RESULT));
            return seq;
        }
        assert_eq!(
            error_code(&frame).as_deref(),
            Some("fed_busy"),
            "only fed_busy may precede admission: {frame:?}"
        );
        assert!(
            Instant::now() < deadline,
            "no permit became available within {bound:?}; frames read: {log:?}"
        );
        // Pace attempts with a bounded read that also services keepalives.
        if let ReadOutcome::Frame(frame) = peer.read(Duration::from_millis(100)).await {
            log.push(*frame);
        }
        seq += 1;
    }
}

// ---- vectors ---------------------------------------------------------------

/// fed-wire §14c 13: "fill the budget with short-deadline ledgered calls,
/// replace the session (rekey or reconnect); the new session is answered
/// `fed_busy` until the old dispatches reach terminal or bound — permits
/// follow the dispatch, not the session."
///
/// Procedure: capacity 2 (serving profile `max_in_flight`, asserted from
/// `NegotiatedSession`); two held ledgered calls; budget-full proven on the
/// wire; the TCP socket is dropped with no `bye`; the same static key
/// redials, polled until a session is admitted within the staleness window
/// (3 × `KEEPALIVE_MS`) plus one window for the reaper; a new ledgered call on
/// the new session must answer `fed_busy` with no 2b increase WHILE the probe
/// still reads entered N, completed 0.
///
/// C4 probe (instrument 2b): entered N = 1, completed 0. N is 1, not 2,
/// because the fixture is `Concurrency::Serial`: the second held call keeps
/// its permit queued behind the first and never enters while the barrier is
/// closed. Controls: C2, C3, C4, C21 (keepalives during the hold), C22.
///
/// MUTATION: in the forwarder's ledgered dispatch task, drop the execution
/// permit in the `TerminalChoice::Shutdown` arm before waiting for the
/// dispatch; session loss then frees the budget and the redialed session's
/// call is admitted (and goes silent behind the serial fixture) instead of
/// answering `fed_busy`.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_13_cross_session_budget() {
    const CAPACITY: u64 = 2;
    const N: usize = 1;
    let (rig, modeflip) = ledgered_rig(json!({"max_in_flight": CAPACITY}), true, None).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, effects_hello(16 * MIB)).await;
    assert_eq!(peer.limits_and_features().1, CAPACITY, "C22 capacity");
    let mut log = Vec::new();

    send_modeflip(&mut peer, 1, CALL_DEADLINE_MS).await;
    pump_until(&mut peer, &mut log, "seq 1 entered", || {
        journal.counts().0 == 1
    })
    .await;
    send_modeflip(&mut peer, 2, CALL_DEADLINE_MS).await;
    let baseline = journal.counts();
    assert_eq!(baseline, (N, 0), "C4 probe after the hold");
    send_modeflip(&mut peer, 3, CALL_DEADLINE_MS).await;
    let busy = terminal_for(&mut peer, &mut log, &effect(3)).await;
    assert_eq!(error_code(&busy).as_deref(), Some("fed_busy"), "{busy:?}");
    assert!(
        !answered(&log, &[1, 2]),
        "a held call was answered: {log:?}"
    );
    assert_eq!(journal.counts(), baseline, "2b: fed_busy must not dispatch");

    // Drop the socket with no bye.
    drop(peer);
    let dropped_at = Instant::now();

    // Redial with the same static key until a session is admitted. Until the
    // server reaps the dropped session, a redial may be refused or may be
    // closed right after its hello with `bye fed_duplicate_session`; either
    // way the peer redials. The bound is the staleness window (3 ×
    // `KEEPALIVE_MS`, §9) plus one more window for the reaper to act on it.
    let staleness = Duration::from_millis(3 * KEEPALIVE_MS);
    let redial_deadline = dropped_at + staleness * 2;
    let mut seq = 4;
    let busy = loop {
        assert!(
            Instant::now() < redial_deadline,
            "redial not admitted within {:?} of the drop; frames read: {log:?}",
            staleness * 2
        );
        assert_eq!(journal.counts(), (N, 0), "hold released before the redial");
        let addr = rig.listen_addr.clone();
        let key = rig.peer_key.clone();
        let server = rig.serving_public_key.clone();
        // A redial that panics (refused) or does not finish its handshake and
        // hello within one keepalive interval (unanswered) is retried.
        let mut attempt = tokio::spawn(async move {
            let mut peer =
                ConformancePeer::dial(&addr, &key, &server, effects_hello(16 * MIB)).await;
            let negotiated = peer.hello().await.clone();
            (peer, negotiated)
        });
        let attempt =
            match tokio::time::timeout(Duration::from_millis(KEEPALIVE_MS), &mut attempt).await {
                Ok(joined) => joined,
                Err(_) => {
                    attempt.abort();
                    continue;
                }
            };
        let Ok((mut peer, negotiated)) = attempt else {
            continue;
        };
        assert!(negotiated.peer_supports_effects(), "C22 on the redial");
        peer.keepalives_during_hold(true);
        assert_eq!(
            journal.counts(),
            (N, 0),
            "C4 probe: held dispatches survived the socket drop"
        );
        send_modeflip(&mut peer, seq, CALL_DEADLINE_MS).await;
        let read_deadline = Instant::now() + READ_TIMEOUT;
        let answer = loop {
            let remaining = read_deadline.saturating_duration_since(Instant::now());
            match peer.read(remaining).await {
                ReadOutcome::Frame(frame) => {
                    log.push((*frame).clone());
                    if is_terminal_for(&frame, &effect(seq)) {
                        break Some(*frame);
                    }
                }
                ReadOutcome::Bye(code) if code == "fed_duplicate_session" => break None,
                other => panic!("redialed session: expected seq {seq}'s terminal, read {other:?}"),
            }
        };
        match answer {
            Some(frame) => break frame,
            None => seq += 1,
        }
    };
    assert_eq!(
        error_code(&busy).as_deref(),
        Some("fed_busy"),
        "new session must see the old dispatches' permits: {busy:?}"
    );
    assert_eq!(
        journal.counts(),
        (N, 0),
        "2b: no dispatch, and the probe still reads entered {N}, completed 0"
    );
    journal.release();
    journal.release();
}

/// fed-wire §14b 11, byte-quota arm: "a peer over its ledger quota gets
/// `fed_ledger_full` pre-dispatch ... a peer whose negotiated body cap times
/// its in-flight admissions reaches the byte quota is refused BEFORE dispatch
/// even while stored bytes are far below the quota (r6.1 prospective
/// accounting)."
///
/// C5: serving profile `max_ledger_bytes_per_peer` Q = 32 MiB. §8.8: "an
/// admitted effect charges the negotiated per-call body cap as a worst-case
/// reservation", and that cap is the peer's advertised `max_body_bytes`
/// (16 MiB here: the §6 default, the value this rig negotiates everywhere).
/// Two unresolved admissions reserve exactly Q; the third would exceed it.
/// Row quota (default 4096) and execution capacity (default 64, read from
/// `NegotiatedSession`) cannot fire first. Stored bytes stay at zero: both
/// admissions are held unanswered.
///
/// Controls: C2, C3, C5, C21, C22. Dispatch instrument: 2b; baseline = the
/// entered count recorded after both admissions were placed (1: the fixture
/// is serial, so the second waits un-entered).
///
/// MUTATION: in `LedgerAdmission::admit_ledgered`, pass `u64::MAX` instead of
/// `self.max_bytes_per_peer`; the third call is then admitted rather than
/// refused `fed_ledger_full`.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14b_11_ledger_quota() {
    const Q: u64 = 32 * MIB;
    const ADMISSIONS_BEFORE_REFUSAL: u64 = 2;
    let (rig, modeflip) = ledgered_rig(json!({"max_ledger_bytes_per_peer": Q}), true, None).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, effects_hello(16 * MIB)).await;
    let reservation = peer.ours.max_body_bytes;
    let (_, capacity, _) = peer.limits_and_features();
    assert!(
        reservation * ADMISSIONS_BEFORE_REFUSAL <= Q
            && reservation * (ADMISSIONS_BEFORE_REFUSAL + 1) > Q,
        "feasibility: cap {reservation} × admissions must cross Q={Q} exactly at the third"
    );
    assert!(
        capacity > ADMISSIONS_BEFORE_REFUSAL,
        "execution capacity {capacity} would refuse fed_busy first"
    );
    let mut log = Vec::new();

    send_modeflip(&mut peer, 1, CALL_DEADLINE_MS).await;
    pump_until(&mut peer, &mut log, "seq 1 entered", || {
        journal.counts().0 == 1
    })
    .await;
    send_modeflip(&mut peer, 2, CALL_DEADLINE_MS).await;
    let baseline = journal.counts();
    assert_eq!(baseline, (1, 0), "2b baseline with two admissions held");

    send_modeflip(&mut peer, 3, CALL_DEADLINE_MS).await;
    let refusal = terminal_for(&mut peer, &mut log, &effect(3)).await;
    let code = error_code(&refusal);
    assert_ne!(
        code.as_deref(),
        Some("fed_busy"),
        "quota must not read as busy"
    );
    assert_eq!(code.as_deref(), Some("fed_ledger_full"), "{refusal:?}");
    assert!(
        !answered(&log, &[1, 2]),
        "an admission was answered: {log:?}"
    );
    assert_eq!(
        journal.counts(),
        baseline,
        "2b: fed_ledger_full is pre-dispatch"
    );
    journal.release();
    journal.release();
}

/// fed-wire §14b 12, `body_omitted` arm: "a recorded body over the current
/// negotiated cap answers `body_omitted:true` with the outcome kind intact."
/// §8.8 (which defines `effect_status_result`): "A recorded body larger than
/// the CURRENT negotiated `max_body_bytes` ... is answered
/// `status:\"recorded\"` with `k` set and an EMPTY body plus
/// `body_omitted:true`."
///
/// Two sessions with the same static key, in sequence. Session 1 advertises
/// 16 MiB and records an 8192-byte `modeflip` terminal; it then sends a
/// typed `bye` and the peer observes the close. Session 2 advertises 4096
/// (the §6 minimum) and queries `effect_status` (C21) for that effect.
///
/// Controls: C2 (with the fixture's registration-time response size), C21,
/// C22. The busy arm (C13) and coalescing arm (C14) are separate rows.
///
/// MUTATION: register the fixture with `RESPONSE_BYTES = 100` (under
/// session 2's cap); `body_omitted` is then false and the body present.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14b_12_effect_status() {
    const RESPONSE_BYTES: usize = 8192;
    const SESSION_2_CAP: u64 = 4096;
    let (rig, _modeflip) = ledgered_rig(json!({}), false, Some(RESPONSE_BYTES)).await;
    let mut log = Vec::new();

    let mut peer = dial_effects(&rig, effects_hello(16 * MIB)).await;
    send_modeflip(&mut peer, 1, CALL_DEADLINE_MS).await;
    let recorded = terminal_for(&mut peer, &mut log, &effect(1)).await;
    let FedHeader::CallFrame {
        kind: recorded_kind,
        ..
    } = recorded.header
    else {
        unreachable!()
    };
    assert_eq!(recorded_kind, CallFrameKind::Response, "{recorded:?}");
    assert_eq!(recorded.body.len(), RESPONSE_BYTES);
    peer.bye("fed_shutdown").await;
    let closed = loop {
        match peer.read(READ_TIMEOUT).await {
            ReadOutcome::Frame(frame) => log.push(*frame),
            other => break other,
        }
    };
    assert!(
        matches!(closed, ReadOutcome::Bye(_) | ReadOutcome::Eof),
        "session 1 did not close after bye: {closed:?}"
    );
    drop(peer);

    let mut peer = dial_effects(&rig, effects_hello(SESSION_2_CAP)).await;
    assert_eq!(peer.ours.max_body_bytes, SESSION_2_CAP);
    let status = effect_status(&mut peer, &mut log, 1).await;
    let FedHeader::EffectStatusResult {
        status: kind,
        k,
        body_omitted,
        ..
    } = &status.header
    else {
        unreachable!()
    };
    assert_eq!(*kind, EffectStatusKind::Recorded, "{status:?}");
    assert!(*body_omitted, "recorded body over the cap: {status:?}");
    assert!(status.body.is_empty(), "omitted body must be empty");
    assert_eq!(*k, Some(recorded_kind), "outcome kind intact");
}

/// fed-wire §14c 14: "a ledgered dispatch reaching `ledger_dispatch_max`
/// releases its permit (orphan-set entry, best-effort CANCEL); a subsequent
/// call acquires it. A post-advisory module terminal is persisted and
/// releases the permit without a second wire frame."
///
/// C7: serving profile `ledger_dispatch_max_ms` = 5000 (with
/// `default_deadline_ms` = 5000, since the parser requires the default
/// deadline to be at most the bound), capacity 1. The 300 ms advisory
/// deadline sits several seconds before the bound, so releasing the fixture
/// after the advisory cannot race the bound on a loaded machine. Three rows,
/// one stimulus sequence:
/// - post-advisory ORDERING row (channel 1): a held call with a 300 ms call
///   deadline gets the `fed_deadline` advisory; the fixture is then released
///   and its completion observed on 2b; a later distinct exposed call returns
///   its own terminal, and the frames read up to it hold exactly one
///   terminal (the advisory) for the bound effect. Never scored by silence.
/// - post-advisory PERSISTENCE row (channel 3, C10): after the daemon's exit
///   is observed, `fed_audit` holds a `settled` row for that effect whose
///   outcome is the module's own terminal, not the advisory.
/// - permit-bound row: a held call with a call deadline far past the bound;
///   budget-full proven by `fed_busy` with no 2b entry; a later pure call is
///   admitted within 3 × the bound (15 s, well inside the 120 s call deadline)
///   while 2b still shows the held call un-completed, so the bound, not the
///   deadline or the module, released the permit. `effect_status` then reports the bound
///   effect `not_found` with `ledger_complete:false` (orphan set, §8.8).
///
/// Controls: C2, C3, C7, C10 (persistence row only), C21, C22.
///
/// MUTATION: remove the `bound_sleep => TerminalChoice::BoundExpired` arm of
/// the forwarder's ledgered dispatch `select!`; the permit is then held until
/// the call deadline and the permit-bound row never acquires it.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_14_permit_at_bound() {
    const BOUND_MS: u64 = 5000;
    const ADVISORY_DEADLINE_MS: u64 = 300;
    const P: u64 = 1; // post-advisory effect
    const B: u64 = 3; // bound effect
    let (mut rig, modeflip) = ledgered_rig(
        json!({
            "max_in_flight": 1,
            "default_deadline_ms": BOUND_MS,
            "ledger_dispatch_max_ms": BOUND_MS
        }),
        true,
        None,
    )
    .await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, effects_hello(16 * MIB)).await;
    assert_eq!(peer.limits_and_features().1, 1, "C22 capacity");
    let mut log = Vec::new();

    // Post-advisory ORDERING row.
    send_modeflip(&mut peer, P, ADVISORY_DEADLINE_MS).await;
    let advisory = terminal_for(&mut peer, &mut log, &effect(P)).await;
    assert_eq!(
        error_code(&advisory).as_deref(),
        Some("fed_deadline"),
        "{advisory:?}"
    );
    assert_eq!(
        journal.counts(),
        (1, 0),
        "P is still running past its advisory"
    );
    journal.release();
    pump_until(&mut peer, &mut log, "P's module terminal", || {
        journal.counts() == (1, 1)
    })
    .await;
    let later = stub_until_admitted(&mut peer, &mut log, 2, Duration::from_secs(10)).await;
    assert_eq!(later, 2, "P's module terminal released the permit");
    let p_terminals = log
        .iter()
        .filter(|frame| is_terminal_for(frame, &effect(P)))
        .count();
    assert_eq!(
        p_terminals, 1,
        "no second wire frame for the post-advisory effect: {log:?}"
    );

    // Permit-bound row.
    let stub_seq = later + 10;
    send_modeflip(&mut peer, B, CALL_DEADLINE_MS).await;
    pump_until(&mut peer, &mut log, "B entered", || journal.counts().0 == 2).await;
    let baseline = journal.counts();
    assert_eq!(baseline, (2, 1), "2b baseline with B held");
    send_modeflip(&mut peer, B + 1, CALL_DEADLINE_MS).await;
    let busy = terminal_for(&mut peer, &mut log, &effect(B + 1)).await;
    assert_eq!(error_code(&busy).as_deref(), Some("fed_busy"), "{busy:?}");
    assert_eq!(journal.counts(), baseline, "2b: fed_busy must not dispatch");
    stub_until_admitted(
        &mut peer,
        &mut log,
        stub_seq,
        Duration::from_millis(3 * BOUND_MS),
    )
    .await;
    assert_eq!(
        journal.counts(),
        baseline,
        "the permit was released while B's module was still held"
    );
    assert!(!answered(&log, &[B]), "B was answered on the wire: {log:?}");
    let status = effect_status(&mut peer, &mut log, B).await;
    assert!(
        matches!(
            status.header,
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: false,
                ..
            }
        ),
        "bound effect must be an orphan: {status:?}"
    );

    // Post-advisory PERSISTENCE row (channel 3).
    drop(peer);
    let mut daemon = rig.daemon.take().expect("serving daemon");
    daemon.child.start_kill().expect("stop serving daemon");
    tokio::time::timeout(SETUP_TIMEOUT, daemon.child.wait())
        .await
        .expect("serving daemon did not exit")
        .expect("wait for serving daemon exit");
    let outcomes = settled_audit_outcomes(&daemon.rig.join("data"), P);
    assert_eq!(
        outcomes,
        vec!["response".to_string()],
        "P's post-advisory module terminal must be persisted"
    );
}

/// Every `fed_audit` `settled` outcome for this file's incarnation and `seq`,
/// across the callosum stores under `root`. Normal connections (so a WAL is
/// recovered), SELECT only; the caller has observed the daemon's exit.
fn settled_audit_outcomes(root: &Path, seq: u64) -> Vec<String> {
    fn visit(path: &Path, seq: u64, found: &mut Vec<String>) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
                visit(&entry.path(), seq, found);
            }
            return;
        }
        let Ok(connection) = rusqlite::Connection::open(path) else {
            return;
        };
        let Ok(mut query) = connection.prepare(
            "SELECT outcome FROM fed_audit \
             WHERE decision = 'settled' AND incarnation = ?1 AND seq = ?2",
        ) else {
            return;
        };
        let rows = query
            .query_map(rusqlite::params![INCARNATION, seq as i64], |row| {
                row.get::<_, Option<String>>(0)
            })
            .expect("fed_audit query");
        found.extend(rows.map(|row| row.expect("fed_audit row").unwrap_or_default()));
    }
    let mut found = Vec::new();
    visit(root, seq, &mut found);
    found
}

/// fed-wire §14c 6: "a seq at-or-below the expired floor arriving as
/// `mutating:false` is refused (`fed_outcome_expired` class), never
/// re-dispatched."
///
/// C6: serving profile `ledger_retention_grace_ms` = 0; the floor is advanced
/// by a peer KEEPALIVE carrying `confirmed_watermark` (C21), and the serving
/// side prunes on its per-keepalive-interval retention tick. The floor
/// transition is shown first: ledgered seq 2, which answered its recorded
/// terminal before the watermark, is re-sent until it answers
/// `fed_outcome_expired` (never `fed_seq_fenced`). The stimulus is then seq 1
/// (below the floor) as an exposed `stub_echo` call with `mutating:false`.
///
/// Controls: C6, C21, C22. Dispatch instrument: 2a (`tool_call`), baseline
/// recorded immediately before the stimulus; the pure `stub_echo` call is
/// never scored on 2b.
///
/// MUTATION: in `LedgerAdmission::admit_pure`, route `LedgerAnswer::Expired`
/// to the ring admission instead of refusing; the stub is then dispatched.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_6_pure_call_floor() {
    let (rig, modeflip) = ledgered_rig(json!({"ledger_retention_grace_ms": 0}), false, None).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, effects_hello(16 * MIB)).await;
    let mut log = Vec::new();

    for seq in [1, 2] {
        send_modeflip(&mut peer, seq, CALL_DEADLINE_MS).await;
        let frame = terminal_for(&mut peer, &mut log, &effect(seq)).await;
        assert!(is_response(&frame), "{frame:?}");
    }
    assert_eq!(journal.counts(), (2, 2));
    send_modeflip(&mut peer, 2, CALL_DEADLINE_MS).await;
    let recorded = terminal_for(&mut peer, &mut log, &effect(2)).await;
    assert!(
        is_response(&recorded),
        "replay before the watermark: {recorded:?}"
    );

    // Advance the floor: confirm settlement of everything up to seq 2.
    peer.keepalive(Some(&effect(2))).await;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        send_modeflip(&mut peer, 2, CALL_DEADLINE_MS).await;
        let frame = terminal_for(&mut peer, &mut log, &effect(2)).await;
        match error_code(&frame).as_deref() {
            Some("fed_outcome_expired") => break,
            None if frame == recorded => {}
            other => panic!("seq 2 must stay recorded until it expires, got {other:?}"),
        }
        assert!(Instant::now() < deadline, "floor never advanced past seq 2");
        if let ReadOutcome::Frame(frame) = peer.read(Duration::from_millis(200)).await {
            log.push(*frame);
        }
    }
    assert_eq!(journal.counts(), (2, 2), "2b: replays never dispatched");

    let baseline = stub_event_count(&rig.stub_events, "tool_call");
    send_stub(&mut peer, 1).await;
    let refusal = terminal_for(&mut peer, &mut log, &effect(1)).await;
    assert_eq!(
        error_code(&refusal).as_deref(),
        Some("fed_outcome_expired"),
        "{refusal:?}"
    );
    assert_eq!(
        stub_event_count(&rig.stub_events, "tool_call"),
        baseline,
        "2a: a pure call at or below the floor must not dispatch"
    );
}

/// A TCP stream that counts the bytes its reader has consumed, so the Noise
/// initiator's own outcome can report whether any response byte arrived.
struct CountingStream {
    inner: TcpStream,
    bytes_read: usize,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            this.bytes_read += buf.filled().len() - before;
        }
        polled
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Replace the serving profile's `peers` array in place, at the same path, so
/// the respawned daemon keeps its `device_key_path` and store.
fn rewrite_peers(profile: &Path, peers: Vec<Value>) {
    let mut document: Value =
        serde_json::from_slice(&std::fs::read(profile).expect("read serving profile")).unwrap();
    document["peers"] = Value::Array(peers);
    std::fs::write(profile, serde_json::to_vec_pretty(&document).unwrap())
        .expect("rewrite serving profile in place");
}

/// fed-wire §14 12, redial arm: "a redial from the removed key dies pre-msg2
/// with no response bytes."
///
/// THIS IS THE ONE VECTOR WHERE SILENCE PASSES. Everywhere else channel 1
/// fails on silence; here arm (c) passes on EOF OR silence, provided no
/// response byte was read.
///
/// Procedure: the rig's first boot pins the peer key and a second static
/// key (callosum reads profile peers into its roster only on first boot), and
/// the peer key is shown to handshake. The serving profile is then rewritten
/// in place with the peer key removed and the second key still pinned; the
/// daemon is killed, its exit observed, and respawned on the same rig, store
/// and device key (`start_daemon_in`, via `ServingPeerRig::respawn`). Then:
/// - (a) TCP connect to `listen_addr` succeeds (refused is a FAIL);
/// - (b) positive control: the still-pinned key completes Noise IK and hello;
/// - (c) the removed key's Noise IK initiator (C0, `fed_core::transport::
///   initiate`) fails or times out within `READ_TIMEOUT` with ZERO response
///   bytes read. This is scored on the initiator's own outcome, observed
///   through a byte-counting stream it reads from, because no C1 reader
///   exists before the handshake completes.
///
/// The teardown and re-export GOODBYE arms are separate rows under C16.
///
/// MUTATION: make the Noise responder's `pin_check` in `fed_core::transport`
/// treat every initiator as pinned; the removed key then reads msg2 and
/// completes the handshake, failing arm (c).
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_12_removed_key_redial() {
    let (mut rig, extras) = start_serving_peer_rig_with_extra_peers(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        stub_env(),
        json!({}),
        &["second-peer"],
    )
    .await;
    let second = &extras[0];

    // Before removal the peer key handshakes.
    let mut before = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        effects_hello(16 * MIB),
    )
    .await;
    before.hello().await;
    drop(before);

    // Remove the peer key, keep the second key; kill, observe exit, respawn.
    let profile: Value = serde_json::from_slice(&std::fs::read(&rig.profile).unwrap()).unwrap();
    let kept: Vec<Value> = profile["peers"]
        .as_array()
        .expect("profile peers")
        .iter()
        .filter(|peer| peer["name"] == json!(second.name))
        .cloned()
        .collect();
    assert_eq!(kept.len(), 1, "second peer entry in the profile");
    rewrite_peers(&rig.profile, kept);
    rig.respawn().await;

    // (a)
    let tcp = TcpStream::connect(&rig.listen_addr)
        .await
        .expect("(a) TCP connect to the respawned listener must succeed");
    drop(tcp);

    // (b)
    let mut still_pinned = ConformancePeer::dial(
        &rig.listen_addr,
        &second.key,
        &rig.serving_public_key,
        effects_hello(16 * MIB),
    )
    .await;
    still_pinned.hello().await;

    // (c)
    let mut stream = CountingStream {
        inner: TcpStream::connect(&rig.listen_addr)
            .await
            .expect("(c) TCP connect for the removed key"),
        bytes_read: 0,
    };
    let key = DeviceKeypair::load(&rig.peer_key).expect("removed peer key");
    let server = PublicKey::from_hex(&rig.serving_public_key).expect("server key");
    let outcome = tokio::time::timeout(READ_TIMEOUT, initiate(&mut stream, &key, server)).await;
    let observed = match &outcome {
        Ok(Ok(_)) => panic!("(c) the removed key completed the Noise handshake"),
        Ok(Err(error)) => format!("initiator failed: {error}"),
        Err(_) => "silence within the read timeout".to_string(),
    };
    assert_eq!(
        stream.bytes_read, 0,
        "(c) the removed key must read no response bytes before msg2 ({observed})"
    );
}
