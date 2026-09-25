#![forbid(unsafe_code)]
//! Serving-side dedup and replay vectors (fed-wire §14 11, §14b 6, §14b 8's
//! serving clause, §14c 12) against one real serving daemon, driven by the
//! dial-only `ConformancePeer`. Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_dedup -- --ignored --nocapture`
//!
//! Evidence instruments (see `conformance_controls.md` for C2, C3, C21, C22):
//! - channel 1 (wire): frames read through the C1 reader;
//! - channel 2b: the test-hosted `modeflip` fixture's entered/completed
//!   journal. Every dispatch claim here is scored on 2b against a count
//!   RECORDED after setup, never against an absolute zero, because setup
//!   itself admits or settles `modeflip` calls.
//!
//! Every call in this file sends `confirmed_watermark: None`, so no row is
//! pruned mid-vector and a `fed_outcome_expired` cannot stand in for the
//! answer being scored.
//!
//! Spec self-conflict (reported, not resolved here): fed-wire §14 11 says a
//! replayed call "in-flight and settled variants" gets `fed_duplicate_effect`,
//! while §8.8 step 1 / §14b 6 / §14c 12 say an exact re-send of a RECORDED
//! effect gets the recorded terminal verbatim, and §8.8 says a ledgered
//! duplicate of a ledgered effect "MUST NOT be answered
//! `fed_duplicate_effect`". The vectors below assert `fed_duplicate_effect`
//! only for the in-flight duplicate of a pure (`mutating:false`) call, which
//! is the one reading all three texts agree on, and the recorded terminal for
//! every settled re-send.

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::time::Duration;

use common::{
    modeflip::{self, Registration},
    serving_peer::{start_serving_peer_rig, ServingPeerRig},
};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, FedFrame, FedHeader},
    session::{call_header, HelloParams, FEATURE_EFFECTS_V1},
};
use serde_json::{json, Value};
use subc_protocol::manifest::ExecutionMode;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// The peer's advertised keepalive cadence. The serving side's staleness
/// window is 3x this (§9), and `ConformancePeer::read` sends a keepalive at
/// this interval whenever `keepalives_during_hold` is enabled.
const KEEPALIVE_MS: u64 = 1000;
/// Longer than any hold in this file, so a call deadline is never what fires.
const CALL_DEADLINE_MS: u64 = 120_000;
const STUB_RESULT: &str = "serving-stub-answered";
const INCARNATION_A: &str = "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1";
const INCARNATION_B: &str = "b2b2b2b2-b2b2-42b2-82b2-b2b2b2b2b2b2";

// ---- rig and wire helpers --------------------------------------------------

fn effects_hello(incarnation: &str) -> HelloParams {
    HelloParams {
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: KEEPALIVE_MS,
        incarnation: incarnation.into(),
        ledger_epoch: "conformance-peer-epoch".into(),
        device_name: "scripted-peer".into(),
        features: vec![FEATURE_EFFECTS_V1.into()],
        connection_attempt_id: None,
    }
}

/// One serving daemon exposing `stub_echo` and the `modeflip` fixture's
/// `write` tool, with the fixture registered against THAT daemon's
/// connection file (C2). `gated` installs the fixture's barrier (C3).
async fn ledgered_rig(peer_knobs: Value, gated: bool) -> (ServingPeerRig, Registration) {
    let rig = start_serving_peer_rig(
        vec![
            json!({"module": "stub", "tool": "stub_echo"}),
            json!({"module": "modeflip", "tool": "write"}),
        ],
        json!({
            "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
            "FAKE_AFT_TOOLCALL_RESULT": STUB_RESULT
        }),
        peer_knobs,
    )
    .await;
    // Registered Pure: the serving side ledgers by the CALLER's declaration,
    // and a pure registration keeps a `mutating:false` re-send from being
    // refused as a stale mutability declaration before it reaches the ledger.
    let registration = modeflip::register(
        &rig.daemon.as_ref().expect("serving daemon").connection_file,
        ExecutionMode::Pure,
        gated,
    )
    .await;
    (rig, registration)
}

/// Dial, hello, and assert `effects-v1` from `NegotiatedSession` (C22)
/// BEFORE anything is scored. Keepalives are sent at `KEEPALIVE_MS` for the
/// rest of the session so a hold never becomes a §14 4 partition.
async fn dial_effects(rig: &ServingPeerRig, incarnation: &str) -> ConformancePeer {
    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        effects_hello(incarnation),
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

fn modeflip_body() -> Value {
    json!({"name": "write", "arguments": {}})
}

fn stub_body() -> Value {
    json!({"name": "stub_echo", "arguments": {}})
}

/// A `modeflip` call with an explicit incarnation, so a vector can address an
/// old incarnation's effect from a session whose hello named another.
async fn send_modeflip(peer: &mut ConformancePeer, incarnation: &str, seq: u64, mutating: bool) {
    let header = call_header(
        incarnation,
        seq,
        "modeflip",
        Some(&CallSurface::Tool),
        Some(mutating),
        None,
        CALL_DEADLINE_MS,
    );
    peer.send_frame(&header, &serde_json::to_vec(&modeflip_body()).unwrap())
        .await;
}

fn effect(incarnation: &str, seq: u64) -> EffectRef {
    EffectRef {
        incarnation: incarnation.into(),
        seq,
    }
}

/// Read until the terminal `call_frame` for `wanted`, logging every frame.
/// A typed close, EOF or silence before it fails the vector (channel 1).
async fn terminal_for(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    wanted: &EffectRef,
) -> FedFrame {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                log.push((*frame).clone());
                if let FedHeader::CallFrame { effect, kind, .. } = &frame.header {
                    if effect == wanted && kind.is_terminal() {
                        return *frame;
                    }
                }
            }
            other => panic!("expected a terminal for {wanted:?}, read {other:?}"),
        }
    }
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

/// Whether any terminal for one of `seqs` appears in `log`.
fn answered(log: &[FedFrame], incarnation: &str, seqs: &[u64]) -> bool {
    log.iter().any(|frame| {
        matches!(&frame.header, FedHeader::CallFrame { effect, kind, .. }
            if kind.is_terminal()
                && effect.incarnation == incarnation
                && seqs.contains(&effect.seq))
    })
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

fn assert_response(frame: &FedFrame, contains: &str) {
    assert!(
        matches!(
            frame.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            }
        ) && String::from_utf8_lossy(&frame.body).contains(contains),
        "expected a response containing {contains:?}, got {:?} body {}",
        frame.header,
        String::from_utf8_lossy(&frame.body)
    );
}

/// Channel 1 session survival: a LATER distinct exposed call returns the
/// stub result on the same session.
async fn assert_session_survives(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    incarnation: &str,
    seq: u64,
) {
    peer.call(
        seq,
        "stub",
        Some(&CallSurface::Tool),
        Some(false),
        None,
        CALL_DEADLINE_MS,
        &stub_body(),
    )
    .await;
    let frame = terminal_for(peer, log, &effect(incarnation, seq)).await;
    assert_response(&frame, STUB_RESULT);
}

// ---- vectors ---------------------------------------------------------------

/// fed-wire §14 11, in-flight arm: "a replayed `call` header (same
/// incarnation+seq, in-flight ...) gets `fed_duplicate_effect` with zero
/// loopback frames."
///
/// The duplicated call is PURE (`mutating:false` on an `effects-v1` session,
/// asserted from `NegotiatedSession`), because §8.8 forbids answering a
/// ledgered duplicate of a ledgered effect with `fed_duplicate_effect`; see
/// the file header for the conflict. Controls: C2 (fixture registration), C3
/// (barrier hold), C21 (keepalives during the hold), C22 (`effects-v1`).
///
/// Dispatch instrument: 2b (`modeflip` journal). Baseline: the entered count
/// recorded after the first call entered (1). PROXY: "zero loopback frames"
/// is asserted as the 2b entered count unchanged; a loopback frame that died
/// before reaching the fixture would be invisible to it.
///
/// MUTATION: drop the in-flight checks from pure admission
/// (`PureDedupTracker::reserve` and the forwarder's session-local
/// `state.in_flight` check); the duplicate is then admitted to dispatch, no
/// `fed_duplicate_effect` refusal arrives, and the read for it goes silent
/// (the serial fixture queues it behind the held original).
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_11_inflight_duplicate() {
    let (rig, modeflip) = ledgered_rig(json!({}), true).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, INCARNATION_A).await;
    let mut log = Vec::new();

    send_modeflip(&mut peer, INCARNATION_A, 1, false).await;
    pump_until(&mut peer, &mut log, "first call entered", || {
        journal.counts().0 == 1
    })
    .await;
    let baseline = journal.counts();
    assert_eq!(baseline, (1, 0), "2b baseline after the held call entered");

    // The duplicate: byte-for-byte the same header and body.
    send_modeflip(&mut peer, INCARNATION_A, 1, false).await;
    let refusal = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 1)).await;
    assert_eq!(
        error_code(&refusal).as_deref(),
        Some("fed_duplicate_effect"),
        "in-flight duplicate answer: {refusal:?}"
    );
    assert_eq!(
        journal.counts().0,
        baseline.0,
        "2b: duplicate must not dispatch (entered stays at the recorded baseline {})",
        baseline.0
    );

    // Release the original; it alone completes.
    journal.release();
    let original = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 1)).await;
    assert_response(&original, "mode-flip-ok");
    assert_eq!(
        journal.counts(),
        (baseline.0, 1),
        "2b: only the original ever entered"
    );
    assert_session_survives(&mut peer, &mut log, INCARNATION_A, 2).await;
}

/// fed-wire §14b 6 serving arms: "exact recorded re-send → recorded terminal
/// verbatim, zero dispatch; ... lower unseen seq above the floor →
/// `fed_seq_fenced`, zero dispatch; new incarnation resets the fence space
/// without touching old-incarnation dedup". Also carries §14 11's settled
/// arm (the recorded re-send, per the conflict rule in the file header) and
/// §14b 8's serving clause: "a ledgered effect id re-sent as `mutating:false`
/// is still dedup-blocked". §14b 8 names no wire code for that clause (gap);
/// the outcome asserted is §8.8 step 1's dedup answer, "exact recorded hit →
/// re-send the RECORDED terminal (byte-verbatim body), zero dispatch", which
/// §8.8 applies "regardless of the incoming call's `mutating` flag".
///
/// Fence establishment: F = 0, the expired floor of a fresh store ("the
/// highest seq pruned by retention", §8.8; nothing is pruned because every
/// call sends `confirmed_watermark: None` and retention grace is the 24 h
/// default). W = 5 > F+1 is settled, then the unseen S = 3 (F < S < W) is
/// sent. The expired arm is a separate row under C6.
///
/// Controls: C2, C22. Dispatch instrument: 2b; baseline = the entered count
/// recorded after W settled (1), and after the new-incarnation admission (2).
///
/// MUTATION: in `LedgerAdmission::admit_pure`, send a
/// `LedgerAnswer::Recorded` hit to the pure ring admission instead of
/// replaying it; the `mutating:false` re-send is then dispatched again and
/// the 2b entered count rises past the post-settlement baseline.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14b_6_fence_dedup() {
    const F: u64 = 0;
    const W: u64 = 5;
    const S: u64 = 3;
    const _: () = assert!(W > F + 1 && F < S && S < W);

    let (rig, modeflip) = ledgered_rig(json!({}), false).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, INCARNATION_A).await;
    let mut log = Vec::new();

    // Settle W.
    send_modeflip(&mut peer, INCARNATION_A, W, true).await;
    let recorded = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, W)).await;
    assert_response(&recorded, "mode-flip-ok");
    let baseline = journal.counts().0;
    assert_eq!(
        baseline, 1,
        "2b: W entered exactly once (post-settlement baseline)"
    );

    // Arm: exact recorded re-send.
    send_modeflip(&mut peer, INCARNATION_A, W, true).await;
    let replay = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, W)).await;
    assert_eq!(replay, recorded, "recorded re-send must be verbatim");
    assert_eq!(
        journal.counts().0,
        baseline,
        "2b: re-send must not dispatch"
    );

    // Arm: §14b 8 — same incarnation+seq, `mutating` flipped to false.
    send_modeflip(&mut peer, INCARNATION_A, W, false).await;
    let pure_replay = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, W)).await;
    assert_eq!(
        pure_replay, recorded,
        "a ledgered effect id re-sent as mutating:false must be dedup-blocked"
    );
    assert_eq!(
        journal.counts().0,
        baseline,
        "2b: mutating:false re-send must not dispatch"
    );

    // Arm: fenced seq F < S < W, never seen.
    send_modeflip(&mut peer, INCARNATION_A, S, true).await;
    let fenced = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, S)).await;
    assert_eq!(
        error_code(&fenced).as_deref(),
        Some("fed_seq_fenced"),
        "unseen S={S} below W={W}: {fenced:?}"
    );
    assert_eq!(
        journal.counts().0,
        baseline,
        "2b: fenced seq must not dispatch"
    );

    // Arm: new incarnation. Close this session with a typed bye and observe
    // the close before redialling under incarnation B.
    peer.bye("fed_shutdown").await;
    let closed = loop {
        match peer.read(READ_TIMEOUT).await {
            ReadOutcome::Frame(frame) => log.push(*frame),
            other => break other,
        }
    };
    assert!(
        matches!(closed, ReadOutcome::Bye(_) | ReadOutcome::Eof),
        "session did not close after bye: {closed:?}"
    );
    drop(peer);
    let mut peer = dial_effects(&rig, INCARNATION_B).await;

    // The seq fenced under A is admitted under B: a fresh fence space.
    send_modeflip(&mut peer, INCARNATION_B, S, true).await;
    let fresh = terminal_for(&mut peer, &mut log, &effect(INCARNATION_B, S)).await;
    assert_response(&fresh, "mode-flip-ok");
    let baseline = journal.counts().0;
    assert_eq!(baseline, 2, "2b: incarnation B's S dispatched exactly once");

    // Old-incarnation dedup is untouched: A's W still replays verbatim and
    // A's S is still fenced, with no dispatch.
    send_modeflip(&mut peer, INCARNATION_A, W, true).await;
    let old_replay = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, W)).await;
    assert_eq!(old_replay, recorded, "old-incarnation recorded re-send");
    send_modeflip(&mut peer, INCARNATION_A, S, true).await;
    let old_fenced = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, S)).await;
    assert_eq!(
        error_code(&old_fenced).as_deref(),
        Some("fed_seq_fenced"),
        "old-incarnation fence: {old_fenced:?}"
    );
    assert_eq!(
        journal.counts().0,
        baseline,
        "2b: old-incarnation answers must not dispatch"
    );
    assert_session_survives(&mut peer, &mut log, INCARNATION_B, W + 1).await;
}

/// fed-wire §14c 12: "with the execution budget exhausted, a retry of an
/// already-RECORDED effect is answered its recorded terminal (dedup replay),
/// NEVER `fed_busy` — zero-dispatch answers acquire no permit."
///
/// Budget: the serving profile's `max_in_flight` = 2 (the capacity is the
/// SERVING side's advertised value, read back from `NegotiatedSession`, C22).
/// Budget-full is proven on the wire: with two held calls, a fresh ledgered
/// call answers `fed_busy` with no new 2b entry. Session survival here is the
/// re-send's recorded terminal arriving with no close read before it; a new
/// exposed call would itself be refused while the budget is full.
///
/// Controls: C2, C3 (barrier), C21 (keepalives during the hold), C22.
/// Dispatch instrument: 2b; baseline = the entered count recorded after the
/// budget was filled (2: the settled seq 1 and the held seq 2; the fixture is
/// serial, so the second held call waits un-entered while holding its permit).
///
/// MUTATION: in the ledger admission transaction (`ledger_admit_typed`), try
/// the execution permit BEFORE the recorded-hit lookup; the re-send then
/// answers `fed_busy` instead of the recorded terminal.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_12_dedup_at_capacity() {
    const CAPACITY: u64 = 2;
    let (rig, modeflip) = ledgered_rig(json!({"max_in_flight": CAPACITY}), true).await;
    let journal = &modeflip.journal;
    let mut peer = dial_effects(&rig, INCARNATION_A).await;
    let (_, serving_in_flight, _) = peer.limits_and_features();
    assert_eq!(
        serving_in_flight, CAPACITY,
        "C22: serving side's advertised max_in_flight"
    );
    let mut log = Vec::new();

    // Complete one ledgered call and capture its terminal.
    journal.release();
    send_modeflip(&mut peer, INCARNATION_A, 1, true).await;
    let recorded = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 1)).await;
    assert_response(&recorded, "mode-flip-ok");
    assert_eq!(journal.counts(), (1, 1));

    // Fill the budget with held calls. The fixture is declared
    // `Concurrency::Serial`, so seq 3 holds its permit queued behind seq 2
    // and never enters while the barrier is closed; 2b therefore records one
    // held entry, and budget-full is proven on the wire below.
    send_modeflip(&mut peer, INCARNATION_A, 2, true).await;
    pump_until(&mut peer, &mut log, "seq 2 entered", || {
        journal.counts().0 == 2
    })
    .await;
    send_modeflip(&mut peer, INCARNATION_A, 3, true).await;
    let baseline = journal.counts();
    assert_eq!(baseline, (2, 1), "2b baseline with the budget filled");

    // Budget-full proof: a fresh ledgered call is refused, not dispatched,
    // and neither held call has been answered.
    send_modeflip(&mut peer, INCARNATION_A, 4, true).await;
    let busy = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 4)).await;
    assert_eq!(error_code(&busy).as_deref(), Some("fed_busy"), "{busy:?}");
    assert_eq!(
        journal.counts().0,
        baseline.0,
        "2b: fed_busy must not dispatch"
    );
    assert!(
        !answered(&log, INCARNATION_A, &[2, 3]),
        "a held call was answered, so the budget was not full: {log:?}"
    );

    // The stimulus: re-send the recorded effect at capacity.
    send_modeflip(&mut peer, INCARNATION_A, 1, true).await;
    let replay = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 1)).await;
    let code = error_code(&replay);
    assert_ne!(
        code.as_deref(),
        Some("fed_busy"),
        "replay answered fed_busy"
    );
    assert_ne!(
        code.as_deref(),
        Some("fed_duplicate_effect"),
        "replay answered fed_duplicate_effect"
    );
    assert_eq!(replay, recorded, "recorded terminal must be verbatim");
    assert_eq!(
        journal.counts().0,
        baseline.0,
        "2b: replay at capacity must not dispatch"
    );

    journal.release();
    let held = terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 2)).await;
    assert_response(&held, "mode-flip-ok");
}
