#![forbid(unsafe_code)]
//! Serving-side dedup and replay vectors (fed-wire §14 11, §14b 6, §14b 8's
//! serving clause, §14c 12) against one real serving daemon, driven by the
//! dial-only `ConformancePeer`. Run with:
//! `cargo test -p fed-module --test it -- fed_wire_conformance_dedup:: --ignored --nocapture`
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

use crate::common::conformance_peer::{ConformancePeer, ReadOutcome};
use crate::common::{
    conformance::{
        effects::{self, answered, error_code, pump_until, CALL_DEADLINE_MS},
        serving::{
            assert_not_duplicate_after_visible_close, snapshot_or_close, READ_TIMEOUT, STUB_RESULT,
        },
    },
    modeflip::Registration,
    serving_peer::ServingPeerRig,
};
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, FedFrame, FedHeader},
    session::HelloParams,
};
use serde_json::{json, Value};

const INCARNATION_A: &str = "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1";
const INCARNATION_B: &str = "b2b2b2b2-b2b2-42b2-82b2-b2b2b2b2b2b2";

// ---- rig and wire helpers --------------------------------------------------

fn effects_hello(incarnation: &str) -> HelloParams {
    effects::effects_hello(incarnation, 16 * 1024 * 1024)
}

async fn ledgered_rig(peer_knobs: Value, gated: bool) -> (ServingPeerRig, Registration) {
    effects::ledgered_rig(peer_knobs, gated, None).await
}

async fn dial_effects(rig: &ServingPeerRig, incarnation: &str) -> ConformancePeer {
    effects::dial_effects(rig, effects_hello(incarnation)).await
}

async fn send_modeflip(peer: &mut ConformancePeer, incarnation: &str, seq: u64, mutating: bool) {
    effects::send_modeflip(peer, incarnation, seq, mutating, CALL_DEADLINE_MS).await;
}

fn effect(incarnation: &str, seq: u64) -> EffectRef {
    effects::effect(incarnation, seq)
}

async fn terminal_for(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    wanted: &EffectRef,
) -> FedFrame {
    effects::terminal_for(peer, log, wanted, false).await
}

fn stub_body() -> Value {
    json!({"name": "stub_echo", "arguments": {}})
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

#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn unsupervised_read_uses_the_serving_ledger() {
    use crate::common::{
        catalog_modules, conformance::serving::SETUP_TIMEOUT, connect_consumer,
        serving_peer::start_serving_peer_rig,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        sync::Arc,
    };
    use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
    use subc_protocol::manifest::{Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool};

    struct Spawnless(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl ModuleHandler for Spawnless {
        async fn handle(&self, _: RequestCtx, _: Vec<u8>) -> HandlerOutcome {
            self.0.fetch_add(1, Ordering::SeqCst);
            HandlerOutcome::Response(b"spawnless-read".to_vec())
        }
    }

    let rig = start_serving_peer_rig(
        vec![json!({"module":"modeflip", "tool":"write"})],
        json!({}),
        json!({}),
        SETUP_TIMEOUT,
        READ_TIMEOUT,
    )
    .await;
    let connection = &rig.daemon.as_ref().unwrap().connection_file;
    let calls = Arc::new(AtomicUsize::new(0));
    let manifest = ModuleManifest::builder("modeflip", "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ToolProvider {
            tools: vec![Tool {
                name: "write".into(),
                description: None,
                execution_mode: ExecutionMode::Pure,
                schema: json!({"type":"object"}),
            }],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
            emits_push: false,
            sub_supervises: false,
        }])
        .build();
    // Deliberately register from the test process instead of the supervisor.
    let (_module, serve) = serve_with_handle(connection, manifest, Spawnless(Arc::clone(&calls)))
        .await
        .unwrap();
    let serving = tokio::spawn(serve);
    let mut control = connect_consumer(connection).await;
    crate::common::forwarded_provider::assert_pin_capability(&mut control, 1, READ_TIMEOUT).await;
    let catalog = catalog_modules(&mut control, 2, READ_TIMEOUT).await;
    let entry = catalog
        .iter()
        .find(|module| module["module_id"] == "modeflip")
        .unwrap();
    assert!(
        entry["spawn"].is_null(),
        "fallback fixture must be spawn-less"
    );

    let mut peer = dial_effects(&rig, INCARNATION_A).await;
    tokio::time::timeout(SETUP_TIMEOUT, async {
        loop {
            let (_, snapshot) = snapshot_or_close(&mut peer, SETUP_TIMEOUT).await.unwrap();
            if snapshot["modules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["module_id"] == "modeflip")
            {
                break;
            }
        }
    })
    .await
    .expect("serving did not publish the spawn-less target");

    let mut frames = Vec::new();
    let expected = effect(INCARNATION_A, 1);
    send_modeflip(&mut peer, INCARNATION_A, 1, false).await;
    let first = terminal_for(&mut peer, &mut frames, &expected).await;
    assert_response(&first, "spawnless-read");
    send_modeflip(&mut peer, INCARNATION_A, 1, false).await;
    let replay = terminal_for(&mut peer, &mut frames, &expected).await;
    assert_response(&replay, "spawnless-read");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "same effect must replay the ledger outcome"
    );
    serving.abort();
}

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
/// (`EffectRegistry::reserve` and the forwarder's session-local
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
/// is still dedup-blocked", which §14b 8 answers as §8.8 step 1 does: "exact
/// recorded hit → re-send the RECORDED terminal (byte-verbatim body), zero
/// dispatch", applied "regardless of the incoming call's `mutating` flag".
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
    snapshot_or_close(&mut peer, READ_TIMEOUT)
        .await
        .unwrap_or_else(|code| {
            assert_not_duplicate_after_visible_close(&code);
            panic!("new incarnation closed during establishment: {code}")
        });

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
