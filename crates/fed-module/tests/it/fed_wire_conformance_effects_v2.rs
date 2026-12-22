#![forbid(unsafe_code)]
//! Serving-side effects-v2 vectors (fed-wire §6 features, §8.8 list form and
//! confirmed ranges) against one real serving daemon, driven by the
//! dial-only `ConformancePeer`. Run with:
//! `cargo test -p fed-module --test it -- fed_wire_conformance_effects_v2:: --ignored --nocapture`
//!
//! The shared conformance hello (`effects::effects_hello`) deliberately lists
//! `effects-v1` only: it is the non-v2 oracle every other serving file uses.
//! The v2 arm here builds its own hello from it with `effects-v2` added
//! (`v2_hello`), and uses the unchanged shared hello wherever a vector needs
//! a peer without effects-v2.
//!
//! Evidence instruments (see `conformance_controls.md`):
//! - channel 1 (wire): frames read through the C1 reader;
//! - channel 2b: the test-hosted `modeflip` fixture's entered/completed
//!   journal, used to show that re-sends and status queries never dispatch.
//!
//! No vector waits on a wall-clock sleep. Reads are bounded by the shared
//! read and setup budgets, and the one wait for background retention is
//! paced by the daemon's own keepalives.

use std::collections::HashMap;

use crate::common::conformance_peer::{ConformancePeer, ReadOutcome};
use crate::common::{
    conformance::{
        effects::{self, error_code, pump_until, CALL_DEADLINE_MS},
        serving::{
            assert_not_duplicate_after_visible_close, best_effort_protocol_violation_close,
            observe_closed, snapshot_or_close, typed_close, PROTOCOL_VIOLATION, READ_TIMEOUT,
            SETUP_TIMEOUT, STUB_RESULT,
        },
    },
    serving_peer::ServingPeerRig,
};
use fed_core::{
    frame::{
        encode_frame, CallFrameKind, CallSurface, ConfirmedRange, EffectRef, EffectStatusKind,
        EffectStatusListItem, FedFrame, FedHeader,
    },
    session::{
        effect_status_header, effect_status_list_header, keepalive_header_with_confirmations,
        HelloParams, FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2,
    },
};
use serde_json::{json, Value};
use tokio::time::Instant;

const INCARNATION_A: &str = "a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1";
const INCARNATION_B: &str = "b2b2b2b2-b2b2-42b2-82b2-b2b2b2b2b2b2";
const INCARNATION_C: &str = "c3c3c3c3-c3c3-43c3-83c3-c3c3c3c3c3c3";
const MIB: u64 = 1024 * 1024;
/// The list form's per-query id limit (fed-wire §8.8).
const LIST_MAX: u64 = 32;

// ---- hellos and dialing ----------------------------------------------------

/// The shared conformance hello plus `effects-v2`. Only this file's peer
/// advertises effects-v2; the shared hello stays the non-v2 oracle.
fn v2_hello(incarnation: &str, max_body_bytes: u64) -> HelloParams {
    let mut hello = effects::effects_hello(incarnation, max_body_bytes);
    hello.features.push(FEATURE_EFFECTS_V2.into());
    hello
}

/// The shared hello with its feature list replaced by `effects-v2` alone.
fn v2_only_hello(incarnation: &str) -> HelloParams {
    let mut hello = effects::effects_hello(incarnation, 16 * MIB);
    hello.features = vec![FEATURE_EFFECTS_V2.into()];
    hello
}

/// Dial with both effects features and require that the serving daemon's
/// hello listed both, so effects-v2 is negotiated from the peer's side too
/// (fed-wire §6: both hellos list effects-v1 and effects-v2).
async fn dial_v2(rig: &ServingPeerRig, hello: HelloParams) -> ConformancePeer {
    let peer = effects::dial_effects(rig, hello).await;
    let negotiated = peer.negotiated.as_ref().expect("hello exchanged");
    assert!(
        negotiated.peer_supports_effects_v2(),
        "the serving daemon's hello must list effects-v1 and effects-v2, got {:?}",
        negotiated.peer_features
    );
    peer
}

/// Dial and exchange hellos without asserting any feature, with keepalives
/// running so the serving side never reaps the session for silence.
async fn dial_plain(rig: &ServingPeerRig, hello: HelloParams) -> ConformancePeer {
    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        hello,
    )
    .await;
    peer.hello().await;
    peer.keepalives_during_hold(true);
    peer
}

/// A redial after a visible close: the new session must be established
/// (its first catalog snapshot arrives) rather than lose arbitration to the
/// session that just closed.
async fn established(mut peer: ConformancePeer) -> ConformancePeer {
    snapshot_or_close(&mut peer, READ_TIMEOUT)
        .await
        .unwrap_or_else(|code| {
            assert_not_duplicate_after_visible_close(&code);
            panic!("session closed during establishment: {code}")
        });
    peer
}

// ---- stimuli ---------------------------------------------------------------

fn effect(incarnation: &str, seq: u64) -> EffectRef {
    effects::effect(incarnation, seq)
}

async fn record_modeflip(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    incarnation: &str,
    seq: u64,
) -> FedFrame {
    effects::send_modeflip(peer, incarnation, seq, true, CALL_DEADLINE_MS).await;
    let frame = effects::terminal_for(peer, log, &effect(incarnation, seq), false).await;
    assert!(
        matches!(
            frame.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            }
        ),
        "seq {seq} must record a response: {frame:?}"
    );
    frame
}

/// Channel 1 session survival: a later exposed pure call returns the stub
/// result on the same session.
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
        &json!({"name": "stub_echo", "arguments": {}}),
    )
    .await;
    let frame = effects::terminal_for(peer, log, &effect(incarnation, seq), false).await;
    assert!(
        matches!(
            frame.header,
            FedHeader::CallFrame {
                kind: CallFrameKind::Response,
                ..
            }
        ) && String::from_utf8_lossy(&frame.body).contains(STUB_RESULT),
        "session must survive: {frame:?}"
    );
}

/// Send a frame that the serving side must refuse as a protocol violation,
/// and read its typed close through to EOF so a later redial does not
/// overlap the closing session. Peer keepalives stop first: a keepalive
/// written after the daemon hangs up would fail the write, not the vector.
async fn assert_protocol_close(mut peer: ConformancePeer, header: &[u8], what: &str) {
    peer.keepalives_during_hold(false);
    peer.send_frame(header, &[]).await;
    let code = typed_close(&mut peer).await;
    assert_eq!(code, PROTOCOL_VIOLATION, "{what}");
    observe_closed(&mut peer).await;
}

/// As `assert_protocol_close`, for a frame fed-core's header parser rejects.
/// The session driver detects that violation itself, and its bye is
/// best-effort: a frame of the daemon's still being flushed when the
/// stimulus is read ends the session with a clean EOF instead.
async fn assert_best_effort_protocol_close(mut peer: ConformancePeer, header: &[u8], what: &str) {
    peer.keepalives_during_hold(false);
    peer.send_frame(header, &[]).await;
    best_effort_protocol_violation_close(&mut peer, what).await;
}

// ---- readers ---------------------------------------------------------------

/// Read until every listed `effect_status_list_result` has arrived, keyed by
/// its echoed `query_id`. Any close, EOF or silence first fails the vector.
async fn list_results(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    query_ids: &[u64],
) -> HashMap<u64, FedFrame> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut found = HashMap::new();
    while found.len() < query_ids.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::EffectStatusListResult { query_id, .. } = &frame.header {
                    if query_ids.contains(query_id) {
                        assert!(
                            found.insert(*query_id, (*frame).clone()).is_none(),
                            "query {query_id} answered twice"
                        );
                        continue;
                    }
                }
                log.push(*frame);
            }
            other => panic!(
                "expected list results for {query_ids:?}, read {other:?}; \
                 answered so far: {:?}; other frames: {log:?}",
                found.keys().collect::<Vec<_>>()
            ),
        }
    }
    found
}

async fn list_result(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    query_id: u64,
) -> FedFrame {
    list_results(peer, log, &[query_id])
        .await
        .remove(&query_id)
        .unwrap()
}

/// Read until the single-id `effect_status_result` for `wanted`.
async fn status_result(
    peer: &mut ConformancePeer,
    log: &mut Vec<FedFrame>,
    wanted: &EffectRef,
) -> FedFrame {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if matches!(&frame.header, FedHeader::EffectStatusResult { effect, .. } if effect == wanted)
                {
                    return *frame;
                }
                log.push(*frame);
            }
            other => panic!("expected effect_status_result for {wanted:?}, read {other:?}"),
        }
    }
}

/// Read until the serving daemon's next keepalive. The daemon runs ledger
/// retention on the same per-peer interval that paces its keepalives, so
/// this is the event a retention poll waits on instead of a timer.
async fn next_daemon_keepalive(peer: &mut ConformancePeer, log: &mut Vec<FedFrame>) {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) if matches!(frame.header, FedHeader::Keepalive { .. }) => {
                return
            }
            ReadOutcome::Frame(frame) => log.push(*frame),
            other => panic!("expected a daemon keepalive, read {other:?}"),
        }
    }
}

fn list_parts(frame: &FedFrame) -> (u64, &str, bool, &[EffectStatusListItem]) {
    match &frame.header {
        FedHeader::EffectStatusListResult {
            query_id,
            ledger_epoch,
            busy,
            items,
        } => (*query_id, ledger_epoch, *busy, items),
        other => panic!("expected effect_status_list_result, got {other:?}"),
    }
}

fn status_of(frame: &FedFrame) -> (EffectStatusKind, Option<CallFrameKind>, bool, bool, &str) {
    match &frame.header {
        FedHeader::EffectStatusResult {
            status,
            k,
            body_omitted,
            ledger_complete,
            ledger_epoch,
            ..
        } => (*status, *k, *body_omitted, *ledger_complete, ledger_epoch),
        other => panic!("expected effect_status_result, got {other:?}"),
    }
}

// ---- vectors ---------------------------------------------------------------

/// fed-wire §6 `effects-v2`: legal only when BOTH hellos listed `effects-v1`
/// and `effects-v2`.
///
/// Arm 1: a peer listing both reads the daemon's hello as listing both
/// (`dial_v2`), and the daemon answers a list query on that session, which
/// it only does when it negotiated effects-v2 itself.
///
/// Arm 2: a peer listing `effects-v2` alone negotiates neither feature on
/// the serving side. effects-v1 absent: a call that omits `mutating` is
/// answered, whereas an effects-v1 session is closed by a call that omits
/// it (fed-wire §14b 2). effects-v2 absent: a list query closes the session
/// with `fed_protocol_violation`.
///
/// MUTATION: remove `FEATURE_EFFECTS_V2` from `SUPPORTED_FEATURES`; arm 1's
/// `dial_v2` assertion fails because the daemon's hello no longer lists it.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn effects_v2_negotiation() {
    let (rig, _modeflip) = effects::ledgered_rig(json!({}), false, None).await;
    let mut log = Vec::new();

    // Arm 1: both hellos list both features.
    let mut peer = dial_v2(&rig, v2_hello(INCARNATION_A, 16 * MIB)).await;
    let never_sent = effect(INCARNATION_A, 7);
    peer.send_frame(
        &effect_status_list_header(11, std::slice::from_ref(&never_sent)),
        &[],
    )
    .await;
    let reply = list_result(&mut peer, &mut log, 11).await;
    let (_, _, busy, items) = list_parts(&reply);
    assert!(!busy, "{reply:?}");
    assert_eq!(items.len(), 1, "{reply:?}");
    assert_eq!(items[0].effect, never_sent);
    assert_eq!(items[0].status, EffectStatusKind::NotFound);
    assert!(
        items[0].ledger_complete,
        "a never-sent seq is a complete miss"
    );
    peer.bye("fed_shutdown").await;
    observe_closed(&mut peer).await;
    drop(peer);

    // Arm 2: effects-v2 without effects-v1 negotiates neither.
    let mut peer = established(dial_plain(&rig, v2_only_hello(INCARNATION_B)).await).await;
    peer.call(
        1,
        "stub",
        None,
        None,
        None,
        CALL_DEADLINE_MS,
        &json!({"name": "stub_echo", "arguments": {}}),
    )
    .await;
    let answered =
        effects::terminal_for(&mut peer, &mut log, &effect(INCARNATION_B, 1), false).await;
    assert!(
        String::from_utf8_lossy(&answered.body).contains(STUB_RESULT),
        "without effects-v1 a call omitting `mutating` is served, not closed: {answered:?}"
    );
    assert_protocol_close(
        peer,
        &effect_status_list_header(12, &[effect(INCARNATION_B, 1)]),
        "a list query from a peer whose hello lacked effects-v1 is a protocol violation",
    )
    .await;
}

/// fed-wire §8.8 list form: "one item per id in query order", the result
/// echoes the numeric `query_id`, and the body is the concatenation of the
/// included item bodies. An item whose recorded body does not fit the space
/// left in the negotiated `max_body_bytes` is `body_deferred` with an empty
/// body, and a single-id `effect_status` then returns its bytes.
///
/// Setup: the fixture answers every call with a 6000-byte body; the peer
/// advertises 16384 bytes, so two recorded bodies fit one list reply and a
/// third is deferred. Seqs 1..=3 are recorded; seq 4 is admitted and held at
/// the fixture's barrier, which is the ledger's orphan shape (an admitted
/// row with no recorded outcome answers `not_found` with
/// `ledger_complete:false`); seq 99 was never sent. The query names
/// `[2, 99, 1, 4, 3]` with `query_id` 2^53 − 1, the largest value §8.8
/// allows, so the echo is checked at its numeric bound.
///
/// Controls: C2, C3 (barrier hold), C21, C22. 2b: recorded seqs entered once
/// each; the list and single queries dispatch nothing (entered stays at
/// Bₛ = 4 with the held call entered).
///
/// MUTATION: in `pack_effect_status_list`, mark a recorded body that does
/// not fit the remaining budget `body_omitted` instead of `body_deferred`;
/// seq 3's item assertion fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn effects_v2_list_reply() {
    const RESPONSE_BYTES: usize = 6000;
    const CAP: u64 = 16 * 1024;
    const QUERY_ID: u64 = (1 << 53) - 1;
    const _: () = assert!(2 * RESPONSE_BYTES as u64 <= CAP && 3 * RESPONSE_BYTES as u64 > CAP);
    let (rig, modeflip) = effects::ledgered_rig(json!({}), true, Some(RESPONSE_BYTES)).await;
    let journal = &modeflip.journal;
    let mut peer = dial_v2(&rig, v2_hello(INCARNATION_A, CAP)).await;
    let mut log = Vec::new();

    let mut bodies = HashMap::new();
    for seq in 1..=3 {
        journal.release();
        let frame = record_modeflip(&mut peer, &mut log, INCARNATION_A, seq).await;
        assert_eq!(frame.body.len(), RESPONSE_BYTES);
        bodies.insert(seq, frame.body);
    }
    effects::send_modeflip(&mut peer, INCARNATION_A, 4, true, CALL_DEADLINE_MS).await;
    pump_until(&mut peer, &mut log, "seq 4 entered and held", || {
        journal.counts() == (4, 3)
    })
    .await;
    let baseline = journal.counts();

    let order = [2, 99, 1, 4, 3];
    let queried: Vec<EffectRef> = order
        .iter()
        .map(|seq| effect(INCARNATION_A, *seq))
        .collect();
    peer.send_frame(&effect_status_list_header(QUERY_ID, &queried), &[])
        .await;
    let reply = list_result(&mut peer, &mut log, QUERY_ID).await;
    let (query_id, epoch, busy, items) = list_parts(&reply);
    assert_eq!(query_id, QUERY_ID, "numeric query_id echoed");
    assert!(!busy && !epoch.is_empty(), "{reply:?}");
    assert_eq!(
        items.iter().map(|item| &item.effect).collect::<Vec<_>>(),
        queried.iter().collect::<Vec<_>>(),
        "one item per id, in query order"
    );
    let included = |item: &EffectStatusListItem| {
        item.status == EffectStatusKind::Recorded
            && item.k == Some(CallFrameKind::Response)
            && item.ledger_complete
            && !item.body_omitted
            && !item.body_deferred
            && item.body_len == RESPONSE_BYTES as u64
    };
    assert!(included(&items[0]), "seq 2 included: {:?}", items[0]);
    assert!(
        items[1].status == EffectStatusKind::NotFound
            && items[1].ledger_complete
            && items[1].k.is_none()
            && items[1].body_len == 0,
        "never-sent seq 99 is a complete miss: {:?}",
        items[1]
    );
    assert!(included(&items[2]), "seq 1 included: {:?}", items[2]);
    assert!(
        items[3].status == EffectStatusKind::NotFound
            && !items[3].ledger_complete
            && items[3].body_len == 0,
        "admitted, unrecorded seq 4 is an incomplete miss: {:?}",
        items[3]
    );
    assert!(
        items[4].status == EffectStatusKind::Recorded
            && items[4].k == Some(CallFrameKind::Response)
            && items[4].body_deferred
            && !items[4].body_omitted
            && items[4].body_len == 0,
        "seq 3 does not fit beside seqs 2 and 1, so it is deferred: {:?}",
        items[4]
    );
    assert_eq!(
        reply.body,
        [bodies[&2].as_slice(), bodies[&1].as_slice()].concat(),
        "body is the included bodies concatenated in item order"
    );

    // The deferred body, asked for on its own, fits the frame.
    let deferred = effect(INCARNATION_A, 3);
    peer.send_frame(
        &effect_status_header(&deferred.incarnation, deferred.seq),
        &[],
    )
    .await;
    let single = status_result(&mut peer, &mut log, &deferred).await;
    let (status, k, body_omitted, complete, single_epoch) = status_of(&single);
    assert_eq!(
        (status, k, body_omitted, complete),
        (
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            false,
            true
        ),
        "{single:?}"
    );
    assert_eq!(single_epoch, epoch, "same ledger epoch on both query forms");
    assert_eq!(
        single.body, bodies[&3],
        "the deferred item's recorded bytes"
    );
    assert_eq!(
        journal.counts(),
        baseline,
        "2b: status queries never dispatch"
    );

    journal.release();
    effects::terminal_for(&mut peer, &mut log, &effect(INCARNATION_A, 4), false).await;
}

/// Redial after dropping a session's socket without a bye, and ask for
/// `asked` first thing. Until the daemon notices the dropped socket it may
/// refuse the redial or close it as a duplicate session; then dial again.
/// Returns the session once a call sent after the query has been answered on
/// it, with every frame read until then.
async fn reask_after_drop(
    rig: &ServingPeerRig,
    incarnation: &str,
    asked: &EffectRef,
) -> (ConformancePeer, Vec<FedFrame>) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut seq = asked.seq;
    'dial: loop {
        assert!(Instant::now() < deadline, "the redial was never admitted");
        seq += 1;
        let Ok(mut peer) = ConformancePeer::try_dial(
            &rig.listen_addr,
            &rig.peer_key,
            &rig.serving_public_key,
            v2_hello(incarnation, 16 * MIB),
        )
        .await
        else {
            continue;
        };
        if peer.try_hello().await.is_err() {
            continue;
        }
        peer.keepalives_during_hold(true);
        peer.effect_status(asked.seq).await;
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
        let mut log = Vec::new();
        loop {
            match peer
                .read(deadline.saturating_duration_since(Instant::now()))
                .await
            {
                ReadOutcome::Frame(frame) => {
                    let answered = matches!(
                        &frame.header,
                        FedHeader::CallFrame { effect, kind: CallFrameKind::Response, .. }
                            if effect.seq == seq
                    );
                    log.push(*frame);
                    if answered {
                        return (peer, log);
                    }
                }
                ReadOutcome::Bye(code) if code == "fed_duplicate_session" => continue 'dial,
                other => panic!("the redialled session ended: {other:?}; read {log:?}"),
            }
        }
    }
}

/// fed-wire §8.8: the serving side may hold a status answer for up to three
/// seconds while the asked change is still running. The peer's connection is
/// cut while the fixture holds its change. On the new connection the peer
/// asks for the outcome and then makes another call, which is answered while
/// the query is held. The change then finishes, and the query gets its
/// recorded outcome instead of `not_found` with `ledger_complete:false`.
///
/// The release follows the other call's answer rather than a timer. A host so
/// slow that this takes three seconds fails the recorded assertion.
///
/// MUTATION: make `OutcomeHold::wait` return at once; the query is then
/// answered before the call and the "still held" assertion fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn status_of_a_change_that_outlived_its_session_waits_for_the_outcome() {
    let (rig, modeflip) = effects::ledgered_rig(json!({}), true, None).await;
    let journal = &modeflip.journal;
    let asked = effect(INCARNATION_A, 1);
    let mut peer = dial_v2(&rig, v2_hello(INCARNATION_A, 16 * MIB)).await;
    let mut log = Vec::new();
    effects::send_modeflip(&mut peer, INCARNATION_A, 1, true, CALL_DEADLINE_MS).await;
    pump_until(&mut peer, &mut log, "the change entered", || {
        journal.counts() == (1, 0)
    })
    .await;
    drop(peer);

    let (mut peer, mut log) = reask_after_drop(&rig, INCARNATION_A, &asked).await;
    assert_eq!(journal.counts(), (1, 0), "the change is still running");
    assert!(
        !log.iter()
            .any(|frame| matches!(frame.header, FedHeader::EffectStatusResult { .. })),
        "the query is still held after the call was answered: {log:?}"
    );
    journal.release();
    let answer = status_result(&mut peer, &mut log, &asked).await;
    let (status, kind, body_omitted, ledger_complete, _) = status_of(&answer);
    assert_eq!(
        (status, kind, body_omitted, ledger_complete),
        (
            EffectStatusKind::Recorded,
            Some(CallFrameKind::Response),
            false,
            true
        ),
        "{answer:?}"
    );
    assert_eq!(answer.body, b"mode-flip-ok");
    assert_eq!(journal.counts(), (1, 1), "the query dispatched nothing");
}

/// fed-wire §8.8 list admission: a list debits one rate token per id, and a
/// list the bucket cannot cover is answered with ONE
/// `effect_status_list_result` carrying `busy:true`, empty `items`, an empty
/// body and the refused request's `query_id`. A list over 32 ids, or naming
/// an id twice, is a protocol violation.
///
/// Busy stimulus: on a fresh session (a full 32-token bucket) two 32-id
/// lists are written in one transport record, so the daemon reads them back
/// to back. The first drains the bucket and is answered; the second finds
/// under one token of refill (a whole second would be needed for 32) and is
/// refused busy. The session then serves a pure call.
///
/// MUTATION: in the runtime's list busy branch, build the busy reply with
/// `query_id` 0 instead of the request's; the read for query 101's reply
/// goes silent and the vector fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn effects_v2_list_busy_and_violations() {
    let (rig, _modeflip) = effects::ledgered_rig(json!({}), false, None).await;
    let mut log = Vec::new();

    let mut peer = dial_v2(&rig, v2_hello(INCARNATION_A, 16 * MIB)).await;
    let first: Vec<EffectRef> = (1..=LIST_MAX)
        .map(|seq| effect(INCARNATION_A, seq))
        .collect();
    let second: Vec<EffectRef> = (LIST_MAX + 1..=2 * LIST_MAX)
        .map(|seq| effect(INCARNATION_A, seq))
        .collect();
    let both = [
        encode_frame(&effect_status_list_header(100, &first), &[]).unwrap(),
        encode_frame(&effect_status_list_header(101, &second), &[]).unwrap(),
    ]
    .concat();
    peer.send_plaintext(&both).await;
    let replies = list_results(&mut peer, &mut log, &[100, 101]).await;
    let answered = &replies[&100];
    let (_, _, busy, items) = list_parts(answered);
    assert!(!busy, "the first list fits a full bucket: {answered:?}");
    assert_eq!(items.len(), LIST_MAX as usize);
    let refused = &replies[&101];
    let (query_id, epoch, busy, items) = list_parts(refused);
    assert!(
        busy,
        "the second list exceeds the drained bucket: {refused:?}"
    );
    assert_eq!(query_id, 101, "busy echoes the refused request's query_id");
    assert!(items.is_empty() && refused.body.is_empty(), "{refused:?}");
    assert!(!epoch.is_empty());
    assert_session_survives(&mut peer, &mut log, INCARNATION_A, 1).await;

    // 33 ids: fed-core's builder refuses to build it, so the header is
    // written by hand.
    let too_many: Vec<Value> = (1..=LIST_MAX + 1)
        .map(|seq| json!({"incarnation": INCARNATION_A, "seq": seq}))
        .collect();
    let header = serde_json::to_vec(&json!({
        "type": "effect_status_list",
        "query_id": 102,
        "effects": too_many,
    }))
    .unwrap();
    assert_best_effort_protocol_close(peer, &header, "a 33-id list is a protocol violation").await;

    let peer = established(dial_v2(&rig, v2_hello(INCARNATION_A, 16 * MIB)).await).await;
    let repeated = effect(INCARNATION_A, 1);
    assert_best_effort_protocol_close(
        peer,
        &effect_status_list_header(103, &[repeated.clone(), effect(INCARNATION_A, 2), repeated]),
        "a list naming one id twice is a protocol violation",
    )
    .await;
}

/// fed-wire §8.8 confirmed ranges: a keepalive's `confirmed_effects` lets
/// the serving side prune those recorded rows; a pruned id inside a
/// confirmed range answers `confirmed` on an effects-v2 session and
/// `expired` on a session without it, and a re-send of it is refused
/// `fed_seq_fenced` without dispatch.
///
/// C6: serving profile `ledger_retention_grace_ms` = 0, so the retention
/// tick after the confirmation prunes the confirmed rows. Seqs 1..=3 are
/// recorded, then a keepalive confirms 1..=2. The single-id status of seq 1
/// is re-asked once per daemon keepalive until it turns from `recorded` to
/// `confirmed`; any other answer fails the vector.
///
/// Controls: C2, C6, C21, C22. 2b: entered stays at Bₛ = 3 after the three
/// recorded calls, through the re-send.
///
/// MUTATION: in `effect_status_answer_for_session`, answer a confirmed hit
/// `expired` on effects-v2 sessions too; the poll reads `expired` and fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn effects_v2_confirmed_ranges() {
    let (rig, modeflip) =
        effects::ledgered_rig(json!({"ledger_retention_grace_ms": 0}), false, None).await;
    let journal = &modeflip.journal;
    let mut peer = dial_v2(&rig, v2_hello(INCARNATION_A, 16 * MIB)).await;
    let mut log = Vec::new();

    let mut recorded = HashMap::new();
    for seq in 1..=3 {
        recorded.insert(
            seq,
            record_modeflip(&mut peer, &mut log, INCARNATION_A, seq).await,
        );
    }
    let baseline = journal.counts();
    assert_eq!(baseline, (3, 3));

    let confirmed = ConfirmedRange {
        incarnation: INCARNATION_A.into(),
        from: 1,
        to: 2,
    };
    peer.send_frame(
        &keepalive_header_with_confirmations(None, &[confirmed]),
        &[],
    )
    .await;

    let probe = effect(INCARNATION_A, 1);
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        peer.send_frame(&effect_status_header(&probe.incarnation, probe.seq), &[])
            .await;
        let answer = status_result(&mut peer, &mut log, &probe).await;
        match status_of(&answer) {
            (EffectStatusKind::Confirmed, None, false, true, _) => break,
            (EffectStatusKind::Recorded, Some(CallFrameKind::Response), false, true, _) => {}
            _ => {
                panic!("a confirmed seq answers recorded until pruned, then confirmed: {answer:?}")
            }
        }
        assert!(
            Instant::now() < deadline,
            "retention never pruned the confirmed seq"
        );
        next_daemon_keepalive(&mut peer, &mut log).await;
    }

    // The list form agrees: both confirmed ids answer `confirmed`, and the
    // unconfirmed seq 3 still carries its recorded body.
    let queried: Vec<EffectRef> = (1..=3).map(|seq| effect(INCARNATION_A, seq)).collect();
    peer.send_frame(&effect_status_list_header(21, &queried), &[])
        .await;
    let reply = list_result(&mut peer, &mut log, 21).await;
    let (_, _, busy, items) = list_parts(&reply);
    assert!(!busy, "{reply:?}");
    for item in &items[..2] {
        assert!(
            item.status == EffectStatusKind::Confirmed && item.ledger_complete && item.k.is_none(),
            "pruned seq inside the confirmed range: {item:?}"
        );
    }
    assert_eq!(
        items[2].status,
        EffectStatusKind::Recorded,
        "{:?}",
        items[2]
    );
    assert_eq!(reply.body, recorded[&3].body);

    // A re-send of a confirmed, pruned seq is fenced and never dispatched.
    effects::send_modeflip(&mut peer, INCARNATION_A, 1, true, CALL_DEADLINE_MS).await;
    let resend = effects::terminal_for(&mut peer, &mut log, &probe, false).await;
    assert_eq!(
        error_code(&resend).as_deref(),
        Some("fed_seq_fenced"),
        "{resend:?}"
    );
    assert_eq!(
        journal.counts(),
        baseline,
        "2b: the fenced re-send never dispatched"
    );
    assert_session_survives(&mut peer, &mut log, INCARNATION_A, 10).await;
    peer.bye("fed_shutdown").await;
    observe_closed(&mut peer).await;
    drop(peer);

    // The same pruned id asked on a session without effects-v2 is `expired`:
    // such a peer has no wire value for `confirmed`.
    let mut peer = established(
        effects::dial_effects(&rig, effects::effects_hello(INCARNATION_B, 16 * MIB)).await,
    )
    .await;
    peer.send_frame(&effect_status_header(&probe.incarnation, probe.seq), &[])
        .await;
    let answer = status_result(&mut peer, &mut log, &probe).await;
    let (status, k, _, complete, _) = status_of(&answer);
    assert_eq!(
        (status, k, complete),
        (EffectStatusKind::Expired, None, true),
        "{answer:?}"
    );
}

/// Non-v2 sessions are unchanged by the daemon advertising effects-v2. The
/// daemon's hello lists `effects-v2` to every peer (§6: a peer ignores
/// features it does not know), but a peer whose hello lacked it must not use
/// any effects-v2 type or field: `confirmed_effects` on a keepalive and an
/// `effect_status_list` each close the session with
/// `fed_protocol_violation`.
///
/// The keepalive arm is sent twice. Populated, it exercises the runtime's
/// feature gate. Empty (`[]`), it is refused as well, but by the header
/// parser: §8.8 requires 1 to 64 ranges, so an empty array is malformed on
/// any session and never reaches the feature gate over the wire. A violation
/// the parser finds gets a best-effort bye, so that arm also accepts a clean
/// EOF. The other two arms are refused by the runtime, whose bye is always
/// sent, and still require it.
///
/// MUTATION: remove the effects-v2 check on keepalive `confirmed_effects`
/// in the runtime; the populated arm is then accepted and no close arrives.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn effects_v1_session_refuses_v2_fields() {
    let (rig, _modeflip) = effects::ledgered_rig(json!({}), false, None).await;
    let mut log = Vec::new();

    // A caller-authored hello exchange, so the daemon's hello can be read
    // as sent rather than as fed-core's negotiated view of it.
    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        effects::effects_hello(INCARNATION_A, 16 * MIB),
    )
    .await;
    let daemon_hello = ConformancePeer::hello_frame(peer.ordinary_raw_hello(READ_TIMEOUT).await);
    for feature in [FEATURE_EFFECTS_V1, FEATURE_EFFECTS_V2] {
        assert!(
            daemon_hello.features.iter().any(|f| f == feature),
            "daemon hello features {:?} lack {feature}",
            daemon_hello.features
        );
    }
    peer.keepalives_during_hold(true);
    record_modeflip(&mut peer, &mut log, INCARNATION_A, 1).await;
    let populated = keepalive_header_with_confirmations(
        None,
        &[ConfirmedRange {
            incarnation: INCARNATION_A.into(),
            from: 1,
            to: 1,
        }],
    );
    assert_protocol_close(
        peer,
        &populated,
        "confirmed_effects from a peer without effects-v2 is a protocol violation",
    )
    .await;

    let mut peer = established(
        effects::dial_effects(&rig, effects::effects_hello(INCARNATION_B, 16 * MIB)).await,
    )
    .await;
    assert_session_survives(&mut peer, &mut log, INCARNATION_B, 1).await;
    let empty = serde_json::to_vec(&json!({"type": "keepalive", "confirmed_effects": []})).unwrap();
    assert_best_effort_protocol_close(peer, &empty, "an empty confirmed_effects array is refused")
        .await;

    let peer = established(
        effects::dial_effects(&rig, effects::effects_hello(INCARNATION_C, 16 * MIB)).await,
    )
    .await;
    assert_protocol_close(
        peer,
        &effect_status_list_header(1, &[effect(INCARNATION_A, 1)]),
        "a list query from a peer without effects-v2 is a protocol violation",
    )
    .await;
}
