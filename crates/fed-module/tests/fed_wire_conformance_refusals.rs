#![forbid(unsafe_code)]
//! Serving-side refusal vectors of `docs/fed-wire.md` §14 (items 2, 3, 6, 8
//! and 13), driven by the dial-only scripted peer against one real daemon.
//! Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_refusals -- --ignored --nocapture`
//!
//! Every assertion names its evidence channel: channel 1 is what the peer
//! reads on the wire, channel 2a is the stub's `tool_call` event journal.

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::time::Duration;

use common::{
    serving_peer::{start_serving_peer_rig, ServingPeerRig},
    stub_event_count,
};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    session::{call_header, catalog_header, encode_hello, HelloParams},
};
use serde_json::{json, Value};
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// After writing a body-length declaration and only part of the body, how long
/// the peer reads for a close before writing the rest. Only the under-cap
/// control, which the daemon must not close, waits this out.
const PARTIAL_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// The stub's tool-dispatch event kind, as `two_daemon_e2e.rs` counts it.
const DISPATCH_KIND: &str = "tool_call";
const STUB_RESULT: &str = "serving-stub-answered";
/// §12: "best-effort `bye {code:"fed_protocol_violation", message:<what>}`".
const PROTOCOL_VIOLATION: &str = "fed_protocol_violation";
const DUPLICATE_SESSION: &str = "fed_duplicate_session";
/// How long a redial may keep meeting `fed_duplicate_session` after the
/// previous session's close was observed. See `DuplicateRedial`. Measured:
/// across 10 runs of each conformance file (6 with both files running
/// concurrently, 4 one after the other), no redial met this code at all once
/// the close had been read to EOF, so the maximum observed wait is 0 ms and
/// the bound is the 2 s floor.
const DUPLICATE_REDIAL_BOUND: Duration = Duration::from_secs(2);

/// Peer-side keepalive cadence. The maximum §6 allows keeps the daemon's
/// staleness window far longer than any vector here, so silence between
/// frames never turns into a partition.
const PEER_KEEPALIVE_MS: u64 = 60_000;

fn hello_params(incarnation: &str, features: &[&str]) -> HelloParams {
    HelloParams {
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: PEER_KEEPALIVE_MS,
        incarnation: incarnation.into(),
        ledger_epoch: "conformance-refusals-epoch".into(),
        device_name: "scripted-peer".into(),
        features: features.iter().map(|feature| feature.to_string()).collect(),
        connection_attempt_id: None,
    }
}

async fn rig(expose: Vec<Value>, peer_knobs: Value) -> ServingPeerRig {
    start_serving_peer_rig(
        expose,
        json!({
            "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
            "FAKE_AFT_TOOLCALL_RESULT": STUB_RESULT
        }),
        peer_knobs,
    )
    .await
}

async fn dial(rig: &ServingPeerRig, params: HelloParams) -> ConformancePeer {
    ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        params,
    )
    .await
}

/// Dial, run `exchange_hello`, and consume the daemon's establishment
/// snapshot so later reads start from a quiet session.
async fn dial_established(rig: &ServingPeerRig, params: HelloParams) -> (ConformancePeer, Value) {
    let mut redial = DuplicateRedial::start();
    loop {
        let mut peer = dial(rig, params.clone()).await;
        peer.hello().await;
        match snapshot_or_close(&mut peer, READ_TIMEOUT).await {
            Ok((_, snapshot)) => {
                redial.succeeded();
                return (peer, snapshot);
            }
            Err(code) => redial.retry(&code).await,
        }
    }
}

/// §3.5: "A third concurrent handshake from the same key is refused (close
/// after handshake, `bye {code:"fed_duplicate_session"}`)". Every dial in
/// these tests follows a close the peer has already read to EOF, yet the
/// daemon can keep that session registered for a moment, so a fresh dial may
/// still meet this code. It is redialed only within `DUPLICATE_REDIAL_BOUND`:
/// a daemon that keeps a dead session registered longer than that would
/// refuse a client redialing right after a drop, which is a defect this
/// bound must expose rather than wait out. Any other close is a failure.
struct DuplicateRedial {
    started: Instant,
    refusals: u32,
}

impl DuplicateRedial {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            refusals: 0,
        }
    }

    async fn retry(&mut self, code: &str) {
        assert_eq!(
            code, DUPLICATE_SESSION,
            "session closed during establishment"
        );
        self.refusals += 1;
        assert!(
            self.started.elapsed() < DUPLICATE_REDIAL_BOUND,
            "daemon still refused a redial after an observed close with \
             fed_duplicate_session after {:?} ({} refusals)",
            self.started.elapsed(),
            self.refusals
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// Logs how long the redial took whenever it needed a retry; the
    /// figure behind `DUPLICATE_REDIAL_BOUND` comes from these lines.
    fn succeeded(&self) {
        if self.refusals > 0 {
            eprintln!(
                "duplicate-session redial recovered in {} ms after {} refusals",
                self.started.elapsed().as_millis(),
                self.refusals
            );
        }
    }
}

/// Waits for a snapshot caused by a local provides change. The daemon polls its
/// local catalog on a timer, so this uses the setup budget, not a frame read
/// budget.
async fn next_snapshot(peer: &mut ConformancePeer) -> (u64, Value) {
    snapshot_or_close(peer, SETUP_TIMEOUT)
        .await
        .unwrap_or_else(|code| panic!("expected a catalog snapshot, got bye {code}"))
}

async fn snapshot_or_close(
    peer: &mut ConformancePeer,
    timeout: Duration,
) -> Result<(u64, Value), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "no catalog snapshot arrived");
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::Catalog { generation } = frame.header {
                    return Ok((
                        generation,
                        serde_json::from_slice(&frame.body).expect("snapshot body is JSON"),
                    ));
                }
            }
            ReadOutcome::Bye(code) => return Err(code),
            other => panic!("expected a catalog snapshot, got {other:?}"),
        }
    }
}

/// Read until the daemon closes the stream, so the next dial of this test
/// does not overlap a session that is still open.
async fn observe_closed(peer: &mut ConformancePeer) {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "daemon never closed the session");
        match peer.read(remaining).await {
            ReadOutcome::Eof => return,
            ReadOutcome::Silence => panic!("daemon never closed the session"),
            ReadOutcome::Bye(_) | ReadOutcome::Frame(_) => {}
        }
    }
}

async fn close_session(mut peer: ConformancePeer) {
    peer.bye("fed_shutdown").await;
    observe_closed(&mut peer).await;
}

/// Channel 1: the terminal `call_frame` for `seq`, skipping unrelated frames.
/// Any close, EOF or silence before it is a failure of the caller's vector.
async fn terminal(peer: &mut ConformancePeer, seq: u64) -> (CallFrameKind, Vec<u8>) {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "no terminal for seq {seq}");
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { effect, kind, .. } = frame.header {
                    if effect.seq == seq && kind.is_terminal() {
                        return (kind, frame.body);
                    }
                }
            }
            other => panic!("expected terminal for seq {seq}, got {other:?}"),
        }
    }
}

/// Channel 1: a typed `bye`. EOF and silence fail, as does any terminal
/// `call_frame` read first (the stimulus was answered instead of closed).
async fn typed_close(peer: &mut ConformancePeer) -> String {
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "no typed close arrived");
        match peer.read(remaining).await {
            ReadOutcome::Bye(code) => return code,
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { kind, .. } = &frame.header {
                    assert!(
                        !kind.is_terminal(),
                        "expected a typed close, got a terminal: {:?} {}",
                        frame.header,
                        String::from_utf8_lossy(&frame.body)
                    );
                }
            }
            other => panic!("expected a typed close, got {other:?}"),
        }
    }
}

fn error_code(body: &[u8]) -> String {
    let value: Value = serde_json::from_slice(body).expect("fed error body is JSON");
    value["code"].as_str().expect("error body code").to_string()
}

fn tool_call(name: &str) -> Value {
    json!({ "name": name, "arguments": {} })
}

/// A well-formed r3-shaped exposed `stub_echo` call (`call_header`) that must
/// return the stub result. This is the session-survives predicate.
async fn exposed_call_succeeds(peer: &mut ConformancePeer, seq: u64) {
    peer.call(
        seq,
        "stub",
        None,
        None,
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    let (kind, body) = terminal(peer, seq).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "exposed call on the same session was refused: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        String::from_utf8_lossy(&body).contains(STUB_RESULT),
        "unexpected stub result: {}",
        String::from_utf8_lossy(&body)
    );
}

fn snapshot_tools(snapshot: &Value, module: &str) -> Vec<String> {
    snapshot["modules"]
        .as_array()
        .expect("snapshot modules array")
        .iter()
        .filter(|entry| entry["module_id"] == module)
        .flat_map(|entry| entry["tools"].as_array().cloned().unwrap_or_default())
        .map(|tool| tool["name"].as_str().expect("tool name").to_string())
        .collect()
}

/// §14 2 wire arm — "call to a non-exposed tool on the same module returns
/// `fed_not_exposed`" (§8.3 step 3: "Not allowed → `fed_not_exposed` error
/// frame").
///
/// Channel 1: the `stub_hidden` call answers `fed_not_exposed` and a later
/// exposed call on the same session returns the stub result. Channel 2a: the
/// `tool_call` count is unchanged from the baseline recorded before the
/// stimulus. PROXY ASSUMPTION: "zero loopback frames toward the serving subc"
/// is asserted as no new stub dispatch; a loopback frame that died inside
/// subc before reaching the stub would be invisible to this instrument. The
/// audit-row arm is a separate coverage row (control C10).
///
/// MUTATION: make the serving exposure check in
/// `crates/fed-module/src/forwarder.rs` (`ToolSurface::exposed`) admit every
/// tool name; the `stub_hidden` call then passes the exposure boundary, is no
/// longer answered `fed_not_exposed`, and this test fails on that assertion.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_2_not_exposed() {
    let rig = rig(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        json!({}),
    )
    .await;
    let (mut peer, _) = dial_established(
        &rig,
        hello_params("22222222-2222-4222-8222-222222222222", &[]),
    )
    .await;

    let baseline = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    peer.call(
        1,
        "stub",
        None,
        None,
        None,
        15_000,
        &tool_call("stub_hidden"),
    )
    .await;
    let (kind, body) = terminal(&mut peer, 1).await;
    assert_eq!(kind, CallFrameKind::Error, "stub_hidden was answered");
    assert_eq!(error_code(&body), "fed_not_exposed");
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline,
        "channel 2a: the refused call must not dispatch"
    );

    exposed_call_succeeds(&mut peer, 2).await;
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline + 1,
        "channel 2a: only the exposed call dispatches"
    );
}

/// §14 3 wire arm — "the non-exposed tool never appears" (§7.2: "the
/// snapshot contains **only** surfaces present in the profile's exposure
/// allowlist for that peer").
///
/// Channel 1: the establishment snapshot the peer reads lists `stub_echo`
/// and omits `stub_hidden`, although the stub provides both.
///
/// MUTATION: make `build_snapshot_with_exposure` in
/// `crates/fed-core/src/catalog.rs` keep unexposed tools; the snapshot then
/// lists `stub_hidden` and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_3_snapshot_omits_hidden() {
    let rig = rig(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        json!({}),
    )
    .await;
    let (mut peer, mut snapshot) = dial_established(
        &rig,
        hello_params("33333333-3333-4333-8333-333333333333", &[]),
    )
    .await;
    // The session can establish before the stub registers; §7.1 then sends a
    // fresh full snapshot on the provides change. Score the first snapshot
    // that carries the stub module at all.
    while snapshot_tools(&snapshot, "stub").is_empty() {
        snapshot = next_snapshot(&mut peer).await.1;
    }
    let tools = snapshot_tools(&snapshot, "stub");
    assert!(
        tools.iter().any(|tool| tool == "stub_echo"),
        "exposed tool missing from snapshot: {snapshot}"
    );
    assert!(
        !tools.iter().any(|tool| tool == "stub_hidden"),
        "unexposed tool leaked into snapshot: {snapshot}"
    );
}

/// §14 6 on-wire arm — "an on-wire oversize declaration closes the session
/// as a violation" (§5: "`body_len > negotiated cap` from an authenticated
/// peer is a **protocol violation** (§12)"; §12's code is
/// `fed_protocol_violation`).
///
/// The daemon's receive cap is set to 65 536 bytes by the serving profile and
/// read back from `NegotiatedSession` (control C22) before scoring. Partial
/// write then read: the first plaintext carries the oversize `body_len` and a
/// single body byte, strictly fewer than declared; the peer then reads before
/// writing any further byte. Pass only if that read is a typed close with the
/// quoted code. No byte total is used as an oracle.
///
/// Negative control, same session shape and same construction on a
/// separate session: a declaration under the cap is not closed on the read,
/// and after the rest is written the call is answered by the stub.
///
/// MUTATION: remove the `body_len > max_body` check in
/// `FrameAssembler::feed` (`crates/fed-core/src/frame.rs`); the daemon then
/// waits for the declared body, the read after the first write sees no close,
/// and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_6_onwire_oversize() {
    const CAP: u64 = 65_536;
    // The profile's keepalive cadence is also the daemon's send cadence
    // toward this peer; raising it to the §6 maximum keeps a daemon keepalive
    // from answering the partial-write read in place of the close. Nothing
    // here waits on a catalog update, which polls at that same cadence.
    let rig = rig(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        json!({ "max_body_bytes": CAP, "keepalive_interval_ms": PEER_KEEPALIVE_MS }),
    )
    .await;
    let incarnation = "66666666-6666-4666-8666-666666666666";

    // Negative control: under the cap, fully accepted and answered.
    let (mut peer, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    assert_eq!(
        peer.limits_and_features().0,
        CAP,
        "C22: the daemon must advertise the profile's receive cap"
    );
    let body = serde_json::to_vec(&tool_call("stub_echo")).unwrap();
    assert!((body.len() as u64) < CAP);
    let header = call_header(incarnation, 1, "stub", None, None, None, 15_000);
    let outcome = peer
        .partial_body_until_close(&header, &body[..1], &body[1..], PARTIAL_READ_TIMEOUT)
        .await;
    assert!(
        !matches!(outcome, ReadOutcome::Bye(_) | ReadOutcome::Eof),
        "under-cap declaration was closed: {outcome:?}"
    );
    let (kind, answer) = terminal(&mut peer, 1).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "under-cap call refused: {}",
        String::from_utf8_lossy(&answer)
    );
    close_session(peer).await;

    // Stimulus: declare CAP + 1 bytes, write one, then read.
    let (mut peer, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    assert_eq!(peer.limits_and_features().0, CAP);
    let oversize = vec![b' '; CAP as usize + 1];
    let header = call_header(incarnation, 2, "stub", None, None, None, 15_000);
    match peer
        .partial_body_until_close(&header, &oversize[..1], &oversize[1..], READ_TIMEOUT)
        .await
    {
        ReadOutcome::Bye(code) => assert_eq!(code, PROTOCOL_VIOLATION),
        other => panic!("oversize declaration was not closed typed: {other:?}"),
    }
}

/// §14 8 — "a hello with unknown fields, an unknown feature string, and an
/// unknown frame type is ignored without error; version mismatch closes
/// typed". Split by stimulus:
///
/// - Unknown FEATURE (§6: "Unknown feature strings are ignored"): an extra
///   string in `HelloParams.features` through `exchange_hello`; a later
///   exposed call on that session succeeds.
/// - Unknown hello FIELD (§6: "A receiver MUST ignore a hello field it does
///   not know, including a nested object"): a caller-authored hello (the
///   fed-core `encode_hello` bytes with one extra nested member) on the record
///   path (C1/C21). Hello read rule: the peer parses the daemon's hello
///   itself and no `NegotiatedSession` exists; pass only if a later exposed
///   call on that session returns the stub result.
/// - Version mismatch (§6: "No common version → `bye
///   {code:"fed_version_unsupported"}` + close"): a caller-authored hello
///   advertising only version 99; pass only on that typed bye, never EOF or
///   silence.
/// - Unknown FRAME TYPE (§5: "Unknown **types** are ignored entirely"): a
///   post-handshake stimulus, so `exchange_hello` runs normally, then one
///   frame of an unknown type is written (C21 via the C1 path); pass only if
///   a later distinct exposed call on the same session succeeds.
///
/// MUTATION: make `HelloHeader::negotiate_version`
/// (`crates/fed-core/src/frame.rs`) fall back to version 1 when no version
/// is shared; the daemon then accepts the mismatched hello, the
/// version-mismatch arm reads no typed close, and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_8_cross_version() {
    let rig = rig(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        json!({}),
    )
    .await;
    let incarnation = "88888888-8888-4888-8888-888888888888";

    // Unknown feature string.
    let (mut peer, _) =
        dial_established(&rig, hello_params(incarnation, &["x-future-feature-v9"])).await;
    exposed_call_succeeds(&mut peer, 1).await;
    // Unknown frame type after a normal hello exchange, on the same session.
    peer.send_frame(br#"{"type":"x_future_frame","note":"ignore me"}"#, &[])
        .await;
    exposed_call_succeeds(&mut peer, 2).await;
    close_session(peer).await;

    // Unknown hello field: fed-core's hello bytes plus one nested member.
    let params = hello_params(incarnation, &[]);
    let ordinary = encode_hello(&params, &Default::default());
    assert_eq!(ordinary.first(), Some(&b'{'));
    let mut unknown_field = br#"{"x_future_field":{"nested":{"depth":2}},"#.to_vec();
    unknown_field.extend_from_slice(&ordinary[1..]);
    let mut redial = DuplicateRedial::start();
    let mut peer = loop {
        let mut peer = dial(&rig, params.clone()).await;
        let hello =
            ConformancePeer::hello_frame(peer.raw_hello(&unknown_field, READ_TIMEOUT).await);
        assert!(hello.versions.contains(&1), "daemon hello: {hello:?}");
        match snapshot_or_close(&mut peer, READ_TIMEOUT).await {
            Ok(_) => {
                redial.succeeded();
                break peer;
            }
            Err(code) => redial.retry(&code).await,
        }
    };
    exposed_call_succeeds(&mut peer, 3).await;
    close_session(peer).await;

    // Version mismatch: the same hello bytes advertising only version 99.
    let ordinary_text = String::from_utf8(ordinary.clone()).unwrap();
    assert!(
        ordinary_text.contains(r#""versions":[1]"#),
        "{ordinary_text}"
    );
    let mismatched = ordinary_text.replace(r#""versions":[1]"#, r#""versions":[99]"#);
    let mut redial = DuplicateRedial::start();
    let code = loop {
        let mut peer = dial(&rig, params.clone()).await;
        let code = match peer.raw_hello(mismatched.as_bytes(), READ_TIMEOUT).await {
            ReadOutcome::Bye(code) => code,
            ReadOutcome::Frame(frame) if matches!(frame.header, FedHeader::Hello(_)) => {
                typed_close(&mut peer).await
            }
            other => panic!("version mismatch was not closed typed: {other:?}"),
        };
        if code != DUPLICATE_SESSION {
            redial.succeeded();
            break code;
        }
        redial.retry(&code).await;
    };
    assert_eq!(code, "fed_version_unsupported");
}

/// Deep nesting stimulus: 200 nested arrays, over §5.0's "nesting depth ≤
/// 128".
fn deep_array() -> String {
    format!("{}{}", "[".repeat(200), "]".repeat(200))
}

/// Shallow counterpart used by the valid-input negative controls.
fn shallow_array() -> String {
    format!("{}{}", "[".repeat(4), "]".repeat(4))
}

/// Header fuzz: prefix one member onto fed-core's own call header bytes.
fn header_with_prefix(prefix: &str, header: &[u8]) -> Vec<u8> {
    assert_eq!(header.first(), Some(&b'{'));
    let mut out = format!("{{{prefix},").into_bytes();
    out.extend_from_slice(&header[1..]);
    out
}

/// §14 13 — "with the serving module stopped, a call returns
/// `fed_target_unavailable` and the wire carries no local path/config
/// detail; fuzz: duplicate JSON keys, non-finite numbers, and 200-deep
/// nesting in headers/catalog/call bodies are rejected per §5.0".
///
/// Stopped/absent-module arm: a well-formed `call_header` toward a synthetic
/// `expose` entry for module `ghost`, which is configured nowhere, answers
/// `fed_target_unavailable` (§8.5: "`fed_target_unavailable` (loopback route
/// died / module down / pre-dispatch failure)"), and the error frame's bytes
/// contain none of the rig path, the stub program path, or the daemon's
/// `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR`.
///
/// Strict-JSON fuzz, mapped per §5.0: "A document failing any of these is a
/// protocol violation for headers/catalogs, `fed_bad_call` for call bodies."
/// §5.0 therefore distinguishes the mechanism: headers and catalog bodies
/// must close typed with §12's `fed_protocol_violation` (a per-frame
/// refusal fails), call bodies must answer `fed_bad_call` with the session
/// surviving (a close fails). Non-finite numbers are written as `1e999`,
/// the only way to spell an infinite number in JSON text. Every fuzz input
/// travels on the C1 path with fed-core framing (`encode_frame` via
/// `send_frame`), and each carries a valid-input negative control on the
/// same path — the same document shape without the defect — which is
/// accepted, so the refusal comes from callosum's parser and not from
/// decryption.
///
/// MUTATION: disable the duplicate-member rejection in fed-core's strict
/// JSON parser (`crates/fed-core/src/strict_json.rs`, `visit_map`); the
/// duplicate-key call body is then answered instead of refused
/// `fed_bad_call` and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14_13_sanitized_and_strict_json() {
    let rig = rig(
        vec![
            json!({"module": "stub", "tool": "stub_echo"}),
            json!({"module": "ghost", "tool": "ghost_tool"}),
        ],
        json!({}),
    )
    .await;
    let incarnation = "13131313-1313-4313-8313-131313131313";
    let mut seq = 0u64;
    let mut next_seq = || {
        seq += 1;
        seq
    };

    // Absent module + sanitized error + call-body fuzz share one session:
    // none of these may close it.
    let (mut peer, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    let ghost = next_seq();
    peer.call(
        ghost,
        "ghost",
        None,
        None,
        None,
        15_000,
        &tool_call("ghost_tool"),
    )
    .await;
    let (kind, body) = terminal(&mut peer, ghost).await;
    assert_eq!(kind, CallFrameKind::Error);
    assert_eq!(error_code(&body), "fed_target_unavailable");
    let daemon = rig.daemon.as_ref().unwrap();
    let stub_program = rig.daemon_config["modules"]["stub"]["program"]
        .as_str()
        .unwrap()
        .to_string();
    let wire = String::from_utf8_lossy(&body).to_string();
    for (label, detail) in [
        ("rig path", daemon.rig.display().to_string()),
        ("stub program path", stub_program),
        (
            "XDG_CONFIG_HOME",
            daemon.rig.join("config").display().to_string(),
        ),
        (
            "XDG_DATA_HOME",
            daemon.rig.join("data").display().to_string(),
        ),
        (
            "XDG_RUNTIME_DIR",
            daemon.rig.join("runtime").display().to_string(),
        ),
    ] {
        assert!(
            !wire.contains(&detail),
            "error frame leaks the {label} ({detail}): {wire}"
        );
    }

    let baseline = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    for (class, valid, fuzzed) in [
        (
            "duplicate keys",
            r#"{"name":"stub_echo","arguments":{}}"#.to_string(),
            r#"{"name":"stub_echo","name":"stub_echo","arguments":{}}"#.to_string(),
        ),
        (
            "non-finite number",
            r#"{"name":"stub_echo","arguments":{"n":1e3}}"#.to_string(),
            r#"{"name":"stub_echo","arguments":{"n":1e999}}"#.to_string(),
        ),
        (
            "200-deep nesting",
            format!(
                r#"{{"name":"stub_echo","arguments":{{"deep":{}}}}}"#,
                shallow_array()
            ),
            format!(
                r#"{{"name":"stub_echo","arguments":{{"deep":{}}}}}"#,
                deep_array()
            ),
        ),
    ] {
        let control = next_seq();
        let header = call_header(incarnation, control, "stub", None, None, None, 15_000);
        peer.send_frame(&header, valid.as_bytes()).await;
        let (kind, body) = terminal(&mut peer, control).await;
        assert_eq!(
            kind,
            CallFrameKind::Response,
            "call body {class}: valid control refused: {}",
            String::from_utf8_lossy(&body)
        );

        let stimulus = next_seq();
        let dispatched = stub_event_count(&rig.stub_events, DISPATCH_KIND);
        let header = call_header(incarnation, stimulus, "stub", None, None, None, 15_000);
        peer.send_frame(&header, fuzzed.as_bytes()).await;
        let (kind, body) = terminal(&mut peer, stimulus).await;
        assert_eq!(kind, CallFrameKind::Error, "call body {class} was answered");
        assert_eq!(error_code(&body), "fed_bad_call", "call body {class}");
        assert_eq!(
            stub_event_count(&rig.stub_events, DISPATCH_KIND),
            dispatched,
            "channel 2a: call body {class} must not dispatch"
        );
    }
    exposed_call_succeeds(&mut peer, next_seq()).await;
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline + 4,
        "channel 2a: only the three controls and the survival call dispatch"
    );
    close_session(peer).await;

    // Header fuzz: each defect closes its session, so each gets a fresh one.
    for (class, valid_member, fuzzed_member) in [
        (
            "duplicate keys",
            r#""x_extra":"call""#.to_string(),
            r#""type":"call""#.to_string(),
        ),
        (
            "non-finite number",
            r#""x_extra":1e3"#.to_string(),
            r#""x_extra":1e999"#.to_string(),
        ),
        (
            "200-deep nesting",
            format!(r#""x_extra":{}"#, shallow_array()),
            format!(r#""x_extra":{}"#, deep_array()),
        ),
    ] {
        let (mut peer, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
        let body = serde_json::to_vec(&tool_call("stub_echo")).unwrap();
        let control = next_seq();
        let header = call_header(incarnation, control, "stub", None, None, None, 15_000);
        peer.send_frame(&header_with_prefix(&valid_member, &header), &body)
            .await;
        let (kind, answer) = terminal(&mut peer, control).await;
        assert_eq!(
            kind,
            CallFrameKind::Response,
            "header {class}: valid control refused: {}",
            String::from_utf8_lossy(&answer)
        );
        let stimulus = next_seq();
        let header = call_header(incarnation, stimulus, "stub", None, None, None, 15_000);
        peer.send_frame(&header_with_prefix(&fuzzed_member, &header), &body)
            .await;
        assert_eq!(
            typed_close(&mut peer).await,
            PROTOCOL_VIOLATION,
            "header {class}"
        );
        observe_closed(&mut peer).await;
    }

    // Catalog-body fuzz (C21: `catalog_header` plus a test-authored body).
    let mut generation = 0u64;
    for (class, valid, fuzzed) in [
        (
            "duplicate keys",
            r#"{"modules":[],"x_extra":[]}"#.to_string(),
            r#"{"modules":[],"modules":[]}"#.to_string(),
        ),
        (
            "non-finite number",
            r#"{"modules":[],"x_extra":1e3}"#.to_string(),
            r#"{"modules":[],"x_extra":1e999}"#.to_string(),
        ),
        (
            "200-deep nesting",
            format!(r#"{{"modules":[],"x_extra":{}}}"#, shallow_array()),
            format!(r#"{{"modules":[],"x_extra":{}}}"#, deep_array()),
        ),
    ] {
        let (mut peer, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
        generation += 1;
        peer.send_frame(&catalog_header(generation), valid.as_bytes())
            .await;
        exposed_call_succeeds(&mut peer, next_seq()).await;
        generation += 1;
        peer.send_frame(&catalog_header(generation), fuzzed.as_bytes())
            .await;
        assert_eq!(
            typed_close(&mut peer).await,
            PROTOCOL_VIOLATION,
            "catalog body {class}"
        );
        observe_closed(&mut peer).await;
    }
}
