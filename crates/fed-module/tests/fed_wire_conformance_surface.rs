#![forbid(unsafe_code)]
//! Serving-side surface and catalog vectors of `docs/fed-wire.md` §14b
//! (items 1 and 2) and §14c (items 16, 17 and 18), driven by the dial-only
//! scripted peer against one real daemon. Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_surface -- --ignored --nocapture`
//!
//! Every assertion names its evidence channel: channel 1 is what the peer
//! reads on the wire, channel 2a is the stub's `tool_call` event journal.

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::time::Duration;

use common::{
    catalog_modules, connect_consumer,
    serving_peer::{start_serving_peer_rig, ServingPeerRig},
    stub_event_count,
};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, CallSurface, FedHeader},
    session::{catalog_header, HelloParams},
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
/// §5 / §7.2 Class A: the catalog body cap is `min(negotiated, 1_048_576)`.
const CATALOG_BODY_CAP: usize = 1_048_576;
/// Largest frame body, in bytes, the daemon accepts from this peer: the §6
/// default, which the serving profile keeps unless it sets `max_body_bytes`.
const DEFAULT_BODY_CAP: u64 = 16 * 1024 * 1024;

/// Peer-side keepalive cadence. The §6 maximum keeps the daemon's staleness
/// window for this peer far longer than any vector here.
const PEER_KEEPALIVE_MS: u64 = 60_000;

fn hello_params(incarnation: &str, features: &[&str]) -> HelloParams {
    HelloParams {
        max_body_bytes: DEFAULT_BODY_CAP,
        max_in_flight: 64,
        keepalive_interval_ms: PEER_KEEPALIVE_MS,
        incarnation: incarnation.into(),
        ledger_epoch: "conformance-surface-epoch".into(),
        device_name: "scripted-peer".into(),
        features: features.iter().map(|feature| feature.to_string()).collect(),
        connection_attempt_id: None,
    }
}

async fn rig_with_tools(tools: &str, expose: Vec<Value>, peer_knobs: Value) -> ServingPeerRig {
    start_serving_peer_rig(
        expose,
        json!({
            "FAKE_AFT_TOOLS": tools,
            "FAKE_AFT_TOOLCALL_RESULT": STUB_RESULT
        }),
        peer_knobs,
    )
    .await
}

async fn rig(expose: Vec<Value>, peer_knobs: Value) -> ServingPeerRig {
    rig_with_tools("stub_echo,stub_hidden", expose, peer_knobs).await
}

fn expose_echo() -> Vec<Value> {
    vec![json!({"module": "stub", "tool": "stub_echo"})]
}

async fn dial(rig: &ServingPeerRig, params: HelloParams) -> ConformancePeer {
    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        params,
    )
    .await;
    peer.hello().await;
    peer
}

/// Dial, run `exchange_hello`, and consume the daemon's establishment
/// snapshot so later reads start from a quiet session.
async fn dial_established(
    rig: &ServingPeerRig,
    params: HelloParams,
) -> (ConformancePeer, u64, Value) {
    let mut redial = DuplicateRedial::start();
    loop {
        let mut peer = dial(rig, params.clone()).await;
        match snapshot_or_close(&mut peer, READ_TIMEOUT).await {
            Ok((generation, snapshot)) => {
                redial.succeeded();
                return (peer, generation, snapshot);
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

/// Channel 1: a typed `bye`. EOF and silence fail, as does a terminal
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

async fn expect_response(peer: &mut ConformancePeer, seq: u64, what: &str) -> Vec<u8> {
    let (kind, body) = terminal(peer, seq).await;
    assert_eq!(
        kind,
        CallFrameKind::Response,
        "{what}: refused: {}",
        String::from_utf8_lossy(&body)
    );
    body
}

async fn expect_error(peer: &mut ConformancePeer, seq: u64, what: &str) -> String {
    let (kind, body) = terminal(peer, seq).await;
    assert_eq!(
        kind,
        CallFrameKind::Error,
        "{what}: answered: {}",
        String::from_utf8_lossy(&body)
    );
    error_code(&body)
}

/// A well-formed exposed `stub_echo` call that must return the stub result:
/// the session-survives predicate, and the §14c 16 acceptance predicate.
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
    let body = expect_response(peer, seq, "exposed call on the same session").await;
    assert!(
        String::from_utf8_lossy(&body).contains(STUB_RESULT),
        "unexpected stub result: {}",
        String::from_utf8_lossy(&body)
    );
}

/// §14b 2 — "an r3-shaped call (no `surface`, no `mutating`) executes as a
/// tool call on an r4 serving side over a non-effects-v1 session; unknown
/// `surface` value → `fed_bad_call`, session survives; a call missing
/// `mutating` on an effects-v1 session is a protocol violation." Three arms,
/// each with its own control:
///
/// - r3 shape (§8.1: "an r4 SERVING side treats an absent `surface` as
///   `"tool"`"): over a session without `effects-v1`, a call with neither
///   field returns the stub result and dispatches once on channel 2a. Its
///   control is the channel-2a baseline recorded before the call.
/// - Unknown surface (§8.1: "a value outside the known set is refused with
///   `fed_bad_call`"; §11: "never a deserialization failure, never a session
///   close"): `call_header` with `CallSurface::Unknown`, which fed-core's
///   builder can express, answers `fed_bad_call` with no dispatch, and a
///   later exposed call on the same session succeeds. Negative control: the
///   same header with `surface:"tool"` is answered.
/// - Missing `mutating` (§8.1: "On an `effects-v1` session, `mutating` is
///   REQUIRED on every call"; §12 names the code `fed_protocol_violation`):
///   the session's negotiated features are first asserted from
///   `NegotiatedSession` (C22) to contain `effects-v1` on both sides; a call
///   omitting `mutating` then closes typed. Negative control: the same call
///   with `mutating:false` on that session is answered.
///
/// MUTATION: in `crates/fed-module/src/runtime.rs`, make the serving call
/// path accept a missing `mutating` on an `effects-v1` session as `false`;
/// the missing-`mutating` arm then gets an answer instead of a typed close
/// and this test fails. The unknown-surface arm has its own break: have the
/// `CallSurface::Unknown` refusal in `crates/fed-module/src/forwarder.rs`
/// answer `fed_internal` instead of `fed_bad_call`, and this test fails on
/// that code.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14b_2_r3_compat() {
    let rig = rig(expose_echo(), json!({})).await;
    let incarnation = "b2b2b2b2-b2b2-42b2-82b2-b2b2b2b2b2b2";

    // r3-shape arm over a non-effects session.
    let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    assert!(
        !peer.ours.features.iter().any(|f| f == "effects-v1"),
        "the r3 arm needs a session without effects-v1"
    );
    let baseline = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    exposed_call_succeeds(&mut peer, 1).await;
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline + 1,
        "channel 2a: the r3-shaped call dispatches exactly once as a tool call"
    );

    // Unknown-surface arm on the same session.
    peer.call(
        2,
        "stub",
        Some(&CallSurface::Tool),
        None,
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    expect_response(&mut peer, 2, "valid surface control").await;
    let dispatched = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    peer.call(
        3,
        "stub",
        Some(&CallSurface::Unknown("x_future_surface".into())),
        None,
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    assert_eq!(
        expect_error(&mut peer, 3, "unknown surface").await,
        "fed_bad_call"
    );
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        dispatched,
        "channel 2a: the unknown-surface call must not dispatch"
    );
    exposed_call_succeeds(&mut peer, 4).await;
    close_session(peer).await;

    // Missing-`mutating` arm over an effects-v1 session.
    let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, &["effects-v1"])).await;
    assert!(
        peer.negotiated.as_ref().unwrap().peer_supports_effects()
            && peer.ours.features.iter().any(|f| f == "effects-v1"),
        "C22: effects-v1 must be negotiated before the missing-mutating stimulus: {:?}",
        peer.limits_and_features().2
    );
    peer.call(
        5,
        "stub",
        Some(&CallSurface::Tool),
        Some(false),
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    expect_response(&mut peer, 5, "mutating:false control").await;
    peer.call(
        6,
        "stub",
        Some(&CallSurface::Tool),
        None,
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    assert_eq!(typed_close(&mut peer).await, PROTOCOL_VIOLATION);
}

/// §14b 1 — "a management call (`surface:"management"`, body
/// `{method,params}`) routes to the ManagementSurface and is exposure-checked
/// on the `operation` axis; a tool call never matches an operation exposure
/// and vice versa". §8.3: "a string exposed as a tool name never admits a
/// management method, and vice versa — the axes are disjoint by
/// construction"; "Not allowed → `fed_not_exposed`".
///
/// Rig: the tool stub (`stub`, exposing tool `stub_echo`) plus a second
/// instance of the same stub binary in its `management_surface` role
/// (`mgmt`, which advertises `usage.get`, `memory.list` and `bus.publish`),
/// with operation exposure `{module:"mgmt", operation:"usage.get"}` (C8).
/// The second module is added by respawning the same rig with
/// `start_daemon_in`. Before any management call the test asserts from
/// `NegotiatedSession` (C22) that the daemon advertised `mgmt-v1` (C12) and
/// that the peer did too.
///
/// Channel 1 arms: the exposed operation routes and is answered; an
/// unexposed operation of the same module answers `fed_not_exposed`; the
/// cross-axis name confusion — method `stub_echo` on `stub`, a name exposed
/// only as a tool — answers `fed_not_exposed` while a tool call of that same
/// name still dispatches (channel 2a +1); and a tool call named `usage.get`
/// toward `mgmt`, a name exposed only as an operation, answers
/// `fed_not_exposed`. A final exposed call shows the session survived.
///
/// MUTATION: make the serving management exposure check in
/// `crates/fed-module/src/forwarder.rs` (`ManagementSurface::exposed`)
/// also accept a name exposed on the tool axis; the cross-axis management
/// call then passes the exposure boundary, is no longer answered
/// `fed_not_exposed`, and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14b_1_surface_discrimination() {
    let mut rig = rig(
        vec![
            json!({"module": "stub", "tool": "stub_echo"}),
            json!({"module": "mgmt", "operation": "usage.get"}),
        ],
        json!({}),
    )
    .await;
    let stub_program = rig.daemon_config["modules"]["stub"]["program"].clone();
    rig.daemon_config["modules"]["mgmt"] = json!({
        "program": stub_program,
        "env": {
            "FAKE_AFT_MODULE_ID": "mgmt",
            "FAKE_AFT_ROLE": "management_surface",
            "FAKE_AFT_EVENTS_PATH": rig.stub_events.with_file_name("mgmt-events.jsonl"),
        }
    });
    rig.respawn().await;
    let incarnation = "b1b1b1b1-b1b1-41b1-81b1-b1b1b1b1b1b1";
    let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, &["mgmt-v1"])).await;
    assert!(
        peer.negotiated.as_ref().unwrap().peer_supports_mgmt()
            && peer.ours.features.iter().any(|f| f == "mgmt-v1"),
        "C12/C22: mgmt-v1 must be negotiated before scoring: {:?}",
        peer.limits_and_features().2
    );
    let management = CallSurface::Management;
    let method = |name: &str| json!({ "method": name, "params": {} });

    // The exposed operation routes to the ManagementSurface. The management
    // module may still be registering right after the respawn, which the
    // serving side reports as `fed_target_unavailable`; poll that bounded.
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut seq = 0u64;
    loop {
        seq += 1;
        peer.call(
            seq,
            "mgmt",
            Some(&management),
            None,
            None,
            15_000,
            &method("usage.get"),
        )
        .await;
        let (kind, body) = terminal(&mut peer, seq).await;
        if kind == CallFrameKind::Response {
            break;
        }
        let code = error_code(&body);
        assert!(
            code == "fed_target_unavailable" && Instant::now() < deadline,
            "exposed management operation refused: {}",
            String::from_utf8_lossy(&body)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    seq += 1;
    peer.call(
        seq,
        "mgmt",
        Some(&management),
        None,
        None,
        15_000,
        &method("memory.list"),
    )
    .await;
    assert_eq!(
        expect_error(&mut peer, seq, "unexposed operation").await,
        "fed_not_exposed"
    );

    // Cross-axis: `stub_echo` is exposed only as a tool.
    let baseline = stub_event_count(&rig.stub_events, DISPATCH_KIND);
    seq += 1;
    peer.call(
        seq,
        "stub",
        Some(&management),
        None,
        None,
        15_000,
        &method("stub_echo"),
    )
    .await;
    assert_eq!(
        expect_error(&mut peer, seq, "tool name used as a management method").await,
        "fed_not_exposed"
    );
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline,
        "channel 2a: the refused management call must not dispatch"
    );
    seq += 1;
    peer.call(
        seq,
        "stub",
        Some(&CallSurface::Tool),
        None,
        None,
        15_000,
        &tool_call("stub_echo"),
    )
    .await;
    expect_response(&mut peer, seq, "tool call of the same name").await;
    assert_eq!(
        stub_event_count(&rig.stub_events, DISPATCH_KIND),
        baseline + 1,
        "channel 2a: the tool call of the same name dispatches"
    );

    // Reverse direction: `usage.get` is exposed only as an operation.
    seq += 1;
    peer.call(
        seq,
        "mgmt",
        Some(&CallSurface::Tool),
        None,
        None,
        15_000,
        &tool_call("usage.get"),
    )
    .await;
    assert_eq!(
        expect_error(&mut peer, seq, "operation name used as a tool").await,
        "fed_not_exposed"
    );

    exposed_call_succeeds(&mut peer, seq + 1).await;
}

/// Tools across every module of a snapshot, for compact failure messages.
fn snapshot_tool_count(snapshot: &Value) -> usize {
    snapshot["modules"]
        .as_array()
        .map(|modules| {
            modules
                .iter()
                .map(|module| module["tools"].as_array().map_or(0, Vec::len))
                .sum()
        })
        .unwrap_or(0)
}

fn catalog_tool(name: &str) -> Value {
    json!({ "name": name, "execution_mode": "pure", "schema": { "type": "object" } })
}

fn tool_module(id: &str, tools: Vec<Value>) -> Value {
    json!({
        "module_id": id,
        "module_version": "1.0.0",
        "concurrency": "serial",
        "tools": tools,
    })
}

fn management_module(id: &str, operations: Vec<Value>) -> Value {
    json!({
        "module_id": id,
        "module_version": "1.0.0",
        "management": {
            "operations": operations,
            "config_schema": { "type": "object" },
        },
    })
}

fn modules_snapshot(count: usize, invalid: bool) -> Value {
    let mut modules: Vec<Value> = (0..count)
        .map(|i| tool_module(&format!("peer_mod_{i:03}"), vec![catalog_tool("t")]))
        .collect();
    if invalid {
        // §7.1: module ids "MUST be 1–128 bytes of printable ASCII excluding
        // `:` and whitespace; entries failing this are dropped".
        modules.push(tool_module("peer:bad", vec![catalog_tool("t")]));
    }
    json!({ "modules": modules })
}

fn tools_snapshot(count: usize, invalid: bool) -> Value {
    let mut tools: Vec<Value> = (0..count)
        .map(|i| catalog_tool(&format!("peer_tool_{i:03}")))
        .collect();
    if invalid {
        // §7.1: a tool whose name contains whitespace is dropped.
        tools.push(catalog_tool("peer tool bad"));
    }
    json!({ "modules": [tool_module("peer_tools", tools)] })
}

fn ops_snapshot(count: usize, invalid: bool) -> Value {
    let mut operations: Vec<Value> = (0..count)
        .map(|i| json!({ "name": format!("peer.op_{i:03}"), "kind": "query" }))
        .collect();
    if invalid {
        // §7.1: "unknown operation `kind` → drop the OPERATION".
        operations.push(json!({ "name": "peer.op_future", "kind": "x_future_kind" }));
    }
    json!({ "modules": [management_module("peer_ops", operations)] })
}

/// §14c 16 — "64 surviving modules / 256 surviving tools / 256 surviving ops
/// pass; N+1 in any dimension is whole-snapshot-rejected ... Survivor
/// counting: a snapshot over the raw count but under the cap after
/// drop-filtering passes." §7.2 Class A: "≤ **64** surviving modules per
/// peer; ≤ **256** surviving tools per module; ≤ **256** surviving
/// operations per module"; "A received violation is a §12 protocol
/// violation", whose code §12 names `fed_protocol_violation`. Survivor
/// counting follows §7.2 ("Caps count SURVIVORS (entries that pass the
/// drop-filter above)") with the drop rules quoted from §7.1 on each builder.
///
/// The daemon's own exposure stays at `stub_echo`. Each dimension runs on its
/// own session, all stimuli being peer-SENT snapshots (C21 `catalog_header`
/// with test-built JSON bodies): the at-cap snapshot, then the drop-filter
/// snapshot (cap + 1 raw entries, one of which the filter drops), then the
/// N+1 snapshot, which must close typed. The ops dimension first asserts
/// from `NegotiatedSession` (C22) that `mgmt-v1` was negotiated (C12).
///
/// NON-REFUSAL PROXY: the at-cap and drop-filter acceptance predicate is "no
/// bye, AND a later exposed call on the same session returns the stub
/// result". A snapshot the daemon silently discarded is indistinguishable on
/// channel 1 from one it installed; installation on channel 4 (C20) is not
/// asserted because C20 is not established for this one-daemon rig.
///
/// MUTATION: lower `CLASS_A_MODULES_PER_PEER` in
/// `crates/fed-module/src/reexport.rs` from 64 to 63; the at-cap module
/// snapshot is then refused and this test fails. The other dimensions have
/// their own breaks: `CLASS_A_TOOLS_PER_MODULE` 256 to 255 refuses the
/// at-cap tool snapshot, and `CLASS_A_OPERATIONS_PER_MODULE` 256 to 257
/// admits the N+1 operations snapshot; each fails this test.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_16_catalog_class_a() {
    let rig = rig(expose_echo(), json!({})).await;
    let incarnation = "c16c16c1-6c16-4c16-8c16-c16c16c16c16";
    let mut generation = 0u64;
    let mut seq = 0u64;

    type Build = fn(usize, bool) -> Value;
    let dimensions: [(&str, usize, Build, &[&str]); 3] = [
        ("modules", 64, modules_snapshot, &[]),
        ("tools", 256, tools_snapshot, &[]),
        ("operations", 256, ops_snapshot, &["mgmt-v1"]),
    ];
    for (dimension, cap, build, features) in dimensions {
        let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, features)).await;
        if dimension == "operations" {
            assert!(
                peer.negotiated.as_ref().unwrap().peer_supports_mgmt()
                    && peer.ours.features.iter().any(|f| f == "mgmt-v1"),
                "C12/C22: mgmt-v1 must be negotiated before the ops arm: {:?}",
                peer.limits_and_features().2
            );
        }
        for (arm, snapshot) in [
            ("at cap", build(cap, false)),
            (
                "over raw count, under cap after drop-filter",
                build(cap, true),
            ),
        ] {
            let body = serde_json::to_vec(&snapshot).unwrap();
            assert!(body.len() < CATALOG_BODY_CAP, "{dimension} {arm}: body cap");
            generation += 1;
            peer.send_frame(&catalog_header(generation), &body).await;
            seq += 1;
            // Acceptance means the daemon did not close the session: a later
            // exposed call on it still returns the stub result. This cannot
            // tell an installed snapshot from a silently discarded one.
            exposed_call_succeeds(&mut peer, seq).await;
        }
        let body = serde_json::to_vec(&build(cap + 1, false)).unwrap();
        assert!(body.len() < CATALOG_BODY_CAP, "{dimension} N+1: body cap");
        generation += 1;
        peer.send_frame(&catalog_header(generation), &body).await;
        assert_eq!(
            typed_close(&mut peer).await,
            PROTOCOL_VIOLATION,
            "{dimension}: N+1 snapshot"
        );
        observe_closed(&mut peer).await;
    }
}

/// §14c 17 — "a `catalog` frame declaring body_len = 1 MiB + 1 (or over a
/// smaller negotiated cap) is rejected at assembly BEFORE body buffering; a
/// 2 MiB catalog under a 16 MiB negotiated cap is a §12 violation on an r6
/// receiver." §5: "after parsing a `catalog` header and before allocating or
/// buffering its body, the effective cap is `min(negotiated max_body_bytes,
/// 1_048_576)` ... a `catalog` frame declaring more is the same §12
/// violation"; §12 names the code `fed_protocol_violation`.
///
/// Both arms use the §14 6 partial-write-then-read sequence. Each session
/// first asserts from `NegotiatedSession` (C22) that the daemon's receive
/// cap is 16 MiB, so the catalog-specific cap is the binding one. The first
/// plaintext carries the `catalog` header, the declared `body_len` and a
/// single body byte; the peer reads before writing more; pass only if that
/// read is the typed close.
///
/// - Declared over cap: `body_len` 1 MiB + 1. Negative control on its own
///   session: the same construction declaring a small valid catalog body is
///   not closed on the read, and after the rest is written a later exposed
///   call succeeds.
/// - §12 case: `body_len` 2 MiB, under the 16 MiB negotiated cap but over
///   the catalog cap, so the daemon must close on the header. Writing the
///   whole body first is not possible: the daemon has already closed, and
///   the rest of the write fails with `BrokenPipe`. Negative control, earlier
///   on the same session: a small catalog body is accepted (no close, and a
///   later exposed call succeeds).
///
/// MUTATION: remove the catalog-specific `min(cap, 1 MiB)` body cap from
/// fed-core's frame assembly (`crates/fed-core/src/frame.rs`); the 1 MiB + 1
/// declaration is then buffered instead of closed and this test fails. With
/// the 1 MiB + 1 arm removed, the same break also turns the 2 MiB arm red.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_17_catalog_body_cap() {
    // The profile's keepalive cadence is also the daemon's send cadence toward
    // this peer; the §6 maximum keeps a daemon keepalive from answering the
    // partial-write read in place of the close.
    let rig = rig(
        expose_echo(),
        json!({ "keepalive_interval_ms": PEER_KEEPALIVE_MS }),
    )
    .await;
    let incarnation = "c17c17c1-7c17-4c17-8c17-c17c17c17c17";
    let small = serde_json::to_vec(&json!({ "modules": [] })).unwrap();

    // Declared-over-cap negative control.
    let (mut peer, generation, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    assert_eq!(peer.limits_and_features().0, DEFAULT_BODY_CAP, "C22 cap");
    let outcome = peer
        .partial_body_until_close(
            &catalog_header(generation + 1),
            &small[..1],
            &small[1..],
            PARTIAL_READ_TIMEOUT,
        )
        .await;
    assert!(
        !matches!(outcome, ReadOutcome::Bye(_) | ReadOutcome::Eof),
        "under-cap catalog declaration was closed: {outcome:?}"
    );
    exposed_call_succeeds(&mut peer, 1).await;
    close_session(peer).await;

    // Declared-over-cap stimulus: 1 MiB + 1, one byte written, then read.
    let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    assert_eq!(peer.limits_and_features().0, DEFAULT_BODY_CAP, "C22 cap");
    let oversize = vec![b' '; CATALOG_BODY_CAP + 1];
    match peer
        .partial_body_until_close(
            &catalog_header(generation + 2),
            &oversize[..1],
            &oversize[1..],
            READ_TIMEOUT,
        )
        .await
    {
        ReadOutcome::Bye(code) => assert_eq!(code, PROTOCOL_VIOLATION),
        other => panic!("1 MiB + 1 catalog declaration was not closed typed: {other:?}"),
    }
    observe_closed(&mut peer).await;

    // §12 case: a 2 MiB catalog declared under the 16 MiB negotiated cap.
    let (mut peer, _, _) = dial_established(&rig, hello_params(incarnation, &[])).await;
    let (cap, _, _) = peer.limits_and_features();
    assert!(
        cap >= 2 * CATALOG_BODY_CAP as u64,
        "C22: negotiated cap {cap} must admit the 2 MiB declaration"
    );
    // Negative control on this session: a small catalog is accepted.
    peer.send_frame(&catalog_header(generation + 3), &small)
        .await;
    exposed_call_succeeds(&mut peer, 2).await;
    let two_mib = vec![b' '; 2 * CATALOG_BODY_CAP];
    match peer
        .partial_body_until_close(
            &catalog_header(generation + 4),
            &two_mib[..1],
            &two_mib[1..],
            READ_TIMEOUT,
        )
        .await
    {
        ReadOutcome::Bye(code) => assert_eq!(code, PROTOCOL_VIOLATION),
        other => panic!("2 MiB catalog declaration was not closed typed: {other:?}"),
    }
}

/// §14c 18 — "a sender whose exposure exceeds a Class-A cap emits a
/// fresh-generation EMPTY snapshot (withdrawing exposure) plus a local health
/// reason — never the over-cap snapshot, never silence that leaves a stale
/// snapshot live." §7.2: "On entering the over-cap state (and on each
/// session establishment while it persists) it sends a fresh-generation
/// EMPTY snapshot instead"; §7.1: `generation` is "monotonically increasing
/// per **incarnation** ... persisted in the managed store".
///
/// C11 (sender-side inflation from `FAKE_AFT_TOOLS` and profile `expose`
/// alone): the stub provides `stub_echo` plus 256 more tools, 257 in one
/// module, one over §7.2's "≤ **256** surviving tools per module". Procedure:
/// with only `stub_echo` exposed, read the first snapshot listing it and
/// record its generation G1; kill the daemon and observe its exit, rewrite
/// the profile in place to expose all 257 tools, and respawn with
/// `start_daemon_in` on the same rig, data home and device key; wait until
/// the respawned daemon's own catalog lists all 257 stub tools (a readiness
/// poll, so the empty snapshot cannot come from a stub that has not
/// registered yet); redial with the same static key. Channel 1: the first
/// snapshot is EMPTY (no modules, so no tools or operations) with G2 > G1
/// (C23), and no snapshot listing any module follows within five daemon
/// catalog-poll intervals. The local health reason is out of scope.
///
/// MUTATION: in the serving snapshot builder in
/// `crates/fed-module/src/runtime.rs`, discard the `validate_class_a` result
/// for the outbound snapshot so it is never suppressed; the redialed session
/// then reads a 257-tool snapshot and this test fails.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_14c_18_sender_suppression() {
    let mut tools = vec!["stub_echo".to_string()];
    tools.extend((0..256).map(|i| format!("stub_extra_{i:03}")));
    assert_eq!(tools.len(), 257);
    let mut rig = rig_with_tools(&tools.join(","), expose_echo(), json!({})).await;
    let incarnation = "c18c18c1-8c18-4c18-8c18-c18c18c18c18";

    let (mut peer, mut g1, mut snapshot) =
        dial_established(&rig, hello_params(incarnation, &[])).await;
    // The session can establish before the stub registers; §7.1 then sends a
    // fresh snapshot on the provides change.
    while snapshot["modules"].as_array().unwrap().is_empty() {
        (g1, snapshot) = next_snapshot(&mut peer).await;
    }
    let listed: Vec<&str> = snapshot["modules"][0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["stub_echo"], "under-cap snapshot: {snapshot}");
    close_session(peer).await;
    eprintln!("sender suppression: G1 = {g1}");

    let mut profile: Value = serde_json::from_slice(&std::fs::read(&rig.profile).unwrap()).unwrap();
    profile["peers"][0]["expose"] = tools
        .iter()
        .map(|tool| json!({"module": "stub", "tool": tool}))
        .collect();
    std::fs::write(&rig.profile, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();
    rig.respawn().await;

    // Readiness: the respawned daemon's local catalog lists all 257 tools.
    let connection_file = rig.daemon.as_ref().unwrap().connection_file.clone();
    let mut consumer = connect_consumer(&connection_file).await;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut corr = 0u64;
    loop {
        corr += 1;
        let modules = catalog_modules(&mut consumer, corr).await;
        let registered = modules
            .iter()
            .find(|module| module["module_id"] == "stub")
            .map(|module| module.to_string())
            .unwrap_or_default();
        if tools
            .iter()
            .all(|tool| registered.contains(&format!("\"{tool}\"")))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "respawned stub never listed 257 tools: {modules:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (mut peer, g2, snapshot) = dial_established(&rig, hello_params(incarnation, &[])).await;
    eprintln!("sender suppression: G2 = {g2}");
    assert_eq!(
        snapshot["modules"].as_array().map(Vec::len),
        Some(0),
        "first snapshot after respawn must be EMPTY, got {} stub tools",
        snapshot_tool_count(&snapshot)
    );
    assert!(
        g2 > g1,
        "C23: generation must advance across respawn: G1 {g1}, G2 {g2}"
    );

    // Five catalog-poll intervals at the rig's 1 s keepalive cadence: if the
    // first snapshot was empty only because callosum had not yet polled the
    // stub, the over-cap snapshot would surface here.
    let quiet_until = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = quiet_until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::Catalog { generation } = frame.header {
                    let later: Value = serde_json::from_slice(&frame.body).unwrap();
                    assert_eq!(
                        later["modules"].as_array().map(Vec::len),
                        Some(0),
                        "over-cap exposure leaked in snapshot {generation}: {} tools",
                        snapshot_tool_count(&later)
                    );
                }
            }
            ReadOutcome::Silence => break,
            other => panic!("session closed during the quiet window: {other:?}"),
        }
    }
}
