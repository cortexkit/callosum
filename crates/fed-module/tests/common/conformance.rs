//! Wire-driver helpers shared by serving-refusal and ledgered-effects vectors.
#![allow(dead_code)]

use super::conformance_peer::{ConformancePeer, ReadOutcome};
use super::{
    modeflip::Registration,
    serving_peer::{start_rig, RigExtensions, ServingPeerRig},
};
use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, FedFrame, FedHeader},
    session::{call_header, HelloParams, FEATURE_EFFECTS_V1},
};
use serde_json::{json, Value};
use std::time::Duration;
use subc_protocol::manifest::ExecutionMode;
use tokio::time::Instant;

pub(crate) mod serving {
    use super::*;
    pub(crate) const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
    pub(crate) const READ_TIMEOUT: Duration = super::super::conformance_peer::HANG_TIMEOUT;
    /// After writing a body-length declaration and only part of the body, how long
    /// the peer reads for a close before writing the rest. Only the under-cap
    /// control, which the daemon must not close, waits this out. This is a
    /// fragmentation stimulus, not a deadline for an awaited daemon event.
    pub(crate) const PARTIAL_READ_TIMEOUT: Duration = Duration::from_secs(2);

    /// Event kind recorded by the stub when it dispatches a tool call.
    pub(crate) const DISPATCH_KIND: &str = "tool_call";
    pub(crate) const STUB_RESULT: &str = "serving-stub-answered";
    /// Protocol code sent in a best-effort `bye` for a fed-wire violation.
    pub(crate) const PROTOCOL_VIOLATION: &str = "fed_protocol_violation";
    pub(crate) const DUPLICATE_SESSION: &str = "fed_duplicate_session";

    /// A peer-visible close must retire the old session before the next dial
    /// competes for the same key's active slot.
    pub(crate) fn assert_not_duplicate_after_visible_close(code: &str) {
        assert_ne!(
            code, DUPLICATE_SESSION,
            "a closed session must not win arbitration against a redial after its close is visible"
        );
    }

    /// Peer-side keepalive cadence. The fed-wire maximum keeps the daemon's
    /// staleness window far longer than any vector here, so silence between
    /// frames never turns into a partition.
    pub(crate) const PEER_KEEPALIVE_MS: u64 = 60_000;

    pub(crate) fn hello_params(
        incarnation: &str,
        features: &[&str],
        ledger_epoch: &str,
    ) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: PEER_KEEPALIVE_MS,
            incarnation: incarnation.into(),
            ledger_epoch: ledger_epoch.into(),
            device_name: "scripted-peer".into(),
            features: features.iter().map(|feature| feature.to_string()).collect(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }
    pub(crate) async fn dial(rig: &ServingPeerRig, params: HelloParams) -> ConformancePeer {
        ConformancePeer::dial(
            &rig.listen_addr,
            &rig.peer_key,
            &rig.serving_public_key,
            params,
        )
        .await
    }

    /// Waits for a snapshot caused by a local provides change. The daemon polls its
    /// local catalog on a timer, so this uses the setup budget, not a frame read
    /// budget.
    pub(crate) async fn next_snapshot(peer: &mut ConformancePeer) -> (u64, Value) {
        snapshot_or_close(peer, SETUP_TIMEOUT)
            .await
            .unwrap_or_else(|code| panic!("expected a catalog snapshot, got bye {code}"))
    }

    pub(crate) async fn snapshot_or_close(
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
    pub(crate) async fn observe_closed(peer: &mut ConformancePeer) {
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

    pub(crate) async fn close_session(mut peer: ConformancePeer) {
        peer.bye("fed_shutdown").await;
        observe_closed(&mut peer).await;
    }

    /// Channel 1: the terminal `call_frame` for `seq`, skipping unrelated frames.
    /// Any close, EOF or silence before it is a failure of the caller's vector.
    pub(crate) async fn terminal(peer: &mut ConformancePeer, seq: u64) -> (CallFrameKind, Vec<u8>) {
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
    pub(crate) async fn typed_close(peer: &mut ConformancePeer) -> String {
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

    /// Channel 1: the close that answers a violation fed-core's session
    /// driver detects itself: a header or catalog body it cannot parse, or a
    /// declared length over a cap. fed-wire makes that `bye` best-effort. The
    /// driver sends it only between outbound frames, so a violation read while
    /// one of its own frames is still being written (including the flush right
    /// after the frame's last bytes, which the peer may already have read)
    /// ends the session without it.
    ///
    /// Passes on a `fed_protocol_violation` bye, or on an EOF at a clean frame
    /// boundary with no further frame read first. A response, truncation,
    /// reset or silence is not proof that the malformed input was refused.
    ///
    /// A violation callosum refuses after the frame was parsed is closed by a
    /// queued bye, which the driver sends after any frame in flight; those
    /// vectors keep `typed_close`.
    pub(crate) async fn best_effort_protocol_violation_close(
        peer: &mut ConformancePeer,
        what: &str,
    ) {
        let deadline = Instant::now() + READ_TIMEOUT;
        let mut saw_frame = false;
        loop {
            match peer
                .read(deadline.saturating_duration_since(Instant::now()))
                .await
            {
                ReadOutcome::Bye(code) => {
                    assert_eq!(code, PROTOCOL_VIOLATION, "{what}");
                    observe_closed(peer).await;
                    return;
                }
                ReadOutcome::Eof => {
                    assert!(
                        peer.eof_was_clean() && !saw_frame,
                        "{what}: expected protocol violation close, got unclean EOF or an additional frame"
                    );
                    return;
                }
                ReadOutcome::Frame(frame)
                    if matches!(frame.header, FedHeader::Keepalive { .. }) =>
                {
                    saw_frame = true;
                }
                other => panic!("{what}: expected protocol violation close, got {other:?}"),
            }
        }
    }

    /// The same acceptance as `best_effort_protocol_violation_close`, for the
    /// read `ConformancePeer::partial_body_until_close` returns: a declared
    /// length over a cap is a violation fed-core's driver detects, so its bye
    /// is best-effort too. That read skips no frame, so any frame fails.
    pub(crate) fn assert_best_effort_protocol_violation_outcome(
        peer: &ConformancePeer,
        outcome: ReadOutcome,
        what: &str,
    ) {
        match outcome {
            ReadOutcome::Bye(code) => assert_eq!(code, PROTOCOL_VIOLATION, "{what}"),
            ReadOutcome::Eof => assert!(
                peer.eof_was_clean(),
                "{what}: expected protocol violation close, got unclean EOF"
            ),
            other => panic!("{what} was not closed: {other:?}"),
        }
    }

    pub(crate) fn error_code(body: &[u8]) -> String {
        let value: Value = serde_json::from_slice(body).expect("fed error body is JSON");
        value["code"].as_str().expect("error body code").to_string()
    }

    pub(crate) fn tool_call(name: &str) -> Value {
        json!({ "name": name, "arguments": {} })
    }

    /// A well-formed r3-shaped exposed `stub_echo` call that must return the
    /// stub result. The surface vectors use their own refusal diagnostic;
    /// both clusters score the same session-survives predicate.
    pub(crate) async fn exposed_call_succeeds(peer: &mut ConformancePeer, seq: u64, surface: bool) {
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
        if surface {
            assert_eq!(
                kind,
                CallFrameKind::Response,
                "exposed call on the same session: refused: {}",
                String::from_utf8_lossy(&body)
            );
        } else {
            assert_eq!(
                kind,
                CallFrameKind::Response,
                "exposed call on the same session was refused: {}",
                String::from_utf8_lossy(&body)
            );
        }
        assert!(
            String::from_utf8_lossy(&body).contains(STUB_RESULT),
            "unexpected stub result: {}",
            String::from_utf8_lossy(&body)
        );
    }
}

pub(crate) mod effects {
    use super::*;
    /// The peer's advertised keepalive cadence. The serving side's staleness
    /// window is 3x this (fed-wire §9), and `ConformancePeer::read` sends a keepalive at
    /// this interval whenever `keepalives_during_hold` is enabled.
    pub(crate) const KEEPALIVE_MS: u64 = 1000;
    /// Longer than the ledgered vectors' holds; individual budget vectors can
    /// deliberately pass a shorter deadline.
    pub(crate) const CALL_DEADLINE_MS: u64 = 120_000;
    pub(crate) fn effects_hello(incarnation: &str, max_body_bytes: u64) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes,
            max_in_flight: 64,
            keepalive_interval_ms: KEEPALIVE_MS,
            incarnation: incarnation.into(),
            ledger_epoch: "conformance-peer-epoch".into(),
            device_name: "scripted-peer".into(),
            features: vec![FEATURE_EFFECTS_V1.into()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    /// One serving daemon exposing `stub_echo` and the `modeflip` fixture's
    /// `write` tool, with the fixture owned by that daemon's supervisor.
    /// `gated` installs the fixture's barrier.
    pub(crate) async fn ledgered_rig(
        peer_knobs: Value,
        gated: bool,
        response_bytes: Option<usize>,
    ) -> (ServingPeerRig, Registration) {
        // The fixture is pure so either declaration can exercise dedup.
        let registration = Registration::prepare(ExecutionMode::Pure, gated, response_bytes).await;
        let (rig, _) = start_rig(
            vec![
                json!({"module": "stub", "tool": "stub_echo"}),
                json!({"module": "modeflip", "tool": "write"}),
            ],
            json!({
                "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
                "FAKE_AFT_TOOLCALL_RESULT": super::serving::STUB_RESULT
            }),
            peer_knobs,
            &[],
            RigExtensions {
                modules: json!({"modeflip": registration.module_config()}),
                ..Default::default()
            },
            super::serving::SETUP_TIMEOUT,
            super::serving::READ_TIMEOUT,
        )
        .await;
        registration
            .wait_ready(
                &rig.daemon.as_ref().expect("serving daemon").connection_file,
                super::serving::SETUP_TIMEOUT,
            )
            .await;
        (rig, registration)
    }

    /// Dial and verify `NegotiatedSession` includes `effects-v1` before scoring.
    /// Keepalives during a hold prevent the serving side from timing out the peer.
    pub(crate) async fn dial_effects(rig: &ServingPeerRig, hello: HelloParams) -> ConformancePeer {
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

    /// A `modeflip` call with an explicit incarnation, so a vector can address an
    /// old incarnation's effect from a session whose hello named another.
    pub(crate) async fn send_modeflip(
        peer: &mut ConformancePeer,
        incarnation: &str,
        seq: u64,
        mutating: bool,
        deadline_ms: u64,
    ) {
        let header = call_header(
            incarnation,
            seq,
            "modeflip",
            Some(&CallSurface::Tool),
            Some(mutating),
            None,
            deadline_ms,
        );
        peer.send_frame(
            &header,
            &serde_json::to_vec(&json!({"name": "write", "arguments": {}})).unwrap(),
        )
        .await;
    }

    pub(crate) fn effect(incarnation: &str, seq: u64) -> EffectRef {
        EffectRef {
            incarnation: incarnation.into(),
            seq,
        }
    }

    /// Read until the terminal `call_frame` for `wanted`, logging every frame.
    /// A typed close, EOF or silence before it fails the vector (channel 1).
    pub(crate) async fn terminal_for(
        peer: &mut ConformancePeer,
        log: &mut Vec<FedFrame>,
        wanted: &EffectRef,
        budget: bool,
    ) -> FedFrame {
        let deadline = Instant::now() + super::serving::READ_TIMEOUT;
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
                other if budget => panic!(
                    "expected a terminal for {wanted:?}, read {other:?}; frames read: {log:?}"
                ),
                other => panic!("expected a terminal for {wanted:?}, read {other:?}"),
            }
        }
    }

    /// Keep reading (and so keep sending keepalives) until `done` holds, bounded
    /// by the setup deadline. Frames that arrive meanwhile are logged.
    pub(crate) async fn pump_until(
        peer: &mut ConformancePeer,
        log: &mut Vec<FedFrame>,
        what: &str,
        mut done: impl FnMut() -> bool,
    ) {
        let deadline = Instant::now() + super::serving::SETUP_TIMEOUT;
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
    pub(crate) fn answered(log: &[FedFrame], incarnation: &str, seqs: &[u64]) -> bool {
        log.iter().any(|frame| {
            matches!(&frame.header, FedHeader::CallFrame { effect, kind, .. }
            if kind.is_terminal()
                && effect.incarnation == incarnation
                && seqs.contains(&effect.seq))
        })
    }

    pub(crate) fn error_code(frame: &FedFrame) -> Option<String> {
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
}
