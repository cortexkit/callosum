#![forbid(unsafe_code)]
//! One serving daemon and a dial-only peer. Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_smoke -- --ignored --nocapture`

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::time::Duration;

use common::{serving_peer::start_serving_peer_rig, stub_event_count};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    session::HelloParams,
};
use serde_json::json;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// MUTATION: remove the call's C1 write; the result assertion must fail (silence
/// or no stub result), rather than passing merely because the daemon is running.
#[tokio::test]
#[ignore = "builds sibling binaries and binds a loopback fed listener"]
async fn serving_smoke_handshake_and_exposed_call() {
    let rig = start_serving_peer_rig(
        vec![json!({"module": "stub", "tool": "stub_echo"})],
        json!({
            "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
            "FAKE_AFT_TOOLCALL_RESULT": "serving-stub-answered"
        }),
        json!({}),
    )
    .await;

    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        HelloParams {
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1000,
            incarnation: "11111111-1111-4111-8111-111111111111".into(),
            ledger_epoch: "smoke-epoch".into(),
            device_name: "scripted-peer".into(),
            features: vec![], // r3: no effects-v1
            connection_attempt_id: None,
        },
    )
    .await;
    let _negotiated = peer.hello().await;
    assert!(!peer
        .ours
        .features
        .iter()
        .any(|feature| feature == "effects-v1"));
    let baseline = stub_event_count(&rig.stub_events, "tool_call");
    // r3-shaped: no surface or mutating field. The C1 writer carries the call.
    peer.call(
        1,
        "stub",
        None,
        None,
        None,
        15_000,
        &json!({"name":"stub_echo", "arguments": {}}),
    )
    .await;
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "stub result never arrived");
        match peer.read(remaining).await {
            ReadOutcome::Frame(frame) => {
                if let FedHeader::CallFrame { effect, kind, .. } = frame.header {
                    if effect.seq == 1 && kind.is_terminal() {
                        assert_eq!(
                            kind,
                            CallFrameKind::Response,
                            "stub refused: {}",
                            String::from_utf8_lossy(&frame.body)
                        );
                        assert!(
                            String::from_utf8_lossy(&frame.body).contains("serving-stub-answered"),
                            "unexpected stub result: {:?}",
                            frame.body
                        );
                        break;
                    }
                }
            }
            other => panic!("expected stub result over C1, got {other:?}"),
        }
    }
    assert_eq!(
        stub_event_count(&rig.stub_events, "tool_call"),
        baseline + 1,
        "channel 2a stub dispatch kind must increase exactly once"
    );
}
