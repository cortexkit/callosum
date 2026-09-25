#![forbid(unsafe_code)]
//! One serving daemon and a dial-only peer. Run with:
//! `cargo test -p fed-module --test fed_wire_conformance_smoke -- --ignored --nocapture`

mod common;
#[path = "common/conformance_peer.rs"]
mod conformance_peer;

use std::{path::PathBuf, time::Duration};

use common::{
    build_subc_binary, fed_init, reserve_port, start_daemon, stub_event_count, unique_temp_dir,
    wait_for_listener,
};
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
    let subc = build_subc_binary("ck-subc");
    let stub = build_subc_binary("fake-aft-stub");
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_ck-callosum"));
    let keys = unique_temp_dir("fed-conformance-smoke-keys");
    std::fs::create_dir_all(&keys).unwrap();
    let serving_root = keys.join("serving-root");
    std::fs::create_dir_all(&serving_root).unwrap();
    let serving_key = keys.join("serving.key");
    let peer_key = keys.join("peer.key");
    let (serving_pub, _) = fed_init(&serving_key);
    let (peer_pub, _) = fed_init(&peer_key);
    let port = reserve_port().await;
    let listen_addr = format!("127.0.0.1:{port}");
    let events = keys.join("stub-events.jsonl");
    let profile = keys.join("serving-profile.json");
    std::fs::write(
        &profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": serving_key,
            "listen_addr": listen_addr,
            "peers": [{
                "name": "scripted-peer",
                "public_key_hex": peer_pub,
                "verified": true,
                "expose": [{"module": "stub", "tool": "stub_echo"}],
                "keepalive_interval_ms": 1000,
                "bind_identity": {
                    "project_root": serving_root,
                    "harness": "fed-e2e",
                    "session": "fed-peer-scripted"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let _daemon = start_daemon(
        &subc,
        "fed-conformance-smoke",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "stub": {
                    "program": stub,
                    "env": {
                        "FAKE_AFT_MODULE_ID": "stub",
                        "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
                        "FAKE_AFT_EVENTS_PATH": events,
                        "FAKE_AFT_TOOLCALL_RESULT": "serving-stub-answered"
                    }
                },
                "callosum": {
                    "program": fed_module,
                    "env": { "FED_PROFILE": profile },
                    "reserved": true,
                    "reserved_prefixes": ["fed:"]
                }
            }
        }),
    )
    .await;
    wait_for_listener(&listen_addr).await;

    let mut peer = ConformancePeer::dial(
        &listen_addr,
        &peer_key,
        &serving_pub,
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
    let baseline = stub_event_count(&events, "tool_call");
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
        stub_event_count(&events, "tool_call"),
        baseline + 1,
        "channel 2a stub dispatch kind must increase exactly once"
    );
    drop(peer);
    // The daemon handle owns the rig directory; keys are outside it.
    let _ = std::fs::remove_dir_all(keys);
}
