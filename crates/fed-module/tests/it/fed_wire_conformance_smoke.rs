#![forbid(unsafe_code)]
//! One serving daemon and a dial-only peer. Run with:
//! `cargo test -p fed-module --test it -- fed_wire_conformance_smoke:: --ignored --nocapture`

use crate::common::conformance_peer;

use std::time::Duration;

use crate::common::{serving_peer::start_serving_peer_rig, stub_event_count};
use conformance_peer::{ConformancePeer, ReadOutcome};
use fed_core::{
    frame::{CallFrameKind, FedHeader},
    session::HelloParams,
};
use serde_json::json;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = conformance_peer::HANG_TIMEOUT;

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
        SETUP_TIMEOUT,
        READ_TIMEOUT,
    )
    .await;

    let mut peer = ConformancePeer::dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1000,
            incarnation: "11111111-1111-4111-8111-111111111111".into(),
            ledger_epoch: "smoke-epoch".into(),
            device_name: "scripted-peer".into(),
            features: vec![], // r3: no effects-v1
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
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

use conformance_peer::{ListeningPeer, ServeAction, WireEvent};
use fed_core::frame::{encode_frame, FedFrame};
use fed_core::identity::DeviceKeypair;
use fed_core::session::{call_header, exchange_hello};
use fed_core::transport::initiate;
use tokio::net::TcpStream;

#[tokio::test]
async fn listening_peer_reuses_listener_and_key_for_concurrent_sessions() {
    let path = std::env::temp_dir().join(format!("fed-listener-{}", uuid::Uuid::new_v4()));
    let server = DeviceKeypair::generate().unwrap();
    let client = DeviceKeypair::generate().unwrap();
    server.save(&path).unwrap();
    let params = HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: 1000,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "fixture".into(),
        features: vec!["effects-v1".into()],
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let peer = ListeningPeer::bind(&path, &client.public().to_hex(), params.clone()).await;
    let connect = |address| {
        let server_key = server.public();
        let client = &client;
        let params = &params;
        async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut noise = initiate(&mut stream, std::sync::Arc::new(client.clone()), server_key)
                .await
                .unwrap();
            exchange_hello(&mut stream, &mut noise, params)
                .await
                .unwrap();
            (stream, noise)
        }
    };
    let (mut first, mut second) = tokio::time::timeout(SETUP_TIMEOUT, async {
        let first = connect(peer.address()).await;
        let second = connect(peer.address()).await;
        (first, second)
    })
    .await
    .expect("timed out awaiting two concurrent peer handshakes");
    peer.wait_for("two concurrent peer hellos", |log| {
        log.iter()
            .filter(|r| matches!(r.event, WireEvent::Hello))
            .count()
            == 2
    })
    .await;
    peer.script_call(ServeAction::Response(serde_json::json!({"ok": true})));
    let held_effect = fed_core::frame::EffectRef {
        incarnation: params.incarnation.clone(),
        seq: 1,
    };
    peer.withhold_settlement(held_effect.clone());
    let header = call_header(
        &params.incarnation,
        1,
        "module",
        None,
        Some(false),
        None,
        1000,
    );
    first
        .1
        .send_all(&mut first.0, &encode_frame(&header, b"{}").unwrap())
        .await
        .unwrap();
    let query = fed_core::session::effect_status_header(&params.incarnation, 1);
    first
        .1
        .send_all(&mut first.0, &encode_frame(&query, &[]).unwrap())
        .await
        .unwrap();
    let held = peer
        .wait_for("held call and effect-status query", |log| {
            log.iter().any(|r| {
                matches!(&r.event, WireEvent::Received(f)
            if matches!(&f.header, FedHeader::EffectStatus { effect } if effect == &held_effect))
            })
        })
        .await;
    assert!(
        !held.iter().any(|r| matches!(&r.event, WireEvent::Sent(f)
        if matches!(&f.header, FedHeader::CallFrame { effect, .. } if effect == &held_effect))),
        "settlement must not be sent before consumer return and release"
    );
    peer.consumer_attempt_returned();
    peer.release_settlement();
    peer.wait_for("first session response sent", |log| {
        log.iter().any(|r| {
            r.session_id == 1
                && matches!(
                    &r.event,
                    WireEvent::Sent(FedFrame {
                        header: FedHeader::CallFrame {
                            kind: CallFrameKind::Response,
                            ..
                        },
                        ..
                    })
                )
        })
    })
    .await;
    let released = peer.log();
    let queried = released
        .iter()
        .position(|r| {
            matches!(&r.event, WireEvent::Received(f)
        if matches!(&f.header, FedHeader::EffectStatus { effect } if effect == &held_effect))
        })
        .unwrap();
    let answered = released
        .iter()
        .position(|r| {
            matches!(&r.event, WireEvent::Sent(f)
        if matches!(&f.header, FedHeader::CallFrame { effect, .. } if effect == &held_effect))
        })
        .unwrap();
    assert!(
        queried < answered,
        "effect-status query must precede settlement reply"
    );
    peer.rekey(1);
    peer.wait_for("first session rekey bye sent", |log| {
        log.iter().any(|r| {
            r.session_id == 1
                && matches!(&r.event, WireEvent::Sent(FedFrame {
            header: FedHeader::Bye { code, .. }, ..
        }) if code == "fed_rekey_needed")
        })
    })
    .await;
    assert_eq!(
        peer.log()
            .iter()
            .filter(|r| matches!(r.event, WireEvent::Accepted))
            .count(),
        2
    );
    peer.script_call(ServeAction::Response(serde_json::json!({"second": true})));
    second
        .1
        .send_all(
            &mut second.0,
            &encode_frame(
                &call_header(
                    &params.incarnation,
                    2,
                    "module",
                    None,
                    Some(false),
                    None,
                    1000,
                ),
                b"{}",
            )
            .unwrap(),
        )
        .await
        .unwrap();
    peer.wait_for("second session response sent", |log| {
        log.iter().any(|r| {
            r.session_id == 2
                && matches!(
                    &r.event,
                    WireEvent::Sent(FedFrame {
                        header: FedHeader::CallFrame {
                            kind: CallFrameKind::Response,
                            ..
                        },
                        ..
                    })
                )
        })
    })
    .await;
    peer.wait_for("keepalives sent on both sessions", |log| {
        [1, 2].iter().all(|id| {
            log.iter().any(|r| {
                r.session_id == *id
                    && matches!(
                        &r.event,
                        WireEvent::Sent(FedFrame {
                            header: FedHeader::Keepalive { .. },
                            ..
                        })
                    )
            })
        })
    })
    .await;
    peer.partition(1);
    peer.wait_for("first session partition barrier", |log| {
        log.iter()
            .any(|r| r.session_id == 1 && matches!(r.event, WireEvent::Partition))
    })
    .await;
    drop(first);
    peer.wait_for("first session EOF", |log| {
        log.iter()
            .any(|r| r.session_id == 1 && matches!(r.event, WireEvent::Eof))
    })
    .await;
    drop(peer);
    std::fs::remove_file(path).unwrap();
}
