#![forbid(unsafe_code)]
//! Origin-side listener smoke: OC is the local consumer result and OW is the
//! scripted peer's session-stamped wire log.

use std::time::Duration;

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent};
use crate::common::{
    callosum_daemon_config, catalog_modules, connect_consumer, route_open, tool_call,
    ScriptedOriginKeys,
};
use fed_core::{frame::FedHeader, session::HelloParams};
use serde_json::{json, Value};
use subc_protocol::FrameType;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = crate::common::conformance_peer::HANG_TIMEOUT;
const T: Duration = Duration::from_millis(1000);

/// MUTATION: return Active before runtime.rs processes the generation-1 catalog
/// with process_catalog_with_credit; the local consumer's catalog poll then fails
/// when the re-export event fails to arrive.
#[tokio::test]
#[ignore = "builds a sibling daemon and binds a loopback federation listener"]
async fn origin_smoke_listening_role() {
    let subc = crate::common::ckdev_subc();
    let keys = ScriptedOriginKeys::new("fed-origin-smoke-keys");
    let module_id = format!("fed:{}:smoke", keys.peer_fp);
    let hello = HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: T.as_millis() as u64,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "scripted-peer".into(),
        features: vec![],
        connection_attempt_id: None,
    };
    // Binding before the daemon starts proves that its single address-bearing
    // peer entry, rather than an inbound connection, initiates this session.
    let peer = ListeningPeer::bind(&keys.peer_key, &keys.origin_pub, hello).await;
    let profile = keys.write_origin_profile(
        &peer.address().to_string(),
        json!({"keepalive_interval_ms": T.as_millis() as u64}),
    );
    let profile_body: Value = serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    assert_eq!(profile_body["peers"].as_array().unwrap().len(), 1);
    assert!(profile_body["peers"][0]["address"].is_string());
    assert!(
        profile_body.get("expose").is_none(),
        "catalog, not profile expose, must re-export the module"
    );
    let daemon = crate::common::start_daemon_with_computer_peer(
        &subc,
        "fed-origin-smoke",
        callosum_daemon_config(&profile),
        SETUP_TIMEOUT,
        &keys.peer_pub,
    )
    .await;
    let log = peer
        .wait_for("initial peer hello", |log| {
            log.iter().any(|r| matches!(r.event, WireEvent::Hello))
        })
        .await;
    let session_id = log
        .iter()
        .find(|r| matches!(r.event, WireEvent::Hello))
        .unwrap()
        .session_id;

    let mut entry = ListeningPeer::catalog_entry("smoke", true, false);
    entry["tools"][0]["execution_mode"] = json!("pure");
    let catalog = json!({"modules": [entry]});
    peer.catalog(session_id, 1, &catalog);
    let log = peer
        .wait_for("generation-1 catalog sent", |log| {
            log.iter().any(|r| {
                r.session_id == session_id
                    && matches!(&r.event, WireEvent::Sent(frame)
                        if matches!(frame.header, FedHeader::Catalog { generation: 1 }))
            })
        })
        .await;
    let catalog_sent = log
        .iter()
        .find(|r| {
            r.session_id == session_id
                && matches!(&r.event, WireEvent::Sent(frame)
                    if matches!(frame.header, FedHeader::Catalog { generation: 1 }))
        })
        .expect("peer sent catalog")
        .at;
    let deadline = catalog_sent + SETUP_TIMEOUT;
    let mut consumer = connect_consumer(&daemon.connection_file).await;
    let mut corr = 1000;
    loop {
        let modules =
            tokio::time::timeout_at(deadline, catalog_modules(&mut consumer, corr, READ_TIMEOUT))
                .await
                .expect("timed out awaiting re-exported smoke module in consumer catalog");
        if modules
            .iter()
            .any(|module| module["module_id"] == module_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out awaiting re-export of {module_id}; OC: {modules:?}"
        );
        corr += 1;
        tokio::time::sleep_until((Instant::now() + T).min(deadline)).await;
    }
    peer.script_call(ServeAction::Response(json!({
        "content": [{"type": "text", "text": "scripted-peer-answered"}],
        "isError": false
    })));
    let route = route_open(&mut consumer, &module_id, 1, READ_TIMEOUT).await;
    let response = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(
        response.header.ty,
        FrameType::Response,
        "OC: {}",
        String::from_utf8_lossy(&response.body)
    );
    let log = peer
        .wait_for("origin call to re-exported smoke module", |log| {
            log.iter().any(|r| {
                r.session_id == session_id
                    && matches!(&r.event, WireEvent::Received(frame)
                if matches!(&frame.header, FedHeader::Call { module, .. } if module == "smoke"))
            })
        })
        .await;
    let call = log.iter().find_map(|r| {
        if r.session_id != session_id {
            return None;
        }
        match &r.event {
            WireEvent::Received(frame) if matches!(&frame.header, FedHeader::Call { module, .. } if module == "smoke") => Some(frame),
            _ => None,
        }
    }).expect("OW must contain the consumer call");
    let request: Value = serde_json::from_slice(&call.body).unwrap();
    assert_eq!(request["name"], "write");
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["content"][0]["text"], "scripted-peer-answered");
    drop(daemon);
    drop(keys);
}

#[tokio::test]
#[ignore = "builds a sibling daemon and binds a loopback federation listener"]
async fn origin_call_and_watch_on_listener_accepted_session() {
    use crate::common::conformance_peer::{ConformancePeer, ReadOutcome};
    use fed_core::{frame::subscription_header, session::call_frame_header};
    use subc_client_rs::{ConsumerOptions, SubcConsumer, SubscribeOptions};
    use subc_protocol::{BindIdentity, RouteTarget};

    let subc = crate::common::ckdev_subc();
    let keys = ScriptedOriginKeys::new("fed-origin-accepted-keys");
    let profile = keys.dir.join("origin-profile.json");
    // There is no address for the pinned peer: only the scripted peer can
    // initiate this connection, and both origin operations must use its socket.
    std::fs::write(
        &profile,
        serde_json::to_vec(&crate::common::rig_profile(json!({
            "device_key_path": keys.origin_key,
            "listen_addr": "127.0.0.1:0",
            "peers": [{"name":"scripted", "public_key_hex":keys.peer_pub,
                       "bind_identity":{"session":"scripted-peer"}}]
        })))
        .unwrap(),
    )
    .unwrap();
    let daemon = crate::common::start_daemon_with_computer_peer(
        &subc,
        "fed-origin-accepted",
        callosum_daemon_config(&profile),
        SETUP_TIMEOUT,
        &keys.peer_pub,
    )
    .await;
    let address = crate::common::wait_for_callosum_listener(&daemon, SETUP_TIMEOUT).await;
    let mut hello = crate::common::conformance::serving::hello_params(
        &uuid::Uuid::new_v4().to_string(),
        &["mgmt-v1", "subscribe-v1", "effects-v1"],
        &uuid::Uuid::new_v4().to_string(),
    );
    hello.max_subscriptions = 1;
    let mut peer = ConformancePeer::dial(&address, &keys.peer_key, &keys.origin_pub, hello).await;
    // Only an effects-v1 session requires the explicit mutating marker.
    assert!(peer.hello().await.peer_supports_effects());
    peer.keepalives_during_hold(true);
    let mut entry = ListeningPeer::catalog_entry("accepted", true, true);
    entry["tools"][0]["execution_mode"] = json!("pure");
    entry["management"]["operations"] =
        json!([{"name":"watch", "kind":"query", "delivery":"watch"}]);
    peer.catalog(1, &json!({"modules":[entry]})).await;

    let module_id = format!("fed:{}:accepted", keys.peer_fp);
    let mut consumer = connect_consumer(&daemon.connection_file).await;
    let driver = async {
        let mut corr = 1100;
        loop {
            let modules = catalog_modules(&mut consumer, corr, READ_TIMEOUT).await;
            if modules.iter().any(|module| {
                module["module_id"] == module_id && module["operation_delivery"]["watch"] == "watch"
            }) {
                break;
            }
            corr += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let route = route_open(&mut consumer, &module_id, 1, READ_TIMEOUT).await;
        let response = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
        assert_eq!(
            response.header.ty,
            FrameType::Response,
            "{:?}",
            response.body
        );
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["content"][0]["text"], "accepted-call");

        let session = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
            .await
            .unwrap();
        let mut watch = session
            .subscribe(
                RouteTarget::ManagementSurface { module_id },
                BindIdentity::new("listener-origin", "listener-origin"),
                br#"{"method":"watch","params":{}}"#.to_vec(),
                SubscribeOptions::default(),
            )
            .await
            .unwrap();
        let event: Value = serde_json::from_slice(&watch.events().recv().await.unwrap()).unwrap();
        assert_eq!(event, json!({"source":"accepted-session"}));
        assert!(
            watch.events().recv().await.is_none(),
            "watch must end after its notice"
        );
    };
    let remote = async {
        loop {
            let ReadOutcome::Frame(frame) = peer.read(READ_TIMEOUT).await else {
                panic!("accepted session ended before the origin call and watch");
            };
            match frame.header {
                FedHeader::Call {
                    effect,
                    module,
                    mutating,
                    ..
                } => {
                    assert_eq!(module, "accepted");
                    assert_eq!(mutating, Some(false));
                    let body: Value = serde_json::from_slice(&frame.body).unwrap();
                    assert_eq!(body["name"], "write");
                    peer.send_frame(
                        &call_frame_header(
                            &effect.incarnation,
                            effect.seq,
                            "response",
                            false,
                            true,
                            false,
                        ),
                        br#"{"content":[{"type":"text","text":"accepted-call"}],"isError":false}"#,
                    )
                    .await;
                }
                FedHeader::Subscribe { id, module, op } => {
                    assert_eq!(module, "accepted");
                    assert_eq!(op, "watch");
                    for (header, body) in [
                        (FedHeader::Open { id }, None),
                        (
                            FedHeader::Notice { id },
                            Some(br#"{"source":"accepted-session"}"#.as_slice()),
                        ),
                        (
                            FedHeader::End {
                                id,
                                reason: "completed".into(),
                            },
                            None,
                        ),
                    ] {
                        peer.send_frame(
                            &subscription_header(&header).unwrap(),
                            body.unwrap_or_default(),
                        )
                        .await;
                    }
                    break;
                }
                frame => assert!(
                    matches!(
                        frame,
                        FedHeader::Catalog { .. } | FedHeader::Keepalive { .. }
                    ),
                    "unexpected frame: {frame:?}"
                ),
            }
        }
    };
    tokio::time::timeout(SETUP_TIMEOUT, async { tokio::join!(driver, remote) })
        .await
        .expect("call and watch did not complete on the listener-accepted session");
}
