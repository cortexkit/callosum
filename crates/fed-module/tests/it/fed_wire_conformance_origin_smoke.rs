#![forbid(unsafe_code)]
//! Origin-side listener smoke: OC is the local consumer result and OW is the
//! scripted peer's session-stamped wire log.

use std::time::Duration;

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent};
use crate::common::{
    catalog_modules, connect_consumer, fed_init, rig_profile, route_open, start_daemon, tool_call,
    unique_temp_dir,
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
    let keys = unique_temp_dir("fed-origin-smoke-keys");
    std::fs::create_dir_all(&keys).unwrap();
    let origin_key = keys.join("origin.key");
    let (origin_pub, _) = fed_init(&origin_key);
    let peer_key = keys.join("peer.key");
    let (peer_pub, peer_fp) = fed_init(&peer_key);
    let module_id = format!("fed:{peer_fp}:smoke");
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
    let peer = ListeningPeer::bind(&peer_key, &origin_pub, hello).await;
    let profile = keys.join("origin-profile.json");
    let root = keys.join("origin-root");
    std::fs::create_dir_all(&root).unwrap();
    let profile_body = rig_profile(json!({
        "device_key_path": origin_key,
        "listen_addr": "127.0.0.1:0",
        "peers": [{
            "name": "scripted",
            "public_key_hex": peer_pub,
            "verified": true,
            "address": peer.address().to_string(),
            "keepalive_interval_ms": T.as_millis() as u64,
            "bind_identity": {
                "project_root": root,
                "session": "scripted-peer"
            }
        }]
    }));
    assert_eq!(profile_body["peers"].as_array().unwrap().len(), 1);
    assert!(profile_body["peers"][0]["address"].is_string());
    assert!(
        profile_body.get("expose").is_none(),
        "catalog, not profile expose, must re-export the module"
    );
    std::fs::write(&profile, serde_json::to_vec_pretty(&profile_body).unwrap()).unwrap();
    let daemon = start_daemon(
        &subc,
        "fed-origin-smoke",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": { "callosum": {
                "program": crate::common::ckdev_callosum(),
                "env": { "FED_PROFILE": profile },
                "reserved": true,
                "reserved_prefixes": ["fed:"]
            }}
        }),
        SETUP_TIMEOUT,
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
    let _ = std::fs::remove_dir_all(keys);
}
