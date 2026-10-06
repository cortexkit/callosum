#![forbid(unsafe_code)]
//! Origin-side observations use three channels: the local consumer result
//! (OC), the session-stamped peer wire log (OW), and the stopped origin store (OS).

use std::{path::PathBuf, time::Duration};

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord};
use crate::common::{
    catalog_modules, connect_consumer, count_origin_send_log_rows, fed_init, rig_profile,
    route_open, start_daemon, start_daemon_in, tool_call, unique_temp_dir,
    wait_for_origin_migration, OriginRig,
};
use fed_core::{
    frame::{EffectRef, FedHeader},
    session::HelloParams,
};
use serde_json::{json, Value};
use subc_protocol::FrameType;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const T: Duration = Duration::from_millis(1000);

struct Fixture {
    subc: PathBuf,
    peer: ListeningPeer,
    origin: OriginRig,
    module_id: String,
    session: u64,
}

impl Fixture {
    async fn new(body_cap: u64) -> Self {
        let subc = crate::common::build_subc_binary("ck-subc");
        let keys = unique_temp_dir("fed-origin-14-keys");
        std::fs::create_dir_all(&keys).unwrap();
        let origin_key = keys.join("origin.key");
        let (origin_pub, _) = fed_init(&origin_key);
        let peer_key = keys.join("peer.key");
        let (peer_pub, peer_fp) = fed_init(&peer_key);
        let hello = HelloParams {
            max_body_bytes: body_cap,
            max_in_flight: 64,
            keepalive_interval_ms: T.as_millis() as u64,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: "scripted-peer".into(),
            features: vec!["effects-v1".into()],
            connection_attempt_id: None,
        };
        let peer = ListeningPeer::bind(&peer_key, &origin_pub, hello).await;
        let profile = keys.join("origin-profile.json");
        let root = keys.join("origin-root");
        std::fs::create_dir_all(&root).unwrap();
        let config_profile = rig_profile(json!({
            "device_key_path": origin_key,
            "peers": [{
                "name": "scripted", "public_key_hex": peer_pub,
                "verified": true, "address": peer.address().to_string(),
                "keepalive_interval_ms": T.as_millis() as u64,
                "max_body_bytes": body_cap,
                "bind_identity": { "project_root": root, "harness": "fed-e2e", "session": "scripted-peer" }
            }]
        }));
        std::fs::write(
            &profile,
            serde_json::to_vec_pretty(&config_profile).unwrap(),
        )
        .unwrap();
        let config = json!({
            "version": 1, "storage": { "backend": "sqlite" },
            "modules": { "callosum": {
                "program": env!("CARGO_BIN_EXE_ck-callosum"),
                "env": { "FED_PROFILE": profile }, "reserved": true,
                "reserved_prefixes": ["fed:"]
            }}
        });
        let daemon = start_daemon(&subc, "fed-origin-14", config.clone(), SETUP_TIMEOUT).await;
        let origin = OriginRig {
            daemon,
            config,
            profile,
            key_dir: keys,
            peer_pub,
        };
        let log = peer
            .wait_for(SETUP_TIMEOUT, |log| {
                log.iter().any(|r| matches!(r.event, WireEvent::Hello))
            })
            .await;
        let session = log
            .iter()
            .find(|r| matches!(r.event, WireEvent::Hello))
            .unwrap()
            .session_id;
        wait_for_origin_migration(&origin.profile, SETUP_TIMEOUT).await;
        Self {
            subc,
            peer,
            origin,
            module_id: format!("fed:{peer_fp}:n"),
            session,
        }
    }

    async fn catalog(&self, entries: Vec<Value>) -> tokio::net::TcpStream {
        self.peer
            .catalog(self.session, self.session, &json!({ "modules": entries }));
        let sent = self.peer.wait_for(T * 2, |log| log.iter().any(|r| r.session_id == self.session && matches!(r.event, WireEvent::Sent(ref f) if matches!(f.header, FedHeader::Catalog { generation } if generation == self.session)))).await;
        let at = sent.iter().find(|r| r.session_id == self.session && matches!(r.event, WireEvent::Sent(ref f) if matches!(f.header, FedHeader::Catalog { generation } if generation == self.session))).unwrap().at;
        let deadline = at + T * 5;
        let mut consumer = connect_consumer(&self.origin.daemon.connection_file).await;
        let mut corr = 1000;
        loop {
            let modules = tokio::time::timeout_at(
                deadline,
                catalog_modules(&mut consumer, corr, READ_TIMEOUT),
            )
            .await
            .expect("OC catalog poll exceeded K=5T");
            if modules.iter().any(|m| m["module_id"] == self.module_id) {
                return consumer;
            }
            assert!(
                Instant::now() < deadline,
                "N was not exported within K: {modules:?}"
            );
            corr += 1;
            tokio::time::sleep_until((Instant::now() + T).min(deadline)).await;
        }
    }

    async fn restart(self, recreate: bool) -> Self {
        let Self {
            subc,
            peer,
            origin,
            module_id,
            session: old_session,
        } = self;
        let OriginRig {
            daemon,
            config,
            profile,
            key_dir,
            peer_pub,
        } = origin;
        let root = OriginRig::stop_retaining(daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
        if recreate {
            std::fs::remove_dir_all(root.join("data")).expect("replace only the origin store");
            let mut profile_json: Value =
                serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
            profile_json["peers"][0]["verified"] = json!(true);
            std::fs::write(&profile, serde_json::to_vec_pretty(&profile_json).unwrap()).unwrap();
        }
        let daemon = start_daemon_in(&subc, root, None, config.clone(), SETUP_TIMEOUT).await;
        let log = peer
            .wait_for(SETUP_TIMEOUT, |log| {
                log.iter()
                    .any(|r| r.session_id > old_session && matches!(r.event, WireEvent::Hello))
            })
            .await;
        let session = log
            .iter()
            .find(|r| r.session_id > old_session && matches!(r.event, WireEvent::Hello))
            .unwrap()
            .session_id;
        wait_for_origin_migration(&profile, SETUP_TIMEOUT).await;
        Self {
            subc,
            peer,
            origin: OriginRig {
                daemon,
                config,
                profile,
                key_dir,
                peer_pub,
            },
            module_id,
            session,
        }
    }

    async fn stop(self) -> (PathBuf, PathBuf) {
        let root = OriginRig::stop_retaining(self.origin.daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
        (root, self.origin.key_dir)
    }
}

fn call_records(log: &[WireRecord]) -> Vec<(u64, EffectRef)> {
    log.iter()
        .filter_map(|r| match &r.event {
            WireEvent::Received(f) => match &f.header {
                FedHeader::Call { effect, .. } => Some((r.session_id, effect.clone())),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn answer() -> ServeAction {
    ServeAction::Response(json!({"content": [{"type": "text", "text": "ok"}], "isError": false}))
}

/// MUTATION: discard translated modules in runtime.rs's
/// `process_catalog_with_credit`; the consumer cannot find advertised module `n`.
#[tokio::test]
#[ignore = "builds a sibling daemon and binds a loopback federation listener"]
async fn origin_3_1_reexport() {
    let fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let modules = catalog_modules(&mut consumer, 2000, READ_TIMEOUT).await;
    let missing = fixture.module_id.replace(":n", ":m");
    assert!(modules.iter().any(|m| m["module_id"] == fixture.module_id));
    assert!(
        !modules.iter().any(|m| m["module_id"] == missing),
        "OC: M was not advertised: {modules:?}"
    );
    fixture.peer.script_call(answer());
    let route = route_open(&mut consumer, &fixture.module_id, 1, READ_TIMEOUT).await;
    assert_eq!(
        tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT)
            .await
            .header
            .ty,
        FrameType::Response
    );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !call_records(log).is_empty())
        .await;
    let anchor = log.iter().position(|r| matches!(&r.event, WireEvent::Received(f) if matches!(&f.header, FedHeader::Call { module, .. } if module == "n"))).expect("OW: later origin call to N");
    assert!(!log[..=anchor].iter().any(|r| matches!(&r.event, WireEvent::Received(f) if matches!(&f.header, FedHeader::Call { module, .. } if module == "m"))), "OW: omitted M appeared before origin call to N");
    let (root, keys) = fixture.stop().await;
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// MUTATION: force `RekeyNeeded` on the first origin keepalive in fed-core/session.rs;
/// the later consumer call cannot prove the first session stayed active.
#[tokio::test]
#[ignore = "builds a sibling daemon and binds a loopback federation listener"]
async fn origin_5_1_deterministic() {
    let fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let first = fixture
        .peer
        .log()
        .iter()
        .find(|r| matches!(r.event, WireEvent::Hello))
        .unwrap()
        .at;
    tokio::time::sleep_until(first + T * 5).await;
    fixture.peer.script_call(answer());
    let route = route_open(&mut consumer, &fixture.module_id, 1, READ_TIMEOUT).await;
    let response = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(
        response.header.ty,
        FrameType::Response,
        "OC: {}",
        String::from_utf8_lossy(&response.body)
    );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !call_records(log).is_empty())
        .await;
    let anchor = log.iter().position(|r| matches!(r.event, WireEvent::Received(ref f) if matches!(f.header, FedHeader::Call { .. }))).unwrap();
    assert_eq!(
        log[anchor].session_id, fixture.session,
        "OW: anchor call changed sessions"
    );
    assert_eq!(
        log[..=anchor]
            .iter()
            .filter(|r| matches!(r.event, WireEvent::Accepted))
            .count(),
        1,
        "OW: second TCP accept before anchor"
    );
    assert_eq!(
        log[..=anchor]
            .iter()
            .filter(|r| matches!(r.event, WireEvent::Hello))
            .count(),
        1,
        "OW: second hello before anchor"
    );
    let (root, keys) = fixture.stop().await;
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// MUTATION: bypass both runtime.rs `peer_max_body` guards (provider and
/// dispatch); the oversized attempt no longer terminates locally.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and binds a loopback federation listener"]
async fn origin_6_1_local_without_transmission() {
    let cap = 4096;
    let fixture = Fixture::new(cap).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let route = route_open(&mut consumer, &fixture.module_id, 1, READ_TIMEOUT).await;
    // The live-store counts are committed observations: intent is fsynced
    // before the corresponding call frame reaches the peer (fed-wire §8.5).
    let before = count_origin_send_log_rows(&fixture.origin.daemon.rig.join("data"), "n");
    // The serialized request, not merely the arguments field, exceeds the
    // identical peer hello and profile caps.
    let mut body = json!({ "name": "write", "arguments": {"payload": ""} });
    let overhead = serde_json::to_vec(&body).unwrap().len();
    body["arguments"]["payload"] = json!("x".repeat(cap as usize + 1 - overhead));
    assert_eq!(serde_json::to_vec(&body).unwrap().len(), cap as usize + 1);
    let oversized = consumer_call(&mut consumer, route, 2, &body).await;
    assert_eq!(oversized.header.ty, FrameType::Error);
    assert_eq!(
        error_code(&oversized),
        "fed_body_too_large",
        "OC: refused attempt: {} OW: {:?}",
        String::from_utf8_lossy(&oversized.body),
        fixture.peer.log()
    );
    assert_eq!(
        count_origin_send_log_rows(&fixture.origin.daemon.rig.join("data"), "n"),
        before,
        "OS: refusal wrote a row"
    );
    fixture.peer.script_call(answer());
    let anchor = consumer_call(
        &mut consumer,
        route,
        3,
        &json!({"name": "write", "arguments": {}}),
    )
    .await;
    assert_eq!(
        anchor.header.ty,
        FrameType::Response,
        "OC anchor: {} OW: {:?}",
        String::from_utf8_lossy(&anchor.body),
        fixture.peer.log()
    );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !call_records(log).is_empty())
        .await;
    let calls = call_records(&log);
    assert_eq!(
        calls.len(),
        1,
        "OW: call frame before later origin call anchor"
    );
    assert_eq!(
        count_origin_send_log_rows(&fixture.origin.daemon.rig.join("data"), "n"),
        before + 1,
        "OS: anchor call wrote one row"
    );
    // Stop only after the peer has read the later origin call; the stopped
    // store must then contain exactly that call's row, not the refused one.
    let (root, keys) = fixture.stop().await;
    assert_eq!(
        count_origin_send_log_rows(&root.join("data"), "n"),
        before + 1,
        "OS: stopped-store row count"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

async fn consumer_call(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    body: &Value,
) -> subc_protocol::frame::Frame {
    use subc_protocol::{Flags, Priority};
    use subc_transport::write_frame;
    let request = subc_protocol::frame::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &request).await.unwrap();
    loop {
        let frame = crate::common::read_frame_timeout(stream, READ_TIMEOUT).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

fn error_code(frame: &subc_protocol::frame::Frame) -> String {
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    body["code"].as_str().unwrap_or_default().to_string()
}

async fn settled_call(
    fixture: &Fixture,
    consumer: &mut tokio::net::TcpStream,
    corr: u64,
) -> EffectRef {
    let route = route_open(consumer, &fixture.module_id, corr, READ_TIMEOUT).await;
    fixture.peer.script_call(answer());
    let terminal = tool_call(consumer, route, corr + 1, "write", READ_TIMEOUT).await;
    assert_eq!(
        terminal.header.ty,
        FrameType::Response,
        "OC: {}",
        String::from_utf8_lossy(&terminal.body)
    );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| {
            call_records(log)
                .iter()
                .any(|(id, _)| *id == fixture.session)
        })
        .await;
    let effect = call_records(&log)
        .into_iter()
        .rev()
        .find(|(id, _)| *id == fixture.session)
        .unwrap()
        .1;
    // Wait for an origin keepalive confirming this effect before inspecting
    // its durable settlement; the consumer terminal alone may arrive first.
    fixture.peer.wait_for(T * 2, |log| log.iter().any(|r| r.session_id == fixture.session && matches!(&r.event,
        WireEvent::Received(f) if matches!(&f.header, FedHeader::Keepalive { confirmed_watermark: Some(mark), .. } if mark == &effect)))).await;
    effect
}

/// MUTATION: mint a fixed incarnation in store.rs when creating a new store;
/// the peer sees the old incarnation after the store is recreated.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and restarts its origin store"]
async fn origin_9_1_effect_id_discipline() {
    let mut fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let first = settled_call(&fixture, &mut consumer, 1).await;
    drop(consumer);
    fixture.peer.script_status(first.clone(), settled_status());
    fixture = fixture.restart(false).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let second = settled_call(&fixture, &mut consumer, 10).await;
    assert_eq!(
        second.incarnation, first.incarnation,
        "OW: preserved store changed incarnation"
    );
    assert!(
        second.seq > first.seq,
        "OW: sequence did not increase after restart"
    );
    drop(consumer);
    fixture.peer.script_status(second.clone(), settled_status());
    fixture = fixture.restart(true).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let third = settled_call(&fixture, &mut consumer, 20).await;
    assert_ne!(
        third.incarnation, second.incarnation,
        "OW: recreated store retained incarnation"
    );
    drop(consumer);
    let (root, keys) = fixture.stop().await;
    let store = crate::common::read_origin_store(&root.join("data"));
    assert_eq!(
        store.incarnation, third.incarnation,
        "OS: recreated identity"
    );
    assert!(
        store
            .send_log
            .iter()
            .any(|(state, _, incarnation, seq, _)| state == "recorded"
                && incarnation == &third.incarnation
                && *seq == third.seq as i64),
        "OS: last call not settled"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

fn settled_status() -> ServeAction {
    ServeAction::EffectStatusResult {
        status: fed_core::frame::EffectStatusKind::Recorded,
        kind: Some(fed_core::frame::CallFrameKind::Response),
        body_omitted: false,
        ledger_complete: true,
        body: Some(json!({"content": [{"type": "text", "text": "ok"}], "isError": false})),
    }
}

/// MUTATION: lengthen the staleness window in fed-core/session.rs; the origin
/// fails to reap the silent peer within 12 advertised keepalive intervals.
#[tokio::test]
#[ignore = "builds a sibling daemon and waits for a peer-clock partition"]
async fn origin_4_2_keepalive_loss_pure() {
    let fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![{
            let mut entry = ListeningPeer::catalog_entry("n", true, false);
            entry["tools"][0]["execution_mode"] = json!("pure");
            entry
        }])
        .await;
    let route = route_open(&mut consumer, &fixture.module_id, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let call =
        tokio::spawn(
            async move { tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await },
        );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !call_records(log).is_empty())
        .await;
    let call_at = log.iter().find(|r| matches!(&r.event, WireEvent::Received(f) if matches!(f.header, FedHeader::Call { .. }))).unwrap().at;
    fixture.peer.partition(fixture.session);
    let partition = fixture
        .peer
        .wait_for(T, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;
    let mark = partition
        .iter()
        .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        .unwrap()
        .at;
    let last_outbound = partition
        .iter()
        .rfind(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Sent(_)))
        .unwrap()
        .at;
    assert!(last_outbound >= call_at - T * 2);
    let deadline = mark + T * 12;
    let mut next = Instant::now() + T;
    let eof = loop {
        let log = fixture.peer.log();
        if let Some(row) = log
            .iter()
            .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        {
            break row.at;
        }
        assert!(
            Instant::now() < deadline,
            "OW: partition missed 12T peer-clock poll cap"
        );
        tokio::time::sleep_until(next.min(deadline)).await;
        next += T;
    };
    assert!(
        eof >= last_outbound + T * 3,
        "OW: reaped before 3T of peer silence"
    );
    assert!(eof <= deadline, "OW: reaped after 12T poll cap");
    let terminal = tokio::time::timeout(READ_TIMEOUT, call)
        .await
        .expect("OC call bounded")
        .unwrap();
    assert_eq!(terminal.header.ty, FrameType::Error);
    assert_eq!(
        error_code(&terminal),
        "fed_partition",
        "OC: pure lost session"
    );
    let message = String::from_utf8_lossy(&terminal.body);
    // A reaped provider can force-cancel before the dropped-reply path runs
    // (runtime.rs:15141-15146 versus :15225). Either message means the pure
    // call's outcome is unknown; the protocol requires the partition code.
    assert!(message.contains("fed_partition"), "OC: {message}");
    assert!(
        !message.contains("[effect:"),
        "OC: pure call acquired an effect suffix: {message}"
    );
    let (root, keys) = fixture.stop().await;
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// MUTATION: return the bare force-cancel error in runtime.rs instead of
/// `ambiguous_error(true, effect, ...)`; the consumer loses the effect id
/// needed to reconcile the ledgered call.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and waits for a peer-clock partition/redial"]
async fn origin_4_1_keepalive_loss_ledgered() {
    let fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let route = route_open(&mut consumer, &fixture.module_id, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let call =
        tokio::spawn(
            async move { tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await },
        );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !call_records(log).is_empty())
        .await;
    let effect = call_records(&log)[0].1.clone();
    fixture.peer.partition(fixture.session);
    let partition = fixture
        .peer
        .wait_for(T, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;
    let mark = partition
        .iter()
        .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        .unwrap()
        .at;
    let last_outbound = partition
        .iter()
        .rfind(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Sent(_)))
        .unwrap()
        .at;
    let deadline = mark + T * 12;
    let mut next = Instant::now() + T;
    let eof = loop {
        let log = fixture.peer.log();
        if let Some(row) = log
            .iter()
            .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        {
            break row.at;
        }
        assert!(
            Instant::now() < deadline,
            "OW: no partition by 12T peer-clock cap"
        );
        tokio::time::sleep_until(next.min(deadline)).await;
        next += T;
    };
    assert!(eof >= last_outbound + T * 3, "OW: premature partition");
    assert!(eof <= deadline, "OW: late partition");
    let terminal = tokio::time::timeout(READ_TIMEOUT, call)
        .await
        .expect("OC terminal bounded")
        .unwrap();
    assert_eq!(terminal.header.ty, FrameType::Error);
    assert_eq!(
        error_code(&terminal),
        "fed_partition",
        "OC: ledgered lost session"
    );
    let body = String::from_utf8_lossy(&terminal.body);
    assert!(
        body.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "OC ledgered effect suffix missing: {body}"
    );
    // Leave every effect-status query unanswered on every session so recovery
    // cannot settle this row. Wait for a redial query before stopping the child
    // and reading the origin store.
    fixture.peer.wait_for(SETUP_TIMEOUT, |log| log.iter().any(|r| r.session_id > fixture.session && matches!(&r.event, WireEvent::Received(f) if matches!(&f.header, FedHeader::EffectStatus { effect: query } if query == &effect)))).await;
    let (root, keys) = fixture.stop().await;
    let store = crate::common::read_origin_store(&root.join("data"));
    assert!(
        store
            .send_log
            .iter()
            .any(
                |(state, _, incarnation, seq, _)| (state == "intent" || state == "sent")
                    && incarnation == &effect.incarnation
                    && *seq == effect.seq as i64
            ),
        "OS: unanswered effect settled"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// MUTATION: publish seq2 as confirmed in runtime.rs after its call is sent;
/// the peer then reads seq2 instead of the settled seq1 before EOF.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and inspects its stopped origin store"]
async fn origin_4_3_keepalive_loss_watermark() {
    let fixture = Fixture::new(16 * 1024 * 1024).await;
    let mut consumer = fixture
        .catalog(vec![ListeningPeer::catalog_entry("n", true, false)])
        .await;
    let first = settled_call(&fixture, &mut consumer, 1).await;
    fixture.peer.script_status(first.clone(), settled_status());
    let route = route_open(&mut consumer, &fixture.module_id, 10, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let call =
        tokio::spawn(
            async move { tool_call(&mut consumer, route, 11, "write", READ_TIMEOUT).await },
        );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| call_records(log).len() == 2)
        .await;
    let second = call_records(&log)[1].1.clone();
    assert_eq!(first.incarnation, second.incarnation);
    assert!(second.seq > first.seq);
    fixture.peer.partition(fixture.session);
    let partition = fixture
        .peer
        .wait_for(T, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;
    let mark = partition
        .iter()
        .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        .unwrap()
        .at;
    let deadline = mark + T * 12;
    let mut next = Instant::now() + T;
    let log = loop {
        let log = fixture.peer.log();
        if log
            .iter()
            .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        {
            break log;
        }
        assert!(Instant::now() < deadline, "OW: no EOF within 12T");
        tokio::time::sleep_until(next.min(deadline)).await;
        next += T;
    };
    let second_call = log.iter().position(|r| matches!(&r.event, WireEvent::Received(f) if matches!(&f.header, FedHeader::Call { effect, .. } if effect == &second))).unwrap();
    let eof = log
        .iter()
        .position(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        .unwrap();
    let after_second: Vec<_> = log[second_call + 1..eof]
        .iter()
        .filter_map(|r| match &r.event {
            WireEvent::Received(f) if r.session_id == fixture.session => match &f.header {
                FedHeader::Keepalive {
                    confirmed_watermark,
                    ..
                } => Some(confirmed_watermark),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert!(
        !after_second.is_empty(),
        "OW: no origin keepalive after unanswered seq2 before EOF"
    );
    assert!(
        after_second
            .iter()
            .all(|watermark| *watermark == &Some(first.clone())),
        "OW: seq2 was confirmed before settlement: {after_second:?}"
    );
    let terminal = tokio::time::timeout(READ_TIMEOUT, call)
        .await
        .expect("OC terminal bounded")
        .unwrap();
    assert_eq!(
        error_code(&terminal),
        "fed_partition",
        "OC: lost ledgered call"
    );
    fixture.peer.wait_for(SETUP_TIMEOUT, |log| log.iter().any(|r| r.session_id > fixture.session && matches!(&r.event, WireEvent::Received(f) if matches!(&f.header, FedHeader::EffectStatus { effect } if effect == &second)))).await;
    let (root, keys) = fixture.stop().await;
    let store = crate::common::read_origin_store(&root.join("data"));
    assert!(
        store
            .send_log
            .iter()
            .any(|(state, _, incarnation, seq, _)| state == "recorded"
                && incarnation == &first.incarnation
                && *seq == first.seq as i64),
        "OS: seq1 was not recorded"
    );
    assert!(
        store
            .send_log
            .iter()
            .any(
                |(state, _, incarnation, seq, _)| (state == "intent" || state == "sent")
                    && incarnation == &second.incarnation
                    && *seq == second.seq as i64
            ),
        "OS: seq2 unexpectedly settled"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}
