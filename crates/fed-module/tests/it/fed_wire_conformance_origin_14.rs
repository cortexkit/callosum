#![forbid(unsafe_code)]
//! Origin-side observations use three channels: the local consumer result
//! (OC), the session-stamped peer wire log (OW), and the stopped origin store (OS).

use std::{path::PathBuf, time::Duration};

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord};
use crate::common::{
    assert_origin_effect_unsettled, callosum_daemon_config, catalog_modules, connect_consumer,
    count_origin_send_log_rows, route_open, start_daemon_in, tool_call, OriginRig,
    ScriptedOriginKeys, TempDir,
};
use fed_core::{
    frame::{EffectRef, FedHeader},
    session::HelloParams,
};
use serde_json::{json, Value};
use subc_protocol::FrameType;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = crate::common::conformance_peer::HANG_TIMEOUT;
const T: Duration = Duration::from_millis(1000);
// Only allow timestamp/start-point skew; host load makes expiry later, not earlier.
const CLOCK_SKEW_SLACK: Duration = Duration::from_millis(250);

struct Fixture {
    subc: PathBuf,
    peer: ListeningPeer,
    origin: OriginRig,
    module_id: String,
    session: u64,
}

impl Fixture {
    async fn new(body_cap: u64) -> Self {
        Self::with_loss_budgets(body_cap, 300_000, 90_000).await
    }

    async fn with_loss_budgets(body_cap: u64, deadline_ms: u64, reconnect_grace_ms: u64) -> Self {
        let subc = crate::common::ckdev_subc();
        let keys = ScriptedOriginKeys::new("fed-origin-14-keys");
        let hello = HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: body_cap,
            max_in_flight: 64,
            keepalive_interval_ms: T.as_millis() as u64,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: "scripted-peer".into(),
            features: vec!["effects-v1".into()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        let peer = ListeningPeer::bind(&keys.peer_key, &keys.origin_pub, hello).await;
        let profile = keys.origin_fixture(
            &peer.address().to_string(),
            json!({
                "keepalive_interval_ms": T.as_millis() as u64,
                "max_body_bytes": body_cap,
                "default_deadline_ms": deadline_ms,
                "reconnect_grace_ms": reconnect_grace_ms,
            }),
        );
        let config = callosum_daemon_config(&profile);
        let module_id = format!("fed:{}:n", keys.peer_fp);
        let daemon = crate::common::start_daemon_with_computer_peer(
            &subc,
            "fed-origin-14",
            config.clone(),
            SETUP_TIMEOUT,
            &keys.peer_pub,
        )
        .await;
        let origin = OriginRig {
            daemon,
            config,
            key_dir: keys.dir,
            peer_pub: keys.peer_pub,
        };
        let log = peer
            .wait_for("initial peer hello", |log| {
                log.iter().any(|r| matches!(r.event, WireEvent::Hello))
            })
            .await;
        let session = log
            .iter()
            .find(|r| matches!(r.event, WireEvent::Hello))
            .unwrap()
            .session_id;
        Self {
            subc,
            peer,
            origin,
            module_id,
            session,
        }
    }

    async fn catalog(&self, entries: Vec<Value>) -> tokio::net::TcpStream {
        self.peer
            .catalog(self.session, self.session, &json!({ "modules": entries }));
        let sent = self.peer.wait_for("peer catalog sent", |log| log.iter().any(|r| r.session_id == self.session && matches!(r.event, WireEvent::Sent(ref f) if matches!(f.header, FedHeader::Catalog { generation } if generation == self.session)))).await;
        let at = sent.iter().find(|r| r.session_id == self.session && matches!(r.event, WireEvent::Sent(ref f) if matches!(f.header, FedHeader::Catalog { generation } if generation == self.session))).unwrap().at;
        let deadline = at + SETUP_TIMEOUT;
        let mut consumer = connect_consumer(&self.origin.daemon.connection_file).await;
        let mut corr = 1000;
        loop {
            let modules = tokio::time::timeout_at(
                deadline,
                catalog_modules(&mut consumer, corr, READ_TIMEOUT),
            )
            .await
            .expect("timed out awaiting re-exported N in consumer catalog");
            if modules.iter().any(|m| m["module_id"] == self.module_id) {
                return consumer;
            }
            assert!(
                Instant::now() < deadline,
                "timed out awaiting re-exported N: {modules:?}"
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
            key_dir,
            peer_pub,
        } = origin;
        let root = OriginRig::stop_retaining(daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
        if recreate {
            std::fs::remove_dir_all(root.join("data")).expect("replace only the origin store");
            crate::common::seed_computer_roster(
                &root,
                fed_core::identity::PublicKey::from_hex(&peer_pub).unwrap(),
            );
        }
        let daemon = start_daemon_in(&subc, root, None, config.clone(), SETUP_TIMEOUT).await;
        let log = peer
            .wait_for("restarted peer hello", |log| {
                log.iter()
                    .any(|r| r.session_id > old_session && matches!(r.event, WireEvent::Hello))
            })
            .await;
        let session = log
            .iter()
            .find(|r| r.session_id > old_session && matches!(r.event, WireEvent::Hello))
            .unwrap()
            .session_id;
        Self {
            subc,
            peer,
            origin: OriginRig {
                daemon,
                config,
                key_dir,
                peer_pub,
            },
            module_id,
            session,
        }
    }

    async fn stop(self) -> (PathBuf, TempDir) {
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
        .wait_for("origin call to re-exported module", |log| {
            !call_records(log).is_empty()
        })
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
    fixture
        .peer
        .wait_for("origin keepalive before deterministic-dial anchor", |log| {
            log.iter().any(|r| {
                r.session_id == fixture.session
                    && matches!(&r.event,
            WireEvent::Received(f) if matches!(f.header, FedHeader::Keepalive { .. }))
            })
        })
        .await;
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
        .wait_for("origin call to re-exported module", |log| {
            !call_records(log).is_empty()
        })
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
        .wait_for("origin call to re-exported module", |log| {
            !call_records(log).is_empty()
        })
        .await;
    let calls = call_records(&log);
    assert_eq!(
        calls.len(),
        1,
        "OW: call frame before later origin call anchor"
    );
    assert_eq!(
        calls[0].0, fixture.session,
        "the body refusal must leave the session usable"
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
    // After a restart that keeps the store, the peer's saved catalog is
    // re-exported before the new session is installed, so the module is
    // visible while calls to it still answer `fed_peer_away`. That refusal
    // comes before admission (no effect id, no send-log row), so asking again
    // until the session is installed changes nothing the test checks.
    let ready_by = Instant::now() + SETUP_TIMEOUT;
    let mut attempt = corr + 1;
    let terminal = loop {
        let terminal = tool_call(consumer, route, attempt, "write", READ_TIMEOUT).await;
        if terminal.header.ty == FrameType::Error
            && error_code(&terminal) == "fed_peer_away"
            && Instant::now() < ready_by
        {
            attempt += 10_000;
            tokio::time::sleep(T).await;
            continue;
        }
        break terminal;
    };
    assert_eq!(
        terminal.header.ty,
        FrameType::Response,
        "OC: {}",
        String::from_utf8_lossy(&terminal.body)
    );
    let log = fixture
        .peer
        .wait_for("settled origin call", |log| {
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
    fixture.peer.wait_for("settled watermark keepalive", |log| log.iter().any(|r| r.session_id == fixture.session && matches!(&r.event,
        WireEvent::Received(f) if matches!(&f.header, FedHeader::Keepalive { confirmed_watermark: Some(mark), .. } if mark == &effect)))).await;
    effect
}

/// Every start sends under a fresh effect incarnation, whether the store was
/// kept or recreated, so a store restored from a backup can't reuse an effect id
/// (fed-wire §8.8). Sequence numbers keep coming from the store's counter.
/// MUTATION: skip minting the effect incarnation in `FedStore::open_for_serving`;
/// the peer sees the old incarnation after a restart with the store kept.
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
    assert_ne!(
        second.incarnation, first.incarnation,
        "OW: a restart with the store kept reused the effect incarnation"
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
        store.effect_incarnation, third.incarnation,
        "OS: stored effect incarnation"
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

/// MUTATION: prevent the staleness reaper from closing a silent peer; the
/// EOF barrier fails under this test's name. The timer's lower-bound check
/// separately rejects premature reaping.
#[tokio::test]
#[ignore = "builds a sibling daemon and waits for a peer-clock partition"]
async fn origin_4_2_keepalive_loss_pure() {
    let fixture = Fixture::with_loss_budgets(16 * 1024 * 1024, 300_000, 1_000).await;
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
        .wait_for("origin call to re-exported module", |log| {
            !call_records(log).is_empty()
        })
        .await;
    let effect = call_records(&log)[0].1.clone();
    let call_index = log.iter().position(|r| matches!(&r.event, WireEvent::Received(f) if matches!(f.header, FedHeader::Call { .. }))).unwrap();
    let live = fixture
        .peer
        .wait_for("peer keepalive after unanswered pure call", |log| {
            log.iter().skip(call_index + 1).any(|r| {
                r.session_id == fixture.session
                    && matches!(&r.event,
            WireEvent::Sent(f) if matches!(f.header, FedHeader::Keepalive { .. }))
            })
        })
        .await;
    let keepalive_index = live.iter().enumerate().skip(call_index + 1).find(|(_, r)|
        r.session_id == fixture.session && matches!(&r.event, WireEvent::Sent(f) if matches!(f.header, FedHeader::Keepalive { .. }))
    ).unwrap().0;
    assert!(
        call_index < keepalive_index,
        "OW: live keepalive must follow the unanswered call"
    );
    // A sent pure call has no recoverable outcome. Let grace expire without a
    // usable successor so the local reply identifies the lost call.
    fixture.peer.reject_successor_handshakes();
    fixture.peer.partition(fixture.session);
    let partition = fixture
        .peer
        .wait_for("peer partition barrier", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;

    let last_outbound = partition
        .iter()
        .rfind(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Sent(_)))
        .unwrap()
        .at;

    let log = fixture
        .peer
        .wait_for("EOF after peer partition", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
    let eof_index = log
        .iter()
        .position(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        .unwrap();
    let eof = log[eof_index].at;
    let partition_index = log
        .iter()
        .position(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        .unwrap();
    assert!(
        keepalive_index < partition_index && partition_index < eof_index,
        "OW: live keepalive, partition and EOF must occur in that order"
    );
    // The daemon emits no staleness-expiry signal and its clock is out of
    // process. Anchor at the peer's last completed frame write before the
    // partition. Slack covers only skew between that timestamp and the daemon's
    // timer start; load cannot break a lower bound. There is no upper assertion.
    assert!(
        eof >= last_outbound + T * 3 - CLOCK_SKEW_SLACK,
        "OW: reaped before minimum peer silence"
    );
    let terminal = tokio::time::timeout(READ_TIMEOUT, call)
        .await
        .expect("OC terminal for partitioned pure call")
        .unwrap();
    assert_eq!(terminal.header.ty, FrameType::Error);
    assert_eq!(
        error_code(&terminal),
        "fed_partition",
        "OC: pure lost session"
    );
    let message = String::from_utf8_lossy(&terminal.body);
    // The peer received the call but retains no outcome to recover later.
    // The local partition error must identify what it may have run.
    assert!(message.contains("fed_partition"), "OC: {message}");
    assert!(
        message.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "OC: sent pure call lost its effect suffix: {message}"
    );
    let (root, keys) = fixture.stop().await;
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// Losing a computer session leaves the ledgered call unresolved. Only
/// reconciliation can settle it, not the local consumer deadline.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and waits for a peer-clock partition/redial"]
async fn origin_4_1_keepalive_loss_ledgered() {
    let fixture = Fixture::with_loss_budgets(16 * 1024 * 1024, 4_000, 90_000).await;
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
        .wait_for("origin call to re-exported module", |log| {
            !call_records(log).is_empty()
        })
        .await;
    let effect = call_records(&log)[0].1.clone();
    fixture.peer.hold_incomplete_recovery(&effect);
    fixture.peer.partition(fixture.session);
    let partition = fixture
        .peer
        .wait_for("peer partition barrier", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;

    let last_outbound = partition
        .iter()
        .rfind(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Sent(_)))
        .unwrap()
        .at;
    let log = fixture
        .peer
        .wait_for("EOF after ledgered peer partition", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
    let partition_index = log
        .iter()
        .position(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        .unwrap();
    let eof_index = log
        .iter()
        .position(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        .unwrap();
    assert!(
        partition_index < eof_index,
        "OW: partition must precede ledgered EOF"
    );
    let eof = log[eof_index].at;
    // No observable expiry signal crosses the daemon boundary. Anchor at the
    // peer's last completed frame write. Slack covers only timestamp/timer-start
    // skew, not scheduling delay: load cannot break a lower bound. The wire
    // barrier alone stops a hang, with no upper elapsed-time assertion.
    assert!(
        eof >= last_outbound + T * 3 - CLOCK_SKEW_SLACK,
        "OW: premature partition"
    );
    let terminal = tokio::time::timeout(READ_TIMEOUT, call)
        .await
        .expect("OC terminal for partitioned call")
        .unwrap();
    assert_eq!(terminal.header.ty, FrameType::Error);
    assert_eq!(
        error_code(&terminal),
        "fed_deadline",
        "OC: ledgered lost session"
    );
    let body = String::from_utf8_lossy(&terminal.body);
    assert!(
        body.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "OC ledgered effect suffix missing: {body}"
    );
    assert_origin_effect_unsettled(&fixture.origin.daemon, &effect);
    fixture
        .peer
        .release_incomplete_recovery(fixture.session, &effect)
        .await;
    let (root, keys) = fixture.stop().await;
    let store = crate::common::read_origin_store(&root.join("data"));
    assert!(
        store
            .send_log
            .iter()
            .any(|(state, _, incarnation, seq, _)| state == "ambiguous"
                && incarnation == &effect.incarnation
                && *seq == effect.seq as i64),
        "OS: recovery without proof of non-execution did not settle ambiguous"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}

/// MUTATION: publish seq2 as confirmed in runtime.rs after its call is sent;
/// the peer then reads seq2 instead of the settled seq1 before EOF.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a sibling daemon and inspects its stopped origin store"]
async fn origin_4_3_keepalive_loss_watermark() {
    let fixture = Fixture::with_loss_budgets(16 * 1024 * 1024, 4_000, 90_000).await;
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
        .wait_for("second origin call before partition", |log| {
            call_records(log).len() == 2
        })
        .await;
    let second = call_records(&log)[1].1.clone();
    assert_eq!(first.incarnation, second.incarnation);
    assert!(second.seq > first.seq);
    fixture.peer.hold_incomplete_recovery(&second);
    fixture.peer.partition(fixture.session);
    fixture
        .peer
        .wait_for("peer partition barrier", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Partition))
        })
        .await;

    let log = fixture
        .peer
        .wait_for("EOF after watermark peer partition", |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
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
        .expect("OC terminal for partitioned call")
        .unwrap();
    assert_eq!(
        error_code(&terminal),
        "fed_deadline",
        "OC: lost ledgered call"
    );
    let body = String::from_utf8_lossy(&terminal.body);
    assert!(
        body.contains(&format!("[effect:{}:{}]", second.incarnation, second.seq)),
        "OC seq2 effect suffix missing: {body}"
    );
    assert_origin_effect_unsettled(&fixture.origin.daemon, &second);
    fixture
        .peer
        .release_incomplete_recovery(fixture.session, &second)
        .await;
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
            .any(|(state, _, incarnation, seq, _)| state == "ambiguous"
                && incarnation == &second.incarnation
                && *seq == second.seq as i64),
        "OS: recovery without proof of non-execution did not settle seq2 ambiguous"
    );
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(keys);
}
