#![forbid(unsafe_code)]
//! §14c origin vectors: OC is the consumer terminal, OW the scripted peer's
//! session-stamped wire record, OS the read-only store after the child exits.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord};
use crate::common::{
    catalog_modules, connect_consumer, fed_init, rig_profile, route_open, start_daemon_in,
    stop_daemon_retaining, tool_call, unique_temp_dir,
};
use fed_core::frame::{EffectRef, EffectStatusKind, FedHeader};
use fed_core::session::HelloParams;
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use subc_protocol::FrameType;
use tokio::{net::TcpStream, time::Instant};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = crate::common::conformance_peer::HANG_TIMEOUT;
const T: Duration = Duration::from_millis(1000);

struct Rig {
    bin: PathBuf,
    keys: PathBuf,
    peer_fp: String,
    epoch: String,
    module: String,
    peer: ListeningPeer,
    daemon: crate::common::DaemonRig,
    config: Value,
}

fn hello(epoch: String) -> HelloParams {
    HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: T.as_millis() as u64,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: epoch,
        device_name: "scripted-peer".into(),
        features: vec!["effects-v1".into()],
        connection_attempt_id: None,
    }
}

fn has_hello(log: &[WireRecord], n: u64) -> bool {
    log.iter()
        .any(|r| r.session_id == n && matches!(r.event, WireEvent::Hello))
}

fn call(log: &[WireRecord], n: u64) -> Option<EffectRef> {
    log.iter().find_map(|r| match &r.event {
        WireEvent::Received(frame) if r.session_id == n => match &frame.header {
            FedHeader::Call { effect, .. } => Some(effect.clone()),
            _ => None,
        },
        _ => None,
    })
}

fn query(log: &[WireRecord], n: u64, effect: &EffectRef) -> bool {
    log.iter().any(|r| r.session_id == n && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect: e } if e == effect)))
}

async fn first_session(peer: &ListeningPeer) -> u64 {
    let log = peer
        .wait_for("initial peer hello", |l| has_hello(l, 1))
        .await;
    log.iter()
        .find(|r| matches!(r.event, WireEvent::Hello))
        .unwrap()
        .session_id
}

async fn setup(label: &str) -> Rig {
    let bin = crate::common::ckdev_subc();
    let keys = unique_temp_dir(label);
    std::fs::create_dir_all(&keys).unwrap();
    let origin_key = keys.join("origin.key");
    let (origin_pub, _) = fed_init(&origin_key);
    let peer_key = keys.join("peer.key");
    let (peer_pub, peer_fp) = fed_init(&peer_key);
    let epoch = uuid::Uuid::new_v4().to_string();
    let peer = ListeningPeer::bind(&peer_key, &origin_pub, hello(epoch.clone())).await;
    let module = format!("fed:{peer_fp}:vector");
    let profile = keys.join("profile.json");
    let root = keys.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        &profile,
        serde_json::to_vec(&rig_profile(json!({
            "device_key_path": origin_key,
            "listen_addr": "127.0.0.1:0",
            "peers": [{"name":"scripted", "public_key_hex":peer_pub, "verified":true,
                "address":peer.address().to_string(), "keepalive_interval_ms":T.as_millis() as u64,
                "bind_identity":{"project_root":root,"session":"scripted-peer"}}]
        })))
        .unwrap(),
    )
    .unwrap();
    let config = json!({"version":1,"storage":{"backend":"sqlite"},
        "modules":{"callosum":{"program":crate::common::ckdev_callosum(),
        "env":{"FED_PROFILE":profile},"reserved":true,"reserved_prefixes":["fed:"]}}});
    let daemon = start_daemon_in(
        &bin,
        unique_temp_dir(label),
        None,
        config.clone(),
        SETUP_TIMEOUT,
    )
    .await;
    let id = first_session(&peer).await;
    peer.catalog(
        id,
        1,
        &json!({"modules":[ListeningPeer::catalog_entry("vector",true,false)]}),
    );
    Rig {
        bin,
        keys,
        peer_fp,
        epoch,
        module,
        peer,
        daemon,
        config,
    }
}

async fn consumer(rig: &Rig) -> (TcpStream, (u16, u32)) {
    let mut stream = connect_consumer(&rig.daemon.connection_file).await;
    let until = Instant::now() + SETUP_TIMEOUT;
    loop {
        let modules =
            tokio::time::timeout_at(until, catalog_modules(&mut stream, 100, READ_TIMEOUT))
                .await
                .expect("timed out awaiting vector re-export in consumer catalog");
        if modules.iter().any(|m| m["module_id"] == rig.module) {
            break;
        }
        assert!(Instant::now() < until, "re-export absent: {modules:?}");
        tokio::time::sleep_until((Instant::now() + T).min(until)).await;
    }
    let route = route_open(&mut stream, &rig.module, 101, READ_TIMEOUT).await;
    (stream, route)
}

fn oc(frame: &subc_protocol::frame::Frame, code: &str, effect: &EffectRef) {
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "OC: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body = String::from_utf8_lossy(&frame.body);
    assert!(
        body.contains(code)
            && body.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "OC: {body}"
    );
}

fn databases(path: &Path, result: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            databases(&entry.unwrap().path(), result);
        }
    } else if path
        .extension()
        .is_some_and(|ext| ext == "db" || ext == "sqlite")
    {
        result.push(path.to_owned());
    }
}

fn store(path: &Path) -> Connection {
    let mut paths = Vec::new();
    databases(&path.join("data"), &mut paths);
    paths
        .into_iter()
        .find_map(|p| {
            let db = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
            db.prepare("SELECT state FROM send_log LIMIT 1").ok()?;
            Some(db)
        })
        .expect("read-only origin send_log store")
}

fn row(db: &Connection, effect: &EffectRef) -> (String, String) {
    db.query_row(
        "SELECT state, peer_ledger_epoch FROM send_log WHERE incarnation=?1 AND seq=?2",
        (&effect.incarnation, effect.seq),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

fn poison(db: &Connection, fp: &str, epoch: &str) -> i64 {
    db.query_row(
        "SELECT count(*) FROM peer_epoch_poison WHERE peer_fp=?1 AND peer_ledger_epoch=?2",
        (fp, epoch),
        |r| r.get(0),
    )
    .unwrap()
}

async fn stop(rig: crate::common::DaemonRig) -> PathBuf {
    stop_daemon_retaining(rig, SETUP_TIMEOUT).await
}

async fn redial(peer: &ListeningPeer, after: u64) -> u64 {
    let log = peer
        .wait_for("successor peer hello", |l| {
            l.iter()
                .any(|r| r.session_id > after && matches!(r.event, WireEvent::Hello))
        })
        .await;
    log.iter()
        .find(|r| r.session_id > after && matches!(r.event, WireEvent::Hello))
        .unwrap()
        .session_id
}

async fn next_call(peer: &ListeningPeer, id: u64) -> EffectRef {
    let log = peer
        .wait_for("origin call on peer session", |l| call(l, id).is_some())
        .await;
    call(&log, id).unwrap()
}

/// `before_partition` runs once the call is on the wire and before the partition
/// starts. Anything the next session depends on (its hello, scripted status
/// answers) must be set there: the origin redials about a second after the
/// partition closes the session, so state set after this returns can arrive
/// after the redial has already happened.
async fn partitioned_call(rig: &Rig, before_partition: impl FnOnce(&EffectRef)) -> EffectRef {
    let (mut stream, route) = consumer(rig).await;
    let task =
        tokio::spawn(
            async move { tool_call(&mut stream, route, 102, "write", READ_TIMEOUT).await },
        );
    let id = first_session(&rig.peer).await;
    let effect = next_call(&rig.peer, id).await;
    before_partition(&effect);
    rig.peer.partition(id);
    rig.peer
        .wait_for("partitioned session EOF", |l| {
            l.iter()
                .any(|r| r.session_id == id && matches!(r.event, WireEvent::Eof))
        })
        .await;
    let outcome = tokio::time::timeout(READ_TIMEOUT, task)
        .await
        .expect("partition consumer")
        .unwrap();
    assert_eq!(outcome.header.ty, FrameType::Error);
    assert!(String::from_utf8_lossy(&outcome.body).contains("fed_partition"));
    effect
}

fn not_found() -> ServeAction {
    ServeAction::EffectStatusResult {
        status: EffectStatusKind::NotFound,
        kind: None,
        body_omitted: false,
        ledger_complete: true,
        body: None,
    }
}

async fn settled_anchor(peer: &ListeningPeer, id: u64, effect: &EffectRef) {
    peer.wait_for("settled watermark keepalive", |l| l.iter().any(|r| r.session_id == id && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header, FedHeader::Keepalive { confirmed_watermark: Some(w), .. } if w == effect)))).await;
}

/// MUTATION: in recovery.rs, settle a new-epoch complete NotFound as not_sent;
/// the old-epoch request must remain ambiguous.
#[tokio::test]
#[ignore = "builds sibling daemon and exercises loopback federation"]
async fn origin_14c_1_epoch_honesty() {
    let rig = setup("origin-epoch").await;
    let fresh = uuid::Uuid::new_v4().to_string();
    let effect = partitioned_call(&rig, |effect| {
        rig.peer.next_hello(hello(fresh.clone()));
        rig.peer.script_status(effect.clone(), not_found());
    })
    .await;
    let id = redial(&rig.peer, 1).await;
    rig.peer
        .wait_for("recovery query and status reply", |l| {
            query(l, id, &effect)
                && l.iter().any(|r| {
                    r.session_id == id
                        && matches!(&r.event,
        WireEvent::Sent(frame) if matches!(&frame.header,FedHeader::EffectStatusResult { .. }))
                })
        })
        .await;
    rig.peer
        .wait_for("origin keepalive on successor", |l| {
            l.iter().any(|r| {
                r.session_id == id
                    && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,FedHeader::Keepalive { .. }))
            })
        })
        .await;
    let path = stop(rig.daemon).await;
    let db = store(&path);
    assert_eq!(row(&db, &effect), ("ambiguous".into(), rig.epoch));
    assert_eq!(poison(&db, &rig.peer_fp, &fresh), 0);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(rig.keys).unwrap();
}

/// MUTATION: in runtime.rs, settle a fed_cancelled terminal instead of handing
/// it to recovery; the send-log row must remain unsettled.
#[tokio::test]
#[ignore = "builds sibling daemon and exercises loopback federation"]
async fn origin_14c_3_non_settling_terminal() {
    advisory(false).await;
}

/// MUTATION: in runtime.rs, ignore body_omitted in nonsettling_terminal;
/// the replay must still produce fed_dispatch_ambiguous without settling.
#[tokio::test]
#[ignore = "builds sibling daemon and exercises loopback federation"]
async fn origin_14c_5_omitted_body_replay() {
    advisory(true).await;
}

async fn advisory(omitted: bool) {
    let rig = setup("origin-advisory").await;
    let id = first_session(&rig.peer).await;
    rig.peer.script_call(if omitted {
        ServeAction::ReplyBodyOmitted
    } else {
        ServeAction::Error("fed_cancelled".into())
    });
    let (mut stream, route) = consumer(&rig).await;
    let task =
        tokio::spawn(
            async move { tool_call(&mut stream, route, 102, "write", READ_TIMEOUT).await },
        );
    let effect = next_call(&rig.peer, id).await;
    let result = task.await.unwrap();
    oc(
        &result,
        if omitted {
            "fed_dispatch_ambiguous"
        } else {
            "fed_cancelled"
        },
        &effect,
    );
    if omitted {
        assert!(
            String::from_utf8_lossy(&result.body).contains("peer replay omitted the terminal body")
        );
    }
    rig.peer.script_status(effect.clone(), ServeAction::Silence);
    // Recovery may stay on this session or fence it and redial. Observe
    // progress after the advisory in either case; a missing event is a named
    // failure, never an ignored short timeout that silently passes the vector.
    let after_terminal = rig.peer.log().len();
    rig.peer
        .wait_for(
            "keepalive or recovery query after nonsettling terminal",
            |l| {
                l.iter().skip(after_terminal).any(|r| {
                    matches!(&r.event,
            WireEvent::Received(frame) if matches!(&frame.header, FedHeader::Keepalive { .. })
                || matches!(&frame.header, FedHeader::EffectStatus { effect: e } if e == &effect))
                })
            },
        )
        .await;
    let path = stop(rig.daemon).await;
    assert!(matches!(
        row(&store(&path), &effect).0.as_str(),
        "intent" | "sent"
    ));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(rig.keys).unwrap();
}

/// MUTATION: in recovery.rs, skip poison_peer_epoch after a same-epoch
/// complete miss for a recorded sentinel; OS must retain the poison row.
#[tokio::test]
#[ignore = "builds sibling daemon and exercises loopback federation"]
async fn origin_14c_7_regression_tripwire() {
    let mut rig = setup("origin-poison").await;
    let id = first_session(&rig.peer).await;
    rig.peer.script_call(ServeAction::Response(
        json!({"content":[{"type":"text","text":"ok"}],"isError":false}),
    ));
    let (mut stream, route) = consumer(&rig).await;
    let result = tool_call(&mut stream, route, 102, "write", READ_TIMEOUT).await;
    assert_eq!(result.header.ty, FrameType::Response);
    let effect = next_call(&rig.peer, id).await;
    settled_anchor(&rig.peer, id, &effect).await;
    rig.peer.script_status(effect.clone(), not_found());
    rig.peer.drop_stream(id);
    let redial_id = redial(&rig.peer, id).await;
    rig.peer
        .wait_for("recorded sentinel recovery query", |l| {
            query(l, redial_id, &effect)
        })
        .await;
    let path = stop(rig.daemon).await;
    assert_eq!(poison(&store(&path), &rig.peer_fp, &rig.epoch), 1);
    rig.daemon = start_daemon_in(
        &rig.bin,
        path.clone(),
        None,
        rig.config.clone(),
        SETUP_TIMEOUT,
    )
    .await;
    let restarted = redial(&rig.peer, redial_id).await;
    assert!(has_hello(&rig.peer.log(), restarted));
    let path = stop(rig.daemon).await;
    assert_eq!(poison(&store(&path), &rig.peer_fp, &rig.epoch), 1);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(rig.keys).unwrap();
}

/// MUTATION: in runtime.rs, classify a peer-sent fed_busy as Ambiguous;
/// a rejected call must settle not_sent.
#[tokio::test]
#[ignore = "builds sibling daemon and exercises loopback federation"]
async fn origin_14c_15_busy_settles_not_sent() {
    let rig = setup("origin-busy").await;
    let id = first_session(&rig.peer).await;
    let (mut stream, route) = consumer(&rig).await;
    rig.peer.script_call(ServeAction::Error("fed_busy".into()));
    let first = tool_call(&mut stream, route, 102, "write", READ_TIMEOUT).await;
    let effect = next_call(&rig.peer, id).await;
    // Peer terminals are relayed without an effect suffix; only origin-authored
    // ambiguity errors add one (runtime.rs:15483-15499,15566).
    assert_eq!(first.header.ty, FrameType::Error);
    assert!(String::from_utf8_lossy(&first.body).contains("fed_busy"));
    settled_anchor(&rig.peer, id, &effect).await;
    rig.peer.script_call(ServeAction::Response(
        json!({"content":[{"type":"text","text":"ok"}],"isError":false}),
    ));
    let second = tool_call(&mut stream, route, 103, "write", READ_TIMEOUT).await;
    assert_eq!(second.header.ty, FrameType::Response);
    let log = rig
        .peer
        .wait_for("second origin call after busy settlement", |l| {
            l.iter()
                .filter(|r| {
                    r.session_id == id
                        && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,FedHeader::Call { .. }))
                })
                .count()
                >= 2
        })
        .await;
    assert!(
        log.iter()
            .filter(|r| r.session_id == id
                && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,FedHeader::Call { .. })))
            .count()
            >= 2
    );
    let path = stop(rig.daemon).await;
    assert_eq!(row(&store(&path), &effect).0, "not_sent");
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(rig.keys).unwrap();
}
