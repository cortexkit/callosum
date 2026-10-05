#![forbid(unsafe_code)]
//! Origin §14b vectors. OC is the consumer terminal, OW the session-stamped
//! listener log, and OS the read-only store after the daemon has exited.

use std::{path::PathBuf, time::Duration};

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord};
use crate::common::{
    catalog_modules, connect_consumer, fed_init, read_origin_store, route_open, start_daemon,
    tool_call, unique_temp_dir, OriginRig,
};
use fed_core::{
    frame::{CallSurface, EffectRef, FedHeader},
    session::HelloParams,
};
use serde_json::{json, Value};
use subc_protocol::{frame::Frame, FrameType};
use tokio::{net::TcpStream, time::Instant};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const T: Duration = Duration::from_millis(1000);

fn hello(features: &[&str]) -> HelloParams {
    HelloParams {
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: T.as_millis() as u64,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "scripted-peer".into(),
        features: features.iter().map(|s| (*s).into()).collect(),
        connection_attempt_id: None,
    }
}

struct Fixture {
    peer: ListeningPeer,
    origin: OriginRig,
    module: String,
    session: u64,
}

impl Fixture {
    async fn start(features: &[&str]) -> Self {
        let subc = crate::common::build_subc_binary("ck-subc");
        let keys = unique_temp_dir("fed-origin-14b-keys");
        std::fs::create_dir_all(&keys).unwrap();
        let origin_key = keys.join("origin.key");
        let (origin_pub, _) = fed_init(&origin_key);
        let peer_key = keys.join("peer.key");
        let (peer_pub, peer_fp) = fed_init(&peer_key);
        let peer = ListeningPeer::bind(&peer_key, &origin_pub, hello(features)).await;
        let module = format!("fed:{peer_fp}:vector");
        let root = keys.join("origin-root");
        std::fs::create_dir_all(&root).unwrap();
        let profile = keys.join("origin-profile.json");
        std::fs::write(&profile, serde_json::to_vec_pretty(&json!({
            "device_key_path": origin_key,
            "peers": [{
                "name": "scripted", "public_key_hex": peer_pub, "verified": true,
                "address": peer.address().to_string(),
                "keepalive_interval_ms": T.as_millis() as u64,
                "default_deadline_ms": (T * 2).as_millis() as u64,
                "bind_identity": {"project_root": root, "harness": "fed-e2e", "session": "scripted-peer"}
            }]
        })).unwrap()).unwrap();
        let config = json!({
            "version": 1, "storage": {"backend": "sqlite"},
            "modules": {"callosum": {
                "program": env!("CARGO_BIN_EXE_ck-callosum"), "env": {"FED_PROFILE": profile},
                "reserved": true, "reserved_prefixes": ["fed:"]
            }}
        });
        let daemon = start_daemon(&subc, "fed-origin-14b", config.clone(), SETUP_TIMEOUT).await;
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
        Self {
            peer,
            origin: OriginRig {
                daemon,
                config,
                profile,
                key_dir: keys,
                peer_pub,
            },
            module,
            session,
        }
    }

    fn catalog(&self, generation: u64, modules: Vec<Value>) {
        self.peer
            .catalog(self.session, generation, &json!({"modules": modules}));
    }

    async fn consumer(&self) -> TcpStream {
        let mut consumer = connect_consumer(&self.origin.daemon.connection_file).await;
        self.wait_module(&mut consumer, &self.module, true).await;
        consumer
    }

    async fn wait_module(&self, consumer: &mut TcpStream, module: &str, present: bool) -> Value {
        let deadline = Instant::now() + T * 5;
        let mut corr = 20_000;
        loop {
            let modules =
                tokio::time::timeout_at(deadline, catalog_modules(consumer, corr, READ_TIMEOUT))
                    .await
                    .expect("catalog convergence K=5T");
            if let Some(entry) = modules.iter().find(|v| v["module_id"] == module) {
                if present {
                    return entry.clone();
                }
            } else if !present {
                return Value::Null;
            }
            assert!(
                Instant::now() < deadline,
                "catalog did not converge: {modules:?}"
            );
            corr += 1;
            tokio::time::sleep_until((Instant::now() + T).min(deadline)).await;
        }
    }

    async fn stop(self) -> (PathBuf, crate::common::OriginStore) {
        let root = OriginRig::stop_retaining(self.origin.daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
        let store = read_origin_store(&root);
        (root, store)
    }
}

fn calls(
    log: &[WireRecord],
    module: &str,
) -> Vec<(usize, u64, EffectRef, CallSurface, Option<EffectRef>)> {
    log.iter()
        .enumerate()
        .filter_map(|(index, r)| match &r.event {
            WireEvent::Received(frame) => match &frame.header {
                FedHeader::Call {
                    effect,
                    module: name,
                    surface,
                    confirmed_watermark,
                    ..
                } if name == module => Some((
                    index,
                    r.session_id,
                    effect.clone(),
                    surface.clone(),
                    confirmed_watermark.clone(),
                )),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

async fn next_call(peer: &ListeningPeer, module: &str, count: usize) -> Vec<WireRecord> {
    peer.wait_for(T * 5, |log| calls(log, module).len() >= count)
        .await
}

fn error_code(frame: &Frame) -> String {
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "OC: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    body["code"].as_str().expect("typed OC code").to_string()
}

fn assert_effect_suffix(frame: &Frame) {
    let body = String::from_utf8_lossy(&frame.body);
    assert!(body.contains("[effect:"), "OC lacks effect suffix: {body}");
}

fn state_for(store: &crate::common::OriginStore, effect: &EffectRef) -> String {
    store
        .send_log
        .iter()
        .find(|(_, _, inc, seq, _)| inc == &effect.incarnation && *seq == effect.seq as i64)
        .unwrap_or_else(|| panic!("OS missing effect {effect:?}"))
        .0
        .clone()
}

fn watermark_after(log: &[WireRecord], session: u64, effect: &EffectRef, after: usize) -> bool {
    log.iter().skip(after + 1).any(|r| {
        r.session_id == session
            && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,
            FedHeader::Keepalive { confirmed_watermark: Some(w), .. } if w == effect))
    })
}

async fn settled_anchor(peer: &ListeningPeer, session: u64, effect: &EffectRef) {
    let start = peer
        .log()
        .iter()
        .position(|r| {
            r.session_id == session
                && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,
            FedHeader::Call { effect: sent, .. } if sent == effect))
        })
        .expect("OW call before settlement");
    peer.wait_for(T * 2, |log| watermark_after(log, session, effect, start))
        .await;
}

fn entry(pure: bool) -> Value {
    let mut module = ListeningPeer::catalog_entry("vector", true, false);
    if pure {
        module["tools"][0]["execution_mode"] = json!("pure");
    }
    module
}

/// MUTATION: permit a mutating call without effects-v1; the consumer's
/// required fed_effects_unsupported error then fails before the pure control.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_3_effects_gating() {
    let fixture = Fixture::start(&[]).await;
    let mut module = entry(false);
    module["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"read", "execution_mode":"pure", "schema":{"type":"object"}}));
    fixture.catalog(1, vec![module]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    let refused = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(error_code(&refused), "fed_effects_unsupported");
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    let allowed = tool_call(&mut consumer, route, 3, "read", READ_TIMEOUT).await;
    assert_eq!(allowed.header.ty, FrameType::Response);
    let log = next_call(&fixture.peer, "vector", 1).await;
    let observed = calls(&log, "vector");
    assert_eq!(
        observed.len(),
        1,
        "OW: forbidden mutating call before later pure call"
    );
    let frame = match &log[observed[0].0].event {
        WireEvent::Received(frame) => frame,
        _ => unreachable!(),
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap()["name"],
        "read"
    );
}

/// MUTATION: persist fed_seq_fenced as not_sent instead of ambiguous; the
/// first stored row then fails after the origin publishes its settled watermark.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_6_ambiguous_settlement() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    let mut effects = Vec::new();
    for (corr, code) in [(2, "fed_seq_fenced"), (3, "fed_outcome_expired")] {
        fixture.peer.script_call(ServeAction::Error(code.into()));
        let response = tool_call(&mut consumer, route, corr, "write", READ_TIMEOUT).await;
        assert_eq!(error_code(&response), code);
        let log = next_call(&fixture.peer, "vector", effects.len() + 1).await;
        let effect = calls(&log, "vector").last().unwrap().2.clone();
        settled_anchor(&fixture.peer, fixture.session, &effect).await;
        effects.push(effect);
    }
    let (_, store) = fixture.stop().await;
    for effect in effects {
        assert_eq!(state_for(&store, &effect), "ambiguous");
    }
}

/// MUTATION: suppress publication of the highest settled sequence; the
/// listener's first post-settlement keepalive check then fails.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_7_watermark_advance() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    let mut previous = None;
    for corr in [2, 3] {
        fixture.peer.script_call(ServeAction::Response(
            json!({"content":[], "isError":false}),
        ));
        let response = tool_call(&mut consumer, route, corr, "write", READ_TIMEOUT).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let log = next_call(&fixture.peer, "vector", (corr - 1) as usize).await;
        let call = calls(&log, "vector").last().unwrap().clone();
        if let Some(ref prior) = previous {
            assert_eq!(
                call.4.as_ref(),
                Some(prior),
                "OW next mutating header watermark"
            );
        } else {
            // A missing watermark before any settlement is legal.
            eprintln!("OW pre-settlement watermark: {:?}", call.4);
        }
        settled_anchor(&fixture.peer, fixture.session, &call.2).await;
        previous = Some(call.2);
    }
}

/// MUTATION: persist a peer-sent fed_not_exposed terminal as ambiguous;
/// the stored row then fails the not_sent assertion.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_11_peer_terminal_not_sent() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture
        .peer
        .script_call(ServeAction::Error("fed_not_exposed".into()));
    let response = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(error_code(&response), "fed_not_exposed");
    // A peer's known not_sent terminal is relayed verbatim. The effect suffix
    // belongs to callosum's own ambiguous outcomes (docs/fed-wire.md:540,682;
    // runtime.rs:15483-15499), not this peer-authored refusal.
    let log = next_call(&fixture.peer, "vector", 1).await;
    let effect = calls(&log, "vector")[0].2.clone();
    settled_anchor(&fixture.peer, fixture.session, &effect).await;
    let (_, store) = fixture.stop().await;
    assert_eq!(state_for(&store, &effect), "not_sent");
}

/// MUTATION: ignore a higher-generation replacement catalog; the consumer
/// retains the old tool role instead of observing the new management role.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_10_reclassification() {
    let fixture = Fixture::start(&["mgmt-v1"]).await;
    fixture.catalog(1, vec![entry(true)]);
    let mut consumer = fixture.consumer().await;
    let before = fixture
        .wait_module(&mut consumer, &fixture.module, true)
        .await;
    assert!(before["roles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["tools"].is_array()));
    let management = ListeningPeer::catalog_entry("vector", false, true);
    fixture.catalog(2, vec![management]);
    let deadline = Instant::now() + T * 5;
    let mut corr = 30_000;
    loop {
        let mut poller = connect_consumer(&fixture.origin.daemon.connection_file).await;
        let modules =
            tokio::time::timeout_at(deadline, catalog_modules(&mut poller, corr, READ_TIMEOUT))
                .await
                .expect("replacement catalog K=5T");
        if let Some(after) = modules.iter().find(|m| m["module_id"] == fixture.module) {
            let roles = after["roles"].as_array().unwrap();
            if roles.iter().any(|r| r["operations"].is_array()) {
                assert!(
                    !roles.iter().any(|r| r["tools"].is_array()),
                    "old tool role survived replacement"
                );
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "replacement catalog never reached OC"
        );
        corr += 1;
        tokio::time::sleep_until((Instant::now() + T).min(deadline)).await;
    }
}

/// MUTATION: omit tool execution_mode from the consumer catalog; the mixed
/// module's tool role then lacks the asserted mutating execution mode.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_10_tool_role_fidelity() {
    let fixture = Fixture::start(&["mgmt-v1", "effects-v1"]).await;
    let mixed = ListeningPeer::catalog_entry("vector", true, true);
    fixture.catalog(1, vec![mixed]);
    let mut consumer = fixture.consumer().await;
    let module = fixture
        .wait_module(&mut consumer, &fixture.module, true)
        .await;
    assert!(module["roles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|t| t["execution_mode"] == "mutating"))));
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    let response = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(response.header.ty, FrameType::Response);
    let log = next_call(&fixture.peer, "vector", 1).await;
    assert_eq!(calls(&log, "vector")[0].3, CallSurface::Tool);
}

/// MUTATION: allow a peer with an outstanding sent call to redial without
/// effects-v1; the second redial then lacks the required downgrade bye.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_3_feature_downgrade() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let pending =
        tokio::spawn(
            async move { tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await },
        );
    let log = next_call(&fixture.peer, "vector", 1).await;
    let effect = calls(&log, "vector")[0].2.clone();
    let downgraded = hello(&[]);
    fixture.peer.next_hello(downgraded.clone());
    fixture.peer.next_hello(downgraded);
    fixture.peer.drop_stream(fixture.session);
    let _ = tokio::time::timeout(T * 12, pending)
        .await
        .expect("OC initial ledgered arm terminates")
        .unwrap();
    let log = fixture
        .peer
        .wait_for(SETUP_TIMEOUT, |log| {
            log.iter()
                .filter(|r| {
                    matches!(&r.event, WireEvent::Received(frame) if matches!(&frame.header,
            FedHeader::Bye { code, .. } if code == "fed_feature_downgrade"))
                })
                .count()
                >= 2
        })
        .await;
    let refusals: Vec<_> = log
        .iter()
        .filter(|r| {
            matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header,
            FedHeader::Bye { code, .. } if code == "fed_feature_downgrade"))
        })
        .collect();
    assert_ne!(refusals[0].session_id, refusals[1].session_id);
    for refused in &refusals {
        assert!(
            !log.iter().any(|r| r.session_id == refused.session_id
                && matches!(&r.event,
            WireEvent::Received(frame) if matches!(&frame.header,
                FedHeader::Call { .. } | FedHeader::EffectStatus { .. }))),
            "downgraded session entered dispatch or recovery"
        );
    }
    let (_, store) = fixture.stop().await;
    assert!(
        matches!(state_for(&store, &effect).as_str(), "intent" | "sent"),
        "OS row settled during downgrade"
    );
}

/// MUTATION: return fed_deadline early for a silent peer; the consumer-side
/// deadline-plus-backstop timing assertion then fails.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_14b_9_ledgered_deadline() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let started = Instant::now();
    let response = tokio::time::timeout(
        READ_TIMEOUT,
        tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT),
    )
    .await
    .expect("OC must finish before the read budget");
    let elapsed = started.elapsed();
    assert_eq!(error_code(&response), "fed_deadline");
    assert_effect_suffix(&response);
    assert!(
        elapsed >= T * 7 && elapsed < T * 9,
        "deadline_ms + 5 s backstop: {elapsed:?}"
    );
    let log = next_call(&fixture.peer, "vector", 1).await;
    let call = calls(&log, "vector")[0].clone();
    let frame = match &log[call.0].event {
        WireEvent::Received(frame) => frame,
        _ => unreachable!(),
    };
    assert!(
        matches!(&frame.header, FedHeader::Call { deadline_ms, .. } if *deadline_ms == (T * 2).as_millis() as u64)
    );
    let (_, store) = fixture.stop().await;
    assert!(matches!(
        state_for(&store, &call.2).as_str(),
        "intent" | "sent"
    ));
}

/// A peer-initiated rotation close must not strand the exported route or send
/// a newly issued mutating call over the retiring session. The second call is
/// issued after the retiring session has closed and before its successor is
/// established, so it has to park and be written on the successor. The third
/// call runs on the established successor. Both calls also exercise the
/// sequence fence after the first call's terminal has settled.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_rekey_ordering_and_retained_route() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    let first = tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT).await;
    assert_eq!(first.header.ty, FrameType::Response);
    let log = next_call(&fixture.peer, "vector", 1).await;
    let first_effect = calls(&log, "vector")[0].2.clone();
    settled_anchor(&fixture.peer, fixture.session, &first_effect).await;
    // Every reconnect, a rotation successor included, reconciles before it
    // admits mutations, and reconciliation first asks about the highest
    // recorded effect (the serving-ledger regression sentinel). This listening
    // peer answers only scripted effect_status queries; a real peer answers
    // from its ledger. Unanswered, the successor's mutation gate would stay
    // closed for the whole status timeout.
    fixture.peer.script_status(
        first_effect.clone(),
        ServeAction::EffectStatusResult {
            status: fed_core::frame::EffectStatusKind::Recorded,
            kind: Some(fed_core::frame::CallFrameKind::Response),
            body_omitted: false,
            ledger_complete: true,
            body: Some(json!({"content":[], "isError":false})),
        },
    );
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));

    fixture.peer.rekey(fixture.session);
    // EOF on the retiring session means its driver has stopped, so no later
    // call can be written on it.
    let closed_log = fixture.peer.wait_for(T * 5, |log| {
        let bye = log.iter().position(|r| r.session_id == fixture.session && matches!(&r.event,
            WireEvent::Sent(frame) if matches!(&frame.header, FedHeader::Bye { code, .. } if code == "fed_rekey_needed")));
        bye.is_some_and(|bye| log[bye..].iter().any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof)))
    }).await;
    assert!(
        !closed_log
            .iter()
            .any(|r| r.session_id != fixture.session && matches!(r.event, WireEvent::Hello)),
        "the successor was established before the rotation-window call could be issued"
    );
    let issued_at = Instant::now();
    let peer = &fixture.peer;
    let retiring = fixture.session;
    let (second, successor_id) = tokio::join!(
        async {
            tokio::time::timeout(
                T * 12,
                tool_call(&mut consumer, route, 3, "write", READ_TIMEOUT),
            )
            .await
            .expect("rotation-window call did not complete after redial")
        },
        async move {
            let log = peer
                .wait_for(T * 12, |log| {
                    log.iter()
                        .any(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                })
                .await;
            let successor_id = log
                .iter()
                .find(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                .unwrap()
                .session_id;
            peer.catalog(successor_id, 1, &json!({"modules": [entry(false)]}));
            successor_id
        }
    );
    eprintln!(
        "rotation-window call issued={issued_at:?}, duration={:?}, terminal={}",
        issued_at.elapsed(),
        String::from_utf8_lossy(&second.body)
    );
    for record in fixture.peer.log() {
        match &record.event {
            WireEvent::Accepted | WireEvent::Hello | WireEvent::Eof => eprintln!(
                "wire {:?} session {} {:?}",
                record.at, record.session_id, record.event
            ),
            WireEvent::Sent(frame) | WireEvent::Received(frame)
                if matches!(
                    frame.header,
                    FedHeader::Bye { .. }
                        | FedHeader::Catalog { .. }
                        | FedHeader::Call { .. }
                        | FedHeader::EffectStatus { .. }
                ) =>
            {
                eprintln!(
                    "wire {:?} session {} {:?}",
                    record.at, record.session_id, frame.header
                )
            }
            _ => {}
        }
    }
    assert_eq!(
        second.header.ty,
        FrameType::Response,
        "rotation-window call failed: {}",
        String::from_utf8_lossy(&second.body)
    );
    assert!(!String::from_utf8_lossy(&second.body).contains("fed_seq_fenced"));

    // The re-export survives the rotation: it is still listed, and a call on
    // the established successor runs through the same route.
    let modules = catalog_modules(&mut consumer, 4, READ_TIMEOUT).await;
    assert!(
        modules
            .iter()
            .any(|module| module["module_id"] == fixture.module.as_str()),
        "rotation withdrew the re-export: {modules:?}"
    );
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    let third = tokio::time::timeout(
        T * 12,
        tool_call(&mut consumer, route, 5, "write", READ_TIMEOUT),
    )
    .await
    .expect("call on the established successor did not complete");
    assert_eq!(
        third.header.ty,
        FrameType::Response,
        "successor call failed: {}",
        String::from_utf8_lossy(&third.body)
    );
    assert!(!String::from_utf8_lossy(&third.body).contains("fed_seq_fenced"));

    let log = fixture
        .peer
        .wait_for(T * 5, |log| calls(log, "vector").len() >= 3)
        .await;
    let written = calls(&log, "vector");
    assert_eq!(written.len(), 3, "exactly one wire write per call");
    assert_eq!(written[0].1, fixture.session);
    assert_eq!(
        written[1].1, successor_id,
        "rotation-window call leaked onto the retiring session"
    );
    assert_eq!(written[2].1, successor_id);
    let bye = log.iter().position(|r| r.session_id == fixture.session && matches!(&r.event,
        WireEvent::Sent(frame) if matches!(&frame.header, FedHeader::Bye { code, .. } if code == "fed_rekey_needed"))).unwrap();
    let successor = log
        .iter()
        .position(|r| r.session_id == successor_id && matches!(r.event, WireEvent::Accepted))
        .unwrap();
    assert!(
        bye < successor,
        "rotation must close before the next dial: {log:?}"
    );
    assert!(written[0].0 < bye && bye < written[1].0 && written[1].0 < written[2].0);
}

/// The successor queries the peer about an unanswered mutation before writing
/// the next mutation, so the peer does not reject it as an out-of-order sequence.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_inflight_predecessor_reconciles_before_successor_call() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut first_consumer = fixture.consumer().await;
    let first_route = route_open(&mut first_consumer, &fixture.module, 1, READ_TIMEOUT).await;
    let mut second_consumer = fixture.consumer().await;
    let second_route = route_open(&mut second_consumer, &fixture.module, 11, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let first = tokio::spawn(async move {
        tool_call(&mut first_consumer, first_route, 2, "write", READ_TIMEOUT).await
    });
    let log = next_call(&fixture.peer, "vector", 1).await;
    let first_effect = calls(&log, "vector")[0].2.clone();
    fixture.peer.script_status(
        first_effect.clone(),
        ServeAction::EffectStatusResult {
            status: fed_core::frame::EffectStatusKind::Recorded,
            kind: Some(fed_core::frame::CallFrameKind::Response),
            body_omitted: false,
            ledger_complete: true,
            body: Some(json!({"content":[], "isError":false})),
        },
    );
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    fixture.peer.rekey(fixture.session);
    let closed = fixture
        .peer
        .wait_for(T * 5, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
    assert!(
        !closed
            .iter()
            .any(|r| r.session_id != fixture.session && matches!(r.event, WireEvent::Hello)),
        "successor already established before the gap call"
    );
    let retiring = fixture.session;
    let peer = &fixture.peer;
    let (second, successor) = tokio::join!(
        async {
            tokio::time::timeout(
                T * 12,
                tool_call(
                    &mut second_consumer,
                    second_route,
                    12,
                    "write",
                    READ_TIMEOUT,
                ),
            )
            .await
            .expect("successor mutation timed out")
        },
        async move {
            let log = peer
                .wait_for(T * 12, |log| {
                    log.iter()
                        .any(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                })
                .await;
            let id = log
                .iter()
                .find(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                .unwrap()
                .session_id;
            peer.catalog(id, 1, &json!({"modules": [entry(false)]}));
            id
        }
    );
    assert_eq!(
        second.header.ty,
        FrameType::Response,
        "post-rekey mutation: {}",
        String::from_utf8_lossy(&second.body)
    );
    let first = tokio::time::timeout(T * 12, first)
        .await
        .expect("old consumer hung")
        .unwrap();
    assert_eq!(
        first.header.ty,
        FrameType::Response,
        "reconciled predecessor: {}",
        String::from_utf8_lossy(&first.body)
    );
    let log = fixture.peer.wait_for(T * 5, |log| calls(log, "vector").len() >= 2
        && log.iter().any(|r| r.session_id == successor && matches!(&r.event,
            WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect } if effect == &first_effect)))).await;
    let calls = calls(&log, "vector");
    assert_eq!(calls.len(), 2, "no replay or extra write");
    assert_eq!(calls[0].1, retiring);
    assert_eq!(calls[1].1, successor);
    let recovery = log.iter().position(|r| r.session_id == successor && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect } if effect == &first_effect))).unwrap();
    assert!(
        recovery < calls[1].0,
        "successor minted before predecessor recovery"
    );
    assert!(!String::from_utf8_lossy(&second.body).contains("fed_seq_fenced"));
}

/// The peer does not record pure-call outcomes for recovery. When its session
/// closes without a response, the consumer's error identifies the lost call by
/// incarnation and sequence and is not followed by another response.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_open_pure_call_discloses_effect_once() {
    let fixture = Fixture::start(&[]).await;
    fixture.catalog(1, vec![entry(true)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let request = subc_protocol::frame::Frame::build(
        FrameType::Request,
        subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
        route.0,
        route.1,
        2,
        serde_json::to_vec(&json!({"name":"write", "arguments":{}})).unwrap(),
    )
    .unwrap();
    subc_transport::write_frame(&mut consumer, &request)
        .await
        .unwrap();
    let log = next_call(&fixture.peer, "vector", 1).await;
    let effect = calls(&log, "vector")[0].2.clone();
    fixture.peer.rekey(fixture.session);
    let terminal = crate::common::read_frame_timeout(&mut consumer, READ_TIMEOUT).await;
    assert_eq!(error_code(&terminal), "fed_partition");
    let message = String::from_utf8_lossy(&terminal.body);
    assert!(
        message.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "partition terminal must identify the uncertain effect: {message}"
    );
    fixture
        .peer
        .wait_for(T * 5, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
    assert!(
        tokio::time::timeout(T * 2, subc_transport::read_frame(&mut consumer))
            .await
            .is_err(),
        "pure call received a second terminal after the close"
    );
}

/// A pure call issued after session 1's EOF and before session 2's hello is
/// written only on session 2. Its exported route needs no fresh route.open.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_gap_pure_call_uses_successor() {
    let fixture = Fixture::start(&[]).await;
    fixture.catalog(1, vec![entry(true)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.peer.rekey(fixture.session);
    let closed = fixture
        .peer
        .wait_for(T * 5, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        })
        .await;
    assert!(
        !closed
            .iter()
            .any(|r| r.session_id != fixture.session && matches!(r.event, WireEvent::Hello)),
        "the successor opened before the gap call"
    );
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    let retiring = fixture.session;
    let peer = &fixture.peer;
    let (terminal, successor) = tokio::join!(
        async {
            tokio::time::timeout(
                T * 12,
                tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT),
            )
            .await
            .expect("gap pure call timed out")
        },
        async move {
            let log = peer
                .wait_for(T * 12, |log| {
                    log.iter()
                        .any(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                })
                .await;
            let id = log
                .iter()
                .find(|r| r.session_id != retiring && matches!(r.event, WireEvent::Hello))
                .unwrap()
                .session_id;
            peer.catalog(id, 1, &json!({"modules": [entry(true)]}));
            id
        }
    );
    assert_eq!(
        terminal.header.ty,
        FrameType::Response,
        "gap call returned: {}",
        String::from_utf8_lossy(&terminal.body)
    );
    let log = fixture
        .peer
        .wait_for(T * 5, |log| !calls(log, "vector").is_empty())
        .await;
    let observed = calls(&log, "vector");
    assert_eq!(observed.len(), 1, "pure gap call must be written once");
    assert_eq!(
        observed[0].1, successor,
        "pure gap call wrote on the retired session"
    );
    assert!(
        log.iter()
            .position(|r| r.session_id == retiring && matches!(r.event, WireEvent::Eof))
            .unwrap()
            < observed[0].0
    );
}

/// fed-wire §9: rotation byes "do not ... close loopback provider connections,
/// or emit route GOODBYE"; §3.5: "Rekey = drain, then redial."
/// With no consumer call queued, the TCP re-export must remain listed both
/// while the successor hello is held and after it completes. No successor
/// catalog is sent, so re-advertisement cannot hide a withdrawal.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_tcp_catalog_retained_without_demand() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let gate = fixture.peer.hold_successor_hello();
    fixture.peer.rekey(fixture.session);
    let log = fixture
        .peer
        .wait_for(SETUP_TIMEOUT, |log| {
            log.iter()
                .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
                && log.iter().any(|r| {
                    r.session_id != fixture.session && matches!(r.event, WireEvent::Accepted)
                })
        })
        .await;
    assert!(
        !log.iter()
            .any(|r| r.session_id != fixture.session && matches!(r.event, WireEvent::Hello)),
        "successor escaped hello barrier"
    );
    let modules = catalog_modules(&mut consumer, 101, READ_TIMEOUT).await;
    assert!(
        modules.iter().any(|m| m["module_id"] == fixture.module),
        "TCP rotation withdrew catalog without queued demand: {modules:?}"
    );
    gate.add_permits(1);
    let log = fixture
        .peer
        .wait_for(SETUP_TIMEOUT, |log| {
            log.iter()
                .any(|r| r.session_id != fixture.session && matches!(r.event, WireEvent::Hello))
        })
        .await;
    let modules = catalog_modules(&mut consumer, 102, READ_TIMEOUT).await;
    assert!(
        modules.iter().any(|m| m["module_id"] == fixture.module),
        "TCP successor lost retained catalog: {modules:?}"
    );
    assert!(
        calls(&log, "vector").is_empty(),
        "retention vector must have no queued demand"
    );
}

/// fed-wire §3.5: "If the session ends first, a ledgered effect's local
/// dispatch continues ... (permit and outcome persistence survive the session;
/// reconciliation serves the truth)." §8.7: "At capacity, an excess `call`
/// is answered immediately with `fed_busy` ... zero dispatch." A peer dialer
/// sends its rotation bye with one dispatch held, and its successor is refused
/// fed_busy until that dispatch finishes. §8.8: "the draining session, its
/// successor, and reconnects all see one ledger"; the successor's effect_status
/// must return the persisted terminal kind and body, without another dispatch.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn serving_rotation_dispatch_permit_and_status_survive_successor() {
    use crate::common::conformance::effects;
    use crate::common::conformance_peer::ReadOutcome;
    use fed_core::frame::EffectStatusKind;
    const INC: &str = "e9e9e9e9-e9e9-49e9-89e9-e9e9e9e9e9e9";
    let (rig, registration) = effects::ledgered_rig(json!({"max_in_flight":1}), true, None).await;
    let params = effects::effects_hello(INC, 16 * 1024 * 1024);
    let mut peer = effects::dial_effects(&rig, params.clone()).await;
    assert_eq!(
        peer.limits_and_features().1,
        1,
        "serving execution capacity"
    );
    effects::send_modeflip(&mut peer, INC, 1, true, effects::CALL_DEADLINE_MS).await;
    registration.journal.wait_entered(SETUP_TIMEOUT).await;
    let baseline = registration.journal.counts();
    assert_eq!(baseline, (1, 0), "held dispatch baseline");
    let stub_baseline = crate::common::stub_event_count(&rig.stub_events, "tool_call");
    peer.bye("fed_rekey").await;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        match peer
            .read(deadline.saturating_duration_since(Instant::now()))
            .await
        {
            ReadOutcome::Eof => break,
            ReadOutcome::Frame(_) => {}
            other => panic!("expected rotation EOF, got {other:?}"),
        }
    }
    let mut successor = effects::dial_effects(&rig, params).await;
    successor
        .call(
            2,
            "stub",
            Some(&CallSurface::Tool),
            Some(false),
            None,
            effects::CALL_DEADLINE_MS,
            &json!({"name":"stub_echo", "arguments":{}}),
        )
        .await;
    let mut frames = Vec::new();
    let refusal =
        effects::terminal_for(&mut successor, &mut frames, &effects::effect(INC, 2), true).await;
    assert_eq!(
        effects::error_code(&refusal).as_deref(),
        Some("fed_busy"),
        "rotation successor reset held execution permit: {refusal:?}"
    );
    assert_eq!(
        registration.journal.counts(),
        baseline,
        "successor refusal dispatched work"
    );
    assert_eq!(
        crate::common::stub_event_count(&rig.stub_events, "tool_call"),
        stub_baseline,
        "successor fed_busy must not dispatch the stub probe"
    );
    registration.journal.release();
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        successor.effect_status(1).await;
        let status = loop {
            match successor
                .read(deadline.saturating_duration_since(Instant::now()))
                .await
            {
                ReadOutcome::Frame(frame) if matches!(&frame.header, FedHeader::EffectStatusResult { effect, .. } if *effect == effects::effect(INC, 1)) => {
                    break frame
                }
                ReadOutcome::Frame(_) => {}
                other => panic!("effect_status did not survive rotation: {other:?}"),
            }
        };
        match status.header {
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::NotFound,
                ledger_complete: false,
                ..
            } => {
                // A keepalive is a wire event between queries, not a sleep or
                // an assumption that the ledger has already committed.
                loop {
                    match successor
                        .read(deadline.saturating_duration_since(Instant::now()))
                        .await
                    {
                        ReadOutcome::Frame(frame)
                            if matches!(frame.header, FedHeader::Keepalive { .. }) =>
                        {
                            break
                        }
                        ReadOutcome::Frame(_) => {}
                        other => panic!("waiting for status retry event: {other:?}"),
                    }
                }
            }
            FedHeader::EffectStatusResult {
                status: EffectStatusKind::Recorded,
                k: Some(fed_core::frame::CallFrameKind::Response),
                ..
            } => {
                assert_eq!(
                    status.body, b"mode-flip-ok",
                    "successor lost persisted outcome"
                );
                break;
            }
            _ => panic!("successor lost rotation effect_status truth: {status:?}"),
        }
    }
    assert_eq!(
        registration.journal.counts(),
        (baseline.0, baseline.1 + 1),
        "status query redispatched instead of serving ledger truth"
    );
}

/// fed-wire §8.8: "the draining session, its successor, and reconnects all see
/// one ledger"; §9 rotation byes "do not fail in-flight effects with
/// `fed_shutdown`". An unanswered recovery effect_status on session 2 must not
/// erase the original mutation when session 2 rotates: session 3 queries that
/// same effect and delivers its recorded outcome, without replaying the call.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_rotation_pending_status_recovers_on_successor() {
    let fixture = Fixture::start(&["effects-v1"]).await;
    fixture.catalog(1, vec![entry(false)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 201, READ_TIMEOUT).await;
    fixture.peer.script_call(ServeAction::Silence);
    let pending =
        tokio::spawn(
            async move { tool_call(&mut consumer, route, 202, "write", READ_TIMEOUT).await },
        );
    let log = next_call(&fixture.peer, "vector", 1).await;
    let effect = calls(&log, "vector")[0].2.clone();
    fixture
        .peer
        .script_status(effect.clone(), ServeAction::Silence);
    fixture.peer.rekey(fixture.session);
    let log = fixture.peer.wait_for(SETUP_TIMEOUT, |log| {
        log.iter().any(|r| r.session_id != fixture.session && matches!(&r.event,
            WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect: e } if e == &effect)))
    }).await;
    let querying = log.iter().find(|r| r.session_id != fixture.session && matches!(&r.event,
        WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect: e } if e == &effect))).unwrap().session_id;
    fixture.peer.script_status(
        effect.clone(),
        ServeAction::EffectStatusResult {
            status: fed_core::frame::EffectStatusKind::Recorded,
            kind: Some(fed_core::frame::CallFrameKind::Response),
            body_omitted: false,
            ledger_complete: true,
            body: Some(json!({"content":[], "isError":false})),
        },
    );
    fixture.peer.rekey(querying);
    let log = fixture.peer.wait_for(SETUP_TIMEOUT, |log| {
        log.iter().any(|r| r.session_id != fixture.session && r.session_id != querying && matches!(&r.event,
            WireEvent::Received(frame) if matches!(&frame.header, FedHeader::EffectStatus { effect: e } if e == &effect)))
    }).await;
    let result = tokio::time::timeout(READ_TIMEOUT, pending)
        .await
        .expect("status recovery stranded original consumer")
        .unwrap();
    assert_eq!(
        result.header.ty,
        FrameType::Response,
        "pending status lost mutation across successor: {}",
        String::from_utf8_lossy(&result.body)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.body).unwrap(),
        json!({"content":[], "isError":false})
    );
    assert_eq!(
        calls(&log, "vector").len(),
        1,
        "status recovery replayed mutation"
    );
}
