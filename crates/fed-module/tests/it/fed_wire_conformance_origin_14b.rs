#![forbid(unsafe_code)]
//! Origin §14b vectors. OC is the consumer terminal, OW the session-stamped
//! listener log, and OS the read-only store after the daemon has exited.

use std::time::Duration;

use crate::common::conformance_peer::{ListeningPeer, ServeAction, WireEvent, WireRecord};
use crate::common::{
    callosum_daemon_config, catalog_modules, connect_consumer, read_origin_store, route_open,
    tool_call, OriginRig, ScriptedOriginKeys,
};
use fed_core::{
    frame::{CallSurface, EffectRef, FedHeader},
    session::HelloParams,
};
use serde_json::{json, Value};
use subc_protocol::{frame::Frame, FrameType};
use tokio::{net::TcpStream, time::Instant};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = crate::common::conformance_peer::HANG_TIMEOUT;
const T: Duration = Duration::from_millis(1000);
// Only allow clock start-point skew, never an upper elapsed-time assertion.
const CLOCK_SKEW_SLACK: Duration = Duration::from_millis(250);

fn hello(features: &[&str]) -> HelloParams {
    HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: 16 * 1024 * 1024,
        max_in_flight: 64,
        keepalive_interval_ms: T.as_millis() as u64,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "scripted-peer".into(),
        features: features.iter().map(|s| (*s).into()).collect(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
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
        Self::start_with_parking(features, (T * 2).as_millis() as u64, 90_000, 64).await
    }

    async fn start_with_parking(
        features: &[&str],
        deadline_ms: u64,
        reconnect_grace_ms: u64,
        parking_capacity: u64,
    ) -> Self {
        let subc = crate::common::ckdev_subc();
        let keys = ScriptedOriginKeys::new("fed-origin-14b-keys");
        let mut params = hello(features);
        params.max_in_flight = parking_capacity;
        let peer = ListeningPeer::bind(&keys.peer_key, &keys.origin_pub, params).await;
        let module = format!("fed:{}:vector", keys.peer_fp);
        let profile = keys.origin_fixture(
            &peer.address().to_string(),
            json!({
                "keepalive_interval_ms": T.as_millis() as u64,
                "default_deadline_ms": deadline_ms,
                "reconnect_grace_ms": reconnect_grace_ms,
                "max_in_flight": parking_capacity,
            }),
        );
        let config = callosum_daemon_config(&profile);
        let daemon = crate::common::start_daemon_with_computer_peer(
            &subc,
            "fed-origin-14b",
            config.clone(),
            SETUP_TIMEOUT,
            &keys.peer_pub,
        )
        .await;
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
            peer,
            origin: OriginRig {
                daemon,
                config,
                key_dir: keys.dir,
                peer_pub: keys.peer_pub,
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
        let deadline = Instant::now() + SETUP_TIMEOUT;
        let mut corr = 20_000;
        loop {
            let modules =
                tokio::time::timeout_at(deadline, catalog_modules(consumer, corr, READ_TIMEOUT))
                    .await
                    .expect("timed out awaiting consumer catalog convergence");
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

    /// Stop the origin and read its store. The rig is deleted once read; the
    /// keys go with the rest of the fixture.
    async fn stop(self) -> crate::common::OriginStore {
        let root = OriginRig::stop_retaining(self.origin.daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
        let store = read_origin_store(&root);
        let _ = std::fs::remove_dir_all(&root);
        store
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
    peer.wait_for(&format!("{count} origin calls to {module}"), |log| {
        calls(log, module).len() >= count
    })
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
            FedHeader::Call { on_behalf_of: None, effect: sent, .. } if sent == effect))
        })
        .expect("OW call before settlement");
    // The watermark rides a keepalive, which can be scheduled late on a loaded
    // host. The shared wire barrier stops a hang, not a late keepalive.
    peer.wait_for("settled watermark keepalive after origin call", |log| {
        watermark_after(log, session, effect, start)
    })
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
    let store = fixture.stop().await;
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
    let store = fixture.stop().await;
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
    let deadline = Instant::now() + SETUP_TIMEOUT;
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
    fixture.peer.hold_incomplete_recovery(&effect);
    let downgraded = hello(&[]);
    fixture.peer.next_hello(downgraded.clone());
    fixture.peer.next_hello(downgraded);
    fixture.peer.drop_stream(fixture.session);
    let terminal = tokio::time::timeout(READ_TIMEOUT, pending)
        .await
        .expect("OC initial ledgered arm terminates")
        .unwrap();
    // The computer's retained provider lets the original consumer arm wait
    // for reconciliation. Its deadline cannot settle the durable effect.
    assert_eq!(error_code(&terminal), "fed_deadline");
    let body = String::from_utf8_lossy(&terminal.body);
    assert!(
        body.contains(&format!("[effect:{}:{}]", effect.incarnation, effect.seq)),
        "OC ledgered effect suffix missing: {body}"
    );
    crate::common::assert_origin_effect_unsettled(&fixture.origin.daemon, &effect);
    let log = fixture
        .peer
        .wait_for("feature-downgraded successor hello", |log| {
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
    fixture
        .peer
        .release_incomplete_recovery(fixture.session, &effect)
        .await;
    let store = fixture.stop().await;
    assert_eq!(
        state_for(&store, &effect),
        "ambiguous",
        "OS: an incomplete ledger cannot prove non-execution"
    );
}

/// MUTATION: return fed_deadline early for a silent peer; the consumer-side
/// minimum deadline-plus-backstop assertion then fails.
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
    .expect("timed out awaiting ledgered deadline terminal");
    let elapsed = started.elapsed();
    assert_eq!(error_code(&response), "fed_deadline");
    assert_effect_suffix(&response);
    // The silent peer receives no signal when the daemon's waiter backstop
    // expires, and the daemon cannot use this test's paused clock. A lower
    // bound is needed to distinguish an early deadline from the specified
    // 2 s deadline plus 5 s backstop. Anchor immediately before sending the
    // consumer request, so the daemon starts its timer no earlier. Slack covers
    // only start-point skew; load cannot break a lower bound. Never cap elapsed
    // time above, because a loaded host may deliver the terminal late.
    assert!(
        elapsed >= T * 7 - CLOCK_SKEW_SLACK,
        "deadline terminal preceded the minimum backstop: {elapsed:?}"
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
    let store = fixture.stop().await;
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
    let closed_log = fixture.peer.wait_for("retiring session EOF after rekey bye", |log| {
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
                READ_TIMEOUT,
                tool_call(&mut consumer, route, 3, "write", READ_TIMEOUT),
            )
            .await
            .expect("rotation-window call did not complete after redial")
        },
        async move {
            let log = peer
                .wait_for("successor peer hello", |log| {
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
        READ_TIMEOUT,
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
        .wait_for("third origin call on successor", |log| {
            calls(log, "vector").len() >= 3
        })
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
        .wait_for("retiring session EOF", |log| {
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
                READ_TIMEOUT,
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
                .wait_for("successor peer hello", |log| {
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
    let first = tokio::time::timeout(READ_TIMEOUT, first)
        .await
        .expect("timed out awaiting reconciled predecessor consumer terminal")
        .unwrap();
    assert_eq!(
        first.header.ty,
        FrameType::Response,
        "reconciled predecessor: {}",
        String::from_utf8_lossy(&first.body)
    );
    let log = fixture.peer.wait_for("successor recovery query and second origin call", |log| calls(log, "vector").len() >= 2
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
        .wait_for("retiring session EOF", |log| {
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
        .wait_for("retiring session EOF", |log| {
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
                READ_TIMEOUT,
                tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT),
            )
            .await
            .expect("gap pure call timed out")
        },
        async move {
            let log = peer
                .wait_for("successor peer hello", |log| {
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
        .wait_for("pure origin call on successor", |log| {
            !calls(log, "vector").is_empty()
        })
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
        .wait_for("retiring EOF and held successor TCP accept", |log| {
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
        .wait_for("released successor hello", |log| {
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
    let log = fixture.peer.wait_for("pending effect-status query on predecessor", |log| {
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
    let log = fixture.peer.wait_for("pending effect-status query on successor", |log| {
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

/// fed-wire §8.8, `running`: the connection breaks while the peer runs a
/// change, and the peer still runs it after the reconnect. The consumer goes on
/// waiting and gets the recorded outcome, a second change is written only after
/// that, and the first one isn't replayed.
///
/// MUTATION: let `RecoveryOwner::keep_open` answer `false`; the first consumer
/// then gets `fed_dispatch_ambiguous` after the first answer.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_change_that_runs_on_over_a_lost_connection_answers_its_consumer() {
    let fixture = Fixture::start_with_parking(&["effects-v1"], 30_000, 90_000, 64).await;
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
    let effect = calls(&log, "vector")[0].2.clone();
    fixture.peer.script_status(
        effect.clone(),
        ServeAction::Delay(T, Box::new(ServeAction::EffectStillRuns)),
    );
    let done = json!({"content":[], "isError":false});
    fixture
        .peer
        .script_call(ServeAction::Response(done.clone()));
    let is_question = |record: &WireRecord| {
        record.session_id != fixture.session
            && matches!(&record.event, WireEvent::Received(frame)
                if matches!(&frame.header, FedHeader::EffectStatus { effect: asked } if asked == &effect))
    };

    fixture.peer.drop_stream(fixture.session);
    fixture
        .peer
        .wait_for("a question from the recovery", |log| {
            log.iter().any(is_question)
        })
        .await;
    let second = tokio::spawn(async move {
        tool_call(
            &mut second_consumer,
            second_route,
            12,
            "write",
            READ_TIMEOUT,
        )
        .await
    });
    let log = fixture
        .peer
        .wait_for("more questions on the open session", |log| {
            log.iter().filter(|record| is_question(record)).count() >= 4
        })
        .await;
    assert_eq!(calls(&log, "vector").len(), 1, "the second change waits");
    assert!(!first.is_finished(), "the change still runs");

    fixture.peer.script_status(
        effect.clone(),
        ServeAction::EffectStatusResult {
            status: fed_core::frame::EffectStatusKind::Recorded,
            kind: Some(fed_core::frame::CallFrameKind::Response),
            body_omitted: false,
            ledger_complete: true,
            body: Some(done.clone()),
        },
    );
    for consumer in [first, second] {
        let result = tokio::time::timeout(READ_TIMEOUT, consumer)
            .await
            .expect("a consumer was left without an answer")
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&result.body).unwrap(),
            done,
            "{:?}",
            result.header
        );
    }
    let log = fixture.peer.log();
    let written = calls(&log, "vector");
    assert_eq!(written.len(), 2, "no replay");
    let last_question = log.iter().rposition(is_question).unwrap();
    assert!(last_question < written[1].0, "the changes ran side by side");
}

// Holding the successor's hello keeps it unusable without relying on scheduler timing.
async fn held_rotation(fixture: &Fixture) -> std::sync::Arc<tokio::sync::Semaphore> {
    let gate = fixture.peer.hold_successor_hello();
    fixture.peer.rekey(fixture.session);
    let log = fixture
        .peer
        .wait_for("retiring EOF and held successor TCP accept", |log| {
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
    gate
}

fn assert_parked_terminal(frame: &Frame, code: &str) {
    assert_eq!(
        error_code(frame),
        code,
        "OC parked terminal: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert!(
        !String::from_utf8_lossy(&frame.body).contains("[effect:"),
        "OC parked refusal must not disclose an effect: {}",
        String::from_utf8_lossy(&frame.body)
    );
}

fn parked_call_count(log: &[WireRecord]) -> usize {
    log.iter()
        .filter(|r| {
            matches!(&r.event,
        WireEvent::Received(frame) if matches!(frame.header, FedHeader::Call { .. }))
        })
        .count()
}

async fn assert_no_parked_writes(fixture: Fixture) {
    assert!(
        parked_call_count(&fixture.peer.log()) == 0,
        "OW parked calls wrote frames"
    );
    let store = fixture.stop().await;
    assert!(
        store.send_log.is_empty(),
        "OS parked calls created send-log rows: {:?}",
        store.send_log
    );
}

async fn parked_wait_budget(pure: bool) {
    let fixture = Fixture::start_with_parking(&["effects-v1"], 1500, 30_000, 64).await;
    fixture.catalog(1, vec![entry(pure)]);
    let mut consumer = fixture.consumer().await;
    let route = route_open(&mut consumer, &fixture.module, 1, READ_TIMEOUT).await;
    let _gate = held_rotation(&fixture).await;
    let terminal = tokio::time::timeout(
        READ_TIMEOUT,
        tool_call(&mut consumer, route, 2, "write", READ_TIMEOUT),
    )
    .await
    .expect("OC parking budget did not terminate the held-hello call");
    assert_parked_terminal(&terminal, "fed_busy");
    assert_no_parked_writes(fixture).await;
}

/// fed-wire §3.5: a waiting mutation gets fed_busy before an effect or send-log row exists.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_parked_mutating_wait_budget() {
    parked_wait_budget(false).await;
}

/// fed-wire §3.5: a waiting pure call gets fed_busy without an effect suffix or send-log row.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_parked_pure_wait_budget() {
    parked_wait_budget(true).await;
}

/// fed-wire §3.5: one parking permit refuses one of two parallel pure calls before its wait budget.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_parked_capacity_full() {
    let fixture = Fixture::start_with_parking(&["effects-v1"], 60_000, 90_000, 1).await;
    let mut module = entry(true);
    module["concurrency"] = json!("stateless_parallel");
    let mut other = module.clone();
    other["module_id"] = json!("read-vector");
    fixture.catalog(1, vec![module, other]);
    let other_module = fixture.module.replace(":vector", ":read-vector");
    let mut first = fixture.consumer().await;
    let mut second = fixture.consumer().await;
    let first_route = route_open(&mut first, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.wait_module(&mut second, &other_module, true).await;
    let second_route = route_open(&mut second, &other_module, 1, READ_TIMEOUT).await;
    let gate = held_rotation(&fixture).await;
    let first_call = tool_call(&mut first, first_route, 2, "write", SETUP_TIMEOUT);
    let second_call = tool_call(&mut second, second_route, 2, "write", SETUP_TIMEOUT);
    tokio::pin!(first_call, second_call);
    let (refused, first_refused) = tokio::time::timeout(READ_TIMEOUT, async {
        tokio::select! {
            terminal = &mut first_call => (terminal, true),
            terminal = &mut second_call => (terminal, false),
        }
    })
    .await
    .expect("OC full parking gate did not refuse before the 60-second budget");
    assert_parked_terminal(&refused, "fed_busy");
    assert!(
        parked_call_count(&fixture.peer.log()) == 0,
        "OW refusal wrote a call"
    );
    fixture.peer.script_call(ServeAction::Response(
        json!({"content":[], "isError":false}),
    ));
    gate.add_permits(1);
    let accepted = if first_refused {
        second_call.await
    } else {
        first_call.await
    };
    assert_eq!(
        accepted.header.ty,
        FrameType::Response,
        "OC remaining parked call: {:?}",
        accepted
    );
    assert_eq!(
        parked_call_count(&fixture.peer.log()),
        1,
        "OW only the call retaining the permit may be transmitted"
    );
    let store = fixture.stop().await;
    assert!(
        store.send_log.is_empty(),
        "OS pure calls must not create intent rows"
    );
}

async fn parked_grace(failed_redials: bool) {
    const GRACE_MS: u64 = 6000;
    let fixture = Fixture::start_with_parking(&["effects-v1"], 60_000, GRACE_MS, 64).await;
    let mut module = entry(false);
    module["concurrency"] = json!("stateless_parallel");
    let mut pure_module = entry(true);
    pure_module["module_id"] = json!("read-vector");
    pure_module["concurrency"] = json!("stateless_parallel");
    fixture.catalog(1, vec![module, pure_module]);
    let pure_name = fixture.module.replace(":vector", ":read-vector");
    let mut mutation = fixture.consumer().await;
    let mut pure = fixture.consumer().await;
    let mutation_route = route_open(&mut mutation, &fixture.module, 1, READ_TIMEOUT).await;
    fixture.wait_module(&mut pure, &pure_name, true).await;
    let pure_route = route_open(&mut pure, &pure_name, 1, READ_TIMEOUT).await;
    let _gate = if failed_redials {
        fixture.peer.reject_successor_handshakes();
        fixture.peer.rekey(fixture.session);
        fixture
            .peer
            .wait_for("retiring EOF and rejected successor handshake", |log| {
                log.iter()
                    .any(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
                    && log
                        .iter()
                        .any(|r| matches!(r.event, WireEvent::RejectedHandshake))
            })
            .await;
        None
    } else {
        Some(held_rotation(&fixture).await)
    };
    let closed_at = fixture
        .peer
        .log()
        .iter()
        .find(|r| r.session_id == fixture.session && matches!(r.event, WireEvent::Eof))
        .unwrap()
        .at;
    // EOF precedes the daemon's grace timer. Give that daemon step a full
    // hang budget beyond the configured grace, not an elapsed-time assertion
    // about its scheduling. Both outcomes must still precede the 60 s calls.
    let bound = closed_at + Duration::from_millis(GRACE_MS) + SETUP_TIMEOUT;
    let (mutation_terminal, pure_terminal) = tokio::time::timeout_at(bound, async {
        tokio::join!(
            tool_call(&mut mutation, mutation_route, 2, "write", SETUP_TIMEOUT),
            tool_call(&mut pure, pure_route, 2, "write", SETUP_TIMEOUT)
        )
    })
    .await
    .expect("OC first-dormancy grace bound exceeded: reconnect renewed the outage");
    assert_parked_terminal(&mutation_terminal, "fed_partition");
    assert_parked_terminal(&pure_terminal, "fed_partition");
    if failed_redials {
        assert!(
            fixture
                .peer
                .log()
                .iter()
                .filter(|r| matches!(r.event, WireEvent::RejectedHandshake))
                .count()
                >= 2,
            "OW must observe another failed redial within the same outage"
        );
    }
    assert_no_parked_writes(fixture).await;
}

/// fed-wire §3.5: a held successor hello cannot extend reconnect grace; both waiting calls fail locally.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_parked_grace_expiry() {
    parked_grace(false).await;
}

/// fed-wire §3.5: failed reconnection attempts do not extend grace for either waiting call.
#[tokio::test]
#[ignore = "requires a sibling daemon and a loopback listener"]
async fn origin_parked_grace_not_renewed() {
    parked_grace(true).await;
}
