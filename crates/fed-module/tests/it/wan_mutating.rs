#![forbid(unsafe_code)]

//! WAN mutation test driver: run the steps in order — latency, partition,
//! status, then raw retry — against running origin and serving daemons.
//!
//! Each test reads its configuration from the environment and is ignored by
//! default because it uses a live deployment.
//!
//! Run: cargo test -p fed-module --test it -- wan_mutating:: --ignored --nocapture

use std::{path::Path, time::Duration};

use fed_core::{
    frame::{CallFrameKind, CallSurface, EffectRef, FedFrame, FedHeader},
    identity::{DeviceKeypair, PublicKey},
    profile::{DEFAULT_KEEPALIVE_MS, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT},
    session::{
        call_header, exchange_hello, CloseReason, HelloParams, OutboundFrame, SessionDriver,
        SessionEvent, SUPPORTED_FEATURES,
    },
    transport::initiate,
};
use serde_json::{json, Value};
use subc_protocol::{
    frame::Frame as SubcFrame, BindIdentity, Flags, FrameType, Priority, RouteTarget,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{net::TcpStream, sync::mpsc, time::Instant};

const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The federation module's id on the rig, used to open its management surface.
///
/// This must match the module key in the rig daemon's config, since that is
/// what the module registers under. Override for a rig that names it something
/// else.
fn module_id() -> String {
    std::env::var("FED_MODULE_ID").unwrap_or_else(|_| "callosum".to_string())
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set (see file docs)"))
}

fn env_u64(name: &str) -> u64 {
    env(name)
        .parse()
        .unwrap_or_else(|e| panic!("{name} must be a u64 (see file docs): {e}"))
}

fn env_effect(inc_name: &str, seq_name: &str) -> EffectRef {
    EffectRef {
        incarnation: env(inc_name),
        seq: env_u64(seq_name),
    }
}

fn path_arg(path: &str) -> Value {
    Value::String(path.to_string())
}

async fn connect(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .unwrap();
    authenticate_client(&mut stream, &conn, READ_TIMEOUT)
        .await
        .unwrap();
    stream
}

async fn read_terminal(stream: &mut TcpStream, corr: u64) -> SubcFrame {
    tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            let frame = read_frame(stream).await.unwrap().expect("connection open");
            if frame.header.corr == corr
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                return frame;
            }
        }
    })
    .await
    .expect("timed out waiting for terminal")
}

fn response_value(frame: &SubcFrame) -> Value {
    serde_json::from_slice(&frame.body).unwrap_or_else(|e| {
        panic!(
            "response body should be JSON ({e}): {}",
            String::from_utf8_lossy(&frame.body)
        )
    })
}

fn structured_content(frame: &SubcFrame) -> Value {
    let value = response_value(frame);
    value["structuredContent"].clone()
}

fn aft_text_content(frame: &SubcFrame) -> String {
    let structured = structured_content(frame);
    structured["content"]
        .as_str()
        .expect("AFT read content must be a string")
        .to_string()
}

async fn control_rpc(stream: &mut TcpStream, corr: u64, body: Value) -> SubcFrame {
    // Channel 0 (control) carries the reserved epoch 0.
    let frame = SubcFrame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    read_terminal(stream, corr).await
}

async fn route_open(
    stream: &mut TcpStream,
    corr: u64,
    target: RouteTarget,
    session: &str,
) -> (u16, u32) {
    let frame = control_rpc(
        stream,
        corr,
        json!({
            "op": "route.open",
            "target": target,
            "identity": BindIdentity::new("fed-wan-mutating".to_string(), session.to_string()),
        }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value = response_value(&frame);
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap() as u32,
    )
}

async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> SubcFrame {
    let frame = SubcFrame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    read_terminal(stream, corr).await
}

async fn tool_call(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    name: &str,
    arguments: Value,
) -> SubcFrame {
    route_request(
        stream,
        route,
        corr,
        json!({ "name": name, "arguments": arguments }),
    )
    .await
}

fn assert_tool_success(frame: &SubcFrame, label: &str) -> Value {
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{label}: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value = response_value(frame);
    assert_eq!(
        value["isError"].as_bool(),
        Some(false),
        "{label}: tool returned isError=true: {value}"
    );
    value
}

fn print_latency(lane: &str, mut samples_ms: Vec<f64>) {
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = samples_ms[samples_ms.len() / 2];
    println!(
        "[wan-latency] lane={lane} n={} median={median:.1}ms min={:.1}ms max={:.1}ms all={samples_ms:.1?}",
        samples_ms.len(),
        samples_ms[0],
        samples_ms[samples_ms.len() - 1],
    );
}

fn read_arguments(file: &str) -> Value {
    json!({ "filePath": path_arg(file) })
}

fn edit_arguments(file: &str, old: &str, new: &str) -> Value {
    json!({
        "filePath": path_arg(file),
        "oldString": old,
        "newString": new,
    })
}

fn effect_status_request(effect: &EffectRef) -> Value {
    json!({
        "method": "fed.effect_status",
        "params": {
            "incarnation": &effect.incarnation,
            "seq": effect.seq,
        }
    })
}

fn effect_from_value(value: &Value) -> Option<EffectRef> {
    let effect = value.get("effect")?;
    Some(EffectRef {
        incarnation: effect.get("incarnation")?.as_str()?.to_string(),
        seq: effect.get("seq")?.as_u64()?,
    })
}

fn effect_from_message_suffix(message: &str) -> Option<EffectRef> {
    let trimmed = message.trim_end();
    let start = trimmed.rfind("[effect:")?;
    let suffix = trimmed[start + "[effect:".len()..].strip_suffix(']')?;
    let (incarnation, seq) = suffix.rsplit_once(':')?;
    Some(EffectRef {
        incarnation: incarnation.to_string(),
        seq: seq.parse().ok()?,
    })
}

fn extract_effect_from_error(value: &Value, message: &str) -> EffectRef {
    effect_from_value(value)
        .or_else(|| effect_from_message_suffix(message))
        .unwrap_or_else(|| panic!("error did not expose an effect id: {value}"))
}

fn display_json_bytes(bytes: &[u8]) -> String {
    serde_json::from_slice::<Value>(bytes)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
}

async fn wait_for_response(
    events: &mut mpsc::Receiver<SessionEvent>,
    effect: &EffectRef,
) -> Vec<u8> {
    loop {
        let event = tokio::time::timeout(READ_TIMEOUT, events.recv())
            .await
            .expect("timed out waiting for raw retry terminal")
            .expect("session should stay open until the recorded replay arrives");
        match event {
            SessionEvent::ShareFrame { .. } => panic!("share frame on ordinary test session"),
            SessionEvent::Frame(frame) => {
                let FedFrame { header, body } = frame;
                if let FedHeader::CallFrame {
                    effect: seen, kind, ..
                } = header
                {
                    if seen == *effect {
                        assert_eq!(
                            kind,
                            CallFrameKind::Response,
                            "expected recorded response replay, got {kind:?}"
                        );
                        return body;
                    }
                }
            }
            SessionEvent::CatalogFrame { .. }
            | SessionEvent::Keepalive { .. }
            | SessionEvent::RekeyDue { .. }
            | SessionEvent::SessionAssertion { .. }
            | SessionEvent::AndroidSessionSignature { .. } => {}
            SessionEvent::Closed(reason) => {
                panic!("session closed before recorded replay: {reason:?}")
            }
        }
    }
}

async fn wait_for_close(events: &mut mpsc::Receiver<SessionEvent>) -> CloseReason {
    loop {
        let event = tokio::time::timeout(READ_TIMEOUT, events.recv())
            .await
            .expect("timed out waiting for session close")
            .expect("session should emit a close reason");
        match event {
            SessionEvent::ShareFrame { .. } => panic!("share frame on ordinary test session"),
            SessionEvent::Closed(reason) => return reason,
            SessionEvent::Frame(_)
            | SessionEvent::CatalogFrame { .. }
            | SessionEvent::Keepalive { .. }
            | SessionEvent::RekeyDue { .. }
            | SessionEvent::SessionAssertion { .. }
            | SessionEvent::AndroidSessionSignature { .. } => {}
        }
    }
}

#[tokio::test]
#[ignore = "drives a live WAN rig; see file docs for env"]
async fn wan_mutating_latency() {
    let conn = env("FED_WAN_CONN");
    let module_id = env("FED_WAN_MODULE");
    let file = env("FED_WAN_FILE");

    let mut consumer = connect(Path::new(&conn)).await;
    let route = route_open(
        &mut consumer,
        1,
        RouteTarget::ToolProvider { module_id },
        "wan-latency",
    )
    .await;

    let mut pure_samples_ms = Vec::with_capacity(20);
    for i in 0..20u64 {
        let start = Instant::now();
        let frame = tool_call(&mut consumer, route, 100 + i, "read", read_arguments(&file)).await;
        pure_samples_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_tool_success(&frame, &format!("read call {i}"));
        assert!(
            aft_text_content(&frame).contains("wan-counter:"),
            "read call {i} should return the seeded counter file"
        );
    }
    print_latency("pure", pure_samples_ms);

    let mut mutating_samples_ms = Vec::with_capacity(20);
    for i in 0..20u64 {
        let start = Instant::now();
        let frame = tool_call(
            &mut consumer,
            route,
            200 + i,
            "edit",
            edit_arguments(
                &file,
                &format!("wan-counter: {i}"),
                &format!("wan-counter: {}", i + 1),
            ),
        )
        .await;
        mutating_samples_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_tool_success(&frame, &format!("edit call {i}"));
    }
    print_latency("mutating", mutating_samples_ms);
}

#[tokio::test]
#[ignore = "drives a live WAN rig; see file docs for env"]
async fn wan_partition_edit() {
    let conn = env("FED_WAN_CONN");
    let module_id = env("FED_WAN_MODULE");
    let file = env("FED_WAN_FILE");
    let old = env("FED_WAN_OLD");
    let new = env("FED_WAN_NEW");

    let mut consumer = connect(Path::new(&conn)).await;
    let route = route_open(
        &mut consumer,
        1,
        RouteTarget::ToolProvider { module_id },
        "wan-partition",
    )
    .await;

    let frame = tool_call(
        &mut consumer,
        route,
        10,
        "edit",
        edit_arguments(&file, &old, &new),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "partition drill should fail the local call: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let raw = response_value(&frame);
    let error: subc_protocol::ErrorBody = serde_json::from_value(raw.clone()).unwrap();
    assert!(
        matches!(error.code.as_str(), "fed_partition" | "fed_deadline"),
        "unexpected code for partition drill: {} ({raw})",
        error.code
    );
    let effect = extract_effect_from_error(&raw, &error.message);
    println!(
        "[wan-partition] effect={}:{} code={}",
        effect.incarnation, effect.seq, error.code
    );
}

#[tokio::test]
#[ignore = "drives a live WAN rig; see file docs for env"]
async fn wan_effect_status() {
    let conn = env("FED_WAN_CONN");
    let effect = env_effect("FED_WAN_EFFECT_INC", "FED_WAN_EFFECT_SEQ");

    let mut consumer = connect(Path::new(&conn)).await;
    let route = route_open(
        &mut consumer,
        1,
        RouteTarget::ManagementSurface {
            module_id: module_id(),
        },
        "wan-effect-status",
    )
    .await;

    let frame = route_request(&mut consumer, route, 10, effect_status_request(&effect)).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "fed.effect_status should answer with JSON: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value = response_value(&frame);
    assert!(
        value.get("status").is_some(),
        "fed.effect_status response must include a status field: {value}"
    );
    println!("[wan-status] {value}");
}

#[tokio::test]
#[ignore = "drives a live WAN rig; see file docs for env"]
async fn wan_raw_retry() {
    let box_addr = env("FED_WAN_BOX_ADDR");
    let origin_key_path = env("FED_WAN_ORIGIN_KEY");
    let serving_pub_hex = env("FED_WAN_SERVING_PUB");
    let effect = env_effect("FED_WAN_EFFECT_INC", "FED_WAN_EFFECT_SEQ");
    let module_id = env("FED_WAN_MODULE_LOCAL");
    let file = env("FED_WAN_FILE");
    let old = env("FED_WAN_OLD");
    let new = env("FED_WAN_NEW");
    let incarnation = env("FED_WAN_INCARNATION");

    let origin_key = DeviceKeypair::load(Path::new(&origin_key_path)).unwrap();
    let serving_pub = PublicKey::from_hex(&serving_pub_hex).unwrap();

    let mut stream = TcpStream::connect(&box_addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let mut noise = initiate(
        &mut stream,
        std::sync::Arc::new(origin_key.clone()),
        serving_pub,
    )
    .await
    .unwrap();
    let ours = HelloParams {
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
        incarnation,
        ledger_epoch: "e251e9d6-f7c9-4635-8094-94360ec75451".to_string(),
        device_name: "wan-raw-retry".to_string(),
        features: SUPPORTED_FEATURES
            .iter()
            .map(|feature| (*feature).to_string())
            .collect(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let negotiated = exchange_hello(&mut stream, &mut noise, &ours)
        .await
        .unwrap();
    assert!(
        negotiated.peer_supports_effects(),
        "serving peer omitted effects-v1, so a raw retry cannot replay a recorded effect"
    );

    let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
    let driver_task = tokio::spawn(driver.run());

    handle
        .send(OutboundFrame {
            header_json: call_header(
                &effect.incarnation,
                effect.seq,
                &module_id,
                Some(&CallSurface::Tool),
                Some(true),
                None,
                30_000,
            ),
            body: serde_json::to_vec(&json!({
                "name": "edit",
                "arguments": edit_arguments(&file, &old, &new),
            }))
            .unwrap(),
        })
        .await
        .unwrap();

    let body = wait_for_response(&mut events, &effect).await;
    println!("[wan-retry] recorded replay: {}", display_json_bytes(&body));

    handle.bye("fed_shutdown").await.unwrap();
    let reason = wait_for_close(&mut events).await;
    assert!(
        matches!(reason, CloseReason::LocalBye { ref code } if code == "fed_shutdown"),
        "session should close after the local bye, got {reason:?}"
    );
    driver_task.await.unwrap();
}
