#![forbid(unsafe_code)]

//! WAN acceptance driver (charter phase 1): drives an ALREADY-RUNNING origin
//! daemon whose fed-module is tunneled to the real WAN box, and proves the
//! same three properties the local e2e proves, plus latency capture.
//!
//! This is a driver, not a self-contained test: the rig (box daemon + laptop
//! daemon) is stood up per docs/runbook (the transport is address-agnostic,
//! so this file is identical for a local rig pointed at the same env vars).
//!
//! Env:
//!   FED_WAN_CONN     — the ORIGIN daemon's connection file
//!   FED_WAN_MODULE   — the re-exported module id (fed:<fp>:stub)
//!   FED_WAN_EXPECT   — expected stub_echo result text
//!
//! Run: FED_WAN_CONN=... FED_WAN_MODULE=... FED_WAN_EXPECT=... \
//!      cargo test -p fed-module --test wan_acceptance -- --ignored --nocapture

use std::{path::Path, time::Duration};

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

const READ_TIMEOUT: Duration = Duration::from_secs(30);

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set (see file docs)"))
}

async fn connect(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .unwrap();
    stream
}

async fn read_terminal(stream: &mut TcpStream, corr: u64) -> subc_protocol::frame::Frame {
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

async fn control_rpc(
    stream: &mut TcpStream,
    corr: u64,
    body: Value,
) -> subc_protocol::frame::Frame {
    // Channel 0 (control) carries the reserved epoch 0.
    let frame = subc_protocol::frame::Frame::build(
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

async fn route_open(stream: &mut TcpStream, module_id: &str) -> (u16, u32) {
    let project_root = std::env::temp_dir().join("fed-wan-consumer");
    std::fs::create_dir_all(&project_root).unwrap();
    let frame = control_rpc(
        stream,
        1,
        json!({
            "op": "route.open",
            "target": RouteTarget::ToolProvider { module_id: module_id.to_string() },
            "identity": BindIdentity {
                project_root,
                harness: "fed-wan-acceptance".to_string(),
                session: "wan-1".to_string(),
            },
        }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value = serde_json::from_slice::<Value>(&frame.body).unwrap();
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap() as u32,
    )
}

async fn tool_call(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    name: &str,
) -> subc_protocol::frame::Frame {
    let frame = subc_protocol::frame::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&json!({ "name": name, "arguments": {} })).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    read_terminal(stream, corr).await
}

/// Proofs 1+2 on the real WAN, plus the latency ledger (ask 2): 20 timed
/// exposed calls (median/min/max reported) and the typed refusal.
#[tokio::test]
#[ignore = "drives a live WAN rig; see file docs for env"]
async fn wan_call_refusal_and_latency() {
    let conn = env("FED_WAN_CONN");
    let module_id = env("FED_WAN_MODULE");
    let expect = env("FED_WAN_EXPECT");

    let mut consumer = connect(Path::new(&conn)).await;
    let route = route_open(&mut consumer, &module_id).await;

    // Warmup + correctness.
    let frame = tool_call(&mut consumer, route, 10, "stub_echo").await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "stub_echo over WAN: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["content"][0]["text"], expect.as_str());
    assert_eq!(body["isError"], false);

    // Latency ledger: 20 sequential timed calls.
    let mut samples_ms = Vec::with_capacity(20);
    for i in 0..20u64 {
        let start = Instant::now();
        let frame = tool_call(&mut consumer, route, 100 + i, "stub_echo").await;
        let elapsed = start.elapsed();
        assert_eq!(frame.header.ty, FrameType::Response, "call {i} failed");
        samples_ms.push(elapsed.as_secs_f64() * 1000.0);
    }
    samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = samples_ms[samples_ms.len() / 2];
    println!(
        "[wan-latency] n=20 median={median:.1}ms min={:.1}ms max={:.1}ms all={samples_ms:.1?}",
        samples_ms[0],
        samples_ms[samples_ms.len() - 1],
    );

    // The refusal gate across the WAN: typed error, never dispatched.
    let frame = tool_call(&mut consumer, route, 200, "stub_hidden").await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_not_exposed");
    println!("[wan-refusal] fed_not_exposed confirmed over WAN");
}
