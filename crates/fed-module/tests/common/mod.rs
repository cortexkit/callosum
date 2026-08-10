#![allow(dead_code)]
//! Daemon-rig scaffolding shared by the three federation e2e harnesses.
//!
//! Cargo compiles this module separately into each test binary, so `dead_code`
//! is expected: every rig uses a different subset, and an unused item here is
//! not a signal.
//!
//! THIS MODULE READS TWO CONSTANTS FROM ITS INCLUDING RIG, and that is
//! deliberate rather than an artefact of the extraction:
//!
//!   const SETUP_TIMEOUT: Duration   // how long to wait for a daemon to come up
//!   const READ_TIMEOUT: Duration    // how long to wait for a single frame
//!
//! The rigs need different values -- the two that build sibling repositories
//! wait 90s for setup where the loopback rig waits 30s -- so hoisting them here
//! would silently impose one rig's timeout on the others, and the symptom would
//! be an intermittent failure in whichever rig got the shorter budget. A rig
//! that omits either constant fails to compile, which is the intended
//! enforcement.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::{json, Value};
use subc_protocol::{Flags, FrameType, Priority};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    net::TcpStream,
    process::{Child, Command},
    time::Instant,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", std::process::id()))
}

/// One real daemon rig (config + runtime dirs, spawned subc-core).
pub(crate) struct DaemonRig {
    pub(crate) child: Child,
    pub(crate) rig: PathBuf,
    pub(crate) connection_file: PathBuf,
}

impl Drop for DaemonRig {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.rig);
    }
}

pub(crate) async fn start_daemon(subc_core: &Path, label: &str, subc_jsonc: Value) -> DaemonRig {
    let rig = unique_temp_dir(label);
    let config_dir = rig.join("config/cortexkit");
    let runtime_dir = rig.join("runtime");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::write(
        config_dir.join("subc.jsonc"),
        serde_json::to_vec_pretty(&subc_jsonc).unwrap(),
    )
    .unwrap();

    let data_dir = rig.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let child = Command::new(subc_core)
        .env("XDG_CONFIG_HOME", rig.join("config"))
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        // Isolate managed storage per daemon: the sqlite data_home default
        // resolves through XDG_DATA_HOME, and two daemons sharing one path
        // would collide on the module store lease.
        .env("XDG_DATA_HOME", &data_dir)
        .env("SUBC_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn subc-core");

    let connection_file = runtime_dir.join("subc-connection.json");
    let setup_timeout = super::SETUP_TIMEOUT;
    let deadline = Instant::now() + setup_timeout;
    while !connection_file.exists() {
        assert!(
            Instant::now() < deadline,
            "{label}: no connection file within {setup_timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    DaemonRig {
        child,
        rig,
        connection_file,
    }
}

/// Run `ck-callosum keygen` and return (public_key_hex, fingerprint).
pub(crate) fn fed_init(key_path: &Path) -> (String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ck-callosum"))
        .args(["keygen"])
        .arg(key_path)
        .output()
        .expect("run ck-callosum keygen");
    assert!(
        out.status.success(),
        "fed init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut pubkey = None;
    let mut fingerprint = None;
    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("public_key_hex:") {
            pubkey = Some(v.trim().to_string());
        }
        if let Some(v) = line.strip_prefix("fingerprint:") {
            fingerprint = Some(v.trim().to_string());
        }
    }
    (pubkey.expect("pubkey line"), fingerprint.expect("fp line"))
}

// ---- consumer-side wire driver (same shapes the quota harness uses) --------

pub(crate) async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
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

pub(crate) async fn read_frame_timeout(stream: &mut TcpStream) -> subc_protocol::frame::Frame {
    tokio::time::timeout(super::READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

pub(crate) async fn control_rpc(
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
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return frame;
        }
    }
}

pub(crate) async fn catalog_modules(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, json!({ "op": "catalog.list" })).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}
