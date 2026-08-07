#![forbid(unsafe_code)]

//! Acceptance rig for two real subc-core daemons federating the real AFT
//! ToolProvider over a fed-module tunnel.
//!
//! The serving daemon supervises AFT plus fed-module and exposes only AFT's
//! `read` tool. The origin daemon supervises fed-module only and consumes the
//! re-exported `fed:<serving-fp>:aft` provider.
//!
//! IGNORED, AND NOT RUN ANYWHERE TODAY. Unlike `two_daemon_e2e` -- which CI
//! runs with `--ignored` -- this rig needs the `../aft` sibling repo, which
//! CI neither checks out nor holds a token for (`.github/workflows/ci.yml`
//! checks out `subconscious` and `commons` only). Lifting the ignore without
//! adding that checkout produces a job that panics on a missing sibling.
//!
//! Run locally with the sibling present:
//!   cargo test -p fed-module --test aft_federation_e2e -- --ignored
//! or point `AFT_ROOT` at the repo.
//!
//! Worth knowing before deciding this is cheap to enable: these are the only
//! tests anywhere that drive AFT and federation together, so nothing else
//! covers that pair.

use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::Instant,
};

const SUBCONSCIOUS_REL: &str = "../../../subconscious";
const AFT_REL: &str = "../../../aft";
const SETUP_TIMEOUT: Duration = Duration::from_secs(90);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const LOW_ORIGIN_MAX_BODY_BYTES: u64 = 8192;
const EXPOSED_TOOLS: &[&str] = &["read"];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", std::process::id()))
}

fn subconscious_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(SUBCONSCIOUS_REL)
        .canonicalize()
        .expect("sibling ../subconscious repo must exist")
}

fn aft_root() -> PathBuf {
    if let Some(root) = std::env::var_os("AFT_ROOT") {
        return PathBuf::from(root)
            .canonicalize()
            .expect("AFT_ROOT must point at the aft repo");
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(AFT_REL)
        .canonicalize()
        .expect("sibling ../aft repo must exist, or set AFT_ROOT")
}

fn build_subc_binary(name: &str) -> PathBuf {
    let root = subconscious_root();
    let status = std::process::Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["build", "--bin", name])
        .status()
        .unwrap_or_else(|e| panic!("run cargo build for {name}: {e}"));
    assert!(status.success(), "building {name} failed");
    let bin = root.join("target/debug").join(name);
    assert!(bin.exists(), "{name} missing at {}", bin.display());
    bin
}

fn build_aft_binary() -> PathBuf {
    let root = aft_root();
    let target_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/aft-e2e-target");
    std::fs::create_dir_all(&target_dir).unwrap();
    let status = std::process::Command::new(env!("CARGO"))
        .current_dir(&root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .args(["build", "--bin", "aft"])
        .status()
        .unwrap_or_else(|e| panic!("run cargo build for aft: {e}"));
    assert!(status.success(), "building aft failed");
    let bin = target_dir.join("debug/aft");
    assert!(bin.exists(), "aft missing at {}", bin.display());
    bin
}

async fn reserve_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

struct DaemonRig {
    child: Child,
    rig: PathBuf,
    connection_file: PathBuf,
}

impl Drop for DaemonRig {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.rig);
    }
}

async fn start_daemon(subc_core: &Path, label: &str, subc_jsonc: Value) -> DaemonRig {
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
        .env("XDG_DATA_HOME", &data_dir)
        .env("SUBC_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn subc-core");

    let connection_file = runtime_dir.join("subc-connection.json");
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while !connection_file.exists() {
        assert!(
            Instant::now() < deadline,
            "{label}: no connection file within {SETUP_TIMEOUT:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    DaemonRig {
        child,
        rig,
        connection_file,
    }
}

fn fed_init(key_path: &Path) -> (String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fed-module"))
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

async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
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

async fn read_frame_timeout(stream: &mut TcpStream) -> subc_protocol::frame::Frame {
    tokio::time::timeout(READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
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

async fn catalog_modules(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, json!({ "op": "catalog.list" })).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}

async fn wait_for_module(stream: &mut TcpStream, module_id: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    let mut corr = 1000;
    loop {
        let modules = catalog_modules(stream, corr).await;
        if modules.iter().any(|m| m["module_id"] == module_id) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{module_id} did not appear in the catalog within {wait:?}; catalog: {modules:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn route_open(stream: &mut TcpStream, module_id: &str, corr: u64) -> (u16, u32) {
    let target = RouteTarget::ToolProvider {
        module_id: module_id.to_string(),
    };
    let project_root = unique_temp_dir("fed-aft-consumer");
    std::fs::create_dir_all(&project_root).unwrap();
    let identity = BindIdentity {
        project_root,
        harness: "fed-aft-e2e".to_string(),
        session: "session-1".to_string(),
    };
    let frame = control_rpc(
        stream,
        corr,
        json!({ "op": "route.open", "target": target, "identity": identity }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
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
    arguments: Value,
) -> subc_protocol::frame::Frame {
    let frame = subc_protocol::frame::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&json!({ "name": name, "arguments": arguments })).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

struct AftRig {
    serving: DaemonRig,
    origin: DaemonRig,
    serving_fp: String,
    project_root: PathBuf,
    small_file: PathBuf,
    mutable_file: PathBuf,
    big_file: PathBuf,
    big_bytes: Vec<u8>,
    /// A text file whose RENDERED reply exceeds the low origin cap.
    ///
    /// The PDF fixture cannot serve that purpose any more: an untrusted bind
    /// receives a one-line attachment summary regardless of the file's size, so
    /// reading a 513 KB PDF yields an ~84-byte reply and never approaches the
    /// 8 KiB cap. Only a reply whose TEXT is large can.
    wide_text_file: PathBuf,
    small_content: String,
    keys_dir: PathBuf,
}

impl Drop for AftRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

async fn start_aft_rig(origin_max_body_bytes: Option<u64>) -> AftRig {
    let subc_core = build_subc_binary("ck-subc");
    let aft = build_aft_binary();
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_fed-module"));

    let keys_dir = unique_temp_dir("fed-aft-e2e-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let serving_project = keys_dir.join("serving-project");
    let origin_root = keys_dir.join("origin-root");
    std::fs::create_dir_all(&serving_project).unwrap();
    std::fs::create_dir_all(&origin_root).unwrap();

    let small_content = "alpha from serving\nbeta from serving\ngamma from serving\n".to_string();
    let small_file = serving_project.join("notes.txt");
    std::fs::write(&small_file, &small_content).unwrap();
    let mutable_file = serving_project.join("mutable.txt");
    std::fs::write(&mutable_file, "mutable sentinel\n").unwrap();
    let big_bytes = big_pdf_payload();
    let big_file = serving_project.join("big.pdf");
    std::fs::write(&big_file, &big_bytes).unwrap();
    let wide_text_file = serving_project.join("wide.txt");
    let wide_text: String = (0..1500)
        .map(|i| format!("line {i} of the oversize fixture payload\n"))
        .collect();
    std::fs::write(&wide_text_file, &wide_text).unwrap();

    let serving_key = keys_dir.join("serving.key");
    let origin_key = keys_dir.join("origin.key");
    let (serving_pub, serving_fp) = fed_init(&serving_key);
    let (origin_pub, origin_fp) = fed_init(&origin_key);
    let fed_port = reserve_port().await;

    let serving_profile = keys_dir.join("serving-profile.json");
    std::fs::write(
        &serving_profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": serving_key,
            "listen_addr": format!("127.0.0.1:{fed_port}"),
            "peers": [{
                "name": "origin",
                "public_key_hex": origin_pub,
                "verified": true,
                "expose": [ { "module": "aft", "tool": "read" } ],
                "keepalive_interval_ms": 1000,
                "bind_identity": {
                    "project_root": serving_project,
                    "harness": format!("fed:{origin_fp}"),
                    "session": "fed-peer-origin"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut origin_peer = json!({
        "name": "serving",
        "public_key_hex": serving_pub,
        "verified": true,
        "address": format!("127.0.0.1:{fed_port}"),
        "keepalive_interval_ms": 1000,
        "bind_identity": {
            "project_root": origin_root,
            "harness": format!("fed:{serving_fp}"),
            "session": "fed-peer-serving"
        }
    });
    if let Some(max_body) = origin_max_body_bytes {
        origin_peer["max_body_bytes"] = json!(max_body);
    }

    let origin_profile = keys_dir.join("origin-profile.json");
    std::fs::write(
        &origin_profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": origin_key,
            "peers": [origin_peer]
        }))
        .unwrap(),
    )
    .unwrap();

    let serving = start_daemon(
        &subc_core,
        "fed-aft-e2e-serving",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "aft": {
                    "program": aft,
                    "env": { "AFT_TEST_DISABLE_FILE_WATCHER": "1" }
                },
                "subc-federation": {
                    "program": fed_module,
                    "env": { "FED_PROFILE": serving_profile },
                    "reserved": true,
                    "reserved_prefixes": ["fed:"]
                }
            }
        }),
    )
    .await;

    let origin = start_daemon(
        &subc_core,
        "fed-aft-e2e-origin",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "subc-federation": {
                    "program": fed_module,
                    "env": { "FED_PROFILE": origin_profile },
                    "reserved": true,
                    "reserved_prefixes": ["fed:"]
                }
            }
        }),
    )
    .await;

    AftRig {
        serving,
        origin,
        serving_fp,
        project_root: serving_project,
        small_file,
        mutable_file,
        big_file,
        big_bytes,
        wide_text_file,
        small_content,
        keys_dir,
    }
}

fn big_pdf_payload() -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n% fed federation e2e payload\n".to_vec();
    for i in 0..(512 * 1024) {
        bytes.push(b'a' + (i % 26) as u8);
    }
    bytes
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0b0000_0011) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0b0000_1111) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0b0011_1111) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn module_tool_schemas(
    modules: &[Value],
    module_id: &str,
    names: &[&str],
) -> BTreeMap<String, Value> {
    let module = modules
        .iter()
        .find(|m| m["module_id"] == module_id)
        .unwrap_or_else(|| panic!("catalog missing module {module_id}: {modules:?}"));
    let role = module["roles"]
        .as_array()
        .and_then(|roles| roles.iter().find(|role| role["role"] == "tool_provider"))
        .unwrap_or_else(|| panic!("module {module_id} has no ToolProvider role: {module:?}"));
    let mut by_name = BTreeMap::new();
    for tool in role["tools"].as_array().expect("tools array") {
        let name = tool["name"].as_str().expect("tool name");
        if names.contains(&name) {
            by_name.insert(name.to_string(), tool["schema"].clone());
        }
    }
    by_name
}

fn assert_schema_fidelity(serving_modules: &[Value], origin_modules: &[Value], fed_id: &str) {
    let serving = module_tool_schemas(serving_modules, "aft", EXPOSED_TOOLS);
    let origin = module_tool_schemas(origin_modules, fed_id, EXPOSED_TOOLS);
    assert_eq!(serving, origin, "federated read schemas must match exactly");
    assert_eq!(origin.len(), EXPOSED_TOOLS.len());
}

fn response_value(frame: &subc_protocol::frame::Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap_or_else(|e| {
        panic!(
            "response body should be JSON ({e}): {}",
            String::from_utf8_lossy(&frame.body)
        )
    })
}

/// Read a federated tool reply's text.
///
/// A `fed:*` bind is UNTRUSTED, so its replies are TEXT-ONLY: the content
/// arrives in MCP content blocks and the `structuredContent` sidecar is
/// deliberately absent, because an MCP host feeds that sidecar to a model as a
/// raw JSON dump.
///
/// THE POLICY IS OWNED BY THE SERVING MODULE, NOT BY THIS REPO OR THE DAEMON.
/// Neither the daemon nor the MCP gateway shapes the reply -- the daemon
/// stamps the principal and trust tier, and the module decides what to emit.
/// So this assertion guards behaviour that can change in a repository whose
/// reviews we never see, which is what makes it worth asserting here.
///
/// The coupling runs through the ID PREFIX THIS REPO MINTS: re-exports are
/// named `fed:<fingerprint>:<module>` (see `reexport.rs`), and the serving
/// module forces any bind whose harness starts with `fed:` to Untrusted. A
/// change to that prefix would silently promote federated binds to the trusted
/// tier, which is the direction that widens exposure.
///
/// The absence assertion is therefore load-bearing rather than defensive: if
/// the structured sidecar ever reaches a federated bind, that widens what
/// federation hands a remote peer, and it should fail here rather than pass
/// quietly. If the policy ever moves into the daemon or the gateway, this test
/// keeps passing while its subject relocates -- so re-verify the owner before
/// treating a green run as evidence about the module.
fn aft_text_content(frame: &subc_protocol::frame::Frame) -> String {
    let value = response_value(frame);
    assert!(
        value.get("structuredContent").is_none(),
        "an untrusted fed bind must receive a text-only reply, got structuredContent: {value}"
    );
    value["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("reply missing content text: {value}"))
        .to_string()
}

fn strip_aft_line_numbers(content: &str) -> String {
    let mut out = String::new();
    for line in content.lines() {
        let (_, text) = line
            .trim_start()
            .split_once(": ")
            .unwrap_or_else(|| panic!("AFT read line was not numbered: {line:?}"));
        out.push_str(text);
        out.push('\n');
    }
    out
}

fn path_arg(path: &Path) -> Value {
    Value::String(path.to_string_lossy().into_owned())
}

async fn read_aft_file(
    consumer: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    file: &Path,
) -> subc_protocol::frame::Frame {
    tool_call(
        consumer,
        route,
        corr,
        "read",
        json!({ "filePath": path_arg(file) }),
    )
    .await
}

#[tokio::test]
#[ignore = "needs the ../aft sibling repo, which CI does not check out"]
async fn real_aft_read_schema_denial_and_project_cap() {
    let rig = start_aft_rig(None).await;
    let fed_id = format!("fed:{}:aft", rig.serving_fp);

    let mut serving_consumer = connect_consumer(&rig.serving.connection_file).await;
    wait_for_module(&mut serving_consumer, "aft", SETUP_TIMEOUT).await;

    let mut origin_consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut origin_consumer, &fed_id, SETUP_TIMEOUT).await;

    let serving_modules = catalog_modules(&mut serving_consumer, 10).await;
    let origin_modules = catalog_modules(&mut origin_consumer, 11).await;
    assert_schema_fidelity(&serving_modules, &origin_modules, &fed_id);

    let route = route_open(&mut origin_consumer, &fed_id, 20).await;

    let frame = read_aft_file(&mut origin_consumer, route, 21, &rig.small_file).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "small read should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert_eq!(
        strip_aft_line_numbers(&aft_text_content(&frame)),
        rig.small_content
    );

    let expected_big = base64_encode(&rig.big_bytes);
    let frame = read_aft_file(&mut origin_consumer, route, 22, &rig.big_file).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "big read should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    // An untrusted bind receives the attachment as a text summary rather than
    // the base64 payload, so the bytes cannot be compared here. What federation
    // owns is that a body far above the frame's inline budget crosses intact
    // and is reported with its real size; the byte-identity of an attachment is
    // AFT's own contract and is covered on its side.
    let summary = aft_text_content(&frame);
    // Accept either rounding of the size: which way the summary rounds is AFT's
    // formatting choice, and pinning it here would fail on a cosmetic change
    // while proving nothing about federation.
    let floor_kib = rig.big_bytes.len() / 1024;
    let ceil_kib = rig.big_bytes.len().div_ceil(1024);
    assert!(
        summary.contains(&floor_kib.to_string()) || summary.contains(&ceil_kib.to_string()),
        "attachment summary should report the real size (~{floor_kib} KB): {summary}"
    );
    assert!(
        !summary.contains(&expected_big[..64]),
        "an untrusted bind must not receive the raw base64 payload: {summary}"
    );

    let before = std::fs::read(&rig.mutable_file).unwrap();
    let frame = tool_call(
        &mut origin_consumer,
        route,
        23,
        "edit",
        json!({
            "filePath": path_arg(&rig.mutable_file),
            "oldString": "mutable",
            "newString": "changed"
        }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error, "edit must be denied");
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_not_exposed");
    assert_eq!(std::fs::read(&rig.mutable_file).unwrap(), before);

    let frame = tool_call(
        &mut origin_consumer,
        route,
        24,
        "read",
        json!({ "filePath": "/etc/hosts" }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value = response_value(&frame);
    assert_eq!(value["isError"].as_bool(), Some(true));

    // The module's own refusal must arrive as the module wrote it. An untrusted
    // bind gets prose rather than a machine-readable `code`, so assert on the
    // message -- and on the absence of any `fed_` code, which is the property
    // federation owns: a module error must not be reframed as a federation
    // error, or the caller cannot tell a denial from a transport failure.
    let text = value["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("denial missing content text: {value}"));
    assert!(
        text.contains("outside the project root"),
        "module denial must relay verbatim: {text}"
    );
    assert!(
        !text.contains("fed_"),
        "a module error must not be reframed as a federation error: {text}"
    );
    assert!(
        rig.project_root.starts_with(&rig.keys_dir),
        "serving project root should be rig-owned"
    );
}

#[tokio::test]
#[ignore = "needs the ../aft sibling repo, which CI does not check out"]
async fn oversize_result_is_typed_and_session_survives() {
    let rig = start_aft_rig(Some(LOW_ORIGIN_MAX_BODY_BYTES)).await;
    let fed_id = format!("fed:{}:aft", rig.serving_fp);

    let mut origin_consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut origin_consumer, &fed_id, SETUP_TIMEOUT).await;
    let route = route_open(&mut origin_consumer, &fed_id, 30).await;

    // Reads the WIDE TEXT fixture, not the PDF: an untrusted bind gets a
    // one-line summary for an attachment, so the PDF's reply is ~84 bytes and
    // cannot exceed an 8 KiB cap. This test asserts what happens ABOVE the cap,
    // so it needs a body that genuinely gets there.
    let frame = read_aft_file(&mut origin_consumer, route, 31, &rig.wide_text_file).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "the wide-text reply must exceed the origin cap, or this test proves \
         nothing about the over-cap path: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_body_too_large");
    assert!(error.message.contains("result ("));
    assert!(error
        .message
        .contains(&format!("advertised cap ({LOW_ORIGIN_MAX_BODY_BYTES})")));

    let frame = read_aft_file(&mut origin_consumer, route, 32, &rig.small_file).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "small read after oversize should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert_eq!(
        strip_aft_line_numbers(&aft_text_content(&frame)),
        rig.small_content
    );
}
