#![forbid(unsafe_code)]

//! Acceptance rig for ManagementSurface federation against the real
//! ai-provider-quota module.
//!
//! The serving daemon supervises quota-module plus fed-module and exposes only
//! `usage.get` from quota's management surface. The origin daemon supervises
//! fed-module only and consumes the re-exported
//! `fed:<serving-fp>:ai-provider-quota` management surface.
//!
//! The rig seeds one deterministic provider window through quota's synthetic
//! provider fetcher so the cross-daemon `usage.get` assertion checks real,
//! known numbers rather than only response shape.
//!
//! IGNORED, AND NOT RUN ANYWHERE TODAY. Unlike `two_daemon_e2e` -- which CI
//! runs with `--ignored` -- this rig needs the `../ai-provider-quota` sibling
//! repo, which CI neither checks out nor holds a token for
//! (`.github/workflows/ci.yml` checks out `subconscious` and `commons` only).
//! Lifting the ignore without adding that checkout produces a job that panics
//! on a missing sibling.
//!
//! Run locally with the sibling present:
//!   cargo test -p fed-module --test quota_federation_e2e -- --ignored
//! or point `AI_PROVIDER_QUOTA_ROOT` at the repo.

use std::{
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
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const SUBCONSCIOUS_REL: &str = "../../../subconscious";
const AI_PROVIDER_QUOTA_REL: &str = "../../../ai-provider-quota";
const SETUP_TIMEOUT: Duration = Duration::from_secs(90);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const QUOTA_MODULE_ID: &str = "ai-provider-quota";
const SYNTHETIC_PROVIDER: &str = "synthetic";
const SYNTHETIC_PRIMARY_RESET: &str = "2026-07-07T10:00:00Z";
const SYNTHETIC_SECONDARY_RESET: &str = "2026-07-08T12:00:00Z";
const SYNTHETIC_RESPONSE: &str = r#"{
  "rollingFiveHourLimit": {
    "used": 25,
    "limit": 100,
    "resetAt": "2026-07-07T10:00:00Z",
    "window": "5hr"
  },
  "weeklyTokenLimit": {
    "usedPercent": 40.0,
    "resetAt": "2026-07-08T12:00:00Z",
    "window": "7 days"
  }
}"#;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", std::process::id()))
}

fn workspace_repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("fed-module crate should live under the workspace root")
}

fn parent_repo_root_from_worktree() -> Option<PathBuf> {
    let repo_root = workspace_repo_root();
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Some(repo_root);
    }
    let raw = std::fs::read_to_string(dot_git).ok()?;
    let gitdir = PathBuf::from(raw.strip_prefix("gitdir: ")?.trim());
    for ancestor in gitdir.ancestors() {
        if ancestor.file_name().is_some_and(|name| name == ".git") {
            return ancestor.parent().map(Path::to_path_buf);
        }
    }
    None
}

fn sibling_repo_root(relative: &str, env_var: &str, repo_name: &str) -> PathBuf {
    if let Some(root) = std::env::var_os(env_var) {
        return PathBuf::from(root)
            .canonicalize()
            .unwrap_or_else(|_| panic!("{env_var} must point at the {repo_name} repo"));
    }
    if let Ok(path) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(relative)
        .canonicalize()
    {
        return path;
    }
    if let Some(parent_repo_root) = parent_repo_root_from_worktree() {
        if let Some(siblings_root) = parent_repo_root.parent() {
            let fallback = siblings_root.join(repo_name);
            if let Ok(path) = fallback.canonicalize() {
                return path;
            }
        }
    }
    panic!("sibling ../{repo_name} repo must exist, or set {env_var}");
}

fn subconscious_root() -> PathBuf {
    sibling_repo_root(SUBCONSCIOUS_REL, "SUBCONSCIOUS_ROOT", "subconscious")
}

fn ai_provider_quota_root() -> PathBuf {
    sibling_repo_root(
        AI_PROVIDER_QUOTA_REL,
        "AI_PROVIDER_QUOTA_ROOT",
        "ai-provider-quota",
    )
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

fn build_quota_binary() -> PathBuf {
    let root = ai_provider_quota_root();
    let target_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/quota-e2e-target");
    std::fs::create_dir_all(&target_dir).unwrap();
    let status = std::process::Command::new(env!("CARGO"))
        .current_dir(&root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .args(["build", "--bin", "ck-quota"])
        .status()
        .unwrap_or_else(|e| panic!("run cargo build for ck-quota: {e}"));
    assert!(status.success(), "building ck-quota failed");
    let bin = target_dir.join("debug/ck-quota");
    assert!(bin.exists(), "ck-quota missing at {}", bin.display());
    bin
}

async fn reserve_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

struct SyntheticServer {
    url: String,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl SyntheticServer {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let shutdown_task = shutdown.clone();
        let body = SYNTHETIC_RESPONSE.to_string();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown_task.cancelled() => break,
                    accept = listener.accept() => {
                        let Ok((mut stream, _)) = accept else {
                            break;
                        };
                        let body = body.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 1024];
                            let mut request = Vec::new();
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        request.extend_from_slice(&buf[..n]);
                                        if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                    Err(_) => return,
                                }
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}/usage"),
            shutdown,
            task,
        }
    }
}

impl Drop for SyntheticServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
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

async fn route_open_management(stream: &mut TcpStream, module_id: &str, corr: u64) -> (u16, u32) {
    let target = RouteTarget::ManagementSurface {
        module_id: module_id.to_string(),
    };
    let project_root = unique_temp_dir("fed-quota-consumer");
    std::fs::create_dir_all(&project_root).unwrap();
    let identity = BindIdentity {
        project_root,
        harness: "fed-quota-e2e".to_string(),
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

async fn management_call(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> subc_protocol::frame::Frame {
    let frame = subc_protocol::frame::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&body).unwrap(),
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

fn response_value(frame: &subc_protocol::frame::Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap_or_else(|e| {
        panic!(
            "response body should be JSON ({e}): {}",
            String::from_utf8_lossy(&frame.body)
        )
    })
}

fn error_body(frame: &subc_protocol::frame::Frame) -> subc_protocol::ErrorBody {
    serde_json::from_slice(&frame.body).unwrap_or_else(|e| {
        panic!(
            "error body should be canonical ErrorBody ({e}): {}",
            String::from_utf8_lossy(&frame.body)
        )
    })
}

fn module_entry<'a>(modules: &'a [Value], module_id: &str) -> &'a Value {
    modules
        .iter()
        .find(|m| m["module_id"] == module_id)
        .unwrap_or_else(|| panic!("catalog missing module {module_id}: {modules:?}"))
}

fn management_role(module: &Value) -> Value {
    let roles = module["roles"].as_array().expect("roles array");
    assert!(
        !roles.iter().any(|role| role["role"] == "tool_provider"),
        "management-only re-export must not advertise a ToolProvider role: {module:?}"
    );
    roles
        .iter()
        .find(|role| role["role"] == "management_surface")
        .unwrap_or_else(|| panic!("module has no ManagementSurface role: {module:?}"))
        .clone()
}

async fn wait_for_synthetic_usage(
    stream: &mut TcpStream,
    route: (u16, u32),
    provider: &str,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut corr = 200;
    loop {
        let frame = management_call(
            stream,
            route,
            corr,
            json!({
                "method": "usage.get",
                "params": { "provider": provider }
            }),
        )
        .await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "usage.get should succeed: {}",
            String::from_utf8_lossy(&frame.body)
        );
        let value = response_value(&frame);
        let result = value["result"].as_array().cloned().unwrap_or_default();
        if let Some(entry) = result
            .into_iter()
            .find(|entry| entry["provider"] == provider && entry["usage"].is_object())
        {
            return entry;
        }
        assert!(
            Instant::now() < deadline,
            "provider {provider} never produced a healthy usage entry"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

struct QuotaRig {
    serving: DaemonRig,
    origin: DaemonRig,
    serving_fp: String,
    keys_dir: PathBuf,
    _synthetic_server: SyntheticServer,
}

impl Drop for QuotaRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

async fn start_quota_rig() -> QuotaRig {
    let subc_core = build_subc_binary("ck-subc");
    let quota_module = build_quota_binary();
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_fed-module"));
    let synthetic_server = SyntheticServer::start().await;

    let keys_dir = unique_temp_dir("fed-quota-e2e-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let serving_root = keys_dir.join("serving-root");
    let origin_root = keys_dir.join("origin-root");
    let quota_home = keys_dir.join("quota-home");
    let quota_xdg_config = keys_dir.join("quota-xdg-config");
    let quota_xdg_data = keys_dir.join("quota-xdg-data");
    std::fs::create_dir_all(&serving_root).unwrap();
    std::fs::create_dir_all(&origin_root).unwrap();
    std::fs::create_dir_all(&quota_home).unwrap();
    std::fs::create_dir_all(&quota_xdg_config).unwrap();
    std::fs::create_dir_all(&quota_xdg_data).unwrap();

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
                "expose": [
                    { "module": QUOTA_MODULE_ID, "operation": "usage.get" }
                ],
                "keepalive_interval_ms": 1000,
                "bind_identity": {
                    "project_root": serving_root,
                    "harness": format!("fed:{origin_fp}"),
                    "session": "fed-peer-origin"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let origin_profile = keys_dir.join("origin-profile.json");
    std::fs::write(
        &origin_profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": origin_key,
            "peers": [{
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
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let serving = start_daemon(
        &subc_core,
        "fed-quota-e2e-serving",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                QUOTA_MODULE_ID: {
                    "program": quota_module,
                    "env": {
                        "SYNTHETIC_API_KEY": "synthetic-test-key",
                        "SYNTHETIC_API_URL": synthetic_server.url,
                        "HOME": quota_home,
                        "XDG_CONFIG_HOME": quota_xdg_config,
                        "XDG_DATA_HOME": quota_xdg_data
                    }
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
        "fed-quota-e2e-origin",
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

    QuotaRig {
        serving,
        origin,
        serving_fp,
        keys_dir,
        _synthetic_server: synthetic_server,
    }
}

#[tokio::test]
#[ignore = "needs the ../ai-provider-quota sibling repo, which CI does not check out"]
async fn quota_management_surface_reexports_usage_get_and_preserves_schema() {
    let rig = start_quota_rig().await;
    let fed_id = format!("fed:{}:{QUOTA_MODULE_ID}", rig.serving_fp);

    let mut serving_consumer = connect_consumer(&rig.serving.connection_file).await;
    wait_for_module(&mut serving_consumer, QUOTA_MODULE_ID, SETUP_TIMEOUT).await;

    let mut origin_consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut origin_consumer, &fed_id, SETUP_TIMEOUT).await;

    let serving_modules = catalog_modules(&mut serving_consumer, 10).await;
    let origin_modules = catalog_modules(&mut origin_consumer, 11).await;

    let serving_role = management_role(module_entry(&serving_modules, QUOTA_MODULE_ID));
    let origin_role = management_role(module_entry(&origin_modules, &fed_id));
    assert_eq!(
        origin_role["operations"], serving_role["operations"],
        "federated management operations must match the serving catalog"
    );
    assert_eq!(
        origin_role["config_schema"], serving_role["config_schema"],
        "federated config_schema must match exactly"
    );
    assert_eq!(
        origin_role["operations"],
        json!([{ "name": "usage.get", "kind": "query" }]),
        "quota currently exposes only usage.get, so the re-export must stay management-only"
    );

    let origin_route = route_open_management(&mut origin_consumer, &fed_id, 20).await;
    let direct_route = route_open_management(&mut serving_consumer, QUOTA_MODULE_ID, 21).await;

    let synthetic =
        wait_for_synthetic_usage(&mut origin_consumer, origin_route, SYNTHETIC_PROVIDER).await;
    assert_eq!(synthetic["provider"], SYNTHETIC_PROVIDER);
    assert_eq!(synthetic["source"], "api");
    assert_eq!(synthetic["usage"]["primary"]["usedPercent"], json!(25.0));
    assert_eq!(
        synthetic["usage"]["primary"]["resetsAt"],
        json!(SYNTHETIC_PRIMARY_RESET)
    );
    assert_eq!(synthetic["usage"]["primary"]["windowMinutes"], json!(300));
    assert_eq!(synthetic["usage"]["secondary"]["usedPercent"], json!(40.0));
    assert_eq!(
        synthetic["usage"]["secondary"]["resetsAt"],
        json!(SYNTHETIC_SECONDARY_RESET)
    );
    assert_eq!(
        synthetic["usage"]["secondary"]["windowMinutes"],
        json!(10080)
    );
    assert!(
        synthetic["usage"].get("tertiary").is_none() || synthetic["usage"]["tertiary"].is_null(),
        "the seeded synthetic payload carries only primary + secondary windows"
    );

    // quota currently exposes only `usage.get`, so the zero-dispatch proof for
    // a refused method uses a same-body direct-call contrast: the direct local
    // route reaches the module and returns `unknown_method`, while the federated
    // route returns `fed_not_exposed`. Under the current one-op manifest that
    // difference is the serving-side proof that the refused federated call never
    // crossed the local route boundary.
    let direct_unknown = management_call(
        &mut serving_consumer,
        direct_route,
        22,
        json!({ "method": "usage.set", "params": {} }),
    )
    .await;
    assert_eq!(direct_unknown.header.ty, FrameType::Error);
    assert_eq!(error_body(&direct_unknown).code, "unknown_method");

    let fed_unknown = management_call(
        &mut origin_consumer,
        origin_route,
        23,
        json!({ "method": "usage.set", "params": {} }),
    )
    .await;
    assert_eq!(fed_unknown.header.ty, FrameType::Error);
    assert_eq!(error_body(&fed_unknown).code, "fed_not_exposed");
}
