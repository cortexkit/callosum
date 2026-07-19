#![forbid(unsafe_code)]

//! The phase-1 acceptance rig (charter): two REAL subc-core daemons on
//! distinct loopback ports, each supervising its own fed-module from
//! subc.jsonc (storage delivered via the real HELLO_ACK path), federated
//! over the fed-wire Noise IK tunnel.
//!
//! Topology (all on one host; the transport is address-agnostic, so the WAN
//! cutover is profile config — fed-wire I6):
//!
//!   SERVING daemon: supervises `stub` (fake-aft-stub, tools stub_echo +
//!   stub_hidden) and `subc-federation` (listens on a loopback network port,
//!   exposes ONLY stub:stub_echo to the origin peer).
//!   ORIGIN daemon: supervises `subc-federation` (dials the serving fed
//!   port; no listener).
//!
//! Proofs (the charter's acceptance list):
//! 1. the exposed tool call succeeds cross-daemon: a consumer on the ORIGIN
//!    daemon calls `fed:<serving-fp>:stub` / stub_echo and gets the stub's
//!    response bytes;
//! 2. BOTH directions of the exposure gate: stub_hidden — same module, not
//!    exposed — is refused at the SERVING fed-module with the typed
//!    fed_not_exposed error AND provably never reaches the stub (its events
//!    file stays free of a second tool call);
//! 3. partition teardown: killing the serving daemon makes the origin
//!    fed-module withdraw `fed:<fp>:stub` (GOODBYE to consumers, catalog
//!    entry gone).
//!
//! `#[ignore]` by default: builds two sibling-workspace binaries and binds
//! real loopback ports. Run with:
//! `cargo test -p fed-module --test two_daemon_e2e -- --ignored --nocapture`

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde_json::{json, Value};
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::{
    manifest::{
        Bindings, Concurrency, ExecutionMode, IdentityBinding, ModuleManifest, ProviderRole,
        StorageBinding, StorageKind, StorageScope, Tool, TrustTier,
    },
    BindIdentity, Flags, FrameType, Priority, RouteTarget,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::Instant,
};

const SUBCONSCIOUS_REL: &str = "../../../subconscious";
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Build a binary in the subconscious workspace and return its path.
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

/// Reserve a loopback port for the fed listener: bind :0, read, release.
/// (Test-only pattern; the tiny reuse race is acceptable in a rig.)
async fn reserve_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

/// One real daemon rig (config + runtime dirs, spawned subc-core).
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

/// Run `ck-callosum keygen` and return (public_key_hex, fingerprint).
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

// ---- consumer-side wire driver (same shapes the quota harness uses) --------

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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_module_gone(stream: &mut TcpStream, module_id: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    let mut corr = 5000;
    loop {
        let modules = catalog_modules(stream, corr).await;
        if !modules.iter().any(|m| m["module_id"] == module_id) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{module_id} still in the catalog after {wait:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn route_open(stream: &mut TcpStream, module_id: &str, corr: u64) -> (u16, u32) {
    let target = RouteTarget::ToolProvider {
        module_id: module_id.to_string(),
    };
    let project_root = std::env::temp_dir().join("fed-e2e-consumer");
    std::fs::create_dir_all(&project_root).unwrap();
    let identity = BindIdentity {
        project_root,
        harness: "fed-e2e".to_string(),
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

/// Send a tool call on the route channel; return the terminal frame.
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
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

// ---- the rig ----------------------------------------------------------------

struct FedRig {
    serving: DaemonRig,
    origin: DaemonRig,
    serving_fp: String,
    stub_events: PathBuf,
    keys_dir: PathBuf,
}

impl Drop for FedRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

async fn start_fed_rig() -> FedRig {
    let subc_core = build_subc_binary("ck-subc");
    let stub = build_subc_binary("fake-aft-stub");
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_fed-module"));

    // Device identities for both sides.
    let keys_dir = unique_temp_dir("fed-e2e-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    // Both profiles' bind_identity project roots must exist: subc validates
    // them at route.open (the serving fed-module opens routes with its
    // profile-authored identity).
    let serving_root = keys_dir.join("serving-root");
    let origin_root = keys_dir.join("origin-root");
    std::fs::create_dir_all(&serving_root).unwrap();
    std::fs::create_dir_all(&origin_root).unwrap();
    let serving_key = keys_dir.join("serving.key");
    let origin_key = keys_dir.join("origin.key");
    let (serving_pub, serving_fp) = fed_init(&serving_key);
    let (origin_pub, _origin_fp) = fed_init(&origin_key);

    let fed_port = reserve_port().await;
    let stub_events = keys_dir.join("stub-events.jsonl");

    // SERVING profile: listen, expose ONLY stub_echo to the origin peer.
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
                    { "module": "stub", "tool": "stub_echo" },
                    { "module": "modeflip", "tool": "write" }
                ],
                "keepalive_interval_ms": 1000,
                "bind_identity": {
                    "project_root": serving_root,
                    "harness": "fed-e2e",
                    "session": "fed-peer-origin"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // ORIGIN profile: dial the serving fed port; expose nothing.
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
                    "harness": "fed-e2e",
                    "session": "fed-peer-serving"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // SERVING daemon: stub + fed-module, with managed storage (the descriptor
    // arrives via the real HELLO_ACK path — broker guidance) and the P2
    // `fed:` prefix reservation owned by the federation module.
    let serving = start_daemon(
        &subc_core,
        "fed-e2e-serving",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "stub": {
                    "program": stub,
                    "env": {
                        "FAKE_AFT_MODULE_ID": "stub",
                        "FAKE_AFT_TOOLS": "stub_echo,stub_hidden",
                        "FAKE_AFT_EVENTS_PATH": stub_events,
                        "FAKE_AFT_TOOLCALL_RESULT": "serving-stub-answered"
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

    // ORIGIN daemon: fed-module only.
    let origin = start_daemon(
        &subc_core,
        "fed-e2e-origin",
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

    FedRig {
        serving,
        origin,
        serving_fp,
        stub_events,
        keys_dir,
    }
}

struct ModeFlipHandler;

#[async_trait::async_trait]
impl ModuleHandler for ModeFlipHandler {
    async fn handle(&self, _ctx: RequestCtx, _body: Vec<u8>) -> HandlerOutcome {
        HandlerOutcome::Response(b"mode-flip-ok".to_vec())
    }
}

fn mode_flip_provides(execution_mode: ExecutionMode) -> Vec<ProviderRole> {
    vec![ProviderRole::ToolProvider {
        tools: vec![Tool {
            name: "write".to_string(),
            description: Some("catalog mutability reclassification probe".to_string()),
            execution_mode,
            schema: json!({ "type": "object" }),
        }],
        identity_scope: vec![],
        concurrency: Concurrency::Serial,
        emits_push: false,
        sub_supervises: false,
    }]
}

fn mode_flip_manifest(execution_mode: ExecutionMode) -> ModuleManifest {
    ModuleManifest {
        module_id: "modeflip".to_string(),
        module_version: "1.0.0".to_string(),
        protocol_ver: subc_protocol::PROTOCOL_VERSION,
        trust_tier: TrustTier::FirstParty,
        provides: mode_flip_provides(execution_mode),
        consumes: vec![],
        scheduled_tasks: vec![],
        bindings: Bindings {
            storage: StorageBinding {
                kind: StorageKind::Sqlite,
                scope: StorageScope::Project,
                owns_schema: false,
            },
            vault_grants: vec![],
            identity: IdentityBinding {
                requires: vec![],
                optional: vec![],
            },
        },
    }
}

async fn wait_for_tool_mode(
    stream: &mut TcpStream,
    module_id: &str,
    expected: &str,
    wait: Duration,
) {
    let deadline = Instant::now() + wait;
    let mut corr = 20_000;
    loop {
        let modules = catalog_modules(stream, corr).await;
        corr += 1;
        let observed = modules
            .iter()
            .find(|module| module["module_id"] == module_id);
        if observed
            .and_then(|module| module["roles"].as_array())
            .and_then(|provides| provides.first())
            .and_then(|provider| provider["tools"].as_array())
            .and_then(|tools| tools.first())
            .and_then(|tool| tool["execution_mode"].as_str())
            == Some(expected)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{module_id} did not publish execution_mode={expected}; last catalog entry: {observed:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn count_origin_send_log_rows(root: &Path, module: &str) -> usize {
    fn visit(path: &Path, module: &str, rows: &mut usize) {
        let Ok(metadata) = std::fs::metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let Ok(entries) = std::fs::read_dir(path) else {
                return;
            };
            for entry in entries.flatten() {
                visit(&entry.path(), module, rows);
            }
            return;
        }
        let Ok(connection) =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            return;
        };
        let Ok(count) = connection.query_row(
            "SELECT COUNT(*) FROM send_log WHERE module = ?1",
            [module],
            |row| row.get::<_, usize>(0),
        ) else {
            return;
        };
        *rows += count;
    }

    let mut rows = 0;
    visit(root, module, &mut rows);
    rows
}

fn stub_event_count(path: &Path, kind: &str) -> usize {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return 0;
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["kind"] == kind)
        .count()
}

/// Proof 1 + 2: the exposed call succeeds end-to-end; the unexposed tool on
/// the SAME module is refused with the typed error and never reaches the stub.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn cross_daemon_call_succeeds_and_unexposed_is_refused() {
    let rig = start_fed_rig().await;
    let fed_id = format!("fed:{}:stub", rig.serving_fp);

    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    // The re-export appears once: origin fed-module dials, hellos, receives
    // the serving catalog, registers the provider.
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;

    let route = route_open(&mut consumer, &fed_id, 1).await;

    // Exposed tool: full round trip through both daemons + the tunnel.
    let frame = tool_call(&mut consumer, route, 2, "stub_echo").await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "stub_echo should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["content"][0]["text"], "serving-stub-answered");
    assert_eq!(body["isError"], false);
    let calls_after_allowed = stub_event_count(&rig.stub_events, "terminal");
    assert!(calls_after_allowed >= 1, "stub should have served the call");

    // Unexposed tool on the SAME re-exported module: typed refusal from the
    // serving fed-module...
    let frame = tool_call(&mut consumer, route, 3, "stub_hidden").await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "stub_hidden must be refused"
    );
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_not_exposed");

    // ...and the stub provably never saw a second call.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        stub_event_count(&rig.stub_events, "terminal"),
        calls_after_allowed,
        "the refused call must never reach the stub"
    );
}

/// A catalog mutability change must replace the re-export handler because the
/// handler captures execution modes at registration time.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn pure_to_mutating_catalog_refresh_routes_the_next_call_through_send_log() {
    let rig = start_fed_rig().await;
    let (provider, serve_future) = serve_with_handle(
        &rig.serving.connection_file,
        mode_flip_manifest(ExecutionMode::Pure),
        ModeFlipHandler,
    )
    .await
    .expect("register mode-flip provider");
    let serve_task = tokio::spawn(serve_future);

    let fed_id = format!("fed:{}:modeflip", rig.serving_fp);
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_tool_mode(&mut consumer, &fed_id, "pure", SETUP_TIMEOUT).await;
    let pure_route = route_open(&mut consumer, &fed_id, 30_000).await;
    let pure = tool_call(&mut consumer, pure_route, 30_001, "write").await;
    assert_eq!(pure.header.ty, FrameType::Response);
    assert_eq!(
        count_origin_send_log_rows(&rig.origin.rig, "modeflip"),
        0,
        "the initial pure call must not create an origin send-log intent"
    );

    provider
        .catalog_update(mode_flip_provides(ExecutionMode::Mutating))
        .await
        .expect("publish mutating catalog update");
    wait_for_tool_mode(&mut consumer, &fed_id, "mutating", SETUP_TIMEOUT).await;
    let mutating_route = route_open(&mut consumer, &fed_id, 30_002).await;
    let mutating = tool_call(&mut consumer, mutating_route, 30_003, "write").await;
    assert_eq!(mutating.header.ty, FrameType::Response);

    let deadline = Instant::now() + SETUP_TIMEOUT;
    while count_origin_send_log_rows(&rig.origin.rig, "modeflip") == 0 {
        assert!(
            Instant::now() < deadline,
            "mutating catalog refresh did not route the next call through the origin send log"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    serve_task.abort();
}

/// Proof 3: partition teardown — killing the serving daemon withdraws the
/// re-export at the origin (its consumers see GOODBYE via route teardown, and
/// the catalog entry disappears).
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn partition_withdraws_the_reexport() {
    let mut rig = start_fed_rig().await;
    let fed_id = format!("fed:{}:stub", rig.serving_fp);

    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;

    // Kill the serving daemon (takes its fed-module and stub with it).
    rig.serving.child.start_kill().unwrap();

    // The origin session sees transport loss (or staleness at worst: 3 × 1s),
    // tears down the provider set, and the catalog entry goes away.
    wait_for_module_gone(&mut consumer, &fed_id, Duration::from_secs(15)).await;
}
