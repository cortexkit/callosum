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
//!   stub_hidden) and `callosum` (listens on a loopback network port,
//!   exposes ONLY stub:stub_echo to the origin peer).
//!   ORIGIN daemon: supervises `callosum` (dials the serving fed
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

mod common;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use common::{
    build_subc_binary, catalog_modules, connect_consumer, control_rpc, count_origin_send_log_rows,
    fed_init, reserve_port, route_open, start_daemon, stub_event_count, tool_call, unique_temp_dir,
    DaemonRig,
};
use serde_json::{json, Value};
use subc_protocol::{manifest::ExecutionMode, FrameType};
use tokio::{net::TcpStream, time::Instant};

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// A reused runtime directory must not make the new startup accept the old
/// connection descriptor. The helper waits for the previous child to exit,
/// removes that descriptor and authenticates against the replacement.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn reused_runtime_waits_for_replacement_connection() {
    let subc = build_subc_binary("ck-subc");
    let config = json!({ "version": 1, "modules": {} });
    let mut first = start_daemon(&subc, "fed-reused-runtime", config.clone()).await;
    let stale = std::fs::read(&first.connection_file).expect("first descriptor");
    let rig_path = first.rig.clone();
    first.child.start_kill().expect("stop first daemon");
    let second = common::start_daemon_in(&subc, rig_path, Some(first), config).await;
    let replacement = std::fs::read(&second.connection_file).expect("replacement descriptor");
    assert_ne!(stale, replacement, "must not return the stale descriptor");
    let _consumer = connect_consumer(&second.connection_file).await;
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
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_ck-callosum"));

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
                "callosum": {
                    "program": fed_module,
                    "env": { "FED_PROFILE": serving_profile },
                    "reserved": true,
                    "reserved_prefixes": ["fed:"]
                }
            }
        }),
    )
    .await;
    common::wait_for_listener(&format!("127.0.0.1:{fed_port}")).await;

    // ORIGIN daemon: fed-module only.
    let origin = start_daemon(
        &subc_core,
        "fed-e2e-origin",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "callosum": {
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
    let modeflip =
        common::modeflip::register(&rig.serving.connection_file, ExecutionMode::Pure, false).await;

    let fed_id = format!("fed:{}:modeflip", rig.serving_fp);
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_tool_mode(&mut consumer, &fed_id, "pure", SETUP_TIMEOUT).await;
    let reexport = catalog_modules(&mut consumer, 25_000)
        .await
        .into_iter()
        .find(|module| module["module_id"].as_str() == Some(fed_id.as_str()))
        .expect("re-export must remain in the origin catalog");
    assert_eq!(reexport["module_version"], "1.0.0");

    let pure_route = route_open(&mut consumer, &fed_id, 30_000).await;
    let pure = tool_call(&mut consumer, pure_route, 30_001, "write").await;
    assert_eq!(pure.header.ty, FrameType::Response);
    assert_eq!(
        count_origin_send_log_rows(&rig.origin.rig, "modeflip"),
        0,
        "the initial pure call must not create an origin send-log intent"
    );

    modeflip.catalog_update(ExecutionMode::Mutating).await;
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

    assert_eq!(modeflip.journal.counts(), (2, 2));
    modeflip.serve_task.abort();
}

/// The shared modeflip journal records entry before its controllable dispatch
/// barrier, and completion only after a release.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn modeflip_barrier_distinguishes_entered_from_completed() {
    let rig = start_fed_rig().await;
    let modeflip =
        common::modeflip::register(&rig.serving.connection_file, ExecutionMode::Pure, true).await;
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    let fed_id = format!("fed:{}:modeflip", rig.serving_fp);
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;
    let route = route_open(&mut consumer, &fed_id, 60_000).await;
    let call = tokio::spawn(async move { tool_call(&mut consumer, route, 60_001, "write").await });
    modeflip.journal.wait_entered().await;
    assert_eq!(modeflip.journal.counts(), (1, 0));
    modeflip.journal.release();
    let terminal = call.await.expect("join modeflip call");
    assert_eq!(terminal.header.ty, FrameType::Response);
    assert_eq!(modeflip.journal.counts(), (1, 1));
}

/// The machine id the daemon sends on HELLO_ACK reaches the serving callosum's
/// `fed_identity.machine_id`, so a backup of that store carries the id of the
/// machine it served. The expected value is the daemon's own machine-id file
/// in the rig's data home, which the daemon mints at start.
///
/// MUTATION: delete the `record_daemon_machine_id` call in `run_module`
/// (main.rs) and the store never records the id.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn serving_store_records_the_daemon_machine_id() {
    let rig = start_fed_rig().await;
    let mut consumer = connect_consumer(&rig.serving.connection_file).await;
    wait_for_module(&mut consumer, "callosum", SETUP_TIMEOUT).await;

    // `start_daemon` points the daemon's XDG_DATA_HOME at `<rig>/data`, and the
    // daemon keeps its machine id at `<data home>/cortexkit/machine-id`.
    let data_home = rig.serving.rig.join("data");
    let machine_id_path = data_home.join("cortexkit").join("machine-id");
    let contents = std::fs::read_to_string(&machine_id_path).unwrap_or_else(|error| {
        panic!(
            "daemon machine-id file {}: {error}",
            machine_id_path.display()
        )
    });
    let expected = contents.trim_end_matches(['\r', '\n']).to_string();
    assert_eq!(expected.len(), 32, "daemon machine id: {contents:?}");

    // The write lands just after registration, so poll the store briefly.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let recorded = stored_machine_ids(&data_home);
        if recorded
            .iter()
            .any(|id| id.as_deref() == Some(expected.as_str()))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "serving store never recorded the daemon's machine id {expected}; \
             fed_identity.machine_id values found: {recorded:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `fed_identity.machine_id` of every callosum store under `root`, opened
/// read-only. A file that is not such a store is skipped.
fn stored_machine_ids(root: &Path) -> Vec<Option<String>> {
    fn visit(path: &Path, found: &mut Vec<Option<String>>) {
        let Ok(metadata) = std::fs::metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let Ok(entries) = std::fs::read_dir(path) else {
                return;
            };
            for entry in entries.flatten() {
                visit(&entry.path(), found);
            }
            return;
        }
        let Ok(connection) =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            return;
        };
        if let Ok(machine_id) = connection.query_row(
            "SELECT machine_id FROM fed_identity WHERE id = 0",
            [],
            |row| row.get::<_, Option<String>>(0),
        ) {
            found.push(machine_id);
        }
    }

    let mut found = Vec::new();
    visit(root, &mut found);
    found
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

// ---- the two ways serve mode ends ---------------------------------------------
//
// callosum maps how serve mode ended onto how its process ends, in `main()`,
// after `run_module` returns: SIGTERM runs the teardown and then re-raises the
// signal so the supervisor sees a signal death and respawns it; the daemon
// closing the registration connection runs the teardown and exits 0. Only a
// test that runs the real binary under a real supervisor can see which one
// happened, so these drive the ORIGIN daemon's callosum (its only module) and
// read the outcome from that daemon's supervisor surface and callosum's log.

/// Everything the ending tests need to reach the rig's own daemon. The pid
/// always comes from THIS daemon's supervisor, never from a process-name
/// lookup that could match a callosum outside the rig.
struct EndingProbe {
    stream: TcpStream,
    corr: u64,
}

impl EndingProbe {
    async fn connect(daemon: &DaemonRig) -> Self {
        Self {
            stream: connect_consumer(&daemon.connection_file).await,
            corr: 40_000,
        }
    }

    async fn rpc(&mut self, body: Value) -> Value {
        self.corr += 1;
        let frame = control_rpc(&mut self.stream, self.corr, body.clone()).await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "{body} failed: {}",
            String::from_utf8_lossy(&frame.body)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }

    /// The pid of the module's live process, from the supervisor's atomic
    /// spawn census.
    async fn live_pid(&mut self, module_id: &str) -> Option<u64> {
        let snapshot = self.rpc(json!({ "op": "supervisor.spawn_snapshot" })).await;
        snapshot["live"]
            .as_array()?
            .iter()
            .find(|spawn| spawn["module_id"] == module_id)
            .and_then(|spawn| spawn["pid"].as_u64())
    }

    /// The module's `supervisor.list` row (state, live, last exit).
    async fn supervisor_entry(&mut self, module_id: &str) -> Value {
        let list = self.rpc(json!({ "op": "supervisor.list" })).await;
        list["modules"]
            .as_array()
            .and_then(|modules| modules.iter().find(|m| m["module_id"] == module_id))
            .cloned()
            .unwrap_or_else(|| panic!("{module_id} missing from supervisor.list: {list}"))
    }

    /// A registered process of `module_id` whose pid is not `previous`, or
    /// `None` if none appears within `wait`. "Registered" is the supervisor's
    /// `live`, which for a subc module requires the registration to be up; the
    /// pid is read on both sides of it so the two facts describe one process.
    async fn registered_pid_other_than(
        &mut self,
        module_id: &str,
        previous: Option<u64>,
        wait: Duration,
    ) -> Option<u64> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some(pid) = self.live_pid(module_id).await {
                if Some(pid) != previous
                    && self.supervisor_entry(module_id).await["live"] == true
                    && self.live_pid(module_id).await == Some(pid)
                {
                    return Some(pid);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Every fleet-log segment callosum wrote under `data_home`, concatenated in
/// name (so date) order. The fleet logger names segments `callosum.<day>.log`
/// somewhere below the module's data directory, which the daemon derives from
/// the XDG_DATA_HOME the harness set; the walk finds them without restating
/// that layout here.
fn callosum_log(data_home: &Path) -> String {
    fn visit(path: &Path, found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(&path, found);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| {
                    name.strip_prefix("callosum.")
                        .and_then(|rest| rest.strip_suffix(".log"))
                        .is_some_and(|day| day.len() == 10 && day.as_bytes()[4] == b'-')
                })
            {
                found.push(path);
            }
        }
    }
    let mut segments = Vec::new();
    visit(data_home, &mut segments);
    segments.sort_by_key(|path| path.file_name().map(|n| n.to_os_string()));
    segments
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect()
}

/// Wait until callosum's log shows `cause` as a teardown cause followed by the
/// teardown's completion line, and panic naming what is missing otherwise.
async fn wait_for_teardown_logged(data_home: &Path, cause: &str) {
    let started = format!("tearing down: {cause}");
    let completed = "teardown complete after";
    // The teardown joins a few background tasks after the stop and the log
    // writer flushes on exit; on this machine the pair lands well under a
    // second after the stop, so 10 s only bounds how long a broken build takes
    // to report.
    let wait = Duration::from_secs(10);
    let deadline = Instant::now() + wait;
    loop {
        let log = callosum_log(data_home);
        if let Some(at) = log.find(&started) {
            if log[at..].contains(completed) {
                return;
            }
        }
        if Instant::now() >= deadline {
            let tail: String = log
                .lines()
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                log.contains(&started),
                "callosum never logged {started:?} within {wait:?}; log tail:\n{tail}"
            );
            panic!("callosum logged {started:?} but not a later {completed:?} within {wait:?}; log tail:\n{tail}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait until the origin callosum (pid `pid`) has finished starting up.
///
/// Registration is NOT enough: callosum registers early in `run_module` and
/// only installs its SIGTERM listener once every runtime is spawned, so a
/// SIGTERM in between takes the default action and dies with no teardown
/// logged. The origin's re-export of the serving stub is published by a peer
/// runtime that is spawned just before the listener, with no await between
/// the two, and only after a network handshake, so its appearance in the
/// origin catalog means the listener is in place.
async fn wait_until_past_startup(rig: &FedRig, probe: &mut EndingProbe, pid: u64) {
    let fed_id = format!("fed:{}:stub", rig.serving_fp);
    wait_for_module(&mut probe.stream, &fed_id, SETUP_TIMEOUT).await;
    assert_eq!(
        probe.live_pid("callosum").await,
        Some(pid),
        "callosum restarted while starting up"
    );
}

// The respawn after a crash is observed at about 150 ms here, and a fresh
// callosum registers within a second or two; 5 s is that plus headroom. The
// same window is how long the stopped module must stay down, so a respawn the
// supervisor would make is inside it with room to spare.
const RESPAWN_WAIT: Duration = Duration::from_secs(5);

/// SIGTERM (launchd's process-group kill at a daemon cut, or an operator's
/// `kill -TERM`) must run callosum's logged teardown and then end the process
/// BY that signal, which the supervisor treats as a crash and respawns.
///
/// Fences: removing the re-raise (`Stop::Signalled` exiting 0) leaves the
/// module down, failing on "no respawn"; removing the SIGTERM `select!` arm
/// fails on the missing "tearing down: received SIGTERM" line.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn sigterm_tears_down_then_dies_by_signal_and_is_respawned() {
    let rig = start_fed_rig().await;
    let data_home = rig.origin.rig.join("data");
    let mut probe = EndingProbe::connect(&rig.origin).await;

    let first = probe
        .registered_pid_other_than("callosum", None, SETUP_TIMEOUT)
        .await
        .expect("callosum never registered with the origin daemon");
    wait_until_past_startup(&rig, &mut probe, first).await;

    // `kill` is the rig daemon's own child: the pid came from its supervisor.
    let status = std::process::Command::new("kill")
        .args(["-TERM", &first.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -TERM {first} failed");

    wait_for_teardown_logged(&data_home, "received SIGTERM").await;

    let second = probe
        .registered_pid_other_than("callosum", Some(first), RESPAWN_WAIT)
        .await;
    let entry = probe.supervisor_entry("callosum").await;
    assert!(
        second.is_some(),
        "no respawn: no callosum other than pid {first} registered within {RESPAWN_WAIT:?} \
         after SIGTERM; supervisor entry: {entry}"
    );
    assert_eq!(
        entry["last_exit_signal"], 15,
        "callosum must die by SIGTERM after its teardown; supervisor entry: {entry}"
    );
    assert!(
        entry["last_exit_code"].is_null(),
        "a signal death carries no exit code; supervisor entry: {entry}"
    );
}

/// A supervised stop (what `ck module stop` sends) closes the registration
/// connection: callosum must run its logged teardown and exit 0, and the
/// module must stay stopped.
///
/// Fences: re-raising SIGTERM on this ending too (`Stop::Closed` calling
/// `die_of_sigterm`) turns the exit into signal 15, failing on the exit-status
/// assertion. The supervisor does not respawn a module an operator stopped
/// however it exits, so "stays stopped" alone would not catch that mutation.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn connection_close_tears_down_then_exits_zero_and_stays_stopped() {
    let rig = start_fed_rig().await;
    let data_home = rig.origin.rig.join("data");
    let mut probe = EndingProbe::connect(&rig.origin).await;

    let first = probe
        .registered_pid_other_than("callosum", None, SETUP_TIMEOUT)
        .await
        .expect("callosum never registered with the origin daemon");
    wait_until_past_startup(&rig, &mut probe, first).await;

    // The same request `ck module stop callosum` sends, on the rig's daemon.
    let ack = probe
        .rpc(json!({
            "op": "supervisor.set_enabled",
            "module_id": "callosum",
            "enabled": false
        }))
        .await;
    assert_eq!(ack["applied"], true, "stop was not applied: {ack}");

    wait_for_teardown_logged(&data_home, "registration connection closed").await;

    let respawned = probe
        .registered_pid_other_than("callosum", Some(first), RESPAWN_WAIT)
        .await;
    let entry = probe.supervisor_entry("callosum").await;
    assert!(
        respawned.is_none(),
        "respawned: callosum pid {respawned:?} registered after a supervised stop \
         (stopped pid {first}); supervisor entry: {entry}"
    );
    assert_eq!(
        entry["last_exit_code"], 0,
        "callosum must exit 0 when its registration connection closes; supervisor entry: {entry}"
    );
    assert!(
        entry["last_exit_signal"].is_null(),
        "callosum must not die by a signal when its registration connection closes; \
         supervisor entry: {entry}"
    );
}

// The origin daemon's only peer is the scripted listener, which does not run a daemon.
struct OriginRig {
    daemon: DaemonRig,
    config: Value,
    profile: PathBuf,
    key_dir: PathBuf,
    peer_pub: String,
}

async fn start_origin_rig(
    subc: &Path,
    peer_pub: &str,
    peer_address: &str,
    body_cap: u64,
) -> OriginRig {
    let key_dir = unique_temp_dir("fed-scripted-origin-keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key = key_dir.join("origin.key");
    fed_init(&key);
    let root = key_dir.join("origin-root");
    std::fs::create_dir_all(&root).unwrap();
    let profile = key_dir.join("origin-profile.json");
    std::fs::write(
        &profile,
        serde_json::to_vec_pretty(&json!({
            "device_key_path": key,
            "peers": [{
                "name": "scripted",
                "public_key_hex": peer_pub,
                "verified": true,
                "address": peer_address,
                "keepalive_interval_ms": 1000,
                "max_body_bytes": body_cap,
                "bind_identity": {
                    "project_root": root,
                    "harness": "fed-e2e",
                    "session": "scripted-peer"
                }
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let config = json!({
        "version": 1,
        "storage": { "backend": "sqlite" },
        "modules": { "callosum": {
            "program": env!("CARGO_BIN_EXE_ck-callosum"),
            "env": { "FED_PROFILE": profile },
            "reserved": true,
            "reserved_prefixes": ["fed:"]
        }}
    });
    let daemon = start_daemon(subc, "fed-scripted-origin", config.clone()).await;
    OriginRig {
        daemon,
        config,
        profile,
        key_dir,
        peer_pub: peer_pub.to_string(),
    }
}

struct OriginStore {
    incarnation: String,
    roster_keys: Vec<String>,
    send_log: Vec<(String, String, String, i64, Option<String>)>,
    peer_epoch_poison: Vec<(String, String, i64, String)>,
}

// Only open the store after the child exits; live SQLite WAL reads can race a write.
fn read_origin_store(root: &Path) -> OriginStore {
    fn visit(path: &Path) -> Option<OriginStore> {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).ok()?.flatten() {
                if let Some(store) = visit(&entry.path()) {
                    return Some(store);
                }
            }
            return None;
        }
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .ok()?;
        let incarnation: String = conn
            .query_row(
                "SELECT incarnation FROM fed_identity WHERE id = 0",
                [],
                |row| row.get(0),
            )
            .ok()?;
        let roster_keys = conn
            .prepare("SELECT peer_pubkey_hex FROM roster")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let send_log = conn.prepare("SELECT state, peer_fp, incarnation, seq, peer_ledger_epoch FROM send_log ORDER BY seq").unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            .unwrap().map(Result::unwrap).collect();
        let peer_epoch_poison = conn
            .prepare(
                "SELECT peer_fp, peer_ledger_epoch, poisoned_ms, reason FROM peer_epoch_poison",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        Some(OriginStore {
            incarnation,
            roster_keys,
            send_log,
            peer_epoch_poison,
        })
    }
    visit(root).expect("origin fed store after child exit")
}

async fn wait_for_origin_migration(profile: &Path) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        if let Ok(bytes) = std::fs::read(profile) {
            if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                if value["peers"][0].get("verified").is_none() {
                    return;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "origin profile verification was not migrated"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn recreate_origin_store(subc: &Path, origin: OriginRig) -> OriginRig {
    let OriginRig {
        daemon,
        config,
        profile,
        key_dir,
        peer_pub,
    } = origin;
    let rig = common::stop_daemon_retaining(daemon).await;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        match std::fs::remove_dir_all(rig.join("data")) {
            Ok(()) => break,
            Err(error)
                if error.kind() == std::io::ErrorKind::DirectoryNotEmpty
                    && Instant::now() < deadline =>
            {
                // A supervised module may still be closing a store file after subc exits.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => panic!("remove origin store, retain device key: {error}"),
        }
    }
    let mut profile_json: Value =
        serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    profile_json["peers"][0]["verified"] = json!(true);
    std::fs::write(&profile, serde_json::to_vec_pretty(&profile_json).unwrap()).unwrap();
    let daemon = common::start_daemon_in(subc, rig, None, config.clone()).await;
    OriginRig {
        daemon,
        config,
        profile,
        key_dir,
        peer_pub,
    }
}

#[tokio::test]
#[ignore = "builds sibling binary and starts a real daemon"]
async fn scripted_origin_store_recreation_remigrates_peer() {
    let subc = build_subc_binary("ck-subc");
    let keys = unique_temp_dir("fed-scripted-peer-key");
    std::fs::create_dir_all(&keys).unwrap();
    let (peer_pub, _) = fed_init(&keys.join("peer.key"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let scripted_peer_hello_body_cap = 16_777_216;
    let origin = start_origin_rig(&subc, &peer_pub, &address, scripted_peer_hello_body_cap).await;
    wait_for_origin_migration(&origin.profile).await;
    let first_path = common::stop_daemon_retaining(origin.daemon).await;
    let first = read_origin_store(&first_path.join("data"));
    assert!(first.roster_keys.contains(&peer_pub));
    assert!(first.send_log.is_empty());
    assert!(first.peer_epoch_poison.is_empty());
    let daemon = common::start_daemon_in(&subc, first_path, None, origin.config.clone()).await;
    let origin = OriginRig { daemon, ..origin };
    let origin = recreate_origin_store(&subc, origin).await;
    wait_for_origin_migration(&origin.profile).await;
    let second_path = common::stop_daemon_retaining(origin.daemon).await;
    let second = read_origin_store(&second_path.join("data"));
    assert_ne!(first.incarnation, second.incarnation);
    assert!(second.roster_keys.contains(&origin.peer_pub));
    std::fs::remove_dir_all(second_path).unwrap();
    std::fs::remove_dir_all(origin.key_dir).unwrap();
    std::fs::remove_dir_all(keys).unwrap();
}
