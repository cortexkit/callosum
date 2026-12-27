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
//! `cargo test -p fed-module --test it -- two_daemon_e2e:: --ignored --nocapture`

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use crate::common::{
    build_subc_binary, catalog_modules, ckdev_binary, ckdev_callosum, ckdev_subc, connect_consumer,
    control_rpc, count_origin_send_log_rows, fed_init, read_origin_store, recreate_origin_store,
    rig_profile, route_open, start_daemon, start_origin_rig, stub_event_count, tool_call,
    unique_temp_dir, wait_for_callosum_listener, DaemonRig, OriginRig,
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
    let subc = ckdev_subc();
    let config = json!({ "version": 1, "modules": {} });
    let mut first = start_daemon(&subc, "fed-reused-runtime", config.clone(), SETUP_TIMEOUT).await;
    let stale = std::fs::read(&first.connection_file).expect("first descriptor");
    let rig_path = first.rig.clone();
    first.child.start_kill().expect("stop first daemon");
    let second =
        crate::common::start_daemon_in(&subc, rig_path, Some(first), config, SETUP_TIMEOUT).await;
    let replacement = std::fs::read(&second.connection_file).expect("replacement descriptor");
    assert_ne!(stale, replacement, "must not return the stale descriptor");
    let _consumer = connect_consumer(&second.connection_file).await;
}

async fn wait_for_module(stream: &mut TcpStream, module_id: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    let mut corr = 1000;
    loop {
        let modules = catalog_modules(stream, corr, READ_TIMEOUT).await;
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

// ---- the rig ----------------------------------------------------------------

struct FedRig {
    serving: DaemonRig,
    origin: DaemonRig,
    serving_fp: String,
    #[cfg(unix)]
    origin_pub: String,
    stub_events: PathBuf,
    keys_dir: PathBuf,
}

impl Drop for FedRig {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // List both roots before either daemon's independent post-mortem.
            // A missing segment must not look like an omitted second daemon.
            for (side, daemon) in [("serving", &self.serving), ("origin", &self.origin)] {
                println!(
                    "==== {side} callosum logs: {} ====\n{}",
                    daemon.rig.display(),
                    crate::common::rig_report::callosum_log_inventory(&daemon.rig)
                );
            }
        }
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

fn scope_test_config(
    mut config: Value,
    fixture: Option<&std::path::Path>,
    keys: &std::path::Path,
    origin: bool,
) -> Value {
    if let Some(fixture) = fixture {
        let journal = keys.join("claim-journal");
        std::fs::create_dir_all(&journal).unwrap();
        let id = if origin {
            "scope-origin"
        } else {
            "scope-probe"
        };
        config["modules"][id] = json!({"program":fixture,"reserved":true,
            "env":{"FED_SCOPE_MODULE_ID":id,"FED_SCOPE_JOURNAL":journal}});
        if origin {
            config["scope_authority_owners"] = json!(["scope-origin"]);
        }
    }
    config
}

async fn start_fed_rig() -> FedRig {
    start_fed_rig_with_claims(false).await
}

async fn start_fed_rig_with_claims(claims: bool) -> FedRig {
    start_fed_rig_with_grace(claims, 90_000, false, None).await
}

fn seed_machine_pairing(
    rig: &Path,
    store: &Path,
    local_id: &subc_protocol::MachineId,
    peer: fed_core::identity::PublicKey,
    peer_id: &subc_protocol::MachineId,
) {
    std::fs::write(
        rig.join("data/cortexkit/machine-id"),
        format!("{}\n", local_id.as_str()),
    )
    .unwrap();
    crate::common::seed_roster_class(store, peer, Some("computer"), Some(peer_id.as_str()));
}

async fn start_fed_rig_with_grace(
    claims: bool,
    reconnect_grace_ms: u64,
    bind_machine_ids: bool,
    modeflip: Option<&crate::common::modeflip::Registration>,
) -> FedRig {
    let subc_core = ckdev_subc();
    let stub = ckdev_binary(build_subc_binary("fake-aft-stub"));
    let fed_module = ckdev_callosum();
    #[cfg(unix)]
    let scope_fixture = claims.then(super::federated_scopes::fixture);
    #[cfg(not(unix))]
    let scope_fixture: Option<PathBuf> = None;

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
    let serving_rig = unique_temp_dir("fed-e2e-serving");
    let origin_rig = unique_temp_dir("fed-e2e-origin");
    let origin_peer = fed_core::identity::PublicKey::from_hex(&origin_pub).unwrap();
    let serving_peer = fed_core::identity::PublicKey::from_hex(&serving_pub).unwrap();
    let serving_store = crate::common::seed_computer_roster(&serving_rig, origin_peer);
    let origin_store = crate::common::seed_computer_roster(&origin_rig, serving_peer);
    if bind_machine_ids {
        // Start both daemons with the ids already bound, so the test does not
        // replace either pairing while its scopes and routes are live.
        let new_id =
            || subc_protocol::MachineId::parse(&uuid::Uuid::new_v4().simple().to_string()).unwrap();
        let (serving_id, origin_id) = (new_id(), new_id());
        seed_machine_pairing(
            &serving_rig,
            &serving_store,
            &serving_id,
            origin_peer,
            &origin_id,
        );
        seed_machine_pairing(
            &origin_rig,
            &origin_store,
            &origin_id,
            serving_peer,
            &serving_id,
        );
    }

    let stub_events = keys_dir.join("stub-events.jsonl");

    let mut expose = vec![
        json!({"module":"stub","tool":"stub_echo"}),
        json!({"module":"modeflip","tool":"write"}),
    ];
    if claims {
        expose.push(json!({"module":"scope-probe","tool":"stamp"}));
        expose.push(json!({"module":"scope-probe","operation":"watch"}));
    }
    // The serving peer can call stub_echo and modeflip:write.
    let serving_fixture = rig_profile(json!({
            "device_key_path": serving_key,
            "listen_addr": "127.0.0.1:0",
            "expose_profiles": {"serving": {"expose": expose}},
            "peers": [{
                "name": "origin",
                "public_key_hex": origin_pub,
                "verified": true,
                "expose_profile": "serving",
                "keepalive_interval_ms": 1000,
                "bind_identity": {
                    "project_root": serving_root,
                    "session": "fed-peer-origin"
                }
            }]
    }));

    // SERVING daemon: stub + fed-module, with managed storage (the descriptor
    // arrives via the real HELLO_ACK path — broker guidance) and the P2
    // `fed:` prefix reservation owned by the federation module.
    let serving = crate::common::start_daemon_in(
        &subc_core,
        serving_rig,
        None,
        scope_test_config(
            {
                let mut config = json!({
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
                        "test_fixture": serving_fixture,
                        "reserved": true,
                        "reserved_prefixes": ["fed:"]
                    }
                }
                });
                if let Some(modeflip) = modeflip {
                    config["modules"]["modeflip"] = modeflip.module_config();
                }
                config
            },
            scope_fixture.as_deref(),
            &keys_dir,
            false,
        ),
        SETUP_TIMEOUT,
    )
    .await;
    let listen_addr = crate::common::wait_for_callosum_listener(&serving, SETUP_TIMEOUT).await;

    #[cfg(unix)]
    if claims {
        // Wait for the receiver's scope before the origin can connect.
        let store = super::federated_scopes::locate_store(&serving.rig.join("data")).unwrap();
        let key = fed_core::identity::PublicKey::from_hex(&origin_pub).unwrap();
        let reference = super::federated_scopes::scope_ref_for(key, &store);
        let (observer, observer_task) =
            super::federated_scopes::observer_at(&serving.connection_file).await;
        super::federated_scopes::wait_scope(&observer, &reference, |scope| {
            scope.attributes.federated.as_ref().unwrap().peer_class
                == subc_protocol::scope::FederatedPeerClass::Computer
        })
        .await;
        observer_task.abort();
    }

    // Publish the bound address before starting the peer that dials it.
    let origin_fixture = rig_profile(json!({
            "device_key_path": origin_key,
            "listen_addr": "127.0.0.1:0",
            "peers": [{
                "name": "serving",
                "public_key_hex": serving_pub,
                "verified": true,
                "address": listen_addr,
                "keepalive_interval_ms": 1000,
                "reconnect_grace_ms": reconnect_grace_ms,
                "bind_identity": {
                    "project_root": origin_root,
                    "session": "fed-peer-serving"
                }
            }]
    }));

    // ORIGIN daemon: fed-module only.
    let origin = crate::common::start_daemon_in(
        &subc_core,
        origin_rig,
        None,
        scope_test_config(
            json!({
                "version": 1,
                "storage": { "backend": "sqlite" },
                "modules": {
                    "callosum": {
                        "program": fed_module,
                        "test_fixture": origin_fixture,
                        "reserved": true,
                        "reserved_prefixes": ["fed:"]
                    }
                }
            }),
            scope_fixture.as_deref(),
            &keys_dir,
            true,
        ),
        SETUP_TIMEOUT,
    )
    .await;

    FedRig {
        serving,
        origin,
        serving_fp,
        #[cfg(unix)]
        origin_pub,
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
        let modules = catalog_modules(stream, corr, READ_TIMEOUT).await;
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

    let route = route_open(&mut consumer, &fed_id, 1, READ_TIMEOUT).await;

    // Exposed tool: full round trip through both daemons + the tunnel.
    let frame = tool_call(&mut consumer, route, 2, "stub_echo", READ_TIMEOUT).await;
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
    let frame = tool_call(&mut consumer, route, 3, "stub_hidden", READ_TIMEOUT).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "stub_hidden must be refused"
    );
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "fed_not_exposed");

    // ...and the stub never saw a second call. Instead of sleeping before
    // the absence check, make one more exposed call on the same route and
    // wait until the stub records it. The refused call was answered before
    // that call was sent, so a stray dispatch of it would by then normally
    // have been recorded too, and the count would be more than one higher.
    let frame = tool_call(&mut consumer, route, 4, "stub_echo", READ_TIMEOUT).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "barrier call must succeed"
    );
    let deadline = Instant::now() + READ_TIMEOUT;
    while stub_event_count(&rig.stub_events, "terminal") <= calls_after_allowed {
        assert!(
            Instant::now() < deadline,
            "the stub never recorded the barrier call"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        stub_event_count(&rig.stub_events, "terminal"),
        calls_after_allowed + 1,
        "the refused call must never reach the stub"
    );

    // Both computers run this build, so their link has the second key exchange,
    // and each of them says so.
    for (side, daemon) in [("serving", &rig.serving), ("origin", &rig.origin)] {
        let log = callosum_log(&daemon.rig.join("data"));
        let hellos: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("the hello with a peer settled the features"))
            .collect();
        assert!(!hellos.is_empty(), "{side} logged no hello");
        assert!(
            hellos
                .iter()
                .all(|line| line.contains("is_quantum_safe=true")),
            "{side}: {hellos:#?}"
        );
    }
}

/// A catalog mutability change must replace the re-export handler because the
/// handler captures execution modes at registration time. The daemon fixes a
/// tool's kind per registration, so the serving module changes it by restarting.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn pure_to_mutating_catalog_refresh_routes_the_next_call_through_send_log() {
    let modeflip =
        crate::common::modeflip::Registration::prepare(ExecutionMode::Pure, false, None).await;
    let rig = start_fed_rig_with_grace(false, 90_000, false, Some(&modeflip)).await;
    modeflip
        .wait_ready(&rig.serving.connection_file, SETUP_TIMEOUT)
        .await;

    let fed_id = format!("fed:{}:modeflip", rig.serving_fp);
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_tool_mode(&mut consumer, &fed_id, "pure", SETUP_TIMEOUT).await;
    let reexport = catalog_modules(&mut consumer, 25_000, READ_TIMEOUT)
        .await
        .into_iter()
        .find(|module| module["module_id"].as_str() == Some(fed_id.as_str()))
        .expect("re-export must remain in the origin catalog");
    assert_eq!(reexport["module_version"], "1.0.0");

    let pure_route = route_open(&mut consumer, &fed_id, 30_000, READ_TIMEOUT).await;
    let pure = tool_call(&mut consumer, pure_route, 30_001, "write", READ_TIMEOUT).await;
    assert_eq!(
        pure.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&pure.body)
    );
    assert_eq!(
        count_origin_send_log_rows(&rig.origin.rig, "modeflip"),
        0,
        "the initial pure call must not create an origin send-log intent"
    );

    modeflip
        .restart(
            &rig.serving.connection_file,
            ExecutionMode::Mutating,
            SETUP_TIMEOUT,
        )
        .await;
    wait_for_tool_mode(&mut consumer, &fed_id, "mutating", SETUP_TIMEOUT).await;
    let mutating_route = route_open(&mut consumer, &fed_id, 30_002, READ_TIMEOUT).await;
    let mutating = tool_call(&mut consumer, mutating_route, 30_003, "write", READ_TIMEOUT).await;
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
}

/// The shared modeflip journal records entry before its controllable dispatch
/// barrier, and completion only after a release.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn modeflip_barrier_distinguishes_entered_from_completed() {
    let modeflip =
        crate::common::modeflip::Registration::prepare(ExecutionMode::Pure, true, None).await;
    let rig = start_fed_rig_with_grace(false, 90_000, false, Some(&modeflip)).await;
    modeflip
        .wait_ready(&rig.serving.connection_file, SETUP_TIMEOUT)
        .await;
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    let fed_id = format!("fed:{}:modeflip", rig.serving_fp);
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;
    let route = route_open(&mut consumer, &fed_id, 60_000, READ_TIMEOUT).await;
    let call = tokio::spawn(async move {
        tool_call(&mut consumer, route, 60_001, "write", READ_TIMEOUT).await
    });
    modeflip.journal.wait_entered(SETUP_TIMEOUT).await;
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

/// A partition keeps a verified computer's re-export registered as away.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn partition_retains_the_computer_reexport_as_away() {
    let mut rig = start_fed_rig_with_grace(false, 1_000, false, None).await;
    let fed_id = format!("fed:{}:stub", rig.serving_fp);

    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;

    // Kill the serving daemon (takes its fed-module and stub with it).
    rig.serving.child.start_kill().unwrap();

    let store = rusqlite::Connection::open_with_flags(
        rig.origin.rig.join("data/cortexkit/callosum/store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let away_since = loop {
        let since: Option<i64> = store
            .query_row("SELECT away_since_ms FROM peer_catalogs", [], |row| {
                row.get(0)
            })
            .unwrap();
        if let Some(since) = since {
            break u64::try_from(since).unwrap();
        }
        assert!(Instant::now() < deadline, "computer did not become away");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let modules = catalog_modules(&mut consumer, 5000, READ_TIMEOUT).await;
    assert!(modules.iter().any(|module| module["module_id"] == fed_id));
    let route = route_open(&mut consumer, &fed_id, 5001, READ_TIMEOUT).await;
    let error = tool_call(&mut consumer, route, 5002, "stub_echo", READ_TIMEOUT).await;
    assert_eq!(error.header.ty, FrameType::Error);
    let error: Value = serde_json::from_slice(&error.body).unwrap();
    assert_eq!(error["code"], "fed_peer_away");
    assert_eq!(error["detail"]["machine"], "serving");
    assert_eq!(error["detail"]["away_since_ms"], away_since);
    let cause = &error["detail"]["causes"][0];
    assert_eq!(cause["code"], "computer_away");
    assert_eq!(cause["started"], "no");
    assert_eq!(cause["values"]["since"], away_since);
    assert!(!error["message"].as_str().unwrap().contains("[effect:"));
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
        let frame = control_rpc(&mut self.stream, self.corr, body.clone(), READ_TIMEOUT).await;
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
    // The cause can go on, for example with how the connection ended.
    let started = format!("tearing down detail=\"{cause}");
    let completed = "teardown complete elapsed_ms=";
    // The connection-end hook allows main up to 20 s to tear down and flush
    // its logs before the SDK exits. Bound the positive wait outside that
    // budget so a stalled teardown still produces a named test failure.
    let wait = Duration::from_secs(30);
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

// A supervised stop must leave the module down throughout this absence window.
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
        .registered_pid_other_than("callosum", Some(first), SETUP_TIMEOUT)
        .await;
    let entry = probe.supervisor_entry("callosum").await;
    assert!(
        second.is_some(),
        "no respawn: no callosum other than pid {first} registered within {SETUP_TIMEOUT:?} \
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

/// Measures how long a computer needs until it is connected to a device again
/// after its program stood still for a minute, as during sleep. The other side
/// has given the connection up long before that.
///
/// A stopped program isn't quite a computer that sleeps: its `Instant` goes on.
/// So the timers of the session and of the dialer are due at once here even
/// without the wake signal, and the number shows no gain from it. What this
/// proves is that the real program notices the pause and is back soon.
#[cfg(unix)]
#[tokio::test]
#[ignore = "builds sibling binaries, binds loopback ports and takes over a minute"]
async fn a_program_that_stood_still_for_a_minute_is_connected_again_soon() {
    let rig = start_fed_rig().await;
    let data_home = rig.origin.rig.join("data");
    let mut probe = EndingProbe::connect(&rig.origin).await;
    let pid = probe
        .registered_pid_other_than("callosum", None, SETUP_TIMEOUT)
        .await
        .expect("callosum never registered with the origin daemon");
    wait_until_past_startup(&rig, &mut probe, pid).await;
    let connections = || {
        callosum_log(&data_home)
            .matches("the hello with a peer settled")
            .count()
    };
    let before = connections();
    assert!(before > 0, "the first connection wasn't logged");

    // The rig daemon's own child: the pid came from its supervisor.
    let signal = |name: &str| {
        let status = std::process::Command::new("kill")
            .args([name, &pid.to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill {name} {pid} failed");
    };
    signal("-STOP");
    tokio::time::sleep(Duration::from_secs(60)).await;
    let woke = Instant::now();
    signal("-CONT");
    while connections() == before {
        assert!(
            woke.elapsed() < Duration::from_secs(90),
            "not connected again after {:?}",
            woke.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let connected = woke.elapsed();

    let fed_id = format!("fed:{}:stub", rig.serving_fp);
    let mut corr = 60_000;
    loop {
        let route = route_open(&mut probe.stream, &fed_id, corr, READ_TIMEOUT).await;
        let reply = tool_call(
            &mut probe.stream,
            route,
            corr + 1,
            "stub_echo",
            READ_TIMEOUT,
        )
        .await;
        if reply.header.ty == FrameType::Response {
            break;
        }
        assert!(
            woke.elapsed() < Duration::from_secs(90),
            "no call went through: {}",
            String::from_utf8_lossy(&reply.body)
        );
        corr += 2;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!(
        "after 60 s of standing still: connected after {connected:?}, first call after {:?}",
        woke.elapsed()
    );
    assert_eq!(
        probe.live_pid("callosum").await,
        Some(pid),
        "the supervisor replaced the program, so the numbers are those of a start"
    );
    assert_eq!(
        callosum_log(&data_home)
            .matches("this computer slept")
            .count(),
        1,
        "one line for one wake"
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

#[tokio::test]
#[ignore = "builds sibling binary and starts a real daemon"]
async fn scripted_origin_store_recreation_remigrates_peer() {
    let subc = ckdev_subc();
    let keys = unique_temp_dir("fed-scripted-peer-key");
    std::fs::create_dir_all(&keys).unwrap();
    let (peer_pub, _) = fed_init(&keys.join("peer.key"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let scripted_peer_hello_body_cap = 16_777_216;
    let origin = start_origin_rig(
        &subc,
        &peer_pub,
        &address,
        scripted_peer_hello_body_cap,
        SETUP_TIMEOUT,
    )
    .await;
    wait_for_callosum_listener(&origin.daemon, SETUP_TIMEOUT).await;
    let first_path = OriginRig::stop_retaining(origin.daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
    let first = read_origin_store(&first_path.join("data"));
    assert!(first.roster_keys.contains(&peer_pub));
    assert!(first.send_log.is_empty());
    assert!(first.peer_epoch_poison.is_empty());
    let daemon = crate::common::start_daemon_in(
        &subc,
        first_path,
        None,
        origin.config.clone(),
        SETUP_TIMEOUT,
    )
    .await;
    let origin = OriginRig { daemon, ..origin };
    let origin = recreate_origin_store(&subc, origin, SETUP_TIMEOUT, READ_TIMEOUT).await;
    wait_for_callosum_listener(&origin.daemon, SETUP_TIMEOUT).await;
    let second_path = OriginRig::stop_retaining(origin.daemon, SETUP_TIMEOUT, READ_TIMEOUT).await;
    let second = read_origin_store(&second_path.join("data"));
    assert_ne!(first.incarnation, second.incarnation);
    assert!(second.roster_keys.contains(&origin.peer_pub));
    std::fs::remove_dir_all(second_path).unwrap();
    std::fs::remove_dir_all(origin.key_dir).unwrap();
    std::fs::remove_dir_all(keys).unwrap();
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn call_origin_and_claims_cross_two_daemons_in_provider_scope_stamps() {
    use subc_protocol::{
        scope::{ScopeKind, ScopeStamp},
        Flags, MachineId, Principal, Priority,
    };
    let rig = start_fed_rig_with_grace(true, 90_000, true, None).await;
    async fn supports_origin(daemon: &DaemonRig) -> bool {
        let result = EndingProbe::connect(daemon)
            .await
            .rpc(json!({"op":"server.describe"}))
            .await;
        let caps = result["capabilities"]
            .as_array()
            .expect("daemon capabilities");
        assert!(caps.iter().any(|cap| cap == "scope-federated/v1"));
        caps.iter().any(|cap| cap == "scope-federated/v2")
    }
    let v2 = supports_origin(&rig.origin).await;
    assert_eq!(
        supports_origin(&rig.serving).await,
        v2,
        "rigs use the same daemon build"
    );
    println!(
        "two-daemon call origin: {}",
        if v2 { "v2 stamps" } else { "v1 compatibility" }
    );
    let origin_key = fed_core::identity::PublicKey::from_hex(&rig.origin_pub).unwrap();
    let machine =
        std::fs::read_to_string(rig.origin.rig.join("data/cortexkit/machine-id")).unwrap();
    let machine_id = MachineId::parse(machine.trim()).unwrap();
    let store = super::federated_scopes::locate_store(&rig.serving.rig.join("data")).unwrap();
    let reference = super::federated_scopes::scope_ref_for(origin_key, &store);
    let (observer, observer_task) =
        super::federated_scopes::observer_at(&rig.serving.connection_file).await;
    let expected_box = v2.then_some(machine_id.as_str());
    let base = super::federated_scopes::wait_scope(&observer, &reference, |stamp| {
        stamp
            .attributes
            .federated
            .as_ref()
            .unwrap()
            .peer_box_id
            .as_deref()
            == expected_box
    })
    .await;
    observer_task.abort();
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while !rig.keys_dir.join("claim-journal/head-ready").exists() {
        assert!(
            Instant::now() < deadline,
            "supervised reserved scope owner did not sync its head"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let fed_id = format!("fed:{}:scope-probe", rig.serving_fp);
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut consumer, &fed_id, SETUP_TIMEOUT).await;
    wait_for_module(
        &mut consumer,
        &format!("fed:{}:stub", rig.serving_fp),
        SETUP_TIMEOUT,
    )
    .await;
    for (daemon, peer) in [
        (&rig.origin, rig.serving_fp.as_str()),
        (&rig.serving, &origin_key.fingerprint()),
    ] {
        let hello = format!("settled the features of the session peer_id={peer} ");
        let deadline = Instant::now() + SETUP_TIMEOUT;
        loop {
            let log = callosum_log(&daemon.rig.join("data"));
            let mut seen = false;
            for features in log.lines().filter_map(|line| {
                line.split_once(&hello)?
                    .1
                    .split_once(" features=\"")?
                    .1
                    .split_once('"')
                    .map(|(features, _)| features)
            }) {
                seen = true;
                assert_eq!(
                    features
                        .split(", ")
                        .any(|feature| feature == "call-origin-v1"),
                    v2,
                    "settled features: {features}"
                );
            }
            if seen {
                break;
            }
            assert!(Instant::now() < deadline, "no settled hello for {peer}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    wait_for_module(&mut consumer, "scope-origin", SETUP_TIMEOUT).await;
    let route = route_open(&mut consumer, "scope-origin", 91_000, SETUP_TIMEOUT).await;
    async fn invoke(
        consumer: &mut TcpStream,
        route: (u16, u32),
        corr: u64,
        module: &str,
        mode: &str,
    ) -> Value {
        let request = subc_protocol::frame::Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.0,
            route.1,
            corr,
            serde_json::to_vec(
                &json!({"name":"stamp","arguments":{"module":module,"scoped":mode == "head","run":mode == "run"}}),
            )
            .unwrap(),
        )
        .unwrap();
        subc_transport::write_frame(consumer, &request)
            .await
            .unwrap();
        loop {
            let frame = crate::common::read_frame_timeout(consumer, SETUP_TIMEOUT).await;
            if frame.header.corr == corr
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                assert_eq!(
                    frame.header.ty,
                    FrameType::Response,
                    "local scope stub refused: {}",
                    String::from_utf8_lossy(&frame.body)
                );
                return serde_json::from_slice(&frame.body).unwrap();
            }
        }
    }
    assert_eq!(
        base.attributes.federated.as_ref().unwrap().peer_class,
        subc_protocol::scope::FederatedPeerClass::Computer
    );
    assert_eq!(base.kind, ScopeKind::Federated);
    assert!(base.scope_ref.starts_with("fed-base:"));
    assert!(base.parent.is_none());
    assert!(base
        .attributes
        .federated
        .as_ref()
        .unwrap()
        .remote_claim
        .is_none());
    let observed = invoke(&mut consumer, route, 91_001, &fed_id, "unscoped").await;
    let unscoped: ScopeStamp = serde_json::from_value(observed["scope"].clone()).unwrap();
    let principal = Principal::Reserved {
        module_id: "scope-origin".into(),
    };
    let facts = unscoped.attributes.federated.as_ref().unwrap();
    if v2 {
        assert_eq!(unscoped.parent.as_ref().unwrap().scope_ref, base.scope_ref);
    } else {
        assert!(unscoped.parent.is_none());
        assert_eq!(unscoped.scope_ref, base.scope_ref);
    }
    assert!(facts.remote_claim.is_none());
    assert!(facts.project.is_none());
    assert_eq!(facts.origin_principal.as_ref(), v2.then_some(&principal));
    assert_eq!(facts.peer_box_id.as_deref(), expected_box);

    let observed = invoke(&mut consumer, route, 91_002, &fed_id, "head").await;
    let claimed: ScopeStamp = serde_json::from_value(observed["scope"].clone()).unwrap();
    assert_eq!(claimed.kind, ScopeKind::Federated);
    assert!(!claimed.owner_authorized);
    assert_eq!(claimed.parent.as_ref().unwrap().scope_ref, base.scope_ref);
    assert_eq!(
        claimed.parent.as_ref().unwrap().scope_epoch,
        base.scope_epoch
    );
    assert_ne!(claimed.scope_ref, base.scope_ref);
    let facts = claimed.attributes.federated.as_ref().unwrap();
    assert_eq!(facts.origin_principal.as_ref(), v2.then_some(&principal));
    assert_eq!(facts.peer_box_id.as_deref(), expected_box);
    assert!(facts.project.is_none());
    assert_eq!(
        serde_json::to_value(&facts.remote_claim).unwrap(),
        json!({"kind":"agent","agent_id":"sage"})
    );

    if v2 {
        let observed = invoke(&mut consumer, route, 91_003, &fed_id, "run").await;
        let run: ScopeStamp = serde_json::from_value(observed["scope"].clone()).unwrap();
        let facts = run.attributes.federated.as_ref().unwrap();
        assert_eq!(run.parent.as_ref().unwrap().scope_ref, base.scope_ref);
        assert!(run.workdir.is_none(), "sender's workdir must not cross");
        assert_eq!(facts.origin_principal, Some(principal));
        assert_eq!(facts.peer_box_id.as_deref(), expected_box);
        assert_eq!(
            serde_json::to_value(&facts.project).unwrap(),
            json!({
                "project_id":"fixture-project", "root_key":{"kind":"remote", "key":"fixtures/scope"}
            })
        );
        assert_eq!(
            serde_json::to_value(&facts.remote_claim).unwrap(),
            json!({"kind":"run","agent_id":"sage","run_id":"run-1"})
        );
    }
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn reexport_watch_two_daemons_two_notices_unsubscribe_one_end() {
    use subc_protocol::{frame::Frame, Flags, Priority};
    let rig = start_fed_rig_with_claims(true).await;
    let module = format!("fed:{}:scope-probe", rig.serving_fp);
    let mut consumer = connect_consumer(&rig.origin.connection_file).await;
    wait_for_module(&mut consumer, &module, SETUP_TIMEOUT).await;
    let catalog = catalog_modules(&mut consumer, 92_000, SETUP_TIMEOUT).await;
    let exported = catalog
        .iter()
        .find(|entry| entry["module_id"] == module)
        .unwrap();
    assert_eq!(
        exported["operation_delivery"]["watch"], "watch",
        "remote watch must be advertised to local subscribers"
    );
    let opened = control_rpc(
        &mut consumer,
        92_001,
        json!({
            "op":"route.open", "target":subc_protocol::RouteTarget::ManagementSurface { module_id: module },
            "identity":subc_protocol::BindIdentity::new("watch-e2e", "watch-e2e")
        }),
        SETUP_TIMEOUT,
    )
    .await;
    assert_eq!(
        opened.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&opened.body)
    );
    let route: Value = serde_json::from_slice(&opened.body).unwrap();
    let channel = route["route_channel"].as_u64().unwrap() as u16;
    let epoch = route["route_epoch"].as_u64().unwrap() as u32;
    let flags = Flags::new(false, Priority::Interactive, false);
    let request = Frame::build(
        FrameType::Request,
        flags,
        channel,
        epoch,
        92_002,
        br#"{"method":"watch","params":{"two_notices":true}}"#.to_vec(),
    )
    .unwrap();
    subc_transport::write_frame(&mut consumer, &request)
        .await
        .unwrap();
    let mut notices = Vec::new();
    while notices.len() < 2 {
        let frame = crate::common::read_frame_timeout(&mut consumer, SETUP_TIMEOUT).await;
        if frame.header.corr != 92_002 {
            continue;
        }
        assert_eq!(
            frame.header.ty,
            FrameType::StreamData,
            "watch ended before both notices: {}",
            String::from_utf8_lossy(&frame.body)
        );
        notices.push(frame.body);
    }
    assert!(serde_json::from_slice::<Value>(&notices[0]).unwrap()["scope"].is_object());
    assert_eq!(notices[1], br#"{"snapshot":2}"#);
    let cancel =
        Frame::build(FrameType::Cancel, flags, channel, epoch, 92_002, Vec::new()).unwrap();
    subc_transport::write_frame(&mut consumer, &cancel)
        .await
        .unwrap();
    loop {
        let frame = crate::common::read_frame_timeout(&mut consumer, SETUP_TIMEOUT).await;
        if frame.header.corr != 92_002 {
            continue;
        }
        assert_eq!(frame.header.ty, FrameType::StreamEnd);
        assert!(frame.body.is_empty());
        break;
    }
    let quiet = tokio::time::timeout(Duration::from_millis(100), async {
        loop {
            let frame = subc_transport::read_frame(&mut consumer)
                .await
                .unwrap()
                .unwrap();
            assert_ne!(
                frame.header.corr, 92_002,
                "no event or second terminal after end"
            );
        }
    })
    .await;
    assert!(quiet.is_err());
}
