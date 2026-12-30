#![allow(dead_code)]
//! Shared daemon setup and wire helpers for federation end-to-end tests.
//!
//! Helpers that use timeouts require explicit budgets from the caller. Tests
//! that build the AFT or quota provider repositories use longer setup and read
//! deadlines than loopback tests; sharing a module must not shorten them.

pub(crate) mod binary_cache;
mod claustrum;
pub(crate) mod conformance;
pub(crate) mod conformance_peer;
pub(crate) mod forwarded_provider;
pub(crate) mod modeflip;
pub(crate) mod release_phone;
pub(crate) mod rig_report;
pub(crate) mod serving_peer;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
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

/// A created [`unique_temp_dir`] that is deleted when dropped. A test that
/// panics keeps it, so its files can still be inspected after the failure.
pub(crate) struct TempDir {
    pub(crate) path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(label: &str) -> Self {
        let path = unique_temp_dir(label);
        // The name is unique only within this process. A directory already
        // there was kept by an earlier failed run whose pid this process
        // reuses, and its files must not leak into this test.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("test failed; temp dir kept at {}", self.path.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Disable LAN discovery and router mapping in daemon test rigs so local tests
/// do not advertise on real network interfaces or trigger SSDP discovery.
pub(crate) fn rig_profile(mut profile: Value) -> Value {
    let object = profile
        .as_object_mut()
        .expect("daemon rig profile must be a JSON object");
    for key in ["mdns_advertise", "wan_port_mapping"] {
        assert_ne!(
            object.get(key),
            Some(&Value::Bool(true)),
            "daemon test rigs must not enable {key}; tests that need discovery must opt out visibly"
        );
        object.insert(key.to_string(), Value::Bool(false));
    }
    profile
}

/// One real daemon rig (config + runtime dirs, spawned subc-core).
pub(crate) struct DaemonRig {
    pub(crate) child: Child,
    pub(crate) rig: PathBuf,
    pub(crate) connection_file: PathBuf,
    cleanup: bool,
    process_group: Option<u32>,
    /// Where a failing rig's post-mortem goes. `None` prints it to stdout,
    /// which libtest shows under the failing test's name; the rig's own tests
    /// collect it here instead to check what was reported.
    report_sink: Option<std::sync::Arc<Mutex<Vec<String>>>>,
}

impl DaemonRig {
    fn signal_group(&self, signal: &str) {
        if let Some(group) = self.process_group {
            // `--` before the negative group id: Linux procps `kill` reports a
            // reversed exit status for `kill <sig> -<pgid>` without it, though
            // it signals the right group. BSD `kill` accepts both forms.
            let _ = std::process::Command::new("/bin/kill")
                .args([signal, "--", &format!("-{group}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn group_alive(&self) -> bool {
        self.process_group.is_some_and(|group| {
            std::process::Command::new("/bin/kill")
                .args(["-0", "--", &format!("-{group}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_or(true, |status| status.success())
        })
    }

    async fn wait_group(&mut self) -> std::io::Result<()> {
        self.child.wait().await?;
        while self.group_alive() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.process_group = None;
        Ok(())
    }

    pub(crate) async fn shutdown(&mut self, budget: Duration) -> std::io::Result<()> {
        if self.process_group.is_none() {
            return Ok(());
        }
        self.signal_group("-TERM");
        if let Ok(result) = tokio::time::timeout(budget, self.wait_group()).await {
            return result;
        }
        self.signal_group("-KILL");
        tokio::time::timeout(Duration::from_secs(30), self.wait_group())
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "rig process group did not exit",
                )
            })?
    }
}

impl Drop for DaemonRig {
    fn drop(&mut self) {
        // Drop cannot await on a possibly current-thread runtime. Reap the
        // owned process group synchronously as a fallback; never delete a rig
        // while its daemon or supervised descendants can still write there.
        let panicking = std::thread::panicking();
        // List the rig's processes before teardown signals them: afterwards
        // there is nothing left to show which of them was still running.
        let processes = match (panicking, self.process_group) {
            (true, Some(group)) => Some(rig_report::process_listing(group)),
            _ => None,
        };
        if self.process_group.is_some() {
            for signal in ["-TERM", "-KILL"] {
                self.signal_group(signal);
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                loop {
                    let exited = self.child.try_wait().is_ok_and(|status| status.is_some());
                    if exited && !self.group_alive() {
                        self.process_group = None;
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if self.process_group.is_none() {
                    break;
                }
            }
            if self.process_group.is_some() {
                self.cleanup = false;
                eprintln!("rig processes did not exit; keeping {}", self.rig.display());
            }
        }
        // A failing test keeps its rig: the daemon's and callosum's logs live
        // under it, and they are the only record of why a session closed or
        // a module did not come up.
        if panicking {
            // On a disposable build server the kept rig is deleted with the
            // job, so the report carries the logs into the test output.
            let report = rig_report::failure_report(&self.rig, processes.as_deref());
            match &self.report_sink {
                Some(sink) => sink
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(report),
                None => println!("{report}"),
            }
            eprintln!("test failed; daemon rig kept at {}", self.rig.display());
        } else if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.rig);
        }
    }
}

pub(crate) async fn start_daemon(
    subc_core: &Path,
    label: &str,
    subc_jsonc: Value,
    setup_timeout: Duration,
) -> DaemonRig {
    let rig = unique_temp_dir(label);
    start_daemon_in(subc_core, rig, None, subc_jsonc, setup_timeout).await
}

/// Start with an empty configuration authority store, not a settings-file fallback.
pub(crate) async fn start_daemon_with_config_store(
    subc_core: &Path,
    label: &str,
    subc_jsonc: Value,
    setup_timeout: Duration,
) -> DaemonRig {
    start_daemon_inner(
        subc_core,
        unique_temp_dir(label),
        None,
        subc_jsonc,
        setup_timeout,
        &[],
        true,
    )
    .await
}

/// Start in `rig` the way an installation's service starts: with the store for
/// approved settings, and with whatever lies in the rig's folders already. A
/// Callosum without a `test_fixture` gets nothing from here, not even an identity.
pub(crate) async fn start_installed_daemon(
    subc_core: &Path,
    rig: PathBuf,
    subc_jsonc: Value,
    setup_timeout: Duration,
    environment: &[(&str, std::ffi::OsString)],
) -> DaemonRig {
    start_daemon_inner(
        subc_core,
        rig,
        None,
        subc_jsonc,
        setup_timeout,
        environment,
        true,
    )
    .await
}

/// Seed the managed store before dialing: legacy `verified` profile entries
/// alone do not authorize catalog re-exports.
pub(crate) fn seed_computer_roster(rig: &Path, peer: fed_core::identity::PublicKey) -> PathBuf {
    let path = rig.join("data/cortexkit/callosum/store.db");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    let store = fed_module::store::FedStore::open(&descriptor).unwrap();
    store.migrate_profile_verified(&[(peer, true)]).unwrap();
    drop(store);
    seed_roster_class(&path, peer, Some("computer"), None);
    path
}

/// Stage the result of a pairing in rigs that exercise the resulting session,
/// not the enrollment ceremony itself.
pub(crate) fn seed_roster_class(
    path: &Path,
    peer: fed_core::identity::PublicKey,
    class: Option<&str>,
    machine_id: Option<&str>,
) {
    rusqlite::Connection::open(path).unwrap().execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, peer_machine_id)
         VALUES (?1, 'local_verified', 1, 0, ?2, ?3)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET provenance = excluded.provenance,
             roster_version = roster.roster_version + 1, device_class = excluded.device_class,
             peer_machine_id = excluded.peer_machine_id",
        rusqlite::params![peer.to_hex(), class, machine_id],
    ).unwrap();
}

/// Stage permission groups and device rows in integration fixtures without an
/// operator session. The production CLI must use the daemon for access edits.
pub(crate) fn edit_device_fixture(
    path: &Path,
    edit: impl FnOnce(&mut fed_module::store::DeviceConfiguration),
) {
    let before = fed_module::store::device_configuration_cli_read(path).unwrap();
    let mut state = before.clone();
    edit(&mut state);
    if state == before {
        return;
    }
    let mut conn = rusqlite::Connection::open(path).unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute_batch("DELETE FROM remote_pair_groups; DELETE FROM paired_devices; DELETE FROM permission_groups;").unwrap();
    for (name, group) in state.groups {
        tx.execute(
            "INSERT INTO permission_groups (name, expose, share_operations) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                name,
                serde_json::to_string(&group.expose).unwrap(),
                serde_json::to_string(&group.share_operations).unwrap()
            ],
        )
        .unwrap();
    }
    for device in state.devices {
        tx.execute("INSERT INTO paired_devices (public_key_hex, name, address, bind_session, permission_group) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![device.public_key.to_hex(), device.name, device.address, device.bind_session, device.permission_group]).unwrap();
    }
    for (class, group) in state.remote_pair_groups {
        tx.execute(
            "INSERT INTO remote_pair_groups (class, permission_group) VALUES (?1, ?2)",
            (class, group),
        )
        .unwrap();
    }
    tx.execute(
        "UPDATE device_configuration_state SET revision = revision + 1 WHERE id = 0",
        [],
    )
    .unwrap();
    tx.commit().unwrap();
}

/// The listen address a rig fixture asks for, refusing any fixture that leaves
/// it out or could open a reachable port. Callosum's own default listens on
/// every network on port 7841: parallel rigs would collide on it and open the
/// port on the owner's real networks. A rig either asks for an OS-assigned
/// loopback port (`"127.0.0.1:0"` or `"[::1]:0"`) or for no listener (`""`).
pub(crate) fn rig_listen_address(fixture: &Value) -> &str {
    let address = fixture["listen_addr"].as_str().unwrap_or_else(|| {
        panic!(
            "daemon test rigs must set listen_addr to an OS-assigned loopback port such as \
             \"127.0.0.1:0\", or to \"\" for no listener; leaving it out listens on every \
             network on port 7841"
        )
    });
    let allowed = address.is_empty()
        || address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback() && address.port() == 0);
    assert!(
        allowed,
        "daemon test rigs must listen on an OS-assigned loopback port or not at all, not {address:?}"
    );
    address
}

/// Translate rig input into the three resources the serving process uses:
/// managed settings, the vault, and paired-device state. The rig input never
/// becomes a file read by Callosum.
fn prepare_callosum_fixture(config: &mut Value, rig: &Path) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use fed_core::{
        identity::{DeviceKeypair, PublicKey},
        profile::Profile,
    };
    use fed_module::store::{DeviceConfiguration, FedStore};

    let Some(module) = config
        .pointer_mut("/modules/callosum")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let Some(mut fixture) = module.remove("test_fixture") else {
        return;
    };
    let listen_address = rig_listen_address(&fixture).to_owned();
    let key_path = fixture["device_key_path"]
        .as_str()
        .expect("fixture identity path");
    let keypair = DeviceKeypair::load(Path::new(key_path)).expect("load fixture identity");
    let mut vault = json!({"items":{"identity":{
        "value":STANDARD.encode(keypair.secret_bytes().unwrap()),"version":1,"protected":true,
    }}});
    let credential = fixture
        .pointer("/rendezvous/device_token_path")
        .and_then(Value::as_str)
        .and_then(|path| std::fs::read(path).ok())
        .map(|bytes| {
            serde_json::from_slice::<fed_module::rdv_control::RendezvousCredential>(&bytes)
                .expect("valid fixture credential")
        });
    if let Some(credential) = &credential {
        let account =
            cortexkit_fed_client::enrollment::enrollment_account(&credential.device_token).unwrap();
        let pin_digest =
            cortexkit_fed_client::credential_pin_digest(&account, &credential.account_signing_key);
        let record = json!({"device_token":credential.device_token,"pin_digest":pin_digest});
        vault["items"]["device-token"] =
            json!({"value":STANDARD.encode(record.to_string()),"version":1,"protected":false});
    }
    std::fs::create_dir_all(rig).unwrap();
    let vault_path = rig.join("claustrum-secrets.json");
    if !vault_path.exists() {
        std::fs::write(vault_path, serde_json::to_vec(&vault).unwrap()).unwrap();
    }

    let mut settings = json!({"network": {
        "listen_address": listen_address,
        "announce_on_local_network": false,
        "router_port_mapping": false,
    }});
    if let Some(rdv) = fixture["rendezvous"].as_object() {
        settings["cloud"] =
            json!({"service_url":rdv["control_url"],"relay_url":rdv["relay_base_url"]});
        for (old, flag) in [
            ("allow_insecure_relay", "CALLOSUM_ALLOW_INSECURE_RELAY"),
            (
                "allow_insecure_enrollment",
                "CALLOSUM_ALLOW_INSECURE_ENROLLMENT",
            ),
        ] {
            if rdv.get(old).and_then(Value::as_bool) == Some(true) {
                module.entry("env").or_insert_with(|| json!({}))[flag] = json!("1");
            }
        }
    }
    let mut limits = serde_json::Map::new();
    let mut verified = Vec::new();
    // Not `fixture["peers"]`, which would add a `null` to a rig without devices.
    if let Some(peers) = fixture.get_mut("peers").and_then(Value::as_array_mut) {
        for peer in peers {
            let peer = peer.as_object_mut().expect("fixture peer");
            if let Some(verified_bit) = peer.remove("verified") {
                verified.push((
                    PublicKey::from_hex(peer["public_key_hex"].as_str().unwrap()).unwrap(),
                    verified_bit.as_bool().unwrap(),
                ));
            }
            for knob in [
                "max_in_flight",
                "max_subscriptions",
                "max_body_bytes",
                "keepalive_interval_ms",
                "default_deadline_ms",
                "reconnect_grace_ms",
                "ledger_dispatch_max_ms",
                "ledger_retention_grace_ms",
                "max_ledger_rows_per_peer",
                "max_ledger_bytes_per_peer",
            ] {
                if let Some(value) = peer.remove(knob) {
                    if let Some(old) = limits.insert(knob.to_owned(), value.clone()) {
                        assert_eq!(old, value, "each device uses the same limit for {knob}");
                    }
                }
            }
        }
    }
    if !limits.is_empty() {
        module.entry("env").or_insert_with(|| json!({}))["CALLOSUM_TEST_LIMITS"] =
            json!(Value::Object(limits).to_string());
    }
    let settings_path = rig.join("config/cortexkit/callosum.jsonc");
    std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    std::fs::write(settings_path, serde_json::to_vec_pretty(&settings).unwrap()).unwrap();

    let path = rig.join("data/cortexkit/callosum/store.db");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let store = FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    store
        .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
        .unwrap();
    if let Some(credential) = credential {
        let account =
            cortexkit_fed_client::enrollment::enrollment_account(&credential.device_token).unwrap();
        store
            .set_enrollment_fields(&[
                ("account_id", json!(account)),
                ("account_signing_key", json!(credential.account_signing_key)),
            ])
            .unwrap();
    }
    store.migrate_profile_verified(&verified).unwrap();
    let profile =
        Profile::parse_with_roster_classes(&fixture.to_string(), keypair.public(), |key| {
            store
                .roster_entry(key)
                .unwrap()
                .and_then(|entry| entry.device_class)
                .map(|class| class.exposure_class())
                .unwrap_or_default()
        })
        .unwrap();
    let seeded = DeviceConfiguration::from_profile(&profile);
    edit_device_fixture(&path, |state| {
        state.devices = seeded.devices;
        state.groups = seeded.groups;
        state.remote_pair_groups = seeded.remote_pair_groups;
    });
}

pub(crate) async fn start_daemon_with_computer_peer(
    subc_core: &Path,
    label: &str,
    subc_jsonc: Value,
    setup_timeout: Duration,
    peer_hex: &str,
) -> DaemonRig {
    let rig = unique_temp_dir(label);
    seed_computer_roster(
        &rig,
        fed_core::identity::PublicKey::from_hex(peer_hex).unwrap(),
    );
    start_daemon_in(subc_core, rig, None, subc_jsonc, setup_timeout).await
}

/// Stop a daemon without deleting its rig, so callers can inspect or replace its data.
pub(crate) async fn stop_daemon_retaining(
    mut previous: DaemonRig,
    setup_timeout: Duration,
) -> PathBuf {
    previous
        .shutdown(setup_timeout)
        .await
        .expect("wait for previous daemon and supervised children");
    previous.cleanup = false;
    previous.rig.clone()
}

/// Start in an existing rig, retaining its config/runtime/data directories.
/// When replacing a daemon, wait for its exit before discarding its connection
/// descriptor; otherwise a stale descriptor can authenticate against the old process.
pub(crate) async fn start_daemon_in(
    subc_core: &Path,
    rig: PathBuf,
    previous: Option<DaemonRig>,
    subc_jsonc: Value,
    setup_timeout: Duration,
) -> DaemonRig {
    start_daemon_in_with_env(subc_core, rig, previous, subc_jsonc, setup_timeout, &[]).await
}

/// Give only the child daemon its scripted operator configuration, so tests
/// running in parallel cannot change each other's process environment.
pub(crate) async fn start_daemon_in_with_env(
    subc_core: &Path,
    rig: PathBuf,
    previous: Option<DaemonRig>,
    subc_jsonc: Value,
    setup_timeout: Duration,
    environment: &[(&str, std::ffi::OsString)],
) -> DaemonRig {
    start_daemon_inner(
        subc_core,
        rig,
        previous,
        subc_jsonc,
        setup_timeout,
        environment,
        false,
    )
    .await
}

async fn start_daemon_inner(
    subc_core: &Path,
    rig: PathBuf,
    previous: Option<DaemonRig>,
    subc_jsonc: Value,
    setup_timeout: Duration,
    environment: &[(&str, std::ffi::OsString)],
    config_store: bool,
) -> DaemonRig {
    let mut subc_jsonc = subc_jsonc;
    claustrum::install(&mut subc_jsonc, &rig);
    assert_ckdev_programs(subc_core, &subc_jsonc);
    let deadline = Instant::now() + setup_timeout;
    if let Some(previous) = previous {
        assert_eq!(previous.rig, rig, "replacement must use the previous rig");
        stop_daemon_retaining(previous, setup_timeout).await;
    }
    prepare_callosum_fixture(&mut subc_jsonc, &rig);
    let config_dir = rig.join("config/cortexkit");
    let runtime_dir = rig.join("runtime");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&runtime_dir).unwrap();
    // Deletion and authentication jointly protect reuse: after the old child
    // exits, its descriptor can remain in the runtime directory. Deletion
    // removes it; authentication also rejects it if deletion is lost. The
    // reused-runtime test fails when both guards are removed, not when either
    // is removed alone. Authentication would matter independently if a daemon
    // published its descriptor before its listener became ready.
    let connection_file = runtime_dir.join("subc-connection.json");
    if connection_file.exists() {
        std::fs::remove_file(&connection_file).expect("remove stale daemon connection file");
    }
    std::fs::write(
        config_dir.join("subc.jsonc"),
        serde_json::to_vec_pretty(&subc_jsonc).unwrap(),
    )
    .unwrap();

    let data_dir = rig.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let mut command = Command::new(subc_core);
    command
        .envs(environment.iter().map(|(key, value)| (*key, value)))
        .env("XDG_CONFIG_HOME", rig.join("config"))
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        // Isolate managed storage per daemon: the sqlite data_home default
        // resolves through XDG_DATA_HOME, and two daemons sharing one path
        // would collide on the module store lease.
        .env("XDG_DATA_HOME", &data_dir)
        .env("SUBC_PORT", "0");
    if config_store {
        // The supervisor takes this path from its service arguments, not from
        // subc.jsonc. Keep the rig's sealing key inside the empty store root.
        command
            .arg("--config-store-root")
            .arg(data_dir.canonicalize().unwrap().join("config-store"))
            .env("SUBC_TEST_CONFIG_GATE", "1");
    }
    // Unix rig teardown signals the daemon's entire process group. Windows
    // has no POSIX process groups; its non-ignored suite never starts this rig.
    #[cfg(unix)]
    command.process_group(0);
    // The daemon's stderr goes to a file in the rig, appended across
    // replacements, so a failing test's post-mortem can show it beside the
    // daemon's log instead of it interleaving with every parallel test.
    let stderr = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(rig.join(rig_report::DAEMON_STDERR_FILE))
        .expect("open daemon stderr capture");
    let child = command
        .stdout(Stdio::null())
        .stderr(stderr)
        .kill_on_drop(true)
        .spawn()
        .expect("spawn subc-core");
    // Own the process group from here on, so a failure while waiting for the
    // connection file also tears the group down and reports the rig.
    let process_group = child.id();
    let daemon = DaemonRig {
        child,
        rig,
        connection_file: connection_file.clone(),
        cleanup: true,
        process_group,
        report_sink: None,
    };

    loop {
        if connection_file.exists() {
            // The descriptor may precede the listener. Authenticate against the
            // replacement before returning it to callers.
            if let Ok(Ok(())) = tokio::time::timeout_at(deadline, async {
                let conn =
                    connection_file::read(&connection_file).map_err(std::io::Error::other)?;
                let endpoint = conn.endpoints.first().expect("daemon endpoint");
                let mut stream =
                    TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await?;
                authenticate_client(&mut stream, &conn, Duration::from_secs(30))
                    .await
                    .map_err(std::io::Error::other)
            })
            .await
            {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not publish a usable connection file within {setup_timeout:?}"
        );
        // Space connection attempts so concurrent rigs do not busy-spin during startup.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if subc_jsonc["modules"].get("callosum").is_some() {
        // Not every rig has a paired device, and Callosum accepts no
        // connection without one.
        wait_for_callosum_address(
            &daemon,
            deadline.saturating_duration_since(Instant::now()),
            false,
        )
        .await;
    }
    daemon
}

/// The address of a Callosum that accepts connections. The rig must have a
/// paired device, or an open QR window, since nothing listens before that.
pub(crate) async fn wait_for_callosum_listener(
    daemon: &DaemonRig,
    setup_timeout: Duration,
) -> String {
    wait_for_callosum_address(daemon, setup_timeout, true).await
}

/// Read the OS-bound fed address from a fresh health probe, and with
/// `accepting` also verify TCP readiness. Registration can precede binding,
/// and a replacement gets a new port, so neither the profile nor a cached
/// supervisor health row is enough.
pub(crate) async fn wait_for_callosum_address(
    daemon: &DaemonRig,
    setup_timeout: Duration,
    accepting: bool,
) -> String {
    let mut last_health = Value::Null;
    let ready = tokio::time::timeout(setup_timeout, async {
        let mut stream = connect_consumer(&daemon.connection_file).await;
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut corr = 1;
        loop {
            poll.tick().await;
            let frame = control_rpc(
                &mut stream,
                corr,
                json!({"op": "supervisor.health_probe", "module_id": "callosum"}),
                setup_timeout,
            )
            .await;
            corr += 1;
            last_health = serde_json::from_slice(&frame.body).expect("health probe JSON");
            if frame.header.ty != FrameType::Response {
                continue;
            }
            // With a damaged store it never listens, and this is all that it will report.
            if !accepting && last_health["metrics"]["startup_stage"] == "store_damaged" {
                return String::new();
            }
            let address = last_health["metrics"]["listen_addr"]
                .as_str()
                .and_then(|address| address.parse::<std::net::SocketAddr>().ok());
            if let Some(address) = address.filter(|address| address.port() != 0) {
                if !accepting || TcpStream::connect(address).await.is_ok() {
                    let listen_addr = address.to_string();
                    record_rig_listener(&listen_addr, daemon.child.id());
                    return listen_addr;
                }
            }
        }
    })
    .await;
    ready.unwrap_or_else(|_| {
        panic!("callosum did not report a ready bound listener within {setup_timeout:?}: {last_health}")
    })
}

pub(crate) fn subconscious_root() -> PathBuf {
    if let Some(root) = std::env::var_os("SUBCONSCIOUS_ROOT") {
        return PathBuf::from(root)
            .canonicalize()
            .expect("SUBCONSCIOUS_ROOT must point at the subconscious repo");
    }
    if let Ok(root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../subconscious")
        .canonicalize()
    {
        return root;
    }
    // Linked worktrees live away from the sibling repositories; resolve their original checkout.
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Ok(raw) = std::fs::read_to_string(repo.join(".git")) {
        if let Some(gitdir) = raw.strip_prefix("gitdir: ") {
            for ancestor in Path::new(gitdir.trim()).ancestors() {
                if ancestor.file_name().is_some_and(|name| name == ".git") {
                    if let Some(siblings) = ancestor.parent().and_then(Path::parent) {
                        if let Ok(root) = siblings.join("subconscious").canonicalize() {
                            return root;
                        }
                    }
                }
            }
        }
    }
    panic!("sibling ../subconscious repo must exist, or set SUBCONSCIOUS_ROOT")
}

pub(crate) use binary_cache::{build_subc_binary, ckdev_binary};

/// Copy this package's binary as `ckdev-callosum`: macOS displays executable
/// filenames, so test processes must not look like production `ck-callosum`.
/// Publish under `/tmp` because executing from per-user `$TMPDIR` can stall
/// in macOS executable assessment.
pub(crate) fn ckdev_callosum() -> PathBuf {
    // Cargo's package binary is stable for this test process. Publish and verify
    // it once, rather than hashing both large debug executables for every CLI call.
    static BINARY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BINARY
        .get_or_init(|| ckdev_binary(Path::new(env!("CARGO_BIN_EXE_ck-callosum"))))
        .clone()
}

/// The sibling workspace's `ck-subc` daemon, under the `ckdev-subc` file name.
pub(crate) fn ckdev_subc() -> PathBuf {
    ckdev_binary(build_subc_binary("ck-subc"))
}

pub(crate) fn ckdev_subc_with_config_store() -> PathBuf {
    ckdev_binary(build_subc_binary("ck-subc-under-test"))
}

/// Refuse to start a rig daemon whose own binary, or any module `program` in
/// its config, is not a `ckdev-` file: macOS would list that process under a
/// production `ck-` name.
fn assert_ckdev_programs(subc_core: &Path, subc_jsonc: &Value) {
    let is_dev = |path: &Path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(binary_cache::DEV_PREFIX))
    };
    assert!(
        is_dev(subc_core),
        "rig daemon binary must come from ckdev_binary: {}",
        subc_core.display()
    );
    if let Some(modules) = subc_jsonc.get("modules").and_then(Value::as_object) {
        for (module, entry) in modules {
            if let Some(program) = entry.get("program") {
                let program = program
                    .as_str()
                    .unwrap_or_else(|| panic!("module {module}: program must be a path string"));
                assert!(
                    is_dev(Path::new(program)),
                    "module {module}: program must come from ckdev_binary: {program}"
                );
            }
        }
    }
}

/// The subc-core pid of the rig daemon that owns each fed listen port in this
/// test process. Read only when a dial fails, to say whose listener answered.
static RIG_LISTENERS: Mutex<BTreeMap<u16, u32>> = Mutex::new(BTreeMap::new());

/// Record that `listen_addr` is served by the daemon whose subc-core is
/// `subc_core_pid`. A respawned rig records its new daemon over the old one.
pub(crate) fn record_rig_listener(listen_addr: &str, subc_core_pid: Option<u32>) {
    let (Some(port), Some(pid)) = (port_of(listen_addr), subc_core_pid) else {
        return;
    };
    RIG_LISTENERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(port, pid);
}

fn port_of(address: &str) -> Option<u16> {
    address.rsplit_once(':')?.1.parse().ok()
}

/// One line naming the processes listening on `address`, and whether the
/// listener is this test's own callosum (a `ckdev-callosum` started by this
/// rig's daemon) or a stranger that took the port. For failure messages only:
/// it runs lsof and ps.
pub(crate) fn describe_listener_owner(address: &str) -> String {
    let Some(port) = port_of(address) else {
        return format!("cannot parse a port from {address}");
    };
    let rig_pid = RIG_LISTENERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&port)
        .copied();
    let listening = std::process::Command::new("lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-t"])
        .output();
    let pids: Vec<String> = match &listening {
        Ok(output) => String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        Err(error) => return format!("lsof for port {port} failed: {error}"),
    };
    let rig = match rig_pid {
        Some(pid) => format!("this rig's subc-core is pid {pid}"),
        None => "no rig in this process recorded this port".to_string(),
    };
    if pids.is_empty() {
        return format!("nothing is listening on port {port}; {rig}");
    }
    let mut owned_by_rig = false;
    let mut listeners = Vec::new();
    for pid in &pids {
        let ps = std::process::Command::new("ps")
            .args(["-o", "ppid=,command=", "-p", pid])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .unwrap_or_default();
        let parent = ps
            .split_whitespace()
            .next()
            .and_then(|p| p.parse::<u32>().ok());
        owned_by_rig |= rig_pid.is_some() && parent == rig_pid;
        listeners.push(format!("pid {pid} (ppid and command: {ps})"));
    }
    let verdict = if owned_by_rig {
        "one is this rig's daemon"
    } else {
        "NONE is this rig's daemon"
    };
    format!(
        "listening on port {port}: {}; {verdict}; {rig}",
        listeners.join(", ")
    )
}

pub(crate) fn stub_event_count(path: &Path, kind: &str) -> usize {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return 0;
    };
    raw.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["kind"] == kind)
        .count()
}

/// Write an owner-only key file for a rig fixture and return its public identity.
pub(crate) fn fed_init(key_path: &Path) -> (String, String) {
    let identity = fed_core::identity::DeviceKeypair::generate().unwrap();
    identity.save(key_path).unwrap();
    (identity.public().to_hex(), identity.public().fingerprint())
}

// ---- consumer-side wire driver (same shapes the quota harness uses) --------

pub(crate) async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(30))
        .await
        .unwrap();
    stream
}

pub(crate) async fn read_frame_timeout(
    stream: &mut TcpStream,
    read_timeout: Duration,
) -> subc_protocol::frame::Frame {
    tokio::time::timeout(read_timeout, async {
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
    read_timeout: Duration,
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
        let frame = read_frame_timeout(stream, read_timeout).await;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return frame;
        }
    }
}

pub(crate) async fn catalog_modules(
    stream: &mut TcpStream,
    corr: u64,
    read_timeout: Duration,
) -> Vec<Value> {
    let frame = control_rpc(stream, corr, json!({ "op": "catalog.list" }), read_timeout).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}

/// Open a local tool-provider route on the consumer connection.
pub(crate) async fn route_open(
    stream: &mut TcpStream,
    module_id: &str,
    corr: u64,
    read_timeout: Duration,
) -> (u16, u32) {
    let target = RouteTarget::ToolProvider {
        module_id: module_id.to_string(),
    };
    // Routes carry no project. Give each route its own session name so the
    // daemon still sees a distinct identity per route.
    static ROUTES: AtomicU64 = AtomicU64::new(0);
    let session = format!("session-{}", ROUTES.fetch_add(1, Ordering::Relaxed) + 1);
    let identity = BindIdentity::new("fed-e2e".to_string(), session);
    let frame = control_rpc(
        stream,
        corr,
        json!({ "op": "route.open", "target": target, "identity": identity }),
        read_timeout,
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
pub(crate) async fn tool_call(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    name: &str,
    read_timeout: Duration,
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
        let frame = read_frame_timeout(stream, read_timeout).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

pub(crate) fn count_origin_send_log_rows(root: &Path, module: &str) -> usize {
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
            |row| row.get::<_, i64>(0),
        ) else {
            return;
        };
        if let Ok(count) = usize::try_from(count) {
            *rows += count;
        }
    }

    let mut rows = 0;
    visit(root, module, &mut rows);
    rows
}

/// The keys and profile shared by the origin rigs whose only peer is a
/// scripted listener: an origin and a peer key, both in one directory that
/// also holds the origin's profile and its peer's project root.
pub(crate) struct ScriptedOriginKeys {
    pub(crate) dir: TempDir,
    pub(crate) origin_key: PathBuf,
    pub(crate) origin_pub: String,
    pub(crate) peer_key: PathBuf,
    pub(crate) peer_pub: String,
    pub(crate) peer_fp: String,
}

impl ScriptedOriginKeys {
    pub(crate) fn new(label: &str) -> Self {
        let dir = TempDir::new(label);
        let origin_key = dir.join("origin.key");
        let (origin_pub, _) = fed_init(&origin_key);
        let peer_key = dir.join("peer.key");
        let (peer_pub, peer_fp) = fed_init(&peer_key);
        Self {
            dir,
            origin_key,
            origin_pub,
            peer_key,
            peer_pub,
            peer_fp,
        }
    }

    /// Fixture for the origin's one peer, the scripted listener at `address`.
    pub(crate) fn origin_fixture(&self, address: &str, peer_settings: Value) -> Value {
        let root = self.dir.join("origin-root");
        std::fs::create_dir_all(&root).unwrap();
        let mut peer = json!({
            "name": "scripted",
            "public_key_hex": self.peer_pub,
            "verified": true,
            "address": address,
            "bind_identity": { "project_root": root, "session": "scripted-peer" }
        });
        let entry = peer.as_object_mut().unwrap();
        for (key, value) in peer_settings
            .as_object()
            .expect("peer settings must be a JSON object")
        {
            entry.insert(key.clone(), value.clone());
        }
        rig_profile(json!({
                "device_key_path": self.origin_key,
                "listen_addr": "127.0.0.1:0",
                "peers": [peer]
        }))
    }
}

/// The daemon config that runs callosum, with the fed namespace reserved,
/// from the rig's settings and device fixture.
pub(crate) fn callosum_daemon_config(fixture: &Value) -> Value {
    json!({
        "version": 1,
        "storage": { "backend": "sqlite" },
        "modules": { "callosum": {
            "program": ckdev_callosum(),
            "test_fixture": fixture,
            "reserved": true,
            "reserved_prefixes": ["fed:"]
        }}
    })
}

// The origin daemon's only peer is the scripted listener, which does not run a daemon.
pub(crate) struct OriginRig {
    pub(crate) daemon: DaemonRig,
    pub(crate) config: Value,
    /// Holds the scripted device keys. Declared after `daemon`, so a dropped
    /// rig reaps its daemon before deleting the fixtures.
    pub(crate) key_dir: TempDir,
    pub(crate) peer_pub: String,
}

impl OriginRig {
    /// Wait for both the daemon and its supervised callosum to exit before
    /// inspecting or deleting the SQLite store that callosum owns.
    pub(crate) async fn stop_retaining(
        daemon: DaemonRig,
        setup_timeout: Duration,
        read_timeout: Duration,
    ) -> PathBuf {
        let mut stream = connect_consumer(&daemon.connection_file).await;
        let deadline = Instant::now() + setup_timeout;
        let mut corr = 90_001;
        let pid = loop {
            let frame = control_rpc(
                &mut stream,
                corr,
                json!({ "op": "supervisor.spawn_snapshot" }),
                read_timeout,
            )
            .await;
            assert_eq!(frame.header.ty, FrameType::Response, "supervisor snapshot");
            let snapshot: Value = serde_json::from_slice(&frame.body).unwrap();
            if let Some(pid) = snapshot["live"].as_array().and_then(|live| {
                live.iter()
                    .find(|spawn| spawn["module_id"] == "callosum")
                    .and_then(|spawn| spawn["pid"].as_u64())
            }) {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "origin callosum did not register: {snapshot}"
            );
            corr += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        drop(stream);
        let rig = stop_daemon_retaining(daemon, setup_timeout).await;
        let deadline = Instant::now() + setup_timeout;
        loop {
            let alive = std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("check supervised callosum pid")
                .success();
            if !alive {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "supervised callosum pid {pid} did not exit"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        rig
    }
}

pub(crate) async fn start_origin_rig(
    subc: &Path,
    peer_pub: &str,
    peer_address: &str,
    body_cap: u64,
    setup_timeout: Duration,
) -> OriginRig {
    let key_dir = TempDir::new("fed-scripted-origin-keys");
    let key = key_dir.join("origin.key");
    fed_init(&key);
    let root = key_dir.join("origin-root");
    std::fs::create_dir_all(&root).unwrap();
    let profile = rig_profile(json!({
            "device_key_path": key,
            "listen_addr": "127.0.0.1:0",
            "peers": [{
                "name": "scripted",
                "public_key_hex": peer_pub,
                "verified": true,
                "address": peer_address,
                "keepalive_interval_ms": 1000,
                "max_body_bytes": body_cap,
                "bind_identity": {
                    "project_root": root,
                    "session": "scripted-peer"
                }
            }]
    }));
    let config = callosum_daemon_config(&profile);
    let daemon = start_daemon(subc, "fed-scripted-origin", config.clone(), setup_timeout).await;
    OriginRig {
        daemon,
        config,
        key_dir,
        peer_pub: peer_pub.to_string(),
    }
}

pub(crate) struct OriginStore {
    /// The store's stable identity, which names its pairings.
    pub(crate) incarnation: String,
    /// The namespace of effects sent since the last start (fresh every start).
    pub(crate) effect_incarnation: String,
    pub(crate) roster_keys: Vec<String>,
    pub(crate) send_log: Vec<(String, String, String, i64, Option<String>)>,
    pub(crate) peer_epoch_poison: Vec<(String, String, i64, String)>,
}

/// Read one effect while its recovery answer is held by the scripted peer.
pub(crate) fn assert_origin_effect_unsettled(rig: &DaemonRig, effect: &fed_core::frame::EffectRef) {
    let conn = rusqlite::Connection::open_with_flags(
        rig.rig.join("data/cortexkit/callosum/store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let state: String = conn
        .query_row(
            "SELECT state FROM send_log WHERE incarnation = ?1 AND seq = ?2",
            rusqlite::params![&effect.incarnation, i64::try_from(effect.seq).unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        matches!(state.as_str(), "intent" | "sent"),
        "consumer deadline settled the durable row as {state}"
    );
}

// Read only after OriginRig::stop_retaining confirms the daemon and callosum exited.
pub(crate) fn read_origin_store(root: &Path) -> OriginStore {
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
        let (incarnation, effect_incarnation): (String, String) = conn
            .query_row(
                "SELECT incarnation, COALESCE(effect_incarnation, incarnation)
                 FROM fed_identity WHERE id = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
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
            effect_incarnation,
            roster_keys,
            send_log,
            peer_epoch_poison,
        })
    }
    visit(root).expect("origin fed store after child exit")
}

pub(crate) async fn recreate_origin_store(
    subc: &Path,
    origin: OriginRig,
    setup_timeout: Duration,
    read_timeout: Duration,
) -> OriginRig {
    let OriginRig {
        daemon,
        config,
        key_dir,
        peer_pub,
    } = origin;
    let rig = OriginRig::stop_retaining(daemon, setup_timeout, read_timeout).await;
    std::fs::remove_dir_all(rig.join("data")).expect("remove origin store, retain device key");
    let daemon = start_daemon_in(subc, rig, None, config.clone(), setup_timeout).await;
    OriginRig {
        daemon,
        config,
        key_dir,
        peer_pub,
    }
}

// These controls exercise POSIX group signals and signal.pause(), neither of
// which exists on Windows. They verify the Unix daemon rig's shutdown path.
#[cfg(all(test, unix))]
mod lifecycle_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    /// The rig's shutdown trusts `group_alive`. On Linux, procps `kill` once
    /// reported the opposite of the truth for `kill -0 -<pgid>`, so shutdown
    /// returned while children still ran. Probe a real group in both states.
    #[tokio::test]
    async fn group_alive_tracks_a_real_process_group() {
        let rig = unique_temp_dir("rig-group-alive");
        let child = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let process_group = child.id();
        let mut daemon = DaemonRig {
            child,
            rig: rig.clone(),
            connection_file: rig.join("connection"),
            cleanup: false,
            process_group,
            report_sink: None,
        };
        assert!(
            daemon.group_alive(),
            "a live process group must read as alive"
        );
        daemon.child.start_kill().unwrap();
        daemon.child.wait().await.unwrap();
        assert!(
            !daemon.group_alive(),
            "a reaped, empty process group must read as gone"
        );
        daemon.process_group = None;
    }

    /// A failing rig's logs are otherwise lost with a disposable build
    /// server. A failing rig must put their tails and its live processes in
    /// the test output; a passing rig must report nothing and delete itself.
    #[tokio::test]
    async fn failing_rig_reports_logs_and_processes_and_a_passing_rig_reports_nothing() {
        for fail in [true, false] {
            let rig = unique_temp_dir("rig-report");
            let write_log = |relative: &str, label: &str, lines: usize| {
                let path = rig.join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                let text: String = (0..lines)
                    .map(|i| format!("{label} line {i:04}\n"))
                    .collect();
                std::fs::write(path, text).unwrap();
            };
            write_log(
                "data/cortexkit/callosum/logs/callosum.2026-01-01.log",
                "callosum",
                500,
            );
            write_log("data/cortexkit/run/logs/subc.2026-01-01.log", "subc", 300);
            write_log(
                "data/cortexkit/run/logs/callosum.stderr.log",
                "module stderr",
                5,
            );
            write_log(rig_report::DAEMON_STDERR_FILE, "daemon stderr", 5);
            let child = Command::new("sleep")
                .arg("30")
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap();
            let sink = std::sync::Arc::new(Mutex::new(Vec::new()));
            let daemon = DaemonRig {
                child,
                rig: rig.clone(),
                connection_file: rig.join("connection"),
                cleanup: true,
                process_group: Some(pid),
                report_sink: Some(sink.clone()),
            };
            // The rig is dropped while its task unwinds, as in a failing test.
            let outcome = tokio::spawn(async move {
                let _daemon = daemon;
                assert!(!fail, "deliberate rig failure for the report test");
            })
            .await;
            assert_eq!(outcome.is_err(), fail);
            let reports = sink.lock().unwrap().clone();
            if !fail {
                assert!(
                    reports.is_empty(),
                    "a passing rig must not report: {reports:?}"
                );
                assert!(!rig.exists(), "a passing rig must be deleted");
                continue;
            }
            assert_eq!(reports.len(), 1, "a failing rig reports once");
            let report = &reports[0];
            // Listed before teardown, so the still-running process appears.
            assert!(
                report
                    .lines()
                    .any(|line| line.starts_with(&pid.to_string()) && line.contains("sleep 30")),
                "report must list the rig's live process {pid}:\n{report}"
            );
            for wanted in [
                "callosum line 0499",
                "callosum line 0100",
                "subc line 0299",
                "module stderr line 0004",
                "daemon stderr line 0004",
            ] {
                assert!(
                    report.contains(wanted),
                    "report must contain {wanted:?}:\n{report}"
                );
            }
            // Callosum keeps 400 lines so session loss and grace expiry survive.
            assert!(
                !report.contains("callosum line 0099"),
                "report must be bounded:\n{report}"
            );
            let callosum = report.find("callosum.2026-01-01.log").unwrap();
            let subc = report.find("subc.2026-01-01.log").unwrap();
            assert!(callosum < subc, "callosum's log prints first:\n{report}");
            assert!(rig.exists(), "a failing rig must be kept");
            std::fs::remove_dir_all(&rig).ok();
        }
    }

    #[tokio::test]
    async fn rig_cleanup_waits_for_supervised_child_exit() {
        let rig = unique_temp_dir("rig-lifecycle");
        std::fs::create_dir_all(&rig).unwrap();
        let marker = rig.join("child-exited");
        let program = r#"
import os, signal, subprocess, sys
child = subprocess.Popen([sys.executable, '-u', '-c', '''
import pathlib, signal, sys, time
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
print('ready', flush=True)
signal.sigwait({signal.SIGTERM})
time.sleep(0.5)
pathlib.Path(sys.argv[1]).write_text('exited')
''', sys.argv[1]], stdout=subprocess.PIPE, text=True)
assert child.stdout.readline().strip() == 'ready'
print(child.pid, flush=True)
while True: signal.pause()
"#;
        let mut child = Command::new("python3")
            .args(["-u", "-c", program])
            .arg(&marker)
            .stdout(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(30),
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        let descendant_pid = line.trim().to_string();
        let process_group = child.id();
        let daemon = DaemonRig {
            child,
            rig: rig.clone(),
            connection_file: rig.join("connection"),
            cleanup: false,
            process_group,
            report_sink: None,
        };
        // The grandchild sleeps before writing its marker, so a shutdown that
        // returns when only the direct child has exited is seen here. Without
        // the sleep, the grandchild usually finishes first and the check passes
        // vacuously.
        //
        // The grandchild blocks SIGTERM and takes it with sigwait, rather than
        // installing a Python handler and looping on signal.pause(). A Python
        // handler only runs once the interpreter checks for signals: a TERM
        // that lands after the last check but before pause() is entered is
        // consumed by the C-level handler, and pause() then sleeps until a
        // second signal that never comes. On a loaded Linux build server that
        // window was hit often enough that TERM never ended the group, shutdown
        // escalated to KILL after its budget, and the marker was never written.
        // A blocked signal stays pending until sigwait collects it, so there is
        // no window. The budget only stops a hang.
        let budget = Duration::from_secs(30);
        let started = Instant::now();
        let retained = stop_daemon_retaining(daemon, budget).await;
        let shutdown_took = started.elapsed();
        let exited_before_return = marker.exists();
        // Always clean up the control's descendant, even when the assertion is red.
        // Silenced: when the descendant already exited, kill prints "No such
        // process" to the shared stderr, where it reads as this test's failure.
        let _ = std::process::Command::new("/bin/kill")
            .args(["-TERM", &descendant_pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(
            exited_before_return,
            "rig shutdown must await supervised child exit before returning \
             (shutdown took {shutdown_took:?}; a time near the {budget:?} budget \
             means TERM did not end the group and shutdown escalated to KILL)"
        );
        std::fs::remove_dir_all(retained).ok();
    }
}
