//! Operator declarations and the route identity observed by a local handler.
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    session::HelloParams,
};
use fed_module::store::{
    export_trust_document, import_trust_document, rdv_cli_begin_pairing_ceremony_for_machine,
    rdv_cli_confirm_pairing_ceremony_for_device, FedStore, RdvPairingConfirmationOutcome,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use subc_protocol::MachineId;

const ID: &str = "0123456789abcdef0123456789abcdef";
const TIMEOUT: Duration = Duration::from_secs(30);
/// The pause between sessions while waiting for a stamp. The listener limits
/// each source to a burst of 12 Noise first messages, then 6 a minute, and
/// every attempt here spends one; this pace stays inside that budget for the
/// two roster polls (one per default keepalive interval) that `TIMEOUT` spans.
const STAMP_POLL_PAUSE: Duration = Duration::from_secs(3);
struct Fixture {
    root: PathBuf,
    profile: PathBuf,
    store: PathBuf,
    peer: PublicKey,
}
impl Fixture {
    fn new() -> Self {
        let root = crate::common::unique_temp_dir("device-class");
        std::fs::create_dir_all(root.join("cortexkit")).unwrap();
        std::fs::write(root.join("cortexkit/machine-id"), format!("{ID}\n")).unwrap();
        let key = DeviceKeypair::generate().unwrap();
        key.save(&root.join("key")).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let profile = root.join("profile.json");
        std::fs::write(&profile, serde_json::to_vec(&json!({
                    "device_key_path": root.join("key"),
                    "listen_addr": "127.0.0.1:0",
                    "mdns_advertise": false,
                    "wan_port_mapping": false,
            "peers": [{"name":"peer", "public_key_hex":peer.to_hex(), "bind_identity":{"project_root":root,"session":"s"}}]
        })).unwrap()).unwrap();
        let store = root.join("store.db");
        FedStore::open(&descriptor(&store))
            .unwrap()
            .record_public_key(key.public(), key.cloud_signing_public_hex())
            .unwrap();
        Self {
            root,
            profile,
            store,
            peer,
        }
    }
    fn command(&self) -> Command {
        let mut command = Command::new(crate::common::ckdev_callosum());
        command
            .env("XDG_DATA_HOME", &self.root)
            .env("FED_PROFILE", &self.profile)
            .env("FED_STORE_PATH", &self.store)
            .stdin(Stdio::null());
        command
    }
    fn pair_args(&self) -> Vec<String> {
        vec![
            "pair".into(),
            self.profile.display().to_string(),
            "--peer".into(),
            "peer".into(),
            "--window".into(),
            "600".into(),
        ]
    }
    fn class(&self) -> Option<String> {
        class_at(&self.store, self.peer)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.display().to_string(),
        },
    }
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}
fn pair(store: &Path, peer: PublicKey, class: &str) {
    let id = (class == "computer").then(|| MachineId::parse(ID).unwrap());
    rdv_cli_begin_pairing_ceremony_for_machine(store, peer, now() + 600_000, id.as_ref()).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(store, peer, id.as_ref(), class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}
fn class_at(store: &Path, peer: PublicKey) -> Option<String> {
    rusqlite::Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT device_class FROM roster WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |r| r.get(0),
        )
        .unwrap()
}
fn refuses(extra: &[&str], message: &str) {
    let f = Fixture::new();
    let out = f
        .command()
        .args(f.pair_args())
        .args(extra)
        .output()
        .unwrap();
    assert!(!out.status.success(), "pair unexpectedly accepted");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(message),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn v2_phone_refuses_by_name() {
    refuses(
        &["--peer-machine-id", ID, "--class", "phone"],
        "ceremony v2 requires --class computer",
    );
}
#[test]
fn v2_app_refuses_by_name() {
    refuses(
        &["--peer-machine-id", ID, "--class", "app"],
        "ceremony v2 requires --class computer",
    );
}
#[test]
fn v1_app_confirmation_records_the_declared_class() {
    let f = Fixture::new();
    let out = f
        .command()
        .args(f.pair_args())
        .args(["--class", "app"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let code = stdout.lines().next().unwrap();
    let out = f
        .command()
        .arg("pair")
        .arg(&f.profile)
        .args(["--peer", "peer", "--class", "app", "--confirm-code", code])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(f.class().as_deref(), Some("app"));
}
#[test]
fn v1_missing_class_refuses_by_name() {
    refuses(
        &[],
        "ceremony v1 requires --class phone, --class sim or --class app",
    );
}
#[test]
fn v1_computer_refuses_by_name() {
    refuses(
        &["--class", "computer"],
        "ceremony v1 refuses --class computer",
    );
}
/// `mac` was the class name for a paired computer before it was renamed to
/// `computer`. It is not an alias: both ceremonies and the backfill refuse it,
/// and the refusal names the new spelling.
#[test]
fn renamed_mac_class_is_refused_naming_computer() {
    const RENAMED: &str = "device class \"mac\" was renamed to \"computer\"";
    refuses(&["--class", "mac"], RENAMED);
    refuses(&["--peer-machine-id", ID, "--class", "mac"], RENAMED);
    let f = Fixture::new();
    pair(&f.store, f.peer, "phone");
    let out = f
        .command()
        .args(["roster", "set-class", "peer", "mac"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "set-class unexpectedly accepted mac");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(RENAMED),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn backfill_existing_class_requires_repair() {
    let f = Fixture::new();
    pair(&f.store, f.peer, "phone");
    let out = f
        .command()
        .args(["roster", "set-class", "peer", "sim"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("device_class already set to phone"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(f.class().as_deref(), Some("phone"));
}
#[test]
fn backfill_requires_confirmation_answer() {
    let f = Fixture::new();
    let store = FedStore::open(&descriptor(&f.store)).unwrap();
    store
        .roster_upsert(
            f.peer,
            fed_module::roster::RosterEntry::local(fed_module::roster::LocalTrust::Verified, 1),
        )
        .unwrap();
    drop(store);
    let out = f
        .command()
        .args(["roster", "set-class", "peer", "phone"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires confirmation answer 'yes'"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(&f.peer.fingerprint()));
    assert_eq!(f.class(), None);
    let mut child = f
        .command()
        .args(["roster", "set-class", &f.peer.fingerprint(), "app"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(f.class().as_deref(), Some("app"));
}
#[test]
fn backfill_yes_flag_and_unmigrated_store_refuse() {
    let f = Fixture::new();
    let out = f
        .command()
        .args(["roster", "set-class", "peer", "phone", "--yes"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes"));
    let missing = f.root.join("missing.db");
    let out = f
        .command()
        .env("FED_STORE_PATH", &missing)
        .args(["roster", "set-class", "peer", "phone"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("start the daemon once"));
    assert!(!missing.exists());
}
#[test]
fn trust_round_trips_device_class() {
    let f = Fixture::new();
    pair(&f.store, f.peer, "sim");
    let doc = export_trust_document(&f.store).unwrap();
    let value: Value = serde_json::from_slice(&doc.bytes).unwrap();
    assert_eq!(
        value["tables"]["roster"][0]["device_class"],
        json!({"type":"text","value":"sim"})
    );
    let target = f.root.join("imported");
    import_trust_document(&doc.bytes, &target, None).unwrap();
    assert_eq!(
        class_at(&target.join("store.db"), f.peer).as_deref(),
        Some("sim")
    );
}
#[test]
fn old_trust_document_imports_null_class() {
    let f = Fixture::new();
    pair(&f.store, f.peer, "phone");
    let mut doc: Value =
        serde_json::from_slice(&export_trust_document(&f.store).unwrap().bytes).unwrap();
    doc["tables"]["roster"][0]
        .as_object_mut()
        .unwrap()
        .remove("device_class");
    let object = doc.as_object_mut().unwrap();
    object.remove("digest");
    let digest = blake3::hash(&serde_json::to_vec(&*object).unwrap())
        .to_hex()
        .to_string();
    object.insert("digest".into(), json!(digest));
    let target = f.root.join("old");
    import_trust_document(&serde_json::to_vec(&doc).unwrap(), &target, None).unwrap();
    assert_eq!(class_at(&target.join("store.db"), f.peer), None);
}

struct Probe {
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    bindings: std::sync::Mutex<std::collections::HashMap<subc_client_rs::RouteHandle, String>>,
}
#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for Probe {
    async fn on_bind(
        &self,
        req: &subc_client_rs::RouteBindRequest,
    ) -> subc_client_rs::BindDecision {
        self.bindings
            .lock()
            .unwrap()
            .insert(req.handle, req.identity.harness.clone());
        subc_client_rs::BindDecision::accept()
    }
    async fn handle(
        &self,
        ctx: subc_client_rs::RequestCtx,
        _body: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        self.tx
            .send(self.bindings.lock().unwrap()[&ctx.route_handle()].clone())
            .unwrap();
        subc_client_rs::HandlerOutcome::Response(b"observed".to_vec())
    }
}
fn locate_store(root: &Path) -> Option<PathBuf> {
    if root.is_dir() {
        return std::fs::read_dir(root)
            .ok()?
            .flatten()
            .find_map(|entry| locate_store(&entry.path()));
    }
    let conn =
        rusqlite::Connection::open_with_flags(root, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    conn.query_row("SELECT COUNT(*) FROM roster", [], |r| r.get::<_, i64>(0))
        .ok()
        .map(|_| root.to_path_buf())
}
/// Open one session, call the probe, and return the route identity the
/// local handler was bound with. Retryable Noise I/O failures retain their
/// actual error text rather than being mistaken for an observed identity.
async fn observe_session_stamp(
    rig: &crate::common::serving_peer::ServingPeerRig,
    received: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
) -> Result<String, String> {
    use crate::common::conformance_peer::{ConformancePeer, ReadOutcome};
    let dialled = ConformancePeer::try_dial(
        &rig.listen_addr,
        &rig.peer_key,
        &rig.serving_public_key,
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            keepalive_interval_ms: 1000,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: "class-test".into(),
            device_name: "class-peer".into(),
            features: vec![],
            connection_attempt_id: None,
        },
    )
    .await;
    let mut peer = match dialled {
        Ok(peer) => peer,
        Err((error @ fed_core::transport::TransportError::Io(_), local)) => {
            return Err(format!("Noise IK initiator: {error:?} (from {local:?})"));
        }
        Err((error, local)) => panic!("Noise IK initiator: {error:?} (from {local:?})"),
    };
    peer.hello().await;
    // This peer advertised a 1 s keepalive interval, and the daemon closes a
    // peer silent for three intervals as stale, with no bye. Keep the
    // promise while the probe is answered: a loaded host can take longer
    // than 3 s to route the call, and the close would then read as an EOF.
    peer.keepalives_during_hold(true);
    peer.call(
        1,
        "class-probe",
        None,
        None,
        None,
        15_000,
        &json!({"name":"stamp", "arguments":{}}),
    )
    .await;
    loop {
        match peer.read(TIMEOUT).await {
            ReadOutcome::Frame(frame) => {
                if let fed_core::frame::FedHeader::CallFrame { kind, .. } = frame.header {
                    assert_eq!(
                        kind,
                        fed_core::frame::CallFrameKind::Response,
                        "probe refused: {}",
                        String::from_utf8_lossy(&frame.body)
                    );
                    break;
                }
            }
            other => panic!("probe response missing: {other:?}"),
        }
    }
    let observed = tokio::time::timeout(TIMEOUT, received.recv())
        .await
        .unwrap()
        .unwrap();
    peer.bye("done").await;
    Ok(observed)
}

/// Open sessions until one is stamped `expected`. The daemon applies a CLI
/// roster write when its roster poller next runs, and a session takes its
/// stamp when it opens, so until that poll a dial is refused or the session
/// carries the previous class. Polling for the stamp itself, rather than
/// sleeping for one poll interval, holds on a host slow enough to miss that
/// interval.
async fn assert_session_stamp(
    rig: &crate::common::serving_peer::ServingPeerRig,
    received: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    expected: &str,
) {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let mut observed = None;
    let mut last_dial_error = None;
    loop {
        match observe_session_stamp(rig, received).await {
            Ok(stamp) => {
                if stamp == expected {
                    return;
                }
                observed = Some(stamp);
            }
            Err(error) => last_dial_error = Some(error),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "sessions still stamped {observed:?}, not {expected:?}, after {TIMEOUT:?}; last dial error: {last_dial_error:?}"
        );
        tokio::time::sleep(STAMP_POLL_PAUSE).await;
    }
}
async fn stamp_rig(class: Option<&str>, repair: bool) {
    use subc_protocol::manifest::{Concurrency, ExecutionMode, ModuleManifest, ProviderRole, Tool};
    let rig = crate::common::serving_peer::start_serving_peer_rig(
        vec![json!({"module":"class-probe", "tool":"stamp"})],
        json!({}),
        json!({}),
        TIMEOUT,
        TIMEOUT,
    )
    .await;
    let daemon = rig.daemon.as_ref().unwrap();
    let key = DeviceKeypair::load(&rig.peer_key).unwrap().public();
    let store = locate_store(&daemon.rig.join("data")).expect("rig roster store");
    if let Some(class) = class {
        pair(&store, key, class);
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let manifest = ModuleManifest::builder("class-probe", "1.0.0")
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ToolProvider {
            tools: vec![Tool {
                name: "stamp".into(),
                description: None,
                execution_mode: ExecutionMode::Pure,
                schema: json!({"type":"object"}),
            }],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
            emits_push: false,
            sub_supervises: false,
        }])
        .build();
    let (_, serve) = subc_client_rs::serve_with_handle(
        &daemon.connection_file,
        manifest,
        Probe {
            tx,
            bindings: std::sync::Mutex::new(std::collections::HashMap::new()),
        },
    )
    .await
    .unwrap();
    let task = tokio::spawn(serve);
    assert_session_stamp(
        &rig,
        &mut rx,
        &format!("fed-{}:{}", class.unwrap_or("unknown"), key.fingerprint()),
    )
    .await;
    if repair {
        pair(&store, key, "sim");
        assert_session_stamp(&rig, &mut rx, &format!("fed-sim:{}", key.fingerprint())).await;
    }
    task.abort();
}

#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn phone_stamp_reaches_local_handler() {
    stamp_rig(Some("phone"), false).await;
}
#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn sim_stamp_reaches_local_handler() {
    stamp_rig(Some("sim"), false).await;
}
#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn computer_stamp_reaches_local_handler() {
    stamp_rig(Some("computer"), false).await;
}
#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn null_class_stamps_unknown() {
    stamp_rig(None, false).await;
}
#[tokio::test]
#[ignore = "builds real daemon and binds loopback listener"]
async fn repair_changes_next_session_stamp() {
    stamp_rig(Some("phone"), true).await;
}
