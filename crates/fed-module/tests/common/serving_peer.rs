//! One-daemon serving rig for scripted fed-wire peers.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use serde_json::{json, Value};

use super::{
    build_subc_binary, catalog_modules, ckdev_binary, ckdev_callosum, ckdev_subc, connect_consumer,
    fed_init, rig_profile, start_daemon, start_daemon_in, unique_temp_dir,
    wait_for_callosum_listener, DaemonRig,
};

/// The daemon and its peer credentials have the same lifetime. Keep the
/// serving fixture to allow respawn via `start_daemon_in` on this rig.
pub(crate) struct ServingPeerRig {
    pub(crate) daemon: Option<DaemonRig>,
    pub(crate) listen_addr: String,
    pub(crate) serving_public_key: String,
    pub(crate) peer_key: PathBuf,
    pub(crate) stub_events: PathBuf,
    pub(crate) daemon_config: Value,
    subc: PathBuf,
    keys_dir: PathBuf,
}

impl ServingPeerRig {
    pub(crate) fn fixture_devices(&mut self) -> &mut Value {
        &mut self.daemon_config["modules"]["callosum"]["test_fixture"]
    }

    pub(crate) fn store_path(&self) -> PathBuf {
        self.daemon
            .as_ref()
            .unwrap()
            .rig
            .join("data/cortexkit/callosum/store.db")
    }
    /// Reuse the store and device key, applying any changes to the rig fixture.
    /// The existing daemon's exit and replacement connection are checked by
    /// `start_daemon_in`; read the replacement's newly bound fed address.
    pub(crate) async fn respawn(&mut self, setup_timeout: Duration, read_timeout: Duration) {
        let previous = self.daemon.take().expect("serving daemon available");
        let rig = previous.rig.clone();
        self.daemon = Some(
            start_daemon_in(
                &self.subc,
                rig,
                Some(previous),
                self.daemon_config.clone(),
                setup_timeout,
            )
            .await,
        );
        self.listen_addr = wait_for_callosum_listener(
            self.daemon.as_ref().expect("serving daemon"),
            setup_timeout,
        )
        .await;
        wait_for_stub(
            self.daemon.as_ref().expect("serving daemon"),
            setup_timeout,
            read_timeout,
        )
        .await;
    }
}

async fn wait_for_stub(daemon: &DaemonRig, setup_timeout: Duration, read_timeout: Duration) {
    let deadline = Instant::now() + setup_timeout;
    let mut stream = connect_consumer(&daemon.connection_file).await;
    let mut corr = 1;
    loop {
        // The listener can accept before the separately supervised stub registers;
        // dialing then captures an empty catalog in the session's first snapshot.
        let modules = tokio::time::timeout_at(
            deadline.into(),
            catalog_modules(&mut stream, corr, read_timeout),
        )
        .await
        .expect("stub did not register within setup timeout");
        if modules.iter().any(|module| module["module_id"] == "stub") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "stub did not register within setup timeout"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

impl Drop for ServingPeerRig {
    fn drop(&mut self) {
        drop(self.daemon.take());
        // A failing test keeps its daemon rig for the post-mortem; keep the
        // keys, profile and stub journal with it, since the rig's logs refer
        // to them.
        if std::thread::panicking() {
            eprintln!(
                "test failed; serving peer keys kept at {}",
                self.keys_dir.display()
            );
        } else {
            let _ = std::fs::remove_dir_all(&self.keys_dir);
        }
    }
}

/// A further pinned peer written into the serving profile before the first
/// boot. Callosum migrates profile peers into its roster (the trust
/// authority) only on that first boot, so a key added to the profile later
/// is refused with "has no roster authority".
pub(crate) struct ExtraPeer {
    pub(crate) name: String,
    pub(crate) key: PathBuf,
    pub(crate) public_key: String,
}

/// `peer_knobs` are additional serving-profile peer fields (for example
/// ledger quotas); the identity, exposure and bind identity remain rig-owned.
/// `stub_env` supplies the fixture's tool list and result, alongside the
/// required module id and per-rig event journal path.
pub(crate) async fn start_serving_peer_rig(
    expose: Vec<Value>,
    stub_env: Value,
    peer_knobs: Value,
    setup_timeout: Duration,
    read_timeout: Duration,
) -> ServingPeerRig {
    start_serving_peer_rig_with_extra_peers(
        expose,
        stub_env,
        peer_knobs,
        &[],
        setup_timeout,
        read_timeout,
    )
    .await
    .0
}

/// As `start_serving_peer_rig`, and also pins one further verified peer per
/// name in `extra_peer_names`, each with its own generated static key and
/// the same exposure, knobs and bind identity except the `session` field.
pub(crate) async fn start_serving_peer_rig_with_extra_peers(
    expose: Vec<Value>,
    stub_env: Value,
    peer_knobs: Value,
    extra_peer_names: &[&str],
    setup_timeout: Duration,
    read_timeout: Duration,
) -> (ServingPeerRig, Vec<ExtraPeer>) {
    start_rig(
        expose,
        stub_env,
        peer_knobs,
        extra_peer_names,
        RigExtensions::default(),
        setup_timeout,
        read_timeout,
    )
    .await
}

/// Starts the same serving daemon as `start_serving_peer_rig`, and also sets
/// daemon-side settings on the `callosum` module entry of subc.jsonc (for
/// example `drain_timeout_ms` or `health`). The rig still supplies that
/// entry's program, env and reservation; the settings may not override them.
pub(crate) async fn start_serving_peer_rig_with_callosum_settings(
    expose: Vec<Value>,
    stub_env: Value,
    peer_knobs: Value,
    callosum_settings: Value,
    setup_timeout: Duration,
    read_timeout: Duration,
) -> ServingPeerRig {
    start_rig(
        expose,
        stub_env,
        peer_knobs,
        &[],
        RigExtensions {
            callosum_settings,
            ..Default::default()
        },
        setup_timeout,
        read_timeout,
    )
    .await
    .0
}

/// Add supervised providers so tests can exercise daemon-verified carrier
/// principals, which an in-process direct provider cannot present.
pub(crate) async fn start_serving_peer_rig_with_modules(
    expose: Vec<Value>,
    modules: Value,
    setup_timeout: Duration,
    read_timeout: Duration,
) -> ServingPeerRig {
    start_rig(
        expose,
        json!({}),
        json!({}),
        &[],
        RigExtensions {
            callosum_settings: json!({}),
            modules,
        },
        setup_timeout,
        read_timeout,
    )
    .await
    .0
}

struct RigExtensions {
    callosum_settings: Value,
    modules: Value,
}

impl Default for RigExtensions {
    fn default() -> Self {
        Self {
            callosum_settings: json!({}),
            modules: json!({}),
        }
    }
}

async fn start_rig(
    expose: Vec<Value>,
    stub_env: Value,
    peer_knobs: Value,
    extra_peer_names: &[&str],
    extensions: RigExtensions,
    setup_timeout: Duration,
    read_timeout: Duration,
) -> (ServingPeerRig, Vec<ExtraPeer>) {
    let subc = ckdev_subc();
    let stub = ckdev_binary(build_subc_binary("fake-aft-stub"));
    let fed_module = ckdev_callosum();
    let keys_dir = unique_temp_dir("fed-conformance-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let serving_root = keys_dir.join("serving-root");
    std::fs::create_dir_all(&serving_root).unwrap();
    let serving_key = keys_dir.join("serving.key");
    let peer_key = keys_dir.join("peer.key");
    let (serving_public_key, _) = fed_init(&serving_key);
    let (peer_pub, _) = fed_init(&peer_key);
    let stub_events = keys_dir.join("stub-events.jsonl");
    let mut peer = json!({
        "name": "scripted-peer",
        "public_key_hex": peer_pub,
        "verified": true,
        "expose_profile": "scripted_peer",
        "keepalive_interval_ms": 1000,
        "bind_identity": {
            "project_root": serving_root,
            "session": "fed-peer-scripted"
        }
    });
    for (key, value) in peer_knobs
        .as_object()
        .expect("peer knobs must be an object")
    {
        assert!(
            !matches!(
                key.as_str(),
                "public_key_hex" | "verified" | "expose" | "expose_profile" | "bind_identity"
            ),
            "peer identity and exposure must use the rig's dedicated inputs"
        );
        peer[key] = value.clone();
    }
    let mut extras = Vec::new();
    let mut peers = vec![peer.clone()];
    for name in extra_peer_names {
        let key = keys_dir.join(format!("{name}.key"));
        let (public_key, _) = fed_init(&key);
        let mut entry = peer.clone();
        entry["name"] = json!(name);
        entry["public_key_hex"] = json!(public_key);
        entry["bind_identity"]["session"] = json!(format!("fed-peer-{name}"));
        peers.push(entry);
        extras.push(ExtraPeer {
            name: name.to_string(),
            key,
            public_key,
        });
    }
    let fixture = rig_profile(json!({
            "device_key_path": serving_key,
            "listen_addr": "127.0.0.1:0",
            "expose_profiles": {"scripted_peer": {"expose": expose}},
            "peers": peers
    }));
    let mut env = json!({
        "FAKE_AFT_MODULE_ID": "stub",
        "FAKE_AFT_EVENTS_PATH": stub_events,
    });
    for (key, value) in stub_env.as_object().expect("stub env must be an object") {
        assert!(
            !matches!(key.as_str(), "FAKE_AFT_MODULE_ID" | "FAKE_AFT_EVENTS_PATH"),
            "stub identity and journal path belong to the rig"
        );
        env[key] = value.clone();
    }
    let mut callosum = json!({
        "program": fed_module,
        "test_fixture": fixture,
        "reserved": true,
        "reserved_prefixes": ["fed:"]
    });
    for (key, value) in extensions
        .callosum_settings
        .as_object()
        .expect("callosum settings must be an object")
    {
        assert!(
            !matches!(
                key.as_str(),
                "program" | "env" | "reserved" | "reserved_prefixes"
            ),
            "callosum's program, env and reservation belong to the rig"
        );
        callosum[key] = value.clone();
    }
    let mut daemon_config = json!({
        "version": 1,
        "storage": { "backend": "sqlite" },
        "modules": {
            "stub": { "program": stub, "env": env },
            "callosum": callosum
        }
    });
    for (name, settings) in extensions
        .modules
        .as_object()
        .expect("extra modules must be an object")
    {
        assert!(
            !matches!(name.as_str(), "callosum" | "stub"),
            "core rig modules cannot be replaced"
        );
        daemon_config["modules"][name] = settings.clone();
    }
    let daemon = start_daemon(
        &subc,
        "fed-conformance-serving",
        daemon_config.clone(),
        setup_timeout,
    )
    .await;
    let listen_addr = wait_for_callosum_listener(&daemon, setup_timeout).await;
    wait_for_stub(&daemon, setup_timeout, read_timeout).await;
    let rig = ServingPeerRig {
        daemon: Some(daemon),
        listen_addr,
        serving_public_key,
        peer_key,
        stub_events,
        daemon_config,
        subc,
        keys_dir,
    };
    (rig, extras)
}
