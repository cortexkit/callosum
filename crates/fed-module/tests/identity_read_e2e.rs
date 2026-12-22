#![forbid(unsafe_code)]

//! Producer-real vector generator for `callosum.identity_read`.
//!
//! This starts the real subc daemon and the real callosum module, then invokes
//! the management operation through `subc-client-rs` as a local consumer. The
//! test is ignored by default because it builds the sibling subconscious
//! binary and binds a loopback port.
//!
//! Run locally with:
//! `cargo test -p fed-module --test identity_read_e2e -- --ignored --nocapture`
//!
//! `--nocapture` is required to see the `IDENTITY_READ_VECTOR` line.

mod common;

use std::{collections::BTreeSet, path::PathBuf, time::Duration};

use common::{
    catalog_modules, ckdev_callosum, ckdev_subc_with_config_store, connect_consumer, control_rpc,
    fed_init, rig_profile, start_daemon_with_config_store, unique_temp_dir,
    wait_for_callosum_address, DaemonRig,
};
use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

async fn wait_for_module(stream: &mut tokio::net::TcpStream, module_id: &str) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut corr = 1000;
    loop {
        let modules = catalog_modules(stream, corr, READ_TIMEOUT).await;
        if modules
            .iter()
            .any(|module| module["module_id"] == module_id)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{module_id} did not appear in the catalog within {SETUP_TIMEOUT:?}; catalog: {modules:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct IdentityRig {
    daemon: DaemonRig,
    key_path: PathBuf,
    legacy_profile: PathBuf,
    keys_dir: PathBuf,
    /// The rig key's public halves, read before callosum starts: callosum
    /// imports the key file into the vault and deletes it on first start.
    x25519_hex: String,
    ed25519_hex: String,
    fingerprint: String,
}

impl Drop for IdentityRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

async fn start_identity_rig() -> IdentityRig {
    let subc_core = ckdev_subc_with_config_store();
    let fed_module = ckdev_callosum();

    let keys_dir = unique_temp_dir("identity-read-e2e-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let key_path = keys_dir.join("device.key");
    let _ = fed_init(&key_path);
    let keypair = DeviceKeypair::load(&key_path).expect("load rig device key");
    let x25519_hex = keypair.public().to_hex();
    let ed25519_hex = keypair
        .cloud_signing_public_hex()
        .expect("rig key must have an Ed25519 signing public key");
    let fingerprint = keypair.public().fingerprint();
    let profile_path = keys_dir.join("fed-profile.json");
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&rig_profile(
            json!({ "device_key_path": key_path, "listen_addr": "127.0.0.1:0" }),
        ))
        .unwrap(),
    )
    .unwrap();

    let daemon = start_daemon_with_config_store(
        &subc_core,
        "identity-read-e2e",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "callosum": {
                    "program": fed_module,
                    "env": { "FED_PROFILE": profile_path },
                    "reserved": true,
                    "reserved_prefixes": ["fed:"]
                }
            }
        }),
        SETUP_TIMEOUT,
    )
    .await;

    IdentityRig {
        daemon,
        key_path,
        legacy_profile: profile_path,
        keys_dir,
        x25519_hex,
        ed25519_hex,
        fingerprint,
    }
}

fn assert_lower_hex(value: &str, field: &str, width: usize) {
    assert_eq!(value.len(), width, "{field} must be {width} hex characters");
    assert!(
        !value.starts_with("0x"),
        "{field} must not have a 0x prefix"
    );
    assert!(
        value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "{field} must contain only lowercase hex: {value}"
    );
}

#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn identity_read_returns_producer_real_vector() {
    // A cargo test process can inherit a supervisor identity from an outer
    // managed module. Clear it because this test process is the local consumer.
    // Process-global: safe only while this binary holds a single test and
    // nothing else in it reads these variables; a second test here inherits
    // the race.
    std::env::remove_var("SUBC_MODULE_ID");
    std::env::remove_var("SUBC_LAUNCH_NONCE");

    let rig = start_identity_rig().await;

    let mut catalog_consumer = connect_consumer(&rig.daemon.connection_file).await;
    wait_for_module(&mut catalog_consumer, "callosum").await;

    let consumer = SubcConsumer::connect(&rig.daemon.connection_file, ConsumerOptions::default())
        .await
        .expect("connect local subc consumer");
    let request = serde_json::to_vec(&json!({
        "method": "callosum.identity_read",
        "params": {}
    }))
    .unwrap();
    // The catalog is published before the module finishes opening managed
    // storage, so retry the module's explicit not-ready response during setup.
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let reply = loop {
        let result = consumer
            .call(
                RouteTarget::ManagementSurface {
                    module_id: "callosum".to_string(),
                },
                BindIdentity::new("identity-read-e2e".to_string(), "session-1".to_string()),
                request.clone(),
                CallOptions {
                    timeout: READ_TIMEOUT,
                    ..CallOptions::default()
                },
            )
            .await;
        match result {
            Ok(reply) => break reply,
            Err(CallError::Module(error))
                if error.code == "fed_not_ready" && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("call callosum.identity_read through local subc: {error:?}"),
        }
    };

    let reply_text = String::from_utf8(reply.clone()).expect("identity reply must be UTF-8");
    println!("IDENTITY_READ_VECTOR: {reply_text}");

    let response: Value = serde_json::from_slice(&reply).expect("identity reply must be JSON");
    let object = response
        .as_object()
        .expect("identity reply must be a JSON object");
    assert_eq!(
        object.len(),
        3,
        "identity reply must have exactly three fields"
    );
    assert_eq!(
        object.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["x25519_pubkey_hex", "ed25519_pubkey_hex", "fingerprint_hex",])
    );

    let x25519 = object["x25519_pubkey_hex"]
        .as_str()
        .expect("x25519_pubkey_hex must be a string");
    let ed25519 = object["ed25519_pubkey_hex"]
        .as_str()
        .expect("ed25519_pubkey_hex must be a string");
    let fingerprint = object["fingerprint_hex"]
        .as_str()
        .expect("fingerprint_hex must be a string");
    assert_lower_hex(x25519, "x25519_pubkey_hex", 64);
    assert_lower_hex(ed25519, "ed25519_pubkey_hex", 64);
    assert_lower_hex(fingerprint, "fingerprint_hex", 32);

    assert_eq!(
        x25519, rig.x25519_hex,
        "x25519_pubkey_hex must equal the rig device public key"
    );
    assert_eq!(
        ed25519, rig.ed25519_hex,
        "ed25519_pubkey_hex must equal the rig device signing public key"
    );
    assert_eq!(
        fingerprint, rig.fingerprint,
        "fingerprint_hex must equal the rig device public-key fingerprint"
    );
    assert!(
        !rig.key_path.exists(),
        "callosum must delete the legacy key file once the vault holds the identity"
    );
    assert!(
        !rig.legacy_profile.exists(),
        "import removes the old profile name"
    );
    assert!(rig
        .daemon
        .rig
        .join("data/cortexkit/callosum/fed-profile.imported.json")
        .is_file());
    let settings = rig.daemon.rig.join("config/cortexkit/callosum.jsonc");
    let settings: Value = serde_json::from_slice(&std::fs::read(settings).unwrap()).unwrap();
    assert_eq!(settings["network"]["listen_address"], "127.0.0.1:0");

    let owner =
        SubcConsumer::connect_local(&rig.daemon.connection_file, ConsumerOptions::default())
            .await
            .expect("connect over the daemon's same-user local endpoint");
    let status = owner
        .config_status()
        .await
        .expect("read daemon config status");
    assert_eq!(
        status.state, "unstamped",
        "the rig must test the daemon's settings gate"
    );
    assert!(
        !status
            .ungated_modules
            .iter()
            .any(|module| module == "callosum"),
        "Callosum's declaration must be accepted: {:?}",
        status.ungated_modules
    );
    let bound: std::net::SocketAddr = wait_for_callosum_address(&rig.daemon, SETUP_TIMEOUT, false)
        .await
        .parse()
        .unwrap();
    assert!(
        tokio::net::TcpStream::connect(bound).await.is_err(),
        "no device is paired, so the held address refuses connections"
    );
    let configured: std::net::SocketAddr = settings["network"]["listen_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(bound.ip(), configured.ip(), "bind to the imported address");
    assert_ne!(bound.port(), 0, "port zero requests an OS-assigned port");
    let health = control_rpc(
        &mut catalog_consumer,
        2_000,
        json!({"op":"supervisor.health_probe","module_id":"callosum"}),
        READ_TIMEOUT,
    )
    .await;
    assert_eq!(health.header.ty, subc_protocol::FrameType::Response);
    let health: Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(
        health["metrics"]["settings_first_delivery"], "unstamped",
        "{health}"
    );
}
