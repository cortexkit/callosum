//! Producer-real vector generator for `callosum.identity_read`.
//!
//! This starts the real subc daemon and the real callosum module, then invokes
//! the management operation through `subc-client-rs` as a local consumer. The
//! test is ignored by default because it builds the sibling subconscious
//! binary and binds a loopback port.
//!
//! Run locally with:
//! `cargo test -p fed-module --test it -- --ignored --nocapture identity_read_e2e::`
//!
//! `--nocapture` is required to see the `IDENTITY_READ_VECTOR` line.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::common::{
    catalog_modules, ckdev_callosum, ckdev_subc_with_config_store, connect_consumer, control_rpc,
    fed_init, rig_profile, start_daemon_with_config_store, start_installed_daemon, unique_temp_dir,
    wait_for_callosum_address, DaemonRig,
};
use cortexkit_store::{
    repair::kit::{Damager, PageUse},
    Isolation, StorageBackend, StorageDescriptor,
};
use fed_core::identity::DeviceKeypair;
use fed_module::store::FedStore;
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer, SubscribeOptions};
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
    keys_dir: PathBuf,
    /// The public halves of the key that the rig puts in the vault.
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
    let fixture = rig_profile(json!({ "device_key_path": key_path, "listen_addr": "127.0.0.1:0" }));

    let daemon = start_daemon_with_config_store(
        &subc_core,
        "identity-read-e2e",
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": {
                "callosum": {
                    "program": fed_module,
                    "test_fixture": fixture,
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
    // This test process is the local consumer. Started inside a managed module,
    // it would inherit that module's identity and present it to the daemon.
    for name in ["SUBC_MODULE_ID", "SUBC_LAUNCH_NONCE"] {
        assert!(
            std::env::var_os(name).is_none(),
            "run this without a supervised module identity: {name} is set"
        );
    }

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
    assert_eq!(
        bound.ip(),
        configured.ip(),
        "bind to the configured address"
    );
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

/// The service's own state of this computer comes through this module, as a paired app gets it.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn the_computers_state_comes_from_the_service() {
    let rig = start_identity_rig().await;
    let owner =
        SubcConsumer::connect_local(&rig.daemon.connection_file, ConsumerOptions::default())
            .await
            .expect("connect over the daemon's same-user local endpoint");
    let target = || RouteTarget::ManagementSurface {
        module_id: "callosum".to_string(),
    };
    let identity = || BindIdentity::new("computer-read-e2e".to_string(), "session-1".to_string());
    let request =
        |method: &str| serde_json::to_vec(&json!({"method": method, "params": {}})).unwrap();
    let parts_here = |reply: &Value| {
        let computer = &reply["computer"];
        assert_eq!(computer["schema"], "ck.computer/v1", "{reply}");
        assert!(computer.get("op").is_none(), "{reply}");
        assert!(computer["cortexkit"]["version"].is_string(), "{reply}");
        let parts = computer["parts"].as_array().unwrap();
        parts.iter().any(|part| part["module_id"] == "callosum")
    };
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let reply = loop {
        let options = CallOptions {
            timeout: READ_TIMEOUT,
            ..CallOptions::default()
        };
        match owner
            .call(
                target(),
                identity(),
                request("callosum.computer_read"),
                options,
            )
            .await
        {
            Ok(reply) => break serde_json::from_slice::<Value>(&reply).unwrap(),
            Err(error) => assert!(Instant::now() < deadline, "no state came: {error:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(parts_here(&reply), "{reply}");

    let mut watch = owner
        .subscribe(
            target(),
            identity(),
            request("callosum.computer_watch"),
            SubscribeOptions::default(),
        )
        .await
        .expect("follow the computer's state");
    let first = tokio::time::timeout(READ_TIMEOUT, watch.events().recv())
        .await
        .expect("the present state comes at once")
        .expect("the watch ended");
    assert!(parts_here(&serde_json::from_slice(&first).unwrap()));
}

/// With a damaged database the module can do nothing, but it has to say so. The
/// service asks callers of a module that isn't ready to try again, and
/// `ck callosum` would then wait for its whole five minutes.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn a_damaged_store_refuses_calls_instead_of_keeping_them_waiting() {
    let garbage = [0x5a_u8; 8192];
    let after = damage_is_named("damaged-store-e2e", |store| {
        std::fs::write(store, garbage).unwrap();
    })
    .await;
    assert_eq!(after, garbage);
}

/// The file opens, and only reading the paired devices meets the damage.
#[tokio::test]
#[ignore = "builds sibling binaries and binds loopback ports"]
async fn a_damaged_list_of_paired_devices_is_named_instead_of_ending_every_start() {
    damage_is_named("damaged-roster-e2e", |store| {
        drop(
            FedStore::open(&StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: store.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let mut damager = Damager::new(store, 1).unwrap();
        let page = damager.any_page_of("roster", PageUse::Leaf).unwrap();
        damager.noise(page).unwrap();
    })
    .await;
}

/// Starts the service on a store that `damage` wrote, and returns the file as it is afterwards.
async fn damage_is_named(name: &str, damage: impl FnOnce(&Path)) -> Vec<u8> {
    let rig = unique_temp_dir(name);
    let store = rig.join("data/cortexkit/callosum/store.db");
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    damage(&store);
    let daemon = start_installed_daemon(
        &ckdev_subc_with_config_store(),
        rig,
        json!({
            "version": 1,
            "storage": { "backend": "sqlite" },
            "modules": { "callosum": {
                "program": ckdev_callosum(),
                "reserved": true,
                "reserved_prefixes": ["fed:"]
            } }
        }),
        SETUP_TIMEOUT,
        &[],
    )
    .await;
    let consumer = SubcConsumer::connect(&daemon.connection_file, ConsumerOptions::default())
        .await
        .expect("connect local subc consumer");
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let refusal = loop {
        let result = consumer
            .call(
                RouteTarget::ManagementSurface {
                    module_id: "callosum".to_string(),
                },
                BindIdentity::new(name.to_string(), "session-1".to_string()),
                br#"{"method":"callosum.identity_read","params":{}}"#.to_vec(),
                CallOptions {
                    timeout: Duration::from_secs(2),
                    ..CallOptions::default()
                },
            )
            .await;
        match result {
            Err(CallError::Module(error)) if error.message.contains("damaged") => break error,
            result => assert!(
                Instant::now() < deadline,
                "a damaged database was never named: {result:?}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(refusal.code, "fed_not_ready");
    assert_eq!(
        refusal.detail.unwrap()["causes"][0]["code"],
        "store_damaged"
    );
    std::fs::read(store).unwrap()
}
