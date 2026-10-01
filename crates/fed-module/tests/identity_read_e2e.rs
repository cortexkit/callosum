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

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use common::{
    catalog_modules, connect_consumer, fed_init, start_daemon, unique_temp_dir, DaemonRig,
};
use fed_core::identity::DeviceKeypair;
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::time::Instant;

const SUBCONSCIOUS_REL: &str = "../../../subconscious";
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

fn parent_repo_root_from_worktree() -> Option<PathBuf> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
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

fn subconscious_root() -> PathBuf {
    if let Some(root) = std::env::var_os("SUBCONSCIOUS_ROOT") {
        return PathBuf::from(root)
            .canonicalize()
            .expect("SUBCONSCIOUS_ROOT must point at the subconscious repo");
    }
    if let Ok(root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(SUBCONSCIOUS_REL)
        .canonicalize()
    {
        return root;
    }
    if let Some(parent_repo_root) = parent_repo_root_from_worktree() {
        if let Some(siblings_root) = parent_repo_root.parent() {
            if let Ok(root) = siblings_root.join("subconscious").canonicalize() {
                return root;
            }
        }
    }
    panic!("sibling ../subconscious repo must exist, or set SUBCONSCIOUS_ROOT");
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
    keys_dir: PathBuf,
}

impl Drop for IdentityRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.keys_dir);
    }
}

async fn start_identity_rig() -> IdentityRig {
    let subc_core = build_subc_binary("ck-subc");
    let fed_module = PathBuf::from(env!("CARGO_BIN_EXE_ck-callosum"));

    let keys_dir = unique_temp_dir("identity-read-e2e-keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let key_path = keys_dir.join("device.key");
    let _ = fed_init(&key_path);
    let profile_path = keys_dir.join("profile.json");
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&json!({ "device_key_path": key_path })).unwrap(),
    )
    .unwrap();

    let daemon = start_daemon(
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
        keys_dir,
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
    let project_root = unique_temp_dir("identity-read-consumer");
    std::fs::create_dir_all(&project_root).unwrap();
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
                BindIdentity::new(
                    project_root.clone(),
                    "identity-read-e2e".to_string(),
                    "session-1".to_string(),
                ),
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

    let keypair = DeviceKeypair::load(&rig.key_path).expect("load rig device key");
    assert_eq!(
        x25519,
        keypair.public().to_hex(),
        "x25519_pubkey_hex must equal the rig device public key"
    );
    assert_eq!(
        ed25519,
        keypair
            .cloud_signing_public_hex()
            .expect("rig key must have an Ed25519 signing public key"),
        "ed25519_pubkey_hex must equal the rig device signing public key"
    );
    assert_eq!(
        fingerprint,
        keypair.public().fingerprint(),
        "fingerprint_hex must equal the rig device public-key fingerprint"
    );
}
