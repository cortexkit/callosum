//! The InterSUBC federation module binary.
//!
//! Two modes:
//! - `fed-module init <device-key-path>`: keygen (fed-wire §13; prints the
//!   public half + fingerprint for the operator to paste into peers).
//! - supervised module mode (default, `--subc <connection-file>` from the
//!   daemon): registers as `subc-federation`, opens the managed store from
//!   HELLO_ACK, loads the profile from `FED_PROFILE` (path to profile v0
//!   JSON), and runs the WAN endpoint + peer runtimes.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use fed_core::identity::DeviceKeypair;
use fed_core::profile::Profile;
use fed_module::runtime::{build_runtimes, run_listener, HealthState, Shared};
use fed_module::store::FedStore;
use fed_module::subc::{CatalogClient, ConsumerDispatchShared};
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{
    Bindings, IdentityBinding, ModuleManifest, StorageBinding, StorageKind, StorageScope, TrustTier,
};
use tokio_util::sync::CancellationToken;

/// The environment variable carrying the profile path (set in the module's
/// `env` stanza in subc.jsonc).
const FED_PROFILE_ENV: &str = "FED_PROFILE";

const MODULE_ID: &str = "subc-federation";

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.first().and_then(|a| a.to_str()) == Some("init") {
        return run_init(args.get(1).map(PathBuf::from));
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime build");
    match runtime.block_on(run_module()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fed-module: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_init(path: Option<PathBuf>) -> ExitCode {
    let Some(path) = path else {
        eprintln!("usage: fed-module init <device-key-path>");
        return ExitCode::FAILURE;
    };
    let keypair = match DeviceKeypair::generate() {
        Ok(kp) => kp,
        Err(e) => {
            eprintln!("keygen failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = keypair.save(&path) {
        eprintln!("could not write key file: {e}");
        return ExitCode::FAILURE;
    }
    // Public half + fingerprint are what the operator pastes into the OTHER
    // machine's profile; print exactly those.
    println!("public_key_hex: {}", keypair.public().to_hex());
    println!("fingerprint:    {}", keypair.public().fingerprint());
    ExitCode::SUCCESS
}

/// The supervised module: HELLO as `subc-federation`, then run federation.
async fn run_module() -> Result<(), String> {
    let connection_file = parse_subc_arg().ok_or("missing --subc <connection-file>")?;
    let module_id = std::env::var("SUBC_MODULE_ID")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| MODULE_ID.to_string());

    let profile_path = std::env::var(FED_PROFILE_ENV)
        .map_err(|_| format!("{FED_PROFILE_ENV} must point at the profile JSON"))?;
    let profile_raw = std::fs::read_to_string(&profile_path)
        .map_err(|e| format!("could not read profile '{profile_path}': {e}"))?;

    // Register this module as a consumer only: it serves no tools under its
    // own id (remote tools appear as separately registered fed:* providers),
    // and health.check stays enabled so the daemon can probe it.
    let manifest = ModuleManifest {
        module_id: module_id.clone(),
        module_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_ver: 1,
        trust_tier: TrustTier::FirstParty,
        provides: vec![],
        consumes: vec![subc_protocol::manifest::ConsumerRole::ToolClient { of: vec![] }],
        scheduled_tasks: vec![],
        bindings: Bindings {
            storage: StorageBinding {
                kind: StorageKind::Sqlite,
                scope: StorageScope::Project,
                owns_schema: true,
            },
            vault_grants: vec![],
            identity: IdentityBinding {
                requires: vec![],
                optional: vec![],
            },
        },
    };

    // Register: the storage descriptor arrives on HELLO_ACK.
    let health = Arc::new(HealthState::default());
    let (storage_tx, storage_rx) = tokio::sync::oneshot::channel();
    let handler = FedModuleHandler {
        storage_tx: std::sync::Mutex::new(Some(storage_tx)),
        health: Arc::clone(&health),
    };
    let (_handle, serve_future) = serve_with_handle(&connection_file, manifest, handler)
        .await
        .map_err(|e| format!("module registration failed: {e}"))?;
    let serve_task = tokio::spawn(serve_future);

    let storage_value = storage_rx
        .await
        .map_err(|_| "connection closed before HELLO_ACK storage arrived")?
        .ok_or(
            "daemon supplied no storage descriptor; fed-module requires managed storage \
                (add a storage section to subc.jsonc)",
        )?;
    let descriptor: cortexkit_store_types::StorageDescriptor =
        serde_json::from_value(storage_value)
            .map_err(|e| format!("undecodable storage descriptor: {e}"))?;
    let store = Arc::new(FedStore::open(&descriptor).map_err(|e| format!("store open: {e}"))?);

    // Device identity + profile (validated against our own public key).
    let device_key_path = extract_device_key_path(&profile_raw)?;
    let keypair =
        Arc::new(DeviceKeypair::load(&device_key_path).map_err(|e| format!("device key: {e}"))?);
    let profile =
        Profile::parse(&profile_raw, keypair.public()).map_err(|e| format!("profile: {e}"))?;

    let shutdown = CancellationToken::new();
    let shared = Arc::new(Shared {
        keypair: Arc::clone(&keypair),
        catalog: CatalogClient::new(&connection_file),
        dispatch: ConsumerDispatchShared::connect(&connection_file)
            .await
            .map_err(|e| format!("consumer connect: {e}"))?,
        connection_file: connection_file.clone(),
        own_module_id: module_id,
        store,
        profile,
        health: Arc::clone(&health),
        shutdown: shutdown.clone(),
    });

    // The WAN listener: the only non-loopback socket in the whole subc
    // deployment (fed-wire invariant I1), started only when the profile
    // provides a listen address.
    if let Some(listen_addr) = shared.profile.listen_addr.clone() {
        let listener = tokio::net::TcpListener::bind(&listen_addr)
            .await
            .map_err(|e| format!("listen on {listen_addr}: {e}"))?;
        log::info!("fed listener on {listen_addr}");
        let (runtimes, router) = build_runtimes(Arc::clone(&shared));
        let router = Arc::new(router);
        tokio::spawn(run_listener(
            listener,
            Arc::clone(&keypair),
            shared.profile.peers.iter().map(|p| p.public_key).collect(),
            Arc::clone(&router),
            shutdown.clone(),
        ));
        for runtime in runtimes {
            tokio::spawn(runtime.run());
        }
    } else {
        let (runtimes, _router) = build_runtimes(Arc::clone(&shared));
        for runtime in runtimes {
            tokio::spawn(runtime.run());
        }
    }

    // The module lives until the daemon closes the registration connection.
    match serve_task.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("serve loop: {e}")),
        Err(e) => Err(format!("serve task: {e}")),
    }
}

/// Registration-connection handler: fed-module serves no data-plane tools on
/// its own id; it captures the HELLO_ACK storage descriptor and answers
/// health checks.
struct FedModuleHandler {
    storage_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<serde_json::Value>>>>,
    health: Arc<HealthState>,
}

#[async_trait::async_trait]
impl ModuleHandler for FedModuleHandler {
    async fn handle(&self, _ctx: RequestCtx, _body: Vec<u8>) -> HandlerOutcome {
        HandlerOutcome::Error {
            code: "no_tools".to_string(),
            message: "subc-federation serves tools via its fed:* re-exports only".to_string(),
        }
    }

    async fn on_hello_ack(&self, ack: &subc_protocol::ModuleHelloAckBody) {
        if let Some(tx) = self
            .storage_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(ack.storage.clone());
        }
    }

    async fn health(&self) -> subc_protocol::session::HealthReport {
        // Health is reported from per-peer tunnel state: failing when every
        // configured peer is down, degraded when some are.
        let (all_down, some_down) = self.health.status();
        subc_protocol::session::HealthReport {
            status: if all_down {
                subc_protocol::session::HealthStatus::Failing
            } else if some_down {
                subc_protocol::session::HealthStatus::Degraded
            } else {
                subc_protocol::session::HealthStatus::Ok
            },
            detail: None,
            metrics: Some(self.health.snapshot()),
        }
    }
}

fn parse_subc_arg() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg.to_str() == Some("--subc") {
            return args.next().map(PathBuf::from);
        }
    }
    None
}

/// Pull `device_key_path` out of the raw profile before full validation (the
/// full parse needs our public key, which needs the key file path).
fn extract_device_key_path(profile_raw: &str) -> Result<PathBuf, String> {
    let doc: serde_json::Value =
        serde_json::from_str(profile_raw).map_err(|e| format!("profile json: {e}"))?;
    doc.get("device_key_path")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .ok_or_else(|| "profile missing device_key_path".to_string())
}
