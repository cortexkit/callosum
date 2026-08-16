//! The InterSUBC federation module binary (`ck-callosum`).
//!
//! One binary, two roles by argv:
//! - Serve mode (`--subc <connection-file>`, how subc supervises it): registers
//!   under the id the daemon supplies in `SUBC_MODULE_ID` (falling back to
//!   [`MODULE_ID`]), opens the managed store from HELLO_ACK, loads the profile
//!   from `FED_PROFILE`, and runs the WAN endpoint + peer runtimes.
//! - CLI mode (any invocation without `--subc`): the operator CLI in
//!   [`fed_module::cli`], reached directly as `ck-callosum <cmd>` or transparently
//!   through the `ck callosum <cmd>` umbrella dispatch.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use fed_core::frame::EffectRef;
use fed_core::identity::DeviceKeypair;
use fed_core::profile::Profile;
use fed_core::rdv::LocalTombstoneRecord;
use fed_module::cli;
use fed_module::rdv_control::{load_credential, spawn_control_client};
use fed_module::rdv_relay::relay_control_channel;
use fed_module::runtime::{
    build_runtimes_with_control, new_catalog_watch, run_listener, seed_catalog_hub,
    spawn_audit_retention_task, spawn_catalog_hub, AuthorityDomains, HealthState, RendezvousHealth,
    RendezvousRuntime, Shared,
};
use fed_module::store::{FedStore, SendLogRow};
use fed_module::subc::{CatalogClient, ConsumerDispatchShared};
use serde_json::Value;
use subc_client_rs::{serve_with_handle, HandlerOutcome, ModuleHandler, RequestCtx};
use subc_protocol::manifest::{
    Bindings, Concurrency, IdentityBinding, ManagementOperation, ManagementOperationKind,
    ModuleManifest, ProviderRole, StorageBinding, StorageKind, StorageScope, TrustTier,
};
use tokio_util::sync::CancellationToken;

/// The environment variable carrying the profile path (set in the module's
/// `env` stanza in subc.jsonc).
const FED_PROFILE_ENV: &str = "FED_PROFILE";

/// Fallback module id, used only when `SUBC_MODULE_ID` is absent.
///
/// The supervising daemon sets that variable for every module it spawns, from
/// the key in its config, so a supervised launch never reads this. It is
/// reached only by a hand-run `--subc` invocation.
///
/// It is nonetheless `callosum` rather than the historical `subc-federation`:
/// the managed store path is derived from the id a module CLAIMS, so an
/// unsupervised launch under the old name opens a different store -- silently,
/// and reporting healthy. Keeping the default aligned with the deployed name
/// means the two launch paths address the same store, and a test written
/// against an unsupervised launch cannot assert a name production never uses.
const MODULE_ID: &str = "callosum";
const LOCAL_STATUS_BODY_CAP: usize = 1024 * 1024;

#[cfg(test)]
static STARTUP_REPLAY_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);

async fn replay_tombstones_then_bind(
    store: &Arc<FedStore>,
    tombstones: &[LocalTombstoneRecord],
    listen_addr: Option<&str>,
) -> Result<Option<tokio::net::TcpListener>, String> {
    for record in tombstones {
        #[cfg(test)]
        if let Some(hook) = STARTUP_REPLAY_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            hook();
        }
        store.rdv_append_tombstone(record).map_err(|error| {
            format!(
                "startup tombstone replay for {} failed: {error}",
                record.x25519_pubkey_hex
            )
        })?;
    }

    match listen_addr {
        Some(address) => tokio::net::TcpListener::bind(address)
            .await
            .map(Some)
            .map_err(|error| format!("listen on {address}: {error}")),
        None => Ok(None),
    }
}

async fn replay_roster_then_bind(
    store: &Arc<FedStore>,
    runtime: &Arc<RendezvousRuntime>,
    tombstones: &[LocalTombstoneRecord],
    listen_addr: Option<&str>,
) -> Result<Option<tokio::net::TcpListener>, String> {
    let entries = store
        .roster_entries()
        .map_err(|error| format!("startup roster replay failed: {error}"))?;
    for (pubkey, entry) in entries {
        runtime.publish_roster_entry_startup(pubkey, entry);
    }
    for record in tombstones {
        runtime.publish_local_tombstone_startup(record);
    }
    replay_tombstones_then_bind(store, tombstones, listen_addr).await
}

fn migrate_profile_legacy_verified(
    store: &FedStore,
    raw: &str,
    profile_path: &str,
) -> Result<String, String> {
    let mut document: Value = serde_json::from_str(raw)
        .map_err(|error| format!("profile JSON parse during migration: {error}"))?;
    let Some(peers) = document.get_mut("peers").and_then(Value::as_array_mut) else {
        store
            .migrate_profile_verified(&[])
            .map_err(|error| format!("profile roster migration: {error}"))?;
        return Ok(raw.to_string());
    };
    let mut legacy = Vec::new();
    for peer in peers.iter() {
        let object = peer.as_object().ok_or("profile peers must be objects")?;
        if let Some(value) = object.get("verified") {
            let verified = value
                .as_bool()
                .ok_or("profile peer `verified` must be a boolean for migration")?;
            let public_key = object
                .get("public_key_hex")
                .and_then(Value::as_str)
                .ok_or("profile peer public_key_hex is required for migration")?;
            let public_key = fed_core::identity::PublicKey::from_hex(public_key)
                .map_err(|error| format!("profile peer public key migration: {error}"))?;
            legacy.push((public_key, verified));
        }
    }
    let migrated = store
        .migrate_profile_verified(&legacy)
        .map_err(|error| format!("profile roster migration: {error}"))?;
    if !migrated || legacy.is_empty() {
        return Ok(raw.to_string());
    }
    for peer in peers {
        if let Some(object) = peer.as_object_mut() {
            object.remove("verified");
        }
    }
    let cleaned = serde_json::to_string_pretty(&document)
        .map_err(|error| format!("profile migration serialization: {error}"))?
        + "\n";
    std::fs::write(profile_path, cleaned.as_bytes())
        .map_err(|error| format!("profile migration write '{profile_path}': {error}"))?;
    Ok(cleaned)
}

fn main() -> ExitCode {
    // This one binary plays both roles by argv. subc supervises it with
    // `--subc <connection-file>` (serve mode); any other invocation is the
    // operator CLI (`ck-callosum <cmd>` directly, or transparently via the `ck callosum`
    // umbrella dispatch). `--subc` is exclusively the supervision flag — no CLI
    // subcommand accepts it and subc always passes it — so its presence is a
    // safe serve-vs-CLI discriminator.
    if parse_subc_arg().is_none() {
        return cli::run_from_env();
    }

    // Serve mode only: the runtime logs control-WS, discovery, dial, and
    // session events via the `log` facade; default to `info` so a supervised
    // daemon is observable out of the box (`RUST_LOG` overrides). The CLI does
    // not init a backend, keeping its stdout/stderr clean for operators.
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info,fed_module=debug"),
    )
    .format_timestamp_millis()
    .try_init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime build");
    match runtime.block_on(run_module()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ck-callosum: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The supervised module: HELLO under the daemon-supplied id, then run
/// federation.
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

    // Register the federation control surface on this module's own id. Remote
    // tools still appear as separately registered fed:* providers.
    let manifest = ModuleManifest {
        module_id: module_id.clone(),
        module_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_ver: subc_protocol::PROTOCOL_VERSION,
        trust_tier: TrustTier::FirstParty,
        provides: vec![ProviderRole::ManagementSurface {
            operations: vec![ManagementOperation {
                name: "fed.effect_status".to_string(),
                kind: ManagementOperationKind::Query,
            }],
            config_schema: serde_json::json!({ "type": "object" }),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        }],
        consumes: vec![subc_protocol::manifest::ConsumerRole::ToolClient { of: vec![] }],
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
    let handler_state = Arc::new(FedModuleHandlerState {
        storage_tx: std::sync::Mutex::new(Some(storage_tx)),
        store: std::sync::Mutex::new(None),
        health: Arc::clone(&health),
    });
    let handler = FedModuleHandler {
        state: Arc::clone(&handler_state),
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
    *handler_state
        .store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&store));

    // Device identity + profile (validated against our own public key).
    let device_key_path = extract_device_key_path(&profile_raw)?;
    let keypair =
        Arc::new(DeviceKeypair::load(&device_key_path).map_err(|e| format!("device key: {e}"))?);
    let profile_raw = migrate_profile_legacy_verified(&store, &profile_raw, &profile_path)?;
    let profile =
        Profile::parse(&profile_raw, keypair.public()).map_err(|e| format!("profile: {e}"))?;
    health.set_rendezvous(if profile.rendezvous.is_some() {
        RendezvousHealth::Unreachable
    } else {
        RendezvousHealth::Disabled
    });
    let startup_tombstones = match profile.rendezvous.as_ref() {
        Some(config) => load_credential(&config.device_token_path)?.tombstones,
        None => Vec::new(),
    };
    let shutdown = CancellationToken::new();
    let (relay_control, relay_requests) = relay_control_channel();
    let relay_control = if profile.rendezvous.is_some() {
        Some(relay_control)
    } else {
        None
    };
    let authority_domains = AuthorityDomains::reconstruct(&store);
    let shared = Arc::new(Shared {
        keypair: Arc::clone(&keypair),
        catalog: CatalogClient::new(&connection_file),
        catalog_tx: new_catalog_watch(),
        active_peers: Default::default(),
        catalog_hub_wake: Default::default(),
        dispatch: ConsumerDispatchShared::connect(&connection_file)
            .await
            .map_err(|e| format!("consumer connect: {e}"))?,
        connection_file: connection_file.clone(),
        own_module_id: module_id,
        store: Arc::clone(&store),
        roster: fed_module::roster::RosterAuthority::new(),
        local_membership: fed_module::roster::LocalMembershipAuthority::new(),
        authority_domains,
        profile,
        relay_control,
        health: Arc::clone(&health),
        shutdown: shutdown.clone(),
        catalog_credit_pool: fed_module::runtime::new_catalog_credit_pool(),
        catalog_parse_permits: fed_module::runtime::new_catalog_parse_permits(),
        startup_buffer_budget: fed_module::runtime::new_startup_buffer_budget(),
    });

    seed_catalog_hub(&shared).await?;
    let catalog_hub_supervisor = spawn_catalog_hub(Arc::clone(&shared));
    let audit_retention_task = spawn_audit_retention_task(Arc::clone(&shared));

    // The roster replay is the authority barrier: every durable row is
    // published into each in-memory admission before the WAN socket binds.
    let (runtimes, router, rendezvous_runtime) = build_runtimes_with_control(Arc::clone(&shared));
    let listener = replay_roster_then_bind(
        &store,
        &rendezvous_runtime,
        &startup_tombstones,
        shared.profile.listen_addr.as_deref(),
    )
    .await?;
    // Report every knob running off-default. A relaxed knob is otherwise
    // invisible: the daemon boots, works, and says nothing, so a drill-time
    // override outlives the drill. Logged at WARN because the interesting case
    // is not a typo but a stale intention, and a stale intention looks exactly
    // like a deliberate setting until something contradicts it.
    for setting in shared.profile.non_default_settings() {
        log::warn!("profile override in force: {setting}");
    }

    let router = Arc::new(router);
    if let Some(listener) = listener {
        log::info!(
            "fed listener on {}",
            listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_else(|_| "<unknown>".to_string())
        );
        tokio::spawn(run_listener(
            listener,
            Arc::clone(&keypair),
            shared.profile.peers.iter().map(|p| p.public_key).collect(),
            Arc::clone(&router),
            shutdown.clone(),
        ));
    }
    for runtime in runtimes {
        tokio::spawn(runtime.run());
    }
    let _rdv_task = spawn_control_client(
        Arc::clone(&shared),
        Arc::clone(&rendezvous_runtime),
        relay_requests,
    );
    let roster_poller = rendezvous_runtime.spawn_roster_poller();
    let assertion_grace_sweeper = rendezvous_runtime.spawn_assertion_grace_sweeper();
    let exposure_recovery = rendezvous_runtime.spawn_exposure_recovery();

    // Two ways this process ends: the daemon closes the registration
    // connection (normal supervision), or the catalog poller finds the daemon
    // wire-incompatible and cancels the shutdown token. In the second case the
    // poller publishes the incompatibility to every peer session first, so
    // peers close their WAN sessions with the incompatible-daemon bye code
    // rather than the generic shutdown code.
    let result = tokio::select! {
        served = serve_task => match served {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("serve loop: {e}")),
            Err(e) => Err(format!("serve task: {e}")),
        },
        () = shutdown.cancelled() => {
            Err("catalog hub requested process shutdown".to_string())
        }
    };
    shutdown.cancel();
    let _ = roster_poller.await;
    assertion_grace_sweeper.abort();
    let _ = assertion_grace_sweeper.await;
    let _ = exposure_recovery.await;
    let _ = catalog_hub_supervisor.await;
    let _ = audit_retention_task.await;
    result
}

/// Registration-connection handler: captures HELLO_ACK storage, serves the
/// local federation management operation, and answers health checks.
struct FedModuleHandler {
    state: Arc<FedModuleHandlerState>,
}

struct FedModuleHandlerState {
    storage_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<serde_json::Value>>>>,
    store: std::sync::Mutex<Option<Arc<FedStore>>>,
    health: Arc<HealthState>,
}

#[async_trait::async_trait]
impl ModuleHandler for FedModuleHandler {
    async fn handle(&self, _ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        let store = self
            .state
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(store) = store else {
            return HandlerOutcome::Error {
                code: "fed_not_ready".to_string(),
                message: "federation store is not ready yet".to_string(),
            };
        };
        handle_local_effect_status(&store, &body)
    }

    async fn on_hello_ack(&self, ack: &subc_protocol::ModuleHelloAckBody) {
        if let Some(tx) = self
            .state
            .storage_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(ack.storage.clone());
        }
    }

    async fn health(&self) -> subc_protocol::session::HealthReport {
        // Health is reported from per-peer tunnel state, classified three ways:
        // AVAILABLE (established | dormant), NEUTRAL (awaiting_dial), and DOWN
        // (dialing, closed:<reason>). Failing requires every peer non-available
        // AND at least one genuinely down; awaiting_dial is neutral because an
        // accept-only peer parks there forever by design waiting for the remote
        // to dial, and a Failing self-report risks a reap that drops the listener.
        let (all_down, some_down) = self.state.health.status();
        subc_protocol::session::HealthReport {
            status: if all_down {
                subc_protocol::session::HealthStatus::Failing
            } else if some_down {
                subc_protocol::session::HealthStatus::Degraded
            } else {
                subc_protocol::session::HealthStatus::Ok
            },
            detail: None,
            metrics: Some(self.state.health.snapshot()),
        }
    }
}

fn handle_local_effect_status(store: &FedStore, body: &[u8]) -> HandlerOutcome {
    let effect = match parse_local_effect_status_request(body) {
        Ok(effect) => effect,
        Err(message) => {
            return HandlerOutcome::Error {
                code: "fed_bad_request".to_string(),
                message,
            };
        }
    };

    let response = match store.send_log_get(&effect) {
        Ok(row) => local_effect_status_response(row, &effect.incarnation, store.incarnation()),
        Err(e) => {
            log::error!("fed.effect_status send-log lookup failed: {e}");
            return HandlerOutcome::Error {
                code: "fed_internal".to_string(),
                message: "send-log lookup failed".to_string(),
            };
        }
    };

    HandlerOutcome::Response(
        serde_json::to_vec(&response)
            .expect("fed.effect_status response serialization cannot fail"),
    )
}

/// Map the durable origin send-log state to the local management response.
///
/// A missing row proves non-execution ONLY when the queried effect belongs to
/// the store's CURRENT incarnation: the durable intent fsync would have landed
/// in this database, so its absence means the effect never left the machine
/// and `not_sent` safely licenses a caller retry. A miss under any OTHER
/// incarnation means the row died with a recreated store: the effect may have
/// executed remotely and the database that knew about it is gone, so nothing
/// will ever reconcile it. The answer is `ambiguous`, which licenses no retry
/// — answering `not_sent` there would let a retry run the mutation a second
/// time (fed-wire §8.8, local status op).
///
/// `body_compacted` is a durable classification, not a property of the body:
/// recorded terminal bodies may be absent before compaction.
fn local_effect_status_response(
    row: Option<SendLogRow>,
    requested_incarnation: &str,
    current_incarnation: &str,
) -> serde_json::Value {
    match row {
        None => {
            if requested_incarnation == current_incarnation {
                serde_json::json!({ "status": "not_sent" })
            } else {
                serde_json::json!({ "status": "ambiguous" })
            }
        }
        Some(row) => match row.state.as_str() {
            "intent" | "sent" => serde_json::json!({ "status": "unknown" }),
            "recorded" => {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "status".into(),
                    serde_json::Value::String("recorded".into()),
                );
                // This must come from the stored column, never from outcome_body
                // absence: an uncompacted recorded row may legitimately have no body.
                obj.insert(
                    "body_compacted".into(),
                    serde_json::Value::Bool(row.body_compacted),
                );
                if let Some(kind) = row.outcome_kind {
                    obj.insert("outcome_kind".into(), serde_json::Value::String(kind));
                }
                // The local management response remains bounded even if the
                // serving ledger retained a large terminal body.
                if let Some(body) = row.outcome_body {
                    if body.len() <= LOCAL_STATUS_BODY_CAP {
                        let outcome = serde_json::from_slice(&body).unwrap_or_else(|_| {
                            serde_json::Value::String(String::from_utf8_lossy(&body).into_owned())
                        });
                        obj.insert("outcome".into(), outcome);
                    }
                }
                serde_json::Value::Object(obj)
            }
            "not_sent" | "ambiguous" => serde_json::json!({ "status": row.state }),
            _ => serde_json::json!({ "status": "unknown" }),
        },
    }
}

fn parse_local_effect_status_request(body: &[u8]) -> Result<EffectRef, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("request body must be JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "request body must be an object".to_string())?;
    let method = obj
        .get("method")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "request body must carry a string 'method'".to_string())?;
    if method != "fed.effect_status" {
        return Err(format!("unknown management method '{method}'"));
    }
    let params = obj
        .get("params")
        .and_then(|value| value.as_object())
        .ok_or_else(|| "request body must carry an object 'params'".to_string())?;
    let incarnation = params
        .get("incarnation")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "params.incarnation must be a non-empty string".to_string())?;
    let seq = params
        .get("seq")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| "params.seq must be a non-negative integer".to_string())?;
    Ok(EffectRef {
        incarnation: incarnation.to_string(),
        seq,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use serde_json::json;

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-main-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-main-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn authority_reconstruction_precedes_runtime_construction_and_admission() {
        let source = include_str!("main.rs");
        let reconstruct = ["AuthorityDomains::", "reconstruct(&store)"].concat();
        let reconstruct = source.find(&reconstruct).unwrap();
        let shared = source.find("let shared = Arc::new(Shared {").unwrap();
        let catalog = source.find("seed_catalog_hub(&shared)").unwrap();
        let runtimes = source
            .find("build_runtimes_with_control(Arc::clone(&shared))")
            .unwrap();
        assert!(reconstruct < shared && shared < catalog && catalog < runtimes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listener_is_not_bound_until_startup_tombstone_replay_completes() {
        let root = temp_dir("replay-before-listen");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let key = DeviceKeypair::generate().unwrap().public();
        let record = LocalTombstoneRecord {
            x25519_pubkey_hex: key.to_hex(),
            enrollment_id: "startup-replay".to_string(),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("1").unwrap(),
        };
        let reservation = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *STARTUP_REPLAY_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        let replay = tokio::spawn({
            let store = Arc::clone(&store);
            let record = record.clone();
            async move {
                replay_tombstones_then_bind(&store, &[record], Some(&address.to_string())).await
            }
        });
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();

        let pre_replay_connect = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            tokio::net::TcpStream::connect(address),
        )
        .await;
        assert!(
            !matches!(pre_replay_connect, Ok(Ok(_))),
            "the WAN socket must remain unbound while replay is blocked"
        );
        release_tx.send(()).unwrap();

        let listener = replay.await.unwrap().unwrap().unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);
        assert!(store.rdv_is_tombstoned(key).unwrap());
        drop(listener);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn request(effect: &EffectRef) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "method": "fed.effect_status",
            "params": {
                "incarnation": effect.incarnation,
                "seq": effect.seq,
            }
        }))
        .unwrap()
    }

    fn response_value(outcome: HandlerOutcome) -> serde_json::Value {
        match outcome {
            HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            other => panic!("unexpected handler outcome: {other:?}"),
        }
    }

    #[test]
    fn local_effect_status_reports_all_send_log_states() {
        let dir = temp_dir("local-effect-status");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let missing = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 99,
        };
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&missing))),
            json!({ "status": "not_sent" })
        );

        let unknown = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                "peer",
                "peer-incarnation",
                "peer-epoch",
                &unknown,
                "remote",
                "mutate",
            )
            .unwrap();
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&unknown))),
            json!({ "status": "unknown" })
        );

        let recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        store
            .send_log_intent(
                "peer",
                "peer-incarnation",
                "peer-epoch",
                &recorded,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle(&recorded, "response", br#"{"ok":true}"#)
            .unwrap();
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&recorded))),
            json!({
                "status": "recorded",
                "body_compacted": false,
                "outcome_kind": "response",
                "outcome": { "ok": true },
            })
        );

        let not_sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };
        store
            .send_log_intent(
                "peer",
                "peer-incarnation",
                "peer-epoch",
                &not_sent,
                "remote",
                "mutate",
            )
            .unwrap();
        store.send_log_settle_state(&not_sent, "not_sent").unwrap();
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&not_sent))),
            json!({ "status": "not_sent" })
        );

        let ambiguous = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 4,
        };
        store
            .send_log_intent(
                "peer",
                "peer-incarnation",
                "peer-epoch",
                &ambiguous,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle_state(&ambiguous, "ambiguous")
            .unwrap();
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&ambiguous))),
            json!({ "status": "ambiguous" })
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn local_effect_status_reads_compaction_from_the_durable_marker() {
        let recorded_without_a_body = |body_compacted| SendLogRow {
            incarnation: "origin-incarnation".to_string(),
            seq: 7,
            peer_fp: "peer".to_string(),
            peer_incarnation: Some("peer-incarnation".to_string()),
            peer_ledger_epoch: Some("peer-epoch".to_string()),
            state: "recorded".to_string(),
            module: "remote".to_string(),
            name: "mutate".to_string(),
            mutating: true,
            outcome_kind: Some("response".to_string()),
            outcome_body: None,
            created_ms: 1,
            settled_ms: Some(2),
            body_compacted,
            body_digest: Some(vec![0; 32]),
        };

        // The row is present, so the incarnation pair cannot change the
        // classification; keep them consistent with the row anyway.
        let requested_incarnation = "origin-incarnation";
        assert_eq!(
            local_effect_status_response(
                Some(recorded_without_a_body(false)),
                requested_incarnation,
                requested_incarnation
            ),
            json!({
                "status": "recorded",
                "body_compacted": false,
                "outcome_kind": "response",
            }),
            "a NULL body alone must not synthesize not_sent or compaction"
        );
        assert_eq!(
            local_effect_status_response(
                Some(recorded_without_a_body(true)),
                requested_incarnation,
                requested_incarnation
            ),
            json!({
                "status": "recorded",
                "body_compacted": true,
                "outcome_kind": "response",
            }),
            "a durable compacted marker keeps the recorded classification"
        );
    }

    #[test]
    fn local_effect_status_omits_large_recorded_bodies() {
        let dir = temp_dir("local-effect-status-large");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                "peer",
                "peer-incarnation",
                "peer-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle(&effect, "response", &vec![b'x'; LOCAL_STATUS_BODY_CAP + 1])
            .unwrap();
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&effect))),
            json!({
                "status": "recorded",
                "body_compacted": false,
                "outcome_kind": "response",
            })
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The double-execution guard (fed-wire §8.8 local status op): an effect
    /// written under incarnation A whose row is gone because the store was
    /// RECREATED (incarnation B) must NOT be answered `not_sent`. The old
    /// database took the only record of whether the effect executed remotely,
    /// so the miss proves nothing and a retry-licensing answer could run the
    /// mutation a second time. The honest answer is `ambiguous`.
    #[test]
    fn local_effect_status_miss_after_store_recreation_is_ambiguous_not_not_sent() {
        let dir = temp_dir("local-effect-status-recreated");
        let desc = descriptor(&dir);

        // Incarnation A: the durable intent row lands in the original store.
        let effect = {
            let store = FedStore::open(&desc).unwrap();
            let effect = EffectRef {
                incarnation: store.incarnation().to_string(),
                seq: 1,
            };
            store
                .send_log_intent(
                    "peer",
                    "peer-incarnation",
                    "peer-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            effect
        }; // dropping the store releases its database lease so the directory can be recreated

        // Store loss: recreate under the same descriptor. The new store mints
        // a fresh incarnation and the send-log row died with the old database.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&desc).unwrap();
        assert_ne!(
            store.incarnation(),
            effect.incarnation,
            "recreating the store must mint a new incarnation"
        );

        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&effect))),
            json!({ "status": "ambiguous" }),
            "a miss under a lost incarnation proves nothing: the effect may \
             have executed remotely, so the answer must not license a retry"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The legitimate retry path must survive the guard above: a miss whose
    /// incarnation MATCHES the store's current one means the intent fsync
    /// would have landed in this database, so non-execution is proven and
    /// `not_sent` remains the answer. A fix that answers `ambiguous` for every
    /// miss destroys this property.
    #[test]
    fn local_effect_status_miss_within_current_incarnation_stays_not_sent() {
        let dir = temp_dir("local-effect-status-current-miss");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let missing = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 99,
        };
        assert_eq!(
            response_value(handle_local_effect_status(&store, &request(&missing))),
            json!({ "status": "not_sent" }),
            "a same-incarnation miss proves the intent never fsynced: \
             non-execution is certain and a caller retry is safe"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The miss split above must not disturb the row-present classifications:
    /// `intent`/`sent` remain settlement-pending (`unknown`) and recorded rows
    /// keep their full payload including the compaction fields.
    #[test]
    fn local_effect_status_row_mappings_are_unchanged() {
        let incarnation = "origin-incarnation";
        let row = |state: &str| SendLogRow {
            incarnation: incarnation.to_string(),
            seq: 7,
            peer_fp: "peer".to_string(),
            peer_incarnation: Some("peer-incarnation".to_string()),
            peer_ledger_epoch: Some("peer-epoch".to_string()),
            state: state.to_string(),
            module: "remote".to_string(),
            name: "mutate".to_string(),
            mutating: true,
            outcome_kind: None,
            outcome_body: None,
            created_ms: 1,
            settled_ms: None,
            body_compacted: false,
            body_digest: None,
        };

        for state in ["intent", "sent"] {
            assert_eq!(
                local_effect_status_response(Some(row(state)), incarnation, incarnation),
                json!({ "status": "unknown" }),
                "a {state} row is still settlement-pending"
            );
        }

        let mut recorded = row("recorded");
        recorded.outcome_kind = Some("response".to_string());
        recorded.outcome_body = Some(br#"{"ok":true}"#.to_vec());
        recorded.settled_ms = Some(2);
        assert_eq!(
            local_effect_status_response(Some(recorded), incarnation, incarnation),
            json!({
                "status": "recorded",
                "body_compacted": false,
                "outcome_kind": "response",
                "outcome": { "ok": true },
            }),
            "a recorded row still serves its full payload with compaction fields"
        );
    }
}
