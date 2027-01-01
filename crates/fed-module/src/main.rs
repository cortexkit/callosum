//! The InterSUBC federation module binary (`ck-callosum`).
//!
//! One binary, two roles by argv:
//! - Serve mode (`--subc <connection-file>`, how subc supervises it): registers
//!   under the id the daemon supplies in `SUBC_MODULE_ID` (falling back to
//!   [`MODULE_ID`]), opens the managed store from HELLO_ACK, and runs the WAN
//!   endpoint and peer runtimes with daemon-managed settings.
//! - CLI mode (any invocation without `--subc`): the operator CLI in
//!   [`fed_module::cli`], reached directly as `ck-callosum <cmd>` or transparently
//!   through the `ck callosum <cmd>` umbrella dispatch.

#![forbid(unsafe_code)]

use fed_module::pair_join;
use fed_module::rdv_pending::SavedRequest;
use fed_module::secret_ops;

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fed_core::frame::EffectRef;
use fed_core::identity::DeviceKeypair;
use fed_core::rdv::LocalTombstoneRecord;
use fed_module::blocking::run_blocking;
use fed_module::devices_watch;
use fed_module::fleet_carrier;
use fed_module::forwarder::{LEDGERED_IN_FLIGHT_GAUGE, PEER_KEYS_READ_OPERATION};
use fed_module::management_watch::blocking_management_read;
use fed_module::peer_keys::{self, local_peer_keys_read};
#[cfg(test)]
use fed_module::peer_keys::{handle_local_peer_keys_read, peer_keys_response, PEER_KEYS_LOOKUP};
use fed_module::presence::PresenceRegistry;
use fed_module::rdv_control::{
    bind_startup_listener, spawn_control_client, spawn_local_candidate_advertiser, LocalNetwork,
    StartupListener,
};
use fed_module::rdv_relay::relay_control_channel;
#[cfg(test)]
use fed_module::runtime::PeerKeys;
use fed_module::runtime::{
    build_runtimes_with_control, new_catalog_watch, run_managed_listener, seed_catalog_hub,
    spawn_audit_retention_task, spawn_catalog_hub, spawn_share_maintenance, AuthorityDomains,
    HealthState, RendezvousHealth, RendezvousRuntime, Shared,
};
use fed_module::runtime::{computer_add, device_access};
use fed_module::runtime::{hub_leave, hub_move};
use fed_module::store::{FedStore, SendLogRow, STORE_SCHEMA_VERSION};
use fed_module::subc::{CatalogClient, ConsumerDispatchShared};
use fed_module::{
    cli, computer_pairing, paired_devices_read, remote_providers, ACCOUNT_PIN_READ_OPERATION,
    ACCOUNT_READ_OPERATION, DEVICES_READ_OPERATION, DEVICES_WATCH_OPERATION, HUB_READ_OPERATION,
    HUB_SET_OPERATION, HUB_WATCH_OPERATION, IDENTITY_READ_OPERATION, LEAF_BRIDGE_OPEN_OPERATION,
    PAIRED_DEVICES_READ_OPERATION, PAIRED_DEVICES_WATCH_OPERATION, PAIRING_CANCEL_OPERATION,
    PAIRING_CANDIDATES_READ_OPERATION, PAIRING_CANDIDATES_WATCH_OPERATION,
    PAIRING_COMPUTER_CONFIRM_OPERATION, PAIRING_COMPUTER_OPEN_OPERATION,
    PAIRING_COMPUTER_WATCH_OPERATION, PAIRING_QR_CANCEL_OPERATION, PAIRING_QR_CONFIRM_OPERATION,
    PAIRING_QR_OPEN_OPERATION, PAIRING_QR_WATCH_OPERATION, PEER_KEYS_WATCH_OPERATION,
    PUSH_DEVICE_READ_OPERATION, PUSH_SUBMIT_OPERATION, PUSH_TARGETS_READ_OPERATION,
    REMOTE_PROVIDERS_READ_OPERATION, REMOTE_PROVIDERS_WATCH_OPERATION, RENAME_OPERATION,
    REPLACEMENT_KEEP_OPERATION, REPLACEMENT_READ_OPERATION, REPLACEMENT_WATCH_OPERATION,
    SHARED_PERMISSIONS_USE_OPERATION, SHARING_SET_OPERATION, START_ANEW_OPERATION,
    UNPAIR_OPERATION,
};
use fed_module::{device_approvals, devices_read, replacement, trust_management};
use fed_module::{
    REMOTE_PAIRING_CANCEL_OPERATION, REMOTE_PAIRING_CANDIDATES_READ_OPERATION,
    REMOTE_PAIRING_CONFIRM_OPERATION, REMOTE_PAIRING_OPEN_OPERATION,
    REMOTE_PAIRING_PERMISSION_SET_OPERATION, REMOTE_PAIRING_WATCH_OPERATION,
    VAULT_HOLD_CLEAR_OPERATION,
};
use fed_runtime::{computer_read, computer_update, removal_other, restore_status};
mod approval_service;
mod computer_add_surface;
mod local_service;
mod management_request_pools;
mod push_submit;
mod push_targets;
mod recovery_guard_routes;
mod removal_other_surface;
mod settings_health;
mod start_anew;
use reqwest::{Client, StatusCode, Url};
use serde_json::Value;
use subc_client_rs::{
    serve_with_handle, ConnectionEnd, HandlerOutcome, ModuleHandler, PresenceReviewRequest,
    RequestCtx,
};
use subc_protocol::manifest::{
    build_provenance_from_source, BuildGitShaAbsenceReason, BuildGitShaSource, Concurrency,
    GitTreeState, ManagementOperation, ManagementOperationKind, ModuleManifest, ProviderRole,
    SelfSignalDeclaration, SelfSignalEffect, SelfSignalKind, SignalAnchor, TrustTier,
};
use subc_protocol::session::{
    AnyDevicePresenceRequest, PresenceReply, PresenceRequest, PresenceReviewOutcome,
    ANY_DEVICE_PRESENCE_CAPABILITY, PRESENCE_REQUEST_CAPABILITY,
    PRESENCE_REQUEST_REVIEW_CAPABILITY,
};
use subc_protocol::MachineId;
use tokio_util::sync::CancellationToken;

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
const PUSH_DEVICE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const PUSH_DEVICE_REPLY_LIMIT: usize = 64 * 1024;

async fn replay_tombstones_then_bind(
    store: &Arc<FedStore>,
    tombstones: &[LocalTombstoneRecord],
    listen_addr: Option<&str>,
    health: &Arc<HealthState>,
) -> Result<StartupListener, String> {
    for record in tombstones {
        #[cfg(test)]
        tests::run_startup_replay_hook();
        store.rdv_append_tombstone(record).map_err(|error| {
            format!(
                "startup tombstone replay for {} failed: {error}",
                record.x25519_pubkey_hex
            )
        })?;
    }

    bind_startup_listener(listen_addr, health).await
}

async fn replay_roster_then_bind(
    store: &Arc<FedStore>,
    runtime: &Arc<RendezvousRuntime>,
    tombstones: &[LocalTombstoneRecord],
    listen_addr: Option<&str>,
    health: &Arc<HealthState>,
) -> Result<StartupListener, String> {
    let entries = store
        .roster_entries()
        .map_err(|error| format!("startup roster replay failed: {error}"))?;
    for (pubkey, entry) in entries {
        runtime.publish_roster_entry_startup(pubkey, entry);
    }
    for record in tombstones {
        runtime.publish_local_tombstone_startup(record);
    }
    replay_tombstones_then_bind(store, tombstones, listen_addr, health).await
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("doctor")) {
        return fed_module::doctor::run(&args.collect::<Vec<_>>());
    }

    // This one binary plays both roles by argv. subc supervises it with
    // `--subc <connection-file>` (serve mode); any other invocation is the
    // operator CLI (`ck-callosum <cmd>` directly, or transparently via the `ck callosum`
    // umbrella dispatch). `--subc` is exclusively the supervision flag — no CLI
    // subcommand accepts it and subc always passes it — so its presence is a
    // safe serve-vs-CLI discriminator.
    if is_probe("--causes") {
        let json = fed_core::causes::CAUSES
            .to_list_with_phrases(fed_core::phrases::PHRASES)
            .to_json();
        return print_probe(Ok(json));
    }
    if is_probe("--manifest") {
        return print_probe(manifest_probe_output().map(|json| format!("{json}\n")));
    }
    if parse_subc_arg().is_none() {
        return cli::run_from_env();
    }

    // Our own connections bring their provider along. This is for `async-nats`,
    // which connects to the message bus on this computer: if the bus ever asks
    // for TLS, it uses the default of the process, and without one it panics,
    // because two providers are compiled in.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Serve mode only. The CLI installs no logger at all: its stdout and
    // stderr are the operator's output, and a logger there would interleave
    // log lines with command results.
    let _log_handle = init_serve_logging();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime build");
    let (registration_teardown, connection_end) = RegistrationTeardown::new();
    match runtime.block_on(run_module(
        Arc::clone(&registration_teardown),
        connection_end,
    )) {
        Ok(Stop::Closed(end)) => {
            finish_registration_teardown(_log_handle, &registration_teardown);
            runtime.shutdown_timeout(BLOCKING_WORK_AT_EXIT);
            match end {
                ConnectionEnd::Goodbye | ConnectionEnd::Closed => ExitCode::SUCCESS,
                _ => ExitCode::FAILURE,
            }
        }
        Ok(Stop::Signalled) => {
            // The teardown has run and been logged. End the runtime and the
            // logger so everything is flushed, then die of SIGTERM the way
            // the process would have without a handler. The supervisor reads
            // a clean exit as a deliberate stop and does not respawn; a
            // signal death it treats as a crash and restarts. Exiting 0 here
            // turned an operator's `kill -TERM` into a module left stopped.
            runtime.shutdown_timeout(BLOCKING_WORK_AT_EXIT);
            drop(_log_handle);
            die_of_sigterm()
        }
        Err(e) => {
            eprintln!("ck-callosum: {e}");
            runtime.shutdown_timeout(BLOCKING_WORK_AT_EXIT);
            ExitCode::FAILURE
        }
    }
}

/// How long the process still waits for blocking work after the teardown. Dropping the runtime
/// instead waits for it without a limit, and one call that hangs, such as a name lookup, then
/// keeps the process alive until the supervisor kills it.
const BLOCKING_WORK_AT_EXIT: Duration = Duration::from_secs(5);

fn finish_registration_teardown(
    log_handle: Option<cortexkit_log::Handle>,
    registration_teardown: &RegistrationTeardown,
) {
    // The fleet logger writes synchronously. Release its handle only after
    // teardown has logged completion, before the SDK hook can exit the process.
    // SIGTERM and error exits never release that hook.
    drop(log_handle);
    registration_teardown.finished.cancel();
}

/// How serve mode ended without an error.
enum Stop {
    /// Only a GOODBYE is an orderly stop on the daemon's side.
    Closed(ConnectionEnd),
    /// SIGTERM arrived. The caller must end the process by that signal.
    Signalled,
}

/// End the process as if SIGTERM had been delivered with no handler, so the
/// parent observes a signal death rather than an exit status.
#[cfg(unix)]
fn die_of_sigterm() -> ExitCode {
    // Restores the default disposition and re-raises; for SIGTERM that
    // terminates the process, so this returns only if raising failed.
    let _ = signal_hook::low_level::emulate_default_handler(signal_hook::consts::SIGTERM);
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn die_of_sigterm() -> ExitCode {
    ExitCode::FAILURE
}

/// Installs the fleet logger for serve mode and returns its handle, which the
/// caller keeps alive for the life of the process.
///
/// The module's own call sites log through `tracing` with an explicit
/// component target (`runtime`, `rdv-control`, ...), which the fleet logger
/// renders as `callosum.<component>` and `CK_LOG` filters on. Dependencies
/// such as mdns-sd still log through the `log` facade; without the
/// `LogTracer` bridge those records would reach no subscriber and be dropped
/// silently. Bridged records arrive with the placeholder target `log` (the
/// original crate path is only a field on the event), so they render as
/// `callosum.log`: still rooted at the module id and filterable, but not
/// attributable to a component, which is the most a bridge can offer.
///
/// The level comes from `CK_LOG`, which the supervising daemon injects at
/// spawn together with `SUBC_MODULE_ID`; there is no module-local default.
///
/// A failure here degrades logging, never serving: the reason goes to stderr
/// (which the daemon captures) and the module carries on.
fn init_serve_logging() -> Option<cortexkit_log::Handle> {
    if let Err(error) = tracing_log::LogTracer::init() {
        eprintln!("ck-callosum: dependency log records will be dropped: {error}");
    }
    // Without `SUBC_MODULE_ID` the module still runs, under its fallback id
    // `MODULE_ID` (see `run_module`), so logging follows that same id and the
    // segments land beside the same store rather than being switched off.
    // No daemon is injecting `CK_LOG` or the retention knobs in that case, so
    // the crate's defaults are the right ones.
    let initialized = match cortexkit_log::init_from_env() {
        Err(cortexkit_log::InitError::ModuleIdNotInEnvironment) => {
            cortexkit_log::init(cortexkit_log::Config::for_module(MODULE_ID))
        }
        other => other,
    };
    match initialized {
        Ok(handle) => Some(handle),
        Err(error) => {
            eprintln!("ck-callosum: fleet logging unavailable, running without it: {error}");
            None
        }
    }
}

// Keep the manifest and the SDK request classifier on the same watch list.
const MANAGEMENT_WATCHES: &[&str] = &[
    HUB_WATCH_OPERATION,
    fleet_carrier::KEYBOOK_WATCH,
    fleet_carrier::STATUS_WATCH,
    PAIRING_QR_WATCH_OPERATION,
    DEVICES_WATCH_OPERATION,
    PAIRING_CANDIDATES_WATCH_OPERATION,
    device_approvals::WATCH,
    device_access::WATCH,
    restore_status::WATCH,
    computer_read::WATCH,
    PAIRED_DEVICES_WATCH_OPERATION,
    PEER_KEYS_WATCH_OPERATION,
    REMOTE_PROVIDERS_WATCH_OPERATION,
    PAIRING_COMPUTER_WATCH_OPERATION,
    computer_add::WATCH,
    fed_module::remote_pairing_batch::BATCH_WATCH,
    fed_module::remote_pairing_batch::OFFER_WATCH,
    REPLACEMENT_WATCH_OPERATION,
];

/// The manifest this daemon registers under. Trust tier and bindings are
/// optional on the wire and the daemon reads neither today, so each is present
/// or absent by whether it is TRUE of this module, and a test pins each
/// direction because the compiler no longer does.
///
/// `trust_tier` is declared: this module is first-party.
///
/// `hosts_third_party_code` is declared `false`, which the daemon requires
/// before it marks a spawn first-party. Connected Devices runs only its own
/// code. The two fixed system tools it reads on macOS (`/sbin/ifconfig` and
/// `/sbin/route`, see `child_command`) run by absolute path with its
/// daemon credential removed, so they hold none of its authority. The command
/// line, which isn't the module, starts the service's own `ck` the same way.
///
/// `bindings` is NOT declared. The store lives at
/// `$XDG_DATA_HOME/cortexkit/callosum/store.db` -- one per MACHINE, holding
/// the peer roster, the exactly-once ledger, and the audit chain for every
/// project on the box -- and `StorageScope` has a single variant, `Project`,
/// which is false here. This manifest carried that false scope for two months
/// (nothing read it, so nothing failed); a declaration that can only be false
/// is left absent rather than fenced.
fn local_manifest(module_id: &str) -> ModuleManifest {
    local_manifest_with_removal(module_id, removal_other_surface::enabled_in_build())
}

fn local_manifest_with_removal(module_id: &str, removal_enabled: bool) -> ModuleManifest {
    // Neither bind handler reads a route project; request-level scope stays in
    // the forwarded body. Declare that the daemon can omit bind projects.
    // The one self-signal is `Busy`, anchored to the `ledgered_in_flight` health
    // gauge: while a peer's mutating call is between ledger admission and its
    // recorded outcome, the daemon's drain (restart, reload, disable, or its
    // own shutdown) waits for that outcome instead of stopping the module
    // mid-call and leaving the call to reconciliation. Waiting is worth it
    // even when the peer's session has gone meanwhile: the outcome is in the
    // ledger, and the peer's `effect_status` query reads it from there.
    let self_signals = vec![SelfSignalDeclaration {
        name: "ledgered_dispatch".to_string(),
        kind: SelfSignalKind::Busy,
        effect: SelfSignalEffect::Observe,
        anchored_to: SignalAnchor::HealthGauges {
            gauges: vec![LEDGERED_IN_FLIGHT_GAUGE.to_string()],
        },
        cadence: None,
        domain: None,
        note: None,
    }];
    let revision = env!("CK_CALLOSUM_BUILD_GIT_SHA");
    let build_git_sha_source = match env!("CK_CALLOSUM_BUILD_TREE_STATE") {
        "clean" => BuildGitShaSource::Git {
            revision,
            tree_state: GitTreeState::Clean,
        },
        "dirty" => BuildGitShaSource::Git {
            revision,
            tree_state: GitTreeState::Dirty,
        },
        // The commit was read but no git binary could say whether the tree
        // matched it, so the sha is withheld. `NeverDerived` would be false
        // (it was derived); the open reason enum exists for exactly this, and
        // consumers preserve a reason they do not know rather than refusing.
        "unknown" => BuildGitShaSource::NeverDerived,
        "no_git_dir" => BuildGitShaSource::NoGitDir,
        state => panic!("crates/fed-module/build.rs emitted unknown tree state {state:?}"),
    };
    let store_schema_version = STORE_SCHEMA_VERSION.to_string();
    let mut provenance = build_provenance_from_source(
        build_git_sha_source,
        Some(env!("CK_CALLOSUM_BUILD_LOCK_DIGEST")),
        Some(&store_schema_version),
    )
    .expect("crates/fed-module/build.rs emitted invalid manifest provenance");
    if env!("CK_CALLOSUM_BUILD_TREE_STATE") == "unknown" {
        provenance.build_git_sha_absence_reason = Some(
            BuildGitShaAbsenceReason::ForwardCompatibleUnknown("tree_state_unknown".to_string()),
        );
    }

    let mut provided_capabilities = vec![
        subc_protocol::scope::BIND_NO_PROJECT_CAPABILITY.to_string(),
        subc_protocol::peer::PEER_BUILD_CAPABILITY.into(),
        "scope-on-behalf-of/v1".into(),
        "flow-scopes/v1".into(),
        "flow-identity-scopes/v1".into(),
        "agent-run-scopes/v1".into(),
        subc_protocol::scope::SCOPE_WORKDIR_CAPABILITY.into(),
        // Means only "Connected Devices is installed". Other modules' settings
        // name it in `x-ck-requires` (the vault's login sharing does), so apps
        // can say a setting has no effect without it. Never rename it.
        "connected-devices/v1".into(),
        "doctor/v1".into(),
        computer_read::CAPABILITY.into(),
        computer_update::CAPABILITY.into(),
        // Fleet records that a device signed together are delivered. Approvals
        // offers one check for a whole card only if everyone on the way does this.
        "signature-list/v1".into(),
        // Alerts sealed as version 3 are accepted. The sender uses version 3
        // only if this is announced.
        "push-seal/v3".into(),
        // Fleet denies and their lifts are signed, delivered and published.
        "fleet-deny/v1".into(),
        // `callosum.fleet_resync` takes a `request` name, and the
        // `fleet.records_caught_up` that answers it carries the same one. A
        // guard sends the name only if this is announced.
        "fleet-resync-request/v1".into(),
        subc_protocol::peer::CALLER_ATTESTATION_CAPABILITY.into(),
        // `callosum.fleet_computers_read` is served.
        "fleet-computers-read/v1".into(),
        // Guards may read and watch the status of records they issued.
        "fleet-record-status-guards/v1".into(),
        fed_module::hub::HUB_SET_AFTER_PAIRING_CAPABILITY.into(),
        hub_move::CAPABILITY.into(),
        // The bus uses this capability to request the saved hub ID when resuming an
        // unfinished cancellation, even when new cancellations are disabled.
        hub_leave::CAPABILITY.into(),
        PRESENCE_REQUEST_CAPABILITY.into(),
        ANY_DEVICE_PRESENCE_CAPABILITY.into(),
        // Whether this computer was replaced can be read and watched locally,
        // and a direct caller can keep this computer as a new one.
        "replacement/v1".into(),
    ];
    if fed_module::presence::REVIEWS_ADVERTISED {
        provided_capabilities.push(PRESENCE_REQUEST_REVIEW_CAPABILITY.into());
    }
    if fed_module::presence::PRESENCE_WORDS_SERVED {
        provided_capabilities
            .push(subc_protocol::session::PRESENCE_REQUEST_WORDS_CAPABILITY.into());
    }
    if fed_module::presence::PRESENCE_RESULTS_SERVED {
        provided_capabilities.push(subc_protocol::session::PRESENCE_RESULT_CAPABILITY.into());
    }
    if fed_module::remote_pairing_batch::LOCAL_APP_ENABLED || removal_enabled {
        provided_capabilities.push(subc_protocol::peer::OPERATOR_APP_CAPABILITY.into());
    }
    if removal_enabled {
        provided_capabilities.push(removal_other_surface::CAPABILITY.into());
    }
    provided_capabilities.push("account-move-asked/v1".into());
    provided_capabilities.push(computer_add::CAPABILITY.into());
    provided_capabilities.push(computer_add::QUIET_WATCH.into());
    let mut manifest = ModuleManifest::builder(module_id.to_string(), env!("CARGO_PKG_VERSION").to_string())
        .ready(false)
        .display_name(Some("Connected Devices".to_owned()))
        .expect("the Connected Devices display name is valid")
        .module_name(Some("Callosum".to_owned()))
        .expect("the Callosum module name is valid")
        .icon("monitor-smartphone")
        .expect("the Connected Devices icon name is valid")
        .trust_tier(Some(TrustTier::FirstParty))
        .hosts_third_party_code(false)
        .capabilities(Some(subc_protocol::manifest::CapabilityDeclarations {
            provides: provided_capabilities,
            requires: Vec::new(),
            must_never_reach: Vec::new(),
        }))
        .provenance(Some(provenance))
        .self_signals(Some(self_signals))
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
    .provides(vec![ProviderRole::ManagementSurface {
            operations: vec![
                ManagementOperation {
                    name: SHARING_SET_OPERATION.to_string(),
                    description: Some("Sets a named sharing switch for one paired device after operator approval; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::trust_management::SET_CLASS.into(),
                    description: Some("Set a missing roster class with operator approval; direct caller only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::trust_management::SET_PROFILE.into(),
                    description: Some("Assign a permission group; widening a paired device's access requires operator approval.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::trust_management::SET_FUTURE_PROFILE.into(),
                    description: Some("Set the group for future remote pairings; widening access requires operator approval.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::trust_management::EXPOSE_EDIT.into(),
                    description: Some("Edit a permission group's exposure; widening access for paired or future devices requires operator approval.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: device_access::READ.into(),
                    description: Some("Read a paired phone or app's operation access.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: device_access::WATCH.into(),
                    description: Some("Watch a paired phone or app's operation access.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: device_access::PREVIEW.into(),
                    description: Some("Preview related operation changes and whether they ask for approval.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: device_access::SAVE.into(),
                    description: Some("Save a paired phone or app's operation access; widening it requires operator approval.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: device_access::RESET.into(),
                    description: Some("Restore default operation access; widening it requires operator approval.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: "fed.effect_status".to_string(),
                    description: Some("Returns whether a specific mutating call was executed, so a caller can decide whether retrying is safe.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: IDENTITY_READ_OPERATION.to_string(),
                    description: Some("Returns this device's public federation identity (public keys and fingerprint); exposes no secret material.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::computers_read::OPERATION.into(),
                    description: Some("Reads machine ids, fingerprints and display names of this computer and its paired computers.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::DEVICE_NAMES_OPERATION.into(),
                    description: Some("Reads display names and classes of paired devices for given fingerprints; reserved:cingulate only, local only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                fleet_operation(fleet_carrier::KEYBOOK_READ, "Read the local fleet record key book.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::KEYBOOK_WATCH, "Watch the local fleet record key book.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::REPORT, "Queue the issuing guard's answer for a fleet record.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::REVOKE_SIGN, "Queue the issuing guard's local fleet revoke.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::DENY_SIGN, "Queue the issuing guard's local fleet deny.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::RESYNC, "Request full fleet record redelivery to the caller.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::STATUS, "Read fleet record status.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::STATUS_WATCH, "Watch fleet record status.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::RECOVERY_STATUS, "Read a shared permissions recovery incident.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::RECOVERY_HOLD, "Register a shared permissions recovery hold.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::RECOVERY_START, "Register a shared permissions recovery start.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::RECOVERY_PREVIEW, "Read the local recovery override preview.", ManagementOperationKind::Query),
                fleet_operation(fleet_carrier::RECOVERY_OVERRIDE, "Request a local recovery override.", ManagementOperationKind::Mutate),
                fleet_operation(fleet_carrier::COMPUTERS_READ, "Read which shared settings the CortexKit service of each computer in the account can read.", ManagementOperationKind::Query),
                ManagementOperation {
                    name: ACCOUNT_READ_OPERATION.to_string(),
                    description: Some("Returns the CortexKit account id in this device's local rendezvous credential; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::ACCOUNT_DEVICES_READ_OPERATION.into(),
                    description: Some("Reads the current account's signed device list; direct caller only, local only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: ACCOUNT_PIN_READ_OPERATION.to_string(),
                    description: Some("Reads this computer's enrollment pins; reserved:ckbus only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: HUB_READ_OPERATION.to_string(),
                    description: Some("Reads the chosen hub and TLS pin; reserved:ckbus only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: HUB_WATCH_OPERATION.to_string(),
                    description: Some("Watches the chosen hub and TLS pin; reserved:ckbus only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: LEAF_BRIDGE_OPEN_OPERATION.to_string(),
                    description: Some("Opens a leaf bridge to the hub computer and returns a one-use loopback port; reserved:ckbus only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: HUB_SET_OPERATION.to_string(),
                    description: Some("Chooses or clears the hub with direct operator confirmation.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: hub_move::READ.into(),
                    description: Some("Reads the recorded main computer and the reference that a change of it needs; direct caller only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: hub_move::MOVE.into(),
                    description: Some("Changes the main computer with operator confirmation while Fonso moves are held back; direct caller only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: hub_leave::LEAVE.into(),
                    description: Some("Cancels an unfinished join and restores this computer's own hub with operator confirmation; direct caller only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PEER_KEYS_READ_OPERATION.to_string(),
                    description: Some("Returns each paired peer this device will name or seal to right now, with the machine id bound at pairing and the peer's public key record; local only, never served to a remote peer.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PEER_KEYS_WATCH_OPERATION.to_string(),
                    description: Some("Watches the caller's peer key snapshot; local only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PUSH_SUBMIT_OPERATION.to_string(),
                    description: Some("Sends an already-sealed push through rendezvous; local only.".to_string()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PUSH_DEVICE_READ_OPERATION.to_string(),
                    description: Some("Queries push-device state for a target public key through rendezvous access, exposing that device's state without changing federation state.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PUSH_TARGETS_READ_OPERATION.to_string(),
                    description: Some("Returns verified roster phones and their fresh hosted push state to prefrontal; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRED_DEVICES_READ_OPERATION.to_string(),
                    description: Some("Returns admitted peer fingerprints and pairing identities to claustrum; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRED_DEVICES_WATCH_OPERATION.to_string(),
                    description: Some("Watches paired identities and module-owned sharing switches for claustrum; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: REMOTE_PROVIDERS_READ_OPERATION.to_string(),
                    description: Some("Returns verified computers and their registered re-exports to prefrontal and the Spending Tracker; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: REMOTE_PROVIDERS_WATCH_OPERATION.to_string(),
                    description: Some("Watches remote provider inventory changes for prefrontal; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: secret_ops::ENROLL.to_string(),
                    description: Some("Enrolls this computer using ephemeral human sign-in proof; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: secret_ops::LOGIN.to_string(),
                    description: Some("Imports a device token and account public pin into the daemon; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RENAME_OPERATION.to_string(),
                    description: Some("Renames this computer in the device registry; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: secret_ops::SELF_REMOVAL_PREVIEW.to_string(),
                    description: Some("Checks whether removing this computer needs a last-approver warning; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: secret_ops::REMOVE.to_string(),
                    description: Some("Removes the confirmed device using daemon-owned keys; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: secret_ops::REMOVAL_CANCEL.to_string(),
                    description: Some("Cancels a pending removal after checking the code and confirming the operator.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: secret_ops::WITHDRAW.to_string(),
                    description: Some("Withdraws this computer from a pending enrollment; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::MATERIAL.to_string(),
                    description: Some("Stages and returns this computer's public join material for ck account; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::PROOFS.to_string(),
                    description: Some("Proves possession of this computer's keys for a computer join challenge; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::ADOPT.to_string(),
                    description: Some("Takes custody of this computer's half of a registered computer join; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::ENROLL.to_string(),
                    description: Some("Enrolls only Connected Devices with a sign-in that ck account hands over; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::STATUS.to_string(),
                    description: Some("Checks this computer's join and collects its credential once approved; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::COPY.to_string(),
                    description: Some("Reads the optional device-copy header for this computer's account join; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: pair_join::CANCEL.to_string(),
                    description: Some("Stops this computer's join and discards its staged key; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::ACCEPT_NEW_KEY.to_string(),
                    description: Some("Accepts the account's new signing key on this signed-out computer after operator approval; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::START.to_string(),
                    description: Some("Starts adding this computer by code; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::CODE.to_string(),
                    description: Some("Returns this computer's one-use code; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::MESSAGE.to_string(),
                    description: Some("Takes the first answer to this computer's code; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::APPROVAL.to_string(),
                    description: Some("Stores the decision to add this computer; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::ACCEPT.to_string(),
                    description: Some("Accepts the decision on this computer; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::new_computer_join::STOP.to_string(),
                    description: Some("Ends this computer's one-use code; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: pair_join::join_leave::LEAVE.to_string(),
                    description: Some("Takes this computer out of its account or ends its pending approval; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: device_approvals::READ.to_string(),
                    description: Some("Reads pending enrollment and removal approvals from the cloud; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: device_approvals::WATCH.to_string(),
                    description: Some("Watches pending enrollment and removal approvals with a shared cloud refresher; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: device_approvals::ANSWER.to_string(),
                    description: Some("Answers a device approval; approving a request or cancelling a removal requires operator confirmation.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: DEVICES_READ_OPERATION.to_string(),
                    description: Some("Returns paired devices and local connectivity to the direct operator; local only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: DEVICES_WATCH_OPERATION.to_string(),
                    description: Some("Watches paired devices and local connectivity: the devices_read reply at once, then a fresh one when device status changes; direct operator only.".to_string()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRING_QR_OPEN_OPERATION.to_string(),
                    description: Some("Opens a local phone pairing window and returns its QR payload; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_QR_WATCH_OPERATION.to_string(),
                    description: Some("Watches a local QR pairing window without disclosing confirmation words; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRING_QR_CONFIRM_OPERATION.to_string(),
                    description: Some("Confirms a pending QR pairing after operator approval and word verification; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_QR_CANCEL_OPERATION.to_string(),
                    description: Some("Ends an active local QR pairing window without pairing or prompting; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_CANDIDATES_READ_OPERATION.to_string(),
                    description: Some("Lists the account's other computers and whether each is available, paired or unavailable here; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRING_CANDIDATES_WATCH_OPERATION.to_string(),
                    description: Some("Watches the account's computer pairing candidates; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: UNPAIR_OPERATION.to_string(),
                    description: Some("Removes a paired device from the profile and retires its roster row; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: START_ANEW_OPERATION.to_string(),
                    description: Some("Starts this computer over if its identity is missing, after verifying it's you; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: REPLACEMENT_READ_OPERATION.to_string(),
                    description: Some("Reads whether this computer was replaced by another computer of its account; any local caller, local only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: REPLACEMENT_WATCH_OPERATION.to_string(),
                    description: Some("Watches whether this computer was replaced, with the state at once and then at each change; any local caller, local only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: REPLACEMENT_KEEP_OPERATION.to_string(),
                    description: Some("Keeps this computer as a new one after a replacement, after operator confirmation; direct caller only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SHARED_PERMISSIONS_USE_OPERATION.into(),
                    description: Some("Uses shared permissions on this computer without waiting for the others, after operator confirmation; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_COMPUTER_OPEN_OPERATION.to_string(),
                    description: Some("Opens a computer pairing window for one available account computer; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_COMPUTER_WATCH_OPERATION.to_string(),
                    description: Some("Watches a computer pairing window until it ends; direct operator only.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: PAIRING_COMPUTER_CONFIRM_OPERATION.to_string(),
                    description: Some("Answers whether the two computers show the same pairing code, after operator confirmation; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PAIRING_CANCEL_OPERATION.to_string(),
                    description: Some("Cancels a QR or computer pairing window; direct operator only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::APPROVAL_KEY_CONFIRM_OPERATION.into(),
                    description: Some("Confirms this desktop's approval key for a paired computer; trusted desktop only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_runtime::COMPANION_AUTHORIZE_OPERATION.into(),
                    description: Some("Asks the account to enroll this computer's Alfonso without another confirmation; trusted desktop only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::local_approval_key::REGISTER.into(),
                    description: Some("Registers the trusted desktop's approval key on this computer after operator confirmation.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::local_approval_key::STATUS.into(),
                    description: Some("Reads the trusted desktop's local approval-key status.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::local_approval_key::STANDING.into(),
                    description: Some("Reads whether the service counts the trusted desktop's local approval key.".into()),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: fed_module::local_approval_key::REMOVE.into(),
                    description: Some("Removes the trusted desktop's local approval key.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::vault_approval_key::REGISTER.into(),
                    description: Some("Registers this computer's approval key that the vault keeps; vault only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::vault_approval_key::REMOVE.into(),
                    description: Some("Removes this computer's approval key that the vault kept; vault only.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::tap_key::LOCAL_REGISTER.into(),
                    description: Some("Registers the trusted desktop's second key, which signs without asking; its approval key signs for it.".into()),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: fed_module::tap_key::LOCAL_STATUS.into(),
                    description: Some("Reads the status of the trusted desktop's second key.".into()),
                    kind: ManagementOperationKind::Query,
                },
            ].into_iter().chain(fed_module::remote_pairing::OPERATIONS.iter().chain(fed_module::remote_pairing_batch::OPERATIONS).map(|&(name, description, mutate)| ManagementOperation {
                name: name.into(), description: Some(description.into()),
                kind: if mutate { ManagementOperationKind::Mutate } else { ManagementOperationKind::Query },
            })).chain(restore_status::operations()).chain(computer_read::operations()).chain(computer_update::operations()).chain(removal_other_surface::operations()).chain(computer_add_surface::operations()).collect(),
            config_schema: serde_json::json!({ "type": "object" }),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
    }])
    // `consumes` is descriptive: the daemon reads it nowhere. It names
    // claustrum because callosum reads this machine's public key record from
    // claustrum's management surface. That dependency is deliberately not a
    // `capabilities.requires` entry: a required capability with no provider
    // holds the module not-ready, and a vault that is down must cost callosum
    // only its key record, never federation.
    .consumes(vec![
        subc_protocol::manifest::ConsumerRole::ToolClient { of: vec![] },
        subc_protocol::manifest::ConsumerRole::ServiceClient {
            of: fed_core::profile::CONSUMED_SERVICES.iter().map(|name| (*name).to_string()).collect(),
        },
    ])
    .build();
    // The person must be asked about an introduced computer also where only
    // Alfonso may allow dangerous actions: another computer raised the
    // question, not a program here. It isn't a routine operation, so the
    // service never answers it by itself.
    manifest.confirm_operations = Some(vec![
        fed_module::remote_pair_runtime::introduce::ASK_OPERATION.into(),
        SHARED_PERMISSIONS_USE_OPERATION.into(),
        REPLACEMENT_KEEP_OPERATION.into(),
        START_ANEW_OPERATION.into(),
    ]);
    manifest.provider_declarations = Some(
        serde_json::from_value(serde_json::json!({
            "callosum": restore_status::declaration(),
            "claustrum": {"v": 1, "grants": [{
                "audience": fed_runtime::computer_link::AUDIENCE,
                "operation": "account_token",
            }]},
        }))
        .expect("provider declarations are valid"),
    );
    for &watch in MANAGEMENT_WATCHES {
        manifest.operation_delivery.insert(
            watch.into(),
            subc_protocol::manifest::OperationDelivery::Watch,
        );
    }
    manifest
}

fn fleet_operation(
    name: &str,
    description: &str,
    kind: ManagementOperationKind,
) -> ManagementOperation {
    ManagementOperation {
        name: name.into(),
        description: Some(description.into()),
        kind,
    }
}

/// The supervised module: HELLO under the daemon-supplied id, then run
/// federation.
/// Record the machine id the daemon sent on HELLO_ACK in the store, so a
/// backup of the store carries the id of the machine its trust belongs to and
/// a trust export taken from that backup elsewhere still names it.
///
/// An absent id (a daemon that predates it, or a malformed value the client
/// library dropped) leaves the recorded id untouched: it says nothing about
/// the machine, so it neither clears the column nor stands in for a value.
fn record_daemon_machine_id(
    store: &FedStore,
    machine_id: Option<&MachineId>,
) -> Result<(), String> {
    let Some(machine_id) = machine_id else {
        return Ok(());
    };
    store
        .record_machine_id(machine_id)
        .map(|_changed| ())
        .map_err(|e| format!("record machine id {machine_id}: {e}"))
}

#[cfg(test)]
static BOOT_STORE_OPEN_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);

/// The stage of a start whose store SQLite calls damaged. It stays until the
/// next start, and the health answer is `failing` as long as it does.
const STORE_DAMAGED: (&str, &str) = (
    "store_damaged",
    "The database of Connected Devices is damaged, so this computer and your paired devices \
     can't reach each other. Follow the steps at \
     docs.cortexkit.io/callosum/#repair-a-damaged-store.",
);

/// Why the store didn't open.
#[derive(Debug)]
enum BootStoreError {
    /// SQLite calls the file damaged, so another start wouldn't help.
    Damaged(String),
    Other(String),
}

/// Open the managed store, then record the daemon's machine id in it and
/// write the engram backup catalog beside it.
///
/// Blocking: the open runs every pending schema migration, and both writes
/// touch the disk. Boot reaches it through [`open_boot_store_off_worker`].
fn open_boot_store(
    descriptor: &cortexkit_store_types::StorageDescriptor,
    machine_id: Option<&MachineId>,
    lease: Option<cortexkit_store::StoreLease>,
) -> Result<FedStore, BootStoreError> {
    #[cfg(test)]
    if let Some(hook) = BOOT_STORE_OPEN_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        hook();
    }
    let store = FedStore::open_for_serving_with_lease(descriptor, lease).map_err(|error| {
        let message = format!("store open: {error}");
        if error.is_damaged() {
            BootStoreError::Damaged(message)
        } else {
            BootStoreError::Other(message)
        }
    })?;
    // A failed write of the machine id is logged, not fatal: the id is a name,
    // and failing to record it must not take federation down. The cost is
    // weaker protection for this one store: it exports no `machine_id`, so a
    // later import of it skips the machine comparison, exactly as for a store
    // served by a daemon that predates the id.
    if let Err(error) = record_daemon_machine_id(&store, machine_id) {
        tracing::warn!(target: "callosum", %error,
            "could not record this computer's machine id; continuing without it");
    }
    // The backup catalog only tells engram what to copy, so failing to write
    // it is logged rather than fatal: federation keeps running unbacked.
    if let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend {
        let store_dir = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        match fed_module::store::ensure_engram_catalog(store_dir) {
            Ok(true) => {
                tracing::info!(target: "callosum", path = %store_dir.display(),
                    "wrote the backup catalog for Engram")
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(target: "callosum", path = %store_dir.display(), %error,
                    "could not write the backup catalog for Engram")
            }
        }
    }
    Ok(store)
}

/// [`open_boot_store`] on the blocking pool, so the async worker that runs
/// boot stays free for other tasks while migrations and file writes run.
async fn open_boot_store_off_worker(
    descriptor: cortexkit_store_types::StorageDescriptor,
    machine_id: Option<MachineId>,
    lease: Option<cortexkit_store::StoreLease>,
) -> Result<Arc<FedStore>, BootStoreError> {
    run_blocking("boot store setup", move || {
        open_boot_store(&descriptor, machine_id.as_ref(), lease)
    })
    .await
    .map_err(|error| BootStoreError::Other(format!("store open task failed: {error}")))?
    .map(Arc::new)
}

#[cfg(test)]
#[path = "boot_store_tests.rs"]
mod boot_store_tests;
#[cfg(test)]
#[path = "identity_startup_tests.rs"]
mod identity_startup_tests;

async fn run_module(
    registration_teardown: Arc<RegistrationTeardown>,
    mut connection_end: tokio::sync::oneshot::Receiver<ConnectionEnd>,
) -> Result<Stop, String> {
    // Read the supervisor's launch nonce before anything else in serve mode.
    // When the daemon passes it over a pipe, the descriptor stays inheritable
    // until this first read, so a child spawned earlier would inherit it. The
    // SDK caches the value; its HELLO and route opens reuse it. A read error is
    // left for the SDK's HELLO to report, where it ends registration by name.
    let _ = subc_client_rs::launch_nonce();
    let connection_file = parse_subc_arg().ok_or("missing --subc <connection-file>")?;
    let module_id = std::env::var("SUBC_MODULE_ID")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| MODULE_ID.to_string());
    let developer_flags = fed_module::settings::DeveloperFlags::from_env()?;
    let managed_settings = Arc::new(ModuleSettings {
        module_id: module_id.clone(),
        user_file: fed_module::settings::user_file()?,
        flags: developer_flags,
        active: fed_module::settings::ActiveSettings::new(developer_flags),
    });

    // Register the federation control surface on this module's own id. Remote
    // tools still appear as separately registered fed:* providers.
    let removal_enabled = removal_other_surface::enabled_in_build();
    let manifest = local_manifest_with_removal(&module_id, removal_enabled);

    // Register: the storage descriptor arrives on HELLO_ACK.
    let health = Arc::new(HealthState::default());
    health.set_identity_waiting();
    let (storage_tx, storage_rx) = tokio::sync::oneshot::channel();
    let handler_state = Arc::new(FedModuleHandlerState {
        settings: Some(Arc::clone(&managed_settings)),
        start_anew: Default::default(),
        startup_stage: std::sync::Mutex::new(Some((
            "settings",
            "Waiting for Connected Devices settings",
        ))),
        consent_served: fed_module::config_consent::CONSENT_V1_SERVED,
        config_consent: std::sync::OnceLock::new(),
        early_consent: Default::default(),
        presence: std::sync::OnceLock::new(),
        storage_tx: std::sync::Mutex::new(Some(storage_tx)),
        store: std::sync::Mutex::new(None),
        push_device_reader: std::sync::Mutex::new(None),
        account_source: std::sync::Mutex::new(None),
        push_callers: recovery_guard_routes::ManagementCallers::default(),
        restore_peer_routes: Default::default(),
        restore_service: Default::default(),
        computer_service: Default::default(),
        computer_update_service: Default::default(),
        batch_app_routes: Default::default(),
        candidate_updates: std::sync::OnceLock::new(),
        device_keypair: std::sync::Mutex::new(None),
        peer_keys: std::sync::Mutex::new(None),
        fleet_carrier: std::sync::OnceLock::new(),
        service_reads: Default::default(),
        registrations: Default::default(),
        approver_offers: Default::default(),
        listen_addr: std::sync::OnceLock::new(),
        pairing_qr: std::sync::OnceLock::new(),
        device_approvals: std::sync::OnceLock::new(),
        removal_other: Default::default(),
        computer_add: Default::default(),
        secret_commands: std::sync::OnceLock::new(),
        local_pairing: std::sync::OnceLock::new(),
        cpair: std::sync::OnceLock::new(),
        module_handle: std::sync::OnceLock::new(),
        registration_teardown,
        health: Arc::clone(&health),
    });
    let handler = FedModuleHandler {
        state: Arc::clone(&handler_state),
    };
    let (handle, serve_future) = serve_with_handle(&connection_file, manifest, handler)
        .await
        .map_err(|e| format!("module registration failed: {e}"))?;
    let _ = handler_state.module_handle.set(handle.clone());
    let service = Arc::new(local_service::LocalService(handle.clone()));
    let _ = handler_state.restore_service.set(service.clone());
    let _ = handler_state.computer_service.set(service.clone());
    let _ = handler_state.computer_update_service.set(service.clone());
    let serve_task = tokio::spawn(serve_future);

    if let Err(end) = managed_settings.ready_at_start(&mut connection_end).await? {
        return Ok(Stop::Closed(end));
    }
    handler_state.set_startup_stage(Some(("store", "Opening the Connected Devices store")));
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
    let lease_descriptor = descriptor.clone();
    let (lease, db, marker) =
        run_blocking("take store lease before checking for recovery", move || {
            let lease = cortexkit_store::acquire_store_lease(&lease_descriptor)
                .map_err(|error| format!("store open: {error}"))?;
            let cortexkit_store_types::StorageBackend::Sqlite { path } = &lease_descriptor.backend
            else {
                return Err("SQLite storage required".to_owned());
            };
            let db = std::path::Path::new(path);
            let dir = db
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let dir = std::path::absolute(dir)
                .map_err(|error| format!("resolve store folder: {error}"))?;
            let db = dir.join(db.file_name().ok_or("the store has no file name")?);
            let marker = start_anew::Marker::read(&dir);
            Ok::<_, String>((lease, db, marker))
        })
        .await
        .map_err(|error| error.to_string())??;
    let mut dispatch = None;
    let lease = match marker {
        Err(error) => {
            handler_state.start_anew.stop(
                db.parent().expect("store path has a folder"),
                None,
                &error,
            );
            return Ok(Stop::Closed(
                connection_end.await.unwrap_or(ConnectionEnd::Closed),
            ));
        }
        Ok(Some(marker)) => {
            handler_state.set_startup_stage(Some(("start_anew", "Starting as a new computer")));
            let consumer = ConsumerDispatchShared::connect(&connection_file)
                .await
                .map_err(|error| format!("consumer connect: {error}"))?;
            let vault = consumer
                .secret_vault()
                .ok_or("module consumer unavailable")?;
            let lease = Arc::new(lease);
            tokio::select! {
                result = start_anew::finish_marked(db.clone(), marker, Arc::clone(&lease), vault, &handler_state.start_anew, &health, &handle) => result?,
                end = &mut connection_end => return Ok(Stop::Closed(end.unwrap_or(ConnectionEnd::Closed))),
            }
            dispatch = Some(consumer);
            Arc::try_unwrap(lease).map_err(|_| "store recovery still holds the lease")?
        }
        Ok(None) => lease,
    };
    handler_state.set_startup_stage(Some(("store", "Opening the Connected Devices store")));
    // The store open runs every pending migration, and the two writes after
    // it touch the disk, so all three run on the blocking pool rather than
    // holding an async worker for their duration.
    let store = match open_boot_store_off_worker(
        descriptor.clone(),
        handle.machine_id().cloned(),
        Some(lease),
    )
    .await
    {
        Ok(store) => store,
        // Stay registered, so that setup and the other modules go on and the health answer says
        // what to do. The file stays untouched. Any other failure ends the start: a store of a
        // newer version or a failed migration must make an update go back.
        Err(BootStoreError::Damaged(error)) => {
            tracing::error!(target: "callosum", %error,
                    "the store is damaged; waiting without serving any device");
            handler_state.set_startup_stage(Some(STORE_DAMAGED));
            // The CortexKit service tells callers of a module that isn't ready to try again, so a
            // command would wait for minutes. Ready, this module refuses each call itself.
            if let Err(error) = handle.set_ready(true).await {
                tracing::warn!(target: "callosum", %error, "could not publish the refusal of calls");
            }
            return Ok(Stop::Closed(
                connection_end.await.unwrap_or(ConnectionEnd::Closed),
            ));
        }
        Err(BootStoreError::Other(error)) => return Err(error),
    };
    store.install_safety_levels(Arc::new(fed_module::kept_yes::DaemonSafetyLevels {
        handle: handle.clone(),
        connection_file: connection_file.clone(),
    }));
    *handler_state
        .store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&store));

    // With the vault serving secrets this path is never opened. It only names
    // the sealing keys, as the file-backed store used in tests does.
    let device_key_path = store.data_dir().join("device-key.json");
    // Registration must precede consumer calls: the SDK authenticates them with
    // its registration claim. Only health is available while identity waits.
    let dispatch = match dispatch {
        Some(dispatch) => dispatch,
        None => ConsumerDispatchShared::connect(&connection_file)
            .await
            .map_err(|e| format!("consumer connect: {e}"))?,
    };
    let vault = dispatch
        .secret_vault()
        .ok_or("module consumer unavailable")?;
    handler_state.set_startup_stage(Some((
        "identity",
        "Waiting for the vault to load this computer's identity",
    )));
    let gate = &handler_state.start_anew;
    let target = Arc::new(start_anew::Target::from_store(
        db,
        Arc::clone(&store),
        Arc::clone(&vault),
    ));
    let secrets = tokio::select! {
        result = fed_module::secret_source::wait_for_identity_observed(
            device_key_path.clone(), store.clone(), Arc::clone(&vault), health.clone(),
            &gate.turn, || gate.restart_pending(), |waiting| gate.publish(&handle, waiting.then(|| Arc::clone(&target))),
        ) => result?,
        end = &mut connection_end => return Ok(Stop::Closed(end.unwrap_or(ConnectionEnd::Closed))),
    };
    handler_state.set_startup_stage(Some((
        "device_configuration",
        "Loading saved device configuration",
    )));
    let keypair = secrets.keypair();
    // The clients of the account service put these facts into a header of each
    // request, so they have to be there before the first one is built.
    let copy_facts = handle
        .daemon_supports(subc_control::machine::CAPABILITY)
        .then(|| fed_module::replacement::DeviceCopyFacts {
            system_id_hash: handle.system().map(str::to_owned),
            counts_since_ms: handle.counts_since_ms(),
        });
    let policy = {
        let store = Arc::clone(&store);
        let secrets = Arc::clone(&secrets);
        run_blocking("load device configuration", move || {
            if let Some(facts) = copy_facts {
                secrets.install_device_copy_facts(facts)?;
            }
            store.device_configuration()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?
    };
    *handler_state
        .device_keypair
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&keypair));
    if let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend {
        let _ = handler_state
            .local_pairing
            .set(computer_pairing::LocalPairing::from_store(
                PathBuf::from(path),
                Arc::clone(&store),
                keypair.public(),
            ));
    }
    if let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend {
        let (db, store, own) = (PathBuf::from(path), Arc::clone(&store), keypair.public());
        match run_blocking("keep the own hub", move || {
            start_anew::keep_own_hub(&db, &store, own)
        })
        .await
        {
            Ok(Ok(true)) => {
                tracing::info!(target: "callosum", "this computer is its own hub again, as before it started anew");
            }
            Ok(Ok(false)) => {}
            Ok(Err(error)) => {
                tracing::warn!(target: "callosum", %error, "could not check whether this computer was its own hub before it started anew");
            }
            Err(error) => {
                tracing::warn!(target: "callosum", %error, "could not check whether this computer was its own hub before it started anew");
            }
        }
    }
    let roster_store = Arc::clone(&store);
    let roster_class = Arc::new(move |key| {
        roster_store
            .roster_entry(key)
            .ok()
            .flatten()
            .and_then(|entry| entry.device_class)
            .map(fed_module::roster::DeviceClass::exposure_class)
            .unwrap_or_default()
    });
    let mut profile = policy.policy(keypair.public(), |key| roster_class(key))?;
    let settings = managed_settings.active.startup_snapshot();
    profile.listen_addr = settings.restart.listen_addr;
    profile.mdns_advertise = settings.restart.mdns_advertise;
    profile.wan_port_mapping = settings.live.wan_port_mapping;
    profile.audit_retention_ms = settings.live.audit_retention_ms;
    profile.audit_max_rows = settings.live.audit_max_rows;
    if !settings.links.quantum_safe_link {
        tracing::warn!(target: "callosum", "quantum-safe connections are switched off in the settings of Connected Devices");
    }
    profile.rendezvous = Some(fed_core::profile::RendezvousConfig {
        control_url: settings.restart.control_url,
        relay_base_url: settings.restart.relay_url,
        allow_insecure_relay: developer_flags.insecure_relay,
        allow_insecure_enrollment: developer_flags.insecure_enrollment,
    });
    let saved_request = secrets.boot_request()?;
    let request_unreadable = saved_request == SavedRequest::Unreadable;
    if request_unreadable {
        tracing::error!(target: "callosum", "the saved request to join an account can't be read; the account connection stays off until ck callosum join cancel clears it");
    }
    health.set_saved_request_unreadable(request_unreadable);
    health.set_rendezvous(if saved_request == SavedRequest::Waiting {
        RendezvousHealth::WaitingForApproval
    } else if profile.rendezvous.is_some() {
        RendezvousHealth::Unreachable
    } else {
        RendezvousHealth::Disabled
    });
    health.set_rendezvous_credential_error(
        profile.rendezvous.is_some() && !saved_request.holds_account() && secrets.token().is_err(),
    );
    let renewal = profile.rendezvous.as_ref().map(|config| {
        Arc::new(fed_module::rdv_renew::production(
            Arc::clone(&secrets),
            &config.control_url,
        ))
    });
    if let Some(renewal) = &renewal {
        health.attach_renewal_health(renewal);
    }
    if let (Some(config), Some(renewal)) = (profile.rendezvous.as_ref(), renewal.as_ref()) {
        let state = Arc::downgrade(&handler_state);
        let _ = handler_state.device_approvals.set(
            device_approvals::Cloud::new(
                Arc::clone(&secrets),
                config.control_url.clone(),
                Arc::clone(renewal),
            )
            .with_removal_view_observer(move |view| {
                if let Some(coordinator) = state
                    .upgrade()
                    .and_then(|state| state.removal_other.get().cloned())
                {
                    coordinator.observe_removal_view(view);
                }
            }),
        );
    }
    if let (Some(config), Some(renewal)) = (profile.rendezvous.as_ref(), renewal.as_ref()) {
        if let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend {
            let connection_state = Arc::downgrade(&handler_state);
            let context = secret_ops::Context::new(
                Arc::clone(&secrets),
                device_key_path.clone(),
                &config.control_url,
                config.allow_insecure_enrollment,
                PathBuf::from(path),
                Arc::clone(renewal),
            )?
            .with_modules(Arc::clone(&dispatch) as Arc<dyn fed_module::subc::LocalManagementCall>)
            .with_new_computer_connections(move |key| {
                connection_state.upgrade().is_some_and(|state| {
                    state
                        .peer_keys
                        .lock()
                        .ok()
                        .and_then(|runtime| runtime.clone())
                        .is_some_and(|runtime| runtime.peer_connection(key).connected)
                })
            })
            .with_signing_keys(
                handler_state
                    .module_handle
                    .get()
                    .cloned()
                    .and_then(|service| {
                        fed_module::signing_keys::production(service, &config.control_url)
                    }),
            );
            let _ = handler_state.secret_commands.set(Arc::new(context));
        }
    }
    let push_device_reader = profile
        .rendezvous
        .as_ref()
        .map(|config| {
            PushDeviceReader::from_rendezvous(config, Arc::clone(&secrets), renewal.clone())
        })
        .transpose()?;
    *handler_state
        .account_source
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        profile.rendezvous.as_ref().map(|_| Arc::clone(&secrets));
    *handler_state
        .push_device_reader
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = push_device_reader;
    let startup_tombstones = match profile.rendezvous.as_ref() {
        Some(_) => secrets.boot_tombstones()?,
        None => Vec::new(),
    };
    let shutdown = CancellationToken::new();
    let startup_secrets = secrets.clone();
    run_blocking("QR credential selection", move || {
        startup_secrets.select_startup_pairing_credential()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    // Retire attempts whose connections went away with the previous daemon
    // before the listener can start a new ceremony.
    let pairing_store = store.clone();
    run_blocking("pairing window recovery", move || {
        pairing_store.recover_pairing_windows(fed_core::time::now_ms())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("pairing restart recovery: {e}"))?;
    // Devices that a trust import or an older copy of the store brought back
    // stay refused until a signed account registry snapshot lists them or they
    // are paired again; load them before any peer can dial or be accepted. A
    // computer that is definitely not signed in to an account gets no such
    // snapshot and no account removals, so its restored devices are released
    // here instead. A sign-in that cannot be read (the vault did not answer)
    // keeps them held.
    let restore_store = store.clone();
    let presence = if profile.rendezvous.is_none() {
        fed_module::store::AccountPresence::NotSignedIn
    } else {
        match secrets.sign_in_recorded() {
            Ok(true) => fed_module::store::AccountPresence::SignedIn,
            Ok(false) => fed_module::store::AccountPresence::NotSignedIn,
            Err(_) => fed_module::store::AccountPresence::Unknown,
        }
    };
    let restore_unconfirmed = run_blocking("restored device hold", move || {
        restore_store.trust_restore_release_when_not_signed_in(presence)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("read restored devices awaiting the account registry: {e}"))?;
    if !restore_unconfirmed.is_empty() {
        tracing::warn!(target: "callosum", count = restore_unconfirmed.len(),
            "devices that came back with a trust backup or an older copy of the store stay refused until the account's registry lists them or they are paired again");
    }
    let roster = fed_module::roster::RosterAuthority::new();
    roster.set_restore_unconfirmed(restore_unconfirmed);
    let copy_store = store.clone();
    if run_blocking("copy hold", move || copy_store.copy_not_told())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("read whether the account told the copy of this computer: {e}"))?
    {
        roster.set_held_for_copy(true);
        tracing::warn!(target: "callosum",
            "a copy of this computer took its place; no device can connect here before the account has let this computer in again; run ck account login --pair");
    }
    let (relay_control, relay_requests) = relay_control_channel();
    let relay_control = if profile.rendezvous.is_some() {
        Some(relay_control)
    } else {
        None
    };
    let authority_domains = AuthorityDomains::reconstruct(&store);
    let probe_watch = fed_module::reachability::ProbeWatch::default();
    let shared = Arc::new(Shared {
        settings: Some(managed_settings.active.subscribe()),
        remote_pairing: Default::default(),
        secrets: std::sync::OnceLock::from(Arc::clone(&secrets)),
        local_pairing: handler_state.local_pairing.clone(),
        keypair: Arc::clone(&keypair),
        catalog: CatalogClient::new(&connection_file).with_recovery_guards(Arc::clone(&store)),
        catalog_tx: new_catalog_watch(),
        active_peers: Default::default(),
        sharing: Default::default(),
        catalog_hub_wake: Default::default(),
        dispatch,
        connection_file: connection_file.clone(),
        own_module_id: module_id,
        store: Arc::clone(&store),
        roster,
        transient_tombstones: Arc::default(),
        local_membership: fed_module::roster::LocalMembershipAuthority::new(),
        authority_domains,
        profile,
        relay_control,
        health: Arc::clone(&health),
        probe_watch: probe_watch.clone(),
        shutdown: shutdown.clone(),
        catalog_credit_pool: fed_module::runtime::new_catalog_credit_pool(),
        catalog_parse_permits: fed_module::runtime::new_catalog_parse_permits(),
        startup_buffer_budget: fed_module::runtime::new_startup_buffer_budget(),
        leaf_bridges: Default::default(),
    });
    let account_client = shared.profile.rendezvous.as_ref().and_then(|config| {
        cortexkit_fed_client::approvals::removal_other::RemovalClient::new(config).ok()
    });
    if let (Some(renewal), Some(client)) = (renewal.as_ref(), account_client.as_ref()) {
        removal_other_surface::install(
            &handler_state,
            &shared,
            secrets.clone(),
            client.clone(),
            renewal.clone(),
            vault,
            removal_enabled,
        );
    }
    // Health degrades while this store's audit rows go unrecorded.
    health.attach_audit_store(&store);

    handler_state.set_startup_stage(Some(("catalog", "Waiting for the local module catalog")));
    if !shared
        .dispatch
        .initialize_target_pins(&shared.catalog)
        .await
    {
        let retry = Arc::clone(&shared);
        tokio::spawn(async move {
            tokio::select! {
                () = retry.shutdown.cancelled() => {},
                () = retry.dispatch.retry_target_pins(&retry.catalog) => {},
            }
        });
    }
    seed_catalog_hub(&shared).await?;
    handler_state.set_startup_stage(Some(("listener", "Starting device connections")));
    // Phones' consent-key operations are answered by callosum itself, from
    // its own store, on the peer dispatch path.
    let approvers = fed_runtime::approvers::Approvers::new(
        handle.clone(),
        Arc::clone(&store),
        keypair.public(),
        handler_state.registrations.subscribe(),
    );
    let offers = Arc::new(approval_service::Offers(Arc::clone(&approvers)));
    let _ = handler_state.approver_offers.set(offers.clone());
    shared.dispatch.install_consent_keys(Arc::new(
        fed_module::consent_key::ConsentKeys::new(Arc::clone(&store), keypair.public())
            .with_approvers(offers.clone()),
    ));
    let approver_report = tokio::spawn(approvers.run(
        Arc::new(fed_module::config_consent::ManagementService::new(
            shared.dispatch.clone(),
            fed_module::notice::AGENT_COORDINATION,
        )),
        shutdown.clone(),
    ));
    let consent_client: Arc<dyn fed_module::subc::LocalManagementCall> = shared.dispatch.clone();
    let approvals = Arc::new(fed_module::config_consent::ManagementService::cingulate(
        consent_client,
        CatalogClient::new(&connection_file),
    ));
    let config_consent = Arc::new(
        fed_module::config_consent::ConsentHandler::new(
            approvals.clone(),
            Arc::new(fed_module::config_consent::StoreDirectory::new(Arc::clone(
                &store,
            ))),
            keypair.public(),
        )
        .with_waiting(
            Arc::clone(&store),
            Arc::new(fed_module::config_consent::RegistrationLink::new(
                handle.clone(),
                Arc::clone(&health),
            )),
        ),
    );
    let _ = handler_state
        .config_consent
        .set(Arc::clone(&config_consent));
    let (consent_state, consent_shutdown) = (Arc::clone(&handler_state), shutdown.clone());
    tokio::spawn(async move {
        tokio::select! {
            () = consent_shutdown.cancelled() => {}
            () = config_consent.withdraw_unclaimed_cards(&consent_state.early_consent) => {}
        }
    });
    let catalog_hub_supervisor = spawn_catalog_hub(Arc::clone(&shared));
    let share_upkeep = spawn_share_maintenance(Arc::clone(&shared));
    // Name the daemon's advisory route-lifecycle pushes in the log. With no
    // receiver registered the SDK discards each one and records only a count,
    // which leaves a shutdown or reload announced in the log without saying
    // what was announced.
    shared.dispatch.spawn_control_push_logger();
    // This machine's own key record comes from the vault. The read runs in
    // the background and never blocks startup: the vault is optional, and
    // until a read succeeds the hello simply announces no record. It stops
    // on the shutdown token.
    let _own_key_record_refresh =
        fed_module::runtime::spawn_own_key_record_refresh(Arc::clone(&shared));
    let hub_pin_refresh = fed_module::runtime::spawn_hub_pin_refresh(Arc::clone(&shared));

    let audit_retention_task = spawn_audit_retention_task(Arc::clone(&shared));

    // The roster replay is the authority barrier: every durable row is
    // published into each in-memory admission before the WAN socket binds.
    let build_shared = Arc::clone(&shared);
    let (runtimes, router, rendezvous_runtime) = run_blocking("runtime construction", move || {
        let shared = build_shared;
        build_runtimes_with_control(Arc::clone(&shared))
    })
    .await
    .map_err(|error| format!("peer runtime construction failed: {error}"))?;
    tokio::spawn(fed_module::android_proof::serve(
        Arc::clone(&store),
        shutdown.clone(),
    ));
    if let Some(registry) = shared.dispatch.presence() {
        let _ = handler_state.presence.set(Arc::clone(registry));
    }
    // A listen address that cannot be opened leaves startup going with no
    // listener: `bound_listener` is then empty, so nothing announces the
    // address that some other program may hold.
    let StartupListener {
        listener,
        bound: bound_listener,
    } = replay_roster_then_bind(
        &store,
        &rendezvous_runtime,
        &startup_tombstones,
        shared.profile.listen_addr.as_deref(),
        &shared.health,
    )
    .await?;
    let hub_move_recovery = hub_move::spawn_hub_move_recovery(Arc::clone(&rendezvous_runtime));
    // Only now, with every pairing loaded: until then the local lists of devices
    // and the key book for guards answer that this module isn't ready. Earlier
    // they would name no device as paired, and a reader would take that for the
    // news that nobody is paired any more.
    *handler_state
        .peer_keys
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&rendezvous_runtime));
    if let Some(machine_id) = handle.machine_id() {
        let recovery_store = store.clone();
        let recovery_mode = run_blocking("permission recovery mode", move || {
            fleet_carrier::RecoveryMode::for_store(&recovery_store)
        })
        .await
        .unwrap_or(fleet_carrier::RecoveryMode::Reader);
        let carrier = fleet_carrier::FleetCarrier::connected(
            store.clone(),
            machine_id.as_str().into(),
            rendezvous_runtime.clone(),
            shared.catalog.fleet_guards(),
            shared.catalog.approvals_takes_taps(),
            shared.catalog.approvals_takes_own_apps(),
            handler_state.service_reads.subscribe(),
            shared.dispatch.clone(),
            shared.catalog.entorhinal_registration(),
            handle.clone(),
            approvals,
            recovery_mode,
        );
        let _ = handler_state.fleet_carrier.set(carrier.clone());
        tokio::spawn(carrier.run(shutdown.clone()));
    }
    rendezvous_runtime
        .initialize_federated_scopes(handle.clone())
        .await?;

    let router = Arc::new(router);
    router.remote_pairing().install_approvers(offers);
    let cpair = router.cpair();
    cpair.configure(fed_module::cpair_runtime::CpairConfig {
        keypair: Arc::clone(&keypair),
        relay_control: shared.relay_control.clone(),
        shutdown: shutdown.clone(),
    });
    let _ = handler_state.cpair.set(Arc::clone(&cpair));
    let _ = handler_state.computer_add.set(computer_add::Hub::start(
        Arc::clone(&rendezvous_runtime),
        secrets.clone(),
        shutdown.clone(),
    ));
    router
        .remote_pairing()
        .configure(fed_module::cpair_runtime::CpairConfig {
            keypair: Arc::clone(&keypair),
            relay_control: shared.relay_control.clone(),
            shutdown: shutdown.clone(),
        });
    router
        .remote_pairing()
        .configure_notices(shared.dispatch.clone());
    tokio::spawn(fed_module::notice::deliver_waiting(
        store.clone(),
        shared.dispatch.clone(),
        shared.catalog.agent_coordination(),
        shutdown.clone(),
    ));
    if shared.profile.rendezvous.is_some() {
        // Other computers can connect before the account's device list arrives.
        store.management_signals.account_online.clear();
    }
    let serving_drain = Arc::clone(shared.health.serving_drain());
    router
        .remote_pairing()
        .start_introductions(shared.dispatch.clone(), move || {
            let serving_drain = Arc::clone(&serving_drain);
            Box::pin(async move { serving_drain.draining().await })
        });
    // Connections are accepted only once a device is paired or a QR pairing
    // window is open; until then the address is held, and nobody is asked
    // whether Callosum may use the local network.
    let local_network = LocalNetwork::watch(&shared, bound_listener).await;
    if let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend {
        // Also without a listener: a phone can pair through the account.
        let _ = handler_state
            .pairing_qr
            .set(fed_module::pairing_qr::PairingQr::from_store(
                PathBuf::from(path),
                Arc::clone(&store),
                listener.clone(),
                Arc::clone(&shared.health),
            ));
    }
    let listener_task = if let Some(listener) = listener {
        listener.listen_if_needed(&local_network);
        // Report the socket's address, not the profile's: port zero asks the OS
        // to choose a port, which is only known after the bind.
        let listen_addr = listener.local_addr();
        let _ = handler_state.listen_addr.set(listen_addr);
        let network = local_network.clone();
        let keypair = Arc::clone(&keypair);
        let router = Arc::clone(&router);
        let accept_shutdown = shutdown.clone();
        let health = Arc::clone(&shared.health);
        Some(spawn_wan_listener(
            async move {
                let Some(listener) = listener.opened(network, &accept_shutdown).await else {
                    return;
                };
                run_managed_listener(
                    listener,
                    keypair,
                    router,
                    probe_watch,
                    accept_shutdown,
                    health,
                )
                .await;
            },
            shutdown.clone(),
        ))
    } else {
        None
    };
    let wakes = fed_module::wake::watch_for_sleep();
    let (candidate_updates, advertiser_task) =
        spawn_local_candidate_advertiser(Arc::clone(&shared), local_network, wakes.clone()).await;
    let _ = handler_state
        .candidate_updates
        .set(candidate_updates.clone());
    for runtime in runtimes {
        rendezvous_runtime.spawn_peer_runtime(runtime);
    }
    let rdv_task = renewal.and_then(|renewal| {
        spawn_control_client(
            Arc::clone(&shared),
            Arc::clone(&rendezvous_runtime),
            relay_requests,
            candidate_updates,
            renewal,
        )
    });
    let roster_poller = rendezvous_runtime.spawn_roster_poller();
    let assertion_grace_sweeper = rendezvous_runtime.spawn_assertion_grace_sweeper();
    let exposure_recovery = rendezvous_runtime.spawn_exposure_recovery();
    let device_configuration =
        rendezvous_runtime.spawn_device_configuration_changes(policy.revision);
    let device_removed_publisher = rendezvous_runtime.spawn_device_removed_publisher();
    let wake_checks = rendezvous_runtime.spawn_wake_checks(wakes);
    let copy_hold = rendezvous_runtime.spawn_copy_hold(&secrets);
    let computer_link = account_client
        .map(|client| fed_runtime::computer_link::spawn(shared.clone(), secrets.clone(), client));
    let service_for_computers = Arc::clone(&service);
    let copy_report = tokio::spawn({
        let (secrets, shutdown) = (Arc::clone(&secrets), shutdown.clone());
        async move {
            fed_module::replacement::report_copy_to_service(secrets, &*service, shutdown).await;
        }
    });
    let computers_report = tokio::spawn({
        let (store, shutdown) = (Arc::clone(&store), shutdown.clone());
        let registrations = handler_state.registrations.subscribe();
        async move {
            fed_runtime::computers_seen::report_to_service(
                store,
                &*service_for_computers,
                registrations,
                fed_module::pairing_qr::system_computer_name,
                shutdown,
            )
            .await;
        }
    });

    // Publish readiness for dial-out-only setups as well as for a bound listener.
    handle
        .set_ready(true)
        .await
        .map_err(|error| format!("publish Connected Devices readiness: {error}"))?;
    handler_state.set_startup_stage(None);

    // Three ways this process ends. The daemon closes the registration
    // connection, which is how the module supervisor stops or restarts it. The
    // catalog poller finds the daemon wire-incompatible and cancels the
    // shutdown token; it first publishes the incompatibility to every peer
    // session, so peers close their WAN sessions with the incompatible-daemon
    // bye code rather than the generic shutdown code. Or the process receives
    // SIGTERM: a daemon cut stops the daemon's launchd job, launchd signals the
    // whole process group, and this module shares the daemon's group, so it is
    // signalled directly and never sees the connection close. Without the
    // SIGTERM arm that path ended with no teardown and no log line.
    //
    // The listener is installed here, after registration and startup, and not
    // at the top of this function. A SIGTERM during startup therefore takes the
    // default action: the process dies by the signal with no teardown logged,
    // and the supervisor still respawns it. That is deliberate. Installing the
    // listener earlier would hold a SIGTERM until startup finished, so a
    // startup stuck on an unresponsive daemon could then only be ended by the
    // supervisor's SIGKILL escalation. Losing one log line for a sub-second
    // window costs less than that.
    let mut sigterm = sigterm_stream();
    let (cause, result) = tokio::select! {
        // Remote closure exits inside the SDK after its lifecycle hook, so
        // main must tear down before that hook returns, not after serve_task.
        Ok(end) = connection_end => (
            format!("registration connection closed ({end})"),
            Ok(Stop::Closed(end)),
        ),
        served = serve_task => match served {
            Ok(Ok(())) => ("registration connection closed".to_string(), Ok(Stop::Closed(ConnectionEnd::Closed))),
            Ok(Err(e)) => {
                let reason = format!("serve loop: {e}");
                (reason.clone(), Err(reason))
            }
            Err(e) => {
                let reason = format!("serve task: {e}");
                (reason.clone(), Err(reason))
            }
        },
        () = shutdown.cancelled() => {
            let reason = "supervised background task requested process shutdown".to_string();
            (reason.clone(), Err(reason))
        }
        () = recv_sigterm(&mut sigterm) => (
            "received SIGTERM".to_string(),
            Ok(Stop::Signalled),
        ),
    };
    // Both ends of the teardown are logged so that, when the daemon reports a
    // shutdown drain that did not reach quiescence, this module's log can say
    // whether it was still tearing down at that instant. Without these lines
    // the log goes silent after the last request and cannot rule the module
    // in or out.
    let teardown_started = std::time::Instant::now();
    tracing::info!(target: "callosum", detail = %cause, "tearing down");
    shutdown.cancel();
    assertion_grace_sweeper.abort();
    let mut tasks = ServeTasks {
        listener: listener_task,
        rendezvous: rdv_task,
        background: vec![
            ("roster poller", roster_poller),
            ("assertion grace sweeper", assertion_grace_sweeper),
            ("exposure recovery", exposure_recovery),
            ("paired device changes", device_configuration),
            ("catalog hub", catalog_hub_supervisor),
            ("audit retention", audit_retention_task),
            ("hub pin refresh", hub_pin_refresh),
            ("main computer change recovery", hub_move_recovery),
            ("device removal publisher", device_removed_publisher),
            ("wake checks", wake_checks),
            ("copy report", copy_report),
            ("copy hold", copy_hold),
            ("report of the account's computers", computers_report),
            ("approval key report", approver_report),
        ],
    };
    if let Some(computer_link) = computer_link {
        tasks.background.push(("computer link", computer_link));
    }
    let mut share_upkeep_stopped = false;
    finish_teardown_or_sigterm(&mut sigterm, async {
        // On shutdown, computer pairing tasks release their holds and fail
        // owned windows; wait for them, up to the shutdown budget.
        let drain_cpair = async {
            if !cpair.drain(SERVE_SHUTDOWN_TIMEOUT).await {
                tracing::warn!(target: "callosum", "computer pairing tasks did not end within the shutdown budget");
            }
        };
        let (_, _, _, _, _, _, share_stopped) = tokio::join!(
            tasks.join(),
            rendezvous_runtime.await_peer_shutdown(SERVE_SHUTDOWN_TIMEOUT),
            await_advertiser_shutdown(advertiser_task),
            drain_cpair,
            async {
                if let Some(remote_pairing) = shared.remote_pairing.get() {
                    let ended = remote_pairing.drain(SERVE_SHUTDOWN_TIMEOUT).await;
                    log_unfinished_remote_pairings(ended);
                }
            },
            async {
                if let Some(presence) = shared.dispatch.presence() {
                    let ended = presence.drain(SERVE_SHUTDOWN_TIMEOUT).await;
                    log_unfinished_confirmations(ended);
                }
            },
            await_share_upkeep(share_upkeep, SERVE_SHUTDOWN_TIMEOUT),
        );
        share_upkeep_stopped = share_stopped;
        shared.store.flush_read_summaries().await;
    })
    .await;
    if share_upkeep_stopped {
        tracing::info!(target: "callosum", elapsed_ms = teardown_started.elapsed().as_millis(),
            "teardown complete");
    }
    result
}

// Allow provider drains and the final WAN bye to finish, but never wait forever
// on a broken transport or a background task that missed cancellation.
const SERVE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

// Leave time for the SDK's writer drain before the daemon's stop deadline.
const REGISTRATION_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(20);

/// The owner connection requests main's teardown once, then waits for the
/// successful exit path to flush its logs. Re-export handlers do not share it.
struct RegistrationTeardown {
    requested: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<ConnectionEnd>>>,
    finished: CancellationToken,
}

impl RegistrationTeardown {
    fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<ConnectionEnd>) {
        let (requested, connection_end) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                requested: std::sync::Mutex::new(Some(requested)),
                finished: CancellationToken::new(),
            }),
            connection_end,
        )
    }

    async fn connection_ended(&self, end: ConnectionEnd) {
        // Local closure returns the serve future normally. Waiting here would
        // deadlock main's existing local-stop path on that future's return.
        if matches!(end, ConnectionEnd::Closed) {
            return;
        }
        let requested = self
            .requested
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(requested) = requested {
            let _ = requested.send(end);
        }
        if tokio::time::timeout(REGISTRATION_TEARDOWN_TIMEOUT, self.finished.cancelled())
            .await
            .is_err()
        {
            tracing::warn!(target: "callosum", "registration teardown did not finish within 20 s; allowing SDK exit");
        }
    }
}

fn spawn_wan_listener(
    listener: impl std::future::Future<Output = ()> + Send + 'static,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    use futures_util::FutureExt;
    tokio::spawn(async move {
        if std::panic::AssertUnwindSafe(listener)
            .catch_unwind()
            .await
            .is_err()
        {
            tracing::error!(target: "callosum", "WAN listener panicked; requesting process shutdown");
            shutdown.cancel();
        }
    })
}

struct ServeTasks {
    listener: Option<tokio::task::JoinHandle<()>>,
    rendezvous: Option<tokio::task::JoinHandle<()>>,
    background: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
}

impl ServeTasks {
    async fn join(self) {
        let mut tasks = self.background;
        if let Some(rendezvous) = self.rendezvous {
            tasks.push(("rendezvous client", rendezvous));
        }
        if let Some(listener) = self.listener {
            tasks.push(("WAN listener", listener));
        }
        futures_util::future::join_all(
            tasks
                .into_iter()
                .map(|(name, task)| await_serve_task(name, task, SERVE_SHUTDOWN_TIMEOUT)),
        )
        .await;
    }
}

fn log_unfinished_remote_pairings(ended: bool) {
    if !ended {
        tracing::warn!(target: "callosum", "remote pairing tasks did not end within the shutdown budget; pending entries will recover at startup");
    }
}

fn log_unfinished_confirmations(ended: bool) {
    if !ended {
        tracing::warn!(target: "callosum", "confirmation tasks did not end within the shutdown budget; some audit rows may be missing");
    }
}

async fn await_serve_task(name: &str, mut task: tokio::task::JoinHandle<()>, bound: Duration) {
    match tokio::time::timeout(bound, &mut task).await {
        Ok(Ok(())) => {}
        // Teardown cancels some of these tasks itself, so a cancellation
        // here is expected; only a panic is an error.
        Ok(Err(error)) if error.is_cancelled() => {
            tracing::debug!(target: "callosum", task = name,
                "a background task was cancelled during teardown")
        }
        Ok(Err(error)) => tracing::error!(target: "callosum", task = name, %error,
            "a background task stopped with an error"),
        Err(_) => {
            tracing::warn!(target: "callosum", task = name,
                "a background task did not end in time; aborting it");
            task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
        }
    }
}

async fn await_share_upkeep(task: tokio::task::JoinHandle<()>, bound: Duration) -> bool {
    match tokio::time::timeout(bound, task).await {
        Ok(Ok(())) => true,
        Ok(Err(error)) => {
            tracing::error!(target: "callosum", %error,
                "the upkeep of shares stopped with an error");
            true
        }
        Err(_) => {
            tracing::warn!(target: "callosum", "teardown incomplete: share upkeep still running");
            false
        }
    }
}

#[cfg(unix)]
async fn finish_teardown_or_sigterm(
    sigterm: &mut Option<tokio::signal::unix::Signal>,
    teardown: impl std::future::Future<Output = ()>,
) {
    tokio::select! {
        biased;
        () = recv_sigterm(sigterm) => { let _ = die_of_sigterm(); }
        () = teardown => {}
    }
}

#[cfg(not(unix))]
async fn finish_teardown_or_sigterm(
    _sigterm: &mut Option<()>,
    teardown: impl std::future::Future<Output = ()>,
) {
    teardown.await;
}

async fn await_advertiser_shutdown(mut task: tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(
        fed_module::rdv_control::ADVERTISER_SHUTDOWN_TIMEOUT,
        &mut task,
    )
    .await
    .is_err()
    {
        task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
    }
}

/// A SIGTERM listener, or `None` where one cannot be installed. A failure to
/// install is logged and tolerated: the module still stops on the other two
/// paths, and refusing to start over a missing signal handler would turn a
/// logging gap into an outage.
#[cfg(unix)]
fn sigterm_stream() -> Option<tokio::signal::unix::Signal> {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(signal) => Some(signal),
        Err(error) => {
            tracing::warn!(target: "callosum", %error, "cannot listen for the stop signal SIGTERM");
            None
        }
    }
}

#[cfg(not(unix))]
fn sigterm_stream() -> Option<()> {
    None
}

/// Resolves when SIGTERM arrives. Without a listener it never resolves, so the
/// `select!` arm it feeds simply never fires.
#[cfg(unix)]
async fn recv_sigterm(signal: &mut Option<tokio::signal::unix::Signal>) {
    // `recv` yields `None` only if the signal driver has gone away, which is
    // not a SIGTERM; treating it as one would stop the module for no reason.
    if let Some(signal) = signal {
        if signal.recv().await.is_some() {
            return;
        }
    }
    std::future::pending::<()>().await
}

#[cfg(not(unix))]
async fn recv_sigterm(_signal: &mut Option<()>) {
    std::future::pending::<()>().await
}

/// Registration-connection handler: captures HELLO_ACK storage, serves the
/// local federation management operation, and answers health checks.
struct FedModuleHandler {
    state: Arc<FedModuleHandlerState>,
}

struct FedModuleHandlerState {
    settings: Option<Arc<ModuleSettings>>,
    start_anew: Arc<start_anew::Gate>,
    startup_stage: std::sync::Mutex<Option<(&'static str, &'static str)>>,
    consent_served: bool,
    config_consent: std::sync::OnceLock<Arc<fed_module::config_consent::ConsentHandler>>,
    early_consent: fed_module::config_consent::EarlyRequests,
    presence: std::sync::OnceLock<Arc<PresenceRegistry>>,
    storage_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<serde_json::Value>>>>,
    store: std::sync::Mutex<Option<Arc<FedStore>>>,
    push_device_reader: std::sync::Mutex<Option<PushDeviceReader>>,
    account_source: std::sync::Mutex<Option<Arc<fed_module::secret_source::SecretSource>>>,
    push_callers: recovery_guard_routes::ManagementCallers,
    restore_peer_routes: std::sync::Mutex<std::collections::HashMap<(u16, u32), String>>,
    restore_service: std::sync::OnceLock<Arc<dyn restore_status::RestoreService>>,
    computer_service: std::sync::OnceLock<Arc<dyn computer_read::ComputerService>>,
    computer_update_service: std::sync::OnceLock<Arc<dyn computer_update::UpdateService>>,
    batch_app_routes: std::sync::Mutex<std::collections::HashMap<(u16, u32), CancellationToken>>,
    candidate_updates:
        std::sync::OnceLock<tokio::sync::watch::Receiver<fed_module::rdv_control::CandidateSet>>,
    device_keypair: std::sync::Mutex<Option<Arc<DeviceKeypair>>>,
    /// The runtime that owns the one accessor for peer names and keys, set
    /// once the peer runtimes are built.
    peer_keys: std::sync::Mutex<Option<Arc<RendezvousRuntime>>>,
    fleet_carrier: std::sync::OnceLock<Arc<fleet_carrier::FleetCarrier>>,
    /// Kept here because the service says it before the carrier exists.
    service_reads: tokio::sync::watch::Sender<Option<fleet_carrier::Reads>>,
    /// Counts the registrations with the daemon after the first one.
    registrations: tokio::sync::watch::Sender<u64>,
    approver_offers: std::sync::OnceLock<Arc<approval_service::Offers>>,
    listen_addr: std::sync::OnceLock<std::net::SocketAddr>,
    pairing_qr: std::sync::OnceLock<Arc<fed_module::pairing_qr::PairingQr>>,
    device_approvals: std::sync::OnceLock<device_approvals::Cloud>,
    removal_other: std::sync::OnceLock<Arc<removal_other::RemovalOther>>,
    computer_add: std::sync::OnceLock<Arc<computer_add::Hub>>,
    secret_commands: std::sync::OnceLock<Arc<secret_ops::Context>>,
    /// Computer pairing candidates and unpair, set once the profile and
    /// store paths are known.
    local_pairing: std::sync::OnceLock<Arc<computer_pairing::LocalPairing>>,
    /// The computer pairing hub (fed-wire §3.8), set once the listener's
    /// router exists.
    cpair: std::sync::OnceLock<Arc<fed_module::cpair_runtime::CpairHub>>,
    module_handle: std::sync::OnceLock<subc_client_rs::ModuleHandle>,
    registration_teardown: Arc<RegistrationTeardown>,
    health: Arc<HealthState>,
}

impl FedModuleHandlerState {
    fn approver_offers(&self) -> Option<&dyn fed_runtime::consent_key::LiveApproverOffers> {
        self.approver_offers
            .get()
            .map(|offers| offers.as_ref() as _)
    }

    fn proofs_supported(&self) -> bool {
        self.module_handle
            .get()
            .is_some_and(|handle| handle.supports_approver_keys())
    }

    fn store_damaged(&self) -> bool {
        self.startup_stage
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some_and(|(stage, _)| stage == STORE_DAMAGED.0)
    }

    fn set_startup_stage(&self, stage: Option<(&'static str, &'static str)>) {
        *self
            .startup_stage
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = stage;
    }

    /// The address this process holds for direct connections. `None` when it
    /// couldn't be opened: another program may answer there.
    fn held_listen_addr(&self) -> Option<std::net::SocketAddr> {
        self.listen_addr
            .get()
            .copied()
            .filter(|_| !self.health.listen_failed())
    }
}

struct ModuleSettings {
    module_id: String,
    user_file: PathBuf,
    flags: fed_module::settings::DeveloperFlags,
    active: fed_module::settings::ActiveSettings,
}

impl ModuleSettings {
    /// Wait until an answer about the settings lets Connected Devices start.
    ///
    /// A refusal keeps everything but health off, because the default settings
    /// can allow what the person has switched off. The service sends new settings
    /// by itself once it has some to give, for example when the person has
    /// corrected the settings file, and the start goes on with them.
    ///
    /// When no usable answer came, the service has no reason to send another
    /// one. That is an error, and the caller has to end the program with it: the
    /// service starts a failed module again, so the new process asks again. The
    /// service also limits how often it does that.
    async fn ready_at_start(
        &self,
        connection_end: &mut tokio::sync::oneshot::Receiver<ConnectionEnd>,
    ) -> Result<Result<fed_module::settings::Delivery, ConnectionEnd>, String> {
        use fed_module::settings::Delivery;

        let mut answers = self.active.start();
        // An answer that came before this call counts, too.
        answers.mark_changed();
        let mut refused = false;
        loop {
            tokio::select! {
                // The end of the connection can also be why a request got no
                // answer. A planned stop then mustn't look like a failure.
                biased;
                end = &mut *connection_end => return Ok(Err(end.unwrap_or(ConnectionEnd::Closed))),
                changed = answers.changed() => changed.map_err(|_| "settings delivery closed")?,
            }
            let answer = answers.borrow_and_update().clone();
            match answer {
                None => {}
                Some(Delivery::Unanswered(failure)) => {
                    // The library drops a waiting request a moment before it
                    // reports the end of the connection.
                    let ended = tokio::time::timeout(Duration::from_secs(1), &mut *connection_end);
                    if let Ok(end) = ended.await {
                        return Ok(Err(end.unwrap_or(ConnectionEnd::Closed)));
                    }
                    tracing::error!(target: "callosum", code = %failure.code, error = %failure.message,
                        "no usable answer about the settings from the CortexKit service; ending, so that it starts Connected Devices again");
                    return Err(format!(
                        "no usable answer about the settings from the CortexKit service: {}: {}",
                        failure.code, failure.message
                    ));
                }
                Some(Delivery::Failed(failure)) => {
                    refused = true;
                    tracing::warn!(target: "callosum", code = %failure.code, error = %failure.message,
                        "no settings to start with; Connected Devices stays off until the CortexKit service sends some");
                }
                Some(delivery) => {
                    if refused {
                        tracing::info!(target: "callosum", detail = delivery.as_str(),
                            "the CortexKit service sent settings; Connected Devices goes on starting");
                    }
                    return Ok(Ok(delivery));
                }
            }
        }
    }
}

/// Caller word for the local management call log: `reserved:<module>` for a
/// module caller, `direct` for the operator, `none` for a missing route
/// identity or an unverified caller. Neither of the last two attributes the
/// call to anyone, and the log must not invent an identity.
fn local_caller_detail(caller: Option<&subc_protocol::Principal>) -> String {
    match caller {
        Some(subc_protocol::Principal::Reserved { module_id }) => {
            format!("reserved:{module_id}")
        }
        Some(subc_protocol::Principal::Direct) => "direct".to_string(),
        Some(subc_protocol::Principal::Unverified) | None => "none".to_string(),
    }
}

/// Outcome word for the local management call log: `response` for any
/// answered call (including a watch that streams its answer), otherwise the
/// refusal code that was sent.
fn local_outcome_label(outcome: &HandlerOutcome) -> &str {
    match outcome {
        HandlerOutcome::Response(_) | HandlerOutcome::Streamed => "response",
        HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
            code.as_str()
        }
    }
}

/// One DEBUG line per local call: operation, caller, outcome and
/// elapsed time. The line carries no params, bodies or keys: it answers
/// whether a local module's call reached callosum and how it ended, without
/// recording what it asked.
fn log_local_management_call(
    operation: &str,
    caller: Option<&subc_protocol::Principal>,
    outcome: &HandlerOutcome,
    elapsed_ms: u128,
) {
    let caller = local_caller_detail(caller);
    let outcome = local_outcome_label(outcome);
    tracing::debug!(target: "callosum", operation, caller, outcome, elapsed_ms,
        "a call from a local module ended");
}

impl FedModuleHandler {
    async fn health_report_and_causes(
        &self,
    ) -> (
        subc_protocol::session::HealthReport,
        Option<fed_core::causes::Causes>,
    ) {
        let stage = *self
            .state
            .startup_stage
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (mut status, mut summary, mut metrics, mut causes) =
            self.state.health.report_async().await;
        if let Some(carrier) = self.state.fleet_carrier.get() {
            metrics["fleet_containers_dropped"] = serde_json::json!(carrier.dropped_containers());
            // The person's shared permissions are paused on this computer. That is no fault, so
            // the status stays as it is, and a fault keeps the summary. Any other note, such as a
            // moved port, gives way to this one; the causes still name both.
            if summary.is_none() || status == subc_protocol::session::HealthStatus::Ok {
                if let Some((note, cause)) = carrier.shared_permissions_health().await {
                    summary = Some(note);
                    causes = settings_health::prepend(cause, causes);
                }
            }
        }
        if let Some((stage, message)) = stage {
            metrics["startup_stage"] = serde_json::json!(stage);
            if stage == STORE_DAMAGED.0 {
                status = subc_protocol::session::HealthStatus::Failing;
                summary = Some(message.into());
                causes = Some(fed_core::causes::store_damaged().into());
            }
            // The daemon delays opening new routes until the module is ready.
            // Waiting for the first vault attempt is normal. Once an attempt
            // failed, keep its non-OK status until the vault answers.
            if status != subc_protocol::session::HealthStatus::Failing
                && !self.state.health.identity_attempt_failed()
            {
                status = subc_protocol::session::HealthStatus::Ok;
                summary = Some(message.into());
                causes = None;
            }
        }
        metrics[fed_runtime::approvers::TAKE_OVER_ANSWERED_METRIC] = serde_json::json!(self
            .state
            .approver_offers
            .get()
            .is_some_and(|offers| offers.0.take_over_answered()));
        let first = self
            .state
            .settings
            .as_ref()
            .and_then(|settings| settings.active.first_delivery());
        let latest = self
            .state
            .settings
            .as_ref()
            .and_then(|settings| settings.active.delivery().borrow().clone());
        let may_start = self
            .state
            .settings
            .as_ref()
            .is_some_and(|settings| settings.active.may_start());
        let (summary, causes) = settings_health::compose(
            &mut status,
            (summary, causes),
            &mut metrics,
            first,
            latest.as_ref(),
            may_start,
        );
        let summary = if let Some(message) = self.state.start_anew.blocked() {
            status = subc_protocol::session::HealthStatus::Failing;
            metrics["startup_stage"] = "start_anew".into();
            Some(message)
        } else {
            summary
        };
        metrics["listen_addr"] =
            serde_json::json!(self.state.held_listen_addr().map(|addr| addr.to_string()));
        // Read-summary rows the store could not commit, and how many reads a
        // long store outage dropped from the audit summaries.
        let store = self
            .state
            .store
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(store) = store {
            metrics["audit"]["read_summaries"] = serde_json::to_value(store.read_summary_health())
                .expect("read summary health serializes");
            if let Ok(Ok(outboxes)) = run_blocking("outbox backlog health", move || {
                store.outbox_backlog_health(fed_core::time::now_ms())
            })
            .await
            {
                metrics["delivery_outboxes"] = outboxes;
            }
        }
        if let Some(runtime) = self.state.peer_keys.lock().ok().and_then(|r| r.clone()) {
            metrics["accept_drop_log_overflow"] = runtime.accept_drop_log_overflow().into();
        }
        (
            subc_protocol::session::HealthReport {
                status,
                detail: None,
                summary,
                metrics: Some(metrics),
            },
            causes,
        )
    }
}

#[async_trait::async_trait]
impl ModuleHandler for FedModuleHandler {
    fn request_pools(&self) -> subc_client_rs::RequestPools {
        management_request_pools::for_watches(MANAGEMENT_WATCHES)
    }

    fn control_ops(&self) -> Vec<String> {
        fed_module::config_consent::extra_control_ops(self.state.consent_served)
            .into_iter()
            .chain([subc_protocol::approver::KEYS_V1])
            .map(str::to_owned)
            .collect()
    }

    async fn on_control_request(
        &self,
        op: &str,
        body: serde_json::Value,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, subc_protocol::ErrorBody> {
        if !self.state.consent_served || op != subc_protocol::consent::CONSENT_V1 {
            return Err(subc_protocol::ErrorBody::new(
                "unsupported_op",
                "no control handler implemented",
            ));
        }
        let consent = self.state.config_consent.get().ok_or_else(|| {
            self.state.early_consent.note(&body);
            subc_protocol::ErrorBody::new(
                fed_module::config_consent::SURFACE_UNAVAILABLE,
                "the phone approval service is not ready yet",
            )
        })?;
        let supported = self.state.proofs_supported();
        let (mut reply, proof) = consent
            .serve_control_request_with_proof(body, cancel)
            .await
            .map_err(|(code, message)| subc_protocol::ErrorBody::new(code, message))?;
        if let Some(proof) = approval_service::proof(supported, proof) {
            reply["proof"] = serde_json::json!(proof);
        }
        Ok(reply)
    }

    async fn presence_request(
        &self,
        request: PresenceRequest,
        cancel: CancellationToken,
    ) -> PresenceReply {
        let supported = self.state.proofs_supported();
        let (mut reply, proof) = fed_module::presence::handle_daemon_request_with_proof(
            self.state.presence.get(),
            request,
            cancel,
        )
        .await;
        reply.proof = approval_service::proof(supported, proof);
        reply
    }

    async fn any_device_presence_request(
        &self,
        request: AnyDevicePresenceRequest,
        cancel: CancellationToken,
    ) -> PresenceReply {
        let supported = self.state.proofs_supported();
        let (mut reply, proof) = fed_module::presence::handle_daemon_request_any_with_proof(
            self.state.presence.get(),
            request,
            cancel,
        )
        .await;
        reply.proof = approval_service::proof(supported, proof);
        reply
    }

    async fn presence_review_request_with_proof(
        &self,
        request: PresenceReviewRequest,
        cancel: CancellationToken,
    ) -> (
        PresenceReviewOutcome,
        Option<subc_protocol::approver::ApprovalProof>,
    ) {
        let supported = self.state.proofs_supported();
        let (reply, proof) = fed_module::presence::handle_daemon_request_review_with_proof(
            self.state.presence.get(),
            request,
            cancel,
        )
        .await;
        (reply, approval_service::proof(supported, proof))
    }

    async fn presence_result(&self, result: subc_protocol::session::PresenceResult) {
        if let Some(registry) = self.state.presence.get() {
            registry.relay_result(result).await;
        }
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        // One DEBUG line per local call (see
        // `log_local_management_call`): whether a local module's call reached
        // callosum and how it ended. The timer starts before the store check
        // so even a refused call reports its cost; the single caller lookup
        // below is the identity every dispatch branch authorizes on, so the
        // logged caller is the one that was actually checked.
        let started = std::time::Instant::now();
        let route = ctx.route_handle();
        let (caller, guard_route) = self.state.push_callers.get(&route);
        // Every exit below leaves through `finish!`, so the call log sees all
        // paths including the early refusals. A bare `return` here would
        // bypass the log line required for every call.
        macro_rules! finish {
            ($operation:expr, $outcome:expr) => {{
                let outcome_value = $outcome;
                log_local_management_call(
                    $operation.as_ref(),
                    caller.as_ref(),
                    &outcome_value,
                    started.elapsed().as_millis(),
                );
                return outcome_value;
            }};
        }
        let request = LocalManagementRequest::decode(&body);
        if let Ok(request) = &request {
            if request.method == START_ANEW_OPERATION {
                finish!(
                    request.method,
                    self.state
                        .start_anew
                        .request(
                            caller.as_ref(),
                            &request.value,
                            self.state.module_handle.get(),
                            &ctx,
                        )
                        .await
                );
            }
        }
        if self.state.store_damaged() {
            finish!(
                request.as_ref().map_or("unknown", |r| r.method.as_str()),
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_not_ready".into(),
                    message: STORE_DAMAGED.1.into(),
                    detail: fed_core::causes::Causes::from(fed_core::causes::store_damaged())
                        .add_to_detail(None),
                }
            );
        }
        if self.state.start_anew.active() || self.state.start_anew.blocked().is_some() {
            if let Ok(request) = &request {
                if request.method == hub_leave::LEAVE {
                    finish!(
                        request.method,
                        hub_leave::handle(None, caller.as_ref(), &request.value, None, &ctx).await
                    );
                }
            }
            finish!(
                request.as_ref().map_or("unknown", |r| r.method.as_str()),
                HandlerOutcome::Error {
                    code: "fed_not_ready".into(),
                    message: "This computer isn't ready yet.".into(),
                }
            );
        }
        let store = self
            .state
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let app_route = self
            .state
            .batch_app_routes
            .lock()
            .unwrap()
            .get(&(route.channel, route.epoch))
            .cloned();
        let Some(store) = store.clone().filter(|_| self.state.health.identity_ready()) else {
            // Account inventory can run without the pairing runtime. Both the
            // inventory and desktop removal check caller and params even while
            // the store or identity is opening, as does leaving a hub.
            let operation = match request {
                Ok(request) if request.method == hub_leave::LEAVE => {
                    finish!(
                        request.method,
                        hub_leave::handle(None, caller.as_ref(), &request.value, None, &ctx).await
                    );
                }
                Ok(request) if request.method == fed_module::ACCOUNT_DEVICES_READ_OPERATION => {
                    finish!(
                        request.method,
                        fed_module::account_devices_read::handle_value(
                            store,
                            &self.state.health,
                            caller.as_ref(),
                            &request.value,
                            fed_module::pairing_qr::system_computer_name,
                        )
                        .await
                    );
                }
                Ok(request) if computer_add::OPERATIONS.contains(&request.method.as_str()) => {
                    finish!(
                        request.method,
                        computer_add_surface::authorize(caller.as_ref())
                            .err()
                            .unwrap_or_else(computer_add_surface::not_ready)
                    );
                }
                Ok(request)
                    if matches!(
                        request.method.as_str(),
                        removal_other::START
                            | removal_other::STATE
                            | removal_other::CONFIRM
                            | removal_other::CANCEL
                    ) =>
                {
                    finish!(
                        request.method,
                        removal_other_surface::handle_value(
                            None,
                            caller.as_ref(),
                            app_route.as_ref(),
                            &request.method,
                            &request.value,
                        )
                        .await
                    );
                }
                Ok(request) => request.method,
                Err(_) => "unknown".into(),
            };
            finish!(
                operation,
                HandlerOutcome::Error {
                    code: "fed_not_ready".to_string(),
                    message: "federation identity or store is not ready yet".to_string(),
                }
            );
        };
        let request = match request {
            Ok(request) => request,
            Err(message) => {
                finish!(
                    "unknown",
                    HandlerOutcome::Error {
                        code: "fed_bad_request".to_string(),
                        message,
                    }
                );
            }
        };
        let operation = request.method.clone();
        let allow_widening = self
            .state
            .settings
            .as_ref()
            .map_or_else(Default::default, |settings| settings.active.access())
            .access_changes_from
            .allows_widening(app_route.is_some());
        // A registration must not reach the store before the service's
        // initial list can be separated from newly arriving keys.
        if matches!(
            request.method.as_str(),
            fed_module::local_approval_key::REGISTER | fed_module::vault_approval_key::REGISTER
        ) && self.state.proofs_supported()
            && self.state.approver_offers.get().is_none()
        {
            finish!(
                operation,
                HandlerOutcome::Error {
                    code: "fed_not_ready".into(),
                    message: "Approval key registration is not ready yet.".into(),
                }
            );
        }
        let outcome = match request.method.as_str() {
            HUB_READ_OPERATION | HUB_WATCH_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if request.method == HUB_READ_OPERATION {
                    fed_module::hub::read(runtime, caller.as_ref(), &request.value).await
                } else {
                    fed_module::hub::watch(runtime, caller.as_ref(), &request.value, &ctx).await
                }
            }
            LEAF_BRIDGE_OPEN_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                fed_module::leaf_bridge::open(runtime, caller.as_ref(), &request.value).await
            }
            ACCOUNT_PIN_READ_OPERATION => {
                let path = self
                    .state
                    .account_source
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                fed_module::hub::account_pin_read(path, caller.as_ref(), &request.value).await
            }
            HUB_SET_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if !matches!(caller, Some(subc_protocol::Principal::Direct)) {
                    finish!(
                        operation.clone(),
                        HandlerOutcome::Error {
                            code: "fed_not_authorized".into(),
                            message: "hub choice requires a direct caller".into()
                        }
                    );
                }
                let Some(handle) = self.state.module_handle.get() else {
                    finish!(
                        operation.clone(),
                        HandlerOutcome::Error {
                            code: "fed_not_ready".into(),
                            message: "operator confirmation is not ready".into()
                        }
                    );
                };
                fed_module::hub::set(runtime, caller.as_ref(), &request.value, handle, &ctx).await
            }
            hub_move::READ | hub_move::MOVE => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if request.method == hub_move::READ {
                    hub_move::read(runtime, caller.as_ref(), &request.value).await
                } else {
                    let handle = self.state.module_handle.get();
                    hub_move::handle(runtime, caller.as_ref(), &request.value, handle, &ctx).await
                }
            }
            hub_leave::LEAVE => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let handle = self.state.module_handle.get();
                hub_leave::handle(runtime, caller.as_ref(), &request.value, handle, &ctx).await
            }
            SHARING_SET_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let Some(handle) = self.state.module_handle.get() else {
                    finish!(
                        operation.clone(),
                        HandlerOutcome::Error {
                            code: "fed_not_ready".into(),
                            message: "operator confirmation is not ready".into()
                        }
                    );
                };
                fed_module::sharing::handle(
                    runtime,
                    caller.as_ref(),
                    &request.value,
                    allow_widening,
                    handle,
                    &ctx,
                )
                .await
            }
            trust_management::SET_CLASS
            | trust_management::SET_PROFILE
            | trust_management::SET_FUTURE_PROFILE
            | trust_management::EXPOSE_EDIT => {
                let key = self
                    .state
                    .device_keypair
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .map(|key| key.public());
                match (key, self.state.module_handle.get()) {
                    (Some(key), Some(handle)) => {
                        trust_management::handle(
                            store,
                            key,
                            caller.as_ref(),
                            &request.value,
                            allow_widening,
                            handle,
                            &ctx,
                        )
                        .await
                    }
                    _ => HandlerOutcome::Error {
                        code: "fed_not_ready".into(),
                        message: "operator confirmation is not ready".into(),
                    },
                }
            }
            device_access::READ
            | device_access::PREVIEW
            | device_access::SAVE
            | device_access::RESET => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                device_access::handle_value(
                    runtime.as_ref(),
                    caller.as_ref(),
                    &request.value,
                    allow_widening,
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            device_access::WATCH => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                device_access::handle_watch(runtime.as_ref(), caller.as_ref(), &request.value, &ctx)
                    .await
            }
            restore_status::READ | restore_status::WATCH | restore_status::TODO_SET => {
                let peer_bind = self
                    .state
                    .restore_peer_routes
                    .lock()
                    .unwrap()
                    .contains_key(&(route.channel, route.epoch));
                restore_status::handle(
                    self.state.restore_service.get().map(Arc::as_ref),
                    caller.as_ref(),
                    peer_bind,
                    &request.method,
                    &request.value["params"],
                    &ctx,
                )
                .await
            }
            computer_read::READ | computer_read::WATCH | computer_read::NOTES => {
                let peer_bind = self
                    .state
                    .restore_peer_routes
                    .lock()
                    .unwrap()
                    .contains_key(&(route.channel, route.epoch));
                computer_read::handle(
                    self.state.computer_service.get().map(Arc::as_ref),
                    caller.as_ref(),
                    peer_bind,
                    &request.method,
                    &request.value["params"],
                    &ctx,
                )
                .await
            }
            computer_update::ACCEPT | computer_update::START | computer_update::WITHDRAW => {
                let peer_harness = self
                    .state
                    .restore_peer_routes
                    .lock()
                    .unwrap()
                    .get(&(route.channel, route.epoch))
                    .cloned();
                computer_update::handle(
                    self.state.computer_update_service.get().map(Arc::as_ref),
                    Some(&store),
                    caller.as_ref(),
                    peer_harness.as_deref(),
                    &request.method,
                    &request.value["params"],
                )
                .await
            }
            "fed.effect_status" => local_effect_status(store, request.value).await,
            fed_module::ACCOUNT_DEVICES_READ_OPERATION => {
                fed_module::account_devices_read::handle_value(
                    Some(store),
                    &self.state.health,
                    caller.as_ref(),
                    &request.value,
                    fed_module::pairing_qr::system_computer_name,
                )
                .await
            }
            IDENTITY_READ_OPERATION => {
                let keypair = self
                    .state
                    .device_keypair
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                devices_read::handle_identity_read(keypair.as_deref(), Some(store)).await
            }
            fed_module::computers_read::OPERATION => {
                let keypair = self
                    .state
                    .device_keypair
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                fed_module::computers_read::handle_value(
                    store,
                    keypair.as_deref(),
                    caller.as_ref(),
                    &request.value,
                    move |peer| {
                        runtime
                            .as_ref()
                            .map(|runtime| runtime.peer_connection(peer))
                    },
                    fed_module::pairing_qr::system_computer_name(),
                )
                .await
            }
            fed_module::DEVICE_NAMES_OPERATION => {
                fed_module::device_names::handle_value(store, caller.as_ref(), &request.value).await
            }
            fleet_carrier::KEYBOOK_READ
            | fleet_carrier::KEYBOOK_WATCH
            | fleet_carrier::REPORT
            | fleet_carrier::REVOKE_SIGN
            | fleet_carrier::DENY_SIGN
            | fleet_carrier::RESYNC
            | fleet_carrier::STATUS
            | fleet_carrier::STATUS_WATCH
            | fleet_carrier::RECOVERY_STATUS
            | fleet_carrier::RECOVERY_HOLD
            | fleet_carrier::RECOVERY_START
            | fleet_carrier::RECOVERY_PREVIEW
            | fleet_carrier::RECOVERY_OVERRIDE
            | fleet_carrier::COMPUTERS_READ => {
                fleet_carrier::handle_registered(
                    self.state.fleet_carrier.get(),
                    caller.as_ref(),
                    guard_route.as_ref(),
                    &operation,
                    &body,
                    &ctx,
                )
                .await
            }
            ACCOUNT_READ_OPERATION => {
                let path = self
                    .state
                    .account_source
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                local_account_read(request.value, path).await
            }
            PEER_KEYS_READ_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                local_peer_keys_read(runtime, caller.clone()).await
            }
            PEER_KEYS_WATCH_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                peer_keys::handle_watch(runtime.as_ref(), caller.clone(), &ctx).await
            }
            PAIRING_QR_OPEN_OPERATION
            | PAIRING_QR_WATCH_OPERATION
            | PAIRING_QR_CONFIRM_OPERATION => {
                let route = ctx.route_handle();
                if let Err(refusal) = fed_module::pairing_qr::authorize(caller.as_ref()) {
                    finish!(operation.clone(), refusal);
                }
                if request.method != PAIRING_QR_WATCH_OPERATION && !allow_widening {
                    finish!(operation.clone(), fed_module::settings::app_only_refusal());
                }
                let Some(pairing) = self.state.pairing_qr.get() else {
                    finish!(operation.clone(), fed_module::pairing_qr::not_ready());
                };
                match request.method.as_str() {
                    PAIRING_QR_OPEN_OPERATION => {
                        pairing.open(caller.as_ref(), &request.value).await
                    }
                    PAIRING_QR_WATCH_OPERATION => {
                        pairing.watch(caller.as_ref(), &request.value, &ctx).await
                    }
                    _ => {
                        let Some(handle) = self.state.module_handle.get() else {
                            finish!(
                                operation.clone(),
                                HandlerOutcome::Error {
                                    code: "fed_not_ready".into(),
                                    message: "operator confirmation is not ready".into(),
                                }
                            );
                        };
                        pairing
                            .confirm(caller.as_ref(), &request.value, handle, &route, &ctx)
                            .await
                    }
                }
            }
            PAIRING_QR_CANCEL_OPERATION => {
                if let Err(refusal) = fed_module::pairing_qr::authorize(caller.as_ref()) {
                    finish!(operation.clone(), refusal);
                }
                // Cancelling only takes access away, so unlike open and
                // confirm it needs neither a system prompt nor permission to
                // widen access (`allow_widening` is not checked).
                let Some(pairing) = self.state.pairing_qr.get() else {
                    finish!(operation.clone(), fed_module::pairing_qr::not_ready());
                };
                pairing.cancel(caller.as_ref(), &request.value).await
            }
            REMOTE_PROVIDERS_READ_OPERATION => {
                if let Err(refusal) = remote_providers::authorize_read(caller.as_ref()) {
                    finish!(operation.clone(), refusal);
                }
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                remote_providers::handle_value(runtime.as_ref(), caller.as_ref(), &request.value)
                    .await
            }
            REMOTE_PROVIDERS_WATCH_OPERATION => {
                if let Err(refusal) = remote_providers::authorize_watch(caller.as_ref()) {
                    finish!(operation.clone(), refusal);
                }
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                remote_providers::handle_watch_value(
                    runtime.as_ref(),
                    caller.as_ref(),
                    &request.value,
                    &ctx,
                )
                .await
            }
            PAIRED_DEVICES_WATCH_OPERATION => {
                let keypair = self
                    .state
                    .device_keypair
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                paired_devices_read::handle_watch_value(
                    runtime.as_ref(),
                    keypair.as_deref(),
                    caller.as_ref(),
                    &request.value,
                    &ctx,
                )
                .await
            }
            PAIRING_CANDIDATES_WATCH_OPERATION | device_approvals::WATCH => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                fed_module::management_watch::handle_value(
                    runtime.as_ref(),
                    self.state.local_pairing.get(),
                    self.state.device_approvals.get(),
                    caller.as_ref(),
                    &request.value,
                    &ctx,
                )
                .await
            }
            DEVICES_WATCH_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let candidate_updates = self.state.candidate_updates.get().cloned();
                devices_watch::handle_value(
                    runtime.as_ref(),
                    caller.as_ref(),
                    &request.value,
                    self.state.held_listen_addr(),
                    move || {
                        candidate_updates
                            .as_ref()
                            .map(devices_read::lan_addrs_from_candidates)
                    },
                    &ctx,
                )
                .await
            }
            PAIRING_COMPUTER_OPEN_OPERATION => {
                if let Err(refusal) =
                    computer_pairing::authorize(caller.as_ref(), PAIRING_COMPUTER_OPEN_OPERATION)
                {
                    finish!(operation.clone(), refusal);
                }
                if !allow_widening {
                    finish!(operation.clone(), fed_module::settings::app_only_refusal());
                }
                computer_pairing::open(
                    self.state.local_pairing.get(),
                    self.state.cpair.get(),
                    caller.as_ref(),
                    &request.value,
                )
                .await
            }
            computer_add::OPEN
            | computer_add::CONFIRM
            | computer_add::DECLINE
            | computer_add::READ
            | computer_add::WATCH
            | computer_add::TAKE_BACK => {
                if let Err(refusal) = computer_add_surface::authorize(caller.as_ref()) {
                    finish!(operation, refusal);
                }
                if matches!(
                    operation.as_str(),
                    computer_add::OPEN | computer_add::CONFIRM
                ) && !allow_widening
                {
                    finish!(operation, computer_add::app_only());
                }
                computer_add_surface::handle_value(
                    self.state.computer_add.get(),
                    self.state.module_handle.get(),
                    &operation,
                    &request.value["params"],
                    &ctx,
                )
                .await
            }
            PAIRING_COMPUTER_WATCH_OPERATION => {
                // The SDK serves a watch as a held request: emit StreamData
                // until the terminal state, then StreamEnd. Unsubscribe and
                // route loss cancel the request.
                tokio::select! {
                    biased;
                    _ = ctx.cancelled() => HandlerOutcome::Streamed,
                    outcome = computer_pairing::watch(
                        self.state.cpair.get(),
                        caller.as_ref(),
                        &request.value,
                        |state| async { ctx.emit(state).await.is_ok() },
                    ) => outcome,
                }
            }
            PAIRING_COMPUTER_CONFIRM_OPERATION => {
                let route = ctx.route_handle();
                if let Err(refusal) =
                    computer_pairing::authorize(caller.as_ref(), PAIRING_COMPUTER_CONFIRM_OPERATION)
                {
                    finish!(operation.clone(), refusal);
                }
                if request.value["params"]["match"].as_bool() == Some(true) && !allow_widening {
                    finish!(operation.clone(), fed_module::settings::app_only_refusal());
                }
                let Some(handle) = self.state.module_handle.get() else {
                    finish!(
                        operation.clone(),
                        HandlerOutcome::Error {
                            code: "fed_not_ready".into(),
                            message: "operator confirmation is not ready".into(),
                        }
                    );
                };
                // Pairing a computer is an enrollment: operator.confirm kind
                // "enrollment", a prompt the daemon never skips.
                computer_pairing::confirm(
                    self.state.cpair.get(),
                    caller.as_ref(),
                    &request.value,
                    app_route.map(|ended| {
                        fed_module::kept_yes::AppRoute::new((route.channel, route.epoch), ended)
                    }),
                    |summary| async move {
                        handle
                            .ask_operator(summary.enrollment(), &route)
                            .await
                            .map(drop)
                    },
                    ctx.cancelled(),
                )
                .await
            }
            PAIRING_CANCEL_OPERATION => {
                computer_pairing::cancel(self.state.cpair.get(), caller.as_ref(), &request.value)
                    .await
            }
            fed_module::remote_pairing_batch::BATCH_OPEN
            | fed_module::remote_pairing_batch::BATCH_WATCH
            | fed_module::remote_pairing_batch::BATCH_CANCEL
            | fed_module::remote_pairing_batch::OFFER_WATCH
            | fed_module::remote_pairing_batch::OFFER_ACCEPT
            | fed_module::remote_pairing_batch::OFFER_REPORT => {
                let hub =
                    self.state.peer_keys.lock().ok().and_then(|runtime| {
                        runtime.as_ref().map(|runtime| runtime.remote_pairing())
                    });
                fed_module::remote_pairing_batch::handle(
                    hub.as_ref(),
                    caller.as_ref(),
                    (app_route, allow_widening),
                    &request.method,
                    &body,
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            fed_module::remote_pair_runtime::introduce::ASK_OPERATION => {
                let hub =
                    self.state.peer_keys.lock().ok().and_then(|runtime| {
                        runtime.as_ref().map(|runtime| runtime.remote_pairing())
                    });
                fed_module::remote_pair_runtime::introduce::handle_ask(
                    hub.as_ref(),
                    caller.as_ref(),
                    &request.value["params"],
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            fed_module::remote_pair_runtime::introduction_question::OPERATION => {
                let hub =
                    self.state.peer_keys.lock().ok().and_then(|runtime| {
                        runtime.as_ref().map(|runtime| runtime.remote_pairing())
                    });
                fed_module::remote_pair_runtime::introduction_question::handle(
                    hub.as_ref(),
                    caller.as_ref(),
                    &request.value["params"],
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            fed_module::APPROVAL_KEY_CONFIRM_OPERATION => {
                let hub =
                    self.state.peer_keys.lock().ok().and_then(|runtime| {
                        runtime.as_ref().map(|runtime| runtime.remote_pairing())
                    });
                fed_module::remote_pair_runtime::handle_approval_key_confirm(
                    hub.as_ref(),
                    (app_route, allow_widening),
                    &request.value["params"],
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            fed_runtime::COMPANION_AUTHORIZE_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .ok()
                    .and_then(|runtime| runtime.clone());
                fed_runtime::runtime::companion::handle(
                    runtime.as_deref(),
                    app_route,
                    &request.value["params"],
                    ctx.cancelled(),
                )
                .await
            }
            fed_module::local_approval_key::REGISTER
            | fed_module::local_approval_key::STATUS
            | fed_module::local_approval_key::STANDING
            | fed_module::local_approval_key::REMOVE => {
                let computer = self
                    .state
                    .device_keypair
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|keypair| keypair.public());
                fed_module::local_approval_key::handle(
                    store,
                    computer,
                    app_route,
                    &request.value,
                    self.state.module_handle.get(),
                    &ctx,
                    self.state.approver_offers(),
                )
                .await
            }
            fed_module::vault_approval_key::REGISTER | fed_module::vault_approval_key::REMOVE => {
                fed_module::vault_approval_key::handle(
                    store,
                    caller.as_ref(),
                    &request.value,
                    self.state
                        .approver_offers()
                        .map(|sink| (sink, ctx.cancellation_token())),
                )
                .await
            }
            fed_module::tap_key::LOCAL_REGISTER | fed_module::tap_key::LOCAL_STATUS => {
                fed_module::tap_key::handle(
                    store,
                    app_route,
                    ctx.cancellation_token(),
                    &request.value,
                )
                .await
            }
            REMOTE_PAIRING_OPEN_OPERATION
            | REMOTE_PAIRING_WATCH_OPERATION
            | REMOTE_PAIRING_CONFIRM_OPERATION
            | REMOTE_PAIRING_CANCEL_OPERATION
            | REMOTE_PAIRING_CANDIDATES_READ_OPERATION
            | REMOTE_PAIRING_PERMISSION_SET_OPERATION
            | fed_module::INTRODUCE_OPERATION
            | VAULT_HOLD_CLEAR_OPERATION => {
                let hub =
                    self.state.peer_keys.lock().ok().and_then(|runtime| {
                        runtime.as_ref().map(|runtime| runtime.remote_pairing())
                    });
                fed_module::remote_pairing::handle(
                    hub.as_ref(),
                    caller.as_ref(),
                    &request.value,
                    allow_widening,
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            SHARED_PERMISSIONS_USE_OPERATION => {
                fleet_carrier::handle_shared_permissions_use(
                    self.state.fleet_carrier.get(),
                    caller.as_ref(),
                    &request.value,
                    allow_widening,
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            REPLACEMENT_READ_OPERATION => {
                replacement::handle_read(Some(store.clone()), caller.as_ref(), &request.value).await
            }
            REPLACEMENT_WATCH_OPERATION => {
                let runtime = self
                    .state
                    .peer_keys
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                replacement::handle_watch(
                    Some(store.clone()),
                    runtime,
                    caller.as_ref(),
                    &request.value,
                    &ctx,
                )
                .await
            }
            REPLACEMENT_KEEP_OPERATION => {
                replacement::handle_keep(
                    Some(store.clone()),
                    caller.as_ref(),
                    &request.value,
                    self.state.module_handle.get(),
                    &ctx,
                )
                .await
            }
            PAIRING_CANDIDATES_READ_OPERATION | UNPAIR_OPERATION => {
                let outcome = computer_pairing::handle_value(
                    self.state.local_pairing.get(),
                    caller.as_ref(),
                    &request.value,
                )
                .await;
                if request.method == UNPAIR_OPERATION
                    && matches!(outcome, HandlerOutcome::Response(_))
                {
                    if let Some(runtime) = self
                        .state
                        .peer_keys
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .as_ref()
                    {
                        runtime.management_signals().pairing_changed();
                    }
                }
                outcome
            }
            PUSH_SUBMIT_OPERATION
            | PUSH_TARGETS_READ_OPERATION
            | PAIRED_DEVICES_READ_OPERATION
            | DEVICES_READ_OPERATION => {
                let reader = self
                    .state
                    .push_device_reader
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if request.method == DEVICES_READ_OPERATION {
                    let runtime = self
                        .state
                        .peer_keys
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    devices_read::handle_value(
                        runtime.as_ref(),
                        caller.as_ref(),
                        &request.value,
                        self.state.held_listen_addr(),
                        self.state
                            .candidate_updates
                            .get()
                            .map(devices_read::lan_addrs_from_candidates),
                    )
                    .await
                } else if request.method == PUSH_TARGETS_READ_OPERATION {
                    let runtime = self
                        .state
                        .peer_keys
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    push_targets::handle_value(
                        reader.as_ref(),
                        runtime.as_ref(),
                        caller.as_ref(),
                        &request.value,
                    )
                    .await
                } else if request.method == PAIRED_DEVICES_READ_OPERATION {
                    let keypair = self
                        .state
                        .device_keypair
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let runtime = self
                        .state
                        .peer_keys
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    paired_devices_read::handle_value(
                        runtime.as_ref(),
                        keypair.as_deref(),
                        caller.as_ref(),
                        &request.value,
                    )
                    .await
                } else {
                    push_submit::handle_value(reader.as_ref(), caller.as_ref(), &request.value)
                        .await
                }
            }
            secret_ops::ENROLL
            | secret_ops::LOGIN
            | RENAME_OPERATION
            | secret_ops::SELF_REMOVAL_PREVIEW
            | secret_ops::REMOVE
            | secret_ops::WITHDRAW
            | pair_join::MATERIAL
            | pair_join::PROOFS
            | pair_join::ADOPT
            | pair_join::ENROLL
            | pair_join::STATUS
            | pair_join::COPY
            | pair_join::CANCEL
            | fed_module::new_computer_join::CODE
            | fed_module::new_computer_join::MESSAGE
            | fed_module::new_computer_join::APPROVAL
            | fed_module::new_computer_join::ACCEPT
            | fed_module::new_computer_join::STOP => {
                secret_ops::handle(
                    self.state.secret_commands.get().cloned(),
                    &request.method,
                    caller.as_ref(),
                    request.value,
                )
                .await
            }
            fed_module::new_computer_join::START | pair_join::join_leave::LEAVE => {
                let route = ctx.route_handle();
                let context = self.state.secret_commands.get().cloned();
                let operator = |summary: fed_runtime::trust_confirmation::Question| async move {
                    let Some(handle) = self.state.module_handle.get() else {
                        return Err(subc_client_rs::OperatorConfirmError::PresenceUnavailable);
                    };
                    tokio::select! {
                        biased;
                        _ = ctx.cancelled() => Err(subc_client_rs::OperatorConfirmError::OperationInvalid),
                        answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
                    }
                };
                if request.method == pair_join::join_leave::LEAVE {
                    pair_join::join_leave::leave(context, caller.as_ref(), &request.value, operator)
                        .await
                } else {
                    fed_module::new_computer_join::start(
                        context,
                        caller.as_ref(),
                        &request.value,
                        operator,
                    )
                    .await
                }
            }
            secret_ops::REMOVAL_CANCEL => {
                let route = ctx.route_handle();
                secret_ops::cancel_removal(
                    self.state.secret_commands.get().cloned(),
                    caller.as_ref(),
                    &request.value,
                    |summary| async move {
                        match self.state.module_handle.get() {
                            Some(handle) => handle
                                .ask_operator(summary.enrollment(), &route)
                                .await
                                .map(drop),
                            None => Err(subc_client_rs::OperatorConfirmError::PresenceUnavailable),
                        }
                    },
                    ctx.cancelled(),
                )
                .await
            }
            removal_other::START
            | removal_other::STATE
            | removal_other::CONFIRM
            | removal_other::CANCEL => {
                removal_other_surface::handle_value(
                    self.state.removal_other.get(),
                    caller.as_ref(),
                    app_route.as_ref(),
                    &request.method,
                    &request.value,
                )
                .await
            }
            pair_join::ACCEPT_NEW_KEY => {
                let route = ctx.route_handle();
                pair_join::accept_new_key(
                    self.state.secret_commands.get().cloned(),
                    caller.as_ref(),
                    &request.value,
                    |summary| async move {
                        let Some(handle) = self.state.module_handle.get() else {
                            return Err(subc_client_rs::OperatorConfirmError::PresenceUnavailable);
                        };
                        tokio::select! {
                            biased;
                            _ = ctx.cancelled() => {
                                Err(subc_client_rs::OperatorConfirmError::OperationInvalid)
                            }
                            answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
                        }
                    },
                )
                .await
            }
            device_approvals::READ => {
                device_approvals::read(
                    self.state.device_approvals.get(),
                    caller.as_ref(),
                    &request.value,
                )
                .await
            }
            device_approvals::ANSWER => {
                if let Err(refusal) = device_approvals::authorize(caller.as_ref()) {
                    finish!(operation.clone(), refusal);
                }
                let route = ctx.route_handle();
                device_approvals::answer(
                    self.state.device_approvals.get(),
                    caller.as_ref(),
                    &request.value,
                    |summary| async move {
                        match self.state.module_handle.get() {
                            Some(handle) => handle
                                .ask_operator(summary.enrollment(), &route)
                                .await
                                .map(drop),
                            None => Err(subc_client_rs::OperatorConfirmError::PresenceUnavailable),
                        }
                    },
                    ctx.cancelled(),
                )
                .await
            }
            PUSH_DEVICE_READ_OPERATION => {
                let reader = self
                    .state
                    .push_device_reader
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                handle_local_push_device_read_value(
                    reader.as_ref(),
                    caller.as_ref(),
                    &request.value,
                )
                .await
            }
            _ => HandlerOutcome::Error {
                code: "fed_bad_request".to_string(),
                message: format!("unknown management method '{}'", request.method),
            },
        };
        finish!(operation, outcome);
    }

    async fn on_bind(
        &self,
        req: &subc_client_rs::RouteBindRequest,
    ) -> subc_client_rs::BindDecision {
        let route = (req.handle.channel, req.handle.epoch);
        {
            let mut peers = self.state.restore_peer_routes.lock().unwrap();
            peers.remove(&route);
            if restore_status::is_restore_peer_bind(req) {
                peers.insert(route, req.identity.harness.clone());
            }
        }
        {
            let mut apps = self.state.batch_app_routes.lock().unwrap();
            if let Some(old) = apps.remove(&route) {
                old.cancel();
            }
            if req
                .peer
                .operator_app
                .as_ref()
                .is_some_and(|stamp| stamp.app == removal_other_surface::DESKTOP_APP)
            {
                apps.insert(route, CancellationToken::new());
            }
        }
        self.state.push_callers.bind(req);
        subc_client_rs::BindDecision::accept()
    }

    async fn on_route_gone(&self, handle: &subc_client_rs::RouteHandle) {
        self.state
            .restore_peer_routes
            .lock()
            .unwrap()
            .remove(&(handle.channel, handle.epoch));
        if let Some(ended) = self
            .state
            .batch_app_routes
            .lock()
            .unwrap()
            .remove(&(handle.channel, handle.epoch))
        {
            ended.cancel();
        }
        self.state.push_callers.remove(handle);
    }

    async fn on_connection_end(&self, end: ConnectionEnd) {
        self.state.restore_peer_routes.lock().unwrap().clear();
        for (_, ended) in self.state.batch_app_routes.lock().unwrap().drain() {
            ended.cancel();
        }
        self.state.push_callers.clear();
        self.state.registration_teardown.connection_ended(end).await;
    }

    async fn on_hello_ack(&self, ack: &subc_protocol::ModuleHelloAckBody) {
        if let Some(registry) = self.state.presence.get() {
            registry.registration_changed();
        }
        let reads = fleet_carrier::Reads::of_service(&ack.subc_capabilities);
        self.state.service_reads.send_replace(Some(reads));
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

    async fn on_reconnected(
        &self,
        _handle: &subc_client_rs::ModuleHandle,
        _scope_sync: Option<Result<subc_client_rs::ScopeSyncReply, subc_client_rs::ScopeCallError>>,
    ) {
        self.state.registrations.send_modify(|count| *count += 1);
        if let Some(carrier) = self.state.fleet_carrier.get() {
            carrier.daemon_reconnected();
        }
    }

    fn config_declaration(&self) -> Option<subc_client_rs::config::ConfigDeclareRequest> {
        let settings = self.state.settings.as_ref()?;
        Some(fed_module::settings::declaration(&settings.user_file))
    }

    async fn config_review(
        &self,
        request: subc_client_rs::config::ConfigReviewRequest,
    ) -> subc_client_rs::config::ConfigReviewReply {
        let settings = self.state.settings.as_ref().expect("declared settings");
        fed_module::settings::review(&settings.module_id, &request, settings.flags)
    }

    async fn config_apply(
        &self,
        view: subc_client_rs::config::ConfigView,
    ) -> Result<(), Vec<String>> {
        let settings = self.state.settings.as_ref().expect("declared settings");
        settings.active.apply(&settings.module_id, view)
    }

    async fn config_files(&self) {
        let settings = self.state.settings.as_ref().expect("declared settings");
        settings
            .active
            .fallback(&settings.module_id, &settings.user_file)
            .await;
    }

    async fn on_config_state(&self, state: subc_client_rs::config::ConfigState) {
        if let Some(settings) = &self.state.settings {
            settings.active.daemon_state(state);
        }
    }

    async fn on_config_error(&self, error: subc_client_rs::config::ConfigError) {
        if let Some(settings) = &self.state.settings {
            settings.active.daemon_error(error);
        }
    }

    async fn health_answer(&self) -> subc_protocol::session::HealthAnswer {
        let (report, causes) = self.health_report_and_causes().await;
        subc_protocol::session::HealthAnswer::new(report).with_causes(causes)
    }

    /// The daemon is about to stop this module. Close serving admission so no
    /// new peer call starts; calls already admitted keep running, and the
    /// `ledgered_in_flight` gauge in `health` keeps the drain open until the
    /// mutating ones among them have recorded their outcome.
    async fn on_draining(
        &self,
        reason: subc_client_rs::RouteCloseReason,
        deadline: std::time::SystemTime,
    ) {
        let drain = self.state.health.serving_drain();
        if drain.begin_draining_for(&reason) {
            let deadline_unix_ms = deadline
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_millis());
            tracing::info!(target: "callosum", detail = ?reason, deadline_at_ms = deadline_unix_ms,
                count = drain.ledgered_in_flight(),
                "drain notice from the daemon: refusing new calls from peers; the count is the calls that still have to be recorded");
        }
        let store = self
            .state
            .store
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(store) = store {
            store.flush_read_summaries().await;
        }
    }
}

#[derive(Clone)]
struct PushDeviceReader {
    client: Client,
    base_url: Url,
    secrets: Arc<fed_module::secret_source::SecretSource>,
    renewal: Option<Arc<fed_module::rdv_renew::Renewal>>,
    #[cfg(test)]
    credential_loads: Arc<std::sync::atomic::AtomicUsize>,
}

/// A panicked load comes back as an ordinary load error, which the push device
/// read answers with its usual `fed_target_unavailable` refusal.
async fn load_push_credential_with<T: Send + 'static>(
    load: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    // Store reads can touch disk, so keep them off the async worker.
    run_blocking(PUSH_CREDENTIAL_LOAD, load)
        .await
        .map_err(|failed| failed.to_string())
}

const PUSH_CREDENTIAL_LOAD: &str = "credential load";

async fn load_push_credential(
    secrets: Arc<fed_module::secret_source::SecretSource>,
) -> Result<fed_module::rdv_control::RendezvousCredential, String> {
    load_push_credential_with(move || secrets.authentication_credential())
        .await
        .and_then(|loaded| loaded)
}

impl PushDeviceReader {
    fn from_rendezvous(
        config: &fed_core::profile::RendezvousConfig,
        secrets: Arc<fed_module::secret_source::SecretSource>,
        renewal: Option<Arc<fed_module::rdv_renew::Renewal>>,
    ) -> Result<Self, String> {
        let mut reader = Self::from_control_url(&config.control_url, secrets)?;
        reader.renewal = renewal;
        Ok(reader)
    }

    fn from_control_url(
        control_url: &str,
        secrets: Arc<fed_module::secret_source::SecretSource>,
    ) -> Result<Self, String> {
        let mut base_url =
            Url::parse(control_url).map_err(|error| format!("invalid rendezvous URL: {error}"))?;
        let scheme = match base_url.scheme() {
            "wss" => "https",
            "ws" => "http",
            scheme => return Err(format!("unsupported rendezvous URL scheme '{scheme}'")),
        };
        base_url
            .set_scheme(scheme)
            .map_err(|_| "could not convert rendezvous URL to HTTP".to_string())?;
        base_url.set_path("/v1/push/device/");
        base_url.set_query(None);
        base_url.set_fragment(None);
        // Redirects are not followed: a redirect is the rendezvous endpoint's
        // own answer, and following a push submission would resend it or let
        // the redirect target's outcome replace whether the first endpoint
        // already dispatched the push.
        let client = cortexkit_fed_client::internet::http_client_builder()
            .timeout(PUSH_DEVICE_READ_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            // Each request gets a connection of its own. An idle one can die
            // unnoticed, above all while this computer sleeps, and a push sent
            // on it would fail only after the timeout. Nobody could send it
            // again then without risking that it arrives twice.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|error| format!("could not build push device HTTP client: {error}"))?;
        Ok(Self {
            client,
            base_url,
            secrets,
            renewal: None,
            #[cfg(test)]
            credential_loads: Default::default(),
        })
    }

    async fn credential(&self) -> Result<fed_module::rdv_control::RendezvousCredential, String> {
        #[cfg(test)]
        self.credential_loads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        load_push_credential(self.secrets.clone()).await
    }

    async fn read(&self, target_x25519_pubkey_hex: &str) -> Result<Vec<u8>, String> {
        let url = self.device_url(target_x25519_pubkey_hex)?;
        let credential = self.credential().await?;
        let response = self
            .send_with_renewal_check(&credential.device_token, false, || {
                self.client.get(url.clone())
            })
            .await;
        Self::read_reply(response).await
    }

    fn device_url(&self, target: &str) -> Result<Url, String> {
        validate_target_x25519_pubkey_hex(target)?;
        self.base_url
            .join(target)
            .map_err(|error| format!("could not build push device URL: {error}"))
    }

    async fn read_with_bearer(&self, target: &str, bearer: &str) -> Result<Vec<u8>, String> {
        let response = self
            .client
            .get(self.device_url(target)?)
            .bearer_auth(bearer)
            .send()
            .await;
        Self::read_reply(response).await
    }

    async fn read_reply(
        response: Result<reqwest::Response, reqwest::Error>,
    ) -> Result<Vec<u8>, String> {
        let response = response.map_err(|error| format!("push device request failed: {error}"))?;
        if response.status() != StatusCode::OK {
            return Err(format!(
                "push device request returned HTTP {}",
                response.status().as_u16()
            ));
        }
        let mut response = response;
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if chunk.len() <= PUSH_DEVICE_REPLY_LIMIT - body.len() => {
                    body.extend_from_slice(&chunk);
                }
                Ok(Some(_)) => {
                    return Err(format!(
                        "push device response exceeds the {PUSH_DEVICE_REPLY_LIMIT}-byte limit"
                    ));
                }
                Ok(None) => break,
                Err(error) => {
                    return Err(format!("could not read push device response: {error}"));
                }
            }
        }
        validate_push_device_reply(&body)?;
        Ok(body)
    }
}

const EFFECT_STATUS_LOOKUP: &str = "effect status lookup";
const ACCOUNT_CREDENTIAL_READ: &str = "account credential read";

async fn local_effect_status(store: Arc<FedStore>, value: Value) -> HandlerOutcome {
    blocking_management_read(EFFECT_STATUS_LOOKUP, move || {
        handle_local_effect_status_value(&store, &value)
    })
    .await
}

async fn local_account_read(
    value: Value,
    source: Option<Arc<fed_module::secret_source::SecretSource>>,
) -> HandlerOutcome {
    blocking_management_read(ACCOUNT_CREDENTIAL_READ, move || {
        handle_local_account_read_value(&value, source.as_deref())
    })
    .await
}

fn handle_local_account_read_value(
    value: &Value,
    source: Option<&fed_module::secret_source::SecretSource>,
) -> HandlerOutcome {
    if let Err(message) = validate_local_account_read(value) {
        return HandlerOutcome::Error {
            code: "fed_bad_request".to_string(),
            message,
        };
    }
    let Some(source) = source else {
        return local_account_not_enrolled();
    };
    match source.account_id() {
        Ok(Some(account_id)) => HandlerOutcome::Response(
            serde_json::to_vec(&serde_json::json!({ "account_id": account_id }))
                .expect("account read response serialization cannot fail"),
        ),
        Ok(None) => match source.deleted_account_id() {
            Ok(Some(account_id)) => HandlerOutcome::ErrorWithDetail {
                code: "account_deleted".to_string(),
                message: "this computer's CortexKit account was deleted".to_string(),
                detail: serde_json::json!({"account_id": account_id}),
            },
            Ok(None) => local_account_not_enrolled(),
            Err(error) => HandlerOutcome::Error {
                code: "credential_invalid".to_string(),
                message: format!("could not read the deleted account record: {error}"),
            },
        },
        Err(error) => HandlerOutcome::Error {
            code: "credential_invalid".to_string(),
            message: format!("could not read the local rendezvous credential: {error}"),
        },
    }
}

fn local_account_not_enrolled() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "not_enrolled".to_string(),
        message: "this device has no enrolled account credential".to_string(),
    }
}

async fn handle_local_push_device_read_value(
    reader: Option<&PushDeviceReader>,
    caller: Option<&subc_protocol::Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(refusal) = push_submit::authorize_caller(caller, PUSH_DEVICE_READ_OPERATION) {
        return refusal;
    }
    let Some(reader) = reader else {
        return HandlerOutcome::Error {
            code: "fed_target_unavailable".to_string(),
            message: "rendezvous push device read is unavailable".to_string(),
        };
    };
    let target_x25519_pubkey_hex = match parse_local_push_device_read_value(value) {
        Ok(target) => target,
        Err(message) => {
            return HandlerOutcome::Error {
                code: "fed_bad_request".to_string(),
                message,
            };
        }
    };
    match read_push_device(Some(reader), &target_x25519_pubkey_hex).await {
        Ok(body) => HandlerOutcome::Response(body),
        Err(error) => error,
    }
}

async fn read_push_device(
    reader: Option<&PushDeviceReader>,
    target: &str,
) -> Result<Vec<u8>, HandlerOutcome> {
    let reader = reader.ok_or_else(push_device_read_unavailable)?;
    reader.read(target).await.map_err(push_device_lookup_error)
}

fn push_device_lookup_error(error: String) -> HandlerOutcome {
    tracing::warn!(target: "callosum", %error,
        "could not read the devices that can receive a push");
    push_device_read_unavailable()
}

fn push_device_read_unavailable() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_target_unavailable".to_string(),
        message: "could not read push device state".to_string(),
    }
}

fn local_management_method(value: &Value) -> Result<String, String> {
    value
        .as_object()
        .and_then(|object| object.get("method"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "request body must carry a string 'method'".to_string())
}

fn validate_local_account_read(value: &Value) -> Result<(), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "request body must be an object".to_string())?;
    if object.get("method").and_then(Value::as_str) != Some(ACCOUNT_READ_OPERATION) {
        return Err(format!("method must be {ACCOUNT_READ_OPERATION}"));
    }
    match object.get("params").and_then(Value::as_object) {
        None => Err("params must be an object".to_string()),
        Some(params) if !params.is_empty() => Err("params must be empty".to_string()),
        Some(_) => Ok(()),
    }
}

fn decode_management_body(body: &[u8]) -> Result<Value, String> {
    #[cfg(test)]
    tests::count_management_decode();
    serde_json::from_slice(body).map_err(|error| format!("request body must be JSON: {error}"))
}

struct LocalManagementRequest {
    value: Value,
    method: String,
}

impl LocalManagementRequest {
    fn decode(body: &[u8]) -> Result<Self, String> {
        let value = decode_management_body(body)?;
        let method = local_management_method(&value)?;
        Ok(Self { value, method })
    }
}

fn parse_local_push_device_read_value(value: &Value) -> Result<String, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "request body must be an object".to_string())?;
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| "request body must carry a string 'method'".to_string())?;
    if method != PUSH_DEVICE_READ_OPERATION {
        return Err(format!("unknown management method '{method}'"));
    }
    let target = object
        .get("params")
        .and_then(Value::as_object)
        .and_then(|params| params.get("target_x25519_pubkey_hex"))
        .and_then(Value::as_str)
        .ok_or_else(|| "params.target_x25519_pubkey_hex must be a string".to_string())?;
    validate_target_x25519_pubkey_hex(target)?;
    Ok(target.to_string())
}

fn validate_target_x25519_pubkey_hex(value: &str) -> Result<(), String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "params.target_x25519_pubkey_hex must be exactly 32 bytes of lowercase hex".to_string(),
        );
    }
    // A small-order point is not a key any device holds, so no real device
    // can be the target of a push addressed to it: refuse it here rather than
    // forward it to the relay.
    fed_core::identity::PublicKey::from_hex(value).map_err(|error| {
        format!("params.target_x25519_pubkey_hex is not a usable device key: {error}")
    })?;
    Ok(())
}

#[cfg(test)]
mod push_target_key_tests;

#[cfg(test)]
mod peer_keys_vectors_tests;

fn validate_push_device_reply(body: &[u8]) -> Result<(), String> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| format!("push device response was not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "push device response must be an object".to_string())?;
    let state = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| "push device response must carry a string 'state'".to_string())?;
    let reason = object.get("reason");
    match state {
        "no_device" | "needs_reenrollment" | "no_route" => {
            let valid_reason = match (state, reason) {
                (_, None) => true,
                ("no_device", Some(value)) => value.as_str() == Some("wrong_key_field"),
                ("no_route", Some(value)) => value.as_str() == Some("delivery_fenced"),
                _ => false,
            };
            if !valid_reason
                || object.contains_key("push_seal_pubkey")
                || object.contains_key("routes")
            {
                return Err(format!(
                    "push device response carried an invalid '{state}' body"
                ));
            }
        }
        "ready" => {
            if reason.is_some()
                || !object
                    .get("push_seal_pubkey")
                    .and_then(Value::as_str)
                    .is_some_and(|key| fed_core::identity::PublicKey::from_hex(key).is_ok())
            {
                return Err(
                    "push device ready response must carry a usable sealing key and no reason"
                        .into(),
                );
            }
            if object
                .get("routes")
                .and_then(Value::as_array)
                .is_none_or(|routes| {
                    routes.is_empty()
                        || routes.iter().any(|route| {
                            !route
                                .get("environment")
                                .and_then(Value::as_str)
                                .is_some_and(push_submit::is_token_issuer)
                                || route
                                    .get("platform_token")
                                    .and_then(Value::as_str)
                                    .is_none_or(str::is_empty)
                        })
                })
            {
                return Err("push device ready response must carry deliverable routes".into());
            }
        }
        _ => {
            return Err(format!(
                "push device response carried unknown state '{state}'"
            ))
        }
    }
    Ok(())
}

#[cfg(test)]
mod push_device_live_states_tests;
fn handle_local_effect_status_value(store: &FedStore, value: &Value) -> HandlerOutcome {
    let effect = match parse_local_effect_status_value(value) {
        Ok(effect) => effect,
        Err(message) => {
            return HandlerOutcome::Error {
                code: "fed_bad_request".to_string(),
                message,
            };
        }
    };

    let response = match store.send_log_get(&effect) {
        Ok(row) => {
            local_effect_status_response(row, &effect.incarnation, store.effect_incarnation())
        }
        Err(e) => {
            tracing::error!(target: "callosum", error = %e,
                "could not look up a call in the send log to answer for its outcome");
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
                // send log retained a large terminal body. A body over
                // the cap is left out, and `outcome_omitted` says so: without
                // it a caller could not tell that answer from a recorded row
                // that has no body at all.
                if let Some(body) = row.outcome_body {
                    if body.len() <= LOCAL_STATUS_BODY_CAP {
                        let outcome = serde_json::from_slice(&body).unwrap_or_else(|_| {
                            serde_json::Value::String(String::from_utf8_lossy(&body).into_owned())
                        });
                        obj.insert("outcome".into(), outcome);
                    } else {
                        obj.insert(
                            "outcome_omitted".into(),
                            serde_json::Value::String("too_large".into()),
                        );
                    }
                }
                serde_json::Value::Object(obj)
            }
            "not_sent" | "ambiguous" => serde_json::json!({ "status": row.state }),
            _ => serde_json::json!({ "status": "unknown" }),
        },
    }
}

#[cfg(test)]
mod effect_status_outcome_cap_tests;

fn parse_local_effect_status_value(value: &Value) -> Result<EffectRef, String> {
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

/// A probe takes one flag, so `--subc` still selects serve mode wherever it appears.
fn is_probe(flag: &str) -> bool {
    let mut args = std::env::args_os().skip(1);
    matches!((args.next(), args.next()), (Some(only), None) if only == flag)
}

/// The exact bytes the `--manifest` probe prints: the registration manifest
/// the way serve mode sends it in HELLO (compact `serde_json`), built without
/// opening a store, reading config, or contacting a vault or daemon.
fn manifest_probe_output() -> Result<String, String> {
    serde_json::to_string(&local_manifest("callosum"))
        .map_err(|error| format!("manifest serialization failed: {error}"))
}

/// A probe succeeds only if its whole machine-readable document was delivered.
fn print_probe(document: Result<String, String>) -> ExitCode {
    match document.and_then(|json| {
        cortexkit_cli_output::write_all(json.as_bytes())
            .map_err(|error| format!("output failed: {error}"))
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            cortexkit_cli_output::errln!("ck-callosum: {error}");
            ExitCode::FAILURE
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

#[cfg(test)]
#[path = "../../fed-base/src/source_scan.rs"]
mod source_scan;

#[cfg(test)]
#[path = "serve_supervision_tests.rs"]
mod serve_supervision;

#[cfg(test)]
#[path = "replacement_vectors_tests.rs"]
mod replacement_vectors_tests;

#[cfg(test)]
mod account_devices_vectors_tests;

#[cfg(test)]
mod removal_other_surface_tests;

#[cfg(test)]
mod tests {
    #[path = "local_management_policy_tests.rs"]
    mod local_management_policy_tests;
    #[path = "management_request_pools_tests.rs"]
    mod management_request_pools_tests;

    #[tokio::test]
    async fn rotated_push_credential_is_loaded_on_the_next_request() {
        let root = temp_dir("push-token-rotation");
        let reader = test_push_device_reader("ws://127.0.0.1:9/v1/ws", &root);
        let first = load_push_credential(reader.secrets.clone()).await.unwrap();
        assert_eq!(first.device_token, "test-device-bearer");
        let mut rotated = first;
        rotated.device_token = "rotated-test-bearer".into();
        reader.secrets.replace_for_test(rotated).unwrap();
        let second = load_push_credential(reader.secrets.clone()).await.unwrap();
        assert_eq!(second.device_token, "rotated-test-bearer");
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn push_requests_retry_once_for_401_on_a_replaced_bearer() {
        use tokio::io::AsyncWriteExt;
        let target = "ab".repeat(32);
        let submission = json!({"method":PUSH_SUBMIT_OPERATION,"params":{
            "target_x25519_pubkey_hex":target,"environment":"sandbox",
            "sealed_payload_base64":"AgICAgICAgICAg==","kind":"delivery",
            "collapse_id":"retry-test","interruption_level":"active"
        }});
        let caller = subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        };
        for submit in [true, false] {
            for (status, rotate, retry, second) in [
                ("401 Unauthorized", true, true, "200 OK"),
                ("401 Unauthorized", true, true, "401 Unauthorized"),
                ("401 Unauthorized", false, false, ""),
                ("503 Unavailable", true, false, ""),
            ] {
                let root = temp_dir("push-racing-credential");
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
                let reader = test_push_device_reader(&url, &root);
                let secrets = reader.secrets.clone();
                let response = if submit {
                    r#"{"ok":true}"#
                } else {
                    r#"{"state":"no_route"}"#
                };
                let cloud = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let (headers, body) = read_push_fixture_request(&mut stream).await;
                    assert!(headers
                        .to_ascii_lowercase()
                        .contains("authorization: bearer test-device-bearer\r\n"));
                    if rotate {
                        assert!(secrets
                            .renew_token("test-device-bearer", "new-bearer".into())
                            .unwrap());
                    }
                    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    drop(stream);
                    if retry {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let (retry_headers, retry_body) =
                            read_push_fixture_request(&mut stream).await;
                        assert!(retry_headers
                            .to_ascii_lowercase()
                            .contains("authorization: bearer new-bearer\r\n"));
                        assert_eq!(headers.lines().next(), retry_headers.lines().next());
                        assert_eq!(body, retry_body);
                        stream.write_all(format!("HTTP/1.1 {second}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).as_bytes()).await.unwrap();
                    }
                    assert!(
                        tokio::time::timeout(Duration::from_millis(50), listener.accept())
                            .await
                            .is_err(),
                        "unexpected extra push attempt"
                    );
                });
                if submit {
                    let reply = response_value(
                        push_submit::handle_value(Some(&reader), Some(&caller), &submission).await,
                    );
                    assert_eq!(
                        reply["ok"],
                        retry && second == "200 OK",
                        "submit status {status}, replaced bearer {rotate}"
                    );
                } else {
                    let reply = reader.read(&target).await;
                    assert_eq!(
                        reply.is_ok(),
                        retry && second == "200 OK",
                        "read status {status}, replaced bearer {rotate}"
                    );
                }
                tokio::time::timeout(Duration::from_secs(30), cloud)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    reader
                        .credential_loads
                        .load(std::sync::atomic::Ordering::Relaxed),
                    1 + usize::from(status.starts_with("401"))
                );
                drop(reader);
                std::fs::remove_dir_all(root).ok();
            }
        }
    }

    #[tokio::test]
    async fn push_management_requests_reuse_the_routing_decode() {
        let target = "ab".repeat(32);
        MANAGEMENT_DECODES.with(|count| count.set(0));
        let parsed = LocalManagementRequest::decode(&push_device_read_request(&target)).unwrap();
        assert_eq!(
            parse_local_push_device_read_value(&parsed.value).unwrap(),
            target
        );
        MANAGEMENT_DECODES.with(|count| assert_eq!(count.get(), 1));
        MANAGEMENT_DECODES.with(|count| count.set(0));
        let body = serde_json::to_vec(&serde_json::json!({"method": PUSH_SUBMIT_OPERATION, "params": {
            "target_x25519_pubkey_hex": target, "environment": "sandbox", "sealed_payload_base64": "AQ==",
            "kind": "delivery", "collapse_id": "thread:1", "interruption_level": "active"
        }})).unwrap();
        let parsed = LocalManagementRequest::decode(&body).unwrap();
        assert!(
            matches!(push_submit::handle_value(None, None, &parsed.value).await, HandlerOutcome::Error { code, .. } if code == "fed_not_authorized")
        );
        MANAGEMENT_DECODES.with(|count| assert_eq!(count.get(), 1));
    }
    #[test]
    fn effect_status_management_request_decodes_once() {
        MANAGEMENT_DECODES.with(|count| count.set(0));
        let effect = EffectRef {
            incarnation: "current".into(),
            seq: 7,
        };
        let parsed = LocalManagementRequest::decode(&request(&effect)).unwrap();
        assert_eq!(parsed.method, "fed.effect_status");
        assert_eq!(
            parse_local_effect_status_value(&parsed.value).unwrap(),
            effect
        );
        MANAGEMENT_DECODES.with(|count| {
            assert_eq!(
                count.get(),
                1,
                "management request was decoded more than once"
            )
        });
        assert!(LocalManagementRequest::decode(b"{").is_err());
        assert!(LocalManagementRequest::decode(br#"{}"#).is_err());
        assert!(LocalManagementRequest::decode(br#"{"method":1}"#).is_err());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn credential_load_does_not_block_other_async_requests() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (heartbeat_tx, heartbeat_rx) = tokio::sync::oneshot::channel();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            heartbeat_rx.await.unwrap();
            let _ = ack_tx.send(());
        });
        std::thread::spawn(move || {
            let bound = Duration::from_secs(30);
            let progressed = entered_rx.recv_timeout(bound).is_ok()
                && heartbeat_tx.send(()).is_ok()
                && ack_rx.recv_timeout(bound).is_ok();
            release_tx.send(()).unwrap();
            result_tx.send(progressed).unwrap();
        });
        let work = tokio::spawn(async move {
            load_push_credential_with(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
            .await
            .unwrap();
        });
        let progressed = result_rx.await.unwrap();
        work.await.unwrap();
        assert!(
            progressed,
            "credential loading blocked the async heartbeat until the file was released"
        );
    }

    fn refusal_code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    /// A panic inside a management read's blocking closure answers
    /// `fed_internal` rather than panicking the management handler. Each read
    /// is first run unarmed, so the test also shows the panic is what changed
    /// the answer.
    #[tokio::test]
    async fn panicked_management_reads_answer_fed_internal() {
        use fed_module::blocking::fault;
        let root = temp_dir("join-error-reads");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 7,
        };
        let status_value = LocalManagementRequest::decode(&request(&effect))
            .unwrap()
            .value;
        let account_value = json!({"method": ACCOUNT_READ_OPERATION, "params": {}});

        assert!(matches!(
            local_effect_status(Arc::clone(&store), status_value.clone()).await,
            HandlerOutcome::Response(_)
        ));
        assert_eq!(
            refusal_code(local_account_read(account_value.clone(), None).await),
            "not_enrolled"
        );
        assert_eq!(
            refusal_code(local_peer_keys_read(None, None).await),
            "fed_not_ready"
        );

        for label in [
            EFFECT_STATUS_LOOKUP,
            ACCOUNT_CREDENTIAL_READ,
            PEER_KEYS_LOOKUP,
        ] {
            fault::arm_panic(label);
        }
        assert_eq!(
            refusal_code(local_effect_status(Arc::clone(&store), status_value).await),
            "fed_internal"
        );
        assert_eq!(
            refusal_code(local_account_read(account_value, None).await),
            "fed_internal"
        );
        assert_eq!(
            refusal_code(local_peer_keys_read(None, None).await),
            "fed_internal"
        );
        for label in [
            EFFECT_STATUS_LOOKUP,
            ACCOUNT_CREDENTIAL_READ,
            PEER_KEYS_LOOKUP,
        ] {
            assert_eq!(
                fault::pending(label),
                0,
                "{label} never reached run_blocking"
            );
        }
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    /// A panicked credential load is an ordinary load error, so a push device
    /// read answers its usual `fed_target_unavailable` refusal.
    #[tokio::test]
    async fn panicked_push_credential_load_answers_target_unavailable() {
        use fed_module::blocking::fault;
        let root = temp_dir("join-error-push-credential");
        let reader = test_push_device_reader("ws://127.0.0.1:9/v1/ws", &root);
        fault::arm_panic(PUSH_CREDENTIAL_LOAD);
        let error = load_push_credential(reader.secrets.clone())
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "credential load task panicked: injected panic in the credential load blocking task"
        );
        fault::arm_panic(PUSH_CREDENTIAL_LOAD);
        let refusal = read_push_device(Some(&reader), &"ab".repeat(32))
            .await
            .unwrap_err();
        assert_eq!(refusal_code(refusal), "fed_target_unavailable");
        assert_eq!(fault::pending(PUSH_CREDENTIAL_LOAD), 0);
        std::fs::remove_dir_all(root).ok();
    }
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

    /// Runs once, inside the startup tombstone replay before its first
    /// append, so a test can hold the replay at that point.
    static STARTUP_REPLAY_HOOK: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
        std::sync::Mutex::new(None);

    pub(super) fn run_startup_replay_hook() {
        if let Some(hook) = STARTUP_REPLAY_HOOK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            hook();
        }
    }

    thread_local! {
        /// How many times this thread decoded a management request body, so
        /// a test can prove one request is parsed once and not per handler.
        static MANAGEMENT_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn count_management_decode() {
        MANAGEMENT_DECODES.with(|count| count.set(count.get() + 1));
    }

    fn handle_local_effect_status(store: &FedStore, body: &[u8]) -> HandlerOutcome {
        match decode_management_body(body) {
            Ok(value) => handle_local_effect_status_value(store, &value),
            Err(message) => HandlerOutcome::Error {
                code: "fed_bad_request".into(),
                message,
            },
        }
    }

    async fn handle_local_push_device_read(
        reader: &PushDeviceReader,
        body: &[u8],
    ) -> HandlerOutcome {
        match decode_management_body(body) {
            Ok(value) => {
                handle_local_push_device_read_value(
                    Some(reader),
                    Some(&subc_protocol::Principal::Reserved {
                        module_id: "prefrontal".to_string(),
                    }),
                    &value,
                )
                .await
            }
            Err(message) => HandlerOutcome::Error {
                code: "fed_bad_request".into(),
                message,
            },
        }
    }

    #[tokio::test(start_paused = true)]
    async fn module_teardown_waits_for_advertiser_mapping_delete() {
        let (entered, entering) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let deletion = tokio::spawn(async move {
            let _ = entered.send(());
            let _ = released.await;
        });
        entering.await.unwrap();
        let teardown = tokio::spawn(await_advertiser_shutdown(deletion));
        tokio::task::yield_now().await;
        assert!(
            !teardown.is_finished(),
            "module teardown must wait for advertiser mapping deletion"
        );
        release.send(()).unwrap();
        teardown.await.unwrap();
        let start = tokio::time::Instant::now();
        await_advertiser_shutdown(tokio::spawn(std::future::pending())).await;
        assert_eq!(
            start.elapsed(),
            fed_module::rdv_control::ADVERTISER_SHUTDOWN_TIMEOUT,
            "mute advertiser deletion must be bounded by the teardown budget"
        );
    }

    /// A phone's engine choice (`route.select_engine`) names colliculus's own
    /// consumers, which list callosum as a selector, so callosum declares no
    /// routing consumer of its own. Which phone may select is decided by its
    /// permission list here, not by a consumer name.
    #[test]
    fn local_manifest_declares_no_routing_consumer() {
        let wire = serde_json::to_value(local_manifest("callosum")).unwrap();
        assert!(wire
            .get("role_declarations")
            .is_none_or(|declarations| declarations.get("routing/v1").is_none()));
    }

    /// Trust tier and bindings became optional in the protocol and the
    /// daemon reads neither, so nothing but this test holds each in its
    /// true direction: first-party is declared; bindings are absent because
    /// the only storage scope the enum can express (`Project`) is false of a
    /// per-machine store. Deleting the tier setter reddens; reinstating a
    /// bindings block reddens. Nowhere else in the suite does either.
    #[test]
    fn local_manifest_declares_first_party_and_no_false_storage_scope() {
        let manifest = local_manifest("callosum");
        assert_eq!(manifest.trust_tier, Some(TrustTier::FirstParty));
        // Omitted counts as hosting third-party code, which withholds the mark.
        assert_eq!(manifest.hosts_third_party_code, Some(false));
        assert!(
            manifest.bindings.is_none(),
            "a per-machine store cannot be declared with a project-only scope enum"
        );
        let wire = serde_json::to_value(&manifest).unwrap();
        assert_eq!(wire["trust_tier"], "first_party");
        assert_eq!(wire["hosts_third_party_code"], false);
        assert!(
            wire.get("bindings").is_none_or(|v| v.is_null()),
            "bindings must be absent on the wire: {wire}"
        );
    }

    #[test]
    fn local_manifest_names_the_connected_devices_surface() {
        let wire = serde_json::to_value(local_manifest("callosum")).unwrap();
        assert_eq!(wire["display_name"], "Connected Devices");
        assert_eq!(wire["module_name"], "Callosum");
        assert_eq!(wire["icon"], "monitor-smartphone");
    }

    #[test]
    fn local_manifest_declares_bind_no_project() {
        let wire = serde_json::to_value(local_manifest("callosum")).unwrap();
        let mut expected = vec![
            "bind-no-project/v1",
            "peer-build/v1",
            "scope-on-behalf-of/v1",
            "flow-scopes/v1",
            "flow-identity-scopes/v1",
            "agent-run-scopes/v1",
            "scope-workdir/v1",
            "connected-devices/v1",
            "doctor/v1",
            "computer-read/v1",
            "computer-update/v1",
            "signature-list/v1",
            "push-seal/v3",
            "fleet-deny/v1",
            "fleet-resync-request/v1",
            subc_protocol::peer::CALLER_ATTESTATION_CAPABILITY,
            "fleet-computers-read/v1",
            "fleet-record-status-guards/v1",
            "hub-set-after-pairing/v1",
            "hub-move/v1",
            "hub-leave/v1",
            "presence-request/v1",
            "presence-request-any/v1",
            "replacement/v1",
            "presence-request-review/v1",
        ];
        if fed_module::presence::PRESENCE_WORDS_SERVED {
            expected.push("presence-request-words/v1");
        }
        if fed_module::presence::PRESENCE_RESULTS_SERVED {
            expected.push("presence-result/v1");
        }
        expected.push(subc_protocol::peer::OPERATOR_APP_CAPABILITY);
        expected.push(removal_other_surface::CAPABILITY);
        expected.push("account-move-asked/v1");
        expected.push("computer-add/v1");
        expected.push("computer-add-quiet-watch/v1");
        let provides = &wire["capabilities"]["provides"];
        assert_eq!(provides, &json!(expected));
        assert!(!provides
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry == "permission-recovery/v1"));
        assert_eq!(wire["capabilities"]["requires"], json!([]));
        assert_eq!(wire["capabilities"]["must_never_reach"], json!([]));
    }

    /// The local manifest declares exactly one self-signal, `Busy`, anchored
    /// to the `ledgered_in_flight` health gauge. Without it the daemon's drain
    /// does not wait for a peer's admitted mutating call and cuts it. This
    /// test fails if the declaration is removed or the gauge renamed.
    #[test]
    fn local_manifest_declares_busy_anchored_to_the_ledgered_in_flight_gauge() {
        let manifest = local_manifest("callosum");
        let signals = manifest
            .self_signals
            .as_ref()
            .expect("the local manifest must declare its Busy self-signal");
        assert_eq!(signals.len(), 1, "{signals:?}");
        assert_eq!(signals[0].kind, SelfSignalKind::Busy);
        assert_eq!(
            signals[0].anchored_to,
            SignalAnchor::HealthGauges {
                gauges: vec!["ledgered_in_flight".to_string()],
            }
        );
        assert_eq!(LEDGERED_IN_FLIGHT_GAUGE, "ledgered_in_flight");
    }

    /// The daemon and other modules read from the manifest which operations only
    /// read, which change something, and which may be watched. A watch also needs
    /// a surface that runs requests beside each other: a serial one would block
    /// every other management call behind the open watch.
    #[test]
    fn local_manifest_declares_each_operation_with_its_kind_and_delivery() {
        const WATCH: &str = "watch";
        let manifest = local_manifest("callosum");
        let wire = serde_json::to_value(&manifest).unwrap();
        assert!(
            matches!(
                manifest.provides.as_slice(),
                [ProviderRole::ManagementSurface { .. }]
            ),
            "callosum offers management operations and no tools"
        );
        assert_eq!(wire["provides"][0]["concurrency"], "module_managed");
        let operations = wire["provides"][0]["operations"].as_array().unwrap();
        for (name, kind) in [
            (hub_leave::LEAVE, "mutate"),
            (SHARING_SET_OPERATION, "mutate"),
            (device_access::READ, "query"),
            (device_access::WATCH, WATCH),
            (device_access::PREVIEW, "query"),
            (device_access::SAVE, "mutate"),
            (device_access::RESET, "mutate"),
            (restore_status::READ, "query"),
            (restore_status::WATCH, WATCH),
            (restore_status::TODO_SET, "mutate"),
            (computer_read::READ, "query"),
            (computer_read::WATCH, WATCH),
            (computer_read::NOTES, "query"),
            (computer_update::ACCEPT, "mutate"),
            (computer_update::START, "mutate"),
            (computer_update::WITHDRAW, "mutate"),
            (fed_module::DEVICE_NAMES_OPERATION, "query"),
            (ACCOUNT_READ_OPERATION, "query"),
            (PEER_KEYS_WATCH_OPERATION, WATCH),
            (PUSH_SUBMIT_OPERATION, "mutate"),
            (PUSH_TARGETS_READ_OPERATION, "query"),
            (PAIRED_DEVICES_READ_OPERATION, "query"),
            (PAIRED_DEVICES_WATCH_OPERATION, WATCH),
            (REMOTE_PROVIDERS_READ_OPERATION, "query"),
            (REMOTE_PROVIDERS_WATCH_OPERATION, WATCH),
            (secret_ops::ENROLL, "mutate"),
            (secret_ops::LOGIN, "mutate"),
            (secret_ops::SELF_REMOVAL_PREVIEW, "query"),
            (secret_ops::REMOVE, "mutate"),
            (secret_ops::REMOVAL_CANCEL, "mutate"),
            (secret_ops::WITHDRAW, "mutate"),
            (fed_module::new_computer_join::START, "mutate"),
            (fed_module::new_computer_join::CODE, "query"),
            (fed_module::new_computer_join::MESSAGE, "mutate"),
            (fed_module::new_computer_join::APPROVAL, "mutate"),
            (fed_module::new_computer_join::ACCEPT, "mutate"),
            (fed_module::new_computer_join::STOP, "mutate"),
            (pair_join::join_leave::LEAVE, "mutate"),
            (device_approvals::READ, "query"),
            (device_approvals::WATCH, WATCH),
            (device_approvals::ANSWER, "mutate"),
            (DEVICES_READ_OPERATION, "query"),
            (DEVICES_WATCH_OPERATION, WATCH),
            (PAIRING_QR_OPEN_OPERATION, "mutate"),
            (PAIRING_QR_WATCH_OPERATION, WATCH),
            (PAIRING_QR_CONFIRM_OPERATION, "mutate"),
            (PAIRING_QR_CANCEL_OPERATION, "mutate"),
            (PAIRING_CANDIDATES_READ_OPERATION, "query"),
            (PAIRING_CANDIDATES_WATCH_OPERATION, WATCH),
            (UNPAIR_OPERATION, "mutate"),
            (START_ANEW_OPERATION, "mutate"),
            (REPLACEMENT_READ_OPERATION, "query"),
            (REPLACEMENT_WATCH_OPERATION, WATCH),
            (REPLACEMENT_KEEP_OPERATION, "mutate"),
            (fleet_carrier::RECOVERY_HOLD, "mutate"),
            (fleet_carrier::RECOVERY_START, "mutate"),
            (fleet_carrier::RECOVERY_PREVIEW, "query"),
            (fleet_carrier::RECOVERY_OVERRIDE, "mutate"),
            (PAIRING_COMPUTER_OPEN_OPERATION, "mutate"),
            (computer_add::OPEN, "mutate"),
            (computer_add::CONFIRM, "mutate"),
            (computer_add::DECLINE, "mutate"),
            (computer_add::READ, "query"),
            (computer_add::WATCH, WATCH),
            (computer_add::TAKE_BACK, "mutate"),
            (PAIRING_COMPUTER_WATCH_OPERATION, WATCH),
            (PAIRING_COMPUTER_CONFIRM_OPERATION, "mutate"),
            (PAIRING_CANCEL_OPERATION, "mutate"),
        ] {
            let watched = kind == WATCH;
            let operation = operations
                .iter()
                .find(|operation| operation["name"] == name)
                .unwrap_or_else(|| panic!("{name} is not in the manifest"));
            let expected = if watched { "query" } else { kind };
            assert_eq!(operation["kind"], expected, "{name}");
            assert_eq!(wire["operation_delivery"][name] == WATCH, watched, "{name}");
            assert_eq!(manifest.is_watch_operation(name), watched, "{name}");
        }
        // The computer is the only writer of a device's switches.
        assert!(operations
            .iter()
            .all(|operation| operation["name"] != "callosum.declared_operation_set"));
    }

    #[test]
    fn restore_status_manifest_declares_phone_and_app_access_without_confirmation() {
        let manifest = serde_json::to_value(local_manifest("callosum")).unwrap();
        assert!(manifest["capabilities"]["provides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability == subc_protocol::peer::PEER_BUILD_CAPABILITY));
        let declarations = manifest["provider_declarations"]["callosum"]["phone_operations"]
            .as_array()
            .unwrap();
        assert!(manifest["capabilities"]["provides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability == computer_read::CAPABILITY));
        assert!(manifest["capabilities"]["provides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability == computer_update::CAPABILITY));
        assert_eq!(declarations.len(), 9);
        for name in [
            restore_status::READ,
            restore_status::WATCH,
            restore_status::TODO_SET,
            computer_read::READ,
            computer_read::WATCH,
            computer_read::NOTES,
            computer_update::ACCEPT,
            computer_update::START,
            computer_update::WITHDRAW,
        ] {
            let declaration = declarations.iter().find(|row| row["name"] == name).unwrap();
            assert_eq!(declaration["surface"], "management");
            assert_eq!(declaration["audience"], serde_json::json!(["phone", "app"]));
            for key in ["title", "description"] {
                assert!(declaration[key]
                    .as_str()
                    .is_some_and(|text| !text.is_empty()));
            }
            assert!(manifest["confirm_operations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|op| op != name));
        }
    }

    #[tokio::test]
    async fn restore_status_bind_authority_is_cleared_on_rebind_and_route_end() {
        let handler = test_handler();
        let handle = subc_client_rs::RouteHandle::detached(7, 3);
        let mut req = subc_client_rs::RouteBindRequest::new(
            handle,
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            subc_protocol::BindIdentity::new("fed-phone:test", "test"),
        )
        .with_principal(subc_protocol::Principal::Reserved {
            module_id: "callosum".into(),
        });
        let assert_bound = |bound: bool| {
            let routes = handler.state.restore_peer_routes.lock().unwrap();
            assert_eq!(
                routes.get(&(7, 3)).map(String::as_str),
                bound.then_some("fed-phone:test")
            );
            assert!(!routes.contains_key(&(7, 4)));
        };
        req.peer.peer_build = Some(subc_protocol::BUILD_CLASS_PRODUCTION.into());
        handler.on_bind(&req).await;
        assert_bound(true);
        req.peer.peer_build = None;
        handler.on_bind(&req).await;
        assert_bound(false);
        req.peer.peer_build = Some(subc_protocol::BUILD_CLASS_PRODUCTION.into());
        handler.on_bind(&req).await;
        assert_bound(true);
        handler.on_route_gone(&handle).await;
        assert_bound(false);
    }

    /// Drive `callosum.pairing_qr_cancel` through the real management dispatch,
    /// route principal lookup and store, on a bound store with active windows.
    #[tokio::test]
    async fn pairing_qr_cancel_dispatch_reaches_store_and_checks_caller() {
        use fed_core::identity::DeviceKeypair;
        use subc_client_rs::test_support::ModuleHarness;
        use subc_client_rs::{RouteBindRequest, RouteHandle};
        use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

        fn now_ms() -> u64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        }

        let root = temp_dir("qr-cancel-dispatch");
        let desc = descriptor(&root);
        let cortexkit_store_types::StorageBackend::Sqlite { path } = &desc.backend else {
            unreachable!("test descriptor uses sqlite")
        };
        let db_path = PathBuf::from(path);
        let store = Arc::new(FedStore::open(&desc).unwrap());
        store
            .set_enrollment_fields(&[
                ("account_id", json!("account-qr-cancel")),
                (
                    "account_signing_key",
                    json!({"key_id":"k1","ed25519_pubkey_hex":"11".repeat(32)}),
                ),
            ])
            .unwrap();
        store
            .qr_select_credential(Some(&root.join("credential.json")), now_ms())
            .unwrap();
        let binding = store.qr_account_binding().unwrap().unwrap();
        let phone = DeviceKeypair::generate().unwrap().public();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("INSERT INTO qr_account_snapshot VALUES (1, ?1)", [&binding])
            .unwrap();
        conn.execute(
            "INSERT INTO qr_account_devices (peer_pubkey_hex, name) VALUES (?1, 'Phone')",
            [phone.to_hex()],
        )
        .unwrap();

        let seed_window = |state: &str| -> i64 {
            let now = now_ms() as i64;
            conn.execute(
                "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state) VALUES (randomblob(32), 'phone', 'mobile', ?1, ?2, 'open')",
                rusqlite::params![now, now + 300_000],
            )
            .unwrap();
            let id = conn.last_insert_rowid();
            if state != "open" {
                assert!(store.qr_claim(id, phone, "192.0.2.1:80", now_ms()).unwrap());
                if state == "pending" {
                    assert!(store.qr_pending(id, &[7u8; 32]).unwrap());
                }
            }
            id
        };

        let health = Arc::new(HealthState::default());
        let listener = bind_startup_listener(Some("127.0.0.1:0"), &health)
            .await
            .unwrap()
            .listener
            .unwrap();
        let pairing = fed_module::pairing_qr::PairingQr::from_store(
            db_path.clone(),
            Arc::clone(&store),
            Some(listener),
            health,
        );
        let handler = test_handler();
        *handler.state.store.lock().unwrap() = Some(Arc::clone(&store));
        assert!(handler.state.pairing_qr.set(pairing).is_ok());
        let state = Arc::clone(&handler.state);
        let teardown = Arc::clone(&state.registration_teardown);
        drop(handler);

        let mut module = ModuleHarness::start(
            move |_handle| FedModuleHandler {
                state: Arc::clone(&state),
            },
            Vec::new(),
        )
        .await;
        let bind = |channel: u16, principal: Option<Principal>| {
            let request = RouteBindRequest::new(
                RouteHandle::detached(channel, 1),
                RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                BindIdentity::new("test", "test"),
            );
            match principal {
                Some(principal) => request.with_principal(principal),
                None => request,
            }
        };
        let direct = module.bind_route(bind(21, Some(Principal::Direct))).await;
        let other_module = module
            .bind_route(bind(
                22,
                Some(Principal::Reserved {
                    module_id: "another-module".into(),
                }),
            ))
            .await;
        let unverified = module
            .bind_route(bind(23, Some(Principal::Unverified)))
            .await;
        let anonymous = module.bind_route(bind(24, None)).await;

        let call =
            |method: &str, params: serde_json::Value| json!({"method":method,"params":params});
        async fn send(
            module: &mut ModuleHarness,
            route: RouteHandle,
            body: serde_json::Value,
        ) -> (FrameType, serde_json::Value) {
            let corr = module
                .send_request(route, serde_json::to_vec(&body).unwrap())
                .await;
            let reply =
                tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
                    .await
                    .expect("management reply within 30 s");
            let value = serde_json::from_slice(&reply.body).unwrap_or(serde_json::Value::Null);
            (reply.header.ty, value)
        }

        let open_id = seed_window("open");
        for route in [other_module, unverified, anonymous] {
            let (ty, body) = send(
                &mut module,
                route,
                call(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":open_id})),
            )
            .await;
            assert_eq!(ty, FrameType::Error);
            assert_eq!(body["code"], "fed_not_authorized", "{body}");
        }
        // A JSON principal field never turns another caller into a direct one.
        let (ty, body) = send(
            &mut module,
            other_module,
            json!({"method":PAIRING_QR_CANCEL_OPERATION,"params":{"window_id":open_id},"principal":"direct"}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_not_authorized");
        assert_eq!(
            store
                .qr_session_window(open_id, now_ms())
                .unwrap()
                .unwrap()
                .state,
            "open"
        );

        for bad_params in [
            json!({}),
            json!({"window_id":"1"}),
            json!({"window_id":1.5}),
            json!({"window_id":open_id,"extra":true}),
            json!([open_id]),
            serde_json::Value::Null,
        ] {
            let (ty, body) = send(
                &mut module,
                direct,
                call(PAIRING_QR_CANCEL_OPERATION, bad_params),
            )
            .await;
            assert_eq!(ty, FrameType::Error);
            assert_eq!(body["code"], "fed_bad_request", "{body}");
        }
        let (ty, body) = send(
            &mut module,
            direct,
            call(
                PAIRING_QR_CANCEL_OPERATION,
                json!({"window_id":open_id + 10_000}),
            ),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_pairing_not_found");

        for state_name in ["open", "claimed", "pending"] {
            let id = if state_name == "open" {
                open_id
            } else {
                seed_window(state_name)
            };
            let (ty, body) = send(
                &mut module,
                direct,
                call(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":id})),
            )
            .await;
            assert_eq!(ty, FrameType::Response, "{body}");
            assert_eq!(body, json!({"result":"cancelled"}));
            let row = store.qr_session_window(id, now_ms()).unwrap().unwrap();
            assert_eq!(row.state, "declined");
            assert_eq!(row.psk, [0u8; 32]);

            let (ty, body) = send(
                &mut module,
                direct,
                call(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":id})),
            )
            .await;
            assert_eq!(ty, FrameType::Error);
            assert_eq!(body["code"], "fed_pairing_not_pending");
        }
        let audit_rows: Vec<String> = conn
            .prepare("SELECT decision FROM fed_audit WHERE tool = 'pair_qr' ORDER BY row_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(audit_rows, vec!["declined"; 3]);

        drop(conn);
        // When the connection ends, the handler waits until the program's main has
        // finished the teardown. No main runs in this test.
        teardown.finished.cancel();
        module.shutdown().await;
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn push_submit_bind_principal_is_retained_by_epoch_and_removed() {
        let handler = test_handler();
        let handle = subc_client_rs::RouteHandle::detached(7, 3);
        let req = subc_client_rs::RouteBindRequest::new(
            handle,
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            subc_protocol::BindIdentity::new("test", "test"),
        )
        .with_principal(subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        });
        handler.on_bind(&req).await;
        let (principal, proof) = handler.state.push_callers.get(&handle);
        assert_eq!(principal, req.principal);
        assert!(proof.is_none());
        assert!(handler
            .state
            .push_callers
            .get(&subc_client_rs::RouteHandle::detached(7, 4))
            .0
            .is_none());
        handler.on_route_gone(&handle).await;
        assert!(handler.state.push_callers.get(&handle).0.is_none());
    }

    #[tokio::test]
    async fn remote_pairing_batch_app_stamp_is_bound_to_the_route() {
        let handler = test_handler();
        let handle = subc_client_rs::RouteHandle::detached(7, 3);
        let mut req = subc_client_rs::RouteBindRequest::new(
            handle,
            subc_protocol::RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            subc_protocol::BindIdentity::new("test", "test"),
        )
        .with_principal(subc_protocol::Principal::Direct);
        handler.on_bind(&req).await;
        assert!(handler.state.batch_app_routes.lock().unwrap().is_empty());
        req.peer.operator_app = Some(subc_protocol::peer::OperatorApp::new("another-app", 42));
        handler.on_bind(&req).await;
        assert!(handler.state.batch_app_routes.lock().unwrap().is_empty());
        req.peer.operator_app = Some(subc_protocol::peer::OperatorApp::new("alfonso-desktop", 42));
        handler.on_bind(&req).await;
        let token = handler
            .state
            .batch_app_routes
            .lock()
            .unwrap()
            .get(&(7, 3))
            .unwrap()
            .clone();
        assert!(!token.is_cancelled());
        handler.on_route_gone(&handle).await;
        assert!(token.is_cancelled());
        assert!(handler.state.batch_app_routes.lock().unwrap().is_empty());
    }

    /// Every local management call leaves one `callosum` DEBUG line with the
    /// operation, the caller, the outcome and the elapsed time, and never with
    /// params or body text. Driven through the real serve path (route
    /// bind, request, reply) so the log wiring itself is what is tested, not a
    /// formatting helper.
    #[tokio::test]
    async fn local_management_calls_log_operation_caller_outcome_and_no_params() {
        use fed_module::rdv_control::test_log::{
            install_test_logger, test_records_since, CapturedLog,
        };

        // The calls log on this thread. The process-wide log also has what other threads
        // write; it's only searched for this test's own secrets.
        let mark = install_test_logger();
        let captured = CapturedLog::up_to(tracing::Level::DEBUG);
        let _current = captured.start();
        let root = temp_dir("local-management-log");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let incarnation = store.incarnation().to_string();
        let flags = fed_module::settings::DeveloperFlags::default();
        let settings = Arc::new(ModuleSettings {
            module_id: "callosum".into(),
            user_file: root.join("callosum.jsonc"),
            flags,
            active: fed_module::settings::ActiveSettings::new(flags),
        });
        let state = Arc::new(FedModuleHandlerState {
            settings: Some(Arc::clone(&settings)),
            start_anew: Default::default(),
            startup_stage: std::sync::Mutex::new(None),
            consent_served: fed_module::config_consent::CONSENT_V1_SERVED,
            config_consent: std::sync::OnceLock::new(),
            early_consent: Default::default(),
            presence: std::sync::OnceLock::new(),
            storage_tx: std::sync::Mutex::new(None),
            store: std::sync::Mutex::new(Some(Arc::clone(&store))),
            push_device_reader: std::sync::Mutex::new(None),
            account_source: std::sync::Mutex::new(None),
            push_callers: recovery_guard_routes::ManagementCallers::default(),
            restore_peer_routes: Default::default(),
            restore_service: Default::default(),
            computer_service: Default::default(),
            computer_update_service: Default::default(),
            batch_app_routes: Default::default(),
            candidate_updates: std::sync::OnceLock::new(),
            device_keypair: std::sync::Mutex::new(None),
            peer_keys: std::sync::Mutex::new(None),
            fleet_carrier: std::sync::OnceLock::new(),
            service_reads: Default::default(),
            registrations: Default::default(),
            approver_offers: Default::default(),
            listen_addr: std::sync::OnceLock::new(),
            pairing_qr: std::sync::OnceLock::new(),
            device_approvals: std::sync::OnceLock::new(),
            removal_other: Default::default(),
            computer_add: Default::default(),
            secret_commands: std::sync::OnceLock::new(),
            local_pairing: std::sync::OnceLock::new(),
            cpair: std::sync::OnceLock::new(),
            module_handle: std::sync::OnceLock::new(),
            registration_teardown: RegistrationTeardown::new().0,
            health: Arc::new(HealthState::default()),
        });
        let mut module = subc_client_rs::test_support::ModuleHarness::start(
            |_handle| FedModuleHandler {
                state: Arc::clone(&state),
            },
            Vec::new(),
        )
        .await;

        fn bind_request(
            channel: u16,
            epoch: u32,
            principal: Option<subc_protocol::Principal>,
        ) -> subc_client_rs::RouteBindRequest {
            let request = subc_client_rs::RouteBindRequest::new(
                subc_client_rs::RouteHandle::detached(channel, epoch),
                subc_protocol::RouteTarget::ManagementSurface {
                    module_id: "callosum".into(),
                },
                subc_protocol::BindIdentity::new("test", "test"),
            );
            match principal {
                Some(principal) => request.with_principal(principal),
                None => request,
            }
        }

        async fn round_trip(
            module: &mut subc_client_rs::test_support::ModuleHarness,
            route: subc_client_rs::RouteHandle,
            body: serde_json::Value,
        ) -> subc_protocol::Frame {
            let corr = module
                .send_request(route, serde_json::to_vec(&body).unwrap())
                .await;
            module.read_reply(route, corr).await
        }

        let anonymous = module.bind_route(bind_request(7, 3, None)).await;
        let direct = module
            .bind_route(bind_request(8, 3, Some(subc_protocol::Principal::Direct)))
            .await;
        let mut app_request = bind_request(10, 3, Some(subc_protocol::Principal::Direct));
        app_request.peer.operator_app =
            Some(subc_protocol::peer::OperatorApp::new("alfonso-desktop", 42));
        let app = module.bind_route(app_request).await;
        let prefrontal = module
            .bind_route(bind_request(
                9,
                3,
                Some(subc_protocol::Principal::Reserved {
                    module_id: "prefrontal".into(),
                }),
            ))
            .await;

        // Distinctive body text that must never appear in a log line: the
        // operation name legitimately does, its params and bodies must not.
        let shadow_param = "SHADOW-PARAM-LOCAL-MANAGEMENT";
        let shadow_seq = 424241u64;
        let effect_status = || {
            json!({
                "method": "fed.effect_status",
                "params": { "incarnation": incarnation, "seq": shadow_seq },
            })
        };
        let mut calls = vec![
            (
                anonymous,
                json!({"method": "callosum.no_such_op", "params": {"probe": shadow_param}}),
                "fed_bad_request",
            ),
            (
                anonymous,
                json!({"method": ACCOUNT_READ_OPERATION, "params": {}}),
                "not_enrolled",
            ),
            (
                anonymous,
                json!({"method": PUSH_SUBMIT_OPERATION, "params": {"probe": shadow_param}}),
                "fed_not_authorized",
            ),
            (
                anonymous,
                json!({"method": IDENTITY_READ_OPERATION, "params": {}}),
                "fed_not_ready",
            ),
            (
                direct,
                json!({"method": DEVICES_READ_OPERATION, "params": {}}),
                "fed_not_ready",
            ),
            (prefrontal, effect_status(), "response"),
            (direct, effect_status(), "response"),
            // Only admitted paired sessions reach the consent-key operations.
            (
                direct,
                json!({"method": fed_module::consent_key::REGISTER_OPERATION, "params": {}}),
                "fed_bad_request",
            ),
            (
                prefrontal,
                json!({"method": fed_module::consent_key::STATUS_OPERATION, "params": {}}),
                "fed_bad_request",
            ),
            (
                direct,
                json!({"method": fed_module::consent_key::REMOVE_OPERATION, "params": {}}),
                "fed_bad_request",
            ),
            (
                direct,
                json!({"method": fed_module::tap_key::REGISTER, "params": {}}),
                "fed_bad_request",
            ),
            (
                app,
                json!({"method": fed_module::tap_key::STATUS, "params": {}}),
                "fed_bad_request",
            ),
            (
                app,
                json!({"method": fed_module::consent_key::STANDING_OPERATION, "params": {}}),
                "fed_bad_request",
            ),
            // A refused remote-providers call is logged like every other.
            (
                direct,
                json!({"method": REMOTE_PROVIDERS_READ_OPERATION, "params": {}}),
                "fed_not_authorized",
            ),
        ];
        let mut expected = vec![
            ("callosum.no_such_op", "none", "fed_bad_request"),
            (ACCOUNT_READ_OPERATION, "none", "not_enrolled"),
            (PUSH_SUBMIT_OPERATION, "none", "fed_not_authorized"),
            (IDENTITY_READ_OPERATION, "none", "fed_not_ready"),
            (DEVICES_READ_OPERATION, "direct", "fed_not_ready"),
            ("fed.effect_status", "reserved:prefrontal", "response"),
            ("fed.effect_status", "direct", "response"),
            (
                fed_module::consent_key::REGISTER_OPERATION,
                "direct",
                "fed_bad_request",
            ),
            (
                fed_module::consent_key::STATUS_OPERATION,
                "reserved:prefrontal",
                "fed_bad_request",
            ),
            (
                fed_module::consent_key::REMOVE_OPERATION,
                "direct",
                "fed_bad_request",
            ),
            (fed_module::tap_key::REGISTER, "direct", "fed_bad_request"),
            (fed_module::tap_key::STATUS, "direct", "fed_bad_request"),
            (
                fed_module::consent_key::STANDING_OPERATION,
                "direct",
                "fed_bad_request",
            ),
            (
                REMOTE_PROVIDERS_READ_OPERATION,
                "direct",
                "fed_not_authorized",
            ),
        ];
        let pairing = [
            (PAIRING_QR_OPEN_OPERATION, json!({"class":"phone"})),
            (
                PAIRING_QR_CONFIRM_OPERATION,
                json!({"window_id":1,"words":"word"}),
            ),
            (
                PAIRING_COMPUTER_OPEN_OPERATION,
                json!({"fingerprint":"42".repeat(16)}),
            ),
            (
                PAIRING_COMPUTER_CONFIRM_OPERATION,
                json!({"window_id":1,"match":true}),
            ),
        ];
        // The rig has no pairing runtime, so fed_not_ready means the request
        // reached pairing rather than being refused by the access setting.
        let body = |method, params| json!({"method":method,"params":params});
        calls.push((
            direct,
            body(PAIRING_QR_OPEN_OPERATION, json!({"class":"phone"})),
            "fed_not_ready",
        ));
        expected.push((pairing[0].0, "direct", "fed_not_ready"));
        calls.push((
            direct,
            body(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":1})),
            "fed_not_ready",
        ));
        expected.push((PAIRING_QR_CANCEL_OPERATION, "direct", "fed_not_ready"));
        calls.push((
            prefrontal,
            body(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":1})),
            "fed_not_authorized",
        ));
        expected.push((
            PAIRING_QR_CANCEL_OPERATION,
            "reserved:prefrontal",
            "fed_not_authorized",
        ));
        let apply_app_only = calls.len();
        for (method, params) in pairing {
            calls.push((direct, body(method, params.clone()), "fed_app_only"));
            calls.push((app, body(method, params), "fed_not_ready"));
            expected.extend([
                (method, "direct", "fed_app_only"),
                (method, "direct", "fed_not_ready"),
            ]);
        }
        calls.push((
            direct,
            body(
                PAIRING_COMPUTER_CONFIRM_OPERATION,
                json!({"window_id":1,"match":false}),
            ),
            "fed_not_ready",
        ));
        calls.push((
            direct,
            body(UNPAIR_OPERATION, json!({"fingerprint":"42".repeat(16)})),
            "fed_not_ready",
        ));
        calls.push((
            direct,
            body(PAIRING_QR_CANCEL_OPERATION, json!({"window_id":1})),
            "fed_not_ready",
        ));
        expected.extend([
            (
                PAIRING_COMPUTER_CONFIRM_OPERATION,
                "direct",
                "fed_not_ready",
            ),
            (UNPAIR_OPERATION, "direct", "fed_not_ready"),
            (PAIRING_QR_CANCEL_OPERATION, "direct", "fed_not_ready"),
        ]);
        for method in [
            fed_module::local_approval_key::REGISTER,
            fed_module::local_approval_key::STATUS,
            fed_module::local_approval_key::STANDING,
            fed_module::local_approval_key::REMOVE,
            fed_module::tap_key::LOCAL_REGISTER,
            fed_module::tap_key::LOCAL_STATUS,
        ] {
            calls.push((direct, body(method, json!({})), "fed_operator_app_only"));
            expected.push((method, "direct", "fed_operator_app_only"));
        }
        for method in [
            fed_module::local_approval_key::STATUS,
            fed_module::local_approval_key::STANDING,
            fed_module::local_approval_key::REMOVE,
            fed_module::tap_key::LOCAL_STATUS,
        ] {
            calls.push((app, body(method, json!({})), "response"));
            expected.push((method, "direct", "response"));
        }
        calls.push((
            prefrontal,
            body(fed_module::computers_read::OPERATION, json!({})),
            "fed_not_authorized",
        ));
        expected.push((
            fed_module::computers_read::OPERATION,
            "reserved:prefrontal",
            "fed_not_authorized",
        ));
        for operation in computer_add::OPERATIONS {
            let params = json!({"code": shadow_param});
            calls.push((
                prefrontal,
                body(operation, params.clone()),
                "fed_not_authorized",
            ));
            expected.push((operation, "reserved:prefrontal", "fed_not_authorized"));
            let direct_outcome = if matches!(operation, computer_add::OPEN | computer_add::CONFIRM)
            {
                "fed_operator_app_only"
            } else {
                "fed_not_ready"
            };
            calls.push((direct, body(operation, params.clone()), direct_outcome));
            expected.push((operation, "direct", direct_outcome));
            calls.push((app, body(operation, params), "fed_not_ready"));
            expected.push((operation, "direct", "fed_not_ready"));
        }
        for (index, (route, body, outcome)) in calls.into_iter().enumerate() {
            if index == apply_app_only {
                use subc_client_rs::config::{ConfigStatus, ConfigView};
                // This test runs the module against an in-process stand-in
                // for the SDK, which never delivers settings from a daemon,
                // so apply the new settings view here while the same routes
                // stay bound.
                settings
                    .active
                    .apply(
                        "callosum",
                        ConfigView::new(
                            1,
                            json!({"devices":{"access_changes_from":"app_only"}}),
                            Default::default(),
                            vec![],
                            ConfigStatus::Active,
                        ),
                    )
                    .unwrap();
            }
            let reply = round_trip(&mut module, route, body).await;
            if outcome == "response" {
                assert!(
                    matches!(reply.header.ty, subc_protocol::FrameType::Response),
                    "a successful call answers Response: {reply:?}"
                );
            } else {
                assert!(
                    matches!(reply.header.ty, subc_protocol::FrameType::Error),
                    "a refused call answers Error: {reply:?}"
                );
                let code = serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()
                    ["code"]
                    .as_str()
                    .unwrap()
                    .to_string();
                assert_eq!(code, outcome, "the logged outcome is the code sent");
            }
        }
        // When the connection ends, the handler waits until the program's main has
        // finished the teardown. No main runs in this test.
        state.registration_teardown.finished.cancel();
        module.shutdown().await;

        let records = captured.records();
        let local: Vec<_> = records
            .iter()
            .filter(|record| {
                record.target == "callosum"
                    && record
                        .message
                        .starts_with("a call from a local module ended ")
            })
            .collect();
        assert_eq!(
            local.len(),
            expected.len(),
            "one log line per management call: {local:?}"
        );
        for (operation, caller, outcome) in expected {
            let line = local
                .iter()
                .find(|record| {
                    record.level == tracing::Level::DEBUG
                        && record.message.contains(operation)
                        && record.message.contains(caller)
                        && record.message.contains(outcome)
                })
                .unwrap_or_else(|| {
                    panic!("no log line for {operation} {caller} {outcome}: {local:?}")
                });
            assert!(
                line.message.contains(" elapsed_ms="),
                "the line carries the elapsed time: {}",
                line.message
            );
        }
        for secret in [shadow_param, incarnation.as_str(), &shadow_seq.to_string()] {
            assert!(
                records
                    .iter()
                    .chain(&test_records_since(mark))
                    .all(|record| !record.message.contains(secret)),
                "a log line leaked params or body text: {secret}"
            );
        }
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    pub(super) fn test_handler() -> FedModuleHandler {
        test_handler_with_consent_served(fed_module::config_consent::CONSENT_V1_SERVED)
    }

    fn test_handler_with_consent_served(consent_served: bool) -> FedModuleHandler {
        FedModuleHandler {
            state: Arc::new(FedModuleHandlerState {
                settings: None,
                start_anew: Default::default(),
                startup_stage: std::sync::Mutex::new(None),
                consent_served,
                config_consent: std::sync::OnceLock::new(),
                early_consent: Default::default(),
                presence: std::sync::OnceLock::new(),
                storage_tx: std::sync::Mutex::new(None),
                store: std::sync::Mutex::new(None),
                push_device_reader: std::sync::Mutex::new(None),
                account_source: std::sync::Mutex::new(None),
                push_callers: recovery_guard_routes::ManagementCallers::default(),
                restore_peer_routes: Default::default(),
                restore_service: Default::default(),
                computer_service: Default::default(),
                computer_update_service: Default::default(),
                batch_app_routes: Default::default(),
                candidate_updates: std::sync::OnceLock::new(),
                device_keypair: std::sync::Mutex::new(None),
                peer_keys: std::sync::Mutex::new(None),
                fleet_carrier: std::sync::OnceLock::new(),
                service_reads: Default::default(),
                registrations: Default::default(),
                approver_offers: Default::default(),
                listen_addr: std::sync::OnceLock::new(),
                pairing_qr: std::sync::OnceLock::new(),
                device_approvals: std::sync::OnceLock::new(),
                removal_other: Default::default(),
                computer_add: Default::default(),
                secret_commands: std::sync::OnceLock::new(),
                local_pairing: std::sync::OnceLock::new(),
                cpair: std::sync::OnceLock::new(),
                module_handle: std::sync::OnceLock::new(),
                registration_teardown: RegistrationTeardown::new().0,
                health: Arc::new(HealthState::default()),
            }),
        }
    }

    #[tokio::test]
    async fn health_report_keeps_causes_until_startup_replaces_summary() {
        let handler = test_handler();
        handler.state.health.set_identity_waiting();
        let (report, causes) = handler.health_report_and_causes().await;
        assert_eq!(
            report.summary.as_deref(),
            Some("Waiting for the vault to load this computer's identity")
        );
        assert_eq!(
            causes.unwrap().first(),
            &fed_core::causes::identity_waiting()
        );
        let sent = serde_json::to_value(handler.health_answer().await).unwrap();
        assert_eq!(sent["causes"][0]["code"], "identity_waiting");

        *handler.state.startup_stage.lock().unwrap() = Some(("starting", "Opening the store"));
        let (report, causes) = handler.health_report_and_causes().await;
        assert_eq!(report.status, subc_protocol::session::HealthStatus::Ok);
        assert_eq!(report.summary.as_deref(), Some("Opening the store"));
        assert!(causes.is_none());
        let sent = serde_json::to_value(handler.health_answer().await).unwrap();
        assert!(sent.get("causes").is_none());
    }

    #[tokio::test]
    async fn a_damaged_store_fails_health_and_says_what_to_do() {
        let handler = test_handler();
        handler.state.set_startup_stage(Some(STORE_DAMAGED));
        let (report, causes) = handler.health_report_and_causes().await;
        assert_eq!(report.status, subc_protocol::session::HealthStatus::Failing);
        assert!(report
            .summary
            .unwrap()
            .ends_with("#repair-a-damaged-store."));
        assert_eq!(causes.unwrap().first(), &fed_core::causes::store_damaged());
    }

    /// The first answer comes before the store is open, and each new connection can be to another
    /// version of the service.
    #[tokio::test]
    async fn every_hello_of_the_service_says_anew_what_it_reads() {
        let handler = test_handler();
        let mut reads = handler.state.service_reads.subscribe();
        assert_eq!(*reads.borrow(), None);
        let list = "fleet-setting-list/v1".to_string();
        for (capabilities, expected) in [
            (vec![], json!([])),
            (vec!["tool-calls/v1".into(), list.clone()], json!([list])),
            (vec![], json!([])),
        ] {
            let ack = subc_protocol::ModuleHelloAckBody {
                negotiated_ver: subc_protocol::PROTOCOL_VERSION,
                subc_ops: Vec::new(),
                subc_capabilities: capabilities,
                storage: None,
                machine_id: None,
                resume_token: None,
            };
            handler.on_hello_ack(&ack).await;
            assert!(reads.has_changed().unwrap());
            let reads = serde_json::to_value(&*reads.borrow_and_update()).unwrap();
            assert_eq!(reads, json!({ "reads": expected }));
        }
    }

    #[tokio::test]
    async fn presence_request_reports_not_ready_before_registry_installation() {
        let request = PresenceRequest::new(
            "a".repeat(32),
            "b".repeat(32),
            "Confirm this action".into(),
            "example-module".into(),
            u64::MAX,
        );
        let reply = test_handler()
            .presence_request(request, CancellationToken::new())
            .await;
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            json!({"op": "presence.request", "outcome": "unavailable", "reason": "not_ready"})
        );
    }

    #[tokio::test]
    async fn any_device_presence_request_reports_not_ready_before_registry_installation() {
        let request = AnyDevicePresenceRequest::new(
            "a".repeat(32),
            "Hosted Computer".into(),
            "Confirm this action".into(),
            "example-module".into(),
            u64::MAX,
        );
        let reply = test_handler()
            .any_device_presence_request(request, CancellationToken::new())
            .await;
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            json!({"op": "presence.request", "outcome": "unavailable", "reason": "not_ready"})
        );
    }

    mod config_consent_control {
        use super::*;
        use fed_module::config_consent::{ConsentHandler, ModuleService, ServiceError};
        use fed_module::consent_statement::{ApprovalKey as Key, CurrentPhone, PhoneDirectory};
        use subc_protocol::consent::{
            ConsentDecision, ConsentRequest, ConsentResponse, CONSENT_V1,
        };

        struct Directory(bool);

        impl PhoneDirectory for Directory {
            fn current_phone(
                &self,
                _: &str,
            ) -> Result<Option<CurrentPhone>, cortexkit_store::StoreError> {
                panic!("a declined answer does not need phone verification")
            }

            fn approval_key(
                &self,
                _: fed_core::identity::PublicKey,
                _: &str,
            ) -> Result<Option<Key>, cortexkit_store::StoreError> {
                panic!("a declined answer does not need a signature key")
            }

            fn any_current_key(&self, _: bool) -> Result<bool, cortexkit_store::StoreError> {
                Ok(self.0)
            }
        }

        #[derive(Default)]
        struct Cingulate {
            calls: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
            awaiting: tokio::sync::Notify,
            wait_for_cancel: bool,
        }

        #[async_trait::async_trait]
        impl ModuleService for Cingulate {
            async fn call(
                &self,
                method: &str,
                params: serde_json::Value,
                _: Duration,
            ) -> Result<serde_json::Value, ServiceError> {
                self.calls.lock().unwrap().push((method.into(), params));
                match method {
                    "consent.request" => Ok(serde_json::json!({"elicitation_id": "card-1"})),
                    "consent.await" => {
                        self.awaiting.notify_one();
                        if self.wait_for_cancel {
                            std::future::pending().await
                        } else {
                            Ok(serde_json::json!({
                                "state": "answered", "answered_choice_id": "decline"
                            }))
                        }
                    }
                    "consent.withdraw" => Ok(serde_json::json!({})),
                    other => panic!("unexpected Cingulate call: {other}"),
                }
            }
        }

        fn request() -> ConsentRequest {
            let golden: serde_json::Value = serde_json::from_str(include_str!(
                "../../../test-vectors/consent-v1/consent_v1_request.json"
            ))
            .unwrap();
            let mut plan = golden["plan"].clone();
            // Cingulate requires a change row even though the daemon's golden plan is empty.
            plan["changeset"]["fields"] = serde_json::json!([{
                "module_id": "example-module", "project_id": "example-project",
                "path": "/settings/enabled",
                "old": {"kind": "value", "value": false},
                "new": {"kind": "value", "value": true},
                "old_source": "default", "new_source": "project",
                "apply": "live", "reasons": []
            }]);
            // A real plan always carries an apply plan, and the card requires one;
            // the golden's `{kind: live}` is a codec fixture only.
            plan["changeset"]["apply_plan"] = serde_json::json!({
                "operation": "change", "rollback_to": null, "review": null,
                "module_transitions": {}
            });
            ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()
        }

        fn handler(cingulate: Arc<Cingulate>, key: bool, served: bool) -> FedModuleHandler {
            let handler = test_handler_with_consent_served(served);
            let consent = ConsentHandler::new(
                cingulate,
                Arc::new(Directory(key)),
                fed_core::identity::PublicKey::from_hex(&"01".repeat(32)).unwrap(),
            );
            assert!(handler.state.config_consent.set(Arc::new(consent)).is_ok());
            handler
        }

        #[tokio::test]
        async fn handler_serves_vendored_consent_request() {
            let cingulate = Arc::new(Cingulate::default());
            let handler = handler(Arc::clone(&cingulate), true, true);
            assert_eq!(
                handler.control_ops(),
                [
                    CONSENT_V1,
                    "consent.waits/v1",
                    "consent.strict/v1",
                    "approver.keys/v1"
                ]
            );
            let request = request();
            assert!(request.is_consistent());
            let reply = handler
                .on_control_request(
                    CONSENT_V1,
                    serde_json::to_value(&request).unwrap(),
                    CancellationToken::new(),
                )
                .await
                .unwrap();
            let response: ConsentResponse = serde_json::from_value(reply).unwrap();
            assert_eq!(
                response,
                ConsentResponse::new(&request, ConsentDecision::Declined)
            );
            let calls = cingulate.calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].0, "consent.request");
            assert_eq!(calls[0].1["expires_in_ms"], 300_000);
            assert_eq!(calls[1].0, "consent.await");
        }

        #[tokio::test]
        async fn unadvertised_and_unknown_control_ops_are_refused() {
            let production = test_handler();
            assert_eq!(
                production.control_ops(),
                [
                    CONSENT_V1,
                    "consent.waits/v1",
                    "consent.strict/v1",
                    "approver.keys/v1"
                ]
            );
            let cingulate = Arc::new(Cingulate::default());
            for served in [false, true] {
                let handler = handler(Arc::clone(&cingulate), true, served);
                assert_eq!(
                    handler.control_ops().contains(&CONSENT_V1.to_owned()),
                    served
                );
                if !served {
                    assert_eq!(handler.control_ops(), ["approver.keys/v1"]);
                }
                let ops = if served {
                    vec!["unknown/v1"]
                } else {
                    vec![CONSENT_V1, "unknown/v1"]
                };
                for op in ops {
                    let error = handler
                        .on_control_request(
                            op,
                            serde_json::to_value(request()).unwrap(),
                            CancellationToken::new(),
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(error.code, "unsupported_op");
                    assert_eq!(error.message, "no control handler implemented");
                    assert!(error.detail.is_none());
                }
            }
            assert!(cingulate.calls.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn control_request_errors_keep_the_wire_codes() {
            let cingulate = Arc::new(Cingulate::default());
            let handler = handler(Arc::clone(&cingulate), false, true);
            let unavailable = handler
                .on_control_request(
                    CONSENT_V1,
                    serde_json::to_value(request()).unwrap(),
                    CancellationToken::new(),
                )
                .await
                .unwrap_err();
            assert_eq!(unavailable.code, "approval_surface_unavailable");
            let invalid = handler
                .on_control_request(
                    CONSENT_V1,
                    serde_json::json!({"protocol": CONSENT_V1}),
                    CancellationToken::new(),
                )
                .await
                .unwrap_err();
            assert_eq!(invalid.code, "invalid_request");
            let starting = test_handler_with_consent_served(true)
                .on_control_request(
                    CONSENT_V1,
                    serde_json::to_value(request()).unwrap(),
                    CancellationToken::new(),
                )
                .await
                .unwrap_err();
            assert_eq!(starting.code, "approval_surface_unavailable");
            assert!(cingulate.calls.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn cancellation_withdraws_the_control_requests_card() {
            let cingulate = Arc::new(Cingulate {
                wait_for_cancel: true,
                ..Default::default()
            });
            let handler = handler(Arc::clone(&cingulate), true, true);
            let cancel = CancellationToken::new();
            let request = request();
            let task = tokio::spawn({
                let cancel = cancel.clone();
                let body = serde_json::to_value(&request).unwrap();
                async move { handler.on_control_request(CONSENT_V1, body, cancel).await }
            });
            tokio::time::timeout(Duration::from_secs(30), cingulate.awaiting.notified())
                .await
                .expect("the handler must reach consent.await");
            cancel.cancel();
            let reply = tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let response: ConsentResponse = serde_json::from_value(reply).unwrap();
            assert_eq!(
                response,
                ConsentResponse::new(&request, ConsentDecision::Expired),
                "nobody said no"
            );
            let calls = cingulate.calls.lock().unwrap();
            assert_eq!(calls.len(), 3);
            assert_eq!(
                calls[2],
                (
                    "consent.withdraw".into(),
                    serde_json::json!({"elicitation_id": "card-1"})
                )
            );
        }
    }

    /// The daemon sums each declared Busy gauge from the top level of the
    /// health metrics as an unsigned integer, and treats a missing or
    /// non-integer value as busy for the whole drain. Every gauge the manifest
    /// declares must therefore be reported that way.
    #[tokio::test]
    async fn health_reports_every_declared_busy_gauge_as_a_top_level_integer() {
        let handler = test_handler();
        let (report, _) = handler.health_report_and_causes().await;
        let metrics = report.metrics.expect("health reports metrics");
        let manifest = local_manifest("callosum");
        for signal in manifest.self_signals.iter().flatten() {
            let SignalAnchor::HealthGauges { gauges } = &signal.anchored_to else {
                panic!("Busy must be anchored to health gauges: {signal:?}");
            };
            for gauge in gauges {
                assert_eq!(
                    metrics[gauge].as_u64(),
                    Some(0),
                    "declared gauge {gauge} missing or not an integer: {metrics}"
                );
            }
        }
    }

    #[tokio::test]
    async fn health_reports_os_bound_listener_address() {
        let handler = test_handler();
        let metrics = handler.health_report_and_causes().await.0.metrics.unwrap();
        assert!(metrics["listen_addr"].is_null());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert_ne!(address.port(), 0);
        handler.state.listen_addr.set(address).unwrap();

        let metrics = handler.health_report_and_causes().await.0.metrics.unwrap();
        assert_eq!(metrics["listen_addr"], address.to_string());
    }

    /// A store that keeps failing to commit read summaries drops the oldest
    /// read counts; health must show what is pending and what was dropped.
    #[tokio::test]
    async fn health_reports_unwritten_and_dropped_read_summaries() {
        let handler = test_handler();
        let metrics = handler.health_report_and_causes().await.0.metrics.unwrap();
        assert!(metrics["audit"].get("read_summaries").is_none());
        let root = temp_dir("health-read-summaries");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        *handler.state.store.lock().unwrap() = Some(Arc::clone(&store));
        let metrics = handler.health_report_and_causes().await.0.metrics.unwrap();
        assert_eq!(
            metrics["audit"]["read_summaries"],
            serde_json::json!({"unwritten_rows": 0, "dropped_rows": 0, "dropped_reads": 0})
        );
        assert_eq!(
            metrics["audit"]["read_summaries"],
            serde_json::to_value(store.read_summary_health()).unwrap()
        );
    }

    #[tokio::test]
    async fn the_drain_notice_sets_the_serving_drain_latch() {
        let handler = test_handler();
        assert!(!handler.state.health.serving_drain().is_draining());
        handler
            .on_draining(
                subc_client_rs::RouteCloseReason::Restart,
                std::time::SystemTime::now() + Duration::from_secs(30),
            )
            .await;
        assert!(handler.state.health.serving_drain().is_draining());
        let metrics = handler.health_report_and_causes().await.0.metrics.unwrap();
        assert_eq!(metrics["draining"], true);
        assert!(handler.state.health.serving_drain().is_restarting());
    }

    /// Only a restart or a reload brings this module back soon, and only the
    /// first notice says which one it is.
    #[tokio::test]
    async fn the_first_drain_notice_decides_whether_this_is_a_restart() {
        use subc_client_rs::RouteCloseReason;
        for (reason, restarting) in [
            (RouteCloseReason::Restart, true),
            (RouteCloseReason::Reload, true),
            (RouteCloseReason::DaemonShutdown, false),
            (RouteCloseReason::Disable, false),
            (RouteCloseReason::Crash, false),
            (RouteCloseReason::Unknown("new".into()), false),
        ] {
            let handler = test_handler();
            let later = if restarting {
                RouteCloseReason::Disable
            } else {
                RouteCloseReason::Restart
            };
            for reason in [reason.clone(), later] {
                handler
                    .on_draining(reason, std::time::SystemTime::now())
                    .await;
            }
            let drain = handler.state.health.serving_drain();
            assert!(drain.is_draining());
            assert_eq!(drain.is_restarting(), restarting, "{reason:?}");
        }
    }

    /// The manifest names claustrum as a service it consumes and declares no
    /// required capability. A required one would hold callosum not-ready
    /// whenever the vault is down, and federation must survive a vault outage.
    #[test]
    fn local_manifest_consumes_claustrum_without_requiring_it() {
        let manifest = local_manifest("callosum");
        let declared = manifest
            .consumes
            .iter()
            .find_map(|role| match role {
                subc_protocol::manifest::ConsumerRole::ServiceClient { of } => Some(of.as_slice()),
                _ => None,
            })
            .expect("service client declaration");
        assert_eq!(declared, fed_core::profile::CONSUMED_SERVICES);
        let phone_modules = (0..32).map(|_| "prefrontal");
        for module in phone_modules {
            assert!(
                !declared.iter().any(|consumed| consumed == module),
                "phone exposure cannot target a consumed service: {module}"
            );
        }
        assert!(
            manifest.consumes.iter().any(|role| matches!(
                role,
                subc_protocol::manifest::ConsumerRole::ServiceClient { of }
                    if of.iter().any(|module| module == "claustrum")
            )),
            "callosum must declare claustrum as a consumed service: {:?}",
            manifest.consumes
        );
        let serialized = serde_json::to_value(&manifest).unwrap();
        assert_eq!(
            serialized["provider_declarations"]["claustrum"],
            json!({"v":1,"grants":[{"audience":"cortexkit-computer-link","operation":"account_token"}]}),
        );
        let required: Vec<_> = manifest
            .capabilities
            .iter()
            .flat_map(|capabilities| capabilities.requires.iter())
            .filter(|requirement| {
                matches!(
                    requirement.need,
                    subc_protocol::manifest::CapabilityNeed::Required
                )
            })
            .collect();
        assert!(
            required.is_empty(),
            "no capability may be required: a vault outage must not hold callosum not-ready: {required:?}"
        );
    }

    #[test]
    fn local_manifest_carries_build_provenance() {
        let manifest = local_manifest("callosum");
        let provenance = manifest
            .provenance
            .as_ref()
            .expect("the local manifest must declare its build provenance");
        let lock_digest = provenance
            .build_lock_digest
            .as_deref()
            .expect("build.rs must stamp the workspace lock digest");
        assert_eq!(lock_digest.len(), 64);
        assert!(
            lock_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "lock digest must be lowercase hexadecimal: {lock_digest}"
        );
        let expected_schema = STORE_SCHEMA_VERSION.to_string();
        assert_eq!(
            provenance.store_schema_version.as_deref(),
            Some(expected_schema.as_str())
        );
        println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
    }

    #[test]
    fn manifest_probe_matches_the_registration_manifest() {
        // The `--manifest` probe prints `local_manifest("callosum")` the way
        // serve mode sends it in HELLO (compact `serde_json`, one line), so
        // parsing the probe output must give back the registration manifest.
        let json = manifest_probe_output().expect("the probe output must serialize");
        assert_eq!(json.lines().count(), 1, "the probe prints one line");
        let parsed: ModuleManifest =
            serde_json::from_str(&json).expect("the probe output must parse as a manifest");
        assert_eq!(parsed, local_manifest("callosum"));
    }

    use serde_json::json;

    /// `callosum.peer_keys_read` serves each kind with its own `pub` and
    /// `version`, and omits what the accessor does not serve.
    #[test]
    fn peer_keys_response_serves_each_kind_with_its_own_version() {
        use fed_core::frame::{KeyRecord, VersionedKey};
        let with_keys = DeviceKeypair::generate().unwrap().public();
        let name_only = DeviceKeypair::generate().unwrap().public();
        let record = KeyRecord::new([
            ("seal_x25519".to_string(), VersionedKey::new("aa01", 2)),
            ("msgsig_ed25519".to_string(), VersionedKey::new("bb02", 5)),
        ])
        .unwrap();
        let response = peer_keys_response(
            &[
                PeerKeys {
                    public_key: with_keys,
                    device_class: None,
                    pairing_id: "test-incarnation:1".into(),
                    machine_id: None,
                    key_record: Some(record),
                    registry_platform: None,
                },
                PeerKeys {
                    public_key: name_only,
                    device_class: None,
                    pairing_id: "test-incarnation:2".into(),
                    machine_id: Some("fedcba9876543210fedcba9876543210".to_string()),
                    key_record: None,
                    registry_platform: None,
                },
            ],
            None,
        );
        assert_eq!(
            response,
            json!({"peers": [
                {
                    "fingerprint": with_keys.fingerprint(),
                    "key_record": {"keys": {
                        "msgsig_ed25519": {"pub": "bb02", "version": "5"},
                        "seal_x25519": {"pub": "aa01", "version": "2"},
                    }},
                },
                {
                    "fingerprint": name_only.fingerprint(),
                    "machine_id": "fedcba9876543210fedcba9876543210",
                },
            ]})
        );
    }

    #[test]
    fn vault_transfer_peer_keys_are_visible_only_to_attested_claustrum() {
        use fed_core::frame::{KeyRecord, VersionedKey};
        let peers = [PeerKeys {
            public_key: DeviceKeypair::generate().unwrap().public(),
            device_class: Some(fed_module::roster::DeviceClass::Computer),
            pairing_id: "test-incarnation:1".into(),
            machine_id: None,
            registry_platform: None,
            key_record: Some(
                KeyRecord::new([
                    ("vault_transfer_x25519".into(), VersionedKey::new("aa01", 3)),
                    ("msgsig_ed25519".into(), VersionedKey::new("bb02", 5)),
                    ("future_kind".into(), VersionedKey::new("cc03", 7)),
                    (
                        "fleet_epoch_wrap_x25519".into(),
                        VersionedKey::new("dd04", 9),
                    ),
                ])
                .unwrap(),
            ),
        }];
        for caller in [
            None,
            Some(subc_protocol::Principal::Direct),
            Some(subc_protocol::Principal::Unverified),
            Some(subc_protocol::Principal::Reserved {
                module_id: "occipital".into(),
            }),
            Some(subc_protocol::Principal::Reserved {
                module_id: "callosum".into(),
            }),
            Some(subc_protocol::Principal::Reserved {
                module_id: "ckbus".into(),
            }),
            Some(subc_protocol::Principal::Reserved {
                module_id: "claustrum".into(),
            }),
        ] {
            let response = peer_keys_response(&peers, caller.as_ref());
            let keys = &response["peers"][0]["key_record"]["keys"];
            assert_eq!(keys["msgsig_ed25519"], json!({"pub":"bb02","version":"5"}));
            assert_eq!(keys["future_kind"], json!({"pub":"cc03","version":"7"}));
            let is_vault = matches!(caller, Some(subc_protocol::Principal::Reserved { ref module_id }) if module_id == "claustrum");
            assert_eq!(keys.get("vault_transfer_x25519").is_some(), is_vault);
            assert_eq!(keys.get("fleet_epoch_wrap_x25519").is_some(), is_vault);
            assert_eq!(response["peers"][0].get("class").is_some(), is_vault);
            assert_eq!(response["peers"][0].get("pairing_id").is_some(), is_vault);
            if is_vault {
                assert_eq!(response["peers"][0]["class"], "computer");
                assert_eq!(response["peers"][0]["pairing_id"], "test-incarnation:1");
            }
        }
        for kind in ["vault_transfer_x25519", "fleet_epoch_wrap_x25519"] {
            let only_vault_key = [PeerKeys {
                key_record: Some(
                    KeyRecord::new([(kind.into(), VersionedKey::new("aa01", 3))]).unwrap(),
                ),
                ..peers[0].clone()
            }];
            assert!(peer_keys_response(&only_vault_key, None)["peers"][0]
                .get("key_record")
                .is_none());
        }
    }

    #[test]
    fn bus_seal_peer_keys_are_visible_only_to_ckbus_and_claustrum() {
        use fed_core::frame::{KeyRecord, VersionedKey};
        use subc_protocol::Principal;
        let peers = [PeerKeys {
            public_key: DeviceKeypair::generate().unwrap().public(),
            device_class: Some(fed_module::roster::DeviceClass::Computer),
            pairing_id: "test-incarnation:1".into(),
            machine_id: None,
            registry_platform: None,
            key_record: Some(
                KeyRecord::new([("bus_seal_x25519".into(), VersionedKey::new("aa01", 17))])
                    .unwrap(),
            ),
        }];
        for (caller, sees_bus, sees_pairing) in [
            (None, false, false),
            (Some(Principal::Direct), false, false),
            (Some(Principal::Unverified), false, false),
            (
                Some(Principal::Reserved {
                    module_id: "occipital".into(),
                }),
                false,
                false,
            ),
            (
                Some(Principal::Reserved {
                    module_id: "callosum".into(),
                }),
                false,
                false,
            ),
            (
                Some(Principal::Reserved {
                    module_id: "reserved:ckbus".into(),
                }),
                false,
                false,
            ),
            (
                Some(Principal::Reserved {
                    module_id: "ckbus".into(),
                }),
                true,
                false,
            ),
            (
                Some(Principal::Reserved {
                    module_id: "claustrum".into(),
                }),
                true,
                true,
            ),
        ] {
            let response = peer_keys_response(&peers, caller.as_ref());
            let mut expected = json!({"fingerprint": peers[0].public_key.fingerprint()});
            if sees_bus {
                expected["key_record"] = json!({"keys": {
                    "bus_seal_x25519": {"pub": "aa01", "version": "17"},
                }});
            }
            if sees_pairing {
                expected["class"] = json!("computer");
                expected["pairing_id"] = json!("test-incarnation:1");
            }
            assert_eq!(response, json!({"peers": [expected]}), "{caller:?}");
        }
    }

    #[test]
    fn peer_keys_response_pairing_classes_and_public_fleet_record_key() {
        use fed_module::roster::DeviceClass;
        let vault = subc_protocol::Principal::Reserved {
            module_id: "claustrum".into(),
        };
        for (device_class, class) in [
            (None, "unknown"),
            (Some(DeviceClass::Phone), "phone"),
            (Some(DeviceClass::Sim), "sim"),
            (Some(DeviceClass::Computer), "computer"),
        ] {
            let peers = [PeerKeys {
                public_key: DeviceKeypair::generate().unwrap().public(),
                device_class,
                pairing_id: "test-incarnation:17".into(),
                machine_id: None,
                registry_platform: None,
                key_record: Some(
                    fed_core::frame::KeyRecord::new([(
                        "fleet_record_ed25519".into(),
                        fed_core::frame::VersionedKey::new("aabb", 13),
                    )])
                    .unwrap(),
                ),
            }];
            let response = peer_keys_response(&peers, Some(&vault));
            assert_eq!(response["peers"][0]["class"], class);
            assert_eq!(response["peers"][0]["pairing_id"], "test-incarnation:17");
            let ordinary = peer_keys_response(&peers, None);
            assert!(ordinary["peers"][0].get("class").is_none());
            assert!(ordinary["peers"][0].get("pairing_id").is_none());
            assert_eq!(
                ordinary["peers"][0]["key_record"],
                response["peers"][0]["key_record"]
            );
            assert_eq!(
                ordinary["peers"][0]["key_record"]["keys"]["fleet_record_ed25519"],
                json!({"pub":"aabb","version":"13"})
            );
        }
    }

    #[test]
    fn registry_platform_response_present_absent_and_never_empty() {
        let peer = DeviceKeypair::generate().unwrap().public();
        for platform in [Some("ios"), None, Some("")] {
            let response = peer_keys_response(
                &[PeerKeys {
                    public_key: peer,
                    device_class: None,
                    pairing_id: "test-incarnation:1".into(),
                    machine_id: None,
                    key_record: None,
                    registry_platform: platform.map(str::to_string),
                }],
                None,
            );
            let value = response["peers"][0].get("registry_platform");
            assert_eq!(
                value,
                platform
                    .filter(|p| !p.is_empty())
                    .map(|p| json!(p))
                    .as_ref()
            );
        }
    }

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

    pub(super) fn temp_dir(tag: &str) -> PathBuf {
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

    /// Whether `source` reconstructs authority before building the shared
    /// state, seeds the catalog after that, and builds runtimes last.
    fn authority_reconstructed_first(source: &str) -> bool {
        let source = crate::source_scan::code(source);
        let reconstruct = ["AuthorityDomains::", "reconstruct(&store)"].concat();
        let reconstruct = source.find(&reconstruct).unwrap();
        let shared = source.find("let shared = Arc::new(Shared {").unwrap();
        let catalog = source.find("seed_catalog_hub(&shared)").unwrap();
        let runtimes = source
            .find("build_runtimes_with_control(Arc::clone(&shared))")
            .unwrap();
        reconstruct < shared && shared < catalog && catalog < runtimes
    }

    #[test]
    fn authority_reconstruction_precedes_runtime_construction_and_admission() {
        // Self-test before checking main.rs, so a blind order check fails here
        // instead of passing: with authority reconstruction moved after
        // shared-state construction, catalog seeding and runtime
        // construction, the order check must fail.
        let planted = [
            "let shared = Arc::new(Shared {",
            "seed_catalog_hub(&shared)",
            "build_runtimes_with_control(Arc::clone(&shared))",
            &["AuthorityDomains::", "reconstruct(&store)"].concat(),
        ]
        .join("\n");
        assert!(!authority_reconstructed_first(&planted));
        let comment = format!(
            "/* {} */\n{planted}",
            [
                "AuthorityDomains::reconstruct(&store)",
                "let shared = Arc::new(Shared {",
                "seed_catalog_hub(&shared)",
                "build_runtimes_with_control(Arc::clone(&shared))",
            ]
            .join("\n")
        );
        assert!(!authority_reconstructed_first(&comment));

        assert!(authority_reconstructed_first(include_str!("main.rs")));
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
                replay_tombstones_then_bind(
                    &store,
                    &[record],
                    Some(&address.to_string()),
                    &Arc::new(HealthState::default()),
                )
                .await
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

        let listener = replay.await.unwrap().unwrap().listener.unwrap();
        assert_eq!(listener.local_addr(), address);
        assert!(store.rdv_is_tombstoned(key).unwrap());
        drop(listener);
        // SQLite handles must close before Windows can delete their files.
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    /// A listen port another program holds must not stop startup: it goes on
    /// with no listener, health names the address, and nothing is left that
    /// would announce the address or map it through the router.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_with_the_listen_port_taken_continues_on_the_relay_and_announces_nothing() {
        let root = temp_dir("listen-port-taken");
        let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = taken.local_addr().unwrap().to_string();
        let health = Arc::new(HealthState::default());

        let startup = replay_tombstones_then_bind(&store, &[], Some(&address), &health)
            .await
            .expect("a taken listen port must not stop startup");

        assert!(startup.listener.is_none());
        let bound = startup.bound.borrow().clone();
        assert_eq!(bound.address(), None);
        assert!(!bound.announces_on_local_network(true));
        assert_eq!(bound.port_to_map(), None);
        let (status, summary, metrics, _) = health.report_async().await;
        assert_eq!(status, subc_protocol::session::HealthStatus::Degraded);
        assert_eq!(
            summary.as_deref(),
            Some(
                format!(
                    "Can't accept direct connections on {address}: the address is in use, so \
                     devices connect through the relay until the port is free and Connected \
                     Devices restarts"
                )
                .as_str()
            )
        );
        assert_eq!(metrics["listen_error"]["address"], address);
        drop(taken);
        drop(store);
        std::fs::remove_dir_all(root).ok();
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

    fn push_device_read_request(target_x25519_pubkey_hex: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "method": PUSH_DEVICE_READ_OPERATION,
            "params": { "target_x25519_pubkey_hex": target_x25519_pubkey_hex },
        }))
        .unwrap()
    }

    pub(super) fn test_secret_source(path: &Path) -> Arc<fed_module::secret_source::SecretSource> {
        fed_module::secret_source::SecretSource::for_test(
            path,
            Arc::new(DeviceKeypair::generate().unwrap()),
        )
        .unwrap()
    }

    pub(super) fn test_push_device_reader(control_url: &str, root: &Path) -> PushDeviceReader {
        let credential_path = root.join("rendezvous-credential.json");
        fed_module::rdv_control::write_credential(
            &credential_path,
            &fed_module::rdv_control::RendezvousCredential {
                device_token: "test-device-bearer".to_string(),
                account_signing_key: fed_core::rdv::AccountSigningKeyPin {
                    key_id: "test-key".to_string(),
                    ed25519_pubkey_hex: "00".repeat(32),
                },
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            },
        )
        .unwrap();
        PushDeviceReader::from_control_url(control_url, test_secret_source(&credential_path))
            .unwrap()
    }

    pub(super) async fn push_device_stub(
        status: &str,
        body: Vec<u8>,
    ) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let status = status.to_string();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, request_body) = read_push_fixture_request(&mut stream).await;
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            [headers.into_bytes(), request_body].concat()
        });
        (format!("ws://{address}/v1/ws"), task)
    }

    pub(super) async fn read_push_fixture_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        let header_end = loop {
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "push request headers were incomplete");
            request.extend_from_slice(&chunk[..read]);
        };
        let mut body = request.split_off(header_end);
        let headers = String::from_utf8(request).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while body.len() < content_length {
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0);
            body.extend_from_slice(&chunk[..read]);
        }
        (headers, body)
    }

    fn assert_push_device_read_error(outcome: HandlerOutcome) {
        let state =
            match &outcome {
                HandlerOutcome::Response(body) => serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("state")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    }),
                HandlerOutcome::Error { .. } | HandlerOutcome::ErrorWithDetail { .. } => None,
                HandlerOutcome::Streamed => None,
            };
        assert!(
            !matches!(
                state.as_deref(),
                Some("no_device" | "needs_reenrollment" | "no_route" | "ready")
            ),
            "a read failure must not return a device state: {outcome:?}"
        );
        assert!(
            matches!(outcome, HandlerOutcome::Error { .. }),
            "a read failure must be a SUBC error: {outcome:?}"
        );
    }

    pub(super) fn response_value(outcome: HandlerOutcome) -> serde_json::Value {
        match outcome {
            HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            other => panic!("unexpected handler outcome: {other:?}"),
        }
    }

    fn error_code(outcome: HandlerOutcome) -> String {
        match outcome {
            HandlerOutcome::Error { code, .. } => code,
            other => panic!("expected a handler error, got {other:?}"),
        }
    }

    fn account_read_request(params: Value) -> Value {
        json!({"method": ACCOUNT_READ_OPERATION, "params": params})
    }

    fn account_token(account_id: &str, expires_at_ms: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let claims = json!({
            "account_id": account_id,
            "x25519_pubkey_hex": "ab".repeat(32),
            "token_id": "token-id",
            "token_version": "1",
            "expires_at_ms": expires_at_ms,
        });
        format!(
            "{}.test-signature",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        )
    }

    fn write_account_credential(path: &Path, device_token: &str) {
        fed_module::rdv_control::write_credential(
            path,
            &fed_module::rdv_control::RendezvousCredential {
                device_token: device_token.to_string(),
                account_signing_key: fed_core::rdv::AccountSigningKeyPin {
                    key_id: "test-key".to_string(),
                    ed25519_pubkey_hex: "cd".repeat(32),
                },
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            },
        )
        .unwrap();
    }

    #[test]
    fn local_account_read_returns_verbatim_expired_account_id_and_exact_fields() {
        let root = temp_dir("account-read-expired-token");
        let path = root.join("fed-device-token.json");
        let account_id = "acct:Verbatim/é";
        write_account_credential(&path, &account_token(account_id, "0"));

        let response = response_value(handle_local_account_read_value(
            &account_read_request(json!({})),
            Some(test_secret_source(&path).as_ref()),
        ));
        assert_eq!(response, json!({"account_id": account_id}));
        assert_eq!(response.as_object().unwrap().len(), 1);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn local_account_read_without_credential_is_not_enrolled() {
        let root = temp_dir("account-read-missing-credential");
        let missing_path = root.join("missing.json");
        assert_eq!(
            error_code(handle_local_account_read_value(
                &account_read_request(json!({})),
                Some(test_secret_source(&missing_path).as_ref()),
            )),
            "not_enrolled"
        );

        let empty_token_path = root.join("empty-token.json");
        write_account_credential(&empty_token_path, "");
        assert_eq!(
            error_code(handle_local_account_read_value(
                &account_read_request(json!({})),
                Some(test_secret_source(&empty_token_path).as_ref()),
            )),
            "not_enrolled"
        );
        assert_eq!(
            error_code(handle_local_account_read_value(
                &account_read_request(json!({})),
                None,
            )),
            "not_enrolled"
        );
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn account_deletion_local_read_refuses_with_account_id() {
        let root = temp_dir("account-read-deleted");
        let path = root.join("credential.json");
        let source = test_secret_source(&path);
        let account_id = "01KDY02188DE1E710000000001";
        source
            .store_for_test()
            .set_enrollment_field(
                "deleted_account",
                &json!({"account_id": account_id, "deleted_at_ms": 1}),
            )
            .unwrap();
        let request = account_read_request(json!({}));
        let result = handle_local_account_read_value(&request, Some(&source));
        assert!(
            matches!(result, HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == "account_deleted" && detail == json!({"account_id": account_id}))
        );
        drop(source);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn local_account_read_corrupt_credential_is_distinct_from_not_enrolled() {
        let root = temp_dir("account-read-corrupt-credential");
        let path = root.join("credential.json");
        std::fs::write(&path, b"not json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            error_code(handle_local_account_read_value(
                &account_read_request(json!({})),
                Some(test_secret_source(&path).as_ref()),
            )),
            "credential_invalid"
        );

        write_account_credential(&path, "not-a-device-token");
        assert_eq!(
            error_code(handle_local_account_read_value(
                &account_read_request(json!({})),
                Some(test_secret_source(&path).as_ref()),
            )),
            "credential_invalid"
        );
        std::fs::remove_dir_all(root).ok();
    }

    /// Every answer that says something about the account, for readers in other programs.
    #[test]
    fn account_read_samples_match_production() {
        use sha2::Digest;

        const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let root = temp_dir("account-read-samples");
        let request = account_read_request(json!({}));
        let mut cases = Vec::new();
        let mut record = |name: &str, source: Option<&fed_module::secret_source::SecretSource>| {
            let mut case = json!({"name": name, "request": request});
            let (code, message, detail) = match handle_local_account_read_value(&request, source) {
                HandlerOutcome::Response(body) => {
                    case["reply"] = serde_json::from_slice(&body).unwrap();
                    cases.push(case);
                    return;
                }
                HandlerOutcome::Error { code, message } => (code, message, None),
                HandlerOutcome::ErrorWithDetail {
                    code,
                    message,
                    detail,
                } => (code, message, Some(detail)),
                other => panic!("unexpected answer {other:?}"),
            };
            case["error"] = json!({"code": code, "message": message});
            if let Some(detail) = detail {
                case["error"]["detail"] = detail;
            }
            cases.push(case);
        };

        let joined = root.join("joined.json");
        write_account_credential(&joined, &account_token(ACCOUNT, "0"));
        record("in_an_account", Some(&test_secret_source(&joined)));
        let none = test_secret_source(&root.join("none.json"));
        record("in_no_account", Some(&none));
        let deleted = test_secret_source(&root.join("deleted.json"));
        deleted
            .store_for_test()
            .set_enrollment_field(
                "deleted_account",
                &json!({"account_id": ACCOUNT, "deleted_at_ms": 1}),
            )
            .unwrap();
        record("its_account_was_deleted", Some(&deleted));
        let unreadable = root.join("unreadable.json");
        write_account_credential(&unreadable, "not-a-device-token");
        record(
            "the_sign_in_cannot_be_read",
            Some(&test_secret_source(&unreadable)),
        );
        drop((none, deleted));
        std::fs::remove_dir_all(root).ok();

        let samples = json!({"version": "account-read-v1", "cases": cases});
        let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
        let sums = format!("{:x}  cases.json\n", sha2::Sha256::digest(bytes.as_bytes()));
        let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        if let Some(output) = std::env::var_os("ACCOUNT_READ_V1_VECTOR_OUTPUT") {
            let directory = repository.join(output);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("cases.json"), &bytes).unwrap();
            std::fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
            return;
        }
        let published = repository.join("test-vectors/account-read-v1");
        let read = |name: &str| std::fs::read_to_string(published.join(name)).unwrap();
        assert_eq!(read("cases.json"), bytes);
        assert_eq!(read("SHA256SUMS"), sums);
    }

    #[test]
    fn local_account_read_refuses_unknown_params() {
        let error =
            handle_local_account_read_value(&account_read_request(json!({"unknown": true})), None);
        assert_eq!(error_code(error), "fed_bad_request");
    }

    #[tokio::test]
    async fn local_push_device_read_returns_each_cloud_state_byte_verbatim() {
        let target = "ab".repeat(32);
        let replies = [
            br#"{ "state": "no_device" }"#.to_vec(),
            br#"{ "state": "no_device", "reason": "wrong_key_field" }"#.to_vec(),
            br#"{ "state": "needs_reenrollment" }"#.to_vec(),
            br#"{ "state": "no_route" }"#.to_vec(),
            br#"{ "state": "no_route", "reason": "delivery_fenced" }"#.to_vec(),
            format!(r#"{{ "state": "ready", "push_seal_pubkey": "{}", "routes": [{{ "environment": "production", "platform_token": "token" }}], "future_field": true }}"#, "cd".repeat(32)).into_bytes(),
        ];

        for (index, reply) in replies.into_iter().enumerate() {
            let root = temp_dir(&format!("push-device-verbatim-{index}"));
            let (control_url, request) = push_device_stub("200 OK", reply.clone()).await;
            let reader = test_push_device_reader(&control_url, &root);
            let outcome =
                handle_local_push_device_read(&reader, &push_device_read_request(&target)).await;
            match outcome {
                HandlerOutcome::Response(body) => assert_eq!(body, reply),
                other => panic!("expected verbatim push device reply, got {other:?}"),
            }
            let request = String::from_utf8(request.await.unwrap()).unwrap();
            assert!(request.starts_with(&format!("GET /v1/push/device/{target} HTTP/1.1\r\n")));
            assert!(request.contains("authorization: Bearer test-device-bearer"));
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }
    }

    #[tokio::test]
    async fn malformed_hosted_push_device_reply_is_a_typed_refusal() {
        let target = "ab".repeat(32);
        let root = temp_dir("push-device-invalid-ready");
        let (control_url, request) = push_device_stub(
            "200 OK",
            br#"{"state":"ready","routes":[{"environment":"production","platform_token":"token"}]}"#.to_vec(),
        ).await;
        let reader = test_push_device_reader(&control_url, &root);
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        request.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn malformed_push_device_target_is_refused_without_an_http_call() {
        let root = temp_dir("push-device-bad-target");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = test_push_device_reader(
            &format!("ws://{}/v1/ws", listener.local_addr().unwrap()),
            &root,
        );

        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request("not-a-pubkey")).await,
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "malformed input must be rejected before contacting the cloud"
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn local_push_device_read_failure_modes_are_errors_not_states() {
        let target = "ab".repeat(32);

        let root = temp_dir("push-device-transport");
        // Keep the port without listening on it, so that no other test's server gets it.
        let silent = tokio::net::TcpSocket::new_v4().unwrap();
        silent.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let control_url = format!("ws://{}/v1/ws", silent.local_addr().unwrap());
        let reader = test_push_device_reader(&control_url, &root);
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();

        let root = temp_dir("push-device-missing-credential");
        let reader = PushDeviceReader::from_control_url(
            "ws://127.0.0.1:9/v1/ws",
            test_secret_source(&root.join("missing-credential.json")),
        )
        .unwrap();
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();

        let root = temp_dir("push-device-source-unavailable");
        let reader = test_push_device_reader("ws://127.0.0.1:9/v1/ws", &root);
        reader
            .secrets
            .fail_read_for_test("unavailable credential source");
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        drop(reader);
        std::fs::remove_dir_all(root).ok();

        for status in ["401 Unauthorized", "403 Forbidden"] {
            let root = temp_dir("push-device-auth");
            let (control_url, request) =
                push_device_stub(status, br#"{ "state": "no_device" }"#.to_vec()).await;
            let reader = test_push_device_reader(&control_url, &root);
            assert_push_device_read_error(
                handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
            );
            request.await.unwrap();
            drop(reader);
            std::fs::remove_dir_all(root).ok();
        }

        let root = temp_dir("push-device-unparseable");
        let (control_url, request) = push_device_stub("200 OK", b"not json".to_vec()).await;
        let reader = test_push_device_reader(&control_url, &root);
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        request.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();

        let root = temp_dir("push-device-unknown-state");
        let (control_url, request) =
            push_device_stub("200 OK", br#"{ "state": "future_state" }"#.to_vec()).await;
        let reader = test_push_device_reader(&control_url, &root);
        assert_push_device_read_error(
            handle_local_push_device_read(&reader, &push_device_read_request(&target)).await,
        );
        request.await.unwrap();
        drop(reader);
        std::fs::remove_dir_all(root).ok();
    }

    /// The HELLO_ACK machine id reaches `fed_identity`, a changed id replaces
    /// it, and an absent id leaves the recorded one untouched.
    ///
    /// MUTATION: make `record_daemon_machine_id` write any value on `None` and
    /// the absence assertions fail.
    #[test]
    fn daemon_machine_id_is_recorded_and_absence_leaves_it() {
        let dir = temp_dir("daemon-machine-id");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(store.machine_id().unwrap(), None);
        let first = MachineId::parse("fedcba9876543210fedcba9876543210").unwrap();
        let second = MachineId::parse("0123456789abcdef0123456789abcdef").unwrap();

        record_daemon_machine_id(&store, None).unwrap();
        assert_eq!(store.machine_id().unwrap(), None, "absence must not mint");

        record_daemon_machine_id(&store, Some(&first)).unwrap();
        assert_eq!(store.machine_id().unwrap(), Some(first.clone()));

        record_daemon_machine_id(&store, None).unwrap();
        assert_eq!(
            store.machine_id().unwrap(),
            Some(first.clone()),
            "absence must leave the recorded id untouched"
        );

        assert!(
            !store.record_machine_id(&first).unwrap(),
            "same id: no write"
        );
        record_daemon_machine_id(&store, Some(&second)).unwrap();
        assert_eq!(store.machine_id().unwrap(), Some(second));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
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
            outcome_binary: false,
            outcome_code: None,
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
                "outcome_omitted": "too_large",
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
        std::fs::remove_dir_all(&dir).ok();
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
            outcome_binary: false,
            outcome_code: None,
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
