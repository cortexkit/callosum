use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
#[cfg(test)]
use fed_core::identity::PushSealKeypair;
use fed_core::identity::{DeviceKeypair, PublicKey};
use fed_core::profile::{ExposeEntry, Profile};
use fed_core::rdv::AccountSigningKeyPin;
use fed_core::time::now_ms as unix_now_ms;
use reqwest::{blocking::Client, Url};
use serde::Deserialize;
use serde_json::Value;
use subc_protocol::MachineId;

pub(crate) mod computer_pair;
pub(crate) mod device_approval;
mod device_approval_ops;
pub(crate) mod enrollment;
mod help;
mod hub_join;
mod join;
#[cfg(test)]
pub(crate) use join::exit_for as join_step_exit_for;
mod remote_pair_ops;
mod secret_ops;
#[cfg(test)]
use enrollment::{enrollment_key_path, enrollment_transition_path, push_seal_key_path};
mod introduce;
pub(crate) mod qr_pair;
pub(crate) mod unpair;
mod unpair_device;
mod verify_you;

#[cfg(test)]
use crate::rdv_control::{write_credential, DeviceJoinedNotice, RendezvousCredential};
use crate::roster::{LocalTrust, OrgMembership, Provenance};
use crate::store::{
    export_trust_document, import_trust_document, rdv_cli_request_join_acks,
    rdv_cli_retire_roster_entry, rdv_cli_roster_list, rdv_cli_unanswered_join_notices,
    roster_cli_gone_devices, roster_cli_reenrolled_pending, ReenrolledPending,
    RosterRetirementOutcome,
};

const EXIT_FAILURE: u8 = 1;
const EXIT_UNVERIFIED: u8 = 2;
const FED_STORE_PATH_ENV: &str = "FED_STORE_PATH";

pub fn run_from_env() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("ck-callosum: {}", err.message);
            }
            ExitCode::from(err.exit_code)
        }
    }
}

/// The one line `ck` lists for this domain. `ck` runs `ck-callosum --ck-domain`
/// and hands `ck callosum <args>` to this binary only when that exits 0 and
/// prints exactly one non-empty line.
const CK_DOMAIN_HEADLINE: &str = "Connected Devices: pair your computers, phones and Alfonso";

/// The one line `ck-callosum --version` prints: the crate version and the
/// first 12 hex digits of the commit `build.rs` stamped into the binary. A copy
/// placed on another computer answers this without opening a store, reading
/// config or touching the network, so the placement can confirm which build
/// landed. A build made outside a git checkout has no commit and says
/// `unknown` there instead.
fn version_line() -> String {
    let short_sha = env!("CK_CALLOSUM_BUILD_GIT_SHA")
        .get(..12)
        .unwrap_or("unknown");
    format!("ck-callosum {} ({short_sha})", env!("CARGO_PKG_VERSION"))
}

fn run(args: Vec<OsString>) -> Result<(), CliError> {
    run_with_dispatch(args, |args, json| {
        verify_you::with_terminal(args, || dispatch(args, json))
    })
}

fn run_with_dispatch(
    mut args: Vec<OsString>,
    dispatch: impl FnOnce(&[OsString], bool) -> Result<(), CliError>,
) -> Result<(), CliError> {
    if args.len() == 1 && args[0] == "--ck-domain" {
        println!("{CK_DOMAIN_HEADLINE}");
        return Ok(());
    }
    // A rename can take a literal name that looks like a flag after `--`.
    let literal = if args
        .iter()
        .find(|arg| *arg != "--json")
        .is_some_and(|arg| arg == "rename")
    {
        args.iter()
            .position(|arg| arg == "--")
            .map(|index| args.split_off(index))
    } else {
        None
    };
    let json = args.iter().any(|arg| arg == "--json");
    if json {
        args.retain(|arg| arg != "--json");
    }
    let help = help::for_args(&args);
    // Help wins even over malformed arguments, including flags without values.
    // The daemon launches this binary with --subc <connection-file>, which
    // selects serve mode in main and does not enter the operator CLI.
    if args.iter().any(|arg| arg == "--help" || arg == "-h")
        || args.first().is_some_and(|arg| arg == "help")
        || matches!(args.as_slice(), [command, alias]
            if (command == "remote-pair" || command == "vault-hold") && alias == "help")
    {
        help.print();
        return Ok(());
    }
    if json && !help.supports_json() {
        return Err(help.hint(CliError::usage(format!(
            "--json isn't supported by `{}`",
            help.command()
        ))));
    }
    args.extend(literal.into_iter().flatten());
    dispatch(&args, json).map_err(|error| help.hint(error))
}

fn dispatch(args: &[OsString], json: bool) -> Result<(), CliError> {
    let (command, args) = args
        .split_first()
        .ok_or_else(|| missing_argument("command"))?;
    match string_arg(command, "command")?.as_str() {
        "--version" | "-V" => {
            no_extra_arguments(args.first())?;
            println!("{}", version_line());
            Ok(())
        }
        "audit" => cmd_audit(args),
        "fingerprint" => cmd_fingerprint(args),
        "add-peer" => cmd_add_peer(args, &mut std::io::stdout().lock()),
        "peer" => cmd_peer(args, json),
        "expose" => cmd_expose(args),
        "enroll" => cmd_enroll(args),
        "withdraw" => device_approval::withdraw(args),
        "login" => cmd_login(args),
        "devices" => cmd_devices(args, json),
        "pair" => cmd_pair(args),
        "remote-pair" => remote_pair_ops::run(args),
        "vault-hold" => remote_pair_ops::run_vault_hold(args),
        "share" => computer_pair::run_share(args),
        "hub" => computer_pair::run_hub(args, json),
        "introduce" => introduce::run(args),
        "unpair" => unpair_device::run(args, json),
        "join" => join::run(args),
        "rename" => join::run_rename(args),
        "roster" => cmd_roster(args),
        "trust" => cmd_trust(args),
        other => Err(CliError::usage(format!("unknown command '{other}'"))),
    }
}

fn cmd_fingerprint(args: &[OsString]) -> Result<(), CliError> {
    let usage = "fingerprint no longer accepts key or profile paths; use ck callosum fingerprint [--store <store-path>]";
    let mut store = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "fingerprint argument")?.as_str() {
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            other if other.starts_with('-') => return Err(unexpected_argument(other)),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument {other:?}; {usage}"
                )))
            }
        }
    }
    println!("{}", load_own_public_key(store)?.fingerprint());
    Ok(())
}

fn cmd_add_peer(args: &[OsString], output: &mut impl Write) -> Result<(), CliError> {
    let mut name = None;
    let mut pubkey = None;
    let mut address = None;
    let mut store = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--name" => {
                name = Some(parse_string_flag(args, &mut i, "--name")?);
            }
            "--pubkey" => {
                pubkey = Some(parse_string_flag(args, &mut i, "--pubkey")?);
            }
            "--address" => {
                address = Some(parse_string_flag(args, &mut i, "--address")?);
            }
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(unexpected_argument(other)),
        }
    }

    let name = require_flag(name, "--name")?;
    let public_key = PublicKey::from_hex(&require_flag(pubkey, "--pubkey")?).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("peer public key must be a real X25519 public key: {e}"),
        )
    })?;

    let path = require_device_store(store)?;
    let own = load_own_public_key(Some(path.clone()))?;
    let before = crate::store::device_configuration_cli_read(&path).map_err(device_store_error)?;
    if let Some(existing) = before
        .devices
        .iter()
        .find(|device| device.public_key == public_key)
    {
        if existing.name == name && existing.address == address {
            let short = public_key.fingerprint();
            let short = short.get(..8).unwrap_or(&short);
            writeln!(
                output,
                "Nothing changed: {} ({short}) is already recorded as an unpaired device.",
                fed_core::pairing::display_safe(&name)
            )
            .map_err(device_store_error)?;
            return Ok(());
        }
    }
    crate::store::add_unpaired_device(
        &path,
        own,
        crate::store::PairedDevice {
            public_key,
            bind_session: format!("fed-peer-{name}"),
            name: name.clone(),
            address,
            permission_group: None,
        },
    )
    .map_err(device_store_error)?;
    let short = public_key.fingerprint();
    let short = short.get(..8).unwrap_or(&short);
    writeln!(
        output,
        "{} ({short}) recorded as an unpaired device.",
        fed_core::pairing::display_safe(&name)
    )
    .map_err(device_store_error)?;
    Ok(())
}

fn cmd_expose(args: &[OsString]) -> Result<(), CliError> {
    let (action, args) = args
        .split_first()
        .ok_or_else(|| missing_argument("action"))?;
    match string_arg(action, "expose action")?.as_str() {
        "show" => {
            let store = match args.first() {
                None => None,
                Some(flag) if flag == "--store" => {
                    let mut i = 0;
                    let store = parse_path_flag(args, &mut i, "--store")?;
                    no_extra_arguments(args.get(i))?;
                    Some(store)
                }
                Some(other) => return Err(unexpected_argument(other)),
            };
            let store = require_device_store(store)?;
            print!("{}", render_exposures(&read_device_policy(&store)?));
            Ok(())
        }
        action @ ("add" | "remove") => cmd_expose_edit(args, action),
        other => Err(CliError::usage(format!(
            "unknown expose action '{other}' (expected show, add, or remove)"
        ))),
    }
}

fn render_exposures(profile: &Profile) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    let mut peers: Vec<_> = profile.peers.iter().collect();
    peers.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.public_key.to_hex().cmp(&b.public_key.to_hex()))
    });
    for peer in peers {
        writeln!(output, "{} {}", peer.name, peer.public_key.to_hex()).expect("string write");
        let mut entries: Vec<_> = peer
            .expose
            .iter()
            .map(|entry| match entry {
                ExposeEntry::Operation { module, operation } => (module, "operation", operation),
                ExposeEntry::Tool { module, tool } => (module, "tool", tool),
            })
            .collect();
        entries.sort_unstable();
        for (module, axis, name) in entries {
            writeln!(output, "  {module} {axis} {name}").expect("string write");
        }
    }
    for (group, entries) in &profile.share_operations {
        let mut operations: Vec<_> = entries
            .iter()
            .filter_map(|entry| match entry {
                ExposeEntry::Operation { module, operation } => Some((module, operation)),
                ExposeEntry::Tool { .. } => None,
            })
            .collect();
        if operations.is_empty() {
            continue;
        }
        operations.sort_unstable();
        writeln!(output, "Share-sheet operations for profile {group}:").expect("string write");
        for (module, operation) in operations {
            writeln!(output, "  {module} operation {operation}").expect("string write");
        }
    }
    if output.is_empty() {
        output.push('\n');
    }
    output
}

fn cmd_expose_edit(args: &[OsString], action: &str) -> Result<(), CliError> {
    expose_edit_with(args, action, trust_ops, std::io::stdout())
}

fn expose_edit_with(
    args: &[OsString],
    action: &str,
    edit: impl FnOnce(&str, Value) -> Result<Value, CliError>,
    output: impl Write,
) -> Result<(), CliError> {
    reject_edit_store(args)?;
    let (mut group, mut module, mut tool, mut operation) = (None, None, None, None);
    let mut share = false;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--profile" => group = Some(parse_string_flag(args, &mut i, "--profile")?),
            "--module" => module = Some(parse_string_flag(args, &mut i, "--module")?),
            "--tool" => tool = Some(parse_string_flag(args, &mut i, "--tool")?),
            "--operation" => operation = Some(parse_string_flag(args, &mut i, "--operation")?),
            "--share" => {
                share = true;
                i += 1;
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    if share && (tool.is_some() || operation.is_none()) {
        return Err(CliError::usage("--share requires --operation, not --tool"));
    }
    if tool.is_some() == operation.is_some() {
        return Err(CliError::usage(
            "specify exactly one of --tool and --operation",
        ));
    }
    let group = require_flag(group, "--profile")?;
    let module = require_flag(module, "--module")?;
    let entry = if let Some(tool) = tool.as_deref() {
        ("tool", tool)
    } else {
        (
            if share {
                "share-sheet operation"
            } else {
                "operation"
            },
            operation.as_deref().expect("validated exposure axis"),
        )
    };
    let mut params = serde_json::json!({
        "add": action == "add", "group": group, "module": module,
        "tool": tool, "operation": operation,
    });
    if share {
        params["share"] = Value::Bool(true);
    }
    let reply = edit(crate::trust_management::EXPOSE_EDIT, params)?;
    write_expose_edit_result(action, &group, &module, entry, &reply, output)
}

fn write_expose_edit_result(
    action: &str,
    group: &str,
    module: &str,
    (axis, entry): (&str, &str),
    reply: &Value,
    mut output: impl Write,
) -> Result<(), CliError> {
    if reply["changed"].as_bool() == Some(false) {
        writeln!(output, "Nothing changed.")
    } else if action == "add" {
        writeln!(output, "Added {axis} {module}/{entry} to profile {group}.")
    } else {
        writeln!(
            output,
            "Removed {axis} {module}/{entry} from profile {group}."
        )
    }
    .map_err(device_store_error)?;
    if action == "add" && reply["devices"].as_array().is_some_and(Vec::is_empty) {
        if reply["created"].as_bool() == Some(true) {
            writeln!(
                output,
                "Created new profile {group}; no paired device uses it yet."
            )
        } else {
            writeln!(output, "No paired device uses profile {group}.")
        }
        .map_err(device_store_error)?;
    }
    if reply["changed"].as_bool() == Some(false) {
        return Ok(());
    }
    for status in reply["devices"].as_array().into_iter().flatten() {
        if let (Some(name), Some(verified)) =
            (status["name"].as_str(), status["verified"].as_bool())
        {
            writeln!(output, "{name} verified={verified}").map_err(device_store_error)?;
        }
    }
    Ok(())
}

async fn peer_set_profile_with_ops(
    ops: &computer_pair::DaemonOps,
    peer: &str,
    group: &str,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let reply = confirm_trust_op(
        ops,
        crate::trust_management::SET_PROFILE,
        serde_json::json!({"peer": peer, "group": group}),
    )
    .await?;
    let (Some(changed), Some(name), Some(fingerprint), Some(group)) = (
        reply["changed"].as_bool(),
        reply["name"].as_str(),
        reply["fingerprint"].as_str(),
        reply["group"].as_str(),
    ) else {
        return Err(CliError::new(
            EXIT_FAILURE,
            "invalid device profile reply from Connected Devices",
        ));
    };
    let name = fed_core::pairing::display_safe(name);
    let short = fingerprint.get(..8).unwrap_or(fingerprint);
    if changed {
        writeln!(output, "{name} ({short}) profile is now {group}.")
    } else {
        writeln!(
            output,
            "Nothing changed: {name} ({short}) profile is already {group}."
        )
    }
    .map_err(device_store_error)
}

fn cmd_peer(args: &[OsString], json: bool) -> Result<(), CliError> {
    reject_edit_store(args)?;
    let action = required_argument(args.first(), "action")?;
    match string_arg(action, "action")?.as_str() {
        "set-profile" => cmd_peer_set_profile(&args[1..]),
        "access" => cmd_peer_access(&args[1..], json),
        _ => Err(unexpected_argument(action)),
    }
}

fn cmd_peer_set_profile(args: &[OsString]) -> Result<(), CliError> {
    let (mut peer, mut group) = (None, None);
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--peer" => peer = Some(parse_string_flag(args, &mut i, "--peer")?),
            "--profile" => group = Some(parse_string_flag(args, &mut i, "--profile")?),
            other => return Err(unexpected_argument(other)),
        }
    }
    let peer = require_flag(peer, "--peer")?;
    let group = require_flag(group, "--profile")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(device_store_error)?;
    runtime.block_on(async {
        let ops = connect_daemon().await?;
        let mut output = std::io::stdout().lock();
        peer_set_profile_with_ops(&ops, &peer, &group, &mut output).await
    })
}

fn cmd_peer_access(args: &[OsString], json: bool) -> Result<(), CliError> {
    let wanted = string_arg(required_argument(args.first(), "device")?, "device")?;
    no_extra_arguments(args.get(1))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(device_store_error)?;
    runtime.block_on(async {
        let ops = connect_daemon().await?;
        let mut output = std::io::stdout().lock();
        peer_access_with_ops(&ops, &wanted, json, &mut output).await
    })
}

/// Resolve the `peer access` device argument to a fingerprint. A public key
/// selects its own fingerprint; otherwise an exact fingerprint wins over a
/// name, and a name must select exactly one device.
pub(crate) fn resolve_peer_access_fingerprint(
    inventory: &Value,
    wanted: &str,
) -> Result<String, CliError> {
    if let Ok(key) = PublicKey::from_hex(wanted) {
        let fingerprint = key.fingerprint();
        let known = inventory["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|device| device["fingerprint"].as_str() == Some(fingerprint.as_str()));
        if known {
            return Ok(fingerprint);
        }
        return Err(CliError::usage(
            "no paired device matches; pass its fingerprint",
        ));
    }
    let devices = inventory["devices"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                "Connected Devices returned no valid device list",
            )
        })?;
    let device = computer_pair::resolve_device(devices, wanted, "paired device")?;
    device["fingerprint"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                "Connected Devices returned no valid fingerprint",
            )
        })
}

/// Format a `callosum.device_access_read` reply as grouped text: one line per
/// operation with its reported state and where its access comes from.
pub(crate) fn render_peer_access(reply: &Value) -> Result<String, CliError> {
    use std::fmt::Write as _;
    let invalid = || {
        CliError::new(
            EXIT_FAILURE,
            "invalid device access reply from Connected Devices",
        )
    };
    let name = reply["name"].as_str().ok_or_else(invalid)?;
    let fingerprint = reply["fingerprint"].as_str().ok_or_else(invalid)?;
    let class = reply["class"].as_str().unwrap_or("unknown");
    let profile = reply["profile"]
        .as_str()
        .map_or_else(|| "none".to_owned(), str::to_owned);
    let revision = reply["revision"].as_u64().ok_or_else(invalid)?;
    let modules = reply["modules"].as_array().ok_or_else(invalid)?;
    let mut output = String::new();
    let short = fingerprint.get(..8).unwrap_or(fingerprint);
    writeln!(
        output,
        "{} ({short}) access: profile {profile}, revision {revision}, class {class}",
        fed_core::pairing::display_safe(name)
    )
    .expect("string write");
    let mut counts = [0_usize; 3];
    let mut total = 0_usize;
    let mut waiting = [
        ("release_build_required", 0_usize),
        ("requires_unavailable", 0),
        ("module_not_running", 0),
    ];
    for module in modules {
        let id = module["module"].as_str().ok_or_else(invalid)?;
        let display = module["display_name"].as_str().unwrap_or(id);
        let groups = module["groups"].as_array().ok_or_else(invalid)?;
        let top = module["operations"].as_array().ok_or_else(invalid)?;
        let mut rows = Vec::new();
        for group in groups {
            for operation in group["operations"].as_array().ok_or_else(invalid)? {
                rows.push(operation);
            }
        }
        rows.extend(top);
        let state = if !rows.is_empty() && rows.iter().all(|row| row["state"] == "unavailable") {
            "unavailable"
        } else {
            module["state"].as_str().unwrap_or("unknown")
        };
        let view_only = module["view_only"].as_bool().unwrap_or(false);
        if view_only {
            writeln!(output, "{id} ({display}) {state} view-only:").expect("string write");
        } else {
            writeln!(output, "{id} ({display}) {state}:").expect("string write");
        }
        for operation in rows {
            let name = operation["name"].as_str().ok_or_else(invalid)?;
            let surface = operation["surface"].as_str().ok_or_else(invalid)?;
            let state = operation["state"].as_str().ok_or_else(invalid)?;
            let source = operation["source"].as_str().ok_or_else(invalid)?;
            match state {
                "on" => counts[0] += 1,
                "off" => counts[1] += 1,
                "unavailable" => {
                    counts[2] += 1;
                    for (reason, count) in &mut waiting {
                        *count += usize::from(operation["reason"] == *reason);
                    }
                }
                _ => {}
            }
            total += 1;
            writeln!(output, "  {surface}/{name} {state} ({source})").expect("string write");
        }
    }
    writeln!(
        output,
        "{} on, {} off, {} unavailable ({} operations in {} modules)",
        counts[0],
        counts[1],
        counts[2],
        total,
        modules.len()
    )
    .expect("string write");
    for (reason, count) in waiting.into_iter().filter(|(_, count)| *count > 0) {
        let why = match reason {
            // A phone proves its released app anew on each connection, so any phone
            // shows these as unavailable while it is offline.
            "release_build_required" => "this phone must be connected with the released app",
            "requires_unavailable" => "another operation they need isn't available",
            _ => "their module isn't running",
        };
        writeln!(output, "  {count} unavailable: {why}").expect("string write");
    }
    Ok(output)
}

async fn peer_access_with_ops(
    ops: &impl computer_pair::PairOps,
    wanted: &str,
    json: bool,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let refused = |refusal: (String, String)| {
        CliError::new(EXIT_FAILURE, refusal_text(&refusal.0, &refusal.1))
    };
    let inventory = ops
        .call(crate::DEVICES_READ_OPERATION, serde_json::json!({}))
        .await
        .map_err(refused)?;
    let fingerprint = resolve_peer_access_fingerprint(&inventory, wanted)?;
    let reply = ops
        .call(
            crate::runtime::device_access::READ,
            serde_json::json!({"fingerprint": fingerprint}),
        )
        .await
        .map_err(refused)?;
    if json {
        writeln!(
            output,
            "{}",
            serde_json::to_string_pretty(&reply).expect("daemon reply serializes")
        )
        .map_err(device_store_error)
    } else {
        let text = render_peer_access(&reply)?;
        let device = inventory["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|device| device["fingerprint"].as_str() == Some(fingerprint.as_str()));
        let proof =
            device.and_then(|device| crate::android_proof::wording::sentence(&device["proof"]));
        match (proof, text.split_once('\n')) {
            (Some(proof), Some((device, access))) => {
                write!(output, "{device}\n{proof}\n{access}")
            }
            _ => write!(output, "{text}"),
        }
        .map_err(device_store_error)
    }
}

fn require_device_store(explicit: Option<PathBuf>) -> Result<PathBuf, CliError> {
    daemon_store_path(explicit).ok_or_else(|| {
        CliError::usage(
            "could not find Connected Devices' store; pass --store or set FED_STORE_PATH",
        )
    })
}

fn reject_edit_store(args: &[OsString]) -> Result<(), CliError> {
    if args.iter().any(|arg| arg == "--store") {
        return Err(CliError::usage("--store is no longer accepted for this command; omit it and run against this computer's store"));
    }
    Ok(())
}

fn trust_ops(method: &str, params: Value) -> Result<Value, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(device_store_error)?
        .block_on(async {
            let ops = connect_daemon().await?;
            confirm_trust_op(&ops, method, params).await
        })
}

async fn connect_daemon() -> Result<computer_pair::DaemonOps, CliError> {
    let consumer =
        subc_client_rs::SubcConsumer::connect_default(subc_client_rs::ConsumerOptions::default())
            .await
            .map_err(device_store_error)?;
    Ok(computer_pair::DaemonOps {
        consumer: consumer.into(),
    })
}

/// A refusal as a person reads it. A code follows only a message that wasn't
/// written for them, where it's the one thing to search for.
fn refusal_text(code: &str, message: &str) -> String {
    if crate::trust_confirmation::speaks_to_person(code) {
        message.to_owned()
    } else {
        format!("{message} ({code})")
    }
}

async fn confirm_trust_op(
    ops: &computer_pair::DaemonOps,
    method: &str,
    params: Value,
) -> Result<Value, CliError> {
    confirm_management(ops, method, params)
        .await?
        .map_err(|refusal| {
            let message = if method == crate::remote_pairing_batch::BATCH_OPEN
                && refusal.code == "fed_prompt_too_long"
            {
                crate::remote_pairing_batch::PROMPT_TOO_LONG_MESSAGE
            } else {
                &refusal.message
            };
            CliError::new(EXIT_FAILURE, refusal_text(&refusal.code, message))
        })
}

/// Call a management operation that may ask the person to confirm, with the
/// typed confirmation where the daemon asks for one. The outer error is a
/// failure in this terminal, the inner one the daemon's refusal.
async fn confirm_management(
    ops: &computer_pair::DaemonOps,
    method: &str,
    mut params: Value,
) -> Result<Result<Value, subc_protocol::ErrorBody>, CliError> {
    loop {
        let refusal = match ops.call_management(method, params.clone()).await {
            Ok(reply) => return Ok(Ok(reply)),
            Err(error) => error,
        };
        let retry = params
            .as_object_mut()
            .expect("management params object")
            .remove("confirm")
            .is_some();
        if retry && refusal.code == crate::trust_confirmation::STALE {
            eprintln!("The requested change no longer matches the confirmation; starting over.");
            continue;
        }
        if retry || refusal.code != crate::trust_confirmation::TYPED_REQUIRED {
            return Ok(Err(refusal));
        }
        params["confirm"] = Value::String(
            typed_confirmation(refusal.detail.as_ref())
                .await
                .map_err(|error| CliError::new(EXIT_FAILURE, error))?,
        );
    }
}

/// Shows the daemon's question on a computer that has no prompt to verify the person, and
/// returns the token that repeats the call with the typed yes.
async fn typed_confirmation(detail: Option<&Value>) -> Result<String, String> {
    use std::io::IsTerminal;
    let detail = detail.ok_or("missing typed confirmation details")?;
    let summary = detail["summary"]
        .as_str()
        .ok_or("missing confirmation summary")?;
    let token = detail["confirm"]
        .as_str()
        .ok_or("missing confirmation token")?;
    if !std::io::stdin().is_terminal() {
        return Err("Typing the confirmation needs a terminal. No change was made.".into());
    }
    eprint!("{summary} Type yes to confirm: ");
    std::io::stderr()
        .flush()
        .map_err(|error| error.to_string())?;
    let answer = read_operator_line()
        .await
        .map_err(|error| error.to_string())?;
    if answer.trim() != "yes" {
        return Err("You declined. No change was made.".into());
    }
    Ok(token.to_owned())
}

async fn read_operator_line() -> std::io::Result<String> {
    start_reading_line()?.await.map_err(std::io::Error::other)?
}

type LineRead = tokio::sync::oneshot::Receiver<std::io::Result<String>>;

fn start_reading_line() -> std::io::Result<LineRead> {
    let (send, receive) = tokio::sync::oneshot::channel();
    // Keep the daemon connection and its deadlines running while the terminal
    // waits for input. A detached reader does not hold up CLI shutdown.
    std::thread::Builder::new()
        .name("operator-input".into())
        .spawn(move || {
            let mut line = String::new();
            let result = std::io::stdin().read_line(&mut line).map(|_| line);
            let _ = send.send(result);
        })?;
    Ok(receive)
}

/// The lines that a person types, for a command that waits for them beside
/// other events. The terminal is read only while the command waits for a line:
/// at another moment this computer may ask for the person's password there, and
/// a reader of ours would take it.
pub(crate) enum TypedLines {
    Terminal {
        start: fn() -> std::io::Result<LineRead>,
        /// A read that was started for an earlier wait and has no line yet.
        reading: Option<LineRead>,
    },
    Channel(tokio::sync::mpsc::Receiver<String>),
}

impl TypedLines {
    fn terminal() -> Self {
        Self::Terminal {
            start: start_reading_line,
            reading: None,
        }
    }

    /// For a command that takes no answers.
    fn none() -> Self {
        Self::Channel(tokio::sync::mpsc::channel(1).1)
    }

    /// The next line, or `None` if there won't be one. If the caller stops
    /// waiting, the next call goes on with the same read, so no line is lost.
    async fn next(&mut self) -> Option<String> {
        match self {
            Self::Channel(lines) => lines.recv().await,
            Self::Terminal { start, reading } => {
                if reading.is_none() {
                    *reading = Some(start().ok()?);
                }
                let line = reading.as_mut()?.await;
                *reading = None;
                line.ok()?.ok().filter(|line| !line.is_empty())
            }
        }
    }
}

pub(crate) fn read_device_policy(store: &Path) -> Result<Profile, CliError> {
    let path = Some(store.to_path_buf());
    let own = load_own_public_key(path.clone())?;
    let classes = peer_exposure_classes(path)?;
    crate::store::device_configuration_cli_read(store)
        .map_err(device_store_error)?
        .policy(own, |key| classes.get(&key).copied().unwrap_or_default())
        .map_err(device_store_error)
}

fn device_store_error(error: impl std::fmt::Display) -> CliError {
    CliError::new(EXIT_FAILURE, format!("device configuration: {error}"))
}

/// Reads a sign-in secret from a file without exposing it in the process list.
/// Group- or world-readable files are refused because they expose the secret to
/// other local users just as surely as a command-line argument does.
fn read_account_file(path: &Path) -> Result<String, CliError> {
    read_private_secret_file(path, "--account-file")
}

fn read_login_token_file(path: &Path) -> Result<String, CliError> {
    read_private_secret_file(path, "--token-file")
}

fn read_private_secret_file(path: &Path, flag: &str) -> Result<String, CliError> {
    let unreadable = |error: std::io::Error| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read {flag} '{}': {error}", path.display()),
        )
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).map_err(unreadable)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!(
                    "{flag} '{}' is readable by other users (mode {:o}); make it owner-only (chmod 600)",
                    path.display(),
                    mode & 0o777
                ),
            ));
        }
    }
    let token = fs::read_to_string(path).map_err(unreadable)?;
    let token = token.trim();
    if token.is_empty() {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("{flag} '{}' is empty", path.display()),
        ));
    }
    Ok(token.to_string())
}

fn cmd_enroll(args: &[OsString]) -> Result<(), CliError> {
    secret_ops::run("enroll", args)
}

fn cmd_login(args: &[OsString]) -> Result<(), CliError> {
    secret_ops::run("login", args)
}

fn cmd_devices(args: &[OsString], json: bool) -> Result<(), CliError> {
    if args.first().is_some_and(|s| {
        matches!(
            s.to_str(),
            Some("list" | "approve" | "cancel" | "remove" | "removal-cancel")
        )
    }) {
        return device_approval::run(args, json);
    }
    let mut store_path = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "devices argument")?.as_str() {
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other if other.starts_with('-') => return Err(unexpected_argument(other)),
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    // The subcommand is the first word that is not a flag, so
    // `devices --store <path> ack <fingerprint>` is an ack like the flag-last form.
    let is_ack = positional.first().is_some_and(|word| word == "ack");
    if is_ack {
        positional.remove(0);
    }
    // The two shapes that older releases accepted, `devices <credential-path>`
    // and `devices ack <credential-path> <fingerprint>`, get a pointer to the
    // replacement flag. Any other stray word gets the usage line.
    let legacy_shape = if is_ack {
        positional.len() == 2
    } else {
        positional.len() == 1
    };
    if legacy_shape {
        return Err(CliError::usage(format!(
            "devices no longer accepts a credential path; use --store <store-path> instead of {:?}",
            positional[0]
        )));
    }
    if is_ack && positional.is_empty() {
        return Err(missing_argument("fingerprint"));
    }
    no_extra_arguments(positional.get(usize::from(is_ack)))?;
    let store_path = daemon_store_path(store_path);
    if is_ack {
        let fingerprint = string_arg(
            positional.last().expect("validated fingerprint"),
            "fingerprint",
        )?;
        let path = store_path.ok_or_else(|| {
            CliError::usage(format!(
                "devices ack requires --store <store-path> or {FED_STORE_PATH_ENV}"
            ))
        })?;
        let count = rdv_cli_request_join_acks(&path, &fingerprint, unix_now_ms())
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices ack failed: {e}")))?;
        println!("ack requested for {count} device_joined event(s): {fingerprint}");
        return Ok(());
    }

    let Some(path) = store_path else {
        return Err(CliError::usage(format!(
            "devices listing requires --store <store-path> or {FED_STORE_PATH_ENV}"
        )));
    };
    let notices = rdv_cli_unanswered_join_notices(&path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices failed: {e}")))?;
    print!("{}", join_notices_text(&notices));
    for (peer, name) in roster_cli_gone_devices(&path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices failed: {e}")))?
    {
        println!("{}", gone_device_line(peer, name.as_deref()));
        let introduced = crate::store::introduced_cli_names(&path, peer)
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices failed: {e}")))?;
        if let Some(line) = introduced_computers_line(&introduced) {
            println!("{line}");
        }
    }
    for reenrolled in roster_cli_reenrolled_pending(&path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices failed: {e}")))?
    {
        let fingerprint_of = |peer_pubkey_hex: String| {
            PublicKey::from_hex(&peer_pubkey_hex)
                .map(|key| key.fingerprint())
                .unwrap_or(peer_pubkey_hex)
        };
        match reenrolled {
            ReenrolledPending::RepairRequired { peer_pubkey_hex } => println!(
                "previously removed device re-enrolling — re-pair required: {}",
                fingerprint_of(peer_pubkey_hex)
            ),
            ReenrolledPending::Unreadable {
                peer_pubkey_hex,
                reason,
            } => eprintln!(
                "ck-callosum: warning: cannot tell whether removed device {} is re-enrolling: {reason}",
                fingerprint_of(peer_pubkey_hex)
            ),
        }
    }
    Ok(())
}

/// What `ck callosum devices` says about devices that joined the account and that
/// the person hasn't answered for. `notices` are in the order of their time. A
/// device that joined several times is shown once, with its newest join, because
/// both commands act on the device and not on one join.
fn join_notices_text(notices: &[crate::store::DeviceJoinedNoticeRow]) -> String {
    use std::fmt::Write as _;
    let newest: Vec<_> = notices
        .iter()
        .enumerate()
        .filter(|(index, notice)| {
            !notices[index + 1..]
                .iter()
                .any(|later| later.device_pubkey == notice.device_pubkey)
        })
        .map(|(_, notice)| notice)
        .collect();
    let mut text = String::new();
    if !newest.is_empty() {
        text.push_str("New in your account since you last looked:\n");
    }
    for notice in newest {
        let fingerprint = PublicKey::from_hex(&notice.device_pubkey)
            .map(|key| key.fingerprint())
            .unwrap_or_else(|_| notice.device_pubkey.clone());
        // The device chose its name, so it must not reach the terminal as it is.
        let name = fed_core::pairing::display_safe(&notice.device_name);
        let name = match name.trim() {
            "" => "A device without a name",
            name => name,
        };
        let system = crate::remote_pair_runtime::batch::system_name(&notice.platform);
        let joined = fed_core::time::card_time_utc(&notice.issued_at_ms);
        // Both commands name the whole fingerprint: `ack` takes nothing shorter,
        // and another device can have the same name.
        let _ = write!(
            text,
            "  {name} ({system}), joined on {joined}
    You don't know it? Remove it with `ck callosum devices remove {fingerprint} --account-file <file>`.
    You do? Hide this with `ck callosum devices ack {fingerprint}`.
"
        );
    }
    text
}

/// The line of `ck callosum devices` for a paired device that the account doesn't list any more.
fn gone_device_line(peer: PublicKey, name: Option<&str>) -> String {
    let fingerprint = peer.fingerprint();
    let name = name.map(fed_core::pairing::display_safe);
    let shown = match name.filter(|name| !name.is_empty()) {
        Some(name) => format!("{name} ({fingerprint})"),
        None => fingerprint,
    };
    format!("removed from your account, no access here: {shown}")
}

/// What stands below a removed computer that introduced others to this one.
/// They stay paired, so the person has to decide about them.
fn introduced_computers_line(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| {
        format!(
            "  Paired here through it, and still paired: {}. If you no longer trust a computer, unpair it too: ck callosum unpair <name>",
            names.join(", ")
        )
    })
}

fn cmd_trust(args: &[OsString]) -> Result<(), CliError> {
    let subcommand = required_argument(args.first(), "subcommand")?;
    match string_arg(subcommand, "trust subcommand")?.as_str() {
        "export" => cmd_trust_export(&args[1..]),
        "import" => cmd_trust_import(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown trust subcommand '{other}' (expected export or import)"
        ))),
    }
}

fn cmd_trust_export(args: &[OsString]) -> Result<(), CliError> {
    let output_path = PathBuf::from(required_argument(args.first(), "out.json")?);
    no_extra_arguments(args.get(1))?;
    let store_path = resolve_store_path(None).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!("trust export requires {FED_STORE_PATH_ENV}"),
        )
    })?;
    // Opening SQLite read-only can still create its write-ahead-log files
    // (`-wal`, `-shm`), so reject unsafe destinations before opening the
    // source database.
    let destination = trust_export_destination(&store_path, &output_path)?;
    let artifact = export_trust_document(&store_path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("trust export failed: {error}")))?;
    write_trust_export(&destination, &artifact.bytes)?;
    println!(
        "trust export source_incarnation={} digest={} output={}",
        artifact.source_incarnation,
        artifact.digest,
        output_path.display()
    );
    Ok(())
}

fn trust_export_path(path: &Path) -> Result<PathBuf, CliError> {
    let path = resolve_symlink_target(path)?;
    match fs::canonicalize(&path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Resolve the existing ancestors, so export still refuses a path
            // that names a `-wal` or `-shm` file SQLite hasn't created yet.
            let name = path.file_name().ok_or_else(|| device_store_error(&error))?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Ok(trust_export_path(parent)?.join(name))
        }
        Err(error) => Err(device_store_error(error)),
    }
}

fn trust_export_destination(source: &Path, output: &Path) -> Result<PathBuf, CliError> {
    let destination = trust_export_path(output)?;
    let canonical_source = trust_export_path(source)?;
    let equal = |path: &Path| {
        destination == path
            || (cfg!(windows)
                && destination
                    .as_os_str()
                    .eq_ignore_ascii_case(path.as_os_str()))
    };
    let refuses_destination = |reason: &str| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "refusing trust export output '{}': {reason}",
                output.display()
            ),
        )
    };
    for base in [source, &canonical_source] {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = base.as_os_str().to_os_string();
            path.push(suffix);
            if equal(&trust_export_path(Path::new(&path))?) {
                return Err(refuses_destination(
                    "it names the source store or one of its SQLite sidecars",
                ));
            }
        }
    }
    match fs::metadata(&destination) {
        Ok(metadata) if metadata.is_file() => {
            let reader =
                std::io::BufReader::new(fs::File::open(&destination).map_err(device_store_error)?);
            if !crate::store::is_trust_export(reader) {
                return Err(refuses_destination(
                    "the existing file is not a trust export",
                ));
            }
        }
        Ok(_) => return Err(refuses_destination("the destination is not a regular file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(device_store_error(error)),
    }
    Ok(destination)
}

/// Write the export by temp file and rename, so an interrupted write never
/// leaves a truncated document where an earlier, complete export used to be.
fn write_trust_export(output_path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    atomic_replace(output_path, bytes).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "write trust export '{}': {}",
                output_path.display(),
                error.message
            ),
        )
    })
}

fn cmd_trust_import(args: &[OsString]) -> Result<(), CliError> {
    let input = required_argument(args.first(), "in.json")?;
    string_arg(input, "trust import document")?;
    let input_path = PathBuf::from(input);
    let mut store_directory = None;
    let mut index = 1;
    while index < args.len() {
        match string_arg(&args[index], "trust import flag")?.as_str() {
            "--into" => {
                store_directory = Some(parse_path_flag(args, &mut index, "--into")?);
            }
            other => return Err(unexpected_argument(other)),
        }
    }
    let store_directory = require_flag(store_directory, "--into")?;
    let document = fs::read(&input_path).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("read trust import '{}': {error}", input_path.display()),
        )
    })?;
    let machine_id = read_local_machine_id();
    let receipt = import_trust_document(&document, &store_directory, machine_id.as_ref())
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("trust import failed: {error}")))?;
    println!(
        "trust import source_incarnation={} digest={} retirements_reapplied={}",
        receipt.source_incarnation, receipt.digest, receipt.retirements_reapplied
    );
    Ok(())
}

fn cmd_roster(args: &[OsString]) -> Result<(), CliError> {
    let subcommand = required_argument(args.first(), "subcommand")?;
    match string_arg(subcommand, "roster subcommand")?.as_str() {
        "list" => cmd_roster_list(&args[1..]),
        "retire" => cmd_roster_retire(&args[1..]),
        "set-class" => cmd_roster_set_class(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown roster subcommand '{other}' (expected list, retire or set-class)"
        ))),
    }
}

fn cmd_audit(args: &[OsString]) -> Result<(), CliError> {
    if args.first().is_some_and(|arg| arg == "acknowledge-break") {
        return cmd_audit_acknowledge_break(&args[1..]);
    }
    let path = audit_store_path(args)?;
    for row in crate::store::audit_cli_rows(&path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("audit read failed: {error}")))?
    {
        println!("{}", format_audit_row(&row));
    }
    Ok(())
}

/// The device store an audit command names with `--store`, or the default one.
fn audit_store_path(args: &[OsString]) -> Result<PathBuf, CliError> {
    let mut explicit = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "audit flag")?.as_str() {
            "--store" => explicit = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(unexpected_argument(other)),
        }
    }
    require_device_store(explicit)
}

/// `ck callosum audit acknowledge-break [--store <store.db>]`: clear the
/// health reason a preserved audit chain break raises. It deletes nothing:
/// the evidence files beside the store and the audit rows recording the
/// breaks stay.
fn cmd_audit_acknowledge_break(args: &[OsString]) -> Result<(), CliError> {
    let path = audit_store_path(args)?;
    let acknowledged = crate::store::audit_cli_acknowledge_breaks(&path).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("audit acknowledge-break failed: {error}"),
        )
    })?;
    if acknowledged.is_empty() {
        println!("no unacknowledged audit chain break");
        return Ok(());
    }
    let evidence_dir = path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(crate::store::AUDIT_BREAKS_DIR);
    for (row_id, file) in &acknowledged {
        println!(
            "acknowledged the audit chain break at row {row_id}; evidence: {}",
            evidence_dir.join(file).display()
        );
    }
    println!(
        "acknowledged {} audit chain break(s); the evidence files and audit rows were kept",
        acknowledged.len()
    );
    Ok(())
}

fn format_audit_row(row: &crate::store::AuditEvent) -> String {
    let prefix = format!(
        "ts_ms={} peer={} {}.{} {}",
        row.ts_unix_ms, row.peer_fingerprint, row.module, row.tool, row.decision
    );
    if row.decision == "read_summary" {
        if let Some(detail) = row
            .detail
            .as_deref()
            .and_then(|detail| serde_json::from_str::<Value>(detail).ok())
        {
            return format!("{prefix} minute_start_ms={} calls={} errors={} (errors individually recorded; excluded from calls) latency_ms[min={} max={} total={}]",
                detail["minute_start_unix_ms"], detail["call_count"], detail["error_count"],
                detail["latency_min_ms"], detail["latency_max_ms"], detail["latency_total_ms"]);
        }
    }
    format!(
        "{prefix} effect={}:{} outcome={} duration_ms={:?} detail={}",
        row.incarnation,
        row.seq,
        row.outcome.as_deref().unwrap_or("-"),
        row.duration_ms,
        row.detail.as_deref().unwrap_or("-")
    )
}

fn declared_class(class: &str) -> Result<&str, CliError> {
    match class {
        "phone" | "sim" | "app" | "computer" => Ok(class),
        // A paired computer's class used to be spelled `mac`. It is refused
        // rather than accepted as an alias, and the refusal names the new
        // spelling so an operator following old instructions can correct it.
        "mac" => Err(CliError::usage(
            "device class \"mac\" was renamed to \"computer\"; pass computer instead (for example --class computer)",
        )),
        _ => Err(CliError::usage(format!(
            "--class {class:?} must be phone, sim, app or computer"
        ))),
    }
}

pub(crate) fn validate_declared_exposure(
    profile: &Profile,
    group: Option<&str>,
    class: &str,
) -> Result<(), CliError> {
    if let ("app", Some(group)) = (class, group) {
        profile
            .validate_app_expose_profile(group)
            .map_err(|error| CliError {
                exit_code: EXIT_FAILURE,
                message: error.to_string(),
                kind: CliErrorKind::InvalidAppExposeProfile,
            })?;
    }
    Ok(())
}

fn cmd_roster_set_class(args: &[OsString]) -> Result<(), CliError> {
    reject_edit_store(args)?;
    let target = string_arg(required_argument(args.first(), "peer")?, "peer")?;
    let class = string_arg(required_argument(args.get(1), "class")?, "class")?;
    no_extra_arguments(args.get(2))?;
    declared_class(&class)?;
    let reply = trust_ops(
        crate::trust_management::SET_CLASS,
        serde_json::json!({"peer": target, "class": class}),
    )?;
    println!(
        "set device_class for {} ({}) to {class}",
        reply["name"].as_str().unwrap_or(&target),
        reply["fingerprint"].as_str().unwrap_or(&target)
    );
    Ok(())
}

fn cmd_roster_list(args: &[OsString]) -> Result<(), CliError> {
    let mut store_path = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "roster list flag")?.as_str() {
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(unexpected_argument(other)),
        }
    }
    let store_path = daemon_store_path(store_path).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "could not find Connected Devices' store; set --store or FED_STORE_PATH".to_string(),
        )
    })?;
    let configured_peers = crate::store::device_configuration_cli_read(&store_path)
        .map_err(device_store_error)?
        .devices
        .into_iter()
        .map(|device| device.public_key)
        .collect::<BTreeSet<_>>();
    for (peer, entry) in rdv_cli_roster_list(&store_path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("roster list failed: {error}")))?
    {
        let profile_peer = if configured_peers.contains(&peer) {
            "yes"
        } else {
            "no"
        };
        println!(
            "peer_pubkey_hex={} provenance={} roster_version={} profile_peer={profile_peer}{}",
            peer.to_hex(),
            roster_provenance_name(entry.provenance),
            entry.roster_version,
            if entry.gone_from_account {
                " gone_from_account=yes"
            } else {
                ""
            },
        );
    }
    Ok(())
}

fn cmd_roster_retire(args: &[OsString]) -> Result<(), CliError> {
    let mut pubkey = None;
    let mut expect_version = None;
    let mut store_path = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "roster retire flag")?.as_str() {
            "--pubkey" => pubkey = Some(parse_string_flag(args, &mut i, "--pubkey")?),
            "--expect-version" => {
                expect_version = Some(parse_string_flag(args, &mut i, "--expect-version")?)
            }
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => return Err(unexpected_argument(other)),
        }
    }
    let peer = PublicKey::from_hex(&require_flag(pubkey, "--pubkey")?).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("peer public key must be a real X25519 public key: {error}"),
        )
    })?;
    let expected_roster_version = require_flag(expect_version, "--expect-version")?
        .parse::<u64>()
        .map_err(|_| CliError::usage("--expect-version must be a decimal roster version"))?;
    let store_path = daemon_store_path(store_path).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "could not find Connected Devices' store; set --store or FED_STORE_PATH".to_string(),
        )
    })?;
    crate::store::device_configuration_cli_read(&store_path).map_err(device_store_error)?;
    match rdv_cli_retire_roster_entry(
        &store_path,
        &peer.to_hex(),
        expected_roster_version,
        false,
    )
    .map_err(|error| CliError::new(EXIT_FAILURE, format!("roster retire failed: {error}")))?
    {
        RosterRetirementOutcome::Retired => {
            println!("retired {}", peer.to_hex());
            Ok(())
        }
        RosterRetirementOutcome::NoSuchRow => Err(CliError::new(
            EXIT_FAILURE,
            format!("no roster row exists for {}; run roster list first", peer.to_hex()),
        )),
        RosterRetirementOutcome::VersionMismatch { expected, actual } => Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "roster version mismatch for {}: expected {expected}, current {actual}; run roster list and retry",
                peer.to_hex()
            ),
        )),
        RosterRetirementOutcome::StillConfigured => Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "refusing to retire {} because it is still a configured device; run ck callosum unpair {} first",
                peer.to_hex(),
                peer.fingerprint()
            ),
        )),
    }
}

fn roster_provenance_name(provenance: Provenance) -> &'static str {
    match provenance {
        Provenance::Local(LocalTrust::Pending) => "local_pending",
        Provenance::Local(LocalTrust::Verified) => "local_verified",
        Provenance::Local(LocalTrust::Revoked) => "local_revoked",
        Provenance::OrgGrant(OrgMembership::Member) => "org_member",
        Provenance::OrgGrant(OrgMembership::Suspended) => "org_suspended",
        Provenance::OrgGrant(OrgMembership::Dissolved) => "org_dissolved",
        Provenance::OrgGrant(OrgMembership::Tombstoned) => "org_tombstoned",
    }
}

fn cmd_pair(args: &[OsString]) -> Result<(), CliError> {
    if args.iter().any(|arg| arg == "--computer") {
        return computer_pair::run(args);
    }
    if args.iter().any(|arg| arg == "--qr") {
        return qr_pair::run(args);
    }
    let reason = match args.first() {
        Some(arg) => unexpected_argument(arg).message,
        None => "missing required option --qr or --computer".to_owned(),
    };
    Err(CliError::usage(format!(
        "{reason}; use pair --qr or pair --computer"
    )))
}

fn resolve_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os(FED_STORE_PATH_ENV).map(PathBuf::from))
}

/// The store the daemon on this machine uses: an explicit `--store`, then
/// `FED_STORE_PATH`, then `<data home>/cortexkit/callosum/store.db`. The
/// interactive, QR pairing, audit and roster (`list`, `retire`, `set-class`)
/// flows and public identity reads fall back to that last default. Typed
/// `pair <profile>` still requires --store or FED_STORE_PATH for its ceremony.
fn daemon_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    resolve_store_path(explicit).or_else(|| {
        data_home().map(|path| path.join("cortexkit").join("callosum").join("store.db"))
    })
}

/// The data home the daemon keeps its files under, from the same shared resolver
/// the store and logger use, so native Windows locations and XDG overrides agree.
/// That resolver returns a path relative to the current directory when no
/// variable is set (or a variable is itself relative). The CLI refuses that
/// case: a relative data home would make the machine-id lookup depend on where
/// the operator happens to run the command.
fn data_home() -> Option<PathBuf> {
    Some(PathBuf::from(cortexkit_store_types::resolve_data_home()))
        .filter(|path| path.is_absolute())
}

/// This machine's id from the daemon's `<data home>/cortexkit/machine-id` file.
///
/// The daemon writes the id followed by one newline. A missing, unreadable or
/// malformed file reads as `None`, exactly as the daemon itself treats it: the
/// CLI never mints a substitute and never turns a bad file into an error here.
fn read_local_machine_id() -> Option<MachineId> {
    let path = data_home()?.join("cortexkit").join("machine-id");
    let contents = fs::read_to_string(path).ok()?;
    // The same line endings the daemon's own reader accepts: none, LF, CRLF.
    let value = contents
        .strip_suffix("\r\n")
        .or_else(|| contents.strip_suffix('\n'))
        .unwrap_or(&contents);
    MachineId::parse(value).ok()
}

fn peer_exposure_classes(
    store: Option<PathBuf>,
) -> Result<std::collections::HashMap<PublicKey, fed_core::profile::PeerExposureClass>, CliError> {
    // Read the same roster as the daemon when validating consumed exposure.
    let Some(store) = daemon_store_path(store) else {
        return Ok(Default::default());
    };
    let entries = rdv_cli_roster_list(&store).map_err(|error| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read roster classes: {error}"),
        )
    })?;
    Ok(entries
        .into_iter()
        .filter_map(|(key, entry)| Some((key, entry.device_class?.exposure_class())))
        .collect())
}

pub(crate) fn load_own_public_key(store: Option<PathBuf>) -> Result<PublicKey, CliError> {
    let store = daemon_store_path(store).ok_or_else(|| CliError::new(EXIT_FAILURE, "could not find Connected Devices' store; pass --store or set FED_STORE_PATH and start callosum once"))?;
    crate::store::identity_cli_public_key(&store).map_err(|error| CliError::new(EXIT_FAILURE, format!("could not read this computer's public identity from '{}': {error}; start callosum once or select its store with --store/FED_STORE_PATH", store.display())))
}

/// Replace `path` with an owner-only file staged beside it. When `path` is a
/// symbolic link, the file it points to is
/// replaced and the link is kept: renaming over the link itself would turn it
/// into a regular file and silently detach it from the file it pointed to.
pub fn atomic_replace(path: &Path, contents: &[u8]) -> Result<(), CliError> {
    let resolved = resolve_symlink_target(path)?;
    let path = resolved.as_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::new(
                    EXIT_FAILURE,
                    format!(
                        "could not create parent directory '{}' for '{}': {e}",
                        parent.display(),
                        path.display()
                    ),
                )
            })?;
        }
    }

    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut staged = AtomicFile::new(path, FileMode::OwnerOnly).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not create temp file for '{}': {e}", path.display()),
        )
    })?;
    let temp_path = staged.temporary_path().to_owned();
    staged.write_all(contents).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not write temp file '{}': {e}", temp_path.display()),
        )
    })?;
    staged.publish(false).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "could not atomically replace '{}' with '{}': {e}",
                path.display(),
                temp_path.display()
            ),
        )
    })?;
    Ok(())
}

/// Follow `path` through any chain of symbolic links to the file they finally
/// name, which need not exist yet. A relative link target is resolved against
/// the directory that holds the link, as the operating system does.
fn resolve_symlink_target(path: &Path) -> Result<PathBuf, CliError> {
    // Linux stops resolving a path after 40 symbolic links (ELOOP), so a
    // longer chain, looped or not, would not open anyway.
    const MAX_LINK_HOPS: usize = 40;
    let mut current = path.to_path_buf();
    for _ in 0..MAX_LINK_HOPS {
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let target = fs::read_link(&current).map_err(|e| {
                    CliError::new(
                        EXIT_FAILURE,
                        format!("could not read symbolic link '{}': {e}", current.display()),
                    )
                })?;
                current = match current.parent() {
                    Some(parent) if target.is_relative() => parent.join(target),
                    _ => target,
                };
            }
            Ok(_) => return Ok(current),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(current),
            Err(e) => {
                return Err(CliError::new(
                    EXIT_FAILURE,
                    format!("could not inspect '{}': {e}", current.display()),
                ))
            }
        }
    }
    Err(CliError::new(
        EXIT_FAILURE,
        format!(
            "'{}' leads through more than {MAX_LINK_HOPS} symbolic links",
            path.display()
        ),
    ))
}

fn flag_value<'a>(
    args: &'a [OsString],
    index: &mut usize,
    flag: &str,
) -> Result<&'a OsString, CliError> {
    let value = args
        .get(*index + 1)
        .ok_or_else(|| CliError::usage(format!("missing value for {flag}")))?;
    if value.as_encoded_bytes().starts_with(b"-") {
        return Err(CliError::usage(format!(
            "missing value for {flag} before option {value:?}"
        )));
    }
    *index += 2;
    Ok(value)
}

fn parse_string_flag(args: &[OsString], index: &mut usize, flag: &str) -> Result<String, CliError> {
    string_arg(flag_value(args, index, flag)?, flag)
}

fn parse_path_flag(args: &[OsString], index: &mut usize, flag: &str) -> Result<PathBuf, CliError> {
    flag_value(args, index, flag).map(PathBuf::from)
}

fn unexpected_argument(arg: impl AsRef<OsStr>) -> CliError {
    CliError::usage(format!("unexpected argument {:?}", arg.as_ref()))
}

fn missing_argument(name: &str) -> CliError {
    CliError::usage(format!("missing required argument <{name}>"))
}

fn required_argument<'a, T: AsRef<OsStr> + ?Sized>(
    arg: Option<&'a T>,
    name: &str,
) -> Result<&'a T, CliError> {
    let arg = arg.ok_or_else(|| missing_argument(name))?;
    if arg.as_ref().as_encoded_bytes().starts_with(b"-") {
        return Err(unexpected_argument(arg));
    }
    Ok(arg)
}

fn no_extra_arguments<T: AsRef<OsStr> + ?Sized>(arg: Option<&T>) -> Result<(), CliError> {
    match arg {
        Some(other) => Err(unexpected_argument(other)),
        None => Ok(()),
    }
}

fn require_flag<T>(value: Option<T>, flag: &str) -> Result<T, CliError> {
    value.ok_or_else(|| CliError::usage(format!("missing required flag {flag}")))
}

fn string_arg(arg: &OsString, label: &str) -> Result<String, CliError> {
    arg.clone()
        .into_string()
        .map_err(|_| CliError::usage(format!("{label} must be valid UTF-8")))
}

/// Default enrollment device name, from the OS rather than `$HOSTNAME` /
/// `%COMPUTERNAME%`: the env forms are shell conveniences that are absent
/// under launchd, systemd, and most non-login shells. The name is bound into
/// the enrollment proof and shown as the sender on push notifications, so
/// when the OS has no name there is no better source to fall back to and a
/// plausible stand-in would be permanent until re-enrollment: refuse and ask
/// for `--device-name` instead.
fn default_enroll_device_name() -> Result<String, CliError> {
    device_name_from_os_lookup(
        hostname::get()
            .ok()
            .map(|name| name.to_string_lossy().into_owned()),
    )
}

/// The OS lookup is injected so the refusal arm is testable: `gethostname`
/// cannot be made to fail on demand from a test.
fn device_name_from_os_lookup(os_name: Option<String>) -> Result<String, CliError> {
    os_name.filter(|name| !name.is_empty()).ok_or_else(|| {
        CliError::usage(
            "the OS reports no hostname; pass --device-name <name> explicitly".to_string(),
        )
    })
}

fn default_enroll_platform() -> String {
    std::env::consts::OS.to_string()
}

fn parse_dev_operator_secret(raw: Option<String>) -> Result<Option<String>, CliError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Some(path) = raw.strip_prefix('@') else {
        return Ok(Some(raw));
    };
    if path.is_empty() {
        return Err(CliError::usage(
            "--dev-operator-secret @file requires a non-empty path",
        ));
    }
    let contents = fs::read_to_string(path).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read dev operator secret '{}': {e}", path),
        )
    })?;
    Ok(Some(contents.trim_end_matches(['\r', '\n']).to_string()))
}

fn enrollment_auth(account: &str, fake_verifier: bool) -> Result<EnrollmentAuth, CliError> {
    if fake_verifier {
        return Ok(EnrollmentAuth {
            account_id: account.to_string(),
            bearer_token: format!("fake:{account}"),
        });
    }
    let payload = decode_account_jwt(account)?;
    let account_id = payload.account_id.or(payload.sub).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "--account JWT payload must contain account_id or sub when --fake-verifier is not set",
        )
    })?;
    Ok(EnrollmentAuth {
        account_id,
        bearer_token: account.to_string(),
    })
}

fn decode_account_jwt(jwt: &str) -> Result<AccountJwtPayload, CliError> {
    let mut parts = jwt.split('.');
    let _header = parts.next();
    let payload = parts.next();
    let _sig = parts.next();
    if _header.is_none() || payload.is_none() || _sig.is_none() || parts.next().is_some() {
        return Err(CliError::new(
            EXIT_FAILURE,
            "--account must be a JWT when --fake-verifier is not set",
        ));
    }
    let payload = payload.expect("checked above");
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!("could not decode --account JWT payload: {e}"),
            )
        })?;
    serde_json::from_slice(&decoded).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not parse --account JWT payload as JSON: {e}"),
        )
    })
}

fn parse_control_base(control_url: &str) -> Result<Url, CliError> {
    let mut url = Url::parse(control_url).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("invalid --control-url '{control_url}': {e}"),
        )
    })?;
    if !url.path().ends_with('/') {
        let mut path = url.path().to_string();
        path.push('/');
        url.set_path(&path);
    }
    Ok(url)
}

#[derive(Debug)]
struct EnrollmentAuth {
    account_id: String,
    bearer_token: String,
}

#[derive(Debug, Deserialize)]
struct AccountJwtPayload {
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    sub: Option<String>,
}

#[derive(Debug)]
pub struct CliError {
    exit_code: u8,
    message: String,
    kind: CliErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliErrorKind {
    General,
    Usage,
    UnknownExposeProfile,
    InvalidAppExposeProfile,
    AccountKeyMismatch,
    AccountKeyUnproven,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl CliError {
    pub(crate) fn new(exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
            kind: CliErrorKind::General,
        }
    }

    fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::Usage,
            ..Self::new(EXIT_FAILURE, message)
        }
    }

    fn account_key_mismatch(expected: &str, actual: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!(
                "account_key_mismatch: this computer pins account key {expected:?}, but enrollment returned {actual:?}; enrollment cannot reset the pin. If this computer is signed out and you reset the account, run `ck callosum join accept-new-key`, then repeat this command. If you did not reset it, stop and ask for help. There is no command yet for a computer that is still signed in."
            ),
            kind: CliErrorKind::AccountKeyMismatch,
        }
    }

    fn account_key_unproven() -> Self {
        Self {
            kind: CliErrorKind::AccountKeyUnproven,
            ..Self::new(EXIT_FAILURE, crate::signing_keys::UNPROVEN_MESSAGE)
        }
    }

    pub(crate) fn is_account_key_unproven(&self) -> bool {
        self.kind == CliErrorKind::AccountKeyUnproven
    }

    pub(crate) fn unknown_expose_profile(exposure: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!("unknown expose profile {exposure:?}"),
            kind: CliErrorKind::UnknownExposeProfile,
        }
    }

    pub(crate) fn is_invalid_expose_profile(&self) -> bool {
        matches!(
            self.kind,
            CliErrorKind::UnknownExposeProfile | CliErrorKind::InvalidAppExposeProfile
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CLI's write transaction must not reuse a device snapshot taken
    /// before the daemon finished its own commit.
    #[test]
    fn concurrent_daemon_and_cli_device_edits_preserve_both_rows() {
        let root = std::env::temp_dir().join(format!("fed-cli-lock-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let identity = DeviceKeypair::generate().unwrap();
        let store = root.join("store.db");
        record_test_public_identity(&store, &identity);
        let add_peer = |name: &str, key: PublicKey| {
            run(vec![
                "add-peer".into(),
                "--name".into(),
                name.into(),
                "--pubkey".into(),
                key.to_hex().into(),
                "--store".into(),
                store.clone().into(),
            ])
        };
        let (granted_key, cli_key) = (
            DeviceKeypair::generate().unwrap().public(),
            DeviceKeypair::generate().unwrap().public(),
        );
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let grant = {
            let store = store.clone();
            std::thread::spawn(move || {
                crate::store::device_configuration_cli_write(&store, |state| {
                    read_tx.send(()).unwrap();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(30))
                        .unwrap();
                    state.devices.push(crate::store::PairedDevice {
                        name: "Granted".into(),
                        public_key: granted_key,
                        address: None,
                        bind_session: "granted".into(),
                        permission_group: None,
                    });
                    Ok(())
                })
            })
        };
        read_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the first writer acquired the store transaction");

        let (progress_tx, progress_rx) = std::sync::mpsc::channel();
        let cli = std::thread::scope(|scope| {
            let cli = scope.spawn(|| {
                progress_tx.send(()).unwrap();
                add_peer("typed", cli_key)
            });
            progress_rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the CLI edit started");
            release_tx.send(()).unwrap();
            cli.join().unwrap()
        });
        grant.join().unwrap().unwrap();
        cli.unwrap();
        let devices = crate::store::device_configuration_cli_read(&store).unwrap();
        assert_eq!(devices.revision, 2);
        let peers = devices
            .devices
            .iter()
            .map(|peer| peer.public_key)
            .collect::<Vec<_>>();
        assert!(peers.contains(&granted_key), "the grant's entry was lost");
        assert!(peers.contains(&cli_key), "the CLI's entry was lost");
        fs::remove_dir_all(root).unwrap();
    }
    fn record_test_public_identity(path: &Path, identity: &DeviceKeypair) {
        let store = crate::store::FedStore::open(&cortexkit_store::StorageDescriptor {
            module_id: "cli-public-tests".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        store
            .record_public_key(identity.public(), identity.cloud_signing_public_hex())
            .unwrap();
    }

    #[test]
    fn add_peer_requires_an_existing_managed_store_and_does_not_create_it() {
        let root = std::env::temp_dir().join(format!("cli-first-setup-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let missing_store = root.join("not-yet-created.db");
        let peer = DeviceKeypair::generate().unwrap().public();
        let error = cmd_add_peer(
            &[
                "--name".into(),
                "peer".into(),
                "--pubkey".into(),
                peer.to_hex().into(),
                "--store".into(),
                missing_store.clone().into_os_string(),
            ],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("start Connected Devices once"));
        assert!(!missing_store.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn add_peer_refuses_the_local_identity_without_writing() {
        let root =
            std::env::temp_dir().join(format!("cli-bootstrap-self-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = root.join("store.db");
        let identity = DeviceKeypair::generate().unwrap();
        record_test_public_identity(&store, &identity);
        let error = cmd_add_peer(
            &[
                "--name".into(),
                "self".into(),
                "--pubkey".into(),
                identity.public().to_hex().into(),
                "--store".into(),
                store.clone().into_os_string(),
            ],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("public key equals this device's own key"),
            "{error}"
        );
        assert!(crate::store::device_configuration_cli_read(&store)
            .unwrap()
            .devices
            .is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn first_setup_configuration_still_refuses_invalid_peer_keys() {
        let root =
            std::env::temp_dir().join(format!("cli-bootstrap-invalid-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = root.join("missing.db");
        let error = cmd_add_peer(
            &[
                "--name".into(),
                "peer".into(),
                "--pubkey".into(),
                "not-a-public-key".into(),
                "--store".into(),
                store.clone().into_os_string(),
            ],
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("peer public key must be a real X25519 public key"),
            "{error}"
        );
        assert!(
            !store.exists(),
            "invalid configuration must never be published"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn public_identity_commands_work_without_any_private_key_file() {
        let root = std::env::temp_dir().join(format!("cli-public-only-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let identity = DeviceKeypair::generate().unwrap();
        let store = root.join("store.db");
        record_test_public_identity(&store, &identity);
        let absent_key = root.join("not-a-private-key-file.json");
        let peer = DeviceKeypair::generate().unwrap().public();
        cmd_add_peer(
            &[
                "--name".into(),
                "peer".into(),
                "--pubkey".into(),
                peer.to_hex().into(),
                "--address".into(),
                "127.0.0.1:7841".into(),
                "--store".into(),
                store.clone().into_os_string(),
            ],
            &mut Vec::new(),
        )
        .unwrap();
        assert!(
            !absent_key.exists(),
            "profile configuration must not create or open a key backend"
        );
        let persisted = crate::store::device_configuration_cli_read(&store).unwrap();
        assert_eq!(persisted.devices[0].public_key, peer);
        assert_eq!(
            persisted.devices[0].address.as_deref(),
            Some("127.0.0.1:7841")
        );
        assert_eq!(
            load_own_public_key(Some(store.clone())).unwrap(),
            identity.public()
        );
        cmd_fingerprint(&["--store".into(), store.into_os_string()]).unwrap();
        let error = cmd_fingerprint(&[absent_key.into_os_string()]).unwrap_err();
        assert!(error
            .to_string()
            .contains("fingerprint [--store <store-path>]"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn add_peer_reports_changed_and_nothing_changed_lines() {
        let root = std::env::temp_dir().join(format!("cli-add-peer-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let store = root.join("store.db");
        let identity = DeviceKeypair::generate().unwrap();
        record_test_public_identity(&store, &identity);
        let peer = DeviceKeypair::generate().unwrap().public();
        let args = vec![
            "--name".into(),
            "Office Mac".into(),
            "--pubkey".into(),
            peer.to_hex().into(),
            "--store".into(),
            store.clone().into_os_string(),
        ];
        let short = peer.fingerprint();
        let short = short.get(..8).unwrap_or(&short);
        let mut output = Vec::new();
        cmd_add_peer(&args, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains(&format!(
                "Office Mac ({short}) recorded as an unpaired device."
            )),
            "{text}"
        );
        let mut output = Vec::new();
        cmd_add_peer(&args, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains(&format!(
                "Nothing changed: Office Mac ({short}) is already recorded as an unpaired device."
            )),
            "{text}"
        );
        let persisted = crate::store::device_configuration_cli_read(&store).unwrap();
        assert_eq!(persisted.devices.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn peer_set_profile_reports_changed_and_nothing_changed_lines() {
        use crate::subc::scripted_daemon;
        for (changed, expected) in [
            (true, "Office Mac (11111111) profile is now expanded."),
            (
                false,
                "Nothing changed: Office Mac (11111111) profile is already expanded.",
            ),
        ] {
            let (dispatch, mut daemon) = scripted_daemon::start("peer-profile-cli").await;
            let ops = computer_pair::DaemonOps {
                consumer: dispatch.bus_consumer().unwrap(),
            };
            let mut output = Vec::new();
            let client = peer_set_profile_with_ops(&ops, "Office Mac", "expanded", &mut output);
            let script = async {
                use subc_protocol::FrameType;
                let frame = daemon.next_of(FrameType::Request).await;
                let body: Value = serde_json::from_slice(&frame.body).expect("daemon request");
                assert_eq!(body["method"], "callosum.peer_set_profile");
                assert_eq!(
                    body["params"],
                    serde_json::json!({"peer": "Office Mac", "group": "expanded"})
                );
                let header = frame.header;
                daemon.send(scripted_daemon::reply(
                    FrameType::Response, header.channel, header.epoch, header.corr,
                    serde_json::to_vec(&serde_json::json!({
                        "changed": changed, "name": "Office Mac", "fingerprint": "11".repeat(16), "group": "expanded",
                    })).unwrap(),
                ));
            };
            let (result, ()) = tokio::join!(client, script);
            result.unwrap();
            assert_eq!(String::from_utf8(output).unwrap().trim_end(), expected);
        }
    }

    #[test]
    fn public_identity_read_does_not_create_or_fall_back_from_a_missing_store() {
        let root =
            std::env::temp_dir().join(format!("cli-public-missing-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("absent.db");
        let error = load_own_public_key(Some(path.clone())).unwrap_err();
        assert!(error.to_string().contains("start callosum once"));
        assert!(!path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn expose_consumed_operations_uses_the_daemon_roster_class() {
        for class in [Some("computer"), Some("phone"), Some("sim"), None] {
            let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
            let store = fixture.dir.join("store.db");
            let own = DeviceKeypair::generate().unwrap();
            fixture
                .store
                .record_public_key(own.public(), own.cloud_signing_public_hex())
                .unwrap();
            let peer = DeviceKeypair::generate().unwrap().public();
            crate::store::rdv_cli_begin_pairing_ceremony(&store, peer, i64::MAX as u64).unwrap();
            match class {
                Some(class) => {
                    crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
                        &store, peer, None, class,
                    )
                    .unwrap();
                }
                None => {
                    crate::store::rdv_cli_confirm_pairing_ceremony(&store, peer).unwrap();
                }
            }
            fixture
                .store
                .edit_device_configuration(|state| {
                    state
                        .groups
                        .insert("shared".into(), crate::store::PermissionGroup::default());
                    state.devices.push(crate::store::PairedDevice {
                        public_key: peer,
                        name: "peer".into(),
                        address: None,
                        permission_group: Some("shared".into()),
                        bind_session: "s".into(),
                    });
                    Ok(())
                })
                .unwrap();
            let original = fixture.store.device_configuration().unwrap();
            let result = crate::trust_management::handle_with(
                fixture.store.clone(), own.public(), Some(&subc_protocol::Principal::Direct),
                &serde_json::json!({"method":crate::trust_management::EXPOSE_EDIT,"params":{
                    "add":true,"group":"shared","module":"claustrum","operation":"credential.public_key"
                }}),
                true,
                |_| std::future::ready(Ok(())),
            ).await;
            if class == Some("computer") {
                assert!(
                    matches!(result, subc_client_rs::HandlerOutcome::Response(_)),
                    "{result:?}"
                );
                let policy = read_device_policy(&store).unwrap();
                assert_eq!(
                    policy.peers[0].expose,
                    vec![fed_core::profile::ExposeEntry::Operation {
                        module: "claustrum".into(),
                        operation: "credential.public_key".into()
                    }]
                );
            } else {
                assert!(
                    matches!(result, subc_client_rs::HandlerOutcome::Error { ref message, .. }
                    if message.contains("roster class computer")),
                    "{result:?}"
                );
                assert_eq!(fixture.store.device_configuration().unwrap(), original);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn account_file_must_be_owner_only_and_non_empty() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("account-file-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("account.jwt");

        fs::write(&path, "header.payload.sig\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_account_file(&path).unwrap(), "header.payload.sig");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let error = read_account_file(&path).unwrap_err();
        assert!(
            error.message.contains("readable by other users"),
            "{}",
            error.message
        );

        fs::write(&path, "  \n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = read_account_file(&path).unwrap_err();
        assert!(error.message.contains("is empty"), "{}", error.message);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn confirmed_enrollment_prunes_older_attempts_and_replays_switch() {
        let dir = std::env::temp_dir().join(format!("enroll-recovery-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let device = dir.join("device.key");
        let credential = dir.join("credential.json");
        let secrets = crate::secret_source::SecretSource::for_test(
            &credential,
            std::sync::Arc::new(DeviceKeypair::generate().unwrap()),
        )
        .unwrap();
        let old = PushSealKeypair::generate();
        old.save(&push_seal_key_path(&device)).unwrap();
        let abandoned = PushSealKeypair::generate();
        let abandoned_path = enrollment_key_path(&device, &abandoned.public().to_hex());
        abandoned.save(&abandoned_path).unwrap();
        let fresh = PushSealKeypair::generate();
        fresh
            .save(&enrollment_key_path(&device, &fresh.public().to_hex()))
            .unwrap();
        let token = format!(
            "{}.seal",
            URL_SAFE_NO_PAD
                .encode(br#"{"account_id":"confirmed-account","token_id":"confirmed-token"}"#)
        );
        let journal = serde_json::json!({
            "push_seal_pubkey_hex": fresh.public().to_hex(),
            "previous_push_seal_pubkey_hex": old.public().to_hex(),
            "credential": { "device_token": token, "account_signing_key": { "key_id": "account", "ed25519_pubkey_hex": "ab".repeat(32) }, "device_joined": [], "acked_device_fingerprints": [], "tombstones": [] }
        });
        let bytes = serde_json::to_vec(&journal).unwrap();
        atomic_replace(&enrollment_transition_path(&credential), &bytes).unwrap();
        let client = enrollment::client(secrets.clone(), &device);
        client.recover().await.unwrap();
        assert_eq!(
            PushSealKeypair::load(&push_seal_key_path(&device))
                .unwrap()
                .public(),
            fresh.public()
        );
        assert!(!abandoned_path.exists());
        assert!(enrollment_key_path(&device, &old.public().to_hex()).exists());
        assert!(!enrollment_transition_path(&credential).exists());
        atomic_replace(&enrollment_transition_path(&credential), &bytes).unwrap();
        client.recover().await.unwrap();
        assert!(enrollment_key_path(&device, &old.public().to_hex()).exists());
        assert_eq!(secrets.credential().unwrap().device_token, token);
        drop(client);
        drop(secrets);
        fs::remove_dir_all(dir).unwrap();
    }

    /// When the OS has no hostname the enrollment default refuses and names
    /// the flag, rather than binding a stand-in like "unknown-device" into
    /// the enrollment proof. Both arms, so a refuse-everything version cannot
    /// pass on the negative alone.
    #[test]
    fn enroll_device_name_refuses_when_the_os_has_no_name() {
        let err = device_name_from_os_lookup(None).unwrap_err();
        assert!(
            err.message.contains("--device-name"),
            "refusal must name the repair: {}",
            err.message
        );
        let err = device_name_from_os_lookup(Some(String::new())).unwrap_err();
        assert!(err.message.contains("--device-name"));
        assert_eq!(
            device_name_from_os_lookup(Some("studio.local".to_string())).unwrap(),
            "studio.local",
            "a real OS name passes through unchanged"
        );
    }

    #[test]
    fn atomic_replace_writes_expected_content() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fed-cli-atomic-replace-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let path = temp_dir.join("profile.json");
        let expected = b"{\"profile\":\"updated\"}\n";

        atomic_replace(&path, expected).expect("atomic replacement");

        assert_eq!(fs::read(&path).unwrap(), expected);
        fs::remove_dir_all(temp_dir).unwrap();
    }
    #[test]
    fn peer_add_is_not_an_alias_for_add_peer() {
        let error = run(vec!["peer".into(), "add".into()]).err().unwrap();
        assert_eq!(error.exit_code, EXIT_FAILURE);
        assert!(error.message.contains("unexpected argument \"add\""));
        assert!(error.message.contains("ck callosum peer --help"));
    }

    #[test]
    fn peer_access_requires_a_device_and_refuses_unknown_options() {
        let error = run(vec!["peer".into(), "access".into()]).err().unwrap();
        assert_eq!(error.exit_code, EXIT_FAILURE);
        assert!(error.message.contains("missing required argument <device>"));
        assert!(error.message.contains("ck callosum peer access --help"));
        for args in [
            vec!["peer".into(), "access".into(), "a".into(), "b".into()],
            vec!["peer".into(), "access".into(), "--bogus".into()],
        ] {
            let error = run(args).err().unwrap();
            assert_eq!(error.exit_code, EXIT_FAILURE);
            assert!(error.message.contains("unexpected argument"));
            assert!(error.message.contains("ck callosum peer access --help"));
        }
    }

    /// The text format is built from a production-generated read reply: the
    /// off line comes straight from the checked-in v1.2 sample, and the
    /// both-sources line reuses that sample's shape with one operation also
    /// granted by the hand-made list.
    #[test]
    fn peer_access_formats_a_fixed_read_reply_with_both_and_off_lines() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../test-vectors/device-access-v1.3/access.json"
        ))
        .unwrap();
        let off = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["case"] == "desktop_read_off")
            .unwrap()["reply"]["body"]
            .clone();
        let text = render_peer_access(&off).unwrap();
        assert!(text.contains("folder.browse"), "{text}");
        assert!(text.contains(" off ("), "{text}");
        assert!(text.contains("(declared)"), "{text}");
        assert!(text.contains("operations in"), "{text}");
        let mut both = off.clone();
        both["modules"][1]["operations"][0]["source"] = serde_json::json!("both");
        let text = render_peer_access(&both).unwrap();
        assert!(text.contains("(both)"), "{text}");
    }

    #[test]
    fn peer_access_module_state_reflects_unavailable_rows_only() {
        let mut reply = access_read("0123456789abcdef");
        reply["modules"] = serde_json::json!([
            {"module":"all", "display_name":"All", "state":"off", "view_only":true,
             "groups":[{"operations":[{"name":"one","surface":"tool","state":"unavailable","source":"declared"}]}],
             "operations":[{"name":"two","surface":"tool","state":"unavailable","source":"declared"}]},
            {"module":"mixed", "display_name":"Mixed", "state":"off", "groups":[],
             "operations":[{"name":"one","surface":"tool","state":"unavailable","source":"declared"},
                           {"name":"two","surface":"tool","state":"off","source":"declared"}]},
            {"module":"empty", "display_name":"Empty", "state":"off", "groups":[], "operations":[]}
        ]);
        let text = render_peer_access(&reply).unwrap();
        assert!(text.contains("all (All) unavailable view-only:"), "{text}");
        assert!(text.contains("mixed (Mixed) off:"), "{text}");
        assert!(text.contains("empty (Empty) off:"), "{text}");
        assert!(
            text.contains("0 on, 1 off, 3 unavailable (4 operations in 3 modules)"),
            "{text}"
        );
    }

    #[test]
    fn peer_access_says_why_operations_are_unavailable() {
        let row = |name: &str, reason: &str| {
            serde_json::json!({"name":name, "surface":"tool", "state":"unavailable",
                "source":"declared", "reason":reason})
        };
        let mut reply = access_read("0123456789abcdef");
        reply["modules"] = serde_json::json!([
            {"module":"m", "display_name":"M", "state":"off", "groups":[], "operations":[
                row("a", "release_build_required"), row("b", "release_build_required"),
                row("c", "requires_unavailable"), row("d", "module_not_running")]}
        ]);
        let text = render_peer_access(&reply).unwrap();
        assert!(
            text.ends_with(
                "0 on, 0 off, 4 unavailable (4 operations in 1 modules)\n  \
                 2 unavailable: this phone must be connected with the released app\n  \
                 1 unavailable: another operation they need isn't available\n  \
                 1 unavailable: their module isn't running\n"
            ),
            "{text}"
        );
    }

    struct AccessOps {
        inventory: Value,
        read: Value,
        calls: std::sync::Mutex<Vec<(String, Value)>>,
    }

    impl computer_pair::PairOps for AccessOps {
        async fn call(&self, method: &str, params: Value) -> Result<Value, (String, String)> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_owned(), params.clone()));
            match method {
                "callosum.devices_read" => Ok(self.inventory.clone()),
                "callosum.device_access_read" => Ok(self.read.clone()),
                other => Err((
                    "fed_bad_request".to_owned(),
                    format!("unexpected call {other}"),
                )),
            }
        }

        async fn watch(
            &self,
            _window_id: i64,
        ) -> Result<tokio::sync::mpsc::Receiver<Value>, (String, String)> {
            Err(("fed_bad_request".to_owned(), "no watch".to_owned()))
        }
    }

    fn access_inventory(fingerprint: &str) -> Value {
        serde_json::json!({
            "devices": [
                {"name": "Office Mac", "fingerprint": fingerprint},
                {"name": "Other", "fingerprint": "22".repeat(16)},
            ]
        })
    }

    fn access_read(fingerprint: &str) -> Value {
        serde_json::json!({
            "name": "Office Mac",
            "fingerprint": fingerprint,
            "class": "app",
            "profile": "mobile",
            "revision": 2,
            "modules": [{
                "module": "prefrontal",
                "display_name": "Prefrontal",
                "state": "off",
                "view_only": false,
                "groups": [{
                    "id": "folder_browse",
                    "title": "Browse folders on this computer",
                    "state": "off",
                    "operations": [{
                        "name": "folder.browse",
                        "surface": "management",
                        "state": "off",
                        "source": "declared"
                    }]
                }],
                "operations": []
            }]
        })
    }

    #[test]
    fn peer_access_resolves_names_fingerprints_and_public_keys() {
        let key = DeviceKeypair::generate().unwrap();
        let fingerprint = key.public().fingerprint();
        let inventory = serde_json::json!({
            "devices": [
                {"name": "Office Mac", "fingerprint": fingerprint},
                {"name": "Office Mac", "fingerprint": "22".repeat(16)},
            ]
        });
        let error = resolve_peer_access_fingerprint(&inventory, "Office Mac").unwrap_err();
        assert!(error.message.contains("more than one"), "{error:?}");
        assert!(error.message.contains(&fingerprint), "{error:?}");
        assert_eq!(
            resolve_peer_access_fingerprint(&inventory, &fingerprint).unwrap(),
            fingerprint
        );
        assert_eq!(
            resolve_peer_access_fingerprint(&inventory, &key.public().to_hex()).unwrap(),
            fingerprint
        );
        let single = serde_json::json!({
            "devices": [{"name": "Office Mac", "fingerprint": fingerprint}]
        });
        assert_eq!(
            resolve_peer_access_fingerprint(&single, "Office Mac").unwrap(),
            fingerprint
        );
        assert!(resolve_peer_access_fingerprint(&single, "unknown").is_err());
    }

    #[tokio::test]
    async fn peer_access_reads_through_the_resolved_fingerprint() {
        let key = DeviceKeypair::generate().unwrap();
        let fingerprint = key.public().fingerprint();
        let ops = AccessOps {
            inventory: access_inventory(&fingerprint),
            read: access_read(&fingerprint),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let mut output = Vec::new();
        peer_access_with_ops(&ops, "Office Mac", false, &mut output)
            .await
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("folder.browse"), "{text}");
        assert!(text.contains(" off (declared)"), "{text}");
        assert_eq!(
            *ops.calls.lock().unwrap(),
            vec![
                ("callosum.devices_read".to_owned(), serde_json::json!({})),
                (
                    "callosum.device_access_read".to_owned(),
                    serde_json::json!({"fingerprint": fingerprint})
                ),
            ]
        );
        let mut output = Vec::new();
        peer_access_with_ops(&ops, &fingerprint, true, &mut output)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&output).unwrap(),
            access_read(&fingerprint)
        );
    }

    #[tokio::test]
    async fn peer_access_says_why_a_phone_cannot_approve() {
        let fingerprint = "33".repeat(16);
        let mut inventory = access_inventory(&fingerprint);
        inventory["devices"][0]["proof"] =
            serde_json::json!({"state": "refused", "reason": "unlocked"});
        let mut ops = AccessOps {
            inventory,
            read: access_read(&fingerprint),
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let mut output = Vec::new();
        peer_access_with_ops(&ops, &fingerprint, false, &mut output)
            .await
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text.lines().nth(1).unwrap(),
            "This phone's bootloader is unlocked, so it can't approve anything here. It's paired all the same."
        );
        // Without that line it is exactly what every other device shows.
        ops.inventory["devices"][0]["proof"] = serde_json::json!({"state": "accepted"});
        let mut accepted = Vec::new();
        peer_access_with_ops(&ops, &fingerprint, false, &mut accepted)
            .await
            .unwrap();
        let mut lines: Vec<_> = text.lines().collect();
        lines.remove(1);
        assert_eq!(
            String::from_utf8(accepted)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            lines
        );
    }

    #[test]
    fn show_renders_named_exposures_in_stable_byte_order_across_key_paths() {
        let temp = std::env::temp_dir().join(format!(
            "fed-cli-show-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let zed = "de9edb7d7b7dc1b4d35b61c2ece43537bf8343c85b78674dadfc7e146f882b4f";
        let alice = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        // Identity paths are configuration only; the store supplies the public key.
        let template = serde_json::json!({
            "device_key_path": "REPLACE_WITH_TEMP_KEY",
            "expose_profiles": {"shared": {"expose": [
                {"module": "zeta", "tool": "write"},
                {"module": "alpha", "tool": "read"},
                {"module": "alpha", "operation": "sync"}
            ]}},
            "peers": [
                {"name": "zed", "public_key_hex": zed, "expose_profile": "shared", "bind_identity": {"project_root": "/srv/fed", "session": "zed"}},
                {"name": "alice", "public_key_hex": alice, "bind_identity": {"project_root": "/srv/fed", "session": "alice"}}
            ]
        });
        let expected = format!("alice {alice}\nzed {zed}\n  alpha operation sync\n  alpha tool read\n  zeta tool write\n");
        let identity = DeviceKeypair::generate().unwrap();
        for index in 0..2 {
            let key = temp.join(format!("device-{index}.key"));
            let mut document = template.clone();
            document["device_key_path"] = Value::String(key.to_string_lossy().into_owned());
            let profile = Profile::parse(&document.to_string(), identity.public()).unwrap();
            assert_eq!(render_exposures(&profile).as_bytes(), expected.as_bytes());
            let mut invalid = document;
            invalid["peers"][0]["expose"] = serde_json::json!([]);
            assert!(Profile::parse(&invalid.to_string(), identity.public())
                .err()
                .unwrap()
                .to_string()
                .contains("zed"));
        }
        fs::remove_dir_all(temp).unwrap();
    }
}

// Its only test checks Unix file permission bits.
#[cfg(all(test, unix))]
#[path = "cli_login_token_tests.rs"]
mod login_token_file;

#[cfg(test)]
#[path = "cli/hygiene_tests.rs"]
mod hygiene_tests;

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn summaries_print_counts_and_individual_error_exclusion() {
        let row = crate::store::AuditEvent {
            ts_unix_ms: 60_000, peer_fingerprint: "phone".into(), incarnation: String::new(), seq: 0,
            module: "notes".into(), tool: "read".into(), decision: "read_summary".into(),
            outcome: Some("response".into()), duration_ms: None,
            detail: Some(r#"{"minute_start_unix_ms":60000,"call_count":4000,"error_count":2,"latency_min_ms":1,"latency_max_ms":9,"latency_total_ms":8000}"#.into()),
        };
        let line = format_audit_row(&row);
        assert!(line
            .contains("phone notes.read read_summary minute_start_ms=60000 calls=4000 errors=2"));
        assert!(line.contains("errors individually recorded; excluded from calls"));
        assert!(line.contains("latency_ms[min=1 max=9 total=8000]"));
        assert!(!line.contains("effect="));
    }
}
