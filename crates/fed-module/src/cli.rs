use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use fed_core::identity::{
    sync_parent_directory, verification_code, verification_code_with_machine_ids, DeviceKeypair,
    PublicKey, PushSealKeypair, MACHINE_ID_LEN,
};
use fed_core::profile::{ExposeEntry, Profile};
use fed_core::rdv::{
    parse_challenge_body, prove_enroll_context, AccountSigningKeyPin, ChallengeBody,
    EnrollChallengeRequest, EnrollPopContext, EnrollRequest, EnrollmentResponse,
};
use fed_core::time::now_ms as unix_now_ms;
use reqwest::{blocking::Client, StatusCode, Url};
use serde::Deserialize;
use serde_json::{Map, Value};
use subc_protocol::MachineId;

pub(crate) mod computer_pair;
pub(crate) mod device_approval;
mod device_approval_ops;
pub(crate) mod qr_pair;
mod registry_pair;
pub(crate) mod unpair;

use crate::rdv_control::{write_credential, DeviceJoinedNotice, RendezvousCredential};
use crate::roster::{LocalTrust, OrgMembership, Provenance};
use crate::store::{
    export_trust_document, import_trust_document, rdv_cli_begin_pairing_ceremony_for_machine,
    rdv_cli_confirm_pairing_ceremony_for_device, rdv_cli_delete_pairing_window,
    rdv_cli_join_notices, rdv_cli_pairing_ceremony, rdv_cli_request_join_acks,
    rdv_cli_retire_roster_entry, rdv_cli_roster_list, roster_cli_class_binding,
    roster_cli_class_peers, roster_cli_effective_verified, roster_cli_reenrolled_pending,
    roster_cli_set_class, RdvPairingConfirmationOutcome, ReenrolledPending,
    RosterRetirementOutcome,
};

const EXIT_FAILURE: u8 = 1;
const EXIT_UNVERIFIED: u8 = 2;
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:7841";
const FED_STORE_PATH_ENV: &str = "FED_STORE_PATH";
const FED_PROFILE_ENV: &str = "FED_PROFILE";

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
const CK_DOMAIN_HEADLINE: &str = "federation with paired machines and phones";

const TOP_LEVEL_USAGE: &str = "usage: ck callosum <keygen|key upgrade|fingerprint|add-peer|peer|expose|verify-code|enroll|withdraw|login|devices|pair|share|hub|roster|trust|audit> ...";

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
    if args.len() == 1 && args[0] == "--ck-domain" {
        println!("{CK_DOMAIN_HEADLINE}");
        return Ok(());
    }
    let Some(command) = args.first() else {
        return Err(CliError::usage(TOP_LEVEL_USAGE));
    };
    match string_arg(command, "command")?.as_str() {
        "--help" | "-h" | "help" => {
            println!(
                "ck callosum — {CK_DOMAIN_HEADLINE}\n\n{TOP_LEVEL_USAGE}\n       ck callosum --version | -V   (print the version and build commit)"
            );
            Ok(())
        }
        "--version" | "-V" => {
            println!("{}", version_line());
            Ok(())
        }
        "keygen" => cmd_keygen(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "key" => cmd_key(&args[1..]),
        "fingerprint" => cmd_fingerprint(&args[1..]),
        "add-peer" => cmd_add_peer(&args[1..]),
        "peer" => cmd_peer(&args[1..]),
        "expose" => cmd_expose(&args[1..]),
        "verify-code" => cmd_verify_code(&args[1..]),
        "enroll" => cmd_enroll(&args[1..]),
        "withdraw" => device_approval::withdraw(&args[1..]),
        "login" => cmd_login(&args[1..]),
        "devices" => cmd_devices(&args[1..]),
        "pair" => cmd_pair(&args[1..]),
        "share" => computer_pair::run_share(&args[1..]),
        "hub" => computer_pair::run_hub(&args[1..]),
        "roster" => cmd_roster(&args[1..]),
        "trust" => cmd_trust(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown command '{other}' (expected keygen, key upgrade, fingerprint, add-peer, peer, expose, verify-code, enroll, login, devices, pair, share, hub, roster, or trust)"
        ))),
    }
}

fn cmd_keygen(args: &[OsString]) -> Result<(), CliError> {
    if args.len() != 1 {
        return Err(CliError::usage(
            "usage: ck callosum keygen <device-key-path>",
        ));
    }
    keygen(Path::new(&args[0]))
}

fn cmd_key(args: &[OsString]) -> Result<(), CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum key upgrade <device-key-path>",
        ));
    };
    match string_arg(subcommand, "key subcommand")?.as_str() {
        "upgrade" => {
            if args.len() != 2 {
                return Err(CliError::usage(
                    "usage: ck callosum key upgrade <device-key-path>",
                ));
            }
            let keypair = DeviceKeypair::upgrade_with_signing_key(Path::new(&args[1]))
                .map_err(|e| CliError::new(EXIT_FAILURE, format!("key upgrade failed: {e}")))?;
            print_key_summary(keypair.public());
            if let Some(ed25519) = keypair.cloud_signing_public_hex() {
                println!("ed25519_public_key_hex: {ed25519}");
            }
            Ok(())
        }
        other => Err(CliError::usage(format!(
            "unknown key subcommand '{other}' (expected upgrade)"
        ))),
    }
}

fn keygen(path: &Path) -> Result<(), CliError> {
    let keypair = DeviceKeypair::generate()
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("keygen failed: {e}")))?;
    keypair
        .save(path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("could not write key file: {e}")))?;
    print_key_summary(keypair.public());
    Ok(())
}

fn print_key_summary(public_key: PublicKey) {
    println!("public_key_hex: {}", public_key.to_hex());
    println!("fingerprint:    {}", public_key.fingerprint());
}

fn cmd_fingerprint(args: &[OsString]) -> Result<(), CliError> {
    if args.len() != 1 {
        return Err(CliError::usage(
            "usage: ck callosum fingerprint <key-or-profile-path>",
        ));
    }
    let path = Path::new(&args[0]);
    let fingerprint = fingerprint_for_path(path)?;
    println!("{fingerprint}");
    Ok(())
}

fn fingerprint_for_path(path: &Path) -> Result<String, CliError> {
    let doc = read_json_object(path, "key or profile")?;
    if doc.contains_key("device_key_path") {
        return Ok(load_profile_public_key(path, &Value::Object(doc))?.fingerprint());
    }
    if doc.contains_key("private_key_hex") && doc.contains_key("public_key_hex") {
        return Ok(DeviceKeypair::load(path)
            .map_err(|e| {
                CliError::new(
                    EXIT_FAILURE,
                    format!("could not load key file '{}': {e}", path.display()),
                )
            })?
            .public()
            .fingerprint());
    }
    Err(CliError::new(
        EXIT_FAILURE,
        format!(
            "'{}' is neither a device key file nor a federation profile",
            path.display()
        ),
    ))
}

fn cmd_add_peer(args: &[OsString]) -> Result<(), CliError> {
    let Some(profile_path) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum add-peer <profile> --name <name> --pubkey <hex> [--address <host:port>] [--device-key <path>]",
        ));
    };
    let mut name = None;
    let mut pubkey = None;
    let mut address = None;
    let mut device_key = None;
    let mut i = 1;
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
            "--device-key" => {
                device_key = Some(parse_path_flag(args, &mut i, "--device-key")?);
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' (usage: ck callosum add-peer <profile> --name <name> --pubkey <hex> [--address <host:port>] [--device-key <path>])"
                )));
            }
        }
    }

    let name = require_flag(name, "--name")?;
    let public_key = PublicKey::from_hex(&require_flag(pubkey, "--pubkey")?).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("peer public key must be a real X25519 public key: {e}"),
        )
    })?;

    let profile_path = Path::new(profile_path);
    if profile_path.exists() {
        let mut loaded = load_profile(profile_path)?;
        validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;

        if loaded.profile.peers.iter().any(|peer| peer.name == name) {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!("profile already has a peer named '{name}'"),
            ));
        }
        if loaded
            .profile
            .peers
            .iter()
            .any(|peer| peer.public_key == public_key)
        {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!(
                    "profile already has a peer pinned to public key {}",
                    public_key.to_hex()
                ),
            ));
        }

        let peers = peers_array_mut(&mut loaded.document)?;
        peers.push(new_peer_value(&name, public_key, address.as_deref())?);
        write_validated_profile(profile_path, &loaded.document, loaded.own_public_key)
    } else {
        let device_key_path = device_key.ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                format!(
                    "profile '{}' does not exist; pass --device-key <path> to create it",
                    profile_path.display()
                ),
            )
        })?;
        let own_public_key = DeviceKeypair::load(&device_key_path)
            .map_err(|e| {
                CliError::new(
                    EXIT_FAILURE,
                    format!(
                        "could not load device key '{}': {e}",
                        device_key_path.display()
                    ),
                )
            })?
            .public();
        let device_key_path = fs::canonicalize(&device_key_path).map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!("could not resolve device key path: {e}"),
            )
        })?;
        let mut document = Value::Object(new_profile_document(&device_key_path));
        if address.is_none() {
            document
                .as_object_mut()
                .expect("new profile is an object")
                .insert(
                    "listen_addr".to_string(),
                    Value::String(DEFAULT_LISTEN_ADDR.to_string()),
                );
        }
        let peers = peers_array_mut(&mut document)?;
        peers.push(new_peer_value(&name, public_key, address.as_deref())?);
        write_validated_profile(profile_path, &document, own_public_key)
    }
}

fn cmd_expose(args: &[OsString]) -> Result<(), CliError> {
    const USAGE: &str = "usage: ck callosum expose show [<file>] | ck callosum expose <add|remove> <file> --profile <name> --module <module> (--tool <tool> | --operation <operation>) [--store <store-path>] (show file defaults to FED_PROFILE, then the default profile)";
    let Some(action) = args.first() else {
        return Err(CliError::usage(USAGE));
    };
    match string_arg(action, "expose action")?.as_str() {
        "show" => {
            if args.len() > 2 {
                return Err(CliError::usage(
                    "usage: ck callosum expose show [<file>] (file defaults to FED_PROFILE, then the default profile)",
                ));
            }
            let profile_path = match args.get(1) {
                Some(path) => PathBuf::from(path),
                None => default_profile_path()?,
            };
            let loaded = load_profile(&profile_path)?;
            print!("{}", render_exposures(&loaded.profile));
            Ok(())
        }
        action @ ("add" | "remove") => {
            let Some(path) = args.get(1) else {
                return Err(CliError::usage(USAGE));
            };
            cmd_expose_edit(Path::new(path), &args[2..], action)
        }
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
    if output.is_empty() {
        output.push('\n');
    }
    output
}

fn cmd_expose_edit(path: &Path, args: &[OsString], action: &str) -> Result<(), CliError> {
    const USAGE: &str = "usage: ck callosum expose <add|remove> <file> --profile <name> --module <module> (--tool <tool> | --operation <operation>) [--store <store-path>]";
    let mut profile_name = None;
    let mut module = None;
    let mut tool = None;
    let mut operation = None;
    let mut store_path = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--profile" => profile_name = Some(parse_string_flag(args, &mut i, "--profile")?),
            "--module" => module = Some(parse_string_flag(args, &mut i, "--module")?),
            "--tool" => tool = Some(parse_string_flag(args, &mut i, "--tool")?),
            "--operation" => operation = Some(parse_string_flag(args, &mut i, "--operation")?),
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({USAGE})"
                )))
            }
        }
    }
    let profile_name = require_flag(profile_name, "--profile")?;
    let module = require_flag(module, "--module")?;
    let axis = parse_axis(tool, operation)?;
    let mut loaded = load_profile_at_store(path, store_path.clone())?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    if !loaded.profile.expose_profiles.contains_key(&profile_name) {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("undefined expose profile '{profile_name}'"),
        ));
    }
    let peers = referencing_peers(&loaded.profile, &profile_name);
    let statuses = peer_verification_statuses(store_path.clone(), &peers, "expose")?;
    let expose = loaded.document["expose_profiles"][profile_name.as_str()]["expose"]
        .as_array_mut()
        .expect("validated expose profile has an array");
    match action {
        "add" => {
            if expose.iter().any(|entry| axis.matches(entry, &module)) {
                return Err(CliError::new(EXIT_FAILURE, format!("expose profile '{profile_name}' already exposes the requested {} on module '{module}'", axis.axis_name())));
            }
            expose.push(axis.to_value(&module));
        }
        "remove" => {
            let before = expose.len();
            expose.retain(|entry| !axis.matches(entry, &module));
            if expose.len() == before {
                return Err(CliError::new(EXIT_FAILURE, format!("expose profile '{profile_name}' does not expose the requested {} on module '{module}'", axis.axis_name())));
            }
        }
        _ => unreachable!("action checked by dispatcher"),
    }
    write_validated_profile_at_store(path, &loaded.document, loaded.own_public_key, store_path)?;
    for (name, verified) in statuses {
        println!("{name} verified={verified}");
    }
    Ok(())
}

fn cmd_peer(args: &[OsString]) -> Result<(), CliError> {
    const USAGE: &str = "usage: ck callosum peer set-profile <file> --peer <name> --profile <name> [--store <store-path>]";
    if args.first().map(|s| s.to_str()) != Some(Some("set-profile")) {
        return Err(CliError::usage(USAGE));
    }
    let Some(path) = args.get(1) else {
        return Err(CliError::usage(USAGE));
    };
    let path = Path::new(path);
    let mut peer_name = None;
    let mut profile_name = None;
    let mut store_path = None;
    let mut i = 2;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--peer" => peer_name = Some(parse_string_flag(args, &mut i, "--peer")?),
            "--profile" => profile_name = Some(parse_string_flag(args, &mut i, "--profile")?),
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({USAGE})"
                )))
            }
        }
    }
    let peer_name = require_flag(peer_name, "--peer")?;
    let profile_name = require_flag(profile_name, "--profile")?;
    let mut loaded = load_profile_at_store(path, store_path.clone())?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    let peer = find_parsed_peer(&loaded.profile, &peer_name)?;
    if !loaded.profile.expose_profiles.contains_key(&profile_name) {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("undefined expose profile '{profile_name}'"),
        ));
    }
    let statuses = peer_verification_statuses(store_path.clone(), &[peer], "peer set-profile")?;
    if !statuses[0].1 {
        return Err(CliError::new(EXIT_UNVERIFIED, format!("peer '{peer_name}' is unverified; open a pairing window on both machines, compare the code printed when each window opens, then confirm before changing exposure")));
    }
    find_peer_object_mut(&mut loaded.document, &peer_name)?
        .insert("expose_profile".to_string(), Value::String(profile_name));
    write_validated_profile_at_store(path, &loaded.document, loaded.own_public_key, store_path)
}

fn referencing_peers<'a>(profile: &'a Profile, name: &str) -> Vec<&'a fed_core::profile::Peer> {
    let mut peers: Vec<_> = profile
        .peers
        .iter()
        .filter(|peer| peer.expose_profile.as_deref() == Some(name))
        .collect();
    peers.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.public_key.to_hex().cmp(&b.public_key.to_hex()))
    });
    peers
}

// Validate the roster read path even when no peer references an exposure profile.
// The store is opened read-only and must already exist: a plain open would
// create an empty database at a mistyped `--store` path and leave it behind.
fn ensure_roster_readable(path: &Path) -> Result<(), CliError> {
    if !path.is_file() {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "read roster authority failed: fed store '{}' does not exist",
                path.display()
            ),
        ));
    }
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("read roster authority failed: open fed store: {e}"),
        )
    })?;
    conn.prepare("SELECT provenance FROM roster LIMIT 0")
        .map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!("read roster authority failed: read roster authority: {e}"),
            )
        })?;
    Ok(())
}

fn peer_verification_statuses(
    store: Option<PathBuf>,
    peers: &[&fed_core::profile::Peer],
    command: &str,
) -> Result<Vec<(String, bool)>, CliError> {
    let store = resolve_store_path(store).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!("{command} requires --store <store-path> or {FED_STORE_PATH_ENV}"),
        )
    })?;
    ensure_roster_readable(&store)?;
    peers
        .iter()
        .map(|peer| {
            let verified = roster_cli_effective_verified(&store, &peer.public_key.to_hex())
                .map_err(|e| {
                    CliError::new(EXIT_FAILURE, format!("read roster authority failed: {e}"))
                })?;
            Ok((peer.name.clone(), verified))
        })
        .collect()
}

fn cmd_verify_code(args: &[OsString]) -> Result<(), CliError> {
    let Some(profile_path) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum verify-code <profile> --peer <name> [--confirm [--class phone|sim|computer] [--store <store-path>]]",
        ));
    };
    let profile_path = Path::new(profile_path);
    let mut peer_name = None;
    let mut confirm = false;
    let mut store_path = None;
    let mut class = None;
    let mut i = 1;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--peer" => peer_name = Some(parse_string_flag(args, &mut i, "--peer")?),
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--confirm" => {
                confirm = true;
                i += 1;
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' (usage: ck callosum verify-code <profile> --peer <name> [--confirm [--class phone|sim|computer] [--store <store-path>]])"
                )));
            }
        }
    }

    let mut loaded = load_profile_at_store(profile_path, store_path.clone())?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    let peer = find_parsed_peer(&loaded.profile, &require_flag(peer_name, "--peer")?)?;
    let mut code = verification_code(loaded.own_public_key, peer.public_key);

    if confirm {
        let confirmation_store = resolve_store_path(store_path).ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                format!("confirmation requires --store <store-path> or {FED_STORE_PATH_ENV}"),
            )
        })?;
        // Confirm exactly what the open window pinned, and print the code
        // that covers it: v2 when the window pinned a peer machine id.
        let pinned_id = pinned_peer_id(&confirmation_store, peer.public_key)?;
        let local_id = read_local_machine_id();
        refuse_peer_id_without_local_id(pinned_id.as_ref(), local_id.as_ref())?;
        code = pairing_code(
            loaded.own_public_key,
            local_id.as_ref(),
            peer.public_key,
            pinned_id.as_ref(),
        );
        let class = pairing_class(class.as_deref(), pinned_id.as_ref())?;
        confirm_pairing_ceremony(
            &confirmation_store,
            peer.public_key,
            pinned_id.as_ref(),
            &class,
        )?;
    }

    println!("{code}");
    Ok(())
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
    let Some(credential_path) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum enroll <credential-path> --key <device-key-path> [--resume] [--control-url <https-base> (--account <account-id-or-jwt> | --account-file <owner-only-human-token-file>)] [--signin-context-file <owner-only-login-context-file>] [--device-name <name>] [--platform <platform>] [--dev-operator-secret <secret-or-@file>] [--fake-verifier]; a new enrollment requires --control-url and an account bearer, while a saved enrollment resumes without them",
        ));
    };
    let credential_path = Path::new(credential_path);
    let mut device_key_path = None;
    let mut control_url = None;
    let mut account = None;
    let mut account_file = None;
    let mut device_name = None;
    let mut platform = None;
    let mut dev_secret = None;
    let mut fake_verifier = false;
    let mut resume = false;
    let mut signin_context_file = None;
    let mut i = 1;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--key" => device_key_path = Some(parse_path_flag(args, &mut i, "--key")?),
            "--control-url" => {
                control_url = Some(parse_string_flag(args, &mut i, "--control-url")?)
            }
            "--account" => account = Some(parse_string_flag(args, &mut i, "--account")?),
            "--account-file" => {
                account_file = Some(parse_path_flag(args, &mut i, "--account-file")?)
            }
            "--signin-context-file" => {
                signin_context_file = Some(parse_path_flag(args, &mut i, "--signin-context-file")?)
            }
            "--resume" => {
                resume = true;
                i += 1;
            }
            "--device-name" => {
                device_name = Some(parse_string_flag(args, &mut i, "--device-name")?)
            }
            "--platform" => platform = Some(parse_string_flag(args, &mut i, "--platform")?),
            "--dev-operator-secret" => {
                dev_secret = Some(parse_string_flag(args, &mut i, "--dev-operator-secret")?)
            }
            "--fake-verifier" => {
                fake_verifier = true;
                i += 1;
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' (usage: ck callosum enroll <credential-path> --key <device-key-path> --control-url <https-base> (--account <account-id-or-jwt> | --account-file <path>) [--device-name <name>] [--platform <platform>] [--dev-operator-secret <secret-or-@file>] [--fake-verifier])"
                )));
            }
        }
    }

    let device_key_path = require_flag(device_key_path, "--key")?;
    recover_enrollment(credential_path, &device_key_path)?;
    if let Some(pending) =
        crate::rdv_pending::load(credential_path).map_err(|e| CliError::new(EXIT_FAILURE, e))?
    {
        if control_url
            .as_ref()
            .is_some_and(|url| url != &pending.control_url)
        {
            return Err(CliError::new(
                EXIT_FAILURE,
                "stored enrollment uses a different control URL",
            ));
        }
        let device = DeviceKeypair::load(&device_key_path)
            .map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        return device_approval::wait(credential_path, &device_key_path, &device, pending, 0);
    }
    if resume {
        return Err(CliError::new(
            EXIT_FAILURE,
            "no pending enrollment to resume",
        ));
    }
    let control_url = require_flag(control_url, "--control-url")?;
    let account = match (account, account_file) {
        (Some(_), Some(_)) => {
            return Err(CliError::usage(
                "give either --account or --account-file, not both",
            ))
        }
        (Some(account), None) => account,
        (None, Some(path)) => read_account_file(&path)?,
        (None, None) => {
            return Err(CliError::usage(
                "missing required --account or --account-file",
            ))
        }
    };
    let device_name = match device_name {
        Some(name) => name,
        None => default_enroll_device_name()?,
    };
    let platform = platform.unwrap_or_else(default_enroll_platform);
    let dev_secret = parse_dev_operator_secret(dev_secret)?;
    let auth = enrollment_auth(&account, fake_verifier)?;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("could not build enroll client: {e}")))?;
    let control_base = parse_control_base(&control_url)?;

    let device = DeviceKeypair::load(&device_key_path).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "could not load device key '{}': {e}",
                device_key_path.display()
            ),
        )
    })?;
    let cloud_signing = device.require_cloud_signing_key().map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "device key '{}' cannot enroll: {e}",
                device_key_path.display()
            ),
        )
    })?;
    recover_enrollment(credential_path, &device_key_path)?;
    let push_seal = PushSealKeypair::generate();
    // Each attempt writes a fresh key to its own public-key-named file without
    // replacing the active key. An unknown network outcome retains that file
    // because the server may have recorded it. Only confirmed enrollment makes
    // it active; fresh keys allow recovery from a leaked notification key.
    let staged_key = enrollment_key_path(&device_key_path, &push_seal.public().to_hex());
    push_seal.save(&staged_key).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "could not write push notification sealing key '{}': {e}",
                staged_key.display()
            ),
        )
    })?;
    let push_seal_pubkey_hex = push_seal.public().to_hex();

    let capabilities = vec!["fed-serve".to_string()];
    let challenge_request = EnrollChallengeRequest {
        x25519_pubkey_hex: device.public().to_hex(),
        ed25519_pubkey_hex: cloud_signing.public_key_hex(),
        push_seal_pubkey_hex: Some(push_seal_pubkey_hex.clone()),
        device_name: device_name.clone(),
        platform: platform.clone(),
        capabilities: capabilities.clone(),
        signin_context: signin_context_file
            .as_deref()
            .map(|path| read_private_secret_file(path, "--signin-context-file"))
            .transpose()?,
    };
    let challenge: ChallengeBody = send_rendezvous_request(
        &client,
        control_base
            .join("v1/device/enroll/challenge")
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("invalid control URL: {e}")))?,
        &auth.bearer_token,
        dev_secret.as_deref(),
        &challenge_request,
        parse_challenge_body,
        "challenge",
    )?;
    let proof_context = EnrollPopContext::new(
        &device,
        auth.account_id.clone(),
        &challenge,
        &device_name,
        &platform,
        Some(push_seal_pubkey_hex),
    )
    .map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not build enrollment proof: {e}"),
        )
    })?
    // The server binds the capabilities it stored from the challenge, so the
    // proof must cover exactly the list this request sent.
    .with_capabilities(capabilities);
    let pop = prove_enroll_context(&device, &proof_context)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("could not prove enrollment: {e}")))?;
    let enroll_request = EnrollRequest {
        challenge_id: challenge.challenge_id,
        ed25519_sig_hex: pop.ed25519_sig_hex,
        x25519_proof_hex: pop.x25519_proof_hex,
        rotation_sig_hex: None,
    };
    let (enrollment, response_retry) = device_approval::enroll(
        &client,
        control_base
            .join("v1/device/enroll")
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("invalid control URL: {e}")))?,
        &auth.bearer_token,
        dev_secret.as_deref(),
        &enroll_request,
    )?;

    use fed_core::rdv::approval_wire::EnrollmentSuccess;
    match enrollment {
        EnrollmentSuccess::Active(active) => device_approval::install(
            credential_path,
            &device_key_path,
            &device,
            active.into_credential_response(),
            &push_seal.public().to_hex(),
        ),
        EnrollmentSuccess::Pending {
            enrollment,
            enrollment_token,
            retry_after_s: _,
        } => {
            let enrollment = *enrollment;
            enrollment
                .validate()
                .map_err(|e| CliError::new(EXIT_FAILURE, e))?;
            if enrollment.account != auth.account_id
                || enrollment.roster != "rendezvous"
                || enrollment.device_id != device.public().to_hex()
                || enrollment.ed25519_pubkey_hex != cloud_signing.public_key_hex()
                || enrollment.state != "pending"
                || enrollment_token.is_empty()
            {
                return Err(CliError::new(
                    EXIT_FAILURE,
                    "pending enrollment does not match this computer's request",
                ));
            }
            let pending = crate::rdv_pending::PendingEnrollment {
                enrollment,
                enrollment_token,
                control_url,
                push_seal_pubkey_hex: push_seal.public().to_hex(),
            };
            crate::rdv_pending::save(credential_path, &pending)
                .map_err(|e| CliError::new(EXIT_FAILURE, e))?;
            device_approval::wait(
                credential_path,
                &device_key_path,
                &device,
                pending,
                response_retry,
            )
        }
    }
}

fn push_seal_key_path(device_key_path: &Path) -> PathBuf {
    device_key_path.with_extension("push-seal.key")
}

fn enrollment_key_path(device_key_path: &Path, public_hex: &str) -> PathBuf {
    device_key_path.with_extension(format!("push-seal.{public_hex}.key"))
}

fn enrollment_transition_path(credential_path: &Path) -> PathBuf {
    credential_path.with_extension("enroll-transition.json")
}

#[derive(Deserialize)]
struct EnrollmentAccountClaims {
    account_id: String,
}

fn enrollment_account(device_token: &str) -> Result<String, CliError> {
    crate::rdv_renew::decode_token_claims::<EnrollmentAccountClaims>(device_token)
        .map(|claims| claims.account_id)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enrollment token account: {e}")))
}

fn check_enrollment_pin(
    credential_path: &Path,
    account: &str,
    pin: &AccountSigningKeyPin,
) -> Result<(), CliError> {
    let Ok(current) = crate::rdv_control::load_credential(credential_path) else {
        return Ok(());
    };
    let Ok(claims) =
        crate::rdv_renew::decode_token_claims::<EnrollmentAccountClaims>(&current.device_token)
    else {
        return Ok(());
    };
    if claims.account_id == account && current.account_signing_key != *pin {
        return Err(CliError::account_key_mismatch(
            &current.account_signing_key.key_id,
            &pin.key_id,
        ));
    }
    Ok(())
}

fn recover_enrollment(credential_path: &Path, device_key_path: &Path) -> Result<(), CliError> {
    let journal = enrollment_transition_path(credential_path);
    let raw = match fs::read(&journal) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!("read enrollment transition: {e}"),
            ))
        }
    };
    let transition: Value = serde_json::from_slice(&raw)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("parse enrollment transition: {e}")))?;
    let public = transition["push_seal_pubkey_hex"]
        .as_str()
        .ok_or_else(|| CliError::new(EXIT_FAILURE, "enrollment transition has no sealing key"))?;
    PublicKey::from_hex(public)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enrollment transition key: {e}")))?;
    let staged = PushSealKeypair::load(&enrollment_key_path(device_key_path, public))
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("load staged enrollment key: {e}")))?;
    if staged.public().to_hex() != public {
        return Err(CliError::new(
            EXIT_FAILURE,
            "staged enrollment key does not match confirmed key",
        ));
    }
    let credential: RendezvousCredential = serde_json::from_value(transition["credential"].clone())
        .map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!("enrollment transition credential: {e}"),
            )
        })?;
    let account = enrollment_account(&credential.device_token)?;
    check_enrollment_pin(credential_path, &account, &credential.account_signing_key)?;
    let active_path = push_seal_key_path(device_key_path);
    if active_path.exists() {
        let old = PushSealKeypair::load(&active_path).map_err(|e| {
            CliError::new(EXIT_FAILURE, format!("load previous enrollment key: {e}"))
        })?;
        let retained = enrollment_key_path(device_key_path, &old.public().to_hex());
        if !retained.exists() {
            old.save(&retained).map_err(|e| {
                CliError::new(EXIT_FAILURE, format!("retain previous enrollment key: {e}"))
            })?;
        }
    }
    // If publishing the credential file or active key is interrupted, the next
    // enroll invocation finishes the switch recorded in this journal. The
    // previously active key remains available throughout and after that switch.
    publish_sign_in(
        credential_path,
        credential.device_token,
        credential.account_signing_key,
    )
    .map_err(|e| CliError::new(EXIT_FAILURE, format!("enroll failed: {e}")))?;
    staged
        .replace(&active_path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("publish enrollment key: {e}")))?;
    let previous = transition["previous_push_seal_pubkey_hex"].as_str();
    let prefix = format!(
        "{}.push-seal.",
        device_key_path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
    );
    let parent = device_key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for entry in fs::read_dir(parent)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("list attempted enrollment keys: {e}")))?
    {
        let entry = entry.map_err(|e| CliError::new(EXIT_FAILURE, e.to_string()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(hex) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(".key"))
        else {
            continue;
        };
        if PublicKey::from_hex(hex).is_ok() && hex != public && Some(hex) != previous {
            fs::remove_file(entry.path()).map_err(|e| {
                CliError::new(EXIT_FAILURE, format!("prune attempted enrollment key: {e}"))
            })?;
        }
    }
    sync_parent_directory(&active_path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("sync enrollment key cleanup: {e}")))?;
    fs::remove_file(&journal)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("clear enrollment transition: {e}")))?;
    sync_parent_directory(&journal)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("sync enrollment transition: {e}")))?;
    Ok(())
}

/// Publish a newly issued device token and account-key pin to the credential
/// at `path`. Only those two fields come from the new sign-in; a credential
/// that is already readable keeps its three lists:
/// - `tombstones`: the daemon replays these into its store at startup, so a
///   device removal recorded here but not yet in the store would otherwise be
///   forgotten, and the removed device could be trusted again.
/// - `device_joined` and `acked_device_fingerprints`: the daemon now keeps join
///   notices and acknowledgements in its store and no longer uses these, so
///   keeping them loses nothing an older daemon wrote and costs nothing.
///
/// A missing or unreadable credential, including the legacy plain-token file
/// that `login` exists to repair, is replaced outright.
fn publish_sign_in(
    path: &Path,
    device_token: String,
    account_signing_key: AccountSigningKeyPin,
) -> Result<(), String> {
    if crate::rdv_control::load_credential(path).is_err() {
        return write_credential(
            path,
            &RendezvousCredential {
                device_token,
                account_signing_key,
                device_joined: Vec::<DeviceJoinedNotice>::new(),
                acked_device_fingerprints: Vec::new(),
                tombstones: Vec::new(),
            },
        );
    }
    // The update re-reads the credential under the writer lock, so the lists
    // kept are the ones on disk at the moment of writing, not this early probe.
    crate::rdv_control::update_credential(path, |current| {
        current.device_token = device_token;
        current.account_signing_key = account_signing_key;
        Ok(())
    })
}

fn cmd_login(args: &[OsString]) -> Result<(), CliError> {
    let Some(credential_path) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum login <credential-path> (--token <device-token> | --token-file <path>) --account-key-id <key-id> --account-key-pubkey <ed25519-hex>",
        ));
    };
    let credential_path = Path::new(credential_path);
    let mut token = None;
    let mut token_file = None;
    let mut key_id = None;
    let mut account_pubkey = None;
    let mut i = 1;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--token" => token = Some(parse_string_flag(args, &mut i, "--token")?),
            "--token-file" => token_file = Some(parse_path_flag(args, &mut i, "--token-file")?),
            "--account-key-id" => {
                key_id = Some(parse_string_flag(args, &mut i, "--account-key-id")?)
            }
            "--account-key-pubkey" => {
                account_pubkey = Some(parse_string_flag(args, &mut i, "--account-key-pubkey")?)
            }
            "--dev-operator-secret" => {
                return Err(CliError::usage(
                    "--dev-operator-secret is not supported by login; use enroll for operator-authorized enrollment",
                ));
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' (usage: ck callosum login <credential-path> (--token <device-token> | --token-file <path>) --account-key-id <key-id> --account-key-pubkey <ed25519-hex>)"
                )));
            }
        }
    }
    let token = match (token, token_file) {
        (Some(_), Some(_)) => {
            return Err(CliError::usage(
                "give either --token or --token-file, not both",
            ));
        }
        (Some(token), None) => token,
        (None, Some(path)) => read_login_token_file(&path)?,
        (None, None) => {
            return Err(CliError::usage("missing required --token or --token-file"));
        }
    };
    let pin = AccountSigningKeyPin {
        key_id: require_flag(key_id, "--account-key-id")?,
        ed25519_pubkey_hex: require_flag(account_pubkey, "--account-key-pubkey")?,
    };
    // Login deliberately replaces the pin because the operator explicitly supplies the account key.
    publish_sign_in(credential_path, token, pin)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("login failed: {e}")))?;
    println!("wrote rendezvous credential: {}", credential_path.display());
    Ok(())
}

fn cmd_devices(args: &[OsString]) -> Result<(), CliError> {
    if args.first().is_some_and(|s| {
        matches!(
            s.to_str(),
            Some("list" | "approve" | "cancel" | "remove" | "removal-cancel")
        )
    }) {
        return device_approval::run(args);
    }
    let usage = "usage: ck callosum devices [--store <store-path>] | ck callosum devices ack <fingerprint> [--store <store-path>]";
    let mut store_path = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if string_arg(&args[i], "devices argument")? == "--store" {
            i += 1;
            if i >= args.len() {
                return Err(CliError::usage("--store requires a path"));
            }
            store_path = Some(PathBuf::from(&args[i]));
        } else {
            positional.push(args[i].clone());
        }
        i += 1;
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
        return Err(CliError::usage(
            "devices no longer accepts a credential path; use --store <store-path>",
        ));
    }
    if (!is_ack && !positional.is_empty()) || (is_ack && positional.len() != 1) {
        return Err(CliError::usage(usage));
    }
    let store_path = resolve_store_path(store_path);
    if is_ack {
        let fingerprint = string_arg(
            positional.last().expect("validated fingerprint"),
            "fingerprint",
        )?;
        let path = store_path.ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                format!("devices ack requires --store <store-path> or {FED_STORE_PATH_ENV}"),
            )
        })?;
        let count = rdv_cli_request_join_acks(&path, &fingerprint, unix_now_ms())
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices ack failed: {e}")))?;
        println!("ack requested for {count} device_joined event(s): {fingerprint}");
        return Ok(());
    }

    let Some(path) = store_path else {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("devices listing requires --store <store-path> or {FED_STORE_PATH_ENV}"),
        ));
    };
    let notices = rdv_cli_join_notices(&path)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("devices failed: {e}")))?;
    let pending = notices.iter().filter(|notice| notice.acked_at_ms.is_none());
    if notices.iter().any(|notice| notice.acked_at_ms.is_none()) {
        println!("UNACKNOWLEDGED DEVICE JOIN NOTICES (ack required)");
    }
    for notice in pending {
        let fingerprint = PublicKey::from_hex(&notice.device_pubkey)
            .map(|key| key.fingerprint())
            .unwrap_or_else(|_| notice.device_pubkey.clone());
        println!(
            "device_joined pending {} {} {} {} {}",
            fingerprint,
            notice.device_name,
            notice.platform,
            notice.issued_at_ms,
            notice.join_event_id
        );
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

fn cmd_trust(args: &[OsString]) -> Result<(), CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum trust export <out.json> | ck callosum trust import <in.json> --into <store-dir>",
        ));
    };
    match string_arg(subcommand, "trust subcommand")?.as_str() {
        "export" => cmd_trust_export(&args[1..]),
        "import" => cmd_trust_import(&args[1..]),
        other => Err(CliError::usage(format!(
            "unknown trust subcommand '{other}' (expected export or import)"
        ))),
    }
}

fn cmd_trust_export(args: &[OsString]) -> Result<(), CliError> {
    let usage = "usage: ck callosum trust export <out.json>";
    if args.len() != 1 {
        return Err(CliError::usage(usage));
    }
    let output_path = PathBuf::from(&args[0]);
    let store_path = resolve_store_path(None).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!("trust export requires {FED_STORE_PATH_ENV}"),
        )
    })?;
    let artifact = export_trust_document(&store_path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("trust export failed: {error}")))?;
    write_trust_export(&output_path, &artifact.bytes)?;
    println!(
        "trust export source_incarnation={} digest={} output={}",
        artifact.source_incarnation,
        artifact.digest,
        output_path.display()
    );
    Ok(())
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
    let usage = "usage: ck callosum trust import <in.json> --into <store-dir>";
    let Some(input) = args.first() else {
        return Err(CliError::usage(usage));
    };
    if string_arg(input, "trust import document")?.starts_with('-') {
        return Err(CliError::usage(usage));
    }
    let input_path = PathBuf::from(input);
    let mut store_directory = None;
    let mut index = 1;
    while index < args.len() {
        match string_arg(&args[index], "trust import flag")?.as_str() {
            "--into" => {
                store_directory = Some(parse_path_flag(args, &mut index, "--into")?);
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({usage})"
                )))
            }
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
    let Some(subcommand) = args.first() else {
        return Err(CliError::usage(
            "usage: ck callosum roster list [--store <store-path>] | ck callosum roster retire --pubkey <hex> --expect-version <n> [--store <store-path>] | ck callosum roster set-class <peer> phone|sim|computer [--store <store-path>] (store defaults to FED_STORE_PATH, then the daemon store; profile defaults to FED_PROFILE, then the default profile)",
        ));
    };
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
    let usage = "usage: ck callosum audit [--store <store-path>] (latest 100 rows)";
    let mut explicit = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "audit flag")?.as_str() {
            "--store" => explicit = Some(parse_path_flag(args, &mut i, "--store")?),
            _ => return Err(CliError::usage(usage)),
        }
    }
    let path = daemon_store_path(explicit).ok_or_else(|| CliError::usage(usage))?;
    for row in crate::store::audit_cli_rows(&path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("audit read failed: {error}")))?
    {
        println!("{}", format_audit_row(&row));
    }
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
        "phone" | "sim" | "computer" => Ok(class),
        // A paired computer's class used to be spelled `mac`. It is refused
        // rather than accepted as an alias, and the refusal names the new
        // spelling so an operator following old instructions can correct it.
        "mac" => Err(CliError::usage(
            "device class \"mac\" was renamed to \"computer\"; pass computer instead (for example --class computer)",
        )),
        _ => Err(CliError::usage(format!(
            "--class {class:?} must be phone, sim or computer"
        ))),
    }
}

fn pairing_class(class: Option<&str>, peer_id: Option<&MachineId>) -> Result<String, CliError> {
    let class = class.map(declared_class).transpose()?;
    if peer_id.is_some() {
        if class.is_some_and(|class| class != "computer") {
            return Err(CliError::usage(
                "ceremony v2 requires --class computer; --peer-machine-id cannot pair a phone or sim",
            ));
        }
        Ok("computer".into())
    } else {
        let class = class
            .ok_or_else(|| CliError::usage("ceremony v1 requires --class phone or --class sim"))?;
        if class == "computer" {
            return Err(CliError::usage(
                "ceremony v1 refuses --class computer; a computer requires --peer-machine-id (ceremony v2)",
            ));
        }
        Ok(class.into())
    }
}

fn cmd_roster_set_class(args: &[OsString]) -> Result<(), CliError> {
    let usage = "usage: ck callosum roster set-class <peer fingerprint or name> phone|sim|computer [--store <store-path>] (store defaults to FED_STORE_PATH, then the daemon store; names resolve via FED_PROFILE, then the default profile; --yes is not allowed)";
    if args.len() < 2 {
        return Err(CliError::usage(usage));
    }
    let target = string_arg(&args[0], "peer")?;
    let class = string_arg(&args[1], "class")?;
    declared_class(&class)?;
    let mut store_path = None;
    let mut i = 2;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({usage})"
                )))
            }
        }
    }
    let store_path = daemon_store_path(store_path).ok_or_else(|| {
        CliError::usage("could not resolve the daemon store; set --store or FED_STORE_PATH")
    })?;
    let loaded = roster_command_profile(Some(&store_path))?;
    let name_for = |key| {
        loaded
            .as_ref()
            .and_then(|loaded| loaded.profile.peer_by_key(&key))
            .map(|peer| peer.name.as_str())
    };
    let peers: Vec<_> = roster_cli_class_peers(&store_path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("set-class failed: {error}")))?
        .into_iter()
        .filter(|peer| peer.fingerprint() == target || name_for(*peer) == Some(target.as_str()))
        .collect();
    if peers.len() != 1 {
        return Err(CliError::usage(format!(
            "peer {target:?} must identify exactly one roster row by fingerprint or profile name (names resolve via FED_PROFILE, then the default profile)"
        )));
    }
    let peer = peers[0];
    let name =
        name_for(peer).unwrap_or("unavailable (not named in FED_PROFILE or the default profile)");
    let (current, machine_id, version) = roster_cli_class_binding(&store_path, peer)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("set-class failed: {error}")))?;
    if let Some(current) = current {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("device_class already set to {current}; changing a class requires a re-pair"),
        ));
    }
    println!(
        "name: {}\nfingerprint: {}\nmachine id: {}",
        name,
        peer.fingerprint(),
        machine_id.as_deref().unwrap_or("none")
    );
    print!("Set device_class to {class}? Type yes to confirm: ");
    std::io::stdout().flush().map_err(|error| {
        CliError::new(EXIT_FAILURE, format!("confirmation prompt failed: {error}"))
    })?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).map_err(|error| {
        CliError::new(EXIT_FAILURE, format!("confirmation read failed: {error}"))
    })?;
    if answer.trim() != "yes" {
        return Err(CliError::new(
            EXIT_FAILURE,
            "set-class requires confirmation answer 'yes'; no class was written",
        ));
    }
    roster_cli_set_class(&store_path, peer, version, machine_id.as_deref(), &class)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("set-class failed: {error}")))?;
    println!(
        "set device_class for {name} ({}) to {class}",
        peer.fingerprint()
    );
    Ok(())
}

fn cmd_roster_list(args: &[OsString]) -> Result<(), CliError> {
    let usage = "usage: ck callosum roster list [--store <store-path>] (store defaults to FED_STORE_PATH, then the daemon store; profile defaults to FED_PROFILE, then the default profile)";
    let mut store_path = None;
    let mut i = 0;
    while i < args.len() {
        match string_arg(&args[i], "roster list flag")?.as_str() {
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({usage})"
                )))
            }
        }
    }
    let store_path = daemon_store_path(store_path).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            "could not resolve the daemon store; set --store or FED_STORE_PATH".to_string(),
        )
    })?;
    let configured_peers = configured_profile_peers()?;
    for (peer, entry) in rdv_cli_roster_list(&store_path)
        .map_err(|error| CliError::new(EXIT_FAILURE, format!("roster list failed: {error}")))?
    {
        let profile_peer = match &configured_peers {
            Some(peers) if peers.contains(&peer) => "yes".to_string(),
            Some(_) => "no".to_string(),
            None => format!("unavailable ({FED_PROFILE_ENV} is not set)"),
        };
        println!(
            "peer_pubkey_hex={} provenance={} roster_version={} profile_peer={profile_peer}",
            peer.to_hex(),
            roster_provenance_name(entry.provenance),
            entry.roster_version,
        );
    }
    Ok(())
}

fn cmd_roster_retire(args: &[OsString]) -> Result<(), CliError> {
    let usage = "usage: ck callosum roster retire --pubkey <hex> --expect-version <n> [--store <store-path>] (store defaults to FED_STORE_PATH, then the daemon store; profile defaults to FED_PROFILE, then the default profile)";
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
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({usage})"
                )))
            }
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
            "could not resolve the daemon store; set --store or FED_STORE_PATH".to_string(),
        )
    })?;
    let configured_peers = configured_profile_peers()?.ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "roster retire requires {FED_PROFILE_ENV} or the default profile so it can refuse a key that is still configured"
            ),
        )
    })?;
    match rdv_cli_retire_roster_entry(
        &store_path,
        &peer.to_hex(),
        expected_roster_version,
        configured_peers.contains(&peer),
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
                "refusing to retire {} because it is still configured in FED_PROFILE or the default profile; remove it from the profile before retiring its trust grant",
                peer.to_hex()
            ),
        )),
    }
}

fn configured_profile_peers() -> Result<Option<BTreeSet<PublicKey>>, CliError> {
    if let Some(explicit) = std::env::var_os(FED_PROFILE_ENV).map(PathBuf::from) {
        let loaded = load_profile(&explicit)?;
        return Ok(Some(
            loaded
                .profile
                .peers
                .into_iter()
                .map(|peer| peer.public_key)
                .collect(),
        ));
    }
    // Without an explicit FED_PROFILE, a missing or unresolvable default
    // profile only means the profile_peer column is unavailable: it must not
    // fail the listing or create a file. An explicit FED_PROFILE that points
    // nowhere keeps its existing refusal from load_profile.
    let Ok(default) = default_profile_path() else {
        return Ok(None);
    };
    if !default.is_file() {
        return Ok(None);
    }
    let loaded = load_profile(&default)?;
    Ok(Some(
        loaded
            .profile
            .peers
            .into_iter()
            .map(|peer| peer.public_key)
            .collect(),
    ))
}

/// The profile a roster command resolves names against: an explicit
/// `FED_PROFILE` wins, otherwise the daemon default profile when it exists.
/// A missing default profile reads as `None`, so commands still resolve roster
/// rows by fingerprint from the store; an explicit `FED_PROFILE` that points
/// nowhere keeps its existing refusal from the loader. Never creates a file.
fn roster_command_profile(store_path: Option<&Path>) -> Result<Option<LoadedProfile>, CliError> {
    if let Some(explicit) = std::env::var_os(FED_PROFILE_ENV).map(PathBuf::from) {
        return load_profile_at_store(&explicit, store_path.map(|path| path.to_path_buf()))
            .map(Some);
    }
    let Ok(default) = default_profile_path() else {
        return Ok(None);
    };
    if !default.is_file() {
        return Ok(None);
    }
    load_profile_at_store(&default, store_path.map(|path| path.to_path_buf())).map(Some)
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
    if args.is_empty() || args[0].to_string_lossy().starts_with('-') {
        return registry_pair::run(args);
    }
    let usage = "usage: ck callosum pair <profile> --peer <name> (--window <secs> [--peer-machine-id <id>] | --confirm-code <verify-code>) [--class phone|sim|computer] [--store <store-path>] (--class is required without --peer-machine-id, on both steps)";
    let Some(profile_path) = args.first() else {
        return Err(CliError::usage(usage));
    };
    let profile_path = Path::new(profile_path);
    let mut peer_name = None;
    let mut window = None;
    let mut confirm_code = None;
    let mut store_path = None;
    let mut supplied_peer_id = None;
    let mut class = None;
    let mut i = 1;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--peer" => peer_name = Some(parse_string_flag(args, &mut i, "--peer")?),
            "--window" => window = Some(parse_string_flag(args, &mut i, "--window")?),
            "--class" => class = Some(parse_string_flag(args, &mut i, "--class")?),
            "--confirm-code" => {
                confirm_code = Some(parse_string_flag(args, &mut i, "--confirm-code")?)
            }
            "--store" => store_path = Some(parse_path_flag(args, &mut i, "--store")?),
            "--peer-machine-id" => {
                let value = parse_string_flag(args, &mut i, "--peer-machine-id")?;
                supplied_peer_id = Some(MachineId::parse(&value).map_err(|error| {
                    CliError::usage(format!(
                        "--peer-machine-id {value:?} is not a machine id: {error}"
                    ))
                })?);
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument '{other}' ({usage})"
                )));
            }
        }
    }
    let store_path = resolve_store_path(store_path).ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!("pair requires --store <store-path> or {FED_STORE_PATH_ENV}"),
        )
    })?;
    let mut loaded = load_profile_at_store(profile_path, Some(store_path.clone()))?;
    validate_profile_peer_shape(&mut loaded.document, &loaded.profile)?;
    let peer = find_parsed_peer(&loaded.profile, &require_flag(peer_name, "--peer")?)?;
    // The key is parsed once, by the profile loader, and the store takes it
    // from here on: a pairing never re-reads the key as text.
    let peer_key = peer.public_key;
    let peer_name = peer.name.clone();
    let local_id = read_local_machine_id();
    // Opening the window pins the peer id the operator supplied. Confirming
    // uses the pinned id, never a fresh argument, so the id the code covers
    // at confirmation is the one it covered when the window opened.
    let peer_id = match &confirm_code {
        None => supplied_peer_id,
        Some(_) => {
            let pinned_id = pinned_peer_id(&store_path, peer_key)?;
            if let Some(supplied) = &supplied_peer_id {
                if pinned_id.as_ref() != Some(supplied) {
                    return Err(CliError::new(
                        EXIT_UNVERIFIED,
                        format!(
                            "--peer-machine-id {supplied} is not the peer machine id this pairing window was opened with ({}); open a new pairing window with the id to compare",
                            pinned_id
                                .as_ref()
                                .map_or_else(|| "none".to_string(), ToString::to_string)
                        ),
                    ));
                }
            }
            pinned_id
        }
    };
    refuse_peer_id_without_local_id(peer_id.as_ref(), local_id.as_ref())?;
    let class = pairing_class(class.as_deref(), peer_id.as_ref())?;
    let code = pairing_code(
        loaded.own_public_key,
        local_id.as_ref(),
        peer.public_key,
        peer_id.as_ref(),
    );
    let Some(confirm_code) = confirm_code else {
        let window_secs = require_flag(window, "--window")?
            .parse::<u64>()
            .map_err(|_| CliError::usage("--window must be a decimal number of seconds"))?;
        let window_ms = window_secs
            .checked_mul(1000)
            .ok_or_else(|| CliError::usage("--window is too large to represent in milliseconds"))?;
        let expires_at_ms = unix_now_ms()
            .checked_add(window_ms)
            .ok_or_else(|| CliError::usage("--window expiry is out of range"))?;
        rdv_cli_begin_pairing_ceremony_for_machine(
            &store_path,
            peer_key,
            expires_at_ms,
            peer_id.as_ref(),
        )
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("pair window open failed: {e}")))?;
        println!("{code}");
        println!("rerun with --confirm-code <verify-code>; bare yes/no is refused");
        return Ok(());
    };
    if normalized_code(&confirm_code) != normalized_code(&code) {
        rdv_cli_delete_pairing_window(&store_path, peer_key)
            .map_err(|e| CliError::new(EXIT_FAILURE, format!("pair window cleanup failed: {e}")))?;
        return Err(CliError::new(
            EXIT_UNVERIFIED,
            "verify-code mismatch; pairing window closed; open a new window before retrying"
                .to_string(),
        ));
    }
    confirm_pairing_ceremony(&store_path, peer_key, peer_id.as_ref(), &class)?;
    println!("paired {peer_name} for {code}");
    Ok(())
}

/// The verification code with its spacing and dashes removed, so a code typed
/// as one run of digits, or with dashes between the groups, still matches the
/// space-separated form this tool prints.
fn normalized_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// The verification code for this pairing: v2, covering both machine ids,
/// when this machine and the peer both have one; exactly v1 otherwise.
fn pairing_code(
    own_key: PublicKey,
    own_id: Option<&MachineId>,
    peer_key: PublicKey,
    peer_id: Option<&MachineId>,
) -> String {
    verification_code_with_machine_ids(
        own_key,
        own_id.map(machine_id_bytes),
        peer_key,
        peer_id.map(machine_id_bytes),
    )
}

/// The 16 raw bytes a machine id's 32 lowercase hex characters encode.
fn machine_id_bytes(id: &MachineId) -> [u8; MACHINE_ID_LEN] {
    let bytes = hex::decode(id.as_str()).expect("a parsed MachineId is 32 hex characters");
    bytes
        .try_into()
        .expect("a parsed MachineId decodes to 16 bytes")
}

/// Refuse a peer machine id when this machine has none. Computing v1 instead
/// would silently drop the id the operator asked to bind.
fn refuse_peer_id_without_local_id(
    peer_id: Option<&MachineId>,
    local_id: Option<&MachineId>,
) -> Result<(), CliError> {
    match (peer_id, local_id) {
        (Some(peer_id), None) => Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "peer machine id {peer_id} was given but this machine has no machine id (the daemon's <data home>/cortexkit/machine-id file is missing or malformed), so the code cannot cover it; start the daemon once so it writes its id, or pair without --peer-machine-id"
            ),
        )),
        _ => Ok(()),
    }
}

/// The peer machine id pinned by this peer's open pairing window, if any.
fn pinned_peer_id(store_path: &Path, peer: PublicKey) -> Result<Option<MachineId>, CliError> {
    let ceremony = rdv_cli_pairing_ceremony(store_path, peer)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("read pairing ceremony failed: {e}")))?;
    ceremony
        .and_then(|ceremony| ceremony.expected_machine_id)
        .map(|value| {
            MachineId::parse(&value).map_err(|error| {
                CliError::new(
                    EXIT_FAILURE,
                    format!("pinned peer machine id {value:?} is malformed: {error}"),
                )
            })
        })
        .transpose()
}

fn confirm_pairing_ceremony(
    store_path: &Path,
    peer: PublicKey,
    peer_id: Option<&MachineId>,
    class: &str,
) -> Result<(), CliError> {
    let outcome = rdv_cli_confirm_pairing_ceremony_for_device(store_path, peer, peer_id, class)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("pairing confirmation failed: {e}")))?;
    match outcome {
        RdvPairingConfirmationOutcome::Granted => Ok(()),
        // Trust is committed; only the journal record that keeps a later
        // trust import from retiring this peer again is missing.
        RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { reason } => {
            eprintln!(
                "ck-callosum: warning: trust granted; journal repair failed: {reason} — a future \
                 trust import will retire this peer; re-pair after fixing the journal"
            );
            Ok(())
        }
        RdvPairingConfirmationOutcome::Expired => Err(CliError::new(
            EXIT_UNVERIFIED,
            "pairing window has expired; open a new pairing window before confirming",
        )),
        RdvPairingConfirmationOutcome::Stale => Err(CliError::new(
            EXIT_UNVERIFIED,
            "pairing ceremony is stale; re-pair required",
        )),
        RdvPairingConfirmationOutcome::Missing => Err(CliError::new(
            EXIT_UNVERIFIED,
            "pairing ceremony is missing; open a new pairing window before confirming",
        )),
    }
}

fn resolve_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os(FED_STORE_PATH_ENV).map(PathBuf::from))
}

/// The store the daemon on this machine uses: an explicit `--store`, then
/// `FED_STORE_PATH`, then `<data home>/cortexkit/callosum/store.db`. The
/// interactive, QR pairing, audit and roster (`list`, `retire`, `set-class`)
/// flows fall back to that last default; the other commands, including
/// `pair <profile>`, need `--store` or `FED_STORE_PATH`.
fn daemon_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    resolve_store_path(explicit).or_else(|| {
        data_home().map(|path| path.join("cortexkit").join("callosum").join("store.db"))
    })
}

/// The daemon's profile: `FED_PROFILE`, then
/// `$HOME/.config/cortexkit/fed-profile.json`.
fn default_profile_path() -> Result<PathBuf, CliError> {
    std::env::var_os(FED_PROFILE_ENV)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".config/cortexkit/fed-profile.json"))
        })
        .ok_or_else(|| CliError::usage("could not resolve the profile; set FED_PROFILE"))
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

fn new_profile_document(device_key_path: &Path) -> Map<String, Value> {
    let mut profile = Map::new();
    profile.insert(
        "device_key_path".to_string(),
        Value::String(device_key_path.to_string_lossy().into_owned()),
    );
    profile.insert("peers".to_string(), Value::Array(Vec::new()));
    profile
}

fn new_peer_value(
    name: &str,
    public_key: PublicKey,
    address: Option<&str>,
) -> Result<Value, CliError> {
    let mut peer = Map::new();
    peer.insert("name".to_string(), Value::String(name.to_string()));
    peer.insert(
        "public_key_hex".to_string(),
        Value::String(public_key.to_hex()),
    );
    if let Some(address) = address {
        peer.insert("address".to_string(), Value::String(address.to_string()));
    }
    peer.insert(
        "bind_identity".to_string(),
        Value::Object(Map::from_iter([(
            "session".to_string(),
            Value::String(format!("fed-peer-{name}")),
        )])),
    );
    Ok(Value::Object(peer))
}

fn load_profile(path: &Path) -> Result<LoadedProfile, CliError> {
    load_profile_at_store(path, None)
}

fn computer_peers(
    store: Option<PathBuf>,
) -> Result<std::collections::HashSet<PublicKey>, CliError> {
    // The daemon store default applies here as for the roster commands: a
    // profile that exposes a consumed service to a computer is valid only once
    // the roster says that peer is a computer, and with no store an otherwise
    // valid live profile would be refused.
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
        .filter(|(_, entry)| entry.device_class == Some(crate::roster::DeviceClass::Computer))
        .map(|(key, _)| key)
        .collect())
}

fn load_profile_at_store(path: &Path, store: Option<PathBuf>) -> Result<LoadedProfile, CliError> {
    let store = resolve_store_path(store);
    let mut loaded =
        load_profile_with_reader_at_store(path, |path| fs::read_to_string(path), store.clone())?;
    loaded.store_path = store;
    Ok(loaded)
}

fn parse_profile_at_store(
    raw: &str,
    own: PublicKey,
    store: Option<PathBuf>,
) -> Result<Profile, String> {
    // Validate the complete document before any store access, so malformed peer
    // keys keep their existing zero-store refusal. Only consumed assignments need classes.
    let profile =
        Profile::parse_with_computer_peers(raw, own, |_| true).map_err(|e| e.to_string())?;
    let has_consumed = profile.peers.iter().any(|peer| {
        peer.expose
            .iter()
            .chain(&peer.share_operations)
            .any(|entry| {
                let module = match entry {
                    fed_core::profile::ExposeEntry::Tool { module, .. }
                    | fed_core::profile::ExposeEntry::Operation { module, .. } => module,
                };
                fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str())
            })
    });
    if !has_consumed {
        return Ok(profile);
    }
    let computers = computer_peers(store).map_err(|e| e.to_string())?;
    Profile::parse_with_computer_peers(raw, own, |key| computers.contains(&key))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
fn load_profile_with_reader<R>(path: &Path, mut read: R) -> Result<LoadedProfile, CliError>
where
    R: FnMut(&Path) -> std::io::Result<String>,
{
    load_profile_with_reader_at_store(path, &mut read, None)
}

fn load_profile_with_reader_at_store<R>(
    path: &Path,
    mut read: R,
    store: Option<PathBuf>,
) -> Result<LoadedProfile, CliError>
where
    R: FnMut(&Path) -> std::io::Result<String>,
{
    let raw = read(path).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read profile '{}': {e}", path.display()),
        )
    })?;
    // Keep the editable document and typed profile on one snapshot so operator
    // confirmation cannot verify a peer key swapped in through the same path.
    let document = Value::Object(parse_json_object(&raw, path, "profile")?);
    let own_public_key = load_profile_public_key(path, &document)?;
    let profile = parse_profile_at_store(&raw, own_public_key, store).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("profile '{}' is invalid: {e}", path.display()),
        )
    })?;
    Ok(LoadedProfile {
        document,
        profile,
        own_public_key,
        store_path: None,
    })
}

fn load_profile_public_key(path: &Path, document: &Value) -> Result<PublicKey, CliError> {
    let device_key_path = profile_device_key_path(document)?;
    Ok(DeviceKeypair::load(&device_key_path)
        .map_err(|e| {
            CliError::new(
                EXIT_FAILURE,
                format!(
                    "could not load device key '{}' referenced by '{}': {e}",
                    device_key_path.display(),
                    path.display()
                ),
            )
        })?
        .public())
}

fn validate_profile_peer_shape(document: &mut Value, profile: &Profile) -> Result<(), CliError> {
    let peers = peers_array_mut(document)?;
    if peers.len() != profile.peers.len() || peers.iter().any(|peer| !peer.is_object()) {
        return Err(CliError::new(
            EXIT_FAILURE,
            "profile changed shape during parsing; refusing to rewrite it".to_string(),
        ));
    }
    Ok(())
}

fn write_validated_profile(
    path: &Path,
    document: &Value,
    own_public_key: PublicKey,
) -> Result<(), CliError> {
    write_validated_profile_at_store(path, document, own_public_key, None)
}

fn write_loaded_profile(path: &Path, loaded: &LoadedProfile) -> Result<(), CliError> {
    write_validated_profile_at_store(
        path,
        &loaded.document,
        loaded.own_public_key,
        loaded.store_path.clone(),
    )
}

fn write_validated_profile_at_store(
    path: &Path,
    document: &Value,
    own_public_key: PublicKey,
    store: Option<PathBuf>,
) -> Result<(), CliError> {
    let rendered = serde_json::to_string_pretty(document)
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("profile serialization failed: {e}")))?
        + "\n";
    parse_profile_at_store(&rendered, own_public_key, store).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!(
                "refusing to write '{}': mutation failed profile validation: {e}",
                path.display()
            ),
        )
    })?;
    atomic_replace(path, rendered.as_bytes())
}

/// Replace `path`'s contents by writing a temp file beside it and renaming it
/// into place. When `path` is a symbolic link, the file it points to is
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

    let permissions = match fs::metadata(path) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(CliError::new(
                EXIT_FAILURE,
                format!("could not read permissions for '{}': {e}", path.display()),
            ))
        }
    };
    let mode = permissions.map_or(FileMode::OwnerOnly, FileMode::Preserve);
    let mut staged = AtomicFile::new(path, mode).map_err(|e| {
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

fn read_json_object(path: &Path, label: &str) -> Result<Map<String, Value>, CliError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read {label} '{}': {e}", path.display()),
        )
    })?;
    parse_json_object(&raw, path, label)
}

fn parse_json_object(raw: &str, path: &Path, label: &str) -> Result<Map<String, Value>, CliError> {
    let value: Value = serde_json::from_str(raw).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("{} '{}' is not valid JSON: {e}", label, path.display()),
        )
    })?;
    value.as_object().cloned().ok_or_else(|| {
        CliError::new(
            EXIT_FAILURE,
            format!("{} '{}' must be a JSON object", label, path.display()),
        )
    })
}

fn profile_device_key_path(document: &Value) -> Result<PathBuf, CliError> {
    let device_key_path = document
        .get("device_key_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                "profile is missing string field 'device_key_path'".to_string(),
            )
        })?;
    Ok(PathBuf::from(device_key_path))
}

fn peers_array_mut(document: &mut Value) -> Result<&mut Vec<Value>, CliError> {
    document
        .get_mut("peers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| {
            CliError::new(
                EXIT_FAILURE,
                "profile is missing array field 'peers'".to_string(),
            )
        })
}

fn find_parsed_peer<'a>(
    profile: &'a Profile,
    name: &str,
) -> Result<&'a fed_core::profile::Peer, CliError> {
    let mut matches = profile.peers.iter().filter(|peer| peer.name == name);
    let Some(first) = matches.next() else {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!("profile has no peer named '{name}'"),
        ));
    };
    if matches.next().is_some() {
        return Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "profile has multiple peers named '{name}'; repair the profile before using --peer"
            ),
        ));
    }
    Ok(first)
}

fn find_peer_object_mut<'a>(
    document: &'a mut Value,
    name: &str,
) -> Result<&'a mut Map<String, Value>, CliError> {
    let peers = peers_array_mut(document)?;
    let matches: Vec<usize> = peers
        .iter()
        .enumerate()
        .filter_map(|(idx, peer)| {
            peer.get("name")
                .and_then(Value::as_str)
                .filter(|candidate| *candidate == name)
                .map(|_| idx)
        })
        .collect();
    match matches.as_slice() {
        [] => Err(CliError::new(
            EXIT_FAILURE,
            format!("profile has no peer named '{name}'"),
        )),
        [idx] => peers[*idx].as_object_mut().ok_or_else(|| {
            CliError::new(EXIT_FAILURE, format!("peer '{name}' must be a JSON object"))
        }),
        _ => Err(CliError::new(
            EXIT_FAILURE,
            format!(
                "profile has multiple peers named '{name}'; repair the profile before using --peer"
            ),
        )),
    }
}

fn parse_axis(tool: Option<String>, operation: Option<String>) -> Result<ExposureAxis, CliError> {
    match (tool, operation) {
        (Some(tool), None) => Ok(ExposureAxis::Tool(tool)),
        (None, Some(operation)) => Ok(ExposureAxis::Operation(operation)),
        (Some(_), Some(_)) => Err(CliError::usage("pass exactly one of --tool or --operation")),
        (None, None) => Err(CliError::usage(
            "missing exposure target; pass exactly one of --tool or --operation",
        )),
    }
}

fn parse_string_flag(args: &[OsString], index: &mut usize, flag: &str) -> Result<String, CliError> {
    if *index + 1 >= args.len() {
        return Err(CliError::usage(format!("missing value for {flag}")));
    }
    let value = string_arg(&args[*index + 1], flag)?;
    *index += 2;
    Ok(value)
}

fn parse_path_flag(args: &[OsString], index: &mut usize, flag: &str) -> Result<PathBuf, CliError> {
    if *index + 1 >= args.len() {
        return Err(CliError::usage(format!("missing value for {flag}")));
    }
    let value = PathBuf::from(&args[*index + 1]);
    *index += 2;
    Ok(value)
}

fn require_flag<T>(value: Option<T>, flag: &str) -> Result<T, CliError> {
    value.ok_or_else(|| CliError::usage(format!("missing required flag {flag}")))
}

fn string_arg(arg: &OsString, label: &str) -> Result<String, CliError> {
    arg.clone()
        .into_string()
        .map_err(|_| CliError::new(EXIT_FAILURE, format!("{label} must be valid UTF-8")))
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

fn send_rendezvous_request<T, R>(
    client: &Client,
    url: Url,
    bearer_token: &str,
    dev_secret: Option<&str>,
    body: &T,
    parse: fn(&[u8]) -> Result<R, fed_core::rdv::MessageError>,
    stage: &str,
) -> Result<R, CliError>
where
    T: serde::Serialize,
{
    let mut request = client.post(url).bearer_auth(bearer_token).json(body);
    if let Some(secret) = dev_secret {
        request = request.header("x-dev-enroll-secret", secret);
    }
    let response = request
        .send()
        .map_err(|e| CliError::new(EXIT_FAILURE, format!("enroll {stage} request failed: {e}")))?;
    parse_rendezvous_response(response, parse, stage)
}

fn parse_rendezvous_response<R>(
    response: reqwest::blocking::Response,
    parse: fn(&[u8]) -> Result<R, fed_core::rdv::MessageError>,
    stage: &str,
) -> Result<R, CliError> {
    let status = response.status();
    let bytes = response.bytes().map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("could not read enroll {stage} response: {e}"),
        )
    })?;
    if !status.is_success() {
        return Err(server_error(status, &bytes, stage));
    }
    parse(&bytes).map_err(|e| {
        CliError::new(
            EXIT_FAILURE,
            format!("enroll {stage} response was invalid: {e}"),
        )
    })
}

fn server_error(status: StatusCode, bytes: &[u8], stage: &str) -> CliError {
    if let Ok(body) = serde_json::from_slice::<ServerErrorBody>(bytes) {
        return CliError::new(
            EXIT_FAILURE,
            format!(
                "enroll {stage} failed (HTTP {}): {{\"error\":\"{}\",\"message\":\"{}\"}}",
                status.as_u16(),
                body.error,
                body.message
            ),
        );
    }
    let raw = String::from_utf8_lossy(bytes);
    CliError::new(
        EXIT_FAILURE,
        format!("enroll {stage} failed (HTTP {}): {raw}", status.as_u16()),
    )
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

#[derive(Debug, Deserialize)]
struct ServerErrorBody {
    error: String,
    message: String,
}

struct LoadedProfile {
    document: Value,
    profile: Profile,
    own_public_key: PublicKey,
    store_path: Option<PathBuf>,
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
    UnknownExposeProfile,
    AccountKeyMismatch,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl CliError {
    fn new(exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
            kind: CliErrorKind::General,
        }
    }

    fn usage(message: impl Into<String>) -> Self {
        Self::new(EXIT_FAILURE, message)
    }

    fn account_key_mismatch(expected: &str, actual: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!(
                "account_key_mismatch: this computer pins account key {expected:?}, but enrollment returned {actual:?}; recovery requires a fresh interactive login plus an explicit local reset. The `ck callosum account reset --confirm` command is not implemented; enrollment cannot reset the pin."
            ),
            kind: CliErrorKind::AccountKeyMismatch,
        }
    }

    fn unknown_expose_profile(exposure: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!("unknown expose profile {exposure:?}"),
            kind: CliErrorKind::UnknownExposeProfile,
        }
    }

    pub(crate) fn is_unknown_expose_profile(&self) -> bool {
        self.kind == CliErrorKind::UnknownExposeProfile
    }
}

enum ExposureAxis {
    Tool(String),
    Operation(String),
}

impl ExposureAxis {
    fn axis_name(&self) -> &'static str {
        match self {
            Self::Tool(_) => "tool",
            Self::Operation(_) => "operation",
        }
    }

    fn to_value(&self, module: &str) -> Value {
        match self {
            Self::Tool(tool) => Value::Object(Map::from_iter([
                ("module".to_string(), Value::String(module.to_string())),
                ("tool".to_string(), Value::String(tool.clone())),
            ])),
            Self::Operation(operation) => Value::Object(Map::from_iter([
                ("module".to_string(), Value::String(module.to_string())),
                ("operation".to_string(), Value::String(operation.clone())),
            ])),
        }
    }

    fn matches(&self, entry: &Value, module: &str) -> bool {
        let Some(obj) = entry.as_object() else {
            return false;
        };
        if obj.get("module").and_then(Value::as_str) != Some(module) {
            return false;
        }
        match self {
            Self::Tool(tool) => obj.get("tool").and_then(Value::as_str) == Some(tool.as_str()),
            Self::Operation(operation) => {
                obj.get("operation").and_then(Value::as_str) == Some(operation.as_str())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expose_consumed_operations_uses_explicit_store_class_for_load_and_save() {
        for class in [Some("computer"), Some("phone"), Some("sim"), None] {
            let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
            let store = fixture.dir.join("store.db");
            let own = DeviceKeypair::generate().unwrap();
            let key_path = fixture.dir.join("device.key");
            own.save(&key_path).unwrap();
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
            let path = fixture.dir.join("profile.json");
            let original = serde_json::json!({
                "device_key_path":key_path,"expose_profiles":{"shared":{"expose":[]}},
                "peers":[{"name":"peer","public_key_hex":peer.to_hex(),"expose_profile":"shared","bind_identity":{"project_root":".","session":"s"}}]
            }).to_string();
            fs::write(&path, &original).unwrap();
            let result = run(vec![
                "expose".into(),
                "add".into(),
                path.clone().into_os_string(),
                "--profile".into(),
                "shared".into(),
                "--module".into(),
                "claustrum".into(),
                "--operation".into(),
                "credential.public_key".into(),
                "--store".into(),
                store.clone().into_os_string(),
            ]);
            if class == Some("computer") {
                result.unwrap();
                let loaded = load_profile_at_store(&path, Some(store)).unwrap();
                assert_eq!(
                    loaded.profile.peers[0].expose,
                    vec![fed_core::profile::ExposeEntry::Operation {
                        module: "claustrum".into(),
                        operation: "credential.public_key".into()
                    }]
                );
            } else {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("roster class computer"));
                assert_eq!(fs::read_to_string(path).unwrap(), original);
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

    #[test]
    fn confirmed_enrollment_prunes_older_attempts_and_replays_switch() {
        let dir = std::env::temp_dir().join(format!("enroll-recovery-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let device = dir.join("device.key");
        let credential = dir.join("credential.json");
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
        recover_enrollment(&credential, &device).unwrap();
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
        recover_enrollment(&credential, &device).unwrap();
        assert!(enrollment_key_path(&device, &old.public().to_hex()).exists());
        assert_eq!(
            crate::rdv_control::load_credential(&credential)
                .unwrap()
                .device_token,
            token
        );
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
    fn roster_readability_checks_schema_without_a_peer_key() {
        let path = std::env::temp_dir().join(format!(
            "fed-cli-roster-schema-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(ensure_roster_readable(&path).is_err());
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE roster (peer_pubkey_hex TEXT, provenance TEXT)")
            .unwrap();
        drop(conn);
        ensure_roster_readable(&path).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn peer_add_is_not_an_alias_for_add_peer() {
        let error = run(vec!["peer".into(), "add".into()]).err().unwrap();
        assert_eq!(error.exit_code, EXIT_FAILURE);
        assert!(error.message.contains("peer set-profile"));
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
        // The committed template contains only public peer identities; private keys live in temp files.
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
        for index in 0..2 {
            let key = temp.join(format!("device-{index}.key"));
            DeviceKeypair::generate().unwrap().save(&key).unwrap();
            let mut document = template.clone();
            document["device_key_path"] = Value::String(key.to_string_lossy().into_owned());
            let path = temp.join(format!("profile-{index}.json"));
            fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
            let loaded = load_profile(&path).unwrap();
            assert_eq!(
                render_exposures(&loaded.profile).as_bytes(),
                expected.as_bytes()
            );
            let mut invalid = document;
            invalid["peers"][0]["expose"] = serde_json::json!([]);
            fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
            assert!(load_profile(&path).err().unwrap().message.contains("zed"));
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn load_profile_keeps_typed_and_editable_peer_keys_on_one_snapshot() {
        let temp_dir = std::env::temp_dir().join(format!(
            "fed-cli-profile-snapshot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let device_key_path = temp_dir.join("device.key");
        DeviceKeypair::generate()
            .unwrap()
            .save(&device_key_path)
            .unwrap();

        let first_peer_key = DeviceKeypair::generate().unwrap().public().to_hex();
        let second_peer_key = DeviceKeypair::generate().unwrap().public().to_hex();
        let snapshot = |peer_key: &str| {
            serde_json::json!({
                "device_key_path": device_key_path,
                "listen_addr": "0.0.0.0:7841",
                "expose_profiles": {"empty": {"expose": []}},
                "peers": [{
                    "name": "alice",
                    "public_key_hex": peer_key,
                    "expose_profile": "empty",
                    "bind_identity": {
                        "project_root": "/srv/fed",
                        "session": "fed-peer-alice"
                    }
                }]
            })
            .to_string()
        };
        let snapshots = [snapshot(&first_peer_key), snapshot(&second_peer_key)];
        let mut read_count = 0;

        let loaded = load_profile_with_reader(&temp_dir.join("profile.json"), |_| {
            let raw = snapshots[read_count].clone();
            read_count += 1;
            Ok(raw)
        })
        .unwrap();

        let typed_key = loaded.profile.peers[0].public_key.to_hex();
        let editable_key = loaded.document["peers"][0]["public_key_hex"]
            .as_str()
            .unwrap();
        assert_eq!(typed_key, editable_key);
        assert_eq!(read_count, 1);

        fs::remove_dir_all(temp_dir).unwrap();
    }
}

#[cfg(test)]
#[path = "cli/project_root_tests.rs"]
mod project_root_tests;

// Its only test checks Unix file permission bits.
#[cfg(all(test, unix))]
#[path = "cli_login_token_tests.rs"]
mod login_token_file;

#[cfg(test)]
#[path = "cli/hygiene_tests.rs"]
mod hygiene_tests;

#[cfg(test)]
#[path = "cli_pairing_key_tests.rs"]
mod pairing_key_tests;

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
