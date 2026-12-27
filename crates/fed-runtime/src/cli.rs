//! What the running module needs of the commands: the daemon's half of signing
//! in, of unpairing, and of approving or removing a device, and how it reads the
//! store's device settings. It is here, and not with the commands in
//! `fed-module`, because that crate stands above this one.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use fed_core::identity::{DeviceKeypair, PublicKey};
use fed_core::profile::Profile;
use reqwest::{blocking::Client, Url};
use serde::Deserialize;
use serde_json::Value;

use crate::pair_join::REFUSED;
use crate::store::{rdv_cli_roster_list, RosterRetirementOutcome};

pub mod device_approval;
pub mod enrollment;
pub mod unpair;

pub const EXIT_FAILURE: u8 = 1;
pub const EXIT_REFUSED: u8 = 3;
pub const EXIT_UNAVAILABLE: u8 = 4;

pub const CONFIRMATION_REFUSED: &str = "fed_operator_confirmation_refused";

#[derive(serde::Deserialize, serde::Serialize)]
pub struct OpenedWindow {
    pub window_id: i64,
    pub qr_payload: String,
    pub expires_at_ms: u64,
}

/// Refusals the daemon raises before saving anything are final; everything that means
/// the daemon, vault or cloud did not answer may pass. An unexpected code is reported as
/// a plain failure so the caller does not retry it forever.
pub fn join_step_exit_for(code: &str) -> u8 {
    match code {
        REFUSED
        | crate::device_name::REFUSED
        | crate::device_name::NOT_SIGNED_IN
        | "fed_bad_request"
        | "fed_not_authorized"
        | "fed_operator_app_only"
        | CONFIRMATION_REFUSED => EXIT_REFUSED,
        "fed_target_unavailable"
        | "fed_not_ready"
        | "fed_busy"
        | "fed_operator_confirmation_backoff" => EXIT_UNAVAILABLE,
        _ => EXIT_FAILURE,
    }
}

pub const FED_STORE_PATH_ENV: &str = "FED_STORE_PATH";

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
    pub exit_code: u8,
    pub message: String,
    pub kind: CliErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliErrorKind {
    General,
    Usage,
    UnknownExposeProfile,
    InvalidAppExposeProfile,
    AccountKeyMismatch,
    AccountKeyUnproven,
    RemovalDeviceListMissing,
    RemovalDeviceGone,
    RemovalKeyUnusable,
    /// A signed decision about a device may have counted.
    Unconfirmed,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl CliError {
    pub fn new(exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
            kind: CliErrorKind::General,
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::Usage,
            ..Self::new(EXIT_FAILURE, message)
        }
    }

    pub fn account_key_mismatch(expected: &str, actual: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!(
                "account_key_mismatch: this computer pins account key {expected:?}, but enrollment returned {actual:?}; enrollment cannot reset the pin. If this computer is signed out and you reset the account, run `ck callosum join accept-new-key`, then repeat this command. If you did not reset it, stop and ask for help. There is no command yet for a computer that is still signed in."
            ),
            kind: CliErrorKind::AccountKeyMismatch,
        }
    }

    pub fn account_key_unproven() -> Self {
        Self {
            kind: CliErrorKind::AccountKeyUnproven,
            ..Self::new(EXIT_FAILURE, crate::signing_keys::UNPROVEN_MESSAGE)
        }
    }

    pub fn is_account_key_unproven(&self) -> bool {
        self.kind == CliErrorKind::AccountKeyUnproven
    }

    pub fn unknown_expose_profile(exposure: &str) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            message: format!("unknown expose profile {exposure:?}"),
            kind: CliErrorKind::UnknownExposeProfile,
        }
    }

    pub fn is_invalid_expose_profile(&self) -> bool {
        matches!(
            self.kind,
            CliErrorKind::UnknownExposeProfile | CliErrorKind::InvalidAppExposeProfile
        )
    }
}

pub fn read_device_policy(store: &Path) -> Result<Profile, CliError> {
    let path = Some(store.to_path_buf());
    let own = load_own_public_key(path.clone())?;
    let classes = peer_exposure_classes(path)?;
    crate::store::device_configuration_cli_read(store)
        .map_err(device_store_error)?
        .policy(own, |key| classes.get(&key).copied().unwrap_or_default())
        .map_err(device_store_error)
}

pub fn device_store_error(error: impl std::fmt::Display) -> CliError {
    CliError::new(EXIT_FAILURE, format!("device configuration: {error}"))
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

pub fn resolve_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| std::env::var_os(FED_STORE_PATH_ENV).map(PathBuf::from))
}

/// The store the daemon on this machine uses: an explicit `--store`, then
/// `FED_STORE_PATH`, then `<data home>/cortexkit/callosum/store.db`. The
/// interactive, QR pairing, audit and roster (`list`, `retire`, `set-class`)
/// flows and public identity reads fall back to that last default.
pub fn daemon_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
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
pub fn data_home() -> Option<PathBuf> {
    Some(PathBuf::from(cortexkit_store_types::resolve_data_home()))
        .filter(|path| path.is_absolute())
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

pub fn load_own_public_key(store: Option<PathBuf>) -> Result<PublicKey, CliError> {
    let store = daemon_store_path(store).ok_or_else(|| CliError::new(EXIT_FAILURE, "could not find Connected Devices' store; pass --store or set FED_STORE_PATH and start Connected Devices once"))?;
    crate::store::identity_cli_public_key(&store).map_err(|error| CliError::new(EXIT_FAILURE, format!("could not read this computer's public identity from '{}': {error}; start Connected Devices once or select its store with --store/FED_STORE_PATH", store.display())))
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
pub fn resolve_symlink_target(path: &Path) -> Result<PathBuf, CliError> {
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
pub fn device_name_from_os_lookup(os_name: Option<String>) -> Result<String, CliError> {
    os_name.filter(|name| !name.is_empty()).ok_or_else(|| {
        CliError::usage(
            "the OS reports no hostname; pass --device-name <name> explicitly".to_string(),
        )
    })
}

fn default_enroll_platform() -> String {
    std::env::consts::OS.to_string()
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
