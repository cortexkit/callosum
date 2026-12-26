#[cfg(any(test, feature = "fault-hooks"))]
use crate::rdv_control::RendezvousCredential;
use serde::Serialize;
use std::{fs, path::Path};

pub(crate) fn read_import_secret(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("stat legacy secret import file".into()),
    };
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Err("legacy secret import must be a small regular file".into());
    }
    check_secret_file_permissions(path)?;
    fs::read(path)
        .map(Some)
        .map_err(|_| "read legacy secret import file".into())
}

#[cfg(any(test, feature = "fault-hooks"))]
pub(crate) enum CredentialFileError {
    NotFound(String),
    Invalid(String),
}

#[cfg(any(test, feature = "fault-hooks"))]
impl CredentialFileError {
    pub(crate) fn into_string(self) -> String {
        match self {
            Self::NotFound(message) | Self::Invalid(message) => message,
        }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
pub(crate) fn load_credential_file(
    path: &Path,
) -> Result<RendezvousCredential, CredentialFileError> {
    match fs::metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialFileError::NotFound(format!(
                "could not stat rendezvous token '{}': {error}",
                path.display()
            )));
        }
        Err(error) => {
            return Err(CredentialFileError::Invalid(format!(
                "could not stat rendezvous token '{}': {error}",
                path.display()
            )));
        }
    }
    check_secret_file_permissions(path).map_err(CredentialFileError::Invalid)?;
    let raw = fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            CredentialFileError::NotFound(format!(
                "could not read rendezvous token '{}': {error}",
                path.display()
            ))
        } else {
            CredentialFileError::Invalid(format!(
                "could not read rendezvous token '{}': {error}",
                path.display()
            ))
        }
    })?;
    parse_credential_file(path, &raw).map_err(CredentialFileError::Invalid)
}

#[cfg(any(test, feature = "fault-hooks"))]
pub(crate) fn parse_credential_file(
    path: &Path,
    raw: &str,
) -> Result<RendezvousCredential, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "rendezvous credential '{}' is invalid JSON: {e}",
                path.display()
            )
        })
    } else {
        Err(format!(
            "rendezvous token '{}' is missing account_signing_key; rerun ck callosum login",
            path.display()
        ))
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn load_credential(path: &Path) -> Result<RendezvousCredential, String> {
    #[cfg(test)]
    record_credential_load_thread(path);
    load_credential_file(path).map_err(CredentialFileError::into_string)
}

/// Which thread each credential load ran on, keyed by path, so a test can tell
/// whether a load ran on the async worker that awaited it.
#[cfg(test)]
static CREDENTIAL_LOAD_THREADS: std::sync::Mutex<Vec<(std::path::PathBuf, std::thread::ThreadId)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn record_credential_load_thread(path: &Path) {
    CREDENTIAL_LOAD_THREADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((path.to_path_buf(), std::thread::current().id()));
}

#[cfg(test)]
pub(crate) fn credential_load_threads(path: &Path) -> Vec<std::thread::ThreadId> {
    CREDENTIAL_LOAD_THREADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(loaded, _)| loaded == path)
        .map(|(_, thread)| *thread)
        .collect()
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn write_credential(path: &Path, credential: &RendezvousCredential) -> Result<(), String> {
    let _writer = credential_writer(path)?;
    write_credential_locked(path, credential)
}

/// Mutate the latest credential rather than publishing a session's stale copy.
/// A lock file kept separate from the credential serializes writes across
/// processes: a lock on the credential file itself would not survive its atomic
/// replacement by rename.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn update_credential<F>(path: &Path, update: F) -> Result<(), String>
where
    F: FnOnce(&mut RendezvousCredential) -> Result<(), String>,
{
    let _writer = credential_writer(path)?;
    let mut current = load_credential(path)?;
    update(&mut current)?;
    write_credential_locked(path, &current)
}

fn credential_writer(path: &Path) -> Result<fs::File, String> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|e| format!("credential directory: {e}"))?;
    }
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(name)
        .map_err(|e| format!("credential writer lock: {e}"))?;
    file.lock()
        .map_err(|e| format!("credential writer lock: {e}"))?;
    Ok(file)
}

#[cfg(any(test, feature = "fault-hooks"))]
fn write_credential_locked(path: &Path, credential: &RendezvousCredential) -> Result<(), String> {
    write_credential_locked_with(path, credential, protect_credential_file)
}

pub(crate) fn write_credential_locked_with<T: Serialize>(
    path: &Path,
    credential: &T,
    protect: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let rendered = serde_json::to_vec_pretty(credential)
        .map_err(|e| format!("rendezvous credential serialization failed: {e}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create '{}': {e}", parent.display()))?;
        }
    }
    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut staged = AtomicFile::new(path, FileMode::OwnerOnly).map_err(|e| {
        format!(
            "could not create temporary credential for '{}': {e}",
            path.display()
        )
    })?;
    let temp = staged.temporary_path().to_owned();
    protect(&temp)?;
    staged
        .write_all(&rendered)
        .map_err(|e| format!("could not write '{}': {e}", temp.display()))?;
    staged.publish(false).map_err(|e| {
        format!(
            "could not replace '{}' with '{}': {e}",
            path.display(),
            temp.display()
        )
    })
}

pub(crate) fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    #[cfg(windows)]
    protect_credential_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .map_err(|e| format!("could not stat rendezvous token '{}': {e}", path.display()))?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "rendezvous token '{}' must have 0600 permissions (found {mode:o})",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn protect_credential_file(path: &Path) -> Result<(), String> {
    // Restrict the empty temporary file before writing bearer credentials.
    // On Windows the same primitive repairs inherited access-control lists before a read.
    cortexkit_lease::protect_file(path).map_err(|e| {
        format!(
            "could not protect rendezvous token '{}': {e}",
            path.display()
        )
    })
}

#[cfg(test)]
pub(super) fn write_token_file(path: &Path, token: &str) -> Result<(), String> {
    write_token_record(path, token, None)
}

pub(super) fn write_token_record(
    path: &Path,
    token: &str,
    digest: Option<&str>,
) -> Result<(), String> {
    let _writer = credential_writer(path)?;
    let mut record = serde_json::json!({"device_token": token});
    if let Some(digest) = digest {
        record["pin_digest"] = digest.into();
    }
    write_credential_locked_with(path, &record, protect_credential_file)
}
