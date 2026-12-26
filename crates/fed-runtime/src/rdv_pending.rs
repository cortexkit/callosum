//! Durable enrollment custody, deliberately separate from device credentials.

use cortexkit_fed_client::enrollment::EnrollmentStore;
#[cfg(test)]
use fed_core::atomic_file::{AtomicFile, FileMode};
use fed_core::identity::DeviceKeypair;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

pub(crate) use cortexkit_fed_client::enrollment::PendingEnrollment;

pub(crate) fn pending_path(credential: &Path) -> PathBuf {
    credential.with_extension("pending-enrollment.json")
}

/// What this computer has saved about a request to join an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedRequest {
    /// Nothing, or a request for other keys, which doesn't disable an active computer.
    None,
    /// A request that owns this computer's keys until its installation finishes.
    Waiting,
    /// Something this version can't read. It may own this computer's keys.
    Unreadable,
}

impl SavedRequest {
    /// Whether the account connection and the renewal of the sign-in have to wait. An
    /// unreadable request holds them back too, until the person cancels it.
    pub fn holds_account(self) -> bool {
        self != Self::None
    }
}

/// What the person hears wherever an unreadable request is in the way.
pub(crate) const UNREADABLE_REQUEST: &str =
    "this computer's saved request to join an account can't be read; run ck callosum join cancel";

/// Whether the account connection and the renewal of the sign-in have to wait for a saved
/// request. An error means that the store didn't answer.
pub fn waiting_for_approval(
    credential: &crate::secret_source::SecretSource,
    device: &DeviceKeypair,
) -> Result<bool, String> {
    saved_request(credential, device).map(SavedRequest::holds_account)
}

pub(crate) fn saved_request(
    credential: &crate::secret_source::SecretSource,
    device: &DeviceKeypair,
) -> Result<SavedRequest, String> {
    let bytes = EnrollmentStore::read_pending(credential).map_err(|error| error.to_string())?;
    Ok(check_saved(
        bytes,
        &credential.credential_path().unwrap_or_default(),
        device,
    ))
}

pub(crate) fn check_saved(
    bytes: Option<Vec<u8>>,
    location: &Path,
    device: &DeviceKeypair,
) -> SavedRequest {
    let Some(bytes) = bytes else {
        return SavedRequest::None;
    };
    let Ok(pending) = PendingEnrollment::decode(&bytes, true) else {
        return SavedRequest::Unreadable;
    };
    let own_x25519 = device.public();
    let own_ed25519 = device.cloud_signing_public_hex();
    let matches_keys = pending.matches_keys(own_x25519, own_ed25519.as_deref());
    if !matches_keys {
        type WarningKey = (PathBuf, String, String);
        static WARNED: OnceLock<Mutex<BTreeSet<WarningKey>>> = OnceLock::new();
        let key = (
            location.to_owned(),
            pending.enrollment.fingerprint,
            format!("{}|{own_ed25519:?}", own_x25519.to_hex()),
        );
        if WARNED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key)
        {
            tracing::warn!(target: "rdv-enrollment",
                enrollment_id = %pending.enrollment.enrollment_id,
                device_id = %own_x25519.fingerprint(),
                "ignoring a pending enrollment whose X25519/Ed25519 keys do not match this computer");
        }
    }
    if matches_keys {
        SavedRequest::Waiting
    } else {
        SavedRequest::None
    }
}

#[cfg(test)]
use std::{fs, io};

#[cfg(test)]
pub(crate) fn waiting_for_fixture(path: &Path, device: &DeviceKeypair) -> Result<bool, String> {
    Ok(check_saved(read_pending(path)?, path, device).holds_account())
}

#[cfg(test)]
pub(crate) fn load(path: &Path) -> Result<Option<PendingEnrollment>, String> {
    read_pending(path)?
        .map(|bytes| PendingEnrollment::decode(&bytes, true).map_err(|error| error.to_string()))
        .transpose()
}

#[cfg(test)]
fn read_pending(credential: &Path) -> Result<Option<Vec<u8>>, String> {
    let path = pending_path(credential);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read pending enrollment: {e}")),
    };
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Err("pending enrollment must be a small regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("pending enrollment file is not owner-only; restrict its permissions before resuming".into());
        }
    }
    fs::read(&path).map(Some).map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) fn save(credential: &Path, pending: &PendingEnrollment) -> Result<(), String> {
    let bytes = serde_json::to_vec(pending).map_err(|error| error.to_string())?;
    let path = pending_path(credential);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut file = AtomicFile::new(&path, FileMode::OwnerOnly).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.publish(false).map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) fn delete(credential: &Path) -> Result<(), String> {
    let path = pending_path(credential);
    match fs::remove_file(&path) {
        Ok(()) => fed_core::identity::sync_parent_directory(&path).map_err(|e| e.to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("delete enrollment token: {e}")),
    }
}
