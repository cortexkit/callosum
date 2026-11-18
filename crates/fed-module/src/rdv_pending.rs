//! Durable enrollment custody, deliberately separate from device credentials.

#[cfg(any(test, feature = "fault-hooks"))]
use fed_core::atomic_file::{AtomicFile, FileMode};
use fed_core::identity::DeviceKeypair;
use fed_core::rdv::approval_wire::EnrollmentView;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
#[cfg(any(test, feature = "fault-hooks"))]
use std::{fs, io};

pub trait PendingStorage {
    fn location(&self) -> PathBuf;
    fn read_pending(&self) -> Result<Option<Vec<u8>>, String>;
    fn write_pending(&self, bytes: &[u8]) -> Result<(), String>;
    fn delete_pending(&self) -> Result<(), String>;
}
impl PendingStorage for crate::secret_source::SecretSource {
    fn location(&self) -> PathBuf {
        self.credential_path().unwrap_or_default()
    }
    fn read_pending(&self) -> Result<Option<Vec<u8>>, String> {
        self.read_secret(
            crate::secret_source::vault::PENDING,
            &pending_path(&self.location()),
        )
    }
    fn write_pending(&self, bytes: &[u8]) -> Result<(), String> {
        self.write_secret(
            crate::secret_source::vault::PENDING,
            &pending_path(&self.location()),
            bytes,
        )
    }
    fn delete_pending(&self) -> Result<(), String> {
        self.delete_secret(
            crate::secret_source::vault::PENDING,
            &pending_path(&self.location()),
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingEnrollment {
    pub enrollment: EnrollmentView,
    pub enrollment_token: String,
    pub control_url: String,
    pub push_seal_pubkey_hex: String,
}

pub(crate) fn pending_path(credential: &Path) -> PathBuf {
    credential.with_extension("pending-enrollment.json")
}

/// A matching enrollment owns these configured keys until installation finishes.
/// An old credential must not send a pending computer into control or renewal;
/// a sidecar for other keys must not disable an active computer instead.
pub fn waiting_for_approval<S: PendingStorage + ?Sized>(
    credential: &S,
    device: &DeviceKeypair,
) -> Result<bool, String> {
    let Some(pending) = load(credential)? else {
        return Ok(false);
    };
    let own_x25519 = device.public().to_hex();
    let own_ed25519 = device.cloud_signing_public_hex();
    let matches_keys = pending.enrollment.device_id == own_x25519
        && own_ed25519.as_deref() == Some(pending.enrollment.ed25519_pubkey_hex.as_str());
    if !matches_keys {
        type WarningKey = (PathBuf, String, String);
        static WARNED: OnceLock<Mutex<BTreeSet<WarningKey>>> = OnceLock::new();
        let key = (
            credential.location(),
            pending.enrollment.fingerprint,
            format!("{own_x25519}|{own_ed25519:?}"),
        );
        if WARNED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key)
        {
            tracing::warn!(target: "rdv-enrollment", "ignoring pending enrollment {}: its X25519/Ed25519 keys do not match this computer (configured X25519 {})", pending.enrollment.enrollment_id, own_x25519);
        }
    }
    Ok(matches_keys)
}

pub(crate) fn load<S: PendingStorage + ?Sized>(
    credential: &S,
) -> Result<Option<PendingEnrollment>, String> {
    let Some(bytes) = credential.read_pending()? else {
        return Ok(None);
    };
    if bytes.len() > 64 * 1024 {
        return Err("pending enrollment exceeds the size limit".into());
    }
    let pending: PendingEnrollment =
        serde_json::from_slice(&bytes).map_err(|_| "invalid pending enrollment payload")?;
    pending.enrollment.validate()?;
    if pending.enrollment_token.is_empty() {
        return Err("pending enrollment has an empty token".into());
    }
    Ok(Some(pending))
}
pub(crate) fn save<S: PendingStorage + ?Sized>(
    credential: &S,
    pending: &PendingEnrollment,
) -> Result<(), String> {
    credential.write_pending(&serde_json::to_vec(pending).map_err(|_| "encode pending enrollment")?)
}
pub(crate) fn delete<S: PendingStorage + ?Sized>(credential: &S) -> Result<(), String> {
    credential.delete_pending()
}

#[cfg(any(test, feature = "fault-hooks"))]
impl PendingStorage for Path {
    fn location(&self) -> PathBuf {
        self.to_owned()
    }
    fn read_pending(&self) -> Result<Option<Vec<u8>>, String> {
        let path = pending_path(self);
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

    fn write_pending(&self, bytes: &[u8]) -> Result<(), String> {
        let path = pending_path(self);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut file = AtomicFile::new(&path, FileMode::OwnerOnly).map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.publish(false).map_err(|e| e.to_string())
    }

    fn delete_pending(&self) -> Result<(), String> {
        let path = pending_path(self);
        match fs::remove_file(&path) {
            Ok(()) => fed_core::identity::sync_parent_directory(&path).map_err(|e| e.to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("delete enrollment token: {e}")),
        }
    }
}
#[cfg(any(test, feature = "fault-hooks"))]
impl PendingStorage for PathBuf {
    fn location(&self) -> PathBuf {
        self.clone()
    }
    fn read_pending(&self) -> Result<Option<Vec<u8>>, String> {
        self.as_path().read_pending()
    }
    fn write_pending(&self, bytes: &[u8]) -> Result<(), String> {
        self.as_path().write_pending(bytes)
    }
    fn delete_pending(&self) -> Result<(), String> {
        self.as_path().delete_pending()
    }
}
