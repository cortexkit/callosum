//! The daemon's single owner of the identity and current rendezvous bearer.
//!
//! Callers consume memory and public store state, not per-request vault reads.
mod auxiliary;
pub(crate) mod files;
mod import;
pub mod vault;
pub use import::wait_for_identity;
pub use import::StartupError;
#[cfg(any(test, feature = "fault-hooks"))]
mod test_support;
#[cfg(test)]
mod vault_tests;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use fed_core::{identity::DeviceKeypair, rdv::AccountSigningKeyPin};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{rdv_control::RendezvousCredential, store::FedStore};

/// Read only the legacy import location before profile validation can use the
/// vault identity. The profile loader later validates the complete document.
pub fn configured_token_import(profile_raw: &str) -> Result<Option<PathBuf>, String> {
    let raw: Value = serde_json::from_str(profile_raw).map_err(|_| "invalid profile JSON")?;
    Ok(raw
        .pointer("/rendezvous/device_token_path")
        .and_then(Value::as_str)
        .map(PathBuf::from))
}

struct TokenState {
    path: Option<PathBuf>,
    token: Result<Option<String>, String>,
    pin_digest: Option<String>,
    dirty: bool,
    backend: Option<Arc<vault::Backend>>,
    legacy_unimportable: Vec<PathBuf>,
}

const CREDENTIAL_BINDING_ERROR: &str =
    "device credential does not match the stored account signing pin; repair with ck callosum login";

/// Bind a stored bearer to the account and signing-key pin that accompanied it.
/// The digest is lower-case SHA-256 hex over the `ck-callosum-token-pin/v1`
/// domain tag, account ID, key ID and pinned public-key hex, in that order.
/// Each field is its UTF-8 bytes prefixed with a big-endian 64-bit byte length.
fn credential_pin_digest(account: &str, pin: &AccountSigningKeyPin) -> String {
    let mut digest = Sha256::new();
    for field in [
        "ck-callosum-token-pin/v1",
        account,
        &pin.key_id,
        &pin.ed25519_pubkey_hex,
    ] {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    hex::encode(digest.finalize())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultToken {
    device_token: String,
    pin_digest: Option<String>,
}

impl VaultToken {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.first() == Some(&b'{') {
            return serde_json::from_slice(bytes).map_err(|_| CREDENTIAL_BINDING_ERROR.into());
        }
        let device_token = String::from_utf8(bytes.to_vec())
            .map_err(|_| "invalid device token vault payload".to_owned())?;
        Ok(Self {
            device_token,
            pin_digest: None,
        })
    }

    fn write(backend: &vault::Backend, token: &str, digest: Option<&str>) -> Result<(), String> {
        match digest {
            Some(digest) => {
                let bytes = serde_json::to_vec(&json!({"device_token":token,"pin_digest":digest}))
                    .map_err(|_| "could not encode bound device credential")?;
                backend.write(vault::DEVICE_TOKEN, &bytes, false)
            }
            // Without an account pin there is no credential to bind yet.
            None => backend.write(vault::DEVICE_TOKEN, token.as_bytes(), false),
        }
    }
}

pub struct SecretSource {
    keypair: Arc<DeviceKeypair>,
    store: Arc<FedStore>,
    token: Mutex<TokenState>,
    backend: Option<Arc<vault::Backend>>,
}

impl SecretSource {
    pub fn load_identity(path: &Path, store: Arc<FedStore>) -> Result<Self, String> {
        let keypair = Arc::new(DeviceKeypair::load(path).map_err(|e| format!("device key: {e}"))?);
        store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .map_err(|e| e.to_string())?;
        Ok(Self::from_keypair(keypair, store))
    }

    pub fn from_keypair(keypair: Arc<DeviceKeypair>, store: Arc<FedStore>) -> Self {
        Self {
            keypair,
            store,
            token: Mutex::new(TokenState {
                path: None,
                token: Ok(None),
                pin_digest: None,
                dirty: false,
                backend: None,
                legacy_unimportable: Vec::new(),
            }),
            backend: None,
        }
    }

    pub fn keypair(&self) -> Arc<DeviceKeypair> {
        Arc::clone(&self.keypair)
    }

    pub fn credential_path(&self) -> Option<PathBuf> {
        self.token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .path
            .clone()
    }

    /// Copy public fields before stripping the old file. A crash between the
    /// store commit and the rewrite simply repeats this idempotent import.
    pub fn initialize_credential(&self, path: &Path) -> Result<(), String> {
        self.initialize_credential_file(path, true)
    }

    fn initialize_credential_file(&self, path: &Path, strip: bool) -> Result<(), String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        state.path = Some(path.to_owned());
        match fs::metadata(path) {
            Ok(_) => files::check_secret_file_permissions(path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                state.token = Ok(None);
                return Ok(());
            }
            Err(e) => return Err(format!("stat device credential: {e}")),
        }
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                state.token = Ok(None);
                return Ok(());
            }
            Err(e) => return Err(format!("read device credential: {e}")),
        };
        // Legacy bearers contain no JSON object/array delimiters. Structured
        // input may hold revocations, so a parse failure must stop startup.
        if !raw.contains(['{', '[']) {
            state.token = Err(format!(
                "legacy device token file '{}'; repair it with ck callosum login",
                path.display()
            ));
            return Ok(());
        }
        let malformed = |detail: &str| {
            format!(
            "rendezvous credential '{}' has malformed structured JSON ({detail}); move '{}' aside, restart callosum, then run ck callosum login",
            path.display(), path.display(),
        )
        };
        let document: Value =
            serde_json::from_str(&raw).map_err(|error| malformed(&error.to_string()))?;
        if !document.is_object() {
            return Err(malformed("expected a JSON object"));
        }
        let token = document.get("device_token").and_then(Value::as_str);
        let mut fields = Vec::new();
        if let Some(value) = document.get("account_signing_key") {
            fields.push(("account_signing_key".to_owned(), value.clone()));
        }
        if !fields.is_empty() {
            if let Some(account) = token
                .and_then(|token| crate::rdv_control::decode_device_token_account_id(token).ok())
            {
                fields.push(("account_id".into(), json!(account)));
            }
        }
        let conflicts = self
            .store
            .import_enrollment_fields(&fields)
            .map_err(|e| e.to_string())?;
        for name in conflicts {
            tracing::warn!(target: "secret-source", field = name, "credential file differs from public store state; keeping the store value");
        }
        if let Some(value) = document.get("tombstones") {
            let tombstones: Vec<fed_core::rdv::LocalTombstoneRecord> =
                serde_json::from_value(value.clone())
                    .map_err(|error| format!("legacy tombstones: {error}"))?;
            let before = self
                .store
                .enrollment_tombstones()
                .map_err(|error| error.to_string())?
                .len();
            for (index, record) in tombstones.iter().enumerate() {
                match self
                    .store
                    .rdv_append_tombstone_classified(record)
                    .map_err(|error| error.to_string())?
                {
                    crate::store::TombstoneAppend::Stored => {}
                    crate::store::TombstoneAppend::Refused(refusal) => {
                        tracing::warn!(target: "secret-source", index, ?refusal, "legacy tombstone replay refused; keeping the store's history")
                    }
                }
            }
            let after = self
                .store
                .enrollment_tombstones()
                .map_err(|error| error.to_string())?
                .len();
            tracing::info!(target: "secret-source", new_tombstones = after.saturating_sub(before), "replayed legacy credential tombstones into the store");
        }
        let Some(token) = token else {
            state.token = Err(format!("device credential '{}' has no string device_token; repair it with ck callosum login", path.display()));
            return Ok(());
        };
        state.token = Ok(Some(token.to_owned()));
        // Join notices and acknowledgements already have authoritative store
        // tables. The unused legacy lists are deliberately discarded here.
        if strip && document.as_object().is_some_and(|object| object.len() != 1) {
            files::write_token_file(path, token)?;
        }
        Ok(())
    }

    pub fn token(&self) -> Result<String, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.checked_token(&state)?
            .map(str::to_owned)
            .ok_or_else(|| "this computer is not enrolled; run ck callosum enroll".into())
    }

    fn read_pin(&self) -> Result<Option<AccountSigningKeyPin>, String> {
        self.store
            .enrollment_field("account_signing_key")
            .map_err(|error| error.to_string())?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| error.to_string())
    }

    fn stored_account(&self) -> Result<Option<String>, String> {
        self.store
            .enrollment_field("account_id")
            .map_err(|error| error.to_string())?
            .map(serde_json::from_value)
            .transpose()
            .map(Option::flatten)
            .map_err(|error| error.to_string())
    }

    fn check_binding(
        &self,
        state: &TokenState,
        pin: Option<&AccountSigningKeyPin>,
    ) -> Result<(), String> {
        if let Some(digest) = &state.pin_digest {
            let pin = pin.ok_or(CREDENTIAL_BINDING_ERROR)?;
            let account = self
                .stored_account()
                .map_err(|_| CREDENTIAL_BINDING_ERROR)?;
            if *digest != credential_pin_digest(account.as_deref().unwrap_or_default(), pin) {
                return Err(CREDENTIAL_BINDING_ERROR.into());
            }
        }
        Ok(())
    }

    fn checked_token<'a>(&self, state: &'a TokenState) -> Result<Option<&'a str>, String> {
        let token = state.token.as_ref().map_err(Clone::clone)?.as_deref();
        if state.pin_digest.is_some() {
            let pin = self.read_pin().map_err(|_| CREDENTIAL_BINDING_ERROR)?;
            self.check_binding(state, pin.as_ref())?;
        }
        Ok(token)
    }

    /// Authentication needs the current token and public pin, not a scan of
    /// revocation history on every bearer request.
    pub fn authentication_credential(&self) -> Result<RendezvousCredential, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(test)]
        if let Some(path) = &state.path {
            files::record_credential_load_thread(path);
        }
        let device_token = state
            .token
            .clone()?
            .ok_or("this computer is not enrolled")?;
        let pin = self.read_pin().map_err(|error| {
            if state.pin_digest.is_some() {
                CREDENTIAL_BINDING_ERROR.to_owned()
            } else {
                error
            }
        })?;
        self.check_binding(&state, pin.as_ref())?;
        let account_signing_key =
            pin.ok_or("account signing pin is missing; run ck callosum login")?;
        Ok(RendezvousCredential {
            device_token,
            account_signing_key,
            tombstones: Vec::new(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
        })
    }

    /// One writer updates memory first, then persists the exact current token.
    /// The expected token also protects an in-flight renewal from a local login.
    pub fn renew_token(&self, expected: &str, renewed: String) -> Result<bool, String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if self.checked_token(&state)? != Some(expected) {
            return Ok(false);
        }
        if state.backend.is_some() && state.pin_digest.is_none() {
            if let Some(pin) = self.read_pin()? {
                let account = self.stored_account()?;
                state.pin_digest = Some(credential_pin_digest(
                    account.as_deref().unwrap_or_default(),
                    &pin,
                ));
            }
        }
        state.token = Ok(Some(renewed));
        state.dirty = true;
        self.persist_locked(&mut state)?;
        Ok(true)
    }

    fn persist_locked(&self, state: &mut TokenState) -> Result<(), String> {
        if state.dirty {
            let path = state
                .path
                .as_deref()
                .ok_or("rendezvous is not configured")?;
            let token = self.checked_token(state)?.ok_or("no device token")?;
            if let Some(backend) = &state.backend {
                VaultToken::write(backend, token, state.pin_digest.as_deref())?;
            } else {
                files::write_token_file(path, token)?;
            }
            state.dirty = false;
        }
        Ok(())
    }

    /// Retry a failed backend write without asking the cloud to issue another token.
    pub fn persist(&self) -> Result<(), String> {
        self.persist_locked(&mut self.token.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Result<(), String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if state.path.is_none() {
            return Err("rendezvous is not configured".into());
        }
        let account = crate::rdv_control::decode_device_token_account_id(&token).ok();
        let digest = state
            .backend
            .as_ref()
            .map(|_| credential_pin_digest(account.as_deref().unwrap_or_default(), &pin));
        self.store
            .set_enrollment_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .map_err(|e| e.to_string())?;
        let written = if let Some(backend) = &state.backend {
            VaultToken::write(backend, &token, digest.as_deref())
        } else {
            files::write_token_file(
                state.path.as_deref().expect("checked credential path"),
                &token,
            )
        };
        // A failed login must not publish an unacknowledged bearer or retry
        // the old login's queued renewal under the now different pin.
        state.dirty = false;
        if let Err(error) = written {
            state.token = Err(CREDENTIAL_BINDING_ERROR.into());
            state.pin_digest = digest;
            return Err(error);
        }
        state.token = Ok(Some(token));
        state.pin_digest = digest;
        if !state.legacy_unimportable.is_empty() {
            let backend = state.backend.as_ref().ok_or("vault backend unavailable")?;
            let raw = backend
                .read(vault::DEVICE_TOKEN)?
                .ok_or("device token disappeared after login")?;
            let confirmed = VaultToken::decode(&raw)?;
            if Some(confirmed.device_token.as_str()) != self.checked_token(&state)?
                || confirmed.pin_digest != state.pin_digest
            {
                return Err(
                    "device token read-back differs after login; keeping legacy file".into(),
                );
            }
            for path in &state.legacy_unimportable {
                match fs::remove_file(path) {
                    Ok(()) => fed_core::identity::sync_parent_directory(path)
                        .map_err(|_| "sync superseded token deletion")?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err("delete superseded legacy token file".into()),
                }
            }
            state.legacy_unimportable.clear();
            tracing::info!(target: "secret-source", "login confirmed the vault device token and removed the superseded invalid legacy token file");
        }
        Ok(())
    }

    pub fn account_id(&self) -> Result<Option<String>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.checked_token(&state)?
            .filter(|token| !token.trim().is_empty())
            .map(crate::rdv_control::decode_device_token_account_id)
            .transpose()
    }

    pub fn account_pin(&self) -> Result<Option<Value>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let Some(token) = self.checked_token(&state)? else {
            return Ok(None);
        };
        if token.trim().is_empty() {
            return Ok(None);
        }
        let account_id = crate::rdv_control::decode_device_token_account_id(token)?;
        let pin = self
            .store
            .enrollment_field("account_signing_key")
            .map_err(|e| e.to_string())?
            .ok_or("account signing pin is missing")?;
        Ok(Some(
            json!({"account_id": account_id, "account_signing_key": pin}),
        ))
    }
}

impl crate::runtime::Shared {
    pub fn secrets(&self) -> Result<Arc<SecretSource>, String> {
        self.secrets
            .get()
            .cloned()
            .ok_or_else(|| "daemon secrets are not ready".into())
    }
}
