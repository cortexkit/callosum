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

use fed_core::{
    identity::{
        CloudSigner, DeviceKeypair, Ed25519Public, IdentityProvider, ProviderError, PublicKey,
        SharedSecret, Signature,
    },
    rdv::AccountSigningKeyPin,
};
use serde_json::{json, Value};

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
    dirty: bool,
    backend: Option<Arc<vault::Backend>>,
    legacy_unimportable: Vec<PathBuf>,
}

pub struct SecretSource {
    keypair: Arc<DeviceKeypair>,
    store: Arc<FedStore>,
    token: Mutex<TokenState>,
    backend: Option<Arc<vault::Backend>>,
}

impl IdentityProvider for SecretSource {
    fn public_key(&self) -> PublicKey {
        self.keypair.public()
    }

    fn dh(&self, peer_public: PublicKey) -> Result<SharedSecret, ProviderError> {
        self.keypair.dh(peer_public)
    }
}

impl CloudSigner for SecretSource {
    fn public_key(&self) -> Result<Ed25519Public, ProviderError> {
        CloudSigner::public_key(&self.keypair)
    }

    fn sign(&self, message: &[u8]) -> Result<Signature, ProviderError> {
        self.keypair.sign(message)
    }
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
        self.token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .token
            .clone()?
            .ok_or_else(|| "this computer is not enrolled; run ck callosum enroll".into())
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
        let account_signing_key = self
            .store
            .enrollment_field("account_signing_key")
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "account signing pin is missing; run ck callosum login".to_string())?;
        Ok(RendezvousCredential {
            device_token,
            account_signing_key: serde_json::from_value(account_signing_key)
                .map_err(|e| e.to_string())?,
            tombstones: Vec::new(),
            device_joined: Vec::new(),
            acked_device_fingerprints: Vec::new(),
        })
    }

    /// One writer updates memory first, then persists the exact current token.
    /// The expected token also protects an in-flight renewal from a local login.
    pub fn renew_token(&self, expected: &str, renewed: String) -> Result<bool, String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if state.token.as_ref().ok().and_then(|token| token.as_deref()) != Some(expected) {
            return Ok(false);
        }
        state.token = Ok(Some(renewed.clone()));
        state.dirty = true;
        Self::persist_locked(&mut state)?;
        Ok(true)
    }

    fn persist_locked(state: &mut TokenState) -> Result<(), String> {
        if state.dirty {
            let path = state
                .path
                .as_deref()
                .ok_or("rendezvous is not configured")?;
            let token = state
                .token
                .as_ref()
                .map_err(Clone::clone)?
                .as_deref()
                .ok_or("no device token")?;
            if let Some(backend) = &state.backend {
                backend.write(vault::DEVICE_TOKEN, token.as_bytes(), false)?;
            } else {
                files::write_token_file(path, token)?;
            }
            state.dirty = false;
        }
        Ok(())
    }

    /// Retry a failed backend write without asking the cloud to issue another token.
    pub fn persist(&self) -> Result<(), String> {
        Self::persist_locked(&mut self.token.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Result<(), String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if state.path.is_none() {
            return Err("rendezvous is not configured".into());
        }
        let account = crate::rdv_control::decode_device_token_account_id(&token).ok();
        self.store
            .set_enrollment_fields(&[
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ])
            .map_err(|e| e.to_string())?;
        state.token = Ok(Some(token.clone()));
        state.dirty = true;
        Self::persist_locked(&mut state)?;
        if !state.legacy_unimportable.is_empty() {
            let backend = state.backend.as_ref().ok_or("vault backend unavailable")?;
            let confirmed = backend
                .read(vault::DEVICE_TOKEN)?
                .ok_or("device token disappeared after login")?;
            if Some(confirmed.as_slice())
                != state
                    .token
                    .as_ref()
                    .ok()
                    .and_then(|t| t.as_ref())
                    .map(|t| t.as_bytes())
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
        match &state.token {
            Ok(None) => Ok(None),
            Ok(Some(token)) if token.trim().is_empty() => Ok(None),
            Ok(Some(token)) => crate::rdv_control::decode_device_token_account_id(token).map(Some),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn account_pin(&self) -> Result<Option<Value>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let Some(token) = state.token.as_ref().map_err(Clone::clone)? else {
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

pub(crate) fn client_store_error(message: String) -> cortexkit_fed_client::StoreError {
    cortexkit_fed_client::StoreError::Backend(message.into())
}

impl cortexkit_fed_client::CredentialStore for SecretSource {
    fn renewal_blocked(&self) -> Result<bool, cortexkit_fed_client::StoreError> {
        crate::rdv_pending::waiting_for_approval(self, &self.keypair).map_err(client_store_error)
    }

    fn renewal_token(&self) -> Result<String, cortexkit_fed_client::StoreError> {
        self.authentication_credential()
            .map(|credential| credential.device_token)
            .map_err(client_store_error)
    }

    fn account_pin(
        &self,
    ) -> Result<Option<(String, AccountSigningKeyPin)>, cortexkit_fed_client::StoreError> {
        let state = self
            .token
            .lock()
            .map_err(|_| client_store_error("credential lock poisoned".into()))?;
        let Ok(Some(token)) = &state.token else {
            return Ok(None);
        };
        let Ok(account) = cortexkit_fed_client::enrollment::enrollment_account(token) else {
            return Ok(None);
        };
        let pin = self
            .store
            .enrollment_field("account_signing_key")
            .map_err(|error| client_store_error(error.to_string()))?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| client_store_error(error.to_string()))?;
        Ok(pin.map(|pin| (account, pin)))
    }

    fn publish_sign_in(
        &self,
        token: String,
        pin: AccountSigningKeyPin,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        SecretSource::publish_sign_in(self, token, pin).map_err(client_store_error)
    }

    fn renew(
        &self,
        expected: &str,
        replacement: String,
    ) -> Result<bool, cortexkit_fed_client::StoreError> {
        self.renew_token(expected, replacement)
            .map_err(client_store_error)
    }

    fn persist_renewal(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        self.persist().map_err(client_store_error)
    }
}

impl cortexkit_fed_client::enrollment::EnrollmentStore for SecretSource {
    fn read_pending(&self) -> Result<Option<Vec<u8>>, cortexkit_fed_client::StoreError> {
        self.read_secret(
            vault::PENDING,
            &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
        )
        .map_err(client_store_error)
    }

    fn write_pending(&self, bytes: &[u8]) -> Result<(), cortexkit_fed_client::StoreError> {
        self.write_secret(
            vault::PENDING,
            &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
            bytes,
        )
        .map_err(client_store_error)
    }

    fn delete_pending(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        self.delete_secret(
            vault::PENDING,
            &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
        )
        .map_err(client_store_error)
    }

    fn read_transition(&self) -> Result<Option<Vec<u8>>, cortexkit_fed_client::StoreError> {
        self.read_secret(vault::TRANSITION, &self.transition_path()?)
            .map_err(client_store_error)
    }

    fn write_transition(&self, bytes: &[u8]) -> Result<(), cortexkit_fed_client::StoreError> {
        self.write_secret(vault::TRANSITION, &self.transition_path()?, bytes)
            .map_err(client_store_error)
    }

    fn delete_transition(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        self.delete_secret(vault::TRANSITION, &self.transition_path()?)
            .map_err(client_store_error)
    }
}

impl SecretSource {
    fn transition_path(&self) -> Result<PathBuf, cortexkit_fed_client::StoreError> {
        self.credential_path()
            .map(|path| enrollment_transition_path(&path))
            .ok_or_else(|| client_store_error("rendezvous is not configured".into()))
    }
}

pub(crate) fn enrollment_transition_path(credential_path: &Path) -> PathBuf {
    credential_path.with_extension("enroll-transition.json")
}

pub(crate) struct PushSealVault {
    pub(crate) secrets: Arc<SecretSource>,
    pub(crate) device_key_path: PathBuf,
}

impl cortexkit_fed_client::enrollment::PushSealProvider for PushSealVault {
    fn stage(&self) -> Result<PublicKey, cortexkit_fed_client::StoreError> {
        let key = fed_core::identity::PushSealKeypair::generate();
        self.secrets
            .save_push_key(&self.device_key_path, &key, false)
            .map_err(client_store_error)?;
        Ok(key.public())
    }

    fn find_staged(
        &self,
        public_hex: &str,
    ) -> Result<Option<PublicKey>, cortexkit_fed_client::StoreError> {
        self.secrets
            .push_key(&self.device_key_path, Some(public_hex))
            .map(|key| key.map(|key| key.public()))
            .map_err(client_store_error)
    }

    fn active(&self) -> Result<Option<PublicKey>, cortexkit_fed_client::StoreError> {
        self.secrets
            .push_key(&self.device_key_path, None)
            .map(|key| key.map(|key| key.public()))
            .map_err(client_store_error)
    }

    fn demote_active(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        if let Some(key) = self
            .secrets
            .push_key(&self.device_key_path, None)
            .map_err(client_store_error)?
        {
            self.secrets
                .save_push_key(&self.device_key_path, &key, false)
                .map_err(client_store_error)?;
        }
        Ok(())
    }

    fn activate(&self, public_hex: &str) -> Result<(), cortexkit_fed_client::StoreError> {
        let staged = self
            .secrets
            .push_key(&self.device_key_path, Some(public_hex))
            .map_err(client_store_error)?
            .ok_or_else(|| client_store_error("staged enrollment key missing".into()))?;
        self.secrets
            .save_push_key(&self.device_key_path, &staged, true)
            .map_err(|error| client_store_error(format!("publish enrollment key: {error}")))
    }

    fn prune(
        &self,
        public_hex: &str,
        previous_hex: Option<&str>,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        self.secrets
            .prune_push_keys(&self.device_key_path, public_hex, previous_hex)
            .map_err(client_store_error)
    }
}
