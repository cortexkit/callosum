//! The daemon's single owner of the identity and current rendezvous bearer.
//!
//! Callers consume memory and public store state, not per-request vault reads.
mod auxiliary;
pub(crate) mod files;
mod removal_other;
mod startup;
pub mod vault;
pub use removal_other::{RemovalOtherCredentialError, RemovalOtherCredentialSnapshot};
pub use startup::{
    wait_for_identity, wait_for_identity_observed, IdentityObservation, RecordedIdentity,
    StartupError,
};
#[cfg(any(test, feature = "fault-hooks"))]
mod test_support;
#[cfg(test)]
mod vault_tests;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use cortexkit_fed_client::{credential_pin_digest, enrollment::enrollment_account};
use fed_core::{
    identity::{
        CloudSigner, DeviceKeypair, Ed25519Public, IdentityProvider, ProviderError, PublicKey,
        SharedSecret, Signature,
    },
    rdv::AccountSigningKeyPin,
};
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::{rdv_control::RendezvousCredential, store::FedStore};

struct TokenState {
    path: Option<PathBuf>,
    token: Result<Option<String>, String>,
    /// Whose credential the start refused, because it doesn't fit the store. `None` if the start
    /// refused none, or couldn't read whose it is.
    refused_account: Option<String>,
    pin_digest: Option<String>,
    dirty: bool,
    backend: Option<Arc<vault::Backend>>,
    cloud_session: CancellationToken,
    removal_sign_in: removal_other::SignInHistory,
}

/// Why this computer is signed out of an account that it had joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedOut {
    AccountDeleted,
    /// The account no longer has this computer. It may be added again.
    DeviceRemoved,
}

/// Why the credential in the vault and the account in the store don't make a sign-in together.
/// They lie in two places, and only one of them goes back in time if an older store is put back,
/// or travels with a trust backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignInFault {
    /// There is no credential for the store's account, or the store doesn't know the account of
    /// the credential. A new sign-in is needed, and it replaces what is left of the old one.
    Lost,
    /// The credential is of the store's account, but was saved with another signing key of it.
    /// Only a person can say that the account really has a new key.
    OtherKey,
}

/// The parts of a device token that a renewal keeps and a new sign-in changes.
#[derive(PartialEq, serde::Deserialize, serde::Serialize)]
struct SignIn {
    account_id: String,
    token_id: String,
    token_version: String,
}

/// Whose credential the vault has, if that can be read.
fn token_account(state: &TokenState) -> Option<String> {
    match &state.token {
        Ok(token) => enrollment_account(token.as_deref()?).ok(),
        Err(_) => state.refused_account.clone(),
    }
}

fn same_sign_in(left: &str, right: &str) -> bool {
    let decode = crate::rdv_renew::decode_token_claims::<SignIn>;
    left == right || decode(left).is_ok_and(|left| decode(right).is_ok_and(|right| left == right))
}

/// What the record of a sign-out keeps about the sign-in that it ended.
fn sign_in_of(bearer: &str) -> Value {
    json!(crate::rdv_renew::decode_token_claims::<SignIn>(bearer).ok())
}

/// Whether `bearer` belongs to another sign-in than the one that this record of a sign-out is
/// about. A record from before it named the sign-in still tells accounts apart, and it has the
/// time of the sign-out: the account service made a later sign-in after it, and the id of a
/// device token says when.
fn is_another_sign_in(record: &Value, bearer: &str) -> bool {
    let Ok(stored) = crate::rdv_renew::decode_token_claims::<SignIn>(bearer) else {
        return false;
    };
    match serde_json::from_value::<SignIn>(record["sign_in"].clone()) {
        Ok(ended) => ended != stored,
        Err(_) => {
            let signed_out = ["removed_at_ms", "deleted_at_ms"]
                .iter()
                .find_map(|name| record[*name].as_u64());
            let signed_in = fed_core::time::ulid_time_ms(&stored.token_id);
            record["account_id"].as_str() != Some(stored.account_id.as_str())
                || signed_in
                    .zip(signed_out)
                    .is_some_and(|(signed_in, signed_out)| signed_in > signed_out)
        }
    }
}

const CREDENTIAL_BINDING_ERROR: &str =
    "device credential does not match the stored account signing pin";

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

    fn encode(token: &str, digest: Option<&str>) -> Result<Vec<u8>, String> {
        match digest {
            Some(digest) => serde_json::to_vec(&json!({"device_token":token,"pin_digest":digest}))
                .map_err(|_| "could not encode bound device credential".into()),
            // Without an account pin there is no credential to bind yet.
            None => Ok(token.as_bytes().to_vec()),
        }
    }

    fn write(backend: &vault::Backend, token: &str, digest: Option<&str>) -> Result<(), String> {
        backend.write(vault::DEVICE_TOKEN, &Self::encode(token, digest)?, false)
    }
}

pub struct SecretSource {
    keypair: Arc<DeviceKeypair>,
    store: Arc<FedStore>,
    token: Mutex<TokenState>,
    enrollment_changes: watch::Sender<()>,
    approval_account: watch::Sender<Option<String>>,
    backend: Option<Arc<vault::Backend>>,
    boot_request: Mutex<Result<crate::rdv_pending::SavedRequest, String>>,
    boot_transition_present: bool,
    boot_recovered_key_id: Mutex<Option<String>>,
    device_copy: std::sync::OnceLock<crate::replacement::DeviceCopyFacts>,
    removal_other_roster: std::sync::OnceLock<Arc<crate::roster::RosterAuthority>>,
    account_move_runtime: std::sync::OnceLock<std::sync::Weak<crate::runtime::RendezvousRuntime>>,
    account_told: watch::Sender<bool>,
    // A signed registry has confirmed sign-in; the value says whether it lists us.
    computer_link_control: watch::Sender<Option<bool>>,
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
                refused_account: None,
                pin_digest: None,
                dirty: false,
                backend: None,
                cloud_session: CancellationToken::new(),
                removal_sign_in: Default::default(),
            }),
            enrollment_changes: watch::Sender::new(()),
            approval_account: watch::Sender::new(None),
            backend: None,
            boot_request: Mutex::new(Ok(crate::rdv_pending::SavedRequest::None)),
            boot_transition_present: false,
            boot_recovered_key_id: Mutex::default(),
            device_copy: Default::default(),
            removal_other_roster: Default::default(),
            account_move_runtime: Default::default(),
            account_told: watch::Sender::new(false),
            computer_link_control: watch::Sender::new(None),
        }
    }

    pub fn keypair(&self) -> Arc<DeviceKeypair> {
        Arc::clone(&self.keypair)
    }

    /// Reconcile the newest row before handing the facts to the network clients.
    pub fn install_device_copy_facts(
        &self,
        facts: crate::replacement::DeviceCopyFacts,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.store
            .reconcile_replacement_at_start(facts.counts_since_ms.unwrap_or(0))?;
        let _ = self.device_copy.set(facts);
        Ok(())
    }

    pub(crate) fn device_copy_header(&self) -> Option<String> {
        self.device_copy.get()?.header(self.keypair.public())
    }

    pub(crate) fn device_copy(&self) -> Option<cortexkit_fed_client::device_copy::DeviceCopy> {
        cortexkit_fed_client::device_copy::DeviceCopy::from_header(&self.device_copy_header()?).ok()
    }

    pub(crate) fn account_contact_succeeded(&self) {
        self.account_told
            .send_if_modified(|told| !std::mem::replace(told, true));
    }

    /// Whether the account has let this computer in since the start.
    pub(crate) fn account_told(&self) -> watch::Receiver<bool> {
        self.account_told.subscribe()
    }

    pub(crate) fn computer_link_control(&self) -> watch::Receiver<Option<bool>> {
        self.computer_link_control.subscribe()
    }

    pub(crate) fn note_computer_link_registry(&self, own_entry_present: bool) {
        self.computer_link_control.send_if_modified(|present| {
            let next = Some(own_entry_present);
            if *present == next {
                return false;
            }
            *present = next;
            true
        });
    }

    pub(crate) fn computer_link_account(
        &self,
    ) -> Result<Option<(String, CancellationToken)>, String> {
        if crate::rdv_pending::waiting_for_approval(self, &self.keypair)? {
            return Ok(None);
        }
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.authentication_bearer_locked(&state)?
            .map(|(bearer, _)| {
                let account = enrollment_account(bearer).map_err(|_| "invalid device token")?;
                Ok((account, state.cloud_session.clone()))
            })
            .transpose()
    }

    pub(crate) fn computer_link_account_is_current(&self, account: &str) -> bool {
        // A concurrent credential write must settle before admitting another proof.
        let Ok(state) = self.token.try_lock() else {
            return false;
        };
        !state.cloud_session.is_cancelled()
            && state
                .token
                .as_ref()
                .ok()
                .and_then(Option::as_deref)
                .and_then(|token| enrollment_account(token).ok())
                .as_deref()
                == Some(account)
    }

    pub(crate) fn copy_notification(&self) -> Option<(u64, watch::Receiver<bool>)> {
        let facts = self.device_copy.get()?;
        Some((
            facts.counts_since_ms.unwrap_or(0),
            self.account_told.subscribe(),
        ))
    }

    pub(crate) fn store(&self) -> Arc<FedStore> {
        Arc::clone(&self.store)
    }

    /// Resolve the pending state used for initial daemon health.
    pub fn boot_request(&self) -> Result<crate::rdv_pending::SavedRequest, String> {
        crate::lock_poison::lock(&self.boot_request).clone()
    }

    /// Enrollment tombstones after any interrupted install has finished.
    /// Startup must replay them before binding the listener.
    pub fn boot_tombstones(&self) -> Result<Vec<fed_core::rdv::LocalTombstoneRecord>, String> {
        // An unreadable request says nothing about these removals, so they count.
        if self.boot_request()? == crate::rdv_pending::SavedRequest::Waiting {
            return Ok(Vec::new());
        }
        self.store
            .enrollment_tombstones()
            .map_err(|e| e.to_string())
    }

    pub(crate) fn boot_recovered_key_id(&self) -> Option<String> {
        self.boot_recovered_key_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn clear_boot_recovery(&self) {
        *self
            .boot_recovered_key_id
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }

    pub fn credential_path(&self) -> Option<PathBuf> {
        self.token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .path
            .clone()
    }

    pub(crate) fn has_credential_storage(&self) -> bool {
        self.backend.is_some() || self.credential_path().is_some()
    }

    /// Copy public fields before stripping the old file. A crash between the
    /// store commit and the rewrite simply repeats this idempotent import.
    pub fn initialize_credential(&self, path: &Path) -> Result<(), String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        state.path = Some(path.to_owned());
        state.refused_account = None;
        state.pin_digest = None;
        let stored = || VaultToken::decode(&fs::read(path).ok()?).ok();
        if self.restore_sign_out(&mut state, stored)? {
            return Ok(());
        }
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
                "legacy device token file '{}'; move it aside, restart Connected Devices, then run ck account login --pair",
                path.display()
            ));
            return Ok(());
        }
        let malformed = |detail: &str| {
            format!(
            "rendezvous credential '{}' has malformed structured JSON ({detail}); move '{}' aside, restart callosum, then run ck account login --pair",
            path.display(), path.display(),
        )
        };
        let document: Value =
            serde_json::from_str(&raw).map_err(|error| malformed(&error.to_string()))?;
        if !document.is_object() {
            return Err(malformed("expected a JSON object"));
        }
        if document.get("pin_digest").is_some() {
            state.token = serde_json::from_value::<VaultToken>(document)
                .map(|record| {
                    state.pin_digest = record.pin_digest;
                    Some(record.device_token)
                })
                .map_err(|_| CREDENTIAL_BINDING_ERROR.to_owned());
            state.remember_loaded_removal_sign_in();
            return Ok(());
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
        let tombstones: Vec<fed_core::rdv::LocalTombstoneRecord> = document
            .get("tombstones")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| format!("legacy tombstones: {error}"))?
            .unwrap_or_default();
        self.import_legacy_public_state(&fields, &tombstones)?;
        let Some(token) = token else {
            state.token = Err(format!("device credential '{}' has no string device_token; move it aside, restart Connected Devices, then run ck account login --pair", path.display()));
            return Ok(());
        };
        state.token = Ok(Some(token.to_owned()));
        state.remember_loaded_removal_sign_in();
        // Join notices and acknowledgements already have authoritative store
        // tables. The unused legacy lists are deliberately discarded here.
        if document.as_object().is_some_and(|object| object.len() != 1) {
            files::write_token_record(path, token, None)?;
        }
        Ok(())
    }

    fn import_legacy_public_state(
        &self,
        fields: &[(String, Value)],
        tombstones: &[fed_core::rdv::LocalTombstoneRecord],
    ) -> Result<(), String> {
        let (conflicts, former) = self
            .store
            .import_legacy_credential(fields, tombstones)
            .map_err(|error| error.to_string())?;
        self.publish_account_move(former);
        for name in conflicts {
            tracing::warn!(target: "secret-source", field = name, "credential file differs from public store state; keeping the store value");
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
            let account = self.stored_account()?;
            if *digest != credential_pin_digest(account.as_deref().unwrap_or_default(), pin) {
                return Err(CREDENTIAL_BINDING_ERROR.into());
            }
        }
        Ok(())
    }

    fn checked_token<'a>(&self, state: &'a TokenState) -> Result<Option<&'a str>, String> {
        let token = state.token.as_ref().map_err(Clone::clone)?.as_deref();
        if state.pin_digest.is_some() {
            let pin = self.read_pin()?;
            self.check_binding(state, pin.as_ref())?;
        }
        Ok(token)
    }

    /// Authentication needs the current token and public pin, not a scan of
    /// revocation history on every bearer request.
    pub fn authentication_credential(&self) -> Result<RendezvousCredential, String> {
        self.optional_authentication_credential()?
            .ok_or_else(|| "this computer is not enrolled".into())
    }

    pub(crate) fn enrollment_changes(&self) -> watch::Receiver<()> {
        self.enrollment_changes.subscribe()
    }

    pub(crate) fn approval_account_changes(&self) -> watch::Receiver<Option<String>> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let account = state
            .token
            .as_ref()
            .ok()
            .and_then(Option::as_deref)
            .and_then(|token| enrollment_account(token).ok());
        self.set_approval_account(account);
        self.approval_account.subscribe()
    }

    fn set_approval_account(&self, account: Option<String>) {
        self.approval_account.send_if_modified(|current| {
            if *current == account {
                return false;
            }
            *current = account;
            true
        });
    }

    /// Whether a device sign-in is recorded: `Ok(false)` only when this
    /// computer has never signed in. A sign-in whose secret cannot be read
    /// (a missing token after a sign-in, or a vault that does not answer)
    /// is an error, not "not signed in".
    pub fn sign_in_recorded(&self) -> Result<bool, String> {
        self.optional_authentication_credential()
            .map(|credential| credential.is_some())
    }

    /// An unreadable sign-in is not a sign-out. Keep the saved device list
    /// and the pairing windows that need it until the sign-in can be checked.
    pub fn select_startup_pairing_credential(&self) -> Result<(), cortexkit_store::StoreError> {
        if let Ok(available) = self.sign_in_recorded() {
            self.store
                .qr_select_vault_credential(available, fed_core::time::now_ms())?;
        }
        Ok(())
    }

    /// Why nothing can use what is saved of this computer's sign-in. `None` if the sign-in is
    /// whole, if there is none and never was, or if it can't be told. The vault has answered by
    /// the time that this source exists, so a missing credential is really missing.
    pub(crate) fn sign_in_fault(&self) -> Result<Option<SignInFault>, String> {
        self.sign_in_fault_locked(&self.token.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn sign_in_fault_locked(&self, state: &TokenState) -> Result<Option<SignInFault>, String> {
        if state.cloud_session.is_cancelled() {
            return Ok(None);
        }
        let (stored, pin) = (self.stored_account()?, self.read_pin()?);
        let nothing_stored = stored.is_none() && pin.is_none();
        match &state.token {
            Ok(None) => return Ok((!nothing_stored).then_some(SignInFault::Lost)),
            Ok(Some(_)) if pin.is_some() => match self.check_binding(state, pin.as_ref()) {
                Ok(()) => return Ok(None),
                Err(error) if error == CREDENTIAL_BINDING_ERROR => {}
                Err(error) => return Err(error),
            },
            Err(error) if error != CREDENTIAL_BINDING_ERROR => return Ok(None),
            _ if nothing_stored => return Ok(Some(SignInFault::Lost)),
            _ => {}
        }
        let (Some(account), Some(stored)) = (token_account(state), stored) else {
            return Ok(None);
        };
        // Without the key, nothing is left that a new sign-in could contradict.
        Ok(Some(if account == stored && pin.is_some() {
            SignInFault::OtherKey
        } else {
            SignInFault::Lost
        }))
    }

    /// The account and its signing key that a sign-in to that account is compared with, although
    /// this computer isn't signed in: those of a sign-in that can't be used any more, or of the
    /// account that this computer was removed from.
    pub(crate) fn kept_account_key(
        &self,
    ) -> Result<Option<(String, AccountSigningKeyPin)>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if self.sign_in_fault_locked(&state)?.is_some() {
            return Ok(self.stored_account()?.zip(self.read_pin()?));
        }
        self.signed_out_key()
    }

    /// Forget the key that [`Self::kept_account_key`] gave, if it still is this one. The person
    /// has confirmed that the account has a new one.
    pub(crate) fn give_up_kept_key(
        &self,
        account: &str,
        pin: &AccountSigningKeyPin,
    ) -> Result<bool, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let forgotten = if self.sign_in_fault_locked(&state)?.is_some() {
            self.store.forget_unused_account_key(account, pin)
        } else {
            self.store.forget_removed_account_key(account, pin)
        }
        .map_err(|error| error.to_string())?;
        if forgotten {
            // What was wrong with the sign-in is another thing now, and health says it.
            self.enrollment_changes.send_replace(());
        }
        Ok(forgotten)
    }

    pub(crate) fn optional_authentication_credential(
        &self,
    ) -> Result<Option<RendezvousCredential>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        Ok(self
            .authentication_bearer_locked(&state)?
            .map(|(device_token, account_signing_key)| RendezvousCredential {
                device_token: device_token.to_owned(),
                account_signing_key,
                tombstones: Vec::new(),
                device_joined: Vec::new(),
                acked_device_fingerprints: Vec::new(),
            }))
    }

    fn authentication_bearer_locked<'a>(
        &self,
        state: &'a TokenState,
    ) -> Result<Option<(&'a str, AccountSigningKeyPin)>, String> {
        #[cfg(test)]
        if let Some(path) = &state.path {
            files::record_credential_load_thread(path);
        }
        if state.cloud_session.is_cancelled() {
            return Ok(None);
        }
        let Some(device_token) = state.token.as_ref().map_err(Clone::clone)?.as_deref() else {
            // A sign-in leaves public account metadata even if its secret is
            // later lost. That computer needs repair, not a first enrollment.
            if self.read_pin()?.is_some() || self.stored_account()?.is_some() {
                return Err("device token is missing; run ck account login --pair".into());
            }
            return Ok(None);
        };
        let pin = self.read_pin()?;
        self.check_binding(state, pin.as_ref())?;
        let account_signing_key =
            pin.ok_or("account signing pin is missing; run ck account login --pair")?;
        Ok(Some((device_token, account_signing_key)))
    }

    /// One writer updates memory first, then persists the exact current token.
    /// The expected token also protects an in-flight renewal from a local login.
    pub fn renew_token(&self, expected: &str, renewed: String) -> Result<bool, String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if self.checked_token(&state)? != Some(expected) {
            return Ok(false);
        }
        if state.pin_digest.is_none() {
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
            let token = self.checked_token(state)?.ok_or("no device token")?;
            Self::write_token_record(
                state,
                state.path.as_deref(),
                token,
                state.pin_digest.as_deref(),
            )?;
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
        let account = enrollment_account(&token).ok();
        let identity = removal_other::sign_in(&token);
        if account.is_some() && self.deleted_account_id()? == account {
            return Err("the account was deleted".into());
        }
        let digest = credential_pin_digest(account.as_deref().unwrap_or_default(), &pin);
        // Write the bound bearer first. If the pin commit is interrupted, even
        // a sign-in over a legacy unbound record reopens with a digest mismatch.
        let written =
            Self::write_token_record(&state, state.path.as_deref(), &token, Some(&digest))
                .and_then(|()| {
                    self.store
                        .set_sign_in_fields_with_removal_identity(
                            &[
                                ("account_signing_key", json!(pin)),
                                ("account_id", json!(account)),
                            ],
                            identity.as_ref(),
                        )
                        .map_err(|e| e.to_string())
                });
        // Do not serve an unacknowledged bearer or retry a superseded renewal.
        state.dirty = false;
        state.pin_digest = Some(digest);
        // After a failure nobody knows which of the two writes took place.
        state.refused_account = None;
        let former = match written {
            Ok(former) => former,
            Err(error) => {
                state.token = Err(CREDENTIAL_BINDING_ERROR.into());
                self.set_approval_account(None);
                self.enrollment_changes.send_replace(());
                return Err(error);
            }
        };
        let previous = state
            .token
            .as_ref()
            .ok()
            .and_then(Option::as_deref)
            .and_then(|token| enrollment_account(token).ok());
        if previous != account || state.cloud_session.is_cancelled() {
            state.cloud_session.cancel();
            state.cloud_session = CancellationToken::new();
            self.computer_link_control.send_replace(None);
        }
        if state
            .removal_sign_in
            .published(account.as_deref(), identity)
        {
            self.invalidate_removal_other_snapshots();
        }
        state.token = Ok(Some(token));
        let has_account = account.is_some();
        self.set_approval_account(account);
        self.enrollment_changes.send_replace(());
        let selected = if state.backend.is_some() {
            self.store
                .qr_select_vault_credential(has_account, crate::qr_pairing::now_ms())
                .map_err(|error| error.to_string())
        } else {
            Ok(())
        };
        drop(state);
        self.publish_account_move(former);
        selected
    }

    fn write_token_record(
        state: &TokenState,
        path: Option<&Path>,
        token: &str,
        digest: Option<&str>,
    ) -> Result<(), String> {
        if let Some(backend) = &state.backend {
            VaultToken::write(backend, token, digest)
        } else {
            files::write_token_record(path.ok_or("rendezvous is not configured")?, token, digest)
        }
    }

    pub fn account_id(&self) -> Result<Option<String>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.checked_token(&state)?
            .filter(|token| !token.trim().is_empty())
            .map(crate::rdv_control::decode_device_token_account_id)
            .transpose()
    }

    /// The account this computer was signed out of, until its next join.
    pub fn deleted_account_id(&self) -> Result<Option<String>, String> {
        let record = self
            .store
            .enrollment_field("deleted_account")
            .map_err(|error| error.to_string())?;
        record
            .map(|value| {
                value["account_id"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "invalid deleted account record".into())
            })
            .transpose()
    }

    pub(crate) fn relay_account_lifetime(
        &self,
        account: &str,
    ) -> Result<Option<CancellationToken>, String> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let Some(token) = self.checked_token(&state)? else {
            return Ok(None);
        };
        let current =
            enrollment_account(token).map_err(|error| format!("invalid device token {error}"))?;
        Ok((current == account).then(|| state.cloud_session.clone()))
    }

    pub(crate) fn sign_out_deleted_account(&self, account: &str) -> bool {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.sign_out_deleted_account_locked(&mut state, account)
    }

    fn sign_out_deleted_account_locked(&self, state: &mut TokenState, account: &str) -> bool {
        let current = state
            .token
            .as_ref()
            .ok()
            .and_then(Option::as_deref)
            .and_then(|token| enrollment_account(token).ok());
        // A close can arrive on an old pipe after a new account joined.
        if current.as_deref() != Some(account) {
            return false;
        }
        let ended = state.token.as_ref().ok().and_then(Option::as_deref);
        let ended = ended.map_or(Value::Null, sign_in_of);
        self.fence_cloud_session(state);
        // The record comes first, as for a removed computer: a credential that is gone without
        // one looks lost. If the record can't be written, the credential stays. After the next
        // start the service says once more that the account is gone.
        match self.store.record_sign_out_of_deleted_account(
            account,
            &ended,
            crate::qr_pairing::now_ms(),
        ) {
            Ok(()) => self.remove_signed_out_bearer(state),
            Err(error) => {
                tracing::error!(target: "secret-source", %error, "could not record deleted account; keeping its credential until the next check");
            }
        }
        true
    }

    /// Sign this computer out of an account that no longer has it. Its keys,
    /// paired devices and their access stay. `bearer` is the credential that
    /// the service was asked about; one installed since then is left alone,
    /// also when it belongs to the same account.
    pub(crate) fn sign_out_removed_computer(
        &self,
        bearer: &str,
        replaced_by: Option<&cortexkit_fed_client::renewal::ReplacedBy>,
    ) -> bool {
        let replacement = replaced_by.map(|replaced| crate::store::NewReplacement {
            own_x25519_hex: self.keypair.public().to_hex(),
            by: replaced.name.clone(),
            at_ms: replaced.at_ms,
            same_key: false,
            own_counts_since_ms: self.copy_notification().map(|(counts, _)| counts),
        });
        self.sign_out_replaced_bearer(bearer, replacement.as_ref())
            .unwrap_or(true)
    }

    /// Call it right before this computer asks the service for its own removal.
    pub(crate) fn note_own_removal(
        &self,
        account: &str,
        bearer: &str,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.store.note_own_removal(account, &sign_in_of(bearer))
    }

    fn same_key_replacement(
        &self,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> crate::store::NewReplacement {
        crate::store::NewReplacement {
            own_x25519_hex: self.keypair.public().to_hex(),
            by: None,
            at_ms: by.at_ms,
            same_key: true,
            own_counts_since_ms: self.copy_notification().map(|(counts, _)| counts),
        }
    }

    pub(crate) fn sign_out_replaced_copy(
        &self,
        bearer: &str,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> Result<bool, cortexkit_store::StoreError> {
        self.sign_out_replaced_bearer(bearer, Some(&self.same_key_replacement(by)))
    }

    fn sign_out_replaced_bearer(
        &self,
        bearer: &str,
        replacement: Option<&crate::store::NewReplacement>,
    ) -> Result<bool, cortexkit_store::StoreError> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let current = state.token.as_ref().ok().and_then(Option::as_deref);
        if !current.is_some_and(|current| same_sign_in(current, bearer)) {
            return Ok(false);
        }
        let Ok(account) = enrollment_account(bearer) else {
            return Ok(false);
        };
        self.record_removal(&mut state, bearer, &account, replacement)?;
        Ok(true)
    }

    fn record_removal(
        &self,
        state: &mut TokenState,
        bearer: &str,
        account: &str,
        replacement: Option<&crate::store::NewReplacement>,
    ) -> Result<(), cortexkit_store::StoreError> {
        self.fence_cloud_session(state);
        // The record comes first: a credential that is gone without one looks
        // lost, and then neither a join nor health could tell what to do.
        // Without it the bearer stays, and the next check finds the same again.
        // A replacement row is written in that same transaction or not at all.
        match self.store.record_sign_out_of_removed_computer(
            account,
            &sign_in_of(bearer),
            crate::qr_pairing::now_ms(),
            replacement,
        ) {
            Ok(learned_replacement) => {
                self.remove_signed_out_bearer(state);
                if replacement.is_some_and(|row| row.same_key) {
                    if learned_replacement {
                        tracing::info!(target: "secret-source", "this computer's data was copied to another computer, and it signed out locally");
                    }
                } else if learned_replacement {
                    let name = replacement.and_then(|r| r.by.as_deref()).unwrap_or("");
                    // `name` is a local-only field that problem reports never print.
                    tracing::info!(target: "secret-source", name = %name, "this computer was replaced by another computer and signed out");
                } else {
                    tracing::info!(target: "secret-source", "This computer was removed from your account and signed out. To add it again, run ck account login --pair.");
                }
            }
            Err(error) => {
                tracing::error!(target: "secret-source", %error, "could not record why this computer is signed out; keeping its credential until the next check");
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn sign_in_refused_as_copy(
        &self,
        by: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> Result<(), cortexkit_store::StoreError> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let current = state.token.as_ref().ok().and_then(Option::as_ref).cloned();
        let replacement = self.same_key_replacement(by);
        if let Some((bearer, account)) = current.and_then(|bearer| {
            enrollment_account(&bearer)
                .ok()
                .map(|account| (bearer, account))
        }) {
            self.record_removal(&mut state, &bearer, &account, Some(&replacement))
        } else {
            self.store.record_replacement(&replacement)?;
            Ok(())
        }
    }

    /// Finish a sign-out that a crash interrupted before it removed the bearer.
    ///
    /// If the store was put back from an older copy, its record can be about an earlier sign-in
    /// than the stored credential's. That sign-in isn't ended by it, so the record goes.
    fn restore_sign_out(
        &self,
        state: &mut TokenState,
        stored: impl FnOnce() -> Option<VaultToken>,
    ) -> Result<bool, String> {
        let Some((_, record)) = self.signed_out_record()? else {
            return Ok(false);
        };
        if let Some(stored) = stored().filter(|it| is_another_sign_in(&record, &it.device_token)) {
            self.repeat_sign_in(&record, &stored)?;
            return Ok(false);
        }
        self.fence_cloud_session(state);
        self.remove_signed_out_bearer(state);
        Ok(true)
    }

    /// Save again what the store forgot about the sign-in of the stored credential. The account's
    /// key comes from the record of the earlier sign-out, and only if the credential was bound to
    /// that very key. Without a key the credential stays, but the person has to sign in again.
    fn repeat_sign_in(&self, record: &Value, stored: &VaultToken) -> Result<(), String> {
        let account = enrollment_account(&stored.device_token).ok();
        let pin =
            serde_json::from_value::<AccountSigningKeyPin>(record["account_signing_key"].clone())
                .ok()
                .filter(|pin| {
                    let digest = credential_pin_digest(account.as_deref().unwrap_or_default(), pin);
                    stored.pin_digest.as_ref() == Some(&digest)
                });
        let fields = pin.map(|pin| {
            vec![
                ("account_signing_key", json!(pin)),
                ("account_id", json!(account)),
            ]
        });
        tracing::warn!(target: "secret-source", key_known = fields.is_some(),
            "the store says that an earlier sign-in ended, probably because an older copy of it was put back; keeping the newer sign-in");
        let former = self
            .store
            .set_sign_in_fields_with_removal_identity(
                &fields.unwrap_or_default(),
                removal_other::sign_in(&stored.device_token).as_ref(),
            )
            .map_err(|error| error.to_string())?;
        self.publish_account_move(former);
        Ok(())
    }

    fn sign_out_record(&self, name: &str) -> Result<Option<Value>, String> {
        self.store
            .enrollment_field(name)
            .map_err(|error| error.to_string())
    }

    /// Why this computer is signed out, until its next sign-in. `None` also
    /// means that it never joined an account.
    pub(crate) fn signed_out(&self) -> Result<Option<SignedOut>, String> {
        Ok(self.signed_out_record()?.map(|(reason, _)| reason))
    }

    fn signed_out_record(&self) -> Result<Option<(SignedOut, Value)>, String> {
        for (name, reason) in [
            (crate::store::DELETED_ACCOUNT, SignedOut::AccountDeleted),
            (crate::store::REMOVED_FROM_ACCOUNT, SignedOut::DeviceRemoved),
        ] {
            if let Some(record) = self.sign_out_record(name)? {
                return Ok(Some((reason, record)));
            }
        }
        Ok(None)
    }

    /// The account this computer is signed out of but may join again, with the
    /// signing key it had there. A join of that account must present this key.
    pub(crate) fn signed_out_key(&self) -> Result<Option<(String, AccountSigningKeyPin)>, String> {
        #[derive(serde::Deserialize)]
        struct Record {
            account_id: String,
            account_signing_key: Option<AccountSigningKeyPin>,
        }
        let Some(record) = self.sign_out_record(crate::store::REMOVED_FROM_ACCOUNT)? else {
            return Ok(None);
        };
        let record: Record = serde_json::from_value(record)
            .map_err(|error| format!("invalid record of the removed computer: {error}"))?;
        Ok(record
            .account_signing_key
            .map(|pin| (record.account_id, pin)))
    }

    fn fence_cloud_session(&self, state: &mut TokenState) {
        state.cloud_session.cancel();
        state.removal_sign_in.fence();
        self.invalidate_removal_other_snapshots();
        state.token = Ok(None);
        state.refused_account = None;
        state.pin_digest = None;
        state.dirty = false;
        self.set_approval_account(None);
        self.computer_link_control.send_replace(None);
        self.enrollment_changes.send_replace(());
    }

    pub(crate) fn track_removal_other_snapshots(
        &self,
        roster: &Arc<crate::roster::RosterAuthority>,
    ) {
        self.removal_other_roster.get_or_init(|| Arc::clone(roster));
    }

    pub(crate) fn track_account_moves(&self, runtime: &Arc<crate::runtime::RendezvousRuntime>) {
        self.account_move_runtime
            .get_or_init(|| Arc::downgrade(runtime));
    }

    fn publish_account_move(&self, former: Option<fed_store::store::FormerDevices>) {
        if let Some(former) = former {
            if let Some(runtime) = self
                .account_move_runtime
                .get()
                .and_then(std::sync::Weak::upgrade)
            {
                runtime.publish_standing(&former.standing);
            }
        }
    }

    fn invalidate_removal_other_snapshots(&self) {
        if let Some(roster) = self.removal_other_roster.get() {
            roster.removal_other_sign_in_changed();
        }
    }

    fn remove_signed_out_bearer(&self, state: &TokenState) {
        if self.backend.is_some() || state.path.is_some() {
            let path = state.path.as_deref().unwrap_or_else(|| Path::new(""));
            if let Err(error) = self.delete_secret(vault::DEVICE_TOKEN, path) {
                tracing::error!(target: "secret-source", %error, "could not remove the device credential of the account this computer is signed out of");
            }
        }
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

pub(crate) fn client_store_error(message: String) -> cortexkit_fed_client::StoreError {
    cortexkit_fed_client::StoreError::Backend(message.into())
}

impl cortexkit_fed_client::CredentialStore for SecretSource {
    fn account_contact_succeeded(&self) {
        SecretSource::account_contact_succeeded(self);
    }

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
        // What the store has counts also without a credential, or with one that was refused. A
        // sign-in to that account must present the saved key, however this computer lost the
        // former sign-in, and a sign-in that a crash interrupted is compared with it, too.
        let pin = self.read_pin().map_err(client_store_error)?;
        let stored = self.stored_account().map_err(client_store_error)?;
        if state.pin_digest.is_some() || (stored.is_some() && pin.is_some()) {
            return Ok(stored.zip(pin));
        }
        let Ok(Some(token)) = &state.token else {
            return self.signed_out_key().map_err(client_store_error);
        };
        Ok(enrollment_account(token).ok().zip(pin))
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
    fn record_same_key_replacement(
        &self,
        replacement: cortexkit_fed_client::device_copy::SameKeyReplacement,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        self.sign_in_refused_as_copy(replacement)
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn read_pending(&self) -> Result<Option<Vec<u8>>, cortexkit_fed_client::StoreError> {
        self.read_secret(
            vault::PENDING,
            &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
        )
        .map_err(client_store_error)
    }

    fn write_pending(&self, bytes: &[u8]) -> Result<(), cortexkit_fed_client::StoreError> {
        let result = self
            .write_secret(
                vault::PENDING,
                &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
                bytes,
            )
            .map_err(client_store_error);
        self.enrollment_changes.send_replace(());
        result
    }

    fn delete_pending(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        let result = self
            .delete_secret(
                vault::PENDING,
                &crate::rdv_pending::pending_path(&self.credential_path().unwrap_or_default()),
            )
            .map_err(client_store_error);
        self.enrollment_changes.send_replace(());
        result
    }

    fn read_transition(&self) -> Result<Option<Vec<u8>>, cortexkit_fed_client::StoreError> {
        self.read_secret(vault::TRANSITION, &self.transition_path())
            .map_err(client_store_error)
    }

    fn write_transition(&self, bytes: &[u8]) -> Result<(), cortexkit_fed_client::StoreError> {
        self.write_secret(vault::TRANSITION, &self.transition_path(), bytes)
            .map_err(client_store_error)
    }

    fn delete_transition(&self) -> Result<(), cortexkit_fed_client::StoreError> {
        self.delete_secret(vault::TRANSITION, &self.transition_path())
            .map_err(client_store_error)
    }

    fn mark_enrollment_submission(
        &self,
        public_hex: &str,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        self.store
            .mark_enrollment_submission(public_hex)
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn mark_challenged_enrollment_submission(
        &self,
        public_hex: &str,
        challenge_id: &str,
    ) -> Result<bool, cortexkit_fed_client::StoreError> {
        self.store
            .mark_challenged_enrollment_submission(public_hex, challenge_id)
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn clear_enrollment_submission(
        &self,
        public_hex: &str,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        self.store
            .clear_enrollment_submission(public_hex)
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn uncertain_enrollment_keys(&self) -> Result<Vec<String>, cortexkit_fed_client::StoreError> {
        self.store
            .uncertain_enrollment_keys()
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn write_pair_join_result(
        &self,
        result: &cortexkit_fed_client::enrollment::PairJoinResult,
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        // Pair-join adoption can crash before clearing the attempt. A finished join must
        // release it in the same commit, so it cannot block later enrollments.
        self.store
            .set_enrollment_fields(&[
                (crate::pair_join::RESULT_FIELD, json!(result)),
                (crate::pair_join::ATTEMPT_FIELD, serde_json::Value::Null),
            ])
            .map_err(|error| client_store_error(error.to_string()))
    }

    fn read_pair_join_result(
        &self,
    ) -> Result<
        Option<cortexkit_fed_client::enrollment::PairJoinResult>,
        cortexkit_fed_client::StoreError,
    > {
        match self
            .store
            .enrollment_field(crate::pair_join::RESULT_FIELD)
            .map_err(|error| client_store_error(error.to_string()))?
        {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => serde_json::from_value(value)
                .map(Some)
                .map_err(|error| client_store_error(error.to_string())),
        }
    }
}

impl SecretSource {
    /// The file beside the token file, for a source that keeps its secrets in
    /// files. When the vault backs this source there is no token file path,
    /// and `read_secret` and its siblings ignore the path they are given. So
    /// like the pending record, this must not refuse for a missing path, or
    /// every enrollment on such a computer fails.
    fn transition_path(&self) -> PathBuf {
        enrollment_transition_path(&self.credential_path().unwrap_or_default())
    }
}

pub fn enrollment_transition_path(credential_path: &Path) -> PathBuf {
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
            .map_err(client_store_error)
    }

    fn discard_staged(&self, public_hex: &str) -> Result<(), cortexkit_fed_client::StoreError> {
        self.secrets
            .discard_push_key(&self.device_key_path, public_hex)
            .map_err(client_store_error)
    }

    fn prune_abandoned(
        &self,
        uncertain: &[String],
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        let active = self.active()?;
        let previous = self
            .secrets
            .store
            .previous_enrollment_seal()
            .map_err(|error| client_store_error(error.to_string()))?;
        // Older installations kept a previous key without recording which one.
        // Keep that set intact until an install can safely classify it.
        if active.is_some() && previous.is_none() {
            return Ok(());
        }
        let mut keep = uncertain.to_vec();
        keep.extend(active.map(|public| public.to_hex()));
        keep.extend(previous.flatten());
        self.secrets
            .prune_push_keys(&self.device_key_path, &keep)
            .map_err(client_store_error)
    }

    fn prune(
        &self,
        public_hex: &str,
        previous_hex: Option<&str>,
        uncertain: &[String],
    ) -> Result<(), cortexkit_fed_client::StoreError> {
        let mut keep = uncertain.to_vec();
        keep.push(public_hex.to_owned());
        keep.extend(previous_hex.map(str::to_owned));
        self.secrets
            .prune_push_keys(&self.device_key_path, &keep)
            .map_err(client_store_error)?;
        self.secrets
            .store
            .record_previous_enrollment_seal(previous_hex)
            .map_err(|error| client_store_error(error.to_string()))
    }
}
