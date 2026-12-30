//! Load this computer's identity and sign-in from the vault, or create the
//! identity on a first start.
use super::vault::{Backend, Vault, VaultError, DEVICE_TOKEN, IDENTITY, PENDING, TRANSITION};
use super::*;

/// How long a start waits before it looks again whether this computer's identity is back.
const IDENTITY_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug)]
pub enum StartupError {
    Unavailable,
    TooOld,
    /// Other devices know this computer by an identity that the vault doesn't have. A new one
    /// would be a stranger to them, so none is created.
    IdentityMissing,
    /// The vault has an identity, but not the one that other devices know this computer by.
    OtherIdentity,
    Invalid(String),
}
impl From<String> for StartupError {
    fn from(message: String) -> Self {
        if message == VaultError::Unavailable.to_string() {
            Self::Unavailable
        } else {
            Self::Invalid(message)
        }
    }
}
impl From<&str> for StartupError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}
impl SecretSource {
    pub fn load_vault(store: Arc<FedStore>, vault: Arc<dyn Vault>) -> Result<Self, StartupError> {
        // A missing get alone does not prove module ownership. List must succeed
        // before a first start creates its identity.
        vault.list().map_err(|error| match error {
            VaultError::TooOld => StartupError::TooOld,
            _ => StartupError::Unavailable,
        })?;
        Self::load_backend(store, Arc::new(Backend::new(vault)))
    }

    fn load_backend(store: Arc<FedStore>, backend: Arc<Backend>) -> Result<Self, StartupError> {
        let recorded_identity = store
            .recorded_public_identity()
            .map_err(|e| e.to_string())?;
        let recorded_companion = store
            .recorded_public_companion()
            .map_err(|e| e.to_string())?;
        let stored = backend
            .read(IDENTITY)?
            .as_deref()
            .map(DeviceKeypair::from_secret_bytes)
            .transpose()
            .map_err(|_| "invalid identity vault payload")?;
        let keypair = match stored {
            Some(stored) => stored,
            None if recorded_identity.is_some() || recorded_companion.is_some() => {
                return Err(StartupError::IdentityMissing);
            }
            None => create_identity(&backend)?,
        };
        if recorded_companion
            .as_ref()
            .is_some_and(|recorded| Some(recorded) != keypair.cloud_signing_public_hex().as_ref())
        {
            return Err(StartupError::OtherIdentity);
        }
        if recorded_identity.is_some_and(|recorded| recorded != keypair.public().to_hex()) {
            return Err(StartupError::OtherIdentity);
        }

        let mut source = Self::from_keypair(Arc::new(keypair), store);
        source.backend = Some(backend.clone());
        let current = backend.read(DEVICE_TOKEN)?;
        let decode = || current.as_deref().map(VaultToken::decode).transpose();
        source.boot_request = Mutex::new(Ok(crate::rdv_pending::check_saved(
            backend.read(PENDING)?,
            Path::new(""),
            &source.keypair,
        )));
        source.boot_transition_present = backend.read(TRANSITION)?.is_some();
        {
            let mut state = source.token.lock().unwrap_or_else(|p| p.into_inner());
            state.backend = Some(backend.clone());
            // First, because it can save the key again that the credential is checked against.
            if !source.restore_sign_out(&mut state, || decode().ok().flatten())? {
                state.token = decode().map(|record| {
                    record.map(|record| {
                        state.pin_digest = record.pin_digest;
                        record.device_token
                    })
                });
                match source.checked_token(&state).map(|_| ()) {
                    Ok(()) => state.remember_loaded_removal_sign_in(),
                    Err(error) if error == CREDENTIAL_BINDING_ERROR => {
                        state.refused_account = token_account(&state);
                        state.token = Err(error);
                    }
                    // Each use of the sign-in looks at the store again. Paired devices don't
                    // need the account, so the start doesn't wait for a record that may stay
                    // unreadable.
                    Err(error) if state.token.is_ok() => {
                        tracing::warn!(target: "secret-source", %error, "could not check which account the saved sign-in belongs to; the account connection waits until that can be read");
                    }
                    _ => {}
                }
            }
        }
        source
            .store
            .record_public_key(
                source.keypair.public(),
                source.keypair.cloud_signing_public_hex(),
            )
            .map_err(|e| e.to_string())?;
        Ok(source)
    }
}

/// The vault must return the new identity before anything uses it: a computer
/// that served with a key the vault lost would be a stranger to its devices
/// after the next start.
fn create_identity(backend: &Backend) -> Result<DeviceKeypair, String> {
    let keypair =
        DeviceKeypair::generate().map_err(|_| "could not generate first-start identity")?;
    let bytes = keypair
        .secret_bytes()
        .map_err(|_| "could not encode identity")?;
    backend.write(IDENTITY, &bytes, true)?;
    let verified = backend
        .read(IDENTITY)?
        .ok_or("the new identity disappeared from the vault")?;
    if verified != *bytes {
        return Err("the vault returned a different identity than the one just created".into());
    }
    Ok(keypair)
}

/// Registration and health are live, but no federation runtime is constructed
/// until this returns. While the vault doesn't answer, or doesn't have this
/// computer's own identity, it creates nothing and looks again: somebody can have
/// put another vault in the place of the right one, and the start goes on once that
/// is back. Anything else that is wrong ends the start.
pub async fn wait_for_identity(
    key: PathBuf,
    store: Arc<FedStore>,
    vault: Arc<dyn Vault>,
    health: Arc<crate::runtime::HealthState>,
) -> Result<Arc<SecretSource>, String> {
    health.set_identity_waiting();
    // Which of the two the log has already said, because the check repeats for as long as it takes.
    let mut told_missing = None;
    loop {
        let (attempt_store, attempt_vault) = (store.clone(), vault.clone());
        let result = crate::blocking::run_blocking("vault identity startup", move || {
            SecretSource::load_vault(attempt_store, attempt_vault)
        })
        .await
        .map_err(|_| "identity startup worker failed")?;
        let source = match result {
            Ok(source) => source,
            Err(StartupError::Unavailable) => {
                health.set_identity_unavailable();
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            Err(StartupError::TooOld) => {
                tracing::warn!(target: "secret-source", "Credential Vault does not support module secrets; Connected Devices waits until the vault is upgraded");
                health.set_vault_upgrade_required();
                // The module connection keeps serving health until restart.
                return std::future::pending().await;
            }
            Err(error @ (StartupError::IdentityMissing | StartupError::OtherIdentity)) => {
                let missing = matches!(error, StartupError::IdentityMissing);
                if missing {
                    health.set_identity_missing();
                } else {
                    health.set_identity_of_another_computer();
                }
                if told_missing != Some(missing) {
                    told_missing = Some(missing);
                    if missing {
                        tracing::error!(target: "secret-source", "this computer's identity isn't in the Credential Vault, and other devices know this computer by it; waiting until the vault's data is back");
                    } else {
                        tracing::error!(target: "secret-source", "the Credential Vault holds another identity than the one that other devices know this computer by; waiting until this computer's own vault data is back");
                    }
                }
                tokio::time::sleep(IDENTITY_RETRY).await;
                continue;
            }
            Err(StartupError::Invalid(error)) => return Err(error),
        };
        if told_missing.is_some() {
            tracing::info!(target: "secret-source", "this computer's identity is in the Credential Vault again; going on with the start");
        }
        let source = Arc::new(source);
        if source.boot_transition_present {
            recover_boot_install(&source, &key, &health).await?;
            // Replaying the saved credential-transition journal may have
            // removed this pending enrollment, so read it again. A boot with
            // no journal skips this: its first read already saw the final state.
            loop {
                let pending_source = Arc::clone(&source);
                let pending =
                    crate::blocking::run_blocking("recovered pending enrollment", move || {
                        crate::rdv_pending::saved_request(&pending_source, &pending_source.keypair)
                    })
                    .await
                    .map_err(|error| error.to_string())?;
                if pending
                    .as_ref()
                    .is_err_and(|error| *error == VaultError::Unavailable.to_string())
                {
                    health.set_identity_unavailable();
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                *crate::lock_poison::lock(&source.boot_request) = pending;
                break;
            }
        }
        health.clear_identity_error();
        return Ok(source);
    }
}

async fn recover_boot_install(
    source: &Arc<SecretSource>,
    key: &Path,
    health: &crate::runtime::HealthState,
) -> Result<(), String> {
    use cortexkit_fed_client::enrollment::EnrollmentError;

    let client = crate::cli::enrollment::client(source.clone(), key);
    let mut retrying = false;
    loop {
        match client.recover_key_id().await {
            Ok(key_id) => {
                // A lost delete reply can leave no journal on the retry even
                // though its credential and key were installed successfully.
                let key_id = if key_id.is_none() && retrying {
                    let source = source.clone();
                    crate::blocking::run_blocking("recovered enrollment pin", move || {
                        source
                            .authentication_credential()
                            .map(|value| value.account_signing_key.key_id)
                    })
                    .await
                    .map_err(|error| error.to_string())??
                    .into()
                } else {
                    key_id
                };
                *source
                    .boot_recovered_key_id
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = key_id;
                return Ok(());
            }
            Err(EnrollmentError::Store(error))
                if error.to_string() == VaultError::Unavailable.to_string() =>
            {
                health.set_identity_unavailable();
                retrying = true;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}
