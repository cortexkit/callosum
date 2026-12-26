//! Load this computer's identity and sign-in from the vault, or create the
//! identity on a first start.
use super::vault::{Backend, Vault, VaultError, DEVICE_TOKEN, IDENTITY, PENDING, TRANSITION};
use super::*;

#[derive(Debug)]
pub enum StartupError {
    Unavailable,
    TooOld,
    Invalid(String),
}
impl StartupError {
    fn from_message(message: String) -> Self {
        if message == VaultError::Unavailable.to_string() {
            Self::Unavailable
        } else {
            Self::Invalid(message)
        }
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
        Self::load_backend(store, Arc::new(Backend::new(vault))).map_err(StartupError::from_message)
    }

    fn load_backend(store: Arc<FedStore>, backend: Arc<Backend>) -> Result<Self, String> {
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
                return Err("this computer's identity is missing from the vault, and other devices know this computer by it; restore the Credential Vault data that holds it before starting callosum".into());
            }
            None => create_identity(&backend)?,
        };
        if recorded_companion
            .as_ref()
            .is_some_and(|recorded| Some(recorded) != keypair.cloud_signing_public_hex().as_ref())
        {
            return Err("identity Ed25519 companion key differs from the recorded companion; restore the original companion before starting callosum".into());
        }
        if recorded_identity.is_some_and(|recorded| recorded != keypair.public().to_hex()) {
            return Err(
                "identity differs from recorded public identity; restore the original identity"
                    .into(),
            );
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
                if let Err(error) = source.checked_token(&state) {
                    state.refused_account = token_account(&state);
                    state.token = Err(error);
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
/// until this returns. Only transport outages retry; a missing or different
/// identity stops the start.
pub async fn wait_for_identity(
    key: PathBuf,
    store: Arc<FedStore>,
    vault: Arc<dyn Vault>,
    health: Arc<crate::runtime::HealthState>,
) -> Result<Arc<SecretSource>, String> {
    health.set_identity_waiting();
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
            Err(StartupError::Invalid(error)) => return Err(error),
        };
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
