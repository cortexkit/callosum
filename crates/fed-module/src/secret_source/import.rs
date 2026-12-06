//! Import removes a legacy file only after an attested vault read proves it safe.
use super::vault::{
    Backend, Vault, VaultError, DEVICE_TOKEN, IDENTITY, PENDING, PUSH_CURRENT, TRANSITION,
};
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
    pub fn load_vault(
        key_path: &Path,
        token_path: Option<&Path>,
        store: Arc<FedStore>,
        vault: Arc<dyn Vault>,
    ) -> Result<Self, StartupError> {
        // A missing get alone does not prove module ownership. List must succeed
        // before any create, including fresh-install identity provisioning.
        vault.list().map_err(|error| match error {
            VaultError::TooOld => StartupError::TooOld,
            _ => StartupError::Unavailable,
        })?;
        Self::import_vault(key_path, token_path, store, vault).map_err(StartupError::from_message)
    }

    fn import_vault(
        key_path: &Path,
        token_path: Option<&Path>,
        store: Arc<FedStore>,
        vault: Arc<dyn Vault>,
    ) -> Result<Self, String> {
        let backend = Arc::new(Backend::new(vault));
        let recorded_companion = store
            .recorded_public_companion()
            .map_err(|e| e.to_string())?;
        let existing = backend.read(IDENTITY)?;
        let stored = existing
            .as_deref()
            .map(DeviceKeypair::from_secret_bytes)
            .transpose()
            .map_err(|_| "invalid identity vault payload")?;
        let identity_copies = import_copies(key_path)?;
        let mut keypair = if let Some(import_path) = identity_copies.first() {
            let mut imported = DeviceKeypair::load(import_path)
                .map_err(|_| "could not read legacy identity import file")?;
            if !imported.has_cloud_signing_key() && stored.is_none() && recorded_companion.is_some()
            {
                return Err("identity Ed25519 companion key is missing; restore the recorded companion before starting callosum".into());
            }
            imported
                .complete_for_vault(stored.as_ref())
                .map_err(|_| "legacy identity differs from vault identity")?;
            imported
        } else if let Some(stored) = stored {
            stored
        } else {
            if recorded_companion.is_some()
                || store
                    .recorded_public_identity()
                    .map_err(|e| e.to_string())?
                    .is_some()
            {
                return Err("identity is missing from the vault and no import file exists; restore the original identity before starting callosum".into());
            }
            DeviceKeypair::generate().map_err(|_| "could not generate first-start identity")?
        };
        keypair
            .complete_for_vault(None)
            .map_err(|_| "could not complete identity")?;
        if recorded_companion
            .as_ref()
            .is_some_and(|recorded| Some(recorded) != keypair.cloud_signing_public_hex().as_ref())
        {
            return Err("identity Ed25519 companion key differs from the recorded companion; restore the original companion before starting callosum".into());
        }
        if let Some(recorded) = store
            .recorded_public_identity()
            .map_err(|e| e.to_string())?
        {
            if recorded != keypair.public().to_hex() {
                return Err(
                    "identity differs from recorded public identity; restore the original identity"
                        .into(),
                );
            }
        }
        let bytes = keypair
            .secret_bytes()
            .map_err(|_| "could not encode identity")?;
        // Legacy companion generation is repeatable after a crash: a later start
        // completes the old file with the companion already proven in the vault.
        for path in &identity_copies {
            let mut copy =
                DeviceKeypair::load(path).map_err(|_| "could not read identity staging copy")?;
            copy.complete_for_vault(Some(&keypair))
                .map_err(|_| "identity staging copy differs from vault")?;
            if copy
                .secret_bytes()
                .map_err(|_| "invalid identity staging copy")?
                .as_slice()
                != bytes.as_slice()
            {
                return Err("identity staging copy differs from vault".into());
            }
        }
        compare_or_create(&backend, IDENTITY, &bytes, true)?;
        remove_compared_copies(key_path, &identity_copies)?;
        store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .map_err(|e| e.to_string())?;
        let mut source = Self::from_keypair(Arc::new(keypair), store);
        source.backend = Some(backend.clone());
        let pending_token_path = crate::profile_import::pending_token_path(&source.store)?;
        if let Some(path) = pending_token_path.as_deref().or(token_path) {
            let copies = import_copies(path)?;
            let current = backend.read(DEVICE_TOKEN)?;
            let decoded = current.as_deref().map(VaultToken::decode).transpose();
            let mut token = None;
            let mut file_digest: Option<String> = None;
            let mut uncomparable = false;
            for copy in &copies {
                if let Some(candidate) = token_copy(copy)? {
                    if token
                        .as_ref()
                        .is_some_and(|known| known != &candidate.device_token)
                        || decoded
                            .as_ref()
                            .map_err(|error| error.clone())?
                            .as_ref()
                            .is_some_and(|known| known.device_token != candidate.device_token)
                    {
                        return Err("legacy device-token differs from vault or staging copy; keeping the file".into());
                    }
                    if let Some(digest) = candidate.pin_digest {
                        if file_digest.as_ref().is_some_and(|known| *known != digest) {
                            return Err("credential bindings differ between import copies; keeping the files".into());
                        }
                        file_digest = Some(digest);
                    }
                    token = Some(candidate.device_token);
                } else {
                    uncomparable = true;
                }
            }
            // Check every bearer before importing its adjacent public state.
            // Replay readable revocations from staging copies too, so deleting
            // a verified staging file cannot discard a newer revocation.
            for copy in &copies {
                source.initialize_credential_file(copy, false)?;
            }
            let mut state = source.token.lock().unwrap_or_else(|p| p.into_inner());
            state.path = Some(path.to_owned());
            if uncomparable || pending_token_path.is_some() {
                state.token = Err(
                    "legacy device token cannot be imported; repair with ck callosum login".into(),
                );
                state.legacy_unimportable = copies;
                // A restart after deleting the files but before removing the
                // marker still needs a confirmed login to finish the repair.
                if state.legacy_unimportable.is_empty() {
                    state.legacy_unimportable.push(path.to_owned());
                }
                tracing::warn!(target: "secret-source", path = %path.display(), "legacy device token cannot be imported; keeping the file and disabling cloud credentials; repair with ck callosum login");
            } else if let Some(token) = token {
                let vault_record = decoded?;
                let vault_digest = vault_record
                    .as_ref()
                    .and_then(|record| record.pin_digest.as_ref());
                if file_digest
                    .as_ref()
                    .is_some_and(|digest| vault_record.is_some() && vault_digest != Some(digest))
                {
                    return Err(
                        "credential bindings differ between the file and vault; keeping the file"
                            .into(),
                    );
                }
                // Importing a file-backed credential must preserve its binding.
                let expected = match current {
                    Some(bytes) => bytes,
                    None => VaultToken::encode(&token, file_digest.as_deref())?,
                };
                compare_or_create(&backend, DEVICE_TOKEN, &expected, false)?;
                state.pin_digest = vault_digest.cloned().or(file_digest);
                state.token = Ok(Some(token));
                remove_compared_copies(path, &copies)?;
                remove_writer_lock(path);
            } else {
                // A computer that imported its token before this cleanup
                // existed still has the lock file.
                remove_writer_lock(path);
                state.token = decoded.map(|record| {
                    record.map(|record| {
                        state.pin_digest = record.pin_digest;
                        record.device_token
                    })
                });
            }
            if let Err(error) = source.checked_token(&state) {
                state.token = Err(error);
            }
            state.backend = Some(backend.clone());
            drop(state);
            let pending = import_bytes(
                &backend,
                PENDING,
                &path.with_extension("pending-enrollment.json"),
            )?;
            source.boot_waiting_for_approval = Mutex::new(crate::rdv_pending::check_waiting(
                pending,
                path,
                &source.keypair,
            ));
            source.boot_transition_present = import_bytes(
                &backend,
                TRANSITION,
                &path.with_extension("enroll-transition.json"),
            )?
            .is_some();
        } else {
            let current = backend.read(DEVICE_TOKEN)?;
            let mut state = source.token.lock().unwrap_or_else(|p| p.into_inner());
            state.backend = Some(backend.clone());
            state.token = current
                .as_deref()
                .map(VaultToken::decode)
                .transpose()
                .map(|record| {
                    record.map(|record| {
                        state.pin_digest = record.pin_digest;
                        record.device_token
                    })
                });
            if let Err(error) = source.checked_token(&state) {
                state.token = Err(error);
            }
            drop(state);
            source.boot_waiting_for_approval = Mutex::new(crate::rdv_pending::check_waiting(
                backend.read(PENDING)?,
                Path::new(""),
                &source.keypair,
            ));
            source.boot_transition_present = backend.read(TRANSITION)?.is_some();
        }
        import_bytes(
            &backend,
            PUSH_CURRENT,
            &key_path.with_extension("push-seal.key"),
        )?;
        let parent = parent(key_path);
        let prefix = format!(
            "{}.push-seal.",
            key_path.file_stem().unwrap_or_default().to_string_lossy()
        );
        if parent.exists() {
            for entry in fs::read_dir(parent).map_err(|_| "list legacy push sealing keys")? {
                let entry = entry.map_err(|_| "list legacy push sealing key")?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let canonical = name
                    .strip_prefix('.')
                    .and_then(|s| s.split_once(".tmp-").map(|(base, _)| base))
                    .unwrap_or(&name);
                let Some(public) = canonical
                    .strip_prefix(&prefix)
                    .and_then(|s| s.strip_suffix(".key"))
                else {
                    continue;
                };
                if fed_core::identity::PublicKey::from_hex(public).is_ok() {
                    import_bytes(
                        &backend,
                        &vault::push_name(public)?,
                        &parent.join(canonical),
                    )?;
                }
            }
        }
        Ok(source)
    }
}

fn token_copy(path: &Path) -> Result<Option<VaultToken>, String> {
    files::check_secret_file_permissions(path)?;
    let raw = fs::read_to_string(path).map_err(|_| "read legacy device-token copy")?;
    if !raw.contains(['{', '[']) {
        return Ok(None);
    }
    let invalid = || {
        format!("rendezvous credential '{}' has malformed structured JSON; move it aside, restart callosum, then run ck callosum login", path.display())
    };
    let document: Value = serde_json::from_str(&raw).map_err(|_| invalid())?;
    if !document.is_object() {
        return Err(invalid());
    }
    if document.get("pin_digest").is_some() {
        return serde_json::from_value(document)
            .map(Some)
            .map_err(|_| invalid());
    }
    Ok(document
        .get("device_token")
        .and_then(Value::as_str)
        .map(|token| VaultToken {
            device_token: token.to_owned(),
            pin_digest: None,
        }))
}

fn compare_or_create(
    backend: &Backend,
    name: &str,
    bytes: &[u8],
    protected: bool,
) -> Result<(), String> {
    if let Some(existing) = backend.read(name)? {
        if existing != bytes {
            return Err(format!(
                "legacy {name} differs from vault; keeping the import file"
            ));
        }
    } else {
        backend.write(name, bytes, protected)?;
    }
    let verified = backend
        .read(name)?
        .ok_or("vault item disappeared during import")?;
    if verified != bytes {
        return Err(format!(
            "vault {name} read-back differs; keeping the import file"
        ));
    }
    Ok(())
}
fn import_bytes(backend: &Backend, name: &str, path: &Path) -> Result<Option<Vec<u8>>, String> {
    let copies = import_copies(path)?;
    if copies.is_empty() {
        return backend.read(name);
    }
    let mut bytes = None;
    for copy in &copies {
        let current = files::read_import_secret(copy)?
            .ok_or_else(|| format!("legacy {name} disappeared before comparison"))?;
        if name.starts_with(vault::PUSH_PREFIX) {
            let key = fed_core::identity::PushSealKeypair::from_secret_bytes(&current)
                .map_err(|_| format!("invalid legacy {name}"))?;
            if name != PUSH_CURRENT && vault::push_name(&key.public().to_hex())? != name {
                return Err(format!("legacy {name} public key differs from its name"));
            }
        }
        if bytes.as_ref().is_some_and(|bytes| bytes != &current) {
            return Err(format!(
                "legacy {name} staging copy differs; keeping all copies"
            ));
        }
        bytes = Some(current);
    }
    let bytes = bytes.expect("nonempty copies");
    compare_or_create(backend, name, &bytes, false)?;
    remove_compared_copies(path, &copies)?;
    Ok(Some(bytes))
}
/// The file backend serialized token writes with an empty `<token file>.lock`
/// beside the token. Once the vault holds the token nothing takes that lock,
/// so it goes with the token file instead of lingering in the config folder.
/// It holds nothing, so failing to remove it is logged, never fatal.
fn remove_writer_lock(path: &Path) {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let lock = PathBuf::from(name);
    match fs::remove_file(&lock) {
        Ok(()) => {
            tracing::info!(target: "secret-source", path = %lock.display(), "removed the legacy device-token writer lock");
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(target: "secret-source", path = %lock.display(), %error, "could not remove the legacy device-token writer lock");
        }
    }
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn import_copies(path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut copies = Vec::new();
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => copies.push(path.to_owned()),
        Ok(_) => return Err("legacy secret import source must be a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("stat legacy secret import source".into()),
    }
    if !parent(path).exists() {
        return Ok(copies);
    }
    let prefix = format!(
        ".{}.tmp-",
        path.file_name().unwrap_or_default().to_string_lossy()
    );
    for entry in fs::read_dir(parent(path)).map_err(|_| "list legacy secret staging copies")? {
        let entry = entry.map_err(|_| "read legacy staging entry")?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(suffix) = name.strip_prefix(&prefix) {
            if let Some((pid, hex)) = suffix.split_once('-') {
                if pid.parse::<u32>().is_ok()
                    && hex.len() == 16
                    && hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    if !entry
                        .file_type()
                        .map_err(|_| "stat legacy staging copy")?
                        .is_file()
                    {
                        return Err("legacy secret staging copy must be a regular file".into());
                    }
                    copies.push(entry.path());
                }
            }
        }
    }
    Ok(copies)
}
fn remove_compared_copies(path: &Path, copies: &[PathBuf]) -> Result<(), String> {
    for copy in copies {
        fs::remove_file(copy).map_err(|_| "remove verified legacy secret copy")?;
    }
    if parent(path).exists() {
        fed_core::identity::sync_parent_directory(path)
            .map_err(|_| "sync verified import deletion")?;
    }
    Ok(())
}

/// Registration and health are live, but no federation runtime is constructed
/// until this returns. Only transport outages retry; conflicting imports stop.
pub async fn wait_for_identity(
    key: PathBuf,
    token: Option<PathBuf>,
    store: Arc<FedStore>,
    vault: Arc<dyn Vault>,
    health: Arc<crate::runtime::HealthState>,
) -> Result<Arc<SecretSource>, String> {
    health.set_identity_waiting();
    loop {
        let (attempt_key, attempt_token, attempt_store, attempt_vault) =
            (key.clone(), token.clone(), store.clone(), vault.clone());
        let result = crate::blocking::run_blocking("vault identity startup", move || {
            SecretSource::load_vault(
                &attempt_key,
                attempt_token.as_deref(),
                attempt_store,
                attempt_vault,
            )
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
                tracing::warn!(target: "secret-source", "Credential Vault does not support module secrets; keeping legacy files untouched until the vault is upgraded");
                health.set_vault_upgrade_required();
                // Don't open legacy secret files on a vault downgrade.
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
                        crate::rdv_pending::waiting_for_approval(
                            &pending_source,
                            &pending_source.keypair,
                        )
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
                *crate::lock_poison::lock(&source.boot_waiting_for_approval) = pending;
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
