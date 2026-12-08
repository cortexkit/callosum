//! Import removes a legacy file only after an attested vault read proves it safe.
use super::vault::{
    Backend, Vault, VaultError, DEVICE_TOKEN, IDENTITY, PENDING, PUSH_CURRENT, TRANSITION,
};
use super::*;
use sha2::{Digest, Sha256};

#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(super) struct LegacyTokenFile {
    #[serde(with = "crate::profile_import::source_path")]
    path: PathBuf,
    digest: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(super) struct LegacyTokenRepair {
    #[serde(with = "crate::profile_import::source_path")]
    path: PathBuf,
    bearer_digest: String,
    files: Vec<LegacyTokenFile>,
}

impl LegacyTokenRepair {
    pub(super) fn begin(
        store: &FedStore,
        path: &Path,
        token: &str,
        files: &[LegacyTokenFile],
    ) -> Result<Self, String> {
        let intent = Self {
            path: path.to_owned(),
            bearer_digest: hex::encode(Sha256::digest(token.as_bytes())),
            files: files.to_vec(),
        };
        store
            .set_enrollment_field(
                LEGACY_TOKEN_REPAIR_FIELD,
                &serde_json::to_value(&intent).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        Ok(intent)
    }

    fn load(store: &FedStore) -> Result<Option<Self>, String> {
        store
            .enrollment_field(LEGACY_TOKEN_REPAIR_FIELD)
            .map_err(|error| error.to_string())?
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| error.to_string())
    }

    fn matches_replacement(&self, path: &Path, token: &VaultToken) -> bool {
        self.path == path
            && self.bearer_digest == hex::encode(Sha256::digest(token.device_token.as_bytes()))
    }

    pub(super) fn finish(&self, store: &FedStore) -> Result<(), String> {
        for expected in &self.files {
            if let Some((observed, _)) = token_file_snapshot(&expected.path)? {
                if observed != *expected {
                    return Err("a superseded legacy token file changed; keeping it".into());
                }
                fs::remove_file(&expected.path)
                    .map_err(|_| "delete superseded legacy token file")?;
            }
        }
        if parent(&self.path).exists() {
            fed_core::identity::sync_parent_directory(&self.path)
                .map_err(|_| "sync superseded token deletion")?;
        }
        store
            .clear_pending_legacy_token_import()
            .map_err(|error| error.to_string())
    }
}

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
        let mut source = Self::from_keypair(Arc::new(keypair), store);
        source.backend = Some(backend.clone());
        let pending_token_path = crate::profile_import::pending_token_path(&source.store)?;
        let repair = LegacyTokenRepair::load(&source.store)?;
        let legacy_path = pending_token_path
            .as_deref()
            .or(token_path)
            .or_else(|| repair.as_ref().map(|intent| intent.path.as_path()));
        if let Some(path) = legacy_path {
            let copies = import_copies(path)?;
            let current = backend.read(DEVICE_TOKEN)?;
            let decoded = current.as_deref().map(VaultToken::decode).transpose();
            let replacement = decoded.as_ref().ok().and_then(Option::as_ref);
            let recovery = repair.as_ref().filter(|intent| {
                replacement.is_some_and(|token| intent.matches_replacement(path, token))
            });
            let LegacyTokenImport {
                token,
                file_digest,
                uncomparable,
                fields,
                tombstones,
                files,
            } = prepare_token_import(&source, &copies, &decoded, recovery)?;
            if recovery.is_none() {
                source.import_legacy_public_state(&fields, &tombstones)?;
            }
            let mut state = source.token.lock().unwrap_or_else(|p| p.into_inner());
            state.path = Some(path.to_owned());
            if let Some(intent) = recovery {
                let record = replacement.ok_or("legacy repair replacement disappeared")?;
                state.token = Ok(Some(record.device_token.clone()));
                state.pin_digest = record.pin_digest.clone();
                // A matching vault write is only half of sign-in. Boot may
                // clean up files after the pin committed, but never commit it.
                let confirmed = state.pin_digest.is_some() && source.checked_token(&state).is_ok();
                let only_superseded_files = files.iter().all(|file| intent.files.contains(file));
                if confirmed && only_superseded_files {
                    if let Err(error) = intent.finish(&source.store) {
                        tracing::warn!(target: "secret-source", %error, "legacy device-token repair cleanup is still pending");
                        mark_legacy_token_for_repair(&mut state, files);
                    }
                } else {
                    mark_legacy_token_for_repair(&mut state, files);
                }
            } else if uncomparable || pending_token_path.is_some() {
                mark_legacy_token_for_repair(&mut state, files);
                tracing::warn!(target: "secret-source", path = %path.display(), "legacy device token cannot be imported; keeping the file and disabling cloud credentials; repair with ck callosum login");
            } else if let Some(token) = token {
                let vault_record = decoded?;
                let vault_digest = vault_record
                    .as_ref()
                    .and_then(|record| record.pin_digest.as_ref());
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
        {
            let mut state = source.token.lock().unwrap_or_else(|p| p.into_inner());
            source.restore_deleted_account(&mut state)?;
        }
        source
            .store
            .record_public_key(
                source.keypair.public(),
                source.keypair.cloud_signing_public_hex(),
            )
            .map_err(|e| e.to_string())?;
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

#[derive(Default)]
struct LegacyTokenImport {
    token: Option<String>,
    file_digest: Option<String>,
    uncomparable: bool,
    fields: Vec<(String, Value)>,
    tombstones: Vec<fed_core::rdv::LocalTombstoneRecord>,
    files: Vec<LegacyTokenFile>,
}

fn mark_legacy_token_for_repair(state: &mut TokenState, files: Vec<LegacyTokenFile>) {
    state.token =
        Err("legacy device token cannot be imported; repair with ck callosum login".into());
    state.legacy_unimportable = Some(files);
}

fn prepare_token_import(
    source: &SecretSource,
    copies: &[PathBuf],
    vault: &Result<Option<VaultToken>, String>,
    recovery: Option<&LegacyTokenRepair>,
) -> Result<LegacyTokenImport, String> {
    let mut import = LegacyTokenImport::default();
    let mut public_pin = None;
    for path in copies {
        let (file, raw) =
            token_file_snapshot(path)?.ok_or("legacy device-token copy disappeared")?;
        let superseded = recovery.is_some_and(|intent| intent.files.contains(&file));
        import.files.push(file);
        if superseded {
            continue;
        }
        let copy = token_copy(path, &raw)?;
        if let Some(candidate) = copy.credential {
            let vault = vault.as_ref().map_err(Clone::clone)?;
            if import
                .token
                .as_ref()
                .is_some_and(|known| known != &candidate.device_token)
                || vault
                    .as_ref()
                    .is_some_and(|known| known.device_token != candidate.device_token)
            {
                return Err(
                    "legacy device-token differs from vault or staging copy; keeping the file"
                        .into(),
                );
            }
            if let Some(digest) = candidate.pin_digest {
                if import
                    .file_digest
                    .as_ref()
                    .is_some_and(|known| known != &digest)
                    || vault
                        .as_ref()
                        .is_some_and(|record| record.pin_digest.as_ref() != Some(&digest))
                {
                    return Err("credential bindings differ between import copies or the vault; keeping the files".into());
                }
                import.file_digest = Some(digest);
            }
            import.token = Some(candidate.device_token);
        } else {
            import.uncomparable = true;
        }
        if let Some(pin) = copy.public_pin {
            if public_pin.as_ref().is_some_and(|known| known != &pin) {
                return Err(
                    "legacy account signing pins differ between import copies; keeping the files"
                        .into(),
                );
            }
            public_pin = Some(pin);
        }
        import.tombstones.extend(copy.tombstones);
    }
    if let Some(pin) = public_pin {
        import
            .fields
            .push(("account_signing_key".into(), json!(pin)));
        if let Some(account) = import
            .token
            .as_deref()
            .and_then(|token| crate::rdv_control::decode_device_token_account_id(token).ok())
        {
            import.fields.push(("account_id".into(), json!(account)));
        }
    }
    if import.token.is_some() && recovery.is_none() {
        let vault_digest = vault
            .as_ref()
            .map_err(Clone::clone)?
            .as_ref()
            .and_then(|r| r.pin_digest.as_ref());
        if let Some(expected) = vault_digest.or(import.file_digest.as_ref()) {
            // Existing fields win during the import. Check the binding against
            // exactly those values before writing any public state.
            let effective = |name: &str| {
                source
                    .store
                    .enrollment_field(name)
                    .map_err(|error| error.to_string())
                    .map(|value| {
                        value.or_else(|| {
                            import
                                .fields
                                .iter()
                                .find(|(key, _)| key == name)
                                .map(|(_, value)| value.clone())
                        })
                    })
            };
            let pin = effective("account_signing_key")?
                .and_then(|value| serde_json::from_value::<AccountSigningKeyPin>(value).ok());
            let account = serde_json::from_value::<Option<String>>(
                effective("account_id")?.unwrap_or(Value::Null),
            );
            let binding_matches = pin.zip(account.ok()).is_some_and(|(pin, account)| {
                expected == &credential_pin_digest(account.as_deref().unwrap_or_default(), &pin)
            });
            // An old file-backed sign-in could write the bound bearer before
            // its pin committed. A file containing only that bound credential
            // can move to the vault as-is; the binding check still requires login.
            let only_bound_credential = import.file_digest.is_some()
                && !import.uncomparable
                && import.fields.is_empty()
                && import.tombstones.is_empty();
            if !binding_matches && !only_bound_credential {
                return Err(CREDENTIAL_BINDING_ERROR.into());
            }
        }
    }
    Ok(import)
}

#[derive(Default)]
struct LegacyTokenCopy {
    credential: Option<VaultToken>,
    public_pin: Option<AccountSigningKeyPin>,
    tombstones: Vec<fed_core::rdv::LocalTombstoneRecord>,
}

fn token_file_snapshot(path: &Path) -> Result<Option<(LegacyTokenFile, Vec<u8>)>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err("legacy device-token copy must be a regular file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("stat legacy device-token copy".into()),
    }
    files::check_secret_file_permissions(path)?;
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("read legacy device-token copy".into()),
    };
    let file = LegacyTokenFile {
        path: path.to_owned(),
        digest: hex::encode(Sha256::digest(&raw)),
    };
    Ok(Some((file, raw)))
}

fn token_copy(path: &Path, raw: &[u8]) -> Result<LegacyTokenCopy, String> {
    let raw = std::str::from_utf8(raw).map_err(|_| "read legacy device-token copy")?;
    if !raw.contains(['{', '[']) {
        return Ok(LegacyTokenCopy::default());
    }
    let invalid = || {
        format!("rendezvous credential '{}' has malformed structured JSON; move it aside, restart callosum, then run ck callosum login", path.display())
    };
    let document: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    if !document.is_object() {
        return Err(invalid());
    }
    if document.get("pin_digest").is_some() {
        return Ok(LegacyTokenCopy {
            credential: Some(serde_json::from_value(document).map_err(|_| invalid())?),
            ..LegacyTokenCopy::default()
        });
    }
    let credential = document
        .get("device_token")
        .and_then(Value::as_str)
        .map(|token| VaultToken {
            device_token: token.to_owned(),
            pin_digest: None,
        });
    let public_pin = document
        .get("account_signing_key")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| "legacy account signing pin is invalid")?;
    let tombstones = document
        .get("tombstones")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| format!("legacy tombstones: {error}"))?
        .unwrap_or_default();
    Ok(LegacyTokenCopy {
        credential,
        public_pin,
        tombstones,
    })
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
