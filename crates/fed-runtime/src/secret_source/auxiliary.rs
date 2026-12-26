//! Enrollment journals and sealing keys share the identity owner's backend.
use super::*;
use fed_core::identity::PushSealKeypair;
impl SecretSource {
    pub(crate) fn read_secret(&self, name: &str, legacy: &Path) -> Result<Option<Vec<u8>>, String> {
        if let Some(backend) = &self.backend {
            return backend.read(name);
        }
        files::read_import_secret(legacy)
    }
    pub(crate) fn write_secret(
        &self,
        name: &str,
        legacy: &Path,
        bytes: &[u8],
    ) -> Result<(), String> {
        if let Some(backend) = &self.backend {
            if !backend.has_read(name) {
                backend.read(name)?;
            }
            return backend.write(name, bytes, false);
        }
        if let Some(parent) = legacy.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|_| "create legacy secret directory")?;
        }
        let mut file = fed_core::atomic_file::AtomicFile::new(
            legacy,
            fed_core::atomic_file::FileMode::OwnerOnly,
        )
        .map_err(|_| "stage legacy secret")?;
        file.write_all(bytes).map_err(|_| "write legacy secret")?;
        file.publish(false)
            .map_err(|_| "publish legacy secret".into())
    }
    pub(crate) fn delete_secret(&self, name: &str, legacy: &Path) -> Result<(), String> {
        if let Some(backend) = &self.backend {
            if !backend.has_read(name) {
                backend.read(name)?;
            }
            return backend.delete(name);
        }
        match fs::remove_file(legacy) {
            Ok(()) => fed_core::identity::sync_parent_directory(legacy)
                .map_err(|_| "sync legacy secret deletion".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("delete legacy secret".into()),
        }
    }
    pub(crate) fn push_key(
        &self,
        key_path: &Path,
        public: Option<&str>,
    ) -> Result<Option<PushSealKeypair>, String> {
        let (name, path) = push_location(key_path, public)?;
        self.read_secret(&name, &path)?
            .map(|bytes| {
                let key = PushSealKeypair::from_secret_bytes(&bytes)
                    .map_err(|_| "invalid push sealing key")?;
                if public.is_some_and(|public| public != key.public().to_hex()) {
                    return Err("push sealing key prefix collision or incorrect public key".into());
                }
                Ok(key)
            })
            .transpose()
    }
    pub(crate) fn save_push_key(
        &self,
        key_path: &Path,
        key: &PushSealKeypair,
        current: bool,
    ) -> Result<(), String> {
        let public = key.public().to_hex();
        let (name, path) = push_location(key_path, (!current).then_some(public.as_str()))?;
        let existing = self.read_secret(&name, &path)?;
        if !current {
            if let Some(existing) = existing {
                let old = PushSealKeypair::from_secret_bytes(&existing)
                    .map_err(|_| "invalid staged sealing key")?;
                if old.secret_bytes().as_slice() != key.secret_bytes().as_slice() {
                    return Err("push sealing key prefix collision".into());
                }
                return Ok(());
            }
        }
        self.write_secret(&name, &path, &key.secret_bytes())
    }
    pub(crate) fn discard_push_key(&self, key_path: &Path, public: &str) -> Result<(), String> {
        if self.push_key(key_path, Some(public))?.is_none() {
            return Ok(());
        }
        let (name, path) = push_location(key_path, Some(public))?;
        self.delete_secret(&name, &path)
    }

    pub(crate) fn prune_push_keys(&self, key_path: &Path, keep: &[String]) -> Result<(), String> {
        if let Some(backend) = &self.backend {
            let keep = keep
                .iter()
                .map(|public| vault::push_name(public))
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
            for name in backend.vault.list().map_err(|e| e.to_string())? {
                if name.starts_with(vault::PUSH_PREFIX)
                    && name != vault::PUSH_CURRENT
                    && !keep.contains(&name)
                {
                    backend.read(&name)?;
                    backend.delete(&name)?;
                }
            }
            return Ok(());
        }
        let parent = key_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let prefix = format!(
            "{}.push-seal.",
            key_path.file_stem().unwrap_or_default().to_string_lossy()
        );
        for entry in fs::read_dir(parent).map_err(|_| "list legacy attempted sealing keys")? {
            let entry = entry.map_err(|_| "list legacy sealing key")?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(public) = name
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix(".key"))
            {
                if fed_core::identity::PublicKey::from_hex(public).is_ok()
                    && !keep.iter().any(|key| key == public)
                {
                    fs::remove_file(entry.path()).map_err(|_| "prune legacy sealing key")?;
                }
            }
        }
        fed_core::identity::sync_parent_directory(key_path)
            .map_err(|_| "sync legacy sealing key cleanup".into())
    }
}
fn push_location(path: &Path, public: Option<&str>) -> Result<(String, PathBuf), String> {
    Ok(match public {
        Some(public) => (
            vault::push_name(public)?,
            path.with_extension(format!("push-seal.{public}.key")),
        ),
        None => (
            vault::PUSH_CURRENT.into(),
            path.with_extension("push-seal.key"),
        ),
    })
}
