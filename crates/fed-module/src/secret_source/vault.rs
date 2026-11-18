//! Synchronous facade used only from the daemon's blocking secret workflows.
use cortexkit_claustrum_client::{
    ClaustrumCredentialResolver, CredentialErrorClass, ModuleSecretError, Secret,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

pub const IDENTITY: &str = "identity";
pub const DEVICE_TOKEN: &str = "device-token";
pub const PUSH_CURRENT: &str = "push-seal.current";
pub const PUSH_PREFIX: &str = "push-seal.";
pub const PENDING: &str = "pending-enrollment";
pub const TRANSITION: &str = "enroll-transition";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    Absent,
    Conflict,
    Protected,
    Limit,
    TooOld,
    Unavailable,
}
impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Absent => "module secret absent",
            Self::Conflict => "module secret version conflict",
            Self::Protected => "module secret protected",
            Self::Limit => "module secret limit",
            Self::TooOld => "vault requires module secrets (claustrum client 0.13.0)",
            Self::Unavailable => "vault unavailable",
        })
    }
}
impl From<ModuleSecretError> for VaultError {
    fn from(error: ModuleSecretError) -> Self {
        match error {
            ModuleSecretError::VersionConflict => Self::Conflict,
            ModuleSecretError::Protected => Self::Protected,
            ModuleSecretError::Limit => Self::Limit,
            ModuleSecretError::Other(error) if error.code() == "unknown_method" => Self::TooOld,
            ModuleSecretError::Other(error)
                if error.class == CredentialErrorClass::CredentialAbsent =>
            {
                Self::Absent
            }
            _ => Self::Unavailable,
        }
    }
}

pub struct Item {
    pub bytes: Vec<u8>,
    pub version: u64,
    pub protected: bool,
}
pub trait Vault: Send + Sync {
    fn list(&self) -> Result<Vec<String>, VaultError>;
    fn get(&self, name: &str) -> Result<Item, VaultError>;
    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError>;
    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError>;
}

pub struct LiveVault {
    resolver: ClaustrumCredentialResolver,
    runtime: tokio::runtime::Handle,
}
impl LiveVault {
    pub fn new(consumer: Arc<subc_client_rs::SubcConsumer>) -> Self {
        Self {
            resolver: ClaustrumCredentialResolver::with_consumer(consumer),
            runtime: tokio::runtime::Handle::current(),
        }
    }
}
impl Vault for LiveVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        self.runtime
            .block_on(self.resolver.module_secret_list())
            .map(|items| items.into_iter().map(|i| i.name).collect())
            .map_err(Into::into)
    }
    fn get(&self, name: &str) -> Result<Item, VaultError> {
        self.runtime
            .block_on(self.resolver.module_secret_get(name))
            .map(|i| Item {
                bytes: i.value.expose().clone(),
                version: i.version,
                protected: i.protected,
            })
            .map_err(Into::into)
    }
    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError> {
        self.runtime
            .block_on(self.resolver.module_secret_put(
                name,
                Secret::new(bytes.to_vec()),
                expected,
                protected.then_some(true),
            ))
            .map(|i| i.version)
            .map_err(Into::into)
    }
    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        self.runtime
            .block_on(self.resolver.module_secret_delete(name, Some(expected)))
            .map_err(Into::into)
    }
}

/// Versions belong to reads, not to whichever value happens to be current when
/// a writer finally runs. A conflict must never turn into an unconditional put.
pub struct Backend {
    pub vault: Arc<dyn Vault>,
    versions: Mutex<BTreeMap<String, Option<u64>>>,
    uncertain: Mutex<BTreeSet<String>>,
}
impl Backend {
    pub fn has_read(&self, name: &str) -> bool {
        self.versions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(name)
    }
    pub fn new(vault: Arc<dyn Vault>) -> Self {
        Self {
            vault,
            versions: Mutex::new(BTreeMap::new()),
            uncertain: Mutex::new(BTreeSet::new()),
        }
    }
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let item = match self.vault.get(name) {
            Ok(item) => Some(item),
            Err(VaultError::Absent) => None,
            Err(e) => return Err(e.to_string()),
        };
        if name == IDENTITY && item.as_ref().is_some_and(|i| !i.protected) {
            return Err("vault identity must be protected; operator repair required".into());
        }
        let version = item.as_ref().map(|i| i.version);
        let mut versions = self.versions.lock().unwrap_or_else(|p| p.into_inner());
        if versions.get(name).is_some_and(|known| *known != version) {
            return Err(VaultError::Conflict.to_string());
        }
        versions.insert(name.into(), version);
        Ok(item.map(|i| i.bytes))
    }
    pub fn write(&self, name: &str, bytes: &[u8], protected: bool) -> Result<(), String> {
        let mut versions = self.versions.lock().unwrap_or_else(|p| p.into_inner());
        let expected = *versions
            .get(name)
            .ok_or("secret must be read before writing")?;
        let mut uncertain = self.uncertain.lock().unwrap_or_else(|p| p.into_inner());
        if uncertain.contains(name) {
            match self.vault.get(name) {
                Ok(item) if item.bytes == bytes && (!protected || item.protected) => {
                    versions.insert(name.into(), Some(item.version));
                    uncertain.remove(name);
                    return Ok(());
                }
                Ok(item) if Some(item.version) == expected => {
                    uncertain.remove(name);
                }
                Err(VaultError::Absent) if expected.is_none() => {
                    uncertain.remove(name);
                }
                Ok(_) | Err(VaultError::Absent) => return Err(VaultError::Conflict.to_string()),
                Err(error) => return Err(error.to_string()),
            }
        }
        match self.vault.put(name, bytes, expected, protected) {
            Ok(version) => {
                versions.insert(name.into(), Some(version));
                Ok(())
            }
            Err(error) => {
                // A failed reply may follow a committed put. Read, never retry
                // blindly; only identical bytes prove this write durable.
                if matches!(error, VaultError::Unavailable | VaultError::TooOld) {
                    uncertain.insert(name.into());
                    if let Ok(item) = self.vault.get(name) {
                        if item.bytes == bytes && (!protected || item.protected) {
                            versions.insert(name.into(), Some(item.version));
                            uncertain.remove(name);
                            return Ok(());
                        }
                    }
                }
                Err(error.to_string())
            }
        }
    }
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let mut versions = self.versions.lock().unwrap_or_else(|p| p.into_inner());
        let expected = versions
            .get(name)
            .ok_or("secret must be read before deleting")?;
        if let Some(expected) = expected {
            self.vault
                .delete(name, *expected)
                .map_err(|e| e.to_string())?;
        }
        versions.insert(name.into(), None);
        Ok(())
    }
}

/// 52 public hex digits plus the 10-byte prefix fit the vault's 64-byte names.
/// Payload comparison still detects a prefix collision without replacing a key.
pub fn push_name(public: &str) -> Result<String, String> {
    let public = fed_core::identity::PublicKey::from_hex(public)
        .map_err(|_| "invalid push sealing public key")?
        .to_hex();
    Ok(format!("{PUSH_PREFIX}{}", &public[..52]))
}
