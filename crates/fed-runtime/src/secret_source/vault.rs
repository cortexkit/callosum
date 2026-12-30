//! Synchronous facade used only from the daemon's blocking secret workflows.
use cortexkit_claustrum_client::{
    ClaustrumCredentialResolver, CredentialErrorClass, ModuleSecretError, ModuleSecretState,
    ModuleSecretSummary, Secret,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use crate::subc::vault_diagnostics::{VaultCallLog, VaultOperation};

pub const IDENTITY: &str = "identity";
pub const DEVICE_TOKEN: &str = "device-token";
pub const PUSH_CURRENT: &str = "push-seal.current";
pub const PUSH_PREFIX: &str = "push-seal.";
pub const PENDING: &str = "pending-enrollment";
pub const TRANSITION: &str = "enroll-transition";
const VAULT_MODULE: &str = "claustrum";
const SET_ASIDE_CAPABILITY: &str = "module-secret-set-aside/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    Absent,
    Conflict,
    Protected,
    Limit,
    TooOld,
    Unavailable,
    Corrupt,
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
            Self::Corrupt => "module secret unreadable",
        })
    }
}
impl From<ModuleSecretError> for VaultError {
    fn from(error: ModuleSecretError) -> Self {
        match error {
            ModuleSecretError::VersionConflict => Self::Conflict,
            ModuleSecretError::Protected => Self::Protected,
            ModuleSecretError::Limit => Self::Limit,
            ModuleSecretError::Other(error) if error.code() == "corrupt" => Self::Corrupt,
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

    fn item_summary(&self, name: &str) -> Result<Option<ModuleSecretSummary>, VaultError> {
        match self.get(name) {
            Ok(item) => Ok(Some(ModuleSecretSummary {
                name: name.into(),
                version: item.version,
                protected: item.protected,
                state: ModuleSecretState::Active,
                updated_at_ms: 0,
            })),
            Err(VaultError::Absent) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn supports_set_aside(&self) -> Result<bool, VaultError> {
        Ok(false)
    }

    fn set_aside_identity(&self, _expected_version: Option<u64>) -> Result<(), SetAsideError> {
        Err(SetAsideError::TooOld)
    }
}

/// A get failure alone doesn't prove the item is corrupt. The metadata must
/// confirm it and supply a version that the vault can check before approval.
pub(super) fn corrupt_identity_version(vault: &dyn Vault) -> Result<u64, VaultError> {
    match vault.item_summary(IDENTITY)? {
        Some(item) if item.name == IDENTITY && item.state == ModuleSecretState::Corrupt => {
            Ok(item.version)
        }
        _ => Err(VaultError::Unavailable),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetAsideError {
    TooOld,
    Unavailable,
    Conflict,
    Protected,
    Limit,
    ApprovalDeclined,
    ApprovalUnavailable,
}

impl SetAsideError {
    fn from_code(code: &str) -> Self {
        match code {
            "module_secret_version_conflict" => Self::Conflict,
            "module_secret_protected" => Self::Protected,
            "module_secret_limit" => Self::Limit,
            "approval_declined" => Self::ApprovalDeclined,
            "approval_unavailable" => Self::ApprovalUnavailable,
            "unknown_method" => Self::TooOld,
            _ => Self::Unavailable,
        }
    }
}

pub struct LiveVault {
    resolver: ClaustrumCredentialResolver,
    consumer: Arc<subc_client_rs::SubcConsumer>,
    runtime: tokio::runtime::Handle,
}
impl LiveVault {
    pub fn new(consumer: Arc<subc_client_rs::SubcConsumer>) -> Self {
        Self {
            resolver: ClaustrumCredentialResolver::with_consumer(Arc::clone(&consumer)),
            consumer,
            runtime: tokio::runtime::Handle::current(),
        }
    }
}

pub(super) fn live_vault_failure(log: &VaultCallLog, error: ModuleSecretError) -> VaultError {
    let (variant, code) = match &error {
        ModuleSecretError::VersionConflict => {
            ("version_conflict", "module_secret_version_conflict")
        }
        ModuleSecretError::Protected => ("protected", "module_secret_protected"),
        ModuleSecretError::Limit => ("limit", "module_secret_limit"),
        ModuleSecretError::Other(error) if error.code() == "unknown_method" => {
            ("other", "unknown_method")
        }
        ModuleSecretError::Other(error) => ("other", error.class.classifier_code()),
    };
    log.failure(variant, code);
    error.into()
}

impl Vault for LiveVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        let log = VaultCallLog::new(VaultOperation::ModuleSecretList);
        self.runtime
            .block_on(self.resolver.module_secret_list())
            .map(|items| items.into_iter().map(|i| i.name).collect())
            .map_err(|error| live_vault_failure(&log, error))
    }
    fn get(&self, name: &str) -> Result<Item, VaultError> {
        let log = VaultCallLog::new(VaultOperation::ModuleSecretGet);
        self.runtime
            .block_on(self.resolver.module_secret_get(name))
            .map(|i| Item {
                bytes: i.value.expose().clone(),
                version: i.version,
                protected: i.protected,
            })
            .map_err(|error| live_vault_failure(&log, error))
    }
    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError> {
        let log = VaultCallLog::new(VaultOperation::ModuleSecretPut);
        self.runtime
            .block_on(self.resolver.module_secret_put(
                name,
                Secret::new(bytes.to_vec()),
                expected,
                protected.then_some(true),
            ))
            .map(|i| i.version)
            .map_err(|error| live_vault_failure(&log, error))
    }
    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        let log = VaultCallLog::new(VaultOperation::ModuleSecretDelete);
        self.runtime
            .block_on(self.resolver.module_secret_delete(name, Some(expected)))
            .map_err(|error| live_vault_failure(&log, error))
    }

    fn item_summary(&self, name: &str) -> Result<Option<ModuleSecretSummary>, VaultError> {
        let log = VaultCallLog::new(VaultOperation::ModuleSecretList);
        self.runtime
            .block_on(self.resolver.module_secret_list())
            .map(|items| items.into_iter().find(|item| item.name == name))
            .map_err(|error| live_vault_failure(&log, error))
    }

    fn supports_set_aside(&self) -> Result<bool, VaultError> {
        let catalog = self
            .runtime
            .block_on(self.consumer.catalog_list())
            .map_err(|_| VaultError::Unavailable)?;
        let entry = catalog
            .modules
            .into_iter()
            .find(|entry| {
                entry.module_id == VAULT_MODULE
                    && matches!(
                        entry.state,
                        None | Some(subc_control::CatalogState::Running)
                    )
            })
            .ok_or(VaultError::Unavailable)?;
        Ok(entry.capabilities.is_some_and(|caps| {
            caps.provides
                .iter()
                .any(|name| name == SET_ASIDE_CAPABILITY)
        }))
    }

    fn set_aside_identity(&self, expected_version: Option<u64>) -> Result<(), SetAsideError> {
        use std::time::Duration;
        use subc_client_rs::{CallError, CallOptions};
        use subc_protocol::RouteTarget;

        // The released vault client does not yet expose set_aside. Use the same
        // authenticated SDK consumer and management surface as its other secret calls.
        let request = set_aside_request(expected_version);
        let reply = self
            .runtime
            .block_on(self.consumer.call(
                RouteTarget::ManagementSurface {
                    module_id: VAULT_MODULE.to_owned(),
                },
                crate::subc::own_key_bind_identity(),
                serde_json::to_vec(&request).map_err(|_| SetAsideError::Unavailable)?,
                CallOptions {
                    timeout: Duration::from_secs(240),
                    ..Default::default()
                },
            ))
            .map_err(|error| match error {
                CallError::Module(body) => SetAsideError::from_code(&body.code),
                _ => SetAsideError::Unavailable,
            })?;
        read_set_aside_reply(&reply, expected_version)
    }
}

pub(super) fn set_aside_request(expected_version: Option<u64>) -> serde_json::Value {
    serde_json::json!({
        "method": "module_secret.set_aside",
        "params": { "name": IDENTITY, "expected_version": expected_version },
    })
}

pub(super) fn read_set_aside_reply(
    reply: &[u8],
    expected_version: Option<u64>,
) -> Result<(), SetAsideError> {
    let reply: serde_json::Value =
        serde_json::from_slice(reply).map_err(|_| SetAsideError::Unavailable)?;
    let result = reply.get("result").ok_or(SetAsideError::Unavailable)?;
    if let Some(code) = result
        .pointer("/error/code")
        .and_then(serde_json::Value::as_str)
    {
        return Err(SetAsideError::from_code(code));
    }
    match result.get("set_aside") {
        Some(serde_json::Value::String(_)) if expected_version.is_some() => Ok(()),
        Some(serde_json::Value::Null) if expected_version.is_none() => Ok(()),
        _ => Err(SetAsideError::Unavailable),
    }
}

/// Versions belong to reads, not to whichever value happens to be current when
/// a writer finally runs. A conflict must never turn into an unconditional put.
///
/// The vault can go back while this process runs: an update of it is undone, or a
/// backup is restored. An item is then gone or has a lower version than the one
/// seen here, which no writer can cause. Our value is the newer one, and it goes in
/// with the version that was read just now. A higher version is somebody else's
/// write and stays a conflict. The identity is never written again.
pub struct Backend {
    pub vault: Arc<dyn Vault>,
    observations: Mutex<BTreeMap<String, Observation>>,
}

struct Observation {
    version: Option<u64>,
    uncertain: Option<Mutation>,
}

enum Mutation {
    Put {
        bytes: Secret<Vec<u8>>,
        protected: bool,
    },
    Delete,
}

impl Mutation {
    fn matches(&self, item: Option<&Item>) -> bool {
        match self {
            Self::Put { bytes, protected } => item.is_some_and(|item| {
                &item.bytes == bytes.expose() && (!protected || item.protected)
            }),
            Self::Delete => item.is_none(),
        }
    }
}

impl Backend {
    pub fn has_read(&self, name: &str) -> bool {
        self.observations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(name)
    }
    pub fn new(vault: Arc<dyn Vault>) -> Self {
        Self {
            vault,
            observations: Mutex::new(BTreeMap::new()),
        }
    }

    fn read_item(&self, name: &str) -> Result<Option<Item>, String> {
        let item = match self.vault.get(name) {
            Ok(item) => Some(item),
            Err(VaultError::Absent) => None,
            Err(e) => return Err(e.to_string()),
        };
        if name == IDENTITY && item.as_ref().is_some_and(|i| !i.protected) {
            return Err("vault identity must be protected; operator repair required".into());
        }
        Ok(item)
    }

    /// Only the result of our own last attempt may supersede the item version
    /// this process last observed.
    fn observe(observation: &mut Observation, item: Option<&Item>) -> Result<bool, String> {
        let version = item.map(|i| i.version);
        let applied = observation
            .uncertain
            .as_ref()
            .is_some_and(|change| change.matches(item));
        if observation.version != version && !applied {
            return Err(VaultError::Conflict.to_string());
        }
        observation.version = version;
        observation.uncertain = None;
        Ok(applied)
    }

    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let mut observations = self.observations.lock().unwrap_or_else(|p| p.into_inner());
        let item = self.read_item(name)?;
        if let Some(observation) = observations.get_mut(name) {
            Self::observe(observation, item.as_ref())?;
        } else {
            observations.insert(
                name.into(),
                Observation {
                    version: item.as_ref().map(|i| i.version),
                    uncertain: None,
                },
            );
        }
        Ok(item.map(|i| i.bytes))
    }

    /// Take over the version of an item that went back, so that the next put names it. False if
    /// the item isn't older than the one seen here.
    fn take_older(name: &str, observation: &mut Observation, item: Option<&Item>) -> bool {
        let Some(seen) = observation.version.filter(|_| name != IDENTITY) else {
            return false;
        };
        let version = item.map(|item| item.version);
        if version.is_some_and(|version| version >= seen) {
            return false;
        }
        tracing::warn!(target: "secret-source", seen, version,
            "the Credential Vault went back to an older state; saving this computer's newer value again");
        observation.version = version;
        observation.uncertain = None;
        true
    }

    pub fn write(&self, name: &str, bytes: &[u8], protected: bool) -> Result<(), String> {
        let mut observations = self.observations.lock().unwrap_or_else(|p| p.into_inner());
        let observation = observations
            .get_mut(name)
            .ok_or("secret must be read before writing")?;
        if observation.uncertain.is_some() {
            let item = self.read_item(name)?;
            match Self::observe(observation, item.as_ref()) {
                Ok(true)
                    if item
                        .as_ref()
                        .is_some_and(|i| i.bytes == bytes && (!protected || i.protected)) =>
                {
                    return Ok(())
                }
                Ok(_) => {}
                Err(_) if Self::take_older(name, observation, item.as_ref()) => {}
                Err(error) => return Err(error),
            }
        }
        match self.put(observation, name, bytes, protected) {
            Err(VaultError::Conflict) => {
                let item = self.read_item(name)?;
                if !Self::take_older(name, observation, item.as_ref()) {
                    return Err(VaultError::Conflict.to_string());
                }
                self.put(observation, name, bytes, protected)
            }
            result => result,
        }
        .map_err(|error| error.to_string())
    }

    /// One put with the version that was read last.
    fn put(
        &self,
        observation: &mut Observation,
        name: &str,
        bytes: &[u8],
        protected: bool,
    ) -> Result<(), VaultError> {
        match self.vault.put(name, bytes, observation.version, protected) {
            Ok(version) => {
                observation.version = Some(version);
                Ok(())
            }
            Err(error) => {
                // A failed reply may follow a committed put. Read, never retry
                // blindly; only identical bytes prove this write durable.
                if matches!(error, VaultError::Unavailable | VaultError::TooOld) {
                    observation.uncertain = Some(Mutation::Put {
                        bytes: Secret::new(bytes.to_vec()),
                        protected,
                    });
                    if let Ok(item) = self.read_item(name) {
                        if Self::observe(observation, item.as_ref()).unwrap_or(false) {
                            return Ok(());
                        }
                    }
                }
                Err(error)
            }
        }
    }
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let mut observations = self.observations.lock().unwrap_or_else(|p| p.into_inner());
        let observation = observations
            .get_mut(name)
            .ok_or("secret must be read before deleting")?;
        if observation.uncertain.is_some() {
            let item = self.read_item(name)?;
            Self::observe(observation, item.as_ref())?;
        }
        if let Some(expected) = observation.version {
            if let Err(error) = self.vault.delete(name, expected) {
                if matches!(error, VaultError::Unavailable | VaultError::TooOld) {
                    observation.uncertain = Some(Mutation::Delete);
                }
                return Err(error.to_string());
            }
        }
        observation.version = None;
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
