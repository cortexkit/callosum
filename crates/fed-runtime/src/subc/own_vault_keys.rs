//! Reading this machine's own public keys and their versions from the vault.

use super::vault_diagnostics::{
    vault_error_code, vault_refusal_category, VaultCallLog, VaultOperation,
};
use super::LocalManagementCall;
use std::time::Duration;

/// The module id of the vault (claustrum) on this machine.
pub const VAULT_MODULE_ID: &str = "claustrum";
/// The vault credential holding this machine's message-signing key. It has
/// no host part: each machine has its own vault.
pub const MSGSIG_CREDENTIAL_ID: &str = "signing:msgsig";
pub const VAULT_TRANSFER_CREDENTIAL_ID: &str = "kem:vault-transfer:1";
pub const FLEET_EPOCH_WRAP_CREDENTIAL_ID: &str = "kem:fleet-epoch-wrap:1";
pub const FLEET_RECORD_CREDENTIAL_ID: &str = "signing:fleet-record:1";
pub const BUS_SEAL_CREDENTIAL_ID: &str = "kem:bus-seal:1";
/// How long one vault operation may take before the read gives up.
pub const VAULT_CALL_DEADLINE: Duration = Duration::from_secs(5);

/// Read this machine's message-signing public key and its vault version from
/// claustrum: `credential.public_key` for the public half and
/// `credential.status` for the credential's `record_version`.
///
/// The status is read before and after the key, and the pair is returned only
/// when both reads agree, so a key rotated between the two calls is never
/// announced under the other key's version. A disagreement is retried once;
/// a second one fails the read, and the next refresh tries again.
pub async fn read_own_msgsig_key(vault: &dyn LocalManagementCall) -> Result<(String, u64), String> {
    read_own_public_key_for_refresh(vault, MSGSIG_CREDENTIAL_ID)
        .await
        .map_err(OwnKeyReadError::into_reason)
}

/// Why reading one of this machine's own public keys failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnKeyReadError {
    /// The vault answered that it holds no such credential.
    NotFound(String),
    /// Any other failure: the vault is unreachable, refused for another
    /// reason, or answered something that can't be announced.
    Failed(String),
}

impl OwnKeyReadError {
    pub(crate) fn into_reason(self) -> String {
        match self {
            Self::NotFound(reason) | Self::Failed(reason) => reason,
        }
    }
}

impl From<String> for OwnKeyReadError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

pub(crate) async fn read_own_public_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
) -> Result<(String, u64), OwnKeyReadError> {
    read_versioned_vault_key(vault, credential_id, false).await
}

pub(crate) async fn read_own_public_key_for_refresh(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
) -> Result<(String, u64), OwnKeyReadError> {
    read_versioned_vault_key(vault, credential_id, true).await
}

async fn read_versioned_vault_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<(String, u64), OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialRead, throttle);
    for _ in 0..2 {
        let before = vault_record_version(vault, credential_id, throttle).await?;
        let public = vault_public_key(vault, credential_id, throttle).await?;
        let after = vault_record_version(vault, credential_id, throttle).await?;
        if before == after {
            return Ok((public, after));
        }
    }
    log.failure("inconsistent_read", "rotated_during_read");
    Err(OwnKeyReadError::Failed(format!(
        "{credential_id} was rotated while it was being read, twice"
    )))
}

/// One vault management operation, returning its `result` object. The vault
/// answers every route reply as `{"result": ...}`, and reports an operation
/// refusal inside it as `{"error": {"code": ..., "class": ...}}`. A refusal
/// with code `not_found` is [`OwnKeyReadError::NotFound`].
async fn vault_operation(
    vault: &dyn LocalManagementCall,
    log: &VaultCallLog,
    credential_id: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, OwnKeyReadError> {
    let method = log.operation();
    let body = serde_json::to_vec(&serde_json::json!({
        "method": method,
        "params": { "credential_id": credential_id },
    }))
    .expect("vault request serialization cannot fail");
    let response = vault
        .call_management_with_error(VAULT_MODULE_ID, body, VAULT_CALL_DEADLINE)
        .await
        .map_err(|error| {
            log.failure("call_failed", vault_error_code(error.code.as_deref()));
            format!("{method} failed: {}", error.message)
        })?;
    let response: serde_json::Value = serde_json::from_slice(&response).map_err(|error| {
        log.failure("invalid_response", "invalid_json");
        format!("{method} answered with undecodable JSON: {error}")
    })?;
    let result = response
        .get("result")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            log.failure("invalid_response", "missing_result");
            format!("{method} answered without a result object")
        })?;
    if let Some(error) = result.get("error") {
        log.failure("refused", vault_refusal_category(error));
        let code = error
            .get("code")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("<no code>");
        let reason = format!("{method} refused {credential_id}: {code}");
        return Err(if code == "not_found" {
            OwnKeyReadError::NotFound(reason)
        } else {
            OwnKeyReadError::Failed(reason)
        });
    }
    Ok(result.clone())
}

/// The credential's `record_version`: an unsigned integer that fits the
/// wire's bound of 2^63-1. Anything else (absent, as the vault answers for a
/// credential it will not describe to this caller, negative, fractional, a
/// string) is refused rather than announced.
async fn vault_record_version(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<u64, OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialStatus, throttle);
    let status = vault_operation(vault, &log, credential_id).await?;
    let Some(version) = status.get("record_version") else {
        let reason = format!(
            "credential.status names no record_version for {credential_id}: the \
             credential is missing or this module holds no read grant on it"
        );
        // The vault answers a credential it does not hold with a status whose
        // `last_error_code` is `not_found`, not with a refusal. It answers a
        // credential this module may not read the same way, so the two can't
        // be told apart here.
        let code = status
            .get("last_error_code")
            .and_then(serde_json::Value::as_str);
        log.failure("missing_record_version", vault_error_code(code));
        return Err(if code == Some("not_found") {
            OwnKeyReadError::NotFound(reason)
        } else {
            OwnKeyReadError::Failed(reason)
        });
    };
    version
        .as_u64()
        .filter(|version| i64::try_from(*version).is_ok())
        .ok_or_else(|| {
            log.failure("invalid_response", "invalid_record_version");
            OwnKeyReadError::Failed(format!(
                "credential.status record_version {version} is not an unsigned integer within 2^63-1"
            ))
        })
}

async fn vault_public_key(
    vault: &dyn LocalManagementCall,
    credential_id: &str,
    throttle: bool,
) -> Result<String, OwnKeyReadError> {
    let log = VaultCallLog::with_throttle(VaultOperation::CredentialPublicKey, throttle);
    let key = vault_operation(vault, &log, credential_id).await?;
    key.get("public_key_hex")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            log.failure("invalid_response", "missing_public_key");
            OwnKeyReadError::Failed(
                "credential.public_key answered without public_key_hex".to_string(),
            )
        })
}
