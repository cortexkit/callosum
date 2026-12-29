//! Redacted failure logs for the two local vault clients.

use super::VAULT_MODULE_ID;
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum VaultOperation {
    ModuleSecretList,
    ModuleSecretGet,
    ModuleSecretPut,
    ModuleSecretDelete,
    CredentialListScoped,
    CredentialStatus,
    CredentialPublicKey,
    CredentialRead,
}

impl VaultOperation {
    fn label(self) -> &'static str {
        match self {
            Self::ModuleSecretList => "module_secret.list",
            Self::ModuleSecretGet => "module_secret.get",
            Self::ModuleSecretPut => "module_secret.put",
            Self::ModuleSecretDelete => "module_secret.delete",
            Self::CredentialListScoped => "credential.list_scoped",
            Self::CredentialStatus => "credential.status",
            Self::CredentialPublicKey => "credential.public_key",
            Self::CredentialRead => "credential.read",
        }
    }
}

pub(crate) struct VaultCallLog {
    operation: VaultOperation,
    started: Instant,
    throttle: bool,
}

impl VaultCallLog {
    pub(crate) fn new(operation: VaultOperation) -> Self {
        Self::with_throttle(operation, true)
    }

    pub(super) fn with_throttle(operation: VaultOperation, throttle: bool) -> Self {
        Self {
            operation,
            started: Instant::now(),
            throttle,
        }
    }

    pub(super) fn operation(&self) -> &'static str {
        self.operation.label()
    }

    pub(crate) fn failure(&self, error_variant: &'static str, code: &'static str) {
        let now = Instant::now();
        let absent = matches!(code, "not_found" | "credential_absent");
        if self.throttle {
            // A repeated failure during refresh must not hide a different
            // failure of the same operation. Every key uses only fixed labels.
            type Classification = (VaultOperation, &'static str, &'static str);
            static LAST: Mutex<BTreeMap<Classification, Instant>> = Mutex::new(BTreeMap::new());
            let key = (self.operation, error_variant, code);
            let mut last = crate::lock_poison::lock(&LAST);
            if last
                .get(&key)
                .is_some_and(|&then| now.saturating_duration_since(then) < Duration::from_secs(60))
            {
                return;
            }
            last.insert(key, now);
        }
        let elapsed_ms = now.duration_since(self.started).as_millis();
        if self.throttle && absent {
            tracing::debug!(target: "subc", module_code = VAULT_MODULE_ID,
                operation_code = self.operation(), error_variant_code = error_variant, code, elapsed_ms,
                "Vault operation found no item");
        } else {
            tracing::warn!(target: "subc", module_code = VAULT_MODULE_ID,
                operation_code = self.operation(), error_variant_code = error_variant, code, elapsed_ms,
                "Vault operation failed");
        }
    }
}

// Match known codes to literals. A wire code may be arbitrary even when it
// looks like a machine-readable identifier.
pub(super) fn vault_error_code(code: Option<&str>) -> &'static str {
    match code {
        Some("not_found") => "not_found",
        Some("unknown_method") => "unknown_method",
        Some("auth_required") => "auth_required",
        Some("unauthorized") => "unauthorized",
        Some("route_closed") => "route_closed",
        Some("route_busy") => "route_busy",
        Some("target_changed") => "target_changed",
        Some("module_not_found") => "module_not_found",
        Some("daemon_too_old") => "daemon_too_old",
        Some("timeout") => "timeout",
        Some(_) => "other",
        None => "no_code",
    }
}

pub(super) fn vault_refusal_category(error: &serde_json::Value) -> &'static str {
    let code = vault_error_code(error.get("code").and_then(serde_json::Value::as_str));
    if matches!(code, "other" | "no_code") {
        match error.get("class").and_then(serde_json::Value::as_str) {
            Some("auth_required") => "auth_required",
            Some("credential_absent") => "credential_absent",
            Some("unauthorized") => "unauthorized",
            Some("permanent") => "permanent",
            Some("transient") => "transient",
            Some("context_overflow") => "context_overflow",
            _ => code,
        }
    } else {
        code
    }
}
