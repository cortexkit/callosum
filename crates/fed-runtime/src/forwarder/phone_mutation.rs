use super::{bounded_utf8_prefix, EffectRef};
use fed_core::identity::PublicKey;
use serde_json::json;
use std::sync::Mutex;

/// Only the serving forwarder can authorize this effect for dispatch, after
/// checking the session, recording the admission, and taking ownership of it.
pub(crate) struct AdmittedPhoneMutation {
    effect: EffectRef,
    operation: String,
    audit: Mutex<MutationAudit>,
}

#[derive(Default)]
struct MutationAudit {
    caller_name: Option<String>,
    targets: [Option<String>; 2],
}

impl AdmittedPhoneMutation {
    pub(super) fn new(effect: EffectRef, operation: String) -> Self {
        Self {
            effect,
            operation,
            audit: Mutex::default(),
        }
    }

    pub(crate) fn matches(&self, effect: &EffectRef, operation: &str) -> bool {
        self.effect == *effect && self.operation == operation
    }

    pub(crate) fn remember_caller_name(&self, name: String, fingerprint: &str) {
        let name = crate::devices_read::paired_display_name(&name, fingerprint)
            .map(|name| bounded_utf8_prefix(&name, 64));
        if let Ok(mut audit) = self.audit.lock() {
            audit.caller_name = name;
        }
    }

    pub(crate) fn remember_targets(&self, targets: [Option<PublicKey>; 2]) {
        self.set_targets(targets.map(|key| key.map(|key| key.fingerprint())));
    }

    pub(crate) fn remember_target_fingerprints(&self, targets: [&str; 2]) {
        self.set_targets(
            targets
                .map(|target| fed_core::frame::valid_machine_id(target).then(|| target.to_owned())),
        );
    }

    fn set_targets(&self, targets: [Option<String>; 2]) {
        if let Ok(mut audit) = self.audit.lock() {
            audit.targets = targets;
        }
    }

    pub(super) fn audit_detail(&self) -> Option<String> {
        let audit = self.audit.lock().ok()?;
        let targets: Vec<_> = audit.targets.iter().flatten().collect();
        let mut detail = json!({"targets": targets});
        if let Some(name) = &audit.caller_name {
            detail["caller_name"] = json!(name);
        }
        Some(detail.to_string())
    }
}
