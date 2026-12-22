//! Module-owned named sharing switches. Declarations never confer authority
//! until approved for one peer. Computer pairing enables automatic shares with
//! their own approval policies; other shares require an exact operation set.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subc_control::CatalogEntry;

pub const OPERATION: &str = "callosum.sharing_set";
pub const ROLE: &str = "peer-sharing/v1";
pub(crate) const HUB_MOVE_SHARE: (&str, &str) = ("entorhinal", "hub-move");
pub(crate) const HUB_MOVE_SHARING_SCHEMA: u32 = 77;
pub(crate) const ALFONSO_COORDINATION_SHARE: (&str, &str) = ("prefrontal", "alfonso-coordination");
pub(crate) const ALFONSO_COORDINATION_SHARING_SCHEMA: u32 = 95;
pub(crate) const SPENDING_FIGURES_SHARE: (&str, &str) = ("astrocyte", "spending-figures");
pub(crate) const SPENDING_FIGURES_SHARING_SCHEMA: u32 = 98;
pub(crate) const BACKUP_JOIN_SHARE: (&str, &str) = ("engram", "backup-join");
pub(crate) const BACKUP_JOIN_SHARING_SCHEMA: u32 = 101;

pub enum AutomaticOperations {
    AllDeclared,
    Fixed(&'static [&'static str]),
}

pub struct AutomaticShare {
    pub module: &'static str,
    pub share: &'static str,
    pub operations: AutomaticOperations,
    pub introduced_schema: u32,
    pub rollout_marker: &'static str,
}

pub const AUTOMATIC_SHARES: &[AutomaticShare] = &[
    AutomaticShare {
        module: "claustrum",
        share: "vault",
        operations: AutomaticOperations::AllDeclared,
        introduced_schema: 67,
        rollout_marker: "peer_sharing_vault_default_v1",
    },
    AutomaticShare {
        module: "ckbus",
        share: "hub",
        operations: AutomaticOperations::Fixed(&["ckbus.hub_leaf_issue", "ckbus.hub_status"]),
        introduced_schema: 71,
        rollout_marker: "peer_sharing_hub_default_v1",
    },
    AutomaticShare {
        module: HUB_MOVE_SHARE.0,
        share: HUB_MOVE_SHARE.1,
        operations: AutomaticOperations::Fixed(&["hub.move_status"]),
        introduced_schema: HUB_MOVE_SHARING_SCHEMA,
        rollout_marker: "peer_sharing_hub_move_default_v1",
    },
    AutomaticShare {
        module: ALFONSO_COORDINATION_SHARE.0,
        share: ALFONSO_COORDINATION_SHARE.1,
        operations: AutomaticOperations::Fixed(&[
            "fleet.board_item",
            "fleet.waits_on",
            "fleet.workspace_read",
        ]),
        introduced_schema: ALFONSO_COORDINATION_SHARING_SCHEMA,
        rollout_marker: "peer_sharing_alfonso_coordination_default_v1",
    },
    AutomaticShare {
        module: SPENDING_FIGURES_SHARE.0,
        share: SPENDING_FIGURES_SHARE.1,
        operations: AutomaticOperations::Fixed(&["spend.share.read"]),
        introduced_schema: SPENDING_FIGURES_SHARING_SCHEMA,
        rollout_marker: "peer_sharing_spending_figures_default_v1",
    },
    AutomaticShare {
        module: BACKUP_JOIN_SHARE.0,
        share: BACKUP_JOIN_SHARE.1,
        operations: AutomaticOperations::Fixed(&["engram.join_request", "engram.join_status"]),
        introduced_schema: BACKUP_JOIN_SHARING_SCHEMA,
        rollout_marker: "peer_sharing_backup_join_default_v1",
    },
];

pub fn automatic_share(module: &str, share: &str) -> Option<&'static AutomaticShare> {
    AUTOMATIC_SHARES
        .iter()
        .find(|automatic| automatic.module == module && automatic.share == share)
}

impl AutomaticShare {
    pub fn follows_declaration(&self) -> bool {
        matches!(self.operations, AutomaticOperations::AllDeclared)
    }

    pub fn approval(&self) -> Approval {
        match self.operations {
            AutomaticOperations::AllDeclared => Approval::AllDeclared,
            AutomaticOperations::Fixed(ops) => {
                Approval::Snapshot(ops.iter().map(|op| (*op).into()).collect())
            }
        }
    }
}

/// Automatic shares may follow all declarations or approve only a fixed set.
/// Explicit off rows distinguish opt-out from unset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    Snapshot(BTreeSet<String>),
    AllDeclared,
    Off,
}

impl Approval {
    pub fn enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }

    pub fn needs_review(&self, share: &Share) -> bool {
        matches!(self, Self::Snapshot(ops) if !share.operations.is_subset(ops))
    }

    pub fn effective_operations(&self, share: &Share) -> BTreeSet<String> {
        match self {
            Self::Snapshot(ops) => share.operations.intersection(ops).cloned().collect(),
            Self::AllDeclared => share.operations.clone(),
            Self::Off => BTreeSet::new(),
        }
    }

    pub fn on(module: &str, share: &Share) -> Self {
        Self::snapshot(module, &share.id, share.operations.clone())
    }

    /// Keep confirmed operations in addition to the current automatic allowlist.
    /// A declaration still has to expose an operation before either can grant it.
    pub fn snapshot(module: &str, share: &str, mut operations: BTreeSet<String>) -> Self {
        match automatic_share(module, share).map(|automatic| &automatic.operations) {
            Some(AutomaticOperations::AllDeclared) => Self::AllDeclared,
            Some(AutomaticOperations::Fixed(ops)) => {
                operations.extend(ops.iter().map(|op| (*op).into()));
                Self::Snapshot(operations)
            }
            None => Self::Snapshot(operations),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub operations: BTreeSet<String>,
    pub peer_classes: BTreeSet<String>,
}

impl Share {
    pub fn allows_class(&self, module: &str, class: &str) -> bool {
        self.peer_classes.contains(class)
            && (automatic_share(module, &self.id).is_none() || class == "computer")
    }

    /// Automatic approval belongs to computers, even if a declaration lists
    /// other classes. Admission checks these ceilings against the current roster.
    pub fn effective_peer_classes(&self, module: &str) -> BTreeSet<String> {
        self.peer_classes
            .iter()
            .filter(|class| self.allows_class(module, class))
            .cloned()
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    shares: Vec<Share>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AutomaticShareDisplay {
    module: String,
    share: String,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declarations {
    pub shares: BTreeMap<(String, String), Share>,
    /// Every module this catalog lists unambiguously and verified, declaring or
    /// not. A module absent here has no known switches yet, which is not the
    /// same as switches that are off.
    pub modules: BTreeSet<String>,
    /// Modules whose `peer-sharing/v1` declaration parsed and validated, even
    /// with no shares. A listed module missing here has published no usable
    /// declaration, so its switches are unknown rather than withdrawn.
    pub declared: BTreeSet<String>,
}

impl Declarations {
    pub fn from_catalog(entries: &[CatalogEntry]) -> Self {
        let mut result = Self::default();
        for entry in entries {
            if !entry.nonce_verified || !fed_core::profile::valid_identifier(&entry.module_id) {
                continue;
            }
            // A module id appearing more than once is not an unambiguous owner.
            if entries
                .iter()
                .filter(|other| other.module_id == entry.module_id)
                .count()
                != 1
            {
                continue;
            }
            result.modules.insert(entry.module_id.clone());
            let management: BTreeSet<_> = entry
                .roles
                .iter()
                .filter_map(|role| match role {
                    subc_protocol::manifest::ProviderRole::ManagementSurface {
                        operations, ..
                    } => Some(operations),
                    _ => None,
                })
                .flatten()
                .map(|op| op.name.clone())
                .collect();
            let Some(raw) = entry.role_declarations.get(ROLE) else {
                continue;
            };
            let Ok(mut declaration) =
                serde_json::from_value::<Declaration>(serde_json::Value::Object(raw.clone()))
            else {
                continue;
            };
            let mut ids = BTreeSet::new();
            if declaration.shares.iter().any(|share| {
                !fed_core::profile::valid_identifier(&share.id)
                    || share.label.trim().is_empty()
                    || share.peer_classes.is_empty()
                    || !ids.insert(share.id.clone())
                    || share
                        .peer_classes
                        .iter()
                        .any(|class| !matches!(class.as_str(), "computer" | "phone" | "sim"))
            }) {
                continue;
            }
            result.declared.insert(entry.module_id.clone());
            for share in &mut declaration.shares {
                share.operations.retain(|op| management.contains(op));
                result
                    .shares
                    .insert((entry.module_id.clone(), share.id.clone()), share.clone());
            }
        }
        result
    }

    pub(crate) fn automatic_share_display(&self) -> Vec<AutomaticShareDisplay> {
        self.shares
            .iter()
            .filter(|((module, id), _)| automatic_share(module, id).is_some())
            .map(|((module, id), share)| AutomaticShareDisplay {
                module: module.clone(),
                share: id.clone(),
                label: share.label.clone(),
                description: share.description.clone(),
            })
            .collect()
    }
}

pub fn operation_digest(operations: &BTreeSet<String>) -> String {
    blake3::hash(&serde_json::to_vec(operations).expect("operation set"))
        .to_hex()
        .to_string()
}

/// Apply the same absolute ceilings to declarations, catalogs and dispatch.
pub fn operation_allowed(module: &str, op: &str, class: &str) -> bool {
    if crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op) {
        return false;
    }
    if fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&op) {
        return class == "phone";
    }
    !fed_core::profile::CONSUMED_SERVICES.contains(&module) || class == "computer"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub module: String,
    pub operations: BTreeSet<String>,
    pub peer_classes: BTreeSet<String>,
}

pub(crate) fn exposure(
    grants: &[Grant],
    class: Option<crate::roster::DeviceClass>,
) -> Vec<fed_core::profile::ExposeEntry> {
    let Some(class) = class.map(|class| class.as_str()) else {
        return Vec::new();
    };
    grants
        .iter()
        .filter(|grant| grant.peer_classes.contains(class))
        .flat_map(|grant| {
            grant
                .operations
                .iter()
                .filter(|op| operation_allowed(&grant.module, op, class))
                .map(|op| fed_core::profile::ExposeEntry::Operation {
                    module: grant.module.clone(),
                    operation: op.clone(),
                })
        })
        .collect()
}

pub(crate) fn error(code: &str, message: &str) -> subc_client_rs::HandlerOutcome {
    subc_client_rs::HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

/// This computer's Locked safety level lets only the Alfonso app approve the
/// change, so the daemon showed no prompt to a terminal caller. Every
/// enrollment-kind confirmation path reports it with this code so the caller
/// learns where to approve instead of a generic refusal.
pub(crate) fn app_only() -> subc_client_rs::HandlerOutcome {
    error(
        "fed_operator_app_only",
        "This computer's safety level allows this change only from the Alfonso app.",
    )
}

/// On platforms without a daemon prompt, the trusted direct app's own
/// confirmation is the operator act. All other prompt failures stay closed.
pub(crate) fn direct_confirmation(
    answer: Result<(), subc_client_rs::OperatorConfirmError>,
) -> Result<(), subc_client_rs::OperatorConfirmError> {
    match answer {
        Err(error) if crate::cpair_runtime::presence_unavailable_is_platform_absence(&error) => {
            tracing::info!(target: "runtime", "operator act confirmed by the direct caller: this platform has no operator prompt");
            Ok(())
        }
        other => other,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    fingerprint: String,
    module: String,
    share: String,
    enabled: bool,
}

pub async fn handle(
    runtime: Option<std::sync::Arc<crate::runtime::RendezvousRuntime>>,
    caller: Option<&subc_protocol::Principal>,
    value: &serde_json::Value,
    allow_widening: bool,
    handle: &subc_client_rs::ModuleHandle,
    ctx: &subc_client_rs::RequestCtx,
) -> subc_client_rs::HandlerOutcome {
    let route = ctx.route_handle();
    set_with(
        runtime,
        caller,
        value,
        allow_widening,
        |summary| async move {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => Err(subc_client_rs::OperatorConfirmError::OperationInvalid),
                // Turning a switch on grants a paired computer authority here, so
                // it asks with kind enrollment: the prompt a daemon never skips,
                // the same one pairing uses.
                answer = handle.confirm_enrollment(&summary, &route) => answer,
            }
        },
    )
    .await
}

pub(crate) async fn set_with<F, Fut>(
    runtime: Option<std::sync::Arc<crate::runtime::RendezvousRuntime>>,
    caller: Option<&subc_protocol::Principal>,
    value: &serde_json::Value,
    allow_widening: bool,
    confirm: F,
) -> subc_client_rs::HandlerOutcome
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<(), subc_client_rs::OperatorConfirmError>>,
{
    if !matches!(caller, Some(subc_protocol::Principal::Direct)) {
        return error(
            "fed_not_authorized",
            "sharing switches require a direct caller",
        );
    }
    let Ok(params) = serde_json::from_value::<Params>(value["params"].clone()) else {
        return error("fed_bad_request", "invalid sharing switch params");
    };
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "sharing switches are not ready");
    };
    let enabled = params.enabled;
    if enabled && !allow_widening {
        return crate::settings::app_only_refusal();
    }
    // Capture the durable pairing before prompting, off the async worker.
    let lookup = std::sync::Arc::clone(&runtime);
    let target = match crate::blocking::run_blocking("sharing target lookup", move || {
        lookup.sharing_target(&params.fingerprint, &params.module, &params.share, enabled)
    })
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(refusal)) => return refusal,
        Err(_) => return error("fed_target_unavailable", "could not read sharing switch"),
    };
    if enabled && runtime.access_settings().confirm_sharing_on {
        let name = fed_core::pairing::display_safe(&target.name);
        let label = fed_core::pairing::display_safe(&target.share.label);
        let fingerprint = target.peer.fingerprint();
        let count = target.share.operations.len();
        let summary = crate::trust_confirmation::fit_prompt(&[&name, &label], |names| {
            format!(
                "Allow \"{}\" ({fingerprint}) on this computer: {} ({count} operations)?",
                names[0], names[1]
            )
        });
        // On a platform the daemon says has no operator prompt (Linux today),
        // the direct caller's own "on" counts as the operator act, as for
        // computer pairing. Every other refusal fails closed.
        let answer = direct_confirmation(confirm(summary).await);
        if let Err(refusal) = answer {
            return match refusal {
                subc_client_rs::OperatorConfirmError::Backoff {
                    retry_after_ms: Some(ms),
                } => subc_client_rs::HandlerOutcome::ErrorWithDetail {
                    code: "fed_operator_confirmation_backoff".into(),
                    message: "operator confirmation is backed off; sharing unchanged".into(),
                    detail: serde_json::json!({"retry_after_ms": ms}),
                },
                subc_client_rs::OperatorConfirmError::Backoff {
                    retry_after_ms: None,
                } => error(
                    "fed_operator_confirmation_backoff",
                    "operator confirmation is backed off; sharing unchanged",
                ),
                subc_client_rs::OperatorConfirmError::PresenceAppOnly => app_only(),
                _ => error(
                    "fed_operator_confirmation_refused",
                    "operator confirmation declined or unavailable; sharing unchanged",
                ),
            };
        }
    }
    match runtime.sharing_commit_async(target, enabled).await {
        Ok(Ok(())) => subc_client_rs::HandlerOutcome::Response(b"{}".to_vec()),
        Ok(Err(refusal)) => refusal,
        Err(_) => error("fed_target_unavailable", "could not save sharing switch"),
    }
}

#[cfg(test)]
#[path = "sharing_tests.rs"]
pub(crate) mod tests;
