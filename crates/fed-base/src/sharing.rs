//! Module-owned named sharing switches. Declarations never confer authority
//! until approved for one peer. Computer pairing enables automatic shares with
//! their own approval policies; other shares require an exact operation set.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subc_control::CatalogEntry;

pub const OPERATION: &str = "callosum.sharing_set";
pub const ROLE: &str = "peer-sharing/v1";
pub const HUB_MOVE_SHARE: (&str, &str) = ("entorhinal", "hub-move");
pub const HUB_MOVE_SHARING_SCHEMA: u32 = 77;
pub const ALFONSO_COORDINATION_SHARE: (&str, &str) = ("prefrontal", "alfonso-coordination");
pub const ALFONSO_COORDINATION_SHARING_SCHEMA: u32 = 95;
pub const SPENDING_FIGURES_SHARE: (&str, &str) = ("astrocyte", "spending-figures");
pub const SPENDING_FIGURES_SHARING_SCHEMA: u32 = 98;
pub const BACKUP_JOIN_SHARE: (&str, &str) = ("engram", "backup-join");
pub const BACKUP_JOIN_SHARING_SCHEMA: u32 = 101;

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
pub struct AutomaticShareDisplay {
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

    pub fn automatic_share_display(&self) -> Vec<AutomaticShareDisplay> {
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
