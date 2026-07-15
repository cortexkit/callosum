//! Loopback manifest construction for translated remote modules.
//!
//! The runtime receives remote catalog snapshots as `fed_core::catalog::RemoteModule`
//! values, then re-exposes the subset that this build can honestly route through
//! local subc provider connections.

use fed_core::catalog::RemoteModule;
use subc_protocol::manifest::{
    Bindings, IdentityBinding, ManagementOperation, ModuleManifest, ProviderRole, StorageBinding,
    StorageKind, StorageScope, Tool, TrustTier,
};

use crate::subc::{to_subc_concurrency, to_subc_execution_mode, to_subc_operation_kind};

/// True when this build can re-export the remote module through a loopback
/// provider connection.
///
/// Unverified peers stay non-routable in both directions, so their translated
/// snapshots never grow a local provider connection. Verified peers may
/// re-export modules that expose tools or only management operations.
pub fn reexportable(peer_verified: bool, module: &RemoteModule) -> bool {
    peer_verified && (!module.tools.is_empty() || module.management.is_some())
}

/// Build the full manifest for one `fed:<peer-fingerprint>:<module>` re-export.
pub fn reexport_manifest(fp: &str, module: &RemoteModule) -> ModuleManifest {
    let module_id = format!("fed:{fp}:{}", module.module_id);
    let provides = provider_roles(module);

    ModuleManifest {
        module_id,
        module_version: module.module_version.clone(),
        protocol_ver: subc_protocol::PROTOCOL_VERSION,
        // The remote's trust claims are never copied: v0 stamps untrusted.
        trust_tier: TrustTier::Untrusted,
        provides,
        consumes: vec![],
        scheduled_tasks: vec![],
        bindings: Bindings {
            storage: StorageBinding {
                kind: StorageKind::Sqlite,
                scope: StorageScope::Project,
                owns_schema: false,
            },
            vault_grants: vec![],
            identity: IdentityBinding {
                requires: vec![],
                optional: vec![],
            },
        },
    }
}

fn provider_roles(module: &RemoteModule) -> Vec<ProviderRole> {
    let mut provides = Vec::new();

    if !module.tools.is_empty() {
        provides.push(tool_provider_role(module));
    }

    if let Some(management) = module.management.as_ref() {
        provides.push(management_provider_role(management));
    }

    provides
}

fn tool_provider_role(module: &RemoteModule) -> ProviderRole {
    ProviderRole::ToolProvider {
        tools: module
            .tools
            .iter()
            .map(|t| Tool {
                name: t.name.clone(),
                description: t.description.clone(),
                execution_mode: to_subc_execution_mode(t.execution_mode),
                schema: t.schema.clone(),
            })
            .collect(),
        identity_scope: vec![],
        concurrency: to_subc_concurrency(
            module
                .concurrency
                .expect("tool re-export requires remote concurrency"),
        ),
        emits_push: false,
        sub_supervises: false,
    }
}

fn management_provider_role(management: &fed_core::catalog::ManagementSurface) -> ProviderRole {
    ProviderRole::ManagementSurface {
        operations: management
            .operations
            .iter()
            .map(|operation| ManagementOperation {
                name: operation.name.clone(),
                kind: to_subc_operation_kind(operation.kind),
            })
            .collect(),
        config_schema: management.config_schema.clone(),
        observability: vec![],
        identity_scope: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::catalog::{
        translate_snapshot, ManagementOp, ManagementSurface, RemoteModule, RemoteTool,
        WireConcurrency, WireExecutionMode, WireOpKind,
    };
    use serde_json::json;
    use subc_protocol::manifest::ManagementOperationKind;

    fn tool_module() -> RemoteModule {
        RemoteModule {
            module_id: "aft".to_string(),
            module_version: "1.2.3".to_string(),
            concurrency: Some(WireConcurrency::StatelessParallel),
            tools: vec![RemoteTool {
                name: "read".to_string(),
                description: Some("Read a file".to_string()),
                execution_mode: WireExecutionMode::Pure,
                schema: json!({ "type": "object" }),
            }],
            management: None,
        }
    }

    fn management_only_module() -> RemoteModule {
        RemoteModule {
            module_id: "quota".to_string(),
            module_version: "9.9.9".to_string(),
            concurrency: None,
            tools: vec![],
            management: Some(ManagementSurface {
                operations: vec![ManagementOp {
                    name: "usage.get".to_string(),
                    kind: WireOpKind::Query,
                }],
                config_schema: json!({ "type": "object" }),
            }),
        }
    }

    #[test]
    fn tools_only_module_reexports_as_tool_provider_only() {
        let module = tool_module();
        assert!(reexportable(true, &module));

        let manifest = reexport_manifest("peer-fp", &module);
        assert_eq!(manifest.module_id, "fed:peer-fp:aft");
        assert_eq!(manifest.module_version, "1.2.3");
        assert_eq!(manifest.provides.len(), 1);
        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ToolProvider {
                tools,
                emits_push,
                sub_supervises,
                ..
            } if tools.len() == 1 && tools[0].name == "read" && !emits_push && !sub_supervises
        ));
    }

    #[test]
    fn management_only_module_reexports_as_management_surface() {
        let module = management_only_module();
        assert!(reexportable(true, &module));

        let manifest = reexport_manifest("peer-fp", &module);
        assert_eq!(manifest.provides.len(), 1);
        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ManagementSurface {
                operations,
                config_schema,
                observability,
                identity_scope,
            } if operations.len() == 1
                && operations[0].name == "usage.get"
                && operations[0].kind == ManagementOperationKind::Query
                && *config_schema == json!({ "type": "object" })
                && observability.is_empty()
                && identity_scope.is_empty()
        ));
    }

    #[test]
    fn mixed_module_reexports_both_surviving_roles() {
        let mut module = tool_module();
        module.management = management_only_module().management;
        assert!(reexportable(true, &module));

        let manifest = reexport_manifest("peer-fp", &module);
        assert_eq!(manifest.provides.len(), 2);
        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ToolProvider { tools, .. } if tools[0].name == "read"
        ));
        assert!(matches!(
            &manifest.provides[1],
            ProviderRole::ManagementSurface { operations, .. }
                if operations[0].name == "usage.get"
        ));
    }

    #[test]
    fn unverified_peer_skips_provider_builds_for_translated_modules() {
        let body = serde_json::to_vec(&json!({
            "modules": [{
                "module_id": "aft",
                "module_version": "1.2.3",
                "concurrency": "stateless_parallel",
                "tools": [{
                    "name": "read",
                    "execution_mode": "pure",
                    "schema": { "type": "object" }
                }]
            }]
        }))
        .unwrap();

        let translated = translate_snapshot(&body).unwrap();
        assert_eq!(translated.len(), 1);
        assert!(translated.iter().all(|module| !reexportable(false, module)));
    }
}
