//! Loopback manifest construction for translated remote modules.
//!
//! The runtime receives remote catalog snapshots as `fed_core::catalog::RemoteModule`
//! values, then re-exposes the subset that this build can honestly route through
//! local subc provider connections.

use fed_core::catalog::RemoteModule;
use subc_protocol::manifest::{
    Bindings, IdentityBinding, ModuleManifest, ProviderRole, StorageBinding, StorageKind,
    StorageScope, Tool, TrustTier,
};

use crate::subc::{to_subc_concurrency, to_subc_execution_mode};

/// True when this build can re-export the remote module through a loopback
/// provider connection.
///
/// Today only the tool surface is locally routable, so a module needs at least
/// one tool to be re-exportable.
pub fn reexportable(module: &RemoteModule) -> bool {
    !module.tools.is_empty()
}

/// Build the full manifest for one `fed:<peer-fingerprint>:<module>` re-export.
pub fn reexport_manifest(fp: &str, module: &RemoteModule) -> ModuleManifest {
    let module_id = format!("fed:{fp}:{}", module.module_id);
    let mut provides = Vec::new();

    if !module.tools.is_empty() {
        provides.push(tool_provider_role(module));
    }

    // Management surfaces are intentionally omitted until this build can
    // route them through a local loopback provider.

    ModuleManifest {
        module_id,
        module_version: module.module_version.clone(),
        protocol_ver: 1,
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

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::catalog::{
        ManagementOp, ManagementSurface, RemoteModule, RemoteTool, WireConcurrency,
        WireExecutionMode, WireOpKind,
    };
    use serde_json::json;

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
        assert!(reexportable(&module));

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
    fn management_only_module_is_not_reexportable_yet() {
        let module = management_only_module();
        assert!(!reexportable(&module));

        let manifest = reexport_manifest("peer-fp", &module);
        assert!(manifest.provides.is_empty());
    }

    #[test]
    fn mixed_module_reexports_only_the_tool_surface_for_now() {
        let mut module = tool_module();
        module.management = management_only_module().management;

        let manifest = reexport_manifest("peer-fp", &module);
        assert_eq!(manifest.provides.len(), 1);
        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ToolProvider { tools, .. } if tools[0].name == "read"
        ));
    }
}
