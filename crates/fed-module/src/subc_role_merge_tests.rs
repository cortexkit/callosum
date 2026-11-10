//! Mapping a catalog entry whose module declares more than one provider role
//! of the same kind. subc admits such a manifest and `catalog.list` reports
//! every role, so the peer catalog must carry what all of them declare.

use serde_json::json;
use subc_protocol::manifest::{ManagementOperation, Tool};

use super::*;

fn tool(name: &str) -> Tool {
    Tool {
        name: name.to_string(),
        description: None,
        execution_mode: ExecutionMode::Pure,
        schema: json!({ "type": "object" }),
    }
}

fn tool_role(names: &[&str], concurrency: Concurrency) -> ProviderRole {
    ProviderRole::ToolProvider {
        tools: names.iter().map(|name| tool(name)).collect(),
        identity_scope: vec![],
        concurrency,
        emits_push: false,
        sub_supervises: false,
    }
}

fn management_role(
    names: &[&str],
    concurrency: Concurrency,
    config_schema: serde_json::Value,
) -> ProviderRole {
    ProviderRole::ManagementSurface {
        operations: names
            .iter()
            .map(|name| ManagementOperation {
                name: name.to_string(),
                description: None,
                kind: ManagementOperationKind::Query,
            })
            .collect(),
        config_schema,
        observability: vec![],
        identity_scope: vec![],
        concurrency,
    }
}

fn map(roles: Vec<ProviderRole>) -> LocalModule {
    local_module_from_catalog_entry(CatalogEntry::new("multi", roles, vec![]))
        .expect("a module with tools or operations is advertised")
}

#[test]
fn deferred_catalog_projects_operation_opt_in_and_provider_scope_capability() {
    for supports_scope in [false, true] {
        let mut entry = CatalogEntry::new(
            "multi",
            vec![
                tool_role(&["echo"], Concurrency::Serial),
                management_role(&["usage.get"], Concurrency::Serial, json!({})),
            ],
            vec![],
        );
        entry.operation_deferral = Some(
            [
                ("tool:echo".into(), true),
                ("management:usage.get".into(), false),
            ]
            .into_iter()
            .collect(),
        );
        if supports_scope {
            entry.capabilities = Some(subc_protocol::manifest::CapabilityDeclarations {
                provides: vec![subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY.into()],
                requires: vec![],
                must_never_reach: vec![],
            });
        }
        let module = local_module_from_catalog_entry(entry).unwrap();
        assert_eq!(module.scope_federated, supports_scope);
        assert_eq!(module.operation_deferral.get("tool:echo"), Some(&true));
        assert_eq!(
            module.operation_deferral.get("management:usage.get"),
            Some(&false)
        );
        assert_eq!(module.is_deferrable("tool", "echo"), supports_scope);
        assert!(!module.is_deferrable("management", "usage.get"));
    }
}

fn tool_names(module: &LocalModule) -> Vec<&str> {
    module.tools.iter().map(|tool| tool.name.as_str()).collect()
}

fn operation_names(module: &LocalModule) -> Vec<&str> {
    module
        .management
        .as_ref()
        .expect("management surface")
        .operations
        .iter()
        .map(|operation| operation.name.as_str())
        .collect()
}

#[test]
fn every_tool_role_contributes_its_tools() {
    let module = map(vec![
        tool_role(&["read", "list"], Concurrency::StatelessParallel),
        tool_role(&["write"], Concurrency::StatelessParallel),
    ]);
    assert_eq!(tool_names(&module), ["read", "list", "write"]);
    assert_eq!(module.concurrency, Some(WireConcurrency::StatelessParallel));
}

#[test]
fn every_management_role_contributes_its_operations() {
    let schema = json!({ "type": "object" });
    let module = map(vec![
        management_role(&["usage.get"], Concurrency::ModuleManaged, schema.clone()),
        management_role(&["usage.reset"], Concurrency::ModuleManaged, schema.clone()),
    ]);
    assert_eq!(operation_names(&module), ["usage.get", "usage.reset"]);
    assert_eq!(
        module.management_concurrency,
        WireConcurrency::ModuleManaged
    );
    assert_eq!(module.management.unwrap().config_schema, schema);
}

#[test]
fn disagreeing_tool_roles_advertise_the_strictest_concurrency() {
    for (first, second, expected) in [
        (
            Concurrency::StatelessParallel,
            Concurrency::Serial,
            WireConcurrency::Serial,
        ),
        (
            Concurrency::Serial,
            Concurrency::StatelessParallel,
            WireConcurrency::Serial,
        ),
        (
            Concurrency::StatelessParallel,
            Concurrency::ModuleManaged,
            WireConcurrency::ModuleManaged,
        ),
        (
            Concurrency::ModuleManaged,
            Concurrency::StatelessParallel,
            WireConcurrency::ModuleManaged,
        ),
    ] {
        let module = map(vec![
            tool_role(&["read"], first.clone()),
            tool_role(&["write"], second.clone()),
        ]);
        assert_eq!(
            module.concurrency,
            Some(expected),
            "{first:?} then {second:?}"
        );
    }
}

#[test]
fn disagreeing_management_roles_advertise_the_strictest_concurrency() {
    let schema = json!({ "type": "object" });
    let module = map(vec![
        management_role(
            &["usage.get"],
            Concurrency::StatelessParallel,
            schema.clone(),
        ),
        management_role(&["usage.reset"], Concurrency::Serial, schema),
    ]);
    assert_eq!(module.management_concurrency, WireConcurrency::Serial);
}

#[test]
fn a_name_declared_in_two_roles_keeps_its_first_declaration() {
    let module = map(vec![
        tool_role(&["read"], Concurrency::Serial),
        ProviderRole::ToolProvider {
            tools: vec![Tool {
                execution_mode: ExecutionMode::Mutating,
                ..tool("read")
            }],
            identity_scope: vec![],
            concurrency: Concurrency::Serial,
            emits_push: false,
            sub_supervises: false,
        },
    ]);
    assert_eq!(tool_names(&module), ["read"]);
    assert_eq!(module.tools[0].execution_mode, WireExecutionMode::Pure);
}

#[test]
fn an_empty_tool_role_does_not_change_the_tool_concurrency() {
    let module = map(vec![
        tool_role(&["read"], Concurrency::StatelessParallel),
        tool_role(&[], Concurrency::Serial),
    ]);
    assert_eq!(tool_names(&module), ["read"]);
    assert_eq!(module.concurrency, Some(WireConcurrency::StatelessParallel));
}
