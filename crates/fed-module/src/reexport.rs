//! Loopback manifest construction for translated remote modules.
//!
//! The runtime receives remote catalog snapshots as `fed_core::catalog::RemoteModule`
//! values, then re-exposes the subset that this build can honestly route through
//! local subc provider connections.

use fed_core::catalog::RemoteModule;
use fed_core::catalog::WireOpKind;
use subc_protocol::manifest::{
    CapabilityDeclarations, Concurrency, ManagementOperation, ModuleManifest, ProviderRole, Tool,
};

use crate::subc::{to_subc_concurrency, to_subc_execution_mode, to_subc_operation_kind};

pub(crate) const CLASS_A_MODULES_PER_PEER: usize = 64;
pub(crate) const CLASS_A_TOOLS_PER_MODULE: usize = 256;
pub(crate) const CLASS_A_OPERATIONS_PER_MODULE: usize = 256;
pub(crate) const CLASS_B_MANIFEST_BYTES_PER_PEER: usize = 1024 * 1024;
pub(crate) const CLASS_B_TOTAL_MODULES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogCapViolation {
    pub dimension: &'static str,
    pub observed: usize,
    pub limit: usize,
}

impl std::fmt::Display for CatalogCapViolation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "dimension={} observed={} limit={}",
            self.dimension, self.observed, self.limit
        )
    }
}

// Translation has already dropped modules over the operations cap. Keep the
// shared count check for outbound snapshots; the remaining receive-side caps
// bound local daemon provider registrations and each provider's tool surface.
pub(crate) fn validate_class_a(modules: &[RemoteModule]) -> Result<(), CatalogCapViolation> {
    validate_class_a_counts(
        modules.len(),
        modules.iter().map(|module| {
            (
                module.tools.len(),
                module
                    .management
                    .as_ref()
                    .map_or(0, |surface| surface.operations.len()),
            )
        }),
    )
}

/// Count the actual outbound operations, including watches that the receive
/// translator deliberately drops because they cannot be re-exported.
///
/// A snapshot without a `modules` array cannot be counted, so it is reported
/// as a violation: the caller then sends the empty snapshot instead of a body
/// the receiver would reject.
pub(crate) fn validate_outbound_class_a(
    snapshot: &serde_json::Value,
) -> Result<(), CatalogCapViolation> {
    let Some(modules) = snapshot["modules"].as_array() else {
        return Err(CatalogCapViolation {
            dimension: "modules_array_missing",
            observed: 0,
            limit: 0,
        });
    };
    validate_class_a_counts(
        modules.len(),
        modules.iter().map(|module| {
            (
                module["tools"].as_array().map_or(0, Vec::len),
                module["management"]["operations"]
                    .as_array()
                    .map_or(0, Vec::len),
            )
        }),
    )
}

fn validate_class_a_counts(
    module_count: usize,
    counts: impl Iterator<Item = (usize, usize)>,
) -> Result<(), CatalogCapViolation> {
    if module_count > CLASS_A_MODULES_PER_PEER {
        return Err(CatalogCapViolation {
            dimension: "modules_per_peer",
            observed: module_count,
            limit: CLASS_A_MODULES_PER_PEER,
        });
    }
    for (tools, operations) in counts {
        if tools > CLASS_A_TOOLS_PER_MODULE {
            return Err(CatalogCapViolation {
                dimension: "tools_per_module",
                observed: tools,
                limit: CLASS_A_TOOLS_PER_MODULE,
            });
        }
        if operations > CLASS_A_OPERATIONS_PER_MODULE {
            return Err(CatalogCapViolation {
                dimension: "operations_per_module",
                observed: operations,
                limit: CLASS_A_OPERATIONS_PER_MODULE,
            });
        }
    }
    Ok(())
}

/// Serialized manifest sizes from the last preflight, kept per peer so a
/// catalog generation that leaves a module unchanged does not serialize its
/// manifest again only to measure it.
///
/// It holds only the modules of the most recent preflight: each preflight
/// replaces the whole set, so a module that leaves the catalog leaves the
/// cache with it and the cache never outgrows one catalog. Manifests are
/// rebuilt rather than cached: building one costs about what cloning a
/// cached copy would, and keeping only the size halves what the cache holds.
#[derive(Default)]
pub(crate) struct ManifestCache {
    fingerprint: String,
    entries: std::collections::HashMap<String, CachedManifestSize>,
}

struct CachedManifestSize {
    /// The whole translated module the size was measured for. A hit requires
    /// the incoming module to equal it field for field, so every input
    /// `reexport_manifest` reads is part of the key; a hash of selected
    /// fields could miss one, or collide.
    module: RemoteModule,
    /// The manifest's compact JSON length.
    bytes: usize,
}

/// Counts bytes written without keeping them, so a manifest's serialized
/// length is measured without allocating the serialized text.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Build every module's re-export manifest, and measure the byte length of
/// the compact JSON array holding them all, which the per-peer manifest byte
/// cap is checked against.
pub(crate) fn preflight_manifests<'a>(
    cache: &mut ManifestCache,
    fingerprint: &str,
    modules: impl Iterator<Item = &'a RemoteModule>,
) -> Result<(usize, std::collections::HashMap<String, ModuleManifest>), serde_json::Error> {
    // Manifests embed the peer fingerprint, so sizes measured for another
    // fingerprint do not apply.
    if cache.fingerprint != fingerprint {
        cache.fingerprint = fingerprint.to_string();
        cache.entries.clear();
    }
    let mut previous = std::mem::take(&mut cache.entries);
    let mut manifests = std::collections::HashMap::new();
    let mut manifest_count: usize = 0;
    let mut manifest_bytes: usize = 0;
    for module in modules {
        let manifest = reexport_manifest(fingerprint, module);
        let entry = match previous.remove(&module.module_id) {
            Some(entry) if entry.module == *module => entry,
            _ => {
                #[cfg(test)]
                MANIFEST_SIZINGS.with(|count| count.set(count.get() + 1));
                let mut count = ByteCount(0);
                serde_json::to_writer(&mut count, &manifest)?;
                CachedManifestSize {
                    module: module.clone(),
                    bytes: count.0,
                }
            }
        };
        manifest_count += 1;
        manifest_bytes += entry.bytes;
        manifests.insert(module.module_id.clone(), manifest);
        cache.entries.insert(module.module_id.clone(), entry);
    }
    // Compact JSON array syntax: the two brackets plus one comma between
    // each pair of manifests.
    let separators = manifest_count.saturating_sub(1);
    Ok((manifest_bytes + 2 + separators, manifests))
}

#[cfg(test)]
thread_local! {
    static MANIFEST_SIZINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many manifests this thread has serialized to measure their size.
#[cfg(test)]
pub(crate) fn manifest_sizings_for_test() -> usize {
    MANIFEST_SIZINGS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[path = "reexport_manifest_cache_tests.rs"]
mod manifest_cache_tests;

#[cfg(test)]
#[path = "reexport_outbound_shape_tests.rs"]
mod outbound_shape_tests;

/// True when this build can re-export the remote module through a loopback
/// provider connection.
///
/// Unverified peers stay non-routable in both directions, so their translated
/// snapshots never grow a local provider connection. Verified peers may
/// re-export modules that expose tools or only management operations.
pub fn reexportable(peer_verified: bool, module: &RemoteModule) -> bool {
    peer_verified
        && ((!module.tools.is_empty() && module.concurrency.is_some())
            || module.management.is_some())
}

pub(crate) fn reexportable_for_peer(
    peer_fingerprint: &str,
    peer_verified: bool,
    module: &RemoteModule,
) -> bool {
    let reexportable = reexportable(peer_verified, module);
    if peer_verified && !module.tools.is_empty() && module.concurrency.is_none() {
        tracing::warn!(target: "reexport",
            "skipping tool re-export for peer fingerprint {peer_fingerprint}, module {}: remote tool surface has no declared concurrency",
            module.module_id
        );
    }
    reexportable
}

/// Build the full manifest for one `fed:<peer-fingerprint>:<module>` re-export.
pub fn reexport_manifest(fp: &str, module: &RemoteModule) -> ModuleManifest {
    #[cfg(test)]
    MANIFEST_BUILDS.with(|count| count.set(count.get() + 1));
    let module_id = format!("fed:{fp}:{}", module.module_id);
    let provides = provider_roles(fp, module);

    // Trust tier, bindings, provenance, and self_signals stay at
    // the builder's None defaults, deliberately and permanently: this manifest
    // describes a module on another machine. The daemon reads none of them on
    // a production path, and each would be a fabrication about a remote this
    // side cannot observe -- a bindings block would claim a storage layout the
    // remote may not have, a provenance block a build, a self-signal runtime
    // behavior. The fed catalog snapshot does not carry the remote's
    // declarations, and a forwarded fabrication reads identically to a verified
    // one. Federated binds are forced untrusted by consumers on the `fed:`
    // module-id prefix (aft's harness_forces_untrusted), never on a tier claim.
    let mut manifest = ModuleManifest::builder(module_id, module.module_version.clone())
        .protocol_ver(subc_protocol::PROTOCOL_VERSION)
        // These are the local re-export's scope contracts, not claims about
        // capabilities of the module on the other computer.
        .capabilities(Some(CapabilityDeclarations {
            provides: vec![
                "scope-on-behalf-of/v1".into(),
                "flow-scopes/v1".into(),
                "flow-identity-scopes/v1".into(),
                "agent-run-scopes/v1".into(),
                subc_protocol::scope::SCOPE_WORKDIR_CAPABILITY.into(),
            ],
            requires: vec![],
            must_never_reach: vec![],
        }))
        .provides(provides)
        .build();
    for (name, delivery) in &module.operation_delivery {
        if delivery == "watch" {
            manifest.operation_delivery.insert(
                name.clone(),
                subc_protocol::manifest::OperationDelivery::Watch,
            );
        }
    }
    manifest
}

#[cfg(test)]
thread_local! {
    static MANIFEST_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn manifest_builds_for_test() -> usize {
    MANIFEST_BUILDS.with(std::cell::Cell::get)
}

fn provider_roles(fp: &str, module: &RemoteModule) -> Vec<ProviderRole> {
    let mut provides = Vec::new();

    if !module.tools.is_empty() {
        if let Some(tool_role) = tool_provider_role(fp, module) {
            provides.push(tool_role);
        }
    }

    if let Some(management) = module.management.as_ref() {
        provides.push(management_provider_role(module, management));
    }

    provides
}

fn tool_provider_role(fp: &str, module: &RemoteModule) -> Option<ProviderRole> {
    // `translate_snapshot` in fed-core's catalog.rs drops modules with a tool
    // surface but no recognized concurrency. Keep the re-export closed if a
    // future parser relaxation admits one instead of inventing a contract.
    let Some(concurrency) = module.concurrency else {
        tracing::warn!(target: "reexport",
            "skipping tool re-export for peer fingerprint {fp}, module {}: remote tool surface has no declared concurrency",
            module.module_id
        );
        return None;
    };

    Some(ProviderRole::ToolProvider {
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
        concurrency: to_subc_concurrency(concurrency),
        emits_push: false,
        sub_supervises: false,
    })
}

fn management_provider_role(
    module: &RemoteModule,
    management: &fed_core::catalog::ManagementSurface,
) -> ProviderRole {
    ProviderRole::ManagementSurface {
        operations: management
            .operations
            .iter()
            .map(|operation| ManagementOperation {
                name: operation.name.clone(),
                description: Some(
                    match operation.kind {
                        WireOpKind::Query => "Forwards this query to the remote module and returns its response without changing local federation state.",
                        WireOpKind::Mutate => "Forwards this mutation to the remote module, where it may change the peer module's state.",
                    }
                    .to_string(),
                ),
                kind: to_subc_operation_kind(operation.kind),
            })
            .collect(),
        config_schema: management.config_schema.clone(),
        observability: vec![],
        identity_scope: vec![],
        // The wire carries only the module's tool concurrency (fed-wire §7.1);
        // the serving machine's management concurrency is never sent. The
        // tool value is reused here because it is the only signal available,
        // and because Serial would disable re-exported watches: callosum
        // refuses watch subscriptions on a serial management surface, which
        // would break watches between computers such as the vault's manifest
        // watch. A remote whose management surface really is serial still
        // serializes the calls itself; they then queue on that peer's
        // execution permits instead of on this route's credit.
        concurrency: module.concurrency.map_or_else(
            || {
                // A management-only fed-wire module has unknown intent, not subc's
                // known local ModuleManaged default. Serial uses 1 flow-control
                // credit instead of ModuleManaged's 32 or StatelessParallel's 1024;
                // that 32x reduction is throughput-only and cannot grant concurrency
                // the remote module may be unable to handle.
                Concurrency::Serial
            },
            to_subc_concurrency,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fed_core::catalog::{
        translate_snapshot, CatalogNegotiation, ManagementOp, ManagementSurface, RemoteModule,
        RemoteTool, WireConcurrency, WireExecutionMode, WireOpKind,
    };
    use serde_json::json;
    use subc_protocol::manifest::ManagementOperationKind;

    #[test]
    fn outbound_caps_count_watch_operations_and_watch_only_modules() {
        let watch_module = json!({"module_id": "quota", "management": {"operations": [
            {"name": "usage.watch", "kind": "query", "delivery": "watch"}
        ]}});
        let too_many_modules =
            json!({"modules": vec![watch_module.clone(); CLASS_A_MODULES_PER_PEER + 1]});
        assert_eq!(
            validate_outbound_class_a(&too_many_modules)
                .unwrap_err()
                .dimension,
            "modules_per_peer"
        );
        let mut too_many_operations = json!({"modules": [watch_module]});
        too_many_operations["modules"][0]["management"]["operations"] = json!(vec![
            json!({"name": "changes", "kind": "query", "delivery": "watch"});
            CLASS_A_OPERATIONS_PER_MODULE
                + 1
        ]);
        assert_eq!(
            validate_outbound_class_a(&too_many_operations)
                .unwrap_err()
                .dimension,
            "operations_per_module"
        );
    }

    #[test]
    fn remote_watch_catalog_reexports_only_negotiated_watch_queries() {
        let body = json!({"modules": [{
            "module_id": "quota", "module_version": "1",
            "management": {"operations": [
                {"name": "usage.get", "kind": "query"},
                {"name": "usage.watch", "kind": "query", "delivery": "watch"},
                {"name": "usage.future", "kind": "query", "delivery": "future"},
                {"name": "usage.bad", "kind": "query", "delivery": false},
                {"name": "usage.mutate", "kind": "mutate", "delivery": "watch"}
            ]}
        }]});
        let bytes = serde_json::to_vec(&body).unwrap();
        let modules = translate_snapshot(&bytes, CatalogNegotiation::default()).unwrap();
        assert_eq!(modules.len(), 1);
        let manifest = reexport_manifest("abc123", &modules[0]);
        assert_eq!(manifest.module_id, "fed:abc123:quota");
        let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
            panic!("the unary management surface must be re-exported");
        };
        assert_eq!(
            operations
                .iter()
                .map(|op| op.name.as_str())
                .collect::<Vec<_>>(),
            vec!["usage.get"],
            "remote delivery-marked operations must not be re-exported"
        );
        let modules = translate_snapshot(
            &bytes,
            CatalogNegotiation {
                subscriptions: true,
                deferred_v1: false,
            },
        )
        .unwrap();
        let manifest = reexport_manifest("abc123", &modules[0]);
        let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
            panic!("management surface");
        };
        assert_eq!(
            operations
                .iter()
                .map(|op| op.name.as_str())
                .collect::<Vec<_>>(),
            vec!["usage.get", "usage.watch"]
        );
        assert_eq!(manifest.operation_delivery.len(), 1);
        assert_eq!(
            manifest.operation_delivery["usage.watch"],
            subc_protocol::manifest::OperationDelivery::Watch
        );
    }

    /// The re-export manifest describes a module on ANOTHER machine, so trust
    /// tier and bindings must stay absent: any value here is a fabrication
    /// about a remote this side cannot observe, and on the wire it reads
    /// identically to a verified declaration. Reinstating either reddens.
    #[test]
    fn reexport_manifest_declares_no_trust_tier_and_no_bindings() {
        let manifest = reexport_manifest("aabbccdd", &tool_module());
        assert_eq!(manifest.trust_tier, None);
        assert!(manifest.bindings.is_none());
        let wire = serde_json::to_value(&manifest).unwrap();
        assert!(
            wire.get("trust_tier").is_none_or(|v| v.is_null()),
            "trust_tier must be absent on the wire: {wire}"
        );
        assert!(
            wire.get("bindings").is_none_or(|v| v.is_null()),
            "bindings must be absent on the wire: {wire}"
        );
    }

    /// A re-export describes a remote binary, so attaching this local binary's
    /// build provenance would turn a forwarding declaration into a false claim.
    #[test]
    fn reexport_manifest_declares_no_provenance() {
        let manifest = reexport_manifest("aabbccdd", &tool_module());
        assert!(manifest.provenance.is_none());
        let wire = serde_json::to_value(&manifest).unwrap();
        assert!(
            wire.get("provenance").is_none_or(|value| value.is_null()),
            "provenance must be absent on the wire: {wire}"
        );
    }

    /// Re-exports accept only the scope contracts represented by fed-wire
    /// claims. Worker runs and other call modes remain outside this surface.
    #[test]
    fn reexport_manifest_declares_claim_capabilities() {
        for module in [tool_module(), management_only_module()] {
            let manifest = reexport_manifest("aabbccdd", &module);
            let wire = serde_json::to_value(&manifest).unwrap();
            assert_eq!(
                wire["capabilities"],
                json!({
                    "provides": ["scope-on-behalf-of/v1", "flow-scopes/v1",
                         "flow-identity-scopes/v1", "agent-run-scopes/v1", "scope-workdir/v1"],
                    "requires": [], "must_never_reach": []
                })
            );
        }
    }

    #[test]
    fn reexport_manifest_declares_no_self_signals() {
        let manifest = reexport_manifest("aabbccdd", &tool_module());
        assert!(manifest.self_signals.is_none());
        let wire = serde_json::to_value(&manifest).unwrap();
        assert!(
            wire.get("self_signals").is_none_or(|value| value.is_null()),
            "self_signals must be absent on the wire: {wire}"
        );
    }

    fn tool_module() -> RemoteModule {
        RemoteModule {
            operation_delivery: Default::default(),
            module_id: "aft".to_string(),
            module_version: "1.2.3".to_string(),
            concurrency: Some(WireConcurrency::StatelessParallel),
            tools: vec![RemoteTool {
                deferrable: false,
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
            operation_delivery: Default::default(),
            module_id: "quota".to_string(),
            module_version: "9.9.9".to_string(),
            concurrency: None,
            tools: vec![],
            management: Some(ManagementSurface {
                operations: vec![ManagementOp {
                    payload_max_bytes: None,
                    deferrable: false,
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
    fn direct_tools_module_without_concurrency_skips_tool_role_instead_of_panicking() {
        let mut module = tool_module();
        module.concurrency = None;

        let manifest = reexport_manifest("peer-fp", &module);

        assert!(manifest.provides.is_empty());
        assert!(!reexportable(true, &module));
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
                ..
            } if operations.len() == 1
                && operations[0].name == "usage.get"
                && operations[0].description.as_deref() == Some("Forwards this query to the remote module and returns its response without changing local federation state.")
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
    fn direct_tools_module_with_concurrency_forwards_tool_role_unchanged() {
        let mut module = tool_module();
        module.concurrency = Some(WireConcurrency::Serial);

        let manifest = reexport_manifest("peer-fp", &module);
        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ToolProvider {
                concurrency: Concurrency::Serial,
                ..
            }
        ));
    }

    #[test]
    fn each_wire_concurrency_variant_maps_to_the_same_local_variant() {
        for (wire, local) in [
            (WireConcurrency::Serial, Concurrency::Serial),
            (WireConcurrency::ModuleManaged, Concurrency::ModuleManaged),
            (
                WireConcurrency::StatelessParallel,
                Concurrency::StatelessParallel,
            ),
        ] {
            assert_eq!(to_subc_concurrency(wire), local);
        }
    }

    #[test]
    fn dual_role_module_reexports_the_same_concurrency_for_both_roles() {
        let mut module = tool_module();
        module.management = management_only_module().management;

        let manifest = reexport_manifest("peer-fp", &module);
        let ProviderRole::ToolProvider {
            concurrency: tool_concurrency,
            ..
        } = &manifest.provides[0]
        else {
            panic!("first role must be the tool provider");
        };
        let ProviderRole::ManagementSurface {
            concurrency: management_concurrency,
            ..
        } = &manifest.provides[1]
        else {
            panic!("second role must be the management surface");
        };

        assert_eq!(tool_concurrency, management_concurrency);
        assert_eq!(*tool_concurrency, Concurrency::StatelessParallel);
    }

    #[test]
    fn management_only_module_without_concurrency_reexports_as_serial() {
        let manifest = reexport_manifest("peer-fp", &management_only_module());

        assert!(matches!(
            &manifest.provides[0],
            ProviderRole::ManagementSurface {
                concurrency: Concurrency::Serial,
                ..
            }
        ));
    }

    #[test]
    fn class_a_rejects_the_whole_snapshot_above_the_module_cap() {
        let modules: Vec<_> = (0..=CLASS_A_MODULES_PER_PEER)
            .map(|index| {
                let mut module = tool_module();
                module.module_id = format!("module-{index}");
                module
            })
            .collect();

        assert_eq!(
            validate_class_a(&modules),
            Err(CatalogCapViolation {
                dimension: "modules_per_peer",
                observed: CLASS_A_MODULES_PER_PEER + 1,
                limit: CLASS_A_MODULES_PER_PEER,
            })
        );
        assert_eq!(
            modules.len(),
            CLASS_A_MODULES_PER_PEER + 1,
            "Class A rejects atomically instead of truncating the candidate"
        );
    }

    #[test]
    fn class_a_rejects_a_module_above_the_tool_cap() {
        let mut module = tool_module();
        module.tools = (0..=CLASS_A_TOOLS_PER_MODULE)
            .map(|index| {
                let mut tool = module.tools[0].clone();
                tool.name = format!("tool-{index}");
                tool
            })
            .collect();

        assert_eq!(
            validate_class_a(&[module]),
            Err(CatalogCapViolation {
                dimension: "tools_per_module",
                observed: CLASS_A_TOOLS_PER_MODULE + 1,
                limit: CLASS_A_TOOLS_PER_MODULE,
            })
        );
    }

    #[test]
    fn class_a_rejects_a_module_above_the_operation_cap() {
        let mut module = management_only_module();
        let operation = module.management.as_ref().unwrap().operations[0].clone();
        module.management.as_mut().unwrap().operations = (0..=CLASS_A_OPERATIONS_PER_MODULE)
            .map(|index| {
                let mut operation = operation.clone();
                operation.name = format!("operation-{index}");
                operation
            })
            .collect();

        assert_eq!(
            validate_class_a(&[module]),
            Err(CatalogCapViolation {
                dimension: "operations_per_module",
                observed: CLASS_A_OPERATIONS_PER_MODULE + 1,
                limit: CLASS_A_OPERATIONS_PER_MODULE,
            })
        );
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

        let translated = translate_snapshot(&body, CatalogNegotiation::default()).unwrap();
        assert_eq!(translated.len(), 1);
        assert!(translated.iter().all(|module| !reexportable(false, module)));
    }
}
