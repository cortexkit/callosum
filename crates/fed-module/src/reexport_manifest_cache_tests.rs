//! The per-peer manifest size cache used by the catalog preflight.

use super::*;
use fed_core::catalog::{
    ManagementOp, ManagementSurface, RemoteTool, WireConcurrency, WireExecutionMode,
};
use serde_json::json;

const FINGERPRINT: &str = "abc123";

fn module(id: &str, tools: usize) -> RemoteModule {
    RemoteModule {
        module_id: id.to_string(),
        module_version: "1.0.0".to_string(),
        concurrency: Some(WireConcurrency::StatelessParallel),
        tools: (0..tools)
            .map(|tool| RemoteTool {
                name: format!("tool_{tool}"),
                description: Some(format!("Tool {tool}.")),
                execution_mode: WireExecutionMode::Pure,
                schema: json!({
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}},
                }),
            })
            .collect(),
        management: Some(ManagementSurface {
            operations: vec![
                ManagementOp {
                    name: "state.get".to_string(),
                    kind: WireOpKind::Query,
                },
                ManagementOp {
                    name: "state.reset".to_string(),
                    kind: WireOpKind::Mutate,
                },
            ],
            config_schema: json!({"type": "object"}),
        }),
    }
}

/// A module with a management surface and no tools.
fn management_only(id: &str) -> RemoteModule {
    RemoteModule {
        concurrency: None,
        tools: Vec::new(),
        ..module(id, 0)
    }
}

/// The byte count the preflight reported before it cached anything: the
/// length of every manifest serialized together as one JSON array.
fn serialized_array_len(modules: &[RemoteModule]) -> usize {
    let manifests: Vec<_> = modules
        .iter()
        .map(|module| reexport_manifest(FINGERPRINT, module))
        .collect();
    serde_json::to_vec(&manifests).unwrap().len()
}

/// Run one preflight and report its byte total, its manifests, and how many
/// manifests it serialized to measure them.
fn preflight(
    cache: &mut ManifestCache,
    modules: &[RemoteModule],
) -> (
    usize,
    std::collections::HashMap<String, ModuleManifest>,
    usize,
) {
    let before = manifest_sizings_for_test();
    let (bytes, manifests) = preflight_manifests(cache, FINGERPRINT, modules.iter()).unwrap();
    (bytes, manifests, manifest_sizings_for_test() - before)
}

#[test]
fn byte_total_matches_serializing_every_manifest_as_one_array() {
    for count in [0, 1, 2, 5] {
        let modules: Vec<_> = (0..count)
            .map(|index| module(&format!("module_{index}"), index * 3))
            .collect();
        let mut cache = ManifestCache::default();
        let (cold, manifests, _) = preflight(&mut cache, &modules);
        assert_eq!(
            cold,
            serialized_array_len(&modules),
            "{count} modules, cold"
        );
        assert_eq!(manifests.len(), count);
        let (warm, _, _) = preflight(&mut cache, &modules);
        assert_eq!(warm, cold, "{count} modules, cached");
    }
}

#[test]
fn an_unchanged_catalog_serializes_no_manifest_again() {
    let modules = vec![
        module("files", 4),
        module("quota", 0),
        management_only("board"),
    ];
    let mut cache = ManifestCache::default();
    let (first_bytes, first_manifests, first_sizings) = preflight(&mut cache, &modules);
    assert_eq!(first_sizings, modules.len());

    let (bytes, manifests, sizings) = preflight(&mut cache, &modules);
    assert_eq!(
        sizings, 0,
        "unchanged modules must reuse their measured size"
    );
    assert_eq!(bytes, first_bytes);
    assert_eq!(
        manifests, first_manifests,
        "every module still gets its manifest"
    );
}

/// Every input the manifest reads must be part of the cache key. The
/// management-only concurrency case matters in particular: the runtime's
/// module hash ignores concurrency when a module has no tools, yet the
/// management surface's manifest carries it.
#[test]
fn any_change_to_a_module_measures_it_again() {
    let base = vec![module("files", 3), management_only("board")];
    type Change = fn(&mut RemoteModule);
    let changes: [(&str, usize, Change); 9] = [
        ("version", 0, |m| m.module_version = "1.0.1".to_string()),
        ("tool concurrency", 0, |m| {
            m.concurrency = Some(WireConcurrency::Serial)
        }),
        ("tool execution mode", 0, |m| {
            m.tools[1].execution_mode = WireExecutionMode::Mutating
        }),
        ("tool schema", 0, |m| {
            m.tools[2].schema = json!({"type": "string"})
        }),
        ("tool description", 0, |m| m.tools[0].description = None),
        ("operation kind", 1, |m| {
            m.management.as_mut().unwrap().operations[0].kind = WireOpKind::Mutate
        }),
        ("operation added", 1, |m| {
            m.management
                .as_mut()
                .unwrap()
                .operations
                .push(ManagementOp {
                    name: "state.list".to_string(),
                    kind: WireOpKind::Query,
                })
        }),
        ("config schema", 1, |m| {
            m.management.as_mut().unwrap().config_schema = json!({"type": "array"})
        }),
        ("management-only concurrency", 1, |m| {
            m.concurrency = Some(WireConcurrency::ModuleManaged)
        }),
    ];
    for (name, index, change) in changes {
        let mut cache = ManifestCache::default();
        preflight(&mut cache, &base);
        let mut changed = base.clone();
        change(&mut changed[index]);
        assert_ne!(changed, base, "{name}: the change must alter the module");
        let (bytes, manifests, sizings) = preflight(&mut cache, &changed);
        assert_eq!(
            sizings, 1,
            "{name}: only the changed module is measured again"
        );
        assert_eq!(bytes, serialized_array_len(&changed), "{name}: byte total");
        assert_eq!(
            manifests[&changed[index].module_id],
            reexport_manifest(FINGERPRINT, &changed[index]),
            "{name}: manifest"
        );
    }
}

#[test]
fn the_cache_holds_only_the_latest_catalog() {
    let mut cache = ManifestCache::default();
    preflight(&mut cache, &[module("files", 2), module("quota", 1)]);
    assert_eq!(cache.entries.len(), 2);
    preflight(&mut cache, &[module("files", 2)]);
    assert_eq!(
        cache.entries.keys().collect::<Vec<_>>(),
        vec!["files"],
        "a module gone from the catalog must leave the cache"
    );
    // A module that returns after leaving is measured again.
    let (_, _, sizings) = preflight(&mut cache, &[module("files", 2), module("quota", 1)]);
    assert_eq!(sizings, 1);
}

#[test]
fn another_fingerprint_does_not_reuse_measured_sizes() {
    let modules = vec![module("files", 2)];
    let mut cache = ManifestCache::default();
    preflight(&mut cache, &modules);
    let before = manifest_sizings_for_test();
    let (bytes, _) = preflight_manifests(&mut cache, "longer-fingerprint", modules.iter()).unwrap();
    assert_eq!(manifest_sizings_for_test() - before, 1);
    let manifest = reexport_manifest("longer-fingerprint", &modules[0]);
    assert_eq!(bytes, serde_json::to_vec(&[manifest]).unwrap().len());
}

/// Measurement only, not a pass/fail check: times a preflight of a 64-module
/// catalog with an empty cache against one where every module is unchanged.
/// Run with `cargo test -p fed-module --lib manifest_preflight_timing --
/// --ignored --nocapture`.
#[test]
#[ignore = "timing measurement; run explicitly"]
fn manifest_preflight_timing() {
    let modules: Vec<_> = (0..64)
        .map(|index| module(&format!("module_{index}"), 40))
        .collect();
    let median = |warm: bool| {
        let mut samples: Vec<std::time::Duration> = (0..21)
            .map(|_| {
                let mut cache = ManifestCache::default();
                if warm {
                    preflight_manifests(&mut cache, FINGERPRINT, modules.iter()).unwrap();
                }
                let started = std::time::Instant::now();
                preflight_manifests(&mut cache, FINGERPRINT, modules.iter()).unwrap();
                started.elapsed()
            })
            .collect();
        samples.sort();
        samples[samples.len() / 2]
    };
    // The preflight as it was before the cache: build every manifest and
    // serialize them all into one buffer to measure it.
    let mut samples: Vec<std::time::Duration> = (0..21)
        .map(|_| {
            let started = std::time::Instant::now();
            let manifests: Vec<_> = modules
                .iter()
                .map(|module| {
                    (
                        module.module_id.clone(),
                        reexport_manifest(FINGERPRINT, module),
                    )
                })
                .collect();
            let refs: Vec<_> = manifests.iter().map(|(_, manifest)| manifest).collect();
            let bytes = serde_json::to_vec(&refs).unwrap().len();
            let map: std::collections::HashMap<_, _> = manifests.into_iter().collect();
            std::hint::black_box((bytes, map));
            started.elapsed()
        })
        .collect();
    samples.sort();
    let uncached = samples[samples.len() / 2];
    let cold = median(false);
    let unchanged = median(true);
    eprintln!(
        "preflight of 64 modules x 40 tools ({} bytes), median of 21: \
         without the cache {uncached:?}, first catalog {cold:?}, unchanged catalog {unchanged:?}",
        serialized_array_len(&modules)
    );
}
