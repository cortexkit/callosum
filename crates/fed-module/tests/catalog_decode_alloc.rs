//! Allocation count of decoding a `catalog.list` response.
//!
//! The catalog client decodes the whole local catalog on every refresh. It
//! used to parse the response into a `serde_json::Value` tree, patch it, and
//! decode the patched tree, which copies every key and string of the catalog
//! into an owned tree first. This test pins the cheaper decode against that
//! reference: same result, clearly fewer allocations.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use serde_json::json;
use subc_control::{CatalogEntry, ClientControlResponse};
use subc_protocol::manifest::{
    Concurrency, ExecutionMode, ManagementOperation, ManagementOperationKind, ProviderRole, Tool,
};

thread_local! {
    /// (counting enabled, allocations seen) for this thread only, so tests
    /// running in parallel on other threads do not disturb the count.
    static ALLOCATIONS: Cell<(bool, usize)> = const { Cell::new((false, 0)) };
}

struct CountingAllocator;

fn note_allocation() {
    let _ = ALLOCATIONS.try_with(|state| {
        let (enabled, count) = state.get();
        if enabled {
            state.set((enabled, count + 1));
        }
    });
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        unsafe { System.realloc(pointer, layout, new_size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations_during<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    ALLOCATIONS.with(|state| state.set((true, 0)));
    let value = operation();
    let (_, allocations) = ALLOCATIONS.with(|state| state.replace((false, 0)));
    (value, allocations)
}

/// A catalog shaped like a busy machine's: 24 modules with 20 tools each and
/// a management surface. Every other management surface omits its
/// concurrency, which must decode as serial.
fn catalog_body() -> Vec<u8> {
    let modules: Vec<serde_json::Value> = (0..24)
        .map(|module| {
            let tools = (0..20)
                .map(|tool| Tool {
                    name: format!("tool_{tool}"),
                    description: Some(format!("Tool {tool} of module {module}.")),
                    execution_mode: ExecutionMode::Pure,
                    schema: json!({
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "description": "File path."},
                            "limit": {"type": "integer", "minimum": 1},
                            "recursive": {"type": "boolean"},
                        },
                        "required": ["path"],
                    }),
                })
                .collect();
            let management = ProviderRole::ManagementSurface {
                operations: (0..4)
                    .map(|operation| ManagementOperation {
                        name: format!("state.op_{operation}"),
                        kind: ManagementOperationKind::Query,
                        description: Some("Read state.".to_string()),
                    })
                    .collect(),
                config_schema: json!({"type": "object"}),
                observability: vec![],
                identity_scope: vec![],
                concurrency: Concurrency::StatelessParallel,
            };
            let tool_role = ProviderRole::ToolProvider {
                tools,
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
                emits_push: false,
                sub_supervises: false,
            };
            let mut entry = serde_json::to_value(CatalogEntry::new(
                format!("module_{module}"),
                vec![tool_role, management],
                vec![],
            ))
            .unwrap();
            if module % 2 == 0 {
                entry["roles"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("concurrency");
            }
            entry
        })
        .collect();
    serde_json::to_vec(&json!({
        "op": "catalog.list",
        "generation": 7,
        "modules": modules,
        "subc_ops": ["catalog.list"],
    }))
    .unwrap()
}

/// The earlier decode, kept as the reference: parse to a `Value`, insert
/// `"serial"` where a management surface omits concurrency, decode the tree.
fn reference_decode(body: &[u8]) -> ClientControlResponse {
    let mut response: serde_json::Value = serde_json::from_slice(body).unwrap();
    for module in response["modules"].as_array_mut().unwrap() {
        for role in module["roles"].as_array_mut().unwrap() {
            if role["role"] == "management_surface" {
                role.as_object_mut()
                    .unwrap()
                    .entry("concurrency")
                    .or_insert(json!("serial"));
            }
        }
    }
    serde_json::from_value(response).unwrap()
}

#[test]
fn catalog_decode_does_not_build_an_owned_json_tree() {
    let body = catalog_body();
    // One untracked run of each first, so lazily initialised state inside
    // either path is not charged to the measured run.
    let _ = reference_decode(&body);
    let _ = fed_module::subc::decode_catalog_response(&body).unwrap();

    let (reference, reference_allocations) = allocations_during(|| reference_decode(&body));
    let (decoded, decoded_allocations) =
        allocations_during(|| fed_module::subc::decode_catalog_response(&body).unwrap());

    assert_eq!(decoded, reference, "both decodes must agree");
    let ClientControlResponse::CatalogList { modules, .. } = &decoded else {
        panic!("catalog.list response expected");
    };
    let management: Vec<&Concurrency> = modules
        .iter()
        .map(|entry| match &entry.roles[1] {
            ProviderRole::ManagementSurface { concurrency, .. } => concurrency,
            other => panic!("management surface expected, got {other:?}"),
        })
        .collect();
    assert_eq!(management[0], &Concurrency::Serial);
    assert_eq!(management[1], &Concurrency::StatelessParallel);

    eprintln!(
        "catalog.list decode of {} bytes: {reference_allocations} allocations through a Value \
         tree, {decoded_allocations} decoding directly",
        body.len()
    );
    assert!(
        decoded_allocations * 4 < reference_allocations * 3,
        "decoding must not build an owned JSON tree first: {decoded_allocations} allocations \
         against {reference_allocations} for the Value-tree reference"
    );
}
