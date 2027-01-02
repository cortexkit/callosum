//! Allocation checks for catalog decoding and retained effect history.
//!
//! The catalog client decodes the whole local catalog on every refresh. It
//! used to parse the response into a `serde_json::Value` tree, patch it, and
//! decode the patched tree, which copies every key and string of the catalog
//! into an owned tree first. This test pins the cheaper decode against that
//! reference: same result, clearly fewer allocations.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
    time::{Duration, Instant},
};

use fed_core::{
    catalog::{translate_snapshot, CatalogNegotiation, RemoteModule},
    frame::EffectRef,
};
use fed_runtime::forwarder::{
    AdmissionDecision, CallMeta, EffectAdmission, EffectRegistry, RingAdmission,
};
use serde_json::json;
use subc_control::{CatalogEntry, ClientControlRequest, ClientControlResponse};
use subc_protocol::manifest::{
    Concurrency, ExecutionMode, ManagementOperation, ManagementOperationKind, ModuleManifest,
    ProviderRole, Tool,
};
use subc_protocol::{Flags, Frame, FrameType, Priority};

thread_local! {
    /// (counting enabled, allocations seen) for this thread only, so tests
    /// running in parallel on other threads do not disturb the count.
    static ALLOCATIONS: Cell<(bool, usize)> = const { Cell::new((false, 0)) };
    static CATALOG_BYTES: Cell<Option<ByteCounts>> = const { Cell::new(None) };
}

#[derive(Clone, Copy, Default)]
struct ByteCounts {
    live: isize,
    allocated: usize,
}

struct CountingAllocator;

fn note_allocation(size: usize, freed: usize) {
    let _ = ALLOCATIONS.try_with(|state| {
        let (enabled, count) = state.get();
        if enabled && size != 0 {
            state.set((enabled, count + 1));
        }
    });
    let _ = CATALOG_BYTES.try_with(|state| {
        if let Some(mut counts) = state.get() {
            counts.live += size as isize - freed as isize;
            counts.allocated += size;
            state.set(Some(counts));
        }
    });
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            note_allocation(layout.size(), 0);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            note_allocation(layout.size(), 0);
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if !pointer.is_null() {
            note_allocation(new_size, layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        note_allocation(0, layout.size());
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

fn live_bytes_during<T>(operation: impl FnOnce() -> T) -> (T, isize) {
    CATALOG_BYTES.with(|state| state.set(Some(ByteCounts::default())));
    let value = operation();
    let live = CATALOG_BYTES.with(|state| state.take().unwrap().live);
    (value, live)
}

#[test]
fn settled_registry_retained_bytes() {
    const CAPACITY: u64 = 4096;
    const SAMPLES: u64 = 100_000;
    let (registry, idle) = live_bytes_during(EffectRegistry::new);
    let admission = RingAdmission::with_tracker(registry);
    let mut calls: Vec<_> = (0..20)
        .map(|n| CallMeta {
            effect: EffectRef {
                incarnation: "00112233-4455-6677-8899-aabbccddeeff".into(),
                seq: 0,
            },
            on_behalf_of: Some(json!({"kind": "agent", "agent_id": format!("agent-{n}")})),
            mutating: Some(false),
            confirmed_watermark: None,
        })
        .collect();
    let mut settle = |seq: u64| {
        let call = &mut calls[(seq % 20) as usize];
        call.effect.seq = seq;
        admission
            .settle("peer", call, "response", b"ok", false)
            .unwrap();
    };
    let ((), history) = live_bytes_during(|| {
        for seq in 0..CAPACITY {
            settle(seq);
        }
    });
    eprintln!(
        "settled registry: {idle} idle bytes, {} full bytes",
        idle + history
    );

    if !cfg!(debug_assertions) {
        let mut insert_times = [Duration::ZERO; 5];
        for (sample, elapsed) in insert_times.iter_mut().enumerate() {
            let start = Instant::now();
            let first = CAPACITY + sample as u64 * SAMPLES;
            for seq in first..first + SAMPLES {
                settle(black_box(seq));
            }
            *elapsed = start.elapsed();
        }
        let mut replay_times = [Duration::ZERO; 5];
        for elapsed in &mut replay_times {
            let start = Instant::now();
            for n in 0..SAMPLES {
                let seq = 5 * SAMPLES + black_box(n % CAPACITY);
                let call = &mut calls[(seq % 20) as usize];
                call.effect.seq = seq;
                assert!(matches!(
                    black_box(admission.admit("peer", call)),
                    AdmissionDecision::Refuse {
                        code: "fed_duplicate_effect",
                        ..
                    }
                ));
            }
            *elapsed = start.elapsed();
        }
        insert_times.sort_unstable();
        replay_times.sort_unstable();
        eprintln!("100,000 full-ring settlements: {insert_times:?}; replays: {replay_times:?}");
    }

    assert!(
        (1..=512).contains(&idle),
        "new registry retains {idle} bytes"
    );
    // 64 KiB for 4,096 rows and about 24 KiB for the membership table;
    // allow for interned text and the registry without room for a second FIFO.
    assert!(
        (1..=100 * 1024).contains(&(idle + history)),
        "full registry retains {} bytes",
        idle + history
    );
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

fn busy_catalog() -> Vec<serde_json::Value> {
    (0..25)
        .map(|module| {
            let schema = json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "folder": {"type": "string", "description": "Folder relative to the workspace"},
                    "query": {"type": "string", "minLength": 1, "maxLength": 256},
                    "paging": {"type": "object", "properties": {
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                        "cursor": {"oneOf": [{"type": "string"}, {"type": "null"}]}
                    }},
                    "filters": {"type": "array", "maxItems": 20, "items": {
                        "type": "object", "required": ["field", "values"], "properties": {
                            "field": {"enum": ["name", "author", "created", "size"]},
                            "values": {"type": "array", "items": {"type": "string"}},
                            "match": {"enum": ["any", "all", "none"], "default": "any"}
                        }
                    }},
                    "sort": {"enum": ["newest", "oldest", "alphabetical"]}
                },
                "required": ["folder", "query"],
                "examples": [{"folder": "inbox", "query": "draft", "filters": [
                    {"field": "author", "values": ["Alice", "Bob"]}
                ]}],
            });
            let tools = (0..if module < 20 { 5 } else { 4 })
                .map(|tool| Tool {
                    name: format!("tool_{tool}"),
                    description: Some(format!("Search the workspace using index {tool}.")),
                    execution_mode: ExecutionMode::Pure,
                    schema: schema.clone(),
                })
                .collect();
            let tool_role = ProviderRole::ToolProvider {
                tools,
                identity_scope: vec![],
                concurrency: Concurrency::ModuleManaged,
                emits_push: false,
                sub_supervises: false,
            };
            let management = ProviderRole::ManagementSurface {
                operations: (0..56)
                    .map(|op| ManagementOperation {
                        name: format!("workspace.read_{op}"),
                        kind: ManagementOperationKind::Query,
                        description: Some(format!(
                            "Read workspace resource {op} and its metadata."
                        )),
                    })
                    .collect(),
                config_schema: schema,
                observability: vec![],
                identity_scope: vec![],
                concurrency: Concurrency::StatelessParallel,
            };
            let mut entry = CatalogEntry::new(
                format!("module_{module}"),
                vec![tool_role, management],
                vec![],
            );
            entry.incarnation = Some(format!("incarnation-{module}"));
            entry.spawn = Some(1);
            entry.effective_declarations_digest = Some(format!("declarations-{module}"));
            serde_json::to_value(entry).unwrap()
        })
        .collect()
}

const PEER: &str = "00000000000000000000000000000000";
type OldSizes = std::collections::HashMap<String, (RemoteModule, usize)>;

// Previously every preflight built SDK manifests, even on a hit in the size cache.
fn reference_peer_preflight(
    cache: &mut OldSizes,
    modules: &[RemoteModule],
) -> (usize, std::collections::HashMap<String, ModuleManifest>) {
    let mut previous = std::mem::take(cache);
    let mut manifests = std::collections::HashMap::new();
    let mut size = 2 + modules.len().saturating_sub(1);
    for module in modules {
        let manifest = fed_runtime::reexport::reexport_manifest(PEER, module);
        let entry = previous
            .remove(&module.module_id)
            .filter(|(old, _)| old == module)
            .unwrap_or_else(|| (module.clone(), serde_json::to_vec(&manifest).unwrap().len()));
        size += entry.1;
        manifests.insert(module.module_id.clone(), manifest);
        cache.insert(module.module_id.clone(), entry);
    }
    (size, manifests)
}

struct ReferenceRoles {
    _peer: Vec<ProviderRole>,
    _registered: Vec<ProviderRole>,
    _tool_history: std::collections::HashMap<String, ExecutionMode>,
    _operation_history: std::collections::HashMap<String, ManagementOperationKind>,
    _tool_offer: std::collections::HashMap<String, ExecutionMode>,
    _operation_offer: std::collections::HashMap<String, ManagementOperationKind>,
}

fn reference_roles(manifest: ModuleManifest) -> ReferenceRoles {
    let mut registered = manifest.provides.clone();
    let mut tools = std::collections::HashMap::new();
    let mut operations = std::collections::HashMap::new();
    for role in &mut registered {
        match role {
            ProviderRole::ToolProvider { tools: list, .. } => {
                tools.extend(
                    list.iter()
                        .map(|tool| (tool.name.clone(), tool.execution_mode)),
                );
                list.clear();
            }
            ProviderRole::ManagementSurface {
                operations: list, ..
            } => {
                operations.extend(list.iter().map(|op| (op.name.clone(), op.kind.clone())));
                list.clear();
            }
            _ => unreachable!("re-export role"),
        }
    }
    ReferenceRoles {
        _peer: manifest.provides,
        _registered: registered,
        _tool_offer: tools.clone(),
        _operation_offer: operations.clone(),
        _tool_history: tools,
        _operation_history: operations,
    }
}

#[test]
fn paired_catalog_retained_bytes_and_warm_preflight_time() {
    use fed_runtime::runtime::RetainedPeerCatalog;
    let entries: Vec<_> = busy_catalog().into_iter().map(|entry| {
        let tools = &entry["roles"][0];
        let management = &entry["roles"][1];
        json!({
            "module_id": entry["module_id"], "module_version":"1.0.0",
            "concurrency":"module_managed", "tools":tools["tools"],
            "management":{"operations":management["operations"],"config_schema":management["config_schema"]}
        })
    }).collect();
    let bytes = serde_json::to_vec(&json!({"modules":entries})).unwrap();
    let decode = || {
        translate_snapshot(
            &bytes,
            CatalogNegotiation {
                subscriptions: true,
            },
        )
        .unwrap()
    };
    let modules = decode();
    assert_eq!(modules.len(), 25);
    assert_eq!(
        modules
            .iter()
            .map(|module| module.tools.len())
            .sum::<usize>(),
        120
    );
    assert_eq!(
        modules
            .iter()
            .map(|module| module.management.as_ref().unwrap().operations.len())
            .sum::<usize>(),
        1400
    );

    let ((pending, mut cache, _applied), before) = live_bytes_during(|| {
        let pending = decode();
        let mut cache = OldSizes::new();
        let (_, manifests) = reference_peer_preflight(&mut cache, &pending);
        let applied = manifests
            .into_values()
            .map(reference_roles)
            .collect::<Vec<_>>();
        (pending, cache, applied)
    });
    let (mut catalog, after) = live_bytes_during(|| RetainedPeerCatalog::new(PEER, decode()));
    let (_sdk, sdk_roles) = live_bytes_during(|| {
        modules
            .iter()
            .map(|module| fed_runtime::reexport::reexport_manifest(PEER, module).provides)
            .collect::<Vec<_>>()
    });
    assert_eq!(
        reference_peer_preflight(&mut cache, &pending).0,
        catalog.preflight_again(PEER)
    );
    eprintln!("paired catalog retained: before {before} B, after {after} B, one SDK role-list copy {sdk_roles} B");
    assert!(
        after < 512 * 1024 && after * 2 < before,
        "paired catalog retained {after} B, before {before} B"
    );

    if !cfg!(debug_assertions) {
        let mut time = |compact: bool| {
            let start = Instant::now();
            for _ in 0..50 {
                if compact {
                    black_box(catalog.preflight_again(PEER));
                } else {
                    black_box(reference_peer_preflight(&mut cache, &pending));
                }
            }
            start.elapsed() / 50
        };
        let (mut old, mut new) = (Vec::new(), Vec::new());
        for round in 0..7 {
            if round % 2 == 0 {
                old.push(time(false));
                new.push(time(true));
            } else {
                new.push(time(true));
                old.push(time(false));
            }
        }
        old.sort_unstable();
        new.sort_unstable();
        eprintln!(
            "paired catalog unchanged preflight medians: {:?} before, {:?} after",
            old[3], new[3]
        );
        assert!(new[3] <= old[3], "unchanged preflight got slower");
    }
}

#[test]
fn catalog_read_retained_and_repeat_allocation_bytes() {
    use std::collections::BTreeMap;
    use subc_transport::{connection_file, read_frame, write_frame};

    let response = |modules| {
        serde_json::to_vec(&json!({
            "op":"catalog.list", "generation":7, "modules":modules, "subc_ops":["catalog.list"]
        }))
        .unwrap()
    };
    let modules = busy_catalog();
    let full = response(modules.clone());
    let filtered: BTreeMap<_, _> = modules
        .into_iter()
        .map(|mut entry| {
            let id = entry["module_id"].as_str().unwrap().to_owned();
            let operations: Vec<_> = (0..20)
                .map(|op| {
                    json!({"surface":"management", "name":format!("workspace.read_{op}"),
                           "audience":["phone", "app"], "title":format!("Read resource {op}"),
                           "description":"Read a resource from the current workspace."})
                })
                .collect();
            entry["effective_declarations"] =
                json!({"callosum":{"version":1,"phone_operations":operations}});
            (id, response(vec![entry]))
        })
        .collect();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let dir = std::env::temp_dir().join(format!("catalog-memory-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("connection.json");
    const KEY: [u8; connection_file::MIN_KEY_LEN] = [7; connection_file::MIN_KEY_LEN];
    const DAEMON: [u8; connection_file::DAEMON_ID_LEN] = [8; connection_file::DAEMON_ID_LEN];
    connection_file::write_atomic(
        &path,
        &connection_file::ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: Some(subc_protocol::PROTOCOL_VERSION),
            endpoints: vec![connection_file::Endpoint {
                host: address.ip().to_string(),
                port: address.port(),
            }],
            key: KEY.to_vec(),
            daemon_id: DAEMON,
            pid: std::process::id(),
            daemon_ver: "99.0.0".into(),
        },
    )
    .unwrap();

    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    // Keep daemon-side allocations out of the measured client's thread.
    let daemon = std::thread::spawn(move || {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            subc_transport::authenticate_server(
                &mut socket,
                &KEY,
                &DAEMON,
                "test",
                Duration::from_secs(30),
            )
            .await
            .unwrap();
            while let Some(request) = read_frame(&mut socket).await.unwrap() {
                let ClientControlRequest::CatalogList { module_id } =
                    serde_json::from_slice(&request.body).unwrap()
                else {
                    panic!("expected catalog.list");
                };
                let body = module_id.as_ref().map_or(&full, |id| &filtered[id]);
                let reply = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    0,
                    0,
                    request.header.corr,
                    body.clone(),
                )
                .unwrap();
                write_frame(&mut socket, &reply).await.unwrap();
            }
        });
    });

    let (first, second, rounds) = runtime().block_on(async {
        let client = fed_module::subc::CatalogClient::new(&path);
        CATALOG_BYTES.with(|state| state.set(Some(ByteCounts::default())));
        let mut latest = client.list().await.unwrap();
        let first = CATALOG_BYTES.with(|state| state.get().unwrap());
        latest = {
            let next = client.list().await.unwrap();
            drop(latest);
            next
        };
        let second = CATALOG_BYTES.with(|state| state.replace(None).unwrap());
        assert_eq!(latest.modules.len(), 25);
        assert_eq!(
            latest.modules.iter().map(|m| m.tools.len()).sum::<usize>(),
            120
        );
        assert_eq!(
            latest
                .modules
                .iter()
                .map(|m| m.management.as_ref().unwrap().operations.len())
                .sum::<usize>(),
            1400
        );
        assert_eq!(
            latest
                .phone_declarations
                .values()
                .map(|d| d.operations.len())
                .sum::<usize>(),
            500
        );

        let mut rounds = Vec::new();
        if !cfg!(debug_assertions) {
            for _ in 0..7 {
                let start = Instant::now();
                for _ in 0..20 {
                    latest = client.list().await.unwrap();
                    std::hint::black_box(&latest);
                }
                rounds.push(start.elapsed() / 20);
            }
        }
        (first, second, rounds)
    });
    daemon.join().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    let repeat = second.allocated - first.allocated;
    eprintln!("catalog bytes: first retained {}, second retained {}, repeat allocated {repeat}; release time/read by round: {rounds:?}", first.live, second.live);
    assert!(
        first.live <= 1024 * 1024,
        "first read retained {} bytes",
        first.live
    );
    assert!(
        second.live <= 1024 * 1024,
        "second read retained {} bytes",
        second.live
    );
    assert!(
        repeat <= 6_500 * 1024,
        "second read allocated {repeat} bytes"
    );
}
