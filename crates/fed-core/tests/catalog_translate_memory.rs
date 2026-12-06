//! Peak heap of translating a peer's catalog snapshot.
//!
//! `translate_snapshot` parses the body into a JSON document it owns. Tool
//! schemas and management config schemas are module-authored and make up most
//! of a large catalog, so copying them out of the document instead of moving
//! them holds two copies of the bulk of the catalog at once. The parse itself
//! is bounded only by the 1 MiB catalog body cap (fed-wire §7.2 Class A);
//! translation should add little on top of it.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use fed_core::catalog::{translate_snapshot, CatalogNegotiation};

thread_local! {
    /// (measuring, bytes live now, peak bytes live) for the current thread
    /// only, so tests on other threads do not disturb the measurement.
    static HEAP: Cell<(bool, isize, isize)> = const { Cell::new((false, 0, 0)) };
}

fn note(delta: isize) {
    let _ = HEAP.try_with(|state| {
        let (measuring, live, peak) = state.get();
        if measuring {
            let live = live + delta;
            state.set((measuring, live, peak.max(live)));
        }
    });
}

struct PeakAllocator;

unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size() as isize);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size as isize - layout.size() as isize);
        unsafe { System.realloc(pointer, layout, new_size) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        note(-(layout.size() as isize));
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

/// The peak heap `run` reaches above what was live when it started.
fn peak_of<T>(run: impl FnOnce() -> T) -> (T, usize) {
    HEAP.with(|state| state.set((true, 0, 0)));
    let out = run();
    let (_, _, peak) = HEAP.with(|state| state.replace((false, 0, 0)));
    (out, peak as usize)
}

/// A catalog just under the 1 MiB cap whose bulk is one tool schema and one
/// management config schema, each made of many small JSON values.
fn schema_heavy_catalog() -> String {
    let schema = |len: usize| {
        let mut schema = String::from("[");
        while schema.len() < len {
            schema.push_str("[],");
        }
        schema.push_str("[]]");
        schema
    };
    let body = format!(
        r#"{{"modules":[{{"module_id":"m","module_version":"1","concurrency":"serial","tools":[{{"name":"t","execution_mode":"pure","schema":{}}}],"management":{{"operations":[{{"name":"usage.get","kind":"query"}}],"config_schema":{}}}}}]}}"#,
        schema(500_000),
        schema(500_000)
    );
    assert!(body.len() <= 1_048_576);
    body
}

#[test]
fn translation_moves_schemas_out_of_the_parsed_document() {
    let body = schema_heavy_catalog();
    let (_, parse_peak) = peak_of(|| fed_core::strict_json::parse(body.as_bytes()).unwrap());
    let (modules, translate_peak) =
        peak_of(|| translate_snapshot(body.as_bytes(), CatalogNegotiation::default()).unwrap());
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].tools.len(), 1);
    assert!(modules[0].management.is_some());
    // Copying the schemas while the document is alive costs about two thirds
    // of the parse again; moving them costs almost nothing. A quarter leaves
    // room for allocator and module bookkeeping without admitting a copy.
    assert!(
        translate_peak <= parse_peak + parse_peak / 4,
        "translating peaked at {translate_peak} bytes against {parse_peak} for the parse alone"
    );
}
