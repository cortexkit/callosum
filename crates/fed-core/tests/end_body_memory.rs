//! Peak heap of receiving an `end {reason:"module_error"}` frame.
//!
//! fed-wire §5.1 note 2 requires that body to be a §5.0 strict-JSON object
//! with a string `code` and an optional string `message`; its `detail` may be
//! any JSON. The receiver only has to check those rules, not keep the
//! document. Building the whole document as a JSON tree costs many times the
//! body for a peer that fills `detail` with small values, and a body may be as
//! large as the receiver's negotiated `max_body_bytes`.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use fed_core::frame::{encode_frame, FrameAssembler, FrameError};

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

const END_HEADER: &[u8] = br#"{"type":"end","id":1,"reason":"module_error"}"#;
const MAX_BODY: usize = 4 * 1024 * 1024;

/// A module error body just under `MAX_BODY` whose `detail` is many small
/// JSON values.
fn error_body(code: &str) -> Vec<u8> {
    let mut body = format!(r#"{{"code":"{code}","message":"m","detail":["#);
    while body.len() < MAX_BODY - 16 {
        body.push_str("[],");
    }
    body.push_str("[]]}");
    body.into_bytes()
}

#[test]
fn module_error_body_is_checked_without_building_a_json_tree() {
    let frame = encode_frame(END_HEADER, &error_body("module_failed")).unwrap();
    let mut assembler = FrameAssembler::new(MAX_BODY);
    let (frames, peak) = peak_of(|| assembler.feed(&frame).unwrap());
    assert_eq!(frames.len(), 1);
    // The assembler keeps the body itself, about 1x. A JSON tree of this
    // body is about 16x; checking it without one adds next to nothing.
    assert!(
        peak <= 2 * MAX_BODY,
        "receiving a {MAX_BODY}-byte module error peaked at {peak} bytes"
    );
}

#[test]
fn a_large_module_error_body_still_gets_every_strict_check() {
    let mut body = error_body("module_failed");
    // A duplicate key deep inside `detail` is still a violation.
    let at = body.len() - 2;
    body.splice(at..at, br#",{"x":1,"x":2}"#.iter().copied());
    let frame = encode_frame(END_HEADER, &body).unwrap();
    // The inserted object takes the body a few bytes past `MAX_BODY`.
    assert!(matches!(
        FrameAssembler::new(2 * MAX_BODY).feed(&frame),
        Err(FrameError::Header(_))
    ));

    let frame = encode_frame(END_HEADER, &error_body("")).unwrap();
    assert!(matches!(
        FrameAssembler::new(MAX_BODY).feed(&frame),
        Err(FrameError::Header(_))
    ));
}
