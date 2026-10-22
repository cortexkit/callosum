//! Allocation count of the WebSocket carrier's write path.
//!
//! Every outer record a relayed session sends goes through
//! `WsCarrier::poll_write` and `poll_flush`. The carrier copies the record
//! into its write buffer and hands that buffer to the WebSocket sink as one
//! binary message. If the buffer is moved out whole on each flush, the next
//! record starts from an empty buffer and allocates again, so a busy relayed
//! session pays one heap allocation per record. Reusing the buffer's storage
//! once the sink has copied the message out makes the steady state
//! allocation-free.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use fed_core::transport::WsCarrier;
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

thread_local! {
    /// (counting enabled, allocations seen) for the current thread only, so
    /// tests running in parallel on other threads do not disturb the count.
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

/// One well-formed outer record: a little-endian length prefix and a body.
fn record(body_len: usize) -> Vec<u8> {
    let mut bytes = (body_len as u32).to_le_bytes().to_vec();
    bytes.resize(4 + body_len, 0xA5);
    bytes
}

const RECORDS: usize = 1_000;

#[tokio::test(flavor = "current_thread")]
async fn steady_state_record_flushes_reuse_the_write_buffer() {
    // The production relay carrier is a client-role WebSocket. The transport
    // here discards writes and never yields reads, so only the carrier and the
    // WebSocket framing run.
    let io = tokio::io::join(tokio::io::empty(), tokio::io::sink());
    let socket = WebSocketStream::from_raw_socket(io, Role::Client, None).await;
    let mut carrier = WsCarrier::new(socket);

    // Record sizes vary the way Noise records do, from a small control frame
    // up to the largest record the carrier accepts.
    let sizes = [64, 1_500, 16_000, 65_535, 300, 9_000];
    let records: Vec<Vec<u8>> = sizes.iter().map(|size| record(*size)).collect();

    // Warm up: the first records grow the carrier's and the WebSocket's
    // buffers to the largest record size. Those allocations are expected.
    for record in records.iter().cycle().take(sizes.len() * 2) {
        carrier.write_all(record).await.unwrap();
        carrier.flush().await.unwrap();
    }

    ALLOCATIONS.with(|state| state.set((true, 0)));
    for record in records.iter().cycle().take(RECORDS) {
        carrier.write_all(record).await.unwrap();
        carrier.flush().await.unwrap();
    }
    let (_, allocations) = ALLOCATIONS.with(|state| state.replace((false, 0)));

    eprintln!("ws carrier: {allocations} allocations over {RECORDS} record flushes");
    assert!(
        allocations * 100 < RECORDS,
        "steady-state flushes must reuse the carrier's write buffer: \
         {allocations} allocations over {RECORDS} record flushes"
    );
}
