use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use fed_core::{
    identity::DeviceKeypair,
    transport::{respond, MAX_NOISE_MESSAGE},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

thread_local! {
    static RECORD_BUFFERS: Cell<(bool, usize, usize)> = const { Cell::new((false, 0, 0)) };
}

struct RecordingAllocator;

unsafe impl GlobalAlloc for RecordingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() && layout.size() >= MAX_NOISE_MESSAGE {
            let _ = RECORD_BUFFERS.try_with(|state| {
                let (enabled, live, peak) = state.get();
                if enabled {
                    let live = live + layout.size();
                    state.set((enabled, live, peak.max(live)));
                }
            });
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if layout.size() >= MAX_NOISE_MESSAGE {
            let _ = RECORD_BUFFERS.try_with(|state| {
                let (enabled, live, peak) = state.get();
                if enabled {
                    state.set((enabled, live.saturating_sub(layout.size()), peak));
                }
            });
        }
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: RecordingAllocator = RecordingAllocator;

struct MalformedRecord {
    bytes: Vec<u8>,
    offset: usize,
}

impl AsyncRead for MalformedRecord {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = out.remaining().min(self.bytes.len() - self.offset);
        out.put_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MalformedRecord {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        panic!("malformed unauthenticated handshake must not write");
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn responder_pre_auth_has_at_most_one_outer_record_buffer() {
    let key = DeviceKeypair::generate().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut bytes = Vec::with_capacity(4 + MAX_NOISE_MESSAGE);
    bytes.extend_from_slice(&(MAX_NOISE_MESSAGE as u32).to_le_bytes());
    bytes.resize(4 + MAX_NOISE_MESSAGE, 0);
    let mut record = MalformedRecord { bytes, offset: 0 };
    // Record bytes and the runtime exist before tracking. Only buffers created
    // during this responder attempt contribute to its simultaneous scratch peak.
    let (result, peak) = runtime.block_on(async {
        RECORD_BUFFERS.with(|state| state.set((true, 0, 0)));
        let result = respond(&mut record, &key, &[]).await;
        let peak = RECORD_BUFFERS.with(|state| {
            let (_, _, peak) = state.get();
            state.set((false, 0, 0));
            peak
        });
        (result, peak)
    });
    assert!(result.is_err());
    assert!(
        peak <= MAX_NOISE_MESSAGE,
        "pre-auth simultaneous record/payload allocation exceeded one outer buffer: {peak} bytes"
    );
}
