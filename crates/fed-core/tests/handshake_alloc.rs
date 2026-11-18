use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use fed_core::{
    identity::DeviceKeypair,
    transport::{initiate, respond, TransportError, MAX_NOISE_MESSAGE},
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
    allow_msg1_write: bool,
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
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(self.allow_msg1_write, "malformed msg1 must not elicit msg2");
        Poll::Ready(Ok(bytes.len()))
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
    let mut record = MalformedRecord {
        bytes,
        offset: 0,
        allow_msg1_write: false,
    };
    // Record bytes and the runtime exist before tracking. Only buffers created
    // during this responder attempt contribute to its simultaneous scratch peak.
    let (result, peak) = runtime.block_on(async {
        RECORD_BUFFERS.with(|state| state.set((true, 0, 0)));
        let result = respond(&mut record, std::sync::Arc::new(key.clone()), &[]).await;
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

fn malformed_record(length: usize, allow_msg1_write: bool) -> MalformedRecord {
    let mut bytes = (length as u32).to_le_bytes().to_vec();
    bytes.resize(4 + length, 0);
    MalformedRecord {
        bytes,
        offset: 0,
        allow_msg1_write,
    }
}

#[tokio::test]
async fn msg1_wrong_lengths_are_refused_before_reading_or_allocating_record() {
    let key = DeviceKeypair::generate().unwrap();
    for length in [95, 97, MAX_NOISE_MESSAGE] {
        let mut record = malformed_record(length, false);
        RECORD_BUFFERS.with(|state| state.set((true, 0, 0)));
        let result = respond(&mut record, std::sync::Arc::new(key.clone()), &[]).await;
        let (_, _, peak) = RECORD_BUFFERS.with(|state| state.replace((false, 0, 0)));
        assert!(
            matches!(
                result,
                Err(TransportError::HandshakeRecordLength { expected: 96, declared })
                    if declared == length
            ),
            "wrong msg1 length must be refused at its prefix: {result:?}"
        );
        assert_eq!(
            record.offset, 4,
            "wrong msg1 length must not read record data"
        );
        assert_eq!(
            peak, 0,
            "wrong msg1 length must not allocate an outer buffer"
        );
    }
}

#[tokio::test]
async fn msg2_wrong_lengths_are_refused_before_reading_or_allocating_record() {
    let local = DeviceKeypair::generate().unwrap();
    let remote = DeviceKeypair::generate().unwrap();
    for length in [47, 49, MAX_NOISE_MESSAGE] {
        let mut record = malformed_record(length, true);
        RECORD_BUFFERS.with(|state| state.set((true, 0, 0)));
        let result = initiate(
            &mut record,
            std::sync::Arc::new(local.clone()),
            remote.public(),
        )
        .await;
        let (_, _, peak) = RECORD_BUFFERS.with(|state| state.replace((false, 0, 0)));
        assert!(
            matches!(
                result,
                Err(TransportError::HandshakeRecordLength { expected: 48, declared })
                    if declared == length
            ),
            "wrong msg2 length must be refused at its prefix: {result:?}"
        );
        assert_eq!(
            record.offset, 4,
            "wrong msg2 length must not read record data"
        );
        assert_eq!(
            peak, 0,
            "wrong msg2 length must not allocate an outer buffer"
        );
    }
}

#[tokio::test]
async fn empty_payload_96_and_48_byte_handshake_still_authenticates_both_peers() {
    let local = DeviceKeypair::generate().unwrap();
    let remote = DeviceKeypair::generate().unwrap();
    let pins = [local.public()];
    let (mut a, mut b) = tokio::io::duplex(256);
    let (initiator, responder) = tokio::join!(
        initiate(&mut a, std::sync::Arc::new(local.clone()), remote.public()),
        respond(&mut b, std::sync::Arc::new(remote.clone()), &pins),
    );
    assert_eq!(initiator.unwrap().peer_static(), remote.public());
    assert_eq!(responder.unwrap().peer_static(), local.public());
}
