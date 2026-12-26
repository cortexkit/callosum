//! Silent connections must not be able to starve the listener's half-open
//! slots: the per-source cap keeps a few sources from filling the
//! process-wide cap, and the preface timeout frees a silent connection's
//! slots long before the handshake timeout.
//!
//! These tests run on tokio's paused clock with in-memory duplex streams, so
//! time moves only in the steps each test takes (or jumps to the next pending
//! timer when every task is idle), never with the wall clock.

use super::*;
use crate::reachability::ProbeWatch;
use crate::runtime::{
    inspect_listener_stream, ListenerHandshakeError, LISTENER_HALF_OPEN_CAP,
    LISTENER_PREFACE_TIMEOUT, LISTENER_SOURCE_HALF_OPEN_CAP, MSG1_RATE_BURST, MSG1_RATE_PER_MINUTE,
    MSG1_SOURCE_TABLE_CAP,
};
use fed_core::identity::DeviceKeypair;
use fed_core::transport::{initiate, HANDSHAKE_TIMEOUT};
use std::net::Ipv4Addr;
use tokio::io::{duplex, DuplexStream};
use tokio::task::JoinHandle;

fn production_limits() -> SourceLimits {
    SourceLimits::new(
        LISTENER_SOURCE_HALF_OPEN_CAP,
        MSG1_RATE_PER_MINUTE,
        MSG1_RATE_BURST,
        MSG1_SOURCE_TABLE_CAP,
    )
}

fn source(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, n))
}

/// A connected in-memory pair: the listener's side and the dialer's side.
fn stream_pair() -> (DuplexStream, DuplexStream) {
    duplex(4096)
}

/// Admit connections from `from` until the listener refuses one, keeping
/// every admitted slot and permit alive. Returns how many were admitted.
fn fill_from(
    from: IpAddr,
    limits: &SourceLimits,
    half_open: &Arc<Semaphore>,
    held: &mut Vec<(SourceSlot, OwnedSemaphorePermit)>,
) -> usize {
    let mut admitted = 0;
    while let Some(((), slot, permit)) = admit_inbound((), from, limits, half_open, Instant::now())
    {
        held.push((slot, permit));
        admitted += 1;
    }
    admitted
}

/// The phone-facing boundary: one source may hold exactly 5 half-open
/// connections, enough for a phone that TCP-probes 5 candidate addresses in
/// parallel; the 6th is refused.
#[tokio::test(start_paused = true)]
async fn per_source_cap_admits_five_and_refuses_the_sixth() {
    let limits = production_limits();
    let half_open = Arc::new(Semaphore::new(LISTENER_HALF_OPEN_CAP));
    let phone = source(10);

    let held: Vec<_> = (1..=5)
        .map(|n| {
            admit_inbound((), phone, &limits, &half_open, Instant::now())
                .unwrap_or_else(|| panic!("parallel probe {n} of 5 must be admitted"))
        })
        .collect();
    assert!(
        admit_inbound((), phone, &limits, &half_open, Instant::now()).is_none(),
        "a 6th half-open connection from one source must be refused"
    );
    assert_eq!(held.len(), 5);
    assert_eq!(LISTENER_SOURCE_HALF_OPEN_CAP, 5);
}

/// Four sources parking as many silent connections as they are allowed still
/// leave process-wide slots for a fifth, well-behaved source.
#[tokio::test(start_paused = true)]
async fn four_silent_sources_cannot_take_every_half_open_slot() {
    let limits = production_limits();
    let half_open = Arc::new(Semaphore::new(LISTENER_HALF_OPEN_CAP));
    let mut held = Vec::new();
    for n in 1..=4 {
        fill_from(source(n), &limits, &half_open, &mut held);
    }
    assert!(
        half_open.available_permits() > 0,
        "four silent sources hold all {LISTENER_HALF_OPEN_CAP} half-open slots"
    );
    assert!(
        admit_inbound((), source(99), &limits, &half_open, Instant::now()).is_some(),
        "a well-behaved fifth source must still be admitted"
    );
}

/// Run one admitted connection's preface inspection the way the listener's
/// per-connection task does, holding its slot and permit until it ends.
/// Resolves to whether the inspection ended on the preface timeout.
fn spawn_silent_inspection(
    stream: DuplexStream,
    slot: SourceSlot,
    permit: OwnedSemaphorePermit,
    keypair: Arc<DeviceKeypair>,
    watch: ProbeWatch,
) -> JoinHandle<bool> {
    tokio::spawn(async move {
        let _permit = permit;
        let result = inspect_listener_stream(stream, &keypair, &[], &watch, &slot, None).await;
        matches!(
            result,
            Err(ListenerHandshakeError::Preface(ref error))
                if error.kind() == std::io::ErrorKind::TimedOut
        )
    })
}

/// Silent sources that take every half-open slot hold them only until the
/// preface timeout: after that a well-behaved peer is admitted and completes
/// its handshake, well inside the 10 s handshake timeout, which without the
/// preface timeout is all that would bound how long the slots are held.
#[tokio::test(start_paused = true)]
async fn silent_sources_release_every_slot_at_the_preface_timeout() {
    let limits = production_limits();
    let half_open = Arc::new(Semaphore::new(LISTENER_HALF_OPEN_CAP));
    let local = Arc::new(DeviceKeypair::generate().unwrap());
    let watch = ProbeWatch::default();
    let start = Instant::now();

    // As many silent sources as it takes to hold every process-wide slot.
    let mut silent_dialers = Vec::new();
    let mut inspections = Vec::new();
    let mut n = 0;
    while half_open.available_permits() > 0 {
        n += 1;
        loop {
            let (server, dialer) = stream_pair();
            let Some((server, slot, permit)) =
                admit_inbound(server, source(n), &limits, &half_open, start)
            else {
                break;
            };
            silent_dialers.push(dialer);
            inspections.push(spawn_silent_inspection(
                server,
                slot,
                permit,
                Arc::clone(&local),
                watch.clone(),
            ));
        }
    }
    assert_eq!(inspections.len(), LISTENER_HALF_OPEN_CAP);
    // Let every inspection start waiting for its first record.
    tokio::task::yield_now().await;

    let peer = DeviceKeypair::generate().unwrap();
    let well_behaved = source(200);
    assert!(
        admit_inbound((), well_behaved, &limits, &half_open, Instant::now()).is_none(),
        "the silent sources hold every half-open slot"
    );

    // Just short of the preface timeout the silent connections still hold
    // their slots: a slow first record is not cut early.
    tokio::time::advance(LISTENER_PREFACE_TIMEOUT - Duration::from_millis(1)).await;
    assert!(
        admit_inbound((), well_behaved, &limits, &half_open, Instant::now()).is_none(),
        "slots are released before the preface timeout"
    );

    // At the preface timeout every silent connection is closed. The wait is
    // bounded short of the handshake timeout, so a listener that held the
    // slots until then fails here instead of passing late.
    tokio::time::advance(Duration::from_millis(1)).await;
    let closed = tokio::time::timeout(HANDSHAKE_TIMEOUT - LISTENER_PREFACE_TIMEOUT, async {
        let mut timed_out = 0;
        for inspection in inspections {
            if inspection.await.expect("inspection task") {
                timed_out += 1;
            }
        }
        timed_out
    })
    .await
    .expect("silent connections still hold their half-open slots after the preface timeout");
    assert_eq!(
        closed, LISTENER_HALF_OPEN_CAP,
        "every silent connection ends on the preface timeout"
    );
    assert_eq!(half_open.available_permits(), LISTENER_HALF_OPEN_CAP);
    drop(silent_dialers);

    // The well-behaved peer is now admitted and completes a pinned handshake.
    let (server, mut dialer) = stream_pair();
    let (server, slot, _permit) =
        admit_inbound(server, well_behaved, &limits, &half_open, Instant::now())
            .expect("a well-behaved source is admitted once the silent slots are freed");
    let (local_public, peer_public) = (local.public(), peer.public());
    let dial = tokio::spawn(async move {
        initiate(&mut dialer, std::sync::Arc::new(peer.clone()), local_public).await
    });
    let accepted =
        inspect_listener_stream(server, &local, &[peer_public], &watch, &slot, None).await;
    assert!(
        matches!(accepted, Ok(Some(_))),
        "the well-behaved peer's handshake must complete"
    );
    dial.await.unwrap().expect("dialer completes the handshake");
    assert!(
        Instant::now().duration_since(start) < HANDSHAKE_TIMEOUT,
        "the well-behaved peer must be served before a 10 s handshake-timeout hold would have ended"
    );
}

/// A legitimate msg1 that arrives late, here 2.5 s after accept (a lossy
/// cellular path where the first segment waited for TCP's retransmission
/// timeout), still reaches the handshake and completes: the preface timeout
/// must exceed any plausible msg1 arrival, and stays well inside the 10 s
/// handshake budget.
#[tokio::test(start_paused = true)]
async fn late_but_legitimate_msg1_still_completes_the_handshake() {
    assert!(
        LISTENER_PREFACE_TIMEOUT * 2 < HANDSHAKE_TIMEOUT,
        "the preface timeout must stay well inside the handshake timeout"
    );
    let late_msg1 = Duration::from_millis(2500);
    let limits = production_limits();
    let half_open = Arc::new(Semaphore::new(LISTENER_HALF_OPEN_CAP));
    let local = DeviceKeypair::generate().unwrap();
    let peer = DeviceKeypair::generate().unwrap();
    let (local_public, peer_public) = (local.public(), peer.public());
    let (server, mut dialer) = stream_pair();
    let (server, slot, _permit) =
        admit_inbound(server, source(30), &limits, &half_open, Instant::now()).unwrap();

    let dial = tokio::spawn(async move {
        tokio::time::sleep(late_msg1).await;
        initiate(&mut dialer, std::sync::Arc::new(peer.clone()), local_public).await
    });
    let start = Instant::now();
    let accepted = inspect_listener_stream(
        server,
        &std::sync::Arc::new(local.clone()),
        &[peer_public],
        &ProbeWatch::default(),
        &slot,
        None,
    )
    .await;
    assert!(
        matches!(accepted, Ok(Some(_))),
        "a msg1 arriving {late_msg1:?} after accept must reach the handshake"
    );
    assert!(Instant::now().duration_since(start) >= late_msg1);
    dial.await.unwrap().expect("dialer completes the handshake");
}
