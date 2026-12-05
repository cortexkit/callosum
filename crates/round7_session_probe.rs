use std::{sync::Arc, time::Duration};

use fed_core::{
    frame::{encode_frame, CallFrameKind, FedHeader},
    identity::DeviceKeypair,
    session::{
        bye_header, call_frame_header, exchange_hello, CloseReason, HelloParams, SessionDriver,
        SessionEvent, SessionHandle,
    },
    transport::{initiate, respond, NoiseSession},
};
use tokio::{io::DuplexStream, sync::mpsc::Receiver, task::JoinHandle, time::timeout};

const INC_A: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
const INC_B: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";
const GUARD: Duration = Duration::from_secs(30);

async fn pair() -> (DuplexStream, NoiseSession, SessionHandle, Receiver<SessionEvent>, JoinHandle<()>) {
    let (mut a, mut b) = tokio::io::duplex(16 * 1024);
    let alice = Arc::new(DeviceKeypair::generate().unwrap());
    let bob = Arc::new(DeviceKeypair::generate().unwrap());
    let pins = [alice.public()];
    let (na, nb) = tokio::join!(
        initiate(&mut a, alice, bob.public()),
        respond(&mut b, bob, &pins),
    );
    let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
    let params = |incarnation: &str| HelloParams {
        max_body_bytes: 4096,
        max_in_flight: 64,
        max_subscriptions: 0,
        keepalive_interval_ms: 60_000,
        incarnation: incarnation.into(),
        ledger_epoch: incarnation.into(),
        device_name: "in-memory regression peer".into(),
        features: vec![],
        connection_attempt_id: None,
    };
    let (pa, pb) = (params(INC_A), params(INC_B));
    let (ra, rb) = tokio::join!(
        exchange_hello(&mut a, &mut na, &pa),
        exchange_hello(&mut b, &mut nb, &pb),
    );
    ra.unwrap();
    let (driver, handle, events) = SessionDriver::new(b, nb, rb.unwrap(), pb);
    (a, na, handle, events, tokio::spawn(driver.run()))
}

fn terminal(seq: u64, body: &[u8]) -> Vec<u8> {
    encode_frame(
        &call_frame_header(INC_B, seq, CallFrameKind::Response.as_str(), false, true, false),
        body,
    )
    .unwrap()
}

#[tokio::test]
async fn terminal_prefix_is_independent_of_noise_record_boundaries() {
    for coalesced in [false, true] {
        let (mut wire, mut noise, _handle, mut events, task) = pair().await;
        let mut reply = terminal(1, b"result");
        if coalesced {
            reply.extend_from_slice(&0u32.to_le_bytes());
        }
        noise.send_chunk(&mut wire, &reply).await.unwrap();
        if !coalesced {
            noise.send_chunk(&mut wire, &0u32.to_le_bytes()).await.unwrap();
        }
        let first = timeout(GUARD, events.recv()).await.unwrap();
        assert!(
            matches!(&first, Some(SessionEvent::Frame(frame)) if frame.body == b"result"),
            "coalesced={coalesced}: first event was {first:?}",
        );
        assert!(matches!(
            timeout(GUARD, events.recv()).await.unwrap(),
            Some(SessionEvent::Closed(CloseReason::Violation { .. }))
        ));
        timeout(GUARD, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn peer_bye_is_not_reclassified_by_trailing_bytes_in_its_record() {
    let (mut wire, mut noise, _handle, mut events, task) = pair().await;
    let mut frame = encode_frame(&bye_header("fed_rekey", ""), &[]).unwrap();
    frame.extend_from_slice(&0u32.to_le_bytes());
    noise.send_chunk(&mut wire, &frame).await.unwrap();
    let first = timeout(GUARD, events.recv()).await.unwrap();
    assert!(matches!(&first, Some(SessionEvent::Closed(CloseReason::PeerBye { code })) if code == "fed_rekey"), "first event was {first:?}");
    timeout(GUARD, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn stopped_consumer_retains_a_full_reply_window_in_the_event_queue() {
    let (mut wire, mut noise, _handle, mut events, task) = pair().await;
    let body = vec![b'x'; 4096];
    for seq in 1..=64 {
        noise.send_chunk(&mut wire, &terminal(seq, &body)).await.unwrap();
    }
    let bye = encode_frame(&bye_header("fed_goodbye", ""), &[]).unwrap();
    noise.send_chunk(&mut wire, &bye).await.unwrap();
    timeout(GUARD, task).await.unwrap().unwrap();
    assert_eq!(events.len(), 65);
    let mut bytes = 0;
    while let Ok(event) = events.try_recv() {
        if let SessionEvent::Frame(frame) = event {
            assert!(matches!(frame.header, FedHeader::CallFrame { .. }));
            bytes += frame.body.len();
        }
    }
    assert_eq!(bytes, 64 * 4096);
    println!("{bytes} body bytes retained in 64 events before the application read any event");
}
