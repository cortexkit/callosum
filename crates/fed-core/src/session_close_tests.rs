// How the session driver ends a session and what it reports, and how the
// hello exchange hands over to the driver. Included into `session.rs`'s test
// module, so it shares that module's helpers.

/// Every frame the peer can read from `peer` until the driver's end of the
/// pipe is closed.
async fn frames_written_to(peer: &mut TestStream, noise: &mut NoiseSession) -> Vec<FedFrame> {
    let mut assembler = FrameAssembler::new(32 * 1024 * 1024);
    let mut frames = Vec::new();
    while let Ok(record) = read_outer_record(peer).await {
        frames.extend(
            assembler
                .feed(&noise.decrypt_message(&record).unwrap())
                .unwrap(),
        );
    }
    frames
}

/// A rotation bye accepted while the driver waits for catalog credit must not
/// cut short the frame it is writing: that frame is finished, then the bye is
/// sent, and only then does the session end.
#[tokio::test(start_paused = true)]
async fn local_bye_during_credit_wait_finishes_the_frame_in_flight_then_sends_the_bye() {
    let (driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
    let held = driver
        .catalog_credits
        .acquire(&driver.peer_catalog_slot, 1)
        .await;
    script.lock().unwrap().block_writes = true;
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    script_record(
        &script,
        &mut noise,
        &encode_frame(&catalog_header(1), b"held").unwrap(),
    );
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    // A terminal spanning several records, so the close lands mid-frame.
    let body = vec![b'x'; MAX_PLAINTEXT * 2];
    handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: body.clone(),
        })
        .await
        .unwrap();
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    // The credit wait still admits commands, so this bye is taken at once.
    handle.bye("fed_rekey").await.unwrap();
    assert!(
        futures_util::poll!(run.as_mut()).is_pending(),
        "the close must wait for the frame already being written"
    );
    assert!(handle.is_closed(), "the bye closes command admission");
    // Unblocking registers no wake-up; poll the driver directly.
    script.lock().unwrap().block_writes = false;
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert!(
        matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_rekey")
    );
    let frames = frames_written_to(&mut peer, &mut noise).await;
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert!(matches!(frames[0].header, FedHeader::CallFrame { .. }));
    assert_eq!(frames[0].body, body, "the frame in flight is finished whole");
    assert!(matches!(&frames[1].header, FedHeader::Bye { code, .. } if code == "fed_rekey"));
    drop(held);
}

/// A local close whose bye cannot be written does not report `LocalBye`,
/// which promises the peer was told.
#[tokio::test(start_paused = true)]
async fn bye_that_cannot_be_written_reports_local_close() {
    let (driver, handle, mut events, peer, _noise, _script) = scripted_driver().await;
    // With the far end of the pipe gone, every write fails.
    drop(peer);
    handle.bye("fed_shutdown").await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), driver.run())
        .await
        .expect("a failed bye write ends the session");
    let event = events.try_recv();
    assert!(
        matches!(&event, Ok(SessionEvent::Closed(CloseReason::LocalClose { code })) if code == "fed_shutdown"),
        "{event:?}"
    );
}

/// A frame left half-assembled because our own full event queue stopped the
/// reads is not the peer's violation: the assembly budget runs out as a local
/// overload, with no violation bye.
#[tokio::test(start_paused = true)]
async fn assembly_deadline_under_event_backpressure_is_local_overload() {
    let (mut driver, _handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
    // A 90 s staleness window, so the 60 s assembly budget runs out first.
    driver.negotiated.peer_keepalive_interval_ms = 30_000;
    for _ in 0..CHANNEL_DEPTH {
        driver
            .events
            .try_send(SessionEvent::RekeyDue {
                triggered_at: Instant::now(),
            })
            .unwrap();
    }
    // One complete frame that becomes an event the full queue cannot take,
    // then the first bytes of the next frame.
    let mut plaintext = encode_frame(
        &keepalive_header(Some(&EffectRef {
            incarnation: INC_B.into(),
            seq: 1,
        })),
        &[],
    )
    .unwrap();
    plaintext.extend_from_slice(&encode_frame(&keepalive_header(None), &[]).unwrap()[..3]);
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    script_record(&script, &mut noise, &plaintext);
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    tokio::time::advance(ASSEMBLY_TIMEOUT).await;
    assert!(
        futures_util::poll!(run.as_mut()).is_pending(),
        "Closed waits for room in the full queue"
    );
    for _ in 0..CHANNEL_DEPTH {
        events.try_recv().unwrap();
    }
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Keepalive { .. })
    ));
    let closed = events.try_recv();
    assert!(
        matches!(
            closed,
            Ok(SessionEvent::Closed(CloseReason::LocalOverload {
                queue: "session_events"
            }))
        ),
        "{closed:?}"
    );
    assert!(
        frames_written_to(&mut peer, &mut noise).await.is_empty(),
        "a local overload sends no violation bye"
    );
}

/// fed-wire §2 and §12: an outer record declaring more than the Noise cap
/// from an authenticated peer is a protocol violation, answered with the
/// violation bye, not a silent transport failure.
#[tokio::test(start_paused = true)]
async fn oversize_outer_record_gets_a_violation_bye() {
    let (driver, _handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
    script
        .lock()
        .unwrap()
        .bytes
        .extend(((MAX_NOISE_MESSAGE + 1) as u32).to_le_bytes());
    tokio::time::timeout(Duration::from_secs(1), driver.run())
        .await
        .expect("an oversize record ends the session");
    let event = events.try_recv();
    assert!(
        matches!(&event, Ok(SessionEvent::Closed(CloseReason::Violation { what })) if what.contains("outer record declared")),
        "{event:?}"
    );
    let frames = frames_written_to(&mut peer, &mut noise).await;
    assert!(
        matches!(&frames[..], [frame] if matches!(&frame.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")),
        "{frames:?}"
    );
}

/// `SessionHandle` refuses an oversize frame before it is queued, so one that
/// reaches the driver anyway is our own bug. The driver closes with its own
/// shutdown bye rather than accusing the peer of a violation.
#[tokio::test(start_paused = true)]
async fn frame_that_bypassed_size_admission_closes_with_our_shutdown_bye() {
    let (driver, handle, mut events, mut peer, mut noise, _script) = scripted_driver().await;
    let limit = driver.negotiated.peer_max_body_bytes as usize;
    // Queue the command directly, skipping the handle's size check.
    handle
        .tx
        .send(SessionCommand::Send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: vec![0; limit + 1],
        }))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), driver.run())
        .await
        .expect("the driver closes on the oversize command");
    let event = events.try_recv();
    assert!(
        matches!(&event, Ok(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown"),
        "{event:?}"
    );
    let frames = frames_written_to(&mut peer, &mut noise).await;
    assert!(
        matches!(&frames[..], [frame] if matches!(&frame.header, FedHeader::Bye { code, .. } if code == "fed_shutdown")),
        "{frames:?}"
    );
}

/// Run alice's hello exchange against a peer that has already sent `record`
/// as one Noise message, then start alice's session driver. Returns alice's
/// events and handle, and the peer's end of the pipe.
async fn hello_then_driver(
    record: Vec<u8>,
) -> (
    mpsc::Receiver<SessionEvent>,
    SessionHandle,
    tokio::io::DuplexStream,
    NoiseSession,
) {
    let alice = DeviceKeypair::generate().unwrap();
    let bob = DeviceKeypair::generate().unwrap();
    let (mut a, mut b) = tokio::io::duplex(1 << 20);
    let pinned = [alice.public()];
    let (na, nb) = tokio::join!(
        initiate(&mut a, &alice, bob.public()),
        respond(&mut b, &bob, &pinned),
    );
    let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
    send_plaintext(&mut b, &mut nb, &record).await.unwrap();
    let ours = params("alice", INC_A);
    let negotiated = exchange_hello(&mut a, &mut na, &ours)
        .await
        .expect("the hello is accepted");
    let (driver, handle, events) = SessionDriver::new(a, na, negotiated, ours);
    tokio::spawn(driver.run());
    (events, handle, b, nb)
}

fn bob_hello_frame() -> Vec<u8> {
    encode_frame(
        &encode_hello(&params("bob", INC_B), &HelloAnnouncement::default()),
        &[],
    )
    .unwrap()
}

fn watermark_keepalive(seq: u64) -> Vec<u8> {
    encode_frame(
        &keepalive_header(Some(&EffectRef {
            incarnation: INC_B.into(),
            seq,
        })),
        &[],
    )
    .unwrap()
}

/// fed-wire §5: Noise message boundaries carry no meaning, so a peer that has
/// our hello may send its first frame in the same message as its own hello.
/// That frame reaches the session driver.
#[tokio::test]
async fn hello_copacked_with_the_first_frame_hands_that_frame_to_the_driver() {
    let mut record = bob_hello_frame();
    record.extend(watermark_keepalive(7));
    let (mut events, _handle, _peer, _peer_noise) = hello_then_driver(record).await;
    let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .expect("the co-packed frame reaches the driver");
    assert!(
        matches!(
            &event,
            Some(SessionEvent::Keepalive {
                confirmed_watermark: Some(EffectRef { seq: 7, .. }),
                ..
            })
        ),
        "{event:?}"
    );
}

/// The hello carries at most the 256 bytes of device name a receiver accepts
/// (fed-wire §6), cut on a character boundary, so a long host name does not
/// get every hello refused.
#[test]
fn hello_cuts_an_overlong_device_name_on_a_character_boundary() {
    let mut ours = params("alice", INC_A);
    // One ASCII byte then two-byte characters: byte 256 falls inside one.
    ours.device_name = format!("a{}", "é".repeat(200));
    let header = encode_hello(&ours, &HelloAnnouncement::default());
    let FedHeader::Hello(hello) = parse_header(&header).unwrap() else {
        panic!("encode_hello builds a hello");
    };
    let sent = hello.device_name.clone().unwrap();
    assert_eq!(sent.len(), 255);
    assert!(ours.device_name.starts_with(&sent));
    hello
        .validate_ranges()
        .expect("the cut name is within the hello range");

    ours.device_name = "a".repeat(256);
    let header = encode_hello(&ours, &HelloAnnouncement::default());
    let FedHeader::Hello(hello) = parse_header(&header).unwrap() else {
        panic!("encode_hello builds a hello");
    };
    assert_eq!(
        hello.device_name.as_deref(),
        Some(ours.device_name.as_str()),
        "a name at the limit is sent whole"
    );
}

/// A refused hello carries the end of its exchange's time budget, which also
/// bounds the refusal bye.
#[tokio::test(start_paused = true)]
async fn hello_refusal_carries_the_deadline_of_its_exchange() {
    let started = Instant::now();
    let error = receive_hello(crafted_hello(|hello| {
        hello.insert("max_in_flight".into(), 0.into());
    }))
    .await
    .expect_err("max_in_flight 0 is out of range");
    assert!(matches!(error, HelloError::LimitsUnsupported { .. }));
    let deadline = error
        .bye_deadline()
        .expect("a refusal that gets a bye has a deadline");
    assert!(started + HELLO_DEADLINE <= deadline && deadline <= Instant::now() + HELLO_DEADLINE);
    assert_eq!(HelloError::Timeout.bye_deadline(), None);
}
