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

#[tokio::test(start_paused = true)]
async fn dropped_event_receiver_still_flushes_the_shutdown_bye() {
    let (driver, handle, events, mut peer, mut noise, script) = scripted_driver().await;
    drop(events);
    let call = call_header(INC_B, 1, "alfonso-core", None, None, None, 1000);
    script_record(&script, &mut noise, &encode_frame(&call, b"{}").unwrap());

    let mut run = Box::pin(driver.run());
    assert!(
        futures_util::poll!(run.as_mut()).is_ready(),
        "nothing should block shutdown when the event receiver is gone"
    );
    assert!(handle.is_closed());
    let frames = frames_written_to(&mut peer, &mut noise).await;
    assert!(matches!(
        frames.as_slice(),
        [FedFrame { header: FedHeader::Bye { code, .. }, .. }] if code == "fed_shutdown"
    ));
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
    assert_eq!(
        frames[0].body, body,
        "the frame in flight is finished whole"
    );
    assert!(matches!(&frames[1].header, FedHeader::Bye { code, .. } if code == "fed_rekey"));
    drop(held);
}

async fn small_duplex_driver() -> (
    SessionDriver<WritePendingStream<TestStream>>,
    SessionHandle,
    mpsc::Receiver<SessionEvent>,
    TestStream,
    NoiseSession,
    oneshot::Receiver<()>,
) {
    let ((_, noise, negotiated), (_, peer_noise, _)) = establish_pair(CarrierKind::Tcp).await;
    // Hello sends precede reads on both ends, so negotiate before switching to
    // a pipe too small for a hello, let alone the outbound application frame.
    let (stream, peer) = tokio::io::duplex(64);
    let mut ours = params("alice", INC_A);
    ours.keepalive_interval_ms = 300_000;
    let (stream, blocked) = WritePendingStream::new(Box::new(stream) as TestStream);
    let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated, ours);
    (driver, handle, events, Box::new(peer), peer_noise, blocked)
}

#[tokio::test(start_paused = true)]
async fn standalone_frame_write_times_out_at_the_earlier_deadline() {
    use crate::remote_pair::{Frame, Outcome};

    for budget in [Duration::from_millis(50), BYE_WRITE_TIMEOUT * 2] {
        let ((_, mut noise, _), _) = establish_pair(CarrierKind::Tcp).await;
        let (stream, _nonreading_peer) = tokio::io::duplex(8);
        let (mut stream, mut blocked) = WritePendingStream::new(Box::new(stream) as TestStream);
        let frame = Frame::Result(Outcome::NotGranted).encode();
        let deadline = Instant::now() + budget;
        let send = send_standalone_frame_bounded(&mut stream, &mut noise, &frame, deadline);
        tokio::pin!(send);
        assert!(futures_util::poll!(&mut send).is_pending());
        blocked.try_recv().expect("the write must stall mid-record");

        tokio::time::advance(budget.min(BYE_WRITE_TIMEOUT)).await;
        assert!(matches!(
            futures_util::poll!(&mut send),
            std::task::Poll::Ready(Err(ByeSendError::Timeout))
        ));
    }
}

#[tokio::test]
async fn retirement_observer_runs_once_at_rekey_and_cannot_panic_the_driver() {
    let (mut driver, handle, mut events, peer, _, _) = small_duplex_driver().await;
    let (signal, retired) = oneshot::channel();
    driver.observe_retirement(|| {
        signal.send(()).unwrap();
        panic!("observer panic must not abort the connection task");
    });
    let trigger = driver.rekey_trigger();
    let task = tokio::spawn(driver.run());
    trigger.request();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap(),
        Some(SessionEvent::RekeyDue { .. })
    ));
    retired.await.unwrap();
    assert!(!handle.is_closed());
    drop(peer);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap(),
        Some(SessionEvent::Closed(CloseReason::Transport { .. }))
    ));
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn violation_during_write_finishes_the_frame_then_sends_bye_and_eof() {
    let (driver, handle, mut events, mut peer, mut noise, mut blocked) =
        small_duplex_driver().await;
    let body = vec![b'x'; MAX_PLAINTEXT * 2];
    handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: body.clone(),
        })
        .await
        .unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    blocked
        .try_recv()
        .expect("the small duplex is full mid-frame");
    noise
        .send_all(&mut peer, &encode_frame(br#"{"type":0}"#, &[]).unwrap())
        .await
        .unwrap();
    let completed = futures_util::poll!(run.as_mut()).is_ready();
    assert!(handle.is_closed(), "the violation closes command admission");

    let receive = async {
        let mut assembler = FrameAssembler::new(body.len());
        let mut frames = Vec::new();
        while frames.len() < 2 {
            let record = read_outer_record(&mut peer)
                .await
                .expect("the peer must receive the complete frame and violation bye");
            frames.extend(
                assembler
                    .feed(&noise.decrypt_message(&record).unwrap())
                    .unwrap(),
            );
        }
        assert_eq!(frames.len(), 2);
        assert!(matches!(frames[0].header, FedHeader::CallFrame { .. }));
        assert_eq!(frames[0].body, body);
        assert!(
            matches!(&frames[1].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
        );
        let mut byte = [0];
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut peer, &mut byte)
                .await
                .unwrap(),
            0
        );
    };
    let finish = async {
        if !completed {
            run.await;
        }
    };
    tokio::join!(finish, receive);
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::Violation { .. }))
    ));
    assert!(events.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn violation_during_write_keeps_the_existing_deadline_without_a_bye() {
    let (driver, handle, mut events, mut peer, mut noise, mut blocked) =
        small_duplex_driver().await;
    let window = Duration::from_millis(driver.negotiated.peer_keepalive_interval_ms * 3);
    handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: vec![b'x'; MAX_PLAINTEXT * 2],
        })
        .await
        .unwrap();
    let started = Instant::now();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    blocked
        .try_recv()
        .expect("the small duplex is full mid-frame");
    // Closing late in the write budget must not grant a fresh budget.
    tokio::time::advance(window - Duration::from_millis(1)).await;
    noise
        .send_all(&mut peer, &encode_frame(br#"{"type":0}"#, &[]).unwrap())
        .await
        .unwrap();
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(
        handle.is_closed(),
        "the violation was processed before the deadline"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert_eq!(started.elapsed(), window);
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::Stale))
    ));
    let mut bytes = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut bytes)
        .await
        .unwrap();
    assert_eq!(
        bytes.len(),
        64,
        "only the initial partial record was written; no bye"
    );
}

#[tokio::test(start_paused = true)]
async fn violation_during_flush_sends_bye_without_reading_later_input() {
    let (driver, handle, mut events, mut peer, mut noise, script) = scripted_driver().await;
    script.lock().unwrap().block_flush = true;
    handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_B, 1, "response", false, true, false),
            body: b"finished bytes".to_vec(),
        })
        .await
        .unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    // The carrier hands over the malformed record alone, so the later record
    // stays on it unless the driver keeps reading after the violation.
    let malformed = script_record(
        &script,
        &mut noise,
        &encode_frame(br#"{"type":0}"#, &[]).unwrap(),
    );
    script.lock().unwrap().cuts.push_back(malformed);
    let later = script_record(
        &script,
        &mut noise,
        &encode_frame(&keepalive_header(None), &[]).unwrap(),
    );
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(handle.is_closed());
    assert_eq!(script.lock().unwrap().bytes.len(), later);
    script.lock().unwrap().block_flush = false;
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    let frames = frames_written_to(&mut peer, &mut noise).await;
    assert!(matches!(&frames[..], [frame, bye]
        if frame.body == b"finished bytes"
        && matches!(&bye.header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")));
    // After the bye the closing driver drains the later record off the
    // carrier so closing cannot reset the connection, but it never decrypts
    // or delivers it: no event follows `Closed`.
    assert!(script.lock().unwrap().bytes.is_empty());
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::Violation { .. }))
    ));
    assert!(events.try_recv().is_err());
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
        initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
        respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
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

/// Every frame the peer reads until its stream ends, and the error that ended it.
async fn frames_until_end<R: AsyncRead + Unpin>(
    peer: &mut R,
    noise: &mut NoiseSession,
) -> (Vec<FedFrame>, TransportError) {
    let mut assembler = FrameAssembler::new(32 * 1024 * 1024);
    let mut frames = Vec::new();
    loop {
        let mut plaintext = Vec::new();
        match tokio::time::timeout(
            Duration::from_secs(30),
            noise.recv_chunk(peer, &mut plaintext),
        )
        .await
        .expect("the peer's read did not end")
        {
            Ok(_) => frames.extend(assembler.feed(&plaintext).unwrap()),
            Err(error) => return (frames, error),
        }
    }
}

/// A loopback TCP session whose peer has a 4 KiB receive buffer, so what the
/// driver writes stays queued on the driver's side until the peer reads.
struct SmallWindowTcp {
    handle: SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    /// Reports when the driver has stopped.
    alive: RekeyTrigger,
    peer_read: tokio::net::tcp::OwnedReadHalf,
    peer_noise: NoiseSession,
    /// Writes the inbound bytes, then half-closes the peer's side.
    writer: tokio::task::JoinHandle<()>,
    task: tokio::task::JoinHandle<()>,
}

/// Start a [`SmallWindowTcp`] session. The peer sends 300 small replies,
/// which fill the driver's event queue so it stops reading, then keepalives
/// up to 512 KiB in all, which stay unread in the driver's socket. The
/// driver's staleness window is three times `peer_keepalive_ms`.
async fn small_window_tcp_session(peer_keepalive_ms: u64) -> SmallWindowTcp {
    let listen = tokio::net::TcpSocket::new_v4().unwrap();
    listen.set_send_buffer_size(1 << 20).unwrap();
    listen.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = listen.listen(4).unwrap();
    let address = listener.local_addr().unwrap();
    let connect = tokio::net::TcpSocket::new_v4().unwrap();
    connect.set_recv_buffer_size(4096).unwrap();
    let (accepted, peer) = tokio::join!(listener.accept(), connect.connect(address));
    let (mut ours, _) = accepted.unwrap();
    let mut peer = peer.unwrap();
    let alice = DeviceKeypair::generate().unwrap();
    let bob = DeviceKeypair::generate().unwrap();
    let pinned = [bob.public()];
    let (our_noise, peer_noise) = tokio::join!(
        respond(&mut ours, Arc::new(alice.clone()), &pinned),
        initiate(&mut peer, Arc::new(bob.clone()), alice.public()),
    );
    let (mut our_noise, mut peer_noise) = (our_noise.unwrap(), peer_noise.unwrap());
    let mut our_params = params("alice", INC_A);
    our_params.keepalive_interval_ms = 60_000;
    let mut peer_params = params("bob", INC_B);
    peer_params.keepalive_interval_ms = peer_keepalive_ms;
    let (negotiated, peer_view) = tokio::join!(
        exchange_hello(&mut ours, &mut our_noise, &our_params),
        exchange_hello(&mut peer, &mut peer_noise, &peer_params),
    );
    peer_view.unwrap();
    let (driver, handle, events) =
        SessionDriver::new(ours, our_noise, negotiated.unwrap(), our_params);
    let alive = driver.rekey_trigger();
    let task = tokio::spawn(driver.run());

    let mut inbound = Vec::new();
    for seq in 1..=300u64 {
        let header = call_frame_header(
            INC_B,
            seq,
            CallFrameKind::Response.as_str(),
            false,
            true,
            false,
        );
        let mut record = Vec::new();
        peer_noise
            .encrypt_outer_record_into(&encode_frame(&header, b"r").unwrap(), &mut record)
            .unwrap();
        inbound.extend_from_slice(&record);
    }
    let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
    while inbound.len() < 512 * 1024 {
        let mut record = Vec::new();
        peer_noise
            .encrypt_outer_record_into(&keepalive, &mut record)
            .unwrap();
        inbound.extend_from_slice(&record);
    }
    let (peer_read, mut peer_write) = peer.into_split();
    let writer = tokio::spawn(async move {
        let _ = peer_write.write_all(&inbound).await;
        let _ = peer_write.shutdown().await;
    });
    tokio::time::timeout(Duration::from_secs(30), async {
        while events.len() < CHANNEL_DEPTH {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the event queue did not fill");
    SmallWindowTcp {
        handle,
        events,
        alive,
        peer_read,
        peer_noise,
        writer,
        task,
    }
}

impl SmallWindowTcp {
    /// Queue a 192 KiB reply on the driver, which the small peer window
    /// keeps mostly on the driver's side.
    async fn send_large_reply(&self) {
        self.handle
            .send(OutboundFrame {
                header_json: call_frame_header(
                    INC_A,
                    1,
                    CallFrameKind::Response.as_str(),
                    false,
                    true,
                    false,
                ),
                body: vec![b'y'; SMALL_WINDOW_REPLY],
            })
            .await
            .unwrap();
    }

    async fn driver_stopped(&self) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while self.alive.is_live() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the driver did not finish closing");
    }
}

const SMALL_WINDOW_REPLY: usize = 192 * 1024;

/// When a closing driver drops its socket with inbound bytes still unread,
/// the kernel resets the connection instead of closing it and throws away
/// whatever the driver wrote that has not left the machine yet: the last
/// frame and the bye. The driver must half-close and drain inbound first.
#[tokio::test]
async fn unread_inbound_bytes_do_not_reset_away_the_closing_bye() {
    let mut session = small_window_tcp_session(60_000).await;
    session.send_large_reply().await;
    session.handle.bye("fed_shutdown").await.unwrap();
    session.driver_stopped().await;

    let (frames, end) = frames_until_end(&mut session.peer_read, &mut session.peer_noise).await;
    assert!(
        matches!(
            frames.as_slice(),
            [
                FedFrame { header: FedHeader::CallFrame { .. }, body },
                FedFrame { header: FedHeader::Bye { code, .. }, .. },
            ] if body.len() == SMALL_WINDOW_REPLY && code == "fed_shutdown"
        ),
        "the peer must read the last frame and the bye before the stream ends; it read {} \
         frames and the stream ended with {end}",
        frames.len()
    );
    drop(session.events);
    session.writer.abort();
    let _ = tokio::time::timeout(Duration::from_secs(30), session.task).await;
}

/// A close the driver makes without a bye, here an overload because the
/// consumer stopped taking events, leaves the peer's later bytes unread just
/// as a bye close does. It too must half-close and drain, or the reset
/// throws away the reply already written.
#[tokio::test]
async fn an_overload_close_does_not_reset_away_a_written_reply() {
    // A 3 s staleness window, after which the stalled consumer is an overload.
    let mut session = small_window_tcp_session(1000).await;
    session.send_large_reply().await;
    session.driver_stopped().await;

    let (frames, end) = frames_until_end(&mut session.peer_read, &mut session.peer_noise).await;
    assert!(
        matches!(
            frames.as_slice(),
            [FedFrame { header: FedHeader::CallFrame { .. }, body }]
                if body.len() == SMALL_WINDOW_REPLY
        ),
        "the peer must read the reply before the stream ends; it read {} frames and the \
         stream ended with {end}",
        frames.len()
    );
    let mut last = None;
    while let Ok(Some(event)) =
        tokio::time::timeout(Duration::from_secs(30), session.events.recv()).await
    {
        last = Some(event);
    }
    assert!(
        matches!(
            last,
            Some(SessionEvent::Closed(CloseReason::LocalOverload { .. }))
        ),
        "the session must end as an overload: {last:?}"
    );
    session.writer.abort();
    let _ = tokio::time::timeout(Duration::from_secs(30), session.task).await;
}

/// Over a WebSocket carrier the closing bye is followed by the WebSocket
/// close, not by a connection dropped without the closing handshake.
#[tokio::test]
async fn websocket_close_follows_the_closing_bye() {
    let ((ours, our_noise, negotiated), (mut peer, mut peer_noise, _)) =
        establish_pair(CarrierKind::Ws).await;
    let (driver, handle, _events) =
        SessionDriver::new(ours, our_noise, negotiated, params("alice", INC_A));
    let task = tokio::spawn(driver.run());
    handle.bye("fed_shutdown").await.unwrap();
    let (frames, end) = frames_until_end(&mut peer, &mut peer_noise).await;
    assert!(
        matches!(
            frames.as_slice(),
            [FedFrame { header: FedHeader::Bye { code, .. }, .. }] if code == "fed_shutdown"
        ),
        "{frames:?}"
    );
    assert!(
        matches!(end, TransportError::WsClosed { .. }),
        "the carrier must end with the WebSocket close, not {end}"
    );
    drop(peer);
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("the driver did not finish after the peer went away")
        .unwrap();
}

/// A peer that never closes its side holds a closing driver for at most
/// `CLOSE_LINGER` after the bye.
#[tokio::test(start_paused = true)]
async fn closing_linger_is_bounded_when_the_peer_never_closes() {
    let (driver, handle, mut events, _peer, _noise, script) = scripted_driver().await;
    script.lock().unwrap().peer_ignores_close = true;
    handle.bye("fed_shutdown").await.unwrap();
    let mut run = Box::pin(driver.run());
    assert!(
        futures_util::poll!(run.as_mut()).is_pending(),
        "the driver lingers after its bye"
    );
    tokio::time::advance(CLOSE_LINGER - Duration::from_millis(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown"
    ));
}

/// A peer that keeps sending after our bye is drained for at most
/// `CLOSE_LINGER_BYTES`, then the driver lets the stream go.
#[tokio::test(start_paused = true)]
async fn closing_linger_discards_at_most_its_byte_allowance() {
    let (driver, handle, _events, _peer, _noise, script) = scripted_driver().await;
    script.lock().unwrap().peer_ignores_close = true;
    handle.bye("fed_shutdown").await.unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    script
        .lock()
        .unwrap()
        .bytes
        .extend(vec![0u8; 2 * CLOSE_LINGER_BYTES]);
    assert!(
        futures_util::poll!(run.as_mut()).is_ready(),
        "the byte allowance ends the linger without waiting for its timer"
    );
    assert_eq!(script.lock().unwrap().bytes.len(), CLOSE_LINGER_BYTES);
}

/// The whole linger, the half-close included, ends within `CLOSE_LINGER`:
/// a carrier that never finishes half-closing holds the close no longer than
/// a peer that never closes its side.
#[tokio::test(start_paused = true)]
async fn closing_linger_bounds_the_half_close_too() {
    let (mut driver, handle, mut events, _peer, _noise, script) = scripted_driver().await;
    // A 180 s write window, far longer than the linger.
    driver.negotiated.peer_keepalive_interval_ms = 60_000;
    {
        let mut script = script.lock().unwrap();
        script.peer_ignores_close = true;
        script.block_shutdown = true;
    }
    handle.bye("fed_shutdown").await.unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    tokio::time::advance(CLOSE_LINGER - Duration::from_millis(1)).await;
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(
        futures_util::poll!(run.as_mut()).is_ready(),
        "a stalled half-close must not hold the close past CLOSE_LINGER"
    );
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::LocalBye { code })) if code == "fed_shutdown"
    ));
}

/// Events the driver authenticated before it closed reach the consumer while
/// it lingers, not only after: an owner that stops waiting at its own
/// deadline must already have them.
#[tokio::test(start_paused = true)]
async fn authenticated_events_are_delivered_during_the_linger() {
    let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
    script.lock().unwrap().peer_ignores_close = true;
    for _ in 0..CHANNEL_DEPTH {
        driver
            .events
            .try_send(SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: None,
            })
            .unwrap();
    }
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    let header = call_frame_header(
        INC_B,
        1,
        CallFrameKind::Response.as_str(),
        false,
        true,
        false,
    );
    script_record(
        &script,
        &mut noise,
        &encode_frame(&header, b"reply").unwrap(),
    );
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    handle.bye("fed_shutdown").await.unwrap();
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    for _ in 0..CHANNEL_DEPTH {
        events.try_recv().unwrap();
    }
    assert!(
        futures_util::poll!(run.as_mut()).is_pending(),
        "the driver is still lingering"
    );
    let event = events.try_recv();
    assert!(
        matches!(&event, Ok(SessionEvent::Frame(frame)) if frame.body == b"reply"),
        "the reply must be delivered while the driver lingers: {event:?}"
    );
    tokio::time::advance(CLOSE_LINGER).await;
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert!(matches!(
        events.try_recv(),
        Ok(SessionEvent::Closed(CloseReason::LocalBye { .. }))
    ));
}

/// After short reads the linger still discards no more than its allowance:
/// the last read asks only for what is left of it.
#[tokio::test(start_paused = true)]
async fn closing_linger_allowance_holds_after_short_reads() {
    let (driver, handle, _events, _peer, _noise, script) = scripted_driver().await;
    script.lock().unwrap().peer_ignores_close = true;
    handle.bye("fed_shutdown").await.unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    {
        let mut script = script.lock().unwrap();
        script.bytes.extend(vec![0u8; 2 * CLOSE_LINGER_BYTES]);
        // One read a byte short of the discard buffer leaves the allowance
        // one byte short of a whole number of full reads.
        script.cuts.push_back(16 * 1024 - 1);
    }
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    assert_eq!(script.lock().unwrap().bytes.len(), CLOSE_LINGER_BYTES);
}

/// A rotation the driver staged but had not delivered when a close began is
/// dropped with the close: announcing it would start a rotation drain for a
/// session that is ending.
#[tokio::test(start_paused = true)]
async fn rotation_staged_before_a_close_is_not_delivered() {
    let (driver, handle, mut events, _peer, _noise, _script) = scripted_driver().await;
    for _ in 0..CHANNEL_DEPTH {
        driver
            .events
            .try_send(SessionEvent::Keepalive {
                confirmed_watermark: None,
                confirmed_effects: None,
            })
            .unwrap();
    }
    let rotate = driver.rekey_trigger();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    assert!(rotate.request());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    handle.bye("fed_shutdown").await.unwrap();
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    for _ in 0..CHANNEL_DEPTH {
        events.try_recv().unwrap();
    }
    assert!(futures_util::poll!(run.as_mut()).is_ready());
    let mut rest = Vec::new();
    while let Ok(event) = events.try_recv() {
        rest.push(format!("{event:?}"));
    }
    assert!(
        rest.len() == 1 && rest[0].starts_with("Closed"),
        "only Closed may follow the close: {rest:?}"
    );
}

/// The session's fence, raised when this side must stop writing at once (a
/// revoked peer, or an owner closing the session without a goodbye), still
/// ends a close immediately, even while it lingers.
#[tokio::test(start_paused = true)]
async fn fence_ends_a_lingering_close() {
    let (driver, handle, _events, _peer, _noise, script) = scripted_driver().await;
    script.lock().unwrap().peer_ignores_close = true;
    handle.bye("fed_shutdown").await.unwrap();
    let mut run = Box::pin(driver.run());
    assert!(futures_util::poll!(run.as_mut()).is_pending());
    handle.fence();
    assert!(futures_util::poll!(run.as_mut()).is_ready());
}
/// A driver over the duplex pair's second end, with the first end left to
/// the test as the peer's wire.
async fn driver_behind_wire() -> (
    TestStream,
    NoiseSession,
    SessionHandle,
    mpsc::Receiver<SessionEvent>,
    tokio::task::JoinHandle<()>,
) {
    let ((wire, noise, _), (stream, driver_noise, negotiated)) =
        establish_pair(CarrierKind::Tcp).await;
    let (driver, handle, events) =
        SessionDriver::new(stream, driver_noise, negotiated, params("bob", INC_B));
    (wire, noise, handle, events, tokio::spawn(driver.run()))
}

/// Noise message boundaries carry no meaning (fed-wire §5): a reply is
/// delivered before the malformed frame behind it closes the session,
/// whether or not the two share a record.
#[tokio::test(start_paused = true)]
async fn frames_before_a_malformed_frame_arrive_whatever_the_record_boundaries() {
    for coalesced in [false, true] {
        let (mut wire, mut noise, _handle, mut events, task) = driver_behind_wire().await;
        let header = call_frame_header(
            INC_A,
            1,
            CallFrameKind::Response.as_str(),
            false,
            true,
            false,
        );
        let mut reply = encode_frame(&header, b"result").unwrap();
        // A zero header length is a malformed frame.
        if coalesced {
            reply.extend_from_slice(&0u32.to_le_bytes());
            noise.send_all(&mut wire, &reply).await.unwrap();
        } else {
            noise.send_all(&mut wire, &reply).await.unwrap();
            noise
                .send_all(&mut wire, &0u32.to_le_bytes())
                .await
                .unwrap();
        }
        let first = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap();
        assert!(
            matches!(&first, Some(SessionEvent::Frame(frame)) if frame.body == b"result"),
            "coalesced={coalesced}: first event was {first:?}"
        );
        let second = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap();
        assert!(
            matches!(
                second,
                Some(SessionEvent::Closed(CloseReason::Violation { .. }))
            ),
            "coalesced={coalesced}: second event was {second:?}"
        );
        drop(wire);
        let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
    }
}

/// Bytes after a peer's `bye` in the same record are ignored: the session
/// ends with the peer's bye, not with a violation of our own.
#[tokio::test]
async fn bytes_after_a_peer_bye_in_its_record_are_ignored() {
    let (mut wire, mut noise, _handle, mut events, task) = driver_behind_wire().await;
    let mut record = encode_frame(&bye_header("fed_rekey", ""), &[]).unwrap();
    record.extend_from_slice(&0u32.to_le_bytes());
    record.extend_from_slice(b"trailing garbage");
    noise.send_all(&mut wire, &record).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .unwrap();
    assert!(
        matches!(&first, Some(SessionEvent::Closed(CloseReason::PeerBye { code })) if code == "fed_rekey"),
        "first event was {first:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(30), task).await;
}
/// The initiator's 24-hour rotation deadline that falls while the session is
/// already closing raises no `RekeyDue`: the session is ending for another
/// reason, and announcing a rotation would start a drain for nothing.
#[tokio::test(start_paused = true)]
async fn rotation_deadline_during_a_close_raises_no_rekey() {
    let mut alice = params("alice", INC_A);
    let mut bob = params("bob", INC_B);
    alice.keepalive_interval_ms = 60 * 1000;
    bob.keepalive_interval_ms = 60 * 1000;
    let ((sa, na, ra), (mut sb, mut nb, _rb)) =
        establish_pair_with_params(CarrierKind::Tcp, alice.clone(), bob).await;
    let (driver, handle, mut events) = SessionDriver::new(sa, na, ra, alice);
    let task = tokio::spawn(driver.run());
    tokio::task::yield_now().await;
    // Keep the session alive until two minutes before the rotation deadline.
    for _ in 0..(24 * 60 - 2) {
        tokio::time::advance(Duration::from_secs(60)).await;
        send_test_frame(&mut sb, &mut nb, br#"{"type":"keepalive"}"#, &[])
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
    // A frame larger than the pipe stalls part-way, since the peer never
    // reads; dropping the handle then starts a close that waits behind it.
    handle
        .send(OutboundFrame {
            header_json: keepalive_header(None),
            body: Vec::new(),
        })
        .await
        .unwrap();
    let header = call_frame_header(
        INC_B,
        1,
        CallFrameKind::Response.as_str(),
        false,
        true,
        false,
    );
    handle
        .send(OutboundFrame {
            header_json: header,
            body: vec![b'x'; 2 << 20],
        })
        .await
        .unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    drop(handle);
    for _ in 0..40 {
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
    }
    let mut seen = Vec::new();
    while let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(600), events.recv()).await
    {
        let closed = matches!(event, SessionEvent::Closed(_));
        seen.push(format!("{event:?}"));
        if closed {
            break;
        }
    }
    assert!(
        seen.last().is_some_and(|last| last.starts_with("Closed")),
        "the session must close: {seen:?}"
    );
    assert!(
        !seen.iter().any(|event| event.starts_with("RekeyDue")),
        "no rotation may be announced during a close: {seen:?}"
    );
    task.abort();
}

/// The JSON header of the only frame that a driver writes after `close`.
async fn only_header_after<F>(close: impl FnOnce(SessionHandle) -> F) -> serde_json::Value
where
    F: std::future::Future<Output = Result<(), SessionClosed>>,
{
    let (driver, handle, _events, mut peer, mut noise, _script) = scripted_driver().await;
    close(handle.clone()).await.unwrap();
    driver.run().await;
    let record = read_outer_record(&mut peer).await.unwrap();
    let frame = noise.decrypt_message(&record).unwrap();
    assert!(
        read_outer_record(&mut peer).await.is_err(),
        "one frame only"
    );
    let header_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    serde_json::from_slice(&frame[4..4 + header_len]).unwrap()
}

#[tokio::test(start_paused = true)]
async fn only_a_restarting_bye_carries_the_member() {
    let restarting = only_header_after(|handle| async move { handle.bye_restarting().await }).await;
    assert_eq!(
        restarting,
        serde_json::json!({
            "type": "bye", "code": "fed_shutdown", "message": "", "restarting": true
        })
    );
    // Absent everywhere else, not `false`.
    for code in ["fed_shutdown", "fed_rekey"] {
        let plain = only_header_after(|handle| async move { handle.bye(code).await }).await;
        assert_eq!(
            plain,
            serde_json::json!({ "type": "bye", "code": code, "message": "" })
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_peers_restarting_bye_closes_like_any_other_and_sets_the_flag() {
    for (header, expected) in [
        (
            r#"{"type":"bye","code":"fed_shutdown","restarting":true}"#,
            true,
        ),
        (r#"{"type":"bye","code":"fed_shutdown"}"#, false),
        (
            r#"{"type":"bye","code":"fed_shutdown","restarting":false}"#,
            false,
        ),
        (
            r#"{"type":"bye","code":"fed_shutdown","restarting":null}"#,
            false,
        ),
        (
            r#"{"type":"bye","code":"fed_shutdown","restarting":"true"}"#,
            false,
        ),
        (
            r#"{"type":"bye","code":"fed_shutdown","restarting":1}"#,
            false,
        ),
        (
            r#"{"type":"bye","code":"fed_rekey","restarting":true}"#,
            false,
        ),
    ] {
        let (driver, handle, mut events, _peer, mut noise, script) = scripted_driver().await;
        script_record(
            &script,
            &mut noise,
            &encode_frame(header.as_bytes(), &[]).unwrap(),
        );
        assert!(!handle.peer_restarting());
        driver.run().await;
        let code = if header.contains("fed_rekey") {
            "fed_rekey"
        } else {
            "fed_shutdown"
        };
        assert!(
            matches!(events.try_recv(), Ok(SessionEvent::Closed(CloseReason::PeerBye { code: said })) if said == code),
            "{header}"
        );
        assert_eq!(handle.peer_restarting(), expected, "{header}");
    }
}
