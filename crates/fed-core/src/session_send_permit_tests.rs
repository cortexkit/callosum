// A slot reserved with `SessionHandle::reserve_send` must be refused in every
// case `SessionHandle::send` refuses, including a fence or a driver exit that
// happens while the slot is held, and must deliver the frame otherwise.

fn permit_test_frame(body: Vec<u8>) -> OutboundFrame {
    OutboundFrame {
        header_json: catalog_header(7),
        body,
    }
}

#[tokio::test(start_paused = true)]
async fn send_permit_delivers_the_frame_it_carries() {
    let ((stream, noise, negotiated), (peer, mut peer_noise, _), ours) = notice_test_pair().await;
    let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let task = tokio::spawn(driver.run());
    let permit = handle
        .reserve_send()
        .await
        .expect("an open session grants a queue slot");
    permit
        .send(permit_test_frame(br#"{"modules":[]}"#.to_vec()))
        .expect("an open session accepts the frame for its reserved slot");

    let (mut peer_read, _peer_write) = tokio::io::split(peer);
    let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
    let frame = receive_notice_test_frame(&mut peer_read, &mut peer_noise, &mut assembler).await;
    assert!(matches!(frame.header, FedHeader::Catalog { generation: 7 }));
    assert_eq!(frame.body, br#"{"modules":[]}"#);
    task.abort();
}

/// A session ends for its senders when it is fenced (no new work may start on
/// it) or when its driver stops. A slot that was reserved before that must not
/// carry a frame afterwards.
#[tokio::test(start_paused = true)]
async fn send_permit_refuses_an_ended_session_like_send() {
    for fenced in [true, false] {
        let ((stream, noise, negotiated), _peer, ours) = notice_test_pair().await;
        let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
        let mut driver = Some(driver);
        let held = handle
            .reserve_send()
            .await
            .expect("an open session grants a queue slot");
        if fenced {
            handle.fence();
        } else {
            driver = None;
        }
        assert_eq!(
            held.send(permit_test_frame(Vec::new())),
            Err(SessionSendError::Closed),
            "fenced: {fenced}"
        );
        assert!(matches!(handle.reserve_send().await, Err(SessionClosed)));
        assert_eq!(
            handle.send(permit_test_frame(Vec::new())).await,
            Err(SessionSendError::Closed)
        );
        drop(driver);
    }
}

#[tokio::test(start_paused = true)]
async fn send_permit_applies_the_same_size_checks_as_send() {
    let ((stream, noise, negotiated), _peer, ours) = notice_test_pair().await;
    let limit = negotiated.peer_max_body_bytes;
    let (_driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let oversized = || permit_test_frame(vec![b'x'; limit as usize + 1]);
    let expected = Err(SessionSendError::BodyTooLarge {
        actual: limit as usize + 1,
        limit,
    });
    assert_eq!(handle.check_frame(&oversized()), expected);
    assert_eq!(handle.send(oversized()).await, expected);
    let held = handle
        .reserve_send()
        .await
        .expect("an open session grants a queue slot");
    assert_eq!(
        held.send(oversized()),
        expected,
        "a reserved slot must refuse an oversized frame as send does"
    );
}
