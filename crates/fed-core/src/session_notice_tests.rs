async fn notice_test_pair() -> (
    (TestStream, NoiseSession, NegotiatedSession),
    (TestStream, NoiseSession, NegotiatedSession),
    HelloParams,
) {
    let features = [FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1];
    let mut ours = params_with_features("alice", INC_A, &features);
    ours.keepalive_interval_ms = 30_000;
    let (a, b) = establish_pair_with_capacity(
        CarrierKind::Tcp,
        ours.clone(),
        params_with_features("bob", INC_B, &features),
        1024,
    )
    .await;
    (a, b, ours)
}

async fn receive_notice_test_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    noise: &mut NoiseSession,
    assembler: &mut FrameAssembler,
) -> FedFrame {
    loop {
        let ciphertext = tokio::time::timeout(Duration::from_secs(1), read_outer_record(reader))
            .await
            .expect("queued frame must reach the wire")
            .unwrap();
        let plaintext = noise.decrypt_message(&ciphertext).unwrap();
        let mut frames = assembler.feed(&plaintext).unwrap();
        assert!(
            frames.len() <= 1,
            "driver must not coalesce distinct frames"
        );
        if let Some(frame) = frames.pop() {
            return frame;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn notice_lane_has_eight_session_wide_slots() {
    let ((stream, noise, negotiated), _peer, ours) = notice_test_pair().await;
    let (_driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    // Distinct subscriptions and cloned session handles must share one bound.
    for id in 0..8 {
        handle
            .clone()
            .notice_lane(id)
            .try_send(vec![id as u8])
            .unwrap();
    }
    assert!(
        matches!(
            handle.notice_lane(8).try_send(vec![8]),
            Err(NoticeSendError::Full(body)) if body == [8]
        ),
        "the ninth notice must report Full without awaiting"
    );
}

#[tokio::test(start_paused = true)]
async fn notice_lane_full_does_not_block_inbound_call_or_terminal() {
    let ((stream, noise, negotiated), (peer, mut peer_noise, _), ours) = notice_test_pair().await;
    let (stream, blocked) = WritePendingStream::new(stream);
    let (driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
    let lane = handle.notice_lane(1);
    let large_body = vec![b'x'; MAX_PLAINTEXT * 2];
    let mut started = lane.try_send(large_body.clone()).unwrap();
    let task = tokio::spawn(driver.run());
    blocked.await.unwrap();
    assert!(matches!(
        started.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let other = handle.notice_lane(2);
    let mut receipts = Vec::new();
    for n in 0..8 {
        receipts.push(
            if n % 2 == 0 { &lane } else { &other }
                .try_send(vec![n])
                .unwrap(),
        );
    }
    assert!(
        matches!(lane.try_send(vec![99]), Err(NoticeSendError::Full(_))),
        "one started notice must release its slot, but no further notice may be prefetched"
    );

    let (mut peer_read, mut peer_write) = tokio::io::split(peer);
    let call = encode_frame(
        &call_header(INC_B, 1, "stub", None, None, None, 300_000),
        b"{}",
    )
    .unwrap();
    let ciphertext = peer_noise.encrypt_message(&call).unwrap();
    write_outer_record(&mut peer_write, &ciphertext)
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap(),
        Some(SessionEvent::Frame(FedFrame {
            header: FedHeader::Call { .. },
            ..
        }))
    ));
    let terminal_header = call_frame_header(INC_B, 1, "response", false, true, false);
    let mut send = Box::pin(handle.send(OutboundFrame {
        header_json: terminal_header.clone(),
        body: b"done".to_vec(),
    }));
    let admission = std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await;
    assert!(
        matches!(admission, Poll::Ready(Ok(()))),
        "terminal admission must not wait on a notice slot"
    );

    let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
    let first = receive_notice_test_frame(&mut peer_read, &mut peer_noise, &mut assembler).await;
    assert!(matches!(first.header, FedHeader::Notice { id: 1 }));
    assert_eq!(
        first.body, large_body,
        "an in-flight multi-record notice must finish intact"
    );
    let terminal = receive_notice_test_frame(&mut peer_read, &mut peer_noise, &mut assembler).await;
    assert_eq!(
        terminal.header,
        parse_header(&terminal_header).unwrap(),
        "terminal must overtake all eight queued notices"
    );
    assert_eq!(terminal.body, b"done");
    for n in 0..8 {
        let frame =
            receive_notice_test_frame(&mut peer_read, &mut peer_noise, &mut assembler).await;
        assert!(matches!(frame.header, FedHeader::Notice { id } if id == 1 + u64::from(n % 2)));
        assert_eq!(
            frame.body,
            [n],
            "notices must remain FIFO without being dropped"
        );
    }
    started.await.unwrap();
    for receipt in receipts {
        receipt.await.unwrap();
    }
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn notice_lane_discards_ended_id_and_preserves_other_fifo() {
    let ((stream, noise, negotiated), (mut peer, mut peer_noise, _), ours) =
        notice_test_pair().await;
    let (stream, blocked) = WritePendingStream::new(stream);
    let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let ended = handle.notice_lane(1);
    let survivor = handle.notice_lane(2);
    let started_body = vec![b's'; MAX_PLAINTEXT * 2];
    handle
        .send(OutboundFrame {
            header_json: call_frame_header(INC_A, 1, "response", false, true, false),
            body: started_body.clone(),
        })
        .await
        .unwrap();
    let task = tokio::spawn(driver.run());
    blocked.await.unwrap();
    let mut discarded = Vec::new();
    let mut written = Vec::new();
    for n in 0..4 {
        discarded.push(ended.try_send(vec![n]).unwrap());
        written.push(survivor.try_send(vec![n]).unwrap());
    }
    ended.clone().discard();
    assert!(matches!(ended.try_send(vec![9]), Err(NoticeSendError::Ended(body)) if body == [9]));
    handle
        .send(OutboundFrame {
            header_json: br#"{"type":"end","id":1,"reason":"unsubscribed"}"#.to_vec(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
    assert_eq!(
        receive_notice_test_frame(&mut peer, &mut peer_noise, &mut assembler)
            .await
            .body,
        started_body
    );
    assert!(matches!(
        receive_notice_test_frame(&mut peer, &mut peer_noise, &mut assembler)
            .await
            .header,
        FedHeader::End { id: 1, .. }
    ));
    for n in 0..4 {
        let frame = receive_notice_test_frame(&mut peer, &mut peer_noise, &mut assembler).await;
        assert!(
            matches!(frame.header, FedHeader::Notice { id: 2 }),
            "no notice may follow its id's end"
        );
        assert_eq!(frame.body, [n]);
    }
    for receipt in discarded {
        assert!(
            receipt.await.is_err(),
            "discarded notices must not be acknowledged as written"
        );
    }
    for receipt in written {
        receipt.await.unwrap();
    }
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn notice_lane_wakes_idle_driver_and_receipt_orders_draining_end() {
    let ((stream, noise, negotiated), (mut peer, mut peer_noise, _), ours) =
        notice_test_pair().await;
    let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let task = tokio::spawn(driver.run());
    tokio::task::yield_now().await;
    let lane = handle.notice_lane(1);
    let receipt = lane.try_send(b"notice".to_vec()).unwrap();
    let mut assembler = FrameAssembler::new(16 * 1024 * 1024);
    let frame = receive_notice_test_frame(&mut peer, &mut peer_noise, &mut assembler).await;
    assert!(matches!(frame.header, FedHeader::Notice { id: 1 }));
    assert_eq!(frame.body, b"notice");
    receipt.await.unwrap();
    handle
        .send(OutboundFrame {
            header_json: br#"{"type":"end","id":1,"reason":"completed"}"#.to_vec(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(
        receive_notice_test_frame(&mut peer, &mut peer_noise, &mut assembler)
            .await
            .header,
        FedHeader::End { id: 1, .. }
    ));
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn notice_lane_checks_caps_fence_and_driver_close() {
    let ((stream, noise, mut negotiated), _peer, ours) = notice_test_pair().await;
    negotiated.peer_max_body_bytes = 3;
    let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let lane = handle.notice_lane(1);
    assert!(
        matches!(lane.try_send(vec![0; 4]), Err(NoticeSendError::Send {
        error: SessionSendError::BodyTooLarge { actual: 4, limit: 3 }, body
    }) if body.len() == 4)
    );
    handle.fence();
    assert!(matches!(
        lane.try_send(vec![0]),
        Err(NoticeSendError::Send {
            error: SessionSendError::Closed,
            ..
        })
    ));
    drop(driver);
    assert!(matches!(
        lane.try_send(vec![0]),
        Err(NoticeSendError::Send {
            error: SessionSendError::Closed,
            ..
        })
    ));

    let ((stream, noise, negotiated), _peer, ours) = notice_test_pair().await;
    let (driver, handle, _events) = SessionDriver::new(stream, noise, negotiated, ours);
    let receipt = handle.notice_lane(1).try_send(vec![0]).unwrap();
    drop(driver);
    assert!(receipt.await.is_err());
    assert!(matches!(
        handle.notice_lane(2).try_send(vec![0]),
        Err(NoticeSendError::Send {
            error: SessionSendError::Closed,
            ..
        })
    ));
}
