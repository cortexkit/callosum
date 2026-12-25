#[tokio::test]
async fn subscription_negotiation_requires_both_features_in_both_hellos() {
    for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
        for ours in 0..4 {
            for theirs in 0..4 {
                let features = |bits| {
                    [FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1]
                        .into_iter()
                        .enumerate()
                        .filter_map(|(i, feature)| (bits & (1 << i) != 0).then_some(feature))
                        .collect::<Vec<_>>()
                };
                let ((_, _, a), (_, _, b)) = establish_pair_with_params(
                    carrier,
                    params_with_features("alice", INC_A, &features(ours)),
                    params_with_features("bob", INC_B, &features(theirs)),
                )
                .await;
                assert_eq!(
                    a.peer_supports_subscriptions(),
                    ours == 3 && theirs == 3,
                    "{ours}/{theirs}"
                );
                assert_eq!(
                    b.peer_supports_subscriptions(),
                    ours == 3 && theirs == 3,
                    "{ours}/{theirs}"
                );
                assert_eq!(
                    a.peer_features.iter().any(|f| f == FEATURE_SUBSCRIBE_V1),
                    ours == 3 && theirs == 3
                );
            }
        }
    }
}

#[test]
fn notice_lane_header_matches_the_subscription_codec() {
    for id in [0, 1, 17, (1u64 << 53) - 1] {
        assert_eq!(
            notice_header(id),
            crate::frame::subscription_header(&FedHeader::Notice { id }).unwrap(),
            "{id}"
        );
    }
}

#[test]
fn subscription_hello_advertises_configured_cap_only_with_feature() {
    for cap in [1, 16, 64] {
        for features in [
            vec![],
            vec![FEATURE_MGMT_V1],
            vec![FEATURE_SUBSCRIBE_V1],
            vec![FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1],
        ] {
            let mut params = params_with_features("bob", INC_B, &features);
            params.max_subscriptions = cap;
            let header: serde_json::Value =
                serde_json::from_slice(&encode_hello(&params, &HelloAnnouncement::default()))
                    .unwrap();
            if features.contains(&FEATURE_SUBSCRIBE_V1) {
                assert_eq!(header["max_subscriptions"], cap);
            } else {
                assert!(header.get("max_subscriptions").is_none());
            }
        }
    }
}

#[tokio::test]
async fn subscription_invalid_hello_caps_get_limits_bye_and_close() {
    for features in [
        serde_json::json!([]),
        serde_json::json!(["mgmt-v1", "subscribe-v1"]),
    ] {
        for cap in ["0", "65", "-1", "1.0", "true", "\"16\"", "null"] {
            let header = crafted_hello(|doc| {
                doc.insert("features".into(), features.clone());
                doc.insert(
                    "max_subscriptions".into(),
                    serde_json::from_str(cap).unwrap(),
                );
            });
            let alice = DeviceKeypair::generate().unwrap();
            let bob = DeviceKeypair::generate().unwrap();
            let (mut a, mut b) = tokio::io::duplex(1 << 20);
            let pinned = [alice.public()];
            let (na, nb) = tokio::join!(
                initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
                respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned)
            );
            let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
            let task = tokio::spawn(async move {
                let error = exchange_hello(&mut a, &mut na, &params("alice", INC_A))
                    .await
                    .unwrap_err();
                assert!(matches!(error, HelloError::LimitsUnsupported { .. }));
                assert!(send_hello_refusal_bye(&mut a, &mut na, &error)
                    .await
                    .unwrap());
            });
            send_plaintext(&mut b, &mut nb, &encode_frame(&header, &[]).unwrap())
                .await
                .unwrap();
            let mut plaintext = Vec::new();
            noise_recv(&mut b, &mut nb, &mut plaintext).await.unwrap();
            assert!(matches!(
                FrameAssembler::new(4096).feed(&plaintext).unwrap()[0].header,
                FedHeader::Hello(_)
            ));
            plaintext.clear();
            noise_recv(&mut b, &mut nb, &mut plaintext).await.unwrap();
            assert!(
                matches!(&FrameAssembler::new(4096).feed(&plaintext).unwrap()[0].header,
                FedHeader::Bye { code, .. } if code == "fed_limits_unsupported"),
                "{cap}"
            );
            task.await.unwrap();
            let mut byte = [0];
            assert_eq!(
                tokio::io::AsyncReadExt::read(&mut b, &mut byte)
                    .await
                    .unwrap(),
                0
            );
        }
    }
    // An origin need not supply a serving cap, even when it offers subscriptions.
    assert!(receive_hello(crafted_hello(|doc| {
        doc.insert(
            "features".into(),
            serde_json::json!(["mgmt-v1", "subscribe-v1"]),
        );
    }))
    .await
    .is_ok());
}

async fn subscription_assert_protocol_close(
    carrier: CarrierKind,
    stream: &mut TestStream,
    noise: &mut NoiseSession,
    events: &mut mpsc::Receiver<SessionEvent>,
    task: tokio::task::JoinHandle<()>,
) {
    let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
        "{event:?}"
    );
    let mut plaintext = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        noise_recv(stream, noise, &mut plaintext),
    )
    .await
    .unwrap()
    .unwrap();
    let frames = FrameAssembler::new(4096).feed(&plaintext).unwrap();
    assert_eq!(frames.len(), 1);
    assert!(
        matches!(&frames[0].header, FedHeader::Bye { code, .. } if code == "fed_protocol_violation")
    );
    task.await.unwrap();
    let mut byte = [0];
    match tokio::io::AsyncReadExt::read(stream, &mut byte).await {
        Ok(0) => {}
        // Over a WebSocket the bye is followed by the WebSocket close, which
        // the carrier reports as the end of the stream.
        Err(error)
            if matches!(carrier, CarrierKind::Ws)
                && error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("violation bye must close transport: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn subscription_feature_gate_and_bidirectional_frames() {
    for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
        for negotiated in [false, true] {
            for header in [
                FedHeader::Subscribe {
                    id: 0,
                    module: "stub".into(),
                    op: "watch".into(),
                },
                FedHeader::Unsubscribe { id: 0 },
                FedHeader::Open { id: 0 },
                FedHeader::SubscriptionRefused {
                    id: 0,
                    code: "future_refusal".into(),
                },
                FedHeader::Notice { id: 0 },
                FedHeader::End {
                    id: 0,
                    reason: "completed".into(),
                },
            ] {
                let features: &[&str] = if negotiated {
                    &[FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1]
                } else {
                    &[]
                };
                let ours = params_with_features("bob", INC_B, features);
                let ((mut sa, mut na, _), (sb, nb, rb)) = establish_pair_with_params(
                    carrier,
                    params_with_features("alice", INC_A, features),
                    ours.clone(),
                )
                .await;
                let (driver, _handle, mut events) = SessionDriver::new(sb, nb, rb, ours);
                let task = tokio::spawn(driver.run());
                let frame = encode_frame(&crate::frame::subscription_header(&header).unwrap(), &[])
                    .unwrap();
                send_plaintext(&mut sa, &mut na, &frame).await.unwrap();
                if negotiated {
                    let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(matches!(event, SessionEvent::Frame(frame) if frame.header == header));
                    task.abort();
                } else {
                    subscription_assert_protocol_close(
                        carrier,
                        &mut sa,
                        &mut na,
                        &mut events,
                        task,
                    )
                    .await;
                }
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn subscription_ids_increase_even_after_refusal() {
    for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
        for rejected in [0, 1, 2] {
            let features = &[FEATURE_MGMT_V1, FEATURE_SUBSCRIBE_V1];
            let ours = params_with_features("bob", INC_B, features);
            let ((mut sa, mut na, _), (sb, nb, rb)) = establish_pair_with_params(
                carrier,
                params_with_features("alice", INC_A, features),
                ours.clone(),
            )
            .await;
            let (driver, handle, mut events) = SessionDriver::new(sb, nb, rb, ours);
            let task = tokio::spawn(driver.run());
            for id in [0, 2] {
                let header = crate::frame::subscription_header(&FedHeader::Subscribe {
                    id,
                    module: "stub".into(),
                    op: "watch".into(),
                })
                .unwrap();
                send_plaintext(&mut sa, &mut na, &encode_frame(&header, &[]).unwrap())
                    .await
                    .unwrap();
                assert!(
                    matches!(tokio::time::timeout(Duration::from_secs(30), events.recv()).await.unwrap().unwrap(),
                    SessionEvent::Frame(FedFrame { header: FedHeader::Subscribe { id: received, .. }, .. }) if received == id)
                );
                let header = crate::frame::subscription_header(&FedHeader::SubscriptionRefused {
                    id,
                    code: "fed_not_exposed".into(),
                })
                .unwrap();
                handle
                    .send(OutboundFrame {
                        header_json: header,
                        body: Vec::new(),
                    })
                    .await
                    .unwrap();
                let mut plaintext = Vec::new();
                noise_recv(&mut sa, &mut na, &mut plaintext).await.unwrap();
                assert!(
                    matches!(&FrameAssembler::new(4096).feed(&plaintext).unwrap()[0].header,
                    FedHeader::SubscriptionRefused { id: received, .. } if *received == id)
                );
            }
            let header =
                crate::frame::subscription_header(&FedHeader::Unsubscribe { id: 2 }).unwrap();
            send_plaintext(&mut sa, &mut na, &encode_frame(&header, &[]).unwrap())
                .await
                .unwrap();
            assert!(matches!(
                events.recv().await.unwrap(),
                SessionEvent::Frame(FedFrame {
                    header: FedHeader::Unsubscribe { id: 2 },
                    ..
                })
            ));
            let header = crate::frame::subscription_header(&FedHeader::Subscribe {
                id: rejected,
                module: "stub".into(),
                op: "watch".into(),
            })
            .unwrap();
            send_plaintext(&mut sa, &mut na, &encode_frame(&header, &[]).unwrap())
                .await
                .unwrap();
            subscription_assert_protocol_close(carrier, &mut sa, &mut na, &mut events, task).await;
        }
    }
}
