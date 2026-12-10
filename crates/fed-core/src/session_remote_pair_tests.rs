#[tokio::test]
async fn remote_pair_control_needs_both_offers_and_an_ordinary_session() {
    let feature = [crate::remote_pair::FEATURE];
    for (alice_offers, bob_offers, share, allowed) in [
        (true, true, false, true),
        (true, false, false, false),
        (false, true, false, false),
        (true, true, true, false),
    ] {
        let alice = params_with_features("alice", INC_A, if alice_offers { &feature } else { &[] });
        let bob = params_with_features("bob", INC_B, if bob_offers { &feature } else { &[] });
        let ((mut sa, mut na, _), (sb, nb, rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice, bob.clone()).await;
        assert_eq!(
            rb.peer_supports_remote_pairing(),
            alice_offers && bob_offers
        );
        let (driver, _handle, mut events) = SessionDriver::new(sb, nb, rb, bob);
        let task = tokio::spawn(
            if share {
                driver.serving_shares()
            } else {
                driver
            }
            .run(),
        );
        let wire = crate::remote_pair::Frame::Open {
            device_key: [0x35; 32],
            class: crate::remote_pair::Class::Phone,
        }
        .encode();
        send_plaintext(&mut sa, &mut na, &wire).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap()
            .unwrap();
        if allowed {
            assert!(
                matches!(
                    event,
                    SessionEvent::Frame(FedFrame {
                        header: FedHeader::RemotePairOpen { .. },
                        ..
                    })
                ),
                "{event:?}"
            );
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert!(
                matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
                "{event:?}"
            );
            task.await.unwrap();
        }
    }
}

#[tokio::test]
async fn approval_key_control_needs_both_offers_and_an_ordinary_session() {
    use crate::approval_key::{Frame, FEATURE};
    for (alice_offers, bob_offers, share) in [
        (true, true, false),
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let feature = [FEATURE];
        let alice = params_with_features("alice", INC_A, if alice_offers { &feature } else { &[] });
        let bob = params_with_features("bob", INC_B, if bob_offers { &feature } else { &[] });
        let ((mut sa, mut na, _), (sb, nb, rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice, bob.clone()).await;
        assert_eq!(rb.peer_supports_approval_key(), alice_offers && bob_offers);
        let (driver, _handle, mut events) = SessionDriver::new(sb, nb, rb, bob);
        let task = tokio::spawn(
            if share {
                driver.serving_shares()
            } else {
                driver
            }
            .run(),
        );
        let frame = Frame::Vouch {
            request_id: [1; 16],
            device_key: [2; 32],
            approval_key: "bad key".into(),
        };
        let wire = crate::frame::encode_frame(frame.header().to_string().as_bytes(), &[]).unwrap();
        send_plaintext(&mut sa, &mut na, &wire).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap()
            .unwrap();
        if alice_offers && bob_offers && !share {
            assert!(matches!(event, SessionEvent::Frame(FedFrame {
                header: FedHeader::ApprovalKey(received), ..
            }) if received == frame));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert!(matches!(
                event,
                SessionEvent::Closed(CloseReason::Violation { .. })
            ));
            task.await.unwrap();
        }
    }
}
