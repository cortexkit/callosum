#[tokio::test(start_paused = true)]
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

#[tokio::test(start_paused = true)]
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

#[tokio::test]
async fn rsa_approval_key_requires_both_features_from_both_hellos() {
    use crate::approval_key::{FEATURE, RSA_FEATURE};
    let both = &[FEATURE, RSA_FEATURE][..];
    let legacy = &[FEATURE][..];
    let rsa_only = &[RSA_FEATURE][..];
    for (a, b, expected) in [
        (both, both, true),
        (both, legacy, false),
        (legacy, both, false),
        (both, rsa_only, false),
        (rsa_only, both, false),
    ] {
        let alice = params_with_features("alice", INC_A, a);
        let bob = params_with_features("bob", INC_B, b);
        let pair = establish_pair_with_params(CarrierKind::Tcp, alice, bob).await;
        for result in [&pair.0 .2, &pair.1 .2] {
            assert_eq!(
                result.peer_supports_rsa_approval_key(),
                expected,
                "{a:?}, {b:?}"
            );
            assert_eq!(
                result.peer_features.iter().any(|f| f == RSA_FEATURE),
                expected
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn introduction_frames_need_both_offers_and_an_ordinary_session() {
    use crate::introduce::{Frame, ADDED_FEATURE, FEATURE};
    let both = &[FEATURE, ADDED_FEATURE][..];
    let legacy = &[FEATURE][..];
    for (alice_offers, bob_offers, added, share, violation) in [
        (legacy, legacy, false, false, None),
        (
            legacy,
            &[],
            false,
            false,
            Some("introduction frame without introduce-v1"),
        ),
        (
            &[],
            legacy,
            false,
            false,
            Some("introduction frame without introduce-v1"),
        ),
        (
            legacy,
            legacy,
            false,
            true,
            Some("illegal frame or overlapping call on share session"),
        ),
        (both, both, true, false, None),
        (both, legacy, false, false, None),
        (
            both,
            legacy,
            true,
            false,
            Some("introduction added member without introduce-added-v1"),
        ),
        (
            legacy,
            both,
            true,
            false,
            Some("introduction added member without introduce-added-v1"),
        ),
    ] {
        let alice = params_with_features("alice", INC_A, alice_offers);
        let bob = params_with_features("bob", INC_B, bob_offers);
        let ((mut sa, mut na, _), (sb, nb, rb)) =
            establish_pair_with_params(CarrierKind::Tcp, alice, bob.clone()).await;
        assert_eq!(
            rb.peer_supports_introductions(),
            alice_offers.contains(&FEATURE) && bob_offers.contains(&FEATURE)
        );
        assert_eq!(
            rb.peer_supports_introduction_added(),
            alice_offers.contains(&ADDED_FEATURE) && bob_offers.contains(&ADDED_FEATURE)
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
        let frame = Frame::Open {
            introduction_id: [1; 16],
            device_key: [2; 32],
            machine_id: [3; 16],
            added,
        };
        let wire = crate::frame::encode_frame(frame.header().as_bytes(), &[]).unwrap();
        send_plaintext(&mut sa, &mut na, &wire).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .unwrap()
            .unwrap();
        if let Some(expected) = violation {
            assert!(matches!(
                event,
                SessionEvent::Closed(CloseReason::Violation { what }) if what == expected
            ));
            task.await.unwrap();
        } else {
            assert!(matches!(event, SessionEvent::Frame(FedFrame {
                header: FedHeader::Introduce(received), ..
            }) if received == frame));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }
}
