// The session assertion (fed-wire §3.6.1): only a well-formed, bodyless
// `session_assertion` that is the first frame after hello on an ordinary
// session surfaces, once. Every other assertion is ignored, never a violation.
mod session_assertion {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;

    const ASSERTION: &[u8] = b"cbor assertion bytes";

    fn assertion_header(assertion: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "session_assertion",
            "assertion": URL_SAFE_NO_PAD.encode(assertion),
        }))
        .unwrap()
    }

    fn assertion_frame(assertion: &[u8]) -> Vec<u8> {
        encode_frame(&assertion_header(assertion), &[]).unwrap()
    }

    /// A call frame whose arrival as an event proves the session kept going.
    fn call_frame(seq: u64) -> Vec<u8> {
        encode_frame(
            &call_header(INC_A, seq, "stub", None, None, None, 300_000),
            b"tiny",
        )
        .unwrap()
    }

    /// Send `frames` as the peer's first frames after hello, then a call, and
    /// return every event bob surfaces up to and including that call.
    async fn events_before_call(frames: &[Vec<u8>]) -> Vec<SessionEvent> {
        let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, mut events) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
        let task = tokio::spawn(driver.run());
        for frame in frames {
            send_plaintext(&mut sa, &mut na, frame).await.unwrap();
        }
        send_plaintext(&mut sa, &mut na, &call_frame(77)).await.unwrap();
        let mut seen = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .expect("the session must keep delivering events")
                .expect("the session must stay open");
            let is_call = matches!(
                &event,
                SessionEvent::Frame(FedFrame { header: FedHeader::Call { effect, .. }, .. })
                    if effect.seq == 77
            );
            assert!(
                !matches!(event, SessionEvent::Closed(_)),
                "an assertion must never close the session: {event:?}"
            );
            seen.push(event);
            if is_call {
                break;
            }
        }
        task.abort();
        seen
    }

    fn assertions(events: &[SessionEvent]) -> Vec<Vec<u8>> {
        events
            .iter()
            .filter_map(|event| match event {
                SessionEvent::SessionAssertion { assertion } => Some(assertion.clone()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn first_frame_assertion_is_surfaced_once_and_a_second_is_ignored() {
        let events = events_before_call(&[
            assertion_frame(ASSERTION),
            assertion_frame(b"second assertion"),
        ])
        .await;
        assert_eq!(assertions(&events), vec![ASSERTION.to_vec()]);
        assert!(
            matches!(&events[0], SessionEvent::SessionAssertion { .. }),
            "the assertion is surfaced before later frames: {events:?}"
        );
    }

    #[tokio::test]
    async fn malformed_or_oversized_assertion_is_ignored_and_the_session_continues() {
        let valid = URL_SAFE_NO_PAD.encode(ASSERTION);
        let padded = format!("{valid}=");
        let standard = base64::engine::general_purpose::STANDARD.encode([0xfb, 0xff]);
        let oversized = URL_SAFE_NO_PAD.encode(vec![7u8; crate::frame::MAX_SESSION_ASSERTION_HEADER]);
        let headers = [
            json!({"type": "session_assertion", "assertion": valid, "extra": true}),
            json!({"type": "session_assertion"}),
            json!({"type": "session_assertion", "assertion": 5}),
            json!({"type": "session_assertion", "assertion": ""}),
            json!({"type": "session_assertion", "assertion": padded}),
            json!({"type": "session_assertion", "assertion": standard}),
            json!({"type": "session_assertion", "assertion": oversized}),
        ];
        let mut bad_frames: Vec<Vec<u8>> = headers
            .iter()
            .map(|header| encode_frame(&serde_json::to_vec(header).unwrap(), &[]).unwrap())
            .collect();
        bad_frames.push(encode_frame(&assertion_header(ASSERTION), b"body").unwrap());
        for bad in bad_frames {
            // The malformed frame was the first one, so a later valid
            // assertion is no longer first and is ignored too.
            let events = events_before_call(&[bad, assertion_frame(ASSERTION)]).await;
            assert!(assertions(&events).is_empty(), "{events:?}");
        }
    }

    /// This side can't check the Android form yet. It takes the place of the
    /// first frame like any bad proof, and the session goes on without a mark.
    #[tokio::test]
    async fn android_form_marks_nothing_and_the_session_continues() {
        let android = crate::pairing::SessionProof::AndroidKey {
            signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        }
        .frame()
        .unwrap();
        let events = events_before_call(&[android, assertion_frame(ASSERTION)]).await;
        assert!(assertions(&events).is_empty(), "{events:?}");
    }

    #[tokio::test]
    async fn assertion_after_another_first_frame_is_ignored() {
        let keepalive = encode_frame(&keepalive_header(None), &[]).unwrap();
        let unknown = encode_frame(br#"{"type":"future_frame"}"#, &[]).unwrap();
        for first in [keepalive, unknown, call_frame(5)] {
            let events = events_before_call(&[first, assertion_frame(ASSERTION)]).await;
            assert!(assertions(&events).is_empty(), "{events:?}");
        }
    }

    #[tokio::test]
    async fn both_ends_expose_the_same_handshake_hash() {
        let ((_sa, na, _ra), (_sb, nb, _rb)) = establish_pair(CarrierKind::Tcp).await;
        assert_eq!(na.handshake_hash(), nb.handshake_hash());
        assert_ne!(na.handshake_hash(), [0; 32]);
        let ((_sc, nc, _rc), _) = establish_pair(CarrierKind::Tcp).await;
        assert_ne!(na.handshake_hash(), nc.handshake_hash(), "h differs per session");
    }

    #[tokio::test]
    async fn assertion_on_a_share_session_is_ignored_not_a_violation() {
        let ((stream, noise, negotiated), _peer) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, _events) =
            SessionDriver::new(stream, noise, negotiated, params("server", INC_A));
        let mut driver = driver.serving_shares();
        let frame = || FedFrame {
            header: crate::frame::parse_header(&assertion_header(ASSERTION)).unwrap(),
            body: Vec::new(),
        };
        // Before share_ready, and again after it, as the first and a later frame.
        assert!(matches!(driver.dispatch(frame(), None), Dispatch::Continue));
        driver.note_share_frame_written(&crate::share::share_ready_header(), false);
        assert!(matches!(driver.dispatch(frame(), None), Dispatch::Continue));
    }

    #[test]
    fn assertion_header_schema_is_closed() {
        let parse = |header: &serde_json::Value| {
            crate::frame::parse_header(&serde_json::to_vec(header).unwrap()).unwrap()
        };
        assert_eq!(
            parse(&json!({"type": "session_assertion", "assertion": URL_SAFE_NO_PAD.encode(ASSERTION)})),
            FedHeader::SessionAssertion { assertion: Some(ASSERTION.to_vec()) }
        );
        assert_eq!(
            parse(&json!({"type": "session_assertion", "assertion": "AA", "other": 1})),
            FedHeader::SessionAssertion { assertion: None }
        );
    }
}
