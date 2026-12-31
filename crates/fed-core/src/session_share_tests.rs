// Share sessions (fed-wire §3.7): the hello's `session_kind`, the closed share
// headers, ordinary sessions refusing share frames, and the share-v1 vectors,
// which are generated here from the production builders and decoders.
mod share {
    use super::*;
    use crate::frame::HeaderError;
    use crate::share::*;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    /// Where the committed vectors live, relative to this crate.
    const VECTOR_DIR: &str = "../../test-vectors/share-v1";
    /// The vector files the generator writes, in the order it writes them.
    const VECTOR_FILES: [&str; 4] = [
        "hellos.json",
        "frames.json",
        "codes.json",
        "dispositions.json",
    ];

    /// Canonical UUIDv7 share ids. The first 48 bits are a Unix time in ms.
    const SHARE_ID: &str = "0192f3a4-5b6c-7d8e-9f01-23456789abcd";
    /// A live module id (the vendored-id scanner refuses unknown ones).
    const MODULE: &str = "alfonso-core";
    const CALL_BODY: &[u8] = br#"{"method":"messages.send","params":{"text":"hello"}}"#;
    const RESPONSE_BODY: &[u8] = br#"{"message_id":"m-41"}"#;

    // ------------------------------------------------------------------
    // Shared helpers
    // ------------------------------------------------------------------

    /// The phone's hello parameters every share hello vector is built on.
    fn phone_params() -> HelloParams {
        HelloParams {
            max_subscriptions: crate::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16_777_216,
            max_in_flight: 64,
            keepalive_interval_ms: 15_000,
            incarnation: INC_A.to_string(),
            ledger_epoch: "9b1d5c2e-0f3a-4e7b-8c6d-1a2b3c4d5e6f".to_string(),
            device_name: "vector-phone".to_string(),
            features: vec![FEATURE_MGMT_V1.to_string(), FEATURE_EFFECTS_V1.to_string()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    fn share_hello_doc() -> Value {
        serde_json::from_slice(&encode_share_hello(
            &phone_params(),
            &HelloAnnouncement::default(),
        ))
        .unwrap()
    }

    /// Run the real hello exchange where the side receiving `header` is the
    /// Noise responder (`receiver_is_responder`) or the Noise initiator.
    async fn receive_hello_as(
        header: Vec<u8>,
        receiver_is_responder: bool,
    ) -> Result<NegotiatedSession, HelloError> {
        let alice = DeviceKeypair::generate().unwrap();
        let bob = DeviceKeypair::generate().unwrap();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        let pinned = [alice.public()];
        let (na, nb) = tokio::join!(
            initiate(&mut a, std::sync::Arc::new(alice.clone()), bob.public()),
            respond(&mut b, std::sync::Arc::new(bob.clone()), &pinned),
        );
        let (mut na, mut nb) = (na.unwrap(), nb.unwrap());
        let record = encode_frame(&header, &[]).unwrap();
        if receiver_is_responder {
            send_plaintext(&mut a, &mut na, &record).await.unwrap();
            exchange_hello(&mut b, &mut nb, &params("bob", INC_B)).await
        } else {
            send_plaintext(&mut b, &mut nb, &record).await.unwrap();
            exchange_hello(&mut a, &mut na, &params("alice", INC_A)).await
        }
    }

    /// A stable label for a decoder refusal, used as the vectors' `violation`.
    fn violation_label(error: &FrameError) -> String {
        match error {
            FrameError::Header(HeaderError::FieldRange { field }) => format!("field_range:{field}"),
            FrameError::Header(HeaderError::MissingField { field }) => {
                format!("missing_field:{field}")
            }
            FrameError::Header(HeaderError::FieldType { field }) => format!("field_type:{field}"),
            FrameError::Header(HeaderError::Json(_)) => "header_json".to_string(),
            FrameError::BodyTooLarge { .. } => "body_too_large".to_string(),
            FrameError::UnexpectedBody { .. } => "unexpected_body".to_string(),
            FrameError::HeaderTooLarge { .. } => "header_too_large".to_string(),
            FrameError::EmptyHeader => "empty_header".to_string(),
        }
    }

    /// Decode exactly one frame with the production assembler, or the label of
    /// its refusal.
    fn decode_one(bytes: &[u8], max_body_bytes: usize) -> Result<FedFrame, String> {
        let mut assembler = FrameAssembler::new(max_body_bytes);
        let mut frames = assembler.feed(bytes).map_err(|e| violation_label(&e))?;
        assert!(
            frames.len() == 1 && !assembler.in_progress(),
            "a vector frame must decode to exactly one complete frame"
        );
        Ok(frames.remove(0))
    }

    /// The header and declared body length of a frame whose body is never
    /// sent: the receiver must refuse the declaration before buffering any
    /// body byte.
    fn declaration_only(header: &[u8], declared_body_len: u32) -> Vec<u8> {
        let mut out = (header.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(header);
        out.extend_from_slice(&declared_body_len.to_le_bytes());
        out
    }

    fn edited(header: &[u8], edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
        let mut doc: Value = serde_json::from_slice(header).unwrap();
        edit(doc.as_object_mut().unwrap());
        serde_json::to_vec(&doc).unwrap()
    }

    fn call_header() -> Vec<u8> {
        share_call_header(SHARE_ID, MODULE).unwrap()
    }

    fn result_header(kind: ShareResultKind, never_ran: bool) -> Vec<u8> {
        share_result_header(SHARE_ID, kind, never_ran).unwrap()
    }

    fn error_body(code: &str) -> Vec<u8> {
        share_error_body(code, &error_message(code))
    }

    fn error_message(code: &str) -> String {
        match code {
            ERR_SHARE_CLOCK => "share id time is outside the admission window",
            ERR_SHARE_EXPIRED_ID => "share id is at or below the prune boundary",
            ERR_SHARE_ID_CONFLICT => "share id already names a different request",
            ERR_SHARE_OUTCOME_WITHHELD => "the module ran; its answer is not available",
            ERR_DISPATCH_AMBIGUOUS => "the outcome of this share call cannot be proven",
            "fed_busy" => "no capacity for a share call",
            "fed_not_exposed" => "operation is not exposed for share calls",
            "fed_target_unavailable" => "target module is unavailable",
            "fed_unknown_module" => "module is not configured for this peer",
            "fed_bad_call" => "share call body is not a management call",
            other => panic!("no vector message for {other}"),
        }
        .to_string()
    }

    /// Run `frame` into an ordinary session's driver and return the bye code
    /// the driver answers with.
    async fn ordinary_session_verdict(frame: &[u8]) -> String {
        let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, mut events) = SessionDriver::new(sb, nb, rb, params("bob", INC_B));
        let task = tokio::spawn(driver.run());
        send_plaintext(&mut sa, &mut na, frame).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("an ordinary session must answer a share frame")
            .unwrap();
        assert!(
            matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
            "a share frame must close an ordinary session as a violation: {event:?}"
        );
        let mut plaintext = Vec::new();
        noise_recv(&mut sa, &mut na, &mut plaintext).await.unwrap();
        let frames = FrameAssembler::new(4096).feed(&plaintext).unwrap();
        task.await.unwrap();
        match &frames[0].header {
            FedHeader::Bye { code, .. } => code.clone(),
            other => panic!("expected a bye, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Named behaviour tests
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn share_hello_is_read_as_a_share_session_by_the_responder() {
        let negotiated = receive_hello_as(serde_json::to_vec(&share_hello_doc()).unwrap(), true)
            .await
            .expect("a share hello is a valid hello");
        assert_eq!(negotiated.peer_session_kind, SessionKind::Share);

        let mut ordinary = share_hello_doc();
        ordinary.as_object_mut().unwrap().remove("session_kind");
        let negotiated = receive_hello_as(serde_json::to_vec(&ordinary).unwrap(), true)
            .await
            .unwrap();
        assert_eq!(negotiated.peer_session_kind, SessionKind::Ordinary);
    }

    #[tokio::test]
    async fn specialized_hello_refuses_out_of_range_transport_limits() {
        for (field, value) in [("keepalive_interval_ms", 0), ("max_body_bytes", 0)] {
            let mut hello = share_hello_doc();
            hello[field] = json!(value);
            let error = receive_hello_as(serde_json::to_vec(&hello).unwrap(), true)
                .await
                .expect_err("a share hello must obey the same transport limits");
            assert_eq!(error.bye_code(), Some("fed_limits_unsupported"), "{field}");
        }
    }

    #[tokio::test]
    async fn hello_session_kind_other_than_share_is_refused_with_limits_bye() {
        for value in [
            json!("sharing"),
            json!("Share"),
            json!("ordinary"),
            json!(""),
            json!(1),
            json!(null),
        ] {
            let mut hello = share_hello_doc();
            hello["session_kind"] = value.clone();
            let error = receive_hello_as(serde_json::to_vec(&hello).unwrap(), true)
                .await
                .expect_err("an unknown session_kind must be refused");
            assert_eq!(error.bye_code(), Some("fed_limits_unsupported"), "{value}");
        }
    }

    #[tokio::test]
    async fn share_hello_with_connection_attempt_id_is_refused_with_limits_bye() {
        let mut hello = share_hello_doc();
        hello["connection_attempt_id"] = json!("0123456789abcdef0123456789abcdef");
        let error = receive_hello_as(serde_json::to_vec(&hello).unwrap(), true)
            .await
            .expect_err("a share hello carrying connection_attempt_id must be refused");
        assert_eq!(error.bye_code(), Some("fed_limits_unsupported"));
    }

    #[tokio::test]
    async fn share_hello_from_the_noise_responder_is_a_protocol_violation() {
        let error = receive_hello_as(serde_json::to_vec(&share_hello_doc()).unwrap(), false)
            .await
            .expect_err("only the dialing side may open a share session");
        assert_eq!(error.bye_code(), Some("fed_protocol_violation"));
    }

    #[test]
    #[should_panic(expected = "must not carry connection_attempt_id")]
    fn share_hello_builder_refuses_a_connection_attempt_id() {
        let mut params = phone_params();
        params.connection_attempt_id = Some("0123456789abcdef0123456789abcdef".to_string());
        encode_share_hello(&params, &HelloAnnouncement::default());
    }

    #[tokio::test(start_paused = true)]
    async fn ordinary_session_refuses_every_share_frame() {
        for frame in [
            encode_frame(&share_ready_header(), &[]).unwrap(),
            encode_frame(&call_header(), CALL_BODY).unwrap(),
            encode_frame(
                &result_header(ShareResultKind::Response, false),
                RESPONSE_BODY,
            )
            .unwrap(),
        ] {
            assert_eq!(
                ordinary_session_verdict(&frame).await,
                "fed_protocol_violation"
            );
        }
    }

    #[test]
    fn share_headers_are_closed() {
        let headers = [
            share_ready_header(),
            call_header(),
            result_header(ShareResultKind::Error, true),
        ];
        for header in &headers {
            assert!(parse_header(header).is_ok());
            let extra = edited(header, |obj| {
                obj.insert("op".into(), json!("messages.send"));
            });
            assert_eq!(
                parse_header(&extra),
                Err(HeaderError::FieldRange {
                    field: "header keys"
                }),
                "an extra member must be refused: {}",
                String::from_utf8_lossy(&extra)
            );
        }
        for (header, member) in [
            (&headers[1], "module"),
            (&headers[2], "k"),
            (&headers[2], "share_id"),
        ] {
            let missing = edited(header, |obj| {
                obj.remove(member);
            });
            assert!(parse_header(&missing).is_err(), "{member} is required");
        }
    }

    #[test]
    fn share_headers_refuse_a_non_canonical_share_id() {
        for id in [
            "0192F3A4-5B6C-7D8E-9F01-23456789ABCD",
            "0192f3a4-5b6c-4d8e-9f01-23456789abcd",
            "0192f3a4-5b6c-7d8e-cf01-23456789abcd",
            "0192f3a45b6c7d8e9f0123456789abcd",
        ] {
            for header in [
                call_header(),
                result_header(ShareResultKind::Response, false),
            ] {
                let bad = edited(&header, |obj| {
                    obj.insert("share_id".into(), json!(id));
                });
                assert_eq!(
                    parse_header(&bad),
                    Err(HeaderError::FieldRange { field: "share_id" }),
                    "share_id {id} must be refused"
                );
            }
            assert!(
                share_call_header(id, MODULE).is_err(),
                "builder must refuse {id}"
            );
        }
    }

    #[test]
    fn share_result_never_ran_is_written_only_when_true() {
        let absent: Value =
            serde_json::from_slice(&result_header(ShareResultKind::Error, false)).unwrap();
        assert!(absent.get("never_ran").is_none());
        let present: Value =
            serde_json::from_slice(&result_header(ShareResultKind::Error, true)).unwrap();
        assert_eq!(present["never_ran"], json!(true));
        for kind in [ShareResultKind::Response, ShareResultKind::InProgress] {
            assert!(share_result_header(SHARE_ID, kind, true).is_err());
        }
    }

    #[test]
    fn share_result_never_ran_has_one_encoding() {
        let base = result_header(ShareResultKind::Error, false);
        for value in [json!(false), json!(1), json!("true"), json!(null)] {
            let bad = edited(&base, |obj| {
                obj.insert("never_ran".into(), value.clone());
            });
            assert_eq!(
                parse_header(&bad),
                Err(HeaderError::FieldRange { field: "never_ran" }),
                "never_ran {value} must be refused"
            );
        }
        for kind in ["response", "in_progress"] {
            let bad = edited(&base, |obj| {
                obj.insert("k".into(), json!(kind));
                obj.insert("never_ran".into(), json!(true));
            });
            assert_eq!(
                parse_header(&bad),
                Err(HeaderError::FieldRange { field: "never_ran" }),
                "never_ran on {kind} must be refused"
            );
        }
    }

    #[test]
    fn share_result_never_ran_needs_a_refusal_code() {
        let header = result_header(ShareResultKind::Error, true);
        for code in ["fed_busy", ERR_SHARE_CLOCK] {
            let frame = encode_frame(&header, &error_body(code)).unwrap();
            assert!(decode_one(&frame, 4096).is_ok(), "{code}");
        }
        for code in [ERR_DISPATCH_AMBIGUOUS, ERR_SHARE_OUTCOME_WITHHELD] {
            let frame = encode_frame(&header, &error_body(code)).unwrap();
            assert_eq!(
                decode_one(&frame, 4096).unwrap_err(),
                "field_range:never_ran",
                "{code}"
            );
        }
        let module_error = br#"{"code":"executor_error","message":"module failed"}"#;
        let frame = encode_frame(&header, module_error).unwrap();
        assert_eq!(
            decode_one(&frame, 4096).unwrap_err(),
            "field_range:never_ran"
        );
    }

    #[test]
    fn share_call_body_cap_is_checked_before_buffering() {
        let header = call_header();
        let at_cap = declaration_only(&header, SHARE_CALL_BODY_MAX as u32);
        let mut assembler = FrameAssembler::new(16_777_216);
        assert!(assembler.feed(&at_cap).unwrap().is_empty());
        assert!(assembler.in_progress(), "a body at the cap is awaited");
        let over = declaration_only(&header, SHARE_CALL_BODY_MAX as u32 + 1);
        assert_eq!(decode_one(&over, 16_777_216).unwrap_err(), "body_too_large");
        // The smaller negotiated cap wins.
        let over_negotiated = declaration_only(&header, 4097);
        assert_eq!(
            decode_one(&over_negotiated, 4096).unwrap_err(),
            "body_too_large"
        );
    }

    #[test]
    fn share_disposition_follows_the_table() {
        let error = |code, never_ran| ShareAnswer::Result {
            kind: ShareResultKind::Error,
            never_ran,
            error_code: Some(code),
        };
        assert_eq!(
            share_disposition(error("fed_busy", true), true),
            ShareDisposition::RefusedNeverRan
        );
        assert_eq!(
            share_disposition(error("fed_busy", false), true),
            ShareDisposition::Unknown
        );
        assert_eq!(
            share_disposition(error("fed_busy", true), false),
            ShareDisposition::Discarded
        );
        assert_eq!(
            share_disposition(error(ERR_DISPATCH_AMBIGUOUS, true), true),
            ShareDisposition::Unknown,
            "never_ran on a code that cannot carry it proves nothing"
        );
        assert_eq!(
            share_disposition(error("executor_error", false), true),
            ShareDisposition::Sent
        );
        assert_eq!(
            share_disposition(ShareAnswer::ClosedBeforeReady { marked: true }, true),
            ShareDisposition::Unknown
        );
        assert_eq!(
            share_disposition(ShareAnswer::ClosedBeforeReady { marked: false }, true),
            ShareDisposition::FallBackToOutbox
        );
    }

    // ------------------------------------------------------------------
    // Vector generation
    // ------------------------------------------------------------------

    fn pretty(doc: &Value) -> String {
        let mut text = serde_json::to_string_pretty(doc).unwrap();
        text.push('\n');
        text
    }

    /// `hellos.json`: share hello shapes, each checked through the real hello
    /// exchange in the role the row names.
    async fn hellos_vector() -> Value {
        // (id, note, receiver_is_responder, edit of the phone's share hello)
        type Edit = Box<dyn Fn(&mut Value)>;
        let rows: Vec<(&str, &str, bool, Edit)> = vec![
            (
                "share_hello",
                "the phone's share hello: an ordinary hello plus session_kind \"share\", with no connection_attempt_id",
                true,
                Box::new(|_: &mut Value| {}),
            ),
            (
                "ordinary_hello_without_session_kind",
                "an absent session_kind means an ordinary session, exactly as before the member existed",
                true,
                Box::new(|h: &mut Value| {
                    h.as_object_mut().unwrap().remove("session_kind");
                }),
            ),
            (
                "computer_hello_advertising_share_v1",
                "a computer that serves share sessions lists share-v1 in every hello it sends; its own hello has no session_kind",
                false,
                Box::new(|h: &mut Value| {
                    let mut computer = phone_params();
                    computer.device_name = "vector-computer".to_string();
                    computer.features.push(FEATURE_SHARE_V1.to_string());
                    *h = serde_json::from_slice(&encode_hello(
                        &computer,
                        &HelloAnnouncement::default(),
                    ))
                    .unwrap();
                }),
            ),
            (
                "share_hello_with_connection_attempt_id",
                "a share hello must not carry connection_attempt_id: share sessions are never arbitrated",
                true,
                Box::new(|h: &mut Value| {
                    h["connection_attempt_id"] = json!("0123456789abcdef0123456789abcdef");
                }),
            ),
            ("session_kind_unknown", "any session_kind other than \"share\" is refused", true, Box::new(|h: &mut Value| h["session_kind"] = json!("sharing"))),
            ("session_kind_wrong_case", "the value is case-sensitive", true, Box::new(|h: &mut Value| h["session_kind"] = json!("Share"))),
            ("session_kind_ordinary_spelled_out", "only an absent member means ordinary", true, Box::new(|h: &mut Value| h["session_kind"] = json!("ordinary"))),
            ("session_kind_empty", "an empty string is not a kind", true, Box::new(|h: &mut Value| h["session_kind"] = json!(""))),
            ("session_kind_not_a_string", "a non-string value is refused like an unknown one", true, Box::new(|h: &mut Value| h["session_kind"] = json!(1))),
            ("session_kind_null", "null is not absence", true, Box::new(|h: &mut Value| h["session_kind"] = json!(null))),
            (
                "share_hello_from_noise_responder",
                "only the Noise initiator (the phone, which dials) may send a share hello",
                false,
                Box::new(|_: &mut Value| {}),
            ),
        ];
        let mut cases = Vec::new();
        for (id, note, receiver_is_responder, edit) in rows {
            let mut header = share_hello_doc();
            edit(&mut header);
            let bytes = serde_json::to_vec(&header).unwrap();
            let mut row = json!({
                "id": id,
                "note": note,
                "receiver": if receiver_is_responder { "noise_responder" } else { "noise_initiator" },
                "header": header,
                "frame_hex": hex::encode(encode_frame(&bytes, &[]).unwrap()),
            });
            match receive_hello_as(bytes, receiver_is_responder).await {
                Ok(negotiated) => {
                    row["expect"] = json!("accepted");
                    row["session_kind"] = json!(match negotiated.peer_session_kind {
                        SessionKind::Ordinary => "ordinary",
                        SessionKind::Share => "share",
                        SessionKind::LeafBridge => "leaf_bridge",
                    });
                }
                Err(error) => {
                    row["expect"] = json!("refused");
                    row["bye"] = json!(error.bye_code().expect("hello refusals carry a bye"));
                }
            }
            cases.push(row);
        }
        json!({
            "description": "share-v1 hello shapes (fed-wire §3.7, §6). Rows with expect \"accepted\" must be accepted and read as the named session_kind; rows with expect \"refused\" must be answered with the named bye and closed. receiver names the receiving side's Noise role.",
            "cases": cases,
        })
    }

    struct FrameCase {
        id: &'static str,
        note: &'static str,
        direction: &'static str,
        max_body_bytes: usize,
        header: Vec<u8>,
        body: Vec<u8>,
        /// Send only the header and this declared body length: the receiver
        /// must refuse it before buffering any body byte.
        declared_only: Option<u32>,
        valid: bool,
    }

    const TO_COMPUTER: &str = "phone_to_computer";
    const TO_PHONE: &str = "computer_to_phone";

    fn frame_cases() -> Vec<FrameCase> {
        let case = |id, note, direction, header: Vec<u8>, body: Vec<u8>, valid| FrameCase {
            id,
            note,
            direction,
            max_body_bytes: 16_777_216,
            header,
            body,
            declared_only: None,
            valid,
        };
        let ready = share_ready_header();
        let call = call_header();
        let response = result_header(ShareResultKind::Response, false);
        let error = result_header(ShareResultKind::Error, false);
        let never_ran = result_header(ShareResultKind::Error, true);
        let in_progress = result_header(ShareResultKind::InProgress, false);
        let mut at_cap_body = br#"{"method":"messages.send","params":{"text":""#.to_vec();
        let tail = br#""}}"#;
        at_cap_body.resize(SHARE_CALL_BODY_MAX - tail.len(), b'x');
        at_cap_body.extend_from_slice(tail);
        let result_at_cap = {
            let mut body = br#"{"text":""#.to_vec();
            body.resize(SHARE_RESULT_BODY_MAX - 2, b'y');
            body.extend_from_slice(br#""}"#);
            body
        };

        let mut cases = vec![
            case("share_ready", "the ready gate: calls may follow", TO_PHONE, ready.clone(), vec![], true),
            case("share_call", "one call: the body is the management call", TO_COMPUTER, call.clone(), CALL_BODY.to_vec(), true),
            case("share_call_empty_body", "the frame is well formed; the empty body is then refused fed_bad_call, not a violation", TO_COMPUTER, call.clone(), vec![], true),
            case("share_call_body_at_cap", "a request body of exactly SHARE_CALL_BODY_MAX bytes", TO_COMPUTER, call.clone(), at_cap_body, true),
            case("share_result_response", "the module's recorded response", TO_PHONE, response.clone(), RESPONSE_BODY.to_vec(), true),
            case("share_result_response_empty_body", "a response body may be empty", TO_PHONE, response.clone(), vec![], true),
            case("share_result_response_at_cap", "a body of exactly SHARE_RESULT_BODY_MAX bytes", TO_PHONE, response.clone(), result_at_cap, true),
            case("share_result_module_error", "a module error, rewrapped under fed-wire §8.5 because it used the fed_ prefix", TO_PHONE, error.clone(), br#"{"code":"executor_error","message":"module used a reserved federation error code","detail":{"code":"fed_busy"}}"#.to_vec(), true),
            case("share_result_refusal_without_never_ran", "never_ran absent: an earlier attempt of this id may have run", TO_PHONE, error.clone(), error_body("fed_busy"), true),
            case("share_result_refusal_with_never_ran", "never_ran present: no attempt of this id ever ran", TO_PHONE, never_ran.clone(), error_body("fed_busy"), true),
            case("share_result_clock_with_never_ran", "fed_share_clock always carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_SHARE_CLOCK), true),
            case("share_result_outcome_withheld", "the module ran; its answer is not available", TO_PHONE, error.clone(), error_body(ERR_SHARE_OUTCOME_WITHHELD), true),
            case("share_result_in_progress", "another attempt of this id is running; no body", TO_PHONE, in_progress.clone(), vec![], true),
            // Closed headers.
            case("share_ready_extra_member", "share headers are closed", TO_PHONE, edited(&ready, |o| { o.insert("session".into(), json!(1)); }), vec![], false),
            case("share_call_extra_member", "there is no operation field: the operation is the body's method", TO_COMPUTER, edited(&call, |o| { o.insert("op".into(), json!("messages.send")); }), CALL_BODY.to_vec(), false),
            case("share_result_extra_member", "share headers are closed", TO_PHONE, edited(&response, |o| { o.insert("body_omitted".into(), json!(false)); }), RESPONSE_BODY.to_vec(), false),
            case("share_call_missing_module", "every member is required", TO_COMPUTER, edited(&call, |o| { o.remove("module"); }), CALL_BODY.to_vec(), false),
            case("share_call_missing_share_id", "every member is required", TO_COMPUTER, edited(&call, |o| { o.remove("share_id"); }), CALL_BODY.to_vec(), false),
            case("share_result_missing_k", "every member is required", TO_PHONE, edited(&response, |o| { o.remove("k"); }), RESPONSE_BODY.to_vec(), false),
            case("share_result_unknown_k", "k is response, error or in_progress", TO_PHONE, edited(&response, |o| { o.insert("k".into(), json!("push")); }), RESPONSE_BODY.to_vec(), false),
            // share_id form.
            case("share_id_uppercase", "share_id is lowercase", TO_COMPUTER, edited(&call, |o| { o.insert("share_id".into(), json!(SHARE_ID.to_uppercase())); }), CALL_BODY.to_vec(), false),
            case("share_id_uuidv4", "share_id is a UUIDv7", TO_COMPUTER, edited(&call, |o| { o.insert("share_id".into(), json!("0192f3a4-5b6c-4d8e-9f01-23456789abcd")); }), CALL_BODY.to_vec(), false),
            case("share_id_wrong_variant", "share_id has the RFC 9562 variant (8, 9, a or b)", TO_COMPUTER, edited(&call, |o| { o.insert("share_id".into(), json!("0192f3a4-5b6c-7d8e-cf01-23456789abcd")); }), CALL_BODY.to_vec(), false),
            case("share_id_unhyphenated", "share_id is hyphenated", TO_COMPUTER, edited(&call, |o| { o.insert("share_id".into(), json!(SHARE_ID.replace('-', ""))); }), CALL_BODY.to_vec(), false),
            case("share_id_braced", "share_id has no braces", TO_PHONE, edited(&response, |o| { o.insert("share_id".into(), json!(format!("{{{SHARE_ID}}}"))); }), RESPONSE_BODY.to_vec(), false),
            case("share_id_not_a_string", "share_id is a string", TO_PHONE, edited(&response, |o| { o.insert("share_id".into(), json!(7)); }), RESPONSE_BODY.to_vec(), false),
            // Module id.
            case("share_call_module_with_colon", "module follows the module-id rule subscribe uses (fed-wire §5.1): no colon, dot or whitespace", TO_COMPUTER, edited(&call, |o| { o.insert("module".into(), json!("share:bad")); }), CALL_BODY.to_vec(), false),
            case("share_call_module_with_dot", "module follows the module-id rule subscribe uses (fed-wire §5.1): no colon, dot or whitespace", TO_COMPUTER, edited(&call, |o| { o.insert("module".into(), json!("share.bad")); }), CALL_BODY.to_vec(), false),
            case("share_call_module_with_space", "module follows the module-id rule subscribe uses (fed-wire §5.1): no colon, dot or whitespace", TO_COMPUTER, edited(&call, |o| { o.insert("module".into(), json!("share bad")); }), CALL_BODY.to_vec(), false),
            // never_ran.
            case("never_ran_false", "never_ran is absent or true; false is a second encoding of absent", TO_PHONE, edited(&error, |o| { o.insert("never_ran".into(), json!(false)); }), error_body("fed_busy"), false),
            case("never_ran_not_a_boolean", "never_ran is the JSON value true", TO_PHONE, edited(&error, |o| { o.insert("never_ran".into(), json!(1)); }), error_body("fed_busy"), false),
            case("never_ran_on_response", "only an error may carry never_ran", TO_PHONE, edited(&never_ran, |o| { o.insert("k".into(), json!("response")); }), RESPONSE_BODY.to_vec(), false),
            case("never_ran_on_in_progress", "only an error may carry never_ran", TO_PHONE, edited(&never_ran, |o| { o.insert("k".into(), json!("in_progress")); }), vec![], false),
            case("never_ran_on_dispatch_ambiguous", "fed_dispatch_ambiguous never carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_DISPATCH_AMBIGUOUS), false),
            case("never_ran_on_id_conflict", "fed_share_id_conflict never carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_SHARE_ID_CONFLICT), false),
            case("never_ran_on_expired_id", "fed_share_expired_id never carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_SHARE_EXPIRED_ID), false),
            case("never_ran_on_outcome_withheld", "fed_share_outcome_withheld never carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_SHARE_OUTCOME_WITHHELD), false),
            case("never_ran_on_bad_call", "fed_bad_call is decided before the record is read, so it never carries never_ran", TO_PHONE, never_ran.clone(), error_body(ERR_BAD_CALL), false),
            case("never_ran_on_module_error", "a module error proves the module ran", TO_PHONE, never_ran.clone(), br#"{"code":"executor_error","message":"module failed"}"#.to_vec(), false),
            // Bodies.
            case("share_ready_with_body", "share_ready has no body", TO_PHONE, ready.clone(), b"{}".to_vec(), false),
            case("share_result_in_progress_with_body", "in_progress has no body", TO_PHONE, in_progress.clone(), RESPONSE_BODY.to_vec(), false),
            case("share_result_error_body_not_json", "an error body is a fed-wire §8.5 error object", TO_PHONE, error.clone(), b"busy".to_vec(), false),
            case("share_result_error_body_without_code", "an error body has a non-empty string code", TO_PHONE, error.clone(), br#"{"message":"busy"}"#.to_vec(), false),
            case("share_result_error_body_empty", "an error body has a non-empty string code", TO_PHONE, error.clone(), vec![], false),
        ];
        let declared = |id, note, direction, max_body_bytes, header: &Vec<u8>, len| FrameCase {
            id,
            note,
            direction,
            max_body_bytes,
            header: header.clone(),
            body: vec![],
            declared_only: Some(len),
            valid: false,
        };
        cases.extend([
            declared("share_call_body_over_cap", "a declaration over SHARE_CALL_BODY_MAX is refused before any body byte is buffered", TO_COMPUTER, 16_777_216, &call, SHARE_CALL_BODY_MAX as u32 + 1),
            declared("share_call_body_over_negotiated_cap", "the smaller negotiated max_body_bytes wins", TO_COMPUTER, 4096, &call, 4097),
            declared("share_result_body_over_cap", "a declaration over SHARE_RESULT_BODY_MAX is refused before any body byte is buffered", TO_PHONE, 16_777_216, &response, SHARE_RESULT_BODY_MAX as u32 + 1),
        ]);
        cases
    }

    fn decoded_json(frame: &FedFrame) -> Value {
        let mut decoded = match &frame.header {
            FedHeader::ShareReady => json!({"type": "share_ready"}),
            FedHeader::ShareCall {
                share_id, module, ..
            } => {
                json!({"type": "share_call", "share_id": share_id, "module": module})
            }
            FedHeader::ShareResult {
                share_id,
                kind,
                never_ran,
            } => json!({
                "type": "share_result",
                "share_id": share_id,
                "k": kind.as_str(),
                "never_ran": never_ran,
            }),
            other => panic!("not a share frame: {other:?}"),
        };
        decoded["body_len"] = json!(frame.body.len());
        decoded["body_sha256"] = json!(hex::encode(Sha256::digest(&frame.body)));
        if frame.body.len() <= 1024 {
            decoded["body_utf8"] = json!(String::from_utf8(frame.body.clone()).unwrap());
        }
        decoded
    }

    /// `frames.json`: every share frame, valid and malformed, decoded by the
    /// production assembler. Valid frames are also run into an ordinary
    /// session, which must close with a violation.
    async fn frames_vector() -> Value {
        let mut rows = Vec::new();
        for case in frame_cases() {
            let bytes = match case.declared_only {
                Some(len) => declaration_only(&case.header, len),
                None => encode_frame(&case.header, &case.body).unwrap(),
            };
            let mut row = json!({
                "id": case.id,
                "note": case.note,
                "direction": case.direction,
                "max_body_bytes": case.max_body_bytes,
                "header": serde_json::from_slice::<Value>(&case.header).unwrap(),
                "body_len": case.declared_only.map_or(case.body.len(), |len| len as usize),
                "frame_hex": hex::encode(&bytes),
            });
            if case.declared_only.is_some() {
                row["declaration_only"] = json!(true);
            }
            match decode_one(&bytes, case.max_body_bytes) {
                Ok(frame) => {
                    assert!(case.valid, "{} must be refused", case.id);
                    row["expect"] = json!("valid");
                    row["decoded"] = decoded_json(&frame);
                    row["on_ordinary_session"] = json!(ordinary_session_verdict(&bytes).await);
                }
                Err(label) => {
                    assert!(!case.valid, "{} must decode: {label}", case.id);
                    row["expect"] = json!("violation");
                    row["violation"] = json!(label);
                }
            }
            rows.push(row);
        }
        json!({
            "description": "share-v1 frames (fed-wire §3.7, §5.1). frame_hex is one whole fed-frame (u32 header_len, header, u32 body_len, body); a declaration_only row stops after body_len, because the receiver must refuse it before buffering any body byte. Decode each with the receiver's negotiated max_body_bytes. expect \"valid\" rows must decode to decoded; expect \"violation\" rows must close the share session with bye fed_protocol_violation (violation is the decoder's own label, informative only). on_ordinary_session is what an ordinary session must answer when it receives that frame.",
            "share_call_body_max": SHARE_CALL_BODY_MAX,
            "share_result_body_max": SHARE_RESULT_BODY_MAX,
            "cases": rows,
        })
    }

    /// `codes.json`: every bye and error code share sessions add, plus the
    /// existing codes share calls answer with, each as wire bytes.
    fn codes_vector() -> Value {
        let byes: Vec<Value> = SHARE_BYE_CODES
            .iter()
            .map(|code| {
                let (sender, meaning) = match *code {
                    BYE_SHARE_REPLACED => ("computer", "a newer share session from the same phone key replaced this one; calls it admitted still run to their recorded outcome"),
                    BYE_SHARE_EXPIRED => ("computer", "SHARE_LIFETIME passed: no new call is admitted, the outstanding one got its share_result first"),
                    BYE_SHARE_DONE => ("phone", "the phone's close after its last share_result"),
                    BYE_SHARE_UNSUPPORTED_TRANSPORT => ("computer", "the share hello arrived over a relay pipe; v1 serves share sessions on direct connections only"),
                    BYE_SHARE_UNAVAILABLE => ("computer", "the computer cannot serve share sessions now (its boot sweep has not succeeded); sent instead of share_ready"),
                    other => panic!("no meaning for {other}"),
                };
                let header = bye_header(code, meaning);
                let frame = encode_frame(&header, &[]).unwrap();
                assert!(matches!(
                    decode_one(&frame, 4096).unwrap().header,
                    FedHeader::Bye { code: ref decoded, .. } if decoded.as_str() == *code
                ));
                json!({
                    "code": code,
                    "sender": sender,
                    "meaning": meaning,
                    "frame_hex": hex::encode(frame),
                })
            })
            .collect();
        let new_codes: Vec<&str> = SHARE_ERROR_CODES.to_vec();
        let mut error_codes = new_codes.clone();
        error_codes.extend([
            ERR_DISPATCH_AMBIGUOUS,
            "fed_busy",
            "fed_not_exposed",
            "fed_target_unavailable",
            "fed_unknown_module",
            "fed_bad_call",
        ]);
        let errors: Vec<Value> = error_codes
            .iter()
            .map(|code| {
                let body = error_body(code);
                let plain =
                    encode_frame(&result_header(ShareResultKind::Error, false), &body).unwrap();
                decode_one(&plain, 4096).unwrap();
                let mut row = json!({
                    "code": code,
                    "new_in_share_v1": new_codes.contains(code),
                    "never_ran_allowed": never_ran_allowed(code),
                    "body_utf8": String::from_utf8(body.clone()).unwrap(),
                    "frame_hex": hex::encode(&plain),
                });
                let marked =
                    encode_frame(&result_header(ShareResultKind::Error, true), &body).unwrap();
                match decode_one(&marked, 4096) {
                    Ok(_) => row["frame_with_never_ran_hex"] = json!(hex::encode(&marked)),
                    Err(_) => assert!(!never_ran_allowed(code)),
                }
                row
            })
            .collect();
        json!({
            "description": "share-v1 codes (fed-wire §3.7). byes are the five new bye codes, each as a whole bye frame. errors are the codes a share_result error can carry: the four new ones and the existing ones share calls answer with. frame_hex is that error without never_ran; frame_with_never_ran_hex, present only where never_ran_allowed, carries never_ran true. A never_ran on any other code is a violation (see frames.json). Codes are an open set: a receiver keeps an unknown fed_ code, and treats it as unknown unless it carries never_ran.",
            "byes": byes,
            "errors": errors,
        })
    }

    /// `dispositions.json`: the phone's disposition table (fed-wire §3.7), one
    /// or more rows per table row, each classified by [`share_disposition`]
    /// after the production decoder read the frame.
    fn dispositions_vector() -> Value {
        enum Input {
            Frame(Vec<u8>),
            ClosedAfterMark,
            ClosedBeforeReady { marked: bool },
        }
        let frame = |kind, never_ran, body: Vec<u8>| {
            Input::Frame(encode_frame(&result_header(kind, never_ran), &body).unwrap())
        };
        let refusal =
            |code: &str, never_ran| frame(ShareResultKind::Error, never_ran, error_body(code));
        let module_error = br#"{"code":"executor_error","message":"module used a reserved federation error code","detail":{"code":"fed_busy"}}"#.to_vec();
        let plain_module_error =
            br#"{"code":"message_too_long","message":"message exceeds the room limit"}"#.to_vec();
        let rows: Vec<(u32, &str, Input, bool)> = vec![
            (
                1,
                "response",
                frame(ShareResultKind::Response, false, RESPONSE_BODY.to_vec()),
                true,
            ),
            (
                2,
                "module error, rewrapped under fed-wire §8.5",
                frame(ShareResultKind::Error, false, module_error),
                true,
            ),
            (
                2,
                "module error with its own code",
                frame(ShareResultKind::Error, false, plain_module_error),
                true,
            ),
            (
                3,
                "fed_share_outcome_withheld",
                refusal(ERR_SHARE_OUTCOME_WITHHELD, false),
                true,
            ),
            (
                4,
                "fed_share_clock with never_ran",
                refusal(ERR_SHARE_CLOCK, true),
                true,
            ),
            (
                4,
                "fed_busy with never_ran",
                refusal("fed_busy", true),
                true,
            ),
            (
                4,
                "fed_not_exposed with never_ran",
                refusal("fed_not_exposed", true),
                true,
            ),
            (
                4,
                "fed_target_unavailable with never_ran",
                refusal("fed_target_unavailable", true),
                true,
            ),
            (
                5,
                "refusal with never_ran on a superseded claim",
                refusal("fed_busy", true),
                false,
            ),
            (
                5,
                "response on a superseded claim",
                frame(ShareResultKind::Response, false, RESPONSE_BODY.to_vec()),
                false,
            ),
            (
                5,
                "close before share_ready on a superseded claim",
                Input::ClosedBeforeReady { marked: false },
                false,
            ),
            (
                6,
                "fed_busy without never_ran",
                refusal("fed_busy", false),
                true,
            ),
            (
                6,
                "fed_not_exposed without never_ran",
                refusal("fed_not_exposed", false),
                true,
            ),
            (
                6,
                "fed_target_unavailable without never_ran",
                refusal("fed_target_unavailable", false),
                true,
            ),
            (
                6,
                "fed_unknown_module without never_ran",
                refusal("fed_unknown_module", false),
                true,
            ),
            (
                6,
                "fed_share_expired_id",
                refusal(ERR_SHARE_EXPIRED_ID, false),
                true,
            ),
            (
                6,
                "fed_bad_call without never_ran",
                refusal("fed_bad_call", false),
                true,
            ),
            (
                7,
                "fed_share_id_conflict",
                refusal(ERR_SHARE_ID_CONFLICT, false),
                true,
            ),
            (
                8,
                "fed_dispatch_ambiguous",
                refusal(ERR_DISPATCH_AMBIGUOUS, false),
                true,
            ),
            (
                9,
                "in_progress",
                frame(ShareResultKind::InProgress, false, vec![]),
                true,
            ),
            (
                10,
                "session closed after the mark, before a terminal",
                Input::ClosedAfterMark,
                true,
            ),
            (
                11,
                "session closed before share_ready, no mark for this id",
                Input::ClosedBeforeReady { marked: false },
                true,
            ),
            (
                12,
                "session closed before share_ready, id already marked",
                Input::ClosedBeforeReady { marked: true },
                true,
            ),
        ];
        let mut out = Vec::new();
        for (table_row, note, input, newest_claim) in rows {
            let mut row = json!({
                "table_row": table_row,
                "note": note,
                "claim": if newest_claim { "newest" } else { "superseded" },
            });
            let outcome = match input {
                Input::Frame(bytes) => {
                    let decoded = decode_one(&bytes, 4096).expect("disposition frames are valid");
                    let FedHeader::ShareResult {
                        kind, never_ran, ..
                    } = decoded.header
                    else {
                        panic!("disposition frames are share_result frames");
                    };
                    let code = (kind == ShareResultKind::Error).then(|| {
                        let body: Value = serde_json::from_slice(&decoded.body).unwrap();
                        body["code"].as_str().unwrap().to_string()
                    });
                    row["answer"] = json!("share_result");
                    row["frame_hex"] = json!(hex::encode(&bytes));
                    share_disposition(
                        ShareAnswer::Result {
                            kind,
                            never_ran,
                            error_code: code.as_deref(),
                        },
                        newest_claim,
                    )
                }
                Input::ClosedAfterMark => {
                    row["answer"] = json!("closed_after_mark");
                    share_disposition(ShareAnswer::ClosedAfterMark, newest_claim)
                }
                Input::ClosedBeforeReady { marked } => {
                    row["answer"] = json!("closed_before_share_ready");
                    row["marked"] = json!(marked);
                    share_disposition(ShareAnswer::ClosedBeforeReady { marked }, newest_claim)
                }
            };
            row["outcome"] = json!(outcome.as_str());
            out.push(row);
        }
        json!({
            "description": "The phone's share disposition table (fed-wire §3.7). table_row numbers the spec table's rows. answer is share_result (decode frame_hex, then read the error body's code), closed_after_mark, or closed_before_share_ready (with marked: whether an earlier attempt already wrote this id's rule-T mark). claim says whether the attempt's claim is still the newest for the id when the answer is read. Outcomes: sent; sent_answer_unavailable (the module ran, its answer is unavailable); refused_never_ran (no attempt ran; the id may move to the outbox); discarded; unknown (report sent, retry only as a share under the same id, destination, own key and epoch); fall_back_to_outbox.",
            "rows": out,
        })
    }

    /// Every vector file's name and exact contents, built from production code.
    async fn generated_vector_files() -> Vec<(&'static str, String)> {
        let contents = [
            pretty(&hellos_vector().await),
            pretty(&frames_vector().await),
            pretty(&codes_vector()),
            pretty(&dispositions_vector()),
        ];
        VECTOR_FILES.into_iter().zip(contents).collect()
    }

    fn vector_path(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(VECTOR_DIR)
            .join(name)
    }

    /// The committed vectors equal what the production builders and decoders
    /// produce today, byte for byte, so either side drifting fails here.
    #[tokio::test(start_paused = true)]
    async fn share_v1_vectors_match_the_production_builders() {
        for (name, generated) in generated_vector_files().await {
            let committed = std::fs::read_to_string(vector_path(name))
                .unwrap_or_else(|e| panic!("{name} is readable: {e}"));
            assert!(
                committed == generated,
                "test-vectors/share-v1/{name} differs from the production builders; regenerate it with print_share_v1_vectors"
            );
        }
        // Pin the row counts, so a vector set that silently shrank fails here
        // even if it was regenerated.
        let count = |name: &str, key: &str| {
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(vector_path(name)).unwrap()).unwrap();
            doc[key].as_array().unwrap().len()
        };
        assert_eq!(count("hellos.json", "cases"), 11);
        assert_eq!(count("frames.json", "cases"), 47);
        assert_eq!(count("codes.json", "byes"), 5);
        assert_eq!(count("codes.json", "errors"), 10);
        assert_eq!(count("dispositions.json", "rows"), 23);
    }

    /// `SHA256SUMS` names every file in the directory, README included, and
    /// each digest matches.
    #[test]
    fn share_v1_vector_checksums() {
        let manifest = std::fs::read_to_string(vector_path("SHA256SUMS")).unwrap();
        let mut named: Vec<&str> = Vec::new();
        for line in manifest.lines() {
            let (digest, name) = line.split_once("  ").expect("sha256sum line format");
            let content = std::fs::read(vector_path(name)).unwrap();
            assert_eq!(hex::encode(Sha256::digest(&content)), digest, "{name}");
            named.push(name);
        }
        let mut on_disk: Vec<String> = std::fs::read_dir(vector_path(""))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "SHA256SUMS")
            .collect();
        on_disk.sort();
        named.sort_unstable();
        assert_eq!(named, on_disk, "SHA256SUMS must name every vector file");
    }

    #[test]
    fn parsed_hello_exposes_its_session_kind() {
        let bytes = serde_json::to_vec(&share_hello_doc()).unwrap();
        let Ok(FedHeader::Hello(hello)) = parse_header(&bytes) else {
            panic!("share hello parses as a hello");
        };
        assert_eq!(hello.session_kind(), Ok(SessionKind::Share));
    }

    #[tokio::test]
    async fn a_restarting_bye_means_nothing_on_a_share_session() {
        for (share, expected) in [(true, false), (false, true)] {
            let ((stream, noise, negotiated), _peer) = establish_pair(CarrierKind::Tcp).await;
            let (mut driver, handle, _events) =
                SessionDriver::new(stream, noise, negotiated, params("server", INC_A));
            if share {
                driver = driver.serving_shares();
            }
            let bye = FedFrame {
                header: parse_header(&restarting_bye_header()).unwrap(),
                body: Vec::new(),
            };
            assert!(matches!(
                driver.dispatch(bye, None),
                Dispatch::Close(CloseReason::PeerBye { code }) if code == "fed_shutdown"
            ));
            assert_eq!(handle.peer_restarting(), expected);
        }
    }

    #[tokio::test]
    async fn serving_share_driver_requires_ready_and_one_outstanding_and_closed_vocabulary() {
        let ((stream, noise, negotiated), _peer) = establish_pair(CarrierKind::Tcp).await;
        let (driver, _handle, _events) =
            SessionDriver::new(stream, noise, negotiated, params("server", INC_A));
        let mut driver = driver.serving_shares();
        let frame = || FedFrame {
            header: parse_header(&share_call_header(SHARE_ID, MODULE).unwrap()).unwrap(),
            body: CALL_BODY.to_vec(),
        };
        assert!(
            !driver.admit_share_body(CALL_BODY.len(), false),
            "share call before ready must close"
        );
        driver.note_share_frame_written(&share_ready_header(), false);
        assert!(driver.admit_share_body(CALL_BODY.len(), false));
        let credit = BodyCredit::Share(ShareBodyOwnership::Unframed);
        assert!(matches!(
            driver.dispatch(frame(), Some(credit)),
            Dispatch::Event(_)
        ));
        assert!(
            !driver.admit_share_body(CALL_BODY.len(), false),
            "overlapping share calls must close at the driver"
        );
        assert_eq!(driver.share_calls, 1);
        driver.share_outstanding = false;
        let unknown = FedFrame {
            header: FedHeader::Unknown {
                type_name: "future_share_frame".into(),
            },
            body: Vec::new(),
        };
        assert!(
            matches!(
                driver.dispatch(unknown, None),
                Dispatch::Close(CloseReason::Violation { .. })
            ),
            "share vocabulary is closed"
        );
    }

    #[tokio::test]
    async fn share_hello_never_reads_identity_fields() {
        let announce = HelloAnnouncement {
            hub_detached: true,
            lets_you_add: Some(crate::frame::LetsYouAdd {
                phone: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut hello: Value =
            serde_json::from_slice(&encode_share_hello(&phone_params(), &announce)).unwrap();
        assert!(hello.get("hub_detached").is_none());
        assert!(hello.get("lets_you_add").is_none());
        hello["hub_detached"] = json!(true);
        hello["lets_you_add"] = json!(["phone"]);
        hello["key_record"] = json!({"not":"an identity record"});
        hello["key_record_seen"] = json!(false);
        let header = serde_json::to_vec(&hello).unwrap();
        let received = receive_hello_as(header.clone(), true).await.unwrap();
        assert_eq!(
            received.peer_announcement,
            HelloAnnouncement::default(),
            "share hello must not interpret identity facts"
        );
        assert!(
            matches!(
                receive_hello_as(header, false).await,
                Err(HelloError::Protocol { .. })
            ),
            "responder share hello must be refused before ordinary processing"
        );
    }

    /// Holds a stream's flush pending on demand, so a test can keep the driver
    /// between "frame fully written" and the later turn that flushes it.
    struct FlushGate {
        inner: TestStream,
        state: Arc<std::sync::Mutex<GateState>>,
    }

    #[derive(Default)]
    struct GateState {
        held: bool,
        flushed: usize,
        waker: Option<std::task::Waker>,
    }

    fn set_held(state: &std::sync::Mutex<GateState>, held: bool) {
        let mut state = state.lock().unwrap();
        state.held = held;
        if !held {
            if let Some(waker) = state.waker.take() {
                waker.wake();
            }
        }
    }

    impl AsyncRead for FlushGate {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(context, output)
        }
    }

    impl AsyncWrite for FlushGate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Pin::new(&mut self.inner).poll_write(context, bytes)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            let state = Arc::clone(&self.state);
            let mut state = state.lock().unwrap();
            if state.held {
                state.waker = Some(context.waker().clone());
                return Poll::Pending;
            }
            let result = Pin::new(&mut self.inner).poll_flush(context);
            if matches!(result, Poll::Ready(Ok(()))) {
                state.flushed += 1;
            }
            result
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    /// Read the server's frames until one matches, skipping keepalives.
    async fn read_until(
        stream: &mut TestStream,
        noise: &mut NoiseSession,
        wanted: impl Fn(&FedHeader) -> bool,
    ) {
        let mut assembler = FrameAssembler::new(1 << 20);
        loop {
            let mut plaintext = Vec::new();
            noise_recv(stream, noise, &mut plaintext).await.unwrap();
            for frame in assembler.feed(&plaintext).unwrap() {
                if wanted(&frame.header) {
                    return;
                }
                assert!(
                    matches!(frame.header, FedHeader::Keepalive { .. }),
                    "unexpected server frame: {:?}",
                    frame.header
                );
            }
        }
    }

    async fn expect_share_call(events: &mut mpsc::Receiver<SessionEvent>) {
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("the driver must surface the share call")
            .unwrap();
        assert!(
            matches!(
                &event,
                SessionEvent::ShareFrame {
                    frame: FedFrame {
                        header: FedHeader::ShareCall { .. },
                        ..
                    },
                    ..
                }
            ),
            "a share call answering a fully written frame must be dispatched: {event:?}"
        );
    }

    // The phone answers share_ready (and a share result) the moment the bytes
    // arrive. The driver must accept that answer even if it reads it before the
    // turn that flushes the frame, or a valid share is dropped as a violation.
    #[tokio::test]
    async fn share_calls_answering_a_written_frame_are_accepted_before_its_flush_turn() {
        let ((stream, noise, negotiated), (mut peer, mut peer_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let state = Arc::new(std::sync::Mutex::new(GateState {
            held: true,
            ..GateState::default()
        }));
        let stream = FlushGate {
            inner: stream,
            state: Arc::clone(&state),
        };
        let (driver, handle, mut events) =
            SessionDriver::new(stream, noise, negotiated, params("server", INC_A));
        let task = tokio::spawn(driver.serving_shares().run());
        let call = encode_frame(&call_header(), CALL_BODY).unwrap();

        handle
            .send(OutboundFrame {
                header_json: share_ready_header(),
                body: Vec::new(),
            })
            .await
            .unwrap();
        read_until(&mut peer, &mut peer_noise, |h| {
            matches!(h, FedHeader::ShareReady)
        })
        .await;
        send_plaintext(&mut peer, &mut peer_noise, &call)
            .await
            .unwrap();
        expect_share_call(&mut events).await;

        // Let share_ready's flush finish, then hold the result's flush.
        set_held(&state, false);
        tokio::time::timeout(Duration::from_secs(30), async {
            while state.lock().unwrap().flushed == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("share_ready flushes once released");
        set_held(&state, true);
        handle
            .send(OutboundFrame {
                header_json: result_header(ShareResultKind::Response, false),
                body: RESPONSE_BODY.to_vec(),
            })
            .await
            .unwrap();
        read_until(&mut peer, &mut peer_noise, |h| {
            matches!(h, FedHeader::ShareResult { .. })
        })
        .await;
        send_plaintext(&mut peer, &mut peer_noise, &call)
            .await
            .unwrap();
        expect_share_call(&mut events).await;

        set_held(&state, false);
        handle.bye(BYE_SHARE_DONE).await.unwrap();
        let _ = task.await;
    }

    #[tokio::test]
    async fn serving_share_driver_does_not_emit_rotation_notice() {
        let ((stream, noise, negotiated), (mut peer_stream, mut peer_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let after = noise.messages_sent() + 1;
        let (driver, handle, mut events) = SessionDriver::new(
            stream,
            noise.with_rekey_after(after),
            negotiated,
            params("server", INC_A),
        );
        let task = tokio::spawn(driver.serving_shares().run());
        handle
            .send(OutboundFrame {
                header_json: share_ready_header(),
                body: Vec::new(),
            })
            .await
            .unwrap();
        noise_recv(&mut peer_stream, &mut peer_noise, &mut Vec::new())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), events.recv())
                .await
                .is_err(),
            "share sessions must never request rotation"
        );
        handle.bye(BYE_SHARE_DONE).await.unwrap();
        let _ = task.await;
    }

    #[test]
    fn old_server_equal_initiator_key_keeps_incumbent_without_attempt_ids() {
        use crate::rdv::policy::{choose_session_winner, SessionCandidate, SessionWinner};
        let phone = DeviceKeypair::generate().unwrap().public();
        let candidate = SessionCandidate {
            connection_attempt_id_hex: None,
            initiator_pubkey: phone,
        };
        assert_eq!(
            choose_session_winner(&candidate, &candidate).unwrap(),
            SessionWinner::First
        );
    }
}

mod share_v2 {
    use super::*;
    use crate::share::*;
    use serde_json::{json, Value};
    const ID: &str = "0192f3a4-5b6c-7d8e-9f01-23456789abcd";

    fn declaration(header: &[u8], len: usize) -> Vec<u8> {
        [
            (header.len() as u32).to_le_bytes().as_slice(),
            header,
            (len as u32).to_le_bytes().as_slice(),
        ]
        .concat()
    }

    fn wire_cases() -> Value {
        let header = share_framed_call_header(ID, "example-module").unwrap();
        let plain = share_call_header(ID, "example-module").unwrap();
        let mut cases = Vec::new();
        for (ours, theirs, expected) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            let ours = if ours {
                vec![FEATURE_SHARE_V2.to_string()]
            } else {
                Vec::new()
            };
            let theirs = if theirs {
                vec![FEATURE_SHARE_V2.to_string()]
            } else {
                Vec::new()
            };
            let mode = share_v2_negotiated(&ours, &theirs);
            assert_eq!(mode, expected, "both literal hello offers are required");
            let result = crate::frame::parse_header_for_session(&header, mode);
            assert_eq!(result.is_ok(), expected);
            cases.push(json!({"name":"bilateral_mode","sent_features":ours,"received_features":theirs,"share_v2":mode,"framed_header_accepted":result.is_ok()}));
        }
        for (name, value) in [
            ("false", json!(false)),
            ("string", json!("true")),
            ("number", json!(1)),
            ("null", Value::Null),
        ] {
            let mut doc: Value = serde_json::from_slice(&header).unwrap();
            doc["framed"] = value;
            let raw = serde_json::to_vec(&doc).unwrap();
            for mode in [false, true] {
                assert!(crate::frame::parse_header_for_session(&raw, mode).is_err());
            }
            cases.push(json!({"name":format!("framed_{name}"),"header_hex":hex::encode(raw),"violation":"header_schema"}));
        }
        for (name, raw, mode, cap, len, accepted) in [
            (
                "framed_exact_cap",
                &header,
                true,
                16_777_216,
                SHARE_FRAMED_BODY_MAX,
                true,
            ),
            (
                "framed_over_cap",
                &header,
                true,
                16_777_216,
                SHARE_FRAMED_BODY_MAX + 1,
                false,
            ),
            ("framed_negotiated_cap", &header, true, 4096, 4096, true),
            (
                "framed_over_negotiated_cap",
                &header,
                true,
                4096,
                4097,
                false,
            ),
            (
                "unframed_exact_cap",
                &plain,
                true,
                16_777_216,
                SHARE_CALL_BODY_MAX,
                true,
            ),
            (
                "unframed_over_cap",
                &plain,
                true,
                16_777_216,
                SHARE_CALL_BODY_MAX + 1,
                false,
            ),
            ("framed_on_v1", &header, false, 16_777_216, 0, false),
        ] {
            let bytes = declaration(raw, len);
            let mut assembler = FrameAssembler::new(cap).with_share_v2(mode);
            let result = assembler.feed(&bytes);
            assert_eq!(result.is_ok(), accepted, "{name}");
            assert_eq!(
                assembler.buffered_len(),
                0,
                "no body bytes buffered at a declaration"
            );
            cases.push(json!({"name":name,"share_v2":mode,"max_body_bytes":cap,"declaration_hex":hex::encode(bytes),"accepted":accepted}));
        }
        let mut hello = params("vector-phone", INC_A);
        hello.features = vec![
            FEATURE_MGMT_V1.into(),
            FEATURE_SHARE_V1.into(),
            FEATURE_SHARE_V2.into(),
        ];
        let hello = encode_share_hello(&hello, &HelloAnnouncement::default());
        let FedHeader::Hello(parsed) = parse_header(&hello).unwrap() else {
            unreachable!()
        };
        assert_eq!(parsed.session_kind().unwrap(), SessionKind::Share);
        json!({"release":"share-v2-vectors-v1.1","hello_hex":hex::encode(hello),"framed_share_call_header_hex":hex::encode(header),
            "limits":{"framed_body":SHARE_FRAMED_BODY_MAX,"calls":SHARE_V2_CALLS_MAX,"bytes":SHARE_V2_BYTES_MAX,"lifetime_seconds":SHARE_V2_LIFETIME.as_secs(),"peer_bytes":SHARE_PEER_BYTES_MAX},"cases":cases})
    }

    #[test]
    fn share_v2_wire_vectors_match_production() {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&wire_cases()).unwrap());
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/share-v2");
        if std::env::var_os("SHARE_V2_GENERATE").is_some() {
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("wire.json"), bytes).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(root.join("wire.json")).unwrap(),
                bytes
            );
        }
    }
}

mod share_reservation {
    use super::*;
    use crate::share::*;

    async fn read_wire_header(
        peer: &mut TestStream,
        noise: &mut NoiseSession,
        assembler: &mut FrameAssembler,
        wanted: impl Fn(&FedHeader) -> bool,
    ) -> FedHeader {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let mut plaintext = Vec::new();
                noise_recv(peer, noise, &mut plaintext).await.unwrap();
                for frame in assembler.feed(&plaintext).unwrap() {
                    if wanted(&frame.header) {
                        return frame.header;
                    }
                    assert!(matches!(frame.header, FedHeader::Keepalive { .. }));
                }
            }
        })
        .await
        .expect("server must keep writing while share reads are withheld")
    }

    async fn reservation_wait(replace: bool) {
        let ((stream, noise, mut negotiated), (mut peer, mut peer_noise, _)) =
            establish_pair(CarrierKind::Tcp).await;
        let mut ours = params("server", INC_A);
        ours.features.push(FEATURE_SHARE_V2.into());
        ours.keepalive_interval_ms = 1000;
        negotiated.peer_features.push(FEATURE_SHARE_V2.into());
        assert_eq!(SHARE_PEER_BYTES_MAX, 33_816_592);
        let pool = Arc::new(Semaphore::new(SHARE_PEER_BYTES_MAX));
        let held = Arc::clone(&pool)
            .acquire_many_owned((SHARE_PEER_BYTES_MAX - 1) as u32)
            .await
            .unwrap();
        let (mut driver, handle, mut events) = SessionDriver::new(stream, noise, negotiated, ours);
        let (observer, observed) = tokio::sync::oneshot::channel();
        driver.share_wait_observer = Some(observer);
        let task = tokio::spawn(
            driver
                .serving_shares()
                .with_share_credits(Arc::clone(&pool))
                .run(),
        );
        handle
            .send(OutboundFrame {
                header_json: share_ready_header(),
                body: Vec::new(),
            })
            .await
            .unwrap();
        let mut assembler = FrameAssembler::new(16_777_216);
        read_wire_header(&mut peer, &mut peer_noise, &mut assembler, |h| {
            matches!(h, FedHeader::ShareReady)
        })
        .await;
        let head = br#"{"method":"messages.send","params":{}}"#;
        let mut body = (head.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(head);
        body.extend_from_slice(b"photo");
        let header =
            share_framed_call_header("0192f3a4-5b6c-7d8e-9f01-23456789abcd", "alfonso-core")
                .unwrap();
        send_plaintext(
            &mut peer,
            &mut peer_noise,
            &encode_frame(&header, &body).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), observed)
                .await
                .unwrap()
                .unwrap(),
            0,
            "no body bytes may be buffered before the reservation"
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            while pool.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the queued acquisition must hold the one available byte");
        read_wire_header(&mut peer, &mut peer_noise, &mut assembler, |h| {
            matches!(h, FedHeader::Keepalive { .. })
        })
        .await;
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        if replace {
            handle.bye(BYE_SHARE_REPLACED).await.unwrap();
            let bye = read_wire_header(&mut peer, &mut peer_noise, &mut assembler, |h| {
                matches!(h, FedHeader::Bye { .. })
            })
            .await;
            assert!(matches!(bye, FedHeader::Bye {code,..} if code == BYE_SHARE_REPLACED));
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                pool.available_permits(),
                1,
                "replacement must return a partially assigned wait"
            );
            drop(held);
            let all = Arc::clone(&pool)
                .try_acquire_many_owned(SHARE_PEER_BYTES_MAX as u32)
                .expect("a replacement session can reserve the entire pool");
            drop(all);
        } else {
            drop(held);
            let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                &event,
                SessionEvent::ShareFrame {
                    ownership: ShareBodyOwnership::Framed(_),
                    ..
                }
            ));
            assert_eq!(
                pool.available_permits(),
                SHARE_PEER_BYTES_MAX - 2 * body.len()
            );
            drop(event);
            assert_eq!(pool.available_permits(), SHARE_PEER_BYTES_MAX);
            handle.bye(BYE_SHARE_DONE).await.unwrap();
            tokio::time::timeout(Duration::from_secs(30), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn share_framed_backpressure_keeps_body_unbuffered_and_keepalives_live() {
        reservation_wait(false).await;
    }

    #[tokio::test]
    async fn share_framed_reservation_releases_on_replacement_during_wait() {
        reservation_wait(true).await;
    }
}
