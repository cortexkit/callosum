// Leaf bridges (fed-wire §3.9): the bridge hello and its refusals, the three
// closed bridge headers, ordinary sessions refusing `bridge_ready` and
// unnegotiated bridge frames, the pre-ready rules on both sides, the byte
// pump, and the leaf-bridge-v1 vectors, generated here from the production
// builders and decoders.
mod leaf_bridge {
    use super::*;
    use crate::bridge::*;
    use crate::frame::{FrameError, HeaderError};
    use crate::transport::RecordReader;
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const BRIDGE_ID: &str = "4f1c2b7a9e3d5f60718293a4b5c6d7e8";
    /// Set to a directory to write the vectors there instead of comparing
    /// them with the committed ones.
    const VECTOR_OUTPUT: &str = "LEAF_BRIDGE_VECTOR_OUTPUT";
    const VECTOR_DIR: &str = "../../test-vectors/leaf-bridge-v1";

    fn computer_params(name: &str) -> HelloParams {
        HelloParams {
            max_subscriptions: crate::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16_777_216,
            max_in_flight: 64,
            keepalive_interval_ms: 15_000,
            incarnation: INC_A.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: vec![
                FEATURE_MGMT_V1.to_string(),
                FEATURE_LEAF_BRIDGE_V1.to_string(),
            ],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    fn bridge_hello_doc(bridge_id: Option<&str>) -> Value {
        serde_json::from_slice(&encode_leaf_bridge_hello(
            &computer_params("vector-computer"),
            bridge_id,
        ))
        .unwrap()
    }

    /// Run the real hello exchange where the side receiving `header` is the
    /// Noise responder (`receiver_is_responder`) or the Noise initiator.
    async fn receive_hello(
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
            exchange_hello(&mut b, &mut nb, &computer_params("hub")).await
        } else {
            send_plaintext(&mut b, &mut nb, &record).await.unwrap();
            exchange_hello(&mut a, &mut na, &computer_params("hub")).await
        }
    }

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

    fn frame(header: &[u8]) -> Vec<u8> {
        encode_frame(header, &[]).unwrap()
    }

    /// A bridge pair after ordinary hellos: the pre-ready and pump functions
    /// do not depend on the hello, only on the established Noise transport.
    async fn bridge_pair() -> (
        (TestStream, NoiseSession, NegotiatedSession),
        (TestStream, NoiseSession, NegotiatedSession),
    ) {
        establish_pair(CarrierKind::Tcp).await
    }

    // ------------------------------------------------------------------
    // Hello rules
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn bridge_hello_is_read_as_a_leaf_bridge_with_its_bridge_id() {
        let negotiated = receive_hello(serde_json::to_vec(&bridge_hello_doc(None)).unwrap(), true)
            .await
            .expect("a bridge hello from the dialer is valid");
        assert_eq!(negotiated.peer_session_kind, SessionKind::LeafBridge);
        assert_eq!(negotiated.peer_bridge_id, None);

        let negotiated = receive_hello(
            serde_json::to_vec(&bridge_hello_doc(Some(BRIDGE_ID))).unwrap(),
            true,
        )
        .await
        .expect("a requested bridge hello is valid");
        assert_eq!(negotiated.peer_session_kind, SessionKind::LeafBridge);
        assert_eq!(negotiated.peer_bridge_id.as_deref(), Some(BRIDGE_ID));
    }

    #[tokio::test]
    async fn specialized_hello_refuses_out_of_range_transport_limits() {
        for (field, value) in [("keepalive_interval_ms", 0), ("max_body_bytes", 0)] {
            let mut hello = bridge_hello_doc(Some(BRIDGE_ID));
            hello[field] = json!(value);
            let error = receive_hello(serde_json::to_vec(&hello).unwrap(), true)
                .await
                .expect_err("a leaf-bridge hello must obey the same transport limits");
            assert_eq!(error.bye_code(), Some("fed_limits_unsupported"), "{field}");
        }
    }

    #[tokio::test]
    async fn bridge_hello_from_the_noise_responder_is_a_violation() {
        let error = receive_hello(serde_json::to_vec(&bridge_hello_doc(None)).unwrap(), false)
            .await
            .expect_err("only the dialer may open a bridge");
        assert_eq!(error.bye_code(), Some("fed_protocol_violation"));
    }

    #[tokio::test]
    async fn bridge_hello_refusals_answer_limits_unsupported() {
        type Edit = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Edit)> = vec![
            (
                "connection_attempt_id",
                Box::new(|h| {
                    h["connection_attempt_id"] = json!("0123456789abcdef0123456789abcdef")
                }),
            ),
            (
                "uppercase id",
                Box::new(|h| h["bridge_id"] = json!(BRIDGE_ID.to_uppercase())),
            ),
            (
                "short id",
                Box::new(|h| h["bridge_id"] = json!(&BRIDGE_ID[..30])),
            ),
            ("numeric id", Box::new(|h| h["bridge_id"] = json!(7))),
            (
                "id on an ordinary hello",
                Box::new(|h| {
                    h.as_object_mut().unwrap().remove("session_kind");
                }),
            ),
            (
                "id on a share hello",
                Box::new(|h| h["session_kind"] = json!("share")),
            ),
            (
                "kind case",
                Box::new(|h| h["session_kind"] = json!("Leaf_bridge")),
            ),
        ];
        for (name, edit) in cases {
            let mut hello = bridge_hello_doc(Some(BRIDGE_ID));
            edit(&mut hello);
            let error = receive_hello(serde_json::to_vec(&hello).unwrap(), true)
                .await
                .expect_err(name);
            assert_eq!(error.bye_code(), Some("fed_limits_unsupported"), "{name}");
        }
    }

    #[tokio::test]
    async fn bridge_hello_identity_fields_are_never_read() {
        let mut hello = bridge_hello_doc(None);
        assert!(hello.get("hub_detached").is_none());
        hello["hub_detached"] = json!(true);
        hello["machine_id"] = json!("0123456789abcdef0123456789abcdef");
        let negotiated = receive_hello(serde_json::to_vec(&hello).unwrap(), true)
            .await
            .unwrap();
        assert_eq!(negotiated.peer_announcement, HelloAnnouncement::default());
    }

    #[tokio::test]
    async fn leaf_bridge_feature_is_kept_only_when_both_hellos_list_it() {
        let both = params_with_features("alice", INC_A, &[FEATURE_LEAF_BRIDGE_V1]);
        let one = params_with_features("bob", INC_B, &[]);
        let ((_, _, alice), (_, _, bob)) =
            establish_pair_with_params(CarrierKind::Tcp, both.clone(), one).await;
        assert!(!alice.peer_supports_leaf_bridge());
        assert!(!bob.peer_supports_leaf_bridge());
        let ((_, _, alice), (_, _, bob)) =
            establish_pair_with_params(CarrierKind::Tcp, both.clone(), both).await;
        assert!(alice.peer_supports_leaf_bridge() && bob.peer_supports_leaf_bridge());
    }

    // ------------------------------------------------------------------
    // Headers and ordinary sessions
    // ------------------------------------------------------------------

    #[test]
    fn bridge_headers_are_closed() {
        assert_eq!(
            parse_header(&bridge_ready_header()).unwrap(),
            FedHeader::BridgeReady
        );
        assert!(parse_header(br#"{"type":"bridge_ready","x":1}"#).is_err());
        assert_eq!(
            parse_header(&bridge_request_header(BRIDGE_ID).unwrap()).unwrap(),
            FedHeader::BridgeRequest {
                bridge_id: BRIDGE_ID.into()
            }
        );
        assert!(bridge_request_header("ABC").is_err());
        for code in BRIDGE_REFUSAL_CODES {
            assert!(bridge_refused_header(BRIDGE_ID, code).is_ok(), "{code}");
        }
        assert!(bridge_refused_header(BRIDGE_ID, "fed_goodbye").is_err());
        let mut assembler = FrameAssembler::new(4096);
        let mut with_body = (bridge_ready_header().len() as u32).to_le_bytes().to_vec();
        with_body.extend_from_slice(&bridge_ready_header());
        with_body.extend_from_slice(&1u32.to_le_bytes());
        with_body.push(0);
        assert!(assembler.feed(&with_body).is_err());
        assert!(valid_bridge_id(&mint_bridge_id()));
        assert_ne!(mint_bridge_id(), mint_bridge_id());
    }

    /// Run `bytes` into an ordinary session's driver negotiated with
    /// `features` on both sides, and return its first event.
    async fn ordinary_session_event(features: &[&str], bytes: &[u8]) -> SessionEvent {
        let ((mut sa, mut na, _ra), (sb, nb, rb)) = establish_pair_with_params(
            CarrierKind::Tcp,
            params_with_features("alice", INC_A, features),
            params_with_features("bob", INC_B, features),
        )
        .await;
        let (driver, _handle, mut events) =
            SessionDriver::new(sb, nb, rb, params_with_features("bob", INC_B, features));
        let task = tokio::spawn(driver.run());
        send_plaintext(&mut sa, &mut na, bytes).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(30), events.recv())
            .await
            .expect("the session must answer the frame")
            .unwrap();
        task.abort();
        event
    }

    #[tokio::test(start_paused = true)]
    async fn ordinary_session_refuses_bridge_ready_and_unnegotiated_bridge_frames() {
        let ready =
            ordinary_session_event(&[FEATURE_LEAF_BRIDGE_V1], &frame(&bridge_ready_header())).await;
        assert!(
            matches!(ready, SessionEvent::Closed(CloseReason::Violation { .. })),
            "{ready:?}"
        );
        for header in [
            bridge_request_header(BRIDGE_ID).unwrap(),
            bridge_refused_header(BRIDGE_ID, BYE_BUSY).unwrap(),
        ] {
            let event = ordinary_session_event(&[], &frame(&header)).await;
            assert!(
                matches!(event, SessionEvent::Closed(CloseReason::Violation { .. })),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn negotiated_ordinary_session_delivers_bridge_requests() {
        let event = ordinary_session_event(
            &[FEATURE_LEAF_BRIDGE_V1],
            &frame(&bridge_request_header(BRIDGE_ID).unwrap()),
        )
        .await;
        let SessionEvent::Frame(frame) = event else {
            panic!("expected a frame event, got {event:?}");
        };
        assert_eq!(
            frame.header,
            FedHeader::BridgeRequest {
                bridge_id: BRIDGE_ID.into()
            }
        );
    }

    // ------------------------------------------------------------------
    // Pre-ready rules
    // ------------------------------------------------------------------

    async fn bridging_side_verdict(hub_sends: &[u8]) -> Result<(), BridgeSetupError> {
        let ((mut sa, mut na, _), (mut sb, mut nb, _)) = bridge_pair().await;
        send_plaintext(&mut sb, &mut nb, hub_sends).await.unwrap();
        let mut reader = RecordReader::new();
        await_bridge_ready(
            &mut sa,
            &mut na,
            &mut reader,
            Instant::now() + BRIDGE_READY_WAIT,
        )
        .await
    }

    #[tokio::test]
    async fn bridging_side_accepts_bridge_ready_and_reads_a_bye() {
        bridging_side_verdict(&frame(&bridge_ready_header()))
            .await
            .expect("bridge_ready alone in its record switches to raw bytes");
        let error = bridging_side_verdict(&frame(&bye_header(BYE_BRIDGE_UNAVAILABLE, "")))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, BridgeSetupError::Bye(code) if code == BYE_BRIDGE_UNAVAILABLE),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn bridging_side_refuses_other_frames_and_bytes_behind_bridge_ready() {
        let mut ready_then_more = frame(&bridge_ready_header());
        ready_then_more.extend_from_slice(&frame(&keepalive_header(None)));
        for sent in [
            frame(&keepalive_header(None)),
            ready_then_more,
            frame(&bridge_request_header(BRIDGE_ID).unwrap()),
        ] {
            let error = bridging_side_verdict(&sent).await.unwrap_err();
            assert!(matches!(error, BridgeSetupError::Violation(_)), "{error:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bridging_side_times_out_without_bridge_ready() {
        let ((mut sa, mut na, _), (_sb, _nb, _)) = bridge_pair().await;
        let mut reader = RecordReader::new();
        let started = Instant::now();
        let error = await_bridge_ready(
            &mut sa,
            &mut na,
            &mut reader,
            Instant::now() + BRIDGE_READY_WAIT,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, BridgeSetupError::Timeout), "{error:?}");
        assert_eq!(started.elapsed(), BRIDGE_READY_WAIT);
    }

    #[tokio::test]
    async fn hub_side_refuses_a_keepalive_from_the_bridging_computer() {
        let ((mut sa, mut na, _), (mut sb, mut nb, _)) = bridge_pair().await;
        send_plaintext(&mut sa, &mut na, &frame(&keepalive_header(None)))
            .await
            .unwrap();
        let mut reader = RecordReader::new();
        let error = hub_pre_ready(&mut sb, &mut nb, &mut reader, std::future::pending::<()>())
            .await
            .unwrap_err();
        assert!(
            matches!(&error, BridgeSetupError::Violation(what) if what.contains("keepalive")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn hub_side_reads_a_bye_and_finishes_its_work() {
        let ((mut sa, mut na, _), (mut sb, mut nb, _)) = bridge_pair().await;
        let mut reader = RecordReader::new();
        let done = hub_pre_ready(&mut sb, &mut nb, &mut reader, async { 7 })
            .await
            .unwrap();
        assert_eq!(done, 7);
        send_bye_bounded(&mut sa, &mut na, "fed_goodbye", "")
            .await
            .unwrap();
        let error = hub_pre_ready(&mut sb, &mut nb, &mut reader, std::future::pending::<()>())
            .await
            .unwrap_err();
        assert!(
            matches!(&error, BridgeSetupError::Bye(code) if code == "fed_goodbye"),
            "{error:?}"
        );
    }

    // ------------------------------------------------------------------
    // The byte pump
    // ------------------------------------------------------------------

    fn heard() -> std::sync::Arc<crate::time::LastHeard> {
        let clock = std::sync::Arc::new(crate::time::SystemSleepClock);
        std::sync::Arc::new(crate::time::LastHeard::new(clock))
    }

    struct RunningBridge {
        hub_leaf: tokio::io::DuplexStream,
        bridging_leaf: tokio::io::DuplexStream,
        hub: tokio::task::JoinHandle<BridgeClosed>,
        bridging: tokio::task::JoinHandle<BridgeClosed>,
    }

    /// Two pumps joined by a Noise transport after `bridge_ready`, each with
    /// a duplex pipe standing in for its leaf connection.
    async fn running_bridge(leaf_capacity: usize) -> RunningBridge {
        let ((mut sa, mut na, _), (mut sb, mut nb, _)) = bridge_pair().await;
        send_bridge_ready_bounded(&mut sb, &mut nb).await.unwrap();
        let mut bridging_reader = RecordReader::new();
        await_bridge_ready(
            &mut sa,
            &mut na,
            &mut bridging_reader,
            Instant::now() + BRIDGE_READY_WAIT,
        )
        .await
        .unwrap();
        let (hub_leaf, hub_inner) = tokio::io::duplex(leaf_capacity);
        let (bridging_leaf, bridging_inner) = tokio::io::duplex(leaf_capacity);
        let hub = tokio::spawn(pump_bridge(
            sb,
            nb,
            RecordReader::new(),
            hub_inner,
            std::future::pending(),
            heard(),
        ));
        let bridging = tokio::spawn(pump_bridge(
            sa,
            na,
            bridging_reader,
            bridging_inner,
            std::future::pending(),
            heard(),
        ));
        RunningBridge {
            hub_leaf,
            bridging_leaf,
            hub,
            bridging,
        }
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[tokio::test]
    async fn pump_carries_bodies_larger_than_one_record_both_ways() {
        let bridge = running_bridge(1 << 16).await;
        let up = pattern(3 * MAX_PLAINTEXT + 17, 1);
        let down = pattern(2 * MAX_PLAINTEXT + 5, 9);
        let (up_sent, down_sent) = (up.clone(), down.clone());
        let mut bridging_leaf = bridge.bridging_leaf;
        let mut hub_leaf = bridge.hub_leaf;
        let writer_up = tokio::spawn(async move {
            bridging_leaf.write_all(&up_sent).await.unwrap();
            bridging_leaf
        });
        let mut received_up = vec![0u8; up.len()];
        hub_leaf.read_exact(&mut received_up).await.unwrap();
        assert_eq!(received_up, up);
        hub_leaf.write_all(&down_sent).await.unwrap();
        let mut bridging_leaf = writer_up.await.unwrap();
        let mut received_down = vec![0u8; down.len()];
        bridging_leaf.read_exact(&mut received_down).await.unwrap();
        assert_eq!(received_down, down);

        // Closing the bridging computer's leaf closes the hub's leaf at once.
        drop(bridging_leaf);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), hub_leaf.read_to_end(&mut rest))
            .await
            .expect("the hub's leaf must see the close")
            .unwrap();
        assert!(rest.is_empty());
        let bridging = bridge.bridging.await.unwrap();
        let hub = bridge.hub.await.unwrap();
        assert_eq!(bridging.end, BridgeEnd::LeafClosed);
        assert_eq!(hub.end, BridgeEnd::PeerClosed);
        assert_eq!(bridging.traffic.from_leaf, up.len() as u64);
        assert_eq!(bridging.traffic.to_leaf, down.len() as u64);
        assert_eq!(hub.traffic.to_leaf, up.len() as u64);
        assert_eq!(hub.traffic.from_leaf, down.len() as u64);
    }

    #[tokio::test]
    async fn closing_the_hub_leaf_closes_the_bridging_leaf() {
        let bridge = running_bridge(1 << 16).await;
        drop(bridge.hub_leaf);
        let mut bridging_leaf = bridge.bridging_leaf;
        let mut rest = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(30),
            bridging_leaf.read_to_end(&mut rest),
        )
        .await
        .expect("the bridging leaf must see the close")
        .unwrap();
        assert_eq!(bridge.hub.await.unwrap().end, BridgeEnd::LeafClosed);
        assert_eq!(bridge.bridging.await.unwrap().end, BridgeEnd::PeerClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_leaf_that_stops_reading_stalls_the_bridge_without_buffering() {
        const LEAF_PIPE: usize = 1024;
        let bridge = running_bridge(LEAF_PIPE).await;
        let mut bridging_leaf = bridge.bridging_leaf;
        // The hub's leaf never reads. The writer keeps offering bytes; only
        // backpressure, not a growing buffer, can hold it.
        tokio::spawn(async move {
            let _ = bridging_leaf
                .write_all(&pattern(64 * MAX_PLAINTEXT, 3))
                .await;
            bridging_leaf
        });
        let hub = bridge.hub.await.unwrap();
        assert_eq!(hub.end, BridgeEnd::WriteStalled);
        assert!(
            hub.traffic.to_leaf <= LEAF_PIPE as u64,
            "the hub handed its leaf more than the pipe accepted: {:?}",
            hub.traffic
        );
        let bridging = bridge.bridging.await.unwrap();
        // The bridging side may hold at most one record beyond what the
        // transport accepted; it never reads the whole offered body.
        assert!(
            bridging.traffic.from_leaf < 64 * MAX_PLAINTEXT as u64,
            "{:?}",
            bridging.traffic
        );
        drop(bridge.hub_leaf);
    }

    #[tokio::test]
    async fn stopping_a_pump_closes_both_ends() {
        let ((mut sa, mut na, _), (mut sb, mut nb, _)) = bridge_pair().await;
        send_bridge_ready_bounded(&mut sb, &mut nb).await.unwrap();
        let mut reader = RecordReader::new();
        await_bridge_ready(
            &mut sa,
            &mut na,
            &mut reader,
            Instant::now() + BRIDGE_READY_WAIT,
        )
        .await
        .unwrap();
        let (mut leaf, inner) = tokio::io::duplex(1024);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stop = async move {
            let _ = stop_rx.await;
        };
        let pump = tokio::spawn(pump_bridge(sa, na, reader, inner, stop, heard()));
        stop_tx.send(()).unwrap();
        assert_eq!(pump.await.unwrap().end, BridgeEnd::Stopped);
        let mut rest = Vec::new();
        leaf.read_to_end(&mut rest).await.unwrap();
        let mut plaintext = Vec::new();
        let peer = RecordReader::new()
            .recv_chunk(&mut nb, &mut sb, &mut plaintext)
            .await;
        assert!(peer.is_err(), "the peer must see the transport close");
    }

    // ------------------------------------------------------------------
    // Vectors
    // ------------------------------------------------------------------

    async fn hello_vectors() -> Value {
        type Edit = Box<dyn Fn(&mut Value)>;
        let rows: Vec<(&str, &str, Option<&str>, bool, Edit)> = vec![
            ("bridge_hello_from_dialer", "the dialing computer's bridge hello: an ordinary hello plus session_kind \"leaf_bridge\", with no connection_attempt_id and no bridge_id", None, true, Box::new(|_| {})),
            ("bridge_hello_requested", "the hub computer dialing on a bridge_request: the hello carries that request's bridge_id", Some(BRIDGE_ID), true, Box::new(|_| {})),
            ("bridge_hello_identity_fields_ignored", "a bridge hello's identity fields are never read or stored", None, true, Box::new(|h| h["machine_id"] = json!("0123456789abcdef0123456789abcdef"))),
            ("ordinary_computer_hello_listing_feature", "an ordinary computer hello lists leaf-bridge-v1 and has no session_kind", None, true, Box::new(|h| { h.as_object_mut().unwrap().remove("session_kind"); })),
            ("bridge_hello_from_noise_responder", "only the side that dials sends a bridge hello", None, false, Box::new(|_| {})),
            ("bridge_hello_with_connection_attempt_id", "a bridge is never arbitrated, so the attempt id is refused", None, true, Box::new(|h| h["connection_attempt_id"] = json!("0123456789abcdef0123456789abcdef"))),
            ("bridge_id_uppercase", "bridge_id is lowercase hex", Some(BRIDGE_ID), true, Box::new(|h| h["bridge_id"] = json!(BRIDGE_ID.to_uppercase()))),
            ("bridge_id_short", "bridge_id is exactly 32 hex characters", Some(BRIDGE_ID), true, Box::new(|h| h["bridge_id"] = json!(&BRIDGE_ID[..30]))),
            ("bridge_id_not_a_string", "bridge_id is a string", Some(BRIDGE_ID), true, Box::new(|h| h["bridge_id"] = json!(7))),
            ("bridge_id_on_ordinary_hello", "bridge_id belongs only to a leaf_bridge hello", Some(BRIDGE_ID), true, Box::new(|h| { h.as_object_mut().unwrap().remove("session_kind"); })),
            ("bridge_id_on_share_hello", "bridge_id belongs only to a leaf_bridge hello", Some(BRIDGE_ID), true, Box::new(|h| h["session_kind"] = json!("share"))),
            ("session_kind_wrong_case", "the value is case-sensitive", None, true, Box::new(|h| h["session_kind"] = json!("Leaf_bridge"))),
        ];
        let mut cases = Vec::new();
        for (id, note, bridge_id, receiver_is_responder, edit) in rows {
            let mut header = bridge_hello_doc(bridge_id);
            edit(&mut header);
            let bytes = serde_json::to_vec(&header).unwrap();
            let mut row = json!({
                "id": id,
                "note": note,
                "receiver": if receiver_is_responder { "noise_responder" } else { "noise_initiator" },
                "header": header,
                "frame_hex": hex::encode(frame(&bytes)),
            });
            match receive_hello(bytes, receiver_is_responder).await {
                Ok(negotiated) => {
                    row["expect"] = json!("accepted");
                    row["session_kind"] = json!(match negotiated.peer_session_kind {
                        SessionKind::Ordinary => "ordinary",
                        SessionKind::Share => "share",
                        SessionKind::LeafBridge => "leaf_bridge",
                    });
                    row["bridge_id"] = json!(negotiated.peer_bridge_id);
                    row["identity_fields_read"] =
                        json!(negotiated.peer_announcement != HelloAnnouncement::default());
                }
                Err(error) => {
                    row["expect"] = json!("refused");
                    row["bye"] = json!(error.bye_code().expect("hello refusals carry a bye"));
                }
            }
            cases.push(row);
        }
        json!({
            "description": "leaf-bridge-v1 hello shapes (fed-wire §3.9, §6). Rows with expect \"accepted\" are read as the named session_kind and bridge_id; rows with expect \"refused\" are answered with the named bye and closed. receiver names the receiving side's Noise role.",
            "cases": cases,
        })
    }

    fn frame_vectors() -> Value {
        let ready = bridge_ready_header();
        let request = bridge_request_header(BRIDGE_ID).unwrap();
        let refused = bridge_refused_header(BRIDGE_ID, BYE_BRIDGE_UNAVAILABLE).unwrap();
        let busy = bridge_refused_header(BRIDGE_ID, BYE_BUSY).unwrap();
        let mut ready_with_body = (ready.len() as u32).to_le_bytes().to_vec();
        ready_with_body.extend_from_slice(&ready);
        ready_with_body.extend_from_slice(&2u32.to_le_bytes());
        ready_with_body.extend_from_slice(b"{}");
        let rows: Vec<(&str, &str, Vec<u8>)> = vec![
            ("bridge_ready", "hub computer to bridging computer, once, the last frame of its Noise record", frame(&ready)),
            ("bridge_request", "bridging computer to hub computer on an ordinary session that negotiated leaf-bridge-v1", frame(&request)),
            ("bridge_refused_unavailable", "hub computer to bridging computer: refused before dialing", frame(&refused)),
            ("bridge_refused_busy", "hub computer to bridging computer: two bridges already open for this peer", frame(&busy)),
            ("bridge_ready_extra_member", "headers are closed", frame(br#"{"type":"bridge_ready","port":7422}"#)),
            ("bridge_ready_with_body", "bridge_ready has no body", ready_with_body),
            ("bridge_request_missing_id", "bridge_id is required", frame(br#"{"type":"bridge_request"}"#)),
            ("bridge_request_bad_id", "bridge_id is 32 lowercase hex characters", frame(br#"{"type":"bridge_request","bridge_id":"4F1C2B7A9E3D5F60718293A4B5C6D7E8"}"#)),
            ("bridge_refused_unknown_code", "only fed_bridge_unavailable and fed_busy", frame(format!(r#"{{"type":"bridge_refused","bridge_id":"{BRIDGE_ID}","code":"fed_goodbye"}}"#).as_bytes())),
            ("bridge_refused_extra_member", "headers are closed", frame(format!(r#"{{"type":"bridge_refused","bridge_id":"{BRIDGE_ID}","code":"fed_busy","message":"x"}}"#).as_bytes())),
        ];
        let cases: Vec<Value> = rows
            .into_iter()
            .map(|(id, note, bytes)| {
                let mut row = json!({"id": id, "note": note, "frame_hex": hex::encode(&bytes)});
                let mut assembler = FrameAssembler::new(16_777_216);
                match assembler.feed(&bytes) {
                    Ok(frames) => {
                        assert_eq!(frames.len(), 1, "{id}");
                        row["expect"] = json!("valid");
                        row["type"] = json!(crate::frame::header_type_name(&frames[0].header));
                    }
                    Err(error) => {
                        row["expect"] = json!("violation");
                        row["violation"] = json!(violation_label(&error));
                    }
                }
                row
            })
            .collect();
        json!({
            "description": "leaf-bridge-v1 frames (fed-wire §3.9). Valid rows decode to the named type; violation rows close the session with fed_protocol_violation.",
            "cases": cases,
        })
    }

    fn pre_ready_vectors() -> Value {
        let ready = frame(&bridge_ready_header());
        let keepalive = frame(&keepalive_header(None));
        let bye = frame(&bye_header(BYE_BRIDGE_UNAVAILABLE, ""));
        let request = frame(&bridge_request_header(BRIDGE_ID).unwrap());
        let mut ready_then_keepalive = ready.clone();
        ready_then_keepalive.extend_from_slice(&keepalive);
        let mut ready_then_partial = ready.clone();
        ready_then_partial.extend_from_slice(&keepalive[..3]);
        let rows: Vec<(&str, BridgeRole, Vec<Vec<u8>>)> = vec![
            (
                "bridging_reads_bridge_ready",
                BridgeRole::Bridging,
                vec![ready.clone()],
            ),
            (
                "bridging_reads_bye",
                BridgeRole::Bridging,
                vec![bye.clone()],
            ),
            (
                "bridging_refuses_keepalive",
                BridgeRole::Bridging,
                vec![keepalive.clone()],
            ),
            (
                "bridging_refuses_frame_behind_ready",
                BridgeRole::Bridging,
                vec![ready_then_keepalive],
            ),
            (
                "bridging_refuses_partial_frame_behind_ready",
                BridgeRole::Bridging,
                vec![ready_then_partial],
            ),
            (
                "bridging_refuses_bridge_request",
                BridgeRole::Bridging,
                vec![request.clone()],
            ),
            ("hub_reads_bye", BridgeRole::Hub, vec![bye]),
            ("hub_refuses_keepalive", BridgeRole::Hub, vec![keepalive]),
            ("hub_refuses_bridge_ready", BridgeRole::Hub, vec![ready]),
            ("hub_refuses_bridge_request", BridgeRole::Hub, vec![request]),
        ];
        let cases: Vec<Value> = rows
            .into_iter()
            .map(|(id, role, records)| {
                let mut assembler = FrameAssembler::new(0);
                let mut verdict = json!("pending");
                for record in &records {
                    match crate::bridge::pre_ready_record(role, &mut assembler, record) {
                        Ok(crate::bridge::PreReady::Pending) => {}
                        Ok(crate::bridge::PreReady::Ready) => verdict = json!("ready"),
                        Err(BridgeSetupError::Bye(code)) => verdict = json!({"bye_received": code}),
                        Err(BridgeSetupError::Violation(_)) => verdict = json!("violation"),
                        Err(other) => panic!("{id}: {other:?}"),
                    }
                }
                json!({
                    "id": id,
                    "receiver": match role { BridgeRole::Bridging => "bridging_computer", BridgeRole::Hub => "hub_computer" },
                    "records_hex": records.iter().map(hex::encode).collect::<Vec<_>>(),
                    "expect": verdict,
                })
            })
            .collect();
        json!({
            "description": "leaf-bridge-v1 frames before bridge_ready (fed-wire §3.9). Each entry of records_hex is the plaintext of one Noise transport record. ready: the receiver switches to raw leaf bytes from the next record; violation: it closes with fed_protocol_violation; bye_received: the peer closed with that code.",
            "cases": cases,
        })
    }

    #[tokio::test]
    async fn leaf_bridge_v1_vectors_match_the_production_builders() {
        let files = [
            ("hellos.json", hello_vectors().await),
            ("frames.json", frame_vectors()),
            ("pre_ready.json", pre_ready_vectors()),
        ];
        let output = std::env::var_os(VECTOR_OUTPUT);
        for (name, value) in files {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            if let Some(dir) = &output {
                std::fs::create_dir_all(dir).unwrap();
                std::fs::write(std::path::Path::new(dir).join(name), &bytes).unwrap();
                continue;
            }
            let committed = std::fs::read(format!("{VECTOR_DIR}/{name}"))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                committed == bytes,
                "{name} differs from the production builders; regenerate with \
                 {VECTOR_OUTPUT}=<dir> cargo test -p fed-core --lib leaf_bridge_v1_vectors"
            );
        }
    }
}
