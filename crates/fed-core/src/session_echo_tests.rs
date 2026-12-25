// Echo requests (fed-wire §9, `echo-v1`): the driver asking and answering on
// real sessions, what it ignores, how long a caller waits, and the echo-v1
// vectors, generated here from the production builders and driver.
mod echo {
    use super::*;
    use crate::frame::{parse_header, valid_echo_value};
    use crate::time::{LastHeard, SleepClock};
    use serde_json::{json, Value};

    const QUIET: Duration = Duration::from_millis(1500);
    const LIMIT: Duration = Duration::from_secs(10);
    const FIRST: &str = "0123456789abcdef0123456789abcdef";
    const SECOND: &str = "fedcba9876543210fedcba9876543210";
    /// Set to a directory to write the vectors there instead of comparing
    /// them with the committed ones.
    const VECTOR_OUTPUT: &str = "ECHO_VECTOR_OUTPUT";
    const VECTOR_DIR: &str = "../../test-vectors/echo-v1";

    /// The far end of a driver under test, played by hand.
    struct Far {
        stream: TestStream,
        noise: NoiseSession,
        assembler: FrameAssembler,
        frames: VecDeque<FedFrame>,
    }

    impl Far {
        async fn send(&mut self, header: &[u8], body: &[u8]) {
            self.send_bytes(&encode_frame(header, body).unwrap()).await;
        }

        async fn send_bytes(&mut self, bytes: &[u8]) {
            self.noise.send_all(&mut self.stream, bytes).await.unwrap();
        }

        async fn next(&mut self) -> FedFrame {
            while self.frames.is_empty() {
                let mut plaintext = Vec::new();
                tokio::time::timeout(
                    Duration::from_secs(30),
                    noise_recv(&mut self.stream, &mut self.noise, &mut plaintext),
                )
                .await
                .expect("the driver writes a frame")
                .unwrap();
                self.frames.extend(self.assembler.feed(&plaintext).unwrap());
            }
            self.frames.pop_front().unwrap()
        }

        /// Read frames until one asks for an echo, and return its value.
        async fn asked(&mut self) -> String {
            loop {
                if let FedHeader::Keepalive {
                    echo: Some(value), ..
                } = self.next().await.header
                {
                    return value;
                }
            }
        }
    }

    fn offering(name: &str, incarnation: &str, features: &[&str]) -> HelloParams {
        let mut params = params_with_features(name, incarnation, features);
        // Slow keepalives, so that a test sees only the frames it caused.
        params.keepalive_interval_ms = 60_000;
        params
    }

    async fn far_end(
        ours: &[&str],
        theirs: &[&str],
        capacity: usize,
    ) -> (
        SessionDriver<TestStream>,
        SessionHandle,
        mpsc::Receiver<SessionEvent>,
        Far,
    ) {
        let near = offering("alice", INC_A, ours);
        let ((sa, na, ra), (stream, noise, _)) = establish_pair_with_capacity(
            CarrierKind::Tcp,
            near.clone(),
            offering("bob", INC_B, theirs),
            capacity,
        )
        .await;
        let (driver, handle, events) = SessionDriver::new(sa, na, ra, near);
        let far = Far {
            stream,
            noise,
            assembler: FrameAssembler::new(16 * 1024 * 1024),
            frames: VecDeque::new(),
        };
        (driver, handle, events, far)
    }

    fn call_with_body(seq: u64, len: usize) -> OutboundFrame {
        OutboundFrame {
            header_json: call_header(INC_A, seq, "module", None, None, None, 300_000),
            body: vec![b'x'; len],
        }
    }

    /// Let every task run until it waits, in simulated time.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn both_sides_of_a_session_answer_an_echo_at_once() {
        let features = [FEATURE_ECHO_V1];
        for carrier in [CarrierKind::Tcp, CarrierKind::Ws] {
            let pa = offering("alice", INC_A, &features);
            let pb = offering("bob", INC_B, &features);
            let ((sa, na, ra), (sb, nb, rb)) =
                establish_pair_with_params(carrier, pa.clone(), pb.clone()).await;
            let (da, ha, _ea) = SessionDriver::new(sa, na, ra, pa);
            let (db, hb, _eb) = SessionDriver::new(sb, nb, rb, pb);
            tokio::spawn(da.run());
            tokio::spawn(db.run());
            let start = Instant::now();
            let (a, b) = tokio::join!(ha.echo(QUIET, LIMIT), hb.echo(QUIET, LIMIT));
            assert_eq!((a, b), (Ok(()), Ok(())));
            assert_eq!(ha.echo(QUIET, LIMIT).await, Ok(()));
            assert!(start.elapsed() < Duration::from_millis(100));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_echo_is_answered_ahead_of_queued_bodies_but_not_inside_one() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 64 * 1024).await;
        tokio::spawn(driver.run());
        const BODY: usize = 1024 * 1024;
        for seq in 1..=3 {
            handle.send(call_with_body(seq, BODY)).await.unwrap();
        }
        settle().await;
        // The first body fills the stream, so the driver is in the middle of
        // it when the requests arrive.
        far.send(&echo_keepalive_header(Some(FIRST), None), &[])
            .await;
        far.send(&echo_keepalive_header(Some(SECOND), None), &[])
            .await;
        settle().await;
        let order = [
            far.next().await,
            far.next().await,
            far.next().await,
            far.next().await,
        ]
        .map(|frame| match frame.header {
            FedHeader::Call { effect, .. } => {
                assert_eq!(frame.body.len(), BODY);
                effect.seq.to_string()
            }
            FedHeader::Keepalive {
                echoed: Some(value),
                echo: None,
                ..
            } => value,
            other => panic!("unexpected {other:?}"),
        });
        // Both requests waited, so only the newest is answered.
        assert_eq!(order, ["1", SECOND, "2", "3"]);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_value_just_asked_for_counts_as_an_answer() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 1 << 20).await;
        // These wait in the stream before the driver ever asks.
        far.send(&keepalive_header(None), &[]).await;
        far.send(&echo_keepalive_header(None, Some(FIRST)), &[])
            .await;
        tokio::spawn(driver.run());
        let start = Instant::now();
        let asking = handle.clone();
        let first = tokio::spawn(async move { asking.echo(QUIET, LIMIT).await });
        let stale_value = far.asked().await;
        assert!(valid_echo_value(&stale_value));
        far.send(&keepalive_header(None), &[]).await;
        far.send(&echo_keepalive_header(None, Some(SECOND)), &[])
            .await;
        assert_eq!(first.await.unwrap(), Err(EchoError::Unanswered));
        assert_eq!(start.elapsed(), QUIET);

        // The late answer to the first request doesn't answer the second.
        let asking = handle.clone();
        let second = tokio::spawn(async move { asking.echo(QUIET, LIMIT).await });
        let fresh_value = far.asked().await;
        assert_ne!(fresh_value, stale_value);
        far.send(&echo_keepalive_header(None, Some(&stale_value)), &[])
            .await;
        settle().await;
        assert!(!second.is_finished());
        far.send(&echo_keepalive_header(None, Some(&fresh_value)), &[])
            .await;
        assert_eq!(second.await.unwrap(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_request_replaces_the_open_one() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 1 << 20).await;
        tokio::spawn(driver.run());
        let asking = handle.clone();
        let first = tokio::spawn(async move { asking.echo(QUIET, LIMIT).await });
        far.asked().await;
        let second = tokio::spawn(async move { handle.echo(QUIET, LIMIT).await });
        let value = far.asked().await;
        assert_eq!(first.await.unwrap(), Err(EchoError::Replaced));
        far.send(&echo_keepalive_header(None, Some(&value)), &[])
            .await;
        assert_eq!(second.await.unwrap(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn echo_members_mean_nothing_unless_both_hellos_list_the_feature() {
        for (ours, theirs) in [
            (&[][..], &[FEATURE_ECHO_V1][..]),
            (&[FEATURE_ECHO_V1], &[]),
            (&[], &[]),
        ] {
            let (driver, handle, mut events, mut far) = far_end(ours, theirs, 1 << 20).await;
            assert!(!driver.negotiated.peer_supports_echo());
            tokio::spawn(driver.run());
            assert_eq!(handle.echo(QUIET, LIMIT).await, Err(EchoError::Unsupported));
            far.send(&echo_keepalive_header(Some(FIRST), Some(SECOND)), &[])
                .await;
            handle.send(call_with_body(1, 1)).await.unwrap();
            assert!(matches!(far.next().await.header, FedHeader::Call { .. }));
            settle().await;
            assert!(events.try_recv().is_err());
        }
    }

    #[test]
    fn echo_never_works_on_a_share_or_bridge_session() {
        let mut negotiated = NegotiatedSession {
            version: 1,
            peer_max_body_bytes: 4096,
            peer_max_in_flight: 1,
            peer_max_subscriptions: None,
            peer_keepalive_interval_ms: 15_000,
            peer_incarnation: INC_A.into(),
            peer_ledger_epoch: EPOCH_A.into(),
            peer_features: vec![FEATURE_ECHO_V1.into()],
            peer_offered_features: vec![FEATURE_ECHO_V1.into()],
            peer_connection_attempt_id: None,
            peer_announcement: HelloAnnouncement::default(),
            peer_session_kind: SessionKind::Ordinary,
            peer_bridge_id: None,
            quantum_safe: false,
            peer_app_version: None,
        };
        assert!(negotiated.peer_supports_echo());
        for kind in [SessionKind::Share, SessionKind::LeafBridge] {
            negotiated.peer_session_kind = kind;
            assert!(!negotiated.peer_supports_echo());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_malformed_echo_is_ignored_and_the_session_goes_on() {
        let features = [FEATURE_ECHO_V1];
        let (driver, _handle, _events, mut far) = far_end(&features, &features, 1 << 20).await;
        tokio::spawn(driver.run());
        for value in malformed_values() {
            let header = json!({"type": "keepalive", "echo": value, "echoed": value});
            far.send(&serde_json::to_vec(&header).unwrap(), &[]).await;
        }
        settle().await;
        far.send(&echo_keepalive_header(Some(FIRST), None), &[])
            .await;
        assert_eq!(
            far.next().await.header,
            parse_header(&echo_keepalive_header(None, Some(FIRST))).unwrap()
        );
    }

    /// Start an echo while the far end delivers part of a large body after each
    /// of these pauses, and return the result and how long it took.
    async fn echo_while_a_body_arrives(
        pauses: impl IntoIterator<Item = u64>,
    ) -> (Result<(), EchoError>, Duration) {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 1 << 20).await;
        tokio::spawn(driver.run());
        let asking = tokio::spawn(async move {
            let start = Instant::now();
            (handle.echo(QUIET, LIMIT).await, start.elapsed())
        });
        far.asked().await;
        let body = call_with_body(1, 1024 * 1024);
        let wire = encode_frame(&body.header_json, &body.body).unwrap();
        for (part, pause) in wire.chunks(1024).zip(pauses) {
            tokio::time::sleep(Duration::from_secs(pause)).await;
            if asking.is_finished() {
                break;
            }
            far.send_bytes(part).await;
        }
        asking.await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_stops_arriving_ends_the_wait_after_five_seconds() {
        assert_eq!(
            echo_while_a_body_arrives([1; 3]).await,
            (Err(EchoError::Unanswered), Duration::from_secs(3 + 5))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_still_arrives_at_the_limit_proves_the_session() {
        assert_eq!(echo_while_a_body_arrives([1; 100]).await, (Ok(()), LIMIT));
        let slow = std::iter::once(1).chain(std::iter::repeat(4));
        assert_eq!(echo_while_a_body_arrives(slow).await, (Ok(()), LIMIT));
    }

    #[tokio::test(start_paused = true)]
    async fn our_own_upload_never_proves_the_session() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 64 * 1024).await;
        tokio::spawn(driver.run());
        handle.send(call_with_body(1, 2 << 20)).await.unwrap();
        settle().await;
        let asking = tokio::spawn(async move {
            let start = Instant::now();
            (handle.echo(QUIET, LIMIT).await, start.elapsed())
        });
        // The upload moves all the time, but the far end sends nothing.
        while !asking.is_finished() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut plaintext = Vec::new();
            noise_recv(&mut far.stream, &mut far.noise, &mut plaintext)
                .await
                .unwrap();
        }
        assert_eq!(asking.await.unwrap(), (Err(EchoError::Unanswered), LIMIT));
    }

    #[tokio::test(start_paused = true)]
    async fn an_echo_waits_for_our_own_upload_while_it_moves() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, _events, mut far) = far_end(&features, &features, 64 * 1024).await;
        tokio::spawn(driver.run());
        handle.send(call_with_body(1, 300 * 1024)).await.unwrap();
        settle().await;
        let start = Instant::now();
        let asking = tokio::spawn(async move { (handle.echo(QUIET, LIMIT).await, handle) });
        // The far end takes one record a second of the body ahead of the
        // request, then sees the request and answers it.
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut plaintext = Vec::new();
            noise_recv(&mut far.stream, &mut far.noise, &mut plaintext)
                .await
                .unwrap();
            let frames = far.assembler.feed(&plaintext).unwrap();
            if !frames.is_empty() {
                far.frames.extend(frames);
                break;
            }
        }
        assert!(start.elapsed() > QUIET);
        let value = far.asked().await;
        far.send(&echo_keepalive_header(None, Some(&value)), &[])
            .await;
        let (result, handle) = asking.await.unwrap();
        assert_eq!(result, Ok(()));

        // A body that doesn't move is no excuse.
        handle.send(call_with_body(2, 300 * 1024)).await.unwrap();
        settle().await;
        let start = Instant::now();
        assert_eq!(handle.echo(QUIET, LIMIT).await, Err(EchoError::Unanswered));
        assert_eq!(start.elapsed(), QUIET);
    }

    #[tokio::test(start_paused = true)]
    async fn an_echo_ends_with_its_session_and_a_stale_close_says_so() {
        let features = [FEATURE_ECHO_V1];
        let (driver, handle, mut events, mut far) = far_end(&features, &features, 1 << 20).await;
        tokio::spawn(driver.run());
        let asking = handle.clone();
        let echo = tokio::spawn(async move { asking.echo(QUIET, LIMIT).await });
        far.asked().await;
        handle.close_stale();
        assert_eq!(echo.await.unwrap(), Err(EchoError::Closed));
        assert!(matches!(
            events.recv().await,
            Some(SessionEvent::Closed(CloseReason::Stale))
        ));
        assert_eq!(handle.echo(QUIET, LIMIT).await, Err(EchoError::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn every_authenticated_record_is_noted_on_the_sleep_counting_clock() {
        struct Hand(AtomicU64);
        impl SleepClock for Hand {
            fn now(&self) -> Duration {
                Duration::from_secs(self.0.load(Ordering::Relaxed))
            }
        }
        let clock = Arc::new(Hand(AtomicU64::new(10)));
        let heard = Arc::new(LastHeard::new(clock.clone()));
        let (mut driver, _handle, _events, mut far) = far_end(&[], &[], 1 << 20).await;
        driver.observe_last_heard(Arc::clone(&heard));
        tokio::spawn(driver.run());
        clock.0.store(110, Ordering::Relaxed);
        settle().await;
        assert_eq!(heard.age(), Duration::from_secs(100));
        far.send(&keepalive_header(None), &[]).await;
        settle().await;
        assert_eq!(heard.age(), Duration::ZERO);
    }

    fn malformed_values() -> [Value; 7] {
        [
            json!(FIRST.to_uppercase()),
            json!(&FIRST[..31]),
            json!(format!("{FIRST}0")),
            json!(format!("{}g", &FIRST[..31])),
            json!(""),
            json!(1),
            Value::Null,
        ]
    }

    fn frame_cases() -> Value {
        let mut cases = vec![
            ("asks", echo_keepalive_header(Some(FIRST), None)),
            ("answers", echo_keepalive_header(None, Some(FIRST))),
            (
                "answers_and_asks",
                echo_keepalive_header(Some(SECOND), Some(FIRST)),
            ),
            ("plain", keepalive_header(None)),
        ];
        let names = [
            "uppercase",
            "too_short",
            "too_long",
            "not_hex",
            "empty",
            "number",
            "null",
        ];
        for (name, value) in names.into_iter().zip(malformed_values()) {
            cases.push((
                name,
                serde_json::to_vec(&json!({"type": "keepalive", "echo": value})).unwrap(),
            ));
        }
        let cases: Vec<_> = cases
            .into_iter()
            .map(|(id, header)| {
                let FedHeader::Keepalive { echo, echoed, .. } = parse_header(&header).unwrap()
                else {
                    panic!("{id} is not a keepalive");
                };
                json!({
                    "id": id,
                    "frame_hex": hex::encode(encode_frame(&header, &[]).unwrap()),
                    "echo": echo,
                    "echoed": echoed,
                })
            })
            .collect();
        json!({ "cases": cases })
    }

    /// What the production driver writes after it receives `received`, each
    /// frame in its own record, all waiting before it starts.
    async fn exchange_case(
        id: &str,
        ours: &[&str],
        theirs: &[&str],
        received: &[Vec<u8>],
    ) -> Value {
        let (driver, _handle, _events, mut far) = far_end(ours, theirs, 1 << 20).await;
        let active = driver.negotiated.peer_supports_echo();
        let mut bytes = Vec::new();
        for header in received {
            bytes.extend(encode_frame(header, &[]).unwrap());
        }
        far.send_bytes(&bytes).await;
        tokio::spawn(driver.run());
        let mut written = Vec::new();
        // The driver's own idle keepalive comes only after a minute.
        while let Ok(Ok(_)) = tokio::time::timeout(
            Duration::from_secs(1),
            noise_recv(&mut far.stream, &mut far.noise, &mut written),
        )
        .await
        {}
        json!({
            "id": id,
            "our_features": ours,
            "peer_features": theirs,
            "echo_active": active,
            "receives_in_one_record_hex": hex::encode(bytes),
            "writes_hex": hex::encode(written),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn echo_v1_vectors_match_the_production_driver() {
        let on = &[FEATURE_ECHO_V1][..];
        let ask = |value| echo_keepalive_header(Some(value), None);
        let malformed =
            serde_json::to_vec(&json!({"type": "keepalive", "echo": FIRST.to_uppercase()}))
                .unwrap();
        let cases = vec![
            exchange_case("answered", on, on, &[ask(FIRST)]).await,
            exchange_case("newest_of_two_answered", on, on, &[ask(FIRST), ask(SECOND)]).await,
            exchange_case(
                "unexpected_answer_ignored",
                on,
                on,
                &[echo_keepalive_header(None, Some(FIRST))],
            )
            .await,
            exchange_case("malformed_ignored", on, on, &[malformed]).await,
            exchange_case("peer_without_feature", on, &[], &[ask(FIRST)]).await,
            exchange_case("we_without_feature", &[], on, &[ask(FIRST)]).await,
        ];
        let output = std::env::var(VECTOR_OUTPUT).ok();
        for (name, value) in [
            ("frames.json", frame_cases()),
            ("exchanges.json", json!({ "cases": cases })),
        ] {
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
                "{name} differs from the production driver; regenerate with \
                 {VECTOR_OUTPUT}=<dir> cargo test -p cortexkit-fed-core --lib echo_v1_vectors"
            );
        }
    }
}
