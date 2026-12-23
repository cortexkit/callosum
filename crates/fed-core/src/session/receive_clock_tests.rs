// The clock for answers on real sessions: what the driver counts as a long
// frame that arrives, and what it does while such a frame waits for this side.
mod receive_clock_on_a_session {
    use super::*;

    const PATIENCE: Duration = Duration::from_secs(5);
    /// How long a test lets a frame wait for this side.
    const HELD: Duration = Duration::from_secs(30);
    const AFTER_LAST_BYTE: Duration = Duration::from_secs(1);
    const LONG: usize = 200 * 1024;

    struct Session {
        handle: SessionHandle,
        events: mpsc::Receiver<SessionEvent>,
        stream: TestStream,
        noise: NoiseSession,
    }

    impl Session {
        async fn start() -> Self {
            let slow_keepalives = |name, incarnation| {
                let mut params = params(name, incarnation);
                params.keepalive_interval_ms = 60_000;
                params
            };
            let near = slow_keepalives("alice", INC_A);
            let ((sa, na, ra), (stream, noise, _)) = establish_pair_with_params(
                CarrierKind::Tcp,
                near.clone(),
                slow_keepalives("bob", INC_B),
            )
            .await;
            let (driver, handle, events) = SessionDriver::new(sa, na, ra, near);
            tokio::spawn(driver.run());
            Self {
                handle,
                events,
                stream,
                noise,
            }
        }

        async fn send(&mut self, header: &[u8], len: usize) {
            let frame = encode_frame(header, &vec![b'x'; len]).unwrap();
            self.noise.send_all(&mut self.stream, &frame).await.unwrap();
        }

        async fn reply(&mut self, seq: u64, len: usize) {
            let header = call_frame_header(INC_A, seq, "response", true, true, false);
            self.send(&header, len).await;
        }

        /// Start a wait; the task returns how long it lasted.
        fn wait(&self) -> tokio::task::JoinHandle<Duration> {
            let start = Instant::now();
            let mut deadline = AnswerDeadline::new(start + PATIENCE, self.handle.receive_clock());
            tokio::spawn(async move {
                deadline.passed().await;
                start.elapsed()
            })
        }
    }

    async fn assert_lasts(waited: tokio::task::JoinHandle<Duration>, expected: Duration) {
        let actual = waited.await.unwrap();
        assert!(
            actual >= expected && actual <= expected + Duration::from_millis(20),
            "lasted {actual:?} instead of {expected:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_clock_stands_still_while_a_long_catalog_waits_for_credit() {
        let mut session = Session::start().await;
        let waited = session.wait();
        session.send(&catalog_header(1), 10).await;
        let first = session.events.recv().await.unwrap();
        assert!(matches!(first, SessionEvent::CatalogFrame { .. }));
        session.send(&catalog_header(2), LONG).await;
        tokio::time::sleep(HELD).await;
        assert!(session.events.try_recv().is_err());
        drop(first);
        let second = session.events.recv().await.unwrap();
        assert!(matches!(second, SessionEvent::CatalogFrame { .. }));
        assert_lasts(waited, PATIENCE + HELD + AFTER_LAST_BYTE).await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_clock_stands_still_while_a_long_answer_waits_for_its_reader() {
        let mut session = Session::start().await;
        let waited = session.wait();
        for seq in 1..=CHANNEL_DEPTH as u64 {
            session.reply(seq, 1).await;
        }
        session.reply(1_000, LONG).await;
        tokio::time::sleep(HELD).await;
        for _ in 0..=CHANNEL_DEPTH {
            assert!(matches!(
                session.events.recv().await,
                Some(SessionEvent::Frame(_))
            ));
        }
        assert_lasts(waited, PATIENCE + HELD + AFTER_LAST_BYTE).await;
    }

    #[tokio::test(start_paused = true)]
    async fn only_long_frames_stop_the_clock() {
        let mut session = Session::start().await;
        let waited = session.wait();
        // The later catalogs wait for the credit of the first, but each is
        // complete in its record.
        let mut unread = Vec::new();
        for turn in 1.. {
            if waited.is_finished() {
                break;
            }
            session.send(&keepalive_header(None), 0).await;
            session.reply(turn, 1024).await;
            session.send(&catalog_header(turn), 1024).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            while let Ok(event) = session.events.try_recv() {
                unread.push(event);
            }
        }
        assert!(!unread.is_empty());
        assert_lasts(waited, PATIENCE).await;
    }
}
