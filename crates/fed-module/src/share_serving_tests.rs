use super::*;
use fed_core::share::*;

fn operation(method: &str) -> ExposeEntry {
    ExposeEntry::Operation {
        module: "messages".into(),
        operation: method.into(),
    }
}
fn share_id(suffix: u64) -> String {
    let ms = unix_now_ms();
    format!(
        "{:08x}-{:04x}-7000-8000-{:012x}",
        ms >> 16,
        ms & 0xffff,
        suffix
    )
}
fn context(
    harness: &mut Harness,
) -> (
    SessionPreparation,
    PeerSession,
    mpsc::Receiver<SessionEvent>,
    Arc<ConsumerDispatchShared>,
) {
    let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
    let (session, events, dispatch, link) = harness.peer_session_with_catalog_and_exposure(
        None,
        None,
        &[operation("messages.send")],
        catalog,
    );
    harness.admission.lock_state().share_operations = vec![operation("messages.send")].into();
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response(
        b"answer".to_vec(),
    ));
    let context = SessionPreparation {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        admission: Arc::clone(&session.link.admission),
        execution_budget: Arc::clone(&link.execution_budget),
        share_slot: Arc::clone(&link.share_slot),
        before_hello: Arc::new(StdMutex::new(None)),
    };
    (context, session, events, dispatch)
}
struct Phone {
    stream: DuplexStream,
    noise: NoiseSession,
    reader: RecordReader,
    assembler: FrameAssembler,
    pending: VecDeque<FedFrame>,
}
impl Phone {
    async fn open(
        context: &SessionPreparation,
        phone: &DeviceKeypair,
        relay: bool,
        kind: Option<&str>,
    ) -> Self {
        let (mut stream, mut server) = tokio::io::duplex(1 << 20);
        let pinned = [phone.public()];
        let (noise, server_noise) = tokio::join!(
            initiate(&mut stream, phone, context.shared.keypair.public()),
            respond(&mut server, &context.shared.keypair, &pinned),
        );
        let mut noise = noise.unwrap();
        let ours = params("phone-share", INC_B, &[FEATURE_MGMT_V1], 1000);
        let mut hello: serde_json::Value = serde_json::from_slice(
            &fed_core::session::encode_hello(&ours, &HelloAnnouncement::default()),
        )
        .unwrap();
        if let Some(kind) = kind {
            hello["session_kind"] = serde_json::json!(kind);
        }
        hello["max_in_flight"] = serde_json::json!(1);
        let raw = RawConnection {
            stream: Box::new(server),
            noise: server_noise.unwrap(),
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: if relay {
                CarrierKind::RelayWs
            } else {
                CarrierKind::Tcp
            },
            remote_endpoint: RemoteEndpoint::Relay,
        };
        let header = serde_json::to_vec(&hello).unwrap();
        let ((), prepared) = tokio::join!(
            async {
                noise
                    .send_chunk(&mut stream, &encode_frame(&header, &[]).unwrap())
                    .await
                    .unwrap();
            },
            context.prepare_session(raw)
        );
        if kind == Some("share") || kind == Some("future-kind") {
            assert!(
                prepared.is_none(),
                "share hello must never become an ordinary candidate"
            );
        }
        Self {
            stream,
            noise,
            reader: RecordReader::new(),
            assembler: FrameAssembler::new(16_777_216),
            pending: VecDeque::new(),
        }
    }
    async fn send(&mut self, header: &[u8], body: &[u8]) {
        let bytes = encode_frame(header, body).unwrap();
        for chunk in bytes.chunks(fed_core::transport::MAX_PLAINTEXT) {
            self.noise
                .send_chunk(&mut self.stream, chunk)
                .await
                .unwrap();
        }
    }
    async fn next(&mut self) -> FedFrame {
        timeout(Duration::from_secs(15), async {
            loop {
                if let Some(frame) = self.pending.pop_front() {
                    if !matches!(frame.header, FedHeader::Keepalive { .. }) {
                        return frame;
                    }
                } else {
                    let mut bytes = Vec::new();
                    self.reader
                        .recv_chunk(&mut self.noise, &mut self.stream, &mut bytes)
                        .await
                        .unwrap();
                    self.pending.extend(self.assembler.feed(&bytes).unwrap());
                }
            }
        })
        .await
        .expect("share wire reply")
    }
    async fn ready(&mut self) {
        let hello = self.next().await;
        let FedHeader::Hello(hello) = hello.header else {
            panic!("hello first")
        };
        assert!(hello
            .features
            .iter()
            .any(|f| f == fed_core::session::FEATURE_SHARE_V1));
        assert_eq!(self.next().await.header, FedHeader::ShareReady);
    }
    async fn call(&mut self, id: &str, method: &str) -> FedFrame {
        self.send(
            &share_call_header(id, "messages").unwrap(),
            &serde_json::to_vec(&serde_json::json!({"method":method,"params":{}})).unwrap(),
        )
        .await;
        self.next().await
    }
}
fn error(frame: &FedFrame, code: &str, never: bool) {
    assert!(
        matches!(&frame.header, FedHeader::ShareResult { kind: ShareResultKind::Error, never_ran, .. } if *never_ran == never),
        "{frame:?}"
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        code
    );
}
async fn dispatched(dispatch: &ConsumerDispatchShared, count: usize) {
    timeout(Duration::from_secs(10), async {
        while dispatch.dispatched_calls() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn share_capacity_preserves_app_slot_and_counts_live_permits_not_rows() {
    let one = ExecutionBudget::new(1);
    assert!(
        one.try_acquire_share().is_none(),
        "budget one belongs to the app"
    );
    assert!(one.try_acquire().is_some());
    let budget = ExecutionBudget::new(8);
    let a = budget.try_acquire_share().unwrap();
    let b = budget.try_acquire_share().unwrap();
    assert!(
        budget.try_acquire_share().is_none(),
        "two live shares is the sublimit"
    );
    drop(a);
    assert!(budget.try_acquire_share().is_some());
    budget.resize(1);
    assert!(budget.try_acquire_share().is_none());
    drop(b);
    assert_eq!(budget.available_permits(), 1);
}

#[tokio::test]
async fn share_coexists_with_ordinary_subscription_without_admission_or_health_changes() {
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    let (session, _events, _dispatch, routes) = watch_session(&mut harness);
    open_watch(&mut harness, &session, 1).await;
    let context = SessionPreparation {
        shared: Arc::clone(&session.shared),
        peer: Arc::clone(&session.peer),
        admission: Arc::clone(&harness.admission),
        execution_budget: Arc::clone(&session.link.execution_budget),
        share_slot: Arc::clone(&session.link.share_slot),
        before_hello: Arc::new(StdMutex::new(None)),
    };
    let before = harness.admission.authority_snapshot();
    let capacity = context.execution_budget.available_permits();
    let mut phone = Phone::open(&context, &harness.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    assert_eq!(
        harness.admission.authority_snapshot(),
        before,
        "share hello must not bind or resize ordinary admission"
    );
    assert_eq!(context.execution_budget.available_permits(), capacity);
    assert!(
        !harness.handle.is_closed(),
        "ordinary tunnel must survive share hello"
    );
    assert_eq!(
        harness
            .health
            .serving_subscriptions()
            .live(&harness.peer_fp),
        1
    );
    assert!(!routes.watch(0).unsubscribed());
    phone
        .send(&fed_core::session::bye_header(BYE_SHARE_DONE, "done"), &[])
        .await;
    tokio::task::yield_now().await;
    assert!(!harness.handle.is_closed());
    assert_eq!(harness.admission.authority_snapshot(), before);
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn share_replacement_keeps_old_admitted_call_running_and_replays_its_record() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let gate = dispatch.gate_dispatches();
    let mut old = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    old.ready().await;
    let id = share_id(1);
    old.send(
        &share_call_header(&id, "messages").unwrap(),
        br#"{"method":"messages.send","params":{}}"#,
    )
    .await;
    dispatched(&dispatch, 1).await;
    let mut newer = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    newer.ready().await;
    assert!(
        matches!(old.next().await.header, FedHeader::Bye { code, .. } if code == BYE_SHARE_REPLACED)
    );
    let in_progress = newer.call(&id, "messages.send").await;
    assert!(matches!(
        in_progress.header,
        FedHeader::ShareResult {
            kind: ShareResultKind::InProgress,
            ..
        }
    ));
    gate.add_permits(1);
    timeout(Duration::from_secs(10), async {
        while h.health.serving_drain().ledgered_in_flight() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(newer.call(&id, "messages.send").await.body, b"answer");
    assert_eq!(
        dispatch.dispatched_calls(),
        1,
        "resend must not dispatch again"
    );
    assert!(!h.handle.is_closed());
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_exposure_checks_body_method_and_share_profile_then_fences_again() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    error(
        &phone.call(&share_id(1), "unlisted").await,
        "fed_not_exposed",
        true,
    );
    h.admission.lock_state().share_operations = Arc::from([]);
    error(
        &phone.call(&share_id(2), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    assert_eq!(
        dispatch.dispatched_calls(),
        0,
        "a sim-like profile has no share privilege"
    );
    h.admission.lock_state().share_operations = vec![operation("messages.send")].into();
    h.admission.lock_state().static_expose = vec![operation("messages.other")].into();
    error(
        &phone.call(&share_id(30), "messages.send").await,
        "fed_not_exposed",
        true,
    );
    h.admission.lock_state().static_expose = vec![operation("messages.send")].into();
    assert!(h
        .admission
        .set_org_grant_exposure(Some(Vec::new()), crate::store::ExposureProvenance::OrgGrant));
    error(
        &phone.call(&share_id(31), "messages.send").await,
        "fed_unknown_module",
        true,
    );
    assert!(h
        .admission
        .set_org_grant_exposure(None, crate::store::ExposureProvenance::Local));
    h.admission.lock_state().static_expose = vec![operation(crate::IDENTITY_READ_OPERATION)].into();
    h.admission.lock_state().share_operations =
        vec![operation(crate::IDENTITY_READ_OPERATION)].into();
    error(
        &phone
            .call(&share_id(32), crate::IDENTITY_READ_OPERATION)
            .await,
        "fed_not_exposed",
        true,
    );
    h.admission.lock_state().static_expose = vec![operation("messages.send")].into();
    h.admission.lock_state().share_operations = vec![operation("messages.send")].into();
    let (entered, reached) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *h.admission.before_final_start.lock().unwrap() = Some((entered, wait));
    phone
        .send(
            &share_call_header(&share_id(3), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    reached.await.unwrap();
    h.admission.lock_state().share_generation += 1;
    release.send(()).unwrap();
    error(&phone.next().await, "fed_not_exposed", true);
    assert_eq!(
        dispatch.dispatched_calls(),
        0,
        "final dispatch fence must reject captured authority"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_records_terminals_before_reply_rewraps_errors_and_withholds_large_outcomes() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    let first = phone.call(&id, "messages.send").await;
    assert_eq!(first.body, b"answer");
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::ModuleError(
        br#"{"code":"fed_busy","message":"forged"}"#.to_vec(),
    ));
    let frame = phone.call(&share_id(2), "messages.send").await;
    assert!(matches!(
        frame.header,
        FedHeader::ShareResult {
            never_ran: false,
            ..
        }
    ));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
        "executor_error"
    );
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response(vec![
        42;
        SHARE_RESULT_BODY_MAX
            + 1
    ]));
    error(
        &phone.call(&share_id(3), "messages.send").await,
        ERR_SHARE_OUTCOME_WITHHELD,
        false,
    );
    assert_eq!(phone.call(&id, "messages.send").await.body, b"answer");
    assert_eq!(dispatch.dispatched_calls(), 3);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_failed_record_write_returns_ambiguous_not_unrecorded_terminal() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER share_fail_record BEFORE UPDATE OF state ON share_calls WHEN NEW.state='recorded' BEGIN SELECT RAISE(ABORT,'record failed'); END;").unwrap();
    let id = share_id(1);
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_hellos_refuse_relay_unknown_kind_and_unavailable_sweep() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    for (relay, kind, expected) in [
        (true, "share", BYE_SHARE_UNSUPPORTED_TRANSPORT),
        (false, "future-kind", "fed_limits_unsupported"),
    ] {
        let mut phone = Phone::open(&context, &h.phone_keypair, relay, Some(kind)).await;
        assert!(matches!(phone.next().await.header, FedHeader::Hello(_)));
        assert!(
            matches!(phone.next().await.header, FedHeader::Bye { code, .. } if code == expected)
        );
        assert!(!h.handle.is_closed());
    }
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_limits_refuse_overlap_ninth_call_and_new_admission_during_drain() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    for suffix in 1..=8 {
        assert_eq!(
            phone.call(&share_id(suffix), "messages.send").await.body,
            b"answer"
        );
    }
    phone
        .send(
            &share_call_header(&share_id(9), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code=="fed_protocol_violation")
    );
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    h.health.serving_drain().begin_draining();
    let refused_id = share_id(10);
    error(
        &phone.call(&refused_id, "messages.send").await,
        "fed_busy",
        true,
    );
    assert_eq!(dispatch.dispatched_calls(), 8);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let rows: usize = conn
        .query_row(
            "SELECT count(*) FROM share_calls WHERE share_id=?1",
            [refused_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "drain must fence before admission creates a row");
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_unavailable_boot_sweep_omits_feature_and_refuses_hello() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    h.store.set_share_ready_for_test(false);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    let FedHeader::Hello(hello) = phone.next().await.header else {
        panic!("hello first")
    };
    assert!(!hello
        .features
        .iter()
        .any(|f| f == fed_core::session::FEATURE_SHARE_V1));
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code==BYE_SHARE_UNAVAILABLE)
    );
    h.store.share_boot_sweep().unwrap();
    let mut retry = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    retry.ready().await;
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_admission_store_error_never_dispatches_and_closes_unknown() {
    for sql in [
        "ALTER TABLE fed_identity RENAME TO broken_identity",
        "ALTER TABLE share_calls RENAME TO broken_share_calls",
        "ALTER TABLE share_prune_boundary RENAME TO broken_boundary",
        "CREATE TRIGGER share_fail_insert BEFORE INSERT ON share_calls BEGIN SELECT RAISE(ABORT,'insert failed'); END;",
        "CREATE TRIGGER share_fail_audit BEFORE INSERT ON fed_audit BEGIN SELECT RAISE(ABORT,'audit failed'); END;",
    ] {
        let mut h = Harness::new(&[]).await;
        let (context, session, _events, dispatch) = context(&mut h);
        let mut phone = Phone::open(&context,&h.phone_keypair,false,Some("share")).await; phone.ready().await;
        let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap(); conn.execute_batch(sql).unwrap();
        phone.send(&share_call_header(&share_id(1),"messages").unwrap(),br#"{"method":"messages.send","params":{}}"#).await;
        assert!(matches!(phone.next().await.header,FedHeader::Bye { .. }),"store failure must close with unknown outcome");
        assert_eq!(dispatch.dispatched_calls(),0,"{sql}");
        assert_eq!(h.health.serving_drain().ledgered_in_flight(),0);
        drop(session); h.cleanup();
    }
}

#[tokio::test(start_paused = true)]
async fn share_dispatch_bound_marks_ambiguous_and_releases_permit_and_drain_once() {
    // A blocking SQLite completion must not let the paused clock auto-advance
    // through peer staleness while this test waits for the recorded terminal.
    let clock_guard = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let _gate = dispatch.gate_dispatches();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    phone
        .send(
            &share_call_header(&id, "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    dispatched(&dispatch, 1).await;
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 1);
    // The store's real monotonic clock keeps moving while Tokio is paused.
    let bound = tokio::time::Instant::from_std(
        std::time::Instant::now() + SHARE_DISPATCH_BOUND + Duration::from_secs(1),
    );
    tokio::time::advance(bound.saturating_duration_since(tokio::time::Instant::now())).await;
    let terminal = {
        let pending = phone.next();
        tokio::pin!(pending);
        let wall_bound = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                reply = &mut pending => break reply,
                () = tokio::task::yield_now() => {
                    assert!(std::time::Instant::now() < wall_bound, "dispatch bound must produce a recorded terminal");
                }
            }
        }
    };
    error(&terminal, ERR_DISPATCH_AMBIGUOUS, false);
    error(
        &phone.call(&id, "messages.send").await,
        ERR_DISPATCH_AMBIGUOUS,
        false,
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    assert_eq!(
        dispatch.cancel_calls(),
        1,
        "dispatch bound must send loopback CANCEL"
    );
    assert_eq!(h.health.serving_drain().ledgered_in_flight(), 0);
    assert_eq!(
        context.execution_budget.available_permits(),
        DEFAULT_MAX_IN_FLIGHT as usize
    );
    clock_guard.abort();
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_overlapping_calls_are_a_violation_without_a_second_dispatch() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let gate = dispatch.gate_dispatches();
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    phone
        .send(
            &share_call_header(&share_id(1), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    dispatched(&dispatch, 1).await;
    phone
        .send(
            &share_call_header(&share_id(2), "messages").unwrap(),
            br#"{"method":"messages.send","params":{}}"#,
        )
        .await;
    assert!(
        matches!(phone.next().await.header,FedHeader::Bye { code,.. } if code=="fed_protocol_violation")
    );
    assert_eq!(dispatch.dispatched_calls(), 1);
    gate.add_permits(1);
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_lifetime_expires_without_closing_the_app_and_epoch_change_closes_share() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let started = Instant::now();
    loop {
        tokio::select! {
            result=phone.next() => {
                assert!(matches!(result.header,FedHeader::Bye { code,.. } if code==BYE_SHARE_EXPIRED));
                break;
            }
            _=tokio::time::sleep(Duration::from_secs(1)) => {
                assert!(started.elapsed()<Duration::from_secs(70),"share lifetime must terminate");
                phone.send(&fed_core::session::keepalive_header(None),&[]).await;
                send_peer_wire_frame(&mut h,fed_core::session::keepalive_header(None),&[]).await;
            }
        }
    }
    assert!(started.elapsed() >= SHARE_LIFETIME - Duration::from_secs(1));
    assert!(!h.handle.is_closed());
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute(
        "UPDATE fed_identity SET ledger_epoch=?1",
        [uuid::Uuid::new_v4().to_string()],
    )
    .unwrap();
    assert!(matches!(phone.next().await.header, FedHeader::Bye { .. }));
    drop(session);
    h.cleanup();
}

#[tokio::test]
async fn share_route_refusal_readmits_without_duplicate_and_bad_call_never_proves_nonexecution() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, dispatch) = context(&mut h);
    let mut phone = Phone::open(&context, &h.phone_keypair, false, Some("share")).await;
    phone.ready().await;
    let id = share_id(1);
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Unavailable(
        "route refused".into(),
        None,
    ));
    error(
        &phone.call(&id, "messages.send").await,
        "fed_target_unavailable",
        true,
    );
    dispatch.set_scripted_outcome(crate::forwarder::DispatchOutcome::Response(
        b"true outcome".to_vec(),
    ));
    assert_eq!(phone.call(&id, "messages.send").await.body, b"true outcome");
    for id in [&id, &share_id(2)] {
        phone
            .send(
                &share_call_header(id, "messages").unwrap(),
                br#"{"params":{}}"#,
            )
            .await;
        error(&phone.next().await, ERR_BAD_CALL, false);
    }
    assert_eq!(dispatch.dispatched_calls(), 2);
    let identities = dispatch.dispatched_identities();
    assert_eq!(
        identities[0], identities[1],
        "share attempts use the ordinary peer's stamped harness"
    );
    assert_eq!(identities[0].harness, format!("fed-unknown:{}", h.peer_fp));
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let rows=conn.prepare("SELECT incarnation,seq,decision FROM fed_audit WHERE decision IN ('allowed','settled') ORDER BY row_id").unwrap()
        .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?,r.get::<_,String>(2)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(
        rows,
        vec![
            (id.clone(), 1, "allowed".into()),
            (id.clone(), 1, "settled".into()),
            (id.clone(), 2, "allowed".into()),
            (id, 2, "settled".into())
        ]
    );
    let refused: usize = conn
        .query_row(
            "SELECT count(*) FROM fed_audit WHERE decision='refused'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        refused, 2,
        "bad management bodies are audited as refusals without claiming never_ran"
    );
    drop(session);
    h.cleanup();
}

#[tokio::test(start_paused = true)]
async fn share_failed_boot_sweep_retries_after_sixty_seconds_before_advertising() {
    let mut h = Harness::new(&[]).await;
    let (context, session, _events, _) = context(&mut h);
    h.store.set_share_ready_for_test(false);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch("INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) VALUES ('phone','dummy',0,x'00','epoch','running',1,'dead',0); CREATE TRIGGER fail_boot_sweep BEFORE UPDATE ON share_calls BEGIN SELECT RAISE(ABORT,'sweep unavailable'); END;").unwrap();
    let initial = h.store.share_sweeps_completed_for_test();
    let task = tokio::spawn(share_serving::maintenance(Arc::clone(&context.shared)));
    async fn wait_sweeps(store: &FedStore, expected: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while store.share_sweeps_completed_for_test() < expected {
            assert!(
                std::time::Instant::now() < deadline,
                "boot sweep retry did not run"
            );
            tokio::task::yield_now().await;
        }
    }
    wait_sweeps(&h.store, initial + 1).await;
    assert!(!h.store.share_ready());
    conn.execute_batch("DROP TRIGGER fail_boot_sweep").unwrap();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        h.store.share_sweeps_completed_for_test(),
        initial + 1,
        "do not spin on a failed sweep"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_sweeps(&h.store, initial + 2).await;
    assert!(
        h.store.share_ready(),
        "successful retry enables later hello advertisement"
    );
    context.shared.shutdown.cancel();
    task.await.unwrap();
    drop(session);
    h.cleanup();
}
