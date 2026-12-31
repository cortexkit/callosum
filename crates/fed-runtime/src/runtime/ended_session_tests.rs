// Calls refused at their last check because their session is over. The other
// half of these tests, the caller's recovery, is in `recovery.rs`.

use super::*;

/// The ways a session ends for a call that waits for its last check. Each one
/// is caused by the code that causes it in production.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEnding {
    /// The device connected again.
    Replaced,
    /// This computer closes the session, as when a registry no longer lists
    /// the device.
    Closing,
    DeviceSuspended,
    DeviceRemoved,
    /// This computer lost its own membership.
    OwnMembershipSuspended,
}

impl SessionEnding {
    pub(crate) const ALL: [Self; 5] = [
        Self::Replaced,
        Self::Closing,
        Self::DeviceSuspended,
        Self::DeviceRemoved,
        Self::OwnMembershipSuspended,
    ];
}

/// The serving side after it refused the call.
pub(crate) struct RefusedCall {
    pub(crate) store: Arc<FedStore>,
    pub(crate) peer_fp: String,
    pub(crate) refusal: Vec<u8>,
    /// Keeps the store's files.
    harness: Harness,
}

impl RefusedCall {
    pub(crate) fn cleanup(self) {
        self.harness.cleanup();
    }
}

/// End the session of the change `effect` while it waits for its last check,
/// and return what the caller hears. The session is closed by then.
pub(crate) async fn refuse_while_session_ends(
    ending: SessionEnding,
    effect: &EffectRef,
) -> RefusedCall {
    let mut harness = Harness::new_with_phone_hello(
        &[FEATURE_EFFECTS_V1],
        false,
        PhoneHello::Params(params(
            "peer",
            &effect.incarnation,
            &[FEATURE_EFFECTS_V1],
            60_000,
        )),
    )
    .await;
    let (session, events, _, link) = harness.peer_session(None, None);
    let peer = Arc::clone(&session.peer);
    let shared = Arc::clone(&session.shared);
    let admission = Arc::clone(&harness.admission);
    let dispatch = Arc::new(CountingPureDispatch {
        calls: AtomicUsize::new(0),
    });
    let ledger = LedgerAdmission::with_reachability(
        Arc::clone(&shared.store),
        peer.public_key,
        peer.max_ledger_rows_per_peer,
        peer.max_ledger_bytes_per_peer,
        Arc::new(LedgerReachability::new(
            Arc::clone(&shared.store),
            harness.peer_fp.clone(),
        )),
        Arc::clone(&link.effect_registry),
    );
    let forwarder = Arc::new(Forwarder::with_execution_budget_and_authority(
        Arc::clone(&dispatch),
        Arc::new(ledger),
        Arc::clone(&shared.store),
        harness.peer_fp.clone(),
        Arc::clone(&link.execution_budget),
        Duration::from_secs(60),
        true,
        u64::MAX,
        Some(Arc::clone(&admission)),
        shared.catalog_tx.subscribe(),
        mpsc::channel(1).0,
    ));
    let call = InboundCall {
        on_behalf_of: None,
        origin: None,
        peer_call_origin_v1: false,
        effect: effect.clone(),
        module: "remote".into(),
        surface: CallSurface::Tool,
        mutating: Some(true),
        confirmed_watermark: None,
        peer_mgmt_v1: false,
        authority_snapshot: admission.authority_snapshot(),
        deadline_ms: 60_000,
        framed: false,
        body: call_body("mutate"),
    };
    let (entered, waiting) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    *admission.before_final_start.lock().unwrap() = Some((entered, wait));
    let refused = {
        let (forwarder, peer) = (Arc::clone(&forwarder), Arc::clone(&peer));
        tokio::spawn(async move { forwarder.on_session_call(&peer, call).await })
    };
    timeout(Duration::from_secs(30), waiting)
        .await
        .expect("the call never reached its last check")
        .unwrap();

    let session_task = harness.spawn_production_session(session, events);
    let (control_tx, control_rx) = mpsc::channel(1);
    let runtime = snapshot_runtime_for_test(
        Arc::clone(&shared),
        &peer,
        Arc::clone(&admission),
        control_tx,
    );
    let (_accepted_tx, accepted_rx) = mpsc::channel(1);
    let (manager, active) = snapshot_manager_for_test(
        PeerRuntime {
            shared: Arc::clone(&shared),
            peer: Arc::clone(&peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&admission),
            mutating_lane: Arc::clone(&harness.lane),
            accepted_rx,
            control_rx,
        },
        harness.handle.clone(),
        harness.negotiated.clone(),
        session_task,
    );
    let ended = |active: &Option<ActivePeerSession>| {
        active
            .as_ref()
            .is_some_and(|active| active.task.is_finished())
    };
    let suspended = || RosterEntry::local(LocalTrust::Pending, 2);
    let mut successor = None;
    let closed = match ending {
        SessionEnding::Replaced => {
            let next = Harness::new(&[]).await;
            assert!(admission
                .bind_session(next.handle.clone(), &next.negotiated, false)
                .is_some());
            successor = Some(next);
            // Nobody has to act for a replaced session to end.
            tokio::spawn(async move {
                while !ended(&active) {
                    tokio::task::yield_now().await;
                }
                true
            })
        }
        SessionEnding::Closing => {
            only_listed_by_the_account(&runtime, peer.public_key);
            assert!(runtime.apply_registry_snapshot(&[], 1).await);
            let manager = tokio::spawn(apply_one_snapshot_control(manager, active));
            timeout(Duration::from_secs(30), async {
                while admission
                    .lock_state()
                    .session
                    .as_ref()
                    .is_some_and(|session| session.serving_admission_open)
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the session never stopped serving");
            manager
        }
        SessionEnding::DeviceSuspended => {
            assert!(
                runtime
                    .apply_roster_change(peer.public_key, suspended())
                    .await
            );
            tokio::spawn(apply_one_snapshot_control(manager, active))
        }
        SessionEnding::DeviceRemoved => {
            let record = LocalTombstoneRecord {
                x25519_pubkey_hex: peer.public_key.to_hex(),
                enrollment_id: "removed".into(),
                generation: fed_core::rdv::DecimalString::new("1").unwrap(),
                supersession_generation: None,
                issued_at_ms: fed_core::rdv::DecimalString::new("1").unwrap(),
            };
            assert!(runtime.apply_tombstone(&record).await);
            tokio::spawn(apply_one_snapshot_control(manager, active))
        }
        SessionEnding::OwnMembershipSuspended => {
            // The harness gives the admission a membership of its own, where
            // production shares one.
            assert!(admission
                .local_membership
                .latch_downgrade(suspended(), false)
                .is_some());
            runtime
                .apply_roster_change(shared.keypair.public(), suspended())
                .await;
            tokio::spawn(apply_one_snapshot_control(manager, active))
        }
    };
    release.send(()).unwrap();
    let frame = timeout(Duration::from_secs(30), refused)
        .await
        .unwrap()
        .unwrap()
        .expect("the call was admitted");
    assert_eq!(frame_error_code(&frame), "fed_session_closed", "{ending:?}");
    assert_eq!(dispatch.calls.load(AtomicOrdering::SeqCst), 0, "{ending:?}");
    let refusal = frame.body.clone();
    drop(frame);
    assert!(
        timeout(Duration::from_secs(30), closed)
            .await
            .unwrap_or_else(|_| panic!("{ending:?}: the session stayed open"))
            .unwrap(),
        "{ending:?}: the session stayed open"
    );

    forwarder.shutdown();
    if let Some(successor) = successor {
        successor.cleanup();
    }
    RefusedCall {
        store: Arc::clone(&harness.store),
        peer_fp: harness.peer_fp.clone(),
        refusal,
        harness,
    }
}

/// Answer to one question of `peer` about `effect`.
async fn status_of(peer: &mut ActivationPeer, effect: &EffectRef) -> (EffectStatusKind, bool) {
    let header = effect_status_header(&effect.incarnation, effect.seq);
    peer.noise
        .send_all(&mut peer.stream, &encode_frame(&header, &[]).unwrap())
        .await
        .unwrap();
    loop {
        let frame = peer.next_frame(Duration::from_secs(30)).await;
        if let FedHeader::EffectStatusResult {
            effect: answered,
            status,
            ledger_complete,
            ..
        } = frame.header
        {
            assert_eq!(answered, *effect);
            return (status, ledger_complete);
        }
    }
}

/// A device sends a change and connects again while the ledger still saves the
/// change. Then it asks what became of the change. If it hears that the change
/// never ran, it may send it again as a new one. So that must stay true,
/// whenever the save ends.
///
/// Usually the new session has to wait until the save is decided. Only a call
/// whose deadline passes meanwhile is given up, and then it must never run.
#[tokio::test]
async fn an_answer_about_a_change_that_is_being_saved_stays_true_on_the_next_session() {
    #[derive(Debug, PartialEq)]
    enum Next {
        /// The device stays on its session.
        No,
        /// The new session waits for the save.
        Waits,
        /// The call is given up first, so the new session doesn't wait.
        AfterTheDeadline,
    }
    // A save that stands still before its commit fails when it goes on.
    for (point, next, runs) in [
        (FaultPoint::BeforeLedgerAdmission, Next::No, true),
        (FaultPoint::BeforeLedgerAdmission, Next::Waits, true),
        (FaultPoint::BeforeLedgerCommit, Next::Waits, false),
        (
            FaultPoint::BeforeLedgerAdmission,
            Next::AfterTheDeadline,
            false,
        ),
    ] {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        let (mut session, events, dispatch, _) = harness.peer_session(None, None);
        dispatch.set_scripted_outcome(DispatchOutcome::Response {
            body: b"done".to_vec(),
            binary: false,
        });
        dispatch.enable_scripted_target_pins();
        let remote = sender_local_module("remote".into(), vec!["mutate".into()], vec![]);
        session.shared.catalog_tx.send_replace(Some(Ok(Arc::new(
            sender_local_catalog(7, vec![remote]).with_test_registrations(),
        ))));
        let (_accepted_tx, accepted_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = ConnectionManager::new(PeerRuntime {
            shared: Arc::clone(&session.shared),
            peer: Arc::clone(&session.peer),
            origin: PeerOrigin::StaticProfile,
            admission: Arc::clone(&harness.admission),
            mutating_lane: Arc::clone(&harness.lane),
            accepted_rx,
            control_rx,
        });
        session.link = Arc::clone(&manager.link);
        manager.link.session.install(harness.handle.clone());
        let task = harness.spawn_production_session(session, events);
        let initiator_pubkey = harness.origin_keypair.public();
        let candidate = |attempt: &str| SessionCandidate {
            connection_attempt_id_hex: Some(attempt.repeat(32)),
            initiator_pubkey,
        };
        let mut active = None;
        manager.install_active_session(
            &mut active,
            ActivePeerSession {
                hub_pairing: None,
                candidate: candidate("b"),
                handle: harness.handle.clone(),
                last_heard: just_heard(),
                task,
                notices: mpsc::channel(1).1,
                carrier: CarrierKind::Tcp,
                negotiated: harness.negotiated.clone(),
            },
        );

        // The session serves once it has sent its catalog.
        harness.next_peer_catalog_frame().await;

        let (held, holding) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        harness.store.fault_hooks().arm_callback(point, move || {
            held.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(60)).unwrap();
        });
        let effect = EffectRef {
            incarnation: INC_B.to_string(),
            seq: 1,
        };
        let deadline_ms = if next == Next::AfterTheDeadline {
            200
        } else {
            30_000
        };
        harness
            .send_mutating_call_with_deadline(&effect, deadline_ms)
            .await;
        timeout(Duration::from_secs(30), holding)
            .await
            .expect("the change is being saved")
            .unwrap();

        let answer = if runs {
            (EffectStatusKind::Recorded, true)
        } else {
            (EffectStatusKind::NotFound, true)
        };
        let mut successor = None;
        if next != Next::No {
            let (mut local, mut remote) = tokio::io::duplex(1 << 20);
            let pinned = [harness.origin_keypair.public()];
            let (local_noise, remote_noise) = tokio::join!(
                initiate(
                    &mut local,
                    Arc::new(harness.origin_keypair.clone()),
                    harness.peer_public
                ),
                respond(
                    &mut remote,
                    Arc::new(harness.phone_keypair.clone()),
                    &pinned
                ),
            );
            let (mut noise, mut peer_noise) = (local_noise.unwrap(), remote_noise.unwrap());
            let ours = params(
                "origin",
                harness.store.incarnation(),
                &[FEATURE_EFFECTS_V1],
                1_000,
            );
            let theirs = params("peer", INC_B, &[FEATURE_EFFECTS_V1], 60_000);
            let (negotiated, _) = tokio::join!(
                exchange_hello(&mut local, &mut noise, &ours),
                exchange_hello(&mut remote, &mut peer_noise, &theirs),
            );
            let prepared = PreparedSession {
                hub_pairing: None,
                limits: None,
                settled_hello_log: None,
                remote_pairing_generation: None,
                stream: Box::new(local),
                noise,
                negotiated: negotiated.unwrap(),
                ours,
                candidate: candidate("a"),
                source: CandidateSource::StaticProfile,
                carrier: CarrierKind::Tcp,
                own_record_hello: OwnRecordHello::default(),
            };
            let admitted = AtomicBool::new(false);
            let let_go = async {
                if next == Next::Waits {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    assert!(
                        !admitted.load(Ordering::SeqCst),
                        "{point:?}: a new session could answer before the save is decided"
                    );
                    release.send(()).unwrap();
                }
            };
            let mut dormant = None;
            timeout(Duration::from_secs(30), async {
                tokio::join!(
                    async {
                        manager
                            .admit_prepared(&mut active, &mut dormant, prepared)
                            .await;
                        admitted.store(true, Ordering::SeqCst);
                    },
                    let_go
                )
            })
            .await
            .expect("the new session replaces the old one");
            assert_eq!(
                active
                    .as_ref()
                    .expect("the new session is active")
                    .candidate
                    .connection_attempt_id_hex,
                candidate("a").connection_attempt_id_hex
            );
            let mut peer = ActivationPeer {
                stream: remote,
                noise: peer_noise,
                records: RecordReader::new(),
                assembler: FrameAssembler::new(1 << 24),
                pending: VecDeque::new(),
            };
            assert_eq!(status_of(&mut peer, &effect).await, answer, "{point:?}");
            successor = Some(peer);
        }

        // If the new session waited, the save has gone on already.
        let _ = release.send(());
        let registry = Arc::clone(&manager.link.effect_registry);
        timeout(Duration::from_secs(30), async {
            while !registry.ledgered_dispatching(&effect).is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the change comes to its end");
        assert_eq!(
            dispatch.dispatched_calls(),
            usize::from(runs),
            "{point:?} {next:?}"
        );
        if let Some(peer) = &mut successor {
            assert_eq!(
                status_of(peer, &effect).await,
                answer,
                "the first answer stays true"
            );
        }
        if let Some(active) = active {
            active.handle.fence();
            let _ = active.task.await;
        }
        harness.cleanup();
    }
}
