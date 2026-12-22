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
