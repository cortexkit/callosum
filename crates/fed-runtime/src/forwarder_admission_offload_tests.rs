// Store work in ledgered and pure admission, kept off the async workers.
//
// Pure admission reads the serving ledger on a blocking thread. The
// session-local ownership checks run after that read, so a ledgered owner
// published meanwhile still refuses the pure call. A ledgered admission is
// counted by the drain gauge from its transaction on, and it finishes before
// `on_session_call` returns. When settlement records an outcome, it commits that
// outcome with both audit rows.

use super::*;

/// Admission that runs `park` once, inside the first pure `admit`, before it
/// delegates. Everything else is delegated unchanged.
struct PureAdmitGate {
    inner: Arc<dyn EffectAdmission>,
    park: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl PureAdmitGate {
    fn new(inner: Arc<dyn EffectAdmission>, park: impl FnOnce() + Send + 'static) -> Self {
        Self {
            inner,
            park: StdMutex::new(Some(Box::new(park))),
        }
    }
}

impl EffectAdmission for PureAdmitGate {
    fn effect_registry(&self) -> Arc<EffectRegistry> {
        self.inner.effect_registry()
    }

    fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
        let park = self
            .park
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(park) = park {
            park();
        }
        self.inner.admit(peer_fp, call)
    }

    fn admit_ledgered(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        reservation_bytes: u64,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<TypedAdmissionResult, String> {
        self.inner
            .admit_ledgered(peer_fp, call, reservation_bytes, try_acquire)
    }

    fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) -> bool {
        self.inner.abandon_admitted(peer_fp, effect)
    }

    fn settle(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
    ) -> Result<(), String> {
        self.inner.settle(peer_fp, call, outcome_kind, body, binary)
    }

    fn settle_audited(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
        audit: &[AuditEvent],
    ) -> Result<bool, String> {
        self.inner
            .settle_audited(peer_fp, call, outcome_kind, body, binary, audit)
    }
}

fn plain_ledger_admission(store: &Arc<FedStore>) -> Arc<dyn EffectAdmission> {
    Arc::new(LedgerAdmission::new(
        Arc::clone(store),
        64,
        u64::MAX,
        EffectRegistry::new(),
    ))
}

#[tokio::test(start_paused = true)]
async fn slow_peer_dispatch_includes_claimless_admission_before_fast_dispatch() {
    let mark = crate::rdv_control::install_test_logger();
    let profile = Arc::new(test_peer());
    let (store, dir) = temp_store("slow-peer-admission");
    let (parked_tx, parked) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let admission = Arc::new(PureAdmitGate::new(
        plain_ledger_admission(&store),
        move || {
            parked_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        },
    ));
    let inner = crate::subc::ConsumerDispatchShared::disconnected();
    inner.enable_scripted_target_pins();
    inner.set_scripted_outcome(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    });
    let peer = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public();
    let dispatch = Arc::new(
        crate::subc::PeerDispatch::new(
            Arc::clone(&inner),
            subc_protocol::BindIdentity::new("fed-phone:peer", "test"),
        )
        .with_federated_peer(peer),
    );
    let (tx, mut rx) = mpsc::channel(8);
    let forwarder = Arc::new(Forwarder::new(
        dispatch,
        admission,
        Arc::clone(&store),
        "fp".into(),
        4,
        Duration::from_secs(30),
        true,
        4096,
        tx,
    ));
    let call_task = tokio::spawn({
        let forwarder = Arc::clone(&forwarder);
        let profile = Arc::clone(&profile);
        async move {
            forwarder
                .on_call(&profile.peers[0], pure_call(1, true))
                .await;
        }
    });
    parked.await.unwrap();
    assert_eq!(inner.dispatched_calls(), 0);
    tokio::time::advance(Duration::from_millis(1300)).await;
    release.send(()).unwrap();
    call_task.await.unwrap();
    assert_eq!(
        recv_frame(&mut rx, "slow admission terminal").await.kind,
        "response"
    );
    let peer_marker = format!("peer_id={}", peer.fingerprint());
    let lines = crate::rdv_control::test_records_since(mark)
        .into_iter()
        .filter(|record| {
            record.target == "subc"
                && record.message.starts_with("slow request from a peer ")
                && record.message.contains(&peer_marker)
        })
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].level, tracing::Level::INFO);
    assert!(lines[0].message.starts_with(
        "slow request from a peer activity=dispatch module_name=stub operation=stub_echo surface="
    ));
    assert!(
        lines[0].message.contains("total_ms=1300 "),
        "{}",
        lines[0].message
    );
    assert!(
        lines[0].message.contains("admission_ms=1300 "),
        "{}",
        lines[0].message
    );
    assert!(
        lines[0].message.contains("call_ms=0"),
        "the scripted dispatch itself was fast"
    );
    let mark = crate::rdv_control::install_test_logger();
    forwarder
        .on_call(&profile.peers[0], pure_call(2, true))
        .await;
    assert_eq!(
        recv_frame(&mut rx, "fast admission terminal").await.kind,
        "response"
    );
    assert!(!crate::rdv_control::test_records_since(mark)
        .iter()
        .any(|record| record.target == "callosum" && record.message.contains(&peer_marker)));
    drop(forwarder);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// One worker thread, so an admission that blocks it stops every other task.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn pure_admission_store_wait_keeps_the_async_worker_running() {
    let profile = Arc::new(test_peer());
    let (store, dir) = temp_store("pure-admission-off-worker");
    let (park, progress) = crate::runtime::async_progress_probe::probe();
    let admission = Arc::new(PureAdmitGate::new(plain_ledger_admission(&store), park));
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    }));
    let (forwarder, mut rx) =
        pure_forwarder_with_admission(dispatch, admission, Arc::clone(&store), true);
    // The call runs as a task, as a session's frame loop does, so an inline
    // admission would occupy the runtime's only worker.
    let call_task = tokio::spawn(async move {
        forwarder
            .on_call(&profile.peers[0], pure_call(1, true))
            .await;
    });
    let progressed = progress.await.expect("progress probe result");
    call_task.await.expect("pure call task");
    assert!(
        progressed,
        "pure admission blocked the async worker until its store wait ended"
    );
    assert_eq!(
        recv_frame(&mut rx, "the pure call's terminal").await.kind,
        "response"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pure_admission_rechecks_a_ledgered_owner_published_during_its_await() {
    let profile = Arc::new(test_peer());
    let (store, dir) = temp_store("pure-recheck-after-await");
    let (ledger_gate, ledger_parked, release_ledger) =
        ParkBeforeLedgerAdmission::new(plain_ledger_admission(&store));
    let (pure_parked_tx, pure_parked) = std::sync::mpsc::channel();
    let (release_pure, release_pure_rx) = std::sync::mpsc::channel::<()>();
    let admission = Arc::new(PureAdmitGate::new(Arc::new(ledger_gate), move || {
        pure_parked_tx
            .send(())
            .expect("test must observe the parked pure admission");
        release_pure_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("test must release the parked pure admission");
    }));
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: b"ledgered".to_vec(),
        binary: false,
    }));
    let (tx, mut rx) = mpsc::channel(8);
    let forwarder = Arc::new(Forwarder::new(
        Arc::clone(&dispatch),
        admission,
        Arc::clone(&store),
        "fp".to_string(),
        4,
        Duration::from_secs(30),
        true,
        4096,
        tx,
    ));

    let pure = {
        let forwarder = Arc::clone(&forwarder);
        let profile = Arc::clone(&profile);
        tokio::spawn(async move {
            forwarder
                .on_call(&profile.peers[0], pure_call(1, true))
                .await;
        })
    };
    wait_for_test_signal(pure_parked, "the pure admission must park off the worker").await;

    // While the pure call is classified, a ledgered call for the same effect
    // publishes its pending admission and parks before its transaction.
    let ledgered = {
        let forwarder = Arc::clone(&forwarder);
        let profile = Arc::clone(&profile);
        let mut call = effects_call(1, "stub", "stub_echo", true);
        call.deadline_ms = 600_000;
        tokio::spawn(async move {
            forwarder.on_call(&profile.peers[0], call).await;
        })
    };
    wait_for_test_signal(
        ledger_parked,
        "the ledgered admission must park after publishing its pending owner",
    )
    .await;

    release_pure
        .send(())
        .expect("the pure admission must still be parked");
    assert_eq!(
        error_code(&recv_frame(&mut rx, "the pure collision refusal").await),
        "fed_duplicate_effect"
    );
    pure.await.expect("pure call task");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

    release_ledger
        .send(())
        .expect("the ledgered admission must still be parked");
    ledgered.await.expect("ledgered call task");
    let terminal = recv_frame(&mut rx, "the ledgered call's recorded terminal").await;
    assert_eq!(terminal.kind, "response");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_gauge_counts_an_admission_as_soon_as_its_row_commits() {
    let profile = Arc::new(test_peer());
    let (store, dir) = temp_store("gauge-at-commit");
    let (admission, handles) =
        SteppedLedgerAdmission::new(Arc::clone(&store), AdmissionPark::AfterCommit);
    let SteppedLedgerAdmissionHandles {
        parked, release, ..
    } = handles;
    let drain = ServingDrain::new();
    let (tx, mut rx) = mpsc::channel(4);
    let forwarder = Arc::new(
        Forwarder::new(
            Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
                body: b"ok".to_vec(),
                binary: false,
            })),
            Arc::new(admission),
            Arc::clone(&store),
            "fp".to_string(),
            1,
            Duration::from_secs(30),
            true,
            4096,
            tx,
        )
        .with_serving_drain(Arc::clone(&drain)),
    );
    let mut call = effects_call(1, "stub", "stub_echo", true);
    call.deadline_ms = 600_000;
    let owner = {
        let forwarder = Arc::clone(&forwarder);
        let profile = Arc::clone(&profile);
        tokio::spawn(async move { forwarder.on_call(&profile.peers[0], call).await })
    };
    wait_for_test_signal(parked, "the admission must park after its commit").await;
    // The admitted row is durable, and the forwarder has not seen the result.
    assert_eq!(
        drain.ledgered_in_flight(),
        1,
        "a drain reading the gauge now must see the committed admitted row"
    );
    release
        .send(())
        .expect("the admission must still be parked");
    owner.await.expect("call owner task");
    assert_eq!(
        recv_frame(&mut rx, "the admitted call's terminal")
            .await
            .kind,
        "response"
    );
    wait_for_gauge(&drain, 0).await;
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn ledgered_admission_completes_before_on_session_call_returns() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(ControlledDispatch::new(DispatchOutcome::Response {
        body: b"truth".to_vec(),
        binary: false,
    }));
    let (store, dir) = temp_store("admission-before-return");
    let (fwd, mut rx) = ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        4,
        64,
        u64::MAX,
        Duration::from_secs(600),
    );
    let mut call = effects_call(1, "stub", "stub_echo", true);
    call.deadline_ms = 600_000;

    // The session's frame loop awaits this before it reads the next frame.
    assert!(fwd.on_session_call(peer, call).await.is_none());
    assert_eq!(
        store.ledger_lookup("fp", &effect(1)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false,
        },
        "the admitted row is durable once on_session_call returns"
    );
    assert_eq!(
        fwd.effect_registry.ledgered_dispatching(&effect(1)),
        vec![true],
        "the call is in flight, and no admission is left pending for a later CANCEL to find"
    );

    // So the CANCEL the loop reads next reaches the in-flight call: the peer
    // gets the advisory and the mutation still runs to its recorded outcome.
    fwd.on_cancel(&effect(1));
    assert_eq!(
        error_code(&recv_frame(&mut rx, "the cancel advisory").await),
        "fed_cancelled"
    );
    dispatch.wait_call_entered().await;
    dispatch.release_call();
    tokio::time::timeout(TEST_EVENT_DEADLINE, async {
        while !matches!(
            store.ledger_lookup("fp", &effect(1)).unwrap(),
            LedgerAnswer::Recorded { .. }
        ) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the cancelled mutation must still record its outcome");
    assert_eq!(dispatch.cancels.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn ledgered_call_commits_twice_with_its_audit_rows_beside_the_outcome() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: b"ok".to_vec(),
        binary: false,
    }));
    let (store, dir) = temp_store("ledgered-commit-count");
    let (fwd, mut rx) = ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        4,
        64,
        u64::MAX,
        Duration::from_secs(30),
    );
    let commits = store.count_writer_commits();
    fwd.on_call(peer, effects_call(1, "stub", "stub_echo", true))
        .await;
    assert_eq!(
        recv_frame(&mut rx, "the recorded terminal").await.kind,
        "response"
    );
    assert_eq!(
        commits.load(Ordering::SeqCst),
        2,
        "one commit admits the call; one records its outcome with both audit rows"
    );
    assert_eq!(
        audit_decisions(&dir, &effect(1)),
        vec!["allowed", "settled"]
    );
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        crate::store::AuditChainState::Intact
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn failed_settlement_still_audits_the_dispatch_as_allowed() {
    let profile = test_peer();
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response {
        body: b"unpersisted".to_vec(),
        binary: false,
    }));
    let (store, dir) = temp_store("failed-settlement-audit");
    let (mut fwd, mut rx) = ledger_forwarder(
        Arc::clone(&dispatch),
        Arc::clone(&store),
        1,
        64,
        u64::MAX,
        Duration::from_secs(30),
    );
    fwd.admission = Arc::new(FailingSettlementAdmission {
        inner: LedgerAdmission::new(Arc::clone(&store), 64, u64::MAX, EffectRegistry::new()),
        panic: false,
    });
    fwd.on_call(
        &profile.peers[0],
        effects_call(1, "stub", "stub_echo", true),
    )
    .await;
    assert_eq!(
        error_code(&recv_frame(&mut rx, "the ambiguous terminal").await),
        FED_DISPATCH_AMBIGUOUS
    );
    assert_eq!(audit_decisions(&dir, &effect(1)), vec!["allowed"]);
    std::fs::remove_dir_all(&dir).ok();
}
