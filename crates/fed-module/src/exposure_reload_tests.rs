use super::*;
use crate::{forwarder::DispatchOutcome, subscription::test_support::ScriptedRoutes};

fn watch_entry(op: &str) -> ExposeEntry {
    ExposeEntry::Operation {
        module: "quota".into(),
        operation: op.into(),
    }
}

fn base_exposure() -> Vec<ExposeEntry> {
    vec![
        exposure_entry("remote", "mutate"),
        exposure_entry("remote", "kept"),
        exposure_entry("gone", "read"),
        watch_entry("usage.watch"),
        watch_entry("removed.watch"),
    ]
}

struct ReloadSession {
    harness: Harness,
    runtime: Arc<RendezvousRuntime>,
    dispatch: Arc<ConsumerDispatchShared>,
    routes: Arc<ScriptedRoutes>,
    task: tokio::task::JoinHandle<CloseReason>,
    attempts: Arc<AtomicU64>,
}

impl ReloadSession {
    async fn start(org_grant: bool) -> Self {
        let mut harness = Harness::new(&[
            FEATURE_EFFECTS_V1,
            fed_core::session::FEATURE_EFFECTS_V2,
            FEATURE_MGMT_V1,
            fed_core::session::FEATURE_SUBSCRIBE_V1,
        ])
        .await;
        harness
            .store
            .ledger_meta_set(
                &harness.peer_fp,
                INC_B,
                &LedgerMeta {
                    high_water_seq: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        let catalog = CatalogClient::new(&harness.root.join("missing-connection.json"));
        let (mut session, events, dispatch, _) =
            harness.peer_session_with_catalog_and_exposure(None, None, &base_exposure(), catalog);
        if org_grant {
            assert!(harness
                .admission
                .set_org_grant_exposure(Some(base_exposure()), ExposureProvenance::OrgGrant));
            session.authority_generation =
                harness.admission.authority_snapshot().authority_generation;
        }
        dispatch.set_scripted_outcome(DispatchOutcome::Response { body: b"{}".to_vec(), binary: false });
        let mut watches = sender_local_module(
            "quota".into(),
            vec![],
            vec!["usage.watch".into(), "removed.watch".into()],
        );
        watches.management_concurrency = fed_core::catalog::WireConcurrency::StatelessParallel;
        for op in ["usage.watch", "removed.watch"] {
            watches.operation_delivery.insert(op.into(), "watch".into());
        }
        session
            .shared
            .catalog_tx
            .send_replace(Some(Ok(Arc::new(sender_local_catalog(
                7,
                vec![
                    sender_local_module(
                        "remote".into(),
                        vec!["mutate".into(), "kept".into(), "added".into()],
                        vec![],
                    ),
                    sender_local_module("gone".into(), vec!["read".into()], vec![]),
                    watches,
                ],
            )))));
        let routes = ScriptedRoutes::new();
        session.subscriptions = session_subscription_relay_with_routes(
            &session.shared,
            &session.peer,
            &session.negotiated,
            &session.handle,
            &session.link.admission,
            session.admission_generation,
            routes.clone(),
        );
        let (_, _, runtime) = build_runtimes_with_control(Arc::clone(&session.shared));
        runtime
            .peers
            .lock()
            .unwrap()
            .get_mut(&session.peer.public_key)
            .unwrap()
            .admission = Arc::clone(&harness.admission);
        let attempts = Arc::clone(&session.snapshot_send_attempts);
        let task = tokio::spawn(session.run(events));
        let _ = catalog_frame(harness.next_peer_catalog_frame().await);
        Self {
            harness,
            runtime,
            dispatch,
            routes,
            task,
            attempts,
        }
    }

    fn apply(&self, exposure: &[ExposeEntry]) {
        // Exercise named-profile parsing and live apply rather than changing
        // the admission state directly.
        let raw = serde_json::json!({
            "device_key_path": "/tmp/fed-test.key", "listen_addr": "127.0.0.1:7841",
            "expose_profiles": {"test": {"expose": exposure}},
            "peers": [{"name": "peer", "public_key_hex": self.harness.peer_public.to_hex(),
                "expose_profile": "test", "bind_identity": {"project_root": ".", "session": "peer-session"}}]
        });
        let profile =
            Profile::parse(&raw.to_string(), self.runtime.shared.keypair.public()).unwrap();
        assert_eq!(self.runtime.apply(&profile), Ok(()));
    }

    async fn open(&mut self, id: u64, op: &str) {
        let header = serde_json::to_vec(
            &serde_json::json!({"type":"subscribe", "id":id, "module":"quota", "op":op}),
        )
        .unwrap();
        send_peer_wire_frame(&mut self.harness, header, b"{}").await;
        assert_eq!(
            next_subscription_frame(&mut self.harness).await.header,
            FedHeader::Open { id }
        );
    }

    async fn send_call(&mut self, seq: u64, module: &str, op: &str, mutating: bool) {
        let header = call_header(
            INC_B,
            seq,
            module,
            Some(&CallSurface::Tool),
            Some(mutating),
            None,
            30_000,
        );
        send_peer_wire_frame(&mut self.harness, header, &call_body(op)).await;
    }

    async fn terminal(&mut self, seq: u64, error: Option<&str>) {
        loop {
            let frame = self.harness.next_peer_catalog_frame().await;
            if matches!(frame.header, FedHeader::Catalog { .. }) {
                continue;
            }
            assert!(
                matches!(frame.header, FedHeader::CallFrame { ref effect, ref kind, last: true, .. }
                if effect.seq == seq && *kind == if error.is_some() { fed_core::frame::CallFrameKind::Error } else { fed_core::frame::CallFrameKind::Response }),
                "expected call {seq} terminal {error:?}, got {:?}",
                frame.header
            );
            if let Some(code) = error {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&frame.body).unwrap()["code"],
                    code
                );
            }
            return;
        }
    }

    async fn call(&mut self, seq: u64, module: &str, op: &str, error: Option<&str>) {
        self.send_call(seq, module, op, false).await;
        self.terminal(seq, error).await;
    }

    async fn confirm(&mut self) {
        let header = serde_json::to_vec(
            &serde_json::json!({"type":"keepalive", "confirmed_effects":[
            {"incarnation":INC_B, "from":1, "to":1}]}),
        )
        .unwrap();
        send_peer_wire_frame(&mut self.harness, header, &[]).await;
    }

    fn assert_confirmed(&self) {
        let conn = rusqlite::Connection::open(self.harness.root.join("store.db")).unwrap();
        let count: u64 = conn.query_row("SELECT count(*) FROM ledger_confirmed_ranges WHERE peer_fp=?1 AND incarnation=?2 AND from_seq=1 AND to_seq=1",
            rusqlite::params![self.harness.peer_fp, INC_B], |row| row.get(0)).unwrap();
        assert_eq!(
            count, 1,
            "confirming keepalive must apply ranges on the existing session"
        );
    }

    fn assert_watch_alive(&self, index: usize) {
        assert!(
            !self.routes.watch(index).unsubscribed(),
            "unrelated subscription must survive exposure reload"
        );
        assert!(
            !self.task.is_finished(),
            "exposure reload must not close the session"
        );
    }

    async fn finish(self) {
        self.runtime.shared.shutdown.cancel();
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap();
        self.harness.cleanup();
    }
}

#[tokio::test]
async fn widening_wire_preserves_calls_confirmations_and_subscription() {
    let mut s = ReloadSession::start(false).await;
    s.open(1, "usage.watch").await;
    let before = s.harness.admission.authority_snapshot();
    assert_eq!(
        before.capability_generation, 0,
        "fresh admission starts with no live static edits"
    );
    let mut wide = base_exposure();
    wide.push(exposure_entry("remote", "added"));
    s.apply(&wide);
    let (_, catalog) = catalog_frame(s.harness.next_peer_catalog_frame().await);
    assert!(catalog["modules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|t| t["name"] == "added"))));
    s.call(10, "remote", "added", None).await;
    s.confirm().await;
    s.call(11, "remote", "added", None).await;
    s.assert_confirmed();
    s.assert_watch_alive(0);
    let after = s.harness.admission.authority_snapshot();
    assert_eq!(after.session_generation, before.session_generation);
    assert_eq!(after.authority_generation, before.authority_generation);
    assert!(after.capability_generation > before.capability_generation);
    s.finish().await;
}

#[tokio::test]
async fn narrowing_wire_refuses_removed_surfaces_without_closing_session() {
    let mut s = ReloadSession::start(false).await;
    s.open(1, "usage.watch").await;
    s.open(2, "removed.watch").await;
    s.apply(&[exposure_entry("remote", "kept"), watch_entry("usage.watch")]);
    assert_eq!(
        next_subscription_frame(&mut s.harness).await.header,
        end_frame(2, "not_exposed")
    );
    s.call(10, "remote", "mutate", Some("fed_not_exposed"))
        .await;
    s.call(11, "gone", "read", Some("fed_unknown_module")).await;
    s.call(12, "remote", "kept", None).await;
    assert_eq!(s.dispatch.dispatched_calls(), 1);
    s.assert_watch_alive(0);
    assert!(s.routes.watch(1).unsubscribed());
    s.finish().await;
}

async fn parked_mutation(widen_back: bool) {
    let mut s = ReloadSession::start(false).await;
    s.open(1, "usage.watch").await;
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *s.harness.admission.before_final_start.lock().unwrap() = Some((entered_tx, release_rx));
    s.send_call(10, "remote", "mutate", true).await;
    timeout(Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    let narrow: Vec<_> = base_exposure()
        .into_iter()
        .filter(|entry| entry != &exposure_entry("remote", "mutate"))
        .collect();
    s.apply(&narrow);
    if widen_back {
        s.apply(&base_exposure());
    }
    release_tx.send(()).unwrap();
    s.terminal(10, Some("fed_admission_fenced")).await;
    assert_eq!(
        s.dispatch.dispatched_calls(),
        0,
        "parked mutation must never reach local dispatch"
    );
    assert!(matches!(
        s.harness
            .store
            .ledger_lookup(
                &s.harness.peer_fp,
                &EffectRef {
                    incarnation: INC_B.into(),
                    seq: 10
                }
            )
            .unwrap(),
        LedgerAnswer::NotFound { .. }
    ));
    if widen_back {
        s.send_call(11, "remote", "mutate", true).await;
        s.terminal(11, None).await;
    } else {
        s.call(11, "remote", "kept", None).await;
    }
    s.assert_watch_alive(0);
    s.finish().await;
}

#[tokio::test]
async fn parked_mutation_narrowing_refuses_before_local_dispatch() {
    parked_mutation(false).await;
}

#[tokio::test]
async fn parked_mutation_narrow_then_widen_never_resurrects_snapshot() {
    parked_mutation(true).await;
}

#[tokio::test]
async fn permit_races_with_exposure_edits_preserve_calls_and_keepalives() {
    for keepalive in [false, true] {
        for widening in [false, true] {
            let mut s = ReloadSession::start(false).await;
            s.open(1, "usage.watch").await;
            let runtime = Arc::clone(&s.runtime);
            let mut candidate = runtime.shared.profile.clone();
            if widening {
                candidate.peers[0]
                    .expose
                    .push(exposure_entry("remote", "added"));
            } else {
                candidate.peers[0]
                    .expose
                    .retain(|entry| entry != &exposure_entry("remote", "mutate"));
            }
            let reached = Arc::new(AtomicBool::new(false));
            let hit = Arc::clone(&reached);
            *s.harness.admission.before_inbound_dispatch.lock().unwrap() =
                Some(Box::new(move || {
                    assert_eq!(runtime.apply(&candidate), Ok(()));
                    hit.store(true, Ordering::SeqCst);
                }));
            if keepalive {
                s.confirm().await;
            }
            s.call(10, "remote", "kept", None).await;
            assert!(
                reached.load(Ordering::SeqCst),
                "apply must interpose between permit and dispatch admission"
            );
            if keepalive {
                s.assert_confirmed();
            }
            s.assert_watch_alive(0);
            s.finish().await;
        }
    }
}

#[tokio::test]
async fn trust_changes_still_fence_live_calls_and_confirming_keepalives() {
    for change in ["suspend_restore", "tombstone", "local_membership"] {
        for keepalive in [false, true] {
            let mut s = ReloadSession::start(false).await;
            let admission = &s.harness.admission;
            let pinned = admission.authority_snapshot();
            match change {
                "suspend_restore" => {
                    assert!(admission
                        .publish_roster_downgrade(RosterEntry::local(LocalTrust::Pending, 1)));
                    assert!(
                        admission.publish_roster_entry(RosterEntry::local(LocalTrust::Verified, 2))
                    );
                    assert!(!admission.membership_refused(), "restore must clear the reversible gate, leaving only the pinned trust epoch");
                }
                "tombstone" => admission.publish_tombstone(),
                _ => {
                    let before = admission.local_membership.gate().generation;
                    admission
                        .local_membership
                        .publish_entry(RosterEntry::local(LocalTrust::Verified, 9))
                        .unwrap();
                    assert!(admission.local_membership.gate().generation > before);
                }
            }
            assert!(
                admission
                    .inbound_permit_with_local_generation(
                        pinned.session_generation,
                        pinned.authority_generation,
                        pinned.local_membership_generation
                    )
                    .is_none(),
                "the original transport permit must stay fenced after a trust change"
            );
            if keepalive {
                s.confirm().await;
            } else {
                s.send_call(10, "remote", "kept", false).await;
            }
            if !keepalive && change != "tombstone" {
                loop {
                    let frame = s.harness.next_peer_catalog_frame().await;
                    if matches!(frame.header, FedHeader::Catalog { .. }) {
                        continue;
                    }
                    assert!(
                        matches!(frame.header, FedHeader::Bye { ref code, .. } if code == "fed_admission_fenced"),
                        "{change}: expected trust fence, got {:?}",
                        frame.header
                    );
                    break;
                }
            }
            let reason = timeout(Duration::from_secs(5), s.task)
                .await
                .expect("trust change must close the session")
                .unwrap();
            // A tombstone fences the session without a bye reaching the peer,
            // which the session reports as a local close.
            assert!(
                matches!(
                    reason,
                    CloseReason::LocalBye { .. } | CloseReason::PeerBye { .. }
                ) || matches!(
                    reason,
                    CloseReason::LocalClose { ref code } if code == "fed_admission_fenced"
                ),
                "{change}, keepalive={keepalive}: {reason:?}"
            );
            assert_eq!(s.dispatch.dispatched_calls(), 0);
            s.runtime.shared.shutdown.cancel();
            s.harness.cleanup();
        }
    }
}

#[tokio::test]
async fn org_grant_static_edits_leave_catalog_exposure_and_session_unchanged() {
    let mut s = ReloadSession::start(true).await;
    s.open(1, "usage.watch").await;
    let before = s.harness.admission.authority_snapshot();
    let attempts = s.attempts.load(Ordering::Relaxed);
    let mut wide = base_exposure();
    wide.push(exposure_entry("remote", "added"));
    for exposure in [wide, vec![watch_entry("usage.watch")]] {
        s.apply(&exposure);
        s.call(
            10 + s.dispatch.dispatched_calls() as u64,
            "remote",
            "kept",
            None,
        )
        .await;
        s.call(20, "remote", "added", Some("fed_not_exposed")).await;
        let after = s.harness.admission.authority_snapshot();
        assert_eq!(after.org_grant_exposure, before.org_grant_exposure);
        assert_eq!(after.authority_generation, before.authority_generation);
        assert_eq!(after.capability_generation, before.capability_generation);
        assert_eq!(after.session_generation, before.session_generation);
        assert!(
            timeout(
                Duration::from_millis(100),
                s.harness.next_peer_catalog_frame()
            )
            .await
            .is_err(),
            "static fallback edit must not publish a new effective catalog"
        );
        assert_eq!(s.attempts.load(Ordering::Relaxed), attempts);
        s.assert_watch_alive(0);
    }
    s.confirm().await;
    s.call(30, "remote", "kept", None).await;
    s.assert_confirmed();
    s.finish().await;
}
