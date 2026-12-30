use super::{phone_rename_tests::terminal, *};
use crate::runtime::leave_teardown::LeaveSession;
use crate::store::{FaultPoint, LedgerAnswer};
use fed_core::frame::CallFrameKind;

const WAIT: Duration = Duration::from_secs(30);

fn effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INC_B.into(),
        seq,
    }
}

fn request(pairing_id: &str) -> Value {
    json!({"method": LEAVE, "params": {"pairing_id": pairing_id}})
}

async fn leave_request(f: &mut PageFixture) -> Value {
    let caller = f.peer.harness.peer_public;
    let page = f.read().await;
    assert_eq!(page["can"]["leave"], "yes");
    request(row(&page, caller).unwrap()["pairing_id"].as_str().unwrap())
}

async fn submit_leave(f: &mut PageFixture, request: &Value, deadline_ms: u64) -> EffectRef {
    f.seq += 1;
    let effect = effect(f.seq);
    f.peer
        .forwarder
        .on_call(
            &f.peer.session.peer,
            call(&f.peer, effect.clone(), request, deadline_ms),
        )
        .await;
    effect
}

fn call(peer: &ConsentPeer, effect: EffectRef, request: &Value, deadline_ms: u64) -> InboundCall {
    InboundCall {
        on_behalf_of: None,
        origin: None,
        peer_call_origin_v1: false,
        effect,
        module: "callosum".into(),
        surface: fed_core::frame::CallSurface::Management,
        mutating: Some(true),
        confirmed_watermark: None,
        peer_mgmt_v1: true,
        authority_snapshot: peer.harness.admission.authority_snapshot(),
        deadline_ms,
        framed: false,
        body: request.to_string().into_bytes(),
    }
}

pub(super) fn register_transport(peer: &ConsentPeer, handle: SessionHandle) -> LeaveSession {
    peer.session.shared.roster.leave_teardown.register(
        peer.harness.peer_public,
        peer.session.pairing_counter.unwrap(),
        handle,
    )
}

pub(super) fn pair_phone_again(peer: &ConsentPeer) -> u64 {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };

    let key = peer.harness.peer_public;
    let path = peer.harness.root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(&path, key, fed_core::time::now_ms() + 60_000, None)
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, key, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    db(peer)
        .execute(
            "UPDATE roster SET build_class = 'production' WHERE peer_pubkey_hex = ?1",
            [key.to_hex()],
        )
        .unwrap();
    let shared = &peer.session.shared;
    let counter =
        u64::try_from(shared.store.roster_ceremony_counter(key).unwrap().unwrap()).unwrap();
    assert_ne!(peer.session.pairing_counter, Some(counter));
    shared.roster.leave_teardown.newer_pairing(key, counter);
    counter
}

pub(super) async fn admit_replacement(peer: &mut ConsentPeer, counter: u64) -> SessionHandle {
    let (replacement, _) = peer.harness.reopen_session().await;
    let admission = &peer.harness.admission;
    let entry = peer.harness.store.roster_entry(peer.harness.peer_public);
    admission.publish_roster_entry(entry.unwrap().unwrap());
    let (generation, authority, fence) = admission
        .bind_session(replacement.clone(), &peer.harness.negotiated, false)
        .unwrap();
    assert!(admission.final_install(
        generation,
        &peer.harness.link_handle,
        &ExecutionBudget::new(8),
        8
    ));
    peer.session.admission_generation = generation;
    peer.session.authority_generation = authority;
    peer.session.session_fence = fence;
    peer.session.pairing_counter = Some(counter);
    peer.session.release_build = admission.session_release_build(generation);
    peer.session.release_build.store(true, Ordering::Release);
    peer.session.handle = replacement.clone();
    install_forwarder(peer, 4096);
    replacement
}

fn stored_state(harness: &Harness, effect: &EffectRef) -> Option<String> {
    use rusqlite::OptionalExtension;
    rusqlite::Connection::open(harness.root.join("store.db"))
        .unwrap()
        .query_row(
            "SELECT state FROM dedup_ledger WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
            rusqlite::params![
                harness.peer_fp,
                effect.incarnation,
                i64::try_from(effect.seq).unwrap()
            ],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

fn held_phase(
    peer: &ConsentPeer,
    point: FaultPoint,
) -> (oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered, wait) = oneshot::channel();
    let (release, stall) = std::sync::mpsc::channel();
    peer.harness
        .store
        .fault_hooks()
        .arm_callback(point, move || {
            let _ = entered.send(());
            stall.recv_timeout(WAIT).unwrap();
        });
    (wait, release)
}

async fn expect_wire_terminal(
    peer: &mut ConsentPeer,
    effect: &EffectRef,
    kind: CallFrameKind,
) -> Vec<u8> {
    let reply = peer.harness.next_peer_non_keepalive().await;
    assert!(
        matches!(reply.header, FedHeader::CallFrame {
        effect: ref got,
        kind: got_kind,
        binary: false,
        last: true,
        body_omitted: false,
    } if got == effect && got_kind == kind),
        "unexpected first frame: {:?}",
        reply.header
    );
    reply.body
}

#[tokio::test]
async fn phone_management_leave_commits_and_settles_before_the_wire_goodbye() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    phone_unpair_tests::save_device(&f.peer, key, "Phone\u{001b}");
    let valid = leave_request(&mut f).await;
    let other = request("another pairing");
    for (params, code) in [
        (json!({}), "fed_bad_request"),
        (json!({"pairing_id": 1}), "fed_bad_request"),
        (
            json!({"pairing_id": valid["params"]["pairing_id"], "approval": null}),
            "fed_bad_request",
        ),
        (other["params"].clone(), "pairing_changed"),
    ] {
        f.seq += 1;
        let reply = f
            .peer
            .call(f.seq, json!({"method": LEAVE, "params": params}))
            .await;
        assert_eq!(body(&reply)["code"], code);
        assert!(f.peer.harness.store.roster_entry(key).unwrap().is_some());
    }
    let seq = f.seq + 1;
    let journal = f
        .peer
        .harness
        .root
        .join(crate::store::ROSTER_RETIREMENTS_JOURNAL);
    let saved = journal.with_extension("held");
    std::fs::rename(&journal, &saved).unwrap();
    let reply = f.peer.call(seq, valid.clone()).await;
    assert_eq!(body(&reply)["code"], "not_available");
    assert!(!journal.exists());
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_some());
    assert!(!f.peer.session.shared.roster.leave_teardown.fenced(key));
    std::fs::rename(saved, journal).unwrap();
    let retirement = effect(seq + 1);

    let _transport = register_transport(&f.peer, f.peer.harness.handle.clone());
    let shared = Arc::clone(&f.peer.session.shared);
    let runtime = RendezvousRuntime::new(Arc::clone(&shared), page_router(&f.peer));
    shared
        .roster
        .publish(key, shared.store.roster_entry(key).unwrap().unwrap());
    let (settlement_wait, resume) = held_phase(&f.peer, FaultPoint::AfterTerminalBeforeSettle);
    let profile = shared.local_pairing.get().unwrap().profile_writes();
    let guard = profile.lock_owned().await;
    let ConsentPeer {
        harness,
        session,
        events,
        ..
    } = f.peer;
    let serving = harness.spawn_production_session(session, events);
    let mut origin = ApprovalPeerRecorder {
        harness,
        seq: 0,
        notices: VecDeque::new(),
    };
    let header = call_header(
        INC_B,
        retirement.seq,
        "callosum",
        Some(&CallSurface::Management),
        Some(true),
        None,
        30_000,
    );
    let packet = encode_frame(&header, valid.to_string().as_bytes()).unwrap();
    origin.send(&packet).await;
    timeout(WAIT, async {
        while stored_state(&origin.harness, &retirement).as_deref() != Some("admitted") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // A duplicate packet arrives while the admitted leave is waiting for the
    // profile lock. It must not be admitted as a second retirement.
    origin.send(&packet).await;
    let duplicate = receive(&mut origin.harness, |header| {
        matches!(header, FedHeader::CallFrame { effect, last: true, .. } if effect == &retirement)
    })
    .await;
    assert!(matches!(
        duplicate.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Error,
            ..
        }
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&duplicate.body).unwrap()["code"],
        "fed_seq_fenced"
    );
    assert!(shared.store.roster_entry(key).unwrap().is_some());
    drop(guard);
    timeout(WAIT, settlement_wait).await.unwrap().unwrap();

    assert!(shared.store.roster_entry(key).unwrap().is_none());
    assert!(runtime.push_targets_read().unwrap().targets.is_empty());
    assert_eq!(
        stored_state(&origin.harness, &retirement).as_deref(),
        Some("admitted")
    );
    runtime.refresh_roster_entry_from_store(key).await;
    assert!(shared.roster.entry(key).is_some());
    assert!(!origin.harness.handle.is_closed());

    resume.send(()).unwrap();
    // Include a goodbye in the receive predicate: it is a failure if it wins
    // the race, even if a terminal was also queued on the server.
    let frame = receive(&mut origin.harness, |header| {
        matches!(header,
        FedHeader::CallFrame { effect, .. } if effect == &retirement)
            || matches!(header, FedHeader::Bye { .. })
    })
    .await;
    assert!(matches!(
        frame.header,
        FedHeader::CallFrame {
            kind: CallFrameKind::Response,
            last: true,
            ..
        }
    ));
    assert_eq!(frame.body, b"{}");
    origin
        .harness
        .wait_for_peer_bye(RECIPIENT_TOMBSTONED_BYE, WAIT)
        .await;
    timeout(WAIT, serving).await.unwrap().unwrap();
    runtime.refresh_roster_entry_from_store(key).await;
    assert!(shared.roster.entry(key).is_none());

    let rows = crate::store::audit_cli_rows(&origin.harness.root.join("store.db")).unwrap();
    let mut admissions = rows
        .iter()
        .filter(|row| row.seq == retirement.seq && row.decision == "allowed");
    let allowed = admissions.next().unwrap();
    assert!(
        admissions.next().is_none(),
        "duplicate leave was dispatched"
    );
    assert_eq!(allowed.tool, LEAVE);
    assert_eq!(allowed.peer_fingerprint, key.fingerprint());
    assert_eq!(
        serde_json::from_str::<Value>(allowed.detail.as_deref().unwrap()).unwrap(),
        json!({"caller_name": "Phone", "targets": [key.fingerprint()]})
    );
    assert!(rows.iter().any(|row| row.seq == retirement.seq
        && row.decision == "settled"
        && row.outcome.as_deref() == Some("response")));
    assert_eq!(stored_state(&origin.harness, &retirement), None);
    origin.harness.cleanup();
}

#[tokio::test]
async fn phone_management_leave_settlement_failure_is_ambiguous_on_the_wire() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    let request = leave_request(&mut f).await;
    let _transport = register_transport(&f.peer, f.peer.harness.handle.clone());
    f.peer
        .harness
        .store
        .fault_hooks()
        .arm(FaultPoint::AfterLedgerRecordRowBeforeCounter);
    let effect = submit_leave(&mut f, &request, 30_000).await;
    let output = terminal(&mut f).await;
    assert_eq!(body(&output)["code"], "fed_dispatch_ambiguous");
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_none());
    assert_eq!(
        stored_state(&f.peer.harness, &effect).as_deref(),
        Some("admitted")
    );
    f.peer.session.send_forwarder_output(output).await;
    let wire = expect_wire_terminal(&mut f.peer, &effect, CallFrameKind::Error).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&wire).unwrap()["code"],
        "fed_dispatch_ambiguous"
    );
    f.peer
        .harness
        .wait_for_peer_bye(RECIPIENT_TOMBSTONED_BYE, WAIT)
        .await;
    f.peer.cleanup();
}

async fn wait_for_close(handle: &SessionHandle) {
    timeout(WAIT, async {
        while !handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn phone_management_leave_stalled_settlement_does_not_extend_transport_lifetime() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    let request = leave_request(&mut f).await;
    let _transport = register_transport(&f.peer, f.peer.harness.handle.clone());
    let (settlement_wait, resume) = held_phase(&f.peer, FaultPoint::AfterTerminalBeforeSettle);
    tokio::time::pause();
    let effect = submit_leave(&mut f, &request, 30_000).await;
    timeout(WAIT, settlement_wait).await.unwrap().unwrap();
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_none());
    assert_eq!(
        stored_state(&f.peer.harness, &effect).as_deref(),
        Some("admitted")
    );
    // The parked blocking worker prevents Tokio from auto-advancing. Move
    // past the deadline's timer tick, then give the driver turns without
    // sleeping on a paused timer or allowing more simulated time to pass.
    tokio::time::advance(fed_core::session::BYE_WRITE_TIMEOUT + Duration::from_millis(1)).await;
    let hang_guard = std::time::Instant::now() + WAIT;
    while !f.peer.harness.handle.is_closed() {
        assert!(
            std::time::Instant::now() < hang_guard,
            "transport stayed open at the goodbye bound"
        );
        tokio::task::yield_now().await;
    }
    assert!(f.peer.output.try_recv().is_err(), "reply before settlement");
    tokio::time::resume();
    resume.send(()).unwrap();
    let output = terminal(&mut f).await;
    assert_eq!(output.body, b"{}");
    assert_eq!(stored_state(&f.peer.harness, &effect), None);
    // The failed write is to the already closed transport, not a new session.
    f.peer.session.send_forwarder_output(output).await;
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_none());
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_leave_stalled_writer_does_not_keep_the_transport_open() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    let request = leave_request(&mut f).await;
    let transport = f.peer.harness.handle.clone();
    let _registration = register_transport(&f.peer, transport.clone());
    // The test transport has a 1 MiB duplex buffer. With no phone-side reads,
    // this frame cannot finish and the leave terminal behind it cannot drain.
    let mut blocked = transport
        .send_tracked(OutboundFrame {
            header_json: call_frame_header(INC_B, 99, "response", true, true, false),
            body: vec![0; 2 << 20],
        })
        .await
        .unwrap();
    tokio::time::pause();
    let effect = submit_leave(&mut f, &request, 30_000).await;
    let output = terminal(&mut f).await;
    assert_eq!(output.body, b"{}");
    assert_eq!(stored_state(&f.peer.harness, &effect), None);
    f.peer.session.send_forwarder_output(output).await;
    assert!(matches!(
        blocked.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_none());
    tokio::time::advance(fed_core::session::BYE_WRITE_TIMEOUT).await;
    wait_for_close(&transport).await;
    assert!(blocked.await.is_err());
    f.peer.cleanup();
}

#[derive(Clone, Copy)]
enum CallEnded {
    Deadline,
    Cancelled,
    SessionClosed,
}

impl CallEnded {
    async fn end(self, forwarder: &Forwarder<PeerDispatch>, effect: &EffectRef) -> &'static str {
        match self {
            Self::Deadline => {
                tokio::time::advance(Duration::from_secs(1)).await;
                "fed_deadline"
            }
            Self::Cancelled => {
                forwarder.on_cancel(effect);
                "fed_cancelled"
            }
            Self::SessionClosed => {
                forwarder.shutdown();
                "fed_session_closed"
            }
        }
    }
}

#[tokio::test]
async fn phone_management_leave_cannot_retire_before_promotion() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    let request = leave_request(&mut f).await;
    let store = Arc::clone(&f.peer.harness.store);
    for ended in [
        CallEnded::Deadline,
        CallEnded::Cancelled,
        CallEnded::SessionClosed,
    ] {
        install_forwarder(&mut f.peer, 4096);
        let forwarder = Arc::clone(&f.peer.forwarder);
        let (before_admission, resume) = held_phase(&f.peer, FaultPoint::BeforeLedgerAdmission);
        f.seq += 1;
        let effect = effect(f.seq);
        let inbound = call(&f.peer, effect.clone(), &request, 1_000);
        let peer = Arc::clone(&f.peer.session.peer);
        let call_task = tokio::spawn(async move { forwarder.on_call(&peer, inbound).await });
        timeout(WAIT, before_admission).await.unwrap().unwrap();
        // Let the real call timer expire while the blocking admission is
        // parked; a paused clock cannot auto-advance past that worker.
        let code = match ended {
            CallEnded::Deadline => "fed_deadline",
            _ => ended.end(&f.peer.forwarder, &effect).await,
        };
        assert_eq!(body(&terminal(&mut f).await)["code"], code);
        resume.send(()).unwrap();
        timeout(WAIT, call_task).await.unwrap().unwrap();
        assert!(store.roster_entry(key).unwrap().is_some());
        assert!(!f.peer.session.shared.roster.leave_teardown.fenced(key));
    }

    install_forwarder(&mut f.peer, 4096);
    let forwarder = Arc::clone(&f.peer.forwarder);
    let fsynced = effect(f.seq + 1);
    let cancelled = fsynced.clone();
    store
        .fault_hooks()
        .arm_callback(FaultPoint::AfterAdmittedFsyncBeforeDispatch, move || {
            forwarder.on_cancel(&cancelled);
        });
    assert_eq!(submit_leave(&mut f, &request, 30_000).await, fsynced);
    assert_eq!(body(&terminal(&mut f).await)["code"], "fed_cancelled");
    // The answer to the cancellation goes out before the ledger records that nothing ran.
    let recorded = timeout(WAIT, async {
        loop {
            let answer = store
                .ledger_lookup(&f.peer.harness.peer_fp, &fsynced)
                .unwrap();
            if !matches!(answer, LedgerAnswer::NotFound { .. }) {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(recorded, LedgerAnswer::NotDispatched);
    assert!(store.roster_entry(key).unwrap().is_some());
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_leave_survives_the_end_of_its_wire_call_after_promotion() {
    for ended in [
        CallEnded::Deadline,
        CallEnded::Cancelled,
        CallEnded::SessionClosed,
    ] {
        let mut f = PageFixture::new().await;
        install_forwarder_with_bound(&mut f.peer, 4096, Duration::from_secs(120));
        let request = leave_request(&mut f).await;
        let key = f.peer.harness.peer_public;
        let _transport = register_transport(&f.peer, f.peer.harness.handle.clone());
        let lock = f
            .peer
            .session
            .shared
            .local_pairing
            .get()
            .unwrap()
            .profile_writes();
        let guard = lock.lock_owned().await;
        let retirement = submit_leave(&mut f, &request, 1_000).await;
        assert_eq!(f.peer.forwarder.in_flight(), 1);
        assert_eq!(
            stored_state(&f.peer.harness, &retirement).as_deref(),
            Some("admitted")
        );
        // A replacement under the same pairing owns a different transport.
        let replacement = if matches!(ended, CallEnded::SessionClosed) {
            let (handle, _) = f.peer.harness.reopen_session().await;
            let registration = register_transport(&f.peer, handle.clone());
            Some((handle, registration))
        } else {
            None
        };
        tokio::time::pause();
        let code = ended.end(&f.peer.forwarder, &retirement).await;
        let output = terminal(&mut f).await;
        assert_eq!(body(&output)["code"], code);
        assert!(f.peer.harness.store.roster_entry(key).unwrap().is_some());
        if replacement.is_none() {
            f.peer.session.send_forwarder_output(output).await;
            let wire = expect_wire_terminal(&mut f.peer, &retirement, CallFrameKind::Error).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&wire).unwrap()["code"],
                code
            );
        }
        tokio::time::resume();
        drop(guard);
        f.peer
            .harness
            .wait_for_peer_bye(RECIPIENT_TOMBSTONED_BYE, WAIT)
            .await;
        if let Some((replacement, _)) = replacement {
            wait_for_close(&replacement).await;
        }
        assert!(f.peer.harness.store.roster_entry(key).unwrap().is_none());
        assert_eq!(stored_state(&f.peer.harness, &retirement), None);
        assert!(
            timeout(Duration::from_millis(50), f.peer.output.recv())
                .await
                .is_err(),
            "a second terminal was sent"
        );
        f.peer.cleanup();
    }
}

#[tokio::test]
async fn phone_management_leave_rechecks_transient_account_removal_after_profile_wait() {
    let mut f = PageFixture::new().await;
    let request = leave_request(&mut f).await;
    let key = f.peer.harness.peer_public;
    let lock = f
        .peer
        .session
        .shared
        .local_pairing
        .get()
        .unwrap()
        .profile_writes();
    let guard = lock.lock_owned().await;
    let effect = submit_leave(&mut f, &request, 30_000).await;
    assert_eq!(
        stored_state(&f.peer.harness, &effect).as_deref(),
        Some("admitted")
    );
    let journal = f
        .peer
        .harness
        .root
        .join(crate::store::ROSTER_RETIREMENTS_JOURNAL);
    let before = std::fs::read(&journal).unwrap();
    // Publish the transient refusal before its durable write. The guarded
    // check must see it even though the roster still shows a verified phone.
    page_router(&f.peer).publish_tombstone_locked(key, None, "account-removal");
    drop(guard);
    assert_eq!(body(&terminal(&mut f).await)["code"], "not_available");
    assert_eq!(std::fs::read(journal).unwrap(), before);
    assert!(f.peer.harness.store.roster_entry(key).unwrap().is_some());
    assert!(!f.peer.session.shared.roster.leave_teardown.fenced(key));
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_leave_repair_cannot_replay_or_retire_the_new_pairing() {
    let mut f = PageFixture::new().await;
    let key = f.peer.harness.peer_public;
    let (unsigned_target, _) = add_device(&f.peer, DeviceClass::Sim);
    let (signed_target, _) = add_device(&f.peer, DeviceClass::Sim);
    let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
    let public = signer.verifying_key().to_encoded_point(false);
    f.register_key(public.as_bytes());
    let old_page = f.read().await;
    let old_pairing = row(&old_page, key).unwrap()["pairing_id"].as_str().unwrap();
    let leave = request(old_pairing);
    let unsigned = phone_unpair_tests::request(&old_page, unsigned_target);
    let issued_at = old_page["served_at_ms"].as_i64().unwrap();
    let signed = phone_unpair_tests::signed(&old_page, signed_target, &signer, issued_at);

    // The retirement sequence is the high-water mark. Leave a gap below it
    // with calls that were composed but never reached this computer.
    f.seq = 20;
    let shared = Arc::clone(&f.peer.session.shared);
    let _old_transport = register_transport(&f.peer, f.peer.harness.handle.clone());
    let (settlement_wait, resume) = held_phase(&f.peer, FaultPoint::AfterTerminalBeforeSettle);
    let retirement = submit_leave(&mut f, &leave, 30_000).await;
    timeout(WAIT, settlement_wait).await.unwrap().unwrap();
    assert!(shared.store.roster_entry(key).unwrap().is_none());
    assert_eq!(
        stored_state(&f.peer.harness, &retirement).as_deref(),
        Some("admitted")
    );

    // A new pairing can be established while the first call is still settling.
    let counter = pair_phone_again(&f.peer);
    assert_eq!(
        shared
            .store
            .ledger_lookup(&f.peer.harness.peer_fp, &retirement)
            .unwrap(),
        LedgerAnswer::Expired
    );
    resume.send(()).unwrap();
    let old_output = terminal(&mut f).await;
    assert_eq!(old_output.body, b"{}");
    assert_eq!(stored_state(&f.peer.harness, &retirement), None);

    let replacement = admit_replacement(&mut f.peer, counter).await;
    let _new_transport = register_transport(&f.peer, replacement.clone());
    // Register the same public key for the new pairing; a rejected signature
    // must not be explained by a missing key or a changed target pairing.
    f.register_key(public.as_bytes());
    // Dropping the old reply after the replacement is established must not
    // close the replacement or turn its first call into a recorded success.
    drop(old_output);
    let duplicate = f.peer.call(retirement.seq, leave.clone()).await;
    assert_eq!(body(&duplicate)["code"], "fed_outcome_expired");
    let malformed = json!({"method": UNPAIR, "params": []});
    for (seq, pending) in [(2, unsigned.clone()), (3, malformed.clone())] {
        assert_eq!(stored_state(&f.peer.harness, &effect(seq)), None);
        let expired = f.peer.call(seq, pending).await;
        assert_eq!(
            (expired.kind, &body(&expired)["code"]),
            ("error", &json!("fed_outcome_expired"))
        );
        assert_eq!(stored_state(&f.peer.harness, &effect(seq)), None);
    }
    assert!(shared
        .store
        .roster_entry(unsigned_target)
        .unwrap()
        .is_some());

    let fresh = f.peer.call(retirement.seq + 1, leave).await;
    assert_eq!(body(&fresh)["code"], "pairing_changed");
    let response = f.peer.call(retirement.seq + 2, malformed).await;
    assert_eq!(body(&response)["code"], "fed_bad_request");

    let response = f.peer.call(retirement.seq + 3, signed).await;
    assert_eq!(body(&response)["code"], "approval_invalid");
    assert!(shared.store.roster_entry(signed_target).unwrap().is_some());

    f.seq = retirement.seq + 3;
    let new_page = f.read().await;
    assert_ne!(row(&new_page, key).unwrap()["pairing_id"], old_pairing);
    assert_eq!(
        row(&new_page, unsigned_target).unwrap()["pairing_id"],
        unsigned["params"]["pairing_id"]
    );
    assert_eq!(
        row(&new_page, signed_target).unwrap()["pairing_id"],
        row(&old_page, signed_target).unwrap()["pairing_id"]
    );
    let signed_control = phone_unpair_tests::signed(&new_page, signed_target, &signer, issued_at);
    let response = f.peer.call(f.seq + 1, signed_control).await;
    assert_eq!((response.kind, body(&response)), ("response", json!({})));
    assert!(shared.store.roster_entry(signed_target).unwrap().is_none());

    // The old unsigned payload binds only the target. An ID in a new
    // incarnation can reach the mutation even below the retirement sequence.
    let new_incarnation = EffectRef {
        incarnation: "7c1e5b0a-3f2d-4e8a-9b6c-1d2e3f4a5b6c".into(),
        seq: 2,
    };
    f.peer
        .forwarder
        .on_call(
            &f.peer.session.peer,
            call(&f.peer, new_incarnation.clone(), &unsigned, 30_000),
        )
        .await;
    let response = terminal(&mut f).await;
    assert_eq!(response.effect, new_incarnation);
    assert_eq!((response.kind, body(&response)), ("response", json!({})));
    assert!(shared
        .store
        .roster_entry(unsigned_target)
        .unwrap()
        .is_none());
    assert!(shared.store.roster_entry(key).unwrap().is_some());
    assert!(!replacement.is_closed());
    f.peer.cleanup();
}
