// The per-session App Attest assertion (fed-wire §3.6.1) in the runtime: the
// real captured sample verifies, advances the stored counter and marks only
// its own session; replays, ineligible devices and a lost counter update leave
// the session unmarked; `callosum.devices_read` shows the mark.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::app_attest::{pairing_client_data_hash, verify_attestation, AttestedKey, RootCa};

/// The real production capture and the fixed handshake hash its proofs were
/// made over (`test-vectors/app-attest-v1/README.md`).
struct Sample {
    handshake_hash: [u8; 32],
    key: AttestedKey,
    assertions: Vec<Vec<u8>>,
}

fn sample() -> Sample {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/app-attest-v1/sample-323.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("sample vector is readable")).unwrap();
    let decode =
        |value: &serde_json::Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
    let handshake_hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(b"ck-attest-vector-h-v1").into()
    };
    // The attested key comes from the sample's own attestation, as pairing
    // would have recorded it.
    let key = verify_attestation(
        &decode(&doc["attestation"]),
        &decode(&doc["key_id"]).try_into().unwrap(),
        &pairing_client_data_hash(&handshake_hash),
        doc["app_id"].as_str().unwrap(),
        &RootCa::apple().unwrap(),
    )
    .expect("the sample attestation verifies");
    assert_eq!(doc["app_id"], crate::qr_pairing::ALFONSO_APP_ID);
    Sample {
        handshake_hash,
        key,
        assertions: doc["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(decode)
            .collect(),
    }
}

fn roster_entry(version: u64, class: Option<DeviceClass>) -> RosterEntry {
    let mut entry = RosterEntry::local(LocalTrust::Verified, version);
    entry.device_class = class;
    entry
}

/// Publish the peer's class to the runtime and give it a durable roster row
/// holding `key` (or no key) with counter 0.
fn enroll(harness: &Harness, class: Option<DeviceClass>, key: Option<&AttestedKey>) {
    let entry = roster_entry(2, class);
    assert!(harness.admission.publish_roster_entry(entry.clone()));
    harness
        .store
        .roster_upsert(harness.peer_public, entry)
        .unwrap();
    assert!(harness
        .store
        .roster_set_attestation(harness.peer_public, key)
        .unwrap());
}

/// A fresh session for the harness's peer, as a later reconnect would build.
fn new_session(
    harness: &mut Harness,
    handshake_hash: [u8; 32],
) -> (
    PeerSession,
    Arc<Forwarder<PeerDispatch>>,
    Arc<LedgerRetention>,
    mpsc::Receiver<OutboundCallFrame>,
) {
    if harness.events.is_none() {
        harness.events = Some(mpsc::channel(1).1);
    }
    let (mut session, forwarder, retention, outputs) = serving_path(harness);
    session.handshake_hash = handshake_hash;
    (session, forwarder, retention, outputs)
}

async fn deliver_assertion(
    session: &PeerSession,
    forwarder: &Arc<Forwarder<PeerDispatch>>,
    retention: &Arc<LedgerRetention>,
    outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    assertion: &[u8],
) {
    let mut state = PeerSessionState::Active;
    assert!(session
        .handle_session_event(
            Some(SessionEvent::SessionAssertion {
                assertion: assertion.to_vec()
            }),
            forwarder,
            retention,
            outputs,
            &mut state,
            None,
        )
        .await
        .is_none());
    assert_eq!(
        state,
        PeerSessionState::Active,
        "the store answered the assertion check, so the session stays open"
    );
}

fn stored_counter(harness: &Harness) -> Option<u32> {
    harness
        .store
        .roster_attestation(harness.peer_public)
        .unwrap()
        .unwrap()
        .counter
}

#[tokio::test]
async fn a_phone_retries_its_session_when_the_proof_record_could_not_be_read() {
    let sample = sample();
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), Some(&sample.key));
    let (session, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    let db = rusqlite::Connection::open(harness.store.data_dir().join("store.db")).unwrap();
    db.execute_batch("PRAGMA ignore_check_constraints = ON;")
        .unwrap();
    db.execute(
        "UPDATE roster SET attest_counter = 'unreadable' WHERE peer_pubkey_hex = ?1",
        [harness.peer_public.to_hex()],
    )
    .unwrap();
    assert!(harness
        .store
        .session_proof_row(harness.peer_public)
        .is_err());
    for event in [
        SessionEvent::SessionAssertion {
            assertion: sample.assertions[0].to_vec(),
        },
        SessionEvent::AndroidSessionSignature {
            signature: Vec::new(),
        },
    ] {
        let ended = session
            .handle_session_event(
                Some(event),
                &forwarder,
                &retention,
                &mut outputs,
                &mut PeerSessionState::Active,
                None,
            )
            .await;
        assert!(
            matches!(ended, Some(CloseReason::LocalBye { code }) if code == FED_REKEY_NEEDED_BYE)
        );
        assert!(!session.release_build.load(Ordering::Acquire));
    }
    drop(db);
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn real_sample_assertion_marks_its_session_and_a_replay_on_a_later_session_does_not() {
    let sample = sample();
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), Some(&sample.key));

    let (session, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    assert!(
        !session.release_build.load(Ordering::Acquire),
        "a session starts unverified"
    );
    deliver_assertion(
        &session,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(session.release_build.load(Ordering::Acquire));
    assert_eq!(stored_counter(&harness), Some(1));
    forwarder.shutdown();
    drop(session);

    // A later session replaying the same assertion (counter 1, now stored).
    let (later, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    assert!(
        !later.release_build.load(Ordering::Acquire),
        "a new session starts unverified"
    );
    deliver_assertion(
        &later,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(
        !later.release_build.load(Ordering::Acquire),
        "a replayed assertion is refused"
    );
    assert_eq!(stored_counter(&harness), Some(1));
    forwarder.shutdown();
    drop(later);
    harness.cleanup();
}

#[tokio::test]
async fn assertion_bound_to_another_handshake_does_not_mark_the_session() {
    let sample = sample();
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), Some(&sample.key));
    let (session, forwarder, retention, mut outputs) = new_session(&mut harness, [9; 32]);
    deliver_assertion(
        &session,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(!session.release_build.load(Ordering::Acquire));
    assert_eq!(stored_counter(&harness), Some(0));
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn ineligible_devices_ignore_the_assertion() {
    let sample = sample();
    for class in [
        Some(DeviceClass::Sim),
        Some(DeviceClass::App),
        Some(DeviceClass::Computer),
        None,
    ] {
        let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
        enroll(&harness, class, Some(&sample.key));
        let (session, forwarder, retention, mut outputs) =
            new_session(&mut harness, sample.handshake_hash);
        deliver_assertion(
            &session,
            &forwarder,
            &retention,
            &mut outputs,
            &sample.assertions[0],
        )
        .await;
        assert!(!session.release_build.load(Ordering::Acquire), "{class:?}");
        assert_eq!(
            stored_counter(&harness),
            Some(0),
            "{class:?} must not be checked at all"
        );
        forwarder.shutdown();
        drop(session);
        harness.cleanup();
    }

    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), None);
    let (session, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    deliver_assertion(
        &session,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(
        !session.release_build.load(Ordering::Acquire),
        "a phone without a stored key"
    );
    assert_eq!(
        harness
            .store
            .roster_attestation(harness.peer_public)
            .unwrap()
            .unwrap()
            .public_key,
        None
    );
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn key_replaced_between_verification_and_counter_update_leaves_the_session_unmarked() {
    let sample = sample();
    let mut harness = Harness::new(&[FEATURE_EFFECTS_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), Some(&sample.key));
    let (session, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    let replacement = AttestedKey {
        public_key: [4; 65],
        ..sample.key.clone()
    };
    let store = Arc::clone(&harness.store);
    let peer = harness.peer_public;
    let replaced = replacement.clone();
    *session.before_attest_counter_cas.lock().unwrap() = Some(Box::new(move || {
        // A re-enrollment lands after the signature check passed.
        assert!(store.roster_set_attestation(peer, Some(&replaced)).unwrap());
    }));
    deliver_assertion(
        &session,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(
        session.before_attest_counter_cas.lock().unwrap().is_none(),
        "the replacement ran between verification and the counter update"
    );
    assert!(!session.release_build.load(Ordering::Acquire));
    let stored = harness.store.roster_attestation(peer).unwrap().unwrap();
    assert_eq!(stored.public_key, Some(replacement.public_key));
    assert_eq!(stored.counter, Some(0));
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}

#[tokio::test]
async fn devices_read_shows_release_build_only_for_the_verified_current_session() {
    let sample = sample();
    let (root, store, mut manager, prepared, mut wire, _health) =
        first_clean_activation_fixture().await;
    let shared = Arc::clone(&manager.runtime.shared);
    let (_, _, inventory) = build_runtimes_with_control(Arc::clone(&shared));
    let key = manager.peer().public_key;
    let entry = roster_entry(2, Some(DeviceClass::Phone));
    shared.roster.publish(key, entry.clone());
    manager.link.admission.publish_roster_entry(entry.clone());
    store.roster_upsert(key, entry).unwrap();
    assert!(store
        .roster_set_attestation(key, Some(&sample.key))
        .unwrap());
    let release_build = || inventory.devices_read().unwrap()["devices"][0]["release_build"].clone();
    assert_eq!(release_build(), serde_json::json!(false));

    manager.test_handshake_hash = Some(sample.handshake_hash);
    let active = manager
        .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
        .await
        .unwrap();
    assert_eq!(
        release_build(),
        serde_json::json!(false),
        "unverified until the assertion"
    );
    let header = serde_json::to_vec(&serde_json::json!({
        "type": "session_assertion",
        "assertion": URL_SAFE_NO_PAD.encode(&sample.assertions[0]),
    }))
    .unwrap();
    let frame = fed_core::frame::encode_frame(&header, &[]).unwrap();
    wire.noise
        .send_chunk(&mut wire.stream, &frame)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while release_build() != serde_json::json!(true) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the verified session must show as a release build");
    assert_eq!(
        store.roster_attestation(key).unwrap().unwrap().counter,
        Some(1)
    );

    shared
        .roster
        .publish(key, roster_entry(3, Some(DeviceClass::App)));
    assert_eq!(
        release_build(),
        serde_json::json!(false),
        "an app never carries a release mark"
    );
    shared
        .roster
        .publish(key, roster_entry(4, Some(DeviceClass::Phone)));
    assert_eq!(release_build(), serde_json::json!(true));

    // The mark belongs to that session and ends with it.
    active.task.abort();
    let _ = active.task.await;
    assert_eq!(release_build(), serde_json::json!(false));
    shared.shutdown.cancel();
    drop(inventory);
    drop(manager);
    drop(shared);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

/// The phone's recorded key is an App Attest key, so an Android signature earns
/// nothing. The session goes on without the mark, and that was its only chance:
/// a valid App Attest proof after it isn't the first frame any more.
#[tokio::test]
async fn an_android_session_proof_earns_nothing_for_an_app_attest_key() {
    let sample = sample();
    let (root, store, mut manager, prepared, mut wire, _health) =
        first_clean_activation_fixture().await;
    let shared = Arc::clone(&manager.runtime.shared);
    let (_, _, inventory) = build_runtimes_with_control(Arc::clone(&shared));
    let key = manager.peer().public_key;
    let entry = roster_entry(2, Some(DeviceClass::Phone));
    shared.roster.publish(key, entry.clone());
    manager.link.admission.publish_roster_entry(entry.clone());
    store.roster_upsert(key, entry).unwrap();
    assert!(store
        .roster_set_attestation(key, Some(&sample.key))
        .unwrap());
    manager.test_handshake_hash = Some(sample.handshake_hash);
    let active = manager
        .activate_prepared_with_recovery(prepared, ActivationRecovery::Background, None)
        .await
        .unwrap();

    let android = fed_core::pairing::SessionProof::AndroidKey {
        signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    };
    let app_attest = fed_core::pairing::SessionProof::AppAttest {
        assertion: sample.assertions[0].clone(),
    };
    for proof in [android, app_attest] {
        let frame = proof.frame().unwrap();
        wire.noise
            .send_chunk(&mut wire.stream, &frame)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let release_build = || inventory.devices_read().unwrap()["devices"][0]["release_build"].clone();
    assert_eq!(release_build(), serde_json::json!(false));
    assert_eq!(
        store.roster_attestation(key).unwrap().unwrap().counter,
        Some(0)
    );
    assert!(!active.task.is_finished(), "the session goes on");

    active.task.abort();
    let _ = active.task.await;
    shared.shutdown.cancel();
    drop(inventory);
    drop(manager);
    drop(shared);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

/// A phone whose assertion verifies after its first catalog snapshot is woken
/// to send another, and the snapshot's deduplication does not suppress it: the
/// new one lists the phone consent-key operations.
#[tokio::test]
async fn a_late_verified_assertion_resends_the_catalog_with_consent_key_and_switch_operations() {
    use crate::consent_key::{REGISTER_OPERATION, REMOVE_OPERATION, STATUS_OPERATION};
    let sample = sample();
    let mut harness =
        Harness::new(&[FEATURE_MGMT_V1, fed_core::session::FEATURE_SUBSCRIBE_V1]).await;
    enroll(&harness, Some(DeviceClass::Phone), Some(&sample.key));
    let (session, forwarder, retention, mut outputs) =
        new_session(&mut harness, sample.handshake_hash);
    let local = sender_local_catalog(1, vec![]);
    let operations = |frame: FedFrame| {
        let body: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
        body["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module_id"] == "callosum")
            .map(|module| module["management"]["operations"].clone())
    };
    let mut last_sent = None;
    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        operations(harness.next_peer_catalog_frame().await),
        Some(serde_json::json!([
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
            {"name": "callosum.own_declared_operations_watch", "kind": "query", "delivery": "watch"},
            {"name": "callosum.own_proof_read", "kind": "query"},
        ]))
    );

    let admission = Arc::clone(&session.link.admission);
    let woken = admission.catalog_authority_changed.notified();
    tokio::pin!(woken);
    woken.as_mut().enable();
    deliver_assertion(
        &session,
        &forwarder,
        &retention,
        &mut outputs,
        &sample.assertions[0],
    )
    .await;
    assert!(session.release_build.load(Ordering::Acquire));
    assert!(
        futures_util::FutureExt::now_or_never(woken.as_mut()).is_some(),
        "a verified assertion wakes the session loop to resend its catalog"
    );

    session.send_snapshot(&local, &mut last_sent).await;
    assert_eq!(
        operations(harness.next_peer_catalog_frame().await),
        Some(serde_json::json!([
            {"name": REGISTER_OPERATION, "kind": "mutate"},
            {"name": STATUS_OPERATION, "kind": "query"},
            {"name": REMOVE_OPERATION, "kind": "mutate"},
            {"name": crate::consent_key::STANDING_OPERATION, "kind": "query"},
            {"name": crate::tap_key::REGISTER, "kind": "mutate"},
            {"name": crate::tap_key::STATUS, "kind": "query"},
            {"name": "callosum.own_declared_operations_read", "kind": "query"},
            {"name": "callosum.own_declared_operations_watch", "kind": "query", "delivery": "watch"},
            {"name": "callosum.own_proof_read", "kind": "query"},
        ]))
    );
    forwarder.shutdown();
    drop(session);
    harness.cleanup();
}
