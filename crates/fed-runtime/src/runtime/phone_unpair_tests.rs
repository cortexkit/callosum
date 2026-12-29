use super::{phone_rename_tests::submit, phone_rename_tests::terminal, *};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

pub(super) fn request(page: &Value, target: PublicKey) -> Value {
    json!({
        "method": UNPAIR,
        "params": {
            "fingerprint": target.fingerprint(),
            "pairing_id": row(page, target).unwrap()["pairing_id"],
        },
    })
}

pub(super) fn signed(
    page: &Value,
    target: PublicKey,
    key: &SigningKey,
    issued_at_ms: i64,
) -> Value {
    let caller = page["phone"].as_str().unwrap();
    let mut request = request(page, target);
    // The test phone signs exactly the identities and generations it got from the page.
    let phone_pairing_id = page["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["fingerprint"] == caller)
        .unwrap()["pairing_id"]
        .as_str()
        .unwrap();
    let statement = json!({
        "v": "ck-phone-unpair/v1",
        "computer": page["computer"]["fingerprint"],
        "phone": caller,
        "phone_pairing_id": phone_pairing_id,
        "target": target.fingerprint(),
        "target_pairing_id": request["params"]["pairing_id"],
        "issued_at_ms": issued_at_ms,
    });
    let ordered: std::collections::BTreeMap<_, _> = statement.as_object().unwrap().iter().collect();
    let proof: Signature = key.sign(&serde_json::to_vec(&ordered).unwrap());
    request["params"]["approval"] = json!({
        "issued_at_ms": issued_at_ms,
        "signature_b64url": URL_SAFE_NO_PAD.encode(proof.to_der().as_bytes()),
    });
    request
}

pub(super) async fn assert_capability_outcomes(
    f: &mut PageFixture,
    page: &Value,
    [ordinary, approver, unknown]: [PublicKey; 3],
    signed_approver: &Value,
    caller_key: Option<&[u8]>,
) {
    let mut signed_ordinary = signed_approver.clone();
    signed_ordinary["params"]["fingerprint"] = json!(ordinary.fingerprint());
    signed_ordinary["params"]["pairing_id"] = row(page, ordinary).unwrap()["pairing_id"].clone();
    match caller_key {
        None => {
            for attempt in [
                request(page, approver),
                signed_approver.clone(),
                signed_ordinary,
            ] {
                refuse(f, attempt, "approval_invalid").await;
            }
        }
        Some(key) if key.iter().all(|byte| *byte == 0) => {
            for target in [ordinary, approver] {
                refuse(f, request(page, target), "not_available").await;
            }
        }
        Some(_) => {
            refuse(f, request(page, approver), "approval_required").await;
        }
    }
    refuse(f, request(page, unknown), "not_available").await;
}

async fn refuse(f: &mut PageFixture, request: Value, code: &str) -> OutboundCallFrame {
    f.seq += 1;
    let reply = f.peer.call(f.seq, request).await;
    assert_eq!(body(&reply)["code"], code, "{}", body(&reply));
    reply
}

fn journal(harness: &Harness) -> Vec<u8> {
    std::fs::read(harness.root.join(crate::store::ROSTER_RETIREMENTS_JOURNAL)).unwrap()
}

pub(super) fn save_device(peer: &ConsentPeer, key: PublicKey, name: &str) {
    crate::store::device_configuration_cli_write(&peer.harness.root.join("store.db"), |config| {
        config.devices.retain(|device| device.public_key != key);
        config.devices.push(crate::store::PairedDevice {
            public_key: key,
            name: name.into(),
            address: None,
            bind_session: "private-session".into(),
            permission_group: None,
        });
        Ok(())
    })
    .unwrap();
}

#[tokio::test]
async fn phone_management_unpair_reclassifies_and_replays_ledger_outcomes() {
    let mut f = PageFixture::new().await;
    let caller = f.peer.harness.peer_public;
    let (target, generation) = add_device(&f.peer, DeviceClass::Computer);
    let (ordinary, _) = add_device(&f.peer, DeviceClass::Sim);
    let signer = SigningKey::from_slice(&[21; 32]).unwrap();
    let caller_name = "Phone\u{001b}";
    save_device(&f.peer, caller, caller_name);
    save_device(&f.peer, target, "Desk");
    f.register_key(signer.verifying_key().to_encoded_point(false).as_bytes());

    let published = f.read().await;
    assert_eq!(row(&published, target).unwrap()["can"]["unpair"], "yes");
    let unsigned = request(&published, target);
    let now = published["served_at_ms"].as_i64().unwrap();
    let signed = signed(&published, target, &signer, now);
    let db = db(&f.peer);
    db.execute(
        "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
         VALUES (?1, ?2, 0, 0, 1)",
        rusqlite::params![target.to_hex(), i64::try_from(generation).unwrap()],
    ).unwrap();
    let before = journal(&f.peer.harness);
    let refused = refuse(&mut f, unsigned.clone(), "approval_required").await;
    let refused_seq = f.seq;
    assert_eq!(f.peer.call(refused_seq, unsigned).await.body, refused.body);
    assert_eq!(
        f.peer.call(refused_seq, signed.clone()).await.body,
        refused.body
    );
    let checked = f.read().await;
    assert_eq!(row(&checked, target).unwrap()["can"]["unpair"], "check");
    assert!(!row(&checked, target).unwrap()["connected"]
        .as_bool()
        .unwrap());
    assert_eq!(journal(&f.peer.harness), before);

    let mut wrong_target = signed.clone();
    wrong_target["params"]["fingerprint"] = json!(ordinary.fingerprint());
    wrong_target["params"]["pairing_id"] = row(&published, ordinary).unwrap()["pairing_id"].clone();
    refuse(&mut f, wrong_target, "approval_invalid").await;
    let mut invalid = signed.clone();
    for bad_bytes in [
        "private invalid proof".to_owned(),
        URL_SAFE_NO_PAD.encode(b"not DER"),
    ] {
        invalid["params"]["approval"]["signature_b64url"] = json!(bad_bytes);
        refuse(&mut f, invalid.clone(), "approval_invalid").await;
    }
    let invalid_seq = f.seq;
    for issued_at in [now - 120_001, now + 60_000] {
        let bad_time = self::signed(&published, target, &signer, issued_at);
        refuse(&mut f, bad_time, "approval_invalid").await;
    }
    assert_eq!(journal(&f.peer.harness), before);
    let path = f.peer.harness.root.join("store.db");
    assert!(crate::store::device_configuration_cli_read(&path)
        .unwrap()
        .devices
        .iter()
        .any(|device| device.public_key == target));

    let committed_seq = f.seq + 1;
    let dispatch = Arc::clone(&f.peer.dispatch);
    let (mut wire, shutdown, serving) = start_phone_wire(f.peer);
    let committed = wire
        .call_at(committed_seq, true, signed.clone(), CallFrameKind::Response)
        .await;
    assert_eq!(exchange_reply(&committed), json!({}));
    let after_commit = journal(&wire.harness);
    assert_ne!(after_commit, before);
    assert_eq!(
        wire.call_at(committed_seq, true, signed, CallFrameKind::Response)
            .await,
        committed
    );
    assert_eq!(journal(&wire.harness), after_commit);
    assert!(wire.harness.store.roster_entry(target).unwrap().is_none());
    assert!(!crate::store::device_configuration_cli_read(&path)
        .unwrap()
        .devices
        .iter()
        .any(|device| device.public_key == target));
    assert!(wire
        .harness
        .store
        .unpaired_device_candidates()
        .contains(&target));
    let readback = exchange_reply(
        &wire
            .call_at(
                committed_seq + 1,
                false,
                read_request(json!({})),
                CallFrameKind::Response,
            )
            .await,
    );
    assert!(row(&readback, target).is_none());
    assert!(row(&readback, ordinary).is_some());

    let rows = crate::store::audit_cli_rows(&path).unwrap();
    for (seq, outcome) in [
        (refused_seq, "approval_required"),
        (invalid_seq, "approval_invalid"),
        (committed_seq, "response"),
    ] {
        let mut admissions = rows
            .iter()
            .filter(|row| row.seq == seq && row.decision == "allowed");
        let allowed = admissions.next().unwrap();
        assert!(admissions.next().is_none(), "effect {seq} dispatched twice");
        assert_eq!(allowed.tool, UNPAIR);
        assert_eq!(allowed.peer_fingerprint, caller.fingerprint());
        let detail = allowed.detail.as_deref().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(detail).unwrap(),
            json!({
                "caller_name": fed_core::pairing::display_safe(caller_name),
                "targets": [target.fingerprint()],
            })
        );
        let settled = rows
            .iter()
            .find(|row| row.seq == seq && row.decision == "settled")
            .unwrap();
        assert_eq!(settled.outcome.as_deref(), Some(outcome));
        assert!(!settled
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("private"));
    }
    assert_eq!(dispatch.dispatched_calls(), 0);
    shutdown.cancel();
    timeout(Duration::from_secs(30), serving)
        .await
        .unwrap()
        .unwrap();
    wire.harness.cleanup();
}

#[tokio::test]
async fn phone_management_unpair_rejects_malformed_params_but_allows_unsigned_ordinary_target() {
    let mut f = PageFixture::new().await;
    let caller = f.peer.harness.peer_public;
    let (target, _) = add_device(&f.peer, DeviceClass::Sim);
    let page = f.read().await;
    let valid = request(&page, target);
    let before = journal(&f.peer.harness);
    let mut extra = valid.clone();
    extra["params"]["extra"] = json!(1);
    refuse(&mut f, extra, "fed_bad_request").await;
    for approval in [
        Value::Null,
        json!([0, "proof"]),
        json!("proof"),
        json!({"issued_at_ms": 0}),
        json!({"signature_b64url": "proof"}),
        json!({"issued_at_ms": 0, "signature_b64url": "proof", "extra": 1}),
        json!({"issued_at_ms": 1.5, "signature_b64url": "proof"}),
        json!({"issued_at_ms": "0", "signature_b64url": "proof"}),
        json!({"issued_at_ms": 9007199254740992_u64, "signature_b64url": "proof"}),
        json!({"issued_at_ms": 0, "signature_b64url": false}),
    ] {
        let mut malformed = valid.clone();
        malformed["params"]["approval"] = approval;
        refuse(&mut f, malformed, "fed_bad_request").await;
    }
    refuse(&mut f, request(&page, caller), "not_available").await;
    assert_eq!(journal(&f.peer.harness), before);

    let db = db(&f.peer);
    hold_restored(&db, target);
    refuse(&mut f, valid.clone(), "pairing_changed").await;
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_some());
    assert!(row(&f.read().await, target).is_none());
    assert_eq!(journal(&f.peer.harness), before);
    db.execute(
        "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
        [target.to_hex()],
    )
    .unwrap();
    let restored = f.read().await;
    assert_eq!(
        row(&restored, target).unwrap()["pairing_id"],
        valid["params"]["pairing_id"]
    );

    let path = f
        .peer
        .harness
        .root
        .join(crate::store::ROSTER_RETIREMENTS_JOURNAL);
    let saved = path.with_extension("held");
    std::fs::rename(&path, &saved).unwrap();
    refuse(&mut f, valid.clone(), "not_available").await;
    assert!(!path.exists());
    assert!(row(&f.read().await, target).is_some());
    std::fs::rename(saved, &path).unwrap();

    // Drop the reply channel to model a lost terminal. Read the page without
    // submitting another unpair, and use the store to check the actual outcome.
    f.seq += 1;
    f.peer.output.close();
    submit(&f.peer, f.seq, valid.to_string().into_bytes(), true).await;
    timeout(Duration::from_secs(30), async {
        while f.peer.forwarder.in_flight() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    install_forwarder(&mut f.peer, 4096);
    assert!(row(&f.read().await, target).is_none());
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_none());
    f.peer.cleanup();
}

async fn submit_with_profile_lock(
    f: &mut PageFixture,
    request: Value,
) -> tokio::sync::OwnedMutexGuard<()> {
    let guard = f
        .peer
        .session
        .shared
        .local_pairing
        .get()
        .unwrap()
        .profile_writes()
        .lock_owned()
        .await;
    f.seq += 1;
    submit(&f.peer, f.seq, request.to_string().into_bytes(), true).await;
    assert_eq!(
        f.peer.forwarder.in_flight(),
        1,
        "the phone effect must be pending"
    );
    guard
}

#[tokio::test]
async fn phone_management_unpair_checks_pairings_and_transient_removal_after_profile_wait() {
    use crate::store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        RdvPairingConfirmationOutcome,
    };

    let mut f = PageFixture::new().await;
    let (target, _) = add_device(&f.peer, DeviceClass::Computer);
    let caller = f.peer.harness.peer_public;
    let router = page_router(&f.peer);
    let signer = SigningKey::from_slice(&[21; 32]).unwrap();
    f.register_key(signer.verifying_key().to_encoded_point(false).as_bytes());
    let page = f.read().await;
    let expired = signed(
        &page,
        target,
        &signer,
        page["served_at_ms"].as_i64().unwrap() - 120_001,
    );
    refuse(&mut f, expired.clone(), "approval_invalid").await;

    let guard = submit_with_profile_lock(&mut f, expired).await;
    pair_link_computer(&f.peer, target, None);
    drop(guard);
    assert_eq!(body(&terminal(&mut f).await)["code"], "pairing_changed");

    let current = f.read().await;
    let unsigned = request(&current, target);
    let guard = submit_with_profile_lock(&mut f, unsigned.clone()).await;
    router.publish_tombstone_locked(caller, None, "account-removal");
    drop(guard);
    assert_eq!(body(&terminal(&mut f).await)["code"], "not_available");
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_some());
    f.peer
        .session
        .shared
        .transient_tombstones
        .0
        .lock()
        .unwrap()
        .remove(&caller);

    let fresh_expired = signed(
        &current,
        target,
        &signer,
        current["served_at_ms"].as_i64().unwrap() - 120_001,
    );
    let guard = submit_with_profile_lock(&mut f, fresh_expired).await;
    let path = f.peer.harness.root.join("store.db");
    rdv_cli_begin_pairing_ceremony_for_machine(
        &path,
        caller,
        fed_core::time::now_ms() + 60_000,
        None,
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, caller, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    drop(guard);
    assert_eq!(body(&terminal(&mut f).await)["code"], "pairing_changed");
    assert!(f.peer.harness.store.roster_entry(target).unwrap().is_some());
    f.peer.cleanup();
}

#[tokio::test]
async fn phone_management_unpair_profile_writer_waits_for_refresh_after_waiter_is_dropped() {
    let f = PageFixture::new().await;
    let pairing = f.peer.session.shared.local_pairing.get().unwrap().clone();
    let lock = pairing.profile_writes();
    let signal = f
        .peer
        .harness
        .store
        .management_signals
        .device_configuration_changes();
    let (started, worker_started) = tokio::sync::oneshot::channel();
    let (release, before_refresh) = std::sync::mpsc::channel();
    let waiter = tokio::spawn(async move {
        pairing
            .run_profile_write("test unpair refresh", move |pairing| {
                started.send(()).unwrap();
                before_refresh
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
                pairing.refresh_after_unpair();
            })
            .await
            .unwrap();
    });
    timeout(Duration::from_secs(30), worker_started)
        .await
        .unwrap()
        .unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    assert!(lock.clone().try_lock_owned().is_err());
    release.send(()).unwrap();
    let _next_writer = timeout(Duration::from_secs(30), lock.lock_owned())
        .await
        .unwrap();
    assert!(
        signal.has_changed().unwrap(),
        "next profile writer started before refresh completed"
    );
    f.peer.cleanup();
}
