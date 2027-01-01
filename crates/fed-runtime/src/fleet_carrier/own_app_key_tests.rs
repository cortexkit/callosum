use super::{
    status_vectors_tests::{grant, stage_record, Client, PAYLOAD},
    *,
};
use crate::approval_public_key::ApprovalKey;
use fed_core::{approval_key::OwnAppOutcome, identity::PublicKey};
use subc_protocol::FrameType;

pub(super) fn allow(fixture: &Fixture) -> PublicKey {
    let peer = PublicKey::try_from_bytes([41; 32]).unwrap();
    let connection = rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap();
    connection.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter, peer_machine_id)
         VALUES (?1, 'local_verified', 1, '0', 'computer', 1, ?2)",
        rusqlite::params![peer.to_hex(), OTHER],
    ).unwrap();
    assert!(fixture
        .carrier
        .store
        .remote_pair_permission_set(
            peer,
            1,
            crate::store::RemotePairPermission::default(),
            crate::store::RemotePairPermission {
                phone: false,
                app: true,
                computer: false,
                one_app: false,
            },
        )
        .unwrap());
    peer
}

#[tokio::test]
async fn own_app_key_book_matches_production() {
    let fleet = "abcdef0123456789abcdef0123456789";
    let fixture = Fixture::with_ids(fleet, SELF, ISSUER);
    fixture
        .carrier
        .store
        .set_shared_membership_for_test("11111111111111111111111111111111")
        .unwrap();
    let peer = allow(&fixture);
    let bytes = crate::tap_key::fixture::public_key(42);
    let approval = ApprovalKey::parse(&bytes).unwrap();
    assert_eq!(
        fixture
            .carrier
            .store
            .own_app_key_receive(peer, 1, Ok(Some(&approval)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    let request = json!({"method":KEYBOOK_READ,"params":{}});
    let mut guard = Client::new(&fixture, "reserved:test-guard").await;
    let mut approvals = Client::new(&fixture, "reserved:cingulate").await;
    let modern_guard = guard.reply(&request, FrameType::Response).await;
    assert_eq!(
        modern_guard["devices"],
        json!([{
            "fingerprint":approval.fingerprint(), "public_key_b64url":URL_SAFE_NO_PAD.encode(bytes),
            "registered_at_ms":0, "box_id":OTHER,
        }])
    );
    assert_eq!(modern_guard["fleet_id"], fleet);
    let old = approvals.reply(&request, FrameType::Response).await;
    assert_eq!(old["devices"], json!([]));
    fixture.approvals_takes_own_apps.send_replace(true);
    let capable = approvals.reply(&request, FrameType::Response).await;
    assert_eq!(capable, modern_guard);
    let continuity = continuity_cases(
        &fixture,
        &request,
        &mut guard,
        &mut approvals,
        peer,
        &approval,
    )
    .await;
    crate::remote_pair_runtime::own_app_key_sample(
        "key-book.json",
        json!({
            "version":1,"request":request,
            "guard":modern_guard,"older_approvals":old,"capable_approvals":capable,
            "same_key_continuity":continuity,
        }),
    );
}

async fn continuity_cases(
    fixture: &Fixture,
    request: &Value,
    guard: &mut Client,
    approvals: &mut Client,
    peer: PublicKey,
    approval: &ApprovalKey,
) -> Vec<Value> {
    let fingerprint = approval.fingerprint();
    let app = PublicKey::try_from_bytes([42; 32]).unwrap();
    let db = || rusqlite::Connection::open(fixture._dir.join("store.db")).unwrap();
    let store = &fixture.carrier.store;
    let pair_at = |counter, since| {
        db().execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter)
             VALUES (?1, 'local_verified', 1, '0', 'app', ?2)",
            rusqlite::params![app.to_hex(), counter],
        ).unwrap();
        assert!(matches!(
            store
                .approval_key_vouch(peer, 1, [7; 16], *app.as_bytes(), Some(approval), || true)
                .unwrap(),
            Some(fed_core::approval_key::Outcome::Stored { .. })
        ));
        db().execute("UPDATE consent_keys SET registered_ms = ?1, fleet_since_ms = ?1 WHERE peer_pubkey_hex = ?2", rusqlite::params![since, app.to_hex()]).unwrap();
    };
    db().execute("UPDATE own_app_keys SET fleet_since_ms = 120", [])
        .unwrap();
    pair_at(2, 100);
    // Load the history of the device removal with a fixed cutoff for the sample.
    let mut write = db();
    let tx = write.transaction().unwrap();
    tx.execute(
        "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1",
        [app.to_hex()],
    )
    .unwrap();
    tx.execute("INSERT INTO approval_key_removals (fingerprint, removed_ms, public_key) VALUES (?1, 150, ?2)", rusqlite::params![fingerprint, approval.as_bytes()]).unwrap();
    tx.commit().unwrap();
    store.roster_delete(app).unwrap();
    fixture.approvals_takes_own_apps.send_replace(false);

    let live = guard.reply(request, FrameType::Response).await;
    let old = approvals.reply(request, FrameType::Response).await;
    assert_eq!(live["devices"][0]["registered_at_ms"], 120);
    assert_eq!(live["devices"][0]["box_id"], OTHER);
    assert!(live["devices"][0].get("removed_after").is_none());
    assert_eq!(old["devices"][0]["registered_at_ms"], 0);
    assert_eq!(old["devices"][0]["removed_after"], 150);
    assert!(old["devices"][0].get("box_id").is_none());

    let mut record = grant(1, &[SELF], ISSUER);
    let Record::Grant(details) = &mut record else {
        unreachable!()
    };
    let lease = fixture.carrier.active().unwrap();
    details.fleet_id = lease.id.clone();
    details.issued_at_ms = 140;
    details.deliver_until_ms = 200;
    let signer = records::Signer::Device { fingerprint };
    let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(
        &crate::tap_key::fixture::signing_key(42),
        &records::signing_input(&record, &signer),
    );
    let container = records::encode_container(
        &record,
        &signer,
        signature.to_der().as_bytes(),
        Some(PAYLOAD),
    )
    .unwrap();
    let verify = |book: &FleetKeyBook| {
        records::verify(
            &container,
            &records::Context {
                keys: &book.records(),
                expected_kinds: PERMISSIONS,
                fleet_id: &lease.id,
                machine_id: SELF,
                now_ms: 160,
                first_apply: true,
            },
        )
        .map(|valid| valid.record)
    };
    let mut book = fixture.carrier.book().unwrap();
    assert_eq!(verify(&book), Ok(record));
    book.devices = book.devices_without_own_apps.take().unwrap();
    assert_eq!(verify(&book), Err(records::Refusal::SignerRemoved));

    pair_at(3, 300);
    let both = guard.reply(request, FrameType::Response).await;
    let old_again = approvals.reply(request, FrameType::Response).await;
    assert_eq!(both["devices"].as_array().unwrap().len(), 1);
    assert_eq!(both["devices"][0]["registered_at_ms"], 120);
    assert!(both["devices"][0].get("box_id").is_none());
    assert!(both["devices"][0].get("removed_after").is_none());
    assert_eq!(old_again["devices"][0]["registered_at_ms"], 300);
    assert_eq!(old_again["devices"][0]["removed_after"], 150);
    vec![
        json!({"name":"device_removed_at_150", "guard":live,"older_approvals":old}),
        json!({"name":"device_paired_again_at_300", "guard":both,"older_approvals":old_again}),
    ]
}

#[tokio::test]
async fn own_app_key_counts_for_the_first_record_after_restart() {
    let signer = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let point = signer.verifying_key().to_encoded_point(false);
    let approval = ApprovalKey::parse(point.as_bytes()).unwrap();
    let dir = {
        let fixture = Fixture::new();
        let peer = allow(&fixture);
        assert_eq!(
            fixture
                .carrier
                .store
                .own_app_key_receive(peer, 1, Ok(Some(&approval)), || true)
                .unwrap(),
            Some(OwnAppOutcome::Kept)
        );
        fixture._dir
    };

    let mut restarted = Fixture::in_dir(dir, FLEET, SELF, ISSUER);
    let record = grant(1, &[SELF], ISSUER);
    stage_record(&restarted, &record, &signer);
    let stop = CancellationToken::new();
    let task = tokio::spawn(restarted.carrier.clone().run(stop.clone()));
    restarted.next_call("fleet.record_deliver").await;
    assert_eq!(
        restarted.carrier.book().unwrap().own_app_boxes[&approval.fingerprint()],
        OTHER
    );
    stop.cancel();
    task.await.unwrap();
}

#[test]
fn own_app_key_cannot_also_be_a_second_key() {
    use fed_core::approval_key::OwnAppRefusal;
    let fixture = super::tap_devices_tests::with_second_keys();
    let peer = allow(&fixture);
    let store = &fixture.carrier.store;
    let second = ApprovalKey::parse(&crate::tap_key::fixture::public_key(0x72)).unwrap();
    assert_eq!(
        store
            .own_app_key_receive(peer, 1, Ok(Some(&second)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Refused(OwnAppRefusal::BadKey))
    );
    assert!(store.own_app_keys().unwrap().is_empty());
    let first = store.local_approval_key().unwrap().unwrap().key;
    assert_eq!(
        store
            .own_app_key_receive(peer, 1, Ok(Some(&first)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    assert_eq!(store.own_app_keys().unwrap()[0].key, first);
}
