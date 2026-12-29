// Android proofs in the store: from a pairing window to the phone's row, and
// what takes the row away again.
use fed_core::{
    app_attest::{AttestedKey, Environment},
    identity::DeviceKeypair,
    pairing::{derive_psk, typed_words_audit_hash},
    time::now_ms,
};

use super::*;
use crate::{
    android_attest::Refusal,
    android_proof::{
        fixture::{
            kept_certificates, list_json, passed, refused, APPROVAL_SERIAL, OTHER_SERIAL, SERIAL,
            TAP_SERIAL,
        },
        CheckedProof, ProofState,
    },
    fixture::Fixture,
};

const WORDS: &str = "river apple cloud lamp";

/// A pending pairing window for the fixture's phone, at the point where its
/// proof arrives.
fn pending(f: &Fixture) -> i64 {
    claim(f, f.open())
}

fn claim(f: &Fixture, id: i64) -> i64 {
    assert!(f
        .store
        .qr_claim(id, f.phone, "192.0.2.1:80", now_ms())
        .unwrap());
    f.store
        .qr_pending(id, &typed_words_audit_hash(WORDS))
        .unwrap();
    id
}

fn stage(f: &Fixture, id: i64, proof: &CheckedProof) {
    assert!(f
        .store
        .qr_record_android_proof(id, proof, now_ms())
        .unwrap());
}

fn pair(f: &Fixture, proof: Option<&CheckedProof>) {
    let id = pending(f);
    if let Some(proof) = proof {
        stage(f, id, proof);
    }
    assert_eq!(
        qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(
        f.row(id).android_proof,
        None,
        "nothing of it stays in the window"
    );
}

fn attest(f: &Fixture, proof: &CheckedProof) -> QrAttestOutcome {
    let id = qr_cli_open_attest(
        &f.path,
        &derive_psk(f.local.public(), &f.secret),
        &f.phone.fingerprint(),
        &[],
        &f.credential,
        now_ms(),
    )
    .unwrap();
    claim(f, id);
    stage(f, id, proof);
    let outcome = qr_cli_confirm_attest(&f.path, id, WORDS, now_ms()).unwrap();
    let state = if outcome == QrAttestOutcome::Recorded {
        "granted"
    } else {
        "declined"
    };
    assert_eq!(f.row(id).state, state);
    outcome
}

fn list_now(f: &Fixture, serial: &str) {
    f.store.android_put_list_for_test(now_ms(), &[serial]);
}

#[test]
fn a_new_list_judges_an_old_waiting_phone_even_beside_an_unreadable_row() {
    let f = Fixture::new();
    let now = now_ms();
    let received = now - 31 * 86_400_000;
    pair(&f, Some(&passed(received)));
    assert_state(&f, Some(ProofState::Waiting));
    db(&f).execute(
        "INSERT INTO android_proofs (peer_pubkey_hex, public_key, serials, received_ms, state, reason)
         SELECT ?1, public_key, 'not json', received_ms, state, reason FROM android_proofs WHERE peer_pubkey_hex = ?2",
        rusqlite::params!["00".repeat(32), f.phone.to_hex()],
    ).unwrap();
    assert!(f
        .store
        .android_upkeep(now, false)
        .unwrap()
        .changes
        .is_empty());
    assert_state(&f, Some(ProofState::Waiting));
    let changes = f
        .store
        .android_install_list(&list_json(&[OTHER_SERIAL]), now)
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].peer, f.phone);
    assert_state(&f, Some(ProofState::Accepted));
}

type RosterProof = (Option<Vec<u8>>, Option<i64>, Option<String>, Option<String>);

fn roster_proof(f: &Fixture) -> RosterProof {
    db(f)
        .query_row(
            "SELECT attest_public_key, attest_counter, build_class, attest_format
             FROM roster WHERE peer_pubkey_hex = ?1",
            [f.phone.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
}

fn db(f: &Fixture) -> rusqlite::Connection {
    rusqlite::Connection::open(&f.path).unwrap()
}

/// The state and the roster row that belongs to it.
fn assert_state(f: &Fixture, state: Option<ProofState>) {
    let stored = f.store.android_proof(f.phone).unwrap();
    assert_eq!(stored.as_ref().map(|proof| proof.state), state);
    let key = passed(0).public_key.unwrap();
    let format = Some("android-key-attestation".to_owned());
    let expected: RosterProof = match state {
        Some(ProofState::Accepted) => (Some(key.to_vec()), None, Some("production".into()), format),
        Some(ProofState::Withdrawn) => (Some(key.to_vec()), None, None, format),
        _ => (None, None, None, None),
    };
    assert_eq!(roster_proof(f), expected, "{state:?}");
    let row = f.store.session_proof_row(f.phone).unwrap();
    match state {
        Some(state @ (ProofState::Accepted | ProofState::Withdrawn)) => {
            assert_eq!(row, SessionProofRow::Android(key, state));
        }
        _ => assert_eq!(row, SessionProofRow::Absent),
    }
}

fn proof_rows(f: &Fixture) -> i64 {
    db(f)
        .query_row("SELECT count(*) FROM android_proofs", [], |row| row.get(0))
        .unwrap()
}

fn iphone_key() -> AttestedKey {
    AttestedKey {
        public_key: [0x44; 65],
        counter: 3,
        environment: Environment::Production,
    }
}

#[test]
fn a_pairing_records_the_proof_with_the_trust() {
    for (list, proof, state) in [
        (Some(OTHER_SERIAL), passed(now_ms()), ProofState::Accepted),
        (None, passed(now_ms()), ProofState::Waiting),
        (
            Some(SERIAL),
            passed(now_ms()),
            ProofState::Refused(Refusal::Revoked),
        ),
        (
            Some(OTHER_SERIAL),
            refused(Refusal::Unlocked, now_ms()),
            ProofState::Refused(Refusal::Unlocked),
        ),
    ] {
        let f = Fixture::new();
        if let Some(serial) = list {
            list_now(&f, serial);
        }
        pair(&f, Some(&proof));
        assert_state(&f, Some(state));
        assert!(f
            .store
            .roster_entry(f.phone)
            .unwrap()
            .unwrap()
            .effective_verified());
    }
    let f = Fixture::new();
    pair(&f, None);
    assert_state(&f, None);
}

/// The list may come, or name the phone, between the check and the person's
/// answer. The grant looks at the newest copy.
#[test]
fn the_grant_judges_by_the_list_of_its_own_moment() {
    let f = Fixture::new();
    let id = pending(&f);
    stage(&f, id, &passed(now_ms()));
    list_now(&f, OTHER_SERIAL);
    qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap();
    assert_state(&f, Some(ProofState::Accepted));

    let f = Fixture::new();
    let id = pending(&f);
    let accepted = CheckedProof {
        state: ProofState::Accepted,
        ..passed(now_ms())
    };
    stage(&f, id, &accepted);
    list_now(&f, SERIAL);
    qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap();
    assert_state(&f, Some(ProofState::Refused(Refusal::Revoked)));
}

#[test]
fn a_window_takes_one_proof_and_only_a_phones() {
    let f = Fixture::new();
    let id = pending(&f);
    stage(&f, id, &passed(now_ms()));
    let again = refused(Refusal::Invalid, now_ms());
    assert!(!f
        .store
        .qr_record_android_proof(id, &again, now_ms())
        .unwrap());
    // An App Attest key that comes later has no effect on the grant.
    assert!(!f
        .store
        .qr_record_attestation(id, Some(&iphone_key()), now_ms())
        .unwrap());
    list_now(&f, OTHER_SERIAL);
    qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap();
    assert_state(&f, Some(ProofState::Accepted));

    let f = Fixture::new();
    let id = pending(&f);
    assert!(f
        .store
        .qr_record_attestation(id, Some(&iphone_key()), now_ms())
        .unwrap());
    assert!(!f
        .store
        .qr_record_android_proof(id, &passed(now_ms()), now_ms())
        .unwrap());
    qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap();
    assert_eq!(
        roster_proof(&f),
        (
            Some(vec![0x44; 65]),
            Some(0),
            Some("production".into()),
            None
        )
    );

    let f = Fixture::new();
    let id = pending(&f);
    db(&f)
        .execute("UPDATE qr_pairing_windows SET device_class = 'sim'", [])
        .unwrap();
    assert!(!f
        .store
        .qr_record_android_proof(id, &passed(now_ms()), now_ms())
        .unwrap());
    qr_cli_confirm(&f.path, id, WORDS, now_ms()).unwrap();
    assert_state(&f, None);
    assert_eq!(proof_rows(&f), 0);
}

#[test]
fn the_attest_only_window_is_the_way_back_and_never_costs_a_working_key() {
    let old = now_ms() - 1000;
    // From each state without a key, a good proof is accepted, and a refused
    // one leaves its reason for the phone.
    for before in [
        None,
        Some(passed(old)),
        Some(refused(Refusal::Unlocked, old)),
    ] {
        let f = Fixture::new();
        pair(&f, before.as_ref());
        let refusal = refused(Refusal::OtherApp, now_ms());
        assert_eq!(attest(&f, &refusal), QrAttestOutcome::NoProof);
        assert_state(&f, Some(ProofState::Refused(Refusal::OtherApp)));
        list_now(&f, OTHER_SERIAL);
        assert_eq!(attest(&f, &passed(now_ms())), QrAttestOutcome::Recorded);
        assert_state(&f, Some(ProofState::Accepted));
        assert_eq!(attest(&f, &refusal), QrAttestOutcome::NoProof);
        assert_state(&f, Some(ProofState::Accepted));
    }

    // A withdrawn phone comes back with a new key, not with the listed one.
    let f = Fixture::new();
    list_now(&f, OTHER_SERIAL);
    pair(&f, Some(&passed(old)));
    f.store
        .android_install_list(&list_json(&[SERIAL]), now_ms())
        .unwrap();
    assert_state(&f, Some(ProofState::Withdrawn));
    assert_eq!(attest(&f, &passed(now_ms())), QrAttestOutcome::NoProof);
    assert_state(&f, Some(ProofState::Withdrawn));
    let new_chain = CheckedProof {
        serials: vec!["77".into()],
        ..passed(now_ms())
    };
    assert_eq!(attest(&f, &new_chain), QrAttestOutcome::Recorded);
    assert_state(&f, Some(ProofState::Accepted));

    // A new proof that has to wait replaces the old one.
    f.store.android_put_list_for_test(1, &[OTHER_SERIAL]);
    assert_eq!(attest(&f, &passed(now_ms())), QrAttestOutcome::Recorded);
    assert_state(&f, Some(ProofState::Waiting));
}

#[test]
fn a_new_pairing_and_unpairing_remove_the_row() {
    let f = Fixture::new();
    list_now(&f, OTHER_SERIAL);
    pair(&f, Some(&passed(now_ms())));
    assert_state(&f, Some(ProofState::Accepted));
    pair(&f, None);
    assert_state(&f, None);
    assert_eq!(proof_rows(&f), 0);

    pair(&f, Some(&passed(now_ms())));
    assert_eq!(proof_rows(&f), 1);
    rdv_cli_unpair_device(&f.path, f.phone).unwrap();
    assert_eq!(proof_rows(&f), 0);
    assert_eq!(
        f.store.session_proof_row(f.phone).unwrap(),
        SessionProofRow::Absent
    );
}

#[test]
fn an_iphones_proof_replaces_an_android_one() {
    let f = Fixture::new();
    list_now(&f, OTHER_SERIAL);
    pair(&f, Some(&passed(now_ms())));
    assert!(f
        .store
        .roster_set_attestation(f.phone, Some(&iphone_key()))
        .unwrap());
    assert_eq!(proof_rows(&f), 0);
    assert_eq!(
        f.store.session_proof_row(f.phone).unwrap(),
        SessionProofRow::AppAttest([0x44; 65], Some(3))
    );
}

/// A key without its row in `android_proofs`, or with another key there, is no
/// proof.
#[test]
fn a_damaged_row_proves_nothing() {
    for damage in [
        "DELETE FROM android_proofs",
        "UPDATE android_proofs SET public_key = zeroblob(65)",
        "UPDATE roster SET attest_public_key = zeroblob(65)",
    ] {
        let f = Fixture::new();
        list_now(&f, OTHER_SERIAL);
        pair(&f, Some(&passed(now_ms())));
        db(&f).execute_batch(damage).unwrap();
        let row = f.store.session_proof_row(f.phone).unwrap();
        assert_eq!(row, SessionProofRow::Absent, "{damage}");
    }
}

#[test]
fn a_trust_export_carries_iphone_proofs_only() {
    let android = DeviceKeypair::generate().unwrap().public();
    let iphone = DeviceKeypair::generate().unwrap().public();
    let (source, target) = (temp_dir("android-export"), temp_dir("android-import"));
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let approval = approval_key(1);
    for peer in [android, iphone] {
        store
            .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
    }
    store
        .store
        .with_conn(|conn| conn.execute("UPDATE roster SET device_class = 'phone'", []))
        .unwrap();
    store.android_put_list_for_test(now_ms(), &[OTHER_SERIAL]);
    assert_eq!(
        store.android_record_for_test(android, &passed(now_ms())),
        ProofState::Accepted
    );
    let registered = store
        .phone_key_register(
            android,
            counter(&store, android),
            &approval,
            Some(&kept_certificates(APPROVAL_SERIAL)),
            now_ms,
        )
        .unwrap();
    assert!(matches!(registered, PhoneKeyRegistration::Stored(..)));
    store
        .roster_set_attestation(iphone, Some(&iphone_key()))
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let text = String::from_utf8(artifact.bytes.clone()).unwrap();
    assert!(!text.contains("android"), "{text}");
    assert!(!text.contains(&hex::encode(passed(0).public_key.unwrap())));
    assert!(!text.contains(&hex::encode(approval)));
    // With its quotes, because the short number also turns up by chance in the
    // export's random keys and ids.
    for quote in ["\"", "\\\""] {
        assert!(!text.contains(&format!("{quote}{APPROVAL_SERIAL}{quote}")));
    }
    assert!(text.contains(&"44".repeat(65)));

    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let store = FedStore::open(&descriptor(&target)).unwrap();
    assert!(store
        .roster_entry(android)
        .unwrap()
        .unwrap()
        .effective_verified());
    assert_eq!(store.android_proof(android).unwrap(), None);
    assert!(store.consent_key_owners().unwrap().is_empty());
    assert_eq!(
        store.session_proof_row(android).unwrap(),
        SessionProofRow::Absent
    );
    assert!(store.android_key_list().unwrap().is_none());
    assert_eq!(
        store.session_proof_row(iphone).unwrap(),
        SessionProofRow::AppAttest([0x44; 65], Some(3))
    );
    drop(store);
    for dir in [source, target] {
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn a_store_from_before_android_proofs_keeps_its_iphones() {
    let root = temp_dir("android-before");
    let phone = DeviceKeypair::generate().unwrap().public();
    let old = store_at_schema(&root, ANDROID_PROOF_SCHEMA - 1);
    old.with_conn(|conn| {
        conn.execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                 device_class, attest_public_key, attest_counter, build_class)
             VALUES (?1, 'local_verified', 1, '0', 'phone', ?2, 9, 'production')",
            rusqlite::params![phone.to_hex(), [0x44_u8; 65].as_slice()],
        )
    })
    .unwrap();
    drop(old);
    let store = FedStore::open(&descriptor(&root)).unwrap();
    assert_eq!(
        store.session_proof_row(phone).unwrap(),
        SessionProofRow::AppAttest([0x44; 65], Some(9))
    );
    assert_eq!(store.android_proof(phone).unwrap(), None);
    assert!(store
        .roster_advance_attest_counter(phone, &[0x44; 65], 9, 10)
        .unwrap());
    assert!(!store.android_upkeep(now_ms(), false).unwrap().needed);
    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}

fn approval_key(seed: u8) -> [u8; 65] {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn counter(store: &FedStore, phone: PublicKey) -> u64 {
    let counter = store.roster_ceremony_counter(phone).unwrap().unwrap();
    counter.try_into().unwrap()
}

fn register(f: &Fixture, seed: u8, own_serial: Option<&str>) -> PhoneKeyRegistration {
    f.store
        .phone_key_register(
            f.phone,
            counter(&f.store, f.phone),
            &approval_key(seed),
            own_serial.map(kept_certificates).as_ref(),
            now_ms,
        )
        .unwrap()
}

/// A paired phone with an accepted proof and the approval key of seed 1.
fn android_phone_with_key() -> Fixture {
    let f = Fixture::new();
    list_now(&f, OTHER_SERIAL);
    pair(&f, Some(&passed(now_ms())));
    assert!(matches!(
        register(&f, 1, Some(APPROVAL_SERIAL)),
        PhoneKeyRegistration::Stored(ConsentKeyRegistration::Registered, _)
    ));
    assert_eq!(offered(&f), Some(approval_key(1)));
    f
}

/// The phone's approval key as everybody reads it who asks no further about
/// the proof: a settings approval, the phone's own status, a confirmation
/// request and a fleet record. They must agree.
fn offered(f: &Fixture) -> Option<[u8; 65]> {
    let Some(state) = f.store.paired_device_snapshot(f.phone).unwrap() else {
        assert!(f.store.consent_key_owners().unwrap().is_empty());
        return None;
    };
    let counter = state.ceremony_counter;
    let pairing = pairing_id(f.store.incarnation(), counter);
    let bytes = |key: Option<crate::approval_public_key::ApprovalKey>| {
        key.map(|key| <[u8; 65]>::try_from(key.as_bytes()).unwrap())
    };
    let settings = bytes(f.store.consent_key(f.phone, &pairing).unwrap());
    let owners = f.store.consent_key_owners().unwrap();
    assert_eq!(owners.len(), usize::from(settings.is_some()));
    let status = f.store.consent_key_status(f.phone, counter).unwrap();
    assert_eq!(bytes(status.flatten()), settings);
    let device = f.store.presence_device(f.phone, counter).unwrap();
    assert_eq!(bytes(device.and_then(|device| device.key)), settings);
    let asked = f.store.presence_candidates(Some(f.phone)).unwrap();
    assert_eq!(asked.len(), usize::from(settings.is_some()));
    let fleet: Vec<_> = f
        .store
        .fleet_device_keys()
        .unwrap()
        .into_values()
        .filter(|key| key.registered_at_ms > 0)
        .map(|key| key.public_key)
        .collect();
    assert_eq!(fleet, Vec::from_iter(settings.map(|key| key.to_vec())));
    settings
}

/// The record that a removal leaves, so that a fleet record signed later is
/// refused and an older revocation still counts.
fn assert_removal_recorded(f: &Fixture, seed: u8, case: &str) {
    let key = approval_key(seed);
    let fingerprint = crate::approval_public_key::key_fingerprint(&key);
    let recorded = &f.store.fleet_device_keys().unwrap()[&fingerprint];
    assert_eq!(recorded.public_key, key, "{case}");
    assert!(recorded.removed_after.is_some(), "{case}");
}

/// Each way in which a proof stops being accepted, or is replaced by a new
/// pairing.
#[test]
fn an_android_phones_approval_key_goes_with_its_accepted_proof() {
    type Change = fn(&Fixture);
    let ways: [(&str, Change); 8] = [
        ("a new list names the proof", |f| {
            let pairing = counter(&f.store, f.phone);
            let before = f.store.phone_management_snapshot(f.phone, pairing).unwrap();
            assert_eq!(before.caller, CurrentPhoneStatus::Current);
            assert_eq!(
                before.caller_approval_key,
                Some(PhoneApprovalKeyStatus::Registered)
            );
            let listed = list_json(&[SERIAL]);
            assert_eq!(
                f.store
                    .android_install_list(&listed, now_ms())
                    .unwrap()
                    .len(),
                1
            );
            let snapshot = f.store.phone_management_snapshot(f.phone, pairing).unwrap();
            assert_eq!(snapshot.caller, CurrentPhoneStatus::NotCurrent);
            assert_eq!(snapshot.caller_approval_key, None);
            assert!(snapshot.devices.iter().any(|device| {
                device.pairing.key == f.phone && device.pairing.ceremony_counter == pairing
            }));
        }),
        ("the stored list names the proof at the next review", |f| {
            list_now(f, SERIAL);
            assert_eq!(
                f.store
                    .android_upkeep(now_ms(), false)
                    .unwrap()
                    .changes
                    .len(),
                1
            );
        }),
        ("a new proof has to wait for the list", |f| {
            f.store.android_put_list_for_test(1, &[OTHER_SERIAL]);
            assert_eq!(attest(f, &passed(now_ms())), QrAttestOutcome::Recorded);
            assert_state(f, Some(ProofState::Waiting));
        }),
        ("an iPhone's proof takes the place", |f| {
            let id = qr_cli_open_attest(
                &f.path,
                &derive_psk(f.local.public(), &f.secret),
                &f.phone.fingerprint(),
                &[],
                &f.credential,
                now_ms(),
            )
            .unwrap();
            claim(f, id);
            assert!(f
                .store
                .qr_record_attestation(id, Some(&iphone_key()), now_ms())
                .unwrap());
            let outcome = qr_cli_confirm_attest(&f.path, id, WORDS, now_ms()).unwrap();
            assert_eq!(outcome, QrAttestOutcome::Recorded);
        }),
        ("a new pairing with an accepted proof", |f| {
            pair(f, Some(&passed(now_ms())));
            assert_state(f, Some(ProofState::Accepted));
        }),
        ("a new pairing without a proof", |f| pair(f, None)),
        ("unpairing", |f| {
            rdv_cli_unpair_device(&f.path, f.phone).unwrap();
        }),
        ("the account removes the phone", |f| {
            f.store
                .rdv_append_tombstone(&supersession_tombstone(f.phone, 1, None, "removed"))
                .unwrap();
        }),
    ];
    for (name, change) in ways {
        let f = android_phone_with_key();
        assert!(matches!(
            register_tap(&f, Some(TAP_SERIAL)),
            TapKeyRegistration::Stored { .. }
        ));
        assert!(tap(&f).0);
        change(&f);
        assert_eq!(tap(&f), (false, true), "{name}: the second key goes, too");
        assert_eq!(offered(&f), None, "{name}");
        let left: i64 = db(&f)
            .query_row("SELECT count(*) FROM consent_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(left, 0, "{name}");
        assert_removal_recorded(&f, 1, name);
    }
}

#[test]
fn an_approval_key_stays_while_the_proof_stays_accepted() {
    let f = android_phone_with_key();
    f.store
        .android_install_list(&list_json(&[OTHER_SERIAL]), now_ms())
        .unwrap();
    let refusal = refused(Refusal::Unlocked, now_ms());
    assert_eq!(attest(&f, &refusal), QrAttestOutcome::NoProof);
    assert_eq!(attest(&f, &passed(now_ms())), QrAttestOutcome::Recorded);
    assert_state(&f, Some(ProofState::Accepted));
    assert_eq!(offered(&f), Some(approval_key(1)));
}

/// The key's own certificates count as well. The proof isn't touched, so the
/// phone's sessions go on.
#[test]
fn an_approval_key_goes_when_one_of_its_own_certificates_is_listed() {
    let install: fn(&Fixture) -> usize = |f| {
        let listed = list_json(&[APPROVAL_SERIAL]);
        f.store
            .android_install_list(&listed, now_ms())
            .unwrap()
            .len()
    };
    let review: fn(&Fixture) -> usize = |f| {
        list_now(f, APPROVAL_SERIAL);
        f.store
            .android_upkeep(now_ms(), false)
            .unwrap()
            .changes
            .len()
    };
    for (name, listing) in [("a new list", install), ("the next review", review)] {
        let f = android_phone_with_key();
        let mut signal = f.store.management_signals.subscribe_pairing();
        signal.borrow_and_update();
        assert_eq!(listing(&f), 0, "{name}: the proof doesn't change");
        assert!(
            signal.has_changed().unwrap(),
            "{name}: the watchers hear it"
        );
        assert_state(&f, Some(ProofState::Accepted));
        assert_eq!(offered(&f), None, "{name}");
        assert_removal_recorded(&f, 1, name);
        assert_eq!(
            register(&f, 1, Some(APPROVAL_SERIAL)),
            PhoneKeyRegistration::Revoked,
            "{name}"
        );
        // The entry disappears again: nothing comes back by itself.
        f.store
            .android_install_list(&list_json(&[OTHER_SERIAL]), now_ms())
            .unwrap();
        assert_eq!(offered(&f), None, "{name}");
    }
}

const TAP: u8 = 0x71;

fn register_tap(f: &Fixture, own_serial: Option<&str>) -> TapKeyRegistration {
    f.store
        .tap_key_register(
            f.phone,
            counter(&f.store, f.phone),
            &crate::tap_key::fixture::signed(1, TAP),
            own_serial.map(kept_certificates).as_ref(),
            now_ms,
        )
        .unwrap()
}

/// Whether the phone's second key counts, and whether its end is recorded.
fn tap(f: &Fixture) -> (bool, bool) {
    let id = crate::approval_public_key::key_fingerprint(&approval_key(TAP));
    let keys = f.store.fleet_keys().unwrap().tap_devices;
    keys.get(&id).map_or((false, false), |key| {
        assert_eq!(key.public_key, approval_key(TAP));
        (key.registered_at_ms > 0, key.removed_after.is_some())
    })
}

/// Google's list can name a certificate of the second key's own chain. Then
/// that key ends alone.
#[test]
fn a_second_key_goes_alone_when_one_of_its_own_certificates_is_listed() {
    let install: fn(&Fixture) = |f| {
        f.store
            .android_install_list(&list_json(&[TAP_SERIAL]), now_ms())
            .unwrap();
    };
    let review: fn(&Fixture) = |f| {
        list_now(f, TAP_SERIAL);
        f.store.android_upkeep(now_ms(), false).unwrap();
    };
    for (name, listing) in [("a new list", install), ("the next review", review)] {
        let f = android_phone_with_key();
        assert_eq!(
            register_tap(&f, None),
            TapKeyRegistration::Refused(TapKeyRefusal::CertificatesMissing)
        );
        assert!(matches!(
            register_tap(&f, Some(TAP_SERIAL)),
            TapKeyRegistration::Stored { .. }
        ));
        let mut signal = f.store.management_signals.subscribe_pairing();
        signal.borrow_and_update();
        listing(&f);
        assert!(
            signal.has_changed().unwrap(),
            "{name}: the watchers hear it"
        );
        assert_eq!(tap(&f), (false, true), "{name}");
        assert_eq!(
            offered(&f),
            Some(approval_key(1)),
            "{name}: the first stays"
        );
        assert_state(&f, Some(ProofState::Accepted));
        assert_eq!(
            register_tap(&f, Some(TAP_SERIAL)),
            TapKeyRegistration::Refused(TapKeyRefusal::Revoked),
            "{name}"
        );
        // The entry disappears again: nothing comes back by itself, but the
        // phone may bring the key once more.
        f.store
            .android_install_list(&list_json(&[OTHER_SERIAL]), now_ms())
            .unwrap();
        assert_eq!(tap(&f), (false, true), "{name}");
        assert!(matches!(
            register_tap(&f, Some(TAP_SERIAL)),
            TapKeyRegistration::Stored {
                state: ConsentKeyRegistration::Registered,
                ..
            }
        ));
        assert_eq!(tap(&f), (true, true), "{name}");
    }
}

/// The transaction that stores the key decides, whatever was read before it. A
/// refusal leaves the key that the phone has.
#[test]
fn a_registration_is_judged_by_the_proof_and_the_list_of_its_own_moment() {
    let f = android_phone_with_key();
    assert_eq!(
        register(&f, 2, None),
        PhoneKeyRegistration::CertificatesMissing
    );
    list_now(&f, "b0b");
    assert_eq!(register(&f, 2, Some("b0b")), PhoneKeyRegistration::Revoked);
    db(&f).execute("DELETE FROM android_key_list", []).unwrap();
    assert_eq!(
        register(&f, 2, Some("b0b")),
        PhoneKeyRegistration::NoKeyList
    );
    let week = 7 * 24 * 60 * 60 * 1000;
    f.store
        .android_put_list_for_test(now_ms() - week - 60_000, &[OTHER_SERIAL]);
    assert_eq!(
        register(&f, 2, Some("b0b")),
        PhoneKeyRegistration::NoKeyList
    );
    assert_eq!(offered(&f), Some(approval_key(1)));

    f.store
        .android_put_list_for_test(now_ms() - week + 60_000, &[OTHER_SERIAL]);
    assert!(matches!(
        register(&f, 1, Some(APPROVAL_SERIAL)),
        PhoneKeyRegistration::Stored(ConsentKeyRegistration::AlreadyRegistered, _)
    ));
    assert!(matches!(
        register(&f, 2, Some("b0b")),
        PhoneKeyRegistration::Stored(ConsentKeyRegistration::Replaced, _)
    ));
    assert_eq!(offered(&f), Some(approval_key(2)));
    let kept: (String, String) = db(&f)
        .query_row(
            "SELECT android_serials, android_security_level FROM consent_keys",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        kept,
        (
            r#"["b0b","388"]"#.to_owned(),
            "trusted_environment".to_owned()
        ),
        "the new key's certificates replace those of the old one"
    );

    for proof in [None, Some(refused(Refusal::Unlocked, now_ms()))] {
        let f = Fixture::new();
        list_now(&f, OTHER_SERIAL);
        pair(&f, proof.as_ref());
        assert_eq!(
            register(&f, 1, Some(APPROVAL_SERIAL)),
            PhoneKeyRegistration::ProofNotAccepted
        );
        assert_eq!(offered(&f), None);
    }
}

#[test]
fn a_store_from_before_android_approval_keys_keeps_its_keys_and_an_older_build_refuses_it() {
    let root = temp_dir("android-approval-before");
    let phone = DeviceKeypair::generate().unwrap().public();
    let old = store_at_schema(&root, ANDROID_APPROVAL_KEY_SCHEMA - 1);
    let pairing = old
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                     device_class, ceremony_counter, attest_public_key, attest_counter, build_class)
                 VALUES (?1, 'local_verified', 1, '0', 'phone', 1, ?2, 9, 'production')",
                rusqlite::params![phone.to_hex(), [0x44_u8; 65].as_slice()],
            )?;
            conn.execute(
                "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms,
                     fleet_since_ms)
                 SELECT ?1, incarnation || ':1', ?2, 5, 5 FROM fed_identity",
                rusqlite::params![phone.to_hex(), approval_key(1).as_slice()],
            )?;
            conn.query_row("SELECT pairing_id FROM consent_keys", [], |row| {
                row.get::<_, String>(0)
            })
        })
        .unwrap();
    drop(old);

    let store = FedStore::open(&descriptor(&root)).unwrap();
    let key = store.consent_key(phone, &pairing).unwrap().unwrap();
    assert_eq!(key.as_bytes(), approval_key(1));
    assert_eq!(store.android_key_pairing(phone).unwrap(), None);
    store
        .android_install_list(&list_json(&[SERIAL]), now_ms())
        .unwrap();
    assert!(store.consent_key(phone, &pairing).unwrap().is_some());
    store
        .store
        .with_conn(|conn| {
            for damage in [
                "android_serials = 'not json', android_security_level = 'strong_box'",
                "android_serials = '[]'",
                "android_security_level = 'strong_box'",
                "android_serials = '[]', android_security_level = 'software'",
            ] {
                let update = format!("UPDATE consent_keys SET {damage}");
                assert!(conn.execute(&update, []).is_err(), "{damage}");
            }
            Ok(())
        })
        .unwrap();
    drop(store);

    let older = open_sqlite(&descriptor(&root)).unwrap();
    let known =
        MIGRATIONS.partition_point(|migration| migration.version < ANDROID_APPROVAL_KEY_SCHEMA);
    let opened = older.migrate("fed", &MIGRATIONS[..known]).unwrap();
    assert!(opened.store_ahead());
    drop(older);
    std::fs::remove_dir_all(&root).ok();
}
