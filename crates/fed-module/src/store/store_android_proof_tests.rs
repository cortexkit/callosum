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
        tests::{list_json, passed, refused, OTHER_SERIAL, SERIAL},
        CheckedProof, ProofState,
    },
    runtime::qr_pairing_tests::Fixture,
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
    for peer in [android, iphone] {
        store
            .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
    }
    store.android_put_list_for_test(now_ms(), &[OTHER_SERIAL]);
    assert_eq!(
        store.android_record_for_test(android, &passed(now_ms())),
        ProofState::Accepted
    );
    store
        .roster_set_attestation(iphone, Some(&iphone_key()))
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let text = String::from_utf8(artifact.bytes.clone()).unwrap();
    assert!(!text.contains("android"), "{text}");
    assert!(!text.contains(&hex::encode(passed(0).public_key.unwrap())));
    assert!(text.contains(&"44".repeat(65)));

    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let store = FedStore::open(&descriptor(&target)).unwrap();
    assert!(store
        .roster_entry(android)
        .unwrap()
        .unwrap()
        .effective_verified());
    assert_eq!(store.android_proof(android).unwrap(), None);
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
    assert!(!store.android_upkeep(now_ms()).unwrap().needed);
    drop(store);
    let _ = std::fs::remove_dir_all(&root);
}
