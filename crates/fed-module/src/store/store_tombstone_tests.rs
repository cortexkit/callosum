// How `rdv_append_tombstone_classified` settles a tombstone against the row
// already stored for its public key and revoke generation. A replay of the
// same payload is idempotent however the stored JSON happens to be spelled; a
// different payload is a permanent conflict that keeps the first stored row;
// a malformed record is a permanent refusal; only storage failures are errors.

use super::*;

fn stored_record_json(store: &FedStore, peer: PublicKey) -> Vec<String> {
    store
        .store
        .with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT record_json FROM rdv_tombstones
                  WHERE x25519_pubkey_hex = ?1 ORDER BY rowid",
            )?;
            let rows = statement
                .query_map([peer.to_hex()], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn overwrite_record_json(store: &FedStore, peer: PublicKey, record_json: &str) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE rdv_tombstones SET record_json = ?2 WHERE x25519_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex(), record_json],
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn replay_of_the_same_payload_is_idempotent_whatever_the_stored_json_spelling() {
    let dir = temp_dir("tombstone-identity-replay");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let record = supersession_tombstone(peer, 3, Some(7), "enrollment");
    assert_eq!(
        store.rdv_append_tombstone_classified(&record).unwrap(),
        TombstoneAppend::Stored
    );

    // The same payload spelled differently: members in another order, plus a
    // member a later build might write by default. Neither changes which
    // tombstone the row records.
    let respelled = format!(
        r#"{{"issued_at_ms":"{}","supersession_generation":"7","generation":"3","future_member":null,"enrollment_id":"enrollment","x25519_pubkey_hex":"{}"}}"#,
        record.issued_at_ms.as_str(),
        peer.to_hex()
    );
    overwrite_record_json(&store, peer, &respelled);

    assert_eq!(
        store.rdv_append_tombstone_classified(&record).unwrap(),
        TombstoneAppend::Stored,
        "a replay of the stored payload must be idempotent, not a byte-level conflict"
    );
    store.rdv_append_tombstone(&record).unwrap();
    assert_eq!(
        stored_record_json(&store, peer),
        vec![respelled],
        "an idempotent replay must not write a second row or rewrite the first"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn different_payload_for_the_same_generation_is_a_permanent_conflict_keeping_the_first_row() {
    let dir = temp_dir("tombstone-identity-conflict");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = supersession_tombstone(peer, 3, Some(7), "enrollment");
    store.rdv_append_tombstone(&first).unwrap();
    let stored = stored_record_json(&store, peer);

    let mut reissued = first.clone();
    reissued.issued_at_ms = fed_core::rdv::DecimalString::from(2_000);
    let mut other_enrollment = first.clone();
    other_enrollment.enrollment_id = "other-enrollment".into();
    let mut other_supersession = first.clone();
    other_supersession.supersession_generation = Some(fed_core::rdv::DecimalString::from(8));
    let mut legacy = first.clone();
    legacy.supersession_generation = None;
    for (case, conflicting) in [
        ("new issued_at_ms", reissued),
        ("different enrollment_id", other_enrollment),
        ("different supersession_generation", other_supersession),
        ("supersession_generation dropped", legacy),
    ] {
        assert_eq!(
            store.rdv_append_tombstone_classified(&conflicting).unwrap(),
            TombstoneAppend::Refused(TombstoneRefusal::Conflict),
            "{case}: a different payload for a stored generation is a permanent conflict"
        );
        let error = store.rdv_append_tombstone(&conflicting).unwrap_err();
        assert!(
            error.to_string().contains("conflicting tombstone payload"),
            "{case}: the unclassified append still fails closed: {error}"
        );
    }
    assert_eq!(
        stored_record_json(&store, peer),
        stored,
        "the first stored tombstone must be kept unchanged"
    );
    assert_eq!(store.rdv_tombstones(peer).unwrap(), vec![first]);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn write_transaction_recheck_classifies_like_the_fast_path() {
    // Drives the in-transaction half directly, as if another writer stored
    // the first record after the fast-path lookup found nothing.
    let dir = temp_dir("tombstone-identity-recheck");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = supersession_tombstone(peer, 3, Some(7), "enrollment");
    store.rdv_append_tombstone(&first).unwrap();
    let mut reissued = first.clone();
    reissued.issued_at_ms = fed_core::rdv::DecimalString::from(2_000);

    let recheck = |record: &LocalTombstoneRecord| {
        let record_json = serde_json::to_string(record).unwrap();
        with_maybe_write_transaction(&store, |tx| {
            store.insert_tombstone_tx(tx, record, &record_json, Some(7), 1)
        })
        .map(|(outcome, outbox_inserted)| {
            assert!(
                !outbox_inserted,
                "a replay or conflict must not enqueue a removal"
            );
            outcome
        })
    };
    let commits = store.durable_transaction_commit_count();
    assert_eq!(
        recheck(&reissued).unwrap(),
        TombstoneAppend::Refused(TombstoneRefusal::Conflict),
        "a conflict found under the write lock must be the same permanent refusal"
    );
    assert_eq!(recheck(&first).unwrap(), TombstoneAppend::Stored);
    assert_eq!(
        store.durable_transaction_commit_count(),
        commits,
        "settling against an existing row must not commit a write"
    );
    assert_eq!(store.rdv_tombstones(peer).unwrap(), vec![first]);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn malformed_tombstone_is_a_permanent_refusal_and_storage_faults_stay_errors() {
    let dir = temp_dir("tombstone-identity-invalid");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let overflow = fed_core::rdv::DecimalString::new("18446744073709551616").unwrap();

    let mut bad_generation = supersession_tombstone(peer, 1, Some(2), "enrollment");
    bad_generation.generation = overflow.clone();
    let mut bad_supersession = supersession_tombstone(peer, 1, Some(2), "enrollment");
    bad_supersession.supersession_generation = Some(overflow);
    let missing_enrollment = supersession_tombstone(peer, 1, Some(2), "");
    for (case, record) in [
        ("generation overflow", bad_generation),
        ("supersession_generation overflow", bad_supersession),
        ("supersession without enrollment_id", missing_enrollment),
    ] {
        assert!(
            matches!(
                store.rdv_append_tombstone_classified(&record).unwrap(),
                TombstoneAppend::Refused(TombstoneRefusal::Invalid(_))
            ),
            "{case}: a malformed record is a permanent refusal"
        );
        assert!(store.rdv_append_tombstone(&record).is_err(), "{case}");
    }
    assert!(store.rdv_tombstones(peer).unwrap().is_empty());

    store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
    assert!(
        store
            .rdv_append_tombstone_classified(&supersession_tombstone(peer, 1, Some(2), "e"))
            .is_err(),
        "a storage failure must stay an error so the caller retries it"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
