// The typed store errors, the checked integer conversions beside SQLite, and
// the recovery policy for the store's own lock helpers.

use super::*;

fn open(tag: &str) -> (std::path::PathBuf, FedStore) {
    let dir = temp_dir(tag);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    (dir, store)
}

fn audit_event(ts_unix_ms: u64, seq: u64, duration_ms: Option<u64>) -> AuditEvent {
    AuditEvent {
        ts_unix_ms,
        peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
        incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
        seq,
        module: "stub".to_string(),
        tool: "stub_echo".to_string(),
        decision: "allowed".to_string(),
        outcome: None,
        duration_ms,
        detail: None,
    }
}

/// A store failure's domain, as a caller reads it after `with_conn` wrapped the
/// rusqlite error text in `StoreError::Backend`.
fn failed_domain(error: &StoreError) -> Option<StoreDomain> {
    store_error_domain(error)
}

#[test]
fn an_audit_value_past_the_signed_range_is_refused_instead_of_stored_negative() {
    let (dir, store) = open("audit-range");
    // The largest value the column holds is stored as it is.
    store
        .append_audit(&audit_event(i64::MAX as u64, 1, Some(i64::MAX as u64)))
        .unwrap();
    assert_eq!(stored_audit_rows(&dir).len(), 1);

    // One past it would wrap to a negative number, so the append refuses and
    // writes nothing, leaving the chain at its single verified row.
    let error = store
        .append_audit(&audit_event(i64::MAX as u64 + 1, 2, None))
        .unwrap_err();
    assert_eq!(failed_domain(&error), Some(StoreDomain::Audit), "{error}");
    assert!(
        error.to_string().contains("ts_unix_ms exceeds SQLite INTEGER"),
        "{error}"
    );
    assert_eq!(stored_audit_rows(&dir).len(), 1);
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        AuditChainState::Intact
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn an_audit_duration_past_the_signed_range_is_refused_too() {
    let (dir, store) = open("audit-duration-range");
    let error = store
        .append_audit_batch(&[audit_event(1, 1, Some(u64::MAX))])
        .unwrap_err();
    assert_eq!(failed_domain(&error), Some(StoreDomain::Audit), "{error}");
    assert!(stored_audit_rows(&dir).is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn ledger_writes_accept_the_largest_seq_and_refuse_one_past_it() {
    let (dir, store) = open("ledger-seq-range");
    let peer = "peer-seq-range";
    let incarnation = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";
    let watermark = |seq: u64| EffectRef {
        incarnation: incarnation.to_string(),
        seq,
    };
    // A watermark is recorded only for an incarnation with ledger state.
    store
        .ledger_meta_set(peer, incarnation, &crate::store::LedgerMeta::default())
        .unwrap();

    // The boundary itself fits the column.
    store
        .ledger_note_confirmed_watermark(peer, &watermark(i64::MAX as u64))
        .unwrap();
    // One past it would wrap into a negative seq, so the write is refused.
    let error = store
        .ledger_note_confirmed_watermark(peer, &watermark(i64::MAX as u64 + 1))
        .unwrap_err();
    assert_eq!(
        failed_domain(&error),
        Some(StoreDomain::ServingLedger),
        "{error}"
    );
    assert!(
        error.to_string().contains("exceeds SQLite INTEGER"),
        "{error}"
    );
    // One that would wait for a later write is refused at once, or it would
    // make that write fail.
    assert!(store
        .ledger_defer_confirmed_watermark(peer, &watermark(i64::MAX as u64 + 1))
        .is_err());
    store
        .ledger_meta_set(peer, incarnation, &crate::store::LedgerMeta::default())
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_failure_in_each_domain_names_that_domain_instead_of_the_ledger() {
    // Each helper's message carries its own domain, so a caller can tell the
    // structures apart without matching the trailing words.
    let cases = [
        (
            StoreDomain::Roster,
            domain_error(StoreDomain::Roster, "roster_version overflow"),
        ),
        (
            StoreDomain::Authority,
            domain_error(StoreDomain::Authority, "authority_version overflow"),
        ),
        (
            StoreDomain::ServingLedger,
            counter_error("row_count underflow"),
        ),
        (
            StoreDomain::Audit,
            audit_sql_value(u64::MAX, "seq").unwrap_err(),
        ),
        (
            StoreDomain::PeerKey,
            domain_error(StoreDomain::PeerKey, "key version"),
        ),
    ];
    for (domain, error) in cases {
        let error = StoreError::Backend(error.to_string());
        assert_eq!(
            store_error_domain(&error),
            Some(domain),
            "{domain:?}: {error}"
        );
        assert!(
            error.to_string().contains(domain.label()),
            "{domain:?}: {error}"
        );
    }
    assert_eq!(
        store_error_domain(&StoreError::Backend("disk full".to_string())),
        None
    );
}

/// A stored negative where an append writes only non-negative values cannot
/// be what was written, so the row is damaged: verification reports a break at
/// that row, which pruning then preserves, rather than a read error that
/// stops pruning with no evidence kept.
#[test]
fn a_stored_negative_audit_value_is_a_break_at_its_row() {
    let (dir, store) = open("audit-negative-row");
    store.append_audit(&audit_event(1, 1, None)).unwrap();
    drop(store);
    {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        conn.execute("UPDATE fed_audit SET ts_unix_ms = -1", [])
            .unwrap();
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        AuditChainState::BrokenAt { row_id: 1 }
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn an_audit_column_that_is_negative_fails_its_conversion() {
    // The read side of the check: a stored negative cannot be what an append
    // wrote, so it becomes a conversion failure naming the column.
    let error = audit_row_value(-1, 1, "ts_unix_ms").unwrap_err();
    assert!(
        matches!(error, rusqlite::Error::FromSqlConversionFailure(1, _, _)),
        "{error}"
    );
    assert!(
        error.to_string().contains("ts_unix_ms is negative"),
        "{error}"
    );
    assert_eq!(audit_row_value(0, 1, "ts_unix_ms").unwrap(), 0);
    assert_eq!(
        audit_row_value(i64::MAX, 1, "ts_unix_ms").unwrap(),
        i64::MAX as u64
    );
}

#[test]
fn a_poisoned_counter_cache_yields_the_next_value_instead_of_failing() {
    let (_dir, store) = open("poison-counter");
    let first = store.next_seq().unwrap();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = crate::lock_poison::lock(&store.seq);
        panic!("poison the seq counter");
    }));
    assert!(poisoned.is_err());
    // Every later mint keeps its meaning: the counters are replaced as a
    // whole, so the recovered state mints the following value.
    assert_eq!(store.next_seq().unwrap(), first + 1);
}

