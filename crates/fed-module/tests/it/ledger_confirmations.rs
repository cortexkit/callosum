use cortexkit_store::{StorageBackend, StorageDescriptor};
use fed_core::frame::{ConfirmedRange, EffectRef};
use fed_module::store::{CappedLedgerAnswer, FedStore, LedgerAnswer, LedgerRetentionResult};

const PEER: &str = "peer-confirmations";
const INC: &str = "11111111-1111-4111-8111-111111111111";

fn effect(incarnation: &str, seq: u64) -> EffectRef {
    EffectRef {
        incarnation: incarnation.into(),
        seq,
    }
}

fn fixture() -> (FedStore, std::path::PathBuf, StorageDescriptor) {
    // The counter keeps two fixtures in one test process apart. The clock
    // alone does not: macOS reports it in whole microseconds, so tests running
    // in parallel can read the same value and share a store directory, and the
    // second then fails to take the store lease.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fed-confirmations-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let descriptor = StorageDescriptor {
        module_id: format!("callosum-confirmations-{}", dir.display()),
        storage_namespace: dir.to_string_lossy().into_owned(),
        isolation: cortexkit_store::Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    (FedStore::open(&descriptor).unwrap(), dir, descriptor)
}

fn range(incarnation: &str, from: u64, to: u64) -> ConfirmedRange {
    ConfirmedRange {
        incarnation: incarnation.into(),
        from,
        to,
    }
}

fn recorded(store: &FedStore, incarnation: &str, seq: u64) {
    let item = effect(incarnation, seq);
    store
        .ledger_admit_typed(
            PEER,
            &item,
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    store
        .ledger_record(PEER, &item, "response", b"ok", false, 0)
        .unwrap();
}

#[test]
fn clipping_excludes_dead_ranges_and_preserves_zero_without_a_floor() {
    let (store, dir, _) = fixture();
    store
        .ledger_admit_typed(
            PEER,
            &effect(INC, 0),
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 0, 0)])
        .unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 0)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false
        }
    );
    // An absent expired_floor_seq uses the -1 sentinel in SQLite; it must not exclude seq 0.
    let other = "22222222-2222-4222-8222-222222222222";
    let watermark_only = "33333333-3333-4333-8333-333333333333";
    // A watermark or confirmed range for an incarnation this server never
    // admitted anything under writes no ledger state: with no rows there is
    // nothing to prune, and an admission folds its own watermark in later.
    store
        .ledger_note_confirmed_watermark(PEER, &effect(watermark_only, 10))
        .unwrap();
    assert!(store
        .ledger_meta_get(PEER, watermark_only)
        .unwrap()
        .is_none());
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(watermark_only, 0, 0)])
        .unwrap();
    assert!(store
        .ledger_meta_get(PEER, watermark_only)
        .unwrap()
        .is_none());
    store
        .ledger_admit_typed(
            PEER,
            &effect(other, 1),
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(other, 0, 0)])
        .unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(other, 0)).unwrap(),
        LedgerAnswer::Confirmed
    );
    recorded(&store, INC, 20);
    store
        .ledger_note_confirmed_watermark(PEER, &effect(INC, 20))
        .unwrap();
    store.ledger_prune_due(PEER, 0, 0).unwrap();
    recorded(&store, INC, 30);
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 1, 10)])
        .unwrap();
    let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM ledger_confirmed_ranges WHERE peer_fp = ?1 AND incarnation = ?2",
            rusqlite::params![PEER, INC],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "a range wholly beneath the floor must not take a slot"
    );
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 15, 30)])
        .unwrap();
    let stored: (i64, i64) = conn.query_row(
        "SELECT from_seq, to_seq FROM ledger_confirmed_ranges WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![PEER, INC], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    assert_eq!(
        stored,
        (21, 30),
        "the clipped range must retain its inclusive high-water endpoint"
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 19)).unwrap(),
        LedgerAnswer::Expired
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 21)).unwrap(),
        LedgerAnswer::Confirmed
    );
    assert!(matches!(
        store.ledger_lookup(PEER, &effect(INC, 30)).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn range_only_prune_preserves_orphan_and_floor_and_survives_restart() {
    let (store, dir, descriptor) = fixture();
    store
        .ledger_admit_typed(
            PEER,
            &effect(INC, 5),
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    for seq in 6..=10 {
        recorded(&store, INC, seq);
    }
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 6, 10)])
        .unwrap();
    assert!(matches!(
        store.ledger_lookup(PEER, &effect(INC, 7)).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));
    assert_eq!(
        store.ledger_prune_due(PEER, 99, 100).unwrap(),
        LedgerRetentionResult::Noop
    );
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 8)).unwrap(),
        LedgerAnswer::Recorded {
            binary: false,
            kind: "response".into(),
            body: b"ok".to_vec()
        }
    );
    assert!(matches!(
        store.ledger_prune_due(PEER, 100, 100).unwrap(),
        LedgerRetentionResult::Committed { pruned_rows: 5, .. }
    ));
    assert_eq!(store.ledger_usage(PEER).unwrap().row_count, 1);
    assert_eq!(
        store
            .ledger_meta_get(PEER, INC)
            .unwrap()
            .unwrap()
            .expired_floor_seq,
        None
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 7)).unwrap(),
        LedgerAnswer::Confirmed
    );
    assert_eq!(
        store
            .ledger_lookup_for_session(PEER, &effect(INC, 7), false)
            .unwrap(),
        LedgerAnswer::Expired
    );
    assert_eq!(
        store
            .ledger_lookup_capped(PEER, &effect(INC, 7), 1024)
            .unwrap(),
        CappedLedgerAnswer::Confirmed
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 5)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false
        }
    );
    assert_eq!(
        store
            .ledger_lookup_capped(PEER, &effect(INC, 5), 1024)
            .unwrap(),
        CappedLedgerAnswer::NotFound {
            ledger_complete: false
        }
    );
    assert_eq!(
        store.ledger_prune_due(PEER, 0, 100).unwrap(),
        LedgerRetentionResult::Noop
    );
    // The admitted row at seq 5 remains incomplete across the store reopen above.
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn watermark_owns_overlapping_rows_and_floor_evicts_only_after_prune() {
    let (store, dir, _) = fixture();
    recorded(&store, INC, 7);
    recorded(&store, INC, 11);
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 6, 10)])
        .unwrap();
    store
        .ledger_note_confirmed_watermark(PEER, &effect(INC, 10))
        .unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 6)).unwrap(),
        LedgerAnswer::Confirmed
    );
    assert!(matches!(
        store.ledger_prune_due(PEER, 100, 100).unwrap(),
        LedgerRetentionResult::Committed { pruned_rows: 1, .. }
    ));
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 7)).unwrap(),
        LedgerAnswer::Expired
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 8)).unwrap(),
        LedgerAnswer::Confirmed
    );
    assert_eq!(store.ledger_usage(PEER).unwrap().row_count, 1);
    store
        .ledger_note_confirmed_watermark(PEER, &effect(INC, 11))
        .unwrap();
    assert!(matches!(
        store.ledger_prune_due(PEER, 0, 100).unwrap(),
        LedgerRetentionResult::Committed { pruned_rows: 1, .. }
    ));
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 8)).unwrap(),
        LedgerAnswer::Expired
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn over_limit_frame_is_ignored_without_losing_existing_ranges() {
    let (store, dir, _) = fixture();
    store
        .ledger_admit_typed(
            PEER,
            &effect(INC, 200),
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    let first: Vec<_> = (0..64).map(|seq| range(INC, seq * 2, seq * 2)).collect();
    store.ledger_apply_confirmed_ranges(PEER, &first).unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 126)).unwrap(),
        LedgerAnswer::Confirmed
    );
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 128, 128)])
        .unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 128)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: true
        }
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 126)).unwrap(),
        LedgerAnswer::Confirmed
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn mixed_watermark_and_range_only_incarnations_prune_in_one_pass() {
    let (store, dir, _) = fixture();
    let other = "22222222-2222-4222-8222-222222222222";
    recorded(&store, INC, 7);
    recorded(&store, other, 7);
    store
        .ledger_note_confirmed_watermark(PEER, &effect(INC, 7))
        .unwrap();
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(other, 7, 7)])
        .unwrap();
    assert!(matches!(
        store.ledger_prune_due(PEER, 100, 100).unwrap(),
        LedgerRetentionResult::Committed { pruned_rows: 2, .. }
    ));
    assert_eq!(store.ledger_usage(PEER).unwrap().row_count, 0);
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 7)).unwrap(),
        LedgerAnswer::Expired
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(other, 7)).unwrap(),
        LedgerAnswer::Confirmed
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn admitted_orphan_splits_range_but_unminted_sequences_are_absorbed() {
    let (store, dir, _) = fixture();
    store
        .ledger_admit_typed(
            PEER,
            &effect(INC, 7),
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| {
            assert_eq!(
                result.decision,
                fed_module::store::LedgerAdmitDecision::Admit
            )
        })
        .unwrap();
    recorded(&store, INC, 10);
    store
        .ledger_apply_confirmed_ranges(PEER, &[range(INC, 6, 10)])
        .unwrap();
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 7)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false
        }
    );
    assert_eq!(
        store.ledger_lookup(PEER, &effect(INC, 8)).unwrap(),
        LedgerAnswer::Confirmed
    );
    let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let ranges = conn
        .prepare("SELECT from_seq, to_seq FROM ledger_confirmed_ranges ORDER BY from_seq")
        .unwrap()
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(ranges, vec![(6, 6), (8, 10)]);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
