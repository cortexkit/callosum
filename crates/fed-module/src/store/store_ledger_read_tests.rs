// Serving-ledger reads beside the writer, the capped lookup's query plan, and
// audit rows written in a ledger record's own transaction.

use super::*;
use std::{
    sync::{atomic::AtomicUsize, mpsc},
    thread,
    time::Duration,
};

const PEER: &str = "peer-ledger-read";
const INC: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

fn effect(seq: u64) -> EffectRef {
    EffectRef {
        incarnation: INC.to_string(),
        seq,
    }
}

fn admit(store: &FedStore, effect: &EffectRef) {
    let result = store
        .ledger_admit_typed(PEER, effect, 4096, 1_000, u64::MAX, 0, None, &mut || true)
        .unwrap();
    assert_eq!(result.decision, LedgerAdmitDecision::Admit);
}

fn audit_event(seq: u64, decision: &str) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: 1,
        peer_fingerprint: PEER.to_string(),
        incarnation: INC.to_string(),
        seq,
        module: "stub".to_string(),
        tool: "stub_echo".to_string(),
        decision: decision.to_string(),
        outcome: None,
        duration_ms: None,
        detail: None,
    }
}

fn decisions(store: &FedStore, seq: u64) -> Vec<String> {
    store
        .store
        .with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT decision FROM fed_audit WHERE incarnation = ?1 AND seq = ?2
                 ORDER BY row_id ASC",
            )?;
            let rows = statement
                .query_map(rusqlite::params![INC, seq as i64], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>();
            rows
        })
        .unwrap()
}

#[test]
fn ledger_lookup_does_not_wait_for_a_writer_transaction() {
    let dir = temp_dir("ledger-lookup-beside-writer");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    admit(&store, &effect(1));
    store
        .ledger_record(PEER, &effect(1), "response", b"ok", false, 0)
        .unwrap();

    // Park the next ledger write inside its transaction. While it is parked
    // it holds the writer connection, as a commit's fsync would.
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    store
        .fault_hooks()
        .arm_callback(FaultPoint::BeforeLedgerCommit, move || {
            entered_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(30));
        });
    let writer = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            store.ledger_admit_typed(
                PEER,
                &effect(2),
                4096,
                1_000,
                u64::MAX,
                0,
                None,
                &mut || true,
            )
        })
    };
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the writer must park inside its transaction");

    let (answer_tx, answer_rx) = mpsc::channel();
    let reader = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            let recorded = store.ledger_lookup(PEER, &effect(1));
            let uncommitted = store.ledger_lookup(PEER, &effect(2));
            let _ = answer_tx.send((recorded, uncommitted));
        })
    };
    let answers = answer_rx.recv_timeout(Duration::from_secs(30));
    release_tx.send(()).ok();
    writer.join().unwrap().ok();
    reader.join().unwrap();

    let (recorded, uncommitted) =
        answers.expect("ledger_lookup waited for the writer connection's transaction");
    assert_eq!(
        recorded.unwrap(),
        LedgerAnswer::Recorded {
            binary: false,
            kind: "response".to_string(),
            body: b"ok".to_vec(),
        }
    );
    assert_eq!(
        uncommitted.unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: true,
        },
        "a reader sees only committed rows"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

// Effect-status lists from a reconnecting origin call the capped lookup once
// per effect, so it must not queue behind ledger and audit commits either.
#[test]
fn capped_lookup_does_not_wait_for_a_writer_transaction() {
    let dir = temp_dir("capped-lookup-beside-writer");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    admit(&store, &effect(1));
    store
        .ledger_record(PEER, &effect(1), "response", b"ok", false, 0)
        .unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    store
        .fault_hooks()
        .arm_callback(FaultPoint::BeforeLedgerCommit, move || {
            entered_tx.send(()).unwrap();
            // Parked until the test releases it (or drops the sender).
            let _ = release_rx.recv();
        });
    let writer = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            store.ledger_admit_typed(
                PEER,
                &effect(2),
                4096,
                1_000,
                u64::MAX,
                0,
                None,
                &mut || true,
            )
        })
    };
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the writer must park inside its transaction");

    let (answer_tx, answer_rx) = mpsc::channel();
    let reader = {
        let store = Arc::clone(&store);
        thread::spawn(move || {
            let recorded = store.ledger_lookup_capped(PEER, &effect(1), 4096);
            let uncommitted = store.ledger_lookup_capped(PEER, &effect(2), 4096);
            let _ = answer_tx.send((recorded, uncommitted));
        })
    };
    // The writer stays parked until this wait ends, so a lookup queued
    // behind it can only time out here.
    let answers = answer_rx.recv_timeout(Duration::from_secs(30));
    release_tx.send(()).ok();
    writer.join().unwrap().ok();
    reader.join().unwrap();

    let (recorded, uncommitted) =
        answers.expect("ledger_lookup_capped waited for the writer connection's transaction");
    assert!(
        matches!(
            recorded.unwrap(),
            CappedLedgerAnswer::Recorded { ref kind, .. } if kind == "response"
        ),
        "the recorded row is answered"
    );
    assert_eq!(
        uncommitted.unwrap(),
        CappedLedgerAnswer::NotFound {
            ledger_complete: true,
        },
        "a reader sees only committed rows"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn capped_lookup_measures_the_body_without_loading_it() {
    // SQLite marks a column read that only feeds length() with this flag and
    // then reads the length from the record header (sqliteInt.h).
    const OPFLAG_LENGTHARG: i64 = 0x40;
    let dir = temp_dir("capped-lookup-plan");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let program: Vec<(String, i64)> = store
        .store
        .with_conn(|conn| {
            let mut statement = conn.prepare(&format!("EXPLAIN {LEDGER_LOOKUP_CAPPED_SQL}"))?;
            let rows = statement
                .query_map(rusqlite::params![PEER, INC, 1i64, 4096i64], |row| {
                    Ok((row.get::<_, String>(1)?, row.get::<_, i64>(6)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })
        .unwrap();
    assert!(
        !program.iter().any(|(opcode, _)| opcode == "Cast"),
        "a cast forces SQLite to load the whole outcome body: {program:?}"
    );
    let length_only_reads = program
        .iter()
        .filter(|(opcode, p5)| opcode == "Column" && p5 & OPFLAG_LENGTHARG != 0)
        .count();
    assert_eq!(
        length_only_reads, 2,
        "both body-length checks must read the length without the body: {program:?}"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn audited_records_and_ordinary_appends_share_one_intact_chain() {
    let dir = temp_dir("audited-record-chain");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let wakes = Arc::new(AtomicUsize::new(0));
    {
        let wakes = Arc::clone(&wakes);
        store.register_audit_prune_wake(move || {
            wakes.fetch_add(1, Ordering::SeqCst);
        });
    }

    for seq in 1..=3 {
        store.append_audit(&audit_event(seq, "fed_busy")).unwrap();
        admit(&store, &effect(seq));
        store
            .ledger_record_audited(
                store.ledger_test_peer_key(PEER).unwrap(), PEER,
                &effect(seq),
                "response",
                b"ok",
                false,
                0,
                &[audit_event(seq, "allowed"), audit_event(seq, "settled")],
            )
            .unwrap();
        store
            .append_audit_batch(&[audit_event(seq, "replayed")])
            .unwrap();
        assert_eq!(
            decisions(&store, seq),
            vec!["fed_busy", "allowed", "settled", "replayed"],
            "allowed precedes settled, in commit order with ordinary appends"
        );
    }
    assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
    // Pruner wakes are batched: the first committed append wakes it, then one
    // wake per 512 appended rows. These 12 rows are all inside the first batch.
    assert_eq!(wakes.load(Ordering::SeqCst), 1);

    // A record that fails writes none of its audit rows, and wakes nothing.
    admit(&store, &effect(4));
    store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
    assert!(store
        .ledger_record_audited(
            store.ledger_test_peer_key(PEER).unwrap(), PEER,
            &effect(4),
            "response",
            b"ok",
            false,
            0,
            &[audit_event(4, "allowed"), audit_event(4, "settled")],
        )
        .is_err());
    assert!(decisions(&store, 4).is_empty());
    assert_eq!(
        store.ledger_lookup(PEER, &effect(4)).unwrap(),
        LedgerAnswer::NotFound {
            ledger_complete: false,
        },
        "the failed record leaves the admitted row in place"
    );
    assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        1,
        "a failed record wakes nothing"
    );

    // Audited records count both of their rows toward the batch. 12 rows so
    // far, so the 250th two-row record is the one that reaches 512.
    for seq in 100..349 {
        admit(&store, &effect(seq));
        store
            .ledger_record_audited(
                store.ledger_test_peer_key(PEER).unwrap(), PEER,
                &effect(seq),
                "response",
                b"ok",
                false,
                0,
                &[audit_event(seq, "allowed"), audit_event(seq, "settled")],
            )
            .unwrap();
    }
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        1,
        "510 rows stay in the first batch"
    );
    admit(&store, &effect(349));
    store
        .ledger_record_audited(
            store.ledger_test_peer_key(PEER).unwrap(), PEER,
            &effect(349),
            "response",
            b"ok",
            false,
            0,
            &[audit_event(349, "allowed"), audit_event(349, "settled")],
        )
        .unwrap();
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        2,
        "the record that reaches 512 rows wakes the pruner"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A damaged hash on the newest audit row must not refuse the audited ledger
/// commit that records a call's outcome: the outcome and its rows commit,
/// chained from the damaged value as stored, and pruning later preserves the
/// damaged row as a break and leaves an intact chain behind it.
#[test]
fn a_damaged_newest_audit_hash_does_not_block_an_audited_record() {
    let dir = temp_dir("audited-record-damaged-tail");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store.append_audit(&audit_event(1, "fed_busy")).unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute("UPDATE fed_audit SET row_hash = x'ff' WHERE row_id = 1", [])?;
            Ok(())
        })
        .unwrap();
    admit(&store, &effect(1));
    store
        .ledger_record_audited(
            store.ledger_test_peer_key(PEER).unwrap(),
            PEER,
            &effect(1),
            "response",
            b"ok",
            false,
            0,
            &[audit_event(1, "allowed"), audit_event(1, "settled")],
        )
        .unwrap();
    assert_eq!(decisions(&store, 1), vec!["fed_busy", "allowed", "settled"]);
    let outcome = store
        .fed_audit_prune_batch(i64::MAX, 1_000_000, 750_000, 1, None)
        .unwrap();
    assert_eq!(outcome.chain_broken_at, Some(1));
    assert!(outcome.break_preserved);
    assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A failed audited ledger commit counts as an audit write failure for
/// health, and the next one that commits clears it.
#[test]
fn a_failed_audited_record_is_reported_as_an_audit_write_failure() {
    let dir = temp_dir("audited-record-write-health");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let record = |seq: u64| {
        store.ledger_record_audited(
            store.ledger_test_peer_key(PEER).unwrap(),
            PEER,
            &effect(seq),
            "response",
            b"ok",
            false,
            0,
            &[audit_event(seq, "allowed"), audit_event(seq, "settled")],
        )
    };
    admit(&store, &effect(1));
    store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
    assert!(record(1).is_err());
    let health = store.audit_write_health();
    assert_eq!((health.failed_commits, health.failing), (1, true));
    assert!(store.audit_rows_unrecorded());
    record(1).unwrap();
    let health = store.audit_write_health();
    assert_eq!((health.failed_commits, health.failing), (1, false));
    assert!(!store.audit_rows_unrecorded());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn audited_record_commits_once() {
    let dir = temp_dir("audited-record-commits");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    admit(&store, &effect(1));
    let peer_key = store.ledger_test_peer_key(PEER).unwrap();
    let commits = store.count_writer_commits();
    store
        .ledger_record_audited(
            peer_key, PEER,
            &effect(1),
            "response",
            b"ok",
            false,
            0,
            &[audit_event(1, "allowed"), audit_event(1, "settled")],
        )
        .unwrap();
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
