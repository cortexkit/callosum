// Reachable-time claims and the confirmed-watermark cache.
//
// A ledger write claims the peer's pending reachable time before its
// transaction starts and gives back what its commit did not spend, without
// holding the reachability lock across the transaction. The unconfirmed
// watermark fallback answers from its cache before it reads ledger metadata.

use super::*;
use std::{sync::mpsc, thread, time::Duration};

#[test]
fn a_ledger_write_does_not_hold_the_reachability_lock_across_its_transaction() {
    let (store, dir) = temp_store("claim-unlocked");
    let reachability = frozen_reachability(Arc::clone(&store), "peer-claim", 100);
    let (second_tx, second_rx) = mpsc::channel();
    let (claimed, second) = reachability
        .accrue_within_committed(
            |claimed| {
                // A second ledger write for the same peer starts while this
                // one is still inside its transaction.
                let other = Arc::clone(&reachability);
                thread::spawn(move || {
                    let result = other
                        .accrue_within_committed(Ok::<u64, cortexkit_store::StoreError>, |_| true);
                    let _ = second_tx.send(result);
                });
                let second = second_rx.recv_timeout(Duration::from_secs(30));
                Ok::<_, cortexkit_store::StoreError>((claimed, second))
            },
            |_| true,
        )
        .unwrap();
    assert_eq!(claimed, 100, "the first write claims all pending time");
    assert_eq!(
        second
            .expect("the second write waited for the first one's transaction")
            .unwrap(),
        0,
        "the second write must not spend time the first write already claimed"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_write_that_does_not_commit_returns_its_claimed_time() {
    let (store, dir) = temp_store("claim-returned");
    let reachability = frozen_reachability(Arc::clone(&store), "peer-claim", 100);
    let failed = reachability.accrue_within_committed(
        |claimed| {
            assert_eq!(claimed, 100);
            Err::<u64, _>(cortexkit_store::StoreError::Backend("rolled back".into()))
        },
        |_| true,
    );
    assert!(failed.is_err());
    let uncommitted =
        reachability.accrue_within_committed(Ok::<u64, cortexkit_store::StoreError>, |_| false);
    assert_eq!(
        uncommitted.unwrap(),
        100,
        "a failed write gave its claim back"
    );
    let spent =
        reachability.accrue_within_committed(Ok::<u64, cortexkit_store::StoreError>, |_| true);
    assert_eq!(
        spent.unwrap(),
        100,
        "an uncommitted write gave its claim back"
    );
    let after =
        reachability.accrue_within_committed(Ok::<u64, cortexkit_store::StoreError>, |_| true);
    assert_eq!(after.unwrap(), 0, "a committed write spent its claim");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_cached_confirmation_answers_without_reading_ledger_metadata() {
    let (store, dir) = temp_store("watermark-cache-first");
    let peer = "peer-watermark";
    hold_ledger_state(&store, peer);
    // Admission folds a call's watermark into its own transaction; this
    // stands in for that fold.
    store
        .ledger_note_confirmed_watermark(peer, &effect(INCARNATION, 5))
        .unwrap();
    let retention = LedgerRetention::new(Arc::clone(&store), peer.to_string(), 100);
    let reads = || {
        retention
            .meta_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };

    retention.note_watermark_if_unconfirmed(&effect(INCARNATION, 5));
    assert_eq!(reads(), 1, "an unknown watermark is read from the store");
    retention.note_watermark_if_unconfirmed(&effect(INCARNATION, 5));
    retention.note_watermark_if_unconfirmed(&effect(INCARNATION, 3));
    assert_eq!(
        reads(),
        1,
        "a watermark at or below the cached confirmation needs no read"
    );

    retention.note_watermark_if_unconfirmed(&effect(INCARNATION, 6));
    assert_eq!(reads(), 2, "a higher watermark is read again");
    assert_eq!(
        store
            .ledger_meta_get(peer, INCARNATION)
            .unwrap()
            .and_then(|meta| meta.confirmed_watermark_seq),
        Some(6),
        "an unconfirmed watermark is still taken in"
    );
    retention.note_watermark_if_unconfirmed(&effect(INCARNATION, 6));
    assert_eq!(reads(), 2, "taking it in cached its confirmation");
    std::fs::remove_dir_all(dir).ok();
}
