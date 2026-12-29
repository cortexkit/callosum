// A tombstone the store refuses permanently must not wedge rendezvous. Such a
// record is still enforced in memory, is not retried, and reports itself as
// settled so the control session acknowledges it; otherwise the server
// redelivers it and the session fails on every reconnect.

use super::*;

fn retry_queue(router: &AcceptRouter, peer: PublicKey) -> Option<VecDeque<LocalTombstoneRecord>> {
    router
        .inner
        .tombstone_retries
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&peer)
        .map(|queue| queue.iter().map(|(record, _, _)| record.clone()).collect())
}

#[tokio::test(start_paused = true)]
async fn reissued_tombstone_for_a_stored_generation_settles_without_retry_and_keeps_the_first() {
    let root = temp_dir("tombstone-reissued-settles");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let router = AcceptRouter::new(Arc::clone(&store));
    let peers = Arc::new(StdMutex::new(HashMap::new()));
    let shutdown = CancellationToken::new();
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 3, 10);
    let mut reissued = first.clone();
    reissued.issued_at_ms = DecimalString::from(200);

    assert!(apply_tombstone_inner(&store, &peers, &router, &shutdown, &first, None, None).await);
    assert!(
        apply_tombstone_inner(&store, &peers, &router, &shutdown, &reissued, None, None).await,
        "a conflicting re-issue is a permanent refusal: it must settle so it can be acknowledged"
    );
    tokio::task::yield_now().await;
    assert_eq!(
        retry_queue(&router, peer),
        None,
        "retrying a permanent refusal can never succeed, so no retry may be armed"
    );
    assert_eq!(
        store.rdv_tombstones(peer).unwrap(),
        vec![first.clone()],
        "the first stored tombstone must be kept"
    );
    assert!(store.rdv_is_tombstoned(peer).unwrap());
    assert!(
        router.transiently_tombstoned(peer),
        "the refused re-issue must stay enforced in memory"
    );
    assert!(
        apply_tombstone_inner(&store, &peers, &router, &shutdown, &first, None, None).await,
        "an exact replay of the stored tombstone stays idempotent"
    );

    shutdown.cancel();
    drop(router);
    drop(peers);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn queued_retry_stops_once_the_store_refuses_its_record_permanently() {
    let root = temp_dir("tombstone-retry-permanent-refusal");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let router = AcceptRouter::new(Arc::clone(&store));
    let peers = Arc::new(StdMutex::new(HashMap::new()));
    let shutdown = CancellationToken::new();
    let peer = DeviceKeypair::generate().unwrap().public();
    let first = supersession_tombstone_for_retry_test(peer, "enrollment-1", 3, 10);
    let mut reissued = first.clone();
    reissued.issued_at_ms = DecimalString::from(200);

    store.fault_hooks().arm(FaultPoint::RdvAppendTombstone);
    assert!(
        !apply_tombstone_inner(&store, &peers, &router, &shutdown, &reissued, None, None).await,
        "a storage failure is not settled and must arm the retry"
    );
    tokio::task::yield_now().await;
    assert_eq!(retry_queue(&router, peer), Some(VecDeque::new()));

    // While the retry sleeps, the original record for the same generation
    // becomes durable, so the queued re-issue now conflicts with it.
    store.rdv_append_tombstone(&first).unwrap();
    advance_one_roster_retry(&router).await;

    assert_eq!(
        retry_queue(&router, peer),
        None,
        "a retry that meets a permanent refusal must stop and release its queue"
    );
    assert_eq!(store.rdv_tombstones(peer).unwrap(), vec![first]);
    assert!(
        router.transiently_tombstoned(peer),
        "the dropped record's in-memory refusal must stay in force"
    );

    shutdown.cancel();
    drop(router);
    drop(peers);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(start_paused = true)]
async fn unusable_supersession_generation_is_logged_and_enforced_as_permanent() {
    crate::rdv_control::install_test_logger();
    let root = temp_dir("tombstone-unusable-supersession");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let router = AcceptRouter::new(Arc::clone(&store));
    let peers = Arc::new(StdMutex::new(HashMap::new()));
    let shutdown = CancellationToken::new();
    let peer = DeviceKeypair::generate().unwrap().public();
    let mut record = supersession_tombstone_for_retry_test(peer, "enrollment-1", 3, 10);
    record.supersession_generation = Some(DecimalString::new("18446744073709551616").unwrap());
    let mark = crate::rdv_control::install_test_logger();

    assert!(
        apply_tombstone_inner(&store, &peers, &router, &shutdown, &record, None, None).await,
        "the store refuses the malformed record permanently, so it settles"
    );
    let fingerprint = peer.fingerprint();
    assert!(
        crate::rdv_control::test_records_since(mark)
            .iter()
            .any(|line| line.target == "runtime"
                && line.level == tracing::Level::ERROR
                && line.message.contains(&fingerprint)
                && line.message.contains("unusable supersession generation")),
        "an unparseable supersession generation must be logged, not silently dropped"
    );
    assert!(
        router.transiently_tombstoned(peer),
        "the record is enforced as a permanent tombstone in memory"
    );
    assert_eq!(retry_queue(&router, peer), None);
    assert!(store.rdv_tombstones(peer).unwrap().is_empty());

    shutdown.cancel();
    drop(router);
    drop(peers);
    drop(store);
    std::fs::remove_dir_all(root).ok();
}
