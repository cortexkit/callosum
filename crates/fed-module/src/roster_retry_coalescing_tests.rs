// How failed roster transitions queue behind the retry that already owns a
// peer's key: a request that observed the same durable predecessor as the
// newest queued one replaces it, and nothing else is merged or reordered.

use super::*;

fn retry_request(
    desired_version: u64,
    predecessor_version: u64,
    freshness_generation: Option<u64>,
) -> RosterRetryRequest {
    RosterRetryRequest {
        desired: RosterEntry::local(LocalTrust::Revoked, desired_version),
        expected_predecessor: Some(RosterEntry::local(
            LocalTrust::Verified,
            predecessor_version,
        )),
        freshness_generation,
    }
}

fn queued(router: &AcceptRouter, peer: PublicKey) -> Vec<(u64, u64, Option<u64>)> {
    router
        .inner
        .roster_retries
        .lock()
        .unwrap()
        .get(&peer)
        .expect("active retry queue")
        .iter()
        .map(|request| {
            (
                request.desired.roster_version,
                request
                    .expected_predecessor
                    .as_ref()
                    .map_or(0, |entry| entry.roster_version),
                request.freshness_generation,
            )
        })
        .collect()
}

#[tokio::test]
async fn roster_retries_with_the_same_predecessor_keep_only_the_latest_request() {
    let (root, shared) = catalog_test_shared("roster-retry-coalescing", Vec::new());
    let router = AcceptRouter::new(Arc::clone(&shared.store));
    let peer = DeviceKeypair::generate().unwrap().public();

    assert!(
        router.enqueue_roster_retry(peer, retry_request(10, 1, None)),
        "the first request becomes the active owner"
    );
    assert!(queued(&router, peer).is_empty());

    for desired in 11..=20 {
        assert!(!router.enqueue_roster_retry(peer, retry_request(desired, 1, None)));
    }
    assert_eq!(
        queued(&router, peer),
        vec![(20, 1, None)],
        "ten transitions from one outage leave one queued request, the latest"
    );

    assert!(!router.enqueue_roster_retry(peer, retry_request(21, 1, Some(7))));
    assert!(!router.enqueue_roster_retry(peer, retry_request(22, 1, None)));
    assert_eq!(
        queued(&router, peer),
        vec![(22, 1, Some(7))],
        "a replaced request's freshness mark is kept when the later one has none"
    );
    assert!(!router.enqueue_roster_retry(peer, retry_request(23, 1, Some(8))));
    assert_eq!(queued(&router, peer), vec![(23, 1, Some(8))]);

    assert!(!router.enqueue_roster_retry(peer, retry_request(30, 2, None)));
    assert!(!router.enqueue_roster_retry(peer, retry_request(31, 1, None)));
    assert_eq!(
        queued(&router, peer),
        vec![(23, 1, Some(8)), (30, 2, None), (31, 1, None)],
        "only the newest queued request is replaced, so order is kept"
    );

    router.finish_roster_retries(peer);
    assert!(router.inner.roster_retries.lock().unwrap().is_empty());
    shared.shutdown.cancel();
    std::fs::remove_dir_all(root).ok();
}
