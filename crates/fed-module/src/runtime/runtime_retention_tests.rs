use super::*;

#[tokio::test]
#[ignore = "production-sized retention timing probe"]
async fn measure_worker_noop() {
    let root = temp_dir("worker-noop-measure");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    append_audit_retention_rows(&store, 480_000, unix_now_ms());
    let shutdown = CancellationToken::new();
    let start = std::time::Instant::now();
    for _ in 0..20 {
        let outcome =
            run_audit_retention_wake(&store, 2_592_000_000, 500_000, &shutdown, 8, None).await;
        assert!(!outcome.self_reschedule);
    }
    eprintln!(
        "480000 rows, 20 idle worker wakes: {:.3} ms/wake",
        start.elapsed().as_secs_f64() * 1000.0 / 20.0
    );
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn broken_audit_keeps_relay_retention_running_and_updates_gauge() {
    let root = temp_dir("broken-audit-relay-retention");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    append_audit_retention_rows(&store, 20, 1);
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])
        .unwrap();
    let health = Arc::new(HealthState::default());
    assert!(health.snapshot()["audit"]["effective_retention_ms"].is_null());
    let shutdown = CancellationToken::new();
    let wake = Arc::new(Notify::new());
    let worker = tokio::spawn(run_audit_retention_task(
        Arc::clone(&store),
        Arc::clone(&health),
        0,
        10,
        shutdown.clone(),
        Arc::clone(&wake),
        Duration::from_millis(10),
        1,
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while health.snapshot()["audit"]["reason"] != "audit_chain_broken" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let selections = store.audit_prune_target_selection_count();
    let attempt = store.rdv_begin_relay_attempt("late-relay", "1", 1).unwrap();
    store
        .rdv_finish_relay_attempt(attempt, crate::store::RelayAttemptOutcome::Success)
        .unwrap();
    wake.notify_one();
    let drained = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if store.rdv_relay_attempts().unwrap().is_empty()
                && health.snapshot()["audit"]["effective_retention_ms"].is_u64()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    shutdown.cancel();
    worker.await.unwrap();
    assert!(
        drained.is_ok(),
        "relay retention must continue after audit corruption"
    );
    assert_eq!(
        store.audit_prune_target_selection_count(),
        selections,
        "broken audit pruning must stay latched"
    );
    assert_eq!(store.audit_len().unwrap(), 20);
    assert_eq!(health.snapshot()["audit"]["row_id"], 2);
    drop(conn);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cap_prune_warning_is_rate_limited_and_reports_when_it_stops() {
    let hour = CAP_PRUNE_WARN_INTERVAL_MS;
    let mut log = CapPruneLog::default();
    assert_eq!(log.observe(false, 0), None, "no condition, no line");
    assert_eq!(log.observe(true, 1_000), Some(CapPruneLogLine::Warn), "start warns");
    assert_eq!(log.observe(true, 1_000 + hour - 1), None, "no repeat inside the hour");
    assert_eq!(log.observe(true, 1_000 + hour), Some(CapPruneLogLine::Warn), "repeats hourly");
    assert_eq!(log.observe(false, 2_000 + hour), Some(CapPruneLogLine::Stopped), "stop is logged once");
    assert_eq!(log.observe(false, 3_000 + hour), None);
    assert_eq!(
        log.observe(true, 4_000 + hour),
        Some(CapPruneLogLine::Warn),
        "a restart of the condition warns at once"
    );
}

#[tokio::test]
async fn cap_pruning_is_reported_and_gauge_handles_empty_and_future_rows() {
    let root = temp_dir("retention-warning-log");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    append_audit_retention_rows(&store, 20, unix_now_ms());
    let shutdown = CancellationToken::new();
    let outcome = run_audit_retention_wake(&store, 2_592_000_000, 10, &shutdown, 8, None).await;
    assert!(
        outcome.cap_pruned_within_window,
        "pruning 20 fresh rows down to a cap of 10 is in-window cap pruning"
    );
    let outcome = run_audit_retention_wake(&store, 2_592_000_000, 10, &shutdown, 8, None).await;
    assert!(
        !outcome.cap_pruned_within_window,
        "a wake with nothing over the cap must not report cap pruning"
    );
    let health = HealthState::default();
    *health.audit_oldest_retained_ms.lock().unwrap() = Some(unix_now_ms() + 60000);
    assert_eq!(health.snapshot()["audit"]["effective_retention_ms"], 0);
    *health.audit_oldest_retained_ms.lock().unwrap() = Some(unix_now_ms() - 10000);
    assert!(
        health.snapshot()["audit"]["effective_retention_ms"]
            .as_u64()
            .unwrap()
            >= 10000
    );
    *health.audit_oldest_retained_ms.lock().unwrap() = None;
    assert!(health.snapshot()["audit"]["effective_retention_ms"].is_null());
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}
