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
    let drained = tokio::time::timeout(Duration::from_secs(2), async {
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

#[tokio::test]
async fn cap_pruning_emits_warning_and_gauge_handles_empty_and_future_rows() {
    use tracing::instrument::WithSubscriber;
    #[derive(Clone)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log(Arc::new(std::sync::Mutex::new(Vec::new())));
    let output = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || log.clone())
        .finish();
    let root = temp_dir("retention-warning-log");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    append_audit_retention_rows(&store, 20, unix_now_ms());
    let shutdown = CancellationToken::new();
    run_audit_retention_wake(&store, 2_592_000_000, 10, &shutdown, 8, None)
        .with_subscriber(subscriber)
        .await;
    let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("WARN")
            && text.contains("audit row cap pruned rows inside the configured age window"),
        "in-window cap pruning must warn: {text}"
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
