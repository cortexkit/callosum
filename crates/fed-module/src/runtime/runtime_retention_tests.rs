use super::*;

#[tokio::test]
async fn live_audit_cap_increase_stops_old_prune_between_batches() {
    let root = temp_dir("retention-live-cap");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let initial_rows = 1_800;
    append_audit_retention_rows(&store, initial_rows, unix_now_ms());
    let mut settings = crate::settings::Settings::default();
    settings.live.audit_max_rows = 1_000;
    let (settings_tx, settings_rx) = watch::channel(Some(settings.clone()));
    store.fault_hooks().arm_callback(
        crate::store::FaultPoint::AfterAuditRetentionBatch,
        move || {
            settings.live.audit_max_rows = 2_000;
            settings_tx.send_replace(Some(settings));
        },
    );

    let health = Arc::new(HealthState::default());
    let shutdown = CancellationToken::new();
    let wake = Arc::new(Notify::new());
    let worker = tokio::spawn(run_audit_retention_task(
        Arc::clone(&store),
        Arc::clone(&health),
        2_592_000_000,
        1_000,
        shutdown.clone(),
        Arc::clone(&wake),
        Duration::from_secs(60),
        8,
        Some(settings_rx),
    ));
    wake.notify_one();
    let ran = tokio::time::timeout(Duration::from_secs(30), async {
        while health.audit_oldest_retained_ms.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    shutdown.cancel();
    worker.await.unwrap();
    ran.unwrap();
    assert_eq!(store.audit_len().unwrap(), initial_rows as u64 - AUDIT_PRUNE_BATCH_ROWS);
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
    // The latch is for a break whose evidence cannot be preserved; a file
    // where the evidence folder belongs makes that write fail.
    let breaks = root.join(crate::store::AUDIT_BREAKS_DIR);
    std::fs::remove_dir(&breaks).unwrap();
    std::fs::write(&breaks, b"").unwrap();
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
        None,
    ));
    tokio::time::timeout(Duration::from_secs(30), async {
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

/// A break whose rows were copied to an evidence file does not stop audit
/// pruning. Health names the break and the file, across wakes, until an
/// operator acknowledges it from another process; then the reason clears and
/// the file stays.
#[tokio::test]
async fn a_preserved_audit_break_keeps_pruning_and_is_reported_until_acknowledged() {
    let root = temp_dir("preserved-audit-break");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    append_audit_retention_rows(&store, 20, 1);
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])
        .unwrap();
    drop(conn);
    let evidence = crate::store::audit_break_file_name(store.incarnation(), 2, 0);
    let evidence_path = root.join(crate::store::AUDIT_BREAKS_DIR).join(&evidence);
    let health = Arc::new(HealthState::default());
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
        None,
    ));
    tokio::time::timeout(Duration::from_secs(30), async {
        while health.snapshot()["audit"]["evidence_file"] != evidence.as_str() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("health never named the evidence file");
    assert_eq!(health.snapshot()["audit"]["reason"], "audit_chain_broken");
    assert_eq!(health.snapshot()["audit"]["row_id"], 2);
    assert_eq!(health.snapshot()["audit"]["unacknowledged_breaks"], 1);
    assert!(evidence_path.is_file());
    tokio::time::timeout(Duration::from_secs(30), async {
        while store.audit_len().unwrap() > 10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("audit pruning stopped after the break was preserved");

    assert_eq!(
        crate::store::audit_cli_acknowledge_breaks(&root.join("store.db")).unwrap(),
        vec![(2, evidence.clone())]
    );
    wake.notify_one();
    let cleared = tokio::time::timeout(Duration::from_secs(30), async {
        while !health.snapshot()["audit"]["reason"].is_null() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    shutdown.cancel();
    worker.await.unwrap();
    cleared.expect("an acknowledged break kept its health reason");
    assert!(health.snapshot()["audit"]["evidence_file"].is_null());
    assert!(evidence_path.is_file(), "acknowledging deletes nothing");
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

/// A busy worker prunes on nearly every wake, so the line about it appears at
/// most once an hour. It must then account for everything since the last one.
#[test]
fn pruned_rows_are_logged_at_most_hourly_with_their_sums() {
    let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::INFO);
    let minutes = |minutes: u64| Duration::from_secs(minutes * 60);
    let start = tokio::time::Instant::now();
    let mut prune_log = PruneLog::default();
    let lines = || {
        log.records()
            .into_iter()
            .map(|record| record.message)
            .collect::<Vec<_>>()
    };
    log.during(|| {
        prune_log.write_if_due(start);
        assert!(
            lines().is_empty(),
            "nothing was pruned, so nothing is logged"
        );
        prune_log.add(5, Some(40));
        prune_log.write_if_due(start);
        for minute in [1, 30, 59] {
            prune_log.add(2, Some(40 + minute as i64));
            prune_log.write_if_due(start + minutes(minute));
        }
        // A batch that moved no seal keeps the last seal's row.
        prune_log.add(1, None);
        prune_log.write_if_due(start + minutes(59));
        // An idle wake after the hour writes what is still unlogged.
        prune_log.write_if_due(start + minutes(60));
        prune_log.write_if_due(start + minutes(180));
    });
    assert_eq!(
        lines(),
        [
            "audit retention pruned old rows row_count=5 sealed_row_id=40",
            "audit retention pruned old rows row_count=7 sealed_row_id=99",
        ]
    );
}
