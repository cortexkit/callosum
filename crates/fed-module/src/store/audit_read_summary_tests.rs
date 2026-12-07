use super::*;
use crate::store::sql_unsigned;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const MINUTE: u64 = 1_800_000;

fn fixture() -> (Arc<FedStore>, std::path::PathBuf, Arc<AtomicU64>) {
    let dir = std::env::temp_dir().join(format!("read-summary-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(
        FedStore::open(&cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    let clock = Arc::new(AtomicU64::new(MINUTE + 1));
    let worker_clock = clock.clone();
    assert!(store
        .read_summaries
        .set(ReadSummaries::start_with_clock(
            Arc::downgrade(&store),
            move || worker_clock.load(Ordering::SeqCst)
        ))
        .is_ok());
    (store, dir, clock)
}

fn read(peer: &str, module: &str, tool: &str, ts: u64, ms: u64) -> AuditEvent {
    AuditEvent {
        ts_unix_ms: ts,
        peer_fingerprint: peer.into(),
        incarnation: "effect-inc".into(),
        seq: 1,
        module: module.into(),
        tool: tool.into(),
        decision: "allowed".into(),
        outcome: Some("response".into()),
        duration_ms: Some(ms),
        detail: None,
    }
}

#[test]
fn warm_read_summary_buckets_are_not_scanned_until_the_minute_closes() {
    let mut accumulator = Accumulator::default();
    for i in 0..MAX_KEYS - 1 {
        accumulator.record(read("peer", "mod", &format!("tool-{i}"), MINUTE + 1, 1));
    }
    assert!(accumulator.take(MINUTE).is_empty());
    accumulator.record(read("peer", "mod", "tool-0", MINUTE + 2, 1));
    assert!(accumulator.take(MINUTE).is_empty());
    assert_eq!(accumulator.take_key_visits, 0);

    let closed = accumulator.take(MINUTE + MINUTE_MS);
    assert_eq!(closed.len(), MAX_KEYS - 1);
    assert_eq!(
        closed
            .iter()
            .find(|row| row.event.tool == "tool-0")
            .unwrap()
            .reads,
        2
    );
    assert!(accumulator.keys.is_empty());
}

fn rows(store: &FedStore) -> Vec<(String, u64, String)> {
    store
        .store
        .with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT decision, ts_unix_ms, COALESCE(detail, '') FROM fed_audit ORDER BY row_id",
            )?;
            let result = query
                .query_map([], |row| {
                    Ok((row.get(0)?, sql_unsigned(row, 1)?, row.get(2)?))
                })?
                .collect();
            result
        })
        .unwrap()
}

fn detail(row: &(String, u64, String)) -> serde_json::Value {
    serde_json::from_str(&row.2).unwrap()
}

async fn barrier(store: &FedStore) {
    let (done, wait) = oneshot::channel();
    store
        .read_summaries
        .get()
        .unwrap()
        .sender
        .send(Command::Barrier(done))
        .await
        .unwrap();
    wait.await.unwrap();
}

#[tokio::test]
async fn reads_fold_per_peer_module_operation_and_minute() {
    let (store, _, _) = fixture();
    for ms in [3, 7, 5] {
        store
            .audit_pure(read("a", "m", "read", MINUTE + 1, ms))
            .await;
    }
    for (peer, module, tool, minute) in [
        ("b", "m", "read", MINUTE),
        ("a", "n", "read", MINUTE),
        ("a", "m", "other", MINUTE),
        ("a", "m", "read", MINUTE + MINUTE_MS),
    ] {
        store.audit_pure(read(peer, module, tool, minute, 2)).await;
    }
    store.flush_read_summaries().await;
    let rows = rows(&store);
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|row| row.0 == "read_summary"));
    let aggregate = rows
        .iter()
        .map(detail)
        .find(|row| row["call_count"] == 3)
        .unwrap();
    assert_eq!(aggregate["minute_start_unix_ms"], MINUTE);
    assert_eq!(aggregate["latency_min_ms"], 3);
    assert_eq!(aggregate["latency_max_ms"], 7);
    assert_eq!(aggregate["latency_total_ms"], 15);
}

#[tokio::test]
async fn pure_errors_stay_individual_and_are_excluded_from_success_counts() {
    let (store, _, _) = fixture();
    store.audit_pure(read("a", "m", "read", MINUTE, 3)).await;
    let mut error = read("a", "m", "read", MINUTE, 99);
    error.outcome = Some("module_error".into());
    error.detail = Some("bad_input: invalid".into());
    store.audit_pure(error).await;
    assert_eq!(
        rows(&store),
        vec![("allowed".into(), MINUTE, "bad_input: invalid".into())]
    );
    store.flush_read_summaries().await;
    let rows = rows(&store);
    assert_eq!(rows.len(), 2);
    let summary = detail(&rows[1]);
    assert_eq!(summary["call_count"], 1);
    assert_eq!(summary["error_count"], 1);
    assert_eq!(summary["latency_total_ms"], 3);
}

#[tokio::test(start_paused = true)]
async fn minute_boundary_flushes_without_another_call() {
    let (store, _, clock) = fixture();
    store
        .audit_pure(read("a", "m", "read", MINUTE + 1, 2))
        .await;
    tokio::task::yield_now().await;
    assert!(rows(&store).is_empty());
    clock.store(MINUTE + MINUTE_MS, Ordering::SeqCst);
    tokio::time::advance(Duration::from_millis(MINUTE_MS - 1)).await;
    barrier(&store).await;
    assert_eq!(rows(&store).len(), 1);
    assert_eq!(detail(&rows(&store)[0])["call_count"], 1);
}

#[tokio::test]
async fn drain_barrier_flushes_the_partial_minute() {
    let (store, _, _) = fixture();
    store
        .audit_pure(read("a", "m", "read", MINUTE + 1, 4))
        .await;
    store.flush_read_summaries().await;
    assert_eq!(rows(&store).len(), 1);
    store.flush_read_summaries().await;
    assert_eq!(rows(&store).len(), 1);
}

#[tokio::test]
async fn key_cap_flushes_early_without_dropping_counts() {
    let (store, _, _) = fixture();
    for key in 0..MAX_KEYS {
        store
            .audit_pure(read("a", "m", &key.to_string(), MINUTE, 1))
            .await;
    }
    // This only waits for prior commands; unlike Flush it writes nothing.
    barrier(&store).await;
    assert_eq!(rows(&store).len(), MAX_KEYS);
    assert!(rows(&store)
        .iter()
        .all(|row| detail(row)["call_count"] == 1));
}

#[tokio::test]
async fn summaries_and_individual_rows_share_a_verifiable_chain() {
    let (store, dir, _) = fixture();
    store
        .append_audit(&read("a", "m", "mutation", MINUTE, 5))
        .unwrap();
    store.audit_pure(read("a", "m", "read", MINUTE, 4)).await;
    store.flush_read_summaries().await;
    store
        .append_audit(&read("b", "m", "mutation", MINUTE + MINUTE_MS, 6))
        .unwrap();
    assert_eq!(rows(&store).len(), 3);
    let listed = super::super::audit_cli_rows(&dir.join("store.db")).unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|row| row.decision.as_str())
            .collect::<Vec<_>>(),
        vec!["allowed", "read_summary", "allowed"]
    );
    assert!(super::super::audit_cli_rows(&dir.join("missing.db")).is_err());
    assert!(!dir.join("missing.db").exists());
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        super::super::AuditChainState::Intact
    );
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/verify-audit-chain.py"
        ))
        .arg(dir.join("store.db"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE fed_audit SET detail = '{}' WHERE decision = 'read_summary'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        store.verify_audit_chain().unwrap(),
        super::super::AuditChainState::BrokenAt { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successful_read_auditing_does_not_take_the_store_lock() {
    let (store, _, _) = fixture();
    let (locked, lock_seen) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let held_store = store.clone();
    let holder = tokio::task::spawn_blocking(move || {
        held_store
            .store
            .with_conn(|_| {
                locked.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            })
            .unwrap()
    });
    lock_seen.await.unwrap();
    let recorded = tokio::time::timeout(
        Duration::from_secs(30),
        store.audit_pure(read("a", "m", "read", MINUTE, 1)),
    )
    .await;
    release.send(()).unwrap();
    holder.await.unwrap();
    assert!(
        recorded.is_ok(),
        "successful read auditing waited for the store lock"
    );
    assert_eq!(
        store.audit_writer_lock_acquisitions.load(Ordering::SeqCst),
        0
    );
    store.flush_read_summaries().await;
}

#[tokio::test]
async fn realistic_read_rate_grows_per_minute_and_measures_audit_overhead() {
    let (store, _, _) = fixture();
    const CALLS: u64 = 6_000;
    // Replay the previous successful-pure audit writer, not a calculated proxy.
    let legacy: Vec<_> = (0..CALLS)
        .map(|_| read("a", "m", "read", MINUTE, 2))
        .collect();
    for event in &legacy {
        store
            .append_audit_batch(std::slice::from_ref(event))
            .unwrap();
    }
    assert_eq!(rows(&store).len(), CALLS as usize);
    assert_eq!(
        store.audit_writer_lock_acquisitions.load(Ordering::SeqCst),
        CALLS as usize
    );
    let (summarized, _, clock) = fixture();
    for minute in 0..3 {
        clock.store(MINUTE + minute * MINUTE_MS, Ordering::SeqCst);
        for call in 0..CALLS {
            summarized
                .audit_pure(read(
                    &format!("phone-{}", call % 3),
                    "m",
                    "read",
                    MINUTE + minute * MINUTE_MS + 1,
                    2,
                ))
                .await;
        }
        summarized.flush_read_summaries().await;
        assert_eq!(rows(&summarized).len(), (minute as usize + 1) * 3);
    }
    assert_eq!(
        summarized
            .audit_writer_lock_acquisitions
            .load(Ordering::SeqCst),
        3
    );
    let (_, oldest) = summarized.audit_retention_snapshot().unwrap();
    assert_eq!(oldest, Some(MINUTE));
    println!("audit overhead: before=1 row and 1 writer-lock acquisition/call; after hot path=0 rows and 0 writer-lock acquisitions/call; amortized=3 rows and 1 writer-lock acquisition/6000 calls/minute (3 phones)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_minutes_commit_before_later_reads_are_acknowledged() {
    let (store, _, clock) = fixture();
    store.audit_pure(read("a", "m", "read", MINUTE, 1)).await;
    let (locked, lock_seen) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let held_store = store.clone();
    let holder = tokio::task::spawn_blocking(move || {
        held_store
            .store
            .with_conn(|_| {
                locked.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            })
            .unwrap()
    });
    lock_seen.await.unwrap();
    clock.store(MINUTE + MINUTE_MS, Ordering::SeqCst);
    let next_store = store.clone();
    let mut next = tokio::spawn(async move {
        next_store
            .audit_pure(read("a", "m", "read", MINUTE + MINUTE_MS, 1))
            .await;
    });
    let next_waited = tokio::time::timeout(Duration::from_millis(50), &mut next)
        .await
        .is_err();
    clock.store(MINUTE + 2 * MINUTE_MS, Ordering::SeqCst);
    let later_store = store.clone();
    let mut later = tokio::spawn(async move {
        later_store
            .audit_pure(read("a", "m", "read", MINUTE + 2 * MINUTE_MS, 1))
            .await;
    });
    let later_waited = tokio::time::timeout(Duration::from_millis(50), &mut later)
        .await
        .is_err();
    release.send(()).unwrap();
    holder.await.unwrap();
    if next_waited {
        next.await.unwrap();
    }
    if later_waited {
        later.await.unwrap();
    }
    assert!(
        next_waited && later_waited,
        "later read terminals must wait behind a closed-minute commit"
    );
    assert_eq!(rows(&store).len(), 2);
    store.flush_read_summaries().await;
    assert_eq!(rows(&store).len(), 3);
}

#[tokio::test]
async fn failed_summary_commit_is_retried_without_losing_counts() {
    let (store, _, _) = fixture();
    store.audit_pure(read("a", "m", "read", MINUTE, 1)).await;
    store
        .fault_hooks()
        .arm(super::super::FaultPoint::BeforeAuditBatchCommit);
    store.flush_read_summaries().await;
    assert_eq!(rows(&store).len(), 1);
    assert_eq!(detail(&rows(&store)[0])["call_count"], 1);
    assert_eq!(
        store.audit_writer_lock_acquisitions.load(Ordering::SeqCst),
        2
    );
}

// A store that cannot commit (disk full, I/O error) must not hold back
// successful pure-call replies indefinitely: the reply waits on this
// acknowledgement. The paused clock lets the worker's retry sleeps run
// instantly, so a worker that retries forever is seen as a timeout here.
#[tokio::test(start_paused = true)]
async fn persistent_summary_commit_failure_does_not_withhold_read_replies() {
    let (store, _, clock) = fixture();
    store.audit_pure(read("a", "m", "read", MINUTE, 1)).await;
    store
        .fault_hooks()
        .arm_times(super::super::FaultPoint::BeforeAuditBatchCommit, usize::MAX);
    clock.store(MINUTE + MINUTE_MS, Ordering::SeqCst);
    let recorded = tokio::time::timeout(
        Duration::from_secs(600),
        store.audit_pure(read("a", "m", "read", MINUTE + MINUTE_MS, 1)),
    )
    .await;
    assert!(
        recorded.is_ok(),
        "a read reply waited on an audit store that cannot commit"
    );
    assert_eq!(store.read_summary_health().unwritten_rows, 1);
}

#[tokio::test(start_paused = true)]
async fn failing_summary_backlog_stays_capped_and_counts_dropped_reads() {
    let (store, _, _) = fixture();
    store
        .fault_hooks()
        .arm_times(super::super::FaultPoint::BeforeAuditBatchCommit, usize::MAX);
    // Each round records MAX_KEYS distinct operations, which closes the
    // accumulator at once; one round more than the cap holds overflows it.
    for _ in 0..=BACKLOG_CAP / MAX_KEYS {
        for key in 0..MAX_KEYS {
            store
                .audit_pure(read("a", "m", &key.to_string(), MINUTE, 1))
                .await;
            assert!(store.read_summary_health().unwritten_rows as usize <= BACKLOG_CAP);
        }
    }
    barrier(&store).await;
    assert_eq!(
        store.read_summary_health(),
        ReadSummaryHealth {
            unwritten_rows: BACKLOG_CAP as u64,
            dropped_rows: MAX_KEYS as u64,
            dropped_reads: MAX_KEYS as u64,
        }
    );
    assert!(rows(&store).is_empty());
    // Once the store commits again, the retry timer writes the backlog.
    store.fault_hooks().clear();
    tokio::time::advance(RETRY_INTERVAL).await;
    barrier(&store).await;
    assert_eq!(rows(&store).len(), BACKLOG_CAP);
    assert_eq!(store.read_summary_health().unwritten_rows, 0);
    assert!(
        store.audit_rows_unrecorded(),
        "read counts dropped since the store opened stay reported to health"
    );
    assert_eq!(
        store.verify_audit_chain().unwrap(),
        super::super::AuditChainState::Intact
    );
}

/// A loop that reads the clock after a minute has ended, before that
/// minute's bucket was taken (a commit can run across the boundary), must
/// still write the closed bucket at once, not at the following boundary.
#[tokio::test(start_paused = true)]
async fn a_bucket_closed_before_the_timer_is_armed_is_written_at_once() {
    use std::sync::atomic::AtomicUsize;
    let (store, _, _) = fixture();
    let cut = MINUTE + MINUTE_MS;
    let start = Instant::now();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    // The first two clock reads (the loop top and the read's cutoff) fall in
    // the last millisecond of the minute; every later read is in the next one.
    let summaries = ReadSummaries::start_with_clock(Arc::downgrade(&store), move || {
        if counter.fetch_add(1, Ordering::SeqCst) < 2 {
            cut - 1
        } else {
            cut + start.elapsed().as_millis() as u64
        }
    });
    summaries.record(read("a", "m", "read", cut - 1, 1)).await;
    tokio::time::advance(Duration::from_secs(59)).await;
    let (tx, rx) = oneshot::channel();
    summaries.sender.send(Command::Barrier(tx)).await.unwrap();
    rx.await.unwrap();
    let written = rows(&store).len();
    summaries.flush().await;
    assert_eq!(
        (written, rows(&store).len()),
        (1, 1),
        "the bucket closed at {cut} must be written before the next boundary"
    );
}

/// After the wall clock steps back, a bucket recorded before the step is no
/// longer the open minute and is written at once, not held in memory until
/// the clock reaches its minute again.
#[tokio::test(start_paused = true)]
async fn a_backward_clock_step_writes_the_bucket_from_before_the_step() {
    let (store, _, clock) = fixture();
    store
        .audit_pure(read("a", "m", "read", MINUTE + 1, 1))
        .await;
    // The wall clock steps back 30 minutes.
    clock.store(1, Ordering::SeqCst);
    barrier(&store).await;
    for minute in 1..=10_u64 {
        clock.store(minute * MINUTE_MS + 1, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(60)).await;
        barrier(&store).await;
    }
    store
        .audit_pure(read("b", "m", "read", 10 * MINUTE_MS + 2, 1))
        .await;
    barrier(&store).await;
    let written = rows(&store).len();
    store.flush_read_summaries().await;
    assert_eq!(
        (written, rows(&store).len()),
        (1, 2),
        "the bucket from before the step must not wait for the clock to return"
    );
}
