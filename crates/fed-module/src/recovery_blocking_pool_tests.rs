// Recovery's SQLite work runs on tokio's blocking pool. The contention tests
// hold the store's SQLite write lock from a second connection, so a
// settlement write waits for it, and observe what the async side can still do
// meanwhile. The logging tests check that recovery reports conditions it used
// to drop silently.

use super::*;
use std::sync::{atomic::Ordering, Mutex as StdMutex};

/// Long enough that a settlement waiting for the write lock is plainly
/// waiting, and far below the store's 5 s busy timeout, after which the
/// waiting write would fail instead.
const WRITER_HOLD: Duration = Duration::from_millis(200);

/// Takes SQLite's write lock on the harness store from a separate connection.
/// Reads still proceed (the store runs in WAL mode); writes wait until
/// [`release_store_write_lock`].
fn hold_store_write_lock(harness: &Harness) -> rusqlite::Connection {
    let writer = rusqlite::Connection::open(harness.root.join("store.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    writer
}

fn release_store_write_lock(writer: rusqlite::Connection) {
    writer.execute_batch("ROLLBACK").unwrap();
}

async fn wait_for_settle_unit(probe: &TestRecoveryProbe) {
    timeout(Duration::from_secs(30), async {
        while probe.settle_units.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("recovery must start its settlement unit");
}

#[derive(Clone)]
struct LogBuffer(Arc<StdMutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn new() -> Self {
        Self(Arc::new(StdMutex::new(Vec::new())))
    }

    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish()
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// The harness runs on a current-thread runtime: one async worker carries
/// recovery, the session driver and this test. A settlement write that waits
/// for SQLite's write lock on that worker would stop all of them, including
/// the test task that must release the lock, until the busy timeout fails the
/// write. On the blocking pool, the worker keeps running and the write lands
/// once the lock is released.
#[tokio::test]
async fn contended_settlement_write_leaves_the_async_worker_free() {
    let mut harness = Harness::new().await;
    let effect = harness.insert_unsettled(1);
    let (probe, _) = recovery_probe();
    let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
    assert_eq!(harness.next_status_query().await, effect);

    let writer = hold_store_write_lock(&harness);
    harness
        .send_status(&effect, EffectStatusKind::NotFound, None, true, vec![])
        .await;
    let started = Instant::now();
    wait_for_settle_unit(&probe).await;
    sleep(WRITER_HOLD).await;
    // How long this task could not run beyond its own sleep: the time the
    // async worker was stalled by the waiting settlement write.
    let worker_stall = started.elapsed().saturating_sub(WRITER_HOLD);
    eprintln!(
        "contended settlement: writer_hold_ms={} worker_stall_ms={}",
        WRITER_HOLD.as_millis(),
        worker_stall.as_millis()
    );
    release_store_write_lock(writer);

    assert_eq!(
        timeout(Duration::from_secs(30), recovery)
            .await
            .unwrap()
            .unwrap(),
        ReconcileResult::Complete,
        "the settlement write must wait off the async worker and land after the lock frees"
    );
    assert_eq!(
        harness.store.send_log_get(&effect).unwrap().unwrap().state,
        "not_sent"
    );
    harness.cleanup();
}

/// The session's activation deadline drops the recovery future wherever it is
/// waiting, including on a settlement unit that has already started. That
/// unit runs on to the end, so the peer's recovery lock must stay held until
/// it does: a new recovery scanning the send log meanwhile would query and
/// settle the same rows a second time.
#[tokio::test]
async fn dropped_recovery_holds_its_permit_until_the_store_unit_finishes() {
    let mut harness = Harness::new().await;
    let effect = harness.insert_unsettled(1);
    let (probe, _) = recovery_probe();
    let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
    assert_eq!(harness.next_status_query().await, effect);

    let writer = hold_store_write_lock(&harness);
    harness
        .send_status(&effect, EffectStatusKind::NotFound, None, true, vec![])
        .await;
    wait_for_settle_unit(&probe).await;
    recovery.abort();
    assert!(recovery.await.unwrap_err().is_cancelled());
    assert!(
        harness.recovery_lock.try_lock().is_err(),
        "the recovery lock must stay held while the dropped recovery's settlement runs"
    );

    release_store_write_lock(writer);
    drop(
        timeout(Duration::from_secs(30), harness.recovery_lock.lock())
            .await
            .expect("the settlement unit must release the recovery lock when it finishes"),
    );
    assert_eq!(
        harness.store.send_log_get(&effect).unwrap().unwrap().state,
        "not_sent",
        "the detached settlement unit still completes its write"
    );
    harness.cleanup();
}

fn recorded_row(outcome_kind: Option<&str>, outcome_body: Option<&[u8]>) -> SendLogRow {
    SendLogRow {
        outcome_binary: false,
        outcome_code: None,
        deferred_request_id: None,
        incarnation: "origin-incarnation".to_string(),
        seq: 7,
        peer_fp: "peer".to_string(),
        peer_incarnation: Some(PEER_INCARNATION.to_string()),
        peer_ledger_epoch: Some("peer-ledger-epoch".to_string()),
        state: "recorded".to_string(),
        module: "remote".to_string(),
        name: "mutate".to_string(),
        mutating: true,
        outcome_kind: outcome_kind.map(str::to_string),
        outcome_body: outcome_body.map(<[u8]>::to_vec),
        created_ms: 1,
        settled_ms: Some(2),
        body_compacted: false,
        body_digest: None,
    }
}

/// A recorded row recovery cannot hand to its waiting caller leaves recovery
/// incomplete, and the log must say which effect and why: otherwise the
/// session fails activation with no trace of the row that stopped it.
#[test]
fn undeliverable_owned_row_is_logged_with_its_effect_and_reason() {
    let effect = EffectRef {
        incarnation: "origin-incarnation".to_string(),
        seq: 7,
    };
    let logs = LogBuffer::new();
    tracing::subscriber::with_default(logs.subscriber(), || {
        assert!(matches!(
            owned_row_action(&effect, Some(recorded_row(Some("unknown"), Some(b"x")))),
            OwnedRowAction::Stop
        ));
        assert!(matches!(
            owned_row_action(&effect, Some(recorded_row(Some("response"), None))),
            OwnedRowAction::Stop
        ));
        assert!(matches!(
            owned_row_action(&effect, Some(recorded_row(Some("response"), Some(b"ok")))),
            OwnedRowAction::Deliver(RecoverySettlement::Recorded { .. })
        ));
    });
    let text = logs.text();
    assert_eq!(
        text.matches("cannot deliver origin-incarnation:7").count(),
        2,
        "each undeliverable row must be logged once, by effect: {text}"
    );
    assert!(text.contains("outcome kind Some(\"unknown\")"), "{text}");
    assert!(text.contains("has no outcome body"), "{text}");
}

/// A watermark that cannot be published because the session already closed
/// is harmless (the next session derives it again from the send log), but it
/// is logged rather than discarded silently.
#[tokio::test]
async fn unpublished_watermark_is_logged() {
    let mut harness = Harness::new().await;
    let effect = harness.insert_unsettled(1);
    assert!(settle_state(
        &harness.store,
        &harness.admission,
        &effect,
        "not_sent"
    ));
    harness.driver_task.abort();
    let _ = (&mut harness.driver_task).await;
    let permit = RecoveryPermit::acquire(Arc::clone(&harness.recovery_lock)).await;

    let logs = LogBuffer::new();
    {
        let _default = tracing::subscriber::set_default(logs.subscriber());
        advance_watermark(
            &harness.store,
            &harness.peer_fp,
            &harness.peer_ledger_epoch,
            &harness.handle,
            &permit,
        )
        .await;
    }
    let text = logs.text();
    assert!(
        text.contains("watermark not published"),
        "a watermark the closed session refused must be logged: {text}"
    );
    drop(permit);
    harness.cleanup();
}

#[tokio::test]
async fn recovery_watermark_publication_rechecks_durable_epoch_poison() {
    let mut harness =
        Harness::new_with_peer_features_and_keepalive(vec![FEATURE_EFFECTS_V1.to_string()], 1_000)
            .await;
    let effect = harness.insert_unsettled(1);
    assert!(settle_state(
        &harness.store,
        &harness.admission,
        &effect,
        "not_sent"
    ));
    assert_eq!(
        harness
            .store
            .send_log_settled_watermark(&harness.peer_fp)
            .unwrap(),
        Some(effect)
    );
    harness
        .store
        .poison_peer_epoch(
            &harness.peer_fp,
            &harness.peer_ledger_epoch,
            "lost sentinel",
        )
        .unwrap();
    let permit = RecoveryPermit::acquire(Arc::clone(&harness.recovery_lock)).await;
    advance_watermark(
        &harness.store,
        &harness.peer_fp,
        &harness.peer_ledger_epoch,
        &harness.handle,
        &permit,
    )
    .await;

    match harness
        .next_peer_frame(Duration::from_secs(30))
        .await
        .header
    {
        FedHeader::Keepalive {
            confirmed_watermark,
            ..
        } => assert_eq!(confirmed_watermark, None),
        other => panic!("expected keepalive, got {other:?}"),
    }
    harness.cleanup();
}
