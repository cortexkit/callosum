use super::*;

macro_rules! acked_notices_for_prune {
    () => {
        "SELECT join_event_id FROM rdv_join_notices n
         WHERE acked_at_ms < ?1 AND NOT EXISTS (
             SELECT 1 FROM rdv_ack_outbox o WHERE o.join_event_id = n.join_event_id)
         ORDER BY acked_at_ms, join_event_id LIMIT ?2"
    };
}

macro_rules! terminal_cpair_windows_for_prune {
    () => {
        "SELECT id FROM cpair_windows
         WHERE state IN ('granted','failed','declined','expired') AND ended_at_ms < ?1
         ORDER BY ended_at_ms, id LIMIT ?2"
    };
}

macro_rules! expired_remote_receipts_for_prune {
    () => {
        "SELECT rowid FROM remote_pair_receipts WHERE expires_ms <= ?1
         ORDER BY expires_ms, rowid LIMIT ?2"
    };
}

// Match the indexed retention expression exactly. If the pending lifetime
// changes, the new expression needs a new migration rather than a bound parameter.
const _: () = assert!(QR_PENDING_MS == 120_000);
const QR_WINDOWS_FOR_PRUNE: &str = "SELECT id FROM qr_pairing_windows
     WHERE state IN ('granted','declined','expired')
       AND MAX(expires_at_ms, COALESCE(claimed_at_ms, opened_at_ms) + 120000) < ?1
     ORDER BY MAX(expires_at_ms, COALESCE(claimed_at_ms, opened_at_ms) + 120000), id LIMIT ?2";

impl AuditEvent {
    pub fn refusal_detail(code: &str, payload_len: Option<usize>) -> String {
        let mut detail = serde_json::json!({ "code": code });
        if let Some(payload_len) = payload_len {
            detail["payload_bytes"] = serde_json::json!(payload_len);
        }
        detail.to_string()
    }
}

/// Read the latest 100 audit rows without opening a writer or migrating a store.
pub fn audit_cli_rows(path: &Path) -> Result<Vec<AuditEvent>, StoreError> {
    let conn = open_read_only_store(path)?;
    (|| -> rusqlite::Result<Vec<AuditEvent>> {
        let mut query = conn.prepare(
            "SELECT ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                    decision, outcome, duration_ms, detail FROM fed_audit ORDER BY row_id DESC LIMIT 100"
        )?;
        let mut rows = query.query_map([], |row| Ok(AuditEvent {
            ts_unix_ms: sql_unsigned(row, 0)?, peer_fingerprint: row.get(1)?, incarnation: row.get(2)?,
            seq: sql_unsigned(row, 3)?, module: row.get(4)?, tool: row.get(5)?, decision: row.get(6)?,
            outcome: row.get(7)?, duration_ms: sql_optional_unsigned(row, 8)?, detail: row.get(9)?,
        }))?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.reverse();
        Ok(rows)
    })().map_err(|error| trust_error(format!("read audit: {error}")))
}

/// The folder beside the store that holds the evidence of audit chain breaks.
/// The store creates it when it opens, so engram's backup always finds it.
pub const AUDIT_BREAKS_DIR: &str = "audit-breaks";

/// The evidence file name for a break at `row_id` in the store whose
/// incarnation is `incarnation`. A store recreated in the same folder has a
/// new incarnation, so its breaks never take an older store's names. An
/// `attempt` above zero adds a suffix for the rare name that is already
/// taken, since an existing file is never replaced. Letters, digits and
/// hyphens only, so the name is valid on every platform callosum runs on.
pub fn audit_break_file_name(incarnation: &str, row_id: i64, attempt: u32) -> String {
    if attempt == 0 {
        format!("audit-break-{incarnation}-{row_id}.jsonl")
    } else {
        format!("audit-break-{incarnation}-{row_id}-{attempt}.jsonl")
    }
}

/// Create the evidence folder beside the store if it is missing, readable by
/// the owner only.
pub(super) fn ensure_audit_break_dir(store_dir: &Path) -> std::io::Result<std::path::PathBuf> {
    let dir = store_dir.join(AUDIT_BREAKS_DIR);
    match std::fs::create_dir(&dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            fed_core::identity::sync_parent_directory(&dir)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !std::fs::symlink_metadata(&dir)?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a folder", dir.display()),
                ));
            }
        }
        Err(error) => return Err(error),
    }
    Ok(dir)
}

/// Mark every recorded audit chain break acknowledged, for
/// `ck callosum audit acknowledge-break`. This clears the health reason and
/// nothing else: the evidence files and the audit rows recording the breaks
/// stay. Returns each break it acknowledged, as its row id and evidence file
/// name, oldest first.
pub fn audit_cli_acknowledge_breaks(path: &Path) -> Result<Vec<(i64, String)>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    let now = sql_seq(now_unix_ms(), "now_unix_ms")
        .map_err(|error| trust_error(format!("acknowledge audit break: {error}")))?;
    let mut cleared = (|| -> rusqlite::Result<Vec<(i64, String)>> {
        let mut statement = conn.prepare(
            "UPDATE fed_audit_breaks SET acknowledged_at_unix_ms = ?1
              WHERE acknowledged_at_unix_ms IS NULL
              RETURNING row_id, evidence_file",
        )?;
        let rows = statement
            .query_map([now], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>();
        rows
    })()
    .map_err(|error| trust_error(format!("acknowledge audit break: {error}")))?;
    cleared.sort();
    Ok(cleared)
}

/// One stored audit column as JSON, as stored: integers and text as they
/// are, NULL as null, a blob as lowercase hex, and text that is not valid
/// UTF-8 as an object holding its bytes in hex.
fn audit_column_json(value: rusqlite::types::ValueRef<'_>) -> serde_json::Value {
    match value {
        rusqlite::types::ValueRef::Null => serde_json::Value::Null,
        rusqlite::types::ValueRef::Integer(value) => value.into(),
        rusqlite::types::ValueRef::Real(value) => value.into(),
        rusqlite::types::ValueRef::Text(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => text.into(),
            Err(_) => serde_json::json!({"invalid_utf8_hex": hex::encode(bytes)}),
        },
        rusqlite::types::ValueRef::Blob(value) => hex::encode(value).into(),
    }
}

/// A stored hash column as text, whatever it holds, so a damaged row can
/// still be sealed past. A hash that does not match makes the next row break
/// too, and that row is preserved the same way.
fn audit_hash_lossy(value: rusqlite::types::ValueRef<'_>) -> String {
    match value {
        rusqlite::types::ValueRef::Null => String::new(),
        rusqlite::types::ValueRef::Integer(value) => value.to_string(),
        rusqlite::types::ValueRef::Real(value) => value.to_string(),
        rusqlite::types::ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        rusqlite::types::ValueRef::Blob(bytes) => hex::encode(bytes),
    }
}

/// Where an audit chain break was found.
#[derive(Clone, Copy, Debug)]
enum AuditBreak {
    /// The row at this id, after the seal, failed verification.
    AfterSeal(i64),
    /// Rows at or below the seal are present again; this is the first.
    BelowSeal(i64),
}

/// Unacknowledged audit chain breaks, for health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditBreakStatus {
    pub count: u64,
    /// The newest one, as its row id and evidence file name.
    pub newest: Option<(i64, String)>,
}

/// Outcomes of the commits that write audit rows on their own: the audit
/// append APIs (which the read summaries use too) and the audited ledger
/// commit. Their callers log a failure and carry on serving, so without this
/// a store that stopped recording audit rows looked healthy. Writers whose
/// audit row commits with the action it records (pairing, sharing ceremonies)
/// are left out: when that commit fails the action did not happen either, so
/// the log has no gap.
#[derive(Default)]
pub(crate) struct AuditWrites {
    failed_commits: std::sync::atomic::AtomicU64,
    last_failure_unix_ms: std::sync::atomic::AtomicU64,
    failing: std::sync::atomic::AtomicBool,
}

/// What health reports about audit commits since the store opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct AuditWriteHealth {
    /// Audit commits that failed since the store opened.
    pub failed_commits: u64,
    /// When the newest of them failed.
    pub last_failure_unix_ms: Option<u64>,
    /// Whether the newest audit commit failed: no success has followed it.
    pub failing: bool,
}

/// Audit rows that wait for the next shared transaction, see
/// [`FedStore::append_audit_grouped`].
#[derive(Default)]
pub(crate) struct AuditGroups(Mutex<AuditGroupQueue>);

#[derive(Default)]
struct AuditGroupQueue {
    /// Whether a task is writing. It takes everything that waits before it ends.
    writing: bool,
    waiting: Vec<WaitingAuditRows>,
}

struct WaitingAuditRows {
    store: Arc<FedStore>,
    rows: Vec<AuditEvent>,
    written: tokio::sync::oneshot::Sender<()>,
}

/// The right of one task to write what waits. If it is dropped unfinished (the
/// runtime shut down before the task ran, for example), everybody who waits is
/// let go, and the next rows start a new task.
struct AuditGroupTurn {
    groups: Arc<AuditGroups>,
    finished: bool,
}

impl AuditGroupTurn {
    fn run(mut self) {
        loop {
            let waiting = {
                let mut queue = crate::lock_poison::lock(&self.groups.0);
                if queue.waiting.is_empty() {
                    queue.writing = false;
                    self.finished = true;
                    return;
                }
                std::mem::take(&mut queue.waiting)
            };
            let store = Arc::clone(&waiting[0].store);
            let mut rows = Vec::new();
            let mut owners = Vec::new();
            for group in waiting {
                rows.extend(group.rows);
                owners.push(group.written);
            }
            let written = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.append_audit_rows_or_each(&rows);
            }));
            if written.is_err() {
                // The rows that wait behind these belong to other sessions, so a
                // panic must cost only the group that it happened in. Counted as
                // a failed write, it shows in health like any other gap.
                store.observe_audit_commit(false);
                tracing::error!(target: "store", row_count = rows.len(),
                    "the write of a group of audit rows panicked; rows of it are lost");
            }
            // An owner may close the store as soon as it hears of its rows, so
            // this task must not keep it open any longer.
            drop(store);
            for written in owners {
                let _ = written.send(());
            }
        }
    }
}

impl Drop for AuditGroupTurn {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let lost = {
            let mut queue = crate::lock_poison::lock(&self.groups.0);
            queue.writing = false;
            std::mem::take(&mut queue.waiting)
        };
        if !lost.is_empty() {
            let row_count: usize = lost.iter().map(|group| group.rows.len()).sum();
            tracing::error!(target: "store", row_count,
                "the task that writes audit rows ended early; the rows that waited for it are lost");
        }
    }
}

impl AuditPruneContinuation {
    fn target_row_id(self) -> Option<i64> {
        null_tolerant_max(self.age_target_row_id, self.cap_target_row_id)
    }
}
/// Verify the retained audit chain from one consistent checkpoint snapshot on
/// any connection. Retention prunes an old prefix; the checkpoint seals that
/// prefix so the first retained row can still be verified against its
/// predecessor. The explicit deferred transaction keeps the seal and row walk
/// on one snapshot.
pub fn verify_audit_chain_connection(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<AuditChainState> {
    let transaction = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
    let checkpoint: Option<(i64, String)> = transaction
        .query_row(
            "SELECT sealed_row_id, sealed_row_hash
             FROM fed_audit_checkpoint WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, audit_checkpoint_hash(row, 1)?)),
        )
        .optional()?;

    let orphan_row_id = if let Some((sealed_row_id, _)) = checkpoint.as_ref() {
        transaction
            .query_row(
                "SELECT row_id FROM fed_audit
                 WHERE row_id <= ?1 ORDER BY row_id ASC LIMIT 1",
                rusqlite::params![sealed_row_id],
                |row| row.get(0),
            )
            .optional()?
    } else {
        None
    };

    let mut broken_at = orphan_row_id;
    let mut saw_retained_row = false;
    if broken_at.is_none() {
        let (saw_rows, first_broken) = verify_audit_rows_through(
            &transaction,
            checkpoint.as_ref().map(|(sealed_row_id, _)| *sealed_row_id),
            checkpoint
                .as_ref()
                .map(|(_, sealed_row_hash)| sealed_row_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_string()),
            None,
        )?;
        saw_retained_row = saw_rows;
        broken_at = first_broken;
    }

    let state = match broken_at {
        Some(row_id) => AuditChainState::BrokenAt { row_id },
        None if checkpoint.is_some() && !saw_retained_row => AuditChainState::CheckpointOnly,
        None if checkpoint.is_none() && !saw_retained_row => AuditChainState::Empty,
        None => AuditChainState::Intact,
    };
    transaction.commit()?;
    Ok(state)
}

impl FedStore {
    /// Register the optional process-global wake callback. The callback is
    /// deliberately separate from audit and relay transactions: a lost signal is
    /// recovered by the worker's periodic poll, and signaling must never make
    /// a successful write fail.
    pub fn register_audit_prune_wake(&self, wake: impl Fn() + Send + Sync + 'static) {
        *crate::lock_poison::lock(&self.audit_prune_wake) = Some(Arc::new(wake));
    }

    pub(super) fn notify_audit_prune_wake(&self) {
        let wake = crate::lock_poison::lock(&self.audit_prune_wake).clone();
        let Some(wake) = wake else {
            return;
        };
        // The database commit has already succeeded. A faulty optional
        // notifier must remain observational only, never turn that append into
        // an application-visible error.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake()));
    }

    pub(super) fn notify_audit_append(&self, rows: u64) {
        // The timer backstops sparse traffic and audit writers in other
        // transactions. Bursts need a wake per batch, not per served call.
        let prior = self
            .audit_append_wake_rows
            .fetch_add(rows, std::sync::atomic::Ordering::Relaxed);
        if prior == 0 || prior / 512 != prior.wrapping_add(rows) / 512 {
            self.notify_audit_prune_wake();
        }
    }

    /// Whether the next append wakes the pruner, whatever its size.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn next_audit_append_wakes(&self) -> bool {
        self.audit_append_wake_rows
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
    }

    /// Record the outcome of a commit that writes audit rows on its own, for
    /// health. Outcomes are recorded after the commit returns, so two commits
    /// finishing together may be recorded in either order; the next commit
    /// settles it.
    pub(super) fn observe_audit_commit(&self, committed: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        if committed {
            self.audit_writes.failing.store(false, Relaxed);
        } else {
            self.audit_writes.failed_commits.fetch_add(1, Relaxed);
            self.audit_writes
                .last_failure_unix_ms
                .store(now_unix_ms().max(1), Relaxed);
            self.audit_writes.failing.store(true, Relaxed);
        }
    }

    /// Audit commit failures since the store opened, for health metrics.
    pub fn audit_write_health(&self) -> AuditWriteHealth {
        use std::sync::atomic::Ordering::Relaxed;
        let last_failure = self.audit_writes.last_failure_unix_ms.load(Relaxed);
        AuditWriteHealth {
            failed_commits: self.audit_writes.failed_commits.load(Relaxed),
            last_failure_unix_ms: (last_failure != 0).then_some(last_failure),
            failing: self.audit_writes.failing.load(Relaxed),
        }
    }

    /// Whether audit rows are going unrecorded: the newest audit commit
    /// failed, or read counts were dropped since the store opened because
    /// their summary rows could not be committed. Health degrades on this.
    pub fn audit_rows_unrecorded(&self) -> bool {
        self.audit_write_health().failing || self.read_summary_health().dropped_rows > 0
    }

    /// Append an audit row, chaining its hash to the previous row's.
    pub fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        self.append_audit_rows(std::slice::from_ref(event))
    }

    /// Append rows in order, chained, in one audit-only transaction: one
    /// commit for the lot, left out of the test-only durable-commit counter
    /// like [`FedStore::append_audit`].
    pub fn append_audit_rows(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        if events.is_empty() {
            return Ok(());
        }
        let result = with_audit_write_transaction(self, |transaction| {
            append_audit_rows_tx(transaction, events)?;
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeAuditBatchCommit) {
                return Err(fault_error(FaultPoint::BeforeAuditBatchCommit));
            }
            Ok(())
        });
        self.observe_audit_commit(result.is_ok());
        if result.is_ok() {
            self.notify_audit_append(events.len() as u64);
        }
        result
    }

    /// Append rows and return once they are written, together with whatever
    /// other sessions want to write at the same time.
    ///
    /// Every commit is a disk flush, and flushes run one after the other. A
    /// device that opens its lists sends a request for each at once, and each
    /// answer has to wait for its own row; with a commit for each row, the last
    /// list waits for all of them. Here one task for the whole store writes
    /// everything that waits in one transaction and then takes what has arrived
    /// meanwhile.
    ///
    /// A failure is logged and doesn't reach the caller: a missing row must not
    /// stop the answer that it records.
    pub async fn append_audit_grouped(self: &Arc<Self>, rows: Vec<AuditEvent>) {
        if rows.is_empty() {
            return;
        }
        let (written, done) = tokio::sync::oneshot::channel();
        let starts = {
            let mut queue = crate::lock_poison::lock(&self.audit_groups.0);
            queue.waiting.push(WaitingAuditRows {
                store: Arc::clone(self),
                rows,
                written,
            });
            !std::mem::replace(&mut queue.writing, true)
        };
        if starts {
            let turn = AuditGroupTurn {
                groups: Arc::clone(&self.audit_groups),
                finished: false,
            };
            // The task isn't awaited: it also writes for others, so it has to
            // go on when this caller is cancelled.
            drop(crate::blocking::start_blocking(
                "audit group append",
                move || turn.run(),
            ));
        }
        // An unwritten row was logged by the task.
        let _ = done.await;
    }

    /// Append a group of rows in one transaction, or one at a time if that
    /// fails, so that a row that can't be written, or a failure that passes,
    /// costs at most that row and not the whole group. It is logged as an error,
    /// because the record that shows tampering then has a gap.
    fn append_audit_rows_or_each(&self, rows: &[AuditEvent]) {
        let Err(error) = self.append_audit_rows(rows) else {
            return;
        };
        tracing::error!(target: "store", row_count = rows.len(), %error,
            "could not write a group of audit rows; writing them one at a time");
        for row in rows {
            if let Err(error) = self.append_audit(row) {
                tracing::error!(target: "store",
                    effect_id = %format_args!("{}:{}", row.incarnation, row.seq),
                    %error,
                    "could not write an audit row");
            }
        }
    }

    /// Audit a completed pure call. Only successful responses are folded; every
    /// other outcome first attempts its unchanged individual append. Failures are
    /// logged, as before, and its separate summary error count is still queued.
    pub async fn audit_pure(self: &Arc<Self>, event: AuditEvent) {
        if event.outcome.as_deref() != Some("response") {
            let store = Arc::clone(self);
            let individual = event.clone();
            match crate::blocking::run_blocking("pure audit append", move || {
                store.append_audit_batch(&[individual])
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::error!(target: "store", %error, "pure audit append failed")
                }
                Err(error) => tracing::error!(target: "store", %error, "pure audit task failed"),
            }
        }
        self.record_pure_summary(event).await;
    }

    /// Fold a completed pure call into the per-minute read summary only. A
    /// caller that writes the call's individual row itself (the forwarder's
    /// audit queue does, before the call's frame) uses this for the summary.
    pub async fn record_pure_summary(self: &Arc<Self>, event: AuditEvent) {
        let summaries = self
            .read_summaries
            .get_or_init(|| read_summary::ReadSummaries::start(Arc::downgrade(self)));
        summaries.record(event).await;
    }

    /// Read-summary rows the store has not yet committed, and any it dropped
    /// because the store stayed unable to commit them. Health reports these.
    pub fn read_summary_health(&self) -> ReadSummaryHealth {
        self.read_summaries
            .get()
            .map(read_summary::ReadSummaries::health)
            .unwrap_or_default()
    }

    /// Barrier for all previously queued reads, including a partial UTC minute.
    /// Serving owners call this on drain and after their tasks stop on shutdown.
    pub async fn flush_read_summaries(&self) {
        if let Some(summaries) = self.read_summaries.get() {
            summaries.flush().await;
        }
    }

    /// Append audit rows in order with one durable commit.
    pub fn append_audit_batch(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        if events.is_empty() {
            return Ok(());
        }
        let result = with_write_transaction(self, |transaction| {
            #[cfg(test)]
            self.audit_writer_lock_acquisitions
                .fetch_add(1, Ordering::SeqCst);
            append_audit_rows_tx(transaction, events)?;
            #[cfg(feature = "fault-hooks")]
            if self.fault_hooks.fail(FaultPoint::BeforeAuditBatchCommit) {
                return Err(fault_error(FaultPoint::BeforeAuditBatchCommit));
            }
            Ok(())
        });
        self.observe_audit_commit(result.is_ok());
        if result.is_ok() {
            self.notify_audit_append(events.len() as u64);
        }
        result
    }

    /// Verify the retained audit chain through the store's serialized writer.
    /// Offline diagnostics use [`verify_audit_chain_connection`] with their own
    /// immutable connection instead of opening or migrating the managed store.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn verify_audit_chain(&self) -> Result<AuditChainState, StoreError> {
        self.store.with_conn(verify_audit_chain_connection)
    }

    /// Audit row count (observability/test helper).
    ///
    /// This derives an exact count from the row-id endpoints while `row_id`
    /// remains contiguous: `INTEGER PRIMARY KEY AUTOINCREMENT` makes appends
    /// strictly monotonic and never reuses values, and the only production
    /// delete (`fed_audit_prune_batch`) removes `row_id <= K_batch`, a prefix.
    /// A future non-prefix production delete must change this implementation,
    /// because it would make the endpoint subtraction over-count.
    ///
    /// Keep these as two statements. SQLite optimizes a lone `MIN` or `MAX`
    /// endpoint lookup, but `MAX(row_id) - MIN(row_id) + 1` in one statement
    /// scans: on the 495,834-row live store that took 15.3 ms, versus 0.0126 ms
    /// for these lookups together and 4.953 ms for `COUNT(*)`.
    pub fn audit_len(&self) -> Result<u64, StoreError> {
        self.store.with_conn(|conn| {
            let min_row_id: Option<i64> =
                conn.query_row("SELECT MIN(row_id) FROM fed_audit", [], |row| row.get(0))?;
            let max_row_id: Option<i64> =
                conn.query_row("SELECT MAX(row_id) FROM fed_audit", [], |row| row.get(0))?;

            Ok(match (min_row_id, max_row_id) {
                (Some(min_row_id), Some(max_row_id)) => (max_row_id - min_row_id + 1) as u64,
                (None, None) => 0,
                // A disagreement would mean the table emptied between the two
                // statements. `with_conn` holds the connection mutex across both
                // and the store lease admits a single writer, so nothing reaches
                // this arm today. It falls back to the honest count rather than
                // panicking: this is an observability helper read by a background
                // worker, and aborting the retention task to report a row count
                // would trade a wrong number for a stopped pruner.
                _ => conn.query_row("SELECT COUNT(*) FROM fed_audit", [], |row| {
                    row.get::<_, i64>(0).map(|count| count as u64)
                })?,
            })
        })
    }

    /// Positional age boundary and exact production row count in two B-tree
    /// endpoint probes. Audit writers only append and retention deletes prefixes;
    /// no timestamp scan or write transaction is needed for an idle wake.
    pub fn audit_retention_snapshot(&self) -> Result<(u64, Option<u64>), StoreError> {
        self.store.with_conn(|conn| {
            let first: Option<(i64, i64)> = conn
                .query_row(
                    counted_sql("SELECT row_id, ts_unix_ms FROM fed_audit ORDER BY row_id LIMIT 1"),
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let last: Option<i64> = conn.query_row(
                counted_sql("SELECT MAX(row_id) FROM fed_audit"),
                [],
                |row| row.get(0),
            )?;
            Ok(match (first, last) {
                (Some((id, stamp)), Some(last)) => {
                    ((last - id + 1) as u64, Some(stamp.max(0) as u64))
                }
                _ => (0, None),
            })
        })
    }

    /// Reclaim acknowledged notices and terminal pairing diagnostics, with a
    /// separate deadline for remote receipts. Pending notices and active
    /// ceremonies are obligations, not garbage.
    pub fn prune_pairing_diagnostics_batch(
        &self,
        cutoff_ms: i64,
        now_ms: u64,
        batch_rows: u64,
    ) -> Result<u64, StoreError> {
        let limit = decimal_sql_value(batch_rows, "pairing retention batch_rows")?;
        let settle_at = now_ms;
        let now_ms = decimal_sql_value(now_ms, "pairing retention current time")?;
        if limit == 0 {
            return Ok(0);
        }
        let due = self.store.with_conn(|conn| {
            for (selection, cutoff) in [
                (acked_notices_for_prune!(), cutoff_ms),
                (QR_WINDOWS_FOR_PRUNE, cutoff_ms),
                (terminal_cpair_windows_for_prune!(), cutoff_ms),
                (expired_remote_receipts_for_prune!(), now_ms),
            ] {
                if conn
                    .prepare_cached(counted_sql(selection))?
                    .exists(rusqlite::params![cutoff, 1])?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
        // A QR window nobody claimed or watches is never retired by a session
        // or a watcher, so it is settled here before the cleanup below. This
        // runs after the reads above, so an idle pass still opens no writer.
        let settled = self.qr_settle_due_windows(settle_at)?;
        if !due && !settled {
            return Ok(0);
        }
        with_maybe_write_transaction(self, |tx| {
            let notices = tx.execute(
                concat!(
                    "DELETE FROM rdv_join_notices WHERE join_event_id IN (",
                    acked_notices_for_prune!(),
                    ")"
                ),
                rusqlite::params![cutoff_ms, limit],
            )?;
            // Pending confirmation can outlive the advertised open-window
            // expiry. Use the later of expiry and the pending deadline so a
            // recently completed ceremony retains its diagnostics for a window.
            let ids = {
                let mut select = tx.prepare_cached(QR_WINDOWS_FOR_PRUNE)?;
                let rows = select
                    .query_map(rusqlite::params![cutoff_ms, limit], |row| {
                        row.get::<_, i64>(0)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            for id in &ids {
                tx.execute("DELETE FROM qr_foreign_attempts WHERE window_id = ?1", [id])?;
                tx.execute("DELETE FROM qr_pairing_windows WHERE id = ?1", [id])?;
            }
            let computer_windows = tx.execute(
                concat!(
                    "DELETE FROM cpair_windows WHERE id IN (",
                    terminal_cpair_windows_for_prune!(),
                    ")"
                ),
                rusqlite::params![cutoff_ms, limit],
            )?;
            let remote_receipts = tx.execute(
                concat!(
                    "DELETE FROM remote_pair_receipts WHERE rowid IN (",
                    expired_remote_receipts_for_prune!(),
                    ")"
                ),
                rusqlite::params![now_ms, limit],
            )?;
            let deleted = (notices + ids.len() + computer_windows + remote_receipts) as u64;
            Ok((deleted, deleted > 0))
        })
    }

    pub fn next_pairing_diagnostics_ms(
        &self,
        retention_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT
                   (SELECT MIN(acked_at_ms) FROM rdv_join_notices n WHERE acked_at_ms IS NOT NULL
                          AND NOT EXISTS (SELECT 1 FROM rdv_ack_outbox o WHERE o.join_event_id = n.join_event_id)),
                   (SELECT MIN(MAX(expires_at_ms, COALESCE(claimed_at_ms, opened_at_ms) + 120000))
                          FROM qr_pairing_windows WHERE state IN ('granted','declined','expired')),
                   (SELECT MIN(ended_at_ms) FROM cpair_windows WHERE state IN ('granted','failed','declined','expired')),
                   (SELECT MIN(expires_ms) FROM remote_pair_receipts),
                   (SELECT MIN(CASE WHEN state = 'open' THEN expires_at_ms ELSE claimed_at_ms + 120000 END)
                          FROM qr_pairing_windows WHERE state IN ('open','claimed','pending'))",
                [],
                |row| {
                    let mut next = None;
                    for col in 0..5 {
                        if let Some(at) = row.get::<_, Option<i64>>(col)? {
                            let at = nonnegative_i64(at, "pairing diagnostics expiry")?;
                            let due = if col < 3 { at.saturating_add(retention_ms).saturating_add(1) } else { at };
                            next = Some(next.map_or(due, |current: u64| current.min(due)));
                        }
                    }
                    Ok(next)
                },
            )
        })
    }

    /// Run ONE bounded retention-prune batch against `fed_audit`.
    ///
    /// Retention prunes the oldest audit rows in bounded batches; the
    /// checkpoint seals the pruned prefix so the retained suffix stays a
    /// verifiable hash chain. This is the store-level primitive the retention
    /// worker calls; it is fail-open by construction (a plain store method
    /// returning `Result`, never joined to a ledger or append transaction).
    ///
    /// A new drain cycle passes `None` for `continuation_target`. Its first
    /// immediate transaction computes two logical prune targets and returns both
    /// components. Later batches pass them back, avoiding the `COUNT` and
    /// cap-boundary scan until the target is exhausted. If wall clock moves
    /// backward, only the age component is selected again against the lower
    /// cutoff; the positional cap component remains carried:
    ///
    /// - `K_age` (age target): the greatest existing row strictly below the
    ///   earliest within-window row (`ts_unix_ms >= cutoff`). A within-window
    ///   row is never age-eligible; over-retaining an older-`ts` row that lands
    ///   after a within-window row by position is safe.
    /// - `K_cap` (size target): when the table exceeds `max_rows`, the oldest
    ///   existing row such that pruning `<= K_cap` would leave `low_water` rows.
    ///   Under cap pressure this MAY prune rows still inside the age window —
    ///   bounding disk wins over holding the full window.
    /// - `K_target = max(K_age, K_cap)` (NULL-tolerant: a mixed NULL/non-NULL
    ///   pair selects the non-NULL; both NULL is a no-op).
    /// - `K_batch` = the greatest existing `row_id` among the oldest `batch_rows`
    ///   rows with `row_id <= K_target`. The `DELETE` is bounded to `<=
    ///   batch_rows` by construction.
    ///
    /// The boundary row's `row_hash` is read BEFORE the delete (the boundary
    /// row itself is removed), then the delete and the checkpoint UPSERT
    /// co-commit. A stale/duplicate batch whose boundary is not strictly past
    /// the current seal is a no-op (monotonic-seal guard). Zero rows deleted
    /// skips the UPSERT entirely.
    pub fn fed_audit_prune_batch(
        &self,
        cutoff_unix_ms: i64,
        max_rows: u64,
        low_water: u64,
        batch_rows: u64,
        continuation_target: Option<AuditPruneContinuation>,
    ) -> Result<AuditPruneOutcome, StoreError> {
        self.fed_audit_prune_batch_with_snapshot(
            cutoff_unix_ms,
            max_rows,
            low_water,
            batch_rows,
            continuation_target,
            &mut None,
        )
    }

    pub fn fed_audit_prune_batch_with_snapshot(
        &self,
        cutoff_unix_ms: i64,
        max_rows: u64,
        low_water: u64,
        batch_rows: u64,
        continuation_target: Option<AuditPruneContinuation>,
        idle_oldest: &mut Option<Option<u64>>,
    ) -> Result<AuditPruneOutcome, StoreError> {
        // A zero batch size cannot make progress and would loop forever in a
        // self-rescheduling worker, so reject it loudly rather than no-op.
        // debug_assert catches it in tests; the Err guards release builds.
        debug_assert!(
            batch_rows > 0,
            "fed_audit_prune_batch: batch_rows must be > 0"
        );
        if batch_rows == 0 {
            return Err(StoreError::Backend(
                "fed_audit_prune_batch: batch_rows must be > 0".to_string(),
            ));
        }
        let batch_rows_i64 = decimal_sql_value(batch_rows, "batch_rows")?;
        let max_rows_i64 = decimal_sql_value(max_rows, "max_rows")?;
        let low_water_i64 = decimal_sql_value(low_water, "low_water")?;

        if continuation_target.is_none() {
            let (count, oldest) = self.audit_retention_snapshot()?;
            if count <= max_rows
                && !oldest.is_some_and(|stamp| (stamp as i128) < i128::from(cutoff_unix_ms))
            {
                *idle_oldest = Some(oldest);
                return Ok(AuditPruneOutcome {
                    chain_broken_at: None,
                    break_preserved: false,
                    cap_pruned_within_window: false,
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: None,
                    target_exhausted: true,
                });
            }
        }

        let mut chain_broken = None;
        with_audit_write_transaction(self, |transaction| {
            let mut continuation_target = if let Some(target) = continuation_target {
                target
            } else {
                #[cfg(any(test, feature = "fault-hooks"))]
                self.audit_prune_target_selections
                    .fetch_add(1, Ordering::SeqCst);

                // --- K_age: greatest existing row strictly below the earliest
                // within-window row. The COALESCE shape covers every case:
                //   empty table            -> no row -> None
                //   all within window      -> min_in = first row -> row_id < first empty -> None
                //   none within window     -> min_in NULL -> row_id < MAX+1 -> newest row
                //   gap before min_in      -> DESC LIMIT 1 picks the greatest existing
                //                            row below the gap, never the hole.
                let k_age: Option<i64> = transaction
                    .query_row(
                        AUDIT_K_AGE_QUERY,
                        rusqlite::params![cutoff_unix_ms],
                        |row| row.get(0),
                    )
                    .optional()?;

                // --- K_cap: when the table exceeds max_rows, the oldest
                // existing row such that pruning <= K_cap leaves low_water
                // rows. This target-selection COUNT/OFFSET runs only for the
                // first batch in a drain cycle.
                let count: i64 =
                    transaction
                        .query_row("SELECT COUNT(*) FROM fed_audit", [], |row| row.get(0))?;
                let k_cap: Option<i64> = if count > max_rows_i64 && count > low_water_i64 {
                    let offset = count - low_water_i64 - 1;
                    transaction
                        .query_row(
                            "SELECT row_id FROM fed_audit
                              ORDER BY row_id ASC
                              LIMIT 1 OFFSET ?1",
                            rusqlite::params![offset],
                            |row| row.get(0),
                        )
                        .optional()?
                } else {
                    None
                };

                AuditPruneContinuation {
                    age_target_row_id: k_age,
                    age_cutoff_unix_ms: cutoff_unix_ms,
                    cap_target_row_id: k_cap,
                }
            };

            // An age target is a claim about wall clock. A lower cutoff means
            // previously old rows can be inside the retention window again, so
            // select only that component again. The cap target is a row-count
            // boundary and must keep draining even after the table falls below
            // max_rows.
            if cutoff_unix_ms < continuation_target.age_cutoff_unix_ms {
                #[cfg(any(test, feature = "fault-hooks"))]
                self.audit_prune_target_selections
                    .fetch_add(1, Ordering::SeqCst);
                continuation_target.age_target_row_id = transaction
                    .query_row(
                        AUDIT_K_AGE_QUERY,
                        rusqlite::params![cutoff_unix_ms],
                        |row| row.get(0),
                    )
                    .optional()?;
                continuation_target.age_cutoff_unix_ms = cutoff_unix_ms;
            }

            // --- K_target = NULL-tolerant max. Both NULL -> no work,
            // without touching the checkpoint.
            let Some(k_target) = continuation_target.target_row_id() else {
                return Ok(AuditPruneOutcome {
                    chain_broken_at: None,
                    break_preserved: false,
                    cap_pruned_within_window: false,
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: None,
                    target_exhausted: true,
                });
            };

            // --- K_batch: select at most one extra eligible row beyond the
            // bounded batch. The extra row tells us whether the carried target
            // remains without a post-delete prefix COUNT. NULL means no
            // eligible rows remain, including a target row removed by another
            // pruner between cycles.
            let selection_rows_i64 = batch_rows_i64.saturating_add(1);
            let (k_batch, target_has_more): (Option<i64>, bool) = transaction.query_row(
                "WITH candidates AS MATERIALIZED (
                    SELECT row_id FROM fed_audit
                     WHERE row_id <= ?1
                     ORDER BY row_id ASC
                     LIMIT ?2
                 )
                 SELECT (
                            SELECT MAX(row_id) FROM (
                                SELECT row_id FROM candidates
                                 ORDER BY row_id ASC
                                 LIMIT ?3
                            )
                        ),
                        EXISTS(
                            SELECT 1 FROM candidates
                             ORDER BY row_id ASC
                             LIMIT 1 OFFSET ?3
                        )",
                rusqlite::params![k_target, selection_rows_i64, batch_rows_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let Some(k_batch) = k_batch else {
                return Ok(AuditPruneOutcome {
                    chain_broken_at: None,
                    break_preserved: false,
                    cap_pruned_within_window: false,
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            };

            // --- Monotonic-seal guard: a checkpoint already sealed at or past
            // this batch's boundary means this is a stale duplicate (a racing
            // pruner already advanced the seal). No-op without deleting.
            let checkpoint: Option<(i64, String, i64)> = transaction
                .query_row(
                    counted_sql("SELECT sealed_row_id, sealed_row_hash, pruned_rows FROM fed_audit_checkpoint WHERE id = 1"),
                    [],
                    |row| Ok((row.get(0)?, audit_checkpoint_hash(row, 1)?, row.get(2)?)),
                )
                .optional()?;
            if checkpoint.as_ref().is_some_and(|(sealed, _, _)| *sealed >= k_batch) {
                return Ok(AuditPruneOutcome {
                    chain_broken_at: None,
                    break_preserved: false,
                    cap_pruned_within_window: false,
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            }

            // This transaction deletes the oldest audit rows and stores the hash
            // of the last deleted row as the new checkpoint, so later readers
            // trust the chain from that hash onward. Verify the rows about to be
            // deleted first: sealing a checkpoint over a broken prefix would
            // erase the evidence and make the break invisible. A break is
            // therefore copied out to an evidence file before anything past it
            // is sealed; if that copy fails, nothing is deleted. Rows at or
            // below the seal should not exist at all; the delete below would
            // remove them unverified, so any that are present are a break too.
            let sealed_row_id = checkpoint.as_ref().map(|(id, _, _)| *id);
            let below_seal: Option<i64> = match sealed_row_id {
                Some(sealed) => transaction
                    .query_row(
                        "SELECT row_id FROM fed_audit WHERE row_id <= ?1
                          ORDER BY row_id ASC LIMIT 1",
                        [sealed],
                        |row| row.get(0),
                    )
                    .optional()?,
                None => None,
            };
            let found = match below_seal {
                Some(row_id) => Some(AuditBreak::BelowSeal(row_id)),
                None => verify_audit_rows_through(
                    transaction,
                    sealed_row_id,
                    checkpoint
                        .as_ref()
                        .map(|(_, hash, _)| hash.clone())
                        .unwrap_or_else(|| GENESIS_HASH.to_string()),
                    Some(k_batch),
                )?
                .1
                .map(AuditBreak::AfterSeal),
            };
            if let Some(found) = found {
                let row_id = match found {
                    AuditBreak::AfterSeal(row_id) | AuditBreak::BelowSeal(row_id) => row_id,
                };
                chain_broken = Some(row_id);
                return self
                    .reseal_past_audit_break(transaction, checkpoint.as_ref(), found)
                    .map_err(|error| {
                        tracing::error!(target: "store", row_id, %error,
                            "audit chain broken, and its evidence could not be preserved, so audit pruning stays refused");
                        rusqlite::Error::InvalidParameterName("audit_chain_broken".into())
                    });
            }

            // --- Read the boundary row's hash BEFORE the delete: the boundary
            // row itself is deleted, so its hash must be captured now to seal
            // the checkpoint. K_batch is a real existing row by construction.
            let k_batch_hash: String = transaction.query_row(
                "SELECT row_hash FROM fed_audit WHERE row_id = ?1",
                rusqlite::params![k_batch],
                |row| row.get(0),
            )?;

            let cap_pruned_within_window = continuation_target.cap_target_row_id.is_some()
                && transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM fed_audit WHERE row_id <= ?1 AND ts_unix_ms >= ?2)",
                    rusqlite::params![k_batch, cutoff_unix_ms], |row| row.get::<_, bool>(0),
                )?;

            // --- Bounded prefix delete: <= batch_rows rows by construction.
            let deleted = transaction.execute(
                "DELETE FROM fed_audit WHERE row_id <= ?1",
                rusqlite::params![k_batch],
            )? as u64;

            // Skip the checkpoint UPSERT entirely when nothing was deleted (a
            // guard: advancing the seal without a real boundary row would
            // anchor the chain to a non-existent predecessor).
            if deleted == 0 {
                return Ok(AuditPruneOutcome {
                    chain_broken_at: None,
                    break_preserved: false,
                    cap_pruned_within_window: false,
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            }

            // Crash-atomicity fault hook: arming this point between the DELETE
            // and the UPSERT makes the transaction fail, so rollback leaves the
            // rows and checkpoint exactly as before — the co-commit invariant.
            #[cfg(feature = "fault-hooks")]
            if self
                .fault_hooks
                .fail(FaultPoint::BeforeAuditPruneCheckpointUpsert)
            {
                return Err(fault_error(FaultPoint::BeforeAuditPruneCheckpointUpsert));
            }

            // --- Checkpoint UPSERT (co-commit with the delete). Read the prior
            // pruned_rows in this same transaction so the cumulative count
            // advances atomically with the seal (0 when no prior checkpoint).
            let prior_pruned = checkpoint.as_ref().map_or(0, |(_, _, count)| *count);
            let deleted_sql = i64::try_from(deleted).map_err(|_| {
                rusqlite::Error::ToSqlConversionFailure(
                    "audit prune batch deleted more rows than SQLite INTEGER".into(),
                )
            })?;
            let new_pruned = prior_pruned.checked_add(deleted_sql).ok_or_else(|| {
                rusqlite::Error::ToSqlConversionFailure(
                    "pruned_rows cumulative count overflow".into(),
                )
            })?;
            transaction.execute(
                "INSERT INTO fed_audit_checkpoint
                    (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    sealed_row_id = excluded.sealed_row_id,
                    sealed_row_hash = excluded.sealed_row_hash,
                    sealed_at_unix_ms = excluded.sealed_at_unix_ms,
                    pruned_rows = excluded.pruned_rows",
                rusqlite::params![
                    k_batch,
                    k_batch_hash.as_bytes(),
                    sql_seq(now_unix_ms(), "now_unix_ms")?,
                    new_pruned,
                ],
            )?;
            // A prune never writes the age base: only an age pass advances it
            // (`audit_age_cutoff_advance`), so a row-cap prune run with a
            // wrong clock cannot store a cutoff from that clock.

            Ok(AuditPruneOutcome {
                chain_broken_at: None,
                break_preserved: false,
                cap_pruned_within_window,
                deleted_rows: deleted,
                sealed_row_id: Some(k_batch),
                continuation_target: Some(continuation_target),
                target_exhausted: !target_has_more,
            })
        })
        .or_else(|error| match chain_broken {
            Some(row_id) => Ok(AuditPruneOutcome {
                chain_broken_at: Some(row_id),
                break_preserved: false,
                cap_pruned_within_window: false,
                deleted_rows: 0,
                sealed_row_id: None,
                continuation_target: None,
                target_exhausted: true,
            }),
            None => Err(error),
        })
        .inspect_err(|_| {
            // A failed batch needs a prompt retry after the next committed
            // append, even when it falls between the usual burst wake marks.
            self.audit_append_wake_rows.store(0, std::sync::atomic::Ordering::Relaxed);
        })
    }

    /// The recorded audit chain breaks not yet acknowledged: how many, and the
    /// newest as its row id and evidence file name. Health reports them until
    /// an operator runs `ck callosum audit acknowledge-break`.
    pub fn audit_unacknowledged_breaks(&self) -> Result<AuditBreakStatus, StoreError> {
        self.store.with_conn(|conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM fed_audit_breaks WHERE acknowledged_at_unix_ms IS NULL",
                [],
                |row| row.get(0),
            )?;
            let newest = conn
                .query_row(
                    "SELECT row_id, evidence_file FROM fed_audit_breaks
                      WHERE acknowledged_at_unix_ms IS NULL
                      ORDER BY found_at_unix_ms DESC, row_id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            Ok(AuditBreakStatus {
                count: u64::try_from(count).unwrap_or(0),
                newest,
            })
        })
    }

    /// Copy the rows the break's delete will remove, verbatim, to a new
    /// owner-only evidence file in the `audit-breaks` folder beside the store,
    /// then seal past the break inside `transaction`: delete those rows,
    /// record the break for health, and append an audit row naming the row
    /// and the file.
    ///
    /// For a row after the seal that failed verification, the rows from the
    /// seal through it are removed and the seal moves to it, at the hash that
    /// row stores. That lets the rows after it verify again when only that row
    /// was altered; if its stored hash was altered too, the next row breaks
    /// and is preserved the same way. For rows present again at or below the
    /// seal, those rows are removed and the seal stays where it is.
    ///
    /// An existing evidence file is never replaced. An error before the file
    /// is written leaves the store untouched, and one after it rolls the
    /// transaction back; either way the caller refuses to prune.
    fn reseal_past_audit_break(
        &self,
        transaction: &rusqlite::Transaction<'_>,
        checkpoint: Option<&(i64, String, i64)>,
        found: AuditBreak,
    ) -> Result<AuditPruneOutcome, String> {
        let (sealed_row_id, sealed_row_hash, prior_pruned) = match checkpoint {
            Some((row_id, hash, pruned)) => (Some(*row_id), hash.clone(), *pruned),
            None => (None, GENESIS_HASH.to_string(), 0),
        };
        // `through` bounds both the evidence and the delete, so the file holds
        // exactly the rows that are removed.
        let (break_row_id, through) = match (found, sealed_row_id) {
            (AuditBreak::AfterSeal(row_id), _) => (row_id, row_id),
            (AuditBreak::BelowSeal(row_id), Some(sealed)) => (row_id, sealed),
            (AuditBreak::BelowSeal(_), None) => {
                return Err("a row below the seal was reported with no seal".into())
            }
        };
        let mut evidence = serde_json::json!({
            "store_incarnation": self.incarnation(),
            "seal": {"row_id": sealed_row_id, "row_hash": sealed_row_hash},
            "break_row_id": break_row_id,
            "below_seal": matches!(found, AuditBreak::BelowSeal(_)),
        })
        .to_string();
        evidence.push('\n');
        {
            let mut rows = transaction
                .prepare(
                    "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                            decision, outcome, duration_ms, detail, prev_hash, row_hash,
                            hash_version
                       FROM fed_audit WHERE row_id <= ?1 ORDER BY row_id",
                )
                .map_err(|error| error.to_string())?;
            let names: Vec<String> = rows.column_names().map(str::to_owned).collect();
            let mut cursor = rows.query([through]).map_err(|error| error.to_string())?;
            while let Some(row) = cursor.next().map_err(|error| error.to_string())? {
                let mut line = serde_json::Map::new();
                for (index, name) in names.iter().enumerate() {
                    // Every column is copied as stored, whatever its type, so
                    // a damaged row is preserved rather than failing the copy.
                    let value = row
                        .get_ref(index)
                        .map_or(serde_json::Value::Null, audit_column_json);
                    line.insert(name.clone(), value);
                }
                evidence.push_str(&serde_json::Value::Object(line).to_string());
                evidence.push('\n');
            }
        }
        let dir = ensure_audit_break_dir(self.data_dir())
            .map_err(|error| format!("create the {AUDIT_BREAKS_DIR} folder: {error}"))?;
        let mut file_name = None;
        for attempt in 0..1_000 {
            let name = audit_break_file_name(self.incarnation(), break_row_id, attempt);
            let path = dir.join(&name);
            match std::fs::symlink_metadata(&path) {
                // A file that already holds exactly this evidence was written by
                // an earlier attempt at this same break whose seal then failed
                // and rolled back. Reuse it, so retrying a break that cannot be
                // sealed (once per restart) does not add a copy each time.
                Ok(metadata)
                    if metadata.is_file()
                        && metadata.len() == evidence.len() as u64
                        && std::fs::read(&path)
                            .is_ok_and(|stored| stored == evidence.as_bytes()) =>
                {
                    file_name = Some(name);
                    break;
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("inspect {}: {error}", path.display())),
            }
            let mut staged = fed_core::atomic_file::AtomicFile::new(
                &path,
                fed_core::atomic_file::FileMode::OwnerOnly,
            )
            .map_err(|error| format!("stage {}: {error}", path.display()))?;
            staged
                .write_all(evidence.as_bytes())
                .map_err(|error| format!("write {}: {error}", path.display()))?;
            // Publish without replacing: another file of this name, however it
            // got there, is evidence too.
            match staged.publish(true) {
                Ok(()) => {
                    file_name = Some(name);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(format!("publish {}: {error}", path.display())),
            }
        }
        let file_name = file_name.ok_or_else(|| {
            format!("no free evidence file name for the break at row {break_row_id}")
        })?;

        let (new_seal_row_id, new_seal_hash) = match found {
            AuditBreak::BelowSeal(_) => (through, sealed_row_hash),
            AuditBreak::AfterSeal(row_id) => {
                let hash = transaction
                    .query_row(
                        "SELECT row_hash FROM fed_audit WHERE row_id = ?1",
                        [row_id],
                        |row| row.get_ref(0).map(audit_hash_lossy),
                    )
                    .map_err(|error| format!("read the broken row's hash: {error}"))?;
                (row_id, hash)
            }
        };
        let sealed = (|| -> rusqlite::Result<u64> {
            let deleted =
                transaction.execute("DELETE FROM fed_audit WHERE row_id <= ?1", [through])? as u64;
            let pruned = prior_pruned
                .checked_add(i64::try_from(deleted).unwrap_or(i64::MAX))
                .ok_or_else(|| {
                    rusqlite::Error::ToSqlConversionFailure(
                        "pruned_rows cumulative count overflow".into(),
                    )
                })?;
            let now = sql_seq(now_unix_ms(), "now_unix_ms")?;
            transaction.execute(
                "INSERT INTO fed_audit_checkpoint
                    (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    sealed_row_id = excluded.sealed_row_id,
                    sealed_row_hash = excluded.sealed_row_hash,
                    sealed_at_unix_ms = excluded.sealed_at_unix_ms,
                    pruned_rows = excluded.pruned_rows",
                rusqlite::params![new_seal_row_id, new_seal_hash.as_bytes(), now, pruned],
            )?;
            transaction.execute(
                "INSERT INTO fed_audit_breaks (row_id, evidence_file, found_at_unix_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(row_id) DO UPDATE SET evidence_file = excluded.evidence_file,
                    found_at_unix_ms = excluded.found_at_unix_ms,
                    acknowledged_at_unix_ms = NULL",
                rusqlite::params![break_row_id, file_name, now],
            )?;
            append_audit_rows_tx(
                transaction,
                &[AuditEvent {
                    ts_unix_ms: now_unix_ms(),
                    peer_fingerprint: "local".into(),
                    incarnation: String::new(),
                    seq: 0,
                    module: "callosum".into(),
                    tool: "audit".into(),
                    decision: "audit_chain_break".into(),
                    outcome: None,
                    duration_ms: None,
                    detail: Some(
                        serde_json::json!({
                            "break_row_id": break_row_id,
                            "evidence_file": file_name,
                        })
                        .to_string(),
                    ),
                }],
            )?;
            Ok(deleted)
        })()
        .map_err(|error| format!("seal past the break: {error}"))?;
        tracing::error!(target: "store", row_id = break_row_id,
            path = %format_args!("{AUDIT_BREAKS_DIR}/{file_name}"),
            "audit chain broken; the rows removed past the break were copied to a file beside the store and pruning sealed past them. Run `ck callosum audit acknowledge-break` once the file has been examined.");
        Ok(AuditPruneOutcome {
            chain_broken_at: Some(break_row_id),
            break_preserved: true,
            cap_pruned_within_window: false,
            deleted_rows: sealed,
            sealed_row_id: Some(new_seal_row_id),
            // The targets were chosen against the old seal; the next batch
            // chooses them again from the new one.
            continuation_target: None,
            target_exhausted: false,
        })
    }

    /// The base the next age cutoff is measured from: the cutoff the last age
    /// pass advanced to. When none is stored yet it is set now, before
    /// anything is pruned, to the oldest retained row's timestamp or
    /// `wall_cutoff`, whichever is earlier (`wall_cutoff` for an empty log).
    pub fn audit_age_cutoff_base_or_init(&self, wall_cutoff: i64) -> Result<i64, StoreError> {
        let recorded: Option<i64> = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT cutoff_unix_ms FROM fed_audit_age_cutoff WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
        })?;
        if let Some(base) = recorded {
            return Ok(base);
        }
        with_audit_write_transaction(self, |tx| {
            let oldest: Option<i64> = tx
                .query_row(
                    "SELECT ts_unix_ms FROM fed_audit ORDER BY row_id LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            let initial = oldest.map_or(wall_cutoff, |oldest| oldest.min(wall_cutoff));
            tx.execute(
                "INSERT INTO fed_audit_age_cutoff (id, cutoff_unix_ms) VALUES (1, ?1)
                 ON CONFLICT(id) DO NOTHING",
                [initial],
            )?;
            tx.query_row(
                "SELECT cutoff_unix_ms FROM fed_audit_age_cutoff WHERE id = 1",
                [],
                |row| row.get(0),
            )
        })
    }

    /// Record that an age pass advanced its cutoff to `cutoff`. The base never
    /// moves back.
    pub fn audit_age_cutoff_advance(&self, cutoff: i64) -> Result<(), StoreError> {
        with_audit_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO fed_audit_age_cutoff (id, cutoff_unix_ms) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET
                    cutoff_unix_ms = MAX(cutoff_unix_ms, excluded.cutoff_unix_ms)",
                [cutoff],
            )
            .map(|_| ())
        })
    }

    /// Rowid-B-tree existence check: does any existing row sit older-by-position
    /// than the age boundary (i.e. is there still an age-eligible prefix to
    /// drain)? This check reuses the age-boundary query shape (`K_age`) with
    /// `LIMIT 1`, returning true when a row remains before the boundary so the
    /// retention worker can schedule another drain. SQLite resolves it from
    /// `fed_audit`'s rowid B-tree, so it is cheap because the age boundary is
    /// found by position rather than by a timestamp scan. It measured 0.006 ms
    /// on a 375,961-row production-shaped table; no timestamp index is warranted.
    pub fn fed_audit_age_prefix_remains(&self, cutoff_unix_ms: i64) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let exists: Option<i64> = conn
                .query_row(
                    AUDIT_AGE_PREFIX_REMAINS_QUERY,
                    rusqlite::params![cutoff_unix_ms],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(exists.is_some())
        })
    }
}

/// The SQLite INTEGER column value for an audit timestamp, sequence or
/// duration. Audit values come from clocks, counters and callers alike, so a
/// value past `i64::MAX` is refused; casting it would store a negative number
/// under a hash chain that recorded the unsigned one.
pub(super) fn audit_sql_value(value: u64, name: &str) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|_| {
        domain_error(
            StoreDomain::Audit,
            &format!("{name} exceeds SQLite INTEGER"),
        )
    })
}

/// The unsigned value of an audit column read back for verification. A stored
/// negative number cannot be what an append wrote, so it fails the read here
/// instead of being cast into a `u64` that the hash would then disagree with.
pub(super) fn audit_row_value(value: i64, column: usize, name: &str) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(domain_error(
                StoreDomain::Audit,
                &format!("{name} is negative in a stored audit row"),
            )),
        )
    })
}

/// Checkpoint hashes are stored as blobs, while accepting text from manually
/// created databases so a legacy or operator-created seal remains readable.
pub(super) fn audit_checkpoint_hash(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<String> {
    match row.get_ref(column)? {
        rusqlite::types::ValueRef::Blob(hash) | rusqlite::types::ValueRef::Text(hash) => {
            Ok(String::from_utf8_lossy(hash).into_owned())
        }
        value => Err(rusqlite::Error::InvalidColumnType(
            column,
            "sealed_row_hash".to_string(),
            value.data_type(),
        )),
    }
}

/// Read the predecessor while the append transaction owns the serialized write
/// lock. A full prune leaves no row, so the seal becomes the next chain root.
///
/// The newest row's hash is read whatever its stored type (see
/// [`audit_hash_lossy`]). A damaged hash there must not refuse every later
/// append, including the audited ledger commits that record call outcomes:
/// the new row chains from the damaged value as stored, and the next prune
/// finds the damaged row, preserves it as a break and seals past it at that
/// same value, so the rows after it verify again.
pub(super) fn audit_predecessor_hash(
    transaction: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<String> {
    let newest_row: Option<String> = transaction
        .query_row(
            "SELECT row_hash FROM fed_audit ORDER BY row_id DESC LIMIT 1",
            [],
            |row| row.get_ref(0).map(audit_hash_lossy),
        )
        .optional()?;
    if let Some(row_hash) = newest_row {
        return Ok(row_hash);
    }

    let checkpoint_hash: Option<String> = transaction
        .query_row(
            "SELECT sealed_row_hash FROM fed_audit_checkpoint WHERE id = 1",
            [],
            |row| audit_checkpoint_hash(row, 0),
        )
        .optional()?;
    Ok(checkpoint_hash.unwrap_or_else(|| GENESIS_HASH.to_string()))
}

/// Append `events` to the audit chain, in order, inside the caller's write
/// transaction, and return how many rows were appended.
///
/// The audit append APIs, the audited ledger record and QR pairing's
/// ceremony rows (`store_pairing.rs`) insert through here, so each chained
/// row is hashed against the predecessor read inside the same transaction
/// that inserts it. The caller commits, and fires the audit prune wake (if
/// it fires one) only after that commit succeeds.
pub(super) fn append_audit_rows_tx(
    transaction: &rusqlite::Transaction<'_>,
    events: &[AuditEvent],
) -> rusqlite::Result<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let mut prev_hash = audit_predecessor_hash(transaction)?;
    let mut insert = transaction.prepare_cached(
        "INSERT INTO fed_audit
         (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
          decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    for event in events {
        let row_hash = hash_row(&prev_hash, event, AUDIT_HASH_VERSION);
        // An audit row is evidence: a value that no longer fits the column is
        // refused here rather than wrapped into a negative number, and
        // `AuditEvent` is public, so a caller's own large `u64` reaches this
        // check. The hash above covers the unsigned value, as it did before.
        let duration_ms = event
            .duration_ms
            .map(|duration| audit_sql_value(duration, "duration_ms"))
            .transpose()?;
        insert.execute(rusqlite::params![
            audit_sql_value(event.ts_unix_ms, "ts_unix_ms")?,
            event.peer_fingerprint,
            event.incarnation,
            audit_sql_value(event.seq, "seq")?,
            event.module,
            event.tool,
            event.decision,
            event.outcome,
            duration_ms,
            event.detail,
            prev_hash,
            row_hash,
            AUDIT_HASH_VERSION,
        ])?;
        prev_hash = row_hash;
    }
    Ok(events.len())
}

/// NULL-tolerant logical max for the prune targets: a mixed NULL/non-NULL
/// pair selects the non-NULL value (never becomes NULL); both NULL -> None.
/// This is `max(K_age, K_cap)` where either target may be absent.
fn null_tolerant_max(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn verify_audit_rows_through(
    transaction: &rusqlite::Transaction<'_>,
    sealed_row_id: Option<i64>,
    mut expected_prev: String,
    through_row_id: Option<i64>,
) -> rusqlite::Result<(bool, Option<i64>)> {
    let query = "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module,
                tool, decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version
         FROM fed_audit WHERE row_id > ?1 AND row_id <= ?2 ORDER BY row_id ASC";
    let mut statement = transaction.prepare(query)?;
    let mut rows = statement.query(rusqlite::params![
        sealed_row_id.unwrap_or(i64::MIN),
        through_row_id.unwrap_or(i64::MAX)
    ])?;
    let mut saw_row = false;
    let mut broken_at = None;
    while let Some(row) = rows.next()? {
        let row_id: i64 = row.get(0)?;
        if !saw_row && sealed_row_id.is_none() && row_id != 1 {
            return Ok((true, Some(row_id)));
        }
        saw_row = true;
        // A row whose columns cannot be decoded (text that is not UTF-8, a
        // negative count, a wrong type) is damaged, so it is a break at this
        // row like any other, never an error that would stop pruning with no
        // evidence kept.
        let decoded = (|| -> rusqlite::Result<(AuditEvent, String, String, i64)> {
            let event = AuditEvent {
                ts_unix_ms: audit_row_value(row.get(1)?, 1, "ts_unix_ms")?,
                peer_fingerprint: row.get(2)?,
                incarnation: row.get(3)?,
                seq: audit_row_value(row.get(4)?, 4, "seq")?,
                module: row.get(5)?,
                tool: row.get(6)?,
                decision: row.get(7)?,
                outcome: row.get(8)?,
                duration_ms: row
                    .get::<_, Option<i64>>(9)?
                    .map(|duration| audit_row_value(duration, 9, "duration_ms"))
                    .transpose()?,
                detail: row.get(10)?,
            };
            Ok((event, row.get(11)?, row.get(12)?, row.get(13)?))
        })();
        let Ok((event, prev_hash, row_hash, hash_version)) = decoded else {
            broken_at = Some(row_id);
            break;
        };
        let legacy_row_carries_detail = matches!(
            hash_version,
            LEGACY_AUDIT_HASH_VERSION | PREVIOUS_AUDIT_HASH_VERSION
        ) && event.detail.is_some();
        if !matches!(
            hash_version,
            LEGACY_AUDIT_HASH_VERSION | PREVIOUS_AUDIT_HASH_VERSION | AUDIT_HASH_VERSION
        ) || legacy_row_carries_detail
            || prev_hash != expected_prev
            || row_hash != hash_row(&prev_hash, &event, hash_version)
        {
            broken_at = Some(row_id);
            break;
        }
        expected_prev = row_hash;
    }
    Ok((saw_row, broken_at))
}

/// [`with_write_transaction`] for audit-only writes (a single appended row,
/// a retention prune), left out of the test-only durable-commit counter.
/// Tests use that counter to pin how many state commits a serving path
/// makes, for example one watermark commit for a refused call; the audit row
/// the same call appends is a separate write those counts deliberately
/// exclude.
fn with_audit_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    store.store.with_conn(|conn| {
        #[cfg(test)]
        store
            .audit_writer_lock_acquisitions
            .fetch_add(1, Ordering::SeqCst);
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        transaction.commit()?;
        Ok(value)
    })
}

/// Deterministic row hash: sha256 over the previous hash and every field in a
/// length-prefixed encoding (no delimiter-injection ambiguity).
pub(super) fn hash_row(prev_hash: &str, event: &AuditEvent, hash_version: i64) -> String {
    use sha2::{Digest, Sha256};

    fn feed(hasher: &mut Sha256, part: &str) {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }

    fn feed_option(hasher: &mut Sha256, value: Option<&str>) {
        match value {
            Some(value) => {
                feed(hasher, "1");
                feed(hasher, value);
            }
            None => feed(hasher, "0"),
        }
    }

    let mut hasher = Sha256::new();
    feed(&mut hasher, prev_hash);
    feed(&mut hasher, &event.ts_unix_ms.to_string());
    feed(&mut hasher, &event.peer_fingerprint);
    feed(&mut hasher, &event.incarnation);
    feed(&mut hasher, &event.seq.to_string());
    feed(&mut hasher, &event.module);
    feed(&mut hasher, &event.tool);
    feed(&mut hasher, &event.decision);
    if hash_version == LEGACY_AUDIT_HASH_VERSION {
        feed(&mut hasher, event.outcome.as_deref().unwrap_or(""));
        feed(
            &mut hasher,
            &event.duration_ms.map(|d| d.to_string()).unwrap_or_default(),
        );
    } else if hash_version == PREVIOUS_AUDIT_HASH_VERSION {
        feed(&mut hasher, &hash_version.to_string());
        feed_option(&mut hasher, event.outcome.as_deref());
        let duration = event.duration_ms.map(|duration| duration.to_string());
        feed_option(&mut hasher, duration.as_deref());
    } else {
        feed(&mut hasher, &hash_version.to_string());
        feed_option(&mut hasher, event.outcome.as_deref());
        let duration = event.duration_ms.map(|duration| duration.to_string());
        feed_option(&mut hasher, duration.as_deref());
        feed_option(&mut hasher, event.detail.as_deref());
    }
    hex::encode(hasher.finalize())
}
