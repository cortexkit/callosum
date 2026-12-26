//! Durable once-only admission for share calls, separate from the effect ledger.

use super::*;
use fed_core::share::*;
use rusqlite::params;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const SHARE_PRUNE_BATCH: usize = 128;

pub(crate) struct ShareStoreState {
    ready: AtomicBool,
    process: String,
    counter: AtomicU64,
    orphan_scan: Mutex<(u64, u64)>,
    prune_wake: Notify,
    live: Arc<Mutex<BTreeSet<String>>>,
    attempts: Arc<Mutex<BTreeMap<ShareKey, usize>>>,
    #[cfg(test)]
    before_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(any(test, feature = "fault-hooks"))]
    sweeps_completed: AtomicU64,
    #[cfg(test)]
    cap_count_queries: AtomicU64,
    #[cfg(test)]
    maintenance_writers: AtomicU64,
}

impl Default for ShareStoreState {
    fn default() -> Self {
        Self {
            ready: AtomicBool::new(false),
            process: uuid::Uuid::new_v4().to_string(),
            counter: AtomicU64::new(0),
            orphan_scan: Mutex::new((0, 0)),
            prune_wake: Notify::new(),
            live: Arc::new(Mutex::new(BTreeSet::new())),
            attempts: Arc::default(),
            #[cfg(test)]
            before_commit: Mutex::new(None),
            #[cfg(any(test, feature = "fault-hooks"))]
            sweeps_completed: AtomicU64::new(0),
            #[cfg(test)]
            cap_count_queries: AtomicU64::new(0),
            #[cfg(test)]
            maintenance_writers: AtomicU64::new(0),
        }
    }
}

/// The phone's fingerprint and the share id.
type ShareKey = (String, String);

/// One attempt of a share id, from the arrival of its request until it ended.
///
/// When a new connection replaces the phone's old one, an attempt from the old
/// one goes on, and it can reach the record later than the new one's. Until it
/// ends, "this id never ran" isn't certain, even if the record has no row.
pub struct ShareAttempt {
    key: ShareKey,
    attempts: Arc<Mutex<BTreeMap<ShareKey, usize>>>,
}

impl ShareAttempt {
    pub fn is_only_one(&self) -> bool {
        self.attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&self.key)
            == Some(&1)
    }
}

impl Drop for ShareAttempt {
    fn drop(&mut self) {
        let mut attempts = self.attempts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = attempts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                attempts.remove(&self.key);
            }
        }
    }
}

pub struct SharePruneBatch {
    removed_rows: usize,
    cleared_bodies: usize,
    scanning_orphans: bool,
}

impl SharePruneBatch {
    pub fn needs_another_batch(&self) -> bool {
        self.removed_rows == SHARE_PRUNE_BATCH
            || self.cleared_bodies == SHARE_PRUNE_BATCH
            || self.scanning_orphans
    }
}

pub struct ShareOwner {
    pub id: String,
    live: Arc<Mutex<BTreeSet<String>>>,
}

impl Drop for ShareOwner {
    fn drop(&mut self) {
        self.live
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReply {
    pub kind: ShareResultKind,
    pub body: Vec<u8>,
    pub never_ran: bool,
}

impl ShareReply {
    pub fn error(code: &str, never_ran: bool) -> Self {
        Self {
            kind: ShareResultKind::Error,
            body: share_error_body(code, code),
            never_ran: never_ran && never_ran_allowed(code),
        }
    }

    pub fn in_progress() -> Self {
        Self {
            kind: ShareResultKind::InProgress,
            body: Vec::new(),
            never_ran: false,
        }
    }
}

pub enum ShareAdmit<T> {
    Reply(ShareReply),
    Run {
        owner: ShareOwner,
        attempt: u64,
        resources: T,
        committed_at: Instant,
    },
}

pub struct ShareRequest<'a> {
    pub peer: &'a str,
    pub id: &'a str,
    pub digest: &'a [u8],
    pub epoch: &'a str,
    pub now_ms: u64,
    pub deadline: Instant,
    pub module: &'a str,
    pub method: &'a str,
}

fn within_bound(deadline: Instant) -> rusqlite::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or(rusqlite::Error::ExecuteReturnedResults)
}

type StoredShareRow = (
    Vec<u8>,
    String,
    String,
    u64,
    Option<String>,
    Option<Vec<u8>>,
    String,
);

impl FedStore {
    fn with_share_maintenance_transaction<T>(
        &self,
        deadline: Instant,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.store.with_conn(|conn| {
            conn.busy_timeout(within_bound(deadline)?)?;
            let result = (|| {
                let tx =
                    rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
                #[cfg(test)]
                self.share
                    .maintenance_writers
                    .fetch_add(1, Ordering::SeqCst);
                within_bound(deadline)?;
                let result = f(&tx)?;
                conn.busy_timeout(within_bound(deadline)?)?;
                tx.commit()?;
                within_bound(deadline)?;
                Ok(result)
            })();
            let reset = conn.busy_timeout(Duration::from_secs(5));
            result.and_then(|value| reset.map(|()| value))
        })
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn set_share_ready_for_test(&self, ready: bool) {
        self.share.ready.store(ready, Ordering::Release);
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn share_sweeps_completed_for_test(&self) -> u64 {
        self.share.sweeps_completed.load(Ordering::SeqCst)
    }
    pub fn share_epoch_matches(&self, expected: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT ledger_epoch FROM fed_identity WHERE id=0",
                [],
                |row| row.get::<_, String>(0),
            )
            .map(|epoch| epoch == expected)
        })
    }

    pub fn share_attempt(&self, peer: String, id: &str) -> ShareAttempt {
        let key = (peer, id.to_owned());
        *self
            .share
            .attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(key.clone())
            .or_default() += 1;
        ShareAttempt {
            key,
            attempts: Arc::clone(&self.share.attempts),
        }
    }

    pub fn share_ready(&self) -> bool {
        self.share.ready.load(Ordering::Acquire)
    }

    pub fn share_boot_sweep(&self) -> Result<(), StoreError> {
        let result = with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE share_calls SET state = 'ambiguous' WHERE state = 'running'",
                [],
            )?;
            Ok(())
        });
        if result.is_ok() {
            self.share.ready.store(true, Ordering::Release);
        }
        #[cfg(any(test, feature = "fault-hooks"))]
        self.share.sweeps_completed.fetch_add(1, Ordering::SeqCst);
        result
    }

    /// `authorize_and_reserve` runs only for new work, with the write lock held.
    /// Its owned permits and liveness registration are dropped on every commit error.
    /// It must not take any lock a store waiter may hold while waiting for the connection.
    pub fn share_admit<T>(
        &self,
        request: ShareRequest<'_>,
        authorize_and_reserve: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<ShareAdmit<T>, StoreError> {
        if !self.share_ready() {
            return Err(StoreError::Backend("share serving unavailable".into()));
        }
        self.store.with_conn(|conn| {
            conn.busy_timeout(within_bound(request.deadline)?)?;
            let result = (|| {
                let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
                within_bound(request.deadline)?;
                let epoch: String = tx.query_row("SELECT ledger_epoch FROM fed_identity WHERE id = 0", [], |r| r.get(0))?;
                if epoch != request.epoch {
                    return Err(rusqlite::Error::ExecuteReturnedResults);
                }
                let row: Option<StoredShareRow> = tx.query_row(
                    "SELECT digest, state, owner, attempt, outcome_kind, outcome_body, epoch FROM share_calls WHERE peer_fp=?1 AND share_id=?2",
                    params![request.peer, request.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, sql_unsigned(r, 3)?, r.get(4)?, r.get(5)?, r.get(6)?))
                ).optional()?;
                let mut attempt = 1;
                let existing = row.is_some();
                if let Some((digest, state, owner, previous_attempt, kind, body, row_epoch)) = row {
                    if row_epoch != request.epoch {
                        return Ok(ShareAdmit::Reply(ShareReply::error(ERR_DISPATCH_AMBIGUOUS, false)));
                    }
                    if digest != request.digest {
                        return Ok(ShareAdmit::Reply(ShareReply::error(ERR_SHARE_ID_CONFLICT, false)));
                    }
                    match state.as_str() {
                        "running" => {
                            if self.share.live.lock().unwrap_or_else(|p| p.into_inner()).contains(&owner) {
                                return Ok(ShareAdmit::Reply(ShareReply::in_progress()));
                            }
                            let changed = tx.execute("UPDATE share_calls SET state='ambiguous' WHERE peer_fp=?1 AND share_id=?2 AND owner=?3 AND state='running'", params![request.peer, request.id, owner])?;
                            if changed != 1 { return Err(rusqlite::Error::ExecuteReturnedResults); }
                            within_bound(request.deadline)?;
                            tx.commit()?;
                            return Ok(ShareAdmit::Reply(ShareReply::error(ERR_DISPATCH_AMBIGUOUS, false)));
                        }
                        "recorded" => {
                            return Ok(ShareAdmit::Reply(match (kind.as_deref(), body) {
                                (Some("response"), Some(body)) => ShareReply { kind: ShareResultKind::Response, body, never_ran: false },
                                (Some("error"), Some(body)) => ShareReply { kind: ShareResultKind::Error, body, never_ran: false },
                                _ => ShareReply::error(ERR_SHARE_OUTCOME_WITHHELD, false),
                            }));
                        }
                        "ambiguous" => return Ok(ShareAdmit::Reply(ShareReply::error(ERR_DISPATCH_AMBIGUOUS, false))),
                        "not_run" => attempt = previous_attempt + 1,
                        _ => return Err(rusqlite::Error::ExecuteReturnedResults),
                    }
                } else {
                    let stamp = share_id_unix_ms(request.id).ok_or(rusqlite::Error::ExecuteReturnedResults)?;
                    let floor: Option<u64> = tx.query_row("SELECT through_uuid_ms FROM share_prune_boundary WHERE peer_fp=?1", [request.peer], |r| sql_unsigned(r, 0)).optional()?;
                    if floor.is_some_and(|floor| stamp <= floor) {
                        return Ok(ShareAdmit::Reply(ShareReply::error(ERR_SHARE_EXPIRED_ID, false)));
                    }
                    if stamp.abs_diff(request.now_ms) > SHARE_ID_WINDOW.as_millis() as u64 {
                        return Ok(ShareAdmit::Reply(ShareReply::error(ERR_SHARE_CLOCK, true)));
                    }
                }
                let resources = match authorize_and_reserve() {
                    Ok(resources) => resources,
                    Err(code) => return Ok(ShareAdmit::Reply(ShareReply::error(code, true))),
                };
                // A not_run retry already owns a row, so it cannot make the
                // store exceed the cap and need not count its peer's rows.
                if !existing && self.count_share_rows_for_cap(&tx, request.peer)? >= SHARE_ROWS_MAX {
                    self.share.prune_wake.notify_one();
                    return Ok(ShareAdmit::Reply(ShareReply::error("fed_busy", true)));
                }
                let owner = ShareOwner {
                    id: format!("{}:{}", self.share.process, self.share.counter.fetch_add(1, Ordering::Relaxed)),
                    live: Arc::clone(&self.share.live),
                };
                if existing {
                    let changed = tx.execute("UPDATE share_calls SET state='running', attempt=?3, owner=?4, settled_ms=NULL, outcome_kind=NULL, outcome_body=NULL WHERE peer_fp=?1 AND share_id=?2 AND state='not_run' AND digest=?5 AND epoch=?6",
                        params![request.peer, request.id, sql_integer(attempt)?, owner.id, request.digest, request.epoch])?;
                    if changed != 1 { return Err(rusqlite::Error::ExecuteReturnedResults); }
                } else {
                    tx.execute("INSERT INTO share_calls(peer_fp,share_id,uuid_ms,digest,epoch,state,attempt,owner,created_ms) VALUES (?1,?2,?3,?4,?5,'running',1,?6,?7)",
                        params![request.peer, request.id, sql_integer(share_id_unix_ms(request.id).unwrap())?, request.digest, request.epoch, owner.id, sql_integer(request.now_ms)?])?;
                }
                owner.live.lock().unwrap_or_else(|p| p.into_inner()).insert(owner.id.clone());
                append_audit_rows_tx(&tx, &[AuditEvent {
                    ts_unix_ms: request.now_ms, peer_fingerprint: request.peer.into(),
                    incarnation: request.id.into(), seq: attempt, module: request.module.into(),
                    tool: request.method.into(), decision: "allowed".into(), outcome: None,
                    duration_ms: None, detail: None,
                }])?;
                conn.busy_timeout(within_bound(request.deadline)?)?;
                #[cfg(test)]
                if let Some(hook) = self.share.before_commit.lock().unwrap().take() { hook(); }
                tx.commit()?;
                within_bound(request.deadline)?;
                Ok(ShareAdmit::Run { owner, attempt, resources, committed_at: Instant::now() })
            })();
            // The shared connection's ordinary callers use SQLite's default busy bound.
            let reset = conn.busy_timeout(Duration::from_secs(5));
            result.and_then(|value| reset.map(|()| value))
        })
    }

    fn count_share_rows_for_cap(
        &self,
        conn: &rusqlite::Connection,
        peer: &str,
    ) -> rusqlite::Result<usize> {
        #[cfg(test)]
        self.share.cap_count_queries.fetch_add(1, Ordering::Relaxed);
        conn.query_row(
            "SELECT COUNT(*) FROM (SELECT 1 FROM share_calls WHERE peer_fp=?1 LIMIT ?2)",
            params![peer, SHARE_ROWS_MAX as i64],
            |row| sql_unsigned(row, 0),
        )
    }
}

#[cfg(test)]
#[path = "../share_store_tests.rs"]
mod tests;

impl FedStore {
    /// A late owner can never overwrite a newer attempt, even when cleanup races re-admission.
    #[allow(clippy::too_many_arguments)] // Key, owner and epoch are all part of the conditional write.
    pub fn share_finish(
        &self,
        peer: &str,
        id: &str,
        owner: &str,
        epoch: &str,
        state: &str,
        reply: Option<&ShareReply>,
        now_ms: u64,
        deadline: Instant,
        audit: Option<&AuditEvent>,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.busy_timeout(within_bound(deadline)?)?;
            let result = (|| {
                let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
                within_bound(deadline)?;
                let changed = tx.execute("UPDATE share_calls SET state=?5, outcome_kind=?6, outcome_body=?7, settled_ms=?8 WHERE peer_fp=?1 AND share_id=?2 AND owner=?3 AND epoch=?4 AND state='running'",
                    params![peer, id, owner, epoch, state, reply.map(|r| r.kind.as_str()), reply.map(|r| &r.body), sql_integer(now_ms)?])?;
                if changed != 1 { return Err(rusqlite::Error::ExecuteReturnedResults); }
                if let Some(audit) = audit { append_audit_rows_tx(&tx, std::slice::from_ref(audit))?; }
                conn.busy_timeout(within_bound(deadline)?)?;
                tx.commit()?;
                within_bound(deadline)?;
                Ok(())
            })();
            let reset = conn.busy_timeout(Duration::from_secs(5));
            result.and(reset)
        })
    }

    pub async fn share_prune_requested(&self) {
        self.share.prune_wake.notified().await;
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn share_prune(&self, now_ms: u64) -> Result<usize, StoreError> {
        self.share_prune_batch(now_ms)
            .map(|batch| batch.removed_rows)
    }

    pub fn share_prune_batch(&self, now_ms: u64) -> Result<SharePruneBatch, StoreError> {
        let deadline = Instant::now() + SHARE_STORE_BOUND;
        // Serialize scan progress before taking the store, never in the opposite order.
        let mut scan = self
            .share
            .orphan_scan
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let row_cutoff = decimal_sql_value(
            now_ms.saturating_sub(SHARE_ROW_RETENTION.as_millis() as u64),
            "share row cutoff",
        )?;
        let body_cutoff = decimal_sql_value(
            now_ms.saturating_sub(SHARE_BODY_RETENTION.as_millis() as u64),
            "share body cutoff",
        )?;
        // Skip the writer only when nothing could need work: no running row
        // (its owner may be gone, which only the transaction below can check)
        // and no row or body past its cutoff. A scan already in progress
        // always finishes. All changes still happen inside the transaction.
        if *scan == (0, 0)
            && !self.store.with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM share_calls WHERE state='running')
                         OR EXISTS(SELECT 1 FROM share_calls WHERE state!='running' AND created_ms < ?1)
                         OR EXISTS(SELECT 1 FROM share_calls WHERE state='recorded' AND outcome_body IS NOT NULL AND settled_ms < ?2)",
                    params![row_cutoff, body_cutoff],
                    |row| row.get::<_, bool>(0),
                )
            })?
        {
            return Ok(SharePruneBatch {
                removed_rows: 0,
                cleared_bodies: 0,
                scanning_orphans: false,
            });
        }
        let (pruned, bodies, cursor, ceiling) = self.with_share_maintenance_transaction(deadline, |tx| {
            let (cursor, ceiling) = *scan;
            // Freeze the pass boundary so new arrivals cannot postpone revisiting older owners.
            let ceiling = if ceiling == 0 {
                tx.query_row("SELECT COALESCE(MAX(rowid),0) FROM share_calls INDEXED BY share_calls_running WHERE state='running'", [], |row| sql_unsigned(row, 0))?
            } else { ceiling };
            let live = self.share.live.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let limit = SHARE_PRUNE_BATCH as i64;
            let mut candidates = tx.prepare("SELECT rowid, peer_fp, share_id, owner FROM share_calls INDEXED BY share_calls_running WHERE state='running' AND rowid > ?1 AND rowid <= ?2 ORDER BY rowid LIMIT ?3")?;
            let running = candidates.query_map([sql_integer(cursor)?, sql_integer(ceiling)?, limit], |row| Ok((sql_unsigned::<u64>(row, 0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (_, peer, id, owner) in &running {
                within_bound(deadline)?;
                if !live.contains(owner) {
                    let changed = tx.execute("UPDATE share_calls SET state='ambiguous' WHERE peer_fp=?1 AND share_id=?2 AND owner=?3 AND state='running'", params![peer, id, owner])?;
                    if changed != 1 { return Err(rusqlite::Error::ExecuteReturnedResults); }
                }
            }
            // Advance across live rows too, so they cannot hide later abandoned owners.
            let (cursor, ceiling) = if running.len() == SHARE_PRUNE_BATCH && running.last().unwrap().0 < ceiling {
                (running.last().unwrap().0, ceiling)
            } else { (0, 0) };
            let mut stmt = tx.prepare("SELECT peer_fp, share_id, uuid_ms FROM share_calls WHERE state!='running' AND created_ms < ?1 ORDER BY created_ms LIMIT ?2")?;
            let rows = stmt
                .query_map([row_cutoff, limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        sql_unsigned::<u64>(r, 2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (peer, id, stamp) in &rows {
                tx.execute("INSERT INTO share_prune_boundary(peer_fp,through_uuid_ms) VALUES (?1,?2) ON CONFLICT(peer_fp) DO UPDATE SET through_uuid_ms=MAX(through_uuid_ms,excluded.through_uuid_ms)", params![peer, sql_integer(*stamp)?])?;
                tx.execute(
                    "DELETE FROM share_calls WHERE peer_fp=?1 AND share_id=?2 AND state!='running'",
                    params![peer, id],
                )?;
            }
            let bodies = tx.execute("UPDATE share_calls SET outcome_body=NULL WHERE rowid IN (SELECT rowid FROM share_calls WHERE state='recorded' AND outcome_body IS NOT NULL AND settled_ms < ?1 ORDER BY settled_ms LIMIT ?2)", [body_cutoff, limit])?;
            Ok((rows.len(), bodies, cursor, ceiling))
        })?;
        *scan = (cursor, ceiling);
        Ok(SharePruneBatch {
            removed_rows: pruned,
            cleared_bodies: bodies,
            scanning_orphans: cursor != 0,
        })
    }
}
