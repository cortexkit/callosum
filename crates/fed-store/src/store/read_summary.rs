//! Bounded, process-wide accounting for completed pure reads.

use super::{AuditEvent, FedStore};
use fed_core::time::now_ms;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

const MINUTE_MS: u64 = 60_000;
const MAX_KEYS: usize = 1_024;
const QUEUE_CAPACITY: usize = 1_024;
/// Most summary rows held in memory while the store cannot commit them. Past
/// this the oldest rows are dropped and counted, so a long outage costs read
/// counts, never unbounded memory.
const BACKLOG_CAP: usize = 8 * MAX_KEYS;
/// How often unwritten summary rows are retried while the store is failing.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// Commit attempts a flush makes while the writer is healthy, so one transient
/// failure at drain or shutdown does not lose the partial minute.
const FLUSH_ATTEMPTS: usize = 5;

type Key = (String, String, String, u64);

enum Command {
    Read(AuditEvent, oneshot::Sender<()>),
    Flush(oneshot::Sender<()>),
    #[cfg(test)]
    Barrier(oneshot::Sender<()>),
}

pub(super) struct ReadSummaries {
    sender: mpsc::Sender<Command>,
    health: Arc<SummaryHealth>,
}

/// What health reports about read summaries the store could not commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReadSummaryHealth {
    /// Summary rows held in memory, waiting for a commit that succeeds.
    pub unwritten_rows: u64,
    /// Summary rows dropped because the in-memory backlog was full.
    pub dropped_rows: u64,
    /// Successful pure reads counted in those dropped rows.
    pub dropped_reads: u64,
}

#[derive(Default)]
struct SummaryHealth {
    unwritten_rows: AtomicU64,
    dropped_rows: AtomicU64,
    dropped_reads: AtomicU64,
}

impl ReadSummaries {
    pub(super) fn start(store: Weak<FedStore>) -> Self {
        Self::start_with_clock(store, now_ms)
    }

    fn start_with_clock(store: Weak<FedStore>, clock: impl Fn() -> u64 + Send + 'static) -> Self {
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let health = Arc::new(SummaryHealth::default());
        let writer = Writer {
            store,
            backlog: VecDeque::new(),
            retry_at: None,
            append_failures: fed_core::time::FailureLogThrottle::default(),
            health: Arc::clone(&health),
        };
        tokio::spawn(run(writer, receiver, clock));
        Self { sender, health }
    }

    pub(super) fn health(&self) -> ReadSummaryHealth {
        ReadSummaryHealth {
            unwritten_rows: self.health.unwritten_rows.load(Ordering::Relaxed),
            dropped_rows: self.health.dropped_rows.load(Ordering::Relaxed),
            dropped_reads: self.health.dropped_reads.load(Ordering::Relaxed),
        }
    }

    pub(super) async fn record(&self, event: AuditEvent) {
        // Backpressure bounds pending observations too; a busy writer cannot grow
        // an unbounded queue. No SQLite connection or store mutex is touched here.
        let (accepted, wait) = oneshot::channel();
        if self
            .sender
            .send(Command::Read(event, accepted))
            .await
            .is_err()
        {
            tracing::error!(target: "store", "read audit summary worker stopped");
        } else if wait.await.is_err() {
            tracing::error!(target: "store", "read audit summary acceptance failed");
        }
    }

    pub(super) async fn flush(&self) {
        let (done, wait) = oneshot::channel();
        if self.sender.send(Command::Flush(done)).await.is_ok() {
            let _ = wait.await;
        }
    }
}

#[derive(Default)]
struct Counts {
    calls: u64,
    errors: u64,
    min_ms: Option<u64>,
    max_ms: Option<u64>,
    total_ms: u64,
}

#[derive(Default)]
struct Accumulator {
    keys: BTreeMap<Key, Counts>,
    oldest_minute: Option<u64>,
    newest_minute: Option<u64>,
    #[cfg(test)]
    take_key_visits: usize,
}

impl Accumulator {
    fn record(&mut self, event: AuditEvent) {
        let minute = event.ts_unix_ms / MINUTE_MS * MINUTE_MS;
        self.oldest_minute = Some(
            self.oldest_minute
                .map_or(minute, |oldest| oldest.min(minute)),
        );
        self.newest_minute = Some(
            self.newest_minute
                .map_or(minute, |newest| newest.max(minute)),
        );
        let counts = self
            .keys
            .entry((event.peer_fingerprint, event.module, event.tool, minute))
            .or_default();
        if event.outcome.as_deref() == Some("response") {
            counts.calls += 1;
            if let Some(ms) = event.duration_ms {
                counts.min_ms = Some(counts.min_ms.map_or(ms, |old| old.min(ms)));
                counts.max_ms = Some(counts.max_ms.map_or(ms, |old| old.max(ms)));
                counts.total_ms = counts.total_ms.saturating_add(ms);
            }
        } else {
            // Errors retain their full individual audit row. They are reported
            // separately here, never added to the successful call count/latencies.
            counts.errors += 1;
        }
    }

    /// Whether any bucket belongs to a minute other than `open_minute`.
    fn holds_other_than(&self, open_minute: u64) -> bool {
        self.oldest_minute
            .is_some_and(|oldest| oldest != open_minute)
            || self
                .newest_minute
                .is_some_and(|newest| newest != open_minute)
    }

    /// Every bucket except the open minute's. A bucket dated after the open
    /// minute is closed too: it was recorded before the wall clock stepped
    /// back, and holding it until the clock returns to its minute would keep
    /// its counts only in memory for as long as the step.
    fn take_except(&mut self, open_minute: u64) -> Vec<Unwritten> {
        if !self.holds_other_than(open_minute) {
            return Vec::new();
        }
        self.take_where(|minute| minute != open_minute)
    }

    fn take(&mut self, before_minute: u64) -> Vec<Unwritten> {
        if self
            .oldest_minute
            .is_none_or(|oldest| oldest >= before_minute)
        {
            return Vec::new();
        }
        self.take_where(|minute| minute < before_minute)
    }

    fn take_where(&mut self, closed: impl Fn(u64) -> bool) -> Vec<Unwritten> {
        let mut rows = Vec::new();
        let mut oldest_remaining: Option<u64> = None;
        let mut newest_remaining: Option<u64> = None;
        #[cfg(test)]
        let visits = &mut self.take_key_visits;
        self.keys.retain(|(peer, module, tool, minute), counts| {
            #[cfg(test)]
            {
                *visits += 1;
            }
            if !closed(*minute) {
                oldest_remaining =
                    Some(oldest_remaining.map_or(*minute, |oldest| oldest.min(*minute)));
                newest_remaining =
                    Some(newest_remaining.map_or(*minute, |newest| newest.max(*minute)));
                return true;
            }
            rows.push(Unwritten {
                reads: counts.calls,
                event: AuditEvent {
                    // Bucket time, not flush time: retention's oldest-row age must
                    // describe the reads even when shutdown flushes a partial minute.
                    ts_unix_ms: *minute,
                    peer_fingerprint: peer.clone(),
                    incarnation: String::new(),
                    seq: 0,
                    module: module.clone(),
                    tool: tool.clone(),
                    decision: "read_summary".into(),
                    outcome: Some("response".into()),
                    duration_ms: None,
                    detail: Some(
                        serde_json::json!({
                            "minute_start_unix_ms": minute,
                            "call_count": counts.calls,
                            "error_count": counts.errors,
                            "errors_recorded_individually": true,
                            "latency_min_ms": counts.min_ms,
                            "latency_max_ms": counts.max_ms,
                            "latency_total_ms": counts.total_ms,
                        })
                        .to_string(),
                    ),
                },
            });
            false
        });
        self.oldest_minute = oldest_remaining;
        self.newest_minute = newest_remaining;
        rows
    }
}

/// A summary row not yet committed, with the successful reads it counts.
struct Unwritten {
    event: AuditEvent,
    reads: u64,
}

/// Owns the summary rows that still need a durable commit, oldest first.
///
/// While the store commits normally the backlog is empty between commands.
/// Once a commit fails, the rows stay here and are retried on a timer, and
/// reads are acknowledged without waiting: a successful pure-call reply must
/// not be held back by an audit store that cannot commit. Mutations,
/// refusals and errors keep their individual durable audit rows elsewhere;
/// only these per-minute read counts can be lost, and only past the cap.
struct Writer {
    append_failures: fed_core::time::FailureLogThrottle,
    store: Weak<FedStore>,
    backlog: VecDeque<Unwritten>,
    retry_at: Option<Instant>,
    health: Arc<SummaryHealth>,
}

impl Writer {
    fn is_failing(&self) -> bool {
        self.retry_at.is_some()
    }

    fn queue(&mut self, rows: Vec<Unwritten>) {
        self.backlog.extend(rows);
        let mut dropped_rows = 0_u64;
        let mut dropped_reads = 0_u64;
        while self.backlog.len() > BACKLOG_CAP {
            if let Some(dropped) = self.backlog.pop_front() {
                dropped_rows += 1;
                dropped_reads = dropped_reads.saturating_add(dropped.reads);
            }
        }
        if dropped_rows > 0 {
            self.health
                .dropped_rows
                .fetch_add(dropped_rows, Ordering::Relaxed);
            self.health
                .dropped_reads
                .fetch_add(dropped_reads, Ordering::Relaxed);
            tracing::error!(target: "store", dropped_row_count = dropped_rows,
                dropped_read_count = dropped_reads,
                "read audit summary backlog full: dropped unwritten summary rows that count successful reads");
        }
        self.publish_backlog();
    }

    fn publish_backlog(&self) {
        self.health
            .unwritten_rows
            .store(self.backlog.len() as u64, Ordering::Relaxed);
    }

    /// Queue `rows` behind any unwritten ones and try to commit them all,
    /// up to `attempts` times. Returns once committed or out of attempts; the
    /// rows then stay queued for the retry timer.
    async fn write(&mut self, rows: Vec<Unwritten>, attempts: usize) {
        self.queue(rows);
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
            if self.try_commit().await {
                return;
            }
        }
    }

    async fn try_commit(&mut self) -> bool {
        if self.backlog.is_empty() {
            self.retry_at = None;
            return true;
        }
        let Some(store) = self.store.upgrade() else {
            // The store is gone, so there is nowhere left to write the rows.
            self.backlog.clear();
            self.retry_at = None;
            self.publish_backlog();
            return true;
        };
        let batch: Vec<AuditEvent> = self.backlog.iter().map(|row| row.event.clone()).collect();
        let outcome = crate::blocking::run_blocking("read audit summary append", move || {
            store.append_audit_batch(&batch)
        })
        .await;
        let error = match outcome {
            Ok(Ok(())) => {
                self.backlog.clear();
                self.retry_at = None;
                self.publish_backlog();
                if let Some(unreported_failures) = self.append_failures.recovered() {
                    tracing::info!(target: "store", unreported_failures, "read audit summary append recovered");
                }
                return true;
            }
            Ok(Err(error)) => error.to_string(),
            Err(error) => error.to_string(),
        };
        if let Some(repeated_failures) = self.append_failures.failed(Instant::now()) {
            tracing::error!(target: "store", repeated_failures, %error,
                "read audit summary append failed, retrying");
        }
        self.retry_at = Some(Instant::now() + RETRY_INTERVAL);
        false
    }
}

async fn run(mut writer: Writer, mut receiver: mpsc::Receiver<Command>, clock: impl Fn() -> u64) {
    let mut accumulator = Accumulator::default();
    loop {
        let now = clock();
        let current_minute = now / MINUTE_MS * MINUTE_MS;
        // Only the current minute is open. A bucket from any other minute is
        // closed and written at once: one the clock moved past before this
        // loop came round (a commit can run across the boundary), or one
        // dated after a backward clock step. Otherwise the timer fires when
        // the current minute ends and writes everything but the new minute.
        let (wait_ms, open_minute) = if accumulator.holds_other_than(current_minute) {
            (0, current_minute)
        } else {
            (current_minute + MINUTE_MS - now, current_minute + MINUTE_MS)
        };
        // An absolute deadline, so a steady stream of reads cannot keep
        // postponing the retry of unwritten rows.
        let retry_at = writer.retry_at;
        tokio::select! {
            biased;
            () = tokio::time::sleep(Duration::from_millis(wait_ms)), if accumulator.oldest_minute.is_some() => {
                let rows = accumulator.take_except(open_minute);
                writer.write(rows, 1).await;
            }
            () = tokio::time::sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {
                writer.write(Vec::new(), 1).await;
            }
            command = receiver.recv() => match command {
                Some(Command::Read(event, accepted)) => {
                    // A crash may lose the open minute's read counts. This is
                    // accepted because pure reads change nothing; all other
                    // audit events still take their individual durable path.
                    // While the store commits normally, closed buckets are
                    // persisted before a later minute is acknowledged, so the
                    // forwarder's wait for this acknowledgement keeps volatile
                    // counts to the open minute. Once a commit has failed, the
                    // rows wait in the writer's capped backlog instead and
                    // the read is acknowledged at once.
                    let cutoff = clock() / MINUTE_MS * MINUTE_MS;
                    let mut rows = accumulator.take_except(cutoff);
                    let outside_current_minute = event.ts_unix_ms / MINUTE_MS * MINUTE_MS != cutoff;
                    accumulator.record(event);
                    if accumulator.keys.len() >= MAX_KEYS || outside_current_minute {
                        rows.extend(accumulator.take(u64::MAX));
                    }
                    if writer.is_failing() {
                        writer.queue(rows);
                    } else {
                        writer.write(rows, 1).await;
                    }
                    let _ = accepted.send(());
                }
                Some(Command::Flush(done)) => {
                    // A failing writer gets one attempt per flush: the
                    // forwarder flushes after every read while draining.
                    let attempts = if writer.is_failing() { 1 } else { FLUSH_ATTEMPTS };
                    writer.write(accumulator.take(u64::MAX), attempts).await;
                    let _ = done.send(());
                }
                #[cfg(test)]
                Some(Command::Barrier(done)) => { let _ = done.send(()); }
                None => {
                    writer.write(accumulator.take(u64::MAX), FLUSH_ATTEMPTS).await;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    include!("audit_read_summary_tests.rs");
}
