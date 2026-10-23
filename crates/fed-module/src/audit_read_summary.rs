//! Bounded, process-wide accounting for completed pure reads.

use super::{AuditEvent, FedStore};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

const MINUTE_MS: u64 = 60_000;
const MAX_KEYS: usize = 1_024;
const QUEUE_CAPACITY: usize = 1_024;

type Key = (String, String, String, u64);

enum Command {
    Read(AuditEvent, oneshot::Sender<()>),
    Flush(oneshot::Sender<()>),
    #[cfg(test)]
    Barrier(oneshot::Sender<()>),
}

pub(super) struct ReadSummaries {
    sender: mpsc::Sender<Command>,
}

impl ReadSummaries {
    pub(super) fn start(store: Weak<FedStore>) -> Self {
        Self::start_with_clock(store, now_ms)
    }

    fn start_with_clock(store: Weak<FedStore>, clock: impl Fn() -> u64 + Send + 'static) -> Self {
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        tokio::spawn(run(store, receiver, clock));
        Self { sender }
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
}

impl Accumulator {
    fn record(&mut self, event: AuditEvent) {
        let minute = event.ts_unix_ms / MINUTE_MS * MINUTE_MS;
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

    fn take(&mut self, before_minute: u64) -> Vec<AuditEvent> {
        let mut rows = Vec::new();
        self.keys.retain(|(peer, module, tool, minute), counts| {
            if *minute >= before_minute {
                return true;
            }
            rows.push(AuditEvent {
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
            });
            false
        });
        rows
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn append(store: &Weak<FedStore>, rows: Vec<AuditEvent>) {
    if rows.is_empty() {
        return;
    }
    let rows = Arc::new(rows);
    loop {
        let Some(store) = store.upgrade() else {
            return;
        };
        let attempt = Arc::clone(&rows);
        match tokio::task::spawn_blocking(move || store.append_audit_batch(&attempt)).await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => {
                tracing::error!(target: "store", "read audit summary append failed, retrying: {error}")
            }
            Err(error) => {
                tracing::error!(target: "store", "read audit summary task failed, retrying: {error}")
            }
        }
        // Keep the bounded batch until its atomic transaction succeeds. Do not
        // acknowledge later minutes while older read counts are still volatile.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn run(
    store: Weak<FedStore>,
    mut receiver: mpsc::Receiver<Command>,
    clock: impl Fn() -> u64,
) {
    let mut accumulator = Accumulator::default();
    loop {
        let now = clock();
        let next_minute = now / MINUTE_MS * MINUTE_MS + MINUTE_MS;
        tokio::select! {
            biased;
            () = tokio::time::sleep(Duration::from_millis(next_minute - now)) => {
                append(&store, accumulator.take(next_minute)).await;
            }
            command = receiver.recv() => match command {
                Some(Command::Read(event, accepted)) => {
                    // A crash may lose the open minute's read counts. This is
                    // accepted because pure reads change nothing; all other
                    // audit events still take their individual durable path.
                    // Persist closed buckets before acknowledging a later minute.
                    // The forwarder waits for this counting acknowledgement
                    // before handing off a successful terminal, so a stalled
                    // writer cannot build several minutes of acknowledged reads.
                    let cutoff = clock() / MINUTE_MS * MINUTE_MS;
                    append(&store, accumulator.take(cutoff)).await;
                    let outside_current_minute = event.ts_unix_ms / MINUTE_MS * MINUTE_MS != cutoff;
                    accumulator.record(event);
                    if accumulator.keys.len() >= MAX_KEYS || outside_current_minute {
                        append(&store, accumulator.take(u64::MAX)).await;
                    } else {
                        append(&store, accumulator.take(cutoff)).await;
                    }
                    let _ = accepted.send(());
                }
                Some(Command::Flush(done)) => {
                    append(&store, accumulator.take(u64::MAX)).await;
                    let _ = done.send(());
                }
                #[cfg(test)]
                Some(Command::Barrier(done)) => { let _ = done.send(()); }
                None => {
                    append(&store, accumulator.take(u64::MAX)).await;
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
