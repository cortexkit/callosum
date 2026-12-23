//! The per-session queue for terminals whose audit row must be durable before
//! the frame reaches the wire: refusals, replays of recorded effects, and the
//! pure-call terminals that keep an individual row (errors and framed calls).
//!
//! Writing each row inline cost one store commit per terminal, awaited on the
//! session's frame loop for refusals and replays, so a burst of over-cap
//! calls held the loop for one commit each and queued behind every other
//! device's ledger writes. The queue's own task takes whatever is queued, writes
//! all of those rows in one transaction, then hands the frames to the
//! session's output channel in queue order. Every row is still written, and
//! written before its frame. If the group commit fails, the rows are written
//! one at a time, so a failure loses at most the rows that fail on their own;
//! as with the inline write, their frames still go out.

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use super::OutboundCallFrame;
use crate::store::{AuditEvent, FedStore};

/// Most terminals waiting for their audit rows before a producer waits for
/// room. Producers on the session's frame loop keep draining the output
/// channel while they wait, so a full queue cannot deadlock the session.
pub(crate) const AUDIT_QUEUE: usize = 64;

/// One entry in a session's audit queue.
pub(crate) enum AuditJob {
    /// A frame carrying the audit row to write before it is sent.
    Terminal(OutboundCallFrame),
    /// Resolved once every job queued before it has been written and its
    /// frame handed to the output channel.
    Flush(oneshot::Sender<()>),
}

/// Start the queue's task. It ends once every sender is dropped and the jobs
/// already queued are done.
pub(super) fn start(
    store: Arc<FedStore>,
    out: mpsc::Sender<OutboundCallFrame>,
) -> mpsc::Sender<AuditJob> {
    let (jobs, queued) = mpsc::channel(AUDIT_QUEUE);
    tokio::spawn(run(store, out, queued));
    jobs
}

/// Write queued rows a group at a time: one transaction for every row queued
/// when the group is taken, then each frame in queue order.
async fn run(
    store: Arc<FedStore>,
    out: mpsc::Sender<OutboundCallFrame>,
    mut queued: mpsc::Receiver<AuditJob>,
) {
    while let Some(first) = queued.recv().await {
        let mut frames = Vec::new();
        let mut flushes = Vec::new();
        let mut next = Some(first);
        while let Some(job) = next {
            match job {
                AuditJob::Terminal(frame) => frames.push(frame),
                AuditJob::Flush(done) => flushes.push(done),
            }
            next = if frames.len() + flushes.len() < AUDIT_QUEUE {
                queued.try_recv().ok()
            } else {
                None
            };
        }
        let events: Vec<AuditEvent> = frames
            .iter_mut()
            .filter_map(|frame| frame.pending_audit.take().map(|event| *event))
            .collect();
        if !events.is_empty() {
            let store = Arc::clone(&store);
            // A failed audit write must not stop call terminals from going
            // out, but it must scream: it means the tamper-evident record has
            // a gap. A failed group commit writes its rows again one at a
            // time, so one bad row (or one transient failure) costs at most
            // that row, as an inline write did, not the whole group.
            let written = crate::blocking::run_blocking("audit queue append", move || {
                let Err(error) = store.append_audit_rows(&events) else {
                    return;
                };
                tracing::error!(target: "forwarder", row_count = events.len(), %error,
                    "could not write a group of audit rows; writing them one at a time");
                for event in &events {
                    if let Err(error) = store.append_audit(event) {
                        tracing::error!(target: "forwarder",
                            effect_id = %format_args!("{}:{}", event.incarnation, event.seq),
                            %error,
                            "could not write an audit row");
                    }
                }
            })
            .await;
            if let Err(error) = written {
                tracing::error!(target: "forwarder", %error,
                    "the task that writes audit rows failed");
            }
        }
        for frame in frames {
            // A closed session drops its output channel; the row is written.
            let _ = out.send(frame).await;
        }
        for done in flushes {
            let _ = done.send(());
        }
    }
}
