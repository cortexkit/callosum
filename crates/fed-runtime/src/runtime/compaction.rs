use super::*;

/// Run one round of fenced origin body compaction for every retained epoch.
///
/// SQLite discovery and each epoch unit run on the blocking pool. The epoch unit
/// owns its fence through the durable write and capacity-mirror release, so
/// cancelling this async task cannot split those two sides of the accounting.
pub(super) async fn run_origin_compaction_pass(
    store: &Arc<FedStore>,
    peer_fp: &str,
    admission: &Arc<PeerAdmission>,
) -> bool {
    let discovery_store = Arc::clone(store);
    let discovery_peer_fp = peer_fp.to_string();
    let epochs = match run_blocking("compaction epoch scan", move || {
        discovery_store
            .send_log_compaction_epochs(&discovery_peer_fp)
            .map_err(|error| error.to_string())
    })
    .await
    {
        Ok(Ok(epochs)) => epochs,
        Ok(Err(error)) => {
            tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                "send-log compaction epoch scan failed");
            return false;
        }
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                "send-log compaction epoch scan task failed");
            return false;
        }
    };

    let mut made_progress = false;
    let mut failed = false;
    for epoch in epochs {
        let unit_store = Arc::clone(store);
        let unit_peer_fp = peer_fp.to_string();
        let unit_admission = Arc::clone(admission);
        let unit_epoch = epoch.clone();
        let outcome = run_blocking("send-log compaction", move || {
            let Some(fence) = unit_admission.try_begin_compaction(&unit_epoch) else {
                return OriginCompactionEpochOutcome::Skipped;
            };
            let compacted = match unit_store.send_log_compact(
                &unit_peer_fp,
                &unit_epoch,
                ORIGIN_COMPACTION_BATCH_ROWS,
            ) {
                Ok(compacted) => compacted,
                Err(error) => {
                    drop(fence);
                    return OriginCompactionEpochOutcome::Failed {
                        error: error.to_string(),
                    };
                }
            };
            #[cfg(test)]
            unit_admission.wait_after_compaction_store();
            drop(fence);
            unit_admission.release_compacted_origin_bodies(compacted.released_body_bytes);
            OriginCompactionEpochOutcome::Compacted {
                rows: compacted.rows,
            }
        })
        .await;

        match outcome {
            Ok(OriginCompactionEpochOutcome::Skipped) => {}
            Ok(OriginCompactionEpochOutcome::Compacted { rows }) if rows != 0 => {
                made_progress = true;
                // Let newly unblocked admissions run before taking another epoch's batch.
                tokio::task::yield_now().await;
            }
            Ok(OriginCompactionEpochOutcome::Compacted { .. }) => {}
            Ok(OriginCompactionEpochOutcome::Failed { error }) => {
                tracing::error!(target: "runtime", peer_id = %peer_fp, epoch = %epoch, %error,
                    "send-log compaction failed");
                failed = true;
            }
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer_fp, epoch = %epoch, %error,
                    "send-log compaction task failed");
                failed = true;
            }
        }
    }
    admission.finish_origin_capacity_compaction_pass();
    // A broken epoch must not starve later epochs, or trigger a tight retry loop.
    made_progress && !failed
}

/// Per-peer origin retention worker. Quiescence wakes are intentionally
/// coalesced by Notify; bounded passes and executor yields keep it from
/// repeatedly reacquiring the fence ahead of mutations.
pub(super) async fn run_origin_compaction_task(
    store: Arc<FedStore>,
    peer_fp: String,
    admission: Arc<PeerAdmission>,
    shutdown: CancellationToken,
    poll_interval: Duration,
) {
    loop {
        let reader = Arc::clone(&store);
        let peer = peer_fp.clone();
        let recounted = Arc::clone(&admission);
        let deadline = run_blocking("compaction deadline", move || {
            recounted.recount_origin_bodies(&reader, &peer);
            reader.send_log_next_compaction_ms(&peer)
        })
        .await;
        let now = unix_now_ms();
        let delay = match deadline {
            Ok(Ok(Some(at))) if at <= now => {
                // A due row can be held by a live recovery. Quiescence wakes
                // us when its fence opens; the timer is a bounded recovery poll.
                let mut still_draining = true;
                for _ in 0..ORIGIN_COMPACTION_MAX_CONSECUTIVE_PASSES {
                    if shutdown.is_cancelled() {
                        return;
                    }
                    if !run_origin_compaction_pass(&store, &peer_fp, &admission).await {
                        still_draining = false;
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                if still_draining {
                    // The last bounded pass made progress, so a backlog may
                    // remain. Give other work a chance to acquire the fence.
                    Duration::from_millis(1)
                } else {
                    poll_interval
                }
            }
            Ok(Ok(deadline)) => {
                admission.finish_origin_capacity_compaction_pass();
                deadline.map_or(poll_interval, |at| {
                    Duration::from_millis(at.saturating_sub(now)).min(poll_interval)
                })
            }
            _ => poll_interval,
        };
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(delay) => {},
            () = admission.compaction_quiescent.notified() => {},
            () = admission.compaction_capacity.notified() => {},
        }
    }
}
