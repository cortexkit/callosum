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
            tracing::error!(target: "runtime", "send-log compaction epoch scan failed for {peer_fp}: {error}");
            return false;
        }
        Err(error) => {
            tracing::error!(target: "runtime", "send-log compaction epoch scan task failed for {peer_fp}: {error}");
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
                tracing::error!(target: "runtime", "send-log compaction failed for {peer_fp} epoch {epoch}: {error}");
                failed = true;
            }
            Err(error) => {
                tracing::error!(target: "runtime", "send-log compaction task failed for {peer_fp} epoch {epoch}: {error}");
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
        let quiescent = admission.compaction_quiescent.notified();
        let capacity = admission.compaction_capacity.notified();
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(poll_interval) => {},
            () = quiescent => {},
            () = capacity => {},
        }
        // Capacity wakeups use the same coalescing and bounded batches as
        // quiescence wakeups, so a drained peer cannot starve its own admission lane.
        for _ in 0..ORIGIN_COMPACTION_MAX_CONSECUTIVE_PASSES {
            if !run_origin_compaction_pass(&store, &peer_fp, &admission).await {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
}
