use super::*;

impl CapPruneLog {
    pub(super) fn observe(&mut self, cap_pruned: bool, now_ms: u64) -> Option<CapPruneLogLine> {
        if !cap_pruned {
            let was_active = std::mem::replace(&mut self.active, false);
            self.last_warned_ms = None;
            return was_active.then_some(CapPruneLogLine::Stopped);
        }
        self.active = true;
        let due = self
            .last_warned_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= CAP_PRUNE_WARN_INTERVAL_MS);
        if due {
            self.last_warned_ms = Some(now_ms);
            Some(CapPruneLogLine::Warn)
        } else {
            None
        }
    }
}

pub(super) fn audit_low_water(max_rows: u64) -> u64 {
    ((u128::from(max_rows) * 3) / 4) as u64
}

fn audit_cutoff_unix_ms(now_unix_ms: u64, retention_ms: u64) -> i64 {
    now_unix_ms
        .saturating_sub(retention_ms)
        .min(i64::MAX as u64) as i64
}

/// How many times faster than real time the age cutoff may advance. Lag left
/// by downtime catches up, and a wrong clock erases at most this many days of
/// rows per day of uptime.
const AGE_CUTOFF_CATCH_UP: u64 = 4;

/// How far the age cutoff may move past the stored base before the base is
/// written again when nothing is due for age pruning.
const AGE_BASE_PERSIST_STEP_MS: i64 = 3_600_000;

/// Keeps audit age pruning from moving faster than real time.
///
/// The age cutoff is `now - retention`, and `now` is the wall clock, which a
/// forward step can move by months; trusted as read, one drain then deletes
/// the whole log. The store keeps the cutoff the last age pass used (its
/// base), and a wake may move the cutoff to at most the base this process
/// started from plus four times the monotonic time it has run. Time spent
/// stopped cannot be measured, so a restart grants nothing. The row cap still
/// bounds the table whatever the clock says.
pub(super) struct AuditAgeClock {
    started: tokio::time::Instant,
    start_base: Option<i64>,
    #[cfg(test)]
    unbounded: bool,
}

impl Default for AuditAgeClock {
    fn default() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            start_base: None,
            #[cfg(test)]
            unbounded: false,
        }
    }
}

impl AuditAgeClock {
    /// A clock that has run for `elapsed` already.
    #[cfg(test)]
    pub(super) fn with_elapsed(elapsed: std::time::Duration) -> Self {
        Self {
            started: tokio::time::Instant::now()
                .checked_sub(elapsed)
                .expect("the monotonic clock reaches back that far"),
            ..Self::default()
        }
    }

    /// A clock that does not bound the cutoff, for tests about which rows a
    /// given cutoff selects.
    #[cfg(test)]
    pub(super) fn unbounded() -> Self {
        Self {
            unbounded: true,
            ..Self::default()
        }
    }

    /// The age cutoff for this wake: `wall_cutoff`, held to at most the base
    /// this process started from plus four times the time it has run.
    pub(super) fn cutoff(&mut self, wall_cutoff: i64, stored_base: i64) -> i64 {
        #[cfg(test)]
        if self.unbounded {
            return wall_cutoff;
        }
        let start = *self.start_base.get_or_insert(stored_base);
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let allowance =
            i64::try_from(elapsed.saturating_mul(AGE_CUTOFF_CATCH_UP)).unwrap_or(i64::MAX);
        wall_cutoff.min(start.saturating_add(allowance))
    }
}

#[cfg(test)]
pub(super) async fn run_audit_retention_wake(
    store: &Arc<FedStore>,
    retention_ms: u64,
    max_rows: u64,
    shutdown: &CancellationToken,
    max_batches_per_wake: usize,
    continuation_target: Option<AuditPruneContinuation>,
) -> AuditRetentionWakeOutcome {
    run_audit_retention_wake_with_clock(
        store,
        retention_ms,
        max_rows,
        shutdown,
        max_batches_per_wake,
        unix_now_ms(),
        continuation_target,
    )
    .await
}

#[cfg(test)]
pub(super) async fn run_audit_retention_wake_with_clock(
    store: &Arc<FedStore>,
    retention_ms: u64,
    max_rows: u64,
    shutdown: &CancellationToken,
    max_batches_per_wake: usize,
    now_unix_ms: u64,
    continuation_target: Option<AuditPruneContinuation>,
) -> AuditRetentionWakeOutcome {
    let limits = (retention_ms, max_rows);
    run_audit_retention_batches(
        store,
        || limits,
        &mut (retention_ms, max_rows),
        shutdown,
        max_batches_per_wake,
        now_unix_ms,
        continuation_target,
        // These tests are about which rows a cutoff selects; the bound on the
        // cutoff has its own tests.
        &mut AuditAgeClock::unbounded(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_audit_retention_batches(
    store: &Arc<FedStore>,
    read_limits: impl Fn() -> (u64, u64),
    previous_limits: &mut (u64, u64),
    shutdown: &CancellationToken,
    max_batches_per_wake: usize,
    now_unix_ms: u64,
    continuation_target: Option<AuditPruneContinuation>,
    age_clock: &mut AuditAgeClock,
) -> AuditRetentionWakeOutcome {
    assert!(max_batches_per_wake > 0);

    let mut continuation_target = continuation_target;

    // Totals for the one summary line this wake emits. A prune deletes tens of
    // thousands of rows and advances the tamper-evident seal; before this, it
    // did so with no record at all — the worker logged only on error, so a
    // successful prune was indistinguishable from a worker that never ran. The
    // checkpoint table shows THAT it happened and never WHEN or how much, which
    // is the wrong half for anyone watching the first run on real data.
    // Deliberately unfenced by any test: these feed a log line only, and the
    // wake function returns whether to re-arm rather than what it deleted. A
    // test could assert the totals only by capturing log output or by widening
    // the return type to carry counters no caller consumes — the first tests
    // the logging framework, the second changes a hot-path signature to make an
    // observation testable. Store-level prune tests already verify each batch's
    // returned counts; this code only aggregates those values for observability.
    let mut wake_deleted_rows: u64 = 0;
    let mut wake_sealed_row_id: Option<i64> = None;
    let mut wake_cap_pruned = false;
    let mut idle_oldest = None;
    for _ in 0..max_batches_per_wake {
        if shutdown.is_cancelled() {
            return AuditRetentionWakeOutcome {
                idle_oldest: None,
                continuation_target,
                self_reschedule: false,
                chain_broken_at: None,
                cap_pruned_within_window: wake_cap_pruned,
            };
        }
        let limits = read_limits();
        if limits != *previous_limits {
            // A carried boundary is permission to delete only under the limits
            // that selected it. Changed limits must take effect before the next batch.
            continuation_target = None;
            *previous_limits = limits;
        }
        let (retention_ms, max_rows) = limits;
        let low_water = audit_low_water(max_rows);
        let wall_cutoff_unix_ms = audit_cutoff_unix_ms(now_unix_ms, retention_ms);
        let base_store = Arc::clone(store);
        let base = match run_blocking("audit age base", move || {
            base_store.audit_age_cutoff_base_or_init(wall_cutoff_unix_ms)
        })
        .await
        {
            Ok(Ok(base)) => base,
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", "audit age base read failed: {error}");
                return AuditRetentionWakeOutcome {
                    idle_oldest: None,
                    continuation_target,
                    self_reschedule: false,
                    chain_broken_at: None,
                    cap_pruned_within_window: wake_cap_pruned,
                };
            }
            Err(error) => {
                tracing::error!(target: "runtime", "audit age base task failed: {error}");
                return AuditRetentionWakeOutcome {
                    idle_oldest: None,
                    continuation_target,
                    self_reschedule: false,
                    chain_broken_at: None,
                    cap_pruned_within_window: wake_cap_pruned,
                };
            }
        };
        let age_cutoff = age_clock.cutoff(wall_cutoff_unix_ms, base);
        let batch_store = Arc::clone(store);
        let incoming_target = continuation_target;
        let outcome = run_blocking("audit retention prune", move || {
            // The stored base only matters after a restart, where it is the
            // point age pruning resumes from; within this process the cutoff
            // comes from `age_clock`. A stored base that lags is the safe
            // direction (it prunes less), so it is written only when that
            // matters: before this cutoff deletes rows by age, or once it has
            // moved an hour past the stored base. Writing it on every wake
            // cost an idle daemon a store commit every 30 seconds. The hourly
            // write still moves a base that sits days behind the oldest row,
            // so a restart loses at most an hour of catch-up.
            if age_cutoff > base
                && (age_cutoff.saturating_sub(base) >= AGE_BASE_PERSIST_STEP_MS
                    || batch_store.fed_audit_age_prefix_remains(age_cutoff)?)
            {
                batch_store.audit_age_cutoff_advance(age_cutoff)?;
            }
            let mut oldest = None;
            let result = batch_store.fed_audit_prune_batch_with_snapshot(
                age_cutoff,
                max_rows,
                low_water,
                AUDIT_PRUNE_BATCH_ROWS,
                incoming_target,
                &mut oldest,
            )?;
            Ok::<_, StoreError>((result, oldest))
        })
        .await;
        let (outcome, oldest) = match outcome {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", "audit retention prune batch failed: {error}");
                return AuditRetentionWakeOutcome {
                    idle_oldest: None,
                    continuation_target,
                    self_reschedule: false,
                    chain_broken_at: None,
                    cap_pruned_within_window: wake_cap_pruned,
                };
            }
            Err(error) => {
                tracing::error!(target: "runtime", "audit retention prune batch task failed: {error}");
                return AuditRetentionWakeOutcome {
                    idle_oldest: None,
                    continuation_target,
                    self_reschedule: false,
                    chain_broken_at: None,
                    cap_pruned_within_window: wake_cap_pruned,
                };
            }
        };
        if let Some(row_id) = outcome.chain_broken_at.filter(|_| !outcome.break_preserved) {
            return AuditRetentionWakeOutcome {
                idle_oldest: None,
                continuation_target: None,
                self_reschedule: false,
                chain_broken_at: Some(row_id),
                cap_pruned_within_window: wake_cap_pruned,
            };
        }
        #[cfg(test)]
        if outcome.deleted_rows != 0 {
            store
                .fault_hooks()
                .check(crate::store::FaultPoint::AfterAuditRetentionBatch);
        }
        wake_cap_pruned |= outcome.cap_pruned_within_window;
        idle_oldest = oldest;
        wake_deleted_rows = wake_deleted_rows.saturating_add(outcome.deleted_rows);
        if let Some(sealed) = outcome.sealed_row_id {
            wake_sealed_row_id = Some(sealed);
        }
        continuation_target = outcome.continuation_target;
        if outcome.deleted_rows == 0 || outcome.target_exhausted {
            continuation_target = None;
            break;
        }
        // Let appends and other store users run between bounded transactions.
        tokio::task::yield_now().await;
    }

    // Only when work actually happened. The worker wakes every 30s for the life
    // of the process, so logging an idle wake would bury the real event under
    // thousands of lines saying nothing occurred.
    if wake_deleted_rows > 0 {
        tracing::info!(target: "runtime",
            "audit retention pruned {wake_deleted_rows} row(s); seal now at row {}",
            wake_sealed_row_id
                .map(|row| row.to_string())
                .unwrap_or_else(|| "unchanged".to_string()),
        );
    }

    AuditRetentionWakeOutcome {
        idle_oldest,
        continuation_target,
        self_reschedule: continuation_target.is_some() && !shutdown.is_cancelled(),
        chain_broken_at: None,
        cap_pruned_within_window: wake_cap_pruned,
    }
}

/// Prune terminal relay-attempt diagnostics with the audit table's bounded
/// operational-data policy. A row still awaiting a dial outcome is live and the
/// store excludes it from this sweep.
async fn run_relay_attempt_retention_wake(
    store: &Arc<FedStore>,
    read_limits: impl Fn() -> (u64, u64),
    shutdown: &CancellationToken,
    max_batches_per_wake: usize,
) {
    for _ in 0..max_batches_per_wake {
        if shutdown.is_cancelled() {
            return;
        }
        let (retention_ms, max_rows) = read_limits();
        let cutoff_unix_ms = audit_cutoff_unix_ms(unix_now_ms(), retention_ms);
        let low_water = audit_low_water(max_rows);
        let batch_store = Arc::clone(store);
        let outcome = run_blocking("relay retention prune", move || {
            batch_store.rdv_relay_attempt_prune_batch(
                cutoff_unix_ms,
                max_rows,
                low_water,
                AUDIT_PRUNE_BATCH_ROWS,
            )
        })
        .await;
        match outcome {
            Ok(Ok(0)) => return,
            Ok(Ok(_)) => tokio::task::yield_now().await,
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", "relay-attempt retention prune failed: {error}");
                return;
            }
            Err(error) => {
                tracing::error!(target: "runtime", "relay-attempt retention task failed: {error}");
                return;
            }
        }
    }
}

/// Run the single process-global operational retention worker. It is deliberately
/// parameterized for tests so the real loop can use short poll intervals and a
/// small wake ceiling without changing production policy.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_audit_retention_task(
    store: Arc<FedStore>,
    health: Arc<HealthState>,
    retention_ms: u64,
    max_rows: u64,
    shutdown: CancellationToken,
    wake: Arc<Notify>,
    poll_interval: Duration,
    max_batches_per_wake: usize,
    mut settings: Option<watch::Receiver<Option<crate::settings::Settings>>>,
) {
    assert!(max_batches_per_wake > 0);
    let mut continuation_target: Option<AuditPruneContinuation> = None;
    let mut audit_pruning_disabled = false;
    let mut cap_prune_log = CapPruneLog::default();
    let mut previous_limits = (retention_ms, max_rows);
    let mut age_clock = AuditAgeClock::default();
    let mut pairing_at = tokio::time::Instant::now();
    let mut relay_at = pairing_at;

    loop {
        let notified = wake.notified();
        let diagnostics_at = pairing_at.min(relay_at);
        let diagnostics_dirty = tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(poll_interval) => false,
            () = notified => false,
            () = crate::settings::changed(&mut settings) => true,
            () = store.management_signals.diagnostics_maintenance_requested() => true,
            () = tokio::time::sleep_until(diagnostics_at) => false,
        };

        let read_limits = || {
            settings
                .as_ref()
                .and_then(|settings| {
                    let live = settings.borrow().as_ref()?.live;
                    Some((live.audit_retention_ms, live.audit_max_rows))
                })
                .unwrap_or((retention_ms, max_rows))
        };

        let outcome = if audit_pruning_disabled {
            AuditRetentionWakeOutcome {
                idle_oldest: None,
                continuation_target: None,
                self_reschedule: false,
                chain_broken_at: None,
                cap_pruned_within_window: false,
            }
        } else {
            run_audit_retention_batches(
                &store,
                read_limits,
                &mut previous_limits,
                &shutdown,
                max_batches_per_wake,
                unix_now_ms(),
                continuation_target,
                &mut age_clock,
            )
            .await
        };
        if let Some(row_id) = outcome.chain_broken_at {
            // The audit hash chain failed verification at `row_id` and its rows
            // could not be copied to an evidence file. Stop pruning for the
            // rest of this process: pruning deletes old rows, and the rows
            // around the break are the evidence of what went wrong. New audit
            // rows are still appended and federation keeps serving; health
            // reports the break so an operator investigates before restarting.
            *health
                .audit_chain_broken
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(row_id);
            *health
                .audit_break_evidence
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            health
                .audit_unacknowledged_breaks
                .store(0, std::sync::atomic::Ordering::Relaxed);
            audit_pruning_disabled = true;
        } else if !audit_pruning_disabled {
            // A break whose rows were preserved stays reported until an
            // operator acknowledges it, possibly from another process, so
            // health follows the stored record on every wake.
            let break_store = Arc::clone(&store);
            match run_blocking("audit break status", move || {
                break_store.audit_unacknowledged_breaks()
            })
            .await
            {
                Ok(Ok(status)) => {
                    health
                        .audit_unacknowledged_breaks
                        .store(status.count, std::sync::atomic::Ordering::Relaxed);
                    let (row_id, evidence) = status.newest.unzip();
                    *health
                        .audit_chain_broken
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = row_id;
                    *health
                        .audit_break_evidence
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = evidence;
                }
                Ok(Err(error)) => {
                    tracing::error!(target: "runtime", "audit break status read failed: {error}")
                }
                Err(error) => {
                    tracing::error!(target: "runtime", "audit break status task failed: {error}")
                }
            }
        }
        let (retention_ms, max_rows) = previous_limits;
        match cap_prune_log.observe(outcome.cap_pruned_within_window, unix_now_ms()) {
            Some(CapPruneLogLine::Warn) => {
                tracing::warn!(target: "runtime", retention_ms, max_rows,
                "audit row cap pruned rows inside the configured age window")
            }
            Some(CapPruneLogLine::Stopped) => {
                tracing::info!(target: "runtime", retention_ms, max_rows,
                "audit row cap no longer prunes rows inside the configured age window")
            }
            None => {}
        }
        continuation_target = outcome.continuation_target;
        let pairing_due = diagnostics_dirty || pairing_at <= tokio::time::Instant::now();
        for _ in 0..if pairing_due { max_batches_per_wake } else { 0 } {
            if shutdown.is_cancelled() {
                return;
            }
            let now_ms = unix_now_ms();
            let cutoff = audit_cutoff_unix_ms(now_ms, read_limits().0);
            let maintenance_store = Arc::clone(&store);
            match run_blocking("pairing retention prune", move || {
                maintenance_store.prune_pairing_diagnostics_batch(
                    cutoff,
                    now_ms,
                    AUDIT_PRUNE_BATCH_ROWS,
                )
            })
            .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    tracing::error!(target: "runtime", "pairing retention failed: {error}");
                    break;
                }
                Err(error) => {
                    tracing::error!(target: "runtime", "pairing retention task failed: {error}");
                    break;
                }
            }
        }
        if pairing_due {
            let maintenance_store = Arc::clone(&store);
            let retention = read_limits().0;
            let next = run_blocking("pairing diagnostics expiry", move || {
                maintenance_store.next_pairing_diagnostics_ms(retention)
            })
            .await;
            pairing_at = diagnostics_deadline(next.ok().and_then(Result::ok).flatten());
        }
        let maintenance = if let Some(oldest) = outcome.idle_oldest {
            Ok(Ok(oldest))
        } else {
            let maintenance_store = Arc::clone(&store);
            run_blocking("audit retention snapshot", move || {
                maintenance_store
                    .audit_retention_snapshot()
                    .map(|(_, oldest)| oldest)
            })
            .await
        };
        match maintenance {
            Ok(Ok(oldest)) => {
                *health
                    .audit_oldest_retained_ms
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = oldest
            }
            Ok(Err(error)) => {
                tracing::error!(target: "runtime", "operational retention failed: {error}")
            }
            Err(error) => {
                tracing::error!(target: "runtime", "operational retention task failed: {error}")
            }
        }
        if diagnostics_dirty || relay_at <= tokio::time::Instant::now() {
            run_relay_attempt_retention_wake(&store, read_limits, &shutdown, max_batches_per_wake)
                .await;
            relay_at = diagnostics_deadline(store.next_relay_diagnostics_ms(read_limits().0));
        }
        if outcome.self_reschedule {
            // Notify coalescing makes this a near-term self-reschedule without
            // allocating another timer for every bounded batch.
            wake.notify_one();
            tokio::task::yield_now().await;
        }
    }
}

fn diagnostics_deadline(next: Option<u64>) -> tokio::time::Instant {
    let recovery = Duration::from_secs(300);
    let delay = next.map_or(recovery, |at| {
        let remaining = at.saturating_sub(unix_now_ms());
        if remaining == 0 {
            // A saturated batch or failed write can leave already-due rows.
            Duration::from_secs(30)
        } else {
            Duration::from_millis(remaining).min(recovery)
        }
    });
    tokio::time::Instant::now() + delay
}

/// Spawn the one process-global operational retention worker and register its
/// best-effort append wake with the shared store.
pub fn spawn_audit_retention_task(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let wake = Arc::new(Notify::new());
    let append_wake = Arc::clone(&wake);
    shared
        .store
        .register_audit_prune_wake(move || append_wake.notify_one());
    tokio::spawn(run_audit_retention_task(
        Arc::clone(&shared.store),
        Arc::clone(&shared.health),
        shared.profile.audit_retention_ms,
        shared.profile.audit_max_rows,
        shared.shutdown.clone(),
        wake,
        Duration::from_millis(AUDIT_PRUNE_POLL_MS),
        AUDIT_MAX_BATCHES_PER_WAKE,
        shared.settings.clone(),
    ))
}
