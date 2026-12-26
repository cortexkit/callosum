//! Scheduled refresh of durable roster authority.

use super::*;

impl RendezvousRuntime {
    /// Sweep roster entries whose assertion grace has expired. Each downgrade
    /// first publishes a fail-closed in-memory latch, then commits only while the
    /// complete observed Member row is still the durable predecessor.
    pub async fn sweep_assertion_grace(&self, now_ms: u64) {
        let store = Arc::clone(&self.shared.store);
        let expired = run_supervised_blocking(&self.shared, "grace sweep read", move || {
            store.roster_grace_expired(now_ms)
        })
        .await
        .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
        let Ok(expired) = expired else {
            if let Some(repeated_failures) = crate::lock_poison::lock(&self.grace_failure_log)
                .failed(tokio::time::Instant::now())
            {
                tracing::error!(target: "runtime", repeated_failures, "assertion grace sweep could not read roster");
            }
            return;
        };
        if let Some(unreported_failures) =
            crate::lock_poison::lock(&self.grace_failure_log).recovered()
        {
            tracing::info!(target: "runtime", unreported_failures, "assertion grace roster read recovered");
        }
        for (pubkey, current) in expired {
            if !matches!(
                current.provenance,
                Provenance::OrgGrant(OrgMembership::Member)
            ) {
                continue;
            }
            #[cfg(test)]
            self.wait_before_grace_cas().await;
            let _ = self.apply_grace_suspension(pubkey, current).await;
        }
    }

    pub fn spawn_assertion_grace_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let signals = &runtime.shared.store.management_signals;
            let mut pairing = signals.subscribe_pairing();
            let mut last_sweep: Option<tokio::time::Instant> = None;
            loop {
                pairing.borrow_and_update();
                let store = Arc::clone(&runtime.shared.store);
                let deadline = run_blocking("next assertion grace", move || {
                    store.next_assertion_grace_ms()
                })
                .await;
                let delay = match deadline {
                    Ok(Ok(deadline)) => deadline.map(|at| {
                        let due_in = Duration::from_millis(at.saturating_sub(unix_now_ms()));
                        // A failed compare-and-swap or store read can leave the same deadline due.
                        last_sweep.map_or(due_in, |last| {
                            due_in.max(Duration::from_secs(1).saturating_sub(last.elapsed()))
                        })
                    }),
                    Err(_) | Ok(Err(_)) => Some(Duration::from_secs(30)),
                };
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    () = signals.assertion_grace_changed() => {},
                    Ok(()) = pairing.changed() => {},
                    () = sleep(delay.unwrap_or_default()), if delay.is_some() => {
                        last_sweep = Some(tokio::time::Instant::now());
                        runtime.sweep_assertion_grace(unix_now_ms()).await;
                    }
                }
            }
        })
    }

    /// Poll the durable revision for CLI writes while the WAN is quiet. A
    /// periodic full pass also recovers changes from outside the watched tables.
    pub fn spawn_roster_poller(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(DEFAULT_KEEPALIVE_MS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // A pairing in this process releases a restored device at once.
            let mut pairing = runtime.shared.store.management_signals.subscribe_pairing();
            let mut last_revision = None;
            let mut next_full = tokio::time::Instant::now();
            loop {
                let force = tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    _ = tick.tick() => false,
                    Ok(()) = pairing.changed() => false,
                    () = tokio::time::sleep_until(next_full) => true,
                };
                let store = Arc::clone(&runtime.shared.store);
                let revision = run_blocking("roster revision", move || store.roster_revision())
                    .await
                    .ok()
                    .and_then(Result::ok);
                let changed = revision.is_none() || revision != last_revision;
                if changed {
                    runtime
                        .shared
                        .store
                        .management_signals
                        .durable_roster_changed();
                }
                if changed || force {
                    runtime
                        .shared
                        .store
                        .management_signals
                        .reschedule_assertion_grace();
                    if runtime.refresh_roster_pass().await {
                        last_revision = revision;
                        next_full = tokio::time::Instant::now() + Duration::from_secs(60);
                    } else if force {
                        // The revision tick still retries read errors and unseen writes.
                        next_full = tokio::time::Instant::now() + Duration::from_secs(15);
                    }
                } else {
                    runtime.reconcile_idle_scope_routes().await;
                }
            }
        })
    }
}
