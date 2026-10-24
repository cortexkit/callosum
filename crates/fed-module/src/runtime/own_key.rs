use super::*;

impl OwnKeyRecordSource for NoOwnKeyRecord {
    fn current(&self) -> Option<KeyRecord> {
        None
    }
}

impl OwnKeyRecordSource for VaultOwnKeyRecord {
    fn current(&self) -> Option<KeyRecord> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl VaultOwnKeyRecord {
    /// Read the vault once and replace the held record with the result. The
    /// vault is optional: any failure means `msgsig_ed25519` is not announced
    /// until a later read succeeds, logged once at WARN with its reason.
    pub async fn refresh(&self, vault: &dyn crate::subc::LocalManagementCall) {
        let transfer =
            crate::subc::read_own_public_key(vault, crate::subc::VAULT_TRANSFER_CREDENTIAL_ID)
                .await
                .ok()
                .and_then(|(public, version)| {
                    let entry = (
                        VAULT_TRANSFER_KIND.to_string(),
                        fed_core::frame::VersionedKey::new(public, version),
                    );
                    KeyRecord::new([entry.clone()]).ok().map(|_| entry)
                });
        let read = crate::subc::read_own_msgsig_key(vault)
            .await
            .and_then(|(public, version)| {
                KeyRecord::new(
                    std::iter::once((
                        MSGSIG_KIND.to_string(),
                        fed_core::frame::VersionedKey::new(public, version),
                    ))
                    .chain(transfer.clone()),
                )
                .map_err(|error| format!("the vault's {MSGSIG_KIND} key is out of bounds: {error}"))
            });
        let mut last_failure = self.last_failure.lock().unwrap_or_else(|p| p.into_inner());
        match read {
            Ok(record) => {
                let version = record.keys().get(MSGSIG_KIND).map(|key| key.version);
                let previous = crate::lock_poison::write(&self.current).replace(record);
                // Log when the record starts being announced (the first read
                // after startup, or the first after a failure), never on the
                // periodic re-read. Without it a successful vault read leaves
                // no trace, and "no failure logged" can't tell a working read
                // from a read that never ran.
                if last_failure.take().is_some() {
                    tracing::info!(target: "runtime",
                        "this machine's {MSGSIG_KIND} key is readable from the vault again; \
                         announcing it (version {version:?})"
                    );
                } else if previous.is_none() {
                    tracing::info!(target: "runtime",
                        "read this machine's {MSGSIG_KIND} key from the vault; announcing it \
                         (version {version:?})"
                    );
                }
            }
            Err(reason) => {
                *self.current.write().unwrap_or_else(|p| p.into_inner()) =
                    KeyRecord::new(transfer).ok();
                if last_failure.as_deref() != Some(reason.as_str()) {
                    tracing::warn!(target: "runtime",
                        "not announcing this machine's {MSGSIG_KIND} key: {reason}; federation \
                         continues without it"
                    );
                    *last_failure = Some(reason);
                }
            }
        }
    }
}

/// Install a vault-backed source of this machine's own record, read it now,
/// and watch for replacements until shutdown. Older or unavailable vaults keep
/// the periodic read, so the announced record follows rotation without a restart.
pub fn spawn_own_key_record_refresh(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let source = Arc::new(VaultOwnKeyRecord::default());
    shared
        .health
        .set_own_key_record_source(Arc::clone(&source) as Arc<dyn OwnKeyRecordSource>);
    tokio::spawn(async move {
        run_own_key_record_refresh(&source, shared.dispatch.as_ref(), &shared.shutdown).await;
    })
}

pub(super) async fn run_own_key_record_refresh(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    shutdown: &tokio_util::sync::CancellationToken,
) {
    // Dropping the SDK subscription cancels its held request, including when a
    // shutdown interrupts a read, route open, or stream close.
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {},
        () = async {
            source.refresh(vault).await;
            let mut tracker = cortexkit_claustrum_client::WatchTracker::default();
            let mut watch = None;
            loop {
                let fallback = watch_own_key_record(source, vault, &mut tracker, watch).await;
                tracing::info!(target: "runtime",
                    "vault key watch fell back to 60 s reads: {}", fallback.reason
                );
                watch = Some(reopen_own_key_watch(source, vault, &mut tracker, &fallback).await);
                tracing::info!(target: "runtime",
                    "watching the vault for key changes again; previous fallback: {}", fallback.reason
                );
            }
        } => {},
    }
}

impl OwnKeyWatchFallback {
    fn from_action(action: cortexkit_claustrum_client::WatchAction, reason: String) -> Self {
        use cortexkit_claustrum_client::WatchAction;
        let retry_after = match action {
            WatchAction::ResubscribeAndReread
            | WatchAction::ReconnectAndReread
            | WatchAction::RetryLater => OWN_KEY_RECORD_REFRESH,
            _ => Duration::from_secs(15 * 60),
        };
        Self {
            reason,
            retry_after,
        }
    }

    pub(super) fn transient(reason: String) -> Self {
        Self::from_action(cortexkit_claustrum_client::WatchAction::RetryLater, reason)
    }
}

async fn read_own_key_watch_notice(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    bytes: &[u8],
) -> Result<(), OwnKeyWatchFallback> {
    use cortexkit_claustrum_client::{WatchAction, WatchNotice};
    let notice = WatchNotice::decode(bytes).map_err(|error| {
        OwnKeyWatchFallback::from_action(
            WatchAction::Stop,
            format!("invalid vault watch notice: {error}"),
        )
    })?;
    match tracker.notice(&notice) {
        WatchAction::Reread { keys, .. } => {
            // The wire's `keys` is the held-key view, unaffected by token
            // refreshes. Inventory-only hints do not change our announcement.
            if keys || notice.seq == 1 {
                source.refresh(vault).await;
                if source.current().is_some() {
                    tracker.keys_read(notice.keys);
                }
            }
            Ok(())
        }
        action => Err(OwnKeyWatchFallback::from_action(
            WatchAction::Stop,
            format!("unexpected vault watch notice action: {action:?}"),
        )),
    }
}

async fn own_key_watch_end(
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    end: crate::subc::VaultWatchEnd,
) -> (cortexkit_claustrum_client::WatchAction, String) {
    use crate::subc::VaultWatchEnd;
    use cortexkit_claustrum_client::WatchAction;
    let (mut action, mut reason) = match end {
        VaultWatchEnd::Closed => (tracker.closed(), "watch closed".to_string()),
        VaultWatchEnd::UnknownMethod => (tracker.unknown_method(), "unknown_method".to_string()),
        VaultWatchEnd::RouteLost(reason) => (tracker.route_lost(), reason),
        VaultWatchEnd::Refused(reason) => (tracker.refused(), reason),
    };
    if action == WatchAction::ReadListOnce {
        (action, reason) = match crate::subc::confirm_vault_watch(vault).await {
            Ok(()) => (
                tracker.list_result(true),
                "zero-notice close: vault not accepting watches".into(),
            ),
            Err(VaultWatchEnd::RouteLost(error)) => (tracker.route_lost(), error),
            Err(error) => (
                tracker.list_result(false),
                format!("zero-notice close: {error:?}"),
            ),
        };
    }
    (action, reason)
}

/// Keep reading while a watch is unavailable. A queued subscription is only
/// trusted after its first notice; until then the timer still bounds stale keys.
pub(super) async fn reopen_own_key_watch(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    fallback: &OwnKeyWatchFallback,
) -> Box<dyn crate::subc::VaultWatch> {
    use tokio::time::Instant;
    let mut next_tick = Instant::now() + OWN_KEY_RECORD_REFRESH;
    let mut retry_after = fallback.retry_after;
    let mut next_reopen = Instant::now() + retry_after;
    let mut pending: Option<Box<dyn crate::subc::VaultWatch>> = None;
    loop {
        tokio::select! {
            biased;
            event = async {
                match pending.as_mut() {
                    Some(watch) => watch.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(mut watch) = pending.take() {
                    let retry = match event {
                        Some(bytes) => match read_own_key_watch_notice(source, vault, tracker, &bytes).await {
                            Ok(()) => return watch,
                            Err(fallback) => fallback,
                        },
                        None => {
                            let (action, reason) = own_key_watch_end(vault, tracker, watch.closed().await).await;
                            OwnKeyWatchFallback::from_action(action, reason)
                        }
                    };
                    retry_after = retry.retry_after;
                    next_reopen = if retry_after == OWN_KEY_RECORD_REFRESH {
                        next_tick
                    } else {
                        Instant::now() + retry_after
                    };
                }
            }
            () = tokio::time::sleep_until(next_tick) => {
                // Cancel a watch that still has no notice before replacing it.
                drop(pending.take());
                source.refresh(vault).await;
                next_tick = Instant::now() + OWN_KEY_RECORD_REFRESH;
                if Instant::now() >= next_reopen {
                    match vault.subscribe_own_key_watch().await {
                        Ok(watch) => {
                            tracker.opened();
                            pending = Some(watch);
                            // Subscribe latency must not push a one-tick retry
                            // past the next read, which drops the pending watch.
                            next_reopen = if retry_after == OWN_KEY_RECORD_REFRESH {
                                next_tick
                            } else {
                                Instant::now() + retry_after
                            };
                        }
                        Err(_) => {
                            retry_after = OWN_KEY_RECORD_REFRESH;
                            next_reopen = next_tick;
                        }
                    }
                }
            }
        }
    }
}

async fn watch_own_key_record(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    watch: Option<Box<dyn crate::subc::VaultWatch>>,
) -> OwnKeyWatchFallback {
    use cortexkit_claustrum_client::WatchAction;

    let mut retrying = false;
    let mut watch = match watch {
        Some(watch) => watch,
        None => match vault.subscribe_own_key_watch().await {
            Ok(watch) => {
                tracker.opened();
                tracing::info!(target: "runtime", "watching the vault for key changes");
                watch
            }
            Err(reason) => {
                return OwnKeyWatchFallback::transient(format!("could not open watch: {reason}"))
            }
        },
    };
    loop {
        while let Some(bytes) = watch.next().await {
            retrying = false;
            if let Err(fallback) = read_own_key_watch_notice(source, vault, tracker, &bytes).await {
                return fallback;
            }
        }
        let (action, reason) = own_key_watch_end(vault, tracker, watch.closed().await).await;
        drop(watch);
        match action {
            WatchAction::ResubscribeAndReread | WatchAction::ReconnectAndReread => {
                // One immediate recovery attempt per live watch. Further attempts
                // wait for a polling tick, so an unavailable vault cannot spin.
                if retrying {
                    return OwnKeyWatchFallback::transient(format!(
                        "watch recovery ended before a notice: {reason}"
                    ));
                }
                retrying = true;
                source.refresh(vault).await;
            }
            WatchAction::Fallback => {
                return OwnKeyWatchFallback::from_action(
                    action,
                    format!("watch unsupported: {reason}"),
                )
            }
            WatchAction::Stop | WatchAction::RetryLater => {
                return OwnKeyWatchFallback::from_action(action, reason)
            }
            WatchAction::Reread { .. } | WatchAction::ReadListOnce => {
                return OwnKeyWatchFallback::from_action(
                    WatchAction::Stop,
                    format!("unexpected vault watch close action: {action:?}; {reason}"),
                );
            }
        }
        watch = match vault.subscribe_own_key_watch().await {
            Ok(watch) => watch,
            Err(reason) => {
                return OwnKeyWatchFallback::transient(format!("could not reopen watch: {reason}"))
            }
        };
        tracker.opened();
    }
}
