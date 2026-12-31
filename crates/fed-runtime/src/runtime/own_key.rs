use super::*;

impl RendezvousRuntime {
    pub(crate) fn announced_own_keys(&self) -> Option<KeyRecord> {
        self.shared.health.own_key_record()
    }

    pub(crate) fn announced_own_key_changes(&self) -> watch::Receiver<u64> {
        self.shared
            .health
            .own_record_sessions()
            .key_changes
            .subscribe()
    }
}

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
    /// A source whose record changes rotate the sessions in `sessions`.
    pub(crate) fn rotating(sessions: Arc<OwnRecordSessions>) -> Self {
        Self {
            sessions,
            ..Self::default()
        }
    }

    /// Read the vault once and replace the held record with the result. The
    /// vault is optional: any failure means `msgsig_ed25519` is not announced
    /// until a later read succeeds. A repeated failure is logged once at WARN.
    ///
    /// When the result differs from the held record in any way (a kind added
    /// or removed, or a kind's version or public key changed), the new set is
    /// logged. Live sessions with computer peers are rotated only when the
    /// result carries a kind whose key changed, or whose returning key was
    /// missed by that session. A re-read of the same record does neither.
    ///
    /// Returns whether every key was read: a key the vault reports absent
    /// counts as read, a failed read does not.
    pub async fn refresh(&self, vault: &dyn crate::subc::LocalManagementCall) -> bool {
        let mut optional_keys = Vec::new();
        let mut complete = true;
        for (kind, credential_id, last_failure) in [
            (
                VAULT_TRANSFER_KIND,
                crate::subc::VAULT_TRANSFER_CREDENTIAL_ID,
                &self.last_transfer_failure,
            ),
            (
                FLEET_EPOCH_WRAP_KIND,
                crate::subc::FLEET_EPOCH_WRAP_CREDENTIAL_ID,
                &self.last_epoch_wrap_failure,
            ),
            (
                FLEET_RECORD_KIND,
                crate::subc::FLEET_RECORD_CREDENTIAL_ID,
                &self.last_fleet_record_failure,
            ),
            (
                BUS_SEAL_KIND,
                crate::subc::BUS_SEAL_CREDENTIAL_ID,
                &self.last_bus_seal_failure,
            ),
        ] {
            match self
                .read_optional_key(vault, kind, credential_id, last_failure)
                .await
            {
                Ok(Some(entry)) => optional_keys.push(entry),
                Ok(None) => {}
                Err(()) => complete = false,
            }
        }
        let read = crate::subc::read_own_msgsig_key(vault)
            .await
            .and_then(|(public, version)| {
                KeyRecord::new(
                    std::iter::once((
                        MSGSIG_KIND.to_string(),
                        fed_core::frame::VersionedKey::new(public, version),
                    ))
                    .chain(optional_keys.clone()),
                )
                .map_err(|error| format!("the vault's {MSGSIG_KIND} key is out of bounds: {error}"))
            });
        let mut last_failure = self.last_failure.lock().unwrap_or_else(|p| p.into_inner());
        complete &= read.is_ok();
        let (previous, now) = match read {
            Ok(record) => {
                let version = record.keys().get(MSGSIG_KIND).map(|key| key.version);
                let previous = crate::lock_poison::write(&self.current).replace(record.clone());
                // Log when the record starts being announced (the first read
                // after startup, or the first after a failure), never on the
                // periodic re-read. Without it a successful vault read leaves
                // no trace, and "no failure logged" can't tell a working read
                // from a read that never ran.
                if last_failure.take().is_some() {
                    tracing::info!(target: "runtime", kind = MSGSIG_KIND, version,
                        "this machine's signing key is readable from the vault again; announcing it");
                } else if previous.is_none() {
                    tracing::info!(target: "runtime", kind = MSGSIG_KIND, version,
                        "read this machine's signing key from the vault; announcing it");
                }
                (previous, Some(record))
            }
            Err(reason) => {
                let now = KeyRecord::new(optional_keys).ok();
                let previous =
                    std::mem::replace(&mut *crate::lock_poison::write(&self.current), now.clone());
                if last_failure.as_deref() != Some(reason.as_str()) {
                    tracing::warn!(target: "runtime", kind = MSGSIG_KIND, category = "read_failed",
                        "not announcing this machine's signing key; federation continues without it");
                    *last_failure = Some(reason);
                }
                (previous, now)
            }
        };
        drop(last_failure);
        if previous != now {
            tracing::info!(target: "runtime", detail = %announced_kinds(now.as_ref()),
                "announcing key records");
            self.record_refreshed(previous.as_ref(), now.as_ref());
        }
        complete
    }

    /// Omitting a kind does not remove it from peers that already hold it.
    /// When it returns unchanged, only sessions that missed it need a hello.
    fn record_refreshed(&self, previous: Option<&KeyRecord>, record: Option<&KeyRecord>) {
        let mut rotated_for = self.rotated_for.lock().unwrap_or_else(|p| p.into_inner());
        let mut new = false;
        let mut recovered = Vec::new();
        for (kind, key) in record.into_iter().flat_map(|record| record.keys()) {
            if rotated_for.get(kind) != Some(key) {
                rotated_for.insert(kind.clone(), key.clone());
                new = true;
            } else if previous.and_then(|record| record.get(kind)).is_none() {
                recovered.push((kind.clone(), key.version));
            }
        }
        self.sessions.keys_refreshed(record, recovered, new);
        self.sessions
            .key_changes
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    /// A vault key as a record entry: `Ok(None)` when the vault has not
    /// minted it (silent), `Err` when the read failed (logged at WARN once
    /// per kind and reason).
    async fn read_optional_key(
        &self,
        vault: &dyn crate::subc::LocalManagementCall,
        kind: &'static str,
        credential_id: &str,
        last_failure: &std::sync::Mutex<Option<String>>,
    ) -> Result<Option<(String, fed_core::frame::VersionedKey)>, ()> {
        use crate::subc::OwnKeyReadError;
        let read = crate::subc::read_own_public_key_for_refresh(vault, credential_id).await;
        let failure = match read {
            Ok((public, version)) => {
                let entry = (
                    kind.to_string(),
                    fed_core::frame::VersionedKey::new(public, version),
                );
                match KeyRecord::new([entry.clone()]) {
                    Ok(_) => Ok(entry),
                    Err(error) => Err(Some(format!("the vault's key is out of bounds: {error}"))),
                }
            }
            Err(OwnKeyReadError::NotFound(_)) => Err(None),
            Err(OwnKeyReadError::Failed(reason)) => Err(Some(reason)),
        };
        let mut last = last_failure.lock().unwrap_or_else(|p| p.into_inner());
        match failure {
            Ok(entry) => {
                *last = None;
                Ok(Some(entry))
            }
            Err(None) => {
                *last = None;
                Ok(None)
            }
            Err(Some(reason)) => {
                if last.as_deref() != Some(reason.as_str()) {
                    tracing::warn!(target: "runtime", kind, category = "read_failed",
                        "not announcing one of this machine's keys");
                    *last = Some(reason);
                }
                Err(())
            }
        }
    }
}

/// The announced kinds and their versions, for the log: never key bytes.
fn announced_kinds(record: Option<&KeyRecord>) -> String {
    let kinds: Vec<String> = record
        .map(|record| {
            record
                .keys()
                .iter()
                .map(|(kind, key)| format!("{kind} v{}", key.version))
                .collect()
        })
        .unwrap_or_default();
    if kinds.is_empty() {
        "none".to_string()
    } else {
        kinds.join(", ")
    }
}

impl OwnRecordSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, OwnRecordSessionsState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The current generation of the announced record; see
    /// [`OwnRecordSessions::track`].
    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation
    }

    pub(super) fn hello_stamp(&self) -> OwnRecordHello {
        let state = self.lock();
        OwnRecordHello {
            generation: state.generation,
            recovery_generation: state.recovery_generation,
            ..OwnRecordHello::default()
        }
    }

    /// Make `rotate` the peer's current session, replacing an earlier one.
    /// A hello prepared before a key change or recovery may need a rekey
    /// even if the session was not tracked when the vault read completed.
    pub(super) fn track(
        &self,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
        rotate: fed_core::session::RekeyTrigger,
        hello: OwnRecordHello,
        health: &Arc<HealthState>,
    ) {
        let mut state = self.lock();
        // Drop sessions that have ended, so peers that come and go do not
        // grow the map.
        state.sessions.retain(|_, session| session.rotate.is_live());
        let session = OwnRecordSession {
            rotate,
            admission: Arc::downgrade(admission),
            health: Arc::downgrade(health),
            hello,
        };
        if session.hello.generation != state.generation
            || state.recovered.iter().any(|(kind, &(stamp, version))| {
                stamp > session.hello.recovery_generation && session.missed(peer, kind, version)
            })
        {
            session.rotate_if_computer();
        }
        state.sessions.insert(peer, session);
    }

    pub(super) fn hub_peer_aligned(&self, peer: PublicKey, attempt: HubHelloAttempt) {
        if let Some(session) = self.lock().sessions.get_mut(&peer) {
            if session.hello.omitted_hub == Some(attempt) {
                session.hello.omitted_hub = None;
                session.rotate_if_computer();
            }
        }
    }

    pub(crate) fn pairing_permission_changed(
        &self,
        peer: PublicKey,
        generation: u64,
        permission: crate::store::RemotePairPermission,
    ) {
        let classes = super::session_preparation::pairing_classes(permission);
        if let Some(session) = self.lock().sessions.get(&peer) {
            if session.hello.pairing_generation == Some(generation)
                && session.hello.pairing_permission != Some(classes)
            {
                session.rotate_if_computer();
            }
        }
    }

    /// The announced record gained a kind or changed a kind's key: rotate
    /// every live session whose peer is a computer. Returns how many were
    /// asked to rotate.
    pub(crate) fn record_changed(&self) -> usize {
        let mut state = self.lock();
        Self::rotate_all(&mut state)
    }

    fn rotate_all(state: &mut OwnRecordSessionsState) -> usize {
        state.generation = state.generation.wrapping_add(1);
        state.sessions.retain(|_, session| session.rotate.is_live());
        state
            .sessions
            .values()
            .filter(|session| session.rotate_if_computer())
            .count()
    }

    fn keys_refreshed(
        &self,
        record: Option<&KeyRecord>,
        recovered: Vec<(String, u64)>,
        changed: bool,
    ) {
        let mut state = self.lock();
        state.recovered.retain(|kind, (_, version)| {
            record
                .and_then(|record| record.get(kind))
                .is_some_and(|key| key.version == *version)
        });
        if !recovered.is_empty() {
            state.recovery_generation = state.recovery_generation.wrapping_add(1);
            let stamp = state.recovery_generation;
            for (kind, version) in &recovered {
                state.recovered.insert(kind.clone(), (stamp, *version));
            }
        }
        if changed {
            Self::rotate_all(&mut state);
        } else if !recovered.is_empty() {
            state.sessions.retain(|_, session| session.rotate.is_live());
            for (peer, session) in &state.sessions {
                if recovered
                    .iter()
                    .any(|(kind, version)| session.missed(*peer, kind, *version))
                {
                    session.rotate_if_computer();
                }
            }
        }
    }
}

impl OwnRecordSession {
    fn missed(&self, peer: PublicKey, kind: &str, version: u64) -> bool {
        self.hello
            .announced
            .as_ref()
            .and_then(|record| record.get(kind))
            .is_none()
            && self
                .hello
                .seen
                .as_ref()
                .and_then(|seen| seen.versions().get(kind))
                .is_none_or(|held| *held < version)
            && !self
                .health
                .upgrade()
                .is_some_and(|health| health.withholds_key_from(&peer.fingerprint(), kind, version))
    }

    fn rotate_if_computer(&self) -> bool {
        let computer = self
            .admission
            .upgrade()
            .and_then(|admission| admission.roster_entry())
            .and_then(|entry| entry.device_class)
            == Some(DeviceClass::Computer);
        computer && self.rotate.request()
    }
}

/// Install a vault-backed source of this machine's own record, read it now,
/// and watch for replacements until shutdown. Older or unavailable vaults keep
/// the periodic read, so the announced record follows rotation without a restart.
pub fn spawn_own_key_record_refresh(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    let source = Arc::new(VaultOwnKeyRecord::rotating(Arc::clone(
        shared.health.own_record_sessions(),
    )));
    shared
        .health
        .set_own_key_record_source(Arc::clone(&source) as Arc<dyn OwnKeyRecordSource>);
    tokio::spawn(async move {
        run_own_key_record_refresh(&source, shared.dispatch.as_ref(), &shared.shutdown).await;
    })
}

fn log_watch_fallback(category: &'static str) {
    tracing::info!(target: "runtime", category, "vault key watch fell back to 60 s reads");
}

fn log_watch_restored(category: &'static str) {
    tracing::info!(target: "runtime", category,
        "watching the vault for key changes again after a fallback");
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
                log_watch_fallback(fallback.category);
                watch = Some(reopen_own_key_watch(source, vault, &mut tracker, &fallback).await);
                log_watch_restored(fallback.category);
            }
        } => {},
    }
}

impl OwnKeyWatchFallback {
    fn from_action(
        action: cortexkit_claustrum_client::WatchAction,
        category: &'static str,
    ) -> Self {
        use cortexkit_claustrum_client::WatchAction;
        let retry_after = match action {
            WatchAction::ResubscribeAndReread
            | WatchAction::ReconnectAndReread
            | WatchAction::RetryLater => OWN_KEY_RECORD_REFRESH,
            _ => Duration::from_secs(15 * 60),
        };
        Self {
            category,
            retry_after,
        }
    }

    fn transient(category: &'static str) -> Self {
        Self::from_action(
            cortexkit_claustrum_client::WatchAction::RetryLater,
            category,
        )
    }
}

async fn read_own_key_watch_notice(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    bytes: &[u8],
) -> Result<Option<String>, OwnKeyWatchFallback> {
    use cortexkit_claustrum_client::{WatchAction, WatchNotice};
    let notice = WatchNotice::decode(bytes)
        .map_err(|_| OwnKeyWatchFallback::from_action(WatchAction::Stop, "invalid_notice"))?;
    match tracker.notice(&notice) {
        WatchAction::Reread { keys, .. } => {
            // The wire's `keys` is the held-key view, unaffected by token
            // refreshes. Inventory-only hints do not change our announcement.
            if keys || notice.seq == 1 {
                if !source.refresh(vault).await {
                    // A failed read may have missed a rotated key. Leave this
                    // held-key view unacknowledged, so the next notice reads
                    // again, and hand it back for a timed retry in case no
                    // further notice comes.
                    return Ok(Some(notice.keys));
                }
                tracker.keys_read(notice.keys);
            }
            Ok(None)
        }
        _ => Err(OwnKeyWatchFallback::from_action(
            WatchAction::Stop,
            "unexpected_notice_action",
        )),
    }
}

async fn own_key_watch_end(
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    end: crate::subc::VaultWatchEnd,
) -> (cortexkit_claustrum_client::WatchAction, &'static str) {
    use crate::subc::VaultWatchEnd;
    use cortexkit_claustrum_client::WatchAction;
    let (mut action, mut category) = match end {
        VaultWatchEnd::Closed => (tracker.closed(), "closed"),
        VaultWatchEnd::UnknownMethod => (tracker.unknown_method(), "unknown_method"),
        // The watch's error text can carry private values. Only the category
        // is needed to explain a fallback.
        VaultWatchEnd::RouteLost(reason) => {
            drop(reason);
            (tracker.route_lost(), "route_lost")
        }
        VaultWatchEnd::Refused(reason) => {
            drop(reason);
            (tracker.refused(), "refused")
        }
    };
    if action == WatchAction::ReadListOnce {
        (action, category) = match crate::subc::confirm_vault_watch(vault).await {
            Ok(()) => (tracker.list_result(true), "closed_before_notice"),
            Err(VaultWatchEnd::RouteLost(_)) => (tracker.route_lost(), "confirm_route_lost"),
            Err(_) => (tracker.list_result(false), "confirm_refused"),
        };
    }
    (action, category)
}

/// Keep reading while a watch is unavailable. A queued subscription is only
/// trusted after its first notice; until then the timer still bounds stale keys.
/// Returns the watch with the held-key view its first notice left unread, if
/// that read failed.
pub(super) async fn reopen_own_key_watch(
    source: &VaultOwnKeyRecord,
    vault: &dyn crate::subc::LocalVaultWatch,
    tracker: &mut cortexkit_claustrum_client::WatchTracker,
    fallback: &OwnKeyWatchFallback,
) -> (Box<dyn crate::subc::VaultWatch>, Option<String>) {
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
                            Ok(unread) => return (watch, unread),
                            Err(fallback) => fallback,
                        },
                        None => {
                            let (action, category) = own_key_watch_end(vault, tracker, watch.closed().await).await;
                            OwnKeyWatchFallback::from_action(action, category)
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
    watch: Option<(Box<dyn crate::subc::VaultWatch>, Option<String>)>,
) -> OwnKeyWatchFallback {
    use cortexkit_claustrum_client::WatchAction;

    let mut retrying = false;
    // A held-key view whose read failed. While one is pending, a quiet watch
    // still rereads on the polling interval until the read completes.
    let mut unread = None;
    let mut watch = match watch {
        Some((watch, pending)) => {
            unread = pending;
            watch
        }
        None => match vault.subscribe_own_key_watch().await {
            Ok(watch) => {
                tracker.opened();
                tracing::info!(target: "runtime", "watching the vault for key changes");
                watch
            }
            Err(_) => return OwnKeyWatchFallback::transient("open_failed"),
        },
    };
    loop {
        loop {
            let event = tokio::select! {
                event = watch.next() => event,
                () = tokio::time::sleep(OWN_KEY_RECORD_REFRESH), if unread.is_some() => {
                    if source.refresh(vault).await {
                        if let Some(keys) = unread.take() {
                            tracker.keys_read(keys);
                        }
                    }
                    continue;
                }
            };
            let Some(bytes) = event else {
                break;
            };
            retrying = false;
            match read_own_key_watch_notice(source, vault, tracker, &bytes).await {
                Ok(pending) => unread = pending,
                Err(fallback) => return fallback,
            }
        }
        let (action, category) = own_key_watch_end(vault, tracker, watch.closed().await).await;
        drop(watch);
        match action {
            WatchAction::ResubscribeAndReread | WatchAction::ReconnectAndReread => {
                // One immediate recovery attempt per live watch. Further attempts
                // wait for a polling tick, so an unavailable vault cannot spin.
                if retrying {
                    return OwnKeyWatchFallback::transient("recovery_ended_before_notice");
                }
                retrying = true;
                source.refresh(vault).await;
            }
            WatchAction::Fallback | WatchAction::Stop | WatchAction::RetryLater => {
                return OwnKeyWatchFallback::from_action(action, category)
            }
            WatchAction::Reread { .. } | WatchAction::ReadListOnce => {
                return OwnKeyWatchFallback::from_action(
                    WatchAction::Stop,
                    "unexpected_close_action",
                );
            }
        }
        watch = match vault.subscribe_own_key_watch().await {
            Ok(watch) => watch,
            Err(_) => return OwnKeyWatchFallback::transient("reopen_failed"),
        };
        tracker.opened();
    }
}
