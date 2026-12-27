use super::*;
use crate::management_watch::LOCAL_BACKSTOP;

type GroupSummary = (String, usize, usize);

impl RendezvousRuntime {
    pub(super) fn publish_paired_names(
        &self,
        renamed: impl IntoIterator<Item = (PublicKey, String)>,
    ) {
        let mut renamed = renamed.into_iter().peekable();
        if renamed.peek().is_none() {
            return;
        }
        let mut names = self.paired_names.write().unwrap_or_else(|p| p.into_inner());
        for (peer, name) in renamed {
            self.shared.health.rename_peer(peer, &name);
            names.insert(peer, name);
        }
        drop(names);
        self.shared.store.management_signals.pairing_changed();
    }

    /// The name that the device list shows for a paired device. The running task of
    /// a device keeps the name that it was started with, also after a rename.
    pub(super) fn paired_name(&self, peer: PublicKey) -> Option<String> {
        self.paired_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .cloned()
    }
}

#[derive(Default)]
pub(super) struct StoredPolicyHealth {
    pub(super) expose_profiles: Option<Vec<GroupSummary>>,
    pub(super) report: Option<StoredPolicyReport>,
    /// How often the watcher has looked at the stored policy.
    #[cfg(test)]
    pub(super) reloads: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum StoredPolicyStatus {
    Current,
    Unreadable,
    Deferred,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct StoredPolicyReport {
    pub(super) status: StoredPolicyStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl StoredPolicyReport {
    fn current() -> Self {
        Self {
            status: StoredPolicyStatus::Current,
            error: None,
        }
    }

    pub(super) fn unreadable(error: String) -> Self {
        Self {
            status: StoredPolicyStatus::Unreadable,
            error: Some(error),
        }
    }

    fn deferred(error: String) -> Self {
        Self {
            status: StoredPolicyStatus::Deferred,
            error: Some(error),
        }
    }
}

/// Each permission group as (name, entry count, devices using it). The
/// BTreeMap iteration orders the inventory by group name.
pub(super) fn expose_profile_summaries(profile: &Profile) -> Vec<GroupSummary> {
    profile
        .expose_profiles
        .iter()
        .map(|(name, expose)| {
            let peers_using = profile
                .peers
                .iter()
                .filter(|peer| peer.expose_profile.as_deref() == Some(name.as_str()))
                .count();
            (name.clone(), expose.len(), peers_using)
        })
        .collect()
}

impl RendezvousRuntime {
    pub fn spawn_device_configuration_changes(
        self: &Arc<Self>,
        boot_revision: u64,
    ) -> tokio::task::JoinHandle<()> {
        self.watch_device_configuration(boot_revision, LOCAL_BACKSTOP)
    }

    pub(super) fn watch_device_configuration(
        self: &Arc<Self>,
        boot_revision: u64,
        poll: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        let shared = Arc::clone(&self.shared);
        let mut signal = shared
            .store
            .management_signals
            .device_configuration_changes();
        {
            let mut health = crate::lock_poison::lock(&shared.health.stored_policy);
            health.expose_profiles = Some(expose_profile_summaries(&shared.profile));
            health.report = Some(StoredPolicyReport::current());
        }
        tokio::spawn(async move {
            let probe = shared.store.external_revision(poll);
            let mut external = probe.changes();
            let mut revision = boot_revision;
            // What held up a change, such as another device's running call, ends
            // without a write to the store. So a change that isn't applied yet
            // is tried again by time, or it could wait for ever on a quiet
            // computer, and at once when a device that left has ended. While no
            // change is left over, the watcher sleeps until the next signal.
            let mut retry_at: Option<tokio::time::Instant> = None;
            // A device of the policy has no runtime, so the next pass has to look
            // at all of it, also if it is still the one of the last pass.
            let mut unconditional = false;
            loop {
                let due = retry_at.unwrap_or_else(tokio::time::Instant::now);
                tokio::select! {
                    biased;
                    () = shared.shutdown.cancelled() => return,
                    changed = signal.changed() => if changed.is_err() { return; },
                    changed = external.changed() => if changed.is_err() { return; },
                    () = tokio::time::sleep_until(due), if retry_at.is_some() => {},
                    () = runtime.withdrawn_peer_ended.notified(), if retry_at.is_some() => {},
                    () = runtime.missing_peer.notified() => unconditional = true,
                }
                let worker = Arc::clone(&runtime);
                let last = (!unconditional).then_some(revision);
                let result = run_blocking("paired device configuration", move || {
                    worker.reload_device_configuration(last)
                })
                .await;
                retry_at = match &result {
                    Ok(Ok(_)) => {
                        unconditional = false;
                        None
                    }
                    Ok(Err(_)) | Err(_) => Some(tokio::time::Instant::now() + poll),
                };
                let mut health = crate::lock_poison::lock(&shared.health.stored_policy);
                #[cfg(test)]
                {
                    health.reloads += 1;
                }
                match result {
                    Ok(Ok(Some((next_revision, expose)))) => {
                        revision = next_revision;
                        health.expose_profiles = Some(expose);
                        health.report = Some(StoredPolicyReport::current());
                    }
                    Ok(Ok(None)) => {
                        health.report = Some(StoredPolicyReport::current());
                    }
                    Ok(Err(report)) => health.report = Some(report),
                    Err(error) => {
                        health.report = Some(StoredPolicyReport::deferred(error.to_string()))
                    }
                }
            }
        })
    }

    /// External writers use their own SQLite connection. The backstop checks
    /// just the revision, so idle ticks never decode policy or change which
    /// device requests are admitted. Without a `last` revision to compare with,
    /// the policy is applied in any case.
    pub(super) fn reload_device_configuration(
        &self,
        last: impl Into<Option<u64>>,
    ) -> Result<Option<(u64, Vec<GroupSummary>)>, StoredPolicyReport> {
        let last: Option<u64> = last.into();
        let unreadable = |error: StoreError| StoredPolicyReport::unreadable(error.to_string());
        // Before the policy is read, so that no later change is missed.
        let policy_changes = self
            .shared
            .store
            .management_signals
            .device_configuration_changes();
        let revision = self
            .shared
            .store
            .device_configuration_revision()
            .map_err(unreadable)?;
        if last == Some(revision) {
            return Ok(None);
        }
        if let Err(error) = self.shared.store.refresh_unpaired_devices(unix_now_ms()) {
            tracing::debug!(target: "runtime", %error, "could not refresh the unpaired device list with the device configuration");
        }
        let policy = self
            .shared
            .store
            .device_configuration()
            .map_err(unreadable)?;
        // What a device may use depends on its class. If that can't be read, its new
        // permissions can't be judged. So it gets nothing that it doesn't have already
        // until a later pass can read the class. What was taken away counts now, and
        // the other devices don't wait.
        let unread = std::cell::RefCell::new(HashSet::new());
        let mut profile = policy
            .policy(self.shared.keypair.public(), |key| {
                match self.shared.store.roster_entry(key) {
                    Ok(entry) => entry
                        .and_then(|entry| entry.device_class)
                        .map(DeviceClass::exposure_class)
                        .unwrap_or_default(),
                    Err(error) => {
                        tracing::warn!(target: "runtime", peer_id = %key.fingerprint(), %error,
                            "could not read the class of a device; it gets no new permissions for now");
                        unread.borrow_mut().insert(key);
                        // The class that may use everything, so that the check
                        // doesn't refuse the settings of all devices for this one.
                        fed_core::profile::PeerExposureClass::Computer
                    }
                }
            })
            .map_err(StoredPolicyReport::unreadable)?;
        let unread = unread.into_inner();
        for peer in &mut profile.peers {
            if unread.contains(&peer.public_key) {
                self.grant_nothing_new(peer);
            }
        }
        let applied = self.apply_policy(&profile, &policy_changes);
        let mut waiting = applied.err().map_or_else(Vec::new, |(blocked, _)| blocked);
        waiting.extend(unread.iter().map(PublicKey::fingerprint));
        if !waiting.is_empty() {
            return Err(StoredPolicyReport::deferred(format!(
                "device sharing changes not yet applied: {}",
                waiting.join(", ")
            )));
        }
        Ok(Some((policy.revision, expose_profile_summaries(&profile))))
    }

    /// Leave `peer`, a device of a new policy, only the permissions that it also has
    /// now, and the group that they come from.
    fn grant_nothing_new(&self, peer: &mut Peer) {
        let (expose, share_operations, group) = self
            .configured_peer(peer.public_key)
            .map(|now| (now.expose, now.share_operations, now.expose_profile))
            .unwrap_or_default();
        peer.expose.retain(|entry| expose.contains(entry));
        peer.share_operations
            .retain(|entry| share_operations.contains(entry));
        peer.expose_profile = group;
    }
}

/// A pass over a policy that a test made up, which nothing changes meanwhile.
#[cfg(test)]
impl RendezvousRuntime {
    pub(super) fn apply(&self, profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        let signals = &self.shared.store.management_signals;
        self.apply_policy(profile, &signals.device_configuration_changes())
    }

    pub(super) async fn reconcile_profile_peers(
        &self,
        profile: &Profile,
    ) -> Result<(), (Vec<String>, bool)> {
        let signals = &self.shared.store.management_signals;
        self.reconcile_policy_peers(profile, &signals.device_configuration_changes())
            .await
    }
}
