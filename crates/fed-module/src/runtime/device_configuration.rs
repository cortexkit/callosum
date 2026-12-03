use super::*;
use crate::{
    management_watch::LOCAL_BACKSTOP,
    profile_health::{expose_profile_summaries, ProfileHealthReport},
};

type GroupSummary = (String, usize, usize);

#[derive(Default)]
pub(super) struct StoredPolicyHealth {
    pub(super) expose_profiles: Option<Vec<GroupSummary>>,
    pub(super) report: Option<ProfileHealthReport>,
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
            health.report = Some(ProfileHealthReport::current());
        }
        tokio::spawn(async move {
            let mut backstop = tokio::time::interval_at(tokio::time::Instant::now() + poll, poll);
            backstop.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut revision = boot_revision;
            loop {
                tokio::select! {
                    biased;
                    () = shared.shutdown.cancelled() => return,
                    changed = signal.changed() => if changed.is_err() { return; },
                    _ = backstop.tick() => {},
                }
                let worker = Arc::clone(&runtime);
                let result = run_blocking("paired device configuration", move || {
                    worker.reload_device_configuration(revision)
                })
                .await;
                let mut health = crate::lock_poison::lock(&shared.health.stored_policy);
                match result {
                    Ok(Ok(Some((next_revision, expose)))) => {
                        revision = next_revision;
                        health.expose_profiles = Some(expose);
                        health.report = Some(ProfileHealthReport::current());
                    }
                    Ok(Ok(None)) => {
                        health.report = Some(ProfileHealthReport::current());
                    }
                    Ok(Err(report)) => health.report = Some(report),
                    Err(error) => {
                        health.report = Some(ProfileHealthReport::deferred(error.to_string()))
                    }
                }
            }
        })
    }

    /// External writers use their own SQLite connection. The backstop checks
    /// just the revision, so idle ticks never decode policy or change which
    /// device requests are admitted.
    fn reload_device_configuration(
        &self,
        last: u64,
    ) -> Result<Option<(u64, Vec<GroupSummary>)>, ProfileHealthReport> {
        let unreadable = |error: StoreError| ProfileHealthReport::unreadable(error.to_string());
        if self
            .shared
            .store
            .device_configuration_revision()
            .map_err(unreadable)?
            == last
        {
            return Ok(None);
        }
        let policy = self
            .shared
            .store
            .device_configuration()
            .map_err(unreadable)?;
        let profile = policy
            .policy(self.shared.keypair.public(), |key| {
                self.shared
                    .store
                    .roster_entry(key)
                    .ok()
                    .flatten()
                    .and_then(|entry| entry.device_class)
                    .map(DeviceClass::exposure_class)
                    .unwrap_or_default()
            })
            .map_err(ProfileHealthReport::unreadable)?;
        self.apply(&profile).map_err(|(blocked, _)| {
            ProfileHealthReport::deferred(format!(
                "device sharing changes not yet applied: {}",
                blocked.join(", ")
            ))
        })?;
        Ok(Some((policy.revision, expose_profile_summaries(&profile))))
    }
}
