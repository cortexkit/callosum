use std::{
    collections::HashSet,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use fed_core::{
    identity::PublicKey,
    profile::{BindIdentityConfig, Peer, Profile, RendezvousConfig},
};

use crate::runtime::ExposureApplier;
const PROFILE_DIGEST_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The `profile.status` value in the health.check metrics payload. The ck
/// terminal app reads these strings, so a new value is a local API change
/// that `docs/push-wire.md` (local device inventory) must describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProfileHealthStatus {
    Current,
    Drifted,
    Unreadable,
    /// The file parsed and differs from the running profile only in parts
    /// that reload live (exposure, peers added or removed), but the live
    /// exposure applier has not accepted it yet. The running exposure is
    /// still the last accepted profile; `error` says why the edit waits.
    Deferred,
}

impl ProfileHealthStatus {
    /// True when the running daemon is not serving what the profile file says.
    /// Exhaustive on purpose: a new status must decide here whether it marks
    /// callosum degraded.
    pub(crate) fn degrades_health(self) -> bool {
        match self {
            Self::Current => false,
            Self::Drifted | Self::Unreadable | Self::Deferred => true,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct ProfileHealthReport {
    pub(crate) status: ProfileHealthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_changed_unix_ms: Option<u64>,
    pub(crate) restart_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

impl ProfileHealthReport {
    fn current() -> Self {
        Self {
            status: ProfileHealthStatus::Current,
            last_changed_unix_ms: None,
            restart_required: false,
            error: None,
        }
    }

    fn drifted(last_changed_unix_ms: Option<u64>) -> Self {
        Self {
            status: ProfileHealthStatus::Drifted,
            last_changed_unix_ms,
            restart_required: true,
            error: None,
        }
    }

    fn unreadable(error: String) -> Self {
        Self {
            status: ProfileHealthStatus::Unreadable,
            last_changed_unix_ms: None,
            restart_required: false,
            error: Some(error),
        }
    }

    fn deferred(error: String) -> Self {
        Self {
            status: ProfileHealthStatus::Deferred,
            last_changed_unix_ms: None,
            restart_required: false,
            error: Some(error),
        }
    }
}

/// What health reads see. Its lock is held only to copy values in or out,
/// never across a file read or an exposure apply, so a health read does not
/// wait for a peer to acknowledge a profile withdrawal.
struct PublishedProfileHealth {
    report: ProfileHealthReport,
    /// Expose profile summaries of `ReconcileState::baseline`.
    expose_profiles: Vec<(String, usize, usize)>,
}

/// State only reconciliation reads and writes. Its lock is held across the
/// file read, the parse and the exposure apply, so two reconciliations never
/// interleave, but health reads never take it.
struct ReconcileState {
    checked_at: Option<Instant>,
    baseline_bytes: Vec<u8>,
    /// The last profile the live applier accepted (or the boot profile).
    baseline: Profile,
    /// Latched when an apply reported that only a restart can recover.
    fatal: bool,
}

pub(crate) struct ProfileHealthGauge {
    state: Arc<ProfileHealthState>,
    stop: Arc<(Mutex<ReconcileControl>, Condvar)>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct ReconcileControl {
    stopped: bool,
    requested: u64,
    completed: u64,
}

struct ProfileHealthState {
    path: PathBuf,
    own_public_key: PublicKey,
    roster_class: Arc<dyn Fn(PublicKey) -> fed_core::profile::PeerExposureClass + Send + Sync>,
    reconcile: Mutex<ReconcileState>,
    published: Mutex<PublishedProfileHealth>,
    applier: Mutex<Option<Arc<dyn ExposureApplier>>>,
}

/// Runs when the reconciliation thread exits for any reason. If it exits by
/// unwinding, nothing would ever complete a pending `reconcile_now` request,
/// so mark the loop stopped and wake every waiter, and make health say that
/// profile edits are no longer being applied.
struct ReconcileWorkerExit {
    state: Arc<ProfileHealthState>,
    control: Arc<(Mutex<ReconcileControl>, Condvar)>,
}

impl Drop for ReconcileWorkerExit {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut report = ProfileHealthReport::deferred(
                "profile reconciliation stopped after a panic; profile edits are not applied"
                    .into(),
            );
            report.restart_required = true;
            self.state.lock_published().report = report;
        }
        let (control, wake) = &*self.control;
        control.lock().unwrap_or_else(|p| p.into_inner()).stopped = true;
        wake.notify_all();
    }
}
fn log_unused(profile: &Profile) {
    static LOGGED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let mut logged = LOGGED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    for name in profile.expose_profiles.keys() {
        if !profile
            .peers
            .iter()
            .any(|peer| peer.expose_profile.as_deref() == Some(name))
            && logged.insert(name.clone())
        {
            tracing::info!(target: "runtime", "unused exposure profile {name}");
        }
    }
}

// Peer additions and removals can be reconciled live. For identities present in
// both profiles, only exposure may change: sessions capture the other settings.
fn same_non_exposure(baseline: &Profile, candidate: &Profile) -> bool {
    NonExposure::of(baseline, candidate) == NonExposure::of(candidate, baseline)
}

fn same_except_exposure_and_peer_names(baseline: &Profile, candidate: &Profile) -> bool {
    let mut old = NonExposure::of(baseline, candidate);
    let mut new = NonExposure::of(candidate, baseline);
    // Callosum refreshes scope display names after already-admitted calls finish.
    // All session identity, transport and budget settings stay fixed.
    for peer in old.shared_peers.iter_mut().chain(&mut new.shared_peers) {
        peer.name = "";
    }
    old == new
}

/// Every profile setting a running session captures, compared field by field.
/// The constructors destructure each fed-core struct without `..`, so adding a
/// field there fails to compile here until someone decides whether the new
/// setting reloads live (leave it out) or needs a restart (add it).
#[derive(PartialEq)]
struct NonExposure<'a> {
    device_key_path: &'a Path,
    listen_addr: Option<&'a str>,
    mdns_advertise: bool,
    wan_port_mapping: bool,
    rendezvous: Option<RendezvousSettings<'a>>,
    audit_retention_ms: u64,
    audit_max_rows: u64,
    /// Only peers present in both profiles, ordered by key.
    shared_peers: Vec<PeerSettings<'a>>,
}

#[derive(PartialEq)]
struct RendezvousSettings<'a> {
    account: bool,
    control_url: &'a str,
    relay_base_url: &'a str,
    allow_insecure_relay: bool,
    allow_insecure_enrollment: bool,
    device_token_path: &'a Path,
}

#[derive(PartialEq)]
struct PeerSettings<'a> {
    public_key: PublicKey,
    name: &'a str,
    address: Option<&'a str>,
    session: &'a str,
    max_body_bytes: u64,
    max_in_flight: u64,
    max_subscriptions: u64,
    keepalive_interval_ms: u64,
    default_deadline_ms: u64,
    ledger_retention_grace_ms: u64,
    max_ledger_rows_per_peer: u64,
    max_ledger_bytes_per_peer: u64,
    ledger_dispatch_max_ms: u64,
    reconnect_grace_ms: u64,
}

impl<'a> NonExposure<'a> {
    /// `profile`'s settings, keeping only the peers `other` also names.
    fn of(profile: &'a Profile, other: &Profile) -> Self {
        let Profile {
            device_key_path,
            listen_addr,
            mdns_advertise,
            wan_port_mapping,
            rendezvous,
            audit_retention_ms,
            audit_max_rows,
            peers,
            expose_profiles: _,
            share_operations: _,
            remote_pairing: _,
        } = profile;
        let mut shared_peers = peers
            .iter()
            .filter(|peer| other.peers.iter().any(|p| p.public_key == peer.public_key))
            .map(PeerSettings::of)
            .collect::<Vec<_>>();
        shared_peers.sort_by_key(|peer| peer.public_key);
        Self {
            device_key_path,
            listen_addr: listen_addr.as_deref(),
            mdns_advertise: *mdns_advertise,
            wan_port_mapping: *wan_port_mapping,
            rendezvous: rendezvous.as_ref().map(RendezvousSettings::of),
            audit_retention_ms: *audit_retention_ms,
            audit_max_rows: *audit_max_rows,
            shared_peers,
        }
    }
}

impl<'a> RendezvousSettings<'a> {
    fn of(config: &'a RendezvousConfig) -> Self {
        let RendezvousConfig {
            account,
            control_url,
            relay_base_url,
            allow_insecure_relay,
            allow_insecure_enrollment,
            device_token_path,
        } = config;
        Self {
            account: *account,
            control_url,
            relay_base_url,
            allow_insecure_relay: *allow_insecure_relay,
            allow_insecure_enrollment: *allow_insecure_enrollment,
            device_token_path,
        }
    }
}

impl<'a> PeerSettings<'a> {
    fn of(peer: &'a Peer) -> Self {
        let Peer {
            name,
            public_key,
            address,
            expose_profile: _,
            expose: _,
            share_operations: _,
            bind_identity: BindIdentityConfig { session },
            max_body_bytes,
            max_in_flight,
            max_subscriptions,
            keepalive_interval_ms,
            default_deadline_ms,
            ledger_retention_grace_ms,
            max_ledger_rows_per_peer,
            max_ledger_bytes_per_peer,
            ledger_dispatch_max_ms,
            reconnect_grace_ms,
        } = peer;
        Self {
            public_key: *public_key,
            name,
            address: address.as_deref(),
            session,
            max_body_bytes: *max_body_bytes,
            max_in_flight: *max_in_flight,
            max_subscriptions: *max_subscriptions,
            keepalive_interval_ms: *keepalive_interval_ms,
            default_deadline_ms: *default_deadline_ms,
            ledger_retention_grace_ms: *ledger_retention_grace_ms,
            max_ledger_rows_per_peer: *max_ledger_rows_per_peer,
            max_ledger_bytes_per_peer: *max_ledger_bytes_per_peer,
            ledger_dispatch_max_ms: *ledger_dispatch_max_ms,
            reconnect_grace_ms: *reconnect_grace_ms,
        }
    }
}

/// Each expose profile as (name, operation count, peers using it), sorted by name.
pub(crate) fn expose_profile_summaries(profile: &Profile) -> Vec<(String, usize, usize)> {
    let mut summaries = profile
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
        .collect::<Vec<_>>();
    summaries.sort_by(|left, right| left.0.cmp(&right.0));
    summaries
}

impl ProfileHealthGauge {
    pub(crate) fn new(path: PathBuf, boot_bytes: &[u8], own_public_key: PublicKey) -> Self {
        Self::new_with_roster_classes(
            path,
            boot_bytes,
            own_public_key,
            Arc::new(|_| fed_core::profile::PeerExposureClass::Other),
        )
    }

    pub(crate) fn new_with_roster_classes(
        path: PathBuf,
        boot_bytes: &[u8],
        own_public_key: PublicKey,
        roster_class: Arc<dyn Fn(PublicKey) -> fed_core::profile::PeerExposureClass + Send + Sync>,
    ) -> Self {
        let state = Arc::new(ProfileHealthState::new(
            path,
            boot_bytes,
            own_public_key,
            roster_class,
        ));
        let stop = Arc::new((Mutex::new(ReconcileControl::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let worker_stop = Arc::clone(&stop);
        // Reconcile independently of supervisor polling. The owned thread keeps
        // filesystem reads and exposure transactions off the async health path.
        let worker = std::thread::Builder::new()
            .name("profile-reconcile".into())
            .spawn(move || {
                let _exit = ReconcileWorkerExit {
                    state: Arc::clone(&worker_state),
                    control: Arc::clone(&worker_stop),
                };
                let (stopped, wake) = &*worker_stop;
                loop {
                    let guard = stopped.lock().unwrap_or_else(|p| p.into_inner());
                    let (guard, _) = wake
                        .wait_timeout_while(guard, PROFILE_DIGEST_CHECK_INTERVAL, |control| {
                            !control.stopped && control.requested == control.completed
                        })
                        .unwrap_or_else(|p| p.into_inner());
                    if guard.stopped {
                        break;
                    }
                    let ticket = guard.requested;
                    let forced = ticket != guard.completed;
                    drop(guard);
                    if forced {
                        worker_state.lock_reconcile().checked_at = None;
                    }
                    worker_state.check_at(Instant::now());
                    let mut guard = stopped.lock().unwrap_or_else(|p| p.into_inner());
                    guard.completed = ticket;
                    wake.notify_all();
                }
            })
            .expect("start profile reconciliation thread");
        let gauge = Self {
            state,
            stop,
            worker: Some(worker),
        };
        gauge.reconcile_now();
        #[cfg(test)]
        {
            gauge.state.lock_reconcile().checked_at = None;
        }
        gauge
    }

    pub(crate) fn install_applier(&self, applier: Arc<dyn ExposureApplier>) {
        self.state.install_applier(applier);
    }

    /// Project profiles from the last profile accepted by the live applier.
    pub(crate) fn expose_profiles(&self) -> Vec<(String, usize, usize)> {
        self.state.lock_published().expose_profiles.clone()
    }

    pub(crate) fn check(&self) -> ProfileHealthReport {
        self.state.lock_published().report.clone()
    }

    pub(crate) fn request_reconcile(&self) {
        let (control, wake) = &*self.stop;
        control.lock().unwrap_or_else(|p| p.into_inner()).requested += 1;
        wake.notify_all();
    }

    // Startup and deterministic tests use the same owned worker as periodic
    // reconciliation, with an acknowledgement rather than a wall-clock wait.
    pub(crate) fn reconcile_now(&self) {
        let (control, wake) = &*self.stop;
        let mut guard = control.lock().unwrap_or_else(|p| p.into_inner());
        guard.requested += 1;
        let ticket = guard.requested;
        wake.notify_all();
        drop(
            wake.wait_while(guard, |control| {
                !control.stopped && control.completed < ticket
            })
            .unwrap_or_else(|p| p.into_inner()),
        );
    }

    #[cfg(test)]
    fn check_at(&self, now: Instant) -> ProfileHealthReport {
        self.state.check_at(now)
    }
}

impl Drop for ProfileHealthGauge {
    fn drop(&mut self) {
        let (stopped, wake) = &*self.stop;
        stopped.lock().unwrap_or_else(|p| p.into_inner()).stopped = true;
        // The worker and `reconcile_now` callers wait on the same condvar, so
        // waking only one of them could leave the worker asleep for a whole
        // check interval while this join waits.
        wake.notify_all();
        if let Some(worker) = self.worker.take() {
            // An apply can release the last runtime owner, which also drops
            // its health gauge on this worker. The stop flag ends that worker
            // after apply returns; joining the current thread can deadlock or panic.
            if worker.thread().id() != std::thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}

impl ProfileHealthState {
    pub(crate) fn new(
        path: PathBuf,
        boot_bytes: &[u8],
        own_public_key: PublicKey,
        roster_class: Arc<dyn Fn(PublicKey) -> fed_core::profile::PeerExposureClass + Send + Sync>,
    ) -> Self {
        let baseline = Profile::parse_with_roster_classes(
            std::str::from_utf8(boot_bytes).expect("validated boot profile is UTF-8"),
            own_public_key,
            |key| roster_class(key),
        )
        .expect("boot profile was validated at startup");
        log_unused(&baseline);
        Self {
            path,
            own_public_key,
            roster_class,
            published: Mutex::new(PublishedProfileHealth {
                report: ProfileHealthReport::current(),
                expose_profiles: expose_profile_summaries(&baseline),
            }),
            reconcile: Mutex::new(ReconcileState {
                checked_at: None,
                baseline_bytes: boot_bytes.to_vec(),
                baseline,
                fatal: false,
            }),
            applier: Mutex::new(None),
        }
    }

    pub(crate) fn install_applier(&self, applier: Arc<dyn ExposureApplier>) {
        *self.applier.lock().unwrap_or_else(|p| p.into_inner()) = Some(applier);
    }

    fn lock_published(&self) -> std::sync::MutexGuard<'_, PublishedProfileHealth> {
        self.published.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_reconcile(&self) -> std::sync::MutexGuard<'_, ReconcileState> {
        self.reconcile.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn check_at(&self, now: Instant) -> ProfileHealthReport {
        let mut state = self.lock_reconcile();
        if state.checked_at.is_some_and(|checked_at| {
            now.saturating_duration_since(checked_at) < PROFILE_DIGEST_CHECK_INTERVAL
        }) {
            return self.lock_published().report.clone();
        }
        let mut report = self.evaluate(&mut state);
        report.restart_required |= state.fatal;
        state.checked_at = Some(now);
        let expose_profiles = expose_profile_summaries(&state.baseline);
        let mut published = self.lock_published();
        published.report = report.clone();
        published.expose_profiles = expose_profiles;
        report
    }

    /// Reads, parses and (when only live-reloadable parts changed) applies the
    /// profile file. Runs under the reconcile lock only.
    fn evaluate(&self, state: &mut ReconcileState) -> ProfileHealthReport {
        let bytes = match std::fs::read(&self.path) {
            Err(error) => {
                return ProfileHealthReport::unreadable(format!(
                    "could not read profile '{}': {error}",
                    self.path.display()
                ))
            }
            Ok(bytes) => bytes,
        };
        if bytes == state.baseline_bytes && !state.fatal {
            return ProfileHealthReport::current();
        }
        let profile = match std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                Profile::parse_with_roster_classes(text, self.own_public_key, |key| {
                    (self.roster_class)(key)
                })
                .map_err(|e| e.to_string())
            }) {
            Err(error) => {
                return ProfileHealthReport::unreadable(format!(
                    "could not parse profile '{}': {error}",
                    self.path.display()
                ))
            }
            Ok(profile) => profile,
        };
        let applier = self
            .applier
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let live_names = applier
            .as_ref()
            .is_some_and(|applier| applier.supports_live_peer_names());
        if !same_non_exposure(&state.baseline, &profile)
            && !(live_names && same_except_exposure_and_peer_names(&state.baseline, &profile))
        {
            tracing::warn!(target: "runtime", profile = %self.path.display(), live_peer_names = live_names,
                "profile change requires restart; live profile was not applied");
            return ProfileHealthReport::drifted(
                std::fs::metadata(&self.path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(unix_time_ms),
            );
        }
        log_unused(&profile);
        if state.fatal {
            return ProfileHealthReport::deferred(
                "exposure apply deferred: authority generation exhausted".into(),
            );
        }
        let Some(applier) = applier else {
            return ProfileHealthReport::deferred(
                "exposure apply deferred: applier not installed".into(),
            );
        };
        // A panicking apply must not end reconciliation: the worker would
        // die and every later `reconcile_now` caller would wait forever. The
        // baseline is untouched until apply returns, so it stays consistent.
        match catch_unwind(AssertUnwindSafe(|| applier.apply(&profile))) {
            Ok(Ok(())) => {
                state.baseline_bytes = bytes;
                state.baseline = profile;
                ProfileHealthReport::current()
            }
            Ok(Err((blocked, fatal))) => {
                state.fatal |= fatal;
                ProfileHealthReport::deferred(format!(
                    "exposure apply deferred: {}",
                    blocked.join(", ")
                ))
            }
            Err(panic) => ProfileHealthReport::deferred(format!(
                "exposure apply deferred: apply panicked: {}",
                panic_message(panic.as_ref())
            )),
        }
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

fn unix_time_ms(time: SystemTime) -> Option<u64> {
    u64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

#[cfg(test)]
#[path = "profile_health_lock_tests.rs"]
mod lock_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_profile(tag: &str, bytes: &[u8]) -> (PathBuf, Instant) {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fed-profile-health-{tag}-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).unwrap();
        (path, Instant::now())
    }

    struct TestApplier(Mutex<bool>);
    impl ExposureApplier for TestApplier {
        fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
            if *self.0.lock().unwrap() {
                Ok(())
            } else {
                Err((vec!["peer-b".into()], false))
            }
        }
    }

    #[test]
    fn unused_exposure_names_log_once_including_names_first_seen_on_reload() {
        // Read the binary's shared global log sink. A thread-scoped subscriber
        // here once captured nothing at all, when parallel tests installed or
        // registered against the global dispatcher at the same moment. The
        // profile names are unique to this test, so other tests' lines can't
        // match.
        let mark = crate::rdv_control::install_test_logger();
        let boot = br#"{"device_key_path":"key","expose_profiles":{"unique_boot_unused_profile":{"expose":[]}},"peers":[]}"#;
        let edited = br#"{"device_key_path":"key","expose_profiles":{"unique_boot_unused_profile":{"expose":[]},"unique_reload_unused_profile":{"expose":[]}},"peers":[]}"#;
        let (path, now) = temp_profile("unused-logs", boot);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        let applier = Arc::new(TestApplier(Mutex::new(true)));
        gauge.install_applier(applier);
        gauge.check_at(now);
        std::fs::write(&path, edited).unwrap();
        gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        std::fs::write(&path, boot).unwrap();
        gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
        std::fs::write(&path, edited).unwrap();
        gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 3);
        let logs: Vec<String> = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .map(|record| record.message)
            .collect();
        let count = |name: &str| {
            logs.iter()
                .filter(|m| *m == &format!("unused exposure profile {name}"))
                .count()
        };
        assert_eq!(count("unique_boot_unused_profile"), 1, "{logs:?}");
        assert_eq!(count("unique_reload_unused_profile"), 1, "{logs:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn exposure_edit_defers_until_every_peer_can_apply_and_parse_refusal_recovers() {
        let boot =
            br#"{"device_key_path":"key","expose_profiles":{"shared":{"expose":[]}},"peers":[]}"#;
        let edited = br#"{"device_key_path":"key","expose_profiles":{"shared":{"expose":[{"module":"stub","tool":"read"}]}},"peers":[]}"#;
        let refused = br#"{"device_key_path":"key","expose_profiles":{"shared":{"expose":[{"module":"claustrum","tool":"read"}]}},"peers":[]}"#;
        let (path, now) = temp_profile("exposure-deferral", boot);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        let applier = Arc::new(TestApplier(Mutex::new(false)));
        gauge.install_applier(Arc::clone(&applier) as Arc<dyn ExposureApplier>);
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, refused).unwrap();
        let parse_error = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(parse_error.status, ProfileHealthStatus::Unreadable);
        assert!(parse_error.error.unwrap().contains("claustrum"));
        std::fs::write(&path, edited).unwrap();
        let deferred = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
        assert_eq!(deferred.status, ProfileHealthStatus::Deferred);
        assert!(!deferred.restart_required);
        assert!(deferred
            .error
            .unwrap()
            .contains("exposure apply deferred: peer-b"));
        *applier.0.lock().unwrap() = true;
        assert_eq!(
            gauge
                .check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 3)
                .status,
            ProfileHealthStatus::Current
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn consumed_profile_reload_uses_current_roster_class() {
        let boot = serde_json::json!({
            "device_key_path":"key", "expose_profiles":{"computer":{"expose":[]}},
            "peers":[{"name":"member","public_key_hex":"11".repeat(32),"expose_profile":"computer","bind_identity":{"project_root":".","session":"s"}}]
        });
        let boot = serde_json::to_vec(&boot).unwrap();
        let (path, now) = temp_profile("consumed-class-reload", &boot);
        let computer = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let resolver = Arc::clone(&computer);
        let gauge = ProfileHealthGauge::new_with_roster_classes(
            path.clone(),
            &boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
            Arc::new(move |_| {
                if resolver.load(std::sync::atomic::Ordering::SeqCst) {
                    fed_core::profile::PeerExposureClass::Computer
                } else {
                    fed_core::profile::PeerExposureClass::App
                }
            }),
        );
        gauge.install_applier(Arc::new(TestApplier(Mutex::new(true))));
        let mut edited: serde_json::Value = serde_json::from_slice(&boot).unwrap();
        edited["expose_profiles"]["computer"]["expose"] =
            serde_json::json!([{"module":"claustrum","operation":"credential.public_key"}]);
        std::fs::write(&path, edited.to_string()).unwrap();
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        computer.store(false, std::sync::atomic::Ordering::SeqCst);
        edited["expose_profiles"]["computer"]["expose"][0]["operation"] =
            serde_json::json!("credential.status");
        std::fs::write(&path, edited.to_string()).unwrap();
        let rejected = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(rejected.status, ProfileHealthStatus::Unreadable);
        let message = rejected.error.unwrap();
        assert!(
            message.contains("member")
                && message.contains("computer")
                && message.contains("claustrum"),
            "{message}"
        );
        computer.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            gauge
                .check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2)
                .status,
            ProfileHealthStatus::Current
        );
        std::fs::remove_file(path).unwrap();
    }

    struct FatalApplier;
    impl ExposureApplier for FatalApplier {
        fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
            Err((vec!["exhausted-peer".into()], true))
        }
    }

    #[test]
    fn fatal_exposure_apply_reports_restart_required() {
        let boot = br#"{"device_key_path":"key","peers":[]}"#;
        let edited =
            br#"{"device_key_path":"key","expose_profiles":{"new":{"expose":[]}},"peers":[]}"#;
        let (path, now) = temp_profile("fatal-restart", boot);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        gauge.install_applier(Arc::new(FatalApplier));
        std::fs::write(&path, edited).unwrap();
        assert!(
            gauge.check_at(now).restart_required,
            "fatal apply requires restart"
        );
        assert!(
            gauge
                .check_at(now + Duration::from_secs(1))
                .restart_required
        );
        std::fs::write(&path, boot).unwrap();
        assert!(
            gauge
                .check_at(now + PROFILE_DIGEST_CHECK_INTERVAL)
                .restart_required,
            "restoring baseline cannot repair a latched fatal apply"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn exhausted_generation_stays_fatal_after_exact_baseline_restore() {
        let boot = br#"{"device_key_path":"key","peers":[]}"#;
        let edited =
            br#"{"device_key_path":"key","expose_profiles":{"new":{"expose":[]}},"peers":[]}"#;
        let (path, now) = temp_profile("fatal-restore", boot);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        gauge.install_applier(Arc::new(FatalApplier));
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, edited).unwrap();
        let fatal = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(fatal.status, ProfileHealthStatus::Deferred);
        assert!(fatal.restart_required);
        assert!(fatal.error.unwrap().contains("exhausted-peer"));
        std::fs::write(&path, boot).unwrap();
        let restored = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
        assert_eq!(restored.status, ProfileHealthStatus::Deferred);
        assert!(restored.restart_required);
        assert!(restored
            .error
            .unwrap()
            .contains("authority generation exhausted"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unmodified_profile_reports_current() {
        let bytes = br#"{"device_key_path":"key","peers":[]}"#;
        let (path, now) = temp_profile("current", bytes);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            bytes,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );

        let report = gauge.check_at(now);
        assert_eq!(report.status, ProfileHealthStatus::Current);
        assert!(!report.restart_required);
        assert!(report.last_changed_unix_ms.is_none());
        assert!(report.error.is_none());

        std::fs::remove_file(path).unwrap();
    }

    struct CountingApplier(AtomicU64);
    impl ExposureApplier for CountingApplier {
        fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn exposure_reload_progresses_without_health_reads() {
        let boot = br#"{"device_key_path":"key","peers":[]}"#;
        let edited =
            br#"{"device_key_path":"key","expose_profiles":{"new":{"expose":[]}},"peers":[]}"#;
        let (path, _) = temp_profile("autonomous-reload", boot);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            boot,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        let applier = Arc::new(CountingApplier(AtomicU64::new(0)));
        gauge.install_applier(Arc::clone(&applier) as Arc<dyn ExposureApplier>);
        std::fs::write(&path, edited).unwrap();
        gauge.reconcile_now();
        assert_eq!(
            applier.0.load(Ordering::SeqCst),
            1,
            "exposure reload must progress without health reads"
        );
        drop(gauge);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn non_exposure_edit_requires_restart_and_never_reaches_applier() {
        let original = br#"{"device_key_path":"key","peers":[]}"#;
        let changed = br#"{"device_key_path":"key","mdns_advertise":false,"peers":[]}"#;
        let (path, now) = temp_profile("knob-drift", original);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            original,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        let applier = Arc::new(CountingApplier(AtomicU64::new(0)));
        gauge.install_applier(Arc::clone(&applier) as Arc<dyn ExposureApplier>);
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, changed).unwrap();
        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Drifted);
        assert!(report.restart_required);
        assert_eq!(applier.0.load(Ordering::SeqCst), 0);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn peer_topology_is_live_but_existing_peer_identity_edits_require_restart() {
        let empty = r#"{"device_key_path":"key","peers":[]}"#;
        let configured = format!(
            r#"{{"device_key_path":"key","peers":[{{"name":"phone","public_key_hex":"{}","bind_identity":{{"project_root":".","session":"paired"}}}}]}}"#,
            "22".repeat(32)
        );
        let parse = |raw: &str| {
            Profile::parse(raw, PublicKey::try_from_bytes([0x5a; 32]).unwrap()).unwrap()
        };
        assert!(same_non_exposure(&parse(empty), &parse(&configured)));
        assert!(same_non_exposure(&parse(&configured), &parse(empty)));
        assert!(!same_non_exposure(
            &parse(&configured),
            &parse(&configured.replace("phone", "renamed"))
        ));
        assert!(!same_non_exposure(
            &parse(&configured),
            &parse(&configured.replace("paired", "different"))
        ));
    }

    #[test]
    fn federated_peer_name_reload_reaches_applier_but_session_identity_never_does() {
        struct NameApplier {
            names: Mutex<Vec<String>>,
            enabled: bool,
        }
        impl ExposureApplier for NameApplier {
            fn supports_live_peer_names(&self) -> bool {
                self.enabled
            }

            fn apply(&self, profile: &Profile) -> Result<(), (Vec<String>, bool)> {
                self.names
                    .lock()
                    .unwrap()
                    .push(profile.peers[0].name.clone());
                Ok(())
            }
        }
        let boot = format!(
            r#"{{"device_key_path":"key","peers":[{{"name":"phone","public_key_hex":"{}","bind_identity":{{"project_root":".","session":"paired"}}}}]}}"#,
            "22".repeat(32)
        );
        for enabled in [false, true] {
            let (path, now) = temp_profile("peer-name-reload", boot.as_bytes());
            let gauge = ProfileHealthGauge::new(
                path.clone(),
                boot.as_bytes(),
                PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
            );
            let applier = Arc::new(NameApplier {
                names: Mutex::new(vec![]),
                enabled,
            });
            gauge.install_applier(Arc::clone(&applier) as Arc<dyn ExposureApplier>);
            std::fs::write(&path, boot.replace("phone", "renamed")).unwrap();
            let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
            if enabled {
                assert_eq!(
                    report.status,
                    ProfileHealthStatus::Current,
                    "federated name changes must reach scope reconciliation"
                );
                assert_eq!(*applier.names.lock().unwrap(), vec!["renamed"]);
            } else {
                assert_eq!(report.status, ProfileHealthStatus::Drifted);
                assert!(report.restart_required);
                assert!(
                    applier.names.lock().unwrap().is_empty(),
                    "legacy behavior must not reload names"
                );
            }
            let applied = applier.names.lock().unwrap().len();
            std::fs::write(
                &path,
                boot.replace("phone", "renamed")
                    .replace("paired", "different"),
            )
            .unwrap();
            let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
            assert_eq!(report.status, ProfileHealthStatus::Drifted);
            assert!(report.restart_required);
            assert_eq!(
                applier.names.lock().unwrap().len(),
                applied,
                "name reload must not allow session identity changes"
            );
            drop(gauge);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn content_change_reports_drifted_and_names_when_file_changed() {
        let original = br#"{"device_key_path":"key","peers":[]}"#;
        let changed = br#"{"device_key_path":"key","listen_addr":"127.0.0.1:3000","peers":[]}"#;
        let (path, now) = temp_profile("drifted", original);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            original,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, changed).unwrap();

        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Drifted);
        assert!(report.restart_required);
        assert!(report.last_changed_unix_ms.is_some());
        assert!(report.error.is_none());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn identical_rewrite_reports_current_not_drifted() {
        let bytes = br#"{"device_key_path":"key","peers":[]}"#;
        let (path, now) = temp_profile("identical-rewrite", bytes);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            bytes,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, bytes).unwrap();

        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Current);
        assert!(!report.restart_required);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn edit_then_revert_reports_current() {
        let original = br#"{"device_key_path":"key","peers":[]}"#;
        let changed = br#"{"device_key_path":"key","listen_addr":"127.0.0.1:3000","peers":[]}"#;
        let (path, now) = temp_profile("edit-revert", original);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            original,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, changed).unwrap();
        std::fs::write(&path, original).unwrap();

        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Current);
        assert!(!report.restart_required);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unreadable_profile_is_distinct_from_drifted() {
        let bytes = br#"{"device_key_path":"key","peers":[]}"#;
        let (path, now) = temp_profile("unreadable", bytes);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            bytes,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::remove_file(&path).unwrap();

        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Unreadable);
        assert_ne!(report.status, ProfileHealthStatus::Drifted);
        assert!(!report.restart_required);
        assert!(report.error.is_some());
    }

    #[test]
    fn cached_profile_status_is_reused_for_thirty_seconds() {
        let original = br#"{"device_key_path":"key","peers":[]}"#;
        let changed = br#"{"device_key_path":"key","listen_addr":"127.0.0.1:3000","peers":[]}"#;
        let (path, now) = temp_profile("cache", original);
        let gauge = ProfileHealthGauge::new(
            path.clone(),
            original,
            PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
        );
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, changed).unwrap();

        assert_eq!(
            gauge
                .check_at(now + PROFILE_DIGEST_CHECK_INTERVAL - Duration::from_millis(1))
                .status,
            ProfileHealthStatus::Current
        );
        assert_eq!(
            gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL).status,
            ProfileHealthStatus::Drifted
        );

        std::fs::remove_file(path).unwrap();
    }
}
