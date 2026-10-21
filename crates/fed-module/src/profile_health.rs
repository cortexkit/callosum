use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use fed_core::{identity::PublicKey, profile::Profile};

use crate::runtime::ExposureApplier;
const PROFILE_DIGEST_CHECK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProfileHealthStatus {
    Current,
    Drifted,
    Unreadable,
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
}

struct CachedProfileHealth {
    checked_at: Option<Instant>,
    report: ProfileHealthReport,
    baseline_bytes: Vec<u8>,
    baseline: Profile,
    fatal: bool,
    applier: Option<Arc<dyn ExposureApplier>>,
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
    cached: Mutex<CachedProfileHealth>,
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
    let mut left = baseline.clone();
    let mut right = candidate.clone();
    left.peers.retain(|peer| {
        candidate
            .peers
            .iter()
            .any(|p| p.public_key == peer.public_key)
    });
    right.peers.retain(|peer| {
        baseline
            .peers
            .iter()
            .any(|p| p.public_key == peer.public_key)
    });
    for profile in [&mut left, &mut right] {
        profile.expose_profiles.clear();
        for peer in &mut profile.peers {
            peer.expose.clear();
            peer.expose_profile = None;
        }
        profile
            .peers
            .sort_by_key(|peer| peer.public_key.fingerprint());
    }
    format!("{left:?}") == format!("{right:?}")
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
        let state = Arc::new(ProfileHealthState::new(path, boot_bytes, own_public_key));
        let stop = Arc::new((Mutex::new(ReconcileControl::default()), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let worker_stop = Arc::clone(&stop);
        // Reconcile independently of supervisor polling. The owned thread keeps
        // filesystem reads and exposure transactions off the async health path.
        let worker = std::thread::Builder::new()
            .name("profile-reconcile".into())
            .spawn(move || {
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
                        worker_state
                            .cached
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .checked_at = None;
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
            gauge.state.cached.lock().unwrap().checked_at = None;
        }
        gauge
    }

    pub(crate) fn install_applier(&self, applier: Arc<dyn ExposureApplier>) {
        self.state.install_applier(applier);
    }

    /// Project profiles from the last profile accepted by the live applier.
    pub(crate) fn expose_profiles(&self) -> Vec<(String, usize, usize)> {
        let cached = self.state.cached.lock().unwrap_or_else(|p| p.into_inner());
        expose_profile_summaries(&cached.baseline)
    }

    pub(crate) fn check(&self) -> ProfileHealthReport {
        self.state
            .cached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .report
            .clone()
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
        wake.notify_one();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl ProfileHealthState {
    pub(crate) fn new(path: PathBuf, boot_bytes: &[u8], own_public_key: PublicKey) -> Self {
        let baseline = Profile::parse(
            std::str::from_utf8(boot_bytes).expect("validated boot profile is UTF-8"),
            own_public_key,
        )
        .expect("boot profile was validated at startup");
        log_unused(&baseline);
        Self {
            path,
            own_public_key,
            cached: Mutex::new(CachedProfileHealth {
                checked_at: None,
                report: ProfileHealthReport::current(),
                baseline_bytes: boot_bytes.to_vec(),
                baseline,
                fatal: false,
                applier: None,
            }),
        }
    }

    pub(crate) fn install_applier(&self, applier: Arc<dyn ExposureApplier>) {
        self.cached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .applier = Some(applier);
    }

    fn check_at(&self, now: Instant) -> ProfileHealthReport {
        let mut cached = self.cached.lock().unwrap_or_else(|p| p.into_inner());
        if cached.checked_at.is_some_and(|checked_at| {
            now.saturating_duration_since(checked_at) < PROFILE_DIGEST_CHECK_INTERVAL
        }) {
            return cached.report.clone();
        }
        let mut report = match std::fs::read(&self.path) {
            Err(error) => ProfileHealthReport::unreadable(format!(
                "could not read profile '{}': {error}",
                self.path.display()
            )),
            Ok(bytes) if bytes == cached.baseline_bytes && !cached.fatal => {
                ProfileHealthReport::current()
            }
            Ok(bytes) => match std::str::from_utf8(&bytes)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    Profile::parse(text, self.own_public_key).map_err(|e| e.to_string())
                }) {
                Err(error) => ProfileHealthReport::unreadable(format!(
                    "could not parse profile '{}': {error}",
                    self.path.display()
                )),
                Ok(profile) if !same_non_exposure(&cached.baseline, &profile) => {
                    ProfileHealthReport::drifted(
                        std::fs::metadata(&self.path)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(unix_time_ms),
                    )
                }
                Ok(profile) => {
                    log_unused(&profile);
                    if cached.fatal {
                        ProfileHealthReport::unreadable(
                            "exposure apply deferred: authority generation exhausted".into(),
                        )
                    } else if let Some(applier) = &cached.applier {
                        match applier.apply(&profile) {
                            Ok(()) => {
                                cached.baseline_bytes = bytes;
                                cached.baseline = profile;
                                ProfileHealthReport::current()
                            }
                            Err((blocked, fatal)) => {
                                cached.fatal |= fatal;
                                ProfileHealthReport::unreadable(format!(
                                    "exposure apply deferred: {}",
                                    blocked.join(", ")
                                ))
                            }
                        }
                    } else {
                        ProfileHealthReport::unreadable(
                            "exposure apply deferred: applier not installed".into(),
                        )
                    }
                }
            },
        };
        report.restart_required |= cached.fatal;
        cached.checked_at = Some(now);
        cached.report = report.clone();
        report
    }
}
fn unix_time_ms(time: SystemTime) -> Option<u64> {
    u64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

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
        let gauge = ProfileHealthGauge::new(path.clone(), boot, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), boot, PublicKey([0; 32]));
        let applier = Arc::new(TestApplier(Mutex::new(false)));
        gauge.install_applier(Arc::clone(&applier) as Arc<dyn ExposureApplier>);
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, refused).unwrap();
        let parse_error = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(parse_error.status, ProfileHealthStatus::Unreadable);
        assert!(parse_error.error.unwrap().contains("claustrum"));
        std::fs::write(&path, edited).unwrap();
        let deferred = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
        assert_eq!(deferred.status, ProfileHealthStatus::Unreadable);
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
        let gauge = ProfileHealthGauge::new(path.clone(), boot, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), boot, PublicKey([0; 32]));
        gauge.install_applier(Arc::new(FatalApplier));
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, edited).unwrap();
        let fatal = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(fatal.status, ProfileHealthStatus::Unreadable);
        assert!(fatal.error.unwrap().contains("exhausted-peer"));
        std::fs::write(&path, boot).unwrap();
        let restored = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL * 2);
        assert_eq!(restored.status, ProfileHealthStatus::Unreadable);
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
        let gauge = ProfileHealthGauge::new(path.clone(), bytes, PublicKey([0; 32]));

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
        let gauge = ProfileHealthGauge::new(path.clone(), boot, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), original, PublicKey([0; 32]));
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
        let parse = |raw: &str| Profile::parse(raw, PublicKey([0; 32])).unwrap();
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
    fn content_change_reports_drifted_and_names_when_file_changed() {
        let original = br#"{"device_key_path":"key","peers":[]}"#;
        let changed = br#"{"device_key_path":"key","listen_addr":"127.0.0.1:3000","peers":[]}"#;
        let (path, now) = temp_profile("drifted", original);
        let gauge = ProfileHealthGauge::new(path.clone(), original, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), bytes, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), original, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), bytes, PublicKey([0; 32]));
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
        let gauge = ProfileHealthGauge::new(path.clone(), original, PublicKey([0; 32]));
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
