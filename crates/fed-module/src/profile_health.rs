use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use fed_core::{identity::PublicKey, profile::Profile};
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

pub(crate) trait ExposureApplier: Send + Sync {
    /// A failed transaction must leave every peer's static set unchanged.
    fn apply(&self, profile: &Profile) -> Result<(), (Vec<String>, bool)>;
}

struct CachedProfileHealth {
    checked_at: Option<Instant>,
    report: ProfileHealthReport,
    baseline_bytes: Vec<u8>,
    baseline: Profile,
    logged_unused: HashSet<String>,
    fatal: bool,
    applier: Option<Arc<dyn ExposureApplier>>,
}

pub(crate) struct ProfileHealthGauge {
    path: PathBuf,
    own_public_key: PublicKey,
    cached: Mutex<CachedProfileHealth>,
}

fn log_unused(profile: &Profile, logged: &mut HashSet<String>) {
    for name in profile.expose_profiles.keys() {
        if !profile
            .peers
            .iter()
            .any(|peer| peer.expose_profile.as_deref() == Some(name))
            && logged.insert(name.clone())
        {
            tracing::info!(target: "runtime", profile = %name, "unused exposure profile");
        }
    }
}

// Compare every field except the named exposure definitions and the resolved
// peer sets. Sorting by identity makes peer order a formatting-only change.
fn same_non_exposure(baseline: &Profile, candidate: &Profile) -> bool {
    let mut left = baseline.clone();
    let mut right = candidate.clone();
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

impl ProfileHealthGauge {
    pub(crate) fn new(path: PathBuf, boot_bytes: &[u8], own_public_key: PublicKey) -> Self {
        let baseline = Profile::parse(
            std::str::from_utf8(boot_bytes).expect("validated boot profile is UTF-8"),
            own_public_key,
        )
        .expect("boot profile was validated at startup");
        let mut logged_unused = HashSet::new();
        log_unused(&baseline, &mut logged_unused);
        Self {
            path,
            own_public_key,
            cached: Mutex::new(CachedProfileHealth {
                checked_at: None,
                report: ProfileHealthReport::current(),
                baseline_bytes: boot_bytes.to_vec(),
                baseline,
                logged_unused,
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

    pub(crate) fn check(&self) -> ProfileHealthReport {
        self.check_at(Instant::now())
    }

    fn check_at(&self, now: Instant) -> ProfileHealthReport {
        let mut cached = self.cached.lock().unwrap_or_else(|p| p.into_inner());
        if cached.checked_at.is_some_and(|checked_at| {
            now.saturating_duration_since(checked_at) < PROFILE_DIGEST_CHECK_INTERVAL
        }) {
            return cached.report.clone();
        }
        let report = match std::fs::read(&self.path) {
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
                    log_unused(&profile, &mut cached.logged_unused);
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
