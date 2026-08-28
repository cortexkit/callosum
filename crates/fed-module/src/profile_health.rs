use std::{
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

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
}

pub(crate) struct ProfileHealthGauge {
    path: PathBuf,
    boot_digest: [u8; 32],
    cached: Mutex<CachedProfileHealth>,
}

impl ProfileHealthGauge {
    pub(crate) fn new(path: PathBuf, boot_bytes: &[u8]) -> Self {
        Self {
            path,
            boot_digest: *blake3::hash(boot_bytes).as_bytes(),
            cached: Mutex::new(CachedProfileHealth {
                checked_at: None,
                report: ProfileHealthReport::current(),
            }),
        }
    }

    pub(crate) fn check(&self) -> ProfileHealthReport {
        self.check_at(Instant::now())
    }

    fn check_at(&self, now: Instant) -> ProfileHealthReport {
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cached.checked_at.is_some_and(|checked_at| {
            now.saturating_duration_since(checked_at) < PROFILE_DIGEST_CHECK_INTERVAL
        }) {
            return cached.report.clone();
        }

        let report = match std::fs::read(&self.path) {
            Ok(bytes) if *blake3::hash(&bytes).as_bytes() == self.boot_digest => {
                ProfileHealthReport::current()
            }
            Ok(_) => ProfileHealthReport::drifted(
                std::fs::metadata(&self.path)
                    .ok()
                    .and_then(|metadata| metadata.modified().ok())
                    .and_then(unix_time_ms),
            ),
            Err(error) => ProfileHealthReport::unreadable(format!(
                "could not read profile '{}': {error}",
                self.path.display()
            )),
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

    #[test]
    fn unmodified_profile_reports_current() {
        let bytes = br#"{"peers":[]}"#;
        let (path, now) = temp_profile("current", bytes);
        let gauge = ProfileHealthGauge::new(path.clone(), bytes);

        let report = gauge.check_at(now);
        assert_eq!(report.status, ProfileHealthStatus::Current);
        assert!(!report.restart_required);
        assert!(report.last_changed_unix_ms.is_none());
        assert!(report.error.is_none());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn content_change_reports_drifted_and_names_when_file_changed() {
        let original = br#"{"peers":[]}"#;
        let changed = br#"{"peers":[{"name":"new"}]}"#;
        let (path, now) = temp_profile("drifted", original);
        let gauge = ProfileHealthGauge::new(path.clone(), original);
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
        let bytes = br#"{"peers":[]}"#;
        let (path, now) = temp_profile("identical-rewrite", bytes);
        let gauge = ProfileHealthGauge::new(path.clone(), bytes);
        assert_eq!(gauge.check_at(now).status, ProfileHealthStatus::Current);
        std::fs::write(&path, bytes).unwrap();

        let report = gauge.check_at(now + PROFILE_DIGEST_CHECK_INTERVAL);
        assert_eq!(report.status, ProfileHealthStatus::Current);
        assert!(!report.restart_required);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn edit_then_revert_reports_current() {
        let original = br#"{"peers":[]}"#;
        let changed = br#"{"peers":[1]}"#;
        let (path, now) = temp_profile("edit-revert", original);
        let gauge = ProfileHealthGauge::new(path.clone(), original);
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
        let bytes = br#"{"peers":[]}"#;
        let (path, now) = temp_profile("unreadable", bytes);
        let gauge = ProfileHealthGauge::new(path.clone(), bytes);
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
        let original = br#"{"peers":[]}"#;
        let changed = br#"{"peers":[1]}"#;
        let (path, now) = temp_profile("cache", original);
        let gauge = ProfileHealthGauge::new(path.clone(), original);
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
