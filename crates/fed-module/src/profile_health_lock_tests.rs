//! Tests for how profile reconciliation shares its locks with health reads,
//! how it survives a panicking exposure applier, the `deferred` status, and
//! the field-by-field settings comparison.

use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};

const BOOT: &[u8] = br#"{"device_key_path":"key","peers":[]}"#;
const EXPOSURE_EDIT: &[u8] =
    br#"{"device_key_path":"key","expose_profiles":{"new":{"expose":[]}},"peers":[]}"#;

/// Long enough that a correct implementation never hits it, short enough that
/// a regression fails the test instead of hanging the suite.
const WAIT: Duration = Duration::from_secs(10);

fn temp_profile(tag: &str, bytes: &[u8]) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "fed-profile-health-lock-{tag}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Blocks inside `apply` until the test releases it, the way a real apply
/// waits for a slow peer to acknowledge a profile withdrawal.
struct ParkedApplier {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl ExposureApplier for ParkedApplier {
    fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            entered.send(()).unwrap();
        }
        let _ = self.release.lock().unwrap().recv_timeout(WAIT * 3);
        Ok(())
    }
}

#[test]
fn health_reads_answer_while_an_exposure_apply_is_blocked() {
    let path = temp_profile("parked-apply", BOOT);
    let gauge = Arc::new(ProfileHealthGauge::new(
        path.clone(),
        BOOT,
        PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
    ));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    gauge.install_applier(Arc::new(ParkedApplier {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
    }));
    std::fs::write(&path, EXPOSURE_EDIT).unwrap();
    let worker = Arc::clone(&gauge);
    let reconcile = std::thread::spawn(move || worker.reconcile_now());
    entered_rx
        .recv_timeout(WAIT)
        .expect("the reconciliation thread reached the applier");

    let reader = Arc::clone(&gauge);
    let (read_tx, read_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = read_tx.send((reader.check(), reader.expose_profiles()));
    });
    let read = read_rx.recv_timeout(WAIT);
    // Release before asserting so a failure cannot leave the worker parked.
    release_tx.send(()).unwrap();
    reconcile.join().unwrap();

    let (report, expose_profiles) =
        read.expect("a health read waited for the exposure apply to finish");
    // The read sees the last published state: the boot profile.
    assert_eq!(report.status, ProfileHealthStatus::Current);
    assert!(expose_profiles.is_empty(), "{expose_profiles:?}");
    // Once the apply returns, the accepted edit is published.
    assert_eq!(gauge.check().status, ProfileHealthStatus::Current);
    assert_eq!(gauge.expose_profiles(), vec![("new".to_string(), 0, 0)]);
    drop(gauge);
    std::fs::remove_file(path).unwrap();
}

/// Panics on its first apply and succeeds afterwards.
struct PanicOnceApplier(AtomicBool);

impl ExposureApplier for PanicOnceApplier {
    fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        if !self.0.swap(true, Ordering::SeqCst) {
            panic!("exposure applier exploded");
        }
        Ok(())
    }
}

fn reconcile_within_wait(gauge: &Arc<ProfileHealthGauge>) -> bool {
    let worker = Arc::clone(gauge);
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::spawn(move || {
        worker.reconcile_now();
        let _ = done_tx.send(());
    });
    done_rx.recv_timeout(WAIT).is_ok()
}

#[test]
fn panicking_apply_neither_strands_reconcile_callers_nor_stops_reconciliation() {
    let path = temp_profile("panicking-apply", BOOT);
    let gauge = Arc::new(ProfileHealthGauge::new(
        path.clone(),
        BOOT,
        PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
    ));
    gauge.install_applier(Arc::new(PanicOnceApplier(AtomicBool::new(false))));
    std::fs::write(&path, EXPOSURE_EDIT).unwrap();

    assert!(
        reconcile_within_wait(&gauge),
        "reconcile_now never returned after the applier panicked"
    );
    let report = gauge.check();
    assert_eq!(report.status, ProfileHealthStatus::Deferred, "{report:?}");
    assert!(
        report
            .error
            .as_deref()
            .is_some_and(|error| error.contains("exposure applier exploded")),
        "{report:?}"
    );

    // The worker is still alive: the next reconciliation applies the edit.
    assert!(
        reconcile_within_wait(&gauge),
        "reconcile_now never returned after the applier recovered"
    );
    assert_eq!(gauge.check().status, ProfileHealthStatus::Current);
    assert_eq!(gauge.expose_profiles(), vec![("new".to_string(), 0, 0)]);
    std::fs::remove_file(path).unwrap();
}

struct RefusingApplier;

impl ExposureApplier for RefusingApplier {
    fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        Err((vec!["slow-peer".into()], false))
    }
}

#[test]
fn refused_exposure_apply_reports_deferred_not_unreadable() {
    let path = temp_profile("deferred", BOOT);
    let gauge = ProfileHealthGauge::new(
        path.clone(),
        BOOT,
        PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
    );
    gauge.install_applier(Arc::new(RefusingApplier));
    std::fs::write(&path, EXPOSURE_EDIT).unwrap();
    gauge.reconcile_now();

    let report = gauge.check();
    assert_eq!(report.status, ProfileHealthStatus::Deferred, "{report:?}");
    assert!(!report.restart_required);
    assert!(report.status.degrades_health());
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "deferred");
    assert_eq!(json["error"], "exposure apply deferred: slow-peer");
    // The running exposure is still the boot profile's.
    assert!(gauge.expose_profiles().is_empty());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn profile_status_wire_strings_are_stable() {
    // The ck terminal app matches on these strings.
    let wire = |status| serde_json::to_value(status).unwrap();
    assert_eq!(wire(ProfileHealthStatus::Current), "current");
    assert_eq!(wire(ProfileHealthStatus::Drifted), "drifted");
    assert_eq!(wire(ProfileHealthStatus::Unreadable), "unreadable");
    assert_eq!(wire(ProfileHealthStatus::Deferred), "deferred");
    assert!(!ProfileHealthStatus::Current.degrades_health());
    assert!(ProfileHealthStatus::Drifted.degrades_health());
    assert!(ProfileHealthStatus::Unreadable.degrades_health());
    assert!(ProfileHealthStatus::Deferred.degrades_health());
}

#[test]
fn every_captured_setting_change_requires_restart_and_exposure_does_not() {
    let peer_key = "22".repeat(32);
    let base = format!(
        r#"{{"device_key_path":"key","listen_addr":"0.0.0.0:7841","audit_retention_ms":3600000,"audit_max_rows":1000,"rendezvous":{{"account":true,"control_url":"wss://rdv.example/v1/ws","relay_base_url":"wss://relay.example","allow_insecure_relay":false,"device_token_path":"token"}},"expose_profiles":{{"mobile":{{"expose":[]}}}},"peers":[{{"name":"phone","public_key_hex":"{peer_key}","address":"10.0.0.2:7841","expose_profile":"mobile","bind_identity":{{"session":"paired"}},"max_body_bytes":5000,"max_in_flight":4,"max_subscriptions":4,"keepalive_interval_ms":10000,"default_deadline_ms":20000,"ledger_retention_grace_ms":30000,"max_ledger_rows_per_peer":50,"max_ledger_bytes_per_peer":60000,"ledger_dispatch_max_ms":40000,"reconnect_grace_ms":8000}}]}}"#
    );
    let parse = |raw: &str| {
        Profile::parse(raw, PublicKey::try_from_bytes([0x5a; 32]).unwrap())
            .unwrap_or_else(|e| panic!("{raw}: {e}"))
    };
    let baseline = parse(&base);
    assert!(same_non_exposure(&baseline, &parse(&base)));

    // Exposure changes reload live.
    let exposure_only = base.replace(
        r#""mobile":{"expose":[]}"#,
        r#""mobile":{"expose":[{"module":"stub","tool":"read"}]}"#,
    );
    assert_ne!(exposure_only, base);
    assert!(same_non_exposure(&baseline, &parse(&exposure_only)));

    for (from, to) in [
        (r#""device_key_path":"key""#, r#""device_key_path":"key2""#),
        (r#""0.0.0.0:7841""#, r#""0.0.0.0:7842""#),
        (
            r#""audit_retention_ms":3600000"#,
            r#""audit_retention_ms":3600001"#,
        ),
        (r#""audit_max_rows":1000"#, r#""audit_max_rows":1001"#),
        (
            r#""device_key_path":"key","#,
            r#""device_key_path":"key","mdns_advertise":false,"#,
        ),
        (
            r#""device_key_path":"key","#,
            r#""device_key_path":"key","wan_port_mapping":false,"#,
        ),
        ("wss://rdv.example/v1/ws", "wss://rdv2.example/v1/ws"),
        ("wss://relay.example", "wss://relay2.example"),
        (
            r#""allow_insecure_relay":false"#,
            r#""allow_insecure_relay":true"#,
        ),
        (
            r#""device_token_path":"token""#,
            r#""device_token_path":"t2""#,
        ),
        (r#""name":"phone""#, r#""name":"renamed""#),
        (r#""10.0.0.2:7841""#, r#""10.0.0.3:7841""#),
        (r#""session":"paired""#, r#""session":"other""#),
        (r#""max_body_bytes":5000"#, r#""max_body_bytes":5001"#),
        (r#""max_in_flight":4"#, r#""max_in_flight":5"#),
        (r#""max_subscriptions":4"#, r#""max_subscriptions":5"#),
        (
            r#""keepalive_interval_ms":10000"#,
            r#""keepalive_interval_ms":10001"#,
        ),
        (
            r#""default_deadline_ms":20000"#,
            r#""default_deadline_ms":20001"#,
        ),
        (
            r#""ledger_retention_grace_ms":30000"#,
            r#""ledger_retention_grace_ms":30001"#,
        ),
        (
            r#""max_ledger_rows_per_peer":50"#,
            r#""max_ledger_rows_per_peer":51"#,
        ),
        (
            r#""max_ledger_bytes_per_peer":60000"#,
            r#""max_ledger_bytes_per_peer":60001"#,
        ),
        (
            r#""ledger_dispatch_max_ms":40000"#,
            r#""ledger_dispatch_max_ms":40001"#,
        ),
        (
            r#""reconnect_grace_ms":8000"#,
            r#""reconnect_grace_ms":8001"#,
        ),
    ] {
        let edited = base.replacen(from, to, 1);
        assert_ne!(edited, base, "replacement {from} did not apply");
        assert!(
            !same_non_exposure(&baseline, &parse(&edited)),
            "changing {from} to {to} must require a restart"
        );
    }
}

struct DroppingGaugeApplier {
    gauge: Mutex<Option<ProfileHealthGauge>>,
    dropped: mpsc::Sender<()>,
}

impl ExposureApplier for DroppingGaugeApplier {
    fn apply(&self, _profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        drop(self.gauge.lock().unwrap().take());
        self.dropped.send(()).unwrap();
        Ok(())
    }
}

#[test]
fn dropping_gauge_from_its_apply_worker_does_not_join_itself() {
    let path = temp_profile("drop-on-worker", BOOT);
    let gauge = ProfileHealthGauge::new(
        path.clone(),
        BOOT,
        PublicKey::try_from_bytes([0x5a; 32]).unwrap(),
    );
    let control = Arc::clone(&gauge.stop);
    let (dropped, observed) = mpsc::channel();
    let applier = Arc::new(DroppingGaugeApplier {
        gauge: Mutex::new(None),
        dropped,
    });
    gauge.install_applier(applier.clone());
    *applier.gauge.lock().unwrap() = Some(gauge);
    std::fs::write(&path, EXPOSURE_EDIT).unwrap();
    let (state, wake) = &*control;
    state.lock().unwrap().requested += 1;
    wake.notify_all();
    observed
        .recv_timeout(Duration::from_secs(30))
        .expect("dropping the gauge on its worker must finish without panicking");
    assert!(state.lock().unwrap().stopped);
    std::fs::remove_file(path).unwrap();
}
