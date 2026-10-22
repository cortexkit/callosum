use super::*;

#[test]
fn deferred_profile_edit_is_degraded_not_failing() {
    let root = std::env::temp_dir().join(format!(
        "fed-profile-deferred-health-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("profile.json");
    let boot = br#"{"device_key_path":"key","peers":[]}"#;
    std::fs::write(&path, boot).unwrap();

    let health = HealthState::default();
    health.set_rendezvous(RendezvousHealth::Connected);
    health.set_profile(path.clone(), boot, DeviceKeypair::generate().unwrap().public());
    // An exposure-only edit reloads live, but no applier is installed, so the
    // edit waits: the profile is deferred, not unreadable.
    std::fs::write(
        &path,
        br#"{"device_key_path":"key","expose_profiles":{"new":{"expose":[]}},"peers":[]}"#,
    )
    .unwrap();
    health.reconcile_profile_now_for_test();

    let snapshot = health.snapshot();
    assert_eq!(snapshot["profile"]["status"], "deferred", "{snapshot}");
    assert_eq!(
        snapshot["profile"]["error"],
        "exposure apply deferred: applier not installed"
    );
    assert_eq!(
        health.status(),
        (false, true),
        "a deferred profile edit degrades health without failing it"
    );
    std::fs::remove_dir_all(root).unwrap();
}
