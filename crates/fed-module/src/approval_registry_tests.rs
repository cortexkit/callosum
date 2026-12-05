#[test]
fn one_peer_registry_update_does_not_scan_unrelated_approval_facts() {
    let f = Fixture::new();
    let steps = Arc::new(AtomicUsize::new(0));
    f.store
        .observe_sql_steps_for_test({
            let steps = steps.clone();
            move || {
                steps.fetch_add(1, Ordering::Relaxed);
                false
            }
        })
        .unwrap();
    let peer = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    f.store.rdv_upsert_registry_platform(peer, "linux").unwrap();
    let sample = || {
        let mut changes = f.store.management_signals.approvals.subscribe();
        steps.store(0, Ordering::Relaxed);
        f.store.rdv_upsert_registry_platform(peer, "linux").unwrap();
        let cost = steps.load(Ordering::Relaxed);
        assert!(
            !changes.has_changed().unwrap(),
            "unchanged platform must not refetch approvals"
        );
        f.store.rdv_upsert_registry_platform(peer, "macos").unwrap();
        assert!(
            changes.has_changed().unwrap(),
            "a platform change must still refetch approvals"
        );
        changes.borrow_and_update();
        f.store.rdv_upsert_registry_platform(peer, "linux").unwrap();
        cost
    };
    let small = sample();
    for byte in 0x20..0x80 {
        let other = PublicKey::from_hex(&format!("{byte:02x}").repeat(32)).unwrap();
        f.store
            .rdv_upsert_registry_platform(other, "linux")
            .unwrap();
    }
    let large = sample();
    assert!(
        large <= small + 160,
        "unrelated peer rows grew the cost from {small} to {large} SQLite steps"
    );
}
