use super::super::*;
use serde_json::json;

#[test]
fn kept_settings_upgrade_and_choose_one_bounded_winner_per_group_and_key() {
    let dir = TestDir::new("kept-settings-upgrade");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let prior = migrations::chain_before(REMOVAL_OTHER_SCHEMA);
    let sqlite = open_sqlite(&descriptor).unwrap();
    sqlite.migrate_marked("fed", prior).unwrap();
    sqlite
        .with_conn(|conn| {
            enrollment::write_fields(conn, &[("test_prior_field", json!("old data"))])
        })
        .unwrap();
    drop(sqlite);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store.enrollment_field("test_prior_field").unwrap(),
        Some(json!("old data"))
    );

    let row = |key: &str, generation, id: &str, digest, verified, byte| FleetSetting {
        key: key.into(),
        rank: FleetSettingRank(generation, id.into(), [digest; 32]),
        signature_verified: verified,
        container: vec![byte],
    };
    let key = "setting.subject";
    for (generation, id, digest, verified, byte, kept) in [
        (1, "f", 255, false, 1, 1),
        (u64::MAX, "a", 0, false, 2, 2),
        (1, "f", 255, true, 3, 3),
        (u64::MAX, "z", 255, false, 4, 3),
        (2, "a", 0, true, 5, 5),
        (2, "b", 0, true, 6, 6),
        (2, "a", 255, true, 7, 6),
        (2, "b", 1, true, 8, 8),
        (2, "b", 0, true, 9, 8),
        (2, "b", 1, true, 10, 8),
    ] {
        store
            .fleet_keep_settings(
                "a",
                &[row(key, generation, id, digest, verified, byte)],
                &[],
            )
            .unwrap();
        assert_eq!(
            store.fleet_kept_settings("a", false).unwrap()[0].container,
            [kept],
            "after seeing {byte}"
        );
    }

    let mut oversized = row("setting.oversized", 100, "a", 0, false, 0);
    oversized
        .container
        .resize(cortexkit_fleet_records::MAX_CONTAINER_BYTES + 1, 0);
    let held = (0..257).map(|i| row(&format!("setting.{i:03}"), 1, "a", 0, false, 0));
    let rows = std::iter::once(oversized).chain(held).collect::<Vec<_>>();
    store.fleet_keep_settings("a", &rows, &[]).unwrap();
    let held = store.fleet_kept_settings("a", true).unwrap();
    assert_eq!(held.len(), 256);
    assert_eq!(held.last().unwrap().key, "setting.255");
    store
        .fleet_keep_settings("b", &[row(key, 1, "a", 0, false, 0)], &[])
        .unwrap();
    assert_eq!(store.fleet_kept_settings("b", true).unwrap().len(), 1);

    store
        .store
        .with_conn(|conn| {
            assert!(prior.check(conn, "fed").unwrap().can_serve());
            assert!(TRUST_TABLES
                .iter()
                .all(|table| table.name != "fleet_settings_kept"));
            Ok(())
        })
        .unwrap();
    store.fleet_drop_others(Some("b")).unwrap();
    assert!(store.fleet_kept_settings("a", false).unwrap().is_empty());
    assert_eq!(store.fleet_kept_settings("b", false).unwrap().len(), 1);
}
