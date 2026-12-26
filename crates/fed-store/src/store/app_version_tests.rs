// The version that a phone or an app named, in the store: when it is written, for whom, and what
// takes it away. Included next to the approval key tests and those of devices that the account
// doesn't list any more, whose helpers it uses.

const HOUR_MS: u64 = 3_600_000;

fn app_version(version: &str, build: &str) -> fed_core::app_version::AppVersion {
    fed_core::app_version::AppVersion::new(version, build).unwrap()
}

fn seen_version(store: &FedStore, peer: PublicKey) -> Option<(String, String, u64)> {
    let own = DeviceKeypair::generate().unwrap().public();
    let metadata = store.devices_metadata_many(&[peer], own).unwrap();
    metadata.devices[0]
        .app_version
        .clone()
        .map(|seen| (seen.version, seen.build, seen.seen_ms))
}

fn name_version(store: &FedStore, peer: PublicKey, now_ms: u64) -> bool {
    let counter = store.roster_ceremony_counter(peer).unwrap().unwrap();
    store
        .record_app_version(peer, counter, &app_version("1.1", "553"), now_ms)
        .unwrap()
}

#[test]
fn an_app_version_is_written_when_it_changes_and_at_most_once_an_hour_otherwise() {
    let dir = temp_dir("app-version-written");
    let [phone] = devices();
    let store = store_with(&dir, &[(phone, "phone")]);
    let counter = store.roster_ceremony_counter(phone).unwrap().unwrap();
    let record = |version: &str, build: &str, now_ms| {
        let named = app_version(version, build);
        store
            .record_app_version(phone, counter, &named, now_ms)
            .unwrap()
    };
    let seen = || seen_version(&store, phone).unwrap();
    let start = 10 * HOUR_MS;
    assert_eq!(seen_version(&store, phone), None);

    assert!(record("1.1", "553", start));
    assert_eq!(seen(), ("1.1".into(), "553".into(), start));
    assert!(!record("1.1", "553", start + 1));
    assert!(!record("1.1", "553", start + HOUR_MS));
    assert_eq!(seen().2, start);
    assert!(record("1.1", "553", start + HOUR_MS + 1));
    assert_eq!(seen().2, start + HOUR_MS + 1);

    assert!(record("1.1", "554", start + HOUR_MS + 2));
    assert!(record("1.2", "554", start + HOUR_MS + 3));
    assert_eq!(seen(), ("1.2".into(), "554".into(), start + HOUR_MS + 3));

    // The clock was hours ahead at the last write.
    assert!(record("1.2", "554", start - HOUR_MS));
    assert_eq!(seen().2, start - HOUR_MS);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_a_paired_phone_or_app_gets_its_version_stored() {
    let dir = temp_dir("app-version-classes");
    let [phone, sim, app, computer, stranger] = devices();
    let store = store_with(
        &dir,
        &[
            (phone, "phone"),
            (sim, "sim"),
            (app, "app"),
            (computer, "computer"),
        ],
    );
    for (peer, stored) in [(phone, true), (sim, true), (app, true), (computer, false)] {
        assert_eq!(name_version(&store, peer, HOUR_MS), stored);
        assert_eq!(seen_version(&store, peer).is_some(), stored);
    }
    let named = app_version("9", "9");
    assert!(!store
        .record_app_version(stranger, 0, &named, HOUR_MS)
        .unwrap());
    // A session from before the last pairing says nothing about the new one.
    let counter = store.roster_ceremony_counter(phone).unwrap().unwrap();
    assert!(!store
        .record_app_version(phone, counter - 1, &named, HOUR_MS)
        .unwrap());
    assert_eq!(seen_version(&store, phone).unwrap().0, "1.1");
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_app_version_goes_with_the_pairing_whatever_ends_it() {
    let dir = temp_dir("app-version-forgotten");
    let path = dir.join("store.db");
    let [unpaired, retired, removed, paired_again, revoked, unlisted, kept] = devices();
    let all = [
        unpaired,
        retired,
        removed,
        paired_again,
        revoked,
        unlisted,
        kept,
    ];
    let store = store_with(&dir, &all.map(|peer| (peer, "phone")));
    let home = sign_in_to(&store, HOME);
    list_devices(&store, &home, &[unlisted], &[]);
    for peer in all {
        assert!(name_version(&store, peer, HOUR_MS));
    }

    assert_eq!(list_devices(&store, &home, &[], &[]), [unlisted]);
    rdv_cli_unpair_device(&path, unpaired).unwrap();
    store.roster_delete(retired).unwrap();
    store
        .rdv_append_tombstone(&supersession_tombstone(removed, 1, Some(2), "gone"))
        .unwrap();
    pair_as(&path, paired_again, "phone");
    let mut entry = store.roster_entry(revoked).unwrap().unwrap();
    entry.provenance = Provenance::Local(LocalTrust::Revoked);
    store.roster_commit(revoked, entry).unwrap();

    // The table itself, because a read could hide a row that stayed.
    let left: Vec<String> = rusqlite::Connection::open(&path)
        .unwrap()
        .prepare("SELECT peer_pubkey_hex FROM app_versions")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(left, [kept.to_hex()]);
    // An open session of a device that isn't trusted any more brings nothing back.
    for peer in [removed, revoked, unlisted] {
        assert!(!name_version(&store, peer, HOUR_MS));
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
