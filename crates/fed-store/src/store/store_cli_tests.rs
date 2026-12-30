//! The store functions the operator CLI calls from its own process: pairing
//! windows and confirmations, join-notice acks, the re-enrollment listing,
//! read-only opens and trust export, plus the fault hooks they share with the
//! daemon's store.

use super::*;
use cortexkit_store::{Isolation, StorageBackend};
use fed_core::identity::DeviceKeypair;

fn descriptor(dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// A fresh directory holding a store the daemon has created and migrated, as
/// every CLI command requires. Returns the directory and the store file.
fn migrated_store(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("fed-store-cli-{tag}-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    (dir, path)
}

fn peer_key() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn raw(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

fn pair(path: &Path, peer: PublicKey, class: &str) {
    rdv_cli_begin_pairing_ceremony(path, peer, i64::MAX as u64).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, peer, None, class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

#[test]
fn deleting_a_pairing_window_removes_its_ceremony_in_the_same_transaction() {
    let (_dir, path) = migrated_store("delete-window");
    let peer = peer_key();
    rdv_cli_begin_pairing_ceremony(&path, peer, i64::MAX as u64).unwrap();
    // Make the second of the two deletes fail. Done atomically, the first
    // must roll back with it.
    raw(&path)
        .execute_batch(
            "CREATE TRIGGER refuse_ceremony_delete BEFORE DELETE ON rdv_pairing_ceremonies
             BEGIN SELECT RAISE(ABORT, 'ceremony delete refused'); END;",
        )
        .unwrap();

    let error = rdv_cli_delete_pairing_window(&path, peer).unwrap_err();

    assert!(
        error.to_string().contains("ceremony delete refused"),
        "{error}"
    );
    let windows: i64 = raw(&path)
        .query_row(
            "SELECT COUNT(*) FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        windows, 1,
        "a failed ceremony delete must leave the pairing window in place"
    );
}

#[test]
fn join_ack_request_skips_a_notice_acknowledged_while_it_runs() {
    let (_dir, path) = migrated_store("join-acks");
    let device = peer_key();
    let conn = raw(&path);
    for id in ["notice-a", "notice-b"] {
        conn.execute(
            "INSERT INTO rdv_join_notices
                 (join_event_id, device_pubkey, device_name, platform, issued_at_ms)
             VALUES (?1, ?2, 'Phone', 'iOS', '1')",
            rusqlite::params![id, device.to_hex()],
        )
        .unwrap();
    }
    // Stand in for the control session: the moment the first outbox row is
    // written, the receipt for the second notice arrives and marks it acked.
    conn.execute_batch(
        "CREATE TRIGGER ack_arrives BEFORE INSERT ON rdv_ack_outbox
         WHEN NEW.join_event_id = 'notice-a'
         BEGIN UPDATE rdv_join_notices SET acked_at_ms = 5 WHERE join_event_id = 'notice-b'; END;",
    )
    .unwrap();
    drop(conn);

    let requested = rdv_cli_request_join_acks(&path, &device.fingerprint(), 7).unwrap();

    let outbox: Vec<String> = {
        let conn = raw(&path);
        let mut statement = conn
            .prepare("SELECT join_event_id FROM rdv_ack_outbox ORDER BY join_event_id")
            .unwrap();
        let ids = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        ids
    };
    assert_eq!(
        outbox,
        vec!["notice-a".to_string()],
        "an already-acknowledged notice must not be re-requested"
    );
    assert_eq!(requested, 1);
}

#[test]
fn a_journal_repair_failure_after_commit_still_reports_the_grant() {
    let (dir, path) = migrated_store("repair-after-commit");
    let peer = peer_key();
    rdv_cli_begin_pairing_ceremony(&path, peer, i64::MAX as u64).unwrap();
    // The journal is parsed only after the grant commits, to decide whether a
    // Repair record is owed; a malformed line makes that step fail.
    fs::write(
        dir.join(ROSTER_RETIREMENTS_JOURNAL),
        "not a journal record\n",
    )
    .unwrap();

    let outcome = rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, "phone").unwrap();

    assert!(
        matches!(
            outcome,
            RdvPairingConfirmationOutcome::GrantedJournalRepairFailed { .. }
        ),
        "the committed grant must be reported, with the journal failure: {outcome:?}"
    );
    let provenance: String = raw(&path)
        .query_row(
            "SELECT provenance FROM roster WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(provenance, "local_verified");
}

#[test]
fn a_confirmation_that_declares_no_class_keeps_the_stored_class() {
    let (_dir, path) = migrated_store("keep-class");
    let peer = peer_key();
    pair(&path, peer, "phone");

    rdv_cli_begin_pairing_ceremony(&path, peer, i64::MAX as u64).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony(&path, peer).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );

    let class: Option<String> = raw(&path)
        .query_row(
            "SELECT device_class FROM roster WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        class.as_deref(),
        Some("phone"),
        "a confirmation without a class must not erase the recorded one"
    );
}

#[test]
fn a_repair_of_an_existing_row_resets_its_session_history() {
    let (_dir, path) = migrated_store("repair-resets-anchor");
    let peer = peer_key();
    pair(&path, peer, "phone");
    raw(&path)
        .execute(
            "UPDATE roster SET session_assertion_anchor_ms = 123, resync_required = 1
             WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
        )
        .unwrap();

    pair(&path, peer, "phone");

    let (anchor, resync): (rusqlite::types::Value, i64) = raw(&path)
        .query_row(
            "SELECT session_assertion_anchor_ms, resync_required FROM roster
             WHERE peer_pubkey_hex = ?1",
            [peer.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (anchor, resync),
        (rusqlite::types::Value::Null, 0),
        "a re-pair must clear the assertion anchor and the resync flag, as a first pairing does"
    );
}

#[test]
fn reenrollment_listing_reports_an_unreadable_key_without_hiding_the_others() {
    let (dir, path) = migrated_store("reenrolled");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let mut peers = [peer_key(), peer_key()];
    peers.sort_by_key(|peer| peer.to_hex());
    let never_paired = peer_key();
    for peer in [peers[0], peers[1], never_paired] {
        let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
        pending.reenrollment_enrollment_id = Some("enrollment-a".into());
        store.roster_commit(peer, pending).unwrap();
        store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "enrollment-old".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(3)),
                issued_at_ms: DecimalString::from(1),
            })
            .unwrap();
        store
            .rdv_record_supersession(peer, 5, "enrollment-a", 10)
            .unwrap();
    }
    drop(store);
    let [good, bad] = peers;
    for paired_before in peers {
        raw(&path)
            .execute(
                "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
                [paired_before.to_hex()],
            )
            .unwrap();
    }
    // Larger than any u64, so this key's watermark cannot be validated.
    raw(&path)
        .execute(
            "UPDATE rdv_supersession SET superseded_through_generation = '99999999999999999999999'
             WHERE peer_pubkey_hex = ?1",
            [bad.to_hex()],
        )
        .unwrap();

    let listed = roster_cli_reenrolled_pending(&path).unwrap();

    assert_eq!(
        listed.len(),
        2,
        "nothing to repair for a device that was never paired: {listed:?}"
    );
    assert_eq!(
        listed[0],
        ReenrolledPending::RepairRequired {
            peer_pubkey_hex: good.to_hex()
        }
    );
    assert!(
        matches!(
            &listed[1],
            ReenrolledPending::Unreadable { peer_pubkey_hex, .. } if *peer_pubkey_hex == bad.to_hex()
        ),
        "{listed:?}"
    );
}

#[test]
fn read_only_cli_opens_cannot_write_the_store() {
    let (_dir, path) = migrated_store("read-only-open");
    let conn = open_daemon_migrated_store_read_only(&path).unwrap();
    let error = conn
        .execute(
            "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms) VALUES ('a', 1)",
            [],
        )
        .unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ReadOnly),
        "a read-only command's connection must refuse writes: {error}"
    );
}

#[test]
fn read_only_opens_do_not_claim_a_legacy_store() {
    use rusqlite::{Connection, OpenFlags};

    let (_dir, path) = migrated_store("read-only-unowned");
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("DROP TABLE cortexkit_owner").unwrap();
    drop(writer);

    let cli = open_daemon_migrated_store_read_only(&path).unwrap();
    let snapshot = Connection::open_with_flags(
        format!("file:{}?mode=ro", path.display()),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    for conn in [cli, snapshot] {
        assert!(!table_exists(&conn, "cortexkit_owner").unwrap());
    }
}

#[test]
fn read_only_cli_opens_keep_the_migrated_store_refusals() {
    let dir =
        std::env::temp_dir().join(format!("fed-store-cli-unmigrated-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let missing = open_daemon_migrated_store_read_only(&dir.join("store.db")).unwrap_err();
    assert!(missing.to_string().contains("does not exist"), "{missing}");
    assert!(
        !dir.join("store.db").exists(),
        "a read must not create the store"
    );

    drop(rusqlite::Connection::open(dir.join("store.db")).unwrap());
    let unmigrated = open_daemon_migrated_store_read_only(&dir.join("store.db")).unwrap_err();
    assert!(
        unmigrated
            .to_string()
            .contains("no record of a fed schema migration"),
        "{unmigrated}"
    );
}

#[cfg(unix)]
#[test]
fn trust_export_succeeds_beside_a_lease_file_it_cannot_write() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, path) = migrated_store("export-read-only-lease");
    let lease = dir.join("other-module.lease");
    fs::write(&lease, b"").unwrap();
    fs::set_permissions(&lease, fs::Permissions::from_mode(0o444)).unwrap();
    // Guard against running where permissions are not enforced (as root):
    // there the test could not tell the two opens apart.
    assert!(
        OpenOptions::new().write(true).open(&lease).is_err(),
        "the lease file must be unwritable for this test to mean anything"
    );

    let exported = export_trust_document(&path);

    assert!(
        exported.is_ok(),
        "a shared lock needs only read access to the lease file: {:?}",
        exported.err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn trust_probe_releases_lease_while_a_child_keeps_a_duplicate_descriptor() {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let (dir, _path) = migrated_store("inherited-probe");
    let probes = shared_lease_files(&dir, None).unwrap();
    assert_eq!(probes.len(), 1);
    // dup and fork share the same open file description on Linux. Pass a
    // duplicate as stderr to retain that description after exec, extending
    // the lifetime that ordinary fork inheritance has only until exec.
    let inherited = probes[0].file.try_clone().unwrap();
    let mut child = std::thread::spawn(move || {
        Command::new("sh")
            .args(["-c", "printf ready; read -r release"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(inherited))
            .spawn()
            .unwrap()
    })
    .join()
    .unwrap();
    let mut ready = [0; 5];
    child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"ready");
    assert_eq!(
        fs::read_link(format!("/proc/{}/fd/2", child.id())).unwrap(),
        dir.join(trust_store_lease_filename())
    );
    assert!(matches!(
        FedStore::open(&descriptor(&dir)),
        Err(StoreError::Lease(cortexkit_lease::LeaseError::Held { .. }))
    ));

    drop(probes);
    let reopened = FedStore::open(&descriptor(&dir));
    // Release and reap the child before asserting so a red test cannot leak it.
    drop(child.stdin.take());
    child.wait().unwrap();
    drop(reopened.expect("trust probe must unlock even while a child retains its descriptor"));
    fs::remove_dir_all(dir).ok();
}

#[test]
fn a_check_point_armed_for_several_shots_fires_once_per_shot() {
    let hooks = FaultHooks::default();
    hooks.arm_times(FaultPoint::RosterRead, 2);
    let fires = || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hooks.check(FaultPoint::RosterRead)
        }))
        .is_err()
    };
    assert_eq!(
        [fires(), fires(), fires()],
        [true, true, false],
        "check must fire exactly as many times as the point was armed for"
    );
}

#[test]
fn store_schema_version_is_the_last_migration_version() {
    let versions: Vec<u32> = MIGRATIONS
        .iter()
        .map(|migration| migration.version)
        .collect();
    assert!(
        versions.windows(2).all(|pair| pair[0] < pair[1]),
        "migration versions must strictly increase: {versions:?}"
    );
    assert_eq!(
        STORE_SCHEMA_VERSION,
        *versions.last().unwrap() as usize,
        "the published schema version must be the version the ledger records"
    );
}

/// A store that ran a published step never runs it again, so a table that is added to
/// one later is missing on every computer that already has the update. A change belongs
/// into a new step. Raise `through` in the file with each release.
#[test]
fn published_steps_stay_as_they_are() {
    use sha2::Digest;

    let published: serde_json::Value =
        serde_json::from_str(include_str!("published-steps.json")).unwrap();
    let through = published["through"].as_u64().unwrap();
    let mut steps = sha2::Sha256::new();
    for step in MIGRATIONS
        .iter()
        .filter(|step| u64::from(step.version) <= through)
    {
        let harmless = HARMLESS.iter().any(|named| named.version == step.version);
        // One step writes the number of the running program, and one comes from a file
        // that Windows may check out with other line ends.
        let statements = step
            .statements
            .replace("\r\n", "\n")
            .replace(env!("CARGO_PKG_VERSION"), "<version>");
        steps.update(format!("{} {harmless}\n{statements}\n", step.version));
    }
    assert_eq!(
        hex::encode(steps.finalize()),
        published["sha256"],
        "a database step through {through} differs from the published one"
    );
}

/// `ck upgrade` copies the store before an update, and its undo picks the
/// program that can open the copy, only if the release names this number.
#[test]
fn release_manifest_names_the_store_and_its_schema() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/release/stores.json");
    let stores: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        stores,
        serde_json::json!({ "store.db": store_schema_needed() }),
        "set the number of the last migration that isn't harmless in {}",
        path.display()
    );
}

#[test]
fn direct_phone_pairing_migrates_without_backfilling_older_grants() {
    let dir = super::TestDir::new("direct-pairing-migration");
    let desc = descriptor(&dir);
    let path = dir.join("store.db");
    let before = MIGRATIONS.partition_point(|step| step.version < DIRECT_PHONE_PAIRINGS_SCHEMA);
    let harmless = HARMLESS.partition_point(|step| step.version < DIRECT_PHONE_PAIRINGS_SCHEMA);
    let old = MarkedChain::new(&MIGRATIONS[..before], &HARMLESS[..harmless]);
    let sqlite = open_sqlite(&desc).unwrap();
    sqlite.migrate_marked("fed", old).unwrap();
    let conn = raw(&path);
    let phone = peer_key();
    conn.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                             device_class, ceremony_counter)
         VALUES (?1, 'local_verified', 1, 0, 'phone', 1)",
        [phone.to_hex()],
    )
    .unwrap();
    assert!(!table_exists(&conn, "direct_phone_pairings").unwrap());
    // The old program can still open the database after this step alone.
    let through = MarkedChain::new(&MIGRATIONS[..=before], &HARMLESS[..=harmless]);
    sqlite.migrate_marked("fed", through).unwrap();
    assert!(old.check(&conn, "fed").unwrap().can_serve());
    drop(sqlite);
    let store = FedStore::open(&desc).unwrap();
    assert!(!old.check(&conn, "fed").unwrap().can_serve());
    let snapshot = store.paired_devices_account_snapshot(true).unwrap();
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].device.key, phone);
    assert_eq!(snapshot.devices[0].device.ceremony_counter, 1);
    assert!(!snapshot.devices[0].direct_pairing);
    assert!(direct_phone_pairing_counters(&conn).is_empty());
}

fn direct_phone_pairing_counters(conn: &rusqlite::Connection) -> Vec<i64> {
    conn.prepare("SELECT ceremony_counter FROM direct_phone_pairings")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn pending_direct_phone_pairing(fixture: &crate::fixture::Fixture, words: &str) -> i64 {
    let id = fixture.open();
    assert!(fixture
        .store
        .qr_claim(id, fixture.phone, "192.0.2.1:80", now_unix_ms())
        .unwrap());
    assert!(fixture
        .store
        .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(words))
        .unwrap());
    id
}

#[test]
fn direct_phone_pairing_rolls_back_with_a_failed_confirmation() {
    let fixture = crate::fixture::Fixture::new();
    let words = "river apple cloud lamp";
    let id = pending_direct_phone_pairing(&fixture, words);
    let conn = raw(&fixture.path);
    conn.execute_batch(
        "CREATE TRIGGER refuse_finish BEFORE UPDATE OF state ON qr_pairing_windows
         WHEN NEW.state = 'granted'
         BEGIN SELECT RAISE(ABORT, 'grant state write refused'); END;",
    )
    .unwrap();
    let error = qr_cli_confirm(&fixture.path, id, words, now_unix_ms()).unwrap_err();
    assert!(
        error.to_string().contains("grant state write refused"),
        "{error}"
    );
    assert!(!fixture
        .store
        .roster_entry(fixture.phone)
        .unwrap()
        .is_some_and(|row| row.effective_verified()));
    assert!(direct_phone_pairing_counters(&conn).is_empty());
    assert_eq!(fixture.row(id).state, "pending");

    conn.execute_batch("DROP TRIGGER refuse_finish").unwrap();
    assert_eq!(
        qr_cli_confirm(&fixture.path, id, words, now_unix_ms()).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    let counter = fixture
        .store
        .roster_ceremony_counter(fixture.phone)
        .unwrap()
        .unwrap();
    assert_eq!(direct_phone_pairing_counters(&conn), [counter]);
}

#[test]
fn direct_phone_pairing_is_cleared_even_by_writers_that_only_touch_roster() {
    let fixture = crate::fixture::Fixture::new();
    let words = "river apple cloud lamp";
    let conn = raw(&fixture.path);
    for sql in [
        "UPDATE roster SET ceremony_counter = 0 WHERE peer_pubkey_hex = ?1",
        "UPDATE roster SET device_class = NULL WHERE peer_pubkey_hex = ?1",
        "UPDATE roster SET provenance = 'local_pending' WHERE peer_pubkey_hex = ?1",
        "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
        "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
    ] {
        let id = pending_direct_phone_pairing(&fixture, words);
        assert_eq!(
            qr_cli_confirm(&fixture.path, id, words, now_unix_ms()).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let counter = fixture
            .store
            .roster_ceremony_counter(fixture.phone)
            .unwrap()
            .unwrap();
        assert_eq!(direct_phone_pairing_counters(&conn), [counter]);
        conn.execute(sql, [fixture.phone.to_hex()]).unwrap();
        assert!(direct_phone_pairing_counters(&conn).is_empty(), "{sql}");
        conn.execute(
            "UPDATE roster SET gone_from_account = 0 WHERE peer_pubkey_hex = ?1",
            [fixture.phone.to_hex()],
        )
        .unwrap();
    }
}

#[test]
fn unpaired_devices_migrate_from_an_older_store_and_prune_oldest() {
    let dir = super::TestDir::new("unpaired-device-retention");
    let desc = descriptor(&dir);
    let path = dir.join("store.db");
    let before = MIGRATIONS
        .iter()
        .position(|step| step.version == UNPAIRED_DEVICES_SCHEMA)
        .unwrap();
    let harmless = HARMLESS.partition_point(|step| step.version < UNPAIRED_DEVICES_SCHEMA);
    let old = MarkedChain::new(&MIGRATIONS[..before], &HARMLESS[..harmless]);
    let sqlite = open_sqlite(&desc).unwrap();
    sqlite.migrate_marked("fed", old).unwrap();
    assert!(!table_exists(&raw(&path), "unpaired_devices").unwrap());
    let through = MarkedChain::new(&MIGRATIONS[..=before], &HARMLESS[..=harmless]);
    sqlite.migrate_marked("fed", through).unwrap();
    assert!(old.check(&raw(&path), "fed").unwrap().can_serve());
    drop(sqlite);
    let store = FedStore::open(&desc).unwrap();
    let mut keys = Vec::new();
    let conn = raw(&path);
    let now = now_unix_ms();
    for i in 0..65 {
        let key = peer_key();
        pair(&path, key, "phone");
        assert_eq!(
            rdv_cli_unpair_device(&path, key).unwrap(),
            RosterRetirementOutcome::Retired
        );
        // Use the same timestamp for the first 64 to test the insertion-order tiebreaker.
        if i < 64 {
            conn.execute(
                "UPDATE unpaired_devices SET unpaired_at_ms = ?2 WHERE peer_pubkey_hex = ?1",
                rusqlite::params![key.to_hex(), sql_integer(now).unwrap()],
            )
            .unwrap();
        }
        keys.push(key);
    }
    store.refresh_unpaired_devices(now_unix_ms()).unwrap();
    let candidates = store.unpaired_device_candidates();
    assert_eq!(candidates.len(), 64);
    assert!(!candidates.contains(&keys[0]));
    assert!(keys[1..].iter().all(|key| candidates.contains(key)));

    let expired = keys[1];
    conn.execute(
        "UPDATE unpaired_devices SET unpaired_at_ms = ?2 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![
            expired.to_hex(),
            sql_integer(now - 91 * 24 * 60 * 60 * 1000).unwrap()
        ],
    )
    .unwrap();
    assert!(!store.may_send_unpaired_goodbye(expired, now).unwrap());
    assert!(store.may_send_unpaired_goodbye(keys[2], now).unwrap());
    store.refresh_unpaired_devices(now).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM unpaired_devices", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 63);
    assert!(!store.unpaired_device_candidates().contains(&expired));
    assert!(!old.check(&conn, "fed").unwrap().can_serve());

    for class in ["phone", "computer"] {
        let gone = peer_key();
        pair(&path, gone, class);
        assert!(!store.may_send_unpaired_goodbye(gone, now).unwrap());
        conn.execute(
            "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
            [gone.to_hex()],
        )
        .unwrap();
        store.refresh_unpaired_devices(now).unwrap();
        assert!(store.unpaired_device_candidates().contains(&gone));
        assert!(store.may_send_unpaired_goodbye(gone, now).unwrap());
    }
}
