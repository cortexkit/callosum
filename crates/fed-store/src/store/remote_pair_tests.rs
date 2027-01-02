use super::{fixture::*, *};
use crate::fixture::Fixture;
use fed_core::identity::DeviceKeypair;

fn setup() -> (Fixture, PublicKey, u64) {
    setup_with_device(None)
}

fn enable(fixture: &Fixture, confirmer: PublicKey, generation: u64) {
    assert!(fixture
        .store
        .remote_pair_permission_set(
            confirmer,
            generation,
            RemotePairPermission::default(),
            RemotePairPermission {
                phone: true,
                app: false,
                computer: false,
                one_app: false,
            }
        )
        .unwrap());
}

fn open(
    fixture: &Fixture,
    confirmer: PublicKey,
    generation: u64,
    sequence: u8,
) -> Result<RemotePairWindow, wire::OpenRefusal> {
    fixture
        .store
        .remote_pair_open(RemotePairOpen {
            own: fixture.local.public(),
            confirmer,
            confirmer_generation: generation,
            session_id: "test-session",
            device: fixture.phone,
            class: Class::Phone,
            profile: Some(RemotePairProfile {
                name: "mobile".into(),
                digest: [4; 32],
            }),
            id: [sequence; 16],
        })
        .unwrap()
}

/// Remote pairing never refused a device that is still saved here, so a rejoined
/// one gets through. Its new pairing must not keep the old device's settings.
///
/// The same holds if both devices are in another account now. The old row names
/// the enrollment of the former one, which must not refuse the new pairing.
#[test]
fn remote_pairing_after_a_rejoin_keeps_nothing_of_the_old_device() {
    for (rejoined, other_account) in [(true, false), (true, true), (false, false)] {
        let (fixture, confirmer, generation) = setup();
        enable(&fixture, confirmer, generation);
        let raw = rusqlite::Connection::open(&fixture.path).unwrap();
        fixture
            .store
            .edit_device_configuration(|state| {
                state.groups.entry("mobile".into()).or_default();
                state
                    .remote_pair_groups
                    .insert("phone".into(), "mobile".into());
                Ok(())
            })
            .unwrap();
        let grant = |sequence: u8| {
            let row = fixture
                .store
                .remote_pair_open(RemotePairOpen {
                    own: fixture.local.public(),
                    confirmer,
                    confirmer_generation: generation,
                    session_id: "test-session",
                    device: fixture.phone,
                    class: Class::Phone,
                    profile: fixture.store.remote_pair_profile(Class::Phone).unwrap(),
                    id: [sequence; 16],
                })
                .unwrap()
                .ok()
                .unwrap();
            let transcript = [7; 32];
            assert!(fixture.store.remote_pair_claim(row.wire, "owner").unwrap());
            assert!(fixture
                .store
                .remote_pair_consume(row.wire, "owner")
                .unwrap());
            assert!(fixture
                .store
                .remote_pair_record_transcript(
                    wire::Attempt {
                        window: row.wire,
                        transcript_hash: transcript,
                    },
                    "owner",
                )
                .unwrap());
            assert_eq!(grant_app(&fixture, &row, &transcript), Ok(()));
        };
        grant(1);
        raw.execute(
            "UPDATE paired_devices SET name = 'Renamed', bind_session = 'old-session'",
            [],
        )
        .unwrap();
        if other_account {
            fixture
                .store
                .record_removed_computer("account-a", now_unix_ms())
                .unwrap();
            fixture.change_account("account-b", "22");
            let binding = fixture.store.qr_account_binding().unwrap();
            let listed = |key, enrollment| (key, &[][..], Some(1), Some(enrollment), false);
            fixture
                .store
                .rdv_apply_authoritative_registry_snapshot_bound(
                    &[
                        listed(confirmer, "confirmer-new"),
                        listed(fixture.phone, "enrollment-new"),
                    ],
                    1,
                    &[],
                    &[(fixture.phone, "Test phone")],
                    binding.as_deref(),
                    &[],
                )
                .unwrap();
            raw.execute(
                "INSERT OR REPLACE INTO rdv_registry_platform (peer_pubkey_hex, platform,
                     registry_name, updated_ms, enrollment_id, supersession_generation, capabilities)
                 VALUES (?1, 'ios', 'Test phone', 0, 'enrollment-new', '1', '[]')",
                [fixture.phone.to_hex()],
            )
            .unwrap();
            let old = fixture.store.roster_entry(fixture.phone).unwrap().unwrap();
            assert_ne!(
                old.reenrollment_enrollment_id.as_deref(),
                Some("enrollment-new")
            );
        } else if rejoined {
            let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
            pending.reenrollment_enrollment_id = Some("enrollment-new".into());
            fixture.store.roster_commit(fixture.phone, pending).unwrap();
            fixture
                .store
                .rdv_record_supersession(fixture.phone, 5, "enrollment-new", 10)
                .unwrap();
        }
        grant(2);
        let device = fixture.store.device_configuration().unwrap().devices;
        let expected = if rejoined {
            ("App", "fed-peer-App")
        } else {
            // An ordinary re-pair keeps what the person chose.
            ("Renamed", "old-session")
        };
        assert_eq!(
            (device[0].name.as_str(), device[0].bind_session.as_str()),
            expected
        );
    }
}

#[test]
fn remote_pair_unassigned_window_cannot_grant_after_assignment_appears() {
    let (fixture, row, transcript) = unassigned_app_attempt(None);
    fixture
        .store
        .edit_device_configuration(|state| {
            state.groups.entry("desktop".into()).or_default();
            state
                .remote_pair_groups
                .insert("app".into(), "desktop".into());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        grant_app(&fixture, &row, &transcript),
        Err(RefusalCode::ClassNotAllowed)
    );
    assert!(fixture.store.roster_entry(fixture.phone).unwrap().is_none());
    assert!(!fixture
        .store
        .remote_pair_has_receipt(fixture.phone)
        .unwrap());
}

#[test]
fn remote_pair_window_migration_preserves_profiles_slots_and_generation() {
    let fixture = Fixture::new();
    let legacy = open_sqlite(&trust_store_descriptor(&fixture.dir.join("legacy.db"))).unwrap();
    let at = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 83)
        .unwrap();
    let (previous, rest) = MIGRATIONS.split_at(at);
    let migration = &rest[0];
    legacy.migrate("fed", previous).unwrap();
    let insert = |conn: &rusqlite::Connection,
                  id: u8,
                  confirmer: &str,
                  device: &str,
                  group: Option<&str>,
                  digest: Option<[u8; 32]>| {
        conn.execute("INSERT INTO remote_pair_windows (window_id, confirmer, confirmer_generation, session_id,
            device, enrollment_id, roster_version, class, profile, profile_digest, opened_ms, deadline_ms)
            VALUES (?1, ?2, 1, 'session', ?3, 'enrollment', 0, 'app', ?4, ?5, 0, 100)",
            rusqlite::params![[id; 16], confirmer, device, group, digest])
    };
    legacy
        .with_conn(|conn| {
            insert(
                conn,
                1,
                "old-confirmer",
                "old-device",
                Some("desktop"),
                Some([2; 32]),
            )?;
            conn.execute(
                "UPDATE sqlite_sequence SET seq = 40 WHERE name = 'remote_pair_windows'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    legacy
        .migrate("fed", std::slice::from_ref(migration))
        .unwrap();
    legacy.with_conn(|conn| {
        let binding = conn.query_row("SELECT generation, profile, profile_digest FROM remote_pair_windows WHERE window_id = ?1", [[1u8; 16]], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, wire::Hash>(2)?))
        })?;
        assert_eq!(binding, (1, "desktop".to_owned(), [2; 32]));
        assert!(insert(conn, 2, "old-confirmer", "new-device", None, None).is_err());
        assert!(insert(conn, 2, "new-confirmer", "old-device", None, None).is_err());
        assert!(insert(conn, 2, "new-confirmer", "new-device", Some("desktop"), None).is_err());
        insert(conn, 2, "new-confirmer", "new-device", None, None)?;
        assert_eq!(conn.last_insert_rowid(), 41);
        Ok(())
    }).unwrap();
}

#[test]
fn remote_pair_app_hold_migration_preserves_phone_holds_and_blocks_rollback() {
    let fixture = Fixture::new();
    let legacy = open_sqlite(&trust_store_descriptor(&fixture.dir.join("legacy.db"))).unwrap();
    let app_hold = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 93)
        .unwrap();
    let (previous, remaining) = MIGRATIONS.split_at(app_hold);
    let migration = &remaining[0];
    legacy.migrate("fed", previous).unwrap();
    let peer = |byte: u8| hex::encode([byte; 32]);
    let mut setup = [
        (peer(1), "app", false),
        (peer(2), "phone", false),
        (peer(3), "phone", true),
        (peer(4), "app", true),
        (peer(5), "computer", false),
    ];
    legacy.with_conn(|conn| {
        for (key, class, held) in &setup {
            conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', ?2, 1)", rusqlite::params![key, class])?;
            conn.execute("INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held) VALUES (?1, 1, ?2, ?3)", rusqlite::params![key, peer(7), held])?;
        }
        Ok(())
    }).unwrap();
    legacy
        .migrate("fed", std::slice::from_ref(migration))
        .unwrap();
    setup[0].2 = true;
    legacy
        .with_conn(|conn| {
            for (key, _, expected) in &setup {
                let held: bool = conn.query_row(
                    "SELECT vault_held FROM remote_pair_grants WHERE peer_pubkey_hex = ?1",
                    [key],
                    |row| row.get(0),
                )?;
                assert_eq!(held, *expected, "{key}");
            }
            Ok(())
        })
        .unwrap();
    let rollback = legacy.migrate("fed", previous).unwrap();
    assert!(rollback.store_ahead());
    assert_eq!((rollback.recorded, rollback.chain_max), (93, 92));
}

#[test]
fn remote_pair_permissions_default_off_and_unknown_registry_fails_closed() {
    let (fixture, c, generation) = setup();
    assert!(matches!(
        open(&fixture, c, generation, 1),
        Err(wire::OpenRefusal::Plain(RefusalCode::NotAllowed))
    ));
    enable(&fixture, c, generation);
    let raw = rusqlite::Connection::open(&fixture.path).unwrap();
    raw.execute("UPDATE rdv_registry_platform SET capabilities = NULL", [])
        .unwrap();
    assert!(matches!(
        open(&fixture, c, generation, 1),
        Err(wire::OpenRefusal::Plain(RefusalCode::NotAccountDevice))
    ));
    raw.execute(
        "UPDATE rdv_registry_platform SET platform = 'linux', capabilities = '[\"fed-serve\"]'",
        [],
    )
    .unwrap();
    assert!(matches!(
        open(&fixture, c, generation, 1),
        Err(wire::OpenRefusal::Plain(RefusalCode::ClassNotAllowed))
    ));
    raw.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [c.to_hex()],
    )
    .unwrap();
    assert_eq!(
        fixture.store.remote_pair_permission(c).unwrap().unwrap().1,
        RemotePairPermission::default()
    );
}

#[test]
fn remote_pair_rate_is_durable_and_only_pretranscript_crosses_refund() {
    let (fixture, c, generation) = setup();
    enable(&fixture, c, generation);
    let first = open(&fixture, c, generation, 1).ok().unwrap();
    assert!(matches!(
        open(&fixture, c, generation, 2),
        Err(wire::OpenRefusal::Plain(RefusalCode::Busy))
    ));
    fixture.store.remote_pair_mark_crossed(first.wire).unwrap();
    assert!(fixture
        .store
        .remote_pair_end(&first, RefusalCode::Expired.as_str(), true)
        .unwrap());
    let second = open(&fixture, c, generation, 2).ok().unwrap();
    assert!(second.wire.generation > first.wire.generation);
    fixture.store.remote_pair_mark_crossed(second.wire).unwrap();
    fixture
        .store
        .remote_pair_claim(second.wire, "claimed")
        .unwrap();
    fixture
        .store
        .remote_pair_consume(second.wire, "claimed")
        .unwrap();
    fixture
        .store
        .remote_pair_record_transcript(
            wire::Attempt {
                window: second.wire,
                transcript_hash: [1; 32],
            },
            "claimed",
        )
        .unwrap();
    assert!(fixture
        .store
        .remote_pair_end(&second, RefusalCode::Declined.as_str(), true)
        .unwrap());
    for sequence in 3..=6 {
        let _ = open(&fixture, c, generation, sequence).ok().unwrap();
        fixture.store.remote_pair_recover().unwrap();
    }
    assert!(
        matches!(open(&fixture, c, generation, 7), Err(wire::OpenRefusal::HourlyLimit(retry)) if retry.seconds() > 0)
    );
}

#[tokio::test]
async fn remote_pair_end_reads_transcript_after_waiting_on_its_writer() {
    let (fixture, confirmer, generation) = setup();
    enable(&fixture, confirmer, generation);
    let window = open(&fixture, confirmer, generation, 1).ok().unwrap();
    fixture.store.remote_pair_mark_crossed(window.wire).unwrap();
    fixture
        .store
        .remote_pair_claim(window.wire, "winner")
        .unwrap();
    fixture
        .store
        .remote_pair_consume(window.wire, "winner")
        .unwrap();
    let writer = rusqlite::Connection::open(&fixture.path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    writer
        .execute(
            "UPDATE remote_pair_windows SET transcript = ?1",
            [[6u8; 32]],
        )
        .unwrap();
    let (busy, waiting) = tokio::sync::oneshot::channel();
    let store = Arc::clone(&fixture.store);
    let end = tokio::task::spawn_blocking(move || {
        let _probe = GrantBusyProbe::arm(Some(busy));
        store.remote_pair_end(&window, "device_disconnected", true)
    });
    tokio::time::timeout(std::time::Duration::from_secs(30), waiting)
        .await
        .unwrap()
        .unwrap();
    writer.execute_batch("COMMIT").unwrap();
    assert!(end.await.unwrap().unwrap());
    let charge: i64 = writer
        .query_row("SELECT COUNT(*) FROM remote_pair_opens", [], |row| {
            row.get(0)
        })
        .unwrap();
    let transcript: wire::Hash = writer
        .query_row("SELECT transcript FROM remote_pair_receipts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        charge, 1,
        "a transcript committed while the end waited consumes the charge"
    );
    assert_eq!(transcript, [6; 32]);
}

#[test]
fn remote_pair_expired_row_releases_slots_even_when_reaping_fails_then_retries() {
    let (fixture, confirmer, generation) = setup();
    enable(&fixture, confirmer, generation);
    let first = open(&fixture, confirmer, generation, 1).ok().unwrap();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute("UPDATE remote_pair_windows SET deadline_ms = 0", [])
        .unwrap();
    conn.execute_batch("CREATE TRIGGER delayed_remote_reap BEFORE DELETE ON remote_pair_windows WHEN OLD.deadline_ms = 0 BEGIN SELECT RAISE(ABORT, 'reap failure'); END").unwrap();
    let next = open(&fixture, confirmer, generation, 2)
        .expect("past-deadline row cannot keep either unique slot");
    assert_ne!(next.wire, first.wire);
    assert!(conn
        .query_row(
            "SELECT dead FROM remote_pair_windows WHERE window_id = ?1",
            [first.wire.id],
            |row| row.get::<_, bool>(0)
        )
        .unwrap());
    conn.execute_batch("DROP TRIGGER delayed_remote_reap")
        .unwrap();
    assert!(matches!(
        open(&fixture, confirmer, generation, 3),
        Err(wire::OpenRefusal::Plain(RefusalCode::Busy))
    ));
    let old: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM remote_pair_windows WHERE window_id = ?1)",
            [first.wire.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        !old,
        "a later open reaps the failed cleanup without occupying the current window"
    );
}

#[test]
fn remote_pair_reaped_crossing_audits_the_refund_atomically() {
    let (fixture, confirmer, generation) = setup();
    enable(&fixture, confirmer, generation);
    let window = open(&fixture, confirmer, generation, 1).unwrap().wire;
    fixture.store.remote_pair_mark_crossed(window).unwrap();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute("UPDATE remote_pair_windows SET deadline_ms = 0", [])
        .unwrap();
    open(&fixture, confirmer, generation, 2).unwrap();
    let charge: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM remote_pair_opens WHERE generation = ?1",
            [i64::try_from(window.generation.get()).unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(charge, 0);
    let detail: String = conn.query_row("SELECT detail FROM fed_audit WHERE tool = 'remote_pair' AND decision = 'fed_pairing_expired'", [], |row| row.get(0)).unwrap();
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(
        detail["hourly_refund"],
        "crossed_authenticated_legs_before_transcript"
    );
    assert_eq!(detail["window_id"], hex::encode(window.id));
    assert_eq!(detail["confirmer"], confirmer.fingerprint());
}

#[test]
fn remote_pair_grant_requires_consumed_owner_and_receipt_follows_pairing() {
    let (fixture, c, generation) = setup();
    enable(&fixture, c, generation);
    let row = open(&fixture, c, generation, 1).ok().unwrap();
    let cancellation = tokio_util::sync::CancellationToken::new();
    let attempt = wire::Attempt {
        window: row.wire,
        transcript_hash: [7; 32],
    };
    let attestation = fed_core::app_attest::AttestedKey {
        public_key: [4; 65],
        counter: 0,
        environment: fed_core::app_attest::Environment::Production,
    };
    let grant = || {
        fixture
            .store
            .remote_pair_grant(RemotePairGrant {
                window: &row,
                owner: "owner",
                authenticated_key: fixture.phone,
                profile: row.profile.as_ref(),
                transcript: &attempt.transcript_hash,
                attestation: Some(&attestation),
                android_proof: None,
                cancelled: &cancellation,
                control_ended: &cancellation,
                session_id: &row.session_id,
                stored_device: None,
            })
            .unwrap()
    };
    assert!(fixture.store.remote_pair_claim(row.wire, "owner").unwrap());
    assert!(!fixture.store.remote_pair_claim(row.wire, "racer").unwrap());
    assert_eq!(grant(), Err(RefusalCode::Expired));
    assert!(!fixture
        .store
        .remote_pair_consume(row.wire, "racer")
        .unwrap());
    assert!(fixture
        .store
        .remote_pair_consume(row.wire, "owner")
        .unwrap());
    assert!(!fixture
        .store
        .remote_pair_consume(row.wire, "owner")
        .unwrap());
    assert!(fixture
        .store
        .remote_pair_record_transcript(attempt, "owner")
        .unwrap());
    assert_eq!(grant(), Ok(()));
    let snapshot = fixture.store.paired_devices_account_snapshot(true).unwrap();
    let phone = snapshot
        .devices
        .iter()
        .find(|row| row.device.key == fixture.phone)
        .unwrap();
    assert_eq!(phone.attested_by, Some(AttestedBy::AppAttest));
    assert!(!phone.direct_pairing);
    assert!(
        fixture
            .store
            .devices_metadata_many(&[fixture.phone], fixture.local.public())
            .unwrap()
            .devices[0]
            .pairing_release_build
    );
    let held = fixture
        .store
        .remote_pair_vault_hold(fixture.phone)
        .unwrap()
        .unwrap();
    assert_ne!(held, 0);
    let backup = fixture.dir.join("backup");
    std::fs::create_dir(&backup).unwrap();
    let copy = backup.join("store.db");
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let artifact = export_trust_document(&copy).unwrap();
    let target = fixture.dir.join("restored");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&trust_store_descriptor(&target.join("store.db"))).unwrap();
    assert_eq!(
        restored.remote_pair_vault_hold(fixture.phone).unwrap(),
        Some(0)
    );
    assert!(!restored.remote_pair_has_receipt(fixture.phone).unwrap());
    assert!(restored.remote_pair_permission(c).unwrap().unwrap().1.phone);
    assert!(!fixture
        .store
        .remote_pair_vault_hold_clear(fixture.phone, held + 1)
        .unwrap());
    assert!(fixture
        .store
        .remote_pair_vault_hold_clear(fixture.phone, held)
        .unwrap());
    assert_eq!(
        fixture.store.remote_pair_vault_hold(fixture.phone).unwrap(),
        None
    );
    let lookup = |hash| {
        fixture
            .store
            .remote_pair_status(
                fixture.phone,
                wire::Attempt {
                    transcript_hash: hash,
                    ..attempt
                },
                fixture.local.public(),
            )
            .unwrap()
    };
    assert_eq!(
        lookup([7; 32]),
        wire::Outcome::Granted {
            target_key: *fixture.local.public().as_bytes(),
            machine_id: None,
        }
    );
    assert_eq!(lookup([8; 32]), wire::Outcome::NotGranted);
    let raw = rusqlite::Connection::open(&fixture.path).unwrap();
    raw.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [fixture.phone.to_hex()],
    )
    .unwrap();
    assert_eq!(lookup([7; 32]), wire::Outcome::NotGranted);
    assert!(!fixture
        .store
        .remote_pair_has_receipt(fixture.phone)
        .unwrap());
}

// Restoring a backup after retiring a lost device replays the retirement
// inside the import. Deleting the roster row also removes that peer's
// remote-pair rows (foreign-key cascade and trigger), so the import's own
// row-count check must not expect them back.
#[test]
fn trust_import_replaying_a_retirement_drops_the_peers_remote_pair_rows() {
    let (fixture, c, generation) = setup();
    enable(&fixture, c, generation);
    assert!(fixture.store.remote_pair_permission(c).unwrap().is_some());
    let backup = fixture.dir.join("backup-retired");
    std::fs::create_dir(&backup).unwrap();
    let copy = backup.join("store.db");
    rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let artifact = export_trust_document(&copy).unwrap();
    let target = fixture.dir.join("restored-retired");
    std::fs::create_dir(&target).unwrap();
    append_roster_retirement_journal(
        &target,
        &RosterJournalEntry::Retire {
            peer_pubkey_hex: c.to_hex(),
            roster_version_retired: 1,
            retired_at_ms: 10,
        },
    )
    .unwrap();
    import_trust_document(&artifact.bytes, &target, None)
        .expect("a replayed retirement must not fail the import's verification");
    let restored = rusqlite::Connection::open(target.join("store.db")).unwrap();
    let remaining: i64 = restored
        .query_row(
            "SELECT (SELECT COUNT(*) FROM remote_pair_permissions WHERE peer_pubkey_hex = ?1)
                  + (SELECT COUNT(*) FROM roster WHERE peer_pubkey_hex = ?1)",
            [c.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn one_app_permission_travels_with_trust_but_is_off_in_an_older_document() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "typed", false);
    with_write_transaction(&rig.store, |tx| {
        grant_computer_permissions_tx(tx, &rig.laptop.to_hex(), Some(true), false)
    })
    .unwrap();
    let backup = rig.fixture.dir.join("one-app-backup");
    std::fs::create_dir(&backup).unwrap();
    let copy = backup.join("store.db");
    rusqlite::Connection::open(&rig.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let artifact = export_trust_document(&copy).unwrap();
    let mut legacy: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    legacy.schema_version = COMPUTER_APPROVALS_SCHEMA - 1;
    for row in legacy.tables.get_mut("remote_pair_permissions").unwrap() {
        row.remove("one_app").unwrap();
        row.remove("one_app_without_hold").unwrap();
    }
    legacy.digest = trust_digest(&legacy).unwrap();
    for (name, doc, expected) in [
        ("current", artifact.bytes, (true, true)),
        (
            "older",
            serde_json::to_vec(&legacy).unwrap(),
            (false, false),
        ),
    ] {
        let target = rig.fixture.dir.join(name);
        std::fs::create_dir(&target).unwrap();
        import_trust_document(&doc, &target, None).unwrap();
        let restored = rusqlite::Connection::open(target.join("store.db")).unwrap();
        let (app, one_app, without_hold): (bool, bool, bool) = restored.query_row(
            "SELECT app, one_app, one_app_without_hold FROM remote_pair_permissions WHERE peer_pubkey_hex = ?1",
            [rig.laptop.to_hex()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert!(app);
        assert_eq!((one_app, without_hold), expected);
    }
}

/// A server with two other computers, two apps and a phone in its account.
struct FirstAppRig {
    fixture: Fixture,
    store: std::sync::Arc<FedStore>,
    path: std::path::PathBuf,
    laptop: PublicKey,
    other: PublicKey,
    apps: [PublicKey; 2],
    phone: PublicKey,
    windows: std::cell::Cell<u8>,
}

impl FirstAppRig {
    fn new() -> Self {
        let fixture = Fixture::new();
        let mut keys = (0..4).map(|_| DeviceKeypair::generate().unwrap().public());
        let mut key = || keys.next().unwrap();
        let (laptop, other, apps) = (key(), key(), [key(), key()]);
        let phone = fixture.phone;
        fixture.seed(&[laptop, other, apps[0], apps[1], phone]);
        let rig = Self {
            store: fixture.store.clone(),
            path: fixture.path.clone(),
            fixture,
            laptop,
            other,
            apps,
            phone,
            windows: 0.into(),
        };
        rig.list(laptop, "macos", r#"["fed-serve"]"#);
        rig.list(other, "windows", r#"["fed-serve"]"#);
        for app in apps {
            rig.list(app, "macos", "[]");
        }
        rig.list(phone, "ios", "[]");
        rig
    }

    /// What the account's device list says about a device.
    fn list(&self, key: PublicKey, platform: &str, capabilities: &str) {
        rusqlite::Connection::open(&self.path)
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name,
                     updated_ms, enrollment_id, supersession_generation, capabilities)
                 VALUES (?1, ?2, 'Test device', 0, 'enrollment', '0', ?3)",
                rusqlite::params![key.to_hex(), platform, capabilities],
            )
            .unwrap();
    }

    /// Pair with a computer as its confirmation on this one does.
    fn pair(&self, computer: PublicKey, confirmed_with: &str, allow_remote_pairing: bool) {
        let (own, now) = (self.fixture.local.public(), fed_core::time::now_ms());
        let window = self
            .store
            .cpair_open(own, computer, now)
            .unwrap()
            .expect("the computer is available");
        let hold = (window.role == fed_core::cpair::Role::Acceptor).then(|| {
            self.store
                .cpair_hold(own, computer, "hold", now, 10_000)
                .unwrap()
                .unwrap();
            "hold"
        });
        assert!(self
            .store
            .cpair_take_ownership(window.id, window.generation, "attempt", hold, now)
            .unwrap());
        assert!(self
            .store
            .cpair_consume(window.id, window.generation, "attempt")
            .unwrap());
        assert_eq!(
            self.store
                .cpair_grant(
                    window.id,
                    window.generation,
                    "attempt",
                    computer,
                    &MachineId::from_bytes([0xcc; 16]),
                    &MachineId::from_bytes(*computer.as_bytes().first_chunk().unwrap()),
                    confirmed_with,
                    allow_remote_pairing,
                    now,
                )
                .unwrap(),
            CpairGrantOutcome::Granted
        );
    }

    fn allow_apps(&self, computer: PublicKey, app: bool) {
        let (generation, before) = self
            .store
            .remote_pair_permission(computer)
            .unwrap()
            .unwrap();
        assert!(self
            .store
            .remote_pair_permission_set(
                computer,
                generation,
                before,
                RemotePairPermission {
                    phone: true,
                    app,
                    computer: false,
                    one_app: false,
                },
            )
            .unwrap());
    }

    fn try_add(
        &self,
        computer: PublicKey,
        device: PublicKey,
        cancelled: bool,
    ) -> Result<(), RefusalCode> {
        self.try_add_while(computer, device, cancelled, || {})
    }

    /// [`Self::try_add`], with `meanwhile` between the start and the grant.
    fn try_add_while(
        &self,
        computer: PublicKey,
        device: PublicKey,
        cancelled: bool,
        meanwhile: impl FnOnce(),
    ) -> Result<(), RefusalCode> {
        self.windows.set(self.windows.get() + 1);
        let class = if device == self.phone {
            Class::Phone
        } else {
            Class::App
        };
        let opened = self
            .store
            .remote_pair_open(RemotePairOpen {
                own: self.fixture.local.public(),
                confirmer: computer,
                confirmer_generation: self
                    .store
                    .remote_pair_computer_generation(computer)
                    .unwrap()
                    .unwrap(),
                session_id: "session",
                device,
                class,
                profile: self.store.remote_pair_profile(class).unwrap(),
                id: [self.windows.get(); 16],
            })
            .unwrap();
        let row = match opened {
            Ok(row) => row,
            Err(wire::OpenRefusal::Plain(code)) => return Err(code),
            Err(refusal) => panic!("unexpected open refusal: {refusal:?}"),
        };
        assert!(self.store.remote_pair_claim(row.wire, "owner").unwrap());
        assert!(self.store.remote_pair_consume(row.wire, "owner").unwrap());
        let transcript = [7; 32];
        assert!(self
            .store
            .remote_pair_record_transcript(
                wire::Attempt {
                    window: row.wire,
                    transcript_hash: transcript,
                },
                "owner",
            )
            .unwrap());
        let live = tokio_util::sync::CancellationToken::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        if cancelled {
            cancel.cancel();
        }
        meanwhile();
        let outcome = self
            .store
            .remote_pair_grant(RemotePairGrant {
                window: &row,
                owner: "owner",
                authenticated_key: device,
                profile: None,
                transcript: &transcript,
                attestation: None,
                android_proof: None,
                cancelled: &cancel,
                control_ended: &live,
                session_id: &row.session_id,
                stored_device: Some((self.fixture.local.public(), "Added device")),
            })
            .unwrap();
        if outcome.is_err() {
            self.store
                .remote_pair_end(&row, RefusalCode::Expired.as_str(), false)
                .unwrap();
        }
        outcome
    }

    /// Add a device through `computer`, and return whether it starts with the
    /// vault hold: as calls are checked, as the device list shows it and as the
    /// audit records it.
    #[track_caller]
    fn held_after_adding(&self, computer: PublicKey, device: PublicKey) -> bool {
        assert_eq!(self.try_add(computer, device, false), Ok(()));
        let held = self.store.remote_pair_vault_hold(device).unwrap().is_some();
        assert_eq!(
            self.store
                .devices_metadata_many(&[device], self.fixture.local.public())
                .unwrap()
                .devices[0]
                .vault_held,
            held
        );
        let row = audit_cli_rows(&self.path).unwrap().pop().unwrap();
        assert_eq!(
            (row.tool.as_str(), row.decision.as_str()),
            ("remote_pair", "granted")
        );
        assert_eq!(row.peer_fingerprint, device.fingerprint());
        let detail: serde_json::Value =
            serde_json::from_str(row.detail.as_deref().unwrap()).unwrap();
        assert_eq!(
            detail.get("vault_hold").and_then(|value| value.as_str()),
            (!held).then_some("none_first_app_allowed_by_pairing")
        );
        held
    }
}

#[test]
fn the_first_app_of_a_pairing_that_allowed_it_starts_without_the_vault_hold() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    assert!(
        rig.held_after_adding(rig.laptop, rig.phone),
        "a phone always starts with the hold"
    );
    assert_eq!(
        rig.try_add(rig.laptop, rig.apps[0], true),
        Err(RefusalCode::Expired)
    );
    assert!(
        !rig.held_after_adding(rig.laptop, rig.apps[0]),
        "neither the phone nor the failed attempt used it up"
    );
    assert!(
        rig.held_after_adding(rig.laptop, rig.apps[1]),
        "only the first app starts without it"
    );
}

#[test]
fn an_app_starts_with_the_vault_hold_if_the_question_did_not_say_otherwise() {
    for (confirmed_with, allow) in [("prompt", false), ("typed", true)] {
        let rig = FirstAppRig::new();
        rig.pair(rig.laptop, confirmed_with, allow);
        if !allow {
            // `ck callosum remote-pair allow` names no sign-ins and keys.
            rig.allow_apps(rig.laptop, true);
        }
        assert!(
            rig.held_after_adding(rig.laptop, rig.apps[0]),
            "{confirmed_with}"
        );
    }
}

#[test]
fn an_app_added_through_another_computer_starts_with_the_vault_hold() {
    let rig = FirstAppRig::new();
    rig.pair(rig.other, "prompt", false);
    rig.allow_apps(rig.other, true);
    rig.pair(rig.laptop, "prompt", true);
    assert!(rig.held_after_adding(rig.other, rig.apps[0]));
    assert!(
        !rig.held_after_adding(rig.laptop, rig.apps[1]),
        "the other computer's app doesn't use it up"
    );
}

#[test]
fn one_app_allows_one_live_app_including_the_same_app_again() {
    for without_hold in [false, true] {
        let rig = FirstAppRig::new();
        rig.pair(rig.laptop, "typed", false);
        assert!(
            !rig.store
                .remote_pair_permission(rig.laptop)
                .unwrap()
                .unwrap()
                .1
                .one_app
        );
        with_write_transaction(&rig.store, |tx| {
            grant_computer_permissions_tx(tx, &rig.laptop.to_hex(), Some(without_hold), false)
        })
        .unwrap();
        assert_eq!(
            rig.try_add(rig.laptop, rig.phone, false),
            Err(RefusalCode::NotAllowed)
        );
        let db = rusqlite::Connection::open(&rig.path).unwrap();
        db.execute(
            "INSERT INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms) VALUES (?1, 0)",
            [&rig.laptop.to_hex()],
        ).unwrap();
        assert_eq!(
            rig.try_add(rig.laptop, rig.apps[0], false),
            Err(RefusalCode::NotPaired)
        );
        db.execute("DELETE FROM trust_restore_unconfirmed", [])
            .unwrap();
        assert_eq!(
            rig.held_after_adding(rig.laptop, rig.apps[0]),
            !without_hold
        );
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let key = crate::approval_public_key::ApprovalKey::parse(
            signing_key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        )
        .unwrap();
        let generation = rig
            .store
            .remote_pair_computer_generation(rig.laptop)
            .unwrap()
            .unwrap();
        assert!(matches!(
            rig.store.approval_key_vouch(
                rig.laptop,
                generation,
                [3; 16],
                *rig.apps[0].as_bytes(),
                Some(&key),
                || true,
            ),
            Ok(Some(fed_core::approval_key::Outcome::Stored { .. }))
        ));
        assert_eq!(
            rig.try_add(rig.laptop, rig.apps[1], false),
            Err(RefusalCode::NotAllowed)
        );
        assert_eq!(
            rig.held_after_adding(rig.laptop, rig.apps[0]),
            !without_hold
        );
        rdv_cli_unpair_device(&rig.path, rig.apps[0]).unwrap();
        assert_eq!(
            rig.held_after_adding(rig.laptop, rig.apps[1]),
            !without_hold
        );
        rig.allow_apps(rig.laptop, true);
        assert!(
            !rig.store
                .remote_pair_permission(rig.laptop)
                .unwrap()
                .unwrap()
                .1
                .one_app
        );
        assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
        rig.allow_apps(rig.laptop, false);
        assert_eq!(
            rig.try_add(rig.laptop, rig.apps[0], false),
            Err(RefusalCode::NotAllowed)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_app_may_start_without_the_vault_hold_for_ten_minutes() {
    for (after, held) in [(599, false), (600, true)] {
        let rig = FirstAppRig::new();
        rig.pair(rig.laptop, "prompt", true);
        tokio::time::advance(Duration::from_secs(after)).await;
        assert_eq!(
            rig.held_after_adding(rig.laptop, rig.apps[0]),
            held,
            "{after} s"
        );
    }
}

/// The paused clock above stands for a clock that stops while the computer
/// sleeps. The system clock goes on, and it ends the ten minutes, too.
#[test]
fn a_sleeping_computer_does_not_extend_the_ten_minutes() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    rig.store
        .first_apps
        .lock()
        .get_mut(&rig.laptop)
        .unwrap()
        .until_ms = fed_core::time::now_ms();
    assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
}

#[test]
fn a_new_pairing_ends_what_the_older_one_allowed() {
    let rig = FirstAppRig::new();
    let unpair = || {
        rdv_cli_unpair_device(&rig.path, rig.laptop).unwrap();
        // Unpairing forgets this until the account's list arrives again.
        rig.list(rig.laptop, "macos", r#"["fed-serve"]"#);
    };
    rig.pair(rig.laptop, "prompt", true);
    unpair();
    rig.pair(rig.laptop, "prompt", false);
    rig.allow_apps(rig.laptop, true);
    assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
    unpair();
    rig.pair(rig.laptop, "prompt", true);
    assert!(!rig.held_after_adding(rig.laptop, rig.apps[1]));
}

/// The person limits an app on this computer. The app forgets its pairing, and another
/// computer that may add apps to this one pairs it again without a question.
#[test]
fn a_device_that_another_computer_pairs_again_keeps_its_limits() {
    let rig = FirstAppRig::new();
    let app = rig.apps[0];
    rig.pair(rig.laptop, "prompt", true);
    rig.pair(rig.other, "prompt", true);
    rig.store
        .edit_device_configuration(|state| {
            for group in ["new-apps", "limited"] {
                state.groups.insert(group.into(), Default::default());
            }
            let groups = &mut state.remote_pair_groups;
            groups.insert("app".into(), "new-apps".into());
            Ok(())
        })
        .unwrap();
    let group = || {
        let state = rig.store.device_configuration().unwrap();
        let mut devices = state.devices.into_iter();
        let device = devices.find(|device| device.public_key == app).unwrap();
        device.permission_group.unwrap()
    };
    let access = || rig.store.device_access_choices(app).unwrap().unwrap();
    assert_eq!(rig.try_add(rig.laptop, app, false), Ok(()));
    assert_eq!(group(), "new-apps");

    rig.store
        .edit_device_configuration(|state| {
            let mut devices = state.devices.iter_mut();
            let device = devices.find(|device| device.public_key == app).unwrap();
            device.permission_group = Some("limited".into());
            Ok(())
        })
        .unwrap();
    let choices: Vec<crate::device_access::Choice> = ["publish", "read"]
        .map(|name| {
            serde_json::from_value::<crate::device_access::Choice>(serde_json::json!({"change": {
                "module": "notes", "surface": "tool", "name": name, "enabled": false,
            }}))
            .unwrap()
        })
        .into();
    let before = access();
    let saved = rig.store.device_access_edit(
        app,
        &before.pairing_id,
        before.revision,
        "off",
        now_unix_ms(),
        |_| Some((DeviceAccessEdit::Append(choices.clone()), b"{}".to_vec())),
    );
    assert!(matches!(saved, Ok(DeviceAccessWrite::Saved { .. })));

    // Another computer than the one that added it can do the same.
    for computer in [rig.laptop, rig.other] {
        let before = access();
        assert_eq!(before.choices, choices);
        assert_eq!(rig.try_add(computer, app, false), Ok(()));
        let after = access();
        assert_ne!(after.pairing_id, before.pairing_id, "a new pairing");
        assert!(after.revision > before.revision);
        assert_eq!(after.choices, choices);
        assert_eq!(group(), "limited");
    }

    // The person ends the pairing here, so nothing is left to keep.
    rdv_cli_unpair_device(&rig.path, app).unwrap();
    rig.list(app, "macos", "[]");
    assert_eq!(rig.try_add(rig.laptop, app, false), Ok(()));
    assert!(access().choices.is_empty());
    assert_eq!(group(), "new-apps");
}

#[test]
fn a_withdrawn_permission_ends_what_the_pairing_allowed() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    rig.allow_apps(rig.laptop, false);
    rig.allow_apps(rig.laptop, true);
    assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
}

#[test]
fn after_a_panic_the_first_app_starts_with_the_vault_hold() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    let store = std::sync::Arc::clone(&rig.store);
    std::thread::spawn(move || {
        let _held = store.first_apps.lock();
        panic!("a thread fails while it holds the lock");
    })
    .join()
    .unwrap_err();
    assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
}

#[test]
fn after_a_restart_the_first_app_starts_with_the_vault_hold() {
    let mut rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    // A store is open in one place at a time, so the next process gets a copy.
    let directory = rig.fixture.dir.join("restarted");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("store.db");
    rusqlite::Connection::open(&rig.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    let descriptor = StorageDescriptor {
        module_id: "qr-test".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    rig.store = std::sync::Arc::new(FedStore::open(&descriptor).unwrap());
    rig.path = path;
    assert!(
        rig.store
            .remote_pair_permission(rig.laptop)
            .unwrap()
            .unwrap()
            .1
            .app
    );
    assert!(rig.held_after_adding(rig.laptop, rig.apps[0]));
}

/// A phone is unpaired and added again at once. The account's message that the
/// phone is online, or has new addresses, arrives before the grant. It's still
/// the same enrollment, so the pairing succeeds.
#[test]
fn an_unpaired_phone_is_added_again_although_its_account_row_arrives_meanwhile() {
    use fed_core::rdv::{DecimalString, RegistryRow};
    let rig = FirstAppRig::new();
    let binding = rig.store.qr_account_binding().unwrap().unwrap();
    let row = |generation: u64| RegistryRow {
        x25519_pubkey_hex: rig.phone.to_hex(),
        ed25519_pubkey_hex: "22".repeat(32),
        name: "Phone".into(),
        platform: "ios".into(),
        capabilities: Vec::new(),
        candidates: Vec::new(),
        last_seen_ms: DecimalString::from(1),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "enrollment-1".into(),
        supersession_generation: Some(DecimalString::from(generation)),
    };
    let listed = |generation: u64| {
        let row = row(generation);
        rig.store
            .rdv_apply_authoritative_registry_row_bound(
                (
                    rig.phone,
                    &[][..],
                    Some(generation),
                    Some("enrollment-1"),
                    false,
                ),
                2,
                Some("ios"),
                Some("Phone"),
                Some(&binding),
                Some(&row.ed25519_pubkey_hex),
                Some(&row),
            )
            .unwrap();
    };
    listed(1);
    rig.pair(rig.laptop, "prompt", true);
    assert_eq!(rig.try_add(rig.laptop, rig.phone, false), Ok(()));
    // The service raises the generation for a change of the addresses.
    for generation in [1, 3] {
        rdv_cli_unpair_device(&rig.path, rig.phone).unwrap();
        assert!(rig.store.roster_entry(rig.phone).unwrap().is_none());
        assert_eq!(
            rig.try_add_while(rig.laptop, rig.phone, false, || listed(generation)),
            Ok(()),
            "{generation}"
        );
    }
}

/// An app is paired in its own right. Unpairing the computer that added it
/// takes neither its access nor its place among the devices that answer this
/// computer's questions. That is why unpairing a computer names these devices.
#[test]
fn an_added_app_stays_paired_and_is_still_asked_after_its_computer_is_unpaired() {
    let rig = FirstAppRig::new();
    rig.pair(rig.laptop, "prompt", true);
    assert!(!rig.held_after_adding(rig.laptop, rig.apps[0]));
    // The laptop vouches for the app's approval key, and the app offers to
    // answer the questions of this computer.
    let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let key = crate::approval_public_key::ApprovalKey::parse(
        key.verifying_key().to_encoded_point(false).as_bytes(),
    )
    .unwrap();
    let generation = |peer| {
        rig.store
            .paired_device_snapshot(peer)
            .unwrap()
            .unwrap()
            .ceremony_counter
    };
    let vouched = rig.store.approval_key_vouch(
        rig.laptop,
        generation(rig.laptop),
        [3; 16],
        *rig.apps[0].as_bytes(),
        Some(&key),
        || true,
    );
    assert!(matches!(
        vouched,
        Ok(Some(fed_core::approval_key::Outcome::Stored { .. }))
    ));
    assert!(rig
        .store
        .presence_set_opt_in(rig.apps[0], generation(rig.apps[0]), true, None)
        .unwrap());

    rdv_cli_unpair_device(&rig.path, rig.laptop).unwrap();
    assert!(rig.store.roster_entry(rig.laptop).unwrap().is_none());
    // The app is still one of the devices that a question is sent to, although
    // the computer that vouched for its key is gone. The settings that it signs
    // for every computer are stricter: they no longer count.
    let asked = rig.store.presence_candidates(None).unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0].peer, asked[0].opted_in), (rig.apps[0], true));
    let status = rig
        .store
        .consent_key_status_with_fleet(rig.apps[0], generation(rig.apps[0]))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!status.fleet.fleet_records);
    let app = rig.store.roster_entry(rig.apps[0]).unwrap().unwrap();
    assert!(app.effective_verified());
    assert!(rig
        .store
        .remote_pair_vault_hold(rig.apps[0])
        .unwrap()
        .is_none());
    // Afterwards nothing leads from the unpaired computer to its app any more,
    // so the names have to come before.
    assert!(rig
        .store
        .devices_metadata_many(
            &[rig.apps[0], rig.phone, rig.other],
            rig.fixture.local.public(),
        )
        .unwrap()
        .devices
        .iter()
        .all(|device| device.confirmed_devices.is_empty()));
}

/// Which join events `ck callosum devices` still asks about.
fn unanswered(rig: &FirstAppRig) -> Vec<String> {
    rdv_cli_unanswered_join_notices(&rig.path)
        .unwrap()
        .into_iter()
        .map(|notice| notice.join_event_id)
        .collect()
}

fn joins(rig: &FirstAppRig, event: &str, device: PublicKey, enrollment: &str) {
    rig.store
        .rdv_insert_join_notice(event, device, "Device", "ios", "10", enrollment)
        .unwrap();
}

/// Pair the rig's phone by its code, as the words typed on this computer do.
fn pair_by_code(rig: &FirstAppRig) {
    const WORDS: &str = "river apple cloud lamp";
    let (f, now) = (&rig.fixture, fed_core::time::now_ms());
    let id = f.open();
    assert!(f.store.qr_claim(id, f.phone, "192.0.2.1:80", now).unwrap());
    f.store
        .qr_pending(id, &fed_core::pairing::typed_words_audit_hash(WORDS))
        .unwrap();
    assert_eq!(
        qr_cli_confirm(&f.path, id, WORDS, now).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

type PairingWay = (&'static str, fn(&FirstAppRig) -> PublicKey);

/// Every way in which this computer pairs a device.
const PAIRING_WAYS: [PairingWay; 3] = [
    ("by code", |rig| {
        pair_by_code(rig);
        rig.phone
    }),
    ("computer to computer", |rig| {
        rig.pair(rig.laptop, "prompt", false);
        rig.laptop
    }),
    ("through another computer", |rig| {
        assert_eq!(rig.try_add(rig.other, rig.apps[0], false), Ok(()));
        rig.apps[0]
    }),
];

/// A pairing writes its line to the journal after its commit, so a crash can lose the line. The
/// journal then ends with the unpairing before it, which must not end the new pairing.
#[test]
fn a_new_pairing_counts_although_its_line_in_the_journal_was_lost() {
    for (way, pair) in PAIRING_WAYS {
        let rig = FirstAppRig::new();
        rig.pair(rig.other, "prompt", true);
        let device = pair(&rig);
        rdv_cli_unpair_device(&rig.path, device).unwrap();
        assert_eq!(pair(&rig), device, "{way}");
        let journal = rig.store.data_dir().join(ROSTER_RETIREMENTS_JOURNAL);
        let lines = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(lines.lines().count(), 2, "{way}");
        let unpairing = format!("{}\n", lines.lines().next().unwrap());
        std::fs::write(&journal, &unpairing).unwrap();
        let ended = || {
            let start = rig
                .store
                .end_retired_pairings(crate::store::instance::Opened::Same)
                .unwrap();
            start.unpaired_again
        };
        assert!(ended().is_empty(), "{way}");
        let entry = rig.store.roster_entry(device).unwrap().unwrap();
        assert!(entry.effective_verified(), "{way}");

        // A pairing from before the store kept the last retirement with each pairing can't be told
        // from one that an older copy of the store brought back.
        rusqlite::Connection::open(&rig.path)
            .unwrap()
            .execute(
                "DELETE FROM fed_enrollment_state WHERE name = 'known_retirements'",
                [],
            )
            .unwrap();
        let ended: Vec<_> = ended().into_iter().map(|(key, _)| key).collect();
        assert_eq!(ended, [device], "{way}");
        assert!(rig.store.roster_entry(device).unwrap().is_none(), "{way}");
        assert_eq!(std::fs::read_to_string(&journal).unwrap(), unpairing);
    }
}

/// The account makes a waiting row without a kind for a device that it took in again and that
/// was never paired here. If both devices are in another account now, the row names an old
/// enrollment, and no kind of pairing may be refused for that.
#[test]
fn a_waiting_row_without_a_kind_does_not_refuse_a_pairing() {
    for (index, (way, pair)) in PAIRING_WAYS.into_iter().enumerate() {
        let rig = FirstAppRig::new();
        rig.pair(rig.other, "prompt", true);
        let device = [rig.phone, rig.laptop, rig.apps[0]][index];
        let mut waiting = RosterEntry::local(LocalTrust::Pending, 0);
        waiting.reenrollment_enrollment_id = Some("in-the-former-account".into());
        rig.store.roster_commit(device, waiting).unwrap();
        rig.store
            .rdv_record_supersession(device, 0, "enrollment", 10)
            .unwrap();
        let before = rig.store.roster_entry(device).unwrap().unwrap();
        assert_eq!(before.device_class, None, "{way}");
        assert_eq!(pair(&rig), device, "{way}");
        let entry = rig.store.roster_entry(device).unwrap().unwrap();
        assert!(entry.effective_verified(), "{way}");
        assert_eq!(
            entry.reenrollment_enrollment_id.as_deref(),
            Some("enrollment"),
            "{way}"
        );
    }
}

/// A person who confirms a device at this computer knows it, so it isn't shown as new
/// any more. A device that another computer added on its permission still is.
#[test]
fn pairing_a_device_here_answers_its_join_notices() {
    for (way, pair) in PAIRING_WAYS {
        let rig = FirstAppRig::new();
        rig.pair(rig.other, "prompt", true);
        for (event, device) in [
            ("phone", rig.phone),
            ("phone-again", rig.phone),
            ("laptop", rig.laptop),
            ("app", rig.apps[0]),
            ("stranger", rig.apps[1]),
        ] {
            joins(&rig, event, device, "enrollment");
        }
        assert_eq!(unanswered(&rig).len(), 5, "{way}");

        let device = pair(&rig);
        if way == "through another computer" {
            joins(&rig, "late", device, "enrollment");
            assert_eq!(unanswered(&rig).len(), 6, "{way}");
            assert!(rig.store.rdv_ack_outbox().unwrap().is_empty(), "{way}");
            continue;
        }
        let (of_device, others): (Vec<_>, Vec<_>) = rig
            .store
            .rdv_join_notices()
            .unwrap()
            .into_iter()
            .partition(|notice| notice.device_pubkey == device.to_hex());
        let events = |notices: Vec<DeviceJoinedNoticeRow>| {
            let mut events: Vec<_> = notices.into_iter().map(|n| n.join_event_id).collect();
            events.sort();
            events
        };
        let mut left = unanswered(&rig);
        left.sort();
        assert_eq!(left, events(others), "{way}");
        let mut queued: Vec<_> = rig
            .store
            .rdv_ack_outbox()
            .unwrap()
            .into_iter()
            .map(|row| row.join_event_id)
            .collect();
        queued.sort();
        assert_eq!(queued, events(of_device), "{way}: sent to the service");

        joins(&rig, "late", device, "enrollment");
        assert!(
            !unanswered(&rig).contains(&"late".to_owned()),
            "{way}: a notice that arrives after the pairing"
        );

        rig.store
            .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
                x25519_pubkey_hex: device.to_hex(),
                enrollment_id: "enrollment".into(),
                generation: fed_core::rdv::DecimalString::from(1),
                supersession_generation: None,
                issued_at_ms: fed_core::rdv::DecimalString::from(20),
            })
            .unwrap();
        joins(&rig, "after-removal", device, "enrollment-2");
        assert!(
            unanswered(&rig).contains(&"after-removal".to_owned()),
            "{way}: a new join after a removal"
        );
    }
}

#[test]
fn a_join_notice_that_cannot_be_answered_does_not_stop_the_pairing() {
    for (way, pair) in PAIRING_WAYS {
        let rig = FirstAppRig::new();
        rig.pair(rig.other, "prompt", true);
        for (event, device) in [
            ("phone", rig.phone),
            ("laptop", rig.laptop),
            ("app", rig.apps[0]),
        ] {
            joins(&rig, event, device, "enrollment");
        }
        rusqlite::Connection::open(&rig.path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER no_answer BEFORE INSERT ON rdv_ack_outbox
                 BEGIN SELECT RAISE(ABORT, 'no answer can be saved'); END",
            )
            .unwrap();
        let device = pair(&rig);
        let entry = rig.store.roster_entry(device).unwrap().unwrap();
        assert!(entry.effective_verified(), "{way}");
        assert_eq!(unanswered(&rig).len(), 3, "{way}");
    }
}
