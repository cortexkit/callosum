use super::*;
use crate::runtime::qr_pairing_tests::Fixture;
use fed_core::identity::DeviceKeypair;

fn setup() -> (Fixture, PublicKey, u64) {
    setup_with_device(None)
}

fn setup_with_device(device: Option<PublicKey>) -> (Fixture, PublicKey, u64) {
    let mut fixture = Fixture::new();
    if let Some(device) = device {
        fixture.phone = device;
    }
    let confirmer = DeviceKeypair::generate().unwrap().public();
    fixture.seed(&[confirmer, fixture.phone]);
    fixture
        .store
        .migrate_profile_verified(&[(confirmer, true)])
        .unwrap();
    let version = fixture
        .store
        .roster_entry(confirmer)
        .unwrap()
        .unwrap()
        .roster_version;
    roster_cli_set_class(&fixture.path, confirmer, version, None, "computer").unwrap();
    let generation = fixture
        .store
        .remote_pair_computer_generation(confirmer)
        .unwrap()
        .unwrap();
    let raw = rusqlite::Connection::open(&fixture.path).unwrap();
    raw.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name, updated_ms,
        enrollment_id, supersession_generation, capabilities) VALUES (?1,'ios','Test phone',0,'phone-enrollment','0','[]')",
        [fixture.phone.to_hex()]).unwrap();
    (fixture, confirmer, generation)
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
                app: false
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

fn unassigned_app_attempt(device: Option<PublicKey>) -> (Fixture, RemotePairWindow, wire::Hash) {
    let (fixture, confirmer, generation) = setup_with_device(device);
    assert!(fixture
        .store
        .device_configuration()
        .unwrap()
        .groups
        .is_empty());
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute("UPDATE rdv_registry_platform SET platform = 'linux'", [])
        .unwrap();
    assert!(fixture
        .store
        .remote_pair_permission_set(
            confirmer,
            generation,
            RemotePairPermission::default(),
            RemotePairPermission {
                phone: false,
                app: true
            },
        )
        .unwrap());
    let row = fixture
        .store
        .remote_pair_open(RemotePairOpen {
            own: fixture.local.public(),
            confirmer,
            confirmer_generation: generation,
            session_id: "test-session",
            device: fixture.phone,
            class: Class::App,
            profile: None,
            id: [1; 16],
        })
        .unwrap()
        .unwrap();
    assert!(row.profile.is_none());
    assert!(fixture.store.remote_pair_claim(row.wire, "owner").unwrap());
    assert!(fixture
        .store
        .remote_pair_consume(row.wire, "owner")
        .unwrap());
    let attempt = wire::Attempt {
        window: row.wire,
        transcript_hash: [7; 32],
    };
    assert!(fixture
        .store
        .remote_pair_record_transcript(attempt, "owner")
        .unwrap());
    (fixture, row, attempt.transcript_hash)
}

fn grant_app(
    fixture: &Fixture,
    row: &RemotePairWindow,
    transcript: &wire::Hash,
) -> Result<(), RefusalCode> {
    let live = tokio_util::sync::CancellationToken::new();
    fixture
        .store
        .remote_pair_grant(RemotePairGrant {
            window: row,
            owner: "owner",
            authenticated_key: fixture.phone,
            profile: None,
            transcript,
            attestation: None,
            cancelled: &live,
            control_ended: &live,
            session_id: &row.session_id,
            profile_pending: false,
            stored_device: Some((fixture.local.public(), "App")),
        })
        .unwrap()
}

#[tokio::test]
async fn pairing_without_permission_groups_remote_grants_app() {
    crate::runtime::assert_group_free_pairing_access(DeviceClass::App, |key| async move {
        let (fixture, row, transcript) = unassigned_app_attempt(Some(key));
        assert_eq!(grant_app(&fixture, &row, &transcript), Ok(()));
        fixture
    })
    .await;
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
fn remote_pair_profile_recovers_before_after_and_without_a_durable_window() {
    for case in ["before_commit", "after_commit", "missing_window"] {
        let (fixture, confirmer, generation) = setup();
        enable(&fixture, confirmer, generation);
        let key = fixture.phone;
        let original = serde_json::json!({"name":"Keep the prior entry", "public_key_hex": key.to_hex(),
            "address":"127.0.0.1:9000", "bind_identity":{"session":"prior-session"}, "expose_profile":"original"});
        let profile = fixture.dir.join("profile.json");
        std::fs::write(
            &profile,
            serde_json::json!({"device_key_path":"test", "peers":[original.clone()],
            "remote_pairing":{"profiles":{"phone":"mobile"}}, "expose_profiles":{
                "original":{"expose":[{"module":"stub","tool":"old"}]},
                "mobile":{"expose":[{"module":"stub","tool":"new"}]}
            }})
            .to_string(),
        )
        .unwrap();
        rusqlite::Connection::open(&fixture.path).unwrap().execute(
            "INSERT INTO roster(peer_pubkey_hex, provenance, roster_version, device_epoch, device_class) VALUES(?1, 'local_verified', 1, 0, 'phone')", [key.to_hex()]).unwrap();
        let prior_version = fixture
            .store
            .roster_entry(key)
            .unwrap()
            .unwrap()
            .roster_version;
        let assignment =
            crate::cli::remote_pair::remote_profile(&profile, &fixture.path, Class::Phone)
                .unwrap()
                .unwrap();
        let window = fixture
            .store
            .remote_pair_open(RemotePairOpen {
                own: fixture.local.public(),
                confirmer,
                confirmer_generation: generation,
                session_id: "profile-test",
                device: key,
                class: Class::Phone,
                profile: Some(assignment),
                id: [1; 16],
            })
            .unwrap()
            .ok()
            .unwrap();
        crate::cli::remote_pair::stage_peer(
            &profile,
            &fixture.path,
            crate::cli::remote_pair::ProfilePeer {
                key,
                name: "Phone",
                class: Class::Phone,
                profile: window.profile.as_ref().expect("configured group"),
                window: window.wire,
            },
        )
        .unwrap();
        let read = || {
            serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&profile).unwrap())
                .unwrap()
        };
        let staged = read();
        assert!(
            staged["peers"][0].get("expose_profile").is_none(),
            "the proposed entry must not authorize anything while staged"
        );
        assert_eq!(staged["peers"][0]["remote_pairing_pending"]["version"], 1);
        if case == "after_commit" {
            fixture
                .store
                .remote_pair_claim(window.wire, "owner")
                .unwrap();
            fixture
                .store
                .remote_pair_consume(window.wire, "owner")
                .unwrap();
            let attempt = wire::Attempt {
                window: window.wire,
                transcript_hash: [8; 32],
            };
            fixture
                .store
                .remote_pair_record_transcript(attempt, "owner")
                .unwrap();
            let live = tokio_util::sync::CancellationToken::new();
            assert_eq!(
                fixture
                    .store
                    .remote_pair_grant(RemotePairGrant {
                        window: &window,
                        owner: "owner",
                        authenticated_key: key,
                        profile: window.profile.as_ref(),
                        transcript: &attempt.transcript_hash,
                        attestation: None,
                        cancelled: &live,
                        control_ended: &live,
                        session_id: &window.session_id,
                        profile_pending: true,
                        stored_device: None,
                    })
                    .unwrap(),
                Ok(())
            );
            assert!(!fixture.store.remote_pair_has_receipt(key).unwrap());
        } else if case == "missing_window" {
            rusqlite::Connection::open(&fixture.path)
                .unwrap()
                .execute("DELETE FROM remote_pair_windows", [])
                .unwrap();
        }
        let recovered =
            crate::remote_pair_runtime::recover_profile(&fixture.store, &profile, &fixture.path)
                .unwrap();
        let recovered: serde_json::Value = serde_json::from_str(&recovered).unwrap();
        let mut expected = original.clone();
        if case == "after_commit" {
            expected["expose_profile"] = serde_json::json!("mobile");
        }
        assert_eq!(recovered["peers"][0], expected, "{case}");
        assert_eq!(
            fixture
                .store
                .roster_entry(key)
                .unwrap()
                .unwrap()
                .roster_version,
            prior_version + u64::from(case == "after_commit")
        );
        assert_eq!(
            fixture.store.remote_pair_has_receipt(key).unwrap(),
            case == "after_commit"
        );
    }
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
                cancelled: &cancellation,
                control_ended: &cancellation,
                session_id: &row.session_id,
                profile_pending: false,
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
    assert!(
        fixture
            .store
            .devices_metadata_many(&[fixture.phone])
            .unwrap()[0]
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
