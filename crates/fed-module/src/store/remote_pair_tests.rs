use super::*;
use crate::runtime::qr_pairing_tests::Fixture;
use fed_core::identity::DeviceKeypair;

fn setup() -> (Fixture, PublicKey, u64) {
    let fixture = Fixture::new();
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
    let charge: u64 = writer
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
    let charge: u64 = conn
        .query_row(
            "SELECT COUNT(*) FROM remote_pair_opens WHERE generation = ?1",
            [window.generation.get()],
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
                profile: &window.profile,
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
                        profile: Some(&window.profile),
                        transcript: &attempt.transcript_hash,
                        attestation: None,
                        cancelled: &live,
                        control_ended: &live,
                        session_id: &window.session_id,
                        profile_pending: true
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
                profile: Some(&row.profile),
                transcript: &attempt.transcript_hash,
                attestation: Some(&attestation),
                cancelled: &cancellation,
                control_ended: &cancellation,
                session_id: &row.session_id,
                profile_pending: false,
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
    let restored = FedStore::open(&StorageDescriptor {
        module_id: "restore-pairing-test".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: target.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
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
