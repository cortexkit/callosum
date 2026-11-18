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
    assert!(fixture
        .store
        .remote_pair_end(&first, None, RefusalCode::Expired, true)
        .unwrap());
    let second = open(&fixture, c, generation, 2).ok().unwrap();
    assert!(second.wire.generation > first.wire.generation);
    assert!(fixture
        .store
        .remote_pair_end(&second, Some(&[1; 32]), RefusalCode::Declined, true)
        .unwrap());
    for sequence in 3..=6 {
        let _ = open(&fixture, c, generation, sequence).ok().unwrap();
        fixture.store.remote_pair_recover().unwrap();
    }
    assert!(
        matches!(open(&fixture, c, generation, 7), Err(wire::OpenRefusal::HourlyLimit(retry)) if retry.seconds() > 0)
    );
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
            target_key: *fixture.local.public().as_bytes()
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
