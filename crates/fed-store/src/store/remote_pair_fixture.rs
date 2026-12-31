//! A remote pairing up to its grant, for the tests of the store and of the
//! runtime.

use super::*;
use crate::fixture::Fixture;
use fed_core::identity::DeviceKeypair;

pub fn setup_with_device(device: Option<PublicKey>) -> (Fixture, PublicKey, u64) {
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

pub fn unassigned_app_attempt(
    device: Option<PublicKey>,
) -> (Fixture, RemotePairWindow, wire::Hash) {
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
                app: true,
                computer: false,
                one_app: false,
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

pub fn grant_app(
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
            android_proof: None,
            cancelled: &live,
            control_ended: &live,
            session_id: &row.session_id,
            stored_device: Some((fixture.local.public(), "App")),
        })
        .unwrap()
}
