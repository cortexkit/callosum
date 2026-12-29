use super::*;
use crate::fixture::Fixture;
use crate::store::{introduce_test_support, PairingAllows};
use rusqlite::params;

const COUNTER: u64 = 7;

fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

fn approval_key() -> [u8; 65] {
    p256::ecdsa::SigningKey::from_slice(&[21; 32])
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn add_device(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    class: Option<&str>,
    provenance: &str,
    build: Option<&str>,
) {
    conn.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                             device_class, ceremony_counter, build_class)
         VALUES (?1, ?2, 1, '0', ?3, ?4, ?5)",
        params![
            peer.to_hex(),
            provenance,
            class,
            sql_integer(COUNTER).unwrap(),
            build
        ],
    )
    .unwrap();
}

fn active_phone(conn: &rusqlite::Connection, phone: PublicKey) {
    add_device(
        conn,
        phone,
        Some("phone"),
        "local_verified",
        Some("production"),
    );
}

fn set_consent(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    pairing: &str,
    bytes: &[u8],
    source: &str,
) {
    conn.execute(
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source)
         VALUES (?1, ?2, ?3, 0, ?4)
         ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE SET
         public_key = excluded.public_key, source = excluded.source",
        params![peer.to_hex(), pairing, bytes, source],
    )
    .unwrap();
}

#[test]
fn phone_management_classifies_each_current_target_by_key_and_pairing() {
    use ApprovalCapability::{CanApprove, CannotApprove, Unavailable};

    let introduced = key(16);
    let rig = introduce_test_support::Rig::new(&[introduced]);
    let generation = rig.pair_by_code(
        introduced,
        &introduce_test_support::machine(4),
        PairingAllows {
            remote_pairing: false,
            introductions: false,
        },
    );
    let f = &rig.fixture;
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let pairing = format!("{}:{COUNTER}", f.store.incarnation());
    let caller = f.phone;
    active_phone(&conn, caller);
    let vaulted = key(24);
    active_phone(&conn, vaulted);
    set_consent(&conn, vaulted, &pairing, &approval_key(), "self");
    conn.execute(
        "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
         VALUES (?1, ?2, ?3, 1)",
        params![vaulted.to_hex(), sql_integer(COUNTER).unwrap(), key(25).to_hex()],
    )
    .unwrap();

    let cases = [
        (key(1), Some("phone"), None, Some("self"), CannotApprove),
        (
            key(2),
            Some("phone"),
            Some("production"),
            None,
            CannotApprove,
        ),
        (key(3), Some("app"), None, Some("vouched"), CanApprove),
        (key(4), Some("app"), None, Some("self"), CannotApprove),
        (key(5), Some("computer"), None, None, CanApprove),
        (key(6), Some("computer"), None, None, CanApprove),
        (key(7), Some("computer"), None, None, CanApprove),
        (key(8), Some("computer"), None, None, CannotApprove),
        (key(9), Some("computer"), None, None, CannotApprove),
        (key(10), Some("sim"), None, None, CannotApprove),
        (key(11), None, None, None, Unavailable),
        (key(12), Some("app"), None, Some("vouched"), Unavailable),
    ];
    for (peer, class, build, source, _) in cases {
        add_device(&conn, peer, class, "local_verified", build);
        if let Some(source) = source {
            let bytes = if peer == key(12) {
                [0; 65]
            } else {
                approval_key()
            };
            set_consent(&conn, peer, &pairing, &bytes, source);
        }
    }
    for (peer, generation, phone, app, computer) in [
        (key(5), COUNTER, true, false, false),
        (key(6), COUNTER, false, true, false),
        (key(7), COUNTER, false, false, true),
        (key(8), COUNTER - 1, true, true, true),
    ] {
        conn.execute(
            "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![peer.to_hex(), sql_integer(generation).unwrap(), phone, app, computer],
        )
        .unwrap();
    }
    let suspended = key(13);
    add_device(&conn, suspended, Some("app"), "org_suspended", None);
    let removed = key(14);
    add_device(&conn, removed, Some("sim"), "local_revoked", None);
    let org_member = key(15);
    add_device(&conn, org_member, Some("app"), "org_member", None);

    f.clear_account_binding();
    let snapshot = f.store.phone_management_snapshot(caller, COUNTER).unwrap();
    assert_eq!(snapshot.caller, CurrentPhoneStatus::Current);
    assert_eq!(
        snapshot.caller_approval_key,
        Some(PhoneApprovalKeyStatus::Missing)
    );
    let by_key: BTreeMap<_, _> = snapshot
        .devices
        .into_iter()
        .map(|device| (device.pairing.key, device))
        .collect();
    assert_eq!(by_key[&caller].pairing.pairing_id, pairing);
    assert_eq!(by_key[&vaulted].pairing.pairing_id, pairing);
    assert_eq!(by_key[&vaulted].approval, CanApprove);
    assert_eq!(by_key[&caller].approval, CannotApprove);
    assert!(by_key.contains_key(&org_member));
    assert!(!by_key.contains_key(&removed));
    assert!(!by_key.contains_key(&suspended));
    assert_eq!(by_key[&introduced].pairing.ceremony_counter, generation);
    assert_eq!(by_key[&introduced].introduction_eligible, Some(true));
    assert_eq!(by_key[&key(6)].introduction_eligible, Some(false));
    for (peer, class, _, _, expected) in cases {
        let row = &by_key[&peer];
        assert_eq!(row.pairing.pairing_id, pairing);
        assert_eq!(row.pairing.class.map(DeviceClass::as_str), class);
        assert_eq!(row.approval, expected, "{}", peer.fingerprint());
    }

    // Neither account visibility nor opting in is necessary for the classifier.
    assert!(!f.store.presence_candidates(Some(vaulted)).unwrap()[0].opted_in);
    assert!(!f.store.presence_candidates(Some(key(3))).unwrap()[0].opted_in);
    let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).unwrap();
    for (peer, expected) in [(caller, CannotApprove), (vaulted, CanApprove)] {
        let row = current_device_conn(&tx, f.store.incarnation(), peer)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.key, peer,
            "equal pairing IDs must not select another key"
        );
        assert_eq!(
            approval_capability_conn(&tx, f.store.incarnation(), &row),
            expected
        );
    }
}

#[test]
fn phone_management_separates_holds_pairing_changes_and_key_read_errors() {
    use CurrentPhoneStatus::{Current, NotCurrent, PairingChanged};
    use PhoneApprovalKeyStatus::{Missing, Registered, Unreadable};

    let f = Fixture::new();
    let conn = rusqlite::Connection::open(&f.path).unwrap();
    let caller = f.phone;
    let hex = caller.to_hex();
    active_phone(&conn, caller);
    let snapshot = || f.store.phone_management_snapshot(caller, COUNTER).unwrap();
    let pairing = snapshot().devices[0].pairing.pairing_id.clone();

    conn.execute(
        "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
         VALUES (?1, ?2, ?3, 1)",
        params![hex, sql_integer(COUNTER).unwrap(), key(25).to_hex()],
    )
    .unwrap();
    assert_eq!(
        f.store.remote_pair_vault_hold(caller).unwrap(),
        Some(COUNTER)
    );
    assert_eq!(f.store.current_phone(caller, COUNTER).unwrap(), Current);
    let valid_key = approval_key();
    set_consent(
        &conn,
        caller,
        &format!("{}:{}", f.store.incarnation(), COUNTER - 1),
        &valid_key,
        "self",
    );
    conn.execute(
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
         VALUES (?1, ?2, ?3, 0)",
        params![
            consent_key::LOCAL_DESKTOP_OWNER,
            consent_key::LOCAL_DESKTOP_SLOT,
            &valid_key[..]
        ],
    )
    .unwrap();
    assert_eq!(snapshot().caller_approval_key, Some(Missing));
    set_consent(&conn, caller, &pairing, &valid_key, "vouched");
    assert_eq!(snapshot().caller_approval_key, Some(Missing));
    set_consent(&conn, caller, &pairing, &valid_key, "self");
    assert_eq!(snapshot().caller_approval_key, Some(Registered));
    set_consent(&conn, caller, &pairing, &[0; 65], "self");
    conn.execute(
        "UPDATE consent_keys SET tap_public_key = ?2, tap_registered_ms = 0
         WHERE peer_pubkey_hex = ?1",
        params![hex, &valid_key[..]],
    )
    .unwrap();
    assert_eq!(
        snapshot().caller_approval_key,
        Some(Unreadable),
        "a tap key cannot replace the first key"
    );
    let tx = rusqlite::Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).unwrap();
    assert!(consent_key::strong_phone_key_conn(&tx, &hex, &pairing).is_err());
    tx.commit().unwrap();

    conn.execute(
        "INSERT INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms) VALUES (?1, 0)",
        [&hex],
    )
    .unwrap();
    let held = snapshot();
    assert_eq!(held.caller, NotCurrent);
    assert_eq!(held.caller_approval_key, None);
    assert!(held.devices.is_empty());
    assert!(f.store.paired_device_snapshot(caller).unwrap().is_some());
    conn.execute("DELETE FROM trust_restore_unconfirmed", [])
        .unwrap();
    assert_eq!(snapshot().caller, Current);
    assert_eq!(snapshot().devices[0].pairing.pairing_id, pairing);

    conn.execute(
        "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
        [&hex],
    )
    .unwrap();
    let replaced = snapshot();
    assert_eq!(replaced.caller, PairingChanged);
    assert_eq!(replaced.caller_approval_key, None);
    assert_eq!(replaced.devices[0].pairing.ceremony_counter, COUNTER + 1);
    assert_ne!(replaced.devices[0].pairing.pairing_id, pairing);
    assert_eq!(f.store.current_phone(caller, COUNTER + 1).unwrap(), Current);
    assert_eq!(
        f.store
            .phone_management_snapshot(caller, COUNTER + 1)
            .unwrap()
            .caller_approval_key,
        Some(Missing),
    );
}
