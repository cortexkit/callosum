use super::*;
use crate::fixture::Fixture;

const ED: &str = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

fn binding(f: &Fixture) -> String {
    f.store.qr_account_binding().unwrap().unwrap()
}

fn snapshot(f: &Fixture, binding: Option<&str>) {
    try_snapshot(f, binding).unwrap();
}

fn try_snapshot(f: &Fixture, binding: Option<&str>) -> Result<(), StoreError> {
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(f.phone, &[], None, None, false)],
            2,
            &[(f.phone, "linux")],
            &[(f.phone, "Office computer")],
            binding,
            &[(f.phone, ED)],
        )
        .map(drop)
}

fn stored_keys(f: &Fixture) -> i64 {
    f.store
        .store
        .with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM rdv_registry_approval_keys", [], |r| {
                r.get(0)
            })
        })
        .unwrap()
}

#[test]
fn registry_row_write_skips_card_projection_without_an_approval_listener() {
    use rusqlite::hooks::AuthAction;

    let f = Fixture::new();
    let binding = binding(&f);
    snapshot(&f, Some(&binding));
    let scans = prepared_actions(
        &f.store,
        |action| {
            matches!(
                action,
                AuthAction::Read {
                    table_name: "rdv_own_registry_name",
                    column_name: "name",
                    ..
                }
            )
        },
        || {
            f.store
                .rdv_apply_authoritative_registry_row_bound(
                    (f.phone, &[], None, None, false),
                    3,
                    Some("linux"),
                    Some("Renamed computer"),
                    Some(&binding),
                    Some(ED),
                    None,
                )
                .unwrap();
        },
    );
    assert_eq!(
        scans, 0,
        "an idle write should not read the account-wide own-name projection"
    );
    assert_eq!(
        rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
            .unwrap()
            .unwrap()
            .name,
        "Renamed computer"
    );
}

#[test]
fn snapshot_fills_legacy_keyless_row_and_bound_delta_updates_the_card() {
    let f = Fixture::new();
    let binding = binding(&f);
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .is_none());
    snapshot(&f, Some(&binding));
    let card = rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .unwrap();
    assert_eq!(card.ed25519_pubkey_hex, ED);
    assert_eq!(card.name, "Office computer");
    assert_eq!(card.platform, "linux");
    // An older list doesn't say who serves, and there it may well be a computer.
    assert!(card.is_computer());
    f.store
        .rdv_apply_authoritative_registry_row_bound(
            (f.phone, &[], None, None, false),
            3,
            Some("windows"),
            Some("Renamed computer"),
            Some(&binding),
            Some(ED),
            None,
        )
        .unwrap();
    let card = rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .unwrap();
    assert_eq!(card.name, "Renamed computer");
    assert_eq!(card.platform, "windows");
    f.store
        .rdv_apply_authoritative_registry_row_bound(
            (f.phone, &[], None, None, false),
            4,
            Some("linux"),
            Some("Malformed companion"),
            Some(&binding),
            Some("malformed"),
            None,
        )
        .unwrap();
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .is_none());
}

#[test]
fn unbound_other_account_or_changed_signing_identity_never_supply_a_card() {
    let f = Fixture::new();
    let original = binding(&f);
    snapshot(&f, None);
    assert_eq!(stored_keys(&f), 0);
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &original)
        .unwrap()
        .is_none());
    assert!(try_snapshot(&f, Some("unverified-other-account")).is_err());
    assert_eq!(stored_keys(&f), 0);
    snapshot(&f, Some(&original));
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &original)
        .unwrap()
        .is_some());
    f.change_account("account-a", "22");
    let changed = binding(&f);
    assert_ne!(changed, original);
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &original)
        .unwrap()
        .is_none());
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &changed)
        .unwrap()
        .is_none());
    snapshot(&f, Some(&changed));
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &changed)
        .unwrap()
        .is_some());
    f.change_account("account-b", "22");
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &changed)
        .unwrap()
        .is_none());
}

#[test]
fn removed_delta_snapshot_omission_and_tombstone_clear_companion_keys() {
    let f = Fixture::new();
    let binding = binding(&f);
    snapshot(&f, Some(&binding));
    f.store.rdv_withdraw_registry_peer(f.phone).unwrap();
    assert_eq!(stored_keys(&f), 0);
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .is_none());
    snapshot(&f, Some(&binding));
    f.store
        .rdv_apply_authoritative_registry_snapshot_bound(&[], 3, &[], &[], Some(&binding), &[])
        .unwrap();
    assert_eq!(stored_keys(&f), 0);
    snapshot(&f, Some(&binding));
    f.store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: f.phone.to_hex(),
            enrollment_id: "retired".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    assert_eq!(stored_keys(&f), 0);
    assert!(rdv_cli_registry_removal_card(&f.path, f.phone, &binding)
        .unwrap()
        .is_none());
    snapshot(&f, Some(&binding));
    assert_eq!(
        stored_keys(&f),
        0,
        "a still-tombstoned row must not regain code keys"
    );
}

#[test]
fn account_device_list_reads_bound_signed_list_and_filters_removed() {
    let f = Fixture::new();
    let binding = binding(&f);
    let own = f.local.public();
    let other = f.phone;
    f.store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[
                (own, &[], None, None, false),
                (other, &[], None, None, false),
            ],
            2,
            &[(other, "linux")],
            &[(own, "Own\u{200b} computer"), (other, "Other computer")],
            Some(&binding),
            &[],
            Some(own),
            None,
        )
        .unwrap();

    let list = rdv_cli_registry_account_devices(&f.path).unwrap();
    assert!(list.signed_in && list.synced);
    assert_eq!(list.devices.len(), 2);
    let own_row = list.devices.iter().find(|d| d.public_key == own).unwrap();
    assert!(own_row.this_computer);
    assert_eq!(own_row.name.as_deref(), Some("Own\u{200b} computer"));
    assert_eq!(own_row.platform, std::env::consts::OS);
    let other_row = list.devices.iter().find(|d| d.public_key == other).unwrap();
    assert!(!other_row.this_computer);
    assert_eq!(other_row.platform, "linux");

    f.store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: other.to_hex(),
            enrollment_id: "retired".into(),
            generation: DecimalString::from(1),
            supersession_generation: None,
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    let list = rdv_cli_registry_account_devices(&f.path).unwrap();
    assert_eq!(list.devices.len(), 1, "tombstoned device omitted: {list:?}");
    assert_eq!(list.devices[0].public_key, own);

    f.clear_account_binding();
    let list = rdv_cli_registry_account_devices(&f.path).unwrap();
    assert!(!list.signed_in);
    assert!(list.devices.is_empty());
}
