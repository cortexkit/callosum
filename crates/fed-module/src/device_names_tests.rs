use super::*;

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::display_safe,
    rdv::{DecimalString, LocalTombstoneRecord},
};
use serde_json::{json, Map, Value};

use crate::{
    devices_read::fixture::InventoryFixture,
    roster::{DeviceClass, LocalTrust, RosterEntry},
    store::{PairedDevice, RosterRetirementOutcome},
};

fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

fn cingulate() -> Principal {
    Principal::Reserved {
        module_id: "cingulate".into(),
    }
}

fn request(params: Value) -> Value {
    json!({"method": OPERATION, "params": params})
}

fn code(outcome: HandlerOutcome) -> String {
    match outcome {
        HandlerOutcome::Error { code, .. } => code,
        other => panic!("expected typed refusal, got {other:?}"),
    }
}

fn reply_value(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        other => panic!("expected reply, got {other:?}"),
    }
}

fn names_object(entries: BTreeMap<String, Value>) -> Value {
    let map: Map<String, Value> = entries.into_iter().collect();
    Value::Object(map)
}

fn reply_with_names(entries: BTreeMap<String, Value>) -> Value {
    json!({"names": names_object(entries)})
}

fn open_store(dir: &std::path::Path) -> Arc<FedStore> {
    std::fs::create_dir_all(dir).unwrap();
    Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    )
}

fn put_stored_name(store: &FedStore, peer: PublicKey, name: String) {
    store
        .edit_device_configuration(move |config| {
            config.devices.retain(|device| device.public_key != peer);
            config.devices.push(PairedDevice {
                public_key: peer,
                name,
                address: None,
                bind_session: format!("test-session-{}", peer.fingerprint()),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
}

/// Seed a verified local pairing row and optionally its class and display name.
/// `roster_upsert` never writes `device_class` on a fresh row (the class is set
/// once by the pairing or class-setting path), so the test sets it in SQLite
/// and reads the row back.
fn seed_device(
    store: &FedStore,
    db_path: &std::path::Path,
    peer: PublicKey,
    class: Option<DeviceClass>,
    name: Option<String>,
) -> RosterEntry {
    let entry = RosterEntry::local(LocalTrust::Verified, 1);
    store.roster_upsert(peer, entry).unwrap();
    if let Some(class) = class {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        conn.execute(
            "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer.to_hex(), class.as_str()],
        )
        .unwrap();
        drop(conn);
    }
    if let Some(name) = name {
        put_stored_name(store, peer, name);
    }
    store.roster_entry(peer).unwrap().unwrap()
}

struct Rig {
    dir: PathBuf,
    db_path: PathBuf,
    store: Arc<FedStore>,
    inventory: InventoryFixture,
}

impl Rig {
    fn new(tag: &str, named_peers: &[(PublicKey, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("{tag}-{}", uuid::Uuid::new_v4()));
        let store = open_store(&dir);
        let db_path = dir.join("store.db");
        let inventory = InventoryFixture::with_named_peers(
            tag,
            named_peers,
            Arc::clone(&store),
            Arc::new(DeviceKeypair::generate().unwrap()),
        );
        Self {
            dir,
            db_path,
            store,
            inventory,
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.inventory.shared.shutdown.cancel();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn devices_read_inventory(rig: &Rig) -> Value {
    match crate::devices_read::handle_value(
        Some(&rig.inventory.runtime),
        Some(&Principal::Direct),
        &json!({"method": crate::DEVICES_READ_OPERATION, "params": {}}),
        None,
        Some(Vec::new()),
    )
    .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        other => panic!("expected devices_read reply, got {other:?}"),
    }
}

/// Expected `device_names` map computed independently from `devices_read` rows:
/// every currently verified device that `devices_read` shows with a name that
/// survives `display_safe`, is not blank and is not just its fingerprint.
fn expected_from_devices_read(inventory: &Value) -> BTreeMap<String, Value> {
    let mut expected = BTreeMap::new();
    for row in inventory["devices"].as_array().unwrap() {
        if row["trust"] != "verified" {
            continue;
        }
        let fingerprint = row["fingerprint"].as_str().unwrap().to_owned();
        let name = display_safe(row["name"].as_str().unwrap());
        if name.trim().is_empty() || name == fingerprint {
            continue;
        }
        expected.insert(
            fingerprint,
            json!({
                "name": name,
                "class": row["device_class"].as_str().unwrap(),
            }),
        );
    }
    expected
}

#[tokio::test]
async fn device_names_refuses_every_other_caller_before_reading_params() {
    let rig = Rig::new("device-names-callers", &[]);
    let fp = key(2).fingerprint();
    let bodies = [
        request(json!({"fingerprints": [fp]})),
        request(json!({"fingerprints": []})),
        request(json!(null)),
        json!({"method": OPERATION}),
        json!({"method": OPERATION, "principal": "direct", "params": {"fingerprints": [fp]}}),
        json!({"method": OPERATION, "principal": "cingulate", "params": {"fingerprints": []}}),
    ];
    for caller in [
        None,
        Some(Principal::Direct),
        Some(Principal::Unverified),
        Some(Principal::Reserved {
            module_id: "prefrontal".into(),
        }),
        Some(Principal::Reserved {
            module_id: "claustrum".into(),
        }),
        Some(Principal::Reserved {
            module_id: "ck".into(),
        }),
        Some(Principal::Reserved {
            module_id: "cingulate ".into(),
        }),
        Some(Principal::Reserved {
            module_id: "Cingulate".into(),
        }),
    ] {
        for body in &bodies {
            assert_eq!(
                code(handle_value(Arc::clone(&rig.store), caller.as_ref(), body).await),
                "fed_not_authorized",
                "caller {caller:?} must be refused before params"
            );
        }
    }
}

#[tokio::test]
async fn device_names_validates_fingerprints_bounds_and_hex_alphabet() {
    let rig = Rig::new("device-names-params", &[]);
    let peer = key(2);
    seed_device(
        &rig.store,
        &rig.db_path,
        peer,
        Some(DeviceClass::Phone),
        Some("Pocket".into()),
    );
    let fp = peer.fingerprint();
    let caller = cingulate();

    let one = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": [fp]})),
        )
        .await,
    );
    let mut expected_one = BTreeMap::new();
    expected_one.insert(fp.clone(), json!({"name": "Pocket", "class": "phone"}));
    assert_eq!(one, reply_with_names(expected_one));

    // Duplicates are accepted and produce one row each.
    for count in [2, 100] {
        let repeated = vec![fp.clone(); count];
        let reply = reply_value(
            handle_value(
                Arc::clone(&rig.store),
                Some(&caller),
                &request(json!({"fingerprints": repeated})),
            )
            .await,
        );
        assert_eq!(reply, one, "{count} duplicate fingerprints");
    }

    let hundred_distinct: Vec<String> = (0..100).map(|index| format!("{index:032x}")).collect();
    let distinct_reply = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": hundred_distinct})),
        )
        .await,
    );
    assert_eq!(distinct_reply, json!({"names": {}}));

    // Full lowercase hex alphabet is accepted, and a paired device not
    // requested is never volunteered.
    let all_hex = "0123456789abcdef0123456789abcdef";
    let hex_reply = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": [all_hex, fp]})),
        )
        .await,
    );
    assert_eq!(hex_reply, one);

    let many: Vec<String> = (0..101).map(|index| format!("{index:032x}")).collect();
    for invalid in [
        json!({}),
        json!({"fingerprints": []}),
        json!({"fingerprints": many}),
        json!({"fingerprints": null}),
        json!({"fingerprints": "ab"}),
        json!({"fingerprints": [1]}),
        json!({"fingerprints": [null]}),
        json!({"fingerprints": [fp], "extra": true}),
        json!({"fingerprints": [fp.to_uppercase()]}),
        json!({"fingerprints": ["ab".repeat(15) + "a"]}),
        json!({"fingerprints": ["a".repeat(31)]}),
        json!({"fingerprints": ["a".repeat(33)]}),
        json!({"fingerprints": ["a".repeat(64)]}),
        json!({"fingerprints": [""]}),
        json!({"fingerprints": ["g".repeat(32)]}),
        json!({"fingerprints": [format!("0x{}", "a".repeat(30))]}),
        json!({"fingerprints": [["a".repeat(32)]]}),
        Value::Null,
        json!([]),
        json!(["ab".repeat(16)]),
        json!([[fp.clone()]]),
        json!("fingerprints"),
    ] {
        assert_eq!(
            code(
                handle_value(
                    Arc::clone(&rig.store),
                    Some(&caller),
                    &request(invalid.clone()),
                )
                .await,
            ),
            "fed_bad_request",
            "params {invalid} must be refused"
        );
    }

    for body in [
        json!({"method": OPERATION}),
        json!({"method": "callosum.device_names_read", "params": {"fingerprints": [fp]}}),
        json!({"method": "callosum.devices_read", "params": {"fingerprints": [fp]}}),
    ] {
        assert_eq!(
            code(handle_value(Arc::clone(&rig.store), Some(&caller), &body).await),
            "fed_bad_request"
        );
    }
}

#[tokio::test]
async fn device_names_matches_devices_read_and_forgets_unpaired_devices() {
    let phone = key(2);
    let app = key(3);
    let computer = key(4);
    let sim = key(5);
    let unclassified = key(6);
    let fingerprint_named = key(7);
    let invisible_named = key(8);
    let roster_only = key(9);
    let never_paired = key(10);
    let config_only_pending = key(11);
    let revoked = key(12);
    let tombstoned = key(13);
    let config_only_unlisted = key(14);

    let phone_name = "Ada\u{200b}'s iPhone";
    let app_name = "Desk app";
    let computer_name = "Studio\u{200b} Desk";
    let sim_name = "Spare SIM";
    let unclassified_name = "Mystery Box";
    let fingerprint_text = fingerprint_named.fingerprint();
    let invisible_text = "\u{200b}";
    let revoked_name = "Revoked phone";
    let tombstoned_name = "Retired phone";

    let profile_peers = [
        (phone, phone_name),
        (app, app_name),
        (computer, computer_name),
        (sim, sim_name),
        (unclassified, unclassified_name),
        (fingerprint_named, fingerprint_text.as_str()),
        (invisible_named, invisible_text),
        (revoked, revoked_name),
        (tombstoned, tombstoned_name),
    ];
    let rig = Rig::new("device-names-inventory", &profile_peers);

    let mut stored_entries = vec![
        (
            phone,
            seed_device(
                &rig.store,
                &rig.db_path,
                phone,
                Some(DeviceClass::Phone),
                Some(phone_name.into()),
            ),
        ),
        (
            app,
            seed_device(
                &rig.store,
                &rig.db_path,
                app,
                Some(DeviceClass::App),
                Some(app_name.into()),
            ),
        ),
        (
            computer,
            seed_device(
                &rig.store,
                &rig.db_path,
                computer,
                Some(DeviceClass::Computer),
                Some(computer_name.into()),
            ),
        ),
        (
            sim,
            seed_device(
                &rig.store,
                &rig.db_path,
                sim,
                Some(DeviceClass::Sim),
                Some(sim_name.into()),
            ),
        ),
        (
            unclassified,
            seed_device(
                &rig.store,
                &rig.db_path,
                unclassified,
                None,
                Some(unclassified_name.into()),
            ),
        ),
        (
            fingerprint_named,
            seed_device(
                &rig.store,
                &rig.db_path,
                fingerprint_named,
                Some(DeviceClass::Phone),
                Some(fingerprint_text.clone()),
            ),
        ),
        (
            invisible_named,
            seed_device(
                &rig.store,
                &rig.db_path,
                invisible_named,
                Some(DeviceClass::Phone),
                Some(invisible_text.into()),
            ),
        ),
        // Verified on the roster but with no `paired_devices` row: `devices_read`
        // shows its fingerprint, which is not a name to serve.
        (
            roster_only,
            seed_device(
                &rig.store,
                &rig.db_path,
                roster_only,
                Some(DeviceClass::Phone),
                None,
            ),
        ),
        (revoked, {
            seed_device(
                &rig.store,
                &rig.db_path,
                revoked,
                Some(DeviceClass::Phone),
                Some(revoked_name.into()),
            );
            rig.store
                .roster_upsert(revoked, RosterEntry::local(LocalTrust::Revoked, 2))
                .unwrap()
        }),
        (
            tombstoned,
            seed_device(
                &rig.store,
                &rig.db_path,
                tombstoned,
                Some(DeviceClass::Phone),
                Some(tombstoned_name.into()),
            ),
        ),
    ];
    for (peer, entry) in &stored_entries {
        rig.inventory
            .runtime
            .publish_roster_entry_startup(*peer, entry.clone());
    }

    // Unverified row with a config entry: `devices_read` skips a pending row
    // with no class, and it is not paired now.
    let pending = RosterEntry::local(LocalTrust::Pending, 1);
    let pending_stored = rig
        .store
        .roster_upsert(config_only_pending, pending)
        .unwrap();
    rig.inventory
        .runtime
        .publish_roster_entry_startup(config_only_pending, pending_stored);
    put_stored_name(&rig.store, config_only_pending, "Configured only".into());
    // A config entry with no roster row at all is not paired either.
    put_stored_name(&rig.store, config_only_unlisted, "Config row only".into());

    // Durable tombstone overrides the still-verified roster row.
    rig.store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: tombstoned.to_hex(),
            enrollment_id: "enrollment-1".into(),
            generation: DecimalString::new("1".to_owned()).unwrap(),
            supersession_generation: Some(DecimalString::new("1".to_owned()).unwrap()),
            issued_at_ms: DecimalString::new("1000".to_owned()).unwrap(),
        })
        .unwrap();

    let requested: Vec<String> = [
        phone,
        app,
        computer,
        sim,
        unclassified,
        fingerprint_named,
        invisible_named,
        roster_only,
        never_paired,
        config_only_pending,
        config_only_unlisted,
        revoked,
        tombstoned,
    ]
    .iter()
    .map(|peer| peer.fingerprint())
    .collect();

    let caller = cingulate();
    let inventory = devices_read_inventory(&rig).await;
    let expected = expected_from_devices_read(&inventory);
    assert_eq!(
        expected.len(),
        5,
        "only the five named, verified devices have display names: {inventory}"
    );
    let expected_value = reply_with_names(expected);
    let reply = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": requested.clone()})),
        )
        .await,
    );
    assert_eq!(reply, expected_value, "names must match devices_read");

    let names = reply["names"].as_object().unwrap();
    assert_eq!(
        names[&phone.fingerprint()],
        json!({"name": "Ada's iPhone", "class": "phone"})
    );
    assert_eq!(
        names[&app.fingerprint()],
        json!({"name": "Desk app", "class": "app"})
    );
    assert_eq!(
        names[&computer.fingerprint()],
        json!({"name": "Studio Desk", "class": "computer"})
    );
    assert_eq!(
        names[&sim.fingerprint()],
        json!({"name": "Spare SIM", "class": "sim"})
    );
    assert_eq!(
        names[&unclassified.fingerprint()],
        json!({"name": "Mystery Box", "class": "unknown"})
    );
    for absent in [
        fingerprint_named,
        invisible_named,
        roster_only,
        never_paired,
        config_only_pending,
        config_only_unlisted,
        revoked,
        tombstoned,
    ] {
        assert!(
            !names.contains_key(&absent.fingerprint()),
            "device {absent:?} must be omitted"
        );
    }

    // A paired device that was not asked for is not included.
    let mut just_app = BTreeMap::new();
    just_app.insert(
        app.fingerprint(),
        json!({"name": "Desk app", "class": "app"}),
    );
    let filtered = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": [app.fingerprint()]})),
        )
        .await,
    );
    assert_eq!(filtered, reply_with_names(just_app));

    // Unpair the phone through the production store path: it disappears from
    // the next read while the other paired devices stay.
    assert_eq!(
        crate::store::rdv_cli_unpair_device(&rig.db_path, phone).unwrap(),
        RosterRetirementOutcome::Retired
    );
    assert!(rig.store.roster_entry(phone).unwrap().is_none());
    assert!(rig.store.paired_device_name(phone).unwrap().is_none());
    let phone_before = stored_entries.remove(0);
    assert_eq!(phone_before.0, phone);
    let mut revoked_after_unpair =
        RosterEntry::local(LocalTrust::Revoked, phone_before.1.roster_version + 1);
    revoked_after_unpair.device_class = Some(DeviceClass::Phone);
    rig.inventory
        .runtime
        .publish_roster_entry_startup(phone, revoked_after_unpair);

    let after_inventory = devices_read_inventory(&rig).await;
    let after_expected = expected_from_devices_read(&after_inventory);
    assert_eq!(after_expected.len(), 4);
    let after_expected_value = reply_with_names(after_expected);
    let after_reply = reply_value(
        handle_value(
            Arc::clone(&rig.store),
            Some(&caller),
            &request(json!({"fingerprints": requested})),
        )
        .await,
    );
    assert_eq!(after_reply, after_expected_value);
    assert!(!after_reply["names"]
        .as_object()
        .unwrap()
        .contains_key(&phone.fingerprint()));
}

#[tokio::test]
async fn device_names_maps_store_and_blocking_failures_to_target_unavailable() {
    let rig = Rig::new("device-names-store-errors", &[]);
    let peer = key(2);
    seed_device(
        &rig.store,
        &rig.db_path,
        peer,
        Some(DeviceClass::Phone),
        Some("Pocket".into()),
    );
    let caller = cingulate();
    let body = request(json!({"fingerprints": [peer.fingerprint()]}));

    crate::blocking::fault::arm_panic("device names read");
    assert_eq!(
        code(handle_value(Arc::clone(&rig.store), Some(&caller), &body).await),
        "fed_target_unavailable"
    );

    let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
    conn.execute(
        "ALTER TABLE paired_devices RENAME TO unavailable_paired_devices",
        [],
    )
    .unwrap();
    drop(conn);

    // Even with a broken store, an unauthorized caller gets the policy refusal.
    assert_eq!(
        code(handle_value(Arc::clone(&rig.store), Some(&Principal::Direct), &body).await),
        "fed_not_authorized"
    );
    assert_eq!(
        code(handle_value(Arc::clone(&rig.store), Some(&caller), &body).await),
        "fed_target_unavailable"
    );

    let conn = rusqlite::Connection::open(&rig.db_path).unwrap();
    conn.execute(
        "ALTER TABLE unavailable_paired_devices RENAME TO paired_devices",
        [],
    )
    .unwrap();
    drop(conn);
    let recovered = reply_value(handle_value(Arc::clone(&rig.store), Some(&caller), &body).await);
    assert_eq!(recovered["names"][peer.fingerprint()]["name"], "Pocket");
}

#[test]
fn device_names_is_in_never_federate_operations() {
    assert!(crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&OPERATION));
}

async fn record_ok(
    store: &Arc<FedStore>,
    cases: &mut Vec<Value>,
    name: &str,
    caller_label: &str,
    value: Value,
    expected: Value,
) {
    let outcome = handle_value(Arc::clone(store), Some(&cingulate()), &value).await;
    let reply = reply_value(outcome);
    assert_eq!(reply, expected, "{name}");
    cases.push(json!({
        "name": name,
        "caller": caller_label,
        "request": value,
        "reply": reply,
    }));
}

async fn record_refusal(
    store: &Arc<FedStore>,
    cases: &mut Vec<Value>,
    name: &str,
    caller_label: &str,
    caller: Option<Principal>,
    value: Value,
    expected_code: &str,
) {
    let outcome = handle_value(Arc::clone(store), caller.as_ref(), &value).await;
    let HandlerOutcome::Error { code, message } = outcome else {
        panic!("expected refusal {expected_code} for {name}, got {outcome:?}")
    };
    assert_eq!(code, expected_code, "{name}");
    cases.push(json!({
        "name": name,
        "caller": caller_label,
        "request": value,
        "error": {"code": code, "message": message},
    }));
}

#[tokio::test]
async fn device_names_vectors_match_production() {
    let dir = std::env::temp_dir().join(format!("device-names-vectors-{}", uuid::Uuid::new_v4()));
    let store = open_store(&dir);
    let db_path = dir.join("store.db");

    let phone = key(2);
    let app = key(3);
    let computer = key(4);
    let sim = key(5);
    let unclassified = key(6);
    let fingerprint_named = key(7);
    let unknown_fingerprint = key(99).fingerprint();

    seed_device(
        &store,
        &db_path,
        phone,
        Some(DeviceClass::Phone),
        Some("Ada\u{200b}'s iPhone".into()),
    );
    seed_device(
        &store,
        &db_path,
        app,
        Some(DeviceClass::App),
        Some("Desk app".into()),
    );
    seed_device(
        &store,
        &db_path,
        computer,
        Some(DeviceClass::Computer),
        Some("Studio\u{200b} Desk".into()),
    );
    seed_device(
        &store,
        &db_path,
        sim,
        Some(DeviceClass::Sim),
        Some("Spare SIM".into()),
    );
    seed_device(
        &store,
        &db_path,
        unclassified,
        None,
        Some("Mystery Box".into()),
    );
    let fingerprint_text = fingerprint_named.fingerprint();
    seed_device(
        &store,
        &db_path,
        fingerprint_named,
        Some(DeviceClass::Phone),
        Some(fingerprint_text.clone()),
    );

    let phone_fp = phone.fingerprint();
    let app_fp = app.fingerprint();
    let computer_fp = computer.fingerprint();
    let sim_fp = sim.fingerprint();
    let unclassified_fp = unclassified.fingerprint();
    let cingulate_label = "reserved:cingulate";
    let mut cases = Vec::new();

    let mut first_names = BTreeMap::new();
    first_names.insert(
        phone_fp.clone(),
        json!({"name": "Ada's iPhone", "class": "phone"}),
    );
    first_names.insert(app_fp.clone(), json!({"name": "Desk app", "class": "app"}));
    first_names.insert(
        computer_fp.clone(),
        json!({"name": "Studio Desk", "class": "computer"}),
    );
    record_ok(
        &store,
        &mut cases,
        "named_devices",
        cingulate_label,
        request(json!({"fingerprints": [phone_fp, app_fp, computer_fp, unknown_fingerprint]})),
        reply_with_names(first_names),
    )
    .await;

    let mut class_names = BTreeMap::new();
    class_names.insert(sim_fp.clone(), json!({"name": "Spare SIM", "class": "sim"}));
    class_names.insert(
        unclassified_fp.clone(),
        json!({"name": "Mystery Box", "class": "unknown"}),
    );
    record_ok(
        &store,
        &mut cases,
        "classes_and_unnamed",
        cingulate_label,
        request(json!({"fingerprints": [sim_fp, unclassified_fp, fingerprint_text]})),
        reply_with_names(class_names),
    )
    .await;

    for (name, label, caller, params, refusal_code) in [
        (
            "direct_caller_refused",
            "direct",
            Some(Principal::Direct),
            json!({"fingerprints": [phone.fingerprint()]}),
            "fed_not_authorized",
        ),
        (
            "other_module_refused",
            "reserved:prefrontal",
            Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
            json!({"fingerprints": [phone.fingerprint()]}),
            "fed_not_authorized",
        ),
        (
            "unverified_caller_refused",
            "unverified",
            Some(Principal::Unverified),
            json!({"fingerprints": [phone.fingerprint()]}),
            "fed_not_authorized",
        ),
        (
            "unstamped_caller_refused",
            "unstamped",
            None,
            json!({"fingerprints": [phone.fingerprint()]}),
            "fed_not_authorized",
        ),
        (
            "caller_refused_before_params",
            "direct",
            Some(Principal::Direct),
            json!({"fingerprints": []}),
            "fed_not_authorized",
        ),
        (
            "empty_fingerprints_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": []}),
            "fed_bad_request",
        ),
        (
            "too_many_fingerprints_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": vec![phone.fingerprint(); 101]}),
            "fed_bad_request",
        ),
        (
            "extra_param_member_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": [phone.fingerprint()], "extra": true}),
            "fed_bad_request",
        ),
        (
            "uppercase_fingerprint_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": ["AB".repeat(16)]}),
            "fed_bad_request",
        ),
        (
            "short_fingerprint_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": ["a".repeat(31)]}),
            "fed_bad_request",
        ),
        (
            "non_hex_fingerprint_refused",
            cingulate_label,
            Some(cingulate()),
            json!({"fingerprints": ["g".repeat(32)]}),
            "fed_bad_request",
        ),
    ] {
        record_refusal(
            &store,
            &mut cases,
            name,
            label,
            caller,
            request(params),
            refusal_code,
        )
        .await;
    }

    for (name, value) in [
        ("missing_params_refused", json!({"method": OPERATION})),
        (
            "null_params_refused",
            json!({"method": OPERATION, "params": null}),
        ),
        (
            "array_params_refused",
            json!({"method": OPERATION, "params": [[phone.fingerprint()]]}),
        ),
    ] {
        record_refusal(
            &store,
            &mut cases,
            name,
            cingulate_label,
            Some(cingulate()),
            value,
            "fed_bad_request",
        )
        .await;
    }

    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": "1", "cases": cases})).unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/device-names-v1/cases.json");
    if let Some(output) = std::env::var_os("DEVICE_NAMES_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}
