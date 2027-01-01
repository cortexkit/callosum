use super::*;

use std::path::Path;

use serde_json::json;
use subc_protocol::MachineId;

use crate::{
    roster::{OrgMembership, Provenance},
    runtime::qr_pairing_tests::Fixture,
    store::{
        rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
        PairedDevice, RdvPairingConfirmationOutcome,
    },
};

fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

fn request(params: Value) -> Value {
    json!({"method":OPERATION,"params":params})
}

/// The read on a computer whose system has no name for it.
async fn handle_value(
    store: Arc<FedStore>,
    keypair: Option<&DeviceKeypair>,
    caller: Option<&Principal>,
    value: &Value,
    connection: impl Fn(PublicKey) -> Option<Connection> + Send + 'static,
) -> HandlerOutcome {
    super::handle_value(store, keypair, caller, value, connection, None).await
}

#[tokio::test]
async fn this_computer_has_a_name_without_an_account_too() {
    let fixture = Fixture::new();
    let own = fixture.local.public();
    fixture
        .store
        .record_machine_id(&MachineId::from_bytes([0x11; 16]))
        .unwrap();
    let own_name = || async {
        let system_name = Some("studio".to_owned());
        let caller = Some(&Principal::Direct);
        let value = request(json!({}));
        let store = Arc::clone(&fixture.store);
        let local = Some(&*fixture.local);
        let reply =
            super::handle_value(store, local, caller, &value, not_started, system_name).await;
        response(reply)["self"]["name"].clone()
    };
    assert_eq!(own_name().await, "studio");

    let binding = fixture.store.qr_account_binding().unwrap().unwrap();
    fixture
        .store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[(own, &[][..], None, None, false)],
            2,
            &[],
            &[(own, "Home Desk")],
            Some(&binding),
            &[],
            Some(own),
            None,
        )
        .unwrap();
    assert_eq!(
        own_name().await,
        "Home Desk",
        "the account's name comes first"
    );
}

/// A reply without the account ids of version 1.10, which has samples of its own.
fn response(outcome: HandlerOutcome) -> Value {
    without_account_ids(full_response(outcome))
}

fn without_account_ids(mut reply: Value) -> Value {
    if let Some(own) = reply.get_mut("self").and_then(Value::as_object_mut) {
        own.remove("account_id");
        own.remove("left_account_id");
    }
    reply
}

fn full_response(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"code":code,"message":message}),
        other => panic!("unexpected computers_read outcome: {other:?}"),
    }
}

fn pair(fixture: &Fixture, peer: PublicKey, id: Option<&MachineId>, class: &str, name: &str) {
    rdv_cli_begin_pairing_ceremony_for_machine(&fixture.path, peer, i64::MAX as u64, id).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&fixture.path, peer, id, class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    fixture
        .store
        .edit_device_configuration(|config| {
            config.devices.retain(|entry| entry.public_key != peer);
            config.devices.push(PairedDevice {
                public_key: peer,
                name: name.into(),
                address: None,
                bind_session: "synthetic-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
}

// Published vectors store JSON values, not the handler's raw bytes. Render
// those values in the original serializer's field order to check raw replies.
fn legacy_bytes(reply: &Value) -> Vec<u8> {
    #[derive(Serialize)]
    struct LegacyComputer<'a> {
        machine_id: &'a str,
        fingerprint: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<&'a str>,
    }
    #[derive(Serialize)]
    struct LegacyReply<'a> {
        #[serde(rename = "self")]
        own: LegacyComputer<'a>,
        computers: Vec<LegacyComputer<'a>>,
    }
    fn computer(row: &Value) -> LegacyComputer<'_> {
        LegacyComputer {
            machine_id: row["machine_id"].as_str().unwrap(),
            fingerprint: row["fingerprint"].as_str().unwrap(),
            name: row["name"].as_str(),
        }
    }
    serde_json::to_vec(&LegacyReply {
        own: computer(&reply["self"]),
        computers: reply["computers"]
            .as_array()
            .unwrap()
            .iter()
            .map(computer)
            .collect(),
    })
    .unwrap()
}

const SEEN_MS: u64 = 1_790_000_000_000;

/// The cases as they were published before the vault got the connection.
fn before_the_vault_heard(cases: &[Value]) -> Vec<Value> {
    let mut cases = cases.to_vec();
    for case in &mut cases {
        if case["name"] == "claustrum" {
            for row in case["reply"]["computers"].as_array_mut().unwrap() {
                let row = row.as_object_mut().unwrap();
                assert!(row.remove("connected").is_some());
                assert!(row.remove("last_seen_ms").is_some());
            }
        }
    }
    cases
}

/// The cases as they were published before Backup and Restore got the removed computers.
fn before_removals(cases: &[Value]) -> Vec<Value> {
    let mut cases = cases.to_vec();
    for case in &mut cases {
        if case["caller"] == "reserved:engram" {
            let reply = case["reply"].as_object_mut().unwrap();
            assert_eq!(reply.remove("removed"), Some(json!([])));
        }
    }
    cases
}

fn connected(_: PublicKey) -> Option<Connection> {
    Some(Connection {
        connected: true,
        refuses_this_computer: false,
        last_seen_ms: Some(SEEN_MS),
    })
}

fn away(_: PublicKey) -> Option<Connection> {
    Some(Connection {
        connected: false,
        refuses_this_computer: false,
        last_seen_ms: Some(SEEN_MS),
    })
}

/// Before the peer connections start.
fn not_started(_: PublicKey) -> Option<Connection> {
    None
}

#[tokio::test]
async fn computers_read_admits_named_modules_but_refuses_other_reserved_callers() {
    let fixture = Fixture::new();
    let own_id = MachineId::from_bytes([0x11; 16]);
    fixture.store.record_machine_id(&own_id).unwrap();
    let call = |module_id: &str| {
        let fixture = &fixture;
        let caller = Principal::Reserved {
            module_id: module_id.into(),
        };
        async move {
            response(
                handle_value(
                    Arc::clone(&fixture.store),
                    Some(&fixture.local),
                    Some(&caller),
                    &request(json!({})),
                    not_started,
                )
                .await,
            )
        }
    };
    let admitted = json!({"self":{"machine_id":own_id,"fingerprint":fixture.local.public().fingerprint()},"computers":[]});
    assert_eq!(call("cerebellum").await, admitted);
    assert_eq!(call("claustrum").await, admitted);
    let mut with_removals = admitted.clone();
    with_removals["removed"] = json!([]);
    assert_eq!(call("engram").await, with_removals);
    assert_eq!(call("plexus").await, admitted);
    assert_eq!(call("entorhinal").await, admitted);
    let refused = call("prefrontal").await;
    assert_eq!(refused["code"], "fed_not_authorized");
    assert_eq!(
        refused["message"],
        "callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller"
    );
    assert_eq!(call("other").await["code"], "fed_not_authorized");
}

#[tokio::test]
async fn computers_read_vectors_match_production() {
    let fixture = Fixture::new();
    let keypair =
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat())
            .unwrap();
    let own = keypair.public();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let named_id = MachineId::from_bytes([0x22; 16]);
    let unnamed_id = MachineId::from_bytes([0x33; 16]);
    let phone_id = MachineId::from_bytes([0x44; 16]);
    let missing_id = MachineId::from_bytes([0x55; 16]);
    fixture.store.record_machine_id(&own_id).unwrap();
    let binding = fixture.store.qr_account_binding().unwrap().unwrap();
    fixture
        .store
        .rdv_apply_authoritative_registry_snapshot_with_own_name_bound(
            &[
                (own, &[][..], None, None, false),
                (key(2), &[][..], None, None, false),
            ],
            2,
            &[],
            &[(own, "Home\u{200b} Desk")],
            Some(&binding),
            &[],
            Some(own),
            None,
        )
        .unwrap();
    let identity = response(
        crate::devices_read::handle_identity_read(Some(&keypair), Some(Arc::clone(&fixture.store)))
            .await,
    );
    assert_eq!(identity["account_name"], "Home Desk");
    pair(
        &fixture,
        key(2),
        Some(&named_id),
        "computer",
        "Work\u{200b} Desk",
    );
    pair(
        &fixture,
        key(3),
        Some(&unnamed_id),
        "computer",
        &key(3).fingerprint(),
    );
    pair(&fixture, key(4), Some(&phone_id), "phone", "Phone");
    pair(&fixture, key(5), None, "computer", "Unbound");

    let own = json!({"machine_id":own_id,"fingerprint":own.fingerprint(),"name":"Home Desk"});
    let named =
        json!({"machine_id":named_id,"fingerprint":key(2).fingerprint(),"name":"Work Desk"});
    let unnamed = json!({"machine_id":unnamed_id,"fingerprint":key(3).fingerprint()});
    let live = |row: &Value| {
        let mut row = row.clone();
        row["connected"] = json!(true);
        row["last_seen_ms"] = json!(SEEN_MS);
        row
    };
    let cingulate = Principal::Reserved {
        module_id: "cingulate".into(),
    };
    let cerebellum = Principal::Reserved {
        module_id: "cerebellum".into(),
    };
    let claustrum = Principal::Reserved {
        module_id: "claustrum".into(),
    };
    let other = Principal::Reserved {
        module_id: "other".into(),
    };
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
    let published: Value = serde_json::from_slice(
        &std::fs::read(vectors.join("computers-read-v1.2/cases.json")).unwrap(),
    )
    .unwrap();
    let legacy = published["cases"].as_array().unwrap();
    let mut cases = Vec::new();
    for (name, caller, principal, params, expected) in [
        (
            "all",
            "reserved:cingulate",
            &cingulate,
            json!({}),
            json!({"self":own,"computers":[named,unnamed]}),
        ),
        (
            "cerebellum",
            "reserved:cerebellum",
            &cerebellum,
            json!({}),
            json!({"self":own,"computers":[named,unnamed]}),
        ),
        (
            "claustrum",
            "reserved:claustrum",
            &claustrum,
            json!({}),
            json!({"self":own,"computers":[live(&named),live(&unnamed)]}),
        ),
        (
            "filtered",
            "direct",
            &Principal::Direct,
            json!({"machine_ids":[own_id,named_id,phone_id,missing_id]}),
            json!({"self":own,"computers":[named]}),
        ),
        (
            "empty_filter",
            "reserved:cingulate",
            &cingulate,
            json!({"machine_ids":[]}),
            json!({"self":own,"computers":[]}),
        ),
        (
            "refused",
            "reserved:other",
            &other,
            json!({}),
            json!({"code":"fed_not_authorized","message":"callosum.computers_read requires reserved:cingulate, reserved:cerebellum, reserved:claustrum or a direct caller"}),
        ),
    ] {
        let value = request(params);
        let outcome = handle_value(
            Arc::clone(&fixture.store),
            Some(&keypair),
            Some(principal),
            &value,
            // Of these callers, only the vault's replies may show it.
            connected,
        )
        .await;
        if let HandlerOutcome::Response(bytes) = &outcome {
            if name != "claustrum" {
                assert_eq!(
                    bytes,
                    &legacy_bytes(&legacy[cases.len()]["reply"]),
                    "{name}"
                );
            }
        }
        let reply = response(outcome);
        assert_eq!(reply, expected, "{name}");
        cases.push(json!({"name":name,"caller":caller,"request":value,"reply":reply}));
    }
    assert_eq!(&before_the_vault_heard(&cases), legacy);

    let engram = Principal::Reserved {
        module_id: "engram".into(),
    };
    let call = |value, connection: fn(PublicKey) -> Option<Connection>| {
        let store = Arc::clone(&fixture.store);
        let keypair = &keypair;
        let engram = &engram;
        async move {
            response(handle_value(store, Some(keypair), Some(engram), &value, connection).await)
        }
    };
    let value = request(json!({}));
    let reply = call(value.clone(), |peer| {
        if peer == key(2) {
            return connected(peer);
        }
        // Not heard from since this computer's Callosum started.
        Some(Connection {
            connected: false,
            refuses_this_computer: false,
            last_seen_ms: None,
        })
    })
    .await;
    let mut on = with_facts(named.clone(), true, Some(true));
    on["connected"] = json!(true);
    on["last_seen_ms"] = json!(SEEN_MS);
    let mut never_seen = with_facts(unnamed.clone(), true, Some(false));
    never_seen["connected"] = json!(false);
    assert_eq!(
        reply,
        json!({"self":own,"computers":[on, never_seen],"removed":[]})
    );
    cases.push(
        json!({"name":"engram_account","caller":"reserved:engram","request":value,"reply":reply}),
    );

    let mut entry = fixture.store.roster_entry(key(3)).unwrap().unwrap();
    entry.provenance = Provenance::OrgGrant(OrgMembership::Member);
    fixture.store.roster_upsert(key(3), entry).unwrap();
    assert!(fixture
        .store
        .roster_ceremony_counter(key(3))
        .unwrap()
        .is_some_and(|counter| counter > 0));
    let value = request(json!({"machine_ids":[unnamed_id]}));
    let reply = call(value.clone(), away).await;
    let mut off = with_facts(unnamed, false, Some(false));
    off["connected"] = json!(false);
    off["last_seen_ms"] = json!(SEEN_MS);
    assert_eq!(reply, json!({"self":own,"computers":[off],"removed":[]}));
    cases.push(
        json!({"name":"engram_org_grant","caller":"reserved:engram","request":value,"reply":reply}),
    );

    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute("DELETE FROM qr_account_snapshot", []).unwrap();
    let value = request(json!({"machine_ids":[named_id]}));
    let reply = call(value.clone(), not_started).await;
    let mut own_without_name = own;
    own_without_name.as_object_mut().unwrap().remove("name");
    assert_eq!(
        reply,
        json!({"self":own_without_name,"computers":[with_facts(named, true, None)],"removed":[]})
    );
    cases.push(json!({"name":"engram_no_signed_list","caller":"reserved:engram","request":value,"reply":reply}));

    let published: Value = serde_json::from_slice(
        &std::fs::read(vectors.join("computers-read-v1.3/cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        &before_the_vault_heard(&before_removals(&cases)),
        published["cases"].as_array().unwrap()
    );
    cases.extend(introduced_cases().await);

    let published: Value = serde_json::from_slice(
        &std::fs::read(vectors.join("computers-read-v1.4/cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        &before_the_vault_heard(&before_removals(&cases)),
        published["cases"].as_array().unwrap(),
        "every other reply keeps its bytes"
    );
    let published: Value = serde_json::from_slice(
        &std::fs::read(vectors.join("computers-read-v1.5/cases.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        &before_removals(&cases),
        published["cases"].as_array().unwrap(),
        "every other reply keeps its bytes"
    );
    cases.extend(removed_cases().await);
    let without_enrollment_ids = |cases: &[Value]| {
        let mut cases = cases.to_vec();
        for case in &mut cases {
            if let Some(removed) = case["reply"].get_mut("removed") {
                for row in removed.as_array_mut().unwrap() {
                    row.as_object_mut().unwrap().remove("enrollment_id");
                }
            }
        }
        cases
    };
    let published = std::fs::read(vectors.join("computers-read-v1.6/cases.json")).unwrap();
    assert_eq!(
        published,
        format!(
            "{}\n",
            serde_json::to_string_pretty(
                &json!({"version":1,"cases":without_enrollment_ids(&cases)})
            )
            .unwrap()
        )
        .as_bytes(),
    );
    cases.extend(
        crate::rdv_control::tombstone_self_cases()
            .await
            .into_iter()
            .map(|mut case| {
                case["reply"] = without_account_ids(case["reply"].take());
                case
            }),
    );
    let published = std::fs::read(vectors.join("computers-read-v1.7/cases.json")).unwrap();
    assert_eq!(
        published,
        format!(
            "{}\n",
            serde_json::to_string_pretty(
                &json!({"version":1,"cases":without_enrollment_ids(&cases)})
            )
            .unwrap()
        )
        .as_bytes(),
    );
    cases.extend(enrollment_cases().await);
    let published = std::fs::read(vectors.join("computers-read-v1.8/cases.json")).unwrap();
    assert_eq!(
        published,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
        )
        .as_bytes(),
        "every other reply keeps its bytes"
    );
    cases.extend(pair_again_cases().await);
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
    );
    let path = vectors.join("computers-read-v1.9/cases.json");
    if let Some(output) = std::env::var_os("WRITE_COMPUTERS_READ_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

/// Which account this computer is in or left: the backup compares it with its own.
#[tokio::test]
async fn computers_read_account_vectors_match_production() {
    const FIRST: &str = "01J8Z3K4M5N6P7Q8R9S0T1V2W3";
    const OTHER: &str = "01J8Z3K4M5N6P7Q8R9S0T1V2W4";
    let fixture = Fixture::new();
    let store = &fixture.store;
    store
        .record_machine_id(&MachineId::from_bytes([0x11; 16]))
        .unwrap();
    let read = |caller: &'static str| {
        let fixture = &fixture;
        async move {
            let principal = Principal::Reserved {
                module_id: caller.into(),
            };
            let value = request(json!({}));
            let outcome = handle_value(
                Arc::clone(&fixture.store),
                Some(&fixture.local),
                Some(&principal),
                &value,
                away,
            )
            .await;
            (value, full_response(outcome))
        }
    };
    let mut cases = Vec::new();
    for (name, account, left) in [
        ("in_an_account", Some(FIRST), None),
        ("left_or_removed", None, Some(FIRST)),
        ("in_another_account", Some(OTHER), None),
        ("account_deleted", None, None),
    ] {
        match name {
            "left_or_removed" => store
                .record_sign_out_of_removed_computer(FIRST, &json!({}), SEEN_MS, None)
                .map(|_| ())
                .unwrap(),
            "account_deleted" => store
                .record_sign_out_of_deleted_account(OTHER, &json!({}), SEEN_MS)
                .map(|_| ())
                .unwrap(),
            _ => fixture.change_account(account.unwrap(), "11"),
        }
        let (request, reply) = read("engram").await;
        assert_eq!(
            reply["self"].get("account_id"),
            account.map(Value::from).as_ref(),
            "{name}"
        );
        assert_eq!(
            reply["self"].get("left_account_id"),
            left.map(Value::from).as_ref(),
            "{name}"
        );
        cases.push(json!({"name":name,"caller":"reserved:engram","request":request,"reply":reply}));
        let (_, other) = read("claustrum").await;
        assert!(other["self"].get("account_id").is_none());
        assert!(other["self"].get("left_account_id").is_none());
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
    );
    if let Some(output) = std::env::var_os("WRITE_COMPUTERS_READ_ACCOUNT_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/computers-read-v1.10-pretag/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

/// What Engram reads about computers that a person took out of the account.
async fn removed_cases() -> Vec<Value> {
    use crate::store::rdv_cli_unpair_device;
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
    let fixture = Fixture::new();
    let local =
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat())
            .unwrap();
    let id = |byte| MachineId::from_bytes([byte; 16]);
    let store = &fixture.store;
    store.record_machine_id(&id(0x11)).unwrap();
    let (studio, laptop, laptop_anew) = (key(2), key(3), key(6));
    let listed = [studio, laptop, key(4), key(5), laptop_anew];
    let binding = store.qr_account_binding().unwrap().unwrap();
    store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &listed.map(|key| (key, &[][..], None, None, false)),
            2,
            &[],
            &[],
            Some(&binding),
            &[],
        )
        .unwrap();
    pair(&fixture, studio, Some(&id(0x22)), "computer", "Studio");
    pair(&fixture, laptop, Some(&id(0x33)), "computer", "Laptop");
    // Neither of these has a place in the list: a phone, and a computer without a bound id.
    pair(&fixture, key(4), Some(&id(0x44)), "phone", "Phone");
    pair(&fixture, key(5), None, "computer", "Unbound");
    let remove = |peer: PublicKey, removed_at_ms: u64| {
        store
            .rdv_append_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: "synthetic-enrollment".into(),
                generation: DecimalString::from(2),
                supersession_generation: Some(DecimalString::from(10)),
                issued_at_ms: DecimalString::from(removed_at_ms),
            })
            .unwrap();
    };
    let read = |name: &'static str, params: Value| {
        let local = &local;
        async move {
            let value = request(params);
            let engram = Principal::Reserved {
                module_id: "engram".into(),
            };
            let outcome =
                handle_value(Arc::clone(store), Some(local), Some(&engram), &value, away).await;
            json!({"name":name,"caller":"reserved:engram","request":value,"reply":response(outcome)})
        }
    };
    let machine_ids = |case: &Value| -> Vec<Value> {
        let rows = case["reply"]["computers"].as_array().unwrap();
        rows.iter().map(|row| row["machine_id"].clone()).collect()
    };
    let removed_laptop = json!([{
        "machine_id": id(0x33),
        "fingerprint": laptop.fingerprint(),
        "removal_id": format!("{SEEN_MS}:10:2"),
        "removed_at_ms": SEEN_MS,
        "enrollment_id": "synthetic-enrollment",
    }]);
    let mut cases = Vec::new();

    remove(laptop, SEEN_MS);
    remove(key(4), SEEN_MS);
    remove(key(5), SEEN_MS);
    let case = read("engram_removed", json!({})).await;
    assert_eq!(machine_ids(&case), [json!(id(0x22))]);
    assert_eq!(case["reply"]["removed"], removed_laptop);
    cases.push(case);
    let filtered = read("", json!({"machine_ids":[id(0x22)]})).await;
    assert_eq!(filtered["reply"]["removed"], json!([]));

    rdv_cli_unpair_device(&fixture.path, laptop).unwrap();
    let case = read("engram_removed_and_unpaired", json!({})).await;
    assert_eq!(case["reply"]["removed"], removed_laptop);
    cases.push(case);

    // Its CortexKit was set up anew: the same computer with another key.
    pair(&fixture, laptop_anew, Some(&id(0x33)), "computer", "Laptop");
    let case = read("engram_removed_computer_started_anew", json!({})).await;
    assert_eq!(machine_ids(&case), [json!(id(0x22)), json!(id(0x33))]);
    assert_eq!(case["reply"]["removed"], json!([]));
    cases.push(case);

    // Unpaired first and removed afterwards, then let into the account again.
    rdv_cli_unpair_device(&fixture.path, studio).unwrap();
    remove(studio, SEEN_MS + 1);
    let removed = read("", json!({})).await;
    assert_eq!(
        removed["reply"]["removed"][0]["machine_id"],
        json!(id(0x22))
    );
    assert!(store
        .rdv_record_supersession(studio, 11, "enrollment-again", 3)
        .unwrap());
    let case = read("engram_removed_computer_back_in_the_account", json!({})).await;
    assert_eq!(machine_ids(&case), [json!(id(0x33))], "it isn't paired yet");
    assert_eq!(case["reply"]["removed"], json!([]));
    cases.push(case);
    cases
}

async fn enrollment_cases() -> Vec<Value> {
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};

    let fixture = Fixture::new();
    let own = fixture.local.public();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let binding = fixture.store.qr_account_binding().unwrap().unwrap();
    fixture.store.record_machine_id(&own_id).unwrap();
    let engram = Principal::Reserved {
        module_id: "engram".into(),
    };
    let read = |name, expected: Option<&'static str>| {
        let fixture = &fixture;
        let engram = &engram;
        let own_id = &own_id;
        async move {
            let value = request(json!({}));
            let reply = response(
                handle_value(
                    Arc::clone(&fixture.store),
                    Some(&fixture.local),
                    Some(engram),
                    &value,
                    not_started,
                )
                .await,
            );
            let mut self_row = json!({"machine_id":own_id,"fingerprint":own.fingerprint()});
            if let Some(id) = expected {
                self_row["enrollment_id"] = json!(id);
            }
            assert_eq!(
                reply,
                json!({"self":self_row,"computers":[],"removed":[]}),
                "{name}"
            );
            json!({"name":name,"caller":"reserved:engram","request":value,"reply":reply})
        }
    };
    let list = |rows: &[crate::store::RdvAuthoritativeRegistryRow<'_>], seq, own_enrollment_id| {
        fixture
            .store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                rows,
                seq,
                &[],
                &[],
                Some(&binding),
                &[],
                Some(own),
                own_enrollment_id,
                None,
                &Default::default(),
            )
            .unwrap();
    };
    let mut cases = vec![read("engram_own_key_not_in_list", None).await];

    const FIRST: &str = "01KPN6DWE00000000000000001";
    const NEXT: &str = "01KPN6DWE00000000000000002";
    list(&[(own, &[], Some(1), Some(FIRST), false)], 2, Some(FIRST));
    cases.push(read("engram_own_enrollment", Some(FIRST)).await);
    let direct = handle_value(
        Arc::clone(&fixture.store),
        Some(&fixture.local),
        Some(&Principal::Direct),
        &request(json!({})),
        not_started,
    )
    .await;
    let HandlerOutcome::Response(bytes) = direct else {
        panic!("expected a direct computers_read reply: {direct:?}");
    };
    assert_eq!(
        bytes,
        legacy_bytes(&json!({"self":{"machine_id":own_id,
        "fingerprint":own.fingerprint()},"computers":[]}))
    );

    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE qr_account_snapshot SET binding = 'other-account'",
            [],
        )
        .unwrap(),
        1
    );
    cases.push(read("engram_own_list_from_other_account", None).await);
    conn.execute("UPDATE qr_account_snapshot SET binding = ?1", [&binding])
        .unwrap();
    let saved = fixture
        .store
        .enrollment_field("own_listed_enrollment")
        .unwrap()
        .unwrap();
    fixture
        .store
        .set_enrollment_field(
            "own_listed_enrollment",
            &json!({
                "binding": "other-account", "own_pubkey_hex": own.to_hex(), "enrollment_id": FIRST,
            }),
        )
        .unwrap();
    read("saved enrollment from a different list binding", None).await;
    fixture
        .store
        .set_enrollment_field("own_listed_enrollment", &saved)
        .unwrap();
    // Keep the selected credential and its signed list while testing the outside-account case.
    fixture
        .store
        .set_enrollment_field("outside_shared_permissions", &json!(true))
        .unwrap();
    cases.push(read("engram_own_outside_account", None).await);
    conn.execute(
        "DELETE FROM fed_enrollment_state WHERE name = 'outside_shared_permissions'",
        [],
    )
    .unwrap();

    let mut pairing = fixture.store.management_signals.subscribe_pairing();
    pairing.borrow_and_update();
    list(&[(own, &[], None, None, false)], 3, Some(""));
    assert!(
        !pairing.has_changed().unwrap(),
        "a change to the own enrollment id alone does not affect pairings"
    );
    cases.push(read("engram_own_id_missing_from_list_row", None).await);
    assert!(fixture
        .store
        .enrollment_field("own_listed_enrollment")
        .unwrap()
        .is_none());
    list(&[(own, &[], Some(1), Some(FIRST), false)], 4, Some(FIRST));
    list(&[], 5, None);
    assert!(fixture
        .store
        .enrollment_field("own_listed_enrollment")
        .unwrap()
        .is_none());
    list(&[(own, &[], Some(1), Some(FIRST), false)], 6, Some(FIRST));

    let observer = Fixture::new();
    let local =
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0xa5; 32], vec![0x5a; 32]].concat())
            .unwrap();
    observer
        .store
        .record_public_key(local.public(), local.cloud_signing_public_hex())
        .unwrap();
    observer
        .store
        .record_machine_id(&MachineId::from_bytes([0x22; 16]))
        .unwrap();
    let legacy = key(3);
    let legacy_id = MachineId::from_bytes([0x33; 16]);
    observer.seed(&[own, legacy]);
    pair(&observer, own, Some(&own_id), "computer", "Desk");
    pair(
        &observer,
        legacy,
        Some(&legacy_id),
        "computer",
        "Older computer",
    );
    let observer_binding = observer.store.qr_account_binding().unwrap().unwrap();
    for (peer, id, generation) in [(own, FIRST, Some(2)), (legacy, "", None)] {
        observer
            .store
            .rdv_append_tombstone_with_origin(
                &LocalTombstoneRecord {
                    x25519_pubkey_hex: peer.to_hex(),
                    enrollment_id: id.into(),
                    generation: DecimalString::from(1),
                    supersession_generation: generation.map(DecimalString::from),
                    issued_at_ms: DecimalString::from(SEEN_MS),
                },
                Some(&observer_binding),
                Some(false),
            )
            .unwrap();
    }
    let observe = |name, id: &MachineId| {
        let store = Arc::clone(&observer.store);
        let local = &local;
        let engram = &engram;
        let value = request(json!({"machine_ids":[id]}));
        async move {
            let reply =
                response(handle_value(store, Some(local), Some(engram), &value, not_started).await);
            json!({"name":name,"caller":"reserved:engram","request":value,"reply":reply})
        }
    };
    let removal = observe("engram_removal_before_same_key_rejoins", &own_id).await;
    assert_eq!(
        removal["reply"]["removed"],
        json!([{"machine_id":own_id,
        "fingerprint":own.fingerprint(),"enrollment_id":FIRST,"removal_id":format!("{SEEN_MS}:2:1"),
        "removed_at_ms":SEEN_MS,"self":false}])
    );
    cases.push(removal.clone());
    let old = observe("engram_legacy_removal_without_enrollment", &legacy_id).await;
    let row = &old["reply"]["removed"][0];
    assert_eq!(row["fingerprint"], legacy.fingerprint());
    assert!(row.get("enrollment_id").is_none());
    cases.push(old);

    fixture
        .store
        .record_sign_out_of_removed_computer("account-a", &json!({}), SEEN_MS, None)
        .unwrap();
    let outside = fixture
        .store
        .enrollment_field("outside_shared_permissions")
        .unwrap()
        .unwrap();
    assert!(
        outside["known_computers"].get(own.to_hex()).is_none(),
        "this computer's own registration cannot be a witness for its return"
    );
    let has_own_platform_row: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1)",
            [own.to_hex()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        !has_own_platform_row,
        "the peer registry must not contain this computer after removal"
    );
    fixture.store.qr_select_credential(None, 0).unwrap();
    cases.push(read("engram_own_signed_out", None).await);
    fixture.change_account("account-a", "11");
    fixture
        .store
        .qr_select_credential(Some(&fixture.credential), 0)
        .unwrap();
    cases.push(read("engram_own_signed_in_before_list_refresh", None).await);
    list(&[(own, &[], Some(3), Some(NEXT), false)], 7, Some(NEXT));
    let returned = read("engram_own_rejoined_same_key", Some(NEXT)).await;
    assert_eq!(
        returned["reply"]["self"]["fingerprint"],
        removal["reply"]["removed"][0]["fingerprint"]
    );
    assert_ne!(
        returned["reply"]["self"]["enrollment_id"],
        removal["reply"]["removed"][0]["enrollment_id"]
    );
    cases.push(returned);
    assert!(observer
        .store
        .rdv_record_supersession(own, 3, NEXT, 5)
        .unwrap());
    let after = observe("engram_removal_after_same_key_rejoins", &own_id).await;
    assert_eq!(after["reply"]["removed"], json!([]));
    cases.push(after);
    cases
}

/// What Engram reads about computers whose pairing is over only on the other side.
async fn pair_again_cases() -> Vec<Value> {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let (returned_to, unpaired_there) = (key(2), key(3));
    let id = |byte| MachineId::from_bytes([byte; 16]);
    store.record_machine_id(&id(0x11)).unwrap();
    fixture.seed(&[returned_to, unpaired_there]);
    pair(&fixture, returned_to, Some(&id(0x22)), "computer", "Studio");
    // This computer was removed from the account, and signs in to it again.
    store
        .record_sign_out_of_removed_computer("account-a", &json!({}), SEEN_MS, None)
        .unwrap();
    fixture.change_account("account-a", "11");
    store
        .qr_select_credential(Some(&fixture.credential), 0)
        .unwrap();
    fixture.seed(&[returned_to, unpaired_there]);
    pair(
        &fixture,
        unpaired_there,
        Some(&id(0x33)),
        "computer",
        "Laptop",
    );

    let engram = Principal::Reserved {
        module_id: "engram".into(),
    };
    let laptop_refuses: fn(PublicKey) -> Option<Connection> = |peer| {
        Some(Connection {
            connected: false,
            refuses_this_computer: peer == key(3),
            last_seen_ms: None,
        })
    };
    let mut cases = Vec::new();
    for (name, connection, expected) in [
        ("engram_pair_again", laptop_refuses, [true, true]),
        (
            "engram_pair_again_only_after_the_return",
            away,
            [true, false],
        ),
        (
            "engram_connected_after_the_return",
            connected,
            [false, false],
        ),
    ] {
        let value = request(json!({}));
        let reply = response(
            handle_value(
                Arc::clone(store),
                Some(&fixture.local),
                Some(&engram),
                &value,
                connection,
            )
            .await,
        );
        let rows = reply["computers"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{name}");
        for (row, expected) in rows.iter().zip(expected) {
            assert_eq!(
                row.get("pair_again"),
                expected.then_some(&json!(true)),
                "{name}: {row}"
            );
        }
        cases.push(json!({"name":name,"caller":"reserved:engram","request":value,"reply":reply}));
    }
    cases
}

/// What Engram reads about a computer that came through another one.
async fn introduced_cases() -> Vec<Value> {
    use crate::store::{
        introduce_test_support::{machine, Rig},
        rdv_cli_unpair_device, PairingAllows, ReceivedId,
    };
    let (studio, laptop) = (key(2), key(3));
    let rig = Rig::new(&[studio, laptop]);
    let store = &rig.fixture.store;
    store.record_machine_id(&machine(0x11)).unwrap();
    let allows = PairingAllows {
        remote_pairing: true,
        introductions: true,
    };
    let introduce = |id: u8| {
        let at = ReceivedId {
            introducer: studio,
            generation: rig.pair_by_code(studio, &machine(0x22), allows),
            id: [id; 16],
        };
        rig.open(at, laptop, &machine(0x33));
        assert_eq!(rig.commit(at).granted, Some(laptop));
    };
    let read_as = |name: &'static str, module: &'static str| {
        let rig = &rig;
        async move {
            let value = request(json!({}));
            let caller = Principal::Reserved {
                module_id: module.into(),
            };
            let reply = response(
                handle_value(
                    Arc::clone(&rig.fixture.store),
                    Some(&rig.fixture.local),
                    Some(&caller),
                    &value,
                    away,
                )
                .await,
            );
            json!({"name":name,"caller":format!("reserved:{module}"),"request":value,"reply":reply})
        }
    };
    let read = |name| read_as(name, "engram");
    let laptop_row = |case: &Value| {
        case["reply"]["computers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["machine_id"] == json!(machine(0x33)))
            .unwrap()
            .clone()
    };
    let by = |name: Option<&str>| {
        let mut by = json!({"fingerprint": studio.fingerprint()});
        if let Some(name) = name {
            by["name"] = json!(name);
        }
        by
    };
    let mut cases = Vec::new();

    introduce(1);
    let case = read("engram_introduced").await;
    let row = laptop_row(&case);
    assert_eq!(row["verified_by_person"], false);
    assert_eq!(row["introduced_by"], by(Some("computer 02")));
    let studio_row = case["reply"]["computers"][0].clone();
    assert_eq!(studio_row["verified_by_person"], true);
    assert!(studio_row.get("introduced_by").is_none());
    cases.push(case);

    // The same two computers for callers that get less.
    let id = |row: &Value| {
        json!({"machine_id": row["machine_id"], "fingerprint": row["fingerprint"],
            "name": row["name"]})
    };
    let case = read_as("plexus", "plexus").await;
    assert_eq!(
        case["reply"]["computers"],
        json!([id(&studio_row), id(&row)])
    );
    assert_eq!(
        case["reply"],
        read_as("cingulate", "cingulate").await["reply"]
    );
    cases.push(case);
    let case = read_as("entorhinal_introduced", "entorhinal").await;
    let (mut by_code, mut introduced) = (id(&studio_row), id(&row));
    by_code["verified_by_person"] = json!(true);
    introduced["verified_by_person"] = json!(false);
    introduced["introduced_by"] = by(Some("computer 02"));
    assert_eq!(case["reply"]["computers"], json!([by_code, introduced]));
    cases.push(case);

    rdv_cli_unpair_device(&rig.fixture.path, studio).unwrap();
    let case = read("engram_introducer_gone").await;
    assert_eq!(case["reply"]["computers"].as_array().unwrap().len(), 1);
    assert_eq!(laptop_row(&case)["introduced_by"], by(Some("computer 02")));
    cases.push(case);

    // A computer without a usable name is saved under its fingerprint.
    rdv_cli_unpair_device(&rig.fixture.path, laptop).unwrap();
    rig.sql("DELETE FROM introduction_marks", &[]);
    let generation = rig.pair_by_code(studio, &machine(0x22), allows);
    rig.sql(
        "UPDATE paired_devices SET name = ?1 WHERE public_key_hex = ?2",
        &[&studio.fingerprint(), &studio.to_hex()],
    );
    let at = ReceivedId {
        introducer: studio,
        generation,
        id: [2; 16],
    };
    rig.open(at, laptop, &machine(0x33));
    assert_eq!(rig.commit(at).granted, Some(laptop));
    let case = read("engram_introducer_without_name").await;
    let row = laptop_row(&case);
    assert_eq!(row["introduced_by"], by(None));
    cases.push(case);

    rdv_cli_unpair_device(&rig.fixture.path, laptop).unwrap();
    rig.pair_by_code(laptop, &machine(0x33), PairingAllows::default());
    let case = read("engram_paired_by_code_afterwards").await;
    let row = laptop_row(&case);
    assert_eq!(row["verified_by_person"], true);
    assert!(row.get("introduced_by").is_none());
    cases.push(case);
    cases
}

fn with_facts(mut row: Value, verified_by_person: bool, same_account: Option<bool>) -> Value {
    row["verified_by_person"] = json!(verified_by_person);
    if let Some(same_account) = same_account {
        row["same_account"] = json!(same_account);
    }
    row
}

#[tokio::test]
async fn computers_read_engram_keeps_unknown_membership_distinct_from_false() {
    let fixture = Fixture::new();
    let peer = key(2);
    let own = fixture.local.public();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let peer_id = MachineId::from_bytes([0x22; 16]);
    fixture.store.record_machine_id(&own_id).unwrap();
    pair(&fixture, peer, Some(&peer_id), "computer", "Desk");
    let binding = fixture.store.qr_account_binding().unwrap().unwrap();
    fixture
        .store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(peer, &[], None, None, false)],
            2,
            &[],
            &[],
            Some(&binding),
            &[],
        )
        .unwrap();

    let caller = Principal::Reserved {
        module_id: "engram".into(),
    };
    let call = || async {
        let reply = response(
            handle_value(
                Arc::clone(&fixture.store),
                Some(&fixture.local),
                Some(&caller),
                &request(json!({})),
                not_started,
            )
            .await,
        );
        assert_eq!(
            reply["self"],
            json!({"machine_id":own_id,"fingerprint":own.fingerprint()})
        );
        assert_eq!(reply["computers"].as_array().unwrap().len(), 1);
        reply["computers"][0].clone()
    };
    assert_eq!(call().await["same_account"], true);

    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    // A migrated verified bit has no local ceremony to attest to.
    conn.execute(
        "UPDATE roster SET ceremony_counter = 0 WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();
    let migrated = call().await;
    assert_eq!(migrated["verified_by_person"], false);
    assert_eq!(migrated["same_account"], true);

    conn.execute(
        "UPDATE qr_account_snapshot SET binding = 'other-account'",
        [],
    )
    .unwrap();
    assert!(call().await.get("same_account").is_none());
    conn.execute("UPDATE qr_account_snapshot SET binding = ?1", [&binding])
        .unwrap();
    assert_eq!(call().await["same_account"], true);

    conn.execute(
        "ALTER TABLE qr_account_devices RENAME TO unavailable_devices",
        [],
    )
    .unwrap();
    let failed = call().await;
    assert!(failed.get("same_account").is_none());
    assert_eq!(failed["verified_by_person"], false);

    conn.execute(
        "ALTER TABLE unavailable_devices RENAME TO qr_account_devices",
        [],
    )
    .unwrap();
    fixture.store.qr_select_credential(None, 0).unwrap();
    assert!(call().await.get("same_account").is_none());
}

#[tokio::test]
async fn computers_read_caps_the_filter_and_omits_unknown_name() {
    let fixture = Fixture::new();
    let own_id = MachineId::from_bytes([0x11; 16]);
    let call = |params| async {
        response(
            handle_value(
                Arc::clone(&fixture.store),
                Some(&fixture.local),
                Some(&Principal::Direct),
                &request(params),
                not_started,
            )
            .await,
        )
    };
    assert_eq!(call(json!({})).await["code"], "fed_not_ready");
    fixture.store.record_machine_id(&own_id).unwrap();
    for invalid in [
        json!({"machine_ids":vec![own_id.as_str();65]}),
        json!({"machine_ids":null}),
        json!({"machine_ids":[1]}),
        json!({"caller":"cingulate"}),
    ] {
        assert_eq!(call(invalid).await["code"], "fed_bad_request");
    }
    assert_eq!(
        call(json!({"machine_ids":vec![own_id.as_str();64]})).await,
        json!({
            "self":{"machine_id":own_id,"fingerprint":fixture.local.public().fingerprint()},
            "computers":[],
        })
    );
}
