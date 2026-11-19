use super::*;
use fed_core::{
    frame::{KeyRecord, VersionedKey},
    identity::PublicKey,
};
use serde_json::json;

fn cases() -> Vec<Value> {
    let vault = subc_protocol::Principal::Reserved {
        module_id: "claustrum".into(),
    };
    let non_vault = subc_protocol::Principal::Reserved {
        module_id: "occipital".into(),
    };
    let ckbus = subc_protocol::Principal::Reserved {
        module_id: "ckbus".into(),
    };
    let engram = subc_protocol::Principal::Reserved {
        module_id: "engram".into(),
    };
    let peer = PeerKeys {
        public_key: PublicKey::from_hex(
            "0101010101010101010101010101010101010101010101010101010101010101",
        )
        .unwrap(),
        device_class: Some(fed_module::roster::DeviceClass::Computer),
        pairing_id: "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:1".into(),
        machine_id: Some("853ecdb6e1681c3dc8c1c578d14c23a2".into()),
        key_record: Some(
            KeyRecord::new([
                ("seal_x25519".into(), VersionedKey::new("aa01", 2)),
                ("msgsig_ed25519".into(), VersionedKey::new("bb02", 5)),
                ("vault_transfer_x25519".into(), VersionedKey::new("cc03", 3)),
            ])
            .unwrap(),
        ),
        registry_platform: Some("ios".into()),
    };
    let only_transfer = PeerKeys {
        key_record: Some(
            KeyRecord::new([("vault_transfer_x25519".into(), VersionedKey::new("cc03", 3))])
                .unwrap(),
        ),
        ..peer.clone()
    };
    let bare = PeerKeys {
        public_key: peer.public_key,
        device_class: None,
        pairing_id: "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:2".into(),
        machine_id: None,
        key_record: None,
        registry_platform: None,
    };
    let fleet_peer = PeerKeys {
        key_record: Some(
            KeyRecord::new([
                ("msgsig_ed25519".into(), VersionedKey::new("bb02", 5)),
                ("vault_transfer_x25519".into(), VersionedKey::new("cc03", 3)),
                (
                    "fleet_epoch_wrap_x25519".into(),
                    VersionedKey::new("dd04", 11),
                ),
                ("fleet_record_ed25519".into(), VersionedKey::new("ee05", 13)),
            ])
            .unwrap(),
        ),
        ..peer.clone()
    };
    let mut bus_keys = fleet_peer.key_record.as_ref().unwrap().keys().clone();
    bus_keys.insert("bus_seal_x25519".into(), VersionedKey::new("ff06", 17));
    let bus_peer = PeerKeys {
        key_record: Some(KeyRecord::new(bus_keys).unwrap()),
        ..fleet_peer.clone()
    };
    let only_bus = PeerKeys {
        key_record: Some(
            KeyRecord::new([("bus_seal_x25519".into(), VersionedKey::new("ff06", 17))]).unwrap(),
        ),
        ..peer.clone()
    };
    let request = json!({"method": PEER_KEYS_READ_OPERATION, "params": {}});
    let mut cases = Vec::new();
    for (name, peers, caller, caller_name) in [
        ("empty", vec![], &vault, "reserved:claustrum"),
        (
            "all_optional_fields",
            vec![peer.clone()],
            &vault,
            "reserved:claustrum",
        ),
        (
            "non_vault_filters_transfer",
            vec![peer],
            &non_vault,
            "reserved:occipital",
        ),
        (
            "non_vault_omits_empty_record",
            vec![only_transfer],
            &non_vault,
            "reserved:occipital",
        ),
        (
            "no_optional_fields",
            vec![bare],
            &vault,
            "reserved:claustrum",
        ),
        (
            "vault_sees_fleet_keys_and_pairing_identity",
            vec![fleet_peer.clone()],
            &vault,
            "reserved:claustrum",
        ),
        (
            "non_vault_sees_only_verification_keys",
            vec![fleet_peer],
            &non_vault,
            "reserved:occipital",
        ),
        (
            "vault_sees_bus_and_fleet_keys",
            vec![bus_peer.clone()],
            &vault,
            "reserved:claustrum",
        ),
        (
            "ckbus_sees_bus_and_verification_keys",
            vec![bus_peer.clone()],
            &ckbus,
            "reserved:ckbus",
        ),
        (
            "other_caller_filters_bus_and_vault_keys",
            vec![bus_peer.clone()],
            &non_vault,
            "reserved:occipital",
        ),
        (
            "other_caller_omits_bus_only_record",
            vec![only_bus.clone()],
            &non_vault,
            "reserved:occipital",
        ),
    ] {
        cases.push(response_case(&request, name, peers, caller, caller_name));
    }
    let refusal = match handle_local_peer_keys_read(None, Some(&vault)) {
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        other => panic!("expected not-ready refusal, got {other:?}"),
    };
    cases.push(json!({
        "name": "fed_not_ready", "caller": "reserved:claustrum",
        "request": request, "reply": refusal,
    }));
    // v3.1 appends after the v3.0 cases, so the v3.0 prefix stays byte-identical.
    for (name, peers) in [
        ("engram_sees_bus_and_verification_keys", vec![bus_peer]),
        ("engram_sees_bus_only_record", vec![only_bus]),
    ] {
        cases.push(response_case(
            &request,
            name,
            peers,
            &engram,
            "reserved:engram",
        ));
    }
    cases
}

fn response_case(
    request: &Value,
    name: &str,
    peers: Vec<PeerKeys>,
    caller: &subc_protocol::Principal,
    caller_name: &str,
) -> Value {
    let inputs: Vec<Value> = peers
        .iter()
        .map(|peer| {
            json!({
                "public_key_hex": peer.public_key.to_hex(),
                "class": peer.device_class.map_or("unknown", |class| class.as_str()),
                "pairing_id": peer.pairing_id,
                "machine_id": peer.machine_id,
                "key_record": peer.key_record.as_ref().map(KeyRecord::to_wire),
                "registry_platform": peer.registry_platform,
            })
        })
        .collect();
    json!({
        "name": name,
        "caller": caller_name,
        "request": request,
        "peers": inputs,
        "reply": peer_keys_response(&peers, Some(caller)),
    })
}

#[test]
fn non_vault_replies_match_published_v1_bytes() {
    let legacy: Value =
        serde_json::from_str(include_str!("../../../test-vectors/peer-keys/cases.json")).unwrap();
    for case in cases().iter().filter(|case| {
        matches!(
            case["name"].as_str(),
            Some("non_vault_filters_transfer" | "non_vault_omits_empty_record")
        )
    }) {
        let published = legacy["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|old| old["name"] == case["name"])
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&case["reply"]).unwrap(),
            serde_json::to_vec(&published["reply"]).unwrap()
        );
    }
}

#[test]
fn existing_replies_match_published_v2_bytes() {
    let legacy: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/peer-keys-v2/cases.json"
    ))
    .unwrap();
    let generated = cases();
    for published in legacy["cases"].as_array().unwrap() {
        let case = generated
            .iter()
            .find(|case| case["name"] == published["name"])
            .expect("every published case must remain covered");
        assert_eq!(
            serde_json::to_vec(&case["reply"]).unwrap(),
            serde_json::to_vec(&published["reply"]).unwrap(),
            "{}",
            published["name"],
        );
    }
}

#[test]
fn vectors_match_production() {
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 3, "cases": cases()})).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/peer-keys-v3/cases.json");
    if std::env::var_os("UPDATE_PEER_KEYS_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
        println!("{generated}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated,
        "regenerate with UPDATE_PEER_KEYS_VECTORS=1 cargo test --locked -p fed-module --bin ck-callosum peer_keys_vectors_tests::vectors_match_production -- --exact --nocapture");
}
