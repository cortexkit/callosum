use super::*;
use fed_core::{
    frame::{KeyRecord, VersionedKey},
    identity::PublicKey,
};
use serde_json::json;

#[test]
fn vectors_match_production() {
    let vault = subc_protocol::Principal::Reserved {
        module_id: "claustrum".into(),
    };
    let non_vault = subc_protocol::Principal::Reserved {
        module_id: "occipital".into(),
    };
    let peer = PeerKeys {
        public_key: PublicKey::from_hex(
            "0101010101010101010101010101010101010101010101010101010101010101",
        )
        .unwrap(),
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
        machine_id: None,
        key_record: None,
        registry_platform: None,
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
    ] {
        let inputs: Vec<Value> = peers
            .iter()
            .map(|peer| {
                json!({
                    "public_key_hex": peer.public_key.to_hex(),
                    "machine_id": peer.machine_id,
                    "key_record": peer.key_record.as_ref().map(KeyRecord::to_wire),
                    "registry_platform": peer.registry_platform,
                })
            })
            .collect();
        cases.push(json!({
            "name": name,
            "caller": caller_name,
            "request": request,
            "peers": inputs,
            "reply": peer_keys_response(&peers, Some(caller)),
        }));
    }
    let refusal = match handle_local_peer_keys_read(None, Some(&vault)) {
        HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
        other => panic!("expected not-ready refusal, got {other:?}"),
    };
    cases.push(json!({
        "name": "fed_not_ready", "caller": "reserved:claustrum",
        "request": request, "reply": refusal,
    }));
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version": 1, "cases": cases})).unwrap()
    );
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/peer-keys/cases.json");
    if std::env::var_os("UPDATE_PEER_KEYS_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
        println!("{generated}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), generated,
        "regenerate with UPDATE_PEER_KEYS_VECTORS=1 cargo test -p fed-module --bin ck-callosum peer_keys_vectors_tests::vectors_match_production -- --exact --nocapture");
}
