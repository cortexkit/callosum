use super::*;

#[test]
fn new_peers_do_not_store_a_project_root() {
    let key = PublicKey::from_hex(&"22".repeat(32)).unwrap();
    let value = new_peer_value("phone", key, Some("192.0.2.1:7841")).unwrap();
    assert!(
        value["bind_identity"].get("project_root").is_none(),
        "pairing and add-peer must not persist a project root"
    );
    assert_eq!(value["bind_identity"]["session"], "fed-peer-phone");
    assert!(value["bind_identity"].get("harness").is_none());
}
