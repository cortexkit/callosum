use super::*;
use serde_json::json;

#[test]
fn legacy_project_roots_are_ignored_and_session_is_preserved() {
    let own = PublicKey::from_hex(&"11".repeat(32)).unwrap();
    let peer = PublicKey::from_hex(&"22".repeat(32)).unwrap();
    for legacy in [
        None,
        Some(json!("/old/project")),
        Some(json!("")),
        Some(json!(null)),
        Some(json!({"not":"a path"})),
    ] {
        let mut identity = json!({"session":"keep-this-session"});
        if let Some(value) = legacy {
            identity["project_root"] = value;
        }
        let raw = json!({"device_key_path":"key.json", "peers":[{
            "name":"phone", "public_key_hex":peer.to_hex(), "bind_identity":identity
        }]})
        .to_string();
        let parsed = Profile::parse(&raw, own).expect("legacy project_root must be ignored");
        assert_eq!(parsed.peers[0].bind_identity.session, "keep-this-session");
    }
}
