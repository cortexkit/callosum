use super::*;

#[test]
fn own_vault_identity_carries_no_project() {
    let identity = own_key_bind_identity();
    assert!(serde_json::to_value(&identity)
        .unwrap()
        .get("project_root")
        .is_none());
    assert_eq!(identity.harness, "callosum-self");
    assert_eq!(identity.session, "callosum-own-key-record");
}
