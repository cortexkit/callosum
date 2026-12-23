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

/// Against the real vault, any other harness made it answer `not_found` to
/// every fleet record.
#[test]
fn the_vault_gets_fleet_records_on_its_own_harness_and_other_guards_do_not() {
    let vault = fleet_guard_bind_identity(VAULT_MODULE_ID);
    assert_eq!(vault.harness, "callosum-self");
    let other = fleet_guard_bind_identity("plexus");
    assert_eq!(other.harness, "callosum-fleet");
    for identity in [vault, other] {
        assert_eq!(identity.session, "callosum-fleet-guard");
        assert!(serde_json::to_value(&identity)
            .unwrap()
            .get("project_root")
            .is_none());
    }
}
