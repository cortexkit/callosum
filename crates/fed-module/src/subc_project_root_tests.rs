use super::*;

#[test]
fn own_vault_identity_uses_the_store_directory() {
    let f = crate::runtime::qr_pairing_tests::Fixture::new();
    let identity = own_key_bind_identity(f.store.data_dir());
    assert_eq!(
        identity.project_root,
        std::fs::canonicalize(&f.dir).unwrap(),
        "own vault routes must use the store directory"
    );
    assert_eq!(identity.harness, "callosum-self");
    assert_eq!(identity.session, "callosum-own-key-record");
}
