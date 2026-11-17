#[test]
fn secret_source_first_start_copies_plain_fields_and_strips_file() {
    secret_source_first_start(false);
}

#[test]
fn secret_source_first_start_keeps_differing_store_fields() {
    secret_source_first_start(true);
}

fn secret_source_first_start(existing: bool) {
    use crate::secret_source::SecretSource;
    use serde_json::json;
    let dir = temp_dir("secret-source-import");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    let h = crate::rdv_renew::tests::Harness::new(1);
    let key_path = dir.join("identity.json");
    h.keypair.save(&key_path).unwrap();
    let disk_pin = json!(h.original.account_signing_key);
    let disk_tombstones = json!(h.original.tombstones);
    let stored_pin =
        json!(fed_core::rdv::AccountSigningKeyPair::from_seed("store-pin", [8; 32]).pin());
    let stored_tombstones = json!([]);
    if existing {
        store
            .set_enrollment_field("account_signing_key", &stored_pin)
            .unwrap();
        store
            .set_enrollment_field("tombstones", &stored_tombstones)
            .unwrap();
    }
    let source = SecretSource::load_identity(&key_path, store.clone()).unwrap();
    source.initialize_credential(&h.path).unwrap();
    assert_eq!(source.token().unwrap(), h.original.device_token);
    assert_eq!(
        store.enrollment_field("account_signing_key").unwrap(),
        Some(if existing { stored_pin } else { disk_pin })
    );
    assert_eq!(
        store.enrollment_field("tombstones").unwrap(),
        Some(if existing {
            stored_tombstones
        } else {
            disk_tombstones
        })
    );
    assert!(store.enrollment_field("device_joined").unwrap().is_none());
    assert!(store
        .enrollment_field("acked_device_fingerprints")
        .unwrap()
        .is_none());
    let stripped: serde_json::Value = serde_json::from_slice(&fs::read(&h.path).unwrap()).unwrap();
    assert_eq!(stripped, json!({"device_token": h.original.device_token}));
    fs::remove_file(&key_path).unwrap();
    assert_eq!(source.keypair().public(), h.keypair.public());
    assert_eq!(
        identity_cli_public_key(&dir.join("store.db")).unwrap(),
        h.keypair.public()
    );
    let again = SecretSource::from_keypair(h.keypair.clone(), store.clone());
    again.initialize_credential(&h.path).unwrap();
    assert_eq!(
        again.credential().unwrap().account_signing_key,
        source.credential().unwrap().account_signing_key
    );
    drop(again);
    drop(source);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn secret_source_renewal_uses_memory_and_retries_failed_persistence() {
    use crate::secret_source::SecretSource;
    use serde_json::json;
    let dir = temp_dir("secret-source-renew");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    let h = crate::rdv_renew::tests::Harness::new(1);
    let source = SecretSource::from_keypair(h.keypair.clone(), store.clone());
    source.initialize_credential(&h.path).unwrap();
    let old = source.token().unwrap();
    fs::remove_file(&h.path).unwrap();
    fs::create_dir(&h.path).unwrap();
    assert!(source.renew_token(&old, "renewed".into()).is_err());
    assert_eq!(source.token().unwrap(), "renewed");
    assert!(!source.renew_token(&old, "stale writer".into()).unwrap());
    fs::remove_dir(&h.path).unwrap();
    source.persist().unwrap();
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&h.path).unwrap()).unwrap();
    assert_eq!(persisted, json!({"device_token":"renewed"}));
    fs::write(&h.path, b"not the current token").unwrap();
    assert_eq!(
        source.token().unwrap(),
        "renewed",
        "consumers never reload the backend"
    );
    drop(source);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}
