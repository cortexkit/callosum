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
    let disk_tombstones = h.original.tombstones.clone();
    let mut legacy = serde_json::to_value(&h.original).unwrap();
    legacy["acked_device_fingerprints"] = json!(["legacy-ack"]);
    crate::secret_source::files::write_credential_locked_with(
        &h.path,
        &legacy,
        crate::secret_source::files::protect_credential_file,
    )
    .unwrap();
    let stored_pin =
        json!(fed_core::rdv::AccountSigningKeyPair::from_seed("store-pin", [8; 32]).pin());
    let mut stored_record = disk_tombstones[0].clone();
    stored_record.enrollment_id = "store-keeps-this-record".into();
    let stored_tombstones = vec![stored_record];
    if existing {
        store
            .set_enrollment_field("account_signing_key", &stored_pin)
            .unwrap();
        store.rdv_append_tombstone(&stored_tombstones[0]).unwrap();
    }
    let source = SecretSource::load_identity(&key_path, store.clone()).unwrap();
    source.initialize_credential(&h.path).unwrap();
    assert_eq!(source.token().unwrap(), h.original.device_token);
    assert_eq!(
        store.enrollment_field("account_signing_key").unwrap(),
        Some(if existing { stored_pin } else { disk_pin })
    );
    assert_eq!(
        store.enrollment_tombstones().unwrap(),
        if existing {
            stored_tombstones
        } else {
            disk_tombstones
        }
    );
    assert!(
        store.enrollment_field("tombstones").unwrap().is_none(),
        "there is no second tombstone authority"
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

#[test]
fn secret_source_first_start_replays_extra_tombstone_beside_existing_history() {
    use crate::secret_source::SecretSource;
    let dir = temp_dir("secret-source-extra-revocation");
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    let h = crate::rdv_renew::tests::Harness::new(1);
    let extra = h.original.tombstones[0].clone();
    let mut existing = extra.clone();
    existing.x25519_pubkey_hex = fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public()
        .to_hex();
    store.rdv_append_tombstone(&existing).unwrap();
    crate::rdv_control::write_credential(&h.path, &h.original).unwrap();
    let source = SecretSource::from_keypair(h.keypair.clone(), store.clone());
    source.initialize_credential(&h.path).unwrap();
    assert_eq!(
        store.enrollment_tombstones().unwrap(),
        vec![existing.clone(), extra.clone()]
    );
    assert!(store
        .rdv_is_tombstoned(PublicKey::from_hex(&extra.x25519_pubkey_hex).unwrap())
        .unwrap());
    source.initialize_credential(&h.path).unwrap();
    assert_eq!(
        store.enrollment_tombstones().unwrap(),
        vec![existing, extra],
        "restart must not duplicate either revocation"
    );
    drop(source);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn enrollment_trust_exports_public_pins_and_accepts_pre72_documents() {
    let source = temp_dir("enrollment-trust-source");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let pin =
        serde_json::json!(
            fed_core::rdv::AccountSigningKeyPair::from_seed("account-pin", [7; 32]).pin()
        );
    store
        .set_enrollment_fields(&[
            ("account_signing_key", pin.clone()),
            ("account_id", serde_json::json!("account")),
        ])
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    assert_eq!(document.tables["fed_enrollment_state"].len(), 2);
    assert!(
        !document.tables.contains_key("fed_identity"),
        "the local identity is not portable trust"
    );
    let restored = temp_dir("enrollment-trust-current");
    import_trust_document(&artifact.bytes, &restored, None).unwrap();
    let store = FedStore::open(&descriptor(&restored)).unwrap();
    assert_eq!(
        store.enrollment_field("account_signing_key").unwrap(),
        Some(pin)
    );
    drop(store);
    document.schema_version = 71;
    document.tables.remove("fed_enrollment_state");
    document.digest = trust_digest(&document).unwrap();
    let old = temp_dir("enrollment-trust-old");
    import_trust_document(&serde_json::to_vec(&document).unwrap(), &old, None).unwrap();
    let store = FedStore::open(&descriptor(&old)).unwrap();
    assert!(store
        .enrollment_field("account_signing_key")
        .unwrap()
        .is_none());
    drop(store);
    fs::remove_dir_all(source).unwrap();
    fs::remove_dir_all(restored).unwrap();
    fs::remove_dir_all(old).unwrap();
}
