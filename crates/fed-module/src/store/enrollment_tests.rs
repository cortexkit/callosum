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
fn enrollment_intents_track_challenge_across_restart_and_keep_legacy_uncertainty() {
    let dir = temp_dir("enrollment-intent-challenge");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(!store
        .mark_challenged_enrollment_submission("first", "challenge-a")
        .unwrap());
    drop(store);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store
        .mark_challenged_enrollment_submission("retry", "challenge-a")
        .unwrap());
    assert!(!store
        .mark_challenged_enrollment_submission("other", "challenge-b")
        .unwrap());
    store.clear_enrollment_submission("first").unwrap();
    store.clear_enrollment_submission("retry").unwrap();
    assert!(!store
        .mark_challenged_enrollment_submission("fresh", "challenge-a")
        .unwrap());
    store.mark_enrollment_submission("legacy").unwrap();
    assert!(store
        .mark_challenged_enrollment_submission("potential-retry", "challenge-c")
        .unwrap());
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn enrollment_sealing_key_ids_are_not_exported_as_trust() {
    let source = temp_dir("enrollment-key-intents-trust");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let uncertain = "23".repeat(32);
    let previous = "42".repeat(32);
    store.mark_enrollment_submission(&uncertain).unwrap();
    store
        .record_previous_enrollment_seal(Some(&previous))
        .unwrap();
    drop(store);

    let store = FedStore::open(&descriptor(&source)).unwrap();
    assert_eq!(
        store.uncertain_enrollment_keys().unwrap(),
        vec![uncertain.clone()]
    );
    assert_eq!(
        store.previous_enrollment_seal().unwrap(),
        Some(Some(previous.clone()))
    );
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let exported = std::str::from_utf8(&artifact.bytes).unwrap();
    assert!(!exported.contains(&uncertain));
    assert!(!exported.contains(&previous));
    assert!(!exported.contains("fed_enrollment_seal_intent"));
    assert!(!exported.contains("fed_enrollment_previous_seal"));
    fs::remove_dir_all(source).unwrap();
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
    document.tables.remove("approval_key_removals");
    remove_paired_device_tables(&mut document);
    document.tables.remove("device_access_choices");
    document.tables.remove("device_access_revisions");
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

#[test]
fn trust_export_and_legacy_import_omit_local_join_workflow() {
    let source = TestDir::new("trust-local-join-source");
    let directory = TestDir::new("trust-local-join-restore");
    let pin =
        serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed("pin", [7; 32]).pin());
    let account = serde_json::json!("account");
    let local_attempt = serde_json::json!({"machine_key_id": "local-vault-id", "push_seal_pubkey_hex": "local-push-seal"});
    let local_result = serde_json::json!({"state": "active"});
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .set_enrollment_fields(&[
            ("account_signing_key", pin.clone()),
            ("account_id", account.clone()),
            (crate::pair_join::ATTEMPT_FIELD, local_attempt.clone()),
            (crate::pair_join::RESULT_FIELD, local_result.clone()),
            (REMOVED_FROM_ACCOUNT, serde_json::json!({"account_id": "a"})),
            (PAIRINGS_BEFORE_REJOIN, serde_json::json!({"key": "id"})),
            (
                OUTSIDE_SHARED_PERMISSIONS,
                serde_json::json!({"account_id": "a", "group": "unknown"}),
            ),
            (CATCHING_UP_AFTER_RETURN, serde_json::json!({"nonce": "n"})),
            (DEVICE_LIST_IS_WHOLE, true.into()),
        ])
        .unwrap();
    drop(store);

    let export = export_trust_document(&source.join("store.db")).unwrap();
    let mut legacy: TrustDocument = serde_json::from_slice(&export.bytes).unwrap();
    let rows = legacy.tables.get_mut("fed_enrollment_state").unwrap();
    let exported_names: BTreeSet<_> = rows
        .iter()
        .map(|row| match &row["name"] {
            TrustSqlValue::Text(name) => name.clone(),
            other => panic!("expected text name, got {other:?}"),
        })
        .collect();
    // Reconstitute the rows as they appeared in an already-issued document.
    rows.retain(|row| {
        ![
            crate::pair_join::ATTEMPT_FIELD,
            crate::pair_join::RESULT_FIELD,
        ]
        .iter()
        .any(|name| row["name"] == TrustSqlValue::Text((*name).into()))
    });
    for (name, value) in [
        (crate::pair_join::ATTEMPT_FIELD, local_attempt),
        (crate::pair_join::RESULT_FIELD, local_result),
    ] {
        rows.push(TrustRow::from([
            ("name".into(), TrustSqlValue::Text(name.into())),
            ("value_json".into(), TrustSqlValue::Text(value.to_string())),
        ]));
    }
    legacy.digest = trust_digest(&legacy).unwrap();
    import_trust_document(&serde_json::to_vec(&legacy).unwrap(), &directory, None).unwrap();
    let restored = FedStore::open(&descriptor(&directory)).unwrap();
    assert_eq!(
        restored.enrollment_field("account_id").unwrap(),
        Some(account)
    );
    assert_eq!(
        restored.enrollment_field("account_signing_key").unwrap(),
        Some(pin)
    );
    assert_eq!(
        (
            exported_names,
            restored
                .enrollment_field(crate::pair_join::ATTEMPT_FIELD)
                .unwrap(),
            restored
                .enrollment_field(crate::pair_join::RESULT_FIELD)
                .unwrap(),
        ),
        (
            BTreeSet::from(["account_id".into(), "account_signing_key".into()]),
            None,
            None
        ),
    );
}

#[test]
fn authentication_snapshot_never_reads_revocation_history() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let h = crate::rdv_renew::tests::Harness::new(1);
    let store = h.secrets.store_for_test();
    store
        .store
        .with_conn_mut(|connection| {
            connection.authorizer(Some(|context: AuthContext<'_>| match context.action {
                AuthAction::Read {
                    table_name: "rdv_tombstones",
                    ..
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }))
        })
        .unwrap();
    let authentication = h.secrets.authentication_credential().unwrap();
    assert_eq!(authentication.device_token, h.original.device_token);
    assert_eq!(
        authentication.account_signing_key,
        h.original.account_signing_key
    );
    assert!(authentication.tombstones.is_empty());
    assert!(
        h.secrets.credential().is_err(),
        "the same guard must reject a full-state history scan"
    );
    store
        .store
        .with_conn_mut(|connection| {
            connection.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        })
        .unwrap();
}

#[test]
fn secret_source_bad_token_still_imports_readable_revocations() {
    use crate::secret_source::SecretSource;
    for token in [
        None,
        Some(serde_json::json!(42)),
        Some(serde_json::json!("not-a-device-token")),
    ] {
        let dir = temp_dir("secret-source-readable-revocations");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let h = crate::rdv_renew::tests::Harness::new(1);
        let path = dir.join("credential.json");
        let mut document = serde_json::to_value(&h.original).unwrap();
        match token {
            Some(token) => {
                document["device_token"] = token;
            }
            None => {
                document.as_object_mut().unwrap().remove("device_token");
            }
        }
        crate::secret_source::files::write_credential_locked_with(
            &path,
            &document,
            crate::secret_source::files::protect_credential_file,
        )
        .unwrap();
        let source = SecretSource::from_keypair(h.keypair.clone(), store.clone());
        source.initialize_credential(&path).unwrap();
        let revoked = PublicKey::from_hex(&h.original.tombstones[0].x25519_pubkey_hex).unwrap();
        assert!(
            store.rdv_is_tombstoned(revoked).unwrap(),
            "readable revocation must survive a malformed or missing token"
        );
        assert_eq!(
            store.enrollment_field("account_signing_key").unwrap(),
            Some(serde_json::json!(h.original.account_signing_key))
        );
        assert!(source.account_id().is_err());
        drop(source);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn secret_source_missing_and_plain_token_files_start_and_allow_login_repair() {
    use crate::secret_source::SecretSource;
    for legacy in [false, true] {
        let dir = temp_dir("secret-source-legacy-repair");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let h = crate::rdv_renew::tests::Harness::new(1);
        let path = dir.join("credential.json");
        if legacy {
            fs::write(&path, "legacy-plain-token\n").unwrap();
            cortexkit_lease::protect_file(&path).unwrap();
        }
        let source = SecretSource::from_keypair(h.keypair.clone(), store.clone());
        source.initialize_credential(&path).unwrap();
        assert!(source.token().is_err());
        source
            .publish_sign_in(
                h.original.device_token.clone(),
                h.original.account_signing_key.clone(),
            )
            .unwrap();
        assert_eq!(source.token().unwrap(), h.original.device_token);
        assert_eq!(
            source
                .authentication_credential()
                .unwrap()
                .account_signing_key,
            h.original.account_signing_key
        );
        drop(source);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn secret_source_malformed_structured_json_refuses_startup_with_recovery() {
    use crate::secret_source::SecretSource;
    for bytes in [
        b"{broken".as_slice(),
        b"[{}]".as_slice(),
        b"\xef\xbb\xbf{broken".as_slice(),
    ] {
        let dir = temp_dir("secret-source-structured-corruption");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let path = dir.join("credential.json");
        fs::write(&path, bytes).unwrap();
        cortexkit_lease::protect_file(&path).unwrap();
        let identity = Arc::new(fed_core::identity::DeviceKeypair::generate().unwrap());
        let source = SecretSource::from_keypair(identity, store.clone());
        let error = source.initialize_credential(&path).unwrap_err();
        for expected in [
            path.to_str().unwrap(),
            "malformed structured JSON",
            "move",
            "aside",
            "restart callosum",
            "ck callosum login",
        ] {
            assert!(error.contains(expected), "{error}");
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(store.enrollment_tombstones().unwrap().is_empty());
        drop(source);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}
