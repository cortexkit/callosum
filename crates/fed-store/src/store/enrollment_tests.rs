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
    fs::remove_dir_all(dir).ok();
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
    fs::remove_dir_all(source).ok();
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
    fs::remove_dir_all(source).ok();
    fs::remove_dir_all(restored).ok();
    fs::remove_dir_all(old).ok();
}

#[test]
fn trust_export_and_legacy_import_omit_local_join_workflow() {
    use super::pairing::OWN_LISTED_ENROLLMENT;
    use super::shared_permissions::{ALLOWED_ACCOUNT, CONFIRMED_ACCOUNT, SHARED_MEMBERSHIP};

    let source = TestDir::new("trust-local-join-source");
    let directory = TestDir::new("trust-local-join-restore");
    let pin =
        serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed("pin", [7; 32]).pin());
    let account = serde_json::json!("account");
    let local_attempt = serde_json::json!({"machine_key_id": "local-vault-id", "push_seal_pubkey_hex": "local-push-seal"});
    let local_result = serde_json::json!({"state": "active"});
    let local_leave = serde_json::json!({"account": "account", "confirmed": {"at_ms": 1}});
    let leave_sign_in = serde_json::json!("this-enrollment");
    let membership = serde_json::json!("ab".repeat(16));
    let listed_enrollment = serde_json::json!({"binding":"one-account","enrollment_id":"local-id"});
    let confirmed = serde_json::json!({"account":"former-account"});
    let allowed = serde_json::json!({"account":"next-account","until_ms":1});
    let outside = serde_json::json!({"account_id":"former-account","group":"unknown"});
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .set_enrollment_fields(&[
            ("account_signing_key", pin.clone()),
            ("account_id", account.clone()),
        ])
        .unwrap();
    store
        .set_enrollment_fields(&[
            (crate::pair_join::ATTEMPT_FIELD, local_attempt.clone()),
            (crate::pair_join::RESULT_FIELD, local_result.clone()),
            (crate::pair_join::LEAVE_FIELD, local_leave.clone()),
            (crate::pair_join::LEAVE_SIGN_IN_FIELD, leave_sign_in.clone()),
            (REMOVED_FROM_ACCOUNT, serde_json::json!({"account_id": "a"})),
            (PAIRINGS_BEFORE_REJOIN, serde_json::json!({"key": "id"})),
            (OUTSIDE_SHARED_PERMISSIONS, outside.clone()),
            (CONFIRMED_ACCOUNT, confirmed.clone()),
            (ALLOWED_ACCOUNT, allowed.clone()),
            (CATCHING_UP_AFTER_RETURN, serde_json::json!({"nonce": "n"})),
            (SHARED_MEMBERSHIP, membership.clone()),
            (DEVICE_LIST_IS_WHOLE, true.into()),
            (OWN_LISTED_ENROLLMENT, listed_enrollment.clone()),
        ])
        .unwrap();
    store
        .keep_notice(&serde_json::json!({"title": "a notice", "key": "k"}))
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
            SHARED_MEMBERSHIP,
            OUTSIDE_SHARED_PERMISSIONS,
            CONFIRMED_ACCOUNT,
            ALLOWED_ACCOUNT,
        ]
        .iter()
        .any(|name| row["name"] == TrustSqlValue::Text((*name).into()))
    });
    for (name, value) in [
        (crate::pair_join::ATTEMPT_FIELD, local_attempt),
        (crate::pair_join::RESULT_FIELD, local_result),
        (crate::pair_join::LEAVE_FIELD, local_leave),
        (crate::pair_join::LEAVE_SIGN_IN_FIELD, leave_sign_in),
        (SHARED_MEMBERSHIP, membership.clone()),
        (OWN_LISTED_ENROLLMENT, listed_enrollment),
        (OUTSIDE_SHARED_PERMISSIONS, outside),
        (CONFIRMED_ACCOUNT, confirmed),
        (ALLOWED_ACCOUNT, allowed),
    ] {
        rows.push(TrustRow::from([
            ("name".into(), TrustSqlValue::Text(name.into())),
            ("value_json".into(), TrustSqlValue::Text(value.to_string())),
        ]));
    }
    legacy.digest = trust_digest(&legacy).unwrap();
    import_trust_document(&serde_json::to_vec(&legacy).unwrap(), &directory, None).unwrap();
    let restored = FedStore::open(&descriptor(&directory)).unwrap();
    assert_eq!(restored.enrollment_field(SHARED_MEMBERSHIP).unwrap(), None);
    assert_eq!(
        restored.enrollment_field(OWN_LISTED_ENROLLMENT).unwrap(),
        None
    );
    for name in [
        OUTSIDE_SHARED_PERMISSIONS,
        CONFIRMED_ACCOUNT,
        ALLOWED_ACCOUNT,
        crate::pair_join::LEAVE_FIELD,
        crate::pair_join::LEAVE_SIGN_IN_FIELD,
    ] {
        assert_eq!(
            restored.enrollment_field(name).unwrap(),
            None,
            "restore carried {name}"
        );
    }
    assert_ne!(
        restored
            .shared_membership()
            .unwrap()
            .map(serde_json::Value::from),
        Some(membership)
    );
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
