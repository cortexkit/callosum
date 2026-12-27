use super::replacement::insert_replacement_tx;
use super::*;

const OWN_KEY: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
const T1: u64 = 1_798_286_400_000;

fn new_claim(at_ms: u64, by: Option<&str>) -> NewReplacement {
    NewReplacement {
        own_x25519_hex: OWN_KEY.to_owned(),
        by: by.map(str::to_owned),
        at_ms,
        same_key: false,
        own_counts_since_ms: None,
    }
}

fn row_count(store: &FedStore) -> i64 {
    store
        .store
        .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM replacements", [], |row| row.get(0)))
        .unwrap()
}

#[test]
fn replacement_id_is_pinned_and_opaque_shaped() {
    assert_eq!(
        replacement_id(OWN_KEY, T1),
        "9f8405f81a72fafbba4d45fb33404834"
    );
    let id = replacement_id(OWN_KEY, T1);
    assert_eq!(id.len(), 32);
    assert!(id
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(id, replacement_id(OWN_KEY, T1));
    assert_ne!(id, replacement_id(OWN_KEY, T1 + 1));
}

#[test]
fn replacement_copy_start_uses_local_counts_and_seeds_an_older_row() {
    let dir = TestDir::new("replacement-copy");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let before = MIGRATIONS
        .iter()
        .position(|step| step.version == SAME_KEY_REPLACEMENT_SCHEMA)
        .unwrap();
    let old = MarkedChain::new(&MIGRATIONS[..before], &[]);
    let sqlite = open_sqlite(&descriptor).unwrap();
    sqlite.migrate_marked("fed", old).unwrap();
    sqlite.with_conn(|conn| conn.execute(
        "INSERT INTO replacements (id, by_name, at_ms, state) VALUES ('old', 'Studio', ?1, 'replaced')", [i64::try_from(T1).unwrap()],
    )).unwrap();
    drop(sqlite);

    let store = FedStore::open(&descriptor).unwrap();
    let mut watch = store.management_signals.subscribe_replacement();
    let old_row = store.replacement().unwrap().unwrap();
    assert!(!old_row.same_key);
    assert!(serde_json::to_value(&old_row)
        .unwrap()
        .get("same_key")
        .is_none());
    // The person had already answered a long time ago, but the older program
    // did not keep that answer with the row. This first start must not keep it.
    store.reconcile_replacement_at_start(300).unwrap();
    assert_eq!(store.replacement().unwrap().unwrap(), old_row);
    assert!(!watch.has_changed().unwrap());
    store.reconcile_replacement_at_start(300).unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );
    store.reconcile_replacement_at_start(301).unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Kept
    );
    assert!(watch.has_changed().unwrap());
    watch.borrow_and_update();

    let mut copy = new_claim(T1 + 1, None);
    copy.same_key = true;
    copy.own_counts_since_ms = Some(5);
    assert!(store.record_replacement(&copy).unwrap());
    assert!(!store.record_replacement(&copy).unwrap());
    copy.at_ms += 1;
    assert!(store.record_replacement(&copy).unwrap());
    assert_eq!(row_count(&store), 3);
    let row = store.replacement().unwrap().unwrap();
    assert_eq!(row.at_ms, T1 + 2);
    assert_eq!(serde_json::to_value(&row).unwrap()["same_key"], true);
    store.reconcile_replacement_at_start(4).unwrap();
    store.reconcile_replacement_at_start(5).unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Replaced
    );
    store.reconcile_replacement_at_start(6).unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().state,
        ReplacementState::Kept
    );
}

#[test]
fn replacement_rows_order_by_at_ms_and_survive_sign_in_and_restarts() {
    let dir = TestDir::new("replacement-rows");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(store.replacement().unwrap(), None);
    assert_eq!(
        store
            .keep_replacement("9f8405f81a72fafbba4d45fb33404834")
            .unwrap(),
        KeepReplacement::NotCurrent
    );

    let mut watch = store.management_signals.subscribe_replacement();
    let commits_before = store.durable_transaction_commit_count();
    assert!(store
        .record_sign_out_of_removed_computer(
            "account-one",
            &serde_json::Value::Null,
            T1 + 5,
            Some(&new_claim(T1, Some("Studio"))),
        )
        .unwrap());
    assert_eq!(
        store.durable_transaction_commit_count(),
        commits_before + 1,
        "sign-out record and replacement row commit in one transaction"
    );
    assert!(store
        .enrollment_field(REMOVED_FROM_ACCOUNT)
        .unwrap()
        .is_some());
    let first = store.replacement().unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::json!({
            "id": replacement_id(OWN_KEY, T1),
            "by": "Studio",
            "at_ms": T1,
            "state": "replaced",
        })
    );
    let seen = *watch.borrow_and_update();

    // Hearing the same replacement again makes no second row and no signal.
    assert!(!store
        .record_sign_out_of_removed_computer(
            "account-one",
            &serde_json::Value::Null,
            T1 + 50,
            Some(&new_claim(T1, Some("Studio"))),
        )
        .unwrap());
    assert_eq!(row_count(&store), 1);
    assert_eq!(*watch.borrow(), seen, "unchanged row raises no signal");

    let KeepReplacement::Kept(kept) = store.keep_replacement(&first.id).unwrap() else {
        panic!("a replaced row becomes kept");
    };
    assert_eq!(kept.state, ReplacementState::Kept);
    let seen_after_keep = *watch.borrow_and_update();
    assert!(seen_after_keep > seen);

    // Neither the same replacement again, nor an older one, turns `kept` back.
    for heard in [
        new_claim(T1, Some("Studio")),
        new_claim(T1 - 1_000, Some("Old")),
    ] {
        assert!(!store
            .record_sign_out_of_removed_computer(
                "account-one",
                &serde_json::Value::Null,
                T1 + 100,
                Some(&heard),
            )
            .unwrap());
    }
    assert_eq!(row_count(&store), 1);
    assert_eq!(store.replacement().unwrap(), Some(kept.clone()));
    assert_eq!(*watch.borrow(), seen_after_keep);
    assert_eq!(
        store
            .keep_replacement("00000000000000000000000000000000")
            .unwrap(),
        KeepReplacement::NotCurrent
    );
    assert_eq!(
        store.keep_replacement(&first.id).unwrap(),
        KeepReplacement::AlreadyKept(kept.clone())
    );
    assert_eq!(
        *watch.borrow(),
        seen_after_keep,
        "already kept writes nothing"
    );

    // A newer replacement after `kept` is a new row with a new id and counts.
    let t2 = T1 + 3_600_000;
    assert!(store
        .record_sign_out_of_removed_computer(
            "account-one",
            &serde_json::Value::Null,
            t2 + 1,
            Some(&new_claim(t2, None)),
        )
        .unwrap());
    let second = store.replacement().unwrap().unwrap();
    assert_ne!(second.id, first.id);
    assert_eq!(second.id, replacement_id(OWN_KEY, t2));
    assert_eq!(second.by, None);
    assert_eq!(second.state, ReplacementState::Replaced);
    assert_eq!(row_count(&store), 2);
    let value = serde_json::to_value(&second).unwrap();
    assert!(
        value.get("by").is_none(),
        "an unnamed replacement omits `by`"
    );
    assert!(value["at_ms"].is_u64(), "`at_ms` is a JSON number");

    // `kept` survives a restart.
    assert!(matches!(
        store.keep_replacement(&second.id).unwrap(),
        KeepReplacement::Kept(_)
    ));
    drop(store);
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store.replacement().unwrap().as_ref().map(|r| &r.state),
        Some(&ReplacementState::Kept)
    );
    assert_eq!(store.replacement().unwrap().unwrap().id, second.id);

    // A new sign-in clears the sign-out record, not the replacement row.
    store
        .set_sign_in_fields(&[
            ("account_id", serde_json::json!("account-one")),
            (
                "account_signing_key",
                serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed(
                    "pin-a", [3; 32]
                )
                .pin()),
            ),
        ])
        .unwrap();
    assert!(store
        .enrollment_field(REMOVED_FROM_ACCOUNT)
        .unwrap()
        .is_none());
    assert_eq!(
        store.replacement().unwrap().unwrap().id,
        second.id,
        "a new sign-in leaves the replacement alone"
    );

    // A change of account leaves it alone, and a newer replacement of the new
    // account still orders after the old one.
    store
        .set_sign_in_fields(&[("account_id", serde_json::json!("account-two"))])
        .unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().id,
        second.id,
        "a change of account leaves the replacement alone"
    );

    // A new pairing leaves it alone too.
    let peer = PublicKey::try_from_bytes([0x42; 32]).unwrap();
    store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    assert_eq!(
        store.replacement().unwrap().unwrap().id,
        second.id,
        "a new pairing leaves the replacement alone"
    );
    assert!(store
        .record_sign_out_of_removed_computer(
            "account-two",
            &serde_json::Value::Null,
            t2 + 50,
            Some(&new_claim(t2 + 60_000, Some("Laptop"))),
        )
        .unwrap());
    let third = store.replacement().unwrap().unwrap();
    assert_eq!(third.by.as_deref(), Some("Laptop"));
    assert_eq!(third.state, ReplacementState::Replaced);
    drop(store);
}

#[test]
fn replacement_is_never_exported_and_survives_a_trust_import() {
    let source_dir = TestDir::new("replacement-trust-source");
    let pin = serde_json::json!(fed_core::rdv::AccountSigningKeyPair::from_seed(
        "pin-src", [4; 32]
    )
    .pin());
    {
        let source = FedStore::open(&trust_store_descriptor(&source_dir.join("store.db"))).unwrap();
        source
            .set_enrollment_fields(&[
                ("account_id", serde_json::json!("account-src")),
                ("account_signing_key", pin.clone()),
            ])
            .unwrap();
        with_write_transaction(&source, |tx| {
            insert_replacement_tx(tx, &new_claim(T1, Some("Studio")))
        })
        .unwrap();
        assert!(source.replacement().unwrap().is_some());
    }
    let artifact = export_trust_document(&source_dir.join("store.db")).unwrap();
    assert!(DERIVED_TABLES.contains(&"replacements"));
    assert!(!EPHEMERAL_TABLES.contains(&"replacements"));
    assert!(!TRUST_TABLES.iter().any(|spec| spec.name == "replacements"));

    assert!(
        !String::from_utf8_lossy(&artifact.bytes).contains("replacements"),
        "a trust export never names the replacement table"
    );

    // A crafted document that carries the table is refused; the very same
    // target then accepts the clean document, which differs only in that table.
    let mut forged: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    forged.tables.insert("replacements".to_owned(), Vec::new());
    forged.digest = trust_digest(&forged).unwrap();
    let forged_bytes = serde_json::to_vec(&forged).unwrap();

    // The target already holds a replacement row of its own. It is not in
    // TRUST_TABLES or NEVER_RESTORE_TABLES, so it does not block an import.
    let target_dir = TestDir::new("replacement-trust-target");
    let local_claim = new_claim(T1 + 9_000, Some("Local Studio"));
    {
        let target = FedStore::open(&trust_store_descriptor(&target_dir.join("store.db"))).unwrap();
        with_write_transaction(&target, |tx| insert_replacement_tx(tx, &local_claim)).unwrap();
        assert_eq!(target.replacement().unwrap().unwrap().at_ms, T1 + 9_000);
    }

    let refused = import_trust_document(&forged_bytes, &target_dir, None).unwrap_err();
    assert!(
        refused.to_string().contains("replacements"),
        "refusal names the forbidden table: {refused}"
    );
    import_trust_document(&artifact.bytes, &target_dir, None).unwrap();

    let imported = FedStore::open(&trust_store_descriptor(&target_dir.join("store.db"))).unwrap();
    assert_eq!(
        imported.enrollment_field("account_signing_key").unwrap(),
        Some(pin),
        "the trust import really ran and imported the pin"
    );
    let kept = imported.replacement().unwrap().unwrap();
    assert_eq!(kept.at_ms, T1 + 9_000);
    assert_eq!(kept.by.as_deref(), Some("Local Studio"));
    assert_eq!(kept.id, replacement_id(OWN_KEY, T1 + 9_000));
    assert_eq!(row_count(&imported), 1);
}

#[test]
fn a_failed_replacement_write_rolls_back_the_sign_out_too() {
    let dir = TestDir::new("replacement-atomic");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();

    // Deny writes to the replacement table: neither the row nor the sign-out record lands.
    store
        .observe_sql_for_test(|context| match context.action {
            rusqlite::hooks::AuthAction::Insert {
                table_name: "replacements",
            } => rusqlite::hooks::Authorization::Deny,
            _ => rusqlite::hooks::Authorization::Allow,
        })
        .unwrap();
    assert!(store
        .record_sign_out_of_removed_computer(
            "account-one",
            &serde_json::Value::Null,
            T1,
            Some(&new_claim(T1, Some("Studio"))),
        )
        .is_err());
    store
        .observe_sql_for_test(|_| rusqlite::hooks::Authorization::Allow)
        .unwrap();
    assert_eq!(store.replacement().unwrap(), None);
    assert_eq!(store.enrollment_field(REMOVED_FROM_ACCOUNT).unwrap(), None);
    assert_eq!(row_count(&store), 0);

    // The same call with the refusal lifted goes through and writes both.
    assert!(store
        .record_sign_out_of_removed_computer(
            "account-one",
            &serde_json::Value::Null,
            T1,
            Some(&new_claim(T1, Some("Studio"))),
        )
        .unwrap());
    assert!(store.replacement().unwrap().is_some());
    assert!(store
        .enrollment_field(REMOVED_FROM_ACCOUNT)
        .unwrap()
        .is_some());
}
