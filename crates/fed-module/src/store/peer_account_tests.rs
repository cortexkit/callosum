// Which account a store gives its devices to when it is upgraded, exported and imported.

fn account_pin(seed: u8) -> fed_core::rdv::AccountSigningKeyPin {
    fed_core::rdv::AccountSigningKeyPair::from_seed("owner", [seed; 32]).pin()
}

fn owner_of(store: &FedStore, peer: PublicKey) -> Option<String> {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT binding FROM rdv_peer_accounts WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()],
                |row| row.get(0),
            )
            .optional()
        })
        .unwrap()
}

/// One device that is known only by its counter, and one only by its removal.
fn seed_unowned_devices(conn: &rusqlite::Connection) -> rusqlite::Result<[PublicKey; 2]> {
    let [listed, removed] = std::array::from_fn(|_| {
        fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public()
    });
    conn.execute(
        "INSERT INTO rdv_supersession VALUES (?1, '7', 'enrollment', '1')",
        [listed.to_hex()],
    )?;
    let record = LocalTombstoneRecord {
        x25519_pubkey_hex: removed.to_hex(),
        enrollment_id: "enrollment".into(),
        generation: DecimalString::from(1),
        supersession_generation: Some(DecimalString::from(9)),
        issued_at_ms: DecimalString::from(1),
    };
    conn.execute(
        "INSERT INTO rdv_tombstones (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
             record_json, created_ms, supersession_generation)
         VALUES (?1, 'enrollment', '1', '1', ?2, 1, '9')",
        [removed.to_hex(), serde_json::to_string(&record).unwrap()],
    )?;
    Ok([listed, removed])
}

#[test]
fn an_older_store_gives_its_devices_to_the_account_it_was_signed_in_to_last() {
    let pin = account_pin(1);
    let binding = cortexkit_fed_client::control::account_binding_for_pin("one", &pin);
    let field = |name: &str, value: serde_json::Value| (name.to_owned(), value);
    for (label, fields, expected) in [
        (
            "signed in",
            vec![
                field("account_id", serde_json::json!("one")),
                field("account_signing_key", serde_json::json!(pin)),
            ],
            Some(binding.clone()),
        ),
        (
            "removed from its account",
            vec![field(
                REMOVED_FROM_ACCOUNT,
                serde_json::json!({"account_id": "one", "removed_at_ms": 1,
                    "account_signing_key": pin}),
            )],
            Some(binding),
        ),
        (
            "its account was deleted",
            vec![field(
                DELETED_ACCOUNT,
                serde_json::json!({"account_id": "one", "deleted_at_ms": 1}),
            )],
            Some("account:one".to_owned()),
        ),
        ("no account is known", vec![], None),
    ] {
        let root = temp_dir("peer-account-upgrade");
        let old = store_at_schema(&root, PEER_ACCOUNT_SCHEMA - 1);
        let peers = old
            .with_conn(|conn| {
                for (name, value) in &fields {
                    conn.execute(
                        "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)",
                        [name, &value.to_string()],
                    )?;
                }
                seed_unowned_devices(conn)
            })
            .unwrap();
        old.with_conn(rebuild_rdv_tombstone_summaries_conn).unwrap();
        drop(old);
        let store = FedStore::open(&descriptor(&root)).unwrap();
        for peer in peers {
            assert_eq!(owner_of(&store, peer), expected, "{label}");
        }
        assert!(store.rdv_is_tombstoned(peers[1]).unwrap(), "{label}");
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }
}

/// A restored store must go on telling the accounts apart. An export from before the owners were
/// recorded names only the account that its computer was signed in to.
#[test]
fn a_trust_restore_keeps_the_account_of_each_device() {
    let source = temp_dir("peer-account-export");
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let pin = account_pin(2);
    let binding = cortexkit_fed_client::control::account_binding_for_pin("two", &pin);
    store
        .set_sign_in_fields(&[
            ("account_id", serde_json::json!("two")),
            ("account_signing_key", serde_json::json!(pin)),
        ])
        .unwrap();
    let [listed, removed] = store.store.with_conn(seed_unowned_devices).unwrap();
    store
        .store
        .with_conn(|conn| {
            rebuild_rdv_tombstone_summaries_conn(conn)?;
            conn.execute(
                "INSERT INTO rdv_peer_accounts VALUES (?1, 'former'), (?2, ?3)",
                [&removed.to_hex(), &listed.to_hex(), &binding],
            )
        })
        .unwrap();
    drop(store);

    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut older: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    older.schema_version = PEER_ACCOUNT_SCHEMA - 1;
    older.tables.remove("rdv_peer_accounts");
    older.digest = trust_digest(&older).unwrap();
    let older = serde_json::to_vec(&older).unwrap();
    for (document, former) in [(&artifact.bytes, "former"), (&older, binding.as_str())] {
        let target = temp_dir("peer-account-import");
        import_trust_document(document, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        assert_eq!(
            owner_of(&restored, listed).as_deref(),
            Some(binding.as_str())
        );
        assert_eq!(owner_of(&restored, removed).as_deref(), Some(former));
        assert!(restored.rdv_is_tombstoned(removed).unwrap());
        drop(restored);
        std::fs::remove_dir_all(target).ok();
    }
    std::fs::remove_dir_all(source).ok();
}

/// Audit finding, fails today: a computer and a device had changed the account together under a
/// version that didn't record owners yet. The upgrade takes the former account's removal of the
/// device for one of the account they are in now, whose list names the device.
#[test]
fn audit2_an_upgrade_after_an_account_change_locks_no_member_out() {
    let root = temp_dir("audit2-peer-account-upgrade");
    let pin = account_pin(2);
    let old = store_at_schema(&root, PEER_ACCOUNT_SCHEMA - 1);
    let [_, member] = old
        .with_conn(|conn| {
            for (name, value) in [
                ("account_id", serde_json::json!("two")),
                ("account_signing_key", serde_json::json!(pin)),
            ] {
                conn.execute(
                    "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)",
                    [name, &value.to_string()],
                )?;
            }
            seed_unowned_devices(conn)
        })
        .unwrap();
    old.with_conn(rebuild_rdv_tombstone_summaries_conn).unwrap();
    drop(old);
    let store = FedStore::open(&descriptor(&root)).unwrap();
    store
        .qr_select_vault_credential(true, now_unix_ms())
        .unwrap();
    let binding = store.qr_account_binding().unwrap();
    assert!(binding.is_some());
    store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(member, &[], Some(1), Some("in-two"), false)],
            1,
            &[],
            &[],
            binding.as_deref(),
            &[],
        )
        .unwrap();
    assert!(
        !store.rdv_is_tombstoned(member).unwrap(),
        "a member of the account stays banned"
    );
    drop(store);
    std::fs::remove_dir_all(root).ok();
}
