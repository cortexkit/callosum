use super::*;
use crate::approval_public_key::ApprovalKey;

#[test]
fn consent_key_migration_preserves_schema_and_accepts_both_lengths() {
    let dir = temp_dir("consent-key-migration");
    let sqlite = open_sqlite(&descriptor(&dir)).unwrap();
    let legacy = MIGRATIONS
        .iter()
        .position(|migration| migration.version == 93)
        .unwrap();
    sqlite.migrate("fed", &MIGRATIONS[..=legacy]).unwrap();
    let schema = || {
        sqlite
            .with_conn(|conn| {
                let mut query = conn
                    .prepare("SELECT name, coalesce(sql, '') FROM sqlite_schema ORDER BY name")?;
                let rows = query.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let mut before = schema();
    let (_, consent_table) = before
        .iter_mut()
        .find(|(name, _)| name == "consent_keys")
        .unwrap();
    *consent_table =
        consent_table.replace("length(public_key) = 65", "length(public_key) IN (65, 294)");
    let insert = |owner: &str, bytes: &[u8]| {
        sqlite.with_conn(|conn| {
            conn.execute(
                "INSERT INTO consent_keys VALUES (?1, 'pairing:1', ?2, 42)",
                rusqlite::params![owner, bytes],
            )
        })
    };
    let p256 = key(1);
    insert("phone", &p256).unwrap();
    let rsa_schema = &MIGRATIONS[..=legacy + 1];
    sqlite.migrate("fed", rsa_schema).unwrap();
    let rsa = include_bytes!(
        "../../../fed-module/tests/fixtures/approval-rsa/test-only-rsa-primary.spki.der"
    );
    insert("app", rsa).expect("the migrated table must accept an RSA key");
    let mut after = schema();
    let (_, consent_table) = after
        .iter_mut()
        .find(|(name, _)| name == "consent_keys")
        .unwrap();
    *consent_table = consent_table.replace("\"consent_keys\"", "consent_keys");
    assert_eq!(before, after, "only the key length constraint changes");
    assert_eq!(
        sqlite
            .with_conn(|conn| {
                let mut query =
                    conn.prepare("SELECT * FROM consent_keys ORDER BY peer_pubkey_hex")?;
                let rows = query.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap(),
        vec![
            ("app".into(), "pairing:1".into(), rsa.to_vec(), 42),
            ("phone".into(), "pairing:1".into(), p256.to_vec(), 42),
        ]
    );
    for len in [0, 64, 66, 293, 295] {
        assert!(
            insert("bad-length", &vec![0; len]).is_err(),
            "accepted length {len}"
        );
    }
    let rollback = sqlite.migrate("fed", &MIGRATIONS[..=legacy]).unwrap();
    assert!(rollback.store_ahead());
    assert_eq!((rollback.recorded, rollback.chain_max), (94, 93));
    drop(sqlite);
    std::fs::remove_dir_all(dir).ok();
}

fn key(byte: u8) -> [u8; 65] {
    let signer = p256::ecdsa::SigningKey::from_slice(&[byte; 32]).unwrap();
    signer
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

#[test]
fn consent_key_source_migration_classifies_phone_and_app_without_changing_keys_or_times() {
    let dir = temp_dir("consent-key-source");
    let sqlite = store_at_schema(&dir, APPROVAL_KEY_REMOVALS_SCHEMA - 1);
    let phone = DeviceKeypair::generate().unwrap().public();
    let app = DeviceKeypair::generate().unwrap().public();
    let p256 = key(1);
    let rsa = crate::approval_public_key::fixture::SPKI;
    sqlite.with_conn(|conn| {
        for (peer, class, key, time) in [(phone, "phone", p256.as_slice(), 41), (app, "app", rsa, 42)] {
            conn.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                 VALUES (?1, 'local_verified', 1, '0', ?2)",
                rusqlite::params![peer.to_hex(), class],
            )?;
            conn.execute(
                "INSERT INTO consent_keys VALUES (?1, 'pairing:1', ?2, ?3)",
                rusqlite::params![peer.to_hex(), key, time],
            )?;
        }
        Ok(())
    }).unwrap();
    sqlite.migrate("fed", MIGRATIONS).unwrap();
    sqlite.with_conn(|conn| {
        for (peer, key, time, source) in [(phone, p256.as_slice(), 41, "self"), (app, rsa, 42, "vouched")] {
            let actual: (Vec<u8>, i64, String) = conn.query_row(
                "SELECT public_key, registered_ms, source FROM consent_keys WHERE peer_pubkey_hex = ?1",
                [peer.to_hex()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(actual, (key.to_vec(), time, source.to_string()));
        }
        assert!(conn.execute("UPDATE consent_keys SET source = 'other'", []).is_err());
        Ok(())
    }).unwrap();
    drop(sqlite);
    std::fs::remove_dir_all(dir).ok();
}

fn key_fingerprint(byte: u8) -> String {
    crate::approval_public_key::key_fingerprint(&key(byte))
}

#[test]
fn consent_key_voucher_backfill_uses_the_latest_allowed_audit_for_each_device() {
    let dir = temp_dir("consent-key-voucher-backfill");
    let sqlite = store_at_schema(&dir, APPROVAL_KEY_REMOVALS_SCHEMA - 1);
    let [app, no_audit, unknown_voucher, first, second, unknown] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    sqlite.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for (peer, class) in [(app, "app"), (no_audit, "app"), (unknown_voucher, "app"), (first, "computer"), (second, "computer")] {
            tx.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                        VALUES (?1, 'local_verified', 1, '0', ?2)", rusqlite::params![peer.to_hex(), class])?;
            if class == "app" {
                tx.execute("INSERT INTO consent_keys VALUES (?1, 'pairing:1', ?2, 10)", rusqlite::params![peer.to_hex(), key(1).as_slice()])?;
            }
        }
        for (device, voucher, decision) in [(app, first, "allowed"), (app, second, "allowed"),
            (app, first, "refused"), (unknown_voucher, first, "allowed"), (unknown_voucher, unknown, "allowed")] {
            super::super::audit::append_audit_rows_tx(&tx, &[AuditEvent {
                ts_unix_ms: 10, peer_fingerprint: voucher.fingerprint(), incarnation: String::new(),
                seq: 0, module: "callosum".into(), tool: fed_core::approval_key::VOUCH.into(),
                decision: decision.into(), outcome: None, duration_ms: None,
                detail: Some(serde_json::json!({"device_key":device.to_hex()}).to_string()),
            }])?;
        }
        tx.commit()
    }).unwrap();
    drop(sqlite);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .store
        .with_conn(|conn| {
            for (device, expected) in [
                (app, Some(second.to_hex())),
                (no_audit, None),
                (unknown_voucher, None),
            ] {
                let actual: Option<String> = conn.query_row(
                    "SELECT vouched_by FROM consent_keys WHERE peer_pubkey_hex = ?1",
                    [device.to_hex()],
                    |row| row.get(0),
                )?;
                assert_eq!(actual, expected);
                let status = super::super::consent_key::read_key_identity(
                    conn,
                    &device.to_hex(),
                    "pairing:1",
                )?
                .unwrap();
                assert!(
                    !status.fleet.fleet_records,
                    "a roster key alone is not permission to vouch"
                );
                assert_eq!(status.fleet.fleet_since_ms, None);
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// Record that `confirmer` added the app here.
fn added_by(store: &FedStore, app: PublicKey, confirmer: PublicKey) {
    let generation = sql_integer(current_counter(store, app)).unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO remote_pair_grants
                     (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![app.to_hex(), generation, confirmer.to_hex()],
            )
        })
        .unwrap();
}

/// Two computers may add apps here. One of them must not replace the key of an app that
/// the other one uses: it would confirm things here in the name of that app. But the
/// computer that added an app isn't always the one that the app runs on, so the first key
/// may come from any of them.
#[test]
fn a_computer_does_not_replace_the_key_of_another_ones_app() {
    use fed_core::approval_key::{Outcome, Refusal, State};
    let dir = temp_dir("consent-key-vouch-origin");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [added, by_code, adder, other] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for (peer, class) in [
        (added, "app"),
        (by_code, "app"),
        (adder, "computer"),
        (other, "computer"),
    ] {
        pair_as(&path, peer, class);
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    for computer in [adder, other] {
        allow_vouching(&store, computer);
    }
    added_by(&store, added, adder);
    let vouch = |computer, app: PublicKey, byte: Option<u8>| {
        let key =
            byte.map(|byte| crate::approval_public_key::ApprovalKey::parse(&key(byte)).unwrap());
        let outcome = store.approval_key_vouch(
            computer,
            current_counter(&store, computer),
            [1; 16],
            *app.as_bytes(),
            key.as_ref(),
            || true,
        );
        match outcome.unwrap().unwrap() {
            Outcome::Stored { state, .. } => Ok(state),
            Outcome::Refused(refusal) => Err(refusal),
        }
    };
    let has = |app| {
        let key = store.consent_key_status(app, current_counter(&store, app));
        key.unwrap().unwrap().map(|key| key.as_bytes().to_vec())
    };

    // The app runs on the other computer, and got here through the adder.
    assert_eq!(vouch(other, added, Some(9)), Ok(State::Registered));
    assert_eq!(vouch(other, added, Some(8)), Ok(State::Replaced));
    assert_eq!(has(added), Some(key(8).to_vec()));
    assert_eq!(vouch(adder, added, Some(1)), Ok(State::Replaced));
    for byte in [Some(9), Some(1), None] {
        assert_eq!(vouch(other, added, byte), Err(Refusal::NotAllowed));
    }
    assert_eq!(has(added), Some(key(1).to_vec()));
    assert_eq!(vouch(adder, added, Some(2)), Ok(State::Replaced));

    // Nobody recorded who added an app that was paired by code here.
    assert_eq!(vouch(other, by_code, Some(3)), Ok(State::Registered));
    assert_eq!(vouch(adder, by_code, Some(4)), Err(Refusal::NotAllowed));
    assert_eq!(has(by_code), Some(key(3).to_vec()));
    assert_eq!(vouch(other, by_code, Some(4)), Ok(State::Replaced));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn consent_key_voucher_permission_is_live_and_withdrawal_and_restart_are_atomic() {
    let dir = temp_dir("consent-key-voucher-permission");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [app, first, second] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for (peer, class) in [(app, "app"), (first, "computer"), (second, "computer")] {
        rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 30_000, None)
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let permission = |peer, app| {
        let (generation, expected) = store.remote_pair_permission(peer).unwrap().unwrap();
        store.remote_pair_permission_set(
            peer,
            generation,
            expected,
            RemotePairPermission {
                phone: false,
                app,
                computer: false,
                one_app: false,
            },
        )
    };
    let key = crate::approval_public_key::ApprovalKey::parse(&key(1)).unwrap();
    let fingerprint = crate::approval_public_key::key_fingerprint(key.as_bytes());
    // Each time as the computer that added the app: only that one may.
    let vouch = |peer| {
        added_by(&store, app, peer);
        store
            .approval_key_vouch(
                peer,
                current_counter(&store, peer),
                [1; 16],
                *app.as_bytes(),
                Some(&key),
                || true,
            )
            .unwrap()
    };
    let fleet = || {
        store
            .consent_key_status_with_fleet(app, current_counter(&store, app))
            .unwrap()
            .unwrap()
            .unwrap()
            .fleet
    };
    assert!(permission(first, true).unwrap());
    assert!(permission(second, true).unwrap());
    assert!(vouch(first).is_some());
    let initial = fleet().fleet_since_ms.unwrap();
    assert!(fleet().fleet_records);
    assert_eq!(
        store.fleet_device_keys().unwrap()[&fingerprint].registered_at_ms,
        initial
    );
    let registration = registrations(&store, app);

    assert!(vouch(second).is_some());
    assert_eq!(
        fleet().fleet_since_ms,
        Some(initial),
        "a continuous change of voucher keeps its start"
    );
    assert_eq!(registrations(&store, app), registration);
    assert!(permission(first, false).unwrap());
    assert_eq!(
        store.approval_key_removed_after(&fingerprint).unwrap(),
        None
    );
    assert!(fleet().fleet_records, "the latest voucher is authoritative");

    store.store.with_conn(|conn| conn.execute_batch("CREATE TRIGGER reject_test_removal BEFORE INSERT ON approval_key_removals BEGIN SELECT RAISE(FAIL, 'test removal write failed'); END;")).unwrap();
    assert!(permission(second, false).is_err());
    assert!(
        fleet().fleet_records,
        "permission withdrawal rolled back with its removal"
    );
    assert_eq!(
        store.approval_key_removed_after(&fingerprint).unwrap(),
        None
    );
    store
        .store
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER reject_test_removal;"))
        .unwrap();
    assert!(permission(second, false).unwrap());
    let removed = store
        .approval_key_removed_after(&fingerprint)
        .unwrap()
        .unwrap();
    assert!(!fleet().fleet_records);
    assert_eq!(fleet().fleet_since_ms, None);
    let book = store.fleet_device_keys().unwrap();
    assert_eq!(book[&fingerprint].registered_at_ms, 0);
    assert_eq!(book[&fingerprint].removed_after, Some(removed));
    assert_eq!(book[&fingerprint].public_key, key.as_bytes());
    assert!(permission(second, true).unwrap());
    assert!(fleet().fleet_records);
    assert!(fleet().fleet_since_ms.unwrap() > removed);
    assert_eq!(
        store.fleet_device_keys().unwrap()[&fingerprint].registered_at_ms,
        fleet().fleet_since_ms.unwrap()
    );
    assert_eq!(
        store.approval_key_removed_after(&fingerprint).unwrap(),
        Some(removed)
    );
    assert_eq!(registrations(&store, app), registration);

    assert!(permission(second, false).unwrap());
    let removed = store
        .approval_key_removed_after(&fingerprint)
        .unwrap()
        .unwrap();
    assert!(permission(first, true).unwrap());
    assert!(!fleet().fleet_records);
    assert!(vouch(first).is_some());
    assert!(fleet().fleet_records);
    assert!(fleet().fleet_since_ms.unwrap() > removed);
    assert_eq!(registrations(&store, app), registration);

    let distinct_key = crate::approval_public_key::ApprovalKey::parse(&self::key(2)).unwrap();
    let distinct_fingerprint = key_fingerprint(2);
    assert!(store
        .approval_key_vouch(
            first,
            current_counter(&store, first),
            [2; 16],
            *app.as_bytes(),
            Some(&distinct_key),
            || true
        )
        .unwrap()
        .is_some());
    assert!(fleet().fleet_records);
    store
        .rdv_append_tombstone(&supersession_tombstone(first, 1, None, "old-voucher"))
        .unwrap();
    assert!(!fleet().fleet_records);
    assert!(store
        .approval_key_removed_after(&distinct_fingerprint)
        .unwrap()
        .is_some());

    let retired_key = crate::approval_public_key::ApprovalKey::parse(&self::key(3)).unwrap();
    assert!(permission(second, true).unwrap());
    added_by(&store, app, second);
    assert!(store
        .approval_key_vouch(
            second,
            current_counter(&store, second),
            [3; 16],
            *app.as_bytes(),
            Some(&retired_key),
            || true
        )
        .unwrap()
        .is_some());
    assert!(fleet().fleet_records);
    assert_eq!(
        rdv_cli_retire_roster_entry(
            &path,
            &second.to_hex(),
            store.roster_entry(second).unwrap().unwrap().roster_version,
            false
        )
        .unwrap(),
        RosterRetirementOutcome::Retired
    );
    assert!(!fleet().fleet_records);
    assert!(store
        .approval_key_removed_after(&key_fingerprint(3))
        .unwrap()
        .is_some());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

fn pair_phone(path: &Path, phone: PublicKey) {
    rdv_cli_begin_pairing_ceremony_for_machine(path, phone, now_unix_ms() + 30_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, phone, None, "phone").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

fn current_pairing(store: &FedStore, phone: PublicKey) -> String {
    let state = store.paired_device_snapshot(phone).unwrap().unwrap();
    pairing_id(store.incarnation(), state.ceremony_counter)
}

fn current_counter(store: &FedStore, phone: PublicKey) -> u64 {
    store
        .paired_device_snapshot(phone)
        .unwrap()
        .unwrap()
        .ceremony_counter
}

fn registrations(store: &FedStore, peer: PublicKey) -> Vec<(String, i64)> {
    store
        .store
        .with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT pairing_id, registered_ms FROM consent_keys WHERE peer_pubkey_hex = ?1",
            )?;
            let rows = query.query_map([peer.to_hex()], |row| Ok((row.get(0)?, row.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
}

#[test]
fn registration_is_per_pairing_and_reports_what_changed() {
    let dir = temp_dir("consent-key-register");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    let stranger = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let pairing = current_pairing(&store, phone);

    let counter = current_counter(&store, phone);
    let register = |byte, now_ms| {
        store
            .consent_key_register(phone, counter, &key(byte), || now_ms)
            .unwrap()
    };
    assert_eq!(
        register(1, 10),
        Some((ConsentKeyRegistration::Registered, pairing.clone()))
    );
    assert_eq!(
        register(1, 20),
        Some((ConsentKeyRegistration::AlreadyRegistered, pairing.clone()))
    );
    assert_eq!(registrations(&store, phone), vec![(pairing.clone(), 10)]);
    assert_eq!(
        store
            .approval_key_removed_after(&key_fingerprint(1))
            .unwrap(),
        None
    );
    assert_eq!(
        register(2, 30),
        Some((ConsentKeyRegistration::Replaced, pairing.clone()))
    );
    assert_eq!(registrations(&store, phone), vec![(pairing.clone(), 30)]);
    assert_eq!(
        store
            .approval_key_removed_after(&key_fingerprint(1))
            .unwrap(),
        Some(30)
    );
    assert_eq!(
        store
            .consent_key(phone, &pairing)
            .unwrap()
            .unwrap()
            .as_bytes(),
        key(2)
    );
    assert_eq!(store.consent_key(phone, "other:1").unwrap(), None);
    assert_eq!(
        store.consent_key_owners().unwrap(),
        vec![(phone, pairing.clone())]
    );
    assert_eq!(
        store
            .consent_key_register(stranger, counter, &key(3), || 1)
            .unwrap(),
        None,
        "a peer with no roster row has no pairing to register under"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn re_pairing_unpairing_and_roster_deletion_drop_the_key() {
    let dir = temp_dir("consent-key-pairing");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let first = current_pairing(&store, phone);
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), now_unix_ms)
        .unwrap();
    let before = store.approver_snapshot().unwrap();
    assert_eq!(before.devices.len(), 1);
    assert_eq!(before.devices[0].pairing_id, first);
    assert_eq!(before.devices[0].key.as_ref().unwrap().as_bytes(), &key(1));
    drop(store);

    // Re-pairing starts a new pairing with no key.
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let second = current_pairing(&store, phone);
    assert_ne!(first, second);
    let after = store.approver_snapshot().unwrap();
    assert_eq!(after.devices.len(), 1);
    assert_eq!(after.devices[0].peer, phone);
    assert_eq!(after.devices[0].pairing_id, second);
    assert!(after.devices[0].key.is_none());
    assert_eq!(store.consent_key(phone, &first).unwrap(), None);
    assert!(store.consent_key_owners().unwrap().is_empty());
    assert!(store
        .approval_key_removed_after(&key_fingerprint(1))
        .unwrap()
        .is_some());

    let registered_ms = now_unix_ms();
    assert_eq!(
        store
            .consent_key_register(phone, current_counter(&store, phone), &key(1), || {
                registered_ms
            })
            .unwrap(),
        Some((ConsentKeyRegistration::Registered, second.clone()))
    );
    assert_eq!(
        registrations(&store, phone),
        vec![(second, i64::try_from(registered_ms).unwrap())]
    );
    let book = store.fleet_device_keys().unwrap();
    let again = &book[&key_fingerprint(1)];
    assert!(
        again.registered_at_ms > again.removed_after.unwrap(),
        "the key counts again for shared permissions"
    );

    // Unpair retires the roster row through this path.
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(2), now_unix_ms)
        .unwrap();
    assert_eq!(
        store
            .approval_key_removed_after(&key_fingerprint(2))
            .unwrap(),
        None
    );
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);
    assert_eq!(
        rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    assert!(store.approver_snapshot().unwrap().devices.is_empty());
    assert!(store
        .approval_key_removed_after(&key_fingerprint(2))
        .unwrap()
        .is_some());
    drop(store);

    // The runtime's roster deletion drops it too.
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(3), now_unix_ms)
        .unwrap();
    store.roster_delete(phone).unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    assert!(store
        .approval_key_removed_after(&key_fingerprint(3))
        .unwrap()
        .is_some());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn consent_key_source_change_restarts_registration_and_only_latest_explicit_removal_is_kept() {
    let dir = temp_dir("consent-key-source-replacement");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let counter = current_counter(&store, phone);
    let pairing = current_pairing(&store, phone);
    let register = |byte, ms| {
        store
            .consent_key_register(phone, counter, &key(byte), || ms)
            .unwrap()
    };
    register(1, 10);
    // Seed the same bytes from a former vouch to exercise a change of source
    // independently of an approval key replacement.
    store
        .store
        .with_conn(|conn| conn.execute("UPDATE consent_keys SET source = 'vouched'", []))
        .unwrap();
    assert_eq!(
        register(1, 20),
        Some((ConsentKeyRegistration::Replaced, pairing.clone()))
    );
    assert_eq!(registrations(&store, phone), vec![(pairing, 20)]);
    assert_eq!(
        store
            .store
            .with_conn(|conn| conn
                .query_row("SELECT source FROM consent_keys", [], |row| row
                    .get::<_, String>(0)))
            .unwrap(),
        "self"
    );
    let removed = |byte| {
        store
            .approval_key_removed_after(&key_fingerprint(byte))
            .unwrap()
    };
    assert_eq!(removed(1), None);

    register(2, 50);
    assert_eq!(removed(1), Some(50));
    register(1, 51);
    assert_eq!(
        removed(1),
        Some(50),
        "registering again does not erase removal history"
    );
    register(2, 49);
    assert_eq!(
        removed(1),
        Some(50),
        "a clock step back cannot erase a later removal"
    );
    register(3, 60);
    assert_eq!(removed(2), Some(60));
    assert_eq!(removed(3), None);
    assert_eq!(
        store.consent_key_remove(phone, counter).unwrap(),
        Some(true)
    );
    let when = removed(3).unwrap();
    assert_eq!(
        store.consent_key_remove(phone, counter).unwrap(),
        Some(false)
    );
    assert_eq!(removed(3), Some(when));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn trust_export_and_import_keep_removals_but_not_active_keys() {
    let source = temp_dir("consent-key-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&source.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), || 1)
        .unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(2), || 20)
        .unwrap();
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&artifact.bytes).unwrap();
    assert!(document["tables"].get("roster").is_some());
    assert!(document["tables"].get("consent_keys").is_none());
    assert_eq!(
        document["tables"]["approval_key_removals"],
        serde_json::json!([
            {"fingerprint":{"type":"text","value":key_fingerprint(1)}, "removed_ms":{"type":"integer","value":20}, "public_key":{"type":"blob","value":hex::encode(key(1))}}
        ])
    );

    // A target holding a stale key row (and no trust) loses it on import.
    let target = temp_dir("consent-key-import");
    let stale = FedStore::open(&descriptor(&target)).unwrap();
    stale
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                 VALUES (?1, 'old:1', ?2, 1)",
                rusqlite::params![phone.to_hex(), key(9).as_slice()],
            )
        })
        .unwrap();
    drop(stale);
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let imported = FedStore::open(&descriptor(&target)).unwrap();
    assert!(imported.consent_key_owners().unwrap().is_empty());
    let keys = imported.fleet_device_keys().unwrap();
    assert_eq!(keys[&key_fingerprint(1)].public_key, key(1));
    assert_eq!(keys[&key_fingerprint(1)].registered_at_ms, 0);
    assert!(!keys.contains_key(&key_fingerprint(2)));
    assert_eq!(
        imported
            .approval_key_removed_after(&key_fingerprint(1))
            .unwrap(),
        Some(20)
    );
    assert_eq!(
        imported
            .approval_key_removed_after(&key_fingerprint(2))
            .unwrap(),
        None
    );
    assert_eq!(
        imported
            .approval_key_removed_after(&key_fingerprint(9))
            .unwrap(),
        None
    );
    drop(imported);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

/// How a phone's approval key ends in the next test.
#[derive(Clone, Copy, PartialEq)]
enum KeyEnd {
    Unpaired,
    /// Google withdrew a certificate of the phone's own proof.
    ProofWithdrawn,
}

#[test]
fn consent_key_fleet_book_allows_former_phones_revokes_but_not_earlier_grants() {
    for end in [KeyEnd::Unpaired, KeyEnd::ProofWithdrawn] {
        fleet_book_after(end);
    }
}

fn fleet_book_after(end: KeyEnd) {
    use crate::android_proof::fixture::{
        kept_certificates, list_json, passed, APPROVAL_SERIAL, OTHER_SERIAL, SERIAL,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use cortexkit_fleet_records::{self as records, Context, DeviceKey, KeyBook, Kind, Refusal};
    struct Book(std::collections::BTreeMap<String, DeviceKey>);
    impl KeyBook for Book {
        fn device(&self, id: &str) -> Option<DeviceKey> {
            self.0.get(id).cloned()
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            vec![]
        }
    }
    let dir = temp_dir("fleet-phone-removal");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let vectors: serde_json::Value = serde_json::from_str(records::vectors::VECTORS_JSON).unwrap();
    let id = "d12fb2a6953f71ca1db2bb3853709e1afa1835b83c0dd113b64eeadeddeb4913";
    let key: [u8; 65] = URL_SAFE_NO_PAD
        .decode(vectors["keys"]["devices"][id].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    if end == KeyEnd::ProofWithdrawn {
        let now = now_unix_ms();
        store.android_put_list_for_test(now, &[OTHER_SERIAL]);
        store.android_record_for_test(phone, &passed(now));
        // The samples were signed at a fixed time, so the key registers then.
        store.android_put_list_for_test(1_000_000, &[OTHER_SERIAL]);
    }
    let certificates = kept_certificates(APPROVAL_SERIAL);
    let registered = store
        .phone_key_register(
            phone,
            current_counter(&store, phone),
            &key,
            (end == KeyEnd::ProofWithdrawn).then_some(&certificates),
            || 1_000_000,
        )
        .unwrap();
    assert!(matches!(registered, PhoneKeyRegistration::Stored(..)));
    let check = |name, book: &Book| {
        let case = vectors["wire"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap();
        records::verify(
            case["container"].as_str().unwrap().as_bytes(),
            &Context {
                expected_kinds: &[Kind::Grant, Kind::Revoke],
                fleet_id: vectors["fleet_id"].as_str().unwrap(),
                machine_id: vectors["machine_id"].as_str().unwrap(),
                now_ms: 1_000_000,
                keys: book,
                first_apply: false,
            },
        )
    };
    assert!(
        check("grant_p256", &Book(store.fleet_device_keys().unwrap())).is_ok(),
        "first registration may follow signing"
    );
    match end {
        KeyEnd::Unpaired => assert!(store.roster_delete(phone).is_ok()),
        KeyEnd::ProofWithdrawn => {
            let listed = list_json(&[SERIAL]);
            let changes = store.android_install_list(&listed, now_unix_ms()).unwrap();
            assert_eq!(changes.len(), 1);
        }
    }
    let book = Book(store.fleet_device_keys().unwrap());
    assert_eq!(book.0[id].registered_at_ms, 0);
    assert_eq!(check("grant_p256", &book), Err(Refusal::SignerRemoved));
    assert!(check("revoke_device", &book).is_ok());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// The clock can be ahead when a phone is paired again, which records the old
/// registration's removal, and be corrected before the phone registers. The
/// phone keeps one approval key, so it sends the same one. Records are refused
/// for a key whose removal is not older than its registration.
#[test]
fn consent_key_registered_again_after_a_clock_correction_counts_for_shared_permissions() {
    let dir = temp_dir("consent-key-clock-correction");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), || 1)
        .unwrap();
    drop(store);

    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let removed = store
        .approval_key_removed_after(&key_fingerprint(1))
        .unwrap()
        .unwrap();
    let corrected = removed - 2_000;
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), || corrected)
        .unwrap();

    let book = store.fleet_device_keys().unwrap();
    let registered = &book[&key_fingerprint(1)];
    assert_eq!(registered.removed_after, Some(removed));
    assert!(
        registered.registered_at_ms > removed,
        "registered at {}, removed at {removed}: every new permission is refused",
        registered.registered_at_ms
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// An app's key counts because a computer vouched for it. That computer staying
/// trusted must not keep the key alive after the app itself has left.
#[test]
fn consent_key_of_an_app_that_left_approves_no_shared_permission() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use cortexkit_fleet_records::{self as records, Context, DeviceKey, KeyBook, Kind};
    struct Book(std::collections::BTreeMap<String, DeviceKey>);
    impl KeyBook for Book {
        fn device(&self, id: &str) -> Option<DeviceKey> {
            self.0.get(id).cloned()
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            vec![]
        }
    }
    let vectors: serde_json::Value = serde_json::from_str(records::vectors::VECTORS_JSON).unwrap();
    let id = "d12fb2a6953f71ca1db2bb3853709e1afa1835b83c0dd113b64eeadeddeb4913";
    let key = URL_SAFE_NO_PAD
        .decode(vectors["keys"]["devices"][id].as_str().unwrap())
        .unwrap();
    let key = crate::approval_public_key::ApprovalKey::parse(&key).unwrap();
    let grant = vectors["wire"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "grant_p256")
        .unwrap();
    let mut still_counts = Vec::new();
    for left in ["unpaired here", "removed from the account"] {
        let dir = temp_dir("consent-key-app-left");
        drop(FedStore::open(&descriptor(&dir)).unwrap());
        let path = dir.join("store.db");
        let [app, voucher] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
        for (peer, class) in [(app, "app"), (voucher, "computer")] {
            rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 30_000, None)
                .unwrap();
            assert_eq!(
                rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, class).unwrap(),
                RdvPairingConfirmationOutcome::Granted
            );
        }
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let (generation, expected) = store.remote_pair_permission(voucher).unwrap().unwrap();
        let allowed = RemotePairPermission {
            phone: false,
            app: true,
            computer: false,
            one_app: false,
        };
        assert!(store
            .remote_pair_permission_set(voucher, generation, expected, allowed)
            .unwrap());
        store
            .approval_key_vouch(
                voucher,
                current_counter(&store, voucher),
                [1; 16],
                *app.as_bytes(),
                Some(&key),
                || true,
            )
            .unwrap()
            .unwrap();
        let counts = || {
            let book = Book(store.fleet_device_keys().unwrap());
            records::verify(
                grant["container"].as_str().unwrap().as_bytes(),
                &Context {
                    expected_kinds: &[Kind::Grant],
                    fleet_id: vectors["fleet_id"].as_str().unwrap(),
                    machine_id: vectors["machine_id"].as_str().unwrap(),
                    now_ms: 1_000_000,
                    keys: &book,
                    first_apply: false,
                },
            )
            .is_ok()
        };
        assert!(counts(), "the key counts while the app is paired");
        if left == "unpaired here" {
            store.roster_delete(app).unwrap();
        } else {
            store
                .rdv_append_tombstone(&supersession_tombstone(app, 1, None, "left"))
                .unwrap();
            assert!(store.rdv_is_tombstoned(app).unwrap());
        }
        if counts() {
            still_counts.push(left);
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    assert!(
        still_counts.is_empty(),
        "the key still approves permissions after the app was {still_counts:?}"
    );
}

/// The rows of `approval_key_removals`: fingerprint, time, and whether the key
/// itself is kept.
fn removals(store: &FedStore) -> std::collections::BTreeMap<String, (i64, bool)> {
    store
        .store
        .with_conn(|conn| {
            conn.prepare(
                "SELECT fingerprint, removed_ms, public_key IS NOT NULL FROM approval_key_removals",
            )?
            .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?
            .collect()
        })
        .unwrap()
}

/// A copy of the store from before an unpairing is put back, and the next start unpairs the
/// phone again. Its key ended at the time that the journal has.
#[test]
fn a_repeated_unpairing_ends_the_keys_at_the_time_of_the_first() {
    let dir = temp_dir("consent-key-unpaired-again");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), || 1)
        .unwrap();
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);
    let copy = dir.join("copy.db");
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_string_lossy().into_owned()])
        .unwrap();
    rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap();

    // The person unpaired it long before this start.
    let journal = dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let lines = std::fs::read_to_string(&journal).unwrap();
    let mut line: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
    assert!(line["retired_at_ms"].as_u64().unwrap() > 5_000);
    line["retired_at_ms"] = serde_json::json!(5_000);
    std::fs::write(&journal, format!("{line}\n")).unwrap();
    for left in ["store.db-wal", "store.db-shm"] {
        let _ = std::fs::remove_file(dir.join(left));
    }
    std::fs::copy(&copy, &path).unwrap();

    let store = FedStore::open_for_serving(&descriptor(&dir)).unwrap();
    assert!(store.roster_entry(phone).unwrap().is_none());
    let (removed_ms, _) = removals(&store)[&key_fingerprint(1)];
    assert_eq!(removed_ms, 5_000);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// Write a registration as it stands in the store, past every check.
fn seed_key(
    store: &FedStore,
    (owner, pairing): (PublicKey, &str),
    byte: u8,
    voucher: Option<PublicKey>,
) {
    seed_key_bytes(store, (owner, pairing), &key(byte), voucher);
}

fn seed_key_bytes(
    store: &FedStore,
    (owner, pairing): (PublicKey, &str),
    bytes: &[u8],
    voucher: Option<PublicKey>,
) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key,
                     registered_ms, source, vouched_by, fleet_since_ms)
                 VALUES (?1, ?2, ?3, 1, ?4, ?5, 1)",
                rusqlite::params![
                    owner.to_hex(),
                    pairing,
                    bytes,
                    voucher.map_or("self", |_| "vouched"),
                    voucher.map(|voucher| voucher.to_hex()),
                ],
            )
        })
        .unwrap();
}

fn pair_as(path: &Path, peer: PublicKey, class: &str) {
    rdv_cli_begin_pairing_ceremony_for_machine(path, peer, now_unix_ms() + 30_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(path, peer, None, class).unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
}

#[test]
fn approver_snapshot_keeps_eligible_bindings_and_the_own_key() {
    let dir = temp_dir("approver-snapshot");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.approver_snapshot().unwrap(),
        ApproverSnapshot {
            devices: Vec::new(),
            own_key: None,
            paired: Default::default(),
            being_paired: Default::default(),
        }
    );
    drop(store);

    let [phone, production, app, rsa_app, rsa_phone, keyless] = devices();
    let store = store_with(
        &dir,
        &[
            (phone, "phone"),
            (production, "phone"),
            (app, "app"),
            (rsa_app, "app"),
            (rsa_phone, "phone"),
            (keyless, "phone"),
        ],
    );
    let p256 = key(1);
    let rsa = crate::approval_public_key::fixture::SPKI;
    for (peer, bytes) in [
        (phone, p256.as_slice()),
        (production, p256.as_slice()),
        (app, p256.as_slice()),
        (rsa_app, rsa),
        (rsa_phone, rsa),
    ] {
        seed_key_bytes(&store, (peer, &current_pairing(&store, peer)), bytes, None);
    }
    let name = format!(" \n  {}  ", "名前".repeat(100));
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE roster SET build_class = 'production' WHERE peer_pubkey_hex = ?1",
                [production.to_hex()],
            )?;
            conn.execute(
                "UPDATE consent_keys SET tap_public_key = ?2, tap_registered_ms = 2
                 WHERE peer_pubkey_hex = ?1",
                rusqlite::params![phone.to_hex(), key(2).as_slice()],
            )?;
            conn.execute(
                "INSERT INTO paired_devices (public_key_hex, name, bind_session)
                 VALUES (?1, ?2, 'test') ON CONFLICT (public_key_hex)
                 DO UPDATE SET name = excluded.name",
                rusqlite::params![phone.to_hex(), name],
            )?;
            conn.execute(
                "DELETE FROM paired_devices WHERE public_key_hex = ?1",
                [keyless.to_hex()],
            )?;
            Ok(())
        })
        .unwrap();

    let snapshot = store.approver_snapshot().unwrap();
    assert!(snapshot.own_key.is_none());
    assert_eq!(snapshot.devices.len(), 6);
    for (peer, class, bytes) in [
        (phone, DeviceClass::Phone, Some(p256.as_slice())),
        (production, DeviceClass::Phone, Some(p256.as_slice())),
        (app, DeviceClass::App, Some(p256.as_slice())),
        (rsa_app, DeviceClass::App, Some(rsa)),
        (rsa_phone, DeviceClass::Phone, None),
        (keyless, DeviceClass::Phone, None),
    ] {
        let binding = snapshot
            .devices
            .iter()
            .find(|row| row.peer == peer)
            .unwrap();
        assert_eq!(binding.class, class);
        assert_eq!(binding.pairing_id, current_pairing(&store, peer));
        assert_eq!(binding.key.as_ref().map(|key| key.as_bytes()), bytes);
        if peer == phone {
            assert_eq!(binding.name.as_deref(), Some(name.as_str()));
        } else if peer == keyless {
            assert_eq!(binding.name, None);
        }
    }

    let first = store
        .local_approval_key_write(None, ApprovalKey::parse(&p256).unwrap(), || 5, || true)
        .unwrap();
    let LocalKeyRegistration::Stored(first) = first else {
        panic!("own-computer slot was not written: {first:?}");
    };
    let with_own = store.approver_snapshot().unwrap();
    assert_eq!(with_own.devices, snapshot.devices);
    assert_eq!(with_own.own_key.unwrap().as_bytes(), &p256);
    assert!(matches!(
        store
            .local_approval_key_write(Some(first), ApprovalKey::parse(rsa).unwrap(), || 6, || true)
            .unwrap(),
        LocalKeyRegistration::Stored(_)
    ));
    let replaced = store.approver_snapshot().unwrap();
    assert_eq!(replaced.devices, snapshot.devices);
    assert_eq!(replaced.own_key.unwrap().as_bytes(), rsa);

    assert_eq!(
        store
            .consent_key_remove(production, current_counter(&store, production))
            .unwrap(),
        Some(true)
    );
    let mut expected = snapshot.devices;
    expected
        .iter_mut()
        .find(|row| row.peer == production)
        .unwrap()
        .key = None;
    assert_eq!(store.approver_snapshot().unwrap().devices, expected);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn approver_snapshot_does_not_limit_or_coalesce_bindings() {
    let dir = temp_dir("approver-snapshot-many");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let bytes = key(1);
    let pairing = format!("{}:7", store.incarnation());
    store
        .store
        .with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for n in (1..=65).rev() {
                let hex = format!("{n:064x}");
                tx.execute(
                    "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version,
                                         device_epoch, device_class, ceremony_counter)
                     VALUES (?1, 'local_verified', 1, '0', 'phone', 7)",
                    [&hex],
                )?;
                tx.execute(
                    "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                     VALUES (?1, ?2, ?3, 1)",
                    rusqlite::params![hex, pairing, bytes.as_slice()],
                )?;
            }
            // A later removal record for these bytes must not hide any current binding.
            tx.execute(
                "INSERT INTO approval_key_removals (fingerprint, removed_ms, public_key)
                 VALUES (?1, 2, ?2)",
                rusqlite::params![key_fingerprint(1), bytes.as_slice()],
            )?;
            tx.commit()
        })
        .unwrap();

    let snapshot = store.approver_snapshot().unwrap();
    let mut peers: Vec<_> = snapshot
        .devices
        .iter()
        .map(|row| row.peer.to_hex())
        .collect();
    peers.sort();
    assert_eq!(
        peers,
        (1..=65).map(|n| format!("{n:064x}")).collect::<Vec<_>>()
    );
    assert!(snapshot
        .devices
        .iter()
        .all(|row| { row.pairing_id == pairing && row.key.as_ref().unwrap().as_bytes() == bytes }));
    assert_eq!(store.approver_snapshot().unwrap(), snapshot);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn approver_snapshot_fails_only_on_rows_it_must_read() {
    let dir = temp_dir("approver-snapshot-corrupt");
    let [valid, eligible, unverified, tombstoned, computer, unlisted] = devices();
    let store = store_with(
        &dir,
        &[
            (valid, "phone"),
            (unlisted, "phone"),
            (eligible, "phone"),
            (unverified, "phone"),
            (tombstoned, "phone"),
            (computer, "computer"),
        ],
    );
    let version = store
        .roster_entry(unverified)
        .unwrap()
        .unwrap()
        .roster_version;
    store
        .roster_commit(unverified, RosterEntry::local(LocalTrust::Pending, version))
        .unwrap();
    store
        .rdv_append_tombstone(&supersession_tombstone(tombstoned, 1, None, "left"))
        .unwrap();
    assert!(store
        .roster_entry(tombstoned)
        .unwrap()
        .unwrap()
        .effective_verified());
    assert!(store.rdv_is_tombstoned(tombstoned).unwrap());
    seed_key(&store, (valid, &current_pairing(&store, valid)), 1, None);

    // A device that the account stopped listing keeps its pairing.
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
                [unlisted.to_hex()],
            )?;
            conn.execute(
                "INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms,
                     expires_at_ms, state, peer_pubkey_hex)
                 VALUES (zeroblob(32), 'phone', '', 1, 2, 'pending', ?1)",
                [unverified.to_hex()],
            )
        })
        .unwrap();

    let readable = store.approver_snapshot().unwrap();
    assert_eq!(readable.devices.len(), 2);
    assert_eq!(
        readable.paired,
        [valid, eligible, computer, unlisted]
            .map(|peer| (peer, current_pairing(&store, peer)))
            .into()
    );
    assert_eq!(readable.being_paired, [unverified].into());
    assert!(readable
        .devices
        .iter()
        .any(|row| row.peer == valid && row.key.is_some()));
    assert!(readable
        .devices
        .iter()
        .any(|row| row.peer == eligible && row.key.is_none()));

    // The schema checks length, not whether the bytes encode a public key.
    let invalid = [0; 65];
    let current = current_pairing(&store, eligible);
    let earlier = pairing_id(store.incarnation(), current_counter(&store, eligible) - 1);
    seed_key_bytes(&store, (eligible, &earlier), &invalid, None);
    for peer in [unverified, tombstoned, computer] {
        seed_key_bytes(
            &store,
            (peer, &current_pairing(&store, peer)),
            &invalid,
            None,
        );
    }
    assert_eq!(store.approver_snapshot().unwrap(), readable);

    seed_key_bytes(&store, (eligible, &current), &invalid, None);
    let err = store.approver_snapshot().unwrap_err().to_string();
    assert!(
        err.contains("stored approval key has an invalid form"),
        "{err}"
    );
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1 AND pairing_id = ?2",
                rusqlite::params![eligible.to_hex(), current],
            )?;
            conn.execute(
                "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                 VALUES ('local-desktop', 'self', ?1, 1)",
                [invalid.as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    let err = store.approver_snapshot().unwrap_err().to_string();
    assert!(
        err.contains("stored local approval key has an invalid form"),
        "{err}"
    );
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "DELETE FROM consent_keys WHERE peer_pubkey_hex = 'local-desktop'",
                [],
            )
        })
        .unwrap();
    assert_eq!(store.approver_snapshot().unwrap(), readable);

    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO paired_devices (public_key_hex, name, bind_session)
                 VALUES (?1, X'FF', 'test') ON CONFLICT (public_key_hex)
                 DO UPDATE SET name = excluded.name",
                [valid.to_hex()],
            )
        })
        .unwrap();
    let err = store.approver_snapshot().unwrap_err().to_string();
    assert!(
        err.contains("Invalid column type") && err.contains("name"),
        "{err}"
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

fn allow_vouching(store: &FedStore, computer: PublicKey) {
    let (generation, expected) = store.remote_pair_permission(computer).unwrap().unwrap();
    let allowed = RemotePairPermission {
        phone: false,
        app: true,
        computer: false,
        one_app: false,
    };
    assert!(store
        .remote_pair_permission_set(computer, generation, expected, allowed)
        .unwrap());
}

fn own_app_key_computer(store: &FedStore, path: &Path) -> (PublicKey, u64) {
    let computer = DeviceKeypair::generate().unwrap().public();
    pair_as(path, computer, "computer");
    store.store.with_conn(|conn| conn.execute(
        "UPDATE roster SET peer_machine_id = '11223344556677889900112233445566' WHERE peer_pubkey_hex = ?1",
        [computer.to_hex()],
    )).unwrap();
    allow_vouching(store, computer);
    (computer, current_counter(store, computer))
}

#[test]
fn own_app_key_endings_fail_closed_even_with_an_older_writer() {
    use fed_core::approval_key::OwnAppOutcome;
    for ending in ["unpaired", "left", "permission", "none"] {
        let dir = temp_dir("own-app-key-endings");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let (computer, generation) = own_app_key_computer(&store, &path);
        let approval = ApprovalKey::parse(&key(1)).unwrap();
        let fingerprint = approval.fingerprint();
        assert_eq!(
            store
                .own_app_key_receive(computer, generation, Ok(Some(&approval)), || true)
                .unwrap(),
            Some(OwnAppOutcome::Kept)
        );
        assert_eq!(store.own_app_keys().unwrap()[0].fleet_since_ms, 0);
        match ending {
            "unpaired" => {
                store.roster_delete(computer).unwrap();
            }
            "left" => {
                store
                    .store
                    .with_conn(|conn| {
                        conn.execute(
                            "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
                            [computer.to_hex()],
                        )
                    })
                    .unwrap();
            }
            "permission" => {
                let old = rusqlite::Connection::open(&path).unwrap();
                for app in [false, true] {
                    assert_eq!(old.execute("UPDATE remote_pair_permissions SET app = ?1 WHERE peer_pubkey_hex = ?2", rusqlite::params![app, computer.to_hex()]).unwrap(), 1);
                }
            }
            "none" => assert_eq!(
                store
                    .own_app_key_receive(computer, generation, Ok(None), || true)
                    .unwrap(),
                Some(OwnAppOutcome::None)
            ),
            _ => unreachable!(),
        }
        assert!(store.own_app_keys().unwrap().is_empty(), "{ending}");
        let (cutoff, has_bytes) = removals(&store)[&fingerprint];
        assert!(
            !has_bytes,
            "{ending} must not expose key bytes to a legacy reader"
        );
        let book = store.fleet_keys().unwrap();
        assert_eq!(
            book.devices[&fingerprint].removed_after,
            Some(cutoff as u64),
            "{ending}"
        );
        assert!(book.own_app_boxes.contains_key(&fingerprint));
        if ending == "permission" {
            assert_eq!(
                store
                    .own_app_key_receive(computer, generation, Ok(Some(&approval)), || true)
                    .unwrap(),
                Some(OwnAppOutcome::Kept)
            );
            assert_eq!(
                store.own_app_keys().unwrap()[0].fleet_since_ms,
                cutoff as u64 + 1
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn own_app_key_does_not_make_an_answer_binding_and_is_not_in_trust_backup() {
    use fed_core::approval_key::{Outcome, OwnAppOutcome};
    let dir = temp_dir("own-app-key-not-an-answer");
    let path = dir.join("store.db");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let (computer, generation) = own_app_key_computer(&store, &path);
    let app = DeviceKeypair::generate().unwrap().public();
    pair_as(&path, app, "app");
    let app_generation = current_counter(&store, app);
    let app_pairing = pairing_id(store.incarnation(), app_generation);
    let approval = ApprovalKey::parse(&key(1)).unwrap();
    let fingerprint = approval.fingerprint();
    assert_eq!(
        store
            .own_app_key_receive(computer, generation, Ok(Some(&approval)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    assert!(store
        .fleet_keys()
        .unwrap()
        .own_app_boxes
        .contains_key(&fingerprint));
    assert!(store.local_approval_key().unwrap().is_none());
    assert!(store
        .consent_key(computer, &pairing_id(store.incarnation(), generation))
        .unwrap()
        .is_none());
    assert!(store.consent_key(app, &app_pairing).unwrap().is_none());
    assert!(store.consent_key_owners().unwrap().is_empty());
    let snapshot = store.approver_snapshot().unwrap();
    assert!(snapshot.own_key.is_none());
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].peer, app);
    assert!(snapshot.devices[0].key.is_none());
    assert!(store
        .presence_device(computer, generation)
        .unwrap()
        .is_none());
    assert!(store
        .presence_device(app, app_generation)
        .unwrap()
        .unwrap()
        .key
        .is_none());
    assert!(store.presence_candidates(None).unwrap().is_empty());

    drop(store);
    let artifact = export_trust_document(&path).unwrap();
    let target = temp_dir("own-app-key-restored");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert!(restored.own_app_keys().unwrap().is_empty());
    assert!(!restored
        .fleet_keys()
        .unwrap()
        .devices
        .contains_key(&fingerprint));

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(matches!(
        store
            .approval_key_vouch(
                computer,
                generation,
                [7; 16],
                *app.as_bytes(),
                Some(&approval),
                || true
            )
            .unwrap(),
        Some(Outcome::Stored { .. })
    ));
    let book = store.fleet_keys().unwrap();
    assert_eq!(book.devices[&fingerprint].registered_at_ms, 0);
    assert!(!book.own_app_boxes.contains_key(&fingerprint));
    assert_eq!(
        store.consent_key(app, &app_pairing).unwrap().as_ref(),
        Some(&approval)
    );
    store.roster_delete(app).unwrap();
    let cutoff = store
        .approval_key_removed_after(&fingerprint)
        .unwrap()
        .unwrap();
    let book = store.fleet_keys().unwrap();
    assert_eq!(book.devices[&fingerprint].registered_at_ms, 0);
    assert_eq!(book.devices[&fingerprint].removed_after, None);
    assert_eq!(
        book.devices_without_own_apps.unwrap()[&fingerprint].removed_after,
        Some(cutoff)
    );
    assert!(book.own_app_boxes.contains_key(&fingerprint));
    assert!(store.consent_key_owners().unwrap().is_empty());
    drop((store, restored));
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(target).ok();
}

/// Removals can arrive late and in any order. One from before the device was
/// enrolled and paired again says nothing about its new pairing.
#[test]
fn a_late_account_removal_leaves_the_key_of_a_device_paired_again() {
    let dir = temp_dir("consent-key-late-removal");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let register = |store: &FedStore| {
        store
            .consent_key_register(phone, current_counter(store, phone), &key(1), now_unix_ms)
            .unwrap()
            .unwrap()
            .1
    };
    register(&store);
    store
        .rdv_append_tombstone(&supersession_tombstone(phone, 2, Some(3), "old"))
        .unwrap();
    assert!(store.consent_key_owners().unwrap().is_empty());
    let first_removal = removals(&store);
    assert!(first_removal[&key_fingerprint(1)].1);

    let mut pending = store.roster_entry(phone).unwrap().unwrap();
    pending.provenance = Provenance::Local(LocalTrust::Pending);
    pending.reenrollment_enrollment_id = Some("new".into());
    store.roster_commit(phone, pending).unwrap();
    assert!(store.rdv_record_supersession(phone, 5, "new", 10).unwrap());
    drop(store);
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let pairing = register(&store);

    store
        .rdv_append_tombstone(&supersession_tombstone(phone, 1, Some(4), "old"))
        .unwrap();
    assert!(!store.rdv_is_tombstoned(phone).unwrap());
    assert!(store.consent_key(phone, &pairing).unwrap().is_some());
    assert_eq!(removals(&store), first_removal);
    let book = store.fleet_device_keys().unwrap();
    assert!(
        book[&key_fingerprint(1)].registered_at_ms > 0,
        "still counts"
    );

    store
        .rdv_append_tombstone(&supersession_tombstone(phone, 3, Some(6), "new"))
        .unwrap();
    assert!(store.consent_key(phone, &pairing).unwrap().is_none());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A device that was removed from the account and enrolled again loses its
/// pairing. This computer can learn of the two in either order, because it may
/// have been away. Either way the lost pairing's key must be deleted and
/// recorded as removed. A removal that arrives after a new pairing must leave
/// the new registration alone.
#[test]
fn a_reenrolled_devices_key_ends_with_its_pairing_in_every_order() {
    type Commit = fn(&FedStore, PublicKey, RosterEntry);
    let commits: [(&str, Commit); 2] = [
        ("alone", |store, peer, entry| {
            store.roster_commit(peer, entry).unwrap();
        }),
        ("with exposure", |store, peer, entry| {
            store.roster_commit_with_exposure(peer, entry).unwrap();
        }),
    ];
    let mut wrong = Vec::new();
    for class in ["phone", "app"] {
        for (commit_name, commit) in commits {
            for order in ["removal first", "enrollment first", "paired before removal"] {
                let dir = temp_dir("consent-key-reenrolled");
                drop(FedStore::open(&descriptor(&dir)).unwrap());
                let path = dir.join("store.db");
                let [device, voucher] =
                    std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
                pair_as(&path, device, class);
                pair_as(&path, voucher, "computer");
                let store = FedStore::open(&descriptor(&dir)).unwrap();
                allow_vouching(&store, voucher);
                let register = |store: &FedStore| {
                    if class == "phone" {
                        let counter = current_counter(store, device);
                        store
                            .consent_key_register(device, counter, &key(1), now_unix_ms)
                            .unwrap()
                            .unwrap();
                    } else {
                        let key = crate::approval_public_key::ApprovalKey::parse(&key(1));
                        store
                            .approval_key_vouch(
                                voucher,
                                current_counter(store, voucher),
                                [1; 16],
                                *device.as_bytes(),
                                key.as_ref(),
                                || true,
                            )
                            .unwrap()
                            .unwrap();
                    }
                };
                let counts = |store: &FedStore| {
                    store
                        .fleet_device_keys()
                        .unwrap()
                        .get(&key_fingerprint(1))
                        .map(|key| key.registered_at_ms > key.removed_after.unwrap_or(0))
                };
                let remove = |store: &FedStore| {
                    store
                        .rdv_append_tombstone(&supersession_tombstone(device, 1, Some(3), "old"))
                        .unwrap();
                };
                let enroll_again = |store: &FedStore| {
                    let version = store.roster_entry(device).unwrap().unwrap().roster_version;
                    let mut pending = RosterEntry::local(LocalTrust::Pending, version);
                    pending.reenrollment_enrollment_id = Some("new".into());
                    commit(store, device, pending);
                    assert!(store.rdv_record_supersession(device, 5, "new", 10).unwrap());
                };
                register(&store);
                assert_eq!(counts(&store), Some(true));

                if order == "removal first" {
                    remove(&store);
                }
                enroll_again(&store);
                if order == "enrollment first" {
                    remove(&store);
                }
                let case = |what| format!("{class}, {commit_name}, {order}: {what}");
                // `None` is a key that is neither valid nor known as removed.
                if counts(&store) != Some(false) {
                    wrong.push(case("the key didn't end with the pairing"));
                }
                if !store.consent_key_owners().unwrap().is_empty() {
                    wrong.push(case("the registration is still there"));
                }
                drop(store);

                pair_as(&path, device, class);
                let store = FedStore::open(&descriptor(&dir)).unwrap();
                register(&store);
                let recorded = removals(&store);
                if !recorded.get(&key_fingerprint(1)).is_some_and(|row| row.1) {
                    wrong.push(case("the removal was recorded without the key"));
                }
                if order == "paired before removal" {
                    remove(&store);
                }
                assert!(!store.rdv_is_tombstoned(device).unwrap());
                if counts(&store) != Some(true) || removals(&store) != recorded {
                    wrong.push(case("the new pairing's key was touched"));
                }
                drop(store);
                std::fs::remove_dir_all(dir).ok();
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A suspended membership can come back without a new pairing.
#[test]
fn a_suspended_organization_device_keeps_its_key() {
    let dir = temp_dir("consent-key-suspended");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    store
        .consent_key_register(phone, current_counter(&store, phone), &key(1), now_unix_ms)
        .unwrap()
        .unwrap();
    for membership in [
        OrgMembership::Member,
        OrgMembership::Suspended,
        OrgMembership::Member,
    ] {
        let mut entry = store.roster_entry(phone).unwrap().unwrap();
        entry.provenance = Provenance::OrgGrant(membership);
        store.roster_commit_with_exposure(phone, entry).unwrap();
        assert_eq!(store.consent_key_owners().unwrap().len(), 1);
    }
    assert!(removals(&store).is_empty());
    assert!(store.fleet_device_keys().unwrap()[&key_fingerprint(1)].registered_at_ms > 0);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A removed computer takes back what it vouched for. If a key belongs to that
/// computer itself, both parts of the bookkeeping run in one transaction.
#[test]
fn removing_a_voucher_with_a_key_of_its_own_records_each_key_once() {
    let dir = temp_dir("consent-key-voucher-owner");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [app, removed, other] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for (peer, class) in [(app, "app"), (removed, "computer"), (other, "computer")] {
        pair_as(&path, peer, class);
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    allow_vouching(&store, removed);
    allow_vouching(&store, other);
    let app_pairing = current_pairing(&store, app);
    seed_key(&store, (app, &app_pairing), 1, Some(removed));
    // No pairing gives a computer a key, so the row is written directly.
    let own_pairing = current_pairing(&store, removed);
    seed_key(&store, (removed, &own_pairing), 2, Some(other));

    store
        .rdv_append_tombstone(&supersession_tombstone(removed, 1, None, "left"))
        .unwrap();
    let recorded = removals(&store);
    assert_eq!(
        recorded.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([key_fingerprint(1), key_fingerprint(2)])
    );
    assert!(recorded.values().all(|(_, kept)| *kept), "{recorded:?}");
    assert_eq!(registrations(&store, removed), vec![]);
    assert!(
        store.consent_key(app, &app_pairing).unwrap().is_some(),
        "the app is still paired"
    );
    let book = store.fleet_device_keys().unwrap();
    assert!(book.values().all(|key| key.registered_at_ms == 0));

    // The app's key had stopped counting. Its bytes must survive the app's own
    // removal, because what it signed before still has to verify.
    store
        .rdv_append_tombstone(&supersession_tombstone(app, 1, None, "left"))
        .unwrap();
    assert_eq!(registrations(&store, app), vec![]);
    assert!(removals(&store)[&key_fingerprint(1)].1);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// An app's key is judged by the computer that vouched for it. When that can't
/// be read, the app's own removal must be stored all the same.
#[test]
fn a_damaged_voucher_never_blocks_the_removal_of_its_app() {
    for enrolled_again in [false, true] {
        let dir = temp_dir("consent-key-damaged-voucher");
        drop(FedStore::open(&descriptor(&dir)).unwrap());
        let path = dir.join("store.db");
        let [app, voucher] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
        pair_as(&path, app, "app");
        pair_as(&path, voucher, "computer");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        allow_vouching(&store, voucher);
        seed_key(
            &store,
            (app, &current_pairing(&store, app)),
            1,
            Some(voucher),
        );
        store.corrupt_rdv_supersession_for_test(voucher);
        assert!(store.rdv_is_tombstoned(voucher).is_err());

        if enrolled_again {
            let version = store.roster_entry(app).unwrap().unwrap().roster_version;
            let pending = RosterEntry::local(LocalTrust::Pending, version);
            store.roster_commit_with_exposure(app, pending).unwrap();
        } else {
            let removal = supersession_tombstone(app, 1, None, "left");
            store.rdv_append_tombstone(&removal).unwrap();
            assert!(store.rdv_is_tombstoned(app).unwrap());
        }
        assert_eq!(registrations(&store, app), vec![]);
        assert!(removals(&store)[&key_fingerprint(1)].1);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn opening_a_store_deletes_the_keys_of_pairings_that_ended_earlier() {
    let dir = temp_dir("consent-key-ended-earlier");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [phone, app, voucher, kept, returned, damaged, reset_phone, reset_app] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    let [unclear, damaged_voucher] =
        std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for (peer, class) in [
        (phone, "phone"),
        (app, "app"),
        (voucher, "computer"),
        (kept, "phone"),
        (returned, "phone"),
        (damaged, "phone"),
        (reset_phone, "phone"),
        (reset_app, "app"),
        (unclear, "app"),
        (damaged_voucher, "computer"),
    ] {
        pair_as(&path, peer, class);
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    allow_vouching(&store, voucher);
    let owners = [
        (phone, None),
        (app, Some(voucher)),
        (kept, None),
        (returned, None),
        (damaged, None),
        (reset_phone, None),
        (reset_app, Some(voucher)),
        (unclear, Some(damaged_voucher)),
    ]
    .map(|(peer, voucher)| (peer, current_pairing(&store, peer), voucher));
    for (peer, supersession) in [
        (phone, None),
        (app, None),
        (returned, Some(3)),
        (unclear, None),
    ] {
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, supersession, "left"))
            .unwrap();
    }
    store
        .rdv_record_supersession(returned, 5, "new", 10)
        .unwrap();
    // Neither a damaged row of the device nor one of its voucher may keep the
    // store from opening.
    store.corrupt_rdv_supersession_for_test(damaged);
    store.corrupt_rdv_supersession_for_test(damaged_voucher);
    for peer in [reset_phone, reset_app] {
        let version = store.roster_entry(peer).unwrap().unwrap().roster_version;
        let pending = RosterEntry::local(LocalTrust::Pending, version);
        store.roster_commit(peer, pending).unwrap();
    }
    // An earlier version left the keys where they were.
    for (byte, (peer, pairing, voucher)) in (1..).zip(&owners) {
        seed_key(&store, (*peer, pairing), byte, *voucher);
    }
    assert!(removals(&store).is_empty());
    drop(store);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let repaired = removals(&store);
    assert_eq!(
        repaired.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([1, 2, 6, 7, 8].map(key_fingerprint))
    );
    assert!(repaired.values().all(|(_, kept)| *kept), "{repaired:?}");
    let owners: BTreeSet<_> = store
        .consent_key_owners()
        .unwrap()
        .into_iter()
        .map(|(peer, _)| peer.to_hex())
        .collect();
    assert_eq!(
        owners,
        BTreeSet::from([kept, returned, damaged].map(|peer| peer.to_hex()))
    );
    drop(store);

    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(removals(&store), repaired, "a second start changes nothing");
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// The watches of the paired devices, of the announced keys and of the fleet's
/// key book read again on the pairing signal. Both ways to store a removal must
/// raise it after the commit.
#[test]
fn an_account_removal_tells_the_watches_about_the_changed_key_book() {
    let dir = temp_dir("consent-key-removal-signal");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phones: [_; 2] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    for phone in phones {
        pair_phone(&path, phone);
    }
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let mut pairing = store.management_signals.subscribe_pairing();
    for (index, phone) in phones.into_iter().enumerate() {
        let byte = u8::try_from(index).unwrap() + 1;
        store
            .consent_key_register(
                phone,
                current_counter(&store, phone),
                &key(byte),
                now_unix_ms,
            )
            .unwrap()
            .unwrap();
        let counts = || store.fleet_device_keys().unwrap()[&key_fingerprint(byte)].registered_at_ms;
        assert!(counts() > 0);
        pairing.borrow_and_update();
        let removal = supersession_tombstone(phone, 1, None, "left");
        if index == 0 {
            store.rdv_append_tombstone(&removal).unwrap();
        } else {
            store.import_legacy_credential(&[], &[removal]).unwrap();
        }
        assert!(pairing.has_changed().unwrap(), "removal {index}");
        assert_eq!(counts(), 0, "removal {index}");
    }
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn consent_key_fleet_book_does_not_retain_a_never_counted_vouch() {
    let dir = temp_dir("fleet-never-counted");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    store.store.with_conn(|conn| conn.execute(
        "INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms, source, fleet_since_ms)
         VALUES (?1, 'old:1', ?2, 1, 'vouched', 1)", rusqlite::params![peer.to_hex(), key(1).as_slice()],
    )).unwrap();
    assert!(store.fleet_device_keys().unwrap().is_empty());
    store.roster_delete(peer).unwrap();
    assert!(store
        .approval_key_removed_after(&key_fingerprint(1))
        .unwrap()
        .is_some());
    assert!(store.fleet_device_keys().unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

fn turn_off_operation(store: &FedStore, phone: PublicKey) -> DeviceAccessChoices {
    let before = store.device_access_choices(phone).unwrap().unwrap();
    let choice = serde_json::from_value(serde_json::json!({"change":{
        "module":"quota", "surface":"management", "name":"usage.get", "enabled":false
    }}))
    .unwrap();
    let DeviceAccessWrite::Saved { choices, .. } = store
        .device_access_edit(phone, &before.pairing_id, before.revision, "off", 1, |_| {
            Some((DeviceAccessEdit::Append(vec![choice]), b"{}".to_vec()))
        })
        .unwrap()
    else {
        panic!("expected a choice write")
    };
    choices
}

#[test]
fn device_access_choices_are_cleared_on_repair_and_unpair_but_revision_does_not_alias() {
    let dir = temp_dir("declared-operation-off-reset");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let before_repair = turn_off_operation(&store, phone);
    drop(store);

    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let after_repair = store.device_access_choices(phone).unwrap().unwrap();
    assert!(after_repair.choices.is_empty());
    assert!(after_repair.revision > before_repair.revision);
    assert!(matches!(
        store.device_access_edit(
            phone,
            &after_repair.pairing_id,
            before_repair.revision,
            "stale",
            2,
            |_| panic!("a stale revision after re-pair must not run")
        ),
        Ok(DeviceAccessWrite::Conflict)
    ));
    let before_unpair = turn_off_operation(&store, phone);
    let version = store.roster_entry(phone).unwrap().unwrap().roster_version;
    drop(store);

    assert_eq!(
        rdv_cli_retire_roster_entry(&path, &phone.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(store.device_access_choices(phone).unwrap().is_none());
    store
        .store
        .with_conn(|conn| {
            for table in ["device_access_choices", "device_access_replays"] {
                let count: i64 =
                    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
                assert_eq!(count, 0, "{table}");
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert!(
        store
            .device_access_choices(phone)
            .unwrap()
            .unwrap()
            .revision
            > before_unpair.revision
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn device_access_choices_survive_trust_restore_but_request_replays_do_not() {
    let source = temp_dir("declared-operation-off-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let path = source.join("store.db");
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&path, phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let saved = turn_off_operation(&store, phone);
    drop(store);

    let artifact = export_trust_document(&path).unwrap();
    let target = temp_dir("declared-operation-off-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    let loaded = restored.device_access_choices(phone).unwrap().unwrap();
    assert_eq!(loaded.choices, saved.choices);
    assert_ne!(loaded.pairing_id, saved.pairing_id);
    assert!(loaded.revision > saved.revision);
    assert!(matches!(
        restored.device_access_edit(
            phone,
            &loaded.pairing_id,
            saved.revision,
            "off",
            2,
            |_| panic!("a restored reply must not cross trust import")
        ),
        Ok(DeviceAccessWrite::Conflict)
    ));
    drop(restored);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn device_access_migrates_old_off_rows_and_imports_old_trust_documents() {
    let source = temp_dir("device-access-legacy");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    let path = source.join("store.db");
    pair_phone(&path, phone);
    let legacy = open_sqlite(&descriptor(&source)).unwrap();
    legacy.with_conn(|conn| {
        undo_paired_device_schema_fixture(conn)?;
        conn.execute_batch("DROP TABLE device_access_choices; DROP TABLE device_access_revisions;
            DROP TABLE device_access_replays;
            DROP INDEX fed_enrollment_seal_intent_challenge;
            ALTER TABLE fed_enrollment_seal_intent DROP COLUMN challenge_id;
            DELETE FROM cortexkit_schema_version WHERE namespace = 'fed' AND version > 80;")?;
        conn.execute_batch(MIGRATIONS.iter().find(|migration| migration.version == DECLARED_OPERATION_OFF_SCHEMA).unwrap().statements)?;
        conn.execute("INSERT INTO declared_operation_off VALUES (?1, 'quota', 'management', 'usage.get')", [phone.to_hex()])?;
        Ok(())
    }).unwrap();
    drop(legacy);
    let artifact = export_trust_document(&path).unwrap();
    let upgraded = FedStore::open(&descriptor(&source)).unwrap();
    let migrated = upgraded.device_access_choices(phone).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&migrated.choices).unwrap(),
        serde_json::json!([{"change":{
            "module":"quota", "surface":"management", "name":"usage.get", "enabled":false
        }}])
    );
    assert!(!upgraded
        .store
        .with_conn(|conn| table_exists(conn, "declared_operation_off"))
        .unwrap());
    drop(upgraded);
    let target = temp_dir("device-access-legacy-import");
    import_trust_document(&artifact.bytes, &target, None).unwrap();
    let restored = FedStore::open(&descriptor(&target)).unwrap();
    assert_eq!(
        restored
            .device_access_choices(phone)
            .unwrap()
            .unwrap()
            .choices,
        migrated.choices
    );
    drop(restored);
    std::fs::remove_dir_all(source).ok();
    std::fs::remove_dir_all(target).ok();
}

#[test]
fn device_access_replays_expire_and_keep_only_the_last_64() {
    let dir = temp_dir("device-access-replay-bounds");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let key = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), key);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let choices = store.device_access_choices(key).unwrap().unwrap();
    let write = |request_id: &str, now, body: &[u8]| {
        store
            .device_access_edit(
                key,
                &choices.pairing_id,
                choices.revision,
                request_id,
                now,
                |_| Some((DeviceAccessEdit::Unchanged, body.to_vec())),
            )
            .unwrap()
    };
    for position in 0..65 {
        assert!(matches!(
            write(&position.to_string(), 1, b"old"),
            DeviceAccessWrite::Saved { .. }
        ));
    }
    assert!(matches!(write("1", 1, b"new"), DeviceAccessWrite::Replay(body) if body == b"old"));
    assert!(
        matches!(write("0", 1, b"new"), DeviceAccessWrite::Saved { body, .. } if body == b"new")
    );
    assert!(
        matches!(write("64", 24 * 60 * 60 * 1_000 + 2, b"new"), DeviceAccessWrite::Saved { body, .. } if body == b"new")
    );
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// The second keys of devices as a reader of the key book gets them, by
/// fingerprint: from when each counts, and when it ended.
fn taps(store: &FedStore) -> std::collections::BTreeMap<String, (u64, Option<u64>)> {
    let keys = store.fleet_keys().unwrap();
    for id in keys.tap_devices.keys() {
        assert!(
            !keys.devices.contains_key(id),
            "a second key among the first"
        );
    }
    keys.tap_devices
        .into_iter()
        .map(|(id, key)| (id, (key.registered_at_ms, key.removed_after)))
        .collect()
}

fn tap_rows(store: &FedStore) -> i64 {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM consent_keys WHERE tap_public_key IS NOT NULL
                     OR tap_registered_ms IS NOT NULL",
                [],
                |row| row.get(0),
            )
        })
        .unwrap()
}

const TAP: u8 = 0x71;

/// The second key ends in the transaction that ends the first one, on each way
/// in which that happens, and leaves the same record. The ways of an Android
/// phone are tested beside its proof.
#[test]
fn a_second_key_ends_with_its_first_key_on_every_way() {
    use crate::tap_key::fixture::signed;
    struct Rig {
        path: std::path::PathBuf,
        dir: std::path::PathBuf,
        store: FedStore,
        device: PublicKey,
        voucher: PublicKey,
    }
    impl Rig {
        fn vouch(&self, byte: u8) {
            let key = crate::approval_public_key::ApprovalKey::parse(&key(byte));
            let outcome = self.store.approval_key_vouch(
                self.voucher,
                current_counter(&self.store, self.voucher),
                [1; 16],
                *self.device.as_bytes(),
                key.as_ref(),
                || true,
            );
            assert!(matches!(outcome, Ok(Some(Outcome::Stored { .. }))));
        }

        fn register(&self, byte: u8) {
            let counter = current_counter(&self.store, self.device);
            self.store
                .consent_key_register(self.device, counter, &key(byte), now_unix_ms)
                .unwrap()
                .unwrap();
        }

        fn local(&self, byte: u8) {
            let expected = self.store.local_approval_key().unwrap();
            let key = crate::approval_public_key::ApprovalKey::parse(&key(byte)).unwrap();
            self.store
                .local_approval_key_register(expected, key, now_unix_ms, || true)
                .unwrap()
                .unwrap();
        }
    }
    use fed_core::approval_key::Outcome;
    type End = fn(&Rig);
    let ways: [(&str, &str, End); 14] = [
        ("removed by the phone", "phone", |rig| {
            let counter = current_counter(&rig.store, rig.device);
            assert_eq!(
                rig.store.consent_key_remove(rig.device, counter).unwrap(),
                Some(true)
            );
        }),
        ("replaced by the phone", "phone", |rig| rig.register(2)),
        ("the phone is paired again", "phone", |rig| {
            pair_as(&rig.path, rig.device, "phone");
        }),
        ("the phone is unpaired", "phone", |rig| {
            rdv_cli_unpair_device(&rig.path, rig.device).unwrap();
        }),
        ("the phone's row is retired", "phone", |rig| {
            let entry = rig.store.roster_entry(rig.device).unwrap().unwrap();
            assert_eq!(
                rdv_cli_retire_roster_entry(
                    &rig.path,
                    &rig.device.to_hex(),
                    entry.roster_version,
                    false
                )
                .unwrap(),
                RosterRetirementOutcome::Retired
            );
        }),
        ("the phone's row is deleted", "phone", |rig| {
            rig.store.roster_delete(rig.device).unwrap();
        }),
        ("the account removes the phone", "phone", |rig| {
            rig.store
                .rdv_append_tombstone(&supersession_tombstone(rig.device, 1, Some(3), "old"))
                .unwrap();
        }),
        ("the phone is enrolled again", "phone", |rig| {
            let entry = rig.store.roster_entry(rig.device).unwrap().unwrap();
            let mut pending = RosterEntry::local(LocalTrust::Pending, entry.roster_version);
            pending.reenrollment_enrollment_id = Some("new".into());
            rig.store.roster_commit(rig.device, pending).unwrap();
        }),
        ("removed by the app", "app", |rig| {
            let counter = current_counter(&rig.store, rig.device);
            assert_eq!(
                rig.store.consent_key_remove(rig.device, counter).unwrap(),
                Some(true)
            );
        }),
        ("another key is vouched for the app", "app", |rig| {
            rig.vouch(2)
        }),
        ("the account removes the app", "app", |rig| {
            rig.store
                .rdv_append_tombstone(&supersession_tombstone(rig.device, 1, Some(3), "old"))
                .unwrap();
        }),
        ("removed by the local app", "local", |rig| {
            assert_eq!(
                rig.store.local_approval_key_remove(None, || true).unwrap(),
                Some(true)
            );
        }),
        ("removed by the vault", "local", |rig| {
            let only = key_fingerprint(1);
            assert_eq!(
                rig.store
                    .local_approval_key_remove(Some(&only), || true)
                    .unwrap(),
                Some(true)
            );
        }),
        ("replaced by the local app", "local", |rig| rig.local(2)),
    ];
    for (name, class, end) in ways {
        let dir = temp_dir("tap-key-ends");
        drop(FedStore::open(&descriptor(&dir)).unwrap());
        let path = dir.join("store.db");
        let [device, voucher] =
            std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
        if class != "local" {
            pair_as(&path, device, class);
        }
        pair_as(&path, voucher, "computer");
        let rig = Rig {
            path,
            store: FedStore::open(&descriptor(&dir)).unwrap(),
            dir,
            device,
            voucher,
        };
        allow_vouching(&rig.store, voucher);
        let written = match class {
            "local" => {
                rig.local(1);
                rig.store
                    .local_tap_key_register(&signed(1, TAP), now_unix_ms, || true)
            }
            _ => {
                if class == "phone" {
                    rig.register(1);
                } else {
                    rig.vouch(1);
                }
                let counter = current_counter(&rig.store, device);
                rig.store
                    .tap_key_register(device, counter, &signed(1, TAP), None, now_unix_ms)
            }
        };
        assert!(
            matches!(written, Ok(TapKeyRegistration::Stored { .. })),
            "{name}: {written:?}"
        );
        let id = key_fingerprint(TAP);
        let (since, removed) = taps(&rig.store)[&id];
        assert!(since > 0 && removed.is_none(), "{name}: it counts");

        end(&rig);
        assert_eq!(tap_rows(&rig.store), 0, "{name}");
        let first = rig.store.fleet_keys().unwrap().devices[&key_fingerprint(1)].clone();
        assert_eq!(first.registered_at_ms, 0, "{name}");
        assert_eq!(
            taps(&rig.store),
            [(id.clone(), (0, first.removed_after))].into(),
            "{name}: recorded like the first key"
        );
        let book = rig.store.fleet_keys().unwrap();
        assert_eq!(book.tap_devices[&id].public_key, key(TAP), "{name}");
        // Nothing that reads the ends of first keys meets it.
        assert!(!removals(&rig.store).contains_key(&id), "{name}");
        assert_eq!(
            rig.store.approval_key_removed_after(&id).unwrap(),
            None,
            "{name}"
        );
        drop(rig.store);
        std::fs::remove_dir_all(rig.dir).ok();
    }
}

/// Another writer of the table may know nothing of second keys. The store
/// itself takes the key away when another first key moves into the row.
#[test]
fn the_store_clears_a_second_key_when_the_first_one_changes() {
    let dir = temp_dir("tap-key-trigger");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&dir.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let counter = current_counter(&store, phone);
    store
        .consent_key_register(phone, counter, &key(1), now_unix_ms)
        .unwrap()
        .unwrap();
    let request = crate::tap_key::fixture::signed(1, TAP);
    store
        .tap_key_register(phone, counter, &request, None, now_unix_ms)
        .unwrap();
    assert_eq!(tap_rows(&store), 1);
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE consent_keys SET public_key = ?1",
                [key(2).as_slice()],
            )
        })
        .unwrap();
    assert_eq!(tap_rows(&store), 0);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A first key can stop counting and count again under the same registration.
/// The second key follows it, and what it signed meanwhile stays void.
#[test]
fn a_second_key_counts_only_while_its_first_key_does() {
    let dir = temp_dir("tap-key-standing");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [app, voucher] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    pair_as(&path, app, "app");
    pair_as(&path, voucher, "computer");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    allow_vouching(&store, voucher);
    let pairing = current_pairing(&store, app);
    seed_key(&store, (app, &pairing), 1, Some(voucher));
    let counter = current_counter(&store, app);
    let id = key_fingerprint(TAP);
    let register = |now: u64| {
        let request = crate::tap_key::fixture::signed(1, TAP);
        store
            .tap_key_register(app, counter, &request, None, || now)
            .unwrap()
    };
    let permission = |is_allowed: bool| {
        let (generation, expected) = store.remote_pair_permission(voucher).unwrap().unwrap();
        let next = RemotePairPermission {
            phone: false,
            app: is_allowed,
            computer: false,
            one_app: false,
        };
        assert!(store
            .remote_pair_permission_set(voucher, generation, expected, next)
            .unwrap());
    };

    // The later of the two starts: the first key counts since 1.
    register(500);
    assert_eq!(taps(&store)[&id], (500, None));
    let first = |store: &FedStore| store.fleet_keys().unwrap().devices[&key_fingerprint(1)].clone();

    permission(false);
    let (since, removed) = taps(&store)[&id];
    assert_eq!((since, removed), (0, first(&store).removed_after));
    let removed = removed.expect("the end is recorded");
    assert_eq!(tap_rows(&store), 1, "the registration stays");
    assert!(matches!(
        register(700),
        TapKeyRegistration::Stored {
            state: ConsentKeyRegistration::AlreadyRegistered,
            registered_ms: 500,
        }
    ));
    assert_eq!(taps(&store)[&id].0, 0, "the same key again changes nothing");

    permission(true);
    let (since, _) = taps(&store)[&id];
    assert_eq!(since, first(&store).registered_at_ms);
    assert!(since > removed);

    // A clock that ran ahead when the key ended doesn't bring anything back.
    let late = since + 1_000_000;
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE tap_key_removals SET removed_ms = ?1",
                [i64::try_from(late).unwrap()],
            )
        })
        .unwrap();
    assert_eq!(taps(&store)[&id], (late + 1, Some(late)));
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A second key whose first key never counted here can't be used for anything,
/// so its bytes aren't kept.
#[test]
fn a_second_key_that_never_counted_is_not_retained() {
    let dir = temp_dir("tap-key-never-counted");
    drop(FedStore::open(&descriptor(&dir)).unwrap());
    let path = dir.join("store.db");
    let [app, voucher] = std::array::from_fn(|_| DeviceKeypair::generate().unwrap().public());
    pair_as(&path, app, "app");
    pair_as(&path, voucher, "computer");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    let pairing = current_pairing(&store, app);
    seed_key(&store, (app, &pairing), 1, Some(voucher));
    let request = crate::tap_key::fixture::signed(1, TAP);
    let counter = current_counter(&store, app);
    store
        .tap_key_register(app, counter, &request, None, now_unix_ms)
        .unwrap();
    assert!(taps(&store).is_empty());
    store.consent_key_remove(app, counter).unwrap();
    assert!(taps(&store).is_empty());
    let kept: bool = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT public_key IS NOT NULL FROM tap_key_removals WHERE fingerprint = ?1",
                [key_fingerprint(TAP)],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert!(!kept);
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

/// A restore keeps the ends of second keys, as those of first keys, and a
/// document from before there were any is still read.
#[test]
fn a_restore_keeps_the_ends_of_second_keys() {
    let source = temp_dir("tap-key-export");
    drop(FedStore::open(&descriptor(&source)).unwrap());
    let phone = DeviceKeypair::generate().unwrap().public();
    pair_phone(&source.join("store.db"), phone);
    let store = FedStore::open(&descriptor(&source)).unwrap();
    let counter = current_counter(&store, phone);
    store
        .consent_key_register(phone, counter, &key(1), || 1)
        .unwrap();
    for (tap, now) in [(TAP, 10), (TAP + 1, 20)] {
        let request = crate::tap_key::fixture::signed(1, tap);
        store
            .tap_key_register(phone, counter, &request, None, || now)
            .unwrap();
    }
    drop(store);
    let artifact = export_trust_document(&source.join("store.db")).unwrap();
    let mut older: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
    older.schema_version = TAP_KEY_SCHEMA - 1;
    older.tables.remove("tap_key_removals");
    older.tables.remove("introduction_marks");
    older.tables.remove("introduced_computers");
    older.digest = trust_digest(&older).unwrap();
    let older = serde_json::to_vec(&older).unwrap();
    for (document, expected) in [
        (&artifact.bytes, vec![(key_fingerprint(TAP), (0, Some(20)))]),
        (&older, vec![]),
    ] {
        let target = temp_dir("tap-key-import");
        import_trust_document(document, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        assert_eq!(taps(&restored), expected.into_iter().collect());
        assert_eq!(tap_rows(&restored), 0);
        drop(restored);
        std::fs::remove_dir_all(target).ok();
    }
    std::fs::remove_dir_all(source).ok();
}
