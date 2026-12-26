//! Tests of the store that need the module above it.

use std::{fs, path::Path, sync::Arc};

use cortexkit_store::{open_sqlite, StorageBackend, StorageDescriptor};
use fed_core::{frame::EffectRef, identity::PublicKey, time::now_ms as now_unix_ms};

use crate::{
    ledger::{LedgerReachability, LedgerRetention},
    roster::DeviceClass,
    store::{
        identity_cli_public_key, migrations_for_test,
        remote_pair_fixture::{grant_app, unassigned_app_attempt},
        AuthorityBootSnapshot, FedStore, LedgerAnswer,
    },
};

fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: cortexkit_store::Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}
fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fed-store-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A second connection to the store in `dir`.
fn sql(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(dir.join("store.db")).unwrap()
}

fn age_ledger_wall_clock(dir: &Path, peer_fp: &str, effect: &EffectRef, age_ms: u64) {
    let old_ms = now_unix_ms().saturating_sub(age_ms) as i64;
    sql(dir)
        .execute(
            "UPDATE dedup_ledger
             SET admitted_ms = ?4, recorded_ms = CASE WHEN recorded_ms IS NULL THEN NULL ELSE ?4 END
             WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
            rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64, old_ms],
        )
        .unwrap();
}

fn closed_retention(
    store: Arc<FedStore>,
    peer_fp: &str,
    retention_grace_ms: u64,
) -> LedgerRetention {
    let reachability = Arc::new(LedgerReachability::new(
        Arc::clone(&store),
        peer_fp.to_string(),
    ));
    reachability.close();
    LedgerRetention::with_reachability(store, peer_fp.to_string(), retention_grace_ms, reachability)
}

#[test]
fn reachable_time_pruning_ignores_wall_clock_outage_until_reachable_grace_accrues() {
    let dir = temp_dir("ledger-reachable-retention");
    let peer_fp = "peer-reachable";
    let grace_ms = 1_000;
    let effect = EffectRef {
        incarnation: "33333333-3333-4333-8333-333333333333".to_string(),
        seq: 1,
    };
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    store
        .ledger_admit_typed(
            peer_fp,
            &effect,
            4096,
            fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
            fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
            0,
            None,
            &mut || true,
        )
        .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
        .unwrap();
    store
        .ledger_record(peer_fp, &effect, "response", b"durable", false, 0)
        .unwrap();
    store
        .ledger_note_confirmed_watermark(peer_fp, &effect)
        .unwrap();
    age_ledger_wall_clock(&dir, peer_fp, &effect, grace_ms * 60);

    closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
    assert_eq!(
        store.ledger_lookup(peer_fp, &effect).unwrap(),
        LedgerAnswer::Recorded {
            binary: false,
            kind: "response".to_string(),
            body: b"durable".to_vec(),
        },
        "wall-clock age without reachable time must not prune a recorded outcome"
    );

    store
        .ledger_accrue_reachable_time(peer_fp, grace_ms / 2)
        .unwrap();
    // Compare against the value read just before reopening, not against
    // grace_ms / 2: closed_retention builds a reachability tracker and
    // closes it, and close() flushes the real time that elapsed in between.
    // That is normally 0 ms but can be 1 ms or more on a loaded machine.
    let before_reopen = store
        .ledger_meta_get(peer_fp, &effect.incarnation)
        .unwrap()
        .unwrap()
        .reachable_time_ms;
    assert!(
        before_reopen >= grace_ms / 2,
        "the explicit accrual must be recorded"
    );
    drop(store);
    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    assert_eq!(
        store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap()
            .reachable_time_ms,
        before_reopen,
        "reachable-time accumulator must survive reopen without double counting"
    );
    closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
    assert!(matches!(
        store.ledger_lookup(peer_fp, &effect).unwrap(),
        LedgerAnswer::Recorded { .. }
    ));

    store
        .ledger_accrue_reachable_time(peer_fp, grace_ms / 2 + 1)
        .unwrap();
    closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
    assert_eq!(
        store.ledger_lookup(peer_fp, &effect).unwrap(),
        LedgerAnswer::Expired,
        "the same row prunes once reachable time exceeds the retention grace"
    );
    drop(store);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn authority_boot_snapshot_rejects_each_invalid_runtime_key_with_positive_control() {
    let dir = temp_dir("authority-boot-invalid-keys");
    let store = FedStore::open(&descriptor(&dir)).unwrap();
    assert_eq!(
        store.authority_boot_snapshot().unwrap(),
        AuthorityBootSnapshot {
            accounts: Vec::new(),
            devices: Vec::new(),
            local_orgs: Vec::new(),
            org_floors: Vec::new(),
            regressions: Vec::new(),
            legacy_unattributed_fence: None,
        }
    );
    let clean_authority = crate::runtime::AuthorityDomains::reconstruct(&store);
    assert_eq!(
        clean_authority.boot_status(),
        crate::runtime::AuthorityBootStatus::Ready
    );
    let cases = [
        (
            "INSERT INTO account_standing
                (org, account, membership_epoch, authority_version, authority_version_floor,
                 severity, generation, fenced_at_ms, retain_until_ms)
             VALUES ('', 'account', 0, 0, 0, 'suspended', 0, 1, 2)",
            "DELETE FROM account_standing",
            "account_standing.org",
        ),
        (
            "INSERT INTO account_standing
                (org, account, membership_epoch, authority_version, authority_version_floor,
                 severity, generation, fenced_at_ms, retain_until_ms)
             VALUES ('org', '', 0, 0, 0, 'suspended', 0, 1, 2)",
            "DELETE FROM account_standing",
            "account_standing.account",
        ),
        (
            "INSERT INTO device_binding
                (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
             VALUES ('', 'account', 0, 0, 0, 1)",
            "DELETE FROM device_binding",
            "device_binding.peer_static",
        ),
        (
            "INSERT INTO device_binding
                (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
             VALUES ('peer', '', 0, 0, 0, 1)",
            "DELETE FROM device_binding",
            "device_binding.account",
        ),
        (
            "INSERT INTO local_org_authority
                (org, membership_epoch, authority_version, authority_version_floor,
                 severity, generation, fenced_at_ms)
             VALUES ('', 0, 0, 0, 'suspended', 0, 1)",
            "DELETE FROM local_org_authority",
            "local_org_authority.org",
        ),
        (
            "INSERT INTO org_authority_floor (org, max_floor) VALUES ('', 0)",
            "DELETE FROM org_authority_floor",
            "org_authority_floor.org",
        ),
        (
            "INSERT INTO org_authority_regression
                (org, observed_version, required_floor, latched_at_ms)
             VALUES ('', 0, 1, 1)",
            "DELETE FROM org_authority_regression",
            "org_authority_regression.org",
        ),
    ];
    for (insert, delete, field) in cases {
        sql(&dir).execute(insert, []).unwrap();
        let error = store
            .authority_boot_snapshot()
            .expect_err("an invalid authority key must fail boot reconstruction");
        assert!(
            error.to_string().contains(field),
            "wrong invalid-key error for {field}: {error}"
        );
        let authority = crate::runtime::AuthorityDomains::reconstruct(&store);
        assert!(matches!(
            authority.boot_status(),
            crate::runtime::AuthorityBootStatus::Failed(_)
        ));
        assert!(authority.snapshot("org", "account", "peer").is_none());
        sql(&dir).execute(delete, []).unwrap();
    }

    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn device_removed_outbox_pre_box_id_migration_publishes_old_shape() {
    use crate::{
        paired_devices_read::DeviceRemovedEvent,
        runtime::device_removed::{drain, event_message, RemovalPublisher},
    };
    struct Bus(Vec<(String, Vec<u8>)>);
    #[async_trait::async_trait]
    impl RemovalPublisher for Bus {
        async fn publish(
            &mut self,
            event: &DeviceRemovedEvent,
        ) -> Result<(), cortexkit_bus_client::Error> {
            assert_eq!(event.box_id, None);
            self.0.push(event_message(event));
            Ok(())
        }
    }

    let dir = temp_dir("device-removed-box-id-upgrade");
    let legacy = open_sqlite(&descriptor(&dir)).unwrap();
    let migrations = migrations_for_test();
    let migration = migrations.iter().position(|m| m.version == 73).unwrap();
    legacy.migrate("fed", &migrations[..migration]).unwrap();
    let fingerprint = "0123456789abcdef0123456789abcdef";
    legacy
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO device_removed_outbox (fingerprint, removal_id) VALUES (?1, '100:permanent:7')",
                [fingerprint],
            )?;
            Ok(())
        })
        .unwrap();
    drop(legacy);

    let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
    let mut bus = Bus(Vec::new());
    assert_eq!(drain(&store, &mut bus).await.unwrap(), 1);
    assert_eq!(
        bus.0,
        vec![(
            format!("{fingerprint}:100:permanent:7"),
            format!("{{\"fingerprint\":\"{fingerprint}\",\"removal_id\":\"100:permanent:7\"}}")
                .into_bytes(),
        )]
    );
    assert!(store.device_removed_outbox().unwrap().is_empty());
    drop(store);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn pairing_without_permission_groups_remote_grants_app() {
    crate::runtime::assert_group_free_pairing_access(DeviceClass::App, |key| async move {
        let (fixture, row, transcript) = unassigned_app_attempt(Some(key));
        assert_eq!(grant_app(&fixture, &row, &transcript), Ok(()));
        fixture.into()
    })
    .await;
}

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
fn authentication_snapshot_never_reads_revocation_history() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let h = crate::rdv_renew::tests::Harness::new(1);
    let store = h.secrets.store_for_test();
    store
        .observe_sql_for_test(|context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name: "rdv_tombstones",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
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
        .observe_sql_for_test(|_: AuthContext<'_>| Authorization::Allow)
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
            "ck account login --pair",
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
