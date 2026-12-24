use super::vault::{Item, Vault, VaultError, DEVICE_TOKEN, IDENTITY};
use super::*;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
struct FakeState {
    items: BTreeMap<String, (Vec<u8>, u64, bool)>,
    puts: Vec<(String, Option<u64>, bool)>,
    deletes: Vec<(String, u64)>,
    lost_put_reply: bool,
    lost_delete_reply: bool,
    crash_after_put: bool,
    fail_get: bool,
    fail_pending_read: bool,
}
#[derive(Default)]
struct FakeVault {
    state: Mutex<FakeState>,
    unavailable: AtomicBool,
    old: AtomicBool,
    misattested: AtomicBool,
}
impl FakeVault {
    fn insert(&self, name: &str, bytes: Vec<u8>, protected: bool) {
        let mut state = self.state.lock().unwrap();
        let version = state.items.get(name).map_or(1, |i| i.1 + 1);
        state.items.insert(name.into(), (bytes, version, protected));
    }
}
impl Vault for FakeVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        if self.old.load(Ordering::SeqCst) {
            return Err(VaultError::TooOld);
        }
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(VaultError::Unavailable);
        }
        if self.misattested.load(Ordering::SeqCst) {
            return Err(VaultError::Absent);
        }
        Ok(self.state.lock().unwrap().items.keys().cloned().collect())
    }
    fn get(&self, name: &str) -> Result<Item, VaultError> {
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.fail_get)
            || (name == vault::PENDING && std::mem::take(&mut state.fail_pending_read))
        {
            return Err(VaultError::Unavailable);
        }
        state
            .items
            .get(name)
            .map(|(bytes, version, protected)| Item {
                bytes: bytes.clone(),
                version: *version,
                protected: *protected,
            })
            .ok_or(VaultError::Absent)
    }
    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError> {
        let mut state = self.state.lock().unwrap();
        state.puts.push((name.into(), expected, protected));
        if state.items.get(name).map(|i| i.1) != expected {
            return Err(VaultError::Conflict);
        }
        if state.items.get(name).is_some_and(|i| i.2) {
            return Err(VaultError::Protected);
        }
        let version = expected.unwrap_or(0) + 1;
        state
            .items
            .insert(name.into(), (bytes.to_vec(), version, protected));
        if std::mem::take(&mut state.crash_after_put) {
            state.fail_get = true;
        }
        if std::mem::take(&mut state.lost_put_reply) {
            return Err(VaultError::Unavailable);
        }
        Ok(version)
    }
    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        let mut state = self.state.lock().unwrap();
        if state.items.get(name).map(|i| i.1) != Some(expected) {
            return Err(VaultError::Conflict);
        }
        if state.items.get(name).is_some_and(|i| i.2) {
            return Err(VaultError::Protected);
        }
        state.deletes.push((name.into(), expected));
        state.items.remove(name);
        if std::mem::take(&mut state.lost_delete_reply) {
            return Err(VaultError::Unavailable);
        }
        Ok(())
    }
}
struct Harness {
    root: PathBuf,
    key: PathBuf,
    token: PathBuf,
    store: Arc<FedStore>,
    vault: Arc<FakeVault>,
}
impl Harness {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("callosum-vault-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        Self {
            key: root.join("identity.json"),
            token: root.join("token.json"),
            store: Arc::new(FedStore::open(&descriptor).unwrap()),
            vault: Arc::new(FakeVault::default()),
            root,
        }
    }
    fn identity_file(&self) -> DeviceKeypair {
        let key = DeviceKeypair::generate().unwrap();
        key.save(&self.key).unwrap();
        key
    }
    fn start(&self) -> Result<SecretSource, StartupError> {
        SecretSource::load_vault(
            &self.key,
            Some(&self.token),
            self.store.clone(),
            self.vault.clone(),
        )
    }
    fn secret_file(&self, path: &Path, bytes: &[u8]) {
        let mut file = fed_core::atomic_file::AtomicFile::new(
            path,
            fed_core::atomic_file::FileMode::OwnerOnly,
        )
        .unwrap();
        file.write_all(bytes).unwrap();
        file.publish(false).unwrap();
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn vault_only_start_loads_and_updates_a_bound_token_without_a_legacy_path() {
    let h = Harness::new();
    let boot =
        || SecretSource::load_vault(&h.key, None, Arc::clone(&h.store), h.vault.clone()).unwrap();
    let source = boot();
    let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("account", [7; 32]).pin();
    source.publish_sign_in(token.clone(), pin).unwrap();
    let source = boot();
    assert_eq!(
        source.authentication_credential().unwrap().device_token,
        token
    );
    assert_eq!(source.credential_path(), None);
    assert!(!h.token.exists());
}

/// A computer set up after the vault move has no token file path. Its
/// enrollment journal must still work, or every join and enroll on it fails
/// before staging a key, and a journal left by a crash stops the next start.
#[test]
fn vault_only_start_keeps_the_enrollment_journal_without_a_legacy_path() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let boot =
        || SecretSource::load_vault(&h.key, None, Arc::clone(&h.store), h.vault.clone()).unwrap();
    let source = boot();
    assert_eq!(source.credential_path(), None);
    assert_eq!(source.read_transition().unwrap(), None);
    source.write_transition(b"journal").unwrap();
    assert_eq!(
        source.read_transition().unwrap().as_deref(),
        Some(&b"journal"[..])
    );
    // A start with the journal present sees it, as boot recovery needs.
    let source = boot();
    assert!(source.boot_transition_present);
    source.delete_transition().unwrap();
    assert_eq!(source.read_transition().unwrap(), None);
    assert!(!boot().boot_transition_present);
}

#[test]
fn lost_pending_delete_reply_recovers_on_the_next_read() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let source = h.start().unwrap();
    source.write_pending(b"pending").unwrap();
    h.vault.state.lock().unwrap().lost_delete_reply = true;
    assert!(source.delete_pending().is_err());
    assert_eq!(source.read_pending().unwrap(), None);
    assert_eq!(h.vault.state.lock().unwrap().deletes.len(), 1);
}

/// The start goes on without the account, and the removals that are stored still count.
#[test]
fn a_saved_request_that_cannot_be_read_does_not_stop_the_start() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let boot = || SecretSource::load_vault(&h.key, None, Arc::clone(&h.store), h.vault.clone());
    boot().unwrap().write_pending(br#"{"format":2}"#).unwrap();
    let source = boot().unwrap();
    let request = source.boot_request().unwrap();
    assert_eq!(request, crate::rdv_pending::SavedRequest::Unreadable);
    assert!(request.holds_account());
    assert!(source.boot_tombstones().unwrap().is_empty());
    source.delete_pending().unwrap();
    assert_eq!(
        boot().unwrap().boot_request().unwrap(),
        crate::rdv_pending::SavedRequest::None
    );
}

#[tokio::test]
async fn boot_health_reuses_the_successful_pending_read() {
    let h = Harness::new();
    let health = Arc::new(crate::runtime::HealthState::default());
    let source = wait_for_identity(
        h.key.clone(),
        Some(h.token.clone()),
        h.store.clone(),
        h.vault.clone(),
        health.clone(),
    )
    .await
    .unwrap();
    h.vault.state.lock().unwrap().fail_pending_read = true;
    assert_eq!(
        source.boot_request().unwrap(),
        crate::rdv_pending::SavedRequest::None
    );
    assert!(health.snapshot()["identity_error"].is_null());
    assert!(crate::rdv_pending::waiting_for_approval(&source, &source.keypair()).is_err());
    assert!(!crate::rdv_pending::waiting_for_approval(&source, &source.keypair()).unwrap());
}

#[tokio::test]
async fn boot_replays_active_enrollment_and_clears_the_wait_before_serving() {
    use cortexkit_fed_client::enrollment::{enrollment_account, EnrollmentStore};
    use fed_core::rdv::approval_wire::{fingerprint_code, EnrollmentSuccess};
    use subc_client_rs::HandlerOutcome;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let h = Harness::new();
    let staged = fed_core::identity::PushSealKeypair::generate();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("recovered", [8; 32]).pin();
    let tombstone;
    let token = {
        let source = h.start().unwrap();
        let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/device-approval/responses.json"
        ))
        .unwrap();
        let EnrollmentSuccess::Pending { mut enrollment, .. } =
            serde_json::from_value(vectors["pending"].clone()).unwrap()
        else {
            panic!("expected a pending enrollment sample");
        };
        let x = source.keypair().public().to_hex();
        tombstone = fed_core::rdv::LocalTombstoneRecord {
            x25519_pubkey_hex: x.clone(),
            enrollment_id: "revoked-before-restart".into(),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("1").unwrap(),
        };
        h.store.rdv_append_tombstone(&tombstone).unwrap();
        let ed = source.keypair().cloud_signing_public_hex().unwrap();
        let seal = staged.public().to_hex();
        enrollment.account = enrollment_account(&token).unwrap();
        enrollment.device_id = x.clone();
        enrollment.ed25519_pubkey_hex = ed.clone();
        enrollment.x25519_pubkey_hex = Some(x.clone());
        enrollment.fingerprint = fingerprint_code("rendezvous", &x, &ed, Some(&x)).unwrap().0;
        let pending_id = enrollment.enrollment_id.clone();
        let pending = crate::rdv_pending::PendingEnrollment {
            enrollment: *enrollment,
            enrollment_token: "pending-secret".into(),
            enrollment_token_issued_at_ms: None,
            control_url: "https://rdv.example/".into(),
            push_seal_pubkey_hex: Some(seal.clone()),
        };
        source
            .write_pending(&serde_json::to_vec(&pending).unwrap())
            .unwrap();
        assert!(crate::rdv_pending::waiting_for_approval(&source, &source.keypair()).unwrap());
        source.save_push_key(&h.key, &staged, false).unwrap();
        source
            .write_transition(
                &serde_json::to_vec(&json!({
                    "credential":{"device_token":token,"account_signing_key":pin,
                        "device_joined":[],"acked_device_fingerprints":[],"tombstones":[]},
                    "push_seal_pubkey_hex":seal,
                    "pending_enrollment_id":pending_id,
                    "previous_push_seal_pubkey_hex":null,
                }))
                .unwrap(),
            )
            .unwrap();
        token
    };
    let source = wait_for_identity(
        h.key.clone(),
        Some(h.token.clone()),
        h.store.clone(),
        h.vault.clone(),
        Arc::new(crate::runtime::HealthState::default()),
    )
    .await
    .unwrap();
    assert_eq!(source.token().as_deref(), Ok(token.as_str()));
    assert_eq!(source.credential().unwrap().account_signing_key, pin);
    assert_eq!(
        source.push_key(&h.key, None).unwrap().unwrap().public(),
        staged.public()
    );
    assert_eq!(source.read_transition().unwrap(), None);
    assert_eq!(source.read_pending().unwrap(), None);
    assert_eq!(
        source.boot_request().unwrap(),
        crate::rdv_pending::SavedRequest::None
    );
    assert_eq!(source.boot_tombstones().unwrap(), vec![tombstone]);

    let renewal = Arc::new(crate::rdv_renew::production(
        source.clone(),
        "https://rdv.example/",
    ));
    let context = Arc::new(
        crate::secret_ops::Context::new(
            source,
            h.key.clone(),
            "https://rdv.example/",
            false,
            h.root.join("store.db"),
            renewal,
        )
        .unwrap(),
    );
    let result = crate::secret_ops::handle(
        Some(context.clone()),
        crate::secret_ops::ENROLL,
        Some(&subc_protocol::Principal::Direct),
        json!({"params":{"resume":true}}),
    )
    .await;
    assert!(matches!(result, HandlerOutcome::Response(bytes) if bytes == br#"{"state":"active"}"#));
    let login = crate::secret_ops::handle(
        Some(context.clone()),
        crate::secret_ops::LOGIN,
        Some(&subc_protocol::Principal::Direct),
        json!({"params":{"device_token":token,"account_signing_key":pin}}),
    )
    .await;
    assert!(matches!(login, HandlerOutcome::Response(_)));
    let result = crate::secret_ops::handle(
        Some(context),
        crate::secret_ops::ENROLL,
        Some(&subc_protocol::Principal::Direct),
        json!({"params":{"resume":true}}),
    )
    .await;
    assert!(
        matches!(result, HandlerOutcome::Error { message, .. } if message == "no pending enrollment to resume")
    );
}

#[test]
fn staged_key_pruning_preserves_uncertain_and_previous_keys() {
    use cortexkit_fed_client::enrollment::{EnrollmentStore, PushSealProvider};

    let h = Harness::new();
    let staged = {
        let source = Arc::new(h.start().unwrap());
        let push = PushSealVault {
            secrets: source.clone(),
            device_key_path: h.key.clone(),
        };
        let previous = push.stage().unwrap().to_hex();
        let uncertain = push.stage().unwrap().to_hex();
        let orphan = push.stage().unwrap().to_hex();
        let current = push.stage().unwrap().to_hex();
        push.activate(&current).unwrap();
        source.mark_enrollment_submission(&uncertain).unwrap();
        (previous, uncertain, orphan, current)
    };
    let (previous, uncertain, orphan, current) = staged;
    let source = Arc::new(h.start().unwrap());
    let push = PushSealVault {
        secrets: source.clone(),
        device_key_path: h.key.clone(),
    };
    let protected = source.uncertain_enrollment_keys().unwrap();
    assert_eq!(protected, vec![uncertain.clone()]);
    push.prune_abandoned(&protected).unwrap();
    assert!(
        push.find_staged(&previous).unwrap().is_some(),
        "a legacy previous key may still open delayed notifications"
    );
    assert!(
        push.find_staged(&orphan).unwrap().is_some(),
        "legacy staged keys have not yet been classified"
    );
    push.prune(&current, Some(&previous), &protected).unwrap();
    assert!(push.find_staged(&orphan).unwrap().is_none());
    let later_orphan = push.stage().unwrap().to_hex();
    push.prune_abandoned(&protected).unwrap();
    assert!(push.find_staged(&later_orphan).unwrap().is_none());
    for keep in [&current, &previous, &uncertain] {
        assert!(push.find_staged(keep).unwrap().is_some());
    }
    assert_eq!(
        h.store.previous_enrollment_seal().unwrap(),
        Some(Some(previous))
    );
}

#[test]
fn lost_pending_put_reply_recovers_on_the_next_read() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let source = h.start().unwrap();
    {
        let mut state = h.vault.state.lock().unwrap();
        state.lost_put_reply = true;
        state.crash_after_put = true;
    }
    assert!(source.write_pending(b"pending").is_err());
    assert_eq!(
        source.read_pending().unwrap().as_deref(),
        Some(&b"pending"[..])
    );
}

#[test]
fn lost_pending_put_reply_does_not_adopt_a_competing_write() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let source = h.start().unwrap();
    {
        let mut state = h.vault.state.lock().unwrap();
        state.lost_put_reply = true;
        state.crash_after_put = true;
    }
    assert!(source.write_pending(b"pending").is_err());
    h.vault.insert(vault::PENDING, b"other".to_vec(), false);
    assert!(source.read_pending().is_err());
    assert!(source.write_pending(b"other").is_err());
    assert_eq!(h.vault.get(vault::PENDING).unwrap().bytes, b"other");
}

#[test]
fn vault_import_absent_puts_compares_then_deletes_and_restart_is_idempotent() {
    let h = Harness::new();
    let key = h.identity_file();
    files::write_token_file(&h.token, "first-token").unwrap();
    let writer_lock = h.root.join("token.json.lock");
    fs::write(&writer_lock, b"").unwrap();
    let source = h.start().unwrap();
    assert_eq!(source.keypair().public(), key.public());
    assert_eq!(source.token().unwrap(), "first-token");
    assert!(!h.key.exists());
    assert!(!h.token.exists());
    assert!(
        !writer_lock.exists(),
        "the file backend's writer lock goes with the imported token"
    );
    assert_eq!(
        h.vault.get(IDENTITY).unwrap().bytes,
        key.secret_bytes().unwrap().as_slice()
    );
    assert!(h.vault.get(IDENTITY).unwrap().protected);
    assert_eq!(
        h.vault.state.lock().unwrap().puts,
        vec![
            (IDENTITY.into(), None, true),
            (DEVICE_TOKEN.into(), None, false)
        ]
    );
    fs::write(&writer_lock, b"").unwrap();
    let restarted = h.start().unwrap();
    assert_eq!(restarted.token().unwrap(), "first-token");
    assert!(
        !writer_lock.exists(),
        "a lock left by an earlier import goes on the next start"
    );
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 2);
}
#[test]
fn vault_import_present_equal_removes_files_without_put() {
    let h = Harness::new();
    let key = h.identity_file();
    h.vault
        .insert(IDENTITY, key.secret_bytes().unwrap().to_vec(), true);
    files::write_token_file(&h.token, "equal-token").unwrap();
    h.vault.insert(DEVICE_TOKEN, b"equal-token".to_vec(), false);
    h.start().unwrap();
    assert!(!h.key.exists());
    assert!(!h.token.exists());
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
}
#[test]
fn vault_import_different_identity_refuses_and_keeps_every_copy() {
    let h = Harness::new();
    h.identity_file();
    let before = fs::read(&h.key).unwrap();
    let other = DeviceKeypair::generate().unwrap();
    h.vault
        .insert(IDENTITY, other.secret_bytes().unwrap().to_vec(), true);
    assert!(matches!(h.start(), Err(StartupError::Invalid(_))));
    assert_eq!(fs::read(&h.key).unwrap(), before);
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
}
#[test]
fn vault_import_crash_after_put_keeps_file_and_restart_compares() {
    let h = Harness::new();
    let key = h.identity_file();
    let before = fs::read(&h.key).unwrap();
    h.vault.state.lock().unwrap().crash_after_put = true;
    assert!(matches!(h.start(), Err(StartupError::Unavailable)));
    assert_eq!(fs::read(&h.key).unwrap(), before);
    assert_eq!(
        h.vault.get(IDENTITY).unwrap().bytes,
        key.secret_bytes().unwrap().as_slice()
    );
    assert_eq!(h.start().unwrap().keypair().public(), key.public());
    assert!(!h.key.exists());
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_import_lost_put_reply_reads_before_retry_and_does_not_duplicate_put() {
    let h = Harness::new();
    h.identity_file();
    h.vault.state.lock().unwrap().lost_put_reply = true;
    h.start().unwrap();
    assert!(!h.key.exists());
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_token_renewal_uses_version_and_conflict_never_overwrites_winner() {
    let h = Harness::new();
    h.identity_file();
    files::write_token_file(&h.token, "old").unwrap();
    let source = h.start().unwrap();
    assert!(source.renew_token("old", "new".into()).unwrap());
    assert_eq!(h.vault.get(DEVICE_TOKEN).unwrap().bytes, b"new");
    h.vault
        .insert(DEVICE_TOKEN, b"other-writer".to_vec(), false);
    assert!(source
        .renew_token("new", "must-not-overwrite".into())
        .unwrap_err()
        .contains("version conflict"));
    assert!(source.persist().is_err());
    assert_eq!(h.vault.get(DEVICE_TOKEN).unwrap().bytes, b"other-writer");
    let state = h.vault.state.lock().unwrap();
    assert_eq!(state.puts.last().unwrap().1, Some(2));
    assert!(!h.token.exists());
}

#[test]
fn sign_in_pin_write_failure_refuses_interrupted_legacy_upgrade_and_login_repairs() {
    use fed_core::rdv::AccountSigningKeyPair;

    for (initial_vault, reopen_vault) in [(true, true), (false, false), (false, true)] {
        let h = Harness::new();
        let key = Arc::new(h.identity_file());
        let token = |expiry| crate::rdv_renew::tests::token(&key, expiry);
        let old = token(1_900_000_000_000);
        let new = token(2_000_000_000_000);
        // Only the signing key bytes change, not the account or key identifier.
        let old_pin = AccountSigningKeyPair::from_seed("account", [1; 32]).pin();
        let new_pin = AccountSigningKeyPair::from_seed("account", [2; 32]).pin();
        h.store
            .set_enrollment_fields(&[
                ("account_signing_key", json!(old_pin)),
                ("account_id", json!(enrollment_account(&old).unwrap())),
            ])
            .unwrap();
        files::write_token_file(&h.token, &old).unwrap();
        let start = |use_vault| {
            if use_vault {
                h.start().unwrap()
            } else {
                let source = SecretSource::from_keypair(key.clone(), h.store.clone());
                source.initialize_credential(&h.token).unwrap();
                source
            }
        };
        let source = start(initial_vault);
        assert_eq!(
            source.authentication_credential().unwrap().device_token,
            old
        );
        let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER interrupt_sign_in BEFORE UPDATE ON fed_enrollment_state
             WHEN NEW.name = 'account_signing_key'
             BEGIN SELECT RAISE(ABORT, 'interrupted pin write'); END;",
        )
        .unwrap();
        assert!(source
            .publish_sign_in(new.clone(), new_pin.clone())
            .is_err());
        drop(source);

        let restarted = start(reopen_vault);
        assert_eq!(
            restarted.authentication_credential().err().as_deref(),
            Some(CREDENTIAL_BINDING_ERROR),
            "a new bearer must not be served under the old SQLite pin (vault before={initial_vault}, vault after={reopen_vault})",
        );
        assert_eq!(
            restarted.token().err().as_deref(),
            Some(CREDENTIAL_BINDING_ERROR)
        );
        assert_eq!(
            h.store.enrollment_field("account_signing_key").unwrap(),
            Some(json!(old_pin))
        );
        let raw = if reopen_vault {
            h.vault.get(DEVICE_TOKEN).unwrap().bytes
        } else {
            fs::read(&h.token).unwrap()
        };
        let record = VaultToken::decode(&raw).unwrap();
        assert_eq!(record.device_token, new);
        assert!(record.pin_digest.is_some());

        conn.execute_batch("DROP TRIGGER interrupt_sign_in")
            .unwrap();
        restarted
            .publish_sign_in(new.clone(), new_pin.clone())
            .unwrap();
        let credential = start(reopen_vault).authentication_credential().unwrap();
        assert_eq!(credential.device_token, new);
        assert_eq!(credential.account_signing_key, new_pin);
    }
}
#[test]
fn vault_fresh_install_generates_one_protected_identity_without_any_file() {
    let h = Harness::new();
    let first = h.start().unwrap();
    let second = h.start().unwrap();
    assert_eq!(first.keypair().public(), second.keypair().public());
    assert!(first.keypair().has_cloud_signing_key());
    assert!(h.vault.get(IDENTITY).unwrap().protected);
    assert!(!h.key.exists());
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_recorded_identity_missing_refuses_instead_of_minting() {
    let h = Harness::new();
    let old = DeviceKeypair::generate().unwrap();
    h.store
        .record_public_key(old.public(), old.cloud_signing_public_hex())
        .unwrap();
    let Err(StartupError::Invalid(message)) = h.start() else {
        panic!("must refuse missing recorded identity");
    };
    assert!(message.contains("identity is missing"));
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    assert_eq!(
        h.store.recorded_public_identity().unwrap(),
        Some(old.public().to_hex())
    );
}
#[test]
fn vault_legacy_identity_companion_survives_crash_without_changing_x25519() {
    let h = Harness::new();
    let key = h.identity_file();
    let mut document: Value = serde_json::from_slice(&fs::read(&h.key).unwrap()).unwrap();
    document
        .as_object_mut()
        .unwrap()
        .remove("ed25519_private_hex");
    h.secret_file(&h.key, &serde_json::to_vec(&document).unwrap());
    h.vault.state.lock().unwrap().crash_after_put = true;
    assert!(h.start().is_err());
    let stored = h.vault.get(IDENTITY).unwrap().bytes;
    let source = h.start().unwrap();
    assert_eq!(source.keypair().public(), key.public());
    assert_eq!(source.keypair().secret_bytes().unwrap().as_slice(), stored);
    assert!(source.keypair().has_cloud_signing_key());
    assert!(!h.key.exists());
}
#[test]
fn vault_attestation_list_failure_never_creates_identity() {
    let h = Harness::new();
    h.vault.misattested.store(true, Ordering::SeqCst);
    assert!(matches!(h.start(), Err(StartupError::Unavailable)));
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
}

#[tokio::test]
async fn vault_unavailable_start_waits_reports_safe_health_then_recovers() {
    let h = Harness::new();
    h.identity_file();
    h.vault.unavailable.store(true, Ordering::SeqCst);
    let health = Arc::new(crate::runtime::HealthState::default());
    let task = tokio::spawn(wait_for_identity(
        h.key.clone(),
        Some(h.token.clone()),
        h.store.clone(),
        h.vault.clone(),
        health.clone(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(!task.is_finished());
    assert_eq!(health.snapshot()["identity_error"], "identity_unavailable");
    assert!(h.key.exists());
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    h.vault.unavailable.store(false, Ordering::SeqCst);
    let source = tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(source.keypair().has_cloud_signing_key());
    assert!(health.snapshot()["identity_error"].is_null());
    let rendered = health.snapshot().to_string();
    assert!(!rendered.contains(h.key.to_str().unwrap()));
}
#[tokio::test]
async fn vault_old_unknown_method_preserves_all_files_and_reports_upgrade() {
    let h = Harness::new();
    h.identity_file();
    files::write_token_file(&h.token, "legacy-token").unwrap();
    let before_key = fs::read(&h.key).unwrap();
    let before_token = fs::read(&h.token).unwrap();
    let profile = h.root.join("fed-profile.json");
    let before_profile = serde_json::json!({"device_key_path": h.key,"peers":[]}).to_string();
    fs::write(&profile, &before_profile).unwrap();
    h.vault.old.store(true, Ordering::SeqCst);
    let health = Arc::new(crate::runtime::HealthState::default());
    let start = tokio::spawn(wait_for_identity(
        h.key.clone(),
        Some(h.token.clone()),
        h.store.clone(),
        h.vault.clone(),
        health.clone(),
    ));
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while health.snapshot()["identity_error"] != "vault_upgrade_required" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old vault did not report upgrade status");
    assert!(
        !start.is_finished(),
        "the serving runtime must never receive a file-backed identity"
    );
    let (status, summary, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Failing);
    assert_eq!(
        summary.as_deref(),
        Some("Update the Credential Vault: Connected Devices needs a newer version to start")
    );
    assert_eq!(fs::read(&h.key).unwrap(), before_key);
    assert_eq!(fs::read(&h.token).unwrap(), before_token);
    assert_eq!(fs::read_to_string(&profile).unwrap(), before_profile);
    assert!(!h.root.join("fed-profile.imported.json").exists());
    assert_eq!(h.store.device_configuration_revision().unwrap(), 0);
    assert_eq!(
        health.snapshot()["identity_error"],
        "vault_upgrade_required"
    );
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    start.abort();
    assert!(matches!(start.await, Err(error) if error.is_cancelled()));
}
#[test]
fn vault_journals_and_push_keys_import_and_use_versioned_updates_and_deletes() {
    let h = Harness::new();
    h.identity_file();
    let key = fed_core::identity::PushSealKeypair::generate();
    let staged = h
        .key
        .with_extension(format!("push-seal.{}.key", key.public().to_hex()));
    key.save(&staged).unwrap();
    key.save(&h.key.with_extension("push-seal.key")).unwrap();
    let pending = h.token.with_extension("pending-enrollment.json");
    let transition = h.token.with_extension("enroll-transition.json");
    h.secret_file(&pending, b"pending journal bytes");
    h.secret_file(&transition, b"transition journal bytes");
    let source = h.start().unwrap();
    assert!(!pending.exists());
    assert!(!transition.exists());
    assert!(!staged.exists());
    assert_eq!(
        source
            .push_key(&h.key, Some(&key.public().to_hex()))
            .unwrap()
            .unwrap()
            .public(),
        key.public()
    );
    assert_eq!(
        source.push_key(&h.key, None).unwrap().unwrap().public(),
        key.public()
    );
    for (name, path) in [(vault::PENDING, pending), (vault::TRANSITION, transition)] {
        assert!(source.read_secret(name, &path).unwrap().is_some());
        source.write_secret(name, &path, b"updated").unwrap();
        assert_eq!(h.vault.get(name).unwrap().version, 2);
        source.delete_secret(name, &path).unwrap();
        assert!(matches!(h.vault.get(name), Err(VaultError::Absent)));
        assert!(h
            .vault
            .state
            .lock()
            .unwrap()
            .deletes
            .contains(&(name.into(), 2)));
        assert!(!path.exists());
    }
    assert!(vault::push_name(&key.public().to_hex()).unwrap().len() <= 64);
}
#[test]
fn vault_import_staging_copies_require_comparison_even_without_destination() {
    let h = Harness::new();
    let key = h.identity_file();
    let staged = h.root.join(".identity.json.tmp-123-0123456789abcdef");
    fs::rename(&h.key, &staged).unwrap();
    let token_staged = h.root.join(".token.json.tmp-123-0123456789abcdef");
    files::write_token_file(&token_staged, "staged-token").unwrap();
    let source = h.start().unwrap();
    assert_eq!(source.keypair().public(), key.public());
    assert_eq!(source.token().unwrap(), "staged-token");
    assert!(!staged.exists());
    assert!(!token_staged.exists());
}
#[test]
fn vault_import_different_token_or_journal_keeps_that_file() {
    for name in [DEVICE_TOKEN, vault::PENDING, vault::TRANSITION] {
        let h = Harness::new();
        h.identity_file();
        let path = match name {
            DEVICE_TOKEN => {
                files::write_token_file(&h.token, "file-secret").unwrap();
                h.token.clone()
            }
            vault::PENDING => h.token.with_extension("pending-enrollment.json"),
            _ => h.token.with_extension("enroll-transition.json"),
        };
        if name != DEVICE_TOKEN {
            h.secret_file(&path, b"file-secret");
        }
        let before = fs::read(&path).unwrap();
        h.vault
            .insert(name, b"different-vault-secret".to_vec(), false);
        assert!(matches!(h.start(), Err(StartupError::Invalid(_))));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(h.vault.get(name).unwrap().bytes, b"different-vault-secret");
    }
}

#[test]
fn legacy_token_repair_survives_profile_archive_and_restart() {
    use crate::{profile_import::LegacyProfile, settings::DeveloperFlags};

    let h = Harness::new();
    h.identity_file();
    h.secret_file(&h.token, b"old-plain-token");
    let profile = h.root.join("fed-profile.json");
    let user_file = h.root.join("callosum.jsonc");
    fs::write(
        &profile,
        json!({
            "device_key_path": h.key,
            "rendezvous": {
                "account": true,
                "control_url": "wss://rdv.cortexkit.io/v1/ws",
                "relay_base_url": "wss://rdv.cortexkit.io",
                "device_token_path": h.token,
            },
            "peers": [],
        })
        .to_string(),
    )
    .unwrap();
    let legacy = LegacyProfile::load(&h.store, &profile).unwrap().unwrap();
    let first = SecretSource::load_vault(
        &h.key,
        legacy.token_path().as_deref(),
        h.store.clone(),
        h.vault.clone(),
    )
    .unwrap();
    assert!(first.token().unwrap_err().contains("cannot be imported"));
    legacy
        .commit(
            &h.store,
            first.keypair().public(),
            false,
            DeveloperFlags::default(),
            first.pending_legacy_token_import_path(),
        )
        .unwrap();
    crate::profile_import::finish(&h.store, &user_file, false).unwrap();
    assert!(LegacyProfile::load(&h.store, &profile).unwrap().is_none());
    drop(first);

    let restart =
        || SecretSource::load_vault(&h.key, None, h.store.clone(), h.vault.clone()).unwrap();
    let source = restart();
    assert!(source.token().unwrap_err().contains("cannot be imported"));
    let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("repaired", [7; 32]).pin();
    h.vault.state.lock().unwrap().crash_after_put = true;
    assert!(source.publish_sign_in(token.clone(), pin.clone()).is_err());
    assert_eq!(fs::read(&h.token).unwrap(), b"old-plain-token");
    source.publish_sign_in(token.clone(), pin).unwrap();
    assert!(!h.token.exists());
    let source = restart();
    assert_eq!(source.token().as_deref(), Ok(token.as_str()));
    assert!(source.credential_path().is_none());
}

#[test]
fn legacy_token_repair_crash_before_pin_commit_allows_login_again() {
    let h = Harness::new();
    let staged = mixed_legacy_token_copies(&h);
    let source = h.start().unwrap();
    assert!(source.token().is_err());
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("replacement", [6; 32]).pin();
    let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER interrupt_pin BEFORE INSERT ON fed_enrollment_state
        WHEN NEW.name = 'account_signing_key' BEGIN SELECT RAISE(ABORT, 'pin not committed'); END;",
    )
    .unwrap();
    assert!(source
        .publish_sign_in(token.clone(), pin.clone())
        .unwrap_err()
        .contains("pin not committed"));
    assert_eq!(
        VaultToken::decode(&h.vault.get(DEVICE_TOKEN).unwrap().bytes)
            .unwrap()
            .device_token,
        token
    );
    assert!(h
        .store
        .enrollment_field("account_signing_key")
        .unwrap()
        .is_none());
    let intent = h
        .store
        .enrollment_field(LEGACY_TOKEN_REPAIR_FIELD)
        .unwrap()
        .unwrap();
    assert!(!intent.to_string().contains(&token));
    conn.execute_batch("DROP TRIGGER interrupt_pin").unwrap();
    drop(source);

    let source = h
        .start()
        .expect("an interrupted replacement must allow login again");
    assert!(source.token().is_err());
    assert!(h.token.exists() && staged.exists());
    let retry = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_001_000);
    source.publish_sign_in(retry.clone(), pin).unwrap();
    assert_eq!(source.token().unwrap(), retry);
    assert!(!h.token.exists() && !staged.exists());
    assert!(h
        .store
        .enrollment_field(LEGACY_TOKEN_REPAIR_FIELD)
        .unwrap()
        .is_none());
}

#[test]
fn legacy_token_repair_crash_after_pin_commit_resumes_cleanup() {
    let h = Harness::new();
    let staged = mixed_legacy_token_copies(&h);
    let token = interrupt_legacy_repair_after_pin_commit(&h);
    assert!(h.token.exists() && staged.exists());
    let source = h
        .start()
        .expect("a committed replacement must resume cleanup");
    assert_eq!(source.token().unwrap(), token);
    assert!(!h.token.exists() && !staged.exists());
    assert!(h
        .store
        .enrollment_field(LEGACY_TOKEN_REPAIR_FIELD)
        .unwrap()
        .is_none());
}

#[test]
fn legacy_token_repair_does_not_excuse_an_unrecorded_copy() {
    let h = Harness::new();
    let staged = mixed_legacy_token_copies(&h);
    interrupt_legacy_repair_after_pin_commit(&h);
    let unrelated = h.root.join(".token.json.tmp-345-0123456789abcdef");
    let original = fs::read(&staged).unwrap();
    h.secret_file(&unrelated, &original);
    let Err(StartupError::Invalid(error)) = h.start() else {
        panic!("the new copy is not part of the repair")
    };
    assert!(error.contains("differs from vault"), "{error}");
    assert!(h.token.exists() && staged.exists() && unrelated.exists());
    fs::remove_file(unrelated).unwrap();
    h.secret_file(&staged, br#"{"device_token":"changed-after-sign-in"}"#);
    assert!(
        matches!(h.start(), Err(StartupError::Invalid(error)) if error.contains("differs from vault"))
    );
    assert!(staged.exists());
    h.secret_file(&staged, &original);
    h.start().unwrap();
    assert!(!h.token.exists() && !staged.exists());
}

fn mixed_legacy_token_copies(h: &Harness) -> PathBuf {
    h.identity_file();
    h.secret_file(&h.token, b"old-plain-token");
    let staged = h.root.join(".token.json.tmp-123-0123456789abcdef");
    h.secret_file(&staged, br#"{"device_token":"old-structured-token"}"#);
    staged
}

fn interrupt_legacy_repair_after_pin_commit(h: &Harness) -> String {
    let source = h.start().unwrap();
    assert!(source.token().is_err());
    let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("replacement", [6; 32]).pin();
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER interrupt_cleanup BEFORE INSERT ON qr_credential_selector
        BEGIN SELECT RAISE(ABORT, 'cleanup interrupted'); END;",
    )
    .unwrap();
    assert!(source
        .publish_sign_in(token.clone(), pin.clone())
        .unwrap_err()
        .contains("cleanup interrupted"));
    assert_eq!(
        h.store.enrollment_field("account_signing_key").unwrap(),
        Some(json!(pin))
    );
    conn.execute_batch("DROP TRIGGER interrupt_cleanup")
        .unwrap();
    token
}

#[test]
fn vault_login_supersedes_unimportable_token_only_after_read_back() {
    for raw in [
        b"old-plain-token".as_slice(),
        br#"{"device_token":42}"#,
        br#"{}"#,
    ] {
        let h = Harness::new();
        h.identity_file();
        h.secret_file(&h.token, raw);
        let source = h.start().unwrap();
        assert!(source.token().is_err());
        assert_eq!(fs::read(&h.token).unwrap(), raw);
        assert!(matches!(h.vault.get(DEVICE_TOKEN), Err(VaultError::Absent)));
        let pin = AccountSigningKeyPin {
            key_id: "test-account".into(),
            ed25519_pubkey_hex: "11".repeat(32),
        };
        h.vault.state.lock().unwrap().crash_after_put = true;
        assert!(source
            .publish_sign_in("login-token".into(), pin.clone())
            .is_err());
        assert!(
            h.token.exists(),
            "a put reply alone must not authorize deletion"
        );
        source.publish_sign_in("login-token".into(), pin).unwrap();
        assert!(!h.token.exists());
        assert_eq!(source.token().unwrap(), "login-token");
        let saved = VaultToken::decode(&h.vault.get(DEVICE_TOKEN).unwrap().bytes).unwrap();
        assert_eq!(saved.device_token, "login-token");
        assert!(saved.pin_digest.is_some());
        assert_eq!(h.start().unwrap().token().unwrap(), "login-token");
    }
}
#[test]
fn vault_error_mapping_distinguishes_old_vault_from_absence() {
    use cortexkit_claustrum_client::{
        decode_wire_error, CredentialErrorClass, CredentialResolverError, ModuleSecretError,
    };
    let old =
        decode_wire_error(br#"{"code":"unknown_method","message":"unknown module-secret method"}"#);
    assert_eq!(
        VaultError::from(ModuleSecretError::Other(old)),
        VaultError::TooOld
    );
    let absent = CredentialResolverError::new(CredentialErrorClass::CredentialAbsent, "not found");
    assert_eq!(
        VaultError::from(ModuleSecretError::Other(absent)),
        VaultError::Absent
    );
    assert_eq!(
        VaultError::from(ModuleSecretError::VersionConflict),
        VaultError::Conflict
    );
}
#[test]
fn vault_reader_cannot_refresh_away_a_journal_writer_version_conflict() {
    let h = Harness::new();
    h.identity_file();
    let source = h.start().unwrap();
    let path = h.token.with_extension("pending-enrollment.json");
    source.write_secret(vault::PENDING, &path, b"one").unwrap();
    assert_eq!(
        source.read_secret(vault::PENDING, &path).unwrap().unwrap(),
        b"one"
    );
    h.vault
        .insert(vault::PENDING, b"other-writer".to_vec(), false);
    assert!(source
        .read_secret(vault::PENDING, &path)
        .unwrap_err()
        .contains("version conflict"));
    assert!(source
        .write_secret(vault::PENDING, &path, b"stale")
        .unwrap_err()
        .contains("version conflict"));
    assert!(source
        .delete_secret(vault::PENDING, &path)
        .unwrap_err()
        .contains("version conflict"));
    assert_eq!(h.vault.get(vault::PENDING).unwrap().bytes, b"other-writer");
}

#[test]
fn vault_source_manifest_covers_every_split_file() {
    let sources = [
        ("files.rs", include_str!("files.rs")),
        ("test_support.rs", include_str!("test_support.rs")),
        ("vault.rs", include_str!("vault.rs")),
        ("import.rs", include_str!("import.rs")),
        ("auxiliary.rs", include_str!("auxiliary.rs")),
        ("vault_tests.rs", include_str!("vault_tests.rs")),
    ];
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/secret_source");
    let mut files: Vec<_> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".rs"))
        .collect();
    let mut listed: Vec<_> = sources
        .iter()
        .map(|(name, source)| {
            assert!(!source.is_empty());
            name.to_string()
        })
        .collect();
    files.sort();
    listed.sort();
    assert_eq!(files, listed);
}

#[test]
fn vault_lost_renewal_reply_and_read_outage_reconciles_before_retry() {
    let h = Harness::new();
    h.identity_file();
    files::write_token_file(&h.token, "old").unwrap();
    let source = h.start().unwrap();
    {
        let mut state = h.vault.state.lock().unwrap();
        state.lost_put_reply = true;
        state.crash_after_put = true;
    }
    assert!(source.renew_token("old", "renewed".into()).is_err());
    let puts = h.vault.state.lock().unwrap().puts.len();
    source
        .persist()
        .expect("read the committed renewal before retrying a lost reply");
    assert_eq!(h.vault.get(DEVICE_TOKEN).unwrap().bytes, b"renewed");
    assert_eq!(
        h.vault.state.lock().unwrap().puts.len(),
        puts,
        "a recovered write must not be put twice"
    );
}

#[test]
fn vault_token_import_checks_all_copies_before_writing_public_state() {
    let h = Harness::new();
    h.identity_file();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("legacy", [7; 32]).pin();
    let peer = DeviceKeypair::generate().unwrap().public().to_hex();
    h.secret_file(&h.token, &serde_json::to_vec(&json!({
        "device_token": "same-token", "account_signing_key": pin,
        "tombstones": [{"x25519_pubkey_hex": peer, "enrollment_id": "old", "generation": "1", "issued_at_ms": "1"}]
    })).unwrap());
    let staged = h.root.join(".token.json.tmp-123-0123456789abcdef");
    h.secret_file(
        &staged,
        br#"{"device_token":"same-token","tombstones":"not a list"}"#,
    );

    let Err(StartupError::Invalid(error)) = h.start() else {
        panic!("a malformed staging document must refuse import")
    };
    assert!(error.contains("legacy tombstones"), "{error}");
    assert_eq!(
        h.store.enrollment_field("account_signing_key").unwrap(),
        None
    );
    assert!(h.store.enrollment_tombstones().unwrap().is_empty());
    assert!(matches!(h.vault.get(DEVICE_TOKEN), Err(VaultError::Absent)));
    assert!(h.token.exists() && staged.exists());
}

#[test]
fn vault_token_import_rolls_back_fields_and_earlier_tombstones_on_store_failure() {
    let h = Harness::new();
    h.identity_file();
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("legacy", [7; 32]).pin();
    let peer = DeviceKeypair::generate().unwrap().public().to_hex();
    let conn = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    conn.execute_batch("CREATE TRIGGER reject_second_tombstone BEFORE INSERT ON rdv_tombstones
                        WHEN NEW.generation = '2' BEGIN SELECT RAISE(ABORT, 'second tombstone blocked'); END;")
        .unwrap();
    h.secret_file(&h.token, &serde_json::to_vec(&json!({
        "device_token": "legacy-token", "account_signing_key": pin,
        "tombstones": [
            {"x25519_pubkey_hex": peer, "enrollment_id": "old", "generation": "1", "issued_at_ms": "1"},
            {"x25519_pubkey_hex": peer, "enrollment_id": "old", "generation": "2", "issued_at_ms": "2"}
        ]
    })).unwrap());

    let Err(StartupError::Invalid(error)) = h.start() else {
        panic!("a storage failure must refuse import")
    };
    assert!(error.contains("second tombstone blocked"), "{error}");
    assert_eq!(
        h.store.enrollment_field("account_signing_key").unwrap(),
        None
    );
    assert!(h.store.enrollment_tombstones().unwrap().is_empty());
    assert!(matches!(h.vault.get(DEVICE_TOKEN), Err(VaultError::Absent)));
    assert!(h.token.exists());
}

#[test]
fn vault_token_staging_public_state_is_imported_before_verified_cleanup() {
    let h = Harness::new();
    h.identity_file();
    files::write_token_file(&h.token, "same-token").unwrap();
    let staged = h.root.join(".token.json.tmp-123-0123456789abcdef");
    let pin = serde_json::json!({"key_id":"staged-account", "ed25519_pubkey_hex":"11".repeat(32)});
    h.secret_file(
        &staged,
        &serde_json::to_vec(
            &serde_json::json!({"device_token":"same-token", "account_signing_key":pin}),
        )
        .unwrap(),
    );
    h.start().unwrap();
    assert!(!staged.exists());
    assert!(!h.token.exists());
    assert_eq!(
        h.store.enrollment_field("account_signing_key").unwrap(),
        Some(pin)
    );
}
#[test]
fn vault_push_staging_copy_without_destination_is_imported_before_cleanup() {
    let h = Harness::new();
    h.identity_file();
    let key = fed_core::identity::PushSealKeypair::generate();
    let public = key.public().to_hex();
    let staged = h.root.join(format!(
        ".identity.push-seal.{public}.key.tmp-123-0123456789abcdef"
    ));
    h.secret_file(&staged, &key.secret_bytes());
    let source = h.start().unwrap();
    assert!(!staged.exists());
    assert_eq!(
        source
            .push_key(&h.key, Some(&public))
            .unwrap()
            .unwrap()
            .public(),
        key.public()
    );
}

#[test]
fn vault_recorded_ed25519_companion_mismatch_refuses_without_changes() {
    for import_file in [false, true] {
        let h = Harness::new();
        let original = h.identity_file();
        h.store
            .record_public_key(original.public(), original.cloud_signing_public_hex())
            .unwrap();
        let mut replacement = original.secret_bytes().unwrap();
        replacement[33] ^= 1;
        let replacement_key = DeviceKeypair::from_secret_bytes(&replacement).unwrap();
        fs::remove_file(&h.key).unwrap();
        if import_file {
            replacement_key.save(&h.key).unwrap();
        } else {
            h.vault.insert(IDENTITY, replacement.to_vec(), true);
        }
        let before = fs::read(&h.key).ok();
        let Err(StartupError::Invalid(message)) = h.start() else {
            panic!("must refuse a different recorded Ed25519 companion");
        };
        assert!(message.contains("Ed25519 companion"), "{message}");
        assert_eq!(fs::read(&h.key).ok(), before);
        assert!(h.vault.state.lock().unwrap().puts.is_empty());
        assert_eq!(
            h.store.recorded_public_identity().unwrap(),
            Some(original.public().to_hex())
        );
        assert_eq!(
            h.store.recorded_public_companion().unwrap(),
            original.cloud_signing_public_hex()
        );
    }
}

#[test]
fn vault_legacy_import_cannot_regenerate_an_already_recorded_companion() {
    let h = Harness::new();
    let original = h.identity_file();
    h.store
        .record_public_key(original.public(), original.cloud_signing_public_hex())
        .unwrap();
    let mut document: Value = serde_json::from_slice(&fs::read(&h.key).unwrap()).unwrap();
    document
        .as_object_mut()
        .unwrap()
        .remove("ed25519_private_hex");
    let bytes = serde_json::to_vec(&document).unwrap();
    h.secret_file(&h.key, &bytes);
    let Err(StartupError::Invalid(message)) = h.start() else {
        panic!("must restore, not regenerate, the recorded companion");
    };
    assert!(message.contains("Ed25519 companion key is missing"));
    assert_eq!(fs::read(&h.key).unwrap(), bytes);
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    assert_eq!(
        h.store.recorded_public_companion().unwrap(),
        original.cloud_signing_public_hex()
    );
}

#[test]
fn vault_legacy_bearer_is_read_then_bound_on_renewal() {
    let h = Harness::new();
    let key = h.identity_file();
    let old = crate::rdv_renew::tests::token(&key, 1_900_000_000_000);
    let renewed = crate::rdv_renew::tests::token(&key, 2_000_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("old-pin", [1; 32]).pin();
    let account = enrollment_account(&old).unwrap();
    h.store
        .set_enrollment_fields(&[
            ("account_signing_key", json!(pin)),
            ("account_id", json!(account)),
        ])
        .unwrap();
    for legacy in [
        old.as_bytes().to_vec(),
        serde_json::to_vec(&json!({"device_token":old})).unwrap(),
    ] {
        h.vault.insert(DEVICE_TOKEN, legacy.clone(), false);
        let source = h.start().unwrap();
        assert_eq!(
            source.authentication_credential().unwrap().device_token,
            old
        );
        assert_eq!(
            h.vault.get(DEVICE_TOKEN).unwrap().bytes,
            legacy,
            "opening a legacy record must not rewrite it"
        );
        assert!(source.renew_token(&old, renewed.clone()).unwrap());
        let raw = h.vault.get(DEVICE_TOKEN).unwrap().bytes;
        let stored: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(stored["device_token"], renewed);
        assert_eq!(stored["pin_digest"], credential_pin_digest(&account, &pin));
        let active = h.start().unwrap().authentication_credential().unwrap();
        assert_eq!(active.device_token, renewed);
        assert_eq!(active.account_signing_key, pin);
    }
}

#[test]
fn vault_bound_bearer_is_rechecked_when_account_changes_while_live() {
    let h = Harness::new();
    let key = h.identity_file();
    let bearer = crate::rdv_renew::tests::token(&key, 2_000_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("same-pin", [1; 32]).pin();
    let source = h.start().unwrap();
    source.publish_sign_in(bearer, pin).unwrap();
    assert!(source.authentication_credential().is_ok());
    h.store
        .set_enrollment_field("account_id", &json!("another-account"))
        .unwrap();
    assert_eq!(
        source.authentication_credential().err().as_deref(),
        Some(CREDENTIAL_BINDING_ERROR)
    );
    assert_eq!(
        source.token().err().as_deref(),
        Some(CREDENTIAL_BINDING_ERROR)
    );
}
