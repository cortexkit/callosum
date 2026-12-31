use super::vault::{Item, Vault, VaultError, DEVICE_TOKEN, IDENTITY};
use super::*;

#[path = "removal_other_tests.rs"]
mod removal_other_tests;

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
    fail_get_for: Option<&'static str>,
    fail_next_list: bool,
    fail_list_after_identity_read: bool,
    /// Somebody else writes the item right after the next read of it.
    write_after_get: bool,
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
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.fail_next_list) {
            return Err(VaultError::Unavailable);
        }
        Ok(state.items.keys().cloned().collect())
    }
    fn get(&self, name: &str) -> Result<Item, VaultError> {
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.fail_get)
            || (name == vault::PENDING && std::mem::take(&mut state.fail_pending_read))
            || state.fail_get_for == Some(name)
        {
            return Err(VaultError::Unavailable);
        }
        if name == IDENTITY && state.fail_list_after_identity_read {
            state.fail_next_list = true;
        }
        let item = state
            .items
            .get(name)
            .map(|(bytes, version, protected)| Item {
                bytes: bytes.clone(),
                version: *version,
                protected: *protected,
            })
            .ok_or(VaultError::Absent);
        if std::mem::take(&mut state.write_after_get) {
            let version = item.as_ref().map_or(1, |item| item.version + 1);
            state
                .items
                .insert(name.into(), (b"somebody else's".to_vec(), version, false));
        }
        item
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
    fn stored_identity(&self) -> DeviceKeypair {
        let key = DeviceKeypair::generate().unwrap();
        self.vault
            .insert(IDENTITY, key.secret_bytes().unwrap().to_vec(), true);
        key
    }
    fn start(&self) -> Result<SecretSource, StartupError> {
        SecretSource::load_vault(self.store.clone(), self.vault.clone())
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn vault_start_loads_and_updates_a_bound_token() {
    let h = Harness::new();
    let boot = || h.start().unwrap();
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
}

#[test]
fn the_start_goes_on_with_an_unreadable_pin_or_account_and_does_not_sign_out() {
    let h = Harness::new();
    let source = h.start().unwrap();
    let db = rusqlite::Connection::open(h.root.join("store.db")).unwrap();
    let pairing_uses_vault = || {
        db.query_row(
            "SELECT vault FROM qr_credential_selector WHERE id = 1",
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap()
    };
    h.store.qr_select_vault_credential(true, 1).unwrap();
    source.select_startup_pairing_credential().unwrap();
    assert!(!pairing_uses_vault(), "a successful look found no sign-in");
    let token = crate::rdv_renew::tests::token(&source.keypair(), 1_900_000_000_000);
    let pin = fed_core::rdv::AccountSigningKeyPair::from_seed("account", [7; 32]).pin();
    source.publish_sign_in(token.clone(), pin).unwrap();
    source.select_startup_pairing_credential().unwrap();
    for field in ["account_signing_key", "account_id"] {
        let before = h.store.enrollment_field(field).unwrap().unwrap();
        h.store
            .set_enrollment_field(field, &serde_json::json!(42))
            .unwrap();
        let error = source.sign_in_recorded().unwrap_err();
        assert_ne!(error, CREDENTIAL_BINDING_ERROR);
        source.select_startup_pairing_credential().unwrap();
        assert!(
            pairing_uses_vault(),
            "an unreadable sign-in must not clear the selector"
        );
        // Paired devices need only the identity, so the start doesn't wait.
        let started = h.start().unwrap();
        assert_eq!(started.keypair().public(), source.keypair().public());
        assert_eq!(started.token().unwrap_err(), error);
        started.select_startup_pairing_credential().unwrap();
        assert!(pairing_uses_vault());
        // The sign-in works again without a restart.
        h.store.set_enrollment_field(field, &before).unwrap();
        assert_eq!(started.token().unwrap(), token);
    }
}

/// A vault-backed source has no token file path. Its enrollment journal must
/// still work, or every join and enroll fails before staging a key, and a
/// journal left by a crash stops the next start.
#[test]
fn vault_start_keeps_the_enrollment_journal_without_a_token_path() {
    use cortexkit_fed_client::enrollment::EnrollmentStore;

    let h = Harness::new();
    let boot = || h.start().unwrap();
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
    let boot = || h.start();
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
            join: false,
            add_computer_pin: None,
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
fn vault_first_start_crash_after_put_keeps_the_created_identity() {
    let h = Harness::new();
    h.vault.state.lock().unwrap().crash_after_put = true;
    assert!(matches!(h.start(), Err(StartupError::Unavailable)));
    assert_eq!(h.store.recorded_public_identity().unwrap(), None);
    let created = h.vault.get(IDENTITY).unwrap().bytes;
    let source = h.start().unwrap();
    assert_eq!(source.keypair().secret_bytes().unwrap().as_slice(), created);
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_first_start_lost_put_reply_reads_before_retry_and_does_not_duplicate_put() {
    let h = Harness::new();
    h.vault.state.lock().unwrap().lost_put_reply = true;
    h.start().unwrap();
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_token_renewal_uses_version_and_conflict_never_overwrites_winner() {
    let h = Harness::new();
    h.stored_identity();
    h.vault.insert(DEVICE_TOKEN, b"old".to_vec(), false);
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
}

#[test]
fn sign_in_pin_write_failure_refuses_the_new_bearer_and_login_repairs() {
    use fed_core::rdv::AccountSigningKeyPair;

    for use_vault in [true, false] {
        let h = Harness::new();
        let key = Arc::new(h.stored_identity());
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
        if use_vault {
            h.vault.insert(DEVICE_TOKEN, old.as_bytes().to_vec(), false);
        } else {
            files::write_token_file(&h.token, &old).unwrap();
        }
        let start = || {
            if use_vault {
                h.start().unwrap()
            } else {
                let source = SecretSource::from_keypair(key.clone(), h.store.clone());
                source.initialize_credential(&h.token).unwrap();
                source
            }
        };
        let source = start();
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

        let restarted = start();
        assert_eq!(
            restarted.authentication_credential().err().as_deref(),
            Some(CREDENTIAL_BINDING_ERROR),
            "a new bearer must not be served under the old SQLite pin (vault={use_vault})",
        );
        assert_eq!(
            restarted.token().err().as_deref(),
            Some(CREDENTIAL_BINDING_ERROR)
        );
        assert_eq!(
            h.store.enrollment_field("account_signing_key").unwrap(),
            Some(json!(old_pin))
        );
        let raw = if use_vault {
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
        let credential = start().authentication_credential().unwrap();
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
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
}
#[test]
fn vault_recorded_identity_missing_refuses_instead_of_minting() {
    let h = Harness::new();
    let old = DeviceKeypair::generate().unwrap();
    h.store
        .record_public_key(old.public(), old.cloud_signing_public_hex())
        .unwrap();
    assert!(matches!(h.start(), Err(StartupError::IdentityMissing)));
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    assert_eq!(
        h.store.recorded_public_identity().unwrap(),
        Some(old.public().to_hex())
    );
}

#[tokio::test]
async fn start_anew_first_start_key_is_a_stranger_to_the_old_paired_computer() {
    let starting_over = Harness::new();
    let paired_computer = Harness::new();
    let old = Arc::new(DeviceKeypair::generate().unwrap());
    let fresh = starting_over.start().unwrap().keypair();
    let receiver = paired_computer.stored_identity();
    let limits = crate::qr_pairing::TrialLimits::default();
    let pins = [old.public()];
    for (outgoing, known) in [(old, true), (fresh, false)] {
        let (mut client, server) = tokio::io::duplex(8192);
        let (initiator, responder) =
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::join!(
                    fed_core::transport::initiate(&mut client, outgoing.clone(), receiver.public()),
                    async {
                        let mut server = server;
                        crate::qr_pairing::accept(
                            &mut server,
                            &receiver,
                            &pins,
                            paired_computer.store.clone(),
                            "127.0.0.1:1234".parse().unwrap(),
                            &limits,
                        )
                        .await
                    },
                )
            })
            .await
            .unwrap();
        if known {
            assert!(initiator.is_ok() && responder.is_ok());
        } else {
            assert!(
                matches!(responder, Err(crate::qr_pairing::AcceptError::Unknown(key)) if key == outgoing.public())
            );
            assert!(initiator.is_err());
        }
    }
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
    h.stored_identity();
    h.vault.unavailable.store(true, Ordering::SeqCst);
    let health = Arc::new(crate::runtime::HealthState::default());
    let task = tokio::spawn(wait_for_identity(
        h.key.clone(),
        h.store.clone(),
        h.vault.clone(),
        health.clone(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert!(!task.is_finished());
    assert_eq!(health.snapshot()["identity_error"], "identity_unavailable");
    assert!(h.vault.state.lock().unwrap().puts.is_empty());
    h.vault.unavailable.store(false, Ordering::SeqCst);
    let source = tokio::time::timeout(std::time::Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(source.keypair().has_cloud_signing_key());
    assert!(health.snapshot()["identity_error"].is_null());
}
/// Somebody put another vault in the place of this computer's own, or emptied it. The start
/// creates nothing, says what helps, and goes on by itself once the right one is back.
#[tokio::test(start_paused = true)]
async fn a_start_waits_until_this_computers_own_identity_is_back() {
    const MISSING: &str = "This computer's identity isn't in the Credential Vault any more, so no device can connect. Put the vault's data from before back. If you don't have it, run ck callosum start-anew.";
    const ANOTHER: &str = "The Credential Vault holds another computer's identity, so no device can connect. Put this computer's own vault data back. If you don't have it, run ck callosum start-anew.";
    const PUT_ASIDE: &str = "This computer's own identity was put aside in the Credential Vault, so no device can connect. Run ck auth module-secret put-back --module callosum --name identity.before-3, then ck module restart callosum.";
    const MISSING_CODE: &str = "identity_missing";
    const ANOTHER_CODE: &str = "identity_of_another_computer";
    let original = DeviceKeypair::generate().unwrap();
    let own = original.secret_bytes().unwrap().to_vec();
    let mut other_ed25519 = own.clone();
    other_ed25519[33] ^= 1;
    let another = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
    for (case, found, code, sentence) in [
        ("missing", None, MISSING_CODE, MISSING),
        ("unreadable", Some(&[0][..]), MISSING_CODE, MISSING),
        ("foreign", Some(another.as_slice()), ANOTHER_CODE, ANOTHER),
        (
            "other companion",
            Some(other_ed25519.as_slice()),
            ANOTHER_CODE,
            ANOTHER,
        ),
        (
            "put aside",
            Some(another.as_slice()),
            ANOTHER_CODE,
            PUT_ASIDE,
        ),
        (
            "wrong names",
            Some(another.as_slice()),
            ANOTHER_CODE,
            ANOTHER,
        ),
        (
            "older than eight",
            Some(another.as_slice()),
            ANOTHER_CODE,
            ANOTHER,
        ),
        (
            "list error",
            Some(another.as_slice()),
            ANOTHER_CODE,
            ANOTHER,
        ),
        (
            "read error",
            Some(another.as_slice()),
            ANOTHER_CODE,
            ANOTHER,
        ),
    ] {
        let h = Harness::new();
        h.store
            .record_public_key(original.public(), original.cloud_signing_public_hex())
            .unwrap();
        if let Some(found) = found {
            h.vault.insert(IDENTITY, found.to_vec(), true);
        }
        match case {
            "put aside" => {
                h.vault.insert("identity.before-2", own.clone(), true);
                h.vault.insert("identity.before-3", own.clone(), true);
                h.vault
                    .insert("identity.before-9", other_ed25519.clone(), true);
                h.vault.insert("identity.before-10", vec![0], true);
                h.vault.insert("identity.before-11", another.to_vec(), true);
            }
            "wrong names" => {
                for name in [
                    "identity.before-x",
                    "identity.before-0",
                    "identity.before-+42",
                    "identity.before-03",
                ] {
                    h.vault.insert(name, own.clone(), true);
                }
            }
            "older than eight" => {
                h.vault.insert("identity.before-3", own.clone(), true);
                for version in 4..=11 {
                    h.vault.insert(
                        &format!("identity.before-{version}"),
                        another.to_vec(),
                        true,
                    );
                }
            }
            "list error" => {
                h.vault.insert("identity.before-3", own.clone(), true);
                h.vault.state.lock().unwrap().fail_list_after_identity_read = true;
            }
            "read error" => {
                h.vault.insert("identity.before-3", own.clone(), true);
                h.vault.insert("identity.before-4", another.to_vec(), true);
                h.vault.state.lock().unwrap().fail_get_for = Some("identity.before-4");
            }
            _ => {}
        }
        let there = h.vault.state.lock().unwrap().items.clone();
        let health = Arc::new(crate::runtime::HealthState::default());
        let start = tokio::spawn(wait_for_identity(
            h.key.clone(),
            h.store.clone(),
            h.vault.clone(),
            health.clone(),
        ));
        // Long enough for several looks.
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert!(!start.is_finished(), "{case}");
        let (status, summary, metrics, causes) = health.report_async().await;
        assert_eq!(status, subc_protocol::session::HealthStatus::Failing);
        assert_eq!(summary.as_deref(), Some(sentence), "{case}");
        assert_eq!(metrics["identity_error"], code, "{case}");
        let expected_cause = match case {
            "put aside" => fed_core::causes::identity_put_aside("identity.before-3"),
            _ if code == MISSING_CODE => fed_core::causes::identity_missing(),
            _ => fed_core::causes::identity_of_another_computer(),
        };
        assert_eq!(causes.unwrap().as_slice(), &[expected_cause], "{case}");
        assert!(!health.identity_ready(), "no operation is served");
        {
            let state = h.vault.state.lock().unwrap();
            assert!(state.puts.is_empty(), "{case}");
            assert!(state.items == there, "{case}");
        }
        assert_eq!(
            h.store.recorded_public_identity().unwrap(),
            Some(original.public().to_hex())
        );

        h.vault.insert(IDENTITY, own.clone(), true);
        let source = tokio::time::timeout(std::time::Duration::from_secs(30), start)
            .await
            .unwrap_or_else(|_| panic!("{case}: the start doesn't go on"))
            .unwrap()
            .unwrap();
        assert_eq!(source.keypair().public(), original.public());
        assert!(health.identity_ready());
        assert!(health.snapshot()["identity_error"].is_null());
    }

    // A real first start: nobody knows an identity of this computer yet.
    let h = Harness::new();
    let health = Arc::new(crate::runtime::HealthState::default());
    let source = wait_for_identity(h.key.clone(), h.store.clone(), h.vault.clone(), health)
        .await
        .unwrap();
    assert_eq!(h.vault.state.lock().unwrap().puts.len(), 1);
    assert_eq!(
        h.store.recorded_public_identity().unwrap(),
        Some(source.keypair().public().to_hex())
    );
}

#[tokio::test]
async fn vault_old_unknown_method_creates_nothing_and_reports_upgrade() {
    let h = Harness::new();
    h.vault.old.store(true, Ordering::SeqCst);
    let health = Arc::new(crate::runtime::HealthState::default());
    let start = tokio::spawn(wait_for_identity(
        h.key.clone(),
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
        "the serving runtime must not start without an identity from the vault"
    );
    let (status, summary, _, _) = health.report_async().await;
    assert_eq!(status, subc_protocol::session::HealthStatus::Failing);
    assert_eq!(
        summary.as_deref(),
        Some("Update the Credential Vault: Connected Devices needs a newer version to start")
    );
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
fn vault_journals_and_push_keys_use_versioned_updates_and_deletes() {
    let h = Harness::new();
    let key = fed_core::identity::PushSealKeypair::generate();
    let source = h.start().unwrap();
    source.save_push_key(&h.key, &key, false).unwrap();
    source.save_push_key(&h.key, &key, true).unwrap();
    let source = h.start().unwrap();
    for public in [Some(key.public().to_hex()), None] {
        assert_eq!(
            source
                .push_key(&h.key, public.as_deref())
                .unwrap()
                .unwrap()
                .public(),
            key.public()
        );
    }
    for name in [vault::PENDING, vault::TRANSITION] {
        let path = h.root.join("never-written");
        source.write_secret(name, &path, b"journal bytes").unwrap();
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
fn vault_error_mapping_distinguishes_old_vault_from_absence() {
    use crate::subc::vault_diagnostics::{VaultCallLog, VaultOperation};
    use cortexkit_claustrum_client::{
        decode_wire_error, CredentialErrorClass, CredentialResolverError, ModuleSecretError,
    };
    use vault::live_vault_failure;
    let log = fed_base::test_log::CapturedLog::up_to(tracing::Level::DEBUG);
    let _capture = log.start();
    let old =
        decode_wire_error(br#"{"code":"unknown_method","message":"unknown module-secret method"}"#);
    assert_eq!(
        live_vault_failure(
            &VaultCallLog::new(VaultOperation::ModuleSecretList),
            ModuleSecretError::Other(old)
        ),
        VaultError::TooOld
    );
    let absent = CredentialResolverError::new(CredentialErrorClass::CredentialAbsent, "not found");
    assert_eq!(
        live_vault_failure(
            &VaultCallLog::new(VaultOperation::ModuleSecretGet),
            ModuleSecretError::Other(absent)
        ),
        VaultError::Absent
    );
    assert_eq!(
        live_vault_failure(
            &VaultCallLog::new(VaultOperation::ModuleSecretPut),
            ModuleSecretError::VersionConflict
        ),
        VaultError::Conflict
    );
    let unknown = decode_wire_error(br#"{"code":"synthetic_private_module_secret_code","message":"synthetic private module secret message"}"#);
    for _ in 0..2 {
        assert_eq!(
            live_vault_failure(
                &VaultCallLog::new(VaultOperation::ModuleSecretDelete),
                ModuleSecretError::Other(unknown.clone())
            ),
            VaultError::Unavailable
        );
    }
    let text = log.text();
    for (operation, variant, code) in [
        ("list", "other", "unknown_method"),
        ("get", "other", "credential_absent"),
        ("put", "version_conflict", "module_secret_version_conflict"),
        ("delete", "other", "credential_unclassified"),
    ] {
        let fields = format!("module_code=claustrum operation_code=module_secret.{operation} error_variant_code={variant} code={code} elapsed_ms=");
        assert_eq!(text.matches(&fields).count(), 1, "{text}");
    }
    assert!(!text.contains("synthetic"), "{text}");
}
#[test]
fn vault_reader_cannot_refresh_away_a_journal_writer_version_conflict() {
    let h = Harness::new();
    h.stored_identity();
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
fn vault_lost_renewal_reply_and_read_outage_reconciles_before_retry() {
    let h = Harness::new();
    h.stored_identity();
    h.vault.insert(DEVICE_TOKEN, b"old".to_vec(), false);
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
fn vault_identity_that_differs_from_the_recorded_one_refuses_without_changes() {
    for (changed_byte, changed) in [(33, "the Ed25519 half"), (5, "the X25519 half")] {
        let h = Harness::new();
        let original = DeviceKeypair::generate().unwrap();
        h.store
            .record_public_key(original.public(), original.cloud_signing_public_hex())
            .unwrap();
        let mut replacement = original.secret_bytes().unwrap();
        replacement[changed_byte] ^= 1;
        h.vault.insert(IDENTITY, replacement.to_vec(), true);
        assert!(
            matches!(
                h.start(),
                Err(StartupError::OtherIdentity { put_aside: None })
            ),
            "{changed}"
        );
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
fn vault_legacy_bearer_is_read_then_bound_on_renewal() {
    let h = Harness::new();
    let key = h.stored_identity();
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
    let key = h.stored_identity();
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

/// An update of the vault that is undone, or a backup that is restored, can bring back an older
/// state of it while this process runs. Then the renewed sign-in must not be refused until the
/// next start. A higher version is somebody else's write, and that one stays.
#[test]
fn a_vault_that_went_back_takes_the_newer_value() {
    let log = fed_base::test_log::CapturedLog::up_to(tracing::Level::WARN);
    let _capture = log.start();
    let conflict = Err(VaultError::Conflict.to_string());
    // The version in the vault when we write, after we saw version 5; whether somebody else
    // writes in between; and the version afterwards, if our value went in.
    for (there, raced, saved) in [
        (Some(5), false, Some(6)),
        (Some(2), false, Some(3)),
        (None, false, Some(1)),
        (Some(6), false, None),
        (Some(2), true, None),
        (None, true, None),
    ] {
        let case = format!("{there:?}, raced: {raced}");
        let fake = Arc::new(FakeVault::default());
        let set = |name: &str, version: Option<u64>| {
            let mut state = fake.state.lock().unwrap();
            state.items.remove(name);
            if let Some(version) = version {
                let item = (b"older".to_vec(), version, name == IDENTITY);
                state.items.insert(name.into(), item);
            }
        };
        let backend = vault::Backend::new(fake.clone());
        set(DEVICE_TOKEN, Some(5));
        backend.read(DEVICE_TOKEN).unwrap();
        set(DEVICE_TOKEN, there);
        fake.state.lock().unwrap().write_after_get = raced;
        let written = backend.write(DEVICE_TOKEN, b"newer", false);
        let now = fake.state.lock().unwrap().items.get(DEVICE_TOKEN).cloned();
        match saved {
            Some(version) => {
                assert_eq!(written, Ok(()), "{case}");
                assert_eq!(now, Some((b"newer".to_vec(), version, false)), "{case}");
                backend.write(DEVICE_TOKEN, b"newest", false).unwrap();
            }
            None => {
                assert_eq!(written, conflict, "{case}");
                assert_ne!(now.clone().unwrap().0, b"newer", "{case}");
                // The next try is refused as well.
                assert_eq!(
                    backend.write(DEVICE_TOKEN, b"newer", false),
                    conflict,
                    "{case}"
                );
                let after = fake.state.lock().unwrap().items.get(DEVICE_TOKEN).cloned();
                assert_eq!(after, now, "{case}");
            }
        }
        // Each put names a version, or that there is no item.
        for (_, expected, _) in &fake.state.lock().unwrap().puts {
            assert!(expected.is_some() || there.is_none(), "{case}");
        }

        // Another identity than the one that others know must never come from here.
        set(IDENTITY, Some(5));
        backend.read(IDENTITY).unwrap();
        set(IDENTITY, there.filter(|version| *version != 5));
        assert_eq!(backend.write(IDENTITY, b"newer", true), conflict, "{case}");
    }
    let text = log.text();
    assert!(text.contains("the Credential Vault went back to an older state"));
    assert!(!text.contains(DEVICE_TOKEN));
}

/// The same after a write whose answer got lost.
#[test]
fn a_vault_that_went_back_after_a_lost_answer_takes_the_newer_value() {
    let fake = Arc::new(FakeVault::default());
    for _ in 0..3 {
        fake.insert(DEVICE_TOKEN, b"older".to_vec(), false);
    }
    let backend = vault::Backend::new(fake.clone());
    backend.read(DEVICE_TOKEN).unwrap();
    {
        let mut state = fake.state.lock().unwrap();
        state.lost_put_reply = true;
        state.crash_after_put = true;
    }
    assert!(backend.write(DEVICE_TOKEN, b"newer", false).is_err());
    let older = (b"older".to_vec(), 1, false);
    fake.state
        .lock()
        .unwrap()
        .items
        .insert(DEVICE_TOKEN.into(), older);
    backend.write(DEVICE_TOKEN, b"newest", false).unwrap();
    assert_eq!(fake.get(DEVICE_TOKEN).unwrap().bytes, b"newest");
}

/// The vault recorded these exchanges with its real handler.
#[test]
fn the_vaults_recorded_set_aside_exchanges_fit() {
    use super::vault::{read_set_aside_reply, set_aside_request, SetAsideError};
    let cases: Vec<Value> = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/claustrum-set-aside-v1/cases.json"
    ))
    .unwrap();
    let mut read = BTreeMap::new();
    for case in &cases {
        for step in case["steps"].as_array().unwrap() {
            let request = &step["request"];
            if request["method"] != "module_secret.set_aside" {
                continue;
            }
            let expected = request["params"]["expected_version"].as_u64();
            // Only the identity can be set aside, so we never send another name.
            if request["params"]["name"] == IDENTITY {
                assert_eq!(&set_aside_request(expected), request, "{}", case["name"]);
            }
            let reply = serde_json::to_vec(&step["reply"]).unwrap();
            read.insert(
                case["name"].as_str().unwrap(),
                read_set_aside_reply(&reply, expected),
            );
        }
    }
    assert_eq!(
        read,
        BTreeMap::from([
            ("absent", Ok(())),
            ("declined", Err(SetAsideError::ApprovalDeclined)),
            ("other_name", Err(SetAsideError::Protected)),
            ("present", Ok(())),
            ("quarantined_identity", Ok(())),
            ("second_archive", Ok(())),
            ("unavailable", Err(SetAsideError::ApprovalUnavailable)),
            ("version_conflict", Err(SetAsideError::Conflict)),
        ])
    );
}
