use super::*;
use cortexkit_claustrum_client::{ModuleSecretState, ModuleSecretSummary};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::identity::DeviceKeypair;
use fed_module::{
    roster::{LocalTrust, RosterEntry},
    secret_source::{
        vault::{Item, IDENTITY},
        SecretSource, StartupError,
    },
    store::FedStore,
};
use std::collections::BTreeMap;
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{BindIdentity, Frame, FrameType, Principal, RouteTarget};
use tokio::time::timeout;

const HANG_GUARD: Duration = Duration::from_secs(30);

#[derive(Default)]
struct FakeVault(Mutex<VaultState>);

#[derive(Default)]
struct VaultState {
    items: BTreeMap<String, (Vec<u8>, u64, bool)>,
    version: u64,
    questions: Vec<Option<u64>>,
    capability_checks: usize,
    old: bool,
    inaccessible: bool,
    list_unavailable: bool,
    corrupt: bool,
    confirms_corruption: bool,
    refusal: Option<SetAsideError>,
    restore_on_question: Option<Vec<u8>>,
}

impl Vault for FakeVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        let state = self.0.lock().unwrap();
        if state.list_unavailable {
            return Err(VaultError::Unavailable);
        }
        Ok(state.items.keys().cloned().collect())
    }

    fn get(&self, name: &str) -> Result<Item, VaultError> {
        let state = self.0.lock().unwrap();
        if state.inaccessible {
            return Err(VaultError::Unavailable);
        }
        let (bytes, version, protected) = state.items.get(name).ok_or(VaultError::Absent)?;
        if name == IDENTITY && state.corrupt {
            return Err(VaultError::Corrupt);
        }
        Ok(Item {
            bytes: bytes.clone(),
            version: *version,
            protected: *protected,
        })
    }

    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        expected: Option<u64>,
        protected: bool,
    ) -> Result<u64, VaultError> {
        let mut state = self.0.lock().unwrap();
        if state.items.get(name).map(|row| row.1) != expected {
            return Err(VaultError::Conflict);
        }
        state.version += 1;
        let version = state.version;
        state
            .items
            .insert(name.into(), (bytes.to_vec(), version, protected));
        Ok(version)
    }

    fn delete(&self, name: &str, expected: u64) -> Result<(), VaultError> {
        let mut state = self.0.lock().unwrap();
        if state.items.get(name).ok_or(VaultError::Absent)?.1 != expected {
            return Err(VaultError::Conflict);
        }
        state.items.remove(name);
        Ok(())
    }

    fn item_summary(&self, name: &str) -> Result<Option<ModuleSecretSummary>, VaultError> {
        let state = self.0.lock().unwrap();
        if state.inaccessible {
            return Err(VaultError::Unavailable);
        }
        Ok(state
            .items
            .get(name)
            .map(|(_, version, protected)| ModuleSecretSummary {
                name: name.into(),
                version: *version,
                protected: *protected,
                state: if name == IDENTITY && state.confirms_corruption {
                    ModuleSecretState::Corrupt
                } else {
                    ModuleSecretState::Active
                },
                updated_at_ms: 0,
            }))
    }

    fn supports_set_aside(&self) -> Result<bool, VaultError> {
        let mut state = self.0.lock().unwrap();
        state.capability_checks += 1;
        Ok(!state.old)
    }

    fn set_aside_identity(&self, expected: Option<u64>) -> Result<(), SetAsideError> {
        let mut state = self.0.lock().unwrap();
        state.questions.push(expected);
        if state.items.get(IDENTITY).map(|row| row.1) != expected {
            return Err(SetAsideError::Conflict);
        }
        if let Some(refusal) = state.refusal {
            return Err(refusal);
        }
        if let Some(bytes) = state.restore_on_question.take() {
            state.version += 1;
            let version = state.version;
            state.items.insert(IDENTITY.into(), (bytes, version, true));
            return Err(SetAsideError::Conflict);
        }
        if let Some(item) = state.items.remove(IDENTITY) {
            let name = format!("identity.before-{}", state.questions.len());
            state.items.insert(name, item);
        }
        Ok(())
    }
}

struct Fixture {
    dir: PathBuf,
    old_key: DeviceKeypair,
    peer: DeviceKeypair,
    vault: Arc<FakeVault>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: crate::tests::temp_dir("start-anew"),
            old_key: DeviceKeypair::generate().unwrap(),
            peer: DeviceKeypair::generate().unwrap(),
            vault: Arc::default(),
        }
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db().to_string_lossy().into_owned(),
            },
        }
    }

    fn db(&self) -> PathBuf {
        self.dir.join("store.db")
    }

    fn plant_old_store(&self) -> Arc<FedStore> {
        let store = Arc::new(FedStore::open_for_serving(&self.descriptor()).unwrap());
        store
            .record_public_key(
                self.old_key.public(),
                self.old_key.cloud_signing_public_hex(),
            )
            .unwrap();
        store
            .roster_commit(
                self.peer.public(),
                RosterEntry::local(LocalTrust::Verified, 0),
            )
            .unwrap();
        for name in [DEVICE_TOKEN, PENDING, TRANSITION, "unrelated"] {
            self.vault.put(name, name.as_bytes(), None, false).unwrap();
        }
        fs::create_dir(self.dir.join("profile-backups")).unwrap();
        fs::write(self.dir.join("profile-backups/old.json"), "old").unwrap();
        fs::write(self.dir.join("fed-profile.imported-1"), "old").unwrap();
        fs::create_dir(self.dir.join("backups")).unwrap();
        fs::create_dir(self.dir.join("deploy-backup")).unwrap();
        fs::write(self.dir.join("engram-catalog.json"), "catalog").unwrap();
        fs::write(self.dir.join("callosum.log"), "logs").unwrap();
        store
    }

    fn target(&self, store: Arc<FedStore>) -> Target {
        Target::from_store(self.db(), store, self.vault.clone())
    }

    fn prepare_marker(&self) -> PathBuf {
        approve(&self.target(self.plant_old_store())).unwrap()
    }

    fn restart(&self, after_step: impl FnMut() -> io::Result<()>) -> io::Result<Resume> {
        let _lease = cortexkit_store::acquire_store_lease(&self.descriptor()).unwrap();
        resume(
            &self.db(),
            Marker::read(&self.dir)?.unwrap(),
            self.vault.as_ref(),
            after_step,
        )
    }

    fn restore_old_key(&self) {
        let version = self.vault.get(IDENTITY).ok().map(|item| item.version);
        self.vault
            .put(
                IDENTITY,
                &self.old_key.secret_bytes().unwrap(),
                version,
                true,
            )
            .unwrap();
    }

    fn put_foreign_identity(&self) -> u64 {
        let key = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
        self.vault.put(IDENTITY, &key, None, true).unwrap()
    }

    fn assert_not_started(&self) {
        assert!(Marker::read(&self.dir).unwrap().is_none());
        assert!(self.db().exists());
        assert!(self.dir.join("profile-backups/old.json").exists());
        assert!(self.vault.get(DEVICE_TOKEN).is_ok());
    }

    fn start(&self) -> Arc<FedStore> {
        assert!(Marker::read(&self.dir).unwrap().is_none());
        Arc::new(FedStore::open_for_serving(&self.descriptor()).unwrap())
    }
}

// For tests of what happens after an already approved question, including resume.
fn approve(target: &Target) -> Result<PathBuf, Failure> {
    target.approve(target.prepare()?)
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn schema(db: &Path) -> (i64, Vec<(String, String)>) {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let version = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    let mut schema = conn
        .prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap();
    let rows = schema
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (version, rows)
}

#[test]
fn start_anew_saves_both_waiting_states_and_boots_an_ordinary_empty_store() {
    let ordinary = Fixture::new();
    drop(ordinary.start());
    let ordinary_schema = schema(&ordinary.db());
    for (with_other, companion_only, with_put_aside) in [
        (false, false, false),
        (true, false, false),
        (true, false, true),
        (false, true, false),
    ] {
        let f = Fixture::new();
        let store = f.plant_old_store();
        if companion_only {
            let db = rusqlite::Connection::open(f.db()).unwrap();
            db.execute("UPDATE fed_identity SET public_key_hex = NULL", [])
                .unwrap();
        }
        let other_version = with_other.then(|| {
            let other = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
            f.vault.put(IDENTITY, &other, None, true).unwrap()
        });
        if with_put_aside {
            let old = f.old_key.secret_bytes().unwrap();
            f.vault.put("identity.before-3", &old, None, true).unwrap();
        }
        let result = SecretSource::load_vault(store.clone(), f.vault.clone());
        match (with_other, result) {
            (false, Err(StartupError::IdentityMissing)) => {}
            (true, Err(StartupError::OtherIdentity { put_aside })) => {
                assert_eq!(
                    put_aside.as_deref(),
                    with_put_aside.then_some("identity.before-3")
                );
            }
            _ => panic!("unexpected startup outcome"),
        }
        // Even a matching marker is not a permit to move files under an open store.
        assert!(matches!(
            cortexkit_store::acquire_store_lease(&f.descriptor()),
            Err(cortexkit_store::StoreError::Lease(_))
        ));
        let taken = approve(&f.target(store)).unwrap();
        let questions = other_version.map(Some).into_iter().collect::<Vec<_>>();
        assert_eq!(f.vault.0.lock().unwrap().questions, questions);
        assert!(!taken.exists());
        assert!(f.db().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(f.dir.join(MARKER))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::write(f.dir.join("store.db-wal"), "last WAL").unwrap();
        fs::write(f.dir.join("store.db-shm"), "last SHM").unwrap();
        assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
        for name in [
            "store.db",
            "store.db-wal",
            "store.db-shm",
            "store-instance.json",
            "roster-retirements.jsonl",
            "audit-breaks",
            "profile-backups/old.json",
            "fed-profile.imported-1",
        ] {
            assert!(taken.join(name).exists(), "missing saved file {name}");
            assert!(!f.dir.join(name).exists(), "saved file {name} still in use");
        }
        for name in [
            "callosum.log",
            "engram-catalog.json",
            "backups",
            "deploy-backup",
        ] {
            assert!(f.dir.join(name).exists(), "moved {name}");
            assert!(!taken.join(name).exists());
        }
        for name in [DEVICE_TOKEN, PENDING, TRANSITION] {
            assert!(
                matches!(f.vault.get(name), Err(VaultError::Absent)),
                "kept old sign-in item {name}"
            );
        }
        assert!(f.vault.get("unrelated").is_ok());
        assert_eq!(f.vault.get("identity.before-1").is_ok(), with_other);
        let store = f.start();
        let source = SecretSource::load_vault(store.clone(), f.vault.clone()).unwrap();
        let fresh = source.keypair().public();
        assert_ne!(fresh, f.old_key.public());
        assert!(f.vault.get(IDENTITY).unwrap().protected);
        assert!(store.roster_entries().unwrap().is_empty());
        drop(source);
        drop(store);
        assert_eq!(schema(&f.db()), ordinary_schema);
    }
}

/// Start anew from a store in which `prepare` chose a hub, and return the choice that the
/// new store has after its first start.
fn hub_after_starting_anew(prepare: impl FnOnce(&Fixture, &FedStore)) -> Option<bool> {
    let f = Fixture::new();
    let old = f.plant_old_store();
    prepare(&f, &old);
    approve(&f.target(old)).unwrap();
    assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
    let store = f.start();
    let own = SecretSource::load_vault(store.clone(), f.vault.clone())
        .unwrap()
        .keypair()
        .public();
    let kept = keep_own_hub(&f.db(), &store, own).unwrap();
    assert!(!keep_own_hub(&f.db(), &store, own).unwrap());
    let hub = store.hub_read().unwrap();
    assert_eq!(kept, hub.is_some());
    hub.map(|hub| hub.choice.fingerprint == Some(own.fingerprint()))
}

#[test]
fn a_computer_that_was_its_own_hub_is_it_again_after_starting_anew() {
    assert_eq!(
        hub_after_starting_anew(|f, old| {
            {
                let own = f.old_key.public().fingerprint();
                old.hub_set(Some(&own), &own, None)
            }
            .unwrap();
        }),
        Some(true)
    );
    // Another computer's hub, or none: only a pairing or a person can choose.
    assert_eq!(
        hub_after_starting_anew(|f, old| {
            let hex = f.peer.public().to_hex();
            let db = rusqlite::Connection::open(f.db()).unwrap();
            db.execute(
                "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
                [&hex],
            )
            .unwrap();
            old.hub_set(
                Some(&f.peer.public().fingerprint()),
                &f.old_key.public().fingerprint(),
                Some(f.peer.public()),
            )
            .unwrap();
        }),
        None
    );
    assert_eq!(hub_after_starting_anew(|_, _| {}), None);
}

#[test]
fn a_computer_that_relearned_its_old_identity_restores_its_own_hub() {
    for (old_was_self, chosen_old, old_is_paired) in [
        (true, true, false),
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let f = Fixture::new();
        let old = f.plant_old_store();
        let previous = f.old_key.public();
        let previous_fp = previous.fingerprint();
        let other_fp = f.peer.public().fingerprint();
        old.hub_set(
            Some(if old_was_self {
                &previous_fp
            } else {
                &other_fp
            }),
            &previous_fp,
            None,
        )
        .unwrap();
        approve(&f.target(old)).unwrap();
        assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
        let store = f.start();
        let own = SecretSource::load_vault(store.clone(), f.vault.clone())
            .unwrap()
            .keypair()
            .public();
        let inherited = if chosen_old { &previous_fp } else { &other_fp };
        store.hub_set(Some(inherited), &other_fp, None).unwrap();
        if old_is_paired {
            let db = rusqlite::Connection::open(f.db()).unwrap();
            db.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                 VALUES (?1, 'local_verified', 1, 0, 'computer')", [previous.to_hex()],
            ).unwrap();
        }
        let before = store.hub_read().unwrap().unwrap().choice;
        let restore = old_was_self && chosen_old && !old_is_paired;
        assert_eq!(keep_own_hub(&f.db(), &store, own).unwrap(), restore);
        let after = store.hub_read().unwrap().unwrap().choice;
        if restore {
            assert_eq!(after.fingerprint, Some(own.fingerprint()));
            assert_eq!(after.set_by, own.fingerprint());
            assert_eq!(after.generation, before.generation + 1);
        } else {
            assert_eq!(after, before);
        }
    }
}

#[test]
fn the_latest_kept_folder_is_found_by_day_and_number() {
    let f = Fixture::new();
    assert_eq!(latest_kept_folder(&f.dir).unwrap(), None);
    for name in [
        "before-2026-12-31-9",
        "before-2026-12-31-10",
        "before-2026-12-31",
        "before-2026-12-30-11",
        "before-something",
    ] {
        fs::create_dir(f.dir.join(name)).unwrap();
    }
    assert_eq!(
        latest_kept_folder(&f.dir).unwrap(),
        Some(f.dir.join("before-2026-12-31-10"))
    );
}

fn stop_at(step: usize) -> impl FnMut() -> io::Result<()> {
    let mut seen = 0;
    move || {
        seen += 1;
        if seen == step {
            Err(io::Error::other("interrupted"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn start_anew_retries_each_move_and_each_sign_in_cleanup_under_the_same_marker() {
    // Six file moves and the three sign-in deletions, using the exact same boot a second time.
    for step in 1..=9 {
        let f = Fixture::new();
        let dest = f.prepare_marker();
        fs::write(f.dir.join("callosum.log"), "untouched").unwrap();
        assert_eq!(
            f.restart(stop_at(step)).unwrap_err().to_string(),
            "interrupted",
            "step {step}"
        );
        assert_eq!(
            Marker::read(&f.dir).unwrap().unwrap().kept_in,
            dest.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
        assert!(dest.join("store.db").exists());
        assert!(!f.db().exists());
        assert!(f.dir.join("callosum.log").exists());
    }
}

#[test]
fn start_anew_restores_files_if_the_right_key_returns_and_repeats_reversal() {
    for returned_after in [0, 1, 3, 6, 9] {
        let f = Fixture::new();
        let dest = f.prepare_marker();
        if returned_after != 0 {
            assert_eq!(
                f.restart(stop_at(returned_after)).unwrap_err().to_string(),
                "interrupted"
            );
        }
        f.restore_old_key();
        if returned_after >= 3 {
            // First step saves the reversal marker. The second moves a file back.
            assert_eq!(
                f.restart(stop_at(2)).unwrap_err().to_string(),
                "interrupted"
            );
            assert!(Marker::read(&f.dir).unwrap().unwrap().direction.is_some());
            let version = f.vault.get(IDENTITY).unwrap().version;
            f.vault.delete(IDENTITY, version).unwrap();
            assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::WentBack);
            f.restore_old_key();
        } else {
            assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::WentBack);
        }
        assert!(!dest.exists());
        let store = f.start();
        assert!(store.roster_entry(f.peer.public()).unwrap().is_some());
        assert_eq!(
            store.recorded_public_identity().unwrap(),
            Some(f.old_key.public().to_hex())
        );
        assert!(f.dir.join("fed-profile.imported-1").exists());
    }
}

#[test]
fn start_anew_leaves_a_bad_marker_or_duplicate_files_untouched() {
    let f = Fixture::new();
    let dest = f.prepare_marker();
    let marker_path = f.dir.join(MARKER);
    let marker = fs::read(&marker_path).unwrap();
    fs::write(&marker_path, "{broken").unwrap();
    assert!(f.restart(|| Ok(())).is_err());
    assert_eq!(fs::read_to_string(&marker_path).unwrap(), "{broken");
    assert!(!dest.exists());
    assert!(f.db().exists());
    fs::write(&marker_path, marker).unwrap();
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("fed-profile.imported-1"), "conflict").unwrap();
    for back in [false, true] {
        if back {
            f.restore_old_key()
        }
        let error = f.restart(|| Ok(())).unwrap_err();
        assert!(error.to_string().contains("exists in both folders"));
        assert!(f.db().exists());
        assert!(!dest.join("store.db").exists());
        assert_eq!(
            fs::read_to_string(dest.join("fed-profile.imported-1")).unwrap(),
            "conflict"
        );
        assert_eq!(
            fs::read_to_string(f.dir.join("fed-profile.imported-1")).unwrap(),
            "old"
        );
        assert!(Marker::read(&f.dir).unwrap().unwrap().direction.is_none());
        assert!(f.vault.get(DEVICE_TOKEN).is_ok());
    }
    fs::remove_file(dest.join("fed-profile.imported-1")).unwrap();
    assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::WentBack);
}

#[test]
fn start_anew_health_hides_the_absolute_recovery_path() {
    let f = Fixture::new();
    let kept = f.prepare_marker();
    let marker = Marker::read(&f.dir).unwrap().unwrap();
    let gate = Gate::default();
    gate.stop(&f.dir, Some(&marker), &io::Error::other("can't save"));
    let health = gate.blocked().unwrap();
    assert!(!health.contains(&*f.dir.to_string_lossy()), "{health}");
    assert!(health.contains(MARKER));
    assert!(health.contains(kept.file_name().unwrap().to_str().unwrap()));
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        let dir = home.join(".local/share/cortexkit/callosum");
        let health = recovery_health(&dir, Some(&marker));
        assert!(health.contains("~/.local/share/cortexkit/callosum/start-anew.json"));
    }
}

#[test]
fn start_anew_checks_capability_approval_and_version_before_writing_a_marker() {
    let f = Fixture::new();
    let store = f.plant_old_store();
    let target = f.target(store);
    let version = f.put_foreign_identity();
    f.vault.0.lock().unwrap().old = true;
    assert!(matches!(
        approve(&target),
        Err(Failure::Vault(SetAsideError::TooOld))
    ));
    assert!(f.vault.0.lock().unwrap().questions.is_empty());
    assert!(!f.dir.join(MARKER).exists());
    {
        let mut state = f.vault.0.lock().unwrap();
        state.old = false;
        state.refusal = Some(SetAsideError::ApprovalDeclined);
    }
    assert!(matches!(
        approve(&target),
        Err(Failure::Vault(SetAsideError::ApprovalDeclined))
    ));
    assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version)]);
    assert!(!f.dir.join(MARKER).exists());
    {
        let mut state = f.vault.0.lock().unwrap();
        state.refusal = None;
        state.restore_on_question = Some(f.old_key.secret_bytes().unwrap().to_vec());
    }
    assert!(matches!(
        approve(&target),
        Err(Failure::Vault(SetAsideError::Conflict))
    ));
    assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version); 2]);
    assert!(!f.dir.join(MARKER).exists());
    assert!(f.db().exists());
    assert_eq!(
        f.vault.get(IDENTITY).unwrap().bytes,
        f.old_key.secret_bytes().unwrap().to_vec()
    );
    assert!(matches!(approve(&target), Err(Failure::NotNeeded)));
    assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version); 2]);
    let version = f.vault.get(IDENTITY).unwrap().version;
    f.vault.delete(IDENTITY, version).unwrap();
    assert!(approve(&target).is_ok());
    assert!(f.dir.join(MARKER).exists());
}

#[test]
fn start_anew_requires_listing_evidence_for_a_corrupt_item() {
    for vault_corrupt in [false, true] {
        let f = Fixture::new();
        let store = f.plant_old_store();
        let version = f
            .vault
            .put(IDENTITY, b"not an identity", None, true)
            .unwrap();
        let target = f.target(store.clone());
        f.vault.0.lock().unwrap().inaccessible = true;
        assert!(matches!(
            approve(&target),
            Err(Failure::Vault(SetAsideError::Unavailable))
        ));
        f.vault.0.lock().unwrap().inaccessible = false;
        if vault_corrupt {
            f.vault.0.lock().unwrap().corrupt = true;
            assert!(matches!(
                SecretSource::load_vault(store.clone(), f.vault.clone()),
                Err(StartupError::Unavailable)
            ));
            assert!(matches!(
                approve(&target),
                Err(Failure::Vault(SetAsideError::Unavailable))
            ));
            f.vault.0.lock().unwrap().confirms_corruption = true;
        }
        assert!(f.vault.0.lock().unwrap().questions.is_empty());
        assert!(!f.dir.join(MARKER).exists());
        assert!(matches!(
            SecretSource::load_vault(store, f.vault.clone()),
            Err(StartupError::IdentityMissing)
        ));
        assert!(approve(&target).is_ok());
        assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version)]);
    }
}

#[test]
fn start_anew_reuses_the_marker_on_repeat_and_does_not_use_a_different_key() {
    let f = Fixture::new();
    let store = f.plant_old_store();
    let dest = approve(&f.target(store)).unwrap();
    let original_marker = fs::read(f.dir.join(MARKER)).unwrap();
    let other = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
    let version = f.vault.put(IDENTITY, &other, None, true).unwrap();
    assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Other);
    assert_eq!(fs::read(f.dir.join(MARKER)).unwrap(), original_marker);
    assert!(!dest.exists());
    let lease = Arc::new(cortexkit_store::acquire_store_lease(&f.descriptor()).unwrap());
    let target = Target {
        db: f.db(),
        vault: f.vault.clone(),
        previous: Previous::Marker(Marker::read(&f.dir).unwrap().unwrap(), lease),
    };
    assert_eq!(approve(&target).unwrap(), dest);
    assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version)]);
    drop(target);
    assert_eq!(fs::read(f.dir.join(MARKER)).unwrap(), original_marker);
    assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
    let store = f.start();
    let source = SecretSource::load_vault(store, f.vault.clone()).unwrap();
    assert_ne!(&*source.keypair().secret_bytes().unwrap(), &*other);
}

async fn start_harness(
    handler: crate::FedModuleHandler,
    answers: impl IntoIterator<Item = OperatorAnswer>,
) -> ModuleHarness {
    let state = handler.state.clone();
    ModuleHarness::start(
        |handle| {
            assert!(state.module_handle.set(handle).is_ok());
            handler
        },
        answers,
    )
    .await
}

fn bind(channel: u16, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, 3),
        RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        BindIdentity::new("test", "test"),
    )
    .with_principal(principal)
}

fn request_body(method: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"method":method,"params":{}})).unwrap()
}

async fn read_reply(module: &mut ModuleHarness, route: RouteHandle, corr: u64) -> Frame {
    timeout(HANG_GUARD, module.read_reply(route, corr))
        .await
        .expect("management reply within hang guard")
}

async fn call(
    module: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
) -> (FrameType, serde_json::Value) {
    let corr = module.send_request(route, request_body(method)).await;
    let reply = read_reply(module, route, corr).await;
    (
        reply.header.ty,
        serde_json::from_slice(&reply.body).unwrap(),
    )
}

#[tokio::test]
async fn start_anew_dispatch_checks_direct_and_blocks_all_other_operations() {
    let f = Fixture::new();
    let handler = crate::tests::test_handler();
    let state = handler.state.clone();
    let gate = handler.state.start_anew.clone();
    let mut module = start_harness(handler, [OperatorAnswer::Confirmed]).await;
    let direct = module.bind_route(bind(8, Principal::Direct)).await;
    let other = module
        .bind_route(bind(
            9,
            Principal::Reserved {
                module_id: "phone".into(),
            },
        ))
        .await;
    let op = fed_module::START_ANEW_OPERATION;
    assert_eq!(
        call(&mut module, direct, op).await.1["code"],
        "fed_start_anew_not_needed"
    );
    *gate.target.lock().unwrap() = Some(Arc::new(f.target(f.plant_old_store())));
    f.vault.0.lock().unwrap().old = true;
    let manifest = crate::local_manifest("callosum");
    assert!(manifest
        .confirm_operations
        .unwrap()
        .iter()
        .any(|name| name == op));
    assert!(manifest
        .routine_operations
        .is_none_or(|ops| ops.iter().all(|name| name != op)));
    for role in manifest.provides {
        if let subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } = role {
            for operation in operations {
                if operation.name != op {
                    assert_eq!(
                        call(&mut module, direct, &operation.name).await.1["code"],
                        "fed_not_ready",
                        "{}",
                        operation.name
                    );
                }
            }
        }
    }
    assert_eq!(
        call(&mut module, other, op).await.1["code"],
        "fed_not_authorized"
    );
    assert!(f.vault.0.lock().unwrap().questions.is_empty());
    let (kind, reply) = call(&mut module, direct, op).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(reply["state"], "starting_anew");
    assert_eq!(reply["restart_needed"], true);
    {
        let mut asked = module.confirm_requests();
        let (_, question) = asked.next().expect("ask the caller");
        assert_eq!(
            (question.route_channel, question.route_epoch),
            (direct.channel, direct.epoch)
        );
        assert_eq!(question.operation.as_deref(), Some(op));
        assert!(question.approver_list.is_none());
        assert_eq!(
            question.summary,
            "Give this computer a new identity in Connected Devices? Every pairing on it ends."
        );
        assert!(asked.next().is_none());
    }
    assert!(Marker::read(&f.dir).unwrap().is_some());
    {
        let vault = f.vault.0.lock().unwrap();
        assert!(vault.questions.is_empty());
        assert_eq!(vault.capability_checks, 0);
    }
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
}

#[tokio::test]
async fn start_anew_sends_the_approver_list_member_only_for_its_question_on_a_capable_service() {
    use fed_runtime::subc::scripted_daemon::{register_module, reply};
    use serde_json::json;
    use subc_protocol::approver::LIST_START_ANEW_V1;
    use subc_transport::{read_frame, write_frame};
    use tokio::net::TcpStream;

    async fn read(stream: &mut TcpStream) -> Frame {
        timeout(HANG_GUARD, read_frame(stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }

    const CHANNEL: u16 = 8;
    const EPOCH: u32 = 3;
    async fn request(stream: &mut TcpStream, corr: u64, body: Vec<u8>) -> Frame {
        write_frame(
            stream,
            &reply(FrameType::Request, CHANNEL, EPOCH, corr, body),
        )
        .await
        .unwrap();
        let ask = read(stream).await;
        assert_eq!((ask.header.ty, ask.header.channel), (FrameType::Request, 0));
        ask
    }
    async fn answer(stream: &mut TcpStream, ask: Frame) -> Frame {
        let yes = serde_json::to_vec(&json!({"op":"operator.confirm", "outcome":"confirmed",
            "answered_at":"this_computer", "interactive":true}))
        .unwrap();
        write_frame(
            stream,
            &reply(FrameType::Response, 0, 0, ask.header.corr, yes),
        )
        .await
        .unwrap();
        let result = read(stream).await;
        assert_eq!(result.header.ty, FrameType::Response);
        result
    }

    let f = Fixture::new();
    let handler = crate::tests::test_handler();
    let state = handler.state.clone();
    let (handle, serve, mut stream) = register_module(
        &f.dir,
        handler,
        &["operator.confirm"],
        &[LIST_START_ANEW_V1],
    )
    .await;
    assert!(handle.supports_approver_list_start_anew());
    assert!(state.module_handle.set(handle).is_ok());
    let task = tokio::spawn(serve);
    let bind = json!({
        "op": "route.bind", "route_channel": CHANNEL, "epoch": EPOCH,
        "target": {"kind": "management_surface", "module_id": "callosum"},
        "identity": BindIdentity::new("test", "test"), "principal": Principal::Direct,
    });
    write_frame(
        &mut stream,
        &reply(
            FrameType::Request,
            0,
            0,
            1,
            serde_json::to_vec(&bind).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(read(&mut stream).await.header.ty, FrameType::Response);

    let store = f.plant_old_store();
    crate::replacement_vectors_tests::seed_row(&store, Some("Studio"), 1_798_286_400_000);
    let id = store.replacement().unwrap().unwrap().id;
    *state.store.lock().unwrap() = Some(store.clone());
    let other_operation = fed_module::REPLACEMENT_KEEP_OPERATION;
    let keep = json!({"method": other_operation, "params": {"id": id}});
    let ask = request(&mut stream, 2, serde_json::to_vec(&keep).unwrap()).await;
    let body: serde_json::Value = serde_json::from_slice(&ask.body).unwrap();
    assert_eq!(body["op"], "operator.confirm");
    assert_eq!(body["operation"], other_operation);
    assert!(body.get("approver_list").is_none());
    answer(&mut stream, ask).await;

    *state.store.lock().unwrap() = None;
    *state.start_anew.target.lock().unwrap() = Some(Arc::new(f.target(store)));
    let op = fed_module::START_ANEW_OPERATION;
    let ask = request(&mut stream, 3, request_body(op)).await;
    let body: serde_json::Value = serde_json::from_slice(&ask.body).unwrap();
    assert_eq!(body["op"], "operator.confirm");
    assert_eq!(body["operation"], op);
    assert_eq!(body["approver_list"], "start_anew");
    let summary = body["summary"].as_str().unwrap();
    let note = "Your devices can't approve here until you allow them again.";
    let punctuation = usize::from(!summary.ends_with('.'));
    assert!(summary.chars().count() + punctuation + 1 + note.chars().count() <= 200);
    let result = answer(&mut stream, ask).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result.body).unwrap()["state"],
        "starting_anew"
    );
    state.registration_teardown.finished.cancel();
    write_frame(&mut stream, &reply(FrameType::Goodbye, 0, 0, 0, Vec::new()))
        .await
        .unwrap();
    timeout(HANG_GUARD, task).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn start_anew_rechecks_absence_and_listing_before_writing_a_marker() {
    let f = Fixture::new();
    let gate = Arc::new(Gate::default());
    *gate.target.lock().unwrap() = Some(Arc::new(f.target(f.plant_old_store())));
    let params = serde_json::json!({"params": {}});
    f.vault.0.lock().unwrap().list_unavailable = true;
    let refused = gate
        .serve_request(
            Some(&Principal::Direct),
            &params,
            None,
            std::future::pending(),
            || async { panic!("a vault that won't list its items must not lead to a question") },
        )
        .await;
    assert!(
        matches!(refused, HandlerOutcome::Error { code, .. } if code == "fed_start_anew_vault_unavailable")
    );
    f.assert_not_started();
    f.vault.0.lock().unwrap().list_unavailable = false;

    let put_foreign: fn(&Fixture) = |f| {
        f.put_foreign_identity();
    };
    for (while_asked, code) in [
        (put_foreign, "module_secret_version_conflict"),
        (Fixture::restore_old_key, "fed_start_anew_not_needed"),
        (
            |f: &Fixture| f.vault.0.lock().unwrap().list_unavailable = true,
            "fed_start_anew_vault_unavailable",
        ),
    ] {
        let refused = gate
            .serve_request(
                Some(&Principal::Direct),
                &params,
                None,
                std::future::pending(),
                || async {
                    while_asked(&f);
                    Ok(())
                },
            )
            .await;
        assert!(
            matches!(refused, HandlerOutcome::Error { code: actual, .. } if actual == code),
            "expected {code}"
        );
        f.assert_not_started();
        f.vault.0.lock().unwrap().list_unavailable = false;
        if let Ok(item) = f.vault.get(IDENTITY) {
            f.vault.delete(IDENTITY, item.version).unwrap();
        }
    }
    let approved = gate
        .serve_request(
            Some(&Principal::Direct),
            &params,
            None,
            std::future::pending(),
            || std::future::ready(Ok(())),
        )
        .await;
    assert!(matches!(approved, HandlerOutcome::Response(_)));
    assert!(Marker::read(&f.dir).unwrap().is_some());
    assert!(f.vault.0.lock().unwrap().questions.is_empty());
}

#[tokio::test]
async fn start_anew_cancel_during_question_withdraws_it_and_allows_a_retry() {
    let f = Fixture::new();
    let handler = crate::tests::test_handler();
    let state = handler.state.clone();
    let gate = handler.state.start_anew.clone();
    *gate.target.lock().unwrap() = Some(Arc::new(f.target(f.plant_old_store())));
    let mut module = start_harness(
        handler,
        [OperatorAnswer::NoAnswer, OperatorAnswer::Confirmed],
    )
    .await;
    let first = module.bind_route(bind(8, Principal::Direct)).await;
    let second = module.bind_route(bind(9, Principal::Direct)).await;
    let op = fed_module::START_ANEW_OPERATION;
    let corr = module.send_request(first, request_body(op)).await;
    let question_corr = timeout(HANG_GUARD, async {
        loop {
            module.next_frame().await.expect("module still serving");
            if let Some((corr, _)) = module.confirm_requests().next() {
                break corr;
            }
        }
    })
    .await
    .expect("question reached the caller");
    assert_eq!(
        call(&mut module, second, op).await.1["code"],
        "fed_start_anew_busy"
    );
    f.assert_not_started();
    module.cancel_request(first, corr).await;
    timeout(HANG_GUARD, async {
        loop {
            let frame = module.next_frame().await.expect("module still serving");
            if frame.header.ty == FrameType::Cancel
                && frame.header.channel == 0
                && frame.header.corr == question_corr
            {
                break;
            }
        }
    })
    .await
    .expect("question was withdrawn");
    drop(
        timeout(HANG_GUARD, gate.command.lock())
            .await
            .expect("the gate reopened"),
    );
    f.assert_not_started();
    let (kind, reply) = call(&mut module, second, op).await;
    assert_eq!(kind, FrameType::Response);
    assert_eq!(reply["state"], "starting_anew");
    let channels: Vec<_> = module
        .confirm_requests()
        .map(|(_, question)| question.route_channel)
        .collect();
    assert_eq!(channels, [first.channel, second.channel]);
    assert!(Marker::read(&f.dir).unwrap().is_some());
    assert!(f.vault.0.lock().unwrap().questions.is_empty());
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
}

/// Every answer as another program reads it from the wire, each with the health
/// of that moment, because a reader offers the step only in two health states.
#[tokio::test]
async fn start_anew_samples_match_production() {
    type Prepare = fn(&Fixture);
    let nothing: Prepare = |_| {};
    let mut cases = Vec::new();
    let mut record = async |id: &str,
                            waiting: bool,
                            principal: Principal,
                            params: serde_json::Value,
                            prepare: &dyn Fn(&Fixture),
                            busy: bool,
                            answer: Option<OperatorAnswer>| {
        let f = Fixture::new();
        let store = f.plant_old_store();
        prepare(&f);
        let handler = crate::tests::test_handler();
        let state = handler.state.clone();
        if waiting {
            let other = f.vault.get(IDENTITY).is_ok();
            if other {
                state.health.set_identity_of_another_computer();
            } else {
                state.health.set_identity_missing();
            }
            *state.start_anew.target.lock().unwrap() = Some(Arc::new(f.target(store)));
        }
        let health = subc_client_rs::ModuleHandler::health_answer(&handler).await;
        let health = serde_json::to_value(&health).unwrap();
        let _busy = busy.then(|| state.start_anew.command.clone().try_lock_owned().unwrap());
        let expected_questions = usize::from(answer.is_some());
        let mut module = start_harness(handler, answer).await;
        let caller = serde_json::to_value(&principal).unwrap();
        let route = module.bind_route(bind(8, principal)).await;
        let request =
            serde_json::json!({"method": fed_module::START_ANEW_OPERATION, "params": params});
        let corr = module
            .send_request(route, serde_json::to_vec(&request).unwrap())
            .await;
        let answer = read_reply(&mut module, route, corr).await;
        assert_eq!(
            module.confirm_requests().count(),
            expected_questions,
            "{id}"
        );
        if expected_questions > 0 {
            let vault = f.vault.0.lock().unwrap();
            assert!(vault.questions.is_empty(), "{id}");
            assert_eq!(vault.capability_checks, 0, "{id}");
        }
        let mut body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        if id == "could_not_ask" {
            let version = f.vault.get(IDENTITY).unwrap().version;
            assert_eq!(
                body["detail"],
                serde_json::json!({"expected_version": version})
            );
            f.assert_not_started();
        }
        if let Some((code, message)) = match id {
            "operator_declined" => Some(("approval_declined", "You declined. No change was made.")),
            "operator_could_not_ask" => Some(("approval_unavailable", "This computer can't ask whether it's you yet. Run ck setup operator-prompt, then try again. No change was made.")),
            _ => None,
        } {
            assert_eq!(answer.header.ty, FrameType::Error, "{id}");
            assert_eq!(body["code"], code, "{id}");
            assert_eq!(body["message"], message, "{id}");
            assert!(body.get("detail").is_none(), "{id}");
            f.assert_not_started();
        }
        // The real folder is a temporary one of this test, and its name holds the date.
        if let Some(kept_in) = body.get_mut("kept_in") {
            let folder = PathBuf::from(kept_in.as_str().unwrap());
            assert_eq!(folder.parent(), Some(f.dir.as_path()));
            assert!(valid_kept_folder_name(
                folder.file_name().unwrap().to_str().unwrap()
            ));
            *kept_in = "/home/ada/.local/share/cortexkit/callosum/before-2027-01-04".into();
        }
        let kind = if answer.header.ty == FrameType::Response {
            "reply"
        } else {
            "error"
        };
        let mut case = serde_json::json!({
            "id": id,
            "caller": caller,
            "health": {
                "status": health["status"],
                "summary": health["summary"],
                "identity_error": health["metrics"]["identity_error"],
                "causes": health["causes"],
            },
            "request": request,
        });
        case[kind] = body;
        cases.push(case);
        state.registration_teardown.finished.cancel();
        module.shutdown().await;
    };
    let direct = || Principal::Direct;
    let none = || serde_json::json!({});
    let foreign = |f: &Fixture| {
        f.put_foreign_identity();
    };
    record(
        "starting_anew_restart_by_hand",
        true,
        direct(),
        none(),
        &nothing,
        false,
        Some(OperatorAnswer::Confirmed),
    )
    .await;
    record(
        "starting_anew_other_identity",
        true,
        direct(),
        none(),
        &foreign,
        false,
        None,
    )
    .await;
    record("not_needed", false, direct(), none(), &nothing, false, None).await;
    record(
        "identity_came_back",
        true,
        direct(),
        none(),
        &Fixture::restore_old_key,
        false,
        None,
    )
    .await;
    record("busy", true, direct(), none(), &nothing, true, None).await;
    for (id, refusal) in [
        ("declined", SetAsideError::ApprovalDeclined),
        ("could_not_ask", SetAsideError::ApprovalUnavailable),
        ("identity_changed", SetAsideError::Conflict),
        ("vault_full", SetAsideError::Limit),
        ("vault_protected", SetAsideError::Protected),
        ("vault_unavailable", SetAsideError::Unavailable),
    ] {
        let refuse = |f: &Fixture| {
            foreign(f);
            f.vault.0.lock().unwrap().refusal = Some(refusal);
        };
        record(id, true, direct(), none(), &refuse, false, None).await;
    }
    let old = |f: &Fixture| f.vault.0.lock().unwrap().old = true;
    let old_with_item = |f: &Fixture| {
        foreign(f);
        old(f);
    };
    record(
        "vault_too_old",
        true,
        direct(),
        none(),
        &old_with_item,
        false,
        None,
    )
    .await;
    let blocked = |f: &Fixture| fs::write(f.dir.join(MARKER), "left over").unwrap();
    record(
        "save_failed",
        true,
        direct(),
        none(),
        &blocked,
        false,
        Some(OperatorAnswer::Confirmed),
    )
    .await;
    let params = serde_json::json!({"force": true});
    record("bad_request", true, direct(), params, &nothing, false, None).await;
    let module = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    record(
        "not_authorized",
        true,
        module,
        none(),
        &nothing,
        false,
        None,
    )
    .await;
    for (id, refusal, reason) in [
        ("operator_declined", OperatorRefusal::Declined, "declined"),
        (
            "operator_could_not_ask",
            OperatorRefusal::PresenceUnavailable,
            "operator_prompt_setup_required",
        ),
    ] {
        let answer = OperatorAnswer::Refused {
            refusal,
            reason: reason.into(),
        };
        record(id, true, direct(), none(), &nothing, false, Some(answer)).await;
    }
    record(
        "starting_anew_absent_with_old_vault",
        true,
        direct(),
        none(),
        &old,
        false,
        Some(OperatorAnswer::Confirmed),
    )
    .await;
    drop(record);
    // No service runs in this test that could restart the module. With one, the
    // reply is the same without the request to restart it by hand.
    let mut restarted = cases[0].clone();
    let kept_in = PathBuf::from(restarted["reply"]["kept_in"].as_str().unwrap());
    restarted["id"] = "starting_anew".into();
    restarted["reply"] = reply(&kept_in, true);
    cases.insert(0, restarted);

    let samples = serde_json::json!({"version": "start-anew-v2", "cases": cases});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let sums = format!(
        "{:x}  cases.json\n",
        <sha2::Sha256 as sha2::Digest>::digest(bytes.as_bytes())
    );
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(output) = std::env::var_os("START_ANEW_V2_VECTOR_OUTPUT") {
        let directory = repository.join(output);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("cases.json"), &bytes).unwrap();
        fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
        return;
    }
    let published = repository.join("test-vectors/start-anew-v2");
    let read = |name: &str| fs::read_to_string(published.join(name)).unwrap();
    assert_eq!(read("cases.json"), bytes);
    assert_eq!(read("SHA256SUMS"), sums);
}
