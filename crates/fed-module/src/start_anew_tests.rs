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

#[derive(Default)]
struct FakeVault(Mutex<VaultState>);

#[derive(Default)]
struct VaultState {
    items: BTreeMap<String, (Vec<u8>, u64, bool)>,
    version: u64,
    questions: Vec<Option<u64>>,
    old: bool,
    inaccessible: bool,
    corrupt: bool,
    confirms_corruption: bool,
    refusal: Option<SetAsideError>,
    restore_on_question: Option<Vec<u8>>,
}

impl Vault for FakeVault {
    fn list(&self) -> Result<Vec<String>, VaultError> {
        Ok(self.0.lock().unwrap().items.keys().cloned().collect())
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
        Ok(!self.0.lock().unwrap().old)
    }

    fn set_aside_identity(&self, expected: Option<u64>) -> Result<(), SetAsideError> {
        let mut state = self.0.lock().unwrap();
        if state.items.get(IDENTITY).map(|row| row.1) != expected {
            return Err(SetAsideError::Conflict);
        }
        state.questions.push(expected);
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
        self.target(self.plant_old_store()).approve().unwrap()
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

    fn start(&self) -> Arc<FedStore> {
        assert!(Marker::read(&self.dir).unwrap().is_none());
        Arc::new(FedStore::open_for_serving(&self.descriptor()).unwrap())
    }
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
    for (with_other, companion_only) in [(false, false), (true, false), (false, true)] {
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
        let result = SecretSource::load_vault(store.clone(), f.vault.clone());
        assert!(matches!(
            (with_other, result),
            (false, Err(StartupError::IdentityMissing)) | (true, Err(StartupError::OtherIdentity))
        ));
        // Even a matching marker is not a permit to move files under an open store.
        assert!(matches!(
            cortexkit_store::acquire_store_lease(&f.descriptor()),
            Err(cortexkit_store::StoreError::Lease(_))
        ));
        let taken = f.target(store).approve().unwrap();
        assert_eq!(f.vault.0.lock().unwrap().questions, [other_version]);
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
fn start_anew_checks_capability_approval_and_version_before_writing_a_marker() {
    let f = Fixture::new();
    let store = f.plant_old_store();
    let target = f.target(store);
    f.vault.0.lock().unwrap().old = true;
    assert!(matches!(
        target.approve(),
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
        target.approve(),
        Err(Failure::Vault(SetAsideError::ApprovalDeclined))
    ));
    assert_eq!(f.vault.0.lock().unwrap().questions, [None]);
    assert!(!f.dir.join(MARKER).exists());
    let foreign = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
    let version = f.vault.put(IDENTITY, &foreign, None, true).unwrap();
    {
        let mut state = f.vault.0.lock().unwrap();
        state.refusal = None;
        state.restore_on_question = Some(f.old_key.secret_bytes().unwrap().to_vec());
    }
    assert!(matches!(
        target.approve(),
        Err(Failure::Vault(SetAsideError::Conflict))
    ));
    assert_eq!(f.vault.0.lock().unwrap().questions, [None, Some(version)]);
    assert!(!f.dir.join(MARKER).exists());
    assert!(f.db().exists());
    assert_eq!(
        f.vault.get(IDENTITY).unwrap().bytes,
        f.old_key.secret_bytes().unwrap().to_vec()
    );
    assert!(matches!(target.approve(), Err(Failure::NotNeeded)));
    assert_eq!(f.vault.0.lock().unwrap().questions, [None, Some(version)]);
    let version = f.vault.get(IDENTITY).unwrap().version;
    f.vault.delete(IDENTITY, version).unwrap();
    assert!(target.approve().is_ok());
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
            target.approve(),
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
                target.approve(),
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
        assert!(target.approve().is_ok());
        assert_eq!(f.vault.0.lock().unwrap().questions, [Some(version)]);
    }
}

#[test]
fn start_anew_reuses_the_marker_on_repeat_and_does_not_use_a_different_key() {
    let f = Fixture::new();
    let store = f.plant_old_store();
    f.vault.set_aside_identity(None).unwrap(); // Stopped after approval, before writing the marker.
    let dest = f.target(store).approve().unwrap();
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
    assert_eq!(target.approve().unwrap(), dest);
    assert_eq!(
        f.vault.0.lock().unwrap().questions,
        [None, None, Some(version)]
    );
    drop(target);
    assert_eq!(fs::read(f.dir.join(MARKER)).unwrap(), original_marker);
    assert_eq!(f.restart(|| Ok(())).unwrap(), Resume::Ready);
    let store = f.start();
    let source = SecretSource::load_vault(store, f.vault.clone()).unwrap();
    assert_ne!(&*source.keypair().secret_bytes().unwrap(), &*other);
}

#[tokio::test]
async fn start_anew_dispatch_checks_direct_and_blocks_all_other_operations() {
    use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};
    let f = Fixture::new();
    let handler = crate::tests::test_handler();
    let state = handler.state.clone();
    let gate = handler.state.start_anew.clone();
    let mut module = ModuleHarness::start(|_| handler, Vec::new()).await;
    let bind = |channel, principal| {
        RouteBindRequest::new(
            RouteHandle::detached(channel, 3),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "test"),
        )
        .with_principal(principal)
    };
    let direct = module.bind_route(bind(8, Principal::Direct)).await;
    let other = module
        .bind_route(bind(
            9,
            Principal::Reserved {
                module_id: "phone".into(),
            },
        ))
        .await;
    async fn call(
        module: &mut ModuleHarness,
        route: RouteHandle,
        method: &str,
    ) -> (FrameType, serde_json::Value) {
        let body = serde_json::to_vec(&serde_json::json!({"method":method,"params":{}})).unwrap();
        let corr = module.send_request(route, body).await;
        let reply = module.read_reply(route, corr).await;
        (
            reply.header.ty,
            serde_json::from_slice(&reply.body).unwrap(),
        )
    }
    let op = fed_module::START_ANEW_OPERATION;
    assert_eq!(
        call(&mut module, direct, op).await.1["code"],
        "fed_start_anew_not_needed"
    );
    *gate.target.lock().unwrap() = Some(Arc::new(f.target(f.plant_old_store())));
    let manifest = crate::local_manifest("callosum");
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
    assert_eq!(f.vault.0.lock().unwrap().questions, [None]);
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
}

/// Every answer as another program reads it from the wire, each with the health
/// of that moment, because a reader offers the step only in two health states.
#[tokio::test]
async fn start_anew_samples_match_production() {
    use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

    type Prepare = fn(&Fixture);
    let nothing: Prepare = |_| {};
    let refuse = |refusal| move |f: &Fixture| f.vault.0.lock().unwrap().refusal = Some(refusal);
    let mut cases = Vec::new();
    let mut record = async |id: &str,
                            waiting: bool,
                            principal: Principal,
                            params: serde_json::Value,
                            prepare: &dyn Fn(&Fixture),
                            busy: bool| {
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
        let mut module = ModuleHarness::start(|_| handler, Vec::new()).await;
        let caller = serde_json::to_value(&principal).unwrap();
        let target = RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        };
        let request = RouteBindRequest::new(
            RouteHandle::detached(8, 3),
            target,
            BindIdentity::new("test", "test"),
        )
        .with_principal(principal);
        let route = module.bind_route(request).await;
        let request =
            serde_json::json!({"method": fed_module::START_ANEW_OPERATION, "params": params});
        let corr = module
            .send_request(route, serde_json::to_vec(&request).unwrap())
            .await;
        let answer = module.read_reply(route, corr).await;
        let mut body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        // The real folder is a temporary one of this test, and its name holds the date.
        if let Some(kept_in) = body.get_mut("kept_in") {
            let folder = PathBuf::from(kept_in.as_str().unwrap());
            assert_eq!(folder.parent(), Some(f.dir.as_path()));
            assert!(valid_folder_name(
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
        let key = DeviceKeypair::generate().unwrap().secret_bytes().unwrap();
        f.vault.put(IDENTITY, &key, None, true).unwrap();
    };
    record(
        "starting_anew_restart_by_hand",
        true,
        direct(),
        none(),
        &nothing,
        false,
    )
    .await;
    record(
        "starting_anew_other_identity",
        true,
        direct(),
        none(),
        &foreign,
        false,
    )
    .await;
    record("not_needed", false, direct(), none(), &nothing, false).await;
    record(
        "identity_came_back",
        true,
        direct(),
        none(),
        &Fixture::restore_old_key,
        false,
    )
    .await;
    record("busy", true, direct(), none(), &nothing, true).await;
    for (id, refusal) in [
        ("declined", SetAsideError::ApprovalDeclined),
        ("could_not_ask", SetAsideError::ApprovalUnavailable),
        ("identity_changed", SetAsideError::Conflict),
        ("vault_full", SetAsideError::Limit),
        ("vault_protected", SetAsideError::Protected),
        ("vault_unavailable", SetAsideError::Unavailable),
    ] {
        record(id, true, direct(), none(), &refuse(refusal), false).await;
    }
    let old = |f: &Fixture| f.vault.0.lock().unwrap().old = true;
    record("vault_too_old", true, direct(), none(), &old, false).await;
    let blocked = |f: &Fixture| fs::write(f.dir.join(MARKER), "left over").unwrap();
    record("save_failed", true, direct(), none(), &blocked, false).await;
    let params = serde_json::json!({"force": true});
    record("bad_request", true, direct(), params, &nothing, false).await;
    let module = Principal::Reserved {
        module_id: "prefrontal".into(),
    };
    record("not_authorized", true, module, none(), &nothing, false).await;
    drop(record);
    // No service runs in this test that could restart the module. With one, the
    // reply is the same without the request to restart it by hand.
    let mut restarted = cases[0].clone();
    let kept_in = PathBuf::from(restarted["reply"]["kept_in"].as_str().unwrap());
    restarted["id"] = "starting_anew".into();
    restarted["reply"] = reply(&kept_in, true);
    cases.insert(0, restarted);

    let samples = serde_json::json!({"version": "start-anew-v1", "cases": cases});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let sums = format!(
        "{:x}  cases.json\n",
        <sha2::Sha256 as sha2::Digest>::digest(bytes.as_bytes())
    );
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    if let Some(output) = std::env::var_os("START_ANEW_V1_VECTOR_OUTPUT") {
        let directory = repository.join(output);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("cases.json"), &bytes).unwrap();
        fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
        return;
    }
    let published = repository.join("test-vectors/start-anew-v1");
    let read = |name: &str| fs::read_to_string(published.join(name)).unwrap();
    assert_eq!(read("cases.json"), bytes);
    assert_eq!(read("SHA256SUMS"), sums);
}
