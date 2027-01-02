//! One computer of an introduction, for the tests of the store and of the
//! ceremony above it.

use super::*;
use crate::{fixture::Fixture, store::cpair::PairingAllows};
use fed_core::cpair::Role;

/// One computer's store, with an account that lists every computer the test
/// names.
pub struct Rig {
    pub fixture: Fixture,
    computers: Vec<PublicKey>,
}

pub fn key(byte: u8) -> PublicKey {
    PublicKey::try_from_bytes([byte; 32]).unwrap()
}

pub fn machine(byte: u8) -> MachineId {
    MachineId::from_bytes([byte; 16])
}

/// A window for a pairing by code with `peer`, up to the moment before the
/// person's yes is saved.
pub fn code_window_in(store: &FedStore, own: PublicKey, peer: PublicKey) -> CpairWindow {
    let now = now_unix_ms();
    let window = store.cpair_open(own, peer, now).unwrap().unwrap();
    let hold = (window.role == Role::Acceptor).then(|| {
        store
            .cpair_hold(own, peer, "hold", now, 10_000)
            .unwrap()
            .unwrap();
        "hold"
    });
    assert!(store
        .cpair_take_ownership(window.id, window.generation, "attempt", hold, now)
        .unwrap());
    assert!(store
        .cpair_consume(window.id, window.generation, "attempt")
        .unwrap());
    window
}

/// What comes of such a window when both persons say yes.
pub fn code_outcome_in(
    store: &FedStore,
    own: PublicKey,
    window: &CpairWindow,
    id: &MachineId,
    allows: PairingAllows,
) -> CpairGrantOutcome {
    let name = format!("computer {}", &window.target.to_hex()[..2]);
    store
        .cpair_grant_with_device(
            window.id,
            window.generation,
            "attempt",
            window.target,
            &machine(0x0f),
            id,
            "prompt",
            allows,
            now_unix_ms(),
            Some((own, &name)),
            None,
        )
        .unwrap()
}

impl Rig {
    pub fn new(computers: &[PublicKey]) -> Self {
        let mut rig = Self {
            fixture: Fixture::new(),
            computers: Vec::new(),
        };
        rig.list(computers);
        rig
    }

    pub fn store(&self) -> &FedStore {
        &self.fixture.store
    }

    pub fn own(&self) -> PublicKey {
        self.fixture.local.public()
    }

    pub fn sql(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> usize {
        rusqlite::Connection::open(&self.fixture.path)
            .unwrap()
            .execute(sql, params)
            .unwrap()
    }

    /// The account now lists exactly these computers.
    pub fn list(&mut self, computers: &[PublicKey]) {
        self.computers = computers.to_vec();
        self.fixture.seed(computers);
        for computer in computers {
            self.register(*computer, "macos", r#"["fed-serve"]"#, "enrollment-1");
        }
    }

    pub fn register(&self, key: PublicKey, platform: &str, capabilities: &str, enrollment: &str) {
        self.sql(
            "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name,
                 updated_ms, enrollment_id, supersession_generation, capabilities)
             VALUES (?1, ?2, ?3, 0, ?4, '0', ?5)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET platform = excluded.platform,
                 registry_name = excluded.registry_name, enrollment_id = excluded.enrollment_id,
                 supersession_generation = '0', capabilities = excluded.capabilities",
            &[
                &key.to_hex(),
                &platform,
                &format!("computer {}", &key.to_hex()[..2]),
                &enrollment,
                &capabilities,
            ],
        );
    }

    /// [`code_window_in`] on this computer.
    pub fn code_window(&self, peer: PublicKey) -> CpairWindow {
        code_window_in(self.store(), self.own(), peer)
    }

    /// [`code_outcome_in`] on this computer.
    pub fn code_outcome(
        &self,
        window: &CpairWindow,
        id: &MachineId,
        allows: PairingAllows,
    ) -> CpairGrantOutcome {
        code_outcome_in(self.store(), self.own(), window, id, allows)
    }

    pub fn code_grant(&self, window: &CpairWindow, id: &MachineId, allows: PairingAllows) {
        assert_eq!(
            self.code_outcome(window, id, allows),
            CpairGrantOutcome::Granted
        );
    }

    /// The whole ceremony of a pairing by code, as both persons confirm it.
    pub fn pair_by_code(&self, peer: PublicKey, id: &MachineId, allows: PairingAllows) -> u64 {
        self.code_grant(&self.code_window(peer), id, allows);
        self.generation(peer)
    }

    pub fn generation(&self, peer: PublicKey) -> u64 {
        self.store()
            .remote_pair_computer_generation(peer)
            .unwrap()
            .unwrap()
    }

    pub fn paired(&self, peer: PublicKey) -> bool {
        self.store()
            .with_test_conn(|conn| working_computer(conn, peer))
            .is_some()
    }

    pub fn marked(&self, peer: PublicKey) -> bool {
        self.store()
            .with_test_conn(|conn| Ok(marked(conn, &peer.to_hex())))
    }

    pub fn open(&self, at: ReceivedId, device: PublicKey, id: &MachineId) -> State {
        self.open_with_origin(at, device, id, false)
    }

    pub fn open_with_origin(
        &self,
        at: ReceivedId,
        device: PublicKey,
        id: &MachineId,
        added: bool,
    ) -> State {
        self.store()
            .introduction_open(self.own(), at, device, id, added, now_unix_ms())
            .unwrap()
    }

    pub fn commit(&self, at: ReceivedId) -> Commit {
        self.store()
            .introduction_commit(self.own(), at, now_unix_ms())
            .unwrap()
    }

    pub fn answer(&self, at: ReceivedId, answer: QuestionAnswer) -> State {
        self.store()
            .introduction_answered(at, answer, now_unix_ms())
            .unwrap()
    }

    /// A trust export of the store as it is now. The export needs a store that
    /// no process has open, so it reads a copy.
    pub fn export(&self) -> Vec<u8> {
        let copy = self.copy("introduce-export");
        export_trust_document(&copy.path.join("store.db"))
            .unwrap()
            .bytes
    }

    /// A copy of the store file as it is now, in a folder of its own.
    pub fn copy(&self, label: &str) -> TestDir {
        let copy = TestDir::new(label);
        let path = copy.path.join("store.db");
        self.sql("VACUUM INTO ?1", &[&path.to_string_lossy().into_owned()]);
        copy
    }

    /// The start of the serving module after `copy` was put back in the place of
    /// this computer's store. What lies beside the store is as it is now, so the
    /// file that names the store in use names another one than the copy.
    pub fn start_with(&self, copy: &TestDir) -> FedStore {
        std::fs::copy(
            self.store().data_dir().join(ROSTER_RETIREMENTS_JOURNAL),
            copy.path.join(ROSTER_RETIREMENTS_JOURNAL),
        )
        .unwrap();
        std::fs::write(
            copy.path.join(super::instance::STORE_INSTANCE_FILE),
            br#"{"instances":["the-store-in-use"]}"#,
        )
        .unwrap();
        FedStore::open_for_serving(&StorageDescriptor {
            module_id: "qr-test".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: copy.path.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap()
    }

    pub fn unpair(&self, peer: PublicKey) {
        assert_eq!(
            rdv_cli_unpair_device(&self.fixture.path, peer).unwrap(),
            RosterRetirementOutcome::Retired
        );
    }

    pub fn permission(&self, peer: PublicKey, generation: u64, computer: bool) {
        let (_, before) = self.store().remote_pair_permission(peer).unwrap().unwrap();
        assert!(self
            .store()
            .remote_pair_permission_set(
                peer,
                generation,
                before,
                RemotePairPermission { computer, ..before }
            )
            .unwrap());
    }

    /// The program has started, or lost its connection to the account.
    pub fn awaits_account_list(&self) {
        self.store().management_signals.account_online.clear();
    }

    pub fn has_account_list(&self) {
        let binding = self.store().qr_account_binding().unwrap();
        self.store().management_signals.account_online.replace(
            binding.as_deref(),
            &[],
            now_unix_ms(),
        );
    }

    pub fn removal_can_leave_others_without_hub(&self) -> bool {
        hub_cli_has_paired_computer(&self.fixture.path).unwrap()
    }

    /// The account says that this device left it with this enrollment.
    pub fn left(&self, peer: PublicKey, enrollment: &str, supersession: Option<u64>) {
        let number = fed_core::rdv::DecimalString::from;
        self.store()
            .rdv_append_tombstone_classified(&LocalTombstoneRecord {
                x25519_pubkey_hex: peer.to_hex(),
                enrollment_id: enrollment.into(),
                generation: number(1),
                supersession_generation: supersession.map(number),
                issued_at_ms: number(1),
            })
            .unwrap();
    }

    /// The account lists a computer again that had left, and that ends its removal. Before the
    /// program takes such a row in, it resets what this computer had saved about the device.
    pub fn listed_again(&self, peer: PublicKey, enrollment: &str, generation: u64, ed25519: &str) {
        let mut back = RosterEntry::local(LocalTrust::Pending, 1);
        back.device_class = Some(DeviceClass::Computer);
        back.reenrollment_enrollment_id = Some(enrollment.into());
        self.store().roster_commit(peer, back).unwrap();
        self.store()
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[(peer, &[], Some(generation), Some(enrollment), true)],
                5,
                &[],
                &[],
                self.store().qr_account_binding().unwrap().as_deref(),
                &[(peer, ed25519)],
            )
            .unwrap();
        self.register(peer, "macos", r#"["fed-serve"]"#, enrollment);
    }

    pub fn tombstone(&self, peer: PublicKey) {
        self.sql(
            "INSERT INTO rdv_tombstones (x25519_pubkey_hex, enrollment_id, generation,
                 issued_at_ms, record_json, created_ms)
             VALUES (?1, 'enrollment-1', '1', '1', '{}', 1)",
            &[&peer.to_hex()],
        );
    }
}

impl FedStore {
    fn with_test_conn<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>) -> T {
        self.store.with_conn(|conn| f(conn)).unwrap()
    }
}
