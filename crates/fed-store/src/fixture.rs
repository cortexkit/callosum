//! A computer's store with an account and one phone in the account's list, for
//! the tests of this crate and of those above it.

use crate::store::*;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    pairing::derive_psk,
    time::now_ms,
};
use std::{path::PathBuf, sync::Arc};

pub struct Fixture {
    pub dir: PathBuf,
    pub path: PathBuf,
    pub credential: PathBuf,
    pub store: Arc<FedStore>,
    pub local: Arc<DeviceKeypair>,
    pub phone: PublicKey,
    pub secret: [u8; 32],
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("qr-pairing-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let corpus: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/fed-pairing-v1/handshakes.json"
        ))
        .unwrap();
        let vector = &corpus["positive_cases"][0];
        let key_path = dir.join("key.json");
        std::fs::write(&key_path, serde_json::json!({"private_key_hex": vector["responder_static"]["private"], "public_key_hex": vector["responder_static"]["public"]}).to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let local = Arc::new(DeviceKeypair::load(&key_path).unwrap());
        let phone =
            PublicKey::from_hex(vector["initiator_static"]["public"].as_str().unwrap()).unwrap();
        let secret = hex::decode(vector["secret"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let path = dir.join("store.db");
        let store = Arc::new(
            FedStore::open(&StorageDescriptor {
                module_id: "qr-test".into(),
                storage_namespace: "default".into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: path.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let credential = dir.join("credential.json");
        store
            .record_public_key(local.public(), local.cloud_signing_public_hex())
            .unwrap();
        let fixture = Self {
            dir,
            path,
            credential,
            store,
            local,
            phone,
            secret,
        };
        fixture.change_account("account-a", "11");
        fixture
            .store
            .qr_select_credential(Some(&fixture.credential), now_ms())
            .unwrap();
        fixture.seed(&[phone]);
        fixture
    }

    /// What a sign-in to `account` leaves in the store.
    pub fn change_account(&self, account: &str, signing_byte: &str) {
        let pin = fed_core::rdv::AccountSigningKeyPin {
            key_id: account.into(),
            ed25519_pubkey_hex: signing_byte.repeat(32),
        };
        self.store
            .set_sign_in_fields(&[
                ("account_signing_key", serde_json::json!(pin)),
                ("account_id", serde_json::json!(account)),
            ])
            .unwrap();
    }

    pub fn clear_account_binding(&self) {
        rusqlite::Connection::open(&self.path).unwrap().execute(
            "DELETE FROM fed_enrollment_state WHERE name IN ('account_id', 'account_signing_key')", [],
        ).unwrap();
    }

    pub fn seed(&self, devices: &[PublicKey]) {
        let rows: Vec<_> = devices
            .iter()
            .map(|key| (*key, &[][..], None, None, false))
            .collect();
        let names: Vec<_> = devices.iter().map(|key| (*key, "Test phone")).collect();
        let binding = self.store.qr_account_binding().unwrap().unwrap();
        self.store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &rows,
                1,
                &[],
                &names,
                Some(&binding),
                &[],
            )
            .unwrap();
    }

    pub fn open(&self) -> i64 {
        qr_cli_open(
            &self.path,
            &derive_psk(self.local.public(), &self.secret),
            "phone",
            "mobile",
            &self.credential,
            now_ms(),
        )
        .unwrap()
    }

    pub fn open_with_distinct_log_id(&self) -> i64 {
        self.open();
        let sequence = 1_000_000 + (uuid::Uuid::new_v4().as_u128() % 1_000_000_000) as i64;
        let conn = rusqlite::Connection::open(&self.path).unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'qr_pairing_windows'",
                [sequence],
            )
            .unwrap(),
            1
        );
        self.open()
    }

    pub fn row(&self, id: i64) -> QrWindow {
        qr_cli_window(&self.path, id, now_ms()).unwrap().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
