//! Fixtures inject daemon-owned replacements rather than editing a live backend.
use super::*;

impl SecretSource {
    pub fn credential(&self) -> Result<RendezvousCredential, String> {
        let mut credential = self.authentication_credential()?;
        credential.tombstones = self
            .store
            .enrollment_tombstones()
            .map_err(|error| error.to_string())?;
        Ok(credential)
    }

    pub fn store_for_test(&self) -> Arc<FedStore> {
        self.store.clone()
    }
    pub fn for_test(path: &Path, keypair: Arc<DeviceKeypair>) -> Result<Arc<Self>, String> {
        let directory = path.with_extension(format!("{}.public-state", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: directory.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = Arc::new(FedStore::open(&descriptor).map_err(|error| error.to_string())?);
        store
            .record_public_key(keypair.public(), keypair.cloud_signing_public_hex())
            .map_err(|error| error.to_string())?;
        let source = Arc::new(Self::from_keypair(keypair, store));
        source.initialize_credential(path)?;
        Ok(source)
    }

    pub fn replace_for_test(&self, credential: RendezvousCredential) -> Result<(), String> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.store
            .set_enrollment_fields(&[
                ("account_signing_key", json!(credential.account_signing_key)),
                (
                    "account_id",
                    json!(crate::rdv_control::decode_device_token_account_id(
                        &credential.device_token
                    )
                    .ok()),
                ),
            ])
            .map_err(|error| error.to_string())?;
        for record in &credential.tombstones {
            self.store
                .rdv_append_tombstone(record)
                .map_err(|error| error.to_string())?;
        }
        state.token = Ok(Some(credential.device_token));
        state.dirty = true;
        Self::persist_locked(&mut state)
    }

    pub fn update_for_test(
        &self,
        change: impl FnOnce(&mut RendezvousCredential) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut credential = self.credential()?;
        change(&mut credential)?;
        self.replace_for_test(credential)
    }

    pub fn fail_read_for_test(&self, message: &str) {
        self.token.lock().unwrap_or_else(|p| p.into_inner()).token = Err(message.into());
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use rusqlite::hooks::{AuthAction, Authorization};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn authentication_snapshot_keeps_token_and_pin_in_one_owner_read() {
        let h = crate::rdv_renew::tests::Harness::new(1);
        let observed = Arc::new(AtomicBool::new(false));
        let checked = observed.clone();
        let protected = Arc::new(AtomicBool::new(true));
        let guarded = protected.clone();
        let source = h.secrets.clone();
        h.secrets
            .store
            .observe_sql_for_test(move |context| {
                if matches!(
                    context.action,
                    AuthAction::Read {
                        table_name: "fed_enrollment_state",
                        ..
                    }
                ) {
                    guarded.fetch_and(source.token.try_lock().is_err(), Ordering::SeqCst);
                    checked.store(true, Ordering::SeqCst);
                }
                Authorization::Allow
            })
            .unwrap();
        let credential = h.secrets.authentication_credential().unwrap();
        h.secrets
            .store
            .observe_sql_for_test(|_| Authorization::Allow)
            .unwrap();
        assert!(
            observed.load(Ordering::SeqCst),
            "the guard must observe a real public-pin read"
        );
        assert!(protected.load(Ordering::SeqCst),
            "publication must not replace the token/pin while an authentication snapshot reads its pin");
        assert_eq!(credential.device_token, h.original.device_token);
        assert_eq!(
            credential.account_signing_key,
            h.original.account_signing_key
        );
    }
}
