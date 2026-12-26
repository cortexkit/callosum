//! Whether the store that was opened is the one this computer used last.
//!
//! Somebody can put an older copy of the store back: by hand, or with `ck upgrade --undo`. The
//! copy knows nothing of what happened after it was made. An account tells a computer only once
//! that a device was removed, so the copy would trust that device again.
//!
//! The store therefore has an id, and a small file beside the store names it. The id changes at
//! each start for serving, and whenever the account takes a device away. A copy from before such a
//! change has an id that the file doesn't name. The file names the old and the new id before the
//! store takes the new one, so a crash at any moment leaves the store with a named id.
//!
//! The id is none of the store's older ones. Earlier versions of this program renew the ledger
//! epoch at each start without knowing the file, and an epoch can't change while sessions are open.
//! They leave this id alone, so a store that one of them served meanwhile is still the same.
use super::*;

/// Kept in the enrollment state table. A copy from before this version has no id.
pub(super) const STORE_INSTANCE: &str = "store_instance";

pub(super) const STORE_INSTANCE_FILE: &str = "store-instance.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct NamedInstances {
    /// `null` stands for a store that has no id yet.
    instances: Vec<Option<String>>,
}

fn current(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    Ok(super::enrollment::read_field(conn, STORE_INSTANCE)?
        .and_then(|id| id.as_str().map(str::to_owned)))
}

fn write_names(store_dir: &Path, instances: Vec<Option<String>>) -> std::io::Result<()> {
    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut contents = serde_json::to_vec(&NamedInstances { instances })?;
    contents.push(b'\n');
    let mut staged = AtomicFile::new(&store_dir.join(STORE_INSTANCE_FILE), FileMode::OwnerOnly)?;
    staged.write_all(&contents)?;
    staged.publish(false)
}

/// Let the store that a trust import fills pass as the same one at its next start: it has no id
/// then. The import holds the restored devices itself. Call it in the import's transaction.
pub(super) fn forget_for_import_tx(
    tx: &rusqlite::Transaction<'_>,
    store_dir: &Path,
) -> rusqlite::Result<()> {
    let old = current(tx)?;
    tx.execute(
        "DELETE FROM fed_enrollment_state WHERE name = ?1",
        [STORE_INSTANCE],
    )?;
    // Without the file, the next start doesn't judge the store at all.
    if !store_dir.join(STORE_INSTANCE_FILE).exists() {
        return Ok(());
    }
    let mut names = vec![None];
    names.extend(old.map(Some));
    if let Err(error) = write_names(store_dir, names) {
        tracing::warn!(target: "store", %error,
            "could not save that a trust import filled this store; the next start holds its devices again");
    }
    Ok(())
}

impl FedStore {
    /// Whether the opened store is another copy than the one that was used here last. Without the
    /// file nothing is known, and that is no reason to distrust the store. A file that can't be
    /// understood counts as another copy.
    pub(super) fn is_another_copy(&self) -> Result<bool, StoreError> {
        let named = match fs::read(self.data_dir().join(STORE_INSTANCE_FILE)) {
            Ok(raw) => serde_json::from_slice::<NamedInstances>(&raw).map_err(std::io::Error::from),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => Err(error),
        };
        match named {
            Ok(named) => {
                let current = self.store.with_conn(current)?;
                Ok(!named.instances.contains(&current))
            }
            Err(error) => {
                tracing::warn!(target: "store", %error,
                    "could not read which store was used here last; treating this one as an older copy");
                Ok(true)
            }
        }
    }

    /// Give the store a new id in the caller's transaction. If this returns true, the caller calls
    /// [`Self::name_only_this_instance`] after the commit. Only a start for serving gives a store
    /// its first id (`starting`).
    ///
    /// If the file can't be written, the store keeps its id: a copy made before this moment isn't
    /// recognized then, but the caller's change matters more.
    pub(super) fn renew_instance_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        starting: bool,
    ) -> rusqlite::Result<bool> {
        let old = current(tx)?;
        if old.is_none() && !starting {
            return Ok(false);
        }
        let new = uuid::Uuid::new_v4().to_string();
        if let Err(error) = write_names(self.data_dir(), vec![old, Some(new.clone())]) {
            tracing::warn!(target: "store", %error,
                "could not save beside the store which one is used now; an older copy that is put back may not be noticed");
            return Ok(false);
        }
        super::enrollment::write_fields(tx, &[(STORE_INSTANCE, serde_json::json!(new))])?;
        Ok(true)
    }

    /// Take the former id out of the file. Until then, a copy from just before the change still
    /// counts as this store. The id is read under the write lock, so that two changes at the same
    /// time can't leave the file with the older one.
    pub(super) fn name_only_this_instance(&self) {
        let written = with_maybe_write_transaction(self, |tx| {
            let current = current(tx)?;
            Ok((write_names(self.data_dir(), vec![current]), false))
        });
        let error = match written {
            Ok(Ok(())) => return,
            Ok(Err(error)) => error.to_string(),
            Err(error) => error.to_string(),
        };
        tracing::warn!(target: "store", %error,
            "could not take the store's former id out of the file beside it; a copy from just before may not be noticed");
    }
}
