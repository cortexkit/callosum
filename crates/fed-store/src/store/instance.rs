//! Whether the store that was opened is the one this computer used last.
//!
//! Somebody can put an older copy of the store back: by hand, or with `ck upgrade --undo`. The
//! copy knows nothing of what happened after it was made. An account tells a computer only once
//! that a device was removed, so the copy would trust that device again. An unpairing here is
//! also in the journal beside the store, but that may be unreadable just then.
//!
//! The store therefore has an id, and a small file beside the store names it. The id changes at
//! each start for serving, whenever the account takes a device away, and whenever a pairing is
//! ended here. A copy from before such a change has an id that the file doesn't name. The file
//! names the old and the new id before the store takes the new one, so a crash at any moment
//! leaves the store with a named id.
//!
//! The id is none of the store's older ones. Earlier versions of this program renew the ledger
//! epoch at each start without knowing the file, and an epoch can't change while sessions are open.
//! They leave this id alone, so a store that one of them served meanwhile is still the same.
//!
//! The file also remembers whether an account has ever removed a device here. A computer that is
//! signed out gets no list that could release the devices of a copy or of a trust import, and only
//! if no account ever removed one is it safe to trust them without a list.
use super::*;

/// Kept in the enrollment state table. A copy from before this version has no id.
pub(super) const STORE_INSTANCE: &str = "store_instance";

pub(super) const STORE_INSTANCE_FILE: &str = "store-instance.json";

const EFFECT_ROLLBACK_RESTART_INTERVAL_MS: u64 = 60 * 60 * 1000;

#[derive(serde::Serialize, serde::Deserialize)]
struct NamedInstances {
    /// `null` stands for a store that has no id yet.
    instances: Vec<Option<String>>,
    /// An account has removed a device from this computer at some time. Never taken back.
    #[serde(default)]
    account_removed_devices: bool,
    /// Local restart limit, separate from the store identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effect_rollback_restart_ms: Option<u64>,
}

/// What the file beside the store says about the store that was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Opened {
    /// The store that was used here last, or nothing is known.
    Same,
    AnotherCopy {
        account_removed_devices: bool,
    },
}

/// Why the store gets a new id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Renewal {
    /// A start for serving. Only this gives a store its first id.
    Start,
    /// The account has taken a device away. The file remembers that.
    RemovedByAccount,
    /// A pairing was ended here, and the journal of unpairings has its line.
    Unpaired,
}

pub(super) fn current(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    Ok(super::enrollment::read_field(conn, STORE_INSTANCE)?
        .and_then(|id| id.as_str().map(str::to_owned)))
}

/// Ids that can identify the live store without opening its database.
pub(super) fn named_ids(store_dir: &Path) -> Vec<String> {
    read_file(store_dir)
        .ok()
        .flatten()
        .into_iter()
        .flat_map(|named| named.instances.into_iter().flatten())
        .collect()
}

/// The file's contents, or `None` if there is no file.
fn read_file(store_dir: &Path) -> std::io::Result<Option<NamedInstances>> {
    match fs::read(store_dir.join(STORE_INSTANCE_FILE)) {
        Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether the file says that an account removed a device here. One that can't be understood may
/// have said so, and then no device may come back without a list.
pub(super) fn removed_devices_noted(store_dir: &Path) -> bool {
    match read_file(store_dir) {
        Ok(named) => named.is_some_and(|named| named.account_removed_devices),
        Err(_) => true,
    }
}

/// Replace the ids in the file. The note about removed devices stays, and `removed` sets it.
fn write_names(
    store_dir: &Path,
    instances: Vec<Option<String>>,
    removed: bool,
) -> std::io::Result<()> {
    let previous = read_file(store_dir);
    write_file(
        store_dir,
        &NamedInstances {
            instances,
            account_removed_devices: removed
                || previous.as_ref().map_or(true, |named| {
                    named.as_ref().is_some_and(|n| n.account_removed_devices)
                }),
            effect_rollback_restart_ms: previous
                .ok()
                .flatten()
                .and_then(|n| n.effect_rollback_restart_ms),
        },
    )
}

fn write_file(store_dir: &Path, named: &NamedInstances) -> std::io::Result<()> {
    use fed_core::atomic_file::{AtomicFile, FileMode};

    let mut contents = serde_json::to_vec(named)?;
    contents.push(b'\n');
    let mut staged = AtomicFile::new(&store_dir.join(STORE_INSTANCE_FILE), FileMode::OwnerOnly)?;
    staged.write_all(&contents)?;
    staged.publish(false)
}

/// Whether the store itself knows of a removal by an account. An earlier version could store one
/// without the file.
fn knows_removed_devices(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM rdv_tombstones)
             OR EXISTS(SELECT 1 FROM roster WHERE gone_from_account = 1)
             OR EXISTS(SELECT 1 FROM fed_enrollment_state WHERE name = ?1)",
        [super::peer_account::ENDED_REMOVALS],
        |row| row.get(0),
    )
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
    if let Err(error) = write_names(store_dir, names, false) {
        tracing::warn!(target: "store", %error,
            "could not save that a trust import filled this store; the next start holds its devices again");
    }
    Ok(())
}

impl FedStore {
    /// Record a restart attempt before asking the service, so even a restart
    /// that closes the connection before replying cannot start a restart loop.
    pub fn reserve_effect_rollback_restart(&self, now_ms: u64) -> Result<bool, StoreError> {
        // Use the same write lock as renewal so renaming cannot lose the limit.
        with_maybe_write_transaction(self, |_tx| {
            let result = (|| {
                let Some(mut named) = read_file(self.data_dir())? else {
                    // This store was never named. Do not give it a name here.
                    return Ok(false);
                };
                if named.effect_rollback_restart_ms.is_some_and(|previous| {
                    now_ms
                        .checked_sub(previous)
                        .is_some_and(|age| age < EFFECT_ROLLBACK_RESTART_INTERVAL_MS)
                }) {
                    return Ok(false);
                }
                named.effect_rollback_restart_ms = Some(now_ms);
                write_file(self.data_dir(), &named)?;
                Ok::<_, std::io::Error>(true)
            })();
            Ok((result, false))
        })?
        .map_err(|error| StoreError::Backend(format!("save effect rollback restart time: {error}")))
    }

    /// Whether the opened store is another copy than the one that was used here last. Without the
    /// file nothing is known, and that is no reason to distrust the store. A file that can't be
    /// understood counts as another copy.
    pub(super) fn compare_with_last_used(&self) -> Result<Opened, StoreError> {
        match read_file(self.data_dir()) {
            Ok(None) => Ok(Opened::Same),
            Ok(Some(named)) => {
                let current = self.store.with_conn(current)?;
                Ok(if named.instances.contains(&current) {
                    Opened::Same
                } else {
                    Opened::AnotherCopy {
                        account_removed_devices: named.account_removed_devices,
                    }
                })
            }
            Err(error) => {
                tracing::warn!(target: "store", %error,
                    "could not read which store was used here last; treating this one as an older copy");
                Ok(Opened::AnotherCopy {
                    account_removed_devices: true,
                })
            }
        }
    }

    /// [`renew_tx`] for this store.
    pub(super) fn renew_instance_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        why: Renewal,
    ) -> rusqlite::Result<bool> {
        renew_tx(tx, self.data_dir(), why)
    }

    /// [`name_only_current`] for this store.
    pub(super) fn name_only_this_instance(&self) {
        report(with_maybe_write_transaction(self, |tx| {
            Ok((write_current(tx, self.data_dir())?, false))
        }));
        self.refresh_damage_notice();
    }
}

/// Give the store a new id in the caller's transaction. If this returns true, the caller calls
/// [`name_only_current`] after the commit.
///
/// If the file can't be written, the store keeps its id: a copy made before this moment isn't
/// recognized then, but the caller's change matters more.
pub(super) fn renew_tx(
    tx: &rusqlite::Transaction<'_>,
    store_dir: &Path,
    why: Renewal,
) -> rusqlite::Result<bool> {
    // A command can end a pairing in a store that an earlier version left without this table.
    if !table_exists(tx, "fed_enrollment_state")? {
        return Ok(false);
    }
    let old = current(tx)?;
    if old.is_none() && why != Renewal::Start {
        return Ok(false);
    }
    let removed = match why {
        Renewal::Start => knows_removed_devices(tx)?,
        Renewal::RemovedByAccount => true,
        Renewal::Unpaired => false,
    };
    let new = uuid::Uuid::new_v4().to_string();
    if let Err(error) = write_names(store_dir, vec![old, Some(new.clone())], removed) {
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
pub(super) fn name_only_current(conn: &mut rusqlite::Connection, store_dir: &Path) {
    report(
        conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .and_then(|tx| write_current(&tx, store_dir)),
    );
}

fn write_current(
    tx: &rusqlite::Transaction<'_>,
    store_dir: &Path,
) -> rusqlite::Result<std::io::Result<()>> {
    Ok(write_names(store_dir, vec![current(tx)?], false))
}

fn report<E: std::fmt::Display>(written: Result<std::io::Result<()>, E>) {
    let error = match written {
        Ok(Ok(())) => return,
        Ok(Err(error)) => error.to_string(),
        Err(error) => error.to_string(),
    };
    tracing::warn!(target: "store", %error,
        "could not take the store's former id out of the file beside it; a copy from just before may not be noticed");
}

#[cfg(test)]
#[path = "restore_orders_tests.rs"]
mod restore_orders_tests;
