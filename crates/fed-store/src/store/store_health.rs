use std::{
    fs, io,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        RwLock, RwLockReadGuard, TryLockError,
    },
    time::Duration,
};

use cortexkit_store::{repair::Repaired, sqlite_error_is_damaged, SqliteStore, StoreError};
use fed_core::atomic_file::{AtomicFile, FileMode};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use super::{instance, now_unix_ms, FedStore};

const DAMAGE_NOTICE: &str = "store-damaged";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreCheck {
    Healthy,
    Damaged,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
struct DamageNotice {
    instance: Option<String>,
    noted_at_ms: u64,
}

/// Check the live store's notice without opening its database.
pub fn has_damage_notice(dir: &Path) -> bool {
    let path = dir.join(DAMAGE_NOTICE);
    if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() <= 512) {
        return false;
    }
    let ids = instance::named_ids(dir);
    ids.is_empty()
        || fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<DamageNotice>(&bytes).ok())
            .is_some_and(|notice| notice.instance.is_none_or(|id| ids.contains(&id)))
}

pub fn clear_damage_notice(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(DAMAGE_NOTICE)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// A damaged store that could not open cannot give us its current instance id.
pub fn write_startup_damage_notice(dir: &Path) -> io::Result<()> {
    write_damage_notice(dir, None)
}

fn write_damage_notice(dir: &Path, instance: Option<String>) -> io::Result<()> {
    let notice = DamageNotice {
        instance,
        noted_at_ms: now_unix_ms(),
    };
    let mut staged = AtomicFile::new(&dir.join(DAMAGE_NOTICE), FileMode::OwnerOnly)?;
    staged.write_all(&serde_json::to_vec(&notice)?)?;
    staged.publish(false)
}

// Every serving connection borrow observes its result. The shared gate allows
// readers and writers to overlap as before, and tells a check whether one is running.
pub(super) struct LiveSqlite {
    sqlite: SqliteStore,
    calls: RwLock<()>,
    damaged: AtomicBool,
    damage_notice_due: tokio::sync::Notify,
}

impl LiveSqlite {
    pub(super) fn new(sqlite: SqliteStore) -> Self {
        Self {
            sqlite,
            calls: RwLock::new(()),
            damaged: AtomicBool::new(false),
            damage_notice_due: Default::default(),
        }
    }

    pub(super) fn enter_call(&self) -> RwLockReadGuard<'_, ()> {
        self.calls.read().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn observe<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.as_ref().is_err_and(StoreError::is_damaged) {
            self.note_damage();
        }
        result
    }

    fn note_damage(&self) {
        self.sqlite.keep_log_at_close();
        if !self.damaged.swap(true, Ordering::Relaxed) {
            self.damage_notice_due.notify_one();
        }
    }

    pub(super) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _call = self.enter_call();
        self.observe(self.sqlite.with_conn(f))
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub(super) fn with_conn_mut<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _call = self.enter_call();
        self.observe(self.sqlite.with_conn_mut(f))
    }

    pub(super) fn with_read<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _call = self.enter_call();
        self.observe(self.sqlite.with_read(f))
    }

    pub(super) fn finished_repair(&self) -> Result<Option<Repaired>, StoreError> {
        self.observe(self.sqlite.finished_repair())
    }
}

impl FedStore {
    /// Once SQLite reports damage, report it until this store is closed.
    pub fn store_is_damaged(&self) -> bool {
        self.store.damaged.load(Ordering::Relaxed)
    }

    pub(super) fn refresh_damage_notice(&self) {
        if self.store_is_damaged() {
            self.store.damage_notice_due.notify_one();
        }
    }

    pub async fn damage_notice_due(&self) {
        self.store.damage_notice_due.notified().await;
    }

    /// Publish the notice from a blocking worker, without delaying the call that saw the damage.
    pub fn write_damage_notice(&self) -> io::Result<()> {
        let instance = self
            .store
            .with_read(instance::current)
            .ok()
            .flatten()
            .or_else(|| instance::named_ids(self.data_dir()).pop());
        write_damage_notice(self.data_dir(), instance)
    }

    /// At startup the instance id has already changed, so check even an old notice.
    pub fn has_damage_notice_file(&self) -> bool {
        self.data_dir().join(DAMAGE_NOTICE).is_file()
    }

    /// Try a read-only check without waiting for any active store call or a
    /// competing SQLite lock. A check that can't run is not evidence of damage.
    pub fn quick_check_if_idle(&self) -> StoreCheck {
        if self.store_is_damaged() {
            return StoreCheck::Damaged;
        }
        // Only asks whether a call is running. Calls that come during the check must not wait for
        // it: on a large store it takes seconds, and its own connection disturbs nobody.
        if let Err(TryLockError::WouldBlock) = self.store.calls.try_write() {
            return StoreCheck::Unavailable;
        }
        let checked = (|| {
            let reader =
                Connection::open_with_flags(&self.database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            reader.busy_timeout(Duration::ZERO)?;
            let mut statement = reader.prepare("PRAGMA quick_check")?;
            let mut rows = statement.query([])?;
            let mut saw_row = false;
            let mut damaged = false;
            while let Some(row) = rows.next()? {
                saw_row = true;
                damaged |= row.get::<_, String>(0)? != "ok";
            }
            if !saw_row {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Ok(damaged)
        })();
        match checked {
            Ok(true) => self.store.note_damage(),
            Ok(false) => return StoreCheck::Healthy,
            Err(error) if sqlite_error_is_damaged(&error) => self.store.note_damage(),
            Err(_) => return StoreCheck::Unavailable,
        }
        StoreCheck::Damaged
    }
}
