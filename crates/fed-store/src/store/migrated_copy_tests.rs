//! New stores for unit tests, copied from one that ran every migration.
//!
//! The library's tests open thousands of new stores. Each migration commits on
//! its own, so running the whole chain for every store took more time than the
//! tests themselves. The chain runs once per test program instead, and every
//! store that a test creates starts as a copy of the result. A store that
//! exists already is opened and migrated as in production, so tests of single
//! migrations, which prepare an older store first, are unaffected.
//!
//! The same program also doesn't wait for the disk after each commit.

use super::*;
use cortexkit_store::{Isolation, StorageBackend};
use std::{path::PathBuf, sync::OnceLock};

/// Whether the running program is the library test program of one of our crates.
/// Everything else opens its stores as in production: the daemon that a rig
/// starts is built with `fault-hooks` as well, but it has another name.
pub(super) fn applies() -> bool {
    static APPLIES: OnceLock<bool> = OnceLock::new();
    *APPLIES.get_or_init(|| {
        std::env::current_exe().is_ok_and(|program| {
            program
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(is_library_test_program)
        })
    })
}

/// Cargo names a library's test program after the crate, with a hash behind it.
fn is_library_test_program(name: &str) -> bool {
    let name = name.strip_suffix(".exe").unwrap_or(name);
    name.rsplit_once('-').is_some_and(|(program, hash)| {
        ["fed_store", "fed_runtime", "fed_module"].contains(&program)
            && !hash.is_empty()
            && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// Put a migrated store where `descriptor` names a store that doesn't exist.
/// The copy has no owner yet; opening it claims it, like any new store.
pub(super) fn place(descriptor: &StorageDescriptor) {
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        return;
    };
    if path.is_empty() || path == ":memory:" || path.starts_with("file:") {
        return;
    }
    let bytes = migrated_store();
    // Two threads can open the same new store. The second must find a whole file.
    static PLACING: Mutex<()> = Mutex::new(());
    let _placing = crate::lock_poison::lock(&PLACING);
    // SQLite would replay a log that outlived its store onto the copy.
    if Path::new(&format!("{path}-wal")).exists() {
        return;
    }
    if let Some(parent) = Path::new(path).parent() {
        // Opening the store reports a folder that can't be made.
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(path) {
        file.write_all(bytes).expect("write a copy of the store");
    }
}

/// Leave writes to the system instead of flushing each commit to the disk. The
/// data of a test must survive the end of a process, but not a power cut. No
/// build without the test feature has this module, and [`applies`] keeps every
/// other program of a test build from opening a store this way.
pub(super) fn skip_flushes(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| conn.pragma_update(None, "synchronous", "OFF"))
}

impl FedStore {
    /// SQLite's `synchronous` level on this store's connection; 2 is FULL.
    pub fn flush_level_for_test(&self) -> Result<i64, StoreError> {
        self.store
            .with_conn(|conn| conn.pragma_query_value(None, "synchronous", |row| row.get(0)))
    }
}

fn migrated_store() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let dir = TestDir::new("fed-migrated-store");
        let (path, store) = migrate(&dir);
        store
            .with_conn(|conn| conn.execute("DELETE FROM cortexkit_owner", []))
            .unwrap();
        // The last connection moves the log into the file.
        drop(store);
        fs::read(path).unwrap()
    })
}

fn migrate(dir: &TestDir) -> (PathBuf, SqliteStore) {
    let store = open_sqlite(&descriptor(dir)).unwrap();
    store.migrate("fed", MIGRATIONS).unwrap();
    (dir.join("store.db"), store)
}

fn descriptor(dir: &TestDir) -> StorageDescriptor {
    StorageDescriptor {
        module_id: TRUST_STORE_MODULE_ID.into(),
        storage_namespace: TRUST_STORE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// The schema with the place of each table in the file, and every row.
#[cfg(test)]
fn contents(store: &SqliteStore) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
    let rows = |conn: &rusqlite::Connection, sql: &str| {
        let mut statement = conn.prepare(sql)?;
        let columns = statement.column_count();
        let rows = statement.query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    };
    store
        .with_conn(|conn| {
            let mut all = vec![(
                "schema".to_owned(),
                rows(
                    conn,
                    "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_schema ORDER BY rowid",
                )?,
            )];
            let tables = conn
                .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for table in tables {
                // The time of a migration is the only thing that may differ.
                let columns = if table == "cortexkit_schema_version" {
                    "namespace, version"
                } else {
                    "*"
                };
                let found = rows(conn, &format!("SELECT {columns} FROM \"{table}\""))?;
                all.push((table, found));
            }
            Ok(all)
        })
        .unwrap()
}

#[test]
fn only_our_library_test_programs_copy_stores() {
    for program in ["fed_store", "fed_runtime", "fed_module"] {
        assert!(is_library_test_program(&format!(
            "{program}-0123456789abcdef"
        )));
        assert!(is_library_test_program(&format!(
            "{program}-0123456789abcdef.exe"
        )));
        assert!(!is_library_test_program(program), "{program}");
    }
    for program in [
        "it-0123456789abcdef",
        "ck_callosum-0123456789abcdef",
        "ck_callosum-0123456789abcdef.exe",
        "ck-callosum",
        "ck-callosum.exe",
        "ckdev-callosum",
    ] {
        assert!(!is_library_test_program(program), "{program}");
    }
    assert!(applies(), "this is such a program");
}

#[test]
fn a_copied_store_equals_one_that_ran_every_migration() {
    let (copy_dir, full_dir) = (TestDir::new("fed-copied"), TestDir::new("fed-migrated"));
    place(&descriptor(&copy_dir));
    let copy = open_sqlite(&descriptor(&copy_dir)).unwrap();
    let (_, full) = migrate(&full_dir);

    let (copied, expected) = (contents(&copy), contents(&full));
    assert!(expected.len() > 50, "only {} tables read", expected.len());
    assert_eq!(copied, expected);
    assert_eq!(copy.migrate("fed", MIGRATIONS).unwrap().applied, 0);
}

#[test]
fn a_copy_never_replaces_a_store_or_joins_an_old_log() {
    let dir = TestDir::new("fed-copy-existing");
    fs::write(dir.join("store.db"), b"mine").unwrap();
    place(&descriptor(&dir));
    assert_eq!(fs::read(dir.join("store.db")).unwrap(), b"mine");

    let dir = TestDir::new("fed-copy-old-log");
    fs::write(dir.join("store.db-wal"), b"old").unwrap();
    place(&descriptor(&dir));
    assert!(!dir.join("store.db").exists());
}
