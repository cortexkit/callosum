//! Callosum's own file locks use the standard library (`File::lock`,
//! `File::try_lock`, `File::try_lock_shared`), while the daemon's single-writer
//! leases come from `cortexkit-lease`, which locks through the `fs2` crate.
//! Trust export and import rely on the two seeing each other: callosum probes
//! every lease file next to a store with a shared lock and refuses while a
//! daemon holds one. These tests take a lock with one implementation and check
//! the other sees it as held, in both directions, for exclusive and shared
//! modes, on the same file.

use std::{
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
};

use cortexkit_lease::{FileLeaseStore, LeaseError, LeaseKey, LeaseStore};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        // A process-wide counter keeps two directories apart even when tests
        // running in parallel read the same clock value.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fed-std-lock-interop-{tag}-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn lease_key() -> LeaseKey {
    LeaseKey::new("std-lock-interop", "sqlite", "global")
}

/// The single lease file `cortexkit-lease` created in `directory`. Its name is
/// a hash private to that crate, so the test finds it instead of deriving it.
fn lease_file_in(directory: &Path) -> PathBuf {
    let mut leases = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "lease"))
        .collect::<Vec<_>>();
    assert_eq!(leases.len(), 1, "expected one lease file: {leases:?}");
    leases.pop().unwrap()
}

/// Create the lease file through `cortexkit-lease` and release it, so a test
/// can lock the same path with std before the daemon side acquires it.
fn existing_lease_file(directory: &Path) -> PathBuf {
    drop(
        FileLeaseStore::new(directory)
            .acquire(&lease_key())
            .unwrap(),
    );
    lease_file_in(directory)
}

fn open_rw(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn assert_held<T>(result: Result<T, LeaseError>, what: &str) {
    match result {
        Err(LeaseError::Held { .. }) => {}
        Err(LeaseError::Io(error)) => panic!("{what}: lease io error instead of held: {error}"),
        Ok(_) => panic!("{what}: cortexkit-lease acquired a lease std already locks"),
    }
}

#[test]
fn a_daemon_exclusive_lease_blocks_std_shared_and_exclusive_tries() {
    let temp = TempDir::new("daemon-exclusive");
    let held = FileLeaseStore::new(&temp.path)
        .acquire(&lease_key())
        .unwrap();
    let file = open_rw(&lease_file_in(&temp.path));
    assert!(matches!(
        file.try_lock_shared(),
        Err(TryLockError::WouldBlock)
    ));
    assert!(matches!(file.try_lock(), Err(TryLockError::WouldBlock)));
    drop(held);
    file.try_lock_shared()
        .expect("std shared lock after the daemon lease is released");
}

#[test]
fn a_daemon_shared_lease_admits_std_shared_and_blocks_std_exclusive() {
    let temp = TempDir::new("daemon-shared");
    let path = existing_lease_file(&temp.path);
    let held = FileLeaseStore::new(&temp.path)
        .acquire_shared(&lease_key())
        .unwrap();
    let exclusive = open_rw(&path);
    assert!(matches!(
        exclusive.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    let shared = open_rw(&path);
    shared
        .try_lock_shared()
        .expect("two shared holders coexist across the implementations");
    drop(held);
}

#[test]
fn a_std_shared_lock_blocks_a_daemon_exclusive_lease_only() {
    let temp = TempDir::new("std-shared");
    let path = existing_lease_file(&temp.path);
    let probe = open_rw(&path);
    probe.try_lock_shared().unwrap();
    let store = FileLeaseStore::new(&temp.path);
    assert_held(
        store.acquire(&lease_key()),
        "exclusive under a std shared lock",
    );
    store
        .acquire_shared(&lease_key())
        .expect("a daemon shared lease coexists with a std shared lock");
    drop(probe);
    store
        .acquire(&lease_key())
        .expect("daemon lease after the std shared lock is released");
}

#[test]
fn a_std_exclusive_lock_blocks_both_daemon_lease_kinds() {
    let temp = TempDir::new("std-exclusive");
    let path = existing_lease_file(&temp.path);
    let writer = open_rw(&path);
    writer.lock().unwrap();
    let store = FileLeaseStore::new(&temp.path);
    assert_held(
        store.acquire(&lease_key()),
        "exclusive under a std exclusive lock",
    );
    assert_held(
        store.acquire_shared(&lease_key()),
        "shared under a std exclusive lock",
    );
    drop(writer);
    store
        .acquire(&lease_key())
        .expect("daemon lease after the std exclusive lock is released");
}

/// Callosum's own probe, not just the std primitive: a trust export next to a
/// lease a daemon holds must refuse with the "held by a running Connected Devices" message rather
/// than a generic lock error, and must no longer refuse because of that lease
/// once it is released.
#[test]
fn trust_export_reports_a_daemon_lease_as_held() {
    let temp = TempDir::new("trust-export");
    let store_path = temp.path.join("store.db");
    let held = FileLeaseStore::new(&temp.path)
        .acquire(&lease_key())
        .unwrap();
    let lease_name = lease_file_in(&temp.path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let refused = match fed_module::store::export_trust_document(&store_path) {
        Ok(_) => panic!("trust export ran while a daemon held a co-located lease"),
        Err(error) => error.to_string(),
    };
    assert!(
        refused.contains(&format!(
            "lease '{lease_name}' is held by a running Connected Devices"
        )),
        "export did not report the daemon lease as held: {refused}"
    );
    drop(held);
    // No store exists here, so the export still fails, but past the lease
    // probe: the error no longer names a held lease.
    if let Err(error) = fed_module::store::export_trust_document(&store_path) {
        let after = error.to_string();
        assert!(
            !after.contains("held by a running") && !after.contains("acquire shared lease"),
            "export still refused on the released lease: {after}"
        );
    }
}
