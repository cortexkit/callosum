//! A peer's machine id is bound at the pairing ceremony and nowhere else a
//! session can reach: the ceremony's verification code covers it (v2), the
//! confirm transaction writes it, refuses a second row claiming it, clears the
//! row's learned facts and stamps the row from the store-wide ceremony
//! sequence. Trust export and import carry it; retire removes the row's facts.
//!
//! Each refusal test asserts the specific message, because in this area a
//! refusal is easily answered by a different check (the unique index, the
//! digest, a primary key) and a bare "it failed" would pass for the wrong
//! reason.

use std::path::{Path, PathBuf};
use std::process::Command;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::identity::{
    verification_code, verification_code_with_machine_ids, DeviceKeypair, PublicKey, MACHINE_ID_LEN,
};
use fed_module::store::{
    export_trust_document, import_trust_document, rdv_cli_begin_pairing_ceremony,
    rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony,
    rdv_cli_confirm_pairing_ceremony_for_machine, rdv_cli_delete_pairing_window,
    rdv_cli_pairing_ceremony, rdv_cli_request_join_acks, rdv_cli_retire_roster_entry,
    rdv_cli_upsert_pairing_window, FedStore, RdvPairingConfirmationOutcome,
    RosterRetirementOutcome,
};
use serde_json::Value;
use subc_protocol::MachineId;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        // A process-wide counter keeps two directories apart even when they
        // share a tag and the clock (whole microseconds on macOS) reads the
        // same value for tests running in parallel.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fed-n1-binding-{tag}-{}-{}-{}",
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

const ID_X: &str = "0123456789abcdef0123456789abcdef";
const ID_Y: &str = "fedcba9876543210fedcba9876543210";

fn machine_id(value: &str) -> MachineId {
    MachineId::parse(value).unwrap()
}

fn new_key() -> PublicKey {
    DeviceKeypair::generate().unwrap().public()
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A store the daemon has opened, so it is migrated to the current schema.
/// The descriptor is the one trust export and import use.
fn migrated_store(directory: &Path) -> PathBuf {
    let path = directory.join("store.db");
    drop(
        FedStore::open(&StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
    path
}

fn open_window(store: &Path, key: PublicKey, id: Option<&MachineId>) {
    rdv_cli_begin_pairing_ceremony_for_machine(store, &key.to_hex(), now_ms() + 600_000, id)
        .unwrap();
}

fn confirm(store: &Path, key: PublicKey, id: Option<&MachineId>) -> RdvPairingConfirmationOutcome {
    rdv_cli_confirm_pairing_ceremony_for_machine(store, &key.to_hex(), id).unwrap()
}

/// Open a window and confirm it, as a matching code comparison does.
fn pair(store: &Path, key: PublicKey, id: Option<&MachineId>) {
    open_window(store, key, id);
    assert_eq!(
        confirm(store, key, id),
        RdvPairingConfirmationOutcome::Granted
    );
}

/// The row's bound machine id and ceremony stamp, or `None` without a row.
fn binding(store: &Path, key: PublicKey) -> Option<(Option<String>, i64)> {
    let conn = rusqlite::Connection::open(store).unwrap();
    conn.query_row(
        "SELECT peer_machine_id, ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [key.to_hex()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map(Some)
    .or_else(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
    .unwrap()
}

fn roster_version(store: &Path, key: PublicKey) -> i64 {
    rusqlite::Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            [key.to_hex()],
            |row| row.get(0),
        )
        .unwrap()
}

fn count(store: &Path, sql: &str) -> i64 {
    rusqlite::Connection::open(store)
        .unwrap()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

/// Learned facts for `key`: a facts row with a withheld name, and one key row
/// under it, so each removal path has both tables to clear.
fn seed_peer_facts(store: &Path, key: PublicKey) {
    let conn = rusqlite::Connection::open(store).unwrap();
    conn.execute(
        "INSERT INTO peer_facts (peer_pubkey_hex, name_withheld, updated_at_ms)
         VALUES (?1, 1, 0)",
        [key.to_hex()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO peer_keys (peer_pubkey_hex, kind, pub, version, updated_at_ms)
         VALUES (?1, 'msgsig_ed25519', 'aa', 1, 0)",
        [key.to_hex()],
    )
    .unwrap();
}

fn has_peer_facts(store: &Path, key: PublicKey) -> bool {
    rusqlite::Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM peer_facts WHERE peer_pubkey_hex = ?1)",
            [key.to_hex()],
            |row| row.get(0),
        )
        .unwrap()
}

fn has_peer_keys(store: &Path, key: PublicKey) -> bool {
    rusqlite::Connection::open(store)
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM peer_keys WHERE peer_pubkey_hex = ?1)",
            [key.to_hex()],
            |row| row.get(0),
        )
        .unwrap()
}

fn retire(store: &Path, key: PublicKey) {
    let version = u64::try_from(roster_version(store, key)).unwrap();
    assert_eq!(
        rdv_cli_retire_roster_entry(store, &key.to_hex(), version, false).unwrap(),
        RosterRetirementOutcome::Retired
    );
}

// ---------------------------------------------------------------------------
// The ceremony sequence
// ---------------------------------------------------------------------------

/// Every ceremony stamps its row from the store-wide sequence, starting at 1
/// (a never-paired row reads 0), and the values keep rising across a retire
/// and re-pair of the SAME key, where `roster_version` restarts at 1.
#[test]
fn ceremony_counter_comes_from_the_sequence_and_rises_across_retire_and_repair() {
    let temp = TempDir::new("counter");
    let store = migrated_store(&temp.path);
    let first = new_key();
    let second = new_key();

    pair(&store, first, None);
    assert_eq!(binding(&store, first), Some((None, 1)));
    pair(&store, second, None);
    assert_eq!(binding(&store, second), Some((None, 2)));

    retire(&store, first);
    assert_eq!(binding(&store, first), None);
    pair(&store, first, None);
    // The re-pair's insert arm restarts the version, which is exactly why the
    // version cannot serve as this fence.
    assert_eq!(roster_version(&store, first), 1);
    assert_eq!(binding(&store, first), Some((None, 3)));

    // A re-pair of a live row takes the next value too.
    pair(&store, second, None);
    assert_eq!(binding(&store, second), Some((None, 4)));
}

/// A re-pair starts from a clean slate: the ceremony deletes the row's
/// learned facts and its per-kind keys, and only that row's. The tables carry
/// no foreign key here, so no cascade can do the ceremony's work for it.
#[test]
fn ceremony_deletes_the_rows_peer_facts() {
    let temp = TempDir::new("repair-facts");
    let store = migrated_store(&temp.path);
    let repaired = new_key();
    let untouched = new_key();
    pair(&store, repaired, None);
    pair(&store, untouched, None);
    replace_peer_facts_without_cascade(&store);
    seed_peer_facts(&store, repaired);
    seed_peer_facts(&store, untouched);

    pair(&store, repaired, None);

    assert!(!has_peer_facts(&store, repaired));
    assert!(
        !has_peer_keys(&store, repaired),
        "the re-pair left peer_keys rows"
    );
    assert!(has_peer_facts(&store, untouched));
    assert!(has_peer_keys(&store, untouched));
}

// ---------------------------------------------------------------------------
// Retire
// ---------------------------------------------------------------------------

/// Replace `peer_facts` and `peer_keys` with copies that have no foreign
/// key, which is what a connection with `PRAGMA foreign_keys = OFF` sees: no
/// cascade runs. The removal paths open their own connections, so the
/// pragma cannot be set on them from here; removing the foreign keys from the
/// schema has the same effect on every connection. The bundled SQLite
/// enforces foreign keys by default, so with the real tables the cascade
/// alone would delete the rows and a missing explicit DELETE would go unseen.
fn replace_peer_facts_without_cascade(store: &Path) {
    let conn = rusqlite::Connection::open(store).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         DROP TABLE peer_keys;
         DROP TABLE peer_facts;
         CREATE TABLE peer_facts (
             peer_pubkey_hex TEXT PRIMARY KEY,
             name_withheld INTEGER NOT NULL,
             updated_at_ms INTEGER NOT NULL
         );
         CREATE TABLE peer_keys (
             peer_pubkey_hex TEXT NOT NULL,
             kind TEXT NOT NULL,
             pub TEXT NOT NULL,
             version INTEGER NOT NULL,
             updated_at_ms INTEGER NOT NULL,
             PRIMARY KEY (peer_pubkey_hex, kind)
         );",
    )
    .unwrap();
    let foreign_keys: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_list('peer_keys')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(foreign_keys, 0, "peer_keys must have no cascade to lean on");
}

#[test]
fn retire_deletes_the_rows_peer_facts() {
    let temp = TempDir::new("retire-facts");
    let store = migrated_store(&temp.path);
    let retired = new_key();
    let kept = new_key();
    pair(&store, retired, None);
    pair(&store, kept, None);
    replace_peer_facts_without_cascade(&store);
    seed_peer_facts(&store, retired);
    seed_peer_facts(&store, kept);

    retire(&store, retired);

    assert!(!has_peer_facts(&store, retired));
    assert!(
        !has_peer_keys(&store, retired),
        "retire left peer_keys rows"
    );
    assert!(has_peer_facts(&store, kept));
    assert!(has_peer_keys(&store, kept));
}

#[test]
fn roster_delete_deletes_the_rows_peer_facts() {
    let temp = TempDir::new("roster-delete-facts");
    let store = migrated_store(&temp.path);
    let deleted = new_key();
    let kept = new_key();
    pair(&store, deleted, None);
    pair(&store, kept, None);
    replace_peer_facts_without_cascade(&store);
    seed_peer_facts(&store, deleted);
    seed_peer_facts(&store, kept);

    let daemon = FedStore::open(&StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: store.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    daemon.roster_delete(deleted).unwrap();
    drop(daemon);

    assert_eq!(binding(&store, deleted), None);
    assert!(!has_peer_facts(&store, deleted));
    assert!(
        !has_peer_keys(&store, deleted),
        "roster_delete left peer_keys rows"
    );
    assert!(has_peer_facts(&store, kept));
    assert!(has_peer_keys(&store, kept));
}

/// A store older than `peer_facts` has no facts to leave behind, and retire
/// must keep working on it.
#[test]
fn retire_succeeds_on_a_store_without_peer_facts() {
    let temp = TempDir::new("retire-no-facts");
    let store = migrated_store(&temp.path);
    let key = new_key();
    pair(&store, key, None);
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute_batch("DROP TABLE peer_keys; DROP TABLE peer_facts")
        .unwrap();

    retire(&store, key);

    assert_eq!(binding(&store, key), None);
}

/// A store migrated before the per-kind key table existed still retires and
/// re-pairs: the key rows' DELETE is skipped when their table is absent.
#[test]
fn retire_and_repair_succeed_on_a_store_without_peer_keys() {
    let temp = TempDir::new("no-peer-keys");
    let store = migrated_store(&temp.path);
    let retired = new_key();
    let repaired = new_key();
    pair(&store, retired, None);
    pair(&store, repaired, None);
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute_batch("DROP TABLE peer_keys")
        .unwrap();

    pair(&store, repaired, None);
    retire(&store, retired);

    assert_eq!(binding(&store, retired), None);
    assert!(binding(&store, repaired).is_some());
}

// ---------------------------------------------------------------------------
// T3: what the ceremony binds
// ---------------------------------------------------------------------------

#[test]
fn t3_v2_ceremony_binds_the_pinned_id() {
    let temp = TempDir::new("v2-binds");
    let store = migrated_store(&temp.path);
    let key = new_key();
    pair(&store, key, Some(&machine_id(ID_X)));
    assert_eq!(binding(&store, key), Some((Some(ID_X.to_string()), 1)));
}

/// Both roster upserts keep columns they do not list, so a keys-only re-pair
/// must write NULL explicitly or the old binding would survive forever.
#[test]
fn t3_v1_repair_of_a_bound_row_clears_the_id() {
    let temp = TempDir::new("v1-repair");
    let store = migrated_store(&temp.path);
    let key = new_key();
    pair(&store, key, Some(&machine_id(ID_X)));
    assert_eq!(binding(&store, key), Some((Some(ID_X.to_string()), 1)));

    pair(&store, key, None);

    assert_eq!(binding(&store, key), Some((None, 2)));
}

/// Confirmation can only bind the id pinned when the window opened.
#[test]
fn t3_confirm_with_an_id_other_than_the_pinned_one_is_stale() {
    let temp = TempDir::new("pinned-id");
    let store = migrated_store(&temp.path);
    let key = new_key();

    open_window(&store, key, Some(&machine_id(ID_X)));
    assert_eq!(
        confirm(&store, key, Some(&machine_id(ID_Y))),
        RdvPairingConfirmationOutcome::Stale
    );
    assert_eq!(binding(&store, key), None);

    // Confirming a v1 code against a window that pinned an id is stale too.
    open_window(&store, key, Some(&machine_id(ID_X)));
    assert_eq!(
        confirm(&store, key, None),
        RdvPairingConfirmationOutcome::Stale
    );
    assert_eq!(binding(&store, key), None);
}

// ---------------------------------------------------------------------------
// T5: clone refusal
// ---------------------------------------------------------------------------

fn sequence_next(store: &Path) -> i64 {
    count(store, "SELECT next FROM ceremony_sequence WHERE id = 1")
}

#[test]
fn t5_ceremony_refuses_an_id_bound_to_another_row_naming_both_fingerprints() {
    let temp = TempDir::new("clone");
    let store = migrated_store(&temp.path);
    let holder = new_key();
    let claimant = new_key();
    let id = machine_id(ID_X);
    pair(&store, holder, Some(&id));
    let next_before = sequence_next(&store);

    open_window(&store, claimant, Some(&id));
    let error = rdv_cli_confirm_pairing_ceremony_for_machine(&store, &claimant.to_hex(), Some(&id))
        .unwrap_err()
        .to_string();

    assert!(
        error.contains(&format!("machine id {ID_X} is already bound")),
        "{error}"
    );
    assert!(error.contains(&holder.fingerprint()), "{error}");
    assert!(error.contains(&claimant.fingerprint()), "{error}");
    assert!(!error.contains("constraint"), "{error}");
    // Nothing was written: no row, the holder unchanged, no sequence value
    // drawn, and the claimant's ceremony still pending.
    assert_eq!(binding(&store, claimant), None);
    assert_eq!(binding(&store, holder), Some((Some(ID_X.to_string()), 1)));
    assert_eq!(sequence_next(&store), next_before);
    assert!(rdv_cli_pairing_ceremony(&store, &claimant.to_hex())
        .unwrap()
        .is_some());

    // Positive control: once the stale row is retired, the same ceremony
    // succeeds. (Retire refuses a key still in the profile; this store has
    // none, which is what "clear its profile entry first" leaves.)
    retire(&store, holder);
    assert_eq!(
        confirm(&store, claimant, Some(&id)),
        RdvPairingConfirmationOutcome::Granted
    );
    assert_eq!(binding(&store, claimant), Some((Some(ID_X.to_string()), 2)));
}

/// The unique index is the backstop behind the ceremony's pre-check.
#[test]
fn t5_unique_index_refuses_a_raw_duplicate_insert() {
    let temp = TempDir::new("index");
    let store = migrated_store(&temp.path);
    pair(&store, new_key(), Some(&machine_id(ID_X)));

    let error = rusqlite::Connection::open(&store)
        .unwrap()
        .execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                                 peer_machine_id)
             VALUES (?1, 'local_pending', 1, 0, ?2)",
            [new_key().to_hex(), ID_X.to_string()],
        )
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("UNIQUE constraint failed: roster.peer_machine_id"),
        "{error}"
    );
}

/// A pending row still holds its id; the repair for a stale row is to retire
/// it, whatever its provenance.
#[test]
fn t5_a_pending_row_holding_the_id_also_conflicts() {
    let temp = TempDir::new("pending-holder");
    let store = migrated_store(&temp.path);
    let pending = new_key();
    let claimant = new_key();
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute(
            "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                                 peer_machine_id)
             VALUES (?1, 'local_pending', 1, 0, ?2)",
            [pending.to_hex(), ID_X.to_string()],
        )
        .unwrap();

    open_window(&store, claimant, Some(&machine_id(ID_X)));
    let error = rdv_cli_confirm_pairing_ceremony_for_machine(
        &store,
        &claimant.to_hex(),
        Some(&machine_id(ID_X)),
    )
    .unwrap_err()
    .to_string();

    assert!(
        error.contains(&format!("machine id {ID_X} is already bound")),
        "{error}"
    );
    assert!(error.contains(&pending.fingerprint()), "{error}");
    assert_eq!(binding(&store, claimant), None);
}

/// The v32 roster shape: every column the ceremony knew before this change.
const PRE_V33_ROSTER: &str = "CREATE TABLE roster (
    peer_pubkey_hex TEXT PRIMARY KEY,
    provenance TEXT NOT NULL,
    roster_version INTEGER NOT NULL,
    device_epoch INTEGER NOT NULL,
    org TEXT NULL,
    account TEXT NULL,
    membership_epoch INTEGER NULL,
    grant_ref TEXT NULL,
    session_assertion_anchor_ms INTEGER NULL,
    reenrollment_enrollment_id TEXT NULL,
    resync_required INTEGER NOT NULL DEFAULT 0
)";

#[test]
fn t5_ceremony_refuses_a_roster_without_the_column_and_names_the_migration() {
    let temp = TempDir::new("pre-v33");
    let store = temp.path.join("store.db");
    let conn = rusqlite::Connection::open(&store).unwrap();
    conn.execute_batch(PRE_V33_ROSTER).unwrap();
    // An older daemon migrated this store: its ledger records the fed
    // namespace, so the refusal must come from the column probe.
    conn.execute_batch(
        "CREATE TABLE cortexkit_schema_version (
             namespace TEXT NOT NULL,
             version INTEGER NOT NULL,
             applied_at_unix INTEGER NOT NULL,
             PRIMARY KEY (namespace, version)
         );
         INSERT INTO cortexkit_schema_version VALUES ('fed', 32, 0);",
    )
    .unwrap();
    drop(conn);
    let key = new_key();

    for error in [
        rdv_cli_begin_pairing_ceremony_for_machine(&store, &key.to_hex(), now_ms() + 600_000, None)
            .unwrap_err()
            .to_string(),
        rdv_cli_confirm_pairing_ceremony_for_machine(&store, &key.to_hex(), None)
            .unwrap_err()
            .to_string(),
    ] {
        assert!(error.contains("has no peer_machine_id column"), "{error}");
        assert!(
            error.contains("start the daemon once so it migrates the store"),
            "{error}"
        );
    }
    assert_eq!(count(&store, "SELECT COUNT(*) FROM roster"), 0);
}

const START_THE_DAEMON: &str =
    "start the daemon once so it creates and migrates the store, then re-run the command";

/// Every CLI entry point that writes the store, run against `store`, each
/// returning its error text (or a note that it wrongly succeeded).
fn cli_store_writes(store: &Path, key: PublicKey) -> Vec<(&'static str, String)> {
    let hex = key.to_hex();
    let expiry = now_ms() + 600_000;
    let id = machine_id(ID_X);
    fn text<E: std::fmt::Display>(result: Result<String, E>) -> String {
        match result {
            Ok(value) => format!("unexpectedly succeeded: {value}"),
            Err(error) => error.to_string(),
        }
    }
    vec![
        (
            "begin v1",
            text(rdv_cli_begin_pairing_ceremony(store, &hex, expiry).map(|()| String::new())),
        ),
        (
            "begin with machine id",
            text(
                rdv_cli_begin_pairing_ceremony_for_machine(store, &hex, expiry, Some(&id))
                    .map(|()| String::new()),
            ),
        ),
        (
            "confirm v1",
            text(rdv_cli_confirm_pairing_ceremony(store, &hex).map(|o| format!("{o:?}"))),
        ),
        (
            "confirm with machine id",
            text(
                rdv_cli_confirm_pairing_ceremony_for_machine(store, &hex, Some(&id))
                    .map(|o| format!("{o:?}")),
            ),
        ),
        (
            "read the pinned ceremony",
            text(rdv_cli_pairing_ceremony(store, &hex).map(|c| format!("{c:?}"))),
        ),
        (
            "delete the window",
            text(rdv_cli_delete_pairing_window(store, &hex).map(|()| String::new())),
        ),
        (
            "open a window",
            text(rdv_cli_upsert_pairing_window(store, &hex, expiry).map(|()| String::new())),
        ),
        (
            "roster retire",
            text(rdv_cli_retire_roster_entry(store, &hex, 1, false).map(|o| format!("{o:?}"))),
        ),
        (
            "request join acks",
            text(
                rdv_cli_request_join_acks(store, &key.fingerprint(), now_ms())
                    .map(|n| n.to_string()),
            ),
        ),
    ]
}

/// The CLI must never create a store the daemon cannot open. A table the CLI
/// created first used to make the daemon's migration chain, which runs from
/// zero on a file with no migration record, fail with "already exists"; the
/// only recovery was deleting the store. So pairing against a path with no
/// store is refused by name and creates no file, after which the daemon
/// opens the path cleanly and the same pairing succeeds.
///
/// The daemon open runs before the refusals are asserted, so a CLI that
/// writes schema again fails here with the daemon's own error.
#[test]
fn cli_refuses_a_store_the_daemon_never_opened_and_creates_no_file() {
    let temp = TempDir::new("never-opened");
    let store = temp.path.join("store.db");
    let key = new_key();

    let refusals = cli_store_writes(&store, key);
    let created_by_cli = store.exists();

    let daemon = FedStore::open(&StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: store.to_string_lossy().into_owned(),
        },
    });
    if let Err(error) = &daemon {
        panic!("the daemon cannot open a store the CLI touched first: {error}");
    }
    drop(daemon);

    assert!(!created_by_cli, "the CLI created {}", store.display());
    for (entry_point, error) in refusals {
        assert!(
            error.contains("does not exist") && error.contains(START_THE_DAEMON),
            "{entry_point}: {error}"
        );
    }

    pair(&store, key, Some(&machine_id(ID_X)));
    assert_eq!(binding(&store, key), Some((Some(ID_X.to_string()), 1)));
}

/// A file that exists is not a migrated store: the decision is the migration
/// ledger cortexkit-store writes, and it must record the `fed` namespace.
#[test]
fn cli_refuses_a_file_without_a_fed_migration_record() {
    let temp = TempDir::new("no-ledger");
    let key = new_key();

    let empty = temp.path.join("empty.db");
    rusqlite::Connection::open(&empty)
        .unwrap()
        .execute_batch("PRAGMA user_version = 1;")
        .unwrap();
    let other_namespace = temp.path.join("other.db");
    rusqlite::Connection::open(&other_namespace)
        .unwrap()
        .execute_batch(
            "CREATE TABLE cortexkit_schema_version (
                 namespace TEXT NOT NULL,
                 version INTEGER NOT NULL,
                 applied_at_unix INTEGER NOT NULL,
                 PRIMARY KEY (namespace, version)
             );
             INSERT INTO cortexkit_schema_version VALUES ('not-fed', 1, 0);",
        )
        .unwrap();

    for store in [&empty, &other_namespace] {
        for (entry_point, error) in cli_store_writes(store, key) {
            assert!(
                error.contains("has no record of a fed schema migration")
                    && error.contains(START_THE_DAEMON),
                "{} {entry_point}: {error}",
                store.display()
            );
        }
        // Nothing was created: the file holds exactly what the test put there.
        assert_eq!(
            count(
                store,
                "SELECT COUNT(*) FROM sqlite_master WHERE name != 'cortexkit_schema_version'
                    AND name NOT LIKE 'sqlite_autoindex_%'"
            ),
            0,
            "{}",
            store.display()
        );
    }
}

/// Pairing through the operator CLI against a path with no store fails with
/// the same named fix and leaves no file behind.
#[test]
fn cli_pair_refuses_a_path_with_no_store() {
    let temp = TempDir::new("cli-never-opened");
    let a = machine(&temp, "a", Some(ID_X));
    let b = machine(&temp, "b", Some(ID_Y));
    add_peer(&a, &b);
    let a = Machine {
        store: temp.path.join("never-opened.db"),
        ..a
    };

    let refused = run(&a.data_home, &pair_args(&a, &["--peer-machine-id", ID_Y]));

    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("does not exist") && stderr.contains(START_THE_DAEMON),
        "{stderr}"
    );
    assert!(!a.store.exists());
}

// ---------------------------------------------------------------------------
// Trust export and import
// ---------------------------------------------------------------------------

/// Export a store with one bound row and one unbound row.
fn exported_document(temp: &TempDir) -> (Value, PublicKey, PublicKey) {
    let source = temp.path.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let store = migrated_store(&source);
    let bound = new_key();
    let unbound = new_key();
    pair(&store, bound, Some(&machine_id(ID_X)));
    pair(&store, unbound, None);
    let artifact = export_trust_document(&store).unwrap();
    (
        serde_json::from_slice(&artifact.bytes).unwrap(),
        bound,
        unbound,
    )
}

/// Recompute the digest after an edit, the way an edited document would be
/// re-signed, so the edit is judged by validation and not by the digest.
fn refresh_digest(document: &mut Value) {
    let object = document.as_object_mut().unwrap();
    object.remove("digest");
    let digest = blake3::hash(&serde_json::to_vec(&*object).unwrap())
        .to_hex()
        .to_string();
    object.insert("digest".to_string(), Value::String(digest));
}

fn roster_rows(document: &mut Value) -> &mut Vec<Value> {
    document["tables"]["roster"].as_array_mut().unwrap()
}

fn row_for(document: &mut Value, key: PublicKey) -> &mut serde_json::Map<String, Value> {
    roster_rows(document)
        .iter_mut()
        .find(|row| row["peer_pubkey_hex"]["value"] == key.to_hex())
        .unwrap()
        .as_object_mut()
        .unwrap()
}

fn import(document: &Value, target: &Path) -> Result<(), String> {
    import_trust_document(&serde_json::to_vec(document).unwrap(), target, None)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[test]
fn trust_export_carries_the_binding_but_not_the_ceremony_counter() {
    let temp = TempDir::new("export");
    let (mut document, bound, unbound) = exported_document(&temp);
    let row = row_for(&mut document, bound);
    assert_eq!(
        row["peer_machine_id"],
        serde_json::json!({"type": "text", "value": ID_X})
    );
    assert!(!row.contains_key("ceremony_counter"));
    assert_eq!(
        row_for(&mut document, unbound)["peer_machine_id"],
        serde_json::json!({"type": "null"})
    );
}

#[test]
fn trust_import_round_trips_a_bound_id() {
    let temp = TempDir::new("import-bound");
    let (document, bound, unbound) = exported_document(&temp);
    let target = temp.path.join("target");

    import(&document, &target).unwrap();

    let store = target.join("store.db");
    // Every imported row starts its ceremony stamp at 0.
    assert_eq!(binding(&store, bound), Some((Some(ID_X.to_string()), 0)));
    assert_eq!(binding(&store, unbound), Some((None, 0)));
}

/// A document exported before roster rows carried a machine id imports, and
/// its rows read as unbound. Only that one column may be missing.
#[test]
fn trust_import_reads_a_document_without_the_column_as_unbound() {
    let temp = TempDir::new("import-legacy");
    let (mut document, bound, unbound) = exported_document(&temp);
    for row in roster_rows(&mut document) {
        row.as_object_mut().unwrap().remove("peer_machine_id");
    }
    refresh_digest(&mut document);

    // The exact-column check otherwise stays exact.
    let mut short = document.clone();
    row_for(&mut short, bound).remove("grant_ref");
    refresh_digest(&mut short);
    let error = import(&short, &temp.path.join("short-target")).unwrap_err();
    assert!(error.contains("has inconsistent columns"), "{error}");

    let target = temp.path.join("target");
    import(&document, &target).unwrap();
    let store = target.join("store.db");
    assert_eq!(binding(&store, bound), Some((None, 0)));
    assert_eq!(binding(&store, unbound), Some((None, 0)));
}

#[test]
fn t5_trust_import_refuses_a_duplicate_id_by_name_before_any_insert() {
    let temp = TempDir::new("import-duplicate");
    let (mut document, bound, unbound) = exported_document(&temp);
    row_for(&mut document, unbound).insert(
        "peer_machine_id".to_string(),
        serde_json::json!({"type": "text", "value": ID_X}),
    );
    refresh_digest(&mut document);
    let target = temp.path.join("target");

    let error = import(&document, &target).unwrap_err();

    assert!(
        error.contains(&format!(
            "document binds peer_machine_id {ID_X} to two roster rows"
        )),
        "{error}"
    );
    assert!(error.contains(&bound.fingerprint()), "{error}");
    assert!(error.contains(&unbound.fingerprint()), "{error}");
    // The unique index is not what answered.
    assert!(!error.to_lowercase().contains("constraint"), "{error}");
    assert!(!target.join("store.db").exists());
}

// ---------------------------------------------------------------------------
// T3 through the operator CLI
// ---------------------------------------------------------------------------

fn cli(data_home: &Path) -> Command {
    let mut command = Command::new(crate::common::ckdev_callosum());
    command.env("XDG_DATA_HOME", data_home);
    command.env_remove("FED_STORE_PATH");
    command.env_remove("FED_PROFILE");
    command
}

fn run(data_home: &Path, args: &[&str]) -> std::process::Output {
    cli(data_home).args(args).output().unwrap()
}

fn run_ok(data_home: &Path, args: &[&str]) -> String {
    let output = run(data_home, args);
    assert!(
        output.status.success(),
        "command {args:?} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// One machine: its data home (with or without a machine-id file), device
/// key, profile naming one peer, and migrated store.
struct Machine {
    data_home: PathBuf,
    profile: PathBuf,
    store: PathBuf,
    public_key: PublicKey,
}

fn machine(temp: &TempDir, name: &str, id: Option<&str>) -> Machine {
    let root = temp.path.join(name);
    let data_home = root.join("data");
    std::fs::create_dir_all(data_home.join("cortexkit")).unwrap();
    if let Some(id) = id {
        std::fs::write(
            data_home.join("cortexkit").join("machine-id"),
            format!("{id}\n"),
        )
        .unwrap();
    }
    let key_path = root.join("device.key");
    run_ok(&data_home, &["keygen", key_path.to_str().unwrap()]);
    let public_key = DeviceKeypair::load(&key_path).unwrap().public();
    Machine {
        store: migrated_store(&root),
        profile: root.join("profile.json"),
        data_home,
        public_key,
    }
}

fn add_peer(local: &Machine, peer: &Machine) {
    run_ok(
        &local.data_home,
        &[
            "add-peer",
            local.profile.to_str().unwrap(),
            "--device-key",
            local.profile.with_file_name("device.key").to_str().unwrap(),
            "--name",
            "peer",
            "--pubkey",
            &peer.public_key.to_hex(),
        ],
    );
}

fn pair_args<'a>(local: &'a Machine, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "pair",
        local.profile.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--store",
        local.store.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let profile: Value = serde_json::from_slice(&std::fs::read(&local.profile).unwrap()).unwrap();
    let peer_hex = profile["peers"][0]["public_key_hex"].as_str().unwrap();
    let v2 = extra.contains(&"--peer-machine-id")
        || (extra.contains(&"--confirm-code")
            && rdv_cli_pairing_ceremony(&local.store, peer_hex)
                .unwrap()
                .is_some_and(|ceremony| ceremony.expected_machine_id.is_some()));
    if !v2 {
        args.extend_from_slice(&["--class", "sim"]);
    }
    args
}

fn id_bytes(value: &str) -> [u8; MACHINE_ID_LEN] {
    hex::decode(value).unwrap().try_into().unwrap()
}

#[test]
fn t3_cli_pair_uses_v2_when_both_ids_are_present_and_binds_the_peer_id() {
    let temp = TempDir::new("cli-v2");
    let a = machine(&temp, "a", Some(ID_X));
    let b = machine(&temp, "b", Some(ID_Y));
    add_peer(&a, &b);
    add_peer(&b, &a);

    let code_a = run_ok(&a.data_home, &pair_args(&a, &["--peer-machine-id", ID_Y]));
    let code_a = code_a.lines().next().unwrap().to_string();
    let code_b = run_ok(&b.data_home, &pair_args(&b, &["--peer-machine-id", ID_X]));
    let code_b = code_b.lines().next().unwrap().to_string();

    assert_eq!(code_a, code_b);
    assert_eq!(
        code_a,
        verification_code_with_machine_ids(
            a.public_key,
            Some(id_bytes(ID_X)),
            b.public_key,
            Some(id_bytes(ID_Y)),
        )
    );
    let v1 = verification_code(a.public_key, b.public_key);
    assert_ne!(code_a, v1);

    // Confirmation takes the id pinned at open; it need not be repeated.
    run_ok(&a.data_home, &pair_args(&a, &["--confirm-code", &code_a]));
    assert_eq!(
        binding(&a.store, b.public_key),
        Some((Some(ID_Y.to_string()), 1))
    );

    // A side confirming the v1 code for a v2 window fails closed.
    let refused = run(&b.data_home, &pair_args(&b, &["--confirm-code", &v1]));
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("verify-code mismatch"));
    assert_eq!(binding(&b.store, a.public_key), None);
}

#[test]
fn t3_cli_pair_refuses_a_peer_id_when_this_machine_has_none() {
    let temp = TempDir::new("cli-no-local-id");
    let a = machine(&temp, "a", None);
    let b = machine(&temp, "b", Some(ID_Y));
    add_peer(&a, &b);

    let refused = run(&a.data_home, &pair_args(&a, &["--peer-machine-id", ID_Y]));

    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!(
            "peer machine id {ID_Y} was given but this machine has no machine id"
        )),
        "{stderr}"
    );
    assert!(rdv_cli_pairing_ceremony(&a.store, &b.public_key.to_hex())
        .unwrap()
        .is_none());
}

#[test]
fn t3_cli_pair_without_a_peer_id_is_exactly_v1_and_binds_nothing() {
    let temp = TempDir::new("cli-v1");
    let a = machine(&temp, "a", Some(ID_X));
    let b = machine(&temp, "b", Some(ID_Y));
    add_peer(&a, &b);

    let code = run_ok(&a.data_home, &pair_args(&a, &[]));
    let code = code.lines().next().unwrap().to_string();
    assert_eq!(code, verification_code(a.public_key, b.public_key));

    run_ok(&a.data_home, &pair_args(&a, &["--confirm-code", &code]));
    assert_eq!(binding(&a.store, b.public_key), Some((None, 1)));
}

/// Confirmation cannot switch the id: a different `--peer-machine-id` at
/// confirm is refused before anything is granted.
#[test]
fn t3_cli_confirm_refuses_an_id_other_than_the_pinned_one() {
    let temp = TempDir::new("cli-pinned");
    let a = machine(&temp, "a", Some(ID_X));
    let b = machine(&temp, "b", Some(ID_Y));
    add_peer(&a, &b);
    let other = "00000000000000000000000000000001";

    let code = run_ok(&a.data_home, &pair_args(&a, &["--peer-machine-id", ID_Y]));
    let code = code.lines().next().unwrap().to_string();
    let refused = run(
        &a.data_home,
        &pair_args(&a, &["--peer-machine-id", other, "--confirm-code", &code]),
    );

    assert_eq!(refused.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("is not the peer machine id this pairing window was opened with"),
        "{stderr}"
    );
    assert_eq!(binding(&a.store, b.public_key), None);
}
