//! Offline `doctor/v1` checks for Connected Devices.
//!
//! The runner supplies only XDG Base Directory data and config homes. Store
//! reads therefore start at the resolved data home and never fall back to a
//! login home or an older installation path.

use std::{
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
};

use cortexkit_doctor::{
    module::{self, CheckError},
    store::{NotRead, Store, READ_PRAGMAS},
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, Severity,
};
use fed_core::causes::{self, Cause};
use rusqlite::{config::DbConfig, Connection, OpenFlags};

use crate::store::{self, AuditChainState, STORE_SCHEMA_VERSION};

mod repair;

const STORE_UNREADABLE_SUMMARY: &str = "Connected Devices' store can't be read, so your devices can't connect. The page about Connected Devices says what to do, under 'Repair a damaged store'.";
const STORE_NEWER_SUMMARY: &str = "Connected Devices' store was upgraded by a newer version, so this version won't start on it. Run `ck upgrade` to install the newest release.";
const STORE_WAL_LARGE_SUMMARY: &str = "Connected Devices' store has a write-ahead log over 256 MiB. Restart it with `ck module restart callosum` to shrink it.";
const RETIREMENTS_UNREADABLE_SUMMARY: &str = "Connected Devices' record of removed devices is damaged, so restoring paired devices from a backup will fail. Send a doctor report so it can be repaired.";
const ENGRAM_CATALOG_STALE_SUMMARY: &str = "Connected Devices' backup description file is missing or out of date, so backups may leave out its paired devices. Run `ck module restart callosum` to write it again.";
const STORE_CORRUPT_SUMMARY: &str = "Connected Devices' store is damaged. The page about Connected Devices says what to do, under 'Repair a damaged store'.";
const AUDIT_CHAIN_BROKEN_SUMMARY: &str =
    "Connected Devices' audit log has a break in its tamper-evident chain. Send a doctor report.";
const STORE_CHECK_UNAVAILABLE: &str =
    "Connected Devices' store integrity couldn't be checked. Run ck doctor again.";
const AUDIT_CHECK_UNAVAILABLE: &str =
    "Connected Devices' activity log couldn't be checked. Run ck doctor again.";
const ENGRAM_CATALOG_ID: &str = "engram_catalog.stale";
const WAL_LARGE_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
const DOCTOR_MANIFEST: &str = include_str!("../../fed-module/doctor-manifest.json");

/// Run a doctor invocation. The binary calls this before every normal
/// initialization step because the helper takes over stdout for the document.
pub fn run(args: &[OsString]) -> ExitCode {
    #[cfg(feature = "fault-hooks")]
    if let Some(exit) = run_with_conformance_presence(args) {
        return exit;
    }
    module::run(
        args,
        check,
        repair::preflight,
        repair::apply,
        DOCTOR_MANIFEST,
    )
}

/// The doctor conformance test runner supplies these markers only to fix
/// invocations. The whole seam is behind the test-only feature, so ordinary
/// builds contain neither the environment switches nor the non-prompting
/// presence function.
#[cfg(feature = "fault-hooks")]
fn run_with_conformance_presence(args: &[OsString]) -> Option<ExitCode> {
    if std::env::var_os("CORTEXKIT_DOCTOR_CONFORMANCE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    if std::env::var_os("CORTEXKIT_DOCTOR_TEST_PRESENCE").as_deref()
        != Some(std::ffi::OsStr::new("no_presence"))
    {
        return None;
    }
    let hooks = module::Hooks {
        presence: std::sync::Arc::new(|_, _| module::Outcome::NoPresence),
        ..module::Hooks::default()
    };
    Some(module::run_with(
        args,
        check,
        repair::preflight,
        repair::apply,
        DOCTOR_MANIFEST,
        hooks,
    ))
}

fn check(mode: Mode) -> Result<Vec<Finding>, CheckError> {
    Ok(check_at(&data_home(), mode))
}

fn data_home() -> PathBuf {
    PathBuf::from(cortexkit_store_types::resolve_data_home())
}

struct DoctorPaths {
    store: PathBuf,
    wal: PathBuf,
    retirements: PathBuf,
    catalog: PathBuf,
}

impl DoctorPaths {
    fn new(data_home: &Path) -> Self {
        let module_dir = data_home.join("cortexkit").join("callosum");
        let store = module_dir.join("store.db");
        Self {
            wal: module_dir.join("store.db-wal"),
            retirements: module_dir.join(store::ROSTER_RETIREMENTS_JOURNAL),
            catalog: module_dir.join(store::ENGRAM_CATALOG),
            store,
        }
    }

    fn dir(&self) -> &Path {
        self.store.parent().expect("the store has a directory")
    }
}

fn check_at(data_home: &Path, mode: Mode) -> Vec<Finding> {
    let paths = DoctorPaths::new(data_home);
    let mut findings = Vec::new();
    let marked = store::has_damage_notice(paths.dir());

    // Leftover `-wal` and `-shm` files say nothing about whether the store is in
    // use. `Store` asks the operating system before and after reading and hands
    // back a URI that changes no file, or the finding to report when it won't read.
    let (mut store_quick, mut store_full) =
        match Store::new(&paths.store).read(|uri| read_store(uri, &paths.store, mode)) {
            Ok(None) => {
                check_non_store_findings(&paths, false, &mut findings);
                return findings;
            }
            Ok(Some(readings)) => readings,
            Err(NotRead::InUse | NotRead::LogNeedsWrite) if marked => (Vec::new(), Vec::new()),
            Err(not_read) => (vec![not_read.finding()], Vec::new()),
        };
    // Keep the same finding and plan across the stop, when SQLite might be
    // readable again but the repair still needs to check it for itself.
    if marked
        && !store_quick
            .iter()
            .any(|finding| finding.id().as_str() == "store.in_use")
        && !store_full
            .iter()
            .any(|finding| finding.id().as_str() == repair::CORRUPT)
    {
        store_quick.retain(|finding| finding.id().as_str() != repair::UNREADABLE);
        store_quick.push(repair::finding(repair::CORRUPT, STORE_CORRUPT_SUMMARY));
        store_full.retain(|finding| finding.id().as_str() != "store.integrity_unchecked");
    }
    findings.append(&mut store_quick);

    if let Some(wal_bytes) =
        regular_file_len(&paths.wal).filter(|bytes| *bytes >= WAL_LARGE_THRESHOLD_BYTES)
    {
        findings.push(no_fix_finding(
            "store.wal_large",
            Severity::Warning,
            STORE_WAL_LARGE_SUMMARY,
            numeric_evidence("wal_bytes", EvidenceValue::Bytes(wal_bytes)),
            causes::store_log_large(),
        ));
    }

    check_non_store_findings(&paths, true, &mut findings);
    findings.extend(store_full);
    findings
}

/// Reads what the store says about itself through `Store`'s URI and returns its
/// `(quick, full)` findings. The connection closes before this returns so that
/// `Store` re-checks the store afterwards with nothing of ours holding it open;
/// if that re-check finds a holder or a changed file, `Store` discards both lists.
fn read_store(uri: &str, store_path: &Path, mode: Mode) -> (Vec<Finding>, Vec<Finding>) {
    // Checked before opening SQLite: closing a separate file descriptor would
    // also release this process's POSIX locks on the store.
    if !has_sqlite_header(store_path) {
        return (vec![store_unreadable_finding()], Vec::new());
    }

    let opened = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .and_then(|connection| {
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        connection.execute_batch(READ_PRAGMAS)?;
        Ok(connection)
    });
    let Ok(connection) = opened else {
        return (vec![store_unreadable_finding()], Vec::new());
    };
    let Ok(schema) = store::check_store_schema(&connection) else {
        drop(connection);
        return (vec![store_unreadable_finding()], Vec::new());
    };

    let mut quick = Vec::new();
    if !schema.can_serve() {
        quick.push(no_fix_finding(
            "store.newer_than_program",
            Severity::Error,
            STORE_NEWER_SUMMARY,
            vec![
                evidence(
                    "store_version",
                    EvidenceValue::Version(schema.migrated.recorded.to_string()),
                ),
                evidence(
                    "build_version",
                    EvidenceValue::Version(STORE_SCHEMA_VERSION.to_string()),
                ),
            ],
            cortexkit_store::causes::database_newer("callosum"),
        ));
    }

    let mut full = Vec::new();
    if mode == Mode::Full {
        full.extend(integrity_finding(integrity_failed(&connection)));
        // A newer schema may have changed the audit tables. This build can
        // verify only the schema it knows, while SQLite's integrity check
        // remains meaningful for either version.
        if schema.can_serve() {
            match store::verify_audit_chain_connection(&connection) {
                Ok(AuditChainState::BrokenAt { row_id }) => {
                    let audit_evidence = u64::try_from(row_id).map_or_else(
                        |_| Vec::new(),
                        |row| numeric_evidence("row_id", EvidenceValue::Count(row)),
                    );
                    full.push(no_fix_finding(
                        "audit.chain_broken",
                        Severity::Error,
                        AUDIT_CHAIN_BROKEN_SUMMARY,
                        audit_evidence,
                        causes::history_broken(),
                    ));
                }
                Ok(_) => {}
                Err(_) => full.push(no_fix_finding(
                    "audit.chain_unchecked",
                    Severity::Warning,
                    AUDIT_CHECK_UNAVAILABLE,
                    Vec::new(),
                    causes::check_unfinished(),
                )),
            }
        }
    }
    drop(connection);
    (quick, full)
}

fn check_non_store_findings(paths: &DoctorPaths, store_exists: bool, findings: &mut Vec<Finding>) {
    match fs::symlink_metadata(&paths.retirements) {
        Ok(metadata) if !metadata.is_file() => findings.push(no_fix_finding(
            "retirements.journal_unreadable",
            Severity::Error,
            RETIREMENTS_UNREADABLE_SUMMARY,
            Vec::new(),
            causes::unpaired_record_damaged(),
        )),
        Ok(_) => match fs::read(&paths.retirements) {
            Ok(raw) => {
                if let Err(error) = store::parse_roster_retirement_journal(&raw) {
                    let evidence = journal_error_line(&raw, &error.to_string())
                        .map_or_else(Vec::new, |line| {
                            numeric_evidence("line", EvidenceValue::Count(line))
                        });
                    findings.push(no_fix_finding(
                        "retirements.journal_unreadable",
                        Severity::Error,
                        RETIREMENTS_UNREADABLE_SUMMARY,
                        evidence,
                        causes::unpaired_record_damaged(),
                    ));
                }
            }
            Err(_) => findings.push(no_fix_finding(
                "retirements.journal_unreadable",
                Severity::Error,
                RETIREMENTS_UNREADABLE_SUMMARY,
                Vec::new(),
                causes::unpaired_record_damaged(),
            )),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => findings.push(no_fix_finding(
            "retirements.journal_unreadable",
            Severity::Error,
            RETIREMENTS_UNREADABLE_SUMMARY,
            Vec::new(),
            causes::unpaired_record_damaged(),
        )),
    }

    if store_exists && !catalog_is_current(&paths.catalog) {
        findings.push(no_fix_finding(
            ENGRAM_CATALOG_ID,
            Severity::Warning,
            ENGRAM_CATALOG_STALE_SUMMARY,
            Vec::new(),
            causes::backup_list_old(),
        ));
    }
}

fn regular_file_len(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
}

/// Read the complete SQLite header, including the `user_version` bytes at
/// 60–63. A zero-length file is accepted by SQLite as an empty database, so
/// check the header bytes explicitly. Callosum's serving schema version is
/// recorded in its schema table and is read through the read-only connection.
fn has_sqlite_header(path: &Path) -> bool {
    let mut header = [0_u8; 100];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header[..16] == b"SQLite format 3\0"[..]
}

fn store_unreadable_finding() -> Finding {
    repair::finding(repair::UNREADABLE, STORE_UNREADABLE_SUMMARY)
}

fn catalog_is_current(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
        && fs::read(path).is_ok_and(|bytes| bytes == store::ENGRAM_CATALOG_BYTES.as_bytes())
}

fn journal_error_line(raw: &[u8], message: &str) -> Option<u64> {
    const PREFIX: &str = "roster retirement journal line ";
    if let Some(start) = message.find(PREFIX).map(|at| at + PREFIX.len()) {
        let digits = message[start..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        if digits > 0 {
            return message[start..start + digits].parse().ok();
        }
    }
    std::str::from_utf8(raw).err().map(|error| {
        raw[..error.valid_up_to()]
            .iter()
            .filter(|byte| **byte == b'\n')
            .count() as u64
            + 1
    })
}

/// Some damage makes SQLite end the check with an error instead of naming it in a row.
fn integrity_failed(connection: &Connection) -> rusqlite::Result<bool> {
    match integrity_rows_failed(connection) {
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
            ) =>
        {
            Ok(true)
        }
        result => result,
    }
}

fn integrity_rows_failed(connection: &Connection) -> rusqlite::Result<bool> {
    let rows: Vec<String> = {
        let mut statement = connection.prepare("PRAGMA integrity_check")?;
        let rows = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    if rows.is_empty() {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(rows.iter().any(|row| row != "ok"))
}

fn integrity_finding(result: rusqlite::Result<bool>) -> Option<Finding> {
    match result {
        Ok(false) => None,
        Ok(true) => Some(repair::finding(repair::CORRUPT, STORE_CORRUPT_SUMMARY)),
        Err(_) => Some(no_fix_finding(
            "store.integrity_unchecked",
            Severity::Warning,
            STORE_CHECK_UNAVAILABLE,
            Vec::new(),
            causes::check_unfinished(),
        )),
    }
}

fn finding_id(id: &str) -> FindingId {
    FindingId::new(id).expect("the static finding id is valid")
}

fn evidence(name: &str, value: EvidenceValue) -> Evidence {
    Evidence::new(name, value).expect("static evidence names and values are valid")
}

/// Corrupt or sparse files can hold numbers the wire's safe-integer range
/// cannot represent. Omit only that evidence value; never crash the check.
fn numeric_evidence(name: &str, value: EvidenceValue) -> Vec<Evidence> {
    Evidence::new(name, value).ok().into_iter().collect()
}

/// `cause` says the same as `summary`, for an app that speaks the person's language.
fn no_fix_finding(
    id: &str,
    severity: Severity,
    summary: &str,
    evidence: Vec<Evidence>,
    cause: Cause,
) -> Finding {
    Finding::new(
        finding_id(id),
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
    .and_then(|finding| finding.with_causes(vec![cause]))
    .expect("the static finding is valid")
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
mod tests;
