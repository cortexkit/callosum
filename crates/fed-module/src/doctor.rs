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
    module::{self, CheckError, FixOutcome, FixRefusal, PreflightError},
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, Severity,
};
use cortexkit_lease::{FileLeaseStore, LeaseError, LeaseKey, LeaseStore};
use rusqlite::{Connection, OpenFlags};

use crate::store::{self, AuditChainState, STORE_SCHEMA_VERSION};

const STORE_IN_USE_SUMMARY: &str = "Connected Devices' store is in use, so this check skipped it.";
const STORE_UNREADABLE_SUMMARY: &str = "Connected Devices' store can't be read, so it won't start. Restore Connected Devices from Backup & Restore in Alfonso Desktop.";
const STORE_NEWER_SUMMARY: &str = "Connected Devices' store was upgraded by a newer version, so this version won't start on it. Run `ck upgrade` to install the newest release.";
const STORE_WAL_LARGE_SUMMARY: &str = "Connected Devices' store has a write-ahead log over 256 MiB. Restart it with `ck module restart callosum` to shrink it.";
const RETIREMENTS_UNREADABLE_SUMMARY: &str = "Connected Devices' record of removed devices is damaged, so restoring paired devices from a backup will fail. Send a doctor report so it can be repaired.";
const ENGRAM_CATALOG_STALE_SUMMARY: &str = "Connected Devices' backup description file is missing or out of date, so backups may leave out its paired devices.";
const STORE_CORRUPT_SUMMARY: &str = "Connected Devices' store failed its integrity check. Restore Connected Devices from Backup & Restore in Alfonso Desktop.";
const AUDIT_CHAIN_BROKEN_SUMMARY: &str =
    "Connected Devices' audit log has a break in its tamper-evident chain. Send a doctor report.";
const ENGRAM_CATALOG_FIX_STEP: &str =
    "Write the backup description file again from this version of Connected Devices.";

const ENGRAM_CATALOG_ID: &str = "engram_catalog.stale";
const WAL_LARGE_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
const CATALOG_FIX_TIMEOUT_MS: u64 = 10_000;
const DOCTOR_MANIFEST: &str = include_str!("../doctor-manifest.json");

/// Run a doctor invocation. The binary calls this before every normal
/// initialization step because the helper takes over stdout for the document.
pub fn run(args: &[OsString]) -> ExitCode {
    #[cfg(feature = "fault-hooks")]
    if let Some(exit) = run_with_conformance_presence(args) {
        return exit;
    }
    module::run(args, check, preflight, apply_fix, DOCTOR_MANIFEST)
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
        preflight,
        apply_fix,
        DOCTOR_MANIFEST,
        hooks,
    ))
}

fn check(mode: Mode) -> Result<Vec<Finding>, CheckError> {
    Ok(check_at(
        &PathBuf::from(cortexkit_store_types::resolve_data_home()),
        mode,
    ))
}

struct DoctorPaths {
    module_dir: PathBuf,
    store: PathBuf,
    wal: PathBuf,
    shm: PathBuf,
    retirements: PathBuf,
    catalog: PathBuf,
}

impl DoctorPaths {
    fn new(data_home: &Path) -> Self {
        let module_dir = data_home.join("cortexkit").join("callosum");
        let store = module_dir.join("store.db");
        Self {
            wal: module_dir.join("store.db-wal"),
            shm: module_dir.join("store.db-shm"),
            retirements: module_dir.join(store::ROSTER_RETIREMENTS_JOURNAL),
            catalog: module_dir.join(store::ENGRAM_CATALOG),
            store,
            module_dir,
        }
    }
}

fn check_at(data_home: &Path, mode: Mode) -> Vec<Finding> {
    let paths = DoctorPaths::new(data_home);
    let mut findings = Vec::new();
    let store_metadata = match fs::symlink_metadata(&paths.store) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            findings.push(no_fix_finding(
                "store.unreadable",
                Severity::Error,
                STORE_UNREADABLE_SUMMARY,
                Vec::new(),
            ));
            check_non_store_findings(&paths, true, &mut findings);
            return findings;
        }
    };

    let Some(store_metadata) = store_metadata else {
        check_non_store_findings(&paths, false, &mut findings);
        return findings;
    };

    let in_use = sidecar_present(&paths.wal) || sidecar_present(&paths.shm);
    if in_use {
        findings.push(no_fix_finding(
            "store.in_use",
            Severity::Info,
            STORE_IN_USE_SUMMARY,
            Vec::new(),
        ));
    }

    let mut connection = None;
    let mut store_version = None;
    if !in_use {
        if !store_metadata.is_file() || !has_sqlite_header(&paths.store) {
            findings.push(no_fix_finding(
                "store.unreadable",
                Severity::Error,
                STORE_UNREADABLE_SUMMARY,
                Vec::new(),
            ));
        } else {
            match open_immutable(&paths.store) {
                Ok(opened) => match store::current_schema_version(&opened) {
                    Ok(version) => {
                        store_version = Some(version);
                        if version as usize > STORE_SCHEMA_VERSION {
                            findings.push(no_fix_finding(
                                "store.newer_than_program",
                                Severity::Error,
                                STORE_NEWER_SUMMARY,
                                vec![
                                    evidence(
                                        "store_version",
                                        EvidenceValue::Version(version.to_string()),
                                    ),
                                    evidence(
                                        "build_version",
                                        EvidenceValue::Version(STORE_SCHEMA_VERSION.to_string()),
                                    ),
                                ],
                            ));
                        }
                        connection = Some(opened);
                    }
                    Err(_) => findings.push(no_fix_finding(
                        "store.unreadable",
                        Severity::Error,
                        STORE_UNREADABLE_SUMMARY,
                        Vec::new(),
                    )),
                },
                Err(_) => findings.push(no_fix_finding(
                    "store.unreadable",
                    Severity::Error,
                    STORE_UNREADABLE_SUMMARY,
                    Vec::new(),
                )),
            }
        }
    }

    if let Some(wal_bytes) =
        regular_file_len(&paths.wal).filter(|bytes| *bytes >= WAL_LARGE_THRESHOLD_BYTES)
    {
        findings.push(no_fix_finding(
            "store.wal_large",
            Severity::Warning,
            STORE_WAL_LARGE_SUMMARY,
            numeric_evidence("wal_bytes", EvidenceValue::Bytes(wal_bytes)),
        ));
    }

    check_non_store_findings(&paths, true, &mut findings);

    if mode == Mode::Full {
        if let Some(connection) = connection {
            if integrity_failed(&connection) {
                findings.push(no_fix_finding(
                    "store.corrupt",
                    Severity::Error,
                    STORE_CORRUPT_SUMMARY,
                    Vec::new(),
                ));
            }
            // A newer schema may have changed the audit tables. This build can
            // verify only the schema it knows, while SQLite's integrity check
            // remains meaningful for either version.
            if store_version.is_some_and(|version| version as usize <= STORE_SCHEMA_VERSION) {
                match store::verify_audit_chain_connection(&connection) {
                    Ok(AuditChainState::BrokenAt { row_id }) => {
                        let audit_evidence = u64::try_from(row_id).map_or_else(
                            |_| Vec::new(),
                            |row| numeric_evidence("row_id", EvidenceValue::Count(row)),
                        );
                        findings.push(no_fix_finding(
                            "audit.chain_broken",
                            Severity::Error,
                            AUDIT_CHAIN_BROKEN_SUMMARY,
                            audit_evidence,
                        ));
                    }
                    Ok(_) => {}
                    Err(_) => findings.push(no_fix_finding(
                        "audit.chain_broken",
                        Severity::Error,
                        AUDIT_CHAIN_BROKEN_SUMMARY,
                        Vec::new(),
                    )),
                }
            }
        }
    }

    findings
}

fn check_non_store_findings(paths: &DoctorPaths, store_exists: bool, findings: &mut Vec<Finding>) {
    match fs::symlink_metadata(&paths.retirements) {
        Ok(metadata) if !metadata.is_file() => findings.push(no_fix_finding(
            "retirements.journal_unreadable",
            Severity::Error,
            RETIREMENTS_UNREADABLE_SUMMARY,
            Vec::new(),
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
                    ));
                }
            }
            Err(_) => findings.push(no_fix_finding(
                "retirements.journal_unreadable",
                Severity::Error,
                RETIREMENTS_UNREADABLE_SUMMARY,
                Vec::new(),
            )),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => findings.push(no_fix_finding(
            "retirements.journal_unreadable",
            Severity::Error,
            RETIREMENTS_UNREADABLE_SUMMARY,
            Vec::new(),
        )),
    }

    if store_exists && !catalog_is_current(&paths.catalog) {
        let id = finding_id(ENGRAM_CATALOG_ID);
        let fix = Fix::safe(
            &id,
            false,
            vec![ENGRAM_CATALOG_FIX_STEP.to_owned()],
            CATALOG_FIX_TIMEOUT_MS,
        )
        .expect("the static catalog fix plan is valid");
        findings.push(
            Finding::new(
                id,
                Severity::Warning,
                ENGRAM_CATALOG_STALE_SUMMARY,
                Vec::new(),
                fix,
            )
            .expect("the static catalog finding is valid"),
        );
    }
}

fn sidecar_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        // An inaccessible sidecar cannot prove that opening SQLite is safe.
        Err(_) => true,
    }
}

fn regular_file_len(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
}

/// Read the complete SQLite header, including the `user_version` bytes at
/// 60–63. Callosum's serving schema version is instead recorded in its schema
/// table and is read through the immutable connection.
fn has_sqlite_header(path: &Path) -> bool {
    let mut header = [0_u8; 100];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header[..16] == b"SQLite format 3\0"[..]
}

/// SQLite URI escaping keeps query delimiters in real paths from changing the
/// immutable flag. Encoded paths also work for Windows drive letters and for
/// Unix names that are not UTF-8.
fn open_immutable(path: &Path) -> rusqlite::Result<Connection> {
    use std::fmt::Write as _;

    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'.' | b'_' | b'-') {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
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

fn integrity_failed(connection: &Connection) -> bool {
    let result = (|| -> rusqlite::Result<Vec<String>> {
        let mut statement = connection.prepare("PRAGMA integrity_check")?;
        let rows = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })();
    result.map_or(true, |rows| {
        rows.is_empty() || rows.iter().any(|row| row != "ok")
    })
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

fn no_fix_finding(id: &str, severity: Severity, summary: &str, evidence: Vec<Evidence>) -> Finding {
    Finding::new(
        finding_id(id),
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
    .expect("the static finding is valid")
}

fn preflight(finding: &Finding) -> Result<(), PreflightError> {
    if finding.id().as_str() != ENGRAM_CATALOG_ID {
        return Err(PreflightError::Failed);
    }
    // Taking the file lease advances its writer epoch. That belongs to the
    // apply, not to a preflight whose confirmation may still be refused.
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum CatalogApplyError {
    PlanChanged,
    FilesInUse,
    LockFailed,
    WriteFailed,
}

fn apply_fix(finding: Finding) -> FixOutcome {
    if finding.id().as_str() != ENGRAM_CATALOG_ID {
        return FixOutcome::failed("unknown_finding", Vec::new())
            .expect("the static fix failure is valid");
    }
    let data_home = PathBuf::from(cortexkit_store_types::resolve_data_home());
    match apply_catalog_fix_at(&data_home) {
        Ok(_) => FixOutcome::fixed(Vec::new()).expect("empty fix evidence is valid"),
        Err(CatalogApplyError::PlanChanged) => FixOutcome::refused(FixRefusal::PlanChanged),
        Err(CatalogApplyError::FilesInUse) => FixOutcome::refused(FixRefusal::FilesInUse),
        Err(CatalogApplyError::LockFailed) => FixOutcome::failed("catalog_lock_failed", Vec::new())
            .expect("the static fix failure is valid"),
        Err(CatalogApplyError::WriteFailed) => {
            FixOutcome::failed("catalog_write_failed", Vec::new())
                .expect("the static fix failure is valid")
        }
    }
}

/// Rewrite the generated backup catalog while holding the same exclusive store
/// lease as normal module startup. The second staleness check and the shared
/// atomic writer both run under that lease; an already-current file is a no-op.
fn apply_catalog_fix_at(data_home: &Path) -> Result<bool, CatalogApplyError> {
    let paths = DoctorPaths::new(data_home);
    if !paths.store.is_file() {
        return Err(CatalogApplyError::PlanChanged);
    }
    if catalog_is_current(&paths.catalog) {
        return Ok(false);
    }
    let _lease = acquire_catalog_lease(&paths)?;
    if !paths.store.is_file() {
        return Err(CatalogApplyError::PlanChanged);
    }
    if catalog_is_current(&paths.catalog) {
        return Ok(false);
    }
    store::ensure_engram_catalog(&paths.module_dir).map_err(|_| CatalogApplyError::WriteFailed)
}

fn acquire_catalog_lease(
    paths: &DoctorPaths,
) -> Result<Box<dyn cortexkit_lease::LeaseHandle>, CatalogApplyError> {
    let key = LeaseKey::new("callosum", "sqlite", "default");
    FileLeaseStore::new(&paths.module_dir)
        .acquire(&key)
        .map_err(|error| match error {
            LeaseError::Held { .. } => CatalogApplyError::FilesInUse,
            LeaseError::Io(_) => CatalogApplyError::LockFailed,
        })
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
mod tests;
