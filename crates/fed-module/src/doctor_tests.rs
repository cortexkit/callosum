use super::*;
use crate::store::{AuditEvent, FedStore, TestDir};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

struct Fixture {
    _temp: TestDir,
    data_home: PathBuf,
    paths: DoctorPaths,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let temp = TestDir::new(&format!("callosum-doctor-{label}"));
        let data_home = temp.to_path_buf();
        let paths = DoctorPaths::new(&data_home);
        fs::create_dir_all(&paths.module_dir).unwrap();
        Self {
            _temp: temp,
            data_home,
            paths,
        }
    }

    fn migrated(label: &str) -> Self {
        let fixture = Self::new(label);
        drop(FedStore::open(&descriptor(&fixture.paths.store)).unwrap());
        store::ensure_engram_catalog(&fixture.paths.module_dir).unwrap();
        fixture
    }

    fn check(&self, mode: Mode) -> Vec<Finding> {
        check_at(&self.data_home, mode)
    }
}

fn descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".to_owned(),
        storage_namespace: "default".to_owned(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

fn finding<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
    let matches: Vec<_> = findings
        .iter()
        .filter(|finding| finding.id().as_str() == id)
        .collect();
    assert_eq!(matches.len(), 1, "expected one {id}: {findings:?}");
    matches[0]
}

fn ids(findings: &[Finding]) -> Vec<&str> {
    findings
        .iter()
        .map(|finding| finding.id().as_str())
        .collect()
}

fn evidence_value<'a>(finding: &'a Finding, name: &str) -> &'a EvidenceValue {
    finding
        .evidence()
        .iter()
        .find(|evidence| evidence.name() == name)
        .unwrap_or_else(|| panic!("missing evidence {name}: {finding:?}"))
        .value()
}

#[test]
fn fresh_install_has_no_findings() {
    let fixture = Fixture::new("fresh");
    assert!(fixture.check(Mode::Quick).is_empty());
    assert!(fixture.check(Mode::Full).is_empty());
}

#[test]
fn store_sidecars_without_a_store_are_not_a_fault() {
    let fixture = Fixture::new("sidecars-without-store");
    let wal = File::create(&fixture.paths.wal).unwrap();
    wal.set_len(WAL_LARGE_THRESHOLD_BYTES).unwrap();
    assert!(fixture.check(Mode::Quick).is_empty());
}

#[test]
fn unreadable_store_is_reported_only_when_the_header_is_not_sqlite() {
    let fixture = Fixture::migrated("unreadable");
    fs::write(&fixture.paths.store, b"not a sqlite store").unwrap();
    assert_eq!(ids(&fixture.check(Mode::Quick)), vec!["store.unreadable"]);

    let valid = Fixture::migrated("readable");
    assert!(valid.check(Mode::Quick).is_empty());
}

#[test]
fn sidecars_suppress_all_sqlite_opens_and_deep_findings() {
    let fixture = Fixture::migrated("in-use");
    fs::write(&fixture.paths.wal, b"active").unwrap();
    fs::write(&fixture.paths.shm, b"active").unwrap();
    // A bad header and an inserted future schema would both be observed if the
    // doctor incorrectly opened the database after seeing the sidecars.
    fs::write(&fixture.paths.store, b"not a sqlite store").unwrap();

    assert_eq!(ids(&fixture.check(Mode::Quick)), vec!["store.in_use"]);
    assert_eq!(ids(&fixture.check(Mode::Full)), vec!["store.in_use"]);
}

#[test]
fn newer_fed_schema_reports_store_and_build_versions() {
    let fixture = Fixture::migrated("newer-schema");
    let store_version = STORE_SCHEMA_VERSION as u32 + 1;
    Connection::open(&fixture.paths.store)
        .unwrap()
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES ('fed', ?1, 0)",
            [store_version],
        )
        .unwrap();

    let findings = fixture.check(Mode::Quick);
    assert_eq!(ids(&findings), vec!["store.newer_than_program"]);
    let finding = finding(&findings, "store.newer_than_program");
    assert_eq!(finding.severity(), Severity::Error);
    assert_eq!(
        evidence_value(finding, "store_version"),
        &EvidenceValue::Version(store_version.to_string())
    );
    assert_eq!(
        evidence_value(finding, "build_version"),
        &EvidenceValue::Version(STORE_SCHEMA_VERSION.to_string())
    );
}

#[test]
fn large_wal_uses_metadata_and_small_wal_does_not_trigger() {
    let large = Fixture::migrated("large-wal");
    let wal = File::create(&large.paths.wal).unwrap();
    wal.set_len(WAL_LARGE_THRESHOLD_BYTES).unwrap();
    drop(wal);
    let findings = large.check(Mode::Quick);
    assert_eq!(ids(&findings), vec!["store.in_use", "store.wal_large"]);
    assert_eq!(
        evidence_value(finding(&findings, "store.wal_large"), "wal_bytes"),
        &EvidenceValue::Bytes(WAL_LARGE_THRESHOLD_BYTES)
    );

    let small = Fixture::migrated("small-wal");
    fs::write(&small.paths.wal, b"small").unwrap();
    assert_eq!(ids(&small.check(Mode::Quick)), vec!["store.in_use"]);
}

#[test]
fn malformed_retirement_journal_names_the_first_bad_complete_line() {
    let fixture = Fixture::migrated("bad-journal");
    let peer = "42".repeat(32);
    let valid = format!(
        "{{\"peer_pubkey_hex\":\"{peer}\",\"roster_version_retired\":1,\"retired_at_ms\":1}}\n"
    );
    fs::write(&fixture.paths.retirements, format!("{valid}{{not json}}\n")).unwrap();

    let findings = fixture.check(Mode::Quick);
    assert_eq!(ids(&findings), vec!["retirements.journal_unreadable"]);
    assert_eq!(
        evidence_value(finding(&findings, "retirements.journal_unreadable"), "line"),
        &EvidenceValue::Count(2)
    );

    // An invalid unterminated append is the parser's deliberately ignored
    // crash tail, not a damaged complete record.
    fs::write(&fixture.paths.retirements, valid).unwrap();
    let mut journal = fs::OpenOptions::new()
        .append(true)
        .open(&fixture.paths.retirements)
        .unwrap();
    std::io::Write::write_all(&mut journal, b"{not json}").unwrap();
    drop(journal);
    assert!(fixture.check(Mode::Quick).is_empty());
}

#[test]
fn non_regular_retirement_journal_is_unreadable() {
    let fixture = Fixture::migrated("journal-directory");
    fs::remove_file(&fixture.paths.retirements).unwrap();
    fs::create_dir(&fixture.paths.retirements).unwrap();
    assert_eq!(
        ids(&fixture.check(Mode::Quick)),
        vec!["retirements.journal_unreadable"]
    );
}

#[test]
fn catalog_fix_rewrites_atomically_and_a_second_apply_is_a_no_op() {
    let fixture = Fixture::migrated("catalog-fix");
    fs::remove_file(&fixture.paths.catalog).unwrap();
    let findings = fixture.check(Mode::Quick);
    assert_eq!(ids(&findings), vec![ENGRAM_CATALOG_ID]);
    let catalog = finding(&findings, ENGRAM_CATALOG_ID);
    assert_eq!(catalog.severity(), Severity::Warning);
    assert_eq!(catalog.fix().class(), cortexkit_doctor::FixClass::Safe);
    assert!(!catalog.fix().needs_stop());
    assert_eq!(
        catalog.fix().plan().unwrap().steps(),
        &[ENGRAM_CATALOG_FIX_STEP.to_owned()]
    );

    assert_eq!(apply_catalog_fix_at(&fixture.data_home), Ok(true));
    assert_eq!(
        fs::read(&fixture.paths.catalog).unwrap(),
        store::ENGRAM_CATALOG_BYTES.as_bytes()
    );
    let first_bytes = fs::read(&fixture.paths.catalog).unwrap();
    assert_eq!(apply_catalog_fix_at(&fixture.data_home), Ok(false));
    assert_eq!(fs::read(&fixture.paths.catalog).unwrap(), first_bytes);
    assert!(fixture.check(Mode::Quick).is_empty());
}

#[test]
fn stale_catalog_is_also_reported_when_its_bytes_differ() {
    let fixture = Fixture::migrated("stale-catalog");
    fs::write(&fixture.paths.catalog, b"{}\n").unwrap();
    assert_eq!(ids(&fixture.check(Mode::Quick)), vec![ENGRAM_CATALOG_ID]);
}

#[test]
fn full_check_reports_sqlite_integrity_damage() {
    let fixture = Fixture::migrated("integrity");
    let connection = Connection::open(&fixture.paths.store).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE doctor_payload(payload TEXT);
             WITH RECURSIVE n(value) AS (
                 VALUES(1) UNION ALL SELECT value + 1 FROM n WHERE value < 200
             )
             INSERT INTO doctor_payload
             SELECT printf('%0512d', value) FROM n;",
        )
        .unwrap();
    let page_size: i64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    let payload_leaf: i64 = connection
        .query_row(
            "SELECT pageno FROM dbstat
             WHERE name = 'doctor_payload' AND pagetype = 'leaf' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(connection);

    // Preserve the SQLite header and schema tables. Damage one payload leaf so
    // the integrity checker, rather than the header probe, must observe it.
    let mut store = fs::OpenOptions::new()
        .write(true)
        .open(&fixture.paths.store)
        .unwrap();
    std::io::Seek::seek(
        &mut store,
        std::io::SeekFrom::Start(u64::try_from((payload_leaf - 1) * page_size).unwrap()),
    )
    .unwrap();
    std::io::Write::write_all(&mut store, &[0xff; 32]).unwrap();
    drop(store);

    let findings = fixture.check(Mode::Full);
    assert!(
        ids(&findings).contains(&"store.corrupt"),
        "integrity damage must be reported: {findings:?}"
    );
    assert!(!ids(&fixture.check(Mode::Quick)).contains(&"store.corrupt"));
}

#[test]
fn full_check_reports_the_first_broken_audit_row() {
    let fixture = Fixture::migrated("audit-break");
    let store = FedStore::open(&descriptor(&fixture.paths.store)).unwrap();
    store
        .append_audit(&AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "peer".to_owned(),
            incarnation: "incarnation".to_owned(),
            seq: 1,
            module: "callosum".to_owned(),
            tool: "before".to_owned(),
            decision: "allowed".to_owned(),
            outcome: Some("ok".to_owned()),
            duration_ms: Some(1),
            detail: None,
        })
        .unwrap();
    drop(store);
    Connection::open(&fixture.paths.store)
        .unwrap()
        .execute("UPDATE fed_audit SET tool = 'after' WHERE row_id = 1", [])
        .unwrap();

    let findings = fixture.check(Mode::Full);
    assert_eq!(ids(&findings), vec!["audit.chain_broken"]);
    assert_eq!(
        evidence_value(finding(&findings, "audit.chain_broken"), "row_id"),
        &EvidenceValue::Count(1)
    );
    assert!(!ids(&fixture.check(Mode::Quick)).contains(&"audit.chain_broken"));
}

#[test]
fn check_does_not_change_the_store_or_create_sidecars() {
    let fixture = Fixture::migrated("read-only");
    fs::remove_file(&fixture.paths.catalog).unwrap();
    let store_before = fs::read(&fixture.paths.store).unwrap();
    let journal_before = fs::read(&fixture.paths.retirements).unwrap();

    assert_eq!(ids(&fixture.check(Mode::Quick)), vec![ENGRAM_CATALOG_ID]);
    assert_eq!(ids(&fixture.check(Mode::Full)), vec![ENGRAM_CATALOG_ID]);

    assert_eq!(fs::read(&fixture.paths.store).unwrap(), store_before);
    assert_eq!(
        fs::read(&fixture.paths.retirements).unwrap(),
        journal_before
    );
    assert!(!fixture.paths.wal.exists());
    assert!(!fixture.paths.shm.exists());
    assert!(!fixture.paths.catalog.exists());
}

#[test]
fn catalog_apply_refuses_a_held_store_lease_without_writing() {
    let fixture = Fixture::migrated("catalog-locked");
    fs::remove_file(&fixture.paths.catalog).unwrap();
    let held = acquire_catalog_lease(&fixture.paths).unwrap();
    assert_eq!(
        apply_catalog_fix_at(&fixture.data_home),
        Err(CatalogApplyError::FilesInUse)
    );
    assert!(!fixture.paths.catalog.exists());
    drop(held);
}

#[test]
fn sqlite_uri_escapes_path_delimiters() {
    let fixture = Fixture::migrated("uri space#%");
    assert!(fixture.check(Mode::Full).is_empty());
}

#[test]
fn summaries_fit_the_wire_limit() {
    for summary in [
        STORE_IN_USE_SUMMARY,
        STORE_UNREADABLE_SUMMARY,
        STORE_NEWER_SUMMARY,
        STORE_WAL_LARGE_SUMMARY,
        RETIREMENTS_UNREADABLE_SUMMARY,
        ENGRAM_CATALOG_STALE_SUMMARY,
        STORE_CORRUPT_SUMMARY,
        AUDIT_CHAIN_BROKEN_SUMMARY,
        ENGRAM_CATALOG_FIX_STEP,
    ] {
        assert!((1..=200).contains(&summary.chars().count()), "{summary}");
        assert!(!summary.chars().any(|character| {
            matches!(character, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}')
        }));
    }
}

#[test]
fn doctor_manifest_is_fresh() {
    let metadata = cortexkit_log_manifest::ManifestMetadata::new(
        cortexkit_doctor::ModuleId::new("callosum").unwrap(),
        "https://github.com/cortexkit/callosum",
        vec![cortexkit_doctor::LogSource::new("logs/*.log").unwrap()],
    );
    let (generated, _diagnostics) =
        cortexkit_log_manifest::generate(env!("CARGO_MANIFEST_DIR"), &metadata).unwrap();
    let expected = generated.to_canonical_bytes().unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("doctor-manifest.json");
    if std::env::var_os("CK_CALLOSUM_WRITE_DOCTOR_MANIFEST").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        fs::write(&path, &expected).unwrap();
    }
    let checked_in = fs::read(&path).unwrap();
    assert_eq!(
        checked_in, expected,
        "doctor-manifest.json is stale; regenerate it with \
         CK_CALLOSUM_WRITE_DOCTOR_MANIFEST=1 cargo test --locked -p fed-module --lib \
         doctor::tests::doctor_manifest_is_fresh -- --exact"
    );
}
