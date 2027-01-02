use super::*;
use crate::store::{AuditEvent, FedStore, TestDir};
use cortexkit_store::repair::kit::{Damager, PageUse};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    time::SystemTime,
};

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
        fs::create_dir_all(paths.store.parent().unwrap()).unwrap();
        Self {
            _temp: temp,
            data_home,
            paths,
        }
    }

    fn migrated(label: &str) -> Self {
        let fixture = Self::new(label);
        drop(FedStore::open(&descriptor(&fixture.paths.store)).unwrap());
        store::ensure_engram_catalog(fixture.paths.store.parent().unwrap()).unwrap();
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

/// The ids of `findings`, each of which has to explain itself to an app, too.
fn ids(findings: &[Finding]) -> Vec<&str> {
    findings
        .iter()
        .map(|finding| {
            let id = finding.id().as_str();
            let [cause] = finding.causes() else {
                panic!("one cause for {id}: {finding:?}");
            };
            let expected = match id {
                "store.wal_large" => "store_log_large",
                "store.unreadable" | "store.corrupt" => "store_damaged",
                "store.newer_than_program" => "database_newer",
                "store.integrity_unchecked" | "audit.chain_unchecked" => "check_unfinished",
                "audit.chain_broken" => "history_broken",
                "retirements.journal_unreadable" => "unpaired_record_damaged",
                ENGRAM_CATALOG_ID => "backup_list_old",
                // The doctor library finds these and brings its own causes.
                "store.not_checked" | "store.in_use" => {
                    assert!(cause.code.starts_with("not_checked_"), "{cause:?}");
                    return id;
                }
                _ => panic!("no cause is known for {id}"),
            };
            assert_eq!(cause.code, expected, "{id}");
            id
        })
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

fn shm_path(store: &Path) -> PathBuf {
    let mut path = store.as_os_str().to_os_string();
    path.push("-shm");
    PathBuf::from(path)
}

/// Files and directories in `folder` with their bytes and modification times,
/// so a test can tell that a check created, removed or rewrote nothing.
/// Contents are `None` only where Windows refuses to read bytes that another
/// process holds a lock on.
fn folder_snapshot(folder: &Path) -> BTreeMap<PathBuf, (Option<SystemTime>, Option<Vec<u8>>)> {
    let mut paths: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.push(folder.to_path_buf());
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let metadata = fs::symlink_metadata(&path).unwrap();
            let contents = if metadata.is_dir() {
                Some(Vec::new())
            } else {
                match fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if cfg!(windows) && error.raw_os_error() == Some(33) => None,
                    Err(error) => panic!("{}: {error}", path.display()),
                }
            };
            (path, (metadata.modified().ok(), contents))
        })
        .collect()
}

const HOLDER_ROLE_ENV: &str = "CK_CALLOSUM_DOCTOR_HOLDER_ROLE";
const HOLDER_STORE_ENV: &str = "CK_CALLOSUM_DOCTOR_HOLDER_STORE";
const HOLDER_TEST_NAME: &str = "doctor::tests::doctor_store_holder_process";

fn holder_command(role: &str, store: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", HOLDER_TEST_NAME, "--nocapture"])
        .env(HOLDER_ROLE_ENV, role)
        .env(HOLDER_STORE_ENV, store);
    command
}

/// Runs a store holder in a separate process, because lock checks on Unix and
/// Windows do not report a lock that this same process holds.
struct HolderProcess {
    child: Child,
    // Kept open until after the child exits so it never sees a broken pipe.
    _stdout: std::process::ChildStdout,
}

impl HolderProcess {
    fn start(role: &str, store: &Path) -> Self {
        let mut child = holder_command(role, store)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line).unwrap();
            assert!(read > 0, "holder {role} exited before it became ready");
            // Skip the test harness's own stdout lines before our marker.
            if line.trim() == "ready" {
                break;
            }
        }
        Self {
            child,
            _stdout: reader.into_inner(),
        }
    }

    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(
            self.child.wait().unwrap().success(),
            "holder did not exit cleanly"
        );
    }
}

impl Drop for HolderProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts a process that opens the store in WAL mode, commits a row and exits
/// without closing its connection, leaving `-wal` and `-shm` behind with nobody
/// holding them.
fn leave_sidecars_from_exited_process(store: &Path) {
    let output = holder_command("exit-with-wal", store)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(
        output.status.success(),
        "exited-store child failed: {output:?}"
    );
}

/// Not a test of its own: other tests re-run this test binary as a child
/// process in the role named by `HOLDER_ROLE_ENV`.
#[test]
fn doctor_store_holder_process() {
    let Ok(role) = std::env::var(HOLDER_ROLE_ENV) else {
        return;
    };
    let store_path = PathBuf::from(std::env::var_os(HOLDER_STORE_ENV).unwrap());
    match role.as_str() {
        // Holds the module's exclusive lease and its store open.
        "module" => {
            let store = FedStore::open(&descriptor(&store_path)).unwrap();
            println!("ready");
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_line(&mut String::new()).unwrap();
            drop(store);
        }
        // A person with `sqlite3` or a backup: SQLite open, no module lease.
        "sqlite" => {
            let connection = Connection::open(&store_path).unwrap();
            connection
                .execute_batch("PRAGMA journal_mode=WAL; BEGIN IMMEDIATE;")
                .unwrap();
            println!("ready");
            std::io::stdout().flush().unwrap();
            std::io::stdin().read_line(&mut String::new()).unwrap();
            connection.execute_batch("ROLLBACK;").unwrap();
        }
        // Commits to `-wal` and exits without closing SQLite, so no clean-up
        // checkpoint or `-wal` removal runs.
        "exit-with-wal" => {
            let connection = Connection::open(&store_path).unwrap();
            connection
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE IF NOT EXISTS doctor_leftover_wal(value INTEGER);
                     INSERT INTO doctor_leftover_wal VALUES (1);",
                )
                .unwrap();
            std::process::exit(0);
        }
        _ => panic!("unknown holder role {role}"),
    }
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
fn leftover_sidecars_from_an_ended_process_do_not_hide_a_sound_store() {
    let fixture = Fixture::migrated("leftover-sound");
    leave_sidecars_from_exited_process(&fixture.paths.store);

    let wal_len = fs::metadata(&fixture.paths.wal).unwrap().len();
    assert!(wal_len > 0, "leftover -wal must hold committed frames");
    assert!(shm_path(&fixture.paths.store).exists());

    let module_dir = fixture.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);
    assert!(fixture.check(Mode::Quick).is_empty());
    assert!(fixture.check(Mode::Full).is_empty());
    assert_eq!(folder_snapshot(module_dir), before);
}

#[test]
fn leftover_sidecars_from_an_ended_process_do_not_hide_store_damage() {
    // Header damage is reported as `store.unreadable` in quick and full modes.
    // Leave sidecars behind first and keep the file over 512 bytes so `Store`
    // still hands out its log-reading URI rather than refusing on sizes.
    let header_damage = Fixture::migrated("leftover-header-damage");
    leave_sidecars_from_exited_process(&header_damage.paths.store);
    {
        use std::io::Seek as _;
        let mut store = fs::OpenOptions::new()
            .write(true)
            .open(&header_damage.paths.store)
            .unwrap();
        assert!(store.metadata().unwrap().len() >= 512);
        store.seek(std::io::SeekFrom::Start(0)).unwrap();
        std::io::Write::write_all(&mut store, b"not a sqlite store").unwrap();
    }

    assert!(fs::metadata(&header_damage.paths.wal).unwrap().len() > 0);
    assert!(shm_path(&header_damage.paths.store).exists());
    let module_dir = header_damage.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);

    let quick_with = header_damage.check(Mode::Quick);
    let full_with = header_damage.check(Mode::Full);
    assert_eq!(ids(&quick_with), vec!["store.unreadable"], "{quick_with:?}");
    assert_eq!(full_with, quick_with);
    assert_eq!(folder_snapshot(module_dir), before);

    fs::remove_file(&header_damage.paths.wal).unwrap();
    fs::remove_file(shm_path(&header_damage.paths.store)).unwrap();
    assert_eq!(header_damage.check(Mode::Quick), quick_with);
    assert_eq!(header_damage.check(Mode::Full), full_with);

    // Payload page damage keeps the schema readable and fails integrity_check.
    let page_damage = Fixture::migrated("leftover-payload-damage");
    let (page_size, payload_leaf) = {
        let connection = Connection::open(&page_damage.paths.store).unwrap();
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
        (page_size, payload_leaf)
    };
    {
        let mut store = fs::OpenOptions::new()
            .write(true)
            .open(&page_damage.paths.store)
            .unwrap();
        std::io::Seek::seek(
            &mut store,
            std::io::SeekFrom::Start(u64::try_from((payload_leaf - 1) * page_size).unwrap()),
        )
        .unwrap();
        std::io::Write::write_all(&mut store, &[0xff; 32]).unwrap();
    }

    let full_without = page_damage.check(Mode::Full);
    assert_eq!(
        ids(&full_without),
        vec!["store.corrupt"],
        "{full_without:?}"
    );

    leave_sidecars_from_exited_process(&page_damage.paths.store);
    assert!(fs::metadata(&page_damage.paths.wal).unwrap().len() > 0);
    assert!(shm_path(&page_damage.paths.store).exists());

    let module_dir = page_damage.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);
    assert_eq!(page_damage.check(Mode::Full), full_without);
    assert_eq!(folder_snapshot(module_dir), before);
}

#[test]
fn store_held_open_is_in_use_and_never_changed() {
    // Another process holding the module's store and its exclusive lease.
    let module_held = Fixture::migrated("held-by-module");
    let holder = HolderProcess::start("module", &module_held.paths.store);
    let module_dir = module_held.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = module_held.check(mode);
        assert_eq!(ids(&findings), vec!["store.in_use"], "{findings:?}");
        let store_in_use = finding(&findings, "store.in_use");
        assert_eq!(store_in_use.severity(), Severity::Info);
        assert_eq!(store_in_use.fix().class(), cortexkit_doctor::FixClass::None);
    }
    assert_eq!(folder_snapshot(module_dir), before);

    let marker = module_dir.join("store-damaged");
    fs::write(
        module_dir.join("store-instance.json"),
        r#"{"instances":["current"]}"#,
    )
    .unwrap();
    fs::write(&marker, r#"{"instance":"old","noted_at_ms":1}"#).unwrap();
    assert_eq!(ids(&module_held.check(Mode::Quick)), ["store.in_use"]);
    fs::write(&marker, r#"{"instance":"current","noted_at_ms":1}"#).unwrap();
    let offered = module_held.check(Mode::Quick);
    assert_eq!(ids(&offered), ["store.corrupt"]);
    assert_repair_offered(&offered[0]);
    assert_eq!(
        repair::apply_at(&module_held.paths.store, &mut |_| {}),
        cortexkit_doctor::module::FixOutcome::refused(
            cortexkit_doctor::module::FixRefusal::FilesInUse
        )
        .with_sentence("Connected Devices is still running. Stop it and try again.")
        .unwrap()
    );
    assert!(marker.exists());
    holder.stop();
    // The doctor rechecks the plan after stopping the module.
    assert_eq!(module_held.check(Mode::Quick), offered);
    store::write_startup_damage_notice(module_dir).unwrap();
    assert_eq!(module_held.check(Mode::Quick), offered);
    assert_eq!(
        repair::apply_at(&module_held.paths.store, &mut |_| {}),
        cortexkit_doctor::module::FixOutcome::fixed(Vec::new())
            .unwrap()
            .with_sentence("The database is in order. Nothing had to be repaired.")
            .unwrap()
    );
    assert!(!marker.exists());
    assert!(module_held.check(Mode::Full).is_empty());

    // Another process holding a SQLite connection open without the lease.
    let sqlite_held = Fixture::migrated("held-by-sqlite");
    let holder = HolderProcess::start("sqlite", &sqlite_held.paths.store);
    let module_dir = sqlite_held.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = sqlite_held.check(mode);
        assert_eq!(ids(&findings), vec!["store.in_use"], "{findings:?}");
        assert_eq!(
            finding(&findings, "store.in_use").severity(),
            Severity::Info
        );
    }
    assert_eq!(folder_snapshot(module_dir), before);
    holder.stop();
    assert!(!ids(&sqlite_held.check(Mode::Full)).contains(&"store.in_use"));
}

fn assert_repair_offered(finding: &Finding) {
    assert_eq!(finding.fix().class(), cortexkit_doctor::FixClass::Risky);
    assert!(finding.fix().needs_stop());
    assert_eq!(finding.fix().plan().unwrap().steps(), [
        "Build the database anew from what can still be read. The damaged one is kept for 30 days."
    ]);
    assert!(repair::preflight(finding).is_ok());
}

#[test]
fn doctor_repairs_an_audit_page_but_refuses_a_damaged_roster() {
    use crate::roster::{LocalTrust, RosterEntry};
    use cortexkit_doctor::module::FixOutcome;
    use fed_core::identity::DeviceKeypair;

    for table in ["fed_audit", "roster"] {
        let fixture = Fixture::migrated(table);
        let store = FedStore::open(&descriptor(&fixture.paths.store)).unwrap();
        let device = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(device, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let original_roster = store.roster_entries().unwrap();
        let rows: Vec<_> = (1..=192)
            .map(|seq| AuditEvent {
                ts_unix_ms: seq,
                peer_fingerprint: "peer".into(),
                incarnation: "incarnation".into(),
                seq,
                module: "notes".into(),
                tool: "write".into(),
                decision: "allowed".into(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .collect();
        store.append_audit_rows(&rows).unwrap();
        drop(store);

        let mut damager = Damager::new(&fixture.paths.store, 410).unwrap();
        let page = damager.any_page_of(table, PageUse::Leaf).unwrap();
        damager.noise(page).unwrap();
        assert_repair_offered(finding(&fixture.check(Mode::Full), repair::CORRUPT));
        let files = [
            &fixture.paths.store,
            &fixture.paths.wal,
            &shm_path(&fixture.paths.store),
        ];
        let before = files.map(|path| fs::read(path).ok());
        let mut steps = Vec::new();
        let outcome = repair::apply_at(&fixture.paths.store, &mut |step| steps.push(step.phase));
        if table == "fed_audit" {
            assert_eq!(outcome, FixOutcome::fixed(Vec::new()).unwrap()
                .with_sentence("Repaired. Your devices and what they may do are as before. The log of calls has a gap.").unwrap());
            assert!(steps.contains(&cortexkit_store::repair::RepairPhase::Exchanging));
            let store = FedStore::open(&descriptor(&fixture.paths.store)).unwrap();
            assert!(!original_roster.is_empty());
            assert_eq!(store.roster_entries().unwrap(), original_roster);
        } else {
            assert_eq!(outcome, FixOutcome::failed("promise_missing", Vec::new()).unwrap()
                .with_sentence("This database can't be repaired: a list of your paired devices or of removed ones is damaged. Nothing was changed. See https://docs.cortexkit.io/callosum/#repair-a-damaged-store").unwrap());
            assert_eq!(files.map(|path| fs::read(path).ok()), before);
        }
    }
}

#[test]
fn store_in_use_suppresses_schema_and_deep_findings() {
    let fixture = Fixture::migrated("in-use-suppresses-store");
    let store_version = STORE_SCHEMA_VERSION as u32 + 1;
    migrated_by_a_newer_program(&fixture, store_version, store_version);

    let holder = HolderProcess::start("sqlite", &fixture.paths.store);
    let module_dir = fixture.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);

    // The future schema row would be reported if the store were opened.
    assert_eq!(ids(&fixture.check(Mode::Quick)), vec!["store.in_use"]);
    assert_eq!(ids(&fixture.check(Mode::Full)), vec!["store.in_use"]);
    assert_eq!(folder_snapshot(module_dir), before);

    holder.stop();
    assert_eq!(
        ids(&fixture.check(Mode::Quick)),
        vec!["store.newer_than_program"]
    );
}

/// A newer program's bookkeeping: its last step, and the last one that a program has to know.
fn migrated_by_a_newer_program(fixture: &Fixture, version: u32, needed: u32) {
    let connection = Connection::open(&fixture.paths.store).unwrap();
    connection
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES ('fed', ?1, 0)",
            [version],
        )
        .unwrap();
    connection
        .execute(
            "UPDATE cortexkit_schema_needed SET version = ?1 WHERE namespace = 'fed'",
            [needed],
        )
        .unwrap();
}

#[test]
fn a_newer_store_that_this_program_can_use_is_checked_like_its_own() {
    let fixture = Fixture::migrated("newer-schema-served");
    let known = STORE_SCHEMA_VERSION as u32;
    migrated_by_a_newer_program(&fixture, known + 1, known);
    assert_eq!(ids(&fixture.check(Mode::Full)), Vec::<&str>::new());
}

#[test]
fn newer_fed_schema_reports_store_and_build_versions() {
    let fixture = Fixture::migrated("newer-schema");
    let store_version = STORE_SCHEMA_VERSION as u32 + 1;
    migrated_by_a_newer_program(&fixture, store_version, store_version);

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
    // Neither store has a `-shm` file, so a `-wal` with more than its header can't
    // be read without SQLite creating `-shm`: the store is `store.not_checked`,
    // while the size warning still comes from file metadata alone.
    let large = Fixture::migrated("large-wal");
    let wal = File::create(&large.paths.wal).unwrap();
    wal.set_len(WAL_LARGE_THRESHOLD_BYTES).unwrap();
    drop(wal);
    let findings = large.check(Mode::Quick);
    assert_eq!(ids(&findings), vec!["store.not_checked", "store.wal_large"]);
    assert_eq!(
        finding(&findings, "store.not_checked").severity(),
        Severity::Info
    );
    assert_eq!(
        evidence_value(finding(&findings, "store.wal_large"), "wal_bytes"),
        &EvidenceValue::Bytes(WAL_LARGE_THRESHOLD_BYTES)
    );

    let small = Fixture::migrated("small-wal");
    fs::write(&small.paths.wal, [0; 33]).unwrap();
    let findings = small.check(Mode::Quick);
    assert_eq!(ids(&findings), vec!["store.not_checked"]);
    assert_eq!(
        finding(&findings, "store.not_checked").severity(),
        Severity::Info
    );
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
fn missing_catalog_is_reported_without_a_fix() {
    let fixture = Fixture::migrated("missing-catalog");
    fs::remove_file(&fixture.paths.catalog).unwrap();
    let findings = fixture.check(Mode::Quick);
    assert_eq!(ids(&findings), vec![ENGRAM_CATALOG_ID]);
    let catalog = finding(&findings, ENGRAM_CATALOG_ID);
    assert_eq!(catalog.severity(), Severity::Warning);
    assert_eq!(catalog.fix().class(), cortexkit_doctor::FixClass::None);
    assert!(!catalog.fix().needs_stop());
    assert!(catalog.fix().plan().is_none());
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
fn an_unreadable_activity_log_is_not_reported_as_a_broken_chain() {
    let fixture = Fixture::migrated("audit-unreadable");
    assert!(ids(&fixture.check(Mode::Full)).is_empty());
    Connection::open(&fixture.paths.store)
        .unwrap()
        .execute("DROP TABLE fed_audit", [])
        .unwrap();
    let findings = fixture.check(Mode::Full);
    assert_eq!(ids(&findings), ["audit.chain_unchecked"]);
    assert_eq!(
        finding(&findings, "audit.chain_unchecked").severity(),
        Severity::Warning
    );
}

#[test]
fn doctor_reports_an_integrity_query_error_separately_from_a_failed_check() {
    assert!(integrity_finding(Ok(false)).is_none());
    let unreadable = integrity_finding(Err(rusqlite::Error::QueryReturnedNoRows)).unwrap();
    let corrupt = integrity_finding(Ok(true)).unwrap();
    assert_eq!(ids(&[unreadable]), ["store.integrity_unchecked"]);
    assert_eq!(ids(&[corrupt]), ["store.corrupt"]);
}

#[test]
fn check_does_not_change_the_store_or_create_sidecars() {
    let fixture = Fixture::migrated("read-only");
    fs::remove_file(&fixture.paths.catalog).unwrap();
    let module_dir = fixture.paths.store.parent().unwrap();
    let before = folder_snapshot(module_dir);

    assert_eq!(ids(&fixture.check(Mode::Quick)), vec![ENGRAM_CATALOG_ID]);
    assert_eq!(ids(&fixture.check(Mode::Full)), vec![ENGRAM_CATALOG_ID]);

    assert_eq!(folder_snapshot(module_dir), before);
    assert!(!fixture.paths.wal.exists());
    assert!(!shm_path(&fixture.paths.store).exists());
    assert!(!fixture.paths.catalog.exists());
}

#[test]
fn sqlite_uri_escapes_path_delimiters() {
    let fixture = Fixture::migrated("uri space#%");
    assert!(fixture.check(Mode::Full).is_empty());
}

#[test]
fn summaries_fit_the_wire_limit() {
    for summary in [
        STORE_UNREADABLE_SUMMARY,
        STORE_NEWER_SUMMARY,
        STORE_WAL_LARGE_SUMMARY,
        RETIREMENTS_UNREADABLE_SUMMARY,
        ENGRAM_CATALOG_STALE_SUMMARY,
        STORE_CORRUPT_SUMMARY,
        AUDIT_CHAIN_BROKEN_SUMMARY,
    ] {
        assert!((1..=200).contains(&summary.chars().count()), "{summary}");
        assert!(!summary.chars().any(|character| {
            matches!(character, '\u{0000}'..='\u{001f}' | '\u{007f}'..='\u{009f}')
        }));
    }
}

fn log_manifest_metadata() -> cortexkit_log_manifest::ManifestMetadata {
    cortexkit_log_manifest::ManifestMetadata::new(
        cortexkit_doctor::ModuleId::new("callosum").unwrap(),
        "https://github.com/cortexkit/callosum",
        vec![cortexkit_doctor::LogSource::new("logs/*.log").unwrap()],
    )
}

/// The packages whose log lines a problem report may show.
fn logging_packages() -> [PathBuf; 6] {
    let module = Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        module.join("../fed-module"),
        module.to_owned(),
        module.join("../fed-base"),
        module.join("../fed-store"),
        module.join("../fed-core"),
        module.join("../fed-client"),
    ]
}

#[test]
fn doctor_manifest_is_fresh() {
    let (generated, _skipped) =
        cortexkit_log_manifest::generate_many(&logging_packages(), &log_manifest_metadata())
            .unwrap();
    let expected = generated.to_canonical_bytes().unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fed-module/doctor-manifest.json");
    match std::env::var_os("CK_CALLOSUM_WRITE_DOCTOR_MANIFEST") {
        Some(value) if value == "1" => fs::write(&path, &expected).unwrap(),
        // Some build servers don't let a job change the files of the checkout.
        Some(elsewhere) => return fs::write(elsewhere, &expected).unwrap(),
        None => {}
    }
    let checked_in = fs::read(&path).unwrap();
    assert_eq!(
        checked_in, expected,
        "doctor-manifest.json is stale; regenerate it with \
         CK_CALLOSUM_WRITE_DOCTOR_MANIFEST=1 cargo test --locked -p fed-runtime --lib \
         doctor::tests::doctor_manifest_is_fresh -- --exact"
    );
}

/// A log call that the manifest can't describe never reaches a problem report,
/// so whoever reads the report doesn't learn that anything happened.
#[test]
fn every_log_line_is_a_fixed_sentence() {
    let mut skipped = Vec::new();
    for package in logging_packages() {
        let (_, calls) =
            cortexkit_log_manifest::generate(&package, &log_manifest_metadata()).unwrap();
        let package = package.canonicalize().unwrap();
        let package = package.file_name().unwrap().to_string_lossy().into_owned();
        skipped.extend(calls.iter().map(|call| format!("crates/{package}/{call}")));
    }
    assert!(
        skipped.is_empty(),
        "these log lines can't appear in a problem report. Write each as one literal sentence \
         without values, put the values into fields before it, and move a call out of an \
         enclosing macro such as tokio::select!:\n{}",
        skipped.join("\n")
    );
}

/// The literal path a production `include!` in `source` names, or `None` for a
/// call whose argument isn't one string literal (such as `include!(concat!(..))`).
fn production_includes(source: &str) -> Vec<(usize, Option<String>)> {
    let production = crate::source_scan_context::production_text(source);
    let code = crate::source_scan::code(source);
    let mut found = Vec::new();
    for (start, _) in production.match_indices("include!") {
        // `code` blanks string literals at the same offsets, so a mismatch here
        // means the match is text inside a string literal rather than a macro call.
        if !code[start..].starts_with("include!") {
            continue;
        }
        let line = production[..start].matches('\n').count() + 1;
        let argument = production[start + "include!".len()..].trim_start();
        let Some(argument) = argument.strip_prefix('(') else {
            continue;
        };
        let target = argument
            .trim_start()
            .strip_prefix('"')
            .and_then(|rest| rest.find('"').map(|end| rest[..end].to_owned()));
        found.push((line, target));
    }
    found
}

/// Whether `path` is a test file rather than shipped source: in a `tests`
/// directory or named like a test module. Only test files may be `include!`d.
fn is_test_source_file(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == "tests")
        || path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.ends_with("_tests.rs") || name.ends_with("_test.rs") || name == "tests.rs"
            })
}

/// Non-test `include!` calls in the `src/` files of one package, as readable lines.
fn non_test_include_faults(package: &Path) -> Vec<String> {
    let mut faults = Vec::new();
    let mut pending = vec![package.join("src")];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = fs::read_to_string(&path).unwrap();
                for (line, target) in production_includes(&source) {
                    if target
                        .as_deref()
                        .is_some_and(|target| is_test_source_file(Path::new(target)))
                    {
                        continue;
                    }
                    faults.push(format!(
                        "{}:{line}: include!({})",
                        path.display(),
                        target.as_deref().unwrap_or("<not a literal path>")
                    ));
                }
            }
        }
    }
    faults.sort();
    faults
}

/// The log manifest generator follows `mod` and `#[path]` declarations, never
/// `include!`. Code pulled in with `include!` is invisible to it, so log lines in
/// such a file never appear in a problem report and whoever reads the report
/// doesn't learn that anything happened.
#[test]
fn doctor_log_packages_do_not_include_non_test_files() {
    // Planted controls, checked before the real packages: the scanner must
    // report a production `include!` of a non-test file (literal or built path)
    // and pass test-only includes, test-file targets and non-code text.
    let planted = r#"
include!("helpers.rs");
include!("subdir/more.rs");
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/also.rs"));
#[cfg(test)]
mod tests {
    include!("test_only_helper.rs");
}
include!("allowed_tests.rs");
// include!("commented.rs");
let text = "include!(\"in_string.rs\")";
#[path = "declared.rs"]
mod declared;
"#;
    let planted_found: Vec<_> = production_includes(planted)
        .into_iter()
        .filter(|(_, target)| {
            !target
                .as_deref()
                .is_some_and(|target| is_test_source_file(Path::new(target)))
        })
        .map(|(line, _)| line)
        .collect();
    assert_eq!(
        planted_found,
        vec![2, 3, 4],
        "the include! scanner must report exactly the three production includes"
    );

    let mut faults = Vec::new();
    for package in logging_packages() {
        faults.extend(non_test_include_faults(&package));
    }
    assert!(
        faults.is_empty(),
        "these `include!` calls pull non-test files into shipped source where the log list \
         (doctor-manifest.json) cannot see them, so their log lines never appear in a problem \
         report; declare each file as a module (`mod ...;` or `#[path] mod ...;`) instead:\n{}",
        faults.join("\n")
    );
}

/// The field names that hold free text, which may name a person, a computer or
/// an address. A problem report publishes a field only if its name has a kind,
/// so these names must never get one.
const FREE_TEXT_FIELDS: [&str; 4] = ["error", "name", "address", "detail"];

#[test]
fn free_text_names_have_no_kind() {
    for name in FREE_TEXT_FIELDS {
        assert_eq!(cortexkit_doctor::field_kind(name), None, "{name}");
    }
}

/// The `(line, name, value)` of each field in the log calls of `source`, with
/// the `%` or `?` in front of the value.
fn log_fields(source: &str) -> Vec<(usize, String, String)> {
    let code = crate::source_scan::code(source);
    let mut fields = Vec::new();
    for level in ["trace!(", "debug!(", "info!(", "warn!(", "error!("] {
        for (start, _) in code.match_indices(level) {
            let line = code[..start].matches('\n').count() + 1;
            let mut from = start + level.len();
            let mut depth = 1;
            for (offset, character) in code[from..].char_indices() {
                match character {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    _ => {}
                }
                if depth > 1 || (depth == 1 && character != ',') {
                    continue;
                }
                let end = start + level.len() + offset;
                let argument = code[from..end].trim();
                from = end + 1;
                if depth == 0 {
                    // The sentence, or its trailing comma, ends the call.
                    break;
                }
                if argument.starts_with("target:") {
                    continue;
                }
                let (name, value) = match argument.split_once('=') {
                    Some((name, value)) => (name.trim(), value.trim()),
                    None => (argument.trim_start_matches(['%', '?']), argument),
                };
                if !name.is_empty() {
                    fields.push((line, name.to_owned(), value.to_owned()));
                }
            }
        }
    }
    fields
}

/// Why `value` can't be the single word of a closed set that the public field
/// `name` promises. A name without such a kind has no reason.
fn free_text_reason(name: &str, value: &str) -> Option<&'static str> {
    if cortexkit_doctor::field_kind(name) != Some(cortexkit_doctor::EvidenceKind::Code) {
        return None;
    }
    if value.starts_with('?') {
        return Some("is a Debug rendering");
    }
    if value.contains("format") || value.contains("to_string") || value.contains("lossy") {
        return Some("is built text");
    }
    let last = value
        .rsplit(|character: char| !character.is_alphanumeric() && character != '_')
        .next()
        .unwrap_or_default();
    (FREE_TEXT_FIELDS.contains(&last) || matches!(last, "message" | "text"))
        .then_some("is free text")
}

/// A name such as `reason` or `state` publishes its value. The scan finds the
/// values that are visibly free text; `test_log::rendered_line` checks the
/// values themselves whenever a test captures a line.
#[test]
fn public_one_word_fields_hold_no_free_text() {
    // Planted controls: an empty result below must not come from a blind scan.
    let planted = "tracing::warn!(target: \"runtime\", reason = %error, state = ?x, code = y.code(), %detail, \"a, b\");";
    let found: Vec<_> = log_fields(planted)
        .into_iter()
        .filter(|(_, name, value)| free_text_reason(name, value).is_some())
        .map(|(_, name, _)| name)
        .collect();
    assert_eq!(found, ["reason", "state"]);
    assert_eq!(log_fields(planted).len(), 4);

    let mut faults = Vec::new();
    for package in logging_packages() {
        let mut pending = vec![package.join("src")];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    let source = fs::read_to_string(&path).unwrap();
                    faults.extend(log_fields(&source).into_iter().filter_map(
                        |(line, name, value)| {
                            free_text_reason(&name, &value).map(|why| {
                                format!("{}:{line}: {name} = {value} {why}", path.display())
                            })
                        },
                    ));
                }
            }
        }
    }
    assert!(
        faults.is_empty(),
        "a problem report publishes these fields; put free text into `error` or `detail`:\n{}",
        faults.join("\n")
    );
}
