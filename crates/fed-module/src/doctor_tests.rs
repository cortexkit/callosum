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
fn logging_packages() -> [PathBuf; 3] {
    let module = Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        module.to_owned(),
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
