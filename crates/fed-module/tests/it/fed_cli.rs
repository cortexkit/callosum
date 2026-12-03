use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::identity::{DeviceKeypair, PublicKey, PushSealKeypair};
use fed_core::profile::Profile;
use fed_core::rdv::{
    parse_enroll_challenge_request, parse_enroll_request, prove_enroll_context,
    AccountSigningKeyPair, ChallengeBody, DecimalString, EnrollPopContext, EnrollmentResponse,
    LocalTombstoneRecord, RawSignedEnvelope,
};
use fed_module::roster::{LocalTrust, Provenance, RosterEntry};
use fed_module::store::FedStore;
use serde_json::Value;

// The operator CLI is the same binary subc supervises: `ck-callosum <cmd>` with
// no `--subc` runs in CLI mode. Tests run it under its `ckdev-callosum` name.
fn fed_cli() -> PathBuf {
    crate::common::ckdev_callosum()
}

/// `ck callosum …` reaches this binary only if `ck-callosum --ck-domain` exits
/// 0 and prints exactly one non-empty line; anything else and `ck` refuses to
/// hand over the arguments.
#[test]
fn ck_domain_probe_prints_one_headline_line() {
    let output = cli_command().arg("--ck-domain").output().unwrap();
    assert!(output.status.success(), "probe must exit 0: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "probe must print one line: {stdout:?}");
    assert!(!lines[0].trim().is_empty());

    // Only the bare probe is the handshake: with more arguments it's an
    // unknown command like any other.
    let output = cli_command()
        .args(["--ck-domain", "expose"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

/// `ck callosum --help` is how an operator discovers the verbs, so it answers
/// on stdout and succeeds rather than reporting an unknown command.
#[test]
fn help_lists_the_commands_and_exits_zero() {
    for flag in ["--help", "-h", "help"] {
        let output = cli_command().arg(flag).output().unwrap();
        assert!(output.status.success(), "{flag} must exit 0: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("usage: ck callosum")
                && stdout.contains("expose")
                && stdout.contains("--version"),
            "{flag} must print the usage: {stdout:?}"
        );
    }
}

#[test]
fn remote_pair_cli_help_and_invalid_args_do_not_need_a_daemon() {
    let top = cli_command().arg("--help").output().unwrap();
    assert!(top.status.success(), "{top:?}");
    let stdout = String::from_utf8(top.stdout).unwrap();
    assert!(stdout.contains("remote-pair|vault-hold"), "{stdout}");

    for (args, expected) in [
        (
            &["remote-pair", "--help"][..],
            &[
                "remote-pair allow <computer> (--classes phone,app | --off)",
                "remote-pair add <target-computer> <device> [--class phone|app]",
                "remote-pair devices",
            ][..],
        ),
        (
            &["vault-hold", "clear", "--help"][..],
            &["vault-hold clear <phone>"][..],
        ),
    ] {
        let output = cli_command().args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        for text in expected {
            assert!(stdout.contains(text), "{args:?}: {stdout}");
        }
    }

    for args in [
        &["remote-pair", "allow", "Build box"][..],
        &[
            "remote-pair",
            "allow",
            "Build box",
            "--off",
            "--classes",
            "phone",
        ],
        &[
            "remote-pair",
            "allow",
            "Build box",
            "--classes",
            "phone,,app",
        ],
        &[
            "remote-pair",
            "allow",
            "Build box",
            "--classes",
            "phone,phone",
        ],
        &[
            "remote-pair",
            "add",
            "Build box",
            "Pocket",
            "--class",
            "computer",
        ],
        &["remote-pair", "add", "Build box"],
        &["remote-pair", "devices", "--off"],
        &["vault-hold", "clear"],
    ] {
        let output = cli_command().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains(&format!("usage: ck callosum {}", args[0])),
            "{args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("could not reach the subc daemon"),
            "{args:?}: {stderr}"
        );
    }
}

/// Placement on another computer runs `ck-callosum --version` to confirm which
/// build landed, so it prints exactly one line naming the crate version and the
/// 12-hex commit the binary was built from, and exits 0. A source snapshot
/// without Git metadata must report `unknown` rather than invent a commit.
#[test]
fn version_prints_the_crate_version_and_build_commit_and_exits_zero() {
    let prefix = format!("ck-callosum {} (", env!("CARGO_PKG_VERSION"));
    let source_snapshot = env!("CK_CALLOSUM_BUILD_TREE_STATE") == "no_git_dir";
    for flag in ["--version", "-V"] {
        let output = cli_command().arg(flag).output().unwrap();
        assert!(output.status.success(), "{flag} must exit 0: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{flag} must print one line: {stdout:?}");
        let sha = lines[0]
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(')'))
            .unwrap_or_else(|| panic!("{flag} printed {:?}, expected {prefix}<sha>)", lines[0]));
        if source_snapshot {
            assert_eq!(sha, "unknown", "{flag} must not invent a build commit");
        } else {
            assert!(
                sha.len() == 12
                    && sha
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "{flag} must name a 12-hex build commit, got {sha:?}"
            );
        }
    }
}

#[test]
fn login_unused_operator_secret_is_not_accepted() {
    let dir = TempDir::new("login-unused-secret");
    let secret = dir.path.join("operator-secret");
    std::fs::write(&secret, "dummy-secret").unwrap();
    let credential = dir.path.join("credential.json");
    let output = run(&[
        "login",
        "--token",
        "dummy-token",
        "--account-key-id",
        "test-key",
        "--account-key-pubkey",
        &"00".repeat(32),
        "--dev-operator-secret",
        secret.to_str().unwrap(),
    ]);
    assert!(
        !output.status.success(),
        "login must reject unused operator secret"
    );
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("--dev-operator-secret is not supported by login"));
    assert!(!credential.exists());
}

#[test]
fn devices_legacy_credential_path_is_rejected_instead_of_silently_ignored() {
    let dir = TempDir::new("devices-legacy-path");
    let store = dir.path.join("store.db");
    initialize_store(&store);
    let credential = dir.path.join("credential.json");
    for args in [
        vec![
            "devices",
            credential.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ],
        vec![
            "devices",
            "ack",
            credential.to_str().unwrap(),
            "fingerprint",
            "--store",
            store.to_str().unwrap(),
        ],
    ] {
        let output = run(&args);
        assert!(
            !output.status.success(),
            "devices must reject legacy credential path"
        );
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("devices no longer accepts a credential path; use --store"));
    }
}

/// A CLI invocation whose data home is a directory that does not exist, so the
/// child never reads the real `~/.local/share` (where the daemon's machine-id
/// file lives on a developer machine). Tests that need a machine id override
/// `XDG_DATA_HOME` with a temp directory holding one.
fn cli_command() -> Command {
    let mut command = Command::new(fed_cli());
    command.env(
        "XDG_DATA_HOME",
        crate::common::unique_temp_dir("fed-cli-test-absent-data-home"),
    );
    command
}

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
            "fed-cli-test-{tag}-{}-{}-{}",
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

#[derive(Clone)]
struct TrustFixture {
    source_incarnation: String,
    source_ledger_epoch: String,
    generational_peer: String,
    compromise_peer: String,
}

const TRUST_CONFIRMER_GENERATION: i64 = 109;
const TRUST_PHONE_GENERATION: i64 = 113;

fn trust_store_descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "callosum".to_string(),
        storage_namespace: "default".to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

fn initialize_trust_store(path: &Path) {
    drop(FedStore::open(&trust_store_descriptor(path)).unwrap());
}

#[test]
fn trust_retirement_drops_exposure() {
    use fed_module::store::{export_trust_document, rdv_cli_retire_roster_entry};
    let temp = TempDir::new("trust-retire-exposure");
    let source = temp.path.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let path = source.join("store.db");
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
    let peer = DeviceKeypair::generate().unwrap().public();
    let entry = store
        .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    rusqlite::Connection::open(&path).unwrap().execute("INSERT INTO fed_exposure (peer_pubkey_hex, org_grant_exposure, exposure_provenance, exposure_generation, authority_generation) VALUES (?1, '[]', 'org_grant', 4, 9)", [peer.to_hex()]).unwrap();
    let document = temp.path.join("trust.json");
    std::fs::write(&document, export_trust_document(&path).unwrap().bytes).unwrap();
    rdv_cli_retire_roster_entry(&path, &peer.to_hex(), entry.roster_version, false).unwrap();
    let target = temp.path.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::copy(
        source.join("roster-retirements.jsonl"),
        target.join("roster-retirements.jsonl"),
    )
    .unwrap();
    let imported = import_trust(&document, &target);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let restored = FedStore::open(&trust_store_descriptor(&target.join("store.db"))).unwrap();
    assert!(restored.roster_entry(peer).unwrap().is_none());
    assert!(
        restored.exposure_record(peer).unwrap().is_none(),
        "import must discard retired exposure projections"
    );
}

fn seed_full_trust_store(path: &Path) -> TrustFixture {
    let store = FedStore::open(&trust_store_descriptor(path)).unwrap();
    let fixture = TrustFixture {
        source_incarnation: store.incarnation().to_string(),
        source_ledger_epoch: store.ledger_epoch().to_string(),
        generational_peer: hex::encode([0x11_u8; 32]),
        compromise_peer: hex::encode([0x22_u8; 32]),
    };
    drop(store);

    let third_peer = hex::encode([0x33_u8; 32]);
    let generational = LocalTombstoneRecord {
        x25519_pubkey_hex: fixture.generational_peer.clone(),
        enrollment_id: "enrollment-generational".to_string(),
        generation: DecimalString::from(23),
        supersession_generation: Some(DecimalString::from(5)),
        issued_at_ms: DecimalString::from(1_003),
    };
    let compromise = LocalTombstoneRecord {
        x25519_pubkey_hex: fixture.compromise_peer.clone(),
        enrollment_id: "enrollment-compromise".to_string(),
        generation: DecimalString::from(29),
        supersession_generation: None,
        issued_at_ms: DecimalString::from(2_009),
    };
    let mut connection = rusqlite::Connection::open(path).unwrap();
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .unwrap();
    let transaction = connection.transaction().unwrap();
    for (peer, version, epoch, class, generation) in [
        (
            &fixture.generational_peer,
            3_i64,
            13_i64,
            Some("phone"),
            TRUST_PHONE_GENERATION,
        ),
        (&fixture.compromise_peer, 7_i64, 17_i64, None, 0),
        (
            &third_peer,
            11_i64,
            19_i64,
            Some("computer"),
            TRUST_CONFIRMER_GENERATION,
        ),
    ] {
        transaction
            .execute(
                "INSERT INTO roster
                 (peer_pubkey_hex, provenance, roster_version, device_epoch, org, account,
                  membership_epoch, grant_ref, session_assertion_anchor_ms, resync_required,
                   reenrollment_enrollment_id, device_class, ceremony_counter)
                 VALUES (?1, 'local_verified', ?2, ?3, NULL, NULL, NULL, NULL, NULL, 0, NULL, ?4, ?5)",
                 rusqlite::params![peer, version, epoch, class, generation],
            )
            .unwrap();
    }
    for (peer, watermark, enrollment, server_seq) in [
        (
            &fixture.generational_peer,
            "9",
            "reenrollment-generational",
            "101",
        ),
        (
            &fixture.compromise_peer,
            "12",
            "reenrollment-compromise",
            "103",
        ),
    ] {
        transaction
            .execute(
                "INSERT INTO rdv_supersession
                 (peer_pubkey_hex, superseded_through_generation,
                  reenrollment_enrollment_id, authoritative_server_seq)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![peer, watermark, enrollment, server_seq],
            )
            .unwrap();
    }
    for (record, created_ms) in [(&generational, 3_007_i64), (&compromise, 4_009_i64)] {
        transaction
            .execute(
                "INSERT INTO rdv_tombstones
                 (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                  record_json, created_ms, supersession_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    record.x25519_pubkey_hex,
                    record.enrollment_id,
                    record.generation.as_str(),
                    record.issued_at_ms.as_str(),
                    serde_json::to_string(record).unwrap(),
                    created_ms,
                    record
                        .supersession_generation
                        .as_ref()
                        .map(DecimalString::as_str),
                ],
            )
            .unwrap();
    }
    transaction
        .execute(
            "INSERT INTO legacy_unattributed_fence (id, latched_at_ms) VALUES (1, 5_011)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "UPDATE fed_migration_markers SET applied_ms = 6_013
              WHERE name = 'rdv_tombstone_summary_v21'",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO fed_migration_markers (name, applied_ms)
             VALUES ('profile_verified_to_roster_v1', 7_021)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO exposure_set (id, content_hash, entry_count, payload)
             VALUES (41, ?1, 1, ?2)",
            rusqlite::params![vec![0x41_u8; 32], b"exposure-payload".as_slice()],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO account_standing
             (org, account, membership_epoch, authority_version, authority_version_floor,
              conflict_at_version, severity, generation, provenance, role, ceiling_tier,
              ceiling_credential, ceiling_financial, exposure_id, payload_hash,
              last_verified_ms, fenced_at_ms, retain_until_ms)
             VALUES ('org-account', 'account-primary', 43, 47, 53, NULL, 'member', 59,
                     'service-assertion', 'operator', 3, 'ask', 'allowed', 41, ?1,
                     8_023, NULL, 9_027)",
            rusqlite::params![vec![0x42_u8; 32]],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO device_binding
             (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
             VALUES ('peer-static-device', 'account-primary', 61, 67, 10_031, 11_033)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO local_org_authority
             (org, membership_epoch, authority_version, authority_version_floor,
              severity, generation, fenced_at_ms)
             VALUES ('org-local', 71, 73, 79, 'member', 83, NULL)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO org_authority_floor (org, max_floor) VALUES ('org-floor', 89)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO org_authority_regression
             (org, observed_version, required_floor, latched_at_ms)
             VALUES ('org-regression', 97, 101, 12_037)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO fed_exposure
             (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
              exposure_generation, authority_generation)
             VALUES (?1, '[{\"module\":\"alpha\",\"tool\":\"beta\"}]',
                     'org_grant', 103, 107)",
            [&third_peer],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO peer_sharing
             (peer_pubkey_hex, module, share, approved_operations, approved_digest)
             VALUES (?1, 'claustrum', 'vault', '[\"federation.remote_token\"]',
                     'sharing-digest')",
            [&third_peer],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice)
             SELECT ?1, i.incarnation || ':' || r.ceremony_counter, 1,
                    '{\"change\":{\"module\":\"alpha\",\"surface\":\"tool\",\"name\":\"beta\",\"enabled\":false}}'
               FROM roster r CROSS JOIN fed_identity i WHERE r.peer_pubkey_hex = ?1 AND i.id = 0",
            [&third_peer],
        )
        .unwrap();
    transaction.execute("INSERT INTO device_access_revisions (peer_pubkey_hex, revision) SELECT peer_pubkey_hex, 7 FROM roster", []).unwrap();
    transaction
        .execute(
            "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app)
             VALUES (?1, ?2, 1, 0)",
            rusqlite::params![third_peer, TRUST_CONFIRMER_GENERATION],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
             VALUES (?1, ?2, ?3, 1)",
            rusqlite::params![fixture.generational_peer, TRUST_PHONE_GENERATION, third_peer],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO peer_epoch_poison
             (peer_fp, peer_ledger_epoch, poisoned_ms, reason)
             VALUES ('peer-poison', 'epoch-poison', 13_039, 'regressed-ledger-epoch')",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO ledger_incarnation_generation
             (peer_fp, incarnation, attested_generation)
             VALUES ('peer-memory', 'incarnation-memory', '109')",
            [],
        )
        .unwrap();
    transaction.commit().unwrap();
    fixture
}

fn export_trust(store_path: &Path, output_path: &Path) -> Value {
    let output = run_with_store(
        &["trust", "export", output_path.to_str().unwrap()],
        store_path,
    );
    assert!(
        output.status.success(),
        "trust export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&std::fs::read(output_path).unwrap()).unwrap()
}

fn import_trust(document_path: &Path, target_directory: &Path) -> std::process::Output {
    run(&[
        "trust",
        "import",
        document_path.to_str().unwrap(),
        "--into",
        target_directory.to_str().unwrap(),
    ])
}

fn refresh_document_digest(document: &mut Value) {
    let object = document.as_object_mut().unwrap();
    object.remove("digest");
    let digest = blake3::hash(&serde_json::to_vec(&*object).unwrap())
        .to_hex()
        .to_string();
    object.insert("digest".to_string(), Value::String(digest));
}

fn write_document(path: &Path, document: &Value) {
    std::fs::write(path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
}

fn identity(path: &Path) -> (String, String) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .query_row(
            "SELECT incarnation, ledger_epoch FROM fed_identity WHERE id = 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

fn table_count(path: &Path, table: &str) -> i64 {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn file_digest(path: &Path) -> blake3::Hash {
    blake3::hash(&std::fs::read(path).unwrap())
}

fn normalized_trust_tables(document: &Value) -> Value {
    let mut tables = document["tables"].clone();
    let markers = tables["fed_migration_markers"].as_array_mut().unwrap();
    markers.retain(|row| row["name"]["value"].as_str() != Some("trust_import_v1"));
    tables
}

fn seed_never_restore_rows(path: &Path) {
    let mut connection = rusqlite::Connection::open(path).unwrap();
    let transaction = connection.transaction().unwrap();
    for sequence in 1..=5_i64 {
        transaction
            .execute(
                "INSERT INTO dedup_ledger
                 (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                  admitted_ms, recorded_ms, admitted_reachable_ms,
                  recorded_reachable_ms, reservation_bytes)
                 VALUES ('source-peer', 'source-incarnation', ?1, 'recorded',
                         'success', x'01', 101, 103, 107, 109, 0)",
                [sequence],
            )
            .unwrap();
    }
    for sequence in 1..=3_i64 {
        transaction
            .execute(
                "INSERT INTO send_log
                 (incarnation, seq, peer_fp, state, module, name, mutating,
                  outcome_kind, outcome_body, created_ms, settled_ms,
                  peer_incarnation, peer_ledger_epoch, body_compacted, body_digest)
                 VALUES ('source-incarnation', ?1, 'source-peer', 'recorded',
                         'source-module', 'source-tool', 1, 'success', x'02',
                         113, 127, 'peer-incarnation', 'peer-epoch', 0, NULL)",
                [sequence],
            )
            .unwrap();
    }
    transaction
        .execute(
            "INSERT INTO fed_counters (name, reserved) VALUES ('source-counter', 131)",
            [],
        )
        .unwrap();
    for sequence in 1..=10_i64 {
        transaction
            .execute(
                "INSERT INTO fed_audit
                 (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                  decision, outcome, duration_ms, prev_hash, row_hash, hash_version, detail)
                 VALUES (137, 'audit-peer', 'audit-incarnation', ?1, 'audit-module',
                         'audit-tool', 'allow', 'success', 139, 'previous', 'row', 3, NULL)",
                [sequence],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

fn seed_one_never_restore_row(path: &Path, table: &str) {
    let connection = rusqlite::Connection::open(path).unwrap();
    let sql = match table {
        "dedup_ledger" => {
            "INSERT INTO dedup_ledger
            (peer_fp, incarnation, seq, state, admitted_ms)
            VALUES ('target-peer', 'target-incarnation', 1, 'admitted', 1)"
        }
        "send_log" => {
            "INSERT INTO send_log
            (incarnation, seq, peer_fp, state, module, name, mutating, created_ms)
            VALUES ('target-incarnation', 1, 'target-peer', 'intent', 'module', 'tool', 1, 1)"
        }
        "ledger_meta" => {
            "INSERT INTO ledger_meta
            (peer_fp, incarnation, high_water_seq, expired_floor_seq,
             confirmed_watermark_seq, reachable_time_ms)
            VALUES ('target-peer', 'target-incarnation', 1, 0, 0, 1)"
        }
        "ledger_peer_usage" => {
            "INSERT INTO ledger_peer_usage
            (peer_fp, row_count, reserved_bytes, settled_bytes,
             superseded_through_generation)
            VALUES ('target-peer', 1, 2, 3, '5')"
        }
        "fed_counters" => "INSERT INTO fed_counters (name, reserved) VALUES ('target-counter', 1)",
        "fed_audit" => {
            "INSERT INTO fed_audit
            (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
             decision, prev_hash, row_hash)
            VALUES (1, 'target-peer', 'target-incarnation', 1, 'module', 'tool',
                    'allow', 'previous', 'row')"
        }
        "fed_audit_checkpoint" => {
            "INSERT INTO fed_audit_checkpoint
            (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
            VALUES (1, 1, x'01', 1, 1)"
        }
        other => panic!("unknown never-restore table {other}"),
    };
    connection.execute(sql, []).unwrap();
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn callosum_lease_filename() -> String {
    format!("{}.lease", fnv1a_hex("callosum\u{1f}sqlite\u{1f}default"))
}

#[test]
fn trust_round_trip_restores_every_trust_and_peer_memory_table() {
    let temp = TempDir::new("trust-round-trip");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    let fixture = seed_full_trust_store(&source_path);
    let public_pin = AccountSigningKeyPair::from_seed("portable-account-pin", [7; 32]).pin();
    let source = FedStore::open(&trust_store_descriptor(&source_path)).unwrap();
    source
        .set_enrollment_fields(&[
            ("account_id", serde_json::json!("account-a")),
            ("account_signing_key", serde_json::json!(public_pin)),
        ])
        .unwrap();
    let computer = PublicKey::from_hex(&"33".repeat(32)).unwrap();
    source
        .record_session_facts(
            computer,
            TRUST_CONFIRMER_GENERATION,
            &fed_core::frame::HelloAnnouncement {
                hub: Some(fed_core::frame::HubAnnouncement {
                    choice: fed_core::frame::HubChoice {
                        kind: "computer".into(),
                        fingerprint: Some(computer.fingerprint()),
                        generation: 1,
                        set_by: computer.fingerprint(),
                    },
                    pin: None,
                }),
                ..Default::default()
            },
            1,
        )
        .unwrap();
    drop(source);
    let document_path = temp.path.join("trust.json");
    let source_document = export_trust(&source_path, &document_path);

    let trust_tables = [
        "fed_enrollment_state",
        "roster",
        "rdv_supersession",
        "rdv_tombstones",
        "fed_migration_markers",
        "account_standing",
        "device_binding",
        "local_org_authority",
        "org_authority_floor",
        "org_authority_regression",
        "exposure_set",
        "legacy_unattributed_fence",
        "fed_exposure",
        "peer_sharing",
        "device_access_choices",
        "device_access_revisions",
        "peer_epoch_poison",
        "ledger_incarnation_generation",
        "remote_pair_permissions",
        "remote_pair_grants",
        "hub_joined",
    ];
    assert_eq!(
        source_document["tables"].as_object().unwrap().len(),
        trust_tables.len()
    );
    for table in trust_tables {
        assert!(
            !source_document["tables"][table]
                .as_array()
                .unwrap()
                .is_empty(),
            "fixture table {table} must be populated"
        );
    }
    assert_eq!(table_count(&source_path, "roster"), 3);
    assert_eq!(table_count(&source_path, "rdv_supersession"), 2);
    let unpaired_supersession_count: i64 = rusqlite::Connection::open(&source_path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM roster
              WHERE peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM rdv_supersession)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(unpaired_supersession_count, 1);

    let imported = import_trust(&document_path, &target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let target_path = target_directory.join("store.db");
    let target_document_path = temp.path.join("target-trust.json");
    let target_document = export_trust(&target_path, &target_document_path);
    let mut expected = normalized_trust_tables(&source_document);
    let restored = rusqlite::Connection::open(&target_path).unwrap();
    // Import starts the roster at generation zero. Keep the permission and
    // hold, but bind them to the restored roster rather than the old sessions.
    for (table, old_generation) in [
        ("remote_pair_permissions", TRUST_CONFIRMER_GENERATION),
        ("remote_pair_grants", TRUST_PHONE_GENERATION),
    ] {
        let exported = expected[table].as_array_mut().unwrap();
        assert_eq!(exported.len(), 1, "seed exactly one row in {table}");
        assert_eq!(exported[0]["pairing_generation"]["value"], old_generation);
        exported[0]["pairing_generation"]["value"] = Value::from(0);
        let generations = restored
            .query_row(
                &format!(
                    "SELECT p.pairing_generation, r.ceremony_counter
                      FROM {table} p JOIN roster r USING (peer_pubkey_hex)"
                ),
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(
            generations,
            (0, 0),
            "{table} must stay bound to the restored pairing"
        );
    }
    let restored_incarnation = target_document["source_incarnation"].as_str().unwrap();
    expected["device_access_choices"][0]["pairing_id"]["value"] =
        Value::from(format!("{restored_incarnation}:0"));
    for row in expected["device_access_revisions"].as_array_mut().unwrap() {
        assert_eq!(row["revision"]["value"], 7);
        row["revision"]["value"] = Value::from(8);
    }
    assert_eq!(expected, normalized_trust_tables(&target_document));
    assert_eq!(
        target_document["tables"]["exposure_set"][0]["id"]["value"],
        41
    );

    let (target_incarnation, target_ledger_epoch) = identity(&target_path);
    assert_ne!(target_incarnation, fixture.source_incarnation);
    assert_ne!(target_ledger_epoch, fixture.source_ledger_epoch);
    // seed_full_trust_store writes no ledger or audit rows, so asserting the
    // TARGET holds none proves nothing on its own -- zero in, zero out. The
    // source is seeded here so each assertion below has something it could
    // have copied. trust_import_never_restores_exactly_once_ledger_or_audit_rows
    // covers the same ground from a source that starts populated; this loop
    // exists so the round-trip test cannot silently become the weaker one.
    //
    // MUTATION, and note which assertion answers: moving a never-restore table
    // onto the restore path (drop it from NEVER_RESTORE_TABLES, add a spec to
    // TRUST_TABLES) reddens "crossed from a populated source". Deleting it
    // from NEVER_RESTORE_TABLES ALONE changes nothing, because what keeps the
    // ledger out is that no spec exports it -- the list only decides what a
    // non-empty target is refused for. The table-count assertion above fires
    // first on that mutation, so this arm is the one that speaks only once
    // the count is widened.
    seed_never_restore_rows(&source_path);
    assert!(table_count(&source_path, "dedup_ledger") > 0);
    assert!(table_count(&source_path, "fed_audit") > 0);
    let reseeded_document_path = temp.path.join("trust-reseeded.json");
    export_trust(&source_path, &reseeded_document_path);
    let reseeded_target = temp.path.join("target-reseeded");
    let reseeded = import_trust(&reseeded_document_path, &reseeded_target);
    assert!(
        reseeded.status.success(),
        "import from a ledger-bearing source failed: {}",
        String::from_utf8_lossy(&reseeded.stderr)
    );
    let reseeded_path = reseeded_target.join("store.db");
    for table in [
        "dedup_ledger",
        "send_log",
        "ledger_meta",
        "ledger_peer_usage",
        "fed_counters",
        "fed_audit",
        "fed_audit_checkpoint",
    ] {
        assert_eq!(table_count(&target_path, table), 0, "table {table}");
        assert_eq!(
            table_count(&reseeded_path, table),
            0,
            "table {table} crossed from a populated source"
        );
    }
    let sidecar: Value =
        serde_json::from_slice(&std::fs::read(target_directory.join("trust-import.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["source_incarnation"], fixture.source_incarnation);
    assert_eq!(sidecar["digest"], source_document["digest"]);
    let stdout = String::from_utf8_lossy(&imported.stdout);
    assert!(stdout.contains(&fixture.source_incarnation));
    assert!(stdout.contains(source_document["digest"].as_str().unwrap()));
}

#[test]
fn trust_import_never_restores_exactly_once_ledger_or_audit_rows() {
    let temp = TempDir::new("trust-never-crosses");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    seed_never_restore_rows(&source_path);
    assert_eq!(table_count(&source_path, "dedup_ledger"), 5);
    assert_eq!(table_count(&source_path, "send_log"), 3);
    assert_eq!(table_count(&source_path, "fed_counters"), 1);
    assert_eq!(table_count(&source_path, "fed_audit"), 10);

    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);
    let imported = import_trust(&document_path, &target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let target_path = target_directory.join("store.db");
    for table in ["dedup_ledger", "send_log", "fed_counters", "fed_audit"] {
        assert_eq!(table_count(&target_path, table), 0, "table {table}");
    }
}

/// The design names "skip the rebuild" as this test's mutation, and that is
/// not what these assertions catch. Skipping it leaves the summary and the
/// revision counter disagreeing, which `verify_trust_import` refuses before
/// the import returns -- so the SUCCESS assertion fires and the two
/// interpretation assertions below are never reached.
///
/// What they do carry is the class verification cannot see: a rebuild that
/// leaves summary and revision mutually CONSISTENT but semantically wrong,
/// such as a wrong generation-versus-watermark comparison inside
/// `write_tombstone_summary_conn`. That is worth having and is the only guard
/// on it, but it means this test is a backstop to verification rather than
/// the front line the design describes.
#[test]
fn trust_import_rebuilds_tombstones_and_preserves_interpretation() {
    let temp = TempDir::new("trust-tombstones");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    let fixture = seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);
    let imported = import_trust(&document_path, &target_directory);
    // A failed import must fail the test: the commit lands before verification,
    // so the store-state assertions below would still pass on an import whose
    // post-commit verification refused, hiding a broken verification arm.
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let target =
        FedStore::open(&trust_store_descriptor(&target_directory.join("store.db"))).unwrap();
    let generational = PublicKey::from_hex(&fixture.generational_peer).unwrap();
    let compromise = PublicKey::from_hex(&fixture.compromise_peer).unwrap();
    assert!(target.rdv_is_tombstoned(compromise).unwrap());
    assert!(!target.rdv_is_tombstoned(generational).unwrap());
}

#[test]
fn trust_import_refuses_each_never_restore_table_without_changes() {
    let temp = TempDir::new("trust-refuse-never");
    let source_directory = temp.path.join("source");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    for table in [
        "dedup_ledger",
        "send_log",
        "ledger_meta",
        "ledger_peer_usage",
        "fed_counters",
        "fed_audit",
        "fed_audit_checkpoint",
    ] {
        let target_directory = temp.path.join(format!("target-{table}"));
        std::fs::create_dir_all(&target_directory).unwrap();
        let target_path = target_directory.join("store.db");
        initialize_trust_store(&target_path);
        seed_one_never_restore_row(&target_path, table);
        let before = file_digest(&target_path);
        let refused = import_trust(&document_path, &target_directory);
        assert_eq!(refused.status.code(), Some(1), "table {table}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains(table),
            "refusal did not name {table}: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
        assert_eq!(file_digest(&target_path), before, "table {table}");
    }
}

/// A store that already holds trust is refused, whether the trust arrived by
/// an earlier import or by pairing. Both arms matter and they fail
/// differently without the gate: a DISJOINT second document succeeds and
/// leaves the union of two machines' rosters, while an OVERLAPPING one dies on
/// a primary-key violation and shows a raw SQLite message. The positive
/// control is the first import, so a refuse-everything gate cannot pass this.
///
/// MUTATION: drop the `check_trust_tables_empty` call from `preflight_target`
/// in store.rs and the disjoint arm goes green with roster rows from both
/// documents.
#[test]
fn trust_import_refuses_a_target_that_already_holds_trust() {
    let temp = TempDir::new("trust-already-trusted");
    let source_directory = temp.path.join("source");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    // Positive control: the first import into a fresh target must succeed, or
    // the refusals below prove nothing about the gate.
    let target_directory = temp.path.join("target");
    let first = import_trust(&document_path, &target_directory);
    assert!(
        first.status.success(),
        "first import must succeed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let target_path = target_directory.join("store.db");
    let roster_after_first = table_count(&target_path, "roster");
    assert!(roster_after_first > 0, "first import seeded no roster rows");

    // Same document again: without the gate this is a primary-key violation.
    let repeat = import_trust(&document_path, &target_directory);
    assert_eq!(repeat.status.code(), Some(1));
    let repeat_stderr = String::from_utf8_lossy(&repeat.stderr).into_owned();
    assert!(
        repeat_stderr.contains("roster"),
        "refusal must name the table it found: {repeat_stderr}"
    );
    // Without the gate this arm still exits 1 and still mentions "roster",
    // because re-inserting the same keys raises a primary-key violation whose
    // message carries the table name. Asserting the error does NOT mention a
    // constraint is what distinguishes the two: only the preflight gate
    // refuses before any write.
    assert!(
        !repeat_stderr.contains("constraint"),
        "repeat import must be refused before any write, not by a rolled-back \
         INSERT: {repeat_stderr}"
    );

    // A DISJOINT document is the silent arm: nothing can collide, so without
    // the gate the import succeeds and the union is what lands.
    //
    // Two ways to get this wrong, both of which pass for the wrong reason.
    // Editing the exported document trips the DIGEST check, and leaving rows
    // in the other trust tables trips THEIR primary keys -- the first version
    // of this test did the second and went green against its own mutation.
    // So the divergence is made in a SECOND SOURCE STORE and exported from
    // there, which yields a legitimately digested document whose only row
    // cannot collide with anything the first import left.
    let disjoint_source = temp.path.join("source-disjoint");
    std::fs::create_dir_all(&disjoint_source).unwrap();
    let disjoint_source_path = disjoint_source.join("store.db");
    seed_full_trust_store(&disjoint_source_path);
    {
        let connection = rusqlite::Connection::open(&disjoint_source_path).unwrap();
        // These deletes run parent-first, so foreign keys are off for this
        // fixture connection only; the production import never opens this way.
        connection
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
        // Every trust table except the roster and the schema markers. A table
        // left populated here collides on ITS primary key and refuses the
        // import for a reason that is not the gate under test -- which is how
        // two earlier versions of this test went green against the mutation,
        // the second time on `device_binding` alone.
        for table in [
            "rdv_supersession",
            "rdv_tombstones",
            "legacy_unattributed_fence",
            "exposure_set",
            "account_standing",
            "device_binding",
            "local_org_authority",
            "org_authority_floor",
            "org_authority_regression",
            "fed_exposure",
            "peer_sharing",
            "peer_epoch_poison",
            "ledger_incarnation_generation",
        ] {
            connection
                .execute(&format!("DELETE FROM {table}"), [])
                .unwrap();
        }
        let key: String = connection
            .query_row("SELECT peer_pubkey_hex FROM roster LIMIT 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        connection
            .execute("DELETE FROM roster WHERE peer_pubkey_hex != ?1", [&key])
            .unwrap();
        connection
            .execute(
                "UPDATE roster SET peer_pubkey_hex = ?1 WHERE peer_pubkey_hex = ?2",
                [&rotate_key_hex(&key), &key],
            )
            .unwrap();
    }
    let disjoint_path = temp.path.join("trust-disjoint.json");
    export_trust(&disjoint_source_path, &disjoint_path);
    let second = import_trust(&disjoint_path, &target_directory);
    assert_eq!(
        second.status.code(),
        Some(1),
        "a disjoint second document must be refused, not unioned: {}",
        String::from_utf8_lossy(&second.stdout)
    );
    assert_eq!(
        table_count(&target_path, "roster"),
        roster_after_first,
        "refused import must leave the roster exactly as the first import left it"
    );
}

/// Flips the low nibble of the first byte of a 32-byte hex key, so the result
/// is a well-formed key that cannot collide with the original.
fn rotate_key_hex(key: &str) -> String {
    let mut bytes = hex::decode(key).expect("fixture keys are hex");
    bytes[0] ^= 0x0f;
    hex::encode(bytes)
}

#[test]
fn trust_import_refuses_digest_mismatch_without_changes() {
    let temp = TempDir::new("trust-digest");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    let mut document = export_trust(&source_path, &document_path);
    document["tables"]["roster"][0]["roster_version"]["value"] = Value::from(999);
    write_document(&document_path, &document);

    let target_path = target_directory.join("store.db");
    initialize_trust_store(&target_path);
    let before = file_digest(&target_path);
    let refused = import_trust(&document_path, &target_directory);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("digest mismatch"));
    assert_eq!(file_digest(&target_path), before);
}

const MACHINE_X: &str = "853ecdb6e1681c3dc8c1c578d14c23a2";
const MACHINE_Y: &str = "0123456789abcdef0123456789abcdef";
const MACHINE_Z: &str = "fedcba9876543210fedcba9876543210";

/// Write `<data home>/cortexkit/machine-id` with `contents` verbatim, the way
/// the daemon lays it out (the daemon itself writes the id and one newline).
fn write_machine_id_file(data_home: &Path, contents: &str) {
    let directory = data_home.join("cortexkit");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("machine-id"), contents).unwrap();
}

fn export_trust_with_data_home(data_home: &Path, store_path: &Path, output_path: &Path) -> Value {
    let output = cli_command()
        .env("XDG_DATA_HOME", data_home)
        .env("FED_STORE_PATH", store_path)
        .env_remove("FED_PROFILE")
        .args(["trust", "export", output_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "trust export failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&std::fs::read(output_path).unwrap()).unwrap()
}

fn import_trust_with_data_home(
    data_home: &Path,
    document_path: &Path,
    target_directory: &Path,
) -> std::process::Output {
    cli_command()
        .env("XDG_DATA_HOME", data_home)
        .args([
            "trust",
            "import",
            document_path.to_str().unwrap(),
            "--into",
            target_directory.to_str().unwrap(),
        ])
        .output()
        .unwrap()
}

/// A seeded source store, an exported document, and an initialized empty
/// target, with the export run under `export_machine_id` (the file contents,
/// or no file at all).
struct MachineIdCase {
    temp: TempDir,
    document_path: PathBuf,
    target_directory: PathBuf,
    target_path: PathBuf,
    document: Value,
}

/// The `fed_identity.machine_id` of a store, read directly.
fn stored_machine_id(path: &Path) -> Option<String> {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT machine_id FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn set_stored_machine_id(path: &Path, machine_id: &str) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE fed_identity SET machine_id = ?1 WHERE id = 0",
            [machine_id],
        )
        .unwrap();
}

/// Build a case whose source store records `store_machine_id` (or nothing).
/// The export runs under a data home whose machine-id file holds a THIRD id,
/// `MACHINE_Z`, and the target store already records `MACHINE_Z`: any id that
/// shows up in the document or survives in the target was read from the wrong
/// place.
fn machine_id_case(tag: &str, store_machine_id: Option<&str>) -> MachineIdCase {
    let temp = TempDir::new(tag);
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    if let Some(machine_id) = store_machine_id {
        set_stored_machine_id(&source_path, machine_id);
    }
    let export_home = temp.path.join("export-home");
    write_machine_id_file(&export_home, &format!("{MACHINE_Z}\n"));
    let document_path = temp.path.join("trust.json");
    let document = export_trust_with_data_home(&export_home, &source_path, &document_path);
    let target_path = target_directory.join("store.db");
    initialize_trust_store(&target_path);
    set_stored_machine_id(&target_path, MACHINE_Z);
    MachineIdCase {
        temp,
        document_path,
        target_directory,
        target_path,
        document,
    }
}

/// Assert a refusal came from the machine-id comparison and wrote nothing.
/// The digest check, a primary-key collision or a foreign key can also refuse
/// an import in this suite, so the stderr must not name any of them.
fn assert_machine_id_refusal(case: &MachineIdCase, output: &std::process::Output, found: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "import must refuse: {stderr}"
    );
    assert!(
        stderr.contains(&format!("ck machine adopt {MACHINE_X}")),
        "refusal must name the fix with the recorded id: {stderr}"
    );
    assert!(
        stderr.contains(found),
        "refusal must say what it found: {stderr}"
    );
    assert!(
        !stderr.contains("digest"),
        "refusal must come from the comparison: {stderr}"
    );
    assert!(
        !stderr.contains("constraint"),
        "refusal must come from the comparison: {stderr}"
    );
    assert_eq!(table_count(&case.target_path, "roster"), 0);
}

/// A document without a recorded id (an export from a machine with no
/// id, or from a binary that predates the field) imports with no comparison.
#[test]
fn trust_import_without_recorded_machine_id_skips_comparison() {
    let case = machine_id_case("trust-machine-unrecorded", None);
    assert!(case.document.get("machine_id").is_none());
    let import_home = case.temp.path.join("import-home");
    write_machine_id_file(&import_home, &format!("{MACHINE_Y}\n"));
    let imported =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(table_count(&case.target_path, "roster"), 3);
    assert_eq!(stored_machine_id(&case.target_path), None);
}

/// The document records the id stored in the exported store, not the id of
/// the machine running the export. A restore exports from a backup copy on the
/// restoring machine, so reading the local file there would record the
/// restoring machine's own id and the import comparison could never refuse.
///
/// MUTATION: make `export_trust_document` take the id from
/// `read_local_machine_id` in cli.rs instead of `fed_identity`, and the
/// document records `MACHINE_Z`.
#[test]
fn trust_export_records_the_store_machine_id_not_the_local_file() {
    let case = machine_id_case("trust-machine-export-source", Some(MACHINE_X));
    assert_eq!(
        case.document["machine_id"],
        Value::from(MACHINE_X),
        "export must record the store's id, not the exporting machine's file"
    );
    let unrecorded = machine_id_case("trust-machine-export-unrecorded", None);
    assert!(
        unrecorded.document.get("machine_id").is_none(),
        "a store with no recorded id must export none: {}",
        unrecorded.document["machine_id"]
    );
}

#[test]
fn machine_id_data_home_precedence_uses_explicit_environment() {
    let windows_id = |id| {
        if cfg!(windows) {
            Some(id)
        } else {
            Some(MACHINE_X)
        }
    };
    let scenarios = [
        ("xdg", "appdata", "userprofile", true, Some(MACHINE_X)),
        ("", "appdata", "userprofile", true, windows_id(MACHINE_Y)),
        ("", "", "userprofile", true, windows_id(MACHINE_Z)),
        ("", "", "", true, Some(MACHINE_X)),
        ("", "", "", false, None),
    ];
    for (number, (xdg, appdata, profile, has_home, expected)) in scenarios.into_iter().enumerate() {
        let case = machine_id_case(
            &format!("machine-home-precedence-{number}"),
            Some(MACHINE_X),
        );
        let home = case.temp.path.join("home");
        write_machine_id_file(&case.temp.path.join("xdg"), &format!("{MACHINE_X}\n"));
        write_machine_id_file(&case.temp.path.join("appdata"), &format!("{MACHINE_Y}\n"));
        write_machine_id_file(
            &case
                .temp
                .path
                .join("userprofile")
                .join("AppData")
                .join("Roaming"),
            &format!("{MACHINE_Z}\n"),
        );
        write_machine_id_file(
            &home.join(".local").join("share"),
            &format!("{MACHINE_X}\n"),
        );
        // A matching id where the resolver's relative fallback would land under
        // the working directory. The last case sets no variables, so it must still
        // report no machine id rather than read this file.
        write_machine_id_file(
            &case.temp.path.join(".local").join("share"),
            &format!("{MACHINE_X}\n"),
        );
        let value = |name: &str| {
            if name.is_empty() {
                PathBuf::new()
            } else {
                case.temp.path.join(name)
            }
        };
        // Subprocess environments isolate concurrent tests, and the working
        // directory is the case folder that holds the relative-fallback file.
        let output = cli_command()
            .current_dir(&case.temp.path)
            .env("XDG_DATA_HOME", value(xdg))
            .env("APPDATA", value(appdata))
            .env("USERPROFILE", value(profile))
            .env("HOME", if has_home { home } else { PathBuf::new() })
            .args([
                "trust",
                "import",
                case.document_path.to_str().unwrap(),
                "--into",
                case.target_directory.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        match expected {
            Some(MACHINE_X) => assert!(
                output.status.success(),
                "data-home precedence case {number} must select the matching machine id: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Some(id) => {
                assert_machine_id_refusal(&case, &output, &format!("this machine's id is {id}"))
            }
            None => assert_machine_id_refusal(&case, &output, "has no machine id"),
        }
    }
}

/// A recorded id and no machine-id file on the importing machine is
/// refused, not waved through.
///
/// MUTATION: return early from `check_trust_document_machine` in store.rs when
/// the local id is `None` and this import succeeds.
#[test]
fn trust_import_refuses_recorded_machine_id_when_local_file_absent() {
    let case = machine_id_case("trust-machine-local-absent", Some(MACHINE_X));
    assert_eq!(case.document["machine_id"], Value::from(MACHINE_X));
    let import_home = case.temp.path.join("import-home");
    let before = file_digest(&case.target_path);
    let refused =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    assert_machine_id_refusal(&case, &refused, "has no machine id");
    assert_eq!(file_digest(&case.target_path), before);
}

/// A recorded id that differs from this machine's id is refused.
#[test]
fn trust_import_refuses_recorded_machine_id_that_differs() {
    let case = machine_id_case("trust-machine-differs", Some(MACHINE_X));
    let import_home = case.temp.path.join("import-home");
    write_machine_id_file(&import_home, &format!("{MACHINE_Y}\n"));
    let before = file_digest(&case.target_path);
    let refused =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    assert_machine_id_refusal(
        &case,
        &refused,
        &format!("this machine's id is {MACHINE_Y}"),
    );
    assert_eq!(file_digest(&case.target_path), before);
}

/// A recorded id equal to this machine's id imports.
#[test]
fn trust_import_accepts_recorded_machine_id_that_matches() {
    let case = machine_id_case("trust-machine-matches", Some(MACHINE_X));
    let import_home = case.temp.path.join("import-home");
    write_machine_id_file(&import_home, &format!("{MACHINE_X}\n"));
    let imported =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(table_count(&case.target_path, "roster"), 3);
}

/// The import mints a fresh identity, machine id included: it neither copies
/// the document's id nor keeps the one the target recorded before (`MACHINE_Z`
/// here). The next daemon start writes this machine's own id.
///
/// MUTATION: drop `machine_id = NULL` from the fed_identity upsert in
/// `import_trust_document` and the target keeps `MACHINE_Z`.
#[test]
fn trust_import_mints_identity_without_a_machine_id() {
    let case = machine_id_case("trust-machine-fresh-identity", Some(MACHINE_X));
    assert_eq!(
        stored_machine_id(&case.target_path).as_deref(),
        Some(MACHINE_Z)
    );
    let import_home = case.temp.path.join("import-home");
    write_machine_id_file(&import_home, &format!("{MACHINE_X}\n"));
    let imported =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(stored_machine_id(&case.target_path), None);
}

/// A document exported with no machine id hashes exactly as documents did
/// before the field existed: the digest is recomputed here over the three
/// original fields only, independent of the binary's digest input.
///
/// MUTATION: drop `skip_serializing_if` from `TrustDigestInput::machine_id` in
/// store.rs, so the input carries `"machine_id":null`, and the digests differ.
#[test]
fn trust_digest_without_machine_id_is_unchanged() {
    let case = machine_id_case("trust-machine-digest-compat", None);
    assert!(case.document.get("machine_id").is_none());
    let legacy_input = serde_json::json!({
        "schema_version": case.document["schema_version"],
        "source_incarnation": case.document["source_incarnation"],
        "tables": case.document["tables"],
    });
    let legacy_digest = blake3::hash(&serde_json::to_vec(&legacy_input).unwrap())
        .to_hex()
        .to_string();
    assert_eq!(case.document["digest"], Value::from(legacy_digest));

    let imported = import_trust_with_data_home(
        &case.temp.path.join("import-home"),
        &case.document_path,
        &case.target_directory,
    );
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
}

/// Editing only the recorded id breaks the digest. The importing machine
/// carries the edited id, so the comparison alone would let the import
/// through; only the digest can refuse it.
///
/// MUTATION: set `machine_id: None` in the `TrustDigestInput` built by
/// `trust_digest` in store.rs and this import succeeds.
#[test]
fn trust_import_refuses_edited_machine_id_by_digest() {
    let mut case = machine_id_case("trust-machine-tamper", Some(MACHINE_X));
    assert_eq!(case.document["machine_id"], Value::from(MACHINE_X));
    case.document["machine_id"] = Value::from(MACHINE_Y);
    write_document(&case.document_path, &case.document);
    let import_home = case.temp.path.join("import-home");
    write_machine_id_file(&import_home, &format!("{MACHINE_Y}\n"));
    let before = file_digest(&case.target_path);
    let refused =
        import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "import must refuse: {stderr}"
    );
    assert!(stderr.contains("digest mismatch"), "{stderr}");
    assert_eq!(file_digest(&case.target_path), before);
    assert_eq!(table_count(&case.target_path, "roster"), 0);
}

/// A machine-id file on the importing machine that is not exactly 32 lowercase
/// hex characters (plus the daemon's trailing newline) reads as absent: import
/// against a recorded id refuses as if the file were missing. (Export never
/// reads the file; it records the id stored in the exported store.)
///
/// MUTATION: lowercase the file contents before parsing in
/// `read_local_machine_id` in cli.rs; the uppercase file then matches the
/// recorded id and the import succeeds.
#[test]
fn trust_malformed_machine_id_file_reads_as_absent() {
    let short = format!("{}\n", &MACHINE_X[..31]);
    let uppercase = format!("{}\n", MACHINE_X.to_ascii_uppercase());
    for (tag, contents) in [("short", &short), ("uppercase", &uppercase)] {
        let case = machine_id_case(
            &format!("trust-machine-malformed-import-{tag}"),
            Some(MACHINE_X),
        );
        let import_home = case.temp.path.join("import-home");
        write_machine_id_file(&import_home, contents);
        let refused =
            import_trust_with_data_home(&import_home, &case.document_path, &case.target_directory);
        assert_machine_id_refusal(&case, &refused, "has no machine id");
    }
}

#[test]
fn trust_import_mints_identity_unconditionally() {
    let temp = TempDir::new("trust-identity");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    let fixture = seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    let target_path = target_directory.join("store.db");
    initialize_trust_store(&target_path);
    let (initial_incarnation, initial_ledger_epoch) = identity(&target_path);
    let imported = import_trust(&document_path, &target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let (imported_incarnation, imported_ledger_epoch) = identity(&target_path);
    assert_ne!(imported_incarnation, initial_incarnation);
    assert_ne!(imported_incarnation, fixture.source_incarnation);
    assert_ne!(imported_ledger_epoch, initial_ledger_epoch);
    assert_ne!(imported_ledger_epoch, fixture.source_ledger_epoch);
}

#[test]
fn trust_import_refuses_schema_ahead_by_name() {
    let temp = TempDir::new("trust-schema-ahead");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    let mut document = export_trust(&source_path, &document_path);
    let current = document["schema_version"].as_u64().unwrap();
    document["schema_version"] = Value::from(current + 1);
    refresh_document_digest(&mut document);
    write_document(&document_path, &document);

    let refused = import_trust(&document_path, &target_directory);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("schema_version"));
}

#[test]
fn trust_import_requires_every_table_but_not_per_peer_supersession() {
    let temp = TempDir::new("trust-unit-consistency");
    let source_directory = temp.path.join("source");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let original_path = temp.path.join("trust.json");
    let original = export_trust(&source_path, &original_path);

    let missing_target = temp.path.join("missing-target");
    std::fs::create_dir_all(&missing_target).unwrap();
    let missing_target_path = missing_target.join("store.db");
    initialize_trust_store(&missing_target_path);
    let before = file_digest(&missing_target_path);
    let mut missing = original.clone();
    missing["tables"]
        .as_object_mut()
        .unwrap()
        .remove("rdv_supersession");
    refresh_document_digest(&mut missing);
    let missing_path = temp.path.join("missing.json");
    write_document(&missing_path, &missing);
    let refused = import_trust(&missing_path, &missing_target);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("rdv_supersession"));
    assert_eq!(file_digest(&missing_target_path), before);

    let mut empty = original;
    empty["tables"]["rdv_supersession"] = Value::Array(Vec::new());
    refresh_document_digest(&mut empty);
    let empty_path = temp.path.join("empty.json");
    write_document(&empty_path, &empty);
    let empty_target = temp.path.join("empty-target");
    let imported = import_trust(&empty_path, &empty_target);
    assert!(
        imported.status.success(),
        "empty supersession table should import: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert_eq!(table_count(&empty_target.join("store.db"), "roster"), 3);
    assert_eq!(
        table_count(&empty_target.join("store.db"), "rdv_supersession"),
        0
    );
}

/// Tombstone caches are derived state: an import rebuilds them from the
/// imported history and never takes them from the document. A document that
/// carries one is refused by name as forbidden, before anything is written,
/// even with a valid digest.
#[test]
fn trust_import_refuses_a_document_carrying_a_derived_tombstone_cache() {
    let temp = TempDir::new("trust-derived-cache");
    let source_directory = temp.path.join("source");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let original = export_trust(&source_path, &temp.path.join("trust.json"));

    for table in ["rdv_tombstone_summary", "rdv_tombstone_revision"] {
        let target_directory = temp.path.join(format!("target-{table}"));
        std::fs::create_dir_all(&target_directory).unwrap();
        let target_path = target_directory.join("store.db");
        initialize_trust_store(&target_path);
        let before = file_digest(&target_path);
        let mut carrying = original.clone();
        carrying["tables"][table] = Value::Array(Vec::new());
        refresh_document_digest(&mut carrying);
        let carrying_path = temp.path.join(format!("{table}.json"));
        write_document(&carrying_path, &carrying);
        let refused = import_trust(&carrying_path, &target_directory);
        assert_eq!(refused.status.code(), Some(1), "table {table}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains(&format!("forbidden table '{table}'")),
            "refusal did not name {table} as forbidden: {stderr}"
        );
        assert_eq!(file_digest(&target_path), before, "table {table}");
    }
}

#[test]
fn trust_import_refuses_derived_and_enumerated_lease_holders() {
    let temp = TempDir::new("trust-leases");
    let source_directory = temp.path.join("source");
    std::fs::create_dir_all(&source_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);
    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    let own_target = temp.path.join("own-target");
    std::fs::create_dir_all(&own_target).unwrap();
    let own_target_path = own_target.join("store.db");
    initialize_trust_store(&own_target_path);
    let holder = FedStore::open(&trust_store_descriptor(&own_target_path)).unwrap();
    let refused = import_trust(&document_path, &own_target);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains(&callosum_lease_filename()));
    drop(holder);
    let imported = import_trust(&document_path, &own_target);
    assert!(
        imported.status.success(),
        "import after lease release failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let foreign_target = temp.path.join("foreign-target");
    std::fs::create_dir_all(&foreign_target).unwrap();
    initialize_trust_store(&foreign_target.join("store.db"));
    let foreign_path = foreign_target.join("different-daemon.lease");
    let foreign_holder = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&foreign_path)
        .unwrap();
    foreign_holder.try_lock().unwrap();
    let refused = import_trust(&document_path, &foreign_target);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("different-daemon.lease"));
    drop(foreign_holder);
    let imported = import_trust(&document_path, &foreign_target);
    assert!(
        imported.status.success(),
        "import after foreign lease release failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
}

#[test]
fn trust_retirement_survives_restore() {
    let temp = TempDir::new("trust-retire-restore");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    let fixture = seed_full_trust_store(&source_path);

    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);
    assert_eq!(table_count(&source_path, "roster"), 3);

    let local_key = temp.path.join("local.key");
    let other_key = temp.path.join("other.key");
    let profile_path = temp.path.join("profile.json");
    keygen(&local_key);
    let (other_pub, _) = keygen(&other_key);
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "other",
        "--pubkey",
        &other_pub,
    ]);

    let retired_output = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &fixture.compromise_peer,
            "--expect-version",
            "7",
        ],
        &source_path,
        &profile_path,
    );
    assert!(
        retired_output.status.success(),
        "roster retire failed: {}",
        String::from_utf8_lossy(&retired_output.stderr)
    );

    let journal_src = source_directory.join("roster-retirements.jsonl");
    assert!(
        journal_src.exists(),
        "journal file must be created by roster retire"
    );
    let journal_dst = target_directory.join("roster-retirements.jsonl");
    std::fs::copy(&journal_src, &journal_dst).unwrap();

    let imported = import_trust(&document_path, &target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let target_path = target_directory.join("store.db");
    let target = FedStore::open(&trust_store_descriptor(&target_path)).unwrap();
    let compromise_key = PublicKey::from_hex(&fixture.compromise_peer).unwrap();
    let generational_key = PublicKey::from_hex(&fixture.generational_peer).unwrap();
    let third_peer_key = PublicKey::from_hex(&hex::encode([0x33_u8; 32])).unwrap();

    assert!(
        target.roster_entry(compromise_key).unwrap().is_none(),
        "retired peer must be absent"
    );
    assert!(
        target.roster_entry(generational_key).unwrap().is_some(),
        "generational peer must be present"
    );
    assert!(
        target.roster_entry(third_peer_key).unwrap().is_some(),
        "third peer must be present"
    );
    drop(target);

    let sidecar: Value =
        serde_json::from_slice(&std::fs::read(target_directory.join("trust-import.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["retirements_reapplied"], 1);
    let stdout = String::from_utf8_lossy(&imported.stdout);
    assert!(stdout.contains("retirements_reapplied=1"));

    // Retiring deletes from rdv_supersession as well as roster, and the
    // assertions above see only the roster half. The fixture gives the
    // compromise peer a supersession row, so without this the supersession
    // delete is exercised on every run and observed on none: it would be
    // caught, if at all, by verify_trust_import's row-count arm reporting a
    // number rather than by this test naming the table.
    //
    // The two surviving peers are the positive control -- a delete that
    // removed every row would satisfy the first assertion alone.
    let supersession: Vec<String> = {
        let connection = rusqlite::Connection::open(&target_path).unwrap();
        let mut statement = connection
            .prepare("SELECT peer_pubkey_hex FROM rdv_supersession ORDER BY peer_pubkey_hex")
            .unwrap();
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows
    };
    assert!(
        !supersession.contains(&fixture.compromise_peer),
        "the retired peer must lose its supersession row too: {supersession:?}"
    );
    assert!(
        supersession.contains(&fixture.generational_peer),
        "a surviving peer must keep its supersession row: {supersession:?}"
    );
}

#[test]
fn trust_re_pair_clears_retirement() {
    let temp = TempDir::new("trust-repair-clears");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    let fixture = seed_full_trust_store(&source_path);

    let local_key = temp.path.join("local.key");
    let other_key = temp.path.join("other.key");
    let retire_profile_path = temp.path.join("retire-profile.json");
    keygen(&local_key);
    let (other_pub, _) = keygen(&other_key);
    run_ok(&[
        "add-peer",
        retire_profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "other",
        "--pubkey",
        &other_pub,
    ]);

    let retired_output = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &fixture.compromise_peer,
            "--expect-version",
            "7",
        ],
        &source_path,
        &retire_profile_path,
    );
    assert!(retired_output.status.success());
    let journal_src = source_directory.join("roster-retirements.jsonl");
    assert!(journal_src.exists());
    let lines_after_retire: Vec<String> = std::fs::read_to_string(&journal_src)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines_after_retire.len(), 1);

    let pair_profile_path = temp.path.join("pair-profile.json");
    run_ok(&[
        "add-peer",
        pair_profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &fixture.compromise_peer,
    ]);

    let opened = stdout(&[
        "pair",
        pair_profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        source_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap().to_string();
    let confirmed = run(&[
        "pair",
        pair_profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        source_path.to_str().unwrap(),
    ]);
    assert!(
        confirmed.status.success(),
        "pairing confirmation failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );

    let lines_after_repair: Vec<String> = std::fs::read_to_string(&journal_src)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines_after_repair.len(), 2);
    let repair_line: Value = serde_json::from_str(&lines_after_repair[1]).unwrap();
    assert_eq!(repair_line["peer_pubkey_hex"], fixture.compromise_peer);
    assert_eq!(repair_line["repaired"], true);

    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    let journal_dst = target_directory.join("roster-retirements.jsonl");
    std::fs::copy(&journal_src, &journal_dst).unwrap();
    let imported = import_trust(&document_path, &target_directory);
    assert!(
        imported.status.success(),
        "trust import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );

    let target_path = target_directory.join("store.db");
    let target = FedStore::open(&trust_store_descriptor(&target_path)).unwrap();
    let compromise_key = PublicKey::from_hex(&fixture.compromise_peer).unwrap();
    assert!(
        target.roster_entry(compromise_key).unwrap().is_some(),
        "re-paired peer must be present in target"
    );
    drop(target);

    let sidecar: Value =
        serde_json::from_slice(&std::fs::read(target_directory.join("trust-import.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["retirements_reapplied"], 0);
    let stdout = String::from_utf8_lossy(&imported.stdout);
    assert!(stdout.contains("retirements_reapplied=0"));

    // Every assertion above also holds if the journal is never read at all:
    // the document was exported AFTER the re-pair, so it carries the roster
    // row on its own, and an ignored journal re-applies nothing. The
    // discriminator is a second import of the SAME document whose journal
    // stops at the retire line. If the fold reads the journal, that import
    // deletes the row the document grants; if it does not, both imports agree
    // and neither proves anything.
    //
    // MUTATION: make the fold treat every entry as a retirement (drop the
    // Repair arm) and the FIRST import reports 1 and loses the peer.
    let retire_only_target = temp.path.join("target-retire-only");
    std::fs::create_dir_all(&retire_only_target).unwrap();
    std::fs::write(
        retire_only_target.join("roster-retirements.jsonl"),
        format!("{}\n", lines_after_repair[0]),
    )
    .unwrap();
    let retire_only = import_trust(&document_path, &retire_only_target);
    assert!(
        retire_only.status.success(),
        "retire-only import failed: {}",
        String::from_utf8_lossy(&retire_only.stderr)
    );
    let retire_only_path = retire_only_target.join("store.db");
    let retire_only_store = FedStore::open(&trust_store_descriptor(&retire_only_path)).unwrap();
    assert!(
        retire_only_store
            .roster_entry(compromise_key)
            .unwrap()
            .is_none(),
        "a journal ending at the retire must remove the peer the document grants"
    );
    drop(retire_only_store);
    let retire_only_sidecar: Value = serde_json::from_slice(
        &std::fs::read(retire_only_target.join("trust-import.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(retire_only_sidecar["retirements_reapplied"], 1);
}

#[test]
fn trust_import_refuses_malformed_roster_retirement_journal_line_by_number() {
    let temp = TempDir::new("trust-malformed-journal");
    let source_directory = temp.path.join("source");
    let target_directory = temp.path.join("target");
    std::fs::create_dir_all(&source_directory).unwrap();
    std::fs::create_dir_all(&target_directory).unwrap();
    let source_path = source_directory.join("store.db");
    seed_full_trust_store(&source_path);

    let document_path = temp.path.join("trust.json");
    export_trust(&source_path, &document_path);

    let target_path = target_directory.join("store.db");
    initialize_trust_store(&target_path);
    let before = file_digest(&target_path);

    // Write a journal with line 1 valid and line 2 malformed
    let valid_peer = hex::encode([0x55_u8; 32]);
    let journal_dst = target_directory.join("roster-retirements.jsonl");
    let journal_content = format!(
        "{{\"peer_pubkey_hex\":\"{valid_peer}\",\"roster_version_retired\":1,\"retired_at_ms\":100}}\n{{\"invalid\":\"json\"\n"
    );
    std::fs::write(&journal_dst, journal_content).unwrap();

    let refused = import_trust(&document_path, &target_directory);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("roster retirement journal line 2 is malformed"));
    assert_eq!(
        file_digest(&target_path),
        before,
        "target store must not be modified on refusal"
    );
}

#[test]
fn registry_pair_command_resolves_default_paths_and_confirmation() {
    let temp = TempDir::new("registry-pair-command");
    let profile_path = temp.path.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (local_hex, _) = keygen(&local_key);
    let (phone_hex, phone_fingerprint) = keygen(&temp.path.join("phone.key"));
    write_document(
        &profile_path,
        &serde_json::json!({
            "device_key_path": local_key, "listen_addr": "127.0.0.1:0", "peers": [],
            "mdns_advertise": false,
            "expose_profiles": {"reader": {"expose": []}}
        }),
    );
    let store_path = temp.path.join("data/cortexkit/callosum/store.db");
    std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let phone = PublicKey::from_hex(&phone_hex).unwrap();
    {
        let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
        store
            .rdv_apply_authoritative_registry_row_with_name(
                (phone, &[], Some(1), Some("phone-enrollment"), false),
                1,
                Some("ios"),
                Some("My phone"),
            )
            .unwrap();
    }
    record_fixture_identity_in_store(&profile_path, &store_path);
    let command = || {
        let mut command = cli_command();
        command
            .env("HOME", &temp.path)
            .env("XDG_DATA_HOME", temp.path.join("data"))
            .env_remove("FED_PROFILE")
            .env_remove("FED_STORE_PATH");
        command
    };
    let no_terminal = command()
        .arg("pair")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!no_terminal.status.success());
    assert!(String::from_utf8_lossy(&no_terminal.stderr).contains("--device <fingerprint>"));
    let opened = command()
        .args([
            "pair",
            "--device",
            &phone_fingerprint,
            "--class",
            "phone",
            "--expose-profile",
            "reader",
        ])
        .output()
        .unwrap();
    assert!(
        opened.status.success(),
        "{}",
        String::from_utf8_lossy(&opened.stderr)
    );
    let code =
        fed_core::identity::verification_code(PublicKey::from_hex(&local_hex).unwrap(), phone);
    assert_eq!(
        String::from_utf8_lossy(&opened.stdout).lines().next(),
        Some(code.as_str())
    );
    let mismatch = command()
        .args([
            "pair",
            "--device",
            &phone_fingerprint,
            "--confirm-code",
            "wrong",
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&mismatch.stdout),
        "That code doesn't match. Nothing was paired.\n"
    );
    assert!(mismatch.stderr.is_empty());
    assert!(load_profile(&profile_path).peers.is_empty());
    assert!(!pairing_window_open(&store_path, &phone_hex));
    let opened = command()
        .args([
            "pair",
            "--device",
            &phone_fingerprint,
            "--class",
            "phone",
            "--expose-profile",
            "reader",
        ])
        .output()
        .unwrap();
    assert!(opened.status.success());
    let explicit_profile = temp.path.join("override-profile.json");
    std::fs::rename(&profile_path, &explicit_profile).unwrap();
    let confirmed = command()
        .env("FED_PROFILE", &explicit_profile)
        .env("FED_STORE_PATH", &store_path)
        .env("XDG_DATA_HOME", temp.path.join("absent-data-home"))
        .args([
            "pair",
            "--device",
            &phone_fingerprint,
            "--confirm-code",
            &code.replace('-', " "),
        ])
        .output()
        .unwrap();
    assert!(
        confirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&confirmed.stdout),
        "Paired My phone.\n"
    );
    assert_eq!(load_profile(&explicit_profile).peers[0].public_key, phone);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert_eq!(
        store.roster_entry(phone).unwrap().unwrap().provenance,
        Provenance::Local(LocalTrust::Verified)
    );
}

#[test]
fn fed_cli_pairs_and_gates_exposure_end_to_end() {
    let temp = TempDir::new("pair");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");
    let a_store = temp.path.join("a-store.db");
    let b_store = temp.path.join("b-store.db");

    let (a_pub, a_fp) = keygen(&a_key);
    let (b_pub, _b_fp) = keygen(&b_key);

    let refused = run(&["fingerprint", a_key.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("fingerprint [--store <store-path>]"));

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &b_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    assert_eq!(fingerprint(&a_profile), a_fp);
    for path in [&a_profile, &b_profile] {
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        document["expose_profiles"] = serde_json::json!({"shared": {"expose": []}});
        document["peers"][0]["expose_profile"] = serde_json::json!("shared");
        std::fs::write(path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
    }

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_eq!(code_a, code_b);
    initialize_store(&a_store);
    record_fixture_identity_in_store(&a_profile, &a_store);
    initialize_store(&b_store);
    record_fixture_identity_in_store(&b_profile, &b_store);

    run_ok(&[
        "expose",
        "add",
        a_profile.to_str().unwrap(),
        "--profile",
        "shared",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
        "--store",
        a_store.to_str().unwrap(),
    ]);
    let unverified = load_profile(&a_profile);
    assert!(!unverified.peers[0].exposes_tool(
        "stub",
        "stub_echo",
        false,
        &unverified.peers[0].expose,
        None
    ));

    run_ok(&[
        "pair",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        a_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        b_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code_a,
        "--store",
        a_store.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code_b,
        "--store",
        b_store.to_str().unwrap(),
    ]);

    run_ok(&[
        "expose",
        "add",
        b_profile.to_str().unwrap(),
        "--profile",
        "shared",
        "--module",
        "stub",
        "--tool",
        "stub_echo",
        "--store",
        b_store.to_str().unwrap(),
    ]);

    let a_profile = load_profile(&a_profile);
    let a_peer = &a_profile.peers[0];
    assert!(a_peer.exposes_tool("stub", "stub_echo", true, &a_peer.expose, None));

    let b_profile = load_profile(&b_profile);
    let b_peer = &b_profile.peers[0];
    assert!(b_peer.exposes_tool("stub", "stub_echo", true, &b_peer.expose, None));
}

#[test]
fn fed_cli_pair_window_opens_and_clears_for_both_comparison_outcomes() {
    let temp = TempDir::new("pair-window");
    let local_key = temp.path.join("local.key");
    let peer_key = temp.path.join("peer.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&peer_key);

    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    drop(store);

    let initial = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = initial.lines().next().unwrap().to_string();
    assert!(pairing_window_open(&store_path, &peer_pub));

    let mismatch = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        "00000 00000 00000 00000 00000 00000",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(!pairing_window_open(&store_path, &peer_pub));

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(pairing_window_open(&store_path, &peer_pub));

    let confirmed = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(confirmed.contains("paired peer"));
    assert!(!pairing_window_open(&store_path, &peer_pub));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let first_pairing = store.roster_entry(peer).unwrap().unwrap();
    assert!(first_pairing.effective_verified());
    assert_eq!(first_pairing.roster_version, 1);
    assert!(first_pairing.reenrollment_enrollment_id.is_none());
}

fn open_pairing_fixture(tag: &str) -> (TempDir, PathBuf, PathBuf, String, String) {
    let temp = TempDir::new(tag);
    let key = temp.path.join("local.key");
    keygen(&key);
    let (peer, _) = keygen(&temp.path.join("peer.key"));
    let profile = temp.path.join("profile.json");
    let store = temp.path.join("store.db");
    run_ok(&[
        "add-peer",
        profile.to_str().unwrap(),
        "--device-key",
        key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer,
    ]);
    initialize_store(&store);
    record_fixture_identity_in_store(&profile, &store);
    let opened = stdout(&[
        "pair",
        profile.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--class",
        "sim",
        "--store",
        store.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap().to_owned();
    (temp, profile, store, peer, code)
}

#[test]
fn pair_confirmation_does_not_require_window() {
    let (_temp, profile, store, peer, code) = open_pairing_fixture("confirm-without-window");
    let output = run(&[
        "pair",
        profile.to_str().unwrap(),
        "--peer",
        "peer",
        "--confirm-code",
        &code,
        "--class",
        "sim",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "confirmation must not require --window: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let db = FedStore::open(&store_descriptor(&store)).unwrap();
    assert!(db
        .roster_entry(PublicKey::from_hex(&peer).unwrap())
        .unwrap()
        .unwrap()
        .effective_verified());
    drop(db);
    assert!(!pairing_window_open(&store, &peer));
}

#[test]
fn pair_mismatch_reports_window_closed_and_reopen_required() {
    let (_temp, profile, store, peer, _) = open_pairing_fixture("mismatch-message");
    let output = run(&[
        "pair",
        profile.to_str().unwrap(),
        "--peer",
        "peer",
        "--window",
        "600",
        "--confirm-code",
        "wrong",
        "--class",
        "sim",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(!pairing_window_open(&store, &peer));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("pairing window closed") && error.contains("open a new window"),
        "mismatch must explain closure and reopening: {error}"
    );
}

#[test]
fn verify_code_confirm_accepts_explicit_store() {
    let (temp, profile, store, peer, _) = open_pairing_fixture("verify-explicit-store");
    let output = cli_command()
        .env_remove("FED_STORE_PATH")
        .args([
            "verify-code",
            profile.to_str().unwrap(),
            "--peer",
            "peer",
            "--confirm",
            "--class",
            "sim",
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "verify-code must accept explicit store: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!pairing_window_open(&store, &peer));
    for path in [
        temp.path.join("missing.db"),
        temp.path.join("unmigrated.db"),
    ] {
        if path.file_name().unwrap() == "unmigrated.db" {
            rusqlite::Connection::open(&path).unwrap();
        }
        let existed = path.exists();
        let output = cli_command()
            .env_remove("FED_STORE_PATH")
            .args([
                "verify-code",
                profile.to_str().unwrap(),
                "--peer",
                "peer",
                "--confirm",
                "--class",
                "sim",
                "--store",
                path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(
            path.exists(),
            existed,
            "confirmation must not create a store"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("start the daemon once"));
    }
}

#[test]
fn set_profile_repair_hint_names_pairing_window_code() {
    let (_temp, profile, store, _, _) = open_pairing_fixture("pairing-hint");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    doc["expose_profiles"] = serde_json::json!({"shared": {"expose": []}});
    std::fs::write(&profile, serde_json::to_vec(&doc).unwrap()).unwrap();
    let output = run(&[
        "peer",
        "set-profile",
        profile.to_str().unwrap(),
        "--peer",
        "peer",
        "--profile",
        "shared",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("code printed") && error.contains("pairing window"),
        "repair hint must name the pinned window code: {error}"
    );
}

#[test]
fn relative_device_key_profile_survives_different_daemon_cwd() {
    let temp = TempDir::new("relative-key");
    let key = temp.path.join("device.key");
    let (public, _) = keygen(&key);
    let (peer, _) = keygen(&temp.path.join("peer.key"));
    let profile = temp.path.join("profile.json");
    let public_store = fixture_public_store(&profile, Some(&key)).unwrap();
    let output = cli_command()
        .env("FED_STORE_PATH", &public_store)
        .current_dir(&temp.path)
        .args([
            "add-peer",
            profile.to_str().unwrap(),
            "--device-key",
            "device.key",
            "--name",
            "peer",
            "--pubkey",
            &peer,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    let stored_path = doc["device_key_path"].as_str().unwrap();
    assert!(
        Path::new(stored_path).is_absolute(),
        "stored device key must be independent of daemon CWD"
    );
    let other = temp.path.join("other");
    std::fs::create_dir(&other).unwrap();
    let loaded = cli_command()
        .current_dir(&other)
        .args(["fingerprint", "--store", public_store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(loaded.status.success());
    assert_eq!(
        DeviceKeypair::load(Path::new(stored_path))
            .unwrap()
            .public()
            .to_hex(),
        public
    );
}

#[test]
fn fed_cli_expired_pairing_ceremony_cannot_grant_trust() {
    let temp = TempDir::new("expired-pairing-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "0",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    assert!(!pairing_window_open(&store_path, &peer_pub));

    let expired = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "0",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(expired.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&expired.stderr).contains("expired"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(PublicKey::from_hex(&peer_pub).unwrap())
        .unwrap()
        .is_none());
}

#[test]
fn fed_cli_modern_first_contact_pairs_after_registry_sync() {
    let temp = TempDir::new("modern-first-contact");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(
            peer,
            &[],
            Some(1),
            Some("first-enrollment"),
            1,
            false,
        )
        .unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    drop(store);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    let confirmed = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert!(
        confirmed.status.success(),
        "modern first-contact confirmation failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );

    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let granted = store.roster_entry(peer).unwrap().unwrap();
    assert_eq!(granted.provenance, Provenance::Local(LocalTrust::Verified));
    assert_eq!(granted.roster_version, 1);
    assert_eq!(
        granted.reenrollment_enrollment_id.as_deref(),
        Some("first-enrollment")
    );
}

#[test]
fn fed_cli_first_contact_refuses_a_moved_registry_lineage() {
    let temp = TempDir::new("first-contact-moved-lineage");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(peer, &[], Some(1), Some("enrollment-a"), 1, false)
        .unwrap();
    drop(store);

    let opened = stdout(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let code = opened.lines().next().unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    store
        .rdv_apply_authoritative_registry_row(peer, &[], Some(2), Some("enrollment-b"), 2, false)
        .unwrap();
    drop(store);

    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
}

#[test]
fn fed_cli_stale_null_ceremony_cannot_verify_a_reenrollment() {
    let temp = TempDir::new("stale-null-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let code = stdout(&[
        "verify-code",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
    ]);

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(peer).unwrap().is_none());
    store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer_pub.clone(),
            enrollment_id: "enrollment-old".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    let mut replacement = RosterEntry::local(LocalTrust::Pending, 0);
    replacement.reenrollment_enrollment_id = Some("enrollment-replacement".into());
    let replacement = store.roster_commit(peer, replacement).unwrap();
    assert_eq!(replacement.roster_version, 1);
    store
        .rdv_record_supersession(peer, 5, "enrollment-replacement", 10)
        .unwrap();
    drop(store);

    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let current = store.roster_entry(peer).unwrap().unwrap();
    assert!(!current.effective_verified());
    assert_eq!(current.roster_version, 1);
    assert_eq!(
        current.reenrollment_enrollment_id.as_deref(),
        Some("enrollment-replacement")
    );
}

#[test]
fn verify_code_confirm_requires_and_consumes_a_pairing_ceremony() {
    let temp = TempDir::new("verify-code-ceremony");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);

    let missing = run_with_store(
        &[
            "verify-code",
            profile_path.to_str().unwrap(),
            "--peer",
            "peer",
            "--confirm",
            "--class",
            "sim",
        ],
        &store_path,
    );
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("ceremony"));

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let confirmed = run_with_store(
        &[
            "verify-code",
            profile_path.to_str().unwrap(),
            "--peer",
            "peer",
            "--confirm",
            "--class",
            "sim",
        ],
        &store_path,
    );
    assert!(confirmed.status.success());
    assert!(!pairing_window_open(&store_path, &peer_pub));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(PublicKey::from_hex(&peer_pub).unwrap())
        .unwrap()
        .unwrap()
        .effective_verified());
}

fn signed_enrollment_response(key_id: &str, device: PublicKey) -> EnrollmentResponse {
    let key = AccountSigningKeyPair::from_seed(key_id, [7; 32]);
    let payload = serde_json::json!({"type":"registry_snapshot","devices":[]});
    EnrollmentResponse {
        device_token: format!(
            "{}.seal",
            URL_SAFE_NO_PAD.encode(
                serde_json::json!({
                    "account_id": "acct-example",
                    "x25519_pubkey_hex": device.to_hex(),
                })
                .to_string()
            )
        ),
        token_expires_at_ms: DecimalString::from(1710003600000u64),
        account_signing_key: key.pin(),
        registry_snapshot: RawSignedEnvelope {
            key_id: key_id.into(),
            sig_hex: key.sign_value(&payload).unwrap(),
            payload,
        },
    }
}

#[test]
fn daemon_enroll_generates_independent_push_seal_x25519_key() {
    let temp = TempDir::new("enroll");
    let key_path = temp.path.join("device.key");
    let (_, fingerprint) = keygen(&key_path);
    let device = DeviceKeypair::load(&key_path).unwrap();
    let challenge = ChallengeBody {
        challenge_id: "01HYENROLLCHALLENGE7Q59P7R1F".to_string(),
        nonce: "11".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let enrollment = signed_enrollment_response("acct-key-01", device.public());
    let (control_url, server) = spawn_enroll_server(challenge.clone(), enrollment.clone());
    let credential_path = temp.path.join("rendezvous.json");
    let (source, result) = daemon_enroll(
        &credential_path,
        &key_path,
        &control_url,
        serde_json::json!({"device_name":"Alice Laptop","platform":"macos","dev_operator_secret":"topsecret"}),
    );
    assert_daemon_enrolled(result);
    assert_eq!(source.keypair().public().fingerprint(), fingerprint);
    let credential = source.credential().unwrap();
    assert_eq!(credential.device_token, enrollment.device_token);
    assert_eq!(
        credential.account_signing_key,
        enrollment.account_signing_key
    );
    assert!(credential.device_joined.is_empty());
    assert!(credential.acked_device_fingerprints.is_empty());
    assert!(credential.tombstones.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&credential_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/v1/device/enroll/challenge");
    assert_eq!(
        requests[0].headers.get("authorization"),
        Some(&"Bearer fake:acct-example".to_string())
    );
    assert_eq!(
        requests[0].headers.get("x-dev-enroll-secret"),
        Some(&"topsecret".to_string())
    );
    let challenge_request = parse_enroll_challenge_request(&requests[0].body).unwrap();
    assert_eq!(
        challenge_request.x25519_pubkey_hex,
        device.public().to_hex()
    );
    assert_eq!(
        challenge_request.ed25519_pubkey_hex,
        device.cloud_signing_public_hex().unwrap()
    );
    let push_seal_pubkey_hex = challenge_request
        .push_seal_pubkey_hex
        .clone()
        .expect("enrollment sends a push sealing public key");
    assert_eq!(push_seal_pubkey_hex.len(), 64);
    assert!(PublicKey::from_hex(&push_seal_pubkey_hex).is_ok());
    assert_ne!(push_seal_pubkey_hex, device.public().to_hex());
    let persisted_push_seal =
        PushSealKeypair::load(&key_path.with_extension("push-seal.key")).unwrap();
    assert_eq!(persisted_push_seal.public().to_hex(), push_seal_pubkey_hex);
    assert_eq!(challenge_request.device_name, "Alice Laptop");
    assert_eq!(challenge_request.platform, "macos");
    assert_eq!(challenge_request.capabilities, ["fed-serve"]);

    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].path, "/v1/device/enroll");
    assert_eq!(
        requests[1].headers.get("authorization"),
        Some(&"Bearer fake:acct-example".to_string())
    );
    assert_eq!(
        requests[1].headers.get("x-dev-enroll-secret"),
        Some(&"topsecret".to_string())
    );
    let enroll_request = parse_enroll_request(&requests[1].body).unwrap();
    assert_eq!(enroll_request.challenge_id, challenge.challenge_id);
    assert_eq!(enroll_request.rotation_sig_hex, None);
    assert_eq!(enroll_request.ed25519_sig_hex.len(), 128);
    assert!(is_lower_hex(&enroll_request.ed25519_sig_hex));
    assert_eq!(enroll_request.x25519_proof_hex.len(), 64);
    assert!(is_lower_hex(&enroll_request.x25519_proof_hex));

    // Build the context the way the server does: from the challenge request it
    // stored, so every member the device sent there must be bound in the proof.
    let context = EnrollPopContext::new(
        &device,
        &device,
        "acct-example",
        &challenge,
        &challenge_request.device_name,
        &challenge_request.platform,
        challenge_request.push_seal_pubkey_hex.clone(),
    )
    .unwrap()
    .with_capabilities(challenge_request.capabilities.clone());
    assert!(
        context.capabilities.as_deref() == Some(&["fed-serve".to_string()][..]),
        "the server-side context must carry the sent capabilities"
    );
    let expected_pop = prove_enroll_context(&device, &device, &context).unwrap();
    assert_eq!(enroll_request.ed25519_sig_hex, expected_pop.ed25519_sig_hex);
    assert_eq!(
        enroll_request.x25519_proof_hex,
        expected_pop.x25519_proof_hex
    );
}

#[test]
fn daemon_reenrollment_mints_fresh_push_seal_key() {
    let temp = TempDir::new("reenroll-push-seal");
    let key_path = temp.path.join("device.key");
    keygen(&key_path);
    let challenge = ChallengeBody {
        challenge_id: "01HYREENROLLPUSHSEAL7Q59P7".to_string(),
        nonce: "22".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let enrollment = signed_enrollment_response(
        "acct-key-01",
        DeviceKeypair::load(&key_path).unwrap().public(),
    );

    let first_credential = temp.path.join("first-rendezvous.json");
    let (first_url, first_server) = spawn_enroll_server(challenge.clone(), enrollment.clone());
    run_fake_enroll(&first_credential, &key_path, &first_url);
    let first_requests = first_server.join().unwrap();
    let first_push_seal = parse_enroll_challenge_request(&first_requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("first enrollment sends push sealing key");

    let second_credential = temp.path.join("second-rendezvous.json");
    let (second_url, second_server) = spawn_enroll_server(challenge, enrollment);
    run_fake_enroll(&second_credential, &key_path, &second_url);
    let second_requests = second_server.join().unwrap();
    let second_push_seal = parse_enroll_challenge_request(&second_requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("re-enrollment sends push sealing key");

    assert_ne!(second_push_seal, first_push_seal);
}

#[test]
fn daemon_enrollment_replaces_existing_push_seal_key_on_disk() {
    let temp = TempDir::new("replace-push-seal");
    let key_path = temp.path.join("device.key");
    keygen(&key_path);
    let push_seal_path = key_path.with_extension("push-seal.key");
    let old_push_seal = PushSealKeypair::generate();
    old_push_seal.save(&push_seal_path).unwrap();

    let challenge = ChallengeBody {
        challenge_id: "01HYREPLACEPUSHSEAL7Q59P7R1F".to_string(),
        nonce: "33".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::new("1710000000000").unwrap(),
    };
    let enrollment = signed_enrollment_response(
        "acct-key-01",
        DeviceKeypair::load(&key_path).unwrap().public(),
    );
    let credential_path = temp.path.join("rendezvous.json");
    let (control_url, server) = spawn_enroll_server(challenge, enrollment);
    run_fake_enroll(&credential_path, &key_path, &control_url);

    let requests = server.join().unwrap();
    let new_push_seal = parse_enroll_challenge_request(&requests[0].body)
        .unwrap()
        .push_seal_pubkey_hex
        .expect("enrollment sends push sealing key");
    assert_ne!(new_push_seal, old_push_seal.public().to_hex());

    let persisted_push_seal = PushSealKeypair::load(&push_seal_path).unwrap();
    assert_eq!(persisted_push_seal.public().to_hex(), new_push_seal);
    let push_seal_files: Vec<_> = std::fs::read_dir(&temp.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name == "device.push-seal.key")
        .collect();
    assert_eq!(push_seal_files, vec!["device.push-seal.key"]);
}

#[test]
fn failed_reenrollment_preserves_active_push_seal_key() {
    let temp = TempDir::new("failed-reenroll");
    let key = temp.path.join("device.key");
    keygen(&key);
    let active = key.with_extension("push-seal.key");
    let credential = temp.path.join("credential.json");
    let challenge = ChallengeBody {
        challenge_id: "first-challenge".into(),
        nonce: "22".repeat(32),
        server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
        expires_at_ms: DecimalString::from(1710000000000u64),
    };
    let enrollment =
        signed_enrollment_response("acct-key", DeviceKeypair::load(&key).unwrap().public());
    let (url, server) = spawn_enroll_server(challenge, enrollment);
    run_fake_enroll(&credential, &key, &url);
    server.join().unwrap();
    let old_credential = std::fs::read(&credential).unwrap();
    let old_key = std::fs::read(&active).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        read_http_request(&mut stream);
        stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    });
    let (_, result) = daemon_enroll(&credential, &key, &url, serde_json::json!({}));
    server.join().unwrap();
    assert!(matches!(
        result,
        subc_client_rs::HandlerOutcome::Error { .. }
    ));
    assert_eq!(
        std::fs::read(&active).unwrap(),
        old_key,
        "failed enrollment must preserve active push sealing key"
    );
    assert_eq!(std::fs::read(&credential).unwrap(), old_credential);
}

#[cfg(unix)]
#[test]
fn cli_profile_edit_preserves_private_mode() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new("private-profile");
    let key = temp.path.join("device.key");
    let (_, _) = keygen(&key);
    let (peer, _) = keygen(&temp.path.join("peer.key"));
    let profile = temp.path.join("profile.json");
    run_ok(&[
        "add-peer",
        profile.to_str().unwrap(),
        "--device-key",
        key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer,
    ]);
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&profile).unwrap()).unwrap();
    doc["expose_profiles"] = serde_json::json!({"private": {"expose": []}});
    std::fs::write(&profile, serde_json::to_vec(&doc).unwrap()).unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = temp.path.join("store.db");
    initialize_store(&store);
    record_fixture_identity_in_store(&profile, &store);
    let output = Command::new("/bin/sh")
        .args(["-c", "umask 022; exec \"$@\"", "sh"])
        .arg(fed_cli())
        .args([
            "expose",
            "add",
            profile.to_str().unwrap(),
            "--profile",
            "private",
            "--module",
            "module",
            "--tool",
            "read",
            "--store",
            store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::metadata(&profile).unwrap().permissions().mode() & 0o777,
        0o600,
        "profile edit must preserve private mode"
    );
}

#[test]
fn fed_cli_removed_key_commands_cannot_write_identity() {
    let temp = TempDir::new("removed-key-commands");
    let key = temp.path.join("device.key");
    let output = Command::new(fed_cli())
        .args(["keygen", key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!key.exists());
    keygen(&key);
    let before = std::fs::read(&key).unwrap();
    let output = Command::new(fed_cli())
        .args(["key", "upgrade", key.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(std::fs::read(&key).unwrap(), before);
}

#[test]
fn fed_cli_verify_code_detects_swapped_keys() {
    let temp = TempDir::new("mitm");
    let a_key = temp.path.join("a.key");
    let b_key = temp.path.join("b.key");
    let c_key = temp.path.join("c.key");
    let a_profile = temp.path.join("a-profile.json");
    let b_profile = temp.path.join("b-profile.json");

    let (a_pub, _) = keygen(&a_key);
    let (b_pub, _) = keygen(&b_key);
    let (c_pub, _) = keygen(&c_key);

    run_ok(&[
        "add-peer",
        a_profile.to_str().unwrap(),
        "--device-key",
        a_key.to_str().unwrap(),
        "--name",
        "box-b",
        "--pubkey",
        &c_pub,
    ]);
    run_ok(&[
        "add-peer",
        b_profile.to_str().unwrap(),
        "--device-key",
        b_key.to_str().unwrap(),
        "--name",
        "box-a",
        "--pubkey",
        &a_pub,
        "--address",
        "127.0.0.1:7841",
    ]);

    let code_a = stdout(&[
        "verify-code",
        a_profile.to_str().unwrap(),
        "--peer",
        "box-b",
    ]);
    let code_b = stdout(&[
        "verify-code",
        b_profile.to_str().unwrap(),
        "--peer",
        "box-a",
    ]);
    assert_ne!(code_a, code_b);
    assert_ne!(a_pub, b_pub);
}

#[test]
fn fed_cli_roster_lists_and_retires_a_pinned_unconfigured_peer() {
    let temp = TempDir::new("roster");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (configured_peer_hex, _) = keygen(&temp.path.join("configured-peer.key"));
    let (retired_peer_hex, _) = keygen(&temp.path.join("retired-peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "configured",
        "--pubkey",
        &configured_peer_hex,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let configured_peer = PublicKey::from_hex(&configured_peer_hex).unwrap();
    let retired_peer = PublicKey::from_hex(&retired_peer_hex).unwrap();
    let configured = store
        .roster_commit(configured_peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    let retired = store
        .roster_commit(retired_peer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);

    let list = run_with_store_and_profile(&["roster", "list"], &store_path, &profile_path);
    assert!(list.status.success());
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains(&format!(
        "peer_pubkey_hex={retired_peer_hex} provenance=local_verified roster_version={} profile_peer=no",
        retired.roster_version
    )));
    assert!(list_stdout.contains(&format!(
        "peer_pubkey_hex={configured_peer_hex} provenance=local_verified roster_version={} profile_peer=yes",
        configured.roster_version
    )));

    let configured_version = configured.roster_version.to_string();
    let still_configured = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &configured_peer_hex,
            "--expect-version",
            &configured_version,
        ],
        &store_path,
        &profile_path,
    );
    assert_eq!(still_configured.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&still_configured.stderr).contains("still configured"));

    let retired_version = retired.roster_version.to_string();
    let retired_result = run_with_store_and_profile(
        &[
            "roster",
            "retire",
            "--pubkey",
            &retired_peer_hex,
            "--expect-version",
            &retired_version,
        ],
        &store_path,
        &profile_path,
    );
    assert!(retired_result.status.success());
    assert!(String::from_utf8_lossy(&retired_result.stdout)
        .contains(&format!("retired {retired_peer_hex}")));

    let after = run_with_store_and_profile(&["roster", "list"], &store_path, &profile_path);
    assert!(after.status.success());
    let after_stdout = String::from_utf8_lossy(&after.stdout);
    assert!(!after_stdout.contains(&retired_peer_hex));
    assert!(after_stdout.contains(&configured_peer_hex));

    // Without FED_PROFILE and without a default profile file, the profile_peer
    // column is unavailable rather than an error. Isolate HOME so a developer
    // machine's real default profile cannot leak into this assertion.
    let unavailable = cli_command()
        .env("FED_STORE_PATH", &store_path)
        .env_remove("FED_PROFILE")
        .env("HOME", temp.path.join("empty-home"))
        .args(["roster", "list"])
        .output()
        .unwrap();
    assert!(unavailable.status.success());
    assert!(String::from_utf8_lossy(&unavailable.stdout)
        .contains("profile_peer=unavailable (FED_PROFILE is not set)"));
}

#[test]
fn fed_cli_reenrollment_pairing_is_conditional_and_devices_surface_pending() {
    let temp = TempDir::new("reenrollment-pair");
    let local_key = temp.path.join("local.key");
    let profile_path = temp.path.join("profile.json");
    let store_path = temp.path.join("store.db");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_pub, _) = keygen(&temp.path.join("peer.key"));
    run_ok(&[
        "add-peer",
        profile_path.to_str().unwrap(),
        "--device-key",
        local_key.to_str().unwrap(),
        "--name",
        "peer",
        "--pubkey",
        &peer_pub,
    ]);
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let peer = PublicKey::from_hex(&peer_pub).unwrap();
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
    pending.reenrollment_enrollment_id = Some("enrollment-a".into());
    store.roster_commit(peer, pending).unwrap();
    store
        .rdv_append_tombstone(&LocalTombstoneRecord {
            x25519_pubkey_hex: peer_pub.clone(),
            enrollment_id: "enrollment-old".into(),
            generation: DecimalString::from(1),
            supersession_generation: Some(DecimalString::from(3)),
            issued_at_ms: DecimalString::from(1),
        })
        .unwrap();
    store
        .rdv_record_supersession(peer, 5, "enrollment-a", 10)
        .unwrap();
    drop(store);

    let devices = run_ok(&["devices", "--store", store_path.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&devices.stdout)
        .contains("previously removed device re-enrolling — re-pair required"));
    let code = stdout(&[
        "verify-code",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
    ]);
    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store
        .roster_entry(peer)
        .unwrap()
        .unwrap()
        .effective_verified());
    let mut second = RosterEntry::local(LocalTrust::Pending, 0);
    second.reenrollment_enrollment_id = Some("enrollment-b".into());
    store.roster_commit(peer, second).unwrap();
    store
        .rdv_record_supersession(peer, 7, "enrollment-b", 11)
        .unwrap();
    drop(store);

    run_ok(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--store",
        store_path.to_str().unwrap(),
    ]);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let mut third = RosterEntry::local(LocalTrust::Pending, 0);
    third.reenrollment_enrollment_id = Some("enrollment-c".into());
    store.roster_commit(peer, third).unwrap();
    store
        .rdv_record_supersession(peer, 9, "enrollment-c", 12)
        .unwrap();
    drop(store);
    let stale = run(&[
        "pair",
        profile_path.to_str().unwrap(),
        "--peer",
        "peer",
        "--class",
        "sim",
        "--window",
        "600",
        "--confirm-code",
        &code,
        "--store",
        store_path.to_str().unwrap(),
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("stale"));
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let current = store.roster_entry(peer).unwrap().unwrap();
    assert!(!current.effective_verified());
    assert_eq!(
        current.reenrollment_enrollment_id.as_deref(),
        Some("enrollment-c")
    );
}

fn keygen(path: &Path) -> (String, String) {
    let key = DeviceKeypair::generate().unwrap();
    key.save(path).unwrap();
    (key.public().to_hex(), key.public().fingerprint())
}

fn fingerprint(path: &Path) -> String {
    let store = fixture_public_store(path, None).unwrap();
    stdout(&["fingerprint", "--store", store.to_str().unwrap()])
}

fn load_profile(path: &Path) -> Profile {
    let raw = std::fs::read_to_string(path).unwrap();
    let own_public_key = DeviceKeypair::load(path.with_extension("key").as_path())
        .ok()
        .map(|kp| kp.public())
        .unwrap_or_else(|| {
            let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
            let key_path = PathBuf::from(doc["device_key_path"].as_str().unwrap());
            DeviceKeypair::load(&key_path).unwrap().public()
        });
    Profile::parse(&raw, own_public_key).unwrap()
}

// The store records its first writer's descriptor and refuses any other, so the
// CLI tests open every store as the daemon does.
fn store_descriptor(path: &Path) -> StorageDescriptor {
    trust_store_descriptor(path)
}

fn initialize_store(path: &Path) {
    drop(FedStore::open(&store_descriptor(path)).unwrap());
}

fn pairing_window_open(path: &Path, peer_pubkey_hex: &str) -> bool {
    let store = FedStore::open(&store_descriptor(path)).unwrap();
    store
        .rdv_pairing_window_open(
            peer_pubkey_hex,
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        )
        .unwrap()
}

fn stdout(args: &[&str]) -> String {
    String::from_utf8(run_ok(args).stdout)
        .unwrap()
        .trim()
        .to_string()
}

fn daemon_enroll(
    credential: &Path,
    key: &Path,
    control_url: &str,
    extra: Value,
) -> (
    std::sync::Arc<fed_module::secret_source::SecretSource>,
    subc_client_rs::HandlerOutcome,
) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let data = credential.with_extension("daemon-state");
    std::fs::create_dir_all(&data).unwrap();
    let store =
        std::sync::Arc::new(FedStore::open(&store_descriptor(&data.join("store.db"))).unwrap());
    let source = std::sync::Arc::new(
        fed_module::secret_source::SecretSource::load_identity(key, store).unwrap(),
    );
    source.initialize_credential(credential).unwrap();
    let renewal = std::sync::Arc::new(fed_module::rdv_renew::production(
        source.clone(),
        control_url,
    ));
    let context = std::sync::Arc::new(
        fed_module::secret_ops::Context::new(
            source.clone(),
            key.to_path_buf(),
            control_url,
            true,
            data.join("store.db"),
            renewal,
        )
        .unwrap(),
    );
    let mut params = serde_json::json!({"account_token":"acct-example","fake_verifier":true});
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(fed_module::secret_ops::handle(
        Some(context),
        fed_module::secret_ops::ENROLL,
        Some(&subc_protocol::Principal::Direct),
        serde_json::json!({"method":fed_module::secret_ops::ENROLL,"params":params}),
    ));
    (source, result)
}

fn assert_daemon_enrolled(result: subc_client_rs::HandlerOutcome) {
    let subc_client_rs::HandlerOutcome::Response(bytes) = result else {
        panic!("{result:?}")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        serde_json::json!({"state":"active"})
    );
}

fn run_fake_enroll(credential_path: &Path, key_path: &Path, control_url: &str) {
    let (_, result) = daemon_enroll(
        credential_path,
        key_path,
        control_url,
        serde_json::json!({}),
    );
    assert_daemon_enrolled(result);
}

fn run_ok(args: &[&str]) -> std::process::Output {
    let output = run(args);
    assert!(
        output.status.success(),
        "command {:?} failed\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

// A fixture simulates daemon startup by recording only public identity halves
// before launching the CLI. The child never needs the fixture's private file.
fn fixture_public_store(profile: &Path, configured_key: Option<&Path>) -> Option<PathBuf> {
    let path = profile.with_extension("public-state").join("store.db");
    if path.exists() {
        return Some(path);
    }
    let key = configured_key.map(Path::to_path_buf).or_else(|| {
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(profile).ok()?).ok()?;
        document["device_key_path"].as_str().map(PathBuf::from)
    })?;
    let identity = DeviceKeypair::load(&key).expect("fixture identity before daemon startup");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let store = FedStore::open(&store_descriptor(&path)).unwrap();
    store
        .record_public_key(identity.public(), identity.cloud_signing_public_hex())
        .unwrap();
    Some(path)
}

fn record_fixture_identity_in_store(profile: &Path, selected: &Path) {
    let Some(public_store) = fixture_public_store(profile, None) else {
        return;
    };
    if selected == public_store || !selected.exists() {
        return;
    }
    let connection =
        rusqlite::Connection::open_with_flags(selected, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let schema: Result<u32, _> = connection.query_row(
        "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace = 'fed'",
        [],
        |row| row.get(0),
    );
    let identity: Result<Option<String>, _> = connection.query_row(
        "SELECT public_key_hex FROM fed_identity WHERE id = 0",
        [],
        |row| row.get(0),
    );
    if schema.ok() != Some(fed_module::store::STORE_SCHEMA_VERSION as u32)
        || !matches!(identity, Ok(None))
    {
        return;
    }
    drop(connection);
    let public = fed_module::store::identity_cli_public_key(&public_store).unwrap();
    let signing = fed_module::store::identity_cli_signing_key(&public_store).ok();
    FedStore::open(&store_descriptor(selected))
        .unwrap()
        .record_public_key(public, signing)
        .unwrap();
}

fn profile_argument<'a>(args: &'a [&str]) -> Option<&'a Path> {
    let path = match *args.first()? {
        "add-peer" | "verify-code" => args.get(1),
        "pair" if !args.get(1)?.starts_with('-') => args.get(1),
        "expose" if matches!(args.get(1).copied(), Some("show" | "add" | "remove")) => args.get(2),
        "expose" => args.get(1),
        "peer" => args.get(2),
        _ => None,
    }?;
    Some(Path::new(path))
}

fn public_cli_command(
    args: &[&str],
    explicit_store: Option<&Path>,
    explicit_profile: Option<&Path>,
) -> Command {
    let mut command = cli_command();
    let Some(profile) = explicit_profile.or_else(|| profile_argument(args)) else {
        return command;
    };
    let key = args
        .windows(2)
        .find(|words| words[0] == "--device-key")
        .map(|words| Path::new(words[1]));
    let Some(public_store) = fixture_public_store(profile, key) else {
        return command;
    };
    let store = explicit_store
        .or_else(|| {
            args.windows(2)
                .filter(|words| words[0] == "--store")
                .map(|words| Path::new(words[1]))
                .next_back()
        })
        .unwrap_or(&public_store);
    record_fixture_identity_in_store(profile, store);
    command.env("FED_STORE_PATH", store);
    command
}

fn run(args: &[&str]) -> std::process::Output {
    public_cli_command(args, None, None)
        .args(args)
        .output()
        .unwrap()
}

fn run_with_store(args: &[&str], store_path: &Path) -> std::process::Output {
    public_cli_command(args, Some(store_path), None)
        .env("FED_STORE_PATH", store_path)
        .args(args)
        .output()
        .unwrap()
}

fn run_with_store_and_profile(
    args: &[&str],
    store_path: &Path,
    profile_path: &Path,
) -> std::process::Output {
    public_cli_command(args, Some(store_path), Some(profile_path))
        .env("FED_STORE_PATH", store_path)
        .env("FED_PROFILE", profile_path)
        .args(args)
        .output()
        .unwrap()
}

#[derive(Debug)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn spawn_enroll_server(
    challenge: ChallengeBody,
    enrollment: EnrollmentResponse,
) -> (String, thread::JoinHandle<Vec<CapturedHttpRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let mut requests = Vec::new();
        for body in [
            serde_json::to_vec(&challenge).unwrap(),
            serde_json::to_vec(&enrollment).unwrap(),
        ] {
            let mut stream = accept_with_timeout(&listener, Duration::from_secs(30));
            // CLEAR THE INHERITED NONBLOCKING FLAG BEFORE THE READ TIMEOUT CAN
            // MEAN ANYTHING. The listener is nonblocking (so `accept` can poll a
            // deadline), and on macOS/BSD the ACCEPTED socket inherits O_NONBLOCK,
            // where Linux does not. On an inherited-nonblocking socket `read`
            // returns WouldBlock IMMEDIATELY whenever bytes have not arrived yet,
            // and `set_read_timeout` governs nothing at all -- so the deadline
            // below was decorative on the platform where this actually failed.
            //
            // That is why the failure was load-sensitive and macOS-only: the test
            // spawns the real CLI binary, which must be scheduled and finish its
            // Ed25519/X25519 proof work before its first byte arrives, and under
            // saturation it loses that race. Reproduced at 1 in 8 with the cores
            // busy; CI never saw it because Linux does not inherit the flag.
            //
            // My first fix raised the timeouts and changed nothing, which is what
            // exposed the real mechanism: a deadline cannot be too short if it is
            // never consulted.
            stream
                .set_nonblocking(false)
                .expect("the accepted stream must block so the read timeout applies");
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let request = read_http_request(&mut stream);
            write_json_response(&mut stream, &body);
            requests.push(request);
        }
        requests
    });
    (address, handle)
}

fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for enroll request"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> CapturedHttpRequest {
    let mut bytes = Vec::new();
    let mut header_end = None;
    let mut body_len = None;
    loop {
        let mut buf = [0u8; 4096];
        // Name the timeout explicitly. A read deadline expiring here arrives as
        // an Err(WouldBlock/TimedOut), and unwrapping it reported only a line
        // number -- while a genuine early close arrives as Ok(0) and reports
        // "client closed". Two different faults that read identically in a CI
        // log are two hours of looking in the wrong place.
        let read = match stream.read(&mut buf) {
            Ok(read) => read,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!(
                    "timed out waiting for the CLI subprocess to finish sending its \
                     request ({error}) -- the subprocess must be scheduled and \
                     complete its PoP crypto before the first byte arrives, so this \
                     is load-sensitive rather than a client defect"
                )
            }
            Err(error) => panic!("reading the enroll request failed: {error}"),
        };
        assert!(read > 0, "client closed before sending a full request");
        bytes.extend_from_slice(&buf[..read]);
        if header_end.is_none() {
            if let Some(idx) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = Some(idx + 4);
                body_len = Some(parse_content_length(&bytes[..idx + 4]));
            }
        }
        if let (Some(header_end), Some(body_len)) = (header_end, body_len) {
            if bytes.len() >= header_end + body_len {
                let header = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                let mut lines = header.split("\r\n");
                let request_line = lines.next().unwrap();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap().to_string();
                let path = parts.next().unwrap().to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if line.is_empty() {
                        continue;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
                let body = bytes[header_end..header_end + body_len].to_vec();
                return CapturedHttpRequest {
                    method,
                    path,
                    headers,
                    body,
                };
            }
        }
    }
}

fn parse_content_length(header: &[u8]) -> usize {
    let header = String::from_utf8(header.to_vec()).unwrap();
    for line in header.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().unwrap();
        }
    }
    panic!("request missing content-length header");
}

fn write_json_response(stream: &mut TcpStream, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
}

fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A default profile that exposes the vault to a computer peer is valid only
/// when the roster says that peer is a computer. With no `--store` or
/// FED_STORE_PATH, `roster list` must read classes from the daemon store
/// default rather than refuse the live profile as invalid.
#[test]
fn cli_defaults_roster_list_accepts_vault_exposure_for_a_default_store_computer() {
    let temp = TempDir::new("cli-defaults-roster-computer");
    let home = temp.path.join("home");
    let data = temp.path.join("data");
    let profile_path = home.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    let store_path = data.join("cortexkit/callosum/store.db");
    std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (_local_pub, _) = keygen(&local_key);
    let (computer_hex, _) = keygen(&temp.path.join("computer.key"));
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "device_key_path": local_key.to_str().unwrap(),
            "listen_addr": "127.0.0.1:0",
            "mdns_advertise": false,
            "expose_profiles": {"computer-vault": {"expose": [
                {"module": "claustrum", "operation": "federation.remote_token"}
            ]}},
            "peers": [{
                "name": "computer",
                "public_key_hex": computer_hex,
                "expose_profile": "computer-vault",
                "bind_identity": {"project_root": temp.path.to_str().unwrap(), "session": "s"}
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let computer = PublicKey::from_hex(&computer_hex).unwrap();
    let committed = store
        .roster_commit(computer, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    // Ordinary roster writes never set a class; the class comes only from the
    // operator's class write, as `roster set-class` does.
    fed_module::store::roster_cli_set_class(
        &store_path,
        computer,
        committed.roster_version,
        None,
        "computer",
    )
    .unwrap();
    let output = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args(["roster", "list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "roster list refused the live profile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains(&format!("peer_pubkey_hex={computer_hex} ")),
        "computer row missing: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// `roster list` without `--store` uses the daemon store default, and an
/// explicit `--store` still wins. A missing default store is refused without
/// creating a file.
#[test]
fn cli_defaults_roster_list_uses_daemon_store_and_explicit_overrides() {
    let temp = TempDir::new("cli-defaults-roster-list");
    let home = temp.path.join("home");
    let data = temp.path.join("data");
    let profile_path = home.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    let store_path = data.join("cortexkit/callosum/store.db");
    std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (_local_pub, _) = keygen(&local_key);
    let (configured_hex, _) = keygen(&temp.path.join("configured.key"));
    let (other_hex, _) = keygen(&temp.path.join("other.key"));
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "device_key_path": local_key.to_str().unwrap(),
            "listen_addr": "127.0.0.1:0",
            "mdns_advertise": false,
            "peers": [{
                "name": "configured",
                "public_key_hex": configured_hex,
                "bind_identity": {"project_root": temp.path.to_str().unwrap(), "session": "s"}
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let configured = PublicKey::from_hex(&configured_hex).unwrap();
    let committed = store
        .roster_commit(configured, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    // No flag and no variables: the daemon store and default profile apply.
    let output = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args(["roster", "list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "roster list with defaults failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains(&format!(
            "peer_pubkey_hex={configured_hex} provenance=local_verified roster_version={} profile_peer=yes",
            committed.roster_version
        )),
        "default store/profile not used: {stdout}"
    );
    // An explicit --store overrides the default store.
    let other_store = temp.path.join("other.db");
    initialize_store(&other_store);
    record_fixture_identity_in_store(&profile_path, &other_store);
    let other_store_handle = FedStore::open(&store_descriptor(&other_store)).unwrap();
    let other = PublicKey::from_hex(&other_hex).unwrap();
    let other_committed = other_store_handle
        .roster_commit(other, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(other_store_handle);
    let explicit = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args(["roster", "list", "--store", other_store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(explicit.status.success());
    let explicit_stdout = String::from_utf8_lossy(&explicit.stdout).into_owned();
    assert!(
        explicit_stdout.contains(&format!(
            "peer_pubkey_hex={other_hex} provenance=local_verified roster_version={} profile_peer=no",
            other_committed.roster_version
        )),
        "explicit --store did not win: {explicit_stdout}"
    );
    assert!(
        !explicit_stdout.contains(&configured_hex),
        "explicit --store listed the default store: {explicit_stdout}"
    );
    // FED_STORE_PATH wins over the default store, and an explicit --store
    // wins over FED_STORE_PATH.
    let via_env = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env("FED_STORE_PATH", &other_store)
        .env_remove("FED_PROFILE")
        .args(["roster", "list"])
        .output()
        .unwrap();
    assert!(via_env.status.success());
    let via_env_stdout = String::from_utf8_lossy(&via_env.stdout).into_owned();
    assert!(
        via_env_stdout.contains(&other_hex) && !via_env_stdout.contains(&configured_hex),
        "FED_STORE_PATH did not win over the default: {via_env_stdout}"
    );
    let explicit_beats_env = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env("FED_STORE_PATH", &other_store)
        .env_remove("FED_PROFILE")
        .args(["roster", "list", "--store", store_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(explicit_beats_env.status.success());
    let explicit_beats_env_stdout =
        String::from_utf8_lossy(&explicit_beats_env.stdout).into_owned();
    assert!(
        explicit_beats_env_stdout.contains(&configured_hex)
            && !explicit_beats_env_stdout.contains(&other_hex),
        "explicit --store did not win over FED_STORE_PATH: {explicit_beats_env_stdout}"
    );
    // A missing default store is refused and nothing is created.
    let missing_data = temp.path.join("missing-data");
    std::fs::create_dir_all(&missing_data).unwrap();
    let missing_default = missing_data.join("cortexkit/callosum/store.db");
    let refused = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &missing_data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args(["roster", "list"])
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "missing default store must be refused"
    );
    assert!(
        !missing_default.exists(),
        "refusing a missing default store must not create it"
    );
}

/// `expose show` without a file uses the default profile, and an explicit
/// file still wins.
#[test]
fn cli_defaults_expose_show_uses_default_profile() {
    let temp = TempDir::new("cli-defaults-expose-show");
    let home = temp.path.join("home");
    let data = temp.path.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let default_profile = home.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(default_profile.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (_local_pub, _) = keygen(&local_key);
    let (default_hex, _) = keygen(&temp.path.join("default-peer.key"));
    let (explicit_hex, _) = keygen(&temp.path.join("explicit-peer.key"));
    let write_profile = |path: &Path, name: &str, hex: &str| {
        std::fs::write(
            path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "device_key_path": local_key.to_str().unwrap(),
                "listen_addr": "127.0.0.1:0",
                "mdns_advertise": false,
                "peers": [{
                    "name": name,
                    "public_key_hex": hex,
                    "bind_identity": {"project_root": temp.path.to_str().unwrap(), "session": "s"}
                }]
            }))
            .unwrap(),
        )
        .unwrap();
    };
    write_profile(&default_profile, "default-peer", &default_hex);
    let explicit_profile = temp.path.join("explicit.json");
    write_profile(&explicit_profile, "explicit-peer", &explicit_hex);
    let public_store = data.join("cortexkit/callosum/store.db");
    std::fs::create_dir_all(public_store.parent().unwrap()).unwrap();
    initialize_store(&public_store);
    record_fixture_identity_in_store(&default_profile, &public_store);
    // No file argument: the default profile applies.
    let output = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_PROFILE")
        .env_remove("FED_STORE_PATH")
        .args(["expose", "show"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "expose show with defaults failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("default-peer") && stdout.contains(&default_hex),
        "default profile not used: {stdout}"
    );
    assert!(
        !stdout.contains("explicit-peer"),
        "default show listed the explicit profile: {stdout}"
    );
    // An explicit file overrides the default profile.
    let explicit = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_PROFILE")
        .env_remove("FED_STORE_PATH")
        .args(["expose", "show", explicit_profile.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(explicit.status.success());
    let explicit_stdout = String::from_utf8_lossy(&explicit.stdout).into_owned();
    assert!(
        explicit_stdout.contains("explicit-peer") && explicit_stdout.contains(&explicit_hex),
        "explicit file did not win: {explicit_stdout}"
    );
    assert!(
        !explicit_stdout.contains("default-peer"),
        "explicit show listed the default profile: {explicit_stdout}"
    );
    // FED_PROFILE wins over the default file when no path argument is given.
    let via_env = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env("FED_PROFILE", &explicit_profile)
        .env_remove("FED_STORE_PATH")
        .args(["expose", "show"])
        .output()
        .unwrap();
    assert!(via_env.status.success());
    let via_env_stdout = String::from_utf8_lossy(&via_env.stdout).into_owned();
    assert!(
        via_env_stdout.contains("explicit-peer") && !via_env_stdout.contains("default-peer"),
        "FED_PROFILE did not win over the default file: {via_env_stdout}"
    );
}

/// `roster retire` without flags uses the daemon store and default profile,
/// and an explicit `--store` still wins. A missing default store is refused
/// without creating a file.
#[test]
fn cli_defaults_roster_retire_uses_daemon_paths() {
    let temp = TempDir::new("cli-defaults-roster-retire");
    let home = temp.path.join("home");
    let data = temp.path.join("data");
    let profile_path = home.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    let store_path = data.join("cortexkit/callosum/store.db");
    std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (_local_pub, _) = keygen(&local_key);
    let (keep_hex, _) = keygen(&temp.path.join("keep.key"));
    let (retire_hex, _) = keygen(&temp.path.join("retire.key"));
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "device_key_path": local_key.to_str().unwrap(),
            "listen_addr": "127.0.0.1:0",
            "mdns_advertise": false,
            "peers": [{
                "name": "keep",
                "public_key_hex": keep_hex,
                "bind_identity": {"project_root": temp.path.to_str().unwrap(), "session": "s"}
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let keep = PublicKey::from_hex(&keep_hex).unwrap();
    let retire = PublicKey::from_hex(&retire_hex).unwrap();
    store
        .roster_commit(keep, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    let retired = store
        .roster_commit(retire, RosterEntry::local(LocalTrust::Verified, 0))
        .unwrap();
    drop(store);
    let version = retired.roster_version.to_string();
    let output = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args([
            "roster",
            "retire",
            "--pubkey",
            &retire_hex,
            "--expect-version",
            &version,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "roster retire with defaults failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(&format!("retired {retire_hex}")),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    assert!(store.roster_entry(retire).unwrap().is_none());
    assert!(store.roster_entry(keep).unwrap().is_some());
    drop(store);
    // A missing default store is refused and nothing is created.
    let missing_data = temp.path.join("missing-data");
    std::fs::create_dir_all(&missing_data).unwrap();
    let missing_default = missing_data.join("cortexkit/callosum/store.db");
    let refused = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &missing_data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args([
            "roster",
            "retire",
            "--pubkey",
            &retire_hex,
            "--expect-version",
            &version,
        ])
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "missing default store must be refused"
    );
    assert!(
        !missing_default.exists(),
        "refusing a missing default store must not create it"
    );
}

/// `roster set-class <name>` without variables resolves the name via the
/// default profile and the daemon store default.
#[test]
fn cli_defaults_set_class_resolves_name_via_default_profile() {
    use std::io::Write as _;
    let temp = TempDir::new("cli-defaults-set-class");
    let home = temp.path.join("home");
    let data = temp.path.join("data");
    let profile_path = home.join(".config/cortexkit/fed-profile.json");
    std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    let store_path = data.join("cortexkit/callosum/store.db");
    std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
    let local_key = temp.path.join("local.key");
    let (_local_pub, _) = keygen(&local_key);
    let (peer_hex, _) = keygen(&temp.path.join("peer.key"));
    std::fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "device_key_path": local_key.to_str().unwrap(),
            "listen_addr": "127.0.0.1:0",
            "mdns_advertise": false,
            "peers": [{
                "name": "peer",
                "public_key_hex": peer_hex,
                "bind_identity": {"project_root": temp.path.to_str().unwrap(), "session": "s"}
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    initialize_store(&store_path);
    record_fixture_identity_in_store(&profile_path, &store_path);
    let store = FedStore::open(&store_descriptor(&store_path)).unwrap();
    let peer = PublicKey::from_hex(&peer_hex).unwrap();
    store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    drop(store);
    let mut child = cli_command()
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &data)
        .env_remove("FED_STORE_PATH")
        .env_remove("FED_PROFILE")
        .args(["roster", "set-class", "peer", "phone"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "set-class with defaults failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout.contains("name: peer") && stdout.contains(&peer.fingerprint()),
        "default profile name not resolved: {stdout}"
    );
    let stored: Option<String> = rusqlite::Connection::open(&store_path)
        .unwrap()
        .query_row(
            "SELECT device_class FROM roster WHERE peer_pubkey_hex = ?1",
            [&peer_hex],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored.as_deref(), Some("phone"));
}
