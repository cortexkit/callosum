//! The fed-module's managed store (fed-wire §8.2, §8.4).
//!
//! Opened from the `HELLO_ACK.storage` descriptor via `cortexkit-store` (the
//! module never hand-rolls persistence). Owns three durable domains:
//!
//! - **incarnation**: UUID v4 minted when this database is first created and
//!   never changed for its lifetime. Database loss/recreation mints a fresh
//!   one, so post-loss effect ids can never collide with pre-loss ids.
//! - **block-reserved counters** for `seq` and `catalog_generation`: the
//!   durable high-water is reserved in blocks of 1024 and minting happens
//!   from RAM inside the reserved block — no per-mint fsync, and a crash can
//!   never re-mint a value (restart skips to the persisted block boundary).
//! - **audit log** (fed-wire §8.4): hash-chained rows, one per inbound call,
//!   carrying identities and decision codes but never arguments or results.
//! - **origin send-log** (fed-wire §8.8): one row per ledgered mutating call,
//!   durable before network send and durably settled before the local reply.
//! - **serving dedup ledger** (fed-wire §8.8): per-origin metadata plus one
//!   durable row per admitted mutating effect on the serving side.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fmt,
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
};

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::roster::{DeviceClass, LocalTrust, OrgMembership, Provenance, RosterEntry};
use cortexkit_store::{open_sqlite, Migration, SqliteStore, StorageDescriptor, StoreError};
use fed_core::{
    authority_digest::{
        digest_authority_payload, digest_authority_payload_from_exposure_hash, digest_exposure_set,
        AuthorityPayload, Digest, ExposureSetDigest,
    },
    frame::{EffectRef, HelloAnnouncement, KeyRecord, VersionedKey, KEY_RECORD_MAX_KINDS},
    identity::PublicKey,
    profile::{parse_federation_exposure, ExposeEntry, DEFAULT_MAX_BODY_BYTES},
    rdv::{Candidate, DecimalString, LocalTombstoneRecord, A4_TTL_MS, ASSERTION_TTL_MS},
    strict_json::MAX_SAFE_INT,
};
use rusqlite::{OptionalExtension, TransactionBehavior};
use subc_protocol::MachineId;

impl rusqlite::types::FromSql for DeviceClass {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        match value.as_str()? {
            "phone" => Ok(Self::Phone),
            "sim" => Ok(Self::Sim),
            "mac" => Ok(Self::Mac),
            other => Err(rusqlite::types::FromSqlError::Other(Box::new(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown device_class {other:?}"),
                ),
            ))),
        }
    }
}

/// Counter block size: one durable write per 1024 mints.
const BLOCK: u64 = 1024;

/// Schema version compiled into this binary, defined by the migration count.
pub const STORE_SCHEMA_VERSION: usize = MIGRATIONS.len();

/// Recorded origin bodies remain available for at least this long before compaction.
pub const BODY_RETENTION_FLOOR_MS: u64 = 3_600_000;

/// Logical body bytes compacted in one transaction under normal operation.
const SEND_LOG_COMPACTION_BATCH_BYTES: u64 = DEFAULT_MAX_BODY_BYTES;

const RDV_TOMBSTONE_SUMMARY_BACKFILL_MARKER: &str = "rdv_tombstone_summary_v21";
const LEGACY_AUTHORITY_MIGRATION_MARKER: &str = "legacy_orggrant_to_authority_v1";
const AUTHORITY_RETENTION_SKEW_MS: u64 = 120_000;
const AUTHORITY_RETAIN_MS: u64 = ASSERTION_TTL_MS + AUTHORITY_RETENTION_SKEW_MS;
/// Bound text copied from a relay close frame into diagnostic storage.
const MAX_RELAY_ATTEMPT_TEXT_BYTES: usize = 256;
/// Maximum total on-disk bytes allowed for the authority tables and their indexes.
pub const MAX_AUTHORITY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_AUTHORITY_ROWS: i64 = 100_000;
const WAN_REACHABILITY_VERDICT_COLUMNS: &str =
    "fingerprint, verdict, observed_ip, port, verified_unix_ms, expires_unix_ms";
const TRUST_IMPORT_MARKER: &str = "trust_import_v1";
const TRUST_STORE_MODULE_ID: &str = "callosum";
const TRUST_STORE_NAMESPACE: &str = "default";
const TRUST_IMPORT_SIDECAR: &str = "trust-import.json";
const ROSTER_RETIREMENTS_JOURNAL: &str = "roster-retirements.jsonl";

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum TrustSqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(String),
}

type TrustRow = BTreeMap<String, TrustSqlValue>;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TrustDocument {
    schema_version: u32,
    source_incarnation: String,
    /// The machine id recorded in the exported store's `fed_identity`: the
    /// machine the trust belongs to, not necessarily the one that ran the
    /// export. Absent when the store recorded none, and in every document
    /// exported before the field existed; import compares it only when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_id: Option<MachineId>,
    tables: BTreeMap<String, Vec<TrustRow>>,
    digest: String,
}

/// The bytes the document digest is computed over, serialized in field order.
///
/// `machine_id` is skipped when absent, so a document without it hashes to
/// exactly the bytes it hashed to before the field existed and older exports
/// still verify. It is placed first so the field order stays alphabetical,
/// which is the order a sorted JSON object of the same fields would have.
#[derive(serde::Serialize)]
struct TrustDigestInput<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<&'a MachineId>,
    schema_version: u32,
    source_incarnation: &'a str,
    tables: &'a BTreeMap<String, Vec<TrustRow>>,
}

#[derive(Debug)]
pub struct TrustExportArtifact {
    pub bytes: Vec<u8>,
    pub source_incarnation: String,
    pub digest: String,
}

#[derive(Debug)]
pub struct TrustImportReceipt {
    pub source_incarnation: String,
    pub digest: String,
    pub retirements_reapplied: u64,
}

#[derive(Clone, Copy)]
struct TrustTableSpec {
    name: &'static str,
    columns: &'static [&'static str],
    order_by: &'static str,
}

const TRUST_TABLES: &[TrustTableSpec] = &[
    TrustTableSpec {
        name: "roster",
        columns: &[
            "peer_pubkey_hex",
            "provenance",
            "roster_version",
            "device_epoch",
            "org",
            "account",
            "membership_epoch",
            "grant_ref",
            "session_assertion_anchor_ms",
            "resync_required",
            "reenrollment_enrollment_id",
            // Human-verified at the pairing ceremony, so it is trust state.
            // `ceremony_counter` is deliberately absent: an imported store
            // starts every row at 0, and no session survives an import.
            "peer_machine_id",
            "device_class",
        ],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "rdv_supersession",
        columns: &[
            "peer_pubkey_hex",
            "superseded_through_generation",
            "reenrollment_enrollment_id",
            "authoritative_server_seq",
        ],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "rdv_tombstones",
        columns: &[
            "x25519_pubkey_hex",
            "enrollment_id",
            "generation",
            "issued_at_ms",
            "record_json",
            "created_ms",
            "supersession_generation",
        ],
        order_by: "row_id",
    },
    TrustTableSpec {
        name: "legacy_unattributed_fence",
        columns: &["id", "latched_at_ms"],
        order_by: "id",
    },
    TrustTableSpec {
        name: "fed_migration_markers",
        columns: &["name", "applied_ms"],
        order_by: "name",
    },
    TrustTableSpec {
        name: "exposure_set",
        columns: &["id", "content_hash", "entry_count", "payload"],
        order_by: "id",
    },
    TrustTableSpec {
        name: "account_standing",
        columns: &[
            "org",
            "account",
            "membership_epoch",
            "authority_version",
            "authority_version_floor",
            "conflict_at_version",
            "severity",
            "generation",
            "provenance",
            "role",
            "ceiling_tier",
            "ceiling_credential",
            "ceiling_financial",
            "exposure_id",
            "payload_hash",
            "last_verified_ms",
            "fenced_at_ms",
            "retain_until_ms",
        ],
        order_by: "org, account",
    },
    TrustTableSpec {
        name: "device_binding",
        columns: &[
            "peer_static",
            "account",
            "device_epoch",
            "generation",
            "last_seen_ms",
            "retain_until_ms",
        ],
        order_by: "peer_static, account",
    },
    TrustTableSpec {
        name: "local_org_authority",
        columns: &[
            "org",
            "membership_epoch",
            "authority_version",
            "authority_version_floor",
            "severity",
            "generation",
            "fenced_at_ms",
        ],
        order_by: "org",
    },
    TrustTableSpec {
        name: "org_authority_floor",
        columns: &["org", "max_floor"],
        order_by: "org",
    },
    TrustTableSpec {
        name: "org_authority_regression",
        columns: &["org", "observed_version", "required_floor", "latched_at_ms"],
        order_by: "org",
    },
    TrustTableSpec {
        name: "fed_exposure",
        columns: &[
            "peer_pubkey_hex",
            "org_grant_exposure",
            "exposure_provenance",
            "exposure_generation",
            "authority_generation",
        ],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "peer_epoch_poison",
        columns: &["peer_fp", "peer_ledger_epoch", "poisoned_ms", "reason"],
        order_by: "peer_fp, peer_ledger_epoch",
    },
    TrustTableSpec {
        name: "ledger_incarnation_generation",
        columns: &["peer_fp", "incarnation", "attested_generation"],
        order_by: "peer_fp, incarnation",
    },
];

const NEVER_RESTORE_TABLES: &[&str] = &[
    "dedup_ledger",
    "send_log",
    "ledger_meta",
    "ledger_confirmed_ranges",
    "ledger_peer_usage",
    "fed_counters",
    "fed_audit",
    "fed_audit_checkpoint",
];

const DERIVED_TABLES: &[&str] = &[
    "rdv_tombstone_summary",
    "rdv_tombstone_revision",
    "sqlite_sequence",
];

const EPHEMERAL_TABLES: &[&str] = &[
    "rdv_candidates",
    "rdv_registry_platform",
    "rdv_join_notices",
    "rdv_ack_outbox",
    "rdv_pairing_windows",
    "rdv_pairing_ceremonies",
    "rdv_relay_attempts",
    "wan_reachability_verdicts",
];
const AUTHORITY_TABLES: &[&str] = &[
    "account_standing",
    "exposure_set",
    "device_binding",
    "local_org_authority",
    "org_authority_floor",
    "org_authority_regression",
    "legacy_unattributed_fence",
];

const RDV_TOMBSTONE_RECONCILIATION_QUERY: &str = "SELECT EXISTS(
                SELECT 1 FROM rdv_tombstones
                 WHERE x25519_pubkey_hex = ?1
             ),
             summary.peer_pubkey_hex IS NOT NULL,
             revision.peer_pubkey_hex IS NOT NULL,
             summary.classification,
             summary.max_supersession_generation,
             summary.max_enrollment_id,
             summary.legacy_enrollment_id,
             summary.validation_failure,
             summary.permanently_tombstoned,
             summary.history_revision,
             revision.history_revision
        FROM (SELECT 1) AS singleton
        LEFT JOIN rdv_tombstone_summary AS summary
          ON summary.peer_pubkey_hex = ?1
        LEFT JOIN rdv_tombstone_revision AS revision
          ON revision.peer_pubkey_hex = ?1";

const RDV_TOMBSTONE_PREDICATE_QUERY: &str = "SELECT EXISTS(
                SELECT 1 FROM rdv_tombstones
                 WHERE x25519_pubkey_hex = ?1
             ),
             summary.peer_pubkey_hex IS NOT NULL,
             revision.peer_pubkey_hex IS NOT NULL,
             summary.max_supersession_generation,
             summary.permanently_tombstoned,
             summary.history_revision,
             revision.history_revision,
             supersession.superseded_through_generation
        FROM (SELECT 1) AS singleton
        LEFT JOIN rdv_tombstone_summary AS summary
          ON summary.peer_pubkey_hex = ?1
        LEFT JOIN rdv_tombstone_revision AS revision
          ON revision.peer_pubkey_hex = ?1
        LEFT JOIN rdv_supersession AS supersession
          ON supersession.peer_pubkey_hex = ?1";

// Enumerate epoch keys with explicit loose seeks. A DISTINCT over the age-leading
// index visits every eligible body and rebuilds that work after each bounded batch.
// The recursive queue has one row per epoch; each correlated subquery seeks the
// next key or probes that epoch's retention cutoff through the epoch-first index.
const SEND_LOG_COMPACTION_EPOCHS_QUERY: &str = "WITH RECURSIVE epoch_keys(peer_ledger_epoch) AS (
          SELECT MIN(peer_ledger_epoch)
            FROM send_log INDEXED BY send_log_compaction_eligible_by_epoch
           WHERE peer_fp = ?1
             AND state = 'recorded'
             AND body_compacted = 0
             AND outcome_body IS NOT NULL
             AND peer_ledger_epoch IS NOT NULL
             AND settled_ms IS NOT NULL
          UNION ALL
          SELECT (
              SELECT MIN(candidate.peer_ledger_epoch)
                FROM send_log AS candidate INDEXED BY send_log_compaction_eligible_by_epoch
               WHERE candidate.peer_fp = ?1
                 AND candidate.state = 'recorded'
                 AND candidate.body_compacted = 0
                 AND candidate.outcome_body IS NOT NULL
                 AND candidate.peer_ledger_epoch IS NOT NULL
                 AND candidate.settled_ms IS NOT NULL
                 AND candidate.peer_ledger_epoch > epoch_keys.peer_ledger_epoch
          )
            FROM epoch_keys
           WHERE epoch_keys.peer_ledger_epoch IS NOT NULL
      )
      SELECT epoch_keys.peer_ledger_epoch
        FROM epoch_keys
       WHERE epoch_keys.peer_ledger_epoch IS NOT NULL
         AND EXISTS (
             SELECT 1
               FROM send_log AS eligible INDEXED BY send_log_compaction_eligible_by_epoch
              WHERE eligible.peer_fp = ?1
                AND eligible.peer_ledger_epoch = epoch_keys.peer_ledger_epoch
                AND eligible.state = 'recorded'
                AND eligible.body_compacted = 0
                AND eligible.outcome_body IS NOT NULL
                AND eligible.peer_ledger_epoch IS NOT NULL
                AND eligible.settled_ms IS NOT NULL
                AND eligible.settled_ms <= ?2
              LIMIT 1
         )";

// Force the ordered partial index: SQLite otherwise favors the recorded-history
// index for `ORDER BY seq` and filters every already-compacted row.
const SEND_LOG_COMPACTION_CANDIDATES_QUERY: &str =
    "SELECT incarnation, seq, LENGTH(outcome_body), body_digest
       FROM send_log INDEXED BY send_log_compaction_candidates
      WHERE peer_fp = ?1
        AND peer_ledger_epoch = ?2
        AND mutating = 1
        AND state = 'recorded'
        AND body_compacted = 0
        AND outcome_body IS NOT NULL
        AND settled_ms IS NOT NULL
        AND settled_ms <= ?3
        AND seq <= ?4
      ORDER BY seq ASC
      LIMIT ?5";

const SEND_LOG_RECORDED_BODY_BYTES_QUERY: &str = "SELECT COALESCE(SUM(LENGTH(outcome_body)), 0)
       FROM send_log INDEXED BY send_log_recorded_body
      WHERE peer_fp = ?1
        AND state = 'recorded'
        AND outcome_body IS NOT NULL";

const SEND_LOG_HAS_RECORDED_FOR_EPOCH_QUERY: &str = "SELECT 1 FROM send_log
      WHERE peer_fp = ?1 AND peer_ledger_epoch = ?2 AND state = 'recorded'
      LIMIT 1";

const SEND_LOG_RECORDED_SENTINEL_META_QUERY: &str = "SELECT incarnation, seq FROM send_log
      WHERE peer_fp = ?1 AND peer_ledger_epoch = ?2 AND state = 'recorded'
      ORDER BY seq DESC LIMIT 1";

const AUDIT_K_AGE_QUERY: &str = "WITH w AS (SELECT MIN(row_id) AS min_in
                                      FROM fed_audit
                                     WHERE ts_unix_ms >= ?1)
                              SELECT row_id
                                FROM fed_audit
                               WHERE row_id < COALESCE((SELECT min_in FROM w),
                                                       (SELECT MAX(row_id) FROM fed_audit) + 1)
                               ORDER BY row_id DESC
                               LIMIT 1";

const AUDIT_AGE_PREFIX_REMAINS_QUERY: &str = "WITH w AS (SELECT MIN(row_id) AS min_in
                                                   FROM fed_audit
                                                  WHERE ts_unix_ms >= ?1)
                                           SELECT 1
                                             FROM fed_audit
                                            WHERE row_id < COALESCE((SELECT min_in FROM w),
                                                                    (SELECT MAX(row_id) FROM fed_audit) + 1)
                                            LIMIT 1";

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
            CREATE TABLE fed_identity (
                id INTEGER PRIMARY KEY CHECK (id = 0),
                incarnation TEXT NOT NULL
            );
            CREATE TABLE fed_counters (
                name TEXT PRIMARY KEY,
                reserved INTEGER NOT NULL
            );
            CREATE TABLE fed_audit (
                row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_unix_ms INTEGER NOT NULL,
                peer_fingerprint TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                seq INTEGER NOT NULL,
                module TEXT NOT NULL,
                tool TEXT NOT NULL,
                decision TEXT NOT NULL,
                outcome TEXT,
                duration_ms INTEGER,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 2,
        statements: "
            CREATE TABLE send_log (
                incarnation TEXT NOT NULL,
                seq INTEGER NOT NULL,
                peer_fp TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('intent', 'sent', 'recorded', 'not_sent', 'ambiguous')),
                module TEXT NOT NULL,
                name TEXT NOT NULL,
                mutating INTEGER NOT NULL CHECK (mutating IN (0, 1)),
                outcome_kind TEXT NULL,
                outcome_body BLOB NULL,
                created_ms INTEGER NOT NULL,
                settled_ms INTEGER NULL,
                PRIMARY KEY (incarnation, seq)
            );
            CREATE INDEX send_log_peer_seq ON send_log (peer_fp, incarnation, seq);
            CREATE INDEX send_log_unsettled ON send_log (state, peer_fp, incarnation, seq);
        ",
    },
    Migration {
        version: 3,
        statements: "
            ALTER TABLE fed_identity ADD COLUMN ledger_epoch TEXT;
            CREATE TABLE dedup_ledger (
                peer_fp TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                seq INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('admitted', 'recorded')),
                outcome_kind TEXT NULL,
                outcome_body BLOB NULL,
                admitted_ms INTEGER NOT NULL,
                recorded_ms INTEGER NULL,
                PRIMARY KEY (peer_fp, incarnation, seq)
            );
            CREATE INDEX dedup_ledger_peer_state_seq
                ON dedup_ledger (peer_fp, incarnation, state, seq);
            CREATE TABLE ledger_meta (
                peer_fp TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                high_water_seq INTEGER NOT NULL,
                expired_floor_seq INTEGER NOT NULL,
                confirmed_watermark_seq INTEGER NOT NULL,
                PRIMARY KEY (peer_fp, incarnation)
            );
        ",
    },
    Migration {
        version: 4,
        statements: "
            CREATE TABLE rdv_candidates (
                peer_pubkey_hex TEXT NOT NULL,
                candidate_key TEXT NOT NULL,
                candidate_json TEXT NOT NULL,
                updated_ms INTEGER NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, candidate_key)
            );
            CREATE INDEX rdv_candidates_peer
                ON rdv_candidates (peer_pubkey_hex, updated_ms DESC);
            CREATE TABLE rdv_tombstones (
                row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                x25519_pubkey_hex TEXT NOT NULL,
                enrollment_id TEXT NOT NULL,
                generation TEXT NOT NULL,
                issued_at_ms TEXT NOT NULL,
                record_json TEXT NOT NULL,
                created_ms INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX rdv_tombstones_unique_generation
                ON rdv_tombstones (x25519_pubkey_hex, generation);
            CREATE INDEX rdv_tombstones_pubkey
                ON rdv_tombstones (x25519_pubkey_hex, row_id DESC);
        ",
    },
    Migration {
        version: 5,
        statements: "
            ALTER TABLE ledger_meta
                ADD COLUMN reachable_time_ms INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE dedup_ledger
                ADD COLUMN admitted_reachable_ms INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE dedup_ledger
                ADD COLUMN recorded_reachable_ms INTEGER NULL;
        ",
    },
    Migration {
        version: 6,
        statements: "
            ALTER TABLE send_log ADD COLUMN peer_incarnation TEXT NULL;
            ALTER TABLE send_log ADD COLUMN peer_ledger_epoch TEXT NULL;
            CREATE INDEX send_log_peer_epoch_recorded
                ON send_log (peer_fp, peer_ledger_epoch, state, seq DESC);
            CREATE TABLE peer_epoch_poison (
                peer_fp TEXT NOT NULL,
                peer_ledger_epoch TEXT NOT NULL,
                poisoned_ms INTEGER NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (peer_fp, peer_ledger_epoch)
            );
        ",
    },
    Migration {
        version: 7,
        statements: "
            CREATE INDEX IF NOT EXISTS send_log_mutating_peer_seq
                ON send_log (peer_fp, seq) WHERE mutating = 1;
            CREATE INDEX IF NOT EXISTS send_log_mutating_unsettled_peer_seq
                ON send_log (peer_fp, seq)
                WHERE mutating = 1 AND state IN ('intent', 'sent');
        ",
    },
    Migration {
        version: 8,
        statements: "
            ALTER TABLE fed_audit
                ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1;
        ",
    },
    Migration {
        version: 9,
        statements: "
            ALTER TABLE dedup_ledger
                ADD COLUMN reservation_bytes INTEGER NOT NULL DEFAULT 0;
            CREATE TABLE ledger_peer_usage (
                peer_fp TEXT PRIMARY KEY,
                row_count INTEGER NOT NULL CHECK (row_count >= 0),
                reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes >= 0),
                settled_bytes INTEGER NOT NULL CHECK (settled_bytes >= 0)
            );
            INSERT INTO ledger_peer_usage
                (peer_fp, row_count, reserved_bytes, settled_bytes)
            SELECT peer_fp,
                   COUNT(*),
                   0,
                   COALESCE(SUM(
                       CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END
                   ), 0)
            FROM dedup_ledger
            GROUP BY peer_fp;
        ",
    },
    Migration {
        version: 10,
        statements: r#"
            DROP INDEX rdv_candidates_peer;
            ALTER TABLE rdv_candidates RENAME TO rdv_candidates_legacy;
            CREATE TABLE rdv_candidates (
                peer_pubkey_hex TEXT NOT NULL,
                candidate_key TEXT NOT NULL,
                candidate_json TEXT NOT NULL,
                updated_ms INTEGER NOT NULL,
                received_at_ms INTEGER NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, candidate_key)
            );
            CREATE INDEX rdv_candidates_peer
                ON rdv_candidates (peer_pubkey_hex, updated_ms DESC);
            INSERT INTO rdv_candidates
                (peer_pubkey_hex, candidate_key, candidate_json, updated_ms, received_at_ms)
            SELECT peer_pubkey_hex,
                   json_extract(candidate_json, '$.kind') || '|' ||
                   COALESCE(json_extract(candidate_json, '$.addr'), ''),
                   candidate_json,
                   updated_ms,
                   updated_ms
            FROM (
                SELECT legacy.*,
                       ROW_NUMBER() OVER (
                           PARTITION BY peer_pubkey_hex,
                               json_extract(candidate_json, '$.kind'),
                               COALESCE(json_extract(candidate_json, '$.addr'), '')
                           ORDER BY CAST(json_extract(candidate_json, '$.generation') AS INTEGER) DESC,
                                    updated_ms DESC
                       ) AS row_number
                FROM rdv_candidates_legacy AS legacy
            )
            WHERE row_number = 1;
            DROP TABLE rdv_candidates_legacy;
        "#,
    },
    Migration {
        version: 11,
        statements: r#"
            CREATE TABLE rdv_join_notices (
                join_event_id TEXT PRIMARY KEY,
                device_pubkey TEXT NOT NULL,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                issued_at_ms TEXT NOT NULL,
                acked_at_ms INTEGER NULL
            );
            CREATE INDEX rdv_join_notices_pending
                ON rdv_join_notices (device_pubkey, acked_at_ms, issued_at_ms);
            CREATE TABLE rdv_ack_outbox (
                join_event_id TEXT PRIMARY KEY,
                requested_at_ms INTEGER NOT NULL,
                FOREIGN KEY (join_event_id) REFERENCES rdv_join_notices(join_event_id)
            );
        "#,
    },
    Migration {
        version: 12,
        statements: "
            CREATE TABLE rdv_pairing_windows (
                peer_pubkey_hex TEXT PRIMARY KEY,
                expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0)
            );
        ",
    },
    Migration {
        version: 13,
        statements: r#"
            CREATE TABLE IF NOT EXISTS roster (
                peer_pubkey_hex TEXT PRIMARY KEY,
                provenance TEXT NOT NULL CHECK (provenance IN (
                    'local_pending', 'local_verified', 'local_revoked',
                    'org_member', 'org_suspended', 'org_dissolved', 'org_tombstoned'
                )),
                roster_version INTEGER NOT NULL CHECK (roster_version >= 0),
                device_epoch INTEGER NOT NULL CHECK (device_epoch >= 0),
                org TEXT NULL,
                account TEXT NULL,
                membership_epoch INTEGER NULL,
                grant_ref TEXT NULL,
                session_assertion_anchor_ms INTEGER NULL
            );
            CREATE TABLE IF NOT EXISTS fed_migration_markers (
                name TEXT PRIMARY KEY,
                applied_ms INTEGER NOT NULL
            );
        "#,
    },
    Migration {
        version: 14,
        statements: "ALTER TABLE roster ADD COLUMN resync_required INTEGER NOT NULL DEFAULT 0 CHECK (resync_required IN (0, 1));",
    },
    Migration {
        version: 15,
        statements: "
            ALTER TABLE send_log ADD COLUMN body_compacted INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE send_log ADD COLUMN body_digest BLOB;
        ",
    },
    Migration {
        version: 16,
        statements: "
            ALTER TABLE rdv_tombstones ADD COLUMN supersession_generation TEXT NULL;
            ALTER TABLE roster ADD COLUMN reenrollment_enrollment_id TEXT NULL;
            CREATE TABLE rdv_supersession (
                peer_pubkey_hex TEXT PRIMARY KEY,
                superseded_through_generation TEXT NOT NULL,
                reenrollment_enrollment_id TEXT NOT NULL CHECK (length(reenrollment_enrollment_id) > 0),
                authoritative_server_seq TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 17,
        statements: "
            CREATE TABLE fed_exposure (
                peer_pubkey_hex TEXT PRIMARY KEY,
                org_grant_exposure TEXT NULL,
                exposure_provenance TEXT NOT NULL CHECK (exposure_provenance IN ('local', 'org_grant')),
                exposure_generation INTEGER NOT NULL CHECK (exposure_generation >= 0),
                authority_generation INTEGER NOT NULL CHECK (authority_generation >= 0)
            );
        ",
    },
    Migration {
        version: 18,
        statements: "
            CREATE INDEX send_log_compaction_eligible
                ON send_log (peer_fp, peer_ledger_epoch)
                WHERE state = 'recorded'
                  AND body_compacted = 0
                  AND outcome_body IS NOT NULL
                  AND peer_ledger_epoch IS NOT NULL;
        ",
    },
    Migration {
        version: 19,
        statements: "
            CREATE INDEX send_log_compaction_candidates
                ON send_log (peer_fp, peer_ledger_epoch, seq)
                WHERE mutating = 1
                  AND state = 'recorded'
                  AND body_compacted = 0
                  AND outcome_body IS NOT NULL
                  AND settled_ms IS NOT NULL;
        ",
    },
    Migration {
        version: 20,
        statements: "
            CREATE TABLE rdv_tombstone_revision (
                peer_pubkey_hex TEXT PRIMARY KEY,
                history_revision INTEGER NOT NULL
                    CHECK (typeof(history_revision) = 'integer' AND history_revision >= 0)
            );
            CREATE TABLE rdv_tombstone_summary (
                peer_pubkey_hex TEXT PRIMARY KEY,
                max_supersession_generation TEXT NULL,
                permanently_tombstoned INTEGER NOT NULL
                    CHECK (permanently_tombstoned IN (0, 1)),
                history_revision INTEGER NOT NULL
                    CHECK (typeof(history_revision) = 'integer' AND history_revision >= 0),
                CHECK (
                    permanently_tombstoned = 1
                    OR max_supersession_generation IS NOT NULL
                )
            );
            CREATE TRIGGER rdv_tombstone_revision_insert
            AFTER INSERT ON rdv_tombstones
            BEGIN
                INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
                VALUES (NEW.x25519_pubkey_hex, 1)
                ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    history_revision = history_revision + 1;
            END;
            CREATE TRIGGER rdv_tombstone_revision_update
            AFTER UPDATE ON rdv_tombstones
            BEGIN
                INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
                VALUES (OLD.x25519_pubkey_hex, 1)
                ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    history_revision = history_revision + 1;
                INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
                SELECT NEW.x25519_pubkey_hex, 1
                 WHERE NEW.x25519_pubkey_hex != OLD.x25519_pubkey_hex
                ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    history_revision = history_revision + 1;
            END;
            CREATE TRIGGER rdv_tombstone_revision_delete
            AFTER DELETE ON rdv_tombstones
            BEGIN
                INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
                VALUES (OLD.x25519_pubkey_hex, 1)
                ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    history_revision = history_revision + 1;
            END;
        ",
    },
    Migration {
        version: 21,
        statements: "
            ALTER TABLE rdv_tombstone_summary ADD COLUMN classification TEXT NULL;
            ALTER TABLE rdv_tombstone_summary ADD COLUMN max_enrollment_id TEXT NULL;
            ALTER TABLE rdv_tombstone_summary ADD COLUMN legacy_enrollment_id TEXT NULL;
            ALTER TABLE rdv_tombstone_summary ADD COLUMN validation_failure TEXT NULL;
        ",
    },
    Migration {
        version: 22,
        statements: "
            DROP INDEX send_log_compaction_eligible;
            CREATE INDEX send_log_compaction_eligible_by_age
                ON send_log (peer_fp, settled_ms, peer_ledger_epoch)
                WHERE state = 'recorded'
                  AND body_compacted = 0
                  AND outcome_body IS NOT NULL
                  AND settled_ms IS NOT NULL
                  AND peer_ledger_epoch IS NOT NULL;
        ",
    },
    // Retain v22's age-first index for global cutoff range scans. The epoch-first
    // companion lets discovery seek distinct epoch keys and probe age within one key.
    Migration {
        version: 23,
        statements: "
            CREATE INDEX send_log_compaction_eligible_by_epoch
                ON send_log (peer_fp, peer_ledger_epoch, settled_ms)
                WHERE state = 'recorded'
                  AND body_compacted = 0
                  AND outcome_body IS NOT NULL
                  AND settled_ms IS NOT NULL
                  AND peer_ledger_epoch IS NOT NULL;
        ",
    },
    Migration {
        version: 24,
        statements: "
            CREATE INDEX send_log_recorded_body
                ON send_log (peer_fp)
                WHERE state = 'recorded'
                  AND outcome_body IS NOT NULL;
        ",
    },
    Migration {
        version: 25,
        statements: "
            CREATE TABLE fed_audit_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                sealed_row_id INTEGER NOT NULL,
                sealed_row_hash BLOB NOT NULL,
                sealed_at_unix_ms INTEGER NOT NULL,
                pruned_rows INTEGER NOT NULL
            );
            CREATE INDEX fed_audit_ts ON fed_audit (ts_unix_ms, row_id);
        ",
    },
    // v26 creates the per-org authority tables. `F12-*` markers in the CHECK
    // constraints below and in the tests name invariants defined in
    // docs/design/f12-authority-domains.md, which is the normative source; the
    // rules are cited rather than restated so there is one copy to keep true.
    Migration {
        version: 26,
        statements: "
            CREATE TABLE account_standing (
              org TEXT NOT NULL,
              account TEXT NOT NULL,
              membership_epoch INTEGER NOT NULL CHECK (membership_epoch BETWEEN 0 AND 9007199254740991),
              authority_version INTEGER NOT NULL CHECK (authority_version BETWEEN 0 AND 9007199254740991),
              authority_version_floor INTEGER NOT NULL CHECK (authority_version_floor BETWEEN 0 AND 9007199254740991),
              conflict_at_version INTEGER CHECK (conflict_at_version IS NULL OR conflict_at_version BETWEEN 0 AND 9007199254740991),
              severity TEXT NOT NULL CHECK (severity IN ('member','suspended','tombstoned','dissolved')),
              generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 9007199254740991),
              provenance TEXT,
              -- F12-POLICY-COMPLETE
              role TEXT,
              ceiling_tier INTEGER CHECK (ceiling_tier IS NULL OR ceiling_tier BETWEEN 1 AND 5),
              ceiling_credential TEXT CHECK (ceiling_credential IS NULL OR ceiling_credential IN ('ask','allowed')),
              ceiling_financial TEXT CHECK (ceiling_financial IS NULL OR ceiling_financial IN ('ask','allowed')),
              exposure_id INTEGER REFERENCES exposure_set(id) ON DELETE RESTRICT,
              payload_hash BLOB CHECK (payload_hash IS NULL OR length(payload_hash) = 32),
              last_verified_ms INTEGER CHECK (last_verified_ms IS NULL OR last_verified_ms >= 0),
              fenced_at_ms INTEGER CHECK (fenced_at_ms IS NULL OR fenced_at_ms >= 0),
              retain_until_ms INTEGER CHECK (retain_until_ms IS NULL
                OR retain_until_ms >= COALESCE(fenced_at_ms, last_verified_ms)),
              CHECK ((role IS NULL) = (ceiling_tier IS NULL)
                 AND (role IS NULL) = (ceiling_credential IS NULL)
                 AND (role IS NULL) = (ceiling_financial IS NULL)
                 AND (role IS NULL) = (exposure_id IS NULL)
                 AND (role IS NULL) = (payload_hash IS NULL)),
              CHECK (severity <> 'member' OR role IS NOT NULL),
              -- F12-SEVERITY-DERIVED
              CHECK (CASE severity
                WHEN 'member'    THEN fenced_at_ms IS NULL
                                  AND last_verified_ms IS NOT NULL
                                  AND retain_until_ms IS NOT NULL
                WHEN 'suspended' THEN fenced_at_ms IS NOT NULL
                                  AND last_verified_ms IS NULL
                                  AND retain_until_ms IS NOT NULL
                ELSE fenced_at_ms IS NOT NULL
                 AND last_verified_ms IS NULL
                 AND retain_until_ms IS NULL
              END),
              PRIMARY KEY (org, account));

            CREATE TABLE exposure_set (
              id INTEGER PRIMARY KEY,
              content_hash BLOB NOT NULL UNIQUE CHECK (length(content_hash) = 32),
              entry_count INTEGER NOT NULL CHECK (entry_count BETWEEN 0 AND 256),
              payload BLOB NOT NULL);

            CREATE TABLE device_binding (
              peer_static TEXT NOT NULL,
              account TEXT NOT NULL,
              device_epoch INTEGER NOT NULL CHECK (device_epoch BETWEEN 0 AND 9007199254740991),
              generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 9007199254740991),
              last_seen_ms INTEGER NOT NULL CHECK (last_seen_ms >= 0),
              retain_until_ms INTEGER NOT NULL CHECK (retain_until_ms >= last_seen_ms),
              PRIMARY KEY (peer_static, account));

            CREATE TABLE local_org_authority (
              org TEXT PRIMARY KEY,
              membership_epoch INTEGER NOT NULL CHECK (membership_epoch BETWEEN 0 AND 9007199254740991),
              authority_version INTEGER NOT NULL CHECK (authority_version BETWEEN 0 AND 9007199254740991),
              authority_version_floor INTEGER NOT NULL CHECK (authority_version_floor BETWEEN 0 AND 9007199254740991),
              severity TEXT NOT NULL CHECK (severity IN ('member','suspended','tombstoned','dissolved')),
              generation INTEGER NOT NULL CHECK (generation BETWEEN 0 AND 9007199254740991),
              fenced_at_ms INTEGER CHECK (fenced_at_ms IS NULL OR fenced_at_ms >= 0),
              CHECK ((severity = 'member') = (fenced_at_ms IS NULL)));

            CREATE TABLE org_authority_floor (
              org TEXT PRIMARY KEY,
              max_floor INTEGER NOT NULL CHECK (max_floor BETWEEN 0 AND 9007199254740991));

            CREATE TABLE org_authority_regression (
              org TEXT PRIMARY KEY,
              observed_version INTEGER NOT NULL CHECK (observed_version BETWEEN 0 AND 9007199254740991),
              required_floor INTEGER NOT NULL CHECK (required_floor > observed_version
                AND required_floor <= 9007199254740991),
              latched_at_ms INTEGER NOT NULL CHECK (latched_at_ms >= 0));

            CREATE TABLE legacy_unattributed_fence (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              latched_at_ms INTEGER NOT NULL CHECK (latched_at_ms >= 0));

            CREATE INDEX account_standing_by_org ON account_standing(org);
            CREATE INDEX account_standing_reclaimable
              ON account_standing(retain_until_ms)
              WHERE severity IN ('member','suspended') AND retain_until_ms IS NOT NULL;
            CREATE INDEX device_binding_by_account ON device_binding(account);
            CREATE INDEX device_binding_reclaimable ON device_binding(retain_until_ms);
        ",
    },
    Migration {
        version: 27,
        statements: "ALTER TABLE fed_audit ADD COLUMN detail TEXT NULL;",
    },
    Migration {
        version: 28,
        statements: "DROP INDEX fed_audit_ts;",
    },
    Migration {
        version: 29,
        statements: "
            CREATE TABLE ledger_incarnation_generation (
                peer_fp TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                attested_generation TEXT NOT NULL,
                PRIMARY KEY (peer_fp, incarnation)
            );
            CREATE INDEX ledger_incarnation_generation_peer_generation
                ON ledger_incarnation_generation (peer_fp, attested_generation);
            ALTER TABLE ledger_peer_usage
                ADD COLUMN superseded_through_generation TEXT NOT NULL DEFAULT '0';
        ",
    },
    Migration {
        version: 30,
        statements: "
            -- Relay-attempt diagnostics are capture-never-restore: a restored
            -- backup would assert attempt history this daemon did not observe.
            -- `service_issued_at_ms` is the service clock; every `local_*`
            -- stamp is this daemon's clock and must not be subtracted from it.
            CREATE TABLE rdv_relay_attempts (
                row_id INTEGER PRIMARY KEY AUTOINCREMENT,
                pipe_id TEXT NOT NULL,
                service_issued_at_ms TEXT NOT NULL,
                local_grant_received_at_ms INTEGER NOT NULL
                    CHECK (local_grant_received_at_ms >= 0),
                local_dial_started_at_ms INTEGER NULL
                    CHECK (local_dial_started_at_ms IS NULL OR local_dial_started_at_ms >= 0),
                receipt_to_dial_monotonic_ms INTEGER NULL
                    CHECK (receipt_to_dial_monotonic_ms IS NULL OR receipt_to_dial_monotonic_ms >= 0),
                -- A NULL outcome means ABANDONED rather than still running:
                -- the dial is awaited inside select! arms that a winning
                -- inbound session, the dormant grace deadline or shutdown can
                -- drop, and a dropped future settles nothing. A success rate
                -- computed as success over TOTAL therefore understates the
                -- truth, because some abandoned attempts were abandoned
                -- precisely because the node connected by a better path:
                -- divide by the settled rows instead. This column also cannot
                -- separate an abandoned attempt from one whose process died
                -- mid-dial; a cancellation stamp would, and is deliberately
                -- not built, because it needs a drop guard on the dial future
                -- and the diagnostic does not yet earn one.
                outcome TEXT NULL CHECK (outcome IS NULL OR outcome IN ('success', 'failure')),
                failure_class TEXT NULL,
                relay_close_code INTEGER NULL
                    CHECK (relay_close_code IS NULL OR relay_close_code BETWEEN 0 AND 65535),
                relay_refusal_site TEXT NULL,
                relay_close_stage TEXT NULL,
                CHECK (outcome IS NOT NULL OR failure_class IS NULL),
                CHECK (outcome != 'success' OR failure_class IS NULL),
                CHECK (outcome != 'failure' OR failure_class IS NOT NULL)
            );
            CREATE INDEX rdv_relay_attempts_terminal_by_receipt
                ON rdv_relay_attempts (local_grant_received_at_ms, row_id)
                WHERE outcome IS NOT NULL;
        ",
    },
    Migration {
        version: 31,
        statements: "
            CREATE TABLE wan_reachability_verdicts (
                fingerprint BLOB PRIMARY KEY CHECK (length(fingerprint) = 32),
                verdict TEXT NOT NULL CHECK (verdict IN ('reachable', 'unreachable_from_probe_vantage')),
                observed_ip TEXT NOT NULL,
                port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                verified_unix_ms INTEGER NOT NULL CHECK (verified_unix_ms >= 0),
                expires_unix_ms INTEGER NOT NULL CHECK (expires_unix_ms >= verified_unix_ms)
            );
        ",
    },
    Migration {
        version: 32,
        statements: "
            -- The daemon's machine id for the machine this store serves, written
            -- from HELLO_ACK in serve mode. It travels with a backup of this
            -- file, so a trust export taken from that backup on another machine
            -- still records the machine the trust belongs to. NULL until a
            -- daemon that sends an id has served this store.
            ALTER TABLE fed_identity ADD COLUMN machine_id TEXT
                CHECK (machine_id IS NULL
                       OR (length(machine_id) = 32 AND machine_id NOT GLOB '*[^0-9a-f]*'));
        ",
    },
    Migration {
        version: 33,
        statements: "
            -- A peer's machine id, bound only by the pairing ceremony (whose
            -- verification code covered it) or by trust import. It is a name,
            -- never an authority. The partial unique index backs the
            -- ceremony's clone check: two rows can never hold the same id.
            ALTER TABLE roster ADD COLUMN peer_machine_id TEXT NULL
                CHECK (peer_machine_id IS NULL
                       OR (length(peer_machine_id) = 32
                           AND peer_machine_id NOT GLOB '*[^0-9a-f]*'));
            CREATE UNIQUE INDEX roster_peer_machine_id_unique
                ON roster (peer_machine_id) WHERE peer_machine_id IS NOT NULL;
            -- Stamped by every pairing ceremony from ceremony_sequence, so a
            -- session can tell whether a ceremony happened after it started.
            -- 0 means never stamped; the sequence starts at 1 so no ceremony
            -- value can equal it. Not exported.
            ALTER TABLE roster ADD COLUMN ceremony_counter INTEGER NOT NULL DEFAULT 0;
            -- Store-wide and never reused, even across a retire and re-pair of
            -- the same key. Only the ceremony transaction advances it.
            CREATE TABLE ceremony_sequence (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                next INTEGER NOT NULL
            );
            INSERT INTO ceremony_sequence (id, next) VALUES (1, 1);
            -- Facts learned from a peer's sessions. Never exported.
            CREATE TABLE peer_facts (
                peer_pubkey_hex TEXT PRIMARY KEY REFERENCES roster(peer_pubkey_hex) ON DELETE CASCADE,
                key_record TEXT NOT NULL,
                key_record_generation INTEGER NOT NULL,
                name_withheld INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
        ",
    },
    Migration {
        version: 34,
        statements: "
            -- The pinned coordinates of an open pairing window, written and
            -- consumed by the pairing CLI. The CLI used to create this table
            -- itself; it no longer creates any schema, so the daemon owns it
            -- like every other table. A store the older CLI already touched
            -- may hold it with or without expected_machine_id, and SQLite
            -- cannot add a column only when it is missing, so the table is
            -- recreated. Its rows live only as long as a pairing window, so
            -- the cost is that a window open across this upgrade confirms as
            -- missing and the operator opens a new one.
            DROP TABLE IF EXISTS rdv_pairing_ceremonies;
            CREATE TABLE rdv_pairing_ceremonies (
                peer_pubkey_hex TEXT PRIMARY KEY,
                expected_enrollment_id TEXT NULL,
                expected_roster_version INTEGER NOT NULL CHECK (expected_roster_version >= 0),
                expected_machine_id TEXT NULL
            );
        ",
    },
    Migration {
        version: 35,
        statements: "
            -- A peer's learned facts may hold a withheld name and no key
            -- record: a bound peer can contradict its id without announcing
            -- keys, and a same-generation record with different keys is
            -- dropped while the withheld name stays. The record and its
            -- generation are therefore nullable, together: both NULL means
            -- no record is held, and the CHECK refuses a half-set pair.
            -- Everything else, the foreign key included, is as v33 made it.
            CREATE TABLE peer_facts_v35 (
                peer_pubkey_hex TEXT PRIMARY KEY REFERENCES roster(peer_pubkey_hex) ON DELETE CASCADE,
                key_record TEXT NULL,
                key_record_generation INTEGER NULL,
                name_withheld INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                CHECK ((key_record IS NULL) = (key_record_generation IS NULL))
            );
            INSERT INTO peer_facts_v35
                (peer_pubkey_hex, key_record, key_record_generation, name_withheld, updated_at_ms)
                SELECT peer_pubkey_hex, key_record, key_record_generation, name_withheld, updated_at_ms
                  FROM peer_facts;
            DROP TABLE peer_facts;
            ALTER TABLE peer_facts_v35 RENAME TO peer_facts;
        ",
    },
    Migration {
        version: 36,
        statements: "
            -- fed-wire r6.6: each announced key carries its own version, so
            -- the record moves to a child table with one row per kind and its
            -- own version column. peer_facts keeps only the withheld name.
            -- A record stored in the replaced single-generation shape cannot
            -- be split into per-kind versions without inventing them, so it is
            -- dropped; nothing ever announced that shape, and the peer's next
            -- session announces the record again. A row left with no record
            -- and no withheld name is not kept, as the session writer would
            -- delete it. Neither is a row whose roster row is gone (left
            -- behind by a connection that did not enforce the cascade): it
            -- names no peer, and copying it would fail this migration on the
            -- new table's foreign key.
            CREATE TABLE peer_facts_v36 (
                peer_pubkey_hex TEXT PRIMARY KEY REFERENCES roster(peer_pubkey_hex) ON DELETE CASCADE,
                name_withheld INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            INSERT INTO peer_facts_v36 (peer_pubkey_hex, name_withheld, updated_at_ms)
                SELECT peer_pubkey_hex, name_withheld, updated_at_ms
                  FROM peer_facts
                 WHERE name_withheld != 0
                   AND peer_pubkey_hex IN (SELECT peer_pubkey_hex FROM roster);
            DROP TABLE peer_facts;
            ALTER TABLE peer_facts_v36 RENAME TO peer_facts;
            CREATE TABLE peer_keys (
                peer_pubkey_hex TEXT NOT NULL REFERENCES peer_facts(peer_pubkey_hex) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                pub TEXT NOT NULL,
                version INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, kind)
            );
        ",
    },
    Migration {
        version: 37,
        statements: "
            CREATE TABLE ledger_confirmed_ranges (
                peer_fp TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                from_seq INTEGER NOT NULL CHECK (from_seq >= 0),
                to_seq INTEGER NOT NULL CHECK (to_seq >= from_seq),
                PRIMARY KEY (peer_fp, incarnation, from_seq)
            );
        ",
    },
    Migration {
        version: 38,
        statements: "
            CREATE TABLE rdv_registry_platform (
                peer_pubkey_hex TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        ",
    },
    Migration {
        version: 39,
        statements: "
            ALTER TABLE roster ADD COLUMN device_class TEXT NULL
                CHECK (device_class IS NULL OR device_class IN ('phone', 'sim', 'mac'));
        ",
    },
];

fn upsert_registry_platform_tx(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    platform: &str,
) -> rusqlite::Result<()> {
    if platform.is_empty()
        || platform.len() > 64
        || !platform.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        tracing::debug!(target: "store", "skipping invalid cloud-reported registry platform for {}", peer.fingerprint());
        return Ok(());
    }
    conn.execute(
        "INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, updated_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             platform = excluded.platform, updated_ms = excluded.updated_ms",
        rusqlite::params![peer.to_hex(), platform, now_unix_ms() as i64],
    )?;
    Ok(())
}

fn trust_error(message: impl Into<String>) -> StoreError {
    StoreError::Backend(message.into())
}

fn trust_store_descriptor(store_path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: TRUST_STORE_MODULE_ID.to_string(),
        storage_namespace: TRUST_STORE_NAMESPACE.to_string(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: store_path.to_string_lossy().into_owned(),
        },
    }
}

fn trust_digest(document: &TrustDocument) -> Result<String, StoreError> {
    let canonical = serde_json::to_vec(&TrustDigestInput {
        machine_id: document.machine_id.as_ref(),
        schema_version: document.schema_version,
        source_incarnation: &document.source_incarnation,
        tables: &document.tables,
    })
    .map_err(|error| trust_error(format!("serialize trust digest input: {error}")))?;
    Ok(blake3::hash(&canonical).to_hex().to_string())
}

fn current_schema_version(conn: &rusqlite::Connection) -> rusqlite::Result<u32> {
    let version_table_exists = table_exists(conn, "cortexkit_schema_version")?;
    if !version_table_exists {
        return Ok(0);
    }
    conn.query_row(
        "SELECT COALESCE(MAX(version), 0)
           FROM cortexkit_schema_version
          WHERE namespace = 'fed'",
        [],
        |row| row.get(0),
    )
}

fn table_exists(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
             SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1
         )",
        [table],
        |row| row.get(0),
    )
}

/// The machine id recorded in `fed_identity`, or `None` when none is recorded
/// or the store predates the column (a backup taken before it existed).
fn recorded_machine_id_conn(conn: &rusqlite::Connection) -> Result<Option<MachineId>, StoreError> {
    let has_column: bool = conn
        .query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM pragma_table_info('fed_identity') WHERE name = 'machine_id'
             )",
            [],
            |row| row.get(0),
        )
        .map_err(|error| trust_error(format!("inspect fed_identity columns: {error}")))?;
    if !has_column {
        return Ok(None);
    }
    let recorded: Option<String> = conn
        .query_row(
            "SELECT machine_id FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| trust_error(format!("read fed_identity.machine_id: {error}")))?
        .flatten();
    recorded
        .map(|value| {
            MachineId::parse(&value).map_err(|error| {
                trust_error(format!(
                    "fed_identity.machine_id {value:?} is malformed: {error}"
                ))
            })
        })
        .transpose()
}

fn open_read_only_store(path: &Path) -> Result<rusqlite::Connection, StoreError> {
    if !path.is_file() {
        return Err(trust_error(format!(
            "store '{}' does not exist",
            path.display()
        )));
    }
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| {
        trust_error(format!(
            "open store '{}' read-only: {error}",
            path.display()
        ))
    })
}

fn shared_lease_files(
    directory: &Path,
    skip_filename: Option<&OsStr>,
) -> Result<Vec<File>, StoreError> {
    let entries = fs::read_dir(directory).map_err(|error| {
        trust_error(format!(
            "enumerate co-located leases in '{}': {error}",
            directory.display()
        ))
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| {
                trust_error(format!(
                    "read co-located lease entry in '{}': {error}",
                    directory.display()
                ))
            })?
            .path();
        if path.extension() != Some(OsStr::new("lease")) {
            continue;
        }
        if skip_filename
            .zip(path.file_name())
            .is_some_and(|(skip, name)| skip == name)
        {
            continue;
        }
        paths.push(path);
    }
    paths.sort();

    let mut handles = Vec::with_capacity(paths.len());
    for path in paths {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| {
                trust_error(format!(
                    "open co-located lease '{}': {error}",
                    path.display()
                ))
            })?;
        match fs2::FileExt::try_lock_shared(&file) {
            Ok(()) => handles.push(file),
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                let name = path
                    .file_name()
                    .unwrap_or_else(|| path.as_os_str())
                    .to_string_lossy();
                return Err(trust_error(format!(
                    "lease '{name}' is held by a daemon; stop it before trust export/import"
                )));
            }
            Err(error) => {
                return Err(trust_error(format!(
                    "acquire shared lease '{}': {error}",
                    path.display()
                )))
            }
        }
    }
    Ok(handles)
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The lease file cortexkit-store derives for this store. The derivation
/// (FNV-1a over the key identity) is private to cortexkit-lease, so this is a
/// COPY of it; `trust_store_lease_filename_matches_cortexkit_store` pins the
/// copy against the file a real open creates, so drift in the lease crate
/// reddens one test by name instead of turning every import into a refusal
/// that names a lease file which does not exist.
fn trust_store_lease_filename() -> String {
    let identity = format!("{TRUST_STORE_MODULE_ID}\u{1f}sqlite\u{1f}{TRUST_STORE_NAMESPACE}");
    format!("{}.lease", fnv1a_hex(&identity))
}

fn export_table_rows(
    conn: &rusqlite::Connection,
    spec: TrustTableSpec,
) -> Result<Vec<TrustRow>, StoreError> {
    if !table_exists(conn, spec.name)
        .map_err(|error| trust_error(format!("inspect source table '{}': {error}", spec.name)))?
    {
        return Err(trust_error(format!(
            "source store is missing trust table '{}'",
            spec.name
        )));
    }
    // A backup taken before roster rows carried a machine id has no such
    // column; its rows are unbound, so export them as NULL rather than refuse.
    let roster_unbound = spec.name == "roster"
        && !conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM pragma_table_info('roster') WHERE name = 'peer_machine_id'
                 )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|error| trust_error(format!("inspect source roster columns: {error}")))?;
    let class_missing = spec.name == "roster" && !table_has_column(conn, "roster", "device_class")?;
    let selected = spec
        .columns
        .iter()
        .map(|column| {
            if (roster_unbound && *column == "peer_machine_id")
                || (class_missing && *column == "device_class")
            {
                "NULL"
            } else {
                column
            }
        })
        .collect::<Vec<_>>();
    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        selected.join(", "),
        spec.name,
        spec.order_by
    );
    let mut statement = conn
        .prepare(&sql)
        .map_err(|error| trust_error(format!("prepare source table '{}': {error}", spec.name)))?;
    let rows = statement
        .query_map([], |row| {
            let mut exported = TrustRow::new();
            for (index, column) in spec.columns.iter().enumerate() {
                let value: rusqlite::types::Value = row.get(index)?;
                let value = match value {
                    rusqlite::types::Value::Null => TrustSqlValue::Null,
                    rusqlite::types::Value::Integer(value) => TrustSqlValue::Integer(value),
                    rusqlite::types::Value::Real(value) => TrustSqlValue::Real(value),
                    rusqlite::types::Value::Text(value) => TrustSqlValue::Text(value),
                    rusqlite::types::Value::Blob(value) => TrustSqlValue::Blob(hex::encode(value)),
                };
                exported.insert((*column).to_string(), value);
            }
            Ok(exported)
        })
        .map_err(|error| trust_error(format!("read source table '{}': {error}", spec.name)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| trust_error(format!("decode source table '{}': {error}", spec.name)))?;
    Ok(rows)
}

/// Export the complete Trust and Peer-memory axes from one read transaction.
///
/// The document records the machine id stored in the exported store's
/// `fed_identity`, never the id of the machine running the export: a restore
/// exports from a backup copy on the restoring machine, and only the store
/// knows which machine the trust belongs to. A store with no recorded id
/// exports a document with no `machine_id`.
pub fn export_trust_document(store_path: &Path) -> Result<TrustExportArtifact, StoreError> {
    let directory = store_path.parent().unwrap_or_else(|| Path::new("."));
    let _shared_leases = shared_lease_files(directory, None)?;
    let mut connection = open_read_only_store(store_path)?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| trust_error(format!("begin trust export snapshot: {error}")))?;
    let schema_version = current_schema_version(&transaction)
        .map_err(|error| trust_error(format!("read source schema_version: {error}")))?;
    let source_incarnation = transaction
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id = 0",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| trust_error(format!("read source incarnation: {error}")))?;
    let machine_id = recorded_machine_id_conn(&transaction)?;
    let mut tables = BTreeMap::new();
    for spec in TRUST_TABLES {
        tables.insert(
            spec.name.to_string(),
            export_table_rows(&transaction, *spec)?,
        );
    }
    transaction
        .commit()
        .map_err(|error| trust_error(format!("commit trust export snapshot: {error}")))?;

    let mut document = TrustDocument {
        schema_version,
        source_incarnation: source_incarnation.clone(),
        machine_id,
        tables,
        digest: String::new(),
    };
    document.digest = trust_digest(&document)?;
    let digest = document.digest.clone();
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| trust_error(format!("serialize trust export: {error}")))?;
    bytes.push(b'\n');
    Ok(TrustExportArtifact {
        bytes,
        source_incarnation,
        digest,
    })
}

fn validate_trust_document(document: &TrustDocument) -> Result<(), StoreError> {
    let calculated = trust_digest(document)?;
    if calculated != document.digest {
        return Err(trust_error(format!(
            "document digest mismatch: expected {}, calculated {calculated}",
            document.digest
        )));
    }
    let binary_schema = MIGRATIONS.last().map_or(0, |migration| migration.version);
    if document.schema_version > binary_schema {
        return Err(trust_error(format!(
            "document schema_version {} is ahead of binary schema {binary_schema}",
            document.schema_version
        )));
    }
    for forbidden in NEVER_RESTORE_TABLES.iter().chain(DERIVED_TABLES) {
        if document.tables.contains_key(*forbidden) {
            return Err(trust_error(format!(
                "document contains forbidden table '{forbidden}'"
            )));
        }
    }
    for spec in TRUST_TABLES {
        let Some(rows) = document.tables.get(spec.name) else {
            return Err(trust_error(format!(
                "document is missing trust table '{}'",
                spec.name
            )));
        };
        for (row_index, row) in rows.iter().enumerate() {
            // Older documents omit the subsequently added roster bindings.
            // Missing bindings import as NULL; every other column stays exact.
            let optional = |column: &str| {
                spec.name == "roster" && matches!(column, "peer_machine_id" | "device_class")
            };
            let expected_len = spec
                .columns
                .iter()
                .filter(|column| row.contains_key(**column) || !optional(column))
                .count();
            if row.len() != expected_len
                || spec
                    .columns
                    .iter()
                    .any(|column| !row.contains_key(*column) && !optional(column))
            {
                return Err(trust_error(format!(
                    "document table '{}' row {row_index} has inconsistent columns",
                    spec.name
                )));
            }
            for value in row.values() {
                if let TrustSqlValue::Blob(value) = value {
                    hex::decode(value).map_err(|error| {
                        trust_error(format!(
                            "document table '{}' row {row_index} has invalid blob: {error}",
                            spec.name
                        ))
                    })?;
                }
            }
        }
    }
    if let Some(unknown) = document
        .tables
        .keys()
        .find(|name| !TRUST_TABLES.iter().any(|spec| spec.name == name.as_str()))
    {
        return Err(trust_error(format!(
            "document contains unsupported table '{unknown}'"
        )));
    }
    // Import is the one writer of a peer's machine id besides the ceremony.
    // The ceremony refuses a second row holding an id; refuse the same thing
    // here, by name and before any insert, so the store's unique index is a
    // backstop that never has to answer with a raw constraint error.
    let mut bound_ids: BTreeMap<String, String> = BTreeMap::new();
    for (row_index, row) in document.tables["roster"].iter().enumerate() {
        let peer = match row.get("peer_pubkey_hex") {
            Some(TrustSqlValue::Text(peer)) => peer.as_str(),
            _ => "<malformed key>",
        };
        let machine_id = match row.get("peer_machine_id") {
            None | Some(TrustSqlValue::Null) => continue,
            Some(TrustSqlValue::Text(value)) => MachineId::parse(value).map_err(|error| {
                trust_error(format!(
                    "document table 'roster' row {row_index} has a malformed peer_machine_id: {error}"
                ))
            })?,
            Some(_) => {
                return Err(trust_error(format!(
                    "document table 'roster' row {row_index} has a peer_machine_id that is not text"
                )))
            }
        };
        if let Some(first_peer) = bound_ids.insert(machine_id.to_string(), peer.to_string()) {
            return Err(trust_error(format!(
                "document binds peer_machine_id {machine_id} to two roster rows, fingerprints {} and {}; \
                 one machine id names one machine, so edit the document or re-export it after retiring the stale row",
                trust_row_fingerprint(&first_peer),
                trust_row_fingerprint(peer),
            )));
        }
    }
    Ok(())
}

/// A roster row's fingerprint for an operator message, or the raw text when
/// the row's key does not parse (the message must still name the row).
fn trust_row_fingerprint(peer_pubkey_hex: &str) -> String {
    PublicKey::from_hex(peer_pubkey_hex)
        .map(|key| key.fingerprint())
        .unwrap_or_else(|_| peer_pubkey_hex.to_string())
}

fn nonempty_never_restore_table(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<&'static str>> {
    for table in NEVER_RESTORE_TABLES {
        if table_exists(conn, table)? {
            let count: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?;
            if count != 0 {
                return Ok(Some(table));
            }
        }
    }
    Ok(None)
}

/// The first trust table already carrying rows, if any.
///
/// The never-restore check answers "has this store SERVED"; this one answers
/// "does it already hold TRUST", and they are different questions with the
/// same shape. An import plain-INSERTs the document's trust rows, so without
/// this a second import over a disjoint roster succeeds and leaves the UNION:
/// the node trusts peers from two machines, neither document says so, and
/// nothing in the store records that it happened. An overlapping roster is no
/// better — it dies on a primary-key violation and shows the operator a raw
/// SQLite message where a named refusal belongs. The gate is the broader
/// "already holds trust" rather than "already imported", because a store that
/// was PAIRED and never served would union just as silently, and the import's
/// contract is a store that has neither served nor trusted.
fn nonempty_trust_table(conn: &rusqlite::Connection) -> rusqlite::Result<Option<&'static str>> {
    for spec in TRUST_TABLES {
        // fed_migration_markers is a trust table only because the schema
        // version travels in it; a fresh store has rows there from its own
        // migrations, so its contents cannot mean "this store holds trust".
        if spec.name == "fed_migration_markers" {
            continue;
        }
        if table_exists(conn, spec.name)? {
            let count: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |row| {
                    row.get(0)
                })?;
            if count != 0 {
                return Ok(Some(spec.name));
            }
        }
    }
    Ok(None)
}

fn already_holds_trust_error(table: &str) -> StoreError {
    trust_error(format!(
        "target trust table '{table}' is not empty; import restores into a store that has neither served nor paired, so move the directory aside and import into a fresh one"
    ))
}

fn check_trust_tables_empty(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    match nonempty_trust_table(conn)
        .map_err(|error| trust_error(format!("inspect trust tables: {error}")))?
    {
        Some(table) => Err(already_holds_trust_error(table)),
        None => Ok(()),
    }
}

fn check_never_restore_empty(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    match nonempty_never_restore_table(conn)
        .map_err(|error| trust_error(format!("inspect never-restore tables: {error}")))?
    {
        Some(table) => Err(trust_error(format!(
            "target never-restore table '{table}' is not empty"
        ))),
        None => Ok(()),
    }
}

fn preflight_target(store_path: &Path) -> Result<(), StoreError> {
    if !store_path.exists() {
        return Ok(());
    }
    let connection = open_read_only_store(store_path)?;
    check_never_restore_empty(&connection)?;
    check_trust_tables_empty(&connection)
}

fn prepared_trust_rows(
    document: &TrustDocument,
) -> Result<BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>, StoreError> {
    let mut prepared = BTreeMap::new();
    for spec in TRUST_TABLES {
        let rows = document
            .tables
            .get(spec.name)
            .expect("validated trust table is present")
            .iter()
            .map(|row| {
                // Validation allows older roster documents to omit bindings;
                // each absent binding reads as NULL.
                spec.columns
                    .iter()
                    .map(
                        |column| match row.get(*column).unwrap_or(&TrustSqlValue::Null) {
                            TrustSqlValue::Null => Ok(rusqlite::types::Value::Null),
                            TrustSqlValue::Integer(value) => {
                                Ok(rusqlite::types::Value::Integer(*value))
                            }
                            TrustSqlValue::Real(value) => Ok(rusqlite::types::Value::Real(*value)),
                            TrustSqlValue::Text(value) => {
                                Ok(rusqlite::types::Value::Text(value.clone()))
                            }
                            TrustSqlValue::Blob(value) => hex::decode(value)
                                .map(rusqlite::types::Value::Blob)
                                .map_err(|error| {
                                    trust_error(format!(
                                        "decode document table '{}' column '{column}': {error}",
                                        spec.name
                                    ))
                                }),
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        prepared.insert(spec.name.to_string(), rows);
    }
    Ok(prepared)
}

fn insert_trust_tables(
    transaction: &rusqlite::Transaction<'_>,
    prepared: &BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>,
) -> rusqlite::Result<()> {
    for spec in TRUST_TABLES {
        let placeholders = (1..=spec.columns.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let conflict = if spec.name == "fed_migration_markers" {
            " ON CONFLICT(name) DO UPDATE SET applied_ms = excluded.applied_ms"
        } else {
            ""
        };
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({}){}",
            spec.name,
            spec.columns.join(", "),
            placeholders,
            conflict
        );
        let mut statement = transaction.prepare_cached(&sql)?;
        for row in &prepared[spec.name] {
            statement.execute(rusqlite::params_from_iter(row.iter()))?;
        }
    }
    Ok(())
}

fn delete_ephemeral_tables(transaction: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    for table in EPHEMERAL_TABLES {
        if table_exists(transaction, table)? {
            transaction.execute(&format!("DELETE FROM {table}"), [])?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RosterJournalEntry {
    Retire {
        peer_pubkey_hex: String,
        roster_version_retired: u64,
        retired_at_ms: u64,
    },
    Repair {
        peer_pubkey_hex: String,
        at_ms: u64,
    },
}

impl RosterJournalEntry {
    fn peer_pubkey_hex(&self) -> &str {
        match self {
            Self::Retire {
                peer_pubkey_hex, ..
            } => peer_pubkey_hex,
            Self::Repair {
                peer_pubkey_hex, ..
            } => peer_pubkey_hex,
        }
    }
}

#[derive(serde::Serialize)]
struct JournalRetireRecord<'a> {
    peer_pubkey_hex: &'a str,
    roster_version_retired: u64,
    retired_at_ms: u64,
}

#[derive(serde::Serialize)]
struct JournalRepairRecord<'a> {
    peer_pubkey_hex: &'a str,
    repaired: bool,
    at_ms: u64,
}

fn parse_journal_line(line_num: usize, line: &str) -> Result<RosterJournalEntry, StoreError> {
    if line.trim().is_empty() {
        return Err(trust_error(format!(
            "roster retirement journal line {line_num} is malformed: empty line"
        )));
    }
    let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: invalid JSON: {error}"
        ))
    })?;
    let obj = value.as_object().ok_or_else(|| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: expected JSON object"
        ))
    })?;
    let peer_pubkey_hex = obj
        .get("peer_pubkey_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            trust_error(format!(
                "roster retirement journal line {line_num} is malformed: missing or invalid 'peer_pubkey_hex'"
            ))
        })?;
    let peer = fed_core::identity::PublicKey::from_hex(peer_pubkey_hex).map_err(|_| {
        trust_error(format!(
            "roster retirement journal line {line_num} is malformed: 'peer_pubkey_hex' must be a 64-hex X25519 public key"
        ))
    })?;
    let canonical_hex = peer.to_hex();

    if let Some(repaired_value) = obj.get("repaired") {
        let is_repaired = repaired_value.as_bool().ok_or_else(|| {
            trust_error(format!(
                "roster retirement journal line {line_num} is malformed: 'repaired' must be a boolean"
            ))
        })?;
        if !is_repaired {
            return Err(trust_error(format!(
                "roster retirement journal line {line_num} is malformed: 'repaired' must be true"
            )));
        }
        let allowed_keys: &[&str] = &["peer_pubkey_hex", "repaired", "at_ms"];
        for key in obj.keys() {
            if !allowed_keys.contains(&key.as_str()) {
                return Err(trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: unexpected field '{key}'"
                )));
            }
        }
        let at_ms = obj
            .get("at_ms")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'at_ms'"
                ))
            })?;
        Ok(RosterJournalEntry::Repair {
            peer_pubkey_hex: canonical_hex,
            at_ms,
        })
    } else {
        let allowed_keys: &[&str] = &["peer_pubkey_hex", "roster_version_retired", "retired_at_ms"];
        for key in obj.keys() {
            if !allowed_keys.contains(&key.as_str()) {
                return Err(trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: unexpected field '{key}'"
                )));
            }
        }
        let roster_version_retired = obj
            .get("roster_version_retired")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'roster_version_retired'"
                ))
            })?;
        let retired_at_ms = obj
            .get("retired_at_ms")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                trust_error(format!(
                    "roster retirement journal line {line_num} is malformed: missing or invalid 'retired_at_ms'"
                ))
            })?;
        Ok(RosterJournalEntry::Retire {
            peer_pubkey_hex: canonical_hex,
            roster_version_retired,
            retired_at_ms,
        })
    }
}

fn read_roster_retirement_journal(store_dir: &Path) -> Result<Vec<RosterJournalEntry>, StoreError> {
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let raw = match fs::read_to_string(&journal_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(trust_error(format!(
                "read roster retirement journal '{}': {error}",
                journal_path.display()
            )));
        }
    };
    let mut entries = Vec::new();
    for (index, line) in raw.lines().enumerate() {
        entries.push(parse_journal_line(index + 1, line)?);
    }
    Ok(entries)
}

/// Creates the retirement journal empty if it is absent, so it exists from
/// the first boot rather than from the first retirement. The backup planner
/// declares it as a portable file, and a portable path that is absent at
/// capture time fails the whole fleet generation; an empty journal is a true
/// statement ("no retirements") where a missing one is a refusal. fsync on
/// the file and the directory entry, so a power cut after boot does not
/// return the store to the failing state.
fn ensure_roster_retirement_journal(store_dir: &Path) -> Result<(), StoreError> {
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    if journal_path.exists() {
        return Ok(());
    }
    let file = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&journal_path)
        .map_err(|error| {
            StoreError::Backend(format!(
                "create roster retirement journal '{}': {error}",
                journal_path.display()
            ))
        })?;
    file.sync_all().map_err(|error| {
        StoreError::Backend(format!(
            "fsync roster retirement journal '{}': {error}",
            journal_path.display()
        ))
    })?;
    if let Ok(dir) = File::open(store_dir) {
        // Directory fsync is best-effort: some filesystems refuse it and the
        // file itself is already durable.
        let _ = dir.sync_all();
    }
    Ok(())
}

fn lock_roster_retirement_journal(store_dir: &Path) -> Result<File, StoreError> {
    fs::create_dir_all(store_dir).map_err(|error| {
        StoreError::Backend(format!(
            "create store directory '{}' for journal: {error}",
            store_dir.display()
        ))
    })?;
    let journal_path = store_dir.join(ROSTER_RETIREMENTS_JOURNAL);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&journal_path)
        .map_err(|error| {
            StoreError::Backend(format!(
                "open roster retirement journal '{}': {error}",
                journal_path.display()
            ))
        })?;
    file.lock()
        .map_err(|error| StoreError::Backend(format!("lock roster retirement journal: {error}")))?;
    Ok(file)
}

#[cfg(test)]
fn append_roster_retirement_journal(
    store_dir: &Path,
    entry: &RosterJournalEntry,
) -> Result<(), StoreError> {
    let mut file = lock_roster_retirement_journal(store_dir)?;
    append_locked_roster_retirement_journal(&mut file, entry)
}

fn append_locked_roster_retirement_journal(
    file: &mut File,
    entry: &RosterJournalEntry,
) -> Result<(), StoreError> {
    let line = match entry {
        RosterJournalEntry::Retire {
            peer_pubkey_hex,
            roster_version_retired,
            retired_at_ms,
        } => serde_json::to_string(&JournalRetireRecord {
            peer_pubkey_hex,
            roster_version_retired: *roster_version_retired,
            retired_at_ms: *retired_at_ms,
        }),
        RosterJournalEntry::Repair {
            peer_pubkey_hex,
            at_ms,
        } => serde_json::to_string(&JournalRepairRecord {
            peer_pubkey_hex,
            repaired: true,
            at_ms: *at_ms,
        }),
    }
    .map_err(|error| StoreError::Backend(format!("serialize journal entry: {error}")))?;

    // ONE write for the whole line, newline included. An O_APPEND write of a
    // line-sized buffer lands whole, so concurrent appenders can interleave
    // only BETWEEN lines. Writing the body and the newline separately lets two
    // appenders produce `{a}{b}\n\n`, which the import refuses by line number
    // -- a torn journal fails the restore closed, but it still fails it.
    let mut line = line;
    line.push('\n');
    file.write_all(line.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|error| {
            StoreError::Backend(format!(
                "append and fsync roster retirement journal: {error}"
            ))
        })?;
    Ok(())
}

fn write_trust_import_sidecar(
    store_directory: &Path,
    source_incarnation: &str,
    digest: &str,
    retirements_reapplied: u64,
) -> Result<(), StoreError> {
    #[derive(serde::Serialize)]
    struct Sidecar<'a> {
        source_incarnation: &'a str,
        digest: &'a str,
        retirements_reapplied: u64,
    }

    let mut bytes = serde_json::to_vec_pretty(&Sidecar {
        source_incarnation,
        digest,
        retirements_reapplied,
    })
    .map_err(|error| trust_error(format!("serialize trust import sidecar: {error}")))?;
    bytes.push(b'\n');
    let path = store_directory.join(TRUST_IMPORT_SIDECAR);
    fs::write(&path, bytes).map_err(|error| {
        trust_error(format!(
            "write trust import sidecar '{}': {error}",
            path.display()
        ))
    })
}

fn imported_marker_count(document: &TrustDocument) -> usize {
    document.tables["fed_migration_markers"]
        .iter()
        .filter(|row| {
            row.get("name") != Some(&TrustSqlValue::Text(TRUST_IMPORT_MARKER.to_string()))
        })
        .count()
}

fn verify_trust_import(
    store_path: &Path,
    document: &TrustDocument,
    retired_keys: &BTreeSet<String>,
) -> Result<(), StoreError> {
    let connection = open_read_only_store(store_path)?;
    for spec in TRUST_TABLES {
        let actual: i64 = if spec.name == "fed_migration_markers" {
            connection.query_row(
                "SELECT COUNT(*) FROM fed_migration_markers WHERE name != ?1",
                [TRUST_IMPORT_MARKER],
                |row| row.get(0),
            )
        } else {
            connection.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |row| {
                row.get(0)
            })
        }
        .map_err(|error| {
            trust_error(format!("count post-import table '{}': {error}", spec.name))
        })?;
        let expected = if spec.name == "fed_migration_markers" {
            imported_marker_count(document)
        } else if matches!(spec.name, "roster" | "rdv_supersession" | "fed_exposure") {
            document.tables[spec.name]
                .iter()
                .filter(|row| match row.get("peer_pubkey_hex") {
                    Some(TrustSqlValue::Text(peer)) => !retired_keys.contains(peer),
                    _ => true,
                })
                .count()
        } else {
            document.tables[spec.name].len()
        };
        if actual != expected as i64 {
            return Err(trust_error(format!(
                "post-import verification failed for table '{}': expected {expected} rows, found {actual}",
                spec.name
            )));
        }
    }

    let inconsistent_peer = connection
        .query_row(
            "SELECT history.x25519_pubkey_hex
               FROM (SELECT DISTINCT x25519_pubkey_hex FROM rdv_tombstones) AS history
               LEFT JOIN rdv_tombstone_summary AS summary
                 ON summary.peer_pubkey_hex = history.x25519_pubkey_hex
               LEFT JOIN rdv_tombstone_revision AS revision
                 ON revision.peer_pubkey_hex = history.x25519_pubkey_hex
              WHERE summary.peer_pubkey_hex IS NULL
                 OR revision.peer_pubkey_hex IS NULL
                 OR summary.history_revision != revision.history_revision
              ORDER BY history.x25519_pubkey_hex
              LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| trust_error(format!("verify tombstone summaries: {error}")))?;
    if let Some(peer) = inconsistent_peer {
        return Err(trust_error(format!(
            "post-import tombstone verification failed for peer '{peer}'"
        )));
    }
    check_never_restore_empty(&connection)?;
    let incarnation: String = connection
        .query_row(
            "SELECT incarnation FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .map_err(|error| trust_error(format!("verify imported identity: {error}")))?;
    if incarnation == document.source_incarnation {
        return Err(trust_error(
            "post-import identity verification found the source incarnation",
        ));
    }
    Ok(())
}

/// Refuse a document recorded on a different machine than the one importing it.
///
/// Trust belongs to a machine: every peer that paired with the exporting
/// machine trusts that machine, so restoring its trust onto another one would
/// silently transfer that trust. A document with no recorded id predates the
/// field and is not compared. A recorded id is compared with this machine's id
/// and a mismatch or a missing local id both refuse: skipping the comparison
/// when the local id is unknown would let exactly the wrong-machine restore
/// through.
fn check_trust_document_machine(
    recorded: Option<&MachineId>,
    local: Option<&MachineId>,
) -> Result<(), StoreError> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    let found = match local {
        Some(local) if local == recorded => return Ok(()),
        Some(local) => format!("this machine's id is {local}"),
        None => {
            "this machine has no machine id (the daemon's machine-id file is missing or malformed)"
                .to_string()
        }
    };
    Err(trust_error(format!(
        "document was exported on machine {recorded} but {found}; if this machine is \
         the restore of {recorded}, run `ck machine adopt {recorded}`, re-run the \
         import, then start the daemon"
    )))
}

/// Import a validated trust document into a never-served canonical store directory.
///
/// `local_machine_id` is the importing machine's id from the daemon's file, or
/// `None` when that file is missing or malformed. It is compared with the id
/// the document records before anything is written.
pub fn import_trust_document(
    raw_document: &[u8],
    store_directory: &Path,
    local_machine_id: Option<&MachineId>,
) -> Result<TrustImportReceipt, StoreError> {
    let document: TrustDocument = serde_json::from_slice(raw_document)
        .map_err(|error| trust_error(format!("parse trust document: {error}")))?;
    validate_trust_document(&document)?;
    check_trust_document_machine(document.machine_id.as_ref(), local_machine_id)?;
    let prepared = prepared_trust_rows(&document)?;
    fs::create_dir_all(store_directory).map_err(|error| {
        trust_error(format!(
            "create target store directory '{}': {error}",
            store_directory.display()
        ))
    })?;
    let store_path = store_directory.join("store.db");
    preflight_target(&store_path)?;

    // Read and validate the roster retirement journal if present before any write.
    let journal_entries = read_roster_retirement_journal(store_directory)?;

    let own_lease_filename = trust_store_lease_filename();
    let shared_leases = shared_lease_files(
        store_directory,
        Some(OsStr::new(own_lease_filename.as_str())),
    )?;
    // Test-only fault injection, compiled out of release builds. The window
    // this fences is between preflight_target's read and FedStore::open taking
    // the lease, and a test cannot hit it from outside because both happen
    // inside this call. The integration test sets this to a peer key and
    // expects the import to refuse under the write handle rather than commit.
    #[cfg(debug_assertions)]
    if let Some(peer) = std::env::var_os("CK_CALLOSUM_TEST_PAIR_BEFORE_LEASE") {
        let peer = peer.to_string_lossy().into_owned();
        let racer = FedStore::open(&trust_store_descriptor(&store_path))?;
        racer.store.with_conn(|connection| {
            // A pending row, not a verified one: the gate keys on the table
            // being non-empty rather than on the row granting trust, so this
            // proves the same thing without the seam minting trust.
            // `every_verified_trust_mint_is_enumerated` scans the file's
            // production half, which a `#[cfg(debug_assertions)]` block is part
            // of, and would refuse a verified mint here.
            connection.execute(
                "INSERT INTO roster
                     (peer_pubkey_hex, provenance, roster_version, device_epoch)
                 VALUES (?1, 'local_pending', 1, '0')",
                [peer.as_str()],
            )?;
            Ok(())
        })?;
        drop(racer);
    }

    let descriptor = trust_store_descriptor(&store_path);
    let store = FedStore::open(&descriptor).map_err(|error| match error {
        StoreError::Lease(_) => trust_error(format!(
            "lease '{own_lease_filename}' is held by a daemon; stop it before trust import"
        )),
        other => other,
    })?;
    check_never_restore_empty_conn(&store)?;
    check_trust_tables_empty_conn(&store)?;

    let (retirements_reapplied, retired_keys) = store.store.with_conn(|connection| {
        let transaction =
            rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        delete_ephemeral_tables(&transaction)?;
        insert_trust_tables(&transaction, &prepared)?;

        // Fold journal entries in order to the per-key last decision.
        let mut last_decisions = BTreeMap::new();
        for entry in &journal_entries {
            match entry {
                RosterJournalEntry::Retire {
                    peer_pubkey_hex, ..
                } => {
                    last_decisions.insert(peer_pubkey_hex.clone(), true);
                }
                RosterJournalEntry::Repair {
                    peer_pubkey_hex, ..
                } => {
                    last_decisions.insert(peer_pubkey_hex.clone(), false);
                }
            }
        }

        let mut reapplied = 0_u64;
        let mut retired_keys = BTreeSet::new();
        for (peer_pubkey_hex, is_retired) in last_decisions {
            if is_retired {
                let deleted_roster = transaction.execute(
                    "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                    [&peer_pubkey_hex],
                )?;
                let deleted_supersession = transaction.execute(
                    "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                    [&peer_pubkey_hex],
                )?;
                delete_peer_projections_conn(&transaction, &peer_pubkey_hex)?;
                if deleted_roster > 0 || deleted_supersession > 0 {
                    reapplied += 1;
                }
                retired_keys.insert(peer_pubkey_hex);
            }
        }

        rebuild_rdv_tombstone_summaries_conn(&transaction)?;
        let incarnation = uuid::Uuid::new_v4().to_string();
        let ledger_epoch = uuid::Uuid::new_v4().to_string();
        // The identity is fresh, including its machine id: the document's id
        // named the exporting machine and is only compared, never copied, and
        // any id the target recorded before the import is cleared. The next
        // daemon start writes this machine's own id.
        transaction.execute(
            "INSERT INTO fed_identity (id, incarnation, ledger_epoch, machine_id)
             VALUES (0, ?1, ?2, NULL)
             ON CONFLICT(id) DO UPDATE SET
                 incarnation = excluded.incarnation,
                 ledger_epoch = excluded.ledger_epoch,
                 machine_id = NULL",
            rusqlite::params![incarnation, ledger_epoch],
        )?;
        transaction.execute(
            "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET applied_ms = excluded.applied_ms",
            rusqlite::params![TRUST_IMPORT_MARKER, now_unix_ms() as i64],
        )?;
        transaction.commit()?;
        Ok((reapplied, retired_keys))
    })?;

    // Test-only fault injection, compiled out of release builds: the only way
    // to prove the post-commit verification below is load-bearing is to hand
    // it a store that is inconsistent AFTER commit, and there is no public
    // seam between commit and verify. The integration test sets this to a
    // peer key and expects the import to exit non-zero naming that peer.
    #[cfg(debug_assertions)]
    if let Some(peer) = std::env::var_os("CK_CALLOSUM_TEST_CORRUPT_TRUST_SUMMARY") {
        let peer = peer.to_string_lossy();
        store.store.with_conn(|connection| {
            connection.execute(
                "UPDATE rdv_tombstone_summary
                    SET history_revision = history_revision + 1
                  WHERE peer_pubkey_hex = ?1",
                [peer.as_ref()],
            )?;
            Ok(())
        })?;
    }

    drop(store);
    drop(shared_leases);
    // Verify BEFORE writing the sidecar. The commit above is durable either
    // way, so the sidecar is the only thing on disk that says what happened;
    // writing it first made a refused verification leave a file shaped exactly
    // like a successful import's, and the next reader cannot tell a verified
    // store from one the verification rejected. Ordered this way, the sidecar's
    // presence means verified and its absence means look at the exit code.
    //
    // A crash anywhere in this tail is recoverable without reading the sidecar
    // at all: the commit already wrote trust, so the target now fails the
    // preflight trust gate and the next import refuses it by name with the
    // remedy. That is why there is no resume path here -- the recovery is to
    // import into a fresh directory, and the store's own state is what
    // enforces it.
    verify_trust_import(&store_path, &document, &retired_keys)?;
    write_trust_import_sidecar(
        store_directory,
        &document.source_incarnation,
        &document.digest,
        retirements_reapplied,
    )?;
    Ok(TrustImportReceipt {
        source_incarnation: document.source_incarnation,
        digest: document.digest,
        retirements_reapplied,
    })
}

fn check_never_restore_empty_conn(store: &FedStore) -> Result<(), StoreError> {
    match store.store.with_conn(nonempty_never_restore_table)? {
        Some(table) => Err(trust_error(format!(
            "target never-restore table '{table}' is not empty"
        ))),
        None => Ok(()),
    }
}

/// Re-checks the trust gate under the write handle.
///
/// `preflight_target` reads the target before the lease exists, so between
/// that read and `FedStore::open` acquiring the lease, a SHORT-LIVED writer
/// can commit trust: the pairing ceremony takes the lease, writes a roster
/// row and exits, which is a window a daemon-liveness check cannot see
/// because no daemon is running. A roster row landing there re-opens the
/// union hazard the preflight gate exists to close, for a key that cannot
/// collide. Holding the lease is what makes this read final.
fn check_trust_tables_empty_conn(store: &FedStore) -> Result<(), StoreError> {
    match store.store.with_conn(nonempty_trust_table)? {
        Some(table) => Err(already_holds_trust_error(table)),
        None => Ok(()),
    }
}

/// Provenance of the durable exposure projection. `OrgGrant` supersedes the
/// static profile, while `Local` represents the static fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExposureProvenance {
    Local,
    OrgGrant,
}

/// The durable authority snapshot used by the exposure generation CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableExposureRecord {
    pub org_grant_exposure: Option<Vec<ExposeEntry>>,
    pub exposure_provenance: ExposureProvenance,
    pub exposure_generation: u64,
    pub authority_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterRetryCommit {
    Applied {
        entry: RosterEntry,
        exposure: DurableExposureRecord,
    },
    Superseded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterCasCommit {
    Applied {
        entry: RosterEntry,
        exposure: DurableExposureRecord,
    },
    Superseded {
        current: Option<RosterEntry>,
    },
}

/// The durable severity of one account or local-org authority row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthoritySeverity {
    Member,
    Suspended,
    Tombstoned,
    Dissolved,
}

impl AuthoritySeverity {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Suspended => "suspended",
            Self::Tombstoned => "tombstoned",
            Self::Dissolved => "dissolved",
        }
    }

    fn from_sql(value: &str) -> rusqlite::Result<Self> {
        match value {
            "member" => Ok(Self::Member),
            "suspended" => Ok(Self::Suspended),
            "tombstoned" => Ok(Self::Tombstoned),
            "dissolved" => Ok(Self::Dissolved),
            other => Err(authority_corruption(format!(
                "unknown authority severity {other}"
            ))),
        }
    }

    fn is_fenced(self) -> bool {
        self != Self::Member
    }
}

/// The auditable classification of one legacy roster row before authority migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyOrgGrantClassification {
    /// Local trust remains on its existing axis and creates no org authority.
    LocalTrust,
    /// This restrictive `OrgGrant` row can become a no-policy authority fence.
    Migratable { severity: AuthoritySeverity },
    /// The row cannot support a safe authority migration.
    Blocks(LegacyOrgGrantBlock),
}

/// The specific legacy shape that prevented authority migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyOrgGrantBlock {
    Member,
    MissingOrg,
    InvalidOrg,
    MissingAccount,
    InvalidAccount,
    MissingMembershipEpoch,
    InvalidMembershipEpoch,
    MissingGrantRef,
    GrantRefMismatch,
}

/// Classify one legacy roster row without repairing absent or contradictory facts.
///
/// See `F12-LEGACY-CLASSIFIER` in `docs/design/f12-authority-domains.md`.
pub fn classify_legacy_orggrant(entry: &RosterEntry) -> LegacyOrgGrantClassification {
    let Provenance::OrgGrant(membership) = entry.provenance else {
        return LegacyOrgGrantClassification::LocalTrust;
    };
    let severity = match membership {
        OrgMembership::Member => {
            return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::Member);
        }
        OrgMembership::Suspended => AuthoritySeverity::Suspended,
        OrgMembership::Tombstoned => AuthoritySeverity::Tombstoned,
        OrgMembership::Dissolved => AuthoritySeverity::Dissolved,
    };
    let Some(org) = entry.org.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingOrg);
    };
    if validate_authority_key(org, "org").is_err() {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidOrg);
    }
    let Some(account) = entry.account.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingAccount);
    };
    if validate_authority_key(account, "account").is_err() {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidAccount);
    }
    let Some(membership_epoch) = entry.membership_epoch else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingMembershipEpoch);
    };
    if membership_epoch > MAX_SAFE_INT {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::InvalidMembershipEpoch);
    }
    let Some(grant_ref) = entry.grant_ref.as_deref() else {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::MissingGrantRef);
    };
    if grant_ref != format!("epoch-push:{membership_epoch}") {
        return LegacyOrgGrantClassification::Blocks(LegacyOrgGrantBlock::GrantRefMismatch);
    }
    LegacyOrgGrantClassification::Migratable { severity }
}

/// Counts the durable rows created by one completed legacy authority migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LegacyAuthorityMigration {
    pub migrated: bool,
    pub account_standings: u64,
    pub device_bindings: u64,
    pub local_org_authorities: u64,
    pub legacy_unattributed_fence: bool,
}

/// The two values permitted for an authority ceiling flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityCeiling {
    Ask,
    Allowed,
}

impl AuthorityCeiling {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Allowed => "allowed",
        }
    }

    fn as_digest_value(self) -> u8 {
        match self {
            Self::Ask => 0,
            Self::Allowed => 1,
        }
    }

    fn from_sql(value: &str, column: &'static str) -> rusqlite::Result<Self> {
        match value {
            "ask" => Ok(Self::Ask),
            "allowed" => Ok(Self::Allowed),
            other => Err(authority_corruption(format!(
                "unknown {column} authority ceiling {other}"
            ))),
        }
    }
}

/// Policy fields supplied by a verified authority artifact before durable dedupe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPolicyInput {
    pub role: String,
    pub ceiling_tier: u8,
    pub ceiling_credential: AuthorityCeiling,
    pub ceiling_financial: AuthorityCeiling,
    pub exposure: Vec<ExposeEntry>,
}

impl AuthorityPolicyInput {
    /// Returns the authority-payload digest used to compare policies.
    pub fn payload_hash(&self) -> Result<Digest, StoreError> {
        Ok(prepare_authority_policy(self)?.payload_hash)
    }
}

/// The content-addressed durable exposure-set row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityExposureSet {
    pub id: i64,
    pub content_hash: Digest,
    pub entry_count: u32,
    pub canonical_bytes: Vec<u8>,
}

/// The rows reclaimed by one serialized authority retention sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuthorityRetentionResult {
    pub account_standings_reclaimed: u64,
    pub device_bindings_reclaimed: u64,
    pub exposure_sets_collected: u64,
}

/// The policy tuple projected from an account-standing row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPolicyRecord {
    pub role: String,
    pub ceiling_tier: u8,
    pub ceiling_credential: AuthorityCeiling,
    pub ceiling_financial: AuthorityCeiling,
    pub exposure_id: i64,
    pub payload_hash: Digest,
}

/// A durable account authority row. `policy = None` is the explicit
/// no-last-good-policy form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityAccountStanding {
    pub org: String,
    pub account: String,
    pub membership_epoch: u64,
    pub authority_version: u64,
    pub authority_version_floor: u64,
    pub conflict_at_version: Option<u64>,
    pub severity: AuthoritySeverity,
    pub generation: u64,
    pub provenance: Option<String>,
    pub policy: Option<AuthorityPolicyRecord>,
    pub last_verified_ms: Option<u64>,
    pub fenced_at_ms: Option<u64>,
    pub retain_until_ms: Option<u64>,
}

/// Complete account-standing state to write. The policy is deduplicated inside
/// the same transaction as the account row and its org-wide floor advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityAccountStandingWrite {
    pub org: String,
    pub account: String,
    pub membership_epoch: u64,
    pub authority_version: u64,
    pub authority_version_floor: u64,
    pub conflict_at_version: Option<u64>,
    pub severity: AuthoritySeverity,
    pub generation: u64,
    pub provenance: Option<String>,
    pub policy: Option<AuthorityPolicyInput>,
    pub last_verified_ms: Option<u64>,
    pub fenced_at_ms: Option<u64>,
    pub retain_until_ms: Option<u64>,
}

/// A restrictive account transition that atomically fences the account and
/// advances its receive floor when the input is current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityAccountFence {
    pub org: String,
    pub account: String,
    pub membership_epoch: u64,
    pub authority_version: u64,
    pub severity: AuthoritySeverity,
    pub provenance: Option<String>,
    pub fenced_at_ms: u64,
    pub retain_until_ms: Option<u64>,
}

/// The device-to-account evidence needed by an org authority domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityDeviceBinding {
    pub peer_static: String,
    pub account: String,
    pub device_epoch: u64,
    pub generation: u64,
    pub last_seen_ms: u64,
    pub retain_until_ms: u64,
}

/// The local member axis for one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityLocalOrg {
    pub org: String,
    pub membership_epoch: u64,
    pub authority_version: u64,
    pub authority_version_floor: u64,
    pub severity: AuthoritySeverity,
    pub generation: u64,
    pub fenced_at_ms: Option<u64>,
}

/// A durable, org-scoped authority-version regression latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityRegressionLatch {
    pub org: String,
    pub observed_version: u64,
    pub required_floor: u64,
    pub latched_at_ms: u64,
}

/// Minimal account state retained by runtime boot reconstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorityBootAccount {
    pub(crate) org: String,
    pub(crate) account: String,
    pub(crate) conflict_at_version: Option<u64>,
    pub(crate) severity: AuthoritySeverity,
    pub(crate) generation: u64,
}

/// Durable authority input consumed exactly once while runtime admission is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorityBootSnapshot {
    pub(crate) accounts: Vec<AuthorityBootAccount>,
    pub(crate) devices: Vec<AuthorityDeviceBinding>,
    pub(crate) local_orgs: Vec<AuthorityLocalOrg>,
    pub(crate) org_floors: Vec<(String, u64)>,
    pub(crate) regressions: Vec<AuthorityRegressionLatch>,
    pub(crate) legacy_unattributed_fence: Option<u64>,
}

/// The values ordered by the authority-version comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityVersionInput {
    pub membership_epoch: u64,
    pub authority_version: u64,
    pub payload_hash: Option<Digest>,
}

/// The authority-version transition selected after lineage, version, and
/// payload comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityVersionComparison {
    NewLineage,
    StaleLineage,
    Stale,
    Refresh,
    AuthorityVersionConflict,
    ReplacePolicy,
    AdvanceWatermark,
    ProducerConflict,
}

/// Compare an arriving authority artifact with one durable account row.
///
/// Regression diagnosis against the org aggregate is separate from this
/// per-account comparison.
pub fn compare_authority_version(
    current: Option<&AuthorityAccountStanding>,
    observed: AuthorityVersionInput,
) -> AuthorityVersionComparison {
    let Some(current) = current else {
        return AuthorityVersionComparison::NewLineage;
    };
    if observed.membership_epoch < current.membership_epoch {
        return AuthorityVersionComparison::StaleLineage;
    }
    if observed.membership_epoch > current.membership_epoch {
        return if observed.authority_version < current.authority_version_floor {
            AuthorityVersionComparison::ProducerConflict
        } else {
            AuthorityVersionComparison::NewLineage
        };
    }
    if observed.authority_version < current.authority_version_floor {
        return AuthorityVersionComparison::Stale;
    }
    if observed.authority_version > current.authority_version_floor {
        return if current.policy.as_ref().map(|policy| policy.payload_hash) == observed.payload_hash
        {
            AuthorityVersionComparison::AdvanceWatermark
        } else {
            AuthorityVersionComparison::ReplacePolicy
        };
    }
    if current.conflict_at_version == Some(observed.authority_version) {
        return AuthorityVersionComparison::AuthorityVersionConflict;
    }
    if current.policy.as_ref().map(|policy| policy.payload_hash) == observed.payload_hash {
        AuthorityVersionComparison::Refresh
    } else {
        AuthorityVersionComparison::AuthorityVersionConflict
    }
}

/// One audit event (fed-wire §8.4). `outcome`/`duration_ms` are None for the
/// initial `allowed` append and set by [`FedStore::settle_audit`] when the
/// effect settles; refusals append with the refusal code as decision and an
/// immediate outcome. `detail` stores a bounded module error code and, when
/// supplied, a bounded message alongside it; without a message it remains code
/// alone.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub ts_unix_ms: u64,
    pub peer_fingerprint: String,
    pub incarnation: String,
    pub seq: u64,
    pub module: String,
    pub tool: String,
    pub decision: String,
    pub outcome: Option<String>,
    pub duration_ms: Option<u64>,
    pub detail: Option<String>,
}

/// Result of checking the retained serving-audit chain and its optional seal.
/// A checkpoint seals rows removed by retention pruning; when no retained row
/// remains, the seal cannot be checked in-band and is reported honestly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainState {
    Intact,
    CheckpointOnly,
    BrokenAt { row_id: i64 },
    Empty,
}

/// The independently carried targets for one audit-retention drain cycle.
///
/// The age target records the wall-clock cutoff that selected it so a later
/// batch can invalidate only that component after a backward clock step. The
/// cap target is positional and remains valid until the drain exhausts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPruneContinuation {
    age_target_row_id: Option<i64>,
    age_cutoff_unix_ms: i64,
    cap_target_row_id: Option<i64>,
}

impl AuditPruneContinuation {
    fn target_row_id(self) -> Option<i64> {
        null_tolerant_max(self.age_target_row_id, self.cap_target_row_id)
    }
}

/// Outcome of one bounded retention-prune batch against `fed_audit`.
///
/// Retention prunes the oldest audit rows in bounded batches; the checkpoint
/// seals the pruned prefix so the chain stays verifiable. Each batch runs in a
/// single immediate transaction that co-commits the row deletion with the
/// checkpoint advance, so a crash leaves either both effects or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPruneOutcome {
    /// Rows removed by this batch (never more than `batch_rows`).
    pub deleted_rows: u64,
    /// The `row_id` the checkpoint was sealed to (the batch boundary row), or
    /// `None` when the batch was a no-op that did not touch the checkpoint.
    pub sealed_row_id: Option<i64>,
    /// The independently carried age and cap targets for the next bounded
    /// batch. Callers pass this value back until `target_exhausted` becomes true.
    pub continuation_target: Option<AuditPruneContinuation>,
    /// True when no rows remain at or below the combined logical prune target
    /// after this batch. The caller must then clear the carried target.
    pub target_exhausted: bool,
}

/// Row for a device-join event received by the control session and stored for
/// later CLI or daemon acknowledgement handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceJoinedNoticeRow {
    pub join_event_id: String,
    pub device_pubkey: String,
    pub device_name: String,
    pub platform: String,
    pub issued_at_ms: String,
    pub acked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinAckOutboxRow {
    pub join_event_id: String,
    pub requested_at_ms: u64,
}

/// Daemon-authoritative outcome of an external WAN reachability probe. It
/// serializes to the same names it is stored under, for the health snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WanReachabilityVerdict {
    Reachable,
    UnreachableFromProbeVantage,
}

impl WanReachabilityVerdict {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::UnreachableFromProbeVantage => "unreachable_from_probe_vantage",
        }
    }

    fn from_sql(value: &str) -> rusqlite::Result<Self> {
        match value {
            "reachable" => Ok(Self::Reachable),
            "unreachable_from_probe_vantage" => Ok(Self::UnreachableFromProbeVantage),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                format!("unknown WAN reachability verdict '{other}'").into(),
            )),
        }
    }
}

/// Stores one reachability verdict per network, identified by its composite
/// 32-byte fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanReachabilityVerdictRow {
    pub fingerprint: [u8; 32],
    pub verdict: WanReachabilityVerdict,
    pub observed_ip: String,
    pub port: u16,
    pub verified_unix_ms: u64,
    pub expires_unix_ms: u64,
}

fn row_to_wan_reachability_verdict(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<WanReachabilityVerdictRow> {
    let fingerprint: Vec<u8> = row.get(0)?;
    let fingerprint: [u8; 32] = fingerprint.try_into().map_err(|value: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!(
                "WAN reachability fingerprint is {} bytes, expected 32",
                value.len()
            )
            .into(),
        )
    })?;
    let verdict: String = row.get(1)?;
    let port = nonnegative_i64(row.get(3)?, "wan_reachability_verdicts.port")?;
    Ok(WanReachabilityVerdictRow {
        fingerprint,
        verdict: WanReachabilityVerdict::from_sql(&verdict)?,
        observed_ip: row.get(2)?,
        port: u16::try_from(port).map_err(|_| {
            rusqlite::Error::IntegralValueOutOfRange(3, i64::try_from(port).unwrap_or(i64::MAX))
        })?,
        verified_unix_ms: nonnegative_i64(row.get(4)?, "verified_unix_ms")?,
        expires_unix_ms: nonnegative_i64(row.get(5)?, "wan_reachability_verdicts.expires_unix_ms")?,
    })
}

/// One locally observed relay grant redemption attempt.
///
/// `service_issued_at_ms` comes from the relay grant and uses the service's
/// clock. The `local_*` fields come from this daemon. They are stored beside
/// one another to make clock-domain skew visible rather than silently treating
/// their difference as a latency measurement. The monotonic interval measures
/// only local reaction after receipt; it cannot attribute grant delivery before
/// this daemon received it or the phone's own abandonment moment. Matching this
/// row to the peer's attempt also depends on comparable fields in that peer's
/// target-side grant, which this table cannot supply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAttemptRow {
    pub row_id: i64,
    pub pipe_id: String,
    pub service_issued_at_ms: String,
    pub local_grant_received_at_ms: u64,
    pub local_dial_started_at_ms: Option<u64>,
    pub receipt_to_dial_monotonic_ms: Option<u64>,
    pub outcome: Option<String>,
    pub failure_class: Option<String>,
    pub relay_close_code: Option<u16>,
    pub relay_refusal_site: Option<String>,
    pub relay_close_stage: Option<String>,
}

/// The terminal result recorded for one relay redemption attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayAttemptOutcome {
    Success,
    Failure {
        class: String,
        relay_close_code: Option<u16>,
        relay_refusal_site: Option<String>,
        relay_close_stage: Option<String>,
    },
}

/// The durable, authoritative watermark that a registry row has published for
/// one peer.  Tombstone history is intentionally kept separate and append-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdvSupersessionState {
    pub pubkey: PublicKey,
    pub superseded_through_generation: u64,
    pub reenrollment_enrollment_id: String,
    pub authoritative_server_seq: u64,
}

/// Result of reconciling one authoritative registry row against append-only
/// tombstone history in the same transaction that persists the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdvSupersessionDisposition {
    /// The authoritative row's durable generation is newer than every
    /// tombstone generation, so the peer can be cleared.
    Clearable { superseded_through_generation: u64 },
    /// A current or legacy tombstone keeps the peer refused.
    Tombstoned {
        supersession_generation: Option<u64>,
        enrollment_id: String,
    },
    /// This peer's tombstone history is corrupt. Other peers in the transaction
    /// remain independently processable, while this peer stays fail-closed.
    ValidationFailed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdvSupersessionReconciliation {
    pub pubkey: PublicKey,
    pub disposition: RdvSupersessionDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdvReenrollmentResetRequirement {
    Required,
    NotRequired,
    ValidationFailed { reason: String },
}

/// One verified registry row supplied to an atomic snapshot persistence call.
pub type RdvAuthoritativeRegistryRow<'a> = (
    PublicKey,
    &'a [Candidate],
    Option<u64>,
    Option<&'a str>,
    bool,
);

struct TombstonePredicateRow {
    history_exists: bool,
    summary_exists: bool,
    revision_exists: bool,
    maximum: Option<String>,
    permanent: Option<i64>,
    summary_revision: Option<i64>,
    history_revision: Option<i64>,
    superseded_through: Option<String>,
}

fn row_to_tombstone_predicate(row: &rusqlite::Row<'_>) -> rusqlite::Result<TombstonePredicateRow> {
    Ok(TombstonePredicateRow {
        history_exists: row.get::<_, i64>(0)? != 0,
        summary_exists: row.get::<_, i64>(1)? != 0,
        revision_exists: row.get::<_, i64>(2)? != 0,
        maximum: row.get(3)?,
        permanent: row.get(4)?,
        summary_revision: row.get(5)?,
        history_revision: row.get(6)?,
        superseded_through: row.get(7)?,
    })
}

struct TombstoneSummarySqlRow {
    history_exists: bool,
    summary_exists: bool,
    revision_exists: bool,
    classification: rusqlite::types::Value,
    maximum: rusqlite::types::Value,
    max_enrollment_id: rusqlite::types::Value,
    legacy_enrollment_id: rusqlite::types::Value,
    validation_failure: rusqlite::types::Value,
    permanent: rusqlite::types::Value,
    summary_revision: rusqlite::types::Value,
    history_revision: rusqlite::types::Value,
}

fn row_to_tombstone_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<TombstoneSummarySqlRow> {
    Ok(TombstoneSummarySqlRow {
        history_exists: row.get::<_, i64>(0)? != 0,
        summary_exists: row.get::<_, i64>(1)? != 0,
        revision_exists: row.get::<_, i64>(2)? != 0,
        classification: row.get(3)?,
        maximum: row.get(4)?,
        max_enrollment_id: row.get(5)?,
        legacy_enrollment_id: row.get(6)?,
        validation_failure: row.get(7)?,
        permanent: row.get(8)?,
        summary_revision: row.get(9)?,
        history_revision: row.get(10)?,
    })
}

/// Read join notices from a separate CLI process without taking the daemon's
/// single-writer lease. The daemon has already applied the `fed` migrations.
pub fn rdv_cli_join_notices(path: &Path) -> Result<Vec<DeviceJoinedNoticeRow>, StoreError> {
    let conn = open_read_only_store(path)?;
    let mut statement = conn
        .prepare(
            "SELECT join_event_id, device_pubkey, device_name, platform,
                    issued_at_ms, acked_at_ms
             FROM rdv_join_notices ORDER BY length(issued_at_ms) ASC, issued_at_ms ASC, join_event_id ASC",
        )
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?;
    let rows = statement
        .query_map([], |row| {
            Ok(DeviceJoinedNoticeRow {
                join_event_id: row.get(0)?,
                device_pubkey: row.get(1)?,
                device_name: row.get(2)?,
                platform: row.get(3)?,
                issued_at_ms: row.get(4)?,
                acked_at_ms: row
                    .get::<_, Option<i64>>(5)?
                    .map(|value| nonnegative_i64(value, "acked_at_ms"))
                    .transpose()?,
            })
        })
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| StoreError::Backend(format!("read fed join notices: {error}")))?;
    Ok(rows)
}

/// Request all unacknowledged join events for a fingerprint from a separate
/// CLI process. Only ACK-OUTBOX rows are written; receipt handling remains in
/// the control session.
pub fn rdv_cli_request_join_acks(
    path: &Path,
    fingerprint: &str,
    requested_at_ms: u64,
) -> Result<usize, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    let mut statement = conn
        .prepare(
            "SELECT join_event_id, device_pubkey
             FROM rdv_join_notices WHERE acked_at_ms IS NULL",
        )
        .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| StoreError::Backend(format!("read pending join notices: {error}")))?;
    drop(statement);
    let transaction = conn
        .transaction()
        .map_err(|error| StoreError::Backend(format!("begin fed ack transaction: {error}")))?;
    let mut requested = 0;
    for (join_event_id, device_pubkey) in rows {
        let Ok(pubkey) = PublicKey::from_hex(&device_pubkey) else {
            continue;
        };
        if pubkey.fingerprint() == fingerprint {
            requested += transaction
                .execute(
                    "INSERT OR IGNORE INTO rdv_ack_outbox
                     (join_event_id, requested_at_ms) VALUES (?1, ?2)",
                    rusqlite::params![join_event_id, requested_at_ms as i64],
                )
                .map_err(|error| StoreError::Backend(format!("write fed ack outbox: {error}")))?;
        }
    }
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit fed ack transaction: {error}")))?;
    Ok(requested)
}

/// Open or replace one peer's pairing window from the separate CLI process.
pub fn rdv_cli_upsert_pairing_window(
    path: &Path,
    peer_pubkey_hex: &str,
    expires_at_ms: u64,
) -> Result<(), StoreError> {
    let expires_at_ms = i64::try_from(expires_at_ms)
        .map_err(|_| StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into()))?;
    let conn = open_daemon_migrated_store(path)?;
    conn.execute(
        "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
         VALUES (?1, ?2)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
        rusqlite::params![peer_pubkey_hex, expires_at_ms],
    )
    .map_err(|error| StoreError::Backend(format!("write fed pairing window: {error}")))?;
    Ok(())
}

/// Delete one peer's pairing window from the separate CLI process.
/// List roster rows from a separate CLI process without taking the daemon's
/// single-writer lease. The daemon applies migrations before operators use this
/// command, so this deliberately reads the durable schema as it stands.
pub fn rdv_cli_roster_list(path: &Path) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
    let conn = open_read_only_store(path)?;
    roster_entries_conn(&conn)
        .map_err(|error| StoreError::Backend(format!("read roster list: {error}")))
}

pub fn rdv_cli_delete_pairing_window(path: &Path, peer_pubkey_hex: &str) -> Result<(), StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    conn.execute(
        "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
    )
    .map_err(|error| StoreError::Backend(format!("delete fed pairing window: {error}")))?;
    conn.execute(
        "DELETE FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
    )
    .map_err(|error| StoreError::Backend(format!("delete pairing ceremony: {error}")))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdvPairingCeremony {
    pub expected_enrollment_id: Option<String>,
    pub expected_roster_version: u64,
    /// The peer machine id pinned when the window opened, which the
    /// verification code covered; `None` for a v1 code.
    pub expected_machine_id: Option<String>,
}

/// Result of atomically checking and consuming a local pairing ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdvPairingConfirmationOutcome {
    /// The live window and pinned authority coordinates matched; trust was granted.
    Granted,
    /// The window existed but was no longer live at the confirmation instant.
    Expired,
    /// The peer's durable enrollment lineage or roster version changed.
    Stale,
    /// Either the pairing window or its associated ceremony was absent.
    Missing,
}

/// Result of retiring a local roster entry after verifying that its roster
/// version still matches the version supplied by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterRetirementOutcome {
    /// The roster row and any matching supersession watermark were removed.
    Retired,
    /// No roster row exists for the supplied public key.
    NoSuchRow,
    /// The listing version no longer names the current roster row.
    VersionMismatch { expected: u64, actual: u64 },
    /// The key remains in the configured profile peers list.
    StillConfigured,
}

/// Pin the authoritative enrollment and roster version when a pairing window
/// opens. The confirmation command later consumes this exact ceremony snapshot.
///
/// Pins no peer machine id: the code is v1 and confirmation binds none.
pub fn rdv_cli_begin_pairing_ceremony(
    path: &Path,
    peer_pubkey_hex: &str,
    expires_at_ms: u64,
) -> Result<(), StoreError> {
    rdv_cli_begin_pairing_ceremony_for_machine(path, peer_pubkey_hex, expires_at_ms, None)
}

/// Open a pairing window and pin, alongside the enrollment and roster version,
/// the peer machine id the verification code is computed over (`None` for a
/// v1 code). Confirmation must present the same id, so it can never bind a
/// different id from the one the operator compared.
pub fn rdv_cli_begin_pairing_ceremony_for_machine(
    path: &Path,
    peer_pubkey_hex: &str,
    expires_at_ms: u64,
    expected_machine_id: Option<&MachineId>,
) -> Result<(), StoreError> {
    let expires_at_ms = i64::try_from(expires_at_ms)
        .map_err(|_| StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into()))?;
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    // Pin both ceremony coordinates from one SQLite snapshot. An immediate
    // transaction also prevents a concurrent re-enrollment writer from changing
    // the roster between this read and the durable ceremony insert.
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin pairing ceremony: {error}")))?;
    let roster_version: Option<i64> = transaction
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read ceremony roster version: {error}")))?;
    let roster_version = roster_version
        .map(|value| nonnegative_i64(value, "roster_version"))
        .transpose()
        .map_err(|error| StoreError::Backend(format!("read ceremony roster version: {error}")))?
        .unwrap_or(0);
    let expected_enrollment_id: Option<String> = transaction
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession
             WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read ceremony enrollment: {error}")))?;
    transaction
        .execute(
            "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
             VALUES (?1, ?2)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
            rusqlite::params![peer_pubkey_hex, expires_at_ms],
        )
        .map_err(|error| StoreError::Backend(format!("write fed pairing window: {error}")))?;
    transaction
        .execute(
            "INSERT INTO rdv_pairing_ceremonies
                 (peer_pubkey_hex, expected_enrollment_id, expected_roster_version,
                  expected_machine_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                 expected_enrollment_id = excluded.expected_enrollment_id,
                 expected_roster_version = excluded.expected_roster_version,
                 expected_machine_id = excluded.expected_machine_id",
            rusqlite::params![
                peer_pubkey_hex,
                expected_enrollment_id,
                i64::try_from(roster_version).map_err(|_| StoreError::Backend(
                    "roster_version exceeds SQLite INTEGER".to_string()
                ))?,
                expected_machine_id.map(MachineId::as_str),
            ],
        )
        .map_err(|error| StoreError::Backend(format!("write pairing ceremony: {error}")))?;
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit pairing ceremony: {error}")))
}

/// Whether `table` has a column named `column`.
fn table_has_column(
    conn: &rusqlite::Connection,
    table: &str,
    column: &str,
) -> Result<bool, StoreError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
        rusqlite::params![table, column],
        |row| row.get(0),
    )
    .map_err(|error| StoreError::Backend(format!("inspect {table} columns: {error}")))
}

/// Open the store for a CLI command that writes it, refusing a store the
/// daemon has never created and migrated.
///
/// The CLI runs on a raw connection and never runs the migration chain, and
/// it must not create any schema either. The daemon's migration chain starts
/// from zero on a file with no migration record, so a table the CLI created
/// first makes a plain `CREATE TABLE` in that chain fail with "already
/// exists", the daemon refuses to start, and the only recovery is deleting
/// the store and the pairing with it. So a missing file is refused (and the
/// file is opened without the create flag, so this can never create it),
/// and so is a file whose `cortexkit_schema_version` ledger, which
/// cortexkit-store writes as it applies migrations, records no `fed`
/// migration. How far the daemon migrated is not judged here by a version
/// number: each command probes the columns it needs, and those refusals name
/// the same fix.
fn open_daemon_migrated_store(path: &Path) -> Result<rusqlite::Connection, StoreError> {
    let refusal = |reason: String| {
        StoreError::Backend(format!(
            "{reason}, so the daemon has never created and migrated it; start the daemon once \
             so it creates and migrates the store, then re-run the command"
        ))
    };
    if !path.exists() {
        return Err(refusal(format!(
            "the fed store {} does not exist",
            path.display()
        )));
    }
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| StoreError::Backend(format!("open fed store: {error}")))?;
    let ledger_exists = table_exists(&conn, "cortexkit_schema_version")
        .map_err(|error| StoreError::Backend(format!("inspect schema ledger: {error}")))?;
    let fed_migrated = ledger_exists
        && conn
            .query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM cortexkit_schema_version WHERE namespace = 'fed'
                 )",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|error| StoreError::Backend(format!("read schema ledger: {error}")))?;
    if !fed_migrated {
        return Err(refusal(format!(
            "the fed store {} has no record of a fed schema migration",
            path.display()
        )));
    }
    Ok(conn)
}

/// Refuse a store an older daemon migrated, before the schema the pairing
/// ceremony writes existed. The CLI cannot migrate it, so it names the fix.
///
/// A roster without `peer_machine_id` predates schema v33: the ceremony could
/// neither run its clone check nor write the binding. A store without an
/// `rdv_pairing_ceremonies` table carrying `expected_machine_id` predates
/// schema v34: the ceremony has nowhere to pin what the code covered. The
/// probes are the columns themselves rather than a version number, so they
/// test exactly what the ceremony is about to use.
fn refuse_pre_ceremony_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "peer_machine_id")? {
        return Err(StoreError::Backend(
            "this store's roster has no peer_machine_id column, so it predates schema v33 and \
             the pairing ceremony cannot record a peer's machine id; start the daemon once so \
             it migrates the store, then re-run the pairing"
                .into(),
        ));
    }
    if !table_has_column(conn, "rdv_pairing_ceremonies", "expected_machine_id")? {
        return Err(StoreError::Backend(
            "this store has no rdv_pairing_ceremonies table with an expected_machine_id column, \
             so it predates schema v34 and the pairing ceremony has nowhere to pin the code's \
             coordinates; start the daemon once so it migrates the store, then re-run the \
             pairing"
                .into(),
        ));
    }
    refuse_pre_device_class_schema(conn)
}

fn refuse_pre_device_class_schema(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    if !table_has_column(conn, "roster", "device_class")? {
        return Err(StoreError::Backend(
            "this store's roster has no device_class column; start the daemon once so it migrates the store, then re-run the command".into(),
        ));
    }
    Ok(())
}

/// Resolve fingerprints from durable rows without requiring a profile name.
pub fn roster_cli_class_peers(path: &Path) -> Result<Vec<PublicKey>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_device_class_schema(&conn)?;
    roster_entries_conn(&conn)
        .map(|rows| rows.into_iter().map(|(peer, _)| peer).collect())
        .map_err(|error| StoreError::Backend(format!("read roster class peers: {error}")))
}

/// Read the binding shown to the operator before a NULL-only backfill.
pub fn roster_cli_class_binding(
    path: &Path,
    peer: PublicKey,
) -> Result<(Option<String>, Option<String>, u64), StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_device_class_schema(&conn)?;
    conn.query_row(
        "SELECT device_class, peer_machine_id, roster_version FROM roster WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).map_err(|error| StoreError::Backend(format!("read roster class binding: {error}")))
}

/// Fill only the row and binding the operator inspected. A re-pair or another
/// backfill during the prompt must not change the subject of the confirmation.
pub fn roster_cli_set_class(
    path: &Path,
    peer: PublicKey,
    version: u64,
    machine_id: Option<&str>,
    class: &str,
) -> Result<(), StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_device_class_schema(&conn)?;
    let next_version = version
        .checked_add(1)
        .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
    let next_version = decimal_sql_value(next_version, "roster_version")?;
    let changed = conn.execute(
        "UPDATE roster SET device_class = ?2, roster_version = ?5
         WHERE peer_pubkey_hex = ?1 AND device_class IS NULL AND roster_version = ?3 AND peer_machine_id IS ?4",
        rusqlite::params![peer.to_hex(), class, version, machine_id, next_version],
    ).map_err(|error| StoreError::Backend(format!("set roster device_class: {error}")))?;
    if changed != 1 {
        return Err(StoreError::Backend(
            "roster class already set or row changed; changing a class requires a re-pair".into(),
        ));
    }
    Ok(())
}

pub fn rdv_cli_pairing_ceremony(
    path: &Path,
    peer_pubkey_hex: &str,
) -> Result<Option<RdvPairingCeremony>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    read_pairing_ceremony(&conn, peer_pubkey_hex)
}

fn read_pairing_ceremony(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
) -> Result<Option<RdvPairingCeremony>, StoreError> {
    conn.query_row(
        "SELECT expected_enrollment_id, expected_roster_version, expected_machine_id
         FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
        |row| {
            Ok(RdvPairingCeremony {
                expected_enrollment_id: row.get(0)?,
                expected_roster_version: nonnegative_i64(row.get(1)?, "roster_version")?,
                expected_machine_id: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(|error| StoreError::Backend(format!("read pairing ceremony: {error}")))
}

/// Confirm one ceremony only while its pairing window and pinned authority
/// coordinates are current. Expiry, comparison, grant, and ceremony consumption
/// share one immediate transaction so permanent trust cannot outlive the window.
///
/// Confirms a v1 code: binds no peer machine id, and a ceremony that pinned
/// one is stale.
pub fn rdv_cli_confirm_pairing_ceremony(
    path: &Path,
    peer_pubkey_hex: &str,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    rdv_cli_confirm_pairing_ceremony_with_clock(path, peer_pubkey_hex, None, None, now_unix_ms)
}

/// Confirm one ceremony whose verification code covered `machine_id`: the
/// peer's id under a v2 code, `None` under v1. It must equal the id pinned
/// when the window opened, or the ceremony is stale. On success the row's
/// binding is set to exactly this value, NULL included.
pub fn rdv_cli_confirm_pairing_ceremony_for_machine(
    path: &Path,
    peer_pubkey_hex: &str,
    machine_id: Option<&MachineId>,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    rdv_cli_confirm_pairing_ceremony_with_clock(
        path,
        peer_pubkey_hex,
        machine_id,
        None,
        now_unix_ms,
    )
}

/// Confirm with the operator's declared class in the same transaction as trust.
pub fn rdv_cli_confirm_pairing_ceremony_for_device(
    path: &Path,
    peer_pubkey_hex: &str,
    machine_id: Option<&MachineId>,
    device_class: &str,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    if !matches!(device_class, "phone" | "sim" | "mac") {
        return Err(StoreError::Backend(
            "device_class must be phone, sim or mac".into(),
        ));
    }
    rdv_cli_confirm_pairing_ceremony_with_clock(
        path,
        peer_pubkey_hex,
        machine_id,
        Some(device_class),
        now_unix_ms,
    )
}

fn rdv_cli_confirm_pairing_ceremony_with_clock(
    path: &Path,
    peer_pubkey_hex: &str,
    machine_id: Option<&MachineId>,
    device_class: Option<&str>,
    now: impl FnOnce() -> u64,
) -> Result<RdvPairingConfirmationOutcome, StoreError> {
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    // Hold the journal lock from the database decision until the journal append,
    // so a later retirement can't be overtaken by this confirmation's Repair record.
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin pairing confirmation: {error}")))?;
    let expires_at_ms: Option<i64> = transaction
        .query_row(
            "SELECT expires_at_ms FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read pairing-window expiry: {error}")))?;
    // The transaction acquisition is the confirmation linearization point.
    // Read the clock only after it, so a serialized replacement cannot be
    // evaluated against a timestamp captured before that replacement existed.
    let now_ms = i64::try_from(now())
        .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;

    let outcome = match expires_at_ms {
        None => RdvPairingConfirmationOutcome::Missing,
        Some(expires_at_ms) if expires_at_ms <= now_ms => RdvPairingConfirmationOutcome::Expired,
        Some(_) => match read_pairing_ceremony(&transaction, peer_pubkey_hex)? {
            None => RdvPairingConfirmationOutcome::Missing,
            // The id the code covered is not the one pinned when the window
            // opened (a re-open in between, or a different id presented), so
            // this confirmation would bind an id nobody compared.
            Some(ceremony)
                if ceremony.expected_machine_id.as_deref() != machine_id.map(MachineId::as_str) =>
            {
                RdvPairingConfirmationOutcome::Stale
            }
            Some(ceremony) => {
                if let Some(machine_id) = machine_id {
                    refuse_machine_id_clone_tx(&transaction, peer_pubkey_hex, machine_id)?;
                }
                if roster_cli_compare_and_grant_tx(
                    &transaction,
                    peer_pubkey_hex,
                    ceremony.expected_enrollment_id.as_deref(),
                    ceremony.expected_roster_version,
                    machine_id,
                )? {
                    transaction
                        .execute(
                            "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
                            rusqlite::params![peer_pubkey_hex, device_class],
                        )
                        .map_err(|error| {
                            StoreError::Backend(format!("write paired device_class: {error}"))
                        })?;
                    RdvPairingConfirmationOutcome::Granted
                } else {
                    RdvPairingConfirmationOutcome::Stale
                }
            }
        },
    };

    consume_pairing_ceremony_tx(&transaction, peer_pubkey_hex)?;
    #[cfg(debug_assertions)]
    if std::env::var_os("CK_CALLOSUM_TEST_FAULT_REPAIR_BEFORE_COMMIT").is_some() {
        return Err(StoreError::Backend(
            "injected pairing fault before commit".into(),
        ));
    }
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit pairing confirmation: {error}")))?;
    // Retire records are appended and fsynced before the database commit; Repair
    // records only after it. So a crash or a failed commit always leaves the
    // retirement as the journal's last word. A crash between this commit and the
    // Repair append makes the next trust import retire this peer again. That's
    // the safe direction, and pairing again fixes it.
    if outcome == RdvPairingConfirmationOutcome::Granted
        && read_roster_retirement_journal(store_dir)?
            .iter()
            .any(|entry| entry.peer_pubkey_hex() == peer_pubkey_hex)
    {
        append_locked_roster_retirement_journal(
            &mut journal,
            &RosterJournalEntry::Repair {
                peer_pubkey_hex: peer_pubkey_hex.to_string(),
                at_ms: now_ms as u64,
            },
        )?;
    }
    Ok(outcome)
}

/// Refuse a ceremony that would bind a machine id another roster row holds.
///
/// Every row counts, whatever its provenance: a `Local(Pending)` or revoked
/// row still holds its id, and the repair for a stale row is to retire it.
/// Two live keys claiming one id is either a clone (one `adopt` run on two
/// machines; the repair is a new machine id on one of them) or a re-key whose
/// old row was never retired. The refusal is an error, so the transaction
/// rolls back and the ceremony writes nothing. The unique index would also
/// refuse, but only with a raw constraint message.
fn refuse_machine_id_clone_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    machine_id: &MachineId,
) -> Result<(), StoreError> {
    let holder: Option<String> = transaction
        .query_row(
            "SELECT peer_pubkey_hex FROM roster
             WHERE peer_machine_id = ?1 AND peer_pubkey_hex != ?2",
            rusqlite::params![machine_id.as_str(), peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read machine id holder: {error}")))?;
    match holder {
        None => Ok(()),
        Some(holder) => Err(StoreError::Backend(format!(
            "machine id {machine_id} is already bound to roster row {} while pairing {}; \
             if the old row is a re-keyed machine, retire it with `ck callosum roster retire`; \
             if both machines are live, one is a clone and needs a new machine id",
            trust_row_fingerprint(&holder),
            trust_row_fingerprint(peer_pubkey_hex),
        ))),
    }
}

/// Retire one local roster row only when the operator pins its listed version.
///
/// The profile is outside SQLite, so the CLI resolves `peer_is_configured` from
/// one profile snapshot before this transaction begins. The version comparison
/// is inside the immediate transaction: a concurrent re-pair changes the row's
/// version and makes a stale retirement refuse rather than deleting fresh trust.
pub fn rdv_cli_retire_roster_entry(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_roster_version: u64,
    peer_is_configured: bool,
) -> Result<RosterRetirementOutcome, StoreError> {
    let expected_roster_version = decimal_sql_value(expected_roster_version, "roster_version")?;
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin roster retirement: {error}")))?;
    let current_version: Option<i64> = transaction
        .query_row(
            "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read roster retirement row: {error}")))?;
    let outcome = match current_version {
        None => RosterRetirementOutcome::NoSuchRow,
        Some(current_version) => {
            let actual = nonnegative_i64(current_version, "roster_version").map_err(|error| {
                StoreError::Backend(format!("read roster retirement row: {error}"))
            })?;
            let expected = u64::try_from(expected_roster_version).map_err(|_| {
                StoreError::Backend("roster_version exceeds unsigned integer range".into())
            })?;
            if actual != expected {
                RosterRetirementOutcome::VersionMismatch { actual, expected }
            } else if peer_is_configured {
                RosterRetirementOutcome::StillConfigured
            } else {
                transaction
                    .execute(
                        "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_pubkey_hex],
                    )
                    .map_err(|error| {
                        StoreError::Backend(format!("delete retired roster row: {error}"))
                    })?;
                // A supersession watermark for a key with no roster row is an
                // orphan that no later pairing or roster operation will clean up.
                transaction
                    .execute(
                        "DELETE FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_pubkey_hex],
                    )
                    .map_err(|error| {
                        StoreError::Backend(format!("delete retired supersession row: {error}"))
                    })?;
                // Facts learned from the retired key's sessions go with its
                // row, by explicit DELETE rather than the table's foreign-key
                // cascade, which fires only on a connection that enforces
                // foreign keys (a property of how SQLite was built or
                // configured, not of this code). A store older than the table
                // has no facts to leave behind, and retire must keep working
                // on it. The per-kind key rows go first, by their own explicit
                // DELETE for the same reason; a store migrated before they had
                // a table of their own has none.
                if table_exists(&transaction, "peer_keys").map_err(|error| {
                    StoreError::Backend(format!("inspect peer keys table: {error}"))
                })? {
                    transaction
                        .execute(
                            "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                            rusqlite::params![peer_pubkey_hex],
                        )
                        .map_err(|error| {
                            StoreError::Backend(format!("delete retired peer keys: {error}"))
                        })?;
                }
                if table_exists(&transaction, "peer_facts").map_err(|error| {
                    StoreError::Backend(format!("inspect peer facts table: {error}"))
                })? {
                    transaction
                        .execute(
                            "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                            rusqlite::params![peer_pubkey_hex],
                        )
                        .map_err(|error| {
                            StoreError::Backend(format!("delete retired peer facts: {error}"))
                        })?;
                }

                delete_peer_projections_conn(&transaction, peer_pubkey_hex).map_err(|error| {
                    StoreError::Backend(format!("delete retired projections: {error}"))
                })?;

                append_locked_roster_retirement_journal(
                    &mut journal,
                    &RosterJournalEntry::Retire {
                        peer_pubkey_hex: peer_pubkey_hex.to_string(),
                        roster_version_retired: expected,
                        retired_at_ms: now_unix_ms(),
                    },
                )?;

                // Test-only fault injection, compiled out of release builds: prove the journal
                // append and fsync must occur before SQLite transaction commit so a crash
                // between them leaves an extra journal entry rather than a lost retirement.
                #[cfg(debug_assertions)]
                if std::env::var_os("CK_CALLOSUM_TEST_FAULT_RETIRE_BEFORE_COMMIT").is_some() {
                    return Err(StoreError::Backend(
                        "injected fault after journal append and before commit".into(),
                    ));
                }

                RosterRetirementOutcome::Retired
            }
        }
    };
    transaction
        .commit()
        .map_err(|error| StoreError::Backend(format!("commit roster retirement: {error}")))?;
    Ok(outcome)
}

fn consume_pairing_ceremony_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "DELETE FROM rdv_pairing_ceremonies WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("consume pairing ceremony: {error}")))?;
    transaction
        .execute(
            "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
        )
        .map_err(|error| StoreError::Backend(format!("consume pairing window: {error}")))?;
    Ok(())
}

/// Commit a pairing grant only if the durable roster and current rendezvous
/// lineage still match the supplied coordinates.
///
/// TEST-ONLY, AND IT MUST STAY THAT WAY. This reaches
/// [`roster_cli_compare_and_grant_tx`] without a pairing window, so it can
/// grant permanent trust with no live window and no ceremony to consume --
/// exactly what the window exists to prevent. Production grants go through
/// [`rdv_cli_confirm_pairing_ceremony`], which checks the window exists, is
/// still live at the transaction's own clock reading, and matches the pinned
/// ceremony coordinates, all in one transaction.
///
/// It survives only because the coordinate cases below (modern, legacy, moved,
/// present) are properties of the conditional update itself, and driving them
/// through the full ceremony would test the ceremony instead. Compiled out of
/// production builds so no caller can appear by accident.
///
/// A first pairing has no roster row and pins version zero. Modern workers have
/// already published an enrollment coordinate by then, while legacy workers
/// have not; both forms may insert the initial verified row only while that
/// nullable coordinate remains current. Once a roster row exists, every grant
/// is an exact-version, null-safe conditional update.
#[cfg(test)]
pub fn roster_cli_compare_and_grant(
    path: &Path,
    peer_pubkey_hex: &str,
    expected_enrollment_id: Option<&str>,
    expected_roster_version: u64,
) -> Result<bool, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    refuse_pre_ceremony_schema(&conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| StoreError::Backend(format!("begin conditional roster grant: {error}")))?;
    let changed = roster_cli_compare_and_grant_tx(
        &transaction,
        peer_pubkey_hex,
        expected_enrollment_id,
        expected_roster_version,
        None,
    )?;
    transaction.commit().map_err(|error| {
        StoreError::Backend(format!("commit conditional roster grant: {error}"))
    })?;
    Ok(changed)
}

/// The grant itself. Besides provenance and version, every grant writes the
/// row's machine-id binding (the id under a v2 code, NULL under v1, since the
/// upserts keep columns they do not list and a keys-only re-pair must not keep
/// an old binding), deletes facts learned from the peer's earlier sessions,
/// and stamps `ceremony_counter` with the next value of the store-wide
/// ceremony sequence, so a session begun before this ceremony can tell.
fn roster_cli_compare_and_grant_tx(
    transaction: &rusqlite::Transaction<'_>,
    peer_pubkey_hex: &str,
    expected_enrollment_id: Option<&str>,
    expected_roster_version: u64,
    machine_id: Option<&MachineId>,
) -> Result<bool, StoreError> {
    let machine_id = machine_id.map(MachineId::as_str);
    let expected_version = decimal_sql_value(expected_roster_version, "roster_version")?;
    let next_version = expected_roster_version
        .checked_add(1)
        .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
    let next_version = decimal_sql_value(next_version, "roster_version")?;
    let current_enrollment_id: Option<String> = transaction
        .query_row(
            "SELECT reenrollment_enrollment_id FROM rdv_supersession
             WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| {
            StoreError::Backend(format!("read conditional roster lineage: {error}"))
        })?;
    let lineage_matches = current_enrollment_id.as_deref() == expected_enrollment_id;
    let row_present = transaction
        .query_row(
            "SELECT 1 FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |_| Ok(()),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read conditional roster grant: {error}")))?
        .is_some();
    // Only a grant that can actually write draws from the sequence. A draw
    // whose conditional update then matches nothing just leaves a gap, which
    // is harmless: the fence needs values that never repeat, not dense ones.
    let next_ceremony_counter = || -> Result<i64, StoreError> {
        transaction
            .query_row(
                "UPDATE ceremony_sequence SET next = next + 1 WHERE id = 1 RETURNING next - 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::Backend(format!("advance ceremony sequence: {error}")))
    };
    let changed = if !lineage_matches {
        0
    } else if row_present {
        let ceremony_counter = next_ceremony_counter()?;
        transaction
            .execute(
                // The org-grant columns are cleared, matching the insert arm
                // below, which writes them as explicit NULLs. Without this the
                // two arms disagree: this one updates a row that already
                // exists, so a peer holding an org grant would keep its
                // `account`, `org`, `membership_epoch` and `grant_ref` while
                // its provenance flipped to local.
                //
                // Local trust is account-indifferent by design — it is why a
                // device that moves between rendezvous accounts keeps its
                // pairing — and a local row carrying an account id breaks that
                // silently, surfacing later as an admission refusal with no
                // visible cause.
                //
                // Unreachable today only because the org plane is unshipped and
                // no OrgGrant row exists to pair over; it would become reachable
                // the day per-org authority activates. A schema CHECK tying
                // provenance to a NULL account is still owed as defence in
                // depth — a type-level fix cannot reach either arm, since both
                // are raw SQL against columns and neither builds a RosterEntry.
                "UPDATE roster SET provenance = 'local_verified', roster_version = ?1,
                        org = NULL, account = NULL, membership_epoch = NULL, grant_ref = NULL,
                        peer_machine_id = ?5, ceremony_counter = ?6
                 WHERE peer_pubkey_hex = ?2
                   AND reenrollment_enrollment_id IS ?3
                   AND roster_version = ?4",
                rusqlite::params![
                    next_version,
                    peer_pubkey_hex,
                    expected_enrollment_id,
                    expected_version,
                    machine_id,
                    ceremony_counter,
                ],
            )
            .map_err(|error| StoreError::Backend(format!("conditional roster grant: {error}")))?
    } else if expected_roster_version == 0 {
        let ceremony_counter = next_ceremony_counter()?;
        transaction
            .execute(
                "INSERT INTO roster
                    (peer_pubkey_hex, provenance, roster_version, device_epoch,
                     org, account, membership_epoch, grant_ref,
                     session_assertion_anchor_ms, reenrollment_enrollment_id,
                     resync_required, peer_machine_id, ceremony_counter)
                 VALUES (?1, 'local_verified', ?2, 0,
                         NULL, NULL, NULL, NULL, NULL, ?3, 0, ?4, ?5)",
                rusqlite::params![
                    peer_pubkey_hex,
                    next_version,
                    expected_enrollment_id,
                    machine_id,
                    ceremony_counter,
                ],
            )
            .map_err(|error| StoreError::Backend(format!("initial roster grant: {error}")))?
    } else {
        0
    };
    if changed == 1 {
        // A re-pair starts from a clean slate: facts learned from earlier
        // sessions (a key record, a withheld name) are not carried into the
        // new trust. The row is updated, not deleted, so no cascade applies;
        // only these explicit DELETEs clear them. The per-kind key rows are
        // deleted by their own statement rather than through their cascade
        // from peer_facts, which runs only where foreign keys are enforced; a
        // store migrated before they had a table of their own has none.
        if table_exists(transaction, "peer_keys")
            .map_err(|error| StoreError::Backend(format!("inspect peer keys table: {error}")))?
        {
            transaction
                .execute(
                    "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_pubkey_hex],
                )
                .map_err(|error| {
                    StoreError::Backend(format!("clear re-paired peer keys: {error}"))
                })?;
        }
        transaction
            .execute(
                "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )
            .map_err(|error| StoreError::Backend(format!("clear re-paired peer facts: {error}")))?;
    }
    Ok(changed == 1)
}

/// Return pending roster entries whose authoritative generation strictly
/// supersedes a local tombstone. This is the CLI's re-pair-required surface.
pub fn roster_cli_reenrolled_pending(path: &Path) -> Result<Vec<String>, StoreError> {
    let conn = open_read_only_store(path)?;
    let mut statement = conn
        .prepare(
            "SELECT r.peer_pubkey_hex, r.reenrollment_enrollment_id,
                    s.superseded_through_generation, t.record_json
             FROM roster r
             JOIN rdv_supersession s ON s.peer_pubkey_hex = r.peer_pubkey_hex
             JOIN rdv_tombstones t ON t.x25519_pubkey_hex = r.peer_pubkey_hex
             WHERE r.provenance = 'local_pending'
               AND r.reenrollment_enrollment_id = s.reenrollment_enrollment_id",
        )
        .map_err(|error| StoreError::Backend(format!("read re-enrolled devices: {error}")))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|error| StoreError::Backend(format!("read re-enrolled devices: {error}")))?;
    let mut histories: BTreeMap<String, (String, u64, Option<u64>, bool)> = BTreeMap::new();
    for row in rows {
        let (peer, enrollment_id, watermark, record_json) = row.map_err(|error| {
            StoreError::Backend(format!("read re-enrolled device row: {error}"))
        })?;
        let watermark = watermark
            .parse::<u64>()
            .map_err(|error| StoreError::Backend(format!("re-enrollment watermark: {error}")))?;
        let entry = histories
            .entry(peer)
            .or_insert((enrollment_id, watermark, None, false));
        let record: LocalTombstoneRecord = serde_json::from_str(&record_json)
            .map_err(|error| StoreError::Backend(format!("read re-enrolled tombstone: {error}")))?;
        let Some(generation) = record.supersession_generation else {
            entry.3 = true;
            continue;
        };
        let generation = generation.parse_u64().map_err(|error| {
            StoreError::Backend(format!("re-enrolled tombstone generation: {error}"))
        })?;
        entry.2 = Some(
            entry
                .2
                .map_or(generation, |current| current.max(generation)),
        );
    }
    Ok(histories
        .into_iter()
        .filter_map(|(peer, (enrollment_id, watermark, maximum, legacy))| {
            (!legacy && !enrollment_id.is_empty() && maximum.is_some_and(|max| max < watermark))
                .then_some(peer)
        })
        .collect())
}

/// Durable origin-side row for one ledgered mutating call (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLogRow {
    pub incarnation: String,
    pub seq: u64,
    pub peer_fp: String,
    /// These are nullable only for rows written before the epoch migration.
    pub peer_incarnation: Option<String>,
    pub peer_ledger_epoch: Option<String>,
    /// `sent` is accepted for legacy rows written by pre-r6 binaries; new rows
    /// remain `intent` until settlement.
    pub state: String,
    pub module: String,
    pub name: String,
    pub mutating: bool,
    pub outcome_kind: Option<String>,
    pub outcome_body: Option<Vec<u8>>,
    pub created_ms: u64,
    pub settled_ms: Option<u64>,
    /// Explicit compaction marker; never infer compaction from a missing body.
    pub body_compacted: bool,
    /// 32-byte BLAKE3 of `outcome_body` at record time (or lazy-backfilled).
    pub body_digest: Option<Vec<u8>>,
}

/// The durable inputs used to reconstruct one peer's origin capacity accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLogCapacitySnapshot {
    /// Sum of the still-present bodies on recorded rows. This intentionally does
    /// not use SQLite's physical file size because compaction only frees reusable
    /// pages until a separate VACUUM.
    pub recorded_body_bytes: u64,
    /// Each non-terminal row reserves the configured worst-case body bound after
    /// a process restart.
    pub unsettled_effects: Vec<EffectRef>,
}

/// One bounded body-compaction transaction and its logical-byte release.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendLogCompaction {
    pub rows: usize,
    pub released_body_bytes: u64,
}

/// Durable per-origin metadata for the serving-side dedup ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerMeta {
    pub high_water_seq: Option<u64>,
    pub expired_floor_seq: Option<u64>,
    pub confirmed_watermark_seq: Option<u64>,
    pub reachable_time_ms: u64,
}

/// Serving-side answer for one effect lookup (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerAnswer {
    Recorded { kind: String, body: Vec<u8> },
    NotFound { ledger_complete: bool },
    Expired,
    Confirmed,
}

/// Recorded body projection for a peer-cap-aware effect lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CappedLedgerBody {
    Present(Vec<u8>),
    Omitted { body_len: u64 },
}

/// Serving-side effect answer that can omit an over-cap recorded body without
/// materializing the BLOB from SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CappedLedgerAnswer {
    Recorded {
        kind: String,
        body: CappedLedgerBody,
    },
    NotFound {
        ledger_complete: bool,
    },
    Expired,
    Confirmed,
}

struct CappedLedgerSqlRow {
    state: String,
    kind: Option<String>,
    body_len: Option<i64>,
    body: Option<Vec<u8>>,
}

/// Zero-dispatch classification produced inside the admission transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerAdmitDecision {
    Admit,
    ReplayRecorded { kind: String, body: Vec<u8> },
    Expired,
    Fenced,
    LedgerFull { reservation_driven: bool },
    Busy,
}

/// A typed refusal rolls its transaction back; only `committed` results may
/// advance the in-memory reachability clock or acknowledge orphan releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerAdmitResult {
    pub decision: LedgerAdmitDecision,
    pub committed: bool,
}

/// Whether a store operation durably consumed its supplied reachability delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerApplyResult {
    Committed,
    Noop,
}

impl LedgerApplyResult {
    pub fn committed(self) -> bool {
        matches!(self, Self::Committed)
    }
}

/// Result of one due-aware retention pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerRetentionResult {
    Committed { accrued_ms: u64, pruned_rows: u64 },
    Noop,
}

/// Result of a compare-and-set settlement. Conflicts never alter the durable row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettlementTransition {
    Applied,
    AlreadyTerminal(Box<SendLogRow>),
    Conflict,
}

/// One known origin incarnation for a peer, plus its current ledger metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerLedgerMeta {
    pub peer_fp: String,
    pub incarnation: String,
    pub meta: LedgerMeta,
}

/// Transactional per-peer serving-ledger usage across every origin incarnation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LedgerUsage {
    pub row_count: u64,
    pub reserved_bytes: u64,
    pub settled_bytes: u64,
}

impl LedgerUsage {
    pub fn committed_bytes(self) -> u128 {
        u128::from(self.reserved_bytes) + u128::from(self.settled_bytes)
    }
}

/// A terminal cannot be written into an abandoned reservation or replace a
/// different terminal that is already durable.
#[derive(Debug)]
pub enum LedgerRecordError {
    Store(StoreError),
    UnreservedOrphan,
    Conflict,
    ReservationExceeded { reservation: u64, actual: u64 },
}

impl fmt::Display for LedgerRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "{error}"),
            Self::UnreservedOrphan => write!(f, "serving ledger row has no live reservation"),
            Self::Conflict => write!(f, "serving ledger row already has a different terminal"),
            Self::ReservationExceeded {
                reservation,
                actual,
            } => write!(
                f,
                "serving ledger terminal is {actual} bytes but reserved only {reservation} bytes"
            ),
        }
    }
}

impl std::error::Error for LedgerRecordError {}

impl From<StoreError> for LedgerRecordError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LedgerKey {
    peer_fp: String,
    incarnation: String,
    seq: u64,
}

/// The fed-module's lease-guarded, migrated store.
pub struct FedStore {
    store: SqliteStore,
    incarnation: String,
    ledger_epoch: String,
    seq: Mutex<CounterState>,
    generation: Mutex<CounterState>,
    poisoned_epochs: Mutex<BTreeSet<(String, String)>>,
    orphan_releases: Mutex<BTreeSet<LedgerKey>>,
    /// Optional best-effort callback used to wake the process-global audit
    /// retention worker after a committed append.
    audit_prune_wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(any(test, feature = "fault-hooks"))]
    fault_hooks: FaultHooks,
    #[cfg(test)]
    durable_transaction_commits: AtomicUsize,
    #[cfg(test)]
    compaction_body_reads: AtomicUsize,
    #[cfg(test)]
    recorded_sentinel_existence_reads: AtomicUsize,
    #[cfg(test)]
    recorded_sentinel_metadata_reads: AtomicUsize,
    #[cfg(test)]
    roster_entries_reads: AtomicUsize,
    #[cfg(test)]
    roster_entry_reads: AtomicUsize,
    #[cfg(test)]
    audit_prune_target_selections: AtomicUsize,
    #[cfg(test)]
    authority_byte_limit: std::sync::atomic::AtomicU64,
}

/// In-memory face of a block-reserved counter.
///
/// Invariant: a value may be minted only while `next < reserved`, and
/// `reserved` is durable before any mint from its block. On restart `next`
/// starts at the persisted `reserved` (the first unreserved value), so a
/// crash that loses in-memory state can never regress or re-mint.
struct CounterState {
    next: u64,
    reserved: u64,
}

impl FedStore {
    /// Open from the HELLO_ACK storage descriptor, apply migrations, load or
    /// mint the incarnation, and load counter high-waters.
    pub fn open(descriptor: &StorageDescriptor) -> Result<Self, StoreError> {
        let store = open_sqlite(descriptor)?;
        let outcome = store.migrate("fed", MIGRATIONS)?;
        // The migrator skips versions it does not carry and reports rather than
        // refuses, so a rollback binary can still open a newer store. This chain
        // is not additive-only (v10 rebuilt a table with a changed primary key,
        // and later versions add columns readers assume present), so a binary
        // behind the store could serve a schema it cannot query. Refuse here,
        // naming both versions: the repair is a newer binary, never a store edit.
        if outcome.store_ahead() {
            return Err(StoreError::Migration(format!(
                "store schema v{} is ahead of this binary's chain (max v{}); \
                 refusing to serve a schema this build cannot query -- install \
                 a binary at or above v{} rather than editing the store",
                outcome.recorded, outcome.chain_max, outcome.recorded
            )));
        }
        // F12-CLASS-BUDGET requires boot to fail closed when durable authority
        // cannot be measured within its bounds.
        probe_authority_byte_budget(&store)?;
        probe_authority_row_budget(&store)?;
        backfill_rdv_tombstone_summaries(&store)?;
        if let cortexkit_store::StorageBackend::Sqlite { path } = &descriptor.backend {
            let store_dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
            ensure_roster_retirement_journal(store_dir)?;
        }

        let (incarnation, ledger_epoch) = store.with_conn(|conn| {
            let existing: Option<(String, Option<String>)> = conn
                .query_row(
                    "SELECT incarnation, ledger_epoch FROM fed_identity WHERE id = 0",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            match existing {
                Some((incarnation, Some(ledger_epoch))) => Ok((incarnation, ledger_epoch)),
                Some((incarnation, None)) => {
                    let ledger_epoch = uuid::Uuid::new_v4().to_string();
                    conn.execute(
                        "UPDATE fed_identity SET ledger_epoch = ?1 WHERE id = 0",
                        rusqlite::params![ledger_epoch],
                    )?;
                    Ok((incarnation, ledger_epoch))
                }
                None => {
                    let incarnation = uuid::Uuid::new_v4().to_string();
                    let ledger_epoch = uuid::Uuid::new_v4().to_string();
                    conn.execute(
                        "INSERT INTO fed_identity (id, incarnation, ledger_epoch) VALUES (0, ?1, ?2)",
                        rusqlite::params![incarnation, ledger_epoch],
                    )?;
                    Ok((incarnation, ledger_epoch))
                }
            }
        })?;

        let seq_reserved = load_reserved(&store, "seq")?;
        let generation_reserved = load_reserved(&store, "catalog_generation")?;
        let poisoned_epochs = store.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT peer_fp, peer_ledger_epoch FROM peer_epoch_poison")?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            Ok(rows)
        })?;
        // No dispatcher survives store open, so every live reservation left by a
        // prior process is now an orphan. Reading the keys is sufficient: the next
        // existing ledger transaction releases their current reservations.
        let orphan_releases = store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT peer_fp, incarnation, seq FROM dedup_ledger
                 WHERE state = 'admitted' AND reservation_bytes > 0",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok(LedgerKey {
                        peer_fp: row.get(0)?,
                        incarnation: row.get(1)?,
                        seq: nonnegative_i64(row.get(2)?, "dedup_ledger.seq")?,
                    })
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            Ok(rows)
        })?;

        Ok(Self {
            store,
            incarnation,
            ledger_epoch,
            seq: Mutex::new(CounterState {
                next: seq_reserved,
                reserved: seq_reserved,
            }),
            generation: Mutex::new(CounterState {
                next: generation_reserved,
                reserved: generation_reserved,
            }),
            poisoned_epochs: Mutex::new(poisoned_epochs),
            orphan_releases: Mutex::new(orphan_releases),
            audit_prune_wake: Mutex::new(None),
            #[cfg(any(test, feature = "fault-hooks"))]
            fault_hooks: FaultHooks::default(),
            #[cfg(test)]
            durable_transaction_commits: AtomicUsize::new(0),
            #[cfg(test)]
            compaction_body_reads: AtomicUsize::new(0),
            #[cfg(test)]
            recorded_sentinel_existence_reads: AtomicUsize::new(0),
            #[cfg(test)]
            recorded_sentinel_metadata_reads: AtomicUsize::new(0),
            #[cfg(test)]
            roster_entries_reads: AtomicUsize::new(0),
            #[cfg(test)]
            roster_entry_reads: AtomicUsize::new(0),
            #[cfg(test)]
            audit_prune_target_selections: AtomicUsize::new(0),
            #[cfg(test)]
            authority_byte_limit: std::sync::atomic::AtomicU64::new(MAX_AUTHORITY_BYTES),
        })
    }

    /// Record the daemon's machine id for this store, writing only when it
    /// differs from the recorded one. Returns whether the row changed.
    ///
    /// There is no way to clear the column through this: a daemon that sends
    /// no id says nothing about the machine, so the caller leaves the recorded
    /// id as it is.
    pub fn record_machine_id(&self, machine_id: &MachineId) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE fed_identity SET machine_id = ?1
                  WHERE id = 0 AND machine_id IS NOT ?1",
                [machine_id.as_str()],
            )?;
            Ok(changed > 0)
        })
    }

    /// The machine id recorded in `fed_identity`, if any.
    pub fn machine_id(&self) -> Result<Option<MachineId>, StoreError> {
        let recorded: Option<String> = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT machine_id FROM fed_identity WHERE id = 0",
                [],
                |row| row.get(0),
            )
        })?;
        recorded
            .map(|value| {
                MachineId::parse(&value).map_err(|error| {
                    trust_error(format!(
                        "fed_identity.machine_id {value:?} is malformed: {error}"
                    ))
                })
            })
            .transpose()
    }

    /// The persisted origin incarnation (fed-wire §8.2).
    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    /// The serving ledger epoch. Recreating the store mints a new value, so a
    /// caller must treat it as a proof boundary for any miss across restarts.
    pub fn ledger_epoch(&self) -> &str {
        &self.ledger_epoch
    }

    /// Loads the bounded durable input for runtime authority reconstruction.
    ///
    /// This is intentionally a boot-only aggregate rather than a general table
    /// enumeration surface (`F12-BOOT-BEFORE-ADMIT`).
    pub(crate) fn authority_boot_snapshot(&self) -> Result<AuthorityBootSnapshot, StoreError> {
        self.store.with_conn(authority_boot_snapshot_conn)
    }

    /// Returns one durable account-standing row.
    pub fn authority_account_standing(
        &self,
        org: &str,
        account: &str,
    ) -> Result<Option<AuthorityAccountStanding>, StoreError> {
        validate_authority_key(org, "org")?;
        validate_authority_key(account, "account")?;
        self.store
            .with_conn(|conn| authority_account_standing_conn(conn, org, account))
    }

    /// Returns the canonical exposure-set row identified by its SQLite id.
    pub fn authority_exposure_set(
        &self,
        id: i64,
    ) -> Result<Option<AuthorityExposureSet>, StoreError> {
        if id <= 0 {
            return Err(StoreError::Backend(
                "authority exposure id must be positive".to_string(),
            ));
        }
        self.store
            .with_conn(|conn| authority_exposure_set_conn(conn, id))
    }

    /// Returns the canonical exposure-set row identified by its content digest.
    pub fn authority_exposure_set_by_hash(
        &self,
        content_hash: Digest,
    ) -> Result<Option<AuthorityExposureSet>, StoreError> {
        self.store
            .with_conn(|conn| authority_exposure_set_by_hash_conn(conn, &content_hash))
    }

    /// Reclaims expired orphan authority rows and collects unreferenced exposure
    /// sets in one serialized transaction.
    pub fn authority_retention_sweep(
        &self,
        now_ms: u64,
    ) -> Result<AuthorityRetentionResult, StoreError> {
        with_authority_write_transaction(self, |tx| authority_retention_sweep_tx(tx, now_ms))
    }

    #[cfg(test)]
    fn set_authority_byte_limit_for_test(&self, limit: u64) {
        self.authority_byte_limit.store(limit, Ordering::SeqCst);
    }

    /// Returns one durable device-to-account binding.
    pub fn authority_device_binding(
        &self,
        peer_static: &str,
        account: &str,
    ) -> Result<Option<AuthorityDeviceBinding>, StoreError> {
        validate_authority_key(peer_static, "peer_static")?;
        validate_authority_key(account, "account")?;
        self.store
            .with_conn(|conn| authority_device_binding_conn(conn, peer_static, account))
    }

    /// Returns the local authority row for one organization.
    pub fn authority_local_org(&self, org: &str) -> Result<Option<AuthorityLocalOrg>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_local_org_conn(conn, org))
    }

    /// Returns the durable aggregate receive floor for one organization.
    pub fn authority_org_floor(&self, org: &str) -> Result<Option<u64>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_org_floor_conn(conn, org))
    }

    /// Returns the durable regression latch for one organization.
    pub fn authority_regression_latch(
        &self,
        org: &str,
    ) -> Result<Option<AuthorityRegressionLatch>, StoreError> {
        validate_authority_key(org, "org")?;
        self.store
            .with_conn(|conn| authority_regression_latch_conn(conn, org))
    }

    /// Returns the irreversible legacy fence timestamp when one was recorded.
    pub fn authority_legacy_unattributed_fence(&self) -> Result<Option<u64>, StoreError> {
        self.store
            .with_conn(authority_legacy_unattributed_fence_conn)
    }

    /// Writes one account-standing row and advances the org floor in the same
    /// durable transaction.
    pub fn authority_write_account_standing(
        &self,
        write: &AuthorityAccountStandingWrite,
    ) -> Result<AuthorityAccountStanding, StoreError> {
        validate_authority_account_write(write)?;
        let prepared_policy = write
            .policy
            .as_ref()
            .map(prepare_authority_policy)
            .transpose()?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, &write.org, &write.account)?;
            validate_authority_account_transition(current.as_ref(), write)?;
            let previous_exposure_id = current
                .as_ref()
                .and_then(|row| row.policy.as_ref())
                .map(|policy| policy.exposure_id);
            let policy = prepared_policy
                .as_ref()
                .map(|policy| ensure_authority_exposure_set_tx(tx, policy))
                .transpose()?;
            let comparison = compare_authority_version(
                current.as_ref(),
                AuthorityVersionInput {
                    membership_epoch: write.membership_epoch,
                    authority_version: write.authority_version,
                    payload_hash: policy.as_ref().map(|policy| policy.payload_hash),
                },
            );
            validate_authority_account_write_comparison(current.as_ref(), comparison, write)?;
            let standing = AuthorityAccountStanding {
                org: write.org.clone(),
                account: write.account.clone(),
                membership_epoch: write.membership_epoch,
                authority_version: write.authority_version,
                authority_version_floor: current.as_ref().map_or(
                    write.authority_version_floor,
                    |row| {
                        row.authority_version_floor
                            .max(write.authority_version_floor)
                    },
                ),
                conflict_at_version: write.conflict_at_version,
                severity: write.severity,
                generation: write.generation,
                provenance: write.provenance.clone(),
                policy,
                last_verified_ms: write.last_verified_ms,
                fenced_at_ms: write.fenced_at_ms,
                retain_until_ms: write.retain_until_ms,
            };
            validate_authority_account_shape(&standing)?;
            write_authority_account_standing_tx(tx, &standing)?;
            authority_fault_after_account_write(self)?;
            advance_authority_org_floor_tx(tx, &standing.org, standing.authority_version_floor)?;
            if previous_exposure_id != standing.policy.as_ref().map(|policy| policy.exposure_id) {
                collect_unreferenced_exposure_sets_tx(tx)?;
            }
            Ok(standing)
        })
    }

    /// Records a restrictive account transition without letting a later caller
    /// observe a fence, its epoch, and its generation independently.
    pub fn authority_fence_account(
        &self,
        fence: &AuthorityAccountFence,
    ) -> Result<AuthorityAccountStanding, StoreError> {
        validate_authority_fence(fence)?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, &fence.org, &fence.account)?;
            let severity = current
                .as_ref()
                .map_or(fence.severity, |row| row.severity.max(fence.severity));
            let membership_epoch = current.as_ref().map_or(fence.membership_epoch, |row| {
                row.membership_epoch.max(fence.membership_epoch)
            });
            let authority_version = current.as_ref().map_or(fence.authority_version, |row| {
                row.authority_version.max(fence.authority_version)
            });
            let authority_version_floor = current.as_ref().map_or(fence.authority_version, |row| {
                row.authority_version_floor.max(fence.authority_version)
            });
            let changed = current.as_ref().is_none_or(|row| {
                row.severity != severity
                    || row.membership_epoch != membership_epoch
                    || row.authority_version != authority_version
            });
            let generation = match current.as_ref() {
                Some(row) if changed => row
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| counter_error("authority account generation overflow"))?,
                Some(row) => row.generation,
                None => 1,
            };
            let retain_until_ms = match severity {
                AuthoritySeverity::Suspended => current
                    .as_ref()
                    .filter(|row| row.severity == AuthoritySeverity::Suspended)
                    .and_then(|row| row.retain_until_ms)
                    .or(fence.retain_until_ms),
                AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => None,
                AuthoritySeverity::Member => unreachable!("a fence is always restrictive"),
            };
            let standing = AuthorityAccountStanding {
                org: fence.org.clone(),
                account: fence.account.clone(),
                membership_epoch,
                authority_version,
                authority_version_floor,
                conflict_at_version: current.as_ref().and_then(|row| row.conflict_at_version),
                severity,
                generation,
                provenance: fence
                    .provenance
                    .clone()
                    .or_else(|| current.as_ref().and_then(|row| row.provenance.clone())),
                policy: current.as_ref().and_then(|row| row.policy.clone()),
                last_verified_ms: None,
                fenced_at_ms: current
                    .as_ref()
                    .filter(|row| row.severity.is_fenced())
                    .and_then(|row| row.fenced_at_ms)
                    .or(Some(fence.fenced_at_ms)),
                retain_until_ms,
            };
            validate_authority_account_shape(&standing)?;
            write_authority_account_standing_tx(tx, &standing)?;
            authority_fault_after_account_write(self)?;
            advance_authority_org_floor_tx(tx, &standing.org, standing.authority_version_floor)?;
            Ok(standing)
        })
    }

    /// Records a same-version payload conflict. A recorded conflict remains until
    /// a later account row carries a strictly higher authority version.
    pub fn authority_record_version_conflict(
        &self,
        org: &str,
        account: &str,
        observed: AuthorityVersionInput,
    ) -> Result<AuthorityVersionComparison, StoreError> {
        validate_authority_key(org, "org")?;
        validate_authority_key(account, "account")?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_account_standing_conn(tx, org, account)?;
            let comparison = compare_authority_version(current.as_ref(), observed);
            if comparison == AuthorityVersionComparison::AuthorityVersionConflict {
                tx.execute(
                    "UPDATE account_standing
                        SET conflict_at_version = ?3
                      WHERE org = ?1 AND account = ?2",
                    rusqlite::params![
                        org,
                        account,
                        authority_sql_value(observed.authority_version, "authority_version")?
                    ],
                )?;
            }
            Ok(comparison)
        })
    }

    /// Writes a device binding after checking that its epoch and generation do
    /// not move backwards.
    pub fn authority_write_device_binding(
        &self,
        binding: &AuthorityDeviceBinding,
    ) -> Result<AuthorityDeviceBinding, StoreError> {
        validate_authority_device_binding(binding)?;
        with_authority_write_transaction(self, |tx| {
            let current =
                authority_device_binding_conn(tx, &binding.peer_static, &binding.account)?;
            if let Some(current) = &current {
                if binding.device_epoch < current.device_epoch {
                    return Err(authority_corruption("device epoch must not regress"));
                }
                if binding.generation < current.generation {
                    return Err(authority_corruption(
                        "device binding generation must not regress",
                    ));
                }
            }
            tx.execute(
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(peer_static, account) DO UPDATE SET
                    device_epoch = excluded.device_epoch,
                    generation = excluded.generation,
                    last_seen_ms = excluded.last_seen_ms,
                    retain_until_ms = excluded.retain_until_ms",
                rusqlite::params![
                    binding.peer_static,
                    binding.account,
                    authority_sql_value(binding.device_epoch, "device_epoch")?,
                    authority_sql_value(binding.generation, "device_binding.generation")?,
                    authority_sql_value(binding.last_seen_ms, "device_binding.last_seen_ms")?,
                    authority_sql_value(binding.retain_until_ms, "device_binding.retain_until_ms")?,
                ],
            )?;
            Ok(binding.clone())
        })
    }

    /// Writes the local-org axis and advances the same org aggregate in one
    /// transaction.
    pub fn authority_write_local_org(
        &self,
        write: &AuthorityLocalOrg,
    ) -> Result<AuthorityLocalOrg, StoreError> {
        validate_authority_local_org(write)?;
        with_authority_write_transaction(self, |tx| {
            let current = authority_local_org_conn(tx, &write.org)?;
            if let Some(current) = &current {
                if write.membership_epoch < current.membership_epoch {
                    return Err(authority_corruption(
                        "local membership epoch must not regress",
                    ));
                }
                if write.authority_version < current.authority_version {
                    return Err(authority_corruption(
                        "local authority version must not regress",
                    ));
                }
                if write.generation < current.generation {
                    return Err(authority_corruption(
                        "local authority generation must not regress",
                    ));
                }
                if write.severity < current.severity {
                    return Err(authority_corruption(
                        "local authority severity must not weaken",
                    ));
                }
            }
            let local = AuthorityLocalOrg {
                authority_version_floor: current.as_ref().map_or(
                    write.authority_version_floor,
                    |row| {
                        row.authority_version_floor
                            .max(write.authority_version_floor)
                    },
                ),
                ..write.clone()
            };
            tx.execute(
                "INSERT INTO local_org_authority
                    (org, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(org) DO UPDATE SET
                    membership_epoch = excluded.membership_epoch,
                    authority_version = excluded.authority_version,
                    authority_version_floor = excluded.authority_version_floor,
                    severity = excluded.severity,
                    generation = excluded.generation,
                    fenced_at_ms = excluded.fenced_at_ms",
                rusqlite::params![
                    local.org,
                    authority_sql_value(local.membership_epoch, "local membership_epoch")?,
                    authority_sql_value(local.authority_version, "local authority_version")?,
                    authority_sql_value(
                        local.authority_version_floor,
                        "local authority_version_floor"
                    )?,
                    local.severity.as_sql(),
                    authority_sql_value(local.generation, "local authority generation")?,
                    local
                        .fenced_at_ms
                        .map(|value| authority_sql_value(value, "local fenced_at_ms"))
                        .transpose()?,
                ],
            )?;
            authority_fault_after_local_write(self)?;
            advance_authority_org_floor_tx(tx, &local.org, local.authority_version_floor)?;
            Ok(local)
        })
    }

    /// Records the first confirmed regression for an organization. This API has
    /// no clearing path.
    pub fn authority_latch_regression(
        &self,
        latch: &AuthorityRegressionLatch,
    ) -> Result<AuthorityRegressionLatch, StoreError> {
        validate_authority_regression_latch(latch)?;
        with_authority_write_transaction(self, |tx| {
            if let Some(existing) = authority_regression_latch_conn(tx, &latch.org)? {
                return Ok(existing);
            }
            tx.execute(
                "INSERT INTO org_authority_regression
                    (org, observed_version, required_floor, latched_at_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    latch.org,
                    authority_sql_value(latch.observed_version, "observed_version")?,
                    authority_sql_value(latch.required_floor, "required_floor")?,
                    authority_sql_value(latch.latched_at_ms, "latched_at_ms")?,
                ],
            )?;
            authority_fault_after_regression_write(self)?;
            Ok(latch.clone())
        })
    }

    /// Records the legacy unattributed fence once. This API deliberately has no
    /// clearing path.
    pub fn authority_record_legacy_unattributed_fence(
        &self,
        latched_at_ms: u64,
    ) -> Result<u64, StoreError> {
        with_authority_write_transaction(self, |tx| {
            let existing = authority_legacy_unattributed_fence_conn(tx)?;
            if let Some(existing) = existing {
                return Ok(existing);
            }
            tx.execute(
                "INSERT INTO legacy_unattributed_fence (id, latched_at_ms) VALUES (1, ?1)",
                rusqlite::params![authority_sql_value(latched_at_ms, "latched_at_ms")?],
            )?;
            Ok(latched_at_ms)
        })
    }

    /// Preflight and atomically split legacy roster authority into the v26 tables.
    ///
    /// `local_peer` identifies this node's roster row. Only a classifier-approved
    /// `OrgGrant` for that peer may create local-org authority; ordinary local trust
    /// is deliberately left on its existing axis.
    pub fn migrate_legacy_authority(
        &self,
        local_peer: Option<PublicKey>,
        migration_time_ms: u64,
    ) -> Result<LegacyAuthorityMigration, StoreError> {
        with_authority_write_transaction(self, |tx| {
            if authority_migration_marker_exists(tx)? {
                return Ok(LegacyAuthorityMigration::default());
            }
            preflight_legacy_exposure_tx(tx)?;
            ensure_authority_migration_targets_empty_tx(tx)?;

            let rows = legacy_roster_rows_tx(tx)?;
            let mut candidates = Vec::new();
            let mut local_candidate = None;
            let local_peer = local_peer.map(PublicKey::to_hex);
            for (peer, entry) in rows {
                let severity = match classify_legacy_orggrant(&entry) {
                    LegacyOrgGrantClassification::LocalTrust => continue,
                    LegacyOrgGrantClassification::Migratable { severity } => severity,
                    LegacyOrgGrantClassification::Blocks(reason) => {
                        return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                            StoreError::Backend(format!(
                                "legacy authority migration blocked for {}: {reason:?}",
                                peer.to_hex()
                            )),
                        )));
                    }
                };
                // MUTUALLY SHADOWING: this range check and the v26 database CHECK on
                // `device_binding.device_epoch` reject the same invalid legacy value
                // through different paths. Each is individually removable only because
                // the other still rejects it; removing both admits it. Keep this check
                // for its auditable rollout-blocking reason, and keep the CHECK as the
                // storage backstop for INSERTs that bypass classification. Do not delete
                // either unless the other path is shown unreachable for this input.
                if entry.device_epoch > MAX_SAFE_INT {
                    return Err(authority_corruption(format!(
                        "legacy authority migration blocked for {}: device_epoch exceeds MAX_SAFE_INT",
                        peer.to_hex()
                    )));
                }
                let candidate = LegacyAuthorityCandidate {
                    peer_static: peer.to_hex(),
                    org: entry.org.expect("classifier requires org"),
                    account: entry.account.expect("classifier requires account"),
                    membership_epoch: entry
                        .membership_epoch
                        .expect("classifier requires membership_epoch"),
                    severity,
                    device_epoch: entry.device_epoch,
                };
                if local_peer.as_deref() == Some(candidate.peer_static.as_str()) {
                    local_candidate = Some(candidate.clone());
                }
                candidates.push(candidate);
            }

            let account_rows = merge_legacy_authority_candidates(&candidates)?;
            let device_retain_until_ms = migration_time_ms
                .checked_add(A4_TTL_MS)
                .and_then(|deadline| deadline.checked_add(AUTHORITY_RETENTION_SKEW_MS))
                .ok_or_else(|| authority_corruption("legacy device retention deadline overflow"))?;
            let mut outcome = LegacyAuthorityMigration {
                migrated: true,
                account_standings: u64::try_from(account_rows.len())
                    .map_err(|_| authority_corruption("too many legacy account rows"))?,
                device_bindings: u64::try_from(candidates.len())
                    .map_err(|_| authority_corruption("too many legacy device rows"))?,
                ..LegacyAuthorityMigration::default()
            };
            let mut org_floors = BTreeSet::new();
            for candidate in &account_rows {
                let standing = legacy_account_standing(candidate, migration_time_ms)?;
                validate_authority_account_shape(&standing)?;
                write_authority_account_standing_tx(tx, &standing)?;
                org_floors.insert(standing.org);
            }
            for candidate in &candidates {
                let binding = AuthorityDeviceBinding {
                    peer_static: candidate.peer_static.clone(),
                    account: candidate.account.clone(),
                    device_epoch: candidate.device_epoch,
                    generation: 0,
                    last_seen_ms: migration_time_ms,
                    retain_until_ms: device_retain_until_ms,
                };
                validate_authority_device_binding(&binding)
                    .map_err(|error| authority_corruption(error.to_string()))?;
                insert_authority_device_binding_tx(tx, &binding)?;
            }
            if let Some(candidate) = local_candidate {
                let local = AuthorityLocalOrg {
                    org: candidate.org.clone(),
                    membership_epoch: candidate.membership_epoch,
                    authority_version: 0,
                    authority_version_floor: 0,
                    severity: candidate.severity,
                    generation: 0,
                    fenced_at_ms: Some(migration_time_ms),
                };
                validate_authority_local_org(&local)
                    .map_err(|error| authority_corruption(error.to_string()))?;
                insert_authority_local_org_tx(tx, &local)?;
                org_floors.insert(local.org);
                outcome.local_org_authorities = 1;
                if candidate.severity == AuthoritySeverity::Tombstoned {
                    tx.execute(
                        "INSERT INTO legacy_unattributed_fence (id, latched_at_ms) VALUES (1, ?1)",
                        rusqlite::params![authority_sql_value(
                            migration_time_ms,
                            "legacy_unattributed_fence.latched_at_ms"
                        )?],
                    )?;
                    outcome.legacy_unattributed_fence = true;
                }
            }
            for org in org_floors {
                tx.execute(
                    "INSERT INTO org_authority_floor (org, max_floor) VALUES (?1, 0)",
                    [org],
                )?;
            }
            verify_authority_migration_reconstruction_tx(tx)?;
            tx.execute(
                "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
                rusqlite::params![
                    LEGACY_AUTHORITY_MIGRATION_MARKER,
                    authority_sql_value(migration_time_ms, "legacy migration time")?
                ],
            )?;
            Ok(outcome)
        })
    }

    /// Load every durable roster row in a stable order for the startup replay
    /// barrier. The full entry is returned so runtime publication cannot lose
    /// provenance or version information.
    pub fn roster_entries(&self) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        #[cfg(test)]
        self.roster_entries_reads.fetch_add(1, Ordering::SeqCst);
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RosterRead) {
            return Err(StoreError::Backend(
                "fault hook rejected roster read".to_string(),
            ));
        }
        self.store.with_conn(roster_entries_conn)
    }

    /// Load one peer's current roster projection.
    pub fn roster_entry(&self, peer: PublicKey) -> Result<Option<RosterEntry>, StoreError> {
        #[cfg(test)]
        self.roster_entry_reads.fetch_add(1, Ordering::SeqCst);
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RosterRead) {
            return Err(StoreError::Backend(
                "fault hook rejected roster read".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        self.store
            .with_conn(|conn| roster_entry_conn(conn, &peer_hex))
    }

    /// CRUD aliases keep the store surface explicit for callers that do not
    /// need to know that every update is a versioned commit.
    pub fn roster_get(&self, peer: PublicKey) -> Result<Option<RosterEntry>, StoreError> {
        self.roster_entry(peer)
    }

    #[cfg(test)]
    pub(crate) fn roster_read_counts(&self) -> (usize, usize) {
        (
            self.roster_entries_reads.load(Ordering::SeqCst),
            self.roster_entry_reads.load(Ordering::SeqCst),
        )
    }

    pub fn roster_list(&self) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        self.roster_entries()
    }

    pub fn roster_delete(&self, peer: PublicKey) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            // The row's learned facts go in the same transaction, by explicit
            // DELETE rather than relying on the foreign-key cascade: the
            // per-kind key rows first, then the facts row they hang from.
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            transaction.execute(
                "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            transaction.execute(
                "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            transaction.execute(
                "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
            )?;
            delete_peer_projections_conn(&transaction, &peer.to_hex())?;
            transaction.commit()
        })
    }

    /// The row's `ceremony_counter`, which the session path captures before it
    /// reads the peer's hello, or `None` without a row. A later session write
    /// is skipped if a pairing ceremony has stamped the row since.
    pub fn roster_ceremony_counter(&self, peer: PublicKey) -> Result<Option<i64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// The durable half of the one accessor for a peer's name and key record:
    /// the bound machine id, the learned facts and the durable trust state of
    /// the row, read in one snapshot. `None` without a roster row. Nothing
    /// here is gated yet; the runtime's accessor applies the in-memory gate
    /// after this read and is the only caller.
    pub fn learned_facts_read(&self, peer: PublicKey) -> Result<Option<LearnedFacts>, StoreError> {
        let peer_hex = peer.to_hex();
        self.store.with_conn(|conn| {
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
            let Some(entry) = roster_entry_conn(&transaction, &peer_hex)? else {
                return Ok(None);
            };
            let bound_machine_id: Option<String> = transaction.query_row(
                "SELECT peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_hex],
                |row| row.get(0),
            )?;
            let name_withheld = transaction
                .query_row(
                    "SELECT name_withheld FROM peer_facts WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .is_some_and(|withheld| withheld != 0);
            let keys = read_stored_keys(&transaction, &peer_hex)?;
            let row_tombstoned = rdv_is_tombstoned_conn(&transaction, &peer_hex)?;
            transaction.commit()?;
            let key_record = stored_key_record(keys)?;
            Ok(Some(LearnedFacts {
                bound_machine_id,
                name_withheld,
                key_record,
                row_verified: entry.effective_verified(),
                row_tombstoned,
            }))
        })
    }

    /// The session writer: record what a peer's hello announced, in one
    /// `BEGIN IMMEDIATE` transaction that re-reads the roster row and writes
    /// nothing unless the row is present, verified, not tombstoned, and still
    /// carries the `ceremony_counter` the session captured before reading the
    /// hello. A ceremony since then (a re-pair) has already cleared the facts,
    /// and this session's are older than it, so they are not written back.
    ///
    /// The machine id is only CHECKED against the bound one: a contradiction
    /// withholds the row's name, and nothing here ever binds an id. The key
    /// record follows the generation table of the N1 design (§3.3).
    pub fn record_session_facts(
        &self,
        peer: PublicKey,
        captured_ceremony_counter: i64,
        announced: &HelloAnnouncement,
        now_ms: u64,
    ) -> Result<SessionFactsOutcome, StoreError> {
        self.record_session_facts_with_barrier(
            peer,
            captured_ceremony_counter,
            announced,
            now_ms,
            || {},
        )
    }

    /// [`Self::record_session_facts`] with `before_transaction` run after the
    /// session has decided to write and before the transaction begins. Tests
    /// use it to change the row at exactly that point; production passes a
    /// no-op.
    #[doc(hidden)]
    pub fn record_session_facts_with_barrier<F: FnOnce()>(
        &self,
        peer: PublicKey,
        captured_ceremony_counter: i64,
        announced: &HelloAnnouncement,
        now_ms: u64,
        before_transaction: F,
    ) -> Result<SessionFactsOutcome, StoreError> {
        before_transaction();
        let peer_hex = peer.to_hex();
        let now_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
        with_write_transaction(self, |tx| {
            let Some(entry) = roster_entry_conn(tx, &peer_hex)? else {
                return Ok(SessionFactsOutcome::Skipped(SessionFactsSkip::RowAbsent));
            };
            if !entry.effective_verified() {
                return Ok(SessionFactsOutcome::Skipped(SessionFactsSkip::NotVerified));
            }
            if rdv_is_tombstoned_conn(tx, &peer_hex)? {
                return Ok(SessionFactsOutcome::Skipped(SessionFactsSkip::Tombstoned));
            }
            let (ceremony_counter, bound_machine_id): (i64, Option<String>) = tx.query_row(
                "SELECT ceremony_counter, peer_machine_id FROM roster WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            if ceremony_counter != captured_ceremony_counter {
                return Ok(SessionFactsOutcome::Skipped(
                    SessionFactsSkip::CeremonySinceCapture,
                ));
            }
            let stored_withheld = tx
                .query_row(
                    "SELECT name_withheld FROM peer_facts WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .is_some_and(|withheld| withheld != 0);
            let stored_keys = read_stored_keys(tx, &peer_hex)?;

            // An unbound row has no name to protect, and an absent or matching
            // announcement changes nothing; withholding is sticky until a
            // re-pair clears the facts.
            let name_conflict = match (&bound_machine_id, &announced.machine_id) {
                (Some(bound), Some(claimed)) if bound != claimed => Some(MachineIdConflict {
                    bound: bound.clone(),
                    announced: claimed.clone(),
                }),
                _ => None,
            };
            let name_withheld = stored_withheld || name_conflict.is_some();

            // Each announced kind is applied on its own; a kind the hello does
            // not name is left exactly as stored.
            let mut next_keys = stored_keys.clone();
            let mut outcomes = BTreeMap::new();
            if let Some(record) = &announced.key_record {
                for (kind, key) in record.keys() {
                    let outcome = apply_announced_key(next_keys.get(kind), key, next_keys.len());
                    match outcome {
                        KeyOutcome::Stored | KeyOutcome::Replaced => {
                            next_keys.insert(kind.clone(), key.clone());
                        }
                        KeyOutcome::DroppedConflict => {
                            next_keys.remove(kind);
                        }
                        KeyOutcome::Unchanged
                        | KeyOutcome::KeptStored { .. }
                        | KeyOutcome::RefusedOverKindLimit => {}
                    }
                    outcomes.insert(kind.clone(), outcome);
                }
            }

            if name_withheld != stored_withheld || next_keys != stored_keys {
                if next_keys.is_empty() && !name_withheld {
                    // Nothing left to hold: the row goes, and its key rows
                    // with it by explicit DELETE, not by cascade.
                    tx.execute(
                        "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_hex],
                    )?;
                    tx.execute(
                        "DELETE FROM peer_facts WHERE peer_pubkey_hex = ?1",
                        rusqlite::params![peer_hex],
                    )?;
                } else {
                    // The facts row first: each key row references it.
                    tx.execute(
                        "INSERT INTO peer_facts (peer_pubkey_hex, name_withheld, updated_at_ms)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                            name_withheld = excluded.name_withheld,
                            updated_at_ms = excluded.updated_at_ms",
                        rusqlite::params![peer_hex, i64::from(name_withheld), now_ms],
                    )?;
                    for (kind, outcome) in &outcomes {
                        match outcome {
                            KeyOutcome::Stored | KeyOutcome::Replaced => {
                                let key = &next_keys[kind];
                                let version = i64::try_from(key.version).map_err(|_| {
                                    counter_error("key version exceeds SQLite INTEGER")
                                })?;
                                tx.execute(
                                    "INSERT INTO peer_keys
                                        (peer_pubkey_hex, kind, pub, version, updated_at_ms)
                                     VALUES (?1, ?2, ?3, ?4, ?5)
                                     ON CONFLICT(peer_pubkey_hex, kind) DO UPDATE SET
                                        pub = excluded.pub,
                                        version = excluded.version,
                                        updated_at_ms = excluded.updated_at_ms",
                                    rusqlite::params![peer_hex, kind, key.public, version, now_ms],
                                )?;
                            }
                            KeyOutcome::DroppedConflict => {
                                tx.execute(
                                    "DELETE FROM peer_keys WHERE peer_pubkey_hex = ?1 AND kind = ?2",
                                    rusqlite::params![peer_hex, kind],
                                )?;
                            }
                            KeyOutcome::Unchanged
                            | KeyOutcome::KeptStored { .. }
                            | KeyOutcome::RefusedOverKindLimit => {}
                        }
                    }
                }
            }
            Ok(SessionFactsOutcome::Applied {
                name_conflict,
                keys: outcomes,
            })
        })
    }

    /// Load the durable exposure projection for one peer. The absence of a row
    /// is the initial D0 state; a row with NULL exposure is an explicit Local
    /// fallback record and is still returned with its generation counters.
    pub fn exposure_record(
        &self,
        peer: PublicKey,
    ) -> Result<Option<DurableExposureRecord>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::ExposureRead) {
            return Err(StoreError::Backend(
                "fault hook rejected exposure read".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        self.store
            .with_conn(|conn| exposure_record_conn(conn, &peer_hex))
    }

    /// Compare and swap the durable exposure authority. A missing row has
    /// generation zero, so the first accepted reconcile uses expected zero.
    /// The exposure, provenance, CAS generation, and authority generation are
    /// written together in one transaction. `false` means another writer owns
    /// the persisted generation and no row was changed.
    pub fn exposure_compare_and_swap(
        &self,
        peer: PublicKey,
        expected_generation: u64,
        record: &DurableExposureRecord,
    ) -> Result<bool, StoreError> {
        let next_generation = expected_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("exposure_generation exhausted".to_string()))?;
        if record.exposure_generation != next_generation {
            return Err(StoreError::Backend(
                "exposure CAS record must advance exactly one generation".to_string(),
            ));
        }
        let exposure_json = record
            .org_grant_exposure
            .as_deref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| StoreError::Backend(format!("serialize exposure record: {error}")))?;
        let provenance = match record.exposure_provenance {
            ExposureProvenance::Local => "local",
            ExposureProvenance::OrgGrant => "org_grant",
        };
        let exposure_generation =
            decimal_sql_value(record.exposure_generation, "exposure_generation")?;
        let authority_generation =
            decimal_sql_value(record.authority_generation, "authority_generation")?;
        let peer_hex = peer.to_hex();
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::ExposureCas) {
            return Err(StoreError::Backend(
                "fault hook rejected exposure CAS".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let current: Option<i64> = tx
                .query_row(
                    "SELECT exposure_generation FROM fed_exposure WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get(0),
                )
                .optional()?;
            let current = current
                .map(|value| nonnegative_i64(value, "exposure_generation"))
                .transpose()?
                .unwrap_or(0);
            if current != expected_generation {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO fed_exposure
                    (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                     exposure_generation, authority_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    org_grant_exposure = excluded.org_grant_exposure,
                    exposure_provenance = excluded.exposure_provenance,
                    exposure_generation = excluded.exposure_generation,
                    authority_generation = excluded.authority_generation",
                rusqlite::params![
                    peer_hex,
                    exposure_json,
                    provenance,
                    exposure_generation,
                    authority_generation,
                ],
            )?;
            Ok(true)
        })
    }

    /// Test-only direct write of the durable exposure projection, bypassing
    /// the generation CAS. Used to seed an arbitrary durable record (e.g. a
    /// pre-restart state with non-zero generations) so restart-reload tests
    /// can assert the in-memory reconstruction preserves the persisted
    /// generations. Not available outside test/feature builds.
    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn exposure_record_set_for_test(
        &self,
        peer: PublicKey,
        record: &DurableExposureRecord,
    ) -> Result<(), StoreError> {
        let exposure_json = record
            .org_grant_exposure
            .as_deref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| StoreError::Backend(format!("serialize exposure record: {error}")))?;
        let provenance = match record.exposure_provenance {
            ExposureProvenance::Local => "local",
            ExposureProvenance::OrgGrant => "org_grant",
        };
        let exposure_generation =
            decimal_sql_value(record.exposure_generation, "exposure_generation")?;
        let authority_generation =
            decimal_sql_value(record.authority_generation, "authority_generation")?;
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO fed_exposure
                    (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                     exposure_generation, authority_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    org_grant_exposure = excluded.org_grant_exposure,
                    exposure_provenance = excluded.exposure_provenance,
                    exposure_generation = excluded.exposure_generation,
                    authority_generation = excluded.authority_generation",
                rusqlite::params![
                    peer_hex,
                    exposure_json,
                    provenance,
                    exposure_generation,
                    authority_generation,
                ],
            )?;
            Ok(())
        })
    }

    /// Commit a roster projection and allocate its per-peer monotone version.
    /// A caller may supply version zero or a stale version; the store always
    /// advances beyond the durable predecessor rather than accepting rollback.
    pub fn roster_commit(
        &self,
        peer: PublicKey,
        mut entry: RosterEntry,
    ) -> Result<RosterEntry, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        let encoded = encode_provenance(entry.provenance);
        let result = with_write_transaction(self, |tx| {
            entry.device_class = roster_entry_conn(tx, &peer_hex)?.and_then(|row| row.device_class);
            let current: Option<i64> = tx
                .query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer_hex],
                    |row| row.get(0),
                )
                .optional()?;
            let current = current
                .map(|value| nonnegative_i64(value, "roster_version"))
                .transpose()?;
            let next = current
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| counter_error("roster_version overflow"))?;
            entry.roster_version = entry.roster_version.max(next);
            tx.execute(
                "INSERT INTO roster
                    (peer_pubkey_hex, provenance, roster_version, device_epoch,
                     org, account, membership_epoch, grant_ref,
                     session_assertion_anchor_ms, reenrollment_enrollment_id,
                     resync_required)
                   VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                  ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                    provenance = excluded.provenance,
                    roster_version = excluded.roster_version,
                    device_epoch = excluded.device_epoch,
                    org = excluded.org,
                    account = excluded.account,
                    membership_epoch = excluded.membership_epoch,
                     grant_ref = excluded.grant_ref,
                     session_assertion_anchor_ms = excluded.session_assertion_anchor_ms,
                     reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
                     resync_required = excluded.resync_required",
                rusqlite::params![
                    peer_hex,
                    encoded,
                    i64::try_from(entry.roster_version)
                        .map_err(|_| counter_error("roster_version exceeds SQLite INTEGER"))?,
                    i64::try_from(entry.device_epoch)
                        .map_err(|_| counter_error("device_epoch exceeds SQLite INTEGER"))?,
                    entry.org,
                    entry.account,
                    entry
                        .membership_epoch
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| counter_error("membership_epoch exceeds SQLite INTEGER"))?,
                    entry.grant_ref,
                    entry
                        .session_assertion_anchor_ms
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| {
                            counter_error("session_assertion_anchor_ms exceeds SQLite INTEGER")
                        })?,
                    entry.reenrollment_enrollment_id,
                    i64::from(entry.resync_required),
                ],
            )?;
            Ok(entry.clone())
        })?;
        Ok(result)
    }

    pub fn roster_upsert(
        &self,
        peer: PublicKey,
        entry: RosterEntry,
    ) -> Result<RosterEntry, StoreError> {
        self.roster_commit(peer, entry)
    }

    /// Co-commit a roster transition and its durable exposure projection.
    /// The exposure row is carried forward unchanged in the same transaction.
    pub fn roster_commit_with_exposure(
        &self,
        peer: PublicKey,
        mut entry: RosterEntry,
    ) -> Result<(RosterEntry, DurableExposureRecord), StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            let current = roster_entry_conn(tx, &peer_hex)?;
            entry.device_class = current.as_ref().and_then(|row| row.device_class);
            let next = current.as_ref().map_or(Ok(1), |current| {
                current
                    .roster_version
                    .checked_add(1)
                    .ok_or_else(|| counter_error("roster_version overflow"))
            })?;
            entry.roster_version = entry.roster_version.max(next);
            write_roster_entry_conn(tx, &peer_hex, &entry)?;
            let exposure = carry_forward_exposure_conn(tx, &peer_hex)?;
            Ok((entry.clone(), exposure))
        })
    }

    /// Commit only while the complete durable predecessor still matches.
    /// A mismatch returns the transaction-observed winner so a caller that
    /// published a fail-closed speculative latch can restore every authority surface.
    pub fn roster_commit_if_current_with_exposure(
        &self,
        peer: PublicKey,
        mut desired: RosterEntry,
        expected_predecessor: Option<&RosterEntry>,
    ) -> Result<RosterCasCommit, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RosterCommit) {
            return Err(StoreError::Backend(
                "fault hook rejected roster commit".to_string(),
            ));
        }
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            let current = roster_entry_conn(tx, &peer_hex)?;
            if current.as_ref() != expected_predecessor {
                return Ok(RosterCasCommit::Superseded { current });
            }
            desired.roster_version = expected_predecessor.map_or(Ok(1), |predecessor| {
                predecessor
                    .roster_version
                    .checked_add(1)
                    .ok_or_else(|| counter_error("roster_version overflow"))
            })?;
            desired.device_class = current.and_then(|row| row.device_class);
            write_roster_entry_conn(tx, &peer_hex, &desired)?;
            let exposure = carry_forward_exposure_conn(tx, &peer_hex)?;
            Ok(RosterCasCommit::Applied {
                entry: desired.clone(),
                exposure,
            })
        })
    }

    /// Retry a failed roster transition only while its exact durable predecessor
    /// is still current. The full decoded entry is compared, including version,
    /// membership epoch, provenance, and grant identity. Any intervening roster
    /// commit makes the retry a terminal no-op, including a provenance change at
    /// the same membership epoch.
    pub fn roster_commit_retry_with_exposure(
        &self,
        peer: PublicKey,
        desired: RosterEntry,
        expected_predecessor: Option<&RosterEntry>,
    ) -> Result<RosterRetryCommit, StoreError> {
        match self.roster_commit_if_current_with_exposure(peer, desired, expected_predecessor)? {
            RosterCasCommit::Applied { entry, exposure } => {
                Ok(RosterRetryCommit::Applied { entry, exposure })
            }
            RosterCasCommit::Superseded { .. } => Ok(RosterRetryCommit::Superseded),
        }
    }

    /// Conditionally grant local trust to the enrollment ceremony that was
    /// pinned at its start.  The version and enrollment comparison, write, and
    /// version advance share one immediate transaction, so a later downgrade
    /// cannot be overtaken by a stale ceremony.
    ///
    /// TEST-ONLY. This checks lineage and version but NO PAIRING WINDOW, so on
    /// its own it can grant `Local(Verified)` with no live window and no
    /// ceremony to consume. The shipped grant is
    /// [`rdv_cli_confirm_pairing_ceremony`], which additionally requires the
    /// window to exist and still be live at the transaction's own clock
    /// reading, and consumes the ceremony in the same transaction.
    ///
    /// The two also read the pinned lineage from DIFFERENT TABLES -- this one
    /// from `roster`, the shipped path from `rdv_supersession` -- so they are
    /// not interchangeable even setting the window aside. This one writes a
    /// whole `RosterEntry`, which is what the tests below exercise.
    #[cfg(test)]
    pub fn roster_compare_and_grant(
        &self,
        peer: PublicKey,
        expected_enrollment_id: &str,
        expected_roster_version: u64,
        mut new_entry: RosterEntry,
    ) -> Result<bool, StoreError> {
        let expected_version = decimal_sql_value(expected_roster_version, "roster_version")?;
        let next_version = expected_roster_version
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("roster_version overflow".into()))?;
        let next_version_sql = decimal_sql_value(next_version, "roster_version")?;
        new_entry.provenance = Provenance::Local(LocalTrust::Verified);
        new_entry.roster_version = next_version;
        new_entry.reenrollment_enrollment_id = Some(expected_enrollment_id.to_string());
        let encoded = encode_provenance(new_entry.provenance);
        with_write_transaction(self, |tx| {
            let current: Option<(Option<String>, i64)> = tx
                .query_row(
                    "SELECT reenrollment_enrollment_id, roster_version
                     FROM roster WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((current_enrollment_id, current_version)) = current else {
                return Ok(false);
            };
            let current_version = checked_nonnegative(current_version, "roster_version")?;
            if current_enrollment_id.as_deref() != Some(expected_enrollment_id)
                || current_version != expected_version
            {
                return Ok(false);
            }
            let changed = tx.execute(
                "UPDATE roster SET
                     provenance = ?2, roster_version = ?3, device_epoch = ?4,
                     org = ?5, account = ?6, membership_epoch = ?7, grant_ref = ?8,
                     session_assertion_anchor_ms = ?9,
                     reenrollment_enrollment_id = ?10, resync_required = ?11
                 WHERE peer_pubkey_hex = ?1
                   AND reenrollment_enrollment_id = ?12
                   AND roster_version = ?13",
                rusqlite::params![
                    peer.to_hex(),
                    encoded,
                    next_version_sql,
                    i64::try_from(new_entry.device_epoch)
                        .map_err(|_| counter_error("device_epoch exceeds SQLite INTEGER"))?,
                    new_entry.org,
                    new_entry.account,
                    new_entry
                        .membership_epoch
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| counter_error("membership_epoch exceeds SQLite INTEGER"))?,
                    new_entry.grant_ref,
                    new_entry
                        .session_assertion_anchor_ms
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_| {
                            counter_error("session_assertion_anchor_ms exceeds SQLite INTEGER")
                        })?,
                    new_entry.reenrollment_enrollment_id,
                    i64::from(new_entry.resync_required),
                    expected_enrollment_id,
                    expected_version,
                ],
            )?;
            Ok(changed == 1)
        })
    }

    /// Record a successful fed-observed assertion refresh using fed's single
    /// writer clock. This preserves membership facts and clears a reconnect
    /// resync mark because the refresh itself is fresh authority.
    pub fn roster_record_assertion_refresh(
        &self,
        peer: PublicKey,
        anchor_ms: u64,
    ) -> Result<Option<RosterEntry>, StoreError> {
        self.roster_record_assertion_refresh_after_read(peer, anchor_ms, || {})
    }

    fn roster_record_assertion_refresh_after_read(
        &self,
        peer: PublicKey,
        anchor_ms: u64,
        after_read: impl FnOnce(),
    ) -> Result<Option<RosterEntry>, StoreError> {
        let Some(mut entry) = self.roster_entry(peer)? else {
            return Ok(None);
        };
        after_read();
        if matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ) {
            let predecessor = entry.clone();
            entry.session_assertion_anchor_ms = Some(anchor_ms);
            entry.resync_required = false;
            return self
                .roster_commit_if_current_with_exposure(peer, entry, Some(&predecessor))
                .map(|commit| match commit {
                    RosterCasCommit::Applied { entry, .. } => Some(entry),
                    RosterCasCommit::Superseded { .. } => None,
                });
        }
        Ok(None)
    }

    /// Mark every org-grant identity as requiring a freshness confirmation
    /// after a control-WS reconnect. The durable mark survives process loss.
    pub fn roster_mark_resync_required(&self) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        self.roster_set_resync_required_bulk(true)
    }

    /// Durably clear one subject's reconnect mark after an accepted epoch push.
    /// The expected epoch prevents a replay from clearing a concurrently newer row.
    pub fn roster_clear_resync_required(
        &self,
        peer: PublicKey,
        expected_membership_epoch: u64,
    ) -> Result<Option<RosterEntry>, StoreError> {
        let peer_hex = peer.to_hex();
        with_write_transaction(self, |tx| {
            let Some(mut entry) = roster_entry_conn(tx, &peer_hex)? else {
                return Ok(None);
            };
            if entry.membership_epoch != Some(expected_membership_epoch) {
                return Ok(None);
            }
            entry.roster_version = entry
                .roster_version
                .checked_add(1)
                .ok_or_else(|| counter_error("roster_version overflow"))?;
            entry.resync_required = false;
            write_roster_entry_conn(tx, &peer_hex, &entry)?;
            Ok(Some(entry))
        })
    }

    /// Clear reconnect resync marks after a verified bundle-freshness confirmation.
    /// Every applicable final row is returned, including already-clear rows, so
    /// the reconnect-generation admission backstop can reopen store-only peers.
    pub fn roster_confirm_bundle_freshness(
        &self,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let mut statement = tx.prepare(
                "SELECT peer_pubkey_hex FROM roster
                 WHERE provenance IN ('org_member', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                 ORDER BY peer_pubkey_hex ASC",
            )?;
            let peer_hexes = statement
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            drop(statement);

            let mut changed = false;
            let mut entries = Vec::with_capacity(peer_hexes.len());
            for peer_hex in peer_hexes {
                let mut entry = roster_entry_conn(tx, &peer_hex)?.ok_or_else(|| {
                    counter_error(
                        "bundle-freshness roster candidate disappeared inside transaction",
                    )
                })?;
                if entry.resync_required {
                    entry.roster_version = entry
                        .roster_version
                        .checked_add(1)
                        .ok_or_else(|| counter_error("roster_version overflow"))?;
                    entry.resync_required = false;
                    write_roster_entry_conn(tx, &peer_hex, &entry)?;
                    changed = true;
                }
                let peer = PublicKey::from_hex(&peer_hex).map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })?;
                entries.push((peer, entry));
            }
            Ok((entries, changed))
        })
    }

    /// Change every qualifying org-grant resync marker in one durable commit.
    /// Returned entries are the exact committed projections used for publication.
    fn roster_set_resync_required_bulk(
        &self,
        required: bool,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        let changed = with_conditional_write_transaction(self, |tx| {
            let mut statement = tx.prepare(
                "SELECT peer_pubkey_hex FROM roster
                 WHERE provenance IN ('org_member', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                   AND resync_required != ?1
                 ORDER BY peer_pubkey_hex ASC",
            )?;
            let peer_hexes = statement
                .query_map(rusqlite::params![i64::from(required)], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            drop(statement);
            if peer_hexes.is_empty() {
                return Ok(None);
            }

            let mut entries = Vec::with_capacity(peer_hexes.len());
            for peer_hex in peer_hexes {
                let mut entry = roster_entry_conn(tx, &peer_hex)?.ok_or_else(|| {
                    counter_error("bulk roster resync candidate disappeared inside transaction")
                })?;
                entry.roster_version = entry
                    .roster_version
                    .checked_add(1)
                    .ok_or_else(|| counter_error("roster_version overflow"))?;
                entry.resync_required = required;
                let changed = tx.execute(
                    "UPDATE roster
                        SET roster_version = ?2, resync_required = ?3
                      WHERE peer_pubkey_hex = ?1 AND resync_required != ?3",
                    rusqlite::params![
                        peer_hex,
                        i64::try_from(entry.roster_version).map_err(|_| {
                            counter_error("roster_version exceeds SQLite INTEGER")
                        })?,
                        i64::from(required),
                    ],
                )?;
                if changed != 1 {
                    return Err(counter_error(
                        "bulk roster resync update did not change exactly one row",
                    ));
                }
                let peer = PublicKey::from_hex(&peer_hex).map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })?;
                entries.push((peer, entry));
            }

            #[cfg(any(test, feature = "fault-hooks"))]
            if self
                .fault_hooks
                .fail(FaultPoint::BeforeRosterResyncBulkCommit)
            {
                return Err(fault_error(FaultPoint::BeforeRosterResyncBulkCommit));
            }
            Ok(Some(entries))
        })?;
        Ok(changed.unwrap_or_default())
    }

    /// Return org-grant rows whose established-session grace has expired.
    pub fn roster_grace_expired(
        &self,
        now_ms: u64,
    ) -> Result<Vec<(PublicKey, RosterEntry)>, StoreError> {
        let entries = self.roster_entries()?;
        Ok(entries
            .into_iter()
            .filter(|(_, entry)| crate::roster::org_session_grace_expired(entry, now_ms))
            .collect())
    }

    /// Migrate the legacy profile boolean exactly once.  Only explicit true
    /// rows mint trust; peers without that legacy bit remain Pending by absence.
    pub fn migrate_profile_verified(
        &self,
        peers: &[(PublicKey, bool)],
    ) -> Result<bool, StoreError> {
        const MARKER: &str = "profile_verified_to_roster_v1";
        with_write_transaction(self, |tx| {
            let already_applied: Option<String> = tx
                .query_row(
                    "SELECT name FROM fed_migration_markers WHERE name = ?1",
                    rusqlite::params![MARKER],
                    |row| row.get(0),
                )
                .optional()?;
            if already_applied.is_some() {
                return Ok(false);
            }
            for (peer, verified) in peers {
                if !verified {
                    continue;
                }
                tx.execute(
                    "INSERT OR IGNORE INTO roster
                        (peer_pubkey_hex, provenance, roster_version, device_epoch,
                         org, account, membership_epoch, grant_ref,
                         session_assertion_anchor_ms)
                     VALUES (?1, 'local_verified', 1, 0, NULL, NULL, NULL, NULL, NULL)",
                    rusqlite::params![peer.to_hex()],
                )?;
            }
            tx.execute(
                "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
                rusqlite::params![MARKER, now_unix_ms() as i64],
            )?;
            Ok(true)
        })
    }

    /// Persist the rendezvous registry's cloud-reported peer device platform hint,
    /// never an admission or trust input.
    pub fn rdv_upsert_registry_platform(
        &self,
        peer: PublicKey,
        platform: &str,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| upsert_registry_platform_tx(tx, peer, platform))
    }

    /// Read the rendezvous registry's cloud-reported peer device platform hint;
    /// absence means unknown.
    pub fn rdv_registry_platform(&self, peer: PublicKey) -> Result<Option<String>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT platform FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex()],
                |row| row.get::<_, String>(0),
            )
            .optional()
        })
    }

    pub fn rdv_withdraw_registry_peer(&self, peer: PublicKey) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            for table in ["rdv_candidates", "rdv_registry_platform"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
                    [peer.to_hex()],
                )?;
            }
            Ok(())
        })
    }

    /// Replace the latest rendezvous-discovered candidate set for a peer.
    ///
    /// A candidate key intentionally excludes generation: a fresh generation
    /// replaces the old address row rather than growing one row per refresh.
    pub fn rdv_upsert_candidates(
        &self,
        peer_pubkey: PublicKey,
        candidates: &[Candidate],
    ) -> Result<(), StoreError> {
        let row = prepare_candidate_row(peer_pubkey, candidates)?;
        with_write_transaction(self, |tx| replace_candidate_row(tx, &row))
    }

    /// Atomically replace candidate overlays from one authoritative registry snapshot.
    ///
    /// `authoritative_present` includes every valid registry row, while `rows`
    /// contains only peers whose candidate overlays should be persisted. Keeping
    /// these lists separate lets the local device remain present without storing
    /// its own candidates.
    pub fn rdv_apply_registry_snapshot(
        &self,
        rows: &[(PublicKey, &[Candidate])],
        authoritative_present: &[PublicKey],
    ) -> Result<(), StoreError> {
        let rows = rows
            .iter()
            .map(|(peer, candidates)| prepare_candidate_row(*peer, candidates))
            .collect::<Result<Vec<_>, _>>()?;
        with_write_transaction(self, |tx| {
            purge_candidates_absent_from(tx, authoritative_present)?;
            for row in &rows {
                replace_candidate_row(tx, row)?;
            }
            Ok(())
        })
    }

    /// Apply a verified snapshot and classify each generated row against its
    /// tombstone history in the same durable transaction.
    pub fn rdv_apply_authoritative_registry_snapshot(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
    ) -> Result<Vec<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_snapshot_with_platforms(
            rows,
            authoritative_server_seq,
            &[],
        )
    }

    /// Commit cloud-reported peer device platform hints from the rendezvous registry
    /// with its snapshot, without using them for trust.
    pub fn rdv_apply_authoritative_registry_snapshot_with_platforms(
        &self,
        rows: &[RdvAuthoritativeRegistryRow<'_>],
        authoritative_server_seq: u64,
        platforms: &[(PublicKey, &str)],
    ) -> Result<Vec<RdvSupersessionReconciliation>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self
            .fault_hooks
            .fail(FaultPoint::RdvApplyAuthoritativeSnapshot)
        {
            return Err(StoreError::Backend(
                "fault hook rejected authoritative registry snapshot".into(),
            ));
        }
        let prepared = rows
            .iter()
            .map(
                |(pubkey, candidates, generation, enrollment_id, reenrolled_after_tombstone)| {
                    let candidate_row = prepare_candidate_row(*pubkey, candidates)?;
                    validate_authoritative_reenrollment_shape(
                        *generation,
                        *enrollment_id,
                        *reenrolled_after_tombstone,
                    )?;
                    Ok((
                        *pubkey,
                        candidate_row,
                        *generation,
                        *enrollment_id,
                        *reenrolled_after_tombstone,
                    ))
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        let present = rows.iter().map(|(pubkey, ..)| *pubkey).collect::<Vec<_>>();
        with_write_transaction(self, |tx| {
            purge_candidates_absent_from(tx, &present)?;
            for (peer, platform) in platforms {
                upsert_registry_platform_tx(tx, *peer, platform)?;
            }
            let mut reconciliations = Vec::new();
            for (pubkey, candidate_row, generation, enrollment_id, reenrolled_after_tombstone) in
                &prepared
            {
                replace_candidate_row(tx, candidate_row)?;
                if let Some(generation) = generation {
                    let Some(enrollment_id) = enrollment_id else {
                        return Err(counter_error(
                            "authoritative supersession row has no enrollment_id",
                        ));
                    };
                    let disposition = reconcile_authoritative_supersession_tx(
                        tx,
                        &candidate_row.peer_hex,
                        *generation,
                        enrollment_id,
                        authoritative_server_seq,
                        *reenrolled_after_tombstone,
                    )?;
                    reconciliations.push(RdvSupersessionReconciliation {
                        pubkey: *pubkey,
                        disposition,
                    });
                }
            }
            Ok(reconciliations)
        })
    }

    /// Apply one verified delta row without changing peers absent from the
    /// delta, and classify its supersession in the same durable transaction.
    pub fn rdv_apply_authoritative_registry_row(
        &self,
        peer: PublicKey,
        candidates: &[Candidate],
        supersession_generation: Option<u64>,
        enrollment_id: Option<&str>,
        authoritative_server_seq: u64,
        reenrolled_after_tombstone: bool,
    ) -> Result<Option<RdvSupersessionReconciliation>, StoreError> {
        self.rdv_apply_authoritative_registry_row_with_platform(
            (
                peer,
                candidates,
                supersession_generation,
                enrollment_id,
                reenrolled_after_tombstone,
            ),
            authoritative_server_seq,
            None,
        )
    }

    /// Commit an optional cloud-reported peer device platform hint from the rendezvous
    /// registry with its delta, never as a trust input.
    pub fn rdv_apply_authoritative_registry_row_with_platform(
        &self,
        row: RdvAuthoritativeRegistryRow<'_>,
        authoritative_server_seq: u64,
        platform: Option<&str>,
    ) -> Result<Option<RdvSupersessionReconciliation>, StoreError> {
        let (peer, candidates, supersession_generation, enrollment_id, reenrolled_after_tombstone) =
            row;
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvApplyAuthoritativeRow) {
            return Err(StoreError::Backend(
                "fault hook rejected authoritative registry row".into(),
            ));
        }
        let candidate_row = prepare_candidate_row(peer, candidates)?;
        validate_authoritative_reenrollment_shape(
            supersession_generation,
            enrollment_id,
            reenrolled_after_tombstone,
        )?;
        with_write_transaction(self, |tx| {
            replace_candidate_row(tx, &candidate_row)?;
            if let Some(platform) = platform {
                upsert_registry_platform_tx(tx, peer, platform)?;
            }
            let Some(generation) = supersession_generation else {
                return Ok(None);
            };
            let Some(enrollment_id) = enrollment_id else {
                return Err(counter_error(
                    "authoritative supersession row has no enrollment_id",
                ));
            };
            let disposition = reconcile_authoritative_supersession_tx(
                tx,
                &candidate_row.peer_hex,
                generation,
                enrollment_id,
                authoritative_server_seq,
                reenrolled_after_tombstone,
            )?;
            Ok(Some(RdvSupersessionReconciliation {
                pubkey: peer,
                disposition,
            }))
        })
    }

    /// Remove rendezvous candidate overlays for peers absent from an authoritative
    /// registry snapshot. Profile addresses are not stored in this table, so a
    /// static peer's profile configuration remains untouched.
    pub fn rdv_purge_candidates_absent_from(
        &self,
        present: &[PublicKey],
    ) -> Result<(), StoreError> {
        self.store
            .with_conn(|conn| purge_candidates_absent_from(conn, present))
    }

    /// Load the locally persisted rendezvous candidate overlay for one peer.
    pub fn rdv_candidates(&self, peer_pubkey: PublicKey) -> Result<Vec<Candidate>, StoreError> {
        self.rdv_candidates_with_timing(peer_pubkey)
            .map(|rows| rows.into_iter().map(|(candidate, _)| candidate).collect())
    }

    /// Load candidates together with the local receipt-time anchor used for
    /// server-clock expiry approximation at dial time.
    pub fn rdv_candidates_with_timing(
        &self,
        peer_pubkey: PublicKey,
    ) -> Result<Vec<(Candidate, u64)>, StoreError> {
        let peer_hex = peer_pubkey.to_hex();
        let rows = self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT candidate_json, received_at_ms FROM rdv_candidates
                 WHERE peer_pubkey_hex = ?1
                 ORDER BY updated_ms DESC, candidate_key ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_hex], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        nonnegative_i64(row.get(1)?, "received_at_ms")?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })?;
        rows.into_iter()
            .map(|(raw, received_at_ms)| {
                serde_json::from_str(&raw)
                    .map(|candidate| (candidate, received_at_ms))
                    .map_err(|e| StoreError::Backend(format!("candidate deserialization: {e}")))
            })
            .collect()
    }

    /// Open or replace the durable pairing window for one full peer public key.
    pub fn rdv_upsert_pairing_window(
        &self,
        peer_pubkey_hex: &str,
        expires_at_ms: u64,
    ) -> Result<(), StoreError> {
        let expires_at_ms = i64::try_from(expires_at_ms).map_err(|_| {
            StoreError::Backend("pairing-window expiry exceeds SQLite INTEGER".into())
        })?;
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO rdv_pairing_windows (peer_pubkey_hex, expires_at_ms)
                 VALUES (?1, ?2)
                 ON CONFLICT(peer_pubkey_hex) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
                rusqlite::params![peer_pubkey_hex, expires_at_ms],
            )?;
            Ok(())
        })
    }

    /// Delete the pairing window after verification-code comparison succeeds or fails.
    pub fn rdv_delete_pairing_window(&self, peer_pubkey_hex: &str) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "DELETE FROM rdv_pairing_windows WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer_pubkey_hex],
            )?;
            Ok(())
        })
    }

    /// Check the per-peer window at offer time. Expiry equal to the current time is closed.
    pub fn rdv_pairing_window_open(
        &self,
        peer_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let now_ms = i64::try_from(now_ms)
            .map_err(|_| StoreError::Backend("current time exceeds SQLite INTEGER".into()))?;
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM rdv_pairing_windows
                    WHERE peer_pubkey_hex = ?1 AND expires_at_ms > ?2
                 )",
                rusqlite::params![peer_pubkey_hex, now_ms],
                |row| row.get(0),
            )
        })
    }

    /// Persist one join notice exactly once. A rematerialized evidence delivery
    /// has the same join_event_id and therefore becomes a no-op.
    pub fn rdv_insert_join_notice(
        &self,
        join_event_id: &str,
        device_pubkey: PublicKey,
        device_name: &str,
        platform: &str,
        issued_at_ms: &str,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO rdv_join_notices
                 (join_event_id, device_pubkey, device_name, platform, issued_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    join_event_id,
                    device_pubkey.to_hex(),
                    device_name,
                    platform,
                    issued_at_ms,
                ],
            )?;
            Ok(())
        })
    }

    pub fn rdv_join_notices(&self) -> Result<Vec<DeviceJoinedNoticeRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT join_event_id, device_pubkey, device_name, platform,
                        issued_at_ms, acked_at_ms
                 FROM rdv_join_notices ORDER BY length(issued_at_ms) ASC, issued_at_ms ASC, join_event_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(DeviceJoinedNoticeRow {
                        join_event_id: row.get(0)?,
                        device_pubkey: row.get(1)?,
                        device_name: row.get(2)?,
                        platform: row.get(3)?,
                        issued_at_ms: row.get(4)?,
                        acked_at_ms: row.get::<_, Option<i64>>(5)?.map(|value| nonnegative_i64(value, "acked_at_ms")).transpose()?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Start one relay attempt when the control socket receives its grant.
    ///
    /// Each call appends rather than upserts by pipe or session: a new grant is
    /// evidence of a new redemption attempt, even when a retry happens to reuse
    /// a pipe id. A caller treats errors as diagnostic loss and continues dialing.
    pub fn wan_reachability_verdict(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<WanReachabilityVerdictRow>, StoreError> {
        self.store.with_conn(|conn| {
            let query = format!(
                "SELECT {WAN_REACHABILITY_VERDICT_COLUMNS}\n                   FROM wan_reachability_verdicts WHERE fingerprint = ?1"
            );
            conn.query_row(&query, [fingerprint.as_slice()], row_to_wan_reachability_verdict)
                .optional()
        })
    }

    pub fn wan_upsert_reachability_verdict(
        &self,
        row: &WanReachabilityVerdictRow,
    ) -> Result<(), StoreError> {
        let WanReachabilityVerdictRow {
            fingerprint,
            verdict,
            observed_ip,
            port,
            verified_unix_ms,
            expires_unix_ms,
        } = row;
        let port = i64::from(*port);
        let verified_unix_ms = decimal_sql_value(*verified_unix_ms, "verified_unix_ms")?;
        let expires_unix_ms = decimal_sql_value(*expires_unix_ms, "expires_unix_ms")?;
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO wan_reachability_verdicts
                    (fingerprint, verdict, observed_ip, port, verified_unix_ms, expires_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                    verdict = excluded.verdict,
                    observed_ip = excluded.observed_ip,
                    port = excluded.port,
                    verified_unix_ms = ?5,
                    expires_unix_ms = ?6",
                rusqlite::params![
                    fingerprint.as_slice(),
                    verdict.as_sql(),
                    observed_ip,
                    port,
                    verified_unix_ms,
                    expires_unix_ms,
                ],
            )?;
            Ok(())
        })
    }

    pub fn rdv_begin_relay_attempt(
        &self,
        pipe_id: &str,
        service_issued_at_ms: &str,
        local_grant_received_at_ms: u64,
    ) -> Result<i64, StoreError> {
        let local_grant_received_at_ms = decimal_sql_value(
            local_grant_received_at_ms,
            "relay grant local receipt timestamp",
        )?;
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO rdv_relay_attempts
                    (pipe_id, service_issued_at_ms, local_grant_received_at_ms)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    bounded_relay_attempt_text(pipe_id),
                    bounded_relay_attempt_text(service_issued_at_ms),
                    local_grant_received_at_ms,
                ],
            )?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// Record the locally started dial and its monotonic delay from receipt.
    pub fn rdv_mark_relay_attempt_dial_started(
        &self,
        row_id: i64,
        local_dial_started_at_ms: u64,
        receipt_to_dial_monotonic_ms: u64,
    ) -> Result<(), StoreError> {
        let local_dial_started_at_ms =
            decimal_sql_value(local_dial_started_at_ms, "relay dial local timestamp")?;
        let receipt_to_dial_monotonic_ms = decimal_sql_value(
            receipt_to_dial_monotonic_ms,
            "relay receipt-to-dial monotonic interval",
        )?;
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE rdv_relay_attempts
                    SET local_dial_started_at_ms = ?2,
                        receipt_to_dial_monotonic_ms = ?3
                  WHERE row_id = ?1
                    AND local_dial_started_at_ms IS NULL
                    AND outcome IS NULL",
                rusqlite::params![
                    row_id,
                    local_dial_started_at_ms,
                    receipt_to_dial_monotonic_ms,
                ],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Finish one relay attempt without replacing an earlier terminal outcome.
    pub fn rdv_finish_relay_attempt(
        &self,
        row_id: i64,
        outcome: RelayAttemptOutcome,
    ) -> Result<(), StoreError> {
        let (outcome, failure_class, relay_close_code, relay_refusal_site, relay_close_stage) =
            match outcome {
                RelayAttemptOutcome::Success => ("success", None, None, None, None),
                RelayAttemptOutcome::Failure {
                    class,
                    relay_close_code,
                    relay_refusal_site,
                    relay_close_stage,
                } => (
                    "failure",
                    Some(bounded_relay_attempt_text(&class)),
                    relay_close_code.map(i64::from),
                    relay_refusal_site
                        .as_deref()
                        .map(bounded_relay_attempt_text),
                    relay_close_stage.as_deref().map(bounded_relay_attempt_text),
                ),
            };
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvRelayAttemptWrite) {
            return Err(StoreError::Backend(
                "fault injected at relay-attempt stamp write".to_string(),
            ));
        }
        with_write_transaction(self, |tx| {
            let changed = tx.execute(
                "UPDATE rdv_relay_attempts
                    SET outcome = ?2,
                        failure_class = ?3,
                        relay_close_code = ?4,
                        relay_refusal_site = ?5,
                        relay_close_stage = ?6
                  WHERE row_id = ?1 AND outcome IS NULL",
                rusqlite::params![
                    row_id,
                    outcome,
                    failure_class,
                    relay_close_code,
                    relay_refusal_site,
                    relay_close_stage,
                ],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Return every relay-attempt row in oldest local-receipt order.
    pub fn rdv_relay_attempts(&self) -> Result<Vec<RelayAttemptRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT row_id, pipe_id, service_issued_at_ms,
                        local_grant_received_at_ms, local_dial_started_at_ms,
                        receipt_to_dial_monotonic_ms, outcome, failure_class,
                        relay_close_code, relay_refusal_site, relay_close_stage
                   FROM rdv_relay_attempts
                  ORDER BY local_grant_received_at_ms ASC, row_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(RelayAttemptRow {
                        row_id: row.get(0)?,
                        pipe_id: row.get(1)?,
                        service_issued_at_ms: row.get(2)?,
                        local_grant_received_at_ms: nonnegative_i64(
                            row.get(3)?,
                            "local_grant_received_at_ms",
                        )?,
                        local_dial_started_at_ms: row
                            .get::<_, Option<i64>>(4)?
                            .map(|value| nonnegative_i64(value, "local_dial_started_at_ms"))
                            .transpose()?,
                        receipt_to_dial_monotonic_ms: row
                            .get::<_, Option<i64>>(5)?
                            .map(|value| nonnegative_i64(value, "receipt_to_dial_monotonic_ms"))
                            .transpose()?,
                        outcome: row.get(6)?,
                        failure_class: row.get(7)?,
                        relay_close_code: row
                            .get::<_, Option<i64>>(8)?
                            .map(|value| {
                                u16::try_from(value)
                                    .map_err(|_| counter_error("invalid relay close code"))
                            })
                            .transpose()?,
                        relay_refusal_site: row.get(9)?,
                        relay_close_stage: row.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Remove at most `batch_rows` terminal diagnostic rows, oldest first.
    ///
    /// The same age/cap policy as the operational audit table is supplied by
    /// its worker. In-flight attempts have no outcome, so they are deliberately
    /// absent from every candidate set even under cap pressure.
    pub fn rdv_relay_attempt_prune_batch(
        &self,
        cutoff_unix_ms: i64,
        max_rows: u64,
        low_water: u64,
        batch_rows: u64,
    ) -> Result<u64, StoreError> {
        if batch_rows == 0 {
            return Err(StoreError::Backend(
                "rdv_relay_attempt_prune_batch: batch_rows must be > 0".to_string(),
            ));
        }
        let max_rows = decimal_sql_value(max_rows, "relay-attempt max_rows")?;
        let low_water = decimal_sql_value(low_water, "relay-attempt low_water")?;
        let batch_rows = decimal_sql_value(batch_rows, "relay-attempt batch_rows")?;
        with_maybe_write_transaction(self, |tx| {
            let count: i64 =
                tx.query_row("SELECT COUNT(*) FROM rdv_relay_attempts", [], |row| {
                    row.get(0)
                })?;
            let cap_delete_limit = if count > max_rows && count > low_water {
                count - low_water
            } else {
                0
            };
            let deleted = tx.execute(
                "WITH terminal AS MATERIALIZED (
                     SELECT row_id, local_grant_received_at_ms
                       FROM rdv_relay_attempts
                      WHERE outcome IS NOT NULL
                 ),
                 age_candidates AS MATERIALIZED (
                     SELECT row_id FROM terminal
                      WHERE local_grant_received_at_ms < ?1
                 ),
                 cap_candidates AS MATERIALIZED (
                     SELECT row_id FROM terminal
                      WHERE ?2 > 0
                      ORDER BY local_grant_received_at_ms ASC, row_id ASC
                      LIMIT ?2
                 ),
                 eligible AS MATERIALIZED (
                     SELECT row_id FROM age_candidates
                     UNION
                     SELECT row_id FROM cap_candidates
                 ),
                 batch AS (
                     SELECT terminal.row_id
                       FROM terminal
                       JOIN eligible ON eligible.row_id = terminal.row_id
                      ORDER BY terminal.local_grant_received_at_ms ASC, terminal.row_id ASC
                      LIMIT ?3
                 )
                 DELETE FROM rdv_relay_attempts
                  WHERE row_id IN (SELECT row_id FROM batch)",
                rusqlite::params![cutoff_unix_ms, cap_delete_limit, batch_rows],
            )?;
            Ok((deleted as u64, deleted > 0))
        })
    }

    /// Write ACK-OUTBOX rows for every currently unacknowledged enrollment of
    /// one fingerprint. This intentionally does not set acked_at_ms.
    pub fn rdv_request_join_acks_for_fingerprint(
        &self,
        fingerprint: &str,
        requested_at_ms: u64,
    ) -> Result<usize, StoreError> {
        let requested_at_ms = decimal_sql_value(requested_at_ms, "requested_at_ms")?;
        with_write_transaction(self, |tx| {
            let notices = {
                let mut stmt = tx.prepare("SELECT join_event_id, device_pubkey FROM rdv_join_notices WHERE acked_at_ms IS NULL")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            let mut requested = 0;
            for (event, peer) in notices {
                let Ok(pubkey) = PublicKey::from_hex(&peer) else {
                    continue;
                };
                if pubkey.fingerprint() == fingerprint {
                    requested += tx.execute("INSERT OR IGNORE INTO rdv_ack_outbox (join_event_id, requested_at_ms) VALUES (?1, ?2)",
                        rusqlite::params![event, requested_at_ms])?;
                }
            }
            Ok(requested)
        })
    }

    pub fn rdv_ack_outbox(&self) -> Result<Vec<JoinAckOutboxRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT join_event_id, requested_at_ms
                 FROM rdv_ack_outbox ORDER BY requested_at_ms ASC, join_event_id ASC",
            )?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(JoinAckOutboxRow {
                        join_event_id: row.get(0)?,
                        requested_at_ms: nonnegative_i64(row.get(1)?, "requested_at_ms")?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// A receipt is the only operation that clears an ACK-OUTBOX row.
    pub fn rdv_mark_join_receipt(
        &self,
        join_event_id: &str,
        acked_at_ms: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute(
                "UPDATE rdv_join_notices SET acked_at_ms = ?2
                 WHERE join_event_id = ?1 AND acked_at_ms IS NULL",
                rusqlite::params![join_event_id, acked_at_ms as i64],
            )?;
            tx.execute(
                "DELETE FROM rdv_ack_outbox WHERE join_event_id = ?1",
                rusqlite::params![join_event_id],
            )?;
            Ok(())
        })
    }

    /// Append a locally enforced tombstone fact. The table is append-only:
    /// replaying the same bytes is a no-op, while a conflicting payload for the
    /// same public-key and revoke generation fails closed. The summary update
    /// shares the append transaction so the hot-path predicate never observes
    /// history without its durable O(1) projection.
    pub fn rdv_append_tombstone(&self, record: &LocalTombstoneRecord) -> Result<(), StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvAppendTombstone) {
            return Err(StoreError::Backend(
                "fault hook rejected rendezvous tombstone append".to_string(),
            ));
        }
        record.generation.parse_u64().map_err(|error| {
            StoreError::Backend(format!("tombstone generation is invalid: {error}"))
        })?;
        let supersession_generation = record
            .supersession_generation
            .as_ref()
            .map(DecimalString::parse_u64)
            .transpose()
            .map_err(|error| {
                StoreError::Backend(format!(
                    "tombstone supersession generation is invalid: {error}"
                ))
            })?;
        if supersession_generation.is_some() && record.enrollment_id.is_empty() {
            return Err(StoreError::Backend(
                "supersession tombstone enrollment_id is empty".into(),
            ));
        }
        let record_json = serde_json::to_string(record)
            .map_err(|e| StoreError::Backend(format!("tombstone serialization: {e}")))?;
        let expected_generation = record
            .supersession_generation
            .as_ref()
            .map_or_else(String::new, |value| value.as_str().to_string());
        let existing = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT record_json, COALESCE(supersession_generation, '')
                   FROM rdv_tombstones
                  WHERE x25519_pubkey_hex = ?1 AND generation = ?2",
                rusqlite::params![record.x25519_pubkey_hex, record.generation.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
        })?;
        if let Some((existing_json, existing_generation)) = existing {
            if existing_json == record_json && existing_generation == expected_generation {
                return Ok(());
            }
            return Err(StoreError::Backend(
                "conflicting tombstone payload for the same public-key generation".into(),
            ));
        }

        let created_ms = now_unix_ms();
        with_write_transaction(self, |tx| {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT record_json, COALESCE(supersession_generation, '')
                     FROM rdv_tombstones
                     WHERE x25519_pubkey_hex = ?1 AND generation = ?2",
                    rusqlite::params![record.x25519_pubkey_hex, record.generation.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((existing_json, existing_generation)) = existing {
                if existing_json != record_json || existing_generation != expected_generation {
                    return Err(counter_error(
                        "conflicting tombstone payload for the same public-key generation",
                    ));
                }
                return Ok(());
            }
            tx.execute(
                "INSERT INTO rdv_tombstones
                 (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                  record_json, created_ms, supersession_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    record.x25519_pubkey_hex,
                    record.enrollment_id,
                    record.generation.as_str(),
                    record.issued_at_ms.as_str(),
                    record_json,
                    created_ms as i64,
                    record
                        .supersession_generation
                        .as_ref()
                        .map(DecimalString::as_str),
                ],
            )?;
            #[cfg(any(test, feature = "fault-hooks"))]
            self.fault_hooks
                .check(FaultPoint::AfterRdvTombstoneBeforeSummary);
            update_tombstone_summary_tx(tx, record, supersession_generation)?;
            Ok(())
        })
    }

    /// Latest local tombstone for a pubkey, if any.
    pub fn rdv_tombstone_for(
        &self,
        pubkey: PublicKey,
    ) -> Result<Option<LocalTombstoneRecord>, StoreError> {
        let rows = self.rdv_tombstone_rows(pubkey)?;
        Ok(rows.into_iter().next_back().map(|(record, _)| record))
    }

    /// Return every append-only tombstone in insertion order. The durable
    /// predicate summary is derived from this history, not registry-row generations.
    pub fn rdv_tombstones(
        &self,
        pubkey: PublicKey,
    ) -> Result<Vec<LocalTombstoneRecord>, StoreError> {
        self.rdv_tombstone_rows(pubkey)
            .map(|rows| rows.into_iter().map(|(record, _)| record).collect())
    }

    /// Determine whether trust must be durably reset before an authoritative
    /// row may advance the supersession watermark. The sticky worker signal is
    /// independent of local tombstone delivery: an offline recipient may see
    /// the replacement lineage before its queued tombstone. Tombstone corruption
    /// is a peer-local result that the authoritative transaction revalidates.
    pub fn rdv_reenrollment_reset_requirement(
        &self,
        pubkey: PublicKey,
        supersession_generation: u64,
        reenrollment_enrollment_id: &str,
        reenrolled_after_tombstone: bool,
    ) -> Result<RdvReenrollmentResetRequirement, StoreError> {
        self.store.with_conn(|conn| {
            let pubkey_hex = pubkey.to_hex();
            let history = tombstone_summary_conn(conn, &pubkey_hex, false)?;
            let maximum = match history {
                ValidatedTombstoneHistory::ValidationFailed(reason) => {
                    return Ok(RdvReenrollmentResetRequirement::ValidationFailed { reason });
                }
                ValidatedTombstoneHistory::Generational { max_generation, .. } => {
                    Some(max_generation)
                }
                ValidatedTombstoneHistory::Empty | ValidatedTombstoneHistory::Legacy { .. } => None,
            };
            let current = supersession_tuple_conn(conn, &pubkey_hex)?;
            let roster = roster_entry_conn(conn, &pubkey_hex)?;
            let sticky_artifact_is_current =
                current
                    .as_ref()
                    .is_none_or(|(stored_generation, stored_enrollment_id)| {
                        supersession_generation > *stored_generation
                            || (supersession_generation == *stored_generation
                                && stored_enrollment_id.as_deref()
                                    == Some(reenrollment_enrollment_id))
                    });
            let sticky_requires_reset = reenrolled_after_tombstone
                && sticky_artifact_is_current
                && roster.as_ref().is_none_or(|entry| {
                    entry.reenrollment_enrollment_id.as_deref() != Some(reenrollment_enrollment_id)
                });
            let history_requires_reset = if let Some(maximum) = maximum {
                supersession_generation > maximum
                    && reenrollment_reset_required(
                        maximum,
                        current.as_ref(),
                        supersession_generation,
                        reenrollment_enrollment_id,
                    )
            } else {
                false
            };
            Ok(if sticky_requires_reset || history_requires_reset {
                RdvReenrollmentResetRequirement::Required
            } else {
                RdvReenrollmentResetRequirement::NotRequired
            })
        })
    }

    fn rdv_tombstone_rows(
        &self,
        pubkey: PublicKey,
    ) -> Result<Vec<(LocalTombstoneRecord, Option<String>)>, StoreError> {
        let rows = self.store.with_conn(|conn| {
            let mut statement = conn.prepare(
                "SELECT record_json, supersession_generation
                 FROM rdv_tombstones
                 WHERE x25519_pubkey_hex = ?1
                 ORDER BY row_id ASC",
            )?;
            let rows = statement
                .query_map(rusqlite::params![pubkey.to_hex()], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>();
            rows
        })?;
        rows.into_iter()
            .map(|(raw, column_generation)| {
                let record: LocalTombstoneRecord = serde_json::from_str(&raw).map_err(|error| {
                    StoreError::Backend(format!("tombstone deserialization: {error}"))
                })?;
                let record_generation = record
                    .supersession_generation
                    .as_ref()
                    .map(|value| value.as_str());
                if record_generation != column_generation.as_deref() {
                    return Err(StoreError::Backend(
                        "tombstone supersession metadata disagrees with its durable column".into(),
                    ));
                }
                Ok((record, column_generation))
            })
            .collect()
    }

    /// The single durable supersession predicate. Legacy or malformed history
    /// is represented by a permanent fail-closed summary marker. An absent or
    /// stale summary opens admission only when the append-only history and its
    /// durable revision are also absent; every other inconsistency remains banned.
    pub fn rdv_is_tombstoned(&self, pubkey: PublicKey) -> Result<bool, StoreError> {
        self.store
            .with_conn(|conn| rdv_is_tombstoned_conn(conn, &pubkey.to_hex()))
    }

    /// Persist a supersession watermark from a verified authoritative registry
    /// row.  Equal-generation updates are replay/idempotency checks; server_seq
    /// never participates in generation ordering.
    pub fn rdv_record_supersession(
        &self,
        pubkey: PublicKey,
        superseded_through_generation: u64,
        reenrollment_enrollment_id: &str,
        authoritative_server_seq: u64,
    ) -> Result<bool, StoreError> {
        if reenrollment_enrollment_id.is_empty() {
            return Err(StoreError::Backend(
                "authoritative supersession enrollment_id is empty".into(),
            ));
        }
        with_write_transaction(self, |tx| {
            upsert_supersession_tx(
                tx,
                &pubkey.to_hex(),
                superseded_through_generation,
                reenrollment_enrollment_id,
                authoritative_server_seq,
            )
        })
    }

    /// Read the persisted supersession watermark used by roster pairing.
    pub fn rdv_supersession_for(
        &self,
        pubkey: PublicKey,
    ) -> Result<Option<RdvSupersessionState>, StoreError> {
        #[cfg(any(test, feature = "fault-hooks"))]
        if self.fault_hooks.fail(FaultPoint::RdvSupersessionRead) {
            return Err(StoreError::Backend(
                "fault injected before rdv supersession read".to_string(),
            ));
        }
        let row = self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT superseded_through_generation, reenrollment_enrollment_id,
                        authoritative_server_seq
                 FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                rusqlite::params![pubkey.to_hex()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
        })?;
        row.map(|(generation, enrollment_id, server_seq)| {
            Ok(RdvSupersessionState {
                pubkey,
                superseded_through_generation: parse_sql_u64(
                    &generation,
                    "superseded_through_generation",
                )?,
                reenrollment_enrollment_id: enrollment_id,
                authoritative_server_seq: parse_sql_u64(&server_seq, "authoritative_server_seq")?,
            })
        })
        .transpose()
    }

    /// Compare-and-clear the durable supersession watermark.  The write is
    /// serialized with tombstone publication by the same immediate transaction;
    /// a tombstone at a newer generation therefore always wins.
    pub fn clear_tombstone(
        &self,
        pubkey: PublicKey,
        authoritative_supersession_generation: u64,
        authoritative_server_seq: u64,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let tombstone_rows = load_tombstone_sql_rows(tx, &pubkey.to_hex())?;
            let mut latest = None;
            for (record_json, column_generation) in tombstone_rows {
                let record: LocalTombstoneRecord =
                    serde_json::from_str(&record_json).map_err(|error| {
                        counter_error(&format!("tombstone deserialization: {error}"))
                    })?;
                if record_generation_text(&record) != column_generation.as_deref() {
                    return Err(counter_error(
                        "tombstone supersession metadata disagrees with its durable column",
                    ));
                }
                let Some(value) = record.supersession_generation else {
                    return Ok(false);
                };
                let value = value.parse_u64().map_err(|error| {
                    counter_error(&format!(
                        "tombstone supersession generation is invalid: {error}"
                    ))
                })?;
                latest = Some(latest.map_or(value, |current: u64| current.max(value)));
            }
            if latest.is_some_and(|value| value >= authoritative_supersession_generation) {
                return Ok(false);
            }
            let current: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT superseded_through_generation, reenrollment_enrollment_id,
                            authoritative_server_seq
                     FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![pubkey.to_hex()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((current_generation, _, _)) = current.as_ref() {
                let current_generation =
                    parse_sql_u64(current_generation, "supersession generation")
                        .map_err(|error| counter_error(&error.to_string()))?;
                if current_generation >= authoritative_supersession_generation {
                    return Ok(false);
                }
            }
            let enrollment_id = if let Some((_, enrollment_id, _)) = current.as_ref() {
                enrollment_id.clone()
            } else {
                let Some(enrollment_id) = latest_tombstone_enrollment(tx, &pubkey.to_hex())? else {
                    return Ok(false);
                };
                enrollment_id
            };
            upsert_supersession_tx(
                tx,
                &pubkey.to_hex(),
                authoritative_supersession_generation,
                &enrollment_id,
                authoritative_server_seq,
            )
        })
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    pub fn fault_hooks(&self) -> &FaultHooks {
        &self.fault_hooks
    }

    #[cfg(test)]
    pub(crate) fn durable_transaction_commit_count(&self) -> usize {
        self.durable_transaction_commits.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn audit_prune_target_selection_count(&self) -> usize {
        self.audit_prune_target_selections.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn ledger_row_reachable_stamps(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
    ) -> Result<(u64, Option<u64>), StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT admitted_reachable_ms, recorded_reachable_ms
                 FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                |row| {
                    Ok((
                        nonnegative_i64(row.get(0)?, "admitted_reachable_ms")?,
                        row.get::<_, Option<i64>>(1)?
                            .map(|value| nonnegative_i64(value, "recorded_reachable_ms"))
                            .transpose()?,
                    ))
                },
            )
        })
    }

    /// Mint the next effect seq (monotonic per incarnation, across all peers).
    pub fn next_seq(&self) -> Result<u64, StoreError> {
        self.mint(&self.seq, "seq")
    }

    /// Mint the next catalog generation (fed-wire §7.1 — persisted so a
    /// restart under the same incarnation never re-issues low generations).
    pub fn next_catalog_generation(&self) -> Result<u64, StoreError> {
        self.mint(&self.generation, "catalog_generation")
    }

    fn mint(&self, counter: &Mutex<CounterState>, name: &str) -> Result<u64, StoreError> {
        let mut state = counter.lock().unwrap_or_else(|p| p.into_inner());
        if state.next > MAX_SAFE_INT {
            return Err(StoreError::Backend(format!(
                "counter '{name}' reached the fed-wire safe-integer ceiling"
            )));
        }
        if state.next >= state.reserved {
            // `reserved` is an exclusive high-water, so MAX_SAFE_INT + 1 permits
            // minting MAX_SAFE_INT itself without ever exposing the larger value.
            let reservation_limit = MAX_SAFE_INT + 1;
            let new_reserved = state
                .reserved
                .checked_add(BLOCK)
                .ok_or_else(|| StoreError::Backend("counter overflow".to_string()))?
                .min(reservation_limit);
            if new_reserved <= state.reserved {
                return Err(StoreError::Backend(format!(
                    "counter '{name}' reached the fed-wire safe-integer ceiling"
                )));
            }
            self.store.with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_counters (name, reserved) VALUES (?1, ?2)
                     ON CONFLICT(name) DO UPDATE SET reserved = excluded.reserved",
                    rusqlite::params![name, new_reserved as i64],
                )?;
                Ok(())
            })?;
            state.reserved = new_reserved;
        }
        let minted = state.next;
        state.next += 1;
        Ok(minted)
    }

    /// Register the optional process-global wake callback. The callback is
    /// deliberately separate from the append transaction: a lost signal is
    /// recovered by the worker's periodic poll, and signaling must never make
    /// a successful append fail.
    pub fn register_audit_prune_wake(&self, wake: impl Fn() + Send + Sync + 'static) {
        *self
            .audit_prune_wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(wake));
    }

    fn notify_audit_prune_wake(&self) {
        let wake = self
            .audit_prune_wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(wake) = wake else {
            return;
        };
        // The database commit has already succeeded. A faulty optional
        // notifier must remain observational only, never turn that append into
        // an application-visible error.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wake()));
    }

    /// Append an audit row, chaining its hash to the previous row's.
    pub fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        let result = with_audit_write_transaction(self, |transaction| {
            let prev_hash = audit_predecessor_hash(transaction)?;
            let row_hash = hash_row(&prev_hash, event, AUDIT_HASH_VERSION);
            transaction.execute(
                "INSERT INTO fed_audit
                 (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                  decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                rusqlite::params![
                    event.ts_unix_ms as i64,
                    event.peer_fingerprint,
                    event.incarnation,
                    event.seq as i64,
                    event.module,
                    event.tool,
                    event.decision,
                    event.outcome,
                    event.duration_ms.map(|d| d as i64),
                    event.detail,
                    prev_hash,
                    row_hash,
                    AUDIT_HASH_VERSION,
                ],
            )?;
            Ok(())
        });
        if result.is_ok() {
            self.notify_audit_prune_wake();
        }
        result
    }

    /// Append audit rows in order with one durable commit.
    pub fn append_audit_batch(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        if events.is_empty() {
            return Ok(());
        }
        let result = with_write_transaction(self, |transaction| {
            let mut prev_hash = audit_predecessor_hash(transaction)?;
            for event in events {
                let row_hash = hash_row(&prev_hash, event, AUDIT_HASH_VERSION);
                transaction.execute(
                    "INSERT INTO fed_audit
                     (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                      decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        event.ts_unix_ms as i64,
                        event.peer_fingerprint,
                        event.incarnation,
                        event.seq as i64,
                        event.module,
                        event.tool,
                        event.decision,
                        event.outcome,
                        event.duration_ms.map(|duration| duration as i64),
                        event.detail,
                        prev_hash,
                        row_hash,
                        AUDIT_HASH_VERSION,
                    ],
                )?;
                prev_hash = row_hash;
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self.fault_hooks.fail(FaultPoint::BeforeAuditBatchCommit) {
                return Err(fault_error(FaultPoint::BeforeAuditBatchCommit));
            }
            Ok(())
        });
        if result.is_ok() {
            self.notify_audit_prune_wake();
        }
        result
    }

    /// Verify the retained audit chain from one consistent checkpoint snapshot.
    /// Retention prunes an old prefix; the checkpoint seals that prefix so the
    /// first retained row can still be verified against its predecessor.
    pub fn verify_audit_chain(&self) -> Result<AuditChainState, StoreError> {
        self.store.with_conn(|conn| {
            // The store mutex serializes this connection today; the explicit
            // deferred transaction keeps the seal and retained-row walk on one
            // snapshot if the store later grows additional connections.
            let transaction =
                rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Deferred)?;
            let checkpoint: Option<(i64, String)> = transaction
                .query_row(
                    "SELECT sealed_row_id, sealed_row_hash
                     FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, audit_checkpoint_hash(row, 1)?)),
                )
                .optional()?;

            let orphan_row_id = if let Some((sealed_row_id, _)) = checkpoint.as_ref() {
                transaction
                    .query_row(
                        "SELECT row_id FROM fed_audit
                         WHERE row_id <= ?1 ORDER BY row_id ASC LIMIT 1",
                        rusqlite::params![sealed_row_id],
                        |row| row.get(0),
                    )
                    .optional()?
            } else {
                None
            };

            let mut broken_at = orphan_row_id;
            let mut saw_retained_row = false;
            if broken_at.is_none() {
                let (saw_rows, first_broken) = verify_audit_rows(
                    &transaction,
                    checkpoint.as_ref().map(|(sealed_row_id, _)| *sealed_row_id),
                    checkpoint
                        .as_ref()
                        .map(|(_, sealed_row_hash)| sealed_row_hash.clone())
                        .unwrap_or_else(|| GENESIS_HASH.to_string()),
                )?;
                saw_retained_row = saw_rows;
                broken_at = first_broken;
            }

            let state = match broken_at {
                Some(row_id) => AuditChainState::BrokenAt { row_id },
                None if checkpoint.is_some() && !saw_retained_row => {
                    AuditChainState::CheckpointOnly
                }
                None if checkpoint.is_none() && !saw_retained_row => AuditChainState::Empty,
                None => AuditChainState::Intact,
            };
            transaction.commit()?;
            Ok(state)
        })
    }

    /// Audit row count (observability/test helper).
    ///
    /// This derives an exact count from the row-id endpoints while `row_id`
    /// remains contiguous: `INTEGER PRIMARY KEY AUTOINCREMENT` makes appends
    /// strictly monotonic and never reuses values, and the only production
    /// delete (`fed_audit_prune_batch`) removes `row_id <= K_batch`, a prefix.
    /// A future non-prefix production delete must change this implementation,
    /// because it would make the endpoint subtraction over-count.
    ///
    /// Keep these as two statements. SQLite optimizes a lone `MIN` or `MAX`
    /// endpoint lookup, but `MAX(row_id) - MIN(row_id) + 1` in one statement
    /// scans: on the 495,834-row live store that took 15.3 ms, versus 0.0126 ms
    /// for these lookups together and 4.953 ms for `COUNT(*)`.
    pub fn audit_len(&self) -> Result<u64, StoreError> {
        self.store.with_conn(|conn| {
            let min_row_id: Option<i64> =
                conn.query_row("SELECT MIN(row_id) FROM fed_audit", [], |row| row.get(0))?;
            let max_row_id: Option<i64> =
                conn.query_row("SELECT MAX(row_id) FROM fed_audit", [], |row| row.get(0))?;

            Ok(match (min_row_id, max_row_id) {
                (Some(min_row_id), Some(max_row_id)) => (max_row_id - min_row_id + 1) as u64,
                (None, None) => 0,
                // A disagreement would mean the table emptied between the two
                // statements. `with_conn` holds the connection mutex across both
                // and the store lease admits a single writer, so nothing reaches
                // this arm today. It falls back to the honest count rather than
                // panicking: this is an observability helper read by a background
                // worker, and aborting the retention task to report a row count
                // would trade a wrong number for a stopped pruner.
                _ => conn.query_row("SELECT COUNT(*) FROM fed_audit", [], |row| {
                    row.get::<_, i64>(0).map(|count| count as u64)
                })?,
            })
        })
    }

    /// Run ONE bounded retention-prune batch against `fed_audit`.
    ///
    /// Retention prunes the oldest audit rows in bounded batches; the
    /// checkpoint seals the pruned prefix so the retained suffix stays a
    /// verifiable hash chain. This is the store-level primitive the retention
    /// worker calls; it is fail-open by construction (a plain store method
    /// returning `Result`, never joined to a ledger or append transaction).
    ///
    /// A new drain cycle passes `None` for `continuation_target`. Its first
    /// immediate transaction computes two logical prune targets and returns both
    /// components. Later batches pass them back, avoiding the `COUNT` and
    /// cap-boundary scan until the target is exhausted. If wall clock moves
    /// backward, only the age component is selected again against the lower
    /// cutoff; the positional cap component remains carried:
    ///
    /// - `K_age` (age target): the greatest existing row strictly below the
    ///   earliest within-window row (`ts_unix_ms >= cutoff`). A within-window
    ///   row is never age-eligible; over-retaining an older-`ts` row that lands
    ///   after a within-window row by position is safe.
    /// - `K_cap` (size target): when the table exceeds `max_rows`, the oldest
    ///   existing row such that pruning `<= K_cap` would leave `low_water` rows.
    ///   Under cap pressure this MAY prune rows still inside the age window —
    ///   bounding disk wins over holding the full window.
    /// - `K_target = max(K_age, K_cap)` (NULL-tolerant: a mixed NULL/non-NULL
    ///   pair selects the non-NULL; both NULL is a no-op).
    /// - `K_batch` = the greatest existing `row_id` among the oldest `batch_rows`
    ///   rows with `row_id <= K_target`. The `DELETE` is bounded to `<=
    ///   batch_rows` by construction.
    ///
    /// The boundary row's `row_hash` is read BEFORE the delete (the boundary
    /// row itself is removed), then the delete and the checkpoint UPSERT
    /// co-commit. A stale/duplicate batch whose boundary is not strictly past
    /// the current seal is a no-op (monotonic-seal guard). Zero rows deleted
    /// skips the UPSERT entirely.
    pub fn fed_audit_prune_batch(
        &self,
        cutoff_unix_ms: i64,
        max_rows: u64,
        low_water: u64,
        batch_rows: u64,
        continuation_target: Option<AuditPruneContinuation>,
    ) -> Result<AuditPruneOutcome, StoreError> {
        // A zero batch size cannot make progress and would loop forever in a
        // self-rescheduling worker, so reject it loudly rather than no-op.
        // debug_assert catches it in tests; the Err guards release builds.
        debug_assert!(
            batch_rows > 0,
            "fed_audit_prune_batch: batch_rows must be > 0"
        );
        if batch_rows == 0 {
            return Err(StoreError::Backend(
                "fed_audit_prune_batch: batch_rows must be > 0".to_string(),
            ));
        }
        let batch_rows_i64 = decimal_sql_value(batch_rows, "batch_rows")?;
        let max_rows_i64 = decimal_sql_value(max_rows, "max_rows")?;
        let low_water_i64 = decimal_sql_value(low_water, "low_water")?;

        let mut chain_broken = None;
        with_audit_write_transaction(self, |transaction| {
            let mut continuation_target = if let Some(target) = continuation_target {
                target
            } else {
                #[cfg(test)]
                self.audit_prune_target_selections
                    .fetch_add(1, Ordering::SeqCst);

                // --- K_age: greatest existing row strictly below the earliest
                // within-window row. The COALESCE shape covers every case:
                //   empty table            -> no row -> None
                //   all within window      -> min_in = first row -> row_id < first empty -> None
                //   none within window     -> min_in NULL -> row_id < MAX+1 -> newest row
                //   gap before min_in      -> DESC LIMIT 1 picks the greatest existing
                //                            row below the gap, never the hole.
                let k_age: Option<i64> = transaction
                    .query_row(
                        AUDIT_K_AGE_QUERY,
                        rusqlite::params![cutoff_unix_ms],
                        |row| row.get(0),
                    )
                    .optional()?;

                // --- K_cap: when the table exceeds max_rows, the oldest
                // existing row such that pruning <= K_cap leaves low_water
                // rows. This target-selection COUNT/OFFSET runs only for the
                // first batch in a drain cycle.
                let count: i64 =
                    transaction
                        .query_row("SELECT COUNT(*) FROM fed_audit", [], |row| row.get(0))?;
                let k_cap: Option<i64> = if count > max_rows_i64 && count > low_water_i64 {
                    let offset = count - low_water_i64 - 1;
                    transaction
                        .query_row(
                            "SELECT row_id FROM fed_audit
                              ORDER BY row_id ASC
                              LIMIT 1 OFFSET ?1",
                            rusqlite::params![offset],
                            |row| row.get(0),
                        )
                        .optional()?
                } else {
                    None
                };

                AuditPruneContinuation {
                    age_target_row_id: k_age,
                    age_cutoff_unix_ms: cutoff_unix_ms,
                    cap_target_row_id: k_cap,
                }
            };

            // An age target is a claim about wall clock. A lower cutoff means
            // previously old rows can be inside the retention window again, so
            // select only that component again. The cap target is a row-count
            // boundary and must keep draining even after the table falls below
            // max_rows.
            if cutoff_unix_ms < continuation_target.age_cutoff_unix_ms {
                #[cfg(test)]
                self.audit_prune_target_selections
                    .fetch_add(1, Ordering::SeqCst);
                continuation_target.age_target_row_id = transaction
                    .query_row(
                        AUDIT_K_AGE_QUERY,
                        rusqlite::params![cutoff_unix_ms],
                        |row| row.get(0),
                    )
                    .optional()?;
                continuation_target.age_cutoff_unix_ms = cutoff_unix_ms;
            }

            // --- K_target = NULL-tolerant max. Both NULL -> no work,
            // without touching the checkpoint.
            let Some(k_target) = continuation_target.target_row_id() else {
                return Ok(AuditPruneOutcome {
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: None,
                    target_exhausted: true,
                });
            };

            // --- K_batch: select at most one extra eligible row beyond the
            // bounded batch. The extra row tells us whether the carried target
            // remains without a post-delete prefix COUNT. NULL means no
            // eligible rows remain, including a target row removed by another
            // pruner between cycles.
            let selection_rows_i64 = batch_rows_i64.saturating_add(1);
            let (k_batch, target_has_more): (Option<i64>, bool) = transaction.query_row(
                "WITH candidates AS MATERIALIZED (
                    SELECT row_id FROM fed_audit
                     WHERE row_id <= ?1
                     ORDER BY row_id ASC
                     LIMIT ?2
                 )
                 SELECT (
                            SELECT MAX(row_id) FROM (
                                SELECT row_id FROM candidates
                                 ORDER BY row_id ASC
                                 LIMIT ?3
                            )
                        ),
                        EXISTS(
                            SELECT 1 FROM candidates
                             ORDER BY row_id ASC
                             LIMIT 1 OFFSET ?3
                        )",
                rusqlite::params![k_target, selection_rows_i64, batch_rows_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let Some(k_batch) = k_batch else {
                return Ok(AuditPruneOutcome {
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            };

            // --- Monotonic-seal guard: a checkpoint already sealed at or past
            // this batch's boundary means this is a stale duplicate (a racing
            // pruner already advanced the seal). No-op without deleting.
            let current_seal: Option<i64> = transaction
                .query_row(
                    "SELECT sealed_row_id FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            if current_seal.is_some_and(|sealed| sealed >= k_batch) {
                return Ok(AuditPruneOutcome {
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            }

            let checkpoint: Option<(i64, String)> = transaction
                .query_row(
                    "SELECT sealed_row_id, sealed_row_hash FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, audit_checkpoint_hash(row, 1)?)),
                )
                .optional()?;
            // This transaction deletes the oldest audit rows and stores the hash
            // of the last deleted row as the new checkpoint, so later readers
            // trust the chain from that hash onward. Verify the rows about to be
            // deleted first: sealing a checkpoint over a broken prefix would
            // erase the evidence and make the break invisible.
            let (_, broken_at) = verify_audit_rows_through(
                transaction,
                checkpoint.as_ref().map(|(id, _)| *id),
                checkpoint
                    .as_ref()
                    .map(|(_, hash)| hash.clone())
                    .unwrap_or_else(|| GENESIS_HASH.to_string()),
                Some(k_batch),
            )?;
            if let Some(row_id) = broken_at {
                chain_broken = Some(row_id);
                return Err(rusqlite::Error::InvalidParameterName(
                    "audit_chain_broken".into(),
                ));
            }

            // --- Read the boundary row's hash BEFORE the delete: the boundary
            // row itself is deleted, so its hash must be captured now to seal
            // the checkpoint. K_batch is a real existing row by construction.
            let k_batch_hash: String = transaction.query_row(
                "SELECT row_hash FROM fed_audit WHERE row_id = ?1",
                rusqlite::params![k_batch],
                |row| row.get(0),
            )?;

            // --- Bounded prefix delete: <= batch_rows rows by construction.
            let deleted = transaction.execute(
                "DELETE FROM fed_audit WHERE row_id <= ?1",
                rusqlite::params![k_batch],
            )? as u64;

            // Skip the checkpoint UPSERT entirely when nothing was deleted (a
            // guard: advancing the seal without a real boundary row would
            // anchor the chain to a non-existent predecessor).
            if deleted == 0 {
                return Ok(AuditPruneOutcome {
                    deleted_rows: 0,
                    sealed_row_id: None,
                    continuation_target: Some(continuation_target),
                    target_exhausted: true,
                });
            }

            // Crash-atomicity fault hook: arming this point between the DELETE
            // and the UPSERT makes the transaction fail, so rollback leaves the
            // rows and checkpoint exactly as before — the co-commit invariant.
            #[cfg(any(test, feature = "fault-hooks"))]
            if self
                .fault_hooks
                .fail(FaultPoint::BeforeAuditPruneCheckpointUpsert)
            {
                return Err(fault_error(FaultPoint::BeforeAuditPruneCheckpointUpsert));
            }

            // --- Checkpoint UPSERT (co-commit with the delete). Read the prior
            // pruned_rows in this same transaction so the cumulative count
            // advances atomically with the seal (0 when no prior checkpoint).
            let prior_pruned: i64 = transaction.query_row(
                "SELECT COALESCE((SELECT pruned_rows FROM fed_audit_checkpoint WHERE id = 1), 0)",
                [],
                |row| row.get(0),
            )?;
            let new_pruned = prior_pruned.checked_add(deleted as i64).ok_or_else(|| {
                rusqlite::Error::ToSqlConversionFailure(
                    "pruned_rows cumulative count overflow".into(),
                )
            })?;
            transaction.execute(
                "INSERT INTO fed_audit_checkpoint
                    (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    sealed_row_id = excluded.sealed_row_id,
                    sealed_row_hash = excluded.sealed_row_hash,
                    sealed_at_unix_ms = excluded.sealed_at_unix_ms,
                    pruned_rows = excluded.pruned_rows",
                rusqlite::params![
                    k_batch,
                    k_batch_hash.as_bytes(),
                    now_unix_ms() as i64,
                    new_pruned,
                ],
            )?;

            Ok(AuditPruneOutcome {
                deleted_rows: deleted,
                sealed_row_id: Some(k_batch),
                continuation_target: Some(continuation_target),
                target_exhausted: !target_has_more,
            })
        })
        .map_err(|error| match chain_broken {
            Some(row_id) => StoreError::Backend(format!("audit_chain_broken at row_id {row_id}")),
            None => error,
        })
    }

    /// Rowid-B-tree existence check: does any existing row sit older-by-position
    /// than the age boundary (i.e. is there still an age-eligible prefix to
    /// drain)? This check reuses the age-boundary query shape (`K_age`) with
    /// `LIMIT 1`, returning true when a row remains before the boundary so the
    /// retention worker can schedule another drain. SQLite resolves it from
    /// `fed_audit`'s rowid B-tree, so it is cheap because the age boundary is
    /// found by position rather than by a timestamp scan. It measured 0.006 ms
    /// on a 375,961-row production-shaped table; no timestamp index is warranted.
    pub fn fed_audit_age_prefix_remains(&self, cutoff_unix_ms: i64) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let exists: Option<i64> = conn
                .query_row(
                    AUDIT_AGE_PREFIX_REMAINS_QUERY,
                    rusqlite::params![cutoff_unix_ms],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(exists.is_some())
        })
    }

    /// Insert the durable origin intent before the first network write.
    ///
    /// The peer identity facts come from the live negotiated session and share
    /// the same commit as the intent, making later miss classification durable.
    pub fn send_log_intent(
        &self,
        peer_fp: &str,
        peer_incarnation: &str,
        peer_ledger_epoch: &str,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        let created_ms = now_unix_ms();
        let result = self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO send_log
                 (incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                  state, module, name, mutating, outcome_kind, outcome_body,
                  created_ms, settled_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'intent', ?6, ?7, 1, NULL, NULL, ?8, NULL)",
                rusqlite::params![
                    effect.incarnation,
                    effect.seq as i64,
                    peer_fp,
                    peer_incarnation,
                    peer_ledger_epoch,
                    module,
                    name,
                    created_ms as i64,
                ],
            )?;
            Ok(())
        });
        #[cfg(test)]
        if result.is_ok() {
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        }
        result
    }

    /// Seed the legacy pre-r6 in-process claim marker for compatibility tests.
    #[cfg(test)]
    pub(crate) fn seed_legacy_sent(&self, effect: &EffectRef) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log SET state = 'sent'
                 WHERE incarnation = ?1 AND seq = ?2 AND state = 'intent'",
                rusqlite::params![effect.incarnation, effect.seq as i64],
            )?;
            if changed == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
    }

    /// Durably settle a recorded outcome without overwriting another winner.
    ///
    /// Duplicate settlements compare `outcome_kind` + BLAKE3 `body_digest` (not
    /// the full body), so a later body-compaction pass cannot turn an identical
    /// retry into a false conflict. A row whose stored digest is NULL first gets
    /// its digest computed and saved by a separate guarded UPDATE; the
    /// settlement itself is one atomic UPDATE.
    pub fn send_log_settle(
        &self,
        effect: &EffectRef,
        outcome_kind: &str,
        outcome_body: &[u8],
    ) -> Result<SettlementTransition, StoreError> {
        let settled_ms = now_unix_ms();
        let incoming_digest = send_log_body_digest(outcome_body);
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log
                 SET state = 'recorded', outcome_kind = ?3, outcome_body = ?4,
                     settled_ms = ?5, body_digest = ?6, body_compacted = 0
                 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                rusqlite::params![
                    effect.incarnation,
                    effect.seq as i64,
                    outcome_kind,
                    outcome_body,
                    settled_ms as i64,
                    incoming_digest.as_slice(),
                ],
            )?;
            if changed == 1 {
                #[cfg(test)]
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
                return Ok(SettlementTransition::Applied);
            }
            let Some(mut row) = send_log_get_conn(conn, effect)? else {
                return Ok(SettlementTransition::Conflict);
            };
            if row.state != "recorded" {
                return Ok(SettlementTransition::Conflict);
            }
            if row.outcome_kind.as_deref() != Some(outcome_kind) {
                return Ok(SettlementTransition::Conflict);
            }

            #[cfg(test)]
            let changes_before = conn.total_changes();
            let stored_digest = match resolve_stored_body_digest(conn, effect, &row)? {
                Some(digest) => digest,
                None => return Ok(SettlementTransition::Conflict),
            };
            #[cfg(test)]
            if conn.total_changes() > changes_before {
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
            }
            row.body_digest = Some(stored_digest.to_vec());

            // Digest equality is the settlement identity after record time.
            // Comparing full bodies here would false-conflict compacted rows.
            if stored_digest == incoming_digest {
                Ok(SettlementTransition::AlreadyTerminal(Box::new(row)))
            } else {
                Ok(SettlementTransition::Conflict)
            }
        })
    }

    /// Durably settle a recovery state without overwriting another winner.
    pub fn send_log_settle_state(
        &self,
        effect: &EffectRef,
        state: &str,
    ) -> Result<SettlementTransition, StoreError> {
        if !matches!(state, "not_sent" | "ambiguous") {
            return Err(StoreError::Backend(
                "send-log recovery state must be not_sent or ambiguous".into(),
            ));
        }
        let settled_ms = now_unix_ms();
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log
                 SET state = ?3, outcome_kind = NULL, outcome_body = NULL, settled_ms = ?4
                 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                rusqlite::params![
                    effect.incarnation,
                    effect.seq as i64,
                    state,
                    settled_ms as i64,
                ],
            )?;
            if changed == 1 {
                #[cfg(test)]
                self.durable_transaction_commits
                    .fetch_add(1, Ordering::SeqCst);
                return Ok(SettlementTransition::Applied);
            }
            let Some(row) = send_log_get_conn(conn, effect)? else {
                return Ok(SettlementTransition::Conflict);
            };
            if row.state == state {
                Ok(SettlementTransition::AlreadyTerminal(Box::new(row)))
            } else {
                Ok(SettlementTransition::Conflict)
            }
        })
    }

    /// Non-terminal rows (`intent` or `sent`) consumed by the recovery slice.
    pub fn send_log_unsettled(&self) -> Result<Vec<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                         state, module, name, mutating, outcome_kind, outcome_body,
                         created_ms, settled_ms, body_compacted, body_digest
                  FROM send_log
                 WHERE state IN ('intent', 'sent')
                 ORDER BY peer_fp ASC, incarnation ASC, seq ASC",
            )?;
            let rows = stmt
                .query_map([], row_to_send_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Non-terminal rows for one destination peer, oldest first.
    pub fn send_log_unsettled_for_peer(
        &self,
        peer_fp: &str,
    ) -> Result<Vec<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                         state, module, name, mutating, outcome_kind, outcome_body,
                         created_ms, settled_ms, body_compacted, body_digest
                  FROM send_log
                 WHERE peer_fp = ?1 AND state IN ('intent', 'sent')
                 ORDER BY seq ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp], row_to_send_log)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Read the durable state needed to rebuild in-memory origin capacity.
    ///
    /// Callers do this before opening admission; pre-admission itself must read
    /// only its in-memory mirror while holding the authority lock.
    pub fn send_log_capacity_snapshot(
        &self,
        peer_fp: &str,
    ) -> Result<SendLogCapacitySnapshot, StoreError> {
        self.store.with_conn(|conn| {
            let recorded_body_bytes = conn.query_row(
                SEND_LOG_RECORDED_BODY_BYTES_QUERY,
                rusqlite::params![peer_fp],
                |row| nonnegative_i64(row.get(0)?, "send-log recorded body bytes"),
            )?;
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq
                   FROM send_log
                  WHERE peer_fp = ?1 AND state IN ('intent', 'sent')
                  ORDER BY seq ASC",
            )?;
            let unsettled_effects = stmt
                .query_map(rusqlite::params![peer_fp], |row| {
                    Ok(EffectRef {
                        incarnation: row.get(0)?,
                        seq: nonnegative_i64(row.get(1)?, "send-log unsettled sequence")?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(SendLogCapacitySnapshot {
                recorded_body_bytes,
                unsettled_effects,
            })
        })
    }

    pub fn send_log_get(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| send_log_get_conn(conn, effect))
    }

    /// Highest destination-scoped settled mutating seq for the peer.
    ///
    /// The sequence counter is global, so gaps for other peers are irrelevant.
    /// The two indexed seeks find the first unsettled row and its predecessor;
    /// later terminal rows cannot advance the watermark past that gap.
    pub fn send_log_settled_watermark(
        &self,
        peer_fp: &str,
    ) -> Result<Option<EffectRef>, StoreError> {
        self.store
            .with_conn(|conn| send_log_settled_watermark_conn(conn, peer_fp))
    }

    /// Epochs with age-eligible retained bodies for one origin peer.
    ///
    /// Rows without an epoch are deliberately skipped: no epoch-scoped fence can
    /// prove their retained bodies are safe to reclaim.
    pub fn send_log_compaction_epochs(&self, peer_fp: &str) -> Result<Vec<String>, StoreError> {
        let cutoff_ms = now_unix_ms().saturating_sub(BODY_RETENTION_FLOOR_MS);
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(SEND_LOG_COMPACTION_EPOCHS_QUERY)?;
            let epochs = stmt
                .query_map(rusqlite::params![peer_fp, cutoff_ms as i64], |row| {
                    row.get(0)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(epochs)
        })
    }

    /// Compact one bounded batch of old recorded bodies for an epoch.
    ///
    /// The caller holds the in-memory epoch fence while this transaction runs;
    /// this method intentionally owns no admission lock. The settled watermark is
    /// read in the same immediate transaction as candidate selection so a batch
    /// cannot pass an unsettled gap observed by a concurrent origin write.
    pub fn send_log_compact(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        batch_limit: usize,
    ) -> Result<SendLogCompaction, StoreError> {
        self.send_log_compact_with_byte_budget(
            peer_fp,
            peer_ledger_epoch,
            batch_limit,
            SEND_LOG_COMPACTION_BATCH_BYTES,
        )
    }

    fn send_log_compact_with_byte_budget(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        batch_limit: usize,
        byte_budget: u64,
    ) -> Result<SendLogCompaction, StoreError> {
        if batch_limit == 0 {
            return Ok(SendLogCompaction::default());
        }
        let cutoff_ms = now_unix_ms().saturating_sub(BODY_RETENTION_FLOOR_MS);
        let batch_limit = i64::try_from(batch_limit).unwrap_or(i64::MAX);
        // Keep normal transactions no smaller than one default-size body. The
        // first eligible row is always selected even when it exceeds this soft
        // cap, so a configured oversized body cannot be stranded forever.
        let byte_budget = byte_budget.max(DEFAULT_MAX_BODY_BYTES);
        with_write_transaction(self, |transaction| {
            let Some(watermark) = send_log_settled_watermark_conn(transaction, peer_fp)? else {
                return Ok(SendLogCompaction::default());
            };
            let available = {
                let mut stmt = transaction.prepare_cached(SEND_LOG_COMPACTION_CANDIDATES_QUERY)?;
                let available = stmt
                    .query_map(
                        rusqlite::params![
                            peer_fp,
                            peer_ledger_epoch,
                            cutoff_ms as i64,
                            watermark.seq as i64,
                            batch_limit,
                        ],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, i64>(1)?,
                                nonnegative_i64(row.get(2)?, "send-log outcome body length")?,
                                row.get::<_, Option<Vec<u8>>>(3)?,
                            ))
                        },
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                available
            };

            let mut candidates = Vec::with_capacity(available.len());
            let mut prefix_bytes = 0_u64;
            for candidate in available {
                let next_bytes =
                    checked_u64_add(prefix_bytes, candidate.2, "send-log compaction batch bytes")?;
                if !candidates.is_empty() && next_bytes > byte_budget {
                    break;
                }
                prefix_bytes = next_bytes;
                candidates.push(candidate);
            }

            for (incarnation, seq, body_len, stored_digest) in &candidates {
                let digest = match stored_digest {
                    Some(digest) if digest.len() == 32 => digest.clone(),
                    Some(_) => {
                        return Err(send_log_corruption(
                            "recorded body has a non-32-byte body_digest before compaction",
                        ));
                    }
                    None => {
                        // Only migrated rows can lack the digest recorded by
                        // send_log_settle. Materialize one such body at a time.
                        #[cfg(test)]
                        self.compaction_body_reads.fetch_add(1, Ordering::SeqCst);
                        let body = transaction.query_row(
                            "SELECT outcome_body FROM send_log
                             WHERE incarnation = ?1 AND seq = ?2
                               AND outcome_body IS NOT NULL",
                            rusqlite::params![incarnation, seq],
                            |row| row.get::<_, Vec<u8>>(0),
                        )?;
                        let materialized_len = u64::try_from(body.len()).map_err(|_| {
                            counter_error("send-log materialized body length does not fit u64")
                        })?;
                        if materialized_len != *body_len {
                            return Err(send_log_corruption(
                                "send-log outcome body length changed during compaction",
                            ));
                        }
                        send_log_body_digest(&body).to_vec()
                    }
                };
                transaction.execute(
                    "UPDATE send_log
                     SET outcome_body = NULL, body_compacted = 1, body_digest = ?3
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![incarnation, seq, digest],
                )?;
            }
            let released_body_bytes =
                candidates
                    .iter()
                    .try_fold(0_u64, |total, (_, _, body_len, _)| {
                        checked_u64_add(total, *body_len, "send-log compacted body bytes")
                    })?;
            Ok(SendLogCompaction {
                rows: candidates.len(),
                released_body_bytes,
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn age_send_log_settlement_for_test(
        &self,
        effect: &EffectRef,
        age_ms: u64,
    ) -> Result<(), StoreError> {
        let settled_ms = now_unix_ms().saturating_sub(age_ms) as i64;
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE send_log SET settled_ms = ?3 WHERE incarnation = ?1 AND seq = ?2",
                rusqlite::params![effect.incarnation, effect.seq as i64, settled_ms],
            )?;
            Ok(())
        })
    }

    pub fn send_log_has_unsettled_for_peer(&self, peer_fp: &str) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM send_log
                     WHERE peer_fp = ?1 AND state IN ('intent', 'sent')
                 )",
                rusqlite::params![peer_fp],
                |r| r.get::<_, i64>(0).map(|v| v != 0),
            )
        })
    }

    /// Whether this peer ledger epoch has any outcome-confirmed row.
    ///
    /// Activation needs only existence, so this query never projects a retained
    /// outcome body.
    pub fn send_log_has_recorded_for_epoch(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> Result<bool, StoreError> {
        #[cfg(test)]
        self.recorded_sentinel_existence_reads
            .fetch_add(1, Ordering::SeqCst);
        self.store.with_conn(|conn| {
            conn.query_row(
                SEND_LOG_HAS_RECORDED_FOR_EPOCH_QUERY,
                rusqlite::params![peer_fp, peer_ledger_epoch],
                |_| Ok(true),
            )
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                other => Err(other),
            })
        })
    }

    /// Identity of the highest outcome-confirmed row for this peer ledger epoch.
    ///
    /// Recovery uses this row only as an existence tripwire and effect-status
    /// key, so projecting the retained outcome body would be wasted work.
    pub fn send_log_recorded_sentinel_meta(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> Result<Option<(String, u64)>, StoreError> {
        #[cfg(test)]
        self.recorded_sentinel_metadata_reads
            .fetch_add(1, Ordering::SeqCst);
        self.store.with_conn(|conn| {
            conn.query_row(
                SEND_LOG_RECORDED_SENTINEL_META_QUERY,
                rusqlite::params![peer_fp, peer_ledger_epoch],
                |row| {
                    Ok((
                        row.get(0)?,
                        nonnegative_i64(row.get(1)?, "send-log sentinel sequence")?,
                    ))
                },
            )
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn send_log_sentinel_read_counts(&self) -> (usize, usize) {
        (
            self.recorded_sentinel_existence_reads
                .load(Ordering::SeqCst),
            self.recorded_sentinel_metadata_reads.load(Ordering::SeqCst),
        )
    }

    /// Append an epoch poison alarm. Poison history is intentionally never deleted.
    pub fn poison_peer_epoch(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
        reason: &str,
    ) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO peer_epoch_poison
                 (peer_fp, peer_ledger_epoch, poisoned_ms, reason)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![peer_fp, peer_ledger_epoch, now_unix_ms() as i64, reason],
            )?;
            Ok(())
        })?;
        self.poisoned_epochs
            .lock()
            .map_err(|_| {
                StoreError::Backend("epoch cache poisoned; durable poison retained".into())
            })?
            .insert((peer_fp.to_string(), peer_ledger_epoch.to_string()));
        Ok(())
    }

    pub fn is_peer_epoch_poisoned(&self, peer_fp: &str, peer_ledger_epoch: &str) -> bool {
        self.poisoned_epochs.lock().map_or(true, |epochs| {
            epochs.contains(&(peer_fp.to_string(), peer_ledger_epoch.to_string()))
        })
    }

    pub fn poisoned_peer_epochs(&self) -> Result<Vec<(String, String)>, StoreError> {
        self.poisoned_epochs
            .lock()
            .map(|epochs| epochs.iter().cloned().collect())
            .map_err(|_| StoreError::Backend("epoch cache poisoned; reload the store".into()))
    }

    /// Read one origin incarnation's serving-side ledger metadata.
    pub fn ledger_meta_get(
        &self,
        peer_fp: &str,
        incarnation: &str,
    ) -> Result<Option<LedgerMeta>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
                 FROM ledger_meta
                 WHERE peer_fp = ?1 AND incarnation = ?2",
                rusqlite::params![peer_fp, incarnation],
                row_to_ledger_meta,
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
    }

    /// Persist one origin incarnation's serving-side ledger metadata.
    pub fn ledger_meta_set(
        &self,
        peer_fp: &str,
        incarnation: &str,
        meta: &LedgerMeta,
    ) -> Result<(), StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            upsert_ledger_meta(conn, peer_fp, incarnation, meta)
        })
    }

    /// All known ledger incarnations for one peer, used by retention.
    pub fn ledger_meta_for_peer(&self, peer_fp: &str) -> Result<Vec<PeerLedgerMeta>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT peer_fp, incarnation, high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
                 FROM ledger_meta
                 WHERE peer_fp = ?1
                 ORDER BY incarnation ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp], |row| {
                    Ok(PeerLedgerMeta {
                        peer_fp: row.get(0)?,
                        incarnation: row.get(1)?,
                        meta: LedgerMeta {
                            high_water_seq: decode_seq_option(row.get::<_, i64>(2)?)?,
                            expired_floor_seq: decode_seq_option(row.get::<_, i64>(3)?)?,
                            confirmed_watermark_seq: decode_seq_option(row.get::<_, i64>(4)?)?,
                            reachable_time_ms: nonnegative_i64(row.get(5)?, "reachable_time_ms")?,
                        },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Exact admitted rows are serving-side orphans after a restart. They must
    /// remain queryable so recovery can answer `ledger_complete:false` honestly.
    pub fn ledger_orphans(
        &self,
        peer_fp: &str,
        incarnation: &str,
    ) -> Result<BTreeSet<u64>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND state = 'admitted'
                 ORDER BY seq ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![peer_fp, incarnation], |row| {
                    row.get::<_, i64>(0).map(|seq| seq as u64)
                })?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            Ok(rows)
        })
    }

    /// Queue an admitted row for release by the next existing ledger transaction.
    /// The key-only set makes repeated abandonment and an already-drained row no-ops.
    pub fn abandon_admitted(&self, peer_fp: &str, effect: &EffectRef) {
        self.orphan_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(LedgerKey {
                peer_fp: peer_fp.to_string(),
                incarnation: effect.incarnation.clone(),
                seq: effect.seq,
            });
    }

    /// True if this peer has any queued orphan releases awaiting drainage.
    /// O(log n) existence check over the peer-contiguous range (`LedgerKey`
    /// orders by `peer_fp` first), not a full scan.
    pub(crate) fn has_queued_orphan_releases(&self, peer_fp: &str) -> bool {
        let start = LedgerKey {
            peer_fp: peer_fp.to_string(),
            incarnation: String::new(),
            seq: 0,
        };
        self.orphan_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .range(start..)
            .next()
            .is_some_and(|key| key.peer_fp == peer_fp)
    }

    #[cfg(test)]
    pub(crate) fn queued_orphan_releases(&self, peer_fp: &str) -> usize {
        self.orphan_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|key| key.peer_fp == peer_fp)
            .count()
    }

    /// Classify, reserve an execution slot, and durably admit in one immediate
    /// transaction. Every non-Admit decision rolls back, including any orphan
    /// releases tentatively drained at the start of the transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn ledger_admit_typed(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        reservation_bytes: u64,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachable_delta_ms: u64,
        confirmed_watermark: Option<&EffectRef>,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<LedgerAdmitResult, StoreError> {
        let admitted_ms = now_unix_ms();
        let release_keys = self.pending_release_keys(peer_fp);
        let result = self.store.with_conn(|conn| {
            let transaction = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            drain_orphan_releases(self, &transaction, peer_fp, &release_keys)?;

            let exact: Option<LedgerRowState> = transaction
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let exact_present = exact.is_some();
            if let Some((state, kind, body, reservation)) = exact {
                let reservation = checked_nonnegative(reservation, "reservation_bytes")?;
                if state == "recorded" {
                    if reservation != 0 {
                        return Err(counter_error(
                            "recorded row retains a nonzero reservation_bytes value",
                        ));
                    }
                    let kind =
                        kind.ok_or_else(|| counter_error("recorded row has NULL outcome_kind"))?;
                    let body =
                        body.ok_or_else(|| counter_error("recorded row has NULL outcome_body"))?;
                    return Ok(LedgerAdmitResult {
                        decision: LedgerAdmitDecision::ReplayRecorded { kind, body },
                        committed: false,
                    });
                }
                if state != "admitted" || kind.is_some() || body.is_some() {
                    return Err(counter_error("malformed serving-ledger row"));
                }
            }

            let mut meta =
                query_ledger_meta(&transaction, peer_fp, &effect.incarnation)?.unwrap_or_default();
            if meta
                .expired_floor_seq
                .is_some_and(|floor| effect.seq <= floor)
            {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Expired,
                    committed: false,
                });
            }
            if exact_present
                || meta
                    .high_water_seq
                    .is_some_and(|high_water| effect.seq <= high_water)
            {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Fenced,
                    committed: false,
                });
            }

            let usage = query_usage_row(&transaction, peer_fp)?;
            if usage.is_none()
                && transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM dedup_ledger WHERE peer_fp = ?1)",
                    rusqlite::params![peer_fp],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(counter_error(
                    "dedup rows exist without ledger_peer_usage row",
                ));
            }
            let usage_exists = usage.is_some();
            let current = usage.unwrap_or_default();
            let quota_exempt = incarnation_is_quota_exempt(
                &transaction,
                peer_fp,
                &effect.incarnation,
                current.superseded_through_generation,
            )?;
            if !quota_exempt {
                let row_count = checked_nonnegative(current.row_count, "row_count")? as u64;
                let reserved =
                    checked_nonnegative(current.reserved_bytes, "reserved_bytes")? as u64;
                let settled = checked_nonnegative(current.settled_bytes, "settled_bytes")? as u64;
                let row_full = u128::from(row_count) + 1 > u128::from(max_rows_per_peer);
                let byte_full =
                    u128::from(reserved) + u128::from(settled) + u128::from(reservation_bytes)
                        > u128::from(max_bytes_per_peer);
                if row_full || byte_full {
                    return Ok(LedgerAdmitResult {
                        decision: LedgerAdmitDecision::LedgerFull {
                            reservation_driven: byte_full,
                        },
                        committed: false,
                    });
                }
            }
            if !try_acquire() {
                return Ok(LedgerAdmitResult {
                    decision: LedgerAdmitDecision::Busy,
                    committed: false,
                });
            }

            accrue_ledger_reachable_time(&transaction, peer_fp, reachable_delta_ms)?;
            meta =
                query_ledger_meta(&transaction, peer_fp, &effect.incarnation)?.unwrap_or_default();
            meta.high_water_seq = Some(
                meta.high_water_seq
                    .map_or(effect.seq, |high| high.max(effect.seq)),
            );
            if let Some(watermark) =
                confirmed_watermark.filter(|watermark| watermark.incarnation == effect.incarnation)
            {
                advance_confirmed_watermark(&mut meta, watermark);
            }
            let reservation_i64 = i64::try_from(reservation_bytes)
                .map_err(|_| counter_error("reservation_bytes does not fit sqlite INTEGER"))?;
            transaction.execute(
                "INSERT INTO dedup_ledger
                 (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                  recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes)
                 VALUES (?1, ?2, ?3, 'admitted', NULL, NULL, ?4, NULL, ?5, NULL, ?6)",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    effect.seq as i64,
                    admitted_ms as i64,
                    i64::try_from(meta.reachable_time_ms)
                        .map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
                    reservation_i64,
                ],
            )?;
            #[cfg(any(test, feature = "fault-hooks"))]
            if self
                .fault_hooks
                .fail(FaultPoint::AfterLedgerAdmitRowBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerAdmitRowBeforeCounter));
            }

            if !quota_exempt {
                let next_usage = LedgerUsageRow {
                    row_count: checked_counter_add(current.row_count, 1, "row_count")?,
                    reserved_bytes: checked_counter_add(
                        current.reserved_bytes,
                        reservation_bytes,
                        "reserved_bytes",
                    )?,
                    settled_bytes: checked_nonnegative(current.settled_bytes, "settled_bytes")?,
                    superseded_through_generation: current.superseded_through_generation,
                };
                if usage_exists {
                    update_usage_row(&transaction, peer_fp, next_usage)?;
                } else {
                    transaction.execute(
                        "INSERT INTO ledger_peer_usage
                         (peer_fp, row_count, reserved_bytes, settled_bytes,
                          superseded_through_generation)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        rusqlite::params![
                            peer_fp,
                            next_usage.row_count,
                            next_usage.reserved_bytes,
                            next_usage.settled_bytes,
                            next_usage.superseded_through_generation.to_string(),
                        ],
                    )?;
                }
            }
            upsert_ledger_meta(&transaction, peer_fp, &effect.incarnation, &meta)?;
            if let Some(watermark) =
                confirmed_watermark.filter(|watermark| watermark.incarnation != effect.incarnation)
            {
                let mut watermark_meta =
                    query_ledger_meta(&transaction, peer_fp, &watermark.incarnation)?
                        .unwrap_or_default();
                if advance_confirmed_watermark(&mut watermark_meta, watermark) {
                    upsert_ledger_meta(
                        &transaction,
                        peer_fp,
                        &watermark.incarnation,
                        &watermark_meta,
                    )?;
                }
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            transaction.commit()?;
            Ok(LedgerAdmitResult {
                decision: LedgerAdmitDecision::Admit,
                committed: true,
            })
        })?;
        if result.committed {
            self.acknowledge_releases(&release_keys);
            #[cfg(test)]
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(result)
    }

    /// Durable terminal outcome before the serving side can externalize it.
    pub fn ledger_record(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        kind: &str,
        body: &[u8],
        reachable_delta_ms: u64,
    ) -> Result<LedgerApplyResult, LedgerRecordError> {
        let recorded_ms = now_unix_ms();
        let release_keys = self.pending_release_keys(peer_fp);
        let mut state_error = None;
        let result = with_write_transaction(self, |conn| {
            drain_orphan_releases(self, conn, peer_fp, &release_keys)?;
            let row: Option<LedgerRowState> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body, reservation_bytes
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let Some((state, stored_kind, stored_body, reservation_bytes)) = row else {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            };
            let reservation = checked_nonnegative(reservation_bytes, "reservation_bytes")? as u64;

            if state == "recorded" {
                if reservation != 0 {
                    return Err(counter_error(
                        "recorded row retains a nonzero reservation_bytes value",
                    ));
                }
                let stored_kind = stored_kind
                    .ok_or_else(|| counter_error("recorded row has NULL outcome_kind"))?;
                let stored_body = stored_body
                    .ok_or_else(|| counter_error("recorded row has NULL outcome_body"))?;
                if stored_kind == kind && stored_body == body {
                    accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms)?;
                    #[cfg(any(test, feature = "fault-hooks"))]
                    if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                        return Err(fault_error(FaultPoint::BeforeLedgerCommit));
                    }
                    return Ok(if reachable_delta_ms > 0 {
                        LedgerApplyResult::Committed
                    } else {
                        LedgerApplyResult::Noop
                    });
                }
                state_error = Some(LedgerRecordError::Conflict);
                return Err(rusqlite::Error::InvalidQuery);
            }
            if state != "admitted" || stored_kind.is_some() || stored_body.is_some() {
                return Err(counter_error("malformed admitted serving-ledger row"));
            }
            if reservation == 0 {
                state_error = Some(LedgerRecordError::UnreservedOrphan);
                return Err(rusqlite::Error::InvalidQuery);
            }
            let actual = u64::try_from(body.len())
                .map_err(|_| counter_error("terminal body length does not fit u64"))?;
            if actual > reservation {
                state_error = Some(LedgerRecordError::ReservationExceeded {
                    reservation,
                    actual,
                });
                return Err(rusqlite::Error::InvalidQuery);
            }

            let usage = query_usage_row(conn, peer_fp)?
                .ok_or_else(|| counter_error("dedup row exists without ledger_peer_usage row"))?;
            let quota_exempt = incarnation_is_quota_exempt(
                conn,
                peer_fp,
                &effect.incarnation,
                usage.superseded_through_generation,
            )?;
            let next_usage = if quota_exempt {
                None
            } else {
                Some(LedgerUsageRow {
                    row_count: checked_nonnegative(usage.row_count, "row_count")?,
                    reserved_bytes: checked_counter_sub(
                        usage.reserved_bytes,
                        reservation,
                        "reserved_bytes",
                    )?,
                    settled_bytes: checked_counter_add(
                        usage.settled_bytes,
                        actual,
                        "settled_bytes",
                    )?,
                    superseded_through_generation: usage.superseded_through_generation,
                })
            };

            accrue_ledger_reachable_time(conn, peer_fp, reachable_delta_ms)?;
            let meta = query_ledger_meta(conn, peer_fp, &effect.incarnation)?.unwrap_or_default();
            let changed = conn.execute(
                "UPDATE dedup_ledger
                 SET state = 'recorded', outcome_kind = ?4, outcome_body = ?5, recorded_ms = ?6,
                     recorded_reachable_ms = ?7, reservation_bytes = 0
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
                   AND state = 'admitted' AND reservation_bytes = ?8",
                rusqlite::params![
                    peer_fp,
                    effect.incarnation,
                    effect.seq as i64,
                    kind,
                    body,
                    recorded_ms as i64,
                    i64::try_from(meta.reachable_time_ms)
                        .map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
                    reservation_bytes,
                ],
            )?;
            if changed != 1 {
                return Err(counter_error("admitted row changed during ledger_record"));
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self
                .fault_hooks
                .fail(FaultPoint::AfterLedgerRecordRowBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerRecordRowBeforeCounter));
            }
            if let Some(next_usage) = next_usage {
                update_usage_row(conn, peer_fp, next_usage)?;
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            Ok(LedgerApplyResult::Committed)
        });

        if let Some(error) = state_error {
            return Err(error);
        }
        let result = result.map_err(LedgerRecordError::Store)?;
        self.acknowledge_releases(&release_keys);
        Ok(result)
    }

    /// Query one serving-side ledger effect answer.
    pub fn ledger_lookup(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
    ) -> Result<LedgerAnswer, StoreError> {
        self.store.with_conn(|conn| {
            let row: Option<(String, Option<String>, Option<Vec<u8>>)> = conn
                .query_row(
                    "SELECT state, outcome_kind, outcome_body
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let state = if let Some((state, kind, body)) = row {
                if state == "recorded" {
                    let kind = kind.ok_or_else(|| {
                        rusqlite::Error::InvalidColumnType(
                            1,
                            "outcome_kind".to_string(),
                            rusqlite::types::Type::Null,
                        )
                    })?;
                    let body = body.ok_or_else(|| {
                        rusqlite::Error::InvalidColumnType(
                            2,
                            "outcome_body".to_string(),
                            rusqlite::types::Type::Null,
                        )
                    })?;
                    return Ok(LedgerAnswer::Recorded { kind, body });
                }
                Some(state)
            } else {
                None
            };

            lookup_unrecorded_ledger_answer(conn, peer_fp, effect, state.as_deref())
        })
    }

    /// Legacy sessions have no wire value for confirmed, so only a confirmed
    /// range hit becomes expired; every other lookup result stays unchanged.
    pub fn ledger_lookup_for_session(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        effects_v2: bool,
    ) -> Result<LedgerAnswer, StoreError> {
        let answer = self.ledger_lookup(peer_fp, effect)?;
        if !effects_v2 && answer == LedgerAnswer::Confirmed {
            Ok(LedgerAnswer::Expired)
        } else {
            Ok(answer)
        }
    }

    /// Query one serving-side ledger effect answer without reading a recorded
    /// outcome body that exceeds the current peer cap.
    pub fn ledger_lookup_capped(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        peer_max_body: u64,
    ) -> Result<CappedLedgerAnswer, StoreError> {
        let sql_max_body = i64::try_from(peer_max_body).unwrap_or(i64::MAX);
        self.store.with_conn(|conn| {
            let row: Option<CappedLedgerSqlRow> = conn
                .query_row(
                    "SELECT state, outcome_kind, TYPEOF(outcome_body),
                            LENGTH(CAST(outcome_body AS BLOB)),
                            CASE
                                WHEN LENGTH(CAST(outcome_body AS BLOB)) <= ?4
                                THEN outcome_body
                                ELSE NULL
                            END
                     FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64, sql_max_body],
                    |row| {
                        let body_type = row.get::<_, String>(2)?;
                        let body = match body_type.as_str() {
                            "null" => None,
                            "blob" => row.get(4)?,
                            "integer" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Integer,
                                ));
                            }
                            "real" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Real,
                                ));
                            }
                            "text" => {
                                return Err(rusqlite::Error::InvalidColumnType(
                                    2,
                                    "outcome_body".to_string(),
                                    rusqlite::types::Type::Text,
                                ));
                            }
                            other => {
                                return Err(counter_error(&format!(
                                    "unknown SQLite outcome_body type '{other}'"
                                )));
                            }
                        };
                        Ok(CappedLedgerSqlRow {
                            state: row.get(0)?,
                            kind: row.get(1)?,
                            body_len: row.get(3)?,
                            body,
                        })
                    },
                )
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let state = if let Some(CappedLedgerSqlRow {
                state,
                kind,
                body_len,
                body,
            }) = row
            {
                if state == "recorded" {
                    let kind = kind.ok_or_else(|| {
                        rusqlite::Error::InvalidColumnType(
                            1,
                            "outcome_kind".to_string(),
                            rusqlite::types::Type::Null,
                        )
                    })?;
                    let body_len = body_len.ok_or_else(|| {
                        rusqlite::Error::InvalidColumnType(
                            2,
                            "outcome_body".to_string(),
                            rusqlite::types::Type::Null,
                        )
                    })?;
                    let body_len = nonnegative_i64(body_len, "outcome_body length")?;
                    let body = if body_len > peer_max_body {
                        if body.is_some() {
                            return Err(counter_error(
                                "capped ledger lookup projected an omitted outcome body",
                            ));
                        }
                        CappedLedgerBody::Omitted { body_len }
                    } else {
                        let body = body.ok_or_else(|| {
                            rusqlite::Error::InvalidColumnType(
                                2,
                                "outcome_body".to_string(),
                                rusqlite::types::Type::Null,
                            )
                        })?;
                        CappedLedgerBody::Present(body)
                    };
                    return Ok(CappedLedgerAnswer::Recorded { kind, body });
                }
                Some(state)
            } else {
                None
            };

            Ok(
                match lookup_unrecorded_ledger_answer(conn, peer_fp, effect, state.as_deref())? {
                    LedgerAnswer::NotFound { ledger_complete } => {
                        CappedLedgerAnswer::NotFound { ledger_complete }
                    }
                    LedgerAnswer::Expired => CappedLedgerAnswer::Expired,
                    LedgerAnswer::Confirmed => CappedLedgerAnswer::Confirmed,
                    LedgerAnswer::Recorded { .. } => unreachable!("recorded rows returned above"),
                },
            )
        })
    }

    /// Record the generation attested for a peer's origin-store incarnation.
    ///
    /// A missing supersession row intentionally leaves the incarnation unmapped:
    /// only a durable authoritative generation can release quota.  This read and
    /// the mapping write run during session admission, never on the call path.
    pub(crate) fn ledger_note_attested_incarnation(
        &self,
        peer_fp: &str,
        peer_pubkey: PublicKey,
        incarnation: &str,
    ) -> Result<(), StoreError> {
        let Some(supersession) = self.rdv_supersession_for(peer_pubkey)? else {
            return Ok(());
        };
        self.ledger_note_incarnation_generation(
            peer_fp,
            incarnation,
            supersession.superseded_through_generation,
        )
    }

    /// First-seen mappings are immutable.  The per-peer watermark is a cached
    /// accounting boundary: it lets ordinary call admission keep using counters
    /// while this cold session path removes only newly superseded rows once.
    pub(crate) fn ledger_note_incarnation_generation(
        &self,
        peer_fp: &str,
        incarnation: &str,
        generation: u64,
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |conn| {
            let mapping_inserted = conn.execute(
                "INSERT INTO ledger_incarnation_generation
                 (peer_fp, incarnation, attested_generation)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(peer_fp, incarnation) DO NOTHING",
                rusqlite::params![peer_fp, incarnation, generation.to_string()],
            )? == 1;
            let prior_usage = query_usage_row(conn, peer_fp)?;
            let mut usage = prior_usage.unwrap_or_default();
            let prior_generation = usage.superseded_through_generation;
            let mappings = ledger_incarnation_generations(conn, peer_fp)?;
            let mut newly_exempted = BTreeSet::new();

            if generation > prior_generation {
                newly_exempted.extend(
                    mappings
                        .iter()
                        .filter(|(_, mapped_generation)| {
                            *mapped_generation >= prior_generation
                                && *mapped_generation < generation
                        })
                        .map(|(mapped_incarnation, _)| mapped_incarnation.clone()),
                );
                usage.superseded_through_generation = generation;
            } else if mapping_inserted && generation < prior_generation {
                newly_exempted.insert(incarnation.to_string());
            }

            for exempted_incarnation in newly_exempted {
                let released = ledger_usage_for_incarnation(conn, peer_fp, &exempted_incarnation)?;
                usage.row_count = checked_counter_sub(
                    usage.row_count,
                    checked_nonnegative(released.row_count, "row_count")? as u64,
                    "row_count",
                )?;
                usage.reserved_bytes = checked_counter_sub(
                    usage.reserved_bytes,
                    checked_nonnegative(released.reserved_bytes, "reserved_bytes")? as u64,
                    "reserved_bytes",
                )?;
                usage.settled_bytes = checked_counter_sub(
                    usage.settled_bytes,
                    checked_nonnegative(released.settled_bytes, "settled_bytes")? as u64,
                    "settled_bytes",
                )?;
            }

            if prior_usage.is_some() {
                update_usage_row(conn, peer_fp, usage)?;
            } else if generation > prior_generation {
                conn.execute(
                    "INSERT INTO ledger_peer_usage
                     (peer_fp, row_count, reserved_bytes, settled_bytes,
                      superseded_through_generation)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        peer_fp,
                        usage.row_count,
                        usage.reserved_bytes,
                        usage.settled_bytes,
                        usage.superseded_through_generation.to_string(),
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Current quota usage for one peer across all non-superseded incarnations.
    pub fn ledger_quota_usage(&self, peer_fp: &str) -> Result<(u64, u64), StoreError> {
        let usage = self.ledger_usage(peer_fp)?;
        let committed = u64::try_from(usage.committed_bytes()).map_err(|_| {
            StoreError::Backend("serving ledger committed-byte total does not fit u64".to_string())
        })?;
        Ok((usage.row_count, committed))
    }

    pub fn ledger_usage(&self, peer_fp: &str) -> Result<LedgerUsage, StoreError> {
        self.store.with_conn(|conn| {
            let Some(usage) = query_usage_row(conn, peer_fp)? else {
                return Ok(LedgerUsage::default());
            };
            Ok(LedgerUsage {
                row_count: checked_nonnegative(usage.row_count, "row_count")? as u64,
                reserved_bytes: checked_nonnegative(usage.reserved_bytes, "reserved_bytes")? as u64,
                settled_bytes: checked_nonnegative(usage.settled_bytes, "settled_bytes")? as u64,
            })
        })
    }

    /// Apply all confirmations from one frame atomically. A frame exceeding the
    /// per-incarnation range limit is ignored without affecting its other fields.
    pub fn ledger_apply_confirmed_ranges(
        &self,
        peer_fp: &str,
        ranges: &[fed_core::frame::ConfirmedRange],
    ) -> Result<(), StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            let mut updates: std::collections::BTreeMap<String, Vec<(u64, u64)>> =
                std::collections::BTreeMap::new();
            for range in ranges {
                let Some(meta) = query_ledger_meta(conn, peer_fp, &range.incarnation)? else {
                    continue;
                };
                let Some(high) = meta.high_water_seq else {
                    continue;
                };
                let start = meta.expired_floor_seq.map_or(range.from, |floor| {
                    range.from.max(floor.saturating_add(1))
                });
                let end = range.to.min(high);
                if start > end {
                    continue;
                }
                let current = match updates.entry(range.incarnation.clone()) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(query_confirmed_ranges(conn, peer_fp, &range.incarnation)?)
                    }
                };
                let mut cursor = start;
                let mut orphans = conn.prepare_cached(
                    "SELECT seq FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2
                       AND seq BETWEEN ?3 AND ?4 AND state = 'admitted'
                       AND outcome_kind IS NULL ORDER BY seq",
                )?;
                let orphan_seqs = orphans.query_map(
                    rusqlite::params![peer_fp, range.incarnation, start as i64, end as i64],
                    |row| row.get::<_, i64>(0),
                )?;
                for orphan in orphan_seqs {
                    let orphan = nonnegative_i64(orphan?, "dedup_ledger.seq")?;
                    if cursor < orphan {
                        current.push((cursor, orphan - 1));
                    }
                    cursor = orphan + 1;
                }
                if cursor <= end {
                    current.push((cursor, end));
                }
                merge_confirmed_ranges(current);
            }
            if updates.values().any(|ranges| ranges.len() > 64) {
                return Ok(());
            }
            for (incarnation, merged) in updates {
                conn.execute(
                    "DELETE FROM ledger_confirmed_ranges WHERE peer_fp = ?1 AND incarnation = ?2",
                    rusqlite::params![peer_fp, incarnation],
                )?;
                for (from, to) in merged {
                    conn.execute(
                        "INSERT INTO ledger_confirmed_ranges (peer_fp, incarnation, from_seq, to_seq)
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![peer_fp, incarnation, from as i64, to as i64],
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Note an origin-provided confirmed settlement watermark. Regressions are
    /// ignored, as required by fed-wire §8.8.
    pub fn ledger_note_confirmed_watermark(
        &self,
        peer_fp: &str,
        watermark: &EffectRef,
    ) -> Result<Option<u64>, StoreError> {
        self.with_ledger_transaction(peer_fp, |conn| {
            let mut meta =
                query_ledger_meta(conn, peer_fp, &watermark.incarnation)?.unwrap_or_default();
            if advance_confirmed_watermark(&mut meta, watermark) {
                upsert_ledger_meta(conn, peer_fp, &watermark.incarnation, &meta)?;
            }
            Ok(meta.confirmed_watermark_seq)
        })
    }

    /// Add reachable-session time to every serving-ledger incarnation for a peer.
    ///
    /// Production retention uses the due-aware operations below. This direct
    /// operation remains for callers that explicitly require an immediate flush.
    pub fn ledger_accrue_reachable_time(
        &self,
        peer_fp: &str,
        reachable_ms: u64,
    ) -> Result<LedgerApplyResult, StoreError> {
        if reachable_ms == 0 {
            return Ok(LedgerApplyResult::Noop);
        }
        self.with_ledger_transaction(peer_fp, |conn| {
            let updated = accrue_ledger_reachable_time(conn, peer_fp, reachable_ms)?;
            Ok(if updated > 0 {
                LedgerApplyResult::Committed
            } else {
                LedgerApplyResult::Noop
            })
        })
    }

    /// Flush pending reachable time at session close when retained rows exist.
    pub fn ledger_flush_reachable_time(
        &self,
        peer_fp: &str,
        pending_ms: u64,
    ) -> Result<LedgerRetentionResult, StoreError> {
        self.ledger_retention_maintenance(peer_fp, pending_ms, RetentionMaintenance::Flush)
    }

    /// Accrue pending reachable time and prune every due incarnation in one commit.
    pub fn ledger_prune_due(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        retention_grace_ms: u64,
    ) -> Result<LedgerRetentionResult, StoreError> {
        self.ledger_retention_maintenance(
            peer_fp,
            pending_ms,
            RetentionMaintenance::Prune { retention_grace_ms },
        )
    }

    fn ledger_retention_maintenance(
        &self,
        peer_fp: &str,
        pending_ms: u64,
        maintenance: RetentionMaintenance,
    ) -> Result<LedgerRetentionResult, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp);
        let should_write = self.store.with_conn(|conn| {
            if !release_keys.is_empty() {
                return Ok(true);
            }
            if !ledger_has_rows(conn, peer_fp)? {
                return Ok(false);
            }
            match maintenance {
                RetentionMaintenance::Flush => Ok(pending_ms > 0),
                RetentionMaintenance::Prune { retention_grace_ms } => Ok(
                    !eligible_retention_candidates(conn, peer_fp, pending_ms, retention_grace_ms)?
                        .is_empty(),
                ),
            }
        })?;
        if !should_write {
            return Ok(LedgerRetentionResult::Noop);
        }

        let result = self.store.with_conn(|conn| {
            let transaction = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            drain_orphan_releases(self, &transaction, peer_fp, &release_keys)?;

            let has_rows = ledger_has_rows(&transaction, peer_fp)?;
            let has_work = if !release_keys.is_empty() {
                true
            } else {
                match maintenance {
                    RetentionMaintenance::Flush => pending_ms > 0 && has_rows,
                    RetentionMaintenance::Prune { retention_grace_ms } => {
                        has_rows
                            && !eligible_retention_candidates(
                                &transaction,
                                peer_fp,
                                pending_ms,
                                retention_grace_ms,
                            )?
                            .is_empty()
                    }
                }
            };
            if !has_work {
                return Ok(LedgerRetentionResult::Noop);
            }

            let accrued_incarnations =
                accrue_ledger_reachable_time(&transaction, peer_fp, pending_ms)?;
            let mut totals = PrunedLedgerRows::default();
            if let RetentionMaintenance::Prune { retention_grace_ms } = maintenance {
                let candidates =
                    eligible_retention_candidates(&transaction, peer_fp, 0, retention_grace_ms)?;
                for candidate in candidates {
                    let quota_exempt = match query_usage_row(&transaction, peer_fp)? {
                        Some(usage) => incarnation_is_quota_exempt(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                            usage.superseded_through_generation,
                        )?,
                        None => false,
                    };
                    if let Some(watermark) = candidate.meta.confirmed_watermark_seq {
                        let pruned = delete_eligible_ledger_rows(
                            &transaction,
                            peer_fp,
                            &candidate.incarnation,
                            watermark,
                            candidate.cutoff_reachable_ms,
                            !quota_exempt,
                        )?;
                        if let Some(pruned_high) = pruned.high_seq {
                            let mut meta = candidate.meta.clone();
                            meta.expired_floor_seq = Some(
                                meta.expired_floor_seq
                                    .map_or(pruned_high, |floor| floor.max(pruned_high)),
                            );
                            upsert_ledger_meta(
                                &transaction,
                                peer_fp,
                                &candidate.incarnation,
                                &meta,
                            )?;
                            evict_confirmed_ranges(
                                &transaction,
                                peer_fp,
                                &candidate.incarnation,
                                meta.expired_floor_seq.expect("just set expired floor"),
                            )?;
                        }
                        totals.merge(pruned)?;
                    }
                    let range_pruned = delete_eligible_confirmed_rows(
                        &transaction,
                        peer_fp,
                        &candidate.incarnation,
                        candidate.meta.confirmed_watermark_seq,
                        candidate.cutoff_reachable_ms,
                        !quota_exempt,
                    )?;
                    totals.merge(range_pruned)?;
                }
            }

            #[cfg(any(test, feature = "fault-hooks"))]
            if totals.row_count > 0
                && self
                    .fault_hooks
                    .fail(FaultPoint::AfterLedgerPruneRowsBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerPruneRowsBeforeCounter));
            }
            if totals.charged_row_count > 0 {
                let usage = query_usage_row(&transaction, peer_fp)?.ok_or_else(|| {
                    counter_error("pruned charged rows lack ledger_peer_usage row")
                })?;
                update_usage_row(
                    &transaction,
                    peer_fp,
                    LedgerUsageRow {
                        row_count: checked_counter_sub(
                            usage.row_count,
                            totals.charged_row_count,
                            "row_count",
                        )?,
                        reserved_bytes: checked_counter_sub(
                            usage.reserved_bytes,
                            totals.charged_reserved_bytes,
                            "reserved_bytes",
                        )?,
                        settled_bytes: checked_counter_sub(
                            usage.settled_bytes,
                            totals.charged_settled_bytes,
                            "settled_bytes",
                        )?,
                        superseded_through_generation: usage.superseded_through_generation,
                    },
                )?;
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            transaction.commit()?;
            #[cfg(test)]
            self.durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
            Ok(LedgerRetentionResult::Committed {
                accrued_ms: if accrued_incarnations > 0 {
                    pending_ms
                } else {
                    0
                },
                pruned_rows: totals.row_count,
            })
        })?;
        if matches!(result, LedgerRetentionResult::Committed { .. }) {
            self.acknowledge_releases(&release_keys);
        }
        Ok(result)
    }

    /// Prune rows the watermark and reachable-time grace have both released,
    /// advancing the expired floor to the highest pruned sequence.
    pub fn ledger_prune(
        &self,
        peer_fp: &str,
        incarnation: &str,
        up_to_seq: u64,
        retention_grace_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp);
        let result = with_write_transaction(self, |conn| {
            drain_orphan_releases(self, conn, peer_fp, &release_keys)?;
            let mut meta = query_ledger_meta(conn, peer_fp, incarnation)?.unwrap_or_default();
            if meta.reachable_time_ms < retention_grace_ms {
                return Ok(None);
            }
            let cutoff_reachable_ms = meta.reachable_time_ms - retention_grace_ms;
            let usage = query_usage_row(conn, peer_fp)?;
            let quota_exempt = match usage {
                Some(usage) => incarnation_is_quota_exempt(
                    conn,
                    peer_fp,
                    incarnation,
                    usage.superseded_through_generation,
                )?,
                None => false,
            };
            let pruned = delete_eligible_ledger_rows(
                conn,
                peer_fp,
                incarnation,
                up_to_seq,
                cutoff_reachable_ms,
                !quota_exempt,
            )?;

            #[cfg(any(test, feature = "fault-hooks"))]
            if pruned.row_count > 0
                && self
                    .fault_hooks
                    .fail(FaultPoint::AfterLedgerPruneRowsBeforeCounter)
            {
                return Err(fault_error(FaultPoint::AfterLedgerPruneRowsBeforeCounter));
            }
            if pruned.charged_row_count > 0 {
                let usage = usage.ok_or_else(|| {
                    counter_error("pruned charged rows lack ledger_peer_usage row")
                })?;
                update_usage_row(
                    conn,
                    peer_fp,
                    LedgerUsageRow {
                        row_count: checked_counter_sub(
                            usage.row_count,
                            pruned.charged_row_count,
                            "row_count",
                        )?,
                        reserved_bytes: checked_counter_sub(
                            usage.reserved_bytes,
                            pruned.charged_reserved_bytes,
                            "reserved_bytes",
                        )?,
                        settled_bytes: checked_counter_sub(
                            usage.settled_bytes,
                            pruned.charged_settled_bytes,
                            "settled_bytes",
                        )?,
                        superseded_through_generation: usage.superseded_through_generation,
                    },
                )?;
            }

            if let Some(pruned_high) = pruned.high_seq {
                meta.expired_floor_seq = Some(
                    meta.expired_floor_seq
                        .map_or(pruned_high, |floor| floor.max(pruned_high)),
                );
                upsert_ledger_meta(conn, peer_fp, incarnation, &meta)?;
                evict_confirmed_ranges(
                    conn,
                    peer_fp,
                    incarnation,
                    meta.expired_floor_seq.expect("just set expired floor"),
                )?;
            }
            #[cfg(any(test, feature = "fault-hooks"))]
            if self.fault_hooks.fail(FaultPoint::BeforeLedgerCommit) {
                return Err(fault_error(FaultPoint::BeforeLedgerCommit));
            }
            Ok(pruned.high_seq)
        });
        if result.is_ok() {
            self.acknowledge_releases(&release_keys);
        }
        result
    }

    fn with_ledger_transaction<T>(
        &self,
        peer_fp: &str,
        apply: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let release_keys = self.pending_release_keys(peer_fp);
        let result = with_write_transaction(self, |transaction| {
            drain_orphan_releases(self, transaction, peer_fp, &release_keys)?;
            apply(transaction)
        });
        if result.is_ok() {
            self.acknowledge_releases(&release_keys);
        }
        result
    }

    fn pending_release_keys(&self, peer_fp: &str) -> Vec<LedgerKey> {
        let start = LedgerKey {
            peer_fp: peer_fp.to_string(),
            incarnation: String::new(),
            seq: 0,
        };
        // LedgerKey orders by peer_fp first, so one peer's keys are contiguous
        // in the orphan-release BTreeSet.
        self.orphan_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .range(start..)
            .take_while(|key| key.peer_fp == peer_fp)
            .cloned()
            .collect()
    }

    fn acknowledge_releases(&self, released: &[LedgerKey]) {
        if released.is_empty() {
            return;
        }
        let mut queued = self
            .orphan_releases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for key in released {
            queued.remove(key);
        }
    }
}

const NONE_SEQ: i64 = -1;

type LedgerRowState = (String, Option<String>, Option<Vec<u8>>, i64);

#[derive(Clone, Copy, Default)]
struct LedgerUsageRow {
    row_count: i64,
    reserved_bytes: i64,
    settled_bytes: i64,
    superseded_through_generation: u64,
}

#[derive(Clone, Copy)]
enum RetentionMaintenance {
    Flush,
    Prune { retention_grace_ms: u64 },
}

struct RetentionCandidate {
    incarnation: String,
    meta: LedgerMeta,
    cutoff_reachable_ms: u64,
}

#[derive(Default)]
struct PrunedLedgerRows {
    high_seq: Option<u64>,
    row_count: u64,
    charged_row_count: u64,
    charged_reserved_bytes: u64,
    charged_settled_bytes: u64,
}

impl PrunedLedgerRows {
    fn merge(&mut self, other: Self) -> rusqlite::Result<()> {
        if let Some(high_seq) = other.high_seq {
            self.high_seq = Some(self.high_seq.map_or(high_seq, |high| high.max(high_seq)));
        }
        self.row_count = checked_u64_add(self.row_count, other.row_count, "pruned row_count")?;
        self.charged_row_count = checked_u64_add(
            self.charged_row_count,
            other.charged_row_count,
            "pruned charged row_count",
        )?;
        self.charged_reserved_bytes = checked_u64_add(
            self.charged_reserved_bytes,
            other.charged_reserved_bytes,
            "pruned charged reserved_bytes",
        )?;
        self.charged_settled_bytes = checked_u64_add(
            self.charged_settled_bytes,
            other.charged_settled_bytes,
            "pruned charged settled_bytes",
        )?;
        Ok(())
    }
}

fn query_confirmed_ranges(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<Vec<(u64, u64)>> {
    let mut statement = conn.prepare_cached(
        "SELECT from_seq, to_seq FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 ORDER BY from_seq",
    )?;
    let rows = statement.query_map(rusqlite::params![peer_fp, incarnation], |row| {
        Ok((
            nonnegative_i64(row.get(0)?, "confirmed range start")?,
            nonnegative_i64(row.get(1)?, "confirmed range end")?,
        ))
    })?;
    rows.collect()
}

fn merge_confirmed_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges.iter() {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

fn confirmed_range_contains(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    seq: u64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 AND from_seq <= ?3 AND to_seq >= ?3)",
        rusqlite::params![peer_fp, incarnation, seq as i64],
        |row| row.get(0),
    )
}

fn evict_confirmed_ranges(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM ledger_confirmed_ranges
         WHERE peer_fp = ?1 AND incarnation = ?2 AND to_seq <= ?3",
        rusqlite::params![peer_fp, incarnation, floor as i64],
    )?;
    conn.execute(
        "UPDATE ledger_confirmed_ranges SET from_seq = ?3 + 1
         WHERE peer_fp = ?1 AND incarnation = ?2 AND from_seq <= ?3",
        rusqlite::params![peer_fp, incarnation, floor as i64],
    )?;
    Ok(())
}

fn eligible_retention_candidates(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    pending_ms: u64,
    retention_grace_ms: u64,
) -> rusqlite::Result<Vec<RetentionCandidate>> {
    let metas = {
        let mut statement = conn.prepare_cached(
            "SELECT incarnation, high_water_seq, expired_floor_seq,
                    confirmed_watermark_seq, reachable_time_ms
             FROM ledger_meta
             WHERE peer_fp = ?1 AND (confirmed_watermark_seq != ?2
                OR EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                           WHERE r.peer_fp = ledger_meta.peer_fp
                             AND r.incarnation = ledger_meta.incarnation))
             ORDER BY incarnation ASC",
        )?;
        let metas = statement
            .query_map(rusqlite::params![peer_fp, NONE_SEQ], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    LedgerMeta {
                        high_water_seq: decode_seq_option(row.get::<_, i64>(1)?)?,
                        expired_floor_seq: decode_seq_option(row.get::<_, i64>(2)?)?,
                        confirmed_watermark_seq: decode_seq_option(row.get::<_, i64>(3)?)?,
                        reachable_time_ms: nonnegative_i64(
                            row.get::<_, i64>(4)?,
                            "ledger_meta.reachable_time_ms",
                        )?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        metas
    };
    let mut exists_statement = conn.prepare_cached(
        "SELECT EXISTS(
             SELECT 1 FROM dedup_ledger
             WHERE peer_fp = ?1 AND incarnation = ?2 AND seq <= ?3
               AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
         )",
    )?;
    let mut range_statement = conn.prepare_cached(
        "SELECT EXISTS(
             SELECT 1 FROM dedup_ledger AS d
             JOIN ledger_confirmed_ranges AS r
               ON r.peer_fp = d.peer_fp AND r.incarnation = d.incarnation
              AND d.seq BETWEEN r.from_seq AND r.to_seq
             WHERE d.peer_fp = ?1 AND d.incarnation = ?2
               AND d.state = 'recorded' AND d.seq > ?3
               AND COALESCE(d.recorded_reachable_ms, d.admitted_reachable_ms) <= ?4
         )",
    )?;
    let mut candidates = Vec::new();
    for (incarnation, meta) in metas {
        let effective_reachable_ms = meta
            .reachable_time_ms
            .checked_add(pending_ms)
            .ok_or_else(|| counter_error("reachable_time_ms overflow"))?;
        if effective_reachable_ms < retention_grace_ms {
            continue;
        }
        let cutoff_reachable_ms = effective_reachable_ms
            .checked_sub(retention_grace_ms)
            .ok_or_else(|| counter_error("reachable-time retention cutoff underflow"))?;
        let cutoff = i64::try_from(cutoff_reachable_ms).map_err(|_| {
            counter_error("reachable-time retention cutoff does not fit sqlite INTEGER")
        })?;
        let watermark = meta
            .confirmed_watermark_seq
            .map(|seq| {
                i64::try_from(seq)
                    .map_err(|_| counter_error("confirmed watermark does not fit sqlite INTEGER"))
            })
            .transpose()?;
        let watermark_eligible = if let Some(watermark) = watermark {
            exists_statement.query_row(
                rusqlite::params![peer_fp, incarnation, watermark, cutoff],
                |row| row.get::<_, bool>(0),
            )?
        } else {
            false
        };
        let eligible = watermark_eligible
            || range_statement.query_row(
                rusqlite::params![peer_fp, incarnation, watermark.unwrap_or(NONE_SEQ), cutoff],
                |row| row.get::<_, bool>(0),
            )?;
        if eligible {
            candidates.push(RetentionCandidate {
                incarnation,
                meta,
                cutoff_reachable_ms,
            });
        }
    }
    Ok(candidates)
}

fn delete_eligible_ledger_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    up_to_seq: u64,
    cutoff_reachable_ms: u64,
    counts_toward_quota: bool,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "DELETE FROM dedup_ledger
         WHERE peer_fp = ?1
           AND incarnation = ?2
           AND seq <= ?3
           AND state IN ('recorded', 'admitted')
           AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
         RETURNING seq, state, reservation_bytes, LENGTH(outcome_body)",
    )?;
    let deleted = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            i64::try_from(up_to_seq)
                .map_err(|_| counter_error("prune watermark does not fit sqlite INTEGER"))?,
            i64::try_from(cutoff_reachable_ms).map_err(|_| counter_error(
                "reachable-time retention cutoff does not fit sqlite INTEGER"
            ))?,
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in deleted {
        let (seq, state, reservation, settled) = row?;
        let seq = nonnegative_i64(seq, "dedup_ledger.seq")?;
        let reservation = checked_nonnegative(reservation, "reservation_bytes")? as u64;
        match state.as_str() {
            "admitted" => {
                if settled.is_some() {
                    return Err(counter_error("admitted row has a non-NULL outcome body"));
                }
                if counts_toward_quota {
                    pruned.charged_reserved_bytes = checked_u64_add(
                        pruned.charged_reserved_bytes,
                        reservation,
                        "pruned charged reserved_bytes",
                    )?;
                }
            }
            "recorded" => {
                if reservation != 0 {
                    return Err(counter_error("recorded row retains reservation_bytes"));
                }
                let settled =
                    settled.ok_or_else(|| counter_error("recorded row has a NULL outcome body"))?;
                if counts_toward_quota {
                    pruned.charged_settled_bytes = checked_u64_add(
                        pruned.charged_settled_bytes,
                        checked_nonnegative(settled, "outcome body length")? as u64,
                        "pruned charged settled_bytes",
                    )?;
                }
            }
            _ => return Err(counter_error("unknown serving-ledger row state")),
        }
        pruned.row_count = checked_u64_add(pruned.row_count, 1, "pruned row_count")?;
        if counts_toward_quota {
            pruned.charged_row_count =
                checked_u64_add(pruned.charged_row_count, 1, "pruned charged row_count")?;
        }
        pruned.high_seq = Some(pruned.high_seq.map_or(seq, |high| high.max(seq)));
    }
    Ok(pruned)
}

fn delete_eligible_confirmed_rows(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    watermark: Option<u64>,
    cutoff_reachable_ms: u64,
    counts_toward_quota: bool,
) -> rusqlite::Result<PrunedLedgerRows> {
    let mut statement = conn.prepare_cached(
        "DELETE FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2 AND state = 'recorded'
           AND seq > ?3
           AND COALESCE(recorded_reachable_ms, admitted_reachable_ms) <= ?4
           AND EXISTS (SELECT 1 FROM ledger_confirmed_ranges AS r
                       WHERE r.peer_fp = dedup_ledger.peer_fp
                         AND r.incarnation = dedup_ledger.incarnation
                         AND dedup_ledger.seq BETWEEN r.from_seq AND r.to_seq)
         RETURNING LENGTH(outcome_body), reservation_bytes",
    )?;
    let rows = statement.query_map(
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(watermark)?,
            i64::try_from(cutoff_reachable_ms).map_err(|_| counter_error(
                "reachable-time retention cutoff does not fit sqlite INTEGER"
            ))?
        ],
        |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, i64>(1)?)),
    )?;
    let mut pruned = PrunedLedgerRows::default();
    for row in rows {
        let (body_len, reservation) = row?;
        if reservation != 0 {
            return Err(counter_error("recorded row retains reservation_bytes"));
        }
        let body_len =
            body_len.ok_or_else(|| counter_error("recorded row has a NULL outcome body"))?;
        pruned.row_count = checked_u64_add(pruned.row_count, 1, "pruned row_count")?;
        if counts_toward_quota {
            pruned.charged_row_count =
                checked_u64_add(pruned.charged_row_count, 1, "pruned charged row_count")?;
            pruned.charged_settled_bytes = checked_u64_add(
                pruned.charged_settled_bytes,
                checked_nonnegative(body_len, "outcome body length")? as u64,
                "pruned charged settled_bytes",
            )?;
        }
    }
    Ok(pruned)
}

fn ledger_has_rows(conn: &rusqlite::Connection, peer_fp: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM dedup_ledger WHERE peer_fp = ?1)",
        rusqlite::params![peer_fp],
        |row| row.get(0),
    )
}

fn query_usage_row(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<Option<LedgerUsageRow>> {
    conn.query_row(
        "SELECT row_count, reserved_bytes, settled_bytes, superseded_through_generation
         FROM ledger_peer_usage WHERE peer_fp = ?1",
        rusqlite::params![peer_fp],
        |row| {
            let generation = row.get::<_, String>(3)?;
            let superseded_through_generation = generation.parse::<u64>().map_err(|error| {
                counter_error(&format!(
                    "superseded-through generation is invalid: {error}"
                ))
            })?;
            Ok(LedgerUsageRow {
                row_count: row.get(0)?,
                reserved_bytes: row.get(1)?,
                settled_bytes: row.get(2)?,
                superseded_through_generation,
            })
        },
    )
    .optional()
}

fn ledger_incarnation_generations(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<Vec<(String, u64)>> {
    let mut statement = conn.prepare_cached(
        "SELECT incarnation, attested_generation
         FROM ledger_incarnation_generation
         WHERE peer_fp = ?1",
    )?;
    let mappings = statement
        .query_map(rusqlite::params![peer_fp], |row| {
            let generation = row.get::<_, String>(1)?;
            let generation = generation.parse::<u64>().map_err(|error| {
                counter_error(&format!("incarnation generation is invalid: {error}"))
            })?;
            Ok((row.get(0)?, generation))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(mappings)
}

fn ledger_usage_for_incarnation(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<LedgerUsageRow> {
    conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0)
         FROM dedup_ledger
         WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![peer_fp, incarnation],
        |row| {
            Ok(LedgerUsageRow {
                row_count: row.get(0)?,
                reserved_bytes: row.get(1)?,
                settled_bytes: row.get(2)?,
                superseded_through_generation: 0,
            })
        },
    )
}

fn incarnation_is_quota_exempt(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    superseded_through_generation: u64,
) -> rusqlite::Result<bool> {
    if superseded_through_generation == 0 {
        return Ok(false);
    }
    let mapped_generation: Option<String> = conn
        .query_row(
            "SELECT attested_generation
             FROM ledger_incarnation_generation
             WHERE peer_fp = ?1 AND incarnation = ?2",
            rusqlite::params![peer_fp, incarnation],
            |row| row.get(0),
        )
        .optional()?;
    mapped_generation
        .map(|generation| {
            generation
                .parse::<u64>()
                .map(|generation| generation < superseded_through_generation)
                .map_err(|error| {
                    counter_error(&format!("incarnation generation is invalid: {error}"))
                })
        })
        .transpose()
        .map(|exempt| exempt.unwrap_or(false))
}

fn update_usage_row(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    usage: LedgerUsageRow,
) -> rusqlite::Result<()> {
    let changed = conn.execute(
        "UPDATE ledger_peer_usage
          SET row_count = ?2, reserved_bytes = ?3, settled_bytes = ?4,
              superseded_through_generation = ?5
          WHERE peer_fp = ?1",
        rusqlite::params![
            peer_fp,
            usage.row_count,
            usage.reserved_bytes,
            usage.settled_bytes,
            usage.superseded_through_generation.to_string(),
        ],
    )?;
    if changed != 1 {
        return Err(counter_error("ledger_peer_usage row is missing"));
    }
    Ok(())
}

fn drain_orphan_releases(
    _store: &FedStore,
    conn: &rusqlite::Connection,
    peer_fp: &str,
    keys: &[LedgerKey],
) -> rusqlite::Result<()> {
    let usage = query_usage_row(conn, peer_fp)?;
    let mut released_bytes = 0_u64;
    for key in keys.iter().filter(|key| key.peer_fp == peer_fp) {
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT state, reservation_bytes FROM dedup_ledger
                 WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                rusqlite::params![key.peer_fp, key.incarnation, key.seq as i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((state, reservation)) = row else {
            continue;
        };
        let reservation = checked_nonnegative(reservation, "reservation_bytes")? as u64;
        if state == "recorded" {
            if reservation != 0 {
                return Err(counter_error(
                    "recorded row queued for abandonment retains reservation_bytes",
                ));
            }
            continue;
        }
        if state != "admitted" {
            return Err(counter_error("unknown serving-ledger row state"));
        }
        if reservation == 0 {
            continue;
        }
        let changed = conn.execute(
            "UPDATE dedup_ledger SET reservation_bytes = 0
             WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3
               AND state = 'admitted' AND reservation_bytes = ?4",
            rusqlite::params![
                key.peer_fp,
                key.incarnation,
                key.seq as i64,
                i64::try_from(reservation)
                    .map_err(|_| counter_error("reservation_bytes does not fit i64"))?
            ],
        )?;
        if changed != 1 {
            return Err(counter_error(
                "admitted row changed while draining orphan release",
            ));
        }
        let quota_exempt = match usage {
            Some(usage) => incarnation_is_quota_exempt(
                conn,
                peer_fp,
                &key.incarnation,
                usage.superseded_through_generation,
            )?,
            None => false,
        };
        if !quota_exempt {
            released_bytes =
                checked_u64_add(released_bytes, reservation, "abandoned reserved_bytes")?;
        }
    }

    #[cfg(any(test, feature = "fault-hooks"))]
    if released_bytes > 0
        && _store
            .fault_hooks
            .fail(FaultPoint::AfterLedgerAbandonRowsBeforeCounter)
    {
        return Err(fault_error(FaultPoint::AfterLedgerAbandonRowsBeforeCounter));
    }
    if released_bytes == 0 {
        return Ok(());
    }
    let usage =
        usage.ok_or_else(|| counter_error("abandoned row exists without ledger_peer_usage row"))?;
    update_usage_row(
        conn,
        peer_fp,
        LedgerUsageRow {
            row_count: checked_nonnegative(usage.row_count, "row_count")?,
            reserved_bytes: checked_counter_sub(
                usage.reserved_bytes,
                released_bytes,
                "reserved_bytes",
            )?,
            settled_bytes: checked_nonnegative(usage.settled_bytes, "settled_bytes")?,
            superseded_through_generation: usage.superseded_through_generation,
        },
    )
}

#[derive(Debug, Clone)]
struct LegacyAuthorityCandidate {
    peer_static: String,
    org: String,
    account: String,
    membership_epoch: u64,
    severity: AuthoritySeverity,
    device_epoch: u64,
}

fn authority_migration_marker_exists(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT 1 FROM fed_migration_markers WHERE name = ?1",
        [LEGACY_AUTHORITY_MIGRATION_MARKER],
        |_| Ok(()),
    )
    .optional()
    .map(|marker| marker.is_some())
}

fn preflight_legacy_exposure_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    let peer_keys = {
        let mut statement =
            tx.prepare("SELECT peer_pubkey_hex FROM fed_exposure ORDER BY peer_pubkey_hex")?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for peer_key in peer_keys {
        PublicKey::from_hex(&peer_key).map_err(|error| {
            authority_corruption(format!(
                "legacy exposure has invalid peer key {peer_key}: {error}"
            ))
        })?;
        let Some(record) = exposure_record_conn(tx, &peer_key)? else {
            return Err(authority_corruption(
                "legacy exposure row disappeared during migration preflight",
            ));
        };
        if let Some(entries) = record.org_grant_exposure {
            digest_exposure_set(&entries).map_err(|error| {
                authority_corruption(format!(
                    "legacy exposure for {peer_key} is invalid: {error}"
                ))
            })?;
        }
    }
    Ok(())
}

fn ensure_authority_migration_targets_empty_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    for table in [
        "account_standing",
        "device_binding",
        "local_org_authority",
        "org_authority_floor",
        "org_authority_regression",
        "legacy_unattributed_fence",
    ] {
        let exists: Option<i64> = tx
            .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_some() {
            return Err(authority_corruption(format!(
                "legacy authority migration requires an empty {table}"
            )));
        }
    }
    Ok(())
}

fn legacy_roster_rows_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<Vec<(PublicKey, RosterEntry)>> {
    let peer_keys = {
        let mut statement =
            tx.prepare("SELECT peer_pubkey_hex FROM roster ORDER BY peer_pubkey_hex ASC")?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    peer_keys
        .into_iter()
        .map(|peer_key| {
            let peer = PublicKey::from_hex(&peer_key).map_err(|error| {
                authority_corruption(format!(
                    "legacy roster has invalid peer key {peer_key}: {error}"
                ))
            })?;
            let entry = roster_entry_conn(tx, &peer_key)?.ok_or_else(|| {
                authority_corruption("legacy roster row disappeared during migration preflight")
            })?;
            Ok((peer, entry))
        })
        .collect()
}

fn merge_legacy_authority_candidates(
    candidates: &[LegacyAuthorityCandidate],
) -> rusqlite::Result<Vec<LegacyAuthorityCandidate>> {
    let mut by_account = BTreeMap::<(String, String), Vec<&LegacyAuthorityCandidate>>::new();
    for candidate in candidates {
        by_account
            .entry((candidate.org.clone(), candidate.account.clone()))
            .or_default()
            .push(candidate);
    }
    let mut merged = Vec::with_capacity(by_account.len());
    for ((org, account), candidates) in by_account {
        let max_epoch = candidates
            .iter()
            .map(|candidate| candidate.membership_epoch)
            .max()
            .ok_or_else(|| authority_corruption("legacy account group unexpectedly empty"))?;
        let max_epoch_severities = candidates
            .iter()
            .filter(|candidate| candidate.membership_epoch == max_epoch)
            .map(|candidate| candidate.severity)
            .collect::<BTreeSet<_>>();
        if max_epoch_severities.len() != 1 {
            return Err(authority_corruption(format!(
                "legacy authority migration found conflicting max-epoch rows for ({org}, {account})"
            )));
        }
        let severity = candidates
            .iter()
            .map(|candidate| candidate.severity)
            .max()
            .ok_or_else(|| authority_corruption("legacy account group unexpectedly empty"))?;
        merged.push(LegacyAuthorityCandidate {
            peer_static: String::new(),
            org,
            account,
            membership_epoch: max_epoch,
            severity,
            device_epoch: 0,
        });
    }
    Ok(merged)
}

fn legacy_account_standing(
    candidate: &LegacyAuthorityCandidate,
    migration_time_ms: u64,
) -> rusqlite::Result<AuthorityAccountStanding> {
    let (fenced_at_ms, retain_until_ms) = match candidate.severity {
        AuthoritySeverity::Suspended => (
            Some(migration_time_ms),
            Some(
                migration_time_ms
                    .checked_add(AUTHORITY_RETAIN_MS)
                    .ok_or_else(|| {
                        authority_corruption("legacy suspended retention deadline overflow")
                    })?,
            ),
        ),
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
            (Some(migration_time_ms), None)
        }
        AuthoritySeverity::Member => {
            return Err(authority_corruption(
                "legacy authority classifier admitted a member row",
            ));
        }
    };
    Ok(AuthorityAccountStanding {
        org: candidate.org.clone(),
        account: candidate.account.clone(),
        membership_epoch: candidate.membership_epoch,
        authority_version: 0,
        authority_version_floor: 0,
        conflict_at_version: None,
        severity: candidate.severity,
        generation: 0,
        provenance: None,
        policy: None,
        last_verified_ms: None,
        fenced_at_ms,
        retain_until_ms,
    })
}

fn insert_authority_device_binding_tx(
    tx: &rusqlite::Transaction<'_>,
    binding: &AuthorityDeviceBinding,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO device_binding
            (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            binding.peer_static,
            binding.account,
            authority_sql_value(binding.device_epoch, "device_epoch")?,
            authority_sql_value(binding.generation, "device_binding.generation")?,
            authority_sql_value(binding.last_seen_ms, "device_binding.last_seen_ms")?,
            authority_sql_value(binding.retain_until_ms, "device_binding.retain_until_ms")?,
        ],
    )?;
    Ok(())
}

fn insert_authority_local_org_tx(
    tx: &rusqlite::Transaction<'_>,
    local: &AuthorityLocalOrg,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO local_org_authority
            (org, membership_epoch, authority_version, authority_version_floor,
             severity, generation, fenced_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            local.org,
            authority_sql_value(local.membership_epoch, "local membership_epoch")?,
            authority_sql_value(local.authority_version, "local authority_version")?,
            authority_sql_value(
                local.authority_version_floor,
                "local authority_version_floor"
            )?,
            local.severity.as_sql(),
            authority_sql_value(local.generation, "local authority generation")?,
            local
                .fenced_at_ms
                .map(|value| authority_sql_value(value, "local fenced_at_ms"))
                .transpose()?,
        ],
    )?;
    Ok(())
}

fn verify_authority_migration_reconstruction_tx(
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    let account_keys = {
        let mut statement =
            tx.prepare("SELECT org, account FROM account_standing ORDER BY org, account")?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let mut expected_floors = BTreeMap::<String, u64>::new();
    for (org, account) in account_keys {
        let standing = authority_account_standing_conn(tx, &org, &account)?.ok_or_else(|| {
            authority_corruption("authority account row disappeared during reconstruction")
        })?;
        if let Some(policy) = standing.policy {
            let exposure =
                authority_exposure_set_conn(tx, policy.exposure_id)?.ok_or_else(|| {
                    authority_corruption("authority policy references a missing exposure set")
                })?;
            if *blake3::hash(&exposure.canonical_bytes).as_bytes() != exposure.content_hash {
                return Err(authority_corruption(
                    "authority exposure content hash does not match its canonical bytes",
                ));
            }
            if rederive_authority_payload_hash(&policy, exposure.content_hash)?
                != policy.payload_hash
            {
                return Err(authority_corruption(
                    "authority policy payload hash does not match durable columns",
                ));
            }
        }
        expected_floors
            .entry(standing.org)
            .and_modify(|floor| *floor = (*floor).max(standing.authority_version_floor))
            .or_insert(standing.authority_version_floor);
    }
    let local_rows = {
        let mut statement = tx
            .prepare("SELECT org, authority_version_floor FROM local_org_authority ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    nonnegative_i64(row.get(1)?, "local authority_version_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for (org, floor) in local_rows {
        expected_floors
            .entry(org)
            .and_modify(|current| *current = (*current).max(floor))
            .or_insert(floor);
    }
    let actual_floors = {
        let mut statement =
            tx.prepare("SELECT org, max_floor FROM org_authority_floor ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    nonnegative_i64(row.get(1)?, "org_authority_floor.max_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        rows
    };
    if actual_floors != expected_floors {
        return Err(authority_corruption(
            "org authority floors do not match their account and local rows",
        ));
    }
    Ok(())
}

fn rederive_authority_payload_hash(
    policy: &AuthorityPolicyRecord,
    exposure_hash: Digest,
) -> rusqlite::Result<Digest> {
    if policy.role.is_empty() {
        return Err(authority_corruption(
            "authority policy role must not be empty",
        ));
    }
    digest_authority_payload_from_exposure_hash(
        AuthorityPayload {
            role: &policy.role,
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential.as_digest_value(),
            ceiling_financial: policy.ceiling_financial.as_digest_value(),
        },
        &exposure_hash,
    )
    .map(|digest| *digest.hash())
    .map_err(|error| authority_corruption(error.to_string()))
}

struct PreparedAuthorityPolicy {
    /// Held as the typed digest rather than as its three components, so the
    /// hash-hit comparison below can go through `ExposureSetDigest`'s own
    /// equality check. Flattening it here would leave two implementations of
    /// one contract, and the copy that runs would be the untested one.
    exposure: ExposureSetDigest,
    payload_hash: Digest,
    role: String,
    ceiling_tier: u8,
    ceiling_credential: AuthorityCeiling,
    ceiling_financial: AuthorityCeiling,
}

fn prepare_authority_policy(
    policy: &AuthorityPolicyInput,
) -> Result<PreparedAuthorityPolicy, StoreError> {
    if policy.role.is_empty() {
        return Err(StoreError::Backend(
            "authority role must not be empty".to_string(),
        ));
    }
    let exposure = digest_exposure_set(&policy.exposure)
        .map_err(|error| StoreError::Backend(format!("invalid authority exposure: {error}")))?;
    let payload = digest_authority_payload(
        AuthorityPayload {
            role: &policy.role,
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential.as_digest_value(),
            ceiling_financial: policy.ceiling_financial.as_digest_value(),
        },
        &exposure,
    )
    .map_err(|error| StoreError::Backend(format!("invalid authority policy: {error}")))?;
    Ok(PreparedAuthorityPolicy {
        exposure,
        payload_hash: *payload.hash(),
        role: policy.role.clone(),
        ceiling_tier: policy.ceiling_tier,
        ceiling_credential: policy.ceiling_credential,
        ceiling_financial: policy.ceiling_financial,
    })
}

fn authority_corruption(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message.into(),
        )),
    )
}

fn authority_sql_value(value: u64, name: &str) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|_| counter_error(&format!("{name} exceeds SQLite INTEGER")))
}

fn validate_authority_key(value: &str, name: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.bytes().any(|byte| byte == 0) {
        return Err(StoreError::Backend(format!(
            "authority {name} must be non-empty text"
        )));
    }
    Ok(())
}

fn validate_authority_account_write(
    write: &AuthorityAccountStandingWrite,
) -> Result<(), StoreError> {
    validate_authority_key(&write.org, "org")?;
    validate_authority_key(&write.account, "account")?;
    if let Some(conflict_at_version) = write.conflict_at_version {
        if conflict_at_version != write.authority_version {
            return Err(StoreError::Backend(
                "authority conflict version must equal authority_version".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_authority_fence(fence: &AuthorityAccountFence) -> Result<(), StoreError> {
    validate_authority_key(&fence.org, "org")?;
    validate_authority_key(&fence.account, "account")?;
    if !fence.severity.is_fenced() {
        return Err(StoreError::Backend(
            "an authority fence must use a restrictive severity".to_string(),
        ));
    }
    if fence.severity == AuthoritySeverity::Suspended
        && fence
            .retain_until_ms
            .is_none_or(|retain_until_ms| retain_until_ms < fence.fenced_at_ms)
    {
        return Err(StoreError::Backend(
            "a suspended authority fence needs a retention deadline".to_string(),
        ));
    }
    if matches!(
        fence.severity,
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved
    ) && fence.retain_until_ms.is_some()
    {
        return Err(StoreError::Backend(
            "a permanent authority fence must not have a retention deadline".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_device_binding(binding: &AuthorityDeviceBinding) -> Result<(), StoreError> {
    validate_authority_key(&binding.peer_static, "peer_static")?;
    validate_authority_key(&binding.account, "account")?;
    if binding.retain_until_ms < binding.last_seen_ms {
        return Err(StoreError::Backend(
            "device binding retention precedes last_seen".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_local_org(write: &AuthorityLocalOrg) -> Result<(), StoreError> {
    validate_authority_key(&write.org, "org")?;
    if (write.severity == AuthoritySeverity::Member) != write.fenced_at_ms.is_none() {
        return Err(StoreError::Backend(
            "local authority severity and fence timestamp disagree".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_regression_latch(latch: &AuthorityRegressionLatch) -> Result<(), StoreError> {
    validate_authority_key(&latch.org, "org")?;
    if latch.required_floor <= latch.observed_version {
        return Err(StoreError::Backend(
            "regression required floor must exceed observed version".to_string(),
        ));
    }
    Ok(())
}

fn validate_authority_account_transition(
    current: Option<&AuthorityAccountStanding>,
    write: &AuthorityAccountStandingWrite,
) -> rusqlite::Result<()> {
    let Some(current) = current else {
        return Ok(());
    };
    if write.membership_epoch < current.membership_epoch {
        return Err(authority_corruption(
            "authority membership epoch must not regress",
        ));
    }
    if write.authority_version < current.authority_version {
        return Err(authority_corruption("authority version must not regress"));
    }
    if write.generation < current.generation {
        return Err(authority_corruption(
            "authority generation must not regress",
        ));
    }
    if write.severity < current.severity {
        return Err(authority_corruption("authority severity must not weaken"));
    }
    if let Some(conflict_at_version) = current.conflict_at_version {
        if write.authority_version <= conflict_at_version
            && write.conflict_at_version != Some(conflict_at_version)
        {
            return Err(authority_corruption(
                "a same-version authority conflict requires a strictly higher resolution version",
            ));
        }
    }
    Ok(())
}

fn validate_authority_account_write_comparison(
    current: Option<&AuthorityAccountStanding>,
    comparison: AuthorityVersionComparison,
    write: &AuthorityAccountStandingWrite,
) -> rusqlite::Result<()> {
    match comparison {
        AuthorityVersionComparison::StaleLineage
        | AuthorityVersionComparison::Stale
        | AuthorityVersionComparison::AuthorityVersionConflict
        | AuthorityVersionComparison::ProducerConflict => {
            return Err(authority_corruption(
                "authority write is not accepted by the authority-version comparison",
            ));
        }
        AuthorityVersionComparison::Refresh | AuthorityVersionComparison::AdvanceWatermark => {
            if let Some(current) = current {
                if write.generation != current.generation {
                    return Err(authority_corruption(
                        "an unchanged authority payload must not bump generation",
                    ));
                }
            }
        }
        AuthorityVersionComparison::NewLineage | AuthorityVersionComparison::ReplacePolicy => {
            if let Some(current) = current {
                let expected_generation = current
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| counter_error("authority account generation overflow"))?;
                if write.generation != expected_generation {
                    return Err(authority_corruption(
                        "a changed authority payload must advance generation exactly once",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_authority_account_shape(standing: &AuthorityAccountStanding) -> rusqlite::Result<()> {
    let policy_present = standing.policy.is_some();
    match standing.severity {
        AuthoritySeverity::Member => {
            if !policy_present
                || standing.last_verified_ms.is_none()
                || standing.fenced_at_ms.is_some()
                || standing.retain_until_ms.is_none()
            {
                return Err(authority_corruption(
                    "member authority row has an invalid policy or anchor",
                ));
            }
        }
        AuthoritySeverity::Suspended => {
            if standing.last_verified_ms.is_some()
                || standing.fenced_at_ms.is_none()
                || standing.retain_until_ms.is_none()
            {
                return Err(authority_corruption(
                    "suspended authority row has invalid anchors",
                ));
            }
        }
        AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
            if standing.last_verified_ms.is_some()
                || standing.fenced_at_ms.is_none()
                || standing.retain_until_ms.is_some()
            {
                return Err(authority_corruption(
                    "permanent authority row has invalid anchors",
                ));
            }
        }
    }
    let anchor = standing.fenced_at_ms.or(standing.last_verified_ms);
    if standing
        .retain_until_ms
        .zip(anchor)
        .is_some_and(|(retain_until_ms, anchor)| retain_until_ms < anchor)
    {
        return Err(authority_corruption(
            "authority retention precedes its anchor",
        ));
    }
    Ok(())
}

fn authority_boot_snapshot_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<AuthorityBootSnapshot> {
    enforce_authority_row_bounds(conn)?;

    let accounts = {
        let mut statement = conn.prepare(
            "SELECT org, account, membership_epoch, authority_version, authority_version_floor,
                    conflict_at_version, severity, generation, provenance, role, ceiling_tier,
                    ceiling_credential, ceiling_financial, exposure_id, payload_hash,
                    last_verified_ms, fenced_at_ms, retain_until_ms
               FROM account_standing ORDER BY org, account",
        )?;
        let rows = statement
            .query_map([], row_to_authority_account_standing)?
            .map(|row| {
                let row = row?;
                validate_authority_boot_key(&row.org, "account_standing.org")?;
                validate_authority_boot_key(&row.account, "account_standing.account")?;
                Ok(AuthorityBootAccount {
                    org: row.org,
                    account: row.account,
                    conflict_at_version: row.conflict_at_version,
                    severity: row.severity,
                    generation: row.generation,
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let devices = {
        let mut statement = conn.prepare(&format!(
            "SELECT {DEVICE_BINDING_COLUMNS}
               FROM device_binding ORDER BY peer_static, account"
        ))?;
        let rows = statement
            .query_map([], |row| {
                let binding = row_to_authority_device_binding(row)?;
                validate_authority_boot_key(&binding.peer_static, "device_binding.peer_static")?;
                validate_authority_boot_key(&binding.account, "device_binding.account")?;
                Ok(binding)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let local_orgs = {
        let mut statement = conn.prepare(&format!(
            "SELECT {LOCAL_ORG_AUTHORITY_COLUMNS} FROM local_org_authority ORDER BY org"
        ))?;
        let rows = statement
            .query_map([], |row| {
                let local = row_to_authority_local_org(row)?;
                validate_authority_boot_key(&local.org, "local_org_authority.org")?;
                Ok(local)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let org_floors = {
        let mut statement =
            conn.prepare("SELECT org, max_floor FROM org_authority_floor ORDER BY org")?;
        let rows = statement
            .query_map([], |row| {
                let org: String = row.get(0)?;
                validate_authority_boot_key(&org, "org_authority_floor.org")?;
                Ok((
                    org,
                    nonnegative_i64(row.get(1)?, "org_authority_floor.max_floor")?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let regressions = {
        let mut statement = conn.prepare(
            "SELECT org, observed_version, required_floor, latched_at_ms
               FROM org_authority_regression ORDER BY org",
        )?;
        let rows = statement
            .query_map([], |row| {
                let regression = AuthorityRegressionLatch {
                    org: row.get(0)?,
                    observed_version: nonnegative_i64(row.get(1)?, "observed_version")?,
                    required_floor: nonnegative_i64(row.get(2)?, "required_floor")?,
                    latched_at_ms: nonnegative_i64(row.get(3)?, "latched_at_ms")?,
                };
                validate_authority_boot_key(&regression.org, "org_authority_regression.org")?;
                Ok(regression)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    Ok(AuthorityBootSnapshot {
        accounts,
        devices,
        local_orgs,
        org_floors,
        regressions,
        legacy_unattributed_fence: authority_legacy_unattributed_fence_conn(conn)?,
    })
}

fn validate_authority_boot_key(value: &str, name: &'static str) -> rusqlite::Result<()> {
    validate_authority_key(value, name)
        .map_err(|error| authority_corruption(format!("invalid {name} at boot: {error}")))
}

fn authority_account_standing_conn(
    conn: &rusqlite::Connection,
    org: &str,
    account: &str,
) -> rusqlite::Result<Option<AuthorityAccountStanding>> {
    conn.query_row(
        "SELECT org, account, membership_epoch, authority_version, authority_version_floor,
                conflict_at_version, severity, generation, provenance, role, ceiling_tier,
                ceiling_credential, ceiling_financial, exposure_id, payload_hash,
                last_verified_ms, fenced_at_ms, retain_until_ms
           FROM account_standing WHERE org = ?1 AND account = ?2",
        rusqlite::params![org, account],
        row_to_authority_account_standing,
    )
    .optional()
}

fn row_to_authority_account_standing(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityAccountStanding> {
    let role = row.get::<_, Option<String>>(9)?;
    let ceiling_tier = row.get::<_, Option<i64>>(10)?;
    let ceiling_credential = row.get::<_, Option<String>>(11)?;
    let ceiling_financial = row.get::<_, Option<String>>(12)?;
    let exposure_id = row.get::<_, Option<i64>>(13)?;
    let payload_hash = row.get::<_, Option<Vec<u8>>>(14)?;
    let policy = match (
        role,
        ceiling_tier,
        ceiling_credential,
        ceiling_financial,
        exposure_id,
        payload_hash,
    ) {
        (None, None, None, None, None, None) => None,
        (
            Some(role),
            Some(ceiling_tier),
            Some(ceiling_credential),
            Some(ceiling_financial),
            Some(exposure_id),
            Some(payload_hash),
        ) if exposure_id > 0 => Some(AuthorityPolicyRecord {
            role,
            ceiling_tier: u8::try_from(ceiling_tier)
                .map_err(|_| authority_corruption("authority ceiling tier is invalid"))?,
            ceiling_credential: AuthorityCeiling::from_sql(&ceiling_credential, "credential")?,
            ceiling_financial: AuthorityCeiling::from_sql(&ceiling_financial, "financial")?,
            exposure_id,
            payload_hash: authority_digest_from_bytes(&payload_hash, "payload_hash")?,
        }),
        _ => {
            return Err(authority_corruption(
                "authority policy tuple is partial or invalid",
            ))
        }
    };
    let standing = AuthorityAccountStanding {
        org: row.get(0)?,
        account: row.get(1)?,
        membership_epoch: nonnegative_i64(row.get(2)?, "membership_epoch")?,
        authority_version: nonnegative_i64(row.get(3)?, "authority_version")?,
        authority_version_floor: nonnegative_i64(row.get(4)?, "authority_version_floor")?,
        conflict_at_version: row
            .get::<_, Option<i64>>(5)?
            .map(|value| nonnegative_i64(value, "conflict_at_version"))
            .transpose()?,
        severity: AuthoritySeverity::from_sql(&row.get::<_, String>(6)?)?,
        generation: nonnegative_i64(row.get(7)?, "authority generation")?,
        provenance: row.get(8)?,
        policy,
        last_verified_ms: row
            .get::<_, Option<i64>>(15)?
            .map(|value| nonnegative_i64(value, "last_verified_ms"))
            .transpose()?,
        fenced_at_ms: row
            .get::<_, Option<i64>>(16)?
            .map(|value| nonnegative_i64(value, "fenced_at_ms"))
            .transpose()?,
        retain_until_ms: row
            .get::<_, Option<i64>>(17)?
            .map(|value| nonnegative_i64(value, "retain_until_ms"))
            .transpose()?,
    };
    validate_authority_account_shape(&standing)?;
    Ok(standing)
}

fn authority_digest_from_bytes(value: &[u8], field: &str) -> rusqlite::Result<Digest> {
    value
        .try_into()
        .map_err(|_| authority_corruption(format!("{field} must be a 32-byte digest")))
}

fn authority_exposure_set_conn(
    conn: &rusqlite::Connection,
    id: i64,
) -> rusqlite::Result<Option<AuthorityExposureSet>> {
    conn.query_row(
        "SELECT id, content_hash, entry_count, payload FROM exposure_set WHERE id = ?1",
        [id],
        row_to_authority_exposure_set,
    )
    .optional()
}

fn authority_exposure_set_by_hash_conn(
    conn: &rusqlite::Connection,
    content_hash: &Digest,
) -> rusqlite::Result<Option<AuthorityExposureSet>> {
    conn.query_row(
        "SELECT id, content_hash, entry_count, payload FROM exposure_set WHERE content_hash = ?1",
        [content_hash.as_slice()],
        row_to_authority_exposure_set,
    )
    .optional()
}

fn row_to_authority_exposure_set(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityExposureSet> {
    let id = row.get::<_, i64>(0)?;
    if id <= 0 {
        return Err(authority_corruption(
            "authority exposure id must be positive",
        ));
    }
    let entry_count = row.get::<_, i64>(2)?;
    let entry_count = u32::try_from(entry_count)
        .map_err(|_| authority_corruption("authority exposure entry count is invalid"))?;
    Ok(AuthorityExposureSet {
        id,
        content_hash: authority_digest_from_bytes(&row.get::<_, Vec<u8>>(1)?, "content_hash")?,
        entry_count,
        canonical_bytes: row.get(3)?,
    })
}

fn ensure_authority_exposure_set_tx(
    tx: &rusqlite::Transaction<'_>,
    policy: &PreparedAuthorityPolicy,
) -> rusqlite::Result<AuthorityPolicyRecord> {
    if let Some(existing) = authority_exposure_set_by_hash_conn(tx, policy.exposure.hash())? {
        if !policy.exposure.matches_stored(
            &existing.content_hash,
            existing.entry_count,
            &existing.canonical_bytes,
        ) {
            return Err(authority_corruption(
                "authority exposure hash hit failed canonical verification",
            ));
        }
        return Ok(AuthorityPolicyRecord {
            role: policy.role.clone(),
            ceiling_tier: policy.ceiling_tier,
            ceiling_credential: policy.ceiling_credential,
            ceiling_financial: policy.ceiling_financial,
            exposure_id: existing.id,
            payload_hash: policy.payload_hash,
        });
    }
    tx.execute(
        "INSERT INTO exposure_set (content_hash, entry_count, payload) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            policy.exposure.hash().as_slice(),
            i64::from(policy.exposure.entry_count()),
            policy.exposure.canonical_bytes(),
        ],
    )?;
    let exposure_id = tx.last_insert_rowid();
    if exposure_id <= 0 {
        return Err(authority_corruption(
            "authority exposure insert returned an invalid id",
        ));
    }
    Ok(AuthorityPolicyRecord {
        role: policy.role.clone(),
        ceiling_tier: policy.ceiling_tier,
        ceiling_credential: policy.ceiling_credential,
        ceiling_financial: policy.ceiling_financial,
        exposure_id,
        payload_hash: policy.payload_hash,
    })
}

fn write_authority_account_standing_tx(
    tx: &rusqlite::Transaction<'_>,
    standing: &AuthorityAccountStanding,
) -> rusqlite::Result<()> {
    let (role, ceiling_tier, ceiling_credential, ceiling_financial, exposure_id, payload_hash) =
        match &standing.policy {
            Some(policy) => (
                Some(policy.role.as_str()),
                Some(i64::from(policy.ceiling_tier)),
                Some(policy.ceiling_credential.as_sql()),
                Some(policy.ceiling_financial.as_sql()),
                Some(policy.exposure_id),
                Some(policy.payload_hash.as_slice()),
            ),
            None => (None, None, None, None, None, None),
        };
    tx.execute(
        "INSERT INTO account_standing (
            org, account, membership_epoch, authority_version, authority_version_floor,
            conflict_at_version, severity, generation, provenance, role, ceiling_tier,
            ceiling_credential, ceiling_financial, exposure_id, payload_hash,
            last_verified_ms, fenced_at_ms, retain_until_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18
         ) ON CONFLICT(org, account) DO UPDATE SET
            membership_epoch = excluded.membership_epoch,
            authority_version = excluded.authority_version,
            authority_version_floor = excluded.authority_version_floor,
            conflict_at_version = excluded.conflict_at_version,
            severity = excluded.severity,
            generation = excluded.generation,
            provenance = excluded.provenance,
            role = excluded.role,
            ceiling_tier = excluded.ceiling_tier,
            ceiling_credential = excluded.ceiling_credential,
            ceiling_financial = excluded.ceiling_financial,
            exposure_id = excluded.exposure_id,
            payload_hash = excluded.payload_hash,
            last_verified_ms = excluded.last_verified_ms,
            fenced_at_ms = excluded.fenced_at_ms,
            retain_until_ms = excluded.retain_until_ms",
        rusqlite::params![
            &standing.org,
            &standing.account,
            authority_sql_value(standing.membership_epoch, "membership_epoch")?,
            authority_sql_value(standing.authority_version, "authority_version")?,
            authority_sql_value(standing.authority_version_floor, "authority_version_floor")?,
            standing
                .conflict_at_version
                .map(|value| authority_sql_value(value, "conflict_at_version"))
                .transpose()?,
            standing.severity.as_sql(),
            authority_sql_value(standing.generation, "authority generation")?,
            &standing.provenance,
            role,
            ceiling_tier,
            ceiling_credential,
            ceiling_financial,
            exposure_id,
            payload_hash,
            standing
                .last_verified_ms
                .map(|value| authority_sql_value(value, "last_verified_ms"))
                .transpose()?,
            standing
                .fenced_at_ms
                .map(|value| authority_sql_value(value, "fenced_at_ms"))
                .transpose()?,
            standing
                .retain_until_ms
                .map(|value| authority_sql_value(value, "retain_until_ms"))
                .transpose()?,
        ],
    )?;
    Ok(())
}

/// Column list for every full read of `device_binding`.
///
/// Paired with [`row_to_authority_device_binding`], which reads BY POSITION.
/// The list and the mapper are one contract and must stay together: a reader
/// that spells its own column list can transpose two same-typed columns and
/// produce a silently wrong struct -- no compiler error, no SQL error, and the
/// write path is unaffected because INSERT names its columns. Keeping both
/// single-copy means such a mistake changes EVERY read at once, which the
/// round-trip tests do catch.
const DEVICE_BINDING_COLUMNS: &str =
    "peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms";

fn row_to_authority_device_binding(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AuthorityDeviceBinding> {
    Ok(AuthorityDeviceBinding {
        peer_static: row.get(0)?,
        account: row.get(1)?,
        device_epoch: nonnegative_i64(row.get(2)?, "device_epoch")?,
        generation: nonnegative_i64(row.get(3)?, "device_binding.generation")?,
        last_seen_ms: nonnegative_i64(row.get(4)?, "device_binding.last_seen_ms")?,
        retain_until_ms: nonnegative_i64(row.get(5)?, "device_binding.retain_until_ms")?,
    })
}

fn authority_device_binding_conn(
    conn: &rusqlite::Connection,
    peer_static: &str,
    account: &str,
) -> rusqlite::Result<Option<AuthorityDeviceBinding>> {
    conn.query_row(
        &format!(
            "SELECT {DEVICE_BINDING_COLUMNS}
               FROM device_binding WHERE peer_static = ?1 AND account = ?2"
        ),
        rusqlite::params![peer_static, account],
        row_to_authority_device_binding,
    )
    .optional()
}

/// Column list for every full read of `local_org_authority`.
///
/// Kept single-copy with its positional mapper so a second list cannot drift
/// and silently transpose two same-typed columns; see [`DEVICE_BINDING_COLUMNS`]
/// for the full rationale. The exposed pair here is `authority_version` and
/// `authority_version_floor` -- the floor is the regression detector, so a
/// transposition compares an artifact against the wrong bound and fails OPEN.
const LOCAL_ORG_AUTHORITY_COLUMNS: &str = "org, membership_epoch, authority_version, \
     authority_version_floor, severity, generation, fenced_at_ms";

fn row_to_authority_local_org(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuthorityLocalOrg> {
    Ok(AuthorityLocalOrg {
        org: row.get(0)?,
        membership_epoch: nonnegative_i64(row.get(1)?, "local membership_epoch")?,
        authority_version: nonnegative_i64(row.get(2)?, "local authority_version")?,
        authority_version_floor: nonnegative_i64(row.get(3)?, "local authority_version_floor")?,
        severity: AuthoritySeverity::from_sql(&row.get::<_, String>(4)?)?,
        generation: nonnegative_i64(row.get(5)?, "local authority generation")?,
        fenced_at_ms: row
            .get::<_, Option<i64>>(6)?
            .map(|value| nonnegative_i64(value, "local fenced_at_ms"))
            .transpose()?,
    })
}

fn authority_local_org_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<AuthorityLocalOrg>> {
    conn.query_row(
        &format!("SELECT {LOCAL_ORG_AUTHORITY_COLUMNS} FROM local_org_authority WHERE org = ?1"),
        [org],
        row_to_authority_local_org,
    )
    .optional()
}

fn authority_org_floor_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT max_floor FROM org_authority_floor WHERE org = ?1",
        [org],
        |row| nonnegative_i64(row.get(0)?, "org_authority_floor.max_floor"),
    )
    .optional()
}

fn advance_authority_org_floor_tx(
    tx: &rusqlite::Transaction<'_>,
    org: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO org_authority_floor (org, max_floor) VALUES (?1, ?2)
         ON CONFLICT(org) DO UPDATE SET max_floor = MAX(max_floor, excluded.max_floor)",
        rusqlite::params![
            org,
            authority_sql_value(floor, "org_authority_floor.max_floor")?
        ],
    )?;
    Ok(())
}

fn authority_regression_latch_conn(
    conn: &rusqlite::Connection,
    org: &str,
) -> rusqlite::Result<Option<AuthorityRegressionLatch>> {
    conn.query_row(
        "SELECT org, observed_version, required_floor, latched_at_ms
           FROM org_authority_regression WHERE org = ?1",
        [org],
        |row| {
            Ok(AuthorityRegressionLatch {
                org: row.get(0)?,
                observed_version: nonnegative_i64(row.get(1)?, "observed_version")?,
                required_floor: nonnegative_i64(row.get(2)?, "required_floor")?,
                latched_at_ms: nonnegative_i64(row.get(3)?, "latched_at_ms")?,
            })
        },
    )
    .optional()
}

fn authority_legacy_unattributed_fence_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT latched_at_ms FROM legacy_unattributed_fence WHERE id = 1",
        [],
        |row| nonnegative_i64(row.get(0)?, "legacy_unattributed_fence.latched_at_ms"),
    )
    .optional()
}

fn authority_fault_after_account_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(any(test, feature = "fault-hooks"))]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterAccountBeforeOrgFloor)
    {
        return Err(fault_error(FaultPoint::AuthorityAfterAccountBeforeOrgFloor));
    }
    Ok(())
}

fn authority_fault_after_local_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(any(test, feature = "fault-hooks"))]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterLocalBeforeOrgFloor)
    {
        return Err(fault_error(FaultPoint::AuthorityAfterLocalBeforeOrgFloor));
    }
    Ok(())
}

fn authority_fault_after_regression_write(_store: &FedStore) -> rusqlite::Result<()> {
    #[cfg(any(test, feature = "fault-hooks"))]
    if _store
        .fault_hooks
        .fail(FaultPoint::AuthorityAfterRegressionBeforeCommit)
    {
        return Err(fault_error(
            FaultPoint::AuthorityAfterRegressionBeforeCommit,
        ));
    }
    Ok(())
}

fn roster_entries_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(PublicKey, RosterEntry)>> {
    let mut statement = conn.prepare(
        "SELECT peer_pubkey_hex, provenance, roster_version, device_epoch,
                org, account, membership_epoch, grant_ref,
                session_assertion_anchor_ms, reenrollment_enrollment_id,
                resync_required, device_class
         FROM roster ORDER BY peer_pubkey_hex ASC",
    )?;
    let rows = statement
        .query_map([], |row| {
            let peer_hex: String = row.get(0)?;
            let provenance: String = row.get(1)?;
            let roster_version = nonnegative_i64(row.get(2)?, "roster_version")?;
            let device_epoch = nonnegative_i64(row.get(3)?, "device_epoch")?;
            let membership_epoch = row
                .get::<_, Option<i64>>(6)?
                .map(|value| nonnegative_i64(value, "membership_epoch"))
                .transpose()?;
            let session_assertion_anchor_ms = row
                .get::<_, Option<i64>>(8)?
                .map(|value| nonnegative_i64(value, "session_assertion_anchor_ms"))
                .transpose()?;
            let entry = decode_roster_entry(
                &provenance,
                roster_version,
                device_epoch,
                row.get(4)?,
                row.get(5)?,
                membership_epoch,
                row.get(7)?,
                session_assertion_anchor_ms,
                row.get(9)?,
                row.get::<_, i64>(10)? != 0,
                row.get(11)?,
            )
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            Ok((peer_hex, entry))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(peer_hex, entry)| {
            PublicKey::from_hex(&peer_hex)
                .map(|peer| (peer, entry))
                .map_err(|error| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(StoreError::Backend(format!(
                        "roster peer key {peer_hex}: {error}"
                    ))))
                })
        })
        .collect()
}

fn delete_peer_projections_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    for table in ["fed_exposure", "rdv_registry_platform"] {
        if table_exists(conn, table)? {
            conn.execute(
                &format!("DELETE FROM {table} WHERE peer_pubkey_hex = ?1"),
                [peer_hex],
            )?;
        }
    }
    Ok(())
}

fn roster_entry_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<RosterEntry>> {
    conn.query_row(
        "SELECT provenance, roster_version, device_epoch, org, account,
                membership_epoch, grant_ref, session_assertion_anchor_ms,
                reenrollment_enrollment_id, resync_required, device_class
         FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_hex],
        |row| {
            let membership_epoch = row
                .get::<_, Option<i64>>(5)?
                .map(|value| nonnegative_i64(value, "membership_epoch"))
                .transpose()?;
            let session_assertion_anchor_ms = row
                .get::<_, Option<i64>>(7)?
                .map(|value| nonnegative_i64(value, "session_assertion_anchor_ms"))
                .transpose()?;
            decode_roster_entry(
                &row.get::<_, String>(0)?,
                nonnegative_i64(row.get(1)?, "roster_version")?,
                nonnegative_i64(row.get(2)?, "device_epoch")?,
                row.get(3)?,
                row.get(4)?,
                membership_epoch,
                row.get(6)?,
                session_assertion_anchor_ms,
                row.get(8)?,
                row.get::<_, i64>(9)? != 0,
                row.get(10)?,
            )
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
        },
    )
    .optional()
}

fn write_roster_entry_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    entry: &RosterEntry,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO roster
            (peer_pubkey_hex, provenance, roster_version, device_epoch,
             org, account, membership_epoch, grant_ref,
             session_assertion_anchor_ms, reenrollment_enrollment_id,
             resync_required)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
            provenance = excluded.provenance,
            roster_version = excluded.roster_version,
            device_epoch = excluded.device_epoch,
            org = excluded.org,
            account = excluded.account,
            membership_epoch = excluded.membership_epoch,
            grant_ref = excluded.grant_ref,
            session_assertion_anchor_ms = excluded.session_assertion_anchor_ms,
            reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
            resync_required = excluded.resync_required",
        rusqlite::params![
            peer_hex,
            encode_provenance(entry.provenance),
            i64::try_from(entry.roster_version)
                .map_err(|_| counter_error("roster_version exceeds SQLite INTEGER"))?,
            i64::try_from(entry.device_epoch)
                .map_err(|_| counter_error("device_epoch exceeds SQLite INTEGER"))?,
            entry.org,
            entry.account,
            entry
                .membership_epoch
                .map(i64::try_from)
                .transpose()
                .map_err(|_| counter_error("membership_epoch exceeds SQLite INTEGER"))?,
            entry.grant_ref,
            entry
                .session_assertion_anchor_ms
                .map(i64::try_from)
                .transpose()
                .map_err(|_| {
                    counter_error("session_assertion_anchor_ms exceeds SQLite INTEGER")
                })?,
            entry.reenrollment_enrollment_id,
            i64::from(entry.resync_required),
        ],
    )?;
    Ok(())
}

fn exposure_record_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<DurableExposureRecord>> {
    conn.query_row(
        "SELECT org_grant_exposure, exposure_provenance,
                exposure_generation, authority_generation
         FROM fed_exposure WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_hex],
        |row| {
            let exposure_json = row.get::<_, Option<String>>(0)?;
            let exposure = exposure_json
                .as_deref()
                .map(|json| {
                    parse_federation_exposure(json.as_bytes()).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(error),
                        )
                    })
                })
                .transpose()?;
            let provenance = match row.get::<_, String>(1)?.as_str() {
                "local" => ExposureProvenance::Local,
                "org_grant" => ExposureProvenance::OrgGrant,
                value => {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown exposure provenance {value}"),
                        )),
                    ));
                }
            };
            Ok(DurableExposureRecord {
                org_grant_exposure: exposure,
                exposure_provenance: provenance,
                exposure_generation: nonnegative_i64(row.get(2)?, "exposure_generation")?,
                authority_generation: nonnegative_i64(row.get(3)?, "authority_generation")?,
            })
        },
    )
    .optional()
}

fn carry_forward_exposure_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<DurableExposureRecord> {
    let record = exposure_record_conn(conn, peer_hex)?.unwrap_or(DurableExposureRecord {
        org_grant_exposure: None,
        exposure_provenance: ExposureProvenance::Local,
        exposure_generation: 0,
        authority_generation: 0,
    });
    let exposure_json = record
        .org_grant_exposure
        .as_deref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("serialize exposure record: {error}"),
                )),
            )
        })?;
    let provenance = match record.exposure_provenance {
        ExposureProvenance::Local => "local",
        ExposureProvenance::OrgGrant => "org_grant",
    };
    let exposure_generation = i64::try_from(record.exposure_generation).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Integer,
            Box::new(counter_error("exposure_generation exceeds SQLite INTEGER")),
        )
    })?;
    let authority_generation = i64::try_from(record.authority_generation).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Integer,
            Box::new(counter_error("authority_generation exceeds SQLite INTEGER")),
        )
    })?;
    conn.execute(
        "INSERT INTO fed_exposure
            (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
             exposure_generation, authority_generation)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
            org_grant_exposure = excluded.org_grant_exposure,
            exposure_provenance = excluded.exposure_provenance,
            exposure_generation = excluded.exposure_generation,
            authority_generation = excluded.authority_generation",
        rusqlite::params![
            peer_hex,
            exposure_json,
            provenance,
            exposure_generation,
            authority_generation,
        ],
    )?;
    Ok(record)
}

fn encode_provenance(provenance: Provenance) -> &'static str {
    match provenance {
        Provenance::Local(LocalTrust::Pending) => "local_pending",
        Provenance::Local(LocalTrust::Verified) => "local_verified",
        Provenance::Local(LocalTrust::Revoked) => "local_revoked",
        Provenance::OrgGrant(OrgMembership::Member) => "org_member",
        Provenance::OrgGrant(OrgMembership::Suspended) => "org_suspended",
        Provenance::OrgGrant(OrgMembership::Dissolved) => "org_dissolved",
        Provenance::OrgGrant(OrgMembership::Tombstoned) => "org_tombstoned",
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_roster_entry(
    provenance: &str,
    roster_version: u64,
    device_epoch: u64,
    org: Option<String>,
    account: Option<String>,
    membership_epoch: Option<u64>,
    grant_ref: Option<String>,
    session_assertion_anchor_ms: Option<u64>,
    reenrollment_enrollment_id: Option<String>,
    resync_required: bool,
    device_class: Option<DeviceClass>,
) -> Result<RosterEntry, StoreError> {
    let provenance = match provenance {
        "local_pending" => Provenance::Local(LocalTrust::Pending),
        "local_verified" => Provenance::Local(LocalTrust::Verified),
        "local_revoked" => Provenance::Local(LocalTrust::Revoked),
        "org_member" => Provenance::OrgGrant(OrgMembership::Member),
        "org_suspended" => Provenance::OrgGrant(OrgMembership::Suspended),
        "org_dissolved" => Provenance::OrgGrant(OrgMembership::Dissolved),
        "org_tombstoned" => Provenance::OrgGrant(OrgMembership::Tombstoned),
        other => {
            return Err(StoreError::Backend(format!(
                "unknown roster provenance '{other}'"
            )))
        }
    };
    Ok(RosterEntry {
        provenance,
        roster_version,
        device_epoch,
        org,
        account,
        membership_epoch,
        grant_ref,
        session_assertion_anchor_ms,
        reenrollment_enrollment_id,
        resync_required,
        device_class,
    })
}

/// Read durable roster authority from the CLI without creating a store or schema.
pub fn roster_cli_effective_verified(
    path: &Path,
    peer_pubkey_hex: &str,
) -> Result<bool, StoreError> {
    let conn = open_read_only_store(path)?;
    let provenance: Option<String> = conn
        .query_row(
            "SELECT provenance FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_pubkey_hex],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::Backend(format!("read roster authority: {error}")))?;
    let verified = match provenance.as_deref() {
        None => false,
        Some("local_verified") | Some("org_member") => true,
        Some("local_pending")
        | Some("local_revoked")
        | Some("org_suspended")
        | Some("org_dissolved")
        | Some("org_tombstoned") => false,
        Some(other) => {
            return Err(StoreError::Backend(format!(
                "unknown roster provenance '{other}'"
            )))
        }
    };
    Ok(verified)
}

fn checked_nonnegative(value: i64, name: &str) -> rusqlite::Result<i64> {
    if value < 0 {
        return Err(counter_error(&format!("{name} is negative")));
    }
    Ok(value)
}

fn nonnegative_i64(value: i64, name: &str) -> rusqlite::Result<u64> {
    Ok(checked_nonnegative(value, name)? as u64)
}

fn checked_counter_add(value: i64, delta: u64, name: &str) -> rusqlite::Result<i64> {
    let value = checked_nonnegative(value, name)?;
    let delta = i64::try_from(delta)
        .map_err(|_| counter_error(&format!("{name} increment does not fit i64")))?;
    value
        .checked_add(delta)
        .ok_or_else(|| counter_error(&format!("{name} overflow")))
}

fn checked_counter_sub(value: i64, delta: u64, name: &str) -> rusqlite::Result<i64> {
    let value = checked_nonnegative(value, name)?;
    let delta = i64::try_from(delta)
        .map_err(|_| counter_error(&format!("{name} decrement does not fit i64")))?;
    value
        .checked_sub(delta)
        .filter(|next| *next >= 0)
        .ok_or_else(|| counter_error(&format!("{name} underflow")))
}

fn checked_u64_add(value: u64, delta: u64, name: &str) -> rusqlite::Result<u64> {
    value
        .checked_add(delta)
        .ok_or_else(|| counter_error(&format!("{name} overflow")))
}

fn counter_error(message: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("serving ledger invariant: {message}"))
}

#[cfg(any(test, feature = "fault-hooks"))]
fn fault_error(point: FaultPoint) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("fault injected at {point:?}"))
}

/// Read a counter's persisted reservation high-water (0 when never reserved).
fn load_reserved(store: &SqliteStore, name: &str) -> Result<u64, StoreError> {
    store.with_conn(|conn| {
        conn.query_row(
            "SELECT COALESCE((SELECT reserved FROM fed_counters WHERE name = ?1), 0)",
            rusqlite::params![name],
            |r| r.get::<_, i64>(0).map(|v| v as u64),
        )
    })
}

/// Checkpoint hashes are stored as blobs, while accepting text from manually
/// created databases so a legacy or operator-created seal remains readable.
fn audit_checkpoint_hash(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<String> {
    match row.get_ref(column)? {
        rusqlite::types::ValueRef::Blob(hash) | rusqlite::types::ValueRef::Text(hash) => {
            Ok(String::from_utf8_lossy(hash).into_owned())
        }
        value => Err(rusqlite::Error::InvalidColumnType(
            column,
            "sealed_row_hash".to_string(),
            value.data_type(),
        )),
    }
}

/// Read the predecessor while the append transaction owns the serialized write
/// lock. A full prune leaves no row, so the seal becomes the next chain root.
fn audit_predecessor_hash(transaction: &rusqlite::Transaction<'_>) -> rusqlite::Result<String> {
    let newest_row: Option<String> = transaction
        .query_row(
            "SELECT row_hash FROM fed_audit ORDER BY row_id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(row_hash) = newest_row {
        return Ok(row_hash);
    }

    let checkpoint_hash: Option<String> = transaction
        .query_row(
            "SELECT sealed_row_hash FROM fed_audit_checkpoint WHERE id = 1",
            [],
            |row| audit_checkpoint_hash(row, 0),
        )
        .optional()?;
    Ok(checkpoint_hash.unwrap_or_else(|| GENESIS_HASH.to_string()))
}

/// NULL-tolerant logical max for the prune targets: a mixed NULL/non-NULL
/// pair selects the non-NULL value (never becomes NULL); both NULL -> None.
/// This is `max(K_age, K_cap)` where either target may be absent.
fn null_tolerant_max(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn verify_audit_rows(
    transaction: &rusqlite::Transaction<'_>,
    sealed_row_id: Option<i64>,
    expected_prev: String,
) -> rusqlite::Result<(bool, Option<i64>)> {
    verify_audit_rows_through(transaction, sealed_row_id, expected_prev, None)
}

pub(crate) fn audit_chain_broken_row(error: &StoreError) -> Option<i64> {
    match error {
        StoreError::Backend(message) => message
            .strip_prefix("audit_chain_broken at row_id ")?
            .parse()
            .ok(),
        _ => None,
    }
}

fn verify_audit_rows_through(
    transaction: &rusqlite::Transaction<'_>,
    sealed_row_id: Option<i64>,
    mut expected_prev: String,
    through_row_id: Option<i64>,
) -> rusqlite::Result<(bool, Option<i64>)> {
    let query = "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module,
                tool, decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version
         FROM fed_audit WHERE row_id > ?1 AND row_id <= ?2 ORDER BY row_id ASC";
    let mut statement = transaction.prepare(query)?;
    let mut rows = statement.query(rusqlite::params![
        sealed_row_id.unwrap_or(i64::MIN),
        through_row_id.unwrap_or(i64::MAX)
    ])?;
    let mut saw_row = false;
    let mut broken_at = None;
    while let Some(row) = rows.next()? {
        let row_id: i64 = row.get(0)?;
        if !saw_row && sealed_row_id.is_none() && row_id != 1 {
            return Ok((true, Some(row_id)));
        }
        saw_row = true;
        let event = AuditEvent {
            ts_unix_ms: row.get::<_, i64>(1)? as u64,
            peer_fingerprint: row.get(2)?,
            incarnation: row.get(3)?,
            seq: row.get::<_, i64>(4)? as u64,
            module: row.get(5)?,
            tool: row.get(6)?,
            decision: row.get(7)?,
            outcome: row.get(8)?,
            duration_ms: row
                .get::<_, Option<i64>>(9)?
                .map(|duration| duration as u64),
            detail: row.get(10)?,
        };
        let prev_hash: String = row.get(11)?;
        let row_hash: String = row.get(12)?;
        let hash_version: i64 = row.get(13)?;
        let legacy_row_carries_detail = matches!(
            hash_version,
            LEGACY_AUDIT_HASH_VERSION | PREVIOUS_AUDIT_HASH_VERSION
        ) && event.detail.is_some();
        if !matches!(
            hash_version,
            LEGACY_AUDIT_HASH_VERSION | PREVIOUS_AUDIT_HASH_VERSION | AUDIT_HASH_VERSION
        ) || legacy_row_carries_detail
            || prev_hash != expected_prev
            || row_hash != hash_row(&prev_hash, &event, hash_version)
        {
            broken_at = Some(row_id);
            break;
        }
        expected_prev = row_hash;
    }
    Ok((saw_row, broken_at))
}

fn with_audit_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        transaction.commit()?;
        Ok(value)
    })
}

fn authority_capacity_error(message: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("node_authority_capacity: {}", message.into()))
}

fn measure_authority_bytes_from_source(
    conn: &rusqlite::Connection,
    source: &str,
) -> rusqlite::Result<u64> {
    // The source is an internal relation name. Keeping it as a parameter makes
    // the unavailable-measurement path testable without weakening the boot probe.
    let query = format!(
        "SELECT COALESCE(SUM(pgsize), 0) FROM {source}
          WHERE name IN (
              SELECT name FROM sqlite_master
               WHERE tbl_name IN (
                   'account_standing', 'exposure_set', 'device_binding',
                   'local_org_authority', 'org_authority_floor',
                   'org_authority_regression', 'legacy_unattributed_fence'
               )
          )"
    );
    let bytes: i64 = conn.query_row(&query, [], |row| row.get(0))?;
    u64::try_from(bytes)
        .map_err(|_| authority_corruption("authority dbstat byte count is negative"))
}

fn measure_authority_bytes(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
    measure_authority_bytes_from_source(conn, "dbstat")
}

fn probe_authority_byte_budget_from_source(
    conn: &rusqlite::Connection,
    source: &str,
    limit: u64,
) -> rusqlite::Result<()> {
    let bytes = measure_authority_bytes_from_source(conn, source)?;
    if bytes > limit {
        return Err(authority_capacity_error(format!(
            "authority tables occupy {bytes} bytes at boot"
        )));
    }
    Ok(())
}

fn probe_authority_byte_budget(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        probe_authority_byte_budget_from_source(conn, "dbstat", MAX_AUTHORITY_BYTES)
    })
}

fn enforce_authority_row_bounds(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for table in AUTHORITY_TABLES {
        let count: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        if count > MAX_AUTHORITY_ROWS {
            return Err(authority_capacity_error(format!(
                "authority table {table} has {count} rows, exceeding limit {MAX_AUTHORITY_ROWS}"
            )));
        }
    }
    Ok(())
}

fn probe_authority_row_budget(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(enforce_authority_row_bounds)
}

#[cfg(test)]
fn authority_byte_limit(store: &FedStore) -> u64 {
    store.authority_byte_limit.load(Ordering::SeqCst)
}

#[cfg(not(test))]
fn authority_byte_limit(_store: &FedStore) -> u64 {
    MAX_AUTHORITY_BYTES
}

fn enforce_authority_bounds(
    store: &FedStore,
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    let bytes = measure_authority_bytes(tx)?;
    let limit = authority_byte_limit(store);
    if bytes > limit {
        return Err(authority_capacity_error(format!(
            "authority tables occupy {bytes} bytes, exceeding limit {limit}"
        )));
    }
    enforce_authority_row_bounds(tx)
}

fn with_authority_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        // F12-CLASS-BUDGET checks the transaction's uncommitted authority pages
        // before commit, so an over-limit candidate rolls back when it is dropped.
        enforce_authority_bounds(store, &transaction)?;
        transaction.commit()?;
        #[cfg(test)]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(value)
    })
}

fn collect_unreferenced_exposure_sets_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM exposure_set
          WHERE NOT EXISTS (
              SELECT 1 FROM account_standing
               WHERE account_standing.exposure_id = exposure_set.id
          )",
        [],
    )?;
    Ok(())
}

fn authority_retention_sweep_tx(
    tx: &rusqlite::Transaction<'_>,
    now_ms: u64,
) -> rusqlite::Result<AuthorityRetentionResult> {
    let account_candidates = {
        let mut statement = tx.prepare(
            "SELECT org, account, severity, last_verified_ms, fenced_at_ms,
                    retain_until_ms
               FROM account_standing
              ORDER BY org, account",
        )?;
        let rows = statement
            .query_map([], |row| {
                // F12-CLASS-RETENTION requires severity to determine disposition
                // before the deadline is read; NULL is not a permanent marker.
                let severity = AuthoritySeverity::from_sql(&row.get::<_, String>(2)?)?;
                let last_verified_ms = row.get::<_, Option<i64>>(3)?;
                let fenced_at_ms = row.get::<_, Option<i64>>(4)?;
                let (anchor, retain_until_ms) = match severity {
                    AuthoritySeverity::Member => {
                        if last_verified_ms.is_none() || fenced_at_ms.is_some() {
                            return Err(authority_corruption(
                                "member authority row has invalid retention anchors",
                            ));
                        }
                        (last_verified_ms, row.get::<_, Option<i64>>(5)?)
                    }
                    AuthoritySeverity::Suspended => {
                        if last_verified_ms.is_some() || fenced_at_ms.is_none() {
                            return Err(authority_corruption(
                                "suspended authority row has invalid retention anchors",
                            ));
                        }
                        (fenced_at_ms, row.get::<_, Option<i64>>(5)?)
                    }
                    AuthoritySeverity::Tombstoned | AuthoritySeverity::Dissolved => {
                        let retain_until_ms = row.get::<_, Option<i64>>(5)?;
                        if last_verified_ms.is_some()
                            || fenced_at_ms.is_none()
                            || retain_until_ms.is_some()
                        {
                            return Err(authority_corruption(
                                "permanent authority row has invalid retention anchors",
                            ));
                        }
                        return Ok(None);
                    }
                };
                let anchor = anchor.ok_or_else(|| {
                    authority_corruption("reclaimable authority row is missing its anchor")
                })?;
                let retain_until_ms = retain_until_ms.ok_or_else(|| {
                    authority_corruption(
                        "reclaimable authority row is missing its retention deadline",
                    )
                })?;
                if retain_until_ms < anchor {
                    return Err(authority_corruption(
                        "authority retention deadline precedes its anchor",
                    ));
                }
                let anchor = nonnegative_i64(anchor, "authority retention anchor")?;
                let retain_until_ms =
                    nonnegative_i64(retain_until_ms, "authority retention deadline")?;
                if now_ms < anchor as u64 || now_ms < retain_until_ms as u64 {
                    return Ok(None);
                }
                Ok(Some((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    severity,
                )))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().flatten().collect::<Vec<_>>()
    };

    let device_candidates = {
        let mut statement = tx.prepare(
            "SELECT peer_static, account, last_seen_ms, retain_until_ms
               FROM device_binding
              ORDER BY peer_static, account",
        )?;
        let rows = statement
            .query_map([], |row| {
                let last_seen_ms = nonnegative_i64(row.get(2)?, "device_binding.last_seen_ms")?;
                let retain_until_ms =
                    nonnegative_i64(row.get(3)?, "device_binding.retain_until_ms")?;
                if retain_until_ms < last_seen_ms {
                    return Err(authority_corruption(
                        "device binding retention deadline precedes last_seen",
                    ));
                }
                // A clock rollback retains the row when now precedes last_seen.
                if now_ms < last_seen_ms as u64 || now_ms < retain_until_ms as u64 {
                    return Ok(None);
                }
                Ok(Some((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().flatten().collect::<Vec<_>>()
    };

    let mut result = AuthorityRetentionResult::default();
    for (peer_static, account) in device_candidates {
        result.device_bindings_reclaimed += u64::try_from(tx.execute(
            "DELETE FROM device_binding WHERE peer_static = ?1 AND account = ?2",
            rusqlite::params![peer_static, account],
        )?)
        .map_err(|_| authority_corruption("device retention count overflow"))?;
    }

    for (org, account, severity) in account_candidates {
        // The v26 schema has no durable session-reference relation, so this
        // predicate evaluates the stored device bindings only.
        let has_device: bool = tx.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM device_binding WHERE account = ?1
             )",
            [&account],
            |row| row.get(0),
        )?;
        if has_device {
            continue;
        }
        result.account_standings_reclaimed += u64::try_from(tx.execute(
            "DELETE FROM account_standing
              WHERE org = ?1 AND account = ?2 AND severity = ?3",
            rusqlite::params![org, account, severity.as_sql()],
        )?)
        .map_err(|_| authority_corruption("account retention count overflow"))?;
    }
    result.exposure_sets_collected = u64::try_from({
        let before: i64 =
            tx.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))?;
        collect_unreferenced_exposure_sets_tx(tx)?;
        let after: i64 = tx.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))?;
        before.saturating_sub(after)
    })
    .map_err(|_| authority_corruption("exposure collection count overflow"))?;
    Ok(result)
}

/// The durable half of what the one accessor may serve for a peer, before any
/// gate: see [`FedStore::learned_facts_read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedFacts {
    /// The id the pairing ceremony bound, the only source of a peer's name.
    pub bound_machine_id: Option<String>,
    /// The peer has announced an id other than the bound one.
    pub name_withheld: bool,
    pub key_record: Option<KeyRecord>,
    /// The durable row is `effective_verified()`.
    pub row_verified: bool,
    pub row_tombstoned: bool,
}

/// What the session writer did with one hello's announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFactsOutcome {
    /// The in-transaction re-read refused the write; nothing was written.
    Skipped(SessionFactsSkip),
    Applied {
        /// The announced id contradicts the bound one; the name is withheld.
        name_conflict: Option<MachineIdConflict>,
        /// What happened to each kind the hello announced. A kind the hello
        /// did not name is absent here and was left as stored.
        keys: BTreeMap<String, KeyOutcome>,
    },
}

/// Why the session writer wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFactsSkip {
    RowAbsent,
    NotVerified,
    Tombstoned,
    /// A pairing ceremony stamped the row after the session captured it.
    CeremonySinceCapture,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineIdConflict {
    pub bound: String,
    pub announced: String,
}

/// One row of the per-kind receive table (N1 design §3.3), for one kind a
/// hello announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    /// Nothing was stored for the kind; the announced key now is.
    Stored,
    /// A higher version replaced the stored key.
    Replaced,
    /// Same version, same key.
    Unchanged,
    /// Same version, different key: the sender's counter went backwards, and
    /// the stored key of that kind is dropped.
    DroppedConflict,
    /// A lower version than the stored one: the stored key is kept.
    KeptStored { keys_differ: bool },
    /// A kind not held yet, while the peer already has the most kinds a
    /// record may carry stored: it is not stored. Without this a peer could
    /// grow its stored record without bound, four new kinds per session,
    /// because a stored kind is never cleared by omission.
    RefusedOverKindLimit,
}

impl KeyOutcome {
    /// Whether this outcome is one an operator should be warned about.
    pub fn warns(self) -> bool {
        matches!(
            self,
            Self::DroppedConflict
                | Self::KeptStored { keys_differ: true }
                | Self::RefusedOverKindLimit
        )
    }
}

/// The per-kind receive table: what happens to one kind announced as
/// `announced` while `stored` is held for it and `held_kinds` kinds are held
/// in all. Keys are compared by content; the version only orders two
/// different keys.
fn apply_announced_key(
    stored: Option<&VersionedKey>,
    announced: &VersionedKey,
    held_kinds: usize,
) -> KeyOutcome {
    let Some(stored) = stored else {
        if held_kinds >= KEY_RECORD_MAX_KINDS {
            return KeyOutcome::RefusedOverKindLimit;
        }
        return KeyOutcome::Stored;
    };
    let keys_differ = stored.public != announced.public;
    if announced.version > stored.version {
        KeyOutcome::Replaced
    } else if announced.version == stored.version {
        if keys_differ {
            KeyOutcome::DroppedConflict
        } else {
            KeyOutcome::Unchanged
        }
    } else {
        KeyOutcome::KeptStored { keys_differ }
    }
}

/// A peer's stored keys, one row per kind, read on the caller's connection.
fn read_stored_keys(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<BTreeMap<String, VersionedKey>> {
    let mut statement =
        conn.prepare("SELECT kind, pub, version FROM peer_keys WHERE peer_pubkey_hex = ?1")?;
    let rows = statement.query_map(rusqlite::params![peer_hex], |row| {
        let version = nonnegative_i64(row.get(2)?, "peer_keys.version")?;
        Ok((
            row.get::<_, String>(0)?,
            VersionedKey::new(row.get::<_, String>(1)?, version),
        ))
    })?;
    rows.collect()
}

/// The stored keys as a record, or `None` when none is held. Rows that could
/// not have been written from a bounded hello are store corruption.
fn stored_key_record(keys: BTreeMap<String, VersionedKey>) -> rusqlite::Result<Option<KeyRecord>> {
    if keys.is_empty() {
        return Ok(None);
    }
    KeyRecord::new(keys)
        .map(Some)
        .map_err(|error| counter_error(&format!("stored peer keys: {error}")))
}
/// [`FedStore::rdv_is_tombstoned`] on a caller's connection, so a transaction
/// can evaluate it alongside the rows it re-reads.
fn rdv_is_tombstoned_conn(conn: &rusqlite::Connection, pubkey_hex: &str) -> rusqlite::Result<bool> {
    let row = conn.query_row(
        RDV_TOMBSTONE_PREDICATE_QUERY,
        rusqlite::params![pubkey_hex],
        row_to_tombstone_predicate,
    )?;
    if !row.history_exists && !row.summary_exists && !row.revision_exists {
        return Ok(false);
    }
    if !row.history_exists
        || !row.summary_exists
        || !row.revision_exists
        || row.summary_revision != row.history_revision
    {
        return Ok(true);
    }
    if row.permanent != Some(0) {
        return Ok(true);
    }
    let Some(maximum) = row.maximum.and_then(|value| value.parse::<u64>().ok()) else {
        return Ok(true);
    };
    let Some(superseded_through) = row.superseded_through else {
        return Ok(true);
    };
    let superseded_through = superseded_through
        .parse::<u64>()
        .map_err(|error| counter_error(&format!("supersession generation is invalid: {error}")))?;
    Ok(maximum >= superseded_through)
}

fn with_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&transaction)?;
        transaction.commit()?;
        #[cfg(test)]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(value)
    })
}

/// Run one immediate transaction only when the operation finds durable work.
/// The empty path rolls back so an idempotent bulk transition does not fsync.
fn with_conditional_write_transaction<T, F>(store: &FedStore, f: F) -> Result<Option<T>, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<Option<T>>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let Some(value) = f(&transaction)? else {
            transaction.rollback()?;
            return Ok(None);
        };
        transaction.commit()?;
        #[cfg(test)]
        store
            .durable_transaction_commits
            .fetch_add(1, Ordering::SeqCst);
        Ok(Some(value))
    })
}

/// Run one immediate transaction and let the operation choose commit or rollback
/// while retaining a result from either path.
fn with_maybe_write_transaction<T, F>(store: &FedStore, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<(T, bool)>,
{
    store.store.with_conn(|conn| {
        let transaction =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        let (value, commit) = f(&transaction)?;
        if commit {
            transaction.commit()?;
            #[cfg(test)]
            store
                .durable_transaction_commits
                .fetch_add(1, Ordering::SeqCst);
        } else {
            transaction.rollback()?;
        }
        Ok(value)
    })
}

fn decimal_sql_value(value: u64, name: &str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Backend(format!("{name} exceeds SQLite INTEGER")))
}

fn parse_sql_u64(value: &str, name: &str) -> Result<u64, StoreError> {
    value
        .parse::<u64>()
        .map_err(|error| StoreError::Backend(format!("{name} is invalid: {error}")))
}

fn bounded_relay_attempt_text(value: &str) -> String {
    let mut end = value.len().min(MAX_RELAY_ATTEMPT_TEXT_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn record_generation_text(record: &LocalTombstoneRecord) -> Option<&str> {
    record
        .supersession_generation
        .as_ref()
        .map(DecimalString::as_str)
}

fn backfill_rdv_tombstone_summaries(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        let marker_exists = |conn: &rusqlite::Connection| {
            conn.query_row(
                "SELECT 1 FROM fed_migration_markers WHERE name = ?1",
                rusqlite::params![RDV_TOMBSTONE_SUMMARY_BACKFILL_MARKER],
                |_| Ok(()),
            )
            .optional()
            .map(|marker| marker.is_some())
        };
        if marker_exists(conn)? {
            return Ok(());
        }
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        if marker_exists(&tx)? {
            tx.commit()?;
            return Ok(());
        }

        rebuild_rdv_tombstone_summaries_conn(&tx)?;
        tx.execute(
            "INSERT INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
            rusqlite::params![RDV_TOMBSTONE_SUMMARY_BACKFILL_MARKER, now_unix_ms() as i64],
        )?;
        tx.commit()?;
        Ok(())
    })
}

fn rebuild_rdv_tombstone_summaries_conn(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let peer_keys = {
        let mut statement = conn.prepare(
            "SELECT DISTINCT x25519_pubkey_hex
               FROM rdv_tombstones
              ORDER BY x25519_pubkey_hex",
        )?;
        let keys = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        keys
    };
    conn.execute("DELETE FROM rdv_tombstone_summary", [])?;
    conn.execute("DELETE FROM rdv_tombstone_revision", [])?;
    for peer_key in peer_keys {
        let history = validate_tombstone_history_conn(conn, &peer_key)?;
        conn.execute(
            "INSERT INTO rdv_tombstone_revision (peer_pubkey_hex, history_revision)
             VALUES (?1, 0)",
            rusqlite::params![peer_key],
        )?;
        write_tombstone_summary_conn(conn, &peer_key, 0, &history)?;
    }
    Ok(())
}

fn update_tombstone_summary_tx(
    tx: &rusqlite::Transaction<'_>,
    record: &LocalTombstoneRecord,
    appended_generation: Option<u64>,
) -> rusqlite::Result<()> {
    let peer_pubkey_hex = &record.x25519_pubkey_hex;
    let current = tombstone_summary_conn(tx, peer_pubkey_hex, true)?;
    let updated = match current {
        ValidatedTombstoneHistory::Empty => match appended_generation {
            Some(max_generation) => ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id: record.enrollment_id.clone(),
            },
            None => ValidatedTombstoneHistory::Legacy {
                enrollment_id: record.enrollment_id.clone(),
            },
        },
        ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        } => match appended_generation {
            Some(generation) if generation > max_generation => {
                ValidatedTombstoneHistory::Generational {
                    max_generation: generation,
                    enrollment_id: record.enrollment_id.clone(),
                }
            }
            Some(_) => ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id,
            },
            None => ValidatedTombstoneHistory::Legacy {
                enrollment_id: record.enrollment_id.clone(),
            },
        },
        ValidatedTombstoneHistory::Legacy { enrollment_id } => {
            ValidatedTombstoneHistory::Legacy { enrollment_id }
        }
        ValidatedTombstoneHistory::ValidationFailed(reason) => {
            ValidatedTombstoneHistory::ValidationFailed(reason)
        }
    };
    let history_revision = tx.query_row(
        "SELECT history_revision FROM rdv_tombstone_revision
          WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_pubkey_hex],
        |row| row.get::<_, i64>(0),
    )?;
    write_tombstone_summary_conn(tx, peer_pubkey_hex, history_revision, &updated)
}

fn load_tombstone_sql_rows(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Vec<(String, Option<String>)>> {
    let mut statement = conn.prepare(
        "SELECT record_json, supersession_generation
         FROM rdv_tombstones
         WHERE x25519_pubkey_hex = ?1
         ORDER BY row_id ASC",
    )?;
    let rows = statement
        .query_map(rusqlite::params![pubkey_hex], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect();
    rows
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValidatedTombstoneHistory {
    Empty,
    Generational {
        max_generation: u64,
        enrollment_id: String,
    },
    Legacy {
        enrollment_id: String,
    },
    ValidationFailed(String),
}

fn tombstone_summary_failure(reason: impl Into<String>) -> ValidatedTombstoneHistory {
    ValidatedTombstoneHistory::ValidationFailed(reason.into())
}

fn summary_text(value: &rusqlite::types::Value) -> Result<Option<&str>, ()> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        rusqlite::types::Value::Text(value) => Ok(Some(value)),
        _ => Err(()),
    }
}

fn summary_integer(value: &rusqlite::types::Value) -> Result<Option<i64>, ()> {
    match value {
        rusqlite::types::Value::Null => Ok(None),
        rusqlite::types::Value::Integer(value) => Ok(Some(*value)),
        _ => Err(()),
    }
}

fn decode_tombstone_summary_shape(row: &TombstoneSummarySqlRow) -> ValidatedTombstoneHistory {
    let decoded = (|| {
        let classification = summary_text(&row.classification)
            .map_err(|_| "tombstone summary classification is not text")?
            .ok_or("tombstone summary classification is missing")?;
        let maximum =
            summary_text(&row.maximum).map_err(|_| "tombstone summary maximum is not text")?;
        let max_enrollment_id = summary_text(&row.max_enrollment_id)
            .map_err(|_| "tombstone summary maximum enrollment is not text")?;
        let legacy_enrollment_id = summary_text(&row.legacy_enrollment_id)
            .map_err(|_| "tombstone summary legacy enrollment is not text")?;
        let validation_failure = summary_text(&row.validation_failure)
            .map_err(|_| "tombstone summary validation diagnostic is not text")?;
        let permanent = summary_integer(&row.permanent)
            .map_err(|_| "tombstone summary permanent marker is not an integer")?
            .ok_or("tombstone summary permanent marker is missing")?;

        match classification {
            "generational" => {
                let maximum = maximum.ok_or("generational summary has no maximum")?;
                let max_generation = maximum
                    .parse::<u64>()
                    .map_err(|_| "generational summary maximum is not decimal")?;
                if max_generation.to_string() != maximum {
                    return Err("generational summary maximum is not canonical decimal");
                }
                let enrollment_id =
                    max_enrollment_id.ok_or("generational summary has no maximum enrollment")?;
                if legacy_enrollment_id.is_some() || validation_failure.is_some() || permanent != 0
                {
                    return Err("generational summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::Generational {
                    max_generation,
                    enrollment_id: enrollment_id.to_string(),
                })
            }
            "legacy" => {
                let enrollment_id =
                    legacy_enrollment_id.ok_or("legacy summary has no retained enrollment")?;
                if maximum.is_some()
                    || max_enrollment_id.is_some()
                    || validation_failure.is_some()
                    || permanent != 1
                {
                    return Err("legacy summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::Legacy {
                    enrollment_id: enrollment_id.to_string(),
                })
            }
            "validation_failed" => {
                let reason = validation_failure
                    .filter(|reason| !reason.is_empty())
                    .ok_or("validation-failed summary has no diagnostic")?;
                if maximum.is_some()
                    || max_enrollment_id.is_some()
                    || legacy_enrollment_id.is_some()
                    || permanent != 1
                {
                    return Err("validation-failed summary has impossible class fields");
                }
                Ok(ValidatedTombstoneHistory::ValidationFailed(
                    reason.to_string(),
                ))
            }
            _ => Err("tombstone summary classification is unknown"),
        }
    })();
    decoded.unwrap_or_else(tombstone_summary_failure)
}

fn tombstone_summary_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
    before_append: bool,
) -> rusqlite::Result<ValidatedTombstoneHistory> {
    let row = conn.query_row(
        RDV_TOMBSTONE_RECONCILIATION_QUERY,
        rusqlite::params![pubkey_hex],
        row_to_tombstone_summary,
    )?;
    if !row.history_exists && !row.summary_exists && !row.revision_exists {
        return Ok(ValidatedTombstoneHistory::Empty);
    }
    if before_append && row.history_exists && !row.summary_exists && row.revision_exists {
        return Ok(match summary_integer(&row.history_revision) {
            Ok(Some(1)) => ValidatedTombstoneHistory::Empty,
            _ => tombstone_summary_failure(
                "first tombstone append has an incoherent history revision",
            ),
        });
    }
    if !row.history_exists || !row.summary_exists || !row.revision_exists {
        return Ok(tombstone_summary_failure(
            "tombstone history, summary, and revision presence disagree",
        ));
    }
    let summary_revision = summary_integer(&row.summary_revision);
    let history_revision = summary_integer(&row.history_revision);
    let revision_matches = match (summary_revision, history_revision, before_append) {
        (Ok(Some(summary)), Ok(Some(history)), false) => summary >= 0 && summary == history,
        (Ok(Some(summary)), Ok(Some(history)), true) => {
            summary >= 0
                && summary
                    .checked_add(1)
                    .is_some_and(|expected| expected == history)
        }
        _ => false,
    };
    if !revision_matches {
        return Ok(tombstone_summary_failure(
            "tombstone summary history revision is stale or malformed",
        ));
    }
    Ok(decode_tombstone_summary_shape(&row))
}

fn write_tombstone_summary_conn(
    conn: &rusqlite::Connection,
    peer_pubkey_hex: &str,
    history_revision: i64,
    history: &ValidatedTombstoneHistory,
) -> rusqlite::Result<()> {
    let (classification, maximum, max_enrollment, legacy_enrollment, failure, permanent) =
        match history {
            ValidatedTombstoneHistory::Empty => {
                return Err(counter_error(
                    "cannot persist an empty tombstone summary for present history",
                ));
            }
            ValidatedTombstoneHistory::Generational {
                max_generation,
                enrollment_id,
            } => (
                "generational",
                Some(max_generation.to_string()),
                Some(enrollment_id.as_str()),
                None,
                None,
                0_i64,
            ),
            ValidatedTombstoneHistory::Legacy { enrollment_id } => (
                "legacy",
                None,
                None,
                Some(enrollment_id.as_str()),
                None,
                1_i64,
            ),
            ValidatedTombstoneHistory::ValidationFailed(reason) => (
                "validation_failed",
                None,
                None,
                None,
                Some(reason.as_str()),
                1_i64,
            ),
        };
    conn.execute(
        "INSERT INTO rdv_tombstone_summary
            (peer_pubkey_hex, max_supersession_generation,
             permanently_tombstoned, history_revision, classification,
             max_enrollment_id, legacy_enrollment_id, validation_failure)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
            max_supersession_generation = excluded.max_supersession_generation,
            permanently_tombstoned = excluded.permanently_tombstoned,
            history_revision = excluded.history_revision,
            classification = excluded.classification,
            max_enrollment_id = excluded.max_enrollment_id,
            legacy_enrollment_id = excluded.legacy_enrollment_id,
            validation_failure = excluded.validation_failure",
        rusqlite::params![
            peer_pubkey_hex,
            maximum,
            permanent,
            history_revision,
            classification,
            max_enrollment,
            legacy_enrollment,
            failure,
        ],
    )?;
    Ok(())
}

fn validate_tombstone_history_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<ValidatedTombstoneHistory> {
    let rows = load_tombstone_sql_rows(conn, pubkey_hex)?;
    let mut maximum: Option<(u64, String)> = None;
    let mut legacy_enrollment = None;
    for (record_json, column_generation) in rows {
        let record: LocalTombstoneRecord = match serde_json::from_str(&record_json) {
            Ok(record) => record,
            Err(error) => {
                return Ok(ValidatedTombstoneHistory::ValidationFailed(format!(
                    "tombstone deserialization: {error}"
                )));
            }
        };
        if record_generation_text(&record) != column_generation.as_deref() {
            return Ok(ValidatedTombstoneHistory::ValidationFailed(
                "tombstone supersession metadata disagrees with its durable column".into(),
            ));
        }
        let Some(generation) = record.supersession_generation else {
            legacy_enrollment.get_or_insert(record.enrollment_id);
            continue;
        };
        let generation = match generation.parse_u64() {
            Ok(generation) => generation,
            Err(error) => {
                return Ok(ValidatedTombstoneHistory::ValidationFailed(format!(
                    "tombstone supersession generation is invalid: {error}"
                )));
            }
        };
        if maximum
            .as_ref()
            .is_none_or(|(current, _)| generation > *current)
        {
            maximum = Some((generation, record.enrollment_id));
        }
    }
    if let Some(enrollment_id) = legacy_enrollment {
        return Ok(ValidatedTombstoneHistory::Legacy { enrollment_id });
    }
    Ok(match maximum {
        Some((max_generation, enrollment_id)) => ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        },
        None => ValidatedTombstoneHistory::Empty,
    })
}

fn supersession_tuple_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<(u64, Option<String>)>> {
    conn.query_row(
        "SELECT superseded_through_generation, reenrollment_enrollment_id
         FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
        rusqlite::params![pubkey_hex],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
    )
    .optional()?
    .map(|(generation, enrollment_id)| {
        let generation = generation.parse::<u64>().map_err(|error| {
            counter_error(&format!("supersession generation is invalid: {error}"))
        })?;
        Ok((generation, enrollment_id))
    })
    .transpose()
}

fn supersession_generation_conn(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<u64>> {
    Ok(supersession_tuple_conn(conn, pubkey_hex)?.map(|(generation, _)| generation))
}

fn reenrollment_reset_required(
    max_tombstone_generation: u64,
    current: Option<&(u64, Option<String>)>,
    incoming_generation: u64,
    incoming_enrollment_id: &str,
) -> bool {
    let Some((stored_generation, Some(stored_enrollment_id))) = current else {
        return true;
    };
    if stored_enrollment_id.is_empty() {
        return true;
    }
    if incoming_generation <= *stored_generation {
        return false;
    }
    if *stored_generation <= max_tombstone_generation {
        return true;
    }
    stored_enrollment_id != incoming_enrollment_id
}

fn validate_authoritative_reenrollment_shape(
    generation: Option<u64>,
    enrollment_id: Option<&str>,
    reenrolled_after_tombstone: bool,
) -> Result<(), StoreError> {
    if generation.is_some() && enrollment_id.is_none_or(str::is_empty) {
        return Err(StoreError::Backend(
            "authoritative supersession row has no enrollment_id".into(),
        ));
    }
    if reenrolled_after_tombstone && generation.is_none() {
        return Err(StoreError::Backend(
            "sticky re-enrollment row has no supersession generation".into(),
        ));
    }
    Ok(())
}

fn durable_reenrollment_authority_matches(
    conn: &rusqlite::Connection,
    pubkey_hex: &str,
    incoming_enrollment_id: &str,
    allow_verified: bool,
) -> rusqlite::Result<bool> {
    let roster = conn
        .query_row(
            "SELECT provenance, reenrollment_enrollment_id
             FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![pubkey_hex],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    Ok(roster.is_some_and(|(provenance, enrollment_id)| {
        (provenance == "local_pending" || (allow_verified && provenance == "local_verified"))
            && enrollment_id.as_deref() == Some(incoming_enrollment_id)
    }))
}

fn reconcile_authoritative_supersession_tx(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
    generation: u64,
    enrollment_id: &str,
    server_seq: u64,
    reenrolled_after_tombstone: bool,
) -> rusqlite::Result<RdvSupersessionDisposition> {
    if reenrolled_after_tombstone
        && !durable_reenrollment_authority_matches(tx, pubkey_hex, enrollment_id, true)?
    {
        return Err(counter_error(
            "sticky re-enrollment lineage changed after trust-reset preflight",
        ));
    }
    let history = tombstone_summary_conn(tx, pubkey_hex, false)?;
    if let ValidatedTombstoneHistory::Generational { max_generation, .. } = &history {
        if generation > *max_generation {
            let current = supersession_tuple_conn(tx, pubkey_hex)?;
            if reenrollment_reset_required(
                *max_generation,
                current.as_ref(),
                generation,
                enrollment_id,
            ) && !durable_reenrollment_authority_matches(
                tx,
                pubkey_hex,
                enrollment_id,
                reenrolled_after_tombstone,
            )? {
                // The preflight and this IMMEDIATE transaction are separate. A
                // concurrent lineage advance can change the tuple between them,
                // so commit revalidates that every reset-requiring advance still
                // has its matching durable Pending downgrade.
                return Err(counter_error(
                    "authoritative supersession lineage changed after trust-reset preflight",
                ));
            }
        }
    }
    upsert_supersession_tx(tx, pubkey_hex, generation, enrollment_id, server_seq)?;
    let actual_generation = supersession_generation_conn(tx, pubkey_hex)?.ok_or_else(|| {
        counter_error("authoritative supersession upsert did not leave a durable watermark")
    })?;
    Ok(match history {
        ValidatedTombstoneHistory::Empty => RdvSupersessionDisposition::Clearable {
            superseded_through_generation: actual_generation,
        },
        ValidatedTombstoneHistory::Generational {
            max_generation,
            enrollment_id,
        } if max_generation >= actual_generation => RdvSupersessionDisposition::Tombstoned {
            supersession_generation: Some(max_generation),
            enrollment_id,
        },
        ValidatedTombstoneHistory::Generational { .. } => RdvSupersessionDisposition::Clearable {
            superseded_through_generation: actual_generation,
        },
        ValidatedTombstoneHistory::Legacy { enrollment_id } => {
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id,
            }
        }
        ValidatedTombstoneHistory::ValidationFailed(reason) => {
            RdvSupersessionDisposition::ValidationFailed { reason }
        }
    })
}

fn latest_tombstone_enrollment(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT enrollment_id FROM rdv_tombstones
         WHERE x25519_pubkey_hex = ?1 ORDER BY row_id DESC LIMIT 1",
        rusqlite::params![pubkey_hex],
        |row| row.get(0),
    )
    .optional()
}

fn upsert_supersession_tx(
    tx: &rusqlite::Transaction<'_>,
    pubkey_hex: &str,
    generation: u64,
    enrollment_id: &str,
    server_seq: u64,
) -> rusqlite::Result<bool> {
    let generation_sql = generation.to_string();
    let server_seq_sql = server_seq.to_string();
    let current: Option<(String, String, String)> = tx
        .query_row(
            "SELECT superseded_through_generation, reenrollment_enrollment_id,
                    authoritative_server_seq
             FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
            rusqlite::params![pubkey_hex],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((current_generation, current_enrollment, current_seq)) = current {
        let current_generation = current_generation.parse::<u64>().map_err(|error| {
            counter_error(&format!("supersession generation is invalid: {error}"))
        })?;
        let current_seq = current_seq.parse::<u64>().map_err(|error| {
            counter_error(&format!("authoritative server_seq is invalid: {error}"))
        })?;
        if current_generation > generation {
            return Ok(false);
        }
        if current_generation == generation {
            if current_enrollment != enrollment_id {
                return Err(counter_error(
                    "conflicting authoritative enrollment at the same supersession generation",
                ));
            }
            if current_seq >= server_seq {
                return Ok(false);
            }
        }
    }
    let changed = tx.execute(
        "INSERT INTO rdv_supersession
             (peer_pubkey_hex, superseded_through_generation,
              reenrollment_enrollment_id, authoritative_server_seq)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             superseded_through_generation = excluded.superseded_through_generation,
             reenrollment_enrollment_id = excluded.reenrollment_enrollment_id,
             authoritative_server_seq = excluded.authoritative_server_seq",
        rusqlite::params![pubkey_hex, generation_sql, enrollment_id, server_seq_sql],
    )?;
    Ok(changed == 1)
}

fn advance_confirmed_watermark(meta: &mut LedgerMeta, watermark: &EffectRef) -> bool {
    let next = meta
        .confirmed_watermark_seq
        .map_or(watermark.seq, |current| current.max(watermark.seq));
    let advanced = meta.confirmed_watermark_seq != Some(next);
    meta.confirmed_watermark_seq = Some(next);
    advanced
}

fn accrue_ledger_reachable_time(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    reachable_delta_ms: u64,
) -> rusqlite::Result<usize> {
    if reachable_delta_ms == 0 {
        return Ok(0);
    }
    let delta = i64::try_from(reachable_delta_ms)
        .map_err(|_| counter_error("reachable-time delta does not fit sqlite INTEGER"))?;
    let max_reachable = conn.query_row(
        "SELECT MAX(reachable_time_ms) FROM ledger_meta WHERE peer_fp = ?1",
        rusqlite::params![peer_fp],
        |row| row.get::<_, Option<i64>>(0),
    )?;
    if let Some(max_reachable) = max_reachable {
        checked_nonnegative(max_reachable, "ledger_meta.reachable_time_ms")?
            .checked_add(delta)
            .ok_or_else(|| counter_error("reachable_time_ms overflow"))?;
    }
    conn.execute(
        "UPDATE ledger_meta
         SET reachable_time_ms = reachable_time_ms + ?2
         WHERE peer_fp = ?1",
        rusqlite::params![peer_fp, delta],
    )
}

/// Classify an answer after both lookup paths have ruled out a recorded row.
/// Keeping floor, orphan and range precedence here prevents a capped query from
/// turning a confirmed outcome into a complete miss.
fn lookup_unrecorded_ledger_answer(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    effect: &EffectRef,
    state: Option<&str>,
) -> rusqlite::Result<LedgerAnswer> {
    let meta = query_ledger_meta(conn, peer_fp, &effect.incarnation)?;
    if meta
        .as_ref()
        .and_then(|meta| meta.expired_floor_seq)
        .is_some_and(|floor| effect.seq <= floor)
    {
        return Ok(LedgerAnswer::Expired);
    }
    if state == Some("admitted") {
        return Ok(LedgerAnswer::NotFound {
            ledger_complete: false,
        });
    }
    if confirmed_range_contains(conn, peer_fp, &effect.incarnation, effect.seq)? {
        return Ok(LedgerAnswer::Confirmed);
    }
    // A plain miss is complete only within this on-disk epoch; callers needing
    // cross-restart honesty also compare the ledger epoch.
    Ok(LedgerAnswer::NotFound {
        ledger_complete: true,
    })
}

fn query_ledger_meta(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<LedgerMeta>> {
    conn.query_row(
        "SELECT high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms
         FROM ledger_meta
         WHERE peer_fp = ?1 AND incarnation = ?2",
        rusqlite::params![peer_fp, incarnation],
        row_to_ledger_meta,
    )
    .map(Some)
    .or_else(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
}

fn upsert_ledger_meta(
    conn: &rusqlite::Connection,
    peer_fp: &str,
    incarnation: &str,
    meta: &LedgerMeta,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO ledger_meta
         (peer_fp, incarnation, high_water_seq, expired_floor_seq, confirmed_watermark_seq, reachable_time_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(peer_fp, incarnation) DO UPDATE SET
             high_water_seq = excluded.high_water_seq,
             expired_floor_seq = excluded.expired_floor_seq,
             confirmed_watermark_seq = excluded.confirmed_watermark_seq,
             reachable_time_ms = excluded.reachable_time_ms",
        rusqlite::params![
            peer_fp,
            incarnation,
            encode_seq_option(meta.high_water_seq)?,
            encode_seq_option(meta.expired_floor_seq)?,
            encode_seq_option(meta.confirmed_watermark_seq)?,
            i64::try_from(meta.reachable_time_ms).map_err(|_| counter_error("reachable_time_ms exceeds SQLite INTEGER"))?,
        ],
    )?;
    Ok(())
}

fn encode_seq_option(value: Option<u64>) -> rusqlite::Result<i64> {
    value
        .map(|seq| i64::try_from(seq).map_err(|_| counter_error("sequence exceeds SQLite INTEGER")))
        .transpose()
        .map(|seq| seq.unwrap_or(NONE_SEQ))
}

fn decode_seq_option(value: i64) -> rusqlite::Result<Option<u64>> {
    if value == NONE_SEQ {
        Ok(None)
    } else {
        nonnegative_i64(value, "sequence").map(Some)
    }
}

fn row_to_ledger_meta(row: &rusqlite::Row<'_>) -> rusqlite::Result<LedgerMeta> {
    Ok(LedgerMeta {
        high_water_seq: decode_seq_option(row.get(0)?)?,
        expired_floor_seq: decode_seq_option(row.get(1)?)?,
        confirmed_watermark_seq: decode_seq_option(row.get(2)?)?,
        reachable_time_ms: nonnegative_i64(row.get(3)?, "reachable_time_ms")?,
    })
}

fn candidate_key(candidate: &Candidate) -> String {
    format!(
        "{:?}|{}",
        candidate.kind,
        candidate.addr.as_deref().unwrap_or("")
    )
}

struct PreparedCandidateRow {
    peer_hex: String,
    received_at_ms: i64,
    generation: Option<u64>,
    candidates: Vec<(String, String)>,
}

fn prepare_candidate_row(
    peer: PublicKey,
    candidates: &[Candidate],
) -> Result<PreparedCandidateRow, StoreError> {
    let generation = candidates
        .iter()
        .map(|candidate| {
            candidate
                .generation
                .parse_u64()
                .map_err(|error| StoreError::Backend(format!("candidate generation: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max();
    let candidates = candidates
        .iter()
        .map(|candidate| {
            candidate.generation.as_str().parse::<u64>().map_err(|e| {
                StoreError::Backend(format!("candidate generation is not decimal: {e}"))
            })?;
            let candidate_json = serde_json::to_string(candidate)
                .map_err(|e| StoreError::Backend(format!("candidate serialization: {e}")))?;
            Ok((candidate_key(candidate), candidate_json))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(PreparedCandidateRow {
        peer_hex: peer.to_hex(),
        received_at_ms: decimal_sql_value(now_unix_ms(), "candidate receipt timestamp")?,
        generation,
        candidates,
    })
}

fn replace_candidate_row(
    conn: &rusqlite::Connection,
    row: &PreparedCandidateRow,
) -> rusqlite::Result<()> {
    // rdv-wire §5 gives every accepted set a candidate generation; §5.1
    // includes a relay candidate even for offline devices. An empty set carries
    // no version, so only explicit withdrawal/snapshot absence removes stored candidates.
    let Some(incoming_generation) = row.generation else {
        tracing::debug!(target: "store", peer = %row.peer_hex, "empty registry set carries no candidate information");
        return Ok(());
    };
    let mut stmt =
        conn.prepare("SELECT candidate_json FROM rdv_candidates WHERE peer_pubkey_hex = ?1")?;
    let mut current_generation = None;
    for candidate in stmt.query_map([&row.peer_hex], |row| row.get::<_, String>(0))? {
        let candidate: Candidate = serde_json::from_str(&candidate?)
            .map_err(|error| counter_error(&format!("candidate deserialization: {error}")))?;
        let generation = candidate
            .generation
            .parse_u64()
            .map_err(|error| counter_error(&format!("candidate generation: {error}")))?;
        current_generation =
            Some(current_generation.map_or(generation, |current: u64| current.max(generation)));
    }
    if current_generation.is_some_and(|current| incoming_generation <= current) {
        return Ok(());
    }
    drop(stmt);
    conn.execute(
        "DELETE FROM rdv_candidates WHERE peer_pubkey_hex = ?1",
        rusqlite::params![row.peer_hex],
    )?;
    for (candidate_key, candidate_json) in &row.candidates {
        conn.execute(
            "INSERT INTO rdv_candidates
             (peer_pubkey_hex, candidate_key, candidate_json, updated_ms, received_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(peer_pubkey_hex, candidate_key) DO UPDATE SET
                 candidate_json = excluded.candidate_json,
                 updated_ms = excluded.updated_ms,
                 received_at_ms = excluded.received_at_ms
             WHERE length(json_extract(excluded.candidate_json, '$.generation'))
                       > length(json_extract(rdv_candidates.candidate_json, '$.generation'))
                OR (length(json_extract(excluded.candidate_json, '$.generation'))
                       = length(json_extract(rdv_candidates.candidate_json, '$.generation'))
                    AND json_extract(excluded.candidate_json, '$.generation')
                       >= json_extract(rdv_candidates.candidate_json, '$.generation'))",
            rusqlite::params![
                row.peer_hex,
                candidate_key,
                candidate_json,
                row.received_at_ms,
                row.received_at_ms
            ],
        )?;
    }
    Ok(())
}

fn purge_candidates_absent_from(
    conn: &rusqlite::Connection,
    present: &[PublicKey],
) -> rusqlite::Result<()> {
    if present.is_empty() {
        conn.execute("DELETE FROM rdv_candidates", [])?;
        conn.execute("DELETE FROM rdv_registry_platform WHERE peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM roster)", [])?;
        return Ok(());
    }
    let placeholders = std::iter::repeat_n("?", present.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("DELETE FROM rdv_candidates WHERE peer_pubkey_hex NOT IN ({placeholders})");
    let values = present
        .iter()
        .map(|pubkey| rusqlite::types::Value::Text(pubkey.to_hex()))
        .collect::<Vec<_>>();
    conn.execute(&sql, rusqlite::params_from_iter(&values))?;
    conn.execute(&format!("DELETE FROM rdv_registry_platform WHERE peer_pubkey_hex NOT IN ({placeholders}) AND peer_pubkey_hex NOT IN (SELECT peer_pubkey_hex FROM roster)"), rusqlite::params_from_iter(&values))?;
    Ok(())
}

/// Find the destination-scoped settled watermark using the current transaction.
///
/// This shared form keeps compaction's watermark read and candidate update in one
/// immediate transaction.
fn send_log_settled_watermark_conn(
    conn: &rusqlite::Connection,
    peer_fp: &str,
) -> rusqlite::Result<Option<EffectRef>> {
    let first_unsettled = {
        let mut stmt = conn.prepare_cached(
            "SELECT seq FROM send_log
             WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
             ORDER BY seq ASC LIMIT 1",
        )?;
        stmt.query_row(rusqlite::params![peer_fp], |row| row.get::<_, i64>(0))
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?
    };

    let row = match first_unsettled {
        Some(seq) => {
            let mut stmt = conn.prepare_cached(
                "SELECT incarnation, seq FROM send_log
                 WHERE peer_fp = ?1 AND mutating = 1 AND seq < ?2
                 ORDER BY seq DESC LIMIT 1",
            )?;
            stmt.query_row(rusqlite::params![peer_fp, seq], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
        }
        None => {
            let mut stmt = conn.prepare_cached(
                "SELECT incarnation, seq FROM send_log
                 WHERE peer_fp = ?1 AND mutating = 1
                 ORDER BY seq DESC LIMIT 1",
            )?;
            stmt.query_row(rusqlite::params![peer_fp], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
        }
    }
    .map(Some)
    .or_else(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })?;

    Ok(row.map(|(incarnation, seq)| EffectRef {
        incarnation,
        seq: seq as u64,
    }))
}

fn send_log_get_conn(
    conn: &rusqlite::Connection,
    effect: &EffectRef,
) -> rusqlite::Result<Option<SendLogRow>> {
    conn.query_row(
        "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                state, module, name, mutating, outcome_kind, outcome_body,
                created_ms, settled_ms, body_compacted, body_digest
         FROM send_log
         WHERE incarnation = ?1 AND seq = ?2",
        rusqlite::params![effect.incarnation, effect.seq as i64],
        row_to_send_log,
    )
    .map(Some)
    .or_else(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    })
}

fn row_to_send_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<SendLogRow> {
    Ok(SendLogRow {
        incarnation: row.get(0)?,
        seq: nonnegative_i64(row.get(1)?, "send_log seq")?,
        peer_fp: row.get(2)?,
        peer_incarnation: row.get(3)?,
        peer_ledger_epoch: row.get(4)?,
        state: row.get(5)?,
        module: row.get(6)?,
        name: row.get(7)?,
        mutating: row.get::<_, i64>(8)? != 0,
        outcome_kind: row.get(9)?,
        outcome_body: row.get(10)?,
        created_ms: nonnegative_i64(row.get(11)?, "created_ms")?,
        settled_ms: row
            .get::<_, Option<i64>>(12)?
            .map(|v| nonnegative_i64(v, "settled_ms"))
            .transpose()?,
        body_compacted: row.get::<_, i64>(13)? != 0,
        body_digest: row.get(14)?,
    })
}

/// BLAKE3 digest of a send_log outcome body (pinned algorithm for settlement identity).
fn send_log_body_digest(body: &[u8]) -> [u8; 32] {
    *blake3::hash(body).as_bytes()
}

fn send_log_corruption(message: &str) -> rusqlite::Error {
    tracing::error!(target: "store", "{message}");
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.to_string(),
    )))
}

/// Resolve the durable body digest for a recorded row, lazy-backfilling when needed.
///
/// Returns `None` only when the row has no digest and no body to hash (cannot
/// establish settlement identity). Compacted rows with a missing/invalid digest
/// are corruption and return an error (fail closed — never silent accept).
fn resolve_stored_body_digest(
    conn: &rusqlite::Connection,
    effect: &EffectRef,
    row: &SendLogRow,
) -> rusqlite::Result<Option<[u8; 32]>> {
    if let Some(digest) = row.body_digest.as_deref() {
        if let Ok(bytes) = <[u8; 32]>::try_from(digest) {
            return Ok(Some(bytes));
        }
        if row.body_compacted {
            return Err(send_log_corruption(
                "send_log corruption: body_compacted=1 with non-32-byte body_digest",
            ));
        }
        // Uncompacted garbage digest: fall through to recompute from body if present.
    } else if row.body_compacted {
        return Err(send_log_corruption(
            "send_log corruption: body_compacted=1 with NULL body_digest",
        ));
    }

    // Never compare an incoming digest against NULL: backfill from a present body.
    let Some(body) = row.outcome_body.as_deref() else {
        return Ok(None);
    };
    let digest = send_log_body_digest(body);
    // Persist during duplicate settlement so later retries skip re-hashing.
    conn.execute(
        "UPDATE send_log SET body_digest = ?3
         WHERE incarnation = ?1 AND seq = ?2",
        rusqlite::params![effect.incarnation, effect.seq as i64, digest.as_slice(),],
    )?;
    Ok(Some(digest))
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const GENESIS_HASH: &str = "fed-audit-genesis";
const LEGACY_AUDIT_HASH_VERSION: i64 = 1;
const PREVIOUS_AUDIT_HASH_VERSION: i64 = 2;
const AUDIT_HASH_VERSION: i64 = 3;

/// Deterministic row hash: sha256 over the previous hash and every field in a
/// length-prefixed encoding (no delimiter-injection ambiguity).
fn hash_row(prev_hash: &str, event: &AuditEvent, hash_version: i64) -> String {
    use sha2::{Digest, Sha256};

    fn feed(hasher: &mut Sha256, part: &str) {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }

    fn feed_option(hasher: &mut Sha256, value: Option<&str>) {
        match value {
            Some(value) => {
                feed(hasher, "1");
                feed(hasher, value);
            }
            None => feed(hasher, "0"),
        }
    }

    let mut hasher = Sha256::new();
    feed(&mut hasher, prev_hash);
    feed(&mut hasher, &event.ts_unix_ms.to_string());
    feed(&mut hasher, &event.peer_fingerprint);
    feed(&mut hasher, &event.incarnation);
    feed(&mut hasher, &event.seq.to_string());
    feed(&mut hasher, &event.module);
    feed(&mut hasher, &event.tool);
    feed(&mut hasher, &event.decision);
    if hash_version == LEGACY_AUDIT_HASH_VERSION {
        feed(&mut hasher, event.outcome.as_deref().unwrap_or(""));
        feed(
            &mut hasher,
            &event.duration_ms.map(|d| d.to_string()).unwrap_or_default(),
        );
    } else if hash_version == PREVIOUS_AUDIT_HASH_VERSION {
        feed(&mut hasher, &hash_version.to_string());
        feed_option(&mut hasher, event.outcome.as_deref());
        let duration = event.duration_ms.map(|duration| duration.to_string());
        feed_option(&mut hasher, duration.as_deref());
    } else {
        feed(&mut hasher, &hash_version.to_string());
        feed_option(&mut hasher, event.outcome.as_deref());
        let duration = event.duration_ms.map(|duration| duration.to_string());
        feed_option(&mut hasher, duration.as_deref());
        feed_option(&mut hasher, event.detail.as_deref());
    }
    hex::encode(hasher.finalize())
}

#[cfg(any(test, feature = "fault-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    AfterIntentFsyncBeforeSend,
    BeforeTransmitTokenMint,
    AfterTransmitBeforeOutcome,
    AfterTerminalReceivedBeforeOriginSettle,
    AfterTerminalBeforeSettle,
    AfterAdmittedFsyncBeforeDispatch,
    AfterOutcomeFsyncBeforeTerminalSend,
    AfterLedgerAdmitRowBeforeCounter,
    AfterLedgerRecordRowBeforeCounter,
    AfterLedgerPruneRowsBeforeCounter,
    AfterLedgerAbandonRowsBeforeCounter,
    BeforeLedgerCommit,
    BeforeAuditBatchCommit,
    BeforeAuditPruneCheckpointUpsert,
    RdvAppendTombstone,
    AfterRdvTombstoneBeforeSummary,
    RdvApplyAuthoritativeSnapshot,
    RdvApplyAuthoritativeRow,
    RdvSupersessionRead,
    /// Fail one relay-attempt diagnostic write without changing the dial path.
    RdvRelayAttemptWrite,
    RosterCommit,
    BeforeRosterResyncBulkCommit,
    RosterRead,
    ExposureRead,
    ExposureCas,
    ExposureAfterLatch,
    ExposureAfterCommitBeforePublish,
    AuthorityAfterAccountBeforeOrgFloor,
    AuthorityAfterLocalBeforeOrgFloor,
    AuthorityAfterRegressionBeforeCommit,
}

#[cfg(any(test, feature = "fault-hooks"))]
#[derive(Default)]
pub struct FaultHooks {
    registry: Mutex<std::collections::HashSet<FaultPoint>>,
    repeated: Mutex<std::collections::HashMap<FaultPoint, usize>>,
    callbacks: Mutex<std::collections::HashMap<FaultPoint, Box<dyn FnOnce() + Send + 'static>>>,
}

#[cfg(any(test, feature = "fault-hooks"))]
impl FaultHooks {
    pub fn arm(&self, point: FaultPoint) {
        self.registry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(point);
    }

    pub fn arm_times(&self, point: FaultPoint, times: usize) {
        if times == 0 {
            return;
        }
        self.repeated
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(point, times);
    }

    pub fn clear(&self) {
        self.registry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.repeated
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.callbacks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    pub fn arm_callback(&self, point: FaultPoint, callback: impl FnOnce() + Send + 'static) {
        self.callbacks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(point, Box::new(callback));
    }

    pub fn fail(&self, point: FaultPoint) -> bool {
        // Remove the callback before invoking it so a callback can safely
        // perform another fault-aware store operation without recursively
        // holding the callback registry mutex.
        let callback = self
            .callbacks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&point);
        if let Some(callback) = callback {
            callback();
            return true;
        }
        let fired_repeated = {
            let mut repeated = self
                .repeated
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(remaining) = repeated.get_mut(&point) {
                *remaining -= 1;
                let exhausted = *remaining == 0;
                if exhausted {
                    repeated.remove(&point);
                }
                true
            } else {
                false
            }
        };
        fired_repeated
            || self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&point)
    }

    pub fn check(&self, point: FaultPoint) {
        let callback = self
            .callbacks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&point);
        if let Some(callback) = callback {
            callback();
            return;
        }
        let armed = self
            .registry
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&point);
        if armed {
            panic!("fed-module fault hook fired at {point:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compatibility_admission_is_absent_from_the_production_api() {
        let matcher = |source: &str| {
            let compact = source.split_whitespace().collect::<String>();
            compact.contains("pubfnledger_admit(")
                || compact.contains("pub(crate)fnledger_admit_reserved(")
        };
        for signature in [
            "pub fn ledger_admit(",
            "pub(crate) fn ledger_admit_reserved(",
        ] {
            assert!(
                matcher(signature),
                "compatibility API matcher must recognize both old signatures"
            );
        }
        let production = include_str!("store.rs")
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap();
        assert!(
            !matcher(production),
            "compatibility admission must not be available in the production API"
        );
    }
    #[test]
    fn authority_payload_rederivation_rejects_invalid_tiers() {
        let exposure = digest_exposure_set(&[]).unwrap();
        let mut policy = AuthorityPolicyRecord {
            role: "member".into(),
            ceiling_tier: 1,
            ceiling_credential: AuthorityCeiling::Ask,
            ceiling_financial: AuthorityCeiling::Allowed,
            exposure_id: 1,
            payload_hash: [0; 32],
        };
        for tier in [0, 6] {
            policy.ceiling_tier = tier;
            assert!(
                rederive_authority_payload_hash(&policy, *exposure.hash()).is_err(),
                "invalid policy tier {tier} must be rejected"
            );
        }
        for tier in [1, 5] {
            policy.ceiling_tier = tier;
            let canonical = digest_authority_payload(
                AuthorityPayload {
                    role: "member",
                    ceiling_tier: tier,
                    ceiling_credential: 0,
                    ceiling_financial: 1,
                },
                &exposure,
            )
            .unwrap();
            assert_eq!(
                rederive_authority_payload_hash(&policy, *exposure.hash()).unwrap(),
                *canonical.hash()
            );
        }
    }

    #[test]
    fn durable_numeric_readers_reject_negative_values() {
        let dir = temp_dir("negative-numeric");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let incarnation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        for column in [
            "high_water_seq",
            "expired_floor_seq",
            "confirmed_watermark_seq",
            "reachable_time_ms",
        ] {
            store
                .ledger_meta_set("peer", incarnation, &LedgerMeta::default())
                .unwrap();
            let invalid = if column == "reachable_time_ms" {
                -1
            } else {
                -2
            };
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE ledger_meta SET {column} = ?1"), [invalid])?;
                    Ok(())
                })
                .unwrap();
            assert!(
                store.ledger_meta_get("peer", incarnation).is_err(),
                "negative {column} must not decode as unsigned"
            );
            assert!(store.ledger_meta_for_peer("peer").is_err());
        }
        store
            .ledger_meta_set("peer", incarnation, &LedgerMeta::default())
            .unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_upsert_candidates(peer, &[rdv_candidate("192.0.2.1:1000", 1, 1)])
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE rdv_candidates SET received_at_ms = -1", [])?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_candidates_with_timing(peer).is_err());
        store.rdv_begin_relay_attempt("pipe", "1", 1).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.pragma_update(None, "ignore_check_constraints", true)?;
                conn.execute(
                    "UPDATE rdv_relay_attempts SET local_grant_received_at_ms = -1",
                    [],
                )?;
                conn.pragma_update(None, "ignore_check_constraints", false)?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_relay_attempts().is_err());
        let effect = intent_effect(&store, 1);
        for column in ["created_ms", "settled_ms"] {
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE send_log SET {column} = -1"), [])?;
                    Ok(())
                })
                .unwrap();
            assert!(store.send_log_get(&effect).is_err());
            store
                .store
                .with_conn(|conn| {
                    conn.execute(&format!("UPDATE send_log SET {column} = 1"), [])?;
                    Ok(())
                })
                .unwrap();
        }
        assert!(store
            .ledger_meta_set(
                "peer",
                incarnation,
                &LedgerMeta {
                    high_water_seq: Some(u64::MAX),
                    ..LedgerMeta::default()
                }
            )
            .is_err());
        assert!(store
            .ledger_meta_set(
                "peer",
                incarnation,
                &LedgerMeta {
                    reachable_time_ms: u64::MAX,
                    ..LedgerMeta::default()
                }
            )
            .is_err());
        let effect = EffectRef {
            incarnation: incarnation.into(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                "peer",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("peer", &effect, "response", b"body", 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer", &effect)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE ledger_meta SET reachable_time_ms = -1 WHERE peer_fp = 'peer'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.ledger_prune_due("peer", 0, 0).is_err());
        assert!(matches!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn cli_readers_never_create_a_missing_store() {
        let dir = temp_dir("cli-no-create");
        for (name, result) in [
            (
                "notices",
                rdv_cli_join_notices(&dir.join("notices.db")).map(|_| ()),
            ),
            (
                "roster",
                rdv_cli_roster_list(&dir.join("roster.db")).map(|_| ()),
            ),
            (
                "pending",
                roster_cli_reenrolled_pending(&dir.join("pending.db")).map(|_| ()),
            ),
            (
                "verified",
                roster_cli_effective_verified(&dir.join("verified.db"), &"11".repeat(32))
                    .map(|_| ()),
            ),
        ] {
            assert!(result.is_err());
            assert!(
                !dir.join(format!("{name}.db")).exists(),
                "CLI reader {name} must not create a missing store"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retirement_removes_the_peer_exposure_projection() {
        let dir = temp_dir("retire-exposure");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 9,
        };
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.exposure_record_set_for_test(peer, &exposure).unwrap();
        store.roster_delete(peer).unwrap();
        assert!(
            store.exposure_record(peer).unwrap().is_none(),
            "roster deletion must remove exposure"
        );
        let entry = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.exposure_record_set_for_test(peer, &exposure).unwrap();
        drop(store);
        rdv_cli_retire_roster_entry(
            &dir.join("store.db"),
            &peer.to_hex(),
            entry.roster_version,
            false,
        )
        .unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(
            store.exposure_record(peer).unwrap().is_none(),
            "retirement must remove exposure"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn equal_generation_cannot_report_tombstone_cleared() {
        let dir = temp_dir("clear-equal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(10), "enrollment"))
            .unwrap();
        assert!(
            !store.clear_tombstone(peer, 10, 1).unwrap(),
            "equal generation must not report cleared"
        );
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        assert!(store.clear_tombstone(peer, 11, 2).unwrap());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clear_without_lineage_does_not_fabricate_an_enrollment() {
        let dir = temp_dir("clear-lineage");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        assert!(
            !store.clear_tombstone(peer, 10, 1).unwrap(),
            "clear without lineage must refuse"
        );
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        store
            .rdv_apply_authoritative_registry_row(
                peer,
                &[],
                Some(10),
                Some("real-enrollment"),
                2,
                false,
            )
            .unwrap();
        assert_eq!(
            store
                .rdv_supersession_for(peer)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id,
            "real-enrollment"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn join_notice_order_is_numeric_across_decimal_widths() {
        let dir = temp_dir("notices-numeric");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        for time in ["100", "9", "10"] {
            store
                .rdv_insert_join_notice(time, peer, "peer", "macos", time)
                .unwrap();
        }
        let expected = ["9", "10", "100"];
        assert_eq!(
            store
                .rdv_join_notices()
                .unwrap()
                .iter()
                .map(|n| n.issued_at_ms.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            rdv_cli_join_notices(&dir.join("store.db"))
                .unwrap()
                .iter()
                .map(|n| n.issued_at_ms.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn join_ack_request_is_all_or_nothing() {
        let dir = temp_dir("ack-atomic");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        for id in ["first", "second"] {
            store
                .rdv_insert_join_notice(id, peer, "peer", "macos", "10")
                .unwrap();
        }
        store.store.with_conn(|conn| conn.execute_batch("CREATE TRIGGER fail_second_ack BEFORE INSERT ON rdv_ack_outbox WHEN NEW.join_event_id = 'second' BEGIN SELECT RAISE(ABORT, 'second ack fault'); END")).unwrap();
        assert!(store
            .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 100)
            .is_err());
        assert!(
            store.rdv_ack_outbox().unwrap().is_empty(),
            "failed acknowledgement batch must roll back all inserts"
        );
        store
            .store
            .with_conn(|conn| conn.execute_batch("DROP TRIGGER fail_second_ack"))
            .unwrap();
        assert_eq!(
            store
                .rdv_request_join_acks_for_fingerprint(&peer.fingerprint(), 100)
                .unwrap(),
            2
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn send_log_conflict_does_not_count_a_durable_write() {
        let dir = temp_dir("settlement-count");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let recorded = intent_effect(&store, 1);
        assert!(matches!(
            store
                .send_log_settle(&recorded, "response", b"one")
                .unwrap(),
            SettlementTransition::Applied
        ));
        let before = store.durable_transaction_commit_count();
        assert!(matches!(
            store.send_log_settle(&recorded, "error", b"two").unwrap(),
            SettlementTransition::Conflict
        ));
        assert_eq!(
            store.durable_transaction_commit_count(),
            before,
            "conflict must not count a durable write"
        );
        let missing = EffectRef {
            incarnation: store.incarnation().into(),
            seq: 999,
        };
        assert!(matches!(
            store.send_log_settle(&missing, "response", b"one").unwrap(),
            SettlementTransition::Conflict
        ));
        assert!(matches!(
            store.send_log_settle_state(&recorded, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        ));
        assert!(matches!(
            store.send_log_settle_state(&missing, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        ));
        assert_eq!(store.durable_transaction_commit_count(), before);
        let state = intent_effect(&store, 2);
        store.send_log_settle_state(&state, "not_sent").unwrap();
        let before = store.durable_transaction_commit_count();
        store.send_log_settle_state(&state, "not_sent").unwrap();
        assert_eq!(store.durable_transaction_commit_count(), before);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovery_state_api_rejects_bad_state_without_panicking() {
        let dir = temp_dir("settlement-validation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.send_log_settle_state(&effect, "invalid")
        }));
        assert!(result.is_ok(), "invalid recovery state must not panic");
        assert!(result.unwrap().is_err());
        assert_eq!(
            store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn poisoned_epoch_cache_fails_closed_without_panicking() {
        let dir = temp_dir("poisoned-cache");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .poison_peer_epoch("peer", "epoch", "durable fact")
            .unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.poisoned_epochs.lock().unwrap();
            panic!("poison cache");
        }));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(store.is_peer_epoch_poisoned("peer", "epoch"));
            assert!(store.is_peer_epoch_poisoned("unknown", "unknown"));
            assert!(store.poisoned_peer_epochs().is_err());
            assert!(store
                .poison_peer_epoch("peer", "second", "new fact")
                .is_err());
            assert!(store.is_peer_epoch_poisoned("peer", "second"));
        }));
        assert!(
            result.is_ok(),
            "poisoned epoch cache must not panic or lose durable facts"
        );
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.is_peer_epoch_poisoned("peer", "second"));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn registry_snapshot_prunes_orphan_platform_hints() {
        let dir = temp_dir("platform-prune");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let a = DeviceKeypair::generate().unwrap().public();
        let b = DeviceKeypair::generate().unwrap().public();
        store.rdv_upsert_registry_platform(a, "macos").unwrap();
        store.rdv_upsert_registry_platform(b, "ios").unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot(&[(a, &[], None, None, false)], 1)
            .unwrap();
        assert!(
            store.rdv_registry_platform(b).unwrap().is_none(),
            "snapshot must prune absent peer platform hints"
        );
        assert_eq!(
            store.rdv_registry_platform(a).unwrap().as_deref(),
            Some("macos")
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn registry_snapshot_retains_rostered_offline_platform_hints() {
        let dir = temp_dir("platform-retain-rostered");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let phone = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(phone, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store.rdv_upsert_registry_platform(phone, "ios").unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot(&[], 1)
            .unwrap();
        assert_eq!(
            store.rdv_registry_platform(phone).unwrap().as_deref(),
            Some("ios"),
            "a rostered offline phone must retain its platform hint"
        );
        store.roster_delete(phone).unwrap();
        assert!(store.rdv_registry_platform(phone).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_candidate_set_cannot_replace_newer_durable_candidates() {
        let dir = temp_dir("candidate-stale");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let newest = rdv_candidate("192.0.2.1:1000", 10, 1);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&newest))
            .unwrap();
        let original = store.rdv_candidates_with_timing(peer).unwrap();
        for candidate in [
            rdv_candidate("192.0.2.1:1000", 9, 2),
            rdv_candidate("192.0.2.2:1000", 9, 2),
        ] {
            store.rdv_upsert_candidates(peer, &[candidate]).unwrap();
            assert_eq!(
                store.rdv_candidates_with_timing(peer).unwrap(),
                original,
                "stale set must retain candidates and receipt anchors"
            );
        }
        store.rdv_upsert_candidates(peer, &[newest]).unwrap();
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap(), original);
        store.rdv_upsert_candidates(peer, &[]).unwrap();
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap(), original);
        let replacement = rdv_candidate("192.0.2.3:1000", 11, 3);
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&replacement))
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![replacement]);
        store.rdv_purge_candidates_absent_from(&[]).unwrap();
        assert!(store.rdv_candidates(peer).unwrap().is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn typed_admit_cannot_reinsert_an_expired_effect() {
        let dir = temp_dir("compat-expired");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            seq: 5,
        };
        store
            .ledger_meta_set(
                "peer",
                &effect.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(5),
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        let result = store
            .ledger_admit_typed(
                "peer",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        assert_eq!(
            result.decision,
            LedgerAdmitDecision::Expired,
            "admission must refuse expired effects"
        );
        assert!(!result.committed);
        assert!(matches!(
            store.ledger_lookup("peer", &effect).unwrap(),
            LedgerAnswer::Expired
        ));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn assertion_refresh_cannot_overwrite_a_concurrent_suspension() {
        let dir = temp_dir("assertion-refresh-cas");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut member = RosterEntry::local(LocalTrust::Verified, 0);
        member.provenance = Provenance::OrgGrant(OrgMembership::Member);
        member.org = Some("org".into());
        member.account = Some("account".into());
        member.membership_epoch = Some(7);
        member.resync_required = true;
        let member = store.roster_commit(peer, member).unwrap();
        let mut suspended = member.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        suspended.membership_epoch = Some(8);
        let refreshed = store
            .roster_record_assertion_refresh_after_read(peer, 100, || {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| store.roster_commit(peer, suspended).unwrap())
                        .join()
                        .unwrap();
                });
            })
            .unwrap();
        assert!(
            refreshed.is_none(),
            "stale refresh must not publish a Member result"
        );
        let winner = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(
            winner.provenance,
            Provenance::OrgGrant(OrgMembership::Suspended)
        );
        assert_eq!(winner.membership_epoch, Some(8));
        assert!(winner.resync_required);
        store.roster_commit(peer, member).unwrap();
        let fresh = store
            .roster_record_assertion_refresh(peer, 200)
            .unwrap()
            .unwrap();
        assert_eq!(fresh.session_assertion_anchor_ms, Some(200));
        assert!(!fresh.resync_required);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The backup planner declares the journal as a portable file, and an
    /// absent portable path fails the fleet capture; so a store open must
    /// leave the journal present even when nothing has been retired.
    #[test]
    fn opening_a_store_creates_an_empty_retirement_journal() {
        let dir = temp_dir("journal-ensure");
        let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
        let journal = dir.join(ROSTER_RETIREMENTS_JOURNAL);
        assert!(journal.exists(), "journal must exist after open");
        assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
        drop(store);
    }

    /// The hello announces this machine's id from the stored `MachineId`
    /// (subc-protocol's parser), and every receiver checks it with fed-core's
    /// `valid_machine_id`, refusing the whole hello on a mismatch. If the
    /// parser ever accepted something the receiver refuses, callosum would
    /// emit hellos its own peers drop. This pins the two rules together.
    #[test]
    fn every_storable_machine_id_passes_the_hello_receiver_check() {
        let candidates = [
            "853ecdb6e1681c3dc8c1c578d14c23a2",
            "0123456789abcdef0123456789abcdef",
            "853ECDB6E1681C3DC8C1C578D14C23A2",
            "853ecdb6e1681c3dc8c1c578d14c23a",
            "853ecdb6e1681c3dc8c1c578d14c23a2a",
            "853ecdb6e1681c3dc8c1c578d14c23g2",
            " 853ecdb6e1681c3dc8c1c578d14c23a",
            "",
        ];
        let mut accepted = 0;
        for candidate in candidates {
            if MachineId::parse(candidate).is_ok() {
                accepted += 1;
                assert!(
                    fed_core::frame::valid_machine_id(candidate),
                    "{candidate:?} is storable but a hello receiver refuses it"
                );
            }
        }
        // Positive control: the table exercises the accepting arm.
        assert_eq!(accepted, 2);
    }

    /// Concurrent appenders must never tear a line. Each append is one
    /// O_APPEND write of the whole line, so writers interleave only BETWEEN
    /// lines; writing the body and the newline separately lets two writers
    /// produce `{a}{b}` on one line, which the production reader refuses.
    ///
    /// Asserted through the production reader rather than a line count,
    /// because a torn journal still has the right number of newlines.
    ///
    /// MUTATION: write the body and `\n` as two `write_all` calls. Whether
    /// that reddens depends on scheduling, so the thread and append counts are
    /// sized to make an interleave near-certain rather than possible.
    #[test]
    fn concurrent_journal_appends_never_tear_a_line() {
        const THREADS: usize = 8;
        const APPENDS: usize = 200;
        let dir = temp_dir("journal-concurrent");
        std::fs::create_dir_all(&dir).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|thread| {
                let dir = dir.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for n in 0..APPENDS {
                        // A fixed nonzero leading byte keeps every key off
                        // the small-order points the reader refuses, so the
                        // only way a line can fail to parse is by tearing.
                        let entry = RosterJournalEntry::Retire {
                            peer_pubkey_hex: format!("a1{thread:02x}{n:060x}"),
                            roster_version_retired: n as u64,
                            retired_at_ms: 1_700_000_000_000 + n as u64,
                        };
                        append_roster_retirement_journal(&dir, &entry).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }

        let entries = read_roster_retirement_journal(&dir)
            .expect("every concurrently appended line must parse");
        assert_eq!(entries.len(), THREADS * APPENDS);
    }

    /// The trust import skips its OWN lease when taking shared handles on
    /// co-located leases (the store open takes it exclusively). That skip
    /// keys on a copied filename derivation; this pins the copy to the file
    /// cortexkit-store actually creates.
    #[test]
    fn trust_store_lease_filename_matches_cortexkit_store() {
        let dir = temp_dir("lease-name");
        let store_path = dir.join("store.db");
        let store = FedStore::open(&trust_store_descriptor(&store_path)).unwrap();
        let leases: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".lease"))
            .collect();
        assert_eq!(
            leases,
            vec![trust_store_lease_filename()],
            "the copied derivation must name the lease cortexkit-store creates"
        );
        drop(store);
    }
    use crate::ledger::{LedgerReachability, LedgerRetention};
    use cortexkit_store::{open_sqlite, StorageBackend};
    use fed_core::identity::DeviceKeypair;
    use std::sync::{Arc, Barrier};

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fed-store-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct StoredAuditRow {
        row_id: i64,
        ts_unix_ms: i64,
        peer_fingerprint: String,
        incarnation: String,
        seq: i64,
        module: String,
        tool: String,
        decision: String,
        outcome: Option<String>,
        duration_ms: Option<i64>,
        detail: Option<String>,
        prev_hash: String,
        row_hash: String,
        hash_version: i64,
    }

    fn stored_audit_rows(dir: &std::path::Path) -> Vec<StoredAuditRow> {
        let connection = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        let mut statement = connection
            .prepare(
                "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq,
                        module, tool, decision, outcome, duration_ms, detail, prev_hash,
                        row_hash, hash_version
                   FROM fed_audit ORDER BY row_id ASC",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok(StoredAuditRow {
                    row_id: row.get(0)?,
                    ts_unix_ms: row.get(1)?,
                    peer_fingerprint: row.get(2)?,
                    incarnation: row.get(3)?,
                    seq: row.get(4)?,
                    module: row.get(5)?,
                    tool: row.get(6)?,
                    decision: row.get(7)?,
                    outcome: row.get(8)?,
                    duration_ms: row.get(9)?,
                    detail: row.get(10)?,
                    prev_hash: row.get(11)?,
                    row_hash: row.get(12)?,
                    hash_version: row.get(13)?,
                })
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn rdv_candidate(addr: &str, generation: u64, observed_at_ms: u64) -> Candidate {
        Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some(addr.to_string()),
            generation: fed_core::rdv::DecimalString::from(generation),
            observed_at_ms: fed_core::rdv::DecimalString::from(observed_at_ms),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        }
    }

    fn age_ledger_wall_clock(store: &FedStore, peer_fp: &str, effect: &EffectRef, age_ms: u64) {
        let old_ms = now_unix_ms().saturating_sub(age_ms) as i64;
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE dedup_ledger
                     SET admitted_ms = ?4, recorded_ms = CASE WHEN recorded_ms IS NULL THEN NULL ELSE ?4 END
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![
                        peer_fp,
                        effect.incarnation,
                        effect.seq as i64,
                        old_ms,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
    }

    fn closed_retention(
        store: Arc<FedStore>,
        peer_fp: &str,
        retention_grace_ms: u64,
    ) -> LedgerRetention {
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&store),
            peer_fp.to_string(),
        ));
        reachability.close();
        LedgerRetention::with_reachability(
            store,
            peer_fp.to_string(),
            retention_grace_ms,
            reachability,
        )
    }

    #[test]
    fn incarnation_persists_across_reopen_and_changes_on_recreate() {
        let dir = temp_dir("incarnation");
        let desc = descriptor(&dir);

        let first = {
            let store = FedStore::open(&desc).unwrap();
            store.incarnation().to_string()
        }; // store dropped → lease released

        let second = {
            let store = FedStore::open(&desc).unwrap();
            store.incarnation().to_string()
        };
        assert_eq!(first, second, "same database, same incarnation");

        // Recreate the database (store loss): a NEW incarnation must be minted.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&desc).unwrap();
        assert_ne!(
            store.incarnation(),
            first,
            "recreated store, new incarnation"
        );
        assert!(fed_core::frame::valid_uuid(store.incarnation()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn seq_is_monotonic_within_a_run() {
        let dir = temp_dir("seq-mono");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut last = None;
        for _ in 0..2500 {
            // crosses two block boundaries
            let seq = store.next_seq().unwrap();
            if let Some(prev) = last {
                assert!(seq > prev, "seq regressed: {seq} after {prev}");
            }
            last = Some(seq);
        }
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The crash-safety property (fed-wire §8.2 block reservation): a restart
    /// that loses in-memory counter state must never re-mint a seq. Dropping
    /// the store mid-block IS the crash simulation — the in-memory `next` is
    /// lost while the durable reservation survives.
    #[test]
    fn seq_never_regresses_across_a_mid_block_crash() {
        let dir = temp_dir("seq-crash");
        let desc = descriptor(&dir);

        let minted_before: Vec<u64> = {
            let store = FedStore::open(&desc).unwrap();
            (0..37).map(|_| store.next_seq().unwrap()).collect()
        }; // "crash": in-memory next (37) is lost; reservation (1024) survives

        let store = FedStore::open(&desc).unwrap();
        let first_after = store.next_seq().unwrap();
        let max_before = *minted_before.iter().max().unwrap();
        assert!(
            first_after > max_before,
            "post-restart seq {first_after} must exceed every pre-crash seq (max {max_before})"
        );
        // And it skipped to the block boundary, proving the reservation
        // mechanism (not luck) provided the guarantee.
        assert_eq!(first_after, BLOCK);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn catalog_generation_survives_restart_independently_of_seq() {
        let dir = temp_dir("generation");
        let desc = descriptor(&dir);

        let (gen_before, seq_before) = {
            let store = FedStore::open(&desc).unwrap();
            (
                store.next_catalog_generation().unwrap(),
                store.next_seq().unwrap(),
            )
        };

        let store = FedStore::open(&desc).unwrap();
        let gen_after = store.next_catalog_generation().unwrap();
        let seq_after = store.next_seq().unwrap();
        assert!(gen_after > gen_before);
        assert!(seq_after > seq_before);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn counters_stop_at_the_fed_wire_safe_integer_ceiling() {
        let dir = temp_dir("counter-safe-int");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .store
                .with_conn(|conn| {
                    for name in ["seq", "catalog_generation"] {
                        conn.execute(
                            "INSERT INTO fed_counters (name, reserved) VALUES (?1, ?2)
                             ON CONFLICT(name) DO UPDATE SET reserved = excluded.reserved",
                            rusqlite::params![name, (MAX_SAFE_INT - 1) as i64],
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        for mint in [
            FedStore::next_seq as fn(&FedStore) -> Result<u64, StoreError>,
            FedStore::next_catalog_generation,
        ] {
            assert_eq!(mint(&store).unwrap(), MAX_SAFE_INT - 1);
            assert_eq!(mint(&store).unwrap(), MAX_SAFE_INT);
            assert!(mint(&store).is_err(), "counter minted past MAX_SAFE_INT");
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_batch_matches_sequential_chain_and_commits_once() {
        let batch_dir = temp_dir("audit-batch");
        let sequential_dir = temp_dir("audit-sequential");
        let batch_store = FedStore::open(&descriptor(&batch_dir)).unwrap();
        let sequential_store = FedStore::open(&descriptor(&sequential_dir)).unwrap();
        let events = [
            AuditEvent {
                ts_unix_ms: 1_700_000_000_001,
                peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 7,
                module: "stub".to_string(),
                tool: "stub_echo".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            },
            AuditEvent {
                ts_unix_ms: 1_700_000_000_002,
                peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 7,
                module: "stub".to_string(),
                tool: "stub_echo".to_string(),
                decision: "settled".to_string(),
                outcome: Some("response".to_string()),
                duration_ms: Some(42),
                detail: None,
            },
        ];

        let commits_before = batch_store.durable_transaction_commit_count();
        batch_store.append_audit_batch(&events).unwrap();
        assert_eq!(
            batch_store.durable_transaction_commit_count() - commits_before,
            1,
            "two audit rows must share one durable commit"
        );
        for event in &events {
            sequential_store.append_audit(event).unwrap();
        }

        let batch_rows = stored_audit_rows(&batch_dir);
        let sequential_rows = stored_audit_rows(&sequential_dir);
        assert_eq!(batch_rows, sequential_rows);
        assert_eq!(batch_rows[1].prev_hash, batch_rows[0].row_hash);
        assert_eq!(
            batch_store.verify_audit_chain().unwrap(),
            AuditChainState::Intact
        );

        drop(batch_store);
        drop(sequential_store);
        std::fs::remove_dir_all(batch_dir).ok();
        std::fs::remove_dir_all(sequential_dir).ok();
    }

    #[test]
    fn audit_chain_appends_and_verifies() {
        let dir = temp_dir("audit");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        for i in 0..5 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + i,
                    peer_fingerprint: "ae216c2ef5247a3782c135efa279a3e4".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq: i,
                    module: "stub".to_string(),
                    tool: "stub_echo".to_string(),
                    decision: if i == 3 { "fed_not_exposed" } else { "allowed" }.to_string(),
                    outcome: (i != 3).then(|| "response".to_string()),
                    duration_ms: (i != 3).then_some(42),
                    detail: None,
                })
                .unwrap();
        }
        assert_eq!(store.audit_len().unwrap(), 5);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "chain intact"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn audit_prune_preserves_evidence_of_corrupt_prefix() {
        let dir = temp_dir("audit-corrupt-prefix");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET tool = 'corrupt' WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        let result = store.fed_audit_prune_batch(10_000, 100, 75, 3, None);
        assert!(
            result.is_err(),
            "corrupt prefix must not be sealed or deleted"
        );
        assert_eq!(store.audit_len().unwrap(), 4);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 2 }
        );
        assert!(
            audit_checkpoint(&dir).is_none(),
            "no new seal on corruption"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_prune_refuses_out_of_band_deletion() {
        let dir = temp_dir("audit-deleted-prefix");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 4, 1);
        store
            .store
            .with_conn(|conn| {
                conn.execute("DELETE FROM fed_audit WHERE row_id = 2", [])?;
                Ok(())
            })
            .unwrap();
        assert!(
            store
                .fed_audit_prune_batch(10_000, 100, 75, 3, None)
                .is_err(),
            "broken deletion links must preserve the remaining evidence"
        );
        assert_eq!(stored_audit_rows(&dir).len(), 3);
        assert!(audit_checkpoint(&dir).is_none());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "measures actual local audit verification cost on 400k rows"]
    fn measure_audit_verification_cost() {
        for count in [1000, 400_000] {
            let dir = temp_dir("audit-verification-cost");
            let store = FedStore::open(&descriptor(&dir)).unwrap();
            let events: Vec<_> = (0..count)
                .map(|seq| AuditEvent {
                    ts_unix_ms: seq,
                    peer_fingerprint: "fp".into(),
                    incarnation: "inc".into(),
                    seq,
                    module: "stub".into(),
                    tool: "read".into(),
                    decision: "allowed".into(),
                    outcome: Some("response".into()),
                    duration_ms: Some(42),
                    detail: None,
                })
                .collect();
            store.append_audit_batch(&events).unwrap();
            let start = std::time::Instant::now();
            assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
            eprintln!(
                "native verify_audit_chain: {count} rows, {:?}, debug build",
                start.elapsed()
            );
            drop(store);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// Non-vacuous tamper check: mutate a middle row directly in sqlite and
    /// assert the verifier pinpoints it — a verifier that never fails would
    /// pass the intact-chain test too.
    #[test]
    fn audit_chain_detects_tampering() {
        let dir = temp_dir("audit-tamper");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            for i in 0..4 {
                store
                    .append_audit(&AuditEvent {
                        ts_unix_ms: i,
                        peer_fingerprint: "fp".to_string(),
                        incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                        seq: i,
                        module: "m".to_string(),
                        tool: "t".to_string(),
                        decision: "allowed".to_string(),
                        outcome: None,
                        duration_ms: None,
                        detail: None,
                    })
                    .unwrap();
            }
        }

        // Tamper out-of-band: rewrite row 2's tool.
        {
            let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
            conn.execute("UPDATE fed_audit SET tool = 'bash' WHERE row_id = 2", [])
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 2 },
            "verifier must pinpoint the tampered row"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn audit_checkpoint_verifies_retained_suffix_and_rejects_corrupt_seal() {
        let dir = temp_dir("audit-checkpoint-verify");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 0..5 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + seq,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq,
                    module: "m".to_string(),
                    tool: "t".to_string(),
                    decision: "allowed".to_string(),
                    outcome: None,
                    duration_ms: None,
                    detail: None,
                })
                .unwrap();
        }
        let sealed = stored_audit_rows(&dir)[1].clone();
        let first_retained = stored_audit_rows(&dir)[2].row_id;
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute(
                    "DELETE FROM fed_audit WHERE row_id <= ?1",
                    rusqlite::params![sealed.row_id],
                )?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        sealed.row_id,
                        sealed.row_hash.as_bytes(),
                        1_700_000_100_000_i64,
                        2_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        // A seal is the only predecessor available after its prefix is pruned;
        // corrupting it must fail at the first retained row.
        store
            .store
            .with_conn(|connection| {
                connection.execute(
                    "UPDATE fed_audit_checkpoint SET sealed_row_hash = ?1 WHERE id = 1",
                    rusqlite::params![b"corrupt-seal".as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt {
                row_id: first_retained
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_checkpoint_anchors_partial_and_full_prune_appends() {
        let dir = temp_dir("audit-checkpoint-append");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        for seq in 0..4 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: 1_700_000_000_000 + seq,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                    seq,
                    module: "m".to_string(),
                    tool: "t".to_string(),
                    decision: "allowed".to_string(),
                    outcome: None,
                    duration_ms: None,
                    detail: None,
                })
                .unwrap();
        }

        let sealed = stored_audit_rows(&dir)[1].clone();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute(
                    "DELETE FROM fed_audit WHERE row_id <= ?1",
                    rusqlite::params![sealed.row_id],
                )?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        sealed.row_id,
                        sealed.row_hash.as_bytes(),
                        1_700_000_100_000_i64,
                        2_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();

        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1_700_000_000_010,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 4,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        let newest = stored_audit_rows(&dir).last().unwrap().clone();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute("DELETE FROM fed_audit", [])?;
                transaction.execute(
                    "INSERT OR REPLACE INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        newest.row_id,
                        newest.row_hash.as_bytes(),
                        1_700_000_100_001_i64,
                        5_i64
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1_700_000_000_011,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 5,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        let (prev_hash, sealed_hash): (String, Vec<u8>) = store
            .store
            .with_conn(|connection| {
                connection.query_row(
                    "SELECT audit.prev_hash, checkpoint.sealed_row_hash
                     FROM fed_audit AS audit
                     CROSS JOIN fed_audit_checkpoint AS checkpoint
                     ORDER BY audit.row_id DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(prev_hash.as_bytes(), sealed_hash.as_slice());
        assert_ne!(prev_hash, GENESIS_HASH);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_chain_reports_empty_without_checkpoint_and_checkpoint_only() {
        let dir = temp_dir("audit-checkpoint-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Empty);

        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        store.append_audit(&event).unwrap();
        let row = stored_audit_rows(&dir).pop().unwrap();
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                transaction.execute("DELETE FROM fed_audit", [])?;
                transaction.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![row.row_id, row.row_hash.as_bytes(), 2_i64, 1_i64],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_chain_distinguishes_null_from_empty_outcome() {
        let dir = temp_dir("audit-null-outcome");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .append_audit(&AuditEvent {
                ts_unix_ms: 1,
                peer_fingerprint: "fp".to_string(),
                incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
                seq: 1,
                module: "m".to_string(),
                tool: "t".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            })
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET outcome = '' WHERE row_id = 1", [])?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A binary rolled back behind the store's schema must refuse to open it.
    /// The migrator itself skips unknown versions and returns Ok, so without
    /// this check a rollback would serve a schema it cannot query; the refusal
    /// names both versions so the repair (a newer binary) is unambiguous.
    #[test]
    fn open_refuses_a_store_whose_schema_is_ahead_of_the_binary() {
        let dir = temp_dir("store-ahead-refusal");
        let desc = descriptor(&dir);
        let ahead_version = MIGRATIONS.last().unwrap().version + 1;
        {
            // Simulate a newer binary: this chain plus one version it carries
            // and ours does not. The statement is harmless so the only
            // difference an older binary can see is the recorded version.
            let mut longer = MIGRATIONS.to_vec();
            longer.push(Migration {
                version: ahead_version,
                statements: "CREATE TABLE IF NOT EXISTS from_a_newer_build (x INTEGER);",
            });
            let newer = open_sqlite(&desc).unwrap();
            let outcome = newer.migrate("fed", &longer).unwrap();
            assert_eq!(outcome.recorded, ahead_version);
            assert!(
                !outcome.store_ahead(),
                "the writing binary is never ahead of itself"
            );
        }

        let message = match FedStore::open(&desc) {
            Ok(_) => panic!("an older binary must refuse a store ahead of its chain"),
            Err(error) => error.to_string(),
        };
        assert!(
            message.contains(&format!("v{ahead_version}"))
                && message.contains(&format!("max v{}", MIGRATIONS.last().unwrap().version)),
            "refusal must name both versions: {message}"
        );

        // Positive control: the same store opened by a binary carrying the
        // longer chain is fine, so the refusal keys on being BEHIND, not on
        // the store having been touched by another build.
        let mut longer = MIGRATIONS.to_vec();
        longer.push(Migration {
            version: ahead_version,
            statements: "CREATE TABLE IF NOT EXISTS from_a_newer_build (x INTEGER);",
        });
        let reopened = open_sqlite(&desc).unwrap();
        assert!(!reopened.migrate("fed", &longer).unwrap().store_ahead());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_migration_keeps_legacy_rows_verifiable() {
        // This frozen v1 hash is the regression anchor for the legacy encoding.
        const LEGACY_ROW_HASH: &str =
            "c09e5efd6c4facd53f86d3c8cffb5c8076dd417aa5ea3a3e070dc4141677b57d";

        let dir = temp_dir("audit-legacy-hash");
        let desc = descriptor(&dir);
        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        {
            let legacy_store = open_sqlite(&desc).unwrap();
            legacy_store.migrate("fed", &MIGRATIONS[..7]).unwrap();
            let row_hash = hash_row(GENESIS_HASH, &event, LEGACY_AUDIT_HASH_VERSION);
            assert_eq!(row_hash, LEGACY_ROW_HASH);
            legacy_store
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO fed_audit
                         (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                          decision, outcome, duration_ms, prev_hash, row_hash)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        rusqlite::params![
                            event.ts_unix_ms as i64,
                            event.peer_fingerprint,
                            event.incarnation,
                            event.seq as i64,
                            event.module,
                            event.tool,
                            event.decision,
                            event.outcome,
                            event.duration_ms.map(|duration| duration as i64),
                            GENESIS_HASH,
                            row_hash,
                        ],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_v2_encoding_remains_frozen() {
        const V2_ROW_HASH: &str =
            "a6708071b1d4fd6df97e105c466aadb3fec8b47e1d563f96a1ea28a4f3aae10a";
        let event = AuditEvent {
            ts_unix_ms: 1,
            peer_fingerprint: "fp".to_string(),
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 1,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        };
        assert_eq!(
            hash_row(GENESIS_HASH, &event, PREVIOUS_AUDIT_HASH_VERSION),
            V2_ROW_HASH
        );
    }

    #[test]
    fn audit_hash_chain_accepts_mixed_hash_versions() {
        let dir = temp_dir("audit-mixed-hash-versions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(2, 1_001)).unwrap();

        let rows = stored_audit_rows(&dir);
        assert_eq!(
            rows.iter().map(|row| row.hash_version).collect::<Vec<_>>(),
            vec![PREVIOUS_AUDIT_HASH_VERSION, AUDIT_HASH_VERSION]
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_v2_rejects_detail_added_after_hashing() {
        let dir = temp_dir("audit-v2-forged-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE fed_audit SET detail = 'forged legacy detail' WHERE row_id = 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_v3_allows_detail() {
        let dir = temp_dir("audit-v3-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut event = audit_event(1, 1_000);
        event.detail = Some("module_error".to_string());
        store.append_audit(&event).unwrap();

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_v2_without_detail_remains_verifiable() {
        let dir = temp_dir("audit-v2-no-detail");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);

        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_hash_v3_distinguishes_absent_and_empty_detail() {
        let dir = temp_dir("audit-detail-null-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let mut event = audit_event(1, 1_000);
        event.detail = Some(String::new());
        store.append_audit(&event).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);

        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE fed_audit SET detail = NULL WHERE row_id = 1", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::BrokenAt { row_id: 1 }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pruned_mixed_audit_hash_versions_verify_from_the_seal() {
        let dir = temp_dir("audit-pruned-mixed-hash-versions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        append_audit_with_hash_version(&store, &audit_event(1, 1_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(2, 1_001)).unwrap();
        append_audit_with_hash_version(&store, &audit_event(3, 2_000), PREVIOUS_AUDIT_HASH_VERSION);
        store.append_audit(&audit_event(4, 2_001)).unwrap();

        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2);
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        assert_eq!(
            stored_audit_rows(&dir)
                .iter()
                .map(|row| row.hash_version)
                .collect::<Vec<_>>(),
            vec![PREVIOUS_AUDIT_HASH_VERSION, AUDIT_HASH_VERSION]
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn recorded_sentinel_queries_return_only_existence_and_highest_identity() {
        const LEGACY_FULL_ROW_QUERY: &str =
            "SELECT incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                    state, module, name, mutating, outcome_kind, outcome_body,
                    created_ms, settled_ms, body_compacted, body_digest
               FROM send_log
              WHERE peer_fp = ?1 AND peer_ledger_epoch = ?2 AND state = 'recorded'
              ORDER BY seq DESC LIMIT 1";

        let dir = temp_dir("sentinel-metadata-only");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let projected_columns = store
            .store
            .with_conn(|connection| {
                let columns = |query: &str| -> rusqlite::Result<Vec<String>> {
                    Ok(connection
                        .prepare(query)?
                        .column_names()
                        .iter()
                        .map(|column| (*column).to_string())
                        .collect())
                };
                Ok((
                    columns(LEGACY_FULL_ROW_QUERY)?,
                    columns(SEND_LOG_HAS_RECORDED_FOR_EPOCH_QUERY)?,
                    columns(SEND_LOG_RECORDED_SENTINEL_META_QUERY)?,
                ))
            })
            .unwrap();
        assert!(projected_columns
            .0
            .iter()
            .any(|column| column == "outcome_body"));
        assert!(!projected_columns
            .1
            .iter()
            .any(|column| column == "outcome_body"));
        assert!(!projected_columns
            .2
            .iter()
            .any(|column| column == "outcome_body"));

        let not_sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &not_sent,
                "mod",
                "op",
            )
            .unwrap();
        store.send_log_settle_state(&not_sent, "not_sent").unwrap();
        assert!(!store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert!(store
            .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
            .unwrap()
            .is_none());

        let migrated_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &migrated_recorded,
                "mod",
                "op",
            )
            .unwrap();
        store
            .send_log_settle(&migrated_recorded, "response", b"old")
            .unwrap();
        store
            .store
            .with_conn(|connection| {
                connection.execute(
                    "UPDATE send_log SET peer_ledger_epoch = NULL WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![migrated_recorded.incarnation, migrated_recorded.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(!store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert!(store
            .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
            .unwrap()
            .is_none());

        let older_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &older_recorded,
                "mod",
                "op",
            )
            .unwrap();
        store
            .send_log_settle(&older_recorded, "response", b"older")
            .unwrap();
        let newest_recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 4,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &newest_recorded,
                "mod",
                "op",
            )
            .unwrap();
        let large_body = vec![0x5a; 1024 * 1024];
        store
            .send_log_settle(&newest_recorded, "response", &large_body)
            .unwrap();

        let before = store.send_log_sentinel_read_counts();
        assert!(store
            .send_log_has_recorded_for_epoch("peer-a", "peer-epoch")
            .unwrap());
        assert_eq!(
            store
                .send_log_recorded_sentinel_meta("peer-a", "peer-epoch")
                .unwrap(),
            Some((newest_recorded.incarnation.clone(), newest_recorded.seq))
        );
        let after = store.send_log_sentinel_read_counts();
        assert_eq!(after, (before.0 + 1, before.1 + 1));
        assert_eq!(
            store
                .send_log_get(&newest_recorded)
                .unwrap()
                .unwrap()
                .outcome_body
                .as_deref(),
            Some(large_body.as_slice()),
            "the metadata-only reads must leave the retained large body untouched"
        );

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn epoch_poison_survives_reopen_and_does_not_poison_a_fresh_epoch() {
        let dir = temp_dir("epoch-poison-reopen");
        let desc = descriptor(&dir);
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .poison_peer_epoch("peer-a", "epoch-a", "sentinel complete miss")
                .unwrap();
            assert!(store.is_peer_epoch_poisoned("peer-a", "epoch-a"));
            assert!(!store.is_peer_epoch_poisoned("peer-a", "epoch-b"));
        }

        let reopened = FedStore::open(&desc).unwrap();
        // Poison is durable and scoped to the presented epoch; restart cannot clear it.
        assert!(reopened.is_peer_epoch_poisoned("peer-a", "epoch-a"));
        assert!(!reopened.is_peer_epoch_poisoned("peer-a", "epoch-b"));
        drop(reopened);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn send_log_settlement_preserves_the_first_terminal_winner() {
        let dir = temp_dir("send-log-transitions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 7,
        };
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &effect,
                "remote",
                "mutate",
            )
            .unwrap();
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"winner")
                .unwrap(),
            SettlementTransition::Applied
        );
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"winner")
                .unwrap(),
            SettlementTransition::AlreadyTerminal(Box::new(
                store.send_log_get(&effect).unwrap().unwrap()
            ))
        );
        assert_eq!(
            store.send_log_settle_state(&effect, "ambiguous").unwrap(),
            SettlementTransition::Conflict
        );
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_body.as_deref(), Some(b"winner".as_slice()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn send_log_intent_survives_reopen() {
        let dir = temp_dir("send-log-reopen");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42".to_string(),
            seq: 7,
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .send_log_intent(
                    "peer-a",
                    "peer-incarnation",
                    "peer-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "intent");
        assert_eq!(row.peer_fp, "peer-a");
        assert_eq!(row.module, "remote");
        assert_eq!(row.name, "mutate");
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn send_log_unsettled_returns_only_intent_and_sent() {
        let dir = temp_dir("send-log-unsettled");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let intent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let recorded = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &intent,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &sent,
                "remote",
                "mutate",
            )
            .unwrap();
        store.seed_legacy_sent(&sent).unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &recorded,
                "remote",
                "mutate",
            )
            .unwrap();
        store.send_log_settle(&recorded, "response", b"ok").unwrap();

        let unsettled = store.send_log_unsettled().unwrap();
        assert_eq!(unsettled.len(), 2);
        assert_eq!(unsettled[0].seq, intent.seq);
        assert_eq!(unsettled[0].state, "intent");
        assert_eq!(unsettled[1].seq, sent.seq);
        assert_eq!(unsettled[1].state, "sent");
        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            None,
            "the first unsettled row holds the watermark back"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn send_log_capacity_snapshot_uses_recorded_body_index() {
        let dir = temp_dir("send-log-capacity-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                let explain = format!("EXPLAIN QUERY PLAN {SEND_LOG_RECORDED_BODY_BYTES_QUERY}");
                let mut statement = conn.prepare(&explain)?;
                let plans = statement
                    .query_map(rusqlite::params!["peer-plan"], |row| {
                        row.get::<_, String>(3)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(plans)
            })
            .unwrap();

        assert!(
            plans.iter().any(|plan| {
                plan.contains("SEARCH send_log USING INDEX send_log_recorded_body")
            }),
            "capacity reconstruction must seek the recorded-body partial index: {plans:?}"
        );
        assert!(
            plans
                .iter()
                .all(|plan| !plan.contains("send_log_unsettled") && !plan.contains("SCAN send_log")),
            "capacity reconstruction must not scan lifetime recorded history: {plans:?}"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_capacity_snapshot_sums_only_present_recorded_bodies() {
        let dir = temp_dir("send-log-capacity-value");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = std::array::from_fn::<_, 7, _>(|index| EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: index as u64 + 1,
        });
        for effect in &effects[..6] {
            store
                .send_log_intent(
                    "peer-capacity",
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }
        store
            .send_log_intent(
                "other-peer",
                "peer-incarnation",
                "peer-epoch",
                &effects[6],
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle(&effects[0], "response", b"abc")
            .unwrap();
        store
            .send_log_settle(&effects[1], "response", b"12345")
            .unwrap();
        store
            .send_log_settle(&effects[2], "response", b"compacted")
            .unwrap();
        store
            .send_log_settle(&effects[3], "response", b"also-compacted")
            .unwrap();
        store.seed_legacy_sent(&effects[5]).unwrap();
        store
            .send_log_settle(&effects[6], "response", b"other-peer-body")
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET outcome_body = NULL, body_compacted = 1
                     WHERE incarnation = ?1 AND seq IN (?2, ?3)",
                    rusqlite::params![
                        effects[2].incarnation,
                        effects[2].seq as i64,
                        effects[3].seq as i64
                    ],
                )?;
                Ok(())
            })
            .unwrap();

        let snapshot = store.send_log_capacity_snapshot("peer-capacity").unwrap();
        assert_eq!(snapshot.recorded_body_bytes, 8);
        assert_eq!(
            snapshot.unsettled_effects,
            vec![effects[4].clone(), effects[5].clone()]
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_recovery_states_are_terminal_for_peer_watermarks() {
        let dir = temp_dir("send-log-recovery-state-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let not_sent = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let ambiguous = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let other_peer = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &not_sent,
                "remote",
                "mutate",
            )
            .unwrap();
        store.send_log_settle_state(&not_sent, "not_sent").unwrap();
        store
            .send_log_intent(
                "peer-a",
                "peer-incarnation",
                "peer-epoch",
                &ambiguous,
                "remote",
                "mutate",
            )
            .unwrap();
        store
            .send_log_settle_state(&ambiguous, "ambiguous")
            .unwrap();
        store
            .send_log_intent(
                "peer-b",
                "peer-incarnation",
                "peer-epoch",
                &other_peer,
                "remote",
                "mutate",
            )
            .unwrap();

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(ambiguous.clone())
        );
        assert_eq!(
            store.send_log_unsettled_for_peer("peer-a").unwrap().len(),
            0
        );
        assert_eq!(
            store.send_log_unsettled_for_peer("peer-b").unwrap()[0].seq,
            other_peer.seq
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn send_log_watermark_ignores_gaps_for_other_peers() {
        let dir = temp_dir("send-log-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let a1 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 1,
        };
        let b2 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 2,
        };
        let a3 = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq: 3,
        };

        for (peer, effect) in [("peer-a", &a1), ("peer-b", &b2), ("peer-a", &a3)] {
            store
                .send_log_intent(
                    peer,
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            store.send_log_settle(effect, "response", b"ok").unwrap();
        }

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(a3)
        );
        assert_eq!(
            store.send_log_settled_watermark("peer-b").unwrap(),
            Some(b2)
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn watermark_uses_indexed_predecessor_of_first_unsettled_row() {
        let dir = temp_dir("send-log-watermark-predecessor");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = [1_u64, 3, 5].map(|seq| EffectRef {
            incarnation: store.incarnation().to_string(),
            seq,
        });
        for effect in &effects {
            store
                .send_log_intent(
                    "peer-a",
                    "peer-incarnation",
                    "peer-epoch",
                    effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
        }
        store
            .send_log_settle(&effects[0], "response", b"first")
            .unwrap();
        store
            .send_log_settle(&effects[2], "response", b"later")
            .unwrap();

        assert_eq!(
            store.send_log_settled_watermark("peer-a").unwrap(),
            Some(effects[0].clone()),
            "a later terminal row cannot cross the first unsettled row"
        );

        let plans = store
            .store
            .with_conn(|conn| {
                let queries = [
                    "EXPLAIN QUERY PLAN SELECT seq FROM send_log
                     WHERE peer_fp = ?1 AND mutating = 1 AND state IN ('intent', 'sent')
                     ORDER BY seq ASC LIMIT 1",
                    "EXPLAIN QUERY PLAN SELECT incarnation, seq FROM send_log
                     WHERE peer_fp = ?1 AND mutating = 1 AND seq < ?2
                     ORDER BY seq DESC LIMIT 1",
                ];
                let mut plans = Vec::new();
                let mut first = conn.prepare(queries[0])?;
                plans.extend(
                    first
                        .query_map(rusqlite::params!["peer-a"], |row| row.get::<_, String>(3))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                let mut predecessor = conn.prepare(queries[1])?;
                plans.extend(
                    predecessor
                        .query_map(rusqlite::params!["peer-a", 3_i64], |row| {
                            row.get::<_, String>(3)
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                Ok(plans)
            })
            .unwrap();
        assert!(plans
            .iter()
            .any(|plan| plan.contains("send_log_mutating_unsettled_peer_seq")));
        assert!(plans
            .iter()
            .any(|plan| plan.contains("send_log_mutating_peer_seq")));
        assert!(plans.iter().all(|plan| !plan.contains("USE TEMP B-TREE")));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ledger_epoch_persists_across_reopen_and_changes_on_recreate() {
        let dir = temp_dir("ledger-epoch");
        let desc = descriptor(&dir);

        let first = {
            let store = FedStore::open(&desc).unwrap();
            store.ledger_epoch().to_string()
        };
        let second = {
            let store = FedStore::open(&desc).unwrap();
            store.ledger_epoch().to_string()
        };
        assert_eq!(first, second, "same database, same ledger epoch");

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&desc).unwrap();
        assert_ne!(
            store.ledger_epoch(),
            first,
            "recreated store, new ledger epoch"
        );
        assert!(fed_core::frame::valid_uuid(store.ledger_epoch()));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ledger_lookup_moves_recorded_body_and_preserves_fallthrough_semantics() {
        let dir = temp_dir("ledger-lookup-owned-row");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let incarnation = "11111111-1111-4111-8111-111111111111";
        let effect = |seq| EffectRef {
            incarnation: incarnation.to_string(),
            seq,
        };
        let recorded = effect(1);
        let missing_kind = effect(2);
        let missing_body = effect(3);
        let wrong_body_type = effect(4);
        let admitted = effect(5);
        let body = (0..4096)
            .map(|offset| (offset % 251) as u8)
            .collect::<Vec<_>>();

        store
            .ledger_admit_typed(
                "peer-a",
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("peer-a", &recorded, "response", &body, 0)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', NULL, X'01', 0, 0, 0, 0)",
                    rusqlite::params!["peer-a", missing_kind.incarnation, missing_kind.seq as i64],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', 'response', NULL, 0, 0, 0, 0)",
                    rusqlite::params!["peer-a", missing_body.incarnation, missing_body.seq as i64],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES (?1, ?2, ?3, 'recorded', 'response', 'not-a-blob', 0, 0, 0, 0)",
                    rusqlite::params![
                        "peer-a",
                        wrong_body_type.incarnation,
                        wrong_body_type.seq as i64
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        store
            .ledger_admit_typed(
                "peer-a",
                &admitted,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        assert_eq!(
            store.ledger_lookup("peer-a", &recorded).unwrap(),
            LedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: body.clone(),
            },
            "moving the owned SQLite row must preserve every outcome byte"
        );
        for (malformed, index, column) in [
            (&missing_kind, 1, "outcome_kind"),
            (&missing_body, 2, "outcome_body"),
        ] {
            for error in [
                store.ledger_lookup("peer-a", malformed).unwrap_err(),
                store
                    .ledger_lookup_capped("peer-a", malformed, u64::MAX)
                    .unwrap_err(),
            ] {
                let message = error.to_string();
                assert!(
                    message.contains("Invalid column type Null")
                        && message.contains(&format!("index: {index}"))
                        && message.contains(&format!("name: {column}")),
                    "recorded NULL {column} must retain InvalidColumnType semantics: {error:?}"
                );
            }
        }
        for error in [
            store.ledger_lookup("peer-a", &wrong_body_type).unwrap_err(),
            store
                .ledger_lookup_capped("peer-a", &wrong_body_type, u64::MAX)
                .unwrap_err(),
        ] {
            let message = error.to_string();
            assert!(
                message.contains("Invalid column type Text")
                    && message.contains("index: 2")
                    && message.contains("name: outcome_body"),
                "recorded non-BLOB outcome_body must retain InvalidColumnType semantics: {error:?}"
            );
        }
        assert_eq!(
            store.ledger_lookup("peer-a", &admitted).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            },
            "consuming the row must retain admitted-row metadata fallthrough"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ledger_lookup_capped_omits_over_cap_blob_and_preserves_in_cap_bytes() {
        let dir = temp_dir("ledger-lookup-capped");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 17) % 251) as u8)
            .collect::<Vec<_>>();

        store
            .ledger_admit_typed(
                "peer-capped",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("peer-capped", &effect, "response", &body, 0)
            .unwrap();

        assert_eq!(
            store
                .ledger_lookup_capped("peer-capped", &effect, 1)
                .unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: CappedLedgerBody::Omitted { body_len: 4096 },
            },
            "an over-cap lookup must return only metadata, never the outcome bytes"
        );
        assert_eq!(
            store
                .ledger_lookup_capped("peer-capped", &effect, 8192)
                .unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: CappedLedgerBody::Present(body.clone()),
            },
            "an in-cap lookup must preserve every outcome byte"
        );
        assert_eq!(
            store.ledger_lookup("peer-capped", &effect).unwrap(),
            LedgerAnswer::Recorded {
                kind: "response".to_string(),
                body,
            },
            "the capped and uncapped lookups must agree when the body is in cap"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn capped_lookup_keeps_range_pruned_rows_confirmed_and_orphans_incomplete() {
        let dir = temp_dir("ledger-capped-confirmed");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-capped-confirmed";
        let incarnation = "11111111-1111-4111-8111-111111111111";
        let orphan = EffectRef {
            incarnation: incarnation.into(),
            seq: 5,
        };
        let recorded = EffectRef {
            incarnation: incarnation.into(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                peer,
                &orphan,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_admit_typed(
                peer,
                &recorded,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer, &recorded, "response", b"ok", 0)
            .unwrap();
        store
            .ledger_apply_confirmed_ranges(
                peer,
                &[fed_core::frame::ConfirmedRange {
                    incarnation: incarnation.into(),
                    from: 5,
                    to: 7,
                }],
            )
            .unwrap();
        assert_eq!(
            store.ledger_lookup_capped(peer, &recorded, 4096).unwrap(),
            CappedLedgerAnswer::Recorded {
                kind: "response".into(),
                body: CappedLedgerBody::Present(b"ok".to_vec()),
            }
        );
        store.ledger_prune_due(peer, 100, 100).unwrap();
        assert_eq!(
            store.ledger_lookup_capped(peer, &recorded, 4096).unwrap(),
            CappedLedgerAnswer::Confirmed
        );
        assert_eq!(
            store.ledger_lookup_capped(peer, &orphan, 4096).unwrap(),
            CappedLedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn commit_failure_rolls_back_and_leaves_connection_in_autocommit() {
        let dir = temp_dir("ledger-commit-rollback");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "CREATE TABLE tx_parent (id INTEGER PRIMARY KEY);
                     CREATE TABLE tx_child (
                         parent_id INTEGER NOT NULL,
                         FOREIGN KEY (parent_id) REFERENCES tx_parent(id)
                             DEFERRABLE INITIALLY DEFERRED
                     );",
                )
            })
            .unwrap();

        let commit = with_write_transaction(&store, |transaction| {
            transaction.execute("INSERT INTO tx_child (parent_id) VALUES (1)", [])?;
            Ok(())
        });
        assert!(
            commit.is_err(),
            "deferred foreign-key failure must reject commit"
        );
        assert!(store
            .store
            .with_conn(|conn| Ok(conn.is_autocommit()))
            .unwrap());
        assert_eq!(
            store
                .ledger_note_confirmed_watermark(
                    "peer-a",
                    &EffectRef {
                        incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
                        seq: 1,
                    },
                )
                .unwrap(),
            Some(1),
            "the next ledger transaction must begin and commit normally"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn admitted_rows_reopen_as_orphans_and_lookup_is_incomplete() {
        let dir = temp_dir("ledger-orphan");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "11111111-1111-4111-8111-111111111111".to_string(),
            seq: 7,
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .ledger_admit_typed(
                    "peer-a",
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                )
                .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.ledger_orphans("peer-a", &effect.incarnation).unwrap(),
            BTreeSet::from([7])
        );
        assert_eq!(
            store.ledger_lookup("peer-a", &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false,
            }
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ledger_writes_stamp_post_accrual_reachable_time() {
        let dir = temp_dir("ledger-reachable-stamps");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-stamps";
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    reachable_time_ms: 10,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                7,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        let admitted_stamp = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT admitted_reachable_ms FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| row.get::<_, i64>(0).map(|value| value as u64),
                )
            })
            .unwrap();
        assert_eq!(admitted_stamp, 17);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            17
        );

        store
            .ledger_record(peer_fp, &effect, "response", b"ok", 5)
            .unwrap();
        let (admitted_stamp, recorded_stamp) = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT admitted_reachable_ms, recorded_reachable_ms FROM dedup_ledger
                     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3",
                    rusqlite::params![peer_fp, effect.incarnation, effect.seq as i64],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
                )
            })
            .unwrap();
        assert_eq!((admitted_stamp, recorded_stamp), (17, 22));
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            22
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ledger_admit_accrues_reachable_time_for_every_incarnation() {
        let dir = temp_dir("ledger-all-incarnations-accrual");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-incarnations";
        let inc_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let inc_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        store
            .ledger_meta_set(
                peer_fp,
                inc_a,
                &LedgerMeta {
                    reachable_time_ms: 11,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        store
            .ledger_meta_set(
                peer_fp,
                inc_b,
                &LedgerMeta {
                    reachable_time_ms: 23,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &EffectRef {
                    incarnation: inc_b.to_string(),
                    seq: 1,
                },
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                7,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        // This assertion fails if admission accrues time only for the effect's incarnation.
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, inc_a)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            18
        );
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, inc_b)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            30
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ledger_admit_folds_same_incarnation_watermark_without_clobbering_metadata() {
        let dir = temp_dir("ledger-admit-watermark-merge");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-admit-watermark";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 11,
        };
        let watermark = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: 7,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    expired_floor_seq: Some(2),
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                6,
                Some(&watermark),
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap(),
            LedgerMeta {
                high_water_seq: Some(11),
                expired_floor_seq: Some(2),
                confirmed_watermark_seq: Some(7),
                reachable_time_ms: 10,
            },
            "admission accrual and the folded watermark must survive one metadata write"
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ledger_admit_ignores_a_regressed_confirmed_watermark() {
        let dir = temp_dir("ledger-admit-watermark-regression");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-admit-regression";
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 12,
        };
        let regressed = EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: 5,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    confirmed_watermark_seq: Some(9),
                    reachable_time_ms: 3,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                2,
                Some(&regressed),
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        let meta = store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap();
        assert_eq!(meta.confirmed_watermark_seq, Some(9));
        assert_eq!(meta.high_water_seq, Some(12));
        assert_eq!(meta.reachable_time_ms, 5);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn admit_reachability_and_row_write_share_one_transaction() {
        let dir = temp_dir("ledger-admit-transaction");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-transaction";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 1,
        };
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &LedgerMeta {
                    reachable_time_ms: 4,
                    ..LedgerMeta::default()
                },
            )
            .unwrap();
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                6,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        // Admission writes the reachable-time accrual and the admitted row in one
        // transaction. A re-sent seq 1 can't test that: admission refuses a
        // duplicate before it accrues anything. So admit a fresh seq 2 and fail
        // the commit; both the accrual and the row must roll back.
        store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
        let second = EffectRef {
            seq: 2,
            ..effect.clone()
        };
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &second,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                9,
                None,
                &mut || true
            )
            .is_err());
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .high_water_seq,
            Some(1)
        );
        assert!(matches!(
            store.ledger_lookup(peer_fp, &second).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        ));
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            10
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn watermark_pruning_advances_the_floor_and_regressions_are_ignored_per_incarnation() {
        let dir = temp_dir("ledger-watermark");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let inc_a = "11111111-1111-4111-8111-111111111111";
        let inc_b = "22222222-2222-4222-8222-222222222222";
        let a1 = EffectRef {
            incarnation: inc_a.to_string(),
            seq: 1,
        };

        store
            .ledger_admit_typed(
                "peer-a",
                &a1,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record("peer-a", &a1, "response", b"ok", 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark("peer-a", &a1)
            .unwrap();
        assert_eq!(store.ledger_prune("peer-a", inc_a, 1, 0).unwrap(), Some(1));
        assert_eq!(
            store.ledger_lookup("peer-a", &a1).unwrap(),
            LedgerAnswer::Expired
        );
        let meta_a = store.ledger_meta_get("peer-a", inc_a).unwrap().unwrap();
        assert_eq!(meta_a.expired_floor_seq, Some(1));
        assert_eq!(meta_a.confirmed_watermark_seq, Some(1));

        store
            .ledger_note_confirmed_watermark(
                "peer-a",
                &EffectRef {
                    incarnation: inc_a.to_string(),
                    seq: 0,
                },
            )
            .unwrap();
        assert_eq!(
            store
                .ledger_meta_get("peer-a", inc_a)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(1),
            "regressed watermark must be ignored"
        );

        let b7 = EffectRef {
            incarnation: inc_b.to_string(),
            seq: 7,
        };
        store
            .ledger_note_confirmed_watermark("peer-a", &b7)
            .unwrap();
        let meta_b = store.ledger_meta_get("peer-a", inc_b).unwrap().unwrap();
        assert_eq!(meta_b.confirmed_watermark_seq, Some(7));
        assert_eq!(meta_b.expired_floor_seq, None);
        assert_eq!(
            store.ledger_meta_for_peer("peer-a").unwrap().len(),
            2,
            "each origin incarnation tracks its own watermark state"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reachable_time_pruning_ignores_wall_clock_outage_until_reachable_grace_accrues() {
        let dir = temp_dir("ledger-reachable-retention");
        let peer_fp = "peer-reachable";
        let grace_ms = 1_000;
        let effect = EffectRef {
            incarnation: "33333333-3333-4333-8333-333333333333".to_string(),
            seq: 1,
        };
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer_fp, &effect, "response", b"durable", 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        age_ledger_wall_clock(&store, peer_fp, &effect, grace_ms * 60);

        closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded {
                kind: "response".to_string(),
                body: b"durable".to_vec(),
            },
            "wall-clock age without reachable time must not prune a recorded outcome"
        );

        store
            .ledger_accrue_reachable_time(peer_fp, grace_ms / 2)
            .unwrap();
        // Compare against the value read just before reopening, not against
        // grace_ms / 2: closed_retention builds a reachability tracker and
        // closes it, and close() flushes the real time that elapsed in between.
        // That is normally 0 ms but can be 1 ms or more on a loaded machine.
        let before_reopen = store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap()
            .reachable_time_ms;
        assert!(
            before_reopen >= grace_ms / 2,
            "the explicit accrual must be recorded"
        );
        drop(store);
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            before_reopen,
            "reachable-time accumulator must survive reopen without double counting"
        );
        closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));

        store
            .ledger_accrue_reachable_time(peer_fp, grace_ms / 2 + 1)
            .unwrap();
        closed_retention(Arc::clone(&store), peer_fp, grace_ms).prune_due();
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Expired,
            "the same row prunes once reachable time exceeds the retention grace"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rdv_candidates_and_tombstones_survive_reopen() {
        let dir = temp_dir("rdv-overlay");
        let desc = descriptor(&dir);
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let candidate = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("8.8.8.8:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("2000").unwrap(),
        };
        let tombstone = LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: "enroll-a".to_string(),
            generation: fed_core::rdv::DecimalString::new("7").unwrap(),
            supersession_generation: None,
            issued_at_ms: fed_core::rdv::DecimalString::new("3000").unwrap(),
        };

        {
            let store = FedStore::open(&desc).unwrap();
            store
                .rdv_upsert_candidates(peer, std::slice::from_ref(&candidate))
                .unwrap();
            store.rdv_append_tombstone(&tombstone).unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![candidate]);
        assert_eq!(store.rdv_tombstone_for(peer).unwrap(), Some(tombstone));
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn supersession_tombstone(
        peer: PublicKey,
        revoke_generation: u64,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) -> LocalTombstoneRecord {
        LocalTombstoneRecord {
            x25519_pubkey_hex: peer.to_hex(),
            enrollment_id: enrollment_id.to_string(),
            generation: fed_core::rdv::DecimalString::from(revoke_generation),
            supersession_generation: supersession_generation
                .map(fed_core::rdv::DecimalString::from),
            issued_at_ms: fed_core::rdv::DecimalString::from(1_000),
        }
    }

    #[test]
    fn v21_migration_backfills_validated_tombstone_summaries_with_parity() {
        let dir = temp_dir("rdv-tombstone-summary-migration");
        let desc = descriptor(&dir);
        let empty = DeviceKeypair::generate().unwrap().public();
        let single = DeviceKeypair::generate().unwrap().public();
        let multiple = DeviceKeypair::generate().unwrap().public();
        let legacy_peer = DeviceKeypair::generate().unwrap().public();
        let tie = DeviceKeypair::generate().unwrap().public();
        let malformed = DeviceKeypair::generate().unwrap().public();

        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..19]).unwrap();
        legacy
            .with_conn(|conn| {
                let insert = |record: &LocalTombstoneRecord| -> rusqlite::Result<()> {
                    conn.execute(
                        "INSERT INTO rdv_tombstones
                         (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                          record_json, created_ms, supersession_generation)
                         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                        rusqlite::params![
                            record.x25519_pubkey_hex,
                            record.enrollment_id,
                            record.generation.as_str(),
                            record.issued_at_ms.as_str(),
                            serde_json::to_string(record).unwrap(),
                            record
                                .supersession_generation
                                .as_ref()
                                .map(DecimalString::as_str),
                        ],
                    )?;
                    Ok(())
                };
                insert(&supersession_tombstone(single, 1, Some(3), "single"))?;
                insert(&supersession_tombstone(multiple, 1, Some(4), "multiple"))?;
                insert(&supersession_tombstone(multiple, 2, Some(9), "multiple"))?;
                insert(&supersession_tombstone(legacy_peer, 1, None, "legacy"))?;
                insert(&supersession_tombstone(tie, 1, Some(9), "tie-first"))?;
                insert(&supersession_tombstone(tie, 2, Some(9), "tie-second"))?;
                conn.execute(
                    "INSERT INTO rdv_tombstones
                     (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                      record_json, created_ms, supersession_generation)
                     VALUES (?1, 'bad', '1', '1', 'not-json', 0, '7')",
                    rusqlite::params![malformed.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[..20]).unwrap();
        legacy
            .with_conn(|conn| {
                let insert_old_summary = |peer: PublicKey,
                                          maximum: Option<&str>,
                                          permanent: i64|
                 -> rusqlite::Result<()> {
                    conn.execute(
                        "INSERT INTO rdv_tombstone_revision
                            (peer_pubkey_hex, history_revision) VALUES (?1, 0)",
                        rusqlite::params![peer.to_hex()],
                    )?;
                    conn.execute(
                        "INSERT INTO rdv_tombstone_summary
                            (peer_pubkey_hex, max_supersession_generation,
                             permanently_tombstoned, history_revision)
                         VALUES (?1, ?2, ?3, 0)",
                        rusqlite::params![peer.to_hex(), maximum, permanent],
                    )?;
                    Ok(())
                };
                insert_old_summary(single, Some("3"), 0)?;
                insert_old_summary(multiple, Some("9"), 0)?;
                insert_old_summary(legacy_peer, None, 1)?;
                insert_old_summary(tie, Some("9"), 0)?;
                insert_old_summary(malformed, None, 1)?;
                conn.execute(
                    "INSERT INTO fed_migration_markers (name, applied_ms)
                     VALUES ('rdv_tombstone_summary_v20', 0)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        drop(legacy);

        let store = FedStore::open(&desc).unwrap();
        let summaries = store
            .store
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT peer_pubkey_hex, max_supersession_generation,
                            permanently_tombstoned, classification,
                            max_enrollment_id, legacy_enrollment_id,
                            validation_failure
                     FROM rdv_tombstone_summary ORDER BY peer_pubkey_hex",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, Option<String>>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, Option<String>>(6)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .unwrap()
            .into_iter()
            .map(
                |(peer, maximum, permanent, class, max_id, legacy_id, failure)| {
                    (
                        peer,
                        (maximum, permanent, class, max_id, legacy_id, failure),
                    )
                },
            )
            .collect::<std::collections::HashMap<_, _>>();

        assert_eq!(
            summaries.get(&single.to_hex()),
            Some(&(
                Some("3".into()),
                0,
                "generational".into(),
                Some("single".into()),
                None,
                None,
            ))
        );
        assert_eq!(
            summaries.get(&multiple.to_hex()),
            Some(&(
                Some("9".into()),
                0,
                "generational".into(),
                Some("multiple".into()),
                None,
                None,
            ))
        );
        assert_eq!(
            summaries.get(&legacy_peer.to_hex()),
            Some(&(None, 1, "legacy".into(), None, Some("legacy".into()), None,))
        );
        assert_eq!(
            summaries.get(&tie.to_hex()),
            Some(&(
                Some("9".into()),
                0,
                "generational".into(),
                Some("tie-first".into()),
                None,
                None,
            )),
            "equal maxima retain the first row_id enrollment identity"
        );
        let malformed_summary = summaries.get(&malformed.to_hex()).unwrap();
        assert_eq!(malformed_summary.1, 1);
        assert_eq!(malformed_summary.2, "validation_failed");
        assert!(malformed_summary
            .5
            .as_deref()
            .is_some_and(|reason| { reason.starts_with("tombstone deserialization:") }));
        assert!(!summaries.contains_key(&empty.to_hex()));
        store
            .store
            .with_conn(|conn| {
                for peer in [empty, single, multiple, legacy_peer, tie, malformed] {
                    assert_eq!(
                        tombstone_summary_conn(conn, &peer.to_hex(), false)?,
                        validate_tombstone_history_conn(conn, &peer.to_hex())?,
                        "summary classification must exactly match the full-history validator for {}",
                        peer.fingerprint()
                    );
                }
                Ok(())
            })
            .unwrap();

        let disposition = |peer, generation, enrollment: &str| {
            store
                .rdv_apply_authoritative_registry_row(
                    peer,
                    &[],
                    Some(generation),
                    Some(enrollment),
                    1,
                    false,
                )
                .unwrap()
                .unwrap()
                .disposition
        };
        assert_eq!(
            disposition(single, 2, "single-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(3),
                enrollment_id: "single".into(),
            }
        );
        assert_eq!(
            disposition(tie, 9, "tie-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(9),
                enrollment_id: "tie-first".into(),
            }
        );
        assert_eq!(
            disposition(legacy_peer, 99, "legacy-new"),
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id: "legacy".into(),
            }
        );
        assert!(matches!(
            disposition(malformed, 8, "malformed-new"),
            RdvSupersessionDisposition::ValidationFailed { .. }
        ));
        assert_eq!(
            disposition(empty, 7, "empty-new"),
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 7,
            }
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(legacy_peer, 100, "legacy-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(malformed, 9, "malformed-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(empty, 8, "empty-new", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        assert!(!store.rdv_is_tombstoned(empty).unwrap());
        store
            .rdv_record_supersession(single, 4, "single-new", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(single).unwrap());
        store
            .rdv_record_supersession(multiple, 9, "multiple-equal", 1)
            .unwrap();
        assert!(store.rdv_is_tombstoned(multiple).unwrap());
        store
            .rdv_record_supersession(multiple, 10, "multiple-new", 2)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(multiple).unwrap());
        assert!(store.rdv_is_tombstoned(legacy_peer).unwrap());
        assert!(store.rdv_is_tombstoned(malformed).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn tombstone_append_and_summary_commit_atomically() {
        let dir = temp_dir("rdv-tombstone-summary-atomic");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = supersession_tombstone(peer, 1, Some(3), "first");

        store
            .fault_hooks()
            .arm(FaultPoint::AfterRdvTombstoneBeforeSummary);
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.rdv_append_tombstone(&first)
        }));
        assert!(failed.is_err(), "the transaction fault must fire");
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store.rdv_append_tombstone(&first).unwrap();
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        store
            .rdv_record_supersession(peer, 4, "replacement", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 2, Some(5), "second"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "the appended generation must be visible through the summary immediately"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 3, Some(5), "tie"))
            .unwrap();
        assert_eq!(
            store
                .store
                .with_conn(|conn| tombstone_summary_conn(conn, &peer.to_hex(), false))
                .unwrap(),
            ValidatedTombstoneHistory::Generational {
                max_generation: 5,
                enrollment_id: "second".into(),
            },
            "an equal maximum must preserve the earlier row_id identity"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 4, None, "legacy"))
            .unwrap();
        store.rdv_record_supersession(peer, 99, "later", 2).unwrap();
        assert!(store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store
                .store
                .with_conn(|conn| tombstone_summary_conn(conn, &peer.to_hex(), false))
                .unwrap(),
            ValidatedTombstoneHistory::Legacy {
                enrollment_id: "legacy".into(),
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn missing_or_corrupt_tombstone_summary_fails_closed_and_is_not_cached() {
        let dir = temp_dir("rdv-tombstone-summary-corrupt");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(peer, 4, "replacement", 1)
            .unwrap();
        assert!(!store.rdv_is_tombstoned(peer).unwrap());

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE rdv_tombstones SET record_json = 'not-json'
                      WHERE x25519_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a history mutation must stale the summary and fail closed"
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));
        assert!(matches!(
            store
                .rdv_apply_authoritative_registry_row(
                    peer,
                    &[],
                    Some(5),
                    Some("replacement"),
                    2,
                    false,
                )
                .unwrap()
                .unwrap()
                .disposition,
            RdvSupersessionDisposition::ValidationFailed { .. }
        ));

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "DELETE FROM rdv_tombstone_summary WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a missing summary for present history must fail closed"
        );

        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision)
                     VALUES (?1, 'not-decimal', 0, 2)",
                    rusqlite::params![peer.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "an unparseable durable summary must fail closed"
        );
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(peer, 6, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));

        let impossible = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(impossible, 1, Some(3), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE rdv_tombstone_summary SET max_enrollment_id = NULL
                      WHERE peer_pubkey_hex = ?1",
                    rusqlite::params![impossible.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store
                .rdv_reenrollment_reset_requirement(impossible, 4, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::ValidationFailed { .. }
        ));

        let summary_without_history = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision)
                     VALUES (?1, '1', 0, 0)",
                    rusqlite::params![summary_without_history.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(summary_without_history).unwrap(),
            "a summary without append-only history is inconsistent and must fail closed"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn tombstone_predicate_and_reconciliation_vm_steps_do_not_scale_with_history_depth() {
        let dir = temp_dir("rdv-tombstone-summary-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let (history_rows, predicate_vm_steps, reconciliation_vm_steps) = store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "WITH digits(d) AS (
                         VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
                     ), history(n) AS (
                         SELECT ones.d + 10 * tens.d + 100 * hundreds.d
                              + 1000 * thousands.d + 1
                           FROM digits AS ones
                           CROSS JOIN digits AS tens
                           CROSS JOIN digits AS hundreds
                           CROSS JOIN digits AS thousands
                     )
                     INSERT INTO rdv_tombstones
                         (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                          record_json, created_ms, supersession_generation)
                     SELECT ?1, 'history', CAST(n AS TEXT), '1',
                            json_object(
                                'x25519_pubkey_hex', ?1,
                                'enrollment_id', 'history',
                                'generation', CAST(n AS TEXT),
                                'supersession_generation', CAST(n AS TEXT),
                                'issued_at_ms', '1'
                            ),
                            0, CAST(n AS TEXT)
                       FROM history",
                    rusqlite::params![peer.to_hex()],
                )?;
                conn.execute(
                    "INSERT INTO rdv_tombstone_summary
                        (peer_pubkey_hex, max_supersession_generation,
                         permanently_tombstoned, history_revision, classification,
                         max_enrollment_id)
                     VALUES (?1, '10000', 0, 10000, 'generational', 'history')",
                    rusqlite::params![peer.to_hex()],
                )?;
                conn.execute(
                    "INSERT INTO rdv_supersession
                        (peer_pubkey_hex, superseded_through_generation,
                         reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, '10001', 'replacement', '1')",
                    rusqlite::params![peer.to_hex()],
                )?;
                let history_rows = conn.query_row(
                    "SELECT COUNT(*) FROM rdv_tombstones WHERE x25519_pubkey_hex = ?1",
                    rusqlite::params![peer.to_hex()],
                    |row| row.get::<_, i64>(0),
                )?;
                let mut statement = conn.prepare(RDV_TOMBSTONE_PREDICATE_QUERY)?;
                let _: TombstonePredicateRow = statement
                    .query_row(rusqlite::params![peer.to_hex()], row_to_tombstone_predicate)?;
                let predicate_vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                let mut reconciliation = conn.prepare(RDV_TOMBSTONE_RECONCILIATION_QUERY)?;
                let _: TombstoneSummarySqlRow = reconciliation
                    .query_row(rusqlite::params![peer.to_hex()], row_to_tombstone_summary)?;
                let reconciliation_vm_steps =
                    reconciliation.get_status(rusqlite::StatementStatus::VmStep);
                Ok((history_rows, predicate_vm_steps, reconciliation_vm_steps))
            })
            .unwrap();
        assert_eq!(history_rows, 10_000, "the scaling fixture must be deep");
        assert!(
            predicate_vm_steps < 200,
            "the O(1) predicate took {predicate_vm_steps} VM steps over {history_rows} rows"
        );
        assert!(
            reconciliation_vm_steps < 200,
            "the O(1) reconciliation summary took {reconciliation_vm_steps} VM steps over {history_rows} rows"
        );
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 10_002, "replacement", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rdv_supersession_predicate_is_numeric_and_fail_closed() {
        let dir = temp_dir("rdv-supersession-predicate");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();

        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "empty tombstone history is live"
        );
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(4), "old"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "missing state fails closed"
        );

        store.rdv_record_supersession(peer, 4, "new", 10).unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "equal generation must remain tombstoned"
        );
        store.rdv_record_supersession(peer, 5, "new", 11).unwrap();
        assert!(
            !store.rdv_is_tombstoned(peer).unwrap(),
            "the tombstone maximum, not the registry row generation, controls the predicate"
        );

        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 2, None, "legacy"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(peer).unwrap(),
            "a present legacy tombstone is permanently enforced"
        );

        let missing_state = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(missing_state, 1, Some(2), "old"))
            .unwrap();
        assert!(store.rdv_is_tombstoned(missing_state).unwrap());

        let corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstones
                 (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                  record_json, created_ms, supersession_generation)
                 VALUES (?1, 'bad', '1', '1', 'not-json', 0, '2')",
                    rusqlite::params![corrupt.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(corrupt).unwrap(),
            "malformed history without a trustworthy summary must fail closed"
        );

        let state_corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(state_corrupt, 1, Some(2), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_supersession
                 (peer_pubkey_hex, superseded_through_generation,
                  reenrollment_enrollment_id, authoritative_server_seq)
                 VALUES (?1, 'not-decimal', 'new', '1')",
                    rusqlite::params![state_corrupt.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.rdv_is_tombstoned(state_corrupt).is_err());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reenrollment_reset_requirement_preserves_only_safe_same_lineage_advances() {
        let dir = temp_dir("rdv-lineage-reset-requirement");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        let same_lineage = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(same_lineage, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(same_lineage, 5, "enrollment-a", 10)
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "a candidate-generation advance in the durable lineage preserves trust"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 6, "enrollment-b", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "a genuinely new enrollment lineage requires a trust reset"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 4, "older-lineage", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "a stale row must not downgrade current trust"
        );
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(same_lineage, 5, "conflict", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "the authoritative upsert rejects equal-generation enrollment conflicts"
        );
        let conflict = store
            .rdv_apply_authoritative_registry_row(
                same_lineage,
                &[],
                Some(5),
                Some("conflict"),
                11,
                false,
            )
            .unwrap_err();
        assert!(conflict
            .to_string()
            .contains("conflicting authoritative enrollment at the same supersession generation"));
        assert_eq!(
            store
                .rdv_supersession_for(same_lineage)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id,
            "enrollment-a"
        );

        let missing = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(missing, 1, Some(3), "old"))
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(missing, 5, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "an absent durable lineage fails closed"
        );

        let corrupt = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(corrupt, 1, Some(3), "old"))
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute_batch("PRAGMA ignore_check_constraints = ON")?;
                conn.execute(
                    "INSERT INTO rdv_supersession
                     (peer_pubkey_hex, superseded_through_generation,
                      reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, '5', '', '10')",
                    rusqlite::params![corrupt.to_hex()],
                )?;
                conn.execute_batch("PRAGMA ignore_check_constraints = OFF")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(corrupt, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "an empty durable lineage fails closed"
        );

        let guarded = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(guarded, 1, Some(5), "newer"))
            .unwrap();
        store
            .rdv_record_supersession(guarded, 4, "enrollment-a", 10)
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(guarded, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required,
            "same-lineage trust is preserved only after the stored watermark clears the tombstone"
        );

        let legacy = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(legacy, 1, None, "legacy"))
            .unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(legacy, 99, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "legacy tombstones remain permanent bans rather than resettable lineages"
        );
        assert!(store.rdv_is_tombstoned(legacy).unwrap());
        let empty = DeviceKeypair::generate().unwrap().public();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(empty, 99, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired,
            "an empty tombstone history preserves the ordinary live path"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authoritative_commit_revalidates_lineage_after_preflight() {
        let dir = temp_dir("rdv-lineage-commit-revalidation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_record_supersession(peer, 5, "enrollment-a", 10)
            .unwrap();
        let mut verified = RosterEntry::local(LocalTrust::Verified, 1);
        verified.reenrollment_enrollment_id = Some("enrollment-a".into());
        store.roster_commit(peer, verified).unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 6, "enrollment-a", false)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        // Simulate another authoritative row winning after preflight but before
        // this row's IMMEDIATE transaction begins.
        store
            .rdv_record_supersession(peer, 7, "enrollment-b", 11)
            .unwrap();
        let error = store
            .rdv_apply_authoritative_registry_row(
                peer,
                &[],
                Some(8),
                Some("enrollment-a"),
                12,
                false,
            )
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("lineage changed after trust-reset preflight"));
        let retained = store.rdv_supersession_for(peer).unwrap().unwrap();
        assert_eq!(retained.superseded_through_generation, 7);
        assert_eq!(retained.reenrollment_enrollment_id, "enrollment-b");

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sticky_empty_history_commit_revalidates_durable_roster_lineage() {
        let dir = temp_dir("rdv-sticky-empty-history-revalidation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        assert!(store.rdv_tombstones(peer).unwrap().is_empty());
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "enrollment-a", true)
                .unwrap(),
            RdvReenrollmentResetRequirement::Required
        );

        let mut pending = RosterEntry::local(LocalTrust::Pending, 2);
        pending.reenrollment_enrollment_id = Some("enrollment-a".into());
        store.roster_commit(peer, pending).unwrap();
        assert_eq!(
            store
                .rdv_reenrollment_reset_requirement(peer, 5, "enrollment-a", true)
                .unwrap(),
            RdvReenrollmentResetRequirement::NotRequired
        );

        // A different reset wins after preflight but before the authoritative
        // transaction. The transaction must roll back its candidate write too.
        let mut competing = RosterEntry::local(LocalTrust::Pending, 3);
        competing.reenrollment_enrollment_id = Some("enrollment-b".into());
        store.roster_commit(peer, competing).unwrap();
        let candidates = vec![rdv_candidate("192.0.2.93:7841", 1, 1_000)];
        let error = store
            .rdv_apply_authoritative_registry_row(
                peer,
                &candidates,
                Some(5),
                Some("enrollment-a"),
                10,
                true,
            )
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("sticky re-enrollment lineage changed after trust-reset preflight"));
        assert!(store.rdv_candidates(peer).unwrap().is_empty());
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());
        assert_eq!(
            store
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id
                .as_deref(),
            Some("enrollment-b")
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A tombstone carrying no supersession generation is PERMANENT: no later
    /// re-enrollment may lift it.
    ///
    /// This is the key-compromise class. An ordinary revocation records the
    /// generation it superseded, so a genuinely re-enrolled device can overtake
    /// it and pair again -- that is the recovery path. A compromise carries no
    /// generation precisely so that path is closed: the transport key itself is
    /// burned, and re-enrolling the same key must not un-ban it. Recovery is a
    /// fresh keypair.
    ///
    /// The whole distinction rests on one branch in the admission predicate,
    /// which no other test reaches: every existing tombstone test uses the
    /// supersedable form, so the permanent arm was unexercised and could be
    /// removed with the suite green. The failure direction is the bad one --
    /// a compromised key silently regains admission by re-enrolling.
    #[test]
    fn a_permanent_tombstone_is_never_lifted_by_re_enrollment() {
        let dir = temp_dir("permanent-tombstone");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let burned = DeviceKeypair::generate().unwrap().public();
        let ordinary = DeviceKeypair::generate().unwrap().public();

        // Compromise: no supersession generation.
        store
            .rdv_append_tombstone(&supersession_tombstone(burned, 1, None, "enroll-1"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(burned).unwrap(),
            "a compromise tombstone must fence immediately"
        );

        // Re-enrollment at a far higher generation: the exact move that lifts
        // an ordinary revocation.
        assert!(
            !store.clear_tombstone(burned, 99, 10).unwrap(),
            "re-enrollment must not clear a permanent tombstone"
        );
        assert!(
            store.rdv_is_tombstoned(burned).unwrap(),
            "the peer must remain fenced after re-enrollment"
        );

        // POSITIVE CONTROL, and the reason this test is not just "everything
        // stays banned": the supersedable form MUST be liftable by the same
        // move. Without this the test passes against a predicate that fences
        // every peer forever, which is a total pairing outage rather than a
        // working compromise fence.
        store
            .rdv_append_tombstone(&supersession_tombstone(ordinary, 1, Some(3), "enroll-1"))
            .unwrap();
        assert!(
            store.rdv_is_tombstoned(ordinary).unwrap(),
            "an ordinary revocation must fence too"
        );
        assert!(
            store.clear_tombstone(ordinary, 4, 10).unwrap(),
            "a genuine re-enrollment must lift an ordinary revocation"
        );
        assert!(
            !store.rdv_is_tombstoned(ordinary).unwrap(),
            "the re-enrolled peer must be admissible again"
        );
    }

    #[test]
    fn clear_tombstone_is_versioned_and_append_only() {
        let dir = temp_dir("rdv-clear-tombstone");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(peer, 1, Some(3), "old"))
            .unwrap();
        assert!(store.clear_tombstone(peer, 4, 10).unwrap());
        assert!(!store.rdv_is_tombstoned(peer).unwrap());
        assert!(!store.clear_tombstone(peer, 4, 10).unwrap());
        assert_eq!(store.rdv_tombstones(peer).unwrap().len(), 1);

        let newer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 1, Some(3), "old"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 2, Some(5), "old"))
            .unwrap();
        assert!(!store.clear_tombstone(newer, 4, 11).unwrap());
        assert!(store.rdv_is_tombstoned(newer).unwrap());
        assert!(store.rdv_supersession_for(newer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authoritative_snapshot_isolates_invalid_tombstone_history_in_one_commit() {
        let dir = temp_dir("rdv-authoritative-snapshot-isolation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let invalid = DeviceKeypair::generate().unwrap().public();
        let valid = DeviceKeypair::generate().unwrap().public();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO rdv_tombstones
                     (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                      record_json, created_ms, supersession_generation)
                     VALUES (?1, 'old', '1', '1', 'not-json', 0, '2')",
                    rusqlite::params![invalid.to_hex()],
                )?;
                Ok(())
            })
            .unwrap();
        let valid_candidates = vec![rdv_candidate("192.0.2.40:7841", 1, 1_000)];
        let rows = vec![
            (invalid, &[][..], Some(3), Some("invalid-new"), false),
            (
                valid,
                valid_candidates.as_slice(),
                Some(3),
                Some("valid-new"),
                false,
            ),
        ];
        let commits_before = store.durable_transaction_commit_count();

        let reconciliations = store
            .rdv_apply_authoritative_registry_snapshot(&rows, 10)
            .unwrap();

        assert_eq!(
            store.durable_transaction_commit_count() - commits_before,
            1,
            "validation and reconciliation must stay inside the bulk transaction"
        );
        assert!(matches!(
            reconciliations
                .iter()
                .find(|result| result.pubkey == invalid)
                .map(|result| &result.disposition),
            Some(RdvSupersessionDisposition::ValidationFailed { .. })
        ));
        assert!(matches!(
            reconciliations
                .iter()
                .find(|result| result.pubkey == valid)
                .map(|result| &result.disposition),
            Some(RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 3
            })
        ));
        assert_eq!(store.rdv_candidates(valid).unwrap(), valid_candidates);
        assert_eq!(
            store
                .rdv_supersession_for(valid)
                .unwrap()
                .unwrap()
                .superseded_through_generation,
            3
        );
        assert!(store.rdv_is_tombstoned(invalid).unwrap());
        assert!(!store.rdv_is_tombstoned(valid).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authoritative_disposition_uses_resulting_watermark_and_preserves_permanent_bans() {
        let dir = temp_dir("rdv-authoritative-dispositions");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let newer = DeviceKeypair::generate().unwrap().public();
        let legacy = DeviceKeypair::generate().unwrap().public();
        let retained = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_append_tombstone(&supersession_tombstone(newer, 1, Some(5), "newer"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(legacy, 1, None, "legacy"))
            .unwrap();
        store
            .rdv_append_tombstone(&supersession_tombstone(retained, 1, Some(7), "old"))
            .unwrap();
        store
            .rdv_record_supersession(retained, 8, "retained-lineage", 20)
            .unwrap();

        let newer_result = store
            .rdv_apply_authoritative_registry_row(newer, &[], Some(4), Some("incoming"), 10, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            newer_result.disposition,
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: Some(5),
                enrollment_id: "newer".into(),
            }
        );
        assert!(store.rdv_is_tombstoned(newer).unwrap());

        let legacy_result = store
            .rdv_apply_authoritative_registry_row(
                legacy,
                &[],
                Some(99),
                Some("incoming"),
                11,
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            legacy_result.disposition,
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation: None,
                enrollment_id: "legacy".into(),
            }
        );
        assert!(store.rdv_is_tombstoned(legacy).unwrap());

        let retained_result = store
            .rdv_apply_authoritative_registry_row(
                retained,
                &[],
                Some(6),
                Some("stale-lineage"),
                21,
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            retained_result.disposition,
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation: 8,
            },
            "clearance must use the retained greater watermark, not the incoming generation"
        );
        assert!(!store.rdv_is_tombstoned(retained).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cli_pairing_confirmation_requires_live_window_and_preserves_coordinates() {
        let dir = temp_dir("cli-pairing-confirmation");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        let expired = DeviceKeypair::generate().unwrap().public();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &expired.to_hex(), 100).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(
                &path,
                &expired.to_hex(),
                None,
                None,
                || 101
            )
            .unwrap(),
            RdvPairingConfirmationOutcome::Expired
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(expired).unwrap().is_none());
        drop(store);
        assert!(rdv_cli_pairing_ceremony(&path, &expired.to_hex())
            .unwrap()
            .is_none());

        let boundary = DeviceKeypair::generate().unwrap().public();
        rdv_cli_begin_pairing_ceremony(&path, &boundary.to_hex(), 200).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(
                &path,
                &boundary.to_hex(),
                None,
                None,
                || 200
            )
            .unwrap(),
            RdvPairingConfirmationOutcome::Expired
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(boundary).unwrap().is_none());
        drop(store);

        let unexpired = DeviceKeypair::generate().unwrap().public();
        rdv_cli_begin_pairing_ceremony(&path, &unexpired.to_hex(), 300).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(
                &path,
                &unexpired.to_hex(),
                None,
                None,
                || 299
            )
            .unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let unexpired_grant = store.roster_entry(unexpired).unwrap().unwrap();
        assert_eq!(
            unexpired_grant.provenance,
            Provenance::Local(LocalTrust::Verified)
        );

        let modern = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                modern,
                &[],
                Some(1),
                Some("first-enrollment"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &modern.to_hex(), 400).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(
                &path,
                &modern.to_hex(),
                None,
                None,
                || 399
            )
            .unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern_grant = store.roster_entry(modern).unwrap().unwrap();
        assert_eq!(modern_grant.roster_version, 1);
        assert_eq!(
            modern_grant.reenrollment_enrollment_id.as_deref(),
            Some("first-enrollment")
        );

        let stale = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                stale,
                &[],
                Some(1),
                Some("enrollment-a"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &stale.to_hex(), 500).unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .rdv_apply_authoritative_registry_row(
                stale,
                &[],
                Some(2),
                Some("enrollment-b"),
                2,
                false,
            )
            .unwrap();
        drop(store);
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, &stale.to_hex(), None, None, || 499)
                .unwrap(),
            RdvPairingConfirmationOutcome::Stale
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(stale).unwrap().is_none());
        drop(store);

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pairing_confirmation_uses_transaction_time_after_replacement() {
        let dir = temp_dir("cli-pairing-transaction-time");
        let path = dir.join("store.db");
        let peer = DeviceKeypair::generate().unwrap().public();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        drop(store);

        let caller_sampled_at = 100;
        let replacement_expiry = 200;
        let transaction_time = 201;
        assert!(caller_sampled_at < replacement_expiry);
        rdv_cli_begin_pairing_ceremony(&path, &peer.to_hex(), replacement_expiry).unwrap();

        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_with_clock(&path, &peer.to_hex(), None, None, || transaction_time)
                .unwrap(),
            RdvPairingConfirmationOutcome::Expired,
            "a replacement window that expired before the confirmation transaction must not grant trust"
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cli_pairing_grant_handles_modern_legacy_moved_and_present_coordinates() {
        let dir = temp_dir("cli-pairing-grant-coordinates");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                modern,
                &[],
                Some(1),
                Some("first-enrollment"),
                1,
                false,
            )
            .unwrap();
        assert!(store.roster_entry(modern).unwrap().is_none());
        drop(store);

        rdv_cli_begin_pairing_ceremony(&path, &modern.to_hex(), 1_000).unwrap();
        let ceremony = rdv_cli_pairing_ceremony(&path, &modern.to_hex())
            .unwrap()
            .unwrap();
        assert_eq!(ceremony.expected_roster_version, 0);
        assert_eq!(
            ceremony.expected_enrollment_id.as_deref(),
            Some("first-enrollment")
        );
        assert!(roster_cli_compare_and_grant(
            &path,
            &modern.to_hex(),
            ceremony.expected_enrollment_id.as_deref(),
            ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let modern_grant = store.roster_entry(modern).unwrap().unwrap();
        assert_eq!(modern_grant.roster_version, 1);
        assert_eq!(
            modern_grant.reenrollment_enrollment_id.as_deref(),
            Some("first-enrollment")
        );

        let moved = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_apply_authoritative_registry_row(
                moved,
                &[],
                Some(1),
                Some("enrollment-a"),
                1,
                false,
            )
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &moved.to_hex(), 1_000).unwrap();
        let stale = rdv_cli_pairing_ceremony(&path, &moved.to_hex())
            .unwrap()
            .unwrap();
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .rdv_apply_authoritative_registry_row(
                moved,
                &[],
                Some(2),
                Some("enrollment-b"),
                2,
                false,
            )
            .unwrap();
        drop(store);
        assert!(!roster_cli_compare_and_grant(
            &path,
            &moved.to_hex(),
            stale.expected_enrollment_id.as_deref(),
            stale.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert!(store.roster_entry(moved).unwrap().is_none());

        let legacy = DeviceKeypair::generate().unwrap().public();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &legacy.to_hex(), 1_000).unwrap();
        let legacy_ceremony = rdv_cli_pairing_ceremony(&path, &legacy.to_hex())
            .unwrap()
            .unwrap();
        assert_eq!(legacy_ceremony.expected_enrollment_id, None);
        assert!(roster_cli_compare_and_grant(
            &path,
            &legacy.to_hex(),
            None,
            legacy_ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let legacy_grant = store.roster_entry(legacy).unwrap().unwrap();
        assert_eq!(legacy_grant.roster_version, 1);
        assert_eq!(legacy_grant.reenrollment_enrollment_id, None);

        let present = DeviceKeypair::generate().unwrap().public();
        let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
        pending.reenrollment_enrollment_id = Some("present-enrollment".into());
        store.roster_commit(present, pending).unwrap();
        store
            .rdv_record_supersession(present, 1, "present-enrollment", 1)
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(&path, &present.to_hex(), 1_000).unwrap();
        let present_ceremony = rdv_cli_pairing_ceremony(&path, &present.to_hex())
            .unwrap()
            .unwrap();
        assert!(roster_cli_compare_and_grant(
            &path,
            &present.to_hex(),
            present_ceremony.expected_enrollment_id.as_deref(),
            present_ceremony.expected_roster_version,
        )
        .unwrap());
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let present_grant = store.roster_entry(present).unwrap().unwrap();
        assert_eq!(
            present_grant.provenance,
            Provenance::Local(LocalTrust::Verified)
        );
        assert_eq!(present_grant.roster_version, 2);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_compare_and_grant_refuses_stale_enrollment_or_version() {
        let dir = temp_dir("roster-compare-grant");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let mut pending = RosterEntry::local(LocalTrust::Pending, 0);
        pending.reenrollment_enrollment_id = Some("enrollment-a".into());
        let pending = store.roster_commit(peer, pending).unwrap();
        assert_eq!(pending.roster_version, 1);

        assert!(store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                1,
                RosterEntry::local(LocalTrust::Pending, 1),
            )
            .unwrap());
        let granted = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(granted.provenance, Provenance::Local(LocalTrust::Verified));
        assert_eq!(granted.roster_version, 2);
        assert_eq!(
            granted.reenrollment_enrollment_id.as_deref(),
            Some("enrollment-a")
        );

        assert!(!store
            .roster_compare_and_grant(
                peer,
                "wrong-enrollment",
                2,
                RosterEntry::local(LocalTrust::Pending, 2),
            )
            .unwrap());
        assert_eq!(store.roster_entry(peer).unwrap().unwrap().roster_version, 2);
        assert!(!store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                1,
                RosterEntry::local(LocalTrust::Pending, 1),
            )
            .unwrap());
        assert_eq!(store.roster_entry(peer).unwrap().unwrap().roster_version, 2);

        let mut second = RosterEntry::local(LocalTrust::Pending, 0);
        second.reenrollment_enrollment_id = Some("enrollment-b".into());
        let second = store.roster_commit(peer, second).unwrap();
        assert_eq!(second.roster_version, 3);
        assert!(!store
            .roster_compare_and_grant(
                peer,
                "enrollment-a",
                2,
                RosterEntry::local(LocalTrust::Pending, 2),
            )
            .unwrap());
        let current = store.roster_entry(peer).unwrap().unwrap();
        assert_eq!(current.roster_version, 3);
        assert!(!current.effective_verified());
        assert_eq!(
            current.reenrollment_enrollment_id.as_deref(),
            Some("enrollment-b")
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_retirement_removes_roster_and_supersession_and_supports_list_cycle() {
        let dir = temp_dir("roster-retirement-cycle");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        store
            .rdv_record_supersession(peer, 7, "enrollment-a", 11)
            .unwrap();
        drop(store);
        rdv_cli_begin_pairing_ceremony(
            &path,
            &peer.to_hex(),
            now_unix_ms().checked_add(60_000).unwrap(),
        )
        .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony(&path, &peer.to_hex()).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let granted = store.roster_get(peer).unwrap().unwrap();

        let listed = rdv_cli_roster_list(&path).unwrap();
        assert_eq!(listed, vec![(peer, granted.clone())]);
        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), granted.roster_version, false)
                .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert!(rdv_cli_roster_list(&path).unwrap().is_empty());
        assert!(store.roster_get(peer).unwrap().is_none());
        assert!(store.rdv_supersession_for(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_retirement_version_mismatch_preserves_row() {
        let dir = temp_dir("roster-retirement-version");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version + 1, false)
                .unwrap(),
            RosterRetirementOutcome::VersionMismatch {
                expected: original.roster_version + 1,
                actual: original.roster_version,
            }
        );
        assert_eq!(store.roster_get(peer).unwrap(), Some(original));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_retirement_still_configured_preserves_row() {
        let dir = temp_dir("roster-retirement-configured");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        store
            .rdv_record_supersession(peer, 3, "enrollment-a", 5)
            .unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version, true)
                .unwrap(),
            RosterRetirementOutcome::StillConfigured
        );
        assert_eq!(store.roster_get(peer).unwrap(), Some(original));
        assert!(store.rdv_supersession_for(peer).unwrap().is_some());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_retirement_reports_no_such_row() {
        let dir = temp_dir("roster-retirement-missing");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), 1, false).unwrap(),
            RosterRetirementOutcome::NoSuchRow
        );
        assert!(store.roster_get(peer).unwrap().is_none());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_retirement_preserves_tombstone() {
        let dir = temp_dir("roster-retirement-tombstone");
        let path = dir.join("store.db");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let original = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let tombstone = supersession_tombstone(peer, 5, None, "enrollment-a");
        store.rdv_append_tombstone(&tombstone).unwrap();

        assert_eq!(
            rdv_cli_retire_roster_entry(&path, &peer.to_hex(), original.roster_version, false)
                .unwrap(),
            RosterRetirementOutcome::Retired
        );
        assert!(store.roster_get(peer).unwrap().is_none());
        assert_eq!(store.rdv_tombstone_for(peer).unwrap(), Some(tombstone));
        assert!(store.rdv_is_tombstoned(peer).unwrap());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pairing_window_is_per_peer_replaceable_and_expires_strictly() {
        let dir = temp_dir("pairing-window");
        let desc = descriptor(&dir);
        let store = FedStore::open(&desc).unwrap();
        let first = "11".repeat(32);
        let second = "22".repeat(32);

        store.rdv_upsert_pairing_window(&first, 200).unwrap();
        assert!(store.rdv_pairing_window_open(&first, 199).unwrap());
        assert!(!store.rdv_pairing_window_open(&first, 200).unwrap());
        assert!(!store.rdv_pairing_window_open(&second, 199).unwrap());

        store.rdv_upsert_pairing_window(&first, 400).unwrap();
        assert!(store.rdv_pairing_window_open(&first, 399).unwrap());
        store.rdv_delete_pairing_window(&first).unwrap();
        assert!(!store.rdv_pairing_window_open(&first, 399).unwrap());

        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rdv_candidate_updates_replace_the_previous_set_and_keep_newest_generation() {
        let dir = temp_dir("rdv-replace");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let old = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("192.0.2.1:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        };
        let newest = Candidate {
            generation: fed_core::rdv::DecimalString::new("2").unwrap(),
            addr: Some("192.0.2.2:7841".to_string()),
            ..old.clone()
        };
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&old))
            .unwrap();
        store
            .rdv_upsert_candidates(peer, std::slice::from_ref(&newest))
            .unwrap();
        assert_eq!(store.rdv_candidates(peer).unwrap(), vec![newest]);
        assert_eq!(store.rdv_candidates_with_timing(peer).unwrap().len(), 1);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rdv_bulk_snapshot_matches_serial_replacement_and_authoritative_purge() {
        let serial_dir = temp_dir("rdv-snapshot-serial");
        let bulk_dir = temp_dir("rdv-snapshot-bulk");
        let serial = FedStore::open(&descriptor(&serial_dir)).unwrap();
        let bulk = FedStore::open(&descriptor(&bulk_dir)).unwrap();
        let new_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let updated_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let stale_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let absent_peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();

        let seed = rdv_candidate("192.0.2.1:7841", 1, 1000);
        for store in [&serial, &bulk] {
            for peer in [updated_peer, stale_peer, absent_peer] {
                store
                    .rdv_upsert_candidates(peer, std::slice::from_ref(&seed))
                    .unwrap();
            }
        }

        let snapshot_candidates = vec![
            vec![rdv_candidate("192.0.2.2:7841", 1, 2000)],
            vec![rdv_candidate("192.0.2.3:7841", 2, 2000)],
            vec![
                rdv_candidate("192.0.2.4:7841", 9, 2000),
                rdv_candidate("192.0.2.4:7841", 3, 3000),
            ],
        ];
        let present = vec![new_peer, updated_peer, stale_peer];
        let rows = present
            .iter()
            .zip(&snapshot_candidates)
            .map(|(peer, candidates)| (*peer, candidates.as_slice()))
            .collect::<Vec<_>>();

        serial.rdv_purge_candidates_absent_from(&present).unwrap();
        for (peer, candidates) in &rows {
            serial.rdv_upsert_candidates(*peer, candidates).unwrap();
        }
        bulk.rdv_apply_registry_snapshot(&rows, &present).unwrap();

        for peer in [new_peer, updated_peer, stale_peer, absent_peer] {
            assert_eq!(
                bulk.rdv_candidates(peer).unwrap(),
                serial.rdv_candidates(peer).unwrap(),
                "bulk snapshot state differs for {}",
                peer.fingerprint()
            );
        }
        assert_eq!(
            bulk.rdv_candidates(stale_peer).unwrap(),
            vec![snapshot_candidates[2][0].clone()],
            "a stale duplicate must not replace the newest candidate generation"
        );
        assert!(bulk.rdv_candidates(absent_peer).unwrap().is_empty());
        assert!(!bulk.rdv_is_tombstoned(absent_peer).unwrap());

        drop(serial);
        drop(bulk);
        std::fs::remove_dir_all(serial_dir).ok();
        std::fs::remove_dir_all(bulk_dir).ok();
    }

    #[test]
    fn rdv_bulk_snapshot_uses_one_durable_transaction() {
        let dir = temp_dir("rdv-snapshot-one-commit");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peers = (0..5)
            .map(|_| {
                fed_core::identity::DeviceKeypair::generate()
                    .unwrap()
                    .public()
            })
            .collect::<Vec<_>>();
        let candidates = (0..5)
            .map(|index| {
                vec![rdv_candidate(
                    &format!("192.0.2.{}:7841", index + 10),
                    1,
                    1000,
                )]
            })
            .collect::<Vec<_>>();
        let rows = peers
            .iter()
            .zip(&candidates)
            .map(|(peer, candidates)| (*peer, candidates.as_slice()))
            .collect::<Vec<_>>();
        let commits_before = store.durable_transaction_commit_count();

        store.rdv_apply_registry_snapshot(&rows, &peers).unwrap();

        assert_eq!(
            store.durable_transaction_commit_count() - commits_before,
            1,
            "one registry snapshot must have one durable transaction boundary"
        );
        for (peer, candidates) in rows {
            assert_eq!(store.rdv_candidates(peer).unwrap(), candidates);
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rdv_snapshot_purge_removes_absent_candidates_without_tombstoning() {
        let dir = temp_dir("rdv-purge");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let present = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let absent = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let candidate = Candidate {
            kind: fed_core::rdv::CandidateKind::Public,
            provenance: fed_core::rdv::CandidateProvenance::Observed,
            addr: Some("192.0.2.3:7841".to_string()),
            generation: fed_core::rdv::DecimalString::new("1").unwrap(),
            observed_at_ms: fed_core::rdv::DecimalString::new("1000").unwrap(),
            expires_at_ms: fed_core::rdv::DecimalString::new("4102444800000").unwrap(),
        };
        store
            .rdv_upsert_candidates(absent, std::slice::from_ref(&candidate))
            .unwrap();
        store
            .rdv_upsert_candidates(present, std::slice::from_ref(&candidate))
            .unwrap();
        store.rdv_purge_candidates_absent_from(&[present]).unwrap();
        assert!(store.rdv_candidates(absent).unwrap().is_empty());
        assert_eq!(store.rdv_candidates(present).unwrap(), vec![candidate]);
        assert!(!store.rdv_is_tombstoned(absent).unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rdv_join_ack_outbox_clears_only_after_receipt() {
        let dir = temp_dir("rdv-ack-outbox");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let device = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        store
            .rdv_insert_join_notice("join-1", device, "phone", "ios", "1000")
            .unwrap();
        assert_eq!(
            rdv_cli_request_join_acks(&dir.join("store.db"), &device.fingerprint(), 2000,).unwrap(),
            1
        );
        assert_eq!(
            rdv_cli_join_notices(&dir.join("store.db")).unwrap().len(),
            1
        );
        assert_eq!(store.rdv_ack_outbox().unwrap().len(), 1);
        assert!(store.rdv_join_notices().unwrap()[0].acked_at_ms.is_none());
        store.rdv_mark_join_receipt("join-1", 3000).unwrap();
        assert!(store.rdv_ack_outbox().unwrap().is_empty());
        assert_eq!(store.rdv_join_notices().unwrap()[0].acked_at_ms, Some(3000));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn successful_relay_attempt_records_service_and_local_clock_stamps() {
        let dir = temp_dir("relay-attempt-success");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let row_id = store
            .rdv_begin_relay_attempt("pipe-success", "1000", 1001)
            .unwrap();
        store
            .rdv_mark_relay_attempt_dial_started(row_id, 1002, 1)
            .unwrap();
        store
            .rdv_finish_relay_attempt(row_id, RelayAttemptOutcome::Success)
            .unwrap();

        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.pipe_id, "pipe-success");
        assert_eq!(row.service_issued_at_ms, "1000");
        assert_eq!(row.local_grant_received_at_ms, 1001);
        assert_eq!(row.local_dial_started_at_ms, Some(1002));
        assert_eq!(row.receipt_to_dial_monotonic_ms, Some(1));
        assert_eq!(row.outcome.as_deref(), Some("success"));
        assert!(row.failure_class.is_none());
        assert!(row.relay_close_code.is_none());
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refused_relay_attempt_records_4004_site_not_only_code() {
        let dir = temp_dir("relay-attempt-refusal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let row_id = store
            .rdv_begin_relay_attempt("pipe-refused", "1000", 1001)
            .unwrap();
        store
            .rdv_finish_relay_attempt(
                row_id,
                RelayAttemptOutcome::Failure {
                    class: "relay_closed".to_string(),
                    relay_close_code: Some(4004),
                    relay_refusal_site: Some("consumed".to_string()),
                    relay_close_stage: Some("challenge".to_string()),
                },
            )
            .unwrap();

        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert_eq!(row.outcome.as_deref(), Some("failure"));
        assert_eq!(row.failure_class.as_deref(), Some("relay_closed"));
        assert_eq!(row.relay_close_code, Some(4004));
        assert_eq!(row.relay_refusal_site.as_deref(), Some("consumed"));
        assert_eq!(row.relay_close_stage.as_deref(), Some("challenge"));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn two_relay_attempts_in_one_session_append_two_rows() {
        let dir = temp_dir("relay-attempt-per-attempt");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let first = store
            .rdv_begin_relay_attempt("pipe-reused", "1000", 1001)
            .unwrap();
        let second = store
            .rdv_begin_relay_attempt("pipe-reused", "1000", 1002)
            .unwrap();
        store
            .rdv_finish_relay_attempt(first, RelayAttemptOutcome::Success)
            .unwrap();
        store
            .rdv_finish_relay_attempt(second, RelayAttemptOutcome::Success)
            .unwrap();

        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(
            rows.len(),
            2,
            "attempts must append instead of upserting by session"
        );
        assert_eq!(
            rows.iter().map(|row| row.row_id).collect::<Vec<_>>(),
            vec![first, second]
        );
        assert!(rows.iter().all(|row| row.pipe_id == "pipe-reused"));
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn relay_attempt_retention_evicts_oldest_terminal_rows_and_keeps_live_attempts() {
        let dir = temp_dir("relay-attempt-retention");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let live = store
            .rdv_begin_relay_attempt("live-oldest", "1000", 1)
            .unwrap();
        let oldest_terminal = store
            .rdv_begin_relay_attempt("terminal-oldest", "1000", 2)
            .unwrap();
        let newer_terminal = store
            .rdv_begin_relay_attempt("terminal-newer", "1000", 3)
            .unwrap();
        let newest_terminal = store
            .rdv_begin_relay_attempt("terminal-newest", "1000", 4)
            .unwrap();
        for row_id in [oldest_terminal, newer_terminal, newest_terminal] {
            store
                .rdv_finish_relay_attempt(row_id, RelayAttemptOutcome::Success)
                .unwrap();
        }

        // Age-based pruning selects the oldest completed row while leaving the
        // older live row alone; only terminal rows are eligible for eviction.
        assert_eq!(
            store.rdv_relay_attempt_prune_batch(3, 10, 8, 10).unwrap(),
            1
        );
        assert_eq!(
            store
                .rdv_relay_attempts()
                .unwrap()
                .iter()
                .map(|row| row.row_id)
                .collect::<Vec<_>>(),
            vec![live, newer_terminal, newest_terminal]
        );
        // Cap pressure then removes the remaining completed rows in their local
        // receipt order, even though the live attempt is the oldest row overall.
        assert_eq!(store.rdv_relay_attempt_prune_batch(0, 2, 1, 10).unwrap(), 2);
        let rows = store.rdv_relay_attempts().unwrap();
        assert_eq!(
            rows.iter().map(|row| row.row_id).collect::<Vec<_>>(),
            vec![live]
        );
        assert!(
            rows[0].outcome.is_none(),
            "a live attempt must never be evicted"
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn assert_usage_matches_rows(store: &FedStore, peer_fp: &str) {
        let expected = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN state = 'admitted' THEN reservation_bytes ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN state = 'recorded' THEN LENGTH(outcome_body) ELSE 0 END), 0)
                     FROM dedup_ledger WHERE peer_fp = ?1",
                    rusqlite::params![peer_fp],
                    |row| {
                        Ok(LedgerUsage {
                            row_count: row.get::<_, i64>(0)? as u64,
                            reserved_bytes: row.get::<_, i64>(1)? as u64,
                            settled_bytes: row.get::<_, i64>(2)? as u64,
                        })
                    },
                )
            })
            .unwrap();
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), expected);
    }

    #[test]
    fn ledger_counter_reserves_converts_and_prunes_exactly_once() {
        let dir = temp_dir("ledger-counter-lifecycle");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-counter";
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };

        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 10,
                settled_bytes: 0,
            }
        );
        store
            .ledger_record(peer_fp, &effect, "response", b"abc", 0)
            .unwrap();
        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 0,
                settled_bytes: 3,
            }
        );
        store
            .ledger_record(peer_fp, &effect, "response", b"abc", 0)
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"different", 0),
            Err(LedgerRecordError::Conflict)
        ));
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        assert_eq!(
            store
                .ledger_prune(peer_fp, &effect.incarnation, effect.seq, 0)
                .unwrap(),
            Some(effect.seq)
        );
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), LedgerUsage::default());
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn abandonment_releases_reservation_but_retains_unrecordable_row() {
        let dir = temp_dir("ledger-counter-abandon");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-abandon";
        let effect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                8,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store.abandon_admitted(peer_fp, &effect);
        store
            .ledger_note_confirmed_watermark(
                peer_fp,
                &EffectRef {
                    incarnation: effect.incarnation.clone(),
                    seq: 0,
                },
            )
            .unwrap();

        assert_eq!(
            store.ledger_usage(peer_fp).unwrap(),
            LedgerUsage {
                row_count: 1,
                reserved_bytes: 0,
                settled_bytes: 0,
            }
        );
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", 0),
            Err(LedgerRecordError::UnreservedOrphan)
        ));
        assert_eq!(store.queued_orphan_releases(peer_fp), 0);
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn queued_orphan_existence_uses_the_peer_contiguous_range() {
        let dir = temp_dir("queued-orphan-existence");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };

        assert!(!store.has_queued_orphan_releases("peer-b"));
        store.abandon_admitted("peer-b", &effect);
        assert!(store.has_queued_orphan_releases("peer-b"));
        assert!(!store.has_queued_orphan_releases("peer-a"));
        assert!(!store.has_queued_orphan_releases("peer-c"));

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pending_release_keys_returns_only_one_peers_contiguous_range() {
        let dir = temp_dir("pending-release-range");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        for seq in 1..=2 {
            store.abandon_admitted(
                "aa",
                &EffectRef {
                    incarnation: format!("aa-{seq}"),
                    seq,
                },
            );
        }
        for seq in 1..=3 {
            store.abandon_admitted(
                "bb",
                &EffectRef {
                    incarnation: format!("bb-{seq}"),
                    seq,
                },
            );
        }
        store.abandon_admitted(
            "bb0",
            &EffectRef {
                incarnation: "bb0-1".to_string(),
                seq: 1,
            },
        );
        store.abandon_admitted(
            "bbx",
            &EffectRef {
                incarnation: "bbx-1".to_string(),
                seq: 1,
            },
        );
        store.abandon_admitted(
            "cc",
            &EffectRef {
                incarnation: "cc-1".to_string(),
                seq: 1,
            },
        );

        let actual = store.pending_release_keys("bb");
        let expected = BTreeSet::from([
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-1".to_string(),
                seq: 1,
            },
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-2".to_string(),
                seq: 2,
            },
            LedgerKey {
                peer_fp: "bb".to_string(),
                incarnation: "bb-3".to_string(),
                seq: 3,
            },
        ]);

        assert_eq!(actual.len(), 3);
        assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reopen_rebuilds_orphan_release_queue_and_next_transaction_drains_it() {
        let dir = temp_dir("ledger-counter-rebuild");
        let desc = descriptor(&dir);
        let peer_fp = "peer-rebuild";
        let effect = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 2,
        };
        {
            let store = FedStore::open(&desc).unwrap();
            store
                .ledger_admit_typed(
                    peer_fp,
                    &effect,
                    12,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                )
                .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(store.queued_orphan_releases(peer_fp), 1);
        store
            .ledger_meta_set(peer_fp, &effect.incarnation, &LedgerMeta::default())
            .unwrap();
        assert_eq!(store.queued_orphan_releases(peer_fp), 0);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 0);
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn migration_backfills_actual_settled_bytes_and_zero_legacy_reservations() {
        let dir = temp_dir("ledger-counter-migration");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..8]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES ('peer-migration', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 1,
                             'recorded', 'response', x'010203', 0, 0, 0, 0)",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms)
                     VALUES ('peer-migration', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 2,
                             'admitted', NULL, NULL, 0, NULL, 0, NULL)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        drop(legacy);

        let store = FedStore::open(&desc).unwrap();
        assert_eq!(
            store.ledger_usage("peer-migration").unwrap(),
            LedgerUsage {
                row_count: 2,
                reserved_bytes: 0,
                settled_bytes: 3,
            }
        );
        let reservations = store
            .store
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT reservation_bytes FROM dedup_ledger
                     WHERE peer_fp = 'peer-migration' ORDER BY seq",
                )?;
                let values = statement
                    .query_map([], |row| row.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(values)
            })
            .unwrap();
        assert_eq!(reservations, vec![0, 0]);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn v29_maps_incarnations_without_touching_dedup_rows() {
        let dir = temp_dir("ledger-incarnation-generation-v29");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..28]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body, admitted_ms,
                      recorded_ms, admitted_reachable_ms, recorded_reachable_ms, reservation_bytes)
                     VALUES ('peer-v29', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 1,
                             'recorded', 'response', x'01', 0, 0, 0, 0, 0)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[28..]).unwrap();
        legacy
            .with_conn(|conn| {
                let mapped: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM ledger_incarnation_generation",
                    [],
                    |row| row.get(0),
                )?;
                let dedup_rows: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM dedup_ledger WHERE peer_fp = 'peer-v29'",
                    [],
                    |row| row.get(0),
                )?;
                let dedup_columns = conn
                    .prepare("PRAGMA table_info(dedup_ledger)")?
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(mapped, 0, "v29 must not backfill incarnation mappings");
                assert_eq!(dedup_rows, 1, "v29 must retain existing dedup rows");
                assert!(
                    !dedup_columns.contains(&"attested_generation".to_string()),
                    "v29 must not add a per-row generation stamp"
                );
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A store an older daemon migrated may already hold the ceremony table the
    /// CLI used to create, with or without the pinned machine-id column. The
    /// v34 migration must apply on either and leave the shape the ceremony
    /// writes; before it, the ceremony refuses by name instead of creating the
    /// table itself.
    #[test]
    fn v34_owns_the_pairing_ceremony_table_whatever_an_older_cli_left() {
        for (tag, cli_created) in [
            ("v34-no-table", None),
            (
                "v34-pre-pin-table",
                Some(
                    "CREATE TABLE rdv_pairing_ceremonies (
                         peer_pubkey_hex TEXT PRIMARY KEY,
                         expected_enrollment_id TEXT NULL,
                         expected_roster_version INTEGER NOT NULL
                     )",
                ),
            ),
            (
                "v34-pinned-table",
                Some(
                    "CREATE TABLE rdv_pairing_ceremonies (
                         peer_pubkey_hex TEXT PRIMARY KEY,
                         expected_enrollment_id TEXT NULL,
                         expected_roster_version INTEGER NOT NULL,
                         expected_machine_id TEXT NULL
                     )",
                ),
            ),
        ] {
            let dir = temp_dir(tag);
            let path = dir.join("store.db");
            let peer = DeviceKeypair::generate().unwrap().public().to_hex();
            let legacy = open_sqlite(&descriptor(&dir)).unwrap();
            legacy.migrate("fed", &MIGRATIONS[..33]).unwrap();
            if let Some(ddl) = cli_created {
                legacy
                    .with_conn(|conn| {
                        conn.execute_batch(ddl)?;
                        Ok(())
                    })
                    .unwrap();
            }
            if cli_created.is_none() {
                let error = rdv_cli_begin_pairing_ceremony(&path, &peer, u64::MAX >> 2)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("predates schema v34"), "{tag}: {error}");
            }
            legacy.migrate("fed", &MIGRATIONS[33..]).unwrap();
            drop(legacy);

            rdv_cli_begin_pairing_ceremony(&path, &peer, u64::MAX >> 2).unwrap();
            assert_eq!(
                rdv_cli_confirm_pairing_ceremony(&path, &peer).unwrap(),
                RdvPairingConfirmationOutcome::Granted,
                "{tag}"
            );
            std::fs::remove_dir_all(dir).ok();
        }
    }

    /// v36 keeps a withheld name and drops a record in the replaced
    /// single-generation shape, which cannot be split into per-kind versions
    /// without inventing them; a row left with nothing to hold goes.
    #[test]
    fn v36_keeps_withheld_names_and_drops_single_generation_records() {
        let dir = temp_dir("v36-migration");
        let legacy = open_sqlite(&descriptor(&dir)).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..35]).unwrap();
        let (withheld, recorded, orphan) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        legacy
            .with_conn(|conn| {
                for peer in [&withheld, &recorded] {
                    conn.execute(
                        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
                         VALUES (?1, 'local_verified', 1, 0)",
                        [peer],
                    )?;
                }
                // An orphan, as a connection not enforcing the cascade could
                // have left one: its roster row is gone.
                conn.execute_batch("PRAGMA foreign_keys = OFF")?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, NULL, NULL, 1, 30)",
                    [&orphan],
                )?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, NULL, NULL, 1, 10)",
                    [&withheld],
                )?;
                conn.execute(
                    "INSERT INTO peer_facts VALUES (?1, '{\"seal_x25519\":\"00\"}', 3, 0, 20)",
                    [&recorded],
                )?;
                conn.execute_batch("PRAGMA foreign_keys = ON")
            })
            .unwrap();
        legacy.migrate("fed", &MIGRATIONS[35..]).unwrap();
        let (facts, keys): (Vec<(String, i64, i64)>, i64) = legacy
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT peer_pubkey_hex, name_withheld, updated_at_ms FROM peer_facts",
                )?;
                let facts = statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let keys =
                    conn.query_row("SELECT COUNT(*) FROM peer_keys", [], |row| row.get(0))?;
                Ok((facts, keys))
            })
            .unwrap();
        assert_eq!(facts, vec![(withheld, 1, 10)]);
        assert_eq!(keys, 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn record_rejects_oversize_and_counter_underflow_without_mutation() {
        let dir = temp_dir("ledger-counter-invariants");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-invariants";
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                2,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"abc", 0),
            Err(LedgerRecordError::ReservationExceeded {
                reservation: 2,
                actual: 3
            })
        ));
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE ledger_peer_usage SET reserved_bytes = 0 WHERE peer_fp = ?1",
                    rusqlite::params![peer_fp],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", 0),
            Err(LedgerRecordError::Store(_))
        ));
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: false
            }
        );

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn intra_transaction_faults_leave_rows_and_counters_equal_after_reopen() {
        let dir = temp_dir("ledger-counter-atomicity");
        let desc = descriptor(&dir);
        let peer_fp = "peer-atomicity";
        let effect = EffectRef {
            incarnation: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee".to_string(),
            seq: 1,
        };
        let store = FedStore::open(&desc).unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerAdmitRowBeforeCounter);
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true
            )
            .is_err());
        assert_eq!(store.ledger_usage(peer_fp).unwrap(), LedgerUsage::default());
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerRecordRowBeforeCounter);
        assert!(matches!(
            store.ledger_record(peer_fp, &effect, "response", b"ok", 0),
            Err(LedgerRecordError::Store(_))
        ));
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 9);
        store
            .ledger_record(peer_fp, &effect, "response", b"ok", 0)
            .unwrap();
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AfterLedgerPruneRowsBeforeCounter);
        assert!(store
            .ledger_prune(peer_fp, &effect.incarnation, effect.seq, 0)
            .is_err());
        drop(store);

        let store = FedStore::open(&desc).unwrap();
        assert_usage_matches_rows(&store, peer_fp);
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
        let second = EffectRef { seq: 2, ..effect };
        assert!(store
            .ledger_admit_typed(
                peer_fp,
                &second,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true
            )
            .is_err());
        assert_usage_matches_rows(&store, peer_fp);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_admission_makes_reserved_bytes_a_real_quota() {
        let dir = temp_dir("typed-byte-quota");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-byte-quota";
        let incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let mut acquired = 0_u64;

        for seq in 1..=2 {
            let effect = EffectRef {
                incarnation: incarnation.to_string(),
                seq,
            };
            let result = store
                .ledger_admit_typed(peer, &effect, 10, 10, 20, 0, None, &mut || {
                    acquired += 1;
                    true
                })
                .unwrap();
            assert_eq!(result.decision, LedgerAdmitDecision::Admit);
            assert!(result.committed);
        }
        let refused = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 3,
        };
        let result = store
            .ledger_admit_typed(peer, &refused, 10, 10, 20, 0, None, &mut || {
                acquired += 1;
                true
            })
            .unwrap();
        assert_eq!(
            result,
            LedgerAdmitResult {
                decision: LedgerAdmitDecision::LedgerFull {
                    reservation_driven: true
                },
                committed: false,
            }
        );
        assert_eq!(acquired, 2, "quota refusal must not acquire a permit");
        assert_eq!(
            store.ledger_usage(peer).unwrap(),
            LedgerUsage {
                row_count: 2,
                reserved_bytes: 20,
                settled_bytes: 0,
            }
        );
        assert_eq!(
            store.ledger_lookup(peer, &refused).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            },
            "quota refusal must not create a dedup row"
        );
        assert_eq!(store.durable_transaction_commit_count(), 2);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_quota_check_is_serialized_across_distinct_origin_incarnations() {
        let dir = temp_dir("typed-byte-quota-race");
        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        let start = Arc::new(Barrier::new(3));
        let acquired = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for (seq, incarnation) in [
            (1, "11111111-1111-4111-8111-111111111111"),
            (2, "22222222-2222-4222-8222-222222222222"),
        ] {
            let store = Arc::clone(&store);
            let start = Arc::clone(&start);
            let acquired = Arc::clone(&acquired);
            workers.push(std::thread::spawn(move || {
                let effect = EffectRef {
                    incarnation: incarnation.to_string(),
                    seq,
                };
                start.wait();
                store
                    .ledger_admit_typed("peer-race", &effect, 10, 10, 10, 0, None, &mut || {
                        acquired.fetch_add(1, Ordering::SeqCst);
                        true
                    })
                    .unwrap()
            }));
        }
        start.wait();
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            results
                .iter()
                .filter(|result| result.decision == LedgerAdmitDecision::Admit)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(
                    result.decision,
                    LedgerAdmitDecision::LedgerFull {
                        reservation_driven: true
                    }
                ))
                .count(),
            1
        );
        assert_eq!(acquired.load(Ordering::SeqCst), 1);
        assert_eq!(store.ledger_usage("peer-race").unwrap().reserved_bytes, 10);
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_admission_moves_replayed_body_and_fences_exact_admitted_row() {
        let dir = temp_dir("typed-admission-owned-row");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-owned-row";
        let incarnation = "abababab-abab-4bab-8bab-abababababab";
        let recorded = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 1,
        };
        let body = (0..4096)
            .map(|offset| ((offset * 17 + 3) % 251) as u8)
            .collect::<Vec<_>>();
        let body_len = body.len() as u64;

        let first = store
            .ledger_admit_typed(
                peer,
                &recorded,
                body_len,
                10,
                body_len,
                0,
                None,
                &mut || true,
            )
            .unwrap();
        assert_eq!(first.decision, LedgerAdmitDecision::Admit);
        assert!(first.committed);
        store
            .ledger_record(peer, &recorded, "response", &body, 0)
            .unwrap();

        let replay = store
            .ledger_admit_typed(peer, &recorded, body_len, 0, 0, 0, None, &mut || {
                panic!("recorded replay must precede quota and slot acquisition")
            })
            .unwrap();
        assert!(!replay.committed);
        match replay.decision {
            LedgerAdmitDecision::ReplayRecorded {
                kind,
                body: replayed_body,
            } => {
                assert_eq!(kind, "response");
                assert_eq!(
                    replayed_body, body,
                    "moving the owned SQLite row must preserve every outcome byte"
                );
            }
            decision => panic!("recorded duplicate returned {decision:?} instead of replay"),
        }

        let admitted = EffectRef {
            incarnation: incarnation.to_string(),
            seq: 2,
        };
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO dedup_ledger
                     (peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                      admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms,
                      reservation_bytes)
                     VALUES (?1, ?2, ?3, 'admitted', NULL, NULL, 0, NULL, 0, NULL, 37)",
                    rusqlite::params![peer, admitted.incarnation, admitted.seq as i64],
                )?;
                conn.execute(
                    "UPDATE ledger_peer_usage
                     SET row_count = row_count + 1, reserved_bytes = reserved_bytes + 37
                     WHERE peer_fp = ?1",
                    rusqlite::params![peer],
                )?;
                Ok(())
            })
            .unwrap();

        let duplicate = store
            .ledger_admit_typed(peer, &admitted, 37, 0, 0, 0, None, &mut || {
                panic!("exact admitted duplicate must be fenced before quota and slot acquisition")
            })
            .unwrap();
        assert_eq!(duplicate.decision, LedgerAdmitDecision::Fenced);
        assert!(!duplicate.committed);

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_admission_orders_dedup_quota_and_slot_before_insert() {
        let dir = temp_dir("typed-admission-order");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let first = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let mut acquire = || true;
        assert!(
            store
                .ledger_admit_typed("peer-order", &first, 5, 10, 5, 0, None, &mut acquire)
                .unwrap()
                .committed
        );
        store
            .ledger_record("peer-order", &first, "response", b"ok", 0)
            .unwrap();

        let replay = store
            .ledger_admit_typed("peer-order", &first, 5, 0, 0, 0, None, &mut || {
                panic!("replay must precede quota and slot acquisition")
            })
            .unwrap();
        assert!(matches!(
            replay.decision,
            LedgerAdmitDecision::ReplayRecorded { .. }
        ));
        let second = EffectRef {
            incarnation: first.incarnation.clone(),
            seq: 2,
        };
        let full = store
            .ledger_admit_typed("peer-order", &second, 5, 10, 2, 0, None, &mut || {
                panic!("quota refusal must precede slot acquisition")
            })
            .unwrap();
        assert!(matches!(
            full.decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));
        let busy = store
            .ledger_admit_typed("peer-order", &second, 5, 10, 10, 0, None, &mut || false)
            .unwrap();
        assert_eq!(busy.decision, LedgerAdmitDecision::Busy);
        assert!(!busy.committed);
        assert_eq!(
            store.ledger_lookup("peer-order", &second).unwrap(),
            LedgerAnswer::NotFound {
                ledger_complete: true
            }
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_refusal_rolls_back_orphan_drain_and_retains_queue() {
        let dir = temp_dir("typed-refusal-orphan-drain");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let orphan = EffectRef {
            incarnation: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                "peer-orphan-rollback",
                &orphan,
                7,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store.abandon_admitted("peer-orphan-rollback", &orphan);
        let refused = EffectRef {
            incarnation: orphan.incarnation.clone(),
            seq: 2,
        };
        let result = store
            .ledger_admit_typed(
                "peer-orphan-rollback",
                &refused,
                1,
                0,
                0,
                0,
                None,
                &mut || panic!("quota refusal must not acquire"),
            )
            .unwrap();
        assert!(matches!(
            result.decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));
        assert_eq!(store.queued_orphan_releases("peer-orphan-rollback"), 1);
        assert_eq!(
            store
                .ledger_usage("peer-orphan-rollback")
                .unwrap()
                .reserved_bytes,
            7
        );
        store
            .ledger_note_confirmed_watermark("peer-orphan-rollback", &orphan)
            .unwrap();
        assert_eq!(store.queued_orphan_releases("peer-orphan-rollback"), 0);
        assert_eq!(
            store
                .ledger_usage("peer-orphan-rollback")
                .unwrap()
                .reserved_bytes,
            0
        );
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn typed_admission_faults_rollback_row_counter_and_committed_bit() {
        let dir = temp_dir("typed-admission-faults");
        let effect = EffectRef {
            incarnation: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".to_string(),
            seq: 1,
        };
        for fault in [
            FaultPoint::AfterLedgerAdmitRowBeforeCounter,
            FaultPoint::BeforeLedgerCommit,
        ] {
            let store = FedStore::open(&descriptor(&dir)).unwrap();
            store.fault_hooks().arm(fault);
            let result = store.ledger_admit_typed(
                "peer-typed-fault",
                &effect,
                8,
                10,
                10,
                0,
                None,
                &mut || true,
            );
            assert!(result.is_err());
            drop(store);
            let reopened = FedStore::open(&descriptor(&dir)).unwrap();
            assert_eq!(
                reopened.ledger_usage("peer-typed-fault").unwrap(),
                LedgerUsage::default()
            );
            assert_eq!(
                reopened.ledger_lookup("peer-typed-fault", &effect).unwrap(),
                LedgerAnswer::NotFound {
                    ledger_complete: true
                }
            );
            drop(reopened);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every production function in `production` that forces
    /// `Local(Verified)`, by name, sorted and de-duplicated. The schema's CHECK
    /// list, comments and functions gated by their own `#[cfg(test)]` are
    /// skipped.
    fn verified_trust_mint_sites(production: &str) -> Vec<String> {
        // Both spellings of a forced mint: the SQL literal, and the typed
        // assignment that overwrites whatever the caller passed in.
        let typed_force = "provenance = Provenance::Local(LocalTrust::Verified)";
        let mut sites: Vec<String> = Vec::new();
        for (offset, _) in production
            .match_indices("'local_verified'")
            .chain(production.match_indices(typed_force))
        {
            let line_start = production[..offset].rfind('\n').map_or(0, |n| n + 1);
            let line = production[line_start..].lines().next().unwrap_or_default();
            // The schema's CHECK constraint lists every legal provenance value;
            // enumerating them grants nothing.
            if line.contains("'local_pending', 'local_verified'") {
                continue;
            }
            // A comment naming the literal mints nothing. Without this, writing
            // prose about trust provenance anywhere in the production half adds
            // a phantom entry, and the repair that first suggests itself is to
            // extend the expected list -- which is precisely what this test's
            // doc comment forbids. A real mint is always code.
            if line.trim_start().starts_with("//") {
                continue;
            }
            let fn_offset = production[..offset]
                .rfind("fn ")
                .expect("every mint sits inside a named function");
            let name: String = production[fn_offset + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            assert!(!name.is_empty(), "could not name the enclosing function");
            // Skip functions compiled out of production builds. This is not a
            // convenience: it means REMOVING a `#[cfg(test)]` from a weak mint
            // makes it appear here and turns this test red, which is the alarm
            // worth having.
            let fn_line_start = production[..fn_offset].rfind('\n').map_or(0, |n| n + 1);
            let test_gated = production[..fn_line_start]
                .lines()
                .rev()
                .take_while(|line| {
                    let line = line.trim();
                    line.starts_with('#') || line.starts_with("///") || line.starts_with("//")
                })
                .any(|line| line.trim() == "#[cfg(test)]");
            if test_gated {
                continue;
            }
            if !sites.contains(&name) {
                sites.push(name);
            }
        }
        sites.sort();
        sites
    }
    /// Enumerate every place that FORCES `Local(Verified)` -- writes it
    /// regardless of what the caller supplied -- and assert the set is closed.
    ///
    /// Verified is the highest privilege this store grants: it is what makes a
    /// peer admissible. General writers such as `roster_commit` are out of
    /// scope because they persist whatever provenance they are handed. The
    /// dangerous shape is a function that decides ON ITS OWN to write Verified,
    /// because then whatever gate protects that decision lives entirely inside
    /// that one function, and a caller cannot supply it.
    ///
    /// Each expected entry below states its gate. A NEW ENTRY IS NOT A FAILURE
    /// TO BE PAPERED OVER BY EXTENDING THE LIST: it means a new way to mint
    /// trust exists, and the question to answer before touching this test is
    /// what stops it from running without a live pairing window.
    #[test]
    fn every_verified_trust_mint_is_enumerated() {
        // Planted control, checked before the real file: the scanner must find
        // both spellings of a forced mint planted in production functions, and
        // skip a test-gated mint, a comment and the schema's CHECK list.
        let planted = "fn planted_sql_mint(tx: &Tx) {\n    tx.execute(\"UPDATE roster SET provenance = 'local_verified'\");\n}\n\
                       fn planted_typed_mint(entry: &mut Entry) {\n    entry.provenance = Provenance::Local(LocalTrust::Verified);\n}\n\
                       #[cfg(test)]\nfn planted_test_mint(tx: &Tx) {\n    tx.execute(\"UPDATE roster SET provenance = 'local_verified'\");\n}\n\
                       fn planted_prose(tx: &Tx) {\n    // writing 'local_verified' here grants nothing\n    tx.execute(\"CHECK (provenance IN ('local_pending', 'local_verified'))\");\n}\n";
        assert_eq!(
            verified_trust_mint_sites(planted),
            vec![
                "planted_sql_mint".to_string(),
                "planted_typed_mint".to_string()
            ],
            "the mint scanner must find planted production mints and skip test code, comments \
             and the CHECK list"
        );

        let source = include_str!("store.rs");
        let boundary = source
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("test module boundary");
        let sites = verified_trust_mint_sites(&source[..boundary]);

        let mut expected = vec![
            // The shipped pairing grant's transaction body, reached only through
            // `rdv_cli_confirm_pairing_ceremony`: that requires the pairing
            // window to be live at the transaction's own clock reading and
            // consumes the ceremony in the same transaction.
            "roster_cli_compare_and_grant_tx".to_string(),
            // One-shot legacy migration. A durable marker row stops it running
            // twice, and it mints only for peers the operator had already
            // marked verified in their own profile.
            "migrate_profile_verified".to_string(),
        ];
        expected.sort();

        assert_eq!(
            sites, expected,
            "the set of functions that force Local(Verified) changed; read this test's comment \
             before editing the expected list"
        );
    }

    #[test]
    fn attested_lower_generation_releases_serving_quota() {
        let dir = temp_dir("t4-quota-release");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-release";
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer,
                &abandoned,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer, &abandoned, "response", b"old", 0)
            .unwrap();
        assert!(matches!(
            store
                .ledger_admit_typed(peer, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        store
            .ledger_note_incarnation_generation(peer, &abandoned.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &current.incarnation, 5)
            .unwrap();
        assert_eq!(store.ledger_usage(peer).unwrap(), LedgerUsage::default());
        assert_eq!(
            store
                .ledger_admit_typed(peer, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::Admit
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn equal_generation_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-equal-generation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-equal";
        let first = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let reconnect = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer,
                &first,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &first.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, &reconnect.incarnation, 4)
            .unwrap();

        assert!(matches!(
            store
                .ledger_admit_typed(peer, &reconnect, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unmapped_incarnation_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-unmapped-incarnation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-unmapped";
        let legacy = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current_incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let legacy_retry = EffectRef {
            incarnation: legacy.incarnation.clone(),
            seq: 2,
        };
        store
            .ledger_admit_typed(
                peer,
                &legacy,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, current_incarnation, 5)
            .unwrap();

        assert!(matches!(
            store
                .ledger_admit_typed(peer, &legacy_retry, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn exempted_incarnation_replays_recorded_outcome_byte_for_byte() {
        let dir = temp_dir("t4-exempted-dedup");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-dedup";
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 7,
        };
        let current_incarnation = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let body = vec![0, 1, 2, 0, 255, 17];
        store
            .ledger_admit_typed(
                peer,
                &abandoned,
                body.len() as u64,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer, &abandoned, "response", &body, 0)
            .unwrap();
        let before = store.ledger_lookup(peer, &abandoned).unwrap();

        store
            .ledger_note_incarnation_generation(peer, &abandoned.incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, current_incarnation, 5)
            .unwrap();

        assert_eq!(store.ledger_lookup(peer, &abandoned).unwrap(), before);
        assert_eq!(
            before,
            LedgerAnswer::Recorded {
                kind: "response".to_string(),
                body,
            }
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn incarnation_generation_mapping_is_first_admission_wins() {
        let dir = temp_dir("t4-first-generation");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = "peer-t4-first";
        let incarnation = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        store
            .ledger_note_incarnation_generation(peer, incarnation, 4)
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer, incarnation, 9)
            .unwrap();

        let mappings = store
            .store
            .with_conn(|conn| ledger_incarnation_generations(conn, peer))
            .unwrap();
        assert_eq!(mappings, vec![(incarnation.to_string(), 4)]);

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn supersession_read_error_keeps_serving_quota_charged() {
        let dir = temp_dir("t4-supersession-read-error");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer_fp = "peer-t4-read-error";
        let peer = legacy_test_peer();
        let abandoned = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 1,
        };
        let current = EffectRef {
            incarnation: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_string(),
            seq: 1,
        };
        store
            .ledger_admit_typed(
                peer_fp,
                &abandoned,
                10,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_note_incarnation_generation(peer_fp, &abandoned.incarnation, 4)
            .unwrap();
        store
            .rdv_record_supersession(peer, 5, "reenrollment", 1)
            .unwrap();
        store.fault_hooks().arm(FaultPoint::RdvSupersessionRead);

        assert!(store
            .ledger_note_attested_incarnation(peer_fp, peer, &current.incarnation)
            .is_err());
        assert_eq!(store.ledger_usage(peer_fp).unwrap().row_count, 1);
        assert!(matches!(
            store
                .ledger_admit_typed(peer_fp, &current, 10, 1, 10, 0, None, &mut || true)
                .unwrap()
                .decision,
            LedgerAdmitDecision::LedgerFull { .. }
        ));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// The aggregate SQL scans that appear in `ledger_admit_typed`'s source.
    fn aggregate_scans_in_typed_admission(source: &str) -> Vec<&'static str> {
        let start = source.find("pub fn ledger_admit_typed").unwrap();
        let end = source[start..]
            .find("pub fn ledger_record(")
            .map(|offset| start + offset)
            .unwrap();
        let admission_source = &source[start..end];
        ["SUM(", "COUNT("]
            .into_iter()
            .filter(|aggregate| admission_source.contains(aggregate))
            .collect()
    }

    #[test]
    fn typed_admission_source_has_no_aggregate_scan() {
        // Planted control, checked before the real file: an empty result is
        // what this test asserts, so the matcher must first report an
        // aggregate planted inside the function it extracts.
        let planted = "pub fn ledger_admit_typed() {\n    \"SELECT COUNT(*) FROM dedup_ledger\";\n}\npub fn ledger_record(";
        assert_eq!(aggregate_scans_in_typed_admission(planted), vec!["COUNT("]);

        assert_eq!(
            aggregate_scans_in_typed_admission(include_str!("store.rs")),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn second_live_writer_is_rejected_by_the_lease() {
        let dir = temp_dir("lease");
        let desc = descriptor(&dir);
        let _first = FedStore::open(&desc).unwrap();
        let second = FedStore::open(&desc);
        assert!(
            matches!(second, Err(StoreError::Lease(_))),
            "single-writer lease must reject a concurrent open"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // Per-commit fsync-cost diagnostic for the serving ledger path. Measures the
    // real cost of each durable commit the serving mutating path takes, under the
    // store's actual WAL + synchronous=FULL config, by driving the real production
    // commit primitives against a temp-dir database. Run:
    //   cargo test -p fed-module --release measure_commit_fsync_cost -- --ignored --nocapture --test-threads=1
    //
    // RUN THIS ON THE SERVING HARDWARE, NOT A macOS DEV MACHINE. fsync cost is
    // filesystem/OS-specific: on a Linux ext4 serving disk a WAL+FULL commit is
    // ~1.5ms; on macOS (fullfsync off by default) the SAME commit is ~0.1ms. The
    // macOS number for the previous six-commit path (~0.6ms) would falsely say
    // "the ledger is free"; the Linux number (~8.8ms p50 / 11.6ms p90) matches the
    // observed ~9-11ms mutating premium over pure reads. Measure where the code runs.
    #[test]
    #[ignore]
    fn measure_commit_fsync_cost() {
        use std::time::Instant;

        fn pctl(sorted: &[u128], p: f64) -> u128 {
            if sorted.is_empty() {
                return 0;
            }
            let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
            sorted[idx]
        }
        fn report(label: &str, mut us: Vec<u128>) {
            us.sort_unstable();
            let sum: u128 = us.iter().sum();
            let mean = sum as f64 / us.len() as f64;
            println!(
                "{label:<34} n={:<5} p50={:>7.3}ms p90={:>7.3}ms p99={:>7.3}ms mean={:>7.3}ms min={:>7.3}ms max={:>7.3}ms",
                us.len(),
                pctl(&us, 0.50) as f64 / 1000.0,
                pctl(&us, 0.90) as f64 / 1000.0,
                pctl(&us, 0.99) as f64 / 1000.0,
                mean / 1000.0,
                *us.first().unwrap() as f64 / 1000.0,
                *us.last().unwrap() as f64 / 1000.0,
            );
        }

        let dir = temp_dir("commit-fsync-bench");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let incarnation = store.incarnation().to_string();
        let peer = "bench-peer";
        let n = 300u64;
        let warmup = 20u64;

        // Isolate fsync from mutex+query overhead: a pure read commits nothing.
        let mut read_us = Vec::new();
        for i in 0..(n + warmup) {
            let t = Instant::now();
            let _ = store.ledger_quota_usage(peer).unwrap();
            if i >= warmup {
                read_us.push(t.elapsed().as_micros());
            }
        }

        // One autocommit UPDATE that dirties a page = one WAL+FULL commit (this is
        // exactly the reachability checkpoint's shape). Seed a meta row first.
        store
            .ledger_admit_typed(
                peer,
                &EffectRef {
                    incarnation: incarnation.clone(),
                    seq: 0,
                },
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        let mut accrue_us = Vec::new();
        for i in 0..(n + warmup) {
            let t = Instant::now();
            store.ledger_accrue_reachable_time(peer, 1).unwrap();
            if i >= warmup {
                accrue_us.push(t.elapsed().as_micros());
            }
        }

        // ledger_admit: BEGIN IMMEDIATE + INSERT dedup + upsert meta, one COMMIT.
        let mut admit_us = Vec::new();
        for seq in 1..=(n + warmup) {
            let effect = EffectRef {
                incarnation: incarnation.clone(),
                seq,
            };
            let t = Instant::now();
            store
                .ledger_admit_typed(
                    peer,
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    0,
                    None,
                    &mut || true,
                )
                .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
                .unwrap();
            if seq > warmup {
                admit_us.push(t.elapsed().as_micros());
            }
        }

        // ledger_record: BEGIN IMMEDIATE + UPDATE, one COMMIT.
        let mut record_us = Vec::new();
        for seq in 1..=(n + warmup) {
            let effect = EffectRef {
                incarnation: incarnation.clone(),
                seq,
            };
            let t = Instant::now();
            store
                .ledger_record(peer, &effect, "response", b"ok", 0)
                .unwrap();
            if seq > warmup {
                record_us.push(t.elapsed().as_micros());
            }
        }

        // append_audit: SELECT prev hash + INSERT, one autocommit COMMIT.
        let mut audit_us = Vec::new();
        for seq in 0..(n + warmup) {
            let event = AuditEvent {
                ts_unix_ms: now_unix_ms(),
                peer_fingerprint: peer.to_string(),
                incarnation: incarnation.clone(),
                seq,
                module: "remote".to_string(),
                tool: "edit".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            };
            let t = Instant::now();
            store.append_audit(&event).unwrap();
            if seq >= warmup {
                audit_us.push(t.elapsed().as_micros());
            }
        }

        // Full serving mutating call: the exact four-commit sequence the forwarder
        // runs per ledgered call (admit-with-accrual + audit_allowed before dispatch,
        // then record-with-accrual + audit_settled before the terminal reply).
        let mut full_us = Vec::new();
        for seq in (n + warmup + 1)..=(2 * (n + warmup)) {
            let effect = EffectRef {
                incarnation: incarnation.clone(),
                seq,
            };
            let allowed = AuditEvent {
                ts_unix_ms: now_unix_ms(),
                peer_fingerprint: peer.to_string(),
                incarnation: incarnation.clone(),
                seq,
                module: "remote".to_string(),
                tool: "edit".to_string(),
                decision: "allowed".to_string(),
                outcome: None,
                duration_ms: None,
                detail: None,
            };
            let settled = AuditEvent {
                ts_unix_ms: now_unix_ms(),
                peer_fingerprint: peer.to_string(),
                incarnation: incarnation.clone(),
                seq,
                module: "remote".to_string(),
                tool: "edit".to_string(),
                decision: "settled".to_string(),
                outcome: Some("response".to_string()),
                duration_ms: Some(3),
                detail: None,
            };
            let t = Instant::now();
            store
                .ledger_admit_typed(
                    peer,
                    &effect,
                    4096,
                    fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                    fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                    1,
                    None,
                    &mut || true,
                )
                .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
                .unwrap();
            store.append_audit(&allowed).unwrap();
            store
                .ledger_record(peer, &effect, "response", b"ok", 1)
                .unwrap();
            store.append_audit(&settled).unwrap();
            if seq > n + 2 * warmup {
                full_us.push(t.elapsed().as_micros());
            }
        }

        println!("\n=== per-commit fsync cost (WAL + synchronous=FULL, real temp-dir disk) ===");
        report("read (no commit / baseline)", read_us);
        report("accrue (1 commit)", accrue_us);
        report("ledger_admit (1 commit)", admit_us);
        report("ledger_record (1 commit)", record_us);
        report("append_audit (1 commit)", audit_us);
        report("FULL mutating call (4 commits)", full_us);
        println!("=== if 1-commit ~= premium/4 and FULL ~= premium, fsync is the cost; else it is not ===\n");

        drop(store);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pairing_a_peer_that_holds_an_org_grant_clears_its_org_columns() {
        let dir = temp_dir("pairing-clears-org-columns");
        let path = dir.join("store.db");
        let peer = DeviceKeypair::generate().unwrap().public();

        // A peer holding a live org grant: the normal shape for an org member,
        // and the row an operator would pair over.
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        store
            .roster_commit(
                peer,
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Member),
                    roster_version: 4,
                    device_epoch: 7,
                    org: Some("org-alpha".into()),
                    account: Some("account-alpha".into()),
                    membership_epoch: Some(2),
                    grant_ref: Some("grant-alpha".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: None,
                    resync_required: false,
                    device_class: None,
                },
            )
            .unwrap();
        drop(store);

        rdv_cli_begin_pairing_ceremony(&path, &peer.to_hex(), 1_000).unwrap();
        let ceremony = rdv_cli_pairing_ceremony(&path, &peer.to_hex())
            .unwrap()
            .unwrap();
        assert!(roster_cli_compare_and_grant(
            &path,
            &peer.to_hex(),
            ceremony.expected_enrollment_id.as_deref(),
            ceremony.expected_roster_version,
        )
        .unwrap());

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let granted = store.roster_entry(peer).unwrap().unwrap();

        // The grant took effect: without this the assertions below pass against
        // a ceremony that refused and left an untouched org row.
        assert!(
            matches!(granted.provenance, Provenance::Local(LocalTrust::Verified)),
            "the ceremony must actually grant local trust"
        );
        assert_eq!(granted.roster_version, 5);

        // Local trust is account-indifferent: it is why a device that moves
        // between rendezvous accounts keeps its pairing. A local row carrying
        // the previous grant's account would break that silently, surfacing
        // later as an admission refusal with no visible cause.
        assert_eq!(granted.org, None, "pairing must not inherit the org");
        assert_eq!(
            granted.account, None,
            "pairing must not inherit the account"
        );
        assert_eq!(granted.membership_epoch, None);
        assert_eq!(granted.grant_ref, None);
    }

    #[test]
    fn roster_retry_cas_requires_exact_predecessor_and_carries_exposure() {
        let dir = temp_dir("roster-retry-cas");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let predecessor = store
            .roster_commit_with_exposure(
                peer,
                RosterEntry {
                    provenance: Provenance::OrgGrant(OrgMembership::Member),
                    roster_version: 0,
                    device_epoch: 7,
                    org: Some("org".into()),
                    account: Some("account".into()),
                    membership_epoch: Some(1),
                    grant_ref: Some("grant-1".into()),
                    session_assertion_anchor_ms: Some(10),
                    reenrollment_enrollment_id: Some("enrollment-1".into()),
                    resync_required: false,
                    device_class: None,
                },
            )
            .unwrap()
            .0;
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 4,
            authority_generation: 9,
        };
        store.exposure_record_set_for_test(peer, &exposure).unwrap();

        let mut suspended = predecessor.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        suspended.membership_epoch = Some(2);
        suspended.grant_ref = Some("epoch-push:2".into());
        suspended.roster_version = 99;
        let committed = match store
            .roster_commit_retry_with_exposure(peer, suspended, Some(&predecessor))
            .unwrap()
        {
            RosterRetryCommit::Applied { entry, exposure } => {
                assert_eq!(exposure, store.exposure_record(peer).unwrap().unwrap());
                assert_eq!(exposure.exposure_generation, 4);
                entry
            }
            RosterRetryCommit::Superseded => panic!("matching predecessor must apply"),
        };
        assert_eq!(committed.roster_version, predecessor.roster_version + 1);
        assert_eq!(store.exposure_record(peer).unwrap(), Some(exposure));

        let mut stale = committed.clone();
        stale.provenance = Provenance::OrgGrant(OrgMembership::Dissolved);
        stale.membership_epoch = Some(3);
        assert_eq!(
            store
                .roster_commit_if_current_with_exposure(peer, stale.clone(), Some(&predecessor),)
                .unwrap(),
            RosterCasCommit::Superseded {
                current: Some(committed.clone())
            }
        );
        let mut wrong_identity = committed.clone();
        wrong_identity.grant_ref = Some("different-same-version-grant".into());
        assert_eq!(
            store
                .roster_commit_retry_with_exposure(peer, stale, Some(&wrong_identity))
                .unwrap(),
            RosterRetryCommit::Superseded
        );
        assert_eq!(store.roster_entry(peer).unwrap(), Some(committed));

        let absent_peer = DeviceKeypair::generate().unwrap().public();
        assert!(matches!(
            store
                .roster_commit_retry_with_exposure(
                    absent_peer,
                    RosterEntry::local(LocalTrust::Pending, 44),
                    None,
                )
                .unwrap(),
            RosterRetryCommit::Applied { entry, .. } if entry.roster_version == 1
        ));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_resync_bulk_transitions_are_atomic_single_commit_and_idempotent() {
        let dir = temp_dir("roster-resync-bulk");
        let descriptor = descriptor(&dir);
        let org_entry = |membership, version, resync_required| RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: version,
            device_epoch: 7,
            org: Some("org".into()),
            account: Some("account".into()),
            membership_epoch: Some(11),
            grant_ref: Some("grant".into()),
            session_assertion_anchor_ms: Some(100),
            reenrollment_enrollment_id: Some("enrollment".into()),
            resync_required,
            device_class: None,
        };
        let member = DeviceKeypair::generate().unwrap().public();
        let suspended = DeviceKeypair::generate().unwrap().public();
        let already_marked = DeviceKeypair::generate().unwrap().public();
        let local = DeviceKeypair::generate().unwrap().public();

        let store = FedStore::open(&descriptor).unwrap();
        let member_before = store
            .roster_commit(member, org_entry(OrgMembership::Member, 4, false))
            .unwrap();
        let suspended_before = store
            .roster_commit(suspended, org_entry(OrgMembership::Suspended, 7, false))
            .unwrap();
        let marked_before = store
            .roster_commit(already_marked, org_entry(OrgMembership::Dissolved, 9, true))
            .unwrap();
        let local_before = store
            .roster_commit(local, RosterEntry::local(LocalTrust::Verified, 3))
            .unwrap();
        let exposure = DurableExposureRecord {
            org_grant_exposure: Some(Vec::new()),
            exposure_provenance: ExposureProvenance::OrgGrant,
            exposure_generation: 2,
            authority_generation: 3,
        };
        store
            .exposure_record_set_for_test(member, &exposure)
            .unwrap();

        store
            .fault_hooks()
            .arm(FaultPoint::BeforeRosterResyncBulkCommit);
        assert!(store.roster_mark_resync_required().is_err());
        drop(store);

        // A failure after every row update but before commit leaves no partial marks.
        let store = FedStore::open(&descriptor).unwrap();
        assert_eq!(
            store.roster_entry(member).unwrap(),
            Some(member_before.clone())
        );
        assert_eq!(
            store.roster_entry(suspended).unwrap(),
            Some(suspended_before.clone())
        );
        assert_eq!(
            store.roster_entry(already_marked).unwrap(),
            Some(marked_before.clone())
        );
        assert_eq!(
            store.roster_entry(local).unwrap(),
            Some(local_before.clone())
        );

        let commits_before = store.durable_transaction_commit_count();
        let marked = store.roster_mark_resync_required().unwrap();
        assert_eq!(store.durable_transaction_commit_count(), commits_before + 1);
        assert_eq!(marked.len(), 2);
        for (peer, before) in [(member, &member_before), (suspended, &suspended_before)] {
            let returned = marked
                .iter()
                .find(|(candidate, _)| *candidate == peer)
                .map(|(_, entry)| entry)
                .expect("every qualifying org row must be returned");
            assert!(returned.resync_required);
            assert_eq!(returned.roster_version, before.roster_version + 1);
            assert_eq!(store.roster_entry(peer).unwrap().as_ref(), Some(returned));
        }
        assert_eq!(
            store.roster_entry(already_marked).unwrap(),
            Some(marked_before.clone())
        );
        assert_eq!(
            store.roster_entry(local).unwrap(),
            Some(local_before.clone())
        );
        assert_eq!(
            store.exposure_record(member).unwrap(),
            Some(exposure.clone())
        );

        let commits_after_mark = store.durable_transaction_commit_count();
        assert!(store.roster_mark_resync_required().unwrap().is_empty());
        assert_eq!(store.durable_transaction_commit_count(), commits_after_mark);
        drop(store);

        // A committed mark survives process loss for every changed peer.
        let store = FedStore::open(&descriptor).unwrap();
        let member_marked = store.roster_entry(member).unwrap().unwrap();
        let suspended_marked = store.roster_entry(suspended).unwrap().unwrap();
        assert!(member_marked.resync_required);
        assert!(suspended_marked.resync_required);
        assert!(
            store
                .roster_entry(already_marked)
                .unwrap()
                .unwrap()
                .resync_required
        );

        let commits_before_clear = store.durable_transaction_commit_count();
        let cleared = store.roster_confirm_bundle_freshness().unwrap();
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_clear + 1
        );
        assert_eq!(cleared.len(), 3);
        for (peer, marked_version) in [
            (member, member_marked.roster_version),
            (suspended, suspended_marked.roster_version),
            (already_marked, marked_before.roster_version),
        ] {
            let returned = cleared
                .iter()
                .find(|(candidate, _)| *candidate == peer)
                .map(|(_, entry)| entry)
                .expect("every marked org row must be returned by the bulk clear");
            assert!(!returned.resync_required);
            assert_eq!(returned.roster_version, marked_version + 1);
            assert_eq!(store.roster_entry(peer).unwrap().as_ref(), Some(returned));
        }
        assert_eq!(store.roster_entry(local).unwrap(), Some(local_before));
        assert_eq!(store.exposure_record(member).unwrap(), Some(exposure));

        let commits_after_clear = store.durable_transaction_commit_count();
        let already_clear = store.roster_confirm_bundle_freshness().unwrap();
        assert_eq!(already_clear.len(), 3);
        assert!(already_clear
            .iter()
            .all(|(_, entry)| !entry.resync_required));
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_after_clear
        );
        drop(store);

        let store = FedStore::open(&descriptor).unwrap();
        assert!(!store.roster_entry(member).unwrap().unwrap().resync_required);
        assert!(
            !store
                .roster_entry(suspended)
                .unwrap()
                .unwrap()
                .resync_required
        );
        assert!(
            !store
                .roster_entry(already_marked)
                .unwrap()
                .unwrap()
                .resync_required
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn roster_entries_round_trip_and_versions_are_monotone() {
        let dir = temp_dir("roster-round-trip");
        let descriptor = descriptor(&dir);
        let store = FedStore::open(&descriptor).unwrap();
        let peer = DeviceKeypair::generate().unwrap().public();
        let first = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        assert_eq!(first.roster_version, 1);
        assert!(first.effective_verified());
        let second = store
            .roster_commit(peer, RosterEntry::local(LocalTrust::Revoked, 0))
            .unwrap();
        assert_eq!(second.roster_version, 2);
        assert!(!second.effective_verified());
        assert_eq!(store.roster_entry(peer).unwrap(), Some(second.clone()));
        assert_eq!(store.roster_entries().unwrap(), vec![(peer, second)]);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn profile_verified_migration_is_idempotent_and_only_mints_true_rows() {
        let dir = temp_dir("roster-profile-migration");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let verified = DeviceKeypair::generate().unwrap().public();
        let pending = DeviceKeypair::generate().unwrap().public();
        assert!(store
            .migrate_profile_verified(&[(verified, true), (pending, false)])
            .unwrap());
        assert!(!store
            .migrate_profile_verified(&[(verified, true), (pending, true)])
            .unwrap());
        assert!(store
            .roster_entry(verified)
            .unwrap()
            .unwrap()
            .effective_verified());
        assert!(store.roster_entry(pending).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    fn intent_effect(store: &FedStore, seq: u64) -> EffectRef {
        let effect = EffectRef {
            incarnation: store.incarnation().to_string(),
            seq,
        };
        store
            .send_log_intent(
                "peer-digest",
                "peer-incarnation",
                "peer-epoch",
                &effect,
                "mod",
                "op",
            )
            .unwrap();
        effect
    }

    #[test]
    fn send_log_settle_records_blake3_digest_and_is_idempotent_on_same_body() {
        let dir = temp_dir("send-log-digest-idempotent");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = br#"{"ok":true}"#;
        assert_eq!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::Applied
        );
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert_eq!(
            row.body_digest.as_deref(),
            Some(send_log_body_digest(body).as_slice())
        );
        // Same body → same digest → idempotent accept (not Conflict).
        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        // Same kind, different body → different digest → Conflict.
        assert_eq!(
            store
                .send_log_settle(&effect, "response", br#"{"ok":false}"#)
                .unwrap(),
            SettlementTransition::Conflict
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_settle_lazy_backfills_null_digest_and_persists() {
        let dir = temp_dir("send-log-digest-backfill");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"legacy-body";
        store.send_log_settle(&effect, "response", body).unwrap();
        // Simulate a pre-digest migrated row: body present, digest NULL.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store
            .send_log_get(&effect)
            .unwrap()
            .unwrap()
            .body_digest
            .is_none());

        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(
            row.body_digest.as_deref(),
            Some(send_log_body_digest(body).as_slice()),
            "lazy backfill must persist the digest in the settle transaction"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_settle_refuses_compacted_row_with_bad_digest() {
        let dir = temp_dir("send-log-digest-fail-closed");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"compacted-body";
        store.send_log_settle(&effect, "response", body).unwrap();

        // Compacted + NULL digest is corruption.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, body_digest = NULL, outcome_body = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        let err = store
            .send_log_settle(&effect, "response", body)
            .expect_err("compacted NULL digest must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("body_compacted=1") && msg.contains("NULL body_digest"),
            "unexpected error: {msg}"
        );

        // Compacted + non-32-byte digest is also corruption.
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, body_digest = x'010203', outcome_body = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        let err = store
            .send_log_settle(&effect, "response", body)
            .expect_err("compacted short digest must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("body_compacted=1") && msg.contains("non-32-byte"),
            "unexpected error: {msg}"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_settle_accepts_compacted_row_with_matching_digest() {
        let dir = temp_dir("send-log-digest-compacted-ok");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        let body = b"will-compact";
        store.send_log_settle(&effect, "response", body).unwrap();
        let digest = send_log_body_digest(body);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log
                     SET body_compacted = 1, outcome_body = NULL, body_digest = ?3
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64, digest.as_slice(),],
                )?;
                Ok(())
            })
            .unwrap();
        // Digest identity survives body NULL — full-body compare would false-conflict.
        assert!(matches!(
            store.send_log_settle(&effect, "response", body).unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        assert_eq!(
            store
                .send_log_settle(&effect, "response", b"other")
                .unwrap(),
            SettlementTransition::Conflict
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_epoch_discovery_plan_is_an_explicit_indexed_skip_scan() {
        const OLD_DISTINCT_QUERY: &str = "SELECT DISTINCT peer_ledger_epoch FROM send_log
             WHERE peer_fp = ?1
               AND state = 'recorded'
               AND body_compacted = 0
               AND outcome_body IS NOT NULL
               AND peer_ledger_epoch IS NOT NULL
               AND settled_ms IS NOT NULL
               AND settled_ms <= ?2
             ORDER BY peer_ledger_epoch ASC";

        let dir = temp_dir("send-log-compaction-epoch-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let (old_plans, new_plans, old_opcodes, new_opcodes) = store
            .store
            .with_conn(|conn| {
                let query_plans = |query: &str| -> rusqlite::Result<Vec<String>> {
                    let explain = format!("EXPLAIN QUERY PLAN {query}");
                    let mut statement = conn.prepare(&explain)?;
                    let rows = statement
                        .query_map(rusqlite::params!["peer-plan", 0_i64], |row| {
                            row.get::<_, String>(3)
                        })?
                        .collect();
                    rows
                };
                let opcodes = |query: &str| -> rusqlite::Result<Vec<String>> {
                    let explain = format!("EXPLAIN {query}");
                    let mut statement = conn.prepare(&explain)?;
                    let rows = statement
                        .query_map(rusqlite::params!["peer-plan", 0_i64], |row| {
                            row.get::<_, String>(1)
                        })?
                        .collect();
                    rows
                };
                Ok((
                    query_plans(OLD_DISTINCT_QUERY)?,
                    query_plans(SEND_LOG_COMPACTION_EPOCHS_QUERY)?,
                    opcodes(OLD_DISTINCT_QUERY)?,
                    opcodes(SEND_LOG_COMPACTION_EPOCHS_QUERY)?,
                ))
            })
            .unwrap();

        assert!(
            old_plans
                .iter()
                .any(|plan| plan.contains("send_log_compaction_eligible_by_age")),
            "the retained age-leading index must still serve direct cutoff ranges: {old_plans:?}"
        );
        assert!(
            old_plans
                .iter()
                .any(|plan| plan.contains("USE TEMP B-TREE FOR DISTINCT")),
            "the previous query must demonstrate its body-proportional DISTINCT: {old_plans:?}"
        );
        assert!(
            new_plans
                .iter()
                .filter(|plan| plan.contains("send_log_compaction_eligible_by_epoch"))
                .count()
                >= 3,
            "the seed seek, recursive seek, and age probe must use the epoch-first index: {new_plans:?}"
        );
        assert!(
            new_plans.iter().any(|plan| {
                plan.contains("send_log_compaction_eligible_by_epoch")
                    && plan.contains("peer_ledger_epoch>?")
            }),
            "the recursive MIN must loose-seek past the prior epoch: {new_plans:?}"
        );
        assert!(
            new_plans.iter().any(|plan| {
                plan.contains("send_log_compaction_eligible_by_epoch")
                    && plan.contains("peer_ledger_epoch=?")
                    && plan.contains("settled_ms")
            }),
            "the per-epoch retention-floor probe must be an indexed range seek: {new_plans:?}"
        );
        assert!(
            new_plans.iter().all(|plan| !plan.contains("TEMP B-TREE")),
            "epoch enumeration must not construct a DISTINCT or ORDER BY B-tree: {new_plans:?}"
        );
        assert!(
            old_opcodes.iter().any(|opcode| opcode == "SorterOpen")
                && old_opcodes.iter().any(|opcode| opcode == "SorterInsert"),
            "full EXPLAIN must expose the old DISTINCT sorter: {old_opcodes:?}"
        );
        assert!(
            new_opcodes
                .iter()
                .all(|opcode| !opcode.starts_with("Sorter")),
            "full EXPLAIN must contain no sorter for recursive epoch enumeration: {new_opcodes:?}"
        );
        assert_eq!(
            new_opcodes
                .iter()
                .filter(|opcode| opcode.as_str() == "OpenEphemeral")
                .count(),
            1,
            "the sole ephemeral structure is the recursive one-row-per-epoch work queue"
        );
        eprintln!("old DISTINCT EXPLAIN QUERY PLAN: {old_plans:?}");
        eprintln!("recursive skip-scan EXPLAIN QUERY PLAN: {new_plans:?}");

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_epoch_discovery_vm_steps_scale_with_epochs_not_body_rows() {
        const OLD_DISTINCT_QUERY: &str = "SELECT DISTINCT peer_ledger_epoch FROM send_log
             WHERE peer_fp = ?1
               AND state = 'recorded'
               AND body_compacted = 0
               AND outcome_body IS NOT NULL
               AND peer_ledger_epoch IS NOT NULL
               AND settled_ms IS NOT NULL
               AND settled_ms <= ?2
             ORDER BY peer_ledger_epoch ASC";

        fn seed_rows(
            conn: &rusqlite::Connection,
            peer_fp: &str,
            epoch: &str,
            settled_ms: i64,
            rows: usize,
        ) -> rusqlite::Result<()> {
            let incarnation = format!("{peer_fp}-{epoch}");
            let mut insert = conn.prepare(
                "INSERT INTO send_log (
                     incarnation, seq, peer_fp, state, module, name, mutating,
                     outcome_kind, outcome_body, created_ms, settled_ms,
                     peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                 ) VALUES (?1, ?2, ?3, 'recorded', 'module', 'name', 1,
                           'response', x'01', 0, ?4, 'peer-incarnation', ?5, 0, zeroblob(32))",
            )?;
            for seq in 1..=rows {
                insert.execute(rusqlite::params![
                    incarnation,
                    seq as i64,
                    peer_fp,
                    settled_ms,
                    epoch,
                ])?;
            }
            Ok(())
        }

        fn query_with_steps(
            conn: &rusqlite::Connection,
            query: &str,
            peer_fp: &str,
            cutoff_ms: i64,
        ) -> rusqlite::Result<(Vec<String>, i32)> {
            let mut statement = conn.prepare(query)?;
            let epochs = statement
                .query_map(rusqlite::params![peer_fp, cutoff_ms], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
            Ok((epochs, vm_steps))
        }

        let dir = temp_dir("send-log-compaction-epoch-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let now_ms = now_unix_ms();
        let cutoff_ms = now_ms.saturating_sub(BODY_RETENTION_FLOOR_MS) as i64;
        let aged_ms = cutoff_ms.saturating_sub(1);
        let fresh_ms = now_ms as i64;
        let measurements = store
            .store
            .with_conn(|conn| {
                seed_rows(conn, "peer-single-aged", "epoch-a", aged_ms, 10_000)?;
                seed_rows(conn, "peer-fresh", "epoch-a", fresh_ms, 10_000)?;
                seed_rows(conn, "peer-mixed", "epoch-a", aged_ms, 2_500)?;
                seed_rows(conn, "peer-mixed", "epoch-b", fresh_ms, 2_500)?;
                seed_rows(conn, "peer-mixed", "epoch-c", aged_ms, 2_500)?;
                seed_rows(conn, "peer-mixed", "epoch-d", fresh_ms, 2_500)?;
                for epoch in 0..100 {
                    seed_rows(conn, "peer-many", &format!("epoch-{epoch:03}"), aged_ms, 10)?;
                }

                Ok((
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-single-aged",
                        cutoff_ms,
                    )?,
                    query_with_steps(conn, OLD_DISTINCT_QUERY, "peer-single-aged", cutoff_ms)?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-fresh",
                        cutoff_ms,
                    )?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-mixed",
                        cutoff_ms,
                    )?,
                    query_with_steps(
                        conn,
                        SEND_LOG_COMPACTION_EPOCHS_QUERY,
                        "peer-many",
                        cutoff_ms,
                    )?,
                ))
            })
            .unwrap();
        let (single_aged, old_single_aged, fresh, mixed, many) = measurements;
        eprintln!(
            "compaction discovery VM steps: single-aged={} old-distinct={} fresh-only={} mixed={} many-epoch={}",
            single_aged.1, old_single_aged.1, fresh.1, mixed.1, many.1
        );

        assert_eq!(single_aged.0, vec!["epoch-a"]);
        assert!(
            single_aged.1 < 500,
            "one epoch with 10,000 aged bodies took {} VM steps",
            single_aged.1
        );
        assert!(
            old_single_aged.1 > 100_000,
            "the old DISTINCT contrast unexpectedly took only {} VM steps",
            old_single_aged.1
        );
        assert!(fresh.0.is_empty());
        assert!(
            fresh.1 < 500,
            "one epoch with 10,000 fresh bodies took {} VM steps",
            fresh.1
        );
        assert_eq!(mixed.0, vec!["epoch-a", "epoch-c"]);
        assert!(
            mixed.1 < 1_000,
            "four mixed epochs with 10,000 bodies took {} VM steps",
            mixed.1
        );
        assert_eq!(many.0.len(), 100);
        assert!(
            many.1 < 10_000,
            "100 eligible epochs took {} VM steps",
            many.1
        );

        assert_eq!(
            store
                .send_log_compaction_epochs("peer-single-aged")
                .unwrap(),
            vec!["epoch-a"]
        );
        assert!(store
            .send_log_compaction_epochs("peer-fresh")
            .unwrap()
            .is_empty());

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_candidate_selection_uses_ordered_eligibility_index() {
        let dir = temp_dir("send-log-compaction-candidate-plan");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                let explain = format!("EXPLAIN QUERY PLAN {SEND_LOG_COMPACTION_CANDIDATES_QUERY}");
                let mut statement = conn.prepare(&explain)?;
                let plans = statement
                    .query_map(
                        rusqlite::params!["peer-plan", "peer-epoch", 0_i64, i64::MAX, 128_i64],
                        |row| row.get::<_, String>(3),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(plans)
            })
            .unwrap();
        assert!(
            plans
                .iter()
                .any(|plan| plan.contains("send_log_compaction_candidates")),
            "candidate selection must use the ordered partial index: {plans:?}"
        );
        assert!(
            plans.iter().all(|plan| !plan.contains("TEMP B-TREE")),
            "the candidate index must also provide sequence ordering: {plans:?}"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_candidate_steps_do_not_scale_with_compacted_history() {
        let dir = temp_dir("send-log-compaction-candidate-scaling");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let (eligible_rows, selected, vm_steps) = store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "WITH digits(d) AS (
                         VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
                     )
                     INSERT INTO send_log (
                         incarnation, seq, peer_fp, state, module, name, mutating,
                         outcome_kind, outcome_body, created_ms, settled_ms,
                         peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                     )
                     SELECT 'compacted-history',
                            ones.d + 10 * tens.d + 100 * hundreds.d + 1000 * thousands.d + 1,
                            'peer-plan', 'recorded', 'module', 'name', 1,
                            'response', NULL, 0, 0,
                            'peer-incarnation', 'peer-epoch', 1, zeroblob(32)
                       FROM digits AS ones
                       CROSS JOIN digits AS tens
                       CROSS JOIN digits AS hundreds
                       CROSS JOIN digits AS thousands;
                     INSERT INTO send_log (
                         incarnation, seq, peer_fp, state, module, name, mutating,
                         outcome_kind, outcome_body, created_ms, settled_ms,
                         peer_incarnation, peer_ledger_epoch, body_compacted, body_digest
                     ) VALUES (
                         'recent-candidate', 10001, 'peer-plan', 'recorded', 'module', 'name', 1,
                         'response', x'01', 0, 1,
                         'peer-incarnation', 'peer-epoch', 0, zeroblob(32)
                     );",
                )?;
                let eligible_rows = conn.query_row(
                    "SELECT COUNT(*) FROM send_log
                      WHERE peer_fp = 'peer-plan'
                        AND peer_ledger_epoch = 'peer-epoch'
                        AND mutating = 1
                        AND state = 'recorded'
                        AND body_compacted = 0
                        AND outcome_body IS NOT NULL
                        AND settled_ms IS NOT NULL",
                    [],
                    |row| row.get::<_, i64>(0),
                )?;
                let mut statement = conn.prepare(SEND_LOG_COMPACTION_CANDIDATES_QUERY)?;
                let selected = statement
                    .query_map(
                        rusqlite::params!["peer-plan", "peer-epoch", 0_i64, 10001_i64, 128_i64],
                        |row| row.get::<_, i64>(1),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let vm_steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                Ok((eligible_rows, selected, vm_steps))
            })
            .unwrap();
        assert_eq!(
            eligible_rows, 1,
            "only the recent body belongs to the partial index"
        );
        assert!(
            selected.is_empty(),
            "the recent body is below the retention floor"
        );
        assert!(
            vm_steps < 500,
            "candidate selection took {vm_steps} VM steps for one eligible row behind 10,000 compacted rows"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_compaction_nulls_bounded_old_bodies_and_preserves_row_identity() {
        let dir = temp_dir("send-log-compaction");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let old = [
            intent_effect(&store, 1),
            intent_effect(&store, 2),
            intent_effect(&store, 3),
        ];
        for (index, effect) in old.iter().enumerate() {
            let body = format!("old-body-{index}");
            store
                .send_log_settle(effect, "response", body.as_bytes())
                .unwrap();
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        assert_eq!(
            store.send_log_compaction_epochs("peer-digest").unwrap(),
            vec!["peer-epoch".to_string()]
        );
        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            2
        );
        for effect in &old[..2] {
            let row = store.send_log_get(effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded");
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert!(store
            .send_log_get(&old[2])
            .unwrap()
            .unwrap()
            .outcome_body
            .is_some());

        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            1
        );
        let sentinel = store
            .send_log_get(&old[2])
            .unwrap()
            .expect("compaction retains the sentinel row");
        assert_eq!(sentinel.seq, 3);
        assert!(sentinel.body_compacted);
        assert!(sentinel.outcome_body.is_none());
        assert_eq!(
            store
                .send_log_settled_watermark("peer-digest")
                .unwrap()
                .expect("watermark anchor remains after compaction"),
            old[2]
        );

        let recent = intent_effect(&store, 4);
        store
            .send_log_settle(&recent, "response", b"recent-body")
            .unwrap();
        assert_eq!(
            store
                .send_log_compact("peer-digest", "peer-epoch", 2)
                .unwrap()
                .rows,
            0
        );
        let recent_row = store.send_log_get(&recent).unwrap().unwrap();
        assert!(
            !recent_row.body_compacted,
            "the retention floor is enforced"
        );
        assert_eq!(
            recent_row.outcome_body.as_deref(),
            Some(&b"recent-body"[..])
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_compaction_reads_only_legacy_bodies_and_accounts_metadata_lengths() {
        let dir = temp_dir("send-log-compaction-metadata-only");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effects = [1_u64, 2, 3].map(|seq| intent_effect(&store, seq));
        let bodies = [
            vec![0x11; 4 * 1024 * 1024],
            vec![0x22; 4 * 1024 * 1024],
            b"legacy-body".to_vec(),
        ];
        let expected_bytes = bodies.iter().map(Vec::len).sum::<usize>() as u64;
        let legacy_digest = send_log_body_digest(&bodies[2]);
        for (effect, body) in effects.iter().zip(&bodies) {
            store.send_log_settle(effect, "response", body).unwrap();
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = NULL
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effects[2].incarnation, effects[2].seq as i64],
                )?;
                Ok(())
            })
            .unwrap();
        drop(bodies);

        let compacted = store
            .send_log_compact_with_byte_budget(
                "peer-digest",
                "peer-epoch",
                effects.len(),
                expected_bytes,
            )
            .unwrap();
        assert_eq!(compacted.rows, effects.len());
        assert_eq!(compacted.released_body_bytes, expected_bytes);
        assert_eq!(
            store.compaction_body_reads.load(Ordering::SeqCst),
            1,
            "valid stored digests must avoid BLOB reads; only the legacy NULL digest is fetched"
        );
        for effect in &effects {
            let row = store.send_log_get(effect).unwrap().unwrap();
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert_eq!(
            store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .body_digest,
            Some(legacy_digest.to_vec())
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_compaction_oversized_first_row_makes_forward_progress() {
        let dir = temp_dir("send-log-compaction-forward-progress");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let oversized = intent_effect(&store, 1);
        let tail = intent_effect(&store, 2);
        let oversized_len = DEFAULT_MAX_BODY_BYTES as usize + 1;
        let oversized_body = vec![0x33; oversized_len];
        store
            .send_log_settle(&oversized, "response", &oversized_body)
            .unwrap();
        store.send_log_settle(&tail, "response", b"tail").unwrap();
        for effect in [&oversized, &tail] {
            store
                .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                .unwrap();
        }
        drop(oversized_body);

        let first = store
            .send_log_compact_with_byte_budget("peer-digest", "peer-epoch", 8, 1)
            .unwrap();
        assert_eq!(first.rows, 1);
        assert_eq!(first.released_body_bytes, oversized_len as u64);
        assert!(
            store
                .send_log_get(&oversized)
                .unwrap()
                .unwrap()
                .body_compacted
        );
        assert!(store
            .send_log_get(&tail)
            .unwrap()
            .unwrap()
            .outcome_body
            .is_some());

        let second = store
            .send_log_compact_with_byte_budget("peer-digest", "peer-epoch", 8, 1)
            .unwrap();
        assert_eq!(second.rows, 1);
        assert_eq!(second.released_body_bytes, 4);
        assert_eq!(store.compaction_body_reads.load(Ordering::SeqCst), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn send_log_compaction_rejects_non_32_byte_digest_without_nulling_body() {
        let dir = temp_dir("send-log-compaction-invalid-digest");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let effect = intent_effect(&store, 1);
        store
            .send_log_settle(&effect, "response", b"still-needed")
            .unwrap();
        store
            .age_send_log_settlement_for_test(&effect, BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE send_log SET body_digest = x'010203'
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                )?;
                Ok(())
            })
            .unwrap();

        let error = store
            .send_log_compact("peer-digest", "peer-epoch", 8)
            .expect_err("invalid non-NULL digest must abort compaction");
        assert!(error
            .to_string()
            .contains("recorded body has a non-32-byte body_digest before compaction"));
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert_eq!(row.outcome_body.as_deref(), Some(&b"still-needed"[..]));
        assert_eq!(store.compaction_body_reads.load(Ordering::SeqCst), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn compaction_partial_restart_preserves_watermark_and_digest_identity() {
        let dir = temp_dir("send-log-compaction-restart");
        let desc = descriptor(&dir);
        let bodies = [b"first-body".as_slice(), b"second-body", b"third-body"];
        let effects = {
            let store = FedStore::open(&desc).unwrap();
            let effects = [1_u64, 2, 3].map(|seq| intent_effect(&store, seq));
            for (effect, body) in effects.iter().zip(bodies) {
                store.send_log_settle(effect, "response", body).unwrap();
                store
                    .age_send_log_settlement_for_test(effect, BODY_RETENTION_FLOOR_MS + 1)
                    .unwrap();
            }
            assert_eq!(
                store
                    .send_log_compact("peer-digest", "peer-epoch", 1)
                    .unwrap()
                    .rows,
                1,
                "a bounded first batch simulates a crash during a longer compaction"
            );
            effects
        };

        let reopened = FedStore::open(&desc).unwrap();
        let first = reopened.send_log_get(&effects[0]).unwrap().unwrap();
        assert!(first.body_compacted);
        assert!(first.outcome_body.is_none());
        assert_eq!(first.body_digest.as_ref().map(Vec::len), Some(32));
        for effect in &effects[1..] {
            let row = reopened.send_log_get(effect).unwrap().unwrap();
            assert!(
                !row.body_compacted,
                "only the durable first batch was marked"
            );
            assert!(row.outcome_body.is_some());
        }
        assert_eq!(
            reopened.send_log_settled_watermark("peer-digest").unwrap(),
            Some(effects[2].clone()),
            "reopen keeps the settled anchor identity even after partial compaction"
        );
        assert!(matches!(
            reopened
                .send_log_settle(&effects[0], "response", bodies[0])
                .unwrap(),
            SettlementTransition::AlreadyTerminal(_)
        ));
        assert_eq!(
            reopened
                .send_log_compact("peer-digest", "peer-epoch", 8)
                .unwrap()
                .rows,
            2
        );
        drop(reopened);

        let reopened_again = FedStore::open(&desc).unwrap();
        for effect in &effects {
            let row = reopened_again.send_log_get(effect).unwrap().unwrap();
            assert_eq!(row.state, "recorded");
            assert!(row.body_compacted);
            assert!(row.outcome_body.is_none());
            assert_eq!(row.body_digest.as_ref().map(Vec::len), Some(32));
        }
        assert_eq!(
            reopened_again
                .send_log_settled_watermark("peer-digest")
                .unwrap(),
            Some(effects[2].clone())
        );
        drop(reopened_again);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn v15_migration_adds_body_columns_with_safe_defaults() {
        let dir = temp_dir("send-log-v15-migration");
        let desc = descriptor(&dir);
        let effect = EffectRef {
            incarnation: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_string(),
            seq: 7,
        };
        {
            // Stop at v14 so send_log lacks body_compacted / body_digest.
            let legacy = open_sqlite(&desc).unwrap();
            legacy.migrate("fed", &MIGRATIONS[..14]).unwrap();
            legacy
                .with_conn(|conn| {
                    conn.execute(
                        "INSERT INTO send_log
                         (incarnation, seq, peer_fp, peer_incarnation, peer_ledger_epoch,
                          state, module, name, mutating, outcome_kind, outcome_body,
                          created_ms, settled_ms)
                         VALUES (?1, ?2, 'peer-v15', 'peer-inc', 'peer-epoch',
                                 'recorded', 'mod', 'op', 1, 'response', x'6162',
                                 1, 2)",
                        rusqlite::params![effect.incarnation, effect.seq as i64],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        let store = FedStore::open(&desc).unwrap();
        let row = store.send_log_get(&effect).unwrap().unwrap();
        assert!(!row.body_compacted);
        assert!(row.body_digest.is_none());
        assert_eq!(row.outcome_body.as_deref(), Some(&b"ab"[..]));
        // Columns must exist for raw SQL too.
        let (compacted, digest): (i64, Option<Vec<u8>>) = store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT body_compacted, body_digest FROM send_log
                     WHERE incarnation = ?1 AND seq = ?2",
                    rusqlite::params![effect.incarnation, effect.seq as i64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(compacted, 0);
        assert!(digest.is_none());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
    #[test]
    fn v15_migration_runner_rolls_back_both_body_columns_on_failure() {
        let dir = temp_dir("send-log-v15-migration-atomic");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..14]).unwrap();

        let broken_v15 = [Migration {
            version: 15,
            statements: "
                ALTER TABLE send_log ADD COLUMN body_compacted INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE send_log ADD COLUMN body_digest BLOB;
                this is intentionally invalid SQL;
            ",
        }];
        assert!(
            legacy.migrate("fed", &broken_v15).is_err(),
            "the test migration must fail after attempting both v15 ALTERs"
        );
        let columns = legacy
            .with_conn(|conn| {
                let mut stmt = conn.prepare("PRAGMA table_info(send_log)")?;
                let columns = stmt
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(columns)
            })
            .unwrap();
        assert!(
            !columns.iter().any(|column| column == "body_compacted")
                && !columns.iter().any(|column| column == "body_digest"),
            "a failed v15 migration must leave neither body column behind"
        );

        legacy.migrate("fed", &MIGRATIONS[14..]).unwrap();
        let columns = legacy
            .with_conn(|conn| {
                let mut stmt = conn.prepare("PRAGMA table_info(send_log)")?;
                let columns = stmt
                    .query_map([], |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(columns)
            })
            .unwrap();
        assert!(
            columns.iter().any(|column| column == "body_compacted")
                && columns.iter().any(|column| column == "body_digest"),
            "a successful v15 migration must install both body columns together"
        );
        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn registry_platform_is_ephemeral_and_not_trust_restore_state() {
        assert!(EPHEMERAL_TABLES.contains(&"rdv_candidates"));
        assert!(EPHEMERAL_TABLES.contains(&"rdv_registry_platform"));
        assert!(!TRUST_TABLES
            .iter()
            .any(|table| table.name == "rdv_registry_platform"));
        let (dir, store) = v26_schema_store("registry-platform-classification");
        store
            .with_conn(|conn| {
                assert!(table_exists(conn, "rdv_registry_platform")?);
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    fn fed_audit_index_names(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
        let mut statement = conn.prepare(
            "SELECT name FROM sqlite_master
              WHERE type = 'index' AND tbl_name = 'fed_audit'
              ORDER BY name",
        )?;
        let names = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(names)
    }

    fn explain_query_plan(
        conn: &rusqlite::Connection,
        query: &str,
    ) -> rusqlite::Result<Vec<String>> {
        let explain = format!("EXPLAIN QUERY PLAN {query}");
        let mut statement = conn.prepare(&explain)?;
        let details = statement
            .query_map(rusqlite::params![2_000_i64], |row| row.get(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(details)
    }

    fn v26_schema_store(tag: &str) -> (std::path::PathBuf, SqliteStore) {
        let dir = temp_dir(tag);
        let store = open_sqlite(&descriptor(&dir)).unwrap();
        store.migrate("fed", MIGRATIONS).unwrap();
        (dir, store)
    }

    fn insert_empty_exposure(conn: &rusqlite::Connection, id: i64) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO exposure_set (id, content_hash, entry_count, payload)
             VALUES (?1, zeroblob(32), 0, x'')",
            [id],
        )?;
        Ok(())
    }

    fn insert_account_standing(
        conn: &rusqlite::Connection,
        account: &str,
        severity: &str,
        exposure_id: Option<i64>,
        last_verified_ms: Option<i64>,
        fenced_at_ms: Option<i64>,
        retain_until_ms: Option<i64>,
    ) -> rusqlite::Result<usize> {
        let role = exposure_id.map(|_| "role");
        let ceiling_tier = exposure_id.map(|_| 1_i64);
        let ceiling_credential = exposure_id.map(|_| "ask");
        let ceiling_financial = exposure_id.map(|_| "allowed");
        let payload_hash = exposure_id.map(|_| vec![0_u8; 32]);
        conn.execute(
            "INSERT INTO account_standing (
                org, account, membership_epoch, authority_version,
                authority_version_floor, conflict_at_version, severity, generation,
                provenance, role, ceiling_tier, ceiling_credential, ceiling_financial,
                exposure_id, payload_hash, last_verified_ms, fenced_at_ms, retain_until_ms
             ) VALUES (
                'org', ?1, 0, 0, 0, NULL, ?2, 0, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
             )",
            rusqlite::params![
                account,
                severity,
                role,
                ceiling_tier,
                ceiling_credential,
                ceiling_financial,
                exposure_id,
                payload_hash,
                last_verified_ms,
                fenced_at_ms,
                retain_until_ms,
            ],
        )
    }

    #[test]
    fn v26_migration_installs_authority_schema_without_losing_v25_data() {
        let dir = temp_dir("authority-v26-migration");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..25]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, 7, x'01', 8, 9)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        legacy.migrate("fed", &MIGRATIONS[25..]).unwrap();
        legacy
            .with_conn(|conn| {
                let checkpoint: (i64, i64, i64) = conn.query_row(
                    "SELECT sealed_row_id, sealed_at_unix_ms, pruned_rows
                     FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                assert_eq!(checkpoint, (7, 8, 9));

                for name in [
                    "account_standing",
                    "exposure_set",
                    "device_binding",
                    "local_org_authority",
                    "org_authority_floor",
                    "org_authority_regression",
                    "legacy_unattributed_fence",
                    "account_standing_by_org",
                    "account_standing_reclaimable",
                    "device_binding_by_account",
                    "device_binding_reclaimable",
                ] {
                    let exists: i64 = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = ?1)",
                        [name],
                        |row| row.get(0),
                    )?;
                    assert_eq!(exists, 1, "v26 must install {name}");
                }
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn v26_migration_runner_rolls_back_partway_failure_to_v25() {
        let dir = temp_dir("authority-v26-migration-atomic");
        let desc = descriptor(&dir);
        let legacy = open_sqlite(&desc).unwrap();
        legacy.migrate("fed", &MIGRATIONS[..25]).unwrap();
        legacy
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                     (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, 7, x'01', 8, 9)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        let broken_v26 = [Migration {
            version: 26,
            statements: "
                CREATE TABLE account_standing (org TEXT NOT NULL);
                CREATE TABLE exposure_set (id INTEGER PRIMARY KEY);
                this is intentionally invalid SQL;
            ",
        }];
        assert!(
            legacy.migrate("fed", &broken_v26).is_err(),
            "the test migration must fail after creating v26 tables"
        );
        legacy
            .with_conn(|conn| {
                for name in ["account_standing", "exposure_set"] {
                    let exists: i64 = conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = ?1)",
                        [name],
                        |row| row.get(0),
                    )?;
                    assert_eq!(exists, 0, "failed v26 migration must not leave {name}");
                }
                let pruned_rows: i64 = conn.query_row(
                    "SELECT pruned_rows FROM fed_audit_checkpoint WHERE id = 1",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(pruned_rows, 9, "the v25 store must remain intact");
                Ok(())
            })
            .unwrap();

        legacy.migrate("fed", &MIGRATIONS[25..]).unwrap();
        legacy
            .with_conn(|conn| {
                let exists: i64 = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'account_standing')",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(exists, 1, "the retry must still apply v26");
                Ok(())
            })
            .unwrap();

        drop(legacy);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn v28_drops_audit_timestamp_index_for_fresh_and_v27_stores() {
        let fresh_dir = temp_dir("audit-index-v28-fresh");
        {
            let fresh = FedStore::open(&descriptor(&fresh_dir)).unwrap();
            let indexes = fresh.store.with_conn(fed_audit_index_names).unwrap();
            assert!(
                indexes.is_empty(),
                "a fresh store must not retain fed_audit indexes: {indexes:?}"
            );
        }
        std::fs::remove_dir_all(fresh_dir).ok();

        let migrated_dir = temp_dir("audit-index-v28-migrated");
        let migrated = open_sqlite(&descriptor(&migrated_dir)).unwrap();
        migrated.migrate("fed", &MIGRATIONS[..27]).unwrap();
        let before = migrated.with_conn(fed_audit_index_names).unwrap();
        assert_eq!(
            before,
            vec!["fed_audit_ts"],
            "v27 must contain the old index"
        );

        migrated.migrate("fed", &MIGRATIONS[27..]).unwrap();
        let after = migrated.with_conn(fed_audit_index_names).unwrap();
        assert!(
            after.is_empty(),
            "v28 must remove every fed_audit index: {after:?}"
        );
        drop(migrated);
        std::fs::remove_dir_all(migrated_dir).ok();
    }

    #[test]
    fn audit_retention_query_plans_do_not_use_a_fed_audit_index() {
        let dir = temp_dir("audit-index-query-plans");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let plans = store
            .store
            .with_conn(|conn| {
                Ok::<_, rusqlite::Error>([
                    ("K_age", explain_query_plan(conn, AUDIT_K_AGE_QUERY)?),
                    (
                        "fed_audit_age_prefix_remains",
                        explain_query_plan(conn, AUDIT_AGE_PREFIX_REMAINS_QUERY)?,
                    ),
                ])
            })
            .unwrap();

        for (consumer, plan) in plans {
            let audit_details: Vec<&str> = plan
                .iter()
                .map(String::as_str)
                .filter(|detail| detail.contains("fed_audit"))
                .collect();
            assert!(
                !audit_details.is_empty(),
                "{consumer} plan must mention fed_audit: {plan:?}"
            );
            assert!(
                audit_details.iter().all(|detail| !detail.contains("INDEX")),
                "{consumer} must resolve without a fed_audit index: {plan:?}"
            );
        }

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-POLICY-COMPLETE`.
    #[test]
    fn a_member_row_cannot_exist_without_a_complete_policy() {
        let (dir, store) = v26_schema_store("authority-policy-complete");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                assert!(
                    insert_account_standing(
                        conn,
                        "member-with-policy",
                        "member",
                        Some(1),
                        Some(10),
                        None,
                        Some(20)
                    )
                    .is_ok(),
                    "a member with a complete policy must be admitted"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "suspended-without-policy",
                        "suspended",
                        None,
                        None,
                        Some(10),
                        Some(20)
                    )
                    .is_ok(),
                    "a refusal-first row without policy must be admitted"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO account_standing (
                            org, account, membership_epoch, authority_version,
                            authority_version_floor, severity, generation, role,
                            last_verified_ms, fenced_at_ms, retain_until_ms
                         ) VALUES (
                            'org', 'partial-policy', 0, 0, 0, 'suspended', 0, 'role',
                            NULL, 10, 20
                         )",
                        [],
                    )
                    .is_err(),
                    "a partial policy tuple must be rejected"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "member-without-policy",
                        "member",
                        None,
                        Some(10),
                        None,
                        Some(20)
                    )
                    .is_err(),
                    "a member without a policy must be rejected"
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-SEVERITY-DERIVED`.
    #[test]
    fn schema_rejects_contradictory_severity_and_fence() {
        let (dir, store) = v26_schema_store("authority-severity-derived");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                for (
                    account,
                    severity,
                    exposure_id,
                    last_verified_ms,
                    fenced_at_ms,
                    retain_until_ms,
                ) in [
                    ("member", "member", Some(1), Some(10), None, Some(20)),
                    ("suspended", "suspended", None, None, Some(10), Some(20)),
                    ("tombstoned", "tombstoned", None, None, Some(10), None),
                    ("dissolved", "dissolved", None, None, Some(10), None),
                ] {
                    assert!(
                        insert_account_standing(
                            conn,
                            account,
                            severity,
                            exposure_id,
                            last_verified_ms,
                            fenced_at_ms,
                            retain_until_ms,
                        )
                        .is_ok(),
                        "a valid {severity} row must be admitted"
                    );
                }
                assert!(
                    insert_account_standing(
                        conn,
                        "member-fenced",
                        "member",
                        Some(1),
                        Some(10),
                        Some(10),
                        Some(20)
                    )
                    .is_err(),
                    "a member must not carry a fence timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "suspended-unfenced",
                        "suspended",
                        None,
                        None,
                        None,
                        Some(20)
                    )
                    .is_err(),
                    "a suspended row must carry a fence timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "tombstoned-reclaimable",
                        "tombstoned",
                        None,
                        None,
                        Some(10),
                        Some(20)
                    )
                    .is_err(),
                    "a tombstoned row must not carry a reclamation deadline"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "dissolved-verified",
                        "dissolved",
                        None,
                        Some(10),
                        Some(10),
                        None
                    )
                    .is_err(),
                    "a dissolved row must not carry a verification timestamp"
                );
                assert!(
                    insert_account_standing(
                        conn,
                        "member-before-anchor",
                        "member",
                        Some(1),
                        Some(20),
                        None,
                        Some(10)
                    )
                    .is_err(),
                    "a deadline before its verification anchor must be rejected"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO local_org_authority
                         (org, membership_epoch, authority_version, authority_version_floor,
                          severity, generation, fenced_at_ms)
                         VALUES ('member-local', 0, 0, 0, 'member', 0, NULL)",
                        [],
                    )
                    .is_ok(),
                    "an unfenced local member must be admitted"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO local_org_authority
                         (org, membership_epoch, authority_version, authority_version_floor,
                          severity, generation, fenced_at_ms)
                         VALUES ('member-local-fenced', 0, 0, 0, 'member', 0, 10)",
                        [],
                    )
                    .is_err(),
                    "a fenced local member must be rejected"
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-EMPTY-NOT-NULL`.
    #[test]
    fn empty_exposure_is_not_null_exposure() {
        let (dir, store) = v26_schema_store("authority-empty-exposure");
        store
            .with_conn(|conn| {
                insert_empty_exposure(conn, 1)?;
                assert!(
                    insert_account_standing(conn, "empty-exposure", "member", Some(1), Some(10), None, Some(20)).is_ok(),
                    "a complete policy may reference the canonical empty exposure set"
                );
                assert!(
                    insert_account_standing(conn, "absent-policy", "suspended", None, None, Some(10), Some(20)).is_ok(),
                    "a refusal-first row may have no policy"
                );
                assert!(
                    conn.execute(
                        "INSERT INTO account_standing (
                            org, account, membership_epoch, authority_version,
                            authority_version_floor, severity, generation, role,
                            ceiling_tier, ceiling_credential, ceiling_financial, payload_hash,
                            last_verified_ms, fenced_at_ms, retain_until_ms
                         ) VALUES (
                            'org', 'null-exposure', 0, 0, 0, 'member', 0, 'role', 1, 'ask',
                            'allowed', zeroblob(32), 10, NULL, 20
                         )",
                        [],
                    )
                    .is_err(),
                    "a policy with a NULL exposure reference must be rejected"
                );
                let empty_entry_count: i64 = conn.query_row(
                    "SELECT entry_count FROM exposure_set WHERE id = 1",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(empty_entry_count, 0);
                let member_exposure_id: Option<i64> = conn.query_row(
                    "SELECT exposure_id FROM account_standing WHERE account = 'empty-exposure'",
                    [],
                    |row| row.get(0),
                )?;
                let absent_policy: (Option<String>, Option<i64>) = conn.query_row(
                    "SELECT role, exposure_id FROM account_standing WHERE account = 'absent-policy'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!(member_exposure_id, Some(1));
                assert_eq!(absent_policy, (None, None));
                Ok(())
            })
            .unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    fn authority_store(tag: &str) -> (std::path::PathBuf, FedStore) {
        let dir = temp_dir(tag);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        (dir, store)
    }

    fn authority_policy(role: &str) -> AuthorityPolicyInput {
        AuthorityPolicyInput {
            role: role.to_string(),
            ceiling_tier: 3,
            ceiling_credential: AuthorityCeiling::Allowed,
            ceiling_financial: AuthorityCeiling::Ask,
            exposure: vec![ExposeEntry::Tool {
                module: "inventory".to_string(),
                tool: "read".to_string(),
            }],
        }
    }

    fn authority_policy_with_tool(role: &str, module: &str, tool: &str) -> AuthorityPolicyInput {
        AuthorityPolicyInput {
            role: role.to_string(),
            ceiling_tier: 3,
            ceiling_credential: AuthorityCeiling::Allowed,
            ceiling_financial: AuthorityCeiling::Ask,
            exposure: vec![ExposeEntry::Tool {
                module: module.to_string(),
                tool: tool.to_string(),
            }],
        }
    }

    fn authority_member_write(
        org: &str,
        account: &str,
        membership_epoch: u64,
        authority_version: u64,
        generation: u64,
        policy: AuthorityPolicyInput,
    ) -> AuthorityAccountStandingWrite {
        AuthorityAccountStandingWrite {
            org: org.to_string(),
            account: account.to_string(),
            membership_epoch,
            authority_version,
            authority_version_floor: authority_version,
            conflict_at_version: None,
            severity: AuthoritySeverity::Member,
            generation,
            provenance: Some("a2".to_string()),
            policy: Some(policy),
            last_verified_ms: Some(100),
            fenced_at_ms: None,
            retain_until_ms: Some(520),
        }
    }

    /// A row selected by content hash must be re-verified against the
    /// candidate's canonical bytes before it is reused.
    ///
    /// The shared-exposure table is keyed by a BLAKE3 hash and rows are reused
    /// by hash hit, so this check is the only thing standing between a hash
    /// collision -- or a corrupted or tampered payload column whose hash column
    /// still matches -- and an account silently adopting another account's
    /// exposure set. Every other test writes well-formed rows, under which the
    /// verification is unobservable: the write path cannot produce a row that
    /// fails it, so the check can only be reached by corrupting the table
    /// directly, which is exactly what a tampered store looks like.
    #[test]
    fn a_hash_hit_whose_payload_disagrees_is_refused_rather_than_reused() {
        let (dir, store) = authority_store("authority-hash-hit-verify");

        // Seed one policy so its exposure row exists and is selectable by hash.
        store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-a",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("seed write must succeed");

        // Corrupt the stored payload while leaving the hash column intact, so
        // the row is still selected by hash but no longer describes the bytes
        // that produced it.
        store
            .store
            .with_conn(|conn| {
                let changed = conn.execute(
                    "UPDATE exposure_set SET payload = ?1",
                    [b"not the canonical bytes".as_slice()],
                )?;
                assert_eq!(changed, 1, "exactly one exposure row must be corrupted");
                Ok(())
            })
            .expect("corruption must apply");

        // A second account presenting the SAME policy hits that row by hash.
        let error = store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-b",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect_err("a hash hit failing canonical verification must be refused");
        assert!(
            format!("{error}").contains("canonical verification"),
            "refusal must name the failed verification, got: {error}"
        );

        // Positive control: with the row intact the same write succeeds and
        // reuses the shared exposure row rather than inserting a second one.
        // Without this the test would pass against a store that refuses every
        // write.
        let (dir_ok, store_ok) = authority_store("authority-hash-hit-reuse");
        let first = store_ok
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-a",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("first write must succeed");
        let second = store_ok
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "acct-b",
                4,
                7,
                1,
                authority_policy("operator"),
            ))
            .expect("second write must succeed");
        assert_eq!(
            first.policy.as_ref().map(|policy| policy.exposure_id),
            second.policy.as_ref().map(|policy| policy.exposure_id),
            "an identical policy must reuse the shared exposure row"
        );

        drop(store);
        drop(store_ok);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_ok);
    }

    #[test]
    fn authority_accessors_round_trip_every_v26_authority_row() {
        let (dir, store) = authority_store("authority-accessors");
        let policy = authority_policy("operator");
        let standing = store
            .authority_write_account_standing(&authority_member_write(
                "org-a",
                "account-a",
                2,
                4,
                1,
                policy.clone(),
            ))
            .unwrap();
        let stored_standing = store
            .authority_account_standing("org-a", "account-a")
            .unwrap()
            .unwrap();
        assert_eq!(stored_standing, standing);
        let exposure_id = stored_standing.policy.as_ref().unwrap().exposure_id;
        let exposure = store.authority_exposure_set(exposure_id).unwrap().unwrap();
        assert_eq!(exposure.entry_count, 1);
        assert_eq!(
            store
                .authority_exposure_set_by_hash(exposure.content_hash)
                .unwrap(),
            Some(exposure.clone())
        );
        assert_eq!(
            store
                .authority_write_device_binding(&AuthorityDeviceBinding {
                    peer_static: "peer-a".to_string(),
                    account: "account-a".to_string(),
                    device_epoch: 7,
                    generation: 3,
                    last_seen_ms: 50,
                    retain_until_ms: 60,
                })
                .unwrap(),
            store
                .authority_device_binding("peer-a", "account-a")
                .unwrap()
                .unwrap()
        );
        // Every field distinct: the reader maps columns BY POSITION, so a row
        // whose fields all share a value round-trips identically even if two
        // columns are transposed. `authority_version` and
        // `authority_version_floor` are the pair that matters -- same SQL type,
        // adjacent in the column list, and the floor is the regression
        // detector, so a transposition would compare a stale artifact against
        // the wrong bound and fail OPEN.
        let local = AuthorityLocalOrg {
            org: "org-a".to_string(),
            membership_epoch: 2,
            authority_version: 8,
            authority_version_floor: 7,
            severity: AuthoritySeverity::Member,
            generation: 4,
            fenced_at_ms: None,
        };
        assert_eq!(store.authority_write_local_org(&local).unwrap(), local);
        assert_eq!(store.authority_local_org("org-a").unwrap(), Some(local));
        // Seeded from the FLOOR, not the version -- distinct values are what
        // make that observable.
        assert_eq!(store.authority_org_floor("org-a").unwrap(), Some(7));
        let latch = AuthorityRegressionLatch {
            org: "org-a".to_string(),
            observed_version: 6,
            required_floor: 8,
            latched_at_ms: 70,
        };
        assert_eq!(store.authority_latch_regression(&latch).unwrap(), latch);
        assert_eq!(
            store
                .authority_latch_regression(&AuthorityRegressionLatch {
                    observed_version: 7,
                    required_floor: 9,
                    latched_at_ms: 80,
                    ..latch.clone()
                })
                .unwrap(),
            latch
        );
        assert_eq!(
            store.authority_regression_latch("org-a").unwrap(),
            Some(latch)
        );
        assert_eq!(
            store
                .authority_record_legacy_unattributed_fence(90)
                .unwrap(),
            90
        );
        assert_eq!(
            store
                .authority_record_legacy_unattributed_fence(100)
                .unwrap(),
            90
        );
        assert_eq!(
            store.authority_legacy_unattributed_fence().unwrap(),
            Some(90)
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_version_comparison_checks_lineage_then_version_then_payload() {
        let policy = authority_policy("operator");
        let hash = policy.payload_hash().unwrap();
        let different_hash = authority_policy("auditor").payload_hash().unwrap();
        let current = AuthorityAccountStanding {
            org: "org".to_string(),
            account: "account".to_string(),
            membership_epoch: 4,
            authority_version: 9,
            authority_version_floor: 9,
            conflict_at_version: None,
            severity: AuthoritySeverity::Member,
            generation: 2,
            provenance: None,
            policy: Some(AuthorityPolicyRecord {
                role: policy.role.clone(),
                ceiling_tier: policy.ceiling_tier,
                ceiling_credential: policy.ceiling_credential,
                ceiling_financial: policy.ceiling_financial,
                exposure_id: 1,
                payload_hash: hash,
            }),
            last_verified_ms: Some(100),
            fenced_at_ms: None,
            retain_until_ms: Some(520),
        };
        assert_eq!(
            compare_authority_version(
                None,
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 1,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::NewLineage
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 3,
                    authority_version: 99,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::StaleLineage
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 5,
                    authority_version: 8,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::ProducerConflict
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 8,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::Stale
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 9,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::Refresh
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 9,
                    payload_hash: Some(different_hash),
                }
            ),
            AuthorityVersionComparison::AuthorityVersionConflict
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 10,
                    payload_hash: Some(hash),
                }
            ),
            AuthorityVersionComparison::AdvanceWatermark
        );
        assert_eq!(
            compare_authority_version(
                Some(&current),
                AuthorityVersionInput {
                    membership_epoch: 4,
                    authority_version: 10,
                    payload_hash: Some(different_hash),
                }
            ),
            AuthorityVersionComparison::ReplacePolicy
        );
    }

    #[test]
    fn authority_account_write_enforces_the_version_generation_matrix() {
        let (dir, store) = authority_store("authority-write-matrix");
        let unchanged_policy = authority_policy("operator");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                4,
                7,
                unchanged_policy.clone(),
            ))
            .unwrap();
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    5,
                    8,
                    unchanged_policy.clone(),
                ))
                .is_err(),
            "an unchanged policy must not consume a generation"
        );
        let unchanged = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                5,
                7,
                unchanged_policy,
            ))
            .unwrap();
        assert_eq!(unchanged.generation, 7);
        let changed_policy = authority_policy("auditor");
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    6,
                    7,
                    changed_policy.clone(),
                ))
                .is_err(),
            "a changed policy must advance the generation"
        );
        let changed = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                6,
                8,
                changed_policy,
            ))
            .unwrap();
        assert_eq!(changed.generation, 8);
        assert!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    6,
                    8,
                    authority_policy("reader"),
                ))
                .is_err(),
            "a same-version policy conflict has no durable side winner"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-CONFLICT-DURABLE`, defined in
    /// `docs/design/f12-authority-domains.md`.
    #[test]
    fn an_authority_version_conflict_survives_restart() {
        let (dir, store) = authority_store("authority-conflict-durable");
        let first_policy = authority_policy("operator");
        let conflicting_policy = authority_policy("auditor");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                7,
                1,
                first_policy.clone(),
            ))
            .unwrap();
        let conflict = store
            .authority_record_version_conflict(
                "org",
                "account",
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 7,
                    payload_hash: Some(conflicting_policy.payload_hash().unwrap()),
                },
            )
            .unwrap();
        assert_eq!(
            conflict,
            AuthorityVersionComparison::AuthorityVersionConflict
        );
        drop(store);

        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        let conflicted = reopened
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(conflicted.conflict_at_version, Some(7));
        assert_eq!(
            compare_authority_version(
                Some(&conflicted),
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 7,
                    payload_hash: Some(first_policy.payload_hash().unwrap()),
                }
            ),
            AuthorityVersionComparison::AuthorityVersionConflict,
            "a stored conflict refuses even the first same-version payload after restart"
        );
        assert!(
            reopened
                .authority_write_account_standing(&authority_member_write(
                    "org",
                    "account",
                    1,
                    7,
                    2,
                    first_policy.clone(),
                ))
                .is_err(),
            "a same-version write cannot clear the durable conflict"
        );
        let mut resolution = authority_member_write("org", "account", 1, 8, 2, conflicting_policy);
        resolution.last_verified_ms = Some(110);
        resolution.retain_until_ms = Some(530);
        let resolved = reopened
            .authority_write_account_standing(&resolution)
            .unwrap();
        assert_eq!(resolved.conflict_at_version, None);
        assert_eq!(
            compare_authority_version(
                Some(&resolved),
                AuthorityVersionInput {
                    membership_epoch: 1,
                    authority_version: 8,
                    payload_hash: resolved.policy.as_ref().map(|policy| policy.payload_hash),
                }
            ),
            AuthorityVersionComparison::Refresh,
            "a strictly higher version positively resolves the durable conflict"
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `docs/design/f12-authority-domains.md`.
    #[test]
    fn concurrent_account_floor_advances_keep_the_org_max_consistent() {
        let (dir, store) = authority_store("authority-floor-concurrent");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "a",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "b",
                1,
                1,
                0,
                authority_policy("auditor"),
            ))
            .unwrap();
        let store = Arc::new(store);
        let barrier = Arc::new(Barrier::new(3));
        let left_store = Arc::clone(&store);
        let left_barrier = Arc::clone(&barrier);
        let left = std::thread::spawn(move || {
            left_barrier.wait();
            left_store.authority_write_account_standing(&authority_member_write(
                "org",
                "a",
                1,
                7,
                0,
                authority_policy("operator"),
            ))
        });
        let right_store = Arc::clone(&store);
        let right_barrier = Arc::clone(&barrier);
        let right = std::thread::spawn(move || {
            right_barrier.wait();
            right_store.authority_write_account_standing(&authority_member_write(
                "org",
                "b",
                1,
                9,
                0,
                authority_policy("auditor"),
            ))
        });
        barrier.wait();
        assert_eq!(left.join().unwrap().unwrap().authority_version_floor, 7);
        assert_eq!(right.join().unwrap().unwrap().authority_version_floor, 9);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(9));
        let local = AuthorityLocalOrg {
            org: "org".to_string(),
            membership_epoch: 1,
            authority_version: 11,
            authority_version_floor: 11,
            severity: AuthoritySeverity::Member,
            generation: 0,
            fenced_at_ms: None,
        };
        store.authority_write_local_org(&local).unwrap();
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(11));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `docs/design/f12-authority-domains.md`.
    #[test]
    fn a_lower_account_floor_arriving_last_cannot_reduce_the_org_max() {
        let (dir, store) = authority_store("authority-floor-monotone");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "high",
                1,
                9,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(9));
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "lower-arrives-last",
                1,
                5,
                0,
                authority_policy("auditor"),
            ))
            .unwrap();
        assert_eq!(
            store.authority_org_floor("org").unwrap(),
            Some(9),
            "a lower account floor must not clobber the org-wide receive watermark"
        );
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "higher-control",
                1,
                11,
                0,
                authority_policy("reader"),
            ))
            .unwrap();
        assert_eq!(
            store.authority_org_floor("org").unwrap(),
            Some(11),
            "a genuinely higher account floor must still advance the org watermark"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Enforces invariant `F12-CLASS-FLOOR`, defined in
    /// `docs/design/f12-authority-domains.md`.
    #[test]
    fn lower_per_axis_floor_writes_cannot_regress_receive_watermarks() {
        let (dir, store) = authority_store("authority-per-axis-floor-monotone");
        let policy = authority_policy("operator");
        store
            .authority_write_account_standing(&authority_member_write(
                "account-org",
                "account",
                1,
                9,
                0,
                policy.clone(),
            ))
            .unwrap();
        let mut lower_account =
            authority_member_write("account-org", "account", 1, 9, 0, policy.clone());
        lower_account.authority_version_floor = 3;
        assert_eq!(
            store
                .authority_write_account_standing(&lower_account)
                .unwrap()
                .authority_version_floor,
            9
        );
        assert_eq!(
            store
                .authority_write_account_standing(&authority_member_write(
                    "account-org",
                    "account",
                    1,
                    10,
                    0,
                    policy,
                ))
                .unwrap()
                .authority_version_floor,
            10,
            "a higher account floor remains accepted"
        );

        let local = AuthorityLocalOrg {
            org: "local-org".to_string(),
            membership_epoch: 1,
            authority_version: 9,
            authority_version_floor: 9,
            severity: AuthoritySeverity::Member,
            generation: 0,
            fenced_at_ms: None,
        };
        store.authority_write_local_org(&local).unwrap();
        let lower_local = AuthorityLocalOrg {
            authority_version_floor: 3,
            ..local.clone()
        };
        assert_eq!(
            store
                .authority_write_local_org(&lower_local)
                .unwrap()
                .authority_version_floor,
            9
        );
        assert_eq!(
            store
                .authority_write_local_org(&AuthorityLocalOrg {
                    authority_version: 10,
                    authority_version_floor: 10,
                    ..local
                })
                .unwrap()
                .authority_version_floor,
            10,
            "a higher local floor remains accepted"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_lower_fence_cannot_regress_durable_authority_fields() {
        let (dir, store) = authority_store("authority-fence-monotone");
        let first = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 9,
                authority_version: 9,
                severity: AuthoritySeverity::Tombstoned,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 100,
                retain_until_ms: None,
            })
            .unwrap();
        assert_eq!(first.generation, 1);
        let lower = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 4,
                authority_version: 4,
                severity: AuthoritySeverity::Suspended,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 200,
                retain_until_ms: Some(620),
            })
            .unwrap();
        assert_eq!(lower.membership_epoch, 9);
        assert_eq!(lower.authority_version, 9);
        assert_eq!(lower.authority_version_floor, 9);
        assert_eq!(lower.severity, AuthoritySeverity::Tombstoned);
        assert_eq!(lower.generation, 1);
        let higher = store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 10,
                authority_version: 10,
                severity: AuthoritySeverity::Dissolved,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 300,
                retain_until_ms: None,
            })
            .unwrap();
        assert_eq!(higher.membership_epoch, 10);
        assert_eq!(higher.authority_version_floor, 10);
        assert_eq!(higher.severity, AuthoritySeverity::Dissolved);
        assert_eq!(higher.generation, 2);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_crash_windows_leave_no_partial_authority_state() {
        let (dir, store) = authority_store("authority-crash-windows");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                4,
                3,
                authority_policy("operator"),
            ))
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterAccountBeforeOrgFloor);
        assert!(store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "account".to_string(),
                membership_epoch: 2,
                authority_version: 8,
                severity: AuthoritySeverity::Suspended,
                provenance: Some("epoch-push".to_string()),
                fenced_at_ms: 200,
                retain_until_ms: Some(620),
            })
            .is_err());
        drop(store);

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let before_fence = store
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(before_fence.severity, AuthoritySeverity::Member);
        assert_eq!(before_fence.membership_epoch, 1);
        assert_eq!(before_fence.generation, 3);
        assert_eq!(before_fence.authority_version_floor, 4);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(4));

        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 1,
                authority_version: 2,
                authority_version_floor: 2,
                severity: AuthoritySeverity::Member,
                generation: 0,
                fenced_at_ms: None,
            })
            .unwrap();
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterLocalBeforeOrgFloor);
        assert!(store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 2,
                authority_version: 6,
                authority_version_floor: 6,
                severity: AuthoritySeverity::Suspended,
                generation: 1,
                fenced_at_ms: Some(300),
            })
            .is_err());
        drop(store);

        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let before_local = store.authority_local_org("local-org").unwrap().unwrap();
        assert_eq!(before_local.authority_version_floor, 2);
        assert_eq!(before_local.generation, 0);
        assert_eq!(store.authority_org_floor("local-org").unwrap(), Some(2));
        store
            .fault_hooks()
            .arm(FaultPoint::AuthorityAfterRegressionBeforeCommit);
        assert!(store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "org".to_string(),
                observed_version: 3,
                required_floor: 4,
                latched_at_ms: 400,
            })
            .is_err());
        drop(store);

        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(reopened.authority_regression_latch("org").unwrap(), None);
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }

    // ---- T3 Slice 2: bounded-batch prune engine ----

    /// Sentinel for "no cap pressure" in tests: large enough that COUNT never
    /// exceeds it, while fitting in the i64 SQL bound.
    const NO_CAP: u64 = i64::MAX as u64;

    fn audit_checkpoint(dir: &std::path::Path) -> Option<(i64, String, i64)> {
        let conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        conn.query_row(
            "SELECT sealed_row_id, sealed_row_hash, pruned_rows
               FROM fed_audit_checkpoint WHERE id = 1",
            [],
            |row| {
                let hash = audit_checkpoint_hash(row, 1).unwrap();
                Ok((row.get::<_, i64>(0)?, hash, row.get::<_, i64>(2)?))
            },
        )
        .optional()
        .unwrap()
    }

    fn append_audit_rows(store: &FedStore, count: usize, base_ts: u64) {
        for i in 0..count as u64 {
            store
                .append_audit(&AuditEvent {
                    ts_unix_ms: base_ts + i,
                    peer_fingerprint: "fp".to_string(),
                    incarnation: "inc".to_string(),
                    seq: i,
                    module: "m".to_string(),
                    tool: "t".to_string(),
                    decision: "allowed".to_string(),
                    outcome: None,
                    duration_ms: None,
                    detail: None,
                })
                .unwrap();
        }
    }

    fn honest_audit_len(store: &FedStore) -> u64 {
        store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM fed_audit", [], |row| {
                    row.get::<_, i64>(0).map(|count| count as u64)
                })
            })
            .unwrap()
    }

    fn append_audit_with_hash_version(store: &FedStore, event: &AuditEvent, hash_version: i64) {
        store
            .store
            .with_conn(|connection| {
                let transaction = rusqlite::Transaction::new_unchecked(
                    connection,
                    TransactionBehavior::Immediate,
                )?;
                let prev_hash = audit_predecessor_hash(&transaction)?;
                let row_hash = hash_row(&prev_hash, event, hash_version);
                transaction.execute(
                    "INSERT INTO fed_audit
                     (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool,
                      decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        event.ts_unix_ms as i64,
                        &event.peer_fingerprint,
                        &event.incarnation,
                        event.seq as i64,
                        &event.module,
                        &event.tool,
                        &event.decision,
                        event.outcome.as_deref(),
                        event.duration_ms.map(|duration| duration as i64),
                        event.detail.as_deref(),
                        prev_hash,
                        row_hash,
                        hash_version,
                    ],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn audit_len_matches_count_after_prefix_prune() {
        let dir = temp_dir("audit-len-prefix-prune");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 7, 1_000);

        assert_eq!(store.audit_len().unwrap(), 7);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT before pruning"
        );

        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 3, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 3, "pruning removes the oldest prefix");
        assert_eq!(store.audit_len().unwrap(), 4);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT after prefix pruning"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn audit_len_is_zero_for_empty_table_before_and_after_full_prune() {
        let dir = temp_dir("audit-len-empty");
        let store = FedStore::open(&descriptor(&dir)).unwrap();

        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT for a new empty table"
        );

        append_audit_rows(&store, 3, 1_000);
        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 3, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 3, "full prune removes every row");
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.audit_len().unwrap(),
            honest_audit_len(&store),
            "endpoint count must agree with COUNT after a full prune"
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T2 (bounded batch): 5×batch_rows age-eligible rows -> each call deletes
    /// exactly batch_rows, the seal advances monotonically, the chain is Intact
    /// after every batch, and target_exhausted flips true only on the last.
    /// Mutation anchor: a `DELETE WHERE row_id <= K_target` (the unbounded bug)
    /// would delete everything on the first call.
    #[test]
    fn audit_prune_batch_is_bounded_and_advances_the_seal() {
        let dir = temp_dir("audit-prune-bounded");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 4;
        const MULT: usize = 5;
        append_audit_rows(&store, BATCH as usize * MULT, 1_000);

        let mut last_seal: Option<i64> = None;
        let mut batches = 0u64;
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                assert!(outcome.target_exhausted, "a no-op must report exhaustion");
                break;
            }
            batches += 1;
            assert_eq!(
                outcome.deleted_rows, BATCH,
                "every draining batch must delete exactly batch_rows"
            );
            let sealed = outcome.sealed_row_id.expect("draining batch seals");
            assert!(
                last_seal.is_none_or(|prev| sealed > prev),
                "seal must advance monotonically"
            );
            last_seal = Some(sealed);
            // While retained rows remain the chain is Intact; the final batch
            // that empties the table leaves only the seal (CheckpointOnly).
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable after every batch (got {state:?})"
            );
            if batches == MULT as u64 {
                assert!(
                    outcome.target_exhausted,
                    "the final draining batch must report target exhaustion"
                );
            } else {
                assert!(
                    !outcome.target_exhausted,
                    "an intermediate batch must not report exhaustion"
                );
            }
        }
        assert_eq!(batches, MULT as u64, "all age-eligible rows drained");
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly,
            "a full prune leaves only the seal"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T3 (crash-atomicity): arm the fault between DELETE and UPSERT -> the
    /// transaction rolls back, so all rows stay intact, the checkpoint is
    /// unchanged, and the chain is still Intact.
    /// Mutation anchor: moving the UPSERT out of the transaction would orphan
    /// the delete (rows gone, seal stale) -> BrokenAt.
    #[test]
    fn audit_prune_batch_crash_between_delete_and_upsert_rolls_back() {
        let dir = temp_dir("audit-prune-crash");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        assert!(audit_checkpoint(&dir).is_none(), "no checkpoint yet");

        store
            .fault_hooks
            .arm(FaultPoint::BeforeAuditPruneCheckpointUpsert);
        let result = store.fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None);
        assert!(result.is_err(), "the faulted batch must fail");

        assert_eq!(
            store.audit_len().unwrap(),
            6,
            "rollback must leave all rows intact"
        );
        assert!(
            audit_checkpoint(&dir).is_none(),
            "rollback must leave no checkpoint"
        );
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "rollback must leave the chain verifiable from genesis"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T6 (out-of-order ts): a later row_id with an OLDER ts, and an earlier
    /// row_id inside the retention window. Age pruning must never delete the
    /// within-window row; it over-retains the newer-positioned older-ts row.
    /// Mutation anchor: r1's `max(row_id where ts<cutoff)` rule would delete
    /// the within-window row.
    #[test]
    fn audit_prune_age_never_deletes_a_within_window_row() {
        let dir = temp_dir("audit-prune-out-of-order-ts");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // row_id 1: ts=500 (older ts, later position is NOT this one).
        // row_id 2: ts=2000 (within window — must survive age pruning).
        // row_id 3: ts=100  (older ts, later position — over-retained).
        store.append_audit(&audit_event(1, 500)).unwrap();
        store.append_audit(&audit_event(2, 2_000)).unwrap();
        store.append_audit(&audit_event(3, 100)).unwrap();

        // cutoff=1500: the earliest within-window row is row_id 2 (ts=2000).
        // K_age = greatest existing row strictly below row_id 2 = row_id 1.
        // row_id 3 (older ts, later position) is NOT age-eligible.
        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 1, "only the age-eligible prefix");
        assert_eq!(outcome.sealed_row_id, Some(1));
        assert!(outcome.target_exhausted, "K_age reached in one batch");

        let remaining: Vec<i64> = stored_audit_rows(&dir).iter().map(|r| r.row_id).collect();
        assert_eq!(remaining, vec![2, 3], "within-window row 2 survives");
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A mutating call writes TWO rows (pre-dispatch `allowed`, then `settled`)
    /// while pruning deletes a pair-unaware row_id prefix, so an age boundary
    /// can land strictly between the halves of one call. That split must be
    /// safe: the settled half survives with the chain verifiable from the seal.
    /// No production reader assumes the pair is co-retained; this test is the
    /// fence that keeps the split HONEST rather than preventing it.
    #[test]
    fn audit_prune_boundary_may_split_a_mutating_pair_and_the_chain_stays_honest() {
        let dir = temp_dir("audit-prune-split-pair");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // One mutating call: allowed at ts=1000, settled at ts=3000, same
        // (incarnation, seq). A neighboring pure call's single terminal row
        // sits before it so the prefix is non-trivial.
        store.append_audit(&audit_event(1, 500)).unwrap();
        let mut allowed = audit_event(2, 1_000);
        allowed.decision = "allowed".to_string();
        store.append_audit(&allowed).unwrap();
        let mut settled = audit_event(2, 3_000);
        settled.decision = "settled".to_string();
        settled.outcome = Some("ok".to_string());
        store.append_audit(&settled).unwrap();

        // cutoff=2000 lands strictly between the pair's timestamps: rows 1-2
        // (the pure row and the allowed half) are age-eligible, row 3 is not.
        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2, "prefix through the allowed half");
        assert_eq!(outcome.sealed_row_id, Some(2), "seal is the allowed row");

        let remaining = stored_audit_rows(&dir);
        assert_eq!(remaining.len(), 1, "only the settled half survives");
        assert_eq!(remaining[0].row_id, 3);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "the surviving settled half must chain from the seal (its \
             back-pointer is the pruned allowed row's hash)"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T9 (large backlog): a big pre-existing chain drains to exhaustion across
    /// repeated bounded batches, every batch <= batch_rows, no single giant
    /// DELETE.
    #[test]
    fn audit_prune_drains_a_large_backlog_in_bounded_batches() {
        let dir = temp_dir("audit-prune-large-backlog");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 8;
        const TOTAL: usize = 100;
        append_audit_rows(&store, TOTAL, 1_000);

        let mut total_deleted = 0u64;
        let mut max_batch = 0u64;
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
            assert!(
                outcome.deleted_rows <= BATCH,
                "no batch may exceed batch_rows"
            );
            max_batch = max_batch.max(outcome.deleted_rows);
            total_deleted += outcome.deleted_rows;
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable after every batch (got {state:?})"
            );
        }
        assert_eq!(total_deleted, TOTAL as u64);
        assert_eq!(max_batch, BATCH);
        assert_eq!(store.audit_len().unwrap(), 0);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T10 (gappy row_ids): a prior prune left a gap before the earliest
    /// within-window row. K_age must be the greatest EXISTING row below the
    /// gap, and its row_hash read must always find a row.
    /// Mutation anchor: a `MIN(row_id)-1` rule would name the hole and the
    /// row_hash read would find nothing.
    #[test]
    fn audit_prune_age_boundary_picks_an_existing_row_below_a_gap() {
        let dir = temp_dir("audit-prune-gappy-ids");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // Skip an allocated ID without deleting a hashed event: this fixture
        // tests boundary selection on a valid chain, not erased evidence.
        append_audit_rows(&store, 1, 1_000);
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE sqlite_sequence SET seq = 2 WHERE name = 'fed_audit'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        store.append_audit(&audit_event(3, 1_002)).unwrap();
        store.append_audit(&audit_event(4, 2_000)).unwrap();

        // cutoff=1500: earliest within-window row is row_id 4. The greatest
        // existing row strictly below 4 is row_id 3 (row_id 2 is a hole).
        let outcome = store
            .fed_audit_prune_batch(1_500, NO_CAP, 0, 10, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 2, "rows 1 and 3 pruned");
        assert_eq!(outcome.sealed_row_id, Some(3), "seal is the real row 3");
        let remaining: Vec<i64> = stored_audit_rows(&dir).iter().map(|r| r.row_id).collect();
        assert_eq!(remaining, vec![4], "within-window row survives");
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T12 (cap into window): max_rows below the within-window count -> cap
    /// pressure prunes within-window rows, the seal advances, and the chain is
    /// Intact. Storage-safety wins over holding the age window.
    #[test]
    fn audit_prune_cap_pressure_prunes_into_the_age_window() {
        let dir = temp_dir("audit-prune-cap-into-window");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        // 6 rows, all within the age window (ts >= cutoff).
        append_audit_rows(&store, 6, 5_000);

        // max_rows=4, low_water=2: count(6) > max_rows, so K_cap = the
        // (6 - 2)-th oldest row = row_id 4. K_age is None (all within window).
        // K_target = K_cap = 4, which is inside the window — cap wins.
        let outcome = store.fed_audit_prune_batch(1_000, 4, 2, 10, None).unwrap();
        assert_eq!(outcome.deleted_rows, 4, "cap prunes down to low_water");
        assert_eq!(outcome.sealed_row_id, Some(4));
        assert!(outcome.target_exhausted);
        assert_eq!(store.audit_len().unwrap(), 2);
        let remaining = stored_audit_rows(&dir)
            .into_iter()
            .map(|row| row.row_id)
            .collect::<Vec<_>>();
        assert_eq!(
            remaining,
            vec![5, 6],
            "a completed cap drain must retain one contiguous suffix"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// T14 (age bounded, cap untripped): cap NOT tripped, a large age prefix ->
    /// every transaction <= batch_rows, repeated calls exhaust the prefix, and
    /// the chain is Intact throughout with intermediate seals on real rows.
    /// This is the r4 blocker regression: feeding K_target directly into one
    /// DELETE would delete the whole age prefix in one transaction.
    #[test]
    fn audit_prune_age_backlog_drains_in_bounded_batches_with_cap_untripped() {
        let dir = temp_dir("audit-prune-age-bounded");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        const BATCH: u64 = 5;
        const TOTAL: usize = 40;
        append_audit_rows(&store, TOTAL, 1_000);

        // max_rows well above TOTAL so the cap never trips; only age drives.
        let mut total_deleted = 0u64;
        let mut seals: Vec<i64> = Vec::new();
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, BATCH, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
            assert!(
                outcome.deleted_rows <= BATCH,
                "age-driven batch must be bounded"
            );
            seals.push(outcome.sealed_row_id.expect("real seal"));
            total_deleted += outcome.deleted_rows;
            // Every intermediate seal references a row that existed (just
            // deleted); verify stays Intact from the seal, or CheckpointOnly
            // once the table is emptied by the final batch.
            let state = store.verify_audit_chain().unwrap();
            assert!(
                state == AuditChainState::Intact || state == AuditChainState::CheckpointOnly,
                "chain must stay verifiable throughout (got {state:?})"
            );
        }
        assert_eq!(total_deleted, TOTAL as u64);
        assert_eq!(seals.len() as u64, TOTAL as u64 / BATCH);
        // Seals are strictly increasing (monotonic advance).
        for window in seals.windows(2) {
            assert!(window[1] > window[0], "seals advance monotonically");
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Monotonic-seal guard: a checkpoint already sealed at or past the computed
    /// K_batch makes the batch a stale duplicate -> no-op, nothing deleted.
    #[test]
    fn audit_prune_skips_a_stale_duplicate_batch_past_the_seal() {
        let dir = temp_dir("audit-prune-monotonic-seal");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        // Manually advance the seal to row_id 6 (the newest) — ahead of any
        // K_batch a fresh prune would compute.
        let newest = stored_audit_rows(&dir).last().unwrap().clone();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_audit_checkpoint
                        (id, sealed_row_id, sealed_row_hash, sealed_at_unix_ms, pruned_rows)
                     VALUES (1, ?1, ?2, ?3, ?4)",
                    rusqlite::params![newest.row_id, newest.row_hash.as_bytes(), 1_i64, 0_i64],
                )?;
                Ok(())
            })
            .unwrap();

        let outcome = store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        assert_eq!(outcome.deleted_rows, 0, "stale duplicate is a no-op");
        assert_eq!(outcome.sealed_row_id, None, "no-op does not touch the seal");
        assert_eq!(store.audit_len().unwrap(), 6, "nothing deleted");
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Full prune + append chains from the seal: age target covers everything ->
    /// drain to CheckpointOnly, then append_audit chains from the seal (Slice-1
    /// behavior stays green).
    #[test]
    fn audit_prune_full_then_append_chains_from_the_seal() {
        let dir = temp_dir("audit-prune-full-then-append");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 3, 1_000);

        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
        }
        assert_eq!(store.audit_len().unwrap(), 0);
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::CheckpointOnly
        );

        store.append_audit(&audit_event(10, 3_000)).unwrap();
        assert_eq!(
            store.verify_audit_chain().unwrap(),
            AuditChainState::Intact,
            "append after a full prune chains from the seal"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// NULL-tolerant max: age-only (cap none) and cap-only (age none) each prune
    /// correctly. With only one target present, K_target selects the non-NULL.
    #[test]
    fn audit_prune_null_tolerant_max_handles_age_only_and_cap_only() {
        // Age-only: all rows old, cap not tripped -> K_age set, K_cap None.
        let age_dir = temp_dir("audit-prune-age-only");
        {
            let store = FedStore::open(&descriptor(&age_dir)).unwrap();
            append_audit_rows(&store, 3, 1_000);
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 10, None)
                .unwrap();
            assert_eq!(outcome.deleted_rows, 3, "age-only prunes the prefix");
            assert_eq!(outcome.sealed_row_id, Some(3));
            assert_eq!(
                store.verify_audit_chain().unwrap(),
                AuditChainState::CheckpointOnly
            );
        }
        std::fs::remove_dir_all(age_dir).ok();

        // Cap-only: all rows within the age window, cap tripped -> K_cap set,
        // K_age None. Cap prunes into the window.
        let cap_dir = temp_dir("audit-prune-cap-only");
        {
            let store = FedStore::open(&descriptor(&cap_dir)).unwrap();
            append_audit_rows(&store, 5, 5_000);
            let outcome = store.fed_audit_prune_batch(1_000, 3, 1, 10, None).unwrap();
            assert_eq!(outcome.deleted_rows, 4, "cap-only prunes to low_water");
            assert_eq!(outcome.sealed_row_id, Some(4));
            assert_eq!(store.verify_audit_chain().unwrap(), AuditChainState::Intact);
        }
        std::fs::remove_dir_all(cap_dir).ok();
    }

    /// fed_audit_age_prefix_remains: the self-reschedule predicate reports an
    /// age-eligible prefix while one exists and false once the prefix is drained.
    #[test]
    fn audit_age_prefix_remains_predicate_tracks_the_age_prefix() {
        let dir = temp_dir("audit-prune-age-prefix-remains");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 6, 1_000);
        // cutoff=2000: rows 1..=6 (ts 1000..1005) are all age-eligible.
        assert!(
            store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "prefix remains before pruning"
        );

        // Drain two batches of 2.
        store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        store
            .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
            .unwrap();
        assert!(
            store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "prefix remains while age-eligible rows exist"
        );

        // Drain the rest.
        loop {
            let outcome = store
                .fed_audit_prune_batch(2_000, NO_CAP, 0, 2, None)
                .unwrap();
            if outcome.deleted_rows == 0 {
                break;
            }
        }
        assert!(
            !store.fed_audit_age_prefix_remains(2_000).unwrap(),
            "no prefix remains after exhaustion"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A zero batch_rows is rejected loudly rather than no-op'ing forever. In
    /// debug builds the debug_assert panics; in release the validated Err
    /// fires. Both paths reject the bad input.
    #[test]
    fn audit_prune_batch_rejects_zero_batch_rows() {
        let dir = temp_dir("audit-prune-zero-batch");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        append_audit_rows(&store, 2, 1_000);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.fed_audit_prune_batch(2_000, NO_CAP, 0, 0, None)
        }));
        if cfg!(debug_assertions) {
            assert!(result.is_err(), "debug build must panic on zero batch_rows");
        } else {
            let outcome = result.unwrap();
            assert!(
                outcome.is_err(),
                "release build must Err on zero batch_rows"
            );
        }
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    fn audit_event(seq: u64, ts: u64) -> AuditEvent {
        AuditEvent {
            ts_unix_ms: ts,
            peer_fingerprint: "fp".to_string(),
            incarnation: "inc".to_string(),
            seq,
            module: "m".to_string(),
            tool: "t".to_string(),
            decision: "allowed".to_string(),
            outcome: None,
            duration_ms: None,
            detail: None,
        }
    }

    fn legacy_test_peer() -> PublicKey {
        DeviceKeypair::generate().unwrap().public()
    }

    fn legacy_org_grant(
        membership: OrgMembership,
        org: Option<&str>,
        account: Option<&str>,
        membership_epoch: Option<u64>,
        grant_ref: Option<&str>,
        device_epoch: u64,
    ) -> RosterEntry {
        RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: 0,
            device_epoch,
            org: org.map(str::to_string),
            account: account.map(str::to_string),
            membership_epoch,
            grant_ref: grant_ref.map(str::to_string),
            session_assertion_anchor_ms: None,
            reenrollment_enrollment_id: None,
            resync_required: false,
            device_class: None,
        }
    }

    fn migratable_legacy_org_grant() -> RosterEntry {
        legacy_org_grant(
            OrgMembership::Suspended,
            Some("org"),
            Some("account"),
            Some(7),
            Some("epoch-push:7"),
            3,
        )
    }

    fn assert_classifier_refusal_with_control(entry: RosterEntry, reason: LegacyOrgGrantBlock) {
        assert_eq!(
            classify_legacy_orggrant(&migratable_legacy_org_grant()),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Suspended,
            },
            "the refusal control must retain the one migratable legacy shape"
        );
        assert_eq!(
            classify_legacy_orggrant(&entry),
            LegacyOrgGrantClassification::Blocks(reason)
        );
    }

    #[test]
    fn legacy_orggrant_classifier_admits_only_the_migratable_shape() {
        assert_eq!(
            classify_legacy_orggrant(&migratable_legacy_org_grant()),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Suspended,
            }
        );
        assert_eq!(
            classify_legacy_orggrant(&legacy_org_grant(
                OrgMembership::Tombstoned,
                Some("org"),
                Some("account"),
                Some(8),
                Some("epoch-push:8"),
                0,
            )),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Tombstoned,
            }
        );
        assert_eq!(
            classify_legacy_orggrant(&legacy_org_grant(
                OrgMembership::Dissolved,
                Some("org"),
                Some("account"),
                Some(9),
                Some("epoch-push:9"),
                0,
            )),
            LegacyOrgGrantClassification::Migratable {
                severity: AuthoritySeverity::Dissolved,
            }
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_member_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Member,
                Some("org"),
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::Member,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_missing_org_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                None,
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingOrg,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_missing_account_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                None,
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingAccount,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_missing_epoch_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                None,
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::MissingMembershipEpoch,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_missing_grant_ref_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(7),
                None,
                0,
            ),
            LegacyOrgGrantBlock::MissingGrantRef,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_foreign_grant_ref_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(7),
                Some("other:7"),
                0,
            ),
            LegacyOrgGrantBlock::GrantRefMismatch,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_invalid_identity_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some(""),
                Some("account"),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::InvalidOrg,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_invalid_account_with_a_restrictive_control() {
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some(""),
                Some(7),
                Some("epoch-push:7"),
                0,
            ),
            LegacyOrgGrantBlock::InvalidAccount,
        );
    }

    #[test]
    fn legacy_orggrant_classifier_blocks_out_of_range_epoch_with_a_restrictive_control() {
        let epoch = MAX_SAFE_INT + 1;
        assert_classifier_refusal_with_control(
            legacy_org_grant(
                OrgMembership::Suspended,
                Some("org"),
                Some("account"),
                Some(epoch),
                Some(&format!("epoch-push:{epoch}")),
                0,
            ),
            LegacyOrgGrantBlock::InvalidMembershipEpoch,
        );
    }

    #[test]
    fn migration_blocks_an_out_of_range_device_epoch_with_a_restrictive_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-device-control");
        control_store
            .roster_commit(legacy_test_peer(), migratable_legacy_org_grant())
            .unwrap();
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "a device epoch in the durable authority range must migrate"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-device-range");
        let peer = legacy_test_peer();
        store
            .roster_commit(
                peer,
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(7),
                    Some("epoch-push:7"),
                    MAX_SAFE_INT + 1,
                ),
            )
            .unwrap();
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an unrepresentable device epoch must block rather than truncate"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn migration_merges_consistent_rows_and_fails_conflicting_ones() {
        let (dir, store) = authority_store("authority-legacy-merge");
        let high_epoch_peer = legacy_test_peer();
        let lower_epoch_peer = legacy_test_peer();
        store
            .roster_commit(
                high_epoch_peer,
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    9,
                ),
            )
            .unwrap();
        // The lower epoch arrives last. This distinguishes max severity from a
        // last-write implementation while retaining the greater epoch.
        store
            .roster_commit(
                lower_epoch_peer,
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(5),
                    Some("epoch-push:5"),
                    5,
                ),
            )
            .unwrap();
        let outcome = store.migrate_legacy_authority(None, 1_000).unwrap();
        assert_eq!(outcome.account_standings, 1);
        assert_eq!(outcome.device_bindings, 2);
        let standing = store
            .authority_account_standing("org", "account")
            .unwrap()
            .unwrap();
        assert_eq!(standing.membership_epoch, 9);
        assert_eq!(standing.severity, AuthoritySeverity::Tombstoned);
        assert_eq!(standing.policy, None);
        assert_eq!(standing.provenance, None);
        let migrated_exposure_sets: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))
            })
            .unwrap();
        assert_eq!(
            migrated_exposure_sets, 0,
            "no-policy legacy migration must not synthesize an exposure set"
        );
        assert_eq!(standing.fenced_at_ms, Some(1_000));
        assert_eq!(standing.retain_until_ms, None);
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(0));
        assert_eq!(
            store
                .authority_device_binding(&high_epoch_peer.to_hex(), "account")
                .unwrap()
                .unwrap()
                .device_epoch,
            9
        );
        assert_eq!(
            store
                .authority_device_binding(&lower_epoch_peer.to_hex(), "account")
                .unwrap()
                .unwrap()
                .device_epoch,
            5
        );
        assert!(
            !store
                .migrate_legacy_authority(None, 2_000)
                .unwrap()
                .migrated
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();

        let (conflict_dir, conflict_store) = authority_store("authority-legacy-tied-conflict");
        conflict_store
            .roster_commit(
                legacy_test_peer(),
                legacy_org_grant(
                    OrgMembership::Suspended,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    0,
                ),
            )
            .unwrap();
        conflict_store
            .roster_commit(
                legacy_test_peer(),
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(9),
                    Some("epoch-push:9"),
                    0,
                ),
            )
            .unwrap();
        assert!(
            conflict_store
                .migrate_legacy_authority(None, 1_000)
                .is_err(),
            "equal maximum epochs with conflicting authority must block migration"
        );
        assert_eq!(
            conflict_store
                .authority_account_standing("org", "account")
                .unwrap(),
            None,
            "a failed merge must roll back every target row"
        );
        drop(conflict_store);
        std::fs::remove_dir_all(conflict_dir).ok();
    }

    /// See `F12-RETENTION-ANCHORS` in `docs/design/f12-authority-domains.md`.
    #[test]
    fn retention_anchors_hold_for_every_severity() {
        let (dir, store) = authority_store("authority-legacy-retention-anchors");
        for (membership, account, epoch) in [
            (OrgMembership::Suspended, "suspended", 1),
            (OrgMembership::Tombstoned, "tombstoned", 2),
            (OrgMembership::Dissolved, "dissolved", 3),
        ] {
            store
                .roster_commit(
                    legacy_test_peer(),
                    legacy_org_grant(
                        membership,
                        Some("org"),
                        Some(account),
                        Some(epoch),
                        Some(&format!("epoch-push:{epoch}")),
                        0,
                    ),
                )
                .unwrap();
        }
        // A value far behind the wall clock proves migration uses the supplied
        // durable anchor rather than silently repairing a rolled-back clock.
        store.migrate_legacy_authority(None, 17).unwrap();
        let suspended = store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .unwrap();
        assert_eq!(suspended.last_verified_ms, None);
        assert_eq!(suspended.fenced_at_ms, Some(17));
        assert_eq!(suspended.retain_until_ms, Some(17 + AUTHORITY_RETAIN_MS));
        for account in ["tombstoned", "dissolved"] {
            let permanent = store
                .authority_account_standing("org", account)
                .unwrap()
                .unwrap();
            assert_eq!(permanent.last_verified_ms, None);
            assert_eq!(permanent.fenced_at_ms, Some(17));
            assert_eq!(permanent.retain_until_ms, None);
        }
        let member = store
            .authority_write_account_standing(&authority_member_write(
                "member-org",
                "member",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        assert_eq!(member.last_verified_ms, Some(100));
        assert_eq!(member.fenced_at_ms, None);
        assert_eq!(member.retain_until_ms, Some(520));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// F12-CLASS-RETENTION: positive controls prove each reclaimable class is
    /// swept; negative controls prove each permanent class remains.
    #[test]
    fn authority_retention_sweep_covers_every_class() {
        let (dir, store) = authority_store("authority-retention-sweep-classes");
        let member = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "member",
                1,
                1,
                1,
                authority_policy("member"),
            ))
            .unwrap();
        let member_exposure_id = member.policy.as_ref().unwrap().exposure_id;
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "live-account",
                1,
                2,
                1,
                authority_policy_with_tool("live", "inventory", "list"),
            ))
            .unwrap();
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "suspended".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(200),
            })
            .unwrap();
        for (account, severity) in [
            ("tombstoned", AuthoritySeverity::Tombstoned),
            ("dissolved", AuthoritySeverity::Dissolved),
        ] {
            store
                .authority_fence_account(&AuthorityAccountFence {
                    org: "org".to_string(),
                    account: account.to_string(),
                    membership_epoch: 1,
                    authority_version: 1,
                    severity,
                    provenance: None,
                    fenced_at_ms: 100,
                    retain_until_ms: None,
                })
                .unwrap();
        }
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "expired-device".to_string(),
                account: "member".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 200,
            })
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "live-device".to_string(),
                account: "live-account".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 2_000,
            })
            .unwrap();
        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "local-org".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                authority_version_floor: 1,
                severity: AuthoritySeverity::Member,
                generation: 1,
                fenced_at_ms: None,
            })
            .unwrap();
        store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "latched-org".to_string(),
                observed_version: 1,
                required_floor: 2,
                latched_at_ms: 100,
            })
            .unwrap();
        store
            .authority_record_legacy_unattributed_fence(100)
            .unwrap();

        let commits_before_sweep = store.durable_transaction_commit_count();
        let result = store.authority_retention_sweep(1_000).unwrap();
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before_sweep + 1,
            "retention and exposure collection must commit once"
        );
        assert_eq!(result.account_standings_reclaimed, 2);
        assert_eq!(result.device_bindings_reclaimed, 1);
        assert_eq!(result.exposure_sets_collected, 1);
        assert!(store
            .authority_account_standing("org", "member")
            .unwrap()
            .is_none());
        assert!(store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .is_none());
        for account in ["tombstoned", "dissolved"] {
            assert!(store
                .authority_account_standing("org", account)
                .unwrap()
                .is_some());
        }
        assert!(store
            .authority_device_binding("expired-device", "member")
            .unwrap()
            .is_none());
        assert!(store
            .authority_device_binding("live-device", "live-account")
            .unwrap()
            .is_some());
        assert!(store
            .authority_account_standing("org", "live-account")
            .unwrap()
            .is_some());
        assert!(store.authority_local_org("local-org").unwrap().is_some());
        assert!(store
            .authority_regression_latch("latched-org")
            .unwrap()
            .is_some());
        assert!(store
            .authority_legacy_unattributed_fence()
            .unwrap()
            .is_some());
        assert!(store
            .authority_exposure_set(member_exposure_id)
            .unwrap()
            .is_none());
        assert_eq!(store.authority_org_floor("org").unwrap(), Some(2));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_retention_sweep_retains_on_clock_rollback() {
        let (dir, store) = authority_store("authority-retention-clock-rollback");
        store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "member",
                1,
                1,
                1,
                authority_policy("member"),
            ))
            .unwrap();
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "org".to_string(),
                account: "suspended".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(520),
            })
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "rollback-device".to_string(),
                account: "rollback".to_string(),
                device_epoch: 1,
                generation: 1,
                last_seen_ms: 100,
                retain_until_ms: 520,
            })
            .unwrap();
        let result = store.authority_retention_sweep(99).unwrap();
        assert_eq!(result, AuthorityRetentionResult::default());
        let before_horizon = store.authority_retention_sweep(300).unwrap();
        assert_eq!(before_horizon, AuthorityRetentionResult::default());
        assert!(store
            .authority_account_standing("org", "member")
            .unwrap()
            .is_some());
        assert!(store
            .authority_account_standing("org", "suspended")
            .unwrap()
            .is_some());
        assert!(store
            .authority_device_binding("rollback-device", "rollback")
            .unwrap()
            .is_some());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// The deadline is a consistency field, not the permanent-row marker.
    #[test]
    fn retention_disposition_reads_severity_not_null() {
        let (dir, store) = authority_store("authority-retention-corruption");
        store
            .store
            .with_conn(|conn| {
                conn.execute("PRAGMA ignore_check_constraints = ON", [])?;
                insert_account_standing(
                    conn,
                    "bad-suspended",
                    "suspended",
                    None,
                    None,
                    Some(100),
                    None,
                )?;
                insert_account_standing(
                    conn,
                    "bad-terminal",
                    "tombstoned",
                    None,
                    None,
                    Some(100),
                    Some(200),
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store.authority_retention_sweep(1_000).is_err());
        let rows: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM account_standing", [], |row| {
                    row.get(0)
                })
            })
            .unwrap();
        assert_eq!(
            rows, 2,
            "corrupt rows must be retained after a failed sweep"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// F12-GC-SAFE: a referenced set remains protected by the foreign key, while
    /// dropping its last reference collects it in that same write transaction.
    #[test]
    fn exposure_set_gc_never_drops_a_referenced_set() {
        let (dir, store) = authority_store("authority-exposure-gc");
        let first = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                1,
                1,
                authority_policy_with_tool("one", "inventory", "read"),
            ))
            .unwrap();
        let first_id = first.policy.as_ref().unwrap().exposure_id;
        let commits_before = store.durable_transaction_commit_count();
        let second = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                2,
                2,
                authority_policy_with_tool("two", "inventory", "write"),
            ))
            .unwrap();
        let second_id = second.policy.as_ref().unwrap().exposure_id;
        assert_ne!(first_id, second_id);
        assert_eq!(
            store.durable_transaction_commit_count(),
            commits_before + 1,
            "replacing the last reference and collecting it must commit once"
        );
        assert!(store.authority_exposure_set(first_id).unwrap().is_none());
        assert!(store.authority_exposure_set(second_id).unwrap().is_some());
        let delete_referenced = store
            .store
            .with_conn(|conn| conn.execute("DELETE FROM exposure_set WHERE id = ?1", [second_id]));
        assert!(
            delete_referenced.is_err(),
            "ON DELETE RESTRICT must protect references"
        );
        assert!(store.authority_exposure_set(second_id).unwrap().is_some());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_byte_budget_rolls_back_over_limit() {
        let (dir, store) = authority_store("authority-byte-budget");
        let current_bytes = store.store.with_conn(measure_authority_bytes).unwrap();
        store.set_authority_byte_limit_for_test(current_bytes + 1);
        let exposure = (0..256)
            .map(|index| ExposeEntry::Tool {
                module: format!("module-{index}-{}", "x".repeat(512)),
                tool: format!("tool-{index}-{}", "y".repeat(512)),
            })
            .collect();
        let mut write = authority_member_write(
            "org",
            "over-budget",
            1,
            1,
            1,
            AuthorityPolicyInput {
                role: "over-budget".to_string(),
                ceiling_tier: 3,
                ceiling_credential: AuthorityCeiling::Allowed,
                ceiling_financial: AuthorityCeiling::Ask,
                exposure,
            },
        );
        write.retain_until_ms = Some(520);
        assert!(store.authority_write_account_standing(&write).is_err());
        assert!(store
            .authority_account_standing("org", "over-budget")
            .unwrap()
            .is_none());
        let exposure_sets: i64 = store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM exposure_set", [], |row| row.get(0))
            })
            .unwrap();
        assert_eq!(
            exposure_sets, 0,
            "the candidate exposure must roll back with the row"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn budget_measurement_unavailable_fails_closed() {
        let (dir, store) = authority_store("authority-budget-probe");
        let result = store.store.with_conn(|conn| {
            probe_authority_byte_budget_from_source(conn, "dbstat_unavailable", MAX_AUTHORITY_BYTES)
        });
        assert!(
            result.is_err(),
            "an unavailable budget probe must not fall back"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_local_trust_row_never_becomes_org_authority() {
        let (dir, store) = authority_store("authority-legacy-local-trust");
        let local_peer = legacy_test_peer();
        let local_entry = store
            .roster_commit(local_peer, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        let remote_peer = legacy_test_peer();
        store
            .roster_commit(remote_peer, migratable_legacy_org_grant())
            .unwrap();
        let outcome = store
            .migrate_legacy_authority(Some(local_peer), 100)
            .unwrap();
        assert_eq!(outcome.local_org_authorities, 0);
        assert_eq!(store.roster_entry(local_peer).unwrap(), Some(local_entry));
        assert_eq!(store.authority_local_org("org").unwrap(), None);
        assert!(
            store
                .authority_account_standing("org", "account")
                .unwrap()
                .is_some(),
            "the remote restrictive control must still migrate"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();

        let (member_dir, member_store) = authority_store("authority-legacy-local-member");
        let member_peer = legacy_test_peer();
        member_store
            .roster_commit(
                member_peer,
                legacy_org_grant(
                    OrgMembership::Member,
                    Some("org"),
                    Some("account"),
                    Some(1),
                    Some("epoch-push:1"),
                    0,
                ),
            )
            .unwrap();
        member_store
            .roster_commit(legacy_test_peer(), migratable_legacy_org_grant())
            .unwrap();
        assert!(
            member_store
                .migrate_legacy_authority(Some(member_peer), 100)
                .is_err(),
            "an OrgGrant(Member) local row blocks rather than inventing local authority"
        );
        assert_eq!(member_store.authority_local_org("org").unwrap(), None);
        drop(member_store);
        std::fs::remove_dir_all(member_dir).ok();
    }

    #[test]
    fn legacy_tombstoned_local_row_records_the_unattributed_fence() {
        let (dir, store) = authority_store("authority-legacy-sentinel");
        let local_peer = legacy_test_peer();
        store
            .roster_commit(
                local_peer,
                legacy_org_grant(
                    OrgMembership::Tombstoned,
                    Some("org"),
                    Some("account"),
                    Some(1),
                    Some("epoch-push:1"),
                    0,
                ),
            )
            .unwrap();
        let outcome = store
            .migrate_legacy_authority(Some(local_peer), 55)
            .unwrap();
        assert!(outcome.legacy_unattributed_fence);
        assert_eq!(
            store.authority_legacy_unattributed_fence().unwrap(),
            Some(55)
        );
        drop(store);
        let reopened = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(
            reopened.authority_legacy_unattributed_fence().unwrap(),
            Some(55),
            "the legacy sentinel remains durable across restart"
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).ok();
    }

    fn write_legacy_exposure_for_test(store: &FedStore, peer: PublicKey, exposure_json: &str) {
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_exposure
                        (peer_pubkey_hex, org_grant_exposure, exposure_provenance,
                         exposure_generation, authority_generation)
                     VALUES (?1, ?2, 'org_grant', 0, 0)",
                    rusqlite::params![peer.to_hex(), exposure_json],
                )?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn exposure_preflight_rejects_invalid_entry_shape_with_a_clean_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-exposure-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(
            &control_store,
            control_peer,
            r#"[{"module":"inventory","tool":"read"}]"#,
        );
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "a complete non-duplicate exposure entry must pass preflight"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-shape");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&store, peer, r#"[{"module":"bad module","tool":"read"}]"#);
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an entry whose identifier parser rejects must block migration"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn exposure_preflight_rejects_duplicates_with_a_clean_control() {
        let (control_dir, control_store) = authority_store("authority-legacy-duplicate-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&control_store, control_peer, "[]");
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated,
            "an empty, clean exposure set must pass preflight"
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-duplicate");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(
            &store,
            peer,
            r#"[{"module":"inventory","tool":"read"},{"module":"inventory","tool":"read"}]"#,
        );
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "duplicate exposure entries must block rather than being deduplicated"
        );
        assert_eq!(
            store.authority_account_standing("org", "account").unwrap(),
            None
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn exposure_preflight_rejects_over_limit_entries_with_a_clean_control() {
        let (control_dir, control_store) =
            authority_store("authority-legacy-exposure-limit-control");
        let control_peer = legacy_test_peer();
        control_store
            .roster_commit(control_peer, migratable_legacy_org_grant())
            .unwrap();
        write_legacy_exposure_for_test(&control_store, control_peer, "[]");
        assert!(
            control_store
                .migrate_legacy_authority(None, 1)
                .unwrap()
                .migrated
        );
        drop(control_store);
        std::fs::remove_dir_all(control_dir).ok();

        let (dir, store) = authority_store("authority-legacy-exposure-limit");
        let peer = legacy_test_peer();
        store
            .roster_commit(peer, migratable_legacy_org_grant())
            .unwrap();
        let entries = (0..257)
            .map(
                |index| serde_json::json!({"module": "inventory", "tool": format!("read-{index}")}),
            )
            .collect::<Vec<_>>();
        write_legacy_exposure_for_test(&store, peer, &serde_json::to_string(&entries).unwrap());
        assert!(
            store.migrate_legacy_authority(None, 1).is_err(),
            "an over-limit set must block even though every individual entry is shaped correctly"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn migration_reconstruction_checks_only_policy_bearing_rows() {
        let (dir, store) = authority_store("authority-migration-reconstruction");
        store
            .authority_fence_account(&AuthorityAccountFence {
                org: "fence-org".to_string(),
                account: "fence-account".to_string(),
                membership_epoch: 1,
                authority_version: 1,
                severity: AuthoritySeverity::Suspended,
                provenance: None,
                fenced_at_ms: 100,
                retain_until_ms: Some(520),
            })
            .unwrap();
        store
            .authority_write_account_standing(&authority_member_write(
                "policy-org",
                "policy-account",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        with_write_transaction(&store, verify_authority_migration_reconstruction_tx).unwrap();
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE account_standing SET payload_hash = zeroblob(32)
                     WHERE org = 'policy-org' AND account = 'policy-account'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "a policy-bearing row must re-derive its durable payload hash"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn migration_reconstruction_rejects_exposure_hash_and_floor_mismatches() {
        let (dir, store) = authority_store("authority-migration-reconstruction-corruption");
        let standing = store
            .authority_write_account_standing(&authority_member_write(
                "policy-org",
                "policy-account",
                1,
                1,
                0,
                authority_policy("operator"),
            ))
            .unwrap();
        with_write_transaction(&store, verify_authority_migration_reconstruction_tx).unwrap();
        let exposure_id = standing.policy.unwrap().exposure_id;
        let original_canonical_bytes = store
            .authority_exposure_set(exposure_id)
            .unwrap()
            .unwrap()
            .canonical_bytes;
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE exposure_set SET payload = x'' WHERE id = ?1",
                    [exposure_id],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "a policy exposure hash must cover its canonical bytes"
        );
        store
            .store
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE exposure_set SET payload = ?2 WHERE id = ?1",
                    rusqlite::params![exposure_id, original_canonical_bytes],
                )?;
                conn.execute(
                    "UPDATE org_authority_floor SET max_floor = 0 WHERE org = 'policy-org'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            with_write_transaction(&store, verify_authority_migration_reconstruction_tx).is_err(),
            "the durable org floor must equal the recomputed account maximum"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_boot_snapshot_reads_every_runtime_axis_and_boot_guard() {
        let (dir, store) = authority_store("authority-boot-snapshot");
        let account = store
            .authority_write_account_standing(&authority_member_write(
                "org",
                "account",
                1,
                7,
                11,
                authority_policy("member"),
            ))
            .unwrap();
        store
            .authority_write_device_binding(&AuthorityDeviceBinding {
                peer_static: "peer-static".to_string(),
                account: "account".to_string(),
                device_epoch: 3,
                generation: 13,
                last_seen_ms: 100,
                retain_until_ms: 200,
            })
            .unwrap();
        store
            .authority_write_local_org(&AuthorityLocalOrg {
                org: "org".to_string(),
                membership_epoch: 1,
                authority_version: 9,
                authority_version_floor: 9,
                severity: AuthoritySeverity::Member,
                generation: 17,
                fenced_at_ms: None,
            })
            .unwrap();
        let regression = store
            .authority_latch_regression(&AuthorityRegressionLatch {
                org: "regressed-org".to_string(),
                observed_version: 4,
                required_floor: 5,
                latched_at_ms: 101,
            })
            .unwrap();
        store
            .authority_record_legacy_unattributed_fence(102)
            .unwrap();

        let snapshot = store.authority_boot_snapshot().unwrap();
        assert_eq!(
            snapshot.accounts,
            vec![AuthorityBootAccount {
                org: "org".to_string(),
                account: "account".to_string(),
                conflict_at_version: None,
                severity: AuthoritySeverity::Member,
                generation: 11,
            }]
        );
        assert_eq!(snapshot.devices.len(), 1);
        assert_eq!(snapshot.devices[0].generation, 13);
        assert_eq!(snapshot.local_orgs.len(), 1);
        assert_eq!(snapshot.local_orgs[0].generation, 17);
        assert!(snapshot
            .org_floors
            .contains(&("org".to_string(), account.authority_version_floor.max(9))));
        assert_eq!(snapshot.regressions, vec![regression]);
        assert_eq!(snapshot.legacy_unattributed_fence, Some(102));

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_boot_snapshot_rejects_each_invalid_runtime_key_with_positive_control() {
        let (dir, store) = authority_store("authority-boot-invalid-keys");
        assert_eq!(
            store.authority_boot_snapshot().unwrap(),
            AuthorityBootSnapshot {
                accounts: Vec::new(),
                devices: Vec::new(),
                local_orgs: Vec::new(),
                org_floors: Vec::new(),
                regressions: Vec::new(),
                legacy_unattributed_fence: None,
            }
        );
        let clean_authority = crate::runtime::AuthorityDomains::reconstruct(&store);
        assert_eq!(
            clean_authority.boot_status(),
            crate::runtime::AuthorityBootStatus::Ready
        );
        let cases = [
            (
                "INSERT INTO account_standing
                    (org, account, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms, retain_until_ms)
                 VALUES ('', 'account', 0, 0, 0, 'suspended', 0, 1, 2)",
                "DELETE FROM account_standing",
                "account_standing.org",
            ),
            (
                "INSERT INTO account_standing
                    (org, account, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms, retain_until_ms)
                 VALUES ('org', '', 0, 0, 0, 'suspended', 0, 1, 2)",
                "DELETE FROM account_standing",
                "account_standing.account",
            ),
            (
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES ('', 'account', 0, 0, 0, 1)",
                "DELETE FROM device_binding",
                "device_binding.peer_static",
            ),
            (
                "INSERT INTO device_binding
                    (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                 VALUES ('peer', '', 0, 0, 0, 1)",
                "DELETE FROM device_binding",
                "device_binding.account",
            ),
            (
                "INSERT INTO local_org_authority
                    (org, membership_epoch, authority_version, authority_version_floor,
                     severity, generation, fenced_at_ms)
                 VALUES ('', 0, 0, 0, 'suspended', 0, 1)",
                "DELETE FROM local_org_authority",
                "local_org_authority.org",
            ),
            (
                "INSERT INTO org_authority_floor (org, max_floor) VALUES ('', 0)",
                "DELETE FROM org_authority_floor",
                "org_authority_floor.org",
            ),
            (
                "INSERT INTO org_authority_regression
                    (org, observed_version, required_floor, latched_at_ms)
                 VALUES ('', 0, 1, 1)",
                "DELETE FROM org_authority_regression",
                "org_authority_regression.org",
            ),
        ];
        for (insert, delete, field) in cases {
            store
                .store
                .with_conn(|conn| {
                    conn.execute(insert, [])?;
                    Ok(())
                })
                .unwrap();
            let error = store
                .authority_boot_snapshot()
                .expect_err("an invalid authority key must fail boot reconstruction");
            assert!(
                error.to_string().contains(field),
                "wrong invalid-key error for {field}: {error}"
            );
            let authority = crate::runtime::AuthorityDomains::reconstruct(&store);
            assert!(matches!(
                authority.boot_status(),
                crate::runtime::AuthorityBootStatus::Failed(_)
            ));
            assert!(authority.snapshot("org", "account", "peer").is_none());
            store
                .store
                .with_conn(|conn| {
                    conn.execute(delete, [])?;
                    Ok(())
                })
                .unwrap();
        }

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn wan_reachability_verdict_round_trip_preserves_distinct_columns() {
        let dir = temp_dir("wan-reachability-verdict-round-trip");
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        let expected = WanReachabilityVerdictRow {
            fingerprint: [0x31; 32],
            verdict: WanReachabilityVerdict::UnreachableFromProbeVantage,
            observed_ip: "203.0.113.47".to_string(),
            port: 41_237,
            verified_unix_ms: 1_789_123_456_701,
            expires_unix_ms: 1_789_209_856_799,
        };

        store.wan_upsert_reachability_verdict(&expected).unwrap();
        assert_eq!(
            store
                .wan_reachability_verdict(&expected.fingerprint)
                .unwrap(),
            Some(expected.clone())
        );

        let replacement = WanReachabilityVerdictRow {
            verdict: WanReachabilityVerdict::Reachable,
            observed_ip: "198.51.100.29".to_string(),
            port: 52_019,
            verified_unix_ms: 1_789_123_499_003,
            expires_unix_ms: 1_789_123_499_007,
            ..expected
        };
        store.wan_upsert_reachability_verdict(&replacement).unwrap();
        assert_eq!(
            store
                .wan_reachability_verdict(&replacement.fingerprint)
                .unwrap(),
            Some(replacement)
        );

        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn authority_store_refuses_an_over_limit_boot_population_without_truncating() {
        let (dir, raw_store) = v26_schema_store("authority-boot-row-bound");
        raw_store
            .with_conn(|conn| {
                conn.execute_batch(
                    "WITH RECURSIVE rows(value) AS (
                         VALUES(0)
                         UNION ALL
                         SELECT value + 1 FROM rows WHERE value < 100000
                     )
                     INSERT INTO device_binding
                         (peer_static, account, device_epoch, generation, last_seen_ms, retain_until_ms)
                     SELECT printf('peer-%06d', value), 'account', 0, 0, 0, 1 FROM rows;",
                )?;
                Ok(())
            })
            .unwrap();
        let snapshot_error = raw_store
            .with_conn(authority_boot_snapshot_conn)
            .expect_err("the boot snapshot must refuse rather than truncate");
        assert!(
            snapshot_error
                .to_string()
                .contains("device_binding has 100001 rows"),
            "unexpected snapshot-bound error: {snapshot_error}"
        );
        drop(raw_store);

        let error = FedStore::open(&descriptor(&dir))
            .err()
            .expect("an over-limit authority population must fail store open");
        assert!(
            error.to_string().contains("device_binding has 100001 rows"),
            "unexpected boot-bound error: {error}"
        );
        std::fs::remove_dir_all(dir).ok();
    }
}
