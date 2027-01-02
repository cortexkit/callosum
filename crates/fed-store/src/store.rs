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
//! - **audit log** (fed-wire §8.4): hash-chained individual events plus minute
//!   summaries of successful pure reads, never arguments or results.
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

#[cfg(any(test, feature = "fault-hooks"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::roster::{DeviceClass, LocalTrust, OrgMembership, Provenance, RosterEntry};
use cortexkit_store::{
    open_sqlite, HarmlessStep, MarkedChain, MarkedOutcome, Migration, SqliteStore,
    StorageDescriptor, StoreError,
};
use fed_core::time::now_ms as now_unix_ms;
use fed_core::{
    authority_digest::{
        digest_authority_payload, digest_authority_payload_from_exposure_hash, digest_exposure_set,
        AuthorityPayload, Digest, ExposureSetDigest,
    },
    frame::{
        EffectRef, HelloAnnouncement, HubChoice, KeyRecord, VersionedKey, KEY_RECORD_MAX_KINDS,
    },
    identity::PublicKey,
    profile::{parse_federation_exposure, ExposeEntry, DEFAULT_MAX_BODY_BYTES},
    rdv::{Candidate, DecimalString, LocalTombstoneRecord, A4_TTL_MS, ASSERTION_TTL_MS},
    strict_json::MAX_SAFE_INT,
};
use rusqlite::{OptionalExtension, TransactionBehavior};
use subc_protocol::MachineId;

#[path = "store/pairing.rs"]
mod pairing;
pub use pairing::*;
pub use pairing::{qr_cli_confirm_managed, qr_cli_open_managed, QrConfirmation};

#[path = "store/cpair.rs"]
mod cpair;
pub use cpair::CpairHold;
pub use cpair::{
    CpairGrantOutcome, CpairMachineHolder, CpairOpenRefusal, CpairState, CpairWindow, OldDevice,
    PairingAllows, GRANT_WITHDRAWN, MACHINE_ALREADY_PAIRED,
};

#[path = "store/own_app_key.rs"]
mod own_app_key;
#[path = "store/remote_pair.rs"]
mod remote_pair;
pub use own_app_key::{OwnAppAnnouncements, OwnAppKey};
#[cfg(any(test, feature = "fault-hooks"))]
pub use remote_pair::{fixture as remote_pair_fixture, RemotePairProfile};
pub use remote_pair::{
    RemotePairDevice, RemotePairGrant, RemotePairOpen, RemotePairPermission, RemotePairWindow,
};

#[path = "store/introduce.rs"]
mod introduce;
pub use introduce::{
    IntroducedBy, IntroducedMachine, IntroducerKind, IntroductionQuestion, Made, MadeEnd, MadeSide,
    MakeRefusal, PhoneIntroductionError, QuestionAnswer, ReceivedId,
};

#[cfg(any(test, feature = "fault-hooks"))]
pub use introduce::fixture as introduce_test_support;

#[path = "store/computer_add.rs"]
mod computer_add;
#[path = "store/computer_approvals.rs"]
mod computer_approvals;
mod new_computer_join;
pub use computer_add::{ComputerAddAttempt, ComputerAddJournal};
pub use computer_approvals::{
    ApprovalAcceptance, ApprovalDevice, ApprovalDeviceClass, ApprovalPhoneProof, ApprovalReason,
    ApprovalSource, ApprovalState, ComputerApproval, ComputerApprovalRow, SaveApproval,
    SaveStatement,
};
pub use new_computer_join::{NewComputerGuess, NewComputerJoin, NewComputerJoinSaved};

#[path = "store/phone_management.rs"]
mod phone_management;
pub use phone_management::{
    ApprovalCapability, CurrentDevicePairing, CurrentPhoneStatus, PhoneApprovalKeyStatus,
    PhoneManagementDevice, PhoneManagementSnapshot, PhonePageSnapshot,
};

#[path = "store/phone_retirement.rs"]
mod phone_retirement;
pub use phone_retirement::{
    phone_unpair_approval_statement, PhoneRetirementError, PhoneUnpairApproval,
};

#[path = "store/sharing.rs"]
mod sharing;
pub use sharing::{SharingApprovals, SharingWrite};

#[path = "store/device_access.rs"]
mod device_access;
pub use device_access::{DeviceAccessChoices, DeviceAccessEdit, DeviceAccessWrite};

#[path = "store/hub.rs"]
mod hub;
pub use hub::{
    hub_cli_chosen_fingerprint, hub_cli_has_paired_computer, kept_store_own_hub,
    kept_store_was_own_hub,
};
mod kept_store;
pub use kept_store::{kept_enrollment_name, latest_kept_folder, valid_kept_folder_name};

#[path = "store/hub_leave.rs"]
mod hub_leave;
pub use hub_leave::{
    HubLeaveBegin, HubLeaveCommit, HubLeaveIntent, HubLeaveStatus, HubLeaveTarget,
    HubLeaveTargetRead, HubMoveTurn, OwnListsLeavePlan,
};

#[path = "store/hub_local.rs"]
mod hub_local;
pub use hub_local::{
    DetachedHubRole, EffectiveHubChoice, EffectiveHubRole, HubHelloAttempt, HubHelloAttempts,
    HubHelloSnapshot, PendingHubLeave,
};

#[path = "store/hub_move.rs"]
mod hub_move;
pub use hub_move::{
    AccountHubMove, AccountHubMoveIssue, HubMoveHold, HubMoveNotification, HubMovePlan,
    HubMoveRecovery, HubMoveRefinement, HubMoveTarget, HubMoveWrite, PendingHubMove,
};

#[path = "store/consent_key.rs"]
mod consent_key;
pub use consent_key::{
    pairing_id, presence_cli_device_can_approve, ApprovalKeyFleet, ApprovalKeyIdentity,
    ApproverDevice, ApproverSnapshot, ConsentKeyRegistration, LocalApprovalKey,
    LocalKeyRegistration, PhoneKeyRegistration, PresenceCandidate, PresenceDevice,
};
pub(crate) use consent_key::{KeyCertificates, KeyLoss, LostApprovalKey};

#[path = "store/app_version.rs"]
mod app_version;
pub(crate) use app_version::SeenAppVersion;

#[path = "store/tap_key.rs"]
mod tap_key;
pub use tap_key::{TapKey, TapKeyRefusal, TapKeyRegistration};

#[path = "store/android_proof.rs"]
mod android_proof;
pub(crate) use android_proof::ProofChange;

#[path = "store/enrollment.rs"]
mod enrollment;
pub(crate) use enrollment::PAIRINGS_BEFORE_REJOIN;
pub use enrollment::{
    enrollment_cli_account_binding, identity_cli_public_key, identity_cli_signing_key,
};
pub use enrollment::{OwnRemoval, DELETED_ACCOUNT, REMOVED_FROM_ACCOUNT};

#[path = "store/removal_other.rs"]
pub mod removal_other;

#[path = "store/replacement.rs"]
mod replacement;
pub use replacement::{
    replacement_id, KeepReplacement, NewReplacement, Replacement, ReplacementState,
};

#[path = "store/repair.rs"]
pub mod repair;
mod store_health;
pub use store_health::{
    clear_damage_notice, has_damage_notice, write_startup_damage_notice, StoreCheck,
};

#[path = "store/shared_permissions.rs"]
mod shared_permissions;
pub use shared_permissions::CATCHING_UP_AFTER_RETURN;
pub use shared_permissions::{AccountMove, AccountMoveResult, FormerDevices, ReturnWait};
pub use shared_permissions::{ConnectedHub, HubOwner, ReturnDecision, SharedStanding};
pub(crate) use shared_permissions::{DEVICE_LIST_IS_WHOLE, OUTSIDE_SHARED_PERMISSIONS};

#[path = "store/unpaired_devices.rs"]
mod unpaired_devices;
#[path = "store/waiting_notices.rs"]
mod waiting_notices;

/// Counter block size: one durable write per 1024 mints.
const BLOCK: u64 = 1024;

/// Schema version compiled into this binary: the version of the last
/// migration, which is the number the store's schema ledger records once every
/// migration has run. Not the migration count, which agrees only while the
/// versions are dense.
pub const STORE_SCHEMA_VERSION: usize = MIGRATIONS[MIGRATIONS.len() - 1].version as usize;

/// The migration that a program has to know to use a store that this one has migrated. The
/// release manifest names it, and `ck upgrade` copies the store when it rises.
pub fn store_schema_needed() -> u32 {
    CHAIN.needed()
}

/// Compare a store with this program's migrations, on any connection and without a change.
pub fn check_store_schema(conn: &rusqlite::Connection) -> Result<MarkedOutcome, StoreError> {
    CHAIN.check(conn, "fed")
}

/// Recorded origin bodies remain available for at least this long before compaction.
pub const BODY_RETENTION_FLOOR_MS: u64 = 3_600_000;

/// Logical body bytes compacted in one transaction under normal operation.
const SEND_LOG_COMPACTION_BATCH_BYTES: u64 = DEFAULT_MAX_BODY_BYTES;

/// The schema version whose migration renamed the stored device class `mac`
/// to `computer`. A trust document exported below it may still carry `mac`.
const DEVICE_CLASS_COMPUTER_SCHEMA: u32 = 49;

/// The schema that adds the share-session once-only record (`share_calls`)
/// and its per-device prune floor (`share_prune_boundary`).
const SHARE_SESSIONS_SCHEMA: u32 = 50;
const HUB_JOINED_SCHEMA: u32 = 76;
const DECLARED_OPERATION_OFF_SCHEMA: u32 = 79;
const DEVICE_ACCESS_SCHEMA: u32 = 81;
const PAIRED_DEVICE_SCHEMA: u32 = 82;
const APPROVAL_KEY_REMOVALS_SCHEMA: u32 = 96;
const FLEET_CARRIER_SCHEMA: u32 = 97;
const FLEET_RECORD_KEYS_SEEN_SCHEMA: u32 = 102;
const ANDROID_PROOF_SCHEMA: u32 = 103;
const ANDROID_APPROVAL_KEY_SCHEMA: u32 = 104;
const PEER_ACCOUNT_SCHEMA: u32 = 105;
const GONE_DEVICE_SCHEMA: u32 = 106;
const WAITING_CARD_SCHEMA: u32 = 107;
const TAP_KEY_SCHEMA: u32 = 108;
const FLEET_DENY_SCHEMA: u32 = 109;
const INTRODUCTIONS_SCHEMA: u32 = 110;
const HUB_AFTER_PAIRING_SCHEMA: u32 = 111;
const APP_VERSIONS_SCHEMA: u32 = 112;
const OUTSIDE_SHARED_PERMISSIONS_SCHEMA: u32 = 113;
const FLEET_REMOVALS_SCHEMA: u32 = 114;
const FLEET_REVOKE_REFUSED_SCHEMA: u32 = 115;
const UNPAIRED_COMPUTERS_SCHEMA: u32 = 116;
const REPLACEMENT_SCHEMA: u32 = 117;
const FIRST_MARKED_SCHEMA: u32 = 118;
const SAME_KEY_REPLACEMENT_SCHEMA: u32 = 119;
const UNPAIRED_DEVICES_SCHEMA: u32 = 120;
const DIRECT_PHONE_PAIRINGS_SCHEMA: u32 = 121;
const HUB_MOVE_PENDING_SCHEMA: u32 = 122;
const HUB_LOCAL_STATE_SCHEMA: u32 = 123;
const TOMBSTONE_SELF_SCHEMA: u32 = 124;
const PERMISSION_RECOVERY_SCHEMA: u32 = 125;
const REMOVAL_OTHER_SCHEMA: u32 = 126;
const KEPT_SETTINGS_SCHEMA: u32 = 127;
const OWN_APP_KEYS_SCHEMA: u32 = 128;
const FLEET_SEEN_SIGNER_SCHEMA: u32 = 129;
const COMPUTER_APPROVALS_SCHEMA: u32 = 130;
const NEW_COMPUTER_JOIN_SCHEMA: u32 = 131;
const COMPUTER_ADD_SCHEMA: u32 = 132;
const WAITING_INTRODUCTIONS_SCHEMA: u32 = 133;
const INTRODUCTION_ADDED_SCHEMA: u32 = 134;
const HUB_OWN_LISTS_SCHEMA: u32 = 135;
const APPROVAL_KEY_VOUCHER_BACKFILL: &str = "consent_keys_voucher_from_audit";
const PAIRED_JOINS_ACKNOWLEDGED_MARKER: &str = "join_notices_of_paired_devices_acknowledged";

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
pub const ROSTER_RETIREMENTS_JOURNAL: &str = "roster-retirements.jsonl";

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

// A trust export carries only the tables listed here. The backend's
// cortexkit_owner row belongs to the local database, not to the restored trust.
const TRUST_TABLES: &[TrustTableSpec] = &[
    // The account's public signing pin authenticates roster updates, so its
    // account binding must travel with it. Tombstones use rdv_tombstones below.
    // Legacy join/ack lists are already superseded
    // by device_joined_notices and device_join_ack_outbox, so are not copied.
    TrustTableSpec {
        name: "fed_enrollment_state",
        columns: &["name", "value_json"],
        order_by: "name",
    },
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
            "attest_public_key",
            "attest_counter",
            "build_class",
            // The restored store has forgotten the list that said so.
            "gone_from_account",
        ],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "hub_joined",
        columns: &["peer_key_hex"],
        order_by: "peer_key_hex",
    },
    // Restore the removal history, including keys known before removal so
    // their revokes still verify. Active registrations are not restored.
    TrustTableSpec {
        name: "approval_key_removals",
        columns: &["fingerprint", "removed_ms", "public_key"],
        order_by: "fingerprint",
    },
    // The same for the second keys of devices.
    TrustTableSpec {
        name: "tap_key_removals",
        columns: &["fingerprint", "removed_ms", "public_key"],
        order_by: "fingerprint",
    },
    // The same for computers: a restored store must still verify the removals
    // of computers that left before the backup, and nobody announces their
    // keys again.
    TrustTableSpec {
        name: "fleet_record_keys_seen",
        columns: &["machine_id", "public_key", "learned_ms"],
        order_by: "machine_id, public_key",
    },
    // Switch approvals are local trust, not session state. Restoring them must
    // preserve snapshot approvals, all-declared vault approvals and explicit off.
    // Listed after the roster they belong to.
    TrustTableSpec {
        name: "peer_sharing",
        columns: &[
            "peer_pubkey_hex",
            "module",
            "share",
            "approved_operations",
            "approved_digest",
            "approval_kind",
        ],
        order_by: "peer_pubkey_hex, module, share",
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
            "removal_binding",
            "removal_self",
        ],
        order_by: "row_id",
    },
    // The two tables above hold numbers that only their own account's service can compare.
    TrustTableSpec {
        name: "rdv_peer_accounts",
        columns: &["peer_pubkey_hex", "binding"],
        order_by: "peer_pubkey_hex",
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
    TrustTableSpec {
        name: "device_access_choices",
        columns: &["peer_pubkey_hex", "pairing_id", "position", "choice"],
        order_by: "peer_pubkey_hex, pairing_id, position",
    },
    TrustTableSpec {
        name: "device_access_revisions",
        columns: &["peer_pubkey_hex", "revision"],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "permission_groups",
        columns: &["name", "expose", "share_operations"],
        order_by: "name",
    },
    TrustTableSpec {
        name: "paired_devices",
        columns: &[
            "public_key_hex",
            "name",
            "address",
            "bind_session",
            "permission_group",
        ],
        order_by: "public_key_hex",
    },
    TrustTableSpec {
        name: "remote_pair_groups",
        columns: &["class", "permission_group"],
        order_by: "class",
    },
    TrustTableSpec {
        name: "remote_pair_permissions",
        columns: &[
            "peer_pubkey_hex",
            "pairing_generation",
            "phone",
            "app",
            "computer",
            "one_app",
            "one_app_without_hold",
        ],
        order_by: "peer_pubkey_hex",
    },
    TrustTableSpec {
        name: "remote_pair_grants",
        columns: &[
            "peer_pubkey_hex",
            "pairing_generation",
            "confirmer",
            "vault_held",
        ],
        order_by: "peer_pubkey_hex",
    },
    // A computer that somebody here unpaired or refused must not come back
    // without a question after a restore.
    TrustTableSpec {
        name: "introduction_marks",
        columns: &["device_key", "marked_ms"],
        order_by: "device_key",
    },
    // Without these rows, a restore would show a computer that came through
    // another one as paired by a person.
    TrustTableSpec {
        name: "introduced_computers",
        columns: &[
            "peer_pubkey_hex",
            "pairing_generation",
            "introducer_key",
            "introducer_pairing_id",
            "introducer_name",
            "introduction_id",
            "machine_proven",
        ],
        order_by: "peer_pubkey_hex",
    },
];

const NEVER_RESTORE_TABLES: &[&str] = &[
    "dedup_ledger",
    "send_log",
    "ledger_meta",
    "ledger_confirmed_ranges",
    "ledger_peer_usage",
    "share_calls",
    "share_prune_boundary",
    "fed_counters",
    "fed_audit",
    "fed_audit_checkpoint",
    "fed_audit_age_cutoff",
    "fed_audit_breaks",
];

const DERIVED_TABLES: &[&str] = &[
    // Store-owned identity and counters are initialized on the destination.
    "fed_identity",
    "ceremony_sequence",
    "fed_roster_revision",
    "rdv_tombstone_summary",
    "rdv_tombstone_revision",
    "device_configuration_state",
    "sqlite_sequence",
    // Whether this computer was replaced belongs to this computer alone. A trust
    // import brings another computer's pairings, and must neither carry nor clear it.
    "replacements",
    // These records describe this computer's role and holds on its own ENTO.
    "hub_local_state",
    "hub_leave_intent",
    "hub_detachment",
    "hub_local_pin",
    "hub_move_pending",
    "hub_move_binding",
    // Recovery obligations and evidence belong to this installation, not its pairings.
    "permission_recovery_schema",
    "permission_recovery_incidents",
    "permission_recovery_starts",
    "permission_recovery_pages",
    "permission_recovery_receipts",
    "permission_recovery_containers",
    "permission_recovery_done",
    "permission_recovery_overrides",
    "permission_recovery_holds",
    "permission_recovery_guards",
    "permission_recovery_acks",
    "permission_recovery_intents",
    "permission_recovery_skips",
    "permission_recovery_skip_overflow",
    "permission_recovery_conflicts",
    "permission_recovery_conflict_overflow",
    "permission_recovery_debts",
    "permission_recovery_questions",
    // Removal decisions belong to this computer's account and vault, not its imported trust.
    "device_removal_other_operations",
];

const EPHEMERAL_TABLES: &[&str] = &[
    // Learned from paired computers again after a trust import.
    "hub",
    "hub_peer_choices",
    // Catalogs are local observations, not pairing authority restored by import.
    "peer_catalogs",
    "federated_scope_epochs",
    "peer_keys",
    "peer_facts",
    // Ceremony evidence is local observation, never restored trust authority.
    "cpair_peer_evidence",
    "direct_phone_pairings",
    "cpair_windows",
    "remote_pair_windows",
    "remote_pair_opens",
    "remote_pair_receipts",
    "remote_pair_profile_commits",
    // Unfinished introductions name pairings of the store that made them.
    "introductions_made",
    "introductions_received",
    "introduction_questions",
    // An approval belongs to the account and pairings of the receiving store.
    "computer_approvals",
    "new_computer_guesses",
    "computer_add_runs",
    "computer_add_journal",
    "computer_add_introduced",
    "qr_foreign_attempts",
    "qr_pairing_windows",
    "qr_account_devices",
    "qr_account_snapshot",
    "qr_credential_selector",
    "rdv_candidates",
    "rdv_registry_platform",
    "rdv_registry_approval_keys",
    "rdv_own_registry_name",
    "rdv_ack_outbox",
    "device_removed_outbox",
    "rdv_join_notices",
    "rdv_device_notice_seen",
    "rdv_pairing_windows",
    "rdv_pairing_ceremonies",
    // A goodbye at the next dial belongs only to the computer that unpaired it.
    "unpaired_devices",
    "rdv_relay_attempts",
    "wan_reachability_verdicts",
    // These local key IDs describe vault contents, not exported trust.
    "fed_enrollment_seal_intent",
    "fed_enrollment_previous_seal",
    // A phone's config-approval key belongs to one pairing on this store.
    // An import replaces the pairings, so phones register their keys again.
    "consent_keys",
    // A paired computer names its own Alfonso's key again at its next connection.
    "own_app_keys",
    "presence_opt_ins",
    // Phones with an Android proof prove themselves again after an import, and
    // Google's list is fetched again.
    "android_proofs",
    "android_key_list",
    "fleet_containers_seen",
    "fleet_answers",
    "fleet_outbox",
    // Read again from the hub. A restored computer mustn't speak for a group
    // that it may have left since the backup.
    "fleet_removals",
    "fleet_settings_kept",
    "device_access_replays",
    // What a phone or an app said about itself, for display. It says so again
    // when it connects.
    "app_versions",
    // The open settings cards of this computer's Approvals.
    "waiting_cards",
    // Which computers this store has unpaired, not one that it was copied from.
    "unpaired_computers",
    // Written fresh by the import itself after this table set is cleared.
    "trust_restore_unconfirmed",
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

const SEND_LOG_WATERMARK_QUERY: &str = "SELECT MAX(seq) FROM send_log INDEXED BY send_log_peer_seq
    WHERE peer_fp = ?1 AND incarnation = ?2 AND mutating = 1 AND seq < COALESCE((
        SELECT MIN(seq) FROM send_log INDEXED BY send_log_unsettled
        WHERE state IN ('intent', 'sent') AND peer_fp = ?1 AND incarnation = ?2 AND mutating = 1
    ), 9223372036854775807)";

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
        AND NOT EXISTS (
            SELECT 1 FROM send_log AS gap INDEXED BY send_log_unsettled
            WHERE gap.state IN ('intent','sent') AND gap.mutating = 1
              AND gap.peer_fp = send_log.peer_fp AND gap.incarnation = send_log.incarnation
              AND gap.seq <= send_log.seq)
      ORDER BY seq ASC
      LIMIT ?4";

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

#[path = "store/share.rs"]
mod share;
pub use share::*;

struct SharedLeaseFile {
    file: File,
}

#[cfg(test)]
#[path = "store/store_import_gate_tests.rs"]
mod import_gate_tests;

#[cfg(test)]
#[path = "store/replacement_tests.rs"]
mod replacement_tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterJournalEntry {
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

pub const ENGRAM_CATALOG: &str = "engram-catalog.json";

/// Engram's backup catalog for this module: which files it backs up and how.
/// Engram reads the store's pages inside one read transaction while the
/// daemon runs, and uploads only the pages that changed. That needs the
/// write-ahead log, which every open sets. The retirement journal goes with it, because a restored store
/// replays it on trust import, so it must never be older than the store:
/// `capture: after_databases` makes engram copy it only after the store.
/// The audit-breaks folder holds the evidence of audit chain breaks. It is
/// written before the store commit that records each break, so copying it
/// after the store means every break the copied store records has its file.
/// Logs, lease files and staged deploy copies are rebuildable and left out.
/// `store-instance.json` is left out on purpose: put back together with an old
/// store, it would name that store and hide that it is an older copy.
/// Device keys and tokens live under ~/.config, not in this folder.
/// The bytes must stay identical between runs; engram validates the shape.
pub const ENGRAM_CATALOG_BYTES: &str = r#"{
 "schema_version": 1,
 "module_id": "callosum",
 "entries": [
  {
   "entry_id": "callosum/store",
   "class": "portable",
   "mechanism": "page-db",
   "path": "store.db",
   "writer_interaction": "read-transaction-live"
  },
  {
   "entry_id": "callosum/roster-retirements",
   "class": "portable",
   "mechanism": "filetree",
   "path": "roster-retirements.jsonl",
   "writer_interaction": "none",
   "capture": "after_databases"
  },
  {
   "entry_id": "callosum/audit-breaks",
   "class": "portable",
   "mechanism": "filetree",
   "path": "audit-breaks",
   "writer_interaction": "none",
   "capture": "after_databases"
  }
 ]
}
"#;

#[cfg(test)]
mod engram_catalog_tests {
    include!("store/engram_catalog_tests_01_tests.rs");
}

#[cfg(test)]
type TrustImportAfterEmptyCheckHook = (std::path::PathBuf, Box<dyn FnOnce() + Send + 'static>);

#[cfg(test)]
static TRUST_IMPORT_AFTER_EMPTY_CHECK_HOOK: Mutex<Option<TrustImportAfterEmptyCheckHook>> =
    Mutex::new(None);

/// Test points inside a trust import, keyed by the store directory the import
/// is writing, so a test arms only the directory it owns. Each slot holds one
/// entry per directory: tests run in parallel, and a single shared entry made
/// one test's arm collide with another test's still-armed fault.
///
/// A hook returns the fault an import must report, or `None` to import
/// normally.
#[cfg(test)]
type TrustImportFaultHook = (
    std::path::PathBuf,
    Box<dyn FnOnce() -> Option<StoreError> + Send + 'static>,
);

/// Armed by [`arm_trust_import_fault`]: runs once, after the target store has
/// taken its lease and before the import reads anything from it.
#[cfg(test)]
static TRUST_IMPORT_AFTER_LEASE_HOOK: Mutex<Vec<TrustImportFaultHook>> = Mutex::new(Vec::new());

/// Armed by [`arm_trust_import_fault`]: runs once, after the import's
/// transaction has committed and before the post-commit verification reads the
/// store back.
#[cfg(test)]
static TRUST_IMPORT_AFTER_COMMIT_HOOK: Mutex<Vec<TrustImportFaultHook>> = Mutex::new(Vec::new());

/// Armed by [`arm_trust_import_fault`]: runs once, right after the import has
/// released the target store's lease, which is the first moment a daemon can
/// start on the directory.
#[cfg(test)]
static TRUST_IMPORT_AFTER_LEASE_RELEASE_HOOK: Mutex<Vec<TrustImportFaultHook>> =
    Mutex::new(Vec::new());

/// Where in an import [`arm_trust_import_fault`] arms the fault.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustImportFaultPoint {
    /// While this import holds the target store's lease.
    AfterLease,
    /// After this import's transaction committed.
    AfterCommit,
    /// Once this import has released the target store's lease.
    LeaseReleased,
}

/// The peers whose roster-retirement journal gets a test point armed by
/// [`arm_roster_retirement_before_commit_fault`].
#[cfg(any(test, feature = "fault-hooks"))]
static ROSTER_RETIREMENT_BEFORE_COMMIT_PEERS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Set by [`arm_pairing_before_commit_fault`].
#[cfg(test)]
static PAIRING_BEFORE_COMMIT_PEERS: Mutex<Vec<String>> = Mutex::new(Vec::new());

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

/// Policy fields supplied by a verified authority artifact before durable dedupe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityPolicyInput {
    pub role: String,
    pub ceiling_tier: u8,
    pub ceiling_credential: AuthorityCeiling,
    pub ceiling_financial: AuthorityCeiling,
    pub exposure: Vec<ExposeEntry>,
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
///
/// The org plane is deliberately unwired, so the boot read that builds these
/// finds no rows today. The read and these records stay in the shipped build
/// per the owner's ruling.
// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityBootAccount {
    pub org: String,
    pub account: String,
    pub conflict_at_version: Option<u64>,
    pub severity: AuthoritySeverity,
    pub generation: u64,
}

/// Durable authority input consumed exactly once while runtime admission is closed.
// org plane deliberately unwired; boot read kept per owner ruling
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityBootSnapshot {
    pub accounts: Vec<AuthorityBootAccount>,
    pub devices: Vec<AuthorityDeviceBinding>,
    pub local_orgs: Vec<AuthorityLocalOrg>,
    pub org_floors: Vec<(String, u64)>,
    pub regressions: Vec<AuthorityRegressionLatch>,
    pub legacy_unattributed_fence: Option<u64>,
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

/// One audit event (fed-wire §8.4). `read_summary` uses an empty incarnation,
/// sequence zero and JSON detail with minute/count/latency aggregates; it is not
/// an individual effect. `outcome`/`duration_ms` are None for the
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

/// Outcome of one bounded retention-prune batch against `fed_audit`.
///
/// Retention prunes the oldest audit rows in bounded batches; the checkpoint
/// seals the pruned prefix so the chain stays verifiable. Each batch runs in a
/// single immediate transaction that co-commits the row deletion with the
/// checkpoint advance, so a crash leaves either both effects or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPruneOutcome {
    /// The first row whose hash chain failed verification, if any.
    pub chain_broken_at: Option<i64>,
    /// True when the rows removed past the break were copied verbatim to an
    /// evidence file in the `audit-breaks` folder beside the store (named by
    /// `audit_break_file_name`) and the seal moved past the break, so pruning
    /// goes on. False with a break means the copy failed: nothing was deleted
    /// or sealed, and callers must latch audit pruning off.
    pub break_preserved: bool,
    /// The row cap removed at least one row still inside the age window.
    pub cap_pruned_within_window: bool,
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
    pub local_pipe_open_at_ms: Option<u64>,
    pub local_relay_ready_at_ms: Option<u64>,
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

/// A step of a relay dial that this computer observes before the Noise handshake,
/// recorded on the `rdv_relay_attempts` row with the local wall-clock time.
/// `PipeOpen`: the WebSocket to the relay pipe is open. `RelayReady`: the relay
/// reported both sides present. The row's `outcome` is written later, once the
/// dial succeeds or fails.
#[derive(Debug, Clone, Copy)]
pub enum RelayAttemptStage {
    PipeOpen,
    RelayReady,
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
    ValidationFailed {
        reason: String,
    },
    /// The row moves the device from another account to this one. The transaction that stores the
    /// row resets the trust itself if that is needed.
    OtherAccount {
        ends_ban: bool,
    },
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

#[derive(Debug, Clone)]
pub struct RegistryPairingDevice {
    pub public_key: PublicKey,
    pub name: String,
    pub platform: String,
    pub unavailable: bool,
}

#[derive(Debug, Clone)]
pub struct RegistryRemovalCard {
    pub public_key: PublicKey,
    pub ed25519_pubkey_hex: String,
    pub name: String,
    pub platform: String,
    /// Whether the device answers calls of other devices, as a computer does.
    pub serves: bool,
}

#[cfg(test)]
#[path = "store/device_approval_tests.rs"]
mod device_approval_tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdvPairingCeremony {
    pub expected_enrollment_id: Option<String>,
    pub expected_roster_version: u64,
    /// The peer machine id pinned when the window opened, which the
    /// verification code covered; `None` for a v1 code.
    pub expected_machine_id: Option<String>,
}

/// Result of atomically checking and consuming a local pairing ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdvPairingConfirmationOutcome {
    /// The live window and pinned authority coordinates matched; trust was granted.
    Granted,
    /// Trust was granted and committed, but the Repair record that cancels an
    /// earlier retirement of this peer could not be written to the roster
    /// retirement journal. The grant stands (the ceremony is consumed, so a
    /// retry would only report it missing); the journal still ends in that
    /// Retire record, so a later trust import retires this peer again until
    /// the journal is fixed and the peer is re-paired.
    GrantedJournalRepairFailed { reason: String },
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

/// One pending roster entry that [`roster_cli_reenrolled_pending`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReenrolledPending {
    /// The authoritative generation strictly supersedes every local tombstone
    /// for this key, so the device is re-enrolling and needs a re-pair.
    RepairRequired { peer_pubkey_hex: String },
    /// This key's tombstone state could not be validated. It is not reported
    /// as re-enrolling; the other keys are still checked.
    Unreadable {
        peer_pubkey_hex: String,
        reason: String,
    },
}

#[cfg(test)]
#[path = "store/store_cli_tests.rs"]
mod cli_tests;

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
    pub outcome_code: Option<String>,
    pub outcome_body: Option<Vec<u8>>,
    pub outcome_binary: bool,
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

/// One `dedup_ledger` row as `ledger_lookup` reads it: state, outcome kind,
/// outcome body, and whether that body was a binary module reply.
type LedgerOutcomeRow = (String, Option<String>, Option<Vec<u8>>, bool);

/// Serving-side answer for one effect lookup (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerAnswer {
    /// A terminal proof, kept distinct from a miss so neither a mutating nor a
    /// pure resend of the same effect id can dispatch again.
    NotDispatched,
    Recorded {
        kind: String,
        body: Vec<u8>,
        binary: bool,
    },
    NotFound {
        ledger_complete: bool,
    },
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
    NotDispatched,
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
    ClaimMismatch,
    ReplayRecorded {
        kind: String,
        body: Vec<u8>,
        binary: bool,
    },
    Expired,
    Fenced,
    /// The store shows the device as removed (unpaired, retired or
    /// tombstoned); nothing was admitted.
    PeerRemoved,
    /// A limit is reached, and nothing the device has confirmed is left to
    /// delete.
    LedgerFull {
        reservation_driven: bool,
        /// Also full once every change under way has finished, so only
        /// confirmations or a higher limit help.
        lasting: bool,
    },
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
    /// The outcome is recorded, but its body was not kept, because the computer
    /// that gave it is no longer paired. Nothing counts against the capacity
    /// for bodies.
    AppliedWithoutBody,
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

/// A terminal cannot be written into an abandoned reservation or replace a
/// different terminal that is already durable.
#[derive(Debug)]
pub enum LedgerRecordError {
    Store(StoreError),
    UnreservedOrphan,
    Conflict,
    ReservationExceeded { reservation: u64, actual: u64 },
}

/// Which durable structure an operation's checks were about, so a failure
/// names the right domain instead of calling everything a ledger invariant.
///
/// The value travels inside a `rusqlite::Error` while an operation runs inside
/// a transaction, then becomes the `StoreError::Backend` text. Callers that
/// used to recognise a failure by matching its text match this value instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreDomain {
    ServingLedger,
    Roster,
    Authority,
    PeerKey,
    Supersession,
    Tombstone,
    Rendezvous,
    Pairing,
    Audit,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LedgerKey {
    peer_fp: String,
    incarnation: String,
    seq: u64,
}

/// One peer's confirmed positions that wait for the next write of its ledger,
/// see [`FedStore::ledger_defer_confirmed_watermark`].
struct PendingConfirmations {
    /// When the oldest of them began to wait.
    since: std::time::Instant,
    /// By origin incarnation.
    seqs: BTreeMap<String, u64>,
}

impl PendingConfirmations {
    fn new() -> Self {
        Self {
            since: std::time::Instant::now(),
            seqs: BTreeMap::new(),
        }
    }
}

#[path = "store/read_summary.rs"]
mod read_summary;
pub use audit::AuditWriteHealth;
pub use read_summary::ReadSummaryHealth;

impl FedStore {
    /// Install what reads this computer's safety level. Until then no
    /// confirmation of a pairing is kept for later steps.
    pub fn install_safety_levels(&self, levels: std::sync::Arc<dyn crate::kept_yes::SafetyLevels>) {
        self.kept_yeses.install_levels(levels);
    }
}

/// The fed-module's lease-guarded, migrated store.
pub struct FedStore {
    pub remote_vault_fence: std::sync::Mutex<()>,
    first_apps: remote_pair::FirstApps,
    pub kept_yeses: crate::kept_yes::KeptYeses,
    /// Held from before a move or leave key is saved until it is settled or given up,
    /// so recovery cannot abort a running change.
    pub hub_move_turn: tokio::sync::Mutex<HubMoveTurn>,
    /// Wakes recovery after a choice or an unfinished key is saved.
    pub hub_move_wake: tokio::sync::Notify,
    hub_hello_revision: std::sync::Mutex<u64>,
    #[cfg(any(test, feature = "fault-hooks"))]
    pub remote_pair_grant_busy: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    store: store_health::LiveSqlite,
    pub management_signals: crate::management_watch::Signals,
    unpaired_devices: unpaired_devices::Snapshot,
    vault_group: shared_permissions::VaultGroup,
    read_summaries: std::sync::OnceLock<read_summary::ReadSummaries>,
    share: ShareStoreState,
    data_dir: std::path::PathBuf,
    database_path: std::path::PathBuf,
    incarnation: String,
    effect_incarnation: String,
    ledger_epoch: String,
    seq: Mutex<CounterState>,
    generation: Mutex<CounterState>,
    poisoned_epochs: Mutex<BTreeMap<String, BTreeSet<String>>>,
    orphan_releases: Mutex<BTreeSet<LedgerKey>>,
    /// By peer fingerprint. Losing an entry only makes ledger rows stay longer.
    pending_confirmations: Mutex<BTreeMap<String, PendingConfirmations>>,
    /// Optional best-effort callback used to wake the process-global audit
    /// retention worker after a committed audit append or relay retention change.
    audit_prune_wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    audit_append_wake_rows: std::sync::atomic::AtomicU64,
    audit_writes: audit::AuditWrites,
    audit_groups: Arc<audit::AuditGroups>,
    relay_retention: Mutex<RelayRetentionSchedule>,
    relay_attempt_boot_boundary: i64,
    start_retirements: StartRetirements,
    #[cfg(feature = "fault-hooks")]
    fault_hooks: FaultHooks,
    #[cfg(any(test, feature = "fault-hooks"))]
    durable_transaction_commits: AtomicUsize,
    #[cfg(test)]
    audit_writer_lock_acquisitions: AtomicUsize,
    #[cfg(test)]
    compaction_body_reads: AtomicUsize,
    #[cfg(any(test, feature = "fault-hooks"))]
    recorded_sentinel_existence_reads: AtomicUsize,
    #[cfg(any(test, feature = "fault-hooks"))]
    recorded_sentinel_metadata_reads: AtomicUsize,
    #[cfg(any(test, feature = "fault-hooks"))]
    roster_entries_reads: AtomicUsize,
    #[cfg(any(test, feature = "fault-hooks"))]
    roster_entry_reads: AtomicUsize,
    #[cfg(any(test, feature = "fault-hooks"))]
    audit_prune_target_selections: AtomicUsize,
    #[cfg(test)]
    authority_byte_limit: std::sync::atomic::AtomicU64,
}

pub struct PairedDeviceState {
    pub key: PublicKey,
    pub entry: RosterEntry,
    pub ceremony_counter: u64,
    pub machine_id: Option<String>,
    pub tombstoned: bool,
}

pub struct PairedDevicesSnapshot {
    pub devices: Vec<PairedDeviceAccountState>,
    pub own_app_keys: Vec<OwnAppKey>,
    pub tombstones: Vec<(PublicKey, LocalTombstoneRecord)>,
    pub local_approval_key: Option<ApprovalKeyIdentity>,
    pub outside_shared_permissions: bool,
    pub membership: Option<String>,
    pub confirmed_account_id: Option<String>,
}

/// What `callosum.computers_read` takes from the store, in one snapshot.
pub struct Computers {
    pub paired: Vec<PairedComputer>,
    /// Read only together with the account's facts, otherwise empty.
    pub removed: Vec<RemovedComputer>,
    /// The account this computer is in.
    pub own_account: Option<String>,
    /// The account it left or was removed from, until it joins one again.
    pub left_account: Option<String>,
    pub own_enrollment_id: Option<String>,
    pub own_account_name: Option<String>,
}

/// A computer that is or was paired with this one, and that a person took out of the account.
pub struct RemovedComputer {
    pub key: PublicKey,
    pub machine_id: String,
    pub removal: LocalTombstoneRecord,
    /// What the signed account tombstone says about who requested the removal.
    pub removal_self: Option<bool>,
}

pub struct PairedComputer {
    pub key: PublicKey,
    pub machine_id: String,
    pub name: Option<String>,
    pub paired_by_person: bool,
    pub introduced_by: Option<IntroducedBy>,
    pub same_account: Option<bool>,
    /// The account lists it, but its pairing ended when this computer joined the account again.
    /// A session with it that is up shows that the pairing still holds.
    pub ended_by_return: bool,
}

pub struct PairedDeviceAccountState {
    /// The device's last removal from the account, if the account let it in anew since.
    pub ended_removal: Option<LocalTombstoneRecord>,
    pub device: PairedDeviceState,
    pub approvals: SharingApprovals,
    pub approval_key: Option<ApprovalKeyIdentity>,
    /// Only for phones.
    pub attested_by: Option<AttestedBy>,
    /// A direct QR/code grant made the phone's current pairing here.
    pub direct_pairing: bool,
}

/// Which accepted proof of the genuine app counts for a phone now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestedBy {
    AppAttest,
    AndroidKey,
    /// Never sent, waiting for Google's list, refused or withdrawn, or from a
    /// development build of the iPhone app.
    None,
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

#[derive(Default)]
struct RelayRetentionSchedule {
    row_count: Option<i64>,
    oldest_terminal_ms: Option<i64>,
    oldest_abandoned_ms: Option<i64>,
    policy: Option<(i64, i64)>,
    dirty: bool,
}

const NONE_SEQ: i64 = -1;

type LedgerRowState = (String, Option<String>, Option<Vec<u8>>, i64, bool);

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

#[derive(Debug, Clone)]
struct LegacyAuthorityCandidate {
    peer_static: String,
    org: String,
    account: String,
    membership_epoch: u64,
    severity: AuthoritySeverity,
    device_epoch: u64,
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

/// Column list for every full read of `local_org_authority`.
///
/// Kept single-copy with its positional mapper so a second list cannot drift
/// and silently transpose two same-typed columns; see [`DEVICE_BINDING_COLUMNS`]
/// for the full rationale. The exposed pair here is `authority_version` and
/// `authority_version_floor` -- the floor is the regression detector, so a
/// transposition compares an artifact against the wrong bound and fails OPEN.
const LOCAL_ORG_AUTHORITY_COLUMNS: &str = "org, membership_epoch, authority_version, \
     authority_version_floor, severity, generation, fenced_at_ms";

/// Every roster provenance. Decoding and the SQL provenance lists are
/// derived from this list and `encode_provenance`, so the stored spellings
/// are written down once.
const PROVENANCES: [Provenance; 7] = [
    Provenance::Local(LocalTrust::Pending),
    Provenance::Local(LocalTrust::Verified),
    Provenance::Local(LocalTrust::Revoked),
    Provenance::OrgGrant(OrgMembership::Member),
    Provenance::OrgGrant(OrgMembership::Suspended),
    Provenance::OrgGrant(OrgMembership::Dissolved),
    Provenance::OrgGrant(OrgMembership::Tombstoned),
];

/// SQL list of every org-grant provenance, for `provenance IN` filters.
/// A test checks its spellings and completeness against `PROVENANCES`.
const ORG_PROVENANCES_SQL: &str =
    "('org_member', 'org_suspended', 'org_dissolved', 'org_tombstoned')";

/// SQL list of the provenances that make a device unavailable for pairing:
/// locally revoked, or an org grant that was tombstoned or dissolved. A test
/// checks its spellings and completeness against `PROVENANCES`.
const UNAVAILABLE_PROVENANCES_SQL: &str = "('local_revoked', 'org_tombstoned', 'org_dissolved')";

/// The durable half of what the one accessor may serve for a peer, before any
/// gate: see [`FedStore::learned_facts_read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedFacts {
    /// The id the pairing ceremony bound, the only source of a peer's name.
    pub bound_machine_id: Option<String>,
    /// The peer has announced an id other than the bound one.
    pub name_withheld: bool,
    pub key_record: Option<KeyRecord>,
    pub device_class: Option<DeviceClass>,
    pub pairing_id: String,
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
        /// The stored hub row changed, which wakes the hub watch.
        hub_changed: bool,
        /// The `hub` this computer announces in its own hellos changed, which
        /// rotates its computer sessions. A pin change on a computer that is
        /// not the hub changes the stored row but not the announcement.
        hub_announcement_changed: bool,
        /// The peer named our current hub and can now receive the choice we were withholding.
        hub_peer_aligned: bool,
        /// The choice a peer moved this computer to, including a choice of
        /// no hub. Learning the first choice does not count as a move.
        remote_hub_change: Option<HubChoice>,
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
    /// grow its stored record without bound, adding new kinds every session,
    /// because a stored kind is never cleared by omission.
    RefusedOverKindLimit,
}
/// Per-key answers from [`FedStore::rdv_tombstoned_many`], in input order.
pub type RdvTombstoneLookups = Vec<(PublicKey, Result<bool, StoreError>)>;

#[cfg(any(test, feature = "fault-hooks"))]
thread_local! {
    /// Connection checkouts made by the public tombstone lookups on this thread;
    /// read through `FedStore::rdv_tombstone_checkouts_for_test`.
    static RDV_TOMBSTONE_CHECKOUTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Outcome of a tombstone append attempt that did not fail in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TombstoneAppend {
    /// The record is durable: newly inserted, or the same tombstone was
    /// already stored.
    Stored,
    /// The store will never accept this record, so retrying it cannot help.
    Refused(TombstoneRefusal),
}

/// Why the store permanently refused a tombstone record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TombstoneRefusal {
    /// The record itself is malformed: a generation that is not a u64, or a
    /// supersession generation without an enrollment id.
    Invalid(String),
    /// A different tombstone is already stored for this public key and revoke
    /// generation. The stored record is kept unchanged.
    Conflict,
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

/// Classify an answer after both lookup paths have ruled out a recorded row.
/// Keeping floor, orphan and range precedence here prevents a capped query from
/// turning a confirmed outcome into a complete miss.
/// The capped ledger lookup's query. `?4` is the peer's body cap.
///
/// The outcome body is measured with a bare `LENGTH(outcome_body)`. SQLite
/// reads a bare BLOB column's length from the record header without loading
/// the value, so an over-cap body is never read off disk; wrapping the column
/// in `CAST(... AS BLOB)` loses that and loads the whole body just to measure
/// it. The bare form is exact here: a BLOB's length is its byte count, and any
/// other storage class is rejected by the `TYPEOF` check before the length or
/// the body is used.
const LEDGER_LOOKUP_CAPPED_SQL: &str = "SELECT state, outcome_kind, TYPEOF(outcome_body),
        LENGTH(outcome_body),
        CASE
            WHEN LENGTH(outcome_body) <= ?4
            THEN outcome_body
            ELSE NULL
        END
     FROM dedup_ledger
     WHERE peer_fp = ?1 AND incarnation = ?2 AND seq = ?3";

struct PreparedCandidateRow {
    peer_hex: String,
    received_at_ms: i64,
    generation: Option<u64>,
    candidates: Vec<(String, String)>,
}

const GENESIS_HASH: &str = "fed-audit-genesis";
const LEGACY_AUDIT_HASH_VERSION: i64 = 1;
const PREVIOUS_AUDIT_HASH_VERSION: i64 = 2;
const AUDIT_HASH_VERSION: i64 = 3;

#[cfg(feature = "fault-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    AfterIntentFsyncBeforeSend,
    BeforeTransmitTokenMint,
    AfterTerminalReceivedBeforeOriginSettle,
    AfterTerminalBeforeSettle,
    AfterAdmittedFsyncBeforeDispatch,
    AfterOutcomeFsyncBeforeTerminalSend,
    AfterLedgerAdmitRowBeforeCounter,
    AfterLedgerRecordRowBeforeCounter,
    AfterLedgerPruneRowsBeforeCounter,
    AfterLedgerAbandonRowsBeforeCounter,
    BeforeLedgerCommit,
    /// On the thread that admits a call, before it takes any lock of the store.
    #[cfg(any(test, feature = "fault-hooks"))]
    BeforeLedgerAdmission,
    #[cfg(any(test, feature = "fault-hooks"))]
    BeforeLedgerClaimLookup,
    #[cfg(any(test, feature = "fault-hooks"))]
    AfterInboundDispatchPermit,
    #[cfg(test)]
    BeforeLedgerRetentionTransaction,
    BeforeAuditBatchCommit,
    BeforeAuditPruneCheckpointUpsert,
    AfterAuditRetentionBatch,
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
    /// Run a test callback before the hub row is read, so a test can make
    /// that read slow.
    #[cfg(any(test, feature = "fault-hooks"))]
    HubRead,
    #[cfg(any(test, feature = "fault-hooks"))]
    HubHelloAfterSnapshot,
}

#[cfg(feature = "fault-hooks")]
#[derive(Default)]
pub struct FaultHooks {
    registry: Mutex<std::collections::HashSet<FaultPoint>>,
    repeated: Mutex<std::collections::HashMap<FaultPoint, usize>>,
    callbacks: Mutex<std::collections::HashMap<FaultPoint, Box<dyn FnOnce() + Send + 'static>>>,
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn prepared_actions(
    store: &FedStore,
    predicate: fn(rusqlite::hooks::AuthAction<'_>) -> bool,
    operation: impl FnOnce(),
) -> usize {
    use rusqlite::hooks::{AuthContext, Authorization};
    let prepares = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&prepares);
    store
        .store
        .with_conn_mut(|conn| {
            conn.flush_prepared_statement_cache();
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if predicate(context.action) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                Authorization::Allow
            }))
        })
        .unwrap();
    operation();
    store
        .store
        .with_conn_mut(|conn| conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>))
        .unwrap();
    prepares.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    include!("store/tests_01_tests.rs");
    include!("store/tests_02_tests.rs");
    include!("store/tests_03_tests.rs");
    include!("store/tests_04_tests.rs");
    include!("store/tests_05_tests.rs");
    include!("store/tests_06_tests.rs");
    include!("store/tests_07_tests.rs");
    include!("store/tests_08_tests.rs");
    include!("store/enrollment_tests.rs");
    include!("store/peer_account_tests.rs");

    fn store_at_schema(root: &Path, through: u32) -> SqliteStore {
        let store = open_sqlite(&descriptor(root)).unwrap();
        let last = MIGRATIONS.partition_point(|migration| migration.version <= through);
        store.migrate("fed", &MIGRATIONS[..last]).unwrap();
        backfill_rdv_tombstone_summaries(&store).unwrap();
        store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO fed_identity (id, incarnation, ledger_epoch) VALUES (0, ?1, ?2)",
                    [
                        uuid::Uuid::new_v4().to_string(),
                        uuid::Uuid::new_v4().to_string(),
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        store
    }

    fn seed_retired_call(store: &SqliteStore) {
        store.with_conn(|conn| conn.execute_batch(
            "INSERT INTO deferred_calls (request_id, namespace, client_request_id,
               admission_context, target_fingerprint, pairing_id, surface, module,
               name, mutability, admitted_ms, deadline_ms, state, not_before_ms,
               result_body, terminal_ms, outbox_pending)
             VALUES ('old-call', 'agent', 'old-client', '{}', 'peer', 'pair', 'tool',
               'stub', 'send', 'mutating', 1, 2, 'settled', 1, X'FF', 2, 1);
             INSERT INTO deferred_outbox VALUES ('old-call', 2, 2, 0);
             INSERT INTO deferred_receipts VALUES ('agent', 'old-client', 'old-call', zeroblob(32), 1, 1);
             INSERT INTO deferred_retirement_boundary VALUES (1, 1);",
        )).unwrap();
    }

    fn retired_schema_objects(conn: &rusqlite::Connection) -> rusqlite::Result<i64> {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema
             WHERE name GLOB 'deferred_*' OR name = 'send_log_deferred'",
            [],
            |row| row.get(0),
        )
    }

    #[test]
    fn retirement_migration_drops_waiting_tables_and_keeps_the_main_ledger() {
        let root = temp_dir("waiting-call-upgrade");
        let old = store_at_schema(&root, crate::sharing::HUB_MOVE_SHARING_SCHEMA);
        seed_retired_call(&old);
        old.with_conn(|conn| {
            assert_eq!(retired_schema_objects(conn)?, 14);
            // Marked and ordinary rows were both charged to the main ledger.
            // Their replay fences and main charges must survive the migration.
            conn.execute_batch(
                "INSERT INTO dedup_ledger (peer_fp, incarnation, seq, state, outcome_kind,
                   outcome_body, admitted_ms, recorded_ms, admitted_reachable_ms,
                   recorded_reachable_ms, reservation_bytes, outcome_binary, deferred)
                 VALUES ('peer', 'old-peer', 1, 'recorded', 'response', X'FF', 1, 2, 0, 0, 0, 1, 1),
                        ('peer', 'old-peer', 2, 'admitted', NULL, NULL, 1, NULL, 0, NULL, 17, 0, 0);
                 INSERT INTO ledger_peer_usage (peer_fp, row_count, reserved_bytes, settled_bytes,
                   deferred_row_count, deferred_reserved_bytes, deferred_settled_bytes)
                 VALUES ('peer', 2, 17, 1, 1, 0, 1);",
            )
        })
        .unwrap();
        drop(old);

        let store = FedStore::open(&descriptor(&root)).unwrap();
        store.store.with_conn(|conn| {
            assert_eq!(current_schema_version(conn)? as usize, STORE_SCHEMA_VERSION);
            assert_eq!(retired_schema_objects(conn)?, 0);
            let columns: i64 = conn.query_row(
                "SELECT (SELECT count(*) FROM pragma_table_info('dedup_ledger') WHERE name = 'deferred')
                      + (SELECT count(*) FROM pragma_table_info('ledger_peer_usage') WHERE name GLOB 'deferred_*')
                      + (SELECT count(*) FROM pragma_table_info('send_log') WHERE name = 'deferred_request_id')",
                [], |row| row.get(0),
            )?;
            assert_eq!(columns, 0);
            assert_eq!(conn.query_row(
                "SELECT outcome_body, outcome_binary FROM dedup_ledger WHERE seq = 1", [],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, bool>(1)?)),
            )?, (vec![255], true));
            assert_eq!(conn.query_row(
                "SELECT state, reservation_bytes FROM dedup_ledger WHERE seq = 2", [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )?, ("admitted".into(), 17));
            Ok(())
        }).unwrap();
        assert_eq!(store.ledger_quota_usage("peer").unwrap(), (2, 18));
        drop(store);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn retirement_imports_legacy_trust_without_waiting_calls() {
        let source = temp_dir("waiting-call-backup");
        let old = store_at_schema(&source, crate::sharing::HUB_MOVE_SHARING_SCHEMA);
        seed_retired_call(&old);
        let key = DeviceKeypair::generate().unwrap().public();
        old.with_conn(|conn| {
            conn.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch)
                 VALUES (?1, 'local_verified', 1, '0')",
                [key.to_hex()],
            )?;
            Ok(())
        })
        .unwrap();
        drop(old);

        let artifact = export_trust_document(&source.join("store.db")).unwrap();
        let document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
        assert_eq!(
            document.schema_version,
            crate::sharing::HUB_MOVE_SHARING_SCHEMA
        );
        assert!(!document
            .tables
            .keys()
            .any(|name| name.starts_with("deferred_")));
        let target = temp_dir("waiting-call-backup-import");
        import_trust_document(&artifact.bytes, &target, None).unwrap();
        let restored = FedStore::open(&descriptor(&target)).unwrap();
        assert!(restored
            .roster_entry(key)
            .unwrap()
            .unwrap()
            .effective_verified());
        assert_ne!(restored.incarnation(), document.source_incarnation);
        assert_eq!(restored.store.with_conn(retired_schema_objects).unwrap(), 0);
        drop(restored);
        std::fs::remove_dir_all(source).ok();
        std::fs::remove_dir_all(target).ok();
    }

    #[test]
    fn hub_joined_upgrade_and_legacy_trust_join_only_existing_verified_computers() {
        let source = temp_dir("hub-joined-upgrade");
        let store = store_at_schema(&source, HUB_JOINED_SCHEMA - 1);
        let keys = [
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32),
            "44".repeat(32),
        ];
        store.with_conn(|conn| {
            for (key, (class, provenance)) in keys.iter().zip([
                ("computer", "local_verified"), ("computer", "org_member"),
                ("computer", "local_pending"), ("phone", "local_verified"),
            ]) {
                conn.execute("INSERT INTO roster (peer_pubkey_hex, device_class, provenance, roster_version, device_epoch)
                              VALUES (?1, ?2, ?3, 1, '0')", rusqlite::params![key, class, provenance])?;
            }
            Ok(())
        }).unwrap();
        drop(store);
        let artifact = export_trust_document(&source.join("store.db")).unwrap();
        let mut document: TrustDocument = serde_json::from_slice(&artifact.bytes).unwrap();
        assert_eq!(document.schema_version, HUB_JOINED_SCHEMA - 1);
        document.tables.remove("hub_joined");
        document.digest = trust_digest(&document).unwrap();
        let restored = temp_dir("hub-joined-legacy-restore");
        import_trust_document(&serde_json::to_vec(&document).unwrap(), &restored, None).unwrap();

        for root in [source, restored] {
            let store = FedStore::open(&descriptor(&root)).unwrap();
            let joined = store
                .store
                .with_conn(|conn| {
                    let mut stmt =
                        conn.prepare("SELECT peer_key_hex FROM hub_joined ORDER BY peer_key_hex")?;
                    let rows = stmt
                        .query_map([], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(rows)
                })
                .unwrap();
            assert_eq!(joined, keys[..2]);
            drop(store);
            std::fs::remove_dir_all(root).ok();
        }
    }
}

mod audit;
pub use audit::audit_cli_rows;
pub use audit::verify_audit_chain_connection;
#[cfg(test)]
use audit::AuditBreakStatus;
use audit::*;
pub use audit::{audit_break_file_name, audit_cli_acknowledge_breaks, AUDIT_BREAKS_DIR};

mod authority;
pub use authority::classify_legacy_orggrant;
pub use authority::compare_authority_version;
use authority::*;

mod compaction;
mod core;
pub use core::store_error_domain;
use core::*;

mod ledger;
#[cfg(test)]
use ledger::*;

mod migrations;
use migrations::*;
/// The migrations, so that a test above this crate can prepare an older store.
#[cfg(any(test, feature = "fault-hooks"))]
pub fn migrations_for_test() -> &'static [Migration] {
    MIGRATIONS
}
#[cfg(any(test, feature = "fault-hooks"))]
#[path = "store/migrated_copy_tests.rs"]
mod migrated_copy;

mod gone_device;
mod instance;
mod peer_account;
mod waiting_card;
pub use waiting_card::WaitingCard;

mod pairing_cli;
pub use gone_device::roster_cli_gone_devices;
pub use introduce::{introduced_cli_names, introduction_cli_questions};
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::rdv_cli_begin_pairing_ceremony;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::rdv_cli_begin_pairing_ceremony_for_machine;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::rdv_cli_confirm_pairing_ceremony;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::rdv_cli_confirm_pairing_ceremony_for_device;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::rdv_cli_confirm_pairing_ceremony_for_machine;
#[cfg(test)]
pub use pairing_cli::rdv_cli_pairing_ceremony;
pub use pairing_cli::rdv_cli_retire_roster_entry;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::roster_cli_compare_and_grant;
pub use pairing_cli::roster_cli_reenrolled_pending;
#[cfg(any(test, feature = "fault-hooks"))]
pub use pairing_cli::roster_cli_set_class;
use pairing_cli::*;
pub use pairing_cli::{rdv_cli_unpair_device, unpair_device};

#[cfg(test)]
mod n1_ceremony_binding_tests;
#[cfg(test)]
mod n1_session_facts_tests;

#[cfg(any(test, feature = "fault-hooks"))]
pub struct TestDir {
    pub(crate) path: std::path::PathBuf,
}

#[cfg(any(test, feature = "fault-hooks"))]
impl TestDir {
    pub fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self { path }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
impl Drop for TestDir {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
impl std::ops::Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

mod paired_devices;
pub use paired_devices::add_unpaired_device;
#[cfg(any(test, feature = "fault-hooks"))]
pub use paired_devices::device_configuration_cli_write;
#[cfg(test)]
use paired_devices::undo_paired_device_schema_fixture;
pub use paired_devices::{
    device_configuration_cli_read, DeviceConfiguration, PairedDevice, PermissionGroup,
};

mod rdv_cli;
#[cfg(test)]
pub use rdv_cli::rdv_cli_delete_pairing_window;
pub use rdv_cli::rdv_cli_pairing_candidate;
pub use rdv_cli::rdv_cli_pairing_candidates;
pub use rdv_cli::rdv_cli_registry_account_devices;
#[cfg(any(test, feature = "fault-hooks"))]
pub use rdv_cli::rdv_cli_registry_pairing_devices;
pub use rdv_cli::rdv_cli_registry_removal_card;
pub use rdv_cli::rdv_cli_request_join_acks;
pub use rdv_cli::rdv_cli_roster_list;
pub use rdv_cli::rdv_cli_unanswered_join_notices;
#[cfg(any(test, feature = "fault-hooks"))]
pub use rdv_cli::rdv_cli_upsert_pairing_window;
use rdv_cli::*;
pub use rdv_cli::{
    PairingCandidate, PairingCandidateState, PairingCandidates, RegistryAccountDevice,
    RegistryAccountDeviceList, COMPUTER_PLATFORMS,
};

mod rendezvous;
use rendezvous::*;

mod roster;
use roster::*;
pub use roster::{roster_cli_effective_verified, BuildClass, RosterAttestation};
pub use roster::{PairedDeviceNameRow, PairingProof, SessionProofRow, StoredPairingProof};

mod send_log;
#[cfg(test)]
use send_log::*;

mod fleet_carrier;
mod fleet_settings;
mod permission_recovery;
pub use fleet_carrier::{
    FleetDenyWrite, FleetPublication, FleetRecordKeys, FleetRemoval, FleetReportWrite, QueuedDeny,
    SeenFleetContainer, SeenFleetRecord,
};
pub use fleet_settings::{FleetSetting, FleetSettingRank};
pub use permission_recovery::{
    DebtGuard, DebtQuestion, DebtQuestions, DebtResync, FleetBookPermissions, RecoveryGuardAck,
    RecoveryGuardAckWrite, RecoveryHoldWrite, RecoveryIncidentScope, RecoverySkippedRemovals,
    RecoveryStoredDone, RecoveryStoredPhase, RecoveryStoredStart, RecoveryStoredStatus,
};
mod trust;
#[cfg(test)]
pub(crate) use trust::arm_pairing_before_commit_fault;
#[cfg(any(test, feature = "fault-hooks"))]
pub use trust::arm_roster_retirement_before_commit_fault;
#[cfg(test)]
pub(crate) use trust::arm_trust_import_fault;
pub use trust::ensure_engram_catalog;
pub use trust::export_trust_document;
pub use trust::import_trust_document;
pub use trust::is_trust_export;
pub use trust::AccountPresence;
use trust::*;
pub use trust::{current_schema_version, parse_roster_retirement_journal};
