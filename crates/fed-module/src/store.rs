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

use std::sync::Mutex;

use cortexkit_store::{open_sqlite, Migration, SqliteStore, StorageDescriptor, StoreError};
use fed_core::frame::EffectRef;

/// Counter block size: one durable write per 1024 mints.
const BLOCK: u64 = 1024;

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
];

/// One audit event (fed-wire §8.4). `outcome`/`duration_ms` are None for the
/// initial `allowed` append and set by [`FedStore::settle_audit`] when the
/// effect settles; refusals append with the refusal code as decision and an
/// immediate outcome.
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
}

/// Durable origin-side row for one ledgered mutating call (fed-wire §8.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLogRow {
    pub incarnation: String,
    pub seq: u64,
    pub peer_fp: String,
    pub state: String,
    pub module: String,
    pub name: String,
    pub mutating: bool,
    pub outcome_kind: Option<String>,
    pub outcome_body: Option<Vec<u8>>,
    pub created_ms: u64,
    pub settled_ms: Option<u64>,
}

/// The fed-module's lease-guarded, migrated store.
pub struct FedStore {
    store: SqliteStore,
    incarnation: String,
    seq: Mutex<CounterState>,
    generation: Mutex<CounterState>,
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
        store.migrate("fed", MIGRATIONS)?;

        let incarnation = store.with_conn(|conn| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT incarnation FROM fed_identity WHERE id = 0",
                    [],
                    |r| r.get(0),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            match existing {
                Some(u) => Ok(u),
                None => {
                    let minted = uuid::Uuid::new_v4().to_string();
                    conn.execute(
                        "INSERT INTO fed_identity (id, incarnation) VALUES (0, ?1)",
                        rusqlite::params![minted],
                    )?;
                    Ok(minted)
                }
            }
        })?;

        let seq_reserved = load_reserved(&store, "seq")?;
        let generation_reserved = load_reserved(&store, "catalog_generation")?;

        Ok(Self {
            store,
            incarnation,
            seq: Mutex::new(CounterState {
                next: seq_reserved,
                reserved: seq_reserved,
            }),
            generation: Mutex::new(CounterState {
                next: generation_reserved,
                reserved: generation_reserved,
            }),
        })
    }

    /// The persisted origin incarnation (fed-wire §8.2).
    pub fn incarnation(&self) -> &str {
        &self.incarnation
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
        if state.next >= state.reserved {
            // Reserve the next block DURABLY before minting from it.
            let new_reserved = state
                .reserved
                .checked_add(BLOCK)
                .ok_or_else(|| StoreError::Backend("counter overflow".to_string()))?;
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

    /// Append an audit row, chaining its hash to the previous row's.
    pub fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            let prev_hash: String = conn
                .query_row(
                    "SELECT row_hash FROM fed_audit ORDER BY row_id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(GENESIS_HASH.to_string()),
                    other => Err(other),
                })?;
            let row_hash = hash_row(&prev_hash, event);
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
                    event.duration_ms.map(|d| d as i64),
                    prev_hash,
                    row_hash,
                ],
            )?;
            Ok(())
        })
    }

    /// Verify the whole audit chain. Returns the first broken row_id, or None
    /// when the chain is intact. (Tamper-evidence is the §5.6 property; this
    /// is the checker tests and future tooling call.)
    pub fn verify_audit_chain(&self) -> Result<Option<i64>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT row_id, ts_unix_ms, peer_fingerprint, incarnation, seq, module,
                        tool, decision, outcome, duration_ms, prev_hash, row_hash
                 FROM fed_audit ORDER BY row_id ASC",
            )?;
            let mut rows = stmt.query([])?;
            let mut expected_prev = GENESIS_HASH.to_string();
            while let Some(row) = rows.next()? {
                let row_id: i64 = row.get(0)?;
                let event = AuditEvent {
                    ts_unix_ms: row.get::<_, i64>(1)? as u64,
                    peer_fingerprint: row.get(2)?,
                    incarnation: row.get(3)?,
                    seq: row.get::<_, i64>(4)? as u64,
                    module: row.get(5)?,
                    tool: row.get(6)?,
                    decision: row.get(7)?,
                    outcome: row.get(8)?,
                    duration_ms: row.get::<_, Option<i64>>(9)?.map(|d| d as u64),
                };
                let prev_hash: String = row.get(10)?;
                let row_hash: String = row.get(11)?;
                if prev_hash != expected_prev || row_hash != hash_row(&prev_hash, &event) {
                    return Ok(Some(row_id));
                }
                expected_prev = row_hash;
            }
            Ok(None)
        })
    }

    /// Audit row count (observability/test helper).
    pub fn audit_len(&self) -> Result<u64, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM fed_audit", [], |r| {
                r.get::<_, i64>(0).map(|v| v as u64)
            })
        })
    }

    /// Insert the durable origin intent before the first network write.
    ///
    /// `cortexkit-store` exposes the same SQLite autocommit boundary used by the
    /// audit chain and reserved counters; a successful return from `with_conn`
    /// means the statement committed under that durability regime.
    pub fn send_log_intent(
        &self,
        peer_fp: &str,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        let created_ms = now_unix_ms();
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT INTO send_log
                 (incarnation, seq, peer_fp, state, module, name, mutating,
                  outcome_kind, outcome_body, created_ms, settled_ms)
                 VALUES (?1, ?2, ?3, 'intent', ?4, ?5, 1, NULL, NULL, ?6, NULL)",
                rusqlite::params![
                    effect.incarnation,
                    effect.seq as i64,
                    peer_fp,
                    module,
                    name,
                    created_ms as i64,
                ],
            )?;
            Ok(())
        })
    }

    /// Mark a mutating effect as queued to the peer. Durability is intentionally
    /// not stronger than the normal commit because recovery treats `intent` and
    /// `sent` identically.
    pub fn send_log_mark_sent(&self, effect: &EffectRef) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE send_log SET state = 'sent'
                 WHERE incarnation = ?1 AND seq = ?2 AND state = 'intent'",
                rusqlite::params![effect.incarnation, effect.seq as i64],
            )?;
            Ok(())
        })
    }

    /// Durable terminal settlement before the local caller can observe a reply.
    pub fn send_log_settle(
        &self,
        effect: &EffectRef,
        outcome_kind: &str,
        outcome_body: &[u8],
    ) -> Result<(), StoreError> {
        let settled_ms = now_unix_ms();
        self.store.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE send_log
                 SET state = 'recorded', outcome_kind = ?3, outcome_body = ?4, settled_ms = ?5
                 WHERE incarnation = ?1 AND seq = ?2 AND state IN ('intent', 'sent')",
                rusqlite::params![
                    effect.incarnation,
                    effect.seq as i64,
                    outcome_kind,
                    outcome_body,
                    settled_ms as i64,
                ],
            )?;
            if changed == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            Ok(())
        })
    }

    /// Non-terminal rows (`intent` or `sent`) consumed by the recovery slice.
    pub fn send_log_unsettled(&self) -> Result<Vec<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq, peer_fp, state, module, name, mutating,
                        outcome_kind, outcome_body, created_ms, settled_ms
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

    pub fn send_log_get(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT incarnation, seq, peer_fp, state, module, name, mutating,
                        outcome_kind, outcome_body, created_ms, settled_ms
                 FROM send_log
                 WHERE incarnation = ?1 AND seq = ?2",
                rusqlite::params![effect.incarnation, effect.seq as i64],
                row_to_send_log,
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
    }

    /// Highest destination-scoped settled mutating seq for the peer.
    ///
    /// The sequence counter is global, so gaps for other peers are irrelevant:
    /// among this peer's send-log rows, the watermark advances through the
    /// ordered terminal prefix and stops at the first non-terminal row.
    pub fn send_log_settled_watermark(
        &self,
        peer_fp: &str,
    ) -> Result<Option<EffectRef>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT incarnation, seq, state
                 FROM send_log
                 WHERE peer_fp = ?1 AND mutating = 1
                 ORDER BY seq ASC",
            )?;
            let mut rows = stmt.query(rusqlite::params![peer_fp])?;
            let mut watermark: Option<EffectRef> = None;
            while let Some(row) = rows.next()? {
                let state: String = row.get(2)?;
                if !is_terminal_send_log_state(&state) {
                    break;
                }
                watermark = Some(EffectRef {
                    incarnation: row.get(0)?,
                    seq: row.get::<_, i64>(1)? as u64,
                });
            }
            Ok(watermark)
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

fn row_to_send_log(row: &rusqlite::Row<'_>) -> rusqlite::Result<SendLogRow> {
    Ok(SendLogRow {
        incarnation: row.get(0)?,
        seq: row.get::<_, i64>(1)? as u64,
        peer_fp: row.get(2)?,
        state: row.get(3)?,
        module: row.get(4)?,
        name: row.get(5)?,
        mutating: row.get::<_, i64>(6)? != 0,
        outcome_kind: row.get(7)?,
        outcome_body: row.get(8)?,
        created_ms: row.get::<_, i64>(9)? as u64,
        settled_ms: row.get::<_, Option<i64>>(10)?.map(|v| v as u64),
    })
}

fn is_terminal_send_log_state(state: &str) -> bool {
    matches!(state, "recorded" | "not_sent" | "ambiguous")
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const GENESIS_HASH: &str = "fed-audit-genesis";

/// Deterministic row hash: sha256 over the previous hash and every field in a
/// length-prefixed encoding (no delimiter-injection ambiguity).
fn hash_row(prev_hash: &str, event: &AuditEvent) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut feed = |part: &str| {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    };
    feed(prev_hash);
    feed(&event.ts_unix_ms.to_string());
    feed(&event.peer_fingerprint);
    feed(&event.incarnation);
    feed(&event.seq.to_string());
    feed(&event.module);
    feed(&event.tool);
    feed(&event.decision);
    feed(event.outcome.as_deref().unwrap_or(""));
    feed(&event.duration_ms.map(|d| d.to_string()).unwrap_or_default());
    hex::encode(hasher.finalize())
}

#[cfg(any(test, feature = "fault-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    AfterIntentFsyncBeforeSend,
    AfterSendBeforeMarkSent,
    AfterTerminalBeforeSettle,
}

#[cfg(any(test, feature = "fault-hooks"))]
pub struct FaultHooks;

#[cfg(any(test, feature = "fault-hooks"))]
impl FaultHooks {
    pub fn arm(point: FaultPoint) {
        fault_registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(point);
    }

    pub fn clear() {
        fault_registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    pub fn check(point: FaultPoint) {
        let armed = fault_registry()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&point);
        if armed {
            panic!("fed-module fault hook fired at {point:?}");
        }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
fn fault_registry() -> &'static Mutex<std::collections::HashSet<FaultPoint>> {
    static REGISTRY: std::sync::OnceLock<Mutex<std::collections::HashSet<FaultPoint>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::StorageBackend;

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation".to_string(),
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
                })
                .unwrap();
        }
        assert_eq!(store.audit_len().unwrap(), 5);
        assert_eq!(store.verify_audit_chain().unwrap(), None, "chain intact");
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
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
            Some(2),
            "verifier must pinpoint the tampered row"
        );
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
                .send_log_intent("peer-a", &effect, "remote", "mutate")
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
            .send_log_intent("peer-a", &intent, "remote", "mutate")
            .unwrap();
        store
            .send_log_intent("peer-a", &sent, "remote", "mutate")
            .unwrap();
        store.send_log_mark_sent(&sent).unwrap();
        store
            .send_log_intent("peer-a", &recorded, "remote", "mutate")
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
                .send_log_intent(peer, effect, "remote", "mutate")
                .unwrap();
            store.send_log_mark_sent(effect).unwrap();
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
}
