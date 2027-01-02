use super::*;

// Select the provenance before running any migration, but insert it in the
// transaction that creates the recovery tables and records the schema version.
macro_rules! permission_recovery_step {
    ($existing_store:literal) => {
        Migration {
            version: PERMISSION_RECOVERY_SCHEMA,
            statements: concat!(
                include_str!("permission_recovery.sql"),
                "INSERT INTO permission_recovery_schema VALUES (0, '",
                env!("CARGO_PKG_VERSION"),
                "', ",
                $existing_store,
                ");"
            ),
        }
    };
}

pub(super) const PERMISSION_RECOVERY_EXISTING_STEP: Migration = permission_recovery_step!(1);

pub(super) const MIGRATIONS: &[Migration] = &[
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
    // v26 creates the per-org authority tables. Account policy fields must be
    // all present or all absent; members require a complete policy. Severity
    // determines which verification, fence and retention timestamps are set.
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
    Migration {
        version: 40,
        statements: "
            -- These relay milestones use this daemon's Unix wall clock in
            -- milliseconds, like local_dial_started_at_ms, not the service clock.
            -- Pipe-open is stamped after the WebSocket upgrade completes.
            -- Relay-ready is stamped when relay_ready arrives: both sides are present.
            -- NULL means the milestone was not recorded: the dial may have ended
            -- or been abandoned before it, or its diagnostic write may have failed.
            -- Attempts captured before this migration also keep NULL stamps.
            ALTER TABLE rdv_relay_attempts ADD COLUMN local_pipe_open_at_ms INTEGER NULL
                CHECK (local_pipe_open_at_ms IS NULL OR local_pipe_open_at_ms >= 0);
            ALTER TABLE rdv_relay_attempts ADD COLUMN local_relay_ready_at_ms INTEGER NULL
                CHECK (local_relay_ready_at_ms IS NULL OR local_relay_ready_at_ms >= 0);
        ",
    },
    Migration {
        version: 41,
        statements: "
            CREATE INDEX account_standing_exposure_id ON account_standing (exposure_id);
        ",
    },
    Migration {
        version: 42,
        statements: "
            ALTER TABLE rdv_registry_platform ADD COLUMN registry_name TEXT NULL;
        ",
    },
    Migration {
        version: 43,
        statements: "
            CREATE TABLE qr_account_snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), binding TEXT NOT NULL);
            CREATE TABLE qr_credential_selector (id INTEGER PRIMARY KEY CHECK (id = 1), path TEXT);
            CREATE TABLE qr_account_devices (peer_pubkey_hex TEXT PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE qr_pairing_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                psk BLOB NOT NULL CHECK (length(psk) = 32),
                device_class TEXT NOT NULL CHECK (device_class IN ('phone', 'sim')),
                expose_group TEXT NOT NULL,
                opened_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('open','claimed','pending','granted','declined','expired')),
                peer_pubkey_hex TEXT, source TEXT, device_name TEXT,
                claimed_at_ms INTEGER, words_hash BLOB,
                expected_roster_version INTEGER, expected_enrollment_id TEXT,
                failed_trials INTEGER NOT NULL DEFAULT 0
            );
            CREATE UNIQUE INDEX qr_one_active_window ON qr_pairing_windows ((1))
                WHERE state IN ('open','claimed','pending');
            CREATE TABLE qr_foreign_attempts (
                window_id INTEGER NOT NULL REFERENCES qr_pairing_windows(id),
                source TEXT NOT NULL, PRIMARY KEY (window_id, source)
            );
        ",
    },
    Migration {
        version: 44,
        statements: "
            -- The public half of this machine's push-notification sealing key,
            -- as last read from the vault (claustrum). The private half never
            -- leaves the vault; `ck callosum enroll` registers this public key.
            -- One row at most: the machine has one push key.
            CREATE TABLE vault_push_seal_key (
                id INTEGER PRIMARY KEY CHECK (id = 0),
                credential_id TEXT NOT NULL,
                public_key_hex TEXT NOT NULL,
                key_id TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms >= 0)
            );
        ",
    },
    // Migration 44 stays in the chain because stores already sit at schema 44
    // and an open refuses a store newer than the binary's chain. Enrollment no
    // longer registers a vault-held push key: the vault's `kem:mac-push:<n>`
    // key is the sender key outgoing pushes are sealed with, not the key that
    // pushes to this computer are sealed to. Nothing reads the recorded key any
    // more, so the table goes.
    Migration {
        version: 45,
        statements: "
            DROP TABLE IF EXISTS vault_push_seal_key;
        ",
    },
    Migration {
        version: 46,
        statements: "
            CREATE INDEX rdv_join_notices_unacked
                ON rdv_join_notices (join_event_id) WHERE acked_at_ms IS NULL;
            CREATE INDEX dedup_ledger_orphan_reservations
                ON dedup_ledger (peer_fp, incarnation, seq)
                WHERE state = 'admitted' AND reservation_bytes > 0;
            -- Outcomes can finish out of sequence, so age cannot be inferred
            -- from the lowest sequence number in a confirmed interval.
            CREATE INDEX dedup_ledger_retention_age
                ON dedup_ledger (peer_fp, incarnation,
                    COALESCE(recorded_reachable_ms, admitted_reachable_ms), seq, state);
            DROP INDEX account_standing_by_org;
            DROP INDEX send_log_compaction_eligible_by_age;
        ",
    },
    Migration {
        version: 47,
        statements: "
            -- A missing registry name must remain absent, not become a device label.
            CREATE TABLE qr_account_devices_v47 (
                peer_pubkey_hex TEXT PRIMARY KEY,
                name TEXT NULL
            );
            INSERT INTO qr_account_devices_v47 (peer_pubkey_hex, name)
                SELECT peer_pubkey_hex, NULLIF(name, 'Unnamed device')
                FROM qr_account_devices;
            DROP TABLE qr_account_devices;
            ALTER TABLE qr_account_devices_v47 RENAME TO qr_account_devices;
            -- Pending windows may already hold a copy of the old placeholder.
            UPDATE qr_pairing_windows SET device_name = NULL
                WHERE device_name = 'Unnamed device';
        ",
    },
    Migration {
        version: 48,
        statements: "
            ALTER TABLE dedup_ledger ADD COLUMN outcome_binary INTEGER NOT NULL DEFAULT 0
                CHECK (outcome_binary IN (0, 1) AND (outcome_binary = 0 OR outcome_kind = 'response'));
        ",
    },
    Migration {
        version: DEVICE_CLASS_COMPUTER_SCHEMA,
        statements: "
            -- A paired computer's class was stored as 'mac'; it is now
            -- 'computer', because callosum runs on Linux and Windows too.
            -- SQLite cannot change a column's CHECK in place, so a new column
            -- with the new allowed set takes the copied values, old spelling
            -- rewritten, and then replaces the old column. device_class was
            -- already the roster's last column, so it keeps its position.
            -- No table is dropped, so rows that reference roster stay put.
            ALTER TABLE roster ADD COLUMN device_class_new TEXT NULL
                CHECK (device_class_new IS NULL
                       OR device_class_new IN ('phone', 'sim', 'computer'));
            UPDATE roster SET device_class_new =
                CASE device_class WHEN 'mac' THEN 'computer' ELSE device_class END;
            ALTER TABLE roster DROP COLUMN device_class;
            ALTER TABLE roster RENAME COLUMN device_class_new TO device_class;
        ",
    },
    Migration {
        version: SHARE_SESSIONS_SCHEMA,
        statements: "
            CREATE TABLE share_calls (
                peer_fp TEXT NOT NULL,
                share_id TEXT NOT NULL,
                uuid_ms INTEGER NOT NULL,
                digest BLOB NOT NULL,
                epoch TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('running','recorded','not_run','ambiguous')),
                attempt INTEGER NOT NULL,
                owner TEXT NOT NULL,
                outcome_kind TEXT,
                outcome_body BLOB,
                created_ms INTEGER NOT NULL,
                settled_ms INTEGER,
                PRIMARY KEY (peer_fp, share_id)
            );
            CREATE INDEX share_calls_retention ON share_calls (created_ms)
                WHERE state != 'running';
            CREATE INDEX share_calls_running ON share_calls (state)
                WHERE state = 'running';
            CREATE INDEX share_calls_bodies ON share_calls (settled_ms)
                WHERE state = 'recorded' AND outcome_body IS NOT NULL;
            CREATE TABLE share_prune_boundary (
                peer_fp TEXT PRIMARY KEY,
                through_uuid_ms INTEGER NOT NULL
            );
        ",
    },
    Migration {
        version: 51,
        statements: "
            CREATE TABLE rdv_registry_approval_keys (
                peer_pubkey_hex TEXT PRIMARY KEY,
                ed25519_pubkey_hex TEXT NOT NULL,
                binding TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 52,
        statements: "
            CREATE TABLE rdv_device_notice_seen (
                binding TEXT NOT NULL,
                notice_id TEXT NOT NULL,
                state_version TEXT NOT NULL,
                family TEXT NOT NULL CHECK (family IN ('approval','removal','merge')),
                operation_id TEXT NOT NULL,
                resolved INTEGER NOT NULL CHECK (resolved IN (0,1)),
                received_at_ms INTEGER NOT NULL,
                PRIMARY KEY (binding, notice_id, state_version)
            );
            CREATE INDEX rdv_device_notice_operation
                ON rdv_device_notice_seen (binding, family, operation_id);
            CREATE INDEX rdv_device_notice_retention
                ON rdv_device_notice_seen (received_at_ms);
        ",
    },
    Migration {
        version: 53,
        statements: "
            ALTER TABLE roster ADD COLUMN attest_public_key BLOB
                CHECK (attest_public_key IS NULL OR
                    (typeof(attest_public_key) = 'blob' AND length(attest_public_key) = 65));
            ALTER TABLE roster ADD COLUMN attest_counter INTEGER
                CHECK (attest_counter IS NULL OR
                    (typeof(attest_counter) = 'integer' AND attest_counter BETWEEN 0 AND 4294967295));
            ALTER TABLE roster ADD COLUMN build_class TEXT
                CHECK (build_class IS NULL OR build_class IN ('production'));
        ",
    },
    Migration {
        version: 54,
        statements: "
            ALTER TABLE qr_pairing_windows ADD COLUMN attest_public_key BLOB
                CHECK (attest_public_key IS NULL OR
                    (typeof(attest_public_key) = 'blob' AND length(attest_public_key) = 65));
        ",
    },
    Migration {
        version: 55,
        // An attest-only window names the already-paired phone it may record
        // a release-build proof for; NULL on an ordinary pairing window.
        statements: "
            ALTER TABLE qr_pairing_windows ADD COLUMN attest_target_pubkey TEXT
                CHECK (attest_target_pubkey IS NULL OR
                    (typeof(attest_target_pubkey) = 'text' AND length(attest_target_pubkey) = 64
                     AND attest_target_pubkey NOT GLOB '*[^0-9a-f]*'));
        ",
    },
    Migration {
        version: 56,
        // Computer pairing windows (fed-wire §3.8), one active per computer.
        // A window names the other computer's key and pins, when it opens,
        // the dialer/acceptor role and the target's registry coordinates the
        // grant compares against. `held` is the acceptor's provisional hold
        // after message 2; `owned` and `consumed` follow the one-exchange
        // rules, and a restart turns either into `failed` for good.
        //
        // Ids start above 2^32 so a window id names one window across QR and
        // computer pairing: `callosum.pairing_cancel` takes either kind.
        statements: "
            CREATE TABLE cpair_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                generation INTEGER NOT NULL UNIQUE CHECK (generation > 0),
                target_pubkey_hex TEXT NOT NULL CHECK (length(target_pubkey_hex) = 64
                    AND target_pubkey_hex NOT GLOB '*[^0-9a-f]*'),
                target_name TEXT NULL,
                role TEXT NOT NULL CHECK (role IN ('dialer', 'acceptor')),
                pinned_roster_version INTEGER NOT NULL CHECK (pinned_roster_version >= 0),
                pinned_enrollment_id TEXT NULL,
                pinned_supersession_generation TEXT NULL,
                opened_at_ms INTEGER NOT NULL CHECK (opened_at_ms >= 0),
                expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0),
                state TEXT NOT NULL CHECK (state IN ('open', 'held', 'owned', 'consumed',
                    'granted', 'failed', 'declined', 'expired')),
                hold_token TEXT NULL CHECK ((state = 'held') = (hold_token IS NOT NULL)),
                owner TEXT NULL,
                claimed_at_ms INTEGER NULL,
                own_machine_id TEXT NULL,
                peer_machine_id TEXT NULL,
                end_detail TEXT NULL,
                ended_at_ms INTEGER NULL
            );
            CREATE UNIQUE INDEX cpair_one_active_window ON cpair_windows ((1))
                WHERE state IN ('open', 'held', 'owned', 'consumed');
            INSERT INTO sqlite_sequence (name, seq) VALUES ('cpair_windows', 4294967296);
        ",
    },
    Migration {
        version: 57,
        // A computer pairing hold's own deadline: a `held` row past it reads
        // as `open`, so a hold whose connection or caller vanished can never
        // outlast its 10 s bound, whatever was cancelled.
        statements: "
            ALTER TABLE cpair_windows ADD COLUMN hold_expires_at_ms INTEGER NULL;
        ",
    },
    Migration {
        version: 58,
        statements: "
            CREATE TABLE peer_sharing (
                peer_pubkey_hex TEXT NOT NULL,
                module TEXT NOT NULL,
                share TEXT NOT NULL,
                approved_operations TEXT NOT NULL,
                approved_digest TEXT NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, module, share)
            );
        ",
    },
    Migration {
        version: 59,
        statements: "
            CREATE TABLE rdv_own_registry_name (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                own_pubkey_hex TEXT NOT NULL,
                name TEXT NOT NULL,
                binding TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 60,
        statements: "
            CREATE TABLE dedup_ledger_v60 (
                peer_fp TEXT NOT NULL,
                incarnation TEXT NOT NULL,
                seq INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('admitted', 'recorded', 'not_dispatched')),
                outcome_kind TEXT NULL,
                outcome_body BLOB NULL,
                admitted_ms INTEGER NOT NULL,
                recorded_ms INTEGER NULL,
                admitted_reachable_ms INTEGER NOT NULL DEFAULT 0,
                recorded_reachable_ms INTEGER NULL,
                reservation_bytes INTEGER NOT NULL DEFAULT 0,
                outcome_binary INTEGER NOT NULL DEFAULT 0
                    CHECK (outcome_binary IN (0, 1) AND (outcome_binary = 0 OR outcome_kind = 'response')),
                CHECK (state != 'not_dispatched' OR
                    (outcome_kind IS NULL AND outcome_body IS NULL AND outcome_binary = 0
                     AND reservation_bytes = 0 AND recorded_ms IS NOT NULL
                     AND recorded_reachable_ms IS NOT NULL)),
                PRIMARY KEY (peer_fp, incarnation, seq)
            );
            INSERT INTO dedup_ledger_v60
                SELECT peer_fp, incarnation, seq, state, outcome_kind, outcome_body,
                       admitted_ms, recorded_ms, admitted_reachable_ms, recorded_reachable_ms,
                       reservation_bytes, outcome_binary FROM dedup_ledger;
            DROP TABLE dedup_ledger;
            ALTER TABLE dedup_ledger_v60 RENAME TO dedup_ledger;
            CREATE INDEX dedup_ledger_peer_state_seq
                ON dedup_ledger (peer_fp, incarnation, state, seq);
            CREATE INDEX dedup_ledger_orphan_reservations
                ON dedup_ledger (peer_fp, incarnation, seq)
                WHERE state = 'admitted' AND reservation_bytes > 0;
            CREATE INDEX dedup_ledger_retention_age
                ON dedup_ledger (peer_fp, incarnation,
                    COALESCE(recorded_reachable_ms, admitted_reachable_ms), seq, state);
        ",
    },
    Migration {
        version: 61,
        statements: "
            CREATE TABLE cpair_peer_evidence (
                peer_pubkey_hex TEXT PRIMARY KEY,
                window_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                attempt TEXT NOT NULL,
                roster_version INTEGER NOT NULL,
                peer_granted INTEGER NOT NULL DEFAULT 0 CHECK (peer_granted IN (0, 1))
            );
        ",
    },
    Migration {
        version: 62,
        statements: "
            CREATE TABLE federated_scope_epochs (
                peer_pubkey_hex TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL CHECK (typeof(epoch) = 'integer' AND epoch > 0),
                facts TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 63,
        statements: "
            ALTER TABLE dedup_ledger ADD COLUMN remote_claim TEXT NULL;
        ",
    },
    Migration {
        version: 64,
        statements: "
            CREATE TABLE peer_catalogs (
                peer_pubkey_hex TEXT PRIMARY KEY,
                roster_version INTEGER NOT NULL,
                catalog BLOB NOT NULL CHECK (length(catalog) <= 1048576),
                observed_ms INTEGER NOT NULL,
                away_since_ms INTEGER NULL
            );
            CREATE TRIGGER peer_catalogs_roster_update AFTER UPDATE ON roster
            WHEN NEW.provenance IS NOT OLD.provenance
                OR NEW.device_class IS NOT 'computer'
                OR NEW.device_epoch != OLD.device_epoch
                OR NEW.ceremony_counter != OLD.ceremony_counter
            BEGIN
                DELETE FROM peer_catalogs WHERE peer_pubkey_hex = NEW.peer_pubkey_hex;
            END;
            CREATE TRIGGER peer_catalogs_roster_delete AFTER DELETE ON roster
            BEGIN
                DELETE FROM peer_catalogs WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER peer_catalogs_tombstone AFTER INSERT ON rdv_tombstones
            BEGIN
                DELETE FROM peer_catalogs WHERE peer_pubkey_hex = NEW.x25519_pubkey_hex;
            END;
        ",
    },
    Migration {
        version: 65,
        statements: "
            ALTER TABLE dedup_ledger ADD COLUMN deferred INTEGER NOT NULL DEFAULT 0
                CHECK (deferred IN (0, 1));
            ALTER TABLE ledger_peer_usage ADD COLUMN deferred_row_count INTEGER NOT NULL DEFAULT 0
                CHECK (deferred_row_count >= 0);
            ALTER TABLE ledger_peer_usage ADD COLUMN deferred_reserved_bytes INTEGER NOT NULL DEFAULT 0
                CHECK (deferred_reserved_bytes >= 0);
            ALTER TABLE ledger_peer_usage ADD COLUMN deferred_settled_bytes INTEGER NOT NULL DEFAULT 0
                CHECK (deferred_settled_bytes >= 0);
        ",
    },
    Migration {
        version: 66,
        statements: "
            CREATE TABLE deferred_calls (
                request_id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                client_request_id TEXT NOT NULL,
                admission_context TEXT NOT NULL,
                target_fingerprint TEXT NOT NULL,
                pairing_id TEXT NOT NULL,
                surface TEXT NOT NULL CHECK (surface IN ('tool', 'management')),
                module TEXT NOT NULL,
                name TEXT NOT NULL,
                mutability TEXT NOT NULL CHECK (mutability IN ('pure', 'mutating')),
                request_body BLOB NULL,
                admitted_ms INTEGER NOT NULL,
                deadline_ms INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN (
                    'queued', 'dispatching', 'sent', 'outcome_pending',
                    'settled', 'never_ran', 'expired', 'cancelled', 'target_gone',
                    'source_gone', 'refused_before_send', 'outcome_unknown')),
                stop_requested INTEGER NOT NULL DEFAULT 0 CHECK (stop_requested IN (0, 1)),
                stop_reason TEXT NULL CHECK (stop_reason IN ('cancelled', 'source_gone', 'target_gone')),
                current_attempt_id TEXT NULL,
                charged_attempts INTEGER NOT NULL DEFAULT 0 CHECK (charged_attempts >= 0),
                capacity_refusals INTEGER NOT NULL DEFAULT 0 CHECK (capacity_refusals >= 0),
                not_before_ms INTEGER NOT NULL,
                last_transient_reason TEXT NULL,
                current_effect_id TEXT NULL,
                content_version TEXT NULL,
                outcome_kind TEXT NULL,
                outcome_code TEXT NULL,
                result_body BLOB NULL,
                result_size INTEGER NULL CHECK (result_size >= 0),
                result_binary INTEGER NOT NULL DEFAULT 0 CHECK (result_binary IN (0, 1)),
                terminal_ms INTEGER NULL,
                machine_name TEXT NULL,
                outbox_pending INTEGER NOT NULL DEFAULT 0 CHECK (outbox_pending IN (0, 1))
            );
            CREATE INDEX deferred_calls_target ON deferred_calls(target_fingerprint, state, terminal_ms);
            CREATE INDEX deferred_calls_namespace ON deferred_calls(namespace, state, terminal_ms);
            CREATE INDEX deferred_calls_terminal_age ON deferred_calls(terminal_ms, request_id)
                WHERE terminal_ms IS NOT NULL;
            CREATE TABLE deferred_terminal_usage (
                target_fingerprint TEXT PRIMARY KEY,
                row_count INTEGER NOT NULL CHECK (row_count >= 0),
                body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0)
            );
            CREATE TABLE deferred_terminal_stack (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                row_count INTEGER NOT NULL CHECK (row_count >= 0),
                body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0)
            );
            INSERT INTO deferred_terminal_stack VALUES (1, 0, 0);
            CREATE TRIGGER deferred_terminal_insert AFTER INSERT ON deferred_calls
                WHEN NEW.terminal_ms IS NOT NULL BEGIN
                INSERT INTO deferred_terminal_usage VALUES
                    (NEW.target_fingerprint, 1, COALESCE(LENGTH(NEW.result_body), 0))
                    ON CONFLICT(target_fingerprint) DO UPDATE SET row_count = row_count + 1,
                    body_bytes = body_bytes + COALESCE(LENGTH(NEW.result_body), 0);
                UPDATE deferred_terminal_stack SET row_count = row_count + 1,
                    body_bytes = body_bytes + COALESCE(LENGTH(NEW.result_body), 0);
            END;
            CREATE TRIGGER deferred_terminal_delete AFTER DELETE ON deferred_calls
                WHEN OLD.terminal_ms IS NOT NULL BEGIN
                UPDATE deferred_terminal_usage SET row_count = row_count - 1,
                    body_bytes = body_bytes - COALESCE(LENGTH(OLD.result_body), 0)
                    WHERE target_fingerprint = OLD.target_fingerprint;
                DELETE FROM deferred_terminal_usage WHERE row_count = 0;
                UPDATE deferred_terminal_stack SET row_count = row_count - 1,
                    body_bytes = body_bytes - COALESCE(LENGTH(OLD.result_body), 0);
            END;
            CREATE TRIGGER deferred_terminal_update AFTER UPDATE OF terminal_ms, result_body, target_fingerprint
                ON deferred_calls BEGIN
                UPDATE deferred_terminal_usage SET row_count = row_count - 1,
                    body_bytes = body_bytes - COALESCE(LENGTH(OLD.result_body), 0)
                    WHERE target_fingerprint = OLD.target_fingerprint AND OLD.terminal_ms IS NOT NULL;
                UPDATE deferred_terminal_stack SET row_count = row_count - 1,
                    body_bytes = body_bytes - COALESCE(LENGTH(OLD.result_body), 0)
                    WHERE OLD.terminal_ms IS NOT NULL;
                INSERT INTO deferred_terminal_usage SELECT NEW.target_fingerprint, 1,
                    COALESCE(LENGTH(NEW.result_body), 0) WHERE NEW.terminal_ms IS NOT NULL
                    ON CONFLICT(target_fingerprint) DO UPDATE SET row_count = row_count + 1,
                    body_bytes = body_bytes + COALESCE(LENGTH(NEW.result_body), 0);
                DELETE FROM deferred_terminal_usage WHERE row_count = 0;
                UPDATE deferred_terminal_stack SET row_count = row_count + 1,
                    body_bytes = body_bytes + COALESCE(LENGTH(NEW.result_body), 0)
                    WHERE NEW.terminal_ms IS NOT NULL;
            END;
            CREATE TABLE deferred_receipts (
                namespace TEXT NOT NULL,
                client_request_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                digest BLOB NOT NULL CHECK (length(digest) = 32),
                client_timestamp_ms INTEGER NOT NULL,
                inserted_ms INTEGER NOT NULL,
                PRIMARY KEY (namespace, client_request_id)
            );
            CREATE INDEX deferred_receipts_age ON deferred_receipts(inserted_ms);
            CREATE TABLE deferred_retirement_boundary (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                retired_through_ms INTEGER NOT NULL
            );
            CREATE TABLE deferred_outbox (
                request_id TEXT PRIMARY KEY REFERENCES deferred_calls(request_id),
                created_ms INTEGER NOT NULL,
                not_before_ms INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
            );
            ALTER TABLE send_log ADD COLUMN outcome_code TEXT NULL;
            ALTER TABLE send_log ADD COLUMN deferred_request_id TEXT NULL;
            ALTER TABLE send_log ADD COLUMN outcome_binary INTEGER NOT NULL DEFAULT 0
                CHECK (outcome_binary IN (0, 1));
            CREATE INDEX send_log_deferred ON send_log(deferred_request_id)
                WHERE deferred_request_id IS NOT NULL;
        ",
    },
    Migration {
        version: 67,
        statements: "
            ALTER TABLE peer_sharing ADD COLUMN approval_kind TEXT NOT NULL DEFAULT 'snapshot'
                CHECK (approval_kind IN ('snapshot', 'all_declared', 'off')
                    AND (approval_kind != 'all_declared' OR (module = 'claustrum' AND share = 'vault')));
            UPDATE peer_sharing SET approval_kind = 'all_declared'
                WHERE module = 'claustrum' AND share = 'vault';
            -- The one-time default for computers that are paired now: every
            -- provenance except the pending, revoked and ended ones. The filter
            -- names the excluded values because the store's trust-mint scanner
            -- counts every verified-provenance literal in production SQL as a
            -- write of trust, and this statement only reads the roster.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'claustrum', 'vault', '[]', '', 'all_declared'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_vault_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_vault_default_v1', 0);
        ",
    },
    Migration {
        version: 68,
        statements: "
            -- A phone's config-approval key: the P-256 public key (SEC1,
            -- uncompressed) its Secure Enclave signs settings approvals with.
            -- One key per pairing of a peer; unpair, re-pair and roster
            -- retirement delete the row with the pairing it belongs to.
            CREATE TABLE consent_keys (
                peer_pubkey_hex TEXT NOT NULL,
                pairing_id TEXT NOT NULL,
                public_key BLOB NOT NULL CHECK (length(public_key) = 65),
                registered_ms INTEGER NOT NULL CHECK (registered_ms >= 0),
                PRIMARY KEY (peer_pubkey_hex, pairing_id)
            );
        ",
    },
    Migration {
        version: 69,
        statements: "
            CREATE TABLE hub (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                kind TEXT NOT NULL CHECK (kind IN ('computer', 'none')),
                fingerprint TEXT,
                generation INTEGER NOT NULL CHECK (generation >= 0),
                set_by TEXT NOT NULL CHECK (length(set_by) = 32),
                spki_sha256 TEXT,
                leaf_port INTEGER CHECK (leaf_port BETWEEN 1 AND 65535),
                CHECK ((kind = 'computer' AND length(fingerprint) = 32)
                    OR (kind = 'none' AND fingerprint IS NULL)),
                CHECK ((spki_sha256 IS NULL AND leaf_port IS NULL)
                    OR (length(spki_sha256) = 64 AND leaf_port IS NOT NULL))
            );
        ",
    },
    Migration {
        version: 70,
        statements: "
            CREATE TABLE device_removed_outbox (
                fingerprint TEXT NOT NULL,
                removal_id TEXT NOT NULL,
                PRIMARY KEY (fingerprint, removal_id)
            );
        ",
    },
    Migration {
        version: 71,
        statements: "
            -- Sign-up only: future hub operations still need operator approval.
            -- Exclude pending, revoked and ended provenance as in the vault rollout.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'ckbus', 'hub', '[\"ckbus.hub_leaf_issue\"]',
                    '299f6e57526e27dbabbb8dc72a9a3754270f882025202b62f4ea39152f1cc2b9', 'snapshot'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_hub_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_hub_default_v1', 0);
        ",
    },
    Migration {
        version: 72,
        statements: "
            ALTER TABLE fed_identity ADD COLUMN public_key_hex TEXT;
            ALTER TABLE fed_identity ADD COLUMN ed25519_public_key_hex TEXT;
            CREATE TABLE fed_enrollment_state (
                name TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: 73,
        statements: "
            ALTER TABLE device_removed_outbox ADD COLUMN box_id TEXT NULL
                CHECK (box_id IS NULL
                       OR (length(box_id) = 32
                           AND box_id NOT GLOB '*[^0-9a-f]*'));
        ",
    },
    Migration {
        version: 74,
        statements: "
            -- As with the class rename, swap the column in place so roster
            -- foreign keys keep their target. Suspend the catalog trigger while
            -- copying the class, since the copy is not a change in authority.
            DROP TRIGGER peer_catalogs_roster_update;
            ALTER TABLE roster ADD COLUMN device_class_new TEXT NULL
                CHECK (device_class_new IS NULL
                       OR device_class_new IN ('phone', 'sim', 'computer', 'app'));
            UPDATE roster SET device_class_new = device_class;
            ALTER TABLE roster DROP COLUMN device_class;
            ALTER TABLE roster RENAME COLUMN device_class_new TO device_class;
            CREATE TRIGGER peer_catalogs_roster_update AFTER UPDATE ON roster
            WHEN NEW.provenance IS NOT OLD.provenance
                OR NEW.device_class IS NOT 'computer'
                OR NEW.device_epoch != OLD.device_epoch
                OR NEW.ceremony_counter != OLD.ceremony_counter
            BEGIN
                DELETE FROM peer_catalogs WHERE peer_pubkey_hex = NEW.peer_pubkey_hex;
            END;

            -- QR windows have a required class with no default. Rebuild both
            -- tables to preserve that constraint and the attempt foreign key.
            CREATE TABLE qr_pairing_windows_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                psk BLOB NOT NULL CHECK (length(psk) = 32),
                device_class TEXT NOT NULL CHECK (device_class IN ('phone', 'sim', 'app')),
                expose_group TEXT NOT NULL,
                opened_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('open','claimed','pending','granted','declined','expired')),
                peer_pubkey_hex TEXT, source TEXT, device_name TEXT,
                claimed_at_ms INTEGER, words_hash BLOB,
                expected_roster_version INTEGER, expected_enrollment_id TEXT,
                failed_trials INTEGER NOT NULL DEFAULT 0,
                attest_public_key BLOB CHECK (attest_public_key IS NULL OR
                    (typeof(attest_public_key) = 'blob' AND length(attest_public_key) = 65)),
                attest_target_pubkey TEXT CHECK (attest_target_pubkey IS NULL OR
                    (typeof(attest_target_pubkey) = 'text' AND length(attest_target_pubkey) = 64
                     AND attest_target_pubkey NOT GLOB '*[^0-9a-f]*'))
            );
            INSERT INTO qr_pairing_windows_new SELECT * FROM qr_pairing_windows;
            -- Deleted window ids must not be reused after upgrading.
            DELETE FROM sqlite_sequence WHERE name = 'qr_pairing_windows_new';
            UPDATE sqlite_sequence SET name = 'qr_pairing_windows_new'
                WHERE name = 'qr_pairing_windows';
            CREATE TABLE qr_foreign_attempts_new (
                window_id INTEGER NOT NULL REFERENCES qr_pairing_windows_new(id),
                source TEXT NOT NULL, PRIMARY KEY (window_id, source)
            );
            INSERT INTO qr_foreign_attempts_new SELECT * FROM qr_foreign_attempts;
            DROP TABLE qr_foreign_attempts;
            DROP TABLE qr_pairing_windows;
            ALTER TABLE qr_pairing_windows_new RENAME TO qr_pairing_windows;
            ALTER TABLE qr_foreign_attempts_new RENAME TO qr_foreign_attempts;
            CREATE UNIQUE INDEX qr_one_active_window ON qr_pairing_windows ((1))
                WHERE state IN ('open','claimed','pending');
        ",
    },
    Migration {
        version: 75,
        statements: "
            ALTER TABLE rdv_registry_platform ADD COLUMN enrollment_id TEXT;
            ALTER TABLE rdv_registry_platform ADD COLUMN supersession_generation TEXT;
            ALTER TABLE rdv_registry_platform ADD COLUMN capabilities TEXT;
            CREATE TABLE remote_pair_windows (
                generation INTEGER PRIMARY KEY AUTOINCREMENT,
                window_id BLOB NOT NULL UNIQUE CHECK (length(window_id) = 16),
                confirmer TEXT NOT NULL,
                confirmer_generation INTEGER NOT NULL,
                session_id TEXT NOT NULL,
                device TEXT NOT NULL,
                enrollment_id TEXT NOT NULL,
                supersession TEXT NULL,
                roster_version INTEGER NOT NULL,
                class TEXT NOT NULL CHECK (class IN ('phone', 'app')),
                profile TEXT NOT NULL,
                profile_digest BLOB NOT NULL CHECK (length(profile_digest) = 32),
                opened_ms INTEGER NOT NULL,
                deadline_ms INTEGER NOT NULL,
                owner TEXT NULL,
                dead INTEGER NOT NULL DEFAULT 0 CHECK (dead IN (0, 1)),
                terminal_receipt INTEGER NOT NULL DEFAULT 1 CHECK (terminal_receipt IN (0, 1)),
                crossed INTEGER NOT NULL DEFAULT 0 CHECK (crossed IN (0, 1)),
                transcript BLOB NULL CHECK (transcript IS NULL OR length(transcript) = 32),
                consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1))
            );
            CREATE UNIQUE INDEX remote_pair_window_confirmer ON remote_pair_windows(confirmer) WHERE dead = 0;
            CREATE UNIQUE INDEX remote_pair_window_device ON remote_pair_windows(device) WHERE dead = 0;
            CREATE TABLE remote_pair_opens (
                confirmer TEXT NOT NULL,
                generation INTEGER NOT NULL,
                opened_ms INTEGER NOT NULL,
                PRIMARY KEY (confirmer, generation)
            );
            CREATE INDEX remote_pair_opens_age ON remote_pair_opens(opened_ms);
            CREATE TABLE remote_pair_receipts (
                device TEXT NOT NULL,
                window_id BLOB NOT NULL CHECK (length(window_id) = 16),
                generation INTEGER NOT NULL,
                transcript BLOB NULL CHECK (transcript IS NULL OR length(transcript) = 32),
                pairing_id TEXT NULL,
                expires_ms INTEGER NOT NULL,
                PRIMARY KEY (device, window_id, generation)
            );
            CREATE INDEX remote_pair_receipts_age ON remote_pair_receipts(expires_ms);
            CREATE TABLE remote_pair_profile_commits (
                window_id BLOB NOT NULL CHECK (length(window_id) = 16),
                generation INTEGER NOT NULL,
                device TEXT NOT NULL,
                pairing_generation INTEGER NOT NULL,
                profile TEXT NOT NULL,
                PRIMARY KEY (window_id, generation)
            );
            CREATE TABLE remote_pair_permissions (
                peer_pubkey_hex TEXT PRIMARY KEY REFERENCES roster(peer_pubkey_hex) ON DELETE CASCADE,
                pairing_generation INTEGER NOT NULL,
                phone INTEGER NOT NULL CHECK (phone IN (0, 1)),
                app INTEGER NOT NULL CHECK (app IN (0, 1))
            );
            CREATE TABLE remote_pair_grants (
                peer_pubkey_hex TEXT PRIMARY KEY REFERENCES roster(peer_pubkey_hex) ON DELETE CASCADE,
                pairing_generation INTEGER NOT NULL,
                confirmer TEXT NOT NULL,
                vault_held INTEGER NOT NULL CHECK (vault_held IN (0, 1))
            );
            CREATE INDEX remote_pair_grants_confirmer ON remote_pair_grants(confirmer);

            CREATE TRIGGER remote_pair_roster_update AFTER UPDATE ON roster
            WHEN NEW.provenance IS NOT OLD.provenance
                OR NEW.device_class IS NOT OLD.device_class
                OR NEW.device_epoch != OLD.device_epoch
                OR NEW.ceremony_counter != OLD.ceremony_counter
            BEGIN
                DELETE FROM remote_pair_permissions WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                DELETE FROM remote_pair_grants WHERE peer_pubkey_hex = OLD.peer_pubkey_hex
                    AND NEW.ceremony_counter != OLD.ceremony_counter;
                DELETE FROM remote_pair_profile_commits WHERE device = OLD.peer_pubkey_hex;
                DELETE FROM remote_pair_receipts WHERE device = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER remote_pair_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM remote_pair_permissions WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                DELETE FROM remote_pair_grants WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                DELETE FROM remote_pair_profile_commits WHERE device = OLD.peer_pubkey_hex;
                DELETE FROM remote_pair_receipts WHERE device = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER remote_pair_tombstone AFTER INSERT ON rdv_tombstones BEGIN
                DELETE FROM remote_pair_profile_commits WHERE device = NEW.x25519_pubkey_hex;
                DELETE FROM remote_pair_receipts WHERE device = NEW.x25519_pubkey_hex;
            END;
        ",
    },
    Migration {
        version: HUB_JOINED_SCHEMA,
        statements: "
            CREATE TABLE hub_joined (
                peer_key_hex TEXT PRIMARY KEY NOT NULL REFERENCES roster(peer_pubkey_hex)
            );
            CREATE TABLE hub_peer_choices (
                peer_key_hex TEXT PRIMARY KEY NOT NULL REFERENCES roster(peer_pubkey_hex),
                fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 32)
            );
            -- Existing verified computers already exchanged hub choices without a hold.
            INSERT INTO hub_joined (peer_key_hex)
                SELECT peer_pubkey_hex FROM roster WHERE device_class = 'computer'
                AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned');

            CREATE TRIGGER hub_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM hub_joined WHERE peer_key_hex = OLD.peer_pubkey_hex;
                DELETE FROM hub_peer_choices WHERE peer_key_hex = OLD.peer_pubkey_hex;
            END;
        ",
    },
    Migration {
        version: crate::sharing::HUB_MOVE_SHARING_SCHEMA,
        statements: "
            -- Preserve any existing switch choice and exclude unverified peers.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'entorhinal', 'hub-move', '[\"hub.move_status\"]',
                    '7c853d2b60c8e539ecc0d21c6512bd9ac9590630d4c168724bfeefba268c643c', 'snapshot'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_hub_move_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_hub_move_default_v1', 0);
        ",
    },
    Migration {
        version: 78,
        statements: "
            DROP TABLE deferred_outbox;
            DROP TABLE deferred_calls;
            DROP TABLE deferred_receipts;
            DROP TABLE deferred_retirement_boundary;
            DROP TABLE deferred_terminal_usage;
            DROP TABLE deferred_terminal_stack;
            DROP INDEX send_log_deferred;
            ALTER TABLE send_log DROP COLUMN deferred_request_id;
            ALTER TABLE dedup_ledger DROP COLUMN deferred;
            ALTER TABLE ledger_peer_usage DROP COLUMN deferred_row_count;
            ALTER TABLE ledger_peer_usage DROP COLUMN deferred_reserved_bytes;
            ALTER TABLE ledger_peer_usage DROP COLUMN deferred_settled_bytes;
        ",
    },
    Migration {
        version: DECLARED_OPERATION_OFF_SCHEMA,
        statements: "
            CREATE TABLE declared_operation_off (
                peer_pubkey_hex TEXT NOT NULL,
                module TEXT NOT NULL,
                surface TEXT NOT NULL CHECK (surface IN ('management', 'tool')),
                name TEXT NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, module, surface, name)
            ) WITHOUT ROWID;
        ",
    },
    Migration {
        version: 80,
        statements: "
            CREATE TABLE fed_enrollment_seal_intent (
                public_key_hex TEXT PRIMARY KEY NOT NULL
            );
            CREATE TABLE fed_enrollment_previous_seal (
                id INTEGER PRIMARY KEY CHECK (id = 0),
                public_key_hex TEXT
            );
        ",
    },
    Migration {
        version: DEVICE_ACCESS_SCHEMA,
        statements: "
            CREATE TABLE device_access_revisions (
                peer_pubkey_hex TEXT PRIMARY KEY NOT NULL,
                revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 0)
            ) WITHOUT ROWID;
            CREATE TABLE device_access_choices (
                peer_pubkey_hex TEXT NOT NULL,
                pairing_id TEXT NOT NULL,
                position INTEGER NOT NULL CHECK (position > 0),
                choice TEXT NOT NULL CHECK (json_valid(choice)),
                PRIMARY KEY (peer_pubkey_hex, pairing_id, position)
            ) WITHOUT ROWID;
            CREATE TABLE device_access_replays (
                peer_pubkey_hex TEXT NOT NULL,
                pairing_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                position INTEGER NOT NULL CHECK (position > 0),
                saved_ms INTEGER NOT NULL,
                body BLOB NOT NULL,
                PRIMARY KEY (peer_pubkey_hex, pairing_id, request_id),
                UNIQUE (peer_pubkey_hex, pairing_id, position)
            ) WITHOUT ROWID;
            INSERT INTO device_access_choices (peer_pubkey_hex, pairing_id, position, choice)
            SELECT d.peer_pubkey_hex, i.incarnation || ':' || r.ceremony_counter,
                   ROW_NUMBER() OVER (PARTITION BY d.peer_pubkey_hex ORDER BY d.module, d.surface, d.name),
                   json_object('change', json_object('module', d.module, 'surface', d.surface,
                                                    'name', d.name, 'enabled', json('false')))
              FROM declared_operation_off d
              JOIN roster r ON r.peer_pubkey_hex = d.peer_pubkey_hex
              JOIN fed_identity i ON i.id = 0;
            INSERT INTO device_access_revisions (peer_pubkey_hex, revision)
            SELECT DISTINCT peer_pubkey_hex, 1 FROM device_access_choices;
            DROP TABLE declared_operation_off;
        ",
    },
    Migration {
        version: PAIRED_DEVICE_SCHEMA,
        statements: "
            CREATE TABLE permission_groups (
                name TEXT PRIMARY KEY NOT NULL CHECK (name <> ''),
                expose TEXT NOT NULL CHECK (json_valid(expose) AND json_type(expose) = 'array'),
                share_operations TEXT NOT NULL CHECK (json_valid(share_operations) AND json_type(share_operations) = 'array')
            ) WITHOUT ROWID;
            CREATE TABLE paired_devices (
                public_key_hex TEXT PRIMARY KEY NOT NULL CHECK (length(public_key_hex) = 64),
                name TEXT NOT NULL,
                address TEXT,
                bind_session TEXT NOT NULL CHECK (bind_session <> ''),
                permission_group TEXT REFERENCES permission_groups(name)
            ) WITHOUT ROWID;
            CREATE TABLE remote_pair_groups (
                class TEXT PRIMARY KEY NOT NULL CHECK (class IN ('phone', 'app')),
                permission_group TEXT NOT NULL REFERENCES permission_groups(name)
            ) WITHOUT ROWID;
            CREATE TABLE device_configuration_state (
                id INTEGER PRIMARY KEY CHECK (id = 0),
                revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 0),
                legacy_import TEXT CHECK (legacy_import IS NULL OR json_valid(legacy_import))
            );
            INSERT INTO device_configuration_state (id, revision) VALUES (0, 0);
            ALTER TABLE rdv_pairing_ceremonies ADD COLUMN device_name TEXT;
            ALTER TABLE rdv_pairing_ceremonies ADD COLUMN device_group TEXT;
            ALTER TABLE rdv_pairing_ceremonies ADD COLUMN device_class TEXT;
            ALTER TABLE qr_credential_selector ADD COLUMN vault INTEGER NOT NULL DEFAULT 0 CHECK (vault IN (0, 1));
         ",
    },
    Migration {
        version: 83,
        statements: "
            CREATE TABLE remote_pair_windows_new (
                generation INTEGER PRIMARY KEY AUTOINCREMENT,
                window_id BLOB NOT NULL UNIQUE CHECK (length(window_id) = 16),
                confirmer TEXT NOT NULL,
                confirmer_generation INTEGER NOT NULL,
                session_id TEXT NOT NULL,
                device TEXT NOT NULL,
                enrollment_id TEXT NOT NULL,
                supersession TEXT NULL,
                roster_version INTEGER NOT NULL,
                class TEXT NOT NULL CHECK (class IN ('phone', 'app')),
                profile TEXT,
                profile_digest BLOB CHECK (length(profile_digest) = 32),
                opened_ms INTEGER NOT NULL,
                deadline_ms INTEGER NOT NULL,
                owner TEXT NULL,
                dead INTEGER NOT NULL DEFAULT 0 CHECK (dead IN (0, 1)),
                terminal_receipt INTEGER NOT NULL DEFAULT 1 CHECK (terminal_receipt IN (0, 1)),
                crossed INTEGER NOT NULL DEFAULT 0 CHECK (crossed IN (0, 1)),
                transcript BLOB NULL CHECK (transcript IS NULL OR length(transcript) = 32),
                consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
                CHECK ((profile IS NULL) = (profile_digest IS NULL))
            );
            INSERT INTO remote_pair_windows_new SELECT * FROM remote_pair_windows;
            -- Preserve issued generations even when their windows were deleted.
            DELETE FROM sqlite_sequence WHERE name = 'remote_pair_windows_new';
            UPDATE sqlite_sequence SET name = 'remote_pair_windows_new'
                WHERE name = 'remote_pair_windows';
            DROP TABLE remote_pair_windows;
            ALTER TABLE remote_pair_windows_new RENAME TO remote_pair_windows;
            CREATE UNIQUE INDEX remote_pair_window_confirmer ON remote_pair_windows(confirmer) WHERE dead = 0;
            CREATE UNIQUE INDEX remote_pair_window_device ON remote_pair_windows(device) WHERE dead = 0;
        ",
    },
    Migration {
        version: 84,
        statements: "
            CREATE INDEX IF NOT EXISTS rdv_join_notices_acknowledged_age
                ON rdv_join_notices (acked_at_ms, join_event_id) WHERE acked_at_ms IS NOT NULL;
            CREATE INDEX IF NOT EXISTS qr_pairing_windows_terminal_age
                ON qr_pairing_windows (MAX(expires_at_ms, COALESCE(claimed_at_ms, opened_at_ms) + 120000), id)
                WHERE state IN ('granted','declined','expired');
         ",
    },
    Migration {
        version: 85,
        statements: "
            ALTER TABLE fed_enrollment_seal_intent ADD COLUMN challenge_id TEXT;
            CREATE INDEX fed_enrollment_seal_intent_challenge
                ON fed_enrollment_seal_intent (challenge_id);
        ",
    },
    // The age cutoff the last audit prune used. Age pruning may advance it
    // only as fast as real time passes, so a forward clock step cannot delete
    // the whole log at once. A table of its own, created only if absent, so
    // the migration can run again over a store whose recorded version was
    // rolled back.
    Migration {
        version: 86,
        statements: "
            CREATE TABLE IF NOT EXISTS fed_audit_age_cutoff (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                cutoff_unix_ms INTEGER NOT NULL
            );
        ",
    },
    // Audit chain breaks whose rows were copied to an evidence file beside the
    // store before pruning sealed past them. Health reports the newest one not
    // yet acknowledged; `ck callosum audit acknowledge-break` only sets
    // `acknowledged_at_unix_ms`. Created only if absent, like migration 86.
    Migration {
        version: 87,
        statements: "
            CREATE TABLE IF NOT EXISTS fed_audit_breaks (
                row_id INTEGER PRIMARY KEY,
                evidence_file TEXT NOT NULL,
                found_at_unix_ms INTEGER NOT NULL,
                acknowledged_at_unix_ms INTEGER NULL
            );
        ",
    },
    // Devices a trust import restored that no signed account registry
    // snapshot has listed since, and that have not been paired again. Each is
    // refused new sessions until one of those happens, because a device the
    // account removed after the backup would otherwise come back trusted.
    // Every trust import writes a row for each device it restored. A signed
    // snapshot bound to this computer's account, or a new pairing, deletes
    // that device's row; at startup every row is deleted when the computer is
    // not signed in to an account, since no account can remove its devices.
    Migration {
        version: 88,
        statements: "
            CREATE TABLE IF NOT EXISTS trust_restore_unconfirmed (
                peer_pubkey_hex TEXT PRIMARY KEY,
                restored_at_ms INTEGER NOT NULL
            );
        ",
    },
    Migration {
        version: 89,
        statements: "
            CREATE INDEX rdv_ack_outbox_publication_order
                ON rdv_ack_outbox (requested_at_ms, join_event_id);
            CREATE INDEX cpair_windows_terminal_age
                ON cpair_windows (ended_at_ms, id)
                WHERE state IN ('granted','failed','declined','expired');
        ",
    },
    Migration {
        version: 90,
        // Existing queued removals have no recorded enqueue timestamp.
        statements: "ALTER TABLE device_removed_outbox ADD COLUMN enqueued_at_ms INTEGER;",
    },
    Migration {
        version: 91,
        statements: "
            CREATE TABLE fed_roster_revision (
                id INTEGER PRIMARY KEY CHECK(id = 1), revision INTEGER NOT NULL
            );
            INSERT INTO fed_roster_revision VALUES (1, 0);
            CREATE TRIGGER fed_roster_revision_roster_insert AFTER INSERT ON roster BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_roster_update AFTER UPDATE ON roster BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_roster_delete AFTER DELETE ON roster BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_hold_insert AFTER INSERT ON trust_restore_unconfirmed BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_hold_update AFTER UPDATE ON trust_restore_unconfirmed BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_hold_delete AFTER DELETE ON trust_restore_unconfirmed BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_tombstone_insert AFTER INSERT ON rdv_tombstones BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_supersession_insert AFTER INSERT ON rdv_supersession BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_supersession_update AFTER UPDATE ON rdv_supersession BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_supersession_delete AFTER DELETE ON rdv_supersession BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_grant_insert AFTER INSERT ON remote_pair_grants BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_grant_update AFTER UPDATE ON remote_pair_grants BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE TRIGGER fed_roster_revision_grant_delete AFTER DELETE ON remote_pair_grants BEGIN
                UPDATE fed_roster_revision SET revision = revision + 1 WHERE id = 1;
            END;
            CREATE INDEX roster_next_grace ON roster(session_assertion_anchor_ms)
                WHERE provenance = 'org_member';
        ",
    },
    Migration {
        version: 92,
        statements: "ALTER TABLE fed_identity ADD COLUMN effect_incarnation TEXT;",
    },
    Migration {
        version: 93,
        statements: "
            -- Apps could not use vault operations before this upgrade, so no
            -- existing remote app grant has had its vault access confirmed.
            UPDATE remote_pair_grants SET vault_held = 1
                WHERE EXISTS (SELECT 1 FROM roster
                    WHERE roster.peer_pubkey_hex = remote_pair_grants.peer_pubkey_hex
                    AND roster.ceremony_counter = remote_pair_grants.pairing_generation
                    AND roster.device_class = 'app');
        ",
    },
    Migration {
        version: 94,
        statements: "
            -- The canonical RSA-2048 SPKI is 294 bytes; keep existing SEC1 keys.
            CREATE TABLE consent_keys_new (
                peer_pubkey_hex TEXT NOT NULL,
                pairing_id TEXT NOT NULL,
                public_key BLOB NOT NULL CHECK (length(public_key) IN (65, 294)),
                registered_ms INTEGER NOT NULL CHECK (registered_ms >= 0),
                PRIMARY KEY (peer_pubkey_hex, pairing_id)
            );
            INSERT INTO consent_keys_new (peer_pubkey_hex, pairing_id, public_key, registered_ms)
                SELECT peer_pubkey_hex, pairing_id, public_key, registered_ms FROM consent_keys;
            DROP TABLE consent_keys;
            ALTER TABLE consent_keys_new RENAME TO consent_keys;
        ",
    },
    Migration {
        version: crate::sharing::ALFONSO_COORDINATION_SHARING_SCHEMA,
        statements: "
            -- Grant the paired-computer default once without overriding any switch choice.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'prefrontal', 'alfonso-coordination',
                    '[\"fleet.board_item\",\"fleet.waits_on\",\"fleet.workspace_read\"]',
                    'afe483030b49ce28975e5eb2c8a1cf7deff6c6e62d790883d8d17ec2f89cffb5', 'snapshot'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_alfonso_coordination_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_alfonso_coordination_default_v1', 0);
        ",
    },
    Migration {
        version: APPROVAL_KEY_REMOVALS_SCHEMA,
        statements: "
            ALTER TABLE consent_keys ADD COLUMN source TEXT NOT NULL DEFAULT 'self'
                CHECK (source IN ('self', 'vouched'));
            ALTER TABLE consent_keys ADD COLUMN vouched_by TEXT
                CHECK (vouched_by IS NULL OR (source = 'vouched' AND length(vouched_by) = 64
                    AND vouched_by NOT GLOB '*[^0-9a-f]*'));
            ALTER TABLE consent_keys ADD COLUMN fleet_since_ms INTEGER CHECK (fleet_since_ms >= 0);
            UPDATE consent_keys SET source = 'vouched' WHERE peer_pubkey_hex IN (
                SELECT peer_pubkey_hex FROM roster WHERE device_class = 'app'
            );
            UPDATE consent_keys SET fleet_since_ms = registered_ms;
            CREATE INDEX consent_keys_vouched_by ON consent_keys(vouched_by) WHERE vouched_by IS NOT NULL;
            CREATE TABLE approval_key_removals (
                fingerprint TEXT NOT NULL PRIMARY KEY
                    CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
                removed_ms INTEGER NOT NULL CHECK (typeof(removed_ms) = 'integer' AND removed_ms >= 0)
            );
        ",
    },
    Migration {
        version: FLEET_CARRIER_SCHEMA,
        statements: "
            ALTER TABLE approval_key_removals ADD COLUMN public_key BLOB
                CHECK (public_key IS NULL OR (typeof(public_key) = 'blob' AND length(public_key) IN (65, 294)));
            CREATE TABLE fleet_containers_seen (
                fleet_id TEXT NOT NULL,
                container_hash TEXT NOT NULL,
                record_id TEXT,
                record_digest TEXT,
                issuer TEXT,
                record BLOB,
                bucket_key TEXT NOT NULL,
                outcome TEXT NOT NULL,
                delivered_at_ms INTEGER,
                delivered_to TEXT,
                PRIMARY KEY (fleet_id, container_hash)
            ) WITHOUT ROWID;
            CREATE INDEX fleet_seen_record ON fleet_containers_seen (fleet_id, record_id, record_digest);
            CREATE TABLE fleet_answers (
                fleet_id TEXT NOT NULL,
                record_id TEXT NOT NULL,
                record_digest TEXT NOT NULL,
                issuer TEXT NOT NULL,
                seq BLOB,
                answered_by TEXT NOT NULL,
                answer BLOB NOT NULL,
                record BLOB NOT NULL,
                revision_floor INTEGER NOT NULL DEFAULT 0,
                published_version INTEGER,
                PRIMARY KEY (fleet_id, record_id, record_digest)
            ) WITHOUT ROWID;
            CREATE TABLE fleet_outbox (
                fleet_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('answer', 'revoke')),
                record_id TEXT NOT NULL,
                record_digest TEXT NOT NULL,
                issuer TEXT NOT NULL,
                value BLOB NOT NULL,
                PRIMARY KEY (fleet_id, kind, record_id, record_digest)
            ) WITHOUT ROWID;
        ",
    },
    Migration {
        version: crate::sharing::SPENDING_FIGURES_SHARING_SCHEMA,
        statements: "
            -- Backfill the spending share once without overriding any switch choice.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'astrocyte', 'spending-figures', '[\"spend.share.read\"]',
                    '693df56d8e506dbd21131654d72fb12ba05b5637039d85fd8efe1376b5ab10e3', 'snapshot'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_spending_figures_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_spending_figures_default_v1', 0);
        ",
    },
    Migration {
        version: 99,
        statements: "
            CREATE TABLE presence_opt_ins (
                peer_pubkey_hex TEXT PRIMARY KEY,
                pairing_id TEXT NOT NULL
            ) WITHOUT ROWID;

            -- Pairing and key writes also run outside the daemon. Clear the
            -- opt-in in the same commit, regardless of which writer ran.
            CREATE TRIGGER presence_opt_in_roster_delete AFTER DELETE ON roster
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER presence_opt_in_roster_change
            AFTER UPDATE OF ceremony_counter, provenance, device_class ON roster
            WHEN OLD.ceremony_counter IS NOT NEW.ceremony_counter
              OR OLD.device_class IS NOT NEW.device_class
              OR OLD.provenance IS NOT NEW.provenance
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER presence_opt_in_tombstone_insert AFTER INSERT ON rdv_tombstones
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = NEW.x25519_pubkey_hex;
            END;
            CREATE TRIGGER presence_opt_in_tombstone_update AFTER UPDATE ON rdv_tombstones
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex IN (OLD.x25519_pubkey_hex, NEW.x25519_pubkey_hex);
            END;
            CREATE TRIGGER presence_opt_in_key_delete AFTER DELETE ON consent_keys
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = OLD.peer_pubkey_hex AND pairing_id = OLD.pairing_id;
            END;
            CREATE TRIGGER presence_opt_in_key_replace AFTER UPDATE OF public_key, source ON consent_keys
            WHEN OLD.public_key IS NOT NEW.public_key OR OLD.source IS NOT NEW.source
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex = OLD.peer_pubkey_hex AND pairing_id = OLD.pairing_id;
            END;
        ",
    },
    Migration {
        version: 100,
        statements: "
            ALTER TABLE presence_opt_ins ADD COLUMN any_device INTEGER NOT NULL DEFAULT 1
                CHECK (any_device IN (0, 1));
            ALTER TABLE presence_opt_ins ADD COLUMN review_cap INTEGER CHECK (review_cap > 0);
        ",
    },
    Migration {
        version: crate::sharing::BACKUP_JOIN_SHARING_SCHEMA,
        statements: "
            -- Backfill once without overriding any switch choice.
            INSERT OR IGNORE INTO peer_sharing
                (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
                SELECT peer_pubkey_hex, 'engram', 'backup-join', '[\"engram.join_request\",\"engram.join_status\"]',
                    'c8ea313bda062230385ca155737922d1409973a7b5d6f7828ef1e3e54daac580', 'snapshot'
                FROM roster WHERE device_class = 'computer' AND provenance NOT IN (
                    'local_pending', 'local_revoked', 'org_suspended', 'org_dissolved', 'org_tombstoned')
                AND NOT EXISTS (SELECT 1 FROM fed_migration_markers
                    WHERE name = 'peer_sharing_backup_join_default_v1');
            INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms)
                VALUES ('peer_sharing_backup_join_default_v1', 0);
        ",
    },
    // Every fleet-record key a paired computer announced, by the machine id
    // bound at its pairing. A removal such a computer signed stays on the hub
    // for good, so its keys must outlive the pairing. A key is announced only
    // by a verified computer, so what is stored now can be copied whatever has
    // become of the pairing since. Unpairing, account removal and re-pairing
    // never delete rows here.
    Migration {
        version: FLEET_RECORD_KEYS_SEEN_SCHEMA,
        statements: "
            CREATE TABLE fleet_record_keys_seen (
                machine_id TEXT NOT NULL
                    CHECK (length(machine_id) = 32 AND machine_id NOT GLOB '*[^0-9a-f]*'),
                public_key TEXT NOT NULL
                    CHECK (length(public_key) = 64 AND public_key NOT GLOB '*[^0-9a-f]*'),
                learned_ms INTEGER NOT NULL
                    CHECK (typeof(learned_ms) = 'integer' AND learned_ms >= 0),
                PRIMARY KEY (machine_id, public_key)
            );
            -- OR IGNORE also skips a row that fails a CHECK, so a stored key
            -- of another length cannot stop the store from opening.
            INSERT OR IGNORE INTO fleet_record_keys_seen (machine_id, public_key, learned_ms)
                SELECT roster.peer_machine_id, lower(peer_keys.pub), MAX(peer_keys.updated_at_ms, 0)
                FROM peer_keys
                JOIN peer_facts ON peer_facts.peer_pubkey_hex = peer_keys.peer_pubkey_hex
                JOIN roster ON roster.peer_pubkey_hex = peer_keys.peer_pubkey_hex
                WHERE peer_keys.kind = 'fleet_record_ed25519'
                  AND peer_facts.name_withheld = 0
                  AND roster.device_class = 'computer'
                  AND roster.peer_machine_id IS NOT NULL
                  AND roster.peer_machine_id IS NOT
                      (SELECT machine_id FROM fed_identity WHERE id = 0);
        ",
    },
    // The roster keeps meaning "an accepted proof"; `attest_format` says which
    // kind, NULL being App Attest. What else is known of an Android proof is in
    // `android_proofs`, one row for each phone that ever sent one in its
    // current pairing. `qr_pairing_windows.android_proof` carries a checked
    // proof to the grant, and is cleared when the window ends.
    Migration {
        version: ANDROID_PROOF_SCHEMA,
        statements: "
            ALTER TABLE roster ADD COLUMN attest_format TEXT
                CHECK (attest_format IS NULL OR attest_format = 'android-key-attestation');
            ALTER TABLE qr_pairing_windows ADD COLUMN android_proof TEXT;
            CREATE TABLE android_proofs (
                peer_pubkey_hex TEXT PRIMARY KEY NOT NULL
                    CHECK (length(peer_pubkey_hex) = 64
                        AND peer_pubkey_hex NOT GLOB '*[^0-9a-f]*'),
                public_key BLOB
                    CHECK (public_key IS NULL
                        OR (typeof(public_key) = 'blob' AND length(public_key) = 65)),
                serials TEXT NOT NULL,
                received_ms INTEGER NOT NULL
                    CHECK (typeof(received_ms) = 'integer' AND received_ms >= 0),
                state TEXT NOT NULL,
                reason TEXT,
                CHECK (state = 'refused' OR public_key IS NOT NULL),
                CHECK ((state = 'accepted' AND reason IS NULL)
                    OR (state = 'waiting' AND reason IS 'list_too_old')
                    OR (state = 'withdrawn' AND reason IS 'revoked')
                    OR (state = 'refused' AND reason IS NOT NULL AND reason IN
                        ('unlocked', 'not_hardware', 'revoked', 'other_app', 'invalid',
                         'list_too_old')))
            );
            CREATE TABLE android_key_list (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                fetched_ms INTEGER NOT NULL CHECK (fetched_ms >= 0),
                list BLOB NOT NULL
            );
            -- Unpairing and pairing also run outside the daemon. The row goes
            -- in the same commit, whichever writer ran.
            CREATE TRIGGER android_proof_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM android_proofs WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER android_proof_repair AFTER UPDATE OF ceremony_counter ON roster
            WHEN OLD.ceremony_counter IS NOT NEW.ceremony_counter BEGIN
                DELETE FROM android_proofs WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER android_proof_tombstone AFTER INSERT ON rdv_tombstones BEGIN
                DELETE FROM android_proofs WHERE peer_pubkey_hex = NEW.x25519_pubkey_hex;
            END;
            CREATE TRIGGER android_proof_window_end AFTER UPDATE OF state ON qr_pairing_windows
            WHEN NEW.state NOT IN ('claimed', 'pending') AND NEW.android_proof IS NOT NULL BEGIN
                UPDATE qr_pairing_windows SET android_proof = NULL WHERE id = NEW.id;
            END;
        ",
    },
    // What Callosum keeps of the certificates of an Android phone's approval
    // key, for Google's later lists. NULL for every other key. In the key's own
    // row, so that they come and go with it, whichever writer ran.
    Migration {
        version: ANDROID_APPROVAL_KEY_SCHEMA,
        statements: "
            ALTER TABLE consent_keys ADD COLUMN android_serials TEXT
                CHECK (android_serials IS NULL OR json_valid(android_serials));
            ALTER TABLE consent_keys ADD COLUMN android_security_level TEXT
                CHECK ((android_security_level IS NULL) = (android_serials IS NULL)
                    AND (android_security_level IS NULL OR android_security_level IN
                        ('trusted_environment', 'strong_box')));
        ",
    },
    // The account whose service counted what is stored about a device. `binding` is a digest of
    // the account and its signing key, or names an account whose key is no longer known. The
    // rows for what is already stored are filled in when the store is opened, because the
    // digest can't be computed in SQL.
    Migration {
        version: PEER_ACCOUNT_SCHEMA,
        statements: "
            CREATE TABLE rdv_peer_accounts (
                peer_pubkey_hex TEXT PRIMARY KEY,
                binding TEXT NOT NULL CHECK (binding != '')
            );
        ",
    },
    // Whether the account that named a device last still lists it. 1 takes the
    // trust from the device and leaves its pairing in place. Only a list that
    // arrives after this step can say so, hence the default.
    Migration {
        version: GONE_DEVICE_SCHEMA,
        statements: "
            ALTER TABLE roster ADD COLUMN gone_from_account INTEGER NOT NULL DEFAULT 0
                CHECK (gone_from_account IN (0, 1));
        ",
    },
    // The cards of settings requests that may wait for days, so that a request
    // finds its card again after a restart of either side.
    Migration {
        version: WAITING_CARD_SCHEMA,
        statements: "
            CREATE TABLE waiting_cards (
                plan_digest TEXT PRIMARY KEY NOT NULL,
                correlation TEXT NOT NULL UNIQUE,
                dedup_key TEXT NOT NULL,
                filed_ms INTEGER NOT NULL CHECK (filed_ms >= 0),
                elicitation_id TEXT CHECK (elicitation_id != ''),
                settled_ms INTEGER CHECK (settled_ms >= 0)
            );
        ",
    },
    // A device's second key, which signs without asking the person. It is in the
    // row of the first key, so that it ends with it whichever writer ran, and the
    // trigger ends it when another first key takes the row over. The writers
    // record the removal, in a table of its own: nothing that reads the history
    // of first keys can take a second key for one.
    Migration {
        version: TAP_KEY_SCHEMA,
        statements: "
            ALTER TABLE consent_keys ADD COLUMN tap_public_key BLOB
                CHECK (tap_public_key IS NULL
                    OR (typeof(tap_public_key) = 'blob' AND length(tap_public_key) = 65));
            ALTER TABLE consent_keys ADD COLUMN tap_registered_ms INTEGER
                CHECK ((tap_registered_ms IS NULL) = (tap_public_key IS NULL)
                    AND (tap_registered_ms IS NULL OR tap_registered_ms >= 0));
            ALTER TABLE consent_keys ADD COLUMN tap_android_serials TEXT
                CHECK (tap_android_serials IS NULL
                    OR (tap_public_key IS NOT NULL AND json_valid(tap_android_serials)));
            ALTER TABLE consent_keys ADD COLUMN tap_android_security_level TEXT
                CHECK ((tap_android_security_level IS NULL) = (tap_android_serials IS NULL)
                    AND (tap_android_security_level IS NULL OR tap_android_security_level IN
                        ('trusted_environment', 'strong_box')));
            CREATE TRIGGER tap_key_first_replaced AFTER UPDATE OF public_key ON consent_keys
            WHEN OLD.public_key IS NOT NEW.public_key AND NEW.tap_public_key IS NOT NULL
            BEGIN
                UPDATE consent_keys SET tap_public_key = NULL, tap_registered_ms = NULL,
                    tap_android_serials = NULL, tap_android_security_level = NULL
                    WHERE peer_pubkey_hex = NEW.peer_pubkey_hex AND pairing_id = NEW.pairing_id;
            END;
            CREATE TABLE tap_key_removals (
                fingerprint TEXT NOT NULL PRIMARY KEY
                    CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
                removed_ms INTEGER NOT NULL
                    CHECK (typeof(removed_ms) = 'integer' AND removed_ms >= 0),
                public_key BLOB CHECK (public_key IS NULL
                    OR (typeof(public_key) = 'blob' AND length(public_key) = 65))
            );
        ",
    },
    // The send queue also takes a computer's own denies. Such a row keeps the
    // payload, which the record names only by its digest, and the vault's code
    // if it will never sign the deny. SQLite can't change a CHECK in place.
    Migration {
        version: FLEET_DENY_SCHEMA,
        statements: "
            CREATE TABLE fleet_outbox_new (
                fleet_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('answer', 'revoke', 'deny')),
                record_id TEXT NOT NULL,
                record_digest TEXT NOT NULL,
                issuer TEXT NOT NULL,
                value BLOB NOT NULL,
                payload BLOB,
                refused TEXT,
                PRIMARY KEY (fleet_id, kind, record_id, record_digest),
                CHECK ((kind = 'deny') = (payload IS NOT NULL)),
                CHECK (refused IS NULL OR kind = 'deny')
            ) WITHOUT ROWID;
            INSERT INTO fleet_outbox_new
                (fleet_id, kind, record_id, record_digest, issuer, value)
                SELECT fleet_id, kind, record_id, record_digest, issuer, value FROM fleet_outbox;
            DROP TABLE fleet_outbox;
            ALTER TABLE fleet_outbox_new RENAME TO fleet_outbox;
        ",
    },
    // Two computers introduced to each other by one that both are paired with
    // (fed-wire §3.12). Unpairing, a new pairing and what the account says
    // about a device also write from outside the daemon, so triggers end the
    // introductions in the same commit, whichever writer ran.
    Migration {
        version: INTRODUCTIONS_SCHEMA,
        statements: "
            ALTER TABLE remote_pair_permissions ADD COLUMN computer INTEGER NOT NULL DEFAULT 0
                CHECK (computer IN (0, 1));

            -- Introductions that this computer makes. The two computers are
            -- stored in the order of their keys, so that a pair has one form.
            CREATE TABLE introductions_made (
                introduction_id TEXT PRIMARY KEY NOT NULL
                    CHECK (length(introduction_id) = 32
                        AND introduction_id NOT GLOB '*[^0-9a-f]*'),
                left_key TEXT NOT NULL,
                left_generation INTEGER NOT NULL,
                right_key TEXT NOT NULL,
                right_generation INTEGER NOT NULL,
                automatic INTEGER NOT NULL CHECK (automatic IN (0, 1)),
                created_ms INTEGER NOT NULL CHECK (created_ms >= 0),
                left_state TEXT,
                left_reason TEXT,
                right_state TEXT,
                right_reason TEXT,
                committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0, 1)),
                ended TEXT CHECK (ended IN ('paired', 'refused', 'ended')),
                CHECK (left_key < right_key)
            );
            CREATE UNIQUE INDEX introductions_made_live
                ON introductions_made (left_key, right_key) WHERE ended IS NULL;
            CREATE UNIQUE INDEX introductions_made_automatic
                ON introductions_made (left_key, left_generation, right_key, right_generation)
                WHERE automatic = 1;

            -- Introductions that another computer makes to this one. The four
            -- pinned columns are what the account and the roster said about the
            -- named computer when it was first found in the account.
            CREATE TABLE introductions_received (
                introducer_key TEXT NOT NULL,
                introducer_generation INTEGER NOT NULL,
                introduction_id TEXT NOT NULL,
                device_key TEXT NOT NULL,
                machine_id TEXT NOT NULL,
                opened_ms INTEGER NOT NULL CHECK (opened_ms >= 0),
                pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
                pinned_enrollment_id TEXT,
                pinned_supersession TEXT,
                pinned_lineage TEXT,
                pinned_roster_version INTEGER,
                person_said_yes INTEGER NOT NULL DEFAULT 0 CHECK (person_said_yes IN (0, 1)),
                state TEXT NOT NULL CHECK (state IN ('waiting', 'accepted', 'paired', 'refused')),
                reason TEXT,
                PRIMARY KEY (introducer_key, introducer_generation, introduction_id),
                CHECK ((reason IS NULL) = (state IN ('accepted', 'paired')))
            );
            CREATE INDEX introductions_received_device ON introductions_received (device_key);

            -- One row for each question that a person was asked.
            CREATE TABLE introduction_questions (
                introducer_key TEXT NOT NULL,
                asked_ms INTEGER NOT NULL
            );

            -- Computers that a person here unpaired or said no to. They are
            -- never accepted again without a question.
            CREATE TABLE introduction_marks (
                device_key TEXT PRIMARY KEY NOT NULL,
                marked_ms INTEGER NOT NULL
            );

            -- The computers that are paired here through an introduction, and
            -- by whom. No reference to the introducer's row, because this must
            -- outlive it.
            CREATE TABLE introduced_computers (
                peer_pubkey_hex TEXT PRIMARY KEY NOT NULL,
                pairing_generation INTEGER NOT NULL,
                introducer_key TEXT NOT NULL,
                introducer_pairing_id TEXT NOT NULL,
                introducer_name TEXT,
                introduction_id TEXT NOT NULL,
                machine_proven INTEGER NOT NULL DEFAULT 0 CHECK (machine_proven IN (0, 1))
            );

            CREATE TRIGGER introductions_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM introduced_computers WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = OLD.peer_pubkey_hex OR right_key = OLD.peer_pubkey_hex);
                UPDATE introductions_received SET state = 'refused', reason = 'ended'
                    WHERE state != 'refused'
                    AND (introducer_key = OLD.peer_pubkey_hex OR device_key = OLD.peer_pubkey_hex);
            END;
            CREATE TRIGGER introductions_roster_repair AFTER UPDATE OF ceremony_counter ON roster
            WHEN OLD.ceremony_counter IS NOT NEW.ceremony_counter BEGIN
                DELETE FROM introduced_computers WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = OLD.peer_pubkey_hex OR right_key = OLD.peer_pubkey_hex);
                UPDATE introductions_received SET state = 'refused', reason = 'ended'
                    WHERE state != 'refused' AND introducer_key = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER introductions_roster_withdrawn
            AFTER UPDATE OF provenance, gone_from_account ON roster
            -- A pairing changes the trust together with the counter. Trust that
            -- changes alone was taken away.
            WHEN (OLD.provenance IS NOT NEW.provenance
                    AND OLD.ceremony_counter IS NEW.ceremony_counter)
                OR (OLD.gone_from_account = 0 AND NEW.gone_from_account = 1) BEGIN
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = OLD.peer_pubkey_hex OR right_key = OLD.peer_pubkey_hex);
                UPDATE introductions_received SET state = 'refused',
                        reason = CASE WHEN device_key = OLD.peer_pubkey_hex THEN 'removed' ELSE 'ended' END
                    WHERE state != 'refused'
                    AND (introducer_key = OLD.peer_pubkey_hex OR device_key = OLD.peer_pubkey_hex);
            END;
            CREATE TRIGGER introductions_tombstone AFTER INSERT ON rdv_tombstones BEGIN
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = NEW.x25519_pubkey_hex OR right_key = NEW.x25519_pubkey_hex);
                UPDATE introductions_received SET state = 'refused',
                        reason = CASE WHEN device_key = NEW.x25519_pubkey_hex THEN 'removed' ELSE 'ended' END
                    WHERE state != 'refused'
                    AND (introducer_key = NEW.x25519_pubkey_hex OR device_key = NEW.x25519_pubkey_hex);
            END;
        ",
    },
    // Whether the hub choice was made with `after_pairing`, on the strength of
    // the yes to a pairing. Only such a choice may be taken back without a
    // question. Nobody knows how an older choice was made, so it doesn't count.
    Migration {
        version: HUB_AFTER_PAIRING_SCHEMA,
        statements: "
            ALTER TABLE hub ADD COLUMN after_pairing INTEGER NOT NULL DEFAULT 0
                CHECK (after_pairing IN (0, 1));
        ",
    },
    // The version that a paired phone or app named last, for display only.
    // Unpairing, a new pairing and what the account says about a device also
    // write from outside the daemon, so triggers delete the row in the same
    // commit, whichever writer ran.
    Migration {
        version: APP_VERSIONS_SCHEMA,
        statements: "
            CREATE TABLE app_versions (
                peer_pubkey_hex TEXT PRIMARY KEY NOT NULL
                    CHECK (length(peer_pubkey_hex) = 64
                        AND peer_pubkey_hex NOT GLOB '*[^0-9a-f]*'),
                version TEXT NOT NULL CHECK (length(version) BETWEEN 1 AND 32),
                build TEXT NOT NULL CHECK (length(build) BETWEEN 1 AND 32),
                seen_ms INTEGER NOT NULL
                    CHECK (typeof(seen_ms) = 'integer' AND seen_ms >= 0)
            );
            CREATE TRIGGER app_version_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM app_versions WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER app_version_roster_change
            AFTER UPDATE OF ceremony_counter, provenance, device_class, gone_from_account ON roster
            WHEN OLD.ceremony_counter IS NOT NEW.ceremony_counter
                OR OLD.provenance IS NOT NEW.provenance
                OR OLD.device_class IS NOT NEW.device_class
                OR (OLD.gone_from_account = 0 AND NEW.gone_from_account = 1) BEGIN
                DELETE FROM app_versions WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER app_version_tombstone AFTER INSERT ON rdv_tombstones BEGIN
                DELETE FROM app_versions WHERE peer_pubkey_hex = NEW.x25519_pubkey_hex;
            END;
        ",
    },
    // Whether this computer stands outside the permissions that count on all of
    // a person's computers, and why. A computer that is signed out by a removal
    // now was removed before this was recorded, and nobody knows which group it
    // was in.
    Migration {
        version: OUTSIDE_SHARED_PERMISSIONS_SCHEMA,
        statements: "
            INSERT INTO fed_enrollment_state (name, value_json)
                SELECT 'outside_shared_permissions',
                       json_object('account_id', json_extract(value_json, '$.account_id'),
                                   'group', 'unknown')
                  FROM fed_enrollment_state WHERE name = 'removed_from_account';
        ",
    },
    // Every revoke, deny and lift that this computer has seen on a hub of its
    // group. No guard here holds one that names only other computers, so after
    // a change of the hub nobody else could put it on the new one.
    Migration {
        version: FLEET_REMOVALS_SCHEMA,
        statements: "
            CREATE TABLE fleet_removals (
                fleet_id TEXT NOT NULL,
                bucket_key TEXT NOT NULL,
                container_hash TEXT NOT NULL,
                container BLOB NOT NULL,
                -- 0 while its signature can't be checked here.
                verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
                PRIMARY KEY (fleet_id, bucket_key, container_hash)
            ) WITHOUT ROWID;
        ",
    },
    // The vault can refuse a revoke for good as well, for example after it was put
    // back from a backup that is older than the revoke. SQLite can't change a CHECK
    // in place.
    Migration {
        version: FLEET_REVOKE_REFUSED_SCHEMA,
        statements: "
            CREATE TABLE fleet_outbox_new (
                fleet_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('answer', 'revoke', 'deny')),
                record_id TEXT NOT NULL,
                record_digest TEXT NOT NULL,
                issuer TEXT NOT NULL,
                value BLOB NOT NULL,
                payload BLOB,
                refused TEXT,
                PRIMARY KEY (fleet_id, kind, record_id, record_digest),
                CHECK ((kind = 'deny') = (payload IS NOT NULL)),
                CHECK (refused IS NULL OR kind IN ('revoke', 'deny'))
            ) WITHOUT ROWID;
            INSERT INTO fleet_outbox_new
                (fleet_id, kind, record_id, record_digest, issuer, value, payload, refused)
                SELECT fleet_id, kind, record_id, record_digest, issuer, value, payload, refused
                  FROM fleet_outbox;
            DROP TABLE fleet_outbox;
            ALTER TABLE fleet_outbox_new RENAME TO fleet_outbox;
        ",
    },
    // A removal from the account names a computer by its key only, and can come before or
    // after the computer is unpaired here. Whoever has to act on it knows it by its
    // machine id, which goes with the roster row.
    Migration {
        version: UNPAIRED_COMPUTERS_SCHEMA,
        statements: "
            CREATE TABLE unpaired_computers (
                peer_pubkey_hex TEXT PRIMARY KEY,
                machine_id TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER unpaired_computers_roster_delete BEFORE DELETE ON roster
            WHEN OLD.device_class = 'computer' AND OLD.peer_machine_id IS NOT NULL
            BEGIN
                DELETE FROM unpaired_computers WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
                INSERT INTO unpaired_computers (peer_pubkey_hex, machine_id)
                    VALUES (OLD.peer_pubkey_hex, OLD.peer_machine_id);
            END;
        ",
    },
    // Records that this computer was replaced by another computer of its account.
    // Unlike the sign-out record, it survives a new sign-in and stays out of trust
    // backups, until the person keeps this computer as a new one or a newer
    // replacement arrives.
    Migration {
        version: REPLACEMENT_SCHEMA,
        statements: "
            CREATE TABLE replacements (
                id TEXT PRIMARY KEY,
                by_name TEXT,
                at_ms INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('replaced', 'kept'))
            ) WITHOUT ROWID;
            CREATE INDEX replacements_at_ms ON replacements (at_ms DESC);
        ",
    },
    // From here on a step says whether an older program can go on after it (`HARMLESS`).
    // Every program before this one refuses any newer store, whatever the store says. So the
    // number in the release manifest has to rise once, which makes `ck` copy the store.
    Migration {
        version: FIRST_MARKED_SCHEMA,
        statements: "SELECT 1;",
    },
    Migration {
        version: SAME_KEY_REPLACEMENT_SCHEMA,
        statements: "
            ALTER TABLE replacements ADD COLUMN same_key INTEGER NOT NULL DEFAULT 0
                CHECK (same_key IN (0, 1));
            ALTER TABLE replacements ADD COLUMN own_counts_since_ms INTEGER;
        ",
    },
    Migration {
        version: UNPAIRED_DEVICES_SCHEMA,
        statements: "
            CREATE TABLE unpaired_devices (
                id INTEGER PRIMARY KEY,
                peer_pubkey_hex TEXT NOT NULL UNIQUE,
                unpaired_at_ms INTEGER NOT NULL
            );
        ",
    },
    Migration {
        version: DIRECT_PHONE_PAIRINGS_SCHEMA,
        statements: "
            CREATE TABLE direct_phone_pairings (
                peer_pubkey_hex TEXT NOT NULL,
                ceremony_counter INTEGER NOT NULL CHECK (ceremony_counter > 0),
                PRIMARY KEY (peer_pubkey_hex, ceremony_counter)
            ) WITHOUT ROWID;
            -- Older writers do not know about the evidence, but can end the pairing.
            CREATE TRIGGER direct_phone_pairing_roster_delete AFTER DELETE ON roster BEGIN
                DELETE FROM direct_phone_pairings WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
            CREATE TRIGGER direct_phone_pairing_roster_change
            AFTER UPDATE OF ceremony_counter, provenance, device_class, gone_from_account ON roster
            WHEN OLD.ceremony_counter IS NOT NEW.ceremony_counter
                OR OLD.provenance IS NOT NEW.provenance
                OR OLD.device_class IS NOT NEW.device_class
                OR (OLD.gone_from_account = 0 AND NEW.gone_from_account = 1) BEGIN
                DELETE FROM direct_phone_pairings WHERE peer_pubkey_hex = OLD.peer_pubkey_hex;
            END;
        ",
    },
    // The request key under which Agents and Projects may hold Fonso moves back for a
    // choice of the main computer that isn't saved yet. The choice deletes it.
    Migration {
        version: HUB_MOVE_PENDING_SCHEMA,
        statements: "
            CREATE TABLE hub_move_pending (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                request_key TEXT NOT NULL
            );
        ",
    },
    Migration {
        version: HUB_LOCAL_STATE_SCHEMA,
        statements: "
            CREATE TABLE hub_local_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                role_revision INTEGER NOT NULL DEFAULT 0
                    CHECK (typeof(role_revision) = 'integer' AND role_revision >= 0),
                generation_floor INTEGER
                    CHECK (generation_floor IS NULL OR
                        (typeof(generation_floor) = 'integer' AND generation_floor >= 0)),
                outbound_suppressed INTEGER NOT NULL DEFAULT 0 CHECK (outbound_suppressed IN (0, 1))
            );
            INSERT INTO hub_local_state (singleton) VALUES (1);

            CREATE TABLE hub_leave_intent (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                request_key TEXT NOT NULL,
                join_id TEXT NOT NULL,
                fleet_id TEXT NOT NULL,
                hub_id TEXT NOT NULL,
                own_hub_id TEXT NOT NULL,
                own_generation TEXT,
                fingerprint TEXT NOT NULL,
                generation INTEGER NOT NULL,
                set_by TEXT NOT NULL,
                leaf_port INTEGER NOT NULL,
                pairing INTEGER NOT NULL,
                target_name TEXT
            );
            CREATE TABLE hub_detachment (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                previous_generation TEXT NOT NULL,
                request_key TEXT,
                reservation_id TEXT,
                own_hub_id TEXT,
                finalized INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
                CHECK ((finalized = 0 AND request_key IS NOT NULL AND reservation_id IS NOT NULL
                         AND own_hub_id IS NOT NULL)
                    OR (finalized = 1 AND request_key IS NULL AND reservation_id IS NULL
                         AND own_hub_id IS NULL))
            );
            CREATE TABLE hub_local_pin (
                singleton INTEGER PRIMARY KEY REFERENCES hub_detachment(singleton) ON DELETE CASCADE,
                spki_sha256 TEXT NOT NULL,
                leaf_port INTEGER NOT NULL
            );

            -- A leave leaves the shared choice untouched. The detachment itself counts
            -- as the role change, even if a rejoin later adopts the identical choice.
            CREATE TRIGGER hub_detachment_start AFTER INSERT ON hub_detachment BEGIN
                UPDATE hub_local_state SET role_revision = role_revision + 1,
                    generation_floor = CASE
                        WHEN generation_floor IS NULL OR generation_floor < (SELECT generation FROM hub)
                        THEN (SELECT generation FROM hub) ELSE generation_floor END
                    WHERE singleton = 1;
                DELETE FROM hub_joined;
            END;
            CREATE TRIGGER hub_detachment_end AFTER DELETE ON hub_detachment BEGIN
                UPDATE hub_local_state SET role_revision = role_revision + 1,
                    outbound_suppressed = 1 WHERE singleton = 1;
                DELETE FROM hub_joined;
            END;

            ALTER TABLE hub_move_pending ADD COLUMN target_admission INTEGER NOT NULL DEFAULT 0
                CHECK (target_admission IN (0, 1));
            ALTER TABLE hub_move_pending ADD COLUMN target_machine_id TEXT
                CHECK (target_admission = 1 OR target_machine_id IS NULL);
            -- With null_acknowledged, a non-null target_hub_id is a saved refinement,
            -- not a notification. Exact acknowledgments remove the entire row.
            CREATE TABLE hub_move_binding (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                request_key TEXT NOT NULL,
                target_fingerprint TEXT NOT NULL,
                target_hub_id TEXT,
                null_acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (null_acknowledged IN (0, 1)),
                refinement_state TEXT NOT NULL DEFAULT 'allowed'
                    CHECK (refinement_state IN ('allowed', 'ended', 'suspended'))
            );
        ",
    },
    Migration {
        version: TOMBSTONE_SELF_SCHEMA,
        statements: "
            ALTER TABLE rdv_tombstones ADD COLUMN removal_binding TEXT;
            -- NULL: unknown, 0/1: verified boolean, 2: conflicting verified values.
            ALTER TABLE rdv_tombstones ADD COLUMN removal_self INTEGER
                CHECK (removal_self IS NULL OR
                       (removal_binding IS NOT NULL AND removal_self IN (0, 1, 2)));

            -- Origin can be learned on replay without changing the removal or
            -- revoking a presence opt-in made after the device rejoined.
            DROP TRIGGER rdv_tombstone_revision_update;
            CREATE TRIGGER rdv_tombstone_revision_update
            AFTER UPDATE OF row_id, x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                record_json, created_ms, supersession_generation ON rdv_tombstones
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
            DROP TRIGGER presence_opt_in_tombstone_update;
            CREATE TRIGGER presence_opt_in_tombstone_update
            AFTER UPDATE OF row_id, x25519_pubkey_hex, enrollment_id, generation, issued_at_ms,
                record_json, created_ms, supersession_generation ON rdv_tombstones
            BEGIN
                DELETE FROM presence_opt_ins WHERE peer_pubkey_hex IN (OLD.x25519_pubkey_hex, NEW.x25519_pubkey_hex);
            END;
        ",
    },
    // An older binary cannot serve while ignoring a permission hold.
    permission_recovery_step!(0),
    Migration {
        version: REMOVAL_OTHER_SCHEMA,
        statements: "
            CREATE TABLE device_removal_other_operations (
                id TEXT PRIMARY KEY NOT NULL,
                attempt_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                app TEXT NOT NULL,
                target_key TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK (revision >= 0),
                finished_at_ms INTEGER CHECK (finished_at_ms >= 0),
                operation_json TEXT NOT NULL
            );
            CREATE UNIQUE INDEX removal_other_unfinished_target
                ON device_removal_other_operations(account_id, target_key)
                WHERE finished_at_ms IS NULL;
            CREATE INDEX removal_other_finished_age
                ON device_removal_other_operations(finished_at_ms)
                WHERE finished_at_ms IS NOT NULL;
        ",
    },
    Migration {
        version: KEPT_SETTINGS_SCHEMA,
        statements: "
            CREATE TABLE fleet_settings_kept (
                fleet_id TEXT NOT NULL,
                bucket_key TEXT NOT NULL,
                generation INTEGER NOT NULL,
                record_id TEXT NOT NULL,
                record_digest BLOB NOT NULL CHECK (length(record_digest) = 32),
                container BLOB NOT NULL,
                signature_verified INTEGER NOT NULL CHECK (signature_verified IN (0, 1)),
                PRIMARY KEY (fleet_id, bucket_key)
            );
        ",
    },
    Migration {
        version: OWN_APP_KEYS_SCHEMA,
        statements: "
            CREATE TABLE own_app_keys (
                computer TEXT NOT NULL CHECK (length(computer) = 64 AND computer NOT GLOB '*[^0-9a-f]*'),
                fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
                pairing_id TEXT NOT NULL,
                box_id TEXT NOT NULL CHECK (length(box_id) = 32 AND box_id NOT GLOB '*[^0-9a-f]*'),
                public_key BLOB NOT NULL CHECK (typeof(public_key) = 'blob' AND length(public_key) IN (65, 294)),
                fleet_since_ms INTEGER NOT NULL CHECK (fleet_since_ms >= 0),
                registered_ms INTEGER NOT NULL CHECK (registered_ms >= 0),
                ended_ms INTEGER CHECK (ended_ms >= 0),
                PRIMARY KEY (computer, fingerprint)
            ) WITHOUT ROWID;
            CREATE UNIQUE INDEX own_app_keys_live ON own_app_keys (computer) WHERE ended_ms IS NULL;
            CREATE INDEX own_app_keys_signer ON own_app_keys (fingerprint);

            -- The same tombstone evidence as admission uses. A supersession
            -- must be newer than the greatest removal, in unsigned decimal order.
            CREATE VIEW own_app_keys_paired_roster AS
                SELECT r.* FROM roster r
                LEFT JOIN rdv_tombstone_summary s ON r.peer_pubkey_hex = s.peer_pubkey_hex
                LEFT JOIN rdv_tombstone_revision h ON r.peer_pubkey_hex = h.peer_pubkey_hex
                LEFT JOIN rdv_supersession x ON r.peer_pubkey_hex = x.peer_pubkey_hex
                WHERE r.gone_from_account = 0 AND (
                    (s.peer_pubkey_hex IS NULL AND h.peer_pubkey_hex IS NULL
                     AND NOT EXISTS (SELECT 1 FROM rdv_tombstones WHERE x25519_pubkey_hex = r.peer_pubkey_hex))
                    OR (s.history_revision = h.history_revision AND s.permanently_tombstoned = 0
                        AND EXISTS (SELECT 1 FROM rdv_tombstones WHERE x25519_pubkey_hex = r.peer_pubkey_hex)
                        AND (length(s.max_supersession_generation), s.max_supersession_generation)
                            < (length(x.superseded_through_generation), x.superseded_through_generation))
                );

            -- The older writer runs these triggers too. Do not copy record-only
            -- key bytes to a table that its device key book reads.
            CREATE TRIGGER own_app_keys_permission_update AFTER UPDATE ON remote_pair_permissions
            WHEN OLD.app = 1 AND (NEW.app = 0 OR NEW.pairing_generation != OLD.pairing_generation
                 OR NEW.peer_pubkey_hex != OLD.peer_pubkey_hex)
            BEGIN
                UPDATE own_app_keys SET ended_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
                 WHERE computer = OLD.peer_pubkey_hex AND ended_ms IS NULL;
            END;
            CREATE TRIGGER own_app_keys_permission_delete AFTER DELETE ON remote_pair_permissions
            WHEN OLD.app = 1
            BEGIN
                UPDATE own_app_keys SET ended_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
                 WHERE computer = OLD.peer_pubkey_hex AND ended_ms IS NULL;
            END;
            CREATE TRIGGER own_app_keys_account_departure AFTER UPDATE OF gone_from_account ON roster
            WHEN OLD.gone_from_account = 0 AND NEW.gone_from_account != 0
            BEGIN
                UPDATE own_app_keys SET ended_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
                 WHERE computer = OLD.peer_pubkey_hex AND ended_ms IS NULL;
            END;
            CREATE TRIGGER own_app_keys_end AFTER UPDATE OF ended_ms ON own_app_keys
            WHEN OLD.ended_ms IS NULL AND NEW.ended_ms IS NOT NULL
            BEGIN
                INSERT INTO approval_key_removals (fingerprint, removed_ms)
                    SELECT NEW.fingerprint, NEW.ended_ms
                     WHERE NOT EXISTS (
                        SELECT 1 FROM consent_keys AS k
                        JOIN own_app_keys_paired_roster AS d ON d.peer_pubkey_hex = k.peer_pubkey_hex
                        LEFT JOIN own_app_keys_paired_roster AS v ON v.peer_pubkey_hex = k.vouched_by
                        LEFT JOIN remote_pair_permissions AS p ON p.peer_pubkey_hex = v.peer_pubkey_hex
                             AND p.pairing_generation = v.ceremony_counter
                        WHERE k.public_key = NEW.public_key AND k.fleet_since_ms IS NOT NULL
                            AND k.pairing_id = (SELECT incarnation FROM fed_identity WHERE id = 0)
                                || ':' || d.ceremony_counter
                            AND d.provenance IN ('local_verified', 'org_member')
                            AND ((k.source = 'self' AND d.device_class = 'phone')
                                OR (k.source = 'vouched' AND d.device_class = 'app'
                                    AND v.device_class = 'computer' AND v.provenance IN ('local_verified')
                                    AND v.gone_from_account = 0 AND v.resync_required = 0 AND p.app = 1))
                    )
                    ON CONFLICT(fingerprint) DO UPDATE SET removed_ms = MAX(removed_ms, excluded.removed_ms);
            END;
        ",
    },
    Migration {
        version: FLEET_SEEN_SIGNER_SCHEMA,
        statements: "ALTER TABLE fleet_containers_seen ADD COLUMN signer_fingerprint TEXT;",
    },
    // Not harmless: an older program would read the one-app permission as
    // permission to add any number of apps. Undo must restore the earlier store.
    Migration {
        version: COMPUTER_APPROVALS_SCHEMA,
        statements: "
            ALTER TABLE remote_pair_permissions ADD COLUMN one_app INTEGER NOT NULL DEFAULT 0
                CHECK (one_app IN (0, 1) AND (one_app = 0 OR app = 1));
            ALTER TABLE remote_pair_permissions ADD COLUMN one_app_without_hold INTEGER NOT NULL DEFAULT 0
                CHECK (one_app_without_hold IN (0, 1) AND (one_app_without_hold = 0 OR one_app = 1));
            ALTER TABLE introduced_computers ADD COLUMN introducer_kind TEXT NOT NULL DEFAULT 'computer'
                CHECK (introducer_kind IN ('computer', 'phone', 'approval'));
            CREATE TABLE computer_approvals (
                approval_id TEXT NOT NULL,
                device_key TEXT NOT NULL,
                device_class TEXT NOT NULL CHECK (device_class IN ('computer', 'phone')),
                ed25519 TEXT,
                machine_key TEXT,
                machine_id TEXT,
                name TEXT NOT NULL,
                run TEXT NOT NULL,
                account_binding TEXT NOT NULL,
                request TEXT,
                own_enrollment_id TEXT,
                enrollment_id TEXT,
                approver_key TEXT NOT NULL,
                approver_name TEXT NOT NULL,
                approver_class TEXT NOT NULL CHECK (approver_class IN ('computer', 'phone')),
                approver_generation INTEGER,
                source TEXT NOT NULL CHECK (source IN ('exchange_new', 'exchange_approver', 'statement')),
                replaces TEXT,
                received_ms INTEGER NOT NULL,
                delay_ms INTEGER NOT NULL,
                effective_ms INTEGER NOT NULL,
                expires_ms INTEGER NOT NULL,
                pinned_ed25519 TEXT,
                pinned_enrollment_id TEXT,
                pinned_lineage TEXT,
                pinned_roster_version INTEGER,
                proof_kind TEXT,
                proof_key BLOB,
                person_said_yes INTEGER NOT NULL DEFAULT 0,
                accepted_ms INTEGER,
                state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'granted', 'refused')),
                reason TEXT,
                ended_ms INTEGER,
                PRIMARY KEY (approval_id, device_key)
            );
            CREATE INDEX computer_approvals_waiting ON computer_approvals(effective_ms)
                WHERE state = 'waiting';
            CREATE TRIGGER computer_approvals_roster_delete AFTER DELETE ON roster BEGIN
                UPDATE computer_approvals SET state = 'refused', reason = 'ended',
                    ended_ms = CAST(unixepoch('subsec') * 1000 AS INTEGER)
                WHERE state = 'waiting' AND (device_key = OLD.peer_pubkey_hex
                    OR (approver_class = 'phone' AND approver_key = OLD.peer_pubkey_hex));
            END;
        ",
    },
    Migration {
        version: NEW_COMPUTER_JOIN_SCHEMA,
        statements: "
            ALTER TABLE computer_approvals ADD COLUMN new_join_material TEXT;
            ALTER TABLE computer_approvals ADD COLUMN new_join_ended INTEGER NOT NULL DEFAULT 0;
            CREATE TABLE new_computer_guesses (used_ms INTEGER NOT NULL);
        ",
    },
    Migration {
        version: COMPUTER_ADD_SCHEMA,
        statements: "
            CREATE TABLE computer_add_runs (
                run BLOB NOT NULL PRIMARY KEY CHECK (length(run) = 32),
                tried_ms INTEGER NOT NULL,
                answered INTEGER NOT NULL DEFAULT 0 CHECK (answered IN (0, 1))
            ) WITHOUT ROWID;
            CREATE INDEX computer_add_unanswered ON computer_add_runs(tried_ms)
                WHERE answered = 0;
            CREATE TABLE computer_add_journal (
                request TEXT NOT NULL PRIMARY KEY,
                account_binding TEXT NOT NULL,
                opened_ms INTEGER NOT NULL,
                ended_ms INTEGER,
                row BLOB NOT NULL,
                approval_body BLOB
            ) WITHOUT ROWID;
            CREATE INDEX computer_add_journal_account ON computer_add_journal(account_binding, opened_ms);
            CREATE INDEX computer_add_journal_end ON computer_add_journal(ended_ms)
                WHERE ended_ms IS NOT NULL;
            CREATE TABLE computer_add_introduced (
                approval_id TEXT NOT NULL PRIMARY KEY CHECK (length(approval_id) = 32)
            ) WITHOUT ROWID;
        ",
    },
    // An introduction that still waits for the account's device list rests on nothing that a
    // removal or the reset after a return could take away. It is decided with the new list.
    Migration {
        version: WAITING_INTRODUCTIONS_SCHEMA,
        statements: "
            DROP TRIGGER introductions_roster_withdrawn;
            CREATE TRIGGER introductions_roster_withdrawn
            AFTER UPDATE OF provenance, gone_from_account ON roster
            WHEN (OLD.provenance IS NOT NEW.provenance
                    AND OLD.ceremony_counter IS NEW.ceremony_counter)
                OR (OLD.gone_from_account = 0 AND NEW.gone_from_account = 1) BEGIN
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = OLD.peer_pubkey_hex OR right_key = OLD.peer_pubkey_hex);
                UPDATE introductions_received SET state = 'refused',
                        reason = CASE WHEN device_key = OLD.peer_pubkey_hex THEN 'removed' ELSE 'ended' END
                    WHERE state != 'refused' AND (introducer_key = OLD.peer_pubkey_hex
                        OR (device_key = OLD.peer_pubkey_hex
                            AND NOT (state = 'waiting' AND pinned = 0)));
            END;
            DROP TRIGGER introductions_tombstone;
            CREATE TRIGGER introductions_tombstone AFTER INSERT ON rdv_tombstones BEGIN
                UPDATE introductions_made SET ended = 'ended' WHERE ended IS NULL
                    AND (left_key = NEW.x25519_pubkey_hex OR right_key = NEW.x25519_pubkey_hex);
                UPDATE introductions_received SET state = 'refused',
                        reason = CASE WHEN device_key = NEW.x25519_pubkey_hex THEN 'removed' ELSE 'ended' END
                    WHERE state != 'refused' AND (introducer_key = NEW.x25519_pubkey_hex
                        OR (device_key = NEW.x25519_pubkey_hex
                            AND NOT (state = 'waiting' AND pinned = 0)));
            END;
        ",
    },
    Migration {
        version: INTRODUCTION_ADDED_SCHEMA,
        statements: "
            ALTER TABLE introductions_made ADD COLUMN added INTEGER NOT NULL DEFAULT 0
                CHECK (added IN (0, 1));
            ALTER TABLE introductions_received ADD COLUMN added INTEGER NOT NULL DEFAULT 0
                CHECK (added IN (0, 1));
        ",
    },
    Migration {
        version: HUB_OWN_LISTS_SCHEMA,
        statements: "
            ALTER TABLE hub_move_pending ADD COLUMN own_lists INTEGER NOT NULL DEFAULT 0
                CHECK (own_lists = 0 OR (own_lists = 1 AND target_admission = 1
                    AND target_machine_id IS NOT NULL));
            ALTER TABLE hub_move_binding ADD COLUMN own_lists INTEGER NOT NULL DEFAULT 0
                CHECK (own_lists IN (0, 1));
        ",
    },
];

/// The steps after which an older program can go on. `ck upgrade --undo` then leaves the store
/// as it is. After any other step it puts the copy from before the update back, and what the
/// person changed since is lost, such as a permission taken away.
///
/// Name a step only if all of this is true, and say why in `because`:
/// - Every statement of the older program still works, and no value that is written since
///   misleads it or fails one of its lists.
/// - The older program may act as if the step weren't there. A table that takes something away
///   or holds it back never qualifies.
/// - This program copes with rows that the older one wrote after the step, because the step
///   doesn't run again.
///
/// Never name a step that was released without it: the number may not go down.
pub(super) const HARMLESS: &[HarmlessStep] = &[
    HarmlessStep {
        version: SAME_KEY_REPLACEMENT_SCHEMA,
        because: "Older programs read a copy replacement as an ordinary replacement and can still write rows, which get the column defaults. Keeping the sign-out and replacement on undo is safer than restoring a store that could sign the old computer back in.",
    },
    HarmlessStep {
        version: UNPAIRED_DEVICES_SCHEMA,
        because: "Older programs ignore the unpaired devices table, so an offline phone hears nothing when it next connects, just as before. The table grants no trust.",
    },
    HarmlessStep {
        version: DIRECT_PHONE_PAIRINGS_SCHEMA,
        because: "Older writers still end the evidence when they change a pairing. Their own grants leave no evidence, so newer readers omit the field. The table grants no trust.",
    },
    HarmlessStep {
        version: HUB_MOVE_PENDING_SCHEMA,
        because: "Older programs ignore the table, and the hold that its key names expires by itself. A key that is still there when a newer program runs again can only cancel that same hold, never a later one. The table changes no choice and grants no trust.",
    },
    HarmlessStep {
        version: REMOVAL_OTHER_SCHEMA,
        because: "Older programs ignore the table and neither start nor finish a removal. The account service decides one that was already sent, and its device list tells every version. A newer program picks an unfinished row up again and asks for the outcome. The table grants no trust.",
    },
    HarmlessStep {
        version: KEPT_SETTINGS_SCHEMA,
        because: "Older programs ignore the separate settings table and still read and write settings on the hub. A newer program can merge what the hub holds with the saved containers. No permission or catch-up decision depends on this table.",
    },
    HarmlessStep {
        version: OWN_APP_KEYS_SCHEMA,
        because: "Older programs ignore the record-only keys and their bytes never enter the legacy key book. Triggers preserve the cutoff when an older program ends a key by removing its computer's app permission.",
    },
    HarmlessStep {
        version: FLEET_SEEN_SIGNER_SCHEMA,
        because: "Older programs name the columns they write and never change which container a row describes. If they insert a row, the signer is unknown until a newer program sees the signed container. The column explains status and changes no permission decision.",
    },
    HarmlessStep {
        version: NEW_COMPUTER_JOIN_SCHEMA,
        because: "Older programs have no codes for adding this computer, so they need neither the count of guesses nor the request's details, and they ignore the approvals. Nothing here grants trust by itself.",
    },
    HarmlessStep {
        version: COMPUTER_ADD_SCHEMA,
        because: "Older programs ignore the additions of this computer and neither start nor finish one. A newer program picks an unfinished one up again and asks the account service how it ended. The tables grant no trust.",
    },
    HarmlessStep {
        version: WAITING_INTRODUCTIONS_SCHEMA,
        because: "Older programs decide a waiting introduction themselves the next time they look at it, and a removed computer stays refused there. The changed triggers only leave it undecided until then, and grant no trust.",
    },
    HarmlessStep {
        version: INTRODUCTION_ADDED_SCHEMA,
        because: "Older programs ignore the origin of an introduction and their own rows default to not added. The computer permission granted by a new program is already understood by older programs, and this step changes no existing permission.",
    },
    HarmlessStep {
        version: HUB_OWN_LISTS_SCHEMA,
        because: "Older programs leave the columns alone, and their own rows default to not starting new lists. If such a start is under way, they cancel an uncommitted key as for any move, and otherwise repeat its notification, which Fonsos and Projects accepts with the hub's pin, without it, or both. The step grants no trust.",
    },
];

pub(super) const CHAIN: MarkedChain<'static> = MarkedChain::new(MIGRATIONS, HARMLESS);

/// Whether a program from before the given step can go on after it.
#[cfg(test)]
pub(super) fn harmless(version: u32) -> bool {
    HARMLESS.iter().any(|step| step.version == version)
}

/// The chain of a program from before the given step.
#[cfg(test)]
pub(super) fn chain_before(version: u32) -> MarkedChain<'static> {
    MarkedChain::new(
        &MIGRATIONS[..MIGRATIONS.partition_point(|step| step.version < version)],
        &HARMLESS[..HARMLESS.partition_point(|step| step.version < version)],
    )
}
