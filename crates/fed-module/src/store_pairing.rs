//! Durable single-use QR ceremonies. Account membership filters a candidate;
//! only a local words comparison can grant trust.
use super::*;
use fed_core::pairing::typed_words_audit_hash;

pub const QR_WINDOW_MS: u64 = 300_000;
pub const QR_PENDING_MS: u64 = 120_000;
pub const QR_FAILED_TRIAL_CAP: i64 = 64;

fn selected_binding(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    let path: Option<String> = conn
        .query_row(
            "SELECT path FROM qr_credential_selector WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    match path {
        Some(path) => crate::rdv_control::selected_qr_credential_binding(Path::new(&path))
            .map_err(|error| sql_error(StoreError::Backend(error))),
        None => Ok(None),
    }
}

fn bound(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT binding FROM qr_account_snapshot WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let selected = selected_binding(conn)?;
    Ok(stored.is_some() && stored == selected)
}

fn invalidate(tx: &rusqlite::Transaction<'_>, now: u64) -> rusqlite::Result<()> {
    if !bound(tx)? {
        expire(tx, now, true)?;
        tx.execute("DELETE FROM qr_account_snapshot", [])?;
        tx.execute("DELETE FROM qr_account_devices", [])?;
    }
    Ok(())
}

pub(super) fn snapshot(
    tx: &rusqlite::Transaction<'_>,
    rows: &[RdvAuthoritativeRegistryRow<'_>],
    names: &[(PublicKey, &str)],
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    invalidate(tx, crate::qr_pairing::now_ms())?;
    let selected = selected_binding(tx)?;
    let Some(binding) = binding.filter(|binding| selected.as_deref() == Some(*binding)) else {
        return Ok(());
    };
    tx.execute("INSERT INTO qr_account_snapshot VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET binding = excluded.binding", [binding])?;
    tx.execute("DELETE FROM qr_account_devices", [])?;
    for (peer, ..) in rows {
        let name = names
            .iter()
            .find(|(key, _)| key == peer)
            .map(|(_, name)| *name)
            .unwrap_or("Unnamed device");
        tx.execute(
            "INSERT INTO qr_account_devices VALUES (?1, ?2)",
            rusqlite::params![peer.to_hex(), name],
        )?;
    }
    Ok(())
}

pub(super) fn registry_row(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    name: Option<&str>,
    binding: Option<&str>,
) -> rusqlite::Result<()> {
    invalidate(tx, crate::qr_pairing::now_ms())?;
    if bound(tx)? && binding == selected_binding(tx)?.as_deref() {
        tx.execute("INSERT INTO qr_account_devices VALUES (?1, ?2) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET name = excluded.name", rusqlite::params![peer.to_hex(), name.unwrap_or("Unnamed device")])?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct QrWindow {
    pub id: i64,
    pub psk: [u8; 32],
    pub class: String,
    pub group: String,
    pub expires_at_ms: u64,
    pub state: String,
    pub peer: Option<PublicKey>,
    pub source: Option<String>,
    pub name: Option<String>,
    pub claimed_at_ms: Option<u64>,
    pub words_hash: Option<Vec<u8>>,
    pub failed_trials: i64,
}

pub struct QrClaimOutcome {
    pub claimed: bool,
    pub foreign_attempt_recorded: bool,
    pub device_name: Option<String>,
}

fn db<T>(value: rusqlite::Result<T>) -> Result<T, StoreError> {
    value.map_err(|error| StoreError::Backend(format!("QR pairing: {error}")))
}

fn sql_error(error: StoreError) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(error.to_string())
}

fn window(conn: &rusqlite::Connection, id: Option<i64>) -> rusqlite::Result<Option<QrWindow>> {
    query_window(conn, id, None)
}

fn query_window(
    conn: &rusqlite::Connection,
    id: Option<i64>,
    usable_after: Option<u64>,
) -> rusqlite::Result<Option<QrWindow>> {
    conn.query_row(
        "SELECT id, psk, device_class, expose_group, expires_at_ms, state,
                peer_pubkey_hex, source, device_name, claimed_at_ms, words_hash, failed_trials
         FROM qr_pairing_windows WHERE id = COALESCE(?1, (SELECT MAX(id) FROM qr_pairing_windows))
             AND (?2 IS NULL OR (state = 'open' AND expires_at_ms > ?2))
         ORDER BY id DESC LIMIT 1",
        rusqlite::params![id, usable_after],
        |row| {
            let hex: Option<String> = row.get(6)?;
            let peer = hex
                .map(|hex| PublicKey::from_hex(&hex).map_err(|_| rusqlite::Error::InvalidQuery))
                .transpose()?;
            let psk: Vec<u8> = row.get(1)?;
            Ok(QrWindow {
                id: row.get(0)?,
                psk: psk.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?,
                class: row.get(2)?,
                group: row.get(3)?,
                expires_at_ms: row.get(4)?,
                state: row.get(5)?,
                peer,
                source: row.get(7)?,
                name: row.get(8)?,
                claimed_at_ms: row.get(9)?,
                words_hash: row.get(10)?,
                failed_trials: row.get(11)?,
            })
        },
    )
    .optional()
}

fn live_device(conn: &rusqlite::Connection, peer: PublicKey) -> rusqlite::Result<Option<String>> {
    if !bound(conn)? {
        return Ok(None);
    }
    let hex = peer.to_hex();
    if rdv_is_tombstoned_conn(conn, &hex)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT d.name FROM qr_account_devices d LEFT JOIN roster r USING (peer_pubkey_hex)
         WHERE d.peer_pubkey_hex = ?1 AND COALESCE(r.provenance NOT IN
             ('local_revoked','org_tombstoned','org_dissolved'), 1)",
        [hex],
        |row| row.get(0),
    )
    .optional()
}

fn audit(
    tx: &rusqlite::Transaction<'_>,
    row: &QrWindow,
    outcome: &str,
    digest: &[u8],
    now: u64,
) -> rusqlite::Result<()> {
    let event = AuditEvent {
        ts_unix_ms: now, peer_fingerprint: row.peer.map(|key| key.fingerprint()).unwrap_or_default(),
        incarnation: String::new(), seq: 0, module: "callosum".into(), tool: "pair_qr".into(),
        decision: outcome.into(), outcome: Some(outcome.into()), duration_ms: None,
        detail: Some(serde_json::json!({"source": row.source, "typed_words_audit_hash": hex::encode(digest)}).to_string()),
    };
    let prev = audit_predecessor_hash(tx)?;
    let hash = hash_row(&prev, &event, AUDIT_HASH_VERSION);
    tx.execute("INSERT INTO fed_audit (ts_unix_ms, peer_fingerprint, incarnation, seq, module, tool, decision, outcome, duration_ms, detail, prev_hash, row_hash, hash_version)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)", rusqlite::params![
        event.ts_unix_ms, event.peer_fingerprint, event.incarnation, event.seq, event.module, event.tool,
        event.decision, event.outcome, event.duration_ms, event.detail, prev, hash, AUDIT_HASH_VERSION])?;
    Ok(())
}

fn expire(tx: &rusqlite::Transaction<'_>, now: u64, replace: bool) -> rusqlite::Result<()> {
    let mut statement = tx.prepare("SELECT id FROM qr_pairing_windows WHERE state IN ('open','claimed','pending') AND
        (?2 OR (state = 'open' AND expires_at_ms <= ?1) OR (state IN ('claimed','pending') AND claimed_at_ms + 120000 <= ?1))")?;
    let ids = statement
        .query_map(rusqlite::params![now, replace], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        let row = window(tx, Some(id))?.ok_or(rusqlite::Error::InvalidQuery)?;
        tx.execute(
            "UPDATE qr_pairing_windows SET state = 'expired', psk = zeroblob(32) WHERE id = ?1",
            [id],
        )?;
        audit(tx, &row, "expired", &typed_words_audit_hash(""), now)?;
    }
    Ok(())
}

pub fn qr_cli_open(
    path: &Path,
    psk: &[u8; 32],
    class: &str,
    group: &str,
    credential_path: &Path,
    now: u64,
) -> Result<i64, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        select_credential(&tx, Some(credential_path), now)?;
        if !bound(&tx)? {
            tx.commit()?;
            return Err(rusqlite::Error::InvalidParameterName("QR pairing needs the account's signed device list; enroll and let the daemon sync, or use ck callosum pair with the typed code".into()));
        }
        expire(&tx, now, true)?;
        tx.execute("INSERT INTO qr_pairing_windows (psk, device_class, expose_group, opened_at_ms, expires_at_ms, state) VALUES (?1, ?2, ?3, ?4, ?5, 'open')", rusqlite::params![psk.as_slice(), class, group, now, now + QR_WINDOW_MS])?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    })())
}

pub fn qr_cli_window(path: &Path, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        let row = window(&tx, Some(id))?;
        tx.commit()?;
        Ok(row)
    })())
}

pub fn qr_cli_foreign_sources(path: &Path, id: i64) -> Result<Vec<String>, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    db((|| {
        let mut statement = conn.prepare(
            "SELECT source FROM qr_foreign_attempts WHERE window_id = ?1 ORDER BY source",
        )?;
        let rows = statement.query_map([id], |row| row.get(0))?.collect();
        rows
    })())
}

fn decline(
    tx: &rusqlite::Transaction<'_>,
    row: &QrWindow,
    outcome: &str,
    digest: &[u8],
    now: u64,
) -> rusqlite::Result<()> {
    if !matches!(row.state.as_str(), "open" | "claimed" | "pending") {
        return Ok(());
    }
    tx.execute(
        "UPDATE qr_pairing_windows SET state = 'declined', psk = zeroblob(32) WHERE id = ?1",
        [row.id],
    )?;
    audit(tx, row, outcome, digest, now)
}

pub fn qr_cli_decline(path: &Path, id: i64, now: u64) -> Result<(), StoreError> {
    let mut conn = open_daemon_migrated_store(path)?;
    db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        if let Some(row) = window(&tx, Some(id))? {
            decline(&tx, &row, "declined", &typed_words_audit_hash(""), now)?;
        }
        tx.commit()
    })())
}

/// This is a separate ceremony from typed-code pairing: it consumes only a
/// pending QR transcript, and grants through the same versioned roster writer.
pub fn qr_cli_confirm(path: &Path, id: i64, typed: &str, now: u64) -> Result<bool, StoreError> {
    let store_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut journal = lock_roster_retirement_journal(store_dir)?;
    let mut conn = open_daemon_migrated_store(path)?;
    let granted = db((|| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now.max(crate::qr_pairing::now_ms());
        invalidate(&tx, now)?;
        expire(&tx, now, false)?;
        let row = window(&tx, Some(id))?.ok_or(rusqlite::Error::InvalidQuery)?;
        if row.state != "pending" {
            tx.commit()?;
            return Ok(false);
        }
        let digest = typed_words_audit_hash(typed);
        let matches = typed.split_whitespace().count() == 4
            && row.words_hash.as_deref() == Some(digest.as_slice());
        if !matches {
            decline(&tx, &row, "words_mismatch", &digest, now)?;
            tx.commit()?;
            return Ok(false);
        }
        let peer = row.peer.ok_or(rusqlite::Error::InvalidQuery)?;
        if live_device(&tx, peer)?.is_none() {
            decline(&tx, &row, "declined", &digest, now)?;
            tx.commit()?;
            return Ok(false);
        }
        let (version, enrollment): (u64, Option<String>) = tx.query_row("SELECT expected_roster_version, expected_enrollment_id FROM qr_pairing_windows WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let granted = roster_cli_compare_and_grant_tx(
            &tx,
            &peer.to_hex(),
            enrollment.as_deref(),
            version,
            None,
        )
        .map_err(sql_error)?;
        if granted {
            tx.execute(
                "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
                rusqlite::params![peer.to_hex(), row.class],
            )?;
            tx.execute(
                "UPDATE qr_pairing_windows SET state = 'granted' WHERE id = ?1",
                [id],
            )?;
            audit(&tx, &row, "granted", &digest, now)?;
        } else {
            decline(&tx, &row, "declined", &digest, now)?;
        }
        tx.commit()?;
        Ok(granted)
    })())?;
    if granted {
        if let Some(peer) = db(window(&conn, Some(id)))?.and_then(|row| row.peer) {
            pairing_roster_repair(&mut journal, store_dir, &peer.to_hex(), now)?;
        }
    }
    Ok(granted)
}

impl FedStore {
    pub fn qr_expire_session(&self, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
        with_write_transaction(self, |tx| {
            if let Some(row) = window(tx, Some(id))? {
                if matches!(row.state.as_str(), "claimed" | "pending") {
                    tx.execute(
                        "UPDATE qr_pairing_windows SET state = 'expired' WHERE id = ?1",
                        [id],
                    )?;
                    audit(tx, &row, "expired", &typed_words_audit_hash(""), now)?;
                }
            }
            window(tx, Some(id))
        })
    }
    /// Always issue the same window lookup, including when no window is open.
    /// Admission only reads: expired or rebound windows are retired by their
    /// claim, CLI owner, or quarantined session, never by a failed probe.
    pub fn qr_trial_window(&self, now: u64) -> Result<Option<QrWindow>, StoreError> {
        self.store.with_conn(|conn| {
            let row = query_window(conn, None, Some(now))?;
            Ok(if bound(conn)? { row } else { None })
        })
    }

    pub fn qr_failed_trial(&self, id: i64, failed_trials: i64) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            // Absolute budgets are idempotent when detached writes arrive out
            // of order or after a claim already flushed a newer reservation.
            conn.execute("UPDATE qr_pairing_windows SET failed_trials = MAX(failed_trials, ?2) WHERE id = ?1 AND state = 'open'", rusqlite::params![id, failed_trials])?;
            Ok(())
        })
    }

    /// Membership is checked inside the claim transaction, before the conditional
    /// update. A photographed code cannot consume the legitimate phone's window.
    pub fn qr_claim(
        &self,
        id: i64,
        peer: PublicKey,
        source: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .qr_claim_with_failed_trials(id, peer, source, now, 0)?
            .claimed)
    }

    /// Carry the listener's reserved trial budget into the claim transaction so
    /// delayed refusal-counter writes cannot make an exhausted window usable.
    pub fn qr_claim_with_failed_trials(
        &self,
        id: i64,
        peer: PublicKey,
        source: &str,
        now: u64,
        failed_trials: i64,
    ) -> Result<QrClaimOutcome, StoreError> {
        with_write_transaction(self, |tx| {
            let now = now.max(crate::qr_pairing::now_ms());
            invalidate(tx, now)?;
            expire(tx, now, false)?;
            let Some(mut row) = window(tx, Some(id))? else {
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: false,
                    device_name: None,
                });
            };
            if row.state != "open" {
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: false,
                    device_name: None,
                });
            }
            tx.execute("UPDATE qr_pairing_windows SET failed_trials = MAX(failed_trials, ?2) WHERE id = ?1", rusqlite::params![id, failed_trials])?;
            let Some(name) = live_device(tx, peer)? else {
                row.peer = Some(peer);
                row.source = Some(source.into());
                let source_ip = source
                    .parse::<std::net::SocketAddr>()
                    .map(|address| address.ip().to_string())
                    .unwrap_or_else(|_| source.to_string());
                let inserted = tx.execute(
                    "INSERT OR IGNORE INTO qr_foreign_attempts VALUES (?1, ?2)",
                    rusqlite::params![id, source_ip],
                )?;
                tx.execute(
                    "UPDATE qr_pairing_windows SET failed_trials = failed_trials + 1 WHERE id = ?1",
                    [id],
                )?;
                audit(tx, &row, "foreign_device", &typed_words_audit_hash(""), now)?;
                return Ok(QrClaimOutcome {
                    claimed: false,
                    foreign_attempt_recorded: inserted == 1,
                    device_name: None,
                });
            };
            let version: u64 = tx
                .query_row(
                    "SELECT roster_version FROM roster WHERE peer_pubkey_hex = ?1",
                    [peer.to_hex()],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let enrollment: Option<String> = tx.query_row("SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1", [peer.to_hex()], |r| r.get(0)).optional()?;
            let claimed = tx.execute(
                "UPDATE qr_pairing_windows SET state = 'claimed', psk = zeroblob(32),
                peer_pubkey_hex = ?2, source = ?3, device_name = ?4, claimed_at_ms = ?5,
                expected_roster_version = ?6, expected_enrollment_id = ?7
                WHERE id = ?1 AND state = 'open' AND expires_at_ms > ?5 AND failed_trials < 64",
                rusqlite::params![id, peer.to_hex(), source, name, now, version, enrollment],
            )? == 1;
            Ok(QrClaimOutcome {
                claimed,
                foreign_attempt_recorded: false,
                device_name: claimed.then_some(name),
            })
        })
    }

    pub fn qr_pending(&self, id: i64, hash: &[u8; 32]) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| Ok(conn.execute("UPDATE qr_pairing_windows SET state = 'pending', words_hash = ?2 WHERE id = ?1 AND state = 'claimed'", rusqlite::params![id, hash.as_slice()])? == 1))
    }

    pub fn qr_session_window(&self, id: i64, now: u64) -> Result<Option<QrWindow>, StoreError> {
        with_write_transaction(self, |tx| {
            invalidate(tx, now)?;
            expire(tx, now, false)?;
            window(tx, Some(id))
        })
    }

    pub fn qr_select_credential(&self, path: Option<&Path>, now: u64) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| select_credential(tx, path, now))
    }

    #[cfg(test)]
    pub(crate) fn observe_sql_for_test<F>(&self, observer: F) -> Result<(), StoreError>
    where
        F: for<'r> FnMut(rusqlite::hooks::AuthContext<'r>) -> rusqlite::hooks::Authorization
            + Send
            + 'static,
    {
        self.store.with_conn(|conn| {
            conn.authorizer(Some(observer));
            Ok(())
        })
    }
}

fn select_credential(
    tx: &rusqlite::Transaction<'_>,
    path: Option<&Path>,
    now: u64,
) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO qr_credential_selector VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET path = excluded.path", [path.map(|p| p.to_string_lossy().into_owned())])?;
    invalidate(tx, now)
}
