use super::*;

const CLAUSTRUM_DECLARED: &str = "peer_sharing_claustrum_declared_v1";

impl FedStore {
    pub(crate) fn declared_operations_off(
        &self,
        peer: PublicKey,
    ) -> Result<BTreeSet<(String, String, String)>, StoreError> {
        self.store.with_conn(|conn| {
            let mut rows = conn.prepare_cached(
                "SELECT module, surface, name FROM declared_operation_off WHERE peer_pubkey_hex = ?1",
            )?;
            let rows = rows.query_map([peer.to_hex()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect()
        })
    }

    pub(crate) fn declared_operation_set(
        &self,
        peer: PublicKey,
        roster: &RosterEntry,
        operation: (&str, &str, &str),
        enabled: bool,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let peer_hex = peer.to_hex();
            // A write from a stale inventory cannot recreate an override for a
            // device that was unpaired or re-paired in the meantime.
            if roster::roster_entry_conn(&tx, &peer_hex)?.as_ref() != Some(roster) {
                return Ok(false);
            }
            let (module, surface, name) = operation;
            let params = rusqlite::params![peer_hex, module, surface, name];
            if enabled {
                tx.execute(
                    "DELETE FROM declared_operation_off WHERE peer_pubkey_hex = ?1
                     AND module = ?2 AND surface = ?3 AND name = ?4",
                    params,
                )?;
            } else {
                tx.execute(
                    "INSERT INTO declared_operation_off (peer_pubkey_hex, module, surface, name)
                     VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
                    params,
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
    }

    /// The built-in must never return after a module upgrade or downgrade.
    /// Migration markers travel with trust exports and are not cleared on import.
    pub fn sharing_retire_builtin(&self) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO fed_migration_markers (name, applied_ms) VALUES (?1, ?2)",
                rusqlite::params![CLAUSTRUM_DECLARED, now_unix_ms() as i64],
            )?;
            Ok(())
        })
    }

    pub fn sharing_builtin_retired(&self) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM fed_migration_markers WHERE name = ?1)",
                [CLAUSTRUM_DECLARED],
                |row| row.get(0),
            )
        })
    }

    pub fn sharing_approvals(
        &self,
        peer: PublicKey,
    ) -> Result<BTreeMap<(String, String), crate::sharing::Approval>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT module, share, approved_operations, approved_digest, approval_kind FROM peer_sharing WHERE peer_pubkey_hex = ?1")?;
            let rows = stmt.query_map([peer.to_hex()], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, String>(4)?)))?;
            let mut approvals = BTreeMap::new();
            for row in rows {
                let (module, share, json, digest, kind) = row?;
                let approval = match kind.as_str() {
                    "off" => Some(crate::sharing::Approval::Off),
                    "all_declared" if crate::sharing::automatic_share(&module, &share).is_some_and(crate::sharing::AutomaticShare::follows_declaration) => Some(crate::sharing::Approval::AllDeclared),
                    // A corrupt or inconsistent snapshot never grants authority.
                    "snapshot" => serde_json::from_str::<BTreeSet<String>>(&json).ok()
                        .filter(|ops| crate::sharing::operation_digest(ops) == digest)
                        .map(|ops| crate::sharing::Approval::snapshot(&module, &share, ops)),
                    _ => None,
                };
                if let Some(approval) = approval {
                    approvals.insert((module, share), approval);
                }
            }
            Ok(approvals)
        })
    }

    pub fn sharing_set(
        &self,
        peer: PublicKey,
        module: &str,
        share: &str,
        operations: Option<&BTreeSet<String>>,
    ) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            // A prompt that outlived unpair cannot recreate the peer's grants.
            if roster::roster_entry_conn(&tx, &peer.to_hex())?.is_none() {
                return Ok(false);
            }
            let kind = match operations {
                None => "off",
                Some(_) if crate::sharing::automatic_share(module, share).is_some_and(crate::sharing::AutomaticShare::follows_declaration) => "all_declared",
                Some(_) => "snapshot",
            };
            let empty = BTreeSet::new();
            let operations = operations.unwrap_or(&empty);
            let json = serde_json::to_string(operations).expect("operation set");
            tx.execute("INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approved_operations = excluded.approved_operations, approved_digest = excluded.approved_digest, approval_kind = excluded.approval_kind",
                rusqlite::params![peer.to_hex(), module, share, json, crate::sharing::operation_digest(operations), kind])?;
            tx.commit()?;
            Ok(true)
        })
    }
}

/// Pairing approves automatic shares even before their modules are installed.
/// Call after `roster_cli_compare_and_grant_tx` clears the previous switches.
pub(super) fn enable_paired_automatic_shares_tx(
    tx: &rusqlite::Transaction<'_>,
    peer: &str,
) -> rusqlite::Result<()> {
    for automatic in crate::sharing::AUTOMATIC_SHARES {
        let (operations, kind) = match automatic.approval() {
            crate::sharing::Approval::AllDeclared => (BTreeSet::new(), "all_declared"),
            crate::sharing::Approval::Snapshot(ops) => (ops, "snapshot"),
            crate::sharing::Approval::Off => unreachable!("automatic approval is enabled"),
        };
        let digest = if kind == "all_declared" {
            String::new()
        } else {
            crate::sharing::operation_digest(&operations)
        };
        tx.execute(
        "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approval_kind = excluded.approval_kind, approved_operations = excluded.approved_operations, approved_digest = excluded.approved_digest",
        rusqlite::params![peer, automatic.module, automatic.share, serde_json::to_string(&operations).expect("operation set"), digest, kind],
        )?;
    }
    Ok(())
}
