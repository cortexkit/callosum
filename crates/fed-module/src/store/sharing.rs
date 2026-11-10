use super::*;

const CLAUSTRUM_DECLARED: &str = "peer_sharing_claustrum_declared_v1";

impl FedStore {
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
                    "all_declared" if crate::sharing::is_vault_share(&module, &share) => Some(crate::sharing::Approval::AllDeclared),
                    // A corrupt or inconsistent snapshot never grants authority.
                    "snapshot" => serde_json::from_str::<BTreeSet<String>>(&json).ok()
                        .filter(|ops| crate::sharing::operation_digest(ops) == digest)
                        .map(|ops| if crate::sharing::is_vault_share(&module, &share) {
                            crate::sharing::Approval::AllDeclared
                        } else {
                            crate::sharing::Approval::Snapshot(ops)
                        }),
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
                Some(_) if crate::sharing::is_vault_share(module, share) => "all_declared",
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

/// Pairing approval includes vault sharing, even before the vault is installed.
/// Call after `roster_cli_compare_and_grant_tx` clears the previous switches.
pub(super) fn enable_paired_vault_tx(
    tx: &rusqlite::Transaction<'_>,
    peer: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest, approval_kind)
         VALUES (?1, 'claustrum', 'vault', '[]', '', 'all_declared')
         ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approval_kind = 'all_declared', approved_operations = '[]', approved_digest = ''",
        [peer],
    )?;
    Ok(())
}
