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
    ) -> Result<BTreeMap<(String, String), BTreeSet<String>>, StoreError> {
        self.store.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT module, share, approved_operations, approved_digest FROM peer_sharing WHERE peer_pubkey_hex = ?1")?;
            let rows = stmt.query_map([peer.to_hex()], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?)))?;
            let mut approvals = BTreeMap::new();
            for row in rows {
                let (module, share, json, digest) = row?;
                // Corrupt or inconsistent approval data is never authority.
                if let Ok(ops) = serde_json::from_str::<BTreeSet<String>>(&json) {
                    if crate::sharing::operation_digest(&ops) == digest {
                        approvals.insert((module, share), ops);
                    }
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
            if let Some(operations) = operations {
                let json = serde_json::to_string(operations).expect("operation set");
                tx.execute("INSERT INTO peer_sharing (peer_pubkey_hex, module, share, approved_operations, approved_digest) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(peer_pubkey_hex, module, share) DO UPDATE SET approved_operations = excluded.approved_operations, approved_digest = excluded.approved_digest",
                    rusqlite::params![peer.to_hex(), module, share, json, crate::sharing::operation_digest(operations)])?;
            } else {
                tx.execute("DELETE FROM peer_sharing WHERE peer_pubkey_hex = ?1 AND module = ?2 AND share = ?3", rusqlite::params![peer.to_hex(), module, share])?;
            }
            tx.commit()?;
            Ok(true)
        })
    }
}
