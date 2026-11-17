//! Public enrollment state, kept separately from the daemon's bearer token.
use super::*;

impl FedStore {
    /// Record the public half of the process identity, never its private key.
    /// Identity is local to this database and intentionally absent from trust export.
    pub fn record_public_key(&self, public: PublicKey) -> Result<(), StoreError> {
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE fed_identity SET public_key_hex = ?1 WHERE id = 0",
                [public.to_hex()],
            )?;
            Ok(())
        })
    }

    pub fn enrollment_field(&self, name: &str) -> Result<Option<serde_json::Value>, StoreError> {
        self.store.with_conn(|conn| read_field(conn, name))
    }

    pub fn set_enrollment_field(
        &self,
        name: &str,
        value: &serde_json::Value,
    ) -> Result<(), StoreError> {
        self.set_enrollment_fields(&[(name, value.clone())])
    }

    pub fn set_enrollment_fields(
        &self,
        fields: &[(&str, serde_json::Value)],
    ) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            for (name, value) in fields {
                tx.execute(
                    "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET value_json = excluded.value_json",
                    rusqlite::params![name, value.to_string()],
                )?;
            }
            Ok(())
        })
    }

    /// Import each old field independently. An existing store value is the
    /// authority, even when the credential file was copied from another backup.
    /// Return conflicting field names so startup can warn without logging values.
    pub fn import_enrollment_fields(
        &self,
        fields: &[(String, serde_json::Value)],
    ) -> Result<Vec<String>, StoreError> {
        with_write_transaction(self, |tx| {
            let mut conflicts = Vec::new();
            for (name, value) in fields {
                match read_field(tx, name)? {
                    Some(existing) if existing != *value => conflicts.push(name.clone()),
                    Some(_) => {}
                    None => {
                        tx.execute(
                            "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)",
                            rusqlite::params![name, value.to_string()],
                        )?;
                    }
                }
            }
            Ok(conflicts)
        })
    }
}

fn read_field(
    conn: &rusqlite::Connection,
    name: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value_json FROM fed_enrollment_state WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|value| {
            serde_json::from_str(&value).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })
        .transpose()
}

/// CLI reads only public state from the daemon-migrated store.
pub fn identity_cli_public_key(path: &Path) -> Result<PublicKey, StoreError> {
    let conn = open_daemon_migrated_store(path)?;
    let public: Option<String> = conn
        .query_row(
            "SELECT public_key_hex FROM fed_identity WHERE id = 0",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::Backend(format!("read public identity: {error}")))?;
    PublicKey::from_hex(public.as_deref().ok_or_else(|| {
        StoreError::Backend("identity is not recorded; start the callosum daemon first".into())
    })?)
    .map_err(|error| StoreError::Backend(format!("stored public identity: {error}")))
}
