//! The trust-import gates ask whether a target table holds any row. They must
//! answer that by stopping at the first row, not by counting the table.

use super::*;

#[test]
fn trust_restore_classifies_every_migrated_table_exactly_once() {
    assert!(TRUST_TABLES
        .iter()
        .any(|spec| spec.name == "approval_key_removals"));
    assert!(EPHEMERAL_TABLES.contains(&"consent_keys"));
    assert!(EPHEMERAL_TABLES.contains(&"presence_opt_ins"));
    let directory = TestDir::new("trust-table-classification");
    let store = FedStore::open(&trust_store_descriptor(&directory.join("store.db"))).unwrap();
    let actual = store
        .store
        .with_conn(|conn| {
            let mut query = conn.prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table'
             AND name NOT IN ('cortexkit_owner', 'cortexkit_schema_version', 'cortexkit_schema_needed')",
            )?;
            let rows = query.query_map([], |row| row.get::<_, String>(0))?;
            rows.map(|row| row.map(|name| (name, 1)))
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        })
        .unwrap();
    let mut classified = BTreeMap::new();
    for table in TRUST_TABLES
        .iter()
        .map(|spec| spec.name)
        .chain(NEVER_RESTORE_TABLES.iter().copied())
        .chain(DERIVED_TABLES.iter().copied())
        .chain(EPHEMERAL_TABLES.iter().copied())
    {
        *classified.entry(table.to_string()).or_insert(0) += 1;
    }
    let inconsistencies: Vec<_> = actual
        .keys()
        .chain(classified.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|name| {
            let expected = actual.get(name).copied().unwrap_or(0);
            let count = classified.get(name).copied().unwrap_or(0);
            (count != expected).then_some((name, count, expected))
        })
        .collect();
    assert!(
        inconsistencies.is_empty(),
        "(table, classification count, expected): {inconsistencies:?}"
    );
}

/// An in-memory database holding every table both gates inspect, all empty.
fn gate_tables() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for table in NEVER_RESTORE_TABLES
        .iter()
        .copied()
        .chain(TRUST_TABLES.iter().map(|spec| spec.name))
    {
        // The gate leaves out one row of the enrollment state by its name.
        let name = if table == "fed_enrollment_state" {
            ", name TEXT"
        } else {
            ""
        };
        conn.execute_batch(&format!(
            "CREATE TABLE {table} (id INTEGER PRIMARY KEY, body TEXT{name})"
        ))
        .unwrap();
    }
    conn
}

/// Fill `table` with `rows` rows of about 100 bytes each.
fn fill(conn: &rusqlite::Connection, table: &str, rows: usize) {
    conn.execute_batch(&format!(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < {rows})
         INSERT INTO {table} (id, body) SELECT x, hex(randomblob(48)) FROM n"
    ))
    .unwrap();
}

/// The SQL functions SQLite is asked to call while `operation` prepares its
/// statements, read through the authorizer hook.
fn functions_called(
    conn: &mut rusqlite::Connection,
    operation: impl FnOnce(&rusqlite::Connection),
) -> Vec<String> {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        if let AuthAction::Function { function_name } = context.action {
            sink.lock()
                .unwrap()
                .push(function_name.to_ascii_lowercase());
        }
        Authorization::Allow
    }))
    .unwrap();
    operation(conn);
    conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    let functions = seen.lock().unwrap().clone();
    functions
}

#[test]
fn import_gates_name_the_first_table_holding_a_row() {
    let conn = gate_tables();
    assert_eq!(nonempty_never_restore_table(&conn).unwrap(), None);
    assert_eq!(nonempty_trust_table(&conn).unwrap(), None);

    fill(&conn, "fed_audit", 1);
    assert_eq!(
        nonempty_never_restore_table(&conn).unwrap(),
        Some("fed_audit")
    );

    // Rows in the migration-marker table come from the store's own
    // migrations, so they never count as held trust.
    fill(&conn, "fed_migration_markers", 3);
    assert_eq!(nonempty_trust_table(&conn).unwrap(), None);
    fill(&conn, "roster", 1);
    assert_eq!(nonempty_trust_table(&conn).unwrap(), Some("roster"));
}

/// `COUNT(*)` reads every page of the table it counts, so an import into a
/// store whose audit log holds half a million rows walks all of them only to
/// compare the total with zero. Both gates must stop at the first row; a
/// `count` call in the statements they prepare means they do not.
#[test]
fn import_gates_never_count_a_table() {
    let mut conn = gate_tables();
    let functions = functions_called(&mut conn, |conn| {
        assert_eq!(nonempty_never_restore_table(conn).unwrap(), None);
        assert_eq!(nonempty_trust_table(conn).unwrap(), None);
    });
    assert!(
        !functions.iter().any(|function| function == "count"),
        "the import gates must ask whether a row exists, not count rows; \
         functions called: {functions:?}"
    );
}
