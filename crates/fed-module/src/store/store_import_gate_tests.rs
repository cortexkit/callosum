//! The trust-import gates ask whether a target table holds any row. They must
//! answer that by stopping at the first row, not by counting the table.

use super::*;

/// An in-memory database holding every table both gates inspect, all empty.
fn gate_tables() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for table in NEVER_RESTORE_TABLES
        .iter()
        .copied()
        .chain(TRUST_TABLES.iter().map(|spec| spec.name))
    {
        conn.execute_batch(&format!(
            "CREATE TABLE {table} (id INTEGER PRIMARY KEY, body TEXT)"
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
fn functions_called(conn: &rusqlite::Connection, operation: impl FnOnce()) -> Vec<String> {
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
    }));
    operation();
    conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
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
    let conn = gate_tables();
    let functions = functions_called(&conn, || {
        assert_eq!(nonempty_never_restore_table(&conn).unwrap(), None);
        assert_eq!(nonempty_trust_table(&conn).unwrap(), None);
    });
    assert!(
        !functions.iter().any(|function| function == "count"),
        "the import gates must ask whether a row exists, not count rows; \
         functions called: {functions:?}"
    );
}

/// Measurement only, not a pass/fail check: times the never-restore gate
/// against a counting gate over the same 400,000-row audit table. Run with
/// `cargo test -p fed-module --lib import_gate_timing -- --ignored --nocapture`.
#[test]
#[ignore = "timing measurement; run explicitly"]
fn import_gate_timing() {
    const ROWS: usize = 400_000;
    let conn = gate_tables();
    fill(&conn, "fed_audit", ROWS);

    let counting_gate = |conn: &rusqlite::Connection| -> Option<&'static str> {
        for table in NEVER_RESTORE_TABLES {
            if table_exists(conn, table).unwrap() {
                let count: i64 = conn
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                if count != 0 {
                    return Some(table);
                }
            }
        }
        None
    };
    let median = |run: &dyn Fn() -> Option<&'static str>| {
        let mut samples: Vec<std::time::Duration> = (0..21)
            .map(|_| {
                let started = std::time::Instant::now();
                assert_eq!(run(), Some("fed_audit"));
                started.elapsed()
            })
            .collect();
        samples.sort();
        samples[samples.len() / 2]
    };
    let counted = median(&|| counting_gate(&conn));
    let exists = median(&|| nonempty_never_restore_table(&conn).unwrap());
    eprintln!(
        "never-restore gate over {ROWS} audit rows, median of 21: \
         COUNT(*) {counted:?}, EXISTS {exists:?}"
    );
}
