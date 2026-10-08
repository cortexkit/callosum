#[test]
fn sqlite_default_memory_statistics_are_disabled() {
    // Query the linked SQLite library, not Cargo's environment: a missing flag
    // or a prebuilt library with different options must fail this assertion.
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    let disabled: i64 = connection
        .query_row(
            "SELECT sqlite_compileoption_used('DEFAULT_MEMSTATUS=0')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        disabled, 1,
        "SQLite must not serialize memory accounting across stores"
    );
}
