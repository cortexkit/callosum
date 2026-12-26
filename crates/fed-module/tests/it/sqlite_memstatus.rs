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

#[test]
fn stores_flush_every_commit_by_default() {
    // Only the library's unit tests turn flushing off, each for its own store.
    // SQLite compiled with NO_SYNC would never flush the store that ships, either.
    let dir = crate::common::TempDir::new("sqlite-flushes");
    let store = cortexkit_store::open_sqlite(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let (level, flushes_compiled_out): (i64, i64) = store
        .with_conn(|conn| {
            Ok((
                conn.pragma_query_value(None, "synchronous", |row| row.get(0))?,
                conn.query_row("SELECT sqlite_compileoption_used('NO_SYNC')", [], |row| {
                    row.get(0)
                })?,
            ))
        })
        .unwrap();
    assert_eq!((level, flushes_compiled_out), (2, 0), "2 is FULL");
}

/// This program is built with `fault-hooks`, like the daemons that the rigs
/// start. That feature compiles in the shortcut for unit tests, which must not
/// apply here.
#[test]
fn the_module_opens_its_store_with_flushes_outside_of_unit_tests() {
    let dir = crate::common::TempDir::new("module-store-flushes");
    let store = fed_module::store::FedStore::open(&cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    assert_eq!(store.flush_level_for_test().unwrap(), 2, "2 is FULL");
}
