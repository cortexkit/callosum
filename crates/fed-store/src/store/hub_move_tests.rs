use super::*;
use crate::fixture::Fixture;

const KEY: &str = "0123456789abcdef0123456789abcdef";
const LIVE: i64 = i64::MAX;

/// The key and the choice change together or not at all.
#[test]
fn hub_move_key_is_single_and_ends_with_its_choice() {
    let f = Fixture::new();
    let own = f.local.public();
    let plan = f.store.hub_move_plan(own, None).unwrap();
    let pending = || f.store.hub_move_pending().unwrap();
    assert_eq!(
        f.store.hub_move_commit(&plan, KEY, LIVE).unwrap(),
        HubMoveWrite::NotPending
    );
    assert_eq!(
        f.store.hub_move_begin(&plan, KEY).unwrap(),
        HubMoveWrite::Done
    );
    let another = "fedcba9876543210fedcba9876543210";
    assert!(f.store.hub_move_begin(&plan, another).is_err());
    assert_eq!(
        f.store.hub_move_commit(&plan, another, LIVE).unwrap(),
        HubMoveWrite::NotPending
    );
    f.store.hub_move_forget(another).unwrap();
    let now = i64::try_from(fed_core::time::now_ms()).unwrap();
    assert_eq!(
        f.store.hub_move_commit(&plan, KEY, now).unwrap(),
        HubMoveWrite::HoldEnded
    );
    assert_eq!(pending().as_deref(), Some(KEY));
    assert!(f.store.hub_read().unwrap().is_none());

    let mut changes = f.store.management_signals.subscribe_hub();
    assert_eq!(
        f.store.hub_move_commit(&plan, KEY, LIVE).unwrap(),
        HubMoveWrite::Done
    );
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert_eq!(pending(), None);
    let choice = f.store.hub_read().unwrap().unwrap().choice;
    assert_eq!(choice.fingerprint, Some(own.fingerprint()));
    assert_eq!((choice.generation, choice.set_by), (1, own.fingerprint()));

    // The same plan names an old choice now.
    assert_eq!(
        f.store.hub_move_begin(&plan, KEY).unwrap(),
        HubMoveWrite::ChoiceChanged(Some(own.fingerprint()))
    );
    assert_eq!(pending(), None);
}

/// A daemon that doesn't know about move keys can ignore a key for a timed hold.
#[test]
fn hub_move_timed_key_migration_remains_harmless() {
    let dir = TestDir::new("hub-move-timed-schema");
    let path = dir.join("store.db");
    let sqlite = open_sqlite(&trust_store_descriptor(&path)).unwrap();
    let steps = MIGRATIONS.partition_point(|step| step.version < HUB_MOVE_PENDING_SCHEMA);
    let harmless = HARMLESS.partition_point(|step| step.version < HUB_MOVE_PENDING_SCHEMA);
    let older = MarkedChain::new(&MIGRATIONS[..steps], &HARMLESS[..harmless]);
    let timed = MarkedChain::new(&MIGRATIONS[..steps + 1], &HARMLESS[..harmless + 1]);
    sqlite.migrate_marked("fed", timed).unwrap();
    sqlite
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO hub_move_pending (singleton, request_key) VALUES (1, ?1)",
                [KEY],
            )?;
            assert!(older.check(conn, "fed").unwrap().can_serve());
            Ok(())
        })
        .unwrap();
    drop(sqlite);
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
    assert_eq!(store.hub_move_pending().unwrap().as_deref(), Some(KEY));
    assert_eq!(
        store
            .store
            .with_conn(|conn| conn.query_row(
                "SELECT target_admission, target_machine_id FROM hub_move_pending",
                [],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, Option<String>>(1)?)),
            ))
            .unwrap(),
        (false, None)
    );
    assert!(!TRUST_TABLES
        .iter()
        .any(|table| table.name == "hub_move_pending"));
    assert!(DERIVED_TABLES.contains(&"hub_move_pending"));
    assert!(!EPHEMERAL_TABLES.contains(&"hub_move_pending"));
}
