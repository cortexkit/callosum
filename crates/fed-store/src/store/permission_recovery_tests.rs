use super::*;

const INCIDENT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const INCIDENT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FLEET_A: &str = "11111111111111111111111111111111";
const FLEET_B: &str = "22222222222222222222222222222222";
const ORDINARY: &str = "33333333333333333333333333333333";
const ORIGIN: &str = "0123456789abcdef0123456789abcdef";
const HUB_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HUB_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RECOVERY_ID: &str = "1212121212121212121212121212121212121212121212121212121212121212";
const PAGE: &[u8] = b"frozen\x00page\xff";
const RECEIPT: &[u8] = b"receipt";
const CONTAINER: &[u8] = b"held\x00container";
const DONE: &[u8] = b"pending done";

#[test]
fn recovery_guard_history_keeps_absent_guards_and_the_last_proven_capability() {
    let dir = TestDir::new("recovery-guards");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store
            .record_permission_recovery_guards(&BTreeMap::from([
                ("claustrum".into(), Some(true)),
                ("other-guard".into(), Some(false)),
                ("cingulate".into(), None),
            ]))
            .unwrap(),
        BTreeMap::from([("claustrum".into(), true), ("other-guard".into(), false)])
    );
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(
        store
            .record_permission_recovery_guards(&BTreeMap::from([(
                "other-guard".into(),
                Some(true),
            )]))
            .unwrap(),
        BTreeMap::from([("claustrum".into(), true), ("other-guard".into(), true)])
    );
    assert_eq!(
        store
            .record_permission_recovery_guards(&BTreeMap::from([("claustrum".into(), None)]))
            .unwrap(),
        BTreeMap::from([("claustrum".into(), false), ("other-guard".into(), true)])
    );
}

#[test]
fn skipped_removal_blockers_require_exact_or_verified_record_evidence() {
    let dir = TestDir::new("recovery-skips");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();

    let keys: Vec<_> = (0..256).map(|n| format!("revoke.{n:032x}")).collect();
    let mut filled: Vec<_> = keys
        .iter()
        .map(|key| FleetRemoval {
            key,
            hash: "fill",
            record_digest: None,
            container: CONTAINER,
            is_checked: false,
        })
        .collect();
    store.fleet_keep_removals(FLEET_A, &filled, &[]).unwrap();
    let matched = "revoke.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let unknown = "revoke.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let refused = "revoke.cccccccccccccccccccccccccccccccc";
    let keep = |store: &FedStore, fleet, key, hash, digest, verified| {
        store
            .fleet_keep_removals(
                fleet,
                &[FleetRemoval {
                    key,
                    hash,
                    record_digest: digest,
                    container: CONTAINER,
                    is_checked: verified,
                }],
                &[],
            )
            .unwrap();
    };
    keep(&store, FLEET_A, matched, "skipped", Some("record"), false);
    keep(&store, FLEET_A, unknown, "undecodable", None, false);
    keep(&store, FLEET_A, refused, "bad", Some("bad record"), false);
    store
        .store
        .with_read(|conn| {
            let rows = conn
                .prepare("SELECT bucket_key, container_digest, record_digest FROM permission_recovery_skips WHERE fleet_id = ?1 ORDER BY bucket_key")?
                .query_map([FLEET_A], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<Vec<(String, String, Option<String>)>>>()?;
            assert_eq!(rows, [
                (matched.into(), "skipped".into(), Some("record".into())),
                (unknown.into(), "undecodable".into(), None),
                (refused.into(), "bad".into(), Some("bad record".into())),
            ]);
            Ok(())
        })
        .unwrap();
    assert!(store
        .fleet_removal_container(FLEET_A, unknown, "undecodable")
        .unwrap()
        .is_none());

    // Resolve the 256 retained removals while the skipped bytes are unavailable.
    filled.iter_mut().for_each(|row| row.is_checked = true);
    let invalid = filled.pop().unwrap();
    store
        .fleet_keep_removals(FLEET_A, &filled, &[(invalid.key, invalid.hash)])
        .unwrap();
    assert_eq!(store.fleet_removals(FLEET_A).unwrap().len(), 255);
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    // A later hold must see unresolved removals skipped before the incident existed.
    with_write_transaction(&store, |tx| {
        seed_incident(tx, INCIDENT_A, FLEET_A, HUB_A, "active")?;
        tx.execute(
            "INSERT INTO permission_recovery_holds VALUES (?1, 'hold-a', 'membership-a')",
            [FLEET_A],
        )?;
        Ok(())
    })
    .unwrap();
    let assert_blockers = |keys: &[&str]| {
        with_write_transaction(&store, |tx| {
            let blockers = skipped_removal_blockers(tx, FLEET_A)?;
            assert_eq!(blockers.bucket_keys, keys);
            assert_eq!(blockers.blocks_recovery(), !keys.is_empty());
            assert!(!skipped_removal_blockers(tx, FLEET_B)?.blocks_recovery());
            Ok(())
        })
        .unwrap();
    };
    assert_blockers(&[matched, unknown, refused]);
    keep(
        &store,
        FLEET_B,
        matched,
        "replacement",
        Some("record"),
        true,
    );
    keep(&store, FLEET_A, matched, "claimed", Some("record"), false);
    keep(
        &store,
        FLEET_A,
        matched,
        "other",
        Some("different record"),
        true,
    );
    keep(
        &store,
        FLEET_A,
        unknown,
        "other",
        Some("likely record"),
        true,
    );
    store
        .fleet_keep_removals(FLEET_A, &[], &[(refused, "other")])
        .unwrap();
    assert_blockers(&[matched, unknown, refused]);

    keep(
        &store,
        FLEET_A,
        matched,
        "replacement",
        Some("record"),
        true,
    );
    store
        .fleet_keep_removals(FLEET_A, &[], &[(refused, "bad")])
        .unwrap();
    assert_blockers(&[unknown]);
    keep(
        &store,
        FLEET_A,
        unknown,
        "undecodable",
        Some("decoded later"),
        true,
    );
    assert_blockers(&[]);
}

fn provenance(store: &FedStore) -> (String, bool) {
    store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT program_version, existing_store FROM permission_recovery_schema WHERE id = 0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .unwrap()
}

#[test]
fn migration_records_reader_mode_and_requires_a_reader_on_undo() {
    let version = env!("CARGO_PKG_VERSION");
    let fresh = TestDir::new("recovery-schema-fresh");
    let fresh_store = FedStore::open(&trust_store_descriptor(&fresh.join("store.db"))).unwrap();
    assert_eq!(provenance(&fresh_store), (version.into(), false));
    assert!(!fresh_store.permission_recovery_reader_mode().unwrap());

    let existing = TestDir::new("recovery-schema-existing");
    let descriptor = trust_store_descriptor(&existing.join("store.db"));
    let before_hold = MIGRATIONS
        .iter()
        .position(|step| step.version == PERMISSION_RECOVERY_SCHEMA)
        .unwrap();
    let old = MarkedChain::new(&MIGRATIONS[..before_hold], HARMLESS);
    let sqlite = open_sqlite(&descriptor).unwrap();
    assert!(sqlite.migrate_marked("fed", old).unwrap().can_serve());
    drop(sqlite);

    let store = FedStore::open(&descriptor).unwrap();
    assert_eq!(provenance(&store), (version.into(), true));
    assert!(store.permission_recovery_reader_mode().unwrap());
    assert_eq!(store_schema_needed(), PERMISSION_RECOVERY_SCHEMA);
    store
        .store
        .with_conn(|conn| {
            let outcome = old.check(conn, "fed").unwrap();
            assert!(!outcome.can_serve());
            assert_eq!(outcome.needed, Some(PERMISSION_RECOVERY_SCHEMA));
            assert!(check_store_schema(conn).unwrap().can_serve());
            seed_incident(conn, INCIDENT_A, FLEET_A, HUB_A, "active")?;
            seed_debt(conn, FLEET_B, "open")?;
            Ok(())
        })
        .unwrap();
    drop(store);

    // A later build would activate on this schema. Undo does not run the
    // migration again or replace the store; the installing build is restricted
    // again, including when it finds work performed by the later build.
    let store = FedStore::open(&descriptor).unwrap();
    store
        .store
        .with_conn(|conn| {
            assert!(!reader_mode_for(conn, "later-build")?);
            assert!(reader_mode_for(conn, version)?);
            assert_eq!(
                present::<String>(conn, "SELECT phase FROM permission_recovery_incidents"),
                "active"
            );
            assert_eq!(
                present::<String>(conn, "SELECT state FROM permission_recovery_debts"),
                "open"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(provenance(&store), (version.into(), true));
}

fn present<T: rusqlite::types::FromSql>(conn: &rusqlite::Connection, sql: &str) -> T {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn seed_incident(
    conn: &rusqlite::Connection,
    incident: &str,
    fleet: &str,
    hub: &str,
    phase: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO permission_recovery_incidents (incident_id, fleet_id, hub_id, origin, phase)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![incident, fleet, hub, ORIGIN, phase],
    )?;
    Ok(())
}

fn seed_start(conn: &rusqlite::Connection, incident: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO permission_recovery_starts VALUES (?1, ?2, ?3)",
        rusqlite::params![incident, RECOVERY_ID, ORIGIN.as_bytes()],
    )
}

fn seed_debt(conn: &rusqlite::Connection, fleet: &str, state: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO permission_recovery_debts (fleet_id, module_id, state)
         VALUES (?1, 'reserved:guard', ?2)",
        [fleet, state],
    )?;
    Ok(())
}

fn seed_outbox(conn: &rusqlite::Connection, fleet: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_outbox (fleet_id, kind, record_id, record_digest, issuer, value, payload, refused)
         VALUES (?1, 'revoke', 'rev', 'digest', 'guard', X'71', NULL, 'not_addressed'),
                (?1, 'deny', 'deny', 'digest', 'guard', X'72', X'73', NULL),
                (?1, 'answer', 'answer', 'digest', 'guard', X'74', NULL, NULL)",
        [fleet],
    )?;
    Ok(())
}

fn seed_removal(conn: &rusqlite::Connection, fleet: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_removals VALUES (?1, 'revoke.slot', 'hash', X'74', 1)",
        [fleet],
    )?;
    Ok(())
}

fn assert_constraint(error: rusqlite::Error) {
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
}

#[test]
fn incident_evidence_survives_restarts_and_dropping_other_fleets() {
    let dir = TestDir::new("recovery-schema-persistence");
    let descriptor = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&descriptor).unwrap();
    store
        .store
        .with_conn(|conn| {
            seed_incident(conn, INCIDENT_A, FLEET_A, HUB_A, "active")?;
            conn.execute(
                "INSERT INTO permission_recovery_holds VALUES (?1, 'hold-a', 'membership-a')",
                [FLEET_A],
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    store.store.with_conn(|conn| {
        let scope = conn.query_row(
            "SELECT fleet_id, hub_id, origin, phase FROM permission_recovery_incidents WHERE incident_id = ?1",
            [INCIDENT_A],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?)),
        )?;
        assert_eq!(scope, (FLEET_A.into(), HUB_A.into(), ORIGIN.into(), "active".into()));
        assert_eq!(present::<String>(conn, "SELECT token FROM permission_recovery_holds"), "hold-a");
        assert_constraint(conn.execute("UPDATE permission_recovery_incidents SET origin = ?1", [INCIDENT_B]).unwrap_err());
        assert_eq!(conn.execute("UPDATE permission_recovery_incidents SET origin = ?1", [ORIGIN])?, 1);
        assert_constraint(seed_start(conn, INCIDENT_B).unwrap_err());
        assert_eq!(seed_start(conn, INCIDENT_A)?, 1);
        Ok(())
    }).unwrap();
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    with_write_transaction(&store, |tx| {
        assert_constraint(
            tx.execute(
                "INSERT INTO permission_recovery_starts VALUES (?1, ?2, X'ff')",
                rusqlite::params![INCIDENT_A, RECOVERY_ID],
            )
            .unwrap_err(),
        );
        assert_eq!(
            present::<Vec<u8>>(tx, "SELECT witnesses FROM permission_recovery_starts"),
            ORIGIN.as_bytes()
        );
        tx.execute(
            "INSERT INTO permission_recovery_pages VALUES (?1, ?2, 0, ?3, 0)",
            rusqlite::params![INCIDENT_A, ORIGIN, PAGE],
        )?;
        tx.execute(
            "INSERT INTO permission_recovery_receipts VALUES (?1, ?2, ?3, 0)",
            rusqlite::params![INCIDENT_A, ORIGIN, RECEIPT],
        )?;
        tx.execute(
            "INSERT INTO permission_recovery_containers VALUES (?1, 'grant.slot', 'digest', ?2, 0)",
            rusqlite::params![INCIDENT_A, CONTAINER],
        )?;
        Ok(())
    })
    .unwrap();
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    with_write_transaction(&store, |tx| {
        assert_constraint(tx.execute("UPDATE permission_recovery_pages SET body = X'00'", []).unwrap_err());
        assert_eq!(tx.execute("UPDATE permission_recovery_pages SET published = 1", [])?, 1);
        tx.execute("UPDATE permission_recovery_receipts SET published = 1", [])?;
        tx.execute("UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1", [INCIDENT_A])?;
        tx.execute("INSERT INTO permission_recovery_done (incident_id, body, capacity_blocked) VALUES (?1, ?2, 1)", rusqlite::params![INCIDENT_A, DONE])?;
        tx.execute("DELETE FROM permission_recovery_holds WHERE fleet_id = ?1", [FLEET_A])?;
        seed_debt(tx, FLEET_A, "open")?;

        seed_incident(tx, INCIDENT_B, FLEET_B, HUB_B, "active")?;
        seed_start(tx, INCIDENT_B)?;
        tx.execute("INSERT INTO permission_recovery_overrides VALUES (?1, 'preview-digest', X'74')", [INCIDENT_B])?;
        tx.execute("UPDATE permission_recovery_incidents SET phase = 'overridden' WHERE incident_id = ?1", [INCIDENT_B])?;
        seed_debt(tx, FLEET_B, "settled")?;
        for fleet in [FLEET_A, FLEET_B, ORDINARY] {
            seed_removal(tx, fleet)?;
            seed_outbox(tx, fleet)?;
        }
        Ok(())
    }).unwrap();

    store.fleet_drop_others(Some(ORDINARY)).unwrap();
    assert_eq!(
        outbox_count(&store),
        7,
        "current-fleet state stays; foreign answers go"
    );
    store.fleet_drop_others(None).unwrap();
    drop(store);

    let store = FedStore::open(&descriptor).unwrap();
    store.store.with_conn(|conn| {
        assert_eq!(present::<Vec<u8>>(conn, "SELECT body FROM permission_recovery_pages WHERE published = 1"), PAGE);
        assert_eq!(present::<Vec<u8>>(conn, "SELECT body FROM permission_recovery_receipts WHERE published = 1"), RECEIPT);
        assert_eq!(present::<Vec<u8>>(conn, "SELECT container FROM permission_recovery_containers WHERE verified = 0"), CONTAINER);
        assert_eq!(present::<Vec<u8>>(conn, "SELECT body FROM permission_recovery_done WHERE acknowledged = 0 AND capacity_blocked = 1"), DONE);
        assert_eq!(present::<String>(conn, "SELECT preview_digest FROM permission_recovery_overrides"), "preview-digest");
        assert_eq!(present::<String>(conn, "SELECT group_concat(state, ',') FROM (SELECT state FROM permission_recovery_debts ORDER BY fleet_id)"), "open,settled");
        assert_eq!(present::<String>(conn, "SELECT group_concat(phase, ',') FROM (SELECT phase FROM permission_recovery_incidents ORDER BY fleet_id)"), "complete,overridden");
        assert_eq!(present::<String>(conn, "SELECT group_concat(fleet_id, ',') FROM (SELECT fleet_id FROM fleet_removals ORDER BY fleet_id)"), format!("{FLEET_A},{FLEET_B}"));
        assert_eq!(present::<String>(conn, "SELECT group_concat(kind, ',') FROM (SELECT kind FROM fleet_outbox ORDER BY fleet_id, kind)"), "deny,revoke,deny,revoke");
        assert_eq!(present::<u32>(conn, "SELECT COUNT(*) FROM fleet_outbox WHERE refused = 'not_addressed'"), 2);
        Ok(())
    }).unwrap();
}

fn outbox_count(store: &FedStore) -> u32 {
    store
        .store
        .with_conn(|conn| Ok(present(conn, "SELECT COUNT(*) FROM fleet_outbox")))
        .unwrap()
}

#[test]
fn trust_import_preserves_local_recovery_obligations() {
    let source = TestDir::new("recovery-schema-import-source");
    let source_path = source.join("store.db");
    drop(FedStore::open(&trust_store_descriptor(&source_path)).unwrap());
    let document = export_trust_document(&source_path).unwrap();
    let target = TestDir::new("recovery-schema-import-target");
    let target_path = target.join("store.db");
    let descriptor = trust_store_descriptor(&target_path);
    let store = FedStore::open(&descriptor).unwrap();
    let incarnation = store
        .store
        .with_conn(|conn| {
            seed_outbox(conn, ORDINARY)?;
            seed_removal(conn, ORDINARY)?;
            Ok(present::<String>(
                conn,
                "SELECT incarnation FROM fed_identity",
            ))
        })
        .unwrap();
    drop(store);

    enum Blocker {
        Active,
        Debt,
        Queued,
        Kept,
    }
    for blocker in [
        Blocker::Active,
        Blocker::Debt,
        Blocker::Queued,
        Blocker::Kept,
    ] {
        let conn = rusqlite::Connection::open(&target_path).unwrap();
        let (queued, kept) = match blocker {
            Blocker::Active => {
                seed_incident(&conn, INCIDENT_A, FLEET_A, HUB_A, "active").unwrap();
                (3, 1)
            }
            Blocker::Debt => {
                seed_debt(&conn, FLEET_A, "open").unwrap();
                (3, 1)
            }
            Blocker::Queued => {
                seed_incident(&conn, INCIDENT_A, FLEET_A, HUB_A, "complete").unwrap();
                seed_outbox(&conn, FLEET_A).unwrap();
                (6, 1)
            }
            Blocker::Kept => {
                seed_incident(&conn, INCIDENT_A, FLEET_A, HUB_A, "overridden").unwrap();
                seed_removal(&conn, FLEET_A).unwrap();
                (3, 2)
            }
        };
        drop(conn);

        // The backup does not carry any local recovery table, even when it
        // describes an incident that would prevent importing over this target.
        let saved = export_trust_document(&target_path).unwrap();
        let contents: serde_json::Value = serde_json::from_slice(&saved.bytes).unwrap();
        assert!(contents["tables"]
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with("permission_recovery_")));

        let error = import_trust_document(&document.bytes, &target, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("trust import would discard local permission recovery evidence"),
            "{error}"
        );

        let conn = rusqlite::Connection::open(&target_path).unwrap();
        assert_eq!(
            present::<String>(&conn, "SELECT incarnation FROM fed_identity"),
            incarnation
        );
        assert_eq!(
            present::<u32>(&conn, "SELECT COUNT(*) FROM fleet_outbox"),
            queued
        );
        assert_eq!(
            present::<u32>(&conn, "SELECT COUNT(*) FROM fleet_removals"),
            kept
        );
        match blocker {
            Blocker::Debt => assert_eq!(
                conn.execute(
                    "UPDATE permission_recovery_debts SET state = 'settled' WHERE state = 'open'",
                    []
                )
                .unwrap(),
                1
            ),
            Blocker::Active | Blocker::Queued | Blocker::Kept => {
                assert_eq!(
                    conn.execute(
                        "DELETE FROM permission_recovery_incidents WHERE incident_id = ?1",
                        [INCIDENT_A]
                    )
                    .unwrap(),
                    1
                );
                conn.execute("DELETE FROM fleet_outbox WHERE fleet_id = ?1", [FLEET_A])
                    .unwrap();
                conn.execute("DELETE FROM fleet_removals WHERE fleet_id = ?1", [FLEET_A])
                    .unwrap();
            }
        }
    }

    import_trust_document(&document.bytes, &target, None).unwrap();
    let conn = rusqlite::Connection::open(&target_path).unwrap();
    assert_eq!(
        present::<u32>(&conn, "SELECT COUNT(*) FROM fleet_outbox"),
        0
    );
    assert_eq!(
        present::<u32>(&conn, "SELECT COUNT(*) FROM fleet_removals"),
        0
    );
    assert_eq!(
        present::<String>(&conn, "SELECT state FROM permission_recovery_debts"),
        "settled"
    );
}
