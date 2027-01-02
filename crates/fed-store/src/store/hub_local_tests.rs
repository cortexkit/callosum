use super::*;
use crate::hub::UnconfirmedSelfChoice;

const REMOTE: &str = "11111111111111111111111111111111";
const REQUEST: &str = "22222222222222222222222222222222";
const RESERVATION: &str = "33333333333333333333333333333333";

fn hello_peer() -> PublicKey {
    fed_core::identity::DeviceKeypair::generate()
        .unwrap()
        .public()
}

fn insert_intent(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO hub_leave_intent (singleton, request_key, join_id, fleet_id, hub_id,
             own_hub_id, own_generation, fingerprint, generation, set_by, leaf_port, pairing)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, '007', ?6, 1, ?6, 7422, 1)",
        rusqlite::params![
            REQUEST,
            "44".repeat(16),
            "55".repeat(16),
            "aa".repeat(32),
            "bb".repeat(32),
            REMOTE
        ],
    )?;
    Ok(())
}

fn start_detachment(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM hub_leave_intent WHERE request_key = ?1",
        [REQUEST],
    )?;
    tx.execute(
        "INSERT INTO hub_detachment (singleton, previous_generation, request_key,
             reservation_id, own_hub_id) VALUES (1, '007', ?1, ?2, ?3)",
        rusqlite::params![REQUEST, RESERVATION, "bb".repeat(32)],
    )?;
    Ok(())
}

fn finalize(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "UPDATE hub_detachment SET finalized = 1, request_key = NULL,
             reservation_id = NULL, own_hub_id = NULL",
    )
}

#[test]
fn hub_local_role_migrates_projects_and_survives_restart() {
    let dir = TestDir::new("hub-local-role");
    let path = dir.join("store.db");
    let desc = trust_store_descriptor(&path);
    let previous = migrations::chain_before(HUB_LOCAL_STATE_SCHEMA);
    let sqlite = open_sqlite(&desc).unwrap();
    sqlite.migrate_marked("fed", previous).unwrap();
    sqlite
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by,
                    spki_sha256, leaf_port, after_pairing)
                 VALUES (1, 'computer', ?1, 1, ?1, ?2, 7422, 1)",
                rusqlite::params![REMOTE, "aa".repeat(32)],
            )?;
            assert!(previous.check(conn, "fed").unwrap().can_serve());
            Ok(())
        })
        .unwrap();
    drop(sqlite);
    assert_eq!(
        hub_cli_chosen_fingerprint(&path).unwrap().as_deref(),
        Some(REMOTE)
    );

    let own_key = PublicKey::from_hex(&"77".repeat(32)).unwrap();
    let own = own_key.fingerprint();
    let store = FedStore::open(&desc).unwrap();
    let shared = store.hub_read().unwrap();
    let unchanged = EffectiveHubRole {
        role_revision: 0,
        choice: EffectiveHubChoice::Shared(shared.clone()),
    };
    assert_eq!(store.hub_effective_role(&own).unwrap(), unchanged);
    let before_leave = store.hub_move_plan(own_key, None).unwrap();
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "UPDATE fed_identity SET public_key_hex = ?1",
                [own_key.to_hex()],
            )?;
            insert_intent(conn)
        })
        .unwrap();

    let assert_older_daemon_refuses = |after_pairing| {
        let cli = pairing_cli::open_daemon_migrated_store_read_only(&path).unwrap();
        assert!(!previous.check(&cli, "fed").unwrap().can_serve());
        // The released offline reader still uses the shared choice.
        assert_eq!(hub::read(&cli).unwrap(), shared);
        assert_eq!(
            cli.query_row("SELECT after_pairing FROM hub", [], |row| row
                .get::<_, bool>(0))
                .unwrap(),
            after_pairing
        );
    };
    assert_older_daemon_refuses(true); // Intent saved.
    store
        .store
        .with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            start_detachment(&tx)?;
            tx.rollback()
        })
        .unwrap();
    assert_eq!(store.hub_effective_role(&own).unwrap(), unchanged);

    with_write_transaction(&store, start_detachment).unwrap();
    assert_older_daemon_refuses(true); // Finalize outstanding.
    assert_eq!(
        hub_cli_chosen_fingerprint(&path).unwrap().as_deref(),
        Some(own.as_str())
    );
    let mut detached = DetachedHubRole {
        fingerprint: own.clone(),
        generation: "007".into(),
        pin: None,
        pending_leave: Some(PendingHubLeave {
            request_key: REQUEST.into(),
            reservation_id: RESERVATION.into(),
            own_hub_id: "bb".repeat(32),
        }),
    };
    let role = |detached: &DetachedHubRole| EffectiveHubRole {
        role_revision: 1,
        choice: EffectiveHubChoice::Detached(detached.clone()),
    };
    assert_eq!(store.hub_effective_role(&own).unwrap(), role(&detached));
    let pin = HubPin {
        spki_sha256: "cc".repeat(32),
        leaf_port: 8433,
    };
    assert!(store.hub_update_local_pin(&own, Some(pin.clone())).unwrap());
    detached.pin = Some(pin);
    assert_eq!(store.hub_effective_role(&own).unwrap(), role(&detached));
    drop(store);

    let store = FedStore::open(&desc).unwrap();
    assert_eq!(store.hub_effective_role(&own).unwrap(), role(&detached));
    let rotated = HubPin {
        spki_sha256: "dd".repeat(32),
        leaf_port: 8434,
    };
    assert!(store
        .hub_update_local_pin(&own, Some(rotated.clone()))
        .unwrap());
    detached.pin = Some(rotated);
    assert_eq!(store.hub_effective_role(&own).unwrap(), role(&detached));
    store.store.with_conn(finalize).unwrap();
    assert_older_daemon_refuses(true); // Finalized, still detached.
    detached.pending_leave = None;
    assert_eq!(store.hub_effective_role(&own).unwrap(), role(&detached));
    assert!(matches!(
        store.hub_set_self_unconfirmed(&own),
        Ok(UnconfirmedSelfChoice::AlreadySelected)
    ));
    with_write_transaction(&store, |tx| {
        tx.execute_batch("DELETE FROM hub_detachment; UPDATE hub SET after_pairing = 0;")
    })
    .unwrap();
    assert_older_daemon_refuses(false); // Rejoined with the identical shared choice.
    assert!(store.store.with_conn(blocks_joined_restore).unwrap());
    assert_eq!(
        store
            .store
            .with_conn(|conn| conn
                .query_row("SELECT count(*) FROM hub_local_pin", [], |row| row
                    .get::<_, i64>(0)))
            .unwrap(),
        0
    );
    drop(store);
    let store = FedStore::open(&desc).unwrap();
    assert_eq!(
        store.hub_effective_role(&own).unwrap(),
        EffectiveHubRole {
            role_revision: 2,
            ..unchanged
        }
    );
    assert_eq!(
        store.hub_move_begin(&before_leave, REQUEST).unwrap(),
        HubMoveWrite::ChoiceChanged(Some(REMOTE.into()))
    );
    let fresh = store.hub_move_plan(own_key, None).unwrap();
    assert_eq!(
        store.hub_move_begin(&fresh, REQUEST).unwrap(),
        HubMoveWrite::Done
    );
}

#[test]
fn hub_local_generations_respect_the_floor_even_for_bootstrap_and_rollover() {
    let dir = TestDir::new("hub-local-floor");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let own = PublicKey::from_hex(&"77".repeat(32)).unwrap().fingerprint();
    let generation = || store.hub_read().unwrap().unwrap().choice.generation;
    let set_floor = |floor| {
        store
            .store
            .with_conn(|conn| {
                conn.execute("UPDATE hub_local_state SET generation_floor = ?1", [floor])?;
                Ok(())
            })
            .unwrap();
    };

    set_floor(16);
    assert!(matches!(
        store.hub_set_self_unconfirmed(&own).unwrap(),
        UnconfirmedSelfChoice::FirstChoice
    ));
    assert_eq!(generation(), 17);
    set_floor(5);
    assert!(store.hub_set(None, &own, None).unwrap());
    assert_eq!(generation(), 18);

    set_floor(i64::MAX);
    assert!(store.hub_set(Some(&own), &own, None).unwrap());
    assert_eq!(generation(), 1_000_000_000);
    assert_eq!(
        store
            .store
            .with_conn(|conn| conn.query_row(
                "SELECT generation_floor FROM hub_local_state",
                [],
                |row| row.get::<_, i64>(0)
            ))
            .unwrap(),
        1_000_000_000
    );
    assert!(store.hub_set(Some(&own), &own, None).unwrap());
    assert_eq!(generation(), 1_000_000_001);
}

#[test]
fn hub_hello_capture_applies_only_current_hub_facts() {
    let dir = TestDir::new("hub-hello-capture");
    let path = dir.join("store.db");
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
    let peer = hello_peer();
    let own = hello_peer().fingerprint();
    let machine_id = subc_protocol::MachineId::parse(&"aa".repeat(16)).unwrap();
    let local_id = subc_protocol::MachineId::parse(&"cc".repeat(16)).unwrap();
    store.record_machine_id(&local_id).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(
        &path,
        peer,
        now_unix_ms() + 600_000,
        Some(&machine_id),
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, Some(&machine_id), "computer")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    store.hub_set(Some(&own), &own, None).unwrap();
    let initial = store.hub_hello_attempts().unwrap().for_peer(peer);
    assert_eq!(initial, store.hub_hello_attempt(peer).unwrap());
    let pairing = initial.pairing.unwrap();
    store
        .store
        .with_conn(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            tx.execute("UPDATE hub_local_state SET role_revision = 2", [])?;
            store.commit_hub_hello(tx)
        })
        .unwrap();
    let before = store.hub_read().unwrap();
    let mut next = before.clone().unwrap();
    next.choice.generation += 1;
    let hello = fed_core::frame::HelloAnnouncement {
        hub: Some(next.clone()),
        machine_id: Some("bb".repeat(16)),
        ..Default::default()
    };
    let record = |captured| {
        store
            .record_session_facts(peer, pairing, captured, &hello, 1)
            .unwrap()
    };
    assert!(matches!(
        record(initial),
        SessionFactsOutcome::Applied {
            name_conflict: Some(_),
            hub_changed: false,
            hub_announcement_changed: false,
            ..
        }
    ));
    assert_eq!(store.hub_read().unwrap(), before);
    assert!(store.hub_joined().unwrap().is_empty());
    let stale_pairing = HubHelloAttempt {
        role_revision: 2,
        pairing: Some(pairing + 1),
    };
    store
        .store
        .with_conn(|conn| {
            conn.execute("UPDATE hub_local_state SET outbound_suppressed = 1", [])?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        record(stale_pairing),
        SessionFactsOutcome::Applied {
            hub_changed: false,
            hub_announcement_changed: false,
            hub_peer_aligned: false,
            ..
        }
    ));
    let snapshot = store.hub_hello_snapshot(&own, peer).unwrap();
    assert!(!snapshot.aligned);
    assert!(snapshot.outbound_suppressed);
    assert_eq!(snapshot.pairing, Some(pairing));
    assert_eq!(snapshot.role.role_revision, 2);
    assert_eq!(snapshot.role.choice, EffectiveHubChoice::Shared(before));

    assert!(matches!(
        record(store.hub_hello_attempt(peer).unwrap()),
        SessionFactsOutcome::Applied {
            hub_changed: true,
            hub_announcement_changed: true,
            hub_peer_aligned: true,
            ..
        }
    ));
    let aligned = store.hub_hello_snapshot(&own, peer).unwrap();
    assert!(aligned.aligned);
    assert_eq!(aligned.role.choice, EffectiveHubChoice::Shared(Some(next)));

    assert!(matches!(
        record(store.hub_hello_attempt(peer).unwrap()),
        SessionFactsOutcome::Applied {
            hub_changed: false,
            hub_peer_aligned: false,
            ..
        }
    ));

    let another = PublicKey::from_hex(&"66".repeat(32)).unwrap();
    let pair = |peer, id: Option<&subc_protocol::MachineId>| {
        rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 600_000, id)
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, id, "computer").unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        store.hub_hello_attempt(peer).unwrap()
    };
    let another_attempt = pair(another, None);
    let record_under = |peer, attempt: HubHelloAttempt, fingerprint: Option<String>, generation| {
        store
            .record_session_facts(
                peer,
                attempt.pairing.unwrap(),
                attempt,
                &HelloAnnouncement {
                    hub: Some(HubAnnouncement {
                        choice: HubChoice {
                            kind: if fingerprint.is_some() {
                                "computer"
                            } else {
                                "none"
                            }
                            .into(),
                            fingerprint,
                            generation,
                            set_by: own.clone(),
                        },
                        pin: None,
                    }),
                    ..Default::default()
                },
                1,
            )
            .unwrap()
    };
    record_under(another, another_attempt, Some(own.clone()), 1);
    assert_eq!(store.hub_joined().unwrap().len(), 2);
    record_under(another, another_attempt, Some(another.fingerprint()), 10);
    assert_eq!(store.hub_joined().unwrap(), vec![another]);
    record_under(another, another_attempt, None, 11);
    assert!(store.hub_joined().unwrap().is_empty());

    store.hub_set(Some(&own), &own, None).unwrap();
    assert!(store.hub_joined().unwrap().is_empty());
    let before_repair = store.hub_hello_attempt(peer).unwrap();
    record_under(peer, before_repair, Some(own.clone()), 1);
    assert_eq!(store.hub_joined().unwrap(), vec![peer]);
    let repaired = pair(peer, Some(&machine_id));
    assert_ne!(before_repair.pairing, repaired.pairing);
    assert!(store.hub_joined().unwrap().is_empty());
    record_under(peer, repaired, Some(own.clone()), 1);
    assert_eq!(store.hub_joined().unwrap(), vec![peer]);
}

#[test]
fn hub_hello_revision_fences_first_poll_even_on_commit_error() {
    let dir = TestDir::new("hub-hello-revision");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let own = hello_peer().fingerprint();
    let revision = store.hub_hello_revision().unwrap();
    assert_eq!(
        store.if_hub_hello_revision(revision, || std::task::Poll::<()>::Pending),
        Some(std::task::Poll::Pending)
    );
    store.hub_set(Some(&own), &own, None).unwrap();
    assert_eq!(
        store.if_hub_hello_revision(revision, || panic!(
            "a stale poll must not touch the stream"
        )),
        None::<()>
    );

    let next = store.hub_hello_revision().unwrap();
    let orphan = hello_peer().to_hex();
    let result = store.store.with_conn(|conn| {
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
        tx.execute(
            "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
            [&orphan],
        )?;
        store.commit_hub_hello(tx)
    });
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("FOREIGN KEY constraint failed"));
    assert_eq!(store.hub_hello_revision(), Some(next + 1));
    assert_eq!(store.if_hub_hello_revision(next + 1, || 1), Some(1));
}

#[test]
fn unpairing_by_the_service_makes_a_prepared_greeting_invalid() {
    let dir = TestDir::new("hub-hello-unpair");
    let path = dir.join("store.db");
    let store = FedStore::open(&trust_store_descriptor(&path)).unwrap();
    let peer = PublicKey::from_hex(&"44".repeat(32)).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 600_000, None).unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, "computer").unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    with_write_transaction(&store, |tx| {
        tx.execute("UPDATE hub_local_state SET outbound_suppressed = 1", [])?;
        Ok(())
    })
    .unwrap();
    let prepared = store.hub_hello_revision().unwrap();
    assert_eq!(store.if_hub_hello_revision(prepared, || 1), Some(1));
    assert_eq!(
        unpair_device(&store, peer).unwrap(),
        RosterRetirementOutcome::Retired
    );
    assert_eq!(store.if_hub_hello_revision(prepared, || 1), None);
}

#[test]
fn detached_receiver_preserves_hub_and_membership_and_keeps_only_peer_choices_and_floor() {
    let dir = TestDir::new("hub-local-receive");
    let path = dir.join("store.db");
    let desc = trust_store_descriptor(&path);
    let store = FedStore::open(&desc).unwrap();
    let [old_hub, unjoined, third, own] =
        ["11", "22", "33", "77"].map(|byte| PublicKey::from_hex(&byte.repeat(32)).unwrap());
    for peer in [old_hub, unjoined] {
        rdv_cli_begin_pairing_ceremony_for_machine(&path, peer, now_unix_ms() + 600_000, None)
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, peer, None, "computer").unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }
    let old_fingerprint = old_hub.fingerprint();
    let third_fingerprint = third.fingerprint();
    let own_fingerprint = own.fingerprint();
    let base = 1_000_000_000;
    with_write_transaction(&store, |tx| {
        tx.execute(
            "INSERT INTO hub (singleton, kind, fingerprint, generation, set_by,
                spki_sha256, leaf_port, after_pairing)
             VALUES (1, 'computer', ?1, ?2, ?1, ?3, 7422, 1)",
            rusqlite::params![old_fingerprint, sql_integer(base)?, "aa".repeat(32)],
        )?;
        start_detachment(tx)?;
        // The leave clears membership. Seed one row to check that receipt
        // doesn't write membership at all, even if a stale row exists.
        tx.execute("INSERT INTO hub_joined VALUES (?1)", [old_hub.to_hex()])?;
        Ok(())
    })
    .unwrap();
    let retained = store.hub_read().unwrap();
    let effective = store.hub_effective_role(&own_fingerprint).unwrap();
    let check = |store: &FedStore, peer: PublicKey, announced: HelloAnnouncement, choice, floor| {
        let mut changes = store.management_signals.subscribe_hub();
        changes.borrow_and_update();
        let pairing = store.roster_ceremony_counter(peer).unwrap().unwrap();
        assert!(matches!(
            store
                .record_session_facts(
                    peer,
                    pairing,
                    store.hub_hello_attempt(peer).unwrap(),
                    &announced,
                    1
                )
                .unwrap(),
            SessionFactsOutcome::Applied {
                hub_changed: false,
                hub_announcement_changed: false,
                remote_hub_change: None,
                ..
            }
        ));
        assert!(!changes.has_changed().unwrap());
        assert_eq!(store.hub_read().unwrap(), retained);
        assert_eq!(
            store.hub_effective_role(&own_fingerprint).unwrap(),
            effective
        );
        assert_eq!(store.hub_joined().unwrap(), vec![old_hub]);
        store
            .store
            .with_conn(|conn| {
                let (stored_choice, stored_floor, after_pairing) = conn.query_row(
                    "SELECT (SELECT fingerprint FROM hub_peer_choices WHERE peer_key_hex = ?1),
                        generation_floor, (SELECT after_pairing FROM hub) FROM hub_local_state",
                    [peer.to_hex()],
                    |row| {
                        Ok((
                            row.get::<_, Option<String>>(0)?,
                            sql_unsigned::<u64>(row, 1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )?;
                assert_eq!(stored_choice.as_deref(), choice);
                assert_eq!(stored_floor, floor);
                assert!(after_pairing);
                Ok(())
            })
            .unwrap();
    };
    let announced = |fingerprint: Option<&str>, generation| HelloAnnouncement {
        hub: Some(HubAnnouncement {
            choice: HubChoice {
                kind: if fingerprint.is_some() {
                    "computer"
                } else {
                    "none"
                }
                .into(),
                fingerprint: fingerprint.map(str::to_owned),
                generation,
                set_by: old_fingerprint.clone(),
            },
            pin: Some(HubPin {
                spki_sha256: "bb".repeat(32),
                leaf_port: 8433,
            }),
        }),
        ..Default::default()
    };
    let old = Some(old_fingerprint.as_str());
    let third = Some(third_fingerprint.as_str());
    let own = Some(own_fingerprint.as_str());
    check(&store, old_hub, announced(old, base), old, base); // Only the pin changed.
    let mut floor = base;
    for peer in [old_hub, unjoined] {
        for choice in [old, third, own] {
            floor += 150_000;
            check(&store, peer, announced(choice, floor), choice, floor);
        }
    }

    drop(store);
    let store = FedStore::open(&desc).unwrap();
    check(
        &store,
        old_hub,
        announced(old, floor + 1_000_001),
        old,
        floor,
    );
    check(&store, unjoined, announced(third, base + 1), third, floor);
    floor += 1_000_000;
    check(&store, old_hub, announced(None, floor), None, floor);
    check(&store, unjoined, HelloAnnouncement::default(), None, floor);
    check(
        &store,
        old_hub,
        HelloAnnouncement {
            hub_detached: true,
            ..announced(own, floor + 1)
        },
        None,
        floor,
    );
}

fn local_rows(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Vec<rusqlite::types::Value>>> {
    let mut snapshot = Vec::new();
    for table in [
        "hub_local_state",
        "hub_leave_intent",
        "hub_detachment",
        "hub_local_pin",
        "hub_move_pending",
        "hub_move_binding",
    ] {
        let mut query = conn.prepare(&format!("SELECT * FROM {table}"))?;
        let columns = query.column_count();
        snapshot.extend(
            query
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
    }
    Ok(snapshot)
}

#[test]
fn hub_local_trust_import_keeps_local_state_and_restores_only_ordinary_membership() {
    let source_dir = TestDir::new("hub-local-source");
    let source_path = source_dir.join("store.db");
    let desc = trust_store_descriptor(&source_path);
    drop(FedStore::open(&desc).unwrap());
    let empty = export_trust_document(&source_path).unwrap();
    let peer = PublicKey::from_hex(&"66".repeat(32)).unwrap();
    let source = FedStore::open(&desc).unwrap();
    source.store.with_conn(|conn| {
        conn.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                      VALUES (?1, 'local_verified', 1, 0, 'computer')", [peer.to_hex()])?;
        conn.execute("INSERT INTO hub_joined (peer_key_hex) VALUES (?1)", [peer.to_hex()])?;
        Ok(())
    }).unwrap();
    drop(source);
    let with_members = export_trust_document(&source_path).unwrap();

    let own = PublicKey::from_hex(&"77".repeat(32)).unwrap().fingerprint();
    for state in [
        "ordinary",
        "detached",
        "suppressed",
        "intent",
        "key",
        "notification",
        "exact notification with restored pairing",
        "null binding",
    ] {
        let target_dir = TestDir::new("hub-local-target");
        let target_path = target_dir.join("store.db");
        let desc = trust_store_descriptor(&target_path);
        let target = FedStore::open(&desc).unwrap();
        assert!(target.hub_set(Some(REMOTE), &own, None).unwrap());
        with_write_transaction(&target, |tx| {
            match state {
                "detached" | "suppressed" => {
                    start_detachment(tx)?;
                    tx.execute("INSERT INTO hub_local_pin VALUES (1, ?1, 7422)", ["cc".repeat(32)])?;
                    if state == "suppressed" {
                        finalize(tx)?;
                        let joined = HubAnnouncement {
                            choice: HubChoice {
                                kind: "computer".into(),
                                fingerprint: Some(peer.fingerprint()),
                                generation: 2,
                                set_by: peer.fingerprint(),
                            },
                            pin: None,
                        };
                        assert!(hub::adopt_rejoined(tx, hub::read(tx)?.as_ref(), &joined, || Ok(true))?);
                    }
                }
                "intent" => insert_intent(tx)?,
                "key" => {
                    tx.execute("INSERT INTO hub_move_pending (singleton, request_key, target_admission)
                                VALUES (1, ?1, 1)", [REQUEST])?;
                }
                "notification" | "null binding" => {
                    tx.execute("INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint, null_acknowledged)
                                VALUES (1, ?1, ?2, ?3)", rusqlite::params![REQUEST, REMOTE, state == "null binding"])?;
                }
                "exact notification with restored pairing" => {
                    tx.execute("INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint, target_hub_id)
                                VALUES (1, ?1, ?2, ?3)", rusqlite::params![REQUEST, peer.fingerprint(), "dd".repeat(32)])?;
                }
                "ordinary" => {}
                _ => unreachable!(),
            }
            Ok(())
        }).unwrap();
        let saved = target.store.with_conn(local_rows).unwrap();
        drop(target);
        let export = export_trust_document(&target_path).unwrap();
        let document: TrustDocument = serde_json::from_slice(&export.bytes).unwrap();
        for table in [
            "hub_local_state",
            "hub_leave_intent",
            "hub_detachment",
            "hub_local_pin",
            "hub_move_pending",
            "hub_move_binding",
        ] {
            assert!(
                !document.tables.contains_key(table),
                "exported {table} for {state}"
            );
        }
        // A target without a computer row still cannot bootstrap while it has
        // local recovery state. A restored pairing cannot replace a saved pin.
        let with_roster = matches!(
            state,
            "ordinary" | "detached" | "suppressed" | "exact notification with restored pairing"
        );
        let artifact = if with_roster { &with_members } else { &empty };
        import_trust_document(&artifact.bytes, &target_dir, None).unwrap();
        let target = FedStore::open(&desc).unwrap();
        assert!(target.hub_read().unwrap().is_none());
        assert_eq!(
            target.store.with_conn(local_rows).unwrap(),
            saved,
            "import altered {state}"
        );
        assert_eq!(
            target.hub_joined().unwrap(),
            if matches!(
                state,
                "ordinary" | "exact notification with restored pairing"
            ) {
                vec![peer]
            } else {
                vec![]
            },
            "membership: {state}"
        );
        if state == "suppressed" {
            let announce = |target: &FedStore, choice| {
                let attempt = target.hub_hello_attempt(peer).unwrap();
                target
                    .record_session_facts(
                        peer,
                        attempt.pairing.unwrap(),
                        attempt,
                        &HelloAnnouncement {
                            hub: Some(HubAnnouncement { choice, pin: None }),
                            ..Default::default()
                        },
                        1,
                    )
                    .unwrap()
            };
            let old = HubChoice {
                kind: "computer".into(),
                fingerprint: Some(REMOTE.into()),
                generation: 99,
                set_by: peer.fingerprint(),
            };
            let check = |target: &FedStore| {
                assert!(matches!(
                    announce(target, old.clone()),
                    SessionFactsOutcome::Applied {
                        hub_changed: false,
                        hub_peer_aligned: false,
                        ..
                    }
                ));
                assert!(target.hub_read().unwrap().is_none());
                assert!(target.hub_joined().unwrap().is_empty());
                let conflict = target
                    .store
                    .with_conn(|conn| {
                        conn.query_row(
                            "SELECT fingerprint FROM hub_peer_choices WHERE peer_key_hex = ?1",
                            [peer.to_hex()],
                            |row| row.get::<_, String>(0),
                        )
                    })
                    .unwrap();
                assert_eq!(conflict, REMOTE);
            };
            check(&target);
            drop(target);
            let target = FedStore::open(&desc).unwrap();
            check(&target);
            assert!(target.hub_set(Some(&own), &own, None).unwrap());
            let selected = target.hub_read().unwrap().unwrap().choice;
            assert!(matches!(
                announce(&target, selected),
                SessionFactsOutcome::Applied {
                    hub_changed: false,
                    hub_peer_aligned: true,
                    ..
                }
            ));
            assert_eq!(target.hub_joined().unwrap(), vec![peer]);
            assert!(target.hub_inventory(&own).unwrap().conflicts.is_empty());
            continue;
        }
        let move_state = target.hub_move_recovery().unwrap();
        match state {
            "key" => {
                let pending = move_state.pending.unwrap();
                assert!(pending.targeted);
                assert_eq!(pending.request_key, REQUEST);
                assert!(move_state.notification.is_none());
            }
            "notification" | "exact notification with restored pairing" => {
                let notification = move_state.notification.unwrap();
                assert_eq!(notification.request_key, REQUEST);
                assert_eq!(
                    notification.target_hub_id,
                    (state == "exact notification with restored pairing").then(|| "dd".repeat(32))
                );
                assert!(move_state.pending.is_none());
            }
            "null binding" => {
                assert!(move_state.null_binding);
                assert!(move_state.pending.is_none() && move_state.notification.is_none());
            }
            _ => {}
        }
        if !with_roster {
            assert!(target.roster_entry(peer).unwrap().is_none());
            assert!(
                !target.hub_can_set_self_unconfirmed(&own).unwrap(),
                "lookup: {state}"
            );
            assert!(
                matches!(
                    target.hub_set_self_unconfirmed(&own).unwrap(),
                    UnconfirmedSelfChoice::ConfirmationRequired
                ),
                "write: {state}"
            );
            assert!(target.hub_read().unwrap().is_none());
        }
    }
}
