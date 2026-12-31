use super::*;
use crate::fixture::Fixture;
use fed_core::frame::{HubAnnouncement, HubPin};

const KEY: &str = "0123456789abcdef0123456789abcdef";
const LIVE: i64 = i64::MAX;

thread_local! {
    static BEFORE_REVALIDATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn before_revalidation() {
    if let Some(hook) = BEFORE_REVALIDATION.take() {
        hook();
    }
}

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

#[test]
fn hub_move_restores_only_the_same_unpaired_hub_after_a_person_paired_it() {
    let f = Fixture::new();
    let own = f.local.public();
    let peer = f.phone;
    let former = PublicKey::from_hex(&"cd".repeat(32)).unwrap();
    let former_id = former.fingerprint();
    let own_id = own.fingerprint();
    let peer_id = peer.fingerprint();
    let pin = "dd".repeat(32);
    let now = fed_core::time::now_ms();
    let ended_at = i64::try_from(now).unwrap();
    let machine = MachineId::parse(&"ab".repeat(16)).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(&f.path, peer, now + 60_000, Some(&machine))
        .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, peer, Some(&machine), "computer")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    f.store.hub_set(Some(&former_id), &own_id, None).unwrap();
    let db = rusqlite::Connection::open(&f.path).unwrap();
    db.execute("UPDATE hub SET spki_sha256 = ?1, leaf_port = 4000", [&pin])
        .unwrap();
    db.execute(
        "INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                    opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
         VALUES (1, ?1, 'dialer', 0, 1, 2, 'granted', 'typed', ?2)",
        rusqlite::params![peer.to_hex(), ended_at],
    )
    .unwrap();
    db.execute(
        "INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
         SELECT peer_pubkey_hex, last_insert_rowid(), 1, 'attempt', roster_version FROM roster
         WHERE peer_pubkey_hex = ?1", [peer.to_hex()],
    ).unwrap();
    let mut hello = f.store.hub_read().unwrap().unwrap();
    hello.choice.fingerprint = Some(peer_id.clone());
    hello.pin.as_mut().unwrap().leaf_port = 7422;
    let plan = |hello: &HubAnnouncement| {
        f.store
            .hub_restored_after_pairing_move_plan(own, peer, false, hello.clone())
            .unwrap()
    };
    let refused = |hello: &HubAnnouncement| {
        assert_eq!(
            f.store
                .hub_move_begin_checked(&plan(hello), KEY, |_, _| true)
                .unwrap(),
            HubMoveWrite::ConfirmationRequired
        );
    };

    let mut wrong = hello.clone();
    wrong.choice.fingerprint = Some(own_id.clone());
    refused(&wrong);
    wrong.choice = hello.choice.clone();
    wrong.pin.as_mut().unwrap().spki_sha256 = "ee".repeat(32);
    refused(&wrong);
    wrong.pin = None;
    refused(&wrong);
    db.execute("UPDATE hub SET spki_sha256 = NULL, leaf_port = NULL", [])
        .unwrap();
    refused(&hello);
    db.execute("UPDATE hub SET spki_sha256 = ?1, leaf_port = 4000", [&pin])
        .unwrap();
    db.execute("UPDATE hub SET fingerprint = ?1", [&own_id])
        .unwrap();
    refused(&hello);
    db.execute("UPDATE hub SET fingerprint = ?1", [&former_id])
        .unwrap();
    db.execute("UPDATE cpair_windows SET ended_at_ms = 1", [])
        .unwrap();
    refused(&hello);
    db.execute("UPDATE cpair_windows SET ended_at_ms = ?1", [ended_at])
        .unwrap();
    db.execute(
        "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();
    let ineligible = plan(&hello);
    assert_eq!(
        ineligible.after_pairing_choice(),
        Some(AfterPairingChoice::ConfirmationRequired)
    );
    assert_eq!(
        f.store
            .hub_move_begin_checked(&ineligible, KEY, |_, _| true)
            .unwrap(),
        HubMoveWrite::TargetChanged
    );
    db.execute(
        "UPDATE roster SET device_class = 'computer' WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()],
    )
    .unwrap();

    let plan = plan(&hello);
    assert_eq!(
        f.store
            .hub_move_begin_checked(&plan, KEY, |_, _| true)
            .unwrap(),
        HubMoveWrite::Done
    );
    // A detached or closed session doesn't supply a guarded announcement to the write.
    let commit = |announcement| {
        f.store
            .hub_move_commit_hold(&plan, KEY, HubMoveHold::Timed(LIVE), |_, _| announcement)
            .unwrap()
    };
    assert_eq!(commit(None), HubMoveWrite::ConfirmationRequired);
    db.execute(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
         VALUES (?1, 'local_verified', 1, 0, 'computer')", [former.to_hex()],
    ).unwrap();
    assert_eq!(
        commit(Some(((), hello.clone()))),
        HubMoveWrite::ConfirmationRequired
    );
    db.execute(
        "DELETE FROM roster WHERE peer_pubkey_hex = ?1",
        [former.to_hex()],
    )
    .unwrap();
    assert_eq!(
        f.store.hub_read().unwrap().unwrap().choice.fingerprint,
        Some(former_id)
    );
    assert_eq!(commit(Some(((), hello.clone()))), HubMoveWrite::Done);
    let saved = f.store.hub_read().unwrap().unwrap();
    assert_eq!(saved.choice.fingerprint, Some(peer_id));
    assert_eq!(saved.choice.generation, 2);
    assert_eq!(saved.pin, hello.pin);
}

#[test]
fn hub_move_timed_hold_expires_during_revalidation() {
    for wanted in [HubMoveTarget::Own, HubMoveTarget::Clear] {
        check_expiry_during_revalidation(wanted);
    }
}

fn check_expiry_during_revalidation(wanted: HubMoveTarget) {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    let f = Fixture::new();
    let own = f.local.public();
    let plan = if wanted == HubMoveTarget::Clear {
        f.store
            .record_machine_id(&MachineId::parse(&"ce".repeat(16)).unwrap())
            .unwrap();
        f.store.hub_targeted_move_plan(own, wanted).unwrap()
    } else {
        f.store.hub_move_plan(own, None).unwrap()
    };
    assert_eq!(
        f.store.hub_move_begin(&plan, KEY).unwrap(),
        HubMoveWrite::Done
    );
    let time = AtomicU64::new(0);
    let (started, revalidating) = std::sync::mpsc::channel();
    let (expired, resume) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let store = &f.store;
        let choice = &plan;
        let clock = &time;
        let commit = scope.spawn(move || {
            BEFORE_REVALIDATION.set(Some(Box::new(move || {
                started.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(30)).unwrap();
            })));
            store.commit_move(
                choice,
                KEY,
                HubMoveHold::Timed(1),
                |_, _| None::<((), HubAnnouncement)>,
                || clock.load(Ordering::SeqCst),
            )
        });
        revalidating.recv_timeout(Duration::from_secs(30)).unwrap();
        time.store(1, Ordering::SeqCst);
        expired.send(()).unwrap();
        assert_eq!(commit.join().unwrap().unwrap(), HubMoveWrite::HoldEnded);
    });
    assert!(f.store.hub_read().unwrap().is_none());
    assert_eq!(f.store.hub_move_pending().unwrap().as_deref(), Some(KEY));
    assert!(f.store.hub_move_recovery().unwrap().notification.is_none());
    assert_eq!(
        f.store.hub_move_commit(&plan, KEY, LIVE).unwrap(),
        HubMoveWrite::Done
    );
    let choice = f.store.hub_read().unwrap().unwrap().choice;
    assert_eq!(
        choice.fingerprint,
        (wanted == HubMoveTarget::Own).then(|| own.fingerprint())
    );
    assert!(f.store.hub_move_recovery().unwrap().notification.is_none());
}

#[test]
fn hub_move_rejoin_checks_the_session_inside_the_write_transaction() {
    use std::{cell::Cell, sync::Mutex};

    let f = Fixture::new();
    let own = f.local.public();
    let peer = f.phone;
    let machine = MachineId::parse(&"ab".repeat(16)).unwrap();
    rdv_cli_begin_pairing_ceremony_for_machine(
        &f.path,
        peer,
        fed_core::time::now_ms() + 60_000,
        Some(&machine),
    )
    .unwrap();
    assert_eq!(
        rdv_cli_confirm_pairing_ceremony_for_device(&f.path, peer, Some(&machine), "computer")
            .unwrap(),
        RdvPairingConfirmationOutcome::Granted
    );
    f.store
        .hub_set(Some(&peer.fingerprint()), &own.fingerprint(), None)
        .unwrap();
    let db = rusqlite::Connection::open(&f.path).unwrap();
    db.execute("INSERT INTO hub_detachment (singleton, previous_generation, finalized) VALUES (1, '007', 1)", []).unwrap();
    let plan = f
        .store
        .hub_targeted_move_plan(own, HubMoveTarget::Peer(peer))
        .unwrap()
        .with_confirmation(true);
    assert_eq!(
        f.store
            .hub_move_begin_checked(&plan, KEY, |_, _| true)
            .unwrap(),
        HubMoveWrite::Done
    );

    let sessions = Arc::new(Mutex::new(()));
    let before_check = sessions.clone();
    BEFORE_REVALIDATION.set(Some(Box::new(move || {
        // The SQLite transaction is open, but installing or removing a session can still proceed.
        assert!(before_check.try_lock().is_ok());
    })));
    let closed = Cell::new(true);
    let announcement = HubAnnouncement {
        choice: HubChoice {
            kind: "computer".into(),
            fingerprint: Some(peer.fingerprint()),
            generation: 1,
            set_by: peer.fingerprint(),
        },
        pin: None,
    };
    let lock_current = |target, pairing| {
        assert_eq!((target, pairing), (peer, plan.target_pairing()));
        (!closed.get()).then(|| (sessions.lock().unwrap(), announcement.clone()))
    };
    assert_eq!(
        f.store
            .commit_move(&plan, KEY, HubMoveHold::Timed(1), lock_current, || panic!(
                "a closed session must stop the write before the final clock check"
            ))
            .unwrap(),
        HubMoveWrite::ChoiceChanged(Some(own.fingerprint()))
    );
    closed.set(false);
    assert_eq!(
        f.store
            .commit_move(&plan, KEY, HubMoveHold::Timed(1), lock_current, || {
                assert!(sessions.try_lock().is_err());
                // A driver can stop even while the installed slot is locked. The check has already passed.
                closed.set(true);
                0
            })
            .unwrap(),
        HubMoveWrite::Done
    );
    assert!(closed.get());
    assert!(sessions.try_lock().is_ok());
    assert_eq!(f.store.hub_read().unwrap(), Some(announcement));
    assert!(
        f.store
            .hub_hello_snapshot(&own.fingerprint(), peer)
            .unwrap()
            .outbound_suppressed
    );
}

#[test]
fn hub_move_persistent_commit_and_acknowledgment_are_conditional() {
    let f = Fixture::new();
    let own = f.local.public();
    f.store
        .record_machine_id(&MachineId::parse(&"ce".repeat(16)).unwrap())
        .unwrap();
    let plan = f
        .store
        .hub_targeted_move_plan(own, HubMoveTarget::Own)
        .unwrap();
    let other = "fedcba9876543210fedcba9876543210";
    let persistent = HubMoveHold::Persistent;
    let no_session = |_, _| None::<((), HubAnnouncement)>;
    assert_eq!(
        f.store.hub_move_begin(&plan, KEY).unwrap(),
        HubMoveWrite::Done
    );
    assert_eq!(
        f.store.hub_move_begin(&plan, other).unwrap(),
        HubMoveWrite::HoldOutstanding
    );
    assert_eq!(
        f.store
            .hub_move_commit_hold(&plan, other, persistent, no_session)
            .unwrap(),
        HubMoveWrite::NotPending
    );
    f.store.store.with_conn(|conn| conn.execute_batch("INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id) VALUES (1, '007', 'leave', 'reservation', 'pin')")).unwrap();
    assert_eq!(
        f.store
            .hub_move_commit_hold(&plan, KEY, persistent, no_session)
            .unwrap(),
        HubMoveWrite::LeavePending
    );
    assert_eq!(
        f.store.hub_move_begin(&plan, other).unwrap(),
        HubMoveWrite::LeavePending
    );
    f.store
        .store
        .with_conn(|conn| conn.execute_batch("DELETE FROM hub_detachment"))
        .unwrap();
    let plan = f
        .store
        .hub_targeted_move_plan(own, HubMoveTarget::Own)
        .unwrap();
    assert_eq!(
        f.store
            .commit_move(&plan, KEY, persistent, no_session, || panic!(
                "a persistent hold never reads the clock"
            ))
            .unwrap(),
        HubMoveWrite::Done
    );
    let sent = f.store.hub_move_recovery().unwrap().notification.unwrap();
    assert_eq!(sent.request_key, KEY);
    assert_eq!(sent.target_hub_id, None);
    assert!(f.store.hub_move_pending().unwrap().is_none());
    assert_eq!(
        f.store.hub_read().unwrap().unwrap().choice.fingerprint,
        Some(own.fingerprint())
    );
    let plan = f
        .store
        .hub_targeted_move_plan(own, HubMoveTarget::Own)
        .unwrap();
    assert_eq!(
        f.store.hub_move_begin(&plan, other).unwrap(),
        HubMoveWrite::HoldOutstanding
    );
    f.store
        .hub_move_acknowledge(&HubMoveNotification {
            request_key: other.into(),
            target_hub_id: None,
        })
        .unwrap();
    f.store
        .hub_move_acknowledge(&HubMoveNotification {
            request_key: KEY.into(),
            target_hub_id: Some("bb".repeat(32)),
        })
        .unwrap();
    f.store.hub_move_forget(KEY).unwrap();
    assert_eq!(
        f.store.hub_move_recovery().unwrap().notification.as_ref(),
        Some(&sent)
    );
    f.store.hub_move_acknowledge(&sent).unwrap();
    f.store.hub_move_acknowledge(&sent).unwrap();
    let recovery = f.store.hub_move_recovery().unwrap();
    assert_eq!(recovery.notification, None);
    assert!(recovery.null_binding);
    let clear = f
        .store
        .hub_targeted_move_plan(own, HubMoveTarget::Clear)
        .unwrap();
    assert_eq!(
        f.store.hub_move_begin(&clear, other).unwrap(),
        HubMoveWrite::HoldOutstanding
    );
    assert_eq!(f.store.hub_move_recovery().unwrap(), recovery);
    let pin = HubPin {
        spki_sha256: "dd".repeat(32),
        leaf_port: 7422,
    };
    assert!(f
        .store
        .hub_update_local_pin(&own.fingerprint(), Some(pin.clone()))
        .unwrap());
    let HubMoveRefinement::Saved(refined) = f.store.hub_move_refinement().unwrap().unwrap() else {
        panic!("a fresh self pin should refine the acknowledged null binding");
    };
    assert_eq!(
        f.store.hub_move_begin(&plan, other).unwrap(),
        HubMoveWrite::Done
    );
    assert_eq!(
        f.store.hub_move_commit(&plan, other, LIVE).unwrap(),
        HubMoveWrite::PersistentRequired
    );
    f.store.hub_move_forget(other).unwrap();
    assert_eq!(
        f.store.hub_move_refinement().unwrap(),
        Some(HubMoveRefinement::Saved(refined.clone()))
    );
    assert_eq!(
        f.store.hub_move_begin(&plan, other).unwrap(),
        HubMoveWrite::Done
    );
    assert_eq!(
        f.store
            .hub_move_commit_hold(&plan, other, persistent, no_session)
            .unwrap(),
        HubMoveWrite::Done
    );
    f.store.hub_move_acknowledge_refinement(&refined).unwrap();
    let newer = f.store.hub_move_recovery().unwrap().notification.unwrap();
    assert_eq!(newer.request_key, other);
    assert_eq!(
        newer.target_hub_id.as_deref(),
        Some(pin.spki_sha256.as_str())
    );
}

#[test]
fn hub_move_refinement_ignores_late_ack_after_detachment_or_merge() {
    let f = Fixture::new();
    f.store
        .roster_upsert(f.phone, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    let own = f.local.public();
    let own_fp = own.fingerprint();
    let third = PublicKey::from_hex(&"55".repeat(32)).unwrap().fingerprint();
    let pin = HubPin {
        spki_sha256: "dd".repeat(32),
        leaf_port: 7422,
    };
    let merge = |fingerprint: Option<&str>, generation| {
        f.store
            .store
            .with_conn(|conn| {
                let tx =
                    rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
                hub::record_announcement(
                    &tx,
                    f.phone,
                    &fed_core::frame::HelloAnnouncement {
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
                                set_by: f.phone.fingerprint(),
                            },
                            pin: None,
                        }),
                        ..Default::default()
                    },
                    hub_local::hello_role_state(&tx)?.1,
                )?;
                tx.commit()
            })
            .unwrap();
    };
    let acknowledge_null = || {
        let null = f.store.hub_move_recovery().unwrap().notification.unwrap();
        assert_eq!(null.target_hub_id, None);
        f.store.hub_move_acknowledge(&null).unwrap();
    };
    for (i, end) in ["third computer", "clear", "detach", "unacknowledged"]
        .into_iter()
        .enumerate()
    {
        f.store
            .store
            .with_conn(|conn| {
                conn.execute_batch(
                    "DELETE FROM hub_detachment;
            DELETE FROM hub_move_binding; DELETE FROM hub; DELETE FROM hub_joined",
                )
            })
            .unwrap();
        let plan = f
            .store
            .hub_targeted_move_plan(own, HubMoveTarget::Own)
            .unwrap();
        let key = format!("{i:032x}");
        assert_eq!(
            f.store.hub_move_begin(&plan, &key).unwrap(),
            HubMoveWrite::Done
        );
        assert_eq!(
            f.store
                .hub_move_commit_hold(&plan, &key, HubMoveHold::Persistent, |_, _| None::<(
                    (),
                    HubAnnouncement
                )>)
                .unwrap(),
            HubMoveWrite::Done
        );
        // The sender names the same hub as us, so its later choices can win.
        // Changing generation and setter alone leaves this key refinable.
        let generation = f.store.hub_read().unwrap().unwrap().choice.generation + 1;
        merge(Some(&own_fp), generation);
        let refined = if end != "unacknowledged" {
            acknowledge_null();
            assert!(f
                .store
                .hub_update_local_pin(&own_fp, Some(pin.clone()))
                .unwrap());
            let HubMoveRefinement::Saved(sent) = f.store.hub_move_refinement().unwrap().unwrap()
            else {
                panic!("a fresh pin for the same computer must refine {end}");
            };
            Some(sent)
        } else {
            None
        };

        match end {
            "clear" => merge(None, generation + 1),
            "detach" => f.store.store.with_conn(|conn| conn.execute_batch(
                "INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
                 VALUES (1, '007', 'leave', 'reservation', 'pin')")).unwrap(),
            _ => merge(Some(&third), generation + 1),
        }
        if end != "detach" {
            merge(Some(&own_fp), generation + 2);
            assert_eq!(
                f.store
                    .hub_read()
                    .unwrap()
                    .unwrap()
                    .choice
                    .fingerprint
                    .as_deref(),
                Some(own_fp.as_str())
            );
        }
        if let Some(sent) = refined {
            f.store.hub_move_acknowledge_refinement(&sent).unwrap();
        } else {
            acknowledge_null();
            f.store
                .hub_update_local_pin(&own_fp, Some(pin.clone()))
                .unwrap();
        }
        assert!(f.store.hub_move_refinement().unwrap().is_none(), "{end}");
        assert!(f.store.hub_move_recovery().unwrap().null_binding, "{end}");
    }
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
