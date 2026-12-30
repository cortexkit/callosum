use super::*;
use crate::store::{DebtGuard, DebtResync};
use serde_json::json;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[test]
fn recovery_debt_remembers_the_book_and_last_sixty_four_names_across_reopen() {
    let dir = TestDir::new("recovery-question-history");
    let desc = trust_store_descriptor(&dir.join("store.db"));
    let store = FedStore::open(&desc).unwrap();
    let guard = DebtGuard {
        module: "guard",
        incarnation: "test-daemon",
        spawn: 1,
    };
    store
        .permission_recovery_record_hold(scope(A, A), Some(A))
        .unwrap();
    for index in 0..65 {
        assert!(matches!(
            store
                .permission_recovery_debt_resync(A, &guard, Some(&format!("prior-{index}")), false)
                .unwrap(),
            DebtResync::Ordinary
        ));
    }
    let membership = with_write_transaction(&store, |tx| {
        tx.execute("UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1", [A])?;
        assert!(refresh_hold_after_set_change(tx, A, Some(A))?);
        tx.execute("INSERT INTO permission_recovery_debts (fleet_id, module_id, state) VALUES (?1, ?2, 'open')",
            [A, guard.module])?;
        Ok(read_membership(tx)?.unwrap())
    }).unwrap();
    assert!(!store.permission_recovery_debt_book(A, B, &guard).unwrap());
    assert!(store
        .permission_recovery_debt_book(A, &membership, &guard)
        .unwrap());
    drop(store);

    let store = FedStore::open(&desc).unwrap();
    let ask = |name| {
        store
            .permission_recovery_debt_resync(A, &guard, Some(name), false)
            .unwrap()
    };
    assert!(matches!(ask("prior-1"), DebtResync::Refused));
    assert!(matches!(ask("prior-64"), DebtResync::Refused));
    assert!(matches!(ask("prior-0"), DebtResync::NewQuestion));
    let question = |include_open| {
        store
            .permission_recovery_debt_questions(A, include_open)
            .unwrap()
            .unwrap()
            .remove(guard.module)
            .unwrap()
    };
    assert_eq!(
        question(false),
        None,
        "reader must withhold the open debt's question"
    );
    let evicted = question(true).unwrap();
    assert!(matches!(ask("next"), DebtResync::NewQuestion));
    assert!(matches!(ask("next"), DebtResync::Repeat));
    assert!(!store
        .permission_recovery_settle_debt(A, guard.module, &evicted)
        .unwrap());
    assert!(store
        .permission_recovery_settle_debt(A, guard.module, &question(true).unwrap())
        .unwrap());
    assert!(matches!(ask("another"), DebtResync::NewQuestion));
    assert_eq!(question(false).unwrap().name, "another");
    store.set_shared_membership_for_test(B).unwrap();
    assert!(matches!(ask("before-next-book"), DebtResync::Refused));
    assert!(store.permission_recovery_debt_book(A, B, &guard).unwrap());
    assert!(matches!(ask("before-next-book"), DebtResync::Refused));
    assert!(matches!(ask("after-next-book"), DebtResync::NewQuestion));
    let state: String = store
        .store
        .with_read(|conn| {
            conn.query_row("SELECT state FROM permission_recovery_debts", [], |row| {
                row.get(0)
            })
        })
        .unwrap();
    assert_eq!(state, "settled");
}

fn scope<'a>(fleet_id: &'a str, incident_id: &'a str) -> RecoveryIncidentScope<'a> {
    RecoveryIncidentScope {
        incident_id,
        fleet_id,
        hub_id: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        origin: A,
    }
}

#[test]
fn recovery_hold_membership_follows_only_the_current_active_set() {
    let dir = TestDir::new("recovery-hold-membership");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    let book = |fleet| store.fleet_book_permissions(fleet).unwrap();
    let normal = book(Some(B));
    assert!(normal.hold.is_none());

    let add = |fleet, incident, current| {
        store
            .permission_recovery_record_hold(scope(fleet, incident), current)
            .unwrap()
    };
    assert_eq!(
        add(B, B, Some(B)),
        RecoveryHoldWrite::Added { current: true }
    );
    let held = book(Some(B));
    assert!(held.hold.is_some());
    assert_ne!(held.membership, normal.membership);
    assert_eq!(add(B, B, Some(B)), RecoveryHoldWrite::AlreadyActive);
    assert_eq!(add(A, B, Some(B)), RecoveryHoldWrite::Conflict);
    assert_eq!(book(Some(B)), held);

    let mut permission_changes = store.management_signals.subscribe_shared_permissions();
    permission_changes.borrow_and_update();
    assert_eq!(
        add(A, A, Some(B)),
        RecoveryHoldWrite::Added { current: false }
    );
    assert!(!permission_changes.has_changed().unwrap());
    assert_eq!(book(Some(B)), held);
    assert!(book(None).hold.is_none());

    let a = book(Some(A));
    assert!(a.hold.is_some());
    assert_ne!(a.hold, held.hold);
    assert_ne!(a.membership, held.membership);
    let second = "dddddddddddddddddddddddddddddddd";
    assert_eq!(
        add(A, second, Some(A)),
        RecoveryHoldWrite::Added { current: true }
    );
    let overlap = book(Some(A));
    assert_ne!(overlap.hold, a.hold);
    assert_ne!(overlap.membership, a.membership);

    // Exercise the common transition helper without bypassing a production
    // release check: only the store test changes the phases directly.
    for (incident, remains_held) in [(A, true), (second, false)] {
        let before = book(Some(A));
        with_write_transaction(&store, |tx| {
            tx.execute("UPDATE permission_recovery_incidents SET phase = 'complete' WHERE incident_id = ?1", [incident])?;
            assert!(refresh_hold_after_set_change(tx, A, Some(A))?);
            let hold = load_hold(tx, Some(A))?;
            assert_eq!(hold.is_some(), remains_held);
            if let Some(hold) = hold {
                assert_eq!(hold.membership, read_membership(tx)?);
            }
            Ok(())
        }).unwrap();
        let after = book(Some(A));
        assert_ne!(after.hold, before.hold);
        assert_ne!(after.membership, before.membership);
        assert_eq!(add(A, incident, Some(A)), RecoveryHoldWrite::Complete);
        assert_eq!(book(Some(A)), after);
    }

    store.vault_answered_group(Some(B), None).unwrap();
    store.record_removed_computer(HOME, 1).unwrap();
    let outside = book(Some(B));
    assert_eq!(
        outside,
        FleetBookPermissions {
            membership: None,
            hold: None
        }
    );
    assert_eq!(
        add(B, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Some(B)),
        RecoveryHoldWrite::Added { current: false }
    );
    assert_eq!(book(Some(B)), outside);
    let pending = store
        .store
        .with_read(|conn| load_hold(conn, Some(B)))
        .unwrap()
        .unwrap();
    assert_eq!(Some(pending.token), held.hold);
    assert!(pending.membership.is_none());
    store
        .set_sign_in_fields(&[("account_id", json!(HOME))])
        .unwrap();
    let new = book(Some(B));
    assert!(new.hold.is_some());
    assert_ne!(new.hold, held.hold);
    assert_ne!(new.membership, held.membership);
    assert!(store.shared_standing(None).unwrap().catching_up.is_some());

    with_write_transaction(&store, |tx| {
        tx.execute(
            "DELETE FROM permission_recovery_holds WHERE fleet_id = ?1",
            [B],
        )?;
        Ok(())
    })
    .unwrap();
    assert!(store.fleet_book_permissions(Some(B)).is_err());
    assert!(store.ordinary_catch_up_debts(B).is_err());
    assert!(book(Some(A)).hold.is_none());
}

#[test]
fn recovery_hold_ack_clears_answers_only_for_a_new_ack_with_a_lease() {
    let dir = TestDir::new("recovery-hold-ack");
    let store = FedStore::open(&trust_store_descriptor(&dir.join("store.db"))).unwrap();
    store
        .permission_recovery_record_hold(scope(A, A), Some(A))
        .unwrap();
    let held = store.fleet_book_permissions(Some(A)).unwrap();
    let mut ack = RecoveryGuardAck {
        fleet: A,
        membership: held.membership.as_deref().unwrap(),
        token: held.hold.as_deref().unwrap(),
        module: "claustrum",
        incarnation: "daemon-1",
        spawn: u64::MAX,
        carrier_run: "run-1",
    };
    let save_answer = || {
        with_write_transaction(&store, |tx| {
            tx.execute(
                "INSERT OR REPLACE INTO fleet_answers
             (fleet_id, record_id, record_digest, issuer, seq, answered_by, answer, record)
             VALUES (?1, 'record', 'digest', 'claustrum', X'08', 'old', X'', X'')",
                [A],
            )?;
            Ok(())
        })
        .unwrap()
    };
    let seq = || store.fleet_answer_seq(A, "record").unwrap();
    save_answer();
    assert_eq!(
        store.permission_recovery_ack_guard(&ack, false).unwrap(),
        RecoveryGuardAckWrite::Recorded
    );
    assert_eq!(seq(), Some(vec![8]));
    assert!(store.permission_recovery_has_guard_ack(&ack).unwrap());
    assert_eq!(
        store.permission_recovery_ack_guard(&ack, true).unwrap(),
        RecoveryGuardAckWrite::AlreadyRecorded
    );
    assert_eq!(seq(), Some(vec![8]));

    ack.carrier_run = "run-2";
    assert!(!store.permission_recovery_has_guard_ack(&ack).unwrap());
    assert_eq!(
        store.permission_recovery_ack_guard(&ack, true).unwrap(),
        RecoveryGuardAckWrite::Recorded
    );
    assert_eq!(seq(), None);
    save_answer();
    store
        .permission_recovery_record_hold(scope(A, B), Some(A))
        .unwrap();
    assert_eq!(
        store.permission_recovery_ack_guard(&ack, true).unwrap(),
        RecoveryGuardAckWrite::StaleBook
    );
    assert_eq!(seq(), Some(vec![8]));
}
