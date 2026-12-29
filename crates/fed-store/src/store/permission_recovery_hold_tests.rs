use super::*;
use serde_json::json;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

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

    store.vault_answered_group(Some(B)).unwrap();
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
    assert!(store.permission_recovery_blocks_caught_up(B).is_err());
    assert!(book(Some(A)).hold.is_none());
}
