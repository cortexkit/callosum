use super::*;
use serde_json::json;

const HOME: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const OTHER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";
const THIRD: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB2";

fn descriptor(dir: &TestDir) -> StorageDescriptor {
    StorageDescriptor {
        module_id: TRUST_STORE_MODULE_ID.into(),
        storage_namespace: TRUST_STORE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// Opening it again is a restart: the vault hasn't answered yet.
fn open(dir: &TestDir) -> FedStore {
    FedStore::open(&descriptor(dir)).unwrap()
}

fn sign_in(store: &FedStore, account: &str) {
    store
        .set_sign_in_fields(&[("account_id", json!(account))])
        .unwrap();
}

fn remove(store: &FedStore, account: &str) {
    store.record_removed_computer(account, 1).unwrap();
}

#[test]
fn a_removed_computer_stands_outside_until_it_signs_in_to_the_same_account() {
    let dir = TestDir::new("outside-same-account");
    let store = open(&dir);
    assert_eq!(store.enrollment_field(SHARED_MEMBERSHIP).unwrap(), None);
    let before = store.shared_membership().unwrap().unwrap();
    assert_eq!(before.len(), 32);
    assert!(before
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let original = Some(json!(before));
    assert_eq!(store.enrollment_field(SHARED_MEMBERSHIP).unwrap(), original);
    assert_eq!(store.shared_membership().unwrap().as_ref(), Some(&before));
    drop(store);

    let store = open(&dir);
    assert_eq!(store.shared_membership().unwrap().as_ref(), Some(&before));
    sign_in(&store, HOME);
    assert_eq!(store.shared_membership().unwrap().as_ref(), Some(&before));
    let changes = store.management_signals.subscribe_shared_permissions();
    assert!(!store.outside_shared_permissions().unwrap());

    remove(&store, HOME);
    assert!(store.outside_shared_permissions().unwrap());
    assert_eq!(store.shared_membership().unwrap(), None);
    let rotated = store.enrollment_field(SHARED_MEMBERSHIP).unwrap();
    assert!(rotated.is_some());
    assert_ne!(rotated, original, "the removal rotates membership");
    assert_eq!(*changes.borrow(), 1);

    // Somebody else may have taken over the computer.
    sign_in(&store, OTHER);
    assert!(store.outside_shared_permissions().unwrap());
    assert_eq!(store.shared_membership().unwrap(), None);
    assert_eq!(store.enrollment_field(SHARED_MEMBERSHIP).unwrap(), rotated);
    // The record that health and the next join go by ends with any sign-in.
    assert_eq!(store.enrollment_field(REMOVED_FROM_ACCOUNT).unwrap(), None);
    // A sign-in without a readable account names none, so it isn't the same one.
    store
        .set_sign_in_fields(&[("account_id", serde_json::Value::Null)])
        .unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    assert_eq!(*changes.borrow(), 2, "the record of the removal went away");

    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());
    let back = store.shared_membership().unwrap().unwrap();
    assert_eq!(Some(json!(back)), rotated);
    assert_eq!(*changes.borrow(), 3);
    sign_in(&store, HOME);
    assert_eq!(store.shared_membership().unwrap().as_ref(), Some(&back));
    assert_eq!(*changes.borrow(), 3, "nothing changed");

    let first = store.shared_standing(None).unwrap().catching_up.unwrap();
    let audit_before = store.audit_len().unwrap();
    let use_card = || ReturnDecision::Use {
        device: Some("11111111111111111111111111111111"),
    };
    assert!(store.decide_return(&first.nonce, use_card()).unwrap());
    assert!(!store.decide_return(&first.nonce, use_card()).unwrap());
    assert_eq!(store.audit_len().unwrap(), audit_before + 1);
    assert!(
        store
            .shared_standing(None)
            .unwrap()
            .catching_up
            .unwrap()
            .use_anyway
    );

    remove(&store, HOME);
    assert!(store.shared_standing(None).unwrap().catching_up.is_none());
    sign_in(&store, HOME);
    let back_again = store.shared_membership().unwrap().unwrap();
    assert_ne!(back_again, back);
    assert!(!store.decide_return(&first.nonce, use_card()).unwrap());
    let second = store.shared_standing(None).unwrap().catching_up.unwrap();
    assert_ne!(second.nonce, first.nonce);
    assert!(!second.use_anyway);
    assert!(store
        .decide_return(&second.nonce, ReturnDecision::Decline)
        .unwrap());
    assert!(!store.decide_return(&second.nonce, use_card()).unwrap());
    assert_eq!(store.audit_len().unwrap(), audit_before + 1);
    assert!(store
        .decide_return(&second.nonce, ReturnDecision::UseFromCommand)
        .unwrap());
    assert_eq!(store.audit_len().unwrap(), audit_before + 2);
    store.finish_catching_up(&second.nonce).unwrap();
    assert!(store.shared_standing(None).unwrap().catching_up.is_none());
    assert_eq!(
        store.shared_membership().unwrap().as_ref(),
        Some(&back_again)
    );
}

#[test]
fn a_later_account_cannot_end_the_removal_from_the_first_one() {
    let dir = TestDir::new("outside-two-removals");
    let store = open(&dir);
    remove(&store, HOME);
    let membership = store.enrollment_field(SHARED_MEMBERSHIP).unwrap();
    let mut changes = store.management_signals.subscribe_shared_permissions();
    sign_in(&store, OTHER);
    remove(&store, OTHER);
    assert!(
        changes.has_changed().unwrap(),
        "the key book names the second removal, too"
    );
    assert_eq!(
        store.enrollment_field(SHARED_MEMBERSHIP).unwrap(),
        membership
    );
    sign_in(&store, OTHER);
    changes.mark_unchanged();
    for account in [OTHER, THIRD] {
        sign_in(&store, account);
        assert!(store.outside_shared_permissions().unwrap(), "{account}");
    }
    assert!(!changes.has_changed().unwrap());
    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());
}

#[test]
fn a_vault_answer_cannot_end_the_time_outside() {
    let dir = TestDir::new("outside-another-group");
    let store = open(&dir);
    store.vault_answered_group(Some("first"), None).unwrap();
    remove(&store, HOME);
    let membership = store.enrollment_field(SHARED_MEMBERSHIP).unwrap();
    let changes = store.management_signals.subscribe_shared_permissions();
    for group in [Some("first"), None, Some("second")] {
        store.vault_answered_group(group, Some(OTHER)).unwrap();
        assert!(store.outside_shared_permissions().unwrap(), "{group:?}");
    }
    assert!(!changes.has_changed().unwrap());
    drop(store);

    let store = open(&dir);
    store.vault_answered_group(Some("first"), None).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    let changes = store.management_signals.subscribe_shared_permissions();
    store
        .vault_answered_group(Some("second"), Some(OTHER))
        .unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    assert_eq!(
        store.enrollment_field(SHARED_MEMBERSHIP).unwrap(),
        membership
    );
    assert_eq!(*changes.borrow(), 0);
    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());
}

#[test]
fn a_removal_before_the_vault_answers_stays_even_when_group_changes() {
    let dir = TestDir::new("outside-unknown-group");
    drop(open(&dir));
    let store = open(&dir);
    remove(&store, HOME);
    drop(store);

    let store = open(&dir);
    assert!(
        store.outside_shared_permissions().unwrap(),
        "it survives a restart, also without the vault"
    );
    for group in [None, Some("first"), Some("first")] {
        store.vault_answered_group(group, None).unwrap();
        assert!(store.outside_shared_permissions().unwrap(), "{group:?}");
    }
    drop(store);

    let store = open(&dir);
    store.vault_answered_group(Some("second"), None).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
}

#[test]
fn a_deleted_account_and_an_unpairing_do_not_begin_it() {
    let dir = TestDir::new("outside-not-begun");
    let store = open(&dir);
    let peer = PublicKey::from_hex(&"01".repeat(32)).unwrap();
    store
        .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
        .unwrap();
    store.roster_delete(peer).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());
    store.record_deleted_account(HOME, 1).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());

    // Nor does a deleted account end what an earlier removal began.
    remove(&store, HOME);
    sign_in(&store, OTHER);
    store.record_deleted_account(OTHER, 2).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
}

#[test]
fn a_computer_that_was_removed_before_the_migration_stands_outside_in_an_unknown_group() {
    let account_state = |name: &str, value: serde_json::Value| {
        let dir = TestDir::new("outside-migration");
        let before = MIGRATIONS
            .partition_point(|migration| migration.version < OUTSIDE_SHARED_PERMISSIONS_SCHEMA);
        let old = open_sqlite(&descriptor(&dir)).unwrap();
        old.migrate("fed", &MIGRATIONS[..before]).unwrap();
        old.with_conn(|conn| {
            conn.execute(
                "INSERT INTO fed_enrollment_state (name, value_json) VALUES (?1, ?2)",
                [name, &value.to_string()],
            )
        })
        .unwrap();
        drop(old);
        dir
    };
    let dir = account_state(
        REMOVED_FROM_ACCOUNT,
        json!({"account_id": HOME, "removed_at_ms": 5}),
    );
    let store = open(&dir);
    assert_eq!(
        store.enrollment_field(OUTSIDE_SHARED_PERMISSIONS).unwrap(),
        Some(json!({"account_id": HOME, "group": "unknown"}))
    );
    store.vault_answered_group(Some("first"), None).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    store.vault_answered_group(Some("second"), None).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    drop(store);

    let dir = account_state(
        REMOVED_FROM_ACCOUNT,
        json!({"account_id": HOME, "removed_at_ms": 5}),
    );
    let store = open(&dir);
    sign_in(&store, OTHER);
    assert!(store.outside_shared_permissions().unwrap());
    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());

    for (name, value) in [
        (DELETED_ACCOUNT, json!({"account_id": HOME})),
        ("account_id", json!(HOME)),
    ] {
        let dir = account_state(name, value);
        assert!(!open(&dir).outside_shared_permissions().unwrap(), "{name}");
    }
}

#[test]
fn a_missing_confirmation_waits_for_both_sign_in_and_the_vault() {
    for (vault_first, hint) in [
        (true, Some(HOME)),
        (false, Some(HOME)),
        (false, Some(OTHER)),
        (false, None),
    ] {
        let dir = TestDir::new("account-confirmation-order");
        let store = open(&dir);
        if vault_first {
            store.vault_answered_group(Some("fleet"), hint).unwrap();
        }
        sign_in(&store, OTHER);
        let store = if vault_first {
            store
        } else {
            assert!(store.enrollment_field(CONFIRMED_ACCOUNT).unwrap().is_none());
            drop(store);
            let store = open(&dir);
            assert!(store.enrollment_field(CONFIRMED_ACCOUNT).unwrap().is_none());
            store.vault_answered_group(Some("fleet"), hint).unwrap();
            store
        };
        let confirmed = hint.unwrap_or(OTHER);
        assert_eq!(
            store.enrollment_field(CONFIRMED_ACCOUNT).unwrap(),
            Some(json!({"account":confirmed}))
        );
        assert_eq!(store.work_not_confirmed().unwrap(), confirmed != OTHER);
    }
}

#[test]
fn account_move_checks_the_sign_in_again_and_each_new_account_needs_a_yes() {
    let dir = TestDir::new("account-move-stale");
    let store = open(&dir);
    store.vault_answered_group(Some("fleet"), None).unwrap();
    sign_in(&store, HOME);
    let before = store.shared_membership().unwrap().unwrap();
    store.record_deleted_account(HOME, 1).unwrap();
    sign_in(&store, OTHER);
    let asked = store.account_move(None).unwrap().unwrap();
    assert!(
        store.account_move(Some(OTHER)).unwrap().as_ref() == Some(&asked),
        "naming the account that this computer is in asks the same"
    );
    assert!(store.account_move(Some(THIRD)).unwrap().is_none());
    assert!(store.shared_membership().unwrap().is_none());
    sign_in(&store, THIRD);
    assert!(matches!(
        store.accept_account_move(&asked).unwrap(),
        AccountMoveResult::Stale
    ));
    assert!(store.work_not_confirmed().unwrap());
    assert_eq!(
        store.enrollment_field(CONFIRMED_ACCOUNT).unwrap(),
        Some(json!({"account":HOME}))
    );
    sign_in(&store, OTHER);
    assert_eq!(
        store.waiting_notices().unwrap().len(),
        2,
        "one notice per account"
    );
    assert!(
        matches!(
            store.accept_account_move(&asked).unwrap(),
            AccountMoveResult::Stale
        ),
        "a sign-in changed even if the same account returned"
    );
    let asked = store.account_move(None).unwrap().unwrap();
    assert!(matches!(
        store.accept_account_move(&asked).unwrap(),
        AccountMoveResult::Moved(_)
    ));
    assert!(!store.work_not_confirmed().unwrap());
    assert_ne!(store.shared_membership().unwrap().unwrap(), before);
    assert!(store
        .shared_standing(None)
        .unwrap()
        .catching_up
        .unwrap()
        .known_computers
        .is_empty());
    sign_in(&store, HOME);
    assert!(
        store.work_not_confirmed().unwrap(),
        "going back is another move after the first yes"
    );
}

#[test]
fn advance_account_approval_is_specific_to_one_sign_in_and_expires() {
    let dir = TestDir::new("account-move-in-advance");
    let store = open(&dir);
    store
        .vault_answered_group(Some("fleet"), Some(HOME))
        .unwrap();
    let asked = store.account_move(Some(OTHER)).unwrap().unwrap();
    assert!(matches!(
        store.accept_account_move(&asked).unwrap(),
        AccountMoveResult::AllowedBeforeJoin
    ));
    let allowed = store.enrollment_field(ALLOWED_ACCOUNT).unwrap();
    drop(store);
    let store = open(&dir);
    sign_in(&store, THIRD);
    assert!(store.work_not_confirmed().unwrap());
    assert_eq!(store.enrollment_field(ALLOWED_ACCOUNT).unwrap(), allowed);
    sign_in(&store, OTHER);
    drop(store);

    let store = open(&dir);
    assert!(!store.outside_shared_permissions().unwrap());
    assert!(store.enrollment_field(ALLOWED_ACCOUNT).unwrap().is_none());
    assert!(store.shared_standing(None).unwrap().catching_up.is_some());
    remove(&store, OTHER);
    let asked = store.account_move(Some(HOME)).unwrap().unwrap();
    assert!(matches!(
        store.accept_account_move(&asked).unwrap(),
        AccountMoveResult::AllowedBeforeJoin
    ));
    store
        .set_enrollment_field(ALLOWED_ACCOUNT, &json!({"account":HOME,"until_ms":1}))
        .unwrap();
    sign_in(&store, HOME);
    assert!(
        store.work_not_confirmed().unwrap(),
        "an expired yes cannot open access"
    );
}

/// Somebody brings a computer from another account along. It can't have missed a removal in a
/// group that it has never been in, so it doesn't wait for computers that may be off for good.
#[test]
fn a_computer_in_a_group_that_is_new_to_it_has_nothing_to_catch_up_with() {
    let waits = |store: &FedStore| store.shared_standing(None).unwrap().catching_up.is_some();
    let moves = |store: &FedStore, account| {
        let asked = store.account_move(Some(account)).unwrap().unwrap();
        store.accept_account_move(&asked).unwrap();
    };
    for yes_before_join in [true, false] {
        let dir = TestDir::new("new-group");
        let store = open(&dir);
        sign_in(&store, HOME);
        store.vault_answered_group(Some("first"), None).unwrap();
        remove(&store, HOME);
        if yes_before_join {
            moves(&store, OTHER);
            sign_in(&store, OTHER);
            assert!(waits(&store), "still in the group that it knows");
            store.vault_answered_group(Some("first"), None).unwrap();
            store.vault_answered_group(None, None).unwrap();
            assert!(waits(&store));
            let mut changes = store.management_signals.subscribe_shared_permissions();
            store.vault_answered_group(Some("second"), None).unwrap();
            assert!(changes.has_changed().unwrap());
            changes.mark_unchanged();
            store.vault_answered_group(Some("second"), None).unwrap();
            assert!(!changes.has_changed().unwrap());
        } else {
            sign_in(&store, OTHER);
            store.vault_answered_group(Some("second"), None).unwrap();
            assert!(store.outside_shared_permissions().unwrap());
            moves(&store, OTHER);
        }
        assert!(!waits(&store), "the yes came first: {yes_before_join}");
        assert!(!store.outside_shared_permissions().unwrap());
        drop(store);

        // Back in the first account, it may have missed something.
        let store = open(&dir);
        store.vault_answered_group(Some("second"), None).unwrap();
        remove(&store, OTHER);
        moves(&store, HOME);
        sign_in(&store, HOME);
        store.vault_answered_group(Some("first"), None).unwrap();
        assert!(waits(&store));
    }
}

/// An older store doesn't know in which groups it was, and neither does one from a backup.
#[test]
fn a_store_that_may_have_forgotten_a_group_goes_on_waiting() {
    for history in [
        "UPDATE permission_recovery_schema SET program_version = '0.1.22'",
        "UPDATE permission_recovery_schema SET existing_store = 1",
        "INSERT INTO fed_migration_markers VALUES ('trust_import_v1', 1)",
        "",
    ] {
        let dir = TestDir::new("forgotten-group");
        let store = open(&dir);
        store
            .store
            .with_conn(|conn| conn.execute_batch(history))
            .unwrap();
        sign_in(&store, HOME);
        store.vault_answered_group(Some("first"), None).unwrap();
        remove(&store, HOME);
        sign_in(&store, HOME);
        store.vault_answered_group(Some("second"), None).unwrap();
        let waits = store.shared_standing(None).unwrap().catching_up.is_some();
        assert_eq!(waits, !history.is_empty(), "{history}");
    }
}
