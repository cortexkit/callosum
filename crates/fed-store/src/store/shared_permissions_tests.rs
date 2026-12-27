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
    assert_eq!(*changes.borrow(), 1);

    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());
    let back = store.shared_membership().unwrap().unwrap();
    assert_eq!(Some(json!(back)), rotated);
    assert_eq!(*changes.borrow(), 2);
    sign_in(&store, HOME);
    assert_eq!(store.shared_membership().unwrap().as_ref(), Some(&back));
    assert_eq!(*changes.borrow(), 2, "nothing changed");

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
    let changes = store.management_signals.subscribe_shared_permissions();
    sign_in(&store, OTHER);
    remove(&store, OTHER);
    assert_eq!(
        store.enrollment_field(SHARED_MEMBERSHIP).unwrap(),
        membership
    );
    for account in [OTHER, THIRD] {
        sign_in(&store, account);
        assert!(store.outside_shared_permissions().unwrap(), "{account}");
    }
    assert!(!changes.has_changed().unwrap());
    sign_in(&store, HOME);
    assert!(!store.outside_shared_permissions().unwrap());
}

#[test]
fn only_another_group_ends_it_and_no_group_is_not_another_one() {
    let dir = TestDir::new("outside-another-group");
    let store = open(&dir);
    store.vault_answered_group(Some("first")).unwrap();
    remove(&store, HOME);
    let membership = store.enrollment_field(SHARED_MEMBERSHIP).unwrap();
    let changes = store.management_signals.subscribe_shared_permissions();
    for group in [Some("first"), None, Some("first")] {
        store.vault_answered_group(group).unwrap();
        assert!(store.outside_shared_permissions().unwrap(), "{group:?}");
    }
    assert!(!changes.has_changed().unwrap());
    drop(store);

    let store = open(&dir);
    store.vault_answered_group(Some("first")).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    let changes = store.management_signals.subscribe_shared_permissions();
    store.vault_answered_group(Some("second")).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());
    assert_eq!(
        store.enrollment_field(SHARED_MEMBERSHIP).unwrap(),
        membership
    );
    assert_eq!(*changes.borrow(), 1);

    // Removed in no group: the first one that the vault names is another one.
    store.vault_answered_group(None).unwrap();
    remove(&store, HOME);
    store.vault_answered_group(None).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    store.vault_answered_group(Some("second")).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());
}

#[test]
fn the_first_group_after_a_removal_before_the_vaults_answer_is_the_one_it_was_in() {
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
        store.vault_answered_group(group).unwrap();
        assert!(store.outside_shared_permissions().unwrap(), "{group:?}");
    }
    drop(store);

    // The group is settled for good, not only in the run that learned it.
    let store = open(&dir);
    store.vault_answered_group(Some("second")).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());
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
    store.vault_answered_group(Some("first")).unwrap();
    assert!(store.outside_shared_permissions().unwrap());
    store.vault_answered_group(Some("second")).unwrap();
    assert!(!store.outside_shared_permissions().unwrap());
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
