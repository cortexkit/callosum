use std::collections::HashSet;

use fed_core::rdv::{
    Candidate, CandidateKind, CandidateProvenance, LocalTombstoneRecord, RegistryChange,
    RegistryRow, FED_SERVE_CAPABILITY,
};

use super::{
    client::{intent, is_response, record, state_of},
    *,
};
use crate::{
    control::{RegistryUpdate, RegistryUpdateView},
    SendLogState,
};

const ACCOUNT: &str = "example-account-binding";
const OLD_ACCOUNT: &str = "another-account-binding";

/// A computer's row under its first enrollment, whose lineage number is 1.
fn row(key: PublicKey, name: &str) -> RegistryRow {
    RegistryRow {
        x25519_pubkey_hex: key.to_hex(),
        ed25519_pubkey_hex: "11".repeat(32),
        name: name.into(),
        platform: "linux".into(),
        capabilities: vec![FED_SERVE_CAPABILITY.into()],
        candidates: vec![Candidate {
            kind: CandidateKind::Lan,
            provenance: CandidateProvenance::SelfReported,
            addr: Some("192.0.2.1:9444".into()),
            generation: 1_u64.into(),
            observed_at_ms: 1_u64.into(),
            expires_at_ms: u64::MAX.into(),
        }],
        last_seen_ms: 1_u64.into(),
        online: true,
        reenrolled_after_tombstone: false,
        enrollment_id: "enrollment-1".into(),
        supersession_generation: Some(1_u64.into()),
    }
}

/// The row of an enrollment that followed a removal.
fn new_row(key: PublicKey, lineage: u64) -> RegistryRow {
    RegistryRow {
        reenrolled_after_tombstone: true,
        enrollment_id: format!("enrollment-{lineage}"),
        supersession_generation: Some(lineage.into()),
        ..row(key, "joined again")
    }
}

fn apply_to<S: RegistryStore>(rule: &Rule, store: &S, account: &str, update: RegistryUpdateView) {
    rule.ok(
        "apply_registry",
        store.apply_registry(account, new_key(), RegistryUpdate::verified(update)),
    );
}

fn apply<S: RegistryStore>(rule: &Rule, store: &S, update: RegistryUpdateView) {
    apply_to(rule, store, ACCOUNT, update);
}

fn snapshot(rows: Vec<RegistryRow>) -> RegistryUpdateView {
    RegistryUpdateView::Snapshot {
        server_seq: 1,
        rows,
        retained: HashSet::new(),
    }
}

fn delta(change: RegistryChange, row: RegistryRow) -> RegistryUpdateView {
    RegistryUpdateView::Delta {
        server_seq: 2,
        change,
        row,
    }
}

fn tombstone(key: PublicKey, generation: u64, lineage: Option<u64>) -> RegistryUpdateView {
    RegistryUpdateView::Tombstone(LocalTombstoneRecord {
        x25519_pubkey_hex: key.to_hex(),
        enrollment_id: "enrollment-1".into(),
        generation: generation.into(),
        supersession_generation: lineage.map(Into::into),
        issued_at_ms: 1_u64.into(),
    })
}

/// Take in the removal of the computer's first enrollment.
pub(super) fn remove<S: RegistryStore>(rule: &Rule, store: &S, key: PublicKey) {
    apply(rule, store, tombstone(key, 1, Some(2)));
}

/// Take in the row of the enrollment that followed that removal.
pub(super) fn join_again<S: RegistryStore>(rule: &Rule, store: &S, key: PublicKey) {
    apply(rule, store, delta(RegistryChange::Added, new_row(key, 3)));
}

fn name_of<S: RegistryStore>(
    rule: &Rule,
    store: &S,
    account: &str,
    key: PublicKey,
) -> Option<String> {
    rule.ok("registry_row", store.registry_row(account, key))
        .map(|row| row.name)
}

pub(super) fn is_removed<S: ClientStore>(rule: &Rule, store: &S, key: PublicKey) -> bool {
    rule.ok("is_tombstoned", store.is_tombstoned(key))
}

pub(super) fn is_saved<S: ClientStore>(rule: &Rule, store: &S, key: PublicKey) -> bool {
    rule.ok("is_pinned", store.is_pinned(key))
}

/// [`RegistryStore::apply_registry`] has saved the account's device list before
/// it returns.
pub fn a_device_list_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_device_list_is_there_after_a_reopen",
        text: "apply_registry has saved a snapshot and a single change before it returns, and \
               registry_row gives each row back unchanged.",
    };
    let rows = [row(new_key(), "first"), row(new_key(), "second")];
    let store = files.open();
    apply(&rule, &*store, snapshot(vec![rows[0].clone()]));
    apply(
        &rule,
        &*store,
        delta(RegistryChange::Added, rows[1].clone()),
    );
    drop(store);
    let store = files.open();
    for row in rows {
        let key = PublicKey::from_hex(&row.x25519_pubkey_hex).expect("a key made here");
        let saved = rule.ok("registry_row", store.registry_row(ACCOUNT, key));
        rule.check(saved.as_ref() == Some(&row), || {
            format!("it was given {row:?}, and after a reopen it had {saved:?}.")
        });
    }
}

/// A snapshot is the whole device list. Only the rows that it says it had to
/// leave out stay as they were.
pub fn a_snapshot_replaces_the_list<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_snapshot_replaces_the_list",
        text: "a snapshot replaces every row of its account. Rows that it doesn't have are gone, \
               except for the keys in its `retained`, whose rows stay.",
    };
    let store = files.open();
    let [changed, gone, left_out] = [(); 3].map(|()| new_key());
    apply(
        &rule,
        &*store,
        snapshot(vec![
            row(changed, "before"),
            row(gone, "gone"),
            row(left_out, "left out"),
        ]),
    );
    apply(
        &rule,
        &*store,
        RegistryUpdateView::Snapshot {
            server_seq: 2,
            rows: vec![row(changed, "after")],
            retained: HashSet::from([left_out]),
        },
    );
    for (key, what, expected) in [
        (changed, "that the new snapshot changed", Some("after")),
        (gone, "that the new snapshot doesn't have", None),
        (
            left_out,
            "that the new snapshot names in `retained`",
            Some("left out"),
        ),
    ] {
        let name = name_of(&rule, &*store, ACCOUNT, key);
        rule.check(name.as_deref() == expected, || {
            format!("a row {what} should have the name {expected:?}, and it has {name:?}.")
        });
    }
}

/// [`RegistryStore::registry_row`] gives a row only for the account it belongs
/// to.
pub fn a_row_belongs_to_one_account<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_row_belongs_to_one_account",
        text: "registry_row gives a row only for the account binding under which it was applied.",
    };
    let store = files.open();
    let key = new_key();
    apply_to(
        &rule,
        &*store,
        OLD_ACCOUNT,
        snapshot(vec![row(key, "of another account")]),
    );
    let name = name_of(&rule, &*store, ACCOUNT, key);
    rule.check(name.is_none(), || {
        format!("it gave the row {name:?} of another account.")
    });
}

/// A delta adds, changes or withdraws exactly one row.
pub fn a_delta_touches_one_row<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_delta_touches_one_row",
        text: "a delta adds or replaces its row, or withdraws it if the change is Removed, and \
               leaves every other row alone.",
    };
    let store = files.open();
    let [key, other] = [new_key(), new_key()];
    apply(&rule, &*store, snapshot(vec![row(other, "other")]));
    for (change, name, expected) in [
        (RegistryChange::Added, "added", Some("added")),
        (RegistryChange::Updated, "updated", Some("updated")),
        (RegistryChange::Online, "online", Some("online")),
        (RegistryChange::Offline, "offline", Some("offline")),
        (RegistryChange::Removed, "removed", None),
    ] {
        let shown = format!("{change:?}");
        apply(&rule, &*store, delta(change, row(key, name)));
        let name = name_of(&rule, &*store, ACCOUNT, key);
        rule.check(name.as_deref() == expected, || {
            format!("after a delta {shown}, the row should have the name {expected:?}, and it has {name:?}.")
        });
    }
    let name = name_of(&rule, &*store, ACCOUNT, other);
    rule.check(name.as_deref() == Some("other"), || {
        format!("the deltas for one computer turned the row of another one into {name:?}.")
    });
}

/// A removal is saved, and no late or replayed row of the removed enrollment
/// ends it.
pub fn a_removed_computer_stays_removed<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removed_computer_stays_removed",
        text:
            "after a tombstone, is_tombstoned is true for the key, also after a reopen and after \
               an old row of the computer arrives again.",
    };
    let key = new_key();
    let store = files.open();
    apply(&rule, &*store, snapshot(vec![row(key, "removed later")]));
    remove(&rule, &*store, key);
    let still = |store: &F::Store, when: &str| {
        rule.check(is_removed(&rule, store, key), || {
            format!("the computer wasn't removed {when}.")
        });
    };
    still(&store, "right after its tombstone");
    apply(&rule, &*store, snapshot(vec![row(key, "replayed")]));
    still(&store, "after a snapshot with its old row");
    for change in [RegistryChange::Added, RegistryChange::Updated] {
        apply(&rule, &*store, delta(change, row(key, "replayed")));
    }
    still(&store, "after a delta with its old row");
    drop(store);
    still(&files.open(), "after a reopen");
}

/// A computer that joined the account again is listed and can be paired again.
pub fn a_new_enrollment_lifts_a_removal<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_new_enrollment_lifts_a_removal",
        text: "a row with reenrolled_after_tombstone and a supersession_generation above the \
               tombstone's lifts the removal, and the computer is listed again.",
    };
    let store = files.open();
    let key = new_key();
    apply(&rule, &*store, snapshot(vec![row(key, "before")]));
    remove(&rule, &*store, key);
    join_again(&rule, &*store, key);
    rule.check(!is_removed(&rule, &*store, key), || {
        "the computer still counted as removed after it joined again.".into()
    });
    let name = name_of(&rule, &*store, ACCOUNT, key);
    rule.check(name.as_deref() == Some("joined again"), || {
        format!("the row of the computer that joined again has the name {name:?}.")
    });
}

/// A row that isn't newer than the removal doesn't lift it, and nothing lifts a
/// tombstone without a `supersession_generation`.
pub fn only_a_newer_enrollment_lifts_a_removal<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "only_a_newer_enrollment_lifts_a_removal",
        text:
            "a row lifts a removal only if its supersession_generation is above the tombstone's. \
               A tombstone without that number is final.",
    };
    let store = files.open();
    let [same, last] = [new_key(), new_key()];
    apply(&rule, &*store, tombstone(same, 1, Some(2)));
    apply(
        &rule,
        &*store,
        delta(RegistryChange::Added, new_row(same, 2)),
    );
    rule.check(is_removed(&rule, &*store, same), || {
        "a row with the same number as the tombstone lifted the removal.".into()
    });
    apply(&rule, &*store, tombstone(last, 1, None));
    apply(
        &rule,
        &*store,
        delta(RegistryChange::Added, new_row(last, 1000)),
    );
    rule.check(is_removed(&rule, &*store, last), || {
        "a row lifted a removal without a number, which is final.".into()
    });
}

/// A tombstone that contradicts the stored one with the same number can't end
/// or weaken the removal.
pub fn a_contradicting_removal_leaves_the_computer_removed<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_contradicting_removal_leaves_the_computer_removed",
        text: "if a tombstone has the key and the generation of a stored one but says something \
               else, the stored one stays. apply_registry may succeed or fail then.",
    };
    let store = files.open();
    let key = new_key();
    apply(&rule, &*store, tombstone(key, 1, Some(5)));
    let weaker = RegistryUpdate::verified(tombstone(key, 1, Some(2)));
    let result = store.apply_registry(ACCOUNT, new_key(), weaker);
    // A row that is newer than the second tombstone, but not than the first.
    join_again(&rule, &*store, key);
    rule.check(is_removed(&rule, &*store, key), || {
        format!(
            "it answered the second tombstone with {result:?}, and then a row that is older than \
             the first one lifted the removal."
        )
    });
}

/// A removal deletes the computer's saved key, and a later enrollment of the
/// computer doesn't bring it back.
///
/// The test saves the key with [`ClientStore::pin_peer`]. If the store refuses
/// that, [`a_removal_ends_a_granted_pairing`] tests the same with a grant.
pub fn a_removal_ends_the_saved_pairing<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_ends_the_saved_pairing",
        text: "a tombstone deletes the computer's saved key for good. When the computer joins the \
               account again, the key doesn't count again, because the computer has forgotten this \
               device.",
    };
    let store = files.open();
    let key = new_key();
    apply(&rule, &*store, snapshot(vec![row(key, "paired")]));
    if store.pin_peer(key).is_err() {
        return;
    }
    remove(&rule, &*store, key);
    rule.check(!is_saved(&rule, &*store, key), || {
        "the key was still saved after the tombstone.".into()
    });
    join_again(&rule, &*store, key);
    rule.check(!is_saved(&rule, &*store, key), || {
        "the key was saved again after the computer joined the account again.".into()
    });
    drop(store);
    rule.check(!is_saved(&rule, &*files.open(), key), || {
        "the key was saved again after a reopen.".into()
    });
}

/// The service repeats a tombstone until it is acknowledged. A repeated one
/// must not end a pairing that was made after the first.
///
/// The test saves the key with [`ClientStore::pin_peer`]. If the store refuses
/// that, [`a_removal_delivered_again_keeps_a_newer_grant`] tests the same with
/// a grant.
pub fn a_removal_delivered_again_changes_nothing<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_delivered_again_changes_nothing",
        text: "a tombstone that is already stored changes nothing when it arrives again, so it \
               doesn't end a pairing made since.",
    };
    let store = files.open();
    let key = new_key();
    remove(&rule, &*store, key);
    join_again(&rule, &*store, key);
    // Whether the new enrollment lifts the removal is a rule of its own.
    if is_removed(&rule, &*store, key) || store.pin_peer(key).is_err() {
        return;
    }
    remove(&rule, &*store, key);
    rule.check(is_saved(&rule, &*store, key), || {
        "a tombstone that it already had deleted the key of a newer pairing.".into()
    });
}

/// A device that was offline can get the row of the new enrollment before the
/// tombstone of the old one.
pub fn a_removal_that_arrives_late_still_ends_the_pairing<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_that_arrives_late_still_ends_the_pairing",
        text:
            "a tombstone that arrives after the row of a newer enrollment still deletes the saved \
               key, but the computer isn't removed any more.",
    };
    let store = files.open();
    let key = new_key();
    apply(&rule, &*store, snapshot(vec![row(key, "paired")]));
    let saved = store.pin_peer(key).is_ok();
    apply(&rule, &*store, snapshot(vec![new_row(key, 3)]));
    remove(&rule, &*store, key);
    rule.check(!saved || !is_saved(&rule, &*store, key), || {
        "the late tombstone left the key saved.".into()
    });
    rule.check(!is_removed(&rule, &*store, key), || {
        "the late tombstone removed the computer that had joined again.".into()
    });
    let name = name_of(&rule, &*store, ACCOUNT, key);
    rule.check(name.is_some(), || {
        "the late tombstone deleted the row of the newer enrollment.".into()
    });
}

/// The person and a computer move to another account. Its service counts from 1
/// again, so the numbers of the old account say nothing there.
pub fn a_removal_ends_when_another_account_names_the_computer<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_ends_when_another_account_names_the_computer",
        text: "the lineage numbers of two accounts are never compared. A row of another account \
               ends the removal, whatever its number is, and the computer is listed there.",
    };
    let [in_snapshot, in_delta] = [new_key(), new_key()];
    let store = files.open();
    for key in [in_snapshot, in_delta] {
        apply_to(&rule, &*store, OLD_ACCOUNT, tombstone(key, 1, Some(40)));
    }
    // The app can be restarted between the two accounts.
    drop(store);
    let store = files.open();
    apply(
        &rule,
        &*store,
        snapshot(vec![row(in_snapshot, "in the new account")]),
    );
    apply(
        &rule,
        &*store,
        delta(RegistryChange::Added, row(in_delta, "in the new account")),
    );
    for (key, by) in [(in_snapshot, "a snapshot"), (in_delta, "a delta")] {
        rule.check(!is_removed(&rule, &*store, key), || {
            format!("the computer still counted as removed after {by} of the new account named it.")
        });
        let name = name_of(&rule, &*store, ACCOUNT, key);
        rule.check(name.as_deref() == Some("in the new account"), || {
            format!("after {by} of the new account, the computer's row has the name {name:?}.")
        });
    }
}

/// Only the computers that the new account names are looked at anew, and a final
/// removal is for a key that must never come back.
pub fn an_account_change_ends_no_other_removal<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "an_account_change_ends_no_other_removal",
        text: "a computer that the new account doesn't name stays removed. A tombstone without a \
               supersession_generation is final in every account.",
    };
    let store = files.open();
    let [unnamed, last, other] = [(); 3].map(|()| new_key());
    for (key, lineage) in [(unnamed, Some(40)), (last, None)] {
        apply_to(&rule, &*store, OLD_ACCOUNT, tombstone(key, 1, lineage));
    }
    apply(
        &rule,
        &*store,
        snapshot(vec![new_row(last, 1000), row(other, "other")]),
    );
    for (key, which) in [
        (unnamed, "that the new account doesn't name"),
        (last, "with a final removal"),
    ] {
        rule.check(is_removed(&rule, &*store, key), || {
            format!("the account change lifted the removal of a computer {which}.")
        });
    }
}

/// The first removal in each account has the number 1.
pub fn a_removal_counts_in_every_account<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_counts_in_every_account",
        text: "a tombstone of another account is a new one, also if its generation was used in \
               the old account or its lineage number is below one that lifted a removal there.",
    };
    let [removed, rejoined] = [new_key(), new_key()];
    let store = files.open();
    apply_to(&rule, &*store, OLD_ACCOUNT, tombstone(removed, 1, Some(2)));
    apply_to(
        &rule,
        &*store,
        OLD_ACCOUNT,
        delta(RegistryChange::Added, new_row(rejoined, 50)),
    );
    drop(store);
    let store = files.open();
    apply(
        &rule,
        &*store,
        snapshot(vec![row(removed, "moved"), row(rejoined, "moved")]),
    );
    for (key, what) in [
        (removed, "with a generation of the old account"),
        (
            rejoined,
            "with a lower lineage number than in the old account",
        ),
    ] {
        // Whether the new account's row lifts the old removal is a rule of its
        // own, and so is what saves a key.
        let _ = store.pin_peer(key);
        apply(&rule, &*store, tombstone(key, 1, Some(2)));
        rule.check(is_removed(&rule, &*store, key), || {
            format!("a tombstone {what} didn't remove the computer.")
        });
        rule.check(!is_saved(&rule, &*store, key), || {
            format!("a tombstone {what} left the computer's key saved.")
        });
    }
}

/// A removal leaves the send log and the poisons of the computer alone.
pub fn a_removal_keeps_the_record_of_changes<F>(files: &F)
where
    F: StoreFiles<Store: RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_keeps_the_record_of_changes",
        text:
            "a tombstone changes nothing in the record of changes and poisons of the computer. A \
               change that is still open may have run, so it must stay open.",
    };
    let store = files.open();
    let key = new_key();
    let computer = PeerEpoch {
        fingerprint: key.fingerprint(),
        ..computers()[0].clone()
    };
    apply(&rule, &*store, snapshot(vec![row(key, "with changes")]));
    let [settled, open] = [(); 2].map(|()| intent(&rule, &*store, &computer));
    record(&rule, &*store, &settled, b"done");
    let (fingerprint, epoch) = (&computer.fingerprint, &computer.ledger_epoch);
    rule.ok(
        "poison_epoch",
        store.poison_epoch(fingerprint, epoch, "test"),
    );
    for (when, joined_again) in [
        ("after the tombstone", false),
        ("after the computer joined again", true),
    ] {
        if joined_again {
            join_again(&rule, &*store, key);
        } else {
            remove(&rule, &*store, key);
        }
        let state = state_of(&rule, &*store, &open);
        rule.check(matches!(state, Some(SendLogState::Unsettled)), || {
            format!("{when}, the open change was {state:?}.")
        });
        let state = state_of(&rule, &*store, &settled);
        rule.check(is_response(&state, b"done"), || {
            format!("{when}, the settled change was {state:?}.")
        });
        let poisoned = rule.ok(
            "is_epoch_poisoned",
            store.is_epoch_poisoned(fingerprint, epoch),
        );
        rule.check(poisoned, || format!("{when}, the poison was gone."));
    }
}
