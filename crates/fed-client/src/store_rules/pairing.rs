use std::{
    num::NonZeroU64,
    time::{Duration, SystemTime},
};

use fed_core::{
    cpair::MachineId,
    remote_pair::{Attempt, Binding, Class, ConfirmerName, Window, RECEIPT_LIFETIME_S},
};

use super::{
    registry::{is_removed, is_saved, join_again, remove},
    *,
};
use crate::remote_pairing::{PairingClaim, PairingReceipt, PairingRecord, PairingStart};

fn start(target: PublicKey) -> PairingStart {
    PairingStart {
        // A new key is an easy source of 32 bytes that never repeat.
        id: *new_key().as_bytes(),
        target,
        class: Class::App,
    }
}

fn claim(start: PairingStart) -> PairingClaim {
    PairingClaim {
        start,
        binding: Binding {
            window: Window {
                id: [7; 16],
                // Above the integers that a floating-point number holds exactly.
                generation: NonZeroU64::new(9_007_199_254_740_993).expect("not zero"),
            },
            class: start.class,
            confirmer_key: *new_key().as_bytes(),
            confirmer_name: ConfirmerName::new("Example \"desk\" \\ café".into())
                .expect("a name that can be shown"),
        },
        handshake_hash: [9; 32],
    }
}

fn receipt(claim: &PairingClaim, matched_at: SystemTime) -> PairingReceipt {
    PairingReceipt {
        start: claim.start,
        attempt: Attempt {
            window: claim.binding.window,
            transcript_hash: *new_key().as_bytes(),
        },
        matched_at,
    }
}

fn record_of<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    target: PublicKey,
) -> Option<PairingRecord> {
    rule.ok("pairing_record", store.pairing_record(target))
}

fn advance<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    from: PairingRecord,
    to: PairingRecord,
) -> PairingRecord {
    let replaced = rule.ok(
        "replace_pairing",
        store.replace_pairing(&from, Some(to.clone())),
    );
    rule.check(replaced, || {
        format!("`replace_pairing` refused the step from {from:?} to {to:?}.")
    });
    to
}

/// Bring a pairing to its receipt, in the steps that the library takes.
fn reach_receipt<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    target: PublicKey,
) -> PairingReceipt {
    reach_receipt_at(rule, store, target, SystemTime::now())
}

fn reach_receipt_at<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    target: PublicKey,
    matched_at: SystemTime,
) -> PairingReceipt {
    let start = start(target);
    rule.ok("begin_pairing", store.begin_pairing(start));
    let claim = claim(start);
    let receipt = receipt(&claim, matched_at);
    let mut record = PairingRecord::Pending(start);
    for next in [
        PairingRecord::Claimed(claim.clone()),
        PairingRecord::Consumed(claim),
        PairingRecord::Matched(receipt),
    ] {
        record = advance(rule, store, record, next);
    }
    receipt
}

fn grant<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    receipt: &PairingReceipt,
    machine_id: Option<&MachineId>,
) -> bool {
    rule.ok(
        "commit_pairing_grant_with_machine_id",
        store.commit_pairing_grant_with_machine_id(receipt, machine_id),
    )
}

fn pair<S: RemotePairingStore>(
    rule: &Rule,
    store: &S,
    target: PublicKey,
    machine_id: Option<&MachineId>,
) {
    let receipt = reach_receipt(rule, store, target);
    let granted = grant(rule, store, &receipt, machine_id);
    rule.check(granted, || {
        "it refused the grant for the receipt that it had just saved.".into()
    });
}

fn machine_name<S: ClientStore>(rule: &Rule, store: &S, key: PublicKey) -> Option<MachineId> {
    rule.ok("peer_machine_id", store.peer_machine_id(key))
}

/// Each state of a pairing is saved before the call that wrote it returns, with
/// every field unchanged.
pub fn a_pairing_record_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_pairing_record_is_there_after_a_reopen",
        text: "begin_pairing and replace_pairing have saved the record before they return, and \
               pairing_record gives back every field unchanged, also the full time of a match.",
    };
    let target = new_key();
    let start = start(target);
    let claim = claim(start);
    rule.ok("begin_pairing", files.open().begin_pairing(start));
    let mut record = PairingRecord::Pending(start);
    let mut steps = vec![
        PairingRecord::Matched(receipt(&claim, SystemTime::now())),
        PairingRecord::Consumed(claim.clone()),
        PairingRecord::Claimed(claim),
    ];
    loop {
        let store = files.open();
        let saved = record_of(&rule, &*store, target);
        rule.check(saved.as_ref() == Some(&record), || {
            format!("it was given {record:?}, and after a reopen it had {saved:?}.")
        });
        let Some(next) = steps.pop() else { return };
        record = advance(&rule, &*store, record, next);
    }
}

/// [`RemotePairingStore::begin_pairing`] replaces whatever record the computer
/// had, also a receipt.
pub fn a_new_start_replaces_the_previous_record<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_new_start_replaces_the_previous_record",
        text: "begin_pairing replaces the computer's previous record, also a receipt, because the \
               person starts a new pairing.",
    };
    let store = files.open();
    let target = new_key();
    reach_receipt(&rule, &*store, target);
    let start = start(target);
    rule.ok("begin_pairing", store.begin_pairing(start));
    let record = record_of(&rule, &*store, target);
    rule.check(record == Some(PairingRecord::Pending(start)), || {
        format!("after a new start, the record was {record:?}.")
    });
}

/// Pairings with several computers run side by side, each with its own record.
pub fn a_pairing_record_belongs_to_one_computer<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_pairing_record_belongs_to_one_computer",
        text: "each computer has a pairing record of its own, and a change of one leaves the \
               others alone.",
    };
    let store = files.open();
    let [first, second] = [new_key(), new_key()];
    let kept = PairingRecord::Matched(reach_receipt(&rule, &*store, first));
    let start = start(second);
    rule.ok("begin_pairing", store.begin_pairing(start));
    let deleted = rule.ok(
        "replace_pairing",
        store.replace_pairing(&PairingRecord::Pending(start), None),
    );
    rule.check(deleted, || {
        "it refused to delete the record of the second computer.".into()
    });
    let record = record_of(&rule, &*store, first);
    rule.check(record.as_ref() == Some(&kept), || {
        format!("a pairing with another computer turned the record into {record:?}.")
    });
}

/// [`RemotePairingStore::replace_pairing`] compares the whole saved record
/// before it changes anything.
pub fn a_pairing_record_is_replaced_only_if_it_is_the_expected_one<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_pairing_record_is_replaced_only_if_it_is_the_expected_one",
        text: "replace_pairing changes or deletes the record only if the saved one equals the \
               expected one. Otherwise it returns false and changes nothing.",
    };
    let store = files.open();
    let target = new_key();
    let (saved, other) = (start(target), start(target));
    rule.ok("begin_pairing", store.begin_pairing(saved));
    let saved = PairingRecord::Pending(saved);
    for next in [Some(PairingRecord::Claimed(claim(other))), None] {
        let what = if next.is_some() {
            "replaced"
        } else {
            "deleted"
        };
        let changed = rule.ok(
            "replace_pairing",
            store.replace_pairing(&PairingRecord::Pending(other), next),
        );
        let record = record_of(&rule, &*store, target);
        rule.check(!changed && record.as_ref() == Some(&saved), || {
            format!("another record was expected, and it {what} the saved one: it returned {changed}, and the record was {record:?}.")
        });
    }
    let deleted = rule.ok("replace_pairing", store.replace_pairing(&saved, None));
    let record = record_of(&rule, &*store, target);
    rule.check(deleted && record.is_none(), || {
        format!("the record was the expected one; deleting it returned {deleted}, and the record was {record:?}.")
    });
}

/// [`RemotePairingStore::begin_batch_pairing`] changes nothing for a computer
/// that is paired or has a receipt.
pub fn a_batch_start_leaves_a_known_computer_alone<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_batch_start_leaves_a_known_computer_alone",
        text:
            "begin_batch_pairing returns false and changes nothing for a computer that is already \
               paired, and for one with a receipt, whose result can still be asked for.",
    };
    let store = files.open();
    let [paired, matched] = [new_key(), new_key()];
    pair(&rule, &*store, paired, None);
    reach_receipt(&rule, &*store, matched);
    for (what, target) in [
        ("paired computer", paired),
        ("computer with a receipt", matched),
    ] {
        let before = record_of(&rule, &*store, target);
        let begun = rule.ok(
            "begin_batch_pairing",
            store.begin_batch_pairing(start(target)),
        );
        let record = record_of(&rule, &*store, target);
        rule.check(!begun && record == before, || {
            format!(
                "for a {what} it returned {begun}, and the record {before:?} became {record:?}."
            )
        });
    }
}

/// [`RemotePairingStore::begin_batch_pairing`] installs its start for a
/// computer that isn't paired, also over an older start.
pub fn a_batch_start_is_saved_for_an_unknown_computer<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_batch_start_is_saved_for_an_unknown_computer",
        text:
            "begin_batch_pairing returns true and saves the start for a computer that is neither \
               paired nor has a receipt, also in place of an older start.",
    };
    let store = files.open();
    let target = new_key();
    for when in ["the first", "the second"] {
        let start = start(target);
        let begun = rule.ok("begin_batch_pairing", store.begin_batch_pairing(start));
        let record = record_of(&rule, &*store, target);
        rule.check(
            begun && record == Some(PairingRecord::Pending(start)),
            || format!("{when} start returned {begun}, and the record was {record:?}."),
        );
    }
}

/// [`RemotePairingStore::begin_batch_pairing`] fails for a computer that the
/// account removed.
pub fn a_batch_start_refuses_a_removed_computer<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_batch_start_refuses_a_removed_computer",
        text: "begin_batch_pairing returns an error for a computer that the account removed, and \
               saves nothing.",
    };
    let store = files.open();
    let target = new_key();
    remove(&rule, &*store, target);
    let begun = store.begin_batch_pairing(start(target));
    let record = record_of(&rule, &*store, target);
    rule.check(begun.is_err() && record.is_none(), || {
        format!("it returned {begun:?}, and the record was {record:?}.")
    });
}

/// [`RemotePairingStore::replace_pairing`] can only delete the record of a
/// computer that the account removed.
pub fn a_removed_computer_gets_no_new_pairing_record<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_removed_computer_gets_no_new_pairing_record",
        text: "for a computer that the account removed, replace_pairing refuses every step of a \
               pairing except deleting the record.",
    };
    let store = files.open();
    let target = new_key();
    remove(&rule, &*store, target);
    let start = start(target);
    if store.begin_pairing(start).is_err() {
        // Without a record there is no step to refuse.
        return;
    }
    let pending = PairingRecord::Pending(start);
    let step = store.replace_pairing(&pending, Some(PairingRecord::Claimed(claim(start))));
    let record = record_of(&rule, &*store, target);
    rule.check(
        !matches!(step, Ok(true)) && record.as_ref() == Some(&pending),
        || format!("it returned {step:?}, and the record was {record:?}."),
    );
    let deleted = rule.ok("replace_pairing", store.replace_pairing(&pending, None));
    rule.check(deleted, || "it refused to delete the record.".into());
}

/// A grant saves the computer's key, saves its machine name if the store has
/// one, and deletes the receipt, all before it returns.
pub fn a_grant_saves_the_key_and_deletes_the_receipt<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_grant_saves_the_key_and_deletes_the_receipt",
        text: "commit_pairing_grant saves the key and deletes the receipt together before it \
               returns true. A machine name is saved with the key.",
    };
    let target = new_key();
    let id: MachineId = [0xa5; 16];
    let store = files.open();
    pair(&rule, &*store, target, Some(&id));
    let name = machine_name(&rule, &*store, target);
    // A store without machine names always gives `None`.
    rule.check(name.is_none_or(|name| name == id), || {
        format!("it was given the machine name {id:?}, and gave {name:?}.")
    });
    drop(store);
    let store = files.open();
    let saved = is_saved(&rule, &*store, target);
    let record = record_of(&rule, &*store, target);
    rule.check(saved && record.is_none(), || {
        let key = if saved { "saved" } else { "not saved" };
        format!("after a grant and a reopen, the key was {key}, and the record was {record:?}.")
    });
    let after = machine_name(&rule, &*store, target);
    rule.check(after == name, || {
        format!("after a reopen, the machine name {name:?} had become {after:?}.")
    });
}

/// A grant counts only for the receipt that is saved, and only while the
/// receipt is valid.
pub fn a_grant_needs_the_exact_unexpired_receipt<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_grant_needs_the_exact_unexpired_receipt",
        text: "commit_pairing_grant returns false and changes nothing unless exactly this receipt \
               is saved and it hasn't expired.",
    };
    let store = files.open();
    let refused = |what: &str, given: &PairingReceipt, saved: Option<PairingRecord>| {
        let target = given.start.target;
        let granted = grant(&rule, &*store, given, None);
        let pinned = is_saved(&rule, &*store, target);
        let record = record_of(&rule, &*store, target);
        rule.check(!granted && !pinned && record == saved, || {
            let key = if pinned { "saved" } else { "not saved" };
            format!("for {what} it returned {granted}; the key was {key}, and the record was {record:?}.")
        });
    };

    let never_saved = receipt(&claim(start(new_key())), SystemTime::now());
    refused("a receipt that was never saved", &never_saved, None);

    let saved = reach_receipt(&rule, &*store, new_key());
    let other = PairingReceipt {
        attempt: Attempt {
            transcript_hash: [1; 32],
            ..saved.attempt
        },
        ..saved
    };
    refused(
        "a receipt that differs from the saved one",
        &other,
        Some(PairingRecord::Matched(saved)),
    );

    let long_ago = SystemTime::now() - Duration::from_secs(RECEIPT_LIFETIME_S + 1);
    let expired = reach_receipt_at(&rule, &*store, new_key(), long_ago);
    refused(
        "an expired receipt",
        &expired,
        Some(PairingRecord::Matched(expired)),
    );
}

/// A grant that arrives after the account removed the computer has no effect.
pub fn a_grant_for_a_removed_computer_changes_nothing<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_grant_for_a_removed_computer_changes_nothing",
        text: "commit_pairing_grant returns false and saves no key if the account has removed the \
               computer in the meantime.",
    };
    let store = files.open();
    let target = new_key();
    let receipt = reach_receipt(&rule, &*store, target);
    remove(&rule, &*store, target);
    let granted = grant(&rule, &*store, &receipt, None);
    let pinned = is_saved(&rule, &*store, target);
    rule.check(!granted && !pinned, || {
        let key = if pinned { "saved" } else { "not saved" };
        format!("it returned {granted}, and the key was {key}.")
    });
}

/// A new pairing without a machine name doesn't inherit the name of the
/// previous one.
pub fn a_grant_without_a_machine_name_leaves_none<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_grant_without_a_machine_name_leaves_none",
        text: "a grant without a machine name leaves the computer without one, also if an earlier \
               pairing had one.",
    };
    let store = files.open();
    let target = new_key();
    pair(&rule, &*store, target, Some(&[0xa5; 16]));
    pair(&rule, &*store, target, None);
    let name = machine_name(&rule, &*store, target);
    rule.check(name.is_none(), || {
        format!("the new pairing had the machine name {name:?} of the previous one.")
    });
}

/// [`ClientStore::keep_first_machine_id`] fills in a missing machine name and
/// never replaces one.
pub fn a_machine_name_from_a_hello_is_kept_once<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore>,
{
    let rule = Rule {
        name: "a_machine_name_from_a_hello_is_kept_once",
        text: "keep_first_machine_id saves the name of a paired computer that has none, and \
               changes nothing for one that has a name or isn't paired.",
    };
    let [own, others] = [[0xa5; 16], [0x5a; 16]];
    let [unnamed, named, unpaired] = [new_key(), new_key(), new_key()];
    let store = files.open();
    pair(&rule, &*store, unnamed, None);
    pair(&rule, &*store, named, Some(&own));
    if machine_name(&rule, &*store, named).is_none() {
        return; // This store keeps no machine names.
    }
    for name in [own, others] {
        for target in [unnamed, named, unpaired] {
            rule.ok(
                "keep_first_machine_id",
                store.keep_first_machine_id(target, &name),
            );
        }
    }
    drop(store);
    let store = files.open();
    for (what, target) in [
        ("a computer that was paired without a name", unnamed),
        ("a computer that was paired with a name", named),
    ] {
        // A store that lost the key breaks `a_grant_saves_the_key_and_deletes_the_receipt`.
        let is_kept = is_saved(&rule, &*store, target);
        let name = machine_name(&rule, &*store, target);
        rule.check(name == Some(own) || !is_kept, || {
            format!("{what} had to have {own:?}, and had {name:?}.")
        });
    }
    let name = machine_name(&rule, &*store, unpaired);
    let pinned = is_saved(&rule, &*store, unpaired);
    rule.check(name.is_none() && !pinned, || {
        format!(
            "a computer that isn't paired got the name {name:?}, and is_pinned returned {pinned}."
        )
    });
}

/// A removal deletes the computer's pairing record, whatever state it is in,
/// and a later enrollment of the computer doesn't bring it back.
pub fn a_removal_ends_an_unfinished_pairing<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_ends_an_unfinished_pairing",
        text: "a tombstone deletes the computer's pairing record, also a receipt, for good.",
    };
    let store = files.open();
    let [pending, matched] = [new_key(), new_key()];
    rule.ok("begin_pairing", store.begin_pairing(start(pending)));
    reach_receipt(&rule, &*store, matched);
    for target in [pending, matched] {
        remove(&rule, &*store, target);
        let record = record_of(&rule, &*store, target);
        rule.check(record.is_none(), || {
            format!("after the tombstone, the record was still {record:?}.")
        });
        join_again(&rule, &*store, target);
        let record = record_of(&rule, &*store, target);
        rule.check(record.is_none(), || {
            format!("after the computer joined again, the record was {record:?}.")
        });
    }
}

/// A removal deletes the key and the machine name that a grant saved, and a
/// later enrollment of the computer doesn't bring them back.
pub fn a_removal_ends_a_granted_pairing<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_ends_a_granted_pairing",
        text: "a tombstone deletes the key and the machine name that a grant saved. When the \
               computer joins the account again, neither comes back; the person pairs again.",
    };
    let store = files.open();
    let target = new_key();
    pair(&rule, &*store, target, Some(&[0xa5; 16]));
    remove(&rule, &*store, target);
    for when in ["after the tombstone", "after the computer joined again"] {
        let pinned = is_saved(&rule, &*store, target);
        rule.check(!pinned, || format!("{when}, the key was still saved."));
        let name = machine_name(&rule, &*store, target);
        rule.check(name.is_none(), || {
            format!("{when}, the computer still had the machine name {name:?}.")
        });
        join_again(&rule, &*store, target);
    }
}

/// A tombstone that arrives a second time doesn't end a pairing that was
/// granted after the first.
pub fn a_removal_delivered_again_keeps_a_newer_grant<F>(files: &F)
where
    F: StoreFiles<Store: RemotePairingStore + RegistryStore>,
{
    let rule = Rule {
        name: "a_removal_delivered_again_keeps_a_newer_grant",
        text: "a tombstone that is already stored changes nothing when it arrives again, so it \
               doesn't end a pairing granted since.",
    };
    let store = files.open();
    let target = new_key();
    remove(&rule, &*store, target);
    join_again(&rule, &*store, target);
    // Whether the new enrollment lifts the removal is a rule of its own.
    if is_removed(&rule, &*store, target) {
        return;
    }
    pair(&rule, &*store, target, None);
    remove(&rule, &*store, target);
    rule.check(is_saved(&rule, &*store, target), || {
        "a tombstone that it already had deleted the key of a newer pairing.".into()
    });
}
