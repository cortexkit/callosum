use std::collections::BTreeSet;

use fed_core::frame::{valid_uuid, CallFrameKind, EffectRef};

use super::*;
use crate::{SendLogRow, SendLogState, SettlementTransition, UnrecordedSettlement};

/// Save a new intent for this computer, as the library does before it sends.
pub(super) fn intent<S: ClientStore>(rule: &Rule, store: &S, computer: &PeerEpoch) -> EffectRef {
    let effect = EffectRef {
        incarnation: rule
            .ok("local_identity", store.local_identity())
            .incarnation,
        seq: rule.ok("next_sequence", store.next_sequence()),
    };
    rule.ok(
        "record_intent",
        store.record_intent(computer, &effect, "example", "change"),
    );
    effect
}

pub(super) fn record<S: ClientStore>(
    rule: &Rule,
    store: &S,
    effect: &EffectRef,
    body: &[u8],
) -> SettlementTransition {
    rule.ok(
        "settle_recorded",
        store.settle_recorded(effect, CallFrameKind::Response, body, false),
    )
}

fn settle<S: ClientStore>(
    rule: &Rule,
    store: &S,
    effect: &EffectRef,
    state: UnrecordedSettlement,
) -> SettlementTransition {
    rule.ok(
        "settle_without_outcome",
        store.settle_without_outcome(effect, state),
    )
}

pub(super) fn state_of<S: ClientStore>(
    rule: &Rule,
    store: &S,
    effect: &EffectRef,
) -> Option<SendLogState> {
    rule.ok("effect", store.effect(effect)).map(|row| row.state)
}

/// Whether `state` is the recorded response with this body. A store may drop
/// the kind and the body of an old outcome, so only what is left must be right.
pub(super) fn is_response(state: &Option<SendLogState>, expected: &[u8]) -> bool {
    matches!(state, Some(SendLogState::Recorded { kind, body, binary })
        if kind.as_deref().is_none_or(|kind| kind == CallFrameKind::Response.as_str())
            && body.as_deref().is_none_or(|body| body == expected && !binary))
}

/// [`ClientStore::local_identity`] gives the same values for the whole life of
/// the files, also on the first open. For a store that never comes back from a
/// backup; see [`ClientStore`].
pub fn the_identity_stays_the_same_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "the_identity_stays_the_same_after_a_reopen",
        text: "local_identity saves a new incarnation and ledger epoch before it returns them, \
               and gives the same two after every reopen.",
    };
    let first = rule.ok("local_identity", files.open().local_identity());
    let second = rule.ok("local_identity", files.open().local_identity());
    rule.check(first == second, || {
        format!("it gave {first:?}, and after a reopen {second:?}.")
    });
}

/// [`ClientStore::local_identity`] gives a new incarnation after each open, and
/// the same one while the store is open. For a store that can come back from a
/// backup; see [`ClientStore`].
pub fn the_incarnation_is_a_new_one_after_every_reopen<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "the_incarnation_is_a_new_one_after_every_reopen",
        text: "local_identity gives a new incarnation after every open, saves it before it \
               returns it, and gives the same one until the store is closed. Under an \
               incarnation from a backup, a computer takes a new change for an old one with the \
               same number, and answers that it ran.",
    };
    let mut given = BTreeSet::new();
    for _ in 0..4 {
        let store = files.open();
        let first = rule.ok("local_identity", store.local_identity());
        let second = rule.ok("local_identity", store.local_identity());
        rule.check(first == second, || {
            format!("one open store gave {first:?} and then {second:?}.")
        });
        rule.check(given.insert(first.incarnation.clone()), || {
            format!("after a reopen it gave {} again.", first.incarnation)
        });
    }
}

/// A change keeps its incarnation when the store gets a new one, and is still
/// open. For a store that can come back from a backup; see [`ClientStore`].
pub fn a_change_of_an_earlier_open_stays_open_under_its_own_identity<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_change_of_an_earlier_open_stays_open_under_its_own_identity",
        text: "a new incarnation changes nothing about the rows that are there. unsettled and \
               has_unsettled also report the open changes of earlier incarnations, each with \
               the incarnation in which it was made, because the library still has to ask what \
               became of them.",
    };
    let [computer, _] = computers();
    let first = intent(&rule, &*files.open(), &computer);
    let second = intent(&rule, &*files.open(), &computer);
    let store = files.open();
    let expected = [&first, &second].map(|effect| (effect.incarnation.clone(), effect.seq));
    let listed: Vec<_> = rule
        .ok("unsettled", store.unsettled(&computer.fingerprint))
        .into_iter()
        .map(|row| (row.incarnation, row.seq))
        .collect();
    rule.check(listed == expected, || {
        format!("the open changes are {expected:?}, and it listed {listed:?}.")
    });
    record(&rule, &*store, &second, b"done");
    let open = rule.ok("has_unsettled", store.has_unsettled(&computer.fingerprint));
    rule.check(open, || {
        "has_unsettled missed the open change of an earlier incarnation.".into()
    });
}

/// [`ClientStore::earlier_watermarks`] reports what earlier opens have settled.
/// For a store that can come back from a backup; see [`ClientStore`].
pub fn earlier_watermarks_report_every_earlier_incarnation<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "earlier_watermarks_report_every_earlier_incarnation",
        text: "earlier_watermarks gives, for each earlier incarnation with settled changes for \
               this computer, the last one before the first open change of that incarnation, the \
               newest incarnation first. settled_watermark speaks about the present incarnation \
               only. The computer keeps what is missing here, until it is full and refuses every \
               new change.",
    };
    let [computer, other] = computers();
    let store = files.open();
    let oldest: Vec<_> = (0..3).map(|_| intent(&rule, &*store, &computer)).collect();
    let others = intent(&rule, &*store, &other);
    record(&rule, &*store, &others, b"done");
    record(&rule, &*store, &oldest[0], b"done");
    record(&rule, &*store, &oldest[2], b"done");
    drop(store);
    let store = files.open();
    let older: Vec<_> = (0..2).map(|_| intent(&rule, &*store, &computer)).collect();
    settle(&rule, &*store, &older[0], UnrecordedSettlement::NotSent);
    settle(&rule, &*store, &older[1], UnrecordedSettlement::Ambiguous);
    drop(store);
    let store = files.open();
    let watermark = |expected: Option<&EffectRef>, when: &str| {
        let given = rule.ok(
            "settled_watermark",
            store.settled_watermark(&computer.fingerprint),
        );
        rule.check(given.as_ref() == expected, || {
            format!("{when}, settled_watermark is {expected:?}, and it gave {given:?}.")
        });
    };
    watermark(None, "without a change since the store was opened");
    let present = intent(&rule, &*store, &computer);
    record(&rule, &*store, &present, b"done");
    watermark(Some(&present), "after one change");

    let ask = |expected: [&EffectRef; 2], when: &str| {
        let given = rule.ok(
            "earlier_watermarks",
            store.earlier_watermarks(&computer.fingerprint),
        );
        rule.check(given.iter().eq(expected), || {
            format!("{when}, they are {expected:?}, and it gave {given:?}.")
        });
    };
    ask(
        [&older[1], &oldest[0]],
        "with the second change of the first open still open",
    );
    settle(&rule, &*store, &oldest[1], UnrecordedSettlement::Ambiguous);
    ask([&older[1], &oldest[2]], "with every change settled");
}

/// [`ClientStore::local_identity`] has the form that every computer demands.
pub fn the_identity_has_the_form_that_computers_accept<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "the_identity_has_the_form_that_computers_accept",
        text: "local_identity gives an incarnation that is a UUID in lowercase with its dashes, \
               and a ledger epoch that isn't empty. A computer refuses the connection otherwise.",
    };
    let identity = rule.ok("local_identity", files.open().local_identity());
    let accepted = valid_uuid(&identity.incarnation) && !identity.ledger_epoch.is_empty();
    rule.check(accepted, || format!("it gave {identity:?}."));
}

/// [`ClientStore::next_sequence`] gives a higher number each time, also after a
/// reopen and when no change used the last one.
pub fn a_sequence_number_is_never_given_twice<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_sequence_number_is_never_given_twice",
        text: "next_sequence gives a higher number each time, also after a reopen and when no \
               change used the last one. A number given twice makes a computer take a new change \
               for an old one.",
    };
    numbers_only_rise(&rule, files, "next_sequence", |store| store.next_sequence());
}

/// [`ClientStore::next_catalog_generation`] gives a higher number each time,
/// also after a reopen.
pub fn a_catalog_generation_is_never_given_twice<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_catalog_generation_is_never_given_twice",
        text: "next_catalog_generation gives a higher number each time, also after a reopen.",
    };
    numbers_only_rise(&rule, files, "next_catalog_generation", |store| {
        store.next_catalog_generation()
    });
}

fn numbers_only_rise<F: StoreFiles>(
    rule: &Rule,
    files: &F,
    call: &str,
    next: impl Fn(&F::Store) -> Result<u64, StoreError>,
) {
    let mut last = None;
    for open in 0..3 {
        let store = files.open();
        for number in 0..3 {
            let given = rule.ok(call, next(&store));
            rule.check(last.is_none_or(|last| given > last), || {
                let after = if open > 0 && number == 0 {
                    " after a reopen"
                } else {
                    ""
                };
                format!(
                    "`{call}` gave {given}{after}, but it had already given {}.",
                    last.unwrap_or_default()
                )
            });
            last = Some(given);
        }
    }
}

/// [`ClientStore::next_sequence`] never gives two threads the same number.
pub fn threads_never_get_the_same_sequence_number<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "threads_never_get_the_same_sequence_number",
        text: "next_sequence is called from several threads at once, and each call gets a number \
               of its own.",
    };
    const THREADS: usize = 4;
    const EACH: usize = 10;
    let store = files.open();
    let given: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|_| scope.spawn(|| (0..EACH).map(|_| store.next_sequence()).collect::<Vec<_>>()))
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| match thread.join() {
                Ok(numbers) => numbers,
                Err(_) => rule.broken("`next_sequence` panicked on one of several threads."),
            })
            .collect()
    });
    let mut seen = BTreeSet::new();
    for number in given {
        let number = rule.ok("next_sequence", number);
        rule.check(seen.insert(number), || {
            format!("two calls from different threads both got {number}.")
        });
    }
}

/// [`ClientStore::record_intent`] has saved the open change and which computer
/// it is for before it returns.
pub fn an_intent_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "an_intent_is_there_after_a_reopen",
        text: "record_intent saves the change as unsettled, together with the computer's \
               incarnation and ledger epoch, before it returns. Otherwise the app forgets a \
               change that may have run.",
    };
    let [computer, _] = computers();
    let effect = intent(&rule, &*files.open(), &computer);
    let store = files.open();
    let Some(row) = rule.ok("effect", store.effect(&effect)) else {
        rule.broken("after a reopen, `effect` didn't find the change any more.");
    };
    rule.check(matches!(row.state, SendLogState::Unsettled), || {
        format!("after a reopen, the change was {:?}.", row.state)
    });
    rule.check(
        row.peer_incarnation.as_ref() == Some(&computer.incarnation)
            && row.peer_ledger_epoch.as_ref() == Some(&computer.ledger_epoch),
        || {
            format!(
                "it was given the incarnation {:?} and the ledger epoch {:?}, and after a reopen \
                 it had {:?} and {:?}.",
                computer.incarnation,
                computer.ledger_epoch,
                row.peer_incarnation,
                row.peer_ledger_epoch
            )
        },
    );
}

/// [`ClientStore::effect`] finds a change only by its incarnation and its
/// sequence number together.
pub fn a_change_is_found_only_by_its_own_identity<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_change_is_found_only_by_its_own_identity",
        text: "effect finds the change with this incarnation and this sequence number, and gives \
               None for any other.",
    };
    let store = files.open();
    let effect = intent(&rule, &*store, &computers()[0]);
    let found = rule.ok("effect", store.effect(&effect));
    rule.check(
        found
            .as_ref()
            .is_some_and(|row| row.incarnation == effect.incarnation && row.seq == effect.seq),
        || format!("asked for {effect:?}, it gave {found:?}."),
    );
    for other in [
        EffectRef {
            incarnation: format!("not-{}", effect.incarnation),
            seq: effect.seq,
        },
        EffectRef {
            incarnation: effect.incarnation.clone(),
            seq: effect.seq + 1,
        },
    ] {
        let found = rule.ok("effect", store.effect(&other));
        rule.check(found.is_none(), || {
            format!("asked for {other:?}, which was never recorded, it gave {found:?}.")
        });
    }
}

fn numbers(rows: &[SendLogRow]) -> Vec<u64> {
    rows.iter().map(|row| row.seq).collect()
}

/// [`ClientStore::unsettled`] lists exactly the open changes, by rising
/// sequence number.
pub fn open_changes_are_listed_in_order<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "open_changes_are_listed_in_order",
        text: "unsettled lists the changes that are still open, and only these, by rising \
               sequence number.",
    };
    let store = files.open();
    let [computer, _] = computers();
    // More than ten, so that an order by the number's text shows.
    let mut effects: Vec<_> = (0..12).map(|_| intent(&rule, &*store, &computer)).collect();
    record(&rule, &*store, &effects.remove(4), b"done");
    settle(
        &rule,
        &*store,
        &effects.remove(2),
        UnrecordedSettlement::NotSent,
    );
    let expected: Vec<_> = effects.iter().map(|effect| effect.seq).collect();
    let listed = numbers(&rule.ok("unsettled", store.unsettled(&computer.fingerprint)));
    rule.check(listed == expected, || {
        format!("the open changes are {expected:?}, and it listed {listed:?}.")
    });
}

/// [`ClientStore::unsettled`] and [`ClientStore::has_unsettled`] leave out the
/// changes of other computers.
pub fn open_changes_belong_to_one_computer<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "open_changes_belong_to_one_computer",
        text: "unsettled and has_unsettled count only the changes for the computer they are asked \
               about.",
    };
    let store = files.open();
    let [asked, other] = computers();
    intent(&rule, &*store, &other);
    let listed = numbers(&rule.ok("unsettled", store.unsettled(&asked.fingerprint)));
    rule.check(listed.is_empty(), || {
        format!("a computer without changes got the changes {listed:?} of another one.")
    });
    let any = rule.ok("has_unsettled", store.has_unsettled(&asked.fingerprint));
    rule.check(!any, || {
        "`has_unsettled` was true for a computer without changes.".into()
    });
}

/// [`ClientStore::has_unsettled`] is true exactly while a change is open.
pub fn has_unsettled_says_whether_a_change_is_open<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "has_unsettled_says_whether_a_change_is_open",
        text: "has_unsettled is true as soon as a change is recorded, and false again when every \
               change is settled.",
    };
    let store = files.open();
    let [computer, _] = computers();
    let ask = |expected: bool, when: &str| {
        let any = rule.ok("has_unsettled", store.has_unsettled(&computer.fingerprint));
        rule.check(any == expected, || format!("it was {any} {when}."));
    };
    ask(false, "before the first change");
    let effect = intent(&rule, &*store, &computer);
    ask(true, "with an open change");
    record(&rule, &*store, &effect, b"done");
    ask(false, "after the change's outcome was recorded");
    for state in [
        UnrecordedSettlement::NotSent,
        UnrecordedSettlement::Ambiguous,
    ] {
        let effect = intent(&rule, &*store, &computer);
        settle(&rule, &*store, &effect, state);
        ask(false, &format!("after the change was settled as {state:?}"));
    }
}

/// A settlement is saved before [`ClientStore::settle_recorded`] and
/// [`ClientStore::settle_without_outcome`] return.
pub fn an_outcome_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "an_outcome_is_there_after_a_reopen",
        text: "settle_recorded and settle_without_outcome have saved the settlement before they \
               return Applied.",
    };
    let [computer, _] = computers();
    let body = b"\x00 any bytes \xff";
    let store = files.open();
    let [recorded, not_sent, ambiguous] = [(); 3].map(|()| intent(&rule, &*store, &computer));
    for (call, transition) in [
        ("settle_recorded", record(&rule, &*store, &recorded, body)),
        (
            "settle_without_outcome(NotSent)",
            settle(&rule, &*store, &not_sent, UnrecordedSettlement::NotSent),
        ),
        (
            "settle_without_outcome(Ambiguous)",
            settle(&rule, &*store, &ambiguous, UnrecordedSettlement::Ambiguous),
        ),
    ] {
        rule.check(transition == SettlementTransition::Applied, || {
            format!("`{call}` of an open change returned {transition:?}.")
        });
    }
    drop(store);
    let store = files.open();
    let state = state_of(&rule, &*store, &recorded);
    rule.check(is_response(&state, body), || {
        format!("a response was recorded, and after a reopen the change was {state:?}.")
    });
    let state = state_of(&rule, &*store, &not_sent);
    rule.check(matches!(state, Some(SendLogState::NotSent)), || {
        format!("a change was settled as not sent, and after a reopen it was {state:?}.")
    });
    let state = state_of(&rule, &*store, &ambiguous);
    rule.check(matches!(state, Some(SendLogState::Ambiguous)), || {
        format!("a change was settled as ambiguous, and after a reopen it was {state:?}.")
    });
}

/// The first settlement of a change wins. A different one later returns
/// [`SettlementTransition::Conflict`] and changes nothing.
pub fn a_settled_change_never_changes_its_outcome<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_settled_change_never_changes_its_outcome",
        text: "the first settlement of a change wins: a different one later returns Conflict and \
               changes nothing.",
    };
    let store = files.open();
    let [computer, _] = computers();
    let conflict = |first: &str, later: &str, transition| {
        rule.check(transition == SettlementTransition::Conflict, || {
            format!("the change was settled as {first}; settling it as {later} returned {transition:?}.")
        });
    };
    let unrecorded = [
        UnrecordedSettlement::NotSent,
        UnrecordedSettlement::Ambiguous,
    ];

    let effect = intent(&rule, &*store, &computer);
    record(&rule, &*store, &effect, b"first");
    conflict(
        "a response",
        "another response",
        record(&rule, &*store, &effect, b"second"),
    );
    for later in unrecorded {
        conflict(
            "a response",
            &format!("{later:?}"),
            settle(&rule, &*store, &effect, later),
        );
    }
    let state = state_of(&rule, &*store, &effect);
    rule.check(is_response(&state, b"first"), || {
        format!("a later settlement turned the recorded response into {state:?}.")
    });

    for (first, other) in [(0, 1), (1, 0)] {
        let effect = intent(&rule, &*store, &computer);
        let name = format!("{:?}", unrecorded[first]);
        settle(&rule, &*store, &effect, unrecorded[first]);
        conflict(
            &name,
            "a response",
            record(&rule, &*store, &effect, b"late"),
        );
        conflict(
            &name,
            &format!("{:?}", unrecorded[other]),
            settle(&rule, &*store, &effect, unrecorded[other]),
        );
        let state = state_of(&rule, &*store, &effect);
        let kept = match state {
            Some(SendLogState::NotSent) => first == 0,
            Some(SendLogState::Ambiguous) => first == 1,
            _ => false,
        };
        rule.check(kept, || {
            format!("a later settlement turned {name} into {state:?}.")
        });
    }
}

/// Settling a change a second time with the same result returns
/// [`SettlementTransition::AlreadyTerminal`].
pub fn settling_twice_the_same_way_changes_nothing<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "settling_twice_the_same_way_changes_nothing",
        text: "a settlement that is already saved with the same result returns AlreadyTerminal, \
               not Conflict.",
    };
    let store = files.open();
    let [computer, _] = computers();
    let again = |what: &str, transition| {
        rule.check(transition == SettlementTransition::AlreadyTerminal, || {
            format!("the second, equal settlement as {what} returned {transition:?}.")
        });
    };
    let effect = intent(&rule, &*store, &computer);
    record(&rule, &*store, &effect, b"done");
    again("a response", record(&rule, &*store, &effect, b"done"));
    for state in [
        UnrecordedSettlement::NotSent,
        UnrecordedSettlement::Ambiguous,
    ] {
        let effect = intent(&rule, &*store, &computer);
        settle(&rule, &*store, &effect, state);
        again(
            &format!("{state:?}"),
            settle(&rule, &*store, &effect, state),
        );
    }
}

/// A settlement of a change that was never recorded returns
/// [`SettlementTransition::Conflict`] and creates nothing.
pub fn settling_an_unknown_change_is_a_conflict<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "settling_an_unknown_change_is_a_conflict",
        text: "settling a change that has no row returns Conflict and creates no row.",
    };
    let store = files.open();
    let mut unknown = intent(&rule, &*store, &computers()[0]);
    unknown.seq += 1;
    for (call, transition) in [
        ("settle_recorded", record(&rule, &*store, &unknown, b"done")),
        (
            "settle_without_outcome",
            settle(&rule, &*store, &unknown, UnrecordedSettlement::NotSent),
        ),
    ] {
        rule.check(transition == SettlementTransition::Conflict, || {
            format!("`{call}` of a change that was never recorded returned {transition:?}.")
        });
    }
    let state = state_of(&rule, &*store, &unknown);
    rule.check(state.is_none(), || {
        format!("the settlement created a change that is {state:?}.")
    });
}

/// [`ClientStore::recorded_sentinel`] gives the highest change with a recorded
/// outcome for exactly this computer and ledger epoch.
pub fn the_sentinel_is_the_highest_recorded_change_of_an_epoch<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "the_sentinel_is_the_highest_recorded_change_of_an_epoch",
        text: "recorded_sentinel gives the highest change with a recorded outcome for this \
               computer and this ledger epoch. A change settled without an outcome doesn't count.",
    };
    let store = files.open();
    let [computer, other] = computers();
    let later = PeerEpoch {
        ledger_epoch: "a-later-epoch".into(),
        ..computer.clone()
    };
    let ask = |of: &PeerEpoch, expected: Option<&EffectRef>| {
        let given = rule.ok(
            "recorded_sentinel",
            store.recorded_sentinel(&of.fingerprint, &of.ledger_epoch),
        );
        rule.check(given.as_ref() == expected, || {
            format!("the highest recorded change is {expected:?}, and it gave {given:?}.")
        });
    };
    let effects: Vec<_> = [&computer, &computer, &computer, &later, &other]
        .map(|of| intent(&rule, &*store, of))
        .into();
    ask(&computer, None);
    // The third one stays without an outcome, and the last two are recorded
    // for another epoch and another computer.
    settle(&rule, &*store, &effects[2], UnrecordedSettlement::Ambiguous);
    for index in [0, 1, 3, 4] {
        record(&rule, &*store, &effects[index], b"done");
    }
    ask(&computer, Some(&effects[1]));
    ask(&later, Some(&effects[3]));
}

/// [`ClientStore::poison_epoch`] is saved for good, and a second call for the
/// same epoch succeeds as well.
pub fn a_poison_stays<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_poison_stays",
        text: "poison_epoch can be repeated, and from then on is_epoch_poisoned is true, also \
               after a reopen.",
    };
    let [computer, _] = computers();
    let (fingerprint, epoch) = (&computer.fingerprint, &computer.ledger_epoch);
    let store = files.open();
    for reason in ["first", "second"] {
        rule.ok(
            "poison_epoch",
            store.poison_epoch(fingerprint, epoch, reason),
        );
    }
    let poisoned = |store: &F::Store, when: &str| {
        let poisoned = rule.ok(
            "is_epoch_poisoned",
            store.is_epoch_poisoned(fingerprint, epoch),
        );
        rule.check(poisoned, || format!("the poison was gone {when}."));
    };
    poisoned(&store, "right after it was set");
    drop(store);
    poisoned(&files.open(), "after a reopen");
}

/// [`ClientStore::is_epoch_poisoned`] is true only for the poisoned pair of
/// computer and ledger epoch.
pub fn a_poison_counts_for_one_computer_and_one_epoch<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_poison_counts_for_one_computer_and_one_epoch",
        text: "is_epoch_poisoned is true only for the poisoned computer together with the \
               poisoned ledger epoch.",
    };
    let store = files.open();
    let [computer, other] = computers();
    rule.ok(
        "poison_epoch",
        store.poison_epoch(&computer.fingerprint, &computer.ledger_epoch, "test"),
    );
    for (what, fingerprint, epoch) in [
        (
            "another epoch of the same computer",
            &computer.fingerprint,
            &other.ledger_epoch,
        ),
        (
            "another computer with the same epoch",
            &other.fingerprint,
            &computer.ledger_epoch,
        ),
    ] {
        let poisoned = rule.ok(
            "is_epoch_poisoned",
            store.is_epoch_poisoned(fingerprint, epoch),
        );
        rule.check(!poisoned, || format!("{what} was poisoned, too."));
    }
}

/// [`ClientStore::settled_watermark`] never goes past a change that is still
/// open.
pub fn the_watermark_stops_at_the_first_open_change<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "the_watermark_stops_at_the_first_open_change",
        text:
            "settled_watermark gives the last change before the first open one of this computer. \
               The computer forgets everything up to there, so a number that is too high loses \
               the outcome of an open change.",
    };
    let store = files.open();
    let [computer, other] = computers();
    let ask = |expected: Option<&EffectRef>, when: &str| {
        let given = rule.ok(
            "settled_watermark",
            store.settled_watermark(&computer.fingerprint),
        );
        rule.check(given.as_ref() == expected, || {
            format!("{when}, the watermark is {expected:?}, and it gave {given:?}.")
        });
    };
    ask(None, "without changes");
    let others = intent(&rule, &*store, &other);
    let effects: Vec<_> = (0..4).map(|_| intent(&rule, &*store, &computer)).collect();
    record(&rule, &*store, &effects[1], b"done");
    ask(None, "with the first change still open");
    settle(&rule, &*store, &effects[0], UnrecordedSettlement::NotSent);
    ask(Some(&effects[1]), "with the third change still open");
    record(&rule, &*store, &effects[3], b"done");
    ask(
        Some(&effects[1]),
        "with the third change open and the fourth settled",
    );
    settle(&rule, &*store, &effects[2], UnrecordedSettlement::Ambiguous);
    record(&rule, &*store, &others, b"done");
    ask(Some(&effects[3]), "with every change settled");
}

/// [`ClientStore::pin_peer`] has saved the key before it returns.
///
/// A store may refuse `pin_peer` if a key gets in only with a pairing of its
/// own; then the key must not be saved.
pub fn a_saved_computer_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: ClientStore>,
{
    let rule = Rule {
        name: "a_saved_computer_is_there_after_a_reopen",
        text: "pin_peer has saved the computer's key before it returns. If it refuses, the key \
               isn't saved.",
    };
    let key = new_key();
    let store = files.open();
    let before = rule.ok("is_pinned", store.is_pinned(key));
    rule.check(!before, || "a key counted as saved before it was.".into());
    let saved = store.pin_peer(key).is_ok();
    drop(store);
    let pinned = rule.ok("is_pinned", files.open().is_pinned(key));
    rule.check(pinned == saved, || {
        if saved {
            "it accepted a key, and after a reopen the key was gone.".into()
        } else {
            "it refused a key, and after a reopen the key was saved.".into()
        }
    });
}
