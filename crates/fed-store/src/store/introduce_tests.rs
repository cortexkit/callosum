use super::{fixture::*, *};
use crate::store::{cpair::PairingAllows, instance::Opened};

const DAY: u64 = 24 * 60 * 60 * 1000;

const ALL: PairingAllows = PairingAllows {
    remote_pairing: true,
    introductions: true,
};

/// B: paired with the introducer A, which may introduce computers; C is on the
/// account.
fn receiver() -> (Rig, PublicKey, PublicKey, ReceivedId) {
    receiver_with(ALL)
}

fn receiver_with(allows: PairingAllows) -> (Rig, PublicKey, PublicKey, ReceivedId) {
    let (a, c) = (key(0x0a), key(0x0c));
    let rig = Rig::new(&[a, c]);
    let generation = rig.pair_by_code(a, &machine(0xa0), allows);
    let at = ReceivedId {
        introducer: a,
        generation,
        id: [1; 16],
    };
    (rig, a, c, at)
}

const PERSON: State = State::Waiting(Waiting::Person);
const ACCOUNT: State = State::Waiting(Waiting::Account);

fn refused(reason: Refused) -> State {
    State::Refused(reason)
}

#[test]
fn an_accepted_introduction_pairs_only_on_the_commit() {
    let (rig, a, c, at) = receiver();
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert!(!rig.paired(c), "accepted gives nothing");
    // A repeat with a newly negotiated member does not change the first open.
    assert_eq!(
        rig.open_with_origin(at, c, &machine(0xc0), true),
        State::Accepted
    );

    let commit = rig.commit(at);
    assert_eq!((commit.state, commit.granted), (State::Paired, Some(c)));
    assert!(rig.paired(c));
    let entry = rig.store().roster_entry(c).unwrap().unwrap();
    assert_eq!(entry.device_class, Some(DeviceClass::Computer));
    let shares = rig.store().sharing_approvals(c).unwrap();
    assert_eq!(shares.len(), crate::sharing::AUTOMATIC_SHARES.len());
    let introduced = rig.store().introduced_computers().unwrap();
    assert_eq!(
        introduced[c.as_bytes()],
        IntroducedBy {
            kind: IntroducerKind::Computer,
            fingerprint: a.fingerprint(),
            name: Some("computer 0a".into()),
            waiting_there: false,
        }
    );
    assert_eq!(
        rig.store().remote_pair_permission(c).unwrap().unwrap().1,
        RemotePairPermission {
            app: true,
            one_app: true,
            ..Default::default()
        },
        "an introducer with app permission vouches for the new computer's own app only"
    );
    assert!(
        rig.store()
            .introductions_made(now_unix_ms())
            .unwrap()
            .is_empty(),
        "an introduction causes no further ones"
    );

    // The same commit again reports the pairing and writes nothing.
    let generation = rig.generation(c);
    let again = rig.commit(at);
    assert_eq!((again.state, again.granted), (State::Paired, None));
    assert_eq!(rig.generation(c), generation);

    let (rig, _, c, at) = receiver_with(PairingAllows {
        remote_pairing: false,
        introductions: true,
    });
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.commit(at).granted, Some(c));
    assert_eq!(
        rig.store().remote_pair_permission(c).unwrap().unwrap().1,
        RemotePairPermission::default()
    );

    let (rig, _, c, at) = receiver_with(PairingAllows {
        remote_pairing: false,
        introductions: true,
    });
    assert_eq!(
        rig.open_with_origin(at, c, &machine(0xc0), true),
        State::Accepted
    );
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.commit(at).granted, Some(c));
    assert_eq!(
        rig.store().remote_pair_permission(c).unwrap().unwrap().1,
        RemotePairPermission {
            computer: true,
            ..Default::default()
        },
        "the first open supplies the origin, and the computer permission needs no app permission"
    );
}

#[test]
fn without_the_permission_a_person_decides() {
    for allows in [PairingAllows::from(true), PairingAllows::default()] {
        let (mut rig, _, c, at) = receiver_with(allows);
        assert_eq!(rig.open_with_origin(at, c, &machine(0xc0), true), PERSON);
        assert_eq!(rig.commit(at).state, PERSON, "a commit without a yes");
        assert!(!rig.paired(c));
        let question = rig
            .store()
            .introduction_question(at, now_unix_ms())
            .unwrap()
            .unwrap();
        assert_eq!(question.device_name, "computer 0c");
        assert_eq!(question.introducer_name, "computer 0a");
        assert_eq!(rig.answer(at, QuestionAnswer::Yes), State::Accepted);
        assert_eq!(rig.commit(at).granted, Some(c));
        assert_eq!(
            rig.store().remote_pair_permission(c).unwrap().unwrap().1,
            RemotePairPermission {
                app: true,
                one_app: true,
                ..Default::default()
            }
        );
        let next = key(0x44);
        rig.list(&[at.introducer, c, next]);
        let another = ReceivedId {
            introducer: c,
            generation: rig.generation(c),
            id: [2; 16],
        };
        assert_eq!(
            rig.open_with_origin(another, next, &machine(0x44), true),
            PERSON
        );
    }
}

/// A computer that another one introduced here stays among the new devices, so
/// that the person hears of it. If they said yes to it here, or paired it by code,
/// they know it already.
#[test]
fn only_a_persons_word_here_takes_an_introduced_computer_off_the_new_devices() {
    for (allows, person) in [(ALL, false), (PairingAllows::default(), true)] {
        let (rig, _, c, at) = receiver_with(allows);
        let joins = |event: &str| {
            rig.store()
                .rdv_insert_join_notice(event, c, "Laptop", "macos", "10", "enrollment-1")
                .unwrap();
        };
        let new = || {
            let notices = rdv_cli_unanswered_join_notices(&rig.fixture.path).unwrap();
            let mut events: Vec<_> = notices.into_iter().map(|it| it.join_event_id).collect();
            events.sort();
            events
        };
        joins("before");
        rig.open(at, c, &machine(0xc0));
        if person {
            assert_eq!(rig.answer(at, QuestionAnswer::Yes), State::Accepted);
        }
        assert_eq!(rig.commit(at).granted, Some(c));
        joins("later");
        let expected: &[&str] = if person { &[] } else { &["before", "later"] };
        assert_eq!(new(), expected);

        rig.unpair(c);
        rig.pair_by_code(c, &machine(0xc0), ALL);
        joins("last");
        assert_eq!(new(), [""; 0], "a person paired it by code");
    }
}

#[test]
fn a_no_is_remembered_and_a_missing_answer_is_not() {
    let (rig, a, c, at) = receiver_with(false.into());
    let second = ReceivedId { id: [2; 16], ..at };
    let third = ReceivedId { id: [3; 16], ..at };
    assert_eq!(rig.open(at, c, &machine(0xc0)), PERSON);
    assert_eq!(
        rig.answer(at, QuestionAnswer::NoAnswer),
        refused(Refused::NoAnswer)
    );
    assert!(!rig.marked(c));
    assert_eq!(
        rig.open_with_origin(second, c, &machine(0xc0), true),
        PERSON
    );
    assert_eq!(
        rig.answer(second, QuestionAnswer::No),
        refused(Refused::Declined)
    );
    assert!(rig.marked(c));
    // The permission doesn't help against a mark, but a yes takes it away.
    rig.permission(a, at.generation, true);
    assert_eq!(rig.open(third, c, &machine(0xc0)), PERSON);
    assert_eq!(rig.answer(third, QuestionAnswer::Yes), State::Accepted);
    assert!(!rig.marked(c));
    // An ended one stays ended.
    assert_eq!(rig.open(at, c, &machine(0xc0)), refused(Refused::NoAnswer));
    assert_eq!(rig.commit(second).state, refused(Refused::Declined));
}

#[test]
fn marks_that_cannot_be_read_ask() {
    let (rig, _, c, at) = receiver();
    rig.sql(
        "ALTER TABLE introduction_marks RENAME TO unreadable_marks",
        &[],
    );
    assert_eq!(rig.open(at, c, &machine(0xc0)), PERSON);
}

#[test]
fn a_hostile_introducer_gets_nobody_paired() {
    let (rig, a, _, at) = receiver();
    let with = |id: u8| ReceivedId { id: [id; 16], ..at };

    // A key that isn't on the account.
    let stranger = key(0x55);
    assert_eq!(rig.open(with(1), stranger, &machine(0x50)), ACCOUNT);
    assert_eq!(rig.commit(with(1)).state, ACCOUNT);

    // A phone's key, and a desktop app's.
    rig.register(key(0x0c), "ios", "[]", "enrollment-1");
    assert_eq!(rig.open(with(2), key(0x0c), &machine(0x50)), ACCOUNT);
    rig.register(key(0x0c), "macos", "[]", "enrollment-1");
    assert_eq!(rig.commit(with(2)).state, ACCOUNT);

    // Its own key is paired already, and nothing of that pairing changes.
    let before = rig.generation(a);
    assert_eq!(rig.open(with(3), a, &machine(0x51)), State::Paired);
    assert_eq!(rig.commit(with(3)).granted, None);
    assert_eq!(rig.generation(a), before);

    // This computer's own key.
    assert_eq!(
        rig.open(with(4), rig.own(), &machine(0x52)),
        refused(Refused::Ended)
    );
    for peer in [stranger, key(0x0c)] {
        assert!(!rig.paired(peer));
    }

    // A pairing generation that isn't the present one.
    let old = ReceivedId {
        generation: at.generation + 1,
        id: [5; 16],
        ..at
    };
    assert_eq!(
        rig.open(old, key(0x0c), &machine(0x53)),
        refused(Refused::Ended)
    );
}

#[test]
fn an_id_means_one_computer() {
    let (rig, _, c, at) = receiver();
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert_eq!(
        rig.open(at, c, &machine(0xc1)),
        refused(Refused::Changed),
        "another machine id"
    );
    assert_eq!(rig.commit(at).state, refused(Refused::Changed));
    let unknown = ReceivedId { id: [9; 16], ..at };
    assert_eq!(rig.commit(unknown).state, refused(Refused::Unknown));
    assert_eq!(
        rig.store()
            .introduction_cancel(unknown, now_unix_ms())
            .unwrap(),
        refused(Refused::Unknown)
    );
}

#[test]
fn a_wrong_machine_id_ends_the_pairing_without_a_mark() {
    let (rig, _, c, at) = receiver();
    rig.open(at, c, &machine(0xc0));
    rig.commit(at);
    let now = now_unix_ms();
    let store = rig.store();
    assert!(store.introduced_machine_unproven(c).unwrap());
    // A missing id says nothing: the pairing stays, and stays unproven.
    let check = |id: Option<&MachineId>| {
        store
            .introduced_machine_check(c, id.map(MachineId::as_str), now)
            .unwrap()
    };
    assert_eq!(check(None), IntroducedMachine::Missing);
    assert!(rig.paired(c) && store.introduced_machine_unproven(c).unwrap());
    assert_eq!(store.introduction_state(at).unwrap(), State::Paired);

    assert_eq!(check(Some(&machine(0xee))), IntroducedMachine::Another);
    assert_eq!(
        store.introduction_state(at).unwrap(),
        refused(Refused::Changed)
    );
    assert_eq!(
        unpair_device_unmarked(store, c).unwrap(),
        RosterRetirementOutcome::Retired
    );
    assert!(!rig.paired(c) && !rig.marked(c));
    assert_eq!(
        store.introduction_state(at).unwrap(),
        refused(Refused::Changed),
        "the deleted row doesn't hide the reason"
    );
    assert_eq!(rig.commit(at).granted, None);
}

#[test]
fn the_right_machine_id_is_checked_once() {
    let (rig, _, c, at) = receiver();
    rig.open(at, c, &machine(0xc0));
    rig.commit(at);
    let store = rig.store();
    let now = now_unix_ms();
    let check = |id: &MachineId| {
        store
            .introduced_machine_check(c, Some(id.as_str()), now)
            .unwrap()
    };
    assert_eq!(check(&machine(0xc0)), IntroducedMachine::Proven);
    assert!(!store.introduced_machine_unproven(c).unwrap());
    // Afterwards the ordinary rule for a changed machine id applies.
    assert_eq!(check(&machine(0xee)), IntroducedMachine::Proven);
}

/// An introduction can wait for days, for the person or for a computer that's
/// switched off. Meanwhile the service raises the supersession generation for
/// every change of the other computer's addresses.
#[test]
fn new_addresses_of_the_introduced_computer_end_nothing() {
    use fed_core::rdv::{DecimalString, RegistryRow};
    let (rig, _, c, at) = receiver();
    let listed = |generation: u64| {
        let row = RegistryRow {
            x25519_pubkey_hex: c.to_hex(),
            ed25519_pubkey_hex: "22".repeat(32),
            name: "Computer C".into(),
            platform: "macos".into(),
            capabilities: vec!["fed-serve".into()],
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "enrollment-1".into(),
            supersession_generation: Some(DecimalString::from(generation)),
        };
        rig.store()
            .rdv_apply_authoritative_registry_row_bound(
                (c, &[][..], Some(generation), Some("enrollment-1"), false),
                2,
                Some("macos"),
                Some("Computer C"),
                rig.store().qr_account_binding().unwrap().as_deref(),
                Some(&row.ed25519_pubkey_hex),
                Some(&row),
            )
            .unwrap();
    };
    listed(1);
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    listed(3);
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    listed(5);
    assert_eq!(rig.commit(at).granted, Some(c));
}

#[test]
fn a_late_commit_after_a_change_pairs_nobody() {
    type Change = fn(&mut Rig, PublicKey, PublicKey, u64);
    let changes: [(&str, Change, Refused); 9] = [
        (
            "removed from the account",
            |rig, _, c, _| rig.tombstone(c),
            Refused::Removed,
        ),
        (
            "no longer listed",
            |rig, a, _, _| rig.list(&[a]),
            Refused::Removed,
        ),
        (
            "joined the account again",
            |rig, _, c, _| rig.register(c, "macos", r#"["fed-serve"]"#, "enrollment-2"),
            Refused::Changed,
        ),
        (
            "removed and joined again",
            |rig, _, c, _| {
                rig.sql(
                    "INSERT INTO rdv_supersession (peer_pubkey_hex, superseded_through_generation,
                         reenrollment_enrollment_id, authoritative_server_seq)
                     VALUES (?1, '1', 'enrollment-2', 9)",
                    &[&c.to_hex()],
                );
            },
            Refused::Changed,
        ),
        (
            "paired by code and unpaired",
            |rig, _, c, _| {
                rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
                rig.unpair(c);
            },
            Refused::Ended,
        ),
        (
            "the permission was taken away",
            |rig, a, _, generation| rig.permission(a, generation, false),
            Refused::Ended,
        ),
        (
            "the introducer was unpaired",
            |rig, a, _, _| rig.unpair(a),
            Refused::Ended,
        ),
        (
            "the introducer was paired anew",
            |rig, a, _, _| {
                rig.unpair(a);
                rig.pair_by_code(a, &machine(0xa0), ALL);
            },
            Refused::Ended,
        ),
        (
            "the introducer was removed",
            |rig, a, _, _| rig.tombstone(a),
            Refused::Ended,
        ),
    ];
    for (what, change, reason) in changes {
        let (mut rig, a, c, at) = receiver();
        assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted, "{what}");
        change(&mut rig, a, c, at.generation);
        let commit = rig.commit(at);
        assert_eq!(commit.state, refused(reason), "{what}");
        assert_eq!(commit.granted, None, "{what}");
        assert!(!rig.paired(c), "{what}");
    }
}

#[test]
fn a_persons_yes_outlives_the_permission_but_not_a_rejoin() {
    let (rig, a, c, at) = receiver_with(false.into());
    rig.open(at, c, &machine(0xc0));
    rig.answer(at, QuestionAnswer::Yes);
    rig.permission(a, at.generation, true);
    rig.permission(a, at.generation, false);
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    rig.register(c, "macos", r#"["fed-serve"]"#, "enrollment-2");
    assert_eq!(rig.commit(at).state, refused(Refused::Changed));

    // A yes that comes after the rejoin was given to the old enrollment.
    let next = ReceivedId { id: [2; 16], ..at };
    assert_eq!(rig.open(next, c, &machine(0xc0)), PERSON);
    rig.register(c, "macos", r#"["fed-serve"]"#, "enrollment-3");
    assert_eq!(
        rig.answer(next, QuestionAnswer::Yes),
        refused(Refused::Changed)
    );
}

#[test]
fn an_introduction_waits_a_moment_for_a_computer_that_comes_back() {
    let account: State = State::Waiting(Waiting::Account);
    let ed25519 = "22".repeat(32);
    // The introducer knows already that it is back. This computer hears it a moment later.
    let (rig, a, c, at) = receiver();
    rig.permission(a, at.generation, true);
    rig.left(c, "enrollment-1", Some(1));
    assert_eq!(rig.open(at, c, &machine(0xc0)), account);
    rig.listed_again(c, "enrollment-2", 2, &ed25519);
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.commit(at).granted, Some(c));

    // An introduction from before a removal doesn't last until a later return.
    let (rig, a, c, at) = receiver();
    rig.permission(a, at.generation, true);
    rig.left(c, "enrollment-1", Some(1));
    assert_eq!(rig.open(at, c, &machine(0xc0)), account);
    let later = now_unix_ms() + 2 * 60 * 1000;
    assert_eq!(
        rig.store().introductions_evaluate(later).unwrap(),
        [(at, refused(Refused::Removed))]
    );
    rig.listed_again(c, "enrollment-2", 2, &ed25519);
    assert_eq!(rig.commit(at).state, refused(Refused::Removed));

    let (rig, _, c, at) = receiver();
    rig.left(c, "enrollment-1", None);
    assert_eq!(
        rig.open(at, c, &machine(0xc0)),
        refused(Refused::Removed),
        "a permanent removal never ends"
    );
}

#[test]
fn unpairing_by_hand_marks_the_computer_and_a_code_clears_it() {
    let (rig, _, c, at) = receiver();
    rig.open(at, c, &machine(0xc0));
    rig.commit(at);
    rig.unpair(c);
    assert!(rig.marked(c));
    assert_eq!(rig.commit(at).state, refused(Refused::Ended));
    let second = ReceivedId { id: [2; 16], ..at };
    assert_eq!(rig.open(second, c, &machine(0xc0)), PERSON);

    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    assert!(!rig.marked(c));
    assert!(
        rig.store().introduced_computers().unwrap().is_empty(),
        "a person compared its code now"
    );
    assert_eq!(
        rig.open_with_origin(second, c, &machine(0xc0), true),
        State::Paired
    );
    assert!(
        !rig.store()
            .remote_pair_permission(c)
            .unwrap()
            .unwrap()
            .1
            .computer
    );
}

#[test]
fn a_computer_that_joins_the_account_later_is_decided_then() {
    let (mut rig, a, _, at) = receiver();
    let late = key(0x44);
    assert_eq!(rig.open(at, late, &machine(0x40)), ACCOUNT);
    rig.list(&[a, late]);
    assert_eq!(
        rig.store().introductions_evaluate(now_unix_ms()).unwrap(),
        vec![(at, State::Accepted)]
    );
    assert_eq!(rig.commit(at).granted, Some(late));
}

#[test]
fn two_introducers_pair_a_computer_once() {
    let (a, d, c) = (key(0x0a), key(0x0d), key(0x0c));
    let rig = Rig::new(&[a, d, c]);
    let by = |introducer, generation, id| ReceivedId {
        introducer,
        generation,
        id: [id; 16],
    };
    let from_a = by(a, rig.pair_by_code(a, &machine(0xa0), ALL), 1);
    let from_d = by(d, rig.pair_by_code(d, &machine(0xd0), ALL), 1);
    assert_eq!(rig.open(from_a, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.open(from_d, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.commit(from_d).granted, Some(c));
    let generation = rig.generation(c);
    assert_eq!(
        rig.store().introduction_state(from_a).unwrap(),
        State::Paired
    );
    assert_eq!(rig.commit(from_a).granted, None);
    assert_eq!(rig.generation(c), generation);
    assert_eq!(
        rig.store().introduced_computers().unwrap()[c.as_bytes()].fingerprint,
        d.fingerprint(),
        "the one whose introduction made the pairing"
    );
}

#[test]
fn five_questions_an_hour_and_only_asked_ones_count() {
    let (a, d) = (key(0x0a), key(0x0d));
    let others: Vec<_> = (0x21..0x29).map(key).collect();
    let mut all = vec![a, d];
    all.extend(&others);
    let rig = Rig::new(&all);
    let generation = rig.pair_by_code(a, &machine(0xa0), false.into());
    let ids: Vec<_> = others
        .iter()
        .enumerate()
        .map(|(n, other)| {
            let at = ReceivedId {
                introducer: a,
                generation,
                id: [n as u8; 16],
            };
            assert_eq!(rig.open(at, *other, &machine(0x60 + n as u8)), PERSON);
            at
        })
        .collect();
    assert_eq!(
        rig.answer(ids[0], QuestionAnswer::Unasked),
        State::Waiting(Waiting::Surface)
    );
    let now = now_unix_ms();
    let to_ask = |now| rig.store().introductions_to_ask(now).unwrap();
    assert_eq!(to_ask(now).len(), 8, "it stays to be asked");
    for at in &ids[..5] {
        rig.answer(*at, QuestionAnswer::NoAnswer);
    }
    assert!(to_ask(now).is_empty());
    assert_eq!(
        rig.store().introduction_question(ids[5], now).unwrap(),
        None
    );
    assert_eq!(
        rig.open(ids[5], others[5], &machine(0x65)),
        PERSON,
        "the rest waits"
    );
    // Another introducer has its own five.
    let from_d = ReceivedId {
        introducer: d,
        generation: rig.pair_by_code(d, &machine(0xd0), false.into()),
        id: [1; 16],
    };
    rig.open(from_d, others[6], &machine(0x66));
    assert_eq!(to_ask(now_unix_ms()), vec![from_d]);
    assert_eq!(to_ask(now_unix_ms() + QUESTION_WINDOW_MS).len(), 4);
}

#[test]
fn an_introducer_cannot_fill_the_store() {
    let (rig, _, _, at) = receiver();
    let open = |n: u16| {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let mut device = [7; 32];
        device[..2].copy_from_slice(&n.to_be_bytes());
        rig.open(
            ReceivedId { id, ..at },
            PublicKey::try_from_bytes(device).unwrap(),
            &machine(1),
        )
    };
    for n in 0..MAX_LIVE_PER_INTRODUCER as u16 {
        assert_eq!(open(n), ACCOUNT);
    }
    assert_eq!(open(1000), refused(Refused::TooMany));
    assert_eq!(open(0), ACCOUNT, "a known one is still answered");
}

/// Signed out, this computer has no device list. That says nothing about the other computer,
/// so the introduction waits, and goes on when the list is back.
#[test]
fn an_introduction_waits_while_this_computer_has_no_device_list() {
    for (allows, before) in [(ALL, State::Accepted), (PairingAllows::default(), PERSON)] {
        let (mut rig, a, c, at) = receiver_with(allows);
        assert_eq!(rig.open(at, c, &machine(0xc0)), before);
        rig.fixture.clear_account_binding();
        rig.sql("DELETE FROM qr_account_snapshot", &[]);
        assert_eq!(rig.commit(at).state, ACCOUNT);
        assert_eq!(rig.open(at, c, &machine(0xc0)), ACCOUNT);
        assert!(!rig.paired(c));

        rig.fixture.change_account("account-a", "11");
        assert_eq!(rig.open(at, c, &machine(0xc0)), ACCOUNT, "no list yet");
        rig.list(&[a, c]);
        assert_eq!(rig.open(at, c, &machine(0xc0)), before);
        // With a list, its absence there is an answer.
        rig.list(&[a]);
        assert_eq!(rig.open(at, c, &machine(0xc0)), refused(Refused::Removed));
    }
}

#[test]
fn an_introduction_ends_after_thirty_days() {
    let (rig, _, c, at) = receiver();
    rig.open(at, c, &machine(0xc0));
    let store = rig.store();
    let late = now_unix_ms() + 30 * DAY;
    assert_eq!(
        store
            .introduction_commit(rig.own(), at, late)
            .unwrap()
            .state,
        refused(Refused::Unknown)
    );
    assert!(!rig.paired(c));
}

#[test]
fn a_working_machine_id_refuses_and_a_dead_row_is_replaced() {
    let (a, c, old) = (key(0x0a), key(0x0c), key(0x0e));
    let mut rig = Rig::new(&[a, c, old]);
    let generation = rig.pair_by_code(a, &machine(0xa0), ALL);
    rig.pair_by_code(old, &machine(0xc0), PairingAllows::default());
    let at = |id| ReceivedId {
        introducer: a,
        generation,
        id: [id; 16],
    };
    assert_eq!(
        rig.open(at(1), c, &machine(0xc0)),
        refused(Refused::MachineAlreadyPaired)
    );
    // After a restore, only a person decides whether the old pairing goes on.
    rig.sql(
        "INSERT INTO trust_restore_unconfirmed VALUES (?1, 0)",
        &[&old.to_hex()],
    );
    assert_eq!(
        rig.open(at(3), c, &machine(0xc0)),
        refused(Refused::MachineAlreadyPaired)
    );
    rig.sql("DELETE FROM trust_restore_unconfirmed", &[]);
    // The computer got a new key, and the account no longer lists the old one.
    rig.list(&[a, c]);
    rig.sql(
        "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
        &[&old.to_hex()],
    );
    assert_eq!(rig.open(at(2), c, &machine(0xc0)), State::Accepted);
    let commit = rig.commit(at(2));
    assert_eq!((commit.granted, commit.replaced), (Some(c), Some(old)));
    assert_eq!(rig.store().roster_entry(old).unwrap(), None);
    assert!(!rig.marked(old), "nobody unpaired it by hand");
}

/// Such a computer would be missing wherever others are listed by machine id.
#[test]
fn a_computer_with_this_computers_own_machine_id_is_refused() {
    let (rig, _, c, at) = receiver();
    rig.sql(
        "UPDATE fed_identity SET machine_id = ?1 WHERE id = 0",
        &[&machine(0xc0).as_str()],
    );
    assert_eq!(
        rig.open(at, c, &machine(0xc0)),
        refused(Refused::MachineAlreadyPaired)
    );
}

fn computer_replacement_grant(
    rig: &Rig,
    window: &CpairWindow,
    machine_id: &MachineId,
    old: PublicKey,
    idle: bool,
    withdraw: impl FnOnce(PublicKey),
) -> Result<CpairGrantOutcome, StoreError> {
    rig.store().cpair_grant_replacing(
        window.id,
        window.generation,
        "attempt",
        window.target,
        &machine(0x0f),
        machine_id,
        "prompt",
        false,
        now_unix_ms(),
        Some((rig.own(), "New computer")),
        None,
        Some(old),
        |_| idle.then_some(()),
        withdraw,
    )
}

#[test]
fn cpair_replacement_rechecks_the_named_offline_pairing_and_audits_the_swap() {
    let (old, next, other) = (key(0x0b), key(0x0d), key(0x0e));
    let mid = machine(0xc0);
    for (change, reason) in [
        ("success", "prompt"),
        ("key", MACHINE_ALREADY_PAIRED),
        ("class", MACHINE_ALREADY_PAIRED),
        ("trust", MACHINE_ALREADY_PAIRED),
        ("not saved", MACHINE_ALREADY_PAIRED),
        ("connected", MACHINE_ALREADY_PAIRED),
        ("machine id", "device_changed"),
        ("removed", "device_changed"),
        ("off account", "device_changed"),
    ] {
        let rig = Rig::new(&[old, next, other]);
        rig.pair_by_code(old, &mid, ALL);
        let window = rig.code_window(next);
        match change {
            "class" => {
                rig.sql(
                    "UPDATE roster SET device_class = 'phone' WHERE peer_pubkey_hex = ?1",
                    &[&old.to_hex()],
                );
            }
            "trust" => {
                rig.sql(
                    "UPDATE roster SET provenance = 'local_revoked' WHERE peer_pubkey_hex = ?1",
                    &[&old.to_hex()],
                );
            }
            "not saved" => {
                rig.sql(
                    "DELETE FROM paired_devices WHERE public_key_hex = ?1",
                    &[&old.to_hex()],
                );
            }
            "machine id" => {
                rig.sql(
                    "UPDATE roster SET peer_machine_id = ?2 WHERE peer_pubkey_hex = ?1",
                    &[&old.to_hex(), &machine(0xc1).as_str()],
                );
            }
            "removed" => {
                crate::store::rdv_cli_unpair_device(&rig.fixture.path, old).unwrap();
            }
            "off account" => {
                rig.store().rdv_withdraw_registry_peer(next).unwrap();
            }
            _ => {}
        }
        let before = rig.store().roster_entry(old).unwrap();
        let withdrawn = std::cell::Cell::new(None);
        let result = computer_replacement_grant(
            &rig,
            &window,
            &mid,
            if change == "key" { other } else { old },
            change != "connected",
            |key| withdrawn.set(Some(key)),
        )
        .unwrap();
        let ended = rig
            .store()
            .cpair_window(window.id, now_unix_ms())
            .unwrap()
            .unwrap();
        assert_eq!(ended.end_detail.as_deref(), Some(reason), "{change}");
        if change == "success" {
            assert_eq!(result, CpairGrantOutcome::Granted);
            assert_eq!(withdrawn.get(), Some(old));
            assert_eq!(ended.old_device.unwrap().fingerprint, old.fingerprint());
            assert!(rig.marked(old));
            assert!(rig.store().roster_entry(old).unwrap().is_none());
            assert!(rig.paired(next));
            let audit = rusqlite::Connection::open(&rig.fixture.path).unwrap();
            let detail: String = audit.query_row("SELECT detail FROM fed_audit WHERE tool = 'pair_computer' AND decision = 'replaced'", [], |row| row.get(0)).unwrap();
            assert!(detail.contains(&old.fingerprint()) && detail.contains("same machine ID"));
            let permission_rows: i64 = audit
                .query_row("SELECT count(*) FROM remote_pair_permissions", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(permission_rows, 0, "permissions do not carry over");
        } else {
            assert!(matches!(result, CpairGrantOutcome::Refused(_)), "{change}");
            assert_eq!(withdrawn.get(), None, "{change}");
            assert_eq!(rig.store().roster_entry(old).unwrap(), before, "{change}");
            assert!(!rig.paired(next), "{change}");
        }
    }
}

#[test]
fn cpair_replacement_observed_rollback_and_crashes_replay_the_retirement_journal() {
    let (old, next) = (key(0x0b), key(0x0d));
    let mid = machine(0xc0);
    for cut in ["rollback", "before commit", "after commit"] {
        let mut rig = Rig::new(&[old, next]);
        rig.pair_by_code(old, &mid, ALL);
        let window = rig.code_window(next);
        if cut == "rollback" {
            rig.sql("CREATE TRIGGER refuse_grant BEFORE UPDATE OF state ON cpair_windows WHEN NEW.state = 'granted' BEGIN SELECT RAISE(ABORT, 'no grant'); END", &[]);
            assert!(
                computer_replacement_grant(&rig, &window, &mid, old, true, |_| panic!(
                    "uncommitted retirement"
                ))
                .is_err()
            );
        } else {
            crate::store::cpair::CRASH_REPLACEMENT_BEFORE_COMMIT.set(cut == "before commit");
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                computer_replacement_grant(&rig, &window, &mid, old, true, |_| {
                    panic!("crash after commit")
                })
            }))
            .is_err());
        }
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "qr-test".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: rig.fixture.path.to_string_lossy().into_owned(),
            },
        };
        let own = rig.own();
        // Release the writer lease without having the fixture remove the files.
        let dir = std::mem::take(&mut rig.fixture.dir);
        drop(rig);
        let reopened = FedStore::open_for_serving(&descriptor).unwrap();
        reopened.cpair_recover_after_restart(now_unix_ms()).unwrap();
        assert_eq!(
            reopened.roster_entry(old).unwrap().is_some(),
            cut == "rollback",
            "{cut}"
        );
        assert_eq!(
            reopened.roster_entry(next).unwrap().is_some(),
            cut == "after commit",
            "{cut}"
        );
        let ended = reopened
            .cpair_window(window.id, now_unix_ms())
            .unwrap()
            .unwrap();
        if cut == "after commit" {
            assert_eq!(ended.state, CpairState::Granted);
            assert_eq!(ended.old_device.unwrap().fingerprint, old.fingerprint());
        } else {
            assert_eq!(ended.state, CpairState::Failed);
            assert_eq!(ended.end_detail.as_deref(), Some("interrupted"));
        }
        if cut == "before commit" {
            assert!(reopened
                .cpair_replacement_holder(next, &mid)
                .unwrap()
                .is_none());
            let retry = code_window_in(&reopened, own, next);
            assert_eq!(
                code_outcome_in(&reopened, own, &retry, &mid, PairingAllows::default()),
                CpairGrantOutcome::Granted
            );
        }
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_share_that_was_switched_off_stays_off() {
    let (rig, _, c, at) = receiver();
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    let share = &crate::sharing::AUTOMATIC_SHARES[0];
    assert!(rig
        .store()
        .sharing_set(c, share.module, share.share, None)
        .unwrap());
    // The computer was removed from the account and joined it again: its row
    // waits for a new pairing, with the switches it had.
    rig.sql(
        "UPDATE roster SET provenance = 'local_pending', roster_version = roster_version + 1
         WHERE peer_pubkey_hex = ?1",
        &[&c.to_hex()],
    );
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
    assert_eq!(rig.commit(at).granted, Some(c));
    let shares = rig.store().sharing_approvals(c).unwrap();
    assert_eq!(shares.len(), crate::sharing::AUTOMATIC_SHARES.len());
    for ((module, name), approval) in shares {
        assert_eq!(
            approval == crate::sharing::Approval::Off,
            (module.as_str(), name.as_str()) == (share.module, share.share),
            "{module}/{name}"
        );
    }
}

#[test]
fn a_restore_keeps_marks_and_introducers_and_drops_open_introductions() {
    let (a, c, e, f) = (key(0x0a), key(0x0c), key(0x0e), key(0x0f));
    let rig = Rig::new(&[a, c, e, f]);
    let generation = rig.pair_by_code(a, &machine(0xa0), ALL);
    let at = |id| ReceivedId {
        introducer: a,
        generation,
        id: [id; 16],
    };
    rig.open(at(1), c, &machine(0xc0));
    rig.commit(at(1));
    rig.pair_by_code(e, &machine(0xe0), PairingAllows::default());
    rig.unpair(e);
    assert_eq!(rig.open(at(2), f, &machine(0xf0)), State::Accepted);

    let export = rig.export();
    let dir = TestDir::new("introduce-restore");
    import_trust_document(&export, &dir.path, None).unwrap();
    let conn = rusqlite::Connection::open(dir.path.join("store.db")).unwrap();
    let count = |table: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    };
    assert!(marked(&conn, &e.to_hex()));
    assert_eq!(count("introductions_received"), 0);
    assert_eq!(count("introductions_made"), 0);
    assert_eq!(count("introduced_computers"), 1);
    assert_eq!(
        introduced_computers_conn(&conn).unwrap()[c.as_bytes()].fingerprint,
        a.fingerprint()
    );
    let permission = super::super::remote_pair::permission_conn(&conn, &a.to_hex(), 0).unwrap();
    assert!(permission.computer);
    // Nothing works before the account's list confirms the restored pairings.
    assert!(working_computer(&conn, a).unwrap().is_none());
}

#[test]
fn a_restore_marks_what_was_unpaired_after_the_backup() {
    let (rig, _, c, at) = receiver();
    rig.open(at, c, &machine(0xc0));
    rig.commit(at);
    let export = rig.export();
    rig.unpair(c);
    let dir = TestDir::new("introduce-journal");
    std::fs::copy(
        rig.fixture.dir.join(ROSTER_RETIREMENTS_JOURNAL),
        dir.path.join(ROSTER_RETIREMENTS_JOURNAL),
    )
    .unwrap();
    import_trust_document(&export, &dir.path, None).unwrap();
    let conn = rusqlite::Connection::open(dir.path.join("store.db")).unwrap();
    assert!(marked(&conn, &c.to_hex()));
}

// The introducer.

/// A: paired by code with B and C.
fn introducer() -> (Rig, PublicKey, PublicKey) {
    let (b, c) = (key(0x0b), key(0x0c));
    let rig = Rig::new(&[b, c, key(0x0d)]);
    rig.pair_by_code(b, &machine(0xb0), PairingAllows::default());
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    (rig, b, c)
}

fn made(rig: &Rig) -> Vec<Made> {
    rig.store().introductions_made(now_unix_ms()).unwrap()
}

#[test]
fn a_pairing_by_code_introduces_the_new_computer_to_every_other() {
    let (rig, b, c) = introducer();
    let first = made(&rig);
    assert_eq!(first.len(), 1);
    assert_eq!((first[0].left.key, first[0].right.key), (b, c));
    let d = key(0x0d);
    assert_eq!(
        rig.store().introduction_others(d).unwrap(),
        vec![(b, "computer 0b".into()), (c, "computer 0c".into())]
    );
    rig.pair_by_code(d, &machine(0xd0), PairingAllows::default());
    let pairs: std::collections::BTreeSet<_> = made(&rig)
        .iter()
        .map(|made| (*made.left.key.as_bytes(), *made.right.key.as_bytes()))
        .collect();
    assert_eq!(pairs.len(), 3);
}

#[test]
fn the_introducer_commits_once_both_agree() {
    let (rig, b, c) = introducer();
    let store = rig.store();
    let id = made(&rig)[0].id;
    let now = now_unix_ms();
    let report = |from, state| {
        store
            .introduction_report(from, rig.generation(from), id, state, now)
            .unwrap()
    };
    report(b, State::Accepted);
    assert!(!store.introduction_commit_begin(id, now).unwrap());
    report(c, PERSON);
    assert!(!store.introduction_commit_begin(id, now).unwrap());
    report(c, State::Accepted);
    assert!(store.introduction_commit_begin(id, now).unwrap());
    assert!(made(&rig)[0].committed);
    report(b, State::Paired);
    assert_eq!(made(&rig)[0].ended, None);
    report(c, State::Paired);
    assert_eq!(made(&rig)[0].ended, Some(MadeEnd::Paired));

    // After the end, only the wrong machine id still changes the outcome.
    report(b, refused(Refused::Ended));
    assert_eq!(made(&rig)[0].ended, Some(MadeEnd::Paired));
    report(b, refused(Refused::Changed));
    let ended = &made(&rig)[0];
    assert_eq!(ended.ended, Some(MadeEnd::Refused));
    assert_eq!(ended.left.state, Some(refused(Refused::Changed)));
    report(b, State::Accepted);
    assert_eq!(made(&rig)[0].left.state, Some(refused(Refused::Changed)));
}

#[test]
fn a_report_counts_only_for_its_own_computer_and_pairing() {
    let (rig, b, c) = introducer();
    let store = rig.store();
    let id = made(&rig)[0].id;
    let now = now_unix_ms();
    for (from, generation) in [(key(0x0d), 1), (b, rig.generation(b) + 1)] {
        store
            .introduction_report(from, generation, id, refused(Refused::Declined), now)
            .unwrap();
    }
    assert_eq!(made(&rig)[0].left.state, None);
    assert_eq!(made(&rig)[0].ended, None);
    store
        .introduction_report(c, rig.generation(c), id, refused(Refused::Declined), now)
        .unwrap();
    assert_eq!(made(&rig)[0].ended, Some(MadeEnd::Refused));
}

#[test]
fn a_person_can_introduce_again_and_unpairing_ends_it() {
    let (rig, b, c) = introducer();
    let store = rig.store();
    let now = now_unix_ms();
    let running = made(&rig)[0].id;
    assert_eq!(
        store.introduction_make(c, b, now).unwrap().unwrap().id,
        running,
        "one at a time"
    );
    store
        .introduction_report(
            b,
            rig.generation(b),
            running,
            refused(Refused::Declined),
            now,
        )
        .unwrap();
    let again = store.introduction_make(b, c, now).unwrap().unwrap();
    assert_ne!(again.id, running);
    assert_eq!(
        store.introduction_make(b, b, now).unwrap(),
        Err(MakeRefusal::SameComputer)
    );
    assert_eq!(
        store.introduction_make(b, key(0x0d), now).unwrap(),
        Err(MakeRefusal::NotPaired(key(0x0d)))
    );
    rig.unpair(c);
    assert!(made(&rig).iter().all(|made| made.ended.is_some()));
    assert!(!store.introduction_commit_begin(again.id, now).unwrap());
    rig.sql("UPDATE introductions_made SET created_ms = 1", &[]);
    store.introductions_sweep(now).unwrap();
    assert!(made(&rig).is_empty());
}

fn introduction_requester(rig: &Rig) -> (PublicKey, u64) {
    let phone = rig.fixture.phone;
    rig.sql(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                             device_class, ceremony_counter, build_class)
         VALUES (?1, 'local_verified', 1, '0', 'phone', 7, 'production')",
        &[&phone.to_hex()],
    );
    (phone, 7)
}

#[test]
fn guarded_phone_introduction_pins_pairings_and_rejects_competing_work() {
    use crate::android_proof::{
        fixture::{list_json, passed, OTHER_SERIAL, SERIAL},
        ProofState,
    };
    use PhoneIntroductionError::*;

    let (rig, b, c) = introducer();
    let store = rig.store();
    let now = now_unix_ms();
    let caller = introduction_requester(&rig);
    let left = (b, rig.generation(b));
    let right = (c, rig.generation(c));
    let request = || store.guarded_phone_introduction_make(caller, left, right, now, || true);
    let running = store.introduction_running(b, c).unwrap().unwrap();
    assert_eq!(request(), Err(NotAvailable), "a competitor already started");
    assert_eq!(store.introduction_running(b, c).unwrap(), Some(running));

    let oldest = sql_integer(now - LIFETIME_MS).unwrap();
    rig.sql("UPDATE introductions_made SET created_ms = ?1", &[&oldest]);
    let expired = store.introduction_running(b, c).unwrap().unwrap();
    // Include the expired row so the comparison catches a sweep on refusal.
    let rows = || store.introductions_made(now - 1).unwrap();
    let refuses = |error| {
        let before = rows();
        assert_eq!(request(), Err(error));
        assert_eq!(rows(), before);
    };
    assert_eq!(
        store.guarded_phone_introduction_make(caller, left, left, now, || true),
        Err(SameComputer)
    );
    for (key, counter) in [caller, left, right] {
        let hex = key.to_hex();
        let counter = sql_integer(counter).unwrap();
        rig.sql(
            "UPDATE roster SET ceremony_counter = ?2 WHERE peer_pubkey_hex = ?1",
            &[&hex, &(counter + 1)],
        );
        refuses(PairingChanged);
        rig.sql(
            "UPDATE roster SET ceremony_counter = ?2 WHERE peer_pubkey_hex = ?1",
            &[&hex, &counter],
        );

        rig.sql(
            "INSERT INTO trust_restore_unconfirmed (peer_pubkey_hex, restored_at_ms) VALUES (?1, 0)",
            &[&hex],
        );
        refuses(if key == caller.0 {
            NotAvailable
        } else {
            PairingChanged
        });
        rig.sql(
            "DELETE FROM trust_restore_unconfirmed WHERE peer_pubkey_hex = ?1",
            &[&hex],
        );
    }
    let hex = b.to_hex();
    rig.sql(
        "UPDATE roster SET resync_required = 1 WHERE peer_pubkey_hex = ?1",
        &[&hex],
    );
    refuses(NotAvailable);
    rig.sql(
        "UPDATE roster SET resync_required = 0 WHERE peer_pubkey_hex = ?1",
        &[&hex],
    );

    let phone = caller.0;
    store.android_put_list_for_test(now, &[OTHER_SERIAL]);
    assert_eq!(
        store.android_record_for_test(phone, &passed(now)),
        ProofState::Accepted
    );
    rig.sql(
        "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
         VALUES (?1, ?2, ?3, 1)",
        &[&phone.to_hex(), &sql_integer(caller.1).unwrap(), &rig.own().to_hex()],
    );
    assert_eq!(store.remote_pair_vault_hold(phone).unwrap(), Some(caller.1));
    rig.fixture.clear_account_binding();
    store.qr_select_credential(None, now).unwrap();
    assert!(store.qr_account_binding().unwrap().is_none());

    // Older computer pairings did not bind a machine ID.
    let legacy = (key(0x0d), 13);
    rig.sql(
        "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                             device_class, ceremony_counter)
         VALUES (?1, 'local_verified', 1, '0', 'computer', ?2)",
        &[&legacy.0.to_hex(), &sql_integer(legacy.1).unwrap()],
    );
    assert!(rig.paired(legacy.0));
    let before = rows();
    assert_eq!(
        store.guarded_phone_introduction_make(caller, left, legacy, now, || true),
        Err(NotAvailable)
    );
    assert_eq!(rows(), before);
    assert_eq!(
        store.guarded_phone_introduction_make(caller, left, right, now, || false),
        Err(NotAvailable)
    );
    assert_eq!(
        rows(),
        before,
        "a policy refusal must not sweep expired rows"
    );
    let new = request().unwrap();
    assert_ne!(new.id, expired.id);
    assert_eq!((new.left.key, new.left.generation), left);
    assert_eq!((new.right.key, new.right.generation), right);
    assert_eq!(rows(), std::slice::from_ref(&new));
    let page = store
        .phone_page_snapshot(rig.fixture.local.public(), caller.0, caller.1, now)
        .unwrap();
    assert_eq!(page.made, std::slice::from_ref(&new));
    assert_eq!(
        page.management,
        store.phone_management_snapshot(caller.0, caller.1).unwrap()
    );
    assert_eq!(
        page.role.choice,
        EffectiveHubChoice::Shared(store.hub_read().unwrap())
    );
    store.store.with_conn(|conn| conn.execute(
        "INSERT INTO hub_detachment (singleton, previous_generation, finalized) VALUES (1, '007', 1)",
        [],
    )).unwrap();
    let own = rig.fixture.local.public();
    let detached = store
        .phone_page_snapshot(own, caller.0, caller.1, now)
        .unwrap();
    assert_eq!(
        detached.role.fingerprint(),
        Some(own.fingerprint().as_str())
    );
    assert!(matches!(
        detached.role.choice,
        EffectiveHubChoice::Detached(_)
    ));
    store
        .store
        .with_conn(|conn| conn.execute("DELETE FROM hub_detachment", []))
        .unwrap();
    assert!(!page.own_tombstoned);
    assert!(page.own_name.is_none());
    store
        .introduction_report(b, left.1, new.id, refused(Refused::Declined), now)
        .unwrap();

    let changes = store
        .android_install_list_for_test(&list_json(&[SERIAL]), now)
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].peer, phone);
    assert_eq!(changes[0].state, ProofState::Withdrawn);
    let ended = store.introductions_made(now).unwrap();
    assert_eq!(ended[0].ended, Some(MadeEnd::Refused));
    assert_eq!(
        request(),
        Err(NotAvailable),
        "proof withdrawn without a re-pair"
    );
    assert_eq!(store.introductions_made(now).unwrap(), ended);
}

#[test]
fn guarded_phone_introduction_distinguishes_unreadable_store_from_failed_commit() {
    use PhoneIntroductionError::{NotAvailable, Unknown};

    let (rig, b, c) = introducer();
    let store = rig.store();
    let now = now_unix_ms();
    let caller = introduction_requester(&rig);
    let left = (b, rig.generation(b));
    let right = (c, rig.generation(c));
    let request = || store.guarded_phone_introduction_make(caller, left, right, now, || true);
    let oldest = sql_integer(now - LIFETIME_MS).unwrap();
    rig.sql("UPDATE introductions_made SET created_ms = ?1", &[&oldest]);
    let expired = store.introduction_running(b, c).unwrap();

    rig.sql(
        "ALTER TABLE trust_restore_unconfirmed RENAME TO unreadable_holds",
        &[],
    );
    assert_eq!(request(), Err(NotAvailable));
    assert_eq!(store.introduction_running(b, c).unwrap(), expired);
    rig.sql(
        "ALTER TABLE unreadable_holds RENAME TO trust_restore_unconfirmed",
        &[],
    );

    rig.sql(
        "CREATE TABLE introduction_commit_parent(id INTEGER PRIMARY KEY)",
        &[],
    );
    rig.sql(
        "CREATE TABLE introduction_commit_child(
            id INTEGER REFERENCES introduction_commit_parent(id) DEFERRABLE INITIALLY DEFERRED)",
        &[],
    );
    rig.sql(
        "CREATE TRIGGER fail_introduction_commit AFTER INSERT ON introductions_made
         BEGIN INSERT INTO introduction_commit_child VALUES (1); END",
        &[],
    );
    // The trigger allows the insert to finish, but the constraint fails at SQLite commit.
    assert_eq!(request(), Err(Unknown));
    assert_eq!(store.introduction_running(b, c).unwrap(), expired);
    rig.sql("DROP TRIGGER fail_introduction_commit", &[]);
    let new = request().unwrap();
    assert_eq!(store.introduction_running(b, c).unwrap(), Some(new));
}

/// The introducer was told first that C is back. This computer had paired C before, and was
/// off when C left, or only when it came back.
#[test]
fn an_introduction_of_a_returned_computer_waits_for_the_accounts_list() {
    let account: State = State::Waiting(Waiting::Account);
    for knows_the_removal in [false, true] {
        let (rig, a, c, at) = receiver();
        rig.permission(a, at.generation, true);
        let before = rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
        if knows_the_removal {
            rig.left(c, "enrollment-1", Some(1));
            rig.sql(
                "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
                &[&c.to_hex()],
            );
        }
        rig.awaits_account_list();
        assert_eq!(
            rig.open(at, c, &machine(0xc0)),
            account,
            "the pairing that is saved here is over"
        );
        if !knows_the_removal {
            rig.left(c, "enrollment-1", Some(1));
        }
        rig.listed_again(c, "enrollment-2", 2, &"22".repeat(32));
        rig.has_account_list();
        assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
        assert_eq!(rig.commit(at).granted, Some(c));
        assert!(rig.generation(c) > before);
    }

    // A pairing that the list doesn't end still counts.
    let (rig, _, c, at) = receiver();
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    rig.awaits_account_list();
    assert_eq!(rig.open(at, c, &machine(0xc0)), account);
    rig.has_account_list();
    assert_eq!(rig.open(at, c, &machine(0xc0)), State::Paired);
}

#[test]
fn only_computers_that_joined_this_hub_count_as_left_without_it() {
    let a = key(0x0a);
    let rig = Rig::new(&[a]);
    rig.pair_by_code(a, &machine(0xa0), ALL);
    assert!(!rig.removal_can_leave_others_without_hub());
    rig.sql(
        "INSERT INTO hub_joined (peer_key_hex) VALUES (?1)",
        &[&a.to_hex()],
    );
    assert!(rig.removal_can_leave_others_without_hub());

    // It left the account and nobody has unpaired it yet.
    rig.sql(
        "DELETE FROM qr_account_devices WHERE peer_pubkey_hex = ?1",
        &[&a.to_hex()],
    );
    assert!(!rig.removal_can_leave_others_without_hub());
}

/// The person confirmed only the pairing by code, and that one is over.
#[test]
fn a_computer_that_came_back_through_an_introduction_needs_the_question_about_the_hub() {
    use crate::hub::AfterPairingChoice;
    let (a, c) = (key(0x0a), key(0x0c));
    let rig = Rig::new(&[a, c]);
    let own = rig.own().fingerprint();
    rig.store().hub_set_self_unconfirmed(&own).unwrap();
    let choose = || {
        // It has said that it is its own hub.
        rig.sql(
            "INSERT INTO hub_peer_choices (peer_key_hex, fingerprint) VALUES (?1, ?2)",
            &[&c.to_hex(), &c.fingerprint()],
        );
        rig.store()
            .hub_set_after_pairing(&own, Some(c), now_unix_ms())
            .unwrap()
    };
    let generation = rig.pair_by_code(a, &machine(0xa0), ALL);
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    rig.unpair(c);
    let at = ReceivedId {
        introducer: a,
        generation,
        id: [1; 16],
    };
    assert_eq!(rig.open(at, c, &machine(0xc0)), PERSON);
    rig.answer(at, QuestionAnswer::Yes);
    assert_eq!(rig.commit(at).granted, Some(c));
    assert_eq!(choose(), AfterPairingChoice::ConfirmationRequired);

    // The same computer, paired by code again.
    rig.unpair(c);
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    assert_eq!(choose(), AfterPairingChoice::Chosen);
}

#[test]
fn a_removed_introducer_still_names_the_computers_that_came_through_it() {
    let (rig, a, c, at) = receiver();
    let names = |introducer| introduced_cli_names(&rig.fixture.path, introducer).unwrap();
    rig.open(at, c, &machine(0xc0));
    assert!(names(a).is_empty());
    assert_eq!(rig.commit(at).granted, Some(c));
    rig.sql(
        "UPDATE roster SET gone_from_account = 1 WHERE peer_pubkey_hex = ?1",
        &[&a.to_hex()],
    );
    assert_eq!(names(a), ["computer 0c"]);
    assert!(names(c).is_empty());
    rig.unpair(c);
    assert!(names(a).is_empty());
}

/// Two persons compare codes while somebody introduces the two computers. On one
/// of them the introduction can be faster, on the other one the code. Each side
/// ends up with the pairing that its person confirmed.
#[test]
fn a_pairing_by_code_replaces_an_introduction_that_crosses_it() {
    for (introduced_first, had_a_row) in
        [(true, false), (false, false), (true, true), (false, true)]
    {
        let (rig, _, c, at) = receiver();
        if had_a_row {
            // A new row goes on counting where the former one ended.
            let former = RosterEntry::local(LocalTrust::Pending, 5);
            rig.store().roster_upsert(c, former).unwrap();
            rig.store().roster_delete(c).unwrap();
        }
        assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
        let window = rig.code_window(c);
        let before = introduced_first.then(|| {
            assert_eq!(rig.commit(at).granted, Some(c));
            assert!(rig.store().introduced_machine_unproven(c).unwrap());
            rig.generation(c)
        });
        rig.code_grant(&window, &machine(0xc0), ALL);
        let generation = rig.generation(c);
        assert!(before.is_none_or(|before| before < generation));

        // The commit arrives now, or once more.
        let late = rig.commit(at);
        assert_eq!((late.state, late.granted), (State::Paired, None));

        let store = rig.store();
        assert_eq!(rig.generation(c), generation, "one pairing, by code");
        assert!(store.introduced_computers().unwrap().is_empty());
        assert!(!store.introduced_machine_unproven(c).unwrap());
        assert_eq!(
            store.remote_pair_permission(c).unwrap().unwrap(),
            (
                generation,
                RemotePairPermission {
                    phone: true,
                    app: true,
                    computer: true,
                    one_app: false,
                }
            )
        );
        let window = store.cpair_window(window.id, now_unix_ms()).unwrap();
        assert_eq!(window.unwrap().state, crate::store::CpairState::Granted);
    }
}

/// An introduction excuses only itself. Whatever else happened to the computer
/// since the window opened still ends the pairing by code.
#[test]
fn a_pairing_by_code_still_ends_after_any_other_change_of_the_computer() {
    type Change = fn(&Rig, PublicKey, ReceivedId);
    let changes: [(&str, Change); 4] = [
        ("introduced, then changed", |rig, c, at| {
            assert_eq!(rig.commit(at).granted, Some(c));
            rig.sql(
                "UPDATE roster SET roster_version = roster_version + 1 WHERE peer_pubkey_hex = ?1",
                &[&c.to_hex()],
            );
        }),
        ("changed, then introduced", |rig, c, _| {
            rig.store()
                .roster_upsert(c, RosterEntry::local(LocalTrust::Pending, 1))
                .unwrap();
            let again = ReceivedId {
                id: [2; 16],
                introducer: key(0x0a),
                generation: rig.generation(key(0x0a)),
            };
            assert_eq!(rig.open(again, c, &machine(0xc0)), State::Accepted);
            assert_eq!(rig.commit(again).granted, Some(c));
        }),
        ("introduced, then enrolled again", |rig, c, at| {
            assert_eq!(rig.commit(at).granted, Some(c));
            rig.sql(
                "INSERT INTO rdv_supersession (peer_pubkey_hex, superseded_through_generation,
                     reenrollment_enrollment_id, authoritative_server_seq)
                 VALUES (?1, '1', 'enrollment-2', 9)",
                &[&c.to_hex()],
            );
        }),
        ("paired in another way", |rig, c, _| {
            rig.store()
                .roster_upsert(c, RosterEntry::local(LocalTrust::Verified, 1))
                .unwrap();
        }),
    ];
    for (name, change) in changes {
        let (rig, _, c, at) = receiver();
        assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
        let window = rig.code_window(c);
        change(&rig, c, at);
        assert!(
            matches!(
                rig.code_outcome(&window, &machine(0xc0), ALL),
                CpairGrantOutcome::Refused(_)
            ),
            "{name}"
        );
        let window = rig.store().cpair_window(window.id, now_unix_ms()).unwrap();
        assert_eq!(
            window.unwrap().end_detail.as_deref(),
            Some("device_changed"),
            "{name}"
        );
    }
}

/// What this computer has stored after it joined `account`, whose list names
/// these computers with their enrollments there.
fn join_account(rig: &Rig, account: &str, computers: &[(PublicKey, &str)]) {
    rig.fixture.change_account(account, "33");
    let binding = rig.store().qr_account_binding().unwrap();
    let rows: Vec<_> = computers
        .iter()
        .map(|(key, enrollment)| (*key, &[][..], Some(1), Some(*enrollment), false))
        .collect();
    let names: Vec<_> = computers
        .iter()
        .map(|(key, _)| (*key, "Computer"))
        .collect();
    rig.store()
        .rdv_apply_authoritative_registry_snapshot_bound(
            &rows,
            1,
            &[],
            &names,
            binding.as_deref(),
            &[],
        )
        .unwrap();
    for (computer, enrollment) in computers {
        rig.register(*computer, "macos", r#"["fed-serve"]"#, enrollment);
    }
}

/// Every account gives a computer an enrollment of its own, and the rows of the
/// old pairings still name the former one, or none. Neither way to pair
/// computers may be refused for that.
#[test]
fn computers_that_all_moved_to_another_account_can_be_paired_again() {
    for former in [Some("former-enrollment"), None] {
        let (a, c) = (key(0x0a), key(0x0c));
        let rig = Rig::new(&[a, c]);
        if let Some(former) = former {
            join_account(&rig, "account-former", &[(a, former), (c, former)]);
        }
        rig.pair_by_code(a, &machine(0xa0), ALL);
        rig.pair_by_code(c, &machine(0xc0), ALL);
        rig.store()
            .record_removed_computer("account-former", now_unix_ms())
            .unwrap();
        join_account(&rig, "account-new", &[(a, "a-new"), (c, "c-new")]);
        let enrollment = |peer| {
            rig.store()
                .roster_entry(peer)
                .unwrap()
                .unwrap()
                .reenrollment_enrollment_id
        };
        for peer in [a, c] {
            assert!(!rig.paired(peer), "this computer's return ended it");
            assert_eq!(enrollment(peer).as_deref(), former);
        }

        // An enrollment that changes while the two compare codes still refuses.
        let window = rig.code_window(a);
        let rename = "UPDATE rdv_supersession SET reenrollment_enrollment_id = ?2
             WHERE peer_pubkey_hex = ?1";
        rig.sql(rename, &[&a.to_hex(), &"a-newer"]);
        assert!(matches!(
            rig.code_outcome(&window, &machine(0xa0), ALL),
            CpairGrantOutcome::Refused(_)
        ));
        assert!(!rig.paired(a));
        assert_eq!(enrollment(a).as_deref(), former, "nothing was written");
        rig.sql(rename, &[&a.to_hex(), &"a-new"]);

        // By code, and then through an introduction by the computer just paired.
        let generation = rig.pair_by_code(a, &machine(0xa0), ALL);
        assert!(rig.paired(a));
        assert_eq!(enrollment(a).as_deref(), Some("a-new"));
        let at = ReceivedId {
            introducer: a,
            generation,
            id: [1; 16],
        };
        assert_eq!(rig.open(at, c, &machine(0xc0)), State::Accepted);
        assert_eq!(rig.commit(at).granted, Some(c));
        assert!(rig.paired(c));
        assert_eq!(enrollment(c).as_deref(), Some("c-new"));
    }
}

/// An older copy of the store has the row of a computer that was unpaired since. The journal
/// beside the store isn't put back with it, and it says so.
#[test]
fn a_store_from_before_an_unpairing_does_not_bring_the_pairing_back() {
    let (peer, other) = (key(0x0a), key(0x0c));
    let rig = Rig::new(&[peer, other]);
    rig.pair_by_code(peer, &machine(0xa0), ALL);
    rig.pair_by_code(other, &machine(0xc0), ALL);
    let [before, once_more] = ["before-unpairing", "before-pairing-again"].map(|it| rig.copy(it));
    let trusted = |store: &FedStore, key: PublicKey| {
        let entry = store.roster_entry(key).unwrap();
        entry.is_some_and(|entry| entry.effective_verified())
    };

    rig.unpair(peer);
    let store = rig.start_with(&before);
    let journal = |folder: &Path| std::fs::read(folder.join(ROSTER_RETIREMENTS_JOURNAL)).unwrap();
    assert_eq!(
        journal(&before.path),
        journal(rig.store().data_dir()),
        "the line that is there is enough"
    );
    assert!(store.roster_entry(peer).unwrap().is_none());
    assert!(trusted(&store, other), "nobody unpaired this one");
    let devices = store.device_configuration().unwrap().devices;
    assert_eq!(
        devices.iter().map(|it| it.public_key).collect::<Vec<_>>(),
        [other]
    );
    assert!(marked(
        &rusqlite::Connection::open(before.path.join("store.db")).unwrap(),
        &peer.to_hex()
    ));
    assert_eq!(store.unpaired_again(), ["computer 0a"]);
    assert!(!store.retirement_journal_unreadable());
    drop(store);
    let store = rig.start_with(&before);
    assert!(store.unpaired_again().is_empty(), "it's done");
    drop(store);

    // The person paired it again before the copy was put back, so that counts.
    rig.pair_by_code(peer, &machine(0xa0), ALL);
    let store = rig.start_with(&once_more);
    assert!(trusted(&store, peer) && trusted(&store, other));
    assert!(store.unpaired_again().is_empty());
}

/// Without the journal nobody knows who was unpaired. That ends no pairing, but it's reported.
#[test]
fn an_unreadable_retirement_journal_ends_no_pairing() {
    let peer = key(0x0a);
    let rig = Rig::new(&[peer]);
    rig.pair_by_code(peer, &machine(0xa0), ALL);
    let copy = rig.copy("unreadable-journal");
    rig.unpair(peer);
    let journal = rig.store().data_dir().join(ROSTER_RETIREMENTS_JOURNAL);
    let mut lines = std::fs::read(&journal).unwrap();
    lines.extend_from_slice(b"no entry\n");
    std::fs::write(&journal, lines).unwrap();
    let store = rig.start_with(&copy);
    let entry = store.roster_entry(peer).unwrap().unwrap();
    assert!(entry.effective_verified());
    assert!(store.unpaired_again().is_empty());
    assert!(store.retirement_journal_unreadable());
}

/// As for the other ways to pair: the new pairing knows the unpairing before it, although a
/// crash kept its own line out of the journal.
#[test]
fn an_introduction_after_an_unpairing_counts_without_its_line_in_the_journal() {
    let (rig, _, c, at) = receiver();
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    rig.unpair(c);
    assert_eq!(rig.open(at, c, &machine(0xc0)), PERSON);
    assert_eq!(rig.answer(at, QuestionAnswer::Yes), State::Accepted);
    assert_eq!(rig.commit(at).granted, Some(c));
    let journal = rig.store().data_dir().join(ROSTER_RETIREMENTS_JOURNAL);
    let lines = std::fs::read_to_string(&journal).unwrap();
    assert_eq!(lines.lines().count(), 2);
    std::fs::write(&journal, format!("{}\n", lines.lines().next().unwrap())).unwrap();
    let ended = rig.store().end_retired_pairings(Opened::Same).unwrap();
    assert!(ended.unpaired_again.is_empty());
    assert!(rig.paired(c));
}

/// The copy is from before the computer was paired, so it has no pairing to end. The person's
/// unpairing still counts: another computer can't bring the computer back without a question.
#[test]
fn a_store_from_before_a_pairing_still_asks_after_the_unpairing() {
    let (rig, a, c, at) = receiver();
    let saved = |store: &FedStore| {
        let devices = store.device_configuration().unwrap().devices;
        devices.iter().any(|device| device.public_key == c)
    };
    let save_by_hand = || {
        rig.store()
            .edit_device_configuration(|state| {
                state.devices.push(PairedDevice {
                    public_key: c,
                    name: "By hand".into(),
                    address: Some("computer.local:7841".into()),
                    bind_session: "fed-peer-by-hand".into(),
                    permission_group: None,
                });
                Ok(())
            })
            .unwrap();
    };
    save_by_hand();
    let copy = rig.copy("before-pairing");
    rig.store()
        .edit_device_configuration(|state| {
            state.devices.retain(|device| device.public_key != c);
            Ok(())
        })
        .unwrap();
    rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
    rig.unpair(c);

    let store = rig.start_with(&copy);
    assert!(store.unpaired_again().is_empty(), "nothing was paired");
    assert!(!saved(&store), "the person took it off the list");
    // The account's list releases the introducer, which the copy knew. Only the mark is left to
    // ask for a person.
    let binding = store.qr_account_binding().unwrap();
    let released = store.trust_restore_release_listed(binding.as_deref(), &[a, c]);
    assert!(released.unwrap().contains(&a));
    let state = store
        .introduction_open(rig.own(), at, c, &machine(0xc0), false, now_unix_ms())
        .unwrap();
    assert_eq!(state, PERSON);

    // The store that saw the unpairing knows it, so what the person does afterwards stays.
    save_by_hand();
    rig.store().end_retired_pairings(Opened::Same).unwrap();
    assert!(saved(rig.store()));

    // The same at the first start after an update: the previous version didn't note that it knew
    // the unpairing. Neither the entry nor the question before an introduction may change.
    let mark = "DELETE FROM introduction_marks WHERE device_key = ?1";
    rig.sql(mark, &[&c.to_hex()]);
    let known = "DELETE FROM fed_enrollment_state WHERE name = ?1";
    assert_eq!(rig.sql(known, &[&"known_retirements"]), 1);
    let start = rig.store().end_retired_pairings(Opened::Same).unwrap();
    assert!(start.unpaired_again.is_empty());
    assert!(saved(rig.store()));
    assert!(!rig.marked(c));
    assert_eq!(rig.sql(known, &[&"known_retirements"]), 1, "it's noted now");
}

/// A pairing that a person confirms while the journal can't be read must not end when somebody
/// mends the journal, although its last line is an earlier unpairing then. A later one counts.
#[test]
fn a_pairing_made_with_an_unreadable_journal_outlives_an_earlier_unpairing() {
    let peer = key(0x0a);
    let rig = Rig::new(&[peer]);
    rig.pair_by_code(peer, &machine(0xa0), ALL);
    rig.unpair(peer);
    let journal = rig.store().data_dir().join(ROSTER_RETIREMENTS_JOURNAL);
    let unpairing = std::fs::read(&journal).unwrap();
    std::fs::write(&journal, [&unpairing[..], b"no entry\n"].concat()).unwrap();
    assert!(matches!(
        rig.code_outcome(&rig.code_window(peer), &machine(0xa0), ALL),
        CpairGrantOutcome::GrantedJournalRepairFailed(_)
    ));
    std::fs::write(&journal, &unpairing).unwrap();
    let ended = |store: &FedStore| {
        let start = store.end_retired_pairings(Opened::Same).unwrap();
        start.unpaired_again.len()
    };
    assert_eq!(ended(rig.store()), 0);
    assert!(rig.paired(peer));

    let copy = rig.copy("before-second-unpairing");
    // The two are compared by their time.
    std::thread::sleep(std::time::Duration::from_millis(5));
    rig.unpair(peer);
    let store = rig.start_with(&copy);
    assert_eq!(store.unpaired_again().len(), 1);
    assert!(store.roster_entry(peer).unwrap().is_none());
}

/// After an older copy of the store was put back, a person's unpairing can be unknown here. An
/// introducer that is paired again must not bring such a computer back by itself. It doesn't
/// matter whether the copy knows the computer or can't tell because the journal is damaged.
#[test]
fn a_computer_that_may_have_been_unpaired_comes_back_only_by_a_person() {
    for (in_the_copy, journal_readable) in [(true, false), (false, false), (true, true)] {
        let case = format!("in the copy: {in_the_copy}, journal readable: {journal_readable}");
        let (a, c) = (key(0x0a), key(0x0c));
        let rig = Rig::new(&[a, c]);
        rig.pair_by_code(a, &machine(0xa0), ALL);
        if in_the_copy {
            rig.pair_by_code(c, &machine(0xc0), PairingAllows::default());
        }
        if !journal_readable {
            // It had the line about C.
            let journal = rig.store().data_dir().join(ROSTER_RETIREMENTS_JOURNAL);
            std::fs::write(journal, b"no entry\n").unwrap();
        }
        rig.store()
            .end_retired_pairings(Opened::AnotherCopy {
                account_removed_devices: false,
            })
            .unwrap();
        rig.unpair(a);
        let paired = rig.code_outcome(&rig.code_window(a), &machine(0xa0), ALL);
        assert!(
            matches!(
                paired,
                CpairGrantOutcome::Granted | CpairGrantOutcome::GrantedJournalRepairFailed(_)
            ),
            "{case}"
        );

        let at = ReceivedId {
            introducer: a,
            generation: rig.generation(a),
            id: [1; 16],
        };
        assert_eq!(rig.open(at, c, &machine(0xc0)), PERSON, "{case}");
        assert!(!rig.paired(c), "{case}");
        assert_eq!(rig.answer(at, QuestionAnswer::Yes), State::Accepted);
        assert_eq!(rig.commit(at).granted, Some(c), "{case}");
        assert!(rig.paired(c), "{case}");
    }
}

/// A computer that is held back after a restore counts for nothing until somebody says so, and a
/// person can say it by a code without unpairing it first. The account's list can say it at the
/// same moment. That neither breaks the pairing nor lets another enrollment through.
#[test]
fn a_held_computer_is_paired_again_by_code_whatever_the_list_says_meanwhile() {
    let c = key(0x0c);
    let list = |rig: &Rig, generation: u64, enrollment: &str| {
        let binding = rig.store().qr_account_binding().unwrap();
        rig.store()
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[(c, &[][..], Some(generation), Some(enrollment), false)],
                1 + generation,
                &[],
                &[(c, "computer 0c")],
                binding.as_deref(),
                &[],
            )
            .unwrap();
        rig.register(c, "macos", r#"["fed-serve"]"#, enrollment);
        rig.store()
            .trust_restore_release_listed(binding.as_deref(), &[c])
            .unwrap()
    };
    type Meanwhile<'a> = &'a dyn Fn(&Rig);
    let nothing: Meanwhile = &|_| {};
    let released: Meanwhile = &|rig| assert_eq!(list(rig, 2, "enrollment"), [c]);
    let rejoined: Meanwhile = &|rig| assert_eq!(list(rig, 2, "another-enrollment"), [c]);
    for (what, meanwhile, granted) in [
        ("nothing", nothing, true),
        ("the list released it", released, true),
        ("it joined the account again", rejoined, false),
    ] {
        let rig = Rig::new(&[c]);
        list(&rig, 1, "enrollment");
        let before = rig.pair_by_code(c, &machine(0xc0), ALL);
        let open = || rig.store().cpair_open(rig.own(), c, now_unix_ms()).unwrap();
        assert_eq!(
            open().unwrap_err(),
            crate::store::CpairOpenRefusal::NotAvailable,
            "a pairing that works stays"
        );
        rig.store().hold_restored_device_for_test(c);
        let window = rig.code_window(c);
        meanwhile(&rig);
        let outcome = rig.code_outcome(&window, &machine(0xc0), ALL);
        let held = rig.store().trust_restore_unconfirmed_keys().unwrap();
        assert!(held.is_empty(), "{what}");
        if granted {
            assert_eq!(outcome, CpairGrantOutcome::Granted, "{what}");
            assert!(rig.paired(c), "{what}");
            assert!(rig.generation(c) > before, "{what}");
        } else {
            assert!(matches!(outcome, CpairGrantOutcome::Refused(_)), "{what}");
            let ended = rig.store().cpair_window(window.id, now_unix_ms()).unwrap();
            assert_eq!(
                ended.unwrap().end_detail.as_deref(),
                Some("device_changed"),
                "{what}"
            );
            assert_eq!(
                rig.store().roster_ceremony_counter(c).unwrap(),
                Some(before as i64),
                "{what}"
            );
        }
    }
}
