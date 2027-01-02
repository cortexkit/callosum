use super::*;
use crate::store::introduce_test_support::{key, machine, Rig};
use std::{cell::Cell, sync::mpsc::channel, time::Duration};

const REQUEST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const LATER: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAY";
const DELAY: u64 = 600_000;

fn ed25519() -> [u8; 32] {
    fed_core::identity::DeviceKeypair::from_secret_bytes(&[1; 65])
        .unwrap()
        .require_cloud_signing_key()
        .unwrap()
        .public_key_bytes()
}

fn list(rig: &Rig, listed: &[(PublicKey, &str, &str)]) {
    let rows = listed
        .iter()
        .map(|(key, ..)| (*key, &[][..], None, None, false))
        .collect::<Vec<_>>();
    let ed = hex::encode(ed25519());
    let keys = listed
        .iter()
        .map(|(key, ..)| (*key, ed.as_str()))
        .collect::<Vec<_>>();
    let binding = rig.store().qr_account_binding().unwrap().unwrap();
    rig.store()
        .rdv_apply_authoritative_registry_snapshot_bound(&rows, 1, &[], &[], Some(&binding), &keys)
        .unwrap();
    for (device, platform, enrollment) in listed {
        rig.register(
            *device,
            platform,
            if *platform == "ios" {
                "[]"
            } else {
                r#"["fed-serve"]"#
            },
            enrollment,
        );
    }
}

fn approval(rig: &Rig, id: u8, peer: PublicKey, byte: u8) -> ComputerApproval {
    ComputerApproval {
        id: [id; 16],
        run: [id; 32],
        account_binding: rig.store().qr_account_binding().unwrap().unwrap(),
        request: Some(REQUEST.into()),
        approver: rig.own(),
        approver_name: "Approver".into(),
        approver_class: ApprovalDeviceClass::Computer,
        source: ApprovalSource::ExchangeApprover,
        effective_after_ms: 0,
        devices: vec![ApprovalDevice {
            key: peer,
            class: ApprovalDeviceClass::Computer,
            ed25519: Some(ed25519()),
            machine_key: Some([0x90; 32]),
            machine_id: Some(machine(byte)),
            name: "Incoming computer".into(),
            enrollment_id: Some(REQUEST.into()),
            replaces: None,
            phone_proof: None,
        }],
    }
}

fn save(rig: &Rig, approval: &ComputerApproval, now: u64) -> SaveApproval {
    rig.store()
        .computer_approval_save(rig.own(), approval, || now, || Some(true))
        .unwrap()
}

fn evaluate(rig: &Rig, now: u64) {
    rig.store()
        .computer_approvals_evaluate(
            rig.own(),
            || now,
            || Some(true),
            |_| Some(()),
            |_| {},
            |_| {},
        )
        .unwrap();
}

fn state(rig: &Rig, id: u8) -> ApprovalState {
    rig.store().computer_approval_state([id; 16]).unwrap()[0].state
}

#[test]
fn computer_add_introduces_only_the_reviewed_pairing_after_the_ten_minutes() {
    let new = key(0x44);
    let named = key(0x22);
    let not_named = key(0x33);
    let rig = Rig::new(&[new, named, not_named]);
    list(
        &rig,
        &[
            (new, "macos", REQUEST),
            (named, "macos", LATER),
            (not_named, "macos", LATER),
        ],
    );
    let generation = rig.pair_by_code(named, &machine(0x22), PairingAllows::default());
    rig.pair_by_code(not_named, &machine(0x33), PairingAllows::default());
    let selected = [(named, generation)];
    let now = now_unix_ms();
    let mut pending = approval(&rig, 1, new, 0x44);
    pending.effective_after_ms = DELAY;
    assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
    evaluate(&rig, now + DELAY - 1);
    let made = || {
        rig.store()
            .introductions_made(now + DELAY)
            .unwrap()
            .into_iter()
            .filter(|made| made.left.key == new || made.right.key == new)
            .collect::<Vec<_>>()
    };
    assert!(!rig
        .store()
        .computer_add_introduce(pending.id, new, &selected, now + DELAY - 1)
        .unwrap());
    assert!(made().is_empty());
    evaluate(&rig, now + DELAY);
    assert!(
        made().is_empty(),
        "the evaluator must not run the pairing-by-code fanout"
    );
    assert_eq!(state(&rig, 1), ApprovalState::Granted);
    assert!(
        rig.store()
            .remote_pair_permission(new)
            .unwrap()
            .unwrap()
            .1
            .computer
    );
    for _ in 0..2 {
        assert!(rig
            .store()
            .computer_add_introduce(pending.id, new, &selected, now + DELAY)
            .unwrap());
        let made = made();
        assert_eq!(made.len(), 1);
        assert!(made[0].added);
        assert!([made[0].left.key, made[0].right.key].contains(&named));
        assert!(![made[0].left.key, made[0].right.key].contains(&not_named));
    }
}

#[test]
fn computers_added_by_either_computer_accept_later_additions() {
    use fed_core::introduce::State;

    let rigs: [_; 5] = std::array::from_fn(|i| {
        let mut rig = Rig::new(&[]);
        let mut secret = [0x20 + i as u8; 65];
        secret[0] = 1;
        rig.fixture.local =
            Arc::new(fed_core::identity::DeviceKeypair::from_secret_bytes(&secret).unwrap());
        rig
    });
    let listed = rigs.each_ref().map(|rig| (rig.own(), "macos", REQUEST));
    for rig in &rigs {
        list(
            rig,
            &listed
                .iter()
                .copied()
                .filter(|row| row.0 != rig.own())
                .collect::<Vec<_>>(),
        );
    }
    let [studio, server, first, second, third] =
        std::array::from_fn(|i| (&rigs[i], 0x20 + i as u8));
    let (main, main_machine) = studio;
    let (other, other_machine) = server;
    main.pair_by_code(
        other.own(),
        &machine(other_machine),
        PairingAllows::default(),
    );
    other.pair_by_code(
        main.own(),
        &machine(main_machine),
        PairingAllows {
            remote_pairing: false,
            introductions: true,
        },
    );

    type Computer<'a> = (&'a Rig, u8);
    let add = |id, from: Computer<'_>, new: Computer<'_>, reviewed: &[Computer<'_>]| {
        let now = now_unix_ms();
        let ((from, from_machine), (new, new_machine)) = (from, new);
        let approver = approval(from, id, new.own(), new_machine);
        let mut joining = approval(new, id, from.own(), from_machine);
        joining.source = ApprovalSource::ExchangeNew;
        joining.approver = from.own();
        joining.devices.extend(
            reviewed
                .iter()
                .map(|(rig, byte)| approval(new, id, rig.own(), *byte).devices.remove(0)),
        );
        save(from, &approver, now);
        save(new, &joining, now);
        assert_eq!(
            new.store()
                .computer_approval_accept(joining.id, || now)
                .unwrap(),
            ApprovalAcceptance::Accepted
        );
        evaluate(from, now);
        evaluate(new, now);

        let reviewed_pairings: Vec<_> = reviewed
            .iter()
            .map(|(rig, _)| (rig.own(), from.generation(rig.own())))
            .collect();
        assert!(from
            .store()
            .computer_add_introduce(approver.id, new.own(), &reviewed_pairings, now)
            .unwrap());
        let made = from.store().introductions_made(now).unwrap();
        for (recipient, _) in reviewed {
            let introduction = made
                .iter()
                .find(|made| {
                    made.sides()
                        .iter()
                        .any(|(side, named)| side.key == recipient.own() && named.key == new.own())
                })
                .unwrap();
            let at = ReceivedId {
                introducer: from.own(),
                generation: recipient.generation(from.own()),
                id: introduction.id,
            };
            assert_eq!(
                recipient.open_with_origin(
                    at,
                    new.own(),
                    &machine(new_machine),
                    introduction.added
                ),
                State::Accepted,
                "the addition must not ask the recipient's person"
            );
            assert_eq!(recipient.commit(at).granted, Some(new.own()));
        }
    };
    add(1, studio, first, &[server]);
    add(2, studio, second, &[first]);
    add(3, first, third, &[studio, server]);
}

fn reopen(rig: &mut Rig) {
    // The store refuses to open a live database twice. Drop the old handle first.
    let placeholder = crate::fixture::Fixture::new();
    drop(std::mem::replace(
        &mut rig.fixture.store,
        Arc::clone(&placeholder.store),
    ));
    rig.fixture.store = Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "qr-test".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: rig.fixture.path.to_string_lossy().into_owned(),
            },
        })
        .unwrap(),
    );
}

fn paired_phone(rig: &Rig, phone: PublicKey) -> u64 {
    rig.store()
        .migrate_profile_verified(&[(phone, true)])
        .unwrap();
    let version = rig
        .store()
        .roster_entry(phone)
        .unwrap()
        .unwrap()
        .roster_version;
    roster_cli_set_class(&rig.fixture.path, phone, version, None, "phone").unwrap();
    let generation = rig
        .store()
        .remote_pair_verified_generation(phone, "phone")
        .unwrap()
        .unwrap();
    set_phone_key(rig, phone, generation, 7);
    generation
}

fn set_phone_key(rig: &Rig, phone: PublicKey, generation: u64, byte: u8) {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let secret = p256::SecretKey::from_slice(&[byte; 32]).unwrap();
    let public = secret.public_key().to_encoded_point(false);
    let id = super::super::consent_key::pairing_id(rig.store().incarnation(), generation);
    rig.sql("INSERT INTO consent_keys (peer_pubkey_hex, pairing_id, public_key, registered_ms)
             VALUES (?1, ?2, ?3, 1) ON CONFLICT(peer_pubkey_hex, pairing_id) DO UPDATE SET public_key = excluded.public_key",
             &[&phone.to_hex(), &id, &public.as_bytes()]);
}

#[test]
fn new_computer_guess_limit_survives_reopen_in_both_windows() {
    use crate::store::NewComputerGuess;

    let mut rig = Rig::new(&[]);
    let now = 1_800_000_000_000;
    for window in 0..3 {
        let at = now + window * 3_600_000;
        let NewComputerGuess::Counted(success) = rig.store().new_computer_count_guess(at).unwrap()
        else {
            panic!("expected a reserved attempt");
        };
        rig.store().new_computer_clear_guess(success).unwrap();
        for _ in 0..10 {
            assert!(matches!(
                rig.store().new_computer_count_guess(at).unwrap(),
                NewComputerGuess::Counted(_)
            ));
        }
        reopen(&mut rig);
        assert_eq!(
            rig.store().new_computer_retry_after(at).unwrap(),
            if window == 2 { 79_200 } else { 3600 }
        );
        assert!(matches!(
            rig.store().new_computer_count_guess(at).unwrap(),
            NewComputerGuess::Limited(_)
        ));
    }
    assert_eq!(
        rig.store()
            .new_computer_retry_after(now + 86_399_999)
            .unwrap(),
        1
    );
    assert_eq!(
        rig.store()
            .new_computer_retry_after(now + 86_400_000)
            .unwrap(),
        0
    );
}

#[test]
fn new_computer_join_waits_for_its_own_enrollment() {
    let peer = key(0x44);
    let rig = Rig::new(&[]);
    let own = rig.own();
    let store = rig.store();
    let ed = hex::encode(ed25519());
    store.record_public_key(own, Some(ed.clone())).unwrap();
    let binding = store.qr_account_binding().unwrap().unwrap();
    let registry = |seq, enrollment| {
        store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[
                    (own, &[][..], None, None, false),
                    (peer, &[][..], None, None, false),
                ],
                seq,
                &[],
                &[],
                Some(&binding),
                &[(peer, ed.as_str())],
                Some(own),
                enrollment,
                None,
                &Default::default(),
            )
            .unwrap();
        rig.register(peer, "macos", r#"["fed-serve"]"#, REQUEST);
    };
    registry(1, None);
    // It was in another account before and its person hasn't said yet whether its work
    // belongs to the new one. That's another question than whom it connects with.
    store
        .set_enrollment_field("outside_shared_permissions", &serde_json::json!(true))
        .unwrap();
    let mut pending = approval(&rig, 1, peer, 0x44);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = peer;
    pending.effective_after_ms = DELAY;
    let material = crate::store::NewComputerJoin {
        account: REQUEST.into(),
        pin: fed_core::rdv::AccountSigningKeyPair::from_seed("key", [7; 32]).pin(),
        machine_key_id: "machine:1".into(),
        machine_public_key: ed.clone(),
        name: "Incoming computer".into(),
        connect_only: false,
    };
    let now = now_unix_ms();
    assert!(matches!(
        store
            .new_computer_save_approval(own, &pending, &material, REQUEST, now)
            .unwrap(),
        SaveApproval::Stored(_)
    ));
    store.computer_approval_accept(pending.id, || now).unwrap();
    let at = now + DELAY;
    evaluate(&rig, at);
    assert_eq!(
        state(&rig, 1),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    assert!(!rig.paired(peer));
    registry(2, Some(LATER));
    evaluate(&rig, at);
    assert_eq!(
        state(&rig, 1),
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert!(!rig.paired(peer));
    // A matching enrollment is the only difference in this decision.
    let next = ComputerApproval {
        id: [2; 16],
        request: Some(LATER.into()),
        ..pending
    };
    assert!(matches!(
        store
            .new_computer_save_approval(own, &next, &material, LATER, now)
            .unwrap(),
        SaveApproval::Stored(_)
    ));
    evaluate(&rig, at);
    assert!(!rig.paired(peer));
    store.computer_approval_accept(next.id, || now).unwrap();
    // Before it joins, it can still have the device list of its former account.
    let belongs_to = |binding: &str| {
        rig.sql(
            "UPDATE computer_approvals SET account_binding = ?1 WHERE approval_id = ?2",
            &[&binding, &hex::encode(next.id)],
        )
    };
    belongs_to("the account that it joins");
    evaluate(&rig, at);
    assert_eq!(
        state(&rig, 2),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    belongs_to(&binding);
    evaluate(&rig, at - 1);
    assert!(!rig.paired(peer));
    evaluate(&rig, at);
    assert!(rig.paired(peer));
    assert_eq!(
        store.computer_approval_accept(next.id, || at).unwrap(),
        ApprovalAcceptance::AlreadyAccepted
    );

    // Added once more. Continue is pressed before the list with the new enrollment is here.
    const LAST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
    let again = ComputerApproval {
        id: [3; 16],
        request: Some(LAST.into()),
        ..next
    };
    assert!(matches!(
        store
            .new_computer_save_approval(own, &again, &material, LAST, now)
            .unwrap(),
        SaveApproval::Stored(_)
    ));
    store.computer_approval_accept(again.id, || now).unwrap();
    evaluate(&rig, at);
    assert_eq!(
        state(&rig, 3),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    registry(3, Some(LAST));
    evaluate(&rig, at);
    assert_eq!(state(&rig, 3), ApprovalState::Granted);
}

/// Both computers of a pairing that is made again would otherwise pause after the goodbye.
#[test]
fn a_computer_that_is_being_added_again_hears_no_goodbye() {
    let peer = key(0x48);
    let rig = Rig::new(&[peer]);
    let store = rig.store();
    list(&rig, &[(peer, "linux", REQUEST)]);
    let now = now_unix_ms();
    rig.pair_by_code(peer, &machine(0x48), PairingAllows::default());
    super::super::pairing_cli::unpair_device_unmarked(store, peer).unwrap();
    assert!(store.may_send_unpaired_goodbye(peer, now).unwrap());
    let pending = approval(&rig, 4, peer, 0x48);
    assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
    assert!(!store.may_send_unpaired_goodbye(peer, now).unwrap());
    let granted = std::cell::RefCell::new(Vec::new());
    store
        .computer_approvals_evaluate(
            rig.own(),
            || now,
            || Some(true),
            |_| Some(()),
            |_| {},
            |device| granted.borrow_mut().push(device),
        )
        .unwrap();
    assert!(rig.paired(peer));
    assert_eq!(*granted.borrow(), [peer]);
}

/// A phone removes a computer on which nobody has pressed Continue yet.
#[test]
fn leaving_the_account_ends_the_approval_that_a_computer_was_added_with() {
    let peer = key(0x47);
    let rig = Rig::new(&[]);
    let (own, store) = (rig.own(), rig.store());
    let mut pending = approval(&rig, 3, peer, 0x47);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = peer;
    let material = crate::store::NewComputerJoin {
        account: LATER.into(),
        pin: fed_core::rdv::AccountSigningKeyPair::from_seed("key", [7; 32]).pin(),
        machine_key_id: "machine:1".into(),
        machine_public_key: "ab".repeat(32),
        name: "Incoming computer".into(),
        connect_only: false,
    };
    let now = now_unix_ms();
    assert!(matches!(
        store
            .new_computer_save_approval(own, &pending, &material, REQUEST, now)
            .unwrap(),
        SaveApproval::Stored(_)
    ));
    let waits = || store.new_computer_saved(None, now).unwrap().is_some();
    store.record_removed_computer(REQUEST, now).unwrap();
    assert!(waits(), "another account says nothing about this approval");
    store.record_removed_computer(LATER, now).unwrap();
    assert!(!waits());
    assert_eq!(
        store.computer_approval_accept(pending.id, || now).unwrap(),
        ApprovalAcceptance::Over
    );
}

fn statement(
    rig: &Rig,
    id: u8,
    peer: PublicKey,
    phone: PublicKey,
    generation: u64,
) -> ComputerApproval {
    ComputerApproval {
        approver: phone,
        approver_class: ApprovalDeviceClass::Phone,
        source: ApprovalSource::Statement {
            approver_generation: generation,
        },
        ..approval(rig, id, peer, 0x44)
    }
}

#[test]
fn acceptance_and_time_are_independent_across_restart_and_clock_rollback() {
    let peer = key(0x44);
    let mut rig = Rig::new(&[]);
    list(&rig, &[(peer, "macos", REQUEST)]);
    let mut pending = approval(&rig, 1, peer, 0x44);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = peer;
    pending.effective_after_ms = DELAY;
    let now = now_unix_ms();
    let at = now + DELAY;
    assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
    evaluate(&rig, now);
    assert_eq!(
        rig.store()
            .computer_approvals_next_effective_ms(now)
            .unwrap(),
        Some(at)
    );
    assert_eq!(
        state(&rig, 1),
        ApprovalState::Waiting(ApprovalReason::Accept)
    );
    reopen(&mut rig);
    evaluate(&rig, at);
    assert_eq!(
        state(&rig, 1),
        ApprovalState::Waiting(ApprovalReason::Accept)
    );
    assert!(!rig.paired(peer));
    for expected in [
        ApprovalAcceptance::Accepted,
        ApprovalAcceptance::AlreadyAccepted,
    ] {
        assert_eq!(
            rig.store()
                .computer_approval_accept(pending.id, || now + 1)
                .unwrap(),
            expected
        );
    }
    evaluate(&rig, at - 1);
    assert_eq!(state(&rig, 1), ApprovalState::Waiting(ApprovalReason::Time));
    let reads = Cell::new(0);
    let clock = || {
        let count = reads.get();
        reads.set(count + 1);
        // Move the wall clock back once the writes are staged, before commit.
        if count < 2 {
            at
        } else {
            at - 1
        }
    };
    rig.store()
        .computer_approvals_evaluate(
            rig.own(),
            clock,
            || Some(true),
            |_| Some(()),
            |_| {},
            |_| {},
        )
        .unwrap();
    assert_eq!(state(&rig, 1), ApprovalState::Waiting(ApprovalReason::Time));
    assert!(!rig.paired(peer));
    evaluate(&rig, at);
    assert_eq!(state(&rig, 1), ApprovalState::Granted);
    assert!(rig.paired(peer));
    assert_eq!(
        rig.store()
            .computer_approval_accept(pending.id, || at)
            .unwrap(),
        ApprovalAcceptance::Over
    );
    let introduced = rig.store().introduced_computers().unwrap();
    assert_eq!(
        introduced[peer.as_bytes()].kind,
        introduce::IntroducerKind::Approval
    );
    assert!(!introduced[peer.as_bytes()].waiting_there);
    assert!(!rig.store().computer_approval_waiting_there(peer).unwrap());
    assert!(rig.store().introduced_machine_unproven(peer).unwrap());
    assert_eq!(
        rig.store()
            .introduced_machine_check(peer, None, at)
            .unwrap(),
        IntroducedMachine::Missing
    );
    assert_eq!(
        rig.store()
            .introduced_machine_check(peer, Some(machine(0x44).as_str()), at)
            .unwrap(),
        IntroducedMachine::Proven
    );
    assert!(!rig.store().introduced_machine_unproven(peer).unwrap());
}

#[test]
fn statements_wait_for_the_computer_in_the_list_and_a_mark_requires_a_person() {
    let (peer, phone) = (key(0x45), key(0x46));
    let mut rig = Rig::new(&[]);
    list(&rig, &[(phone, "ios", LATER)]);
    let generation = paired_phone(&rig, phone);
    let mut pending = statement(&rig, 2, peer, phone, generation);
    pending.effective_after_ms = DELAY;
    let now = now_unix_ms();
    let restricted = statement(&rig, 20, peer, phone, generation);
    assert!(
        matches!(rig.store().computer_approval_save(rig.own(), &restricted, || now, || Some(false)).unwrap(),
        SaveApproval::Stored(rows) if rows[0].state == ApprovalState::Refused(ApprovalReason::Ended))
    );
    with_write_transaction(rig.store(), |tx| {
        introduce::mark_tx(tx, &peer.to_hex(), now)
    })
    .unwrap();
    save(&rig, &pending, now);
    let rows = rig.store().computer_approval_state(pending.id).unwrap();
    assert_eq!(rows[0].expires_ms, now + DELAY + 7 * DAY_MS);
    let notices = rig.store().waiting_notices().unwrap();
    assert_eq!(notices.len(), 1);
    assert!(notices[0]["body"]
        .as_str()
        .or_else(|| notices[0]["title"].as_str())
        .unwrap()
        .ends_with(". It starts to work here in ten minutes."));
    let waiting_notice = &notices[0];
    evaluate(&rig, now);
    assert_eq!(
        state(&rig, 2),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    list(&rig, &[(peer, "macos", REQUEST), (phone, "ios", LATER)]);
    rig.sql(
        "DELETE FROM rdv_registry_approval_keys WHERE peer_pubkey_hex = ?1",
        &[&peer.to_hex()],
    );
    evaluate(&rig, now + 1);
    assert_eq!(
        state(&rig, 2),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    list(&rig, &[(peer, "macos", REQUEST), (phone, "ios", LATER)]);
    evaluate(&rig, now + 1);
    assert_eq!(
        state(&rig, 2),
        ApprovalState::Waiting(ApprovalReason::Person)
    );
    assert!(!rig.paired(peer));
    assert!(rig
        .store()
        .computer_approval_answer(pending.id, peer, true, || now + 1)
        .unwrap());
    set_phone_key(&rig, phone, generation, 8);
    reopen(&mut rig);
    evaluate(&rig, now + DELAY - 1);
    assert_eq!(state(&rig, 2), ApprovalState::Waiting(ApprovalReason::Time));
    assert!(!rig.paired(peer));
    evaluate(&rig, now + DELAY);
    assert_eq!(state(&rig, 2), ApprovalState::Granted);
    let notices = rig.store().waiting_notices().unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0]["key"], waiting_notice["key"]);
    assert_ne!(notices[0]["client_id"], waiting_notice["client_id"]);
    assert!(notices[0]["title"]
        .as_str()
        .unwrap()
        .contains(" works with this computer now, allowed on "));
    assert!(rig.paired(peer));
    assert_eq!(
        rig.store().introduced_computers().unwrap()[peer.as_bytes()].kind,
        introduce::IntroducerKind::Phone
    );
    assert!(rig.store().introduced_computers().unwrap()[peer.as_bytes()].waiting_there);
    assert!(rig.store().computer_approval_waiting_there(peer).unwrap());
    assert_eq!(
        rig.store()
            .introduced_machine_check(peer, Some(machine(0x44).as_str()), now + DELAY)
            .unwrap(),
        IntroducedMachine::Proven
    );
    assert!(!rig.store().computer_approval_waiting_there(peer).unwrap());

    let other = key(0x56);
    let revoked = statement(&rig, 21, other, phone, generation);
    save(&rig, &revoked, now + DELAY + 1);
    rig.sql(
        "DELETE FROM consent_keys WHERE peer_pubkey_hex = ?1",
        &[&phone.to_hex()],
    );
    evaluate(&rig, now + DELAY + 1);
    assert_eq!(
        state(&rig, 21),
        ApprovalState::Refused(ApprovalReason::Ended)
    );
}

#[test]
fn a_statement_after_cancellation_cannot_grant_a_later_enrollment() {
    let (peer, phone) = (key(0x55), key(0x56));
    let rig = Rig::new(&[]);
    let generation = paired_phone(&rig, phone);
    let late = statement(&rig, 13, peer, phone, generation);
    let now = now_unix_ms();
    assert_eq!(
        rig.store()
            .computer_approvals_cancel_request(&late.account_binding, REQUEST, || now)
            .unwrap(),
        0
    );
    save(&rig, &late, now + 1);
    list(&rig, &[(phone, "ios", LATER)]);
    evaluate(&rig, now + 1);
    assert_eq!(
        state(&rig, 13),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    list(&rig, &[(phone, "ios", LATER), (peer, "macos", LATER)]);
    evaluate(&rig, now + 2);
    assert_eq!(
        state(&rig, 13),
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert!(!rig.paired(peer));
}

#[test]
fn unpair_and_grant_serialize_and_a_repeat_cannot_grant_again() {
    // Both operations are due at the same time. Run both orders of the two
    // writer transactions, for both kinds of unpairing.
    for unpair_phone in [false, true] {
        for grant_first in [false, true] {
            let (peer, phone) = (key(0x47), key(0x48));
            let rig = Rig::new(&[]);
            list(&rig, &[(peer, "macos", REQUEST), (phone, "ios", LATER)]);
            let generation = paired_phone(&rig, phone);
            let pending = statement(&rig, 3, peer, phone, generation);
            let now = now_unix_ms();
            save(&rig, &pending, now);
            list(&rig, &[(peer, "macos", REQUEST), (phone, "ios", LATER)]);
            if !unpair_phone && !grant_first {
                // Pending account devices can have a roster row without a pairing.
                rig.sql("INSERT OR IGNORE INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class)
                    VALUES (?1, 'local_pending', 1, 0, 'computer')", &[&peer.to_hex()]);
            }
            let target = if unpair_phone { phone } else { peer };
            std::thread::scope(|scope| {
                let rig = &rig;
                let (writer_locked, wait_for_writer) = channel();
                let (second_started, wait_for_second) = channel();
                let guard = Duration::from_secs(30);
                scope.spawn(move || {
                    wait_for_writer.recv_timeout(guard).unwrap();
                    second_started.send(()).unwrap();
                    if grant_first {
                        rig.unpair(target);
                    } else {
                        evaluate(rig, now);
                    }
                });
                let start_second = || {
                    writer_locked.send(()).unwrap();
                    wait_for_second.recv_timeout(guard).unwrap();
                };
                if grant_first {
                    let first = Cell::new(true);
                    let clock = || {
                        if first.replace(false) {
                            start_second();
                        }
                        now
                    };
                    rig.store()
                        .computer_approvals_evaluate(
                            rig.own(),
                            clock,
                            || Some(true),
                            |_| Some(()),
                            |_| {},
                            |_| {},
                        )
                        .unwrap();
                } else {
                    let mut journal =
                        lock_roster_retirement_journal(rig.store().data_dir()).unwrap();
                    with_hello_pairing_transaction(rig.store(), |tx| {
                        let (outcome, _) = retire_roster_entry_tx(
                            tx,
                            &mut RetirementJournal::new(&mut journal),
                            rig.store().data_dir(),
                            &target.to_hex(),
                            None,
                            false,
                            true,
                        )
                        .unwrap();
                        assert_eq!(outcome, RosterRetirementOutcome::Retired);
                        start_second();
                        Ok(())
                    })
                    .unwrap();
                }
            });
            let expected = if grant_first {
                ApprovalState::Granted
            } else {
                ApprovalState::Refused(ApprovalReason::Ended)
            };
            assert_eq!(state(&rig, 3), expected);
            assert_eq!(rig.paired(peer), grant_first && unpair_phone);
            let SaveApproval::Stored(rows) = save(&rig, &pending, now + DELAY) else {
                panic!("a repeat lost its result");
            };
            assert_eq!(rows[0].state, expected);
            assert_eq!(rows[0].received_ms, now);
            evaluate(&rig, now + DELAY);
            assert_eq!(rig.paired(peer), grant_first && unpair_phone);
        }
    }
}

#[test]
fn replacement_requires_the_named_pairing_and_its_idle_guard() {
    for (names_holder, idle) in [(false, true), (true, false), (true, true)] {
        let (old, peer) = (key(0x49), key(0x4a));
        let rig = Rig::new(&[]);
        list(&rig, &[(old, "macos", LATER), (peer, "macos", REQUEST)]);
        rig.pair_by_code(old, &machine(0x49), PairingAllows::default());
        let mut pending = approval(&rig, 4, peer, 0x49);
        pending.devices[0].replaces = Some(if names_holder { old } else { key(0x4b) });
        let now = now_unix_ms();
        save(&rig, &pending, now);
        let withdrawn = Cell::new(None);
        rig.store()
            .computer_approvals_evaluate(
                rig.own(),
                || now,
                || Some(true),
                |key| {
                    assert_eq!(key, old);
                    idle.then_some(())
                },
                |key| withdrawn.set(Some(key)),
                |_| {},
            )
            .unwrap();
        if names_holder && idle {
            assert_eq!(state(&rig, 4), ApprovalState::Granted);
            assert_eq!(withdrawn.get(), Some(old));
            assert!(!rig.paired(old));
            assert!(rig.paired(peer));
            assert!(rig.marked(old));
        } else {
            assert_eq!(
                state(&rig, 4),
                ApprovalState::Refused(ApprovalReason::MachineAlreadyPaired)
            );
            assert!(rig.paired(old));
            assert!(!rig.paired(peer));
            assert_eq!(withdrawn.get(), None);
        }
    }
    let peer = key(0x4a);
    let rig = Rig::new(&[]);
    list(&rig, &[(peer, "macos", REQUEST)]);
    rig.sql(
        "UPDATE fed_identity SET machine_id = ?1",
        &[&machine(0x49).as_str()],
    );
    let now = now_unix_ms();
    save(&rig, &approval(&rig, 4, peer, 0x49), now);
    evaluate(&rig, now);
    assert_eq!(
        state(&rig, 4),
        ApprovalState::Refused(ApprovalReason::MachineAlreadyPaired)
    );
}

#[test]
fn missing_list_waits_but_removal_reenrollment_and_changed_keys_refuse() {
    let (a, b, c, d) = (key(0x4c), key(0x4d), key(0x4e), key(0x4f));
    let rig = Rig::new(&[]);
    let now = now_unix_ms();
    for (id, peer) in [(5, a), (6, b), (7, c), (8, d)] {
        save(&rig, &approval(&rig, id, peer, id), now);
    }
    rig.sql("DELETE FROM qr_account_snapshot", &[]);
    evaluate(&rig, now);
    for id in 5..=8 {
        assert_eq!(
            state(&rig, id),
            ApprovalState::Waiting(ApprovalReason::Account)
        );
    }
    list(
        &rig,
        &[
            (a, "macos", REQUEST),
            (b, "macos", REQUEST),
            (c, "macos", LATER),
            (d, "macos", REQUEST),
        ],
    );
    rig.left(b, REQUEST, Some(1));
    rig.sql(
        "UPDATE rdv_registry_approval_keys SET ed25519_pubkey_hex = ?2 WHERE peer_pubkey_hex = ?1",
        &[&d.to_hex(), &"11".repeat(32)],
    );
    evaluate(&rig, now);
    assert_eq!(state(&rig, 5), ApprovalState::Granted);
    assert_eq!(
        state(&rig, 6),
        ApprovalState::Refused(ApprovalReason::Removed)
    );
    assert_eq!(
        state(&rig, 7),
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert_eq!(
        state(&rig, 8),
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert!(rig.paired(a));
    for peer in [b, c, d] {
        assert!(!rig.paired(peer));
    }
}

#[test]
fn a_computer_that_left_and_is_added_again_waits_until_the_account_lists_it() {
    let (again, banned) = (key(0x65), key(0x66));
    let rig = Rig::new(&[]);
    let now = now_unix_ms();
    rig.left(again, LATER, Some(1));
    rig.left(banned, LATER, None);
    save(&rig, &approval(&rig, 30, again, 30), now);
    save(&rig, &approval(&rig, 31, banned, 31), now);
    evaluate(&rig, now);
    assert_eq!(
        state(&rig, 30),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    assert_eq!(
        state(&rig, 31),
        ApprovalState::Refused(ApprovalReason::Removed),
        "no later enrollment ends a permanent removal"
    );
    rig.listed_again(again, REQUEST, 2, &hex::encode(ed25519()));
    evaluate(&rig, now + 1);
    assert_eq!(state(&rig, 30), ApprovalState::Granted);
    assert!(rig.paired(again));
    assert!(!rig.paired(banned));
}

#[test]
fn an_old_pairing_doesnt_answer_an_approval_before_the_accounts_list_is_here() {
    let peer = key(0x67);
    let rig = Rig::new(&[]);
    let now = now_unix_ms();
    list(&rig, &[(peer, "macos", LATER)]);
    rig.pair_by_code(peer, &machine(32), PairingAllows::default());
    // This computer was off while the other one left and was added again.
    rig.awaits_account_list();
    save(&rig, &approval(&rig, 32, peer, 32), now);
    evaluate(&rig, now);
    assert_eq!(
        state(&rig, 32),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    rig.left(peer, LATER, Some(1));
    rig.listed_again(peer, REQUEST, 2, &hex::encode(ed25519()));
    assert!(!rig.paired(peer));
    rig.has_account_list();
    evaluate(&rig, now + 1);
    assert_eq!(state(&rig, 32), ApprovalState::Granted);
    assert!(rig.paired(peer));
}

#[test]
fn the_new_computer_pins_membership_at_first_sighting() {
    let (approver, other) = (key(0x61), key(0x62));
    let rig = Rig::new(&[]);
    list(
        &rig,
        &[(approver, "macos", REQUEST), (other, "macos", REQUEST)],
    );
    let mut pending = approval(&rig, 21, approver, 0x61);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = approver;
    pending.effective_after_ms = DELAY;
    pending.devices.push(ApprovalDevice {
        key: other,
        ed25519: None,
        enrollment_id: None,
        machine_id: Some(machine(0x62)),
        ..pending.devices[0].clone()
    });
    let now = now_unix_ms();
    save(&rig, &pending, now);
    assert_eq!(
        rig.store()
            .computer_approval_accept(pending.id, || now)
            .unwrap(),
        ApprovalAcceptance::Accepted
    );
    list(
        &rig,
        &[(approver, "macos", REQUEST), (other, "macos", LATER)],
    );
    evaluate(&rig, now + DELAY);
    let rows = rig.store().computer_approval_state(pending.id).unwrap();
    assert_eq!(rows[0].expires_ms, now + DELAY + DAY_MS);
    assert_eq!(rows[0].state, ApprovalState::Granted);
    assert_eq!(
        rows[1].state,
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert!(rig.paired(approver));
    assert!(!rig.paired(other));
}

#[test]
fn a_store_error_rolls_back_the_grant_and_a_second_approval_does_not_pair_again() {
    let peer = key(0x53);
    let rig = Rig::new(&[]);
    list(&rig, &[(peer, "macos", REQUEST)]);
    let now = now_unix_ms();
    let one = approval(&rig, 9, peer, 0x53);
    save(&rig, &one, now);
    let mut two = approval(&rig, 10, peer, 0x53);
    two.effective_after_ms = DELAY;
    save(&rig, &two, now);
    rig.sql(
        "CREATE TRIGGER reject_approval_grant BEFORE INSERT ON introduced_computers
        BEGIN SELECT RAISE(ABORT, 'injected grant write failure'); END",
        &[],
    );
    let error = rig
        .store()
        .computer_approvals_evaluate(
            rig.own(),
            || now,
            || Some(true),
            |_| Some(()),
            |_| {},
            |_| {},
        )
        .unwrap_err();
    assert!(error.to_string().contains("injected grant write failure"));
    assert_eq!(
        state(&rig, 9),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    assert!(!rig.paired(peer));
    rig.sql("DROP TRIGGER reject_approval_grant", &[]);
    evaluate(&rig, now);
    let generation = rig.generation(peer);
    assert_eq!(state(&rig, 9), ApprovalState::Granted);
    assert_eq!(
        state(&rig, 10),
        ApprovalState::Waiting(ApprovalReason::Time)
    );
    evaluate(&rig, now + DELAY);
    assert_eq!(state(&rig, 10), ApprovalState::Granted);
    assert_eq!(rig.generation(peer), generation);
    assert_eq!(
        rig.store()
            .introduced_machine_check(peer, Some(machine(0x54).as_str()), now)
            .unwrap(),
        IntroducedMachine::Another
    );
    rig.store().end_introduced_pairing(peer).unwrap();
    assert_eq!(
        state(&rig, 9),
        ApprovalState::Refused(ApprovalReason::Changed)
    );
    assert!(!rig.paired(peer));
}

#[test]
fn cancellation_and_retention_keep_repeats_from_resetting_the_decision() {
    let peer = key(0x55);
    let rig = Rig::new(&[]);
    list(&rig, &[(peer, "macos", REQUEST)]);
    let now = now_unix_ms();
    let mut pending = approval(&rig, 11, peer, 0x55);
    pending.effective_after_ms = DELAY;
    let SaveApproval::Stored(first) = save(&rig, &pending, now) else {
        panic!("initial save");
    };
    assert_eq!(save(&rig, &pending, now + 1), SaveApproval::Stored(first));
    let mut changed = pending.clone();
    changed.devices[0].name.push('!');
    assert_eq!(save(&rig, &changed, now + 1), SaveApproval::Changed);
    let second = approval(&rig, 12, peer, 0x55);
    save(&rig, &second, now);
    assert_eq!(rig.store().computer_approval_cancel(second.id).unwrap(), 1);
    let mut another_request = approval(&rig, 14, key(0x56), 0x56);
    another_request.request = Some(LATER.into());
    save(&rig, &another_request, now);
    assert_eq!(
        rig.store()
            .computer_approvals_cancel_request(&pending.account_binding, REQUEST, || now)
            .unwrap(),
        1
    );
    assert_eq!(
        state(&rig, 14),
        ApprovalState::Waiting(ApprovalReason::Account)
    );
    evaluate(&rig, now + DELAY);
    for a in [&pending, &second] {
        let SaveApproval::Stored(rows) = save(&rig, a, now + DELAY) else {
            panic!("cancelled save");
        };
        assert_eq!(
            rows[0].state,
            ApprovalState::Refused(ApprovalReason::Cancelled)
        );
        assert_eq!(rows[0].received_ms, now);
    }
    assert!(!rig.paired(peer));
    let ended = now + 2;
    rig.sql(
        "UPDATE computer_approvals SET ended_ms = ?1",
        &[&sql_integer(ended).unwrap()],
    );
    evaluate(&rig, ended + RETAIN_MS - 1);
    assert_eq!(
        state(&rig, 11),
        ApprovalState::Refused(ApprovalReason::Cancelled)
    );
    evaluate(&rig, ended + RETAIN_MS);
    assert!(rig
        .store()
        .computer_approval_state(pending.id)
        .unwrap()
        .is_empty());
}

#[test]
fn companion_acceptance_matches_the_current_signed_enrollment() {
    let peer = key(0x56);
    let rig = Rig::new(&[]);
    let own = rig.own();
    let store = rig.store();
    let binding = store.qr_account_binding().unwrap().unwrap();
    let current = |request, seq| {
        store
            .rdv_apply_authoritative_registry_snapshot_retaining(
                &[
                    (own, &[][..], None, None, false),
                    (peer, &[][..], None, None, false),
                ],
                seq,
                &[],
                &[],
                Some(&binding),
                &[],
                Some(own),
                Some(request),
                None,
                &Default::default(),
            )
            .unwrap();
    };
    let mut pending = approval(&rig, 13, peer, 0x56);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = peer;
    pending.request = Some(REQUEST.into());
    current(REQUEST, 1);
    assert_eq!(store.companion_acceptance(own).unwrap(), None);
    let now = now_unix_ms();
    assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
    assert_eq!(store.companion_acceptance(own).unwrap(), Some(false));
    assert_eq!(
        store.computer_approval_accept(pending.id, || now).unwrap(),
        ApprovalAcceptance::Accepted
    );
    assert_eq!(store.companion_acceptance(own).unwrap(), Some(true));
    assert_eq!(store.companion_offer(own).unwrap(), Some(true));
    store.companion_refused(own).unwrap();
    assert_eq!(store.companion_offer(own).unwrap(), None);
    assert_eq!(store.companion_acceptance(own).unwrap(), Some(true));
    current(LATER, 2);
    assert_eq!(store.companion_acceptance(own).unwrap(), None);
}

/// Agents and Projects lets a computer vouch for another one's key only if a person
/// confirmed that one. Without it, a computer that was added by code can't read the
/// shared list past the entries of a computer that is switched off.
#[test]
fn a_computer_added_by_code_or_from_a_phone_counts_as_confirmed_by_a_person() {
    let (here, accepted, by_phone) = (key(0x61), key(0x62), key(0x63));
    let (studio, introduced, phone) = (key(0x64), key(0x65), key(0x66));
    let later = key(0x67);
    let rig = Rig::new(&[]);
    list(
        &rig,
        &[
            (here, "macos", REQUEST),
            (accepted, "macos", REQUEST),
            (by_phone, "macos", REQUEST),
            (introduced, "macos", REQUEST),
            (studio, "macos", LATER),
            (phone, "ios", LATER),
            (later, "macos", LATER),
        ],
    );
    let now = now_unix_ms();
    save(&rig, &approval(&rig, 31, here, 0x61), now);

    let mut exchange = approval(&rig, 32, accepted, 0x62);
    exchange.source = ApprovalSource::ExchangeNew;
    exchange.approver = accepted;
    save(&rig, &exchange, now);
    rig.store()
        .computer_approval_accept(exchange.id, || now)
        .unwrap();

    let generation = paired_phone(&rig, phone);
    save(&rig, &statement(&rig, 33, by_phone, phone, generation), now);
    evaluate(&rig, now);

    let received = ReceivedId {
        introducer: studio,
        generation: rig.pair_by_code(
            studio,
            &machine(0x64),
            PairingAllows {
                remote_pairing: true,
                introductions: true,
            },
        ),
        id: [0x34; 16],
    };
    rig.open(received, introduced, &machine(0x65));
    assert_eq!(rig.commit(received).granted, Some(introduced));

    let computers = rig.store().paired_computers(|_| true, None).unwrap().paired;
    let confirmed = |peer: PublicKey| {
        computers
            .iter()
            .find(|computer| computer.key == peer)
            .unwrap_or_else(|| panic!("{} isn't paired", peer.fingerprint()))
            .paired_by_person
    };
    for peer in [here, accepted, by_phone, studio] {
        assert!(confirmed(peer), "{}", peer.fingerprint());
        assert!(
            rig.store()
                .remote_pair_permission(peer)
                .unwrap()
                .unwrap()
                .1
                .computer
        );
    }
    assert!(!confirmed(introduced));
    assert!(rig.store().remote_pair_permission(phone).unwrap().is_none());

    let through_the_computer_approved_by_phone = ReceivedId {
        introducer: by_phone,
        generation: rig.generation(by_phone),
        id: [0x35; 16],
    };
    assert_eq!(
        rig.open_with_origin(
            through_the_computer_approved_by_phone,
            later,
            &machine(0x67),
            true
        ),
        fed_core::introduce::State::Accepted
    );
    assert_eq!(
        rig.commit(through_the_computer_approved_by_phone).granted,
        Some(later)
    );
    assert!(
        rig.store()
            .remote_pair_permission(later)
            .unwrap()
            .unwrap()
            .1
            .computer
    );
}

#[test]
fn accepted_exchange_can_answer_an_introduction_without_another_question() {
    use fed_core::introduce::{State, Waiting};
    for (evaluation_first, marked) in [(false, false), (true, false), (false, true)] {
        let (peer, introducer) = (key(0x56), key(0x57));
        let rig = Rig::new(&[]);
        list(
            &rig,
            &[(peer, "macos", REQUEST), (introducer, "macos", LATER)],
        );
        let generation = rig.pair_by_code(introducer, &machine(0x57), PairingAllows::default());
        let received = ReceivedId {
            introducer,
            generation,
            id: [0x05; 16],
        };
        let mut pending = approval(&rig, 13, peer, 0x56);
        pending.source = ApprovalSource::ExchangeNew;
        pending.approver = peer;
        let now = now_unix_ms();
        save(&rig, &pending, now);
        assert_eq!(
            rig.open(received, peer, &machine(0x56)),
            State::Waiting(Waiting::Account)
        );
        assert_eq!(
            rig.store()
                .computer_approval_accept(pending.id, || now)
                .unwrap(),
            ApprovalAcceptance::Accepted
        );
        if marked {
            // Acceptance clears older marks; this one arrived afterward.
            with_write_transaction(rig.store(), |tx| {
                introduce::mark_tx(tx, &peer.to_hex(), now)
            })
            .unwrap();
        }
        assert_eq!(
            rig.store().introductions_evaluate(now).unwrap(),
            vec![(
                received,
                if marked {
                    State::Waiting(Waiting::Person)
                } else {
                    State::Accepted
                }
            )]
        );
        if marked {
            assert_eq!(
                rig.answer(received, introduce::QuestionAnswer::Yes),
                State::Accepted
            );
        }
        if evaluation_first {
            evaluate(&rig, now);
        }
        assert_eq!(rig.commit(received).state, State::Paired);
        if !evaluation_first {
            evaluate(&rig, now);
        }
        assert!(rig.paired(peer));
        let (_, permission) = rig.store().remote_pair_permission(peer).unwrap().unwrap();
        assert!(permission.app && permission.one_app);
        assert!(!permission.phone && permission.computer);
        assert!(rig
            .store()
            .store
            .with_conn(|conn| {
                conn.query_row(
        "SELECT one_app_without_hold FROM remote_pair_permissions WHERE peer_pubkey_hex = ?1",
        [peer.to_hex()], |row| row.get::<_, bool>(0),
    )
            })
            .unwrap());
    }
}

#[test]
fn the_approving_phone_gets_its_checked_proof_without_a_vault_hold() {
    let phone = key(0x58);
    let rig = Rig::new(&[]);
    list(&rig, &[(phone, "ios", LATER)]);
    let mut pending = approval(&rig, 14, phone, 0x58);
    pending.approver = phone;
    pending.approver_class = ApprovalDeviceClass::Phone;
    pending.source = ApprovalSource::ExchangeNew;
    let attested = AttestedKey {
        public_key: [4; 65],
        counter: 1,
        environment: Environment::Production,
    };
    let device = &mut pending.devices[0];
    device.class = ApprovalDeviceClass::Phone;
    device.machine_key = None;
    device.machine_id = None;
    device.enrollment_id = None;
    device.phone_proof = Some(ApprovalPhoneProof::AppAttest(attested.clone()));
    let now = now_unix_ms();
    assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
    evaluate(&rig, now);
    assert!(rig.store().roster_entry(phone).unwrap().is_none());
    assert_eq!(
        rig.store()
            .computer_approval_accept(pending.id, || now)
            .unwrap(),
        ApprovalAcceptance::Accepted
    );
    evaluate(&rig, now);
    assert_eq!(state(&rig, 14), ApprovalState::Granted);
    assert!(rig
        .store()
        .remote_pair_verified_generation(phone, "phone")
        .unwrap()
        .is_some());
    let (key, counter, held): (Vec<u8>, u32, bool) = rig.store().store.with_conn(|conn| conn.query_row(
        "SELECT attest_public_key, attest_counter, vault_held FROM roster JOIN remote_pair_grants USING(peer_pubkey_hex)
         WHERE peer_pubkey_hex = ?1", [phone.to_hex()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )).unwrap();
    assert_eq!(key, attested.public_key);
    assert_eq!(counter, attested.counter);
    assert!(!held);
}

#[test]
fn save_bounds_each_decision_the_waiting_queue_and_the_retained_rows() {
    let rig = Rig::new(&[]);
    let now = now_unix_ms();
    let mut pending = approval(&rig, 15, key(0x59), 0x59);
    pending.source = ApprovalSource::ExchangeNew;
    pending.approver = pending.devices[0].key;
    for n in 2u8..=52 {
        pending.devices.push(ApprovalDevice {
            key: key(n),
            machine_id: Some(machine(n)),
            ..pending.devices[0].clone()
        });
    }
    assert_eq!(save(&rig, &pending, now), SaveApproval::Invalid);
    pending.devices.pop();
    assert!(valid(&pending, rig.own()));
    pending.devices.pop();
    for n in 15..19 {
        pending.id = [n; 16];
        assert!(
            matches!(save(&rig, &pending, now), SaveApproval::Stored(rows) if rows.len() == 50)
        );
    }
    let extra = approval(&rig, 19, key(0x59), 0x59);
    assert_eq!(save(&rig, &extra, now), SaveApproval::Capacity);
    assert_eq!(
        rig.store().computer_approvals_waiting().unwrap().len(),
        MAX_WAITING
    );
    for n in 15..19 {
        rig.store().computer_approval_cancel([n; 16]).unwrap();
    }
    assert!(matches!(save(&rig, &extra, now), SaveApproval::Stored(_)));
    for n in 20..=55 {
        pending.id = [n; 16];
        if n == 55 {
            assert_eq!(save(&rig, &pending, now), SaveApproval::Capacity);
        } else {
            assert!(matches!(save(&rig, &pending, now), SaveApproval::Stored(_)));
            rig.store().computer_approval_cancel(pending.id).unwrap();
        }
    }
    rig.store().computer_approval_cancel(extra.id).unwrap();
    let mut just_fits = pending.clone();
    just_fits.devices.pop();
    assert!(matches!(save(&rig, &just_fits, now), SaveApproval::Stored(rows) if rows.len() == 49));
    assert_eq!(
        save(&rig, &approval(&rig, 56, key(0x59), 0x59), now),
        SaveApproval::Capacity
    );
}
