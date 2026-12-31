use super::*;

const SET: &str = crate::HUB_SET_OPERATION;
const MACHINE: &str = "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc";
const CHOICE_CHANGED: &str = "hub_choice_changed";
const UNCONFIRMED: &str = "fed_target_unavailable";

type Cases = serde_json::Map<String, Value>;

async fn selection(
    rig: &Rig,
    op: &str,
    params: Value,
    active: bool,
    confirm: impl FnOnce(),
) -> Value {
    rig.holds.recorded.lock().unwrap().clear();
    let mut prompt = None;
    let yes = |question: Question| {
        prompt = Some(question.english().to_owned());
        confirm();
        std::future::ready(Ok(()))
    };
    let outcome = match op {
        MOVE => rig.ask_with_activation(params.clone(), active, yes).await,
        SET => rig.set(params.clone(), active, yes).await,
        _ => unreachable!("{op}"),
    };
    let mut sample = unary_sample(op, params, outcome);
    if let Some(prompt) = prompt {
        sample["prompt"] = json!(prompt);
    }
    let calls = std::mem::take(&mut *rig.holds.recorded.lock().unwrap());
    if !calls.is_empty() {
        sample["agents_and_projects"] = json!(calls);
    }
    if !active {
        sample["activation"] = json!(false);
    }
    sample
}

async fn refused(
    cases: &mut Cases,
    name: &str,
    code: &str,
    sample: impl std::future::Future<Output = Value>,
) {
    record_case(cases, name, sample.await, Some(code));
}

fn to_peer(rig: &Rig, op: &str) -> Value {
    if op == MOVE {
        rig.to_peer()
    } else {
        json!({"fingerprint": rig.peer.fingerprint()})
    }
}

fn to_self(rig: &Rig, op: &str) -> Value {
    if op == MOVE {
        rig.to_self()
    } else {
        json!({"self": true})
    }
}

fn no_question() {
    panic!("the refusal must precede the question")
}

async fn leave_state_cases(op: &str, cases: &mut Cases) {
    let remote = Arc::new(
        DeviceKeypair::from_secret_bytes(&[vec![1], vec![0x54; 32], vec![0xa3; 32]].concat())
            .unwrap(),
    );
    let peer = remote.public();
    let fingerprint = peer.fingerprint();
    let rig = Rig::with_peer("selection-vectors-detached", peer);
    rig.choose(Some(&fingerprint));
    let old_params = to_peer(&rig, op);
    rig.sql("INSERT INTO hub_leave_intent VALUES (1, 'key', 'join', 'fleet', 'hub', 'local', NULL, 'peer', 1, 'setter', 1, 1, NULL)");
    refused(
        cases,
        "leave_abort_outstanding",
        "hub_leave_aborting",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
    rig.store().hub_move_turn.lock().await.leave_commit_unknown = true;
    crate::blocking::fault::arm_panic("main computer move");
    refused(
        cases,
        "leave_commit_unknown",
        "hub_leave_pending",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
    rig.sql("DELETE FROM hub_leave_intent;
        INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
        VALUES (1, '007', 'key', 'reservation', 'local')");
    refused(
        cases,
        "leave_finalize_outstanding",
        "hub_leave_pending",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
    rig.sql("UPDATE hub_detachment SET finalized = 1, request_key = NULL, reservation_id = NULL, own_hub_id = NULL");
    if op == MOVE {
        refused(
            cases,
            "shown_main_stale_after_leave",
            CHOICE_CHANGED,
            selection(&rig, op, old_params, true, no_question),
        )
        .await;
    } else {
        refused(
            cases,
            "clear_while_detached",
            "hub_detached",
            selection(&rig, op, json!({"clear": true}), true, no_question),
        )
        .await;
        refused(
            cases,
            "after_pairing_to_peer_while_detached",
            "fed_hub_confirmation_required",
            selection(
                &rig,
                op,
                json!({"fingerprint": fingerprint, "after_pairing": true}),
                true,
                no_question,
            ),
        )
        .await;
    }
    refused(
        cases,
        "rejoin_in_reader_mode",
        "hub_leave_unavailable",
        selection(&rig, op, to_peer(&rig, op), false, no_question),
    )
    .await;
    refused(
        cases,
        "rejoin_without_session",
        CHOICE_CHANGED,
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;

    let sessions = rig.f.shared.health.hub_sessions();
    let mut slot = None;
    for (name, announcement) in [
        (
            "rejoin_target_detached",
            HelloAnnouncement {
                hub_detached: true,
                ..Default::default()
            },
        ),
        ("rejoin_target_without_choice", HelloAnnouncement::default()),
        (
            "rejoin_target_names_another_computer",
            announces_hub(OTHER, 3, &fingerprint, None),
        ),
    ] {
        let session = announcing_session_with(&rig, remote.clone(), &announcement).await;
        assert!(sessions
            .install(peer, &mut slot, session, || true)
            .is_none());
        refused(
            cases,
            name,
            CHOICE_CHANGED,
            selection(&rig, op, to_peer(&rig, op), true, no_question),
        )
        .await;
        sessions.take(peer, &mut slot).unwrap().task.abort();
    }
    let good = announces_hub(&fingerprint, 3, &fingerprint, None);
    for new_announcement in [
        Some(announces_hub(&fingerprint, 4, &fingerprint, None)),
        None,
    ] {
        let session = announcing_session_with(&rig, remote.clone(), &good).await;
        assert!(sessions
            .install(peer, &mut slot, session, || true)
            .is_none());
        let next = match new_announcement {
            Some(next) => Some(announcing_session_with(&rig, remote.clone(), &next).await),
            None => None,
        };
        let name = if next.is_some() {
            "rejoin_announcement_changed"
        } else {
            "rejoin_announcement_disappeared"
        };
        refused(
            cases,
            name,
            CHOICE_CHANGED,
            selection(&rig, op, to_peer(&rig, op), true, || {
                sessions.take(peer, &mut slot).unwrap().task.abort();
                if let Some(next) = next {
                    assert!(sessions.install(peer, &mut slot, next, || true).is_none());
                }
            }),
        )
        .await;
        if let Some(session) = sessions.take(peer, &mut slot) {
            session.task.abort();
        }
    }
    let session = announcing_session_with(&rig, remote, &good).await;
    assert!(sessions
        .install(peer, &mut slot, session, || true)
        .is_none());
    rig.holds.script(persistent_hold);
    record_case(
        cases,
        "confirmed_rejoin",
        selection(&rig, op, to_peer(&rig, op), true, || {}).await,
        None,
    );
    assert_eq!(rig.choice().unwrap().generation, 3);
    sessions.take(peer, &mut slot).unwrap().task.abort();
}

async fn changed_plan_cases(op: &str, cases: &mut Cases) {
    let rig = Rig::new("selection-vectors-stale");
    rig.choose(Some(OTHER));
    rig.sql(
        "INSERT INTO paired_devices (public_key_hex, name, bind_session)
             SELECT peer_pubkey_hex, 'Studio', 'studio' FROM roster",
    );
    for (name, code, change) in [
        ("choice_changed_while_asking", CHOICE_CHANGED, "UPDATE hub SET generation = generation + 1"),
        ("role_revision_changed_while_asking", CHOICE_CHANGED, "INSERT INTO hub_detachment (singleton, previous_generation, finalized) VALUES (1, '007', 1); DELETE FROM hub_detachment"),
        ("pairing_changed_while_asking", "fed_not_paired", "UPDATE roster SET ceremony_counter = ceremony_counter + 1"),
        ("name_changed_while_asking", UNCONFIRMED, "UPDATE paired_devices SET name = 'Attic'"),
    ] {
        refused(cases, name, code, selection(&rig, op, to_peer(&rig, op), true, || rig.sql(change))).await;
    }
    for (name, machine) in [
        ("machine_became_known_while_asking", MACHINE),
        (
            "machine_changed_while_asking",
            "cccccccccccccccccccccccccccccccc",
        ),
    ] {
        refused(
            cases,
            name,
            UNCONFIRMED,
            selection(&rig, op, to_peer(&rig, op), true, || {
                rig.bind_peer_machine(machine)
            }),
        )
        .await;
    }
    refused(
        cases,
        "machine_became_withheld_while_asking",
        UNCONFIRMED,
        selection(&rig, op, to_peer(&rig, op), true, || {
            let attempt = rig.store().hub_hello_attempt(rig.peer).unwrap();
            rig.store()
                .record_session_facts(
                    rig.peer,
                    attempt.pairing.unwrap(),
                    attempt,
                    &HelloAnnouncement {
                        machine_id: Some(OTHER.into()),
                        ..Default::default()
                    },
                    fed_core::time::now_ms(),
                )
                .unwrap();
        }),
    )
    .await;
    for (own, name, code) in [
        (false, "peer_removed_while_asking", "fed_not_paired"),
        (true, "this_computer_removed_while_asking", "fed_not_ready"),
    ] {
        let target = if own {
            rig.account.local.public()
        } else {
            rig.peer
        };
        let params = if own {
            to_self(&rig, op)
        } else {
            to_peer(&rig, op)
        };
        refused(
            cases,
            name,
            code,
            selection(&rig, op, params, true, || {
                rig.store()
                    .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
                        x25519_pubkey_hex: target.to_hex(),
                        enrollment_id: "old".into(),
                        generation: 1.into(),
                        supersession_generation: None,
                        issued_at_ms: 1.into(),
                    })
                    .unwrap();
            }),
        )
        .await;
    }
    refused(
        cases,
        "target_ineligible_at_lookup",
        "fed_not_paired",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
}

fn begin_previous(rig: &Rig) {
    let plan = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Peer(rig.peer))
        .unwrap();
    assert_eq!(
        rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
        HubMoveWrite::Done
    );
}

async fn admission_cases(op: &str, cases: &mut Cases) {
    let rig = Rig::new("selection-vectors-holds");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    rig.holds.absent.store(true, Ordering::SeqCst);
    refused(
        cases,
        "agents_and_projects_not_running",
        "hub_move_unavailable",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
    rig.holds.absent.store(false, Ordering::SeqCst);
    rig.holds.target_unsupported.store(true, Ordering::SeqCst);
    refused(
        cases,
        "agents_and_projects_without_admission_capability",
        "hub_move_unavailable",
        selection(&rig, op, to_peer(&rig, op), true, no_question),
    )
    .await;
    rig.holds.target_unsupported.store(false, Ordering::SeqCst);

    rig.holds
        .script(|| Err(refusal(Some("join_archived_agents_present"), Value::Null)));
    refused(
        cases,
        "archived_fonsos",
        "join_archived_agents_present",
        selection(&rig, op, to_peer(&rig, op), true, || {}),
    )
    .await;
    refused(
        cases,
        "timed_hold_for_unbound_target",
        UNCONFIRMED,
        selection(&rig, op, to_peer(&rig, op), true, || {}),
    )
    .await;
    *rig.holds.next_error.lock().unwrap() =
        Some(ProviderError::NotSent(Some("target_changed".into())));
    rig.holds.script(|| Err(refusal(None, Value::Null)));
    refused(
        cases,
        "admission_provably_not_sent",
        UNCONFIRMED,
        selection(&rig, op, to_peer(&rig, op), true, || {}),
    )
    .await;
    assert_eq!(
        rig.holds.methods(),
        [
            "hub.admit_move",
            "hub.admit_move",
            "hub.cancel_move",
            "hub.admit_move",
        ],
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());

    begin_previous(&rig);
    rig.holds.script(|| Ok(json!({"cleared": true})));
    refused(
        cases,
        "previous_key_cancellation_unconfirmed",
        UNCONFIRMED,
        selection(&rig, op, to_peer(&rig, op), true, || {}),
    )
    .await;
    assert_eq!(rig.choice(), before);
    assert!(rig.settle().await);

    rig.holds.script(persistent_hold);
    record_case(
        cases,
        "admitted_persistent_selection",
        selection(&rig, op, to_peer(&rig, op), true, || {}).await,
        None,
    );
    let committed = rig.choice();
    rig.holds.script(|| Ok(json!({"result": null})));
    refused(
        cases,
        "previous_notification_unacknowledged",
        UNCONFIRMED,
        selection(&rig, op, to_self(&rig, op), true, || {}),
    )
    .await;
    assert_eq!(rig.choice(), committed);
    assert!(rig.settle().await);
    refused(
        cases,
        "timed_hold_cannot_supersede_null_binding",
        UNCONFIRMED,
        selection(&rig, op, to_self(&rig, op), true, || {}),
    )
    .await;
    assert_eq!(rig.choice(), committed);
}

async fn missing_pin_case(op: &str, cases: &mut Cases) {
    use crate::subc::{scripted_daemon, tests::phone_catalog_script_modules};
    use subc_control::CatalogState;
    use subc_protocol::manifest::CapabilityDeclarations;

    let rig = Rig::new("selection-vectors-no-pin");
    rig.choose(Some(OTHER));
    let mut entry =
        crate::sharing::tests::entry(ENTORHINAL_MODULE, &["hub.admit_move"], None, true);
    entry.state = Some(CatalogState::Running);
    entry.incarnation = None;
    entry.spawn = Some(1);
    entry.capabilities = Some(CapabilityDeclarations {
        provides: vec!["hub-admit-target/v1".into()],
        requires: vec![],
        must_never_reach: vec![],
    });
    let (catalog, server, _, _) =
        phone_catalog_script_modules(vec![(None, 1, vec![entry], Duration::ZERO)]).await;
    let (dispatch, _daemon) =
        scripted_daemon::start_pin_capable("selection-vectors-no-pin", false).await;
    let holds = Arc::new(CatalogHolds { catalog, dispatch });
    let params = to_peer(&rig, op);
    let request = json!({"params": params});
    let active = HubLeaveActivation::for_test(true);
    let unexpected_question = |_| -> std::future::Ready<Result<(), OperatorConfirmError>> {
        panic!("a selection without a provider pin must not ask")
    };
    let outcome = if op == MOVE {
        direct(
            Some((rig.f.runtime.clone(), holds)),
            Some(&Principal::Direct),
            &request,
            active,
            unexpected_question,
        )
        .await
    } else {
        crate::hub::set_with_admission(
            Some(rig.f.runtime.clone()),
            Some(&Principal::Direct),
            &request,
            active,
            Some(holds),
            unexpected_question,
        )
        .await
    };
    record_case(
        cases,
        "agents_and_projects_without_pin",
        unary_sample(op, params, outcome),
        Some("hub_move_unavailable"),
    );
    server.abort();
}

async fn clear_cases(cases: &mut Cases) {
    let rig = Rig::new("selection-vectors-clear");
    rig.choose(Some(OTHER));
    let clear = json!({"clear": true});
    refused(
        cases,
        "clear_without_own_machine",
        "fed_not_ready",
        selection(&rig, SET, clear.clone(), true, no_question),
    )
    .await;
    rig.sql("PRAGMA ignore_check_constraints = ON; UPDATE fed_identity SET machine_id = X'00'");
    refused(
        cases,
        "clear_with_unreadable_own_machine",
        UNCONFIRMED,
        selection(&rig, SET, clear.clone(), true, no_question),
    )
    .await;
    rig.sql(&format!("UPDATE fed_identity SET machine_id = '{MACHINE}'"));
    begin_previous(&rig);
    rig.holds.script(|| Ok(json!({"result": null})));
    refused(
        cases,
        "clear_while_earlier_key_unsettled",
        "hub_move_held",
        selection(&rig, SET, clear.clone(), true, no_question),
    )
    .await;
    assert!(rig.settle().await);

    rig.holds.script(persistent_hold);
    refused(
        cases,
        "clear_admitted_as_persistent",
        "hub_move_held",
        selection(&rig, SET, clear.clone(), true, || {}),
    )
    .await;
    rig.holds.script(|| {
        Err(refusal(
            Some("hub_move_held"),
            json!({"hold_until_ms": HOLD_UNTIL}),
        ))
    });
    refused(
        cases,
        "clear_refused_by_agents_and_projects",
        "hub_move_held",
        selection(&rig, SET, clear.clone(), true, || {}),
    )
    .await;
    assert_eq!(
        cases["clear_refused_by_agents_and_projects"]["error"]["detail"],
        json!({"hold_until_ms": HOLD_UNTIL})
    );
    record_case(
        cases,
        "clear_with_timed_admission",
        selection(&rig, SET, clear.clone(), true, || {}).await,
        None,
    );

    rig.holds.script(persistent_hold);
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.script(|| Ok(json!({"result": null})));
    refused(
        cases,
        "clear_while_previous_notification_unacknowledged",
        "hub_move_held",
        selection(&rig, SET, clear.clone(), true, no_question),
    )
    .await;
    assert!(rig.settle().await);
    refused(
        cases,
        "clear_while_previous_null_binding_remains",
        "hub_move_held",
        selection(&rig, SET, clear, true, no_question),
    )
    .await;
}

#[tokio::test]
async fn hub_selection_vectors_active_and_detached_match_published_samples() {
    for (op, version) in [(MOVE, "hub-move-v2"), (SET, "hub-set-v5")] {
        let mut cases = Cases::new();
        leave_state_cases(op, &mut cases).await;
        changed_plan_cases(op, &mut cases).await;
        admission_cases(op, &mut cases).await;
        missing_pin_case(op, &mut cases).await;
        if op == SET {
            clear_cases(&mut cases).await;
        }
        publish_cases(version, cases);
    }
}
