use super::*;

type Cases = serde_json::Map<String, Value>;
type FinalizeReply = (&'static str, fn() -> Scripted, usize);
const PENDING: &str = "hub_leave_pending";
const ABORTING: &str = "hub_leave_aborting";
const CHANGED: &str = "join_report_changed";
const UNAVAILABLE: &str = "fed_target_unavailable";
const NOT_READY: &str = "hub_not_ready";
const STORE_ERROR: &str = "fed_store_error";
const PROVIDER_REFUSALS: &[&str] = &[
    "no_join_pending",
    "join_not_cancellable",
    "hub_has_other_members",
    CHANGED,
    "hub_move_held",
    "request_key_reused",
    NOT_READY,
];

async fn sample(
    rig: Option<&Rig>,
    services: &Arc<Services>,
    caller: Option<&Principal>,
    active: bool,
    confirm: impl FnOnce(Question) -> Result<(), OperatorConfirmError>,
    commit: Arc<dyn CommitLeave>,
) -> Value {
    let mut prompt = None;
    let params = json!({});
    let outcome = leave::direct(
        rig.map(|rig| rig.f.runtime.clone()),
        caller,
        &json!({"params": params}),
        HubLeaveActivation::for_test(active),
        Some(services.clone()),
        |question| {
            prompt = Some(question.english().to_owned());
            std::future::ready(confirm(question))
        },
        Some(commit),
    )
    .await;
    let mut sample = unary_sample(leave::LEAVE, params, outcome);
    if let Some(prompt) = prompt {
        sample["prompt"] = json!(prompt);
    }
    if !active {
        sample["activation"] = json!(false);
    }
    if caller.is_none() {
        sample["caller"] = Value::Null;
    }
    let mut calls = std::mem::take(&mut *services.calls.lock().unwrap());
    if !calls.is_empty() {
        for call in &mut calls {
            if let Some(key) = call["params"].get_mut("request_key") {
                *key = json!(SAMPLE_KEY);
            }
        }
        sample["provider_calls"] = json!(calls);
    }
    let moves = std::mem::take(&mut *services.moves.recorded.lock().unwrap());
    if !moves.is_empty() {
        sample["earlier_move_calls"] = json!(moves);
    }
    sample
}

async fn run(
    rig: &Rig,
    services: &Arc<Services>,
    confirm: impl FnOnce(Question) -> Result<(), OperatorConfirmError>,
) -> Value {
    sample(
        Some(rig),
        services,
        Some(&Principal::Direct),
        true,
        confirm,
        Arc::new(leave::StoreCommit),
    )
    .await
}

fn yes(_: Question) -> Result<(), OperatorConfirmError> {
    Ok(())
}

fn no_prompt(_: Question) -> Result<(), OperatorConfirmError> {
    panic!("the leave must not ask a question")
}

fn refuse(cases: &mut Cases, name: &str, code: &str, sample: Value) {
    record_case(cases, name, sample, Some(code));
}

async fn preflight_cases(cases: &mut Cases) {
    let rig = joined("leave-vectors-preflight");
    let services = Services::new(&rig);
    let direct = Some(&Principal::Direct);
    let store = rig.store();
    refuse(
        cases,
        "unauthorized_caller",
        "fed_not_authorized",
        sample(
            Some(&rig),
            &services,
            None,
            true,
            no_prompt,
            Arc::new(leave::StoreCommit),
        )
        .await,
    );
    refuse(
        cases,
        "runtime_not_ready",
        "fed_not_ready",
        sample(
            None,
            &services,
            direct,
            true,
            no_prompt,
            Arc::new(leave::StoreCommit),
        )
        .await,
    );
    refuse(
        cases,
        "activation_disabled",
        "hub_leave_unavailable",
        sample(
            Some(&rig),
            &services,
            direct,
            false,
            no_prompt,
            Arc::new(leave::StoreCommit),
        )
        .await,
    );
    for (name, why) in [
        ("question_declined", OperatorConfirmError::Declined),
        (
            "no_prompt_on_this_platform",
            OperatorConfirmError::PresenceUnsupportedPlatform,
        ),
    ] {
        refuse(
            cases,
            name,
            crate::trust_confirmation::REFUSED,
            run(&rig, &services, |_| Err(why)).await,
        );
    }
    for (program, requirement, method) in [
        ("bus", ProviderRequirement::OwnHubRead, "ckbus.own_hub_read"),
        (
            "agents_and_projects",
            ProviderRequirement::Leave,
            "hub.leave_preview",
        ),
    ] {
        for (case, why, code) in [
            ("not_running", ProviderError::Unavailable, NOT_READY),
            (
                "without_compatibility_signal",
                ProviderError::Unsupported,
                "hub_leave_unavailable",
            ),
        ] {
            *services.requirements.lock().unwrap() = Some((requirement, why));
            refuse(
                cases,
                &format!("{program}_{case}"),
                code,
                run(&rig, &services, no_prompt).await,
            );
        }
        for (case, reply, code) in [
            (
                "lost_registration",
                Err(ProviderError::NotSent(Some("target_changed".into()))),
                NOT_READY,
            ),
            ("lost_reply", Err(ProviderError::Unclear(None)), NOT_READY),
            (
                "not_ready_reply",
                Err(provider_refusal("not_ready")),
                NOT_READY,
            ),
            (
                "hub_not_ready_reply",
                Err(provider_refusal(NOT_READY)),
                NOT_READY,
            ),
            ("malformed_reply", Ok(json!({})), UNAVAILABLE),
            (
                "unrecognized_refusal",
                Err(provider_refusal("unrecognized_refusal")),
                UNAVAILABLE,
            ),
            (
                "caller_forbidden",
                Err(provider_refusal("caller_forbidden")),
                UNAVAILABLE,
            ),
        ] {
            services.script(method, reply);
            refuse(
                cases,
                &format!("{program}_{case}"),
                code,
                run(&rig, &services, no_prompt).await,
            );
        }
    }
    for (name, reply, code) in [
        (
            "previous_hub_missing",
            Ok(json!({"own_hub": null})),
            "hub_record_unreadable",
        ),
        (
            "previous_hub_unreadable",
            Err(provider_refusal("hub_record_unreadable")),
            "hub_record_unreadable",
        ),
        (
            "own_hub_generation_wrong_type",
            Ok(own_hub(json!(7))),
            UNAVAILABLE,
        ),
    ] {
        let body = reply.as_ref().ok().cloned();
        services.script("ckbus.own_hub_read", reply);
        let mut captured = run(&rig, &services, no_prompt).await;
        if let Some(body) = body {
            captured["own_hub_reply"] = body;
        }
        refuse(cases, name, code, captured);
    }
    for code in PROVIDER_REFUSALS {
        services.script("hub.leave_preview", Err(provider_refusal(code)));
        refuse(
            cases,
            &format!("preview_{code}"),
            code,
            run(&rig, &services, no_prompt).await,
        );
    }
    for (name, method, reply) in [
        ("bus_not_linked_to_remote", "ckbus.hub_status", no_link()),
        (
            "remote_pin_disagrees_with_bus",
            "ckbus.hub_status",
            own_linked(),
        ),
        (
            "remote_generation_disagrees_with_bus",
            "ckbus.hub_status",
            hub_link(REMOTE, "2"),
        ),
        (
            "remote_pin_disagrees_with_preview",
            "hub.leave_preview",
            json!({"result":{"hub_id":OWN,"installed_hub_id":OWN,"join_id":JOIN,"fleet_id":FLEET}}),
        ),
        (
            "installed_hub_disagrees_with_preview",
            "hub.leave_preview",
            json!({"result":{"hub_id":REMOTE,"installed_hub_id":REMOTE,"join_id":JOIN,"fleet_id":FLEET}}),
        ),
    ] {
        services.script(method, Ok(reply));
        refuse(
            cases,
            name,
            NOT_READY,
            run(&rig, &services, no_prompt).await,
        );
    }
    let status = json!({"linked":false,"state":"not_set_up","hub":null});
    services.script("ckbus.hub_status", Ok(status.clone()));
    let mut captured = run(&rig, &services, no_prompt).await;
    captured["hub_status_reply"] = status;
    refuse(cases, "hub_not_ready_before_question", NOT_READY, captured);
    rig.sql("UPDATE hub SET spki_sha256 = NULL, leaf_port = NULL");
    refuse(
        cases,
        "remote_pin_missing",
        NOT_READY,
        run(&rig, &services, no_prompt).await,
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    rig.choose(Some(&rig.own()));
    refuse(
        cases,
        "no_remote_choice",
        "no_join_pending",
        run(&rig, &services, no_prompt).await,
    );
    rig.sql("ALTER TABLE hub_leave_intent RENAME TO unreadable_leave_intent");
    refuse(
        cases,
        "store_read_failed",
        STORE_ERROR,
        run(&rig, &services, no_prompt).await,
    );
}

async fn unsettled_move_cases(cases: &mut Cases) {
    let rig = joined("leave-vectors-unsettled-move");
    let services = Services::new(&rig);
    let pending = format!("INSERT INTO hub_move_pending (singleton, request_key, target_admission) VALUES (1, '{JOIN}', 1)");
    rig.sql(&pending);
    rig.holds.absent.store(true, Ordering::SeqCst);
    refuse(
        cases,
        "earlier_move_key_unsettled",
        "hub_move_held",
        run(&rig, &services, no_prompt).await,
    );
    rig.holds.absent.store(false, Ordering::SeqCst);
    refuse(
        cases,
        "move_key_unsettled_after_confirmation",
        "hub_move_held",
        run(&rig, &services, |_| {
            rig.sql(&pending);
            rig.holds.absent.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await,
    );
    rig.sql(&format!("DELETE FROM hub_move_pending;
        INSERT INTO hub_move_binding (singleton, request_key, target_fingerprint) VALUES (1, '{JOIN}', '{}')", rig.peer.fingerprint()));
    refuse(
        cases,
        "earlier_move_notification_unacknowledged",
        "hub_move_held",
        run(&rig, &services, no_prompt).await,
    );
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::None
    );
}

async fn intent_and_abort_cases(cases: &mut Cases) {
    let rig = joined("leave-vectors-intent");
    let services = Services::new(&rig);
    let store = rig.store();
    let before = rig.choice();
    rig.sql(
        "CREATE TRIGGER refused_intent BEFORE INSERT ON hub_leave_intent
             BEGIN SELECT RAISE(FAIL, 'refuse intent'); END",
    );
    refuse(
        cases,
        "intent_save_failed",
        STORE_ERROR,
        run(&rig, &services, yes).await,
    );
    rig.sql("DROP TRIGGER refused_intent;
        CREATE TABLE vector_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE vector_child (id INTEGER REFERENCES vector_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER refused_intent AFTER INSERT ON hub_leave_intent
        BEGIN INSERT INTO vector_child VALUES (1); END");
    refuse(
        cases,
        "intent_save_unknown",
        PENDING,
        run(&rig, &services, yes).await,
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    rig.sql("DROP TRIGGER refused_intent");

    for code in PROVIDER_REFUSALS {
        services.script("hub.leave_prepare", Err(provider_refusal(code)));
        let captured = run(&rig, &services, yes).await;
        assert_eq!(
            captured["provider_calls"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["method"],
            "hub.leave_abort"
        );
        refuse(cases, &format!("prepare_{code}"), code, captured);
    }
    for (name, reply) in [
        ("prepare_reply_lost", Err(ProviderError::Unclear(None))),
        (
            "prepare_reply_bare",
            Ok(json!({"reservation_id":RESERVATION,"installed_hub_id":OWN})),
        ),
        (
            "prepare_reply_without_installed_hub",
            Ok(json!({"result":{"reservation_id":RESERVATION}})),
        ),
        (
            "prepare_installed_hub_changed",
            Ok(json!({"result":{"reservation_id":RESERVATION,"installed_hub_id":REMOTE}})),
        ),
    ] {
        services.script("hub.leave_prepare", reply);
        refuse(cases, name, CHANGED, run(&rig, &services, yes).await);
    }
    refuse(
        cases,
        "name_changed_during_confirmation",
        CHANGED,
        run(&rig, &services, |_| {
            rig.sql("UPDATE paired_devices SET name = 'Attic'");
            Ok(())
        })
        .await,
    );
    *services.after_prepare.lock().unwrap() = Some(Box::new({
        let path = rig.account.path.clone();
        move || {
            rusqlite::Connection::open(path)
                .unwrap()
                .execute_batch("UPDATE paired_devices SET name = 'Studio'")
                .unwrap()
        }
    }));
    refuse(
        cases,
        "name_changed_after_prepare",
        CHANGED,
        run(&rig, &services, yes).await,
    );
    services.script("ckbus.own_hub_read", Ok(own_hub(json!("007"))));
    services.script(
        "ckbus.own_hub_read",
        Ok(json!({"own_hub":{"hub_id":REMOTE,"generation":"007"}})),
    );
    refuse(
        cases,
        "own_hub_changed_after_prepare",
        CHANGED,
        run(&rig, &services, yes).await,
    );

    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_not_cancellable")),
    );
    services.script("hub.leave_abort", Err(ProviderError::Unclear(None)));
    refuse(
        cases,
        "abort_reply_lost",
        ABORTING,
        run(&rig, &services, yes).await,
    );
    assert!(matches!(
        store.hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(_)
    ));
    refuse(
        cases,
        "outstanding_abort_retry",
        ABORTING,
        run(&rig, &services, no_prompt).await,
    );
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);

    rig.sql(
        "CREATE TRIGGER refuse_forget BEFORE DELETE ON hub_leave_intent
             BEGIN SELECT RAISE(FAIL, 'could not forget'); END",
    );
    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_not_cancellable")),
    );
    refuse(
        cases,
        "abort_acknowledged_but_intent_removal_failed",
        ABORTING,
        run(&rig, &services, yes).await,
    );
    rig.sql("DROP TRIGGER refuse_forget");
    assert_eq!(error(ask(&rig, &services, no_question).await).0, ABORTING);
    services.take_calls(&["hub.leave_abort"]);
    rig.sql(
        "CREATE TRIGGER lose_forget_result AFTER DELETE ON hub_leave_intent
             BEGIN SELECT RAISE(FAIL, 'forget result lost'); END",
    );
    services.script(
        "hub.leave_prepare",
        Err(provider_refusal("join_not_cancellable")),
    );
    refuse(
        cases,
        "abort_acknowledged_reread_proves_removal",
        "join_not_cancellable",
        run(&rig, &services, yes).await,
    );
    rig.sql("DROP TRIGGER lose_forget_result");
    assert_eq!(store.hub_leave_status().unwrap(), HubLeaveStatus::None);
    assert_eq!(rig.choice(), before);
}

async fn failed_commit_cases(cases: &mut Cases) {
    let rig = joined("leave-vectors-commit");
    let services = Services::new(&rig);
    let before = rig.choice();
    rig.sql(
        "CREATE TRIGGER refuse_commit BEFORE INSERT ON hub_detachment
             BEGIN SELECT RAISE(FAIL, 'fail before COMMIT'); END",
    );
    refuse(
        cases,
        "commit_definitely_failed",
        STORE_ERROR,
        run(&rig, &services, yes).await,
    );
    rig.sql("DROP TRIGGER refuse_commit;
        CREATE TABLE vector_parent (id INTEGER PRIMARY KEY);
        CREATE TABLE vector_child (id INTEGER REFERENCES vector_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER refuse_commit AFTER INSERT ON hub_detachment
        BEGIN INSERT INTO vector_child VALUES (1); END");
    let uncertain_commit: Arc<dyn CommitLeave> = Arc::new(CommitFn({
        let path = rig.account.path.clone();
        move |_: &FedStore, prepared: &PreparedLeave, generation: &str| {
            write_test_detachment(&path, prepared, generation)
        }
    }));
    refuse(
        cases,
        "commit_reread_proves_rollback",
        STORE_ERROR,
        sample(
            Some(&rig),
            &services,
            Some(&Principal::Direct),
            true,
            yes,
            uncertain_commit.clone(),
        )
        .await,
    );
    *services.after_prepare.lock().unwrap() = Some(Box::new(|| {
        crate::blocking::fault::arm_panic("read main computer leave status");
    }));
    refuse(
        cases,
        "commit_result_unknown_and_reread_unavailable",
        PENDING,
        sample(
            Some(&rig),
            &services,
            Some(&Principal::Direct),
            true,
            yes,
            uncertain_commit,
        )
        .await,
    );
    assert!(matches!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Intent(_)
    ));
    assert_eq!(rig.choice(), before);
}

fn read_sample(resume: bool, outcome: HandlerOutcome) -> Value {
    unary_sample(
        "callosum.hub_read",
        bus_params(resume)["params"].clone(),
        outcome,
    )
}

async fn detached_hello(rig: &Rig) -> Value {
    use crate::runtime::{peer_defaults::clone_profile_peer, SessionPreparation};
    let admission = rig.f.runtime.peers.lock().unwrap()[&rig.peer]
        .admission
        .clone();
    let shared = rig.f.shared.clone();
    let peer = Arc::new(clone_profile_peer(&shared.profile.peers[0]));
    let preparation = SessionPreparation {
        shared,
        peer,
        admission,
        execution_budget: crate::forwarder::ExecutionBudget::new(8),
        share_slot: Arc::default(),
        before_hello: Arc::default(),
    };
    let hello = preparation.local_announcement().await.unwrap().unwrap();
    let params = HelloParams {
        max_subscriptions: 10,
        max_body_bytes: 4096,
        max_in_flight: 8,
        keepalive_interval_ms: 60_000,
        incarnation: "653f590a-836a-4a2d-90dc-e841801b0c39".into(),
        ledger_epoch: "ledger-example".into(),
        device_name: "Workshop".into(),
        features: vec![],
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let mut header: Value = serde_json::from_slice(&fed_core::session::encode_hello(
        &params,
        &hello.announcement,
    ))
    .unwrap();
    assert_eq!(header["hub_detached"], true);
    assert!(header.get("hub").is_none());
    // Not about the main computer, and newer than these samples.
    header.as_object_mut().unwrap().remove("lets_you_add");
    json!({"frame": "hello", "header": header})
}

async fn finalization_cases(cases: &mut Cases) {
    let rig = joined("leave-vectors-finalize");
    publish_bus(&rig, Some(1));
    let services = Services::new(&rig);
    let retries = crate::runtime::hub::HUB_PIN_FAST_RETRIES.len() + 1;

    script_finalize_bus(&services, json!({"own_hub":null}), None);
    refuse(
        cases,
        "committed_but_installed_hub_missing",
        PENDING,
        run(&rig, &services, yes).await,
    );
    assert!(matches!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Pending { .. }
    ));
    services.script("ckbus.hub_status", Ok(own_linked()));
    services.script(
        "hub.leave_finalize",
        Err(provider_refusal("caller_forbidden")),
    );
    refuse(
        cases,
        "finalize_caller_forbidden",
        PENDING,
        run(&rig, &services, no_prompt).await,
    );
    refuse(
        cases,
        "pending_read_without_opt_in",
        "fed_not_ready",
        read_sample(false, bus_read(&rig, false).await),
    );
    let pending = read_sample(true, bus_read(&rig, true).await);
    assert_eq!(pending["reply"]["hub"]["resume_hub_id"], OWN);
    assert_eq!(pending["reply"]["hub"]["generation"], "007");
    record_case(cases, "pending_self_without_pin", pending, None);
    rig.sql(&format!(
        "INSERT INTO hub_local_pin VALUES (1, '{OWN}', 4321)"
    ));
    let pending = read_sample(true, bus_read(&rig, true).await);
    assert_eq!(pending["reply"]["hub"]["spki_sha256"], OWN);
    record_case(cases, "pending_self_with_pin", pending, None);
    record_case(cases, "detached_hello", detached_hello(&rig).await, None);

    publish_bus(&rig, Some(2));
    refuse(
        cases,
        "pending_read_waits_for_current_bus_proof",
        "fed_not_ready",
        read_sample(true, bus_read(&rig, true).await),
    );
    services.script(
        "ckbus.own_hub_read",
        Ok(json!({"own_hub":{"hub_id":REMOTE,"generation":"007"}})),
    );
    refuse(
        cases,
        "installed_hub_changed_after_commit",
        PENDING,
        run(&rig, &services, no_prompt).await,
    );

    for (name, reason) in [
        ("bus_unsupported_after_commit", ProviderError::Unsupported),
        ("bus_absent_after_commit", ProviderError::Unavailable),
    ] {
        *services.requirements.lock().unwrap() = Some((ProviderRequirement::OwnHubRead, reason));
        refuse(cases, name, PENDING, run(&rig, &services, no_prompt).await);
    }
    for (name, code) in [
        (
            "bus_record_unreadable_after_commit",
            "hub_record_unreadable",
        ),
        ("bus_caller_forbidden_after_commit", "caller_forbidden"),
        ("bus_other_refusal_after_commit", "unexpected"),
    ] {
        services.script("ckbus.own_hub_read", Err(provider_refusal(code)));
        refuse(cases, name, PENDING, run(&rig, &services, no_prompt).await);
    }

    for (name, text) in [
        (
            "bus_unlinked_with_safe_setup_error",
            "The hub is still warming up.",
        ),
        (
            "bus_unlinked_with_unsafe_setup_error",
            "Private first line.\nPrivate second line.",
        ),
    ] {
        let mut status = no_link();
        status["hub_setup_error"] = json!(text);
        for _ in 0..retries {
            services.script("ckbus.hub_status", Ok(status.clone()));
        }
        let mut captured = run(&rig, &services, no_prompt).await;
        captured["hub_status_reply"] = status;
        if text.contains('\n') {
            assert!(captured["error"].get("detail").is_none());
        } else {
            assert_eq!(captured["error"]["detail"]["hub_setup_error"], text);
        }
        refuse(cases, name, PENDING, captured);
    }

    let finalize_replies: [FinalizeReply; 7] = [
        (
            "finalize_other_refusal",
            || Err(provider_refusal("unrecognized_refusal")),
            1,
        ),
        (
            "finalize_not_ready",
            || Err(provider_refusal("not_ready")),
            retries,
        ),
        (
            "finalize_hub_not_ready",
            || Err(provider_refusal(NOT_READY)),
            retries,
        ),
        (
            "finalize_move_held",
            || Err(provider_refusal("hub_move_held")),
            retries,
        ),
        (
            "finalize_reply_lost",
            || Err(ProviderError::Unclear(None)),
            retries,
        ),
        (
            "finalize_target_changed",
            || Err(ProviderError::NotSent(Some("target_changed".into()))),
            retries,
        ),
        ("finalize_reply_malformed", || Ok(json!({})), retries),
    ];
    for (name, reply, attempts) in finalize_replies {
        for _ in 0..attempts {
            services.script("ckbus.hub_status", Ok(own_linked()));
            services.script("hub.leave_finalize", reply());
        }
        refuse(cases, name, PENDING, run(&rig, &services, no_prompt).await);
        assert!(services.scripts.lock().unwrap().is_empty());
    }
    for (name, absent) in [
        ("agents_and_projects_absent_after_commit", true),
        ("agents_and_projects_unsupported_after_commit", false),
    ] {
        rig.holds.absent.store(absent, Ordering::SeqCst);
        if !absent {
            *services.requirements.lock().unwrap() =
                Some((ProviderRequirement::Leave, ProviderError::Unsupported));
        }
        for _ in 0..if absent { retries } else { 1 } {
            services.script("ckbus.hub_status", Ok(own_linked()));
        }
        refuse(cases, name, PENDING, run(&rig, &services, no_prompt).await);
    }

    rig.sql(
        "CREATE TRIGGER refuse_finalize BEFORE UPDATE OF finalized ON hub_detachment
             BEGIN SELECT RAISE(FAIL, 'refuse finalization'); END",
    );
    for _ in 0..retries {
        services.script("ckbus.hub_status", Ok(own_linked()));
    }
    refuse(
        cases,
        "finalization_save_failed",
        PENDING,
        run(&rig, &services, no_prompt).await,
    );
    for _ in 0..retries {
        services.script("ckbus.hub_status", Ok(own_linked()));
    }
    crate::blocking::fault::arm_panic("save main computer leave finalization");
    refuse(
        cases,
        "finalization_save_unknown_still_pending",
        PENDING,
        run(&rig, &services, no_prompt).await,
    );
    rig.sql("DROP TRIGGER refuse_finalize");
    services.script("ckbus.hub_status", Ok(own_linked()));
    record_case(
        cases,
        "finalization_acknowledged_and_saved",
        run(&rig, &services, no_prompt).await,
        None,
    );
    record_case(
        cases,
        "already_finalized",
        run(&rig, &services, no_prompt).await,
        None,
    );
    assert!(matches!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Finalized { .. }
    ));
    let finalized = read_sample(true, bus_read(&rig, true).await);
    assert!(finalized["reply"]["hub"].get("resume_hub_id").is_none());
    assert_eq!(finalized["reply"]["hub"]["spki_sha256"], OWN);
    record_case(cases, "finalized_self_with_pin", finalized, None);
    rig.sql("DELETE FROM hub_local_pin");
    record_case(
        cases,
        "finalized_self_without_pin",
        read_sample(true, bus_read(&rig, true).await),
        None,
    );
}

async fn unreachable_target_case(cases: &mut Cases) {
    let rig = joined("leave-vectors-unreachable-target");
    publish_bus(&rig, Some(1));
    let services = Services::new(&rig);
    let (status, preview) = script_unreachable_target(&services);
    services.script("ckbus.hub_status", Ok(own_linked()));
    let mut captured = run(&rig, &services, yes).await;
    captured["hub_status_reply"] = status;
    captured["leave_preview_reply"] = preview;
    assert_eq!(
        rig.store().hub_leave_status().unwrap(),
        HubLeaveStatus::Finalized { role_revision: 1 }
    );
    record_case(cases, "target_unreachable_without_fleet_id", captured, None);
}

#[tokio::test(start_paused = true)]
async fn hub_leave_vectors_production_matches_published_samples() {
    let mut cases = Cases::new();
    preflight_cases(&mut cases).await;
    unsettled_move_cases(&mut cases).await;
    intent_and_abort_cases(&mut cases).await;
    failed_commit_cases(&mut cases).await;
    finalization_cases(&mut cases).await;
    unreachable_target_case(&mut cases).await;
    publish_cases("hub-leave-v1", cases);
}
