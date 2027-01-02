use super::*;

const PHONE_ONLY: &[&str] = &[
    "callosum.computer_page_read",
    "callosum.computer_page_watch",
    "callosum.phone_rename",
    "callosum.phone_introduce",
    "callosum.phone_unpair",
    "callosum.phone_leave",
];

#[test]
fn introduction_question_is_local_and_not_a_declared_confirmation() {
    let question = fed_module::remote_pair_runtime::introduction_question::OPERATION;
    let manifest = serde_json::to_value(local_manifest("callosum")).unwrap();
    for list in ["confirm_operations", "routine_operations"] {
        assert!(
            manifest[list]
                .as_array()
                .is_none_or(|ops| !ops.contains(&serde_json::json!(question))),
            "{list}"
        );
    }
    assert!(manifest["confirm_operations"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(
            fed_module::remote_pair_runtime::introduce::ASK_OPERATION
        )));
    assert!(
        !manifest["provider_declarations"]["callosum"]["phone_operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["name"] == question)
    );
}

#[tokio::test]
async fn phone_management_is_unknown_to_local_callers() {
    use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

    let root = temp_dir("phone-management-local-refusal");
    let handler = test_handler();
    *handler.state.store.lock().unwrap() =
        Some(Arc::new(FedStore::open(&descriptor(&root)).unwrap()));
    handler.state.health.clear_identity_error();
    let state = handler.state;
    let mut module = ModuleHarness::start(
        move |_| FedModuleHandler {
            state: Arc::clone(&state),
        },
        vec![],
    )
    .await;
    for (channel, principal) in [
        (1, Principal::Direct),
        (
            2,
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
        ),
        (
            3,
            Principal::Reserved {
                module_id: "callosum".into(),
            },
        ),
    ] {
        let is_callosum =
            matches!(&principal, Principal::Reserved { module_id } if module_id == "callosum");
        let route = module
            .bind_route(
                RouteBindRequest::new(
                    RouteHandle::detached(channel, 1),
                    RouteTarget::ManagementSurface {
                        module_id: "callosum".into(),
                    },
                    BindIdentity::new("test", "phone-management-local-refusal"),
                )
                .with_principal(principal),
            )
            .await;
        for operation in PHONE_ONLY {
            let request = serde_json::json!({"method": operation, "params": {}});
            let corr = module
                .send_request(route, serde_json::to_vec(&request).unwrap())
                .await;
            let reply =
                tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
                    .await
                    .unwrap();
            assert_eq!(reply.header.ty, FrameType::Error, "{operation}");
            let reply: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(reply["code"], "fed_bad_request", "{operation}: {reply}");
            assert_eq!(
                reply["message"],
                format!("unknown management method '{operation}'")
            );
        }
        let question = fed_module::remote_pair_runtime::introduction_question::OPERATION;
        let corr = module
            .send_request(
                route,
                serde_json::to_vec(&serde_json::json!({"method": question, "params": {}})).unwrap(),
            )
            .await;
        let reply = tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
            .await
            .unwrap();
        assert_eq!(reply.header.ty, FrameType::Error, "{question}");
        let reply: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            reply["code"],
            if is_callosum {
                "fed_bad_request"
            } else {
                "fed_not_authorized"
            }
        );
    }
    module.shutdown().await;
    drop(module);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn hub_leave_dispatch_checks_the_caller_and_exact_params_before_runtime() {
    use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

    let handler = test_handler();
    let state = Arc::clone(&handler.state);
    let mut module = ModuleHarness::start(|_| handler, vec![]).await;
    let callers = [
        Some(Principal::Direct),
        Some(Principal::Reserved {
            module_id: "ckbus".into(),
        }),
        Some(Principal::Unverified),
        None,
    ];
    let bind = |channel, principal| {
        let request = RouteBindRequest::new(
            RouteHandle::detached(channel, 1),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "hub-leave"),
        );
        match principal {
            Some(principal) => request.with_principal(principal),
            None => request,
        }
    };
    let root = temp_dir("hub-leave-local-dispatch");
    for store_ready in [false, true] {
        if store_ready {
            *state.store.lock().unwrap() =
                Some(Arc::new(FedStore::open(&descriptor(&root)).unwrap()));
            state.health.clear_identity_error();
        }
        for (index, caller) in callers.iter().enumerate() {
            let channel = 1 + index as u16 + if store_ready { callers.len() as u16 } else { 0 };
            let route = module.bind_route(bind(channel, caller.clone())).await;
            for (params, valid) in [
                (Some(serde_json::json!({})), true),
                (Some(serde_json::json!({"resume_hub":true})), false),
                (Some(serde_json::json!(null)), false),
                (Some(serde_json::json!([])), false),
                (None, false),
            ] {
                let mut request =
                    serde_json::json!({"method":"callosum.hub_leave", "principal":"direct"});
                if let Some(params) = params {
                    request["params"] = params;
                }
                let corr = module
                    .send_request(route, serde_json::to_vec(&request).unwrap())
                    .await;
                let reply =
                    tokio::time::timeout(Duration::from_secs(30), module.read_reply(route, corr))
                        .await
                        .expect("management reply within 30 s");
                assert_eq!(reply.header.ty, FrameType::Error);
                let body: Value = serde_json::from_slice(&reply.body).unwrap();
                let expected = match (caller, valid) {
                    (Some(Principal::Direct), true) => "fed_not_ready",
                    (Some(Principal::Direct), false) => "fed_bad_request",
                    _ => "fed_not_authorized",
                };
                assert_eq!(body["code"], expected, "{request}: {body}");
                assert!(body.get("detail").is_none(), "{body}");
            }
        }
    }
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
    drop(state);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn push_device_read_requires_prefrontal_before_worker_access() {
    let target = "ab".repeat(32);
    let value: Value = serde_json::from_slice(&push_device_read_request(&target)).unwrap();
    let direct = subc_protocol::Principal::Direct;
    let other = subc_protocol::Principal::Reserved {
        module_id: "another-local-module".into(),
    };

    for caller in [None, Some(&direct), Some(&other)] {
        let outcome = handle_local_push_device_read_value(None, caller, &value).await;
        assert!(
            matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == "fed_not_authorized"),
            "non-prefrontal caller reached the push worker: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn push_device_reply_rejects_body_over_64_kib_and_accepts_the_limit() {
    const REPLY_LIMIT: usize = 64 * 1024;
    let target = "ab".repeat(32);

    let root = temp_dir("push-device-reply-cap");
    let mut oversized = br#"{"state":"no_route"}"#.to_vec();
    oversized.resize(REPLY_LIMIT + 1, b' ');
    let (url, task) = push_device_stub("200 OK", oversized).await;
    let reader = test_push_device_reader(&url, &root);
    let error = reader.read(&target).await.unwrap_err();
    assert!(
        error.contains("65536-byte limit"),
        "oversized worker reply was not rejected by the body cap: {error}"
    );
    task.await.unwrap();
    drop(reader);
    std::fs::remove_dir_all(&root).ok();

    let root = temp_dir("push-device-reply-cap-boundary");
    let mut at_limit = br#"{"state":"no_route"}"#.to_vec();
    at_limit.resize(REPLY_LIMIT, b' ');
    let (url, task) = push_device_stub("200 OK", at_limit.clone()).await;
    let reader = test_push_device_reader(&url, &root);
    assert_eq!(reader.read(&target).await.unwrap(), at_limit);
    task.await.unwrap();
    drop(reader);
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn every_management_arm_has_a_caller_policy_and_a_documented_federation_rule() {
    const DELIBERATELY_OPEN: &[&str] = &[
        "\"fed.effect_status\"",
        "IDENTITY_READ_OPERATION",
        "ACCOUNT_READ_OPERATION",
        "PEER_KEYS_READ_OPERATION",
        "PEER_KEYS_WATCH_OPERATION",
    ];
    const OPERATION_POLICY: &[(&str, &str)] = &[
        ("fed.effect_status", "any local caller"),
        ("callosum.identity_read", "any local caller"),
        (
            "callosum.computers_read",
            "reserved:cingulate, reserved:cerebellum, reserved:claustrum, reserved:plexus, reserved:entorhinal, reserved:engram or direct caller",
        ),
        ("callosum.device_names", "reserved:cingulate"),
        ("callosum.account_read", "any local caller"),
        ("callosum.account_devices_read", "direct caller"),
        ("callosum.computer_add_open", "direct caller"),
        ("callosum.computer_add_confirm", "direct caller"),
        ("callosum.computer_add_decline", "direct caller"),
        ("callosum.computer_add_read", "direct caller"),
        ("callosum.computer_add_watch", "direct caller"),
        ("callosum.computer_add_take_back", "direct caller"),
        (
            "callosum.fleet_keybook_read",
            "nonce-verified `fleet-guard/v1` module, reserved:cingulate or reserved:entorhinal",
        ),
        (
            "callosum.fleet_keybook_watch",
            "nonce-verified `fleet-guard/v1` module, reserved:cingulate or reserved:entorhinal",
        ),
        (
            "callosum.fleet_result_report",
            "nonce-verified `fleet-guard/v1` module",
        ),
        (
            "callosum.fleet_revoke_sign",
            "nonce-verified `fleet-guard/v1` module",
        ),
        (
            "callosum.fleet_deny_sign",
            "nonce-verified `fleet-guard/v1` module",
        ),
        (
            "callosum.fleet_resync",
            "nonce-verified `fleet-guard/v1` module",
        ),
        (
            "callosum.fleet_record_status",
            "nonce-verified `fleet-guard/v1` module, reserved:cingulate or direct caller",
        ),
        (
            "callosum.fleet_record_status_watch",
            "nonce-verified `fleet-guard/v1` module, reserved:cingulate or direct caller",
        ),
        ("callosum.fleet_computers_read", "direct caller"),
        (
            "callosum.permission_recovery_status",
            "reserved:entorhinal or direct caller",
        ),
        ("callosum.permission_recovery_hold", "registered reserved:entorhinal"),
        ("callosum.permission_recovery_start", "registered reserved:entorhinal"),
        ("callosum.permission_recovery_preview", "direct caller"),
        ("callosum.permission_recovery_override", "direct caller"),
        ("callosum.account_pin_read", "reserved:ckbus"),
        ("callosum.hub_read", "reserved:ckbus"),
        ("callosum.hub_watch", "reserved:ckbus"),
        ("callosum.hub_set", "direct caller"),
        ("callosum.hub_move_read", "direct caller"),
        ("callosum.hub_move", "direct caller"),
        ("callosum.hub_leave", "direct caller"),
        ("callosum.leaf_bridge_open", "reserved:ckbus"),
        ("callosum.peer_keys_read", "any local caller"),
        ("callosum.peer_keys_watch", "any local caller"),
        ("callosum.device_approvals_read", "direct caller"),
        ("callosum.device_approvals_watch", "direct caller"),
        ("callosum.device_approval_answer", "direct caller"),
        ("callosum.enroll", "direct caller"),
        ("callosum.login", "direct caller"),
        ("callosum.rename", "direct caller"),
        ("callosum.self_removal_preview", "direct caller"),
        ("callosum.device_remove", "direct caller"),
        ("callosum.device_removal_cancel", "direct caller"),
        ("callosum.device_removal_other_start", "operator-app stamp"),
        ("callosum.device_removal_other_state", "operator-app stamp"),
        ("callosum.device_removal_other_confirm", "operator-app stamp"),
        ("callosum.device_removal_other_cancel", "operator-app stamp"),
        ("callosum.withdraw", "direct caller"),
        ("callosum.join_material", "direct caller"),
        ("callosum.join_proofs", "direct caller"),
        ("callosum.join_adopt", "direct caller"),
        ("callosum.join_enroll", "direct caller"),
        ("callosum.join_status", "direct caller"),
        ("callosum.join_copy", "direct caller"),
        ("callosum.join_cancel", "direct caller"),
        ("callosum.join_accept_new_key", "direct caller"),
        ("callosum.join_new_start", "direct caller"),
        ("callosum.join_new_code", "direct caller"),
        ("callosum.join_new_message", "direct caller"),
        ("callosum.join_new_approval", "direct caller"),
        ("callosum.join_new_accept", "direct caller"),
        ("callosum.join_new_stop", "direct caller"),
        ("callosum.join_leave", "direct caller"),
        ("callosum.devices_read", "direct caller"),
        ("callosum.devices_watch", "direct caller"),
        ("callosum.sharing_set", "direct caller"),
        ("callosum.roster_set_class", "direct caller"),
        ("callosum.peer_set_profile", "direct caller"),
        ("callosum.remote_pair_set_profile", "direct caller"),
        ("callosum.expose_edit", "direct caller"),
        ("callosum.device_access_read", "direct caller"),
        ("callosum.device_access_watch", "direct caller"),
        ("callosum.device_access_preview", "direct caller"),
        ("callosum.device_access_save", "direct caller"),
        ("callosum.device_access_reset", "direct caller"),
        ("callosum.restore_read", "direct caller or eligible paired app on a callosum route"),
        ("callosum.restore_watch", "direct caller or eligible paired app on a callosum route"),
        ("callosum.restore_todo_set", "direct caller or eligible paired app on a callosum route"),
        ("callosum.computer_read", "direct caller or eligible paired app on a callosum route"),
        ("callosum.computer_watch", "direct caller or eligible paired app on a callosum route"),
        ("callosum.computer_notes", "direct caller or eligible paired app on a callosum route"),
        ("callosum.computer_update_accept", "eligible paired phone or app on a callosum route"),
        ("callosum.computer_update_start", "eligible paired phone or app on a callosum route"),
        ("callosum.computer_update_withdraw", "eligible paired phone or app on a callosum route"),
        ("callosum.own_declared_operations_read", "none"),
        ("callosum.own_declared_operations_watch", "none"),
        ("callosum.own_proof_read", "none"),
        ("callosum.consent_key_remove", "none"),
        ("callosum.pairing_qr_open", "direct caller"),
        ("callosum.pairing_qr_watch", "direct caller"),
        ("callosum.pairing_qr_confirm", "direct caller"),
        ("callosum.pairing_qr_cancel", "direct caller"),
        ("callosum.pairing_candidates_read", "direct caller"),
        ("callosum.pairing_candidates_watch", "direct caller"),
        ("callosum.unpair", "direct caller"),
        ("callosum.replacement_read", "any local caller"),
        ("callosum.replacement_watch", "any local caller"),
        ("callosum.replacement_keep", "direct caller"),
        ("callosum.pairing_computer_open", "direct caller"),
        ("callosum.pairing_computer_watch", "direct caller"),
        ("callosum.pairing_computer_confirm", "direct caller"),
        ("callosum.pairing_cancel", "direct caller"),
        ("callosum.remote_pairing_open", "direct caller"),
        ("callosum.approval_key_confirm", "trusted desktop route"),
        ("callosum.companion_authorize", "trusted desktop route"),
        (
            "callosum.local_approval_key_register",
            "trusted desktop route",
        ),
        (
            "callosum.local_approval_key_status",
            "trusted desktop route",
        ),
        (
            "callosum.local_approval_key_remove",
            "trusted desktop route",
        ),
        ("callosum.vault_approval_key_register", "reserved:claustrum"),
        ("callosum.vault_approval_key_remove", "reserved:claustrum"),
        ("callosum.local_tap_key_register", "trusted desktop route"),
        ("callosum.local_tap_key_status", "trusted desktop route"),
        ("callosum.local_approval_key_standing", "trusted desktop route"),
        ("callosum.tap_key_register", "none"),
        ("callosum.tap_key_status", "none"),
        ("callosum.approval_key_standing", "none"),
        (
            "callosum.remote_pairing_batch_open",
            "direct caller or stamped trusted app",
        ),
        (
            "callosum.remote_pairing_batch_watch",
            "direct caller or stamped trusted app",
        ),
        (
            "callosum.remote_pairing_batch_cancel",
            "direct caller or stamped trusted app",
        ),
        (
            "callosum.remote_pairing_offer_watch",
            "stamped trusted app with a batch capability",
        ),
        (
            "callosum.remote_pairing_offer_accept",
            "stamped trusted app with a batch capability",
        ),
        (
            "callosum.remote_pairing_offer_report",
            "stamped trusted app with a batch capability",
        ),
        ("callosum.remote_pairing_watch", "direct caller"),
        ("callosum.remote_pairing_confirm", "direct caller"),
        ("callosum.remote_pairing_cancel", "direct caller"),
        ("callosum.remote_pairing_candidates_read", "direct caller"),
        ("callosum.remote_pairing_permission_set", "direct caller"),
        ("callosum.introduce", "direct caller"),
        ("callosum.introduce_ask", "reserved:callosum"),
        ("callosum.introduce_confirm_local", "reserved:callosum"),
        ("callosum.vault_hold_clear", "direct caller"),
        ("callosum.start_anew", "direct caller"),
        ("callosum.shared_permissions_use", "direct caller"),
        ("callosum.push_device_read", "reserved:prefrontal"),
        ("callosum.push_targets_read", "reserved:prefrontal"),
        ("callosum.push_submit", "reserved:prefrontal"),
        (
            "callosum.paired_devices_read",
            "reserved:claustrum or reserved:ckbus",
        ),
        (
            "callosum.paired_devices_watch",
            "reserved:claustrum or reserved:ckbus",
        ),
        (
            "callosum.remote_providers_read",
            "reserved:prefrontal or reserved:astrocyte",
        ),
        ("callosum.remote_providers_watch", "reserved:prefrontal"),
    ];
    let source = include_str!("../main.rs");
    for &operation in PHONE_ONLY {
        // These are served only by the peer forwarder. The local handler
        // doesn't declare them and its unknown-method arm refuses them.
        assert!(!source.contains(operation), "{operation} is peer-only");
    }
    let structure = super::super::source_scan::code(source);
    let visible = super::super::source_scan::without_comments(source);
    let marker = "match request.method.as_str()";
    let match_start = structure
        .find(marker)
        .expect("FedModuleHandler must dispatch decoded management methods");
    let open_brace = structure[match_start..]
        .find('{')
        .map(|offset| match_start + offset)
        .expect("management dispatch match must open a body");
    let close_brace = matching_close(&structure, open_brace, b'{', b'}')
        .expect("management dispatch match must close its body");
    let arms = parse_arms(&structure, &visible, open_brace + 1, close_brace);
    let mut found_open = Vec::new();
    // Starting over has to be dispatched before there's a live store, unlike the arms below.
    let mut found_operations = vec!["callosum.start_anew"];
    let mut parsed_patterns = Vec::new();

    // The route-principal lookup lives once in the `handle` wrapper above the
    // dispatch, not in every arm: the logged caller is the same identity each
    // arm authorizes on. Each non-open arm must still name that shared
    // `caller` and delegate to its policy check.
    let handle_marker =
        "async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {";
    let handle_start = structure
        .find(handle_marker)
        .expect("FedModuleHandler must serve management calls from handle");
    let handle_head = &structure[handle_start..match_start];
    assert!(handle_head.contains("request.method == START_ANEW_OPERATION"));
    assert!(compact(handle_head).contains(".start_anew.request("));
    let recovery = super::super::source_scan::code(include_str!("../start_anew.rs"));
    assert!(recovery.contains("Some(subc_protocol::Principal::Direct)"));
    assert!(
        handle_head.contains("push_callers") && handle_head.contains(".cloned()"),
        "the handle wrapper must resolve the caller principal once for the log and the dispatch"
    );

    for (pattern, body) in arms {
        let pattern = compact(&pattern);
        parsed_patterns.push(pattern.clone());
        if pattern == "_" {
            continue;
        }
        if DELIBERATELY_OPEN.contains(&pattern.as_str()) {
            found_open.push(pattern.clone());
        } else {
            let names_shared_caller = body.contains("caller.as_ref()")
                || body.contains("caller.clone()")
                || ((pattern == "fed_module::APPROVAL_KEY_CONFIRM_OPERATION"
                    || pattern == "fed_runtime::COMPANION_AUTHORIZE_OPERATION"
                    || pattern.starts_with("fed_module::tap_key::LOCAL_REGISTER|")
                    || pattern.starts_with("fed_module::local_approval_key::REGISTER|"))
                    && body.contains("app_route,"));
            let delegates_to_policy = body.contains("device_approvals::read(")
                || body.contains("device_approvals::authorize(")
                || body.contains("pairing_qr::authorize(")
                || body.contains("devices_read::handle_value(")
                || body.contains("devices_watch::handle_value(")
                || body.contains("management_watch::handle_value(")
                || body.contains("sharing::handle(")
                || body.contains("trust_management::handle(")
                || body.contains("device_access::handle_value(")
                || body.contains("device_access::handle_watch(")
                || body.contains("restore_status::handle(")
                || body.contains("computer_read::handle(")
                || body.contains("computer_update::handle(")
                || body.contains("hub::read(")
                || body.contains("hub::watch(")
                || body.contains("hub::set(")
                || body.contains("hub_move::read(")
                || body.contains("hub_move::handle(")
                || body.contains("hub_leave::handle(")
                || body.contains("hub::account_pin_read(")
                || body.contains("leaf_bridge::open(")
                || body.contains("computer_pairing::handle_value(")
                // The ceremony operations each authorize the caller first
                // (computer_pairing::open, watch, confirm and cancel).
                || body.contains("computer_pairing::authorize(")
                || body.contains("computer_add_surface::authorize(")
                || body.contains("computer_pairing::open(")
                || body.contains("computer_pairing::watch(")
                || body.contains("computer_pairing::confirm(")
                || body.contains("computer_pairing::cancel(")
                || body.contains("remote_pairing::handle(")
                || body.contains("remote_pairing_batch::handle(")
                || body.contains("remote_pair_runtime::handle_approval_key_confirm(")
                || body.contains("companion::handle(")
                // Admits only this module itself, before it reads the params.
                || body.contains("introduce::handle_ask(")
                || body.contains("introduction_question::handle(")
                || body.contains("local_approval_key::handle(")
                || body.contains("vault_approval_key::handle(")
                || body.contains("tap_key::handle(")
                || body.contains("computers_read::handle_value(")
                || body.contains("account_devices_read::handle_value(")
                || body.contains("device_names::handle_value(")
                || body.contains("fleet_carrier::handle_registered(")
                || body.contains("fleet_carrier::handle_shared_permissions_use(")
                || body.contains("push_targets::handle_value(")
                || body.contains("push_submit::handle_value(")
                || body.contains("secret_ops::handle(")
                || body.contains("secret_ops::cancel_removal(")
                || (pattern == "removal_other::START|removal_other::STATE|removal_other::CONFIRM|removal_other::CANCEL"
                    && body.contains("removal_other_surface::handle_value("))
                // Authorizes the caller before it reads the params.
                || body.contains("pair_join::accept_new_key(")
                || body.contains("new_computer_join::start(")
                || body.contains("paired_devices_read::handle_value(")
                || body.contains("paired_devices_read::handle_watch_value(")
                || body.contains("remote_providers::handle_value(")
                || body.contains("remote_providers::handle_watch_value(")
                || body.contains("replacement::handle_read(")
                || body.contains("replacement::handle_watch(")
                || body.contains("replacement::handle_keep(")
                || (body.contains("handle_local_push_device_read_value(")
                    && structure.contains(
                        "push_submit::authorize_caller(caller, PUSH_DEVICE_READ_OPERATION)",
                    ));
            assert!(
                names_shared_caller && delegates_to_policy,
                "management arm {pattern:?} neither names the shared caller principal nor delegates to a policy check; body={body:?}"
            );
        }

        for part in pattern.split('|') {
            let operation = match part {
                "\"fed.effect_status\"" => "fed.effect_status",
                "IDENTITY_READ_OPERATION" => "callosum.identity_read",
                "fed_module::computers_read::OPERATION" => "callosum.computers_read",
                "fed_module::DEVICE_NAMES_OPERATION" => "callosum.device_names",
                "fleet_carrier::KEYBOOK_READ" => "callosum.fleet_keybook_read",
                "fleet_carrier::KEYBOOK_WATCH" => "callosum.fleet_keybook_watch",
                "fleet_carrier::REPORT" => "callosum.fleet_result_report",
                "fleet_carrier::REVOKE_SIGN" => "callosum.fleet_revoke_sign",
                "fleet_carrier::DENY_SIGN" => "callosum.fleet_deny_sign",
                "fleet_carrier::RESYNC" => "callosum.fleet_resync",
                "fleet_carrier::STATUS" => "callosum.fleet_record_status",
                "fleet_carrier::STATUS_WATCH" => "callosum.fleet_record_status_watch",
                "fleet_carrier::COMPUTERS_READ" => "callosum.fleet_computers_read",
                "fleet_carrier::RECOVERY_STATUS" => "callosum.permission_recovery_status",
                "fleet_carrier::RECOVERY_HOLD" => "callosum.permission_recovery_hold",
                "fleet_carrier::RECOVERY_START" => "callosum.permission_recovery_start",
                "fleet_carrier::RECOVERY_PREVIEW" => "callosum.permission_recovery_preview",
                "fleet_carrier::RECOVERY_OVERRIDE" => "callosum.permission_recovery_override",
                "ACCOUNT_READ_OPERATION" => "callosum.account_read",
                "fed_module::ACCOUNT_DEVICES_READ_OPERATION" => "callosum.account_devices_read",
                "ACCOUNT_PIN_READ_OPERATION" => "callosum.account_pin_read",
                "HUB_READ_OPERATION" => "callosum.hub_read",
                "HUB_WATCH_OPERATION" => "callosum.hub_watch",
                "HUB_SET_OPERATION" => "callosum.hub_set",
                "hub_move::READ" => "callosum.hub_move_read",
                "hub_move::MOVE" => "callosum.hub_move",
                "hub_leave::LEAVE" => "callosum.hub_leave",
                "LEAF_BRIDGE_OPEN_OPERATION" => "callosum.leaf_bridge_open",
                "PEER_KEYS_READ_OPERATION" => "callosum.peer_keys_read",
                "PEER_KEYS_WATCH_OPERATION" => "callosum.peer_keys_watch",
                "device_approvals::READ" => "callosum.device_approvals_read",
                "device_approvals::WATCH" => "callosum.device_approvals_watch",
                "device_approvals::ANSWER" => "callosum.device_approval_answer",
                "secret_ops::ENROLL" => "callosum.enroll",
                "secret_ops::LOGIN" => "callosum.login",
                "RENAME_OPERATION" => "callosum.rename",
                "secret_ops::SELF_REMOVAL_PREVIEW" => "callosum.self_removal_preview",
                "secret_ops::REMOVE" => "callosum.device_remove",
                "secret_ops::REMOVAL_CANCEL" => "callosum.device_removal_cancel",
                "removal_other::START" => "callosum.device_removal_other_start",
                "removal_other::STATE" => "callosum.device_removal_other_state",
                "removal_other::CONFIRM" => "callosum.device_removal_other_confirm",
                "removal_other::CANCEL" => "callosum.device_removal_other_cancel",
                "secret_ops::WITHDRAW" => "callosum.withdraw",
                "pair_join::MATERIAL" => "callosum.join_material",
                "pair_join::PROOFS" => "callosum.join_proofs",
                "pair_join::ADOPT" => "callosum.join_adopt",
                "pair_join::ENROLL" => "callosum.join_enroll",
                "pair_join::STATUS" => "callosum.join_status",
                "pair_join::COPY" => "callosum.join_copy",
                "pair_join::CANCEL" => "callosum.join_cancel",
                "pair_join::ACCEPT_NEW_KEY" => "callosum.join_accept_new_key",
                "fed_module::new_computer_join::START" => "callosum.join_new_start",
                "fed_module::new_computer_join::CODE" => "callosum.join_new_code",
                "fed_module::new_computer_join::MESSAGE" => "callosum.join_new_message",
                "fed_module::new_computer_join::APPROVAL" => "callosum.join_new_approval",
                "fed_module::new_computer_join::ACCEPT" => "callosum.join_new_accept",
                "fed_module::new_computer_join::STOP" => "callosum.join_new_stop",
                "pair_join::join_leave::LEAVE" => "callosum.join_leave",

                "DEVICES_READ_OPERATION" => "callosum.devices_read",
                "DEVICES_WATCH_OPERATION" => "callosum.devices_watch",
                "SHARING_SET_OPERATION" => "callosum.sharing_set",
                "trust_management::SET_CLASS" => "callosum.roster_set_class",
                "trust_management::SET_PROFILE" => "callosum.peer_set_profile",
                "trust_management::SET_FUTURE_PROFILE" => "callosum.remote_pair_set_profile",
                "trust_management::EXPOSE_EDIT" => "callosum.expose_edit",
                "device_access::READ" => "callosum.device_access_read",
                "device_access::WATCH" => "callosum.device_access_watch",
                "device_access::PREVIEW" => "callosum.device_access_preview",
                "device_access::SAVE" => "callosum.device_access_save",
                "device_access::RESET" => "callosum.device_access_reset",
                "restore_status::READ" => "callosum.restore_read",
                "restore_status::WATCH" => "callosum.restore_watch",
                "restore_status::TODO_SET" => "callosum.restore_todo_set",
                "computer_read::READ" => "callosum.computer_read",
                "computer_read::WATCH" => "callosum.computer_watch",
                "computer_read::NOTES" => "callosum.computer_notes",
                "computer_update::ACCEPT" => "callosum.computer_update_accept",
                "computer_update::START" => "callosum.computer_update_start",
                "computer_update::WITHDRAW" => "callosum.computer_update_withdraw",
                "PAIRING_QR_OPEN_OPERATION" => "callosum.pairing_qr_open",
                "PAIRING_QR_WATCH_OPERATION" => "callosum.pairing_qr_watch",
                "PAIRING_QR_CONFIRM_OPERATION" => "callosum.pairing_qr_confirm",
                "PAIRING_QR_CANCEL_OPERATION" => "callosum.pairing_qr_cancel",
                "PAIRING_CANDIDATES_READ_OPERATION" => "callosum.pairing_candidates_read",
                "PAIRING_CANDIDATES_WATCH_OPERATION" => "callosum.pairing_candidates_watch",
                "UNPAIR_OPERATION" => "callosum.unpair",
                "PAIRING_COMPUTER_OPEN_OPERATION" => "callosum.pairing_computer_open",
                "computer_add::OPEN" => "callosum.computer_add_open",
                "computer_add::CONFIRM" => "callosum.computer_add_confirm",
                "computer_add::DECLINE" => "callosum.computer_add_decline",
                "computer_add::READ" => "callosum.computer_add_read",
                "computer_add::WATCH" => "callosum.computer_add_watch",
                "computer_add::TAKE_BACK" => "callosum.computer_add_take_back",
                "PAIRING_COMPUTER_WATCH_OPERATION" => "callosum.pairing_computer_watch",
                "PAIRING_COMPUTER_CONFIRM_OPERATION" => "callosum.pairing_computer_confirm",
                "PAIRING_CANCEL_OPERATION" => "callosum.pairing_cancel",
                "REMOTE_PAIRING_OPEN_OPERATION" => "callosum.remote_pairing_open",
                "fed_module::APPROVAL_KEY_CONFIRM_OPERATION" => "callosum.approval_key_confirm",
                "fed_runtime::COMPANION_AUTHORIZE_OPERATION" => "callosum.companion_authorize",
                "fed_module::local_approval_key::REGISTER" => {
                    "callosum.local_approval_key_register"
                }
                "fed_module::local_approval_key::STATUS" => "callosum.local_approval_key_status",
                "fed_module::local_approval_key::STANDING" => {
                    "callosum.local_approval_key_standing"
                }
                "fed_module::local_approval_key::REMOVE" => "callosum.local_approval_key_remove",
                "fed_module::vault_approval_key::REGISTER" => {
                    "callosum.vault_approval_key_register"
                }
                "fed_module::vault_approval_key::REMOVE" => "callosum.vault_approval_key_remove",
                "fed_module::tap_key::LOCAL_REGISTER" => "callosum.local_tap_key_register",
                "fed_module::tap_key::LOCAL_STATUS" => "callosum.local_tap_key_status",
                "fed_module::remote_pairing_batch::BATCH_OPEN" => {
                    "callosum.remote_pairing_batch_open"
                }
                "fed_module::remote_pairing_batch::BATCH_WATCH" => {
                    "callosum.remote_pairing_batch_watch"
                }
                "fed_module::remote_pairing_batch::BATCH_CANCEL" => {
                    "callosum.remote_pairing_batch_cancel"
                }
                "fed_module::remote_pairing_batch::OFFER_WATCH" => {
                    "callosum.remote_pairing_offer_watch"
                }
                "fed_module::remote_pairing_batch::OFFER_ACCEPT" => {
                    "callosum.remote_pairing_offer_accept"
                }
                "fed_module::remote_pairing_batch::OFFER_REPORT" => {
                    "callosum.remote_pairing_offer_report"
                }
                "REMOTE_PAIRING_WATCH_OPERATION" => "callosum.remote_pairing_watch",
                "REMOTE_PAIRING_CONFIRM_OPERATION" => "callosum.remote_pairing_confirm",
                "REMOTE_PAIRING_CANCEL_OPERATION" => "callosum.remote_pairing_cancel",
                "REMOTE_PAIRING_CANDIDATES_READ_OPERATION" => {
                    "callosum.remote_pairing_candidates_read"
                }
                "REMOTE_PAIRING_PERMISSION_SET_OPERATION" => {
                    "callosum.remote_pairing_permission_set"
                }
                "fed_module::INTRODUCE_OPERATION" => "callosum.introduce",
                "fed_module::remote_pair_runtime::introduce::ASK_OPERATION" => {
                    "callosum.introduce_ask"
                }
                "fed_module::remote_pair_runtime::introduction_question::OPERATION" => {
                    "callosum.introduce_confirm_local"
                }
                "VAULT_HOLD_CLEAR_OPERATION" => "callosum.vault_hold_clear",
                "SHARED_PERMISSIONS_USE_OPERATION" => "callosum.shared_permissions_use",
                "PUSH_DEVICE_READ_OPERATION" => "callosum.push_device_read",
                "PUSH_TARGETS_READ_OPERATION" => "callosum.push_targets_read",
                "PUSH_SUBMIT_OPERATION" => "callosum.push_submit",
                "PAIRED_DEVICES_READ_OPERATION" => "callosum.paired_devices_read",
                "PAIRED_DEVICES_WATCH_OPERATION" => "callosum.paired_devices_watch",
                "REPLACEMENT_READ_OPERATION" => "callosum.replacement_read",
                "REPLACEMENT_WATCH_OPERATION" => "callosum.replacement_watch",
                "REPLACEMENT_KEEP_OPERATION" => "callosum.replacement_keep",
                "REMOTE_PROVIDERS_READ_OPERATION" => "callosum.remote_providers_read",
                "REMOTE_PROVIDERS_WATCH_OPERATION" => "callosum.remote_providers_watch",
                other => panic!("management arm uses an unlisted operation pattern: {other}"),
            };
            found_operations.push(operation);
        }
    }

    let mut sorted_open = found_open.clone();
    sorted_open.sort_unstable();
    let mut configured_open = DELIBERATELY_OPEN.to_vec();
    configured_open.sort_unstable();
    assert_eq!(
        sorted_open, configured_open,
        "deliberately-open policy list is stale; parsed arms: {parsed_patterns:?}"
    );

    let mut sorted_operations = found_operations.clone();
    sorted_operations.sort_unstable();
    let mut expected_operations: Vec<_> = OPERATION_POLICY
        .iter()
        .filter_map(|(name, callers)| (*callers != "none").then_some(*name))
        .collect();
    expected_operations.sort_unstable();
    assert_eq!(
        sorted_operations, expected_operations,
        "management dispatch arms and caller-policy table operation inventory differ"
    );

    let documentation = include_str!("../../../../docs/push-wire.md");
    for (operation, caller_policy) in OPERATION_POLICY {
        let row = documentation
            .lines()
            .find(|line| line.starts_with('|') && line.contains(operation))
            .unwrap_or_else(|| panic!("push-wire caller table omits {operation}"));
        assert!(
            row.to_ascii_lowercase().contains(caller_policy),
            "push-wire caller table does not state the policy for {operation}: {row}"
        );
        let federation_rule = if *caller_policy == "none" {
            "peers only:"
        } else if operation.starts_with("callosum.remote_pairing_offer_") {
            "owned phone/app peer session only"
        } else if operation.starts_with("callosum.restore_")
            || operation.starts_with("callosum.computer_update_")
            || matches!(
                *operation,
                "callosum.computer_read" | "callosum.computer_watch" | "callosum.computer_notes"
            )
        {
            "by declaration only: release-proven phone or paired alfonso"
        } else {
            "never federated"
        };
        assert!(
            row.to_ascii_lowercase().contains(federation_rule),
            "push-wire caller table does not mark {operation} {federation_rule}: {row}"
        );
    }
}

fn parse_arms<'a>(
    structure: &'a str,
    visible: &'a str,
    body_start: usize,
    body_end: usize,
) -> Vec<(String, String)> {
    let visible_bytes = visible.as_bytes();
    let mut arms = Vec::new();
    let mut arm_start = body_start;
    while arm_start < body_end {
        while arm_start < body_end
            && (visible_bytes[arm_start].is_ascii_whitespace() || visible_bytes[arm_start] == b',')
        {
            arm_start += 1;
        }
        if arm_start == body_end {
            break;
        }
        let arrow = find_top_level(structure, arm_start, body_end, b"=>")
            .expect("management arm must have an arrow");
        let pattern = visible[arm_start..arrow].trim().to_string();
        let expression_start = arrow + 2;
        let mut first_expression_byte = expression_start;
        while first_expression_byte < body_end
            && structure.as_bytes()[first_expression_byte].is_ascii_whitespace()
        {
            first_expression_byte += 1;
        }
        let (expression_end, next_arm_start) =
            if structure.as_bytes()[first_expression_byte] == b'{' {
                let close = matching_close(structure, first_expression_byte, b'{', b'}')
                    .expect("management block arm must close");
                let next = if structure.as_bytes().get(close + 1) == Some(&b',') {
                    close + 2
                } else {
                    close + 1
                };
                (close + 1, next)
            } else {
                let comma = find_top_level(structure, expression_start, body_end, b",")
                    .expect("management expression arm must end with a comma");
                (comma, comma + 1)
            };
        let expression = structure[expression_start..expression_end]
            .trim()
            .to_string();
        arms.push((pattern, expression));
        arm_start = next_arm_start;
    }
    arms
}

fn find_top_level(source: &str, start: usize, end: usize, token: &[u8]) -> Option<usize> {
    let bytes = source.as_bytes();
    let (mut parentheses, mut brackets, mut braces) = (0_usize, 0_usize, 0_usize);
    let mut index = start;
    while index < end {
        if parentheses == 0 && brackets == 0 && braces == 0 && bytes[index..].starts_with(token) {
            return Some(index);
        }
        match bytes[index] {
            b'(' => parentheses += 1,
            b')' => parentheses = parentheses.saturating_sub(1),
            b'[' => brackets += 1,
            b']' => brackets = brackets.saturating_sub(1),
            b'{' => braces += 1,
            b'}' => braces = braces.saturating_sub(1),
            _ => {}
        }
        index += 1;
    }
    None
}

fn matching_close(source: &str, open: usize, left: u8, right: u8) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0_usize;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        if *byte == left {
            depth += 1;
        } else if *byte == right {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}
