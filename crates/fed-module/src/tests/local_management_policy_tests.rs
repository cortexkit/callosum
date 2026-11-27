use super::*;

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
    let mut oversized = br#"{"state":"ready"}"#.to_vec();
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
    std::fs::remove_dir_all(&root).unwrap();

    let root = temp_dir("push-device-reply-cap-boundary");
    let mut at_limit = br#"{"state":"ready"}"#.to_vec();
    at_limit.resize(REPLY_LIMIT, b' ');
    let (url, task) = push_device_stub("200 OK", at_limit.clone()).await;
    let reader = test_push_device_reader(&url, &root);
    assert_eq!(reader.read(&target).await.unwrap(), at_limit);
    task.await.unwrap();
    drop(reader);
    std::fs::remove_dir_all(root).unwrap();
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
        ("callosum.account_read", "any local caller"),
        ("callosum.account_pin_read", "reserved:ckbus"),
        ("callosum.hub_read", "reserved:ckbus"),
        ("callosum.hub_watch", "reserved:ckbus"),
        ("callosum.hub_set", "direct caller"),
        ("callosum.leaf_bridge_open", "reserved:ckbus"),
        ("callosum.peer_keys_read", "any local caller"),
        ("callosum.peer_keys_watch", "any local caller"),
        ("callosum.device_approvals_read", "direct caller"),
        ("callosum.device_approvals_watch", "direct caller"),
        ("callosum.device_approval_answer", "direct caller"),
        ("callosum.enroll", "direct caller"),
        ("callosum.login", "direct caller"),
        ("callosum.device_remove", "direct caller"),
        ("callosum.device_removal_cancel", "direct caller"),
        ("callosum.withdraw", "direct caller"),
        ("callosum.devices_read", "direct caller"),
        ("callosum.devices_watch", "direct caller"),
        ("callosum.sharing_set", "direct caller"),
        ("callosum.pairing_qr_open", "direct caller"),
        ("callosum.pairing_qr_watch", "direct caller"),
        ("callosum.pairing_qr_confirm", "direct caller"),
        ("callosum.pairing_candidates_read", "direct caller"),
        ("callosum.pairing_candidates_watch", "direct caller"),
        ("callosum.unpair", "direct caller"),
        ("callosum.pairing_computer_open", "direct caller"),
        ("callosum.pairing_computer_watch", "direct caller"),
        ("callosum.pairing_computer_confirm", "direct caller"),
        ("callosum.pairing_cancel", "direct caller"),
        ("callosum.remote_pairing_open", "direct caller"),
        ("callosum.remote_pairing_watch", "direct caller"),
        ("callosum.remote_pairing_confirm", "direct caller"),
        ("callosum.remote_pairing_cancel", "direct caller"),
        ("callosum.remote_pairing_candidates_read", "direct caller"),
        ("callosum.remote_pairing_permission_set", "direct caller"),
        ("callosum.vault_hold_clear", "direct caller"),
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
        ("callosum.remote_providers_read", "reserved:prefrontal"),
        ("callosum.remote_providers_watch", "reserved:prefrontal"),
    ];
    let source = include_str!("../main.rs");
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
    let mut found_operations = Vec::new();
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
            let names_shared_caller =
                body.contains("caller.as_ref()") || body.contains("caller.clone()");
            let delegates_to_policy = body.contains("device_approvals::read(")
                || body.contains("device_approvals::authorize(")
                || body.contains("pairing_qr::authorize(")
                || body.contains("devices_read::handle_value(")
                || body.contains("devices_watch::handle_value(")
                || body.contains("management_watch::handle_value(")
                || body.contains("sharing::handle(")
                || body.contains("hub::read(")
                || body.contains("hub::watch(")
                || body.contains("hub::set(")
                || body.contains("hub::account_pin_read(")
                || body.contains("leaf_bridge::open(")
                || body.contains("computer_pairing::handle_value(")
                // The ceremony operations each authorize the caller first
                // (computer_pairing::open, watch, confirm and cancel).
                || body.contains("computer_pairing::authorize(")
                || body.contains("computer_pairing::open(")
                || body.contains("computer_pairing::watch(")
                || body.contains("computer_pairing::confirm(")
                || body.contains("computer_pairing::cancel(")
                || body.contains("remote_pairing::handle(")
                || body.contains("push_targets::handle_value(")
                || body.contains("push_submit::handle_value(")
                || body.contains("secret_ops::handle(")
                || body.contains("paired_devices_read::handle_value(")
                || body.contains("paired_devices_read::handle_watch_value(")
                || body.contains("remote_providers::handle_value(")
                || body.contains("remote_providers::handle_watch_value(")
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
                "ACCOUNT_READ_OPERATION" => "callosum.account_read",
                "ACCOUNT_PIN_READ_OPERATION" => "callosum.account_pin_read",
                "HUB_READ_OPERATION" => "callosum.hub_read",
                "HUB_WATCH_OPERATION" => "callosum.hub_watch",
                "HUB_SET_OPERATION" => "callosum.hub_set",
                "LEAF_BRIDGE_OPEN_OPERATION" => "callosum.leaf_bridge_open",
                "PEER_KEYS_READ_OPERATION" => "callosum.peer_keys_read",
                "PEER_KEYS_WATCH_OPERATION" => "callosum.peer_keys_watch",
                "device_approvals::READ" => "callosum.device_approvals_read",
                "device_approvals::WATCH" => "callosum.device_approvals_watch",
                "device_approvals::ANSWER" => "callosum.device_approval_answer",
                "secret_ops::ENROLL" => "callosum.enroll",
                "secret_ops::LOGIN" => "callosum.login",
                "secret_ops::REMOVE" => "callosum.device_remove",
                "secret_ops::REMOVAL_CANCEL" => "callosum.device_removal_cancel",
                "secret_ops::WITHDRAW" => "callosum.withdraw",

                "DEVICES_READ_OPERATION" => "callosum.devices_read",
                "DEVICES_WATCH_OPERATION" => "callosum.devices_watch",
                "SHARING_SET_OPERATION" => "callosum.sharing_set",
                "PAIRING_QR_OPEN_OPERATION" => "callosum.pairing_qr_open",
                "PAIRING_QR_WATCH_OPERATION" => "callosum.pairing_qr_watch",
                "PAIRING_QR_CONFIRM_OPERATION" => "callosum.pairing_qr_confirm",
                "PAIRING_CANDIDATES_READ_OPERATION" => "callosum.pairing_candidates_read",
                "PAIRING_CANDIDATES_WATCH_OPERATION" => "callosum.pairing_candidates_watch",
                "UNPAIR_OPERATION" => "callosum.unpair",
                "PAIRING_COMPUTER_OPEN_OPERATION" => "callosum.pairing_computer_open",
                "PAIRING_COMPUTER_WATCH_OPERATION" => "callosum.pairing_computer_watch",
                "PAIRING_COMPUTER_CONFIRM_OPERATION" => "callosum.pairing_computer_confirm",
                "PAIRING_CANCEL_OPERATION" => "callosum.pairing_cancel",
                "REMOTE_PAIRING_OPEN_OPERATION" => "callosum.remote_pairing_open",
                "REMOTE_PAIRING_WATCH_OPERATION" => "callosum.remote_pairing_watch",
                "REMOTE_PAIRING_CONFIRM_OPERATION" => "callosum.remote_pairing_confirm",
                "REMOTE_PAIRING_CANCEL_OPERATION" => "callosum.remote_pairing_cancel",
                "REMOTE_PAIRING_CANDIDATES_READ_OPERATION" => {
                    "callosum.remote_pairing_candidates_read"
                }
                "REMOTE_PAIRING_PERMISSION_SET_OPERATION" => {
                    "callosum.remote_pairing_permission_set"
                }
                "VAULT_HOLD_CLEAR_OPERATION" => "callosum.vault_hold_clear",
                "PUSH_DEVICE_READ_OPERATION" => "callosum.push_device_read",
                "PUSH_TARGETS_READ_OPERATION" => "callosum.push_targets_read",
                "PUSH_SUBMIT_OPERATION" => "callosum.push_submit",
                "PAIRED_DEVICES_READ_OPERATION" => "callosum.paired_devices_read",
                "PAIRED_DEVICES_WATCH_OPERATION" => "callosum.paired_devices_watch",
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
    let mut expected_operations: Vec<_> = OPERATION_POLICY.iter().map(|(name, _)| *name).collect();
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
        assert!(
            row.to_ascii_lowercase().contains("never federated"),
            "push-wire caller table does not mark {operation} never federated: {row}"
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

#[test]
fn deferred_access_tools_have_stamped_context_and_documented_caller_policy() {
    let main = super::super::source_scan::without_comments(include_str!("../main.rs"));
    assert!(main.contains("scope: req.scope.clone()"));
    assert!(main.contains("principal: req.principal.clone()"));
    assert!(main.contains("deferred_tools::handle("));
    let docs = include_str!("../../../../docs/push-wire.md");
    for (tool, policy) in [
        (fed_module::CALL_WHEN_ONLINE_TOOL, "claimed source"),
        (fed_module::CALL_STATUS_TOOL, "namespace or direct caller"),
        (fed_module::CALL_CANCEL_TOOL, "namespace or direct caller"),
    ] {
        let row = docs
            .lines()
            .find(|line| line.starts_with('|') && line.contains(tool))
            .expect("tool caller policy row");
        assert!(row.to_ascii_lowercase().contains(policy));
        assert!(row.to_ascii_lowercase().contains("never federated"));
    }
}

#[tokio::test]
async fn deferred_access_tool_dispatch_uses_bound_surface_and_scope() {
    use fed_module::rdv_control::test_log::{install_test_logger, test_records_since};

    let mark = install_test_logger();
    let root = temp_dir("deferred-tool-dispatch");
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let handler = test_handler();
    *handler.state.store.lock().unwrap() = Some(Arc::clone(&store));
    let state = Arc::clone(&handler.state);
    let mut module = subc_client_rs::test_support::ModuleHarness::start(
        |_handle| FedModuleHandler {
            state: Arc::clone(&state),
        },
        Vec::new(),
    )
    .await;
    let mut scope = subc_protocol::scope::ScopeStamp::new(
        subc_protocol::Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "head",
        1,
        subc_protocol::scope::ScopeKind::Head,
    );
    scope.owner_authorized = true;
    scope.attributes.agent_id = Some("sage".into());
    scope.attributes.delegates = true;
    for (channel, principal) in [
        (11, subc_protocol::Principal::Direct),
        (
            12,
            subc_protocol::Principal::Reserved {
                module_id: "deferred-log-test".into(),
            },
        ),
    ] {
        let route = module
            .bind_route(
                subc_client_rs::RouteBindRequest::new(
                    subc_client_rs::RouteHandle::detached(channel, 1),
                    subc_protocol::RouteTarget::ToolProvider {
                        module_id: "callosum".into(),
                    },
                    subc_protocol::BindIdentity::new("test", "test"),
                )
                .with_principal(principal)
                .with_scope(scope.clone()),
            )
            .await;
        for (body, expected) in [
        (b"not json".to_vec(), json!({"code":"invalid_params"})),
        (serde_json::to_vec(&json!({"name":fed_module::CALL_STATUS_TOOL,"arguments":{"request_id":"lost"}})).unwrap(), json!({"state":"unknown"})),
        (serde_json::to_vec(&json!({"name":fed_module::CALL_CANCEL_TOOL,"arguments":{"request_id":"lost"}})).unwrap(), json!({"state":"unknown"})),
        (serde_json::to_vec(&json!({"name":fed_module::CALL_WHEN_ONLINE_TOOL,"arguments":{
            "machine_fingerprint":"0123456789abcdef0123456789abcdef","surface":"tool","module":"messages","name":"send","arguments":{},"expires_in":61,"client_request_id":"01932dc6-4800-7000-8000-000000000001"
        }})).unwrap(), json!({"code":"target_unknown"})),
    ] {
        let corr = module.send_request(route, body).await;
        let reply = module.read_reply(route, corr).await;
        let reply: Value = serde_json::from_slice(&reply.body).unwrap();
        for (key,value) in expected.as_object().unwrap() { assert_eq!(&reply[key],value); }
    }
        *state.store.lock().unwrap() = None;
        let corr = module
            .send_request(
                route,
                serde_json::to_vec(&json!({
                    "name": fed_module::CALL_STATUS_TOOL, "arguments": {"request_id": "lost"}
                }))
                .unwrap(),
            )
            .await;
        let reply = module.read_reply(route, corr).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap()["code"],
            "fed_not_ready"
        );
        *state.store.lock().unwrap() = Some(Arc::clone(&store));
    }
    let records = test_records_since(mark);
    let local: Vec<_> = records
        .iter()
        .filter(|record| {
            record.target == "callosum"
                && record.message.starts_with("local ")
                && record
                    .message
                    .contains(" caller reserved:deferred-log-test ")
        })
        .collect();
    assert_eq!(local.len(), 5, "one log line per deferred tool call");
    for (operation, outcome) in [
        ("unknown", "invalid_params"),
        (fed_module::CALL_STATUS_TOOL, "response"),
        (fed_module::CALL_CANCEL_TOOL, "response"),
        (fed_module::CALL_WHEN_ONLINE_TOOL, "target_unknown"),
        (fed_module::CALL_STATUS_TOOL, "fed_not_ready"),
    ] {
        let prefix = format!("local {operation} caller reserved:deferred-log-test {outcome} in ");
        assert!(
            local.iter().any(|record| {
                record.level == tracing::Level::DEBUG
                    && record.message.starts_with(&prefix)
                    && record.message.ends_with("ms")
            }),
            "missing operation-specific log line {prefix:?}: {local:?}"
        );
    }
    module.shutdown().await;
    drop(state);
    drop(handler);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}
