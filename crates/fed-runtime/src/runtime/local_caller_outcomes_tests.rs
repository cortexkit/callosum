use super::*;
use fed_core::causes::CallSource;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use subc_client_rs::HandlerOutcome;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-vectors/local-caller-outcomes-v2/cases.json"
);
const NEVER_SENT: &str = "never sent";
const POSSIBLY_FORWARDED: &str = "possibly forwarded";
const MODULE_ANSWER: &str = "module answer";
const RETIRED_WAITING_CALL_CODES: &[&str] = &["fed_deferred_quota_full", "fed_not_deferrable"];

fn documented_cases() -> BTreeMap<&'static str, &'static str> {
    let (_, section) = include_str!("../../../../docs/fed-wire.md")
        .split_once("#### 8.8.1 Error outcomes for local callers of a re-export\n")
        .expect("local caller outcome table");
    let (section, _) = section.split_once("\n### 8.9 ").unwrap();
    let mut rows = BTreeMap::new();
    for line in section.lines().filter(|line| line.starts_with("| ")) {
        let mut cells = line.split('|').skip(1).map(str::trim);
        let name = cells.next().unwrap();
        let class = cells.next().unwrap();
        let code = match name {
            "Code" | "---" => continue,
            "Other module-defined codes (§8.5)" => "invalid_argument",
            name => name.strip_prefix('`').unwrap().strip_suffix('`').unwrap(),
        };
        assert!(matches!(
            class,
            NEVER_SENT | POSSIBLY_FORWARDED | MODULE_ANSWER
        ));
        assert!(rows.insert(code, class).is_none(), "duplicate row: {code}");
    }
    rows
}

fn local_error(outcome: HandlerOutcome) -> Value {
    match outcome {
        HandlerOutcome::Error { code, message } => error_body(&code, &message),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"code": code, "message": message, "detail": detail}),
        outcome => panic!("expected a local error, got {outcome:?}"),
    }
}

fn recording_error(outcome: HandlerOutcome, peer: &str) -> Value {
    let mut error = local_error(outcome);
    if let Some(target) = error
        .pointer_mut("/detail/causes/0/values/target")
        .and_then(Value::as_object_mut)
    {
        // The harness makes a fresh key for each link. Check that the actual
        // cause uses that peer, then give the recorded example a stable ID.
        assert_eq!(target["id"], peer);
        target.insert("id".into(), json!("11111111111111111111111111111111"));
    }
    error
}

fn error_body(code: &str, message: &str) -> Value {
    serde_json::to_value(subc_protocol::ErrorBody::new(
        code.to_owned(),
        message.to_owned(),
    ))
    .unwrap()
}

fn relayed(body: Vec<u8>) -> HandlerOutcome {
    reexport::terminal_to_handler_outcome(OutboundTerminal {
        kind: CallFrameKind::Error,
        body,
        body_omitted: false,
        binary: false,
    })
}

fn relay_error(body: Vec<u8>) -> Value {
    local_error(relayed(body))
}

/// What a module says besides its code and its sentence is often the part that
/// a program goes on with, so it reaches a caller of a call as it does a watch.
#[test]
fn a_call_keeps_the_detail_of_an_error() {
    let refused = json!({"code": "tool_schema_changed", "message": "the tool has a new form",
    "detail": {"tool": "write", "current": "b", "causes": [
        {"code": "schema_changed", "group": "input", "future_member": true}
    ]}});
    let starting = json!({"code": "fed_target_unavailable", "message": "module unavailable",
        "detail": {"host_refusal": "module_warming"}});
    for body in [refused, starting] {
        assert_eq!(relay_error(serde_json::to_vec(&body).unwrap()), body);
    }
    let plain = error_body("tool_schema_changed", "the tool has a new form");
    assert_eq!(relay_error(serde_json::to_vec(&plain).unwrap()), plain);
    // The published `executor_error` sample was taken from a watch. A call must
    // give the same error.
    let reserved = relay_error(crate::forwarder::relayed_module_error_body(
        br#"{"code":"fed_busy","message":"try again later"}"#.to_vec(),
    ));
    let cases: Value = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let published = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["error"]["code"] == "executor_error")
        .unwrap();
    assert_eq!(reserved, published["error"]);
}

/// A caller that goes by the mark would take raw bytes for JSON without it.
#[tokio::test]
async fn an_answer_in_bytes_keeps_its_mark_for_the_local_caller() {
    let mut harness = Harness::new(&["mgmt-v1", FEATURE_EFFECTS_V1]).await;
    let handler = harness.provider_handler(30_000);
    handler.offer.change(|offer| {
        offer.ops_modes = HashMap::from([
            ("fixture.read".into(), WireOpKind::Query),
            ("fixture.change".into(), WireOpKind::Mutate),
        ]);
    });
    let pump = harness.spawn_origin_pump();
    let mut local =
        subc_client_rs::test_support::ModuleHarness::start(|_| OriginWatchModule(handler), [])
            .await;
    let route = local
        .bind_route(origin_watch_bind(subc_client_rs::RouteHandle::detached(
            12, 1,
        )))
        .await;
    for (op, binary) in [
        ("fixture.read", true),
        ("fixture.read", false),
        ("fixture.change", true),
        ("fixture.change", false),
    ] {
        let request = serde_json::to_vec(&json!({"method": op, "params": {}})).unwrap();
        let corr = local.send_request(route, request).await;
        let call = harness.next_peer_non_keepalive().await;
        let FedHeader::Call { effect, .. } = call.header else {
            panic!("expected a call, got {:?}", call.header);
        };
        let header = call_frame_header(
            &effect.incarnation,
            effect.seq,
            "response",
            binary,
            true,
            false,
        );
        harness
            .peer_noise
            .send_all(
                &mut harness.peer_stream,
                &encode_frame(&header, &[0, 255, 7]).unwrap(),
            )
            .await
            .unwrap();
        let reply = timeout(Duration::from_secs(30), local.read_reply(route, corr))
            .await
            .unwrap();
        assert_eq!(reply.header.ty, subc_protocol::FrameType::Response);
        assert_eq!(reply.body, [0, 255, 7]);
        assert_eq!(reply.header.flags.is_binary(), binary, "{op}");
    }
    pump.abort();
    harness.cleanup();
}

async fn local_admission_examples() -> Vec<(&'static str, &'static str, Value)> {
    let mut harness = Harness::new_with_peer_body_cap(&[], false, 4096).await;
    let handler = harness.provider_handler(30_000);
    let call = |body| {
        handler.handle_provider_request(CancellationToken::new(), CallSurfaceKind::Tool, body)
    };
    let route = subc_client_rs::RouteHandle::detached(12, 1);

    let unsupported = call(call_body("mutate")).await;
    let too_large = call(vec![b'x'; 4097]).await;
    let unattested = handler
        .handle_attested_request(route, CancellationToken::new(), vec![])
        .await;
    handler
        .route_claims
        .lock()
        .unwrap()
        .entries
        .insert(route, crate::claims::Attribution::default());
    let bad_route = handler
        .handle_attested_request(route, CancellationToken::new(), vec![])
        .await;

    harness.admission.lock_state().test_force_mint_busy = true;
    let busy = call(call_body("mutate")).await;
    harness.admission.lock_state().test_force_mint_busy = false;
    let inactive = harness
        .handler(false, 30_000)
        .handle_provider_request(
            CancellationToken::new(),
            CallSurfaceKind::Tool,
            call_body("pure"),
        )
        .await;

    let mut restricted = harness.provider_handler(30_000);
    Arc::get_mut(&mut restricted).unwrap().remote_module = crate::subc::VAULT_MODULE_ID.into();
    let unauthorized = restricted
        .handle_attested_request(route, CancellationToken::new(), vec![])
        .await;
    let mut public_unauthorized =
        local_error(handler.explain_refusal(unauthorized, CallSource::Unspecified));
    // The live refusal names the caller's module identity; the published
    // restricted-route sample uses a generic message instead.
    public_unauthorized["message"] =
        json!("restricted re-exports require an authorized local caller");

    away_test_computer(&harness);
    harness.admission.lock_state().away_since_ms = Some(1_700_000_000_000);
    let away = call(call_body("pure")).await;
    harness.admission.lock_state().tombstoned = true;
    let tombstoned = handler
        .handle_request(CancellationToken::new(), call_body("mutate"))
        .await;

    let explained = |outcome| {
        recording_error(
            handler.explain_refusal(outcome, CallSource::UnaryTerminal),
            &handler.peer_fp,
        )
    };

    assert!(harness.outbound.lock().await.is_empty());
    assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
    harness.cleanup();
    vec![
        ("fed_bad_route", NEVER_SENT, explained(bad_route)),
        (
            "fed_body_too_large",
            POSSIBLY_FORWARDED,
            explained(too_large),
        ),
        ("fed_busy", NEVER_SENT, explained(busy)),
        ("fed_claim_unsupported", NEVER_SENT, explained(unattested)),
        (
            "fed_effects_unsupported",
            NEVER_SENT,
            explained(unsupported),
        ),
        ("fed_not_authorized", NEVER_SENT, public_unauthorized),
        ("fed_partition", POSSIBLY_FORWARDED, explained(inactive)),
        ("fed_peer_away", NEVER_SENT, explained(away)),
        ("fed_tombstoned", NEVER_SENT, explained(tombstoned)),
    ]
}

async fn local_watch_examples() -> Vec<(&'static str, &'static str, Value)> {
    let mut examples = Vec::new();
    for (features, code) in [
        (&[][..], "fed_subscription_unsupported"),
        (&["mgmt-v1", "subscribe-v1"][..], "fed_limits_unsupported"),
    ] {
        let mut harness = Harness::new(features).await;
        harness.negotiated.peer_max_subscriptions = None;
        let handler = origin_watch_handler(&harness);
        let pump = harness.spawn_origin_pump();
        let route = subc_client_rs::RouteHandle::detached(12, 1);
        subc_client_rs::ModuleHandler::on_bind(handler.as_ref(), &origin_watch_bind(route)).await;
        let outcome = handler
            .handle_attested_request(route, CancellationToken::new(), origin_watch_body())
            .await;
        assert!(harness.no_peer_frame_for(Duration::from_millis(50)).await);
        pump.abort();
        harness.cleanup();
        examples.push((
            code,
            NEVER_SENT,
            recording_error(
                handler.explain_refusal(outcome, CallSource::Watch),
                &handler.peer_fp,
            ),
        ));
    }
    examples
}

/// Supplying peer error bodies exercises the local relay without a serving
/// module or an execution ledger on the peer. `explain` adds the causes, as the
/// handler does for the answer to a change.
fn sample_error_bodies(explain: impl Fn(HandlerOutcome, CallSource) -> Value) -> Vec<Value> {
    let mut examples: Vec<_> = [
        (
            "fed_admission_fenced",
            "authority changed before ledger admission",
        ),
        ("fed_bad_call", "body 'arguments' must be an object"),
        ("fed_cancelled", "cancelled by local consumer"),
        (
            "fed_claim_mismatch",
            "effect claim differs from the original call",
        ),
        ("fed_deadline", "deadline exceeded"),
        (
            "fed_deferred_quota_full",
            "deferred serving ledger quota is exhausted for this peer",
        ),
        (
            "fed_dispatch_ambiguous",
            "effect replay state is unavailable",
        ),
        ("fed_duplicate_effect", "effect id already used"),
        (
            "fed_ledger_full",
            "serving ledger quota is exhausted for this peer",
        ),
        (
            "fed_mutability_stale",
            "caller mutability declaration is stale for the current local surface",
        ),
        ("fed_not_deferrable", "claim placement unavailable"),
        ("fed_not_exposed", "operation is not exposed to this peer"),
        ("fed_not_ready", "this module is not available yet"),
        (
            "fed_outcome_expired",
            "outcome expired from the serving ledger",
        ),
        (
            "fed_payload_not_accepted",
            "operation does not accept a payload",
        ),
        (
            "fed_payload_too_large",
            "payload exceeds the operation's 4096-byte limit",
        ),
        (
            "fed_seq_fenced",
            "effect sequence is fenced by the serving ledger",
        ),
        (
            "fed_session_closed",
            "this peer session ended while the call was in flight",
        ),
        ("fed_shutdown", "federation service is shutting down"),
        ("fed_subscription_limit", "peer subscription cap reached"),
        ("fed_suspended", "peer membership is suspended"),
        (
            "fed_unknown_module",
            "module 'example-module' is not exposed to this peer",
        ),
    ]
    .into_iter()
    .map(|(code, message)| relayed(serde_json::to_vec(&error_body(code, message)).unwrap()))
    .map(|outcome| explain(outcome, CallSource::ChangeTerminal))
    .collect();
    let effect = EffectRef {
        incarnation: "00000000000000000000000000000001".into(),
        seq: 7,
    };
    examples.extend(
        [
            (
                relayed(crate::forwarder::relayed_module_error_body(
                    br#"{"code":"invalid_argument","message":"limit must be positive"}"#.to_vec(),
                )),
                CallSource::ChangeTerminal,
            ),
            (
                peer_session::end_outcome(
                    "module_error",
                    &crate::forwarder::relayed_module_error_body(
                        br#"{"code":"fed_busy","message":"try again later"}"#.to_vec(),
                    ),
                ),
                CallSource::Watch,
            ),
            (
                peer_session::end_outcome("session_closed", &[]),
                CallSource::Watch,
            ),
            (
                relayed(crate::forwarder::target_unavailable_error_body(None)),
                CallSource::ChangeTerminal,
            ),
            (
                relayed(b"not an error body".to_vec()),
                CallSource::ChangeTerminal,
            ),
            (
                HandlerOutcome::Error {
                    code: "fed_not_sent".into(),
                    message: reexport::with_effect_suffix(
                        "recovery proved the call was not sent",
                        &effect,
                    ),
                },
                CallSource::ChangeTerminal,
            ),
        ]
        .map(|(outcome, source)| explain(outcome, source)),
    );
    examples
}

#[test]
fn wire_terminals_match_documented_local_outcomes() {
    use LedgeredTerminalDisposition::NotSent;

    let rows = documented_cases();
    // Read the fixed code literals as well as probing the table rows so a new
    // classifier arm cannot be missed just because it has not been documented.
    let wire_classifier = include_str!("../../../fed-client/src/terminal.rs")
        .split_once("#[cfg(test)]")
        .unwrap()
        .0;
    let shared_proof = include_str!("../../../fed-core/src/frame.rs")
        .split_once("pub fn ledgered_refusal_proves_never_ran(")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    for code in wire_classifier
        .lines()
        .chain(shared_proof.lines())
        .flat_map(|line| line.split('"').skip(1).step_by(2))
        .filter(|part| part.starts_with("fed_") && *part != "fed_")
    {
        assert!(rows.contains_key(code), "undocumented wire code: {code}");
    }

    let effect = EffectRef {
        incarnation: "example".into(),
        seq: 1,
    };
    // These codes are never-sent decisions on the origin or watch path, or
    // are only emitted for pure calls, not as ledgered unary terminals.
    let outside_ledgered_wire = [
        "fed_bad_route",
        "fed_effects_unsupported",
        "fed_limits_unsupported",
        "fed_mutability_stale",
        "fed_not_authorized",
        "fed_not_sent",
        "fed_peer_away",
        "fed_subscription_limit",
        "fed_subscription_unsupported",
        "fed_tombstoned",
    ];
    for (code, class) in rows {
        let body = serde_json::to_vec(&error_body(code, "sample terminal")).unwrap();
        let control =
            cortexkit_fed_client::nonsettling_terminal(CallFrameKind::Error, &body, false);
        let not_sent = control.is_none()
            && cortexkit_fed_client::ledgered_terminal_disposition(
                &effect,
                CallFrameKind::Error,
                &body,
            ) == NotSent;
        // Either refusal can be emitted after a module was asked to open a watch.
        let watch_overlap = matches!(code, "fed_not_exposed" | "fed_target_unavailable");
        assert_eq!(
            not_sent,
            (class == NEVER_SENT && !outside_ledgered_wire.contains(&code)) || watch_overlap,
            "{code}: local class {class} vs. unary wire disposition"
        );
        if watch_overlap || control.is_some() {
            assert_eq!(class, POSSIBLY_FORWARDED, "{code}");
        }
        if outside_ledgered_wire.contains(&code) {
            assert_eq!(class, NEVER_SENT, "{code}");
        }
        if !code.starts_with("fed_") {
            assert_eq!(class, MODULE_ANSWER, "{code}");
        }
    }
}

#[tokio::test]
async fn local_admission_and_examples_match_documented_local_outcomes() {
    let rows = documented_cases();
    let mut examples = BTreeMap::new();
    let local_examples = local_admission_examples()
        .await
        .into_iter()
        .chain(local_watch_examples().await);
    for (code, class, body) in local_examples {
        assert_eq!(body["code"], code);
        assert_eq!(rows[code], class, "{code}: origin admission");
        assert!(examples.insert(code.to_owned(), body).is_none(), "{code}");
    }
    let harness = Harness::new(&[]).await;
    let handler = harness.provider_handler(30_000);
    let relayed = sample_error_bodies(|outcome, source| {
        recording_error(handler.explain_refusal(outcome, source), &handler.peer_fp)
    });
    harness.cleanup();
    for body in relayed {
        let code = body["code"].as_str().unwrap().to_owned();
        assert!(examples.insert(code.clone(), body).is_none(), "{code}");
    }
    assert_eq!(
        examples
            .keys()
            .map(String::as_str)
            .filter(|code| !RETIRED_WAITING_CALL_CODES.contains(code))
            .collect::<Vec<_>>(),
        rows.keys().copied().collect::<Vec<_>>()
    );
    // Keep the retired examples without treating their codes as current usage.
    let cases: Vec<_> = examples
        .into_iter()
        .map(|(code, body)| {
            let class = if RETIRED_WAITING_CALL_CODES.contains(&code.as_str()) {
                NEVER_SENT
            } else {
                rows[code.as_str()]
            };
            json!({"class": class, "error": body})
        })
        .collect();
    let published = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"cases": cases})).unwrap()
    );
    if let Some(path) = std::env::var_os("UPDATE_LOCAL_CALLER_OUTCOMES_VECTORS") {
        std::fs::write(path, published).unwrap();
    } else {
        assert_eq!(published, std::fs::read_to_string(VECTORS).unwrap());
    }
}
