//! Management-dispatch tests and `replacement-v1` samples for the
//! replacement surface, driven through `FedModuleHandler` over `ModuleHarness`.

use super::*;
use fed_runtime::replacement::REPLACEMENT_CAPABILITY;
use serde_json::json;
use sha2::Digest;
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    session::{HealthStatus, OperatorConfirmKind},
    BindIdentity, FrameType, Principal, RouteTarget,
};
use tokio::time::timeout;

const OWN_HEX: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
const AT_NAMED: u64 = 1_798_286_400_000;
const AT_UNNAMED: u64 = 1_798_286_460_000;
const HANG_GUARD: Duration = Duration::from_secs(30);

fn open_store(tag: &str) -> (std::path::PathBuf, Arc<FedStore>) {
    let root = tests::temp_dir(tag);
    std::fs::create_dir_all(&root).unwrap();
    let desc = cortexkit_store::StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    (root, Arc::new(FedStore::open(&desc).unwrap()))
}

fn handler_state(store: &Arc<FedStore>) -> Arc<FedModuleHandlerState> {
    let handler = tests::test_handler();
    handler.state.health.attach_audit_store(store);
    handler
        .state
        .health
        .set_rendezvous(RendezvousHealth::DeviceRemoved);
    *handler.state.store.lock().unwrap() = Some(Arc::clone(store));
    handler.state
}

async fn start_module(
    state: &Arc<FedModuleHandlerState>,
    answers: Vec<OperatorAnswer>,
) -> ModuleHarness {
    let state = Arc::clone(state);
    ModuleHarness::start(
        move |handle| {
            let _ = state.module_handle.set(handle);
            FedModuleHandler {
                state: Arc::clone(&state),
            }
        },
        answers,
    )
    .await
}

fn bind_request(channel: u16, principal: Option<Principal>) -> RouteBindRequest {
    let request = RouteBindRequest::new(
        RouteHandle::detached(channel, 1),
        RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        BindIdentity::new("test", "replacement-samples"),
    );
    match principal {
        Some(principal) => request.with_principal(principal),
        None => request,
    }
}

async fn call(
    module: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> (FrameType, Value) {
    let request = json!({"method": method, "params": params});
    let corr = module
        .send_request(route, serde_json::to_vec(&request).unwrap())
        .await;
    let frame = timeout(HANG_GUARD, module.read_reply(route, corr))
        .await
        .expect("management reply within hang guard");
    (
        frame.header.ty,
        serde_json::from_slice(&frame.body).expect("management reply JSON"),
    )
}

async fn next_notice(module: &mut ModuleHarness, route: RouteHandle, corr: u64) -> Value {
    let frame = timeout(HANG_GUARD, async {
        loop {
            let frame = module.next_frame().await.expect("module still serving");
            if frame.header.channel == route.channel && frame.header.corr == corr {
                break frame;
            }
        }
    })
    .await
    .expect("watch notice within hang guard");
    assert_eq!(
        frame.header.ty,
        FrameType::StreamData,
        "expected a watch notice"
    );
    serde_json::from_slice(&frame.body).expect("notice JSON")
}

pub(super) fn seed_row(store: &FedStore, by: Option<&str>, at_ms: u64) {
    store
        .record_sign_out_of_removed_computer(
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            &Value::Null,
            at_ms + 1,
            Some(&fed_module::store::NewReplacement {
                own_x25519_hex: OWN_HEX.to_owned(),
                by: by.map(str::to_owned),
                at_ms,
                same_key: false,
                own_counts_since_ms: None,
            }),
        )
        .unwrap();
}

fn request(method: &str, params: Value) -> Value {
    json!({"method": method, "params": params})
}

#[test]
fn replacement_manifest_declares_capability_and_operations() {
    let manifest = local_manifest("callosum");
    let value = serde_json::to_value(&manifest).unwrap();
    let provides = value["capabilities"]["provides"].as_array().unwrap();
    assert!(provides.contains(&json!(REPLACEMENT_CAPABILITY)));
    assert!(provides.contains(&json!("replacement/v1")));

    let ops = value["provides"][0]["operations"].as_array().unwrap();
    for (name, kind) in [
        (REPLACEMENT_READ_OPERATION, "query"),
        (REPLACEMENT_WATCH_OPERATION, "query"),
        (REPLACEMENT_KEEP_OPERATION, "mutate"),
    ] {
        let entry = ops.iter().find(|op| op["name"] == name).unwrap();
        assert_eq!(entry["kind"], kind, "{name}");
    }
    assert_eq!(
        value["operation_delivery"][REPLACEMENT_WATCH_OPERATION],
        json!("watch")
    );
    assert_ne!(
        value["operation_delivery"][REPLACEMENT_READ_OPERATION],
        json!("watch")
    );
    assert_ne!(
        value["operation_delivery"][REPLACEMENT_KEEP_OPERATION],
        json!("watch")
    );

    // Declared in confirm_operations so the service treats it as a declared
    // operation even on a terminal, and never in routine_operations, so the
    // service never answers it without asking the person.
    let confirm_ops = value["confirm_operations"].as_array().unwrap();
    assert!(confirm_ops.contains(&json!(REPLACEMENT_KEEP_OPERATION)));
    assert!(value["routine_operations"]
        .as_array()
        .is_none_or(|ops| !ops.contains(&json!(REPLACEMENT_KEEP_OPERATION))));
}

#[tokio::test]
async fn replacement_dispatch_end_to_end_callers_prompts_watch_and_health() {
    let (_dir, store) = open_store("replacement-dispatch");
    let state = handler_state(&store);
    let handler = FedModuleHandler {
        state: Arc::clone(&state),
    };

    // Scripted operator.confirm answers: one declined, one confirmed. A prompt
    // beyond these two exhausts the script and fails the test.
    let mut ops_module = start_module(
        &state,
        vec![
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "declined".into(),
            },
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    let direct = ops_module
        .bind_route(bind_request(7, Some(Principal::Direct)))
        .await;
    let module_caller = ops_module
        .bind_route(bind_request(
            8,
            Some(Principal::Reserved {
                module_id: "prefrontal".into(),
            }),
        ))
        .await;
    let other_local = ops_module
        .bind_route(bind_request(
            9,
            Some(Principal::Reserved {
                module_id: "engram".into(),
            }),
        ))
        .await;

    // Read is for any local caller.
    let (ty, body) = call(
        &mut ops_module,
        other_local,
        REPLACEMENT_READ_OPERATION,
        json!({}),
    )
    .await;
    assert_eq!(
        (ty, body),
        (FrameType::Response, json!({"replacement": null}))
    );

    // Keep is direct-caller only, never a module.
    let (ty, body) = call(
        &mut ops_module,
        module_caller,
        REPLACEMENT_KEEP_OPERATION,
        json!({"id": "ab".repeat(16)}),
    )
    .await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(body["code"], "fed_not_authorized");

    seed_row(&store, Some("Studio"), AT_NAMED);
    let (ty, read_named) = call(
        &mut ops_module,
        other_local,
        REPLACEMENT_READ_OPERATION,
        json!({}),
    )
    .await;
    assert_eq!(ty, FrameType::Response);
    let id = read_named["replacement"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        read_named,
        json!({"replacement": {"id": id, "by": "Studio", "at_ms": AT_NAMED, "state": "replaced"}})
    );
    assert_eq!(read_named["replacement"]["at_ms"], json!(AT_NAMED));

    // Health through the module's health handler: healthy and replaced sentence.
    let (report, _) = handler.health_report_and_causes().await;
    assert_eq!(report.status, HealthStatus::Ok);
    assert_eq!(
        report.summary.as_deref(),
        Some("This computer was replaced by another of your computers on 26 December. Keep using the other computer. Keeping this one as new can delete Fonsos and chats here.")
    );

    // Watch opens on its own module handle sharing the state: its first notice
    // is the current replaced state.
    let watch_state = handler_state(&store);
    let mut watch_module = start_module(&watch_state, Vec::new()).await;
    let watch_route = watch_module
        .bind_route(bind_request(
            11,
            Some(Principal::Reserved {
                module_id: "engram".into(),
            }),
        ))
        .await;
    let watch_req = request(REPLACEMENT_WATCH_OPERATION, json!({}));
    let watch_corr = watch_module
        .send_request(watch_route, serde_json::to_vec(&watch_req).unwrap())
        .await;
    assert_eq!(
        next_notice(&mut watch_module, watch_route, watch_corr).await,
        read_named
    );

    // Another id is refused with fed_bad_request and a reason, without a prompt.
    let (ty, refused_other) = call(
        &mut ops_module,
        direct,
        REPLACEMENT_KEEP_OPERATION,
        json!({"id": "0".repeat(32)}),
    )
    .await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(refused_other["code"], "fed_bad_request");
    assert_eq!(refused_other["detail"]["reason"], "not_current");
    assert_eq!(ops_module.confirm_requests().count(), 0);

    // Declined confirmation refuses and leaves the row replaced.
    let (ty, declined) = call(
        &mut ops_module,
        direct,
        REPLACEMENT_KEEP_OPERATION,
        json!({"id": id}),
    )
    .await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(declined["code"], "fed_operator_confirmation_refused");
    assert_eq!(declined["detail"]["reason"], "declined");
    assert_eq!(ops_module.confirm_requests().count(), 1);

    // Confirmed keep turns it kept; watch sends the change.
    let (ty, kept) = call(
        &mut ops_module,
        direct,
        REPLACEMENT_KEEP_OPERATION,
        json!({"id": id}),
    )
    .await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(
        kept,
        json!({"replacement": {"id": id, "by": "Studio", "at_ms": AT_NAMED, "state": "kept"}})
    );
    assert_eq!(
        next_notice(&mut watch_module, watch_route, watch_corr).await,
        kept
    );

    // A second keep for the same id asks nobody (only two confirms total) and
    // still answers success. Watch sends nothing further for an unchanged state.
    let (ty, kept_again) = call(
        &mut ops_module,
        direct,
        REPLACEMENT_KEEP_OPERATION,
        json!({"id": id}),
    )
    .await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(kept_again, kept);
    let confirms: Vec<_> = ops_module.confirm_requests().map(|(_, r)| r).collect();
    assert_eq!(confirms.len(), 2);
    for req in &confirms {
        assert_eq!(
            req.summary,
            "Keep this computer as a new one? The Fonsos and sign-ins that Studio took over stay there."
        );
        assert_eq!(req.kind, Some(OperatorConfirmKind::Operation));
        assert_eq!(req.operation.as_deref(), Some(REPLACEMENT_KEEP_OPERATION));
    }

    // With the row kept, the replacement summary is gone from health.
    let (report, _) = handler.health_report_and_causes().await;
    assert_eq!(report.status, HealthStatus::Ok);
    assert_eq!(
        report.summary.as_deref(),
        Some("This computer was removed from your account. To add it again, run ck account login --pair.")
    );

    watch_module.cancel_request(watch_route, watch_corr).await;
    let end = timeout(HANG_GUARD, async {
        loop {
            match watch_module.next_frame().await {
                Some(frame)
                    if frame.header.channel == watch_route.channel
                        && frame.header.corr == watch_corr
                        && frame.header.ty == FrameType::StreamEnd =>
                {
                    break
                }
                Some(_) => continue,
                None => panic!("watch module ended without StreamEnd"),
            }
        }
    })
    .await;
    assert!(end.is_ok(), "watch ended on cancel");

    drop((watch_module, ops_module));
    std::fs::remove_dir_all(_dir).ok();
}

async fn replacement_samples() -> Value {
    let direct_p = Some(Principal::Direct);
    let engram_p = Some(Principal::Reserved {
        module_id: "engram".into(),
    });
    let prefrontal_p = Some(Principal::Reserved {
        module_id: "prefrontal".into(),
    });

    let mut cases = Vec::new();

    // 1. `null` on a store with no replacement row, read by a local module.
    {
        let (_dir, store) = open_store("replacement-sample-null");
        let state = handler_state(&store);
        let mut module = start_module(&state, Vec::new()).await;
        let route = module.bind_route(bind_request(7, engram_p.clone())).await;
        let req = request(REPLACEMENT_READ_OPERATION, json!({}));
        let (ty, reply) = call(&mut module, route, REPLACEMENT_READ_OPERATION, json!({})).await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(reply, json!({"replacement": null}));
        cases.push(json!({"name": "read_null", "caller": "reserved:engram", "request": req, "reply": reply}));
    }

    // 2-4. Named `replaced`, then `kept` of the same id, then an unnamed `replaced`.
    {
        let (_dir, store) = open_store("replacement-sample-named-kept");
        let state = handler_state(&store);
        let mut module = start_module(&state, vec![OperatorAnswer::Confirmed]).await;
        let route = module.bind_route(bind_request(7, direct_p.clone())).await;
        seed_row(&store, Some("Studio"), AT_NAMED);

        let req = request(REPLACEMENT_READ_OPERATION, json!({}));
        let (_, named) = call(&mut module, route, REPLACEMENT_READ_OPERATION, json!({})).await;
        let id = named["replacement"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            named,
            json!({"replacement": {"id": id, "by": "Studio", "at_ms": AT_NAMED, "state": "replaced"}})
        );
        cases.push(json!({"name": "read_replaced_named", "caller": "direct", "request": req, "reply": named}));

        let keep_req = request(REPLACEMENT_KEEP_OPERATION, json!({"id": id}));
        let (ty, kept) = call(
            &mut module,
            route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": id}),
        )
        .await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(
            kept,
            json!({"replacement": {"id": id, "by": "Studio", "at_ms": AT_NAMED, "state": "kept"}})
        );
        cases.push(json!({"name": "keep_accepted", "caller": "direct", "request": keep_req, "reply": kept}));

        let (ty, read_kept) = call(&mut module, route, REPLACEMENT_READ_OPERATION, json!({})).await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(read_kept, kept);
        cases.push(json!({"name": "read_kept", "caller": "direct", "request": request(REPLACEMENT_READ_OPERATION, json!({})), "reply": read_kept}));
    }
    {
        let (_dir, store) = open_store("replacement-sample-unnamed");
        let state = handler_state(&store);
        let mut module = start_module(&state, Vec::new()).await;
        let route = module.bind_route(bind_request(7, engram_p.clone())).await;
        seed_row(&store, None, AT_UNNAMED);
        let (ty, unnamed) = call(&mut module, route, REPLACEMENT_READ_OPERATION, json!({})).await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(
            unnamed,
            json!({"replacement": {"id": fed_module::store::replacement_id(OWN_HEX, AT_UNNAMED), "at_ms": AT_UNNAMED, "state": "replaced"}})
        );
        assert!(unnamed["replacement"].get("by").is_none());
        cases.push(json!({"name": "read_replaced_without_name", "caller": "reserved:engram", "request": request(REPLACEMENT_READ_OPERATION, json!({})), "reply": unnamed}));
    }

    // 5. Refusals of replacement_keep, ending with the same call accepted.
    {
        let (_dir, store) = open_store("replacement-sample-refusals");
        let state = handler_state(&store);
        seed_row(&store, Some("Studio"), AT_NAMED);
        let row = store.replacement().unwrap().unwrap();
        let id = row.id.clone();
        let mut module = start_module(
            &state,
            vec![
                OperatorAnswer::Refused {
                    refusal: OperatorRefusal::Declined,
                    reason: "declined".into(),
                },
                OperatorAnswer::Confirmed,
            ],
        )
        .await;
        let direct_route = module.bind_route(bind_request(7, direct_p.clone())).await;
        let module_route = module.bind_route(bind_request(8, prefrontal_p)).await;

        let (ty, body) = call(
            &mut module,
            module_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": id}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_not_authorized");
        cases.push(json!({"name": "keep_refused_module_caller", "caller": "reserved:prefrontal", "request": request(REPLACEMENT_KEEP_OPERATION, json!({"id": id})), "error": body}));

        let (ty, body) = call(
            &mut module,
            direct_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": "0".repeat(32)}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_bad_request");
        assert_eq!(body["detail"]["reason"], "not_current");
        cases.push(json!({"name": "keep_refused_other_id", "caller": "direct", "request": request(REPLACEMENT_KEEP_OPERATION, json!({"id": "0".repeat(32)})), "error": body}));

        let (ty, body) = call(
            &mut module,
            direct_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": "not-hex"}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_bad_request");
        assert_eq!(body["detail"]["reason"], "invalid_id");
        cases.push(json!({"name": "keep_refused_malformed_id", "caller": "direct", "request": request(REPLACEMENT_KEEP_OPERATION, json!({"id": "not-hex"})), "error": body}));

        let (ty, body) = call(
            &mut module,
            direct_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": id}),
        )
        .await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(body["code"], "fed_operator_confirmation_refused");
        assert_eq!(body["detail"]["reason"], "declined");
        cases.push(json!({"name": "keep_refused_declined_confirmation", "caller": "direct", "request": request(REPLACEMENT_KEEP_OPERATION, json!({"id": id})), "error": body}));

        // The same call for the present id, differing only in the person's yes.
        let (ty, body) = call(
            &mut module,
            direct_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": id}),
        )
        .await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(body["replacement"]["state"], "kept");
        cases.push(json!({"name": "keep_accepted_after_decline", "caller": "direct", "request": request(REPLACEMENT_KEEP_OPERATION, json!({"id": id})), "reply": body}));
        assert_eq!(
            module.confirm_requests().count(),
            2,
            "only the two last calls asked"
        );
    }

    // 6. The watch's sequence null -> replaced -> kept through the real handler.
    let watch = {
        let (_dir, store) = open_store("replacement-sample-watch");
        let watch_state = handler_state(&store);
        let mut watch_module = start_module(&watch_state, Vec::new()).await;
        let watch_route = watch_module
            .bind_route(bind_request(20, engram_p.clone()))
            .await;
        let watch_req = request(REPLACEMENT_WATCH_OPERATION, json!({}));
        let watch_corr = watch_module
            .send_request(watch_route, serde_json::to_vec(&watch_req).unwrap())
            .await;
        let n0 = next_notice(&mut watch_module, watch_route, watch_corr).await;
        assert_eq!(n0, json!({"replacement": null}));

        let ops_state = handler_state(&store);
        let mut ops_module = start_module(&ops_state, vec![OperatorAnswer::Confirmed]).await;
        let ops_route = ops_module.bind_route(bind_request(21, direct_p)).await;
        seed_row(&store, Some("Studio"), AT_NAMED);
        let n1 = next_notice(&mut watch_module, watch_route, watch_corr).await;
        assert_eq!(n1["replacement"]["state"], "replaced");

        let id = n1["replacement"]["id"].as_str().unwrap().to_owned();
        let (ty, keep_reply) = call(
            &mut ops_module,
            ops_route,
            REPLACEMENT_KEEP_OPERATION,
            json!({"id": id}),
        )
        .await;
        assert_eq!(ty, FrameType::Response);
        let n2 = next_notice(&mut watch_module, watch_route, watch_corr).await;
        assert_eq!(n2, keep_reply);
        assert_eq!(n2["replacement"]["state"], "kept");
        assert_eq!(n2["replacement"]["id"], n1["replacement"]["id"]);

        watch_module.cancel_request(watch_route, watch_corr).await;
        drop((watch_module, ops_module));

        json!({
            "caller": "reserved:engram",
            "request": watch_req,
            "notices": [n0, n1, n2],
        })
    };

    json!({
        "version": "replacement-v1",
        "cases": cases,
        "watch": watch,
    })
}

#[tokio::test]
async fn replacement_vectors_match_production() {
    let samples = replacement_samples().await;
    let bytes = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    let sums = format!("{:x}  cases.json\n", sha2::Sha256::digest(bytes.as_bytes()));
    if let Some(output) = std::env::var_os("REPLACEMENT_V1_VECTOR_OUTPUT") {
        let directory = PathBuf::from(output);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("cases.json"), &bytes).unwrap();
        std::fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
        return;
    }
    let published =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/replacement-v1");
    assert_eq!(
        std::fs::read(published.join("cases.json")).unwrap(),
        bytes.as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(published.join("SHA256SUMS")).unwrap(),
        sums
    );
}
