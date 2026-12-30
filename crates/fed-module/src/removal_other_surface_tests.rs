use super::*;
use fed_runtime::fixture::Fixture;
use serde_json::json;
use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};

mod vectors;

const OPS: [&str; 4] = [
    removal_other::START,
    removal_other::STATE,
    removal_other::CONFIRM,
    removal_other::CANCEL,
];
const ID: &str = "00000000000000000000000000000001";
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn params(op: &str) -> Value {
    match op {
        removal_other::START => {
            json!({"id": ID, "target_fingerprint": "11".repeat(16), "kind": "computer", "method": "passkey"})
        }
        removal_other::CONFIRM => json!({"id": ID, "review": "previous review"}),
        _ => json!({"id": ID}),
    }
}

fn bind(channel: u16, principal: Option<Principal>, app: Option<&str>) -> RouteBindRequest {
    let mut request = RouteBindRequest::new(
        RouteHandle::detached(channel, 1),
        RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        BindIdentity::new("test", "desktop-removal-samples"),
    );
    if let Some(principal) = principal {
        request = request.with_principal(principal);
    }
    if let Some(app) = app {
        request.peer.operator_app = Some(subc_protocol::peer::OperatorApp::new(app, 42));
    }
    request
}

async fn call(
    module: &mut ModuleHarness,
    route: RouteHandle,
    op: &str,
    params: Value,
) -> (FrameType, Value) {
    let request = json!({"method": op, "params": params});
    let corr = module
        .send_request(route, serde_json::to_vec(&request).unwrap())
        .await;
    let frame = tokio::time::timeout(WAIT, module.read_reply(route, corr))
        .await
        .unwrap();
    (
        frame.header.ty,
        serde_json::from_slice(&frame.body).unwrap(),
    )
}

#[test]
fn desktop_removal_public_build_is_off() {
    assert!(!removal_other_surface::enabled_in_build());
}

#[test]
fn desktop_removal_manifest_lists_calls_in_both_builds() {
    for enabled in [false, true] {
        let manifest = local_manifest_with_removal("callosum", enabled);
        let capabilities = manifest.capabilities.as_ref().unwrap();
        assert_eq!(
            capabilities
                .provides
                .iter()
                .any(|name| name == "device-removal-other/v1"),
            enabled
        );
        let operations = manifest
            .provides
            .iter()
            .find_map(|provider| match provider {
                ProviderRole::ManagementSurface { operations, .. } => Some(operations),
                _ => None,
            })
            .unwrap();
        for op in OPS {
            let operation = operations
                .iter()
                .find(|operation| operation.name == op)
                .unwrap();
            assert_eq!(
                operation.kind,
                if op == removal_other::STATE {
                    ManagementOperationKind::Query
                } else {
                    ManagementOperationKind::Mutate
                }
            );
        }
    }
}

#[tokio::test]
async fn desktop_removal_checks_route_before_shape_even_when_not_ready() {
    let handler = tests::test_handler();
    let state = handler.state.clone();
    let mut module = ModuleHarness::start(move |_| handler, vec![]).await;
    let app = removal_other_surface::DESKTOP_APP;
    let stamped = module
        .bind_route(bind(7, Some(Principal::Direct), Some(app)))
        .await;
    let mut refused = Vec::new();
    for request in [
        bind(8, None, None),
        bind(9, Some(Principal::Direct), None),
        bind(10, Some(Principal::Direct), Some("another-app")),
        bind(
            11,
            Some(Principal::Reserved {
                module_id: "agent".into(),
            }),
            Some(app),
        ),
        bind(12, None, Some(app)),
    ] {
        refused.push(module.bind_route(request).await);
    }
    let ended = module
        .bind_route(bind(13, Some(Principal::Direct), Some(app)))
        .await;
    refused.push(ended);
    // Drop the exact route's authorization, leaving the in-process harness able
    // to deliver a late request as if it had already been queued.
    FedModuleHandler {
        state: state.clone(),
    }
    .on_route_gone(&ended)
    .await;

    let fixture = Fixture::new();
    for (with_store, identity_ready) in [(false, true), (true, false), (true, true)] {
        *state.store.lock().unwrap() = with_store.then(|| fixture.store.clone());
        if identity_ready {
            state.health.clear_identity_error();
        } else {
            state.health.set_identity_waiting();
        }
        for op in OPS {
            for route in &refused {
                for input in [Value::Bool(false), params(op)] {
                    let (kind, body) = call(&mut module, *route, op, input).await;
                    assert_eq!(kind, FrameType::Error, "{op}");
                    assert_eq!(body["code"], "fed_not_authorized", "{op}");
                }
            }
            let (_, bad) = call(&mut module, stamped, op, Value::Bool(false)).await;
            assert_eq!(bad["code"], "fed_bad_request", "{op}");
            let (_, unavailable) = call(&mut module, stamped, op, params(op)).await;
            assert_eq!(unavailable["code"], "fed_operation_failed", "{op}");
            assert_eq!(unavailable["detail"], json!({"reason": "unavailable"}));
        }
        if !with_store || !identity_ready {
            let (_, legacy) = call(
                &mut module,
                stamped,
                secret_ops::REMOVAL_CANCEL,
                params(removal_other::CANCEL),
            )
            .await;
            assert_eq!(legacy["code"], "fed_not_ready");
        }
    }
    let (_, wrong_cancel) = call(
        &mut module,
        stamped,
        removal_other::CANCEL,
        json!({"removal_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "code": "000000000000"}),
    )
    .await;
    assert_eq!(wrong_cancel["code"], "fed_bad_request");
    let control = "ws://127.0.0.1:1/v1/connect";
    let context = secret_ops::Context::new(
        fixture.secrets.clone(),
        fixture.dir.join("key.json"),
        control,
        true,
        fixture.path.clone(),
        Arc::new(fed_runtime::rdv_renew::production(
            fixture.secrets.clone(),
            control,
        )),
    )
    .unwrap();
    assert!(state.secret_commands.set(Arc::new(context)).is_ok());
    let (_, legacy_wrong_cancel) = call(
        &mut module,
        stamped,
        secret_ops::REMOVAL_CANCEL,
        params(removal_other::CANCEL),
    )
    .await;
    assert_eq!(legacy_wrong_cancel["code"], "fed_bad_request");
    state.registration_teardown.finished.cancel();
    module.shutdown().await;
}
