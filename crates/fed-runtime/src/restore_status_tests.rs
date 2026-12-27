use super::*;
use std::{collections::VecDeque, future, sync::Mutex, time::Duration};
use subc_client_rs::RouteHandle;
use subc_protocol::{BindIdentity, RouteTarget};

const HANG_GUARD: Duration = Duration::from_secs(30);

#[derive(Default)]
struct PretendService {
    reads: Mutex<VecDeque<Result<Value, ServiceError>>>,
    watch: Mutex<Option<StatusStream>>,
    ticks: Mutex<Vec<(String, bool)>>,
    todo_refusal: Mutex<Option<ServiceError>>,
}

#[async_trait::async_trait]
impl RestoreService for PretendService {
    async fn restore_status(&self) -> Result<Value, ServiceError> {
        self.reads
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected status call")
    }

    async fn restore_watch(&self) -> Result<StatusStream, ServiceError> {
        Ok(self
            .watch
            .lock()
            .unwrap()
            .take()
            .expect("unexpected watch open"))
    }

    async fn restore_todo(&self, id: &str, done: bool) -> Result<(), ServiceError> {
        self.ticks.lock().unwrap().push((id.into(), done));
        self.todo_refusal.lock().unwrap().take().map_or(Ok(()), Err)
    }
}

fn samples() -> Value {
    serde_json::from_str(include_str!(
        "../tests/fixtures/restore-status-service.json"
    ))
    .unwrap()
}

fn without_op(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("op");
    value
}

async fn unary(
    service: Option<&dyn RestoreService>,
    caller: Option<&Principal>,
    peer_bind: bool,
    method: &str,
    params: &Value,
) -> HandlerOutcome {
    serve(
        service,
        caller,
        peer_bind,
        method,
        params,
        |_| async { panic!("a unary call must not emit a watch notice") },
        future::pending(),
    )
    .await
}

fn response(outcome: HandlerOutcome) -> Value {
    let HandlerOutcome::Response(body) = outcome else {
        panic!("expected a response, got {outcome:?}");
    };
    serde_json::from_slice(&body).unwrap()
}

fn service_refusal(code: &str) -> ServiceError {
    ServiceError::Refused {
        code: code.into(),
        message: "There is no restore task with that ID.".into(),
        detail: Some(json!({"id": "todo_unknown"})),
    }
}

pub(crate) async fn sample_cases() -> Vec<Value> {
    let service = PretendService::default();
    let samples = samples();
    let mut partial = samples["partial"].clone();
    partial["todo"] = samples["done"]["todo"].clone();
    let mut cases = vec![];
    let direct = Some(&Principal::Direct);
    for (name, snapshot) in [
        ("empty", json!({"op":"restore.status", "recent": []})),
        ("running", samples["running"].clone()),
        ("partial-with-todo", partial),
        ("done", samples["done"].clone()),
    ] {
        service
            .reads
            .lock()
            .unwrap()
            .push_back(Ok(snapshot.clone()));
        let body = response(unary(Some(&service), direct, false, READ, &json!({})).await);
        assert_eq!(body, without_op(snapshot));
        cases.push(
            json!({"case": name, "request": {"method": READ, "params": {}}, "response": body}),
        );
    }
    for (name, done) in [("tick", true), ("untick", false)] {
        let mut params = without_op(samples["tick"].clone());
        params["done"] = json!(done);
        let body = response(unary(Some(&service), direct, false, TODO_SET, &params).await);
        assert_eq!(body, json!({}));
        cases.push(json!({"case": name, "request": {"method": TODO_SET, "params": params}, "response": body}));
    }
    assert_eq!(
        *service.ticks.lock().unwrap(),
        [("todo_1".into(), true), ("todo_1".into(), false)]
    );
    *service.todo_refusal.lock().unwrap() = Some(service_refusal("todo_not_found"));
    let params = json!({"id": "todo_unknown", "done": true});
    let outcome = unary(Some(&service), direct, false, TODO_SET, &params).await;
    let HandlerOutcome::ErrorWithDetail {
        code,
        message,
        detail,
    } = outcome
    else {
        panic!("expected service refusal, got {outcome:?}");
    };
    let error = json!({"code": code, "message": message, "detail": detail});
    assert_eq!(
        error,
        json!({"code":"todo_not_found", "message":"There is no restore task with that ID.", "detail":{"id":"todo_unknown"}})
    );
    cases.push(json!({"case": "refused", "request": {"method": TODO_SET, "params": params}, "error": error}));
    cases
}

fn bind(caller: Option<Principal>, harness: &str, production: bool) -> RouteBindRequest {
    let bind = RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        BindIdentity::new(harness, "test-session"),
    )
    .with_peer(
        subc_protocol::peer::RouteBindPeer::new()
            .with_peer_build(production.then(|| subc_protocol::BUILD_CLASS_PRODUCTION.into())),
    );
    match caller {
        Some(caller) => bind.with_principal(caller),
        None => bind,
    }
}

#[tokio::test]
async fn restore_status_checks_bound_caller_for_each_operation() {
    let own = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let other = Principal::Reserved {
        module_id: "other-module".into(),
    };
    for (principal, harness, production, allowed) in [
        (Some(Principal::Direct), "local-program", false, true),
        (Some(own.clone()), "fed-app:alfonso", false, true),
        (Some(own.clone()), "fed-phone:phone", true, true),
        (Some(own.clone()), "fed-phone:phone", false, false),
        (Some(own.clone()), "fed-computer:computer", true, false),
        (Some(own.clone()), "fed-sim:sim", true, false),
        (Some(own), "fed-unknown:unknown", true, false),
        (Some(other), "fed-phone:phone", true, false),
        (Some(Principal::Unverified), "fed-phone:phone", true, false),
        (None, "fed-phone:phone", true, false),
    ] {
        let route = bind(principal, harness, production);
        let peer_bind = is_restore_peer_bind(&route);
        let service = PretendService::default();
        let caller = route.principal.as_ref();
        if allowed {
            service
                .reads
                .lock()
                .unwrap()
                .push_back(Ok(json!({"recent": []})));
            *service.watch.lock().unwrap() = Some(Box::pin(futures_util::stream::iter([
                json!({"recent": []}),
            ])));
        }
        for (method, params) in [
            (READ, json!({})),
            (WATCH, json!({})),
            (TODO_SET, json!({"id":"todo_1","done":true})),
        ] {
            let mut notices = Vec::new();
            let outcome = serve(
                Some(&service),
                caller,
                peer_bind,
                method,
                &params,
                |body| {
                    notices.push(serde_json::from_slice::<Value>(&body).unwrap());
                    future::ready(true)
                },
                future::pending(),
            )
            .await;
            if !allowed {
                assert!(
                    matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == "not_authorized"),
                    "{caller:?} {harness} {method}: {outcome:?}"
                );
                assert!(notices.is_empty());
            } else if method == WATCH {
                assert_eq!(outcome, HandlerOutcome::Streamed);
                assert_eq!(notices, [json!({"recent": []})]);
            } else {
                assert_eq!(
                    response(outcome),
                    if method == READ {
                        json!({"recent": []})
                    } else {
                        json!({})
                    }
                );
            }
        }
        assert_eq!(service.ticks.lock().unwrap().len(), usize::from(allowed));
    }
}

#[tokio::test]
async fn restore_status_preserves_extensions_and_checks_params_before_service() {
    let service = PretendService::default();
    let direct = Some(&Principal::Direct);
    for (method, params) in [
        (READ, Value::Null),
        (READ, json!({"device":"ignored"})),
        (WATCH, json!([])),
        (TODO_SET, json!({"id":"todo_1"})),
        (TODO_SET, json!(["todo_1", true])),
        (TODO_SET, json!({"id":1,"done":false})),
        (TODO_SET, json!({"id":"todo_1","done":"true"})),
        (TODO_SET, json!({"id":"todo_1","done":true,"run":"rr_1"})),
    ] {
        let invalid = unary(Some(&service), direct, false, method, &params).await;
        assert!(
            matches!(invalid, HandlerOutcome::Error { ref code, .. } if code == "bad_request"),
            "{method} {params}: {invalid:?}"
        );
    }
    assert!(service.ticks.lock().unwrap().is_empty());

    let mut snapshot = samples()["done"].clone();
    snapshot["future_member"] = json!({"key": [false, null, 2]});
    snapshot["todo"]["rows"][0]["future_member"] = json!("future_word");
    service
        .reads
        .lock()
        .unwrap()
        .push_back(Ok(snapshot.clone()));
    let answer = unary(Some(&service), direct, false, READ, &json!({})).await;
    assert_eq!(response(answer), without_op(snapshot));
}

#[tokio::test]
async fn restore_status_maps_missing_service_and_reserved_errors() {
    let direct = Some(&Principal::Direct);
    for (method, params) in [
        (READ, json!({})),
        (WATCH, json!({})),
        (TODO_SET, json!({"id":"todo_1","done":true})),
    ] {
        let no_service = unary(None, direct, false, method, &params).await;
        assert!(
            matches!(no_service, HandlerOutcome::Error { ref code, .. } if code == "not_ready"),
            "{method}: {no_service:?}"
        );
    }

    let service = PretendService::default();
    service.reads.lock().unwrap().extend([
        Err(ServiceError::NotReady),
        Err(service_refusal("fed_not_paired")),
    ]);
    let params = json!({});
    let lost = unary(Some(&service), direct, false, READ, &params).await;
    assert!(
        matches!(lost, HandlerOutcome::Error { ref code, .. } if code == "not_ready"),
        "{lost:?}"
    );
    let reserved = unary(Some(&service), direct, false, READ, &params).await;
    let HandlerOutcome::ErrorWithDetail {
        code,
        message,
        detail,
    } = reserved
    else {
        panic!("expected a service refusal, got {reserved:?}");
    };
    let body = status_bytes(&json!({"code": code, "message": message, "detail": detail}));
    let relayed: Value =
        serde_json::from_slice(&crate::forwarder::relayed_module_error_body(body)).unwrap();
    assert_eq!(relayed["code"], "executor_error");
    assert_eq!(relayed["detail"]["code"], "fed_not_paired");
}

#[tokio::test(start_paused = true)]
async fn restore_status_watch_relays_immediately_until_service_ends() {
    let (snapshots, input) = tokio::sync::mpsc::unbounded_channel();
    let (output, mut notices) = tokio::sync::mpsc::unbounded_channel();
    let service = PretendService {
        watch: Mutex::new(Some(Box::pin(futures_util::stream::unfold(
            input,
            |mut input| async { input.recv().await.map(|status| (status, input)) },
        )))),
        ..Default::default()
    };
    let initial = without_op(samples()["running"].clone());
    let mut updated = initial.clone();
    // The second service watch sample is the same run with the process gone.
    updated["run"]["alive"] = json!(false);
    updated["future_member"] = json!(false);
    updated["run"]["modules"][0]["future_member"] = json!(["future_word"]);
    snapshots.send(initial.clone()).unwrap();
    let opened = tokio::time::Instant::now();
    let task = tokio::spawn(async move {
        serve(
            Some(&service),
            Some(&Principal::Direct),
            false,
            WATCH,
            &json!({}),
            |body| {
                future::ready(
                    output
                        .send(serde_json::from_slice::<Value>(&body).unwrap())
                        .is_ok(),
                )
            },
            future::pending(),
        )
        .await
    });
    let first = tokio::time::timeout(HANG_GUARD, notices.recv())
        .await
        .unwrap();
    assert_eq!(first, Some(initial));
    assert_eq!(
        tokio::time::Instant::now(),
        opened,
        "first snapshot is immediate"
    );
    snapshots.send(updated.clone()).unwrap();
    let second = tokio::time::timeout(HANG_GUARD, notices.recv())
        .await
        .unwrap();
    assert_eq!(second, Some(updated));
    assert_eq!(
        tokio::time::Instant::now(),
        opened,
        "Callosum must not throttle snapshots"
    );
    assert!(!task.is_finished());
    drop(snapshots);
    assert_eq!(
        tokio::time::timeout(HANG_GUARD, task)
            .await
            .unwrap()
            .unwrap(),
        HandlerOutcome::Streamed
    );
    assert_eq!(notices.recv().await, None);
}
