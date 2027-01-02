use super::*;

use std::sync::Mutex;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use fed_core::identity::PublicKey;
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, RouteTarget, BUILD_CLASS_PRODUCTION};

use crate::{
    restore_status::is_restore_peer_bind,
    store::{
        rdv_cli_begin_pairing_ceremony, rdv_cli_confirm_pairing_ceremony_for_device, unpair_device,
        RdvPairingConfirmationOutcome,
    },
};

struct Recorded {
    answer: Result<Value, Value>,
    requests: Mutex<Vec<Value>>,
    delay: Duration,
}

impl Recorded {
    fn new(answer: Result<Value, Value>) -> Self {
        Self {
            answer,
            requests: Mutex::default(),
            delay: Duration::ZERO,
        }
    }

    async fn call(&self, op: &str, request: impl Serialize) -> Result<Value, ServiceError> {
        let mut request = serde_json::to_value(request).unwrap();
        request["op"] = json!(op);
        self.requests.lock().unwrap().push(request);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.answer
            .clone()
            .map_err(|refusal| ServiceError::Refused {
                code: refusal["code"].as_str().unwrap().into(),
                message: refusal["message"].as_str().unwrap().into(),
                detail: refusal.get("detail").cloned(),
            })
    }
}

#[async_trait::async_trait]
impl UpdateService for Recorded {
    async fn accept(&self, request: AcceptRequest<'_>) -> Result<Value, ServiceError> {
        self.call("updates.accept", request).await
    }
    async fn start(&self, request: StartRequest<'_>) -> Result<Value, ServiceError> {
        self.call("updates.start", request).await
    }
    async fn withdraw(&self, request: WithdrawRequest<'_>) -> Result<Value, ServiceError> {
        self.call("updates.withdraw", request).await
    }
}

fn service_samples() -> Value {
    serde_json::from_str(include_str!(
        "../tests/fixtures/computer-update-service/operations.json"
    ))
    .unwrap()
}

fn caller() -> Principal {
    Principal::Reserved {
        module_id: "callosum".into(),
    }
}

fn result(outcome: HandlerOutcome) -> (&'static str, Value) {
    match outcome {
        HandlerOutcome::Response(body) => ("reply", serde_json::from_slice(&body).unwrap()),
        HandlerOutcome::Error { code, message } => {
            ("error", json!({"code":code,"message":message}))
        }
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (
            "error",
            json!({"code":code,"message":message,"detail":detail}),
        ),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

fn params(request: &Value) -> Value {
    let mut params = request.as_object().unwrap().clone();
    for key in ["device", "pairing_id", "op"] {
        params.remove(key);
    }
    Value::Object(params)
}

async fn ask_sample(
    service: Option<&dyn UpdateService>,
    method: &str,
    params: &Value,
) -> (&'static str, Value) {
    let caller = caller();
    let device = PublicKey::from_hex(&"02".repeat(32)).unwrap().fingerprint();
    let device = device.as_str();
    result(
        serve(
            service,
            Some(&caller),
            Some((DeviceClass::App, device)),
            method,
            params,
            |class, fingerprint| async move {
                assert_eq!(class, DeviceClass::App);
                assert_eq!(fingerprint, device);
                Some("pairing-fixture".into())
            },
        )
        .await,
    )
}

#[tokio::test]
async fn computer_update_uses_the_bound_device_and_its_live_pairing() {
    let dir = std::env::temp_dir().join(format!("computer-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let store = Arc::new(
        FedStore::open(&StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap(),
    );
    let app = PublicKey::from_hex(&"02".repeat(32)).unwrap();
    let phone = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let pair = |key, class: DeviceClass| {
        rdv_cli_begin_pairing_ceremony(&path, key, i64::MAX as u64).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, key, None, class.as_str()).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
        format!(
            "{}:{}",
            store.incarnation(),
            store.roster_ceremony_counter(key).unwrap().unwrap()
        )
    };
    let app_pairing = pair(app, DeviceClass::App);
    let phone_pairing = pair(phone, DeviceClass::Phone);
    let fixture = service_samples();
    let params = params(&fixture["start"]["request"]);
    let service = Recorded::new(Ok(fixture["start"]["reply"].clone()));
    let bind = |harness: &str, principal: Principal, proven: bool| {
        let mut bind = RouteBindRequest::new(
            RouteHandle::detached(7, 3),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new(harness, "test"),
        )
        .with_principal(principal);
        bind.peer.peer_build = proven.then(|| BUILD_CLASS_PRODUCTION.into());
        bind
    };
    let app_harness = format!("fed-app:{}", app.fingerprint());
    let phone_harness = format!("fed-phone:{}", phone.fingerprint());
    let app_bind = bind(&app_harness, caller(), false);
    let phone_bind = bind(&phone_harness, caller(), true);
    let ask = |route: RouteBindRequest| {
        let (store, service, params) = (&store, &service, &params);
        async move {
            result(
                handle(
                    Some(service),
                    Some(store),
                    route.principal.as_ref(),
                    is_restore_peer_bind(&route).then_some(route.identity.harness.as_str()),
                    START,
                    params,
                )
                .await,
            )
        }
    };
    for (route, device, pairing_id) in [
        (app_bind, app, app_pairing.clone()),
        (phone_bind, phone, phone_pairing),
    ] {
        assert_eq!(ask(route).await.0, "reply");
        let requests = service.requests.lock().unwrap();
        assert_eq!(requests.last().unwrap()["device"], device.fingerprint());
        assert_eq!(requests.last().unwrap()["pairing_id"], pairing_id);
    }
    for route in [
        bind(&app_harness, Principal::Direct, true),
        bind(&phone_harness, caller(), false),
        bind(
            &format!("fed-computer:{}", app.fingerprint()),
            caller(),
            true,
        ),
        bind(&format!("fed-sim:{}", phone.fingerprint()), caller(), true),
    ] {
        let (kind, answer) = ask(route).await;
        assert_eq!((kind, &answer["code"]), ("error", &json!("not_authorized")));
    }
    assert_eq!(service.requests.lock().unwrap().len(), 2);

    let renewed = pair(app, DeviceClass::App);
    assert_ne!(renewed, app_pairing);
    assert_eq!(ask(bind(&app_harness, caller(), false)).await.0, "reply");
    assert_eq!(service.requests.lock().unwrap()[2]["pairing_id"], renewed);

    unpair_device(&store, app).unwrap();
    let (kind, answer) = ask(bind(&app_harness, caller(), false)).await;
    assert_eq!((kind, &answer["code"]), ("error", &json!("not_ready")));
    assert_eq!(service.requests.lock().unwrap().len(), 3);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn computer_update_samples() {
    let fixture = service_samples();
    let mut cases = Vec::new();
    for (name, method, sample) in [
        ("accept", ACCEPT, "accept"),
        ("start", START, "start"),
        ("withdraw_empty", WITHDRAW, "withdraw"),
    ] {
        let request = &fixture[sample]["request"];
        let reply = &fixture[sample]["reply"];
        let service = Recorded::new(Ok(reply.clone()));
        let params = params(request);
        let repetitions = if method == WITHDRAW { 1 } else { 2 };
        for repeat in 0..repetitions {
            let name = if repeat == 0 {
                name.to_owned()
            } else {
                format!("{name}_again")
            };
            let (kind, answer) = ask_sample(Some(&service), method, &params).await;
            let mut expected = reply.as_object().unwrap().clone();
            expected.remove("op");
            assert_eq!((kind, &answer), ("reply", &Value::Object(expected)));
            let sent = service.requests.lock().unwrap()[repeat].clone();
            assert_eq!(&sent, request);
            cases.push(
                json!({"name":name,"request":{"method":method,"params":params},
                "service_request":sent,"service_reply":reply,"reply":answer}),
            );
        }
        assert_eq!(service.requests.lock().unwrap().len(), repetitions);
    }

    for (name, refused) in fixture["refusals"].as_object().unwrap() {
        let (method, sample) = match name.as_str() {
            "not_accepted" | "not_detached" | "plan_stale" | "update_running" => (START, "start"),
            _ => (ACCEPT, "accept"),
        };
        let request = &fixture[sample]["request"];
        let params = params(request);
        let service = Recorded::new(Err(refused.clone()));
        let (kind, answer) = ask_sample(Some(&service), method, &params).await;
        assert_eq!((kind, &answer), ("error", refused));
        assert_eq!(
            &*service.requests.lock().unwrap(),
            std::slice::from_ref(request)
        );
        cases.push(
            json!({"name":name,"request":{"method":method,"params":params},
            "service_request":request,"service_error":refused,"error":answer}),
        );
    }

    let changed = &fixture["after_the_plan_changed"];
    for (name, method, sample) in [
        ("accept_again_after_the_plan_changed", ACCEPT, "accept"),
        ("start_after_the_plan_changed", START, "start"),
    ] {
        let request = &fixture[sample]["request"];
        let params = params(request);
        let said = &changed[sample];
        let service = Recorded::new(Err(said.clone()));
        let (kind, answer) = ask_sample(Some(&service), method, &params).await;
        assert_eq!((kind, &answer), ("error", said), "{name}");
        cases.push(
            json!({"name":name,"request":{"method":method,"params":params},
            "service_request":request,"service_error":said,"error":answer}),
        );
    }

    for name in ["nothing_to_withdraw", "withdrawn_before_it_arrived"] {
        let (request, reply) = (&fixture[name]["request"], &fixture[name]["reply"]);
        let params = params(request);
        let service = Recorded::new(Ok(reply.clone()));
        let (kind, answer) = ask_sample(Some(&service), WITHDRAW, &params).await;
        assert_eq!(
            (kind, &answer),
            ("reply", &json!({"withdrawn":reply["withdrawn"]}))
        );
        assert_eq!(
            &*service.requests.lock().unwrap(),
            std::slice::from_ref(request)
        );
        cases.push(
            json!({"name":name,"request":{"method":WITHDRAW,"params":params},
            "service_request":request,"service_reply":reply,"reply":answer}),
        );
    }

    // It comes after its withdrawal: reordered, or sent again after a lost answer.
    let request = &fixture["accept"]["request"];
    let late = params(request);
    let refused = &fixture["withdrawn_before_it_arrived"]["delayed_accept"];
    let service = Recorded::new(Err(refused.clone()));
    let (kind, answer) = ask_sample(Some(&service), ACCEPT, &late).await;
    assert_eq!((kind, &answer), ("error", refused));
    cases.push(
        json!({"name":"accept_after_its_withdrawal","request":{"method":ACCEPT,"params":late},
        "service_request":request,"service_error":refused,"error":answer}),
    );

    let request = &fixture["start"]["request"];
    let params = params(request);
    let old =
        json!({"code":"unknown_control_op","message":"unknown control operation 'updates.start'"});
    let service = Recorded::new(Err(old.clone()));
    let (kind, answer) = ask_sample(Some(&service), START, &params).await;
    assert_eq!(
        (kind, &answer["code"]),
        ("error", &json!("service_too_old"))
    );
    assert_eq!(
        &*service.requests.lock().unwrap(),
        std::slice::from_ref(request)
    );
    cases.push(
        json!({"name":"service_too_old","request":{"method":START,"params":params},
        "service_request":request,"service_error":old,"error":answer}),
    );

    let (kind, answer) = ask_sample(None, START, &params).await;
    assert_eq!((kind, &answer["code"]), ("error", &json!("not_ready")));
    cases.push(
        json!({"name":"not_ready","request":{"method":START,"params":params},"error":answer}),
    );

    let mut forged = params;
    forged["device"] = json!("f".repeat(32));
    let (kind, answer) = ask_sample(Some(&service), START, &forged).await;
    assert_eq!((kind, &answer["code"]), ("error", &json!("bad_request")));
    assert_eq!(service.requests.lock().unwrap().len(), 1);
    cases.push(json!({"name":"device_in_params","request":{"method":START,"params":forged},"error":answer}));

    let output = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":1,"cases":cases})).unwrap()
    );
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/computer-update-v1/cases.json"
    );
    if let Some(output_path) = std::env::var_os("WRITE_COMPUTER_UPDATE_VECTORS") {
        std::fs::write(
            if output_path == "1" {
                path.into()
            } else {
                output_path
            },
            output,
        )
        .unwrap();
    } else {
        assert_eq!(output, std::fs::read_to_string(path).unwrap());
    }
}

#[tokio::test]
async fn computer_update_validates_only_param_shape_and_keeps_refusal_detail() {
    let fixture = service_samples();
    let mut valid = params(&fixture["accept"]["request"]);
    // At this boundary an opaque statement need only have the right encoding.
    valid["approval"]["statement"] = json!(URL_SAFE_NO_PAD.encode([b'x'; 32 * 300]));
    let refused = json!({"code":"update_running","message":"An update is still running.",
        "detail":{"run_id":"20270101T174000Z-a001"}});
    let service = Recorded::new(Err(refused.clone()));
    assert_eq!(
        ask_sample(Some(&service), ACCEPT, &valid).await,
        ("error", refused)
    );
    for (field, invalid) in [
        ("/plan_digest", json!("A".repeat(64))),
        ("/plan_digest", json!("a".repeat(63))),
        ("/approval", json!(["YQ", "Yg"])),
        ("/approval/statement", json!("")),
        (
            "/approval/statement",
            json!("a".repeat(STATEMENT_LIMIT + 1)),
        ),
        ("/approval/signature", json!("Yg==")),
        ("/approval/signature", json!("x+//")),
        (
            "/approval/signature",
            json!("a".repeat(SIGNATURE_LIMIT + 1)),
        ),
    ] {
        let mut malformed = valid.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        assert_eq!(
            ask_sample(Some(&service), ACCEPT, &malformed).await.1["code"],
            "bad_request",
            "{field}"
        );
    }
    let mut altered = valid.clone();
    altered["pairing_id"] = json!("someone-else");
    assert_eq!(
        ask_sample(Some(&service), ACCEPT, &altered).await.1["code"],
        "bad_request"
    );
    let mut altered = valid;
    altered["approval"]["unknown"] = json!(true);
    assert_eq!(
        ask_sample(Some(&service), ACCEPT, &altered).await.1["code"],
        "bad_request"
    );
    let plan = params(&fixture["start"]["request"]);
    assert_eq!(
        ask_sample(Some(&service), START, &plan).await.1["code"],
        "update_running"
    );
    assert_eq!(
        ask_sample(Some(&service), START, &json!([plan["plan_digest"]]))
            .await
            .1["code"],
        "bad_request"
    );
    assert_eq!(service.requests.lock().unwrap().len(), 2);

    let accept = params(&fixture["accept"]["request"]);
    let awaiting_permission = Recorded::new(Err(json!({
        "code": "approver_waiting", "message": "Allow this device on the computer first. It asks there now."
    })));
    assert_eq!(
        ask_sample(Some(&awaiting_permission), ACCEPT, &accept).await,
        (
            "error",
            json!({
                "code": "approver_waiting",
                "message": "This device needs permission on that computer first. It asks there now."
            })
        ),
    );
    let accepted = Recorded::new(Ok(fixture["accept"]["reply"].clone()));
    assert_eq!(
        ask_sample(Some(&accepted), ACCEPT, &accept).await.0,
        "reply"
    );
    assert_eq!(
        *awaiting_permission.requests.lock().unwrap(),
        *accepted.requests.lock().unwrap()
    );
}

/// An approval can arrive after its withdrawal. The signed time lets the service know it then.
#[tokio::test]
async fn a_withdrawal_carries_the_signed_time_of_its_approval() {
    let fixture = service_samples();
    let plan = params(&fixture["withdraw"]["request"]);
    let service = Recorded::new(Ok(json!({"op":"updates.withdraw","withdrawn":false})));
    for time in ["0", "1798816500000"] {
        let mut params = plan.clone();
        params["issued_at_ms"] = json!(time);
        assert_eq!(
            ask_sample(Some(&service), WITHDRAW, &params).await,
            ("reply", json!({"withdrawn":false}))
        );
        let sent = service.requests.lock().unwrap().pop().unwrap();
        assert_eq!(sent["issued_at_ms"], time);
    }
    for time in [
        json!(null),
        json!(1_798_816_500_000_u64),
        json!(""),
        json!("01"),
        json!("+1"),
        json!("18446744073709551616"),
    ] {
        let mut params = plan.clone();
        params["issued_at_ms"] = time.clone();
        assert_eq!(
            ask_sample(Some(&service), WITHDRAW, &params).await.1["code"],
            "bad_request",
            "{time}"
        );
    }
    assert!(service.requests.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn computer_update_waits_longer_for_the_first_run_record() {
    let fixture = service_samples();
    for (method, sample, seconds) in [
        (ACCEPT, "accept", 10),
        (START, "start", 60),
        (WITHDRAW, "withdraw", 10),
    ] {
        let service = Recorded {
            delay: Duration::from_secs(65),
            ..Recorded::new(Ok(fixture[sample]["reply"].clone()))
        };
        let params = params(&fixture[sample]["request"]);
        let started = tokio::time::Instant::now();
        assert_eq!(
            ask_sample(Some(&service), method, &params).await.1["code"],
            "not_ready"
        );
        assert_eq!(started.elapsed(), Duration::from_secs(seconds), "{method}");
    }
}
