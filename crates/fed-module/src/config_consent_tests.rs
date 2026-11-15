use super::*;
use crate::consent_statement::{Statement, CLOCK_SKEW_MS, STATEMENT_VERSION};
use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};
use std::path::Path;
use std::sync::Mutex;

const COMPUTER_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const PHONE_HEX: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const PAIRING: &str = "inc:3";
const NOW_MS: u64 = 1_763_100_000_000;

fn now() -> u64 {
    NOW_MS
}

fn vector(path: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(path);
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

fn phone() -> PublicKey {
    PublicKey::from_hex(PHONE_HEX).unwrap()
}

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[0x5a; 32]).unwrap()
}

fn registered_key() -> [u8; 65] {
    VerifyingKey::from(&signing_key())
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

struct Directory {
    key: bool,
}

impl PhoneDirectory for Directory {
    fn current_phone(&self, device_fingerprint: &str) -> Option<CurrentPhone> {
        (device_fingerprint == phone().fingerprint()).then(|| CurrentPhone {
            peer: phone(),
            pairing_id: PAIRING.into(),
        })
    }

    fn consent_key(&self, peer: PublicKey, pairing_id: &str) -> Option<[u8; 65]> {
        (self.key && peer == phone() && pairing_id == PAIRING).then(registered_key)
    }

    fn any_current_key(&self) -> bool {
        self.key
    }
}

/// The daemon's golden request with one field change, so Cingulate's closed
/// filing (which needs at least one change row) would accept it.
fn request() -> ConsentRequest {
    let mut golden = vector("consent-v1/consent_v1_request.json");
    golden["plan"]["changeset"]["fields"] = json!([{
        "module_id": "example-module",
        "project_id": "example-project",
        "path": "/settings/enabled",
        "old": {"kind": "value", "value": false},
        "new": {"kind": "value", "value": true},
        "old_source": "default",
        "new_source": "project",
        "apply": "live",
        "reasons": [],
    }]);
    golden["plan"]["changeset"]["policy_changes"] = json!([{"example": true}]);
    let plan = serde_json::from_value(golden["plan"].clone()).unwrap();
    ConsentRequest::new(plan).unwrap()
}

/// What one scripted call answers.
enum Reply {
    Now(Result<Value, ServiceError>),
    /// Never answers, like an await on a card nobody touches.
    Hang,
}

type Responder = Box<dyn FnMut(&str, &Value, &Value) -> Reply + Send>;

/// A scripted Cingulate. The responder sees each call's method and params,
/// and the params the card was filed with (for the minted correlation).
struct FakeCingulate {
    responder: Mutex<Responder>,
    calls: Mutex<Vec<(String, Value)>>,
    filing: Mutex<Value>,
}

impl FakeCingulate {
    fn new(responder: impl FnMut(&str, &Value, &Value) -> Reply + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            responder: Mutex::new(Box::new(responder)),
            calls: Mutex::default(),
            filing: Mutex::new(Value::Null),
        })
    }

    fn methods(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(method, _)| method.clone())
            .collect()
    }

    fn params(&self, method: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(called, _)| called == method)
            .map(|(_, params)| params.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl ModuleService for FakeCingulate {
    async fn call(
        &self,
        method: &str,
        params: Value,
        _timeout: Duration,
    ) -> Result<Value, ServiceError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        if method == "consent.request" {
            *self.filing.lock().unwrap() = params.clone();
        }
        let filing = self.filing.lock().unwrap().clone();
        let reply = (self.responder.lock().unwrap())(method, &params, &filing);
        match reply {
            Reply::Now(reply) => reply,
            Reply::Hang => std::future::pending().await,
        }
    }
}

fn handler(cingulate: Arc<FakeCingulate>, key: bool) -> ConsentHandler {
    ConsentHandler::new(
        cingulate,
        Arc::new(Directory { key }),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_clock(now)
}

/// The phone's signed approval for the filed card, with `change` applied.
fn statement(filing: &Value, change: impl FnOnce(&mut Statement)) -> (String, String) {
    let mut statement = Statement {
        v: STATEMENT_VERSION.into(),
        computer: COMPUTER_HEX.into(),
        device_fingerprint: phone().fingerprint(),
        pairing_id: PAIRING.into(),
        elicitation_id: "el_1".into(),
        plan_digest: filing["config_plan"]["plan_digest"]
            .as_str()
            .unwrap()
            .into(),
        base_revision: filing["config_plan"]["base_revision"]
            .as_str()
            .unwrap()
            .into(),
        decision: "approved".into(),
        issued_at_ms: (NOW_MS + 2_000).to_string(),
    };
    change(&mut statement);
    let bytes = serde_jcs::to_vec(&statement).unwrap();
    let signature: p256::ecdsa::Signature = signing_key().sign(&bytes);
    (
        URL_SAFE_NO_PAD.encode(&bytes),
        URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
    )
}

fn answered(seq: u64, choice: &str, signed: Option<(String, String)>) -> Value {
    let mut record = json!({
        "elicitation_id": "el_1",
        "kind": "config_plan",
        "state": "answered",
        "answer_seq": seq,
        "answered_choice_id": choice,
    });
    if let Some((statement, signature)) = signed {
        record["statement"] = json!(statement);
        record["signature_b64url"] = json!(signature);
    }
    record
}

fn filed() -> Reply {
    Reply::Now(Ok(json!({"elicitation_id": "el_1"})))
}

const BUDGET: Duration = Duration::from_secs(300);

fn approved(request: &ConsentRequest) -> ConsentReply {
    ConsentReply::Response(ConsentResponse::new(request, ConsentDecision::Approved))
}

fn declined(request: &ConsentRequest) -> ConsentReply {
    ConsentReply::Response(ConsentResponse::new(request, ConsentDecision::Declined))
}

#[tokio::test]
async fn a_verified_approval_approves_and_echoes_the_binding() {
    let cingulate = FakeCingulate::new(|method, _, filing| match method {
        "consent.request" => Reply::Now(Ok(json!({"elicitation_id": "el_filed_card"}))),
        "consent.await" => {
            let mut record = answered(
                1,
                "approve",
                Some(statement(filing, |s| {
                    s.elicitation_id = "el_filed_card".into();
                })),
            );
            record["elicitation_id"] = json!("el_filed_card");
            Reply::Now(Ok(record))
        }
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, approved(&request));
    let ConsentReply::Response(response) = reply else {
        unreachable!()
    };
    assert!(response.approves(&request));
    assert_eq!(cingulate.methods(), ["consent.request", "consent.await"]);
    let filing = &cingulate.params("consent.request")[0];
    let correlation = filing["binding"]["correlation"].as_str().unwrap();
    assert_eq!(correlation.len(), 32);
    assert!(correlation.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        filing["binding"]["plan_digest"],
        json!(request.plan_digest.as_str())
    );
    assert_eq!(filing["binding"]["base_revision"], json!("7"));
    assert_eq!(
        filing["binding"]["input_vector"],
        json!(request.input_vector)
    );
    assert_eq!(filing["expires_in_ms"], json!(300_000));
    let await_params = &cingulate.params("consent.await")[0];
    assert_eq!(await_params["elicitation_id"], json!("el_filed_card"));
    assert!(await_params["timeout_ms"].as_u64().unwrap() <= 120_000);
}

#[tokio::test]
async fn a_decline_declines() {
    let cingulate = FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(1, "decline", None))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
}

#[tokio::test]
async fn a_refused_approval_reopens_the_card_and_the_next_round_can_approve() {
    let mut awaits = 0;
    let cingulate = FakeCingulate::new(move |method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => {
            awaits += 1;
            match awaits {
                // First round: signed for another plan.
                1 => Reply::Now(Ok(answered(
                    1,
                    "approve",
                    Some(statement(filing, |s| {
                        s.plan_digest = format!("sha256:{}", "0".repeat(64))
                    })),
                ))),
                // The reopened card, still waiting for the person.
                2 => Reply::Now(Ok(json!({"state": "pending", "round": 1, "answer_seq": 1}))),
                _ => Reply::Now(Ok(answered(2, "approve", Some(statement(filing, |_| {}))))),
            }
        }
        "consent.report_unverified" => Reply::Now(Ok(json!({"state": "pending", "round": 1}))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, approved(&request));
    assert_eq!(
        cingulate.params("consent.report_unverified"),
        [json!({"elicitation_id": "el_1", "answer_seq": 1, "code": "plan"})]
    );
}

#[tokio::test]
async fn an_approval_for_another_card_is_reported_as_unverified() {
    let mut awaits = 0;
    let cingulate = FakeCingulate::new(move |method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => {
            awaits += 1;
            if awaits == 1 {
                Reply::Now(Ok(answered(
                    1,
                    "approve",
                    Some(statement(filing, |s| {
                        s.elicitation_id = "el_another_card".into();
                    })),
                )))
            } else {
                Reply::Now(Ok(answered(2, "decline", None)))
            }
        }
        "consent.report_unverified" => Reply::Now(Ok(json!({"state": "pending", "round": 1}))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, ConsentReply::declined(&request));
    assert_eq!(
        cingulate.params("consent.report_unverified"),
        [json!({"elicitation_id": "el_1", "answer_seq": 1, "code": "plan"})]
    );
}

#[tokio::test]
async fn an_approval_that_cannot_be_reopened_declines() {
    let cingulate = FakeCingulate::new(|method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(
            1,
            "approve",
            Some(statement(filing, |s| {
                s.issued_at_ms = (NOW_MS - CLOCK_SKEW_MS - 1).to_string()
            })),
        ))),
        "consent.report_unverified" => Reply::Now(Err(ServiceError {
            code: Some("elicitation_expired".into()),
            message: "expired".into(),
        })),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
    assert_eq!(
        cingulate.params("consent.report_unverified")[0]["code"],
        json!("time")
    );
}

#[tokio::test]
async fn a_cancel_withdraws_the_card_and_declines() {
    let cingulate = FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Hang,
        "consent.withdraw" => Reply::Now(Ok(json!({"state": "withdrawn"}))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let cancel = CancellationToken::new();
    let task = {
        let handler = handler(Arc::clone(&cingulate), true);
        let request = request.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { handler.handle(request, BUDGET, cancel).await })
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        while !cingulate.methods().contains(&"consent.await".to_string()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    cancel.cancel();
    let reply = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, declined(&request));
    assert_eq!(
        cingulate.params("consent.withdraw"),
        [json!({"elicitation_id": "el_1"})]
    );
}

#[tokio::test]
async fn a_cancel_before_the_answer_is_checked_never_approves() {
    // The approval is already on the card, but the daemon cancelled first.
    let cingulate = FakeCingulate::new(|method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(1, "approve", Some(statement(filing, |_| {}))))),
        "consent.withdraw" => Reply::Now(Ok(json!({"state": "withdrawn"}))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, cancel)
        .await;
    assert_eq!(reply, declined(&request));
    assert_eq!(cingulate.params("consent.withdraw").len(), 1);
}

#[tokio::test]
async fn the_budget_running_out_withdraws_and_declines() {
    let cingulate = FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Hang,
        "consent.withdraw" => Reply::Now(Ok(json!({"state": "withdrawn"}))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(
            request.clone(),
            Duration::from_millis(200),
            CancellationToken::new(),
        )
        .await;
    assert_eq!(reply, declined(&request));
    assert_eq!(
        cingulate.params("consent.request")[0]["expires_in_ms"],
        json!(200)
    );
    assert_eq!(cingulate.params("consent.withdraw").len(), 1);
}

#[tokio::test]
async fn an_expired_card_declines() {
    let expiry = vector("config-plan-v1/expiry.json");
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(expiry["reply"]["result"].clone())),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
}

#[tokio::test]
async fn no_registered_key_means_no_phone_can_be_asked() {
    let cingulate = FakeCingulate::new(|method, _, _| panic!("unexpected {method}"));
    let reply = handler(Arc::clone(&cingulate), false)
        .handle(request(), BUDGET, CancellationToken::new())
        .await;
    let ConsentReply::Error { code, .. } = reply else {
        panic!("expected an error reply, got {reply:?}");
    };
    assert_eq!(code, "approval_surface_unavailable");
    assert!(cingulate.methods().is_empty());
}

#[tokio::test]
async fn a_refused_filing_means_no_phone_can_be_asked() {
    let wrong_filer = vector("config-plan-v1/wrong-filer.json");
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => {
            let reply = serde_json::to_vec(&wrong_filer["reply"]).unwrap();
            Reply::Now(reply_result(&reply))
        }
        other => panic!("unexpected {other}"),
    });
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request(), BUDGET, CancellationToken::new())
        .await;
    assert!(
        matches!(
            reply,
            ConsentReply::Error {
                code: "approval_surface_unavailable",
                ..
            }
        ),
        "{reply:?}"
    );
}

#[tokio::test]
async fn an_inconsistent_request_declines_without_a_card() {
    let mut request = request();
    request.base_revision += 1;
    assert!(!request.is_consistent());
    let cingulate = FakeCingulate::new(|method, _, _| panic!("unexpected {method}"));
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
}

#[tokio::test]
async fn open_requests_are_capped() {
    let cingulate = FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Hang,
        "consent.withdraw" => Reply::Now(Ok(json!({"state": "withdrawn"}))),
        other => panic!("unexpected {other}"),
    });
    let handler = Arc::new(handler(Arc::clone(&cingulate), true));
    let cancel = CancellationToken::new();
    let open: Vec<_> = (0..MAX_OPEN_REQUESTS)
        .map(|_| {
            let handler = Arc::clone(&handler);
            let cancel = cancel.clone();
            tokio::spawn(async move { handler.handle(request(), BUDGET, cancel).await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(30), async {
        while cingulate.params("consent.await").len() < MAX_OPEN_REQUESTS {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let extra = handler
        .handle(request(), BUDGET, CancellationToken::new())
        .await;
    assert!(
        matches!(
            extra,
            ConsentReply::Error {
                code: "approval_surface_unavailable",
                ..
            }
        ),
        "{extra:?}"
    );
    cancel.cancel();
    for task in open {
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[test]
fn consent_v1_is_advertised_now_that_the_round_readers_shipped() {
    assert_eq!(extra_control_ops(CONSENT_V1_SERVED), ["consent/v1"]);
    assert!(extra_control_ops(false).is_empty());
}

#[test]
fn the_daemons_goldens_decode_through_the_shared_types() {
    let golden: ConsentRequest =
        serde_json::from_value(vector("consent-v1/consent_v1_request.json")).unwrap();
    assert!(golden.is_consistent());
    for (decision, file) in [
        (
            ConsentDecision::Approved,
            "consent_v1_response_approved.json",
        ),
        (
            ConsentDecision::Declined,
            "consent_v1_response_declined.json",
        ),
    ] {
        let reply = ConsentResponse::new(&golden, decision);
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            vector(&format!("consent-v1/{file}"))
        );
    }
    let unknown: ConsentResponse =
        serde_json::from_value(vector("consent-v1/consent_v1_response_unknown.json")).unwrap();
    assert!(!unknown.approves(&golden));
}

/// Every key the filing sends must be one Cingulate's closed `config_plan`
/// filing knows, shaped as its handler-generated sample.
#[test]
fn the_filing_matches_cingulates_closed_config_plan_shape() {
    let sample = vector("config-plan-v1/filing.json");
    let filing = filing_params(&request(), &"a".repeat(32), 300_000);
    let keys = |value: &Value| {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&filing), keys(&sample["params"]));
    assert_eq!(filing["kind"], json!("config_plan"));
    assert_eq!(
        keys(&filing["config_plan"]),
        keys(&sample["params"]["config_plan"])
    );
    let row = &filing["config_plan"]["changes"][0];
    assert_eq!(
        keys(row),
        keys(&sample["params"]["config_plan"]["changes"][0])
    );
    assert_eq!(row["old"], json!(false));
    assert_eq!(row["new"], json!(true));
    assert_eq!(row["old_source"], json!("default"));
    assert_eq!(row["new_source"], json!("project"));
    assert_eq!(row["apply"], json!("live"));
    assert_eq!(filing["config_plan"]["base_revision"], json!("7"));
    assert_eq!(
        filing["config_plan"]["other_sections"]["policy_changes"],
        json!([{"example": true}])
    );
    assert!(filing["binding"].to_string().len() <= 4096);
}

/// The handler driven by Cingulate's own handler-generated replies: the
/// sample approval carries placeholder bytes, which fail the strict parse, so
/// the card is reported exactly as the sample report, and the sample's
/// expiry then ends the request declined.
#[tokio::test]
async fn cingulates_samples_drive_a_refusal_and_an_expiry() {
    let filing = vector("config-plan-v1/filing.json");
    let answer = vector("config-plan-v1/requester-await.json");
    let report = vector("config-plan-v1/report-unverified.json");
    let expiry = vector("config-plan-v1/expiry.json");
    let expected_report = report["params"].clone();
    let mut awaits = 0;
    let cingulate = FakeCingulate::new(move |method, _, _| {
        let reply = |sample: &Value| {
            Reply::Now(reply_result(&serde_json::to_vec(&sample["reply"]).unwrap()))
        };
        match method {
            "consent.request" => reply(&filing),
            "consent.await" => {
                awaits += 1;
                reply(if awaits == 1 { &answer } else { &expiry })
            }
            "consent.report_unverified" => reply(&report),
            other => panic!("unexpected {other}"),
        }
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
    assert_eq!(
        cingulate.params("consent.report_unverified"),
        [expected_report]
    );
}

#[tokio::test]
async fn the_control_request_hook_decodes_serves_and_encodes() {
    let cingulate = FakeCingulate::new(|method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(1, "approve", Some(statement(filing, |_| {}))))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = handler(Arc::clone(&cingulate), true)
        .serve_control_request(
            serde_json::to_value(&request).unwrap(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let response: ConsentResponse = serde_json::from_value(reply).unwrap();
    assert!(response.approves(&request));
    assert_eq!(
        cingulate.params("consent.request")[0]["expires_in_ms"],
        json!(300_000)
    );

    let unavailable = handler(
        FakeCingulate::new(|method, _, _| panic!("unexpected {method}")),
        false,
    )
    .serve_control_request(
        serde_json::to_value(&request).unwrap(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(unavailable.unwrap_err().0, "approval_surface_unavailable");

    let undecodable = handler(
        FakeCingulate::new(|method, _, _| panic!("unexpected {method}")),
        true,
    )
    .serve_control_request(json!({"protocol": "consent/v1"}), CancellationToken::new())
    .await;
    assert_eq!(undecodable.unwrap_err().0, "invalid_request");
}
