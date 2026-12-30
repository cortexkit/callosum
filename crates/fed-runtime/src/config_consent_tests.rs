use super::*;
use crate::consent_statement::{verify, CLOCK_SKEW_MS, LOCAL_STATEMENT_VERSION, STATEMENT_VERSION};
use cortexkit_approval_statement::settings::{Signer as StatementSigner, Statement};
use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};
use std::path::Path;
use std::sync::Mutex;

const COMPUTER_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const PHONE_HEX: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const PAIRING: &str = "inc:3";
pub(super) const NOW_MS: u64 = 1_763_100_000_000;

pub(super) fn now() -> u64 {
    NOW_MS
}

pub(super) fn vector(path: &str) -> Value {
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

pub(super) fn registered_key() -> [u8; 65] {
    VerifyingKey::from(&signing_key())
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

pub(super) struct Directory {
    pub(super) key: bool,
}

impl PhoneDirectory for Directory {
    fn current_phone(&self, device_fingerprint: &str) -> Result<Option<CurrentPhone>, StoreError> {
        Ok(
            (device_fingerprint == phone().fingerprint()).then(|| CurrentPhone {
                peer: phone(),
                pairing_id: PAIRING.into(),
            }),
        )
    }

    fn approval_key(
        &self,
        peer: PublicKey,
        pairing_id: &str,
    ) -> Result<Option<ApprovalKey>, StoreError> {
        Ok((self.key && peer == phone() && pairing_id == PAIRING)
            .then(|| ApprovalKey::parse(&registered_key()).unwrap()))
    }

    fn any_current_key(&self, _: bool) -> Result<bool, StoreError> {
        Ok(self.key)
    }
}

/// The daemon's golden request with one field change and a phone apply summary.
pub(super) fn request() -> ConsentRequest {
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
    golden["plan"]["changeset"]["policy_changes"] = json!([]);
    golden["plan"]["changeset"]["apply_plan"] = json!({
        "operation": "change", "rollback_to": null, "review": null, "module_transitions": {}
    });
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

#[async_trait::async_trait]
impl LocalManagementCall for FakeCingulate {
    async fn call_management(
        &self,
        module: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        assert_eq!(module, "cingulate");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let result = self
            .call(
                body["method"].as_str().unwrap(),
                body["params"].clone(),
                timeout,
            )
            .await
            .map_err(|error| error.message)?;
        Ok(serde_json::to_vec(&json!({"result": result})).unwrap())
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
pub(super) fn statement(filing: &Value, change: impl FnOnce(&mut Statement)) -> (String, String) {
    let mut statement = Statement {
        computer: COMPUTER_HEX.into(),
        signer: StatementSigner::Paired {
            device_fingerprint: phone().fingerprint(),
            pairing_id: PAIRING.into(),
        },
        elicitation_id: "el_1".into(),
        round: 0,
        plan_digest: filing["config_plan"]["plan_digest"]
            .as_str()
            .unwrap()
            .into(),
        base_revision: filing["config_plan"]["base_revision"]
            .as_str()
            .unwrap()
            .into(),
        approved: true,
        issued_at_ms: NOW_MS + 2_000,
    };
    change(&mut statement);
    let bytes = statement.to_bytes();
    let signature: p256::ecdsa::Signature = signing_key().sign(&bytes);
    (
        URL_SAFE_NO_PAD.encode(&bytes),
        URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
    )
}

fn answer_body(seq: u64, choice: &str, signed: Option<(String, String)>) -> Value {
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

pub(super) fn answered(seq: u64, choice: &str, signed: Option<(String, String)>) -> Value {
    let mut record = answer_body(seq, choice, signed);
    record["answered_device"] = json!(phone().fingerprint());
    record
}

pub(super) fn assert_proof(proof: Option<VerifiedProof>, record: &Value, key: &[u8]) {
    let decode = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(record[field].as_str().unwrap())
            .unwrap()
    };
    assert_proof_bytes(
        proof.unwrap(),
        &decode("statement"),
        &decode("signature_b64url"),
        key,
    );
}

fn assert_proof_bytes(proof: VerifiedProof, statement: &[u8], signature: &[u8], key: &[u8]) {
    use sha2::{Digest, Sha256};

    assert_eq!(proof.statement, statement);
    assert_eq!(proof.signature, signature);
    assert_eq!(proof.key_sha256, <[u8; 32]>::from(Sha256::digest(key)));
}

fn desktop_answered(seq: u64, choice: &str, signed: (String, String)) -> Value {
    let mut record = answer_body(seq, choice, Some(signed));
    record["answered_device"] = json!(desktop().fingerprint());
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

fn expired(request: &ConsentRequest) -> ConsentReply {
    ConsentReply::expired(request)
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
async fn unreadable_approval_keys_cant_be_asked_or_make_a_signed_answer_wrong() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FaultyDirectory {
        before_filing: bool,
        answer_reads: AtomicUsize,
    }
    impl PhoneDirectory for FaultyDirectory {
        fn current_phone(&self, fingerprint: &str) -> Result<Option<CurrentPhone>, StoreError> {
            if self.answer_reads.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(StoreError::Backend("scripted pairing read failure".into()));
            }
            Directory { key: true }.current_phone(fingerprint)
        }
        fn approval_key(
            &self,
            peer: PublicKey,
            pairing: &str,
        ) -> Result<Option<ApprovalKey>, StoreError> {
            Directory { key: true }.approval_key(peer, pairing)
        }
        fn any_current_key(&self, _: bool) -> Result<bool, StoreError> {
            if self.before_filing {
                return Err(StoreError::Backend("scripted key read failure".into()));
            }
            Ok(true)
        }
    }

    for before_filing in [true, false] {
        let cingulate = FakeCingulate::new(|method, _, filing| match method {
            "consent.request" => filed(),
            "consent.await" => {
                Reply::Now(Ok(answered(1, "approve", Some(statement(filing, |_| {})))))
            }
            other => panic!("unexpected {other}"),
        });
        let directory = Arc::new(FaultyDirectory {
            before_filing,
            answer_reads: AtomicUsize::new(0),
        });
        let mut handler = handler(Arc::clone(&cingulate), true);
        handler.directory = directory.clone();
        let request = request();
        let reply = handler
            .handle(request.clone(), BUDGET, CancellationToken::new())
            .await;
        if before_filing {
            assert_eq!(
                reply,
                ConsentReply::unavailable("couldn't read the approval keys")
            );
            assert!(cingulate.methods().is_empty());
        } else {
            assert_eq!(reply, approved(&request));
            assert_eq!(directory.answer_reads.load(Ordering::SeqCst), 2);
            assert_eq!(
                cingulate.methods(),
                ["consent.request", "consent.await", "consent.await"]
            );
        }
    }
}

#[tokio::test]
async fn a_decline_declines() {
    let cingulate = FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(1, "decline", None))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let (reply, proof) = handler(Arc::clone(&cingulate), true)
        .handle_with_proof(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(reply, declined(&request));
    assert!(proof.is_none());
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
async fn ambiguous_unverified_report_only_retries_the_current_answer() {
    for report_committed in [true, false] {
        let mut awaits = 0;
        let mut reports = 0;
        let cingulate = FakeCingulate::new(move |method, params, filing| match method {
            "consent.request" => filed(),
            "consent.await" => {
                awaits += 1;
                if awaits == 1 || (awaits == 2 && !report_committed) {
                    Reply::Now(Ok(answered(1, "approve", None)))
                } else {
                    let mut record = answered(
                        2,
                        "approve",
                        Some(statement(filing, |s| {
                            s.round = 1;
                        })),
                    );
                    record["round"] = json!(1);
                    Reply::Now(Ok(record))
                }
            }
            "consent.report_unverified" => {
                reports += 1;
                assert_eq!(params["answer_seq"], json!(1));
                if reports == 1 {
                    Reply::Now(Err(ServiceError {
                        code: None,
                        message: "lost reply".into(),
                    }))
                } else {
                    Reply::Now(Ok(json!({"state": "pending", "round": 1})))
                }
            }
            other => panic!("unexpected {other}"),
        });
        let request = request();
        let reply = handler(Arc::clone(&cingulate), true)
            .handle(request.clone(), BUDGET, CancellationToken::new())
            .await;
        assert_eq!(reply, approved(&request));
        assert_eq!(
            cingulate.params("consent.report_unverified").len(),
            if report_committed { 1 } else { 2 }
        );
    }
}

#[tokio::test]
async fn an_approval_that_cannot_be_reopened_expires() {
    let cingulate = FakeCingulate::new(|method, _, filing| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(
            1,
            "approve",
            Some(statement(filing, |s| {
                s.issued_at_ms = NOW_MS - CLOCK_SKEW_MS - 1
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
    assert_eq!(reply, expired(&request));
    assert_eq!(
        cingulate.params("consent.report_unverified")[0]["code"],
        json!("time")
    );
}

#[tokio::test]
async fn a_cancel_withdraws_the_card_and_expires() {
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
    assert_eq!(reply, expired(&request));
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
    let (reply, proof) = handler(Arc::clone(&cingulate), true)
        .handle_with_proof(request.clone(), BUDGET, cancel)
        .await;
    assert_eq!(reply, expired(&request));
    assert!(proof.is_none());
    assert_eq!(cingulate.params("consent.withdraw").len(), 1);
}

#[tokio::test]
async fn the_budget_running_out_withdraws_and_expires() {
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
    assert_eq!(reply, expired(&request));
    assert_eq!(
        cingulate.params("consent.request")[0]["expires_in_ms"],
        json!(200)
    );
    assert_eq!(cingulate.params("consent.withdraw").len(), 1);
}

#[tokio::test]
async fn an_expired_card_expires() {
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
    assert_eq!(reply, expired(&request));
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

const DESKTOP_INCARNATION: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const DESKTOP_PAIRING: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1";
const SAMPLE_CORRELATION: &str = "000102030405060708090a0b0c0d0e0f";

fn desktop() -> PublicKey {
    PublicKey::from_hex(&"03".repeat(32)).unwrap()
}

struct DesktopConsent {
    root: std::path::PathBuf,
    store: Arc<FedStore>,
}

impl DesktopConsent {
    fn new() -> Self {
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

        let root = std::env::temp_dir().join(format!("config-consent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        };
        drop(FedStore::open(&descriptor).unwrap());
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute(
            "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
            [DESKTOP_INCARNATION],
        )
        .unwrap();
        for (peer, class) in [(desktop(), "app"), (Self::confirmer(), "computer")] {
            db.execute(
                "INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch,
                                     device_class, ceremony_counter)
                 VALUES (?1, 'local_verified', 1, '0', ?2, 1)",
                [peer.to_hex().as_str(), class],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app)
             VALUES (?1, 1, 0, 1)",
            [Self::confirmer().to_hex()],
        )
        .unwrap();
        Self {
            root,
            store: Arc::new(FedStore::open(&descriptor).unwrap()),
        }
    }

    fn confirmer() -> PublicKey {
        PublicKey::from_hex(&"04".repeat(32)).unwrap()
    }

    fn vouch(&self, bytes: &[u8]) {
        let key = ApprovalKey::parse(bytes).unwrap();
        assert!(matches!(
            self.store
                .approval_key_vouch(
                    Self::confirmer(),
                    1,
                    [1; 16],
                    *desktop().as_bytes(),
                    Some(&key),
                    || true,
                )
                .unwrap(),
            Some(fed_core::approval_key::Outcome::Stored { .. })
        ));
    }

    fn remove(&self) {
        assert_eq!(
            self.store.consent_key_remove(desktop(), 1).unwrap(),
            Some(true)
        );
    }

    fn change_roster(&self, class: &str, counter: i64) {
        // Leave the old key row behind so the verifier must reject it even if
        // the key is still in the store after a class or pairing change.
        rusqlite::Connection::open(self.root.join("store.db"))
            .unwrap()
            .execute(
                "UPDATE roster SET device_class = ?1, ceremony_counter = ?2 WHERE peer_pubkey_hex = ?3",
                rusqlite::params![class, counter, desktop().to_hex()],
            )
            .unwrap();
    }

    fn directory(&self) -> StoreDirectory {
        StoreDirectory::new(Arc::clone(&self.store))
    }
}

impl Drop for DesktopConsent {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn desktop_request() -> ConsentRequest {
    let mut plan = request().plan;
    // Unknown sections intentionally used by other fixtures make a card
    // decline-only. These samples need a card that can be approved.
    plan.changeset.policy_changes.clear();
    ConsentRequest::new(plan).unwrap()
}

fn desktop_card(request: &ConsentRequest) -> CardBinding {
    CardBinding {
        decline_only: false,
        elicitation_id: "el_1".into(),
        round: 0,
        plan_digest: request.plan_digest.as_str().into(),
        base_revision: request.base_revision.to_string(),
        filed_at_ms: NOW_MS,
        expires_at_ms: NOW_MS + BUDGET.as_millis() as u64,
    }
}

fn desktop_statement(card: &CardBinding) -> Vec<u8> {
    Statement {
        computer: COMPUTER_HEX.into(),
        signer: StatementSigner::Paired {
            device_fingerprint: desktop().fingerprint(),
            pairing_id: DESKTOP_PAIRING.into(),
        },
        elicitation_id: card.elicitation_id.clone(),
        round: card.round,
        plan_digest: card.plan_digest.clone(),
        base_revision: card.base_revision.clone(),
        approved: true,
        issued_at_ms: NOW_MS + 2_000,
    }
    .to_bytes()
}

/// The published filing samples predate the dedup key, so check it here and
/// compare the rest of the filing with them.
fn remove_dedup_key(filing: &mut Value) {
    let key = filing.as_object_mut().unwrap().remove("dedup_key");
    let key = key.expect("the filing has no dedup key");
    let key = key.as_str().unwrap();
    assert_eq!(key.len(), 32);
    assert!(key
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_ne!(filing["binding"]["correlation"], key);
}

fn sample_card(card: &CardBinding, filing: Value) -> Value {
    assert!(filing["config_plan"].get("other_sections").is_none());
    json!({
        "consent_request_params": filing,
        "elicitation_id": card.elicitation_id,
        "round": card.round,
        "plan_digest": card.plan_digest,
        "base_revision": card.base_revision,
        "filed_at_ms": card.filed_at_ms,
        "expires_at_ms": card.expires_at_ms,
    })
}

fn answering_device(class: &str, registered_key: Option<(&str, &[u8])>) -> Value {
    json!({
        "static_key_hex": desktop().to_hex(),
        "device_fingerprint": desktop().fingerprint(),
        "pairing_id": DESKTOP_PAIRING,
        "class": class,
        "registered_key": registered_key.map(|(form, bytes)| json!({
            "form": form,
            "public_key_b64url": URL_SAFE_NO_PAD.encode(bytes),
        })),
    })
}

fn signed_p256(statement: &[u8], key: &SigningKey) -> Vec<u8> {
    let signature: p256::ecdsa::Signature = key.sign(statement);
    signature.to_der().as_bytes().to_vec()
}

fn verify_desktop(
    directory: &StoreDirectory,
    card: &CardBinding,
    statement: &[u8],
    signature: &[u8],
) -> Result<(), Check> {
    verify(
        statement,
        Some(signature),
        crate::consent_statement::APPROVE_OPTION,
        Some(AnsweringSurface::Paired(desktop().fingerprint())),
        COMPUTER_HEX,
        card,
        directory,
    )
}

fn desktop_proof(
    directory: &StoreDirectory,
    card: &CardBinding,
    statement: &[u8],
    signature: &[u8],
) -> Result<VerifiedProof, Check> {
    verify_with_proof(
        statement,
        Some(signature),
        crate::consent_statement::APPROVE_OPTION,
        Some(AnsweringSurface::Paired(desktop().fingerprint())),
        COMPUTER_HEX,
        card,
        directory,
    )
}

#[test]
fn desktop_consent_rejects_non_approving_device_class() {
    let fixture = DesktopConsent::new();
    fixture.vouch(&registered_key());
    fixture.change_roster("computer", 1);
    let card = desktop_card(&request());
    let statement = desktop_statement(&card);
    let signature = signed_p256(&statement, &signing_key());
    let directory = fixture.directory();
    assert_eq!(
        verify_desktop(&directory, &card, &statement, &signature),
        Err(Check::Device)
    );
    assert!(!directory.any_current_key(false).unwrap());
}

#[test]
fn desktop_consent_rejects_an_old_pairing_even_with_a_key() {
    let fixture = DesktopConsent::new();
    fixture.vouch(&registered_key());
    fixture.change_roster("app", 2);
    let card = desktop_card(&request());
    let statement = desktop_statement(&card);
    let signature = signed_p256(&statement, &signing_key());
    let directory = fixture.directory();
    assert_eq!(
        verify_desktop(&directory, &card, &statement, &signature),
        Err(Check::Device)
    );
    assert!(!directory.any_current_key(false).unwrap());
}

#[test]
fn own_app_key_cannot_sign_a_settings_card_or_a_verified_proof() {
    use fed_core::approval_key::OwnAppOutcome;
    let fixture = DesktopConsent::new();
    let computer = DesktopConsent::confirmer();
    rusqlite::Connection::open(fixture.root.join("store.db")).unwrap().execute(
        "UPDATE roster SET peer_machine_id = '11223344556677889900112233445566' WHERE peer_pubkey_hex = ?1",
        [computer.to_hex()],
    ).unwrap();
    let bytes = registered_key();
    let key = ApprovalKey::parse(&bytes).unwrap();
    assert_eq!(
        fixture
            .store
            .own_app_key_receive(computer, 1, Ok(Some(&key)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    let card = desktop_card(&desktop_request());
    let statement = desktop_statement(&card);
    let signature = signed_p256(&statement, &signing_key());
    let directory = fixture.directory();
    assert_eq!(
        verify_desktop(&directory, &card, &statement, &signature),
        Err(Check::Key)
    );
    assert!(matches!(
        desktop_proof(&directory, &card, &statement, &signature),
        Err(Check::Key)
    ));
    assert!(!directory.any_current_key(true).unwrap());
    fixture.vouch(&bytes);
    assert_eq!(
        verify_desktop(&directory, &card, &statement, &signature),
        Ok(())
    );
    assert!(desktop_proof(&directory, &card, &statement, &signature).is_ok());
}

#[derive(Clone, Copy)]
enum DesktopCase {
    P256,
    Rsa,
    Removed,
    WrongSigner,
    RsaOnPhone,
}

fn desktop_case(case: DesktopCase) -> Value {
    use crate::approval_public_key::fixture as rsa;
    use crate::consent_statement::APPROVE_OPTION;

    let fixture = DesktopConsent::new();
    let request = desktop_request();
    let card = desktop_card(&request);
    let statement = desktop_statement(&card);
    let p256 = registered_key();
    let (name, class, key_format, key_bytes, expected) = match case {
        DesktopCase::P256 => ("desktop_p256", "app", "p256_sec1", &p256[..], Ok(())),
        DesktopCase::Rsa => ("desktop_rsa2048", "app", "rsa2048_spki", rsa::SPKI, Ok(())),
        DesktopCase::Removed => (
            "desktop_key_removed",
            "app",
            "p256_sec1",
            &p256[..],
            Err(Check::Key),
        ),
        DesktopCase::WrongSigner => (
            "desktop_wrong_signer",
            "app",
            "p256_sec1",
            &p256[..],
            Err(Check::Signature),
        ),
        DesktopCase::RsaOnPhone => (
            "phone_rsa2048",
            "phone",
            "rsa2048_spki",
            rsa::SPKI,
            Err(Check::Key),
        ),
    };
    fixture.vouch(key_bytes);
    if matches!(case, DesktopCase::Removed) {
        fixture.remove();
    }
    if matches!(case, DesktopCase::RsaOnPhone) {
        fixture.change_roster("phone", 1);
    }
    let signature = match case {
        DesktopCase::Rsa | DesktopCase::RsaOnPhone => rsa::sign(&statement, false).to_vec(),
        DesktopCase::WrongSigner => {
            let other = SigningKey::from_slice(&[0x5b; 32]).unwrap();
            signed_p256(&statement, &other)
        }
        _ => signed_p256(&statement, &signing_key()),
    };
    let directory = fixture.directory();
    let verdict = verify_desktop(&directory, &card, &statement, &signature);
    assert_eq!(verdict, expected, "{name}");
    match (
        expected,
        desktop_proof(&directory, &card, &statement, &signature),
    ) {
        (Ok(()), Ok(proof)) => assert_proof_bytes(proof, &statement, &signature, key_bytes),
        (Err(expected), Err(actual)) => assert_eq!(actual, expected, "{name}"),
        (expected, proof) => panic!("{name}: expected {expected:?}, got {proof:?}"),
    }
    if matches!(case, DesktopCase::RsaOnPhone) {
        assert!(
            !directory.any_current_key(false).unwrap(),
            "RSA on a phone cannot answer a card"
        );
    }
    let filed_card = verdict.is_ok().then(|| {
        let filing = filing_params(
            &request,
            SAMPLE_CORRELATION,
            card.expires_at_ms - card.filed_at_ms,
            false,
        )
        .expect("the synthetic settings request fits the card");
        sample_card(&card, filing)
    });
    let (verdict, check, reason_code) = match verdict {
        Ok(()) => ("accepted", None, None),
        Err(check) => ("refused", Some(check.name()), check.report_code()),
    };
    json!({
        "name": name,
        "card": filed_card,
        "answering_device": answering_device(class, (!matches!(case, DesktopCase::Removed)).then_some((key_format, key_bytes))),
        "chosen_option": APPROVE_OPTION,
        "statement_b64url": URL_SAFE_NO_PAD.encode(statement),
        "signature_b64url": URL_SAFE_NO_PAD.encode(signature),
        "verdict": verdict,
        "check": check,
        "reason_code": reason_code,
    })
}

async fn desktop_filing(with_key: bool) -> Value {
    use crate::approval_public_key::fixture as rsa;
    use crate::consent_statement::APPROVE_OPTION;

    let fixture = DesktopConsent::new();
    if with_key {
        fixture.vouch(rsa::SPKI);
    }
    let request = desktop_request();
    let card = desktop_card(&request);
    let statement = desktop_statement(&card);
    let signed = (
        URL_SAFE_NO_PAD.encode(&statement),
        URL_SAFE_NO_PAD.encode(rsa::sign(&statement, false)),
    );
    let submission = signed.clone();
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(desktop_answered(1, APPROVE_OPTION, signed.clone()))),
        other => panic!("unexpected {other}"),
    });
    let handler = ConsentHandler::new(
        cingulate.clone(),
        Arc::new(fixture.directory()),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_clock(now);
    let (reply, proof) = handler
        .handle_with_proof(request.clone(), BUDGET, CancellationToken::new())
        .await;
    let (filed_card, outcome) = if with_key {
        assert_eq!(cingulate.methods(), ["consent.request", "consent.await"]);
        assert_eq!(reply, approved(&request));
        assert_proof(
            proof,
            &answer_body(1, APPROVE_OPTION, Some(submission.clone())),
            rsa::SPKI,
        );
        let mut filing = cingulate.params("consent.request").pop().unwrap();
        let correlation = filing["binding"]["correlation"].as_str().unwrap();
        assert_eq!(hex::decode(correlation).unwrap().len(), 16);
        remove_dedup_key(&mut filing);
        filing["binding"]["correlation"] = json!(SAMPLE_CORRELATION);
        (Some(sample_card(&card, filing)), "approved")
    } else {
        assert!(proof.is_none());
        assert!(cingulate.methods().is_empty());
        let ConsentReply::Error { code, .. } = reply else {
            panic!("expected an error, got {reply:?}");
        };
        assert_eq!(code, SURFACE_UNAVAILABLE);
        (None, code)
    };
    json!({
        "name": if with_key { "desktop_key_only" } else { "no_device_key" },
        "phone_key_registered": false,
        "desktop_key_registered": with_key,
        "card": filed_card,
        "answering_device": with_key.then(|| answering_device("app", Some(("rsa2048_spki", rsa::SPKI)))),
        "submitted_answer": with_key.then(|| answer_body(1, APPROVE_OPTION, Some(submission))),
        "outcome": outcome,
    })
}

#[tokio::test]
async fn desktop_consent_rejects_bad_rsa_signature_lengths() {
    use crate::approval_public_key::fixture as rsa;
    use crate::consent_statement::APPROVE_OPTION;

    let fixture = DesktopConsent::new();
    fixture.vouch(rsa::SPKI);
    let card = desktop_card(&request());
    let statement = desktop_statement(&card);
    let signature = rsa::sign(&statement, false);
    let handler = ConsentHandler::new(
        FakeCingulate::new(|method, _, _| panic!("unexpected {method}")),
        Arc::new(fixture.directory()),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    );
    for bad in [
        &signature[..signature.len() - 1],
        &[signature.as_slice(), &[0]].concat(),
    ] {
        let record = desktop_answered(
            1,
            APPROVE_OPTION,
            (
                URL_SAFE_NO_PAD.encode(&statement),
                URL_SAFE_NO_PAD.encode(bad),
            ),
        );
        assert_eq!(
            handler.check_answer(&record, &card).await.map(drop),
            Err(Check::Signature)
        );
    }
}

fn register_local(fixture: &DesktopConsent, bytes: &[u8]) -> Value {
    let store = &fixture.store;
    let expected = store.local_approval_key().unwrap();
    assert!(store
        .local_approval_key_register(expected, ApprovalKey::parse(bytes).unwrap(), now, || true)
        .unwrap()
        .is_some());
    let row = store.local_approval_key().unwrap().unwrap();
    assert_eq!(row.key.as_bytes(), bytes);
    let status = crate::local_approval_key::status(Some(&row));
    assert_eq!(
        status["fingerprint"],
        format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes))
    );
    status
}

fn local_statement(card: &CardBinding, status: &Value, approved: bool) -> Vec<u8> {
    Statement {
        computer: COMPUTER_HEX.into(),
        signer: StatementSigner::Local {
            key_fingerprint: status["fingerprint"].as_str().unwrap().into(),
        },
        elicitation_id: card.elicitation_id.clone(),
        round: card.round,
        plan_digest: card.plan_digest.clone(),
        base_revision: card.base_revision.clone(),
        approved,
        issued_at_ms: NOW_MS + 2_000,
    }
    .to_bytes()
}

fn signed_record(choice: &str, statement: &[u8], signature: &[u8]) -> Value {
    answer_body(
        1,
        choice,
        Some((
            URL_SAFE_NO_PAD.encode(statement),
            URL_SAFE_NO_PAD.encode(signature),
        )),
    )
}

fn local_record(choice: &str, statement: &[u8], signature: &[u8]) -> Value {
    let mut record = signed_record(choice, statement, signature);
    record["answered_surface"] = json!("operator_app");
    record
}

fn local_sample_card(request: &ConsentRequest, card: &CardBinding) -> Value {
    let filing = filing_params(
        request,
        SAMPLE_CORRELATION,
        card.expires_at_ms - card.filed_at_ms,
        false,
    )
    .expect("the synthetic settings request fits the card");
    sample_card(card, filing)
}

fn local_sample_key(status: &Value, bytes: &[u8]) -> Value {
    let form = if bytes.len() == 65 {
        "p256_sec1"
    } else {
        "rsa2048_spki"
    };
    json!({"form": form, "public_key_b64url": URL_SAFE_NO_PAD.encode(bytes), "status": status})
}

fn signed_low_s_p256(statement: &[u8]) -> Vec<u8> {
    let signature: p256::ecdsa::Signature = signing_key().sign(statement);
    signature
        .normalize_s()
        .unwrap_or(signature)
        .to_der()
        .as_bytes()
        .to_vec()
}

fn local_handler(cingulate: Arc<dyn ModuleService>, fixture: &DesktopConsent) -> ConsentHandler {
    ConsentHandler::new(
        cingulate,
        Arc::new(fixture.directory()),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_clock(now)
}

async fn local_statement_case(rsa: bool, approve: bool) -> Value {
    use crate::approval_public_key::fixture;
    let store = DesktopConsent::new();
    let p256 = registered_key();
    let bytes = if rsa { fixture::SPKI } else { &p256 };
    let status = register_local(&store, bytes);
    let request = desktop_request();
    let card = desktop_card(&request);
    let choice = if approve { "approve" } else { "decline" };
    let statement = local_statement(&card, &status, approve);
    let signature = if rsa {
        fixture::sign(&statement, false).to_vec()
    } else {
        signed_low_s_p256(&statement)
    };
    let record = local_record(choice, &statement, &signature);
    let answer = record.clone();
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answer.clone())),
        other => panic!("unexpected {other}"),
    });
    let (approvals, serving) =
        running_approvals(cingulate.clone(), vec!["config-plan-local/v1".into()]).await;
    let handler = local_handler(approvals, &store);
    let expected = if approve {
        Ok(())
    } else {
        Err(Check::Decision)
    };
    let checked = handler.check_answer(&record, &card).await.map(drop);
    assert_eq!(checked, expected);
    let (reply, proof) = handler
        .handle_with_proof(request.clone(), BUDGET, CancellationToken::new())
        .await;
    let outcome = if approve {
        assert_eq!(reply, approved(&request));
        assert_proof_bytes(proof.unwrap(), &statement, &signature, bytes);
        "approved"
    } else {
        assert_eq!(reply, declined(&request));
        assert!(proof.is_none());
        "declined"
    };
    assert_eq!(cingulate.methods(), ["consent.request", "consent.await"]);
    serving.await.unwrap();
    let key = local_sample_key(&status, bytes);
    json!({
        "name": format!("local_{}_{}", key["form"].as_str().unwrap(), choice),
        "card": local_sample_card(&request, &card),
        "local_registered_key": key,
        "answer": record,
        "approval_check_failed": checked.err().map(Check::name),
        "outcome": outcome,
    })
}

/// The local app's second key approves no settings change, neither in the name
/// of the first key nor in its own.
#[tokio::test]
async fn local_config_consent_refuses_the_second_key() {
    use crate::tap_key::fixture::{params, public_key, sign};
    const TAP: u8 = 0x71;
    let fixture = DesktopConsent::new();
    let first = registered_key();
    let status = register_local(&fixture, &first);
    let request = json!({
        "method": crate::tap_key::LOCAL_REGISTER,
        "params": params(&first, TAP, signed_low_s_p256),
    });
    let reply = crate::tap_key::handle(
        fixture.store.clone(),
        Some(tokio_util::sync::CancellationToken::new()),
        tokio_util::sync::CancellationToken::new(),
        &request,
    )
    .await;
    assert!(
        matches!(reply, subc_client_rs::HandlerOutcome::Response(_)),
        "{reply:?}"
    );
    let card = desktop_card(&desktop_request());
    let handler = local_handler(
        FakeCingulate::new(|method, _, _| panic!("{method}")),
        &fixture,
    );
    let own = json!({"fingerprint": crate::approval_public_key::key_fingerprint(&public_key(TAP))});
    for (named, refusal) in [(&status, Check::Signature), (&own, Check::Key)] {
        let statement = local_statement(&card, named, true);
        let record = local_record("approve", &statement, &sign(TAP, &statement));
        assert_eq!(
            handler.check_answer(&record, &card).await.unwrap_err(),
            refusal
        );
    }
}

async fn local_replaced_key() -> Value {
    let store = DesktopConsent::new();
    let old = registered_key();
    let replacement = crate::approval_public_key::fixture::SPKI;
    let status = register_local(&store, &old);
    let request = desktop_request();
    let card = desktop_card(&request);
    let statement = local_statement(&card, &status, true);
    let record = local_record("approve", &statement, &signed_low_s_p256(&statement));
    let handler = local_handler(
        FakeCingulate::new(|method, _, _| panic!("{method}")),
        &store,
    );
    assert_proof(
        handler.check_answer(&record, &card).await.ok(),
        &record,
        &old,
    );
    let replaced_status = register_local(&store, replacement);
    let check = handler.check_answer(&record, &card).await.unwrap_err();
    assert_eq!(check, Check::Key);
    json!({
        "name": "local_key_replaced",
        "card": local_sample_card(&request, &card),
        "previous_local_key": local_sample_key(&status, &old),
        "local_registered_key": local_sample_key(&replaced_status, replacement),
        "answer": record,
        "approval_check_failed": check.name(),
        "reason_code": check.report_code(),
        "outcome": "refused",
    })
}

#[tokio::test]
async fn local_config_consent_paired_key_cannot_supply_local_slot() {
    let fixture = DesktopConsent::new();
    fixture.vouch(&registered_key());
    let request = desktop_request();
    let card = desktop_card(&request);
    let status =
        json!({"fingerprint": crate::approval_public_key::key_fingerprint(&registered_key())});
    let local = local_statement(&card, &status, true);
    let handler = local_handler(
        FakeCingulate::new(|method, _, _| panic!("{method}")),
        &fixture,
    );
    assert_eq!(
        handler
            .check_answer(
                &local_record("approve", &local, &signed_p256(&local, &signing_key())),
                &card
            )
            .await
            .map(drop),
        Err(Check::Key)
    );
}

#[tokio::test]
async fn local_config_consent_local_key_cannot_supply_paired_slot() {
    let fixture = DesktopConsent::new();
    register_local(&fixture, &registered_key());
    let card = desktop_card(&desktop_request());
    let paired = desktop_statement(&card);
    let handler = local_handler(
        FakeCingulate::new(|method, _, _| panic!("{method}")),
        &fixture,
    );
    let mut record = signed_record("approve", &paired, &signed_p256(&paired, &signing_key()));
    record["answered_device"] = json!(desktop().fingerprint());
    assert_eq!(
        handler.check_answer(&record, &card).await.unwrap_err(),
        Check::Key
    );
}

#[derive(Clone, Copy)]
enum RouteMismatch {
    LocalOnPaired,
    PairedOnLocal,
    Both,
    Neither,
    WrongDevice,
}

async fn local_route_mismatch(case: RouteMismatch) -> Value {
    let fixture = DesktopConsent::new();
    // Both slots have exactly the same key: the signature is not enough to
    // distinguish the route that supplied the answer.
    let status = register_local(&fixture, &registered_key());
    fixture.vouch(&registered_key());
    let request = desktop_request();
    let card = desktop_card(&request);
    let local = matches!(case, RouteMismatch::LocalOnPaired | RouteMismatch::Both);
    let statement = if local {
        local_statement(&card, &status, true)
    } else {
        desktop_statement(&card)
    };
    let mut record = signed_record("approve", &statement, &signed_low_s_p256(&statement));
    let fingerprint = desktop().fingerprint();
    let name = match case {
        RouteMismatch::LocalOnPaired => {
            record["answered_device"] = json!(fingerprint);
            "local_statement_on_paired_route"
        }
        RouteMismatch::PairedOnLocal => {
            record["answered_surface"] = json!("operator_app");
            "paired_statement_on_local_route"
        }
        RouteMismatch::Both => {
            record["answered_device"] = json!(fingerprint);
            record["answered_surface"] = json!("operator_app");
            "both_answering_members"
        }
        RouteMismatch::Neither => "neither_answering_member",
        RouteMismatch::WrongDevice => {
            record["answered_device"] = json!(phone().fingerprint());
            "paired_answer_from_wrong_device"
        }
    };
    let answer = record.clone();
    let mut first = true;
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.await" if std::mem::take(&mut first) => Reply::Now(Ok(answer.clone())),
        "consent.await" => Reply::Now(Ok(json!({"state": "expired"}))),
        "consent.report_unverified" => Reply::Now(Ok(json!({"state": "pending"}))),
        other => panic!("unexpected {other}"),
    });
    let handler = local_handler(cingulate.clone(), &fixture);
    assert_eq!(
        handler.check_answer(&record, &card).await.map(drop),
        Err(Check::Device),
        "{name}"
    );
    let settled = handler
        .follow_card("el_1", &card, Some(Instant::now() + BUDGET))
        .await;
    assert!(matches!(settled, Settled::Over), "{name}");
    assert_eq!(
        cingulate.methods(),
        [
            "consent.await",
            "consent.report_unverified",
            "consent.await"
        ],
        "{name}"
    );
    let reports = cingulate.params("consent.report_unverified");
    assert_eq!(
        reports,
        [json!({"elicitation_id": "el_1", "answer_seq": 1, "code": "key"})]
    );
    json!({
        "name": name,
        "card": local_sample_card(&request, &card),
        "local_registered_key": local_sample_key(&status, &registered_key()),
        "paired_device": answering_device("app", Some(("p256_sec1", &registered_key()))),
        "answer": record,
        "report_unverified": reports[0],
        "outcome": "refused",
    })
}

#[tokio::test]
async fn local_config_consent_refuses_both_answering_members() {
    local_route_mismatch(RouteMismatch::Both).await;
}

#[tokio::test]
async fn local_config_consent_refuses_neither_answering_member() {
    local_route_mismatch(RouteMismatch::Neither).await;
}

#[tokio::test]
async fn local_config_consent_refuses_mismatched_paired_device() {
    local_route_mismatch(RouteMismatch::WrongDevice).await;
}

/// Approvals behind the production client, with a running catalog entry that
/// provides `capabilities`.
async fn running_approvals(
    cingulate: Arc<FakeCingulate>,
    capabilities: Vec<String>,
) -> (Arc<ManagementService>, tokio::task::JoinHandle<()>) {
    use subc_control::{CatalogEntry, CatalogState};
    use subc_protocol::manifest::CapabilityDeclarations;

    let entry = |module, capabilities: Vec<String>| {
        let mut entry = CatalogEntry::new(module, vec![], vec![]);
        entry.state = Some(CatalogState::Running);
        entry.capabilities = Some(CapabilityDeclarations {
            provides: capabilities,
            requires: vec![],
            must_never_reach: vec![],
        });
        entry
    };
    let entries = vec![
        entry("cingulate", capabilities),
        entry("another-module", vec!["config-plan-local/v1".to_owned()]),
    ];
    let (catalog, serving, _, _) =
        crate::subc::tests::phone_catalog_script_modules(vec![(None, 1, entries, Duration::ZERO)])
            .await;
    (
        Arc::new(ManagementService::cingulate(cingulate, catalog)),
        serving,
    )
}

async fn local_filing(supports_local: bool) -> Value {
    let fixture = DesktopConsent::new();
    let bytes = registered_key();
    let status = register_local(&fixture, &bytes);
    let request = desktop_request();
    let card = desktop_card(&request);
    let statement = local_statement(&card, &status, false);
    let answer = local_record("decline", &statement, &signed_low_s_p256(&statement));
    let submitted = answer.clone();
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(submitted.clone())),
        other => panic!("unexpected {other}"),
    });
    let mut capabilities = vec!["consent/v1".to_owned()];
    if supports_local {
        capabilities.push("config-plan-local/v1".to_owned());
    }
    let (approvals, serving) = running_approvals(cingulate.clone(), capabilities.clone()).await;
    let reply = local_handler(approvals, &fixture)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    let (filed_card, outcome) = if supports_local {
        assert_eq!(reply, declined(&request));
        assert_eq!(cingulate.methods(), ["consent.request", "consent.await"]);
        let mut filing = cingulate.params("consent.request").pop().unwrap();
        let correlation = filing["binding"]["correlation"].as_str().unwrap();
        assert_eq!(hex::decode(correlation).unwrap().len(), 16);
        remove_dedup_key(&mut filing);
        filing["binding"]["correlation"] = json!(SAMPLE_CORRELATION);
        (Some(sample_card(&card, filing)), "declined")
    } else {
        let ConsentReply::Error { code, .. } = reply else {
            panic!("expected unavailable, got {reply:?}");
        };
        assert_eq!(code, SURFACE_UNAVAILABLE);
        assert!(cingulate.methods().is_empty());
        (None, code)
    };
    serving.await.unwrap();
    json!({
        "name": if supports_local { "local_key_only_with_support" } else { "local_key_only_without_support" },
        "cingulate_capabilities_provided": capabilities,
        "paired_key_registered": false,
        "local_registered_key": local_sample_key(&status, &bytes),
        "card": filed_card,
        "answer": supports_local.then_some(answer),
        "outcome": outcome,
    })
}

#[tokio::test]
async fn local_config_consent_vectors_match_production() {
    use sha2::Digest;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/config-consent-vectors-v8.0");
    let statements = json!({
        "version": "8.0",
        "local_statement_version": LOCAL_STATEMENT_VERSION,
        "paired_statement_version": STATEMENT_VERSION,
        "computer": COMPUTER_HEX,
        "cases": [
            local_statement_case(false, true).await,
            local_statement_case(false, false).await,
            local_statement_case(true, true).await,
            local_statement_case(true, false).await,
            local_replaced_key().await,
            local_route_mismatch(RouteMismatch::PairedOnLocal).await,
            local_route_mismatch(RouteMismatch::LocalOnPaired).await,
        ],
    });
    let filings =
        json!({"version": "8.0", "cases": [local_filing(true).await, local_filing(false).await]});

    let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR").map(std::path::PathBuf::from);
    if let Some(output) = &output {
        std::fs::create_dir_all(output).unwrap();
    }
    let compare_or_write = |name, contents| {
        if let Some(output) = &output {
            std::fs::write(output.join(name), contents).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(dir.join(name)).unwrap(),
                contents,
                "{name}"
            );
        }
    };
    let mut sums = format!(
        "{:x}  README.md\n",
        sha2::Sha256::digest(std::fs::read(dir.join("README.md")).unwrap())
    );
    for (name, value) in [("filings.json", filings), ("statements.json", statements)] {
        let generated = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        sums.push_str(&format!(
            "{:x}  {name}\n",
            sha2::Sha256::digest(generated.as_bytes())
        ));
        compare_or_write(name, generated);
    }
    compare_or_write("SHA256SUMS", sums);
}

const DAEMON_PLAN_COMMIT: &str = "b9fcb3943eef576b8e056fb661d8e46a548131b5";
const SAMPLE_DEDUP_KEY: &str = "101112131415161718191a1b1c1d1e1f";

/// The digest the daemon's published samples show wherever a real one depends
/// on the machine that made the sample.
fn placeholder_digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn present() -> Value {
    json!({"state": "present", "digest": placeholder_digest()})
}

fn demo_schema(properties: Value) -> Value {
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "unevaluatedProperties": false,
        "x-ck-layers": ["user"],
        "x-ck-apply": "live",
        "properties": properties,
    });
    // The daemon only plans for a module whose declaration it accepted.
    subc_config::Schema::new(schema.clone()).unwrap();
    schema
}

fn demo_daemon_file() -> Value {
    json!({"version": 1, "modules": {"demo": {
        "program": "/home/example/program", "registration_channel": true
    }}})
}

/// Everything the daemon has approved, or is asked to approve, as its plan
/// stores it under `previous` and `snapshot`.
fn daemon_snapshot(daemon_file: &Value, schema: &Value, layer: &Value) -> Value {
    // The daemon hides credential references before it stores the file.
    let layer = subc_config::Schema::new(schema.clone())
        .unwrap()
        .record(layer)
        .unwrap();
    let captured = |value: Value| {
        json!({"kind": "value", "value": {
            "state": present(), "value": {"kind": "value", "value": value}
        }})
    };
    json!({
        "\"Daemon\"": captured(daemon_file.clone()),
        "{\"Declaration\":\"demo\"}": captured(json!({
            "op": "config.declare", "project_dirs": [], "schema": schema,
            "user_file": "/home/example/cortexkit/demo.jsonc",
        })),
        "{\"Entry\":\"demo\"}": captured(daemon_file["modules"]["demo"].clone()),
        "{\"Layer\":{\"module\":\"demo\",\"path\":\"/home/example/cortexkit/demo.jsonc\"}}":
            captured(layer),
        "{\"Program\":{\"module\":\"demo\",\"path\":\"/home/example/program\"}}": captured(json!({
            "file": {"platform": "unix", "device": "1", "inode": "1"},
            "length": 15,
            "path": "/home/example/program",
            "raw": subc_config::raw_digest(b"example program"),
        })),
    })
}

fn daemon_plan(previous: Value, snapshot: Value) -> Value {
    json!({
        "base_revision": 1,
        "base_generation": 1,
        "active_generations": {},
        "daemon_incarnation": "example-daemon",
        "input_vector": {"inputs": {"subc.jsonc": present()}},
        "changeset": {
            "fields": [],
            "affected_projects": [],
            "policy_changes": [],
            "launch_manifests": {},
            "apply_plan": {
                "operation": "change",
                "rollback_to": null,
                "review": null,
                "previous": previous,
                "snapshot": snapshot,
                "module_transitions": {},
                "reviewed_programs": {"demo": placeholder_digest()},
            },
        },
    })
}

fn module_transition(kind: subc_config::ApplyKind) -> Value {
    use subc_config::ApplyKind;
    let daemon_restart = kind == ApplyKind::DaemonRestart;
    json!({
        "transition": kind,
        "whole_generation": true,
        "waits_for_next_start": false,
        "waits_for_daemon_restart": daemon_restart,
        "deferred_live_fields": [],
        "explanation": if daemon_restart {
            "The complete generation takes effect when the daemon next restarts. Approval does not restart the daemon or interrupt running modules."
        } else {
            "The complete generation activates only after every required transition and readiness check finishes."
        },
    })
}

/// The plan the daemon makes by itself after someone changed a module's
/// settings file on disk.
fn settings_file_plan(
    properties: Value,
    old_layer: &Value,
    new_layer: &Value,
    mut field: subc_config::FieldChange,
) -> Value {
    let schema = demo_schema(properties);
    let daemon_file = demo_daemon_file();
    let mut plan = daemon_plan(
        daemon_snapshot(&daemon_file, &schema, old_layer),
        daemon_snapshot(&daemon_file, &schema, new_layer),
    );
    for input in ["module:\"demo\"", "settings-files"] {
        plan["input_vector"]["inputs"][input] = present();
    }
    field.old_source = subc_config::Layer::User;
    field.new_source = subc_config::Layer::User;
    plan["changeset"]["apply_plan"]["module_transitions"] =
        json!({"demo": module_transition(field.apply)});
    plan["changeset"]["fields"] = json!([field]);
    plan
}

fn limit_plan(property_apply: Option<subc_config::ApplyKind>) -> Value {
    use subc_config::{ApplyKind, FieldChange, RecordedValue};
    let mut limit = json!({"type": "integer", "description": "Limit", "default": 1});
    if let Some(apply) = property_apply {
        limit["x-ck-apply"] = json!(apply);
    }
    settings_file_plan(
        json!({"limit": limit}),
        &json!({"limit": 1}),
        &json!({"limit": 4}),
        FieldChange::new(
            "demo",
            "/limit",
            RecordedValue::new(json!(1)),
            RecordedValue::new(json!(4)),
            property_apply.unwrap_or(ApplyKind::Live),
        ),
    )
}

fn credential_plan() -> Value {
    use subc_config::{ApplyKind, FieldChange, RecordedValue};
    let old = json!({"vault_ref": "example-reference-old"});
    let new = json!({"vault_ref": "example-reference-new"});
    settings_file_plan(
        json!({"credential": {
            "type": "object", "description": "Credential reference",
            "x-ck-kind": "credential_ref", "x-ck-required": true,
        }}),
        &json!({"credential": old}),
        &json!({"credential": new}),
        FieldChange::new(
            "demo",
            "/credential",
            RecordedValue::redacted(&old).unwrap(),
            RecordedValue::redacted(&new).unwrap(),
            ApplyKind::Live,
        ),
    )
}

/// The plan for two settings edited at once, for example from a terminal. The
/// daemon adds the file it will write.
fn two_edits_plan() -> Value {
    use subc_config::{ApplyKind, FieldChange, RecordedValue};
    let limit = |description| json!({"type": "integer", "description": description, "default": 1});
    let mut plan = settings_file_plan(
        json!({"limit": limit("Limit"), "second_limit": limit("Second limit")}),
        &json!({"limit": 1, "second_limit": 1}),
        &json!({"limit": 4, "second_limit": 9}),
        FieldChange::new(
            "demo",
            "/limit",
            RecordedValue::new(json!(1)),
            RecordedValue::new(json!(4)),
            ApplyKind::Live,
        ),
    );
    let changeset = &mut plan["changeset"];
    let mut second = changeset["fields"][0].clone();
    second["path"] = json!("/second_limit");
    second["new"]["value"] = json!(9);
    changeset["fields"].as_array_mut().unwrap().push(second);
    changeset["apply_plan"]["edit_plan"] = json!({
        "unstamped": false,
        "write_back": [{
            "module_id": "demo",
            "path": "/home/example/cortexkit/demo.jsonc",
            "expected": present(),
            "plan_time_digest": placeholder_digest(),
            "candidate_digest": placeholder_digest(),
        }],
    });
    plan
}

/// The plan for a changed core service file. The daemon puts the whole file on
/// both sides and names no module.
fn core_port_plan() -> Value {
    use subc_config::RecordedValue;
    let schema = demo_schema(json!({
        "limit": {"type": "integer", "description": "Limit", "default": 1}
    }));
    let layer = json!({"limit": 1});
    let [old, new] = [4100, 4200].map(|port| {
        let mut file = demo_daemon_file();
        file["port"] = json!(port);
        file
    });
    let mut plan = daemon_plan(
        daemon_snapshot(&old, &schema, &layer),
        daemon_snapshot(&new, &schema, &layer),
    );
    plan["changeset"]["policy_changes"] = json!([{
        "path": "subc.jsonc", "old": RecordedValue::new(old), "new": RecordedValue::new(new)
    }]);
    plan["changeset"]["apply_plan"]["review"] = json!({"supervisor_reconcile": true});
    plan
}

/// One `project_file_approvals` entry as the daemon writes it. `digest` is of
/// the file's text, or `None` when the person deleted the file.
fn file_approval(operation: &str, layer: &str, digest: Option<&[u8]>) -> Value {
    let mut target = json!({
        "layer": layer,
        "module": "demo",
        "registry_revision": placeholder_digest(),
        "relative_path": ".cortexkit/demo.jsonc",
        "root": format!("/home/example/repos/{layer}"),
        "root_identity": {"platform": "unix", "device": "1", "inode": "1"},
    });
    target[format!("{layer}_id")] = json!(format!("example-{layer}"));
    let mut approval = json!({
        "operation": operation,
        "target": target,
        "candidate_digest": digest.map(subc_config::raw_digest),
    });
    if operation == "write" {
        approval["missing_approved"] = json!(false);
        approval["expected"] = json!({
            "state": "present",
            "digest": subc_config::raw_digest(br#"{"limit":5}"#),
            "identity": {"platform": "unix", "device": "1", "inode": "1"},
        });
    }
    approval
}

/// The plan for approved workspace or project settings files.
fn project_file_plan(approvals: &[Value]) -> Value {
    let mut schema = demo_schema(json!({
        "limit": {"type": "integer", "description": "Limit", "default": 1}
    }));
    schema["x-ck-layers"] = json!(["user", "workspace", "project"]);
    subc_config::Schema::new(schema.clone()).unwrap();
    let mut previous = daemon_snapshot(&demo_daemon_file(), &schema, &json!({"limit": 2}));
    let mut snapshot = previous.clone();
    let tuple_key =
        json!({"ProjectTuple": {"module": "demo", "project": "example-project"}}).to_string();
    let captured = |state: Value| json!({"kind": "value", "value": {"state": state, "value": {"kind": "value", "value": null}}});
    for approval in approvals {
        let target = &approval["target"];
        let path = format!(
            "{}/{}",
            target["root"].as_str().unwrap(),
            target["relative_path"].as_str().unwrap()
        );
        let file_key = json!({"ProjectFile": {"module": "demo", "path": path}}).to_string();
        let removed = approval["candidate_digest"].is_null();
        // A file that is written or removed was approved before.
        if removed || approval["operation"] == "write" {
            previous[&file_key] = captured(present());
            previous[&tuple_key] = captured(present());
        }
        snapshot[&file_key] = captured(if removed {
            json!({"state": "absent"})
        } else {
            present()
        });
    }
    snapshot[&tuple_key] = captured(present());

    let mut plan = daemon_plan(previous, snapshot);
    for input in [
        "module:\"demo\"",
        "project_tuple:[\"demo\",\"example-project\"]",
    ] {
        plan["input_vector"]["inputs"][input] = present();
    }
    plan["changeset"]["affected_projects"] = json!(["example-project"]);
    let apply = &mut plan["changeset"]["apply_plan"];
    apply["tuple_targets"] = json!([{"module": "demo", "project": "example-project"}]);
    apply["project_approval_digests"] = json!({"demo": {"example-project": placeholder_digest()}});
    apply["project_file_approvals"] = json!(approvals);
    plan
}

fn project_write_plan() -> Value {
    use subc_config::{ApplyKind, FieldChange, Layer, RecordedValue};
    let mut plan = project_file_plan(&[file_approval("write", "project", Some(br#"{"limit":8}"#))]);
    let mut field = FieldChange::new(
        "demo",
        "/limit",
        RecordedValue::new(json!(5)),
        RecordedValue::new(json!(8)),
        ApplyKind::Live,
    );
    field.project_id = Some("example-project".into());
    field.old_source = Layer::Project;
    field.new_source = Layer::Project;
    plan["changeset"]["fields"] = json!([field]);
    let apply = &mut plan["changeset"]["apply_plan"];
    apply["edit_plan"] = json!({"unstamped": false, "write_back": []});
    apply["review"] = json!({"edit_registry": {"demo": placeholder_digest()}});
    plan
}

/// The plan for changed settings of the core service itself. `rows` are the
/// changed settings, from their defaults, and `kept` what the file has besides.
fn core_settings_plan(rows: &[(&str, Value, Value)], kept: &Value) -> Value {
    use subc_config::{ApplyKind, FieldChange, Layer, RecordedValue};
    let schema = demo_schema(json!({
        "limit": {"type": "integer", "description": "Limit", "default": 1}
    }));
    let mut previous = daemon_snapshot(&demo_daemon_file(), &schema, &json!({"limit": 1}));
    let mut snapshot = previous.clone();
    let path = "/home/example/cortexkit/daemon.jsonc";
    let layer_key = json!({"Layer": {"module": "daemon", "path": path}}).to_string();
    let captured = |layer: &Value| json!({"kind": "value", "value": {"state": present(), "value": {"kind": "value", "value": layer}}});
    if kept != &json!({}) {
        previous[&layer_key] = captured(kept);
    }
    let mut layer = kept.clone();
    let mut fields = Vec::new();
    for (name, old, new) in rows {
        layer[*name] = new.clone();
        let mut field = FieldChange::new(
            "daemon",
            format!("/{name}"),
            RecordedValue::new(old.clone()),
            RecordedValue::new(new.clone()),
            ApplyKind::Live,
        );
        field.old_source = Layer::Default;
        field.new_source = Layer::User;
        fields.push(field);
    }
    snapshot[&layer_key] = captured(&layer);
    let mut plan = daemon_plan(previous, snapshot);
    plan["input_vector"]["inputs"]["module:\"daemon\""] = present();
    plan["changeset"]["fields"] = json!(fields);
    plan["changeset"]["apply_plan"]["edit_plan"] = json!({
        "unstamped": false,
        "write_back": [{
            "module_id": "daemon",
            "path": path,
            "expected": present(),
            "plan_time_digest": placeholder_digest(),
            "candidate_digest": placeholder_digest(),
        }],
    });
    plan
}

fn safety_level_plan() -> Value {
    let mut plan = core_settings_plan(
        &[
            ("confirm_module_control", json!(false), json!(true)),
            (
                "settings_changes",
                json!("prompt_loosening"),
                json!("prompt_always"),
            ),
        ],
        &json!({
            "confirm_update_undo": true,
            "dangerous_from_terminal": "refuse",
            "routine_actions": "prompt",
            "screen_reader_actions": "check_each_action",
        }),
    );
    plan["changeset"]["apply_plan"]["level_plan"] = json!("locked");
    plan
}

const UNREADABLE_SETTINGS_MESSAGE: &str =
    "configuration must be JSON with unique keys and lossless finite numbers";

fn unreadable_settings_plan() -> Value {
    let mut plan = core_settings_plan(
        &[("routine_actions", json!("app_only"), json!("prompt"))],
        &json!({}),
    );
    plan["changeset"]["apply_plan"]["replaces_invalid_layer"] =
        json!({"module_id": "daemon", "file_error": UNREADABLE_SETTINGS_MESSAGE});
    plan
}

fn daemon_request(plan: Value) -> ConsentRequest {
    ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()
}

/// The plan builder above is written from the daemon's source. The daemon's
/// own published sample of a changed settings file has this digest, so an equal
/// digest shows that every member of the built plan matches it.
#[test]
fn settings_file_plan_reproduces_the_daemons_published_sample() {
    assert_eq!(
        daemon_request(limit_plan(None)).plan_digest.as_str(),
        "sha256:fefda33846e5646f59b94b2b48b3641a908efec44c71dcf21c320f1ea7d67be4"
    );
}

/// Send one daemon request through the production handler and approve its card
/// with this computer's own Desktop key.
async fn restart_or_hidden_case(name: &str, mut plan: Value) -> Value {
    // The module has acknowledged its approved settings, as on a computer in use.
    plan["active_generations"] = json!({"{\"module\":\"demo\",\"project\":null}": 1});
    // The daemon's sample calls its module `demo`. Our samples may only name
    // modules that the vector scanner knows as real or invented.
    let plan = plan.to_string().replace("demo", "example-module");
    let plan = serde_json::from_str(&plan).unwrap();
    let request = daemon_request(plan);
    let body = serde_json::to_value(&request).unwrap();
    let fixture = DesktopConsent::new();
    let status = register_local(&fixture, &registered_key());
    let card = desktop_card(&request);
    let statement = local_statement(&card, &status, true);
    let answer = local_record("approve", &statement, &signed_low_s_p256(&statement));
    let submitted = answer.clone();
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(submitted.clone())),
        other => panic!("unexpected {other}"),
    });
    let (approvals, serving) = running_approvals(
        cingulate.clone(),
        vec![
            "consent/v1".into(),
            "config-plan-local/v1".into(),
            "config-plan-files/v1".into(),
        ],
    )
    .await;
    let reply = local_handler(approvals, &fixture)
        .serve_control_request(body.clone(), CancellationToken::new())
        .await
        .unwrap();
    serving.await.unwrap();
    assert_eq!(reply["decision"], "approved", "{name}");
    assert_eq!(cingulate.methods(), ["consent.request", "consent.await"]);
    let mut filing = cingulate.params("consent.request").pop().unwrap();
    remove_dedup_key(&mut filing);
    filing["binding"]["correlation"] = json!(SAMPLE_CORRELATION);
    filing["dedup_key"] = json!(SAMPLE_DEDUP_KEY);
    json!({
        "name": name,
        "daemon_request": body,
        "card": sample_card(&card, filing),
        "local_statement": serde_json::from_slice::<Value>(&statement).unwrap(),
        "answer": answer,
        "outcome": "approved",
    })
}

fn card_plan(case: &Value) -> &Value {
    &case["card"]["consent_request_params"]["config_plan"]
}

async fn module_restart_case() -> Value {
    let case = restart_or_hidden_case(
        "module_restart",
        limit_plan(Some(subc_config::ApplyKind::ModuleRestart)),
    )
    .await;
    let plan = card_plan(&case);
    assert_eq!(plan["changes"][0]["apply"], "module_restart");
    assert_eq!(
        plan["apply"],
        json!({
            "operation": "change", "rollback_to": null, "review": null,
            "modules": [{
                "module_id": "example-module", "transition": "module_restart", "whole_generation": true,
                "waits_for_next_start": false, "waits_for_daemon_restart": false,
                "deferred_live_fields": [],
                "explanation": "The complete generation activates only after every required transition and readiness check finishes.",
            }],
        })
    );
    case
}

async fn two_edits_case() -> Value {
    let case = restart_or_hidden_case("two_settings_edited", two_edits_plan()).await;
    let plan = card_plan(&case);
    let rows = plan["changes"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        [&rows[0]["path"], &rows[1]["path"]],
        ["/limit", "/second_limit"]
    );
    assert!(plan.get("other_sections").is_none());
    case
}

async fn waits_for_core_restart_case() -> Value {
    let case = restart_or_hidden_case(
        "module_setting_waits_for_core_restart",
        limit_plan(Some(subc_config::ApplyKind::DaemonRestart)),
    )
    .await;
    let plan = card_plan(&case);
    assert_eq!(plan["changes"][0]["apply"], "daemon_restart");
    let module = &plan["apply"]["modules"][0];
    assert_eq!(module["transition"], "daemon_restart");
    assert_eq!(module["waits_for_daemon_restart"], true);
    assert_eq!(plan["apply"]["review"], Value::Null);
    case
}

async fn core_port_case() -> Value {
    let case = restart_or_hidden_case("core_service_port", core_port_plan()).await;
    let plan = card_plan(&case);
    assert_eq!(plan["changes"], json!([]));
    assert_eq!(
        plan["apply"],
        json!({
            "operation": "change", "rollback_to": null,
            "review": {"supervisor_reconcile": true}, "modules": [],
        })
    );
    let policy = &plan["policy_changes"][0];
    assert_eq!(policy["kind"], "subc_jsonc");
    assert_eq!(
        [&policy["old"], &policy["new"]],
        [&json!({"port": 4100}), &json!({"port": 4200})]
    );
    assert!(!plan.to_string().contains("restart"));
    case
}

async fn credential_case() -> Value {
    let case = restart_or_hidden_case("credential_reference", credential_plan()).await;
    let row = &card_plan(&case)["changes"][0];
    for side in ["old", "new"] {
        let value = row[side].as_object().unwrap();
        assert_eq!(value.len(), 3);
        assert_eq!(value["kind"], "redacted");
        assert_eq!(value["redacted"], true);
        assert!(value["digest"].as_str().unwrap().starts_with("sha256:"));
    }
    assert_ne!(row["old"]["digest"], row["new"]["digest"]);
    assert!(!case.to_string().contains("example-reference"));
    case
}

/// The card for one workspace or project settings file.
async fn project_file_case(name: &str, plan: Value, operation: &str, scope: &str) -> Value {
    let case = restart_or_hidden_case(name, plan).await;
    let plan = card_plan(&case);
    assert_eq!(
        plan["files"],
        json!([{
            "module_id": "example-module",
            "operation": operation,
            "scope": scope,
            "scope_id": format!("example-{scope}"),
            "folder": format!("/home/example/repos/{scope}"),
            "file": ".cortexkit/example-module.jsonc",
        }]),
        "{name}"
    );
    assert_eq!(plan["affected_projects"], json!(["example-project"]));
    assert!(plan.get("other_sections").is_none(), "{name}");
    case
}

async fn project_file_written_case() -> Value {
    let case = project_file_case(
        "project_file_written",
        project_write_plan(),
        "write",
        "project",
    )
    .await;
    let row = &card_plan(&case)["changes"][0];
    assert_eq!([&row["old"], &row["new"]], [&json!(5), &json!(8)]);
    assert_eq!(row["project_id"], "example-project");
    case
}

async fn workspace_file_accepted_case() -> Value {
    let plan = project_file_plan(&[file_approval("adopt", "workspace", Some(b"{}\n"))]);
    let case = project_file_case("workspace_file_accepted", plan, "adopt", "workspace").await;
    assert_eq!(card_plan(&case)["changes"], json!([]));
    case
}

async fn project_file_removed_case() -> Value {
    let plan = project_file_plan(&[file_approval("adopt", "project", None)]);
    let case = project_file_case("project_file_removed", plan, "removed", "project").await;
    assert_eq!(card_plan(&case)["changes"], json!([]));
    case
}

/// `approval` for the project's other folder.
fn in_second_folder(mut approval: Value) -> Value {
    approval["target"]["root"] = json!("/home/example/repos/project-second");
    approval["target"]["root_identity"]["inode"] = json!("2");
    approval
}

async fn project_file_moved_case() -> Value {
    let plan = project_file_plan(&[
        file_approval("adopt", "project", None),
        in_second_folder(file_approval("adopt", "project", Some(b"{}\n"))),
    ]);
    let case = restart_or_hidden_case("project_file_moved", plan).await;
    let plan = card_plan(&case);
    let row = |operation: &str, folder: &str| {
        json!({
            "module_id": "example-module", "operation": operation,
            "scope": "project", "scope_id": "example-project",
            "folder": folder, "file": ".cortexkit/example-module.jsonc",
        })
    };
    assert_eq!(
        plan["files"],
        json!([
            row("removed", "/home/example/repos/project"),
            row("adopt", "/home/example/repos/project-second"),
        ])
    );
    assert_eq!(plan["changes"], json!([]));
    assert!(plan.get("other_sections").is_none());
    case
}

async fn safety_level_case() -> Value {
    let case = restart_or_hidden_case("safety_level_locked", safety_level_plan()).await;
    let plan = card_plan(&case);
    assert_eq!(plan["safety_level"], json!({"old": null, "new": "locked"}));
    assert_eq!(plan["changes"].as_array().unwrap().len(), 2);
    assert!(plan.get("other_sections").is_none());
    case
}

async fn unreadable_settings_case() -> Value {
    let case =
        restart_or_hidden_case("unreadable_settings_replaced", unreadable_settings_plan()).await;
    let plan = card_plan(&case);
    assert_eq!(
        plan["replaces_unreadable_settings"],
        json!({"module_id": "daemon", "message": UNREADABLE_SETTINGS_MESSAGE})
    );
    assert_eq!(plan["changes"].as_array().unwrap().len(), 1);
    assert!(plan.get("other_sections").is_none());
    case
}

#[tokio::test]
async fn restart_and_hidden_config_consent_vectors_match_production() {
    use sha2::Digest;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/config-consent-vectors-v8.1");
    let fixture = DesktopConsent::new();
    let key = registered_key();
    let status = register_local(&fixture, &key);
    let generated = json!({
        "version": "8.1",
        "local_statement_version": LOCAL_STATEMENT_VERSION,
        "computer": COMPUTER_HEX,
        "daemon_source_commit": DAEMON_PLAN_COMMIT,
        "local_registered_key": local_sample_key(&status, &key),
        "cases": [
            module_restart_case().await,
            waits_for_core_restart_case().await,
            core_port_case().await,
            credential_case().await,
            two_edits_case().await,
            project_file_written_case().await,
            workspace_file_accepted_case().await,
            project_file_removed_case().await,
            project_file_moved_case().await,
            safety_level_case().await,
            unreadable_settings_case().await,
        ],
    });
    let cases = format!("{}\n", serde_json::to_string_pretty(&generated).unwrap());
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    let sums = format!(
        "{:x}  README.md\n{:x}  cases.json\n",
        sha2::Sha256::digest(readme),
        sha2::Sha256::digest(cases.as_bytes()),
    );
    let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR").map(std::path::PathBuf::from);
    if let Some(output) = &output {
        std::fs::create_dir_all(output).unwrap();
    }
    for (name, contents) in [("cases.json", cases), ("SHA256SUMS", sums)] {
        if let Some(output) = &output {
            std::fs::write(output.join(name), contents).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(dir.join(name)).unwrap(),
                contents,
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn desktop_consent_vectors_match_production() {
    use sha2::Digest;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/config-consent-v7.0");
    let cases = [
        DesktopCase::P256,
        DesktopCase::Rsa,
        DesktopCase::Removed,
        DesktopCase::WrongSigner,
        DesktopCase::RsaOnPhone,
    ]
    .map(desktop_case);
    let statements = json!({
        "version": "7.0",
        "statement_version": STATEMENT_VERSION,
        "computer": COMPUTER_HEX,
        "cases": cases,
    });
    let filings = json!({
        "version": "7.0",
        "cases": [desktop_filing(true).await, desktop_filing(false).await],
    });
    let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR").map(std::path::PathBuf::from);
    if let Some(output) = &output {
        std::fs::create_dir_all(output).unwrap();
    }
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    let mut sums = format!("{:x}  README.md\n", sha2::Sha256::digest(readme));
    for (name, value) in [("filings.json", filings), ("statements.json", statements)] {
        let generated = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
        sums.push_str(&format!(
            "{:x}  {name}\n",
            sha2::Sha256::digest(generated.as_bytes())
        ));
        if let Some(output) = &output {
            std::fs::write(output.join(name), generated).unwrap();
        } else {
            assert_eq!(
                std::fs::read_to_string(dir.join(name)).unwrap(),
                generated,
                "{name}"
            );
        }
    }
    if let Some(output) = &output {
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

#[test]
fn desktop_consent_v71_p256_forms_match_production() {
    use p256::ecdsa::Signature;
    use sha2::Digest;

    let published = vector("config-consent-v7.0/statements.json");
    let mut case = published["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "desktop_p256")
        .unwrap()
        .clone();
    let decode = |field: &Value| URL_SAFE_NO_PAD.decode(field.as_str().unwrap()).unwrap();
    let statement = decode(&case["statement_b64url"]);
    let key = decode(&case["answering_device"]["registered_key"]["public_key_b64url"]);
    let high_der = decode(&case["signature_b64url"]);
    let low = Signature::from_der(&high_der)
        .unwrap()
        .normalize_s()
        .expect("the published v7.0 P-256 signature has high S");
    assert!(low.normalize_s().is_none());
    let low_der = low.to_der();

    let fixture = DesktopConsent::new();
    fixture.vouch(&key);
    let card = desktop_card(&desktop_request());
    let directory = fixture.directory();
    for (form, signature) in [
        ("high S", high_der.as_slice()),
        ("low S", low_der.as_bytes()),
    ] {
        assert_eq!(
            verify_desktop(&directory, &card, &statement, signature),
            Ok(()),
            "{form}"
        );
        assert_proof_bytes(
            desktop_proof(&directory, &card, &statement, signature).unwrap(),
            &statement,
            signature,
            &key,
        );
    }

    case["name"] = json!("desktop_p256_low_s");
    case["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(low_der.as_bytes()));
    let document = json!({
        "version": "7.1",
        "statement_version": STATEMENT_VERSION,
        "computer": COMPUTER_HEX,
        "cases": [case],
    });
    let generated = format!("{}\n", serde_json::to_string_pretty(&document).unwrap());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/config-consent-v7.1");
    let sums = format!(
        "{:x}  README.md\n{:x}  statements.json\n",
        sha2::Sha256::digest(std::fs::read(dir.join("README.md")).unwrap()),
        sha2::Sha256::digest(generated.as_bytes()),
    );
    if let Some(output) = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("statements.json"), generated).unwrap();
        std::fs::write(output.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(dir.join("statements.json")).unwrap(),
            generated
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

#[tokio::test]
async fn an_inconsistent_request_is_refused_without_a_card() {
    let mut request = request();
    request.base_revision += 1;
    assert!(!request.is_consistent());
    let cingulate = FakeCingulate::new(|method, _, _| panic!("unexpected {method}"));
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request.clone(), BUDGET, CancellationToken::new())
        .await;
    assert_eq!(
        reply,
        ConsentReply::unavailable("the request binding does not describe its plan")
    );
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
    assert_eq!(
        extra_control_ops(CONSENT_V1_SERVED),
        ["consent/v1", "consent.waits/v1", "consent.strict/v1"]
    );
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
    let sample = vector("config-plan-v2/filing.json");
    let request = changed_request(|plan| {
        plan["changeset"]["policy_changes"] = json!([{"example": true}]);
    });
    let filing = filing_params(&request, &"a".repeat(32), 300_000, false).unwrap();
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

fn changed_request(change: impl FnOnce(&mut Value)) -> ConsentRequest {
    let mut plan = serde_json::to_value(request().plan).unwrap();
    change(&mut plan);
    ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()
}

/// Daemon-shaped inputs are written independently of the expected card rows:
/// recorded field values, path-tagged policies and map-keyed program inputs.
fn sample_request(name: &str) -> ConsentRequest {
    changed_request(|plan| {
        plan["base_revision"] = json!(42);
        let c = &mut plan["changeset"];
        c["fields"][0]["path"] = json!("settings.enabled");
        if name == "filing" {
            c["policy_changes"] = json!([{"example": true}]);
            return;
        }
        c["affected_projects"] = json!(["example-project"]);
        c["apply_plan"] = json!({
            "operation": "change", "rollback_to": null,
            "review": {"supervisor_reconcile": true},
            "module_transitions": {
                "example-module": {
                    "transition": "module_restart", "whole_generation": true,
                    "waits_for_next_start": false, "waits_for_daemon_restart": false,
                    "deferred_live_fields": ["settings.enabled"],
                    "explanation": "Restart the module to apply its new settings."
                }
            },
            "previous": {"private_commit_material": true},
            "snapshot": {"private_commit_material": true},
            "reviewed_programs": {"private_commit_material": true}
        });
        c["policy_changes"] = json!([
            {"path": "declaration", "module_id": "example-module", "old": null,
             "new": {"read": true}, "reason": "Allow project reads"},
            {"path": "subc.jsonc", "old": {"redacted": true}, "new": {"redacted": true}},
            {"path": "reviewed_program", "module_id": "example-module", "old": null, "new": "bin/tool"}
        ]);
        c["launch_manifests"] = json!({"example-module": {
            "origin": "project", "program:bin/tool": {"old": null, "new": {"program": "bin/tool", "args": ["--safe"]}}
        }});
        match name {
            "plain-change" => {
                c["policy_changes"] = json!([]);
                c["launch_manifests"] = json!({});
            }
            "change-all-sections" => {}
            "program-only" => {
                c["fields"] = json!([]);
                c["policy_changes"] = json!([]);
            }
            "layer-file-only" => {
                c["fields"] = json!([]);
                c["launch_manifests"] = json!({});
                c["apply_plan"] = json!({"operation":"change", "rollback_to":null, "review":null, "module_transitions":{}});
                // The daemon has not emitted layer_file rows yet; use the
                // published Cingulate facts without exposing file contents.
                c["policy_changes"] = json!([{
                    "kind":"layer_file", "module_id":"example-module", "layer":"user",
                    "old":{"sha256":"a".repeat(64), "bytes":42}, "new":{"absent":true}
                }]);
            }
            "rollback" => {
                c["apply_plan"]["operation"] = json!("rollback");
                c["apply_plan"]["rollback_to"] = json!(41);
            }
            "unknown-transition" => {
                c["apply_plan"]["module_transitions"]["example-module"]["transition"] =
                    json!("future")
            }
            "over-cap-list" => {
                c["affected_projects"] =
                    json!((0..65).map(|i| format!("project-{i}")).collect::<Vec<_>>())
            }
            _ => panic!("unknown sample {name}"),
        }
    })
}

#[test]
fn typed_filings_match_cingulates_published_samples() {
    for name in [
        "filing",
        "change-all-sections",
        "program-only",
        "layer-file-only",
        "rollback",
        "unknown-transition",
    ] {
        let sample = vector(&format!("config-plan-v2/{name}.json"));
        let request = sample_request(name);
        let filing = filing_params(&request, "fake-correlation", 300_000, false).unwrap();
        let mut expected = sample["params"]["config_plan"].clone();
        expected["plan_digest"] = json!(request.plan_digest.as_str());
        expected["base_revision"] = json!(request.base_revision.to_string());
        if name == "filing" {
            // A daemon policy list cannot produce the sample's raw object.
            expected["other_sections"]["policy_changes"] = json!([{"example":true}]);
        }
        if name == "unknown-transition" {
            let mut unknown = expected["apply"]["modules"][0].clone();
            unknown.as_object_mut().unwrap().remove("module_id");
            expected["apply"]["modules"] = json!([]);
            expected["other_sections"] =
                json!({"apply_plan":{"module_transitions":{"example-module":unknown}}});
            assert!(
                serde_json::to_vec(&filing["config_plan"]["other_sections"])
                    .unwrap()
                    .len()
                    <= 16_384
            );
        }
        assert_eq!(filing["config_plan"], expected, "{name}");
        assert_eq!(
            filing["binding"],
            json!({
                "correlation":"fake-correlation", "plan_digest":request.plan_digest.as_str(),
                "base_revision":request.base_revision.to_string(), "input_vector":request.input_vector
            })
        );
        assert!(serde_json::to_vec(&filing["binding"]).unwrap().len() <= 4096);
    }
}

fn v3_sample_request(name: &str) -> ConsentRequest {
    let base = match name {
        "flag-only" | "target-flag" | "active-flag" | "route-rebind" => "change-all-sections",
        _ => name,
    };
    let mut plan = serde_json::to_value(sample_request(base).plan).unwrap();
    let c = &mut plan["changeset"];
    match name {
        "rollback" => {
            c["apply_plan"]["rollback_programs"] = json!([{
                "module_id":"example-module", "input":"bin/tool",
                "reason":"program changed since that version",
                "approved_then":{"program":"bin/tool", "sha256":"a".repeat(64)},
                "on_disk_now":{"program":"bin/tool", "sha256":"b".repeat(64)}
            }]);
            c["launch_manifests"]["example-module"]["program_changed_since_target"] = json!(true);
            c["launch_manifests"]["example-module"]["program_changed_since_active"] = json!(true);
        }
        "flag-only" => {
            c["fields"] = json!([]);
            c["policy_changes"] = json!([]);
            c["launch_manifests"] = json!({"example-module":{"program_changed_since_active":true}});
        }
        "target-flag" | "active-flag" => {
            let flag = if name == "target-flag" {
                "program_changed_since_target"
            } else {
                "program_changed_since_active"
            };
            c["launch_manifests"]["example-module"][flag] = json!(true);
        }
        "route-rebind" => {
            c["launch_manifests"] = json!({});
            let module = &mut c["apply_plan"]["module_transitions"]["example-module"];
            module["transition"] = json!("route_rebind");
            module["whole_generation"] = json!(false);
            module["explanation"] =
                json!("This module's open connections close and reopen under the new settings.");
        }
        _ => {}
    }
    ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()
}

#[test]
fn typed_filings_match_cingulates_v3_published_samples() {
    for name in [
        "filing",
        "change-all-sections",
        "program-only",
        "layer-file-only",
        "rollback",
        "flag-only",
        "route-rebind",
    ] {
        let sample = vector(&format!("config-plan-v3/{name}.json"));
        let request = v3_sample_request(name);
        let filing = filing_params(&request, "fake-correlation", 300_000, false).unwrap();
        let mut expected = sample["params"]["config_plan"].clone();
        expected["plan_digest"] = json!(request.plan_digest.as_str());
        expected["base_revision"] = json!(request.base_revision.to_string());
        assert_eq!(filing["config_plan"], expected, "{name}");
        assert_eq!(
            filing["binding"],
            json!({
                "correlation":"fake-correlation", "plan_digest":request.plan_digest.as_str(),
                "base_revision":request.base_revision.to_string(), "input_vector":request.input_vector
            })
        );
        assert!(serde_json::to_vec(&filing["binding"]).unwrap().len() <= 4096);
    }
}

#[test]
fn known_values_share_the_recorded_value_sanitiser_and_optional_reason() {
    let request = changed_request(|plan| {
        plan["changeset"]["policy_changes"] = json!([
            {"path":"declaration", "module_id":"example-module", "old":{"kind":"value", "value":false}, "new":{"kind":"value", "value":true}},
            {"path":"subc.jsonc", "old":{"redacted":true}, "new":{"redacted":true}}
        ]);
        plan["changeset"]["launch_manifests"] = json!({"example-module":{
            "origin":"other", "program:bin/tool":{"old":{"kind":"value", "value":null}, "new":{"kind":"value", "value":"bin/tool"}}
        }});
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    let policies = &filing["config_plan"]["policy_changes"];
    assert_eq!(
        policies[0],
        json!({"kind":"declaration", "module_id":"example-module", "old":false, "new":true})
    );
    assert!(policies[0].get("reason").is_none());
    assert_eq!(policies[1]["old"], json!({"redacted":true}));
    assert_eq!(
        filing["config_plan"]["launch_manifests"][0]["programs"][0],
        json!({"input":"bin/tool", "old":null, "new":"bin/tool"})
    );
}

#[test]
fn commit_material_is_omitted_and_unknown_content_is_preserved() {
    let mut plan = serde_json::to_value(sample_request("change-all-sections").plan).unwrap();
    let c = &mut plan["changeset"];
    for member in ["reviewed_programs", "previous", "snapshot"] {
        c["apply_plan"][member] = json!({"not_card_material":"x".repeat(20_000)});
    }
    c["apply_plan"]["future_member"] = json!({"keep":true});
    c["apply_plan"]["review"] = json!({"development_widening":{"keep":true}});
    c["policy_changes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"future_policy", "keep":true}));
    c["launch_manifests"]["example-module"]["future_member"] = json!({"keep":true});
    let expected_manifest = c["launch_manifests"].clone();
    let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    let card = &filing["config_plan"];
    assert_eq!(
        card["other_sections"],
        json!({
            "apply_plan":{"future_member":{"keep":true}, "review":{"development_widening":{"keep":true}}},
            "policy_changes":[{"path":"future_policy", "keep":true}],
            "launch_manifests":expected_manifest
        })
    );
    assert_eq!(card["apply"]["review"], Value::Null);
    assert!(card.get("launch_manifests").is_none());
    assert!(!card.to_string().contains("not_card_material"));
    for member in ["reviewed_programs", "previous", "snapshot"] {
        assert!(!card.to_string().contains(member));
    }
    let development = changed_request(|plan| {
        plan["changeset"]["launch_manifests"] = json!({"example-module":{"origin":"development", "program:bin/tool":{"old":null, "new":"bin/tool"}}});
    });
    let filing = filing_params(&development, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["other_sections"]["launch_manifests"],
        json!(development.plan.changeset.launch_manifests)
    );
}

/// Every member the daemon adds to an `apply_plan` besides the shown ones, with
/// the shape of its published samples. The first group must not stop a person
/// from approving; the second says something that the card can't show, or that
/// this Approvals doesn't accept.
#[test]
fn only_apply_plan_members_a_person_must_see_make_a_card_decline_only() {
    let digest = "sha256:aaaa";
    let file = json!({"module_id": "example-module", "path": "/home/example/example-module.jsonc",
        "expected": {"state": "present", "digest": digest}, "plan_time_digest": digest,
        "candidate_digest": digest, "note": "the file has edits that aren't approved yet"});
    let with = |member: &str, value: &Value| {
        let request = changed_request(|plan| {
            plan["changeset"]["apply_plan"][member] = value.clone();
        });
        filing_params(&request, "c", 300_000, false).unwrap()["config_plan"].clone()
    };
    let bare = filing_params(&changed_request(|_| {}), "c", 300_000, false).unwrap();
    let shown = |mut plan: Value| {
        plan.as_object_mut().unwrap().remove("plan_digest");
        plan
    };
    for (member, value) in [
        (
            "edit_plan",
            json!({"unstamped": false, "write_back": [file]}),
        ),
        (
            "review",
            json!({"edit_registry": {"example-module": digest}}),
        ),
        (
            "tuple_targets",
            json!([{"module": "example-module", "project": "p"}]),
        ),
        (
            "project_approval_digests",
            json!({"example-module": {"p": digest}}),
        ),
        (
            "fleet_records",
            json!([{"record_id": "c", "generation": 3, "applies": true}]),
        ),
    ] {
        assert_eq!(
            shown(with(member, &value)),
            shown(bare["config_plan"].clone()),
            "{member}"
        );
    }
    for (member, value) in [
        ("project_file_approvals", json!([{"operation": "adopt"}])),
        ("level_plan", json!("locked")),
        ("replaces_invalid_layer", json!({"module_id": "subc"})),
        ("edit_refusals", json!([{"code": "value_invalid"}])),
        ("project_refusals", json!([{"code": "value_invalid"}])),
        ("stamp_refusals", json!([{"code": "value_invalid"}])),
        ("rollback_refusals", json!([{"code": "value_invalid"}])),
        ("review", json!({"development_widening": true})),
    ] {
        assert_eq!(
            with(member, &value)["other_sections"]["apply_plan"][member],
            value,
            "{member}"
        );
    }
}

/// A plan whose `apply_plan` has all three members that need
/// `config-plan-files/v1`.
fn plan_facts_request() -> ConsentRequest {
    changed_request(|plan| {
        plan["changeset"]["policy_changes"] = json!([]);
        let apply = &mut plan["changeset"]["apply_plan"];
        apply["project_file_approvals"] = json!([
            file_approval("write", "project", Some(b"{}")),
            file_approval("adopt", "workspace", Some(b"{}")),
            in_second_folder(file_approval("adopt", "project", None)),
        ]);
        apply["level_plan"] = json!("careful");
        apply["replaces_invalid_layer"] =
            json!({"module_id": "daemon", "file_error": UNREADABLE_SETTINGS_MESSAGE});
    })
}

fn assert_plan_facts_shown(card: &Value) {
    let file = |operation: &str, scope: &str, folder: &str| {
        json!({
            "module_id": "demo", "operation": operation,
            "scope": scope, "scope_id": format!("example-{scope}"),
            "folder": format!("/home/example/repos/{folder}"), "file": ".cortexkit/demo.jsonc",
        })
    };
    assert_eq!(
        card["files"],
        json!([
            file("write", "project", "project"),
            file("adopt", "workspace", "workspace"),
            file("removed", "project", "project-second"),
        ])
    );
    assert_eq!(card["safety_level"], json!({"old": null, "new": "careful"}));
    assert_eq!(
        card["replaces_unreadable_settings"],
        json!({"module_id": "daemon", "message": UNREADABLE_SETTINGS_MESSAGE})
    );
    assert!(card.get("other_sections").is_none());
}

fn assert_plan_facts_unknown(card: &Value, request: &ConsentRequest) {
    for member in ["files", "safety_level", "replaces_unreadable_settings"] {
        assert!(card.get(member).is_none(), "{member}");
    }
    let apply = &request.plan.changeset.apply_plan;
    assert_eq!(
        card["other_sections"],
        json!({"apply_plan": {
            "project_file_approvals": apply["project_file_approvals"],
            "level_plan": apply["level_plan"],
            "replaces_invalid_layer": apply["replaces_invalid_layer"],
        }})
    );
}

/// The card filed for a phone with a key, or the error code.
async fn paired_filing(
    approvals: Arc<dyn ModuleService>,
    cingulate: &FakeCingulate,
    request: ConsentRequest,
) -> Result<Value, &'static str> {
    let reply = ConsentHandler::new(
        approvals,
        Arc::new(Directory { key: true }),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_clock(now)
    .handle(request, BUDGET, CancellationToken::new())
    .await;
    match reply {
        ConsentReply::Error { code, .. } => {
            assert!(cingulate.methods().is_empty());
            Err(code)
        }
        ConsentReply::Response(_) => {
            Ok(cingulate.params("consent.request").pop().unwrap()["config_plan"].clone())
        }
    }
}

fn declining_cingulate() -> Arc<FakeCingulate> {
    FakeCingulate::new(|method, _, _| match method {
        "consent.request" => filed(),
        "consent.await" => Reply::Now(Ok(answered(1, "decline", None))),
        other => panic!("unexpected {other}"),
    })
}

#[tokio::test]
async fn plan_facts_are_sent_only_to_an_approvals_that_provides_the_capability() {
    for (capability, shown) in [
        ("config-plan-files/v1", true),
        ("config-plan-files/v2", false),
        ("config-plan-local/v1", false),
    ] {
        let cingulate = declining_cingulate();
        let (approvals, serving) =
            running_approvals(Arc::clone(&cingulate), vec![capability.to_owned()]).await;
        let request = plan_facts_request();
        let card = paired_filing(approvals, &cingulate, request.clone())
            .await
            .unwrap();
        serving.await.unwrap();
        if shown {
            assert_plan_facts_shown(&card);
        } else {
            assert_plan_facts_unknown(&card, &request);
        }
    }
}

#[tokio::test]
async fn an_unreachable_catalog_counts_as_without_the_capability() {
    let cingulate = declining_cingulate();
    let approvals = Arc::new(ManagementService::cingulate(
        cingulate.clone(),
        CatalogClient::new(Path::new("missing-connection.json")),
    ));
    let request = plan_facts_request();
    let card = paired_filing(approvals, &cingulate, request.clone())
        .await
        .unwrap();
    assert_plan_facts_unknown(&card, &request);
}

#[tokio::test]
async fn a_plan_without_these_facts_reads_no_catalog_for_a_paired_key() {
    struct NoCatalog(Arc<FakeCingulate>);

    #[async_trait::async_trait]
    impl ModuleService for NoCatalog {
        async fn config_plan_support(&self) -> Option<ConfigPlanSupport> {
            panic!("the plan has nothing that needs a capability");
        }

        async fn call(
            &self,
            method: &str,
            params: Value,
            timeout: Duration,
        ) -> Result<Value, ServiceError> {
            self.0.call(method, params, timeout).await
        }
    }

    let cingulate = declining_cingulate();
    let approvals = Arc::new(NoCatalog(Arc::clone(&cingulate)));
    paired_filing(approvals, &cingulate, request())
        .await
        .unwrap();
}

/// A complete entry, short enough for 65 of them to fit in `other_sections`.
fn short_file_approval() -> Value {
    json!({"operation": "adopt", "candidate_digest": "d", "target": {
        "module": "m", "layer": "project", "project_id": "p", "root": "/r", "relative_path": "f",
    }})
}

/// `plan_facts_request` with one `apply_plan` member changed.
fn changed_plan_facts(change: impl FnOnce(&mut Value)) -> ConsentRequest {
    let mut plan = serde_json::to_value(plan_facts_request().plan).unwrap();
    change(&mut plan["changeset"]["apply_plan"]);
    ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()
}

#[test]
fn plan_facts_of_an_unknown_shape_stay_whole_in_the_unknown_content() {
    type Change = fn(&mut Value);
    let file_changes: [(&str, Change); 12] = [
        ("operation", |f| f[1]["operation"] = json!("delete")),
        ("no operation", |f| {
            f[1].as_object_mut().unwrap().remove("operation");
        }),
        ("layer", |f| f[0]["target"]["layer"] = json!("user")),
        ("unknown member", |f| f[2]["note"] = json!("x")),
        ("unknown target member", |f| {
            f[2]["target"]["note"] = json!("x")
        }),
        ("both scope ids", |f| {
            f[0]["target"]["workspace_id"] = json!("w")
        }),
        ("no scope id", |f| {
            f[0]["target"].as_object_mut().unwrap().remove("project_id");
        }),
        ("deleted before a write", |f| {
            f[0]["missing_approved"] = json!(true)
        }),
        ("write without a digest", |f| {
            f[0]["candidate_digest"] = Value::Null
        }),
        ("no digest member", |f| {
            f[2].as_object_mut().unwrap().remove("candidate_digest");
        }),
        ("65 files", |f| *f = json!(vec![short_file_approval(); 65])),
        ("no list", |f| *f = f[0].clone()),
    ];
    let level_changes: [(&str, Change); 4] = [
        ("level", |l| *l = json!("paranoid")),
        ("new custom level", |l| *l = json!("custom")),
        ("null level", |l| *l = Value::Null),
        ("level object", |l| {
            *l = json!({"from": "open", "to": "locked"})
        }),
    ];
    let replaced_changes: [(&str, Change); 3] = [
        ("replaced member", |r| r["path"] = json!("/x")),
        ("no sentence", |r| {
            r.as_object_mut().unwrap().remove("file_error");
        }),
        ("structured error", |r| {
            r["file_error"] = json!({"message": "x"})
        }),
    ];
    for (member, card_member, changes) in [
        ("project_file_approvals", "files", &file_changes[..]),
        ("level_plan", "safety_level", &level_changes[..]),
        (
            "replaces_invalid_layer",
            "replaces_unreadable_settings",
            &replaced_changes[..],
        ),
    ] {
        for (name, change) in changes {
            let request = changed_plan_facts(|apply| change(&mut apply[member]));
            let card = &filing_params(&request, "c", 300_000, true).unwrap()["config_plan"];
            assert!(card.get(card_member).is_none(), "{name}");
            // Only this member is unknown; the other two are still shown.
            assert_eq!(
                card["other_sections"],
                json!({"apply_plan": {member: request.plan.changeset.apply_plan[member]}}),
                "{name}"
            );
        }
    }
}

#[test]
fn a_safety_level_names_the_old_one_when_the_daemon_does() {
    for old in ["open", "balanced", "careful", "locked", "custom"] {
        let request = changed_plan_facts(|apply| apply["level_plan_from"] = json!(old));
        let filing = filing_params(&request, "c", 300_000, true).unwrap();
        let card = &filing["config_plan"];
        assert_eq!(card["safety_level"], json!({"old": old, "new": "careful"}));
        assert!(card.get("other_sections").is_none());
        // Without the capability, both members stay where they were.
        let filing = filing_params(&request, "c", 300_000, false).unwrap();
        let unknown = &filing["config_plan"]["other_sections"]["apply_plan"];
        assert_eq!(unknown["level_plan"], "careful");
        assert_eq!(unknown["level_plan_from"], old);
    }
}

#[test]
fn an_old_safety_level_that_does_not_fit_keeps_both_members_unknown() {
    for (new, old) in [
        (Some("careful"), json!("paranoid")),
        (Some("careful"), Value::Null),
        (Some("careful"), json!({"level": "open"})),
        (Some("custom"), json!("open")),
        (None, json!("open")),
    ] {
        let request = changed_plan_facts(|apply| {
            apply["level_plan_from"] = old.clone();
            match new {
                Some(new) => apply["level_plan"] = json!(new),
                None => {
                    apply.as_object_mut().unwrap().remove("level_plan");
                }
            }
        });
        let filing = filing_params(&request, "c", 300_000, true).unwrap();
        let card = &filing["config_plan"];
        assert!(card.get("safety_level").is_none(), "{new:?} {old}");
        let mut unknown = json!({"level_plan_from": old});
        if let Some(new) = new {
            unknown["level_plan"] = json!(new);
        }
        assert_eq!(card["other_sections"], json!({"apply_plan": unknown}));
    }
}

#[tokio::test]
async fn plan_facts_that_break_a_bound_file_no_card() {
    const FILE: &str = "/project_file_approvals/0/target/relative_path";
    const ROOT: &str = "/project_file_approvals/0/target/root";
    const MESSAGE: &str = "/replaces_invalid_layer/file_error";
    let mut cases = Vec::new();
    for (path, max) in [
        ("/project_file_approvals/0/target/module", 128),
        ("/project_file_approvals/0/target/project_id", 128),
        ("/project_file_approvals/1/target/workspace_id", 128),
        (ROOT, 1024),
        (FILE, 1024),
        ("/replaces_invalid_layer/module_id", 128),
        (MESSAGE, 512),
    ] {
        let at_bound = changed_plan_facts(|apply| {
            *apply.pointer_mut(path).unwrap() = json!("x".repeat(max));
        });
        assert!(
            filing_params(&at_bound, "c", 300_000, true).is_ok(),
            "{path}"
        );
        cases.push((path, "x".repeat(max + 1)));
        cases.push((path, String::new()));
    }
    for file in [
        "..",
        "../a.jsonc",
        "a/../b.jsonc",
        "a\\..\\b.jsonc",
        "a/..",
        "/etc/a.jsonc",
        "\\a.jsonc",
        "C:\\a.jsonc",
        "C:a.jsonc",
        "./a.jsonc",
        "a/./b.jsonc",
        "a//b.jsonc",
        "a/",
        "a\\",
    ] {
        cases.push((FILE, file.to_owned()));
    }
    for (path, value) in cases {
        let request = changed_plan_facts(|apply| {
            *apply.pointer_mut(path).unwrap() = json!(value);
        });
        assert!(
            filing_params(&request, "c", 300_000, true).is_err(),
            "{path} {value:?}"
        );
    }
    // A control character, a zero-width space, a direction override and the
    // two Unicode separators are shown, not refused.
    for hidden in [
        '\n', '\u{7f}', '\u{200b}', '\u{202e}', '\u{2028}', '\u{2029}',
    ] {
        for path in [ROOT, FILE, MESSAGE] {
            let request = changed_plan_facts(|apply| {
                *apply.pointer_mut(path).unwrap() = json!(format!("a{hidden}b"));
            });
            let filing = filing_params(&request, "c", 300_000, true).unwrap();
            let shown = serde_json::to_string(&format!("a{}b", hidden.escape_unicode())).unwrap();
            assert!(filing.to_string().contains(&shown), "{path} {hidden:?}");
        }
    }
    // A name with dots in it isn't a step up.
    let dotted = changed_plan_facts(|apply| *apply.pointer_mut(FILE).unwrap() = json!("a..b/c"));
    assert!(filing_params(&dotted, "c", 300_000, true).is_ok());

    let cingulate = FakeCingulate::new(|method, _, _| panic!("unexpected {method}"));
    let (approvals, serving) = running_approvals(
        Arc::clone(&cingulate),
        vec!["config-plan-files/v1".to_owned()],
    )
    .await;
    let request =
        changed_plan_facts(|apply| *apply.pointer_mut(FILE).unwrap() = json!("../a.jsonc"));
    assert_eq!(
        paired_filing(approvals, &cingulate, request).await,
        Err(SURFACE_UNAVAILABLE)
    );
    serving.await.unwrap();
}

/// The daemon's request behind one of Approvals' own `config-plan-files/v1`
/// samples. What the sample can't get from the daemon stays an extra member.
fn request_for_approvals_sample(plan: &Value) -> ConsentRequest {
    let approval = |row: &Value| {
        let mut rest = row.as_object().unwrap().clone();
        let operation = rest.remove("operation").unwrap();
        let removed = operation == "removed";
        let scope = rest.remove("scope").unwrap();
        let mut target = Map::new();
        target.insert(
            format!("{}_id", scope.as_str().unwrap()),
            rest.remove("scope_id").unwrap(),
        );
        target.insert("layer".into(), scope);
        for (member, name) in [
            ("module_id", "module"),
            ("folder", "root"),
            ("file", "relative_path"),
        ] {
            if let Some(value) = rest.remove(member) {
                target.insert(name.into(), value);
            }
        }
        let mut approval = json!({
            "operation": if removed { json!("adopt") } else { operation },
            "candidate_digest": if removed { Value::Null } else { json!("d") },
            "target": target,
        });
        approval.as_object_mut().unwrap().extend(rest);
        approval
    };
    changed_request(|request| {
        let c = &mut request["changeset"];
        c["policy_changes"] = json!([]);
        if plan["changes"] == json!([]) {
            c["fields"] = json!([]);
        }
        let apply = &mut c["apply_plan"];
        if let Some(files) = plan.get("files") {
            apply["project_file_approvals"] = match files.as_array() {
                Some(rows) => rows.iter().map(approval).collect(),
                None => files.clone(),
            };
        }
        if let Some(level) = plan.get("safety_level") {
            apply["level_plan"] = level["new"].clone();
            if !level["old"].is_null() {
                apply["level_plan_from"] = level["old"].clone();
            }
        }
        if let Some(replaced) = plan.get("replaces_unreadable_settings") {
            let mut replaced = replaced.clone();
            if let Some(members) = replaced.as_object_mut() {
                let message = members.remove("message").unwrap();
                members.insert("file_error".into(), message);
            }
            apply["replaces_invalid_layer"] = replaced;
        }
    })
}

const PLAN_FACT_MEMBERS: [&str; 3] = ["files", "safety_level", "replaces_unreadable_settings"];

#[test]
fn plan_facts_match_approvals_own_samples() {
    for name in [
        "phone-approve",
        "files-only",
        "file-moved-between-folders",
        "replaces-unreadable-settings-only",
    ] {
        let sample = vector(&format!("config-plan-files-v1/{name}.json"));
        let mut plan = sample["filing"]["params"]["config_plan"].clone();
        // Approvals accepts a path here, but the daemon's plan has none to send.
        if let Some(replaced) = plan.get_mut("replaces_unreadable_settings") {
            replaced.as_object_mut().unwrap().remove("path").unwrap();
        }
        let filing =
            filing_params(&request_for_approvals_sample(&plan), "c", 300_000, true).unwrap();
        for member in PLAN_FACT_MEMBERS {
            assert_eq!(
                filing["config_plan"].get(member),
                plan.get(member),
                "{name} {member}"
            );
        }
        assert!(
            filing["config_plan"].get("other_sections").is_none(),
            "{name}"
        );
    }
}

/// Every filing that Approvals refuses, as the daemon would have to send it.
#[test]
fn a_filing_that_approvals_refuses_is_never_made() {
    #[derive(Debug, PartialEq)]
    enum Made {
        NoCard,
        /// The member is in `other_sections`, where Approvals accepts it.
        Unknown,
        /// The card is valid: the refused form can't come from a daemon plan.
        Valid,
    }
    use Made::{NoCard, Unknown, Valid};

    let expected = [
        ("files-null", Unknown),
        ("files-empty", Valid),
        ("files-65-rows", Unknown),
        ("files-repeated", NoCard),
        ("files-missing-folder", Unknown),
        ("files-unknown-member", Unknown),
        ("files-unknown-operation", Unknown),
        ("files-unknown-scope", Unknown),
        ("files-absolute-file", NoCard),
        ("files-drive-letter", NoCard),
        ("files-parent-segment", NoCard),
        // The character is spelled out before.
        ("files-hidden-character", Valid),
        ("safety-level-null", Unknown),
        ("safety-level-unknown", Unknown),
        ("safety-level-new-custom", Unknown),
        ("safety-level-without-old", Valid),
        ("safety-level-only", NoCard),
        ("replaces-unreadable-settings-null", Unknown),
        ("replaces-unreadable-settings-path-null", Unknown),
        ("replaces-unreadable-settings-two-line-message", Valid),
        ("replaces-unreadable-settings-513-byte-message", NoCard),
        ("other-sections-not-shown", Valid),
    ];
    let samples = vector("config-plan-files-v1/refused-filings.json");
    let samples = samples["filings"].as_array().unwrap();
    assert_eq!(samples.len(), expected.len());
    for (sample, (name, expected)) in samples.iter().zip(expected) {
        assert_eq!(sample["name"], name);
        let mut plan = sample["params"]["config_plan"].clone();
        if name != "replaces-unreadable-settings-path-null" {
            // The daemon sends no path, and one would hide the case's own fault.
            if let Some(replaced) = plan
                .get_mut("replaces_unreadable_settings")
                .and_then(Value::as_object_mut)
            {
                replaced.remove("path");
            }
        }
        let refused = PLAN_FACT_MEMBERS
            .into_iter()
            .find(|member| name.starts_with(&member.replace('_', "-")));
        let made = match filing_params(&request_for_approvals_sample(&plan), "c", 300_000, true) {
            Err(_) => NoCard,
            Ok(filing) => {
                let card = &filing["config_plan"];
                // Only Approvals itself may write this one.
                assert!(card["other_sections"].get("not_shown").is_none());
                if let Some(refused) = refused {
                    assert_ne!(card.get(refused), plan.get(refused), "{name}");
                }
                if card.get("other_sections").is_some() {
                    assert!(card.get(refused.unwrap()).is_none(), "{name}");
                    Unknown
                } else {
                    Valid
                }
            }
        };
        assert_eq!(made, expected, "{name}");
    }
}

#[test]
fn files_repeat_only_when_the_folder_is_the_same_too() {
    let twice = |second: Value| {
        changed_plan_facts(|apply| {
            apply["project_file_approvals"] =
                json!([file_approval("adopt", "project", None), second]);
        })
    };
    let found = file_approval("adopt", "project", Some(b"{}"));
    let moved = twice(in_second_folder(found.clone()));
    assert!(filing_params(&moved, "c", 300_000, true).is_ok());
    assert!(filing_params(&twice(found), "c", 300_000, true).is_err());
}

#[test]
fn files_or_a_replaced_file_are_content_and_a_safety_level_alone_is_not() {
    let only = |member: &str, value: Value| {
        let request = changed_request(|plan| {
            plan["changeset"]["fields"] = json!([]);
            plan["changeset"]["policy_changes"] = json!([]);
            plan["changeset"]["apply_plan"][member] = value;
        });
        // Without the capability these are unknown content, which never made a card.
        assert!(filing_params(&request, "c", 300_000, false).is_err());
        filing_params(&request, "c", 300_000, true)
    };
    let approvals: Value = (0..64)
        .map(|n| {
            let mut approval = short_file_approval();
            approval["target"]["project_id"] = json!(format!("p{n}"));
            approval
        })
        .collect();
    let filing = only("project_file_approvals", approvals).unwrap();
    assert_eq!(filing["config_plan"]["files"].as_array().unwrap().len(), 64);
    assert_eq!(filing["config_plan"]["changes"], json!([]));
    let replaced = json!({"module_id": "daemon", "file_error": UNREADABLE_SETTINGS_MESSAGE});
    assert!(only("replaces_invalid_layer", replaced).is_ok());
    assert!(only("level_plan", json!("locked")).is_err());
    assert!(only("project_file_approvals", json!([])).is_err());

    // Entries of the usual length are too long together for `other_sections`,
    // so a longer list usually gets no card at all.
    let long = changed_plan_facts(|apply| {
        apply["project_file_approvals"] =
            json!(vec![file_approval("adopt", "project", Some(b"{}")); 65]);
    });
    assert!(filing_params(&long, "c", 300_000, true).is_err());

    let empty = changed_plan_facts(|apply| apply["project_file_approvals"] = json!([]));
    let filing = filing_params(&empty, "c", 300_000, true).unwrap();
    assert!(filing["config_plan"].get("files").is_none());
    assert!(filing["config_plan"].get("other_sections").is_none());
}

#[test]
fn a_setting_row_with_a_reason_is_decline_only() {
    let request = changed_request(|plan| {
        plan["changeset"]["fields"][0]["reasons"] = json!(["Lets the module read more"]);
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["other_sections"]["field_reasons"],
        json!([["Lets the module read more"]])
    );
}

/// A change to the core service's file as the daemon plans it: the whole file
/// on both sides, and each changed module entry a second time.
fn core_file_request(old: &Value, new: &Value) -> ConsentRequest {
    let recorded = |value: &Value| json!({"kind": "value", "value": value});
    changed_request(|plan| {
        let c = &mut plan["changeset"];
        c["fields"] = json!([]);
        c["policy_changes"] =
            json!([{"path": "subc.jsonc", "old": recorded(old), "new": recorded(new)}]);
        let mut manifests = Map::new();
        for side in [old, new] {
            for module in side["modules"].as_object().unwrap().keys() {
                let entry = |file: &Value| match &file["modules"][module] {
                    Value::Null => Value::Null,
                    entry => recorded(entry),
                };
                if entry(old) != entry(new) {
                    manifests.insert(
                        module.clone(),
                        json!({"origin": "other", "entry": {"old": entry(old), "new": entry(new)}}),
                    );
                }
            }
        }
        c["launch_manifests"] = json!(manifests);
    })
}

/// A core service file too large for a card value, like a computer in use has.
fn large_core_file() -> Value {
    let modules: Map<String, Value> = (0..40)
        .map(|n| {
            (
                format!("module-{n}"),
                json!({"program": format!("/opt/example/{n}/{}", "p".repeat(80)),
                       "env": {"MODE": "plain", "LEVEL": n}}),
            )
        })
        .collect();
    let file = json!({"version": 1, "port": 4100, "modules": modules});
    assert!(file.to_string().len() > 4096);
    file
}

#[test]
fn a_large_core_file_change_files_a_card_with_only_the_differences() {
    let old = large_core_file();
    let mut new = old.clone();
    new["port"] = json!(4200);
    new["modules"]["module-3"]["env"]["MODE"] = json!("loud");
    new["modules"]["module-3"]["env"]["EXTRA"] = json!("1");
    new["modules"].as_object_mut().unwrap().remove("module-5");
    new["modules"]["added"] = json!({"program": "/opt/example/added"});
    let filing = filing_params(&core_file_request(&old, &new), "c", 300_000, false).unwrap();
    let plan = &filing["config_plan"];
    assert_eq!(
        plan["policy_changes"],
        json!([{
            "kind": "subc_jsonc",
            "old": {"port": 4100, "modules": {
                "module-3": {"env": {"MODE": "plain"}},
                "module-5": old["modules"]["module-5"],
            }},
            "new": {"port": 4200, "modules": {
                "module-3": {"env": {"MODE": "loud", "EXTRA": "1"}},
                "added": {"program": "/opt/example/added"},
            }},
            "reason": "Only what differs is shown. Everything else in it stays the same.",
        }])
    );
    // The changed module entries are part of that row already.
    assert!(plan.get("launch_manifests").is_none());
    assert!(plan.get("other_sections").is_none());
}

#[test]
fn a_core_file_edit_without_a_changed_value_says_so() {
    let file = large_core_file();
    let filing = filing_params(&core_file_request(&file, &file), "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["policy_changes"],
        json!([{"kind": "subc_jsonc", "old": {}, "new": {}, "reason": "No value in it changes."}])
    );
}

#[test]
fn a_changed_declaration_shows_its_differences_and_keeps_the_daemons_reason() {
    let schema = |limit: Value| {
        json!({"op": "config.declare", "schema": {"properties": {
            "limit": limit, "other": {"description": "o".repeat(5000)},
        }}})
    };
    let request = changed_request(|plan| {
        plan["changeset"]["policy_changes"] = json!([{
            "path": "declaration", "module_id": "example-module", "reason": "Updated module",
            "old": schema(json!({"enum": [1, 2]})), "new": schema(json!({"enum": [1, 2, 3]})),
        }]);
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["policy_changes"][0],
        json!({
            "kind": "declaration", "module_id": "example-module",
            "old": {"schema": {"properties": {"limit": {"enum": [1, 2]}}}},
            "new": {"schema": {"properties": {"limit": {"enum": [1, 2, 3]}}}},
            "reason": "Updated module\nOnly what differs is shown. Everything else in it stays the same.",
        })
    );
}

#[test]
fn a_hidden_value_in_the_core_file_keeps_its_whole_redaction_record() {
    let file = |digest: &str| {
        let mut file = large_core_file();
        file["modules"]["module-1"]["env"]["TOKEN"] =
            json!({"kind": "redacted", "digest": digest, "redacted": true});
        file
    };
    let filing = filing_params(
        &core_file_request(&file("sha256:a"), &file("sha256:b")),
        "c",
        300_000,
        false,
    )
    .unwrap();
    let row = &filing["config_plan"]["policy_changes"][0];
    for (side, digest) in [("old", "sha256:a"), ("new", "sha256:b")] {
        assert_eq!(
            row[side],
            json!({"modules": {"module-1": {"env": {
                "TOKEN": {"kind": "redacted", "digest": digest, "redacted": true}
            }}}})
        );
    }
}

/// A module entry may leave the unknown sections only when the row for the core
/// service's file shows exactly the same change.
#[test]
fn a_module_entry_the_file_row_does_not_show_stays_decline_only() {
    let old = large_core_file();
    let mut new = old.clone();
    new["modules"]["module-3"]["env"]["MODE"] = json!("loud");
    let changes: [fn(&mut Value); 4] = [
        |c| {
            c["policy_changes"] =
                json!([{"path": "reviewed_program", "module_id": "m", "old": null, "new": "x"}])
        },
        |c| {
            c["launch_manifests"]["module-3"]["entry"]["new"]["value"]["env"]["MODE"] =
                json!("other")
        },
        |c| c["launch_manifests"]["module-3"]["entry"]["future"] = json!(true),
        |c| c["launch_manifests"]["module-3"]["origin"] = json!("development"),
    ];
    for change in changes {
        let mut plan = serde_json::to_value(core_file_request(&old, &new).plan).unwrap();
        change(&mut plan["changeset"]);
        let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
        let filing = filing_params(&request, "c", 300_000, false).unwrap();
        assert_eq!(
            filing["config_plan"]["other_sections"]["launch_manifests"],
            json!(request.plan.changeset.launch_manifests)
        );
    }
}

#[test]
fn apply_modules_are_sorted_and_all_known_transitions_are_typed() {
    let mut plan = serde_json::to_value(sample_request("change-all-sections").plan).unwrap();
    let template = plan["changeset"]["apply_plan"]["module_transitions"]["example-module"].clone();
    let mut modules = Map::new();
    for (module, transition) in [
        ("z", "daemon_restart"),
        ("a", "live"),
        ("d", "next_start"),
        ("b", "module_restart"),
        ("c", "next_supervision"),
    ] {
        let mut row = template.clone();
        row["transition"] = json!(transition);
        modules.insert(module.into(), row);
    }
    plan["changeset"]["apply_plan"]["module_transitions"] = json!(modules);
    let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    let modules = filing["config_plan"]["apply"]["modules"]
        .as_array()
        .unwrap();
    assert_eq!(
        modules
            .iter()
            .map(|row| row["module_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["a", "b", "c", "d", "z"]
    );
    assert_eq!(modules[2]["transition"], json!("next_start"));
    assert_eq!(modules[3]["transition"], json!("next_start"));
    assert!(filing["config_plan"].get("other_sections").is_none());
}

#[test]
fn route_rebind_is_a_typed_transition() {
    let request = changed_request(|plan| {
        plan["changeset"]["apply_plan"]["module_transitions"] = json!({"example-module": {
            "transition":"route_rebind", "whole_generation":true,
            "waits_for_next_start":false, "waits_for_daemon_restart":false,
            "deferred_live_fields":[], "explanation":"Rebind the module routes."
        }});
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["apply"]["modules"],
        json!([{
            "module_id":"example-module", "transition":"route_rebind", "whole_generation":true,
            "waits_for_next_start":false, "waits_for_daemon_restart":false,
            "deferred_live_fields":[], "explanation":"Rebind the module routes."
        }])
    );
    assert!(filing["config_plan"]["other_sections"]
        .get("apply_plan")
        .is_none());
}

#[test]
fn launch_flags_are_true_only_and_unknown_entries_stay_whole() {
    for flag in [
        "program_changed_since_target",
        "program_changed_since_active",
    ] {
        for origin in [None, Some("project")] {
            let request = changed_request(|plan| {
                let mut manifest = json!({flag:true});
                if let Some(origin) = origin {
                    manifest["origin"] = json!(origin);
                }
                plan["changeset"]["launch_manifests"] = json!({"example-module":manifest});
            });
            let filing = filing_params(&request, "c", 300_000, false).unwrap();
            let entry = &filing["config_plan"]["launch_manifests"][0];
            let mut expected = json!({"module_id":"example-module", "programs":[], flag:true});
            if let Some(origin) = origin {
                expected["origin"] = json!(origin);
            }
            assert_eq!(entry, &expected);
            assert!(filing["config_plan"]["other_sections"]
                .get("launch_manifests")
                .is_none());
        }
        for value in [
            json!(false),
            Value::Null,
            json!(1),
            json!("true"),
            json!({}),
        ] {
            let request = changed_request(|plan| {
                plan["changeset"]["launch_manifests"] = json!({"example-module":{
                    flag:value, "program:bin/tool":{"old":null,"new":"bin/tool"}
                }});
            });
            let filing = filing_params(&request, "c", 300_000, false).unwrap();
            assert!(filing["config_plan"].get("launch_manifests").is_none());
            assert_eq!(
                filing["config_plan"]["other_sections"]["launch_manifests"],
                json!(request.plan.changeset.launch_manifests)
            );
        }
    }
    for extra in [json!({"future":true}), json!({"origin":"development"})] {
        let request = changed_request(|plan| {
            let mut manifest = json!({"program_changed_since_active":true});
            manifest
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            plan["changeset"]["launch_manifests"] = json!({"example-module":manifest});
        });
        let filing = filing_params(&request, "c", 300_000, false).unwrap();
        assert!(filing["config_plan"].get("launch_manifests").is_none());
        assert_eq!(
            filing["config_plan"]["other_sections"]["launch_manifests"],
            json!(request.plan.changeset.launch_manifests)
        );
    }
    let request = changed_request(|plan| {
        plan["changeset"]["launch_manifests"] = json!({"example-module":{
            "program:bin/tool":{"old":null,"new":"bin/tool"}
        }});
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["launch_manifests"][0],
        json!({
            "module_id":"example-module", "programs":[{"input":"bin/tool","old":null,"new":"bin/tool"}]
        })
    );
    let request = changed_request(|plan| {
        let mut manifest: Map<_, _> = (0..16)
            .map(|i| (format!("program:p{i}"), json!({"old":null,"new":true})))
            .collect();
        manifest.insert("origin".into(), json!("x".repeat(64)));
        manifest.insert("program_changed_since_active".into(), json!(true));
        plan["changeset"]["launch_manifests"] = json!({"example-module":manifest});
    });
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    let entry = &filing["config_plan"]["launch_manifests"][0];
    assert_eq!(entry["programs"].as_array().unwrap().len(), 16);
    assert_eq!(entry["origin"], json!("x".repeat(64)));
    assert_eq!(entry["program_changed_since_active"], json!(true));
}

#[test]
fn rollback_programs_share_value_sanitising_and_preserve_unknown_content() {
    let base = serde_json::to_value(v3_sample_request("rollback").plan).unwrap();
    let mut plan = base.clone();
    let row = &mut plan["changeset"]["apply_plan"]["rollback_programs"][0];
    row["approved_then"] = json!({"kind":"value","value":false});
    row["on_disk_now"] = json!({"redacted":true});
    let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
    let filing = filing_params(&request, "c", 300_000, false).unwrap();
    assert_eq!(
        filing["config_plan"]["apply"]["rollback_programs"],
        json!([{
            "module_id":"example-module", "input":"bin/tool",
            "approved_then":false, "on_disk_now":{"redacted":true}
        }])
    );
    assert!(!filing["config_plan"]
        .to_string()
        .contains("program changed since that version"));
    for operation in ["change", "rollback"] {
        let mut plan = base.clone();
        let apply = &mut plan["changeset"]["apply_plan"];
        apply["operation"] = json!(operation);
        if operation == "change" {
            apply["rollback_to"] = Value::Null;
        } else {
            apply["rollback_programs"][0]["future"] = json!({"keep":true});
        }
        let raw = apply["rollback_programs"].clone();
        let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
        let filing = filing_params(&request, "c", 300_000, false).unwrap();
        assert!(filing["config_plan"]["apply"]
            .get("rollback_programs")
            .is_none());
        assert_eq!(
            filing["config_plan"]["other_sections"]["apply_plan"]["rollback_programs"],
            raw
        );
    }
    for count in [0, 64] {
        let mut plan = base.clone();
        let mut row = plan["changeset"]["apply_plan"]["rollback_programs"][0].clone();
        row["approved_then"] = json!({"kind":"value","value":"x".repeat(4094)});
        row["on_disk_now"] = json!("x".repeat(4094));
        plan["changeset"]["apply_plan"]["rollback_programs"] = json!(vec![row; count]);
        let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
        let filing = filing_params(&request, "c", 300_000, false).unwrap();
        assert_eq!(
            filing["config_plan"]["apply"]["rollback_programs"]
                .as_array()
                .map_or(0, Vec::len),
            count
        );
    }
}

#[tokio::test]
async fn new_card_caps_reject_the_whole_plan_before_filing() {
    let base = serde_json::to_value(v3_sample_request("rollback").plan).unwrap();
    for (path, value) in [
        (
            "/changeset/apply_plan/rollback_programs",
            json!(vec![
                base["changeset"]["apply_plan"]["rollback_programs"][0]
                    .clone();
                65
            ]),
        ),
        (
            "/changeset/apply_plan/rollback_programs/0/module_id",
            json!("x".repeat(129)),
        ),
        (
            "/changeset/apply_plan/rollback_programs/0/input",
            json!("x".repeat(1025)),
        ),
        (
            "/changeset/apply_plan/rollback_programs/0/approved_then",
            json!({"kind":"value","value":"x".repeat(4095)}),
        ),
        (
            "/changeset/apply_plan/rollback_programs/0/on_disk_now",
            json!("x".repeat(4095)),
        ),
        ("/changeset/launch_manifests/example-module", json!({})),
        (
            "/changeset/launch_manifests/example-module",
            json!({"origin":"project"}),
        ),
        (
            "/changeset/launch_manifests/example-module",
            json!({"origin":"x".repeat(65),"program_changed_since_active":true}),
        ),
        (
            "/changeset/launch_manifests/example-module",
            json!(
                std::iter::once(("program_changed_since_active".into(), json!(true)))
                    .chain(
                        (0..17).map(|i| (format!("program:p{i}"), json!({"old":null,"new":true})))
                    )
                    .collect::<Map<_, _>>()
            ),
        ),
    ] {
        for operation in ["change", "rollback"] {
            let mut plan = base.clone();
            *plan.pointer_mut(path).unwrap() = value.clone();
            plan["changeset"]["apply_plan"]["operation"] = json!(operation);
            if operation == "change" {
                plan["changeset"]["apply_plan"]["rollback_to"] = Value::Null;
            }
            assert_unfileable(ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap())
                .await;
        }
    }
}

#[tokio::test]
async fn over_cap_sample_is_unavailable_without_calling_cingulate() {
    let sample = vector("config-plan-v2/over-cap-list.json");
    let request = sample_request("over-cap-list");
    assert_eq!(
        json!(request.plan.changeset.affected_projects),
        sample["params"]["config_plan"]["affected_projects"]
    );
    assert_unfileable(request).await;
}

async fn assert_unfileable(request: ConsentRequest) {
    let cingulate = FakeCingulate::new(|method, _, _| panic!("unexpected {method}"));
    let reply = handler(Arc::clone(&cingulate), true)
        .handle(request, BUDGET, CancellationToken::new())
        .await;
    assert!(
        matches!(
            reply,
            ConsentReply::Error {
                code: SURFACE_UNAVAILABLE,
                ..
            }
        ),
        "{reply:?}"
    );
    assert!(cingulate.methods().is_empty());
}

#[tokio::test]
async fn every_card_cap_is_checked_before_filing() {
    let base = serde_json::to_value(sample_request("change-all-sections").plan).unwrap();
    let cases = [
        (
            "/changeset/fields",
            json!(vec![base["changeset"]["fields"][0].clone(); 65]),
        ),
        ("/changeset/fields/0/module_id", json!("x".repeat(129))),
        ("/changeset/fields/0/project_id", json!("x".repeat(129))),
        ("/changeset/fields/0/path", json!("x".repeat(1025))),
        ("/changeset/fields/0/old/value", json!("x".repeat(4095))),
        (
            "/changeset/apply_plan/module_transitions",
            json!((0..65)
                .map(|i| (
                    format!("m{i}"),
                    base["changeset"]["apply_plan"]["module_transitions"]["example-module"].clone()
                ))
                .collect::<Map<_, _>>()),
        ),
        (
            "/changeset/apply_plan/module_transitions/example-module/deferred_live_fields",
            json!(vec!["x"; 65]),
        ),
        (
            "/changeset/apply_plan/module_transitions/example-module/deferred_live_fields/0",
            json!("x".repeat(1025)),
        ),
        (
            "/changeset/apply_plan/module_transitions/example-module/explanation",
            json!("x".repeat(513)),
        ),
        ("/changeset/affected_projects", json!(vec!["x"; 65])),
        ("/changeset/affected_projects/0", json!("x".repeat(129))),
        (
            "/changeset/policy_changes",
            json!(vec![base["changeset"]["policy_changes"][0].clone(); 65]),
        ),
        (
            "/changeset/policy_changes/0/module_id",
            json!("x".repeat(129)),
        ),
        ("/changeset/policy_changes/0/reason", json!("x".repeat(513))),
        ("/changeset/policy_changes/0/new", json!("x".repeat(4095))),
        (
            "/changeset/launch_manifests",
            json!((0..65)
                .map(|i| (
                    format!("m{i}"),
                    base["changeset"]["launch_manifests"]["example-module"].clone()
                ))
                .collect::<Map<_, _>>()),
        ),
        (
            "/changeset/launch_manifests/example-module/origin",
            json!("x".repeat(65)),
        ),
        (
            "/changeset/launch_manifests/example-module",
            json!(std::iter::once(("origin".into(), json!("project")))
                .chain((0..17).map(|i| (format!("program:p{i}"), json!({"old":null,"new":true}))))
                .collect::<Map<_, _>>()),
        ),
        (
            "/changeset/launch_manifests/example-module",
            json!({"origin":"project", format!("program:{}", "x".repeat(1025)):{"old":null,"new":true}}),
        ),
        (
            "/changeset/launch_manifests/example-module/program:bin~1tool/new",
            json!("x".repeat(4095)),
        ),
    ];
    for (path, value) in cases {
        let mut plan = base.clone();
        *plan
            .pointer_mut(path)
            .unwrap_or_else(|| panic!("missing {path}")) = value;
        let request = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap();
        assert!(
            filing_params(&request, "c", 300_000, false).is_err(),
            "{path}"
        );
        assert_unfileable(request).await;
    }
    let unknown = changed_request(|plan| {
        plan["changeset"]["apply_plan"]["future"] = json!("x".repeat(16_384))
    });
    assert_unfileable(unknown).await;
    assert!(filing_params(&request(), &"x".repeat(4096), 300_000, false).is_err());
}

#[tokio::test]
async fn non_phone_operations_and_malformed_layer_facts_are_not_filed() {
    for operation in ["stamp", "unstamp", "future"] {
        assert_unfileable(changed_request(|plan| {
            plan["changeset"]["apply_plan"]["operation"] = json!(operation)
        }))
        .await;
    }
    let sample = vector("config-plan-v2/malformed-layer-file-old.json");
    let mut plan = serde_json::to_value(sample_request("layer-file-only").plan).unwrap();
    plan["changeset"]["policy_changes"][0]["old"] =
        sample["params"]["config_plan"]["policy_changes"][0]["old"].clone();
    assert_unfileable(ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap()).await;
    assert_unfileable(changed_request(|plan| {
        plan["changeset"]["apply_plan"] = Value::Null
    }))
    .await;
    assert_unfileable(changed_request(|plan| {
        plan["changeset"]["fields"] = json!([]);
        plan["changeset"]["policy_changes"] = json!([]);
    }))
    .await;
}

fn es6_number(value: f64) -> String {
    assert!(value.is_finite());
    // serde_jcs uses ECMAScript's shortest-roundtrip number serialization.
    serde_jcs::to_string(&value).unwrap()
}

fn collect_display_numbers(value: &Value, pointer: &str, numbers: &mut Map<String, Value>) {
    match value {
        Value::Number(number) => {
            numbers.insert(pointer.into(), json!(es6_number(number.as_f64().unwrap())));
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                collect_display_numbers(value, &format!("{pointer}/{index}"), numbers);
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                let key = key.replace('~', "~0").replace('/', "~1");
                collect_display_numbers(value, &format!("{pointer}/{key}"), numbers);
            }
        }
        _ => {}
    }
}

fn collect_row_display_numbers(value: &Value, pointer: &str, numbers: &mut Map<String, Value>) {
    match value {
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                collect_row_display_numbers(value, &format!("{pointer}/{index}"), numbers);
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                let escaped = key.replace('~', "~0").replace('/', "~1");
                let path = format!("{pointer}/{escaped}");
                if key == "old" || key == "new" {
                    collect_display_numbers(value, &path, numbers);
                } else {
                    collect_row_display_numbers(value, &path, numbers);
                }
            }
        }
        _ => {}
    }
}

fn value_shape_request(name: &str) -> ConsentRequest {
    let mut plan = serde_json::to_value(v3_sample_request("plain-change").plan).unwrap();
    let fields = plan["changeset"]["fields"].as_array_mut().unwrap();
    fields.clear();
    let values: Vec<(&str, Value, Value)> = match name {
        "json-object" => vec![(
            "settings.json",
            json!({"previous": true}),
            json!({"z": [true, {"b": 1.1, "a": 1000}], "a": {"nested": false}}),
        )],
        "json-boolean" => vec![("settings.json", json!(false), json!(true))],
        "string-or-number" => vec![("settings.choice", json!("automatic"), json!(1.1))],
        "number-layout" => [
            "1e3",
            "1.10",
            "0.000001",
            "1e-7",
            "123456789012.5",
            "9007199254740991",
            "-0.5",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, raw)| {
            let path = match i {
                0 => "settings.thousand",
                1 => "settings.fraction",
                2 => "settings.small_fixed",
                3 => "settings.small_exponent",
                4 => "settings.large_fraction",
                5 => "settings.max_safe_integer",
                _ => "settings.negative",
            };
            (path, json!("previous"), serde_json::from_str(raw).unwrap())
        })
        .collect(),
        _ => panic!("unknown value-shape sample {name}"),
    };
    for (path, old, new) in values {
        fields.push(json!({
            "module_id":"example-module", "project_id":"example-project", "path":path,
            "old":{"kind":"value", "value":old}, "new":{"kind":"value", "value":new},
            "old_source":"default", "new_source":"project", "apply":"live", "reasons":[]
        }));
    }
    ConsentRequest::new(serde_json::from_value(plan).unwrap())
        .unwrap_or_else(|error| panic!("{name}: {error:?}"))
}

#[test]
fn unsafe_integer_cannot_be_filed() {
    let mut plan = serde_json::to_value(request().plan).unwrap();
    plan["changeset"]["fields"][0]["new"]["value"] = serde_json::from_str("1e21").unwrap();
    let error = ConsentRequest::new(serde_json::from_value(plan).unwrap()).unwrap_err();
    assert_eq!(format!("{error:?}"), "NumberNotLossless");
}

#[tokio::test]
async fn json_kind_over_cap_is_unavailable() {
    let request = changed_request(|plan| {
        // The encoded object is 4097 bytes, just above the 4096-byte bound.
        plan["changeset"]["fields"][0]["new"]["value"] = json!({"data":"x".repeat(4086)});
    });
    assert_eq!(
        serde_json::to_vec(&json!({"data":"x".repeat(4086)}))
            .unwrap()
            .len(),
        4097
    );
    assert_unfileable(request).await;
}

#[test]
fn filing_vectors_match_production() {
    let mut cases: Vec<_> = [
        "plain-change",
        "change-all-sections",
        "program-only",
        "layer-file-only",
        "rollback",
        "unknown-transition",
        "target-flag",
        "active-flag",
        "flag-only",
        "route-rebind",
    ]
    .into_iter()
    .map(|name| {
        let request = v3_sample_request(name);
        let params = filing_params(&request, "fake-correlation", 300_000, false).unwrap();
        json!({"name":name, "daemon_plan":request.plan, "params":params})
    })
    .collect();
    let frozen = vector("config-consent-v4/filings.json");
    assert_eq!(json!(cases), frozen["cases"], "published v4 cases changed");
    for name in [
        "json-object",
        "json-boolean",
        "string-or-number",
        "number-layout",
    ] {
        let request = value_shape_request(name);
        let params = filing_params(&request, "fake-correlation", 300_000, false).unwrap();
        cases.push(json!({"name":name, "daemon_plan":request.plan, "params":params}));
    }
    let mut display = Map::new();
    for case in &cases {
        let mut numbers = Map::new();
        collect_row_display_numbers(
            &case["params"]["config_plan"],
            "/params/config_plan",
            &mut numbers,
        );
        display.insert(
            case["name"].as_str().unwrap().into(),
            Value::Object(numbers),
        );
    }
    let display = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(display)).unwrap()
    );
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({"version":5,"cases":cases})).unwrap()
    );
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/config-consent-v5");
    if std::env::var_os("UPDATE_CONFIG_CONSENT_VECTORS").is_some() {
        let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or(dir);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("filings.json"), generated).unwrap();
        std::fs::write(output.join("display.json"), display).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(dir.join("filings.json")).unwrap(),
            generated
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("display.json")).unwrap(),
            display
        );
    }
}

#[test]
fn published_consent_vector_checksums_still_match() {
    use sha2::Digest;
    assert_eq!(
        vector("config-consent-v2/key-operations.json")["cases"],
        vector("config-consent-v3/key-operations.json")["cases"]
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
    for name in ["statements.json", "key-operations.json"] {
        assert_eq!(
            std::fs::read(root.join("config-consent-v3").join(name)).unwrap(),
            std::fs::read(root.join("config-consent-v4").join(name)).unwrap(),
            "{name} must be byte-identical to v3"
        );
    }
    for folder in [
        "config-consent-v2",
        "config-consent-v3",
        "config-consent-v4",
        "config-consent-v5",
        "config-plan-v2",
        "config-plan-v3",
    ] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors")
            .join(folder);
        let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        for line in sums.lines() {
            let (expected, name) = line.split_once("  ").unwrap();
            let bytes = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(
                hex::encode(sha2::Sha256::digest(bytes)),
                expected,
                "{folder}/{name}"
            );
        }
    }
}

#[tokio::test]
async fn initial_and_reopened_cards_require_distinct_signed_rounds() {
    let initial = vector("config-plan-v2/phone-get.json");
    let reopened = vector("config-plan-v2/phone-reopened.json");
    let second = vector("config-plan-v2/second-answer.json");
    assert!(initial["reply"]["result"].get("round").is_none());
    assert_eq!(reopened["reply"]["result"]["round"], json!(1));
    assert_eq!(second["params"]["expectedRound"], json!(1));
    for round in [1, 2] {
        let mut awaits = 0;
        let cingulate = FakeCingulate::new(move |method, params, filing| match method {
            "consent.request" => filed(),
            "consent.await" => {
                awaits += 1;
                let mut record = answered(
                    awaits,
                    "approve",
                    Some(statement(filing, |s| {
                        if awaits > 1 {
                            s.round = round;
                        }
                    })),
                );
                record["round"] = json!(round);
                Reply::Now(Ok(record))
            }
            "consent.report_unverified" => {
                assert_eq!(params["code"], json!("plan"));
                Reply::Now(Ok(json!({"state":"pending", "round":round})))
            }
            other => panic!("unexpected {other}"),
        });
        let request = request();
        let (reply, proof) = handler(Arc::clone(&cingulate), true)
            .handle_with_proof(request.clone(), BUDGET, CancellationToken::new())
            .await;
        assert_eq!(reply, approved(&request));
        let winning = statement(&cingulate.params("consent.request")[0], |s| s.round = round);
        assert_proof(
            proof,
            &answered(2, "approve", Some(winning)),
            &registered_key(),
        );
        assert_eq!(
            cingulate.methods(),
            [
                "consent.request",
                "consent.await",
                "consent.report_unverified",
                "consent.await"
            ]
        );
        assert_eq!(
            cingulate.params("consent.report_unverified")[0]["answer_seq"],
            json!(1)
        );
    }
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
    assert_eq!(reply, expired(&request));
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
    let serving_handler = handler(Arc::clone(&cingulate), true);
    let reply = serving_handler
        .serve_control_request(
            serde_json::to_value(&request).unwrap(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let (with_proof, proof) = serving_handler
        .serve_control_request_with_proof(
            serde_json::to_value(&request).unwrap(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&reply).unwrap(),
        serde_json::to_vec(&with_proof).unwrap()
    );
    let winning = statement(&cingulate.params("consent.request")[1], |_| {});
    assert_proof(
        proof,
        &answered(1, "approve", Some(winning)),
        &registered_key(),
    );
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

#[tokio::test(start_paused = true)]
async fn an_await_for_a_card_that_is_gone_ends_at_once() {
    for code in FINAL_CARD_CODES {
        let cingulate = FakeCingulate::new(move |method, _, _| match method {
            "consent.request" => filed(),
            "consent.await" => Reply::Now(Err(ServiceError {
                code: Some(code.into()),
                message: "no such card".into(),
            })),
            other => panic!("unexpected {other}"),
        });
        let request = request();
        let started = Instant::now();
        let reply = handler(Arc::clone(&cingulate), true)
            .handle(request.clone(), BUDGET, CancellationToken::new())
            .await;
        assert_eq!(reply, expired(&request), "{code}");
        assert_eq!(cingulate.params("consent.await").len(), 1, "{code}");
        assert_eq!(started.elapsed(), Duration::ZERO, "{code}");
    }
}

fn lost_reply(code: Option<&str>) -> Reply {
    Reply::Now(Err(ServiceError {
        code: code.map(str::to_owned),
        message: "the filing's reply was lost".into(),
    }))
}

/// Both filings carried the same key and binding, so they name one card.
fn assert_filed_twice(cingulate: &FakeCingulate) -> [Value; 2] {
    let filings: [Value; 2] = cingulate
        .params("consent.request")
        .try_into()
        .expect("two filings");
    for filing in &filings {
        remove_dedup_key(&mut filing.clone());
    }
    let [first, second] = &filings;
    assert_eq!(first["dedup_key"], second["dedup_key"]);
    assert_eq!(first["binding"], second["binding"]);
    assert_eq!(first["config_plan"], second["config_plan"]);
    filings
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_filing_is_repeated_and_its_card_awaited() {
    for code in [
        None,
        Some(error_codes::UNKNOWN_CHANNEL),
        Some(error_codes::MODULE_TIMEOUT),
    ] {
        let start = Instant::now();
        // The card's times must come from the repeat. An approval dated by
        // the first filing would already look too old.
        static CLOCK_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        CLOCK_MS.store(NOW_MS, std::sync::atomic::Ordering::Relaxed);
        let mut filings = 0;
        let cingulate = FakeCingulate::new(move |method, _, filing| match method {
            "consent.request" => {
                filings += 1;
                if filings == 1 {
                    CLOCK_MS.store(NOW_MS + 60_000, std::sync::atomic::Ordering::Relaxed);
                    lost_reply(code)
                } else {
                    filed()
                }
            }
            "consent.await" => {
                // Dated after the first filing's own lifetime.
                let signed = statement(filing, |s| {
                    s.issued_at_ms = NOW_MS + 60_000 + 300_000 + CLOCK_SKEW_MS;
                });
                Reply::Now(Ok(answered(1, "approve", Some(signed))))
            }
            other => panic!("unexpected {other}"),
        });
        let request = request();
        let reply = handler(Arc::clone(&cingulate), true)
            .with_clock(|| CLOCK_MS.load(std::sync::atomic::Ordering::Relaxed))
            .handle(request.clone(), BUDGET, CancellationToken::new())
            .await;
        assert_eq!(reply, approved(&request), "{code:?}");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_filed_twice(&cingulate);
    }
}

#[tokio::test(start_paused = true)]
async fn a_card_learned_too_late_is_withdrawn() {
    for cancelled in [true, false] {
        let cancel = CancellationToken::new();
        let daemon = cancel.clone();
        let mut filings = 0;
        let cingulate = FakeCingulate::new(move |method, _, _| match method {
            "consent.request" => {
                filings += 1;
                if filings == 1 {
                    if cancelled {
                        daemon.cancel();
                    }
                    lost_reply(None)
                } else {
                    filed()
                }
            }
            "consent.await" => Reply::Hang,
            "consent.withdraw" => Reply::Now(Ok(json!({"state": "withdrawn"}))),
            other => panic!("unexpected {other}"),
        });
        let request = request();
        let budget = if cancelled { BUDGET } else { Duration::ZERO };
        let reply = handler(Arc::clone(&cingulate), true)
            .handle(request.clone(), budget, cancel)
            .await;
        assert_eq!(reply, expired(&request));
        assert_filed_twice(&cingulate);
        assert_eq!(
            cingulate.params("consent.withdraw"),
            [json!({"elicitation_id": "el_1"})]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_filing_is_repeated_once_and_never_after_a_refusal() {
    for (code, attempts) in [(None, 2), (Some("elicitation_requester_refused"), 1)] {
        let cingulate = FakeCingulate::new(move |method, _, _| match method {
            "consent.request" => lost_reply(code),
            other => panic!("unexpected {other}"),
        });
        let reply = handler(Arc::clone(&cingulate), true)
            .handle(request(), BUDGET, CancellationToken::new())
            .await;
        let ConsentReply::Error { code, .. } = reply else {
            panic!("expected unavailable, got {reply:?}");
        };
        assert_eq!(code, SURFACE_UNAVAILABLE);
        assert_eq!(cingulate.params("consent.request").len(), attempts);
    }
}

#[tokio::test(start_paused = true)]
async fn a_repeated_filing_asks_only_for_the_time_that_is_left() {
    struct SlowFiling(Arc<FakeCingulate>);

    #[async_trait::async_trait]
    impl ModuleService for SlowFiling {
        async fn call(
            &self,
            method: &str,
            params: Value,
            timeout: Duration,
        ) -> Result<Value, ServiceError> {
            if method == "consent.request" {
                tokio::time::sleep(timeout).await;
            }
            self.0.call(method, params, timeout).await
        }
    }

    let mut filings = 0;
    let cingulate = FakeCingulate::new(move |method, _, _| match method {
        "consent.request" => {
            filings += 1;
            if filings == 1 {
                lost_reply(None)
            } else {
                filed()
            }
        }
        "consent.await" => Reply::Now(Ok(answered(1, "decline", None))),
        other => panic!("unexpected {other}"),
    });
    let request = request();
    let reply = ConsentHandler::new(
        Arc::new(SlowFiling(Arc::clone(&cingulate))),
        Arc::new(Directory { key: true }),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_clock(now)
    .handle(request.clone(), BUDGET, CancellationToken::new())
    .await;
    assert_eq!(reply, declined(&request));
    let [first, second] = assert_filed_twice(&cingulate);
    assert_eq!(first["expires_in_ms"], 300_000);
    assert_eq!(second["expires_in_ms"], 290_000);
}

#[test]
fn hidden_characters_are_spelled_out_everywhere_on_the_card() {
    let request = changed_request(|plan| {
        let changeset = &mut plan["changeset"];
        changeset["fields"][0]["path"] = json!("/settings/na\u{200b}me");
        changeset["fields"][0]["new"] =
            json!({"kind": "value", "value": {"run\u{202e}": ["one\ntwo", "rm\\u{202e}"]}});
        changeset["policy_changes"] = json!([
            // The two sides look the same, but aren't.
            {"path": "subc.jsonc", "old": {"a": "x"}, "new": {"a": "x\u{2060}"}},
            {"example": "\u{feff}"},
        ]);
    });
    let filing = filing_params(&request, "correlation", 300_000, true).unwrap();
    let card = &filing["config_plan"];
    assert_eq!(
        card["changes"][0]["path"], "/settings/na\\u{200b}me",
        "{card}"
    );
    assert_eq!(
        card["changes"][0]["new"],
        json!({"run\\u{202e}": ["one\\u{a}two", "rm\\u{5c}u{202e}"]})
    );
    assert_eq!(card["policy_changes"][0]["new"], json!({"a": "x\\u{2060}"}));
    assert_eq!(
        card["other_sections"]["policy_changes"],
        json!([{"example": "\\u{feff}"}])
    );
}
