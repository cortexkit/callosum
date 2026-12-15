use super::*;
use crate::store::{
    audit_cli_rows, rdv_cli_begin_pairing_ceremony_for_machine,
    rdv_cli_confirm_pairing_ceremony_for_device, RdvPairingConfirmationOutcome,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

const COMPUTER: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const INCARNATION: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const EXPIRES: u64 = 4_102_444_800_000;
const WAIT: Duration = Duration::from_secs(30);

struct Fixture {
    root: PathBuf,
    registry: Arc<PresenceRegistry>,
    proof: Arc<AtomicBool>,
    phone: PublicKey,
    key: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "presence-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.db");
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        };
        drop(FedStore::open(&descriptor).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
                [INCARNATION],
            )
            .unwrap();
        let proof = Arc::new(AtomicBool::new(true));
        let proof_check = Arc::clone(&proof);
        let fixture = Self {
            root,
            registry: PresenceRegistry::new(
                Arc::new(FedStore::open(&descriptor).unwrap()),
                PublicKey::from_hex(COMPUTER).unwrap(),
                move |_| proof_check.load(Ordering::Acquire),
            ),
            proof,
            phone: PublicKey::from_hex(&"02".repeat(32)).unwrap(),
            key: SigningKey::from_slice(&[0x5a; 32]).unwrap(),
        };
        fixture.pair(fixture.phone);
        fixture
    }

    fn pair(&self, phone: PublicKey) {
        let path = self.root.join("store.db");
        rdv_cli_begin_pairing_ceremony_for_machine(&path, phone, i64::MAX as u64, None).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, phone, None, "phone").unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }

    fn register(&self, key: &SigningKey) {
        let point = key.verifying_key().to_encoded_point(false);
        self.registry
            .store
            .consent_key_register(self.phone, 1, point.as_bytes().try_into().unwrap(), || 1)
            .unwrap()
            .expect("register approval key");
    }

    fn req(&self, id: u64) -> PresenceRequest {
        PresenceRequest::new(
            format!("{id:032x}"),
            self.phone.fingerprint(),
            "Confirm this action ✓".into(),
            "example-module".into(),
            EXPIRES,
        )
    }

    fn start(
        &self,
        req: PresenceRequest,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<PresenceReply> {
        let registry = Arc::clone(&self.registry);
        tokio::spawn(async move { registry.request(req, cancel).await })
    }

    async fn watch(&self) -> Box<dyn ModuleWatch> {
        self.registry.watch(self.phone, Some(1)).await.unwrap()
    }

    async fn answer(&self, params: Value) -> Value {
        self.answer_as(self.phone, Some(1), params).await
    }

    async fn answer_as(&self, peer: PublicKey, counter: Option<u64>, params: Value) -> Value {
        match self
            .registry
            .serve_answer(
                peer,
                counter,
                &serde_json::to_vec(&json!({"method": ANSWER, "params": params})).unwrap(),
            )
            .await
        {
            DispatchOutcome::Response {
                body,
                binary: false,
            } => serde_json::from_slice(&body).unwrap(),
            DispatchOutcome::BuiltinError { code, message } => {
                json!({"code": code, "message": message})
            }
            DispatchOutcome::BuiltinErrorDetail {
                code,
                message,
                detail,
            } => json!({"code": code, "message": message, "detail": detail}),
            other => panic!("unexpected dispatch outcome: {other:?}"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn notice(watch: &mut dyn ModuleWatch) -> Value {
    let bytes = tokio::time::timeout(WAIT, watch.next())
        .await
        .unwrap()
        .expect("watch notice");
    serde_json::from_slice(&bytes).unwrap()
}

async fn reply(task: tokio::task::JoinHandle<PresenceReply>) -> PresenceReply {
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap()
}

pub(crate) fn unsigned(notice: &Value) -> Value {
    json!({"request_id": notice["request_id"], "answer": "decline"})
}

pub(crate) fn statement_from_notice(notice: &Value, answer: Answer) -> String {
    let binding = Binding {
        computer: notice["computer"].as_str().unwrap(),
        device_fingerprint: notice["device_fingerprint"].as_str().unwrap(),
        expires_at_ms: notice["expires_at_ms"].as_u64().unwrap(),
        pairing_id: notice["pairing_id"].as_str().unwrap(),
        request_id: notice["request_id"].as_str().unwrap(),
        summary_sha256: notice["summary_sha256"].as_str().unwrap(),
    };
    binding.canonical_statement(answer)
}

pub(crate) fn signed(notice: &Value, answer: Answer, key: &SigningKey) -> Value {
    let statement = statement_from_notice(notice, answer);
    let signature: Signature = key.sign(statement.as_bytes());
    json!({"request_id": notice["request_id"], "statement": statement, "signature": STANDARD.encode(signature.to_der())})
}

#[tokio::test]
async fn desktop_approval_presence_requires_the_apps_current_key_not_phone_proof() {
    let _ = desktop_app_presence_cases().await;
}

pub(crate) async fn desktop_app_presence_cases() -> Value {
    let f = Fixture::new();
    let app = f.phone;
    f.proof.store(false, Ordering::Release);
    let request = |id| f.start(f.req(id), CancellationToken::new());
    assert_eq!(reply(request(10)).await, unavailable("not_release_proven"));

    let confirmer = prepare_app(&f);
    let mut watch = f.watch().await;
    assert_eq!(reply(request(11)).await, unavailable("no_key"));
    let point = f.key.verifying_key().to_encoded_point(false);
    vouch_app(&f, confirmer, point.as_bytes());
    let active = request(12);
    let shown = notice(&mut *watch).await;
    assert_eq!(shown["device_fingerprint"], app.fingerprint());
    let wrong = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let wrong_answer = f.answer(signed(&shown, Answer::Approve, &wrong)).await;
    assert_eq!(wrong_answer["code"], "fed_presence_bad_statement");
    assert_eq!(wrong_answer["detail"]["reason"], "signature");
    let answer = signed(&shown, Answer::Approve, &f.key);
    assert_eq!(f.answer(answer.clone()).await, json!({}));
    assert_eq!(reply(active).await.outcome, PresenceOutcome::Verified);
    json!({"notice": shown, "answer": answer})
}

fn prepare_app(f: &Fixture) -> PublicKey {
    let app_hex = f.phone.to_hex();
    let confirmer = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let db = rusqlite::Connection::open(f.root.join("store.db")).unwrap();
    db.execute(
        "UPDATE roster SET device_class = 'app' WHERE peer_pubkey_hex = ?1",
        [&app_hex],
    )
    .unwrap();
    db.execute("INSERT INTO roster (peer_pubkey_hex, provenance, roster_version, device_epoch, device_class, ceremony_counter) VALUES (?1, 'local_verified', 1, '0', 'computer', 1)", [confirmer.to_hex()]).unwrap();
    db.execute("INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app) VALUES (?1, 1, 0, 1)", [confirmer.to_hex()]).unwrap();
    confirmer
}

fn vouch_app(f: &Fixture, confirmer: PublicKey, bytes: &[u8]) {
    let key = crate::approval_public_key::ApprovalKey::parse(bytes).unwrap();
    assert!(matches!(
        f.registry
            .store
            .approval_key_vouch(
                confirmer,
                1,
                [1; 16],
                *f.phone.as_bytes(),
                Some(&key),
                || true
            )
            .unwrap(),
        Some(fed_core::approval_key::Outcome::Stored { .. })
    ));
}

#[tokio::test]
async fn desktop_approval_presence_uses_registered_rsa_and_rejects_bad_signatures() {
    let _ = desktop_rsa_presence_cases().await;
}

pub(crate) async fn desktop_rsa_presence_cases() -> Value {
    use crate::approval_public_key::fixture as rsa;

    let f = Fixture::new();
    f.proof.store(false, Ordering::Release);
    let confirmer = prepare_app(&f);
    vouch_app(&f, confirmer, rsa::SPKI);
    let mut watch = f.watch().await;
    let start = |id| f.start(f.req(id), CancellationToken::new());
    let assert_refused = |refusal: &Value| {
        assert_eq!(refusal["code"], "fed_presence_bad_statement");
        assert_eq!(refusal["detail"]["reason"], "signature");
    };
    let active = start(13);
    let shown = notice(&mut *watch).await;
    let statement = statement_from_notice(&shown, Answer::Approve);
    let answer_with = |signature: &[u8]| json!({"request_id": shown["request_id"], "statement": statement, "signature": STANDARD.encode(signature)});
    let correct = rsa::sign(statement.as_bytes(), false);
    let wrong = answer_with(&rsa::sign(statement.as_bytes(), true));
    let wrong_reply = f.answer(wrong.clone()).await;
    assert_refused(&wrong_reply);
    assert_refused(&f.answer(signed(&shown, Answer::Approve, &f.key)).await);
    for bad in [
        correct[..255].to_vec(),
        [correct.as_slice(), &[0]].concat(),
        vec![0; 256],
    ] {
        assert_refused(&f.answer(answer_with(&bad)).await);
    }
    let answer = answer_with(&correct);
    let verified_reply = f.answer(answer.clone()).await;
    assert_eq!(verified_reply, json!({}));
    assert_eq!(reply(active).await.outcome, PresenceOutcome::Verified);
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id": shown["request_id"], "ended": "answered"})
    );

    let point = f.key.verifying_key().to_encoded_point(false);
    vouch_app(&f, confirmer, point.as_bytes());
    let active = start(14);
    let second = notice(&mut *watch).await;
    let statement = statement_from_notice(&second, Answer::Approve);
    let rsa_signature = rsa::sign(statement.as_bytes(), false);
    assert_refused(&f.answer(json!({"request_id": second["request_id"], "statement": statement, "signature": STANDARD.encode(rsa_signature)})).await);
    assert_eq!(
        f.answer(signed(&second, Answer::Approve, &f.key)).await,
        json!({})
    );
    assert_eq!(reply(active).await.outcome, PresenceOutcome::Verified);

    json!({"notice": shown, "verified": {"answer": answer, "reply": verified_reply}, "wrong_key": {"answer": wrong, "reply": wrong_reply}})
}

#[tokio::test]
async fn presence_request_replies_match_published_samples() {
    fn assert_reply(reply: PresenceReply, sample: &str) {
        let expected = serde_json::from_str::<Value>(sample).unwrap();
        assert_eq!(serde_json::to_value(reply).unwrap(), expected["reply"]);
    }

    let f = Fixture::new();
    f.register(&f.key);
    assert_reply(
        f.registry.request(f.req(1), CancellationToken::new()).await,
        include_str!("../tests/fixtures/presence-request-v1/unavailable.json"),
    );

    for (id, approve, sample) in [
        (
            2,
            true,
            include_str!("../tests/fixtures/presence-request-v1/verified.json"),
        ),
        (
            3,
            false,
            include_str!("../tests/fixtures/presence-request-v1/declined.json"),
        ),
    ] {
        let mut watch = f.watch().await;
        let task = f.start(f.req(id), CancellationToken::new());
        let initial = notice(&mut *watch).await;
        let answer = if approve {
            signed(&initial, Answer::Approve, &f.key)
        } else {
            unsigned(&initial)
        };
        assert_eq!(f.answer(answer).await, json!({}));
        assert_reply(reply(task).await, sample);
    }
}

#[tokio::test]
async fn presence_answer_approval_retries_but_completes_only_once() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let task = f.start(f.req(1), CancellationToken::new());
    let initial = notice(&mut *watch).await;
    let answer = signed(&initial, Answer::Approve, &f.key);

    let (a, b) = tokio::join!(f.answer(answer.clone()), f.answer(answer));
    assert_eq!(a, json!({}));
    assert_eq!(b, json!({}));
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id": initial["request_id"], "ended": "answered"})
    );
    assert_eq!(
        reply(task).await,
        PresenceReply::new(PresenceOutcome::Verified, None)
    );
    assert_eq!(
        f.answer(unsigned(&initial)).await,
        json!({"code": "fed_presence_already_answered", "message": "presence request was already answered"})
    );
    let mut invalid = signed(&initial, Answer::Approve, &f.key);
    invalid["signature"] = json!("");
    assert_eq!(
        f.answer(invalid).await["code"],
        "fed_presence_bad_statement"
    );
    let other = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    f.pair(other);
    assert_eq!(
        f.answer_as(other, Some(1), unsigned(&initial)).await["code"],
        "fed_presence_unknown"
    );
    let rows = audit_cli_rows(&f.root.join("store.db")).unwrap();
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row.tool == "presence_request")
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].peer_fingerprint, f.phone.fingerprint());
    assert_eq!(rows[0].outcome.as_deref(), Some("verified"));
    assert_eq!(
        serde_json::from_str::<Value>(rows[0].detail.as_deref().unwrap()).unwrap(),
        json!({"asked_by": "example-module", "reason": null})
    );
}

#[tokio::test]
async fn presence_poisoned_state_refuses_answers_requests_and_watches() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let cancel = CancellationToken::new();
    let task = f.start(f.req(1), cancel.clone());
    let initial = notice(&mut *watch).await;
    let params = signed(&initial, Answer::Approve, &f.key);

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _state = f.registry.state.lock().unwrap();
        panic!("poison the pending presence state");
    }));
    assert!(panic.is_err());

    let outcome = f
        .registry
        .serve_answer(
            f.phone,
            Some(1),
            &serde_json::to_vec(&json!({"method": ANSWER, "params": params})).unwrap(),
        )
        .await;
    assert!(
        matches!(outcome, DispatchOutcome::Internal(_)),
        "{outcome:?}"
    );
    assert_eq!(
        f.registry.request(f.req(2), CancellationToken::new()).await,
        unavailable("internal")
    );
    assert!(matches!(
        f.registry.watch(f.phone, Some(1)).await,
        Err("fed_target_unavailable")
    ));

    cancel.cancel();
    assert_eq!(reply(task).await, unavailable("internal"));
}

#[tokio::test]
async fn presence_declines_signed_and_unsigned() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    for (id, sign) in [(1, true), (2, false)] {
        let task = f.start(f.req(id), CancellationToken::new());
        let initial = notice(&mut *watch).await;
        let answer = if sign {
            signed(&initial, Answer::Decline, &f.key)
        } else {
            unsigned(&initial)
        };
        assert_eq!(f.answer(answer.clone()).await, json!({}));
        assert_eq!(reply(task).await.outcome, PresenceOutcome::Declined);
        assert_eq!(notice(&mut *watch).await["ended"], "answered");
        assert_eq!(f.answer(answer).await, json!({}));
        assert_eq!(
            f.answer(signed(&initial, Answer::Approve, &f.key)).await["code"],
            "fed_presence_already_answered"
        );
    }
}

#[tokio::test]
async fn presence_watches_replay_and_share_withdrawal() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut first = f.watch().await;
    let mut second = f.watch().await;
    let cancel = CancellationToken::new();
    let task = f.start(f.req(1), cancel.clone());
    let initial = notice(&mut *first).await;
    assert_eq!(notice(&mut *second).await, initial);
    drop(first);
    let mut reconnected = f.watch().await;
    assert_eq!(notice(&mut *reconnected).await, initial);
    assert_eq!(initial["computer"], COMPUTER);
    assert_eq!(initial["pairing_id"], format!("{INCARNATION}:1"));
    assert_eq!(initial["device_fingerprint"], f.phone.fingerprint());
    assert_eq!(
        initial["summary_sha256"],
        "sha256:91b87a27a43ca72a9fe473883bbc5360c15918fde268a1eb8b4e7cde3bfb2ddf"
    );

    cancel.cancel();
    let ended = json!({"request_id": initial["request_id"], "ended": "withdrawn"});
    assert_eq!(notice(&mut *second).await, ended);
    assert_eq!(notice(&mut *reconnected).await, ended);
    assert_eq!(reply(task).await, unavailable("withdrawn"));
    assert_eq!(f.answer(unsigned(&initial)).await["code"], UNKNOWN);
}

fn unavailable_vector_reply(reply: PresenceReply) -> Value {
    // The phone-side presence-v1 vectors record the result fields, not the
    // daemon control reply's operation discriminator.
    json!({"outcome": reply.outcome, "reason": reply.reason})
}

async fn unavailable_cases(f: &Fixture) -> Value {
    let cancel = CancellationToken::new();
    let mut cases = serde_json::Map::new();
    let mut invalid_device = f.req(1);
    invalid_device.device = "not hex".into();
    let mut invalid_id = f.req(1);
    invalid_id.request_id = "z".repeat(32);
    let mut empty = f.req(1);
    empty.summary.clear();
    let mut too_long = f.req(1);
    too_long.summary = "é".repeat(201);
    for req in [invalid_device, invalid_id, empty, too_long] {
        let response = f.registry.request(req, cancel.clone()).await;
        assert_eq!(response, unavailable("bad_request"));
        cases.insert("bad_request".into(), unavailable_vector_reply(response));
    }
    let mut unpaired = f.req(1);
    unpaired.device = "f".repeat(32);
    assert_eq!(
        f.registry.request(unpaired, cancel.clone()).await,
        unavailable("not_release_proven")
    );
    f.proof.store(false, Ordering::Release);
    let no_proof = f.registry.request(f.req(1), cancel.clone()).await;
    assert_eq!(no_proof, unavailable("not_release_proven"));
    cases.insert(
        "not_release_proven".into(),
        unavailable_vector_reply(no_proof),
    );
    f.proof.store(true, Ordering::Release);
    let no_key = f.registry.request(f.req(1), cancel.clone()).await;
    assert_eq!(no_key, unavailable("no_key"));
    cases.insert("no_key".into(), unavailable_vector_reply(no_key));
    f.register(&f.key);
    let no_watch = f.registry.request(f.req(1), cancel.clone()).await;
    assert_eq!(no_watch, unavailable("not_connected"));
    cases.insert("not_connected".into(), unavailable_vector_reply(no_watch));
    let mut watch = f.watch().await;
    let mut live = Vec::new();
    for id in 1..=8 {
        live.push(f.start(f.req(id), cancel.clone()));
        assert_eq!(
            notice(&mut *watch).await["request_id"],
            f.req(id).request_id
        );
    }
    assert_eq!(
        f.registry.request(f.req(1), cancel.clone()).await,
        unavailable("bad_request")
    );
    let busy = f.registry.request(f.req(9), cancel.clone()).await;
    assert_eq!(busy, unavailable("busy"));
    cases.insert("busy".into(), unavailable_vector_reply(busy));
    cancel.cancel();
    for task in live {
        assert_eq!(reply(task).await, unavailable("withdrawn"));
    }
    assert_eq!(
        f.registry.request(f.req(1), CancellationToken::new()).await,
        unavailable("bad_request")
    );
    Value::Object(cases)
}

#[tokio::test]
async fn presence_request_unavailable_reasons() {
    unavailable_cases(&Fixture::new()).await;
}

#[tokio::test]
async fn presence_late_answer_requires_own_current_pairing() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let other = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    f.pair(other);
    let mut req = f.req(1);
    req.expires_at_ms = fed_core::time::now_ms() + 30_000;
    let task = f.start(req, CancellationToken::new());
    let initial = notice(&mut *watch).await;
    let answer = unsigned(&initial);
    assert_eq!(
        f.answer_as(other, Some(1), answer.clone()).await["code"],
        "fed_presence_unknown"
    );
    assert_eq!(
        f.answer_as(f.phone, Some(0), answer.clone()).await["code"],
        "fed_presence_unknown"
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(notice(&mut *watch).await["ended"], "expired");
    tokio::time::resume();
    assert_eq!(reply(task).await, unavailable("timed_out"));
    assert_eq!(
        f.answer(answer.clone()).await["code"],
        "fed_presence_expired"
    );
    assert_eq!(
        f.answer_as(other, Some(1), answer.clone()).await["code"],
        "fed_presence_unknown"
    );
    assert_eq!(
        f.answer_as(f.phone, Some(0), answer).await["code"],
        "fed_presence_unknown"
    );
}

fn change_statement(answer: &Value, change: impl FnOnce(&mut Value)) -> Value {
    let mut answer = answer.clone();
    let mut statement: Value = serde_json::from_str(answer["statement"].as_str().unwrap()).unwrap();
    change(&mut statement);
    answer["statement"] = serde_json::to_string(&statement).unwrap().into();
    answer
}

#[tokio::test]
async fn presence_checks_every_signed_member_and_the_current_key() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let task = f.start(f.req(1), CancellationToken::new());
    let initial = notice(&mut *watch).await;
    let valid = signed(&initial, Answer::Approve, &f.key);
    for name in [
        "answer",
        "computer",
        "device_fingerprint",
        "expires_at_ms",
        "pairing_id",
        "request_id",
        "summary_sha256",
        "v",
    ] {
        let missing = change_statement(&valid, |statement| {
            statement.as_object_mut().unwrap().remove(name);
        });
        assert_eq!(
            f.answer(missing).await["detail"]["reason"],
            "members",
            "absent {name}"
        );
        let not_string = change_statement(&valid, |statement| statement[name] = 123.into());
        assert_eq!(
            f.answer(not_string).await["detail"]["reason"],
            "members",
            "non-string {name}"
        );
        let wrong_value = change_statement(&valid, |statement| statement[name] = "wrong".into());
        assert_eq!(
            f.answer(wrong_value).await["detail"]["reason"],
            "value",
            "mismatched {name}"
        );
    }
    let extra = change_statement(&valid, |statement| statement["extra"] = "more".into());
    assert_eq!(f.answer(extra).await["detail"]["reason"], "members");
    let mut whitespace = valid.clone();
    whitespace["statement"] = format!(" {}", valid["statement"].as_str().unwrap()).into();
    assert_eq!(f.answer(whitespace).await["detail"]["reason"], "canonical");
    let mut duplicate = valid.clone();
    duplicate["statement"] = format!(
        "{{\"answer\":\"approve\",{}",
        &valid["statement"].as_str().unwrap()[1..]
    )
    .into();
    assert_eq!(f.answer(duplicate).await["detail"]["reason"], "canonical");
    let mut not_der = valid.clone();
    not_der["signature"] = "AAAA".into();
    assert_eq!(f.answer(not_der).await["detail"]["reason"], "signature");

    let replacement = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    f.register(&replacement);
    assert_eq!(f.answer(valid).await["detail"]["reason"], "signature");
    assert_eq!(
        f.answer(signed(&initial, Answer::Approve, &replacement))
            .await,
        json!({})
    );
    assert_eq!(reply(task).await.outcome, PresenceOutcome::Verified);
}

#[tokio::test]
async fn presence_vectors_production_matches_published_samples() {
    let f = Fixture::new();
    let immediate = unavailable_cases(&f).await;
    let mut watch = f.watch().await;
    let approving = f.start(f.req(16), CancellationToken::new());
    let initial = notice(&mut *watch).await;
    drop(watch);
    let mut watch = f.watch().await;
    let reopened_notices = [notice(&mut *watch).await];
    assert_eq!(reopened_notices[0], initial);
    let approve = signed(&initial, Answer::Approve, &f.key);
    let members = change_statement(&approve, |statement| statement["extra"] = "more".into());
    let value = change_statement(&approve, |statement| statement["answer"] = "wrong".into());
    let mut canonical = approve.clone();
    canonical["statement"] = format!(" {}", approve["statement"].as_str().unwrap()).into();
    let wrong_key = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let signature = signed(&initial, Answer::Approve, &wrong_key);
    let mut refusals = serde_json::Map::new();
    for (name, answer) in [
        ("members", members),
        ("value", value),
        ("canonical", canonical),
        ("signature", signature),
    ] {
        let error = f.answer(answer.clone()).await;
        assert_eq!(error["code"], "fed_presence_bad_statement");
        assert_eq!(error["detail"]["reason"], name);
        refusals.insert(name.into(), json!({"params": answer, "error": error}));
    }
    assert_eq!(f.answer(approve.clone()).await, json!({}));
    assert_eq!(reply(approving).await.outcome, PresenceOutcome::Verified);
    let ended = notice(&mut *watch).await;
    assert_eq!(
        ended,
        json!({"request_id": initial["request_id"], "ended": "answered"})
    );
    // Once the ended entry expires, a retry gets `fed_presence_unknown` again,
    // as in the presence-v1 samples.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(300)).await;
    tokio::time::resume();
    let reused = f.answer(approve.clone()).await;
    assert_eq!(reused["code"], "fed_presence_unknown");
    refusals.insert(
        "unknown".into(),
        json!({"params": approve, "error": reused}),
    );

    let declining = f.start(f.req(17), CancellationToken::new());
    let decline_notice = notice(&mut *watch).await;
    let decline = signed(&decline_notice, Answer::Decline, &f.key);
    assert_eq!(f.answer(decline.clone()).await, json!({}));
    assert_eq!(reply(declining).await.outcome, PresenceOutcome::Declined);
    assert_eq!(notice(&mut *watch).await["ended"], "answered");

    let declining_unsigned = f.start(f.req(18), CancellationToken::new());
    let unsigned_params = unsigned(&notice(&mut *watch).await);
    assert_eq!(f.answer(unsigned_params.clone()).await, json!({}));
    assert_eq!(
        reply(declining_unsigned).await.outcome,
        PresenceOutcome::Declined
    );
    assert_eq!(notice(&mut *watch).await["ended"], "answered");

    let expiring = f.start(f.req(19), CancellationToken::new());
    let expiring_notice = notice(&mut *watch).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(
        EXPIRES - fed_core::time::now_ms() + 100,
    ))
    .await;
    assert_eq!(notice(&mut *watch).await["ended"], "expired");
    tokio::time::resume();
    let timed_out = reply(expiring).await;
    assert_eq!(timed_out, unavailable("timed_out"));
    let late_params = unsigned(&expiring_notice);
    let late = f.answer(late_params.clone()).await;
    assert_eq!(late["code"], "fed_presence_expired");
    refusals.insert(
        "expired".into(),
        json!({"params": late_params, "error": late}),
    );

    let public = f.key.verifying_key().to_encoded_point(false);
    let vectors = json!({
        "version": "presence-v1",
        "approval_public_key_sec1_hex": hex::encode(public.as_bytes()),
        "notice": initial,
        "reopened_watch": {"notices": reopened_notices},
        "end_notice": ended,
        "approve": approve,
        "signed_decline": {"notice": decline_notice, "params": decline},
        "unsigned_decline": unsigned_params,
        "answer_refusals": refusals,
        "request_unavailable": {"immediate": immediate, "expired": unavailable_vector_reply(timed_out)}
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-v1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}
