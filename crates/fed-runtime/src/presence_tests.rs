use super::*;
use crate::store::{
    audit_cli_rows, rdv_cli_begin_pairing_ceremony_for_machine,
    rdv_cli_confirm_pairing_ceremony_for_device, RdvPairingConfirmationOutcome,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use subc_protocol::session::PresenceReviewAnswer;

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
                None,
                ServingDrain::new(),
                move |_| proof_check.load(Ordering::Acquire),
            ),
            proof,
            phone: PublicKey::from_hex(&"02".repeat(32)).unwrap(),
            key: SigningKey::from_slice(&[0x5a; 32]).unwrap(),
        };
        fixture.pair(fixture.phone);
        fixture
    }

    /// Change the registry before anything uses it. The store points back at it,
    /// which would keep it from being changed in place.
    fn configure(&mut self, change: impl FnOnce(&mut PresenceRegistry)) {
        let store = Arc::clone(&self.registry.store);
        let proofs = store.management_signals.android_proofs();
        proofs.connect_presence(std::sync::Weak::<PresenceRegistry>::new());
        change(Arc::get_mut(&mut self.registry).unwrap());
        proofs.connect_presence(Arc::downgrade(&self.registry) as _);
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
        self.register_for(1, key);
    }

    fn register_for(&self, counter: u64, key: &SigningKey) {
        self.register_phone(self.phone, counter, key);
    }

    fn register_phone(&self, phone: PublicKey, counter: u64, key: &SigningKey) {
        let point = key.verifying_key().to_encoded_point(false);
        self.registry
            .store
            .consent_key_register(phone, counter, point.as_bytes().try_into().unwrap(), || 1)
            .unwrap()
            .expect("register approval key");
    }

    fn record_release_proof(&self) {
        self.record_phone_release_proof(self.phone);
    }

    fn record_phone_release_proof(&self, phone: PublicKey) {
        use fed_core::app_attest::{AttestedKey, Environment};
        assert!(self
            .registry
            .store
            .roster_set_attestation(
                phone,
                Some(&AttestedKey {
                    public_key: self
                        .key
                        .verifying_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .try_into()
                        .unwrap(),
                    counter: 1,
                    environment: Environment::Production,
                })
            )
            .unwrap());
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

    fn start_with_proof(
        &self,
        req: PresenceRequest,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<(PresenceReply, Option<VerifiedProof>)> {
        let registry = Arc::clone(&self.registry);
        tokio::spawn(
            async move { handle_daemon_request_with_proof(Some(&registry), req, cancel).await },
        )
    }

    async fn watch(&self) -> Box<dyn ModuleWatch> {
        self.registry
            .watch_opts(self.phone, Some(1), WatchOptions::default())
            .await
            .unwrap()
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

/// A settled request replies before its audit row is written. Wait for the
/// rows of every request that has replied; none may still be open.
async fn audits_written(registry: &PresenceRegistry) {
    registry.tasks.close();
    tokio::time::timeout(WAIT, registry.tasks.wait())
        .await
        .expect("a presence request never finished");
    registry.tasks.reopen();
}

pub(crate) fn unsigned(notice: &Value) -> Value {
    json!({"request_id": notice["request_id"], "answer": "decline"})
}

pub(crate) fn statement_from_notice(notice: &Value, answer: Answer) -> String {
    let (purpose, digest) = match notice["scope"].as_str() {
        Some("any") => (Purpose::Review(ReviewScope::Any), &notice["review_digest"]),
        Some("device") => (
            Purpose::Review(ReviewScope::Device),
            &notice["review_digest"],
        ),
        _ if notice["any_device"] == true => (Purpose::AnyDevice, &notice["summary_sha256"]),
        _ => (Purpose::Device, &notice["summary_sha256"]),
    };
    let binding = Binding {
        purpose,
        computer: notice["computer"].as_str().unwrap(),
        device_fingerprint: notice["device_fingerprint"].as_str().unwrap(),
        expires_at_ms: notice["expires_at_ms"].as_u64().unwrap(),
        pairing_id: notice["pairing_id"].as_str().unwrap(),
        request_id: notice["request_id"].as_str().unwrap(),
        digest: digest.as_str().unwrap(),
    };
    String::from_utf8(binding.asked().statement(answer)).expect("canonical JSON is UTF-8")
}

pub(crate) fn signed(notice: &Value, answer: Answer, key: &SigningKey) -> Value {
    let statement = statement_from_notice(notice, answer);
    let signature: Signature = key.sign(statement.as_bytes());
    json!({"request_id": notice["request_id"], "statement": statement, "signature": STANDARD.encode(signature.to_der())})
}

fn assert_presence_proof(proof: Option<&VerifiedProof>, params: &Value, key: &[u8]) {
    let proof = proof.unwrap();
    assert_eq!(
        proof.statement,
        params["statement"].as_str().unwrap().as_bytes()
    );
    assert_eq!(
        proof.signature,
        STANDARD
            .decode(params["signature"].as_str().unwrap())
            .unwrap()
    );
    assert_eq!(proof.key_sha256, <[u8; 32]>::from(Sha256::digest(key)));
}

pub(crate) async fn desktop_app_presence_cases() -> Value {
    let f = Fixture::new();
    let app = f.phone;
    f.proof.store(false, Ordering::Release);
    let request = |id| f.start(f.req(id), CancellationToken::new());
    assert_eq!(reply(request(10)).await, unavailable("not_release_proven"));

    let confirmer = prepare_app(&f, f.phone);
    let mut watch = f.watch().await;
    assert_eq!(reply(request(11)).await, unavailable("no_key"));
    let point = f.key.verifying_key().to_encoded_point(false);
    vouch_app(&f, f.phone, confirmer, point.as_bytes());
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

#[tokio::test]
async fn own_app_key_cannot_answer_verify_its_you_or_reviews() {
    use fed_core::approval_key::OwnAppOutcome;
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    rusqlite::Connection::open(g.f.root.join("store.db")).unwrap().execute(
        "UPDATE roster SET peer_machine_id = '11223344556677889900112233445566' WHERE peer_pubkey_hex = ?1",
        [g.confirmer.to_hex()],
    ).unwrap();
    let key = crate::approval_public_key::ApprovalKey::parse(
        g.app_key.verifying_key().to_encoded_point(false).as_bytes(),
    )
    .unwrap();
    assert_eq!(
        g.f.registry
            .store
            .own_app_key_receive(g.confirmer, 1, Ok(Some(&key)), || true)
            .unwrap(),
        Some(OwnAppOutcome::Kept)
    );
    let request = |id| {
        PresenceRequest::new(
            format!("{id:032x}"),
            g.app.fingerprint(),
            "Confirm this action".into(),
            "example-module".into(),
            REVIEW_TEST_EXPIRES,
        )
    };
    let review = |id| review_request(id, Some(g.app.fingerprint()), None);
    assert_eq!(
        reply(g.f.start(request(901), CancellationToken::new())).await,
        unavailable("no_key")
    );
    assert_eq!(
        join_review(start_review(&g, review(902), CancellationToken::new())).await["reason"],
        "no_key"
    );

    g.vouch_p256();
    let mut watch = review_watch(&g, g.app, REVIEW_TEST_CAP).await;
    let task = g.f.start(request(903), CancellationToken::new());
    let shown = notice(&mut *watch).await;
    assert_eq!(
        g.f.answer_as(g.app, Some(2), signed(&shown, Answer::Approve, &g.app_key))
            .await,
        json!({})
    );
    assert_eq!(reply(task).await.outcome, PresenceOutcome::Verified);
    assert_eq!(notice(&mut *watch).await["ended"], "answered");
    let task = start_review(&g, review(904), CancellationToken::new());
    let shown = notice(&mut *watch).await;
    assert_eq!(
        g.f.answer_as(g.app, Some(2), signed(&shown, Answer::Approve, &g.app_key))
            .await,
        json!({})
    );
    assert_eq!(join_review(task).await["outcome"], "verified");
}

fn prepare_app(f: &Fixture, app: PublicKey) -> PublicKey {
    let app_hex = app.to_hex();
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

fn vouch_app(f: &Fixture, app: PublicKey, confirmer: PublicKey, bytes: &[u8]) {
    let key = crate::approval_public_key::ApprovalKey::parse(bytes).unwrap();
    assert!(matches!(
        f.registry
            .store
            .approval_key_vouch(confirmer, 1, [1; 16], *app.as_bytes(), Some(&key), || true)
            .unwrap(),
        Some(fed_core::approval_key::Outcome::Stored { .. })
    ));
}

/// A computer that may add apps here, and nothing else, adds a phone. It also vouches for
/// the approval key of an app that was paired by code. Then it introduces a computer. The
/// two devices must not say yes to that: not at once, not with a later connection, and no
/// alert may go to them.
#[tokio::test]
async fn an_introducers_own_devices_are_not_asked_about_its_introduction() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    g.vouch_p256();
    let phone = PublicKey::from_hex(&"05".repeat(32)).unwrap();
    g.f.pair(phone);
    g.f.record_phone_release_proof(phone);
    g.f.register_phone(phone, 3, &g.f.key);
    let db = rusqlite::Connection::open(g.f.root.join("store.db")).unwrap();
    db.execute(
        "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
         VALUES (?1, 3, ?2, 0)",
        [phone.to_hex(), g.confirmer.to_hex()],
    )
    .unwrap();
    drop(db);
    let watch_phone = async || {
        let watch = g.f.registry.watch_opts(phone, Some(3), any_options(true));
        watch.await.unwrap()
    };
    // It wants to be asked, so it would get an alert while it isn't connected.
    drop(watch_phone().await);
    let mut app = g.watch(g.app, true).await;
    let mut own = g.watch(g.f.phone, true).await;
    let question = g.daemon_request(1, ANY_NAME).summary;

    let asked = g.f.registry.introduction_asked(&question, g.confirmer);
    let cancel = CancellationToken::new();
    let mut hold = g.start(1, cancel.clone());
    any_notice(&mut hold, &mut *own).await;
    no_presence_notice(&mut *app).await;
    calls.no_more().await;
    let mut late = watch_phone().await;
    no_presence_notice(&mut *late).await;
    cancel.cancel();
    assert_eq!(any_reply(hold).await.reply, unavailable("withdrawn"));
    // The same if the request names one of them.
    let mut direct = g.f.req(2);
    direct.device = g.app.fingerprint();
    let direct = g.f.start(direct, CancellationToken::new());
    assert_eq!(reply(direct).await, unavailable("not_connected"));
    // With nobody else, there is no device to ask.
    drop(own);
    g.f.registry.remove_key(g.f.phone, 1).await.unwrap();
    let nobody = g.start(3, CancellationToken::new());
    assert_eq!(any_reply(nobody).await.reply, unavailable("not_connected"));

    // Another question, and the same one once the introduction's has ended.
    drop(asked);
    let cancel = CancellationToken::new();
    let mut hold = g.start(4, cancel.clone());
    any_notice(&mut hold, &mut *app).await;
    any_notice(&mut hold, &mut *late).await;
    cancel.cancel();
    any_reply(hold).await;
    assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
    let _other =
        g.f.registry
            .introduction_asked("Pair another one?", g.confirmer);
    let cancel = CancellationToken::new();
    let mut hold = g.start(5, cancel.clone());
    any_notice(&mut hold, &mut *app).await;
    cancel.cancel();
    any_reply(hold).await;
}

/// A confirmation for one device, for any device and with a review: each needs
/// the first key, which asks the person. A signature by the device's second key
/// is refused, and the request stays open for a proper answer.
#[tokio::test]
async fn the_second_key_confirms_nothing() {
    use crate::tap_key::fixture::{signed as second_key, signing_key};
    const TAP: u8 = 0x71;
    let refused = |reply: Value| {
        assert_eq!(reply["code"], "fed_presence_bad_statement");
        assert_eq!(reply["detail"]["reason"], "signature");
    };

    let f = Fixture::new();
    f.register(&f.key);
    let store = &f.registry.store;
    let registered = store.tap_key_register(f.phone, 1, &second_key(0x5a, TAP), None, || 1);
    assert!(matches!(
        registered,
        Ok(crate::store::TapKeyRegistration::Stored { .. })
    ));
    let mut watch = f.watch().await;
    let active = f.start(f.req(1), CancellationToken::new());
    let shown = notice(&mut *watch).await;
    refused(
        f.answer(signed(&shown, Answer::Approve, &signing_key(TAP)))
            .await,
    );
    assert_eq!(
        f.answer(signed(&shown, Answer::Approve, &f.key)).await,
        json!({})
    );
    assert_eq!(reply(active).await.outcome, PresenceOutcome::Verified);

    // The other kinds of request are checked against the same stored key.
    let device = store.presence_device(f.phone, 1).unwrap().unwrap();
    let digest = "ab".repeat(32);
    let request_id = "cd".repeat(16);
    for purpose in [
        Purpose::Device,
        Purpose::AnyDevice,
        Purpose::Review(ReviewScope::Any),
        Purpose::Review(ReviewScope::Device),
    ] {
        let binding = Binding {
            purpose,
            computer: COMPUTER,
            device_fingerprint: &f.phone.fingerprint(),
            expires_at_ms: 5,
            pairing_id: "pairing:1",
            request_id: &request_id,
            digest: &digest,
        };
        let statement = binding.asked().statement(Answer::Approve);
        let verdict = |signer| {
            let signature = crate::tap_key::fixture::sign(signer, &statement);
            crate::presence_statement::verify(
                &statement,
                Some(&signature),
                device.key.as_ref(),
                &binding,
            )
            .map_err(|check| format!("{check:?}"))
        };
        assert!(matches!(verdict(0x5a), Ok(Answer::Approve)));
        assert_eq!(verdict(TAP).err().as_deref(), Some("Signature"));

        let signature = crate::tap_key::fixture::sign(0x5a, &statement);
        let malformed = &statement[..statement.len() - 1];
        let verify =
            |bytes, key| crate::presence_statement::verify(bytes, Some(&signature), key, &binding);
        assert_eq!(verify(malformed, device.key.as_ref()), Err(Check::Members));
        assert_eq!(verify(malformed, None), Err(Check::Signature));
        assert_eq!(verify(&statement, None), Err(Check::Signature));
    }
}

pub(crate) async fn desktop_rsa_presence_cases() -> Value {
    use crate::approval_public_key::fixture as rsa;

    let f = Fixture::new();
    f.proof.store(false, Ordering::Release);
    let confirmer = prepare_app(&f, f.phone);
    vouch_app(&f, f.phone, confirmer, rsa::SPKI);
    let mut watch = f.watch().await;
    let start = |id| f.start_with_proof(f.req(id), CancellationToken::new());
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
    let (reply, proof) = tokio::time::timeout(WAIT, active).await.unwrap().unwrap();
    assert_eq!(reply.outcome, PresenceOutcome::Verified);
    assert_presence_proof(proof.as_ref(), &answer, rsa::SPKI);
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id": shown["request_id"], "ended": "answered"})
    );

    let point = f.key.verifying_key().to_encoded_point(false);
    vouch_app(&f, f.phone, confirmer, point.as_bytes());
    let active = start(14);
    let second = notice(&mut *watch).await;
    let statement = statement_from_notice(&second, Answer::Approve);
    let rsa_signature = rsa::sign(statement.as_bytes(), false);
    assert_refused(&f.answer(json!({"request_id": second["request_id"], "statement": statement, "signature": STANDARD.encode(rsa_signature)})).await);
    let answer_p256 = signed(&second, Answer::Approve, &f.key);
    assert_eq!(f.answer(answer_p256.clone()).await, json!({}));
    let (reply, proof) = tokio::time::timeout(WAIT, active).await.unwrap().unwrap();
    assert_eq!(reply.outcome, PresenceOutcome::Verified);
    assert_presence_proof(proof.as_ref(), &answer_p256, point.as_bytes());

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
        include_str!("../../fed-module/tests/fixtures/presence-request-v1/unavailable.json"),
    );

    for (id, approve, sample) in [
        (
            2,
            true,
            include_str!("../../fed-module/tests/fixtures/presence-request-v1/verified.json"),
        ),
        (
            3,
            false,
            include_str!("../../fed-module/tests/fixtures/presence-request-v1/declined.json"),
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

const ANY_NAME: &str = "Hosted\u{200b} Computer";

#[test]
fn presence_any_watch_opt_in_is_exact() {
    for (body, opt_in) in [
        (b"{}".as_slice(), false),
        (b"", false),
        (b"null", false),
        (b"[]", false),
        (br#"{"any_device":false}"#, false),
        (br#"{"any_device":"true"}"#, false),
        (br#"{"extra":true}"#, false),
        (br#"{"any_device":true,"extra":true}"#, false),
        (br#"{"any_device":true}"#, true),
    ] {
        let request = crate::subscription::module_request(WATCH, body).unwrap();
        let call: Value = serde_json::from_slice(&request).unwrap();
        assert_eq!(
            watch_params(&call["params"], 131_072, false, false, false).any_device,
            opt_in,
            "{body:?}"
        );
    }
}

struct AnyFixture {
    f: Fixture,
    app: PublicKey,
    confirmer: PublicKey,
    app_key: SigningKey,
}

fn any_options(any_device: bool) -> WatchOptions {
    WatchOptions {
        any_device,
        ..WatchOptions::default()
    }
}

const REVIEW_TEST_CAP: u64 = 131_072;
const REVIEW_TEST_NOW: u64 = 1_796_687_700_000;
const REVIEW_TEST_EXPIRES: u64 = REVIEW_TEST_NOW + 290_000;

#[test]
fn presence_review_watch_opt_in_is_independent_when_advertised() {
    for (params, any_device) in [
        (json!({"reviews":true}), false),
        (json!({"reviews":true,"any_device":true}), true),
    ] {
        let disabled = parse_watch_params(&params, REVIEW_TEST_CAP, false, false, false, false);
        assert!(!disabled.any_device);
        assert_eq!(disabled.review_cap, None);
        let enabled = watch_params(&params, REVIEW_TEST_CAP, false, false, false);
        assert_eq!(enabled.any_device, any_device);
        assert_eq!(enabled.review_cap, Some(REVIEW_TEST_CAP));
    }
    for params in [
        json!({"reviews":false}),
        json!({"reviews":"true"}),
        json!({"reviews":true,"extra":true}),
    ] {
        assert_eq!(
            watch_params(&params, REVIEW_TEST_CAP, false, false, false).review_cap,
            None
        );
    }
}

fn review_request(
    id: u64,
    device: Option<String>,
    canonical_len: Option<usize>,
) -> PresenceReviewRequest {
    let mut doc = CanonicalReview {
        format: "operator-review-canonical/v1".into(),
        computer_name: "Example Computer".into(),
        asked_by: "Example Module".into(),
        opened_by: if device.is_some() {
            "Example Device"
        } else {
            "Example App"
        }
        .into(),
        request_id: format!("{id:032x}"),
        expires_at_ms: REVIEW_TEST_EXPIRES,
        summary: "Enable example settings".into(),
        review: ReviewBody {
            format: "operator-review/v1".into(),
            title: "Enable example settings".into(),
            sections: vec![ReviewSection {
                heading: "Example settings".into(),
                entries: vec![ReviewEntry {
                    label: "Sample setting".into(),
                    detail: Some("Example only".into()),
                }],
            }],
        },
    };
    if let Some(target_len) = canonical_len {
        let placeholder = ReviewEntry {
            label: "Section item".into(),
            detail: Some(String::new()),
        };
        let overhead = serde_jcs::to_vec(&placeholder).unwrap().len() + 1;
        let base_len = serde_jcs::to_vec(&doc).unwrap().len();
        let entries = (target_len - base_len).div_ceil(overhead + 1024);
        let mut detail_bytes = target_len - base_len - entries * overhead;
        for index in 0..entries {
            let len = detail_bytes.div_ceil(entries - index);
            assert!((1..=1024).contains(&len));
            doc.review.sections[0].entries.push(ReviewEntry {
                label: placeholder.label.clone(),
                detail: Some("x".repeat(len)),
            });
            detail_bytes -= len;
        }
        assert_eq!(detail_bytes, 0);
    }
    let bytes = serde_jcs::to_vec(&doc).unwrap();
    assert_eq!(bytes.len(), canonical_len.unwrap_or(bytes.len()));
    let review = URL_SAFE_NO_PAD.encode(&bytes);
    let digest = hex::encode(Sha256::digest(bytes));
    match device {
        Some(device) => PresenceReviewRequest::Device(
            PresenceRequest::new(
                doc.request_id,
                device,
                doc.summary,
                doc.asked_by,
                doc.expires_at_ms,
            )
            .with_review(review, digest, doc.computer_name, doc.opened_by),
        ),
        None => PresenceReviewRequest::AnyDevice(
            AnyDevicePresenceRequest::new(
                doc.request_id,
                doc.computer_name,
                doc.summary,
                doc.asked_by,
                doc.expires_at_ms,
            )
            .with_review(review, digest, doc.opened_by),
        ),
    }
}

async fn review_watch(g: &AnyFixture, peer: PublicKey, cap: u64) -> Box<dyn ModuleWatch> {
    g.f.registry
        .watch_opts(
            peer,
            Some(if peer == g.app { 2 } else { 1 }),
            watch_params(&json!({"reviews":true}), cap, false, false, false),
        )
        .await
        .unwrap()
}

type ReviewTask = tokio::task::JoinHandle<(PresenceReviewAnswer, Option<VerifiedProof>)>;

fn start_review(
    g: &AnyFixture,
    req: PresenceReviewRequest,
    cancel: CancellationToken,
) -> ReviewTask {
    let registry = Arc::clone(&g.f.registry);
    let body = review_wire_request(&req);
    let request_id = body["request_id"].as_str().unwrap().to_owned();
    let digest = body["review_digest"].as_str().unwrap().to_owned();
    tokio::spawn(async move {
        let (outcome, proof) =
            handle_daemon_request_review_with_proof(Some(&registry), req, cancel).await;
        (
            PresenceReviewAnswer::new(request_id, digest, outcome),
            proof,
        )
    })
}

async fn join_review(task: ReviewTask) -> Value {
    join_review_with_proof(task).await.0
}

async fn join_review_with_proof(task: ReviewTask) -> (Value, Option<VerifiedProof>) {
    let (reply, proof) = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    (serde_json::to_value(reply).unwrap(), proof)
}

async fn wait_for_review_count(g: &AnyFixture, count: usize) {
    tokio::time::timeout(WAIT, async {
        while g.f.registry.state.lock().unwrap().pending.len() != count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

fn review_wire_request(request: &PresenceReviewRequest) -> Value {
    match request {
        PresenceReviewRequest::Device(req) => serde_json::to_value(req).unwrap(),
        PresenceReviewRequest::AnyDevice(req) => serde_json::to_value(req).unwrap(),
        _ => panic!("unknown presence review scope"),
    }
}

fn review_refusal_request(request: &PresenceReviewRequest) -> Value {
    let mut body = review_wire_request(request);
    // The device vectors record the daemon's request fields without its op.
    body.as_object_mut().unwrap().remove("op");
    body
}

fn sdk_review_valid(request: PresenceReviewRequest) -> bool {
    let req = Request::from_review(request).unwrap();
    req.review().is_some_and(|data| data.valid(req.fields()))
}

#[test]
fn presence_review_accepts_subc_canonical_samples_byte_for_byte() {
    // The operator-review-v1-v1.0 samples from the subconscious daemon.
    // Replay admission bytes, not the hand-recorded post-admission exchanges.
    let fixture = include_bytes!("../../fed-module/tests/fixtures/operator-review-v1-v1.0.json");
    assert_eq!(
        hex::encode(Sha256::digest(fixture)),
        "481a1ba622ddb8a056691e6a09020b8630263ac069b83affd895327d9212f8c3"
    );
    let vectors: Value = serde_json::from_slice(fixture).unwrap();
    let (mut accepted, mut oversized) = (0, 0);
    for sample in vectors["samples"].as_array().unwrap() {
        for case in sample["cases"].as_array().unwrap() {
            let steps = case["steps"].as_array().unwrap();
            let Some(canonicalize) = steps.iter().find(|step| step["kind"] == "canonicalize")
            else {
                continue;
            };
            let label = format!("#{} {}", sample["number"], case["name"]);
            let module_request = &steps
                .iter()
                .find(|step| {
                    step["direction"] == "to_daemon" && step["body"]["op"] == "operator.confirm"
                })
                .expect("module request to freeze")["body"];
            let mut frozen = canonicalize["fields"].clone();
            frozen["format"] = "operator-review-canonical/v1".into();
            frozen["summary"] = module_request["summary"].clone();
            frozen["review"] = module_request["review"].clone();
            let bytes = serde_jcs::to_vec(&frozen).unwrap();
            assert_eq!(
                Some(bytes.len() as u64),
                canonicalize["canonical_bytes"].as_u64(),
                "{label}"
            );
            let digest = hex::encode(Sha256::digest(&bytes));

            let (review, review_digest, expected_valid) =
                if let Some(recorded) = canonicalize["canonical"].as_str() {
                    let expected = URL_SAFE_NO_PAD.decode(recorded).unwrap();
                    assert_eq!(
                        bytes.len(),
                        expected.len(),
                        "{label}: canonical length differs"
                    );
                    let first_difference = bytes.iter().zip(&expected).position(|(a, b)| a != b);
                    assert_eq!(
                        first_difference, None,
                        "{label}: canonical byte differs at offset"
                    );
                    assert_eq!(
                        canonicalize["review_digest"], digest,
                        "{label}: digest differs"
                    );
                    accepted += 1;
                    (
                        recorded.to_owned(),
                        canonicalize["review_digest"].as_str().unwrap().to_owned(),
                        true,
                    )
                } else {
                    // The oversized sample records only the byte count. Build a
                    // well-formed transport value and digest to test the size check.
                    assert_eq!(bytes.len(), MAX_REVIEW_BYTES + 1, "{label}");
                    assert!(canonicalize.get("review_digest").is_none(), "{label}");
                    oversized += 1;
                    (URL_SAFE_NO_PAD.encode(&bytes), digest, false)
                };
            let field = |name: &str| frozen[name].as_str().unwrap().to_owned();
            let request = AnyDevicePresenceRequest::new(
                field("request_id"),
                field("computer_name"),
                field("summary"),
                field("asked_by"),
                frozen["expires_at_ms"].as_u64().unwrap(),
            )
            .with_review(review, review_digest, field("opened_by"));
            assert_eq!(
                sdk_review_valid(PresenceReviewRequest::AnyDevice(request)),
                expected_valid,
                "{label}: review admission"
            );
            eprintln!(
                "{label}: {} bytes, {}",
                bytes.len(),
                if expected_valid {
                    "accepted, byte-exact"
                } else {
                    "refused as expected"
                }
            );
        }
    }
    assert_eq!((accepted, oversized), (16, 2));
}

#[test]
fn presence_review_requires_canonical_bytes_and_matching_header() {
    let request = || match review_request(1, None, None) {
        PresenceReviewRequest::AnyDevice(req) => req,
        _ => unreachable!(),
    };
    let valid = |req| sdk_review_valid(PresenceReviewRequest::AnyDevice(req));
    assert!(valid(request()));
    let mut invalid = [
        request(),
        request(),
        request(),
        request(),
        request(),
        request(),
    ];
    invalid[0].computer_name.push('!');
    invalid[1].asked_by.push('!');
    invalid[2].opened_by.as_mut().unwrap().push('!');
    invalid[3].request_id = "a".repeat(32);
    invalid[4].expires_at_ms += 1;
    invalid[5].summary.push('!');
    for request in invalid {
        assert!(!valid(request));
    }
    let over_limit = review_request(1, None, Some(MAX_REVIEW_BYTES + 1));
    assert!(!sdk_review_valid(over_limit));
    let mut noncanonical = request();
    let mut bytes = URL_SAFE_NO_PAD
        .decode(noncanonical.review.as_deref().unwrap())
        .unwrap();
    bytes.push(b' ');
    noncanonical.review = Some(URL_SAFE_NO_PAD.encode(&bytes));
    noncanonical.review_digest = Some(hex::encode(Sha256::digest(bytes)));
    assert!(!valid(noncanonical));
    let mut upper = request();
    upper.review_digest.as_mut().unwrap().make_ascii_uppercase();
    assert!(!valid(upper));
}

/// A command reads this beside the running service, before it shows a code.
#[tokio::test]
async fn a_command_can_read_whether_a_paired_device_could_approve() {
    let g = AnyFixture::new();
    let path = g.f.root.join("store.db");
    let can_approve = || crate::store::presence_cli_device_can_approve(&path).unwrap();
    assert!(!can_approve(), "a key alone doesn't take shared questions");
    drop(g.watch(g.f.phone, false).await);
    assert!(!can_approve(), "this watch only takes the phone's own");
    drop(g.watch(g.f.phone, true).await);
    assert!(can_approve());
    g.f.pair(g.f.phone);
    assert!(!can_approve(), "a new pairing has to say so again");
    assert!(crate::store::presence_cli_device_can_approve(&g.f.root.join("none.db")).is_err());
}

#[tokio::test]
async fn presence_review_holds_on_remembered_cap_and_rechecks_live_cap() {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let phone = g.f.phone;
    let remembered = || {
        g.f.registry
            .store
            .presence_candidates(Some(phone))
            .unwrap()
            .into_iter()
            .find(|c| c.peer == phone)
            .unwrap()
    };
    drop(review_watch(&g, phone, REVIEW_TEST_CAP).await);
    assert_eq!(remembered().review_cap, Some(REVIEW_TEST_CAP));
    assert!(!remembered().opted_in);

    let cancel = CancellationToken::new();
    let held = start_review(&g, review_request(11, None, Some(4096)), cancel.clone());
    wait_for_review_count(&g, 1).await;
    let mut too_small = review_watch(&g, phone, 4096).await;
    assert_eq!(remembered().review_cap, Some(4096));
    no_presence_notice(&mut *too_small).await;

    let new_hold = start_review(&g, review_request(12, None, Some(4096)), cancel.clone());
    assert_eq!(join_review(new_hold).await["reason"], "review_unsupported");
    assert!(!held.is_finished());

    let mut fits = review_watch(&g, phone, REVIEW_TEST_CAP).await;
    let replay = notice(&mut *fits).await;
    assert_eq!(replay["request_id"], format!("{:032x}", 11));
    assert_eq!(g.f.answer(unsigned(&replay)).await, json!({}));
    assert_eq!(join_review(held).await["outcome"], "declined");
    assert_eq!(notice(&mut *fits).await["ended"], "answered");
    no_presence_notice(&mut *too_small).await;

    drop(fits);
    drop(too_small);
    drop(g.watch(phone, false).await);
    assert_eq!(remembered().review_cap, None);
    let cleared = start_review(&g, review_request(13, None, None), cancel.clone());
    assert_eq!(join_review(cleared).await["reason"], "not_connected");

    let mut plain = g.watch(phone, true).await;
    let unshown = start_review(&g, review_request(14, None, None), cancel);
    assert_eq!(join_review(unshown).await["reason"], "review_unsupported");
    no_presence_notice(&mut *plain).await;
}

#[tokio::test]
async fn presence_review_full_maximum_replay_fits_the_relay_queue() {
    full_review_replay(json!({"reviews": true}), 0).await;
}

#[tokio::test]
async fn presence_marks_full_maximum_replay_and_its_mark_fit_the_relay_queue() {
    full_review_replay(json!({"reviews": true, "marks": true}), 1).await;
}

#[tokio::test]
async fn presence_results_full_maximum_replay_fits_the_relay_queue() {
    full_review_replay(json!({"reviews": true, "marks": true, "results": true}), 1).await;
}

async fn full_review_replay(params: Value, marks: usize) {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let plain = g.watch(g.f.phone, false).await;
    assert_eq!(
        plain.relay_queue_bytes(),
        crate::subscription::RELAY_QUEUE_BYTES
    );
    drop(plain);
    let cancel = CancellationToken::new();
    let mut tasks = Vec::new();
    let mut watch = review_watch(&g, g.f.phone, REVIEW_TEST_CAP).await;
    let verdicts = if params.get("results").is_some() {
        super::results::MAX_KEPT_ANSWERS
    } else {
        0
    };
    // Each verdict as long as it can be: six causes with the longest code fit.
    let causes = vec![json!({"module":"subc","group":"permission","code":"x".repeat(64)}); 6];
    for id in 101..101 + verdicts as u64 {
        let task = start_review(&g, review_request(id, None, None), cancel.clone());
        let shown = notice(&mut *watch).await;
        let answer = signed(&shown, Answer::Approve, &g.f.key);
        assert_eq!(g.f.answer(answer).await, json!({}));
        assert_eq!(join_review(task).await["outcome"], "verified");
        notice(&mut *watch).await;
        let result = json!({"op": "presence.result", "request_id": shown["request_id"],
            "device": g.f.phone.fingerprint(), "counted": false, "causes": causes});
        let result = serde_json::from_value(result).unwrap();
        g.f.registry.relay_result(result).await;
    }
    for id in 1..=MAX_PENDING {
        tasks.push(start_review(
            &g,
            review_request(
                id as u64,
                Some(g.f.phone.fingerprint()),
                Some(MAX_REVIEW_BYTES),
            ),
            cancel.clone(),
        ));
        assert_eq!(notice(&mut *watch).await["scope"], "device");
    }
    drop(watch);
    for id in MAX_PENDING + 1..=MAX_REPLAY_NOTICES {
        tasks.push(start_review(
            &g,
            review_request(id as u64, None, Some(MAX_REVIEW_BYTES)),
            cancel.clone(),
        ));
    }
    wait_for_review_count(&g, MAX_REPLAY_NOTICES).await;
    let mut replay = marks_watch(&g, params).await;
    let mut notices = Vec::new();
    let mut ids = HashSet::new();
    for _ in 0..MAX_REPLAY_NOTICES {
        let bytes = tokio::time::timeout(WAIT, replay.next())
            .await
            .unwrap()
            .unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            doc["review"].as_str().unwrap().len(),
            MAX_ENCODED_REVIEW_BYTES
        );
        assert!(ids.insert(doc["request_id"].as_str().unwrap().to_owned()));
        notices.push(bytes);
    }
    for _ in 0..verdicts {
        let bytes = tokio::time::timeout(WAIT, replay.next()).await.unwrap();
        let shown: Value = serde_json::from_slice(bytes.as_ref().unwrap()).unwrap();
        assert_eq!(shown["result"]["causes"], json!(causes));
        notices.extend(bytes);
    }
    for _ in 0..marks {
        let bytes = tokio::time::timeout(WAIT, replay.next()).await.unwrap();
        assert_eq!(bytes.as_deref(), Some(REPLAYED_MARK));
        notices.extend(bytes);
    }
    crate::subscription::assert_presence_replay_queues(&*replay, notices);
    cancel.cancel();
    for task in tasks {
        assert_eq!(join_review(task).await["reason"], "withdrawn");
    }
}

#[tokio::test]
async fn presence_review_device_vectors_match_production() {
    use std::sync::atomic::AtomicU64;
    static NOW: AtomicU64 = AtomicU64::new(REVIEW_TEST_NOW);
    let mut g = AnyFixture::new();
    g.vouch_p256();
    g.f.configure(|registry| {
        registry.now_ms = || NOW.load(Ordering::Relaxed);
        registry.request_ref_key = [0x6a; 32];
    });

    let phone = g.f.phone;
    let mut app_watch = review_watch(&g, g.app, REVIEW_TEST_CAP).await;
    let mut phone_watch = review_watch(&g, phone, REVIEW_TEST_CAP).await;
    let cancel = CancellationToken::new();
    let answer_case =
        |params, reply| json!({"request":{"method": ANSWER, "params":params},"reply":reply});

    let first_cancel = CancellationToken::new();
    let task = start_review(&g, review_request(1, None, None), first_cancel.clone());
    let any = notice(&mut *phone_watch).await;
    let any_other = notice(&mut *app_watch).await;
    assert_eq!(any["scope"], "any");
    assert_eq!(any["any_device"], true);
    assert_eq!(any["remaining_ms"], 290_000);
    assert!(any.get("summary_sha256").is_none());
    assert_eq!(any_other["review"], any["review"]);
    drop(phone_watch);
    NOW.store(REVIEW_TEST_NOW + 12_345, Ordering::Relaxed);
    let mut phone_watch = review_watch(&g, phone, REVIEW_TEST_CAP).await;
    let replay = notice(&mut *phone_watch).await;
    let mut expected = any.clone();
    expected["remaining_ms"] = 277_655.into();
    assert_eq!(replay, expected);

    let mut old_notice = any.clone();
    old_notice.as_object_mut().unwrap().remove("scope");
    old_notice["summary_sha256"] = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(any["summary"].as_str().unwrap()))
    )
    .into();
    let old_on_review = signed(&old_notice, Answer::Approve, &g.f.key);
    let wrong = g.f.answer(old_on_review.clone()).await;
    assert_eq!(wrong["code"], BAD_STATEMENT);
    assert_eq!(wrong["detail"]["reason"], "members");
    for (field, wrong_value) in [
        ("scope", json!("device")),
        ("review_digest", json!("0".repeat(64))),
    ] {
        let mut wrong_notice = any.clone();
        wrong_notice[field] = wrong_value;
        let response =
            g.f.answer(signed(&wrong_notice, Answer::Approve, &g.f.key))
                .await;
        assert_eq!(response["code"], BAD_STATEMENT);
        assert_eq!(response["detail"]["reason"], "value");
    }
    let approved = signed(&replay, Answer::Approve, &g.f.key);
    let approved_ack = g.f.answer(approved.clone()).await;
    assert_eq!(approved_ack, json!({}));
    first_cancel.cancel();
    assert_eq!(g.f.answer(approved.clone()).await, json!({}));
    NOW.store(REVIEW_TEST_EXPIRES, Ordering::Relaxed);
    assert_eq!(g.f.answer(approved.clone()).await["code"], EXPIRED);
    let any_winner_end = notice(&mut *phone_watch).await;
    let any_other_end = notice(&mut *app_watch).await;
    assert_eq!(any_winner_end["ended"], "answered");
    assert_eq!(any_other_end["ended"], "withdrawn");
    let (any_daemon_reply, proof) = join_review_with_proof(task).await;
    let phone_key = g.f.key.verifying_key().to_encoded_point(false);
    assert_presence_proof(proof.as_ref(), &approved, phone_key.as_bytes());
    NOW.store(REVIEW_TEST_NOW + 12_345, Ordering::Relaxed);
    assert_eq!(
        any_daemon_reply,
        json!({"op":"presence.review_answer", "outcome":"verified", "device":phone.fingerprint(), "request_id":any["request_id"], "review_digest":any["review_digest"]})
    );

    let mut decision_cases = Vec::new();
    for (id, scope, decision, outcome) in [
        (2, ReviewScope::Any, Answer::Decline, "declined"),
        (3, ReviewScope::Device, Answer::Approve, "verified"),
        (4, ReviewScope::Device, Answer::Decline, "declined"),
    ] {
        let device = (scope == ReviewScope::Device).then(|| phone.fingerprint());
        let task = start_review(&g, review_request(id, device, None), cancel.clone());
        let shown = notice(&mut *phone_watch).await;
        assert_eq!(shown["scope"], json!(scope));
        let params = signed(&shown, decision, &g.f.key);
        let ack = g.f.answer(params.clone()).await;
        assert_eq!(ack, json!({}));
        let end = notice(&mut *phone_watch).await;
        if scope == ReviewScope::Any {
            assert_eq!(
                notice(&mut *app_watch).await["request_id"],
                shown["request_id"]
            );
            assert_eq!(notice(&mut *app_watch).await["ended"], "withdrawn");
        } else {
            assert!(shown.get("any_device").is_none());
            assert!(shown.get("request_ref").is_none());
            no_presence_notice(&mut *app_watch).await;
        }
        let (reply, proof) = join_review_with_proof(task).await;
        if decision == Answer::Approve {
            assert_presence_proof(proof.as_ref(), &params, phone_key.as_bytes());
        } else {
            assert!(proof.is_none());
        }
        assert_eq!(reply["outcome"], outcome);
        assert_eq!(reply["device"], phone.fingerprint());
        decision_cases.push(json!({"notice":shown, "ended":end, "answer":answer_case(params, ack), "daemon_reply":reply}));
    }

    let task = start_review(
        &g,
        review_request(5, Some(phone.fingerprint()), None),
        cancel.clone(),
    );
    let shown = notice(&mut *phone_watch).await;
    let params = unsigned(&shown);
    assert_eq!(
        g.f.answer_as(g.app, Some(2), params.clone()).await["code"],
        UNKNOWN
    );
    assert_eq!(
        g.f.answer_as(phone, Some(2), params.clone()).await["code"],
        UNKNOWN
    );
    assert_eq!(
        g.f.answer(json!({"request_id":shown["request_id"], "answer":"approve"}))
            .await["code"],
        BAD_STATEMENT
    );
    let ack = g.f.answer(params.clone()).await;
    assert_eq!(ack, json!({}));
    let unsigned_end = notice(&mut *phone_watch).await;
    let (unsigned_reply, proof) = join_review_with_proof(task).await;
    assert!(proof.is_none());
    assert_eq!(unsigned_reply["outcome"], "declined");

    let mut malformed_cases = Vec::new();
    for (id, reason) in [(6, "digest_mismatch"), (7, "header_mismatch")] {
        let PresenceReviewRequest::AnyDevice(mut req) = review_request(id, None, None) else {
            unreachable!();
        };
        if id == 6 {
            req.review_digest = Some("0".repeat(64));
        } else {
            req.opened_by = Some("Different Example App".into());
        }
        let req = PresenceReviewRequest::AnyDevice(req);
        let request = review_refusal_request(&req);
        let reply = join_review(start_review(&g, req, cancel.clone())).await;
        assert_eq!(reply["reason"], "bad_request");
        no_presence_notice(&mut *phone_watch).await;
        no_presence_notice(&mut *app_watch).await;
        malformed_cases
            .push(json!({"case":reason,"request":request,"watch_notices":[],"daemon_reply":reply}));
    }

    let mut legacy_watch = g.watch(phone, true).await;
    // Both request types share this clock while testing the purpose boundary.
    let mut legacy_request = g.daemon_request(8, "Example Computer");
    legacy_request.expires_at_ms = REVIEW_TEST_EXPIRES;
    let task = {
        let registry = Arc::clone(&g.f.registry);
        let cancel = cancel.clone();
        tokio::spawn(async move {
            registry
                .request_inner(Request::AnyDevice(legacy_request), cancel)
                .await
        })
    };
    let legacy = notice(&mut *legacy_watch).await;
    let mut as_review = legacy.clone();
    as_review["scope"] = "any".into();
    as_review["review_digest"] = any["review_digest"].clone();
    let review_on_old = signed(&as_review, Answer::Approve, &g.f.key);
    let wrong_reverse = g.f.answer(review_on_old.clone()).await;
    assert_eq!(wrong_reverse["code"], BAD_STATEMENT);
    assert_eq!(wrong_reverse["detail"]["reason"], "members");
    assert_eq!(g.f.answer(unsigned(&legacy)).await, json!({}));
    assert_eq!(
        any_reply(task).await.reply.outcome,
        PresenceOutcome::Declined
    );
    drop(legacy_watch);

    let late = start_review(
        &g,
        review_request(9, Some(phone.fingerprint()), None),
        cancel.clone(),
    );
    let late_notice = notice(&mut *phone_watch).await;
    let late_params = signed(&late_notice, Answer::Approve, &g.f.key);
    NOW.store(REVIEW_TEST_EXPIRES + 1, Ordering::Relaxed);
    let expired = g.f.answer(late_params.clone()).await;
    assert_eq!(expired["code"], EXPIRED);
    let expired_end = notice(&mut *phone_watch).await;
    assert_eq!(expired_end["ended"], "expired");
    let (expired_reply, proof) = join_review_with_proof(late).await;
    assert!(proof.is_none());
    assert_eq!(expired_reply["reason"], "timed_out");
    NOW.store(REVIEW_TEST_NOW, Ordering::Relaxed);

    drop(phone_watch);
    let mut small_watch = review_watch(&g, phone, 4096).await;
    let too_large = review_request(10, Some(phone.fingerprint()), Some(4096));
    let request = review_refusal_request(&too_large);
    let over_cap = join_review(start_review(&g, too_large, cancel)).await;
    assert_eq!(over_cap["reason"], "review_unsupported");
    no_presence_notice(&mut *small_watch).await;
    no_presence_notice(&mut *app_watch).await;

    let vectors = json!({
        "version":"presence-review-vectors-v1.0",
        "phone_public_key_sec1_hex":hex::encode(g.f.key.verifying_key().to_encoded_point(false).as_bytes()),
        "any_approve":{
            "notice":any, "replayed":replay, "ended":any_winner_end,
            "other_device":{"notice":any_other, "ended":any_other_end},
            "answer":answer_case(approved, approved_ack), "daemon_reply":any_daemon_reply,
        },
        "signed_decisions":decision_cases,
        "unsigned_decline":{"notice":shown,"ended":unsigned_end,"answer":answer_case(params, ack),"daemon_reply":unsigned_reply},
        "request_refusals":malformed_cases,
        "any_device_statement_on_review":answer_case(old_on_review, wrong),
        "review_statement_on_any_device":{"notice":legacy,"answer":answer_case(review_on_old, wrong_reverse)},
        "expired":{"notice":late_notice,"ended":expired_end,"answered_at_ms":REVIEW_TEST_EXPIRES+1,"answer":answer_case(late_params, expired),"daemon_reply":expired_reply},
        "cap_too_small":{"peer_max_body_bytes":4096,"request":request,"watch_notices":[],"daemon_reply":over_cap},
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_REVIEW_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-review-vectors-v1.0/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }

    use crate::approval_public_key::fixture as rsa;
    drop(app_watch);
    drop(small_watch);
    g.vouch(rsa::SPKI);
    let mut app_watch = review_watch(&g, g.app, REVIEW_TEST_CAP).await;
    for (id, scope) in [(11, ReviewScope::Any), (12, ReviewScope::Device)] {
        let device = (scope == ReviewScope::Device).then(|| g.app.fingerprint());
        let task = start_review(
            &g,
            review_request(id, device, None),
            CancellationToken::new(),
        );
        let shown = notice(&mut *app_watch).await;
        assert_eq!(shown["scope"], json!(scope));
        let statement = statement_from_notice(&shown, Answer::Approve);
        let params = json!({"request_id": shown["request_id"], "statement": statement,
            "signature": STANDARD.encode(rsa::sign(statement.as_bytes(), false))});
        assert_eq!(g.answer_app(params.clone()).await, json!({}));
        let (reply, proof) = join_review_with_proof(task).await;
        assert_eq!(reply["outcome"], "verified");
        assert_eq!(reply["device"], g.app.fingerprint());
        assert_presence_proof(proof.as_ref(), &params, rsa::SPKI);
        assert_eq!(notice(&mut *app_watch).await["ended"], "answered");
    }
}

impl AnyFixture {
    fn new() -> Self {
        let f = Fixture::new();
        f.record_release_proof();
        f.register(&f.key);
        let app = PublicKey::from_hex(&"04".repeat(32)).unwrap();
        f.pair(app);
        let confirmer = prepare_app(&f, app);
        Self {
            f,
            app,
            confirmer,
            app_key: SigningKey::from_slice(&[0x5b; 32]).unwrap(),
        }
    }

    fn vouch(&self, bytes: &[u8]) {
        vouch_app(&self.f, self.app, self.confirmer, bytes);
    }

    fn vouch_p256(&self) {
        self.vouch(
            self.app_key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        );
    }

    async fn watch(&self, peer: PublicKey, any_device: bool) -> Box<dyn ModuleWatch> {
        self.f
            .registry
            .watch_opts(
                peer,
                Some(if peer == self.app { 2 } else { 1 }),
                any_options(any_device),
            )
            .await
            .unwrap()
    }

    fn start(&self, id: u64, cancel: CancellationToken) -> tokio::task::JoinHandle<RequestResult> {
        self.start_named(id, ANY_NAME, cancel)
    }

    fn start_named(
        &self,
        id: u64,
        computer_name: &str,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<RequestResult> {
        let registry = Arc::clone(&self.f.registry);
        let req = self.daemon_request(id, computer_name);
        tokio::spawn(async move {
            registry
                .request_inner(Request::AnyDevice(req), cancel)
                .await
        })
    }

    fn daemon_request(&self, id: u64, computer_name: &str) -> AnyDevicePresenceRequest {
        let req = self.f.req(id);
        AnyDevicePresenceRequest::new(
            req.request_id,
            computer_name.into(),
            req.summary,
            req.asked_by,
            req.expires_at_ms,
        )
    }

    async fn answer_app(&self, params: Value) -> Value {
        self.f.answer_as(self.app, Some(2), params).await
    }
}

async fn any_reply(task: tokio::task::JoinHandle<RequestResult>) -> RequestResult {
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap()
}

async fn any_notice(
    task: &mut tokio::task::JoinHandle<RequestResult>,
    watch: &mut dyn ModuleWatch,
) -> Value {
    tokio::select! {
        outcome = task => panic!("group ended before sending the notice: {:?}", outcome.unwrap().reply),
        shown = notice(watch) => shown,
    }
}

async fn no_presence_notice(watch: &mut dyn ModuleWatch) {
    assert!(
        tokio::time::timeout(Duration::from_millis(20), watch.next())
            .await
            .is_err()
    );
}

async fn wait_for_hold<T>(g: &AnyFixture, id: u64, task: &tokio::task::JoinHandle<T>) {
    tokio::time::timeout(WAIT, async {
        loop {
            assert!(
                !task.is_finished(),
                "request ended without waiting for a watch"
            );
            if g.f
                .registry
                .state
                .lock()
                .unwrap()
                .pending
                .contains_key(&format!("{id:032x}"))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn presence_hold_notices_include_the_same_opaque_reference_until_ended() {
    let g = AnyFixture::new();
    let mut watch = g.watch(g.f.phone, true).await;
    let mut task = g.start(41, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;
    let request_ref = shown["request_ref"].as_str().expect("missing request_ref");
    assert_eq!(request_ref.len(), 32);
    assert!(request_ref
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_ne!(shown["request_ref"], shown["request_id"]);
    assert_eq!(
        g.f.answer(signed(&shown, Answer::Approve, &g.f.key)).await,
        json!({})
    );
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id":shown["request_id"],"request_ref":request_ref,"ended":"answered"})
    );
    assert_any_reply(any_reply(task).await, PresenceOutcome::Verified, g.f.phone);
    drop(watch);
    no_presence_notice(&mut *g.watch(g.f.phone, true).await).await;
}

#[tokio::test]
async fn presence_hold_waits_for_a_remembered_disconnected_device() {
    let g = AnyFixture::new();
    drop(g.watch(g.f.phone, true).await);
    g.f.proof.store(false, Ordering::Release);
    let mut task = g.start(42, CancellationToken::new());
    wait_for_hold(&g, 42, &task).await;
    g.f.proof.store(true, Ordering::Release);
    let mut late = g.watch(g.f.phone, true).await;
    let shown = any_notice(&mut task, &mut *late).await;
    drop(late);
    assert!(!task.is_finished());
    let mut late = g.watch(g.f.phone, true).await;
    assert_eq!(any_notice(&mut task, &mut *late).await, shown);
    assert_eq!(g.f.answer(unsigned(&shown)).await, json!({}));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Declined, g.f.phone);
}

#[tokio::test]
async fn presence_hold_expires_without_a_connected_device() {
    let g = AnyFixture::new();
    drop(g.watch(g.f.phone, true).await);
    let task = g.start(43, CancellationToken::new());
    wait_for_hold(&g, 43, &task).await;
    let result = expire_hold(&g, 43, task).await;
    assert_eq!(result.reply, unavailable("timed_out"));
    assert_eq!(result.devices_reached, 0);
}

async fn expire_hold(
    g: &AnyFixture,
    id: u64,
    task: tokio::task::JoinHandle<RequestResult>,
) -> RequestResult {
    let deadline = g.f.registry.state.lock().unwrap().pending[&format!("{id:032x}")].deadline;
    tokio::time::pause();
    tokio::time::advance(
        deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1),
    )
    .await;
    let result = any_reply(task).await;
    tokio::time::resume();
    result
}

#[derive(Clone, Copy)]
enum WaitingReply {
    Sent,
    Refused,
    Hang,
}

struct AlertClient {
    calls: mpsc::UnboundedSender<(String, Vec<u8>, Duration)>,
    waiting_reply: WaitingReply,
    waiting_dropped: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl crate::subc::LocalManagementCall for AlertClient {
    async fn call_management(&self, _: &str, _: Vec<u8>, _: Duration) -> Result<Vec<u8>, String> {
        panic!("alert calls should preserve typed refusal codes")
    }

    async fn call_management_with_error(
        &self,
        module: &str,
        body: Vec<u8>,
        deadline: Duration,
    ) -> Result<Vec<u8>, crate::subc::LocalManagementCallError> {
        let call: Value = serde_json::from_slice(&body).unwrap();
        self.calls.send((module.into(), body, deadline)).unwrap();
        if call["method"] == "push.confirmation_waiting" {
            match self.waiting_reply {
                WaitingReply::Sent => {
                    Ok(br#"{"result":{"already_sent":false,"status":"sent"}}"#.to_vec())
                }
                WaitingReply::Refused => Err(crate::subc::LocalManagementCallError {
                    code: Some("invalid_params".into()),
                    message: "refused by prefrontal".into(),
                    detail: None,
                }),
                WaitingReply::Hang => {
                    let _guard = AlertCallDrop(&self.waiting_dropped);
                    std::future::pending().await
                }
            }
        } else {
            Ok(br#"{"result":{"already_sent":false,"status":"withdrawn"}}"#.to_vec())
        }
    }
}

struct AlertCallDrop<'a>(&'a tokio::sync::Notify);

impl Drop for AlertCallDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

struct AlertCalls {
    _client: Arc<dyn crate::subc::LocalManagementCall>,
    calls: mpsc::UnboundedReceiver<(String, Vec<u8>, Duration)>,
    waiting_dropped: Arc<tokio::sync::Notify>,
}

impl AlertCalls {
    fn install(g: &mut AnyFixture, waiting_reply: WaitingReply, cap: usize) -> Self {
        let (sender, calls) = mpsc::unbounded_channel();
        let waiting_dropped = Arc::new(tokio::sync::Notify::new());
        let client: Arc<dyn crate::subc::LocalManagementCall> = Arc::new(AlertClient {
            calls: sender,
            waiting_reply,
            waiting_dropped: Arc::clone(&waiting_dropped),
        });
        g.f.configure(|registry| {
            registry.alert_client = Some(Arc::downgrade(&client));
            registry.alert_slots = Arc::new(tokio::sync::Semaphore::new(cap));
        });
        Self {
            _client: client,
            calls,
            waiting_dropped,
        }
    }

    async fn next(&mut self, method: &str) -> (Value, Vec<u8>, Duration) {
        let (module, bytes, deadline) = tokio::time::timeout(WAIT, self.calls.recv())
            .await
            .unwrap_or_else(|_| panic!("no {method} local management call"))
            .unwrap();
        assert_eq!(module, "prefrontal");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["method"], method);
        (body["params"].clone(), bytes, deadline)
    }

    async fn no_more(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(20), self.calls.recv())
                .await
                .is_err(),
            "unexpected additional prefrontal call"
        );
    }
}

fn assert_alert_ended(waiting: &Value, ended: &Value) {
    assert_eq!(ended["device"], waiting["device"]);
    assert_eq!(ended["request_ref"], waiting["request_ref"]);
    assert!(ended["event_ms"].as_u64().unwrap() > waiting["event_ms"].as_u64().unwrap());
}

#[tokio::test]
async fn presence_alert_targets_only_unreached_opted_in_start_phones() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    g.vouch_p256();
    drop(g.watch(g.app, true).await);
    drop(g.watch(g.f.phone, true).await);
    let reached = PublicKey::from_hex(&"05".repeat(32)).unwrap();
    let not_opted_in = PublicKey::from_hex(&"06".repeat(32)).unwrap();
    let another_unreached = PublicKey::from_hex(&"07".repeat(32)).unwrap();
    for (phone, counter) in [(reached, 3), (not_opted_in, 4), (another_unreached, 5)] {
        g.f.pair(phone);
        g.f.record_phone_release_proof(phone);
        g.f.register_phone(phone, counter, &g.f.key);
    }
    drop(
        g.f.registry
            .watch_opts(another_unreached, Some(5), any_options(true))
            .await
            .unwrap(),
    );
    let mut reached_watch =
        g.f.registry
            .watch_opts(reached, Some(3), any_options(true))
            .await
            .unwrap();
    let cancel = CancellationToken::new();
    let before = fed_core::time::now_ms();
    let display_name = "é".repeat(80);
    let mut hold = g.start_named(
        79,
        &format!("\u{7}{display_name} not shown"),
        cancel.clone(),
    );
    let shown = any_notice(&mut hold, &mut *reached_watch).await;
    assert_eq!(shown["computer_name"], display_name);
    let mut waiting_by_device = HashMap::new();
    for _ in 0..2 {
        let (waiting, _, _) = calls.next("push.confirmation_waiting").await;
        assert_eq!(waiting["request_ref"], shown["request_ref"]);
        assert_eq!(waiting["computer"], shown["computer"]);
        assert_eq!(waiting["computer_name"], shown["computer_name"]);
        assert_eq!(waiting["expires_at_ms"], shown["expires_at_ms"]);
        let stamp = waiting["event_ms"].as_u64().unwrap();
        assert!((before..=fed_core::time::now_ms()).contains(&stamp));
        let device = waiting["device"].as_str().unwrap().to_owned();
        assert!(waiting_by_device.insert(device, waiting).is_none());
    }
    assert!(waiting_by_device.contains_key(&g.f.phone.fingerprint()));
    assert!(waiting_by_device.contains_key(&another_unreached.fingerprint()));
    drop(reached_watch);
    let mut late =
        g.f.registry
            .watch_opts(not_opted_in, Some(4), any_options(true))
            .await
            .unwrap();
    assert_eq!(
        any_notice(&mut hold, &mut *late).await["request_ref"],
        shown["request_ref"]
    );
    drop(late);
    let mut alerted = g.watch(g.f.phone, true).await;
    assert_eq!(
        any_notice(&mut hold, &mut *alerted).await["request_ref"],
        shown["request_ref"]
    );
    drop(alerted);
    calls.no_more().await;
    cancel.cancel();
    assert_eq!(any_reply(hold).await.reply, unavailable("withdrawn"));
    for _ in 0..2 {
        let (ended, _, _) = calls.next("push.confirmation_ended").await;
        let waiting = waiting_by_device
            .remove(ended["device"].as_str().unwrap())
            .unwrap();
        assert_alert_ended(&waiting, &ended);
    }
    calls.no_more().await;
}

#[tokio::test]
async fn presence_alert_requests_match_prefrontal_samples() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 1);
    let mut request = g.daemon_request(80, "Stu\u{7}dio");
    request.expires_at_ms = 1800000290123;
    g.f.configure(|registry| {
        registry.computer =
            "22f952e0e97bf8e1ae553cec603b0dc30157d1f6c554c7070286474027ff0800".into();
    });
    let registry = &g.f.registry;
    // The sample supplies the phone fingerprint and opaque reference. The hold
    // tests check how Connected Devices obtains both values from a real pairing.
    let alert = registry
        .start_confirmation_alert(
            &request.computer_name,
            request.expires_at_ms,
            "3f2a9c41d07b5e86a1c4f9e20d6b7a53",
            || "a3c9e1f05b7d2468ac0e13579bdf0246".into(),
        )
        .unwrap();
    let (waiting, waiting_bytes, _) = calls.next("push.confirmation_waiting").await;
    drop(alert);
    let (ended, ended_bytes, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    let samples: Value = serde_json::from_str(include_str!(
        "../../fed-module/tests/fixtures/prefrontal-push-confirmation-waiting-v1.json"
    ))
    .unwrap();
    for (sample, params, bytes) in [
        ("waiting", waiting, waiting_bytes),
        ("ended", ended, ended_bytes),
    ] {
        let mut expected = samples[sample].clone();
        expected["params"]["event_ms"] = params["event_ms"].clone();
        assert_eq!(bytes, serde_json::to_vec(&expected).unwrap());
    }
}

async fn alert_end_path(end: End, waiting_reply: WaitingReply) {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, waiting_reply, 1);
    drop(g.watch(g.f.phone, true).await);
    g.f.proof.store(false, Ordering::Release);
    let cancel = CancellationToken::new();
    let mut hold = g.start(81, cancel.clone());
    let (waiting, _, _) = calls.next("push.confirmation_waiting").await;
    assert!(!hold.is_finished());
    g.f.proof.store(true, Ordering::Release);
    let mut watch = g.watch(g.f.phone, true).await;
    let shown = any_notice(&mut hold, &mut *watch).await;
    assert_eq!(waiting["request_ref"], shown["request_ref"]);
    let reply = match end {
        End::Answered(answer) => {
            let params = match answer {
                Answer::Approve => signed(&shown, answer, &g.f.key),
                Answer::Decline => unsigned(&shown),
            };
            assert_eq!(g.f.answer(params.clone()).await, json!({}));
            let reply = any_reply(hold).await;
            assert_eq!(g.f.answer(params).await, json!({}));
            assert_eq!(reply.device, Some(g.f.phone));
            reply
        }
        End::Withdrawn => {
            cancel.cancel();
            any_reply(hold).await
        }
        End::Expired => expire_hold(&g, 81, hold).await,
        End::KeyRemoved => unreachable!("key removal does not end a hold"),
    };
    let expected = match end {
        End::Answered(Answer::Approve) => PresenceReply::new(PresenceOutcome::Verified, None),
        End::Answered(Answer::Decline) => PresenceReply::new(PresenceOutcome::Declined, None),
        End::Withdrawn => unavailable("withdrawn"),
        End::Expired => unavailable("timed_out"),
        End::KeyRemoved => unreachable!(),
    };
    assert_eq!(reply.reply, expected);
    assert_eq!(reply.devices_reached, 1);
    let label = match end {
        End::Answered(_) => "answered",
        End::Withdrawn => "withdrawn",
        End::Expired => "expired",
        End::KeyRemoved => unreachable!(),
    };
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id":shown["request_id"],"request_ref":shown["request_ref"],"ended":label})
    );
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    calls.no_more().await;
}

#[tokio::test]
async fn presence_alert_ends_on_approval() {
    alert_end_path(End::Answered(Answer::Approve), WaitingReply::Sent).await;
}

#[tokio::test]
async fn presence_alert_ends_on_decline_even_after_refusal() {
    alert_end_path(End::Answered(Answer::Decline), WaitingReply::Refused).await;
}

#[tokio::test]
async fn presence_alert_ends_on_daemon_withdrawal() {
    alert_end_path(End::Withdrawn, WaitingReply::Sent).await;
}

#[tokio::test]
async fn presence_alert_ends_once_when_daemon_request_future_is_dropped() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 1);
    drop(g.watch(g.f.phone, true).await);
    let cancel = CancellationToken::new();
    let mut request = Box::pin(handle_daemon_request_any(
        Some(&g.f.registry),
        g.daemon_request(84, ANY_NAME),
        cancel.clone(),
    ));
    let (waiting, _, _) = tokio::select! {
        reply = &mut request => panic!("hold ended early: {reply:?}"),
        call = calls.next("push.confirmation_waiting") => call,
    };
    let mut watch = g.watch(g.f.phone, true).await;
    let shown = notice(&mut *watch).await;
    drop(request);
    assert!(!cancel.is_cancelled(), "withdraw only the dropped request");

    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id":shown["request_id"],"request_ref":shown["request_ref"],"ended":"withdrawn"})
    );
    assert_eq!(
        g.f.answer(unsigned(&shown)).await["code"],
        "fed_presence_unknown"
    );
    calls.no_more().await;
}

#[tokio::test]
async fn presence_alert_ends_once_when_hold_task_is_aborted() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 1);
    drop(g.watch(g.f.phone, true).await);
    let registry = Arc::clone(&g.f.registry);
    let request = Arc::new(Request::AnyDevice(g.daemon_request(85, "Test computer")));
    let hold = tokio::spawn(async move {
        registry
            .run_request(request, None, CancellationToken::new())
            .await
    });
    let (waiting, _, _) = calls.next("push.confirmation_waiting").await;
    hold.abort();
    assert!(matches!(hold.await, Err(error) if error.is_cancelled()));
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    calls.no_more().await;
}

#[tokio::test]
async fn presence_alert_ends_on_expiry() {
    alert_end_path(End::Expired, WaitingReply::Sent).await;
}

#[tokio::test]
async fn presence_alert_hang_keeps_hold_and_reply_and_reserves_end_at_capacity() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Hang, 1);
    drop(g.watch(g.f.phone, true).await);
    let first_cancel = CancellationToken::new();
    let mut first = g.start(82, first_cancel.clone());
    let (waiting, _, timeout) = calls.next("push.confirmation_waiting").await;
    assert_eq!(timeout, Duration::from_secs(5));

    let second_cancel = CancellationToken::new();
    let mut second = g.start(83, second_cancel.clone());
    wait_for_hold(&g, 83, &second).await;
    calls.no_more().await;
    let mut watch = g.watch(g.f.phone, true).await;
    let mut shown = [
        any_notice(&mut first, &mut *watch).await,
        any_notice(&mut second, &mut *watch).await,
    ];
    shown.sort_by_key(|notice| notice["request_id"].as_str().unwrap().to_owned());
    let [first_shown, second_shown] = shown;
    assert_eq!(first_shown["request_ref"], waiting["request_ref"]);
    assert_ne!(second_shown["request_ref"], waiting["request_ref"]);

    first_cancel.cancel();
    assert_eq!(any_reply(first).await.reply, unavailable("withdrawn"));
    assert_eq!(
        notice(&mut *watch).await["request_ref"],
        first_shown["request_ref"]
    );
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    assert_eq!(g.f.registry.alert_slots.available_permits(), 0);

    second_cancel.cancel();
    assert_eq!(any_reply(second).await.reply, unavailable("withdrawn"));
    assert_eq!(
        notice(&mut *watch).await["request_ref"],
        second_shown["request_ref"]
    );
    calls.no_more().await;
    tokio::time::pause();
    tokio::time::advance(timeout).await;
    tokio::time::timeout(WAIT, calls.waiting_dropped.notified())
        .await
        .unwrap();
    assert_eq!(g.f.registry.alert_slots.available_permits(), 1);
}

#[tokio::test]
async fn presence_hold_targeted_watch_clears_an_older_live_opt_in() {
    let g = AnyFixture::new();
    let mut opted_in = g.watch(g.f.phone, true).await;
    let targeted = g.watch(g.f.phone, false).await;
    drop(targeted);
    let cancel = CancellationToken::new();
    let mut task = g.start(44, cancel.clone());
    tokio::select! {
        outcome = &mut task => assert_eq!(outcome.unwrap().reply, unavailable("not_connected")),
        shown = notice(&mut *opted_in) => {
            cancel.cancel();
            panic!("cleared opt-in still received {shown}");
        }
    }
}

#[tokio::test]
async fn presence_hold_has_a_computer_wide_limit_of_32() {
    let g = AnyFixture::new();
    let mut watch = g.watch(g.f.phone, true).await;
    let cancel = CancellationToken::new();
    let mut tasks = Vec::new();
    for id in 1..=32 {
        let mut task = g.start(id, cancel.clone());
        any_notice(&mut task, &mut *watch).await;
        tasks.push(task);
    }
    assert_eq!(
        any_reply(g.start(33, cancel.clone())).await.reply,
        unavailable("busy")
    );
    cancel.cancel();
    for task in tasks {
        assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
    }
}

fn status_call(reference: &Value) -> Value {
    json!({"method": REQUEST_STATUS, "params": {"request_ref": reference}})
}

async fn query_status(g: &AnyFixture, peer: PublicKey, counter: u64, call: &Value) -> Value {
    match g
        .f
        .registry
        .serve_request_status(peer, Some(counter), &serde_json::to_vec(call).unwrap())
        .await
    {
        DispatchOutcome::Response {
            body,
            binary: false,
        } => serde_json::from_slice(&body).unwrap(),
        other => panic!("expected status response, got {other:?}"),
    }
}

#[tokio::test]
async fn presence_hold_status_keeps_bounded_terminal_records_until_expiry_plus_five_minutes() {
    let g = AnyFixture::new();
    drop(g.watch(g.f.phone, true).await);
    for id in 1..=257 {
        let cancel = CancellationToken::new();
        let task = g.start(id, cancel.clone());
        wait_for_hold(&g, id, &task).await;
        cancel.cancel();
        assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
    }
    let call = |id| status_call(&json!(g.f.registry.request_ref(&format!("{id:032x}"))));
    assert_eq!(
        query_status(&g, g.f.phone, 1, &call(1)).await,
        json!({"state":"unknown"})
    );
    assert_eq!(
        query_status(&g, g.f.phone, 1, &call(2)).await,
        json!({"state":"ended"})
    );
    let deadline =
        g.f.registry
            .state
            .lock()
            .unwrap()
            .ended_refs
            .back()
            .unwrap()
            .deadline;
    tokio::time::pause();
    tokio::time::advance(
        deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(299),
    )
    .await;
    assert_eq!(
        query_status(&g, g.f.phone, 1, &call(257)).await,
        json!({"state":"ended"})
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        query_status(&g, g.f.phone, 1, &call(257)).await,
        json!({"state":"unknown"})
    );
}

#[tokio::test]
async fn presence_hold_remembered_opt_in_survives_restart_but_not_approval_key_changes() {
    let mut g = AnyFixture::new();
    drop(g.watch(g.f.phone, true).await);
    let proof = Arc::clone(&g.f.proof);
    g.f.registry = PresenceRegistry::new(
        Arc::clone(&g.f.registry.store),
        PublicKey::from_hex(COMPUTER).unwrap(),
        None,
        ServingDrain::new(),
        move |_| proof.load(Ordering::Acquire),
    );
    let cancel = CancellationToken::new();
    let task = g.start(51, cancel.clone());
    wait_for_hold(&g, 51, &task).await;
    cancel.cancel();
    assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));

    let replacement = SigningKey::from_slice(&[0x5c; 32]).unwrap();
    g.f.register(&replacement);
    assert_eq!(
        any_reply(g.start(52, CancellationToken::new())).await.reply,
        unavailable("not_connected")
    );
    drop(g.watch(g.f.phone, true).await);
    g.f.registry.remove_key(g.f.phone, 1).await.unwrap();
    g.f.register(&replacement);
    assert_eq!(
        any_reply(g.start(53, CancellationToken::new())).await.reply,
        unavailable("not_connected")
    );
}

#[tokio::test]
async fn presence_hold_rekeyed_device_cannot_replay_or_query_an_older_hold() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut task = g.start(54, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *phone).await;
    let call = status_call(&shown["request_ref"]);
    assert_eq!(
        query_status(&g, g.app, 2, &call).await,
        json!({"state":"open"})
    );
    g.vouch(crate::approval_public_key::fixture::SPKI);
    no_presence_notice(&mut *g.watch(g.app, true).await).await;
    assert_eq!(
        query_status(&g, g.app, 2, &call).await,
        json!({"state":"unknown"})
    );
    assert_eq!(g.f.answer(unsigned(&shown)).await, json!({}));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Declined, g.f.phone);
    assert_eq!(
        query_status(&g, g.app, 2, &call).await,
        json!({"state":"unknown"})
    );
}

#[tokio::test]
async fn presence_hold_vectors_match_production() {
    let mut g = AnyFixture::new();
    // The production reference uses a process secret. Use a public fixture key
    // for the vector so the bytes do not depend on which test process ran it.
    g.f.configure(|registry| registry.request_ref_key = [0x42; 32]);
    let ineligible = any_reply(g.start(60, CancellationToken::new())).await.reply;
    assert_eq!(ineligible, unavailable("not_connected"));

    drop(g.watch(g.f.phone, true).await);
    let registry = Arc::clone(&g.f.registry);
    let req = g.daemon_request(61, ANY_NAME);
    let held = tokio::spawn(async move {
        handle_daemon_request_any(Some(&registry), req, CancellationToken::new()).await
    });
    wait_for_hold(&g, 61, &held).await;
    let open_call = status_call(&json!("dc5b7bcebf26bd9f892c6d4d590ebd6d"));
    let open = query_status(&g, g.f.phone, 1, &open_call).await;
    assert_eq!(open, json!({"state":"open"}));
    let unknown_call = status_call(&json!("00000000000000000000000000000000"));
    let unknown = query_status(&g, g.f.phone, 1, &unknown_call).await;
    assert_eq!(unknown, json!({"state":"unknown"}));
    let mut late = g.watch(g.f.phone, true).await;
    let late_notice = notice(&mut *late).await;
    assert_eq!(
        late_notice["request_ref"],
        open_call["params"]["request_ref"]
    );
    let approved = signed(&late_notice, Answer::Approve, &g.f.key);
    let answer_reply = g.f.answer(approved.clone()).await;
    assert_eq!(answer_reply, json!({}));
    let terminal = notice(&mut *late).await;
    assert_eq!(terminal["ended"], "answered");
    let held_reply = reply(held).await;
    assert_eq!(held_reply.outcome, PresenceOutcome::Verified);
    assert_eq!(
        held_reply.device.as_deref(),
        Some(g.f.phone.fingerprint().as_str())
    );
    let ended = query_status(&g, g.f.phone, 1, &open_call).await;
    assert_eq!(ended, json!({"state":"ended"}));
    drop(late);
    let mut reopened = g.watch(g.f.phone, true).await;
    no_presence_notice(&mut *reopened).await;
    drop(reopened);

    let expiring = g.start(62, CancellationToken::new());
    wait_for_hold(&g, 62, &expiring).await;
    let expired = expire_hold(&g, 62, expiring).await;
    assert_eq!(expired.reply, unavailable("timed_out"));
    assert_eq!(expired.devices_reached, 0);

    let targeted_only = g.watch(g.f.phone, false).await;
    let cleared = any_reply(g.start(63, CancellationToken::new())).await.reply;
    assert_eq!(cleared, unavailable("not_connected"));
    drop(targeted_only);

    drop(g.watch(g.f.phone, true).await);
    g.vouch_p256();
    let mut desktop = g.watch(g.app, true).await;
    let cancel = CancellationToken::new();
    let mut held_before_repair = g.start(64, cancel.clone());
    let on_desktop = any_notice(&mut held_before_repair, &mut *desktop).await;
    g.f.pair(g.f.phone);
    let counter =
        g.f.registry
            .store
            .roster_ceremony_counter(g.f.phone)
            .unwrap()
            .unwrap() as u64;
    assert_ne!(counter, 1);
    g.f.record_release_proof();
    g.f.register_for(counter, &g.f.key);
    assert!(g
        .f
        .registry
        .store
        .presence_candidates(Some(g.f.phone))
        .unwrap()
        .iter()
        .all(|c| !c.opted_in));
    let mut repaired =
        g.f.registry
            .watch_opts(g.f.phone, Some(counter), any_options(true))
            .await
            .unwrap();
    no_presence_notice(&mut *repaired).await;
    let repair_status_call = status_call(&on_desktop["request_ref"]);
    let re_paired_status = query_status(&g, g.f.phone, counter, &repair_status_call).await;
    assert_eq!(re_paired_status, json!({"state":"unknown"}));
    assert!(!held_before_repair.is_finished());
    cancel.cancel();
    assert_eq!(
        any_reply(held_before_repair).await.reply,
        unavailable("withdrawn")
    );

    let vectors = json!({
        "version": "presence-any-v1.1",
        "phone_public_key_sec1_hex": hex::encode(g.f.key.verifying_key().to_encoded_point(false).as_bytes()),
        "no_eligible_device": {"daemon_reply": ineligible},
        "answered_by_late_watch": {
            "watch": {"params": {"any_device": true}, "notices": [late_notice, terminal]},
            "answer": {"request": {"method": ANSWER, "params": approved}, "reply": answer_reply},
            "daemon_reply": held_reply
        },
        "answer_not_replayed": {"params": {"any_device": true}, "notices": []},
        "expires_disconnected": {"daemon_reply": expired.reply},
        "targeted_only_clears_opt_in": {"watch_params": {}, "daemon_reply": cleared},
        "repaired_device_not_replayed": {"watch_params": {"any_device": true}, "notices": [],
            "status": {"request": repair_status_call, "reply": re_paired_status}},
        "status": [
            {"request": open_call, "reply": open},
            {"request": open_call, "reply": ended},
            {"request": unknown_call, "reply": unknown}
        ]
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_HOLD_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-any-v1.1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}

struct PresenceTestModule(Arc<PresenceRegistry>);

#[async_trait::async_trait]
impl subc_client_rs::ModuleHandler for PresenceTestModule {
    async fn handle(
        &self,
        _: subc_client_rs::RequestCtx,
        _: Vec<u8>,
    ) -> subc_client_rs::HandlerOutcome {
        panic!("the presence test should send only channel-0 requests")
    }

    async fn any_device_presence_request(
        &self,
        request: AnyDevicePresenceRequest,
        cancel: CancellationToken,
    ) -> PresenceReply {
        handle_daemon_request_any(Some(&self.0), request, cancel).await
    }

    async fn presence_review_request(
        &self,
        request: PresenceReviewRequest,
        cancel: CancellationToken,
    ) -> PresenceReviewOutcome {
        handle_daemon_request_review(Some(&self.0), request, cancel).await
    }

    async fn presence_result(&self, result: subc_protocol::session::PresenceResult) {
        self.0.relay_result(result).await;
    }
}

#[tokio::test]
async fn presence_sdk_wire_validates_requests_and_replies_on_original_correlation() {
    use subc_protocol::{
        ErrorBody, Flags, Frame, FrameType, ModuleHelloAckBody, Priority, PROTOCOL_VERSION,
    };
    use subc_transport::{connection_file as file, read_frame, write_frame};
    use tokio::net::{TcpListener, TcpStream};

    async fn send(stream: &mut TcpStream, ty: FrameType, corr: u64, body: Vec<u8>) {
        let frame = Frame::build(
            ty,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            corr,
            body,
        )
        .unwrap();
        write_frame(stream, &frame).await.unwrap();
    }

    async fn receive(stream: &mut TcpStream, ty: FrameType, corr: u64) -> Vec<u8> {
        let reply = read_frame(stream).await.unwrap().expect("module reply");
        assert_eq!(
            (
                reply.header.ty,
                reply.header.channel,
                reply.header.epoch,
                reply.header.corr
            ),
            (ty, 0, 0, corr)
        );
        reply.body
    }

    let mut g = AnyFixture::new();
    g.vouch_p256();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let mut phone = g.watch(g.f.phone, true).await;
    let mut app = g.watch(g.app, true).await;
    let results = json!({"any_device": true, "results": true});
    let results = watch_params(&results, REVIEW_TEST_CAP, false, false, true);
    let told = g.f.registry.watch_opts(g.f.phone, Some(1), results).await;
    let mut told = told.unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let key = [7; file::MIN_KEY_LEN];
    let daemon_id = [0; file::DAEMON_ID_LEN];
    let path = g.f.root.join("connection.json");
    file::write_atomic(
        &path,
        &file::ConnectionInfo {
            schema: file::SCHEMA_VERSION,
            wire_version: Some(PROTOCOL_VERSION),
            endpoints: vec![file::Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.to_vec(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.39.0".into(),
        },
    )
    .unwrap();
    let handler = PresenceTestModule(Arc::clone(&g.f.registry));
    let manifest = subc_protocol::manifest::ModuleManifest::builder("callosum", "1.0.0")
        .ready(false)
        .build();
    let serve =
        tokio::spawn(async move { subc_client_rs::serve_with(&path, manifest, handler).await });

    tokio::time::timeout(WAIT, async {
        let (mut stream, _) = listener.accept().await.unwrap();
        subc_transport::authenticate_server(&mut stream, &key, &daemon_id, "test", WAIT)
            .await
            .unwrap();
        let hello = read_frame(&mut stream).await.unwrap().unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = ModuleHelloAckBody {
            negotiated_ver: PROTOCOL_VERSION,
            subc_ops: vec![subc_protocol::operator_review::OPERATOR_CONFIRM_REVIEW_CAPABILITY.into()],
            subc_capabilities: Vec::new(),
            storage: None,
            machine_id: None,
            resume_token: None,
        };
        send(
            &mut stream,
            FrameType::HelloAck,
            hello.header.corr,
            serde_json::to_vec(&ack).unwrap(),
        )
        .await;

        let valid = serde_json::to_value(g.daemon_request(1, ANY_NAME)).unwrap();
        for (corr, removal) in [
            (21, None),
            (22, Some("any_device")),
            (23, Some("computer_name")),
        ] {
            let mut malformed = valid.clone();
            if let Some(member) = removal {
                malformed.as_object_mut().unwrap().remove(member);
            } else {
                malformed["device"] = g.f.phone.fingerprint().into();
            }
            send(
                &mut stream,
                FrameType::Request,
                corr,
                serde_json::to_vec(&malformed).unwrap(),
            )
            .await;
            let body = receive(&mut stream, FrameType::Error, corr).await;
            assert_eq!(
                serde_json::from_slice::<ErrorBody>(&body).unwrap().code,
                "bad_request"
            );
        }
        let empty = g.daemon_request(2, "\u{200b}");
        send(
            &mut stream,
            FrameType::Request,
            24,
            serde_json::to_vec(&empty).unwrap(),
        )
        .await;
        let body = receive(&mut stream, FrameType::Response, 24).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"op":"presence.request","outcome":"unavailable","reason":"bad_request"})
        );
        no_presence_notice(&mut *phone).await;
        no_presence_notice(&mut *app).await;

        for (id, corr, outcome, winner) in
            [(1, 25, "verified", g.f.phone), (3, 26, "declined", g.app)]
        {
            let req = g.daemon_request(id, ANY_NAME);
            send(
                &mut stream,
                FrameType::Request,
                corr,
                serde_json::to_vec(&req).unwrap(),
            )
            .await;
            let phone_notice = notice(&mut *phone).await;
            let app_notice = notice(&mut *app).await;
            assert_eq!(phone_notice["request_id"], req.request_id);
            assert_eq!(app_notice["request_id"], req.request_id);
            let reply = if winner == g.f.phone {
                g.f.answer(signed(&phone_notice, Answer::Approve, &g.f.key))
                    .await
            } else {
                g.answer_app(unsigned(&app_notice)).await
            };
            assert_eq!(reply, json!({}));
            let body = receive(&mut stream, FrameType::Response, corr).await;
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"op":"presence.request","outcome":outcome,"device":winner.fingerprint()})
            );
            notice(&mut *phone).await;
            notice(&mut *app).await;

            // The verdict comes as a push on channel 0. A malformed one tells
            // the device nothing and leaves the connection open.
            let mut verdict: Value = serde_json::from_str(include_str!(
                "../../fed-module/tests/fixtures/presence-result-v1/waiting-key.json"
            ))
            .unwrap();
            verdict["request_id"] = req.request_id.into();
            verdict["device"] = winner.fingerprint().into();
            for (member, bad) in [
                ("op", json!("presence.verdict")),
                ("device", json!("short")),
                ("counted", json!(true)),
                ("counted", json!("no")),
                ("causes", json!([])),
                ("causes", json!("Something private")),
            ] {
                let mut malformed = verdict.clone();
                malformed[member] = bad;
                let body = serde_json::to_vec(&malformed).unwrap();
                send(&mut stream, FrameType::Push, 0, body).await;
            }
            assert_eq!(notice(&mut *told).await, phone_notice);
            assert!(notice(&mut *told).await["ended"].is_string());
            no_presence_notice(&mut *told).await;
            let body = serde_json::to_vec(&verdict).unwrap();
            send(&mut stream, FrameType::Push, 0, body).await;
            if winner == g.f.phone {
                let told = notice(&mut *told).await;
                assert_eq!(told["request_id"], verdict["request_id"]);
                assert_eq!(told["result"]["causes"], verdict["causes"]);
            } else {
                // The app declined without a signature.
                no_presence_notice(&mut *told).await;
            }
        }

        let req = g.daemon_request(4, ANY_NAME);
        send(
            &mut stream,
            FrameType::Request,
            27,
            serde_json::to_vec(&req).unwrap(),
        )
        .await;
        assert_eq!(notice(&mut *phone).await["request_id"], req.request_id);
        assert_eq!(notice(&mut *app).await["request_id"], req.request_id);
        send(&mut stream, FrameType::Cancel, 27, Vec::new()).await;
        let withdrawn = json!({"request_id":req.request_id,"request_ref":g.f.registry.request_ref(&req.request_id),"ended":"withdrawn"});
        assert_eq!(notice(&mut *phone).await, withdrawn);
        assert_eq!(notice(&mut *app).await, withdrawn);
        drop(phone);
        drop(told);
        drop(app);

        let fingerprint = g.f.phone.fingerprint();
        let mut phone = review_watch(&g, g.f.phone, REVIEW_TEST_CAP).await;
        let mut app = review_watch(&g, g.app, REVIEW_TEST_CAP).await;
        for (corr, device, decision, scope) in [
            (31, None, Answer::Approve, "any"),
            (32, Some(fingerprint.clone()), Answer::Decline, "device"),
        ] {
            let request = review_wire_request(&review_request(corr, device, None));
            send(&mut stream, FrameType::Request, corr, serde_json::to_vec(&request).unwrap()).await;
            let shown = notice(&mut *phone).await;
            assert_eq!(shown["scope"], scope);
            assert_eq!(shown["review"], request["review"]);
            if scope == "any" {
                assert_eq!(notice(&mut *app).await["request_id"], shown["request_id"]);
            } else {
                no_presence_notice(&mut *app).await;
            }
            assert_eq!(g.f.answer(signed(&shown, decision, &g.f.key)).await, json!({}));
            let outcome = if decision == Answer::Approve {
                PresenceReviewOutcome::Verified { device: fingerprint.clone() }
            } else {
                PresenceReviewOutcome::Declined { device: fingerprint.clone() }
            };
            let expected = PresenceReviewAnswer::new(
                request["request_id"].as_str().unwrap().into(),
                request["review_digest"].as_str().unwrap().into(),
                outcome,
            );
            let body = receive(&mut stream, FrameType::Response, corr).await;
            assert_eq!(serde_json::from_slice::<PresenceReviewAnswer>(&body).unwrap(), expected);
            assert_eq!(notice(&mut *phone).await["ended"], "answered");
            if scope == "any" {
                assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
            }
        }

        let request = review_wire_request(&review_request(33, None, None));
        send(&mut stream, FrameType::Request, 33, serde_json::to_vec(&request).unwrap()).await;
        assert_eq!(notice(&mut *phone).await["request_id"], request["request_id"]);
        assert_eq!(notice(&mut *app).await["request_id"], request["request_id"]);
        send(&mut stream, FrameType::Cancel, 33, Vec::new()).await;
        assert_eq!(notice(&mut *phone).await["ended"], "withdrawn");
        assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
        send(&mut stream, FrameType::Goodbye, 0, Vec::new()).await;
        assert!(
            read_frame(&mut stream).await.unwrap().is_none(),
            "CANCEL must not produce a reply"
        );
        serve.await.unwrap().unwrap();
    })
    .await
    .expect("presence control exchange did not complete");
}

#[tokio::test]
async fn presence_any_rejects_empty_display_name_before_notifying_devices() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut app = g.watch(g.app, true).await;
    for (id, name) in [(1, ""), (2, "\u{200b}\u{202e}")] {
        let task = g.start_named(id, name, CancellationToken::new());
        let result = tokio::select! {
            result = any_reply(task) => result,
            shown = notice(&mut *phone) => panic!("the phone received an unshowable name: {shown}"),
            shown = notice(&mut *app) => panic!("the desktop received an unshowable name: {shown}"),
        };
        assert_eq!(result.reply, unavailable("bad_request"));
    }
    no_presence_notice(&mut *phone).await;
    no_presence_notice(&mut *app).await;
}

#[tokio::test]
async fn presence_any_racing_approvals_settle_once_and_audit_the_winner() {
    use std::{future::Future, task::Poll};

    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut app = g.watch(g.app, true).await;
    let req = g.daemon_request(1, ANY_NAME);
    let registry = Arc::clone(&g.f.registry);
    let task = tokio::spawn(async move {
        handle_daemon_request_any_with_proof(Some(&registry), req, CancellationToken::new()).await
    });
    let on_phone = notice(&mut *phone).await;
    let on_app = notice(&mut *app).await;

    let guard = g.f.registry.key_gate.lock().await;
    let winning = signed(&on_phone, Answer::Approve, &g.f.key);
    let mut phone_answer = std::pin::pin!(g.f.answer(winning.clone()));
    let mut app_answer = std::pin::pin!(g.answer_app(signed(&on_app, Answer::Approve, &g.app_key)));
    // Both calls must queue at the FIFO key gate before either can settle.
    // Poll in the order that must win, independent of the runtime scheduler.
    std::future::poll_fn(|cx| {
        assert!(phone_answer.as_mut().poll(cx).is_pending());
        assert!(app_answer.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(guard);
    let (phone_reply, app_reply) =
        tokio::time::timeout(WAIT, async { tokio::join!(phone_answer, app_answer) })
            .await
            .unwrap();
    assert_eq!(phone_reply, json!({}));
    assert_eq!(app_reply["code"], ALREADY_ANSWERED);
    let (reply, proof) = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(reply.outcome, PresenceOutcome::Verified);
    assert_eq!(reply.device, Some(g.f.phone.fingerprint()));
    assert!(reply.reason.is_none());
    assert_presence_proof(
        proof.as_ref(),
        &winning,
        g.f.key.verifying_key().to_encoded_point(false).as_bytes(),
    );
    assert_eq!(notice(&mut *phone).await["ended"], "answered");
    assert_eq!(notice(&mut *app).await["ended"], "withdrawn");
    audits_written(&g.f.registry).await;
    let rows = audit_cli_rows(&g.f.root.join("store.db")).unwrap();
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row.tool == "presence_request")
        .collect();
    let [row] = rows.as_slice() else {
        panic!(
            "expected one presence request audit row, got {}",
            rows.len()
        )
    };
    assert_eq!(row.peer_fingerprint, g.f.phone.fingerprint());
    assert_eq!(row.outcome.as_deref(), Some("verified"));
    assert_eq!(
        serde_json::from_str::<Value>(row.detail.as_deref().unwrap()).unwrap(),
        json!({"any_device":true,"devices_reached":2,"asked_by":"example-module","reason":null})
    );
}

#[tokio::test]
async fn presence_any_late_join_disconnect_and_key_removal_are_not_answers() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut task = g.start(2, CancellationToken::new());
    let on_phone = any_notice(&mut task, &mut *phone).await;
    let mut app = g.watch(g.app, true).await;
    let on_app = any_notice(&mut task, &mut *app).await;
    assert_eq!(on_app["request_id"], on_phone["request_id"]);
    drop(app);
    assert!(!task.is_finished(), "a closed watch is not an answer");
    let mut app = g.watch(g.app, true).await;
    assert_eq!(any_notice(&mut task, &mut *app).await, on_app);
    assert_eq!(g.f.registry.remove_key(g.app, 2).await.unwrap(), Some(true));
    assert_eq!(
        notice(&mut *app).await,
        json!({"request_id":on_app["request_id"],"request_ref":on_app["request_ref"],"ended":"withdrawn"})
    );
    assert_eq!(g.answer_app(unsigned(&on_app)).await["code"], UNKNOWN);
    assert_eq!(
        g.f.answer(signed(&on_phone, Answer::Approve, &g.f.key))
            .await,
        json!({})
    );
    assert_any_reply(any_reply(task).await, PresenceOutcome::Verified, g.f.phone);
    assert_eq!(notice(&mut *phone).await["ended"], "answered");
    no_presence_notice(&mut *app).await;
}

#[tokio::test]
async fn presence_any_checks_recorded_proof_key_and_opt_in_at_request_time() {
    let g = AnyFixture::new();
    let mut legacy_phone = g.watch(g.f.phone, false).await;
    let mut app = g.watch(g.app, true).await;
    let missing_key = any_reply(g.start(3, CancellationToken::new())).await;
    assert_eq!(missing_key.reply, unavailable("not_connected"));
    let mut phone = g.watch(g.f.phone, true).await;
    g.f.proof.store(false, Ordering::Release);
    assert!(g
        .f
        .registry
        .store
        .roster_set_attestation(g.f.phone, None)
        .unwrap());
    let no_release = any_reply(g.start(4, CancellationToken::new())).await;
    assert_eq!(no_release.reply, unavailable("not_connected"));
    assert_eq!(no_release.device, None);
    assert_eq!(no_release.devices_reached, 0);
    audits_written(&g.f.registry).await;
    let rows = audit_cli_rows(&g.f.root.join("store.db")).unwrap();
    let row = rows
        .iter()
        .rev()
        .find(|row| row.tool == "presence_request")
        .unwrap();
    assert!(row.peer_fingerprint.is_empty());
    assert_eq!(
        serde_json::from_str::<Value>(row.detail.as_deref().unwrap()).unwrap(),
        json!({"any_device":true,"devices_reached":0,"asked_by":"example-module","reason":"not_connected"})
    );
    no_presence_notice(&mut *app).await;
    no_presence_notice(&mut *legacy_phone).await;
    no_presence_notice(&mut *phone).await;
}

#[tokio::test]
async fn presence_any_counts_once_per_device_and_rejects_duplicate_ids() {
    let g = AnyFixture::new();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut phone_second = g.watch(g.f.phone, true).await;
    let cancel = CancellationToken::new();
    let mut tasks = Vec::new();
    g.vouch_p256();
    for id in 1..=MAX_HELD {
        let mut task = g.start(id as u64, cancel.clone());
        let shown = any_notice(&mut task, &mut *phone).await;
        assert_eq!(any_notice(&mut task, &mut *phone_second).await, shown);
        tasks.push(task);
    }
    assert_eq!(
        any_reply(g.start(1, cancel.clone())).await.reply,
        unavailable("bad_request")
    );
    assert_eq!(
        any_reply(g.start(33, cancel.clone())).await.reply,
        unavailable("busy")
    );

    let mut app = g.watch(g.app, true).await;
    // The desktop's key was already confirmed, even though its first opted-in watch is late.
    for _ in 0..MAX_HELD {
        assert_eq!(notice(&mut *app).await["any_device"], true);
    }
    assert_eq!(
        any_reply(g.start(34, cancel.clone())).await.reply,
        unavailable("busy")
    );
    cancel.cancel();
    for task in tasks {
        let result = any_reply(task).await;
        assert_eq!(result.reply, unavailable("withdrawn"));
        assert_eq!(result.devices_reached, 2);
    }
    assert_eq!(
        any_reply(g.start(1, CancellationToken::new())).await.reply,
        unavailable("bad_request")
    );
}

fn assert_any_reply(result: RequestResult, outcome: PresenceOutcome, device: PublicKey) {
    assert_eq!(result.reply.outcome, outcome);
    assert_eq!(result.device, Some(device));
}

#[tokio::test]
async fn presence_any_vectors_match_production() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut legacy = g.watch(g.f.phone, false).await;
    let mut phone = g.watch(g.f.phone, true).await;
    let mut app = g.watch(g.app, true).await;
    let mut approving = g.start(41, CancellationToken::new());
    let on_phone = any_notice(&mut approving, &mut *phone).await;
    let on_app = any_notice(&mut approving, &mut *app).await;
    no_presence_notice(&mut *legacy).await;
    for (shown, peer, counter) in [(&on_phone, g.f.phone, 1), (&on_app, g.app, 2)] {
        assert_eq!(shown["any_device"], true);
        assert_eq!(shown["computer_name"], "Hosted Computer");
        assert_eq!(shown["computer"], COMPUTER);
        assert_eq!(shown["device_fingerprint"], peer.fingerprint());
        assert_eq!(shown["pairing_id"], format!("{INCARNATION}:{counter}"));
    }
    let approve = signed(&on_phone, Answer::Approve, &g.f.key);
    let statement: Value = serde_json::from_str(approve["statement"].as_str().unwrap()).unwrap();
    assert_eq!(statement["v"], "cortexkit-operator-presence-any-v1");
    let wrong_key = g
        .answer_app(signed(&on_app, Answer::Approve, &g.f.key))
        .await;
    assert_eq!(wrong_key["code"], BAD_STATEMENT);
    assert_eq!(wrong_key["detail"]["reason"], "signature");
    let approval_reply = g.f.answer(approve.clone()).await;
    assert_eq!(approval_reply, json!({}));
    assert_any_reply(
        any_reply(approving).await,
        PresenceOutcome::Verified,
        g.f.phone,
    );
    let answered = notice(&mut *phone).await;
    let withdrawn = notice(&mut *app).await;
    assert_eq!(
        answered,
        json!({"request_id":on_phone["request_id"],"request_ref":on_phone["request_ref"],"ended":"answered"})
    );
    assert_eq!(
        withdrawn,
        json!({"request_id":on_app["request_id"],"request_ref":on_app["request_ref"],"ended":"withdrawn"})
    );
    let late = signed(&on_app, Answer::Approve, &g.app_key);
    let already_answered = g.answer_app(late.clone()).await;
    assert_eq!(already_answered["code"], ALREADY_ANSWERED);
    assert_eq!(
        g.answer_app(unsigned(&on_app)).await["code"],
        ALREADY_ANSWERED
    );
    assert_eq!(g.f.answer(approve.clone()).await, json!({}));
    no_presence_notice(&mut *legacy).await;

    let mut declining = g.start(42, CancellationToken::new());
    let phone_decline = any_notice(&mut declining, &mut *phone).await;
    let app_decline = any_notice(&mut declining, &mut *app).await;
    let decline = unsigned(&app_decline);
    let decline_reply = g.answer_app(decline.clone()).await;
    assert_eq!(decline_reply, json!({}));
    assert_eq!(g.answer_app(decline.clone()).await, json!({}));
    assert_any_reply(any_reply(declining).await, PresenceOutcome::Declined, g.app);
    let phone_declined = notice(&mut *phone).await;
    let app_declined = notice(&mut *app).await;
    assert_eq!(
        phone_declined,
        json!({"request_id":phone_decline["request_id"],"request_ref":phone_decline["request_ref"],"ended":"withdrawn"})
    );
    assert_eq!(
        app_declined,
        json!({"request_id":app_decline["request_id"],"request_ref":app_decline["request_ref"],"ended":"answered"})
    );

    let cancel = CancellationToken::new();
    let mut cancelling = g.start(43, cancel.clone());
    let phone_before_cancel = any_notice(&mut cancelling, &mut *phone).await;
    let app_before_cancel = any_notice(&mut cancelling, &mut *app).await;
    drop(phone);
    let mut phone = g.watch(g.f.phone, true).await;
    let replayed = any_notice(&mut cancelling, &mut *phone).await;
    assert_eq!(replayed, phone_before_cancel);
    no_presence_notice(&mut *phone).await;
    cancel.cancel();
    let daemon_cancelled = any_reply(cancelling).await.reply;
    assert_eq!(daemon_cancelled, unavailable("withdrawn"));
    let phone_cancelled = notice(&mut *phone).await;
    let app_cancelled = notice(&mut *app).await;
    for end in [&phone_cancelled, &app_cancelled] {
        assert_eq!(
            *end,
            json!({"request_id":replayed["request_id"],"request_ref":replayed["request_ref"],"ended":"withdrawn"})
        );
    }

    let mut expiring = g.start(44, CancellationToken::new());
    let phone_before_expiry = any_notice(&mut expiring, &mut *phone).await;
    let app_before_expiry = any_notice(&mut expiring, &mut *app).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(
        EXPIRES - fed_core::time::now_ms() + 100,
    ))
    .await;
    let phone_expired = notice(&mut *phone).await;
    let app_expired = notice(&mut *app).await;
    tokio::time::resume();
    let daemon_expired = any_reply(expiring).await.reply;
    assert_eq!(daemon_expired, unavailable("timed_out"));
    for end in [&phone_expired, &app_expired] {
        assert_eq!(
            *end,
            json!({"request_id":phone_before_expiry["request_id"],"request_ref":phone_before_expiry["request_ref"],"ended":"expired"})
        );
    }
    let expired = g.f.answer(unsigned(&phone_before_expiry)).await;
    assert_eq!(expired["code"], EXPIRED);

    let mut targeted = g.f.req(45);
    targeted.device = g.app.fingerprint();
    let target_task = g.f.start(targeted, CancellationToken::new());
    let targeted = notice(&mut *app).await;
    let mut group_task = g.start(46, CancellationToken::new());
    let group_phone = any_notice(&mut group_task, &mut *phone).await;
    let group_app = any_notice(&mut group_task, &mut *app).await;
    let mut wrong_target = targeted.clone();
    wrong_target["any_device"] = true.into();
    let mut wrong_group = group_app.clone();
    wrong_group["any_device"] = false.into();
    let wrong_target = signed(&wrong_target, Answer::Approve, &g.app_key);
    let wrong_group = signed(&wrong_group, Answer::Approve, &g.app_key);
    let target_refusal = g.answer_app(wrong_target.clone()).await;
    let group_refusal = g.answer_app(wrong_group.clone()).await;
    for refusal in [&target_refusal, &group_refusal] {
        assert_eq!(refusal["code"], BAD_STATEMENT);
        assert_eq!(refusal["detail"]["reason"], "value");
    }
    assert_eq!(
        g.answer_app(signed(&targeted, Answer::Approve, &g.app_key))
            .await,
        json!({})
    );
    assert_eq!(reply(target_task).await.outcome, PresenceOutcome::Verified);
    assert_eq!(notice(&mut *app).await["ended"], "answered");
    assert_eq!(
        g.answer_app(signed(&group_app, Answer::Approve, &g.app_key))
            .await,
        json!({})
    );
    assert_eq!(
        any_reply(group_task).await.reply.outcome,
        PresenceOutcome::Verified
    );
    assert_eq!(notice(&mut *app).await["ended"], "answered");
    assert_eq!(notice(&mut *phone).await["ended"], "withdrawn");

    use crate::approval_public_key::fixture as rsa;
    g.vouch(rsa::SPKI);
    let mut app = g.watch(g.app, true).await;
    let mut rsa_task = g.start(47, CancellationToken::new());
    let rsa_phone = any_notice(&mut rsa_task, &mut *phone).await;
    let rsa_app = any_notice(&mut rsa_task, &mut *app).await;
    let statement = statement_from_notice(&rsa_app, Answer::Approve);
    let rsa_answer = json!({"request_id": rsa_app["request_id"], "statement": statement,
        "signature": STANDARD.encode(rsa::sign(statement.as_bytes(), false))});
    let rsa_reply = g.answer_app(rsa_answer.clone()).await;
    assert_eq!(rsa_reply, json!({}));
    let settled = any_reply(rsa_task).await;
    assert_presence_proof(settled.proof.as_ref(), &rsa_answer, rsa::SPKI);
    assert_any_reply(settled, PresenceOutcome::Verified, g.app);
    let rsa_phone_end = notice(&mut *phone).await;
    let rsa_app_end = notice(&mut *app).await;
    assert_eq!(rsa_phone_end["ended"], "withdrawn");
    assert_eq!(rsa_app_end["ended"], "answered");

    let mut invalid_then_decline = g.start(48, CancellationToken::new());
    let invalid_phone = any_notice(&mut invalid_then_decline, &mut *phone).await;
    let invalid_app = any_notice(&mut invalid_then_decline, &mut *app).await;
    let invalid_answer = signed(&invalid_phone, Answer::Approve, &g.app_key);
    let bad_statement = g.f.answer(invalid_answer.clone()).await;
    assert_eq!(bad_statement["code"], BAD_STATEMENT);
    assert_eq!(bad_statement["detail"]["reason"], "signature");
    let decline_after_bad = unsigned(&invalid_phone);
    let decline_after_bad_reply = g.f.answer(decline_after_bad.clone()).await;
    assert_eq!(decline_after_bad_reply, json!({}));
    let declined = any_reply(invalid_then_decline).await;
    assert!(declined.proof.is_none());
    assert_any_reply(declined, PresenceOutcome::Declined, g.f.phone);
    let invalid_phone_end = notice(&mut *phone).await;
    let invalid_app_end = notice(&mut *app).await;
    assert_eq!(invalid_phone_end["ended"], "answered");
    assert_eq!(invalid_app_end["ended"], "withdrawn");

    let mut vectors = json!({
        "version": "presence-any-v1",
        "bad_statement_then_decline": {"phone_notices": [invalid_phone, invalid_phone_end],
            "desktop_notices": [invalid_app, invalid_app_end],
            "bad_answer": {"request": {"method": ANSWER, "params": invalid_answer}, "error": bad_statement},
            "decline": {"request": {"method": ANSWER, "params": decline_after_bad}, "reply": decline_after_bad_reply}},
        "phone_public_key_sec1_hex": hex::encode(g.f.key.verifying_key().to_encoded_point(false).as_bytes()),
        "desktop_public_key_sec1_hex": hex::encode(g.app_key.verifying_key().to_encoded_point(false).as_bytes()),
        "desktop_rsa_public_key_spki_hex": hex::encode(rsa::SPKI),
        "opt_in_and_approve": {"phone_watch": {"params": {"any_device": true}, "notices": [on_phone, answered]},
            "desktop_watch": {"params": {"any_device": true}, "notices": [on_app, withdrawn]},
            "legacy_phone_watch": {"params": {}, "notices": []},
            "approve": {"request": {"method": ANSWER, "params": approve}, "reply": approval_reply},
            "late_approve": {"request": {"method": ANSWER, "params": late}, "error": already_answered}},
        "decline": {"phone_notices": [phone_decline, phone_declined], "desktop_notices": [app_decline, app_declined],
            "answer": {"request": {"method": ANSWER, "params": decline}, "reply": decline_reply}},
        "cancel_and_reconnect": {"phone_notices": [phone_before_cancel, phone_cancelled],
            "desktop_notices": [app_before_cancel, app_cancelled], "replayed": [replayed]},
        "expiry": {"phone_notices": [phone_before_expiry, phone_expired], "desktop_notices": [app_before_expiry, app_expired],
            "late_error": expired},
        "purpose_mismatch": {"targeted": {"notice": targeted, "params": wrong_target, "error": target_refusal},
            "group": {"phone_notice": group_phone, "desktop_notice": group_app, "params": wrong_group, "error": group_refusal}},
        "rsa_approve": {"phone_notices": [rsa_phone, rsa_phone_end], "desktop_notices": [rsa_app, rsa_app_end],
            "answer": {"request": {"method": ANSWER, "params": rsa_answer}, "reply": rsa_reply}}
    });
    // Keep checking the published v1 fields without reverting the additive
    // reference on the live wire. The v1.1 comparison covers that member.
    fn remove_refs(value: &mut Value) {
        match value {
            Value::Array(values) => values.iter_mut().for_each(remove_refs),
            Value::Object(object) => {
                object.remove("request_ref");
                object.values_mut().for_each(remove_refs);
            }
            _ => {}
        }
    }
    remove_refs(&mut vectors);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_ANY_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-any-v1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}

#[tokio::test]
async fn presence_answer_approval_retries_but_completes_only_once() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let task = f.start_with_proof(f.req(1), CancellationToken::new());
    let initial = notice(&mut *watch).await;
    let answer = signed(&initial, Answer::Approve, &f.key);

    let (a, b) = tokio::join!(f.answer(answer.clone()), f.answer(answer.clone()));
    assert_eq!(a, json!({}));
    assert_eq!(b, json!({}));
    assert_eq!(
        notice(&mut *watch).await,
        json!({"request_id": initial["request_id"], "ended": "answered"})
    );
    let (reply, proof) = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert_eq!(reply, PresenceReply::new(PresenceOutcome::Verified, None));
    assert_presence_proof(
        proof.as_ref(),
        &answer,
        f.key.verifying_key().to_encoded_point(false).as_bytes(),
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
    audits_written(&f.registry).await;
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
    no_presence_notice(&mut *watch).await;
}

#[tokio::test]
async fn presence_proof_obeys_terminal_events_at_settlement() {
    use std::sync::atomic::AtomicU8;

    // Both the requester and the blocking answer check read this clock.
    static EXPIRY_CHECKS: AtomicU8 = AtomicU8::new(0);
    fn clock() -> u64 {
        match EXPIRY_CHECKS.load(Ordering::Relaxed) {
            0 => EXPIRES - 290_000,
            1 => {
                EXPIRY_CHECKS.store(2, Ordering::Relaxed);
                EXPIRES - 1
            }
            _ => EXPIRES,
        }
    }

    let mut f = Fixture::new();
    f.configure(|registry| registry.now_ms = clock);
    f.register(&f.key);
    let mut watch = f.watch().await;
    for (id, expired, after_answer) in [
        (1, false, false),
        (2, true, false),
        (3, false, true),
        (4, true, true),
    ] {
        let cancel = CancellationToken::new();
        let task = f.start_with_proof(f.req(id), cancel.clone());
        let shown = notice(&mut *watch).await;
        let params = signed(&shown, Answer::Approve, &f.key);
        if !after_answer && expired {
            // The first deadline check passes; the check after verification expires.
            EXPIRY_CHECKS.store(1, Ordering::Relaxed);
        } else if !after_answer {
            cancel.cancel();
        }

        let ack = f.answer(params.clone()).await;
        if after_answer {
            assert_eq!(ack, json!({}));
            if expired {
                EXPIRY_CHECKS.store(2, Ordering::Relaxed);
                f.registry.look_at_clock();
            } else {
                cancel.cancel();
            }
        } else {
            assert_eq!(ack["code"], if expired { EXPIRED } else { UNKNOWN });
        }

        let (reply, proof) = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
        if after_answer {
            assert_eq!(notice(&mut *watch).await["ended"], "answered");
            assert_eq!(reply, PresenceReply::new(PresenceOutcome::Verified, None));
            assert_presence_proof(
                proof.as_ref(),
                &params,
                f.key.verifying_key().to_encoded_point(false).as_bytes(),
            );
        } else {
            assert_eq!(
                notice(&mut *watch).await["ended"],
                if expired { "expired" } else { "withdrawn" }
            );
            assert_eq!(
                reply,
                unavailable(if expired { "timed_out" } else { "withdrawn" })
            );
            assert!(proof.is_none());
        }
        EXPIRY_CHECKS.store(0, Ordering::Relaxed);
    }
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
        f.registry
            .watch_opts(f.phone, Some(1), WatchOptions::default())
            .await,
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
    let mut non_string_duplicate = valid.clone();
    non_string_duplicate["statement"] = format!(
        "{{\"answer\":0,{}",
        &valid["statement"].as_str().unwrap()[1..]
    )
    .into();
    assert_eq!(
        f.answer(non_string_duplicate).await["detail"]["reason"],
        "members"
    );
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

/// The request's time ran out while the computer slept. Its timer still has almost five
/// minutes to go, and the module that asked must not wait for them.
#[tokio::test]
async fn a_request_that_expired_during_sleep_ends_at_the_next_look() {
    use std::sync::atomic::AtomicU64;
    static NOW: AtomicU64 = AtomicU64::new(EXPIRES - 290_000);
    let mut f = Fixture::new();
    f.configure(|registry| registry.now_ms = || NOW.load(Ordering::Relaxed));
    f.register(&f.key);
    let mut watch = f.watch().await;
    let task = f.start(f.req(1), CancellationToken::new());
    notice(&mut *watch).await;

    NOW.store(EXPIRES - 1, Ordering::Relaxed);
    f.registry.look_at_clock();
    no_presence_notice(&mut *watch).await;
    assert!(!task.is_finished(), "a short sleep ended the request");

    NOW.store(EXPIRES, Ordering::Relaxed);
    f.registry.look_at_clock();
    assert_eq!(reply(task).await, unavailable("timed_out"));
    assert_eq!(notice(&mut *watch).await["ended"], "expired");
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

/// Make every read of the approval keys fail while this is held.
struct BrokenKeyReads<'a>(&'a Fixture);

impl<'a> BrokenKeyReads<'a> {
    fn new(f: &'a Fixture) -> Self {
        Self::rename(f, "consent_keys", "consent_keys_away");
        Self(f)
    }

    fn rename(f: &Fixture, from: &str, to: &str) {
        rusqlite::Connection::open(f.root.join("store.db"))
            .unwrap()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    }
}

impl Drop for BrokenKeyReads<'_> {
    fn drop(&mut self) {
        Self::rename(self.0, "consent_keys_away", "consent_keys");
    }
}

fn answer_body(params: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": ANSWER, "params": params})).unwrap()
}

#[tokio::test]
async fn presence_failed_store_read_is_never_a_final_answer() {
    let g = AnyFixture::new();
    let registry = &g.f.registry;
    let mut watch = g.watch(g.f.phone, true).await;
    let mut task = g.start(101, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;
    let approval = signed(&shown, Answer::Approve, &g.f.key);

    let broken = BrokenKeyReads::new(&g.f);
    let answered = registry
        .serve_answer(g.f.phone, Some(1), &answer_body(&approval))
        .await;
    assert!(
        matches!(answered, DispatchOutcome::Internal(_)),
        "{answered:?}"
    );
    let status = registry
        .serve_request_status(
            g.f.phone,
            Some(1),
            &serde_json::to_vec(&status_call(&shown["request_ref"])).unwrap(),
        )
        .await;
    assert!(matches!(status, DispatchOutcome::Internal(_)), "{status:?}");
    let reopened = registry
        .watch_opts(g.f.phone, Some(1), any_options(true))
        .await;
    assert_eq!(reopened.err(), Some(FED_TARGET_UNAVAILABLE));
    assert_eq!(
        registry
            .request(g.f.req(102), CancellationToken::new())
            .await,
        unavailable("internal")
    );
    drop(broken);

    assert_eq!(g.f.answer(approval).await, json!({}));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Verified, g.f.phone);
}

/// Hold the store's only connection until this is dropped.
struct StoreStall {
    release: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StoreStall {
    fn new(store: &Arc<FedStore>) -> Self {
        let (entered, holding) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let store = Arc::clone(store);
        let thread = std::thread::spawn(move || {
            // The removal asks this inside its transaction, and an answer of
            // "no longer live" leaves the store unchanged.
            let removed = store.local_approval_key_remove(None, || {
                entered.send(()).unwrap();
                let _ = released.recv();
                false
            });
            assert_eq!(removed.unwrap(), None);
        });
        holding.recv().unwrap();
        Self {
            release: Some(release),
            thread: Some(thread),
        }
    }
}

impl Drop for StoreStall {
    fn drop(&mut self) {
        drop(self.release.take());
        let _ = self.thread.take().unwrap().join();
    }
}

#[tokio::test]
async fn presence_store_stall_during_an_answer_leaves_the_state_free() {
    let g = AnyFixture::new();
    let mut watch = g.watch(g.f.phone, true).await;
    let mut task = g.start(103, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;
    let body = answer_body(&signed(&shown, Answer::Approve, &g.f.key));

    let stall = StoreStall::new(&g.f.registry.store);
    let (registry, phone) = (Arc::clone(&g.f.registry), g.f.phone);
    let answer = tokio::spawn(async move { registry.serve_answer(phone, Some(1), &body).await });
    tokio::time::timeout(WAIT, async {
        while g.f.registry.key_gate.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the answer never started");
    for _ in 0..50 {
        assert!(
            g.f.registry.state.try_lock().is_ok(),
            "an answer waiting for the store holds the presence state"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(!answer.is_finished());
    drop(stall);
    assert!(matches!(
        tokio::time::timeout(WAIT, answer).await.unwrap().unwrap(),
        DispatchOutcome::Response { .. }
    ));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Verified, g.f.phone);
}

/// Submit `params`, close `watch` while the answer still waits to be checked,
/// and return the reply.
async fn answer_then_close(g: &AnyFixture, params: Value, watch: Box<dyn ModuleWatch>) -> Value {
    use std::{future::Future, task::Poll};

    let gate = g.f.registry.key_gate.lock().await;
    let mut answer = std::pin::pin!(g.f.answer(params));
    std::future::poll_fn(|cx| {
        assert!(answer.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(watch);
    drop(gate);
    tokio::time::timeout(WAIT, answer).await.unwrap()
}

#[tokio::test]
async fn presence_any_answer_sent_before_the_watch_closes_still_counts() {
    let g = AnyFixture::new();
    for (id, decision, outcome) in [
        (111, Answer::Approve, PresenceOutcome::Verified),
        (112, Answer::Decline, PresenceOutcome::Declined),
    ] {
        let mut watch = g.watch(g.f.phone, true).await;
        let mut task = g.start(id, CancellationToken::new());
        let shown = any_notice(&mut task, &mut *watch).await;
        let params = match decision {
            Answer::Approve => signed(&shown, decision, &g.f.key),
            Answer::Decline => unsigned(&shown),
        };
        assert_eq!(answer_then_close(&g, params, watch).await, json!({}));
        assert_any_reply(any_reply(task).await, outcome, g.f.phone);
    }

    // Another request started after the watch closed must not lose the answer.
    let mut watch = g.watch(g.f.phone, true).await;
    let mut task = g.start(113, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;
    drop(watch);
    let cancel = CancellationToken::new();
    let later = g.start(114, cancel.clone());
    wait_for_hold(&g, 114, &later).await;
    let approval = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(approval).await, json!({}));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Verified, g.f.phone);
    cancel.cancel();
    any_reply(later).await;
}

#[tokio::test]
async fn presence_review_answer_sent_before_the_watch_closes_still_counts() {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let mut watch = review_watch(&g, g.f.phone, REVIEW_TEST_CAP).await;
    let task = start_review(
        &g,
        review_request(115, None, None),
        CancellationToken::new(),
    );
    let shown = notice(&mut *watch).await;
    let approval = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(answer_then_close(&g, approval, watch).await, json!({}));
    let settled = join_review(task).await;
    assert_eq!(settled["outcome"], "verified");
    assert_eq!(settled["device"], g.f.phone.fingerprint());

    // A device that opted out of reviews since is refused.
    let mut watch = review_watch(&g, g.f.phone, REVIEW_TEST_CAP).await;
    let cancel = CancellationToken::new();
    let task = start_review(&g, review_request(116, None, None), cancel.clone());
    let shown = notice(&mut *watch).await;
    drop(watch);
    drop(g.watch(g.f.phone, true).await);
    let approval = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(approval).await["code"], UNKNOWN);
    cancel.cancel();
    assert_eq!(join_review(task).await["reason"], "withdrawn");
}

#[tokio::test]
async fn presence_any_refuses_a_device_that_never_saw_the_request_or_opted_out() {
    let g = AnyFixture::new();
    g.vouch_p256();
    drop(g.watch(g.app, true).await);
    let mut watch = g.watch(g.f.phone, true).await;
    let cancel = CancellationToken::new();
    let mut task = g.start(117, cancel.clone());
    let on_phone = any_notice(&mut task, &mut *watch).await;

    // The desktop may join this request, but no notice has reached it yet.
    let mut on_app = on_phone.clone();
    on_app["device_fingerprint"] = g.app.fingerprint().into();
    on_app["pairing_id"] = format!("{INCARNATION}:2").into();
    for params in [
        signed(&on_app, Answer::Approve, &g.app_key),
        unsigned(&on_app),
    ] {
        assert_eq!(g.answer_app(params).await["code"], UNKNOWN);
    }

    drop(watch);
    drop(g.watch(g.f.phone, false).await);
    let approval = signed(&on_phone, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(approval).await["code"], UNKNOWN);
    assert!(!task.is_finished());
    cancel.cancel();
    assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
}

struct SilentNotices;

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for SilentNotices {
    async fn call(
        &self,
        _: &str,
        _: Value,
        _: Duration,
    ) -> Result<Value, crate::config_consent::ServiceError> {
        Ok(json!({}))
    }
}

/// Register the phone's key the way its own session does.
async fn register_over_session(g: &AnyFixture, key: &SigningKey) -> Value {
    let keys = crate::consent_key::ConsentKeys::new(
        Arc::clone(&g.f.registry.store),
        PublicKey::from_hex(COMPUTER).unwrap(),
    );
    let point = key.verifying_key().to_encoded_point(false);
    let body = json!({
        "method": crate::consent_key::REGISTER_OPERATION,
        "params": {"public_key": URL_SAFE_NO_PAD.encode(point.as_bytes())},
    });
    match keys
        .serve(
            g.f.phone,
            Some(1),
            "Test iPhone",
            &serde_json::to_vec(&body).unwrap(),
            Arc::new(SilentNotices),
            Some(&g.f.registry),
        )
        .await
    {
        DispatchOutcome::Response { body, .. } => serde_json::from_slice(&body).unwrap(),
        other => panic!("registration failed: {other:?}"),
    }
}

/// The watch ends after its last notice and reports backpressure. The app sees
/// that as `lagged`, which tells it to open the watch again.
async fn assert_watch_ended(watch: &mut dyn ModuleWatch) {
    let next = tokio::time::timeout(WAIT, watch.next()).await.unwrap();
    assert!(next.is_none(), "the watch is still open");
    assert!(matches!(watch.closed().await, ModuleWatchEnd::Backpressure));
}

#[tokio::test]
async fn presence_any_replaced_key_withdraws_and_ends_the_open_watch() {
    let g = AnyFixture::new();
    g.vouch_p256();
    let mut phone = g.watch(g.f.phone, true).await;
    let mut app = g.watch(g.app, true).await;
    let mut task = g.start(121, CancellationToken::new());
    let on_phone = any_notice(&mut task, &mut *phone).await;
    let on_app = any_notice(&mut task, &mut *app).await;

    let repeated = register_over_session(&g, &g.f.key).await;
    assert_eq!(repeated["state"], "already_registered");
    no_presence_notice(&mut *phone).await;

    let replacement = SigningKey::from_slice(&[0x5c; 32]).unwrap();
    let replaced = register_over_session(&g, &replacement).await;
    assert_eq!(replaced["state"], "replaced");
    assert_eq!(
        notice(&mut *phone).await,
        json!({"request_id":on_phone["request_id"],"request_ref":on_phone["request_ref"],"ended":"withdrawn"})
    );
    assert_watch_ended(&mut *phone).await;
    for key in [&g.f.key, &replacement] {
        let late = g.f.answer(signed(&on_phone, Answer::Approve, key)).await;
        assert_eq!(late["code"], UNKNOWN);
    }
    assert!(!task.is_finished());

    let mut phone = g.watch(g.f.phone, true).await;
    no_presence_notice(&mut *phone).await;
    assert_eq!(g.answer_app(unsigned(&on_app)).await, json!({}));
    assert_any_reply(any_reply(task).await, PresenceOutcome::Declined, g.app);
    let mut next = g.start(122, CancellationToken::new());
    let shown = any_notice(&mut next, &mut *phone).await;
    let approval = signed(&shown, Answer::Approve, &replacement);
    assert_eq!(g.f.answer(approval).await, json!({}));
    assert_any_reply(any_reply(next).await, PresenceOutcome::Verified, g.f.phone);
}

#[tokio::test]
async fn presence_replaced_key_answers_a_request_already_open_for_that_device() {
    let g = AnyFixture::new();
    let mut watch = g.watch(g.f.phone, true).await;
    let task = g.f.start(g.f.req(123), CancellationToken::new());
    let shown = notice(&mut *watch).await;
    let replacement = SigningKey::from_slice(&[0x5c; 32]).unwrap();
    register_over_session(&g, &replacement).await;
    assert_watch_ended(&mut *watch).await;
    assert!(!task.is_finished());

    let mut watch = g.watch(g.f.phone, true).await;
    assert_eq!(notice(&mut *watch).await, shown);
    let old_key = g.f.answer(signed(&shown, Answer::Approve, &g.f.key)).await;
    assert_eq!(old_key["detail"]["reason"], "signature");
    let approval = signed(&shown, Answer::Approve, &replacement);
    assert_eq!(g.f.answer(approval).await, json!({}));
    assert_eq!(reply(task).await.outcome, PresenceOutcome::Verified);
}

#[tokio::test]
async fn presence_key_registered_again_after_removal_ends_the_silenced_watch() {
    let g = AnyFixture::new();
    let mut watch = g.watch(g.f.phone, true).await;
    let removed = g.f.registry.remove_key(g.f.phone, 1).await.unwrap();
    assert_eq!(removed, Some(true));
    no_presence_notice(&mut *watch).await;
    let state = register_over_session(&g, &g.f.key).await;
    assert_eq!(state["state"], "registered");
    assert_watch_ended(&mut *watch).await;

    // A pairing's first key leaves alone a watch that opened before it.
    assert_eq!(
        g.f.registry.remove_key(g.f.phone, 1).await.unwrap(),
        Some(true)
    );
    let mut watch = g.watch(g.f.phone, true).await;
    register_over_session(&g, &g.f.key).await;
    let mut task = g.start(124, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;
    assert_eq!(g.f.answer(unsigned(&shown)).await, json!({}));
    any_reply(task).await;
}

fn presence_rows(f: &Fixture) -> Vec<Option<String>> {
    audit_cli_rows(&f.root.join("store.db"))
        .unwrap()
        .into_iter()
        .filter(|row| row.tool == "presence_request")
        .map(|row| row.outcome)
        .collect()
}

#[tokio::test]
async fn presence_requests_during_a_drain_are_refused_without_an_alert() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    // The phone opted in to everything and is away, so each shared request
    // would be held and alerted for.
    let options = watch_params(
        &json!({"any_device": true, "reviews": true}),
        REVIEW_TEST_CAP,
        false,
        false,
        false,
    );
    let watch = g.f.registry.watch_opts(g.f.phone, Some(1), options).await;
    drop(watch.unwrap());
    assert!(g.f.registry.drain.begin_draining());

    let cancel = CancellationToken::new();
    let shared = any_reply(g.start(171, cancel.clone())).await;
    assert_eq!(shared.reply, unavailable("not_ready"));
    let review = start_review(&g, review_request(172, None, None), cancel.clone());
    assert_eq!(join_review(review).await["reason"], "not_ready");
    let device = g.f.registry.request(g.f.req(173), cancel).await;
    assert_eq!(device, unavailable("not_ready"));
    calls.no_more().await;
}

#[tokio::test]
async fn presence_settled_request_replies_before_its_audit_row() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let cancel = CancellationToken::new();
    let task = f.start(f.req(131), cancel.clone());
    notice(&mut *watch).await;

    let stall = StoreStall::new(&f.registry.store);
    cancel.cancel();
    assert_eq!(reply(task).await, unavailable("withdrawn"));
    assert!(presence_rows(&f).is_empty());
    // Shutdown waits for the row the reply did not wait for.
    let registry = Arc::clone(&f.registry);
    let mut drain = tokio::spawn(async move { registry.drain(WAIT).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut drain)
            .await
            .is_err(),
        "shutdown left the audit row behind"
    );
    drop(stall);
    assert!(tokio::time::timeout(WAIT, drain).await.unwrap().unwrap());
    assert_eq!(presence_rows(&f), [Some("unavailable".to_owned())]);
}

#[tokio::test]
async fn presence_drain_withdraws_open_requests_and_writes_their_rows() {
    let f = Fixture::new();
    f.register(&f.key);
    let mut watch = f.watch().await;
    let task = f.start(f.req(132), CancellationToken::new());
    notice(&mut *watch).await;
    assert!(f.registry.drain(WAIT).await);
    assert_eq!(reply(task).await, unavailable("withdrawn"));
    assert_eq!(notice(&mut *watch).await["ended"], "withdrawn");
    assert_eq!(presence_rows(&f), [Some("unavailable".to_owned())]);
}

/// Wait until the registry has handled a watch it was told was lost.
async fn loss_handled(g: &AnyFixture) {
    // The handling starts by taking the key gate, which is first come, first
    // served, and holds it until any alert has been started.
    tokio::task::yield_now().await;
    drop(g.f.registry.key_gate.lock().await);
}

#[tokio::test]
async fn presence_alert_follows_a_lost_connection_exactly_once() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    let mut watch = g.watch(g.f.phone, true).await;
    let cancel = CancellationToken::new();
    let mut task = g.start(141, cancel.clone());
    let shown = any_notice(&mut task, &mut *watch).await;
    calls.no_more().await;

    watch.session_lost();
    drop(watch);
    let (waiting, _, _) = calls.next("push.confirmation_waiting").await;
    assert_eq!(waiting["device"], g.f.phone.fingerprint());
    for member in ["request_ref", "computer", "computer_name", "expires_at_ms"] {
        assert_eq!(waiting[member], shown[member], "{member}");
    }

    // One alert per phone and request, however often the connection drops.
    let mut again = g.watch(g.f.phone, true).await;
    assert_eq!(any_notice(&mut task, &mut *again).await, shown);
    again.session_lost();
    loss_handled(&g).await;
    calls.no_more().await;

    cancel.cancel();
    assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
    calls.no_more().await;
}

#[tokio::test]
async fn presence_alert_after_a_loss_waits_for_the_last_watch() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    let mut old = g.watch(g.f.phone, true).await;
    let mut task = g.start(142, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *old).await;
    // The phone reconnected before the loss of its old connection was noticed.
    let mut new = g.watch(g.f.phone, true).await;
    assert_eq!(any_notice(&mut task, &mut *new).await, shown);
    old.session_lost();
    loss_handled(&g).await;
    calls.no_more().await;

    new.session_lost();
    let (waiting, _, _) = calls.next("push.confirmation_waiting").await;
    assert_eq!(waiting["request_ref"], shown["request_ref"]);
    assert_eq!(g.f.answer(unsigned(&shown)).await, json!({}));
    any_reply(task).await;
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
}

#[derive(Clone, Copy, PartialEq)]
enum NoLateAlert {
    Unsubscribed,
    Desktop,
    OptedOut,
    AlreadyAlerted,
    NearlyExpired,
    Draining,
}

/// Lose a watch that was sent a request in a case that sends no late alert.
async fn no_late_alert(case: NoLateAlert) {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    g.vouch_p256();
    let device = match case {
        NoLateAlert::Desktop => g.app,
        _ => g.f.phone,
    };
    let mut watch = g.watch(device, true).await;
    let mut request = g.daemon_request(150, ANY_NAME);
    if case == NoLateAlert::NearlyExpired {
        let left = LATE_ALERT_MIN_LEFT - Duration::from_secs(1);
        request.expires_at_ms = fed_core::time::now_ms() + left.as_millis() as u64;
    }
    if case == NoLateAlert::AlreadyAlerted {
        watch.unsubscribe();
    }
    let registry = Arc::clone(&g.f.registry);
    let cancel = CancellationToken::new();
    let hold = cancel.clone();
    let mut task = tokio::spawn(async move {
        registry
            .request_inner(Request::AnyDevice(request), hold)
            .await
    });
    if case == NoLateAlert::AlreadyAlerted {
        calls.next("push.confirmation_waiting").await;
        watch = g.watch(device, true).await;
    }
    any_notice(&mut task, &mut *watch).await;
    match case {
        NoLateAlert::Unsubscribed => watch.unsubscribe(),
        NoLateAlert::OptedOut => drop(g.watch(device, false).await),
        NoLateAlert::Draining => assert!(g.f.registry.drain.begin_draining()),
        _ => {}
    }
    if case != NoLateAlert::Unsubscribed {
        watch.session_lost();
    }
    drop(watch);
    loss_handled(&g).await;
    calls.no_more().await;
    cancel.cancel();
    any_reply(task).await;
    if case == NoLateAlert::AlreadyAlerted {
        calls.next("push.confirmation_ended").await;
    }
    calls.no_more().await;
}

#[tokio::test]
async fn presence_no_late_alert_after_unsubscribe() {
    no_late_alert(NoLateAlert::Unsubscribed).await;
}

#[tokio::test]
async fn presence_no_late_alert_after_an_answer() {
    use futures_util::FutureExt;

    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    let mut watch = g.watch(g.f.phone, true).await;
    let mut task = g.start(151, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *watch).await;

    // The answer arrived first and still waits to be checked when the loss is
    // noticed. The alert must wait for it, and then finds nothing to send.
    let gate = g.f.registry.key_gate.lock().await;
    let mut answer = std::pin::pin!(g.f.answer(unsigned(&shown)));
    assert!(answer.as_mut().now_or_never().is_none());
    watch.session_lost();
    drop(watch);
    calls.no_more().await;
    drop(gate);
    assert_eq!(answer.await, json!({}));
    any_reply(task).await;
    loss_handled(&g).await;
    calls.no_more().await;
}

#[tokio::test]
async fn presence_no_late_alert_for_a_desktop() {
    no_late_alert(NoLateAlert::Desktop).await;
}

#[tokio::test]
async fn presence_no_late_alert_after_opting_out() {
    no_late_alert(NoLateAlert::OptedOut).await;
}

#[tokio::test]
async fn presence_no_second_alert_after_the_first() {
    no_late_alert(NoLateAlert::AlreadyAlerted).await;
}

#[tokio::test]
async fn presence_no_late_alert_just_before_expiry() {
    no_late_alert(NoLateAlert::NearlyExpired).await;
}

#[tokio::test]
async fn presence_no_late_alert_during_a_drain() {
    no_late_alert(NoLateAlert::Draining).await;
}

#[tokio::test]
async fn presence_alert_follows_a_lost_connection_during_a_review() {
    let mut g = AnyFixture::new();
    let mut calls = AlertCalls::install(&mut g, WaitingReply::Sent, 8);
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let mut watch = review_watch(&g, g.f.phone, REVIEW_TEST_CAP).await;
    let cancel = CancellationToken::new();
    let task = start_review(&g, review_request(160, None, None), cancel.clone());
    let shown = notice(&mut *watch).await;
    watch.session_lost();
    let (waiting, bytes, _) = calls.next("push.confirmation_waiting").await;
    assert_eq!(waiting["request_ref"], shown["request_ref"]);
    assert_eq!(waiting["expires_at_ms"], REVIEW_TEST_EXPIRES);
    let summary = shown["summary"].as_str().unwrap();
    assert!(!String::from_utf8(bytes).unwrap().contains(summary));
    cancel.cancel();
    join_review(task).await;
    let (ended, _, _) = calls.next("push.confirmation_ended").await;
    assert_alert_ended(&waiting, &ended);
}

/// An Android phone loses its approval key without a call of its own when its
/// proof is replaced or Google withdraws a certificate. What waits for its
/// answer ends as if the phone had removed the key, and an answer that the
/// phone signs with the old key comes too late.
#[tokio::test]
async fn a_key_that_an_android_phone_loses_ends_what_waits_for_its_answer() {
    use crate::android_proof::fixture::{
        kept_certificates, list_json, passed, APPROVAL_SERIAL, OTHER_SERIAL,
    };

    type Lose = fn(&FedStore, PublicKey);
    let listed: Lose = |store, _| {
        store
            .android_install_list_for_test(&list_json(&[APPROVAL_SERIAL]), fed_core::time::now_ms())
            .unwrap();
    };
    let replaced: Lose = |store, phone| {
        store.android_put_list_for_test(1, &[OTHER_SERIAL]);
        let proofs = store.management_signals.android_proofs();
        proofs.closing_sessions(store, phone, || {
            store.android_record_for_test(phone, &passed(fed_core::time::now_ms()))
        });
    };
    for (name, lose) in [("listed", listed), ("replaced", replaced)] {
        let f = Fixture::new();
        let store = Arc::clone(&f.registry.store);
        let now = fed_core::time::now_ms();
        store.android_put_list_for_test(now, &[OTHER_SERIAL]);
        store.android_record_for_test(f.phone, &passed(now));
        let point = f.key.verifying_key().to_encoded_point(false);
        store
            .phone_key_register(
                f.phone,
                1,
                point.as_bytes().try_into().unwrap(),
                Some(&kept_certificates(APPROVAL_SERIAL)),
                || now,
            )
            .unwrap();
        let mut watch = f.watch().await;
        let task = f.start(f.req(1), CancellationToken::new());
        let shown = notice(&mut *watch).await;

        let phone = f.phone;
        tokio::task::spawn_blocking(move || lose(&store, phone))
            .await
            .unwrap();
        assert_eq!(reply(task).await, unavailable("no_key"), "{name}");
        assert_eq!(notice(&mut *watch).await["ended"], "withdrawn", "{name}");
        let late = f.answer(signed(&shown, Answer::Approve, &f.key)).await;
        assert_eq!(late["code"], UNKNOWN, "{name}: {late}");
        let next = f.start(f.req(2), CancellationToken::new());
        assert_eq!(reply(next).await, unavailable("no_key"), "{name}");
    }
}

/// Open the phone's watch as on a session whose hello listed
/// `presence-marks-v1`, and `presence-result-v1` if the parameters need it.
async fn marks_watch(g: &AnyFixture, params: Value) -> Box<dyn ModuleWatch> {
    g.f.registry
        .watch_opts(
            g.f.phone,
            Some(1),
            watch_params(
                &params,
                REVIEW_TEST_CAP,
                true,
                false,
                params.get("results").is_some(),
            ),
        )
        .await
        .unwrap()
}

fn replayed() -> Value {
    json!({"replayed": true})
}

#[test]
fn presence_marks_opt_in_counts_only_when_the_hello_listed_the_feature() {
    let read = |params: &Value, announced| {
        let options = watch_params(params, REVIEW_TEST_CAP, announced, false, false);
        (options.any_device, options.review_cap, options.marks)
    };
    let cap = Some(REVIEW_TEST_CAP);
    for (params, expected) in [
        (json!({"marks":true}), (false, None, true)),
        (json!({"marks":true,"any_device":true}), (true, None, true)),
        (json!({"marks":true,"reviews":true}), (false, cap, true)),
        (
            json!({"marks":true,"any_device":true,"reviews":true}),
            (true, cap, true),
        ),
    ] {
        assert_eq!(read(&params, true), expected, "{params}");
        assert_eq!(read(&params, false), (false, None, false), "{params}");
    }
    for params in [
        json!({"marks":false}),
        json!({"marks":"true"}),
        json!({"marks":false,"any_device":true}),
        json!({"marks":true,"extra":true}),
    ] {
        assert_eq!(read(&params, true), (false, None, false), "{params}");
    }
}

#[tokio::test]
async fn presence_marks_end_a_replay_of_none_one_and_the_most_requests() {
    let g = AnyFixture::new();
    let params = json!({"any_device": true, "marks": true});
    let mut empty = marks_watch(&g, params.clone()).await;
    assert_eq!(notice(&mut *empty).await, replayed());
    no_presence_notice(&mut *empty).await;

    let cancel = CancellationToken::new();
    let mut targeted = vec![g.f.start(g.f.req(1), cancel.clone())];
    let first = notice(&mut *empty).await;
    assert_eq!(first["request_id"], format!("{:032x}", 1));
    let mut one = marks_watch(&g, params.clone()).await;
    assert_eq!(notice(&mut *one).await["request_id"], first["request_id"]);
    assert_eq!(notice(&mut *one).await, replayed());
    drop(one);

    for id in 2..=MAX_PENDING as u64 {
        targeted.push(g.f.start(g.f.req(id), cancel.clone()));
        notice(&mut *empty).await;
    }
    let mut shared = Vec::new();
    for id in MAX_PENDING + 1..=MAX_REPLAY_NOTICES {
        let mut task = g.start(id as u64, cancel.clone());
        any_notice(&mut task, &mut *empty).await;
        shared.push(task);
    }
    let mut most = marks_watch(&g, params).await;
    let mut ids = HashSet::new();
    for _ in 0..MAX_REPLAY_NOTICES {
        let shown = notice(&mut *most).await;
        assert!(shown["remaining_ms"].is_u64(), "{shown}");
        assert!(ids.insert(shown["request_id"].as_str().unwrap().to_owned()));
    }
    assert_eq!(notice(&mut *most).await, replayed());
    no_presence_notice(&mut *most).await;

    cancel.cancel();
    for task in targeted {
        assert_eq!(reply(task).await, unavailable("withdrawn"));
    }
    for task in shared {
        assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
    }
}

#[tokio::test]
async fn presence_marks_request_started_during_the_replay_comes_exactly_once() {
    use std::sync::mpsc::{channel, Receiver, Sender};
    // The replay reads the clock for each open request. Holding it there keeps
    // the replay half done while the test starts another request.
    static HOLD: Mutex<Option<(Sender<()>, Receiver<()>)>> = Mutex::new(None);
    let mut g = AnyFixture::new();
    g.f.configure(|registry| {
        registry.now_ms = || {
            let hold = HOLD.lock().unwrap().take();
            if let Some((reached, resume)) = hold {
                reached.send(()).unwrap();
                resume.recv_timeout(WAIT).unwrap();
            }
            REVIEW_TEST_NOW
        }
    });
    let mut earlier = g.watch(g.f.phone, true).await;
    let cancel = CancellationToken::new();
    let first = g.f.start(g.f.req(1), cancel.clone());
    notice(&mut *earlier).await;

    let (reached, is_reached) = channel();
    let (resume, resumed) = channel();
    *HOLD.lock().unwrap() = Some((reached, resumed));
    let registry = Arc::clone(&g.f.registry);
    let phone = g.f.phone;
    let opening = tokio::spawn(async move {
        let params = json!({"any_device": true, "marks": true});
        let options = watch_params(&params, REVIEW_TEST_CAP, true, false, false);
        registry.watch_opts(phone, Some(1), options).await
    });
    tokio::task::spawn_blocking(move || is_reached.recv_timeout(WAIT).unwrap())
        .await
        .unwrap();
    let during = g.start(2, cancel.clone());
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!opening.is_finished());
    resume.send(()).unwrap();

    let mut watch = tokio::time::timeout(WAIT, opening)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(notice(&mut *watch).await);
    }
    let position = |wanted: &dyn Fn(&Value) -> bool| {
        let found: Vec<_> = (0..seen.len()).filter(|i| wanted(&seen[*i])).collect();
        assert_eq!(found.len(), 1, "{seen:?}");
        found[0]
    };
    let mark = position(&|shown| *shown == replayed());
    assert!(position(&|shown| shown["request_id"] == format!("{:032x}", 1)) < mark);
    position(&|shown| shown["request_id"] == format!("{:032x}", 2));
    no_presence_notice(&mut *watch).await;

    cancel.cancel();
    assert_eq!(reply(first).await, unavailable("withdrawn"));
    assert_eq!(any_reply(during).await.reply, unavailable("withdrawn"));
}

/// One request of each kind, with ids 1 to 3, all ending at
/// `REVIEW_TEST_EXPIRES`.
fn start_each_kind(g: &AnyFixture, cancel: &CancellationToken) {
    let mut targeted = g.f.req(1);
    targeted.expires_at_ms = REVIEW_TEST_EXPIRES;
    g.f.start(targeted, cancel.clone());
    let mut shared = g.daemon_request(2, "Example Computer");
    shared.expires_at_ms = REVIEW_TEST_EXPIRES;
    let registry = Arc::clone(&g.f.registry);
    let shared_cancel = cancel.clone();
    tokio::spawn(
        async move { handle_daemon_request_any(Some(&registry), shared, shared_cancel).await },
    );
    start_review(g, review_request(3, None, None), cancel.clone());
}

/// The next `count` request notices, by request id. The registry keeps no
/// order among the requests that it replays.
async fn sorted_notices(watch: &mut dyn ModuleWatch, count: usize) -> Vec<Value> {
    let mut notices = Vec::new();
    for _ in 0..count {
        notices.push(notice(watch).await);
    }
    notices.sort_by_key(|shown| shown["request_id"].as_str().unwrap().to_owned());
    notices
}

#[tokio::test]
async fn presence_marks_put_the_time_left_in_every_request_and_compute_it_anew() {
    use std::sync::atomic::AtomicU64;
    static NOW: AtomicU64 = AtomicU64::new(REVIEW_TEST_NOW);
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || NOW.load(Ordering::Relaxed));
    let without = json!({"any_device": true, "reviews": true});
    let with = json!({"any_device": true, "reviews": true, "marks": true});
    let mut plain = marks_watch(&g, without).await;
    let mut marked = marks_watch(&g, with.clone()).await;
    assert_eq!(notice(&mut *marked).await, replayed());

    let cancel = CancellationToken::new();
    start_each_kind(&g, &cancel);
    let live = sorted_notices(&mut *marked, 3).await;
    let unmarked = sorted_notices(&mut *plain, 3).await;
    assert!(live[0].get("any_device").is_none());
    assert_eq!(live[1]["any_device"], true);
    assert_eq!(live[2]["scope"], "any");
    for (live, unmarked) in live.iter().zip(&unmarked) {
        assert_eq!(live["remaining_ms"], 290_000);
        let mut expected = live.clone();
        if live.get("review").is_none() {
            expected.as_object_mut().unwrap().remove("remaining_ms");
        }
        assert_eq!(*unmarked, expected);
    }

    NOW.store(REVIEW_TEST_NOW + 12_345, Ordering::Relaxed);
    let mut second = marks_watch(&g, with).await;
    let again = sorted_notices(&mut *second, 3).await;
    assert_eq!(notice(&mut *second).await, replayed());
    for (live, again) in live.iter().zip(&again) {
        let mut expected = live.clone();
        expected["remaining_ms"] = 277_655.into();
        assert_eq!(*again, expected);
    }
    cancel.cancel();
}

#[tokio::test]
async fn presence_marks_leave_the_bytes_of_other_watches_alone() {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.request_ref_key = [0x42; 32]);
    let mut plain = g.watch(g.f.phone, true).await;
    let mut marked = marks_watch(&g, json!({"any_device": true, "marks": true})).await;
    assert_eq!(notice(&mut *marked).await, replayed());
    let bytes = |watch: Option<Vec<u8>>| String::from_utf8(watch.unwrap()).unwrap();

    let cancel = CancellationToken::new();
    let targeted = g.f.start(g.f.req(1), cancel.clone());
    assert_eq!(
        bytes(tokio::time::timeout(WAIT, plain.next()).await.unwrap()),
        format!(
            r#"{{"request_id":"{:032x}","asked_by":"example-module","summary":"Confirm this action ✓","summary_sha256":"sha256:91b87a27a43ca72a9fe473883bbc5360c15918fde268a1eb8b4e7cde3bfb2ddf","expires_at_ms":{EXPIRES},"computer":"{COMPUTER}","device_fingerprint":"{}","pairing_id":"{INCARNATION}:1"}}"#,
            1,
            g.f.phone.fingerprint()
        )
    );
    assert!(notice(&mut *marked).await["remaining_ms"].is_u64());
    cancel.cancel();
    assert_eq!(reply(targeted).await, unavailable("withdrawn"));
    notice(&mut *plain).await;
    notice(&mut *marked).await;

    // The committed samples come from a watch without `marks`.
    let samples: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/presence-any-v1.1/cases.json"
    ))
    .unwrap();
    let published = &samples["answered_by_late_watch"]["watch"]["notices"];
    let mut task = g.start(61, CancellationToken::new());
    let shown = any_notice(&mut task, &mut *plain).await;
    assert_eq!(shown, published[0]);
    // A watch without `marks` that opens now replays the request and nothing else.
    let mut late = g.watch(g.f.phone, true).await;
    assert_eq!(notice(&mut *late).await, published[0]);
    no_presence_notice(&mut *late).await;
    assert!(notice(&mut *marked).await["remaining_ms"].is_u64());
    let approved = signed(&shown, Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(approved).await, json!({}));
    for watch in [&mut plain, &mut late, &mut marked] {
        assert_eq!(notice(&mut **watch).await, published[1]);
    }
    any_reply(task).await;
}

#[tokio::test]
async fn presence_marks_alone_get_no_shared_request_and_store_no_opt_in() {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| registry.now_ms = || REVIEW_TEST_NOW);
    let phone = g.f.phone;
    let mut watch = marks_watch(&g, json!({"marks": true})).await;
    assert_eq!(notice(&mut *watch).await, replayed());
    let candidates = g.f.registry.store.presence_candidates(Some(phone)).unwrap();
    assert_eq!(candidates.len(), 1);
    assert!(!candidates[0].opted_in);
    assert_eq!(candidates[0].review_cap, None);

    // The desktop app keeps the shared request open, so the phone could be
    // sent it and could find it in a replay.
    g.vouch_p256();
    let mut desktop = g.watch(g.app, true).await;
    let cancel = CancellationToken::new();
    let mut task = g.start(1, cancel.clone());
    any_notice(&mut task, &mut *desktop).await;
    no_presence_notice(&mut *watch).await;
    let mut late = marks_watch(&g, json!({"marks": true})).await;
    assert_eq!(notice(&mut *late).await, replayed());
    let review = start_review(&g, review_request(2, None, None), cancel.clone());
    assert_eq!(join_review(review).await["reason"], "review_unsupported");

    let targeted = g.f.start(g.f.req(3), cancel.clone());
    assert_eq!(
        notice(&mut *watch).await["request_id"],
        format!("{:032x}", 3)
    );
    cancel.cancel();
    assert_eq!(reply(targeted).await, unavailable("withdrawn"));
    any_reply(task).await;
}

#[tokio::test]
async fn presence_marks_vectors_match_production() {
    use std::sync::atomic::AtomicU64;
    static NOW: AtomicU64 = AtomicU64::new(REVIEW_TEST_NOW);
    let mut g = AnyFixture::new();
    g.f.configure(|registry| {
        registry.now_ms = || NOW.load(Ordering::Relaxed);
        registry.request_ref_key = [0x42; 32];
    });
    let params = json!({"any_device": true, "reviews": true, "marks": true});
    let mut first = marks_watch(&g, params.clone()).await;
    let first_mark = notice(&mut *first).await;
    assert_eq!(first_mark, replayed());
    let cancel = CancellationToken::new();
    start_each_kind(&g, &cancel);
    sorted_notices(&mut *first, 3).await;
    drop(first);

    let sent =
        |shown: Value| json!({"computer_time_ms": NOW.load(Ordering::Relaxed), "notice": shown});
    NOW.store(REVIEW_TEST_NOW + 12_345, Ordering::Relaxed);
    let mut watch = marks_watch(&g, params.clone()).await;
    let mut notices: Vec<_> = sorted_notices(&mut *watch, 3)
        .await
        .into_iter()
        .map(sent)
        .collect();
    let mark = notice(&mut *watch).await;
    assert_eq!(mark, replayed());
    notices.push(sent(mark));

    NOW.store(REVIEW_TEST_NOW + 20_000, Ordering::Relaxed);
    let mut later = g.f.req(4);
    later.expires_at_ms = REVIEW_TEST_EXPIRES;
    let later = g.f.start(later, CancellationToken::new());
    let shown = notice(&mut *watch).await;
    assert_eq!(shown["remaining_ms"], 270_000);
    notices.push(sent(shown.clone()));
    NOW.store(REVIEW_TEST_NOW + 25_000, Ordering::Relaxed);
    assert_eq!(
        g.f.answer(signed(&shown, Answer::Approve, &g.f.key)).await,
        json!({})
    );
    assert_eq!(reply(later).await.outcome, PresenceOutcome::Verified);
    let ended = notice(&mut *watch).await;
    assert_eq!(ended["ended"], "answered");
    notices.push(sent(ended));
    cancel.cancel();

    let vectors = json!({
        "version": "presence-marks-v1",
        "hello_feature": fed_core::session::FEATURE_PRESENCE_MARKS_V1,
        "watch": {
            "request": {"method": WATCH, "params": params},
            "notices": notices,
        },
        "nothing_to_replay": {
            "request": {"method": WATCH, "params": params},
            "notices": [{"computer_time_ms": REVIEW_TEST_NOW, "notice": first_mark}],
        },
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_MARKS_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-marks-v1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}

#[test]
fn presence_words_require_one_bounded_phrase_with_a_module() {
    let words =
        json!({"code":"example_verify", "module":"example-module", "values":{"name":"Example"}});
    assert_eq!(validate_words(&words), Ok(()));
    for (bad, reason) in [
        (json!({"code":"example_verify"}), "missing_module"),
        (
            json!({"code":"example_verify", "module":"bad module"}),
            "invalid_phrase",
        ),
        (
            json!({"code":"BAD CODE", "module":"example-module"}),
            "invalid_phrase",
        ),
        (
            json!({"code":"example_verify", "module":"example-module", "values":{"name":null}}),
            "invalid_phrase",
        ),
        (json!("as_written"), "not_a_phrase"),
        (
            json!({"join":"and", "of":[words.clone(), words.clone()]}),
            "not_a_phrase",
        ),
    ] {
        assert_eq!(validate_words(&bad), Err(reason), "{bad}");
    }

    let mut bounded = words;
    bounded["extra"] = json!("");
    let padding = MAX_WORDS_BYTES - serde_json::to_string(&bounded).unwrap().len();
    bounded["extra"] = json!("x".repeat(padding));
    assert_eq!(validate_words(&bounded), Ok(()));
    bounded["extra"] = json!("x".repeat(padding + 1));
    assert_eq!(validate_words(&bounded), Err("too_large"));
}

#[tokio::test]
async fn words_of_the_service_reach_a_watch_that_asked_for_them() {
    let g = AnyFixture::new();
    let words = json!({"code":"ask_reset_cache", "module":"subc"});
    let watch = json!({"any_device":true, "words":true});
    let options = watch_params(&watch, REVIEW_TEST_CAP, false, PRESENCE_WORDS_SERVED, false);
    let mut notices =
        g.f.registry
            .watch_opts(g.f.phone, Some(1), options)
            .await
            .unwrap();
    let mut request = g.daemon_request(1, "Studio");
    request.words = Some(words.clone());
    let cancel = CancellationToken::new();
    let asked = tokio::spawn({
        let (registry, cancel) = (Arc::clone(&g.f.registry), cancel.clone());
        async move {
            registry
                .request_inner(Request::AnyDevice(request), cancel)
                .await
        }
    });
    assert_eq!(notice(&mut *notices).await["words"], words);
    cancel.cancel();
    asked.await.unwrap();
}

#[tokio::test]
async fn presence_words_vectors_match_production() {
    let mut g = AnyFixture::new();
    g.f.configure(|registry| {
        registry.now_ms = || REVIEW_TEST_NOW;
        registry.request_ref_key = [0x42; 32];
    });
    let with_words = json!({"any_device":true, "reviews":true, "words":true});
    let without_words = json!({"any_device":true, "reviews":true});
    let open = |params: &Value, cap| {
        g.f.registry.watch_opts(
            g.f.phone,
            Some(1),
            watch_params(params, cap, false, true, false),
        )
    };
    let mut localized = open(&with_words, REVIEW_TEST_CAP).await.unwrap();
    let mut plain = open(&without_words, REVIEW_TEST_CAP).await.unwrap();

    // Two real questions, so that an app can also test the case where it knows the phrase. The
    // service adds the asking module to each phrase.
    let named = crate::remote_pair_runtime::approval_key::remote_approval_question("Studio");
    let unnamed = crate::fleet_carrier::command_question();
    let asked = |question: &crate::trust_confirmation::Question| {
        let mut words = serde_json::to_value(question.words().unwrap()).unwrap();
        words["module"] = json!("callosum");
        words
    };
    let (verify, no_values) = (asked(&named), asked(&unnamed));
    let shared_words = json!({"code":"example_confirm_workspace_action", "module":"prefrontal", "values":{"workspace":"Sample Workspace"}});
    let review = json!({"code":"example_enable_settings", "module":"callosum", "values":{"setting":"Sample setting"}});
    let malformed = json!({"code":"example_verify_action"});
    let cancel = CancellationToken::new();
    let start = |request, words| {
        let registry = Arc::clone(&g.f.registry);
        let cancel = cancel.clone();
        tokio::spawn(async move {
            registry
                .request_with_words(request, Some(words), cancel)
                .await
        })
    };
    let device_request = |id, summary: &str| {
        let mut req = g.f.req(id);
        req.summary = summary.into();
        req.expires_at_ms = REVIEW_TEST_EXPIRES;
        Request::Device(req)
    };
    let mut shared = g.daemon_request(2, "Example Computer");
    shared.summary = "Confirm this action in Sample Workspace".into();
    shared.expires_at_ms = REVIEW_TEST_EXPIRES;
    let targeted = start(device_request(1, named.english()), verify.clone());
    let shared = start(Request::AnyDevice(shared), shared_words.clone());
    let device_review = start(
        Request::from_review(review_request(3, Some(g.f.phone.fingerprint()), None)).unwrap(),
        review.clone(),
    );
    let any_review = start(
        Request::from_review(review_request(4, None, None)).unwrap(),
        review.clone(),
    );
    let bad_words = start(
        device_request(5, "Confirm this action ✓"),
        malformed.clone(),
    );
    let real = start(device_request(6, unnamed.english()), no_values.clone());

    let localized_notices = sorted_notices(&mut *localized, 6).await;
    let plain_notices = sorted_notices(&mut *plain, 6).await;
    let mut replay = open(&with_words, REVIEW_TEST_CAP).await.unwrap();
    assert_eq!(sorted_notices(&mut *replay, 6).await, localized_notices);
    for (i, ((shown, plain), words)) in localized_notices
        .iter()
        .zip(&plain_notices)
        .zip([
            Some(&verify),
            Some(&shared_words),
            Some(&review),
            Some(&review),
            None,
            Some(&no_values),
        ])
        .enumerate()
    {
        assert_eq!(shown["request_id"], format!("{:032x}", i + 1));
        assert_eq!(shown.get("words"), words, "{shown}");
        let mut shown = shown.clone();
        shown.as_object_mut().unwrap().remove("words");
        assert_eq!(&shown, plain);
    }

    let plain_review_len = serde_json::to_vec(&plain_notices[2]).unwrap().len() as u64;
    let mut tight = open(&with_words, plain_review_len).await.unwrap();
    let replayed = sorted_notices(&mut *tight, 5).await;
    assert_eq!(
        replayed[2], plain_notices[2],
        "optional words do not crowd out a review"
    );
    assert_eq!(replayed[0], localized_notices[0]);

    let answer = signed(&plain_notices[0], Answer::Approve, &g.f.key);
    assert_eq!(g.f.answer(answer).await, json!({}));
    assert_eq!(
        any_reply(targeted).await.reply.outcome,
        PresenceOutcome::Verified
    );
    let ended = notice(&mut *localized).await;
    assert_eq!(ended["ended"], "answered");
    assert!(ended.get("words").is_none());
    cancel.cancel();
    for task in [shared, device_review, any_review, bad_words, real] {
        assert_eq!(any_reply(task).await.reply, unavailable("withdrawn"));
    }

    let vectors = json!({
        "version": "presence-words-v1",
        "hello_feature": fed_core::session::FEATURE_PRESENCE_WORDS_V1,
        "words_watch": {
            "request": {"method": WATCH, "params": with_words},
            "notices": localized_notices,
            "ended": ended,
        },
        "plain_watch": {
            "request": {"method": WATCH, "params": without_words},
            "notices": plain_notices,
        },
        "malformed_words": malformed,
    });
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    if let Some(output) = std::env::var_os("PRESENCE_WORDS_VECTOR_OUTPUT") {
        let output = PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("cases.json"), &bytes).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/presence-words-v1/cases.json");
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}
