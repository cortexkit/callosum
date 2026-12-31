//! The yes to a pairing's question that also covers Alfonso: what it stands for,
//! and when it doesn't count any more. Every case that isn't covered must answer
//! `fed_operator_confirmation_stale` without a question and without an effect.

use super::*;
use crate::{
    computer_pairing,
    cpair_runtime::{CpairHub, OperatorAnswer, WatchState},
    kept_yes::{AppRoute, Request, SafetyLevels, Step},
    remote_pairing_batch::BATCH_OPEN,
    store::CpairGrantOutcome,
    APPROVAL_KEY_CONFIRM_OPERATION, PAIRING_COMPUTER_CONFIRM_OPERATION,
};
use approval_key_tests::{approval_key, sample_rig};
use base64::{engine::general_purpose::STANDARD, Engine};
use fed_core::{
    approval_key::{Frame as KeyFrame, Outcome, State, FEATURE},
    cpair::Role,
    remote_pair_batch as b,
};
use serde_json::{json, Value};
use std::{
    future::{pending, ready},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use subc_client_rs::{ConfigSafetyLevelsResponse, SafetyLevel};
use subc_protocol::{MachineId, Principal};

const STALE: &str = "fed_operator_confirmation_stale";
const ROUTE: (u16, u32) = (7, 3);

#[tokio::test]
async fn added_alfonso_calls_only_use_the_current_one_app_pairing() {
    let laptop = Laptop::new();
    let rig = &laptop.rig;
    let store = &rig.fixture.store;
    let target = rig.confirmer.public();
    let (generation, before) = store.remote_pair_permission(target).unwrap().unwrap();
    let allowed = crate::store::RemotePairPermission {
        app: true,
        one_app: true,
        ..before
    };
    let mut cases = Vec::new();
    let mut app = json!({"device_key": laptop.app().to_hex(), "request_id": "21".repeat(16),
        "added": true, "computer": target.fingerprint()});
    let mut key = approval_key_tests::request(rig);
    key["added"] = json!(true);
    let add_call = |params: Value, route: Option<CancellationToken>, allowed| async move {
        crate::remote_pairing_batch::open(
            &rig.hub,
            route.map(|route| AppRoute::new(ROUTE, route)),
            serde_json::from_value(params).unwrap(),
            allowed,
            |_| -> std::future::Ready<_> { panic!("added batch opened a question") },
            None,
            pending(),
        )
        .await
    };
    let key_call = |params: Value, route: Option<CancellationToken>, allowed| async move {
        approval_key::confirm_with_access(
            Some(&rig.hub),
            route,
            &params,
            (ROUTE, allowed),
            |_| -> std::future::Ready<_> { panic!("added key opened a question") },
            pending(),
        )
        .await
    };
    let save = |cases: &mut Vec<Value>, name, op, params: &Value, outcome: HandlerOutcome| {
        let reply = match outcome {
            HandlerOutcome::Response(body) => {
                let mut value: Value = serde_json::from_slice(&body).unwrap();
                if op == BATCH_OPEN {
                    // Batch credentials and the fixture's local computer key
                    // change between runs. Check the key before substituting it.
                    assert_eq!(value["confirmer_key"], rig.fixture.local.public().to_hex());
                    value["batch_id"] = json!("a1".repeat(16));
                    value["capability"] = json!("b2".repeat(32));
                    value["confirmer_key"] =
                        json!("bc8a298d0aa534f658f2f372a135e3eafa68521e2e6d202eba4f6716b91f1139");
                }
                value
            }
            HandlerOutcome::Error { code, message } => json!({"code": code, "message": message}),
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => json!({"code": code, "message": message, "detail": detail}),
            other => panic!("expected a terminal reply: {other:?}"),
        };
        cases.push(json!({"name": name, "method": op, "params": params, "reply": reply}));
    };
    let result = add_call(app.clone(), Some(laptop.route.clone()), true).await;
    assert_eq!(code(&result), STALE);
    save(
        &mut cases,
        "no one-app permission",
        BATCH_OPEN,
        &app,
        result,
    );
    assert_eq!(
        code(&key_call(key.clone(), Some(laptop.route.clone()), true).await),
        STALE
    );
    assert!(store
        .remote_pair_permission_set(target, generation, before, allowed)
        .unwrap());

    let result = add_call(app.clone(), Some(laptop.route.clone()), true).await;
    assert_eq!(code(&result), "fed_peer_unreachable");
    save(
        &mut cases,
        "one-app computer is offline",
        BATCH_OPEN,
        &app,
        result,
    );
    assert_eq!(
        code(&key_call(key.clone(), Some(laptop.route.clone()), true).await),
        "fed_peer_unreachable"
    );
    let mut link = laptop.connect(&rig.confirmer).await;

    let ended = CancellationToken::new();
    ended.cancel();
    for (route, widening) in [
        (None, true),
        (Some(ended), true),
        (Some(laptop.route.clone()), false),
    ] {
        assert_eq!(
            code(&add_call(app.clone(), route.clone(), widening).await),
            STALE
        );
        assert_eq!(code(&key_call(key.clone(), route, widening).await), STALE);
    }
    laptop.levels.set(SafetyLevel::Locked);
    assert_eq!(
        code(&add_call(app.clone(), Some(laptop.route.clone()), true).await),
        STALE
    );
    assert_eq!(
        code(&key_call(key.clone(), Some(laptop.route.clone()), true).await),
        STALE
    );
    laptop.levels.set(SafetyLevel::Balanced);

    let result = add_call(app.clone(), Some(laptop.route.clone()), true).await;
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    save(
        &mut cases,
        "pair the approved computer's app",
        BATCH_OPEN,
        &app,
        result,
    );
    let (result, ()) = tokio::join!(
        key_call(key.clone(), Some(laptop.route.clone()), true),
        laptop.store_key(&mut link),
    );
    assert!(matches!(result, HandlerOutcome::Response(_)), "{result:?}");
    save(
        &mut cases,
        "accept the app's approval key",
        APPROVAL_KEY_CONFIRM_OPERATION,
        &key,
        result,
    );

    let mut other = app.clone();
    other["device_key"] = json!(laptop.other_app.to_hex());
    assert_eq!(
        code(&add_call(other, Some(laptop.route.clone()), true).await),
        STALE
    );
    let mut other = key.clone();
    other["device_key"] = json!(laptop.other_app.to_hex());
    assert_eq!(
        code(&key_call(other, Some(laptop.route.clone()), true).await),
        STALE
    );
    app["window_id"] = json!(1);
    assert!(serde_json::from_value::<b::BatchOpenParams>(app.clone()).is_err());
    app.as_object_mut().unwrap().remove("window_id");
    key["window_id"] = json!(1);
    assert_eq!(
        code(&key_call(key.clone(), Some(laptop.route.clone()), true).await),
        "fed_bad_request"
    );
    key.as_object_mut().unwrap().remove("window_id");
    laptop.unpair(target);
    assert_eq!(
        code(&add_call(app, Some(laptop.route.clone()), true).await),
        STALE
    );
    assert_eq!(
        code(&key_call(key, Some(laptop.route.clone()), true).await),
        STALE
    );

    let output = serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n";
    if let Some(path) = std::env::var_os("WRITE_OWN_ALFONSO_PAIRING_VECTORS") {
        std::fs::write(path, output).unwrap();
    } else {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/own-alfonso-v1-pretag/pairing.json"
        );
        assert_eq!(output, std::fs::read_to_string(path).unwrap());
    }
}

/// The daemon's answer about the safety level, as the test sets it.
struct Levels {
    answer: Mutex<Result<ConfigSafetyLevelsResponse, String>>,
    hangs: AtomicBool,
    reads: AtomicUsize,
}

#[async_trait::async_trait]
impl SafetyLevels for Levels {
    async fn read(&self) -> Result<ConfigSafetyLevelsResponse, String> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.hangs.load(Ordering::SeqCst) {
            pending::<()>().await;
        }
        self.answer.lock().unwrap().clone()
    }
}

impl Levels {
    fn set(&self, level: SafetyLevel) {
        *self.answer.lock().unwrap() = Ok(answer(level, true));
    }
}

fn answer(level: SafetyLevel, stamped: bool) -> ConfigSafetyLevelsResponse {
    ConfigSafetyLevelsResponse::new(Vec::new(), stamped, Some(level), None, Vec::new())
}

/// A laptop with Alfonso on it, one computer it is paired with already, and two
/// servers in the same account that it can pair with.
struct Laptop {
    rig: Rig,
    cpair: Arc<CpairHub>,
    servers: [DeviceKeypair; 2],
    other_app: PublicKey,
    levels: Arc<Levels>,
    route: CancellationToken,
    questions: Mutex<Vec<String>>,
    requests: AtomicUsize,
}

impl Laptop {
    fn new() -> Self {
        let rig = sample_rig();
        let mut keys = (0..3).map(|_| DeviceKeypair::generate().unwrap());
        let mut key = || keys.next().unwrap();
        let (servers, other_app) = ([key(), key()], key().public());
        rig.fixture.seed(&[
            rig.device.public(),
            rig.confirmer.public(),
            servers[0].public(),
            servers[1].public(),
            other_app,
            rig.fixture.phone,
        ]);
        rig.fixture
            .store
            .record_machine_id(&MachineId::from_bytes([0xcc; 16]))
            .unwrap();
        let levels = Arc::new(Levels {
            answer: Mutex::new(Ok(answer(SafetyLevel::Balanced, true))),
            hangs: false.into(),
            reads: 0.into(),
        });
        rig.fixture.store.install_safety_levels(levels.clone());
        let cpair = CpairHub::new(Arc::clone(&rig.fixture.store));
        cpair.test_hooks.no_dial.store(true, Ordering::SeqCst);
        cpair.configure(rig.config());
        let laptop = Self {
            rig,
            cpair,
            servers,
            other_app,
            levels,
            route: CancellationToken::new(),
            questions: Mutex::default(),
            requests: 0.into(),
        };
        for server in &laptop.servers {
            laptop.list(server.public(), "linux", r#"["fed-serve"]"#);
        }
        for app in [laptop.app(), other_app] {
            laptop.list(app, "macos", "[]");
        }
        laptop.list(laptop.rig.fixture.phone, "ios", "[]");
        laptop
    }

    fn server(&self) -> PublicKey {
        self.servers[0].public()
    }

    fn app(&self) -> PublicKey {
        self.rig.device.public()
    }

    /// What the account's device list says about a device.
    fn list(&self, key: PublicKey, platform: &str, capabilities: &str) {
        self.rig
            .db()
            .execute(
                "INSERT OR REPLACE INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name,
                     updated_ms, enrollment_id, supersession_generation, capabilities)
                 VALUES (?1, ?2, 'Build server', 0, 'enrollment', '0', ?3)",
                rusqlite::params![key.to_hex(), platform, capabilities],
            )
            .unwrap();
    }

    /// Open a window for `target` that shows its code and waits for an answer.
    fn show_code(
        &self,
        target: PublicKey,
    ) -> (
        crate::store::CpairWindow,
        tokio::sync::oneshot::Receiver<OperatorAnswer>,
    ) {
        let window = self.cpair.open(target).unwrap();
        let answer = self.cpair.test_offer_answer(window.id);
        self.cpair.test_publish(
            window.id,
            WatchState::Code {
                code: "082 917".into(),
                confirm_by_ms: fed_core::time::now_ms() + 120_000,
                also_pairs: vec![],
            },
        );
        (window, answer)
    }

    /// `callosum.pairing_computer_confirm` with these params, on `route`.
    async fn confirm(
        &self,
        params: Value,
        route: Option<CancellationToken>,
        yes: Result<(), OperatorConfirmError>,
    ) -> HandlerOutcome {
        computer_pairing::confirm(
            Some(&self.cpair),
            Some(&Principal::Direct),
            &json!({"method": PAIRING_COMPUTER_CONFIRM_OPERATION, "params": params}),
            route.map(|ended| AppRoute::new(ROUTE, ended)),
            |question| {
                self.questions
                    .lock()
                    .unwrap()
                    .push(question.english().to_owned());
                ready(yes)
            },
            pending(),
        )
        .await
    }

    /// Alfonso, as a confirmation names it.
    fn alfonso(&self) -> Value {
        json!({"device_key": self.app().to_hex(), "approval_key": approval_key(5)})
    }

    /// Save the pairing of a confirmed window, as its session does.
    fn save(&self, window: &crate::store::CpairWindow, confirmed_with: &str) {
        let (own, now) = (self.rig.fixture.local.public(), fed_core::time::now_ms());
        let store = &self.rig.fixture.store;
        let hold = (window.role == Role::Acceptor).then(|| {
            store
                .cpair_hold(own, window.target, "hold", now, 10_000)
                .unwrap()
                .unwrap();
            "hold"
        });
        assert!(store
            .cpair_take_ownership(window.id, window.generation, "attempt", hold, now)
            .unwrap());
        assert!(store
            .cpair_consume(window.id, window.generation, "attempt")
            .unwrap());
        assert_eq!(
            store
                .cpair_grant(
                    window.id,
                    window.generation,
                    "attempt",
                    window.target,
                    &MachineId::from_bytes([0xcc; 16]),
                    &MachineId::from_bytes(*window.target.as_bytes().first_chunk().unwrap()),
                    confirmed_with,
                    false,
                    now,
                )
                .unwrap(),
            CpairGrantOutcome::Granted
        );
    }

    /// Pair with `target`, sending `app` if there is one, and return the
    /// window's id. The person answers `yes`.
    async fn pair(
        &self,
        target: PublicKey,
        app: Option<Value>,
        yes: Result<(), OperatorConfirmError>,
    ) -> i64 {
        let (window, answer) = self.show_code(target);
        let mut params = json!({"window_id": window.id, "match": true});
        if let Some(app) = app {
            params["app"] = app;
        }
        let outcome = self.confirm(params, Some(self.route.clone()), yes).await;
        assert!(
            matches!(outcome, HandlerOutcome::Response(_)),
            "{outcome:?}"
        );
        let OperatorAnswer::Match { confirmed_with, .. } = answer.await.unwrap() else {
            panic!("the person said that the codes match");
        };
        self.save(&window, confirmed_with);
        window.id
    }

    async fn pair_with_alfonso(&self) -> i64 {
        self.pair(self.server(), Some(self.alfonso()), Ok(())).await
    }

    /// The live connection to a paired computer.
    async fn connect(&self, computer: &DeviceKeypair) -> Link {
        let generation = self
            .rig
            .fixture
            .store
            .remote_pair_computer_generation(computer.public())
            .unwrap()
            .unwrap();
        let link = self
            .rig
            .control_with_approval_key(computer, generation, "Build server", None, &[FEATURE])
            .await;
        assert!(self.rig.hub.register(link.control.clone()));
        link
    }

    fn add_params(&self, window_id: i64) -> Value {
        let request = self.requests.fetch_add(1, Ordering::SeqCst) as u8;
        json!({"device_key": self.app().to_hex(), "request_id": hex::encode([request; 16]),
            "window_id": window_id})
    }

    fn key_params(&self, window_id: i64) -> Value {
        json!({"computer": self.server().fingerprint(), "device_key": self.app().to_hex(),
            "approval_key": approval_key(5), "window_id": window_id})
    }

    /// `callosum.remote_pairing_batch_open` on the route of this id. It must
    /// not ask.
    async fn add_app(
        &self,
        params: Value,
        id: (u16, u32),
        route: &CancellationToken,
    ) -> HandlerOutcome {
        crate::remote_pairing_batch::open(
            &self.rig.hub,
            Some(AppRoute::new(id, route.clone())),
            serde_json::from_value(params).unwrap(),
            true,
            |_| -> std::future::Ready<_> { panic!("a call with window_id must not ask") },
            None,
            pending(),
        )
        .await
    }

    /// `callosum.approval_key_confirm` on the route of this id. It must not ask.
    async fn send_key(
        &self,
        params: Value,
        id: (u16, u32),
        route: &CancellationToken,
    ) -> HandlerOutcome {
        approval_key::confirm(
            Some(&self.rig.hub),
            Some(route.clone()),
            &params,
            id,
            |_| -> std::future::Ready<_> { panic!("a call with window_id must not ask") },
            pending(),
        )
        .await
    }

    /// The other computer stores the key that arrives on `link`.
    async fn store_key(&self, link: &mut Link) {
        let FedHeader::ApprovalKey(KeyFrame::Vouch {
            request_id,
            approval_key,
            ..
        }) = link.next().await
        else {
            panic!("expected an approval key");
        };
        let key = STANDARD.decode(approval_key).unwrap();
        let result = KeyFrame::Result {
            request_id,
            outcome: Outcome::Stored {
                state: State::Registered,
                fingerprint: crate::approval_public_key::fingerprint(&key),
                pairing_id: "incarnation:1".into(),
            },
        };
        assert!(self.rig.hub.approval_key_frame(&link.control, result).await);
    }

    /// Both steps still run on the yes of `window_id`.
    async fn assert_both_steps_run(&self, window_id: i64, link: &mut Link) {
        let added = self
            .add_app(self.add_params(window_id), ROUTE, &self.route)
            .await;
        assert!(matches!(added, HandlerOutcome::Response(_)), "{added:?}");
        let (sent, ()) = tokio::join!(
            self.send_key(self.key_params(window_id), ROUTE, &self.route),
            self.store_key(link)
        );
        assert!(matches!(sent, HandlerOutcome::Response(_)), "{sent:?}");
    }

    /// Neither step runs on the yes of `window_id`, and neither does anything.
    async fn assert_both_steps_are_stale(&self, window_id: i64, link: &mut Link, why: &str) {
        let before = self.confirmed_rows();
        let added = self
            .add_app(self.add_params(window_id), ROUTE, &self.route)
            .await;
        assert_eq!(code(&added), STALE, "{why}");
        let sent = self
            .send_key(self.key_params(window_id), ROUTE, &self.route)
            .await;
        assert_eq!(code(&sent), STALE, "{why}");
        assert_eq!(self.confirmed_rows(), before, "{why}");
        batch_tests::no_frame(link).await;
    }

    /// The audit rows of Alfonso's two steps that went ahead.
    fn confirmed_rows(&self) -> Vec<(String, Value)> {
        self.rig
            .db()
            .prepare(
                "SELECT tool, detail FROM fed_audit WHERE tool IN (?1, ?2)
                 AND decision = 'allowed' ORDER BY rowid",
            )
            .unwrap()
            .query_map([BATCH_OPEN, APPROVAL_KEY_CONFIRM_OPERATION], |row| {
                Ok((row.get(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .map(|row| row.map(|(tool, detail)| (tool, serde_json::from_str(&detail).unwrap())))
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn unpair(&self, computer: PublicKey) {
        crate::cli::unpair::unpair(&self.rig.fixture.path, &computer.fingerprint()).unwrap();
        // Unpairing forgets this until the account's list arrives again.
        self.list(computer, "linux", r#"["fed-serve"]"#);
    }
}

fn code(outcome: &HandlerOutcome) -> &str {
    crate::trust_confirmation::test_support::refusal_code(outcome)
}

#[tokio::test]
async fn one_question_covers_the_pairing_the_app_and_its_key() {
    let laptop = Laptop::new();
    // Another computer is connected as well. The question didn't name it.
    let _older = laptop.connect(&laptop.rig.confirmer).await;
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;

    let added = laptop
        .add_app(laptop.add_params(window), ROUTE, &laptop.route)
        .await;
    let HandlerOutcome::Response(reply) = added else {
        panic!("the app's step must run: {added:?}");
    };
    let reply: b::LocalAppOpenReply = serde_json::from_slice(&reply).unwrap();
    let targets: Vec<_> = reply.targets.iter().map(|t| t.target_key.0).collect();
    assert_eq!(targets, [*laptop.server().as_bytes()]);
    let batch = laptop.rig.hub.batches.get(reply.batch_id).unwrap();
    assert_eq!(batch.subscribe().borrow().state, b::BatchState::Offered);

    let (sent, ()) = tokio::join!(
        laptop.send_key(laptop.key_params(window), ROUTE, &laptop.route),
        laptop.store_key(&mut link)
    );
    let HandlerOutcome::Response(sent) = sent else {
        panic!("the key's step must run: {sent:?}");
    };
    let sent: Value = serde_json::from_slice(&sent).unwrap();
    assert_eq!(sent["computer"], laptop.server().to_hex());

    let key = laptop.server().fingerprint();
    assert_eq!(
        *laptop.questions.lock().unwrap(),
        [format!(
            "Pair this computer and Alfonso with \"Build server\" (key {} {})? Alfonso can then use it and answer its confirmations. Only if both computers show the code 082 917.",
            &key[..4],
            &key[4..8]
        )]
    );
    let rows = laptop.confirmed_rows();
    assert_eq!(
        rows.iter()
            .map(|(tool, _)| tool.as_str())
            .collect::<Vec<_>>(),
        [BATCH_OPEN, APPROVAL_KEY_CONFIRM_OPERATION]
    );
    for (tool, detail) in &rows {
        assert_eq!(detail["confirmed_with"], "pairing_question", "{tool}");
        assert_eq!(
            detail["device_fingerprint"],
            laptop.app().fingerprint(),
            "{tool}"
        );
    }

    laptop
        .assert_both_steps_are_stale(window, &mut link, "a second use")
        .await;
}

#[tokio::test]
async fn the_yes_covers_only_what_the_question_said() {
    let laptop = Laptop::new();
    let other = laptop
        .pair(laptop.servers[1].public(), Some(laptop.alfonso()), Ok(()))
        .await;
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    let mut other_link = laptop.connect(&laptop.servers[1]).await;
    let _older = laptop.connect(&laptop.rig.confirmer).await;

    let other_app = laptop.other_app.to_hex();
    for (why, member, value) in [
        ("another app", "device_key", json!(other_app)),
        ("no such window", "window_id", json!(window + 100)),
    ] {
        let mut params = laptop.add_params(window);
        params[member] = value;
        let outcome = laptop.add_app(params, ROUTE, &laptop.route).await;
        assert_eq!(code(&outcome), STALE, "{why}");
    }
    for (why, member, value) in [
        ("another app", "device_key", json!(other_app)),
        ("another key", "approval_key", json!(approval_key(6))),
        ("another window", "window_id", json!(other)),
        (
            "another computer",
            "computer",
            json!(laptop.rig.confirmer.public().fingerprint()),
        ),
        (
            "another new computer",
            "computer",
            json!(laptop.servers[1].public().fingerprint()),
        ),
    ] {
        let mut params = laptop.key_params(window);
        params[member] = value;
        let outcome = laptop.send_key(params, ROUTE, &laptop.route).await;
        assert_eq!(code(&outcome), STALE, "{why}");
    }
    // Another live route of Alfonso's.
    for id in [(8, 3), (7, 4)] {
        let route = CancellationToken::new();
        let outcome = laptop.add_app(laptop.add_params(window), id, &route).await;
        assert_eq!(code(&outcome), STALE, "{id:?}");
        let outcome = laptop.send_key(laptop.key_params(window), id, &route).await;
        assert_eq!(code(&outcome), STALE, "{id:?}");
    }
    assert!(laptop.confirmed_rows().is_empty());
    batch_tests::no_frame(&mut link).await;
    batch_tests::no_frame(&mut other_link).await;

    // None of these used the yes up.
    laptop.assert_both_steps_run(window, &mut link).await;
}

/// The question didn't say that Alfonso may answer confirmations.
#[tokio::test]
async fn without_an_approval_key_the_yes_covers_only_the_app() {
    let laptop = Laptop::new();
    let window = laptop
        .pair(
            laptop.server(),
            Some(json!({"device_key": laptop.app().to_hex()})),
            Ok(()),
        )
        .await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    let outcome = laptop
        .send_key(laptop.key_params(window), ROUTE, &laptop.route)
        .await;
    assert_eq!(code(&outcome), STALE);
    batch_tests::no_frame(&mut link).await;
    let added = laptop
        .add_app(laptop.add_params(window), ROUTE, &laptop.route)
        .await;
    assert!(matches!(added, HandlerOutcome::Response(_)), "{added:?}");
    let questions = laptop.questions.lock().unwrap();
    assert!(
        questions[0].contains("? Alfonso can then use it. Only if"),
        "{questions:?}"
    );
}

#[tokio::test]
async fn of_two_calls_at_the_same_moment_only_one_runs() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;

    let (one, two) = tokio::join!(
        laptop.add_app(laptop.add_params(window), ROUTE, &laptop.route),
        laptop.add_app(laptop.add_params(window), ROUTE, &laptop.route)
    );
    assert_one_ran(&one, &two);

    let (one, two, ()) = tokio::join!(
        laptop.send_key(laptop.key_params(window), ROUTE, &laptop.route),
        laptop.send_key(laptop.key_params(window), ROUTE, &laptop.route),
        laptop.store_key(&mut link)
    );
    assert_one_ran(&one, &two);
    batch_tests::no_frame(&mut link).await;
    assert_eq!(laptop.confirmed_rows().len(), 2);
}

#[track_caller]
fn assert_one_ran(one: &HandlerOutcome, two: &HandlerOutcome) {
    match (one, two) {
        (HandlerOutcome::Response(_), refused) | (refused, HandlerOutcome::Response(_)) => {
            assert_eq!(code(refused), STALE);
        }
        neither => panic!("one call must run: {neither:?}"),
    }
}

/// The request of the app's step, for asking the kept yes itself.
fn app_request(laptop: &Laptop, window_id: i64) -> Request {
    Request {
        window_id,
        app: *laptop.app().as_bytes(),
        route: AppRoute::new(ROUTE, laptop.route.clone()),
        step: Step::AddApp,
    }
}

#[tokio::test]
async fn the_yes_ends_two_minutes_after_the_pairing_was_saved() {
    let laptop = Laptop::new();
    let (window, answer) = laptop.show_code(laptop.server());
    let outcome = laptop
        .confirm(
            json!({"window_id": window.id, "match": true, "app": laptop.alfonso()}),
            Some(laptop.route.clone()),
            Ok(()),
        )
        .await;
    assert!(matches!(outcome, HandlerOutcome::Response(_)));
    answer.await.unwrap();
    let store = &laptop.rig.fixture.store;
    let request = app_request(&laptop, window.id);
    let covered = || crate::kept_yes::covered(store, &request);

    tokio::time::pause();
    // The two minutes begin when the pairing is saved, and the yes doesn't
    // count before.
    tokio::time::advance(Duration::from_secs(90)).await;
    assert!(covered().await.is_none(), "not saved yet");
    laptop.save(&window, "prompt");
    let generation = store
        .remote_pair_computer_generation(laptop.server())
        .unwrap()
        .unwrap();
    tokio::time::advance(Duration::from_secs(119)).await;
    assert_eq!(covered().await.unwrap().generation, generation);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(covered().await.is_none(), "after two minutes");
    assert!(
        !store.kept_yeses.claim(&request, generation),
        "it can end between the check and the use"
    );
    tokio::time::resume();
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop
        .assert_both_steps_are_stale(window.id, &mut link, "after two minutes")
        .await;
}

/// The monotonic clock can stop while the computer sleeps. The system clock
/// goes on, and it ends the two minutes, too.
#[tokio::test]
async fn a_sleeping_computer_does_not_extend_the_two_minutes() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop
        .rig
        .fixture
        .store
        .kept_yeses
        .end_on_system_clock(window);
    laptop
        .assert_both_steps_are_stale(window, &mut link, "by the system clock")
        .await;
}

#[tokio::test]
async fn the_yes_ends_with_the_pairing() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop.unpair(laptop.server());
    laptop
        .assert_both_steps_are_stale(window, &mut link, "unpaired")
        .await;

    // A new pairing with the same computer has its own yes, or none.
    let without = laptop.pair(laptop.server(), None, Ok(())).await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    for id in [window, without] {
        laptop
            .assert_both_steps_are_stale(id, &mut link, "paired again without the app")
            .await;
    }
    laptop.unpair(laptop.server());
    let again = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop
        .assert_both_steps_are_stale(window, &mut link, "paired again")
        .await;
    laptop.assert_both_steps_run(again, &mut link).await;
}

/// The pairing changes after the check and before the use.
#[tokio::test]
async fn the_yes_counts_only_for_the_pairing_it_was_given_for() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let store = &laptop.rig.fixture.store;
    let request = app_request(&laptop, window);
    let covered = crate::kept_yes::covered(store, &request).await.unwrap();
    assert!(!store.kept_yeses.claim(&request, covered.generation + 1));
    assert!(store.kept_yeses.claim(&request, covered.generation));
    assert!(!store.kept_yeses.claim(&request, covered.generation));
}

/// The route's end ends the yes, even if a later route has the same id.
#[tokio::test]
async fn the_yes_ends_with_alfonsos_route() {
    let mut laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop.route.cancel();
    let outcome = laptop
        .add_app(laptop.add_params(window), ROUTE, &laptop.route)
        .await;
    assert_eq!(code(&outcome), "fed_not_authorized");
    let outcome = laptop
        .send_key(laptop.key_params(window), ROUTE, &laptop.route)
        .await;
    assert_eq!(code(&outcome), "fed_operator_app_only");
    laptop.route = CancellationToken::new();
    laptop
        .assert_both_steps_are_stale(window, &mut link, "the route ended")
        .await;
}

#[tokio::test]
async fn the_yes_ends_when_the_safety_level_changes() {
    let laptop = Laptop::new();
    for changed in [
        answer(SafetyLevel::Locked, true),
        // Any difference counts, not only the level's name.
        answer(SafetyLevel::Balanced, false),
    ] {
        laptop.levels.set(SafetyLevel::Balanced);
        let window = laptop.pair_with_alfonso().await;
        let mut link = laptop.connect(&laptop.servers[0]).await;
        *laptop.levels.answer.lock().unwrap() = Ok(changed);
        laptop
            .assert_both_steps_are_stale(window, &mut link, "another level")
            .await;
        laptop.levels.set(SafetyLevel::Balanced);
        laptop
            .assert_both_steps_are_stale(window, &mut link, "changed back")
            .await;
        laptop.unpair(laptop.server());
    }
}

#[tokio::test]
async fn the_yes_does_not_count_while_the_safety_level_cannot_be_read() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    *laptop.levels.answer.lock().unwrap() = Err("owner_required".into());
    laptop
        .assert_both_steps_are_stale(window, &mut link, "a failed read")
        .await;
    laptop.levels.set(SafetyLevel::Balanced);
    laptop.levels.hangs.store(true, Ordering::SeqCst);
    let request = app_request(&laptop, window);
    tokio::time::pause();
    let started = Instant::now();
    assert!(
        crate::kept_yes::covered(&laptop.rig.fixture.store, &request)
            .await
            .is_none()
    );
    assert_eq!(started.elapsed().as_secs(), 3, "no answer in time");
}

/// The pairing itself is right, and the question still names Alfonso. Only the
/// yes isn't kept.
#[tokio::test]
async fn without_a_safety_level_before_the_question_nothing_is_kept() {
    let laptop = Laptop::new();
    *laptop.levels.answer.lock().unwrap() = Err("owner_required".into());
    let window = laptop.pair_with_alfonso().await;
    assert_eq!(laptop.levels.reads.load(Ordering::SeqCst), 1);
    assert!(laptop.questions.lock().unwrap()[0].contains("this computer and Alfonso"));
    laptop.levels.set(SafetyLevel::Balanced);
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop
        .assert_both_steps_are_stale(window, &mut link, "no level to compare with")
        .await;
}

#[tokio::test]
async fn an_answer_without_the_systems_question_is_not_kept() {
    let laptop = Laptop::new();
    let window = laptop
        .pair(
            laptop.server(),
            Some(laptop.alfonso()),
            Err(OperatorConfirmError::PresenceUnsupportedPlatform),
        )
        .await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop
        .assert_both_steps_are_stale(window, &mut link, "typed")
        .await;
}

#[tokio::test]
async fn after_a_panic_the_yes_does_not_count() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut link = laptop.connect(&laptop.servers[0]).await;
    laptop.rig.fixture.store.kept_yeses.poison();
    laptop
        .assert_both_steps_are_stale(window, &mut link, "a poisoned lock")
        .await;
}

/// A refusal for a reason of its own keeps the yes for the next try.
#[tokio::test]
async fn another_refusal_does_not_use_the_yes_up() {
    let laptop = Laptop::new();
    // Another connected computer must not stand in for the new one.
    let mut older = laptop.connect(&laptop.rig.confirmer).await;
    let window = laptop.pair_with_alfonso().await;
    for _ in 0..2 {
        for outcome in [
            laptop
                .add_app(laptop.add_params(window), ROUTE, &laptop.route)
                .await,
            laptop
                .send_key(laptop.key_params(window), ROUTE, &laptop.route)
                .await,
        ] {
            let HandlerOutcome::ErrorWithDetail { code, detail, .. } = &outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(code, "fed_peer_unreachable");
            assert_eq!(*detail, json!({"retryable": true}));
        }
    }
    batch_tests::no_frame(&mut older).await;

    let mut link = laptop.connect(&laptop.servers[0]).await;
    let busy = laptop.rig.hub.arbiter.device(laptop.app()).unwrap();
    let outcome = laptop
        .add_app(laptop.add_params(window), ROUTE, &laptop.route)
        .await;
    assert_eq!(code(&outcome), "fed_pairing_busy");
    drop(busy);
    let busy = laptop.rig.hub.approval_keys.device(laptop.app()).unwrap();
    let outcome = laptop
        .send_key(laptop.key_params(window), ROUTE, &laptop.route)
        .await;
    assert_eq!(code(&outcome), "fed_busy");
    drop(busy);

    laptop.assert_both_steps_run(window, &mut link).await;
}

/// One call can't say twice where its yes comes from.
#[tokio::test]
async fn a_window_and_a_typed_confirmation_exclude_each_other() {
    let laptop = Laptop::new();
    let window = laptop.pair_with_alfonso().await;
    let mut both = laptop.key_params(window);
    both["confirm"] = json!("00".repeat(16));
    let mut null = laptop.key_params(window);
    null["window_id"] = Value::Null;
    for params in [both, null] {
        let outcome = laptop.send_key(params, ROUTE, &laptop.route).await;
        assert_eq!(code(&outcome), "fed_bad_request");
    }
    for extra in [
        json!({"device": laptop.app().fingerprint(), "window_id": window}),
        json!({"device_key": laptop.app().to_hex(), "request_id": "00".repeat(16), "window_id": null}),
    ] {
        assert!(serde_json::from_value::<b::BatchOpenParams>(extra).is_err());
    }
}

/// Alfonso can always go on without `app`: no refusal of it uses the window's
/// answer up, and none of them asks.
#[tokio::test]
async fn a_refused_app_leaves_the_window_answerable() {
    let laptop = Laptop::new();
    let (window, answer) = laptop.show_code(laptop.server());
    let live = || Some(laptop.route.clone());
    let dead = CancellationToken::new();
    dead.cancel();
    let app = |member: &str, value: Value| {
        let mut app = laptop.alfonso();
        app[member] = value;
        app
    };
    let phone = laptop.rig.fixture.phone;
    let unknown = DeviceKeypair::generate().unwrap().public().to_hex();
    let not_on_the_curve = STANDARD.encode([4; 65]);
    let plain = json!({"window_id": window.id, "match": true});
    for (why, route, app, extra, expected) in [
        (
            "no stamp",
            None,
            laptop.alfonso(),
            json!({}),
            "fed_not_authorized",
        ),
        (
            "a dead route",
            Some(dead),
            laptop.alfonso(),
            json!({}),
            "fed_not_authorized",
        ),
        (
            "the codes differ",
            live(),
            laptop.alfonso(),
            json!({"match": false}),
            "fed_bad_request",
        ),
        (
            "no app key",
            live(),
            json!({"approval_key": approval_key(5)}),
            json!({}),
            "fed_bad_request",
        ),
        (
            "a null app",
            live(),
            Value::Null,
            json!({}),
            "fed_bad_request",
        ),
        (
            "a null approval key",
            live(),
            app("approval_key", Value::Null),
            json!({}),
            "fed_bad_request",
        ),
        (
            "an unknown member",
            live(),
            app("name", json!("Alfonso")),
            json!({}),
            "fed_bad_request",
        ),
        (
            "a short app key",
            live(),
            app("device_key", json!("ab")),
            json!({}),
            "fed_bad_request",
        ),
        (
            "a short approval key",
            live(),
            app("approval_key", json!("ab")),
            json!({}),
            "fed_bad_request",
        ),
        (
            "no point of the curve",
            live(),
            app("approval_key", json!(not_on_the_curve)),
            json!({}),
            "fed_bad_request",
        ),
        (
            "not in the account",
            live(),
            app("device_key", json!(unknown)),
            json!({}),
            "fed_not_account_device",
        ),
        (
            "a phone",
            live(),
            app("device_key", json!(phone.to_hex())),
            json!({}),
            "fed_class_not_allowed",
        ),
        (
            "a computer",
            live(),
            app("device_key", json!(laptop.server().to_hex())),
            json!({}),
            "fed_class_not_allowed",
        ),
        (
            "too much for one question",
            live(),
            laptop.alfonso(),
            json!({"allow_remote_pairing": true}),
            "fed_bad_request",
        ),
        (
            "no such window",
            live(),
            laptop.alfonso(),
            json!({"window_id": window.id + 1}),
            "fed_pairing_not_found",
        ),
    ] {
        let mut params = plain.clone();
        params["app"] = app;
        for (name, value) in extra.as_object().unwrap() {
            params[name] = value.clone();
        }
        let outcome = laptop.confirm(params, route, Ok(())).await;
        assert_eq!(code(&outcome), expected, "{why}");
    }
    assert!(laptop.questions.lock().unwrap().is_empty());
    assert_eq!(laptop.levels.reads.load(Ordering::SeqCst), 0);

    let outcome = laptop.confirm(plain, live(), Ok(())).await;
    assert!(
        matches!(outcome, HandlerOutcome::Response(_)),
        "{outcome:?}"
    );
    assert!(matches!(
        answer.await.unwrap(),
        OperatorAnswer::Match { .. }
    ));
    let questions = laptop.questions.lock().unwrap();
    assert!(
        questions[0].starts_with("Pair this computer with \"Build server\""),
        "{questions:?}"
    );
    assert_eq!(
        laptop.levels.reads.load(Ordering::SeqCst),
        0,
        "without app the level isn't read"
    );
}
