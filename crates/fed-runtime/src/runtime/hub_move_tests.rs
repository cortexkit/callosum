use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use fed_core::frame::{HubAnnouncement, HubChoice};
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;

const OTHER: &str = "11111111111111111111111111111111";
/// Stands for the random request key in the published samples.
const SAMPLE_KEY: &str = "0123456789abcdef0123456789abcdef";
/// The year 2100, so that a sample's hold is always live.
const HOLD_UNTIL: i64 = 4_102_444_800_000;
/// A hang guard for something that should happen.
const SOON: Duration = Duration::from_secs(30);

type Answer = Result<Value, LocalManagementCallError>;
type Script = Box<dyn FnOnce() -> Answer + Send>;

fn refusal(code: Option<&str>, detail: Value) -> LocalManagementCallError {
    LocalManagementCallError {
        code: code.map(str::to_owned),
        message: "a downstream text that must not reach the caller".into(),
        detail: Some(detail).filter(|detail| !detail.is_null()),
    }
}

/// Agents and Projects. It grants and ends every hold unless a script answers first.
#[derive(Default)]
struct Holds {
    absent: AtomicBool,
    scripts: StdMutex<VecDeque<Script>>,
    calls: StdMutex<Vec<(String, String)>>,
    /// The calls as the published samples show them.
    recorded: StdMutex<Vec<Value>>,
    /// Keeps each request without an answer until the test lets it go.
    gate: StdMutex<Option<Arc<Semaphore>>>,
    entered: Notify,
}

impl Holds {
    fn script(&self, answer: impl FnOnce() -> Answer + Send + 'static) {
        self.scripts.lock().unwrap().push_back(Box::new(answer));
    }

    fn methods(&self) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        calls.iter().map(|(method, _)| method.clone()).collect()
    }

    /// The calls were exactly these, all with the same well-formed key.
    #[track_caller]
    fn assert_calls(&self, methods: &[&str], context: &str) {
        assert_eq!(self.methods(), methods, "{context}");
        let calls = self.calls.lock().unwrap();
        for (_, key) in calls.iter() {
            assert_eq!(key, &calls[0].1, "{context}");
            assert!(
                key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{context}: {key}"
            );
        }
    }
}

#[async_trait::async_trait]
impl MoveHolds for Holds {
    async fn usable(&self) -> bool {
        !self.absent.load(Ordering::SeqCst)
    }

    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError> {
        let mut request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["params"].as_object().unwrap().len(), 1);
        let method = request["method"].as_str().unwrap().to_owned();
        let key = request["params"]["request_key"]
            .as_str()
            .unwrap()
            .to_owned();
        self.calls.lock().unwrap().push((method.clone(), key));
        self.entered.notify_one();
        let gate = self.gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let script = self.scripts.lock().unwrap().pop_front();
        let answer = match script {
            Some(script) => script(),
            None if method == "hub.admit_move" => {
                Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
            }
            None => Ok(json!({"result": {"cleared": true}})),
        };
        request["params"]["request_key"] = json!(SAMPLE_KEY);
        match &answer {
            Ok(reply) => {
                let mut reply = reply.clone();
                if reply["result"]["hold_until_ms"].is_i64() {
                    reply["result"]["hold_until_ms"] = json!(HOLD_UNTIL);
                }
                request["reply"] = reply;
            }
            Err(error) if error.code.is_some() => {
                let mut sample = json!({"code": error.code, "message": "(any text)"});
                if let Some(detail) = &error.detail {
                    sample["detail"] = detail.clone();
                }
                request["error"] = sample;
            }
            Err(_) => request["no_answer"] = json!(true),
        }
        self.recorded.lock().unwrap().push(request);
        answer.map(|reply| serde_json::to_vec(&reply).unwrap())
    }
}

/// A computer called Workshop in its account, paired with one called Studio.
struct Rig {
    f: InventoryFixture,
    account: crate::runtime::qr_pairing_tests::Fixture,
    holds: Arc<Holds>,
    peer: PublicKey,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let peer = PublicKey::from_hex(&"42".repeat(32)).unwrap();
        let account = crate::runtime::qr_pairing_tests::Fixture::new();
        let f = InventoryFixture::with_named_peer(
            tag,
            peer,
            "Studio",
            account.store.clone(),
            account.local.clone(),
        );
        let rig = Self {
            f,
            account,
            holds: Arc::default(),
            peer,
        };
        rig.rename_own("Workshop");
        let row = rig
            .store()
            .roster_upsert(peer, RosterEntry::local(LocalTrust::Verified, 1))
            .unwrap();
        crate::store::roster_cli_set_class(
            &rig.account.path,
            peer,
            row.roster_version,
            None,
            DeviceClass::Computer.as_str(),
        )
        .unwrap();
        let entry = rig.store().roster_entry(peer).unwrap().unwrap();
        rig.f.runtime.publish_roster_entry_startup(peer, entry);
        rig
    }

    fn store(&self) -> &Arc<FedStore> {
        &self.f.shared.store
    }

    fn sql(&self, statements: &str) {
        rusqlite::Connection::open(&self.account.path)
            .unwrap()
            .execute_batch(statements)
            .unwrap();
    }

    fn rename_own(&self, name: &str) {
        let binding = self.store().qr_account_binding().unwrap().unwrap();
        self.store()
            .rdv_apply_own_registry_name_bound(self.account.local.public(), name, Some(&binding))
            .unwrap();
    }

    fn own(&self) -> String {
        self.f.runtime.own_fingerprint()
    }

    fn choose(&self, fingerprint: Option<&str>) {
        self.store()
            .hub_set(fingerprint, &self.own(), None)
            .unwrap();
    }

    fn choice(&self) -> Option<HubChoice> {
        self.store().hub_read().unwrap().map(|hub| hub.choice)
    }

    fn shown(&self) -> String {
        shown_main(&self.own(), &self.f.runtime.hub_role().unwrap())
    }

    fn to_self(&self) -> Value {
        json!({"self": true, "shown_main": self.shown()})
    }

    fn to_peer(&self) -> Value {
        json!({"fingerprint": self.peer.fingerprint(), "shown_main": self.shown()})
    }

    async fn ask<Fut>(&self, params: Value, confirm: impl FnOnce(Question) -> Fut) -> HandlerOutcome
    where
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        let holds: Arc<dyn MoveHolds> = self.holds.clone();
        direct(
            Some((self.f.runtime.clone(), holds)),
            Some(&Principal::Direct),
            &json!({ "params": params }),
            confirm,
        )
        .await
    }

    async fn yes(&self, params: Value) -> HandlerOutcome {
        self.ask(params, |_| async { Ok(()) }).await
    }

    fn start(&self, params: Value) -> tokio::task::JoinHandle<HandlerOutcome> {
        let holds: Arc<dyn MoveHolds> = self.holds.clone();
        let runtime = self.f.runtime.clone();
        tokio::spawn(async move {
            direct(
                Some((runtime, holds)),
                Some(&Principal::Direct),
                &json!({ "params": params }),
                |_| async { Ok(()) },
            )
            .await
        })
    }
}

fn error(outcome: HandlerOutcome) -> (String, Value) {
    match outcome {
        HandlerOutcome::Error { code, .. } => (code, Value::Null),
        HandlerOutcome::ErrorWithDetail { code, detail, .. } => (code, detail),
        other => panic!("expected a refusal: {other:?}"),
    }
}

#[track_caller]
fn assert_done(outcome: HandlerOutcome) {
    assert!(
        matches!(&outcome, HandlerOutcome::Response(body) if body == b"{}"),
        "{outcome:?}"
    );
}

/// The reference is a published value: callers of a later version still have to find
/// the choice that an earlier one named.
#[test]
fn hub_move_reference_covers_every_member_of_the_choice() {
    let choice = |kind: &str, fingerprint: Option<&str>, generation, set_by: &str| HubChoice {
        kind: kind.into(),
        fingerprint: fingerprint.map(str::to_owned),
        generation,
        set_by: set_by.into(),
    };
    let set_by = "22222222222222222222222222222222";
    let chosen = choice("computer", Some(OTHER), 3, set_by);
    let shared = |choice: Option<&HubChoice>, role_revision| EffectiveHubRole {
        role_revision,
        choice: EffectiveHubChoice::Shared(
            choice
                .cloned()
                .map(|choice| HubAnnouncement { choice, pin: None }),
        ),
    };
    for (canonical, choice) in [
        (
            format!(
                r#"{{"computer":"{OTHER}","fingerprint":null,"generation":"0","kind":"absent","set_by":null}}"#
            ),
            None,
        ),
        (
            format!(
                r#"{{"computer":"{OTHER}","fingerprint":"{OTHER}","generation":"3","kind":"computer","set_by":"{set_by}"}}"#
            ),
            Some(&chosen),
        ),
        (
            format!(
                r#"{{"computer":"{OTHER}","fingerprint":null,"generation":"4","kind":"none","set_by":"{set_by}"}}"#
            ),
            Some(&choice("none", None, 4, set_by)),
        ),
    ] {
        assert_eq!(
            shown_main(OTHER, &shared(choice, 0)),
            hex::encode(Sha256::digest(canonical.as_bytes()))
        );
    }
    let mut seen = std::collections::BTreeSet::from([
        shown_main(OTHER, &shared(Some(&chosen), 0)),
        shown_main(set_by, &shared(Some(&chosen), 0)),
    ]);
    for other in [
        choice("computer", Some(set_by), 3, set_by),
        choice("computer", Some(OTHER), 4, set_by),
        choice("computer", Some(OTHER), 3, OTHER),
    ] {
        seen.insert(shown_main(OTHER, &shared(Some(&other), 0)));
    }
    assert_eq!(seen.len(), 5);

    let remote = choice("computer", Some(set_by), 3, set_by);
    let detached = EffectiveHubRole {
        role_revision: 1,
        choice: EffectiveHubChoice::Detached(crate::store::DetachedHubRole {
            fingerprint: OTHER.into(),
            generation: "007".into(),
            pin: None,
            pending_leave: None,
        }),
    };
    for (role, expected) in [
        (
            shared(Some(&remote), 0),
            "6553b1c4ab10e6c090677daaafe8d60a2e44fc2c8861cc1e0726e2af75858db1",
        ),
        (
            detached,
            "3e6e07b8d7d295a8ebee683a23f124f650548121f1365caa8f0641a6eeb0d6b4",
        ),
        (
            shared(Some(&remote), 2),
            "d6fd66d89266338ed6a08c14732d720e512d53678af8df74e2d5dfac40706efd",
        ),
    ] {
        assert_eq!(shown_main(OTHER, &role), expected);
    }
}

#[tokio::test]
async fn hub_move_belongs_to_direct_callers_and_takes_no_other_params() {
    let rig = Rig::new("hub-move-callers");
    let no_question = |_| async { panic!("nobody may be asked") };
    let call = |caller, params: Value| {
        let holds: Arc<dyn MoveHolds> = rig.holds.clone();
        let runtime = rig.f.runtime.clone();
        async move {
            direct(
                Some((runtime, holds)),
                caller,
                &json!({ "params": params }),
                no_question,
            )
            .await
        }
    };
    let own_route = Principal::Reserved {
        module_id: "callosum".into(),
    };
    for caller in [None, Some(&own_route)] {
        assert_eq!(
            error(call(caller, rig.to_self()).await).0,
            "fed_not_authorized"
        );
        let read = read(Some(rig.f.runtime.clone()), caller, &json!({"params": {}})).await;
        assert_eq!(error(read).0, "fed_not_authorized");
    }
    let shown = rig.shown();
    for params in [
        json!({}),
        json!({"self": true}),
        json!({"shown_main": shown}),
        json!({"self": false, "shown_main": shown}),
        json!({"clear": true, "shown_main": shown}),
        json!({"self": true, "shown_main": shown.to_uppercase()}),
        json!({"self": true, "shown_main": shown[..63]}),
        json!({"fingerprint": "Studio", "shown_main": shown}),
        json!({"self": true, "fingerprint": OTHER, "shown_main": shown}),
        json!({"self": true, "shown_main": shown, "after_pairing": true}),
        json!({"self": true, "shown_main": shown, "only_if_lone": true}),
    ] {
        assert_eq!(
            error(call(Some(&Principal::Direct), params.clone()).await).0,
            "fed_bad_request",
            "{params}"
        );
    }
    rig.holds.assert_calls(&[], "refused callers");
    assert_done(rig.yes(rig.to_self()).await);
}

/// Without the live capability nothing has started, so the caller may choose another way.
#[tokio::test]
async fn hub_move_without_agents_and_projects_asks_and_saves_nothing() {
    let rig = Rig::new("hub-move-absent");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    rig.holds.absent.store(true, Ordering::SeqCst);
    let refused = rig
        .ask(rig.to_self(), |_| async { panic!("nobody may be asked") })
        .await;
    assert_eq!(error(refused).0, "hub_move_unavailable");
    rig.holds.assert_calls(&[], "absent");
    assert_eq!(rig.store().hub_move_pending().unwrap(), None);
    assert_eq!(rig.choice(), before);

    rig.holds.absent.store(false, Ordering::SeqCst);
    assert_done(rig.yes(rig.to_self()).await);
}

/// A first choice on a computer without paired ones still asks here. The setting
/// can skip a later question but does not answer one already opened.
#[tokio::test]
async fn hub_move_honors_the_setting_and_the_direct_fallback() {
    let rig = Rig::new("hub-move-setting");
    rig.store().roster_delete(rig.peer).unwrap();
    assert!(rig.f.runtime.hub_can_set_self_unconfirmed().unwrap());
    let fixture = &rig.f;
    let declined = rig
        .ask(rig.to_self(), |question| async move {
            assert_eq!(
                question.english(),
                "Make \"Workshop\" the hub for all your computers?"
            );
            fixture.apply_settings(json!({"devices": {"confirm_hub_change": false}}));
            Err(OperatorConfirmError::Declined)
        })
        .await;
    assert_eq!(error(declined).0, "fed_operator_confirmation_refused");
    rig.holds.assert_calls(&[], "declined");
    assert_eq!(rig.choice(), None);

    let mut changes = rig.store().management_signals.subscribe_hub();
    let silent = |_| async { panic!("the setting switched the question off") };
    assert_done(rig.ask(rig.to_self(), silent).await);
    rig.holds.assert_calls(&["hub.admit_move"], "setting");
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();

    // It is the main computer now, so there is nothing to ask, hold or write.
    let chosen = rig.choice();
    rig.f
        .apply_settings(json!({"devices": {"confirm_hub_change": true}}));
    assert_done(rig.ask(rig.to_self(), silent).await);
    rig.holds.assert_calls(&["hub.admit_move"], "already main");
    assert_eq!(rig.choice(), chosen);
    assert!(!changes.has_changed().unwrap());

    rig.choose(Some(OTHER));
    assert_done(
        rig.ask(rig.to_self(), |_| async {
            Err(OperatorConfirmError::PresenceUnsupportedPlatform)
        })
        .await,
    );
    assert_eq!(rig.holds.methods(), ["hub.admit_move", "hub.admit_move"]);
    assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
}

/// Whatever the person was shown must still be true when the choice is written, both
/// after the question and after the wait for the hold.
#[tokio::test]
async fn hub_move_refuses_whatever_changed_during_the_question_or_the_hold() {
    #[derive(Clone, Copy, Debug)]
    enum Change {
        Other,
        SameAgain,
        LeftAndRejoined,
        Cleared,
        PairedAgain,
        Unpaired,
        PeerRenamed,
        OwnRenamed,
    }
    for change in [
        Change::Other,
        Change::SameAgain,
        Change::LeftAndRejoined,
        Change::Cleared,
        Change::PairedAgain,
        Change::Unpaired,
        Change::PeerRenamed,
        Change::OwnRenamed,
    ] {
        for held in [false, true] {
            let context = format!("{change:?}, held: {held}");
            let rig = Arc::new(Rig::new("hub-move-changed"));
            let original = "33333333333333333333333333333333";
            rig.choose(Some(original));
            let params = match change {
                Change::OwnRenamed => rig.to_self(),
                _ => rig.to_peer(),
            };
            let shown_before = params.clone();
            let changing = Arc::downgrade(&rig);
            let apply = move || {
                let rig = changing.upgrade().unwrap();
                match change {
                    Change::Other => rig.choose(Some(OTHER)),
                    Change::SameAgain => {
                        rig.choose(Some(OTHER));
                        rig.choose(Some(original));
                    }
                    Change::LeftAndRejoined => rig.sql(
                        "BEGIN; INSERT INTO hub_detachment (singleton, previous_generation, finalized)
                         VALUES (1, '007', 1); COMMIT;
                         DELETE FROM hub_detachment;",
                    ),
                    Change::Cleared => rig.choose(None),
                    // Only the store knows yet, so its transaction has to notice.
                    Change::PairedAgain => {
                        rig.sql("UPDATE roster SET ceremony_counter = ceremony_counter + 1")
                    }
                    Change::Unpaired => {
                        rig.store().roster_delete(rig.peer).unwrap();
                    }
                    Change::PeerRenamed => rig
                        .f
                        .runtime
                        .publish_paired_names([(rig.peer, "Attic".to_owned())]),
                    Change::OwnRenamed => rig.rename_own("Attic"),
                }
            };
            let outcome = if held {
                rig.holds.script(move || {
                    apply();
                    Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
                });
                rig.yes(params).await
            } else {
                rig.ask(params, |_| async move {
                    apply();
                    Ok(())
                })
                .await
            };
            let (code, detail) = error(outcome);
            let expected = match change {
                Change::Other => ("hub_choice_changed", json!({ "fingerprint": OTHER })),
                Change::SameAgain | Change::LeftAndRejoined => {
                    ("hub_choice_changed", json!({ "fingerprint": original }))
                }
                Change::Cleared => ("hub_choice_changed", Value::Null),
                Change::PairedAgain | Change::Unpaired => ("fed_not_paired", detail.clone()),
                Change::PeerRenamed | Change::OwnRenamed => ("fed_target_unavailable", Value::Null),
            };
            assert_eq!(
                (code.as_str(), &detail),
                (expected.0, &expected.1),
                "{context}"
            );
            match change {
                // A name that only the running program knows is checked at the end.
                Change::PeerRenamed => rig
                    .holds
                    .assert_calls(&["hub.admit_move", "hub.cancel_move"], &context),
                _ if held => rig
                    .holds
                    .assert_calls(&["hub.admit_move", "hub.cancel_move"], &context),
                _ => rig.holds.assert_calls(&[], &context),
            }
            assert_eq!(rig.store().hub_move_pending().unwrap(), None, "{context}");
            let now = rig.choice().unwrap();
            assert_ne!(now.fingerprint, Some(rig.peer.fingerprint()), "{context}");
            assert_ne!(now.fingerprint, Some(rig.own()), "{context}");
            if matches!(change, Change::LeftAndRejoined) {
                assert_eq!(
                    error(rig.yes(shown_before.clone()).await),
                    (
                        "hub_choice_changed".into(),
                        json!({"fingerprint": original})
                    )
                );
                rig.sql(
                    "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
                     VALUES (1, '007', 1)",
                );
                let reply = read(
                    Some(rig.f.runtime.clone()),
                    Some(&Principal::Direct),
                    &json!({"params": {}}),
                )
                .await;
                let HandlerOutcome::Response(body) = reply else {
                    panic!("{reply:?}")
                };
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"fingerprint": rig.own(), "shown_main": rig.shown()})
                );
                assert_eq!(
                    error(rig.yes(shown_before).await),
                    (
                        "hub_choice_changed".into(),
                        json!({"fingerprint": rig.own()})
                    )
                );
                assert_done(
                    rig.ask(rig.to_self(), |_| async {
                        panic!("no question while detached and selecting this computer")
                    })
                    .await,
                );
                assert_eq!(
                    error(rig.yes(rig.to_peer()).await).0,
                    "hub_leave_unavailable"
                );
                rig.sql("DELETE FROM hub_detachment");
                assert_done(rig.yes(rig.to_peer()).await);
            }
        }
    }
}

#[tokio::test]
async fn hub_move_ends_its_own_hold_unless_agents_and_projects_refused_it() {
    let past = i64::try_from(fed_core::time::now_ms()).unwrap();
    let lost = || Err(refusal(None, Value::Null));
    let scripts: Vec<(&str, Answer, &str, Value, bool)> = vec![
        (
            "a Fonso moves",
            Err(refusal(Some("agent_move_open"), json!({"moves": ["1"]}))),
            "agent_move_open",
            Value::Null,
            false,
        ),
        (
            "still catching up",
            Err(refusal(Some("backfill_incomplete"), Value::Null)),
            "backfill_incomplete",
            Value::Null,
            false,
        ),
        (
            "someone else's hold",
            Err(refusal(
                Some("hub_move_held"),
                json!({"hold_until_ms": 5, "request_key": "theirs"}),
            )),
            "hub_move_held",
            json!({"hold_until_ms": 5}),
            false,
        ),
        (
            "an ended key",
            Err(refusal(Some("request_key_reused"), Value::Null)),
            "request_key_reused",
            Value::Null,
            false,
        ),
        ("a lost answer", lost(), "", Value::Null, true),
        (
            "a refusal of a later version",
            Err(refusal(Some("moon_phase"), json!({"secret": 1}))),
            "",
            Value::Null,
            true,
        ),
        ("no body", Ok(json!({})), "", Value::Null, true),
        (
            "not admitted",
            Ok(json!({"result": {"admitted": false, "hold_until_ms": HOLD_UNTIL}})),
            "",
            Value::Null,
            true,
        ),
        (
            "a hold that is over",
            Ok(json!({"result": {"admitted": true, "hold_until_ms": past}})),
            "",
            Value::Null,
            true,
        ),
    ];
    let turned_away = [
        "write_not_permitted",
        "caller_forbidden",
        "invalid_request",
        "invalid_params",
    ];
    let rig = Rig::new("hub-move-admission");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    for (context, answer, code, detail, cancelled) in scripts {
        rig.holds.calls.lock().unwrap().clear();
        rig.holds.script(move || answer);
        let refused = error(rig.yes(rig.to_peer()).await);
        if cancelled {
            assert_eq!(refused.0, "fed_target_unavailable", "{context}");
            assert_eq!(refused.1["causes"][0]["code"], "part_not_answering");
            assert_eq!(refused.1["causes"][0]["started"], "no", "{context}");
            assert!(!refused.1.to_string().contains("secret"));
            rig.holds
                .assert_calls(&["hub.admit_move", "hub.cancel_move"], context);
        } else {
            assert_eq!(refused, (code.to_owned(), detail), "{context}");
            rig.holds.assert_calls(&["hub.admit_move"], context);
        }
        assert_eq!(rig.store().hub_move_pending().unwrap(), None, "{context}");
        assert_eq!(rig.choice(), before, "{context}");
    }
    for code in turned_away {
        rig.holds.calls.lock().unwrap().clear();
        rig.holds
            .script(move || Err(refusal(Some(code), Value::Null)));
        let refused = error(rig.yes(rig.to_peer()).await);
        assert_eq!(refused.0, "fed_target_unavailable", "{code}");
        assert_eq!(refused.1["causes"][0]["started"], "no", "{code}");
        rig.holds.assert_calls(&["hub.admit_move"], code);
        assert_eq!(rig.store().hub_move_pending().unwrap(), None, "{code}");
    }
    assert_done(rig.yes(rig.to_peer()).await);
}

/// Every recorded answer of Agents and Projects, decoded as in production. The recorded
/// times count from the epoch, so the decoder gets the clock of the recording.
#[test]
fn hub_move_reads_every_recorded_answer_of_agents_and_projects() {
    const RECORDED_AT: i64 = 700;
    let samples = |text| serde_json::from_str::<Vec<Value>>(text).unwrap();
    let answer = |reply: &Value| -> Result<Vec<u8>, LocalManagementCallError> {
        if reply.get("code").is_none() {
            return Ok(serde_json::to_vec(reply).unwrap());
        }
        let body: subc_protocol::ErrorBody = serde_json::from_value(reply.clone()).unwrap();
        Err(subc_client_rs::CallError::Module(body).into())
    };
    // The request that this module would send for the recorded key, if there is one.
    let assert_request = |sample: &Value| {
        if let Some(key) = sample["request"]["request_key"].as_str() {
            let sent = hold_call(sample["op"].as_str().unwrap(), key);
            assert_eq!(
                serde_json::from_slice::<Value>(&sent).unwrap(),
                json!({"method": sample["op"], "params": sample["request"]})
            );
        }
    };

    let admissions = samples(include_str!(
        "../../../../test-vectors/entorhinal-hub-move-v1.3/admit-move.json"
    ));
    assert_eq!(admissions.len(), 18);
    for sample in &admissions {
        assert_request(sample);
        let reply = &sample["reply"];
        let read = read_admission(answer(reply), RECORDED_AT);
        if let Some(until) = reply["result"]["hold_until_ms"].as_i64() {
            assert!(
                matches!(read, Admission::Held { until_ms } if until_ms == until),
                "{sample}"
            );
            // The same answer is no hold any more once its time has come.
            assert!(matches!(
                read_admission(answer(reply), until),
                Admission::Unclear
            ));
            continue;
        }
        let Admission::Refused(refusal) = read else {
            panic!("a refusal means that there is no hold: {sample}")
        };
        let code = reply["code"].as_str().unwrap();
        match code {
            "hub_move_held" => assert_eq!(
                error(refusal.unwrap()),
                (
                    code.into(),
                    json!({"hold_until_ms": reply["detail"]["hold_until_ms"]})
                )
            ),
            "agent_move_open" | "backfill_incomplete" | "request_key_reused" => {
                assert_eq!(error(refusal.unwrap()), (code.into(), Value::Null));
            }
            _ => assert!(refusal.is_none(), "{sample}"),
        }
    }

    let cancellations = samples(include_str!(
        "../../../../test-vectors/entorhinal-hub-move-v1.3/cancel-move.json"
    ));
    assert_eq!(cancellations.len(), 10);
    for sample in &cancellations {
        assert_request(sample);
        let reply = &sample["reply"];
        assert_eq!(
            settles(&answer(reply)),
            reply["result"]["cleared"].is_boolean(),
            "{sample}"
        );
    }
}

/// A caller that goes away after the yes doesn't cut the change in half, and neither a
/// second change nor the recovery touches a running one.
#[tokio::test]
async fn hub_move_finishes_without_its_caller_and_before_the_next_one() {
    let rig = Rig::new("hub-move-cancelled");
    rig.choose(Some(OTHER));
    let gate = Arc::new(Semaphore::new(0));
    *rig.holds.gate.lock().unwrap() = Some(gate.clone());
    let first = rig.start(rig.to_peer());
    let second_params = rig.to_self();
    tokio::time::timeout(SOON, rig.holds.entered.notified())
        .await
        .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let second = rig.start(second_params);
    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    let recovery = spawn_recovery(rig.f.shared.clone(), holds);
    tokio::time::sleep(Duration::from_millis(100)).await;
    rig.holds.assert_calls(&["hub.admit_move"], "waiting");
    assert_eq!(rig.choice().unwrap().fingerprint.as_deref(), Some(OTHER));

    gate.add_permits(10);
    let (code, detail) = error(tokio::time::timeout(SOON, second).await.unwrap().unwrap());
    assert_eq!(code, "hub_choice_changed");
    assert_eq!(detail["fingerprint"], rig.peer.fingerprint());
    tokio::time::timeout(SOON, recovery).await.unwrap().unwrap();
    rig.holds.assert_calls(&["hub.admit_move"], "finished");
    assert_eq!(
        rig.choice().unwrap().fingerprint,
        Some(rig.peer.fingerprint())
    );
    assert_eq!(rig.store().hub_move_pending().unwrap(), None);
}

/// The program ended between saving the key and writing the choice.
#[tokio::test]
async fn hub_move_ends_the_hold_of_a_cut_off_change_after_a_start() {
    let rig = Rig::new("hub-move-recovery");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    let holds = rig.holds.as_ref();
    let cut_off = || {
        let plan = rig
            .store()
            .hub_move_plan(rig.account.local.public(), Some(rig.peer))
            .unwrap();
        assert_eq!(
            rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
            HubMoveWrite::Done
        );
    };
    let pending = || rig.store().hub_move_pending().unwrap();
    cut_off();

    holds.absent.store(true, Ordering::SeqCst);
    assert!(!cancel_pending(rig.store(), holds).await);
    holds.assert_calls(&[], "absent");
    holds.absent.store(false, Ordering::SeqCst);
    holds.script(|| Err(refusal(None, Value::Null)));
    assert!(!cancel_pending(rig.store(), holds).await);
    assert_eq!(pending().as_deref(), Some(SAMPLE_KEY));

    // `cleared: false` settles it, too: the hold had ended by itself.
    holds.calls.lock().unwrap().clear();
    holds.script(|| Ok(json!({"result": {"cleared": false}})));
    tokio::time::timeout(SOON, recover(&rig.f.shared, holds))
        .await
        .unwrap();
    holds.assert_calls(&["hub.cancel_move"], "recovery");
    assert_eq!(holds.calls.lock().unwrap()[0].1, SAMPLE_KEY);
    assert_eq!((pending(), rig.choice()), (None, before.clone()));

    // A start with nothing left over asks for nothing.
    holds.calls.lock().unwrap().clear();
    recover(&rig.f.shared, holds).await;
    holds.assert_calls(&[], "nothing left");

    // The next change settles the old key before it asks for a hold of its own.
    cut_off();
    holds.script(|| Err(refusal(None, Value::Null)));
    assert_eq!(
        error(rig.yes(rig.to_peer()).await).0,
        "fed_target_unavailable"
    );
    holds.assert_calls(&["hub.cancel_move"], "not settled");
    assert_eq!(pending().as_deref(), Some(SAMPLE_KEY));
    assert_eq!(rig.choice(), before);
    holds.calls.lock().unwrap().clear();
    assert_done(rig.yes(rig.to_peer()).await);
    assert_eq!(holds.methods(), ["hub.cancel_move", "hub.admit_move"]);
    let calls = holds.calls.lock().unwrap().clone();
    assert_eq!(calls[0].1, SAMPLE_KEY);
    assert_ne!(calls[1].1, SAMPLE_KEY);
}

const REFUSE_CHOICE: &str = "CREATE TRIGGER refuse_choice BEFORE INSERT ON hub
     BEGIN SELECT RAISE(ABORT, 'refused'); END";

/// Only the saved key tells whether a write that failed left the choice as it was. If
/// the key can't be read, the hold stays.
#[tokio::test]
async fn hub_move_cancels_after_a_failed_write_only_if_the_key_proves_it() {
    let rig = Rig::new("hub-move-write");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    let started = |detail: &Value| detail["causes"][0]["started"].clone();

    rig.sql(REFUSE_CHOICE);
    let refused = error(rig.yes(rig.to_peer()).await);
    assert_eq!(refused.0, "fed_target_unavailable");
    assert_eq!(started(&refused.1), "no");
    rig.holds
        .assert_calls(&["hub.admit_move", "hub.cancel_move"], "refused write");
    assert_eq!(rig.store().hub_move_pending().unwrap(), None);
    assert_eq!(rig.choice(), before);
    rig.sql("DROP TRIGGER refuse_choice");

    rig.holds.calls.lock().unwrap().clear();
    let path = rig.account.path.clone();
    rig.holds.script(move || {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("ALTER TABLE hub_move_pending RENAME TO hidden")
            .unwrap();
        Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
    });
    let unknown = error(rig.yes(rig.to_peer()).await);
    assert_eq!(unknown.0, "fed_target_unavailable");
    assert_eq!(started(&unknown.1), "unknown");
    rig.holds
        .assert_calls(&["hub.admit_move"], "unreadable key");
    rig.sql("ALTER TABLE hidden RENAME TO hub_move_pending");
    // Now the key is there to read and proves that nothing was written.
    tokio::time::timeout(SOON, recover(&rig.f.shared, rig.holds.as_ref()))
        .await
        .unwrap();
    rig.holds
        .assert_calls(&["hub.admit_move", "hub.cancel_move"], "readable key");
    assert_eq!(rig.choice(), before);
    assert_done(rig.yes(rig.to_peer()).await);
}

/// The published samples: every reply of the real handlers, with the calls that they
/// made to Agents and Projects on the way.
#[tokio::test]
async fn hub_move_vectors_production_matches_published_samples() {
    fn answer(outcome: HandlerOutcome) -> (&'static str, Value) {
        match outcome {
            HandlerOutcome::Response(body) => ("reply", serde_json::from_slice(&body).unwrap()),
            HandlerOutcome::Error { code, message } => {
                ("error", json!({"code": code, "message": message}))
            }
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            } => (
                "error",
                json!({"code": code, "message": message, "detail": detail}),
            ),
            other => panic!("expected a unary outcome, got {other:?}"),
        }
    }
    async fn read_sample(
        runtime: Option<Arc<RendezvousRuntime>>,
        caller: Principal,
        params: Value,
    ) -> Value {
        let (member, body) =
            answer(read(runtime, Some(&caller), &json!({ "params": params })).await);
        json!({"operation": READ, "params": params, member: body})
    }
    async fn sample<Fut>(rig: &Rig, params: Value, confirm: impl FnOnce() -> Fut) -> Value
    where
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        rig.holds.recorded.lock().unwrap().clear();
        let mut prompt = None;
        let outcome = rig
            .ask(params.clone(), |question| {
                prompt = Some(question.english().to_owned());
                confirm()
            })
            .await;
        let (member, body) = answer(outcome);
        let mut sample = json!({"operation": MOVE, "params": params, member: body});
        if let Some(prompt) = prompt {
            sample["prompt"] = json!(prompt);
        }
        let calls = rig.holds.recorded.lock().unwrap().clone();
        if !calls.is_empty() {
            sample["agents_and_projects"] = json!(calls);
        }
        sample
    }
    let yes = || async { Ok(()) };
    let nobody_asked = || async { panic!("this sample asks nobody") };
    let other_module = || Principal::Reserved {
        module_id: "ckbus".into(),
    };

    let rig = Rig::new("hub-move-vectors");
    let mut cases = serde_json::Map::new();
    let mut references = Vec::new();
    let mut add = |name: &str, sample: Value| {
        assert!(cases.insert(name.into(), sample).is_none(), "{name}");
    };
    let mut reference = |rig: &Rig| {
        let choice: Option<HubChoice> = rig.choice();
        references.push(json!({
            "choice": {
                "computer": rig.own(),
                "kind": choice.as_ref().map_or("absent", |choice| choice.kind.as_str()),
                "fingerprint": choice.as_ref().and_then(|choice| choice.fingerprint.clone()),
                "generation": choice.as_ref().map_or(0, |choice| choice.generation).to_string(),
                "set_by": choice.as_ref().map(|choice| choice.set_by.clone()),
            },
            "shown_main": rig.shown(),
        }));
    };
    let runtime = || Some(rig.f.runtime.clone());

    add(
        "read_not_authorized",
        read_sample(runtime(), other_module(), json!({})).await,
    );
    add(
        "read_not_ready",
        read_sample(None, Principal::Direct, json!({})).await,
    );
    add(
        "read_unexpected_params",
        read_sample(runtime(), Principal::Direct, json!({"self": true})).await,
    );
    let read_now = || read_sample(runtime(), Principal::Direct, json!({}));
    add("read_no_choice", read_now().await);
    reference(&rig);
    add(
        "move_to_this_computer",
        sample(&rig, rig.to_self(), yes).await,
    );
    add("read_this_computer", read_now().await);
    reference(&rig);
    let first = rig.to_self();
    add(
        "already_main",
        sample(&rig, rig.to_self(), nobody_asked).await,
    );
    add(
        "move_to_paired_computer",
        sample(&rig, rig.to_peer(), yes).await,
    );
    add("read_paired_computer", read_now().await);
    reference(&rig);
    add(
        "choice_changed_before_the_question",
        sample(&rig, first, nobody_asked).await,
    );
    rig.choose(None);
    add("read_cleared", read_now().await);
    reference(&rig);
    add("choice_cleared_during_the_question", {
        rig.choose(Some(OTHER));
        sample(&rig, rig.to_self(), || async {
            rig.choose(None);
            Ok(())
        })
        .await
    });
    rig.choose(Some(OTHER));
    add(
        "same_computer_chosen_again_during_the_question",
        sample(&rig, rig.to_self(), || async {
            rig.choose(None);
            rig.choose(Some(OTHER));
            Ok(())
        })
        .await,
    );
    // The choice changes while Agents and Projects answers.
    let (store, own) = (rig.store().clone(), rig.own());
    rig.holds.script(move || {
        store.hub_set(Some(&own), &own, None).unwrap();
        Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
    });
    add(
        "choice_changed_during_the_hold",
        sample(&rig, rig.to_peer(), yes).await,
    );
    rig.choose(Some(OTHER));

    rig.holds.absent.store(true, Ordering::SeqCst);
    add(
        "unavailable",
        sample(&rig, rig.to_self(), nobody_asked).await,
    );
    rig.holds.absent.store(false, Ordering::SeqCst);

    let shown = rig.shown();
    for (name, params) in [
        ("missing_reference", json!({"self": true})),
        (
            "two_selectors",
            json!({"self": true, "fingerprint": rig.peer.fingerprint(), "shown_main": shown}),
        ),
        (
            "clear_selector",
            json!({"clear": true, "shown_main": shown}),
        ),
        (
            "invalid_reference",
            json!({"self": true, "shown_main": "not-a-reference"}),
        ),
        (
            "not_paired",
            json!({"fingerprint": "44444444444444444444444444444444", "shown_main": shown}),
        ),
    ] {
        add(name, sample(&rig, params, nobody_asked).await);
    }
    for (name, caller, ready) in [
        ("not_authorized", other_module(), true),
        ("not_ready", Principal::Direct, false),
    ] {
        let holds: Arc<dyn MoveHolds> = rig.holds.clone();
        let params = rig.to_self();
        let (member, body) = answer(
            direct(
                ready.then(|| (rig.f.runtime.clone(), holds)),
                Some(&caller),
                &json!({ "params": params }),
                |_| async { panic!("this sample asks nobody") },
            )
            .await,
        );
        add(
            name,
            json!({"operation": MOVE, "params": params, member: body}),
        );
    }

    for (name, error) in [
        ("confirmation_declined", OperatorConfirmError::Declined),
        (
            "confirmation_timed_out",
            OperatorConfirmError::PresenceTimedOut,
        ),
        ("confirmation_busy", OperatorConfirmError::PresenceBusy),
        (
            "confirmation_setup_required",
            OperatorConfirmError::PresenceSetupRequired,
        ),
        (
            "confirmation_account_without_password",
            OperatorConfirmError::PresenceAccountWithoutPassword,
        ),
        (
            "confirmation_connection_lost",
            OperatorConfirmError::ConnectionLost,
        ),
        (
            "confirmation_unavailable",
            OperatorConfirmError::PresenceUnavailable,
        ),
        (
            "confirmation_app_only",
            OperatorConfirmError::PresenceAppOnly,
        ),
        (
            "confirmation_backoff_with_retry_after",
            OperatorConfirmError::Backoff {
                retry_after_ms: Some(5_000),
            },
        ),
        (
            "confirmation_backoff_without_retry_after",
            OperatorConfirmError::Backoff {
                retry_after_ms: None,
            },
        ),
    ] {
        // The text names a command of the system that the samples are made on.
        if cfg!(target_os = "linux") || name != "confirmation_account_without_password" {
            add(
                name,
                sample(&rig, rig.to_peer(), || async { Err(error) }).await,
            );
        }
    }

    for (name, code, detail) in [
        (
            "agent_move_open",
            Some("agent_move_open"),
            json!({"moves": ["00000000000000000000000000000001"]}),
        ),
        (
            "backfill_incomplete",
            Some("backfill_incomplete"),
            Value::Null,
        ),
        (
            "hub_move_held",
            Some("hub_move_held"),
            json!({"hold_until_ms": HOLD_UNTIL}),
        ),
        (
            "request_key_reused",
            Some("request_key_reused"),
            Value::Null,
        ),
        ("hold_answer_lost", None, Value::Null),
    ] {
        rig.holds.script(move || Err(refusal(code, detail)));
        add(name, sample(&rig, rig.to_peer(), yes).await);
    }

    // Another writer keeps the store busy until the hold is over.
    let path = rig.account.path.clone();
    rig.holds.script(move || {
        let busy = rusqlite::Connection::open(path).unwrap();
        busy.execute_batch("BEGIN IMMEDIATE").unwrap();
        let until = i64::try_from(fed_core::time::now_ms()).unwrap() + 2_000;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2_100));
            busy.execute_batch("ROLLBACK").unwrap();
        });
        Ok(json!({"result": {"admitted": true, "hold_until_ms": until}}))
    });
    add(
        "hold_ended_before_the_write",
        sample(&rig, rig.to_peer(), yes).await,
    );

    rig.sql(REFUSE_CHOICE);
    add("write_failed", sample(&rig, rig.to_peer(), yes).await);
    rig.sql("DROP TRIGGER refuse_choice");
    add(
        "computer_renamed_during_the_question",
        sample(&rig, rig.to_self(), || async {
            rig.rename_own("Attic");
            Ok(())
        })
        .await,
    );
    add(
        "pairing_changed_during_the_question",
        sample(&rig, rig.to_peer(), || async {
            rig.store().roster_delete(rig.peer).unwrap();
            Ok(())
        })
        .await,
    );
    let path = rig.account.path.clone();
    rig.holds.script(move || {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("ALTER TABLE hub_move_pending RENAME TO hidden")
            .unwrap();
        Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
    });
    add("outcome_unknown", sample(&rig, rig.to_self(), yes).await);

    let mut vectors = json!({
        "version": "hub-move-v1",
        "capability": CAPABILITY,
        "references": references,
        "cases": cases,
    });
    if let Some(output) = std::env::var_os("HUB_MOVE_VECTOR_OUTPUT") {
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).unwrap();
        let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
        std::fs::write(output.join("cases.json"), bytes).unwrap();
        return;
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/hub-move-v1/cases.json");
    let bytes = std::fs::read(path).unwrap();
    let published: Value = serde_json::from_slice(&bytes).unwrap();
    if cfg!(not(target_os = "linux")) {
        let name = "confirmation_account_without_password";
        vectors["cases"][name] = published["cases"][name].clone();
    }
    let produced = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    assert_eq!(String::from_utf8(bytes).unwrap(), produced);
}

/// A paired computer can announce a newer choice while the question is open.
#[tokio::test]
async fn hub_move_refuses_a_choice_that_came_from_another_computer() {
    let rig = Rig::new("hub-move-remote");
    rig.choose(Some(OTHER));
    let old = rig.choice().unwrap();
    let store = rig.store().clone();
    let peer = rig.peer;
    let counter = store.roster_ceremony_counter(peer).unwrap().unwrap();
    let hub = |generation| {
        Some(HubAnnouncement {
            choice: HubChoice {
                generation,
                ..old.clone()
            },
            pin: None,
        })
    };
    let receive = move |hub| {
        store
            .record_session_facts(
                peer,
                counter,
                fed_store::store::HubHelloAttempt {
                    role_revision: 0,
                    pairing: Some(counter),
                },
                &fed_core::frame::HelloAnnouncement {
                    hub,
                    ..Default::default()
                },
                fed_core::time::now_ms(),
            )
            .unwrap();
    };
    receive(hub(old.generation));
    let params = rig.to_self();
    let refused = rig
        .ask(params, |_| async {
            receive(hub(old.generation + 1));
            Ok(())
        })
        .await;
    let (code, detail) = error(refused);
    assert_eq!(code, "hub_choice_changed");
    assert_eq!(detail["fingerprint"], OTHER);
    assert_eq!(rig.choice().unwrap().generation, old.generation + 1);
    assert_done(rig.yes(rig.to_self()).await);
}
