use super::*;
use crate::devices_read::fixture::InventoryFixture;
use crate::roster::{DeviceClass, LocalTrust, RosterEntry};
use fed_core::frame::{HubAnnouncement, HubChoice};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize};

#[path = "hub_leave_tests.rs"]
mod hub_leave;
#[path = "hub_selection_vectors_tests.rs"]
mod selection_vectors;

fn unary_sample(operation: &str, params: Value, outcome: HandlerOutcome) -> Value {
    let (member, body) = match outcome {
        HandlerOutcome::Response(body) => ("reply", serde_json::from_slice(&body).unwrap()),
        HandlerOutcome::Error { code, message } => (
            "error",
            serde_json::to_value(subc_protocol::ErrorBody {
                code,
                message,
                detail: None,
            })
            .unwrap(),
        ),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => (
            "error",
            serde_json::to_value(subc_protocol::ErrorBody {
                code,
                message,
                detail: Some(detail),
            })
            .unwrap(),
        ),
        other => panic!("expected a unary outcome, got {other:?}"),
    };
    json!({"operation": operation, "params": params, member: body})
}

fn publish_cases(version: &str, cases: serde_json::Map<String, Value>) {
    let vectors = json!({"version": version, "cases": cases});
    let bytes = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    let output = std::env::var_os("HUB_CAMPAIGN_VECTOR_OUTPUT");
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = base
        .join(output.as_deref().map_or_else(
            || std::path::Path::new("../../test-vectors"),
            std::path::Path::new,
        ))
        .join(version);
    if output.is_some() {
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("cases.json"), &bytes).unwrap();
    } else {
        let published = crate::hub::tests::current_sample_wording(
            std::fs::read_to_string(path.join("cases.json")).unwrap(),
        );
        assert_eq!(published, bytes, "{version}");
    }
}

fn record_case(
    cases: &mut serde_json::Map<String, Value>,
    name: &str,
    sample: Value,
    code: Option<&str>,
) {
    assert_eq!(sample["error"]["code"].as_str(), code, "{name}: {sample}");
    assert!(cases.insert(name.to_owned(), sample).is_none(), "{name}");
}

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

/// Fonsos and Projects. It grants and ends every hold unless a script answers first.
#[derive(Default)]
struct Holds {
    absent: AtomicBool,
    target_unsupported: AtomicBool,
    checks_membership: AtomicBool,
    own_lists_supported: AtomicBool,
    scripts: StdMutex<VecDeque<Script>>,
    next_error: StdMutex<Option<ProviderError>>,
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

pub(in crate::runtime) fn timed_holds_for_hello_test() -> Arc<dyn MoveHolds> {
    Arc::new(Holds::default())
}

#[async_trait::async_trait]
impl MoveHolds for Holds {
    async fn usable(&self) -> bool {
        !self.absent.load(Ordering::SeqCst)
    }

    async fn call(&self, body: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError> {
        let mut request: Value = serde_json::from_slice(&body).unwrap();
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
            None if method == "hub.move_committed" => Ok(json!({"result": {}})),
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

    async fn connect(
        self: Arc<Self>,
        requirement: ProviderRequirement,
    ) -> Result<Box<dyn PinnedHolds>, ProviderError> {
        if self.absent.load(Ordering::SeqCst) {
            return Err(ProviderError::Unavailable);
        }
        if requirement == ProviderRequirement::TargetAdmission
            && self.target_unsupported.load(Ordering::SeqCst)
        {
            return Err(ProviderError::Unsupported);
        }
        Ok(Box::new(self))
    }
}

#[async_trait::async_trait]
impl PinnedHolds for Arc<Holds> {
    fn checks_membership(&self) -> bool {
        self.checks_membership.load(Ordering::SeqCst)
    }

    fn supports_own_lists(&self) -> bool {
        self.own_lists_supported.load(Ordering::SeqCst)
    }

    async fn call(&self, request: HubRequest<'_>) -> Result<HubReply, ProviderError> {
        let reply = MoveHolds::call(self.as_ref(), request.encode()?).await;
        if let Some(error) = self.next_error.lock().unwrap().take() {
            return Err(error);
        }
        match reply {
            Ok(body) => request.decode_success(&body),
            Err(error) => Err(match error.code {
                Some(code) => ProviderError::from(subc_client_rs::CallError::Module(
                    serde_json::from_value(
                        json!({"code": code, "message": "private", "detail": error.detail}),
                    )
                    .unwrap(),
                )),
                None => ProviderError::Unclear(None),
            }),
        }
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
        Self::with_peer(tag, PublicKey::from_hex(&"42".repeat(32)).unwrap())
    }

    fn with_peer(tag: &str, peer: PublicKey) -> Self {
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

    #[cfg(test)]
    fn bind_peer_machine(&self, machine: &str) {
        rusqlite::Connection::open(&self.account.path)
            .unwrap()
            .execute(
                "UPDATE roster SET peer_machine_id = ?1 WHERE peer_pubkey_hex = ?2",
                rusqlite::params![machine, self.peer.to_hex()],
            )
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
        self.ask_with_activation(params, false, confirm).await
    }

    async fn ask_with_activation<Fut>(
        &self,
        params: Value,
        active: bool,
        confirm: impl FnOnce(Question) -> Fut,
    ) -> HandlerOutcome
    where
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        let holds: Arc<dyn MoveHolds> = self.holds.clone();
        direct(
            Some((self.f.runtime.clone(), holds)),
            Some(&Principal::Direct),
            &json!({ "params": params }),
            HubLeaveActivation::for_test(active),
            confirm,
        )
        .await
    }

    async fn yes(&self, params: Value) -> HandlerOutcome {
        self.ask(params, |_| async { Ok(()) }).await
    }

    async fn yes_targeted(&self, params: Value) -> HandlerOutcome {
        self.ask_with_activation(params, true, |_| async { Ok(()) })
            .await
    }

    async fn set<Fut>(
        &self,
        params: Value,
        active: bool,
        confirm: impl FnOnce(Question) -> Fut,
    ) -> HandlerOutcome
    where
        Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
    {
        crate::hub::set_with_admission(
            Some(self.f.runtime.clone()),
            Some(&Principal::Direct),
            &json!({"params": params}),
            HubLeaveActivation::for_test(active),
            Some(self.holds.clone()),
            confirm,
        )
        .await
    }

    async fn settle(&self) -> bool {
        let holds: Arc<dyn MoveHolds> = self.holds.clone();
        let _turn = self.store().hub_move_turn.lock().await;
        settle_previous(self.store(), &holds, &self.f.shared.health).await
    }

    fn start(&self, params: Value) -> tokio::task::JoinHandle<HandlerOutcome> {
        let holds: Arc<dyn MoveHolds> = self.holds.clone();
        let runtime = self.f.runtime.clone();
        tokio::spawn(async move {
            direct(
                Some((runtime, holds)),
                Some(&Principal::Direct),
                &json!({ "params": params }),
                HubLeaveActivation::for_test(false),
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

#[track_caller]
fn assert_plain(outcome: HandlerOutcome, expected_code: &str, expected_message: &str) {
    let HandlerOutcome::Error { code, message } = outcome else {
        panic!("expected a refusal without detail: {outcome:?}");
    };
    assert_eq!(code, expected_code);
    assert_eq!(message, expected_message);
}

#[track_caller]
fn assert_no_hold(outcome: HandlerOutcome) {
    let HandlerOutcome::ErrorWithDetail {
        code,
        detail,
        message,
    } = outcome
    else {
        panic!("expected a refusal with a cause: {outcome:?}");
    };
    assert_eq!(code, "fed_target_unavailable");
    assert_eq!(message, "Fonsos and Projects didn't confirm that it holds Fonso moves back. The main computer is unchanged. Try again.");
    assert_eq!(detail["causes"][0]["code"], "part_not_answering");
    assert_eq!(detail["causes"][0]["started"], "no");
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
                HubLeaveActivation::for_test(false),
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

#[tokio::test]
async fn hub_move_after_account_confirmation_retries_on_registration() {
    let rig = Rig::new("account-move-own-hub");
    let store = rig.store();
    let former = rig.peer.fingerprint();
    let binding = store.qr_account_binding().unwrap().unwrap();
    store
        .rdv_apply_authoritative_registry_snapshot_bound(
            &[(rig.peer, &[], Some(1), Some("former-enrollment"), false)],
            1,
            &[],
            &[],
            Some(&binding),
            &[],
        )
        .unwrap();
    rig.choose(Some(&former));
    store.vault_answered_group(Some("fleet"), None).unwrap();
    rig.account.change_account("account-b", "22");
    assert!(
        store.account_hub_move().unwrap().is_none(),
        "there is no move before the yes"
    );
    let asked = store.account_move(None).unwrap().unwrap();
    let crate::store::AccountMoveResult::Moved(former_devices) =
        store.accept_account_move(&asked).unwrap()
    else {
        panic!("expected a confirmed account move");
    };
    rig.f.runtime.publish_standing(&former_devices.standing);
    assert!(store.account_hub_move().unwrap().is_some());

    let (registry, registration) = watch::channel(None);
    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    let runtime = rig.f.runtime.clone();
    rig.holds.absent.store(true, Ordering::SeqCst);
    let task = tokio::spawn(async move {
        recover_moves(
            &runtime.shared,
            &holds,
            false,
            registration,
            Some((&runtime, HubLeaveActivation::for_test(false))),
        )
        .await;
    });
    let expected_issue = |issue| {
        let rig = &rig;
        let former = former.as_str();
        async move {
            tokio::time::timeout(SOON, async {
                while store.account_hub_move().unwrap().unwrap().issue != Some(issue) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the reason wasn't saved");
            assert_eq!(rig.choice().unwrap().fingerprint.as_deref(), Some(former));
            assert!(!store.work_not_confirmed().unwrap(), "the yes still stands");
        }
    };
    expected_issue(AccountHubMoveIssue::Unavailable).await;
    assert!(rig.holds.methods().is_empty());
    rig.holds.absent.store(false, Ordering::SeqCst);
    for (generation, code, issue) in [
        (1, "agent_move_open", AccountHubMoveIssue::AgentMoveOpen),
        (
            2,
            "backfill_incomplete",
            AccountHubMoveIssue::BackfillIncomplete,
        ),
    ] {
        rig.holds
            .script(move || Err(refusal(Some(code), Value::Null)));
        registry.send_replace(Some(json!({"registration":generation}).into()));
        expected_issue(issue).await;
        assert_eq!(rig.holds.methods().len(), generation);
    }
    registry.send_replace(Some(json!({"registration":3}).into()));
    tokio::time::timeout(SOON, async {
        while store.account_hub_move().unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the computer did not take its own hub");
    assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
    assert_eq!(rig.holds.methods(), ["hub.admit_move"; 3]);
    assert!(rig
        .holds
        .recorded
        .lock()
        .unwrap()
        .iter()
        .all(|request| request["params"].get("target_machine_id").is_none()));
    task.abort();
    let _ = task.await;
}

/// Leaving the former account can already have ended the pairing with its main computer.
/// That computer never comes back here either.
#[test]
fn hub_move_after_account_confirmation_covers_a_main_computer_unpaired_before() {
    let rig = Rig::new("account-move-unpaired-hub");
    let store = rig.store();
    store.vault_answered_group(Some("fleet"), None).unwrap();
    rig.choose(Some(&rig.peer.fingerprint()));
    crate::store::unpair_device(store, rig.peer).unwrap();
    rig.account.change_account("account-b", "22");
    let asked = store.account_move(None).unwrap().unwrap();
    store.accept_account_move(&asked).unwrap();
    assert!(store.account_hub_move().unwrap().is_some());

    // Its own hub needs no change.
    let rig = Rig::new("account-move-keeps-own-hub");
    let store = rig.store();
    store.vault_answered_group(Some("fleet"), None).unwrap();
    rig.choose(Some(&rig.own()));
    rig.account.change_account("account-b", "22");
    let asked = store.account_move(None).unwrap().unwrap();
    store.accept_account_move(&asked).unwrap();
    assert!(store.account_hub_move().unwrap().is_none());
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
                "Make \"Workshop\" the main computer for all your computers?"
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
async fn targeted_selections_revalidate_the_plan_in_refusal_order() {
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};

    #[derive(Debug, PartialEq, Eq)]
    enum Change {
        Choice,
        Revision,
        Pairing,
        Removed,
        Name,
        Bound,
        Rebound,
        Withheld,
    }
    use Change::*;

    const NEW_MAIN: &str = "33333333333333333333333333333333";
    // The first change in each row is the refusal the caller should get.
    const ROWS: &[(bool, &[Change])] = &[
        (false, &[]),
        (true, &[]),
        (false, &[Choice, Pairing, Name, Bound]),
        (false, &[Revision, Pairing, Name, Bound]),
        (false, &[Pairing, Name, Bound]),
        (false, &[Removed, Name, Bound]),
        (false, &[Name, Bound]),
        (false, &[Bound]),
        (false, &[Rebound]),
        (false, &[Withheld]),
        (true, &[Removed, Name, Bound]),
    ];
    for &(own, changes) in ROWS {
        for set in [false, true] {
            for held in [false, true] {
                let context = format!("own: {own}, changes: {changes:?}, set: {set}, held: {held}");
                let rig = Arc::new(Rig::new("hub-target-refusals"));
                rig.choose(Some(OTHER));
                let before = rig.choice().unwrap();
                if !changes.contains(&Bound) {
                    rig.bind_peer_machine(OTHER);
                }
                rig.sql(
                    "INSERT OR REPLACE INTO paired_devices (public_key_hex, name, bind_session)
                         SELECT peer_pubkey_hex, 'Studio', 'studio' FROM roster",
                );
                let changing = Arc::downgrade(&rig);
                let apply = move || {
                    let rig = changing.upgrade().unwrap();
                    for change in changes.iter().rev() {
                        match change {
                            Choice => rig.choose(Some(NEW_MAIN)),
                            Revision => rig.sql(
                            "INSERT INTO hub_detachment (singleton, previous_generation, finalized)
                             VALUES (1, '007', 1);
                             DELETE FROM hub_detachment;",
                            ),
                            Pairing => rig.sql("UPDATE roster SET ceremony_counter = ceremony_counter + 1"),
                            Removed => {
                                let removed = if own { rig.account.local.public() } else { rig.peer };
                                rig.store().rdv_append_tombstone(&LocalTombstoneRecord {
                                    x25519_pubkey_hex: removed.to_hex(),
                                    enrollment_id: "old".into(),
                                    generation: DecimalString::from(1),
                                    supersession_generation: None,
                                    issued_at_ms: DecimalString::from(1),
                                }).unwrap();
                            }
                            Name if own => rig.rename_own("Attic"),
                            Name => rig.sql("UPDATE paired_devices SET name = 'Attic'"),
                            Bound if own => rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'"),
                            Bound => rig.bind_peer_machine(OTHER),
                            Rebound => rig.bind_peer_machine(NEW_MAIN),
                            Withheld => {
                                let attempt = rig.store().hub_hello_attempt(rig.peer).unwrap();
                                rig.store().record_session_facts(
                                    rig.peer,
                                    attempt.pairing.unwrap(),
                                    attempt,
                                    &HelloAnnouncement {
                                        machine_id: Some(NEW_MAIN.into()),
                                        ..Default::default()
                                    },
                                    fed_core::time::now_ms(),
                                ).unwrap();
                            }
                        }
                    }
                };
                let during_question = if held {
                    rig.holds.script(move || {
                        apply();
                        persistent_hold()
                    });
                    None
                } else {
                    rig.holds.script(persistent_hold);
                    Some(apply)
                };
                let confirm = |_| async move {
                    if let Some(apply) = during_question {
                        apply();
                    }
                    Ok(())
                };
                let outcome = if set {
                    let params = if own {
                        json!({"self": true})
                    } else {
                        json!({"fingerprint": rig.peer.fingerprint()})
                    };
                    rig.set(params, true, confirm).await
                } else {
                    let params = if own { rig.to_self() } else { rig.to_peer() };
                    rig.ask_with_activation(params, true, confirm).await
                };
                let Some(first) = changes.first() else {
                    assert_done(outcome);
                    assert_eq!(
                        rig.choice().unwrap().fingerprint,
                        Some(if own {
                            rig.own()
                        } else {
                            rig.peer.fingerprint()
                        })
                    );
                    rig.holds.assert_calls(&["hub.admit_move"], &context);
                    continue;
                };
                match first {
                    Choice | Revision => {
                        let fingerprint = if *first == Choice { NEW_MAIN } else { OTHER };
                        assert_eq!(error(outcome), ("hub_choice_changed".into(), json!({"fingerprint": fingerprint})), "{context}");
                    }
                    Removed if own => {
                        let (code, detail) = error(outcome);
                        assert_eq!(code, "fed_not_ready", "{context}");
                        assert_eq!(detail["causes"][0]["code"], "not_in_account", "{context}");
                    }
                    Pairing | Removed => {
                        let (code, detail) = error(outcome);
                        assert_eq!(code, "fed_not_paired", "{context}");
                        assert_eq!(detail["causes"][0]["code"], "pairing_changed_meanwhile", "{context}");
                    }
                    Name => assert_plain(outcome, "fed_target_unavailable",
                        "The computer has another name now. The main computer is unchanged. Check the name, then try again."),
                    Bound | Rebound | Withheld => assert_plain(outcome, "fed_target_unavailable",
                        "The computer's identity has changed. The main computer is unchanged. Check it, then try again."),
                }
                rig.holds.assert_calls(
                    if held {
                        &["hub.admit_move", "hub.cancel_move"]
                    } else {
                        &[]
                    },
                    &context,
                );
                assert_eq!(
                    rig.store().hub_move_recovery().unwrap(),
                    Default::default(),
                    "{context}"
                );
                if *first != Choice {
                    assert_eq!(rig.choice(), Some(before), "{context}");
                } else {
                    let now = rig.choice().unwrap();
                    assert_eq!(now.generation, before.generation + 1, "{context}");
                    assert_eq!(now.fingerprint.as_deref(), Some(NEW_MAIN), "{context}");
                }
                if own {
                    rig.holds.script(persistent_hold);
                    let allowed = if set {
                        rig.set(
                            json!({"fingerprint": rig.peer.fingerprint()}),
                            true,
                            |_| async { Ok(()) },
                        )
                        .await
                    } else {
                        rig.yes_targeted(rig.to_peer()).await
                    };
                    assert_done(allowed);
                }
            }
        }
    }
}

#[tokio::test]
async fn only_a_move_of_the_main_computer_asks_for_a_member_of_the_shared_list() {
    let asked = |rig: &Rig| {
        let calls = rig.holds.recorded.lock().unwrap();
        calls.last().unwrap()["params"]
            .get("target_must_be_member")
            .cloned()
    };
    let not_joined = || Err(refusal(Some("target_not_joined"), Value::Null));

    let rig = Rig::new("member-of-shared-list");
    rig.choose(Some(&rig.own()));
    rig.holds.script(not_joined);
    rig.yes_targeted(rig.to_peer()).await;
    assert_eq!(asked(&rig), None, "an older Fonsos and Projects");

    rig.holds.checks_membership.store(true, Ordering::SeqCst);
    rig.holds.script(not_joined);
    let refused = rig.yes_targeted(rig.to_peer()).await;
    assert_eq!(asked(&rig), Some(json!(true)));
    let HandlerOutcome::Error { code, message } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(code, "target_not_joined");
    assert_eq!(
        message,
        "Studio isn't in sync with your computers yet. Run ck hub join there first."
    );
    assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
    assert!(!rig.holds.methods().contains(&"hub.cancel_move".to_owned()));

    // `ck hub join` names a computer that isn't a member here by its nature.
    rig.holds.script(not_joined);
    rig.set(
        json!({"fingerprint": rig.peer.fingerprint()}),
        true,
        |_| async { Ok(()) },
    )
    .await;
    assert_eq!(asked(&rig), None, "a join");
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
        (
            "shared permissions under repair",
            Err(refusal(Some("recovery_open"), json!({"computers": ["1"]}))),
            "recovery_open",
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

/// Every recorded answer of Fonsos and Projects, decoded as in production. The recorded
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
                matches!(read, Admission::Held(HubMoveHold::Timed(until_ms)) if until_ms == until),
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
        let request = HubRequest::CancelMove {
            request_key: sample["request"]["request_key"]
                .as_str()
                .unwrap_or(SAMPLE_KEY),
            targeted: false,
        };
        if sample["request"]["request_key"].is_string() {
            assert_eq!(
                serde_json::from_slice::<Value>(&request.encode().unwrap()).unwrap(),
                json!({"method": sample["op"], "params": sample["request"]})
            );
        }
        let reply = &sample["reply"];
        assert_eq!(
            answer(reply).ok().is_some_and(|body| matches!(
                request.decode_success(&body),
                Ok(HubReply::Cleared(_))
            )),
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
    let shared = rig.f.shared.clone();
    let recovery = tokio::spawn(async move { recover(&shared, &holds, true).await });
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
    let provider: Arc<dyn MoveHolds> = rig.holds.clone();
    let settle = || async {
        let _turn = rig.store().hub_move_turn.lock().await;
        settle_previous(rig.store(), &provider, &rig.f.shared.health).await
    };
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
    assert!(!settle().await);
    holds.assert_calls(&[], "absent");
    holds.absent.store(false, Ordering::SeqCst);
    holds.script(|| Err(refusal(None, Value::Null)));
    assert!(!settle().await);
    assert_eq!(pending().as_deref(), Some(SAMPLE_KEY));

    // `cleared: false` settles it, too: the hold had ended by itself.
    holds.calls.lock().unwrap().clear();
    holds.script(|| Ok(json!({"result": {"cleared": false}})));
    tokio::time::timeout(SOON, recover(&rig.f.shared, &provider, true))
        .await
        .unwrap();
    holds.assert_calls(&["hub.cancel_move"], "recovery");
    assert_eq!(holds.calls.lock().unwrap()[0].1, SAMPLE_KEY);
    assert_eq!((pending(), rig.choice()), (None, before.clone()));

    // A start with nothing left over asks for nothing.
    holds.calls.lock().unwrap().clear();
    recover(&rig.f.shared, &provider, true).await;
    holds.assert_calls(&[], "nothing left");

    // The next change settles the old key before it asks for a hold of its own.
    cut_off();
    assert!(
        !rig.store()
            .hub_move_recovery()
            .unwrap()
            .pending
            .unwrap()
            .targeted
    );
    holds.script(|| Err(refusal(None, Value::Null)));
    assert_eq!(
        error(
            rig.ask(rig.to_peer(), |_| {
                assert!(
                    holds.methods().is_empty(),
                    "the old key waits until after the question"
                );
                async { Ok(()) }
            })
            .await
        )
        .0,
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
    let recorded = holds.recorded.lock().unwrap();
    let admission = recorded.last().unwrap();
    assert_eq!(admission["params"], json!({"request_key": SAMPLE_KEY}));
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
}

#[tokio::test]
async fn hub_move_targeted_recovers_only_the_committed_value() {
    let rig = Rig::new("hub-move-notification");
    rig.choose(Some(OTHER));
    rig.holds
        .script(|| Ok(json!({"result": {"admitted": true, "persistent": true}})));
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "the local commit does not wait for ENTO",
    );
    let sent = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    assert_eq!(
        sent.target_hub_id, None,
        "there is no installed peer session"
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert_eq!(
        rig.choice().unwrap().fingerprint,
        Some(rig.peer.fingerprint())
    );
    let key = sent.request_key.clone();
    assert_eq!(rig.holds.calls.lock().unwrap()[0].1, key);

    rig.sql(&format!(
        "UPDATE hub SET spki_sha256 = '{}', leaf_port = 7422;\n         UPDATE roster SET ceremony_counter = ceremony_counter + 1;",
        "aa".repeat(32)
    ));
    for reply in [
        Ok(json!({})),
        Ok(json!({"result": null})),
        Ok(json!({"result": {"acknowledged": true}})),
        Err(refusal(None, Value::Null)),
        Err(refusal(Some("request_key_reused"), Value::Null)),
    ] {
        rig.holds.script(move || reply);
        assert!(!rig.settle().await);
        assert_eq!(
            rig.store()
                .hub_move_recovery()
                .unwrap()
                .notification
                .as_ref(),
            Some(&sent)
        );
    }
    rig.holds.script(|| Err(refusal(None, Value::Null)));
    assert_no_hold(rig.yes_targeted(rig.to_self()).await);
    rig.holds.assert_calls(
        &[
            "hub.admit_move",
            "hub.move_committed",
            "hub.move_committed",
            "hub.move_committed",
            "hub.move_committed",
            "hub.move_committed",
            "hub.move_committed",
        ],
        "an outstanding notification is neither cancelled nor followed by another admission",
    );

    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    tokio::time::timeout(SOON, recover(&rig.f.shared, &holds, true))
        .await
        .unwrap();
    for request in rig.holds.recorded.lock().unwrap().iter().skip(1) {
        assert_eq!(request["method"], "hub.move_committed");
        assert_eq!(
            request["params"],
            json!({"request_key": SAMPLE_KEY, "target_hub_id": null})
        );
    }
    let state = rig.store().hub_move_recovery().unwrap();
    assert!(state.null_binding);
    assert!(state.notification.is_none());

    // Nothing connects to the old target. The next change must still be able
    // to take over the hold, but a timed reply cannot replace it.
    let before = rig.choice();
    rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
    rig.holds.calls.lock().unwrap().clear();
    assert_no_hold(rig.yes_targeted(rig.to_self()).await);
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move"],
        "only the new key is cancelled",
    );
    assert_ne!(rig.holds.calls.lock().unwrap()[0].1, key);
    assert_eq!(rig.choice(), before);
    let unchanged = rig.store().hub_move_recovery().unwrap();
    assert_eq!(unchanged, state);
    assert!(matches!(
        rig.store().hub_move_refinement().unwrap(),
        Some(HubMoveRefinement::WaitingForPin { request_key, .. }) if request_key == key
    ));
    rig.holds.script(persistent_hold);
    assert_done(rig.yes_targeted(rig.to_self()).await);
    assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
    let saved = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    assert_ne!(saved.request_key, key);
    assert_eq!(saved.target_hub_id, None);
}

fn persistent_hold() -> Answer {
    Ok(json!({"result": {"admitted": true, "persistent": true}}))
}

#[tokio::test]
async fn hub_set_active_admits_explicit_reselection_and_clear_but_not_no_ops() {
    let rig = Rig::new("hub-set-active");
    let own = rig.own();
    let machine = "bc".repeat(16);
    rig.sql(&format!("UPDATE fed_identity SET machine_id = '{machine}'"));
    rig.choose(Some(&own));
    rig.sql("UPDATE hub SET generation = 9223372036854775807");
    let maximum = rig.choice();
    let no_question = |_| async { panic!("this selector doesn't ask") };
    rig.holds.absent.store(true, Ordering::SeqCst);
    assert_done(
        rig.ask_with_activation(rig.to_self(), true, no_question)
            .await,
    );
    assert_done(rig.set(json!({"self": true}), true, no_question).await);
    assert_eq!(rig.choice(), maximum);
    assert_eq!(
        error(
            rig.set(
                json!({"self": true, "after_pairing": true}),
                true,
                no_question
            )
            .await
        )
        .0,
        "fed_hub_confirmation_required",
        "Locked takes precedence over an automatic no-op"
    );
    let explicit = json!({"fingerprint": own});
    assert_eq!(
        error(rig.set(explicit.clone(), true, no_question).await).0,
        "hub_move_unavailable"
    );
    assert!(rig.holds.methods().is_empty());

    rig.holds.absent.store(false, Ordering::SeqCst);
    let questions = AtomicUsize::new(0);
    let confirm = |_| {
        questions.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    };
    assert_done(rig.set(explicit, true, confirm).await);
    assert_eq!(questions.load(Ordering::SeqCst), 1);
    assert_eq!(
        rig.choice().unwrap().fingerprint.as_deref(),
        Some(own.as_str())
    );
    assert!(rig.choice().unwrap().generation < i64::MAX as u64);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "selecting by fingerprint writes even the same target",
    );
    assert_eq!(
        rig.holds.recorded.lock().unwrap()[0]["params"]["target_machine_id"],
        machine
    );

    rig.holds.absent.store(true, Ordering::SeqCst);
    let before = rig.choice();
    assert_eq!(
        error(rig.set(json!({"clear": true}), true, no_question).await).0,
        "hub_move_unavailable"
    );
    assert_eq!(rig.choice(), before);
    assert_done(rig.set(json!({"clear": true}), false, confirm).await);
    assert_eq!(questions.load(Ordering::SeqCst), 2);
    assert!(rig.choice().unwrap().fingerprint.is_none());
    rig.holds
        .assert_calls(&["hub.admit_move"], "legacy clear does not admit a move");

    let remote = json!({"fingerprint": rig.peer.fingerprint()});
    rig.holds.absent.store(false, Ordering::SeqCst);
    let clear = |question: Question| {
        assert_eq!(
            question.english(),
            "Go on without a main computer? Your computers then don't stay in sync."
        );
        confirm(question)
    };
    for (prior, existing_choice) in [
        (Some(own.as_str()), true),
        (Some(OTHER), true),
        (None, false),
        (None, true),
    ] {
        if let Some(prior) = prior {
            rig.choose(Some(prior));
        } else if !existing_choice {
            rig.sql("DELETE FROM hub");
        }
        let next_generation = rig.choice().map_or(1, |choice| choice.generation + 1);
        let next_question = questions.load(Ordering::SeqCst) + 1;
        rig.holds.calls.lock().unwrap().clear();
        assert_done(rig.set(json!({"clear": true}), true, clear).await);
        assert_eq!(questions.load(Ordering::SeqCst), next_question);
        let choice = rig.choice().unwrap();
        assert_eq!(choice.fingerprint, None);
        assert_eq!(choice.generation, next_generation);
        assert_eq!(choice.set_by, own);
        rig.holds.assert_calls(&["hub.admit_move"], "active clear");
        assert_eq!(
            rig.holds.recorded.lock().unwrap().last().unwrap()["params"]["target_machine_id"],
            machine
        );
        assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    }
    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| {
        Err(refusal(
            Some("join_archived_agents_present"),
            json!({"text": "private"}),
        ))
    });
    let before = rig.choice();
    assert_plain(
        rig.set(remote.clone(), true, confirm).await,
        "join_archived_agents_present",
        "Restore the archived Fonsos on this computer before joining another group.",
    );
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "the archived Fonso refusal does not hold a key",
    );
    assert_eq!(rig.choice(), before);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());

    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(persistent_hold);
    assert_done(rig.set(remote, true, confirm).await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "ordinary set does not wait for notification",
    );
    let saved = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    rig.holds
        .script(|| Err(refusal(Some("request_key_reused"), Value::Null)));
    assert_no_hold(rig.set(json!({"self": true}), true, confirm).await);
    assert_eq!(
        rig.store().hub_move_recovery().unwrap().notification,
        Some(saved)
    );
    assert!(rig.settle().await);

    let account = rig.store().enrollment_field("account_id").unwrap().unwrap();
    rig.store()
        .record_deleted_account(account.as_str().unwrap(), 1)
        .unwrap();
    assert_eq!(rig.store().enrollment_field("account_id").unwrap(), None);
    assert_eq!(
        rig.choice().unwrap().fingerprint,
        Some(rig.peer.fingerprint())
    );
    rig.holds.script(persistent_hold);
    assert_done(rig.set(json!({"self": true}), true, confirm).await);
    assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
}

#[tokio::test]
async fn hub_set_active_clear_keeps_unresolved_holds() {
    let rig = Rig::new("hub-clear-unresolved");
    let clear = json!({"clear": true});
    let no_question = |_| async { panic!("the unresolved hold takes precedence") };
    rig.choose(Some(OTHER));
    let plan = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Peer(rig.peer))
        .unwrap();
    assert_eq!(
        rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
        HubMoveWrite::Done
    );

    for (stage, method) in [
        ("pending admission", Some("hub.cancel_move")),
        ("unacknowledged notification", Some("hub.move_committed")),
        ("acknowledged null", None),
    ] {
        let before = rig.choice();
        let saved = rig.store().hub_move_recovery().unwrap();
        rig.holds.calls.lock().unwrap().clear();
        for absent in [true, false] {
            rig.holds.absent.store(absent, Ordering::SeqCst);
            rig.holds
                .target_unsupported
                .store(!absent, Ordering::SeqCst);
            assert_eq!(
                error(rig.set(clear.clone(), true, no_question).await),
                ("hub_move_held".into(), Value::Null),
                "{stage}"
            );
            assert_eq!(
                error(
                    rig.set(json!({"fingerprint": rig.own()}), true, no_question)
                        .await
                ),
                ("hub_move_unavailable".into(), Value::Null),
                "{stage}"
            );
            assert_eq!(rig.store().hub_move_recovery().unwrap(), saved, "{stage}");
        }
        assert!(rig.holds.methods().is_empty(), "{stage}");
        rig.holds.target_unsupported.store(false, Ordering::SeqCst);
        if method.is_some() {
            rig.holds.script(|| Ok(json!({"result": null})));
        }
        assert_eq!(
            error(rig.set(clear.clone(), true, no_question).await),
            ("hub_move_held".into(), Value::Null),
            "{stage}"
        );
        let saved_key = saved
            .pending
            .as_ref()
            .map(|pending| &pending.request_key)
            .or_else(|| saved.notification.as_ref().map(|sent| &sent.request_key));
        let calls = rig.holds.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            method
                .zip(saved_key)
                .map(|(method, key)| (method.to_owned(), key.clone()))
                .into_iter()
                .collect::<Vec<_>>(),
            "{stage}"
        );
        assert_eq!(rig.choice(), before, "{stage}");
        assert_eq!(rig.store().hub_move_recovery().unwrap(), saved, "{stage}");
        match stage {
            "pending admission" => {
                assert!(rig.settle().await);
                rig.holds.script(persistent_hold);
                assert_done(rig.yes_targeted(rig.to_peer()).await);
            }
            "unacknowledged notification" => {
                assert_eq!(
                    error(rig.set(clear.clone(), true, no_question).await).0,
                    "hub_move_held"
                );
                let acknowledged = rig.store().hub_move_recovery().unwrap();
                assert!(acknowledged.notification.is_none());
                assert!(acknowledged.null_binding);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn hub_set_active_clear_requires_a_readable_machine_id_before_asking() {
    let rig = Rig::new("hub-clear-machine");
    rig.choose(Some(OTHER));
    let before = rig.choice();
    let clear = json!({"clear": true});
    let no_question = |_| async { panic!("no usable machine ID") };
    assert_eq!(
        error(rig.set(clear.clone(), true, no_question).await).0,
        "fed_not_ready"
    );
    rig.sql("PRAGMA ignore_check_constraints = ON; UPDATE fed_identity SET machine_id = X'00'");
    let (code, detail) = error(rig.set(clear.clone(), true, no_question).await);
    assert_eq!(code, "fed_target_unavailable");
    assert_eq!(detail["causes"][0]["started"], "no");
    assert!(rig.holds.methods().is_empty());
    assert_eq!(rig.choice(), before);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());

    rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
    assert_done(rig.set(clear, true, |_| async { Ok(()) }).await);
    rig.holds
        .assert_calls(&["hub.admit_move"], "the bound machine ID is usable");
}

#[tokio::test]
async fn hub_set_active_clear_settles_on_both_sides_of_the_question() {
    let rig = Arc::new(Rig::new("hub-clear-turn"));
    rig.choose(Some(OTHER));
    rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
    let gate = Arc::new(Semaphore::new(0));
    *rig.holds.gate.lock().unwrap() = Some(gate.clone());
    // Both the admission and its initial cancellation lose their replies.
    for _ in 0..2 {
        rig.holds.script(|| Err(refusal(None, Value::Null)));
    }
    let first = tokio::spawn({
        let rig = rig.clone();
        async move { rig.yes_targeted(rig.to_peer()).await }
    });
    tokio::time::timeout(SOON, rig.holds.entered.notified())
        .await
        .unwrap();
    let first_key = rig.store().hub_move_pending().unwrap().unwrap();
    let questions = Arc::new(AtomicUsize::new(0));
    let clear = tokio::spawn({
        let rig = rig.clone();
        let first_key = first_key.clone();
        let questions = questions.clone();
        async move {
            let confirm = |_| {
                questions.fetch_add(1, Ordering::SeqCst);
                let _turn = rig
                    .store()
                    .hub_move_turn
                    .try_lock()
                    .expect("the question must not hold the turn");
                assert_eq!(rig.store().hub_move_pending().unwrap(), None);
                assert_eq!(
                    *rig.holds.calls.lock().unwrap(),
                    [
                        ("hub.admit_move".into(), first_key.clone()),
                        ("hub.cancel_move".into(), first_key.clone()),
                        ("hub.cancel_move".into(), first_key.clone()),
                    ]
                );
                // Another change can save a key while the question is open.
                let plan = rig
                    .store()
                    .hub_targeted_move_plan(
                        rig.account.local.public(),
                        HubMoveTarget::Peer(rig.peer),
                    )
                    .unwrap();
                assert_eq!(
                    rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
                    HubMoveWrite::Done
                );
                async { Ok(()) }
            };
            rig.set(json!({"clear": true}), true, confirm).await
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(questions.load(Ordering::SeqCst), 0);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "the earlier admission is still running",
    );
    gate.add_permits(10);
    assert_no_hold(tokio::time::timeout(SOON, first).await.unwrap().unwrap());
    assert_done(tokio::time::timeout(SOON, clear).await.unwrap().unwrap());
    assert_eq!(questions.load(Ordering::SeqCst), 1);
    let calls = rig.holds.calls.lock().unwrap();
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[3], ("hub.cancel_move".into(), SAMPLE_KEY.into()));
    assert_eq!(calls[4].0, "hub.admit_move");
    assert_ne!(calls[4].1, SAMPLE_KEY);
    assert_ne!(calls[4].1, first_key);
    assert_eq!(rig.choice().unwrap().fingerprint, None);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
}

#[tokio::test]
async fn hub_set_active_clear_rejects_a_persistent_reply_and_keeps_provider_refusals() {
    let rig = Rig::new("hub-clear-admission");
    let clear = json!({"clear": true});
    let own = rig.own();
    rig.choose(Some(&own));
    rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
    assert!(rig
        .store()
        .hub_update_local_pin(
            &own,
            Some(fed_core::frame::HubPin {
                spki_sha256: "cd".repeat(32),
                leaf_port: 7422,
            })
        )
        .unwrap());
    rig.holds.script(persistent_hold);
    assert_done(
        rig.set(json!({"fingerprint": own}), true, |_| async { Ok(()) })
            .await,
    );
    let sent = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    assert!(sent.target_hub_id.is_some());
    let before = rig.choice();
    let questions = AtomicUsize::new(0);
    let confirm = |_| {
        questions.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    };

    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| Ok(json!({"result": {}})));
    rig.holds.script(persistent_hold);
    let outcome = rig
        .set(clear.clone(), true, |question| {
            assert_eq!(
                *rig.holds.calls.lock().unwrap(),
                [("hub.move_committed".into(), sent.request_key.clone())]
            );
            confirm(question)
        })
        .await;
    assert_eq!(error(outcome), ("hub_move_held".into(), Value::Null));
    let calls = rig.holds.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[1].0, "hub.admit_move");
    assert_ne!(calls[1].1, sent.request_key);
    assert_eq!(calls[2], ("hub.cancel_move".into(), calls[1].1.clone()));
    assert_eq!(rig.choice(), before);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());

    for (code, detail) in [
        ("hub_move_held", json!({"hold_until_ms": HOLD_UNTIL})),
        ("join_archived_agents_present", Value::Null),
    ] {
        let provider_detail = detail.clone();
        rig.holds.calls.lock().unwrap().clear();
        rig.holds
            .script(move || Err(refusal(Some(code), provider_detail)));
        assert_eq!(
            error(rig.set(clear.clone(), true, confirm).await),
            (code.into(), detail)
        );
        rig.holds.assert_calls(&["hub.admit_move"], code);
        assert_eq!(rig.choice(), before);
        assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    }
    rig.holds.calls.lock().unwrap().clear();
    assert_done(rig.set(clear, true, confirm).await);
    assert_eq!(questions.load(Ordering::SeqCst), 4);
    rig.holds.assert_calls(&["hub.admit_move"], "timed clear");
    assert_eq!(rig.choice().unwrap().fingerprint, None);
}

#[tokio::test]
async fn hub_set_active_clear_revalidates_its_choice_and_machine_id() {
    let rig = Arc::new(Rig::new("hub-clear-revalidate"));
    for changed_choice in [true, false] {
        for admitted in [false, true] {
            rig.choose(Some(OTHER));
            rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
            rig.holds.calls.lock().unwrap().clear();
            let change = {
                let rig = Arc::downgrade(&rig);
                move || {
                    let rig = rig.upgrade().unwrap();
                    if changed_choice {
                        rig.choose(Some(&rig.own()));
                    } else {
                        rig.sql("UPDATE fed_identity SET machine_id = NULL");
                    }
                }
            };
            let during_question = if admitted {
                rig.holds.script(move || {
                    change();
                    Ok(json!({"result": {"admitted": true, "hold_until_ms": HOLD_UNTIL}}))
                });
                None
            } else {
                Some(change)
            };
            let outcome = rig
                .set(json!({"clear": true}), true, |_| async {
                    if let Some(change) = during_question {
                        change();
                    }
                    Ok(())
                })
                .await;
            if changed_choice {
                assert_eq!(
                    error(outcome),
                    (
                        "hub_choice_changed".into(),
                        json!({"fingerprint": rig.own()})
                    )
                );
                assert_eq!(rig.choice().unwrap().fingerprint, Some(rig.own()));
            } else {
                assert_plain(outcome, "fed_target_unavailable", "The computer's identity has changed. The main computer is unchanged. Check it, then try again.");
                assert_eq!(rig.choice().unwrap().fingerprint.as_deref(), Some(OTHER));
            }
            rig.holds.assert_calls(
                if admitted {
                    &["hub.admit_move", "hub.cancel_move"]
                } else {
                    &[]
                },
                "the overtaken clear does not write",
            );
            assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
        }
    }
    rig.sql("UPDATE fed_identity SET machine_id = 'bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc'");
    let own = rig.account.local.public();
    rig.store()
        .rdv_append_tombstone(&fed_core::rdv::LocalTombstoneRecord {
            x25519_pubkey_hex: own.to_hex(),
            enrollment_id: "old".into(),
            generation: 1_u64.into(),
            supersession_generation: None,
            issued_at_ms: 1_u64.into(),
        })
        .unwrap();
    assert!(rig.store().rdv_is_tombstoned(own).unwrap());
    assert_done(
        rig.set(json!({"clear": true}), true, |_| async { Ok(()) })
            .await,
    );
    assert_eq!(rig.choice().unwrap().fingerprint, None);
}

#[tokio::test]
async fn hub_reader_self_setup_settles_targeted_key_before_checking_if_lone() {
    let rig = Rig::new("hub-reader-self-setup");
    let plan = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Own)
        .unwrap();
    assert_eq!(
        rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
        HubMoveWrite::Done
    );
    rig.store().roster_delete(rig.peer).unwrap();
    let setup = json!({"self": true, "only_if_lone": true});
    let no_question = |_| async { panic!("setup must not ask") };

    rig.holds.absent.store(true, Ordering::SeqCst);
    assert_no_hold(rig.set(setup.clone(), false, no_question).await);
    assert_eq!(
        rig.store().hub_move_pending().unwrap().as_deref(),
        Some(SAMPLE_KEY)
    );
    assert!(rig.choice().is_none());

    rig.holds.absent.store(false, Ordering::SeqCst);
    assert_done(rig.set(setup, false, no_question).await);
    assert_eq!(
        *rig.holds.calls.lock().unwrap(),
        [("hub.cancel_move".into(), SAMPLE_KEY.into())]
    );
    let choice = rig.choice().unwrap();
    assert_eq!(choice.fingerprint, Some(rig.own()));
    assert_eq!(choice.generation, 1);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
}

#[tokio::test]
async fn hub_reader_recovers_notifications_and_superseding_keys_without_losing_null_binding() {
    let rig = Rig::new("hub-reader-null-binding");
    allow_automatic_hub_choice_for_hello_test(rig.store());
    rig.choose(Some(OTHER));
    let no_question = |_| async { panic!("a reader can't take over a persistent hold") };
    let reader_selection = async |pending| {
        let unavailable = |outcome| {
            if pending {
                assert_no_hold(outcome);
            } else {
                assert_plain(
                    outcome,
                    "hub_move_unavailable",
                    "Update Connected Devices before changing the main computer.",
                );
            }
        };
        unavailable(rig.ask(rig.to_self(), no_question).await);
        for selector in [
            json!({"self": true}),
            json!({"self": true, "only_if_lone": true}),
            json!({"fingerprint": rig.own()}),
            json!({"self": true, "after_pairing": true}),
        ] {
            unavailable(rig.set(selector, false, no_question).await);
        }
        assert_plain(
            rig.set(json!({"clear": true}), false, no_question).await,
            "hub_move_held",
            "Another change of the main computer isn't finished yet. Try again later.",
        );
        assert_reader_leave_unavailable(&rig).await;
        assert_done(rig.ask(rig.to_peer(), no_question).await);
        assert_done(
            rig.set(
                json!({"fingerprint": rig.peer.fingerprint(), "after_pairing": true}),
                false,
                no_question,
            )
            .await,
        );
    };

    assert_reader_leave_unavailable(&rig).await;
    rig.holds.script(persistent_hold);
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    let before = rig.choice();
    let saved = rig.store().hub_move_recovery().unwrap();
    let sent = saved.notification.as_ref().unwrap();
    assert!(
        sent.target_hub_id.is_none(),
        "the target has no usable session"
    );

    rig.holds.absent.store(true, Ordering::SeqCst);
    rig.holds.calls.lock().unwrap().clear();
    reader_selection(true).await;
    assert!(rig.holds.methods().is_empty());
    assert_eq!(rig.store().hub_move_recovery().unwrap(), saved);

    rig.holds.absent.store(false, Ordering::SeqCst);
    assert_plain(
        rig.ask(rig.to_self(), no_question).await,
        "hub_move_unavailable",
        "Update Connected Devices before changing the main computer.",
    );
    assert_eq!(
        *rig.holds.calls.lock().unwrap(),
        [("hub.move_committed".into(), sent.request_key.clone())]
    );
    let binding = rig.store().hub_move_recovery().unwrap();
    assert!(binding.null_binding && binding.notification.is_none());
    rig.holds.calls.lock().unwrap().clear();
    reader_selection(false).await;
    assert!(rig.holds.methods().is_empty());

    let plan = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Own)
        .unwrap();
    assert_eq!(
        rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
        HubMoveWrite::Done
    );
    let superseding = rig.store().hub_move_recovery().unwrap();
    rig.holds.absent.store(true, Ordering::SeqCst);
    reader_selection(true).await;
    assert_eq!(rig.store().hub_move_recovery().unwrap(), superseding);
    assert!(rig.holds.methods().is_empty());

    rig.holds.absent.store(false, Ordering::SeqCst);
    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    tokio::time::timeout(SOON, recover(&rig.f.shared, &holds, true))
        .await
        .unwrap();
    assert_eq!(
        *rig.holds.calls.lock().unwrap(),
        [("hub.cancel_move".into(), SAMPLE_KEY.into())]
    );
    assert_eq!(rig.choice(), before);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), binding);
    assert!(matches!(
        rig.store().hub_move_refinement().unwrap(),
        Some(HubMoveRefinement::WaitingForPin { request_key, .. }) if request_key == sent.request_key
    ));
}

async fn reader_leave(rig: &Rig) -> HandlerOutcome {
    crate::runtime::hub_leave::direct(
        Some(rig.f.runtime.clone()),
        Some(&Principal::Direct),
        &json!({"params": {}}),
        HubLeaveActivation::for_test(false),
        Some(rig.holds.clone()),
        |_| async { panic!("a reader can't start a new leave") },
        None,
    )
    .await
}

async fn assert_reader_leave_unavailable(rig: &Rig) {
    assert_plain(
        reader_leave(rig).await,
        "hub_leave_unavailable",
        "Update Connected Devices before cancelling this join.",
    );
}

#[tokio::test]
async fn hub_selection_respects_outstanding_leaves_before_stale_tokens_and_no_ops() {
    let rig = Rig::new("hub-selection-leave");
    rig.choose(Some(&rig.own()));
    let shown = rig.to_self();
    let before = rig.choice();
    let no_question = |_| async { panic!("leave state must be checked before questions") };
    rig.sql("INSERT INTO hub_leave_intent VALUES (1, 'key', 'join', 'fleet', 'hub', 'local', NULL, 'peer', 1, 'setter', 1, 1, NULL)");
    for (state, code) in [
        ("intent", "hub_leave_aborting"),
        ("detachment", "hub_leave_pending"),
    ] {
        if state == "detachment" {
            rig.sql("DELETE FROM hub_leave_intent;
                     INSERT INTO hub_detachment (singleton, previous_generation, request_key, reservation_id, own_hub_id)
                     VALUES (1, '007', 'key', 'reservation', 'local')");
        }
        for active in [false, true] {
            assert_eq!(
                error(
                    rig.ask_with_activation(shown.clone(), active, no_question)
                        .await
                )
                .0,
                code
            );
            for selector in [
                json!({"self": true}),
                json!({"self": true, "only_if_lone": true}),
                json!({"fingerprint": rig.own()}),
                json!({"self": true, "after_pairing": true}),
                json!({"clear": true}),
            ] {
                assert_eq!(error(rig.set(selector, active, no_question).await).0, code);
            }
        }
    }
    rig.sql("UPDATE hub_detachment SET finalized = 1, request_key = NULL, reservation_id = NULL, own_hub_id = NULL");
    let rejoin = rig
        .store()
        .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Peer(rig.peer))
        .unwrap()
        .with_confirmation(true);
    assert!(rejoin.is_rejoin());
    assert_eq!(
        rig.store()
            .hub_move_begin_checked(&rejoin, SAMPLE_KEY, |_, _| true)
            .unwrap(),
        HubMoveWrite::Done
    );
    rig.holds.absent.store(true, Ordering::SeqCst);
    rig.sql(&format!(
        "INSERT INTO rdv_tombstones (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms, record_json, created_ms)
         VALUES ('{}', 'enrollment', '1', '1', '{{}}', 1)",
        rig.account.local.public().to_hex(),
    ));
    for active in [false, true] {
        assert_eq!(
            error(
                rig.ask_with_activation(shown.clone(), active, no_question)
                    .await
            ),
            (
                "hub_choice_changed".into(),
                json!({"fingerprint": rig.own()})
            )
        );
        assert_done(
            rig.ask_with_activation(rig.to_self(), active, no_question)
                .await,
        );
        for selector in [
            json!({"self": true}),
            json!({"self": true, "only_if_lone": true}),
            json!({"fingerprint": rig.own()}),
            json!({"self": true, "after_pairing": true}),
        ] {
            assert_done(rig.set(selector, active, no_question).await);
        }
        assert_eq!(
            error(
                rig.set(
                    json!({"fingerprint": rig.peer.fingerprint(), "after_pairing": true}),
                    active,
                    no_question
                )
                .await
            )
            .0,
            "fed_hub_confirmation_required"
        );
        assert_eq!(
            error(rig.set(json!({"clear": true}), active, no_question).await).0,
            "hub_detached"
        );
    }
    for outcome in [
        rig.ask(rig.to_peer(), no_question).await,
        rig.set(
            json!({"fingerprint": rig.peer.fingerprint()}),
            false,
            no_question,
        )
        .await,
    ] {
        assert_plain(
            outcome,
            "hub_leave_unavailable",
            "Update Connected Devices before you sync with another computer.",
        );
    }
    assert_done(reader_leave(&rig).await);
    assert!(rig.holds.methods().is_empty());
    assert_eq!(
        rig.store().hub_move_pending().unwrap().as_deref(),
        Some(SAMPLE_KEY)
    );

    let role = rig.store().hub_leave_status().unwrap();
    rig.holds.absent.store(false, Ordering::SeqCst);
    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    tokio::time::timeout(SOON, recover(&rig.f.shared, &holds, true))
        .await
        .unwrap();
    assert_eq!(
        *rig.holds.calls.lock().unwrap(),
        [("hub.cancel_move".into(), SAMPLE_KEY.into())]
    );
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    assert_eq!(rig.store().hub_leave_status().unwrap(), role);
    assert_eq!(rig.choice(), before);
}

struct PairingSafety(AtomicBool);

pub(in crate::runtime) fn allow_automatic_hub_choice_for_hello_test(store: &FedStore) {
    store.install_safety_levels(Arc::new(PairingSafety(AtomicBool::new(false))));
}

#[async_trait::async_trait]
impl crate::kept_yes::SafetyLevels for PairingSafety {
    async fn read(&self) -> Result<subc_client_rs::ConfigSafetyLevelsResponse, String> {
        use subc_client_rs::SafetyLevel::{Balanced, Locked};
        let level = if self.0.load(Ordering::SeqCst) {
            Locked
        } else {
            Balanced
        };
        Ok(subc_client_rs::ConfigSafetyLevelsResponse::new(
            Vec::new(),
            true,
            Some(level),
            None,
            Vec::new(),
        ))
    }
}

#[tokio::test]
async fn hub_set_active_automatic_rechecks_pairing_coverage_and_locked_at_commit() {
    let rig = Arc::new(Rig::new("hub-set-active-after-pairing"));
    let safety = Arc::new(PairingSafety(AtomicBool::new(false)));
    rig.store().install_safety_levels(safety.clone());
    let own = rig.own();
    let peer = rig.peer.fingerprint();
    let key = rig.peer.to_hex();
    rig.choose(Some(&own));
    let before = rig.choice();
    let to_peer = json!({"fingerprint": peer, "after_pairing": true});
    let no_question = |_| async { panic!("the pairing must never open a question") };
    assert_eq!(
        error(rig.set(to_peer.clone(), true, no_question).await).0,
        "fed_hub_confirmation_required"
    );
    assert!(rig.holds.methods().is_empty());
    rig.sql(&format!(
        "INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                    opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
           VALUES (1, '{key}', 'dialer', 0, 1, 2, 'granted', 'typed', {});
         INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
           SELECT peer_pubkey_hex, last_insert_rowid(), 1, 'attempt', roster_version FROM roster;",
        fed_core::time::now_ms().saturating_sub(1000),
    ));
    let announce_self = format!("INSERT INTO hub_peer_choices VALUES ('{key}', '{peer}')");
    rig.sql(&announce_self);

    rig.holds.script(|| {
        Err(refusal(
            Some("join_archived_agents_present"),
            json!({"text": "private"}),
        ))
    });
    assert_plain(
        rig.set(to_peer.clone(), true, no_question).await,
        "join_archived_agents_present",
        "Restore the archived Fonsos on this computer before joining another group.",
    );
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "the archived Fonso refusal does not hold a key",
    );
    assert_eq!(rig.choice(), before);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    rig.holds.calls.lock().unwrap().clear();

    for lock_during_admission in [false, true] {
        let locked = safety.clone();
        let fixture = Arc::downgrade(&rig);
        rig.holds.script(move || {
            if lock_during_admission {
                locked.0.store(true, Ordering::SeqCst);
            } else {
                fixture
                    .upgrade()
                    .unwrap()
                    .sql("DELETE FROM hub_peer_choices");
            }
            persistent_hold()
        });
        assert_eq!(
            error(rig.set(to_peer.clone(), true, no_question).await).0,
            "fed_hub_confirmation_required"
        );
        rig.holds.assert_calls(
            &["hub.admit_move", "hub.cancel_move"],
            "a refused automatic write cancels only its hold",
        );
        assert_eq!(rig.choice(), before);
        assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
        rig.holds.calls.lock().unwrap().clear();
        if lock_during_admission {
            safety.0.store(false, Ordering::SeqCst);
        } else {
            rig.sql(&announce_self);
        }
    }

    rig.holds.script(persistent_hold);
    assert_done(rig.set(to_peer, true, no_question).await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "automatic commit does not wait for notification",
    );
    assert_eq!(
        rig.choice().unwrap().fingerprint.as_deref(),
        Some(peer.as_str())
    );
    let saved = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    rig.holds.script(|| Err(refusal(None, Value::Null)));
    assert!(!rig.settle().await);
    assert_eq!(
        rig.store().hub_move_recovery().unwrap().notification,
        Some(saved)
    );
    assert!(rig.settle().await);

    rig.sql(&format!(
        "UPDATE hub_peer_choices SET fingerprint = '{own}' WHERE peer_key_hex = '{key}'"
    ));
    rig.holds.script(persistent_hold);
    assert_done(
        rig.set(
            json!({"self": true, "after_pairing": true}),
            true,
            no_question,
        )
        .await,
    );
    let stepped_back = rig.choice().unwrap();
    assert_eq!(stepped_back.fingerprint, Some(own));
    assert_eq!(stepped_back.generation, 3);
}

#[tokio::test]
async fn hub_move_targeted_settles_only_when_delivery_and_capability_allow_it() {
    let rig = Arc::new(Rig::new("hub-move-targeted-abort"));
    rig.choose(Some(OTHER));
    let before = rig.choice();
    *rig.holds.next_error.lock().unwrap() =
        Some(ProviderError::NotSent(Some("target_changed".into())));
    let (code, detail) = error(rig.yes_targeted(rig.to_peer()).await);
    assert_eq!(code, "fed_target_unavailable");
    assert_eq!(detail["causes"][0]["started"], "no");
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert!(rig.settle().await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "non-dispatch proof needs no cancellation",
    );

    rig.holds.calls.lock().unwrap().clear();
    *rig.holds.next_error.lock().unwrap() =
        Some(ProviderError::Unclear(Some("target_changed".into())));
    let downgrade = Arc::downgrade(&rig);
    rig.holds.script(move || {
        downgrade
            .upgrade()
            .unwrap()
            .holds
            .target_unsupported
            .store(true, Ordering::SeqCst);
        Err(refusal(None, Value::Null))
    });
    assert_eq!(
        error(rig.yes_targeted(rig.to_peer()).await).0,
        "fed_target_unavailable"
    );
    assert!(!rig.settle().await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "an old registration cannot settle a targeted key",
    );
    let saved = rig.store().hub_move_recovery().unwrap().pending.unwrap();
    assert!(saved.targeted);
    assert_eq!(saved.request_key, rig.holds.calls.lock().unwrap()[0].1);

    let denied = rig
        .ask_with_activation(rig.to_peer(), true, |_| async {
            panic!("no question after downgrade")
        })
        .await;
    assert_plain(
        denied,
        "hub_move_unavailable",
        "Update Fonsos and Projects before changing the main computer.",
    );
    rig.holds.target_unsupported.store(false, Ordering::SeqCst);
    *rig.holds.next_error.lock().unwrap() = Some(ProviderError::NotSent(None));
    assert!(!rig.settle().await);
    assert_eq!(
        rig.store().hub_move_recovery().unwrap().pending.as_ref(),
        Some(&saved)
    );
    rig.holds
        .script(|| Ok(json!({"result": {"cleared": false}})));
    assert!(rig.settle().await);
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move", "hub.cancel_move"],
        "only the exact key is aborted",
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert_eq!(rig.choice(), before);

    // A previous key still excludes an ordinary selection if cancellation fails.
    assert_eq!(
        rig.store()
            .hub_move_begin(
                &rig.store()
                    .hub_targeted_move_plan(
                        rig.account.local.public(),
                        HubMoveTarget::Peer(rig.peer)
                    )
                    .unwrap(),
                SAMPLE_KEY,
            )
            .unwrap(),
        HubMoveWrite::Done,
    );
    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| Ok(json!({"cleared": true})));
    assert_no_hold(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.cancel_move"],
        "a malformed cancellation does not unblock admission",
    );
    assert_eq!(
        rig.store().hub_move_pending().unwrap().as_deref(),
        Some(SAMPLE_KEY)
    );
    assert_eq!(rig.choice(), before);
    assert!(rig.settle().await);

    rig.holds.calls.lock().unwrap().clear();
    assert_no_hold(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move"],
        "an unbound target needs a persistent hold",
    );
    assert_eq!(rig.choice(), before);

    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| {
        Err(refusal(
            Some("invalid_params"),
            json!({"target_machine_id": "unexpected"}),
        ))
    });
    assert_no_hold(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "rejection of the targeted request does not retry it as legacy",
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert_eq!(rig.choice(), before);

    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| {
        Err(refusal(
            Some("hub_move_held"),
            json!({"hold_until_ms": HOLD_UNTIL, "text": "private"}),
        ))
    });
    let outcome = rig.yes_targeted(rig.to_peer()).await;
    let HandlerOutcome::ErrorWithDetail {
        code,
        message,
        detail,
    } = outcome
    else {
        panic!("expected a timed refusal: {outcome:?}");
    };
    assert_eq!(code, "hub_move_held");
    assert_eq!(
        message,
        "Another change of the main computer isn't finished yet. Try again later."
    );
    assert_eq!(detail, json!({"hold_until_ms": HOLD_UNTIL}));
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "a refused admission has no hold to cancel",
    );
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    assert_eq!(rig.choice(), before);

    rig.holds.calls.lock().unwrap().clear();
    rig.holds
        .script(|| Ok(json!({"admitted": true, "persistent": true})));
    assert_no_hold(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move"],
        "bare admission success is unclear and needs exact-key cancellation",
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert_eq!(rig.choice(), before);

    rig.holds.calls.lock().unwrap().clear();
    rig.holds.script(|| {
        Err(refusal(
            Some("join_archived_agents_present"),
            json!({"text": "private"}),
        ))
    });
    assert_plain(
        rig.yes_targeted(rig.to_peer()).await,
        "join_archived_agents_present",
        "Restore the archived Fonsos on this computer before joining another group.",
    );
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "a definite refusal needs no cancellation",
    );
    assert!(rig.store().hub_move_pending().unwrap().is_none());

    for (code, detail, expected) in [
        ("join_archived_agents_present", json!({"agents": [{"name": "linnet"}]}), "Restore the archived Fonso linnet on this computer before joining another group."),
        ("join_archived_agents_present", json!({"agents": [{"name": "linnet"}, {"name": "wren"}]}), "Restore these archived Fonsos on this computer before joining another group: linnet and wren."),
        ("join_archived_agents_present", json!({"agents": [{"name": "a"}, {"name": "b"}, {"name": "c"}, {"name": "d"}, {"name": "e"}, {"name": "f"}, {"name": "g"}, {"name": "h"}]}), "Restore these archived Fonsos on this computer before joining another group: a, b, c, d, e and 3 more."),
        ("join_agent_archived_in_fleet", json!({"agents": [{"name": "linnet"}]}), "A Fonso of this computer is archived in the group you want to join: linnet. Restore it there first."),
        ("join_agent_archived_in_fleet", json!({"agents": [{"name": "linnet"}, {"name": "wren"}]}), "These Fonsos of this computer are archived in the group you want to join: linnet and wren. Restore them there first."),
    ] {
        rig.holds.calls.lock().unwrap().clear();
        rig.holds.script(move || Err(refusal(Some(code), detail)));
        assert_plain(rig.yes_targeted(rig.to_peer()).await, code, expected);
        rig.holds.assert_calls(&["hub.admit_move"], "the refusal settles its key");
        assert!(rig.store().hub_move_pending().unwrap().is_none());
        assert_eq!(rig.choice(), before);
    }

    rig.holds.calls.lock().unwrap().clear();
    rig.holds
        .script(|| Err(refusal(Some("join_agent_archived_in_fleet"), Value::Null)));
    assert_plain(
        rig.yes_targeted(rig.to_peer()).await,
        "join_agent_archived_in_fleet",
        "A Fonso of this computer is archived in the group you want to join. Restore it there first.",
    );
    rig.holds
        .assert_calls(&["hub.admit_move"], "the refusal settles its key");
    assert!(rig.store().hub_move_pending().unwrap().is_none());
    assert_eq!(rig.choice(), before);

    let machine = "bc".repeat(16);
    rig.bind_peer_machine(&machine);
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    let calls = rig.holds.recorded.lock().unwrap();
    let admission = calls.last().unwrap();
    assert_eq!(admission["params"]["target_machine_id"], machine);
    assert_ne!(
        admission["params"]["target_machine_id"],
        rig.peer.fingerprint()
    );
    assert_eq!(
        rig.store().hub_move_recovery().unwrap(),
        Default::default(),
        "timed admission sends no notification"
    );
}

struct CatalogHolds {
    catalog: crate::subc::CatalogClient,
    dispatch: Arc<crate::subc::ConsumerDispatchShared>,
}

#[async_trait::async_trait]
impl MoveHolds for CatalogHolds {
    async fn usable(&self) -> bool {
        panic!("a targeted selection must not check legacy support")
    }

    async fn call(&self, _: Vec<u8>) -> Result<Vec<u8>, LocalManagementCallError> {
        panic!("a targeted selection must not send an unpinned call")
    }

    async fn connect(
        self: Arc<Self>,
        requirement: ProviderRequirement,
    ) -> Result<Box<dyn PinnedHolds>, ProviderError> {
        Ok(Box::new(LocalPinnedHolds {
            provider: HubProvider::connect(&self.catalog, requirement).await?,
            dispatch: Arc::clone(&self.dispatch),
        }))
    }
}

#[tokio::test]
async fn targeted_selections_keep_the_catalog_pin_across_confirmation() {
    use crate::subc::{scripted_daemon, tests::phone_catalog_script_modules};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use subc_control::{CatalogState, ClientControlResponse};
    use subc_protocol::manifest::CapabilityDeclarations;
    use subc_protocol::FrameType;
    let mut capable =
        crate::sharing::tests::entry(ENTORHINAL_MODULE, &["hub.admit_move"], None, true);
    capable.state = Some(CatalogState::Running);
    capable.incarnation = Some("capable".into());
    capable.spawn = Some(10);
    capable.capabilities = Some(CapabilityDeclarations {
        provides: vec!["hub-admit-target/v1".into()],
        requires: vec![],
        must_never_reach: vec![],
    });
    let mut old = capable.clone();
    old.incarnation = Some("old".into());
    old.spawn = Some(11);
    old.capabilities = None;
    let mut unpinned = capable.clone();
    unpinned.incarnation = None;
    let mut restored = capable.clone();
    restored.incarnation = Some("restored".into());
    restored.spawn = Some(12);
    for (set, tag) in [(false, "hub-move-pinned"), (true, "hub-set-pinned")] {
        let rig = Rig::new(tag);
        rig.choose(Some(OTHER));
        let before = rig.choice();
        rig.bind_peer_machine(OTHER);
        let plan = rig
            .store()
            .hub_targeted_move_plan(rig.account.local.public(), HubMoveTarget::Peer(rig.peer))
            .unwrap();
        assert_eq!(
            rig.store().hub_move_begin(&plan, SAMPLE_KEY).unwrap(),
            HubMoveWrite::Done
        );
        let saved = rig.store().hub_move_recovery().unwrap();
        let (catalog, server, _, reads) = phone_catalog_script_modules(vec![
            (None, 1, vec![], Duration::ZERO),
            (None, 2, vec![old.clone()], Duration::ZERO),
            (None, 3, vec![unpinned.clone()], Duration::ZERO),
            (None, 4, vec![capable.clone()], Duration::ZERO),
            (None, 5, vec![old.clone()], Duration::ZERO),
            (None, 6, vec![restored.clone()], Duration::ZERO),
        ])
        .await;
        let (dispatch, mut daemon) = scripted_daemon::start_pin_capable(tag, false).await;
        let holds = Arc::new(CatalogHolds { catalog, dispatch });
        let runtime = &rig.f.runtime;
        let select = |confirm| async {
            if set {
                crate::hub::set_with_admission(
                    Some(runtime.clone()),
                    Some(&Principal::Direct),
                    &json!({"params":{"fingerprint": rig.peer.fingerprint()}}),
                    HubLeaveActivation::for_test(true),
                    Some(holds.clone()),
                    confirm,
                )
                .await
            } else {
                direct(
                    Some((runtime.clone(), holds.clone())),
                    Some(&Principal::Direct),
                    &json!({"params": rig.to_peer()}),
                    HubLeaveActivation::for_test(true),
                    confirm,
                )
                .await
            }
        };
        let confirmations = AtomicUsize::new(0);
        let confirm = |_| {
            let question = confirmations.fetch_add(1, Ordering::SeqCst);
            let holds = &holds;
            async move {
                if question == 0 {
                    // The newly registered module no longer supports targeted admission.
                    let current = holds
                        .catalog
                        .running_module_registration(ENTORHINAL_MODULE)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(current.pin.unwrap().spawn, 11);
                }
                Ok(())
            }
        };
        for missing in ["provider", "capability", "pin"] {
            assert_plain(
                select(confirm).await,
                "hub_move_unavailable",
                "Update Fonsos and Projects before changing the main computer.",
            );
            assert_eq!(confirmations.load(Ordering::SeqCst), 0, "missing {missing}");
            assert_eq!(
                rig.store().hub_move_recovery().unwrap(),
                saved,
                "missing {missing}"
            );
            assert_eq!(rig.choice(), before, "missing {missing}");
        }
        rig.store().hub_move_forget(SAMPLE_KEY).unwrap();

        for replaced in [true, false] {
            let call = select(confirm);
            tokio::pin!(call);
            let open = tokio::select! {
                frame = daemon.next_of(FrameType::Request) => frame,
                result = &mut call => panic!("selection ended before opening its pinned route: {result:?}"),
            };
            let body: Value = serde_json::from_slice(&open.body).unwrap();
            assert_eq!(open.header.channel, 0);
            assert_eq!(body["op"], "route.open");
            let pin = if replaced {
                json!({"incarnation": "capable", "spawn": 10})
            } else {
                json!({"incarnation": "restored", "spawn": 12})
            };
            assert_eq!(body["expect_target"], pin);
            let pending = rig.store().hub_move_recovery().unwrap().pending.unwrap();
            assert!(pending.targeted);
            assert_eq!(pending.target_machine_id.as_deref(), Some(OTHER));
            if replaced {
                daemon.send(scripted_daemon::reply(
                    FrameType::Error,
                    0,
                    0,
                    open.header.corr,
                    br#"{"code":"target_changed","message":"spawn changed"}"#.to_vec(),
                ));
                let outcome = tokio::select! {
                    result = &mut call => result,
                    frame = daemon.next_of(FrameType::Request) => panic!("an unsent admission must not be retried or cancelled: {frame:?}"),
                };
                assert_no_hold(outcome);
                assert_eq!(rig.choice(), before);
                // Open a separate copy of the committed database; the running
                // fixture still holds the lease on its original.
                let copy = rig.account.dir.join("after-unsent");
                std::fs::create_dir(&copy).unwrap();
                let path = copy.join("store.db");
                rusqlite::Connection::open(&rig.account.path)
                    .unwrap()
                    .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
                    .unwrap();
                let reopened = FedStore::open(&StorageDescriptor {
                    module_id: "qr-test".into(),
                    storage_namespace: "default".into(),
                    isolation: Isolation::Module,
                    backend: StorageBackend::Sqlite {
                        path: path.to_string_lossy().into_owned(),
                    },
                })
                .unwrap();
                assert_eq!(reopened.hub_move_recovery().unwrap(), Default::default());
            } else {
                let channel = scripted_daemon::FIRST_ROUTE_CHANNEL;
                let epoch = scripted_daemon::ROUTE_EPOCH;
                daemon.send(scripted_daemon::reply(
                    FrameType::Response,
                    0,
                    0,
                    open.header.corr,
                    serde_json::to_vec(&ClientControlResponse::RouteOpen {
                        route_channel: channel,
                        route_epoch: epoch,
                        request_window: None,
                        watch_window: None,
                    })
                    .unwrap(),
                ));
                let frame = tokio::select! {
                    frame = daemon.next_of(FrameType::Request) => frame,
                    result = &mut call => panic!("selection ended before asking for admission: {result:?}"),
                };
                assert_eq!(frame.header.channel, channel);
                assert_eq!(
                    serde_json::from_slice::<Value>(&frame.body).unwrap(),
                    json!({
                        "method":"hub.admit_move",
                        "params":{"request_key":pending.request_key, "target_machine_id":OTHER},
                    })
                );
                daemon.send(scripted_daemon::reply(
                    FrameType::Response,
                    channel,
                    epoch,
                    frame.header.corr,
                    serde_json::to_vec(
                        &json!({"result":{"admitted":true,"hold_until_ms":HOLD_UNTIL}}),
                    )
                    .unwrap(),
                ));
                assert_done(tokio::time::timeout(SOON, call).await.unwrap());
                assert_eq!(
                    rig.choice().unwrap().fingerprint,
                    Some(rig.peer.fingerprint())
                );
            }
        }
        assert_eq!(confirmations.load(Ordering::SeqCst), 2);
        assert_eq!(reads.load(Ordering::SeqCst), 6);
        server.await.unwrap();
    }
}

async fn announcing_session(
    rig: &Rig,
    remote: Arc<DeviceKeypair>,
    pin: &str,
    generation: u64,
) -> ActivePeerSession {
    let peer = remote.public().fingerprint();
    let announces = announces_hub(&peer, generation, &peer, Some(pin));
    announcing_session_with(rig, remote, &announces).await
}

fn announces_hub(
    fingerprint: &str,
    generation: u64,
    set_by: &str,
    pin: Option<&str>,
) -> HelloAnnouncement {
    use fed_core::frame::HubPin;
    HelloAnnouncement {
        hub: Some(HubAnnouncement {
            choice: HubChoice {
                kind: "computer".into(),
                fingerprint: Some(fingerprint.to_owned()),
                generation,
                set_by: set_by.to_owned(),
            },
            pin: pin.map(|pin| HubPin {
                spki_sha256: pin.to_owned(),
                leaf_port: 7422,
            }),
        }),
        ..Default::default()
    }
}

async fn announcing_session_with(
    rig: &Rig,
    remote: Arc<DeviceKeypair>,
    announces: &HelloAnnouncement,
) -> ActivePeerSession {
    use fed_core::session::{exchange_hello, exchange_hello_announcing, SessionDriver};

    let peer = remote.public();
    let keys = rig.account.local.clone();
    let (mut local, mut far) = tokio::io::duplex(16 * 1024);
    let pinned = [keys.public()];
    let (local_noise, far_noise) = tokio::join!(
        initiate(&mut local, keys.clone(), peer),
        respond(&mut far, remote, &pinned),
    );
    let (mut local_noise, mut far_noise) = (local_noise.unwrap(), far_noise.unwrap());
    let ours = HelloParams {
        max_subscriptions: 10,
        max_body_bytes: 4096,
        max_in_flight: 8,
        keepalive_interval_ms: 60_000,
        incarnation: rig.store().incarnation().into(),
        ledger_epoch: "ledger-local".into(),
        device_name: "local".into(),
        features: vec![],
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    let theirs = HelloParams {
        incarnation: uuid::Uuid::new_v4().to_string(),
        device_name: "remote".into(),
        ..ours.clone()
    };
    let (negotiated, peer_negotiated) = tokio::join!(
        exchange_hello(&mut local, &mut local_noise, &ours),
        exchange_hello_announcing(&mut far, &mut far_noise, &theirs, announces),
    );
    peer_negotiated.unwrap();
    let negotiated = negotiated.unwrap();
    let (driver, handle, _events) =
        SessionDriver::new(local, local_noise, negotiated.clone(), ours);
    ActivePeerSession {
        candidate: SessionCandidate {
            connection_attempt_id_hex: None,
            initiator_pubkey: keys.public(),
        },
        hub_pairing: rig.store().roster_ceremony_counter(peer).unwrap(),
        carrier: CarrierKind::Tcp,
        handle,
        task: tokio::spawn(async move {
            let reason = std::future::pending().await;
            drop(driver);
            reason
        }),
        notices: mpsc::channel(1).1,
        last_heard: super::super::dial::just_heard(),
        negotiated,
    }
}

fn plant_restored_hub(rig: &Rig, pin: &str) {
    allow_automatic_hub_choice_for_hello_test(rig.store());
    rig.choose(Some(OTHER));
    let peer = rig.peer.to_hex();
    rig.sql(&format!(
        "UPDATE hub SET spki_sha256 = '{pin}', leaf_port = 4000;
         INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                    opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
            VALUES (1, '{peer}', 'dialer', 0, 1, 2, 'granted', 'typed', {});
         INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
            SELECT peer_pubkey_hex, last_insert_rowid(), 1, 'attempt', roster_version FROM roster
            WHERE peer_pubkey_hex = '{peer}';",
        now_ms().saturating_sub(1000),
    ));
}

#[tokio::test]
async fn hub_recovers_from_the_new_identity_hello_without_an_operation() {
    for refuse_first in [false, true] {
        let remote = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = remote.public();
        let rig = Rig::with_peer("hub-restore-from-hello", peer);
        let pin = "dd".repeat(32);
        plant_restored_hub(&rig, &pin);
        let gate = Arc::new(Semaphore::new(0));
        *rig.holds.gate.lock().unwrap() = Some(gate.clone());
        if refuse_first {
            rig.holds
                .script(|| Err(refusal(Some("agent_move_open"), Value::Null)));
        }
        let runtime = rig.f.runtime.clone();
        let holds: Arc<dyn MoveHolds> = rig.holds.clone();
        let recovery = tokio::spawn(async move {
            let registration = runtime.shared.catalog.entorhinal_registration();
            recover_moves(
                &runtime.shared,
                &holds,
                false,
                registration,
                Some((&runtime, HubLeaveActivation::for_test(false))),
            )
            .await;
        });
        let session = announcing_session(&rig, remote, &pin, 1).await;
        let attempt = rig.store().hub_hello_attempt(peer).unwrap();
        rig.store()
            .record_session_facts(
                peer,
                attempt.pairing.unwrap(),
                attempt,
                &session.negotiated.peer_announcement,
                fed_core::time::now_ms(),
            )
            .unwrap();
        let sessions = rig.f.shared.health.hub_sessions();
        let mut slot = None;
        assert!(sessions
            .install(peer, &mut slot, session, || true)
            .is_none());
        let mut changes = rig.store().management_signals.subscribe_hub();
        tokio::time::timeout(SOON, rig.holds.entered.notified())
            .await
            .unwrap();
        assert_eq!(rig.choice().unwrap().fingerprint.as_deref(), Some(OTHER));
        assert!(!rig
            .store()
            .hub_inventory(&rig.own())
            .unwrap()
            .conflicts
            .is_empty());
        let answered = tokio::time::Instant::now();
        gate.add_permits(1);
        if refuse_first {
            tokio::time::timeout(SOON, rig.holds.entered.notified())
                .await
                .unwrap();
            assert!(answered.elapsed() >= RESTORED_HUB_RETRY);
            assert_eq!(rig.choice().unwrap().fingerprint.as_deref(), Some(OTHER));
            gate.add_permits(1);
        }
        tokio::time::timeout(SOON, changes.changed())
            .await
            .unwrap()
            .unwrap();
        let saved = rig.store().hub_read().unwrap().unwrap();
        assert_eq!(saved.choice.fingerprint, Some(peer.fingerprint()));
        assert_eq!(saved.pin.unwrap().spki_sha256, pin);
        assert!(rig
            .store()
            .hub_inventory(&rig.own())
            .unwrap()
            .conflicts
            .is_empty());
        assert_eq!(
            rig.holds.methods(),
            vec!["hub.admit_move"; if refuse_first { 2 } else { 1 }]
        );
        recovery.abort();
        sessions.take(peer, &mut slot).unwrap().task.abort();
    }
}

#[tokio::test]
async fn hub_set_after_pairing_restores_a_hub_with_the_active_admission_path() {
    for targeted in [false, true] {
        let remote = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = remote.public();
        let rig = Rig::with_peer("hub-set-restored", peer);
        let pin = "dd".repeat(32);
        plant_restored_hub(&rig, &pin);
        rig.bind_peer_machine(OTHER);
        let session = announcing_session(&rig, remote, &pin, 1).await;
        let sessions = rig.f.shared.health.hub_sessions();
        let mut slot = None;
        assert!(sessions
            .install(peer, &mut slot, session, || true)
            .is_none());
        if targeted {
            rig.holds.script(persistent_hold);
        }
        let params = json!({"fingerprint": peer.fingerprint(), "after_pairing": true});
        assert_done(
            rig.set(params, targeted, |_| async {
                panic!("a recovered hub does not ask")
            })
            .await,
        );
        assert_eq!(
            rig.holds.recorded.lock().unwrap()[0]["params"],
            if targeted {
                json!({"request_key": SAMPLE_KEY, "target_machine_id": OTHER})
            } else {
                json!({"request_key": SAMPLE_KEY})
            }
        );
        if targeted {
            assert!(rig.settle().await);
            assert_eq!(
                rig.holds.recorded.lock().unwrap()[1]["params"]["target_hub_id"],
                pin
            );
        }
        sessions.take(peer, &mut slot).unwrap().task.abort();
    }
}

#[tokio::test]
async fn hub_move_targeted_saves_the_installed_sessions_exact_pin() {
    let remote = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = remote.public();
    let rig = Rig::with_peer("hub-move-exact-notification", peer);
    rig.choose(Some(OTHER));
    let pin = "dd".repeat(32);
    let active = announcing_session(&rig, remote, &pin, 1).await;
    let sessions = rig.f.shared.health.hub_sessions();
    let mut slot = None;
    assert!(sessions.install(peer, &mut slot, active, || true).is_none());
    rig.holds
        .script(|| Ok(json!({"result": {"admitted": true, "persistent": true}})));
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    let active = sessions.take(peer, &mut slot).unwrap();
    active.task.abort();
    assert!(active.task.await.unwrap_err().is_cancelled());
    let expected = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap();
    assert_eq!(expected.target_hub_id.as_ref(), Some(&pin));

    rig.holds.script(|| Err(refusal(None, Value::Null)));
    assert!(!rig.settle().await);
    rig.sql(&format!("UPDATE hub SET spki_sha256 = '{}', leaf_port = 7422;\n        UPDATE roster SET ceremony_counter = ceremony_counter + 1;", "ee".repeat(32)));
    assert!(rig.settle().await);
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    for request in rig.holds.recorded.lock().unwrap().iter().skip(1) {
        assert_eq!(
            request["params"],
            json!({"request_key": SAMPLE_KEY, "target_hub_id": pin})
        );
    }
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.move_committed", "hub.move_committed"],
        "exact pin retry",
    );
}

fn finish_detachment_for_rejoin(rig: &Rig) {
    rig.sql(&format!(
        "INSERT INTO hub_detachment (singleton, previous_generation, finalized) VALUES (1, '007', 1);
         INSERT INTO hub_local_pin VALUES (1, '{}', 4321)",
        "aa".repeat(32)
    ));
}

#[tokio::test]
async fn hub_rejoin_adopts_the_installed_choice_and_pin_without_publishing_a_local_choice() {
    let remote = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = remote.public();
    let fingerprint = peer.fingerprint();
    let machine = "bc".repeat(16);
    let new_pin = "dd".repeat(32);
    let old_pin = "ee".repeat(32);
    for (incoming, floor, pin, former, use_set, next) in [
        (3, 2, Some(new_pin.as_str()), true, false, 4),
        (2, 2, None, true, true, 3),
        (1, 42, Some(new_pin.as_str()), false, true, 43),
        (1, i64::MAX, None, true, false, 1_000_000_000),
    ] {
        let rig = Rig::with_peer("hub-rejoin-adopts", peer);
        let own = rig.own();
        rig.f
            .apply_settings(json!({"devices": {"confirm_hub_change": false}}));
        rig.bind_peer_machine(&machine);
        rig.choose(Some(if former { &fingerprint } else { OTHER }));
        rig.sql(&format!(
            "UPDATE hub SET generation = 2, after_pairing = 1, spki_sha256 = '{old_pin}', leaf_port = 4000;
             INSERT INTO hub_peer_choices VALUES ('{}', '{own}');
             INSERT INTO cpair_windows (generation, target_pubkey_hex, role, pinned_roster_version,
                                         opened_at_ms, expires_at_ms, state, end_detail, ended_at_ms)
               VALUES (1, '{}', 'dialer', 0, 1, 2, 'granted', 'typed', {});
             INSERT INTO cpair_peer_evidence (peer_pubkey_hex, window_id, generation, attempt, roster_version)
               SELECT peer_pubkey_hex, last_insert_rowid(), 1, 'attempt', roster_version FROM roster;",
            peer.to_hex(), peer.to_hex(), now_ms().saturating_sub(1000),
        ));
        if incoming == 2 {
            rig.store()
                .install_safety_levels(Arc::new(PairingSafety(AtomicBool::new(false))));
            let plan = rig
                .store()
                .hub_after_pairing_move_plan(rig.account.local.public(), HubMoveTarget::Own)
                .unwrap();
            assert_eq!(
                plan.after_pairing_choice(),
                Some(AfterPairingChoice::Chosen)
            );
        }
        let before_leave = rig.to_peer();
        finish_detachment_for_rejoin(&rig);
        rig.sql(&format!(
            "UPDATE hub_local_state SET generation_floor = {floor};
            INSERT INTO hub_joined SELECT peer_pubkey_hex FROM roster;"
        ));
        rig.sql(
            "INSERT INTO paired_devices (public_key_hex, name, bind_session)
                 SELECT peer_pubkey_hex, 'Studio', 'studio' FROM roster",
        );
        if !former {
            let attempt = rig.store().hub_hello_attempt(peer).unwrap();
            rig.store()
                .record_session_facts(
                    peer,
                    attempt.pairing.unwrap(),
                    attempt,
                    &HelloAnnouncement {
                        machine_id: Some(OTHER.into()),
                        ..Default::default()
                    },
                    fed_core::time::now_ms(),
                )
                .unwrap();
            rig.sql(&format!(
                "INSERT INTO rdv_tombstones (x25519_pubkey_hex, enrollment_id, generation, issued_at_ms, record_json, created_ms)
                 VALUES ('{}', 'enrollment', '1', '1', '{{}}', 1)",
                rig.account.local.public().to_hex(),
            ));
        }
        let setter = if incoming == 2 { &own } else { &fingerprint };
        let announcement = announces_hub(&fingerprint, incoming, setter, pin);
        let active = announcing_session_with(&rig, remote.clone(), &announcement).await;
        let sessions = rig.f.shared.health.hub_sessions();
        let mut slot = None;
        assert!(sessions.install(peer, &mut slot, active, || true).is_none());
        let no_question = |_| async { panic!("a reader must not ask about a rejoin") };
        assert_eq!(
            error(
                rig.ask_with_activation(before_leave.clone(), false, no_question)
                    .await
            ),
            ("hub_choice_changed".into(), json!({"fingerprint": own}))
        );
        assert_plain(
            rig.ask_with_activation(rig.to_peer(), false, no_question)
                .await,
            "hub_leave_unavailable",
            "Update Connected Devices before you sync with another computer.",
        );

        let saved = rig.store().hub_read().unwrap();
        let expected_question = if former {
            "Keep this computer in sync with \"Studio\" from now on? Your other computers don't change."
        } else {
            "Keep this computer in sync with the other computer from now on? Your other computers don't change."
        };
        let no_prompt = |question: Question| async move {
            assert_eq!(question.english(), expected_question);
            Err(OperatorConfirmError::PresenceUnsupportedPlatform)
        };
        let refused = if use_set {
            rig.set(json!({"fingerprint": fingerprint}), true, no_prompt)
                .await
        } else {
            rig.ask_with_activation(rig.to_peer(), true, no_prompt)
                .await
        };
        assert_eq!(error(refused).0, "fed_operator_confirmation_refused");
        assert_eq!(rig.store().hub_read().unwrap(), saved);
        assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
        rig.holds.assert_calls(&[], "without a real answer");

        let mut changed = rig.store().management_signals.subscribe_hub();
        rig.holds.script(persistent_hold);
        let yes = |question: Question| async move {
            assert_eq!(question.english(), expected_question);
            Ok(())
        };
        let outcome = if use_set {
            rig.set(json!({"fingerprint": fingerprint}), true, yes)
                .await
        } else {
            rig.ask_with_activation(rig.to_peer(), true, yes).await
        };
        assert_done(outcome);
        assert!(changed.has_changed().unwrap());
        changed.borrow_and_update();
        assert_eq!(rig.store().hub_read().unwrap(), announcement.hub);
        let hello = rig.store().hub_hello_snapshot(&own, peer).unwrap();
        assert_eq!(hello.role.role_revision, 2);
        assert!(hello.outbound_suppressed);
        assert!(!hello.aligned);
        assert!(matches!(hello.role.choice, EffectiveHubChoice::Shared(_)));
        assert!(rig.store().hub_joined().unwrap().is_empty());
        let projection = rig.f.runtime.hub_read().unwrap();
        if let Some(pin) = pin {
            assert_eq!(projection["hub"]["spki_sha256"], pin);
        } else {
            assert!(projection["hub"].is_null());
        }
        let recovery = rig.store().hub_move_recovery().unwrap();
        assert!(recovery.pending.is_none());
        assert_eq!(recovery.notification.unwrap().target_hub_id.as_deref(), pin);
        let admitted_machine = if former { json!(machine) } else { Value::Null };
        assert_eq!(
            rig.holds.recorded.lock().unwrap()[0]["params"]["target_machine_id"],
            admitted_machine
        );
        rig.holds
            .assert_calls(&["hub.admit_move"], "saved before notifying ENTO");
        assert_eq!(
            error(
                rig.ask_with_activation(before_leave, true, no_question)
                    .await
            )
            .0,
            "hub_choice_changed"
        );
        let db = rusqlite::Connection::open(&rig.account.path).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT after_pairing, EXISTS (SELECT 1 FROM hub_local_pin) FROM hub",
                [],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?))
            )
            .unwrap(),
            (false, false)
        );
        if incoming == 2 {
            assert_eq!(
                error(
                    rig.set(
                        json!({"self": true, "after_pairing": true}),
                        true,
                        no_question
                    )
                    .await
                )
                .0,
                "fed_hub_confirmation_required"
            );
        }
        assert!(rig.settle().await);
        rig.choose(Some(OTHER));
        assert_eq!(rig.choice().unwrap().generation, next);
        rig.choose(Some(OTHER));
        assert_eq!(rig.choice().unwrap().generation, next + 1);
        sessions.take(peer, &mut slot).unwrap().task.abort();
    }
}

#[tokio::test]
async fn hub_rejoin_rejects_missing_or_replaced_session_evidence_and_rolls_back_failed_commit() {
    let remote = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = remote.public();
    let fingerprint = peer.fingerprint();
    let rig = Rig::with_peer("hub-rejoin-session", peer);
    rig.bind_peer_machine(&"bc".repeat(16));
    rig.choose(Some(&fingerprint));
    finish_detachment_for_rejoin(&rig);
    rig.sql(&format!(
        "INSERT INTO hub_peer_choices VALUES ('{}', '{fingerprint}')",
        peer.to_hex()
    ));
    let retained = rig.store().hub_read().unwrap();
    let before = rig.f.runtime.hub_role().unwrap();
    let sessions = rig.f.shared.health.hub_sessions();
    let slot = Arc::new(StdMutex::new(None));
    let no_question = |_| async { panic!("no question without the target's usable choice") };
    let changed = "The main computer was changed meanwhile. Check it, then try again.";
    let assert_changed = |outcome, expected| {
        assert!(
            matches!(outcome, HandlerOutcome::ErrorWithDetail { code, detail, message }
            if code == "hub_choice_changed" && detail == json!({"fingerprint": rig.own()}) && message == expected)
        );
    };
    assert_changed(
        rig.ask_with_activation(rig.to_peer(), true, no_question)
            .await,
        changed,
    );
    let pin = "dd".repeat(32);
    let good = announces_hub(&fingerprint, 3, &fingerprint, Some(&pin));
    for (announcement, message) in [
        (HelloAnnouncement { hub_detached: true, ..Default::default() },
            "The other computer doesn't sync with other computers. Choose another one."),
        (HelloAnnouncement::default(),
            "The other computer doesn't say which one is its main computer. Choose its main computer again there, by its fingerprint, and confirm it. Then try again."),
        (announces_hub(OTHER, 5, &fingerprint, Some(&pin)), changed),
    ] {
        let session = announcing_session_with(&rig, remote.clone(), &announcement).await;
        assert!(sessions.install(peer, &mut slot.lock().unwrap(), session, || true).is_none());
        assert_changed(rig.ask_with_activation(rig.to_peer(), true, no_question).await, message);
        sessions.take(peer, &mut slot.lock().unwrap()).unwrap().task.abort();
    }
    let original = announcing_session_with(&rig, remote.clone(), &good).await;
    let replacement = announcing_session_with(&rig, remote.clone(), &good).await;
    assert!(sessions
        .install(peer, &mut slot.lock().unwrap(), original, || true)
        .is_none());
    let replace_in_question = |_| async {
        let mut slot = slot.lock().unwrap();
        sessions.take(peer, &mut slot).unwrap().task.abort();
        assert!(sessions
            .install(peer, &mut slot, replacement, || true)
            .is_none());
        Ok(())
    };
    assert_changed(
        rig.ask_with_activation(rig.to_peer(), true, replace_in_question)
            .await,
        changed,
    );
    rig.holds
        .assert_calls(&[], "an identical replacement is still another session");

    let shared = rig.f.shared.clone();
    let active = slot.clone();
    rig.holds.script(move || {
        shared
            .health
            .hub_sessions()
            .take(peer, &mut active.lock().unwrap())
            .unwrap()
            .task
            .abort();
        persistent_hold()
    });
    assert_changed(rig.yes_targeted(rig.to_peer()).await, changed);
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move"],
        "removed during admission",
    );
    rig.holds.calls.lock().unwrap().clear();
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    assert_eq!(rig.f.runtime.hub_role().unwrap(), before);

    let session = announcing_session_with(&rig, remote, &good).await;
    assert!(sessions
        .install(peer, &mut slot.lock().unwrap(), session, || true)
        .is_none());
    rig.sql(
        "CREATE TRIGGER refuse_rejoin BEFORE DELETE ON hub_detachment
             BEGIN SELECT RAISE(ABORT, 'could not end detachment'); END;",
    );
    rig.holds.script(persistent_hold);
    assert_eq!(
        error(rig.yes_targeted(rig.to_peer()).await).0,
        "fed_target_unavailable"
    );
    rig.holds.assert_calls(
        &["hub.admit_move", "hub.cancel_move"],
        "rolled back before commit",
    );
    assert_eq!(rig.store().hub_read().unwrap(), retained);
    assert_eq!(rig.f.runtime.hub_role().unwrap(), before);
    assert!(
        !rig.store()
            .hub_hello_snapshot(&rig.own(), peer)
            .unwrap()
            .outbound_suppressed
    );
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    rig.sql("DROP TRIGGER refuse_rejoin");
    rig.holds.calls.lock().unwrap().clear();
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    rig.holds.assert_calls(
        &["hub.admit_move"],
        "the timed rejoin committed with the same evidence",
    );
    assert_eq!(rig.store().hub_read().unwrap(), good.hub);
    assert!(
        rig.store()
            .hub_hello_snapshot(&rig.own(), peer)
            .unwrap()
            .outbound_suppressed
    );
    assert_eq!(rig.store().hub_move_recovery().unwrap(), Default::default());
    sessions
        .take(peer, &mut slot.lock().unwrap())
        .unwrap()
        .task
        .abort();
}

#[tokio::test]
async fn hub_move_refinement_uses_winning_session_and_retries_saved_id_after_import() {
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_store::store::{export_trust_document, import_trust_document};

    let remote = Arc::new(DeviceKeypair::generate().unwrap());
    let peer = remote.public();
    let rig = Rig::with_peer("hub-move-refinement", peer);
    rig.choose(Some(OTHER));
    rig.holds
        .script(|| Ok(json!({"result": {"admitted": true, "persistent": true}})));
    assert_done(rig.yes_targeted(rig.to_peer()).await);
    let key = rig
        .store()
        .hub_move_recovery()
        .unwrap()
        .notification
        .unwrap()
        .request_key;
    assert!(rig.settle().await);

    let exact = "dd".repeat(32);
    let winner = announcing_session(&rig, remote.clone(), &exact, 40).await;
    let loser = announcing_session(&rig, remote, &"ee".repeat(32), 41).await;
    let record = |session: &ActivePeerSession| {
        rig.store()
            .record_session_facts(
                peer,
                session.hub_pairing.unwrap(),
                rig.store().hub_hello_attempt(peer).unwrap(),
                &session.negotiated.peer_announcement,
                1,
            )
            .unwrap();
    };
    let holds: Arc<dyn MoveHolds> = rig.holds.clone();
    record(&loser);
    assert!(refine(&rig.f.shared, &holds).await);
    assert_eq!(
        rig.holds.methods(),
        ["hub.admit_move", "hub.move_committed"]
    );
    record(&winner);
    let sessions = rig.f.shared.health.hub_sessions();
    let mut slot = None;
    assert!(sessions.install(peer, &mut slot, winner, || true).is_none());
    tokio::time::timeout(SOON, sessions.installed_pin.notified())
        .await
        .unwrap();
    record(&loser);
    let stored = rig.store().hub_read().unwrap().unwrap();
    assert_eq!(
        (stored.choice.generation, stored.choice.set_by),
        (41, peer.fingerprint())
    );
    assert_eq!(stored.pin.unwrap().spki_sha256, "ee".repeat(32));

    rig.holds.script(|| Err(refusal(None, Value::Null)));
    assert!(!refine(&rig.f.shared, &holds).await);
    assert!(rig.store().hub_move_recovery().unwrap().null_binding);
    let first = json!({"request_key": SAMPLE_KEY, "target_hub_id": exact});
    assert_eq!(rig.holds.recorded.lock().unwrap()[2]["params"], first);
    assert_eq!(rig.holds.calls.lock().unwrap()[2].1, key);

    sessions.take(peer, &mut slot).unwrap().task.abort();
    loser.task.abort();
    let restored = rig.account.dir.join("restored");
    std::fs::create_dir(&restored).unwrap();
    let restored_path = restored.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: restored_path.to_string_lossy().into_owned(),
        },
    };
    drop(FedStore::open(&descriptor).unwrap());
    // Import requires an empty trust store. Copy only the local move binding
    // and hub projection to the stopped target before importing trust.
    let snapshot = rusqlite::Connection::open(&restored_path).unwrap();
    snapshot
        .execute(
            "ATTACH DATABASE ?1 AS original",
            [rig.account.path.to_str().unwrap()],
        )
        .unwrap();
    snapshot
        .execute_batch(
            "INSERT INTO main.hub SELECT * FROM original.hub;
        INSERT INTO main.hub_move_binding SELECT * FROM original.hub_move_binding;",
        )
        .unwrap();
    drop(snapshot);
    let exported = export_trust_document(&restored_path).unwrap();
    import_trust_document(&exported.bytes, &restored, None).unwrap();
    let reopened = Arc::new(FedStore::open(&descriptor).unwrap());
    let restarted = InventoryFixture::with_store(
        "hub-refine-import",
        peer,
        reopened.clone(),
        rig.account.local.clone(),
    );
    assert!(reopened.hub_read().unwrap().is_none());
    tokio::time::timeout(SOON, recover(&restarted.shared, &holds, true))
        .await
        .unwrap();
    assert_eq!(rig.holds.recorded.lock().unwrap()[3]["params"], first);
    assert_eq!(rig.holds.calls.lock().unwrap()[3].1, key);
    assert_eq!(reopened.hub_move_recovery().unwrap(), Default::default());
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
    let provider: Arc<dyn MoveHolds> = rig.holds.clone();
    tokio::time::timeout(SOON, recover(&rig.f.shared, &provider, true))
        .await
        .unwrap();
    rig.holds
        .assert_calls(&["hub.admit_move", "hub.cancel_move"], "readable key");
    assert_eq!(rig.choice(), before);
    assert_done(rig.yes(rig.to_peer()).await);
}

/// The published samples: every reply of the real handlers, with the calls that they
/// made to Fonsos and Projects on the way.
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
    // The choice changes while Fonsos and Projects answers.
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
                HubLeaveActivation::for_test(false),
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
    // Two published sentences have the former name of Fonsos and Projects. Readers go by the code.
    let bytes = crate::hub::tests::current_sample_wording(
        std::fs::read_to_string(path)
            .unwrap()
            .replace("Agents and Projects", "Fonsos and Projects"),
    );
    let published: Value = serde_json::from_str(&bytes).unwrap();
    if cfg!(not(target_os = "linux")) {
        let name = "confirmation_account_without_password";
        vectors["cases"][name] = published["cases"][name].clone();
    }
    let produced = format!("{}\n", serde_json::to_string_pretty(&vectors).unwrap());
    assert_eq!(bytes, produced);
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
