use super::*;
use crate::config_consent::tests::{
    answered, assert_proof, now, registered_key, request, statement, vector, Directory, NOW_MS,
};
use crate::consent_statement::CLOCK_SKEW_MS;
use crate::store::TestDir;
use std::sync::atomic::{AtomicBool, Ordering};

const HANG_GUARD: Duration = Duration::from_secs(30);
/// A day after the filing: the short card's five minutes play no part.
const LATER_MS: u64 = NOW_MS + 24 * 60 * 60 * 1000;

fn later() -> u64 {
    LATER_MS
}

fn computer() -> PublicKey {
    PublicKey::from_hex(&"01".repeat(32)).unwrap()
}

/// The requests of Callosum's side and their replies, recorded from the real
/// Approvals.
fn recorded() -> Value {
    serde_json::from_str(include_str!(
        "../../fed-module/tests/fixtures/approvals-waiting-card.json"
    ))
    .unwrap()
}

/// A recorded requester record, as Approvals would give it for this filing.
fn record_of(recorded: &Value, id: &str, filing: &Value) -> Value {
    let mut record = recorded["reply"]["result"].clone();
    assert!(record.is_object());
    record["elicitation_id"] = json!(id);
    for member in ["binding", "config_plan", "dedup_key"] {
        record[member] = filing[member].clone();
    }
    record
}

struct Card {
    id: String,
    filing: Value,
    /// What `consent.await` and `consent.get` return.
    record: Value,
}

/// The next filing stops here for good, as when Callosum is killed meanwhile.
#[derive(Clone, Copy, PartialEq)]
enum Crash {
    BeforeFiling,
    BeforeReply,
}

/// Approvals with its cards in memory. It outlives the handler, as the real one
/// outlives a restart of Callosum.
struct Approvals {
    cards: Mutex<Vec<Card>>,
    calls: Mutex<Vec<(String, Value)>>,
    support: Mutex<ConfigPlanSupport>,
    catalog_unreadable: AtomicBool,
    crash: Mutex<Option<Crash>>,
    /// Every call of this method fails with the code.
    failing: Mutex<Option<(&'static str, Option<&'static str>)>>,
    /// Refuses every filing that has display texts.
    refuses_texts: AtomicBool,
    /// Takes every filing, but its reply never arrives.
    loses_replies: AtomicBool,
    changed: Notify,
}

impl Approvals {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cards: Mutex::default(),
            calls: Mutex::default(),
            support: Mutex::new(ConfigPlanSupport {
                no_expiry: true,
                ..Default::default()
            }),
            catalog_unreadable: AtomicBool::default(),
            crash: Mutex::default(),
            failing: Mutex::default(),
            refuses_texts: AtomicBool::default(),
            loses_replies: AtomicBool::default(),
            changed: Notify::new(),
        })
    }

    fn calls(&self, method: &str) -> Vec<Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(called, _)| called == method)
            .map(|(_, params)| params.clone())
            .collect()
    }

    fn fail(&self, failing: Option<(&'static str, Option<&'static str>)>) {
        *self.failing.lock().unwrap() = failing;
        self.changed.notify_waiters();
    }

    fn states(&self) -> Vec<String> {
        self.cards
            .lock()
            .unwrap()
            .iter()
            .map(|card| card.record["state"].as_str().unwrap().to_owned())
            .collect()
    }

    fn set(&self, card: usize, record: Value) {
        self.cards.lock().unwrap()[card].record = record;
        self.changed.notify_waiters();
    }

    fn forget_cards(&self) {
        self.cards.lock().unwrap().clear();
        self.changed.notify_waiters();
    }

    /// The phone's signed approval of the card's current round, issued at that
    /// time.
    fn approve(&self, card: usize, issued_at_ms: u64) {
        let signed = {
            let cards = self.cards.lock().unwrap();
            let card = &cards[card];
            let round = card.record["round"].as_u64().unwrap_or(0);
            statement(&card.filing, |statement| {
                statement.elicitation_id = card.id.clone();
                statement.issued_at_ms = issued_at_ms;
                statement.round = round;
            })
        };
        self.answer(card, answered(1, "approve", Some(signed)));
    }

    fn decline(&self, card: usize) {
        self.answer(card, answered(1, "decline", None));
    }

    /// The recorded answer with the members of this one in place of its own.
    fn answer(&self, card: usize, answer: Value) {
        let record = {
            let cards = self.cards.lock().unwrap();
            let card = &cards[card];
            let mut record = record_of(&recorded()["requester_read"], &card.id, &card.filing);
            let members = record.as_object_mut().unwrap();
            for member in ["statement", "signature_b64url", "answered_choice_id"] {
                members.remove(member).unwrap();
            }
            members.extend(answer.as_object().unwrap().clone());
            record["elicitation_id"] = json!(card.id);
            if let Some(round) = card.record.get("round") {
                record["round"] = round.clone();
                record["answer_seq"] = json!(round.as_u64().unwrap() + 1);
            }
            record
        };
        self.set(card, record);
    }

    fn file(&self, filing: &Value) -> Value {
        let mut cards = self.cards.lock().unwrap();
        let same_key = |card: &&mut Card| {
            card.record["state"] == "pending" && card.filing["dedup_key"] == filing["dedup_key"]
        };
        if let Some(open) = cards.iter_mut().find(same_key) {
            if open.filing == *filing {
                return json!({"elicitation_id": open.id});
            }
            open.record["state"] = json!("withdrawn");
        }
        let id = format!("el_{}", cards.len() + 1);
        let recorded = recorded();
        cards.push(Card {
            id: id.clone(),
            filing: filing.clone(),
            record: record_of(&recorded["found_by_key"]["open"], &id, filing),
        });
        let mut reply = recorded["filing"]["reply"]["result"].clone();
        reply["elicitation_id"] = json!(id);
        reply
    }

    fn record(&self, params: &Value) -> Result<Value, ServiceError> {
        let cards = self.cards.lock().unwrap();
        let found = match params["dedup_key"].as_str() {
            Some(key) => cards
                .iter()
                .rfind(|card| card.filing["dedup_key"] == key)
                .ok_or(
                    recorded()["found_by_key"]["before_the_filing"]["reply"]["error"]["code"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                ),
            None => cards
                .iter()
                .find(|card| card.id == params["elicitation_id"])
                .ok_or("elicitation_not_owner".to_owned()),
        };
        found
            .map(|card| card.record.clone())
            .map_err(|code| failure(Some(&code)))
    }

    async fn await_change(&self, params: &Value) -> Result<Value, ServiceError> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            self.failure("consent.await")?;
            let record = self.record(params)?;
            if record["state"] != "pending" {
                return Ok(record);
            }
            changed.await;
        }
    }

    fn failure(&self, method: &str) -> Result<(), ServiceError> {
        match *self.failing.lock().unwrap() {
            Some((failing, code)) if failing == method => Err(failure(code)),
            _ => Ok(()),
        }
    }

    /// Wait until so many calls of this method have come.
    async fn called(&self, method: &str, count: usize) {
        eventually(|| self.calls(method).len() >= count).await;
    }
}

fn failure(code: Option<&str>) -> ServiceError {
    ServiceError {
        code: code.map(str::to_owned),
        message: "scripted".into(),
    }
}

async fn eventually(mut condition: impl FnMut() -> bool) {
    let waiting = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(HANG_GUARD, waiting)
        .await
        .expect("the expected state never came");
}

#[async_trait::async_trait]
impl ModuleService for Approvals {
    async fn config_plan_support(&self) -> Option<ConfigPlanSupport> {
        (!self.catalog_unreadable.load(Ordering::SeqCst)).then(|| *self.support.lock().unwrap())
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        _timeout: Duration,
    ) -> Result<Value, ServiceError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_owned(), params.clone()));
        if method == "consent.await" {
            return self.await_change(&params).await;
        }
        self.failure(method)?;
        match method {
            "consent.request"
                if self.refuses_texts.load(Ordering::SeqCst)
                    && (params.get("field_texts").is_some()
                        || params.get("field_directions").is_some()
                        || params.get("changed_by").is_some()) =>
            {
                Err(failure(Some("elicitation_invalid_request")))
            }
            "consent.request" => {
                let crash = self.crash.lock().unwrap().take();
                if crash == Some(Crash::BeforeFiling) {
                    std::future::pending::<()>().await;
                }
                let reply = self.file(&params);
                self.changed.notify_waiters();
                if crash == Some(Crash::BeforeReply) {
                    std::future::pending::<()>().await;
                }
                if self.loses_replies.load(Ordering::SeqCst) {
                    return Err(failure(None));
                }
                Ok(reply)
            }
            "consent.get" => self.record(&params),
            "consent.withdraw" => {
                self.record(&params)?;
                let mut cards = self.cards.lock().unwrap();
                let card = cards
                    .iter_mut()
                    .find(|card| card.id == params["elicitation_id"])
                    .unwrap();
                if card.record["state"] == "pending" {
                    card.record["state"] = json!("withdrawn");
                }
                Ok(card.record.clone())
            }
            "consent.report_unverified" => {
                let mut cards = self.cards.lock().unwrap();
                let card = cards
                    .iter_mut()
                    .find(|card| card.id == params["elicitation_id"])
                    .unwrap();
                assert_eq!(params["answer_seq"], card.record["answer_seq"]);
                card.record = record_of(&recorded()["report"], &card.id, &card.filing);
                Ok(card.record.clone())
            }
            other => panic!("unexpected {other}"),
        }
    }
}

struct Link(AtomicBool);

#[async_trait::async_trait]
impl ServiceLink for Link {
    async fn sent_cancel(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fixture {
    root: TestDir,
    store: Arc<FedStore>,
    approvals: Arc<Approvals>,
}

type Served = tokio::task::JoinHandle<Result<Value, (&'static str, String)>>;
type ServedWithProof =
    tokio::task::JoinHandle<Result<(Value, Option<VerifiedProof>), (&'static str, String)>>;

/// One process of Callosum over the fixture's store.
struct Process {
    handler: Arc<ConsentHandler>,
    link: Arc<Link>,
    early: Arc<EarlyRequests>,
}

impl Fixture {
    fn new() -> Self {
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};

        let root = TestDir::new("waiting-cards");
        let store = FedStore::open(&StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_str().unwrap().into(),
            },
        })
        .unwrap();
        Self {
            root,
            store: Arc::new(store),
            approvals: Approvals::new(),
        }
    }

    fn start(&self) -> Process {
        self.start_with(true, now)
    }

    fn start_with(&self, key: bool, clock: fn() -> u64) -> Process {
        let link = Arc::new(Link(AtomicBool::new(true)));
        let handler = ConsentHandler::new(
            self.approvals.clone(),
            Arc::new(Directory { key }),
            computer(),
        )
        .with_clock(clock)
        .with_waiting(Arc::clone(&self.store), link.clone());
        Process {
            handler: Arc::new(handler),
            link,
            early: Arc::default(),
        }
    }

    fn row(&self, request: &ConsentRequest) -> Option<WaitingCard> {
        self.store
            .waiting_card(request.plan_digest.as_str())
            .unwrap()
    }

    fn break_store(&self) {
        self.run_sql("ALTER TABLE waiting_cards RENAME TO broken");
    }

    fn repair_store(&self) {
        self.run_sql("ALTER TABLE broken RENAME TO waiting_cards");
    }

    fn run_sql(&self, sql: &str) {
        rusqlite::Connection::open(self.root.join("store.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

impl Process {
    fn serve(&self, body: Value, cancel: &CancellationToken) -> Served {
        let (handler, cancel) = (Arc::clone(&self.handler), cancel.clone());
        tokio::spawn(async move { handler.serve_control_request(body, cancel).await })
    }

    fn ask(&self, request: &ConsentRequest) -> Served {
        self.serve(waiting(request), &CancellationToken::new())
    }

    fn serve_with_proof(&self, body: Value, cancel: &CancellationToken) -> ServedWithProof {
        let (handler, cancel) = (Arc::clone(&self.handler), cancel.clone());
        tokio::spawn(async move { handler.serve_control_request_with_proof(body, cancel).await })
    }

    fn sweep(&self) -> tokio::task::JoinHandle<()> {
        let (handler, early) = (Arc::clone(&self.handler), Arc::clone(&self.early));
        tokio::spawn(async move { handler.withdraw_unclaimed_cards(&early).await })
    }
}

fn waiting(request: &ConsentRequest) -> Value {
    let mut body = serde_json::to_value(request).unwrap();
    body["waits"] = json!(true);
    body
}

fn replacing(request: &ConsentRequest, replaced: &ConsentRequest) -> Value {
    let mut body = waiting(request);
    body["replaces"] = json!(replaced.plan_digest.as_str());
    body
}

/// Another plan of the same shape.
fn plan(revision: u64) -> ConsentRequest {
    let mut plan = request().plan;
    plan.base_revision = revision;
    ConsentRequest::new(plan).unwrap()
}

/// The answer's decision, or the error code.
async fn outcome(served: Served) -> String {
    match tokio::time::timeout(HANG_GUARD, served)
        .await
        .expect("the request was never answered")
        .unwrap()
    {
        Ok(reply) => reply["decision"].as_str().unwrap().to_owned(),
        Err((code, _)) => code.to_owned(),
    }
}

async fn reply_with_proof(served: ServedWithProof) -> (Value, Option<VerifiedProof>) {
    tokio::time::timeout(HANG_GUARD, served)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

fn assert_waiting_proof(proof: Option<VerifiedProof>, approvals: &Approvals, approve: bool) {
    if approve {
        let cards = approvals.cards.lock().unwrap();
        assert_proof(proof, &cards[0].record, &registered_key());
    } else {
        assert!(proof.is_none());
    }
}

#[tokio::test]
async fn a_waiting_card_has_no_deadline_and_a_late_yes_counts() {
    let fixture = Fixture::new();
    // The person answers a day later.
    let first = fixture.start();
    let request = request();
    let asked = first.ask(&request);
    fixture.approvals.called("consent.await", 1).await;
    asked.abort();
    let filing = &fixture.approvals.calls("consent.request")[0];
    assert!(filing.get("expires_in_ms").is_none());
    assert_eq!(filing["config_plan"]["base_revision"], "7");

    let second = fixture.start_with(true, later);
    fixture.approvals.approve(0, LATER_MS - 1000);
    let served = second.ask(&request);
    let reply = served.await.unwrap().unwrap();
    assert_eq!(
        reply,
        serde_json::to_value(ConsentResponse::new(&request, ConsentDecision::Approved)).unwrap()
    );
    assert_eq!(fixture.approvals.calls("consent.request").len(), 1);
}

#[tokio::test]
async fn an_approval_from_before_the_filing_or_from_the_future_is_refused() {
    for (issued_at_ms, accepted) in [
        (NOW_MS - CLOCK_SKEW_MS - 1, false),
        (NOW_MS - CLOCK_SKEW_MS, true),
        (LATER_MS + CLOCK_SKEW_MS, true),
        (LATER_MS + CLOCK_SKEW_MS + 1, false),
    ] {
        let fixture = Fixture::new();
        let request = request();
        let asked = fixture.start().ask(&request);
        fixture.approvals.called("consent.await", 1).await;
        asked.abort();
        fixture.approvals.approve(0, issued_at_ms);
        let asked = fixture.start_with(true, later).ask(&request);
        if accepted {
            assert_eq!(outcome(asked).await, "approved");
        } else {
            fixture
                .approvals
                .called("consent.report_unverified", 1)
                .await;
            assert_eq!(
                fixture.approvals.calls("consent.report_unverified")[0]["code"],
                "time"
            );
            asked.abort();
        }
    }
}

/// The members of a request that Approvals passes back unread, or whose value is
/// up to the requester.
fn without_own_values(params: &Value) -> Value {
    let mut params = params.clone();
    for value in [
        "/binding",
        "/dedup_key",
        "/config_plan/plan_digest",
        "/elicitation_id",
        "/timeout_ms",
    ] {
        if let Some(value) = params.pointer_mut(value) {
            *value = Value::Null;
        }
    }
    params
}

/// Callosum's own requests, for the plan of the recorded card, are the recorded
/// ones. The person's first yes can't be verified, so the card asks again.
#[tokio::test]
async fn the_requests_are_those_that_approvals_recorded() {
    let mut recorded = recorded();
    let plan = |revision: u64| {
        let mut plan = request().plan;
        plan.base_revision = revision;
        plan.changeset.fields[0].path = "settings.enabled".into();
        plan.changeset.policy_changes.clear();
        ConsentRequest::new(plan).unwrap()
    };
    let fixture = Fixture::new();
    fixture.approvals.support.lock().unwrap().get_by_key = true;
    *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeReply);
    let asked = fixture.start().ask(&plan(42));
    eventually(|| fixture.approvals.states() == ["pending"]).await;
    asked.abort();
    fixture.approvals.approve(0, NOW_MS - CLOCK_SKEW_MS - 1);

    let process = fixture.start_with(true, later);
    let asked = process.ask(&plan(42));
    fixture.approvals.called("consent.await", 2).await;
    let second = process.serve(replacing(&plan(43), &plan(42)), &CancellationToken::new());
    assert_eq!(outcome(asked).await, "expired");
    fixture.approvals.approve(1, LATER_MS);
    assert_eq!(outcome(second).await, "approved");

    let expected = |recorded: &Value| without_own_values(&recorded["params"]);
    let sent = |method: &str| -> Vec<Value> {
        let calls = fixture.approvals.calls(method);
        calls.iter().map(without_own_values).collect()
    };
    let filings = recorded["replacing_filings"].as_array_mut().unwrap();
    filings.truncate(2);
    assert_eq!(expected(&filings[0]), expected(&recorded["filing"]));
    let filings = recorded["replacing_filings"].as_array().unwrap();
    assert_eq!(
        sent("consent.request"),
        filings.iter().map(expected).collect::<Vec<_>>()
    );
    assert_eq!(
        sent("consent.get"),
        [expected(&recorded["found_by_key"]["open"])]
    );
    assert_eq!(
        sent("consent.await")[0],
        expected(&recorded["requester_read"])
    );
    assert_eq!(
        sent("consent.report_unverified"),
        [expected(&recorded["report"])]
    );
}

#[tokio::test]
async fn a_card_that_asks_again_takes_the_next_answer() {
    for approve in [true, false] {
        let fixture = Fixture::new();
        let asked = fixture
            .start_with(true, later)
            .serve_with_proof(waiting(&request()), &CancellationToken::new());
        fixture.approvals.called("consent.await", 1).await;
        fixture.approvals.approve(0, LATER_MS - CLOCK_SKEW_MS - 1);
        fixture
            .approvals
            .called("consent.report_unverified", 1)
            .await;
        fixture.approvals.called("consent.await", 2).await;
        if approve {
            fixture.approvals.approve(0, LATER_MS);
        } else {
            fixture.approvals.decline(0);
        }
        let expected = if approve { "approved" } else { "declined" };
        let (reply, proof) = reply_with_proof(asked).await;
        assert_eq!(reply["decision"], expected);
        assert_waiting_proof(proof, &fixture.approvals, approve);
        assert_eq!(fixture.approvals.calls("consent.request").len(), 1);
    }
}

/// An app that offers Approve for content the card can't explain gets it refused, also
/// when the card was filed by an earlier process.
#[tokio::test]
async fn nobody_can_approve_what_the_card_cannot_explain() {
    for restarted in [false, true] {
        let mut plan = request().plan;
        plan.changeset.policy_changes = vec![json!({"example": true})];
        let request = ConsentRequest::new(plan).unwrap();
        let fixture = Fixture::new();
        let cancel = CancellationToken::new();
        let mut asked = fixture.start().serve_with_proof(waiting(&request), &cancel);
        fixture.approvals.called("consent.await", 1).await;
        if restarted {
            asked.abort();
            asked = fixture.start().serve_with_proof(waiting(&request), &cancel);
            fixture.approvals.called("consent.await", 2).await;
        }
        fixture.approvals.approve(0, NOW_MS);
        fixture
            .approvals
            .called("consent.report_unverified", 1)
            .await;
        assert_eq!(
            fixture.approvals.calls("consent.report_unverified")[0]["code"],
            "decision"
        );
        fixture.approvals.decline(0);
        let (reply, proof) = reply_with_proof(asked).await;
        assert_eq!(reply["decision"], "declined");
        assert!(proof.is_none());
    }
}

/// Every way in which an open waiting card can end, with what the daemon hears.
/// Only the person's own Decline is `declined`.
#[tokio::test]
async fn only_a_persons_decline_is_declined() {
    type End = fn(&Approvals);
    let ends: [(&str, End, &str); 15] = [
        ("approved", |a| a.approve(0, NOW_MS), "approved"),
        ("declined", |a| a.decline(0), "declined"),
        (
            "withdrawn by somebody else",
            |a| a.set(0, json!({"state": "withdrawn"})),
            "expired",
        ),
        (
            "expired card",
            |a| a.set(0, json!({"state": "expired"})),
            "expired",
        ),
        (
            "unknown state",
            |a| a.set(0, json!({"state": "future"})),
            "expired",
        ),
        ("no state", |a| a.set(0, json!({})), "expired"),
        (
            "unknown choice",
            |a| a.answer(0, answered(1, "later", None)),
            "expired",
        ),
        (
            "no choice",
            |a| a.set(0, json!({"state": "answered"})),
            "expired",
        ),
        (
            "refused approval without a number",
            |a| {
                a.set(
                    0,
                    json!({"state": "answered", "answered_choice_id": "approve"}),
                )
            },
            "expired",
        ),
        (
            "refused approval, card not reopened",
            |a| {
                a.fail(Some((
                    "consent.report_unverified",
                    Some("elicitation_expired"),
                )));
                a.answer(0, answered(1, "approve", None));
            },
            "expired",
        ),
        (
            "elicitation_expired",
            |a| a.fail(Some(("consent.await", Some("elicitation_expired")))),
            "expired",
        ),
        (
            "elicitation_not_found",
            |a| a.fail(Some(("consent.await", Some("elicitation_not_found")))),
            "expired",
        ),
        (
            "elicitation_requester_refused",
            |a| {
                a.fail(Some((
                    "consent.await",
                    Some("elicitation_requester_refused"),
                )))
            },
            "expired",
        ),
        (
            "elicitation_invalid_request",
            |a| a.fail(Some(("consent.await", Some("elicitation_invalid_request")))),
            "expired",
        ),
        ("elicitation_not_owner", |a| a.forget_cards(), "expired"),
    ];
    for (name, end, expected) in ends {
        let fixture = Fixture::new();
        let process = fixture.start();
        let request = request();
        let asked = process.ask(&request);
        fixture.approvals.called("consent.await", 1).await;
        end(&fixture.approvals);
        assert_eq!(outcome(asked).await, expected, "{name}");
        assert_eq!(fixture.approvals.calls("consent.request").len(), 1);
        // The row of a person's answer stays until the answer has arrived.
        let row = fixture.row(&request);
        assert_eq!(row.is_some(), expected != "expired", "{name}");
        assert!(row.is_none_or(|row| row.settled_ms == Some(NOW_MS)));
    }
}

/// The ends without an open card. None of them says that a person declined.
#[tokio::test]
async fn a_waiting_request_that_cannot_be_raised_gets_an_error() {
    let unavailable = "approval_surface_unavailable";

    let fixture = Fixture::new();
    assert_eq!(
        outcome(fixture.start_with(false, now).ask(&request())).await,
        unavailable,
        "no key"
    );
    *fixture.approvals.support.lock().unwrap() = ConfigPlanSupport::default();
    assert_eq!(
        outcome(fixture.start().ask(&request())).await,
        unavailable,
        "no card without a deadline"
    );
    assert!(fixture.approvals.calls("consent.request").is_empty());
    assert!(fixture.row(&request()).is_none());

    for code in [Some("elicitation_too_many_open"), None] {
        let fixture = Fixture::new();
        fixture.approvals.fail(Some(("consent.request", code)));
        let process = fixture.start();
        assert_eq!(outcome(process.ask(&request())).await, unavailable);
        // The next request repeats the same filing.
        fixture.approvals.fail(None);
        let asked = process.ask(&request());
        fixture.approvals.called("consent.await", 1).await;
        let filings = fixture.approvals.calls("consent.request");
        assert!(filings.iter().all(|filing| *filing == filings[0]));
        asked.abort();
    }

    let fixture = Fixture::new();
    fixture.break_store();
    assert_eq!(
        outcome(fixture.start().ask(&request())).await,
        unavailable,
        "store"
    );
    assert!(fixture.approvals.calls("consent.request").is_empty());

    let fixture = Fixture::new();
    let process = fixture.start();
    let mut large = request().plan;
    let field = large.changeset.fields[0].clone();
    large.changeset.fields = vec![field; 65];
    let large = ConsentRequest::new(large).unwrap();
    assert_eq!(
        outcome(process.ask(&large)).await,
        "approval_plan_too_large"
    );

    let mut inconsistent = waiting(&request());
    inconsistent["base_revision"] = json!(8);
    let mut unreadable = waiting(&request());
    unreadable["replaces"] = json!("sha256:short");
    let mut unclear = waiting(&request());
    unclear["waits"] = json!("yes");
    for body in [
        inconsistent,
        unreadable,
        unclear,
        replacing(&request(), &request()),
    ] {
        let served = process.serve(body, &CancellationToken::new());
        assert_eq!(outcome(served).await, "invalid_request");
    }

    // Without a store, waiting requests aren't set up.
    let handler = ConsentHandler::new(
        fixture.approvals.clone(),
        Arc::new(Directory { key: true }),
        computer(),
    );
    let refused = handler
        .serve_control_request(waiting(&request()), CancellationToken::new())
        .await;
    assert_eq!(refused.unwrap_err().0, unavailable);
}

#[tokio::test]
async fn a_card_can_be_replaced_while_all_places_are_taken() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let cards = MAX_WAITING_CARDS as u64;
    let cancel = CancellationToken::new();
    let last = process.serve(waiting(&plan(cards)), &cancel);
    let mut open: Vec<_> = (1..cards).map(|n| process.ask(&plan(n))).collect();
    let awaits = |more: usize| {
        fixture
            .approvals
            .called("consent.await", MAX_WAITING_CARDS + more)
    };
    awaits(0).await;
    let another = || process.ask(&plan(cards + 1));
    assert_eq!(outcome(another()).await, "approval_surface_unavailable");

    // The replacement of a replacement is still one card.
    let first = open.remove(0);
    let second = process.serve(replacing(&plan(101), &plan(1)), &CancellationToken::new());
    assert_eq!(outcome(first).await, "expired");
    awaits(1).await;
    let third = process.serve(replacing(&plan(102), &plan(101)), &CancellationToken::new());
    assert_eq!(outcome(second).await, "expired");
    awaits(2).await;
    assert_eq!(outcome(another()).await, "approval_surface_unavailable");

    // A card that ends gives its place to another one.
    cancel.cancel();
    assert_eq!(outcome(last).await, "expired");
    let next = another();
    awaits(3).await;
    for asked in open.into_iter().chain([third, next]) {
        asked.abort();
    }
}

#[test]
fn a_replacement_that_fails_leaves_the_place_of_the_earlier_card() {
    let places = Arc::new(Places::default());
    let plan = |n: u64| n.to_string();
    let mut held: Vec<_> = (1..=MAX_WAITING_CARDS as u64)
        .map(|n| places.take(n, &plan(n), None).unwrap())
        .collect();
    assert!(places.take(50, &plan(50), None).is_none());
    // The daemon asks again for a plan whose earlier request is still open.
    let again = places.take(51, &plan(1), None).unwrap();
    let replacement = places.take(52, &plan(52), Some(&plan(2))).unwrap();
    assert!(places.take(53, &plan(53), Some(&plan(9999))).is_none());
    drop((again, replacement));
    assert!(places.take(54, &plan(54), None).is_none(), "all wait again");
    drop(held.pop());
    assert!(places.take(55, &plan(55), None).is_some());
}

#[tokio::test]
async fn a_cancel_from_the_daemon_withdraws_the_card() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let cancel = CancellationToken::new();
    let asked = process.serve(waiting(&request()), &cancel);
    fixture.approvals.called("consent.await", 1).await;
    cancel.cancel();
    assert_eq!(outcome(asked).await, "expired");
    eventually(|| fixture.row(&request()).is_none()).await;
    assert_eq!(fixture.approvals.states(), ["withdrawn"]);
}

#[tokio::test]
async fn short_proof_obeys_the_final_cancel_check_but_not_a_late_deadline() {
    for cancel_after_check in [false, true] {
        let fixture = Fixture::new();
        let process = fixture.start();
        let waiting = process.ask(&request());
        fixture.approvals.called("consent.await", 1).await;
        fixture.approvals.approve(0, NOW_MS);
        assert_eq!(outcome(waiting).await, "approved");

        let cancel = CancellationToken::new();
        let short = plan(8);
        let asked = process.serve_with_proof(serde_json::to_value(&short).unwrap(), &cancel);
        fixture.approvals.called("consent.await", 2).await;
        let db = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        fixture.approvals.approve(1, NOW_MS);
        let cards = process.handler.waiting.as_ref().unwrap();
        // The short path takes this lock after verification, then forgets the
        // settled waiting card. The write cannot finish while we hold SQLite.
        eventually(|| cards.changing.try_lock().is_err()).await;
        assert!(!asked.is_finished());
        if cancel_after_check {
            cancel.cancel();
        } else {
            tokio::time::pause();
            tokio::time::advance(MAX_BUDGET + Duration::from_secs(1)).await;
            tokio::time::resume();
        }
        db.execute_batch("ROLLBACK").unwrap();
        let (reply, proof) = reply_with_proof(asked).await;
        if cancel_after_check {
            assert_eq!(reply["decision"], "expired");
            assert!(proof.is_none());
        } else {
            assert_eq!(reply["decision"], "approved");
            let cards = fixture.approvals.cards.lock().unwrap();
            assert_proof(proof, &cards[1].record, &registered_key());
        }
    }
}

#[tokio::test]
async fn waiting_proof_obeys_cancellation_and_replacement_at_settlement() {
    thread_local! {
        static CLOCK_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    fn clock() -> u64 {
        CLOCK_READS.set(CLOCK_READS.get() + 1);
        NOW_MS
    }

    for after_settlement in [false, true] {
        for replace in [false, true] {
            let fixture = Fixture::new();
            let process = fixture.start_with(true, clock);
            let cards = process.handler.waiting.as_ref().unwrap();
            let request = request();
            let digest = request.plan_digest.as_str();
            let cancel = CancellationToken::new();
            let asked = process.serve_with_proof(waiting(&request), &cancel);
            fixture.approvals.called("consent.await", 1).await;
            let end = if replace {
                cards.state().open[digest].replaced.clone()
            } else {
                cancel.clone()
            };

            if after_settlement {
                let db = rusqlite::Connection::open(fixture.root.join("store.db")).unwrap();
                db.execute_batch("BEGIN IMMEDIATE").unwrap();
                fixture.approvals.approve(0, NOW_MS);
                // Settlement has accepted the answer, but saving it still waits on SQLite.
                eventually(|| cards.state().settled.contains(digest)).await;
                assert!(!asked.is_finished());
                end.cancel();
                db.execute_batch("ROLLBACK").unwrap();
            } else {
                let changing = cards.changing.lock().await;
                CLOCK_READS.set(0);
                fixture.approvals.approve(0, NOW_MS);
                // Reading the clock for settlement follows the answer check.
                // The first read after the card is answered is for its binding.
                eventually(|| CLOCK_READS.get() >= 2).await;
                assert!(!cards.state().settled.contains(digest));
                end.cancel();
                drop(changing);
            }
            let (reply, proof) = reply_with_proof(asked).await;
            assert_eq!(
                reply["decision"],
                if after_settlement {
                    "approved"
                } else {
                    "expired"
                }
            );
            assert_waiting_proof(proof, &fixture.approvals, after_settlement);
        }
    }
}

#[tokio::test]
async fn a_lost_connection_keeps_the_card_for_the_next_process() {
    let fixture = Fixture::new();
    let process = fixture.start();
    process.link.0.store(false, Ordering::SeqCst);
    let cancel = CancellationToken::new();
    let asked = process.serve(waiting(&request()), &cancel);
    fixture.approvals.called("consent.await", 1).await;
    cancel.cancel();
    assert_eq!(outcome(asked).await, "expired");
    // The check runs on a task of its own, which ends without a call.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fixture.approvals.states(), ["pending"]);

    let asked = fixture.start().ask(&request());
    fixture.approvals.called("consent.await", 2).await;
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
    assert_eq!(fixture.approvals.calls("consent.request").len(), 1);
}

#[tokio::test]
async fn an_answer_that_a_lost_connection_swallowed_counts_after_the_restart() {
    let fixture = Fixture::new();
    let process = fixture.start();
    process.link.0.store(false, Ordering::SeqCst);
    let asked = process.ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    asked.abort();
    fixture.approvals.approve(0, NOW_MS);
    // The request is already cancelled when its card says yes.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let asked = process.serve(waiting(&request()), &cancel);
    assert_eq!(outcome(asked).await, "expired");

    assert_eq!(outcome(fixture.start().ask(&request())).await, "approved");
}

#[tokio::test]
async fn a_new_request_for_a_cancelled_plan_keeps_its_card() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let cancel = CancellationToken::new();
    let first = process.serve(waiting(&request()), &cancel);
    fixture.approvals.called("consent.await", 1).await;
    let second = process.ask(&request());
    // The newer request has the card; the older one ends, although nobody
    // cancelled it.
    assert_eq!(outcome(first).await, "expired");
    cancel.cancel();
    fixture.approvals.called("consent.await", 2).await;
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(second).await, "approved");
    assert!(fixture.approvals.calls("consent.withdraw").is_empty());
}

#[tokio::test]
async fn a_crash_before_the_filing_repeats_it() {
    let fixture = Fixture::new();
    *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeFiling);
    let asked = fixture.start().ask(&request());
    fixture.approvals.called("consent.request", 1).await;
    // The row is there before Approvals has the card.
    assert!(fixture.row(&request()).unwrap().elicitation_id.is_none());
    asked.abort();

    let asked = fixture.start_with(true, later).ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    let filings = fixture.approvals.calls("consent.request");
    assert_eq!(filings.len(), 2);
    assert_eq!(filings[0], filings[1]);
    assert_eq!(fixture.approvals.states(), ["pending"]);
    assert_eq!(fixture.row(&request()).unwrap().filed_ms, NOW_MS);
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
}

#[tokio::test]
async fn a_crash_before_the_filings_reply_leaves_one_card() {
    for get_by_key in [false, true] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().get_by_key = get_by_key;
        *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeReply);
        let asked = fixture.start().ask(&request());
        eventually(|| fixture.approvals.states() == ["pending"]).await;
        asked.abort();

        if get_by_key {
            // Without the look-up, Approvals would file a second card now.
            fixture.approvals.approve(0, NOW_MS);
        }
        let asked = fixture.start().ask(&request());
        if !get_by_key {
            fixture.approvals.called("consent.await", 1).await;
            fixture.approvals.approve(0, NOW_MS);
        }
        assert_eq!(outcome(asked).await, "approved");
        assert_eq!(fixture.approvals.states(), ["answered"]);
    }
}

#[tokio::test]
async fn a_failed_look_up_files_no_second_card() {
    let fixture = Fixture::new();
    fixture.approvals.support.lock().unwrap().get_by_key = true;
    *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeReply);
    let asked = fixture.start().ask(&request());
    eventually(|| fixture.approvals.states() == ["pending"]).await;
    asked.abort();
    fixture.approvals.approve(0, NOW_MS);
    fixture.approvals.fail(Some(("consent.get", None)));
    let process = fixture.start();
    assert_eq!(
        outcome(process.ask(&request())).await,
        "approval_surface_unavailable"
    );
    fixture.approvals.fail(None);
    assert_eq!(outcome(process.ask(&request())).await, "approved");
    assert_eq!(fixture.approvals.states(), ["answered"]);
}

#[tokio::test]
async fn an_answer_is_repeated_once_by_the_next_process_and_then_asked_anew() {
    for approve in [true, false] {
        let expected = if approve { "approved" } else { "declined" };
        let fixture = Fixture::new();
        let first = fixture.start();
        let cancel = CancellationToken::new();
        let asked = first.serve_with_proof(waiting(&request()), &cancel);
        fixture.approvals.called("consent.await", 1).await;
        if approve {
            fixture.approvals.approve(0, NOW_MS);
        } else {
            fixture.approvals.decline(0);
        }
        // This reply gets lost with the connection.
        let (first_reply, proof) = reply_with_proof(asked).await;
        assert_eq!(first_reply["decision"], expected);
        assert_waiting_proof(proof, &fixture.approvals, approve);

        let second = fixture.start();
        let (second_reply, proof) =
            reply_with_proof(second.serve_with_proof(waiting(&request()), &cancel)).await;
        assert_eq!(
            serde_json::to_vec(&second_reply).unwrap(),
            serde_json::to_vec(&first_reply).unwrap()
        );
        assert_waiting_proof(proof, &fixture.approvals, approve);
        assert_eq!(fixture.approvals.calls("consent.await").len(), 2);
        assert_eq!(fixture.approvals.states(), ["answered"]);

        // The same plan again in this process: the person is asked again.
        let asked = second.ask(&request());
        eventually(|| fixture.approvals.states() == ["answered", "pending"]).await;
        fixture.approvals.called("consent.await", 3).await;
        assert!(!asked.is_finished());
        assert!(fixture.row(&request()).unwrap().settled_ms.is_none());
        asked.abort();
    }
}

#[tokio::test]
async fn fresh_answer_after_restart_never_reuses_the_refused_proof() {
    let fixture = Fixture::new();
    let asked = fixture.start().ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
    let mut body = waiting(&request());
    body["fresh_answer"] = json!(true);
    let asked = fixture.start().serve(body, &CancellationToken::new());
    eventually(|| fixture.approvals.states() == ["answered", "pending"]).await;
    let filings = fixture.approvals.calls("consent.request");
    assert_ne!(filings[0]["dedup_key"], filings[1]["dedup_key"]);
    assert!(filings[1].get("fresh_answer").is_none());
    fixture.approvals.decline(1);
    assert_eq!(outcome(asked).await, "declined");
}

#[tokio::test]
async fn an_old_answer_does_not_count_again_after_a_restart() {
    let fixture = Fixture::new();
    let asked = fixture.start().ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");

    let asked = fixture.start_with(true, later).ask(&request());
    eventually(|| fixture.approvals.states() == ["answered", "pending"]).await;
    fixture.approvals.decline(1);
    assert_eq!(outcome(asked).await, "declined");
}

#[tokio::test]
async fn an_answer_does_not_count_again_after_another_card_was_answered() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let (approved, declined) = (plan(1), plan(2));
    let asked = process.ask(&approved);
    fixture.approvals.called("consent.await", 1).await;
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
    let asked = process.ask(&declined);
    fixture.approvals.called("consent.await", 2).await;
    fixture.approvals.decline(1);
    assert_eq!(outcome(asked).await, "declined");

    let asked = fixture.start().ask(&approved);
    eventually(|| fixture.approvals.states() == ["answered", "answered", "pending"]).await;
    asked.abort();
}

#[tokio::test]
async fn a_card_that_approvals_no_longer_knows_is_filed_anew() {
    let fixture = Fixture::new();
    let asked = fixture.start().ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    asked.abort();
    fixture.approvals.forget_cards();

    let asked = fixture.start_with(true, later).ask(&request());
    fixture.approvals.called("consent.await", 3).await;
    assert_eq!(fixture.approvals.states(), ["pending"]);
    let filings = fixture.approvals.calls("consent.request");
    assert_ne!(
        filings[0]["binding"]["correlation"],
        filings[1]["binding"]["correlation"]
    );
    // The time of an approval counts from the new filing.
    assert_eq!(fixture.row(&request()).unwrap().filed_ms, LATER_MS);
    fixture.approvals.approve(0, LATER_MS);
    assert_eq!(outcome(asked).await, "approved");
}

#[tokio::test]
async fn a_replacing_request_takes_the_card_over() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let (old, new) = (plan(1), plan(2));
    let first = process.ask(&old);
    fixture.approvals.called("consent.await", 1).await;
    let second = process.serve(replacing(&new, &old), &CancellationToken::new());
    assert_eq!(outcome(first).await, "expired");
    let filings = fixture.approvals.calls("consent.request");
    assert_eq!(filings[0]["dedup_key"], filings[1]["dedup_key"]);
    assert_eq!(fixture.approvals.states(), ["withdrawn", "pending"]);
    eventually(|| fixture.row(&old).is_none()).await;
    fixture.approvals.approve(1, NOW_MS);
    assert_eq!(outcome(second).await, "approved");
    // Approvals did it by itself.
    assert!(fixture.approvals.calls("consent.withdraw").is_empty());
}

#[tokio::test]
async fn a_replacing_request_that_cannot_be_filed_leaves_the_old_card_open() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let (old, new) = (plan(1), plan(2));
    let first = process.ask(&old);
    fixture.approvals.called("consent.await", 1).await;
    fixture
        .approvals
        .fail(Some(("consent.request", Some("elicitation_store_error"))));
    let second = process.serve(replacing(&new, &old), &CancellationToken::new());
    assert_eq!(outcome(second).await, "approval_surface_unavailable");
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(first).await, "approved");
}

#[tokio::test]
async fn after_a_restart_a_replacing_request_withdraws_a_card_under_another_key() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let (old, new) = (plan(1), plan(2));
    let both = [process.ask(&old), process.ask(&new)];
    fixture.approvals.called("consent.await", 2).await;
    for asked in both {
        asked.abort();
    }
    let new_card = fixture
        .approvals
        .calls("consent.request")
        .iter()
        .position(|filing| filing["binding"]["plan_digest"] == new.plan_digest.as_str())
        .unwrap();
    let asked = fixture
        .start()
        .serve(replacing(&new, &old), &CancellationToken::new());
    eventually(|| fixture.row(&old).is_none()).await;
    assert_eq!(fixture.approvals.states()[1 - new_card], "withdrawn");
    assert_eq!(fixture.approvals.states()[new_card], "pending");
    fixture.approvals.approve(new_card, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
}

/// Let the paused clock pass the two minutes.
async fn two_minutes_later() {
    tokio::time::sleep(UNCLAIMED_AFTER + Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn cards_nobody_asks_for_are_withdrawn_two_minutes_after_the_start() {
    let fixture = Fixture::new();
    let first = fixture.start();
    let (forgotten, wanted) = (plan(1), plan(2));
    let both = [first.ask(&forgotten), first.ask(&wanted)];
    fixture.approvals.called("consent.await", 2).await;
    for asked in both {
        asked.abort();
    }

    let second = fixture.start();
    // This request came before the store was open and got an error.
    second.early.note(&waiting(&wanted));
    fixture.approvals.fail(Some(("consent.withdraw", None)));
    let _sweep = second.sweep();
    tokio::time::sleep(UNCLAIMED_AFTER - Duration::from_secs(1)).await;
    assert!(fixture.approvals.calls("consent.withdraw").is_empty());
    two_minutes_later().await;
    // While Approvals can't be reached, the row stays.
    fixture.approvals.called("consent.withdraw", 1).await;
    assert!(fixture.row(&forgotten).is_some());
    fixture.approvals.fail(None);
    two_minutes_later().await;
    eventually(|| fixture.row(&forgotten).is_none()).await;
    assert!(fixture.row(&wanted).is_some());
    let mut states = fixture.approvals.states();
    states.sort();
    assert_eq!(states, ["pending", "withdrawn"]);

    // The daemon never asks for the other one again.
    tokio::time::sleep(EARLY_KEPT).await;
    eventually(|| fixture.row(&wanted).is_none()).await;
    assert_eq!(fixture.approvals.states(), ["withdrawn", "withdrawn"]);
}

#[tokio::test(start_paused = true)]
async fn a_request_during_the_start_doesnt_keep_a_card_that_was_cancelled_later() {
    let fixture = Fixture::new();
    let process = fixture.start();
    process.early.note(&waiting(&request()));
    let _sweep = process.sweep();
    let cancel = CancellationToken::new();
    let asked = process.serve(waiting(&request()), &cancel);
    fixture.approvals.called("consent.await", 1).await;
    fixture.approvals.fail(Some(("consent.withdraw", None)));
    cancel.cancel();
    assert_eq!(outcome(asked).await, "expired");
    fixture.approvals.called("consent.withdraw", 1).await;
    assert!(fixture.row(&request()).is_some());

    fixture.approvals.fail(None);
    two_minutes_later().await;
    eventually(|| fixture.row(&request()).is_none()).await;
    assert_eq!(fixture.approvals.states(), ["withdrawn"]);
}

/// Both replies to a filing got lost, so the daemon heard an error and forgot the
/// request. The card stays for its next request, and goes if none comes.
#[tokio::test(start_paused = true)]
async fn a_card_whose_filing_failed_is_withdrawn_unless_the_daemon_asks_again() {
    for asks_again in [false, true] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().get_by_key = true;
        let process = fixture.start();
        let _sweep = process.sweep();
        // The first sweep has found nothing, and nothing but the failure wakes it.
        two_minutes_later().await;
        fixture
            .approvals
            .loses_replies
            .store(true, Ordering::SeqCst);
        let unavailable = "approval_surface_unavailable";
        assert_eq!(outcome(process.ask(&request())).await, unavailable);
        assert_eq!(fixture.approvals.calls("consent.request").len(), 2);
        assert_eq!(fixture.approvals.states(), ["pending"]);
        fixture
            .approvals
            .loses_replies
            .store(false, Ordering::SeqCst);

        tokio::time::sleep(EARLY_KEPT / 2).await;
        assert_eq!(fixture.approvals.states(), ["pending"]);
        let asked = asks_again.then(|| process.ask(&request()));
        tokio::time::sleep(EARLY_KEPT).await;
        two_minutes_later().await;
        if let Some(asked) = asked {
            assert_eq!(fixture.approvals.states(), ["pending"]);
            assert_eq!(fixture.approvals.calls("consent.request").len(), 2);
            fixture.approvals.approve(0, NOW_MS);
            assert_eq!(outcome(asked).await, "approved");
        } else {
            eventually(|| fixture.row(&request()).is_none()).await;
            assert_eq!(fixture.approvals.states(), ["withdrawn"]);
        }
    }
}

/// A second request for the same plan fails while the first one still waits.
#[tokio::test(start_paused = true)]
async fn a_failed_request_leaves_the_card_to_an_earlier_one_that_still_waits() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let _sweep = process.sweep();
    let cancel = CancellationToken::new();
    let first = process.serve(waiting(&plan(1)), &cancel);
    fixture.approvals.called("consent.await", 1).await;
    let other = process.ask(&plan(2));
    fixture.approvals.called("consent.await", 2).await;
    fixture.break_store();
    let unavailable = "approval_surface_unavailable";
    assert_eq!(outcome(process.ask(&plan(1))).await, unavailable);
    fixture.repair_store();
    tokio::time::sleep(EARLY_KEPT).await;
    two_minutes_later().await;
    assert_eq!(fixture.approvals.states(), ["pending", "pending"]);

    // The first request can still be cancelled.
    cancel.cancel();
    assert_eq!(outcome(first).await, "expired");
    eventually(|| fixture.row(&plan(1)).is_none()).await;
    assert_eq!(fixture.approvals.states(), ["withdrawn", "pending"]);
    other.abort();
}

#[tokio::test(start_paused = true)]
async fn the_row_of_an_unconfirmed_card_waits_for_the_look_up() {
    for (get_by_key, answer) in [(false, false), (true, false), (true, true)] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().get_by_key = get_by_key;
        *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeReply);
        let asked = fixture.start().ask(&request());
        eventually(|| fixture.approvals.states() == ["pending"]).await;
        asked.abort();
        if answer {
            fixture.approvals.decline(0);
        }
        if get_by_key && !answer {
            fixture
                .approvals
                .catalog_unreadable
                .store(true, Ordering::SeqCst);
        }
        let _sweep = fixture.start().sweep();
        two_minutes_later().await;
        if get_by_key {
            if !answer {
                assert!(fixture.row(&request()).is_some());
                assert_eq!(fixture.approvals.states(), ["pending"]);
                fixture
                    .approvals
                    .catalog_unreadable
                    .store(false, Ordering::SeqCst);
                two_minutes_later().await;
            }
            eventually(|| fixture.row(&request()).is_none()).await;
            let state = if answer { "answered" } else { "withdrawn" };
            assert_eq!(fixture.approvals.states(), [state]);
        } else {
            two_minutes_later().await;
            assert!(fixture.row(&request()).is_some());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_row_is_never_mistaken_for_the_card_under_the_same_key() {
    let fixture = Fixture::new();
    fixture.approvals.support.lock().unwrap().get_by_key = true;
    let first = fixture.start();
    let (old, new) = (plan(1), plan(2));
    let asked_old = first.ask(&old);
    fixture.approvals.called("consent.await", 1).await;
    *fixture.approvals.crash.lock().unwrap() = Some(Crash::BeforeFiling);
    let asked_new = first.serve(replacing(&new, &old), &CancellationToken::new());
    fixture.approvals.called("consent.request", 2).await;
    asked_old.abort();
    asked_new.abort();
    // The person approves the old plan, whose card is the only one.
    fixture.approvals.approve(0, NOW_MS);

    let asked = fixture
        .start()
        .serve(replacing(&new, &old), &CancellationToken::new());
    eventually(|| fixture.approvals.states() == ["answered", "pending"]).await;
    fixture.approvals.called("consent.await", 2).await;
    assert!(!asked.is_finished());
    fixture.approvals.decline(1);
    assert_eq!(outcome(asked).await, "declined");
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_row_is_deleted_after_30_days() {
    fn long_after() -> u64 {
        NOW_MS + UNCONFIRMED_KEPT_MS + 1
    }
    let fixture = Fixture::new();
    let mut card = WaitingCard {
        plan_digest: request().plan_digest.as_str().into(),
        correlation: new_id(),
        dedup_key: new_id(),
        filed_ms: NOW_MS,
        elicitation_id: None,
        settled_ms: None,
    };
    fixture.store.waiting_card_save(&card).unwrap();
    let confirmed = plan(1);
    card.plan_digest = confirmed.plan_digest.as_str().into();
    card.correlation = new_id();
    card.elicitation_id = Some("el_1".into());
    fixture.store.waiting_card_save(&card).unwrap();
    let _sweep = fixture.start_with(true, long_after).sweep();
    eventually(|| fixture.row(&request()).is_none()).await;
    assert!(fixture.row(&confirmed).is_some());
}

#[tokio::test(start_paused = true)]
async fn an_approvals_that_is_away_ends_no_waiting_request() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let asked = process.ask(&request());
    fixture.approvals.called("consent.await", 1).await;
    fixture.approvals.fail(Some(("consent.await", None)));
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(!asked.is_finished());
    // One call in 30 seconds, not one every second.
    assert!(fixture.approvals.calls("consent.await").len() < 200);
    fixture.approvals.fail(None);
    fixture.approvals.approve(0, NOW_MS);
    assert_eq!(outcome(asked).await, "approved");
}

#[tokio::test]
async fn display_texts_go_beside_the_plan_only_when_approvals_takes_them() {
    let setting = serde_json::to_value(&request().plan.changeset.fields[0]).unwrap();
    let row = |member: &str, value: &str| {
        json!([{
            "module_id": setting["module_id"],
            "path": setting["path"],
            "project_id": setting["project_id"],
            member: value,
        }])
    };
    let texts = row("title", "Enabled");
    let directions = row("direction", "loosens");
    let mut other = texts.clone();
    other[0]["path"] = json!("/another_setting");
    let long = json!(["x".repeat(MAX_TEXTS_LEN)]);
    for waits in [false, true] {
        for (supported, sent_texts, sent_directions, filed) in [
            (true, &texts, &directions, [true, true]),
            (false, &texts, &directions, [false, false]),
            (true, &long, &directions, [false, true]),
            (true, &json!({"a": 1}), &directions, [false, true]),
            (true, &texts, &json!([]), [true, false]),
            (true, &other, &directions, [false, true]),
        ] {
            let fixture = Fixture::new();
            fixture.approvals.support.lock().unwrap().texts = supported;
            let mut body = serde_json::to_value(request()).unwrap();
            if waits {
                body["waits"] = json!(true);
            }
            body["field_texts"] = sent_texts.clone();
            body["field_directions"] = sent_directions.clone();
            let asked = fixture.start().serve(body, &CancellationToken::new());
            fixture.approvals.called("consent.await", 1).await;
            let filing = &fixture.approvals.calls("consent.request")[0];
            for (member, sent, filed) in [
                ("field_texts", sent_texts, filed[0]),
                ("field_directions", sent_directions, filed[1]),
            ] {
                assert_eq!(filing.get(member), filed.then_some(sent), "{member}");
                assert!(filing["config_plan"].get(member).is_none());
            }
            fixture.approvals.decline(0);
            assert_eq!(outcome(asked).await, "declined");
        }
    }
}

#[tokio::test]
async fn the_card_says_who_changed_a_setting_and_has_the_services_words() {
    let setting = serde_json::to_value(&request().plan.changeset.fields[0]).unwrap();
    let agent = |n: usize| format!("agent_{n:016x}");
    let named = |n: usize| json!({"agent_id": agent(n), "by": "tool"});
    let row = |rest: Value| {
        let mut row = json!({
            "module_id": setting["module_id"],
            "path": setting["path"],
            "project_id": setting["project_id"],
        });
        for (member, value) in rest.as_object().unwrap() {
            row[member] = value.clone();
        }
        Some(json!([row]))
    };
    let five: Vec<Value> = (0..5).map(named).collect();
    let command = json!([
        {"agent_id": agent(1), "by": "command", "worker": true, "description": "Raise the\nwait"},
        {"by": "command", "description": "x".repeat(201)},
    ]);
    let answers = json!([{"id": "decline", "label": "Undo"}, {"id": "approve", "label": "Keep"}]);
    let note = json!("The changes are already in the file.");
    let words = json!({"approve": "Keep", "decline": "Undo", "note": "The changes are already in the file."});
    let cases = [
        (
            json!([named(1)]),
            json!([{"authors": [0]}]),
            row(json!({"authors": [named(1)]})),
        ),
        (
            command,
            json!([{"authors": [0, 1, 0], "others": true}]),
            row(json!({"others": true, "authors": [
                {"agent_id": agent(1), "by": "command", "worker": true, "description": "Raise the wait"},
                {"by": "command", "description": format!("{}…", "x".repeat(199))},
            ]})),
        ),
        // Whoever isn't named is somebody else, never left unsaid.
        (
            json!(five),
            json!([{"authors": [0, 1, 2, 3, 4]}]),
            row(json!({"authors": five[..4], "others": true})),
        ),
        (
            json!([named(1)]),
            json!([{"authors": [7]}]),
            row(json!({"others": true})),
        ),
        (
            json!([{"by": "By Hand!"}]),
            json!([{"authors": [0]}]),
            row(json!({"others": true})),
        ),
        (json!([]), json!([{}]), None),
        (
            json!([named(1)]),
            json!([{"authors": [0]}, {"authors": [0]}]),
            None,
        ),
        (json!(7), json!("of a later version"), None),
    ];
    for (authors, rows, filed) in cases {
        for supported in [true, false] {
            let fixture = Fixture::new();
            fixture.approvals.support.lock().unwrap().authors = supported;
            let mut body = waiting(&request());
            body["authors"] = authors.clone();
            body["field_authors"] = rows.clone();
            body["answers"] = answers.clone();
            body["note"] = note.clone();
            let asked = fixture.start().serve(body, &CancellationToken::new());
            fixture.approvals.called("consent.await", 1).await;
            let filing = &fixture.approvals.calls("consent.request")[0];
            assert_eq!(
                filing.get("changed_by"),
                filed.as_ref().filter(|_| supported),
                "{authors} {rows}"
            );
            assert_eq!(
                filing.get("answer_words"),
                supported.then_some(&words),
                "{authors} {rows}"
            );
            assert!(filing["config_plan"].get("changed_by").is_none());
            fixture.approvals.decline(0);
            assert_eq!(outcome(asked).await, "declined");
        }
    }
    for (answers, note) in [
        (json!([{"id": "approve", "label": "Keep"}]), note.clone()),
        (answers.clone(), Value::Null),
        (
            json!([{"id": "decline", "label": "y".repeat(41)}, {"id": "approve", "label": "Keep"}]),
            note,
        ),
    ] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().authors = true;
        let mut body = serde_json::to_value(request()).unwrap();
        body["answers"] = answers;
        body["note"] = note;
        let asked = fixture.start().serve(body, &CancellationToken::new());
        fixture.approvals.called("consent.await", 1).await;
        let filing = &fixture.approvals.calls("consent.request")[0];
        assert!(
            filing.get("answer_words").is_none(),
            "all three or the usual words"
        );
        fixture.approvals.decline(0);
        assert_eq!(outcome(asked).await, "declined");
    }
}

#[tokio::test]
async fn the_card_says_what_a_no_does_if_approvals_takes_it() {
    for (word, supported, filed) in [
        (json!("leaves_the_file"), true, true),
        (json!("leaves_the_file"), false, false),
        (json!("a_later_word_2"), true, true),
        (json!("Not a word"), true, false),
        (json!("x".repeat(33)), true, false),
        (json!(7), true, false),
    ] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().decline_does = supported;
        let mut body = serde_json::to_value(request()).unwrap();
        body["note_code"] = word.clone();
        let asked = fixture.start().serve(body, &CancellationToken::new());
        fixture.approvals.called("consent.await", 1).await;
        let filing = &fixture.approvals.calls("consent.request")[0];
        assert_eq!(filing.get("decline_does"), filed.then_some(&word), "{word}");
        fixture.approvals.decline(0);
        assert_eq!(outcome(asked).await, "declined");
    }
}

#[tokio::test]
async fn texts_that_approvals_refuses_do_not_cost_the_card() {
    let setting = serde_json::to_value(&request().plan.changeset.fields[0]).unwrap();
    for waits in [false, true] {
        let fixture = Fixture::new();
        fixture.approvals.support.lock().unwrap().texts = true;
        fixture.approvals.support.lock().unwrap().authors = true;
        fixture
            .approvals
            .refuses_texts
            .store(true, Ordering::SeqCst);
        let mut body = serde_json::to_value(request()).unwrap();
        if waits {
            body["waits"] = json!(true);
        }
        body["field_directions"] = json!([{
            "module_id": setting["module_id"],
            "path": setting["path"],
            "project_id": setting["project_id"],
            "direction": "loosens",
        }]);
        body["field_authors"] = json!([{"others": true}]);
        let asked = fixture.start().serve(body, &CancellationToken::new());
        fixture.approvals.called("consent.await", 1).await;
        let mut filings = fixture.approvals.calls("consent.request");
        assert_eq!(filings.len(), 2, "waits {waits}");
        let texts = filings[0]
            .as_object_mut()
            .unwrap()
            .remove("field_directions");
        assert!(texts.is_some());
        let authors = filings[0].as_object_mut().unwrap().remove("changed_by");
        assert!(authors.is_some());
        assert_eq!(filings[0], filings[1]);
        fixture.approvals.decline(0);
        assert_eq!(outcome(asked).await, "declined");
    }
}

#[tokio::test]
async fn a_request_without_waits_ignores_replaces_and_writes_no_row() {
    let fixture = Fixture::new();
    let process = fixture.start();
    let mut body = vector("consent-v1/consent_v1_request.json");
    assert!(RequestExtras::read(&body).is_some_and(|extras| !extras.waits));
    body = serde_json::to_value(request()).unwrap();
    body["waits"] = json!(false);
    body["replaces"] = json!(7);
    let asked = process.serve(body, &CancellationToken::new());
    fixture.approvals.called("consent.await", 1).await;
    assert_eq!(
        fixture.approvals.calls("consent.request")[0]["expires_in_ms"],
        300_000
    );
    assert!(fixture.row(&request()).is_none());
    fixture.approvals.set(0, json!({"state": "withdrawn"}));
    assert_eq!(outcome(asked).await, "expired");
}

#[test]
fn only_waiting_requests_are_remembered_during_the_start() {
    let early = EarlyRequests::default();
    early.note(&serde_json::to_value(request()).unwrap());
    early.note(&json!({"waits": true, "plan_digest": "short"}));
    assert!(early.digests().is_empty());
    early.note(&waiting(&request()));
    assert!(early.digests().contains_key(request().plan_digest.as_str()));
}

/// Whether the real connection tells a CANCEL from its own loss.
mod registration_link {
    use super::*;
    use subc_client_rs::{ConnectionEnd, HandlerOutcome, ModuleHandler, RequestCtx};
    use subc_protocol::{Flags, Frame, FrameType, ModuleHelloAckBody, Priority, PROTOCOL_VERSION};
    use subc_transport::{connection_file as file, read_frame, write_frame};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    const LIVE_ROOTS: &str = "supervisor.live_roots";

    struct Module {
        link: Arc<std::sync::OnceLock<RegistrationLink>>,
        started: mpsc::UnboundedSender<()>,
        found: mpsc::UnboundedSender<bool>,
    }

    #[async_trait::async_trait]
    impl ModuleHandler for Module {
        fn control_ops(&self) -> Vec<String> {
            vec![CONSENT_V1.into()]
        }

        async fn on_control_request(
            &self,
            _: &str,
            _: Value,
            cancel: CancellationToken,
        ) -> Result<Value, subc_protocol::ErrorBody> {
            self.started.send(()).unwrap();
            cancel.cancelled().await;
            let (link, found) = (Arc::clone(&self.link), self.found.clone());
            tokio::spawn(async move {
                let sent_cancel = link.get().unwrap().sent_cancel().await;
                found.send(sent_cancel).unwrap();
            });
            Ok(Value::Null)
        }

        async fn handle(&self, _: RequestCtx, _: Vec<u8>) -> HandlerOutcome {
            panic!("this test binds no route")
        }

        async fn on_connection_end(&self, _: ConnectionEnd) {}
    }

    async fn send(stream: &mut TcpStream, ty: FrameType, corr: u64, body: Value) {
        let flags = Flags::new(false, Priority::Passive, false);
        let body = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        let frame = Frame::build(ty, flags, 0, 0, corr, body).unwrap();
        write_frame(stream, &frame).await.unwrap();
    }

    enum Then {
        Cancel,
        CancelWhileDraining,
        CancelAndClose,
        Goodbye,
        Close,
    }

    async fn sent_cancel(then: Then) -> bool {
        let root = TestDir::new("registration-link");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let key = [7; file::MIN_KEY_LEN];
        let daemon_id = [0; file::DAEMON_ID_LEN];
        let path = root.join("connection.json");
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
        let link = Arc::new(std::sync::OnceLock::new());
        let (started, mut started_rx) = mpsc::unbounded_channel();
        let (found, mut found_rx) = mpsc::unbounded_channel();
        let module = Module {
            link: Arc::clone(&link),
            started,
            found,
        };
        let manifest = subc_protocol::manifest::ModuleManifest::builder("callosum", "1.0.0")
            .ready(false)
            .build();
        let daemon = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            subc_transport::authenticate_server(&mut stream, &key, &daemon_id, "test", HANG_GUARD)
                .await
                .unwrap();
            let hello = read_frame(&mut stream).await.unwrap().unwrap();
            let ack = ModuleHelloAckBody {
                negotiated_ver: PROTOCOL_VERSION,
                subc_ops: vec![LIVE_ROOTS.into()],
                subc_capabilities: Vec::new(),
                storage: None,
                machine_id: None,
                resume_token: None,
            };
            let ack = serde_json::to_value(&ack).unwrap();
            send(&mut stream, FrameType::HelloAck, hello.header.corr, ack).await;
            stream
        };
        let (registered, mut stream) = tokio::join!(
            subc_client_rs::serve_with_handle(&path, manifest, module),
            daemon
        );
        let (handle, serve) = registered.unwrap();
        let health = Arc::new(HealthState::default());
        assert!(link
            .set(RegistrationLink::new(handle, Arc::clone(&health)))
            .is_ok());
        let serve = tokio::spawn(serve);
        let request = json!({"protocol": CONSENT_V1});
        send(&mut stream, FrameType::Request, 21, request).await;
        started_rx.recv().await.unwrap();
        let answers = match then {
            Then::Cancel => true,
            Then::CancelWhileDraining => {
                health
                    .serving_drain()
                    .begin_draining_for(&subc_client_rs::RouteCloseReason::Restart);
                true
            }
            Then::CancelAndClose | Then::Goodbye | Then::Close => false,
        };
        match then {
            Then::Close => {}
            Then::Goodbye => send(&mut stream, FrameType::Goodbye, 0, Value::Null).await,
            _ => send(&mut stream, FrameType::Cancel, 21, Value::Null).await,
        }
        if answers {
            let call = read_frame(&mut stream).await.unwrap().unwrap();
            let body: Value = serde_json::from_slice(&call.body).unwrap();
            assert_eq!(body["op"], LIVE_ROOTS);
            let roots = json!({"op": LIVE_ROOTS, "roots": [], "unknown_root_bindings": 0,
                "total_bindings": 0});
            send(&mut stream, FrameType::Response, call.header.corr, roots).await;
        } else {
            drop(stream.shutdown().await);
            drop(stream);
        }
        let found = found_rx.recv().await.unwrap();
        serve.abort();
        found
    }

    #[tokio::test]
    async fn only_an_answer_after_the_cancellation_means_that_the_daemon_sent_it() {
        for (name, then, expected) in [
            ("cancel", Then::Cancel, true),
            ("cancel while draining", Then::CancelWhileDraining, false),
            ("cancel, then closed", Then::CancelAndClose, false),
            ("goodbye", Then::Goodbye, false),
            ("closed", Then::Close, false),
        ] {
            let found = tokio::time::timeout(HANG_GUARD, sent_cancel(then))
                .await
                .unwrap();
            assert_eq!(found, expected, "{name}");
        }
    }
}
