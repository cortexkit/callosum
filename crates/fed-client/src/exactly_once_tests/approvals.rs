//! Approvals against a fake account service, with the service's recorded phone set.
//!
//! The recorded set also covers a new phone's own waiting (`collect`, `refresh`, `withdraw`),
//! which this module doesn't do. The tests name those routes and fail if
//! the set grows another one. A device's removal of itself has its own tests in `own_removal`.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::{
    approvals::{
        Answer, ApprovalClient, ApprovalError, ApprovalSigner, Card, CardKind, CardNow, Outcome,
        P256PublicKey, PendingCards, PhoneRegistration, Refusal, SignerError,
    },
    renewal::TerminalReason,
};
use fed_core::{
    identity::{CloudSigner, DeviceKeypair, PublicKey},
    profile::RendezvousConfig,
};
use futures_util::future::join_all;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

use super::{check_now::HandClock, GUARD};

#[path = "other_removal.rs"]
mod other_removal;
#[path = "own_removal.rs"]
mod own_removal;
#[path = "removal_other.rs"]
mod removal_other;

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const PHONE: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const DEVICES: &str = "/v1/device/approvals";
const REMOVALS: &str = "/v1/device/removals";
const LINKS: &str = "/v1/device/merges";
/// The other account of the recorded link, and its lifecycle generation there.
const SECONDARY: (&str, &str) = ("01ARZ3NDEKTSV4RRFFQ69G5FAY", "9007199254740991");
const THIRD: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
const REGISTER_CHALLENGE: &str = "/v1/device-action-keys/challenge";
const REGISTER: &str = "/v1/device-action-keys/register";
const REVOKED: &str = r#"{"error":"revoked","message":"device token revoked"}"#;

fn recorded(name: &str) -> Value {
    serde_json::from_str(match name {
        "phone" => include_str!("../../../../test-vectors/device-approval-phone/phone.json"),
        "routes" => include_str!("../../../../test-vectors/device-approval-phone/routes.json"),
        "reads" => include_str!("../../../../test-vectors/device-approval-phone/reads.json"),
        _ => unreachable!(),
    })
    .unwrap()
}

fn rows<'a>(set: &'a Value, name: &str) -> &'a Vec<Value> {
    set[name].as_array().unwrap()
}

fn text<'a>(row: &'a Value, name: &str) -> &'a str {
    row[name].as_str().unwrap()
}

#[derive(Clone, Debug)]
enum Reply {
    Answer {
        status: u16,
        headers: String,
        body: String,
    },
    /// Read the whole request, then hang up.
    Lost,
    /// Read the whole request, then leave the connection open and say nothing.
    Silence,
}

fn ok(body: impl ToString) -> Reply {
    answer(200, body)
}

fn answer(status: u16, body: impl ToString) -> Reply {
    Reply::Answer {
        status,
        headers: String::new(),
        body: body.to_string(),
    }
}

/// Answers each path from its own queue. The last answer of a queue stays.
struct Service {
    config: RendezvousConfig,
    replies: Arc<Mutex<HashMap<String, VecDeque<Reply>>>>,
    seen: Arc<Mutex<Vec<(String, String)>>>,
    /// The request line and headers of every request, in lower case.
    heads: Arc<Mutex<Vec<String>>>,
    /// Sent as the `Date` header.
    date: Arc<Mutex<Option<&'static str>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Service {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Service {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let replies = Arc::<Mutex<HashMap<String, VecDeque<Reply>>>>::default();
        let seen = Arc::<Mutex<Vec<(String, String)>>>::default();
        let heads = Arc::<Mutex<Vec<String>>>::default();
        let date = Arc::<Mutex<Option<&'static str>>>::default();
        let (queues, requests, clock) = (replies.clone(), seen.clone(), date.clone());
        let all_heads = heads.clone();
        let task = tokio::spawn(async move {
            let mut silent = Vec::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if socket.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; length];
                socket.read_exact(&mut body).await.unwrap();
                all_heads.lock().unwrap().push(head.to_ascii_lowercase());
                let mut request = head.lines().next().unwrap().split(' ');
                let (method, target) = (request.next().unwrap(), request.next().unwrap());
                assert_eq!(method, if length == 0 { "GET" } else { "POST" });
                requests
                    .lock()
                    .unwrap()
                    .push((target.into(), String::from_utf8(body).unwrap()));
                let reply = {
                    let mut queues = queues.lock().unwrap();
                    match queues.get_mut(target) {
                        Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
                        Some(queue) => queue[0].clone(),
                        None => answer(599, "no answer was prepared"),
                    }
                };
                let (status, headers, body) = match reply {
                    Reply::Answer {
                        status,
                        headers,
                        body,
                    } => (status, headers, body),
                    Reply::Lost => continue,
                    Reply::Silence => {
                        silent.push(socket);
                        continue;
                    }
                };
                let date = clock
                    .lock()
                    .unwrap()
                    .map_or(String::new(), |date| format!("Date: {date}\r\n"));
                let response = format!(
                    "HTTP/1.1 {status} Stub\r\n{date}{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let service = Self {
            config: RendezvousConfig {
                control_url: format!("ws://{address}/v1/ws"),
                relay_base_url: format!("ws://{address}"),
                allow_insecure_relay: false,
                allow_insecure_enrollment: false,
            },
            replies,
            seen,
            heads,
            date,
            task,
        };
        service.set(DEVICES, [ok(r#"{"enrollments":[],"cursor":null}"#)]);
        service.set(REMOVALS, [ok(r#"{"removals":[],"cursor":null}"#)]);
        service.set(LINKS, [ok(r#"{"merges":[],"cursor":null}"#)]);
        service
    }

    fn set(&self, path: &str, replies: impl IntoIterator<Item = Reply>) {
        self.replies
            .lock()
            .unwrap()
            .insert(path.into(), replies.into_iter().collect());
    }

    /// Put this view on the list it belongs to. A link can also be read by its id.
    fn waiting(&self, view: &Value) {
        if view.get("enrollment_id").is_some() {
            self.set(DEVICES, [ok(json!({"enrollments":[view],"cursor":null}))]);
        } else if view.get("merge_id").is_some() {
            self.set(LINKS, [ok(json!({"merges":[view],"cursor":null}))]);
            self.set(
                &format!("{LINKS}/{}", text(view, "merge_id")),
                [ok(json!({ "merge": view }))],
            );
        } else {
            self.set(REMOVALS, [ok(json!({"removals":[view],"cursor":null}))]);
        }
    }

    fn client(&self) -> ApprovalClient {
        ApprovalClient::new(&self.config, PublicKey::from_hex(PHONE).unwrap()).unwrap()
    }

    fn take_requests(&self) -> Vec<(String, String)> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }

    fn posts(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body)| !body.is_empty())
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// One challenge, then this many times the same signed request.
    fn assert_signed_requests(&self, count: usize, name: &str) {
        let mut posts = self.take_requests();
        posts.retain(|(_, body)| !body.is_empty());
        let (challenge, signed) = posts.split_first().unwrap();
        assert!(challenge.0.ends_with("/challenge"), "{name}: {challenge:?}");
        assert_eq!(signed.len(), count, "{name}: {signed:?}");
        assert!(signed[0].1.contains("challenge_id"), "{name}: {signed:?}");
        assert!(
            signed.iter().all(|one| *one == signed[0]),
            "{name}: {signed:?}"
        );
    }

    /// Wait until this many requests with a body have arrived.
    async fn arrived(&self, posts: usize) {
        guarded(async {
            while self.posts().len() < posts {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }
}

fn removal_recording(name: &str) -> Value {
    let recordings: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/removals-other-v1.1/routes.json"
    ))
    .unwrap();
    recordings["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("missing recording: {name}"))
        .clone()
}

fn recorded_removal_reply(recording: &Value) -> Reply {
    let reply = &recording["reply"];
    Reply::Answer {
        status: u16::try_from(reply["status"].as_u64().unwrap()).unwrap(),
        headers: reply["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| format!("{key}: {}\r\n", value.as_str().unwrap()))
            .collect(),
        body: text(reply, "body").into(),
    }
}

/// The person with the approval key.
struct Person {
    key: SigningKey,
    asked: AtomicUsize,
    /// Changes what the key store returns.
    edit: Box<dyn Fn(Signature) -> Result<Vec<u8>, SignerError> + Send + Sync>,
}

impl Person {
    fn new() -> Self {
        Self::returning(|signature| Ok(signature.to_der().as_bytes().to_vec()))
    }

    fn returning(
        edit: impl Fn(Signature) -> Result<Vec<u8>, SignerError> + Send + Sync + 'static,
    ) -> Self {
        let mut scalar = [0; 32];
        scalar[31] = 7;
        Self {
            key: SigningKey::from_slice(&scalar).unwrap(),
            asked: AtomicUsize::new(0),
            edit: Box::new(edit),
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn public(&self) -> P256PublicKey {
        P256PublicKey::from_sec1(self.key.verifying_key().to_encoded_point(false).as_bytes())
            .unwrap()
    }
}

#[async_trait::async_trait]
impl ApprovalSigner for Person {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        (self.edit)(self.key.sign(message))
    }
}

fn token_for(device: &str) -> String {
    token_in(ACCOUNT, device)
}

fn token_in(account: &str, device: &str) -> String {
    let claims = json!({"account_id": account, "x25519_pubkey_hex": device,
        "token_id": ID, "token_version": "1", "expires_at_ms": "1"});
    format!("{}.seal", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

fn registration() -> PhoneRegistration {
    PhoneRegistration {
        account: ACCOUNT.into(),
        lifecycle_generation: "0".into(),
        device_id: PHONE.into(),
        approval_generation: "4".into(),
        phone_key_id: ID.into(),
        p256_pubkey_hex: Person::new().public().to_hex(),
    }
}

async fn guarded<T>(work: impl Future<Output = T>) -> T {
    timeout(GUARD, work).await.expect("the test hangs")
}

async fn list(service: &Service) -> Result<PendingCards, ApprovalError> {
    guarded(service.client().list(&token_for(PHONE))).await
}

async fn only_card(service: &Service) -> Card {
    let pending = list(service).await.unwrap();
    assert!(pending.unreadable.is_empty(), "{pending:?}");
    let [card] = &pending.cards[..] else {
        panic!("expected one card: {pending:?}");
    };
    card.clone()
}

async fn decide(
    service: &Service,
    card: &Card,
    answer: Answer,
    person: &Person,
) -> Result<Outcome, ApprovalError> {
    let client = service.client();
    let (token, key) = (token_for(PHONE), registration());
    guarded(client.decide(&token, &key, card, answer, person)).await
}

fn route(name: &str) -> Value {
    recorded("routes")["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|route| route["route"] == name)
        .unwrap()
        .clone()
}

fn answer_of(route: &str) -> Answer {
    match route {
        "approve" | "removalAuthorize" => Answer::Approve,
        "cancel" | "removalCancel" | "mergeCancel" => Answer::Cancel,
        _ => panic!("{route} answers no card"),
    }
}

/// A service on which the recorded answer to one card goes through.
async fn ready(route: &Value) -> (Service, Card, Answer) {
    let service = Service::new().await;
    service.waiting(&route["view"]);
    let card = only_card(&service).await;
    service.set(
        text(&route["challenge_request"], "path"),
        [ok(text(route, "challenge_body"))],
    );
    service.set(
        text(&route["decision_request"], "path"),
        [ok(text(route, "success_body"))],
    );
    service.take_requests();
    (service, card, answer_of(text(route, "route")))
}

const DECISIONS: [&str; 5] = [
    "approve",
    "cancel",
    "removalAuthorize",
    "removalCancel",
    "mergeCancel",
];

/// A confirmed answer, written as the service writes it.
fn confirmed(outcome: Outcome) -> Value {
    match outcome {
        Outcome::DeviceDecided(view) => json!({ "enrollment": view }),
        Outcome::RemovalDecided(view) => json!({ "removal": view }),
        Outcome::LinkStopped(view) => json!({ "merge": view }),
        other => panic!("not confirmed: {other:?}"),
    }
}

#[tokio::test]
async fn approvals_send_the_recorded_requests_for_every_decision() {
    for name in DECISIONS {
        let route = route(name);
        let (service, card, answer) = ready(&route).await;
        let person = Person::new();
        let outcome = decide(&service, &card, answer, &person).await.unwrap();
        let expected: Value = serde_json::from_str(text(&route, "success_body")).unwrap();
        assert_eq!(confirmed(outcome), expected, "{name}");
        assert_eq!(person.asked(), 1);
        let request = |part: &str| {
            let request = &route[part];
            (
                text(request, "path").to_owned(),
                text(request, "body").to_owned(),
            )
        };
        assert_eq!(
            service.take_requests(),
            [request("challenge_request"), request("decision_request")],
            "{name}"
        );
    }
    let others: Vec<_> = rows(&recorded("routes"), "routes")
        .iter()
        .map(|route| text(route, "route").to_owned())
        .filter(|name| !DECISIONS.contains(&name.as_str()))
        .collect();
    assert_eq!(
        others,
        ["register", "selfRevoke", "collect", "refresh", "withdraw"]
    );
}

#[tokio::test]
async fn approvals_read_recorded_refusals_and_refuse_recorded_bad_answers() {
    for name in DECISIONS {
        let route = &route(name);
        let refusals = rows(route, "refusals").iter().map(|case| (case, false));
        let rejections = rows(route, "reply_rejections")
            .iter()
            .map(|case| (case, true));
        // All at once, because each unusable answer waits a second for its repeat.
        join_all(
            refusals
                .chain(rejections)
                .map(|(case, unreadable)| async move {
                    let status = u16::try_from(case["status_code"].as_u64().unwrap()).unwrap();
                    let bad = answer(status, text(case, "body"));
                    let (service, card, choice) = ready(route).await;
                    service.set(text(&route["decision_request"], "path"), [bad.clone()]);
                    let person = Person::new();
                    let result = decide(&service, &card, choice, &person).await;
                    assert_eq!(person.asked(), 1);
                    let code =
                        serde_json::from_str::<Value>(text(case, "body")).unwrap()["error"].clone();
                    if unreadable || code == "approval_unavailable" {
                        let Ok(Outcome::Unconfirmed { now, .. }) = result else {
                            panic!("{name} {case}: {result:?}");
                        };
                        assert_eq!(now, CardNow::Waiting(Box::new(card.clone())));
                        service.assert_signed_requests(2, name);
                    } else {
                        let Err(ApprovalError::Refused(refusal)) = result else {
                            panic!("{name} {case}: {result:?}");
                        };
                        assert_eq!((refusal.status, json!(refusal.code)), (status, code));
                        assert_eq!(refusal.retry_after_s, (status == 429).then_some(60));
                        service.assert_signed_requests(1, name);
                    }
                    // The same answer to the question for a challenge never reaches the key.
                    service.set(text(&route["challenge_request"], "path"), [bad]);
                    let person = Person::new();
                    let error = decide(&service, &card, choice, &person).await.unwrap_err();
                    assert_eq!(matches!(error, ApprovalError::InvalidReply), unreadable);
                    assert_eq!(person.asked(), 0);
                }),
        )
        .await;
    }
}

/// The card that a recorded challenge asks about.
fn view_of(challenge: &Value) -> Value {
    if challenge.get("merge_id").is_some() {
        let mut view = route("mergeCancel")["view"].clone();
        for (member, value) in view.as_object_mut().unwrap() {
            if let Some(asked) = challenge.get(member) {
                *value = asked.clone();
            }
        }
        view["state_version"] = challenge["merge_version"].clone();
        return view;
    }
    let device = challenge.get("enrollment_id").is_some();
    let mut view = json!({"account": challenge["account"], "device_name": "Example device",
        "platform": "linux", "signin_method": "email", "created_at_ms": "1", "state": "pending",
        "automatic_hold": null, "ed25519_pubkey_hex": challenge["ed25519_pubkey_hex"]});
    let same: &[(&str, &str)] = if device {
        for name in ["installation_acknowledged", "access_ready"] {
            view[name] = json!(false);
        }
        view["projection_failure"] = Value::Null;
        view["activate_after_ms"] = json!("2");
        &[
            ("enrollment_id", "enrollment_id"),
            ("roster", "target_roster"),
            ("device_id", "target_device_id"),
            ("fingerprint", "target_approval_fingerprint"),
            ("state_version", "enrollment_version"),
            ("predecessor", "predecessor"),
        ]
    } else {
        for name in ["owner_fenced", "external_cleanup_pending"] {
            view[name] = json!(false);
        }
        view["execute_after_ms"] = json!("2");
        &[
            ("removal_id", "removal_id"),
            ("target_roster", "target_roster"),
            ("target_device_id", "target_device_id"),
            ("target_approval_fingerprint", "target_approval_fingerprint"),
            ("target_approval_generation", "target_approval_generation"),
            ("kind", "kind"),
            ("state_version", "removal_version"),
        ]
    };
    for (member, source) in same {
        view[*member] = challenge[*source].clone();
    }
    if let Some(key) = challenge.get("x25519_pubkey_hex") {
        view["x25519_pubkey_hex"] = key.clone();
    }
    view
}

fn paths(challenge: &Value) -> (String, String) {
    if challenge.get("merge_id").is_some() {
        let base = format!("{LINKS}/{ID}");
        return (format!("{base}/challenge"), format!("{base}/cancel"));
    }
    let action = text(challenge, "action");
    if challenge.get("enrollment_id").is_some() {
        let base = format!("{DEVICES}/{ID}");
        (format!("{base}/challenge"), format!("{base}/{action}"))
    } else {
        let base = format!("{REMOVALS}/{ID}");
        (format!("{base}/challenge"), format!("{base}/{action}"))
    }
}

fn choice_of(challenge: &Value) -> Answer {
    // A link has only one answer, so its challenge names no action.
    if challenge["action"] == "cancel" || challenge.get("merge_id").is_some() {
        Answer::Cancel
    } else {
        Answer::Approve
    }
}

/// Every recorded bad challenge, served for the good card it was made from.
#[tokio::test]
async fn approvals_refuse_every_recorded_bad_challenge_before_the_key_is_asked() {
    let set = recorded("phone");
    let good: Vec<&Value> = rows(&set, "valid")
        .iter()
        .map(|row| &row["challenge"])
        .collect();
    let mut links = 0;
    let mut cases = 0;
    let named = |row: &Value| row.get("name").map_or(String::new(), Value::to_string);
    for (row, bad) in rows(&set, "challenge_rejections")
        .iter()
        .chain(rows(&set, "numeric_rejections"))
        .map(|row| (row, &row["challenge"]))
        .chain(
            rows(&set, "key_rejections")
                .iter()
                .map(|row| (row, &row["input"])),
        )
    {
        match text(row, "family") {
            // Fingerprints and a new phone's own possession lines: fed-core's tests.
            "F" | "P" => {}
            "R" => {
                let service = Service::new().await;
                service.set(REGISTER_CHALLENGE, [ok(bad)]);
                let person = Person::new();
                let error = register(&service, &person).await.unwrap_err();
                assert_eq!(error, ApprovalError::InvalidReply, "{}", named(row));
                assert_eq!(person.asked(), 0);
                assert_eq!(service.posts(), [REGISTER_CHALLENGE]);
                cases += 1;
            }
            _ => {
                // The good card has the same operation, action, roster, kind and predecessor.
                let card = good
                    .iter()
                    .find(|good| {
                        [
                            "action",
                            "target_roster",
                            "kind",
                            "enrollment_id",
                            "merge_id",
                        ]
                        .iter()
                        .all(|name| good.get(*name) == bad.get(*name))
                            && good.get("predecessor").is_some_and(Value::is_null)
                                == bad.get("predecessor").is_some_and(Value::is_null)
                    })
                    .unwrap();
                let service = Service::new().await;
                service.waiting(&view_of(card));
                let card = only_card(&service).await;
                service.set(&paths(bad).0, [ok(bad)]);
                let person = Person::new();
                let error = decide(&service, &card, choice_of(bad), &person)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        error,
                        ApprovalError::InvalidReply | ApprovalError::ChallengeMismatch
                    ),
                    "{}: {error:?}",
                    named(row)
                );
                assert_eq!(person.asked(), 0, "{}", named(row));
                assert_eq!(service.posts(), [paths(bad).0]);
                cases += 1;
                links += usize::from(text(row, "family") == "M");
            }
        }
    }
    assert_eq!((links, cases), (10, 185));
}

/// One changed member at a time, and each with the line the service would build from it, so
/// that comparing the line alone wouldn't notice.
#[tokio::test]
async fn approvals_refuse_a_challenge_with_any_other_member() {
    const LINE: [&str; 3] = [
        "account lifecycle_generation target_roster enrollment_id enrollment_version target_device_id target_approval_fingerprint - - - approver_roster approver_device_id approver_generation actor_key_id challenge_id nonce expires_at_ms",
        "account lifecycle_generation removal_id removal_version kind target_roster target_device_id target_approval_generation target_approval_fingerprint actor_roster actor_device_id actor_approval_generation actor_key_id challenge_id nonce expires_at_ms",
        "merge_id merge_version primary_account primary_lifecycle_generation secondary_account secondary_lifecycle_generation actor_account actor_roster actor_device_id actor_approval_generation actor_key_id challenge_id nonce expires_at_ms",
    ];
    // New with every challenge, so there is nothing to compare them with but the line.
    const FRESH: [&str; 3] = ["challenge_id", "nonce", "expires_at_ms"];
    let other_ed = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    let other_device = route("removalAuthorize")["view"]["target_device_id"].clone();
    for (name, order, members) in [
        ("cancel", LINE[0], 19),
        ("removalAuthorize", LINE[1], 20),
        ("mergeCancel", LINE[2], 15),
    ] {
        let route = route(name);
        let challenge: Value = serde_json::from_str(text(&route, "challenge_body")).unwrap();
        let tag = text(&challenge, "transcript").split('|').next().unwrap();
        let mut changed = 0;
        for (member, value) in challenge.as_object().unwrap() {
            let mut bad = challenge.clone();
            bad[member] = match member.as_str() {
                "transcript" => json!(format!("{}1", value.as_str().unwrap())),
                "action" => json!(if value == "cancel" {
                    "approve"
                } else {
                    "cancel"
                }),
                "kind" => json!("revoke"),
                "nonce" => json!("BAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
                "predecessor" => json!({"device_id": PHONE, "approval_generation": "3",
                    "approval_fingerprint": "ab".repeat(32)}),
                "ed25519_pubkey_hex" => json!(other_ed),
                "target_roster" | "approver_roster" | "actor_roster" => json!("machine"),
                "target_approval_fingerprint" => json!("ab".repeat(32)),
                "target_device_id" | "x25519_pubkey_hex" => json!(PHONE),
                "approver_device_id" | "actor_device_id" => other_device.clone(),
                _ if value.as_str().unwrap().len() == 26 => json!(THIRD),
                _ => json!("9"),
            };
            assert_ne!(bad[member], *value, "{member}");
            let mut consistent = bad.clone();
            if member != "transcript" {
                let fields = order
                    .split(' ')
                    .map(|field| bad.get(field).and_then(Value::as_str).unwrap_or("-"));
                let line: Vec<_> = [tag, "account.cortexkit.io"]
                    .into_iter()
                    .chain(fields)
                    .collect();
                consistent["transcript"] = json!(line.join("|"));
            }
            for (served, fresh) in [(&bad, false), (&consistent, FRESH.contains(&&**member))] {
                let (service, card, answer) = ready(&route).await;
                service.set(text(&route["challenge_request"], "path"), [ok(served)]);
                let person = Person::new();
                let result = decide(&service, &card, answer, &person).await;
                if fresh {
                    assert_eq!(person.asked(), 1, "{member}");
                    continue;
                }
                assert_eq!(result, Err(ApprovalError::ChallengeMismatch), "{member}");
                assert_eq!(person.asked(), 0, "{member}");
                assert_eq!(service.posts().len(), 1, "{member}");
            }
            changed += 1;
        }
        assert_eq!(changed, members, "{name}");
    }
}

#[tokio::test]
async fn approvals_lists_recorded_pages_and_refuses_bad_ones() {
    let set = recorded("reads");
    let read = |name: &str| {
        rows(&set, "routes")
            .iter()
            .find(|route| route["route"] == name)
            .unwrap()
            .clone()
    };
    let (devices, removals) = (read("approvals"), read("removals"));
    let service = Service::new().await;
    service.set(DEVICES, [ok(text(&devices, "success_body"))]);
    // The recorded page is the second of three: its cursor asks for another one.
    let next = text(&removals["request"], "path");
    let page: Value = serde_json::from_str(text(&removals, "success_body")).unwrap();
    service.set(REMOVALS, [ok(&page)]);
    service.set(next, [ok(json!({"removals": [], "cursor": null}))]);
    let link = route("mergeCancel")["view"].clone();
    // It still is on the service's list, but nobody can stop it any more.
    let mut closing = link.clone();
    closing["state"] = json!("closing");
    service.set(
        LINKS,
        [ok(json!({"merges": [closing, link], "cursor": null}))],
    );
    let mut observed_removals = Vec::new();
    let pending = guarded(
        service
            .client()
            .list_with_removal_views(&token_for(PHONE), |view| {
                observed_removals.push(json!(view));
            }),
    )
    .await
    .unwrap();
    let mut paths: Vec<_> = service
        .take_requests()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    paths.sort();
    assert_eq!(paths, [DEVICES, LINKS, REMOVALS, next]);
    assert!(pending.unreadable.is_empty());
    let recorded_views = json!([
        serde_json::from_str::<Value>(text(&devices, "success_body")).unwrap()["enrollments"],
        page["removals"]
    ]);
    let (mut new, mut leaving, mut linking) = (Vec::new(), Vec::new(), Vec::new());
    for card in &pending.cards {
        let (code_length, earlier) = match card {
            Card::Device(card) => {
                new.push(json!(card.view()));
                (Some(14), leaving.len() + linking.len())
            }
            Card::Removal(card) => {
                leaving.push(json!(card.view()));
                (Some(14), linking.len())
            }
            Card::Link(card) => {
                linking.push(json!(card.view()));
                (None, 0)
            }
        };
        assert_eq!(card.code().map(str::len), code_length);
        assert_eq!(earlier, 0, "the order is devices, removals, links");
    }
    assert_eq!(linking, [link]);
    let pending_only = |views: &Value| -> Vec<Value> {
        views
            .as_array()
            .unwrap()
            .iter()
            .filter(|view| view["state"] == "pending")
            .cloned()
            .collect()
    };
    assert_eq!(new, pending_only(&recorded_views[0]));
    assert_eq!(leaving, pending_only(&recorded_views[1]));
    assert_eq!(observed_removals, *recorded_views[1].as_array().unwrap());
    assert!(!new.is_empty() && !leaving.is_empty());

    for (route, path) in [(&devices, DEVICES), (&removals, REMOVALS)] {
        for (cases, unreadable) in [("refusals", false), ("reply_rejections", true)] {
            for case in rows(route, cases) {
                let service = Service::new().await;
                let status = u16::try_from(case["status_code"].as_u64().unwrap()).unwrap();
                service.set(path, [answer(status, text(case, "body"))]);
                let error = list(&service).await.unwrap_err();
                assert_eq!(
                    matches!(error, ApprovalError::InvalidReply),
                    unreadable,
                    "{case}: {error:?}"
                );
            }
        }
    }
    // A cursor that never ends, and one on the lists that have a single page.
    let service = Service::new().await;
    service.set(REMOVALS, [ok(json!({"removals": [], "cursor": "again"}))]);
    service.set(
        "/v1/device/removals?cursor=again",
        [ok(json!({"removals": [], "cursor": "again"}))],
    );
    assert_eq!(list(&service).await, Err(ApprovalError::InvalidReply));
    let service = Service::new().await;
    service.set(DEVICES, [ok(json!({"enrollments": [], "cursor": "more"}))]);
    assert_eq!(list(&service).await, Err(ApprovalError::InvalidReply));
    let service = Service::new().await;
    service.set(LINKS, [ok(json!({"merges": [], "cursor": "more"}))]);
    assert_eq!(list(&service).await, Err(ApprovalError::InvalidReply));
}

#[tokio::test]
async fn approvals_a_bad_card_is_an_error_for_that_card_only() {
    let set = recorded("phone");
    let good = route("cancel")["view"].clone();
    let mut bad = Vec::new();
    for (member, value) in [
        ("fingerprint", json!("ab".repeat(32))),
        ("account", json!("01ARZ3NDEKTSV4RRFFQ69G5FAZ")),
        ("device_name", json!("")),
        ("code", json!("1234-1234-1234")),
    ] {
        let mut view = good.clone();
        view[member] = value;
        bad.push(view);
    }
    // Target keys that aren't usable points, each with the fingerprint that belongs to it.
    for row in rows(&set, "key_rejections") {
        if row["family"] != "F" || row["input"].get("x25519_hex").is_none() {
            continue;
        }
        let input = &row["input"];
        let (x, ed) = (text(input, "x25519_hex"), text(input, "ed25519_hex"));
        let line = format!("ck-device-fingerprint-v1|rendezvous|{x}|{ed}");
        let mut view = good.clone();
        view["device_id"] = json!(x);
        view["x25519_pubkey_hex"] = json!(x);
        view["ed25519_pubkey_hex"] = json!(ed);
        view["fingerprint"] = json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(line)));
        bad.push(view);
    }
    let mut all = bad.clone();
    all.insert(2, good.clone());
    all.push(json!("not a card"));
    let service = Service::new().await;
    service.set(DEVICES, [ok(json!({"enrollments": all, "cursor": null}))]);
    let pending = list(&service).await.unwrap();
    assert_eq!(pending.cards.len(), 1);
    let Card::Device(card) = &pending.cards[0] else {
        panic!("expected a device");
    };
    assert_eq!(json!(card.view()), good);
    assert_eq!(pending.unreadable.len(), bad.len() + 1);
    for (index, card) in pending.unreadable.iter().enumerate() {
        assert_eq!(card.kind, CardKind::Device);
        assert_eq!(card.id.as_deref(), (index < bad.len()).then_some(ID));
    }
}

/// A device chooses its own name, so the name to show has none of the characters that make it
/// look like another one. The raw name stays what the service listed.
#[tokio::test]
async fn approvals_show_a_name_without_hidden_characters() {
    let raw = "iPh\u{200b}one of \u{202e}Ada";
    for (route, member) in [("approve", "enrollments"), ("removalAuthorize", "removals")] {
        let mut view = self::route(route)["view"].clone();
        view["device_name"] = json!(raw);
        let service = Service::new().await;
        let path = if member == "removals" {
            REMOVALS
        } else {
            DEVICES
        };
        service.set(path, [ok(json!({member: [view], "cursor": null}))]);
        let (shown, kept) = match only_card(&service).await {
            Card::Device(card) => (card.display_name(), card.view().device_name.clone()),
            Card::Removal(card) => (card.display_name(), card.view().device_name.clone()),
            Card::Link(_) => panic!("a link has no device name"),
        };
        assert_eq!(
            (shown.as_str(), kept.as_str()),
            ("iPhone of Ada", raw),
            "{route}"
        );
    }
}

#[tokio::test]
async fn approvals_read_the_list_again_when_a_reply_is_lost() {
    let route = route("approve");
    // Before the signature a lost reply is a plain failure: nothing was asked or sent.
    let (service, card, answer) = ready(&route).await;
    service.set(text(&route["challenge_request"], "path"), [Reply::Lost]);
    let person = Person::new();
    let result = decide(&service, &card, answer, &person).await;
    assert_eq!(result, Err(ApprovalError::Transport));
    assert_eq!((person.asked(), service.posts().len()), (0, 1));

    // After it, and after a lost repeat, the outcome is what the list says.
    let empty = ok(json!({"enrollments": [], "cursor": null}));
    for (listed, expected) in [
        (None, CardNow::Waiting(Box::new(card.clone()))),
        (Some(empty), CardNow::NotWaiting { state: None }),
        (
            Some(Reply::Lost),
            CardNow::Unknown(ApprovalError::Transport),
        ),
    ] {
        let (service, card, answer) = ready(&route).await;
        service.set(text(&route["decision_request"], "path"), [Reply::Lost]);
        if let Some(listed) = listed {
            service.set(DEVICES, [listed]);
        }
        let person = Person::new();
        let result = decide(&service, &card, answer, &person).await.unwrap();
        assert_eq!(
            result,
            Outcome::Unconfirmed {
                now: expected,
                cause: ApprovalError::Transport
            }
        );
        assert_eq!(person.asked(), 1);
        service.assert_signed_requests(2, "lost");
    }

    // A removal stays in its list with the state it reached.
    let route = self::route("removalAuthorize");
    let (service, card, answer) = ready(&route).await;
    let done: Value = serde_json::from_str(text(&route, "success_body")).unwrap();
    service.set(text(&route["decision_request"], "path"), [Reply::Lost]);
    service.waiting(&done["removal"]);
    let result = decide(&service, &card, answer, &Person::new()).await;
    let Ok(Outcome::Unconfirmed { now, .. }) = result else {
        panic!("{result:?}");
    };
    let state = Some("retiring".to_owned());
    assert_eq!(now, CardNow::NotWaiting { state });

    for path in [DEVICES, REMOVALS, LINKS] {
        let service = Service::new().await;
        service.set(path, [Reply::Lost]);
        assert_eq!(list(&service).await, Err(ApprovalError::Transport));
    }
}

#[tokio::test]
async fn approvals_a_changed_card_comes_back_without_a_signature() {
    let route = route("approve");
    let mut newer = route["view"].clone();
    newer["state_version"] = json!("3");
    newer["predecessor"] = Value::Null;
    // The service refuses the old version, or already asks about the new one.
    let challenge: Value = serde_json::from_str(text(&route, "challenge_body")).unwrap();
    let mut ahead = challenge.clone();
    ahead["enrollment_version"] = json!("3");
    ahead["predecessor"] = Value::Null;
    for reply in [
        answer(400, r#"{"error":"invalid_request"}"#),
        answer(409, r#"{"error":"enrollment_cancelled"}"#),
        ok(ahead),
    ] {
        let (service, card, choice) = ready(&route).await;
        service.waiting(&newer);
        let expected = only_card(&service).await;
        service.take_requests();
        service.set(text(&route["challenge_request"], "path"), [reply.clone()]);
        let person = Person::new();
        let result = decide(&service, &card, choice, &person).await.unwrap();
        let now = CardNow::Waiting(Box::new(expected));
        assert_eq!(result, Outcome::Changed { now }, "{reply:?}");
        assert_eq!((person.asked(), service.posts().len()), (0, 1));
    }
    // Decided elsewhere between the challenge and the signature. The service usually calls that
    // a conflict.
    for name in ["approve", "cancel"] {
        for code in ["enrollment_conflict", "enrollment_cancelled"] {
            let route = self::route(name);
            let (service, card, choice) = ready(&route).await;
            service.set(
                text(&route["decision_request"], "path"),
                [answer(409, json!({ "error": code }))],
            );
            service.set(DEVICES, [ok(json!({"enrollments": [], "cursor": null}))]);
            let person = Person::new();
            let result = decide(&service, &card, choice, &person).await.unwrap();
            let now = CardNow::NotWaiting { state: None };
            assert_eq!(result, Outcome::Changed { now }, "{name} {code}");
            assert_eq!((person.asked(), service.posts().len()), (1, 2));
        }
    }
    let decision = text(&route["decision_request"], "path");
    // The service judged the challenge to be over. The card is the same, but it needs a new
    // look all the same.
    for code in ["challenge_expired", "challenge_spent"] {
        let (service, card, choice) = ready(&route).await;
        service.set(decision, [answer(409, json!({ "error": code }))]);
        let person = Person::new();
        let result = decide(&service, &card, choice, &person).await.unwrap();
        let now = CardNow::Waiting(Box::new(card));
        assert_eq!(result, Outcome::Changed { now });
        assert_eq!((person.asked(), service.posts().len()), (1, 2));
    }
}

/// Answers only when the time is over.
struct Slow {
    clock: Arc<HandClock>,
    sleeps: Duration,
    asked: AtomicUsize,
    person: Person,
}

#[async_trait::async_trait]
impl ApprovalSigner for Slow {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // The phone slept with the prompt open; its timers stood still.
        self.clock.sleep_for(self.sleeps);
        self.person.sign(message).await
    }
}

#[tokio::test]
async fn approvals_an_answer_after_the_challenge_expired_is_thrown_away() {
    // One minute before the recorded expiry, 2,000,000,000 s after 1970. This computer's own
    // clock is years away from both.
    let date = "Wed, 18 May 2033 03:32:20 GMT";
    for (date, sleeps, in_time) in [
        (Some(date), 59, true),
        (Some(date), 61, false),
        // A date from another clock says nothing, so the usual five minutes count.
        (None, 299, true),
        (None, 301, false),
        (Some("Tue, 22 Dec 2026 19:44:00 GMT"), 299, true),
        (Some("Fri, 20 May 2033 03:32:20 GMT"), 299, true),
    ] {
        let route = route("approve");
        let (service, card, answer) = ready(&route).await;
        *service.date.lock().unwrap() = date;
        let clock = Arc::new(HandClock::default());
        let signer = Slow {
            clock: clock.clone(),
            sleeps: Duration::from_secs(sleeps),
            asked: AtomicUsize::new(0),
            person: Person::new(),
        };
        let device = PublicKey::from_hex(PHONE).unwrap();
        let client = ApprovalClient::with_clock(&service.config, device, clock).unwrap();
        let (token, key) = (token_for(PHONE), registration());
        let outcome = guarded(client.decide(&token, &key, &card, answer, &signer))
            .await
            .unwrap();
        assert_eq!(signer.asked.load(Ordering::SeqCst), 1);
        if in_time {
            assert!(matches!(outcome, Outcome::DeviceDecided(_)), "{outcome:?}");
        } else {
            let now = CardNow::Waiting(Box::new(card));
            assert_eq!(outcome, Outcome::Changed { now });
            assert_eq!(service.posts().len(), 1, "the late signature was sent");
        }
    }
}

/// Never answers, and says when its prompt was closed.
struct Silent(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl ApprovalSigner for Silent {
    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
        struct Prompt(Arc<AtomicUsize>);
        impl Drop for Prompt {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let _prompt = Prompt(self.0.clone());
        std::future::pending().await
    }
}

#[tokio::test]
async fn approvals_an_open_prompt_ends_with_the_challenge() {
    let route = route("approve");
    let (service, card, answer) = ready(&route).await;
    *service.date.lock().unwrap() = Some("Wed, 18 May 2033 03:33:19 GMT");
    let closed = Arc::new(AtomicUsize::new(0));
    let (client, token, key) = (service.client(), token_for(PHONE), registration());
    let signer = Silent(closed.clone());
    let outcome = guarded(client.decide(&token, &key, &card, answer, &signer))
        .await
        .unwrap();
    let now = CardNow::Waiting(Box::new(card));
    assert_eq!(outcome, Outcome::Changed { now });
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert_eq!(service.posts().len(), 1);
}

/// DER of any two 32-byte numbers, which the signature type itself wouldn't write.
fn der(r: [u8; 32], s: [u8; 32]) -> Vec<u8> {
    let number = |bytes: [u8; 32]| {
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(31);
        let mut value = bytes[start..].to_vec();
        if value[0] & 0x80 != 0 {
            value.insert(0, 0);
        }
        [vec![2, value.len() as u8], value].concat()
    };
    let body = [number(r), number(s)].concat();
    [vec![0x30, body.len() as u8], body].concat()
}

#[tokio::test]
async fn approvals_send_only_a_good_signature_by_the_registered_key() {
    const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    type Edit = Box<dyn Fn(Signature) -> Result<Vec<u8>, SignerError> + Send + Sync>;
    let halves = |signature: Signature| -> ([u8; 32], [u8; 32]) {
        (
            signature.r().to_bytes().into(),
            signature.s().to_bytes().into(),
        )
    };
    let order: [u8; 32] = hex::decode(ORDER).unwrap().try_into().unwrap();
    let cases: Vec<(&str, Edit, ApprovalError)> = vec![
        (
            "64 bytes instead of DER",
            Box::new(|signature| Ok(signature.to_bytes().to_vec())),
            ApprovalError::WrongSignature,
        ),
        (
            "zero r",
            Box::new(move |signature| Ok(der([0; 32], halves(signature).1))),
            ApprovalError::WrongSignature,
        ),
        (
            "zero s",
            Box::new(move |signature| Ok(der(halves(signature).0, [0; 32]))),
            ApprovalError::WrongSignature,
        ),
        (
            "r out of range",
            Box::new(move |signature| Ok(der(order, halves(signature).1))),
            ApprovalError::WrongSignature,
        ),
        (
            "another key",
            Box::new(|_| {
                let other = SigningKey::from_slice(&[9; 32]).unwrap();
                let signature: Signature = other.sign(b"the same message or not");
                Ok(signature.to_der().as_bytes().to_vec())
            }),
            ApprovalError::WrongSignature,
        ),
        (
            "cancelled",
            Box::new(|_| Err(SignerError::Cancelled)),
            ApprovalError::Signer(SignerError::Cancelled),
        ),
    ];
    let route = route("approve");
    for (name, edit, expected) in cases {
        let (service, card, answer) = ready(&route).await;
        let person = Person::returning(edit);
        let result = decide(&service, &card, answer, &person).await;
        assert_eq!(result, Err(expected), "{name}");
        assert_eq!((person.asked(), service.posts().len()), (1, 1), "{name}");
    }
    // A key store may return either valid s. The lower one is sent, as it was recorded.
    let person = Person::returning(|signature| {
        let low = signature.normalize_s().unwrap_or(signature);
        let high = Signature::from_scalars(low.r().to_bytes(), (-*low.s()).to_bytes()).unwrap();
        assert!(high.normalize_s().is_some());
        Ok(high.to_der().as_bytes().to_vec())
    });
    let (service, card, answer) = ready(&route).await;
    let outcome = decide(&service, &card, answer, &person).await.unwrap();
    assert!(matches!(outcome, Outcome::DeviceDecided(_)));
    let sent = service.take_requests().pop().unwrap();
    assert_eq!(sent.1, text(&route["decision_request"], "body"));
}

#[tokio::test]
async fn approvals_a_code_of_another_route_is_an_unreadable_answer() {
    let route = route("approve");
    let challenge = text(&route["challenge_request"], "path");
    let decision = text(&route["decision_request"], "path");
    for (status, code) in [
        (409, "challenge_expired"),
        (404, "removal_not_found"),
        (409, "phone_action_key_conflict"),
        (409, "enrollment_conflict"),
        (403, "device_pending"),
        (400, "enrollment_not_found"),
        (409, "something_new"),
    ] {
        let (service, card, choice) = ready(&route).await;
        service.set(challenge, [answer(status, json!({ "error": code }))]);
        let person = Person::new();
        let result = decide(&service, &card, choice, &person).await;
        assert_eq!(result, Err(ApprovalError::InvalidReply), "{code}");
        assert_eq!(person.asked(), 0);
    }
    for (status, body) in [
        (429, json!({"error": "challenge_limit"})),
        (409, json!({"error": "removal_already_decided"})),
        (409, json!({"error": "removal_conflict"})),
        (409, json!({"error": "phone_action_key_conflict"})),
        (500, json!({"error": "internal", "message": "internal"})),
    ] {
        let (service, card, choice) = ready(&route).await;
        service.set(decision, [answer(status, &body)]);
        let result = decide(&service, &card, choice, &Person::new()).await;
        let Ok(Outcome::Unconfirmed { cause, .. }) = result else {
            panic!("{body}: {result:?}");
        };
        assert_eq!(cause, ApprovalError::InvalidReply, "{body}");
        service.assert_signed_requests(2, "a code of another route");
    }
    // The check of the device token comes before every route.
    for (status, body, expected) in [
        (
            401,
            r#"{"error":"device_token_expired"}"#,
            ApprovalError::RenewToken,
        ),
        (401, REVOKED, ApprovalError::RenewToken),
        (
            403,
            r#"{"error":"account_deleted"}"#,
            ApprovalError::Terminal(TerminalReason::AccountDeleted),
        ),
        (
            401,
            r#"{"error":"auth_failed","message":"bad token"}"#,
            ApprovalError::Refused(Refusal {
                code: "auth_failed",
                status: 401,
                retry_after_s: None,
            }),
        ),
        // A text beside any other refusal changes nothing either.
        (
            400,
            r#"{"error":"invalid_request","message":"why"}"#,
            ApprovalError::Refused(Refusal {
                code: "invalid_request",
                status: 400,
                retry_after_s: None,
            }),
        ),
        (
            503,
            r#"{"error":"approval_unavailable","message":"soon","retry_after_s":3}"#,
            ApprovalError::Refused(Refusal {
                code: "approval_unavailable",
                status: 503,
                retry_after_s: Some(3),
            }),
        ),
        (
            400,
            r#"{"error":"invalid_request","message":7}"#,
            ApprovalError::InvalidReply,
        ),
        (
            429,
            r#"{"error":"rate_limited"}"#,
            ApprovalError::InvalidReply,
        ),
    ] {
        let service = Service::new().await;
        service.set(DEVICES, [answer(status, body)]);
        assert_eq!(list(&service).await, Err(expected), "{body}");
    }
}

/// The recorded phone: its X25519 key, and the Ed25519 key of the public test seed.
struct RecordedDevice {
    x25519: PublicKey,
    signer: DeviceKeypair,
}

fn recorded_device() -> RecordedDevice {
    let phone = recorded("phone");
    // The vault format: version 1, any X25519 key, then the Ed25519 seed.
    let mut secret = vec![1; 33];
    secret.extend(hex::decode(text(&phone, "test_only_ed25519_seed_hex")).unwrap());
    RecordedDevice {
        x25519: PublicKey::from_hex(text(&rows(&phone, "valid")[0]["challenge"], "device_id"))
            .unwrap(),
        signer: DeviceKeypair::from_secret_bytes(&secret).unwrap(),
    }
}

async fn register_as(
    service: &Service,
    device: PublicKey,
    signer: &dyn CloudSigner,
    person: &Person,
) -> Result<PhoneRegistration, ApprovalError> {
    let client = ApprovalClient::new(&service.config, device).unwrap();
    let (token, key) = (token_for(&device.to_hex()), person.public());
    guarded(client.register_key(&token, signer, &key, person)).await
}

async fn register(service: &Service, person: &Person) -> Result<PhoneRegistration, ApprovalError> {
    let device = recorded_device();
    register_as(service, device.x25519, &device.signer, person).await
}

#[tokio::test]
async fn approvals_register_the_key_with_the_recorded_requests() {
    let route = route("register");
    let service = Service::new().await;
    service.set(REGISTER_CHALLENGE, [ok(text(&route, "challenge_body"))]);
    service.set(REGISTER, [ok(text(&route, "success_body"))]);
    let person = Person::new();
    let registered = register(&service, &person).await.unwrap();
    assert_eq!(json!(registered).to_string(), {
        let expected: Value = serde_json::from_str(text(&route, "success_body")).unwrap();
        expected.to_string()
    });
    assert_eq!(person.asked(), 1);
    let sent = service.take_requests();
    for (index, part) in ["challenge_request", "decision_request"].iter().enumerate() {
        assert_eq!(sent[index].0, text(&route[*part], "path"));
        assert_eq!(sent[index].1, text(&route[*part], "body"));
    }
    assert_eq!(sent.len(), 2);

    for (cases, unreadable) in [("refusals", false), ("reply_rejections", true)] {
        for case in rows(&route, cases) {
            let status = u16::try_from(case["status_code"].as_u64().unwrap()).unwrap();
            service.set(REGISTER, [answer(status, text(case, "body"))]);
            let person = Person::new();
            let error = register(&service, &person).await.unwrap_err();
            let unconfirmed = unreadable || status == 503;
            assert_eq!(
                error == ApprovalError::RegistrationUnconfirmed,
                unconfirmed,
                "{case}: {error:?}"
            );
            assert_eq!(person.asked(), 1);
            service.assert_signed_requests(1 + usize::from(unconfirmed), "register");
        }
    }
}

#[tokio::test]
async fn approvals_register_checks_both_keys_and_loses_no_reply_silently() {
    let route = route("register");
    let challenge: Value = serde_json::from_str(text(&route, "challenge_body")).unwrap();
    let service = Service::new().await;
    service.set(REGISTER_CHALLENGE, [ok(&challenge)]);

    // Another account, device or approval key in the challenge.
    let other_key = P256PublicKey::from_sec1(
        SigningKey::from_slice(&[9; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    )
    .unwrap();
    for (member, value) in [
        ("account", json!("01ARZ3NDEKTSV4RRFFQ69G5FAZ")),
        ("device_id", json!(PHONE)),
        ("p256_pubkey_hex", json!(other_key.to_hex())),
    ] {
        let mut bad = challenge.clone();
        bad[member] = value;
        service.set(REGISTER_CHALLENGE, [ok(bad)]);
        let person = Person::new();
        let result = register(&service, &person).await;
        assert_eq!(result, Err(ApprovalError::ChallengeMismatch), "{member}");
        assert_eq!((person.asked(), service.take_requests().len()), (0, 1));
    }
    service.set(REGISTER_CHALLENGE, [ok(&challenge)]);

    // A device key that signs with another key than it names.
    struct Mixed(DeviceKeypair, DeviceKeypair);
    impl CloudSigner for Mixed {
        fn public_key(&self) -> Result<[u8; 32], fed_core::identity::ProviderError> {
            CloudSigner::public_key(&self.0)
        }
        fn sign(&self, message: &[u8]) -> Result<[u8; 64], fed_core::identity::ProviderError> {
            CloudSigner::sign(&self.1, message)
        }
    }
    let device = recorded_device();
    let mixed = Mixed(device.signer, DeviceKeypair::generate().unwrap());
    let person = Person::new();
    let result = register_as(&service, device.x25519, &mixed, &person).await;
    assert_eq!(result, Err(ApprovalError::DeviceKey));
    assert_eq!((person.asked(), service.take_requests().len()), (0, 1));

    // An approval key that isn't the one being registered.
    let person = Person::returning(|_| {
        let signature: Signature = SigningKey::from_slice(&[9; 32]).unwrap().sign(b"x");
        Ok(signature.to_der().as_bytes().to_vec())
    });
    let result = register(&service, &person).await;
    assert_eq!(result, Err(ApprovalError::WrongSignature));
    assert_eq!(service.take_requests().len(), 1);

    service.set(REGISTER, [Reply::Lost]);
    let person = Person::new();
    let result = register(&service, &person).await;
    assert_eq!(result, Err(ApprovalError::RegistrationUnconfirmed));
    assert_eq!(person.asked(), 1);
    service.assert_signed_requests(2, "lost");

    service.set(REGISTER_CHALLENGE, [Reply::Lost]);
    let person = Person::new();
    let result = register(&service, &person).await;
    assert_eq!(result, Err(ApprovalError::Transport));
    assert_eq!((person.asked(), service.take_requests().len()), (0, 1));
}

#[tokio::test]
async fn approvals_token_key_and_card_must_belong_together() {
    let (service, card, answer) = ready(&route("approve")).await;
    let person = Person::new();
    let client = service.client();
    let edited = |edit: fn(&mut PhoneRegistration)| {
        let mut key = registration();
        edit(&mut key);
        key
    };
    for (token, key, expected) in [
        (
            token_for(&"11".repeat(32)),
            registration(),
            ApprovalError::WrongCredential,
        ),
        (
            "not a token".into(),
            registration(),
            ApprovalError::WrongCredential,
        ),
        (
            token_for(PHONE),
            edited(|key| key.account = "01ARZ3NDEKTSV4RRFFQ69G5FAZ".into()),
            ApprovalError::AccountMismatch,
        ),
        (
            token_for(PHONE),
            edited(|key| key.device_id = "11".repeat(32)),
            ApprovalError::AccountMismatch,
        ),
        (
            token_for(PHONE),
            edited(|key| key.p256_pubkey_hex.truncate(20)),
            ApprovalError::InvalidRegistration,
        ),
    ] {
        let result = guarded(client.decide(&token, &key, &card, answer, &person)).await;
        assert_eq!(result, Err(expected));
    }
    assert_eq!(person.asked(), 0);
    assert!(service.take_requests().is_empty());
}

/// Answers that don't say whether the signature counted.
fn unusable() -> [Reply; 4] {
    [
        Reply::Lost,
        ok("cut o"),
        answer(500, json!({"error": "internal", "message": "internal"})),
        answer(
            503,
            json!({"error": "approval_unavailable", "retry_after_s": 30}),
        ),
    ]
}

#[tokio::test]
async fn approvals_the_repeat_after_a_lost_answer_gets_the_stored_one() {
    let mut cases: Vec<_> = DECISIONS
        .iter()
        .flat_map(|name| unusable().map(|first| (*name, first)))
        .collect();
    // The removal is stored, and only a later step failed.
    let conflict = answer(409, json!({"error": "removal_conflict"}));
    cases.push(("removalAuthorize", conflict));
    join_all(cases.into_iter().map(|(name, first)| async move {
        let route = route(name);
        let (service, card, choice) = ready(&route).await;
        let stored = ok(text(&route, "success_body"));
        let path = text(&route["decision_request"], "path");
        service.set(path, [first.clone(), stored]);
        let person = Person::new();
        let outcome = decide(&service, &card, choice, &person).await.unwrap();
        let expected: Value = serde_json::from_str(text(&route, "success_body")).unwrap();
        assert_eq!(confirmed(outcome), expected, "{name} {first:?}");
        assert_eq!(person.asked(), 1);
        service.assert_signed_requests(2, name);
    }))
    .await;

    let route = route("register");
    join_all(unusable().map(|first| {
        let route = &route;
        async move {
            let service = Service::new().await;
            service.set(REGISTER_CHALLENGE, [ok(text(route, "challenge_body"))]);
            service.set(REGISTER, [first, ok(text(route, "success_body"))]);
            let person = Person::new();
            let registered = register(&service, &person).await.unwrap();
            let expected: Value = serde_json::from_str(text(route, "success_body")).unwrap();
            assert_eq!(json!(registered), expected);
            assert_eq!(person.asked(), 1);
            service.assert_signed_requests(2, "register");
        }
    }))
    .await;
}

/// What the repeat's own refusal says about the first request, whose answer was lost.
#[tokio::test]
async fn approvals_only_a_refusal_after_the_look_at_the_stored_answer_settles_a_lost_one() {
    let conflict = answer(409, json!({"error": "removal_conflict"}));
    let refused = |code, status| {
        ApprovalError::Refused(Refusal {
            code,
            status,
            retry_after_s: (status == 429).then_some(60),
        })
    };
    let expired = || answer(409, json!({"error": "challenge_expired"}));
    // `Some` is the cause of an unconfirmed answer; `None` means that nothing was changed.
    let cases = [
        // A conflict says that the removal is stored; nothing after it can deny that.
        (
            conflict.clone(),
            conflict.clone(),
            Some(refused("removal_conflict", 409)),
        ),
        (
            Reply::Lost,
            conflict.clone(),
            Some(refused("removal_conflict", 409)),
        ),
        (conflict, expired(), Some(refused("challenge_expired", 409))),
        // Without a stored answer the first request can't have counted.
        (Reply::Lost, expired(), None),
        // The service checks these before it looks at the challenge.
        (
            Reply::Lost,
            answer(401, REVOKED),
            Some(ApprovalError::RenewToken),
        ),
        (
            Reply::Lost,
            answer(429, json!({"error": "rate_limited", "retry_after_s": 60})),
            Some(refused("rate_limited", 429)),
        ),
    ];
    join_all(cases.map(|(first, second, unconfirmed)| async move {
        let route = route("removalAuthorize");
        let (service, card, choice) = ready(&route).await;
        let name = format!("{first:?}, then {second:?}");
        service.set(
            text(&route["decision_request"], "path"),
            [first, second, ok(text(&route, "success_body"))],
        );
        let person = Person::new();
        let outcome = decide(&service, &card, choice, &person).await.unwrap();
        let now = CardNow::Waiting(Box::new(card));
        let expected = match unconfirmed {
            Some(cause) => Outcome::Unconfirmed { now, cause },
            None => Outcome::Changed { now },
        };
        assert_eq!(outcome, expected, "{name}");
        assert_eq!(person.asked(), 1, "{name}");
        service.assert_signed_requests(2, &name);
    }))
    .await;
}

/// A service that takes no more requests from this version is not asked again,
/// whatever its answer says beside the status.
#[tokio::test]
async fn approvals_an_app_that_is_too_old_hears_it_and_does_not_repeat() {
    for body in [
        json!({"error": "client_too_old"}),
        json!({"error": "other", "x": 1}),
    ] {
        let service = Service::new().await;
        service.set(DEVICES, [answer(426, body.clone())]);
        assert_eq!(list(&service).await, Err(ApprovalError::AppTooOld));

        let route = route("removalAuthorize");
        let (service, card, choice) = ready(&route).await;
        service.set(
            text(&route["decision_request"], "path"),
            [answer(426, body)],
        );
        let person = Person::new();
        let result = decide(&service, &card, choice, &person).await;
        assert_eq!(result, Err(ApprovalError::AppTooOld));
        service.assert_signed_requests(1, "too old");
    }
}

#[tokio::test]
async fn approvals_a_revoked_token_asks_for_a_new_one_on_every_route() {
    for path in [DEVICES, REMOVALS, LINKS] {
        let service = Service::new().await;
        service.set(path, [answer(401, REVOKED)]);
        assert_eq!(list(&service).await, Err(ApprovalError::RenewToken));
    }
    for name in DECISIONS {
        for (part, asked) in [("challenge_request", 0), ("decision_request", 1)] {
            let route = route(name);
            let (service, card, choice) = ready(&route).await;
            service.set(text(&route[part], "path"), [answer(401, REVOKED)]);
            let person = Person::new();
            let result = decide(&service, &card, choice, &person).await;
            assert_eq!(result, Err(ApprovalError::RenewToken), "{name} {part}");
            // The same token would be refused again, so there is no repeat.
            assert_eq!((person.asked(), service.posts().len()), (asked, 1 + asked));
        }
    }
    let route = route("register");
    for (path, asked) in [(REGISTER_CHALLENGE, 0), (REGISTER, 1)] {
        let service = Service::new().await;
        service.set(REGISTER_CHALLENGE, [ok(text(&route, "challenge_body"))]);
        service.set(path, [answer(401, REVOKED)]);
        let person = Person::new();
        let result = register(&service, &person).await;
        assert_eq!(result, Err(ApprovalError::RenewToken), "{path}");
        assert_eq!((person.asked(), service.posts().len()), (asked, 1 + asked));
    }
}

#[tokio::test]
async fn approvals_dropped_between_the_two_requests_sends_no_repeat() {
    let route = route("approve");
    let (service, card, choice) = ready(&route).await;
    service.set(text(&route["decision_request"], "path"), [Reply::Lost]);
    let person = Person::new();
    tokio::select! {
        result = decide(&service, &card, choice, &person) => panic!("ended too early: {result:?}"),
        () = async {
            service.arrived(2).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        } => {}
    }
    // Longer than the second after which the repeat would have come.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(person.asked(), 1);
    service.assert_signed_requests(1, "dropped");
}

/// A dead connection reports no error, and the repeat still comes in time. That holds also when
/// the device slept meanwhile and its clock went on, as on Windows.
#[tokio::test]
async fn approvals_repeat_when_the_first_request_gets_no_answer_at_all() {
    let route = route("approve");
    for passed in [15, 3_600].map(Duration::from_secs) {
        let (service, card, choice) = ready(&route).await;
        let stored = ok(text(&route, "success_body"));
        service.set(
            text(&route["decision_request"], "path"),
            [Reply::Silence, stored],
        );
        let person = Person::new();
        let skip = async {
            service.arrived(2).await;
            tokio::time::pause();
            tokio::time::advance(passed).await;
            tokio::time::resume();
        };
        // Without the usual guard, whose own time the skipped hour would use up. Each request
        // ends by itself.
        let (client, token, key) = (service.client(), token_for(PHONE), registration());
        let answer = client.decide(&token, &key, &card, choice, &person);
        let (outcome, ()) = tokio::join!(answer, skip);
        let outcome = outcome.unwrap();
        assert!(
            matches!(outcome, Outcome::DeviceDecided(_)),
            "{passed:?}: {outcome:?}"
        );
        assert_eq!(person.asked(), 1);
        service.assert_signed_requests(2, "silence");
    }
}

#[tokio::test]
async fn approvals_a_link_can_only_be_stopped() {
    let route = route("mergeCancel");
    let (service, card, _) = ready(&route).await;
    let person = Person::new();
    let error = decide(&service, &card, Answer::Approve, &person)
        .await
        .unwrap_err();
    assert_eq!(error, ApprovalError::LinkCanOnlyBeStopped);
    assert!(error.to_string().contains("only be stopped"), "{error}");
    assert_eq!(person.asked(), 0);
    assert!(service.take_requests().is_empty());
}

#[tokio::test]
async fn approvals_either_account_of_a_link_can_stop_it_and_no_third_one() {
    let route = route("mergeCancel");
    let (service, card, answer) = ready(&route).await;
    let client = service.client();

    // The recorded phone, but in the other account. Only what names the actor's account changes.
    let (account, lifecycle_generation) = SECONDARY;
    let mut challenge: Value = serde_json::from_str(text(&route, "challenge_body")).unwrap();
    let mut fields: Vec<_> = text(&challenge, "transcript").split('|').collect();
    assert_eq!(fields[8], ACCOUNT);
    fields[8] = account;
    let line = fields.join("|");
    challenge["actor_account"] = json!(account);
    challenge["transcript"] = json!(line);
    service.set(text(&route["challenge_request"], "path"), [ok(&challenge)]);
    let token = token_in(account, PHONE);
    let key = PhoneRegistration {
        account: account.into(),
        lifecycle_generation: lifecycle_generation.into(),
        ..registration()
    };
    let listed = guarded(client.list(&token)).await.unwrap();
    assert_eq!(listed.cards, [card]);
    service.take_requests();
    let person = Person::new();
    let outcome = guarded(client.decide(&token, &key, &listed.cards[0], answer, &person))
        .await
        .unwrap();
    let expected: Value = serde_json::from_str(text(&route, "success_body")).unwrap();
    assert_eq!(confirmed(outcome), expected);
    assert_eq!(person.asked(), 1);
    let sent: Value = serde_json::from_str(&service.take_requests()[1].1).unwrap();
    let signature: Signature = person.key.sign(line.as_bytes());
    let signature = signature.normalize_s().unwrap_or(signature);
    assert_eq!(
        text(&sent, "signature"),
        hex::encode(signature.to_bytes()),
        "the line that names the secondary account"
    );

    // A third account can neither read this link as its own nor answer it.
    let token = token_in(THIRD, PHONE);
    let key = PhoneRegistration {
        account: THIRD.into(),
        ..registration()
    };
    let strange = guarded(client.list(&token)).await.unwrap();
    assert!(strange.cards.is_empty(), "{strange:?}");
    assert_eq!(strange.unreadable.len(), 1);
    assert_eq!(strange.unreadable[0].kind, CardKind::Link);
    assert_eq!(strange.unreadable[0].id.as_deref(), Some(ID));
    service.take_requests();
    let person = Person::new();
    let result = guarded(client.decide(&token, &key, &listed.cards[0], answer, &person)).await;
    assert_eq!(result, Err(ApprovalError::AccountMismatch));
    assert_eq!(person.asked(), 0);
    assert!(service.take_requests().is_empty());
}

/// The service gives the same refusal whether the link was stopped or has happened, and its list
/// has neither. Only the link itself tells.
#[tokio::test]
async fn approvals_a_link_that_ended_meanwhile_comes_back_with_its_state() {
    let refusal = || answer(409, json!({"error": "merge_already_committed"}));
    let route = route("mergeCancel");
    for state in ["cancelled", "closing", "merged"] {
        for (part, replies, asked, posts) in [
            ("challenge_request", vec![refusal()], 0, 1),
            ("decision_request", vec![refusal()], 1, 2),
            // The first answer was lost. The repeat tells that the first request didn't count.
            ("decision_request", vec![Reply::Lost, refusal()], 1, 3),
        ] {
            let (service, card, choice) = ready(&route).await;
            service.set(text(&route[part], "path"), replies);
            let mut ended = route["view"].clone();
            ended["state"] = json!(state);
            ended["state_version"] = json!("2");
            service.waiting(&ended);
            service.set(LINKS, [ok(json!({"merges": [], "cursor": null}))]);
            let person = Person::new();
            let result = decide(&service, &card, choice, &person).await.unwrap();
            let now = CardNow::NotWaiting {
                state: Some(state.into()),
            };
            assert_eq!(result, Outcome::Changed { now }, "{part}");
            assert_eq!((person.asked(), service.posts().len()), (asked, posts));
        }
    }
}

/// Every recorded answer to the question what became of one link.
#[tokio::test]
async fn approvals_read_one_link_as_recorded() {
    let reads = recorded("reads");
    let read = rows(&reads, "routes")
        .iter()
        .find(|route| route["route"] == "mergeStatus")
        .unwrap();
    let route = route("mergeCancel");
    let path = text(&read["request"], "path");
    let look = |reply: Reply| {
        let route = &route;
        async move {
            let (service, card, choice) = ready(route).await;
            // After this refusal the client always looks at the card again.
            let expired = answer(409, json!({"error": "challenge_expired"}));
            service.set(text(&route["decision_request"], "path"), [expired]);
            service.set(path, [reply]);
            let outcome = decide(&service, &card, choice, &Person::new()).await;
            let Ok(Outcome::Changed { now }) = outcome else {
                panic!("{outcome:?}");
            };
            let last = service.take_requests().pop().unwrap();
            assert_eq!(last, (path.to_owned(), String::new()));
            (now, card)
        }
    };
    let (now, card) = look(ok(text(read, "success_body"))).await;
    assert_eq!(now, CardNow::Waiting(Box::new(card)));
    for case in rows(read, "refusals") {
        let status = u16::try_from(case["status_code"].as_u64().unwrap()).unwrap();
        let body: Value = serde_json::from_str(text(case, "body")).unwrap();
        let (now, _) = look(answer(status, &body)).await;
        if body["error"] == "merge_not_found" {
            assert_eq!(now, CardNow::NotWaiting { state: None });
            continue;
        }
        let CardNow::Unknown(ApprovalError::Refused(refusal)) = now else {
            panic!("{case}: {now:?}");
        };
        assert_eq!(
            (refusal.status, json!(refusal.code)),
            (status, body["error"].clone())
        );
    }
    let mut bad: Vec<_> = rows(read, "reply_rejections")
        .iter()
        .map(|case| answer(200, text(case, "body")))
        .collect();
    assert_eq!(bad.len(), 1);
    // Another link than the one that was asked for, a link of two other accounts, and a refusal
    // that belongs to the routes where a device answers.
    for (member, value) in [("merge_id", THIRD), ("primary_account", THIRD)] {
        let mut view = route["view"].clone();
        view[member] = json!(value);
        bad.push(ok(json!({ "merge": view })));
    }
    bad.push(answer(401, json!({"error": "approver_removed"})));
    for reply in bad {
        let (now, _) = look(reply.clone()).await;
        assert_eq!(
            now,
            CardNow::Unknown(ApprovalError::InvalidReply),
            "{reply:?}"
        );
    }
}

/// The refusals that `docs/rdv-wire.md` lists for the two requests that stop a link, while the
/// link still waits. One from another route's list is an unreadable answer.
#[tokio::test]
async fn approvals_know_the_refusals_of_the_link_routes() {
    let route = &route("mergeCancel");
    const BOTH: [(u16, &str); 5] = [
        (401, "approver_removed"),
        (403, "device_approval_required"),
        (404, "merge_not_found"),
        (409, "approver_changed"),
        (409, "merge_already_committed"),
    ];
    let challenge = [
        (429, "challenge_limit", true),
        (409, "challenge_expired", false),
        (409, "sequence_exhausted", false),
        (404, "removal_not_found", false),
    ];
    let decision = [
        (401, "signature_invalid", true),
        (409, "sequence_exhausted", true),
        (429, "challenge_limit", false),
        (409, "removal_already_decided", false),
        (409, "enrollment_conflict", false),
    ];
    for (part, cases) in [
        ("challenge_request", &challenge[..]),
        ("decision_request", &decision[..]),
    ] {
        let both = BOTH.iter().map(|(status, code)| (*status, *code, true));
        join_all(
            both.chain(cases.iter().copied())
                .map(|(status, code, known)| async move {
                    let (service, card, choice) = ready(route).await;
                    let mut body = json!({ "error": code });
                    if status == 429 {
                        body["retry_after_s"] = json!(60);
                    }
                    service.set(text(&route[part], "path"), [answer(status, body)]);
                    let result = decide(&service, &card, choice, &Person::new()).await;
                    let found = match result {
                        Err(ApprovalError::Refused(refusal)) => {
                            assert_eq!((refusal.status, refusal.code), (status, code));
                            true
                        }
                        Err(ApprovalError::InvalidReply) => false,
                        Ok(Outcome::Unconfirmed { cause, .. }) => {
                            assert_eq!(cause, ApprovalError::InvalidReply);
                            false
                        }
                        other => panic!("{part} {code}: {other:?}"),
                    };
                    assert_eq!(found, known, "{part} {code}");
                }),
        )
        .await;
    }
}

/// A view that doesn't say that exactly this link was stopped confirms nothing.
#[tokio::test]
async fn approvals_a_link_is_stopped_only_if_the_service_says_so() {
    let route = &route("mergeCancel");
    let cases = [
        ("state", "merged"),
        ("state", "pending"),
        ("merge_id", THIRD),
        ("primary_account", THIRD),
        ("secondary_account", THIRD),
        ("primary_lifecycle_generation", "1"),
        ("secondary_lifecycle_generation", "1"),
    ];
    join_all(cases.map(|(member, value)| async move {
        let (service, card, choice) = ready(route).await;
        let mut done: Value = serde_json::from_str(text(route, "success_body")).unwrap();
        done["merge"][member] = json!(value);
        service.set(text(&route["decision_request"], "path"), [ok(done)]);
        let result = decide(&service, &card, choice, &Person::new()).await;
        let expected = Outcome::Unconfirmed {
            now: CardNow::Waiting(Box::new(card)),
            cause: ApprovalError::InvalidReply,
        };
        assert_eq!(result, Ok(expected), "{member} {value}");
        service.assert_signed_requests(2, member);
    }))
    .await;
}
