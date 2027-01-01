//! Account-side add-computer exchange. Message bodies and statements are opaque;
//! the challenges, authorization, order, and ownership are not.

use super::*;
use fed_core::rdv::{
    device_approval::{
        AddComputerAction, AddComputerNetwork, AddComputerTranscript, Ed25519PublicKey, Ulid,
        X25519PublicKey,
    },
    ComputerAdded, ComputerAddedAck, COMPUTER_ADDED_CAPABILITY,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};

type Reply = (u16, Value);
const HOLD_MS: u64 = 600_000;

#[derive(Default)]
pub(super) struct Adds {
    network_other: Option<bool>,
    offset_ms: u64,
    requests: BTreeMap<String, Request>,
    challenges: HashMap<String, Decision>,
    phone_keys: HashMap<String, VerifyingKey>,
    hold_reply: bool,
    approval_attempts: usize,
    statement_reads: HashMap<String, usize>,
}

struct Request {
    start: Start,
    find: String,
    expires: u64,
    messages: Vec<String>,
    owner: Option<String>,
    terminal: Option<&'static str>,
    approved: Option<Approved>,
    statement: Option<(String, u64)>,
    receipt: Option<(String, HashMap<String, u64>)>,
}

struct Approved {
    target: Target,
    view: Value,
    works: u64,
    joined: bool,
    credentials: Vec<(Value, u64)>,
}

struct Decision {
    request: String,
    actor: String,
    cancel: bool,
    network: AddComputerNetwork,
    target: Target,
    line: String,
    computer_line: Transcript,
    expires: u64,
    used: Option<(SignatureBody, Value)>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Start {
    request_id: String,
    secret_sha256: String,
    m0: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Take {
    find: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBody {
    n: usize,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
enum ChallengeBodyIn {
    Approve {
        x25519_pubkey_hex: String,
        ed25519_pubkey_hex: String,
        machine_ed25519_pubkey_hex: String,
        name: String,
        platform: String,
        network: AddComputerNetwork,
    },
    Cancel,
}

#[derive(Clone)]
struct Target {
    x25519: String,
    ed25519: String,
    machine: String,
    name: String,
    platform: String,
}

impl Target {
    fn fingerprint(&self) -> Option<String> {
        PairApprovalFingerprint::new(
            self.machine.parse::<Ed25519PublicKey>().ok()?,
            self.x25519.parse::<X25519PublicKey>().ok()?,
            self.ed25519.parse::<Ed25519PublicKey>().ok()?,
        )
        .ok()
        .map(|pair| pair.approval_fingerprint_hex())
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct SignatureBody {
    challenge_id: String,
    signature: String,
    statement_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementBody {
    statement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPair {
    enrollment_authorization: String,
    attestation: String,
    machine_ed25519_pubkey_hex: String,
    x25519_pubkey_hex: String,
    ed25519_pubkey_hex: String,
    platform: String,
    capabilities: Vec<String>,
    push_seal_pubkey_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletePair {
    enrollment_authorization: String,
    challenge_id: String,
    machine_sig_hex: String,
    device_ed25519_sig_hex: String,
    device_x25519_proof_hex: String,
}

fn b64(text: &str, max: usize) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (!bytes.is_empty() && bytes.len() <= max && URL_SAFE_NO_PAD.encode(&bytes) == text)
        .then_some(bytes)
}

fn hex_bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = from_hex(text)?;
    (hex::encode(bytes) == text).then_some(bytes)
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn malformed() -> Reply {
    refusal(400, "bad_request")
}

fn missing() -> Reply {
    refusal(404, "add_not_found")
}

fn conflict() -> Reply {
    refusal(409, "add_conflict")
}

fn approved_state(add: &Approved, now: u64) -> &'static str {
    if add.joined {
        "joined"
    } else if now >= add.works + DAY_MS {
        "expired"
    } else if now >= add.works {
        "ready"
    } else {
        "waiting"
    }
}

impl Request {
    fn start_view(&self, id: &str) -> Value {
        json!({"request_id": id, "find": self.find, "expires_at_ms": self.expires.to_string(), "state": "open"})
    }

    fn view(&self, now: u64) -> Option<Value> {
        let add = self.approved.as_ref()?;
        let mut view = add.view.clone();
        view["state"] = json!(if self.terminal == Some("ended") {
            "cancelled"
        } else {
            approved_state(add, now)
        });
        Some(view)
    }
}

impl Adds {
    pub(super) fn offered(&self) -> bool {
        self.network_other.is_some()
    }

    fn now(&self) -> u64 {
        now_ms() + self.offset_ms
    }

    fn authorized_join(&self, pair: &NewPair) -> Option<(String, String)> {
        let now = self.now();
        let (id, add) = self.requests.iter().find_map(|(id, request)| {
            let add = request.approved.as_ref()?;
            (request.terminal.is_none()
                && approved_state(add, now) == "ready"
                && add.credentials.iter().any(|(credential, expires)| {
                    *expires > now_ms()
                        && credential["enrollment_authorization"] == pair.enrollment_authorization
                        && credential["attestation"] == pair.attestation
                }))
            .then_some((id, add))
        })?;
        let target = &add.target;
        (target.x25519 == pair.x25519_pubkey_hex
            && target.ed25519 == pair.ed25519_pubkey_hex
            && target.machine == pair.machine_ed25519_pubkey_hex
            && target.platform == pair.platform)
            .then(|| (id.clone(), target.name.clone()))
    }

    pub(super) fn join(&mut self, id: &str, token: &str) -> Result<(), String> {
        let now = self.now();
        let add = self
            .requests
            .get_mut(id)
            .filter(|request| request.terminal.is_none())
            .and_then(|request| request.approved.as_mut())
            .filter(|approved| {
                approved_state(approved, now) == "ready"
                    && approved.credentials.iter().any(|(credential, expires)| {
                        *expires > now_ms() && credential["enrollment_authorization"] == token
                    })
            })
            .ok_or("the approval is no longer ready")?;
        add.joined = true;
        Ok(())
    }

    pub(super) fn greet(&mut self, service: &Service, member: &mut Member) {
        if !member
            .row
            .capabilities
            .iter()
            .any(|cap| cap == COMPUTER_ADDED_CAPABILITY)
        {
            return;
        }
        let now = self.now();
        for request in self.requests.values_mut() {
            let Some(view) = request.view(now) else {
                continue;
            };
            let Some((notice_id, pending)) = request.receipt.as_mut() else {
                continue;
            };
            let Some(seq) = pending.get_mut(&member.row.x25519_pubkey_hex) else {
                continue;
            };
            let add =
                serde_json::from_value(view).expect("the stand-in's add view must fit the wire");
            service.send(member, |server_seq| {
                *seq = server_seq.parse_u64().unwrap();
                SignedPayload::ComputerAdded(ComputerAdded {
                    notice_id: notice_id.clone(),
                    server_seq,
                    add,
                })
            });
        }
    }

    pub(super) fn acknowledge(&mut self, key: &str, ack: &ComputerAddedAck) {
        for request in self.requests.values_mut() {
            if let Some((id, pending)) = &mut request.receipt {
                // The acknowledgement carries the device's sequence, not the
                // server sequence of the notice it names.
                if *id == ack.notice_id && pending.get(key).is_some_and(|sent| *sent > 0) {
                    pending.remove(key);
                }
            }
        }
    }
}

impl AccountService {
    /// Loopback listeners aren't advertised over the internet. The fixture's
    /// service observes these local endpoints instead of offering a relay.
    pub(crate) fn observe_listener(&self, key: &str, address: &str) {
        let mut account = self.service.account();
        assert!(address
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .ip()
            .is_loopback());
        assert!(!account
            .members
            .iter()
            .any(|member| member.row.x25519_pubkey_hex == key));
        account
            .observed_listeners
            .insert(key.to_owned(), address.to_owned());
    }

    pub(crate) fn offer_adds(&self, other_network: bool) {
        self.service.account().adds.network_other = Some(other_network);
    }

    pub(crate) fn advance_add_service(&self) {
        self.service.account().adds.offset_ms = HOLD_MS;
    }

    pub(crate) fn hold_approval_reply(&self, hold: bool) {
        self.service.account().adds.hold_reply = hold;
    }

    pub(crate) fn approval_attempts(&self) -> usize {
        self.service.account().adds.approval_attempts
    }

    pub(crate) fn add_view(&self, id: &str) -> Value {
        let account = self.service.account();
        account
            .adds
            .requests
            .get(id)
            .and_then(|request| request.view(account.adds.now()))
            .unwrap_or_default()
    }

    pub(crate) fn account_key(&self) -> Value {
        json!({"id": ACCOUNT, "key_id": ACCOUNT_KEY_ID, "public_key": self.service.key.cloud_signing_public_hex().unwrap()})
    }

    pub(crate) fn register_phone_at_account(&self, phone: &str, key: VerifyingKey) -> String {
        let mut account = self.service.account();
        let member = account
            .members
            .iter()
            .find(|member| member.row.x25519_pubkey_hex == phone)
            .expect("the phone must first enroll");
        let token = member.token.clone();
        account.adds.phone_keys.insert(phone.to_owned(), key);
        token
    }

    pub(crate) fn statement_reads(&self, key: &str) -> usize {
        self.service
            .account()
            .adds
            .statement_reads
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

impl Service {
    pub(super) async fn answer_http(&self, request: &HttpRequest) -> Reply {
        let wait = if request.method == "GET" && request.path.contains("/adds/") {
            query_number(
                request.path.split_once('?').map_or("", |(_, query)| query),
                "wait_s",
            )
            .unwrap_or(0)
            .min(25)
        } else {
            0
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(wait as u64);
        loop {
            let (status, reply) = self.answer(request);
            if status != 200
                || !matches!(reply["state"].as_str(), Some("open" | "taken"))
                || reply["messages"]
                    .as_array()
                    .is_none_or(|messages| !messages.is_empty())
                || tokio::time::Instant::now() >= until
            {
                return (status, reply);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub(super) async fn wait_to_answer(&self, request: &HttpRequest, status: u16) {
        if status != 200 || request.method != "POST" || !request.path.ends_with("/approve") {
            return;
        }
        // Lose the first reply across a restart, after the service accepted the
        // signed approval. Every retry still passes the normal route checks.
        let _ = tokio::time::timeout(super::super::WAIT, async {
            while self.account().adds.hold_reply {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }

    pub(super) fn answer_add(
        &self,
        account: &mut Account,
        request: &HttpRequest,
        path: &[&str],
        query: &str,
    ) -> Option<Reply> {
        let method = request.method.as_str();
        let is_add = matches!(
            path,
            ["v1", "adds", ..] | ["v1", "device", "adds" | "statements", ..]
        );
        if !account.adds.offered() {
            return is_add.then(|| refusal(404, "not_found"));
        }
        if method == "POST" && path == ["v1", "adds"] {
            return Some(account.start_add(request));
        }
        if let ["v1", "adds", id, step @ ..] = path {
            return Some(account.adds.new_side(request, id, step, query));
        }
        if method == "POST" && matches!(path, ["v1", "device", "pair", ..]) {
            return Some(account.pair_http(request, path));
        }
        if is_add || (method == "GET" && path == ["v1", "device", "record"]) {
            let Some(actor) = account
                .by_token(request.bearer())
                .map(|member| member.row.clone())
            else {
                return Some(refusal(401, "auth_failed"));
            };
            return Some(match (method, path) {
                ("GET", ["v1", "device", "record"]) => (200, serde_json::to_value(actor).unwrap()),
                ("POST", ["v1", "device", "adds", "take"]) => account.adds.take(request, &actor),
                ("GET", ["v1", "device", "adds"]) => (
                    200,
                    json!({"adds": account.adds.requests.values().rev()
                    .filter_map(|add| add.view(account.adds.now())).collect::<Vec<_>>()}),
                ),
                ("GET", ["v1", "device", "statements"]) => {
                    account.adds.statements(&actor.x25519_pubkey_hex)
                }
                (_, ["v1", "device", "adds", id, step @ ..]) => {
                    self.approver_side(account, request, &actor, id, step, query)
                }
                _ => refusal(404, "not_found"),
            });
        }
        None
    }

    fn approver_side(
        &self,
        account: &mut Account,
        request: &HttpRequest,
        actor: &RegistryRow,
        id: &str,
        step: &[&str],
        query: &str,
    ) -> Reply {
        let now = account.adds.now();
        if !account.adds.requests.contains_key(id) {
            return missing();
        }
        match (request.method.as_str(), step) {
            ("POST", ["challenge"]) => return account.challenge(request, actor, id),
            ("POST", [action @ ("approve" | "cancel")]) => {
                let result = account.adds.decide(request, actor, id, *action == "cancel");
                if let Ok((view, changed)) = result {
                    if changed {
                        let notice_id = account.id();
                        let pending = account
                            .members
                            .iter()
                            .filter(|member| {
                                member.row.x25519_pubkey_hex != actor.x25519_pubkey_hex
                            })
                            .map(|member| (member.row.x25519_pubkey_hex.clone(), 0))
                            .collect();
                        account.adds.requests.get_mut(id).unwrap().receipt =
                            Some((notice_id, pending));
                        for member in &mut account.members {
                            account.adds.greet(self, member);
                        }
                    }
                    return (200, view);
                }
                return result.unwrap_err();
            }
            _ => {}
        }
        let other_network = account.adds.network_other == Some(true);
        let target = account.adds.requests.get_mut(id).unwrap();
        if target.owner.as_deref() != Some(&actor.x25519_pubkey_hex) || target.expires <= now_ms() {
            return missing();
        }
        match (request.method.as_str(), step) {
            ("GET", []) => target.read(id, query, true, other_network, now),
            ("POST", ["messages"]) => target.post_message(request, true),
            ("POST", ["decline"]) if request.body.is_empty() && target.approved.is_none() => {
                if target.terminal.is_none() {
                    target.terminal = Some("declined");
                }
                (204, Value::Null)
            }
            ("POST", ["statement"]) => target.post_statement(request),
            _ => refusal(404, "not_found"),
        }
    }
}

fn query_number(query: &str, member: &str) -> Option<usize> {
    query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .find_map(|(key, value)| (key == member).then(|| value.parse().ok()).flatten())
}

impl Account {
    fn pair_http(&mut self, request: &HttpRequest, path: &[&str]) -> Reply {
        if request.bearer().is_some() {
            return malformed();
        }
        match path {
            ["v1", "device", "pair", "challenge"] => {
                let Ok(pair) = serde_json::from_slice::<NewPair>(&request.body) else {
                    return malformed();
                };
                let Some((id, name)) = self.adds.authorized_join(&pair) else {
                    return refusal(401, "auth_failed");
                };
                let member = NewMember {
                    x25519: pair.x25519_pubkey_hex,
                    ed25519: pair.ed25519_pubkey_hex,
                    name,
                    platform: pair.platform,
                    capabilities: pair.capabilities,
                    push_seal: pair.push_seal_pubkey_hex,
                };
                self.pair_challenge(
                    &pair.machine_ed25519_pubkey_hex,
                    member,
                    Some((id, pair.enrollment_authorization)),
                )
                .map_or_else(|_| malformed(), |reply| (200, reply))
            }
            ["v1", "device", "pair"] => {
                let Ok(pair) = serde_json::from_slice::<CompletePair>(&request.body) else {
                    return malformed();
                };
                if hex_bytes::<64>(&pair.machine_sig_hex).is_none()
                    || hex_bytes::<64>(&pair.device_ed25519_sig_hex).is_none()
                    || hex_bytes::<32>(&pair.device_x25519_proof_hex).is_none()
                {
                    return malformed();
                }
                let proofs = json!({"device_ed25519_sig_hex": pair.device_ed25519_sig_hex, "device_x25519_proof_hex": pair.device_x25519_proof_hex});
                self.pair(
                    &pair.challenge_id,
                    &pair.machine_sig_hex,
                    &proofs,
                    Some(&pair.enrollment_authorization),
                )
                .map_or_else(|_| refusal(401, "auth_failed"), |reply| (200, reply))
            }
            _ => refusal(404, "not_found"),
        }
    }

    fn start_add(&mut self, request: &HttpRequest) -> Reply {
        let Ok(start) = serde_json::from_slice::<Start>(&request.body) else {
            return malformed();
        };
        if request.bearer().is_some()
            || start.request_id.parse::<Ulid>().is_err()
            || hex_bytes::<32>(&start.secret_sha256).is_none()
            || b64(&start.m0, 4096).is_none()
        {
            return malformed();
        }
        let id = start.request_id.clone();
        if let Some(prior) = self.adds.requests.get(&id) {
            return if prior.start == start && prior.expires > now_ms() {
                (200, prior.start_view(&id))
            } else {
                conflict()
            };
        }
        let find = format!("{:04}", self.adds.requests.len() + 1);
        let target = Request {
            messages: vec![start.m0.clone()],
            start,
            find,
            expires: now_ms() + HOLD_MS,
            owner: None,
            terminal: None,
            approved: None,
            statement: None,
            receipt: None,
        };
        let view = target.start_view(&id);
        self.adds.requests.insert(id, target);
        (201, view)
    }
}

impl Adds {
    fn take(&mut self, request: &HttpRequest, actor: &RegistryRow) -> Reply {
        let Ok(Take { find }) = serde_json::from_slice(&request.body) else {
            return malformed();
        };
        if find.len() != 4 || !find.bytes().all(|byte| byte.is_ascii_digit()) {
            return malformed();
        }
        if phone_platform(actor) && !self.phone_keys.contains_key(&actor.x25519_pubkey_hex) {
            return refusal(403, "device_approval_required");
        }
        let found = self.requests.iter_mut().find(|(_, target)| {
            target.find == find
                && target.terminal.is_none()
                && target.messages.len() == 1
                && target.expires > now_ms()
                && target
                    .owner
                    .as_ref()
                    .is_none_or(|owner| owner == &actor.x25519_pubkey_hex)
        });
        let Some((id, target)) = found else {
            return missing();
        };
        target.owner = Some(actor.x25519_pubkey_hex.clone());
        (
            200,
            json!({"request_id": id, "m0": target.start.m0, "expires_at_ms": target.expires.to_string()}),
        )
    }

    fn new_side(&mut self, request: &HttpRequest, id: &str, step: &[&str], query: &str) -> Reply {
        let now = self.now();
        let Some(target) = self.requests.get_mut(id).filter(|target| {
            target.approved.as_ref().map_or_else(
                || target.expires > now_ms(),
                |add| now < add.works + DAY_MS && !add.joined,
            )
        }) else {
            return missing();
        };
        let Some(secret) = request
            .bearer()
            .and_then(|token| b64(token, 32))
            .filter(|secret| secret.len() == 32)
        else {
            return missing();
        };
        if digest(secret) != target.start.secret_sha256 {
            return missing();
        }
        match (request.method.as_str(), step) {
            ("POST", ["address"]) if request.body.is_empty() => (204, Value::Null),
            ("GET", []) => target.read(id, query, false, false, now),
            ("POST", ["messages"]) => target.post_message(request, false),
            ("DELETE", []) if request.body.is_empty() => {
                target.terminal = Some("ended");
                target.statement = None;
                (204, Value::Null)
            }
            _ => refusal(404, "not_found"),
        }
    }

    fn statements(&mut self, actor: &str) -> Reply {
        let statements: Vec<_> = self.requests.iter().rev().filter_map(|(id, request)| {
            let (statement, created) = request.statement.as_ref()?;
            let from = request.owner.as_ref()?;
            (request.terminal.is_none() && *created + 7 * DAY_MS > now_ms()).then(|| json!({
                "request_id": id, "statement": statement, "from_device_id": from, "created_at_ms": created.to_string(),
            }))
        }).take(50).collect();
        if !statements.is_empty() {
            *self.statement_reads.entry(actor.to_owned()).or_default() += 1;
        }
        (200, json!({"statements": statements}))
    }
}

impl Request {
    fn post_message(&mut self, request: &HttpRequest, approver: bool) -> Reply {
        let Ok(MessageBody { n, body }) = serde_json::from_slice(&request.body) else {
            return malformed();
        };
        if !(1..=4).contains(&n)
            || (n % 2 == 1) != approver
            || b64(&body, if n == 3 { 32_768 } else { 4096 }).is_none()
        {
            return malformed();
        }
        if let Some(previous) = self.messages.get(n) {
            return if *previous == body {
                (200, json!({"n": n}))
            } else {
                conflict()
            };
        }
        if n != self.messages.len()
            || self.owner.is_none()
            || self.terminal.is_some()
            || self.approved.is_some()
        {
            return conflict();
        }
        self.messages.push(body);
        (200, json!({"n": n}))
    }

    fn read(
        &mut self,
        id: &str,
        query: &str,
        approver: bool,
        other_network: bool,
        now: u64,
    ) -> Reply {
        let after = query_number(query, "after").unwrap_or(0);
        if after > 4 || query_number(query, "wait_s").is_some_and(|wait| wait > 25) {
            return malformed();
        }
        let state = self.terminal.unwrap_or(if self.approved.is_some() {
            "approved"
        } else if self.owner.is_some() {
            "taken"
        } else {
            "open"
        });
        let messages: Vec<_> = self
            .messages
            .iter()
            .enumerate()
            .skip(after + 1)
            .filter(|(n, _)| (n % 2 == 0) == approver)
            .map(|(n, body)| json!({"n": n, "body": body}))
            .collect();
        let mut reply = json!({"request_id": id, "state": state, "expires_at_ms": self.expires.to_string(), "messages": messages});
        if approver && self.messages.len() > 2 {
            reply["network"] = if other_network {
                json!({"kind": "other", "city": "Frankfurt am Main", "country": "DE"})
            } else {
                json!({"kind": "same"})
            };
        }
        if !approver && state == "approved" {
            let add = self.approved.as_mut().unwrap();
            reply["add"] = json!({"account": ACCOUNT, "account_name": "account@example.test", "works_at_ms": add.works.to_string()});
            if approved_state(add, now) == "ready" {
                let credential =
                    json!({"enrollment_authorization": nonce_text(), "attestation": nonce_text()});
                reply["add"]
                    .as_object_mut()
                    .unwrap()
                    .extend(credential.as_object().unwrap().clone());
                add.credentials.push((credential, now_ms() + 300_000));
            }
        }
        (200, reply)
    }

    fn post_statement(&mut self, request: &HttpRequest) -> Reply {
        let Ok(StatementBody { statement }) = serde_json::from_slice(&request.body) else {
            return malformed();
        };
        if b64(&statement, 36_864).is_none() {
            return malformed();
        }
        if self.messages.len() != 5 || self.terminal.is_some() {
            return conflict();
        }
        match &self.statement {
            Some((prior, _)) if prior != &statement => conflict(),
            _ => {
                self.statement.get_or_insert_with(|| (statement, now_ms()));
                (204, Value::Null)
            }
        }
    }
}

fn phone_platform(actor: &RegistryRow) -> bool {
    matches!(actor.platform.as_str(), "ios" | "android")
}

impl Account {
    fn challenge(&mut self, request: &HttpRequest, actor: &RegistryRow, id: &str) -> Reply {
        let Ok(input) = serde_json::from_slice::<ChallengeBodyIn>(&request.body) else {
            return malformed();
        };
        let challenge_id = self.id();
        let now = self.adds.now();
        let add = &self.adds.requests[id];
        let (target, network, cancel) = match input {
            ChallengeBodyIn::Approve {
                x25519_pubkey_hex,
                ed25519_pubkey_hex,
                machine_ed25519_pubkey_hex,
                name,
                platform,
                network,
            } => {
                if add.terminal.is_some()
                    || add.expires <= now_ms()
                    || add.owner.as_ref() != Some(&actor.x25519_pubkey_hex)
                {
                    return missing();
                }
                if add.messages.len() < 3 || add.approved.is_some() {
                    return conflict();
                }
                if network == AddComputerNetwork::Same && self.adds.network_other == Some(true) {
                    return refusal(409, "network_differs");
                }
                if self.members.iter().any(|member| {
                    member.row.x25519_pubkey_hex == x25519_pubkey_hex
                        || member.row.ed25519_pubkey_hex == ed25519_pubkey_hex
                }) {
                    return refusal(409, "enroll_conflict");
                }
                (
                    Target {
                        x25519: x25519_pubkey_hex,
                        ed25519: ed25519_pubkey_hex,
                        machine: machine_ed25519_pubkey_hex,
                        name,
                        platform,
                    },
                    network,
                    false,
                )
            }
            ChallengeBodyIn::Cancel => {
                let Some(approved) = add.approved.as_ref().filter(|approved| {
                    add.terminal.is_none()
                        && matches!(approved_state(approved, now), "ready" | "waiting")
                }) else {
                    return conflict();
                };
                (
                    approved.target.clone(),
                    serde_json::from_value(approved.view["network"].clone()).unwrap(),
                    true,
                )
            }
        };
        if phone_platform(actor) && !self.adds.phone_keys.contains_key(&actor.x25519_pubkey_hex) {
            return refusal(403, "device_approval_required");
        }
        let Some(fingerprint) = target.fingerprint() else {
            return malformed();
        };
        let Ok(metadata) = PairMetadata::new(&target.name, &target.platform, None, Vec::new())
        else {
            return malformed();
        };
        let nonce = nonce_text();
        let expires = now_ms() + 300_000;
        let m0_sha256 = digest(b64(&add.start.m0, 4096).unwrap());
        let action = if cancel {
            AddComputerAction::Cancel
        } else {
            AddComputerAction::Approve
        };
        let metadata_sha256 = metadata.sha256_hex();
        let network_text = serde_json::to_value(network).unwrap();
        // The reference app runs on the test host, so its registered account
        // approval key, not the host OS, identifies it as the fixture phone.
        let phone = self.adds.phone_keys.contains_key(&actor.x25519_pubkey_hex);
        let actor_key_id = if phone {
            "01KFHRST000000000000000000"
        } else {
            "-"
        };
        let tag = match (phone, cancel) {
            (true, false) => "ck-phone-device-add-v1",
            (true, true) => "ck-phone-device-add-cancel-v1",
            (false, false) => "ck-device-add-v1",
            (false, true) => "ck-device-add-cancel-v1",
        };
        let line = format!("{tag}|account.cortexkit.io|{ACCOUNT}|1|{id}|{m0_sha256}|{fingerprint}|{metadata_sha256}|{}|{}|{}|1|{actor_key_id}|{challenge_id}|{nonce}|{expires}",
            network_text.as_str().unwrap(), network.wait_ms(), actor.x25519_pubkey_hex);
        let computer_line = AddComputerTranscript {
            action,
            account: ACCOUNT.parse().unwrap(),
            lifecycle_generation: "1".parse().unwrap(),
            request_id: id.parse().unwrap(),
            m0_sha256: m0_sha256.parse().unwrap(),
            target_approval_fingerprint: fingerprint.parse().unwrap(),
            metadata_sha256: metadata_sha256.parse().unwrap(),
            network,
            approver_device_id: actor.x25519_pubkey_hex.parse().unwrap(),
            approver_generation: "1".parse().unwrap(),
            challenge: Challenge {
                id: challenge_id.parse().unwrap(),
                nonce: nonce.parse().unwrap(),
                expires_at_ms: expires.to_string().parse().unwrap(),
            },
        }
        .build();
        if !phone {
            assert_eq!(computer_line.as_str(), line);
        }
        let reply = json!({
            "action": action, "account": ACCOUNT, "lifecycle_generation": "1", "request_id": id,
            "m0_sha256": m0_sha256, "target_approval_fingerprint": fingerprint,
            "name": target.name, "platform": target.platform, "network": network,
            "wait_ms": network.wait_ms().to_string(), "actor_key_id": actor_key_id,
            "approver_device_id": actor.x25519_pubkey_hex, "approver_generation": "1", "challenge_id": challenge_id,
            "nonce": nonce, "expires_at_ms": expires.to_string(), "transcript": line,
        });
        self.adds.challenges.insert(
            challenge_id,
            Decision {
                request: id.to_owned(),
                actor: actor.x25519_pubkey_hex.clone(),
                cancel,
                network,
                target,
                line,
                computer_line,
                expires,
                used: None,
            },
        );
        (200, reply)
    }
}

impl Adds {
    fn decide(
        &mut self,
        request: &HttpRequest,
        actor: &RegistryRow,
        id: &str,
        cancel: bool,
    ) -> Result<(Value, bool), Reply> {
        let body =
            serde_json::from_slice::<SignatureBody>(&request.body).map_err(|_| malformed())?;
        let phone = self.phone_keys.get(&actor.x25519_pubkey_hex);
        if body
            .statement_sha256
            .as_ref()
            .is_some_and(|sha| cancel || phone.is_none() || hex_bytes::<32>(sha).is_none())
        {
            return Err(malformed());
        }
        let now = self.now();
        let challenge = self
            .challenges
            .get_mut(&body.challenge_id)
            .filter(|challenge| {
                challenge.request == id
                    && challenge.actor == actor.x25519_pubkey_hex
                    && challenge.cancel == cancel
            })
            .ok_or_else(|| refusal(409, "challenge_unknown"))?;
        if !cancel {
            self.approval_attempts += 1;
        }
        if let Some((original, reply)) = &challenge.used {
            return if *original == body {
                Ok((reply.clone(), false))
            } else {
                Err(conflict())
            };
        }
        if challenge.expires <= now_ms() {
            return Err(refusal(409, "challenge_expired"));
        }
        let Some(signature) = hex_bytes::<64>(&body.signature) else {
            return Err(malformed());
        };
        let verified = if let Some(key) = phone {
            let line = match &body.statement_sha256 {
                None => challenge.line.clone(),
                Some(sha) => format!(
                    "ck-phone-device-add-both-v1|{}|{sha}",
                    digest(&challenge.line)
                ),
            };
            Signature::from_slice(&signature).is_ok_and(|sig| {
                sig.normalize_s().is_none() && key.verify(line.as_bytes(), &sig).is_ok()
            })
        } else {
            signed_line(
                &challenge.computer_line,
                &actor.ed25519_pubkey_hex,
                &body.signature,
            )
        };
        if !verified {
            return Err(refusal(401, "signature_invalid"));
        }
        let add = self.requests.get_mut(id).unwrap();
        if add.terminal.is_some() {
            return Err(conflict());
        }
        if cancel {
            if !add.approved.as_ref().is_some_and(|approved| {
                matches!(approved_state(approved, now), "ready" | "waiting")
            }) {
                return Err(conflict());
            }
            add.terminal = Some("ended");
            add.statement = None;
        } else {
            if add.owner.as_ref() != Some(&actor.x25519_pubkey_hex)
                || add.expires <= now_ms()
                || add.messages.len() != 5
                || add.approved.is_some()
            {
                return Err(conflict());
            }
            let works = now + challenge.network.wait_ms();
            let target = &challenge.target;
            add.approved = Some(Approved {
                target: target.clone(),
                works,
                joined: false,
                credentials: Vec::new(),
                view: json!({"request_id": id, "account": ACCOUNT, "device_id": target.x25519,
                    "name": target.name, "platform": target.platform, "network": challenge.network,
                    "approved_at_ms": now.to_string(), "works_at_ms": works.to_string(),
                    "approved_by": {"device_id": actor.x25519_pubkey_hex, "name": actor.name}}),
            });
        }
        let reply = json!({"add": add.view(now).unwrap()});
        challenge.used = Some((body, reply.clone()));
        Ok((reply, true))
    }
}
