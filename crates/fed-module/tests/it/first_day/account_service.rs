//! A stand-in for CortexKit's account service, for one account.
//!
//! It keeps the account in memory, checks every proof that a device sends
//! (rdv-wire §2.3, §3.6 and §4) and signs what it answers with the account's own
//! key, so the program and the phone verify real signatures. The shapes are the
//! ones the real service recorded in `test-vectors/device-approval-pair/`.
//!
//! What it leaves out: every device joins at once, without an approval by
//! another one for an ordinary sign-in; there is no relay; and the account's
//! key has no certificate, so a program with a built-in root key can't join here.

#[path = "account_service/adds.rs"]
mod adds;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::{
    identity::{CloudSigner, DeviceKeypair},
    rdv::{
        canonical_json, canonical_payload_digest,
        device_approval::{
            ApprovalFingerprint, Challenge, DeviceId, PairApprovalFingerprint, PairMetadata,
            PairProof, PairProofTag, Possession, PossessionPurpose, Removal, RemovalAction,
            RemovalKind, Transcript,
        },
        parse_client_message, parse_enroll_challenge_request, parse_enroll_request,
        prove_pair_lines, verify_payload_signature, AccountSigningKeyPin, Candidate, CandidateKind,
        CandidateProvenance, CandidateUpdate, ChallengeBody, ClientMessage, ConnectAccept,
        ConnectAccepted, ConnectOffer, ConnectRequest, DecimalString, DeviceJoined,
        DeviceJoinedReceipt, EnrollChallengeRequest, EnrollPopContext, HelloPopContext,
        RegistryChange, RegistryDelta, RegistryRow, RegistrySnapshot, SignedPayload, Tombstone,
    },
    time::now_ms,
};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{Request, Response},
        http::Response as HttpResponse,
        Message,
    },
};

pub(crate) const ACCOUNT: &str = "01K0000000000000000000F0D1";
/// What a person's browser sign-in gives the phone.
pub(crate) const ACCOUNT_TOKEN: &str = "first-day-sign-in";
const ACCOUNT_KEY_ID: &str = "f1a5da00f1a5da00";
const DAY_MS: u64 = 86_400_000;

/// The running service. Its journal is printed if the test fails.
pub(crate) struct AccountService {
    service: Arc<Service>,
    task: JoinHandle<()>,
}

impl AccountService {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the account service's stand-in needs a loopback port");
        let service = Arc::new(Service {
            address: listener.local_addr().unwrap().to_string(),
            key: DeviceKeypair::generate().unwrap(),
            account: Mutex::default(),
            journal: Mutex::default(),
        });
        let serving = Arc::clone(&service);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    Some(ended) = connections.join_next() => {
                        if let Err(error) = ended {
                            serving.note(format!("a connection's task failed: {error}"));
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let service = Arc::clone(&serving);
                        connections.spawn(async move {
                            if let Err(error) = service.clone().connection(stream).await {
                                service.note(error);
                            }
                        });
                    }
                }
            }
        });
        Self { service, task }
    }

    /// The value of the setting `/cloud/service_url`.
    pub(crate) fn control_url(&self) -> String {
        format!("ws://{}/v1/ws", self.service.address)
    }

    /// The same service for ordinary requests.
    pub(crate) fn base_url(&self) -> String {
        format!("http://{}", self.service.address)
    }

    /// Whether the device with this X25519 key holds an authenticated connection.
    pub(crate) fn is_connected(&self, key: &str) -> bool {
        self.service
            .account()
            .members
            .iter()
            .any(|member| member.row.x25519_pubkey_hex == key && member.session.is_some())
    }

    pub(crate) fn registry_row(&self, key: &str) -> Option<RegistryRow> {
        self.service
            .account()
            .members
            .iter()
            .find(|member| member.row.x25519_pubkey_hex == key)
            .map(|member| member.row.clone())
    }

    /// Withhold a reconnecting device's registry snapshot until the test releases it.
    pub(crate) fn hold_next_registry(&self, key: &str) -> watch::Sender<bool> {
        let (release, held) = watch::channel(false);
        assert!(self
            .service
            .account()
            .held_registry
            .replace((key.to_owned(), held))
            .is_none());
        release
    }

    /// Whether the device `reader` has acknowledged that the device `joined` came
    /// into the account.
    pub(super) fn has_acknowledged(&self, reader: &str, joined: &str) -> bool {
        self.service.account().members.iter().any(|member| {
            member.row.x25519_pubkey_hex == reader
                && member
                    .joins
                    .iter()
                    .any(|join| join.device.x25519_pubkey_hex == joined && join.acknowledged)
        })
    }

    /// `POST /v1/device/pair/challenge`, as `ck account` sends it with the
    /// `material` of Connected Devices. The sign-in in the browser that comes
    /// before it has no stand-in.
    pub(super) fn pair_challenge(&self, machine: &str, material: &Value, name: &str) -> Value {
        let text = |member: &str| {
            material[member]
                .as_str()
                .unwrap_or_else(|| panic!("join material has no {member}: {material}"))
                .to_owned()
        };
        let capabilities: Vec<String> = material["capabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|capability| {
                capability
                    .as_str()
                    .expect("a capability is text")
                    .to_owned()
            })
            .collect();
        let member = NewMember {
            x25519: text("x25519_pubkey_hex"),
            ed25519: text("ed25519_pubkey_hex"),
            name: name.to_owned(),
            platform: text("platform"),
            capabilities,
            push_seal: Some(text("push_seal_pubkey_hex")),
        };
        self.service
            .account()
            .pair_challenge(machine, member, None)
            .unwrap()
    }

    /// `POST /v1/device/pair`: check both signatures and the Connected Devices
    /// X25519 proof before registering the computer.
    pub(super) fn pair(
        &self,
        challenge_id: &str,
        machine_sig: &str,
        device_proofs: &Value,
    ) -> Result<Value, String> {
        self.service
            .account()
            .pair(challenge_id, machine_sig, device_proofs, None)
    }
}

impl Account {
    fn pair_challenge(
        &mut self,
        machine: &str,
        member: NewMember,
        addon: Option<(String, String)>,
    ) -> Result<Value, String> {
        let metadata = PairMetadata::new(
            &member.name,
            &member.platform,
            member.push_seal.as_deref(),
            member.capabilities.clone(),
        )
        .map_err(|error| error.to_string())?;
        let fingerprint = PairApprovalFingerprint::new(
            machine.parse().map_err(|_| "invalid machine key")?,
            member.x25519.parse().map_err(|_| "invalid X25519 key")?,
            member.ed25519.parse().map_err(|_| "invalid Ed25519 key")?,
        )
        .map_err(|error| error.to_string())?;
        let server = DeviceKeypair::generate().unwrap();
        let challenge_id = self.id();
        let flow_id = addon
            .as_ref()
            .map(|(request, _)| request.clone())
            .unwrap_or_else(|| self.id());
        let expires_at_ms = now_ms() + 300_000;
        let (nonce, expires) = (nonce_text(), expires_at_ms.to_string());
        let mut reply = json!({
            "challenge_id": challenge_id,
            "account": ACCOUNT,
            "flow_id": flow_id,
            "nonce": nonce,
            "server_eph_x25519_pubkey": server.public().to_hex(),
            "expires_at_ms": expires,
            "pair_approval_fingerprint": fingerprint.approval_fingerprint_hex(),
            "metadata_sha256": metadata.sha256_hex(),
        });
        let proof = PairProof {
            account: ACCOUNT.parse().unwrap(),
            flow_id: flow_id.parse().unwrap(),
            challenge: Challenge {
                id: challenge_id.parse().unwrap(),
                nonce: nonce.parse().unwrap(),
                expires_at_ms: expires.parse().unwrap(),
            },
            server_eph_x25519: server.public().to_hex().parse().unwrap(),
            fingerprint,
            metadata_sha256: metadata.sha256_hex().parse().unwrap(),
        };
        // `ck account` puts its own tag before this body and has the vault sign it.
        let line = proof.build(PairProofTag::Machine);
        let (_, body) = line.as_str().split_once('|').unwrap();
        reply["transcript_body"] = json!(body);
        self.pair_challenges.insert(
            challenge_id,
            PairChallenge {
                server,
                proof,
                machine: machine.to_owned(),
                member,
                addon,
                expires_at_ms,
            },
        );
        Ok(reply)
    }

    /// `POST /v1/device/pair`: register the computer if all three proofs hold.
    /// The first computer of an account is active at once.
    fn pair(
        &mut self,
        challenge_id: &str,
        machine_sig: &str,
        device_proofs: &Value,
        authorization: Option<&str>,
    ) -> Result<Value, String> {
        let PairChallenge {
            server,
            proof,
            machine,
            member,
            addon,
            expires_at_ms,
        } = self
            .pair_challenges
            .remove(challenge_id)
            .ok_or("the pair challenge is unknown or was used before")?;
        if expires_at_ms <= now_ms() {
            return Err("the pair challenge is expired".into());
        }
        if authorization != addon.as_ref().map(|(_, token)| token.as_str()) {
            return Err("the pair challenge's authorization is wrong".into());
        }
        let proven = |proof: &str| device_proofs[proof].as_str().unwrap_or_default();
        if !signed_line(&proof.build(PairProofTag::Machine), &machine, machine_sig) {
            return Err("the vault's signature over the pair line is wrong".into());
        }
        if !signed_line(
            &proof.build(PairProofTag::DeviceEd25519),
            &member.ed25519,
            proven("device_ed25519_sig_hex"),
        ) {
            return Err("Connected Devices' signature over the pair line is wrong".into());
        }
        let line = proof.build(PairProofTag::DeviceX25519);
        if x25519_proof(&server, &member.x25519, line.as_bytes())
            != proven("device_x25519_proof_hex")
        {
            return Err("Connected Devices' X25519 proof over the pair line is wrong".into());
        }
        let now = now_ms();
        if let Some((request, token)) = &addon {
            self.adds.join(request, token)?;
        }
        let (enrollment_id, machine_id) = (
            addon
                .map(|(request, _)| request)
                .unwrap_or_else(|| self.id()),
            self.id(),
        );
        let view = json!({
            "enrollment_id": enrollment_id,
            "account": ACCOUNT,
            "roster": "pair",
            "device_id": member.x25519,
            "fingerprint": proof.fingerprint.approval_fingerprint_hex(),
            "ed25519_pubkey_hex": member.ed25519,
            "x25519_pubkey_hex": member.x25519,
            "machine": {"key_id": machine_id, "ed25519_pubkey_hex": machine},
            "device_name": member.name,
            "platform": member.platform,
            "signin_method": "github",
            "created_at_ms": now.to_string(),
            "activate_after_ms": (now + 2 * DAY_MS).to_string(),
            "state": "active",
            "state_version": "1",
            "installation_acknowledged": false,
            "access_ready": false,
            "automatic_hold": null,
            "predecessor": null,
            "projection_failure": null,
        });
        let token = format!("first-day-enrollment.{}", nonce_text());
        self.pairs.insert(
            enrollment_id,
            Pair {
                view: view.clone(),
                token: token.clone(),
                member,
                collecting: HashMap::new(),
                collected: None,
            },
        );
        Ok(json!({
            "status": "active",
            "enrollment": view,
            "device_enrollment_token": token,
            "machine_enrollment_token": "first-day-machine-enrollment",
            "retry_after_s": 5,
        }))
    }
}

impl Drop for AccountService {
    fn drop(&mut self) {
        self.task.abort();
        if std::thread::panicking() {
            let journal = self
                .service
                .journal
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            eprintln!(
                "what the account service's stand-in saw:\n{}",
                journal.join("\n")
            );
        }
    }
}

struct Service {
    address: String,
    /// Only the Ed25519 half is used: it's the account's signing key.
    key: DeviceKeypair,
    account: Mutex<Account>,
    journal: Mutex<Vec<String>>,
}

#[derive(Default)]
struct Account {
    ids: u64,
    members: Vec<Member>,
    enroll_challenges: HashMap<String, EnrollChallenge>,
    pair_challenges: HashMap<String, PairChallenge>,
    pairs: HashMap<String, Pair>,
    self_removals: HashMap<String, SelfRemoval>,
    removal_lineage: HashMap<String, RemovalLineage>,
    adds: adds::Adds,
    observed_listeners: HashMap<String, String>,
    offers: HashMap<(String, String), PendingOffer>,
    held_registry: Option<(String, watch::Receiver<bool>)>,
}

impl Account {
    /// A new id of 26 characters in the form of the service's ids (ULID).
    fn id(&mut self) -> String {
        self.ids += 1;
        format!("01KFHRST{:018}", self.ids)
    }

    fn by_token(&mut self, token: Option<&str>) -> Option<&mut Member> {
        self.members
            .iter_mut()
            .find(|member| Some(member.token.as_str()) == token)
    }
}

struct EnrollChallenge {
    server: DeviceKeypair,
    body: ChallengeBody,
    request: EnrollChallengeRequest,
    /// The proof covers the list only if the request had one, even an empty one.
    names_capabilities: bool,
}

struct PairChallenge {
    server: DeviceKeypair,
    proof: PairProof,
    machine: String,
    member: NewMember,
    addon: Option<(String, String)>,
    expires_at_ms: u64,
}

struct Pair {
    view: Value,
    /// The bearer of the Connected Devices half.
    token: String,
    member: NewMember,
    /// The line that each open collect challenge has to be answered with.
    collecting: HashMap<String, Transcript>,
    /// The answer to the collect that installed it.
    collected: Option<Value>,
}

#[derive(Clone)]
struct NewMember {
    x25519: String,
    ed25519: String,
    name: String,
    platform: String,
    capabilities: Vec<String>,
    push_seal: Option<String>,
}

struct Member {
    row: RegistryRow,
    token: String,
    token_id: String,
    has_push_seal: bool,
    /// Counts what this device was sent, across its connections.
    sent: u64,
    generation: u64,
    session: Option<Session>,
    joins: Vec<Join>,
}

struct SelfRemoval {
    key: String,
    id: String,
    fingerprint: String,
    transcript: Transcript,
    expires_at_ms: u64,
}

#[derive(Default)]
struct RemovalLineage {
    generation: u64,
    supersession_generation: u64,
}

struct Session {
    id: String,
    outgoing: mpsc::UnboundedSender<String>,
}

struct PendingOffer {
    from: String,
    candidates: Vec<Candidate>,
    snapshot_hash: String,
    issued: u64,
    expires: u64,
}

/// News of another device that joined, sent again until it's acknowledged.
struct Join {
    event_id: String,
    device: RegistryRow,
    issued_at_ms: u64,
    acknowledged: bool,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn bearer(&self) -> Option<&str> {
        self.headers.get("authorization")?.strip_prefix("Bearer ")
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    async fn read(stream: &mut BufReader<TcpStream>) -> Result<Self, String> {
        async fn line(stream: &mut BufReader<TcpStream>) -> Result<String, String> {
            let mut line = String::new();
            match stream.read_line(&mut line).await {
                Ok(0) => Err("a request ended in the middle of its head".into()),
                Ok(_) => Ok(line.trim_end().to_owned()),
                Err(error) => Err(format!("couldn't read a request: {error}")),
            }
        }
        let first = line(stream).await?;
        let mut words = first.split(' ');
        let (Some(method), Some(path)) = (words.next(), words.next()) else {
            return Err(format!("not a request line: {first:?}"));
        };
        let mut headers = HashMap::new();
        loop {
            let header = line(stream).await?;
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let length = headers
            .get("content-length")
            .and_then(|length| length.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|error| format!("couldn't read a request's body: {error}"))?;
        Ok(Self {
            method: method.to_owned(),
            path: path.to_owned(),
            headers,
            body,
        })
    }
}

fn refusal(status: u16, code: &str) -> (u16, Value) {
    (status, json!({ "error": code }))
}

fn nonce_bytes() -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes
}

fn nonce_text() -> String {
    URL_SAFE_NO_PAD.encode(nonce_bytes())
}

fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

fn signed_line(line: &Transcript, key: &str, signature: &str) -> bool {
    match (from_hex(key), from_hex(signature)) {
        (Some(key), Some(signature)) => line.verify_ed25519(&key, &signature).is_ok(),
        _ => false,
    }
}

/// The X25519 proof that the device has to send for `line`. Both sides compute it
/// from the same shared secret, so the service makes it with its own private key
/// and the device's public one.
fn x25519_proof(server: &DeviceKeypair, device: &str, line: &[u8]) -> String {
    prove_pair_lines(server, server, line, line, device)
        .expect("a device's key works with the service's key")
        .device_x25519_proof_hex
}

/// Whether both proofs of rdv-wire §2.3 hold for `context`.
fn proves(
    context: &impl Serialize,
    server: &DeviceKeypair,
    (x25519, ed25519): (&str, &str),
    signature: &str,
    mac: &str,
) -> bool {
    let key = AccountSigningKeyPin {
        key_id: "device".into(),
        ed25519_pubkey_hex: ed25519.into(),
    };
    let payload = serde_json::to_value(context).unwrap();
    let line = canonical_json(context).unwrap();
    verify_payload_signature(&key, "device", &payload, signature).is_ok()
        && x25519_proof(server, x25519, line.as_bytes()) == mac
}

fn challenge_body(id: String, server: &DeviceKeypair) -> ChallengeBody {
    ChallengeBody {
        challenge_id: id,
        nonce: hex::encode(nonce_bytes()),
        server_eph_x25519_pubkey: server.public().to_hex(),
        expires_at_ms: (now_ms() + 60_000).into(),
    }
}

impl Service {
    fn account(&self) -> MutexGuard<'_, Account> {
        self.account.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, line: String) {
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    /// Sign a payload with the account's key (rdv-wire §5.1).
    fn signed(&self, payload: Value) -> Value {
        let digest = canonical_payload_digest(&payload).unwrap();
        let signature = CloudSigner::sign(&self.key, &digest).unwrap();
        json!({
            "type": "signed",
            "key_id": ACCOUNT_KEY_ID,
            "payload": payload,
            "sig_hex": hex::encode(signature),
        })
    }

    /// Send one signed frame to a device, with the next number of its counter.
    fn send(&self, member: &mut Member, payload: impl FnOnce(DecimalString) -> SignedPayload) {
        let Some(session) = &member.session else {
            return;
        };
        member.sent += 1;
        let payload = serde_json::to_value(payload(member.sent.into())).unwrap();
        let frame = canonical_json(&self.signed(payload)).unwrap();
        // The connection may be ending; the next one starts with a whole list.
        let _ = session.outgoing.send(frame);
    }

    /// Tell the devices about a changed row. Only its own new addresses and
    /// capabilities also go back to the device itself.
    fn announce(&self, account: &mut Account, key: &str, change: RegistryChange) {
        let Some(row) = account
            .members
            .iter()
            .map(|member| &member.row)
            .find(|row| row.x25519_pubkey_hex == key)
            .cloned()
        else {
            return;
        };
        for member in &mut account.members {
            if member.row.x25519_pubkey_hex == key && change != RegistryChange::Updated {
                continue;
            }
            let device = row.clone();
            self.send(member, |server_seq| {
                SignedPayload::RegistryDelta(RegistryDelta {
                    server_seq,
                    device,
                    change,
                })
            });
        }
    }

    fn send_join(&self, member: &mut Member, index: usize) {
        let join = &member.joins[index];
        let (device, join_event_id) = (join.device.clone(), join.event_id.clone());
        let issued_at_ms = DecimalString::from(join.issued_at_ms);
        self.send(member, |server_seq| {
            SignedPayload::DeviceJoined(DeviceJoined {
                server_seq,
                device,
                issued_at_ms,
                join_event_id,
            })
        });
    }

    fn self_removal_challenge(&self, account: &mut Account, request: &HttpRequest) -> (u16, Value) {
        let body = request.json();
        if request.bearer().is_some()
            || body["account"] != ACCOUNT
            || body["target_roster"] != "rendezvous"
            || body["actor_key_id"] != "-"
            || body["kind"] != "revoke"
        {
            return refusal(400, "invalid_request");
        }
        let key = body["target_device_id"].as_str().unwrap_or_default();
        let Some(row) = account
            .members
            .iter()
            .map(|member| &member.row)
            .find(|row| row.x25519_pubkey_hex == key)
        else {
            return refusal(404, "removal_not_found");
        };
        let ed25519 = row.ed25519_pubkey_hex.clone();
        let fingerprint = ApprovalFingerprint {
            x25519: key.parse().unwrap(),
            ed25519: ed25519.parse().unwrap(),
        }
        .approval_fingerprint_hex();
        let (id, challenge_id) = (account.id(), account.id());
        let expires_at_ms = now_ms() + 300_000;
        let (nonce, expires) = (nonce_text(), expires_at_ms.to_string());
        let transcript = Removal {
            account: ACCOUNT.parse().unwrap(),
            lifecycle_generation: "1".parse().unwrap(),
            removal_id: id.parse().unwrap(),
            removal_version: "1".parse().unwrap(),
            kind: RemovalKind::Revoke,
            target: DeviceId::parse("rendezvous".parse().unwrap(), key).unwrap(),
            target_approval_generation: "1".parse().unwrap(),
            target_approval_fingerprint: fingerprint.parse().unwrap(),
            actor: key.parse().unwrap(),
            actor_approval_generation: "1".parse().unwrap(),
            actor_key_id: "-".parse().unwrap(),
            challenge: Challenge {
                id: challenge_id.parse().unwrap(),
                nonce: nonce.parse().unwrap(),
                expires_at_ms: expires.parse().unwrap(),
            },
        }
        .build(RemovalAction::Authorize)
        .unwrap();
        let reply = json!({
            "challenge_id": challenge_id, "nonce": nonce, "expires_at_ms": expires,
            "account": ACCOUNT, "lifecycle_generation": "1", "removal_id": id,
            "removal_version": "1", "action": "authorize", "kind": "revoke",
            "target_roster": "rendezvous", "target_device_id": key,
            "target_approval_generation": "1", "target_approval_fingerprint": fingerprint,
            "ed25519_pubkey_hex": ed25519, "x25519_pubkey_hex": key,
            "actor_roster": "rendezvous", "actor_device_id": key,
            "actor_approval_generation": "1", "actor_key_id": "-",
            "transcript": transcript.as_str(),
        });
        account.self_removals.insert(
            challenge_id,
            SelfRemoval {
                key: key.to_owned(),
                id,
                fingerprint,
                transcript,
                expires_at_ms,
            },
        );
        (200, reply)
    }

    fn self_revoke(&self, account: &mut Account, request: &HttpRequest) -> (u16, Value) {
        let body = request.json();
        if request.bearer().is_some() {
            return refusal(400, "invalid_request");
        }
        let challenge_id = body["challenge_id"].as_str().unwrap_or_default();
        let Some(removal) = account.self_removals.remove(challenge_id) else {
            return refusal(409, "challenge_spent");
        };
        let now = now_ms();
        if removal.expires_at_ms <= now {
            return refusal(409, "challenge_expired");
        }
        let Some(index) = account
            .members
            .iter()
            .position(|member| member.row.x25519_pubkey_hex == removal.key)
        else {
            return refusal(404, "removal_not_found");
        };
        let row = account.members[index].row.clone();
        if !signed_line(
            &removal.transcript,
            &row.ed25519_pubkey_hex,
            body["signature"].as_str().unwrap_or_default(),
        ) {
            return refusal(401, "signature_invalid");
        }

        let lineage = account
            .removal_lineage
            .entry(removal.key.clone())
            .or_default();
        lineage.generation += 1;
        lineage.supersession_generation = row
            .supersession_generation
            .as_ref()
            .unwrap()
            .parse_u64()
            .unwrap()
            + 1;
        let (generation, supersession) = (lineage.generation, lineage.supersession_generation);
        for (recipient, member) in account.members.iter_mut().enumerate() {
            if recipient != index {
                self.send(member, |server_seq| {
                    SignedPayload::Tombstone(Tombstone {
                        server_seq,
                        x25519_pubkey_hex: removal.key.clone(),
                        enrollment_id: row.enrollment_id.clone(),
                        generation: generation.into(),
                        supersession_generation: Some(supersession.into()),
                        issued_at_ms: now.into(),
                    })
                });
            }
        }
        account.members.remove(index);
        // The enrollment also owns the computer's account machine key.
        account.pairs.remove(&row.enrollment_id);
        let time = now.to_string();
        (
            200,
            json!({"removal": {
                "removal_id": removal.id, "account": ACCOUNT, "target_roster": "rendezvous",
                "target_device_id": removal.key, "target_approval_generation": "1",
                "target_approval_fingerprint": removal.fingerprint,
                "ed25519_pubkey_hex": row.ed25519_pubkey_hex, "x25519_pubkey_hex": removal.key,
                "kind": "revoke", "device_name": row.name, "platform": row.platform,
                "signin_method": "github", "created_at_ms": time, "execute_after_ms": time,
                "state": "removed", "state_version": "2", "automatic_hold": null,
                "owner_fenced": false, "external_cleanup_pending": false,
            }}),
        )
    }

    /// Take a device into the account and tell the others. Returns the reply of
    /// an active enrollment (rdv-wire §3.3): the device's token, the account's
    /// key and the signed device list.
    fn admit(&self, account: &mut Account, new: NewMember, enrollment_id: String) -> Value {
        let now = now_ms();
        let expires = (now + 90 * DAY_MS).to_string();
        let token_id = account.id();
        let claims = json!({
            "account_id": ACCOUNT,
            "x25519_pubkey_hex": new.x25519,
            "token_id": token_id,
            "token_version": "1",
            "expires_at_ms": expires,
        });
        let token = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(claims.to_string()),
            nonce_text()
        );
        let prior_removal = account.removal_lineage.get(&new.x25519);
        let row = RegistryRow {
            x25519_pubkey_hex: new.x25519.clone(),
            ed25519_pubkey_hex: new.ed25519,
            name: new.name,
            platform: new.platform,
            capabilities: new.capabilities,
            candidates: account
                .observed_listeners
                .get(&new.x25519)
                .map(|address| vec![observed_candidate(address, 1)])
                .unwrap_or_default(),
            last_seen_ms: now.into(),
            online: false,
            reenrolled_after_tombstone: prior_removal.is_some(),
            enrollment_id: enrollment_id.clone(),
            supersession_generation: Some(
                prior_removal
                    .map_or(1, |removal| removal.supersession_generation + 1)
                    .into(),
            ),
        };
        let event_id = account.id();
        for member in &mut account.members {
            member.joins.push(Join {
                event_id: event_id.clone(),
                device: row.clone(),
                issued_at_ms: now,
                acknowledged: false,
            });
        }
        account.members.push(Member {
            row,
            token: token.clone(),
            token_id,
            has_push_seal: new.push_seal.is_some(),
            sent: 0,
            generation: 0,
            session: None,
            joins: Vec::new(),
        });
        self.announce(account, &new.x25519, RegistryChange::Added);
        for member in &mut account.members {
            if member.row.x25519_pubkey_hex != new.x25519 {
                let newest = member.joins.len() - 1;
                self.send_join(member, newest);
            }
        }
        let rows: Vec<_> = account.members.iter().map(|member| &member.row).collect();
        json!({
            "status": "active",
            "enrollment_id": enrollment_id,
            "device_token": token,
            "token_expires_at_ms": expires,
            "account_signing_key": {
                "key_id": ACCOUNT_KEY_ID,
                "ed25519_pubkey_hex": self.key.cloud_signing_public_hex().unwrap(),
            },
            "registry_snapshot": self.signed(json!({
                "type": "registry_snapshot", "devices": rows,
            })),
        })
    }

    async fn connection(self: Arc<Self>, stream: TcpStream) -> Result<(), String> {
        const CONTROL: &[u8] = b"GET /v1/ws ";
        let mut start = [0; CONTROL.len()];
        loop {
            match stream.peek(&mut start).await {
                Ok(0) => return Ok(()),
                Ok(seen) if seen == start.len() => break,
                // The rest of the request line is on its way.
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
                Err(error) => return Err(format!("a connection failed: {error}")),
            }
        }
        if start == CONTROL {
            return self.control(stream).await;
        }
        let mut stream = BufReader::new(stream);
        let request = HttpRequest::read(&mut stream).await?;
        let (status, reply) = self.answer_http(&request).await;
        self.wait_to_answer(&request, status).await;
        self.note(match reply["error"].as_str() {
            Some(error) => format!("{} {} -> {status} {error}", request.method, request.path),
            None => format!("{} {} -> {status}", request.method, request.path),
        });
        let features = if self.account().adds.offered() {
            "CK-Account-Features: add-computer\r\n"
        } else {
            ""
        };
        let reply = if status == 204 {
            String::new()
        } else {
            reply.to_string()
        };
        let answer = format!(
            "HTTP/1.1 {status} Stand-In\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n{features}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
        stream
            .write_all(answer.as_bytes())
            .await
            .map_err(|error| format!("couldn't answer {}: {error}", request.path))
    }

    fn answer(&self, request: &HttpRequest) -> (u16, Value) {
        // Only a program with CortexKit's root key asks for the certificate of the
        // account's key, and nobody but CortexKit can make one that it accepts.
        if request.headers.contains_key("ck-account-key") {
            self.note(
                "this program wants the account key's certificate: it has a built-in root key, \
                 so it can't join an account of this stand-in"
                    .into(),
            );
            return refusal(503, "account_key_unavailable");
        }
        let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
        let path: Vec<_> = path.trim_start_matches('/').split('/').collect();
        let mut account = self.account();
        if let Some(reply) = self.answer_add(&mut account, request, &path, query) {
            return reply;
        }
        match (request.method.as_str(), path.as_slice()) {
            ("POST", ["v1", "device", "enroll", "challenge"]) => {
                self.enroll_challenge(&mut account, request)
            }
            ("POST", ["v1", "device", "enroll"]) => self.enroll(&mut account, request),
            (method, ["v1", "device", "enrollments", id, step @ ..]) => {
                self.enrollment(&mut account, request, id, (method, step))
            }
            ("POST", ["v1", "device", "removals", "self", "challenge"]) => {
                self.self_removal_challenge(&mut account, request)
            }
            ("POST", ["v1", "device", "removals", "self"]) => {
                self.self_revoke(&mut account, request)
            }
            ("PUT", ["v1", "device", "capabilities"]) => {
                let Some(member) = account.by_token(request.bearer()) else {
                    return refusal(401, "auth_failed");
                };
                let Ok(capabilities) =
                    serde_json::from_value(request.json()["capabilities"].clone())
                else {
                    return refusal(400, "bad_request");
                };
                member.row.capabilities = capabilities;
                let key = member.row.x25519_pubkey_hex.clone();
                self.announce(&mut account, &key, RegistryChange::Updated);
                (200, json!({"ok": true}))
            }
            ("GET", ["v1", "push", "device", target]) => {
                if account.by_token(request.bearer()).is_none() {
                    return refusal(401, "auth_failed");
                }
                let target = account
                    .members
                    .iter()
                    .find(|member| member.row.x25519_pubkey_hex == *target);
                let state = match target {
                    None => "no_device",
                    Some(member) if member.has_push_seal => "no_route",
                    Some(_) => "needs_reenrollment",
                };
                (200, json!({ "state": state }))
            }
            _ => refusal(404, "not_found"),
        }
    }

    fn enroll_challenge(&self, account: &mut Account, request: &HttpRequest) -> (u16, Value) {
        if request.bearer() != Some(ACCOUNT_TOKEN) {
            return refusal(401, "auth_failed");
        }
        let Ok(device) = parse_enroll_challenge_request(&request.body) else {
            return refusal(400, "bad_request");
        };
        let server = DeviceKeypair::generate().unwrap();
        let body = challenge_body(account.id(), &server);
        let reply = serde_json::to_value(&body).unwrap();
        account.enroll_challenges.insert(
            body.challenge_id.clone(),
            EnrollChallenge {
                server,
                body,
                request: device,
                names_capabilities: request.json().get("capabilities").is_some(),
            },
        );
        (200, reply)
    }

    fn enroll(&self, account: &mut Account, request: &HttpRequest) -> (u16, Value) {
        let Ok(proof) = parse_enroll_request(&request.body) else {
            return refusal(400, "bad_request");
        };
        let challenge = account.enroll_challenges.remove(&proof.challenge_id);
        let (Some(challenge), Some(ACCOUNT_TOKEN)) = (challenge, request.bearer()) else {
            return refusal(401, "auth_failed");
        };
        let (device, body) = (challenge.request, challenge.body);
        let context = EnrollPopContext {
            domain: "rdv-v1/enroll".into(),
            account_id: ACCOUNT.into(),
            challenge_id: body.challenge_id,
            nonce: body.nonce,
            server_eph_x25519_pubkey: body.server_eph_x25519_pubkey,
            x25519_pubkey_hex: device.x25519_pubkey_hex.clone(),
            ed25519_pubkey_hex: device.ed25519_pubkey_hex.clone(),
            device_name: device.device_name.clone(),
            platform: device.platform.clone(),
            push_seal_pubkey_hex: device.push_seal_pubkey_hex.clone(),
            capabilities: challenge
                .names_capabilities
                .then(|| device.capabilities.clone()),
        };
        let keys = (
            device.x25519_pubkey_hex.as_str(),
            device.ed25519_pubkey_hex.as_str(),
        );
        if !proves(
            &context,
            &challenge.server,
            keys,
            &proof.ed25519_sig_hex,
            &proof.x25519_proof_hex,
        ) {
            self.note("a device's proofs for its enrollment are wrong".into());
            return refusal(401, "auth_failed");
        }
        let member = NewMember {
            x25519: device.x25519_pubkey_hex,
            ed25519: device.ed25519_pubkey_hex,
            name: device.device_name,
            platform: device.platform,
            capabilities: device.capabilities,
            push_seal: device.push_seal_pubkey_hex,
        };
        let enrollment_id = account.id();
        (200, self.admit(account, member, enrollment_id))
    }

    /// The routes of the registered computer's Connected Devices half: its
    /// status, and the two steps that collect its sign-in.
    fn enrollment(
        &self,
        account: &mut Account,
        request: &HttpRequest,
        id: &str,
        step: (&str, &[&str]),
    ) -> (u16, Value) {
        let challenge_id = account.id();
        let Some(pair) = account.pairs.get_mut(id) else {
            return refusal(404, "enrollment_not_found");
        };
        if request.bearer() != Some(pair.token.as_str()) {
            return refusal(401, "auth_failed");
        }
        match step {
            ("GET", []) => (200, json!({"enrollment": pair.view, "retry_after_s": 5})),
            ("POST", ["proof", "challenge"]) if request.json()["purpose"] == "collect" => {
                let (nonce, expires) = (nonce_text(), (now_ms() + 300_000).to_string());
                let fingerprint = pair.view["fingerprint"].as_str().unwrap();
                let line = Possession {
                    account: ACCOUNT.parse().unwrap(),
                    lifecycle_generation: "1".parse().unwrap(),
                    enrollment_id: id.parse().unwrap(),
                    enrollment_version: "1".parse().unwrap(),
                    target_approval_generation: "1".parse().unwrap(),
                    owner_generation: "1".parse().unwrap(),
                    target_approval_fingerprint: fingerprint.parse().unwrap(),
                    challenge: Challenge {
                        id: challenge_id.parse().unwrap(),
                        nonce: nonce.parse().unwrap(),
                        expires_at_ms: expires.parse().unwrap(),
                    },
                }
                .build(PossessionPurpose::Collect);
                let reply = json!({
                    "purpose": "collect",
                    "challenge_id": challenge_id,
                    "nonce": nonce,
                    "expires_at_ms": expires,
                    "account": ACCOUNT,
                    "lifecycle_generation": "1",
                    "enrollment_id": id,
                    "enrollment_version": "1",
                    "target_approval_generation": "1",
                    "owner_generation": "1",
                    "target_roster": "pair",
                    "target_device_id": pair.member.x25519,
                    "target_approval_fingerprint": fingerprint,
                    "ed25519_pubkey_hex": pair.member.ed25519,
                    "x25519_pubkey_hex": pair.member.x25519,
                    "machine": pair.view["machine"],
                    "transcript": line.as_str(),
                });
                pair.collecting.insert(challenge_id, line);
                (200, reply)
            }
            ("POST", ["collect"]) => {
                let body = request.json();
                let text = |member: &str| body[member].as_str().unwrap_or_default();
                let Some(line) = pair.collecting.remove(text("challenge_id")) else {
                    return refusal(409, "challenge_spent");
                };
                if !signed_line(&line, &pair.member.ed25519, text("ed25519_sig_hex")) {
                    self.note("the signature that collects the sign-in is wrong".into());
                    return refusal(401, "signature_invalid");
                }
                if let Some(collected) = &pair.collected {
                    return (200, collected.clone());
                }
                let member = pair.member.clone();
                let reply = self.admit(account, member, id.to_owned());
                if let Some(pair) = account.pairs.get_mut(id) {
                    pair.collected = Some(reply.clone());
                    pair.view["installation_acknowledged"] = json!(true);
                }
                (200, reply)
            }
            _ => refusal(404, "not_found"),
        }
    }

    /// The control connection of one device (rdv-wire §4).
    // The handshake callback must use tungstenite's HTTP error type.
    #[allow(clippy::result_large_err)]
    async fn control(self: Arc<Self>, stream: TcpStream) -> Result<(), String> {
        let mut token = None;
        let accepted = accept_hdr_async(stream, |request: &Request, mut response: Response| {
            let bearer = request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
            if self.account().by_token(bearer).is_none() {
                return Err(HttpResponse::builder()
                    .status(401)
                    .body(Some(
                        r#"{"error":"auth_failed","message":"unknown"}"#.into(),
                    ))
                    .unwrap());
            }
            token = bearer.map(str::to_owned);
            response
                .headers_mut()
                .insert("sec-websocket-protocol", "rdv-v1".parse().unwrap());
            if self.account().adds.offered() {
                response
                    .headers_mut()
                    .insert("ck-account-features", "add-computer".parse().unwrap());
            }
            Ok(response)
        })
        .await;
        let mut socket =
            accepted.map_err(|error| format!("a control connection failed to open: {error}"))?;

        let server = DeviceKeypair::generate().unwrap();
        let challenge = challenge_body(self.account().id(), &server);
        let mut greeting = serde_json::to_value(&challenge).unwrap();
        greeting["type"] = json!("hello_challenge");
        socket
            .send(Message::Text(canonical_json(&greeting).unwrap().into()))
            .await
            .map_err(|error| format!("couldn't greet a device: {error}"))?;
        let hello = match socket.next().await {
            Some(Ok(Message::Text(text))) => parse_client_message(text.as_bytes()),
            other => return Err(format!("a device didn't answer the greeting: {other:?}")),
        };
        let Ok(ClientMessage::Hello(hello)) = hello else {
            return Err(format!("a device answered with something else: {hello:?}"));
        };
        let (outgoing, mut frames) = mpsc::unbounded_channel();
        let (key, session, held) = {
            let mut account = self.account();
            let session = account.id();
            let Some(member) = account.by_token(token.as_deref()) else {
                return Err("a device left while it connected".into());
            };
            let context = HelloPopContext {
                domain: "rdv-v1/hello".into(),
                account_id: ACCOUNT.into(),
                token_id: member.token_id.clone(),
                token_version: "1".into(),
                challenge_id: challenge.challenge_id,
                nonce: challenge.nonce,
                server_eph_x25519_pubkey: challenge.server_eph_x25519_pubkey,
                x25519_pubkey_hex: member.row.x25519_pubkey_hex.clone(),
            };
            let keys = (
                member.row.x25519_pubkey_hex.as_str(),
                member.row.ed25519_pubkey_hex.as_str(),
            );
            if !proves(
                &context,
                &server,
                keys,
                &hello.ed25519_sig_hex,
                &hello.x25519_proof_hex,
            ) {
                return Err(format!("{}: the hello's proofs are wrong", member.row.name));
            }
            // An older connection of the same device ends with its sender.
            member.session = Some(Session {
                id: session.clone(),
                outgoing,
            });
            member.row.online = true;
            let key = member.row.x25519_pubkey_hex.clone();
            self.note(format!("{} is connected", member.row.name));
            self.greet(&mut account, &key);
            let held = account
                .held_registry
                .as_ref()
                .filter(|(target, _)| target == &key)
                .map(|(_, held)| held.clone());
            (key, session, held)
        };
        // The snapshot is first in the queue. Hold retries too: a device can
        // time out waiting for it and reconnect before the test lets it through.
        if let Some(mut held) = held {
            let _ = held.wait_for(|released| *released).await;
        }
        let ended: String = loop {
            tokio::select! {
                frame = frames.recv() => {
                    let Some(frame) = frame else { break "a newer connection took over".into() };
                    if let Err(error) = socket.send(Message::Text(frame.into())).await {
                        break format!("couldn't send: {error}");
                    }
                }
                message = socket.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        match parse_client_message(text.as_bytes()) {
                            Ok(message) => self.receive(&key, message),
                            Err(error) => break format!("sent an unreadable message: {error}"),
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break "closed".into(),
                    // Tungstenite answers pings itself.
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break format!("broke: {error}"),
                }
            }
        };
        let mut account = self.account();
        let current = account.members.iter_mut().find(|member| {
            member
                .session
                .as_ref()
                .is_some_and(|open| open.id == session)
        });
        if let Some(member) = current {
            member.session = None;
            member.row.online = false;
            member.row.last_seen_ms = now_ms().into();
            self.announce(&mut account, &key, RegistryChange::Offline);
        }
        Err(format!("the connection of {} ended: {ended}", &key[..8]))
    }

    /// The first frames of a new connection: the whole list, then what the device
    /// hasn't acknowledged yet.
    fn greet(&self, account: &mut Account, key: &str) {
        let devices: Vec<_> = account
            .members
            .iter()
            .map(|member| member.row.clone())
            .collect();
        for member in &mut account.members {
            if member.row.x25519_pubkey_hex != key {
                continue;
            }
            let devices = devices.clone();
            self.send(member, |server_seq| {
                SignedPayload::RegistrySnapshot(RegistrySnapshot {
                    server_seq,
                    devices,
                })
            });
            for index in 0..member.joins.len() {
                if !member.joins[index].acknowledged {
                    self.send_join(member, index);
                }
            }
            account.adds.greet(self, member);
            let now = now_ms();
            for ((target, nonce), offer) in &account.offers {
                if target == key && offer.expires > now {
                    self.send_offer(member, nonce, offer);
                }
            }
        }
        self.announce(account, key, RegistryChange::Online);
    }

    fn receive(&self, key: &str, message: ClientMessage) {
        let mut account = self.account();
        let does_signaling = account.adds.offered();
        let observed = account.observed_listeners.get(key).cloned();
        let Some(member) = account
            .members
            .iter_mut()
            .find(|member| member.row.x25519_pubkey_hex == key)
        else {
            return;
        };
        match message {
            ClientMessage::CandidateUpdate(update) => {
                member.generation += 1;
                member.row.candidates = candidates(&update, member.generation);
                if let Some(address) = observed {
                    member
                        .row
                        .candidates
                        .push(observed_candidate(&address, member.generation));
                }
                self.announce(&mut account, key, RegistryChange::Updated);
            }
            ClientMessage::DeviceJoinedAck(ack) => {
                for join in &mut member.joins {
                    join.acknowledged |= join.event_id == ack.join_event_id;
                }
                self.send(member, |server_seq| {
                    SignedPayload::DeviceJoinedReceipt(DeviceJoinedReceipt {
                        server_seq,
                        join_event_id: ack.join_event_id,
                    })
                });
            }
            ClientMessage::RelayOpen(open) => {
                self.refuse(member, "relay_open", &open.seq, "target_offline");
            }
            ClientMessage::ConnectRequest(request) => {
                if does_signaling {
                    self.connect_request(&mut account, key, request);
                } else {
                    self.refuse(member, "connect_request", &request.seq, "target_offline");
                }
            }
            ClientMessage::ConnectAccept(accept) => {
                self.connect_accept(&mut account, key, accept);
            }
            ClientMessage::ComputerAddedAck(ack) => {
                account.adds.acknowledge(key, &ack);
            }
            other => self.note(format!(
                "{} sent a message that the stand-in ignores: {other:?}",
                member.row.name
            )),
        }
    }

    fn connect_request(&self, account: &mut Account, from: &str, request: ConnectRequest) {
        let Some(sender) = account
            .members
            .iter()
            .position(|member| member.row.x25519_pubkey_hex == from)
        else {
            return;
        };
        if from >= request.to.as_str() {
            self.refuse(
                &mut account.members[sender],
                "connect_request",
                &request.seq,
                "not_initiator",
            );
            return;
        }
        let Some(target) = account
            .members
            .iter()
            .position(|member| member.row.x25519_pubkey_hex == request.to)
        else {
            self.refuse(
                &mut account.members[sender],
                "connect_request",
                &request.seq,
                "target_offline",
            );
            return;
        };
        let row = &account.members[sender].row;
        let now = now_ms();
        let offer = PendingOffer {
            from: from.to_owned(),
            candidates: row.candidates.clone(),
            snapshot_hash: hex::encode(
                canonical_payload_digest(&serde_json::to_value(row).unwrap()).unwrap(),
            ),
            issued: now,
            expires: now + 30_000,
        };
        self.note(format!(
            "{} offered {} candidates to {}",
            row.name,
            offer.candidates.len(),
            account.members[target].row.name
        ));
        account.offers.retain(|_, prior| prior.expires > now);
        self.send_offer(&mut account.members[target], &request.offer_nonce, &offer);
        account
            .offers
            .insert((request.to, request.offer_nonce), offer);
    }

    fn send_offer(&self, member: &mut Member, nonce: &str, offer: &PendingOffer) {
        self.send(member, |server_seq| {
            SignedPayload::ConnectOffer(ConnectOffer {
                server_seq,
                from: offer.from.clone(),
                candidates: offer.candidates.clone(),
                offer_nonce: nonce.to_owned(),
                snapshot_hash: offer.snapshot_hash.clone(),
                issued_at_ms: offer.issued.into(),
                expires_at_ms: offer.expires.into(),
            })
        });
    }

    fn connect_accept(&self, account: &mut Account, from: &str, accept: ConnectAccept) {
        let now = now_ms();
        let Some(member) = account
            .members
            .iter_mut()
            .find(|member| member.row.x25519_pubkey_hex == from)
        else {
            return;
        };
        let Some(offer) = account
            .offers
            .remove(&(from.to_owned(), accept.offer_nonce.clone()))
            .filter(|offer| offer.expires > now)
        else {
            self.refuse(member, "connect_accept", &accept.seq, "offer_expired");
            return;
        };
        if !accept
            .candidates
            .iter()
            .all(|candidate| member.row.candidates.contains(candidate))
        {
            self.refuse(member, "connect_accept", &accept.seq, "invalid_candidates");
            return;
        }
        self.note(format!(
            "{} accepted an offer with {} candidates",
            member.row.name,
            accept.candidates.len()
        ));
        if let Some(initiator) = account
            .members
            .iter_mut()
            .find(|member| member.row.x25519_pubkey_hex == offer.from)
        {
            self.send(initiator, |server_seq| {
                SignedPayload::ConnectAccepted(ConnectAccepted {
                    server_seq,
                    from: from.to_owned(),
                    candidates: accept.candidates,
                    offer_nonce: accept.offer_nonce,
                    issued_at_ms: now.into(),
                })
            });
        }
    }

    fn refuse(&self, member: &mut Member, of_type: &str, of_seq: &DecimalString, code: &str) {
        self.note(format!("{}: refused {of_type} ({code})", member.row.name));
        let Some(session) = &member.session else {
            return;
        };
        member.sent += 1;
        let frame = json!({
            "type": "refusal",
            "server_seq": member.sent.to_string(),
            "of_type": of_type,
            "of_seq": of_seq.as_str(),
            "code": code,
            "message": code,
        });
        let _ = session.outgoing.send(canonical_json(&frame).unwrap());
    }
}

fn observed_candidate(address: &str, generation: u64) -> Candidate {
    let now = now_ms();
    Candidate {
        kind: CandidateKind::Public,
        provenance: CandidateProvenance::Observed,
        addr: Some(address.to_owned()),
        generation: generation.into(),
        observed_at_ms: now.into(),
        expires_at_ms: (now + DAY_MS).into(),
    }
}

/// The addresses of a device as the service lists them. The service would add
/// its relay here.
fn candidates(update: &CandidateUpdate, generation: u64) -> Vec<Candidate> {
    let now = now_ms();
    let lan = update.lan_candidates.iter().map(|it| &it.addr);
    let public = update.public_candidates.iter().map(|it| &it.addr);
    lan.map(|addr| (CandidateKind::Lan, addr))
        .chain(public.map(|addr| (CandidateKind::Public, addr)))
        .map(|(kind, addr)| Candidate {
            kind,
            provenance: CandidateProvenance::SelfReported,
            addr: Some(addr.clone()),
            generation: generation.into(),
            observed_at_ms: now.into(),
            expires_at_ms: (now + DAY_MS).into(),
        })
        .collect()
}
