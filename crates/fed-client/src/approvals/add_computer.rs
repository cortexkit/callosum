//! The approving computer's calls to the add service, one attempt at a time.
//!
//! The host owns the exchange, the person's decision, durable state, and any retry. Exchange
//! messages are opaque here; resend the same bytes rather than running the exchange again.
//! Use [`super::removal_other::RemovalClient::supports`] with `AccountFeature::AddComputer`
//! to check availability on the device record.

use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::{
    identity::CloudSigner,
    profile::RendezvousConfig,
    rdv::device_approval::{
        AddComputerAction as Action, AddComputerTranscript, Challenge, Decimal, Error, Hex32,
        PairApprovalFingerprint, PairMetadata, PositiveDecimal, Transcript, Ulid, X25519PublicKey,
    },
    time::http_date_ms,
};
use reqwest::{header, Client, Method, RequestBuilder};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    http::{read_json, single_attempt_client},
    ApprovalError,
};
use crate::{capabilities::device_route_url, control::wire::decode_device_token_claims};

pub use fed_core::rdv::device_approval::AddComputerNetwork as DecisionNetwork;

mod wire;
use wire::{decode, ActionChallenge, AddResult, Adds, RefusalBody, WireRead};
pub use wire::{
    AddState, AddView, ApprovedBy, Message, Network, Platform, Read, RequestState, Taken,
};

const PATH: &str = "/v1/device/adds";
const SMALL_MESSAGE: usize = 4096;
const LARGE_MESSAGE: usize = 32768;
const MAX_WAIT_S: u8 = 25;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Invalid local arguments or a failure to build or connect before sending.
    NotSent,
    /// There is no complete reply; the service may have done it anyway.
    Transport,
    InvalidReply,
    UpdateRequired,
    Refused(Refusal),
    ChallengeExpired,
    DeviceKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub retry_after: Option<Duration>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RefusalKind {
    /// The service does not offer add-computer to this account.
    NotOffered,
    AddNotFound,
    BadRequest,
    InvalidRequest,
    AuthFailed,
    DeviceTokenExpired,
    Revoked,
    ApproverRemoved,
    AccountDeleted,
    AccountNotActive,
    DeviceApprovalRequired,
    CompanionNotAllowed,
    AddConflict,
    EnrollLimit,
    KeyLimit,
    AccountDeletionPending,
    NetworkDiffers,
    EnrolledElsewhere,
    EnrollConflict,
    KeyRetired,
    RateLimited,
    AddLimit,
    ChallengeLimit,
    ApprovalUnavailable,
    AddBusy,
    PayloadTooLarge,
    SignatureInvalid,
    ChallengeExpired,
    ChallengeSpent,
    ApproverChanged,
    SequenceExhausted,
    ActivationPending,
    EnrollmentNotFound,
    EnrollmentCancelled,
    EnrollmentAlreadyActive,
    EnrollmentConflict,
    Unknown(String),
}

/// Keeps the headers even when a refusal arrives or the body cannot be read.
#[derive(Debug)]
#[must_use]
pub struct Reply<T> {
    pub status: Option<u16>,
    pub headers: header::HeaderMap,
    pub result: Result<T, Failure>,
}

impl<T> Reply<T> {
    /// Time on the service's answer, not the time at which it was received.
    pub fn date_ms(&self) -> Option<u64> {
        http_date_ms(self.headers.get(header::DATE)?.to_str().ok()?)
    }

    fn no_reply() -> Self {
        Self {
            status: None,
            headers: header::HeaderMap::new(),
            result: Err(Failure::NotSent),
        }
    }

    fn and_then<U>(self, read: impl FnOnce(T) -> Result<U, Failure>) -> Reply<U> {
        Reply {
            status: self.status,
            headers: self.headers,
            result: self.result.and_then(read),
        }
    }
}

/// The computer's account and device identity, from the host's own state.
pub struct Approver<'a> {
    pub account: &'a str,
    pub device_id: &'a str,
}

/// The computer description from the authenticated exchange, and the decision about its network.
#[derive(Serialize)]
pub struct Target<'a> {
    pub network: DecisionNetwork,
    pub name: &'a str,
    pub platform: Platform,
    pub x25519_pubkey_hex: &'a str,
    pub ed25519_pubkey_hex: &'a str,
    pub machine_ed25519_pubkey_hex: &'a str,
}

/// The values bound to this exchange. Keep the exact bytes of `m0`, the new computer's opening
/// message returned by [`AddClient::take`].
pub struct ApprovalContext<'a> {
    pub request_id: &'a str,
    pub m0: &'a [u8],
    pub target: Target<'a>,
}

/// The reviewed add to cancel. A different computer can cancel from the listed view alone;
/// the original approver can also supply the hashes it retained from its exchange.
pub struct CancellationContext<'a> {
    pub add: &'a AddView,
    pub m0_sha256: Option<&'a str>,
    pub target_approval_fingerprint: Option<&'a str>,
}

/// Use only after the host validates `m4`, the new computer's receipt for this request, and
/// confirms `stored: true` (the approval was stored durably). This client cannot verify the
/// receipt. Keep these fields so a retry sends the same bytes without signing again.
pub struct ApproveAfterReceipt<'a> {
    pub request_id: &'a str,
    pub challenge_id: &'a str,
    pub signature_hex: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAction<'a> {
    challenge_id: &'a str,
    signature: &'a str,
}

impl SignedAction<'_> {
    fn is_valid(&self) -> bool {
        valid_id(self.challenge_id)
            && self.signature.len() == 128
            && self
                .signature
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

impl ApproveAfterReceipt<'_> {
    /// Encode the request once, so the daemon can persist exactly what it will send.
    pub fn body(&self) -> Result<Vec<u8>, Failure> {
        let body = SignedAction {
            challenge_id: self.challenge_id,
            signature: self.signature_hex,
        };
        if !valid_id(self.request_id) || !body.is_valid() {
            return Err(Failure::NotSent);
        }
        serde_json::to_vec(&body).map_err(|_| Failure::NotSent)
    }
}

/// A checked challenge is the only input to this module's signing operation.
#[derive(Debug)]
pub struct CheckedChallenge {
    id: String,
    expires_at_ms: u64,
    line: Transcript,
}

impl CheckedChallenge {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// For an approval, call only after the person agreed and the new computer's authenticated
    /// receipt (`m4`) confirmed durable storage.
    /// Supply the current time, even if the challenge was already checked when it arrived.
    pub fn sign(&self, now_ms: u64, signer: &dyn CloudSigner) -> Result<String, Failure> {
        if self.expires_at_ms <= now_ms {
            return Err(Failure::ChallengeExpired);
        }
        super::sign_with_device(signer, &self.line).map_err(|_| Failure::DeviceKey)
    }
}

#[derive(Clone)]
pub struct AddClient {
    client: Client,
    control_url: String,
}

/// A short-lived bearer authorization, kept out of debug output.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompanionAuthorization {
    pub companion_authorization: String,
    pub expires_at_ms: String,
}

impl AddClient {
    pub fn new(config: &RendezvousConfig) -> Result<Self, ApprovalError> {
        device_route_url(&config.control_url, PATH).ok_or(ApprovalError::InvalidControlUrl)?;
        Ok(Self {
            client: single_attempt_client()?,
            control_url: config.control_url.clone(),
        })
    }

    pub async fn companion(
        &self,
        bearer: &str,
        device_key: [u8; 32],
        ed25519_key: [u8; 32],
        platform: Platform,
    ) -> Reply<CompanionAuthorization> {
        #[derive(Serialize)]
        struct Body {
            x25519_pubkey_hex: String,
            ed25519_pubkey_hex: String,
            platform: Platform,
        }
        self.json::<CompanionAuthorization>(
            self.request(Method::POST, "/v1/device/companion", bearer)
                .json(&Body {
                    x25519_pubkey_hex: hex::encode(device_key),
                    ed25519_pubkey_hex: hex::encode(ed25519_key),
                    platform,
                }),
        )
        .await
        .and_then(|authorization| {
            if authorization
                .companion_authorization
                .starts_with("ck-companion-v1.")
                && authorization.companion_authorization.len() > "ck-companion-v1.".len()
                && wire::decimal(&authorization.expires_at_ms).is_some_and(|time| time != 0)
            {
                Ok(authorization)
            } else {
                Err(Failure::InvalidReply)
            }
        })
    }

    pub async fn take(&self, bearer: &str, find: &str) -> Reply<Taken> {
        #[derive(Serialize)]
        struct Find<'a> {
            find: &'a str,
        }

        if find.len() != 4 || !find.bytes().all(|b| b.is_ascii_digit()) {
            return Reply::no_reply();
        }
        let request = self
            .request(Method::POST, &format!("{PATH}/take"), bearer)
            .json(&Find { find });
        self.json(request).await
    }

    /// Send the approver's exchange confirmation (`m1`) or decision (`m3`) as opaque bytes.
    pub async fn send_message(
        &self,
        bearer: &str,
        request_id: &str,
        n: u8,
        body: &[u8],
    ) -> Reply<()> {
        #[derive(Serialize)]
        struct Send {
            n: u8,
            body: String,
        }
        #[derive(Deserialize)]
        struct Ack {
            n: u8,
        }

        let max = match n {
            1 => SMALL_MESSAGE,
            3 => LARGE_MESSAGE,
            _ => return Reply::no_reply(),
        };
        if !valid_id(request_id) || body.is_empty() || body.len() > max {
            return Reply::no_reply();
        }
        let request = self
            .request(
                Method::POST,
                &format!("{PATH}/{request_id}/messages"),
                bearer,
            )
            .json(&Send {
                n,
                body: URL_SAFE_NO_PAD.encode(body),
            });
        self.json(request)
            .await
            .and_then(|ack: Ack| (ack.n == n).then_some(()).ok_or(Failure::InvalidReply))
    }

    /// Read the new computer's description (`m2`) and receipt (`m4`) after the given message
    /// number. Keep only one read open per request.
    /// Without a cursor, the service uses its default; `wait_s` is 0 through 25 seconds.
    pub async fn read(
        &self,
        bearer: &str,
        request_id: &str,
        after: Option<u8>,
        wait_s: u8,
    ) -> Reply<Read> {
        if !valid_id(request_id) || after.is_some_and(|n| n > 4) || wait_s > MAX_WAIT_S {
            return Reply::no_reply();
        }
        let mut request = self.request(Method::GET, &format!("{PATH}/{request_id}"), bearer);
        if let Some(after) = after {
            request = request.query(&[("after", after)]);
        }
        if wait_s > 0 {
            request = request.query(&[("wait_s", wait_s)]);
        }
        request = request.timeout(Duration::from_secs(u64::from(wait_s) + 30));
        self.json(request)
            .await
            .and_then(|reply: WireRead| reply.checked(request_id, after))
    }

    pub async fn decline(&self, bearer: &str, request_id: &str) -> Reply<()> {
        if !valid_id(request_id) {
            return Reply::no_reply();
        }
        let request = self.request(
            Method::POST,
            &format!("{PATH}/{request_id}/decline"),
            bearer,
        );
        self.send(request, 204, |_| Ok(())).await
    }

    /// Read the account's adds from the last seven days, newest first.
    pub async fn list(&self, bearer: &str) -> Reply<Vec<AddView>> {
        let request = self.request(Method::GET, PATH, bearer);
        self.json(request).await.and_then(|reply: Adds| {
            let account = token_account(bearer)?;
            if reply
                .adds
                .iter()
                .all(|add| add.account == account && add.is_valid())
            {
                Ok(reply.adds)
            } else {
                Err(Failure::InvalidReply)
            }
        })
    }

    /// Ask for an approval challenge and compare it with the local exchange and approver.
    pub async fn approval_challenge(
        &self,
        bearer: &str,
        approver: &Approver<'_>,
        context: &ApprovalContext<'_>,
        now_ms: u64,
    ) -> Reply<CheckedChallenge> {
        if context.m0.is_empty() || context.m0.len() > SMALL_MESSAGE {
            return Reply::no_reply();
        }
        self.approval_challenge_for_digest(
            bearer,
            approver,
            context.request_id,
            Sha256::digest(context.m0).into(),
            &context.target,
            now_ms,
        )
        .await
    }

    /// Renew a challenge after the checked receipt, without retaining any exchange messages.
    pub async fn approval_challenge_for_digest(
        &self,
        bearer: &str,
        approver: &Approver<'_>,
        request_id: &str,
        m0_sha256: [u8; 32],
        target: &Target<'_>,
        now_ms: u64,
    ) -> Reply<CheckedChallenge> {
        #[derive(Serialize)]
        struct Body<'a> {
            action: Action,
            #[serde(flatten)]
            target: &'a Target<'a>,
        }
        let fingerprint = (|| {
            Ok::<_, Error>(
                PairApprovalFingerprint::new(
                    target.machine_ed25519_pubkey_hex.parse()?,
                    target.x25519_pubkey_hex.parse()?,
                    target.ed25519_pubkey_hex.parse()?,
                )?
                .approval_fingerprint_hex(),
            )
        })();
        let Ok(fingerprint) = fingerprint else {
            return Reply::no_reply();
        };
        let m0_sha256 = hex::encode(m0_sha256);
        let expected = Expected {
            action: Action::Approve,
            approver,
            request_id,
            name: target.name,
            platform: target.platform,
            network: target.network,
            m0_sha256: Some(&m0_sha256),
            target_approval_fingerprint: Some(&fingerprint),
        };
        self.challenge(
            bearer,
            expected,
            &Body {
                action: Action::Approve,
                target,
            },
            now_ms,
        )
        .await
    }

    /// Ask for a cancellation challenge for the reviewed add, never for a new approval.
    pub async fn cancellation_challenge(
        &self,
        bearer: &str,
        approver: &Approver<'_>,
        context: &CancellationContext<'_>,
        now_ms: u64,
    ) -> Reply<CheckedChallenge> {
        #[derive(Serialize)]
        struct Body {
            action: Action,
        }

        let add = context.add;
        if add.account != approver.account
            || !add.is_valid()
            || !matches!(add.state, AddState::Waiting | AddState::Ready)
        {
            return Reply::no_reply();
        }
        let expected = Expected {
            action: Action::Cancel,
            approver,
            request_id: &add.request_id,
            name: &add.name,
            platform: add.platform,
            network: add.network,
            m0_sha256: context.m0_sha256,
            target_approval_fingerprint: context.target_approval_fingerprint,
        };
        self.challenge(
            bearer,
            expected,
            &Body {
                action: Action::Cancel,
            },
            now_ms,
        )
        .await
    }

    async fn challenge(
        &self,
        bearer: &str,
        expected: Expected<'_>,
        body: &impl Serialize,
        now_ms: u64,
    ) -> Reply<CheckedChallenge> {
        if !valid_id(expected.request_id) || expected.metadata().is_err() {
            return Reply::no_reply();
        }
        let request = self
            .request(
                Method::POST,
                &format!("{PATH}/{}/challenge", expected.request_id),
                bearer,
            )
            .json(body);
        self.json(request)
            .await
            .and_then(|challenge: ActionChallenge| expected.check(challenge, now_ms))
    }

    /// Submit the same signature on retry. A computer never sends a statement hash.
    pub async fn approve(&self, bearer: &str, proof: ApproveAfterReceipt<'_>) -> Reply<AddView> {
        let Ok(body) = proof.body() else {
            return Reply::no_reply();
        };
        self.approve_body(bearer, proof.request_id, &body).await
    }

    /// Send the exact bytes recorded after the new computer's durable receipt.
    pub async fn approve_body(
        &self,
        bearer: &str,
        request_id: &str,
        body: &[u8],
    ) -> Reply<AddView> {
        self.submit(bearer, request_id, "approve", body).await
    }

    pub async fn cancel(
        &self,
        bearer: &str,
        request_id: &str,
        challenge_id: &str,
        signature_hex: &str,
    ) -> Reply<AddView> {
        let Ok(body) = serde_json::to_vec(&SignedAction {
            challenge_id,
            signature: signature_hex,
        }) else {
            return Reply::no_reply();
        };
        self.submit(bearer, request_id, "cancel", &body).await
    }

    async fn submit(
        &self,
        bearer: &str,
        request_id: &str,
        action: &str,
        body: &[u8],
    ) -> Reply<AddView> {
        if !valid_id(request_id)
            || body.len() > 200
            || !serde_json::from_slice::<SignedAction<'_>>(body)
                .is_ok_and(|fields| fields.is_valid())
        {
            return Reply::no_reply();
        }
        let request = self
            .request(
                Method::POST,
                &format!("{PATH}/{request_id}/{action}"),
                bearer,
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        self.json(request).await.and_then(|reply: AddResult| {
            let add = reply.add;
            let claims = decode_device_token_claims(bearer).map_err(|_| Failure::InvalidReply)?;
            let matches_action = match action {
                "approve" => {
                    matches!(add.state, AddState::Waiting | AddState::Ready)
                        && add.approved_by.device_id == claims.x25519_pubkey_hex
                }
                _ => add.state == AddState::Cancelled,
            };
            if matches_action
                && add.request_id == request_id
                && add.account == claims.account_id
                && add.is_valid()
            {
                Ok(add)
            } else {
                Err(Failure::InvalidReply)
            }
        })
    }

    fn request(&self, method: Method, path: &str, bearer: &str) -> RequestBuilder {
        let url = device_route_url(&self.control_url, path).expect("validated control URL");
        self.client.request(method, url).bearer_auth(bearer)
    }

    async fn json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Reply<T> {
        self.send(request, 200, decode).await
    }

    async fn send<T>(
        &self,
        request: RequestBuilder,
        success: u16,
        accept: impl FnOnce(Value) -> Result<T, Failure>,
    ) -> Reply<T> {
        let Ok(request) = request.build() else {
            return Reply::no_reply();
        };
        let mut response = match self.client.execute(request).await {
            Ok(response) => response,
            Err(error) if error.is_connect() => return Reply::no_reply(),
            Err(_) => {
                return Reply {
                    status: None,
                    headers: header::HeaderMap::new(),
                    result: Err(Failure::Transport),
                }
            }
        };
        let status = response.status().as_u16();
        let headers = std::mem::take(response.headers_mut());
        let result = match status {
            426 => Err(Failure::UpdateRequired),
            204 if success == 204 => accept(Value::Null),
            _ => match read_json(&mut response).await {
                Ok(body) if status == success => accept(body),
                Ok(body) if (400..600).contains(&status) => {
                    Err(RefusalBody::read(status, body, &headers))
                }
                Err(ApprovalError::Transport) => Err(Failure::Transport),
                _ => Err(Failure::InvalidReply),
            },
        };
        Reply {
            status: Some(status),
            headers,
            result,
        }
    }
}

fn valid_id(id: &str) -> bool {
    id.parse::<Ulid>().is_ok()
}

fn token_account(bearer: &str) -> Result<String, Failure> {
    decode_device_token_claims(bearer)
        .map(|claims| claims.account_id)
        .map_err(|_| Failure::InvalidReply)
}

struct Expected<'a> {
    action: Action,
    approver: &'a Approver<'a>,
    request_id: &'a str,
    name: &'a str,
    platform: Platform,
    network: DecisionNetwork,
    m0_sha256: Option<&'a str>,
    target_approval_fingerprint: Option<&'a str>,
}

impl Expected<'_> {
    fn metadata(&self) -> Result<PairMetadata, Error> {
        PairMetadata::new(self.name, self.platform.as_str(), None, Vec::new())
    }

    fn check(&self, wire: ActionChallenge, now_ms: u64) -> Result<CheckedChallenge, Failure> {
        if wire.action != self.action
            || wire.account != self.approver.account
            || wire.request_id != self.request_id
            || wire.name != self.name
            || wire.platform != self.platform
            || wire.network != self.network
            || wire.wait_ms != self.network.wait_ms().to_string()
            || wire.approver_device_id != self.approver.device_id
            || wire.actor_key_id != "-"
        {
            return Err(Failure::InvalidReply);
        }
        let expires_at_ms = wire::decimal(&wire.expires_at_ms).ok_or(Failure::InvalidReply)?;
        let line = self.build(&wire).map_err(|_| Failure::InvalidReply)?;
        if line.as_str() != wire.transcript {
            return Err(Failure::InvalidReply);
        }
        if expires_at_ms <= now_ms {
            return Err(Failure::ChallengeExpired);
        }
        Ok(CheckedChallenge {
            id: wire.challenge_id,
            expires_at_ms,
            line,
        })
    }

    fn build(&self, wire: &ActionChallenge) -> Result<Transcript, Error> {
        // A computer doesn't register an approval key and doesn't know these generations.
        // The service binds the signature to its own state by checking them on submission.
        Ok(AddComputerTranscript {
            action: self.action,
            account: self.approver.account.parse()?,
            lifecycle_generation: wire.lifecycle_generation.parse::<Decimal>()?,
            request_id: self.request_id.parse()?,
            m0_sha256: self.bound_hash(self.m0_sha256, &wire.m0_sha256)?,
            target_approval_fingerprint: self.bound_hash(
                self.target_approval_fingerprint,
                &wire.target_approval_fingerprint,
            )?,
            metadata_sha256: self.metadata()?.sha256_hex().parse()?,
            network: self.network,
            approver_device_id: self.approver.device_id.parse::<X25519PublicKey>()?,
            approver_generation: wire.approver_generation.parse::<PositiveDecimal>()?,
            challenge: Challenge {
                id: wire.challenge_id.parse()?,
                nonce: wire.nonce.parse()?,
                expires_at_ms: wire.expires_at_ms.parse()?,
            },
        }
        .build())
    }

    fn bound_hash(&self, known: Option<&str>, provided: &str) -> Result<Hex32, Error> {
        match known {
            Some(known) if known == provided => known.parse(),
            // A cancellation can only take access away, and another device may not have
            // seen the exchange. Approval always requires independently known hashes.
            None if self.action == Action::Cancel => provided.parse(),
            _ => Err(Error::Hex),
        }
    }
}
