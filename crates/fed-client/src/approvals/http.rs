//! The requests and what their answers mean. Each route has its own list of refusals; a refusal
//! from another route's list is an unreadable answer, because its meaning here is unknown.
//!
//! A signed request whose answer is missing is sent once more, byte for byte. The service keeps
//! the answer of a used challenge and returns it to the same signature, also after the challenge
//! has expired, so the repeat can't count twice and needs no second prompt. A device's removal of
//! itself is the exception: the service returns its answer only until the challenge expires.

use std::time::Duration;

use fed_core::{profile::RendezvousConfig, time::http_date_ms};
use reqwest::{header, Client, Request, RequestBuilder, Url};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tokio::time::sleep;

use super::{ApprovalError, Refusal, RemovalChallenge, RemovalResult, RemovalView};
use crate::{
    capabilities::device_route_url, internet::http_client_builder, renewal::TerminalReason,
};

const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// How long a signed request waits for its first answer, how soon the repeat follows, and how
/// long that one waits, also when a dead connection never reports an error. Together that is
/// `REQUEST_LIMIT`. The repeat has a time of its own, because on Windows the clock goes on
/// during sleep: what is left since the first request would be nothing after a sleep.
const FIRST_ANSWER_LIMIT: Duration = Duration::from_secs(15);
const REPEAT_AFTER: Duration = Duration::from_secs(1);
const REPEAT_LIMIT: Duration = Duration::from_secs(14);
pub(super) const OTHER_REMOVAL_PATH: &str = "/v1/device/removals/other";
// Fifty cards of about 1.3 KiB, each with a name of up to 256 bytes that JSON may escape.
const MAX_REPLY_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Route {
    RegisterChallenge,
    Register,
    Devices,
    Removals,
    DeviceChallenge,
    ApproveDevice,
    CancelDevice,
    RemovalChallenge,
    AuthorizeRemoval,
    CancelRemoval,
    /// All links that wait.
    Links,
    /// One link, whatever became of it.
    LinkState,
    LinkChallenge,
    StopLink,
    OwnRemovalChallenge,
    OwnRemoval,
    OtherRemovalChallenge,
    OtherRemoval,
}

type Codes = &'static [(u16, &'static str)];

// These lists are the ones of docs/rdv-wire.md §3.6, "Refusals of each route". The three
// answers to a bad device token and `account_deleted` are read before them.
/// Every route that takes a device token.
const EVERY_ROUTE: Codes = &[
    (400, "invalid_request"),
    (401, "auth_failed"),
    (401, "approver_removed"),
    (403, "account_not_active"),
    (409, "approver_changed"),
    (429, "rate_limited"),
    (503, "approval_unavailable"),
];
const POST: Codes = &[(413, "payload_too_large")];
const CHALLENGE: Codes = &[(429, "challenge_limit")];
const SIGNED: Codes = &[
    (401, "signature_invalid"),
    (409, "challenge_expired"),
    (409, "challenge_spent"),
];
const REGISTER: Codes = &[(409, "phone_action_key_conflict")];
/// Challenges and answers for a card.
const CARD: Codes = &[(403, "device_approval_required")];
const ANSWER: Codes = &[(409, "sequence_exhausted")];
const DEVICE: Codes = &[
    (404, "enrollment_not_found"),
    (409, "enrollment_cancelled"),
    (409, "enrollment_already_active"),
];
const DEVICE_ANSWER: Codes = &[(409, "enrollment_conflict")];
/// The account has no room for another active device.
const APPROVE: Codes = &[(503, "activation_pending")];
const REMOVAL: Codes = &[(404, "removal_not_found"), (409, "removal_already_decided")];
const AUTHORIZE: Codes = &[(409, "removal_conflict")];
const REMOVAL_CHANGED: Codes = &[(409, "removal_changed")];
const OTHER_TARGET: Codes = &[
    (403, "action_key_required"),
    (403, "target_not_allowed"),
    (403, "step_up_required"),
    // The service doesn't offer this removal, or not any more.
    (404, "removal_not_found"),
    (404, "target_not_found"),
    (409, "removal_self"),
];
const LINK: Codes = &[(404, "merge_not_found"), (409, "merge_already_committed")];
/// Replaces `EVERY_ROUTE`: the service shows one link without checking who may answer it.
const LINK_STATE: Codes = &[
    (400, "invalid_request"),
    (401, "auth_failed"),
    (403, "account_not_active"),
    (404, "merge_not_found"),
    (429, "rate_limited"),
    (503, "approval_unavailable"),
];
// These two replace `EVERY_ROUTE`: without a device token, the service can't refuse one.
const OWN_REMOVAL_CHALLENGE: Codes = &[
    (400, "invalid_request"),
    (404, "removal_not_found"),
    (429, "rate_limited"),
    (503, "approval_unavailable"),
];
const OWN_REMOVAL: Codes = &[
    (400, "invalid_request"),
    (401, "approver_removed"),
    (403, "account_not_active"),
    (409, "approver_changed"),
    (429, "rate_limited"),
    (503, "approval_unavailable"),
];

impl Route {
    fn refusals(self) -> &'static [Codes] {
        match self {
            Self::Devices | Self::Removals | Self::Links => &[EVERY_ROUTE],
            Self::RegisterChallenge => &[EVERY_ROUTE, POST, CHALLENGE, REGISTER],
            Self::Register => &[EVERY_ROUTE, POST, SIGNED, REGISTER],
            Self::DeviceChallenge => &[EVERY_ROUTE, POST, CHALLENGE, CARD, DEVICE],
            Self::ApproveDevice => &[
                EVERY_ROUTE,
                POST,
                SIGNED,
                CARD,
                ANSWER,
                DEVICE,
                DEVICE_ANSWER,
                APPROVE,
            ],
            Self::CancelDevice => &[
                EVERY_ROUTE,
                POST,
                SIGNED,
                CARD,
                ANSWER,
                DEVICE,
                DEVICE_ANSWER,
            ],
            Self::RemovalChallenge => &[EVERY_ROUTE, POST, CHALLENGE, CARD, REMOVAL],
            Self::AuthorizeRemoval => {
                &[EVERY_ROUTE, POST, SIGNED, CARD, ANSWER, REMOVAL, AUTHORIZE]
            }
            Self::CancelRemoval => &[EVERY_ROUTE, POST, SIGNED, CARD, ANSWER, REMOVAL],
            Self::LinkState => &[LINK_STATE],
            Self::LinkChallenge => &[EVERY_ROUTE, POST, CHALLENGE, CARD, LINK],
            Self::StopLink => &[EVERY_ROUTE, POST, SIGNED, CARD, ANSWER, LINK],
            Self::OwnRemovalChallenge => &[OWN_REMOVAL_CHALLENGE, POST],
            Self::OwnRemoval => &[
                OWN_REMOVAL,
                POST,
                SIGNED,
                CARD,
                ANSWER,
                AUTHORIZE,
                REMOVAL_CHANGED,
            ],
            Self::OtherRemovalChallenge => &[EVERY_ROUTE, POST, CHALLENGE, CARD, OTHER_TARGET],
            Self::OtherRemoval => &[
                EVERY_ROUTE,
                POST,
                SIGNED,
                CARD,
                ANSWER,
                OTHER_TARGET,
                AUTHORIZE,
                REMOVAL_CHANGED,
            ],
        }
    }

    fn takes_a_token(self) -> bool {
        !matches!(self, Self::OwnRemovalChallenge | Self::OwnRemoval)
    }

    fn refusal(self, status: u16, body: &Value) -> ApprovalError {
        known_refusal(self, status, body).unwrap_or(ApprovalError::InvalidReply)
    }
}

pub(super) fn refusal_fields(status: u16, body: &Value) -> Option<(&str, Option<u64>)> {
    let body = body.as_object()?;
    let error = body.get("error")?.as_str()?;
    if let Some(message) = body.get("message") {
        // Any refusal may carry a text. It isn't kept: it could repeat a token.
        if !message.is_string() {
            return None;
        }
    }
    let retryable = matches!(status, 429 | 503);
    let retry_after_s = body.get("retry_after_s").and_then(Value::as_u64);
    let members =
        1 + usize::from(body.contains_key("message")) + usize::from(retry_after_s.is_some());
    if body.len() != members || retryable != retry_after_s.is_some() {
        return None;
    }
    Some((error, retry_after_s))
}

fn known_refusal(route: Route, status: u16, body: &Value) -> Option<ApprovalError> {
    let (error, retry_after_s) = refusal_fields(status, body)?;
    match (status, error) {
        // `revoked` also answers a token that was only replaced by a newer one.
        (401, "device_token_expired" | "revoked") if route.takes_a_token() => {
            return Some(ApprovalError::RenewToken)
        }
        (403, "account_deleted") => {
            return Some(ApprovalError::Terminal(TerminalReason::AccountDeleted))
        }
        _ => {}
    }
    let (_, code) = route
        .refusals()
        .iter()
        .flat_map(|codes| codes.iter())
        .find(|known| **known == (status, error))?;
    Some(ApprovalError::Refused(Refusal {
        code,
        status,
        retry_after_s,
    }))
}

/// How a signed request ended without a confirmation.
pub(super) enum SignedFailure {
    /// The signature changed nothing.
    NotCounted(ApprovalError),
    /// The service may have acted on it.
    MayHaveCounted(ApprovalError),
}

/// Whether the service may have acted on a signed request that got this answer. It answers
/// `approval_unavailable` also when its own later step fails after the decision was stored, and
/// `removal_conflict` only then.
fn is_no_usable_answer(error: &ApprovalError) -> bool {
    matches!(
        error,
        ApprovalError::Transport
            | ApprovalError::InvalidReply
            | ApprovalError::Refused(Refusal {
                code: "approval_unavailable" | "removal_conflict",
                ..
            })
    )
}

/// Whether this refusal of the repeat also tells that the first request didn't count. The
/// service gives these only after it looked for the stored answer of the challenge. Every other
/// one, such as `revoked` or `rate_limited`, may come from a check before that.
fn settles_the_first(route: Route, error: &ApprovalError) -> bool {
    let ApprovalError::Refused(refusal) = error else {
        return false;
    };
    match refusal.code {
        // The service returns the stored answer of a device's own removal only until the
        // challenge expires. After that it answers like this although the removal may count.
        "challenge_expired" | "challenge_spent" => route != Route::OwnRemoval,
        "signature_invalid"
        | "sequence_exhausted"
        | "enrollment_conflict"
        | "enrollment_cancelled"
        | "enrollment_already_active"
        | "activation_pending"
        | "removal_already_decided"
        | "merge_already_committed"
        | "phone_action_key_conflict" => true,
        _ => false,
    }
}

pub(super) struct Reply<T> {
    pub(super) value: T,
    /// What the service's own clock read when it answered.
    pub(super) date_ms: Option<u64>,
    /// Only carried out of the transport for a direct-removal challenge.
    pub(super) removal_headers: header::HeaderMap,
}

pub(super) struct Http {
    client: Client,
    control_url: String,
}

pub(super) fn single_attempt_client() -> Result<Client, ApprovalError> {
    http_client_builder()
        .timeout(REQUEST_LIMIT)
        .redirect(reqwest::redirect::Policy::none())
        // A caller that sends again needs a new connection, not a stream on the same
        // dead HTTP/2 connection.
        .http1_only()
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| ApprovalError::Transport)
}

impl Http {
    pub(super) fn new(config: &RendezvousConfig) -> Result<Self, ApprovalError> {
        device_route_url(&config.control_url, "/").ok_or(ApprovalError::InvalidControlUrl)?;
        Ok(Self {
            client: single_attempt_client()?,
            control_url: config.control_url.clone(),
        })
    }

    pub(super) async fn get<T: DeserializeOwned>(
        &self,
        route: Route,
        bearer: &str,
        path: &str,
        cursor: Option<&str>,
    ) -> Result<Reply<T>, ApprovalError> {
        let mut url = self.url(path)?;
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        let request = build(self.client.get(url), bearer)?;
        self.send(route, request).await
    }

    pub(super) async fn post<T: DeserializeOwned>(
        &self,
        route: Route,
        bearer: &str,
        path: &str,
        body: &impl Serialize,
    ) -> Result<Reply<T>, ApprovalError> {
        let request = build(self.client.post(self.url(path)?).json(body), bearer)?;
        self.send(route, request).await
    }

    /// Send a request that carries a signature, and the same request once more if no usable
    /// answer comes. `accept` returns `None` for an answer that isn't about what was signed.
    pub(super) async fn post_signed<T: DeserializeOwned, R>(
        &self,
        route: Route,
        bearer: &str,
        path: &str,
        body: &impl Serialize,
        accept: impl Fn(T) -> Option<R>,
    ) -> Result<R, SignedFailure> {
        let request = self
            .url(path)
            .and_then(|url| build(self.client.post(url).json(body), bearer))
            .map_err(SignedFailure::NotCounted)?;
        self.send_signed(route, request, |answer| {
            accept(answer?).ok_or(ApprovalError::InvalidReply)
        })
        .await
    }

    pub(super) async fn post_other_removal<T: DeserializeOwned, R>(
        &self,
        bearer: &str,
        body: &[u8],
        within_window: impl Fn() -> bool,
        accept: impl Fn(T) -> Result<R, ApprovalError>,
    ) -> Result<R, SignedFailure> {
        let request = self
            .other_removal_request(bearer, body)
            .map_err(SignedFailure::NotCounted)?;
        self.send_signed_within(Route::OtherRemoval, request, within_window, |answer| {
            accept(answer?)
        })
        .await
    }

    /// An app-requested retry sends the saved body once, without the automatic repeat used
    /// during confirmation.
    pub(super) async fn retry_other_removal<T: DeserializeOwned>(
        &self,
        bearer: &str,
        body: &[u8],
    ) -> Result<T, ApprovalError> {
        let request = self.other_removal_request(bearer, body)?;
        Ok(self.send(Route::OtherRemoval, request).await?.value)
    }

    fn other_removal_request(&self, bearer: &str, body: &[u8]) -> Result<Request, ApprovalError> {
        let url = self.url(OTHER_REMOVAL_PATH)?;
        build(json_bytes(self.client.post(url), body), bearer)
    }

    /// Ask for the challenge of this device's own removal. It takes no device token, so an
    /// expired one doesn't matter. The route is fixed here so that no other one can be called
    /// without a token by mistake.
    pub(super) async fn post_own_removal_challenge(
        &self,
        body: &impl Serialize,
    ) -> Result<Reply<RemovalChallenge>, ApprovalError> {
        let url = self.url("/v1/device/removals/self/challenge")?;
        let request = build_open(self.client.post(url).json(body))?;
        self.send(Route::OwnRemovalChallenge, request).await
    }

    /// Send this device's signed removal of itself, without a device token, and repeat it as
    /// [`Self::post_signed`] does. `accept` says whether a view is about the removal that was
    /// signed. `Ok` means that the service has stored the removal.
    pub(super) async fn post_own_removal(
        &self,
        body: &impl Serialize,
        accept: impl Fn(&RemovalView) -> bool,
    ) -> Result<(), SignedFailure> {
        let request = self
            .url("/v1/device/removals/self")
            .and_then(|url| build_open(self.client.post(url).json(body)))
            .map_err(SignedFailure::NotCounted)?;
        self.send_signed(Route::OwnRemoval, request, |answer| match answer {
            Ok(RemovalResult { removal }) if accept(&removal) => Ok(()),
            Ok(_) => Err(ApprovalError::InvalidReply),
            // The removal is stored and only a later step failed.
            Err(ApprovalError::Refused(refusal)) if refusal.code == "removal_conflict" => Ok(()),
            Err(error) => Err(error),
        })
        .await
    }

    async fn send_signed<T: DeserializeOwned, R>(
        &self,
        route: Route,
        request: Request,
        read: impl Fn(Result<T, ApprovalError>) -> Result<R, ApprovalError>,
    ) -> Result<R, SignedFailure> {
        self.send_signed_within(route, request, || true, read).await
    }

    /// `read` turns each of the at most two answers into the result, or into why there is none.
    async fn send_signed_within<T: DeserializeOwned, R>(
        &self,
        route: Route,
        request: Request,
        within_window: impl Fn() -> bool,
        read: impl Fn(Result<T, ApprovalError>) -> Result<R, ApprovalError>,
    ) -> Result<R, SignedFailure> {
        let read = &read;
        let attempt = |mut request: Request, limit| {
            *request.timeout_mut() = Some(limit);
            async move { read(self.send(route, request).await.map(|reply| reply.value)) }
        };
        // Only a streamed body can't be copied, and this one is a buffer.
        let same = request
            .try_clone()
            .ok_or(SignedFailure::NotCounted(ApprovalError::Transport))?;
        let first = match attempt(request, FIRST_ANSWER_LIMIT).await {
            Ok(confirmed) => return Ok(confirmed),
            Err(error) if is_no_usable_answer(&error) => error,
            Err(error) => return Err(SignedFailure::NotCounted(error)),
        };
        sleep(REPEAT_AFTER).await;
        if !within_window() {
            return Err(SignedFailure::MayHaveCounted(first));
        }
        // The service can return removal_conflict after storing a removal.
        // Neither then nor after a lost direct removal reply can a later
        // refusal prove that the first request changed nothing.
        let still_uncertain = matches!(&first, ApprovalError::Refused(refusal) if refusal.code == "removal_conflict")
            || route == Route::OtherRemoval;
        attempt(same, REPEAT_LIMIT).await.map_err(|error| {
            if settles_the_first(route, &error) && !still_uncertain {
                SignedFailure::NotCounted(error)
            } else {
                SignedFailure::MayHaveCounted(error)
            }
        })
    }

    fn url(&self, path: &str) -> Result<Url, ApprovalError> {
        device_route_url(&self.control_url, path).ok_or(ApprovalError::InvalidControlUrl)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        route: Route,
        request: Request,
    ) -> Result<Reply<T>, ApprovalError> {
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|_| ApprovalError::Transport)?;
        let status = response.status().as_u16();
        if status == 426 {
            return Err(ApprovalError::AppTooOld);
        }
        let date_ms = response
            .headers()
            .get(header::DATE)
            .and_then(|value| http_date_ms(value.to_str().ok()?));
        let value = read_json(&mut response).await?;
        if status != 200 {
            return Err(route.refusal(status, &value));
        }
        let removal_headers = match route {
            Route::OwnRemovalChallenge | Route::OtherRemovalChallenge => {
                std::mem::take(response.headers_mut())
            }
            _ => header::HeaderMap::new(),
        };
        Ok(Reply {
            value: serde_json::from_value(value).map_err(|_| ApprovalError::InvalidReply)?,
            date_ms,
            removal_headers,
        })
    }
}

pub(super) async fn read_json(response: &mut reqwest::Response) -> Result<Value, ApprovalError> {
    read_bounded_json(response, MAX_REPLY_BYTES).await
}

pub(super) async fn read_bounded_json(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Value, ApprovalError> {
    let mut raw = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ApprovalError::Transport)?
    {
        if chunk.len() > limit - raw.len() {
            return Err(ApprovalError::InvalidReply);
        }
        raw.extend_from_slice(&chunk);
    }
    fed_core::strict_json::parse(&raw).map_err(|_| ApprovalError::InvalidReply)
}

pub(super) fn json_bytes(request: RequestBuilder, body: &[u8]) -> RequestBuilder {
    request
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.to_vec())
}

fn build(request: RequestBuilder, bearer: &str) -> Result<Request, ApprovalError> {
    build_open(request.bearer_auth(bearer))
}

/// Without a device token. Only the two requests of a device's own removal go out like this.
fn build_open(request: RequestBuilder) -> Result<Request, ApprovalError> {
    request.build().map_err(|_| ApprovalError::Transport)
}
