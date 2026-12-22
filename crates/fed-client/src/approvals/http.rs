//! One request, one answer. Each route has its own list of refusals; a refusal from another
//! route's list is an unreadable answer, because its meaning here is unknown.

use std::time::Duration;

use fed_core::{profile::RendezvousConfig, time::http_date_ms};
use reqwest::{header, Client, RequestBuilder, Url};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

use super::{ApprovalError, Refusal};
use crate::{capabilities::device_route_url, renewal::TerminalReason};

const REQUEST_LIMIT: Duration = Duration::from_secs(30);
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
}

type Codes = &'static [(u16, &'static str)];

// These lists are the ones of docs/rdv-wire.md §3.6, "Refusals of each route". The three
// answers to a bad device token and `account_deleted` are read before them.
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

impl Route {
    fn refusals(self) -> &'static [Codes] {
        match self {
            Self::Devices | Self::Removals => &[EVERY_ROUTE],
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
        }
    }

    fn refusal(self, status: u16, body: &Value) -> ApprovalError {
        known_refusal(self, status, body).unwrap_or(ApprovalError::InvalidReply)
    }
}

fn known_refusal(route: Route, status: u16, body: &Value) -> Option<ApprovalError> {
    let body = body.as_object()?;
    let error = body.get("error")?.as_str()?;
    if let Some(message) = body.get("message") {
        // Only the check of the device token itself adds a text, before any approval code
        // runs. The text isn't kept.
        if !message.is_string() || !matches!((status, error), (401, "auth_failed" | "revoked")) {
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
    match (status, error) {
        (401, "device_token_expired") => return Some(ApprovalError::CredentialExpired),
        (401, "revoked") => return Some(ApprovalError::Terminal(TerminalReason::Revoked)),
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

pub(super) struct Reply<T> {
    pub(super) value: T,
    /// What the service's own clock read when it answered.
    pub(super) date_ms: Option<u64>,
}

pub(super) struct Http {
    client: Client,
    control_url: String,
}

impl Http {
    pub(super) fn new(config: &RendezvousConfig) -> Result<Self, ApprovalError> {
        let base =
            device_route_url(&config.control_url, "/").ok_or(ApprovalError::InvalidControlUrl)?;
        let mut builder = Client::builder()
            .timeout(REQUEST_LIMIT)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        if base.scheme() == "http" {
            // Without TLS the address is this machine's own; a proxy could carry the token
            // off it.
            builder = builder.no_proxy();
        }
        Ok(Self {
            client: builder.build().map_err(|_| ApprovalError::Transport)?,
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
        self.send(route, bearer, self.client.get(url)).await
    }

    pub(super) async fn post<T: DeserializeOwned>(
        &self,
        route: Route,
        bearer: &str,
        path: &str,
        body: &impl Serialize,
    ) -> Result<Reply<T>, ApprovalError> {
        let request = self.client.post(self.url(path)?).json(body);
        self.send(route, bearer, request).await
    }

    fn url(&self, path: &str) -> Result<Url, ApprovalError> {
        device_route_url(&self.control_url, path).ok_or(ApprovalError::InvalidControlUrl)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        route: Route,
        bearer: &str,
        request: RequestBuilder,
    ) -> Result<Reply<T>, ApprovalError> {
        let mut response = request
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|_| ApprovalError::Transport)?;
        let status = response.status().as_u16();
        let date_ms = response
            .headers()
            .get(header::DATE)
            .and_then(|value| http_date_ms(value.to_str().ok()?));
        let mut raw = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ApprovalError::Transport)?
        {
            if chunk.len() > MAX_REPLY_BYTES - raw.len() {
                return Err(ApprovalError::InvalidReply);
            }
            raw.extend_from_slice(&chunk);
        }
        let value = fed_core::strict_json::parse(&raw).map_err(|_| ApprovalError::InvalidReply)?;
        if status != 200 {
            return Err(route.refusal(status, &value));
        }
        Ok(Reply {
            value: serde_json::from_value(value).map_err(|_| ApprovalError::InvalidReply)?,
            date_ms,
        })
    }
}
