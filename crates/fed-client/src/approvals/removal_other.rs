//! The transport exposes one answer per attempt. The host owns the durable schedule,
//! credential checks and renewal, including the decision to send the same bytes again.

use fed_core::{profile::RendezvousConfig, rdv::device_approval::Ulid, time::http_date_ms};
use reqwest::{header, Client, Method, RequestBuilder, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use super::{
    http::{json_bytes, read_json, refusal_fields, single_attempt_client, OTHER_REMOVAL_PATH},
    other_removal::CHALLENGE_PATH,
    removal::entries_from_headers,
    ApprovalError, EnrollmentView, LastApproverWarning, OtherRemovalResult, Refusal,
    RemovalChallenge, RemovalEntry, RemovalRoster, RemovalScope, Transcript,
};
use crate::capabilities::device_route_url;

mod browser;
pub mod computer_link;
pub use browser::{
    validate_proof, CheckedCompletion, CompletionChallenge, CompletionProof, ProofError, StartReply,
};

pub const ACCOUNT_ORIGIN: &str = "https://account.cortexkit.io";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Computer,
    Phone,
}

/// A workflow advertised in the device record's `CK-Account-Features` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountFeature {
    RemovalsOther,
    AddComputer,
}

impl AccountFeature {
    /// The header with which a program says that it can do this. The service names adding
    /// computers only to those: an account where no computer has `added-vouch-v1` in its
    /// capabilities would otherwise get a computer that can't read the shared list. An
    /// app that approves has to check for that word before it offers the way.
    pub(crate) fn asked_for_by(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::AddComputer => Some(("ck-device-features", "add-computer")),
            Self::RemovalsOther => None,
        }
    }

    /// Whether the `CK-Account-Features` header of a reply names this workflow.
    pub(crate) fn named_in(self, headers: &reqwest::header::HeaderMap) -> bool {
        headers.get_all("ck-account-features").iter().any(|value| {
            value.to_str().ok().is_some_and(|tokens| {
                tokens
                    .split(',')
                    .any(|token| token.trim_matches([' ', '\t']) == self.token())
            })
        })
    }

    fn token(self) -> &'static str {
        match self {
            Self::RemovalsOther => "removals-other",
            Self::AddComputer => "add-computer",
        }
    }
}

pub struct Target<'a> {
    pub account: &'a str,
    pub x25519_pubkey_hex: &'a str,
    pub ed25519_pubkey_hex: &'a str,
    pub kind: TargetKind,
}

pub struct StartParams<'a> {
    pub method: &'a str,
    pub ed25519_pubkey_hex: &'a str,
    pub loopback_port: u16,
    pub handoff_secret: &'a str,
}

pub struct RemovalSet {
    pub scope: RemovalScope,
    pub entries: Vec<RemovalEntry>,
    pub warning: LastApproverWarning,
}

impl RemovalSet {
    fn read(
        headers: &header::HeaderMap,
        target: &Target<'_>,
        actor: &str,
    ) -> Result<Self, Failure> {
        let (scope, entries) = entries_from_headers(
            headers,
            target.x25519_pubkey_hex,
            actor,
            target.kind == TargetKind::Phone,
        )
        .map_err(|_| Failure::InvalidReply)?;
        let warning = LastApproverWarning::read(headers).map_err(|_| Failure::InvalidReply)?;
        Ok(Self {
            scope,
            entries,
            warning,
        })
    }
}

pub struct CheckedChallenge {
    pub challenge: RemovalChallenge,
    pub transcript: Transcript,
    pub expires_at_ms: u64,
    pub set: RemovalSet,
}

#[derive(Debug)]
pub enum Failure {
    /// Building the request or connecting failed before sending its bytes.
    NotSent,
    /// No complete answer, but the client cannot prove that nothing was sent.
    Transport,
    InvalidReply,
    UpdateRequired,
    RefusedToken(Refusal),
    AccountDeleted,
    Refused(Refusal),
}

/// Headers are retained even on refusals and when receiving or decoding the body fails.
/// The service time belongs to this answer, not the time at which it was received.
#[must_use]
pub struct Reply<T> {
    pub status: Option<u16>,
    pub headers: header::HeaderMap,
    pub result: Result<T, Failure>,
}

impl<T> Reply<T> {
    pub fn date_ms(&self) -> Option<u64> {
        date_ms(&self.headers)
    }

    fn no_reply(failure: Failure) -> Self {
        Self {
            status: None,
            headers: header::HeaderMap::new(),
            result: Err(failure),
        }
    }
}

#[derive(Clone)]
pub struct RemovalClient {
    client: Client,
    control_url: String,
    account_origin: Url,
}

impl RemovalClient {
    pub fn new(config: &RendezvousConfig) -> Result<Self, ApprovalError> {
        Self::at_origin(
            config,
            Url::parse(ACCOUNT_ORIGIN).expect("fixed account origin"),
        )
    }

    #[cfg(any(test, feature = "test-probes"))]
    #[doc(hidden)]
    pub fn with_test_account_origin(
        config: &RendezvousConfig,
        account_origin: Url,
    ) -> Result<Self, ApprovalError> {
        Self::at_origin(config, account_origin)
    }

    fn at_origin(config: &RendezvousConfig, account_origin: Url) -> Result<Self, ApprovalError> {
        device_route_url(&config.control_url, "/").ok_or(ApprovalError::InvalidControlUrl)?;
        Ok(Self {
            client: single_attempt_client()?,
            control_url: config.control_url.clone(),
            account_origin,
        })
    }

    /// Does this account support the desktop removal workflow?
    pub async fn service_support(&self, bearer: &str) -> Reply<bool> {
        self.supports(bearer, AccountFeature::RemovalsOther).await
    }

    /// A 200 on the record route shows support only by its feature header; the body is unused.
    pub async fn supports(&self, bearer: &str, feature: AccountFeature) -> Reply<bool> {
        let mut request = self.device_request(Route::Record, bearer);
        if let Some((name, value)) = feature.asked_for_by() {
            request = request.header(name, value);
        }
        self.send(Route::Record, request, |headers, _| {
            Ok(feature.named_in(headers))
        })
        .await
    }

    pub async fn start(
        &self,
        bearer: &str,
        target: &Target<'_>,
        actor: &str,
        params: StartParams<'_>,
    ) -> Reply<StartReply> {
        #[derive(Serialize)]
        struct Body<'a> {
            method: &'a str,
            ed25519_pubkey_hex: &'a str,
            handoff_mode: &'static str,
            loopback_port: u16,
            handoff_secret: &'a str,
            target_device_id: &'a str,
        }
        let request = self.device_request(Route::Start, bearer).json(&Body {
            method: params.method,
            ed25519_pubkey_hex: params.ed25519_pubkey_hex,
            handoff_mode: "loopback",
            loopback_port: params.loopback_port,
            handoff_secret: params.handoff_secret,
            target_device_id: target.x25519_pubkey_hex,
        });
        self.send(Route::Start, request, |headers, body| {
            StartReply::read(
                body,
                RemovalSet::read(headers, target, actor)?,
                &self.account_origin,
            )
        })
        .await
    }

    /// Recheck a URL loaded from the vault before returning it to the app.
    pub fn valid_approval_url(&self, url: &str, flow_id: &str) -> bool {
        browser::valid_approval_url(url, flow_id, &self.account_origin)
    }

    pub async fn completion_challenge(
        &self,
        flow_id: &str,
        completion_code: &str,
    ) -> Reply<CompletionChallenge> {
        let route = Route::CompletionChallenge;
        let request = self.account_request(route).json(&CompletionCode {
            flow_id,
            completion_code,
        });
        self.send(route, request, |_, body| decode(body)).await
    }

    pub async fn complete(
        &self,
        flow_id: &str,
        completion_code: &str,
        challenge: &CheckedCompletion,
        sig_hex: &str,
    ) -> Reply<CompletionProof> {
        #[derive(Serialize)]
        struct Body<'a> {
            flow_id: &'a str,
            completion_code: &'a str,
            challenge: &'a str,
            sig_hex: &'a str,
        }
        let route = Route::Complete;
        let request = self.account_request(route).json(&Body {
            flow_id,
            completion_code,
            challenge: challenge.sealed(),
            sig_hex,
        });
        self.send(route, request, |_, body| decode(body)).await
    }

    pub async fn removal_challenge(
        &self,
        bearer: &str,
        proof: &str,
        target: &Target<'_>,
        actor: &str,
    ) -> Reply<CheckedChallenge> {
        #[derive(Serialize)]
        struct Body<'a> {
            target_device_id: &'a str,
        }
        let route = Route::Challenge;
        let Ok(mut proof) = header::HeaderValue::from_str(proof) else {
            return Reply::no_reply(Failure::NotSent);
        };
        proof.set_sensitive(true);
        let request = self
            .device_request(route, bearer)
            .header("ck-step-up", proof)
            .json(&Body {
                target_device_id: target.x25519_pubkey_hex,
            });
        self.send(route, request, |headers, body| {
            let challenge: RemovalChallenge = decode(body)?;
            let transcript = challenge
                .build_other(
                    target.account,
                    target.x25519_pubkey_hex,
                    target.ed25519_pubkey_hex,
                    actor,
                    "-",
                )
                .map_err(|_| Failure::InvalidReply)?;
            let expires_at_ms = challenge
                .expires_at_ms
                .parse()
                .map_err(|_| Failure::InvalidReply)?;
            let set = RemovalSet::read(headers, target, actor)?;
            Ok(CheckedChallenge {
                challenge,
                transcript,
                expires_at_ms,
                set,
            })
        })
        .await
    }

    /// Send the saved bytes unchanged. The reviewed entries supply only the wire roster/id pairs;
    /// display names and kinds, if any, are not part of the service's answer.
    pub async fn decide<'a>(
        &self,
        bearer: &str,
        signed_body: &[u8],
        challenge: &RemovalChallenge,
        scope: RemovalScope,
        entries: impl IntoIterator<Item = (RemovalRoster, &'a str)>,
    ) -> Reply<OtherRemovalResult> {
        let route = Route::Decide;
        let request = json_bytes(self.device_request(route, bearer), signed_body);
        self.send(route, request, |_, body| {
            let reply: OtherRemovalResult = decode(body)?;
            if challenge.kind == "revoke" && reply.matches_review(challenge, scope, entries) {
                Ok(reply)
            } else {
                Err(Failure::InvalidReply)
            }
        })
        .await
    }

    /// A time check also needs a valid approvals page. A Date on any other answer is still
    /// available to correct the clock, but cannot authorize a resend after restart.
    pub async fn time_check(&self, bearer: &str, account: &str) -> Reply<()> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Page {
            enrollments: Vec<EnrollmentView>,
            #[serde(deserialize_with = "Option::deserialize")]
            cursor: Option<String>,
        }
        let route = Route::TimeCheck;
        self.send(
            route,
            self.device_request(route, bearer),
            |headers, body| {
                let page: Page = decode(body)?;
                if date_ms(headers).is_some()
                    && page.cursor.is_none()
                    && page
                        .enrollments
                        .iter()
                        .all(|view| view.account == account && view.validate().is_ok())
                {
                    Ok(())
                } else {
                    Err(Failure::InvalidReply)
                }
            },
        )
        .await
    }

    fn device_request(&self, route: Route, bearer: &str) -> RequestBuilder {
        debug_assert!(route.takes_token());
        let url = device_route_url(&self.control_url, route.path()).expect("validated control URL");
        let method = match route {
            Route::Record | Route::TimeCheck => Method::GET,
            _ => Method::POST,
        };
        self.client.request(method, url).bearer_auth(bearer)
    }

    fn account_request(&self, route: Route) -> RequestBuilder {
        debug_assert!(!route.takes_token());
        let mut url = self.account_origin.clone();
        url.set_path(route.path());
        self.client.post(url)
    }

    async fn send<T>(
        &self,
        route: Route,
        request: RequestBuilder,
        accept: impl FnOnce(&header::HeaderMap, Value) -> Result<T, Failure>,
    ) -> Reply<T> {
        let Ok(request) = request.build() else {
            return Reply::no_reply(Failure::NotSent);
        };
        let mut response = match self.client.execute(request).await {
            Ok(response) => response,
            Err(error) if error.is_connect() => return Reply::no_reply(Failure::NotSent),
            Err(_) => return Reply::no_reply(Failure::Transport),
        };
        let status = response.status().as_u16();
        let headers = std::mem::take(response.headers_mut());
        let result = match (status, route) {
            (426, _) => Err(Failure::UpdateRequired),
            (200, Route::Record) => accept(&headers, Value::Null),
            _ => match read_json(&mut response).await {
                Ok(body) if status == 200 => accept(&headers, body),
                Ok(body) => Err(route.refusal(status, &body)),
                Err(ApprovalError::Transport) => Err(Failure::Transport),
                Err(_) => Err(Failure::InvalidReply),
            },
        };
        Reply {
            status: Some(status),
            headers,
            result,
        }
    }
}

#[derive(Serialize)]
struct CompletionCode<'a> {
    flow_id: &'a str,
    completion_code: &'a str,
}

fn decode<T: DeserializeOwned>(body: Value) -> Result<T, Failure> {
    serde_json::from_value(body).map_err(|_| Failure::InvalidReply)
}

fn date_ms(headers: &header::HeaderMap) -> Option<u64> {
    http_date_ms(headers.get(header::DATE)?.to_str().ok()?)
}

#[derive(Clone, Copy)]
enum Route {
    Record,
    Start,
    CompletionChallenge,
    Complete,
    Challenge,
    Decide,
    TimeCheck,
    ComputerLinkChallenge,
    ComputerLink,
}

type Codes = &'static [(u16, &'static str)];

const COMMON: Codes = &[(400, "invalid_request"), (429, "rate_limited")];
const DEVICE: Codes = &[
    (401, "approver_removed"),
    (403, "account_not_active"),
    (409, "approver_changed"),
    (503, "approval_unavailable"),
];
const POST: Codes = &[(413, "payload_too_large")];
const FEATURE: Codes = &[(404, "removal_not_found")];
const TARGET: Codes = &[(404, "target_not_found"), (409, "removal_self")];
const START: Codes = &[(403, "enrollment_method_unsupported")];
const COMPLETION: Codes = &[
    (401, "auth_failed"),
    (403, "account_not_active"),
    (409, "attestation_expired"),
    (409, "completion_expired"),
    (409, "completion_spent"),
    (503, "account_check_unavailable"),
    (503, "authentication_unavailable"),
];
const SIGNATURE: Codes = &[(401, "signature_invalid")];
const STEP_UP: Codes = &[
    (403, "step_up_required"),
    (409, "attestation_expired"),
    (409, "attestation_spent"),
];
const CHALLENGE: Codes = &[(429, "challenge_limit")];
const DECIDE: Codes = &[
    (409, "challenge_expired"),
    (409, "challenge_spent"),
    (409, "removal_changed"),
];

impl Route {
    fn path(self) -> &'static str {
        match self {
            Self::Record => "/v1/device/record",
            Self::Start => "/v1/device/removals/other/start",
            Self::CompletionChallenge => "/v1/machine/complete/challenge",
            Self::Complete => "/v1/machine/complete",
            Self::Challenge => CHALLENGE_PATH,
            Self::Decide => OTHER_REMOVAL_PATH,
            Self::TimeCheck => "/v1/device/approvals",
            Self::ComputerLinkChallenge => "/v1/machine/link/challenge",
            Self::ComputerLink => "/v1/machine/link",
        }
    }

    fn takes_token(self) -> bool {
        !matches!(
            self,
            Self::CompletionChallenge
                | Self::Complete
                | Self::ComputerLinkChallenge
                | Self::ComputerLink
        )
    }

    fn refusal(self, status: u16, body: &Value) -> Failure {
        let Some((code, retry_after_s)) = refusal_fields(status, body) else {
            return Failure::InvalidReply;
        };
        if self.takes_token() {
            let token_code = match (status, code) {
                (401, "device_token_expired") => Some("device_token_expired"),
                (401, "auth_failed") => Some("auth_failed"),
                (401, "revoked") => Some("revoked"),
                (403, "account_deleted") => return Failure::AccountDeleted,
                _ => None,
            };
            if let Some(code) = token_code {
                return Failure::RefusedToken(Refusal {
                    status,
                    code,
                    retry_after_s,
                });
            }
        }
        let lists: &[Codes] = match self {
            Self::Record => &[COMMON, DEVICE, FEATURE],
            Self::Start => &[COMMON, DEVICE, FEATURE, POST, TARGET, START],
            Self::CompletionChallenge => &[COMMON, POST, COMPLETION],
            Self::Complete => &[COMMON, POST, COMPLETION, SIGNATURE],
            Self::Challenge => &[COMMON, DEVICE, FEATURE, POST, TARGET, STEP_UP, CHALLENGE],
            Self::Decide => &[
                COMMON, DEVICE, FEATURE, POST, TARGET, STEP_UP, SIGNATURE, DECIDE,
            ],
            Self::TimeCheck => &[COMMON, DEVICE],
            Self::ComputerLinkChallenge | Self::ComputerLink => &[COMMON, computer_link::REFUSALS],
        };
        match lists
            .iter()
            .flat_map(|list| list.iter())
            .find(|pair| **pair == (status, code))
        {
            Some(&(_, code)) => Failure::Refused(Refusal {
                status,
                code,
                retry_after_s,
            }),
            None => Failure::InvalidReply,
        }
    }
}
