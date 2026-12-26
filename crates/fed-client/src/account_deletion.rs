//! Account deletion calls and the desktop sign-in completion parser.

#[cfg(test)]
#[path = "account_deletion_tests.rs"]
mod tests;

use std::{fmt, time::Duration};

use reqwest::{header, Client, Method};
use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::{json, Value};

pub use fed_core::rdv::{
    account_deletion::{DeletionHold, DeletionState, DeletionView},
    AccountDeletionAck, AccountDeletionPending, AccountDeletionResolved,
};

use crate::internet::http_client_builder;
pub use crate::renewal::TerminalReason;

/// Include this `intent` in the app's sign-in start request.
pub const ACCOUNT_DELETE_INTENT: &str = "account_delete";
/// Registry capability for devices that handle authenticated deletion notices.
pub const ACCOUNT_DELETION_CAPABILITY: &str = "account-deletion-v1";

/// The two credentials returned by a successful deletion sign-in.
pub struct DeletionSignIn {
    pub account_jwt: String,
    pub attestation: String,
}

/// Parse a completed `/v1/login/poll` or `/v1/login/verify` reply. A browser
/// redirect is not a completion reply and cannot supply the attestation.
///
/// Give it a refusal's body as well. [`DeletionError::AddressHasAccount`] then says
/// that the person's account opens with a different way of signing in than the one
/// they chose now. Nothing was deleted or opened.
pub fn parse_deletion_sign_in(body: &[u8]) -> Result<DeletionSignIn, DeletionError> {
    #[derive(Deserialize)]
    struct Complete {
        status: String,
        account_jwt: String,
        attestation: String,
    }
    #[derive(Deserialize)]
    struct Refused {
        error: String,
        methods: Vec<String>,
    }
    if let Ok(Refused { error, methods }) = decode(body) {
        if error == "address_has_account" {
            return Err(DeletionError::AddressHasAccount { methods });
        }
    }
    let reply: Complete = decode(body)?;
    if reply.status != "complete" || reply.account_jwt.is_empty() || reply.attestation.is_empty() {
        return Err(DeletionError::InvalidReply);
    }
    Ok(DeletionSignIn {
        account_jwt: reply.account_jwt,
        attestation: reply.attestation,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DeletionRequestStatus {
    Pending,
    Erasing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AppleRevocation {
    None,
    Offered,
    Ready,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DeletionRequestReply {
    pub status: DeletionRequestStatus,
    pub deletion: DeletionView,
    pub apple_revocation: AppleRevocation,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DeletionReadReply {
    #[serde(deserialize_with = "required_nullable")]
    pub deletion: Option<DeletionView>,
    pub apple_revocation: AppleRevocation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeletionError {
    StepUpRequired,
    /// This way of signing in has no account, but its confirmed address belongs
    /// to one that opens with `methods` (`github`, `google`, `apple`, `passkey`,
    /// `email`; pass over a name you don't know). This sign-in is used up: the
    /// person begins again with one of those ways.
    AddressHasAccount {
        methods: Vec<String>,
    },
    OrgAdminRequired {
        orgs: Vec<String>,
    },
    DeletionNotFound,
    /// The deletion that an Apple sign-in was to be added to has been cancelled or
    /// replaced meanwhile. Nothing is deleted because of this call.
    DeletionNotPending,
    Terminal(TerminalReason),
    ApprovalUnavailable {
        retry_after_s: u64,
    },
    RateLimited {
        retry_after_s: u64,
    },
    Unavailable,
    /// The service no longer takes calls from a program this old (HTTP 426).
    /// Only an update helps.
    AppTooOld,
    Refused {
        status: u16,
    },
    InvalidReply,
    InvalidAttestation,
    Transport,
}

impl fmt::Display for DeletionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepUpRequired => f.write_str("fresh account deletion sign-in required"),
            Self::AddressHasAccount { .. } => {
                f.write_str("the address belongs to an account with another way to sign in")
            }
            Self::OrgAdminRequired { .. } => {
                f.write_str("deletion would leave an organization without its only admin")
            }
            Self::DeletionNotFound => f.write_str("there is no pending deletion"),
            Self::DeletionNotPending => f.write_str("that deletion is no longer pending"),
            Self::Terminal(TerminalReason::AccountDeleted) => {
                f.write_str("the account was deleted")
            }
            Self::Terminal(_) => f.write_str("the account credential can no longer be used"),
            Self::ApprovalUnavailable { .. } => {
                f.write_str("the service cannot check account deletion now")
            }
            Self::RateLimited { .. } => f.write_str("account deletion request limit reached"),
            Self::Unavailable => f.write_str("account deletion is unavailable for this account"),
            Self::AppTooOld => f.write_str("this version is too old for the account service"),
            Self::Refused { status } => write!(f, "account deletion call refused (HTTP {status})"),
            Self::InvalidReply => f.write_str("invalid account deletion reply"),
            Self::InvalidAttestation => f.write_str("invalid account deletion attestation header"),
            Self::Transport => f.write_str("account deletion call failed"),
        }
    }
}

impl std::error::Error for DeletionError {}

/// Single-attempt calls to the hosted account and rendezvous services.
pub struct AccountDeletionClient {
    http: Client,
}

impl AccountDeletionClient {
    /// Construct a client that never forwards these credentials on redirects.
    pub fn new() -> Result<Self, DeletionError> {
        Ok(Self {
            http: http_client_builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .build()
                .map_err(|_| DeletionError::Transport)?,
        })
    }

    /// Request deletion once using the credentials returned by fresh sign-in.
    pub async fn request(
        &self,
        sign_in: &DeletionSignIn,
    ) -> Result<DeletionRequestReply, DeletionError> {
        self.request_with_attestation(&sign_in.account_jwt, &sign_in.attestation, None)
            .await
    }

    /// When Apple revocation was offered, explicitly repeat the request with
    /// the original account token and the attestation from a new Apple sign-in.
    /// The account token from the Apple sign-in is not used.
    ///
    /// `pending` is the deletion from the reply that offered it. This call only adds
    /// to that one. If somebody has cancelled it while the person signed in, the
    /// result is [`DeletionError::DeletionNotPending`] and no new deletion begins.
    pub async fn attach_apple_revocation(
        &self,
        original_sign_in: &DeletionSignIn,
        pending: &DeletionView,
        apple_sign_in: &DeletionSignIn,
    ) -> Result<DeletionRequestReply, DeletionError> {
        self.request_with_attestation(
            &original_sign_in.account_jwt,
            &apple_sign_in.attestation,
            Some(pending),
        )
        .await
    }

    async fn request_with_attestation(
        &self,
        bearer: &str,
        attestation: &str,
        attach_to: Option<&DeletionView>,
    ) -> Result<DeletionRequestReply, DeletionError> {
        let step_up = Some((attestation, request_body(attach_to)));
        let body = self.call(Route::Request, bearer, step_up).await?;
        parse_request(&body)
    }

    pub async fn read(&self, account_jwt: &str) -> Result<DeletionReadReply, DeletionError> {
        let body = self.call(Route::Read, account_jwt, None).await?;
        parse_account_read(&body)
    }

    pub async fn cancel(&self, account_jwt: &str) -> Result<DeletionView, DeletionError> {
        let body = self.call(Route::Cancel, account_jwt, None).await?;
        parse_cancel(&body)
    }

    pub async fn read_device(
        &self,
        device_pass: &str,
    ) -> Result<Option<DeletionView>, DeletionError> {
        let body = self.call(Route::DeviceRead, device_pass, None).await?;
        parse_device_read(&body)
    }

    pub async fn cancel_device(&self, device_pass: &str) -> Result<DeletionView, DeletionError> {
        let body = self.call(Route::DeviceCancel, device_pass, None).await?;
        parse_cancel(&body)
    }

    async fn call(
        &self,
        route: Route,
        bearer: &str,
        step_up: Option<(&str, Value)>,
    ) -> Result<Vec<u8>, DeletionError> {
        let (method, url) = route.endpoint();
        let mut request = self.http.request(method.clone(), url).bearer_auth(bearer);
        let mut content = json!({});
        if let Some((attestation, body)) = step_up {
            let mut value = header::HeaderValue::from_str(attestation)
                .map_err(|_| DeletionError::InvalidAttestation)?;
            value.set_sensitive(true);
            request = request.header("ck-step-up", value);
            content = body;
        }
        if method == Method::POST {
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(content.to_string());
        }
        let mut response = request.send().await.map_err(|_| DeletionError::Transport)?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        let retry_after = retry_after.and_then(|v| v.parse().ok());
        const MAX_BYTES: usize = 64 * 1024;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| DeletionError::Transport)?
        {
            if chunk.len() > MAX_BYTES - body.len() {
                return Err(DeletionError::InvalidReply);
            }
            body.extend_from_slice(&chunk);
        }
        check_status(route, status, retry_after, &body)?;
        Ok(body)
    }
}

#[derive(Clone, Copy)]
enum Route {
    Request,
    Read,
    Cancel,
    DeviceRead,
    DeviceCancel,
}

impl Route {
    fn endpoint(self) -> (Method, &'static str) {
        match self {
            Self::Request => (
                Method::POST,
                "https://account.cortexkit.io/v1/account/deletion",
            ),
            Self::Read => (
                Method::GET,
                "https://account.cortexkit.io/v1/account/deletion",
            ),
            Self::Cancel => (
                Method::POST,
                "https://account.cortexkit.io/v1/account/deletion/cancel",
            ),
            Self::DeviceRead => (Method::GET, "https://rdv.cortexkit.io/v1/device/deletion"),
            Self::DeviceCancel => (
                Method::POST,
                "https://rdv.cortexkit.io/v1/device/deletion/cancel",
            ),
        }
    }
}

fn request_body(attach_to: Option<&DeletionView>) -> Value {
    match attach_to {
        Some(pending) => json!({ "attach_to": pending.deletion_id }),
        None => json!({}),
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, DeletionError> {
    let value = fed_core::strict_json::parse(body).map_err(|_| DeletionError::InvalidReply)?;
    serde_json::from_value(value).map_err(|_| DeletionError::InvalidReply)
}

pub(crate) fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
struct ReadView {
    #[serde(deserialize_with = "required_nullable")]
    deletion: Option<DeletionView>,
}

#[derive(Deserialize)]
struct CancelledView {
    deletion: DeletionView,
}

fn parse_request(body: &[u8]) -> Result<DeletionRequestReply, DeletionError> {
    let reply: DeletionRequestReply = decode(body)?;
    reply
        .deletion
        .validate()
        .map_err(|_| DeletionError::InvalidReply)?;
    if matches!(
        (reply.status, reply.deletion.state),
        (DeletionRequestStatus::Pending, DeletionState::Pending)
            | (DeletionRequestStatus::Erasing, DeletionState::Erasing)
    ) && (reply.status != DeletionRequestStatus::Erasing
        || reply.apple_revocation == AppleRevocation::None)
    {
        Ok(reply)
    } else {
        Err(DeletionError::InvalidReply)
    }
}

fn parse_account_read(body: &[u8]) -> Result<DeletionReadReply, DeletionError> {
    let reply: DeletionReadReply = decode(body)?;
    if let Some(view) = &reply.deletion {
        view.validate().map_err(|_| DeletionError::InvalidReply)?;
    }
    if reply.apple_revocation != AppleRevocation::None
        && !reply
            .deletion
            .as_ref()
            .is_some_and(|view| view.state == DeletionState::Pending)
    {
        return Err(DeletionError::InvalidReply);
    }
    Ok(reply)
}

fn parse_device_read(body: &[u8]) -> Result<Option<DeletionView>, DeletionError> {
    let reply: ReadView = decode(body)?;
    if let Some(view) = &reply.deletion {
        view.validate().map_err(|_| DeletionError::InvalidReply)?;
        if !matches!(
            view.state,
            DeletionState::Pending | DeletionState::Cancelled
        ) {
            return Err(DeletionError::InvalidReply);
        }
    }
    Ok(reply.deletion)
}

fn parse_cancel(body: &[u8]) -> Result<DeletionView, DeletionError> {
    let reply: CancelledView = decode(body)?;
    reply
        .deletion
        .validate()
        .map_err(|_| DeletionError::InvalidReply)?;
    if reply.deletion.state != DeletionState::Cancelled {
        return Err(DeletionError::InvalidReply);
    }
    Ok(reply.deletion)
}

pub(crate) fn account_deleted(status: u16, body: &[u8]) -> bool {
    status == 403
        && fed_core::strict_json::parse(body).is_ok_and(|value| value["error"] == "account_deleted")
}

fn check_status(
    route: Route,
    status: u16,
    retry_after: Option<u64>,
    body: &[u8],
) -> Result<(), DeletionError> {
    if status == 200 {
        return Ok(());
    }
    if status == 426 {
        return Err(DeletionError::AppTooOld);
    }
    let value: Value = fed_core::strict_json::parse(body).unwrap_or(Value::Null);
    Err(match (status, value["error"].as_str()) {
        (403, Some("account_deleted")) => DeletionError::Terminal(TerminalReason::AccountDeleted),
        (403, Some("step_up_required")) => DeletionError::StepUpRequired,
        (409, Some("org_admin_required")) => DeletionError::OrgAdminRequired {
            orgs: serde_json::from_value(value["orgs"].clone())
                .map_err(|_| DeletionError::InvalidReply)?,
        },
        (404, Some("deletion_not_found")) => DeletionError::DeletionNotFound,
        (409, Some("deletion_not_pending")) => DeletionError::DeletionNotPending,
        (503, Some("approval_unavailable")) => DeletionError::ApprovalUnavailable {
            retry_after_s: value["retry_after_s"]
                .as_u64()
                .ok_or(DeletionError::InvalidReply)?,
        },
        (429, Some("rate_limited")) => DeletionError::RateLimited {
            retry_after_s: retry_after.ok_or(DeletionError::InvalidReply)?,
        },
        (404, _) if matches!(route, Route::Request) => DeletionError::Unavailable,
        _ => DeletionError::Refused { status },
    })
}
