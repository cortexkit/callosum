//! Possession-proved renewal of the enrolled rendezvous device credential.
//! Local expiry is a scheduling hint; only the service authorizes renewal.
//! If an HTTP renewal reply is lost, a later eligible check may start another exchange.
//! Read the current stop reason with [`Renewal::terminal_reason`] or watch it with
//! [`Renewal::terminal_changes`].

use std::{
    collections::HashSet,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::identity::{CloudSigner, IdentityProvider, ProviderError};
use fed_core::rdv::DecimalString;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{watch, Mutex},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{work::Work, CredentialStore};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const RENEW_WINDOW_MS: u64 = 30 * DAY_MS;
/// The time that a bearer must still be valid to last through one request of a person.
const REQUEST_MARGIN_MS: u64 = 5 * 60 * 1000;
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const INITIAL_BACKOFF: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(60 * 60);
/// The longest server-requested delay the client honours. The service's own
/// Retry-After values stay at or below one hour (its once-per-hour renewal
/// limit), so a larger value is a fault in a proxy or CDN. Honouring it as-is
/// would freeze renewal and credential-expired recovery for that long, because
/// recovery waits for the same retry deadline.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const MAX_CHALLENGES: usize = 3;

/// The longest reply body renewal reads. Every service reply is a small JSON
/// object; anything larger is refused rather than buffered.
const MAX_REPLY_BODY: usize = 64 * 1024;

/// The transport seam deliberately returns raw bodies, so malformed replies
/// exercise the same parser as production without opening a socket.
#[async_trait]
pub trait RenewalHttp: Send + Sync {
    /// Send a challenge or renewal POST and return its bounded raw response.
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure>;

    /// Send a request with the caller's optional copy information. Existing
    /// transports may ignore it; the built-in transport sends it on both routes.
    async fn post_with_device_copy(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
        _copy: Option<&crate::device_copy::DeviceCopy>,
    ) -> Result<HttpReply, TransportFailure> {
        self.post(url, bearer, body).await
    }
}

/// Raw response to a renewal challenge or proof.
pub struct HttpReply {
    /// HTTP status code.
    pub status: u16,
    /// Delay requested via the HTTP Retry-After header, in seconds.
    pub retry_after_s: Option<u64>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Possession proof submitted to finish a renewal.
#[derive(Clone, Serialize)]
pub struct RenewRequest {
    /// Identifier of the service challenge.
    pub challenge_id: String,
    /// Hex-encoded Ed25519 signature over the renewal transcript.
    pub ed25519_sig_hex: String,
}

/// Why an HTTP exchange produced no reply. Only the kind is kept: reqwest's
/// error text can include the request URL, and renewal diagnostics never
/// carry anything the server or the network supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportFailure {
    /// No connection was made: name resolution, TCP or TLS setup failed.
    Connect,
    /// The client's overall request timeout elapsed.
    Timeout,
    /// The request failed for another reason after it was built.
    Request,
    /// The reply body could not be read to the end.
    Body,
    /// The reply body was larger than `MAX_REPLY_BODY`.
    BodyTooLarge,
}

impl TransportFailure {
    fn classify(error: &reqwest::Error, otherwise: Self) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else if error.is_connect() {
            Self::Connect
        } else {
            otherwise
        }
    }
}

struct NativeHttp(reqwest::Client);

#[async_trait]
impl RenewalHttp for NativeHttp {
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure> {
        self.post_with_device_copy(url, bearer, body, None).await
    }

    async fn post_with_device_copy(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
        copy: Option<&crate::device_copy::DeviceCopy>,
    ) -> Result<HttpReply, TransportFailure> {
        let mut request = self.0.post(url).bearer_auth(bearer);
        if let Some(copy) = copy {
            request = request.header(crate::device_copy::HEADER, copy.value());
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|error| TransportFailure::classify(&error, TransportFailure::Request))?;
        let status = response.status().as_u16();
        let retry_after_s = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| TransportFailure::classify(&error, TransportFailure::Body))?
        {
            if body.len() + chunk.len() > MAX_REPLY_BODY {
                return Err(TransportFailure::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpReply {
            status,
            retry_after_s,
            body,
        })
    }
}

/// Stands in for the HTTP client when none could be built. It is never
/// called: `Renewal::with_client` also records a local terminal failure in
/// `base`, and every exchange stops there before sending anything.
struct NoHttpClient;

#[async_trait]
impl RenewalHttp for NoHttpClient {
    async fn post(
        &self,
        _url: &str,
        _bearer: &str,
        _body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure> {
        Err(TransportFailure::Request)
    }
}

/// Clock used only to schedule the next automatic renewal.
pub trait RenewalClock: Send + Sync {
    /// Return wall-clock milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

struct WallClock;
impl RenewalClock for WallClock {
    fn now_ms(&self) -> u64 {
        fed_core::time::now_ms()
    }
}

#[derive(Deserialize)]
struct Claims {
    account_id: String,
    x25519_pubkey_hex: String,
    token_id: String,
    token_version: String,
    expires_at_ms: DecimalString,
}

#[derive(Deserialize)]
struct Challenge {
    challenge_id: String,
    nonce: String,
    expires_at_ms: DecimalString,
}

#[derive(Deserialize)]
struct RenewReply {
    device_token: String,
    token_expires_at_ms: DecimalString,
}

/// Another computer of the account that took this computer's place, from the
/// optional `replaced_by` member of a 401 `device_removed` refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacedBy {
    /// Display-filtered name of the other computer, `None` when the account has
    /// no name for it or the filtered name is blank.
    pub name: Option<String>,
    /// Service time when the other computer said it took this computer's place.
    pub at_ms: u64,
}

#[derive(Deserialize)]
struct RawReplacedBy {
    #[serde(default)]
    name: Option<String>,
    at_ms: DecimalString,
}

/// Read `replaced_by` leniently: anything missing or unreadable is a plain
/// removal (`None`), never an unreadable refusal. The name is filtered for
/// display as names from outside the computer are filtered.
fn parse_replaced_by(value: Option<serde_json::Value>) -> Option<ReplacedBy> {
    let raw: RawReplacedBy = serde_json::from_value(value?).ok()?;
    // A host's store keeps times as signed numbers. One that doesn't fit can't be read,
    // so that it never stands in the way of the sign-out.
    let at_ms = raw
        .at_ms
        .parse_u64()
        .ok()
        .filter(|ms| i64::try_from(*ms).is_ok())?;
    let name = raw
        .name
        .map(|name| fed_core::pairing::display_safe(&name))
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty());
    Some(ReplacedBy { name, at_ms })
}

mod failure {
    use super::{Duration, ProviderError, TransportFailure};
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct RetryReason {
        pub(super) site: &'static str,
        pub(super) http_status: Option<u16>,
        pub(super) refusal_code: Option<&'static str>,
        pub(super) transport: Option<TransportFailure>,
    }

    impl RetryReason {
        pub(super) fn at(site: &'static str) -> Self {
            Self {
                site,
                http_status: None,
                refusal_code: None,
                transport: None,
            }
        }

        pub(super) fn transport(site: &'static str, failure: TransportFailure) -> Self {
            Self {
                transport: Some(failure),
                ..Self::at(site)
            }
        }

        pub fn http(site: &'static str, status: u16, code: Option<&str>) -> Self {
            // Server strings are untrusted and may echo credentials. Only known
            // protocol codes can enter diagnostics or the process-wide dedup set.
            let refusal_code = code.map(|code| match code {
                "auth_failed" => "auth_failed",
                "revoked" => "revoked",
                "device_removed" => "device_removed",
                "account_not_active" => "account_not_active",
                "account_deleted" => "account_deleted",
                "signature_invalid" => "signature_invalid",
                "challenge_expired" => "challenge_expired",
                "challenge_spent" => "challenge_spent",
                "rate_limited" => "rate_limited",
                "challenge_limit" => "challenge_limit",
                "account_check_unavailable" => "account_check_unavailable",
                _ => "unrecognized",
            });
            Self {
                site,
                http_status: Some(status),
                refusal_code,
                transport: None,
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Failure {
        Terminal(String),
        /// 401 `device_removed`: a removal, carrying `replaced_by` when that
        /// member was present and readable, and `None` otherwise.
        Removed(Option<super::ReplacedBy>),
        /// This device can never complete a renewal with its current credential
        /// and configuration: the control URL has no usable renewal endpoint, or
        /// the token is bound to a different key, or the device key has no signing
        /// half. Retrying cannot help, so renewal stops until the credential
        /// changes. The string names the local cause in the log.
        LocalTerminal(&'static str),
        Provider(ProviderError),
        FreshChallenge(RetryReason),
        Retry {
            delay: Option<Duration>,
            reason: RetryReason,
        },
    }
}

use failure::{Failure, RetryReason};

fn retry(site: &'static str) -> Failure {
    Failure::Retry {
        delay: None,
        reason: RetryReason::at(site),
    }
}

fn retry_http(site: &'static str, status: u16) -> Failure {
    Failure::Retry {
        delay: None,
        reason: RetryReason::http(site, status, None),
    }
}

fn retry_transport(site: &'static str, failure: TransportFailure) -> Failure {
    Failure::Retry {
        delay: None,
        reason: RetryReason::transport(site, failure),
    }
}

fn decode_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    syntax: RetryReason,
    schema: RetryReason,
) -> Result<T, Failure> {
    let value = fed_core::strict_json::parse(bytes).map_err(|_| Failure::Retry {
        delay: None,
        reason: syntax,
    })?;
    serde_json::from_value(value).map_err(|_| Failure::Retry {
        delay: None,
        reason: schema,
    })
}

fn valid_ulid(value: &str) -> bool {
    value.len() == 26
        && matches!(value.as_bytes()[0], b'0'..=b'7')
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

fn claims(token: &str) -> Result<Claims, Failure> {
    claims_at(token, false)
}

/// The step at which a device token failed to decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenDefect {
    /// Not `<body>.<seal>` with a non-empty seal and no further `.`.
    Shape,
    /// The body is not unpadded base64url.
    Base64,
    /// The decoded body is not strict JSON.
    Json,
    /// The JSON lacks a claim, or a claim has the wrong type.
    Schema,
}

impl std::fmt::Display for TokenDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Shape => "shape",
            Self::Base64 => "body encoding",
            Self::Json => "claims JSON",
            Self::Schema => "claims schema",
        })
    }
}

impl std::error::Error for TokenDefect {}

/// Decodes the claims of a device token: the one decoder for renewal and the
/// rendezvous control session, so a token one of them can read is never
/// refused by the other. The seal is not verified: the token is the
/// service's credential, and decoding it is not verification (rdv-wire.md
/// §3.3). Claim values are not validated here either; renewal checks the
/// fields it signs before building its proof.
pub fn decode_token_claims<T: serde::de::DeserializeOwned>(token: &str) -> Result<T, TokenDefect> {
    let (body, seal) = token.split_once('.').ok_or(TokenDefect::Shape)?;
    if seal.is_empty() || seal.contains('.') {
        return Err(TokenDefect::Shape);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| TokenDefect::Base64)?;
    let value = fed_core::strict_json::parse(&bytes).map_err(|_| TokenDefect::Json)?;
    serde_json::from_value(value).map_err(|_| TokenDefect::Schema)
}

fn claims_at(token: &str, renewed: bool) -> Result<Claims, Failure> {
    let sites = if renewed {
        [
            "renewed_token.shape",
            "renewed_token.base64",
            "renewed_token.json",
            "renewed_token.schema",
            "renewed_token.fields",
        ]
    } else {
        [
            "current_token.shape",
            "current_token.base64",
            "current_token.json",
            "current_token.schema",
            "current_token.fields",
        ]
    };
    let reason = |index: usize| {
        if renewed {
            RetryReason::http(sites[index], 200, None)
        } else {
            RetryReason::at(sites[index])
        }
    };
    let fail = |index| Failure::Retry {
        delay: None,
        reason: reason(index),
    };
    let claims: Claims = decode_token_claims(token).map_err(|defect| {
        fail(match defect {
            TokenDefect::Shape => 0,
            TokenDefect::Base64 => 1,
            TokenDefect::Json => 2,
            TokenDefect::Schema => 3,
        })
    })?;
    // These are the claims the renewal transcript signs, in the forms
    // rdv-wire.md §3.3 requires before signing. `token_version` is not
    // signed, so its format is the service's business.
    if !valid_ulid(&claims.account_id)
        || !valid_ulid(&claims.token_id)
        || claims.x25519_pubkey_hex.len() != 64
        || !claims
            .x25519_pubkey_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(fail(4));
    }
    Ok(claims)
}

fn transcript(claims: &Claims, challenge: &Challenge) -> Result<Vec<u8>, Failure> {
    if !valid_ulid(&challenge.challenge_id)
        || challenge.nonce.len() != 43
        || !challenge
            .nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || URL_SAFE_NO_PAD
            .decode(&challenge.nonce)
            .map_or(true, |bytes| bytes.len() != 32)
    {
        return Err(retry_http("transcript.challenge_fields", 200));
    }
    Ok(format!(
        "cortexkit-device-renew|v1|rdv.cortexkit.io|{}|{}|{}|{}|{}",
        claims.account_id,
        claims.x25519_pubkey_hex,
        claims.token_id,
        challenge.challenge_id,
        challenge.nonce
    )
    .into_bytes())
}

/// The service's code for a program that is too old for it.
const CLIENT_TOO_OLD: &str = "client_too_old";

fn parse_reply<T: serde::de::DeserializeOwned>(
    reply: HttpReply,
    challenge_step: bool,
    same_key: &mut Option<crate::device_copy::SameKeyReplacement>,
) -> Result<T, Failure> {
    let json_site = if challenge_step {
        "challenge.reply_json"
    } else {
        "renew.reply_json"
    };
    let schema_site = if challenge_step {
        "challenge.reply_schema"
    } else {
        "renew.reply_schema"
    };
    let decode = |site| RetryReason::http(site, reply.status, None);
    if reply.status == 200 {
        return decode_json(&reply.body, decode(json_site), decode(schema_site));
    }
    // The status alone decides, whatever the body says.
    if reply.status == 426 {
        return Err(Failure::Terminal(CLIENT_TOO_OLD.into()));
    }
    // rdv-wire.md gives a Retry-After header precedence over our backoff for
    // every retryable failure. A proxy or CDN in front of the service can
    // answer 429 or 503 with an HTML or empty body, so the header must be
    // honoured even when the body is not a refusal object.
    let header_delay = reply.retry_after_s.map(Duration::from_secs);
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
        retry_after_s: Option<u64>,
        #[serde(default)]
        replaced_by: Option<serde_json::Value>,
    }
    let refusal: Refusal = decode_json(&reply.body, decode(json_site), decode(schema_site))
        .map_err(|failure| match failure {
            Failure::Retry { delay: _, reason } => Failure::Retry {
                delay: header_delay,
                reason,
            },
            other => other,
        })?;
    let refusal_site = if challenge_step {
        "challenge.refusal"
    } else {
        "renew.refusal"
    };
    let reason = RetryReason::http(refusal_site, reply.status, Some(&refusal.error));
    let replaced_by = if reply.status == 401 && refusal.error == "device_removed" {
        *same_key = refusal
            .replaced_by
            .as_ref()
            .and_then(crate::device_copy::SameKeyReplacement::from_replaced_by);
        parse_replaced_by(refusal.replaced_by)
    } else {
        None
    };
    match (reply.status, refusal.error.as_str()) {
        (401, "auth_failed" | "revoked") if challenge_step => Err(Failure::Terminal(refusal.error)),
        // The signature is only checked on the renew POST. The challenge
        // endpoint has no proof to refuse, so the same code there is an
        // unknown refusal and backs off like one.
        (401, "signature_invalid") if !challenge_step => Err(Failure::Terminal(refusal.error)),
        (401, "device_removed") => Err(Failure::Removed(replaced_by)),
        (403, "account_not_active" | "account_deleted") => Err(Failure::Terminal(refusal.error)),
        (409, "challenge_expired" | "challenge_spent") => Err(Failure::FreshChallenge(reason)),
        // Throttling, an unavailable account check and every unknown
        // refusal honour a server delay alike: the header first, then the
        // body's `retry_after_s`, else our backoff.
        _ => Err(Failure::Retry {
            delay: header_delay.or(refusal.retry_after_s.map(Duration::from_secs)),
            reason,
        }),
    }
}

fn renewal_base(control_url: &str) -> Result<String, Failure> {
    let mut url =
        reqwest::Url::parse(control_url).map_err(|_| Failure::LocalTerminal("renewal_base.url"))?;
    let scheme = match url.scheme() {
        "wss" | "https" => "https",
        "ws" | "http" => "http",
        _ => return Err(Failure::LocalTerminal("renewal_base.scheme")),
    };
    url.set_scheme(scheme)
        .map_err(|_| Failure::LocalTerminal("renewal_base.set_scheme"))?;
    url.set_path("/v1/device/token/renew");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

#[derive(Default)]
struct State {
    observed_token: Option<String>,
    provider_error: Option<ProviderError>,
    pending_replacement: Option<String>,
    next_attempt: Option<Instant>,
    backoff: Option<Duration>,
    renewed_token: Option<String>,
    failed_attempts: u64,
    refusal: Option<RetryReason>,
}

/// A final reason a cloud credential or session can no longer be used.
///
/// None of them ends by itself. The library stops renewing until the store has
/// another credential, or until the app starts again and asks once more. The
/// control connection may still work until the present token expires, so tell
/// the person only when it is down, too.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalReason {
    /// The service reports that this device was removed from the account.
    ///
    /// Every computer has then ended its half of the pairing with this device.
    /// So the app must forget all its saved computers (their keys, their machine
    /// names and unfinished pairings) before the device joins an account again;
    /// otherwise it dials computers that no longer know it, and pairing leaves
    /// them out as already paired. Keep the record of changes, because a change
    /// that is still open may have run. The library can't do this itself, since
    /// the store belongs to the app.
    DeviceRemoved,
    /// The service doesn't take this token any more, for example because it is an
    /// old one from a backup. The person has to sign in again. It doesn't say that
    /// the device was removed, so keep the saved computers.
    Revoked,
    /// The account isn't active. Signing in again on this device doesn't help;
    /// once the account is active, the next start of the app finds out.
    AccountNotActive,
    /// Erasure started. Sign out of this account without deleting local data.
    AccountDeleted,
    /// The service refused the renewal proof's signature, so this device doesn't
    /// have the key that it joined the account with. The person has to sign in
    /// again.
    SignatureInvalid,
    /// The service no longer takes renewals from a program this old. Only an
    /// update helps. Keep the sign-in: the updated app renews with it.
    AppTooOld,
    /// Another terminal service refusal, carrying its protocol code.
    OtherRefusal(String),
    /// Renewal cannot run locally, with the site that reported the failure.
    Local(&'static str),
}

impl TerminalReason {
    /// Explains the renewal failures covered by the Connected Devices list.
    pub fn cause(&self) -> Option<fed_core::causes::Cause> {
        use fed_core::causes;
        Some(match self {
            Self::DeviceRemoved => causes::computer_removed(),
            Self::Revoked | Self::SignatureInvalid => causes::sign_in_needed(),
            Self::AccountDeleted => causes::account_deleted(),
            Self::AppTooOld => causes::device_needs_update(),
            Self::AccountNotActive | Self::OtherRefusal(_) | Self::Local(_) => return None,
        })
    }

    /// Interpret a rendezvous control or relay WebSocket close code.
    pub fn from_close_code(code: u16) -> Option<Self> {
        (code == 4011).then_some(Self::AccountDeleted)
    }

    fn from_renewal_refusal(code: String) -> Self {
        match code.as_str() {
            "device_removed" => Self::DeviceRemoved,
            "revoked" => Self::Revoked,
            "account_not_active" => Self::AccountNotActive,
            "account_deleted" => Self::AccountDeleted,
            "signature_invalid" => Self::SignatureInvalid,
            CLIENT_TOO_OLD => Self::AppTooOld,
            _ => Self::OtherRefusal(code),
        }
    }
}

#[cfg(test)]
pub(crate) fn renewal_reply_terminal(reply: HttpReply, challenge: bool) -> Option<TerminalReason> {
    match parse_reply::<serde_json::Value>(reply, challenge, &mut None) {
        Err(Failure::Terminal(code)) => Some(TerminalReason::from_renewal_refusal(code)),
        Err(Failure::Removed(_)) => Some(TerminalReason::DeviceRemoved),
        _ => None,
    }
}

/// Result of a scheduled or forced credential check.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    /// A usable bearer is available; any replacement has been made durable.
    Usable,
    /// The check should be retried no earlier than this instant.
    RetryAt(Instant),
    /// The current credential and configuration cannot complete renewal.
    Terminal,
    /// The signer refused the proof. No proof was submitted.
    Provider(ProviderError),
}

/// The credential that a check asked about, so that a sign-out can never reach
/// a credential installed meanwhile.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckedCredential {
    /// Account named by the bearer.
    pub account_id: String,
    /// The bearer itself. It is a secret and is never logged.
    pub device_token: String,
    /// The replacement named by the removal refusal, when there was one and it
    /// could be read. `None` for a plain removal.
    pub replaced_by: Option<ReplacedBy>,
}

impl std::fmt::Debug for CheckedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedCredential")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// What the service says about the current credential when it is asked without
/// renewing it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStanding {
    /// The service accepts the credential: this device is in the account.
    Accepted,
    /// The device was removed from the account.
    Removed(CheckedCredential),
    /// Another copy of this device took over using the same key.
    SameKeyReplaced(CheckedCredential, crate::device_copy::SameKeyReplacement),
    /// The account's deletion has started.
    AccountDeleted(CheckedCredential),
    /// The service refused the credential for a reason that doesn't prove a
    /// removal, for example because its token was replaced.
    Refused,
    /// There is no usable answer. Asking again later may give one.
    Unanswered,
}

/// Why the control runner must stop using the credential it holds.
pub(crate) enum Withdrawal {
    /// The service said that this device was removed.
    Removed(
        CheckedCredential,
        Option<crate::device_copy::SameKeyReplacement>,
    ),
    /// The host has already signed out.
    SignedOut,
}

/// Serializes timer, approval and expired-token renewal checks for one device.
/// Use one instance for a credential store; after stopping its callers, await
/// shutdown before reusing the store with a replacement instance.
pub struct Renewal {
    store: Arc<dyn CredentialStore>,
    base: Result<String, Failure>,
    identity: Arc<dyn IdentityProvider>,
    signer: Arc<dyn CloudSigner>,
    http: Arc<dyn RenewalHttp>,
    device_copy: Option<crate::device_copy::DeviceCopy>,
    clock: Arc<dyn RenewalClock>,
    state: Mutex<State>,
    terminal: watch::Sender<Option<TerminalReason>>,
    deleted_account: watch::Sender<Option<String>>,
    withdrawal: watch::Sender<Option<Withdrawal>>,
    failed_expiry_ms: std::sync::atomic::AtomicU64,
    work: Arc<Work>,
    warned: Arc<StdMutex<HashSet<RetryReason>>>,
}

/// Safe-to-display refusal for a service operation that required renewal.
#[derive(Debug)]
pub struct ApprovalRenewalRefusal {
    /// Recognized protocol code, or a generic local failure code.
    pub code: &'static str,
    /// HTTP refusal status, if available.
    pub status: Option<u16>,
    /// Wait before retrying, rounded up to whole seconds.
    pub retry_after_s: Option<u64>,
}

impl Renewal {
    /// Build a renewal engine with an injected transport and scheduling clock.
    pub fn new(
        store: Arc<dyn CredentialStore>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        control_url: &str,
        http: Arc<dyn RenewalHttp>,
        clock: Arc<dyn RenewalClock>,
    ) -> Self {
        // Warning history belongs to the process, not to a credential;
        // a successful renewal clears it.
        static WARNED: OnceLock<Arc<StdMutex<HashSet<RetryReason>>>> = OnceLock::new();
        Self {
            store,
            identity,
            signer,
            base: renewal_base(control_url),
            http,
            device_copy: None,
            clock,
            state: Mutex::new(State::default()),
            terminal: watch::channel(None).0,
            deleted_account: watch::channel(None).0,
            withdrawal: watch::channel(None).0,
            failed_expiry_ms: Default::default(),
            work: Arc::new(Work::default()),
            warned: WARNED
                .get_or_init(|| Arc::new(StdMutex::new(HashSet::new())))
                .clone(),
        }
    }

    /// Build a renewal engine with bounded, redirect-free HTTP and the system clock.
    pub fn production(
        store: Arc<dyn CredentialStore>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        control_url: &str,
    ) -> Self {
        let client = crate::internet::http_client_builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build();
        Self::with_client(store, identity, signer, control_url, client)
    }

    /// Builds the production renewal around `client`. A client that could not
    /// be built (for example, no usable TLS backend) must not take the daemon
    /// down: renewal stops as a local terminal state instead, which logs one
    /// ERROR naming the cause and reports `Terminal` to credential-expired
    /// recovery, while the rest of the daemon keeps running.
    fn with_client<E>(
        store: Arc<dyn CredentialStore>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        control_url: &str,
        client: Result<reqwest::Client, E>,
    ) -> Self {
        let clock = Arc::new(WallClock);
        match client {
            Ok(client) => Self::new(
                store,
                identity,
                signer,
                control_url,
                Arc::new(NativeHttp(client)),
                clock,
            ),
            Err(_) => Self {
                base: Err(Failure::LocalTerminal("http_client.build")),
                ..Self::new(
                    store,
                    identity,
                    signer,
                    control_url,
                    Arc::new(NoHttpClient),
                    clock,
                )
            },
        }
    }

    /// Attach an optional copy header to each challenge and renewal request.
    pub fn with_device_copy(mut self, copy: Option<crate::device_copy::DeviceCopy>) -> Self {
        self.device_copy = copy;
        self
    }

    async fn exchange(
        &self,
        old_token: &str,
        old: &Claims,
        same_key: &mut Option<crate::device_copy::SameKeyReplacement>,
    ) -> Result<(String, u64), Failure> {
        let base = self.base.as_ref().map_err(Clone::clone)?;
        if old.x25519_pubkey_hex != self.identity.public_key().to_hex() {
            return Err(Failure::LocalTerminal("exchange.keypair_mismatch"));
        }
        self.signer.public_key().map_err(Failure::Provider)?;
        let mut exhausted = RetryReason::at("exchange.challenge_attempts_exhausted");
        for _ in 0..MAX_CHALLENGES {
            let result = async {
                let challenge: Challenge = parse_reply(
                    self.http
                        .post_with_device_copy(
                            &format!("{base}/challenge"),
                            old_token,
                            None,
                            self.device_copy.as_ref(),
                        )
                        .await
                        .map_err(|failure| retry_transport("challenge.transport", failure))?,
                    true,
                    same_key,
                )?;
                // The expiry is parsed only to check the reply's shape. It is
                // never compared with local time: a device clock running more
                // than the challenge's 300-second life ahead would otherwise
                // discard every valid challenge and never renew. If the
                // challenge really expired, the service answers the renew POST
                // with 409 challenge_expired and the loop fetches a fresh one.
                challenge
                    .expires_at_ms
                    .parse_u64()
                    .map_err(|_| retry_http("challenge.expiry", 200))?;
                let bytes = transcript(old, &challenge)?;
                let body = RenewRequest {
                    challenge_id: challenge.challenge_id,
                    ed25519_sig_hex: hex::encode(
                        self.signer.sign(&bytes).map_err(Failure::Provider)?,
                    ),
                };
                let reply: RenewReply = parse_reply(
                    self.http
                        .post_with_device_copy(
                            base,
                            old_token,
                            Some(body),
                            self.device_copy.as_ref(),
                        )
                        .await
                        .map_err(|failure| retry_transport("renew.transport", failure))?,
                    false,
                    same_key,
                )?;
                let new = claims_at(&reply.device_token, true)?;
                let expiry = reply
                    .token_expires_at_ms
                    .parse_u64()
                    .map_err(|_| retry_http("renew_reply.expiry", 200))?;
                if new.token_id != old.token_id
                    || new.account_id != old.account_id
                    || new.x25519_pubkey_hex != old.x25519_pubkey_hex
                    || new.token_version != old.token_version
                {
                    return Err(retry_http("renew_reply.identity_binding", 200));
                }
                if new.expires_at_ms != reply.token_expires_at_ms {
                    return Err(retry_http("renew_reply.expiry_mismatch", 200));
                }
                // Only the service's own expiries are compared here, never
                // local time: the replacement must outlast the token it
                // replaces.
                if expiry
                    <= old
                        .expires_at_ms
                        .parse_u64()
                        .map_err(|_| retry("current_token.expiry"))?
                {
                    return Err(retry_http("renew_reply.expiry_not_extended", 200));
                }
                Ok((reply.device_token, expiry))
            }
            .await;
            match result {
                Err(Failure::FreshChallenge(reason)) => {
                    exhausted = RetryReason {
                        site: "exchange.challenge_attempts_exhausted",
                        ..reason
                    };
                }
                other => return other,
            }
        }
        Err(Failure::Retry {
            delay: None,
            reason: exhausted,
        })
    }

    /// Return the current terminal reason, if any. Shutdown and signer
    /// provider errors do not set a terminal reason.
    pub fn terminal_reason(&self) -> Option<TerminalReason> {
        self.terminal.borrow().clone()
    }

    /// Subscribe to the current terminal reason, which is `None` until a check
    /// records a reason and resets to `None` when a check observes a different
    /// credential. A new receiver starts with the current value; changes can
    /// coalesce if it falls behind.
    pub fn terminal_changes(&self) -> watch::Receiver<Option<TerminalReason>> {
        self.terminal.subscribe()
    }

    /// Expiry of the credential whose latest renewal failed, without reading
    /// the secret or waiting for the renewal task. Cleared on replacement.
    pub fn failed_renewal_expiry_ms(&self) -> Option<u64> {
        let expiry = self
            .failed_expiry_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        (expiry != 0).then_some(expiry)
    }

    pub(crate) fn deleted_account_changes(&self) -> watch::Receiver<Option<String>> {
        self.deleted_account.subscribe()
    }

    pub(crate) fn withdrawals(&self) -> watch::Receiver<Option<Withdrawal>> {
        self.withdrawal.subscribe()
    }

    /// Take the pending withdrawal, so that it reaches the host only once.
    pub(crate) fn take_withdrawal(&self) -> Option<Withdrawal> {
        let mut taken = None;
        self.withdrawal.send_if_modified(|pending| {
            taken = pending.take();
            false
        });
        taken
    }

    /// Tell a running control client that the host has signed out, so that it
    /// stops using the old credential at once instead of at its next attempt.
    pub fn host_signed_out(&self) {
        self.withdrawal.send_replace(Some(Withdrawal::SignedOut));
    }

    /// Ask the service whether it still accepts the current credential, without
    /// renewing it. A person is waiting for the answer, so this ignores the
    /// retry schedule and any earlier refusal, and leaves both unchanged. It
    /// has no time limit of its own beyond the HTTP client's.
    pub async fn standing(&self) -> CredentialStanding {
        let mut state = self.state.lock().await;
        let Ok(token) = self.current_token(&mut state, None).await else {
            return CredentialStanding::Unanswered;
        };
        self.ask_standing(&mut state, token)
            .await
            .unwrap_or(CredentialStanding::Unanswered)
    }

    /// The service refused a connection that used `refused`, which proves
    /// nothing about a removal: a replaced token is refused the same way. Ask
    /// once. Only a removal or a deleted account changes anything; a failed
    /// attempt follows the retry schedule that renewal already has.
    pub(crate) async fn check_after_refused_connection(
        &self,
        refused: &str,
        control_work: &Arc<Work>,
    ) {
        let mut state = self.state.lock().await;
        let Ok(token) = self.current_token(&mut state, Some(control_work)).await else {
            return;
        };
        let stopped = matches!(
            *self.terminal.borrow(),
            Some(TerminalReason::DeviceRemoved | TerminalReason::AccountDeleted)
        );
        let waiting = state
            .next_attempt
            .is_some_and(|deadline| deadline > Instant::now());
        if token != refused || stopped || waiting {
            return;
        }
        if let Err(failure @ Failure::Retry { .. }) = self.ask_standing(&mut state, token).await {
            self.retry_later(&mut state, failure);
        }
    }

    /// One challenge request. The challenge itself is not used: it expires by
    /// itself, and answering it would renew the credential.
    async fn ask_standing(
        &self,
        state: &mut State,
        device_token: String,
    ) -> Result<CredentialStanding, Failure> {
        let base = self.base.as_ref().map_err(Clone::clone)?;
        let Ok(account_id) = crate::enrollment::enrollment_account(&device_token) else {
            return Ok(CredentialStanding::Refused);
        };
        let reply = self
            .http
            .post_with_device_copy(
                &format!("{base}/challenge"),
                &device_token,
                None,
                self.device_copy.as_ref(),
            )
            .await
            .map_err(|failure| retry_transport("challenge.transport", failure))?;
        let checked = CheckedCredential {
            account_id,
            device_token,
            replaced_by: None,
        };
        let status = reply.status;
        let mut same_key = None;
        match parse_reply::<Challenge>(reply, true, &mut same_key) {
            Ok(_) => Ok(CredentialStanding::Accepted),
            Err(Failure::Removed(replaced_by)) => {
                let refusal =
                    RetryReason::http("challenge.refusal", status, Some("device_removed"));
                state.refusal = Some(refusal);
                let checked = CheckedCredential {
                    replaced_by,
                    ..checked
                };
                self.record_terminal(TerminalReason::DeviceRemoved, checked.clone(), same_key);
                Ok(match same_key {
                    Some(by) => CredentialStanding::SameKeyReplaced(checked, by),
                    None => CredentialStanding::Removed(checked),
                })
            }
            Err(Failure::Terminal(code)) => {
                let refusal = RetryReason::http("challenge.refusal", status, Some(&code));
                let reason = TerminalReason::from_renewal_refusal(code);
                let standing = match reason {
                    TerminalReason::DeviceRemoved => CredentialStanding::Removed(checked.clone()),
                    TerminalReason::AccountDeleted => {
                        CredentialStanding::AccountDeleted(checked.clone())
                    }
                    _ => return Ok(CredentialStanding::Refused),
                };
                state.refusal = Some(refusal);
                self.record_terminal(reason, checked, None);
                Ok(standing)
            }
            Err(failure) => Err(failure),
        }
    }

    /// Attribute a final reason to the credential that was checked, not to one
    /// that a concurrent sign-in may have installed.
    fn record_terminal(
        &self,
        reason: TerminalReason,
        checked: CheckedCredential,
        same_key: Option<crate::device_copy::SameKeyReplacement>,
    ) {
        match reason {
            TerminalReason::AccountDeleted => {
                self.deleted_account.send_replace(Some(checked.account_id));
            }
            TerminalReason::DeviceRemoved => {
                self.withdrawal
                    .send_replace(Some(Withdrawal::Removed(checked, same_key)));
            }
            _ => {}
        }
        self.terminal.send_replace(Some(reason));
    }

    /// Check the renewal schedule, or request a renewal if this bearer has not
    /// already been renewed by this instance.
    pub async fn check(&self, force: bool) -> CheckOutcome {
        let mut state = self.state.lock().await;
        self.check_locked(force, None, &mut state, None).await
    }

    pub(crate) async fn check_after_rejection(
        &self,
        rejected: Option<&str>,
        control_work: &Arc<Work>,
    ) -> CheckOutcome {
        let mut state = self.state.lock().await;
        self.check_locked(true, rejected, &mut state, Some(control_work))
            .await
    }

    /// Make sure that the bearer is still valid by this device's clock, and renew it only if it
    /// isn't. The service renews the bearer of a device at most once an hour, so a renewal that
    /// nobody needs can refuse a request that would have worked.
    pub async fn ensure_unexpired(&self) -> Result<(), ApprovalRenewalRefusal> {
        {
            let mut state = self.state.lock().await;
            if let Ok(token) = self.current_token(&mut state, None).await {
                let expiry = claims(&token)
                    .ok()
                    .and_then(|claims| claims.expires_at_ms.parse_u64().ok());
                let valid = expiry.is_some_and(|at| at > self.clock.now_ms() + REQUEST_MARGIN_MS);
                if valid && self.terminal.borrow().is_none() {
                    return Ok(());
                }
            }
        }
        self.check_for_approval().await
    }

    /// Force a check and translate a failure into a service-facing refusal.
    pub async fn check_for_approval(&self) -> Result<(), ApprovalRenewalRefusal> {
        self.check_approval(None).await
    }

    /// Renew the bearer refused by an approval request, or reuse a newer bearer.
    pub async fn check_for_approval_after_rejection(
        &self,
        rejected: &str,
    ) -> Result<(), ApprovalRenewalRefusal> {
        self.check_approval(Some(rejected)).await
    }

    async fn check_approval(&self, rejected: Option<&str>) -> Result<(), ApprovalRenewalRefusal> {
        let mut state = self.state.lock().await;
        let outcome = self.check_locked(true, rejected, &mut state, None).await;
        if outcome == CheckOutcome::Usable {
            return Ok(());
        }
        let retry_after_s = match outcome {
            CheckOutcome::RetryAt(deadline) => {
                let delay = deadline.saturating_duration_since(Instant::now());
                Some(delay.as_secs() + u64::from(delay.subsec_nanos() != 0))
            }
            _ => None,
        };
        Err(ApprovalRenewalRefusal {
            code: state
                .refusal
                .and_then(|r| r.refusal_code)
                .unwrap_or_else(|| {
                    if state.refusal.and_then(|r| r.http_status) == Some(429) {
                        "rate_limited"
                    } else {
                        "renewal_unavailable"
                    }
                }),
            status: state.refusal.and_then(|r| r.http_status),
            retry_after_s,
        })
    }

    /// Read the bearer in use and start afresh if it is a new one. `Err` is the
    /// outcome of a check that can't go on without a bearer.
    async fn current_token(
        &self,
        state: &mut State,
        runner_work: Option<&Arc<Work>>,
    ) -> Result<String, CheckOutcome> {
        let store = Arc::clone(&self.store);
        let credential = self
            .work
            .blocking_tracked_by(runner_work, move || {
                if store.renewal_blocked()? {
                    return Ok(None);
                }
                store.persist_renewal()?;
                store.renewal_token().map(Some)
            })
            .await;
        let token = match credential {
            Ok(Ok(Some(token))) => token,
            Ok(Ok(None)) => return Err(CheckOutcome::RetryAt(Instant::now() + CHECK_INTERVAL)),
            Ok(Err(crate::StoreError::Backend(_))) | Ok(Err(crate::StoreError::Unsupported)) => {
                return Err(self.retry_later(state, retry("credential.read")));
            }
            Err(crate::CoordinatorError::Stopped) => return Err(CheckOutcome::Terminal),
            Err(_) => return Err(self.retry_later(state, retry("credential.read_task"))),
        };
        if state.pending_replacement.take().as_ref() == Some(&token) {
            // The read above could only succeed after the exact replacement was
            // persisted. A forced check must not send a second cloud exchange.
            self.record_success(state, token.clone(), None);
        }
        if state.observed_token.as_ref() != Some(&token) {
            self.failed_expiry_ms
                .store(0, std::sync::atomic::Ordering::Relaxed);
            *state = State {
                observed_token: Some(token.clone()),
                failed_attempts: state.failed_attempts,
                ..State::default()
            };
            self.terminal
                .send_if_modified(|reason| reason.take().is_some());
        }
        Ok(token)
    }

    async fn check_locked(
        &self,
        force: bool,
        rejected: Option<&str>,
        state: &mut State,
        runner_work: Option<&Arc<Work>>,
    ) -> CheckOutcome {
        let token = match self.current_token(state, runner_work).await {
            Ok(token) => token,
            Err(outcome) => return outcome,
        };
        // A concurrent renewal or sign-in may already have replaced the bearer
        // that the control socket presented. A past renewal of the rejected
        // bearer itself does not mean it is still usable.
        if rejected.is_some_and(|rejected| rejected != token) && claims(&token).is_ok() {
            return CheckOutcome::Usable;
        }
        if let Some(error) = state.provider_error {
            return CheckOutcome::Provider(error);
        }
        if self.terminal.borrow().is_some() {
            return CheckOutcome::Terminal;
        }
        if let Some(deadline) = state
            .next_attempt
            .filter(|deadline| *deadline > Instant::now())
        {
            return CheckOutcome::RetryAt(deadline);
        }
        let old = match claims(&token) {
            Ok(old) => old,
            Err(failure) => return self.retry_later(state, failure),
        };
        let expiry = match old.expires_at_ms.parse_u64() {
            Ok(expiry) => expiry,
            Err(_) => return self.retry_later(state, retry("current_token.expiry")),
        };
        // Only the scheduled check uses the local clock. Explicit service
        // rejection takes precedence over the last successful renewal.
        if (!force && expiry.saturating_sub(self.clock.now_ms()) > RENEW_WINDOW_MS)
            || (force && rejected.is_none() && state.renewed_token.as_ref() == Some(&token))
        {
            return CheckOutcome::Usable;
        }
        let mut same_key = None;
        let exchange = self.exchange(&token, &old, &mut same_key).await;
        if exchange.is_err() {
            self.failed_expiry_ms
                .store(expiry, std::sync::atomic::Ordering::Relaxed);
        }
        match exchange {
            Ok((new_token, expiry)) => {
                let store = Arc::clone(&self.store);
                let replacement = new_token.clone();
                let told_copy = self.device_copy.is_some();
                state.pending_replacement = Some(new_token.clone());
                let write = self
                    .work
                    .blocking_tracked_by(runner_work, move || {
                        if told_copy {
                            store.account_contact_succeeded();
                        }
                        store.renew(&token, replacement)
                    })
                    .await;
                if !matches!(write, Ok(Ok(true)) | Err(crate::CoordinatorError::Stopped)) {
                    self.failed_expiry_ms
                        .store(expiry, std::sync::atomic::Ordering::Relaxed);
                }
                match write {
                    Ok(Ok(true)) => self.record_success(state, new_token, Some(expiry)),
                    Ok(Ok(false)) => {
                        state.pending_replacement = None;
                        return self.retry_later(state, retry("credential.write"));
                    }
                    Ok(Err(_)) => return self.retry_later(state, retry("credential.write")),
                    Err(crate::CoordinatorError::Stopped) => return CheckOutcome::Terminal,
                    Err(_) => return self.retry_later(state, retry("credential.write_task")),
                }
                CheckOutcome::Usable
            }
            Err(Failure::Provider(error)) => {
                state.provider_error = Some(error);
                state.refusal = None;
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                let site = if error == ProviderError::MissingSigner {
                    "exchange.missing_signing_key"
                } else {
                    "exchange.signing_provider"
                };
                tracing::error!(target: "rdv-renew", reason = site, peer_id = %self.identity.public_key().fingerprint(), "rendezvous device credential renewal cannot run on this device; renewal stops until the credential changes");
                CheckOutcome::Provider(error)
            }
            Err(Failure::Removed(replaced_by)) => {
                state.refusal = Some(RetryReason::http(
                    "renew.refusal",
                    401,
                    Some("device_removed"),
                ));
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                tracing::error!(target: "rdv-renew", code = "device_removed", "rendezvous device credential renewal refused");
                self.record_terminal(
                    TerminalReason::DeviceRemoved,
                    CheckedCredential {
                        account_id: old.account_id,
                        device_token: token,
                        replaced_by,
                    },
                    same_key,
                );
                CheckOutcome::Terminal
            }
            Err(Failure::Terminal(code)) => {
                state.refusal = Some(RetryReason::http(
                    "renew.refusal",
                    match code.as_str() {
                        "account_not_active" | "account_deleted" => 403,
                        CLIENT_TOO_OLD => 426,
                        _ => 401,
                    },
                    Some(&code),
                ));
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                tracing::error!(target: "rdv-renew", code = code.as_str(), "rendezvous device credential renewal refused");
                self.record_terminal(
                    TerminalReason::from_renewal_refusal(code),
                    CheckedCredential {
                        account_id: old.account_id,
                        device_token: token,
                        replaced_by: None,
                    },
                    None,
                );
                CheckOutcome::Terminal
            }
            Err(Failure::LocalTerminal(site)) => {
                state.refusal = None;
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                tracing::error!(target: "rdv-renew", reason = site, peer_id = %self.identity.public_key().fingerprint(), "rendezvous device credential renewal cannot run on this device; renewal stops until the credential changes");
                self.terminal
                    .send_replace(Some(TerminalReason::Local(site)));
                CheckOutcome::Terminal
            }
            Err(failure @ Failure::Retry { .. }) => self.retry_later(state, failure),
            Err(Failure::FreshChallenge(reason)) => self.retry_later(
                state,
                Failure::Retry {
                    delay: None,
                    reason,
                },
            ),
        }
    }

    fn record_success(&self, state: &mut State, token: String, expiry: Option<u64>) {
        self.failed_expiry_ms
            .store(0, std::sync::atomic::Ordering::Relaxed);
        let expiry = expiry.or_else(|| claims(&token).ok()?.expires_at_ms.parse_u64().ok());
        let failed_attempts = state.failed_attempts;
        *state = State {
            observed_token: Some(token.clone()),
            renewed_token: Some(token),
            ..State::default()
        };
        // Warning history is scoped to a failure streak, not to process uptime.
        self.warned.lock().unwrap().clear();
        let expiry = expiry.map(expiry_date).unwrap_or_default();
        if failed_attempts > 0 {
            tracing::info!(target: "rdv-renew", failure_count = failed_attempts, expiry = %expiry, peer_id = %self.identity.public_key().fingerprint(), "rendezvous device credential renewal recovered");
        } else {
            tracing::info!(target: "rdv-renew", expiry = %expiry, "rendezvous device credential renewed");
        }
    }

    fn retry_later(&self, state: &mut State, failure: Failure) -> CheckOutcome {
        let Failure::Retry {
            delay: minimum,
            reason,
        } = failure
        else {
            unreachable!("retry scheduling requires a retryable failure")
        };
        let backoff = state.backoff.unwrap_or(INITIAL_BACKOFF);
        state.backoff = Some((backoff * 2).min(MAX_BACKOFF));
        // A server delay replaces our backoff, whether shorter or longer, as
        // rdv-wire.md says ("take precedence"). It is capped at
        // MAX_RETRY_AFTER, and even a zero delay waits one second.
        let delay = minimum
            .map_or(backoff, |delay| delay.min(MAX_RETRY_AFTER))
            .max(Duration::from_secs(1));
        let now = Instant::now();
        let deadline = now.checked_add(delay).unwrap_or(now + CHECK_INTERVAL);
        state.next_attempt = Some(deadline);
        state.refusal = Some(reason);
        state.failed_attempts = state.failed_attempts.saturating_add(1);
        if self.warned.lock().unwrap().insert(reason) {
            tracing::warn!(target: "rdv-renew", reason = reason.site, http_status = ?reason.http_status, refusal_code = reason.refusal_code.unwrap_or("none"), transport = ?reason.transport, retry_after_ms = (deadline - now).as_millis(), peer_id = %self.identity.public_key().fingerprint(), "rendezvous device credential renewal will retry");
        }
        CheckOutcome::RetryAt(deadline)
    }

    /// Run startup and periodic checks until cancellation or engine shutdown,
    /// then wait for this runner's started blocking calls to finish.
    pub async fn run(&self, shutdown: &CancellationToken) {
        self.run_scheduled(shutdown, None).await;
    }

    pub(crate) async fn run_scheduled(
        &self,
        shutdown: &CancellationToken,
        enabled: Option<watch::Receiver<bool>>,
    ) {
        // A cancelled check can leave a blocking call holding the credential
        // store. Drain those calls without stopping renewal for other callers.
        let scheduled_work = Arc::new(Work::default());
        self.schedule(shutdown, enabled, &scheduled_work).await;
        scheduled_work.drain().await;
    }

    async fn schedule(
        &self,
        shutdown: &CancellationToken,
        mut enabled: Option<watch::Receiver<bool>>,
        scheduled_work: &Arc<Work>,
    ) {
        loop {
            // Starting a scheduled check can read the vault. When control is
            // parked, wait for enrollment rather than waking on a timer.
            if let Some(enabled) = &mut enabled {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = self.work.stopping() => return,
                    result = enabled.wait_for(|enabled| *enabled) => if result.is_err() { return; },
                }
            }
            let result = tokio::select! {
                () = shutdown.cancelled() => return,
                () = self.work.stopping() => return,
                result = async {
                    let mut state = self.state.lock().await;
                    self.check_locked(false, None, &mut state, Some(scheduled_work)).await
                } => result,
            };
            if enabled.is_none()
                && result == CheckOutcome::Terminal
                && self.terminal_reason() == Some(TerminalReason::AccountDeleted)
            {
                return;
            }
            let deadline = match result {
                CheckOutcome::RetryAt(deadline) => deadline.min(Instant::now() + CHECK_INTERVAL),
                _ => Instant::now() + CHECK_INTERVAL,
            };
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = self.work.stopping() => return,
                () = tokio::time::sleep_until(deadline) => {},
            }
        }
    }

    /// Fence new store work and wait for already-started blocking calls to finish.
    pub async fn shutdown(&self) {
        self.work.drain().await;
    }
}

fn expiry_date(ms: u64) -> String {
    let days = (ms / DAY_MS) as i64 + 719468;
    let era = days / 146097;
    let day_of_era = days - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let seconds = ms / 1000;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub mod test_probes {
    pub use super::failure::{Failure, RetryReason};
    use super::*;

    pub fn parse_wire_reply(reply: HttpReply, challenge: bool) -> Option<Failure> {
        if challenge {
            parse_reply::<Challenge>(reply, true, &mut None).err()
        } else {
            parse_reply::<RenewReply>(reply, false, &mut None).err()
        }
    }

    pub fn retry_once(renewal: &Renewal, site: &'static str) {
        renewal.retry_later(&mut State::default(), retry(site));
    }

    pub const DAY_MS: u64 = super::DAY_MS;
    pub const RENEW_WINDOW_MS: u64 = super::RENEW_WINDOW_MS;
    pub const CHECK_INTERVAL: Duration = super::CHECK_INTERVAL;
    pub const INITIAL_BACKOFF: Duration = super::INITIAL_BACKOFF;
    pub const MAX_BACKOFF: Duration = super::MAX_BACKOFF;
    pub const MAX_RETRY_AFTER: Duration = super::MAX_RETRY_AFTER;
    pub const MAX_CHALLENGES: usize = super::MAX_CHALLENGES;
    pub const MAX_REPLY_BODY: usize = super::MAX_REPLY_BODY;

    pub fn isolated(mut renewal: Renewal) -> Arc<Renewal> {
        renewal.warned = Arc::new(StdMutex::default());
        Arc::new(renewal)
    }

    pub fn shares_warning_history(a: &Renewal, b: &Renewal) -> bool {
        Arc::ptr_eq(&a.warned, &b.warned)
    }

    pub fn now_ms(renewal: &Renewal) -> u64 {
        renewal.clock.now_ms()
    }

    pub async fn observed_token(renewal: &Renewal) -> Option<String> {
        renewal.state.lock().await.observed_token.clone()
    }

    pub fn override_base(renewal: &mut Renewal, control_url: &str) {
        renewal.base = renewal_base(control_url);
    }

    pub fn base(renewal: &Renewal) -> Option<&str> {
        renewal.base.as_ref().ok().map(String::as_str)
    }

    pub fn expiry_date(ms: u64) -> String {
        super::expiry_date(ms)
    }

    pub fn claim_key(token: &str) -> Option<String> {
        claims(token).ok().map(|claims| claims.x25519_pubkey_hex)
    }

    pub fn challenge_transcript(token: &str, reply: HttpReply) -> Vec<u8> {
        let old = claims(token).expect("valid device token fixture");
        let challenge = parse_reply(reply, true, &mut None).expect("valid challenge fixture");
        transcript(&old, &challenge).expect("valid transcript fixture")
    }

    pub fn native_http(client: reqwest::Client) -> impl RenewalHttp {
        NativeHttp(client)
    }

    pub fn with_client<E>(
        store: Arc<dyn CredentialStore>,
        identity: Arc<dyn IdentityProvider>,
        signer: Arc<dyn CloudSigner>,
        control_url: &str,
        client: Result<reqwest::Client, E>,
    ) -> Renewal {
        Renewal::with_client(store, identity, signer, control_url, client)
    }
}
