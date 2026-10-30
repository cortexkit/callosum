//! Possession-proved renewal of the enrolled rendezvous device credential.
//! Local expiry is a scheduling hint; only the service authorizes renewal.

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::identity::DeviceKeypair;
use fed_core::rdv::DecimalString;
use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::rdv_control::{load_credential, update_credential, RendezvousCredential};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const RENEW_WINDOW_MS: u64 = 30 * DAY_MS;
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
pub(crate) trait RenewalHttp: Send + Sync {
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure>;
}

pub(crate) struct HttpReply {
    pub(crate) status: u16,
    pub(crate) retry_after_s: Option<u64>,
    pub(crate) body: Vec<u8>,
}

#[derive(Clone, Serialize)]
pub(crate) struct RenewRequest {
    pub(crate) challenge_id: String,
    pub(crate) ed25519_sig_hex: String,
}

/// Why an HTTP exchange produced no reply. Only the kind is kept: reqwest's
/// error text can include the request URL, and renewal diagnostics never
/// carry anything the server or the network supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TransportFailure {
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
        let mut request = self.0.post(url).bearer_auth(bearer);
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

pub(crate) trait RenewalClock: Send + Sync {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RetryReason {
    site: &'static str,
    http_status: Option<u16>,
    refusal_code: Option<&'static str>,
    transport: Option<TransportFailure>,
}

impl RetryReason {
    fn at(site: &'static str) -> Self {
        Self {
            site,
            http_status: None,
            refusal_code: None,
            transport: None,
        }
    }

    fn transport(site: &'static str, failure: TransportFailure) -> Self {
        Self {
            transport: Some(failure),
            ..Self::at(site)
        }
    }

    fn http(site: &'static str, status: u16, code: Option<&str>) -> Self {
        // Server strings are untrusted and may echo credentials. Only known
        // protocol codes can enter diagnostics or the process-wide dedup set.
        let refusal_code = code.map(|code| match code {
            "auth_failed" => "auth_failed",
            "revoked" => "revoked",
            "device_removed" => "device_removed",
            "account_not_active" => "account_not_active",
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
enum Failure {
    Terminal(String),
    /// This device can never complete a renewal with its current credential
    /// and configuration: the control URL has no usable renewal endpoint, or
    /// the token is bound to a different key, or the device key has no signing
    /// half. Retrying cannot help, so renewal stops until the credential
    /// changes. The string names the local cause in the log.
    LocalTerminal(&'static str),
    FreshChallenge(RetryReason),
    Retry {
        delay: Option<Duration>,
        reason: RetryReason,
    },
}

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
pub(crate) enum TokenDefect {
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

/// Decodes the claims of a device token: the one decoder for renewal and the
/// rendezvous control session, so a token one of them can read is never
/// refused by the other. The seal is not verified: the token is the
/// service's credential, and decoding it is not verification (rdv-wire.md
/// §3.3). Claim values are not validated here either; renewal checks the
/// fields it signs before building its proof.
pub(crate) fn decode_token_claims<T: serde::de::DeserializeOwned>(
    token: &str,
) -> Result<T, TokenDefect> {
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

fn parse_reply<T: serde::de::DeserializeOwned>(
    reply: HttpReply,
    challenge_step: bool,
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
    // rdv-wire.md gives a Retry-After header precedence over our backoff for
    // every retryable failure. A proxy or CDN in front of the service can
    // answer 429 or 503 with an HTML or empty body, so the header must be
    // honoured even when the body is not a refusal object.
    let header_delay = reply.retry_after_s.map(Duration::from_secs);
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
        retry_after_s: Option<u64>,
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
    match (reply.status, refusal.error.as_str()) {
        (401, "auth_failed" | "revoked") if challenge_step => Err(Failure::Terminal(refusal.error)),
        // The signature is only checked on the renew POST. The challenge
        // endpoint has no proof to refuse, so the same code there is an
        // unknown refusal and backs off like one.
        (401, "signature_invalid") if !challenge_step => Err(Failure::Terminal(refusal.error)),
        (401, "device_removed") | (403, "account_not_active") => {
            Err(Failure::Terminal(refusal.error))
        }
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
    terminal: bool,
    next_attempt: Option<Instant>,
    backoff: Option<Duration>,
    renewed_token: Option<String>,
    failed_attempts: u64,
    refusal: Option<RetryReason>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CheckOutcome {
    Usable,
    RetryAt(Instant),
    Terminal,
}

/// One instance is shared by the timer, approval operations and expired-token
/// recovery on control WebSocket connections. Holding its mutex through an
/// exchange prevents duplicate challenges and ensures all callers observe the
/// same terminal refusal and retry deadline.
pub struct Renewal {
    path: PathBuf,
    base: Result<String, Failure>,
    keypair: Arc<DeviceKeypair>,
    http: Arc<dyn RenewalHttp>,
    clock: Arc<dyn RenewalClock>,
    state: Mutex<State>,
    warned: Arc<StdMutex<HashSet<RetryReason>>>,
}

pub(crate) struct ApprovalRenewalRefusal {
    pub code: &'static str,
    pub status: Option<u16>,
    pub retry_after_s: Option<u64>,
}

impl Renewal {
    pub(crate) fn new(
        path: PathBuf,
        control_url: &str,
        keypair: Arc<DeviceKeypair>,
        http: Arc<dyn RenewalHttp>,
        clock: Arc<dyn RenewalClock>,
    ) -> Self {
        // Warning history belongs to the process, not to a credential;
        // a successful renewal clears it.
        static WARNED: OnceLock<Arc<StdMutex<HashSet<RetryReason>>>> = OnceLock::new();
        Self {
            path,
            base: renewal_base(control_url),
            keypair,
            http,
            clock,
            state: Mutex::new(State::default()),
            warned: WARNED
                .get_or_init(|| Arc::new(StdMutex::new(HashSet::new())))
                .clone(),
        }
    }

    pub fn production(path: PathBuf, control_url: &str, keypair: Arc<DeviceKeypair>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build();
        Self::with_client(path, control_url, keypair, client)
    }

    /// Builds the production renewal around `client`. A client that could not
    /// be built (for example, no usable TLS backend) must not take the daemon
    /// down: renewal stops as a local terminal state instead, which logs one
    /// ERROR naming the cause and reports `Terminal` to credential-expired
    /// recovery, while the rest of the daemon keeps running.
    fn with_client<E>(
        path: PathBuf,
        control_url: &str,
        keypair: Arc<DeviceKeypair>,
        client: Result<reqwest::Client, E>,
    ) -> Self {
        let clock = Arc::new(WallClock);
        match client {
            Ok(client) => Self::new(
                path,
                control_url,
                keypair,
                Arc::new(NativeHttp(client)),
                clock,
            ),
            Err(_) => Self {
                base: Err(Failure::LocalTerminal("http_client.build")),
                ..Self::new(path, control_url, keypair, Arc::new(NoHttpClient), clock)
            },
        }
    }

    async fn exchange(&self, old_token: &str, old: &Claims) -> Result<(String, u64), Failure> {
        let base = self.base.as_ref().map_err(Clone::clone)?;
        if old.x25519_pubkey_hex != self.keypair.public().to_hex() {
            return Err(Failure::LocalTerminal("exchange.keypair_mismatch"));
        }
        let signing = self
            .keypair
            .require_cloud_signing_key()
            .map_err(|_| Failure::LocalTerminal("exchange.missing_signing_key"))?;
        let mut exhausted = RetryReason::at("exchange.challenge_attempts_exhausted");
        for _ in 0..MAX_CHALLENGES {
            let result = async {
                let challenge: Challenge = parse_reply(
                    self.http
                        .post(&format!("{base}/challenge"), old_token, None)
                        .await
                        .map_err(|failure| retry_transport("challenge.transport", failure))?,
                    true,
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
                    ed25519_sig_hex: hex::encode(signing.sign(&bytes)),
                };
                let reply: RenewReply = parse_reply(
                    self.http
                        .post(base, old_token, Some(body))
                        .await
                        .map_err(|failure| retry_transport("renew.transport", failure))?,
                    false,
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

    pub(crate) async fn check(&self, force: bool) -> CheckOutcome {
        let mut state = self.state.lock().await;
        self.check_locked(force, &mut state).await
    }

    pub(crate) async fn check_for_approval(&self) -> Result<(), ApprovalRenewalRefusal> {
        let mut state = self.state.lock().await;
        let outcome = self.check_locked(true, &mut state).await;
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

    async fn check_locked(&self, force: bool, state: &mut State) -> CheckOutcome {
        let path = self.path.clone();
        let keypair = Arc::clone(&self.keypair);
        let credential = crate::blocking::run_blocking("rendezvous renewal read", move || {
            if crate::rdv_pending::waiting_for_approval(&path, &keypair)? {
                return Ok(None);
            }
            load_credential(&path).map(Some)
        })
        .await;
        let snapshot = match credential {
            Ok(Ok(Some(credential))) => credential,
            Ok(Ok(None)) => return CheckOutcome::RetryAt(Instant::now() + CHECK_INTERVAL),
            Ok(Err(_)) => return self.retry_later(state, retry("credential.read")),
            Err(_) => return self.retry_later(state, retry("credential.read_task")),
        };
        let token = snapshot.device_token.clone();
        if state.observed_token.as_ref() != Some(&token) {
            *state = State {
                observed_token: Some(token.clone()),
                failed_attempts: state.failed_attempts,
                ..State::default()
            };
        }
        if state.terminal {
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
        // Local time only schedules the timer's renewal. A forced check comes
        // from credential-expired recovery; it skips the service only when this
        // instance has already renewed exactly this token, for example when
        // the timer renewed it while the refused session was still open.
        // Whether that token is still valid is not judged on the local clock:
        // the next dial lets the service decide.
        if (!force && expiry.saturating_sub(self.clock.now_ms()) > RENEW_WINDOW_MS)
            || (force && state.renewed_token.as_ref() == Some(&token))
        {
            return CheckOutcome::Usable;
        }
        match self.exchange(&token, &old).await {
            Ok((new_token, expiry)) => {
                let path = self.path.clone();
                let replacement = new_token.clone();
                let write = crate::blocking::run_blocking("rendezvous renewal write", move || {
                    commit_renewal(&path, &snapshot, replacement)
                })
                .await;
                match write {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return self.retry_later(state, retry("credential.write")),
                    Err(_) => return self.retry_later(state, retry("credential.write_task")),
                }
                let failed_attempts = state.failed_attempts;
                *state = State {
                    observed_token: Some(new_token.clone()),
                    renewed_token: Some(new_token),
                    ..State::default()
                };
                // Warnings are deduplicated within a failure streak only. A
                // reason that returns after a successful renewal, weeks later,
                // is a new problem and must reach WARN again.
                self.warned.lock().unwrap().clear();
                if failed_attempts > 0 {
                    tracing::info!(target: "rdv-renew", "rendezvous device credential renewal recovered; failed_attempts={failed_attempts}; expiry {}; device={}", expiry_date(expiry), self.keypair.public().fingerprint());
                } else {
                    tracing::info!(target: "rdv-renew", "rendezvous device credential renewed; expiry {}", expiry_date(expiry));
                }
                CheckOutcome::Usable
            }
            Err(Failure::Terminal(code)) => {
                state.terminal = true;
                state.refusal = Some(RetryReason::http(
                    "renew.refusal",
                    if code == "account_not_active" {
                        403
                    } else {
                        401
                    },
                    Some(&code),
                ));
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                tracing::error!(target: "rdv-renew", "rendezvous device credential renewal refused: {code}");
                CheckOutcome::Terminal
            }
            Err(Failure::LocalTerminal(site)) => {
                // Stored like a service refusal: a changed credential resets
                // the state above, so a re-enrolled device is evaluated again.
                state.terminal = true;
                state.refusal = None;
                state.failed_attempts = state.failed_attempts.saturating_add(1);
                tracing::error!(target: "rdv-renew", "rendezvous device credential renewal cannot run on this device: reason={site}; renewal stops until the credential changes; device={}", self.keypair.public().fingerprint());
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
            tracing::warn!(target: "rdv-renew", "rendezvous device credential renewal retry: reason={} http_status={:?} refusal_code={:?} transport={:?}; next attempt in {}s; device={}", reason.site, reason.http_status, reason.refusal_code, reason.transport, (deadline - now).as_secs(), self.keypair.public().fingerprint());
        }
        CheckOutcome::RetryAt(deadline)
    }

    pub(crate) async fn run(&self, shutdown: &CancellationToken) {
        loop {
            let result = tokio::select! {
                () = shutdown.cancelled() => return,
                result = self.check(false) => result,
            };
            let deadline = match result {
                CheckOutcome::RetryAt(deadline) => deadline.min(Instant::now() + CHECK_INTERVAL),
                _ => Instant::now() + CHECK_INTERVAL,
            };
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep_until(deadline) => {},
            }
        }
    }
}

fn commit_renewal(
    path: &std::path::Path,
    snapshot: &RendezvousCredential,
    replacement: String,
) -> Result<(), String> {
    update_credential(path, |current| {
        // An operator may have enrolled another device while HTTP was
        // in flight. Never overwrite that replacement with our reply.
        if current.device_token != snapshot.device_token {
            return Err("credential changed during renewal".into());
        }
        current.device_token = replacement;
        Ok(())
    })
}

// Gregorian civil-date conversion keeps the success log human-readable without
// a new time dependency. Only the public expiry is logged, never the credential.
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rdv_control::{write_credential, DeviceJoinedNotice};
    use ed25519_dalek::{Signature, VerifyingKey};
    use fed_core::rdv::{AccountSigningKeyPair, LocalTombstoneRecord};
    use std::{collections::VecDeque, sync::Mutex as StdMutex};

    const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const TOKEN_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    const CHALLENGE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
    const NOW: u64 = 1_800_000_000_000;
    const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // Renewal must not depend on the device's wall clock, and local failures
    // and server delays must not freeze it. Kept in its own file.
    mod clock_and_recovery {
        include!("rdv_renew_clock_tests.rs");
    }

    // Server delays, refusal classes, warning deduplication, transport
    // failure kinds, the token decoder shared with rendezvous control, and a
    // missing HTTP client. Kept in its own file.
    mod hygiene {
        include!("rdv_renew_hygiene_tests.rs");
    }

    fn isolated_renewal(mut renewal: Renewal) -> Arc<Renewal> {
        // Parallel unit tests represent independent daemon runs. Give each
        // harness its own warning history without changing production wiring.
        renewal.warned = Arc::new(StdMutex::new(HashSet::new()));
        Arc::new(renewal)
    }

    type RecordedRequest = (String, String, Option<RenewRequest>);
    pub(crate) struct FakeHttp {
        replies: StdMutex<VecDeque<Result<HttpReply, TransportFailure>>>,
        requests: StdMutex<Vec<RecordedRequest>>,
        on_renew: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl FakeHttp {
        pub(crate) fn new() -> Self {
            Self {
                replies: StdMutex::new(VecDeque::new()),
                requests: StdMutex::new(Vec::new()),
                on_renew: StdMutex::new(None),
            }
        }
        pub(crate) fn push(&self, reply: Result<HttpReply, TransportFailure>) {
            self.replies.lock().unwrap().push_back(reply);
        }
        pub(crate) fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl RenewalHttp for FakeHttp {
        async fn post(
            &self,
            url: &str,
            bearer: &str,
            body: Option<RenewRequest>,
        ) -> Result<HttpReply, TransportFailure> {
            if body.is_some() {
                if let Some(hook) = self.on_renew.lock().unwrap().take() {
                    hook();
                }
            }
            self.requests
                .lock()
                .unwrap()
                .push((url.into(), bearer.into(), body));
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected renewal HTTP request")
        }
    }

    struct PausedClock {
        origin: Instant,
    }
    impl RenewalClock for PausedClock {
        fn now_ms(&self) -> u64 {
            NOW + self.origin.elapsed().as_millis() as u64
        }
    }

    pub(crate) struct Harness {
        root: PathBuf,
        pub(crate) path: PathBuf,
        pub(crate) keypair: Arc<DeviceKeypair>,
        pub(crate) http: Arc<FakeHttp>,
        pub(crate) renewal: Arc<Renewal>,
        pub(crate) original: RendezvousCredential,
    }

    impl Harness {
        pub(crate) fn new(remaining_ms: i64) -> Self {
            let root = std::env::temp_dir().join(format!("rdv-renew-{}", uuid::Uuid::new_v4()));
            let path = root.join("fed-device-token.json");
            let keypair = Arc::new(DeviceKeypair::generate().unwrap());
            let original = RendezvousCredential {
                device_token: token(&keypair, NOW.checked_add_signed(remaining_ms).unwrap()),
                account_signing_key: AccountSigningKeyPair::from_seed("pin", [9; 32]).pin(),
                device_joined: vec![DeviceJoinedNotice {
                    fingerprint: "joined".into(),
                    x25519_pubkey_hex: "11".repeat(32),
                    name: "peer".into(),
                    platform: "macos".into(),
                    issued_at_ms: DecimalString::new("1").unwrap(),
                }],
                acked_device_fingerprints: vec!["acked".into()],
                tombstones: vec![LocalTombstoneRecord {
                    x25519_pubkey_hex: "22".repeat(32),
                    enrollment_id: "old".into(),
                    generation: DecimalString::new("1").unwrap(),
                    supersession_generation: None,
                    issued_at_ms: DecimalString::new("2").unwrap(),
                }],
            };
            write_credential(&path, &original).unwrap();
            let http = Arc::new(FakeHttp::new());
            let renewal = isolated_renewal(Renewal::new(
                path.clone(),
                "wss://rdv.example/v1/ws?discard=1",
                Arc::clone(&keypair),
                http.clone(),
                Arc::new(PausedClock {
                    origin: Instant::now(),
                }),
            ));
            Self {
                root,
                path,
                keypair,
                http,
                renewal,
                original,
            }
        }
        pub(crate) fn success(&self) -> String {
            let now = self.renewal.clock.now_ms();
            let replacement = token(&self.keypair, now + 90 * DAY_MS);
            self.http.push(Ok(reply(200, serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": (now + 300_000).to_string()}))));
            self.http.push(Ok(reply(200, serde_json::json!({"device_token": replacement, "token_expires_at_ms": (now + 90 * DAY_MS).to_string()}))));
            replacement
        }
        fn bytes(&self) -> Vec<u8> {
            std::fs::read(&self.path).unwrap()
        }
    }
    impl Drop for Harness {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    pub(crate) fn reply(status: u16, body: serde_json::Value) -> HttpReply {
        HttpReply {
            status,
            retry_after_s: None,
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    fn challenge() -> HttpReply {
        reply(
            200,
            serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": (NOW + 300_000).to_string()}),
        )
    }
    pub(crate) fn token(keypair: &DeviceKeypair, expiry: u64) -> String {
        format!("{}.seal", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({
            "account_id": ACCOUNT, "x25519_pubkey_hex": keypair.public().to_hex(), "token_id": TOKEN_ID, "token_version": "1", "expires_at_ms": expiry.to_string()
        })).unwrap()))
    }

    #[tokio::test(start_paused = true)]
    async fn happy_path_signs_exact_transcript_and_preserves_credential() {
        let harness = Harness::new(30 * DAY_MS as i64);
        let replacement = harness.success();
        assert_eq!(harness.renewal.check(false).await, CheckOutcome::Usable);
        let requests = harness.http.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].0,
            "https://rdv.example/v1/device/token/renew/challenge"
        );
        assert!(requests[0].2.is_none(), "challenge body must be empty");
        assert_eq!(requests[1].0, "https://rdv.example/v1/device/token/renew");
        assert_eq!(requests[0].1, harness.original.device_token);
        assert_eq!(requests[1].1, harness.original.device_token);
        let sent = requests[1].2.as_ref().unwrap();
        assert_eq!(sent.challenge_id, CHALLENGE_ID);
        let expected = format!("cortexkit-device-renew|v1|rdv.cortexkit.io|01ARZ3NDEKTSV4RRFFQ69G5FAV|{}|01ARZ3NDEKTSV4RRFFQ69G5FAW|01ARZ3NDEKTSV4RRFFQ69G5FAX|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", harness.keypair.public().to_hex());
        let old = claims(&harness.original.device_token).unwrap();
        let fixture: Challenge = parse_reply(challenge(), true).unwrap();
        assert_eq!(
            transcript(&old, &fixture).unwrap(),
            expected.as_bytes(),
            "renewal transcript order must match the server contract"
        );
        let signature =
            Signature::from_slice(&hex::decode(&sent.ed25519_sig_hex).unwrap()).unwrap();
        VerifyingKey::from_bytes(
            &harness
                .keypair
                .require_cloud_signing_key()
                .unwrap()
                .public_key_bytes(),
        )
        .unwrap()
        .verify_strict(expected.as_bytes(), &signature)
        .expect("server transcript must verify against enrolled companion key");
        let mut expected_file = serde_json::to_value(&harness.original).unwrap();
        expected_file["device_token"] = replacement.into();
        assert_eq!(
            serde_json::to_value(load_credential(&harness.path).unwrap()).unwrap(),
            expected_file
        );
        assert_eq!(expiry_date(NOW + 90 * DAY_MS), "2027-04-15T08:00:00Z");
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_refusals_stop_and_keep_the_file() {
        for (status, code, renew_step) in [
            (401, "device_removed", false),
            (403, "account_not_active", false),
            (401, "signature_invalid", true),
            (401, "auth_failed", false),
            (401, "revoked", false),
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            if renew_step {
                harness.http.push(Ok(challenge()));
            }
            harness
                .http
                .push(Ok(reply(status, serde_json::json!({"error":code}))));
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Terminal,
                "{code}"
            );
            let requests = harness.http.count();
            tokio::time::advance(CHECK_INTERVAL * 2).await;
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Terminal,
                "{code} must stop"
            );
            assert_eq!(harness.http.count(), requests);
            assert_eq!(harness.bytes(), before);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn conflict_refetches_challenge_and_is_bounded() {
        for code in ["challenge_expired", "challenge_spent"] {
            let harness = Harness::new(-1);
            harness.http.push(Ok(challenge()));
            harness
                .http
                .push(Ok(reply(409, serde_json::json!({"error":code}))));
            let replacement = harness.success();
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::Usable,
                "409 must refetch immediately"
            );
            assert_eq!(harness.http.count(), 4);
            assert!(harness.http.requests.lock().unwrap()[2].2.is_none());
            assert_eq!(
                load_credential(&harness.path).unwrap().device_token,
                replacement
            );
        }
        let harness = Harness::new(-1);
        for _ in 0..MAX_CHALLENGES {
            harness.http.push(Ok(challenge()));
            harness.http.push(Ok(reply(
                409,
                serde_json::json!({"error":"challenge_spent"}),
            )));
        }
        assert!(matches!(
            harness.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        assert_eq!(harness.http.count(), 6, "conflict retries must be bounded");
    }

    #[tokio::test(start_paused = true)]
    async fn throttling_and_unavailable_honor_retry_after() {
        for (status, code) in [
            (429, "rate_limited"),
            (429, "challenge_limit"),
            (503, "account_check_unavailable"),
        ] {
            for header in [true, false] {
                let harness = Harness::new(-1);
                let before = harness.bytes();
                let mut response = reply(
                    status,
                    serde_json::json!({"error":code,"retry_after_s":if header { 20 } else { 120 }}),
                );
                response.retry_after_s = header.then_some(120);
                harness.http.push(Ok(response));
                let deadline = Instant::now() + Duration::from_secs(120);
                assert_eq!(
                    harness.renewal.check(true).await,
                    CheckOutcome::RetryAt(deadline),
                    "{code}"
                );
                assert_eq!(harness.bytes(), before);
                harness.success();
                tokio::time::advance(Duration::from_secs(119)).await;
                assert_eq!(
                    harness.renewal.check(true).await,
                    CheckOutcome::RetryAt(deadline)
                );
                assert_eq!(harness.http.count(), 1, "must not retry before Retry-After");
                tokio::time::advance(Duration::from_secs(1)).await;
                assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn network_malformed_and_other_failures_preserve_file_and_retry() {
        for failed in [
            Err(TransportFailure::Connect),
            Ok(HttpReply {
                status: 200,
                retry_after_s: None,
                body: b"not json".to_vec(),
            }),
            Ok(reply(500, serde_json::json!({"error":"unknown"}))),
            Ok(reply(401, serde_json::json!({"error":"unknown"}))),
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            harness.http.push(Ok(challenge()));
            harness.http.push(failed);
            let deadline = Instant::now() + INITIAL_BACKOFF;
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(deadline)
            );
            assert_eq!(harness.bytes(), before);
            let replacement = harness.success();
            assert_eq!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(deadline)
            );
            assert_eq!(harness.http.count(), 2);
            tokio::time::advance(INITIAL_BACKOFF).await;
            assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            assert_eq!(
                load_credential(&harness.path).unwrap().device_token,
                replacement
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reply_expiry_mismatch_numeric_expiry_and_changed_identity_are_refused() {
        for variation in [
            "mismatch", "number", "token-id", "account", "device", "expired",
        ] {
            let harness = Harness::new(-1);
            let before = harness.bytes();
            let expiry = NOW + 90 * DAY_MS;
            let valid_token = token(&harness.keypair, expiry);
            let (body, seal) = valid_token.split_once('.').unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
            match variation {
                "token-id" => body["token_id"] = CHALLENGE_ID.into(),
                "account" => body["account_id"] = CHALLENGE_ID.into(),
                "device" => body["x25519_pubkey_hex"] = "11".repeat(32).into(),
                "expired" => body["expires_at_ms"] = "1".into(),
                _ => {}
            }
            let new_token = format!(
                "{}.{seal}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
            );
            let reply_expiry = match variation {
                "number" => serde_json::json!(expiry),
                "mismatch" => (expiry + 1).to_string().into(),
                "expired" => "1".into(),
                _ => expiry.to_string().into(),
            };
            harness.http.push(Ok(challenge()));
            harness.http.push(Ok(reply(
                200,
                serde_json::json!({"device_token":new_token,"token_expires_at_ms":reply_expiry}),
            )));
            assert!(
                matches!(harness.renewal.check(true).await, CheckOutcome::RetryAt(_)),
                "{variation} must be a retryable protocol error"
            );
            assert_eq!(harness.bytes(), before, "{variation}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn schedule_threshold_and_single_flight() {
        for remaining in [30 * DAY_MS as i64 + 1, 30 * DAY_MS as i64, 1, 0, -1] {
            let harness = Harness::new(remaining);
            if remaining <= 30 * DAY_MS as i64 {
                harness.success();
            }
            let (timer, expired_recovery) = if remaining <= 0 {
                tokio::join!(harness.renewal.check(false), harness.renewal.check(true))
            } else {
                tokio::join!(harness.renewal.check(false), harness.renewal.check(false))
            };
            assert_eq!(timer, CheckOutcome::Usable);
            assert_eq!(expired_recovery, CheckOutcome::Usable);
            assert_eq!(
                harness.http.count(),
                if remaining <= 30 * DAY_MS as i64 {
                    2
                } else {
                    0
                }
            );
            assert_eq!(harness.renewal.check(false).await, CheckOutcome::Usable);
            if remaining > 30 * DAY_MS as i64 {
                continue;
            }
            assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
            assert_eq!(harness.http.count(), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_timer_checks_startup_and_every_six_hours_without_repeating_success() {
        let harness = Harness::new((30 * DAY_MS) as i64 + CHECK_INTERVAL.as_millis() as i64);
        let shutdown = CancellationToken::new();
        let renewal = Arc::clone(&harness.renewal);
        let cancel = shutdown.clone();
        let task = tokio::spawn(async move { renewal.run(&cancel).await });
        // The spawned startup check reads and writes the credential file on the
        // blocking pool. Yielding doesn't wait for that thread, so on a loaded
        // host any fixed number of yields can run out first. Wait on the
        // outcome instead, with a real-time bound so a check that never runs
        // fails here rather than hanging.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while harness.renewal.state.lock().await.observed_token.is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "startup check must read the credential"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(harness.http.count(), 0);
        tokio::time::advance(CHECK_INTERVAL - Duration::from_secs(1)).await;
        assert_eq!(harness.http.count(), 0);
        let replacement = harness.success();
        tokio::time::advance(Duration::from_secs(1)).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while load_credential(&harness.path).unwrap().device_token != replacement {
            assert!(
                std::time::Instant::now() < deadline,
                "six-hour check must renew at the threshold"
            );
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(1));
        }
        tokio::time::advance(CHECK_INTERVAL).await;
        let guard = harness.renewal.state.lock().await;
        drop(guard);
        assert_eq!(
            harness.http.count(),
            2,
            "successful renewal must not be repeated"
        );
        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_interleaves_metadata_writes_without_stale_token() {
        let harness = Harness::new(-1);
        let snapshot = harness.original.clone();
        let path = harness.path.clone();
        *harness.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            update_credential(&path, |current| {
                current.acked_device_fingerprints.push("during-http".into());
                current
                    .device_joined
                    .push(snapshot.device_joined[0].clone());
                current.tombstones.push(snapshot.tombstones[0].clone());
                Ok(())
            })
            .unwrap();
        }));
        let replacement = harness.success();
        assert_eq!(harness.renewal.check(true).await, CheckOutcome::Usable);
        // Metadata writers may retain a session projection, but must apply only
        // their metadata change to the current file under the writer lock.
        let stale_session = harness.original.clone();
        update_credential(&harness.path, |current| {
            current
                .acked_device_fingerprints
                .push(stale_session.device_joined[0].fingerprint.clone());
            Ok(())
        })
        .unwrap();
        let current = load_credential(&harness.path).unwrap();
        assert_eq!(
            current.device_token, replacement,
            "a later metadata write must not republish the old token"
        );
        assert_eq!(
            current.acked_device_fingerprints,
            ["acked", "during-http", "joined"],
            "renewal must reread metadata committed during HTTP"
        );
        assert_eq!(current.device_joined.len(), 2);
        assert_eq!(current.tombstones.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn operator_replacement_during_http_is_not_overwritten() {
        let harness = Harness::new(-1);
        let path = harness.path.clone();
        let mut replacement = harness.original.clone();
        replacement.device_token = token(&harness.keypair, NOW + 80 * DAY_MS);
        let expected = replacement.device_token.clone();
        *harness.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            write_credential(&path, &replacement).unwrap()
        }));
        harness.success();
        assert!(matches!(
            harness.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        assert_eq!(
            load_credential(&harness.path).unwrap().device_token,
            expected
        );
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_fields_are_not_signed() {
        for field in ["account_id", "token_id", "x25519_pubkey_hex"] {
            let harness = Harness::new(-1);
            let (body, _) = harness.original.device_token.split_once('.').unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
            body[field] = "invalid|field".into();
            update_credential(&harness.path, |current| {
                current.device_token = format!(
                    "{}.seal",
                    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
                );
                Ok(())
            })
            .unwrap();
            assert!(matches!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(_)
            ));
            assert_eq!(harness.http.count(), 0);
        }
        for (field, invalid) in [
            ("challenge_id", "01ARZ3NDEKTSV4RRFFQ69G5FA|"),
            ("nonce", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|"),
            ("nonce", "short"),
        ] {
            let harness = Harness::new(-1);
            let mut body = serde_json::json!({"challenge_id":CHALLENGE_ID,"nonce":NONCE,"expires_at_ms":(NOW + 300_000).to_string()});
            body[field] = invalid.into();
            harness.http.push(Ok(reply(200, body)));
            assert!(matches!(
                harness.renewal.check(true).await,
                CheckOutcome::RetryAt(_)
            ));
            assert_eq!(
                harness.http.count(),
                1,
                "invalid challenge must not be signed"
            );
        }
    }

    fn retry_logs(h: &Harness, mark: usize) -> Vec<(tracing::Level, String)> {
        crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| {
                record.target == "rdv-renew"
                    && record
                        .message
                        .contains(&format!("device={}", h.keypair.public().fingerprint()))
            })
            .map(|record| (record.level, record.message))
            .collect()
    }

    async fn assert_retry_log(h: &Harness, mark: usize, reason: &str, detail: &str) {
        assert!(matches!(
            h.renewal.check(true).await,
            CheckOutcome::RetryAt(_)
        ));
        let logs = retry_logs(h, mark);
        let record = logs
            .iter()
            .find(|(_, line)| line.contains(&format!("reason={reason} ")))
            .unwrap_or_else(|| {
                panic!("renewal retry WARN must name reason {reason}; got {logs:?}")
            });
        assert_eq!(record.0, tracing::Level::WARN);
        assert!(
            record.1.contains("next attempt in "),
            "retry diagnostic must name the delay"
        );
        assert!(
            record.1.contains(detail),
            "missing diagnostic detail {detail}: {}",
            record.1
        );
    }

    fn changed_token(token: &str, field: &str, value: serde_json::Value) -> String {
        let mut body: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token.split_once('.').unwrap().0)
                .unwrap(),
        )
        .unwrap();
        body[field] = value;
        format!(
            "{}.sig",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
        )
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_transport_diagnostic_names_reason() {
        for renew_step in [false, true] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            if renew_step {
                h.http.push(Ok(challenge()));
            }
            h.http.push(Err(TransportFailure::Connect));
            assert_retry_log(
                &h,
                mark,
                if renew_step {
                    "renew.transport"
                } else {
                    "challenge.transport"
                },
                "next attempt in 30s",
            )
            .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_reply_diagnostic_names_json_and_schema() {
        for (status, body, reason) in [
            (200, b"not json".to_vec(), "challenge.reply_json"),
            (
                502,
                b"<html>upstream unavailable</html>".to_vec(),
                "challenge.reply_json",
            ),
            (200, b"{}".to_vec(), "challenge.reply_schema"),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(HttpReply {
                status,
                retry_after_s: None,
                body,
            }));
            assert_retry_log(&h, mark, reason, &format!("http_status=Some({status})")).await;
        }
        for (body, reason) in [
            (b"not json".to_vec(), "renew.reply_json"),
            (b"{}".to_vec(), "renew.reply_schema"),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(challenge()));
            h.http.push(Ok(HttpReply {
                status: 200,
                retry_after_s: None,
                body,
            }));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_refusal_diagnostic_names_status_code_and_delay() {
        for (status, code, seconds) in [
            (429, "rate_limited", 120),
            (429, "challenge_limit", 300),
            (503, "account_check_unavailable", 5),
            (500, "unknown_server_code", 30),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(reply(
                status,
                serde_json::json!({"error": code, "retry_after_s": seconds}),
            )));
            assert_retry_log(
                &h,
                mark,
                "challenge.refusal",
                &format!("http_status=Some({status})"),
            )
            .await;
            let line = &retry_logs(&h, mark)[0].1;
            assert!(line.contains(&format!("next attempt in {seconds}s")));
            let safe_code = if code == "unknown_server_code" {
                "unrecognized"
            } else {
                code
            };
            assert!(line.contains(&format!("refusal_code=Some(\"{safe_code}\")")));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_current_claims_diagnostic_names_reason() {
        for (token, reason) in [
            ("not-a-token".into(), "current_token.shape"),
            ("%.sig".into(), "current_token.base64"),
            (
                format!("{}.sig", URL_SAFE_NO_PAD.encode(b"not json")),
                "current_token.json",
            ),
            (
                format!("{}.sig", URL_SAFE_NO_PAD.encode(b"{}")),
                "current_token.schema",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let mut h = Harness::new(-1);
            h.original.device_token = token;
            write_credential(&h.path, &h.original).unwrap();
            assert_retry_log(&h, mark, reason, "http_status=None").await;
        }
        for (field, value, reason) in [
            ("account_id", "invalid", "current_token.fields"),
            (
                "expires_at_ms",
                "18446744073709551616",
                "current_token.expiry",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let mut h = Harness::new(-1);
            h.original.device_token = changed_token(&h.original.device_token, field, value.into());
            write_credential(&h.path, &h.original).unwrap();
            assert_retry_log(&h, mark, reason, "http_status=None").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_storage_diagnostic_names_read_and_write() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        std::fs::remove_file(&h.path).unwrap();
        assert_retry_log(&h, mark, "credential.read", "http_status=None").await;
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        h.success();
        let path = h.path.clone();
        *h.http.on_renew.lock().unwrap() = Some(Box::new(move || {
            update_credential(&path, |current| {
                current.device_token = "operator replacement".into();
                Ok(())
            })
            .unwrap();
        }));
        assert_retry_log(&h, mark, "credential.write", "http_status=None").await;
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_challenge_diagnostic_names_validation_and_exhaustion() {
        for (body, reason) in [
            (
                serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": "invalid", "expires_at_ms": (NOW + 300_000).to_string()}),
                "transcript.challenge_fields",
            ),
            (
                serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": "18446744073709551616"}),
                "challenge.expiry",
            ),
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            h.http.push(Ok(reply(200, body)));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        for _ in 0..MAX_CHALLENGES {
            h.http.push(Ok(challenge()));
            h.http.push(Ok(reply(
                409,
                serde_json::json!({"error": "challenge_spent"}),
            )));
        }
        assert_retry_log(
            &h,
            mark,
            "exchange.challenge_attempts_exhausted",
            "http_status=Some(409)",
        )
        .await;
        assert!(retry_logs(&h, mark)[0]
            .1
            .contains("refusal_code=Some(\"challenge_spent\")"));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_new_token_diagnostic_names_validation_reason() {
        for case in [
            "shape",
            "base64",
            "json",
            "schema",
            "fields",
            "binding",
            "mismatch",
            "not_extended",
            "expiry",
        ] {
            let mark = crate::rdv_control::install_test_logger();
            let h = Harness::new(-1);
            let future = NOW + 90 * DAY_MS;
            let mut replacement = token(&h.keypair, future);
            let mut expiry = future.to_string();
            let reason = match case {
                "shape" => {
                    replacement = "not-a-token".into();
                    "renewed_token.shape"
                }
                "base64" => {
                    replacement = "%.sig".into();
                    "renewed_token.base64"
                }
                "json" => {
                    replacement = format!("{}.sig", URL_SAFE_NO_PAD.encode(b"not json"));
                    "renewed_token.json"
                }
                "schema" => {
                    replacement = format!("{}.sig", URL_SAFE_NO_PAD.encode(b"{}"));
                    "renewed_token.schema"
                }
                "fields" => {
                    replacement = changed_token(&replacement, "token_id", "invalid".into());
                    "renewed_token.fields"
                }
                "binding" => {
                    replacement = changed_token(&replacement, "token_id", CHALLENGE_ID.into());
                    "renew_reply.identity_binding"
                }
                "mismatch" => {
                    expiry = (future + 1).to_string();
                    "renew_reply.expiry_mismatch"
                }
                "not_extended" => {
                    let mut original = h.original.clone();
                    original.device_token = token(&h.keypair, NOW + 1);
                    write_credential(&h.path, &original).unwrap();
                    expiry = (NOW + 1).to_string();
                    replacement = token(&h.keypair, NOW + 1);
                    "renew_reply.expiry_not_extended"
                }
                "expiry" => {
                    expiry = "18446744073709551616".into();
                    "renew_reply.expiry"
                }
                _ => unreachable!(),
            };
            h.http.push(Ok(challenge()));
            h.http.push(Ok(reply(
                200,
                serde_json::json!({"device_token": replacement, "token_expires_at_ms": expiry}),
            )));
            assert_retry_log(&h, mark, reason, "http_status=Some(200)").await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_repeated_reason_warns_once_and_recovers_with_failure_count() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        for _ in 0..3 {
            h.http.push(Err(TransportFailure::Connect));
            let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
                panic!("retry expected")
            };
            tokio::time::advance(deadline - Instant::now()).await;
        }
        let warns = retry_logs(&h, mark)
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .collect::<Vec<_>>();
        assert_eq!(warns.len(), 1, "identical retry reason must WARN once");
        assert!(warns[0].1.contains("reason=challenge.transport"));
        h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        let recovery = retry_logs(&h, mark)
            .into_iter()
            .filter(|(level, line)| {
                *level == tracing::Level::INFO && line.contains("recovered; failed_attempts=3")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            recovery.len(),
            1,
            "success must report the failed-attempt count"
        );
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        assert_eq!(
            retry_logs(&h, mark)
                .iter()
                .filter(|(_, line)| line.contains("recovered"))
                .count(),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_changed_reason_warns_once_each_even_when_it_returns() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        for result in [
            Err(TransportFailure::Connect),
            Ok(reply(200, serde_json::json!({}))),
            Err(TransportFailure::Connect),
        ] {
            h.http.push(result);
            let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
                panic!("retry expected")
            };
            tokio::time::advance(deadline - Instant::now()).await;
        }
        let logs = retry_logs(&h, mark);
        assert_eq!(
            logs.len(),
            2,
            "returning to a seen reason must not WARN again"
        );
        assert!(logs[0].1.contains("reason=challenge.transport"));
        assert!(logs[1].1.contains("reason=challenge.reply_schema"));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_warning_history_is_shared_across_production_instances() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        let first = Renewal::new(
            h.path.clone(),
            "wss://rdv.example/v1/ws",
            h.keypair.clone(),
            h.http.clone(),
            Arc::new(VectorClock),
        );
        let second = Renewal::new(
            h.path.clone(),
            "wss://rdv.example/v1/ws",
            h.keypair.clone(),
            h.http.clone(),
            Arc::new(VectorClock),
        );
        assert!(Arc::ptr_eq(&first.warned, &second.warned));
        first.retry_later(&mut State::default(), retry("test.process_shared_reason"));
        second.retry_later(&mut State::default(), retry("test.process_shared_reason"));
        assert_eq!(
            retry_logs(&h, mark).len(),
            1,
            "process-wide reason history must outlive renewal instances"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_read_failure_is_counted_after_credential_becomes_readable() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        std::fs::remove_file(&h.path).unwrap();
        assert_retry_log(&h, mark, "credential.read", "next attempt in 30s").await;
        write_credential(&h.path, &h.original).unwrap();
        h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        assert!(retry_logs(&h, mark)
            .iter()
            .any(|(level, line)| *level == tracing::Level::INFO
                && line.contains("recovered; failed_attempts=1")));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_retry_diagnostics_never_log_secret_material() {
        let mark = crate::rdv_control::install_test_logger();
        let h = Harness::new(-1);
        let private = h
            .keypair
            .require_cloud_signing_key()
            .unwrap()
            .private_key_hex();
        h.http.push(Ok(reply(
            500,
            serde_json::json!({"error": h.original.device_token}),
        )));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        h.http.push(Ok(reply(
            200,
            serde_json::json!({"challenge_id": CHALLENGE_ID, "nonce": private,
            "expires_at_ms": (NOW + 300_000).to_string()}),
        )));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        h.http.push(Ok(challenge()));
        h.http.push(Err(TransportFailure::Connect));
        let CheckOutcome::RetryAt(deadline) = h.renewal.check(true).await else {
            panic!("retry expected")
        };
        tokio::time::advance(deadline - Instant::now()).await;
        let signature = h
            .http
            .requests
            .lock()
            .unwrap()
            .iter()
            .find_map(|(_, _, body)| body.as_ref().map(|body| body.ed25519_sig_hex.clone()))
            .unwrap();
        let renewed = h.success();
        assert_eq!(h.renewal.check(true).await, CheckOutcome::Usable);
        let logs = retry_logs(&h, mark);
        assert_eq!(
            logs.len(),
            4,
            "three distinct WARNs and a recovery INFO must be observable"
        );
        for record in crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|r| r.target == "rdv-renew")
        {
            for secret in [
                &h.original.device_token,
                &renewed,
                &private,
                &signature,
                NONCE,
            ] {
                assert!(
                    !record.message.contains(secret),
                    "renewal diagnostic contains secret material"
                );
            }
        }
        assert!(logs[0].1.contains("refusal_code=Some(\"unrecognized\")"));
    }

    pub(crate) fn cloud_vectors() -> serde_json::Value {
        use sha2::{Digest, Sha256};
        let bytes = include_bytes!("../../../test-vectors/rendezvous-renewal/renewal.json");
        let readme = include_bytes!("../../../test-vectors/rendezvous-renewal/README.md");
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            "db64c094b196eff84e75b1b411cf6b86b8e3c8c356baf0d1e877fe6773356edf",
            "CLOUD renewal vectors must retain their published bytes"
        );
        assert_eq!(
            hex::encode(Sha256::digest(readme)),
            "79914c123c618bfceca2345b4c4406bf847951834b202e9a663aeb06126e0d84",
            "CLOUD renewal README must retain its published bytes"
        );
        let fixture: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let vectors = fixture["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 18, "all CLOUD renewal vectors must load");
        for (step, count) in [("challenge", 8), ("renew", 10)] {
            let names: std::collections::BTreeSet<_> = vectors
                .iter()
                .filter(|v| v["step"] == step)
                .map(|v| v["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                names.len(),
                count,
                "{step}: no missing or duplicate vectors"
            );
            for excluded in fixture["not_applicable"][step].as_array().unwrap() {
                assert!(
                    !names.contains(excluded.as_str().unwrap()),
                    "{step}: excluded refusal"
                );
            }
        }
        fixture
    }

    pub(crate) fn vector_reply(vector: &serde_json::Value) -> HttpReply {
        let reply = &vector["reply"];
        HttpReply {
            status: reply["http_status"].as_u64().unwrap().try_into().unwrap(),
            retry_after_s: reply["retry_after"].as_str().map(|s| s.parse().unwrap()),
            body: reply["body"].as_str().unwrap().as_bytes().to_vec(),
        }
    }

    struct VectorClock;
    impl RenewalClock for VectorClock {
        fn now_ms(&self) -> u64 {
            NOW
        }
    }

    pub(crate) fn vector_harness(fixture: &serde_json::Value) -> Harness {
        let mut h = Harness::new(-1);
        let seed: [u8; 32] = hex::decode(fixture["ed25519_private_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let bearer = fixture["vectors"][0]["request"]["authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let key_path = h.root.join("device-key.json");
        h.keypair.save(&key_path).unwrap();
        // The fixture uses independent deterministic keys: X25519 seed [2; 32]
        // and the published Ed25519 seed. Load both through the ordinary
        // owner-protected key file; its loader verifies the X25519 pair.
        std::fs::write(
            &key_path,
            serde_json::to_vec(&serde_json::json!({
                "private_key_hex": "02".repeat(32),
                "public_key_hex": claims(bearer).unwrap().x25519_pubkey_hex,
                "ed25519_private_hex": hex::encode(seed),
            }))
            .unwrap(),
        )
        .unwrap();
        h.keypair = Arc::new(DeviceKeypair::load(&key_path).unwrap());
        h.original.device_token = bearer.into();
        write_credential(&h.path, &h.original).unwrap();
        h.renewal = isolated_renewal(Renewal::new(
            h.path.clone(),
            "wss://rdv.example/v1/ws?discard=1",
            h.keypair.clone(),
            h.http.clone(),
            Arc::new(VectorClock),
        ));
        h
    }

    async fn vector_wire_reply(
        vector: &serde_json::Value,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> HttpReply {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = vector["request"].clone();
        let reply = vector_reply(vector);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let (header_end, length) = loop {
                let mut chunk = [0; 1024];
                let n = socket.read(&mut chunk).await.unwrap();
                assert!(
                    n > 0 && request.len() + n <= 64 * 1024,
                    "bounded HTTP request"
                );
                request.extend_from_slice(&chunk[..n]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = std::str::from_utf8(&request[..end]).unwrap();
                    let length: usize = header
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, value)| value.trim().parse().unwrap());
                    if request.len() >= end + 4 + length {
                        break (end, length);
                    }
                }
            };
            let header = std::str::from_utf8(&request[..header_end]).unwrap();
            let mut start = header.lines().next().unwrap().split_whitespace();
            assert_eq!(
                start.next().unwrap(),
                expected["method"].as_str().unwrap(),
                "vector method"
            );
            assert_eq!(
                start.next().unwrap(),
                expected["path"].as_str().unwrap(),
                "vector path"
            );
            let authorization = header
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                .unwrap()
                .1
                .trim();
            assert_eq!(
                authorization,
                expected["authorization"].as_str().unwrap(),
                "vector bearer"
            );
            assert_eq!(
                &request[header_end + 4..header_end + 4 + length],
                expected["body"].as_str().unwrap().as_bytes(),
                "vector request body bytes"
            );
            let retry = reply
                .retry_after_s
                .map_or(String::new(), |s| format!("Retry-After: {s}\r\n"));
            socket.write_all(format!("HTTP/1.1 {} Vector\r\nContent-Length: {}\r\n{retry}Connection: close\r\n\r\n",
                reply.status, reply.body.len()).as_bytes()).await.unwrap();
            socket.write_all(&reply.body).await.unwrap();
        });
        let native = NativeHttp(
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        );
        let request = &vector["request"];
        let reply = native
            .post(
                &format!("http://{address}{}", request["path"].as_str().unwrap()),
                bearer,
                body,
            )
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(
            reply.status,
            vector["reply"]["http_status"].as_u64().unwrap() as u16
        );
        assert_eq!(
            reply.body,
            vector["reply"]["body"].as_str().unwrap().as_bytes()
        );
        assert_eq!(reply.retry_after_s, vector_reply(vector).retry_after_s);
        reply
    }

    #[tokio::test]
    async fn cloud_vendored_renewal_vectors() {
        let fixture = cloud_vectors();
        let vectors = fixture["vectors"].as_array().unwrap();
        let accepted_challenge = &vectors[0];
        let accepted_renew = vectors
            .iter()
            .find(|v| v["step"] == "renew" && v["name"] == "accepted")
            .unwrap();
        let h = vector_harness(&fixture);
        let old = claims(&h.original.device_token).unwrap();
        let challenge: Challenge = parse_reply(vector_reply(accepted_challenge), true).unwrap();
        assert_eq!(
            transcript(&old, &challenge).unwrap(),
            fixture["transcript"].as_str().unwrap().as_bytes(),
            "CLOUD possession transcript bytes"
        );
        h.http.push(Ok(vector_reply(accepted_challenge)));
        h.http.push(Ok(vector_reply(accepted_renew)));
        assert_eq!(
            h.renewal.check(true).await,
            CheckOutcome::Usable,
            "CLOUD accepted exchange"
        );
        let requests = h.http.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        let mut replies = Vec::new();
        for vector in vectors {
            let index = usize::from(vector["step"] == "renew");
            assert_eq!(
                reqwest::Url::parse(&requests[index].0).unwrap().path(),
                vector["request"]["path"].as_str().unwrap()
            );
            let mut body = requests[index].2.clone();
            // The server's negative proof vector deliberately sends zeros. A
            // normal client never creates that proof; corrupt the real signed
            // request only for this adversarial wire-input case.
            if vector["name"] == "signature_invalid" {
                body.as_mut().unwrap().ed25519_sig_hex = "00".repeat(64);
            }
            // Invalid bearer input is another deliberate server-side negative
            // case; every ordinary request uses the exchange's actual bearer.
            let bearer = if vector["name"] == "auth_failed" {
                "not.a.token"
            } else {
                &requests[index].1
            };
            replies.push(vector_wire_reply(vector, bearer, body).await);
        }
        // Freeze retry deadlines only after the real loopback HTTP exchanges;
        // paused Tokio time must not turn socket latency into an HTTP timeout.
        tokio::time::pause();
        for (vector, reply) in vectors.iter().zip(replies) {
            let name = vector["name"].as_str().unwrap();
            let challenge_step = vector["step"] == "challenge";
            let label = format!("{} / {name}", vector["step"]);
            let expected = match name {
                "accepted" => None,
                "device_removed" | "account_not_active" | "signature_invalid" => {
                    Some(Failure::Terminal(name.into()))
                }
                "auth_failed" | "revoked" if challenge_step => Some(Failure::Terminal(name.into())),
                // Bearer failures are terminal during challenge issuance. On renew
                // they remain unknown refusals: preserve the token and back off.
                "auth_failed" | "revoked" => Some(Failure::Retry {
                    delay: None,
                    reason: RetryReason::http("renew.refusal", 401, Some(name)),
                }),
                "challenge_expired" | "challenge_spent" => Some(Failure::FreshChallenge(
                    RetryReason::http("renew.refusal", 409, Some(name)),
                )),
                "rate_limited" | "challenge_limit" | "account_check_unavailable" => {
                    Some(Failure::Retry {
                        delay: Some(Duration::from_secs(match name {
                            "rate_limited" => 120,
                            "challenge_limit" => 300,
                            _ => 5,
                        })),
                        reason: RetryReason::http(
                            if challenge_step {
                                "challenge.refusal"
                            } else {
                                "renew.refusal"
                            },
                            if name == "account_check_unavailable" {
                                503
                            } else {
                                429
                            },
                            Some(name),
                        ),
                    })
                }
                other => panic!("unclassified CLOUD vector: {other}"),
            };
            let actual = if challenge_step {
                parse_reply::<Challenge>(reply, true).map(|_| ()).err()
            } else {
                parse_reply::<RenewReply>(reply, false).map(|_| ()).err()
            };
            assert_eq!(actual, expected, "CLOUD reply classification: {label}");
            let h = vector_harness(&fixture);
            let before = h.bytes();
            if !challenge_step {
                h.http.push(Ok(vector_reply(accepted_challenge)));
            }
            h.http.push(Ok(vector_reply(vector)));
            if matches!(expected, Some(Failure::FreshChallenge(_)))
                || (challenge_step && expected.is_none())
            {
                if expected.is_some() {
                    h.http.push(Ok(vector_reply(accepted_challenge)));
                }
                h.http.push(Ok(vector_reply(accepted_renew)));
            }
            let start = Instant::now();
            let outcome = h.renewal.check(true).await;
            let count = h.http.count();
            match expected {
                Some(Failure::Terminal(_)) => {
                    assert_eq!(
                        outcome,
                        CheckOutcome::Terminal,
                        "CLOUD terminal action: {label}"
                    );
                    assert_eq!(
                        h.renewal.check(true).await,
                        CheckOutcome::Terminal,
                        "stop for good: {label}"
                    );
                    assert_eq!(
                        h.http.count(),
                        count,
                        "terminal must not send again: {label}"
                    );
                    assert_eq!(h.bytes(), before, "terminal keeps credential: {label}");
                }
                Some(Failure::Retry { delay, .. }) => {
                    let CheckOutcome::RetryAt(deadline) = outcome else {
                        panic!("CLOUD wait action: {label}: {outcome:?}")
                    };
                    assert_eq!(
                        deadline - start,
                        delay.unwrap_or(Duration::from_secs(30)),
                        "CLOUD retry delay: {label}"
                    );
                    assert_eq!(
                        h.renewal.check(true).await,
                        outcome,
                        "wait before retrying: {label}"
                    );
                    assert_eq!(h.http.count(), count, "wait must not send early: {label}");
                    assert_eq!(h.bytes(), before, "retry keeps credential: {label}");
                }
                fresh_or_success => {
                    assert_eq!(
                        outcome,
                        CheckOutcome::Usable,
                        "CLOUD success/fresh-challenge action: {label}"
                    );
                    assert_eq!(
                        Instant::now(),
                        start,
                        "fresh challenge must not wait: {label}"
                    );
                    assert_eq!(
                        count,
                        if fresh_or_success.is_some() { 4 } else { 2 },
                        "CLOUD exchange count: {label}"
                    );
                    let mut expected_credential = h.original.clone();
                    expected_credential.device_token = serde_json::from_str::<serde_json::Value>(
                        accepted_renew["reply"]["body"].as_str().unwrap(),
                    )
                    .unwrap()["device_token"]
                        .as_str()
                        .unwrap()
                        .into();
                    assert_eq!(
                        serde_json::to_value(load_credential(&h.path).unwrap()).unwrap(),
                        serde_json::to_value(expected_credential).unwrap(),
                        "only token changes: {label}"
                    );
                }
            }
        }
        println!("CLOUD renewal-vectors-v1: challenge 8/8, renew 10/10; requests, replies and actions passed");
    }
}
