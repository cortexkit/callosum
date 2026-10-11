//! Possession-proved renewal of the enrolled rendezvous device credential.
//! Local expiry is a scheduling hint; only the service authorizes renewal.

use std::{path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::Signer as _;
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
const MAX_CHALLENGES: usize = 3;

/// The transport seam deliberately returns raw bodies, so malformed replies
/// exercise the same parser as production without opening a socket.
#[async_trait]
pub trait RenewalHttp: Send + Sync {
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, ()>;
}

pub struct HttpReply {
    pub status: u16,
    pub retry_after_s: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Clone, Serialize)]
pub struct RenewRequest {
    pub challenge_id: String,
    pub ed25519_sig_hex: String,
}

struct NativeHttp(reqwest::Client);

#[async_trait]
impl RenewalHttp for NativeHttp {
    async fn post(
        &self,
        url: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, ()> {
        let mut request = self.0.post(url).bearer_auth(bearer);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(|_| ())?;
        let status = response.status().as_u16();
        let retry_after_s = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if body.len() + chunk.len() > 64 * 1024 {
                return Err(());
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

pub trait RenewalClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

struct WallClock;
impl RenewalClock for WallClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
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

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Terminal(String),
    FreshChallenge,
    Retry(Option<Duration>),
}

fn retry() -> Failure {
    Failure::Retry(None)
}

fn decode_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Failure> {
    let value = fed_core::strict_json::parse(bytes).map_err(|_| retry())?;
    serde_json::from_value(value).map_err(|_| retry())
}

fn valid_ulid(value: &str) -> bool {
    value.len() == 26
        && matches!(value.as_bytes()[0], b'0'..=b'7')
        && value
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}

fn claims(token: &str) -> Result<Claims, Failure> {
    let (body, seal) = token.split_once('.').ok_or_else(retry)?;
    if seal.is_empty() || seal.contains('.') {
        return Err(retry());
    }
    let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| retry())?;
    let claims: Claims = decode_json(&bytes)?;
    if !valid_ulid(&claims.account_id)
        || !valid_ulid(&claims.token_id)
        || claims.x25519_pubkey_hex.len() != 64
        || !claims
            .x25519_pubkey_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || claims.token_version.contains('|')
    {
        return Err(retry());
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
        return Err(retry());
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
    if reply.status == 200 {
        return decode_json(&reply.body);
    }
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
        retry_after_s: Option<u64>,
    }
    let refusal: Refusal = decode_json(&reply.body)?;
    match (reply.status, refusal.error.as_str()) {
        (401, "auth_failed" | "revoked") if challenge_step => Err(Failure::Terminal(refusal.error)),
        (401, "device_removed" | "signature_invalid") | (403, "account_not_active") => {
            Err(Failure::Terminal(refusal.error))
        }
        (409, "challenge_expired" | "challenge_spent") => Err(Failure::FreshChallenge),
        (429, "rate_limited" | "challenge_limit") | (503, "account_check_unavailable") => {
            Err(Failure::Retry(
                reply
                    .retry_after_s
                    .or(refusal.retry_after_s)
                    .map(Duration::from_secs),
            ))
        }
        _ => Err(retry()),
    }
}

fn renewal_base(control_url: &str) -> Result<String, Failure> {
    let mut url = reqwest::Url::parse(control_url).map_err(|_| retry())?;
    let scheme = match url.scheme() {
        "wss" | "https" => "https",
        "ws" | "http" => "http",
        _ => return Err(retry()),
    };
    url.set_scheme(scheme).map_err(|_| retry())?;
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
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CheckOutcome {
    Usable,
    RetryAt(Instant),
    Terminal,
}

/// One instance is shared by the timer and expired-control recovery. Holding
/// its mutex through an exchange prevents duplicate challenges and ensures
/// both callers observe the same terminal refusal and retry deadline.
pub struct Renewal {
    path: PathBuf,
    base: Result<String, Failure>,
    keypair: Arc<DeviceKeypair>,
    http: Arc<dyn RenewalHttp>,
    clock: Arc<dyn RenewalClock>,
    state: Mutex<State>,
}

impl Renewal {
    pub fn new(
        path: PathBuf,
        control_url: &str,
        keypair: Arc<DeviceKeypair>,
        http: Arc<dyn RenewalHttp>,
        clock: Arc<dyn RenewalClock>,
    ) -> Self {
        Self {
            path,
            base: renewal_base(control_url),
            keypair,
            http,
            clock,
            state: Mutex::new(State::default()),
        }
    }

    pub(crate) fn production(
        path: PathBuf,
        control_url: &str,
        keypair: Arc<DeviceKeypair>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("rendezvous renewal HTTP client");
        Self::new(
            path,
            control_url,
            keypair,
            Arc::new(NativeHttp(client)),
            Arc::new(WallClock),
        )
    }

    async fn exchange(&self, old_token: &str, old: &Claims) -> Result<(String, u64), Failure> {
        let base = self.base.as_ref().map_err(|_| retry())?;
        if old.x25519_pubkey_hex != self.keypair.public().to_hex() {
            return Err(retry());
        }
        let signing = self
            .keypair
            .require_cloud_signing_key()
            .map_err(|_| retry())?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&signing.private_key_bytes());
        for _ in 0..MAX_CHALLENGES {
            let result = async {
                let challenge: Challenge = parse_reply(
                    self.http
                        .post(&format!("{base}/challenge"), old_token, None)
                        .await
                        .map_err(|_| retry())?,
                    true,
                )?;
                if challenge.expires_at_ms.parse_u64().map_err(|_| retry())? <= self.clock.now_ms()
                {
                    return Err(Failure::FreshChallenge);
                }
                let bytes = transcript(old, &challenge)?;
                let body = RenewRequest {
                    challenge_id: challenge.challenge_id,
                    ed25519_sig_hex: hex::encode(signing.sign(&bytes).to_bytes()),
                };
                let reply: RenewReply = parse_reply(
                    self.http
                        .post(base, old_token, Some(body))
                        .await
                        .map_err(|_| retry())?,
                    false,
                )?;
                let new = claims(&reply.device_token)?;
                let expiry = reply.token_expires_at_ms.parse_u64().map_err(|_| retry())?;
                if new.token_id != old.token_id
                    || new.account_id != old.account_id
                    || new.x25519_pubkey_hex != old.x25519_pubkey_hex
                    || new.token_version != old.token_version
                    || new.expires_at_ms != reply.token_expires_at_ms
                    || expiry <= self.clock.now_ms()
                    || expiry <= old.expires_at_ms.parse_u64().map_err(|_| retry())?
                {
                    return Err(retry());
                }
                Ok((reply.device_token, expiry))
            }
            .await;
            match result {
                Err(Failure::FreshChallenge) => continue,
                other => return other,
            }
        }
        Err(retry())
    }

    pub(crate) async fn check(&self, force: bool) -> CheckOutcome {
        let mut state = self.state.lock().await;
        let path = self.path.clone();
        let credential = tokio::task::spawn_blocking(move || load_credential(&path)).await;
        let snapshot = match credential {
            Ok(Ok(credential)) => credential,
            _ => return self.retry_later(&mut state, None),
        };
        let token = snapshot.device_token.clone();
        if state.observed_token.as_ref() != Some(&token) {
            *state = State {
                observed_token: Some(token.clone()),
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
            Err(_) => return self.retry_later(&mut state, None),
        };
        let expiry = match old.expires_at_ms.parse_u64() {
            Ok(expiry) => expiry,
            Err(_) => return self.retry_later(&mut state, None),
        };
        if (!force && expiry.saturating_sub(self.clock.now_ms()) > RENEW_WINDOW_MS)
            || (force
                && state.renewed_token.as_ref() == Some(&token)
                && expiry > self.clock.now_ms())
        {
            return CheckOutcome::Usable;
        }
        match self.exchange(&token, &old).await {
            Ok((new_token, expiry)) => {
                let path = self.path.clone();
                let replacement = new_token.clone();
                let write = tokio::task::spawn_blocking(move || {
                    commit_renewal(&path, &snapshot, replacement)
                })
                .await;
                if !matches!(write, Ok(Ok(()))) {
                    return self.retry_later(&mut state, None);
                }
                *state = State {
                    observed_token: Some(new_token.clone()),
                    renewed_token: Some(new_token),
                    ..State::default()
                };
                tracing::info!(target: "rdv-renew", "rendezvous device credential renewed; expiry {}", expiry_date(expiry));
                CheckOutcome::Usable
            }
            Err(Failure::Terminal(code)) => {
                state.terminal = true;
                tracing::error!(target: "rdv-renew", "rendezvous device credential renewal refused: {code}");
                CheckOutcome::Terminal
            }
            Err(Failure::Retry(delay)) => self.retry_later(&mut state, delay),
            Err(Failure::FreshChallenge) => self.retry_later(&mut state, None),
        }
    }

    fn retry_later(&self, state: &mut State, minimum: Option<Duration>) -> CheckOutcome {
        let backoff = state.backoff.unwrap_or(INITIAL_BACKOFF);
        state.backoff = Some((backoff * 2).min(MAX_BACKOFF));
        // Retry-After is a lower bound, including when it exceeds our cap.
        let delay = minimum.unwrap_or(backoff).max(Duration::from_secs(1));
        let deadline = Instant::now()
            .checked_add(delay)
            .unwrap_or_else(|| Instant::now() + CHECK_INTERVAL);
        state.next_attempt = Some(deadline);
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

    type RecordedRequest = (String, String, Option<RenewRequest>);
    pub(crate) struct FakeHttp {
        replies: StdMutex<VecDeque<Result<HttpReply, ()>>>,
        requests: StdMutex<Vec<RecordedRequest>>,
        on_renew: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl FakeHttp {
        fn new() -> Self {
            Self {
                replies: StdMutex::new(VecDeque::new()),
                requests: StdMutex::new(Vec::new()),
                on_renew: StdMutex::new(None),
            }
        }
        pub(crate) fn push(&self, reply: Result<HttpReply, ()>) {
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
        ) -> Result<HttpReply, ()> {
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
                    platform: "mac".into(),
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
            let renewal = Arc::new(Renewal::new(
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
            Err(()),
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
        // The spawned startup check records the token while holding the renewal
        // state mutex through file IO and HTTP. Acquiring that mutex after it
        // starts lets this test observe the completed check before advancing time.
        tokio::task::yield_now().await;
        let guard = harness.renewal.state.lock().await;
        assert!(
            guard.observed_token.is_some(),
            "startup check must read the credential"
        );
        drop(guard);
        assert_eq!(harness.http.count(), 0);
        tokio::time::advance(CHECK_INTERVAL - Duration::from_secs(1)).await;
        assert_eq!(harness.http.count(), 0);
        let replacement = harness.success();
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..1000 {
            if load_credential(&harness.path).unwrap().device_token == replacement {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            load_credential(&harness.path).unwrap().device_token,
            replacement,
            "six-hour check must renew at the threshold"
        );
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
        h.renewal = Arc::new(Renewal::new(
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
                "auth_failed" | "revoked" => Some(Failure::Retry(None)),
                "challenge_expired" | "challenge_spent" => Some(Failure::FreshChallenge),
                "rate_limited" => Some(Failure::Retry(Some(Duration::from_secs(120)))),
                "challenge_limit" => Some(Failure::Retry(Some(Duration::from_secs(300)))),
                "account_check_unavailable" => Some(Failure::Retry(Some(Duration::from_secs(5)))),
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
            if expected == Some(Failure::FreshChallenge) || (challenge_step && expected.is_none()) {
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
                Some(Failure::Retry(delay)) => {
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
