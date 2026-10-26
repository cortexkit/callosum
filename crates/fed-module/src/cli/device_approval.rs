//! Rendezvous HTTP waiting and operator actions. Enrollment bearers never enter
//! the control-socket or device-credential paths.

use super::*;
use crate::rdv_pending::{self, PendingEnrollment};
use fed_core::rdv::{approval_wire::*, device_approval::Transcript};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::io::BufRead as _;
use std::{
    io::Read,
    time::{Duration, Instant},
};

#[derive(Debug)]
enum Failure {
    Transport,
    Terminal(String),
    Refusal {
        code: String,
        status: u16,
        retry: u64,
    },
    Invalid(String),
    Install(CliError),
}

impl Failure {
    fn into_cli_error(self) -> CliError {
        match self {
            Self::Install(error) => error,
            other => cli_error(other),
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport => f.write_str("device approval transport failed"),
            Self::Terminal(s) => f.write_str(s),
            Self::Refusal { code, status, .. } => {
                write!(f, "device approval refused: {code} (HTTP {status})")
            }
            Self::Invalid(s) => write!(f, "invalid device approval context: {s}"),
            Self::Install(error) => error.fmt(f),
        }
    }
}

fn invalid(s: impl ToString) -> Failure {
    Failure::Invalid(s.to_string())
}
fn cli_error(e: impl ToString) -> CliError {
    CliError::new(EXIT_FAILURE, e.to_string())
}

pub(super) fn enroll(
    client: &Client,
    url: Url,
    bearer: &str,
    dev_secret: Option<&str>,
    request: &EnrollRequest,
) -> Result<(EnrollmentSuccess, u64), CliError> {
    let mut request = client.post(url).bearer_auth(bearer).json(request);
    if let Some(secret) = dev_secret {
        request = request.header("x-dev-enroll-secret", secret);
    }
    let response = request
        .send()
        .map_err(|_| cli_error("enrollment transport failed; no device credential was written"))?;
    let retry = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Ok((
        parse_rendezvous_response(
            response,
            fed_core::rdv::approval_wire::parse_enrollment_success,
            "enrollment",
        )?,
        retry,
    ))
}

struct Reply<T> {
    value: T,
    retry: u64,
}
struct Http {
    client: Client,
    base: Url,
}

impl Http {
    fn new(base: &str) -> Result<Self, Failure> {
        Ok(Self {
            base: parse_control_base(base).map_err(invalid)?,
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(invalid)?,
        })
    }

    fn request<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Reply<T>, Failure> {
        let url = self.base.join(path).map_err(invalid)?;
        let mut request = if let Some(body) = body {
            self.client.post(url).json(body)
        } else {
            self.client.get(url)
        };
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        let response = request.send().map_err(|_| Failure::Transport)?;
        let status = response.status();
        let retry = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut raw = Vec::new();
        response
            .take(1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| Failure::Transport)?;
        if raw.len() > 1024 * 1024 {
            return Err(invalid("response exceeds 1 MiB"));
        }
        let value = fed_core::strict_json::parse(&raw).map_err(invalid)?;
        if !status.is_success() {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Refusal {
                error: String,
                retry_after_s: Option<u64>,
            }
            let refusal: Refusal = serde_json::from_value(value).map_err(invalid)?;
            return Err(Failure::Refusal {
                code: refusal.error,
                status: status.as_u16(),
                retry: retry.max(refusal.retry_after_s.unwrap_or(0)),
            });
        }
        Ok(Reply {
            value: serde_json::from_value(value).map_err(invalid)?,
            retry,
        })
    }
}

fn stale(e: &Failure) -> bool {
    matches!(e, Failure::Refusal { code, .. } if matches!(code.as_str(), "challenge_expired" | "challenge_spent"))
}

fn sign(device: &DeviceKeypair, transcript: &Transcript) -> Result<String, Failure> {
    Ok(hex::encode(
        device
            .require_cloud_signing_key()
            .map_err(invalid)?
            .sign(transcript.as_bytes()),
    ))
}

fn owner_matches(pending: &PendingEnrollment, device: &DeviceKeypair) -> Result<(), Failure> {
    pending.enrollment.validate().map_err(invalid)?;
    if pending.enrollment.roster != "rendezvous"
        || pending.enrollment.device_id != device.public().to_hex()
        || pending.enrollment.ed25519_pubkey_hex
            != device
                .require_cloud_signing_key()
                .map_err(invalid)?
                .public_key_hex()
    {
        return Err(invalid("stored enrollment is not for this computer's keys"));
    }
    Ok(())
}

fn possession<T: DeserializeOwned>(
    http: &Http,
    pending: &PendingEnrollment,
    device: &DeviceKeypair,
    purpose: &str,
    operation: &str,
) -> Result<Reply<T>, Failure> {
    owner_matches(pending, device)?;
    let path = format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id);
    for attempt in 0..2 {
        let c: PossessionChallenge = http
            .request(
                &format!("{path}/proof/challenge"),
                Some(&pending.enrollment_token),
                Some(&json!({"purpose":purpose})),
            )?
            .value;
        let transcript = c.build(&pending.enrollment, purpose).map_err(invalid)?;
        let result = http.request(&format!("{path}/{operation}"), Some(&pending.enrollment_token), Some(&json!({"challenge_id": c.challenge_id, "ed25519_sig_hex": sign(device, &transcript)?})));
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other,
        }
    }
    unreachable!()
}

fn refresh(
    http: &Http,
    credential: &Path,
    pending: &mut PendingEnrollment,
    device: &DeviceKeypair,
) -> Result<(), Failure> {
    let refreshed: RefreshedToken = possession(http, pending, device, "refresh", "refresh")?.value;
    refreshed
        .expires_at_ms
        .parse::<fed_core::rdv::device_approval::Decimal>()
        .map_err(invalid)?;
    if refreshed.enrollment_token.is_empty() {
        return Err(invalid("refresh returned an empty enrollment token"));
    }
    pending.enrollment_token = refreshed.enrollment_token;
    rdv_pending::save(credential, pending).map_err(invalid)
}

fn jitter() -> u64 {
    rand::random_range(48..=72)
}

fn delay(errors: u32, retry: u64, jittered: u64) -> Duration {
    let normal = if errors == 0 {
        jittered
    } else {
        (60u64.saturating_mul(1u64 << errors.min(3))).min(300)
    };
    Duration::from_secs(normal.max(retry))
}

fn retry_delay(error: &Failure, errors: &mut u32) -> Option<Duration> {
    match error {
        Failure::Transport => {
            *errors = errors.saturating_add(1);
            Some(delay(*errors, 0, jitter()))
        }
        Failure::Refusal {
            status: 429 | 503,
            retry,
            ..
        } => Some(delay(*errors, *retry, jitter())),
        Failure::Refusal { code, .. } if code == "device_pending" => Some(delay(0, 0, jitter())),
        _ => None,
    }
}

pub(super) fn wait(
    credential: &Path,
    key: &Path,
    device: &DeviceKeypair,
    pending: PendingEnrollment,
    retry: u64,
) -> Result<(), CliError> {
    wait_with(
        credential,
        device,
        pending,
        retry,
        std::thread::sleep,
        |active, pending| {
            install(
                credential,
                key,
                device,
                active.into_credential_response(),
                &pending.push_seal_pubkey_hex,
            )
        },
    )
    .map_err(Failure::into_cli_error)
}

fn wait_with(
    credential: &Path,
    device: &DeviceKeypair,
    mut pending: PendingEnrollment,
    retry: u64,
    mut sleep: impl FnMut(Duration),
    mut install: impl FnMut(ActiveEnrollment, &PendingEnrollment) -> Result<(), CliError>,
) -> Result<(), Failure> {
    owner_matches(&pending, device)?;
    println!(
        "Verification code: {}",
        pending.enrollment.validate().map_err(invalid)?
    );
    println!("Waiting for approval. Approve this computer on another device. Ctrl-C keeps the enrollment for a later enroll invocation.");
    show_enrollment(&pending.enrollment).map_err(invalid)?;
    let http = Http::new(&pending.control_url)?;
    let mut errors = 0;
    let mut next = delay(0, retry, jitter());
    let mut refreshed_at = Instant::now();
    loop {
        sleep(next);
        let result = (|| {
            if refreshed_at.elapsed() >= Duration::from_secs(6 * 24 * 3600) {
                refresh(&http, credential, &mut pending, device)?;
                refreshed_at = Instant::now();
            }
            let path = format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id);
            let status: Reply<EnrollmentStatus> =
                match http.request(&path, Some(&pending.enrollment_token), None) {
                    Err(Failure::Refusal {
                        status: 401,
                        ref code,
                        ..
                    }) if code == "auth_failed" => {
                        refresh(&http, credential, &mut pending, device)?;
                        refreshed_at = Instant::now();
                        http.request(&path, Some(&pending.enrollment_token), None)?
                    }
                    other => other?,
                };
            status.value.enrollment.validate().map_err(invalid)?;
            let view = status.value.enrollment;
            if view.account != pending.enrollment.account
                || view.enrollment_id != pending.enrollment.enrollment_id
                || view.fingerprint != pending.enrollment.fingerprint
                || view.predecessor != pending.enrollment.predecessor
            {
                return Err(invalid("status changed enrollment identity"));
            }
            pending.enrollment = view;
            owner_matches(&pending, device)?;
            if pending.enrollment.state == "cancelled" {
                rdv_pending::delete(credential).map_err(invalid)?;
                return Err(Failure::Terminal(
                    "enrollment cancelled; this computer was not enrolled".into(),
                ));
            }
            if let Some(reason) = &pending.enrollment.projection_failure {
                let reason = reason.clone();
                rdv_pending::delete(credential).map_err(invalid)?;
                return Err(Failure::Terminal(format!("enrollment refused: {reason}")));
            }
            rdv_pending::save(credential, &pending).map_err(invalid)?;
            if pending.enrollment.state == "active" && pending.enrollment.access_ready {
                let active: EnrollmentSuccess =
                    possession(&http, &pending, device, "collect", "collect")?.value;
                let EnrollmentSuccess::Active(active) = active else {
                    return Err(invalid(
                        "collect returned pending instead of an active credential",
                    ));
                };
                if active.enrollment_id != pending.enrollment.enrollment_id
                    || active.device_token.is_empty()
                {
                    return Err(invalid(
                        "collect returned another enrollment or an empty device token",
                    ));
                }
                install(active, &pending).map_err(Failure::Install)?;
                rdv_pending::delete(credential).map_err(invalid)?;
                return Ok(None);
            }
            Ok(Some(delay(0, status.retry, jitter())))
        })();
        match result {
            Ok(None) => return Ok(()),
            Ok(Some(d)) => {
                errors = 0;
                next = d;
            }
            Err(e) => {
                if let Some(d) = retry_delay(&e, &mut errors) {
                    eprintln!("{e}; retrying in {} s", d.as_secs());
                    next = d;
                } else {
                    if matches!(e, Failure::Refusal { .. }) {
                        rdv_pending::delete(credential).map_err(invalid)?;
                    }
                    return Err(e);
                }
            }
        }
    }
}

pub(super) fn install(
    credential_path: &Path,
    device_key_path: &Path,
    device: &DeviceKeypair,
    enrollment: EnrollmentResponse,
    public: &str,
) -> Result<(), CliError> {
    let account = enrollment_account(&enrollment.device_token)?;
    check_enrollment_pin(credential_path, &account, &enrollment.account_signing_key)?;
    let snapshot = &enrollment.registry_snapshot;
    // HTTP snapshots have no account field; the reply's account key authenticates their origin.
    fed_core::rdv::verify_payload_signature(
        &enrollment.account_signing_key,
        &snapshot.key_id,
        &snapshot.payload,
        &snapshot.sig_hex,
    )
    .map_err(|e| cli_error(format!("enrollment registry snapshot: {e}")))?;
    let credential = RendezvousCredential {
        device_token: enrollment.device_token,
        account_signing_key: enrollment.account_signing_key.clone(),
        device_joined: Vec::new(),
        acked_device_fingerprints: Vec::new(),
        tombstones: Vec::new(),
    };
    let active = push_seal_key_path(device_key_path);
    let previous_public = if active.exists() {
        Some(
            PushSealKeypair::load(&active)
                .map_err(cli_error)?
                .public()
                .to_hex(),
        )
    } else {
        None
    };
    let transition = json!({"push_seal_pubkey_hex": public, "previous_push_seal_pubkey_hex": previous_public, "credential": credential});
    atomic_replace(
        &enrollment_transition_path(credential_path),
        &serde_json::to_vec(&transition).map_err(cli_error)?,
    )?;
    recover_enrollment(credential_path, device_key_path)?;
    println!("wrote rendezvous credential: {}", credential_path.display());
    println!(
        "account_signing_key_id: {}",
        enrollment.account_signing_key.key_id
    );
    println!("fingerprint:            {}", device.public().fingerprint());
    Ok(())
}

fn card_time_utc(raw: &str) -> String {
    let Ok(ms) = raw.parse::<u64>() else {
        return raw.to_owned();
    };
    // Shift to a March-based calendar so leap days end the year, then split
    // complete 400-year Gregorian eras from the remaining year/month/day.
    let days = (ms / 86_400_000) as i64 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = march_month + if march_month < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let hour = ms / 3_600_000 % 24;
    let minute = ms / 60_000 % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

fn show_enrollment(v: &EnrollmentView) -> Result<(), String> {
    let code = v.validate()?;
    println!(
        "Enrollment {} — {} {}",
        v.enrollment_id, v.state, v.device_id
    );
    println!(
        "  Name (untrusted): {:?}; platform: {:?}; sign-in method: {}; created: {}",
        v.device_name,
        v.platform,
        v.signin_method,
        card_time_utc(&v.created_at_ms)
    );
    println!("  Code: {code}");
    println!(
        "  Turns on by itself at {} unless cancelled",
        card_time_utc(&v.activate_after_ms)
    );
    if let Some(hold) = &v.automatic_hold {
        println!("  Automatic activation held: {hold}; the time is a provisional lower bound and may move later.");
    }
    if let Some(p) = &v.predecessor {
        println!(
            "  Approval also retires predecessor {:?}: {} (generation {}, code {})",
            p.device_name,
            p.device_id,
            p.approval_generation,
            checked_code(
                &p.roster,
                &p.device_id,
                &p.ed25519_pubkey_hex,
                p.x25519_pubkey_hex.as_deref(),
                &p.fingerprint
            )?
        );
    }
    Ok(())
}

fn show_removal(v: &RemovalView) -> Result<(), String> {
    let code = v.validate()?;
    println!(
        "Removal {} — {} {} {}",
        v.removal_id, v.state, v.kind, v.target_device_id
    );
    println!("  Name (untrusted): {:?}; platform: {:?}; sign-in method (stored enrollment): {}; created: {}", v.device_name, v.platform, v.signin_method, card_time_utc(&v.created_at_ms));
    println!(
        "  Code: {code}; executes at: {}",
        card_time_utc(&v.execute_after_ms)
    );
    if let Some(hold) = &v.automatic_hold {
        println!("  Automatic removal held: {hold}; the time is provisional and may move later.");
    }
    Ok(())
}

fn retype(expected: &str, mut input: impl std::io::BufRead) -> Result<(), Failure> {
    print!("Retype the 12-digit code shown on the target device (not its name): ");
    std::io::stdout().flush().map_err(invalid)?;
    let mut line = String::new();
    input
        .by_ref()
        .take(128)
        .read_line(&mut line)
        .map_err(invalid)?;
    let entered = line.trim().replace('-', "");
    if entered.len() != 12
        || !entered.bytes().all(|b| b.is_ascii_digit())
        || entered != expected.replace('-', "")
    {
        return Err(invalid("code comparison refused: the 12 digits do not match; no action proof was signed or sent"));
    }
    Ok(())
}

fn enrollment_action(
    http: &Http,
    token: &str,
    device: &DeviceKeypair,
    view: &EnrollmentView,
    action: &str,
    input: impl std::io::BufRead,
) -> Result<EnrollmentView, Failure> {
    show_enrollment(view).map_err(invalid)?;
    if view.state != "pending"
        && !(action == "cancel" && view.state == "active" && !view.installation_acknowledged)
    {
        return Err(invalid("enrollment is already resolved"));
    }
    if action == "approve" {
        retype(&view.validate().map_err(invalid)?, input)?;
    }
    let path = format!("v1/device/approvals/{}", view.enrollment_id);
    for attempt in 0..2 {
        let c: ActionChallenge = http.request(&format!("{path}/challenge"), Some(token), Some(&json!({"action":action,"target_roster":view.roster,"target_approval_fingerprint":view.fingerprint,"enrollment_version":view.state_version})))?.value;
        let transcript = c
            .build(view, action, &device.public().to_hex())
            .map_err(invalid)?;
        let result: Result<Reply<EnrollmentResult>, _> = http.request(
            &format!("{path}/{action}"),
            Some(token),
            Some(&json!({"challenge_id":c.challenge_id,"signature":sign(device, &transcript)?})),
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other.map(|r| r.value.enrollment),
        }
    }
    unreachable!()
}

fn removal_action(
    http: &Http,
    token: &str,
    device: &DeviceKeypair,
    view: &RemovalView,
    action: &str,
    input: impl std::io::BufRead,
) -> Result<RemovalView, Failure> {
    show_removal(view).map_err(invalid)?;
    if view.state != "pending" {
        return Err(invalid("removal is already resolved"));
    }
    if action == "authorize"
        && view.kind == "rotate-token"
        && view.target_roster == "rendezvous"
        && view.target_device_id == device.public().to_hex()
    {
        return Err(invalid(
            "self rotation needs another active device or the protected wait",
        ));
    }
    if action == "authorize" {
        retype(&view.validate().map_err(invalid)?, input)?;
    }
    submit_removal_action(http, token, device, view, action)
}

fn submit_removal_action(
    http: &Http,
    token: &str,
    device: &DeviceKeypair,
    view: &RemovalView,
    action: &str,
) -> Result<RemovalView, Failure> {
    let path = format!("v1/device/removals/{}", view.removal_id);
    for attempt in 0..2 {
        let c: RemovalChallenge = http.request(&format!("{path}/challenge"), Some(token), Some(&json!({"action":action,"removal_version":view.state_version,"target_approval_fingerprint":view.target_approval_fingerprint})))?.value;
        let transcript = c
            .build(view, action, &device.public().to_hex())
            .map_err(invalid)?;
        let result: Result<Reply<RemovalResult>, _> = http.request(
            &format!("{path}/{action}"),
            Some(token),
            Some(&json!({"challenge_id":c.challenge_id,"signature":sign(device, &transcript)?})),
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other.map(|r| r.value.removal),
        }
    }
    unreachable!()
}

struct ConfirmedTarget {
    id: String,
    ed25519: String,
    fingerprint: String,
}

fn confirm_registry_card(
    card: crate::store::RegistryRemovalCard,
    input: impl std::io::BufRead,
) -> Result<ConfirmedTarget, Failure> {
    let id = card.public_key.to_hex();
    let (fingerprint, code) =
        fingerprint_code("rendezvous", &id, &card.ed25519_pubkey_hex, Some(&id))
            .map_err(invalid)?;
    println!(
        "Remove computer {id}\n  Name (untrusted): {:?}; platform: {:?}\n  Code: {code}",
        card.name, card.platform
    );
    println!("  Sign-in method and creation time are not recorded in this registry copy; the protected removal view will show them when available.");
    retype(&code, input)?;
    Ok(ConfirmedTarget {
        id,
        ed25519: card.ed25519_pubkey_hex,
        fingerprint,
    })
}

fn confirm_registry_target(
    store: &Path,
    credential: &Path,
    target: &str,
    input: impl std::io::BufRead,
) -> Result<ConfirmedTarget, CliError> {
    let missing = || {
        cli_error(
            "not in this computer's copy of the account's device list; let the daemon sync first",
        )
    };
    let binding = crate::rdv_control::selected_qr_credential_binding(credential)
        .map_err(|_| missing())?
        .ok_or_else(missing)?;
    let peer = PublicKey::from_hex(target).map_err(cli_error)?;
    let card = crate::store::rdv_cli_registry_removal_card(store, peer, &binding)
        .map_err(|_| missing())?
        .ok_or_else(missing)?;
    confirm_registry_card(card, input).map_err(cli_error)
}

fn initiate_removal(
    http: &Http,
    human: &str,
    token: &str,
    device: &DeviceKeypair,
    account: &str,
    confirmed: &ConfirmedTarget,
    rotate: bool,
) -> Result<Option<RemovalView>, Failure> {
    let path = if rotate {
        "v1/device/rotate-token"
    } else {
        "v1/device/revoke"
    };
    let reply: Value = http
        .request(
            path,
            Some(human),
            Some(&json!({"x25519_pubkey_hex":confirmed.id})),
        )?
        .value;
    if reply == json!({"ok":true}) {
        println!(
            "{}. This account's cloud does not hold removals for approval yet.",
            if rotate {
                "The target computer's device token was rotated"
            } else {
                "The computer was removed"
            }
        );
        return Ok(None);
    }
    #[derive(Deserialize)]
    #[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
    enum AdminReply {
        Pending { removal: RemovalView },
        Retiring { removal: RemovalView },
    }
    let reply: AdminReply = serde_json::from_value(reply).map_err(invalid)?;
    let (AdminReply::Pending { removal } | AdminReply::Retiring { removal }) = reply;
    removal.validate().map_err(invalid)?;
    if removal.account != account
        || removal.target_roster != "rendezvous"
        || removal.target_device_id != confirmed.id
        || removal.ed25519_pubkey_hex != confirmed.ed25519
        || removal.target_approval_fingerprint != confirmed.fingerprint
        || removal.kind != if rotate { "rotate-token" } else { "revoke" }
    {
        return Err(invalid("returned removal does not match the full keys/code just confirmed; no device proof was sent"));
    }
    show_removal(&removal).map_err(invalid)?;
    if removal.state != "pending" {
        return Ok(Some(removal));
    }
    submit_removal_action(http, token, device, &removal, "authorize").map(Some)
}

fn removal_list(http: &Http, token: &str) -> Result<Vec<RemovalView>, Failure> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen = BTreeSet::new();
    loop {
        let mut path = "v1/device/removals".to_string();
        if let Some(c) = &cursor {
            let mut url = http.base.join(&path).map_err(invalid)?;
            url.query_pairs_mut().append_pair("cursor", c);
            path = url.to_string();
        }
        let page: Removals = http.request(&path, Some(token), None)?.value;
        for view in &page.removals {
            view.validate().map_err(invalid)?;
        }
        all.extend(page.removals);
        match page.cursor {
            None => return Ok(all),
            Some(c) if seen.insert(c.clone()) && seen.len() <= 1000 => cursor = Some(c),
            _ => {
                return Err(invalid(
                    "removal pagination repeated a cursor or exceeded 1000 pages",
                ))
            }
        }
    }
}

fn self_revoke(
    http: &Http,
    device: &DeviceKeypair,
    account: &str,
    input: impl std::io::BufRead,
) -> Result<RemovalView, Failure> {
    let own_id = device.public().to_hex();
    let own_ed = device
        .require_cloud_signing_key()
        .map_err(invalid)?
        .public_key_hex();
    let (_, code) =
        fingerprint_code("rendezvous", &own_id, &own_ed, Some(&own_id)).map_err(invalid)?;
    println!("Remove this computer — {own_id}\n  Code: {code}");
    retype(&code, input)?;
    for attempt in 0..2 {
        let c: RemovalChallenge = http.request("v1/device/removals/self/challenge", None, Some(&json!({"account":account,"target_roster":"rendezvous","target_device_id":own_id,"actor_key_id":"-","kind":"revoke"})))?.value;
        let transcript = c.build_self(account, &own_id, &own_ed).map_err(invalid)?;
        let result: Result<Reply<RemovalResult>, _> = http.request(
            "v1/device/removals/self",
            None,
            Some(&json!({"challenge_id":c.challenge_id,"signature":sign(device, &transcript)?})),
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other.map(|r| r.value.removal),
        }
    }
    unreachable!()
}

const USAGE: &str = "usage: ck callosum devices <list|approve <enrollment-id>|cancel <enrollment-id>|remove <x25519-hex> [--rotate-token] [--account-file <owner-only-human-token-file>] [--store <daemon-store>]|remove --removal <removal-id>|removal-cancel <removal-id>> --credential <credential-path> --key <device-key-path> --control-url <https-base>. For other-device removal, sign in and save the human account JWT to an owner-only file, as for enroll --account-file; let the daemon sync the account device list first.";

pub(super) fn run(args: &[OsString]) -> Result<(), CliError> {
    let command = args
        .first()
        .map(|s| string_arg(s, "device action"))
        .transpose()?
        .ok_or_else(|| CliError::usage(USAGE))?;
    let mut credential = None;
    let mut key = None;
    let mut control = None;
    let mut human = None;
    let mut store = None;
    let mut removal_id = None;
    let mut rotate = false;
    let mut target = None;
    let mut i = 1;
    while i < args.len() {
        match string_arg(&args[i], "flag")?.as_str() {
            "--credential" => credential = Some(parse_path_flag(args, &mut i, "--credential")?),
            "--key" => key = Some(parse_path_flag(args, &mut i, "--key")?),
            "--control-url" => control = Some(parse_string_flag(args, &mut i, "--control-url")?),
            "--account-file" => human = Some(parse_path_flag(args, &mut i, "--account-file")?),
            "--store" => store = Some(parse_path_flag(args, &mut i, "--store")?),
            "--removal" => removal_id = Some(parse_string_flag(args, &mut i, "--removal")?),
            "--rotate-token" => {
                rotate = true;
                i += 1;
            }
            word if !word.starts_with('-') && target.is_none() => {
                target = Some(word.to_string());
                i += 1;
            }
            _ => return Err(CliError::usage(USAGE)),
        }
    }
    let credential = require_flag(credential, "--credential")?;
    let key = require_flag(key, "--key")?;
    let control = require_flag(control, "--control-url")?;
    let device = DeviceKeypair::load(&key).map_err(cli_error)?;
    device.require_cloud_signing_key().map_err(cli_error)?;
    if command == "remove" && removal_id.is_none() {
        let target = target.as_deref().ok_or_else(|| CliError::usage(USAGE))?;
        target
            .parse::<fed_core::rdv::device_approval::X25519PublicKey>()
            .map_err(cli_error)?;
        if target != device.public().to_hex() && human.is_none() {
            return Err(CliError::usage(format!("other-computer removal requires --account-file; sign in and save the human account JWT in an owner-only file, as for enroll. {USAGE}")));
        }
    }
    if removal_id.is_some()
        && (command != "remove" || target.is_some() || rotate || human.is_some())
    {
        return Err(CliError::usage(USAGE));
    }
    if command != "remove" && (rotate || human.is_some()) {
        return Err(CliError::usage(USAGE));
    }
    if command == "list" && target.is_some() {
        return Err(CliError::usage(USAGE));
    }
    if !matches!(
        command.as_str(),
        "list" | "approve" | "cancel" | "remove" | "removal-cancel"
    ) {
        return Err(CliError::usage(USAGE));
    }
    if matches!(command.as_str(), "approve" | "cancel" | "removal-cancel") {
        target
            .as_deref()
            .ok_or_else(|| CliError::usage(USAGE))?
            .parse::<fed_core::rdv::device_approval::Ulid>()
            .map_err(cli_error)?;
    }
    let current = crate::rdv_control::load_credential(&credential).map_err(cli_error)?;
    #[derive(Deserialize)]
    struct Identity {
        account_id: String,
        x25519_pubkey_hex: String,
    }
    let identity: Identity =
        crate::rdv_renew::decode_token_claims(&current.device_token).map_err(cli_error)?;
    identity
        .account_id
        .parse::<fed_core::rdv::device_approval::Ulid>()
        .map_err(cli_error)?;
    if identity.x25519_pubkey_hex != device.public().to_hex() {
        return Err(cli_error(
            "credential does not belong to this computer's keys",
        ));
    }
    let is_self_revoke = command == "remove"
        && removal_id.is_none()
        && target.as_deref() == Some(&device.public().to_hex());
    let human_token = human.as_deref().map(read_account_file).transpose()?;
    let confirmed = if command == "remove" && removal_id.is_none() && !is_self_revoke {
        let store = daemon_store_path(store).ok_or_else(|| {
            cli_error("set --store or FED_STORE_PATH and let the daemon sync first")
        })?;
        Some(confirm_registry_target(
            &store,
            &credential,
            target.as_deref().expect("validated target"),
            std::io::stdin().lock(),
        )?)
    } else {
        None
    };
    let current = if is_self_revoke {
        current
    } else {
        // Active-device routes require an unexpired bearer. Reuse possession
        // renewal, not human re-enrollment, and let the service judge expiry.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(cli_error)?;
        let outcome = runtime.block_on(async {
            let renewal = crate::rdv_renew::Renewal::production(
                credential.clone(),
                &control,
                std::sync::Arc::new(DeviceKeypair::load(&key).map_err(cli_error)?),
            );
            Ok::<_, CliError>(renewal.check(true).await)
        })?;
        if outcome != crate::rdv_renew::CheckOutcome::Usable {
            return Err(cli_error("device credential possession renewal did not succeed; retry later (no human re-enrollment is needed)"));
        }
        crate::rdv_control::load_credential(&credential).map_err(cli_error)?
    };
    let http = Http::new(&control).map_err(cli_error)?;
    let token = &current.device_token;
    let input = std::io::stdin();
    match command.as_str() {
        "list" => {
            let approvals: Approvals = http
                .request("v1/device/approvals", Some(token), None)
                .map_err(cli_error)?
                .value;
            if approvals.cursor.is_some() {
                return Err(cli_error("approvals returned a non-null cursor"));
            }
            for view in &approvals.enrollments {
                if view.account != identity.account_id {
                    return Err(cli_error("approval belongs to another account"));
                }
                show_enrollment(view).map_err(cli_error)?;
            }
            for view in removal_list(&http, token).map_err(cli_error)? {
                if view.account != identity.account_id {
                    return Err(cli_error("removal belongs to another account"));
                }
                show_removal(&view).map_err(cli_error)?;
            }
        }
        "approve" | "cancel" => {
            let id = target.ok_or_else(|| CliError::usage(USAGE))?;
            id.parse::<fed_core::rdv::device_approval::Ulid>()
                .map_err(cli_error)?;
            let approvals: Approvals = http
                .request("v1/device/approvals", Some(token), None)
                .map_err(cli_error)?
                .value;
            let view = approvals
                .enrollments
                .iter()
                .find(|v| v.enrollment_id == id && v.account == identity.account_id)
                .ok_or_else(|| {
                    cli_error(
                        "enrollment not found in the active-device view; refresh devices list",
                    )
                })?;
            let result = enrollment_action(&http, token, &device, view, &command, input.lock())
                .map_err(cli_error)?;
            show_enrollment(&result).map_err(cli_error)?;
        }
        "remove"
            if removal_id.is_none() && target.as_deref() == Some(&device.public().to_hex()) =>
        {
            if rotate {
                return Err(cli_error("self rotation needs another active device or the protected wait; self-revoke does not rotate tokens"));
            }
            let result = self_revoke(&http, &device, &identity.account_id, input.lock())
                .map_err(cli_error)?;
            show_removal(&result).map_err(cli_error)?;
        }
        "remove" | "removal-cancel" => {
            if let Some(confirmed) = &confirmed {
                if let Some(view) = initiate_removal(
                    &http,
                    human_token.as_deref().expect("validated human bearer"),
                    token,
                    &device,
                    &identity.account_id,
                    confirmed,
                    rotate,
                )
                .map_err(cli_error)?
                {
                    show_removal(&view).map_err(cli_error)?;
                }
                return Ok(());
            }
            let view = {
                let id = removal_id
                    .or(target)
                    .ok_or_else(|| CliError::usage(USAGE))?;
                id.parse::<fed_core::rdv::device_approval::Ulid>()
                    .map_err(cli_error)?;
                removal_list(&http, token)
                    .map_err(cli_error)?
                    .into_iter()
                    .find(|v| v.removal_id == id)
                    .ok_or_else(|| cli_error("removal not found; refresh devices list"))?
            };
            if view.account != identity.account_id {
                return Err(cli_error("removal belongs to another account"));
            }
            let action = if command == "remove" {
                "authorize"
            } else {
                "cancel"
            };
            let result = removal_action(&http, token, &device, &view, action, input.lock())
                .map_err(cli_error)?;
            show_removal(&result).map_err(cli_error)?;
        }
        _ => return Err(CliError::usage(USAGE)),
    }
    Ok(())
}

pub(super) fn withdraw(args: &[OsString]) -> Result<(), CliError> {
    let usage = "usage: ck callosum withdraw <credential-path> --key <device-key-path>";
    if args.len() != 3 || args[1] != "--key" {
        return Err(CliError::usage(usage));
    }
    let credential = Path::new(&args[0]);
    let device = DeviceKeypair::load(Path::new(&args[2])).map_err(cli_error)?;
    let mut pending = rdv_pending::load(credential)
        .map_err(cli_error)?
        .ok_or_else(|| cli_error("no pending enrollment to withdraw"))?;
    let http = Http::new(&pending.control_url).map_err(cli_error)?;
    owner_matches(&pending, &device).map_err(cli_error)?;
    let status: Reply<EnrollmentStatus> = match http.request(
        &format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id),
        Some(&pending.enrollment_token),
        None,
    ) {
        Err(Failure::Refusal {
            status: 401,
            ref code,
            ..
        }) if code == "auth_failed" => {
            refresh(&http, credential, &mut pending, &device).map_err(cli_error)?;
            http.request(
                &format!("v1/device/enrollments/{}", pending.enrollment.enrollment_id),
                Some(&pending.enrollment_token),
                None,
            )
            .map_err(cli_error)?
        }
        other => other.map_err(cli_error)?,
    };
    let current = status.value.enrollment;
    if current.enrollment_id != pending.enrollment.enrollment_id
        || current.account != pending.enrollment.account
        || current.fingerprint != pending.enrollment.fingerprint
        || current.predecessor != pending.enrollment.predecessor
    {
        return Err(cli_error("withdrawal status changed enrollment identity"));
    }
    pending.enrollment = current;
    owner_matches(&pending, &device).map_err(cli_error)?;
    if pending.enrollment.state == "cancelled" {
        rdv_pending::delete(credential).map_err(cli_error)?;
        return Err(cli_error(
            "enrollment is already cancelled; this computer was not enrolled",
        ));
    }
    rdv_pending::save(credential, &pending).map_err(cli_error)?;
    let result: EnrollmentResult = possession(&http, &pending, &device, "withdraw", "cancel")
        .map_err(cli_error)?
        .value;
    result.enrollment.validate().map_err(cli_error)?;
    if result.enrollment.enrollment_id != pending.enrollment.enrollment_id
        || result.enrollment.fingerprint != pending.enrollment.fingerprint
        || result.enrollment.state != "cancelled"
    {
        return Err(cli_error(
            "withdrawal did not return this enrollment as cancelled",
        ));
    }
    rdv_pending::delete(credential).map_err(cli_error)?;
    println!("Enrollment withdrawn; this computer was not enrolled.");
    Ok(())
}

#[cfg(test)]
#[path = "device_approval_tests.rs"]
mod tests;
