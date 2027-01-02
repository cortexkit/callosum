//! Rendezvous HTTP waiting and operator actions. Enrollment bearers never enter
//! the control-socket or device-credential paths.

use super::*;
use cortexkit_fed_client::enrollment::{EnrollmentError, TerminalReason};
use cortexkit_fed_client::internet::blocking_http_client_builder;
use fed_core::rdv::{approval_wire::*, device_approval::Transcript};
use fed_core::time::card_time_utc;
use serde::de::DeserializeOwned;
use serde_json::json;
#[cfg(any(test, feature = "fault-hooks"))]
use std::io::{BufRead as _, Write as _};
use std::{io::Read, sync::Arc, time::Duration};

#[derive(Debug)]
pub(crate) enum Failure {
    /// No connection came about, so the request never went out.
    Unsent,
    /// The request may have arrived, but no answer came back.
    Transport,
    /// A signed decision went out, and nothing says whether it counts.
    Unconfirmed,
    ReviewRequired,
    SelfRemovalNotFound,
    Refusal {
        code: String,
        status: u16,
        retry: u64,
    },
    Invalid(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsent | Self::Transport => f.write_str("device approval transport failed"),
            Self::Unconfirmed => f.write_str(crate::device_approvals::UNCONFIRMED),
            Self::ReviewRequired => write!(
                f,
                "invalid device approval context: A last-approver warning needs confirmation. {CONFIRM_SELF_AGAIN}"
            ),
            Self::SelfRemovalNotFound => f.write_str("device approval refused: removal_not_found (HTTP 404)"),
            Self::Refusal { code, status, .. } => {
                write!(f, "device approval refused: {code} (HTTP {status})")
            }
            Self::Invalid(s) => write!(f, "invalid device approval context: {s}"),
        }
    }
}

fn invalid(s: impl ToString) -> Failure {
    Failure::Invalid(s.to_string())
}
fn cli_error(e: impl ToString) -> CliError {
    CliError::new(EXIT_FAILURE, e.to_string())
}
fn removal_error(failure: Failure) -> CliError {
    let kind = match failure {
        Failure::Unconfirmed => CliErrorKind::Unconfirmed,
        _ => CliErrorKind::General,
    };
    CliError {
        kind,
        ..cli_error(failure)
    }
}

const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// How long a signed request waits for its first answer, how soon the repeat
/// follows, and how long that one waits. Together they stay within
/// `REQUEST_LIMIT`. None is measured from the start of the first request: where
/// that clock goes on during sleep, a repeat after a sleep would have no time.
const FIRST_ANSWER_LIMIT: Duration = Duration::from_secs(15);
const REPEAT_AFTER: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 1_000 });
const REPEAT_LIMIT: Duration = Duration::from_secs(14);
const SELF_CHALLENGE: &str = "v1/device/removals/self/challenge";
const CONFIRM_SELF_AGAIN: &str =
    "Run the remove command again to review this computer's removal and retype its code.";

pub(crate) struct Reply<T> {
    pub(crate) value: T,
    // Missing metadata does not tell us whether another approver remains.
    last_approver_warning: bool,
}
pub(crate) struct Http {
    client: Client,
    base: Url,
}

impl Http {
    pub(crate) fn new(base: &str) -> Result<Self, Failure> {
        Ok(Self {
            base: parse_control_base(base).map_err(invalid)?,
            client: blocking_http_client_builder()
                .timeout(REQUEST_LIMIT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(invalid)?,
        })
    }

    pub(crate) fn request<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Reply<T>, Failure> {
        self.send(path, bearer, body, REQUEST_LIMIT)
    }

    /// Send a request that carries a signature, and exactly the same request
    /// once more if no usable answer comes. The connection can have died, for
    /// example while this computer slept, after the service took the decision.
    /// The service returns the answer of a used challenge to the same signature,
    /// so the repeat neither counts twice nor needs a second yes of the person
    /// (rdv-wire.md §3.6, "After a signed request").
    ///
    /// `Failure::Unconfirmed` means that the decision may have counted. Any other
    /// failure means that it didn't, except `removal_conflict` for
    /// `own_removal`, this computer's removal of itself: that one is stored.
    fn request_signed<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: &Value,
        own_removal: bool,
    ) -> Result<Reply<T>, Failure> {
        let first = match self.send(path, bearer, Some(body), FIRST_ANSWER_LIMIT) {
            Err(failure)
                if is_no_usable_answer(&failure) && !(own_removal && is_stored(&failure)) =>
            {
                failure
            }
            answered => return answered,
        };
        std::thread::sleep(REPEAT_AFTER);
        self.send(path, bearer, Some(body), REPEAT_LIMIT)
            .map_err(|second| after_repeat(&first, second, own_removal))
    }

    fn send<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
        limit: Duration,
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
        let response = request.timeout(limit).send().map_err(|error| {
            if error.is_connect() {
                Failure::Unsent
            } else {
                Failure::Transport
            }
        })?;
        let status = response.status();
        let last_approver_warning = path == SELF_CHALLENGE
            && status.is_success()
            && response
                .headers()
                .get("ck-last-approver")
                .is_some_and(|header| header.as_bytes() == b"true");
        let retry = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        // A proxy in front of the service answers with a page of its own when the service is
        // away. That passes, so it counts like no answer.
        let unreadable = |error: String| {
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                Failure::Transport
            } else {
                invalid(error)
            }
        };
        let mut raw = Vec::new();
        response
            .take(1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| Failure::Transport)?;
        if raw.len() > 1024 * 1024 {
            return Err(unreadable("response exceeds 1 MiB".into()));
        }
        let value =
            fed_core::strict_json::parse(&raw).map_err(|error| unreadable(error.to_string()))?;
        if !status.is_success() {
            // The service adds a text for people to some refusals. It is not
            // used, and it must not hide which refusal this is.
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
                retry_after_s: Option<u64>,
            }
            let refusal: Refusal =
                serde_json::from_value(value).map_err(|error| unreadable(error.to_string()))?;
            return Err(Failure::Refusal {
                code: refusal.error,
                status: status.as_u16(),
                retry: retry.max(refusal.retry_after_s.unwrap_or(0)),
            });
        }
        Ok(Reply {
            value: serde_json::from_value(value).map_err(invalid)?,
            last_approver_warning,
        })
    }
}

/// What a signed request ended with whose first attempt brought no usable answer.
fn after_repeat(first: &Failure, second: Failure, own_removal: bool) -> Failure {
    let settled = if matches!(first, Failure::Unsent) {
        // Only the repeat can have counted, so its refusal is the answer.
        matches!(second, Failure::Unsent) || !is_no_usable_answer(&second)
    } else {
        // After a first answer that the removal is stored, no refusal can deny it.
        settles_the_first(&second, own_removal) && !is_stored(first)
    };
    if settled || (own_removal && is_stored(&second)) {
        second
    } else {
        Failure::Unconfirmed
    }
}

/// Whether the service says that it has stored the removal, and that only a later
/// step failed.
fn is_stored(failure: &Failure) -> bool {
    matches!(failure, Failure::Refusal { code, .. } if code == "removal_conflict")
}

/// Whether the service may have acted on a signed request that ended like this.
/// It answers `removal_conflict`, and most refusals with a 5xx status, also when
/// only a step after the decision failed.
fn is_no_usable_answer(failure: &Failure) -> bool {
    match failure {
        Failure::Unsent | Failure::Transport | Failure::Unconfirmed | Failure::Invalid(_) => true,
        Failure::ReviewRequired | Failure::SelfRemovalNotFound => false,
        Failure::Refusal { code, status, .. } => {
            is_stored(failure) || (*status >= 500 && code != "activation_pending")
        }
    }
}

/// Whether this refusal of the repeat also says that the first request didn't
/// count. The service gives these only after it has looked for the stored answer
/// of the challenge; any other one can come before that. It forgets its answer to
/// a device's removal of itself when the challenge expires.
fn settles_the_first(refusal: &Failure, own_removal: bool) -> bool {
    let Failure::Refusal { code, .. } = refusal else {
        return false;
    };
    match code.as_str() {
        "challenge_expired" | "challenge_spent" => !own_removal,
        "signature_invalid"
        | "sequence_exhausted"
        | "enrollment_conflict"
        | "enrollment_cancelled"
        | "enrollment_already_active"
        | "activation_pending"
        | "removal_already_decided" => true,
        _ => false,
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

#[cfg(test)]
fn show_enrollment(v: &EnrollmentView) -> Result<(), String> {
    // The person approving must compare against the code shown on the
    // joining device itself, so this card never displays a code. This
    // computer's own joining code is shown by the waiting screen instead.
    v.validate()?;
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
    println!(
        "  Turns on by itself at {} unless cancelled",
        card_time_utc(&v.activate_after_ms)
    );
    if let Some(hold) = &v.automatic_hold {
        println!("  Automatic activation held: {hold}; the time is a provisional lower bound and may move later.");
    }
    if let Some(p) = &v.predecessor {
        // The predecessor's keys are never sent, so there is no code to recompute
        // and the card shows only the prefix of its approval fingerprint.
        println!(
            "  Approval also retires {} (approval fingerprint {}…)",
            p.device_id,
            &p.approval_fingerprint[..16]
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

#[cfg(any(test, feature = "fault-hooks"))]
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

#[cfg(test)]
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
    submit_enrollment_action(http, token, device, view, action)
}

pub(crate) fn submit_enrollment_action(
    http: &Http,
    token: &str,
    device: &DeviceKeypair,
    view: &EnrollmentView,
    action: &str,
) -> Result<EnrollmentView, Failure> {
    let path = format!("v1/device/approvals/{}", view.enrollment_id);
    for attempt in 0..2 {
        let c: ActionChallenge = http.request(&format!("{path}/challenge"), Some(token), Some(&json!({"action":action,"target_roster":view.roster,"target_approval_fingerprint":view.fingerprint,"enrollment_version":view.state_version})))?.value;
        let transcript = c
            .build(view, action, &device.public().to_hex())
            .map_err(invalid)?;
        let result: Result<Reply<EnrollmentResult>, _> = http.request_signed(
            &format!("{path}/{action}"),
            Some(token),
            &json!({"challenge_id":c.challenge_id,"signature":sign(device, &transcript)?}),
            false,
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other.and_then(|r| answered(view, action, r.value.enrollment)),
        }
    }
    unreachable!()
}

/// The service's answer to an approve or cancel, accepted only when it names the card that
/// was checked and signed for and shows the action applied. A well-formed reply about
/// another enrollment, or one still pending, must not read as success. Nor does it say
/// that nothing happened, because the signed request arrived.
fn answered(
    view: &EnrollmentView,
    action: &str,
    result: EnrollmentView,
) -> Result<EnrollmentView, Failure> {
    let expected = if action == "approve" {
        "active"
    } else {
        "cancelled"
    };
    if result.enrollment_id != view.enrollment_id
        || result.account != view.account
        || result.roster != view.roster
        || result.fingerprint != view.fingerprint
        || result.state != expected
    {
        return Err(Failure::Unconfirmed);
    }
    Ok(result)
}

#[cfg(test)]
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

pub(crate) fn submit_removal_action(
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
        let result: Result<Reply<RemovalResult>, _> = http.request_signed(
            &format!("{path}/{action}"),
            Some(token),
            &json!({"challenge_id":c.challenge_id,"signature":sign(device, &transcript)?}),
            false,
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            other => return other.map(|r| r.value.removal),
        }
    }
    unreachable!()
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedTarget {
    pub id: String,
    pub ed25519: String,
    pub fingerprint: String,
}

#[cfg(any(test, feature = "fault-hooks"))]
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
    println!("  This computer hasn't received the sign-in method or creation time. You'll see them when you review the removal, if they're available.");
    retype(&code, input)?;
    Ok(ConfirmedTarget {
        id,
        ed25519: card.ed25519_pubkey_hex,
        fingerprint,
    })
}

#[cfg(any(test, feature = "fault-hooks"))]
pub fn confirm_registry_target(
    store: &Path,
    credential: &Path,
    target: &str,
    input: impl std::io::BufRead,
) -> Result<ConfirmedTarget, CliError> {
    let missing = || {
        cli_error(
            "not in this computer's copy of the account's device list; let Connected Devices read the list first",
        )
    };
    let _ = credential;
    let binding = crate::store::enrollment_cli_account_binding(store)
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

/// Every removal that the service lists, as it sent them. It keeps the past ones, too, and a newer
/// one can have a member that this version doesn't know. So the caller reads each by itself.
pub(crate) fn removal_list(http: &Http, token: &str) -> Result<Vec<Value>, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Removals {
        removals: Vec<Value>,
        #[serde(deserialize_with = "Option::deserialize")]
        cursor: Option<String>,
    }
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
        if page.removals.len() > 50 {
            return Err(invalid("removal page exceeds 50 rows"));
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

pub(crate) fn check_self_challenge(
    http: &Http,
    account: &str,
    target: &ConfirmedTarget,
) -> Result<(String, Transcript, bool), Failure> {
    let reply: Reply<RemovalChallenge> = http.request(
        SELF_CHALLENGE,
        None,
        Some(&json!({"account":account,"target_roster":"rendezvous","target_device_id":target.id,"actor_key_id":"-","kind":"revoke"})),
    ).map_err(|error| match &error {
        Failure::Refusal { status: 404, code, .. } if code == "removal_not_found" => Failure::SelfRemovalNotFound,
        _ => error,
    })?;
    let c = reply.value;
    let transcript = c
        .build_self(account, &target.id, &target.ed25519)
        .map_err(invalid)?;
    Ok((c.challenge_id, transcript, reply.last_approver_warning))
}

/// `None` means that the service has stored the removal without finishing it.
pub(crate) fn self_revoke(
    http: &Http,
    device: &DeviceKeypair,
    account: &str,
    target: &ConfirmedTarget,
    warning_acknowledged: bool,
    before_request: impl FnOnce() -> Result<(), Failure>,
) -> Result<Option<RemovalView>, Failure> {
    let mut before_request = Some(before_request);
    for attempt in 0..2 {
        let (challenge_id, transcript, warns) = check_self_challenge(http, account, target)?;
        if warns && !warning_acknowledged {
            return Err(Failure::ReviewRequired);
        }
        if let Some(before_request) = before_request.take() {
            before_request()?;
        }
        let result: Result<Reply<RemovalResult>, _> = http.request_signed(
            "v1/device/removals/self",
            None,
            &json!({"challenge_id":challenge_id,"signature":sign(device, &transcript)?}),
            true,
        );
        match result {
            Err(e) if attempt == 0 && stale(&e) => continue,
            Err(e) if is_stored(&e) => return Ok(None),
            other => return other.map(|r| Some(r.value.removal)),
        }
    }
    unreachable!()
}

async fn saved_request_is_unreadable(
    context: &crate::secret_ops::Context,
) -> Result<bool, CliError> {
    use crate::rdv_pending::{saved_request, SavedRequest};

    let secrets = Arc::clone(&context.secrets);
    crate::blocking::run_blocking("read saved request", move || {
        saved_request(&secrets, &secrets.keypair())
    })
    .await
    .map_err(cli_error)?
    .map(|request| request == SavedRequest::Unreadable)
    .map_err(cli_error)
}

pub(crate) async fn daemon_withdraw(
    context: &crate::secret_ops::Context,
) -> Result<Value, CliError> {
    let client = context.enrollment_client();
    let is_pair = match client.saved_pending().await {
        Ok(pending) => pending.is_some_and(|pending| pending.is_join()),
        // Nobody can tell what it is. `withdraw` ends it all the same.
        Err(EnrollmentError::Invalid(_)) if saved_request_is_unreadable(context).await? => false,
        // It can never be completed, and `withdraw` ends it.
        Err(EnrollmentError::SealingKeyLost) => false,
        Err(error) => return Err(super::enrollment::cli_error(error)),
    };
    let withdrawn = if is_pair {
        client.withdraw_pair().await
    } else {
        client.withdraw().await
    };
    match withdrawn {
        Ok(()) => {}
        Err(EnrollmentError::Terminal {
            reason: TerminalReason::Unconfirmed,
            message,
        }) => return Ok(json!({"state":"given_up", "note":message})),
        Err(EnrollmentError::AlreadyActive) => {
            return Err(cli_error(if is_pair {
                crate::pair_join::CANNOT_STOP
            } else {
                "This computer is in your account already, so this request can't be withdrawn. To \
                 finish it, run ck callosum enroll --resume. To take the computer off the account \
                 instead, remove it on another device of yours."
            }))
        }
        Err(error) => return Err(super::enrollment::cli_error(error)),
    }
    crate::blocking::run_blocking("enrollment withdrawal confirmation", || {
        println!("Enrollment withdrawn; this computer was not enrolled.");
    })
    .await
    .map_err(cli_error)?;
    Ok(json!({"state":"withdrawn"}))
}

#[cfg(test)]
#[path = "device_approval_tests.rs"]
mod tests;

pub(crate) fn validate_daemon_removal(
    context: &crate::secret_ops::Context,
    params: &crate::secret_ops::RemovalParams,
    cancel: bool,
) -> Result<(), CliError> {
    let preview_account = params.self_removal_preview_account.as_deref();
    let acknowledged_account = params.acknowledged_last_approver_account.as_deref();
    if acknowledged_account.is_some() && acknowledged_account != preview_account {
        return Err(cli_error(CONFIRM_SELF_AGAIN));
    }
    let code = params.code.replace('-', "");
    if code.len() != 12 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(cli_error(
            "removal requires the target's retyped 12-digit code",
        ));
    }
    if let Some(id) = &params.removal_id {
        id.parse::<fed_core::rdv::device_approval::Ulid>()
            .map_err(cli_error)?;
        if params.target.is_some()
            || params.confirmed.is_some()
            || params.rotate_token
            || params.account_token.is_some()
            || preview_account.is_some()
        {
            return Err(cli_error(
                "a pending removal cannot change its target or authorization",
            ));
        }
        // Confirming a pending removal has its own operator-approved route.
        if !cancel {
            return Err(cli_error(
                "confirm a pending removal with callosum.device_approval_answer",
            ));
        }
        return Ok(());
    }
    if cancel {
        return Err(cli_error("removal-cancel requires a removal id"));
    }
    let target = params
        .target
        .as_deref()
        .ok_or_else(|| cli_error("removal target is missing"))?;
    let public = PublicKey::from_hex(target).map_err(cli_error)?;
    let device = context.secrets.keypair();
    let ed25519 = if public == device.public() {
        if params.rotate_token {
            return Err(cli_error("self-revoke does not rotate tokens"));
        }
        device
            .require_cloud_signing_key()
            .map_err(|error| CliError {
                kind: crate::cli::CliErrorKind::RemovalKeyUnusable,
                ..cli_error(error)
            })?
            .public_key_hex()
    } else {
        if preview_account.is_some() {
            return Err(cli_error(
                "only self-removal can use a self-removal preview",
            ));
        }
        if params.account_token.as_deref().is_none_or(str::is_empty) {
            return Err(cli_error("other-computer removal requires --account-file"));
        }
        #[cfg(test)]
        tests::park_removal_store_lookup(&context.store_path);
        let binding = crate::store::enrollment_cli_account_binding(&context.store_path)
            .map_err(cli_error)?
            .ok_or_else(|| CliError {
                kind: crate::cli::CliErrorKind::RemovalDeviceListMissing,
                ..cli_error("let Connected Devices read the account's device list first")
            })?;
        crate::store::rdv_cli_registry_removal_card(&context.store_path, public, &binding)
            .map_err(cli_error)?
            .ok_or_else(|| CliError {
                kind: crate::cli::CliErrorKind::RemovalDeviceGone,
                ..cli_error("target is no longer in the account device list")
            })?
            .ed25519_pubkey_hex
    };
    let (fingerprint, expected) =
        fingerprint_code("rendezvous", target, &ed25519, Some(target)).map_err(cli_error)?;
    let expected_target = ConfirmedTarget {
        id: target.into(),
        ed25519,
        fingerprint,
    };
    if params.confirmed.as_ref() != Some(&expected_target) || expected.replace('-', "") != code {
        return Err(cli_error(
            "removal keys/code changed; refresh and confirm the target again",
        ));
    }
    Ok(())
}

pub(crate) fn preview_self_removal(
    context: &crate::secret_ops::Context,
    target: ConfirmedTarget,
) -> Result<crate::secret_ops::SelfRemovalPreview, CliError> {
    let token = context.secrets.token().map_err(cli_error)?;
    let (account, own) = own_removal_target(context, &token)?;
    if target != own {
        return Err(cli_error(
            "self-removal preview requires this computer's exact public keys",
        ));
    }
    let http = Http::new(&context.control_url).map_err(cli_error)?;
    let (_, _, last_approver_warning) =
        check_self_challenge(&http, &account, &target).map_err(removal_error)?;
    Ok(crate::secret_ops::SelfRemovalPreview {
        account,
        target,
        last_approver_warning,
    })
}

pub(crate) fn own_removal_target(
    context: &crate::secret_ops::Context,
    token: &str,
) -> Result<(String, ConfirmedTarget), CliError> {
    let (account, public) = removal_identity(context, token)?;
    let ed25519 = context
        .secrets
        .keypair()
        .require_cloud_signing_key()
        .map_err(cli_error)?
        .public_key_hex();
    let (fingerprint, _) =
        fingerprint_code("rendezvous", &public, &ed25519, Some(&public)).map_err(cli_error)?;
    Ok((
        account,
        ConfirmedTarget {
            id: public,
            ed25519,
            fingerprint,
        },
    ))
}

fn removal_identity(
    context: &crate::secret_ops::Context,
    token: &str,
) -> Result<(String, String), CliError> {
    let device = context.secrets.keypair();
    #[derive(Deserialize)]
    struct Identity {
        account_id: String,
        x25519_pubkey_hex: String,
    }
    let identity: Identity = crate::rdv_renew::decode_token_claims(token).map_err(cli_error)?;
    identity
        .account_id
        .parse::<fed_core::rdv::device_approval::Ulid>()
        .map_err(cli_error)?;
    if identity.x25519_pubkey_hex != device.public().to_hex() {
        return Err(cli_error(
            "credential does not belong to this computer's keys",
        ));
    }
    Ok((identity.account_id, identity.x25519_pubkey_hex))
}

pub(crate) fn prepare_removal_cancel(
    context: &crate::secret_ops::Context,
    params: &crate::secret_ops::RemovalParams,
) -> Result<RemovalView, CliError> {
    validate_daemon_removal(context, params, true)?;
    let token = context.secrets.token().map_err(cli_error)?;
    let (account, _) = removal_identity(context, &token)?;
    let http = Http::new(&context.control_url).map_err(cli_error)?;
    let id = params.removal_id.as_deref().expect("validated removal id");
    let row = removal_list(&http, &token)
        .map_err(cli_error)?
        .into_iter()
        .find(|row| row["removal_id"] == id)
        .ok_or_else(|| cli_error("removal not found; refresh devices list"))?;
    let view: RemovalView =
        serde_json::from_value(row).map_err(|_| cli_error(crate::device_approvals::UNREADABLE))?;
    let expected = view
        .validate()
        .map_err(|_| cli_error(crate::device_approvals::UNREADABLE))?;
    if view.account != account {
        return Err(cli_error("removal belongs to another account"));
    }
    if view.state != "pending" {
        return Err(cli_error("removal is already resolved"));
    }
    if params.code.replace('-', "") != expected.replace('-', "") {
        return Err(CliError::usage("device approval code does not match"));
    }
    Ok(view)
}

pub(crate) fn submit_removal_cancel(
    context: &crate::secret_ops::Context,
    view: &RemovalView,
) -> Result<Value, CliError> {
    // The question can outlast the token, and a different account may have
    // signed in while it was open. Use the current credential for this card.
    let token = context.secrets.token().map_err(cli_error)?;
    let (account, _) = removal_identity(context, &token)?;
    if account != view.account {
        return Err(cli_error(
            "The account changed. Refresh devices list and try again.",
        ));
    }
    let http = Http::new(&context.control_url).map_err(cli_error)?;
    let device = context.secrets.keypair();
    let view =
        submit_removal_action(&http, &token, &device, view, "cancel").map_err(removal_error)?;
    serde_json::to_value(view).map_err(cli_error)
}

pub(crate) fn daemon_remove(
    context: &crate::secret_ops::Context,
    params: crate::secret_ops::RemovalParams,
) -> Result<Value, CliError> {
    validate_daemon_removal(context, &params, false)?;
    let device = context.secrets.keypair();
    let token = context.secrets.token().map_err(cli_error)?;
    let (account, public) = removal_identity(context, &token)?;
    let http = Http::new(&context.control_url).map_err(cli_error)?;
    let view = if params.target.as_deref() == Some(public.as_str()) {
        if params
            .self_removal_preview_account
            .as_deref()
            .is_some_and(|preview| preview != account)
        {
            return Err(cli_error(format!(
                "This computer's account changed. {CONFIRM_SELF_AGAIN}"
            )));
        }
        let view = self_revoke(
            &http,
            &device,
            &account,
            params.confirmed.as_ref().expect("validated target"),
            params.acknowledged_last_approver_account.is_some(),
            || {
                let noted = context.secrets.note_own_removal(&account, &token);
                noted.map_err(invalid)
            },
        )
        .map_err(removal_error)?;
        let Some(view) = view else {
            // The caller looks once more whether the removal is finished.
            return Ok(json!({"state":"retiring"}));
        };
        // Only a finished removal of exactly this computer ends its sign-in.
        if removed_this_computer(&view, &account, &public) {
            context.sign_out_now(
                &cortexkit_fed_client::renewal::CheckedCredential {
                    account_id: account.clone(),
                    device_token: token.clone(),
                    replaced_by: None,
                },
                crate::secret_source::SignedOut::DeviceRemoved,
            );
        }
        view
    } else {
        let view = initiate_removal(
            &http,
            params
                .account_token
                .as_deref()
                .expect("validated human proof"),
            &token,
            &device,
            &account,
            params.confirmed.as_ref().expect("validated target"),
            params.rotate_token,
        )
        .map_err(removal_error)?;
        let Some(view) = view else {
            return Ok(json!({"ok":true}));
        };
        view
    };
    serde_json::to_value(view).map_err(cli_error)
}

pub(crate) fn removed_this_computer(view: &RemovalView, account: &str, public: &str) -> bool {
    view.state == "removed"
        && view.kind == "revoke"
        && view.account == account
        && view.target_roster == "rendezvous"
        && view.target_device_id == public
}
