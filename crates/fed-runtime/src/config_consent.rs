//! Serving the daemon's `consent/v1` request: ask a phone or Desktop to approve
//! a settings change through a Cingulate `config_plan` card.
//!
//! When the daemon's config gate needs a person to approve a plan and this
//! computer cannot prompt, the daemon sends callosum a `consent/v1` REQUEST on
//! channel 0 and a CANCEL with the same correlation when it stops waiting.
//! [`ConsentHandler::handle`] is that request's whole life, written without
//! the transport so the SDK adapter only has to hand it the decoded request,
//! a cancellation signal tied to the request's correlation and the daemon's
//! remaining budget, and send back what it returns:
//!
//! 1. An inconsistent request (its plan does not hash to its digest, or its
//!    revision or input vector differ from the plan's) is declined.
//! 2. With no answering surface holding an eligible approval key, or when
//!    Cingulate refuses the filing, the reply is the error
//!    `approval_surface_unavailable`: the daemon keeps the plan and says no
//!    device could be asked, instead of counting it as declined.
//! 3. Otherwise one `config_plan` card is filed, bound to a fresh 128-bit
//!    correlation, and callosum waits on it with `consent.await` until it
//!    settles, expires, or the daemon cancels (which withdraws the card).
//! 4. A device's approval is accepted only after every check in
//!    [`crate::consent_statement::verify`]. A refused approval is reported
//!    to the card with `consent.report_unverified`, which reopens it so the
//!    person can try again while time remains. Anything else is declined.
//!
//! That is a request without `waits`. One with `waits: true` has no deadline
//! and outlives restarts of both sides; [`waiting`] has its rules.
//!
//! Callosum's own module handler connects the SDK's channel-0 control hook to
//! [`ConsentHandler::serve_control_request`], including cancellation. Advertising
//! and serving `consent/v1` stay gated by [`CONSENT_V1_SERVED`] until the card
//! readers support reopened rounds.

use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_store::StoreError;
use fed_core::identity::PublicKey;
use serde_json::{json, Map, Value};
use subc_protocol::consent::{
    ConsentDecision, ConsentRequest, ConsentResponse, CONSENT_V1, CONSENT_WAITS_V1,
};
use subc_protocol::error_codes;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::approval_public_key::{ApprovalKey, KeyKind, RSA_SIGNATURE_LEN};
use crate::consent_statement::{
    verify_with_proof, AnsweringSurface, CardBinding, Check, CurrentPhone, PhoneDirectory,
    VerifiedProof,
};
use crate::roster::DeviceClass;
use crate::store::FedStore;
use crate::subc::{CatalogClient, LocalManagementCall};

#[path = "config_consent_waiting.rs"]
mod waiting;
use waiting::{remove_display, RequestExtras, WaitingCards};
pub use waiting::{EarlyRequests, RegistrationLink, ServiceLink, MAX_WAITING_CARDS};

/// Whether callosum lists `consent/v1` in its HELLO `control_ops`, which is
/// what makes the daemon send it settings approvals. A card this handler files
/// can reopen as a new round after a refused approval, so it may only be on
/// while Core's person-notice intake and the phone both read rounds; a reader
/// that doesn't would treat the reopened card as already settled. Both do:
/// Core since b2ec0c809e, the phone since TestFlight 408.
pub const CONSENT_V1_SERVED: bool = true;

/// The error code that tells the daemon no device could be asked, so it keeps
/// the plan instead of counting the request as declined.
pub const SURFACE_UNAVAILABLE: &str = "approval_surface_unavailable";

const INVALID_REQUEST: &str = "invalid_request";

/// The daemon gives a settings approval at most five minutes, unless the
/// request waits.
pub const MAX_BUDGET: Duration = Duration::from_millis(300_000);

/// Cingulate bounds one `consent.await` call at 120 seconds.
pub const AWAIT_SLICE: Duration = Duration::from_millis(120_000);

/// At most this many approval requests are open at once; another is answered
/// `approval_surface_unavailable`. The daemon asks for one plan at a time, so
/// this only bounds a misbehaving or replaced daemon connection.
pub const MAX_OPEN_REQUESTS: usize = 4;

/// The module that holds the cards.
const CINGULATE: &str = "cingulate";
const LOCAL_CONFIG_PLAN_CAPABILITY: &str = "config-plan-local/v1";
const CONFIG_PLAN_FILES_CAPABILITY: &str = "config-plan-files/v1";
const CONFIG_PLAN_TEXTS_CAPABILITY: &str = "config-plan-texts/v1";
const CONFIG_PLAN_AUTHORS_CAPABILITY: &str = "config-plan-authors/v1";
const CONFIG_PLAN_DECLINE_CAPABILITY: &str = "config-plan-decline-does/v1";
const CONFIG_PLAN_NO_EXPIRY_CAPABILITY: &str = "config-plan-no-expiry/v1";
const GET_BY_KEY_CAPABILITY: &str = "consent-get-by-key/v1";

/// Bound on one filing, report or withdrawal call.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Extra transport time on top of an await's own wait bound.
const AWAIT_MARGIN: Duration = Duration::from_secs(5);

/// Pause before retrying an await that failed, or that came back pending well
/// before its wait bound, so a failing Cingulate is not called in a tight loop.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The pause grows up to this for a card without a deadline: Approvals may stay
/// away for hours.
const MAX_RETRY_PAUSE: Duration = Duration::from_secs(30);

/// The card option a person picks to decline.
const DECLINE_OPTION: &str = "decline";

/// Approvals' code for an id that it doesn't know, or that isn't Callosum's.
const NOT_OWNER_CODE: &str = "elicitation_not_owner";

/// After one of these Approvals never answers for the card again, so neither a
/// wait on it nor a report about it is repeated.
const FINAL_CARD_CODES: [&str; 4] = [
    "elicitation_expired",
    "elicitation_not_found",
    "elicitation_requester_refused",
    "elicitation_invalid_request",
];

/// This version refuses a yes to a card with content that it can't explain, spells out
/// hidden characters, and lets an unused yes expire. The daemon sends settings cards
/// only to a Callosum that says so.
pub const CONSENT_STRICT_V1: &str = "consent.strict/v1";

/// The HELLO `control_ops` callosum adds beyond the SDK's own, given whether
/// `consent/v1` is served. The SDK adapter passes [`CONSENT_V1_SERVED`].
/// [`CONSENT_WAITS_V1`] only tells the daemon that a `consent/v1` request may carry
/// `waits`, and [`CONSENT_STRICT_V1`] that a yes counts only for a card that explains
/// everything; no request comes under these names.
pub fn extra_control_ops(consent_served: bool) -> Vec<&'static str> {
    if consent_served {
        vec![CONSENT_V1, CONSENT_WAITS_V1, CONSENT_STRICT_V1]
    } else {
        Vec::new()
    }
}

/// What the daemon's request gets back.
#[derive(Debug, Clone, PartialEq)]
pub enum ConsentReply {
    /// A `consent/v1` RESPONSE body.
    Response(ConsentResponse),
    /// A `consent/v1` ERROR with this code.
    Error { code: &'static str, message: String },
}

impl ConsentReply {
    fn declined(request: &ConsentRequest) -> Self {
        Self::Response(ConsentResponse::new(request, ConsentDecision::Declined))
    }

    /// The approval card for the request ended before a person answered it.
    fn expired(request: &ConsentRequest) -> Self {
        Self::Response(ConsentResponse::new(request, ConsentDecision::Expired))
    }

    fn unavailable(message: &str) -> Self {
        Self::Error {
            code: SURFACE_UNAVAILABLE,
            message: message.to_string(),
        }
    }
}

/// A failed call to another local module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError {
    pub code: Option<String>,
    pub message: String,
}

impl ServiceError {
    fn ends_card(&self) -> bool {
        self.code
            .as_deref()
            .is_some_and(|code| FINAL_CARD_CODES.contains(&code))
    }

    /// Whether the module may have done what was asked. A lost route or a
    /// timeout carries a code when the daemon reported it and none when the
    /// client saw it first. Any other code is a definite refusal.
    fn leaves_outcome_unknown(&self) -> bool {
        self.code.as_deref().is_none_or(|code| {
            matches!(
                code,
                error_codes::UNKNOWN_CHANNEL
                    | error_codes::STALE_ROUTE_EPOCH
                    | error_codes::MODULE_TIMEOUT
            )
        })
    }
}

/// What the running Approvals can do with a `config_plan` card, from one read
/// of its live catalog entry. An unreadable catalog counts as none of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfigPlanSupport {
    /// It can route a local Desktop answer.
    pub local_answers: bool,
    /// It accepts `files`, `safety_level` and `replaces_unreadable_settings`.
    pub files: bool,
    /// It accepts `field_texts` and `field_directions` beside the plan.
    pub texts: bool,
    /// It accepts `changed_by` and `answer_words` beside the plan.
    pub authors: bool,
    /// It accepts `decline_does` beside the plan.
    pub decline_does: bool,
    /// It accepts a card without `expires_in_ms`.
    pub no_expiry: bool,
    /// Its `consent.get` finds a card by the `dedup_key` it was filed under.
    pub get_by_key: bool,
}

/// One management call to another local module, as callosum. Production
/// uses [`ManagementService`]; tests script the replies.
#[async_trait::async_trait]
pub trait ModuleService: Send + Sync {
    /// Whether this registration can file a returned-computer card with no deadline.
    async fn returned_computer_cards(&self) -> bool {
        false
    }

    /// Whether this Approvals registration takes `words` beside the English texts of a card.
    async fn card_words(&self) -> bool {
        false
    }

    /// What this Approvals registration supports on a `config_plan` card.
    async fn config_plan_support(&self) -> Option<ConfigPlanSupport> {
        Some(ConfigPlanSupport::default())
    }

    /// Call `method` with `params` and return the reply's `result`.
    async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ServiceError>;
}

/// A [`ModuleService`] over callosum's own management client: the route the
/// daemon stamps `reserved:callosum`, which is the only principal Cingulate
/// lets file configuration approval requests and prefrontal lets post
/// consent-key notices.
pub struct ManagementService {
    client: Arc<dyn LocalManagementCall>,
    module: &'static str,
    catalog: Option<CatalogClient>,
}

impl ManagementService {
    pub fn new(client: Arc<dyn LocalManagementCall>, module: &'static str) -> Self {
        Self {
            client,
            module,
            catalog: None,
        }
    }

    /// The Cingulate card service.
    pub fn cingulate(client: Arc<dyn LocalManagementCall>, catalog: CatalogClient) -> Self {
        Self {
            catalog: Some(catalog),
            ..Self::new(client, CINGULATE)
        }
    }

    async fn provides<const N: usize>(&self, capabilities: [&str; N]) -> Option<[bool; N]> {
        self.catalog
            .as_ref()?
            .running_module_provides(self.module, capabilities)
            .await
    }
}

#[async_trait::async_trait]
impl ModuleService for ManagementService {
    async fn returned_computer_cards(&self) -> bool {
        self.provides(["card-requester-callosum/v1", "consent-no-expiry/v1"])
            .await
            == Some([true, true])
    }

    async fn card_words(&self) -> bool {
        self.provides(["card-words/v1"]).await == Some([true])
    }

    async fn config_plan_support(&self) -> Option<ConfigPlanSupport> {
        if self.catalog.is_none() {
            return Some(ConfigPlanSupport::default());
        }
        let [local_answers, files, texts, authors, decline_does, no_expiry, get_by_key] = self
            .provides([
                LOCAL_CONFIG_PLAN_CAPABILITY,
                CONFIG_PLAN_FILES_CAPABILITY,
                CONFIG_PLAN_TEXTS_CAPABILITY,
                CONFIG_PLAN_AUTHORS_CAPABILITY,
                CONFIG_PLAN_DECLINE_CAPABILITY,
                CONFIG_PLAN_NO_EXPIRY_CAPABILITY,
                GET_BY_KEY_CAPABILITY,
            ])
            .await?;
        Some(ConfigPlanSupport {
            local_answers,
            files,
            texts,
            authors,
            decline_does,
            no_expiry,
            get_by_key,
        })
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ServiceError> {
        let body =
            serde_json::to_vec(&json!({"method": method, "params": params})).map_err(|error| {
                ServiceError {
                    code: None,
                    message: format!("encode {method}: {error}"),
                }
            })?;
        let reply = self
            .client
            .call_management_with_error(self.module, body, timeout)
            .await
            .map_err(|error| ServiceError {
                code: error.code,
                message: error.message,
            })?;
        reply_result(&reply)
    }
}

/// Read a management reply: `{"result": ...}` or `{"error": {code, message}}`.
pub fn reply_result(reply: &[u8]) -> Result<Value, ServiceError> {
    let malformed = || ServiceError {
        code: None,
        message: "malformed reply".into(),
    };
    let mut reply: Map<String, Value> = serde_json::from_slice(reply).map_err(|_| malformed())?;
    if let Some(error) = reply.remove("error").filter(|error| !error.is_null()) {
        return Err(ServiceError {
            code: error["code"].as_str().map(str::to_owned),
            message: error["message"].as_str().unwrap_or("").to_owned(),
        });
    }
    match reply.remove("result") {
        Some(result) if !result.is_null() => Ok(result),
        _ => Err(malformed()),
    }
}

/// A card Approvals confirmed.
struct FiledCard {
    elicitation_id: String,
    filed_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Debug)]
enum FilingFailure {
    /// Approvals refused the filing, so there is no card.
    Refused,
    /// Like `Refused`, because something in the filing isn't as it should be.
    BadForm,
    /// The reply was lost or unreadable, so there may be one.
    Unconfirmed,
}

fn lifetime_ms(remaining: Duration) -> u64 {
    u64::try_from(remaining.as_millis())
        .unwrap_or(u64::MAX)
        .clamp(1, MAX_BUDGET.as_millis() as u64)
}

/// How a wait on the card ended.
enum Settled {
    /// A person approved, and every check of the statement passed.
    Approved(VerifiedProof),
    /// A person pressed Decline. For a request that doesn't wait, `Unknown` and
    /// `Over` count as this too.
    Declined,
    /// Approvals has no such card, and it didn't in this wait's first read.
    Unknown,
    /// The card can't be answered any more, and no person has declined it.
    Over,
    Cancelled,
    Expired,
}

/// Serves `consent/v1` requests.
pub struct ConsentHandler {
    cingulate: Arc<dyn ModuleService>,
    directory: Arc<dyn PhoneDirectory>,
    computer_hex: String,
    open_requests: Arc<Semaphore>,
    waiting: Option<Arc<WaitingCards>>,
    clock: fn() -> u64,
}

impl ConsentHandler {
    /// `computer` is this computer's static public key, which every approval
    /// must name.
    pub fn new(
        cingulate: Arc<dyn ModuleService>,
        directory: Arc<dyn PhoneDirectory>,
        computer: PublicKey,
    ) -> Self {
        Self {
            cingulate,
            directory,
            computer_hex: computer.to_hex(),
            open_requests: Arc::new(Semaphore::new(MAX_OPEN_REQUESTS)),
            waiting: None,
            clock: fed_core::time::now_ms,
        }
    }

    /// Replace the wall clock used for card times (tests pin it).
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    /// The `consent/v1` channel-0 request as the SDK's control-request hook
    /// hands it over: the request body and a cancellation that fires on the
    /// daemon's CANCEL or a disconnect. The daemon does not send its remaining
    /// budget, so the card gets the daemon's whole five minutes; its CANCEL
    /// withdraws the card as soon as it stops waiting. Returns the RESPONSE
    /// body, or the ERROR code and message.
    pub async fn serve_control_request(
        &self,
        body: Value,
        cancel: CancellationToken,
    ) -> Result<Value, (&'static str, String)> {
        self.serve_control_request_with_proof(body, cancel)
            .await
            .map(|(reply, _)| reply)
    }

    /// Serve either kind of settings request, with proof beside an approved reply.
    pub async fn serve_control_request_with_proof(
        &self,
        mut body: Value,
        cancel: CancellationToken,
    ) -> Result<(Value, Option<VerifiedProof>), (&'static str, String)> {
        let extras = RequestExtras::take(&mut body);
        let request: Option<ConsentRequest> = serde_json::from_value(body).ok();
        let (Some(request), Some(extras)) = (request, extras) else {
            tracing::warn!(target: "consent", "a consent/v1 request could not be decoded");
            return Err((
                INVALID_REQUEST,
                "consent/v1 request could not be decoded".to_string(),
            ));
        };
        let (reply, proof) = if extras.waits {
            self.handle_waiting(request, extras, cancel).await
        } else {
            self.handle_short(request, extras, MAX_BUDGET, cancel).await
        };
        match reply {
            ConsentReply::Response(response) => serde_json::to_value(response)
                .map(|body| (body, proof))
                .map_err(|_| {
                    (
                        "internal",
                        "consent/v1 response could not be encoded".to_string(),
                    )
                }),
            ConsentReply::Error { code, message } => Err((code, message)),
        }
    }

    /// Serve one request that doesn't wait. `budget` is what remains of the daemon's
    /// wait for it (capped at [`MAX_BUDGET`]); `cancel` fires when the daemon sends
    /// CANCEL for the request. After a cancel nothing is approved: the card
    /// is withdrawn and the reply, which the daemon no longer reads, is a
    /// decline.
    pub async fn handle(
        &self,
        request: ConsentRequest,
        budget: Duration,
        cancel: CancellationToken,
    ) -> ConsentReply {
        self.handle_with_proof(request, budget, cancel).await.0
    }

    /// Serve a short settings request, with proof beside an approved reply.
    pub async fn handle_with_proof(
        &self,
        request: ConsentRequest,
        budget: Duration,
        cancel: CancellationToken,
    ) -> (ConsentReply, Option<VerifiedProof>) {
        self.handle_short(request, RequestExtras::default(), budget, cancel)
            .await
    }

    async fn handle_short(
        &self,
        request: ConsentRequest,
        extras: RequestExtras,
        budget: Duration,
        cancel: CancellationToken,
    ) -> (ConsentReply, Option<VerifiedProof>) {
        if !request.is_consistent() {
            tracing::warn!(target: "consent",
                "refused a consent/v1 request whose binding does not describe its plan");
            return (
                ConsentReply::unavailable("the request binding does not describe its plan"),
                None,
            );
        }
        let Ok(_open) = Arc::clone(&self.open_requests).try_acquire_owned() else {
            tracing::warn!(target: "consent",
                "too many open settings approval requests; this one cannot be raised");
            return (
                ConsentReply::unavailable("too many open settings approval requests"),
                None,
            );
        };
        let started = Instant::now();
        let budget = budget.min(MAX_BUDGET);
        let deadline = started + budget;
        let directory = Arc::clone(&self.directory);
        let keys = crate::blocking::run_blocking("consent key check", move || {
            let paired_key = directory.any_current_key(false)?;
            Ok::<_, StoreError>((
                paired_key,
                !paired_key && directory.local_approval_key()?.is_some(),
            ))
        })
        .await;
        let Ok(Ok((paired_key, local_candidate))) = keys else {
            return (approval_keys_unreadable(), None);
        };
        // A live capability read is needed only for a local-only filing and for
        // a request with something that Approvals may not accept yet. One read
        // answers both. The key may have been removed while that read was in
        // flight, so check again.
        let mut support = ConfigPlanSupport::default();
        let mut any_key = paired_key;
        let needs_support =
            has_plan_facts(&request.plan.changeset.apply_plan) || extras.need_support();
        if local_candidate || (paired_key && needs_support) {
            support = match self.cingulate.config_plan_support().await {
                Some(support) => support,
                // The basic filing still works with a known paired key. Leave
                // out optional facts whose support could not be established.
                None if paired_key => ConfigPlanSupport::default(),
                None => {
                    return (
                        ConsentReply::unavailable("couldn't check what Approvals supports"),
                        None,
                    )
                }
            };
            let directory = Arc::clone(&self.directory);
            let current = crate::blocking::run_blocking("consent key check", move || {
                directory.any_current_key(support.local_answers)
            })
            .await;
            let Ok(Ok(current)) = current else {
                return (approval_keys_unreadable(), None);
            };
            any_key = current;
        }
        if !any_key {
            tracing::info!(target: "consent",
                "no available approval surface has an eligible key; the request cannot be raised");
            return (
                ConsentReply::unavailable("no available approval surface has an eligible key"),
                None,
            );
        }
        let correlation = hex::encode(rand::random::<[u8; 16]>());
        let mut params =
            match filing_params(&request, &correlation, lifetime_ms(budget), support.files) {
                Ok(params) => params,
                Err(reply) => return (*reply, None),
            };
        // Approvals returns the pending card for a repeated key. The key is
        // separate from the correlation, which only the binding may carry.
        params["dedup_key"] = json!(hex::encode(rand::random::<[u8; 16]>()));
        extras.add_display(&mut params, &request, support);
        // The filing is not raced against a cancel: a card whose filing was
        // abandoned mid-call might exist without an id to withdraw it by.
        let mut filed = self.file_card(&params).await;
        if matches!(filed, Err(FilingFailure::Unconfirmed)) {
            // The card may already be on people's screens. File it again to
            // learn its id, even after a cancel or at the end of the budget:
            // without the id it stays answerable with nobody listening.
            let remaining = deadline.saturating_duration_since(Instant::now());
            params["expires_in_ms"] = json!(lifetime_ms(remaining));
            filed = self.file_card(&params).await;
        }
        let filed = match filed {
            Ok(filed) => filed,
            Err(failure) => {
                if matches!(failure, FilingFailure::Unconfirmed) {
                    tracing::warn!(target: "consent",
                        "the approval card could not be confirmed; it may stay open until it expires");
                }
                return (
                    ConsentReply::unavailable("the approval card could not be filed"),
                    None,
                );
            }
        };
        let elicitation_id = filed.elicitation_id;
        let card = CardBinding {
            decline_only: is_decline_only(&params),
            elicitation_id: elicitation_id.clone(),
            round: 0,
            plan_digest: request.plan_digest.as_str().to_string(),
            base_revision: request.base_revision.to_string(),
            filed_at_ms: filed.filed_at_ms,
            expires_at_ms: filed.expires_at_ms,
        };
        let settled = tokio::select! {
            biased;
            () = cancel.cancelled() => Settled::Cancelled,
            () = tokio::time::sleep_until(deadline) => Settled::Expired,
            settled = self.follow_card(&elicitation_id, &card, Some(deadline)) => settled,
        };
        if matches!(settled, Settled::Approved(_) | Settled::Declined) {
            if let Some(cards) = &self.waiting {
                cards.forget_earlier_answers().await;
            }
        }
        match settled {
            Settled::Approved(proof) if !cancel.is_cancelled() => {
                tracing::info!(target: "consent", "an eligible device approved the settings change");
                (
                    ConsentReply::Response(ConsentResponse::new(
                        &request,
                        ConsentDecision::Approved,
                    )),
                    Some(proof),
                )
            }
            Settled::Declined => (ConsentReply::declined(&request), None),
            Settled::Unknown | Settled::Over => (ConsentReply::expired(&request), None),
            Settled::Approved(_) | Settled::Cancelled | Settled::Expired => {
                self.withdraw(&elicitation_id).await;
                (ConsentReply::expired(&request), None)
            }
        }
    }

    /// File the card once. A repeat of a filing whose reply was lost restarts
    /// the card's lifetime, so its times come from the filing that answered.
    /// File the card. What stands beside the plan only helps to read it, so if
    /// Approvals refuses the form of a filing that has it, the card comes
    /// without it.
    async fn file_card(&self, params: &Value) -> Result<FiledCard, FilingFailure> {
        let filed = self.file_card_once(params).await;
        if !matches!(filed, Err(FilingFailure::BadForm)) {
            return filed;
        }
        let mut plain = params.clone();
        if !remove_display(&mut plain) {
            return filed;
        }
        tracing::info!(target: "consent", "filing the approval card again without its display texts");
        self.file_card_once(&plain).await
    }

    async fn file_card_once(&self, params: &Value) -> Result<FiledCard, FilingFailure> {
        let filed_at_ms = (self.clock)();
        let lifetime_ms = params["expires_in_ms"].as_u64().unwrap_or(0);
        match self
            .cingulate
            .call("consent.request", params.clone(), CALL_TIMEOUT)
            .await
        {
            Ok(result) => match result["elicitation_id"].as_str() {
                Some(id) if !id.is_empty() => Ok(FiledCard {
                    elicitation_id: id.to_string(),
                    filed_at_ms,
                    expires_at_ms: filed_at_ms.saturating_add(lifetime_ms),
                }),
                _ => {
                    tracing::warn!(target: "consent", "Cingulate's filing reply has no card id");
                    Err(FilingFailure::Unconfirmed)
                }
            },
            Err(error) => {
                let failure = if error.leaves_outcome_unknown() {
                    FilingFailure::Unconfirmed
                } else if error.code.as_deref() == Some("elicitation_invalid_request") {
                    FilingFailure::BadForm
                } else {
                    FilingFailure::Refused
                };
                tracing::warn!(target: "consent",
                    code = error.code.as_deref().unwrap_or("none"),
                    ?failure,
                    "the approval card was not filed");
                Err(failure)
            }
        }
    }

    /// Without a deadline, the wait goes on for as long as the card is open.
    async fn follow_card(
        &self,
        elicitation_id: &str,
        card: &CardBinding,
        deadline: Option<Instant>,
    ) -> Settled {
        let mut unconfirmed_report: Option<(u64, Check)> = None;
        let mut card_read = false;
        let mut retry_pause = RETRY_PAUSE;
        // A wait without a deadline also ends when Approvals has never heard of the
        // card, or it would go on for good. A short wait ends with its budget.
        let ends_card = |error: &ServiceError| {
            error.ends_card()
                || (deadline.is_none() && error.code.as_deref() == Some(NOT_OWNER_CODE))
        };
        loop {
            let slice = match deadline {
                Some(deadline) => deadline
                    .saturating_duration_since(Instant::now())
                    .min(AWAIT_SLICE),
                None => AWAIT_SLICE,
            };
            if slice.is_zero() {
                return Settled::Expired;
            }
            let asked = Instant::now();
            let record = match self
                .cingulate
                .call(
                    "consent.await",
                    json!({
                        "elicitation_id": elicitation_id,
                        "timeout_ms": u64::try_from(slice.as_millis()).unwrap_or(0),
                    }),
                    slice + AWAIT_MARGIN,
                )
                .await
            {
                Ok(record) => {
                    card_read = true;
                    retry_pause = RETRY_PAUSE;
                    record
                }
                Err(error) if ends_card(&error) => {
                    let code = error.code.as_deref().unwrap_or("none");
                    tracing::warn!(target: "consent", code,
                        "the approval card can no longer be answered");
                    return if card_read {
                        Settled::Over
                    } else {
                        Settled::Unknown
                    };
                }
                Err(error) => {
                    tracing::debug!(target: "consent",
                        code = error.code.as_deref().unwrap_or("none"),
                        "waiting on the approval card failed; retrying");
                    tokio::time::sleep(retry_pause).await;
                    if deadline.is_none() {
                        retry_pause = (retry_pause * 2).min(MAX_RETRY_PAUSE);
                    }
                    continue;
                }
            };
            match record["state"].as_str() {
                Some("pending") => {
                    unconfirmed_report = None;
                    if asked.elapsed() < slice / 2 {
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                    continue;
                }
                Some("answered") => {}
                _ => return Settled::Over,
            }
            match record["answered_choice_id"].as_str() {
                Some(crate::consent_statement::APPROVE_OPTION) => {}
                Some(DECLINE_OPTION) => return Settled::Declined,
                _ => return Settled::Over,
            }
            let answer_seq = record["answer_seq"].as_u64();
            let (answer_seq, check) = match (unconfirmed_report, answer_seq) {
                // Recheck the state, not the refused statement: its key or
                // pairing may have changed since we refused this answer.
                (Some((reported_seq, check)), Some(seq)) if seq == reported_seq => (seq, check),
                (Some((reported_seq, _)), Some(seq)) if seq < reported_seq => {
                    tokio::time::sleep(RETRY_PAUSE).await;
                    continue;
                }
                (Some(_), None) => return Settled::Over,
                (_, seq) => {
                    let mut card = card.clone();
                    if deadline.is_none() {
                        // Without a deadline, an approval may be signed at any
                        // time until now.
                        card.expires_at_ms = (self.clock)();
                    }
                    let check = match self.check_answer(&record, &card).await {
                        Ok(proof) => return Settled::Approved(proof),
                        Err(check) => check,
                    };
                    if check == Check::Unreadable {
                        tracing::debug!(target: "consent", "could not read the approval keys; checking the answer again");
                        tokio::time::sleep(RETRY_PAUSE).await;
                        continue;
                    }
                    tracing::warn!(target: "consent", reason = check.name(),
                        "refused a settings approval because one of its checks failed");
                    let Some(seq) = seq else {
                        return Settled::Over;
                    };
                    (seq, check)
                }
            };
            let reported = self
                .cingulate
                .call(
                    "consent.report_unverified",
                    json!({
                        "elicitation_id": elicitation_id,
                        "answer_seq": answer_seq,
                        "code": check.report_code(),
                    }),
                    CALL_TIMEOUT,
                )
                .await;
            match reported {
                Ok(_) => unconfirmed_report = None,
                Err(error) => {
                    let code = error.code.as_deref();
                    if ends_card(&error) {
                        tracing::warn!(target: "consent", code,
                            "could not reopen the approval card after a refused approval");
                        return Settled::Over;
                    }
                    // A report may commit before its reply is lost. Follow
                    // the card and retry only if it still shows this answer.
                    tracing::debug!(target: "consent", code,
                        "approval retry report unconfirmed; checking the card again");
                    unconfirmed_report = Some((answer_seq, check));
                    tokio::time::sleep(RETRY_PAUSE).await;
                }
            }
        }
    }

    /// Run the statement checks on an answered record, off the async workers.
    async fn check_answer(
        &self,
        record: &Value,
        card: &CardBinding,
    ) -> Result<VerifiedProof, Check> {
        let statement = record["statement"]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .ok_or(Check::Parse)?;
        let chosen = record["answered_choice_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let answering = match (
            record.get("answered_surface"),
            record.get("answered_device"),
        ) {
            (Some(surface), None) if surface.as_str() == Some("operator_app") => {
                Some(AnsweringSurface::LocalDesktop)
            }
            (None, Some(device)) => device
                .as_str()
                .map(|id| AnsweringSurface::Paired(id.to_owned())),
            _ => None,
        };
        let directory = Arc::clone(&self.directory);
        let computer = self.computer_hex.clone();
        let card = card.clone();
        // Cingulate omits the initial round; later rounds carry the same
        // reopen count the approving device sends as expectedRound.
        let mut card = card;
        card.round = match record.get("round") {
            None => 0,
            Some(round) => round.as_u64().ok_or(Check::Round)?,
        };
        // The card can have been filed for an Approvals that takes less than today's.
        card.decline_only |= is_decline_only(record);
        // Bound decoding by the largest supported signature. The verifier
        // applies the bound for the actual key after the device and key checks.
        let mut signature_bytes = [0; RSA_SIGNATURE_LEN];
        let signature_len = record["signature_b64url"].as_str().and_then(|text| {
            URL_SAFE_NO_PAD
                .decode_slice(text, &mut signature_bytes)
                .ok()
        });
        crate::blocking::run_blocking("consent statement check", move || {
            verify_with_proof(
                &statement,
                signature_len.map(|len| &signature_bytes[..len]),
                &chosen,
                answering,
                &computer,
                &card,
                directory.as_ref(),
            )
        })
        .await
        .unwrap_or(Err(Check::Unreadable))
    }

    /// Best effort: the card's own expiry ends it anyway.
    async fn withdraw(&self, elicitation_id: &str) {
        if let Err(error) = self
            .cingulate
            .call(
                "consent.withdraw",
                json!({"elicitation_id": elicitation_id}),
                CALL_TIMEOUT,
            )
            .await
        {
            tracing::warn!(target: "consent",
                code = error.code.as_deref().unwrap_or("none"),
                "could not withdraw the approval card");
        }
    }
}

/// The `consent.request` params for one plan: Cingulate's closed
/// `config_plan` filing. Unknown content stays visible and Decline-only;
/// content exceeding the card's bounds is never filed or truncated.
/// `files_supported` says whether Approvals provides `config-plan-files/v1`;
/// without it, what only that capability allows stays unknown content.
pub fn filing_params(
    request: &ConsentRequest,
    correlation: &str,
    expires_in_ms: u64,
    files_supported: bool,
) -> Result<Value, Box<ConsentReply>> {
    build_filing(request, correlation, Some(expires_in_ms), files_supported).map_err(|()| {
        Box::new(ConsentReply::unavailable(
            "the plan exceeds or does not fit the approval card",
        ))
    })
}

type FilingResult<T> = Result<T, ()>;

/// Whether a filing or its record has content that the card can't explain. Such a
/// card can only be declined, whatever an app offers.
fn is_decline_only(filing: &Value) -> bool {
    filing["config_plan"].get("other_sections").is_some()
}

/// The same content with every hidden or reordering character spelled out, in values
/// and in member names. It runs before the bounds are checked and the two sides of a
/// change are compared, so nothing is cut or taken as equal because of it.
fn escaped<T: serde::Serialize + serde::de::DeserializeOwned>(content: &T) -> FilingResult<T> {
    fn walk(value: Value) -> Value {
        match value {
            Value::String(text) => Value::String(fed_core::pairing::display_escaped(&text)),
            Value::Array(items) => items.into_iter().map(walk).collect(),
            Value::Object(members) => members
                .into_iter()
                .map(|(name, value)| (fed_core::pairing::display_escaped(&name), walk(value)))
                .collect(),
            other => other,
        }
    }
    let content = serde_json::to_value(content).map_err(|_| ())?;
    serde_json::from_value(walk(content)).map_err(|_| ())
}

fn fits(condition: bool) -> FilingResult<()> {
    condition.then_some(()).ok_or(())
}

fn text(value: &Value, max: usize) -> FilingResult<()> {
    fits(
        value
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= max),
    )
}

fn json_fits(value: &Value, max: usize) -> FilingResult<()> {
    fits(serde_json::to_vec(value).map_err(|_| ())?.len() <= max)
}

fn closed(value: &Value, members: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| members.contains(&key.as_str())))
}

/// Text that a person decides by: nothing in it may be hidden or reordered.
fn visible_text(value: &Value, max: usize) -> FilingResult<()> {
    text(value, max)?;
    fits(
        value
            .as_str()
            .is_some_and(|s| fed_core::pairing::display_safe(s) == s),
    )
}

/// A path below its folder, whichever separator the computer uses. A leading or
/// trailing separator leaves an empty part.
fn relative_path(value: &Value) -> FilingResult<()> {
    visible_text(value, 1024)?;
    let path = value.as_str().ok_or(())?;
    let drive = path.as_bytes().get(1) == Some(&b':') && path.as_bytes()[0].is_ascii_alphabetic();
    fits(
        !drive
            && path
                .split(['/', '\\'])
                .all(|part| !matches!(part, "" | "." | "..")),
    )
}

fn decimal(value: &Value) -> FilingResult<String> {
    if let Some(n) = value.as_u64() {
        return Ok(n.to_string());
    }
    let s = value.as_str().ok_or(())?;
    fits(!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))?;
    Ok(s.to_string())
}

/// Without `expires_in_ms` the card has no deadline.
fn build_filing(
    request: &ConsentRequest,
    correlation: &str,
    expires_in_ms: Option<u64>,
    files_supported: bool,
) -> FilingResult<Value> {
    let base_revision = request.base_revision.to_string();
    let changeset = &escaped(&request.plan.changeset)?;
    fits(expires_in_ms.is_none_or(|ms| (1..=300_000).contains(&ms)))?;
    fits(changeset.fields.len() <= 64)?;
    let changes: Vec<Value> = changeset.fields.iter().map(change_row).collect();
    for row in &changes {
        for (field, max) in [
            ("module_id", 128),
            ("path", 1024),
            ("old_source", 64),
            ("new_source", 64),
            ("apply", 64),
        ] {
            text(&row[field], max)?;
        }
        if let Some(project) = row.get("project_id") {
            text(project, 128)?;
        }
        value_bounds(row)?;
    }
    let mut other_sections = Map::new();
    // The card's setting rows have no place for a reason.
    let reasons: Vec<&Vec<String>> = changeset
        .fields
        .iter()
        .map(|field| &field.reasons)
        .collect();
    if reasons.iter().any(|reasons| !reasons.is_empty()) {
        other_sections.insert("field_reasons".into(), json!(reasons));
    }
    let facts = if files_supported {
        plan_facts(&changeset.apply_plan)?
    } else {
        PlanFacts::default()
    };
    let apply = apply_section(&changeset.apply_plan, &facts.read, &mut other_sections)?;
    let mut plan = json!({
        "plan_digest": request.plan_digest.as_str(),
        "base_revision": base_revision,
        "changes": changes,
        "apply": apply,
    });
    fits(changeset.affected_projects.len() <= 64)?;
    let mut seen = std::collections::HashSet::new();
    for project in &changeset.affected_projects {
        text(&json!(project), 128)?;
        fits(seen.insert(project))?;
    }
    if !changeset.affected_projects.is_empty() {
        plan["affected_projects"] = json!(changeset.affected_projects);
    }
    fits(changeset.policy_changes.len() <= 64)?;
    let mut policies = Vec::new();
    let mut unknown_policies = Vec::new();
    for row in &changeset.policy_changes {
        let kind = match row["path"].as_str() {
            Some("declaration") => Some("declaration"),
            Some("subc.jsonc") => Some("subc_jsonc"),
            Some("reviewed_program") => Some("reviewed_program"),
            _ if row["kind"] == "layer_file" => Some("layer_file"),
            _ => None,
        };
        let Some(kind) = kind.filter(|kind| {
            if *kind == "layer_file" {
                closed(row, &["kind", "module_id", "old", "new", "layer"])
            } else {
                closed(row, &["path", "module_id", "old", "new", "reason"])
            }
        }) else {
            unknown_policies.push(row.clone());
            continue;
        };
        let mut policy = row.clone();
        policy.as_object_mut().ok_or(())?.remove("path");
        policy["kind"] = json!(kind);
        sanitise_values(&mut policy)?;
        if matches!(kind, "subc_jsonc" | "declaration") {
            show_only_differences(&mut policy);
        }
        value_bounds(&policy)?;
        if kind == "subc_jsonc" {
            fits(policy.get("module_id").is_none())?;
        } else {
            text(&policy["module_id"], 128)?;
        }
        if kind == "layer_file" {
            text(&policy["layer"], 64)?;
            fits(policy.get("reason").is_none())?;
            layer_file_fact(&policy["old"])?;
            layer_file_fact(&policy["new"])?;
        } else {
            fits(policy.get("layer").is_none())?;
            if let Some(reason) = policy.get("reason") {
                fits(reason.as_str().is_some_and(|s| s.len() <= 512))?;
            }
        }
        policies.push(policy);
    }
    if !policies.is_empty() {
        plan["policy_changes"] = json!(policies);
    }
    if !unknown_policies.is_empty() {
        other_sections.insert("policy_changes".into(), json!(unknown_policies));
    }

    fits(changeset.launch_manifests.len() <= 64)?;
    let mut manifests = Vec::new();
    let mut unknown_manifests = Map::new();
    for (module_id, manifest) in &changeset.launch_manifests {
        text(&json!(module_id), 128)?;
        let object = manifest.as_object().ok_or(())?;
        let mut programs = Vec::new();
        let mut entry = json!({"module_id": module_id});
        let mut unknown = manifest["origin"] == "development";
        let mut entry_shown = false;
        if let Some(origin) = manifest.get("origin") {
            text(origin, 64)?;
            entry["origin"] = origin.clone();
        }
        for (key, value) in object {
            if key == "origin" {
                continue;
            }
            if matches!(
                key.as_str(),
                "program_changed_since_target" | "program_changed_since_active"
            ) {
                if value == &Value::Bool(true) {
                    entry[key] = Value::Bool(true);
                } else {
                    unknown = true;
                }
                continue;
            }
            if key == "entry"
                && core_file_row_shows_entry(&changeset.policy_changes, module_id, value)
            {
                entry_shown = true;
            } else if let Some(input) = key.strip_prefix("program:") {
                text(&json!(input), 1024)?;
                let mut program = value.clone();
                sanitise_values(&mut program)?;
                value_bounds(&program)?;
                unknown |= !closed(value, &["old", "new"]);
                program["input"] = json!(input);
                programs.push(program);
            } else {
                unknown = true;
            }
        }
        fits(programs.len() <= 16)?;
        if unknown {
            unknown_manifests.insert(module_id.clone(), manifest.clone());
        } else if entry_shown && programs.is_empty() && closed(manifest, &["origin", "entry"]) {
            // The row for the core service's file already shows all of it.
        } else {
            fits(
                !programs.is_empty()
                    || entry.get("program_changed_since_target").is_some()
                    || entry.get("program_changed_since_active").is_some(),
            )?;
            entry["programs"] = json!(programs);
            manifests.push(entry);
        }
    }
    if !manifests.is_empty() {
        plan["launch_manifests"] = json!(manifests);
    }
    if !unknown_manifests.is_empty() {
        other_sections.insert("launch_manifests".into(), json!(unknown_manifests));
    }
    // A changed safety level alone isn't content: it only names the settings
    // that the other rows show.
    fits(
        !changes.is_empty()
            || !policies.is_empty()
            || !manifests.is_empty()
            || facts.card.contains_key("files")
            || facts.card.contains_key("replaces_unreadable_settings"),
    )?;
    for (member, value) in facts.card {
        plan[member] = value;
    }
    if !other_sections.is_empty() {
        plan["other_sections"] = Value::Object(other_sections);
        json_fits(&plan["other_sections"], 16_384)?;
    }
    let mut params = json!({
        "kind": "config_plan",
        "binding": {
            "correlation": correlation,
            "plan_digest": request.plan_digest.as_str(),
            "base_revision": base_revision,
            "input_vector": request.input_vector,
        },
        "config_plan": plan,
    });
    if let Some(expires_in_ms) = expires_in_ms {
        params["expires_in_ms"] = json!(expires_in_ms);
    }
    json_fits(&params["binding"], 4096)?;
    Ok(params)
}

/// The `apply_plan` members this function puts on the card, or into the unknown
/// content when it can't read them.
const APPLY_PLAN_SHOWN: [&str; 5] = [
    "operation",
    "rollback_to",
    "module_transitions",
    "review",
    "rollback_programs",
];

/// The `apply_plan` members the daemon uses to apply the plan safely. What they
/// refer to is in the setting rows, policy rows and affected projects already:
/// digests of the reviewed inputs, projects and shared values, and which bytes
/// go into which settings file. Any other member says something that a person
/// must see, so it stays unknown content unless [`plan_facts`] can show it.
const APPLY_PLAN_BOOKKEEPING: [&str; 7] = [
    "previous",
    "snapshot",
    "reviewed_programs",
    "edit_plan",
    "tuple_targets",
    "project_approval_digests",
    "fleet_records",
];

const PROJECT_FILE_APPROVALS: &str = "project_file_approvals";
const LEVEL_PLAN: &str = "level_plan";
const LEVEL_PLAN_FROM: &str = "level_plan_from";
const REPLACES_INVALID_LAYER: &str = "replaces_invalid_layer";

/// The daemon's names for the four safety levels.
const SAFETY_LEVELS: [&str; 4] = ["open", "balanced", "careful", "locked"];

/// What [`plan_facts`] found in an `apply_plan`.
#[derive(Default)]
struct PlanFacts {
    /// The members for the card.
    card: Map<String, Value>,
    /// The `apply_plan` members they came from. The rest stays unknown content.
    read: Vec<&'static str>,
}

/// Whether the plan has a member that only [`plan_facts`] can show.
fn has_plan_facts(apply_plan: &Value) -> bool {
    [PROJECT_FILE_APPROVALS, LEVEL_PLAN, REPLACES_INVALID_LAYER]
        .iter()
        .any(|member| apply_plan.get(member).is_some())
}

/// The accepted workspace and project files, the changed safety level and the
/// replaced settings file, for an Approvals that provides
/// `config-plan-files/v1`. A member of another shape is left out here, and a
/// member that breaks a bound of the card fails the filing.
fn plan_facts(apply_plan: &Value) -> FilingResult<PlanFacts> {
    let mut facts = PlanFacts::default();
    if let Some(approvals) = apply_plan.get(PROJECT_FILE_APPROVALS) {
        if let Some(files) = known_files(approvals) {
            let mut seen = std::collections::HashSet::new();
            for file in &files {
                // A project can have several folders, so a file moved between
                // two of them has one row for each.
                fits(
                    seen.insert(
                        ["module_id", "scope", "scope_id", "folder", "file"]
                            .map(|member| file[member].as_str()),
                    ),
                )?;
                text(&file["module_id"], 128)?;
                text(&file["scope_id"], 128)?;
                visible_text(&file["folder"], 1024)?;
                relative_path(&file["file"])?;
            }
            if !files.is_empty() {
                facts.card.insert("files".into(), json!(files));
            }
            facts.read.push(PROJECT_FILE_APPROVALS);
        }
    }
    if let Some(level) = apply_plan
        .get(LEVEL_PLAN)
        .and_then(|new| known_level(new, apply_plan.get(LEVEL_PLAN_FROM)))
    {
        facts.card.insert("safety_level".into(), level);
        facts.read.extend([LEVEL_PLAN, LEVEL_PLAN_FROM]);
    }
    if let Some(replaced) = apply_plan.get(REPLACES_INVALID_LAYER) {
        if closed(replaced, &["module_id", "file_error"])
            && replaced["module_id"].is_string()
            && replaced["file_error"].is_string()
        {
            text(&replaced["module_id"], 128)?;
            visible_text(&replaced["file_error"], 512)?;
            facts.card.insert(
                "replaces_unreadable_settings".into(),
                json!({"module_id": replaced["module_id"], "message": replaced["file_error"]}),
            );
            facts.read.push(REPLACES_INVALID_LAYER);
        }
    }
    Ok(facts)
}

/// One card row for each entry, or `None` when the list is longer than a card
/// allows or any entry isn't fully understood.
fn known_files(approvals: &Value) -> Option<Vec<Value>> {
    let approvals = approvals.as_array().filter(|list| list.len() <= 64)?;
    approvals.iter().map(known_file).collect()
}

fn known_file(approval: &Value) -> Option<Value> {
    let operation = match (
        approval["operation"].as_str()?,
        approval.get("candidate_digest")?,
    ) {
        ("write", Value::String(_)) => "write",
        ("adopt", Value::String(_)) => "adopt",
        // The person deleted the approved file, and the plan accepts that.
        ("adopt", Value::Null) => "removed",
        _ => return None,
    };
    // `missing_approved` is true when the file of an approved write was deleted
    // from disk. The setting still takes effect, but the daemon won't create
    // the file again. The card has no words for that, so the plan stays
    // Decline-only.
    if !matches!(
        approval.get("missing_approved"),
        None | Some(Value::Bool(false))
    ) {
        return None;
    }
    let target = &approval["target"];
    let scope = target["layer"].as_str()?;
    let scope_id = match scope {
        "workspace" => "workspace_id",
        "project" => "project_id",
        _ => return None,
    };
    let known = closed(
        approval,
        &[
            "operation",
            "target",
            "candidate_digest",
            "expected",
            "missing_approved",
        ],
    ) && closed(
        target,
        &[
            "module",
            "layer",
            scope_id,
            "registry_revision",
            "root",
            "root_identity",
            "relative_path",
        ],
    ) && ["module", scope_id, "root", "relative_path"]
        .iter()
        .all(|member| target[*member].is_string());
    known.then(|| {
        json!({
            "module_id": target["module"],
            "operation": operation,
            "scope": scope,
            "scope_id": target[scope_id],
            "folder": target["root"],
            "file": target["relative_path"],
        })
    })
}

/// The new safety level with the one before it, which is null when the daemon
/// doesn't name it. Settings that match no level are `custom`, which can only
/// be the old one.
fn known_level(new: &Value, old: Option<&Value>) -> Option<Value> {
    let known = SAFETY_LEVELS.contains(&new.as_str()?)
        && match old {
            None => true,
            Some(old) => old
                .as_str()
                .is_some_and(|old| old == "custom" || SAFETY_LEVELS.contains(&old)),
        };
    known.then(|| json!({"old": old, "new": new}))
}

/// `read` names the members that [`plan_facts`] already put on the card.
fn apply_section(
    value: &Value,
    read: &[&str],
    other: &mut Map<String, Value>,
) -> FilingResult<Value> {
    let object = value.as_object().ok_or(())?;
    fits(matches!(
        value["operation"].as_str(),
        Some("change" | "rollback")
    ))?;
    let rollback_to = if value["operation"] == "rollback" {
        json!(decimal(&value["rollback_to"])?)
    } else {
        fits(value["rollback_to"].is_null())?;
        Value::Null
    };
    let mut unknown = Map::new();
    for (key, value) in object {
        if !APPLY_PLAN_SHOWN.contains(&key.as_str())
            && !APPLY_PLAN_BOOKKEEPING.contains(&key.as_str())
            && !read.contains(&key.as_str())
        {
            unknown.insert(key.clone(), value.clone());
        }
    }
    let mut review = value["review"].clone();
    if let Some(members) = review.as_object_mut() {
        // The digest of the project list that an edit was planned against.
        if members.remove("edit_registry").is_some() && members.is_empty() {
            review = Value::Null;
        }
    }
    let review = match &review {
        Value::Null => Value::Null,
        review if review == &json!({"supervisor_reconcile": true}) => review.clone(),
        review => {
            unknown.insert("review".into(), review.clone());
            Value::Null
        }
    };
    let mut apply =
        json!({"operation": value["operation"], "rollback_to": rollback_to, "review": review});
    if let Some(programs) = value.get("rollback_programs") {
        let programs = programs.as_array().ok_or(())?;
        fits(programs.len() <= 64)?;
        if !programs.is_empty() {
            let mut rows = Vec::new();
            let mut known = true;
            for program in programs {
                if !closed(
                    program,
                    &[
                        "module_id",
                        "input",
                        "reason",
                        "approved_then",
                        "on_disk_now",
                    ],
                ) {
                    known = false;
                    continue;
                }
                text(&program["module_id"], 128)?;
                text(&program["input"], 1024)?;
                let mut values = json!({
                    "old": program.get("approved_then").ok_or(())?,
                    "new": program.get("on_disk_now").ok_or(())?,
                });
                sanitise_values(&mut values)?;
                value_bounds(&values)?;
                rows.push(json!({
                    "module_id": program["module_id"], "input": program["input"],
                    "approved_then": values["old"], "on_disk_now": values["new"],
                }));
            }
            if value["operation"] == "rollback" && known {
                apply["rollback_programs"] = json!(rows);
            } else {
                unknown.insert("rollback_programs".into(), json!(programs));
            }
        }
    }
    let transitions = value["module_transitions"].as_object().ok_or(())?;
    fits(transitions.len() <= 64)?;
    let mut modules = Vec::new();
    let mut unknown_modules = Map::new();
    // Sort explicitly even when serde_json is built with insertion-order maps.
    let mut transitions: Vec<_> = transitions.iter().collect();
    transitions.sort_by_key(|(module_id, _)| *module_id);
    for (module_id, transition) in transitions {
        text(&json!(module_id), 128)?;
        let deferred = transition["deferred_live_fields"].as_array().ok_or(())?;
        fits(deferred.len() <= 64)?;
        for path in deferred {
            text(path, 1024)?;
        }
        text(&transition["explanation"], 512)?;
        fits(
            !transition["explanation"]
                .as_str()
                .ok_or(())?
                .chars()
                .any(|c| c.is_control() && c != '\n'),
        )?;
        for flag in [
            "whole_generation",
            "waits_for_next_start",
            "waits_for_daemon_restart",
        ] {
            fits(transition[flag].is_boolean())?;
        }
        let kind = match transition["transition"].as_str() {
            // The config-gate design's new-supervision rule (§8) keeps these
            // policy inputs pending until the next supervision starts.
            Some("next_supervision") => Some("next_start"),
            kind => kind,
        };
        if !matches!(
            kind,
            Some("live" | "module_restart" | "next_start" | "daemon_restart" | "route_rebind")
        ) || !closed(
            transition,
            &[
                "transition",
                "whole_generation",
                "waits_for_next_start",
                "waits_for_daemon_restart",
                "deferred_live_fields",
                "explanation",
            ],
        ) {
            unknown_modules.insert(module_id.clone(), transition.clone());
        } else {
            let mut module = transition.clone();
            module["transition"] = json!(kind);
            module["module_id"] = json!(module_id);
            modules.push(module);
        }
    }
    if !unknown_modules.is_empty() {
        unknown.insert("module_transitions".into(), json!(unknown_modules));
    }
    if !unknown.is_empty() {
        other.insert("apply_plan".into(), json!(unknown));
    }
    apply["modules"] = json!(modules);
    Ok(apply)
}

fn layer_file_fact(value: &Value) -> FilingResult<()> {
    fits(
        value == &json!({"absent": true})
            || (closed(value, &["sha256", "bytes"])
                && value["bytes"].as_u64().is_some()
                && value["sha256"].as_str().is_some_and(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })),
    )
}

fn value_bounds(row: &Value) -> FilingResult<()> {
    for field in ["old", "new"] {
        json_fits(row.get(field).ok_or(())?, 4096)?;
    }
    Ok(())
}

fn sanitise_values(row: &mut Value) -> FilingResult<()> {
    for field in ["old", "new"] {
        let value = recorded_value(row.get(field).ok_or(())?);
        row[field] = value;
    }
    Ok(())
}

fn recorded_value(value: &Value) -> Value {
    match value {
        Value::Object(object) if object.get("kind") == Some(&json!("value")) => {
            object.get("value").cloned().unwrap_or(Value::Null)
        }
        other => other.clone(),
    }
}

/// The daemon sends the whole core service file or module declaration on both
/// sides, often larger than a card value may be. Keep only what differs, and
/// say so on the card.
fn show_only_differences(policy: &mut Value) {
    let (old, new) = differences(&policy["old"], &policy["new"]);
    if old == policy["old"] && new == policy["new"] {
        return;
    }
    let note = if old == new {
        "No value in it changes."
    } else {
        "Only what differs is shown. Everything else in it stays the same."
    };
    policy["old"] = old;
    policy["new"] = new;
    policy["reason"] = match policy.get("reason").and_then(Value::as_str) {
        Some(reason) => json!(format!("{reason}\n{note}")),
        None => json!(note),
    };
}

/// The members that differ, in their original nesting. A value that isn't an
/// object on both sides is kept whole. So is a redaction record, whose
/// `redacted` mark must stay with its digest.
fn differences(old: &Value, new: &Value) -> (Value, Value) {
    fn members(value: &Value) -> Option<&Map<String, Value>> {
        value
            .as_object()
            .filter(|object| !object.contains_key("redacted"))
    }
    let (Some(old_members), Some(new_members)) = (members(old), members(new)) else {
        return (old.clone(), new.clone());
    };
    let (mut only_old, mut only_new) = (Map::new(), Map::new());
    for (key, value) in old_members {
        match new_members.get(key) {
            Some(other) if other == value => {}
            Some(other) => {
                let (value, other) = differences(value, other);
                only_old.insert(key.clone(), value);
                only_new.insert(key.clone(), other);
            }
            None => {
                only_old.insert(key.clone(), value.clone());
            }
        }
    }
    for (key, value) in new_members {
        if !old_members.contains_key(key) {
            only_new.insert(key.clone(), value.clone());
        }
    }
    (Value::Object(only_old), Value::Object(only_new))
}

/// A changed module entry reaches the plan twice: inside the core service's
/// file and again as the module's `entry`. The second copy needs no row of its
/// own only while it is exactly what the file row shows.
fn core_file_row_shows_entry(policies: &[Value], module_id: &str, entry: &Value) -> bool {
    closed(entry, &["old", "new"])
        && policies
            .iter()
            .filter(|row| row["path"] == "subc.jsonc")
            .any(|row| {
                ["old", "new"].iter().all(|side| {
                    recorded_value(&row[side])["modules"][module_id] == recorded_value(&entry[side])
                })
            })
}

/// One plan field change as a card row. A recorded value shows as the value
/// itself; a redacted one keeps its redaction record, so the phone shows that
/// a value changed without seeing it.
fn change_row<T: serde::Serialize>(field: &T) -> Value {
    let field = serde_json::to_value(field).unwrap_or(Value::Null);
    let mut row = json!({
        "module_id": field["module_id"],
        "path": field["path"],
        "old": recorded_value(&field["old"]),
        "new": recorded_value(&field["new"]),
        "old_source": field["old_source"],
        "new_source": field["new_source"],
        "apply": field["apply"],
    });
    if let Some(project) = field["project_id"].as_str() {
        row["project_id"] = json!(project);
    }
    row
}

/// The pairing facts read from callosum's store.
pub struct StoreDirectory {
    store: Arc<FedStore>,
}

impl StoreDirectory {
    pub fn new(store: Arc<FedStore>) -> Self {
        Self { store }
    }

    fn current_pairing(
        &self,
        peer: PublicKey,
        class: DeviceClass,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .store
            .paired_device_snapshot(peer)?
            .filter(|state| {
                state.entry.effective_verified()
                    && !state.tombstoned
                    && state.entry.device_class == Some(class)
            })
            .map(|state| {
                crate::store::pairing_id(self.store.incarnation(), state.ceremony_counter)
            }))
    }

    /// The current pairing of the device with this fingerprint and class. A
    /// caller that must tell "no such device" from "could not read" uses this
    /// rather than the [`PhoneDirectory`] lookups.
    pub(crate) fn find_device(
        &self,
        device_fingerprint: &str,
        class: DeviceClass,
    ) -> Result<Option<CurrentPhone>, StoreError> {
        let Some(peer) = self
            .store
            .roster_entries()?
            .into_iter()
            .map(|(peer, _)| peer)
            .find(|peer| peer.fingerprint() == device_fingerprint)
        else {
            return Ok(None);
        };
        Ok(self
            .current_pairing(peer, class)?
            .map(|pairing_id| CurrentPhone { peer, pairing_id }))
    }
}

fn approval_keys_unreadable() -> ConsentReply {
    tracing::warn!(target: "consent", "couldn't read the approval keys");
    ConsentReply::unavailable("couldn't read the approval keys")
}

impl PhoneDirectory for StoreDirectory {
    fn current_phone(&self, device_fingerprint: &str) -> Result<Option<CurrentPhone>, StoreError> {
        self.find_device(device_fingerprint, DeviceClass::Phone)
    }

    fn current_app(&self, device_fingerprint: &str) -> Result<Option<CurrentPhone>, StoreError> {
        self.find_device(device_fingerprint, DeviceClass::App)
    }

    fn approval_key(
        &self,
        peer: PublicKey,
        pairing_id: &str,
    ) -> Result<Option<ApprovalKey>, StoreError> {
        self.store.consent_key(peer, pairing_id)
    }

    fn local_approval_key(&self) -> Result<Option<ApprovalKey>, StoreError> {
        Ok(self.store.local_approval_key()?.map(|row| row.key))
    }

    fn any_current_key(&self, local_supported: bool) -> Result<bool, StoreError> {
        if local_supported && self.local_approval_key()?.is_some() {
            return Ok(true);
        }
        for (peer, pairing) in self.store.consent_key_owners()? {
            let is_phone = self.current_pairing(peer, DeviceClass::Phone)?.as_deref()
                == Some(pairing.as_str());
            let is_app = !is_phone
                && self.current_pairing(peer, DeviceClass::App)?.as_deref()
                    == Some(pairing.as_str());
            if (is_phone || is_app)
                && self
                    .approval_key(peer, &pairing)?
                    .is_some_and(|key| !is_phone || key.kind() == KeyKind::P256)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
#[path = "config_consent_tests.rs"]
mod tests;
