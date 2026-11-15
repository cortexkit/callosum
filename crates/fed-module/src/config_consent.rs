//! Serving the daemon's `consent/v1` request: ask a paired production phone to
//! approve a settings change, through a Cingulate `config_plan` card.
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
//! 2. With no current phone holding a registered consent key, or when
//!    Cingulate refuses the filing, the reply is the error
//!    `approval_surface_unavailable`: the daemon keeps the plan and says no
//!    phone could be asked, instead of counting it as declined.
//! 3. Otherwise one `config_plan` card is filed, bound to a fresh 128-bit
//!    correlation, and callosum waits on it with `consent.await` until it
//!    settles, expires, or the daemon cancels (which withdraws the card).
//! 4. A phone's approval is accepted only after every check in
//!    [`crate::consent_statement::verify`]. A refused approval is reported
//!    to the card with `consent.report_unverified`, which reopens it so the
//!    person can try again while time remains. Anything else is declined.
//!
//! Callosum's own module handler connects the SDK's channel-0 control hook to
//! [`ConsentHandler::serve_control_request`], including cancellation. Advertising
//! and serving `consent/v1` stay gated by [`CONSENT_V1_SERVED`] until the card
//! readers support reopened rounds.

use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fed_core::identity::PublicKey;
use serde_json::{json, Map, Value};
use subc_protocol::consent::{ConsentDecision, ConsentRequest, ConsentResponse, CONSENT_V1};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::consent_statement::{verify, CardBinding, Check, CurrentPhone, PhoneDirectory};
use crate::roster::DeviceClass;
use crate::store::FedStore;
use crate::subc::LocalManagementCall;

/// Whether callosum lists `consent/v1` in its HELLO `control_ops`, which is
/// what makes the daemon send it phone approvals. A card this handler files
/// can reopen as a new round after a refused approval, so it may only be on
/// while Core's person-notice intake and the phone both read rounds; a reader
/// that doesn't would treat the reopened card as already settled. Both do:
/// Core since b2ec0c809e, the phone since TestFlight 408.
pub const CONSENT_V1_SERVED: bool = true;

/// The error code that tells the daemon no phone could be asked, so it keeps
/// the plan instead of counting the request as declined.
pub const SURFACE_UNAVAILABLE: &str = "approval_surface_unavailable";

/// The daemon gives a phone approval at most five minutes.
pub const MAX_BUDGET: Duration = Duration::from_millis(300_000);

/// Cingulate bounds one `consent.await` call at 120 seconds.
pub const AWAIT_SLICE: Duration = Duration::from_millis(120_000);

/// At most this many approval requests are open at once; another is answered
/// `approval_surface_unavailable`. The daemon asks for one plan at a time, so
/// this only bounds a misbehaving or replaced daemon connection.
pub const MAX_OPEN_REQUESTS: usize = 4;

/// The module that holds the cards.
const CINGULATE: &str = "cingulate";

/// Bound on one filing, report or withdrawal call.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Extra transport time on top of an await's own wait bound.
const AWAIT_MARGIN: Duration = Duration::from_secs(5);

/// Pause before retrying an await that failed, or that came back pending well
/// before its wait bound, so a failing Cingulate is not called in a tight loop.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The HELLO `control_ops` callosum adds beyond the SDK's own, given whether
/// `consent/v1` is served. The SDK adapter passes [`CONSENT_V1_SERVED`].
pub fn extra_control_ops(consent_served: bool) -> Vec<&'static str> {
    if consent_served {
        vec![CONSENT_V1]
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

/// One management call to another local module, as callosum. Production
/// uses [`ManagementService`]; tests script the replies.
#[async_trait::async_trait]
pub trait ModuleService: Send + Sync {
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
/// lets file `config_plan` cards and Core lets post consent-key notices.
pub struct ManagementService {
    client: Arc<dyn LocalManagementCall>,
    module: &'static str,
}

impl ManagementService {
    pub fn new(client: Arc<dyn LocalManagementCall>, module: &'static str) -> Self {
        Self { client, module }
    }

    /// The Cingulate card service.
    pub fn cingulate(client: Arc<dyn LocalManagementCall>) -> Self {
        Self::new(client, CINGULATE)
    }
}

#[async_trait::async_trait]
impl ModuleService for ManagementService {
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

/// How a wait on the card ended.
enum Settled {
    Approved,
    Declined,
    Cancelled,
    Expired,
}

/// Serves `consent/v1` requests.
pub struct ConsentHandler {
    cingulate: Arc<dyn ModuleService>,
    directory: Arc<dyn PhoneDirectory>,
    computer_hex: String,
    open_requests: Arc<Semaphore>,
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
        let request: ConsentRequest = serde_json::from_value(body).map_err(|_| {
            tracing::warn!(target: "consent", "a consent/v1 request could not be decoded");
            (
                "invalid_request",
                "consent/v1 request could not be decoded".to_string(),
            )
        })?;
        match self.handle(request, MAX_BUDGET, cancel).await {
            ConsentReply::Response(response) => serde_json::to_value(response).map_err(|_| {
                (
                    "internal",
                    "consent/v1 response could not be encoded".to_string(),
                )
            }),
            ConsentReply::Error { code, message } => Err((code, message)),
        }
    }

    /// Serve one request. `budget` is what remains of the daemon's wait for
    /// it (capped at [`MAX_BUDGET`]); `cancel` fires when the daemon sends
    /// CANCEL for the request. After a cancel nothing is approved: the card
    /// is withdrawn and the reply, which the daemon no longer reads, is a
    /// decline.
    pub async fn handle(
        &self,
        request: ConsentRequest,
        budget: Duration,
        cancel: CancellationToken,
    ) -> ConsentReply {
        if !request.is_consistent() {
            tracing::warn!(target: "consent",
                "declined a consent/v1 request whose binding does not describe its plan");
            return ConsentReply::declined(&request);
        }
        let Ok(_open) = Arc::clone(&self.open_requests).try_acquire_owned() else {
            tracing::warn!(target: "consent",
                "too many open phone approval requests; this one cannot be raised");
            return ConsentReply::unavailable("too many open phone approval requests");
        };
        let started = Instant::now();
        let budget = budget.min(MAX_BUDGET);
        let deadline = started + budget;
        let directory = Arc::clone(&self.directory);
        let any_key =
            crate::blocking::run_blocking("consent key check", move || directory.any_current_key())
                .await
                .unwrap_or(false);
        if !any_key {
            tracing::info!(target: "consent",
                "no paired phone has a registered approval key; the request cannot be raised");
            return ConsentReply::unavailable("no paired phone has registered an approval key");
        }
        let expires_in_ms = u64::try_from(budget.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(1, MAX_BUDGET.as_millis() as u64);
        let correlation = hex::encode(rand::random::<[u8; 16]>());
        let filed_at_ms = (self.clock)();
        // The filing is not raced against a cancel: a card whose filing was
        // abandoned mid-call might exist without an id to withdraw it by.
        let filed = self
            .cingulate
            .call(
                "consent.request",
                filing_params(&request, &correlation, expires_in_ms),
                CALL_TIMEOUT,
            )
            .await;
        let elicitation_id = match filed {
            Ok(result) => match result["elicitation_id"].as_str() {
                Some(id) if !id.is_empty() => id.to_string(),
                _ => {
                    tracing::warn!(target: "consent", "Cingulate's filing reply has no card id");
                    return ConsentReply::unavailable("the approval card could not be filed");
                }
            },
            Err(error) => {
                tracing::warn!(target: "consent",
                    code = error.code.as_deref().unwrap_or("none"),
                    "Cingulate refused the approval card");
                return ConsentReply::unavailable("the approval card could not be filed");
            }
        };
        let card = CardBinding {
            elicitation_id: elicitation_id.clone(),
            plan_digest: request.plan_digest.as_str().to_string(),
            base_revision: request.base_revision.to_string(),
            filed_at_ms,
            expires_at_ms: filed_at_ms.saturating_add(expires_in_ms),
        };
        let settled = tokio::select! {
            biased;
            () = cancel.cancelled() => Settled::Cancelled,
            () = tokio::time::sleep_until(deadline) => Settled::Expired,
            settled = self.wait_for_answer(&elicitation_id, &card, deadline) => settled,
        };
        match settled {
            Settled::Approved if !cancel.is_cancelled() => {
                tracing::info!(target: "consent", "a paired phone approved the settings change");
                ConsentReply::Response(ConsentResponse::new(&request, ConsentDecision::Approved))
            }
            Settled::Declined => ConsentReply::declined(&request),
            Settled::Approved | Settled::Cancelled | Settled::Expired => {
                self.withdraw(&elicitation_id).await;
                ConsentReply::declined(&request)
            }
        }
    }

    /// Wait on the card until it settles. A refused approval reopens it and
    /// the wait goes on; the caller bounds the whole wait by the budget.
    async fn wait_for_answer(
        &self,
        elicitation_id: &str,
        card: &CardBinding,
        deadline: Instant,
    ) -> Settled {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Settled::Expired;
            }
            let slice = remaining.min(AWAIT_SLICE);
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
                Ok(record) => record,
                Err(error) => {
                    tracing::debug!(target: "consent",
                        code = error.code.as_deref().unwrap_or("none"),
                        "waiting on the approval card failed; retrying");
                    tokio::time::sleep(RETRY_PAUSE).await;
                    continue;
                }
            };
            match record["state"].as_str() {
                Some("pending") => {
                    if asked.elapsed() < slice / 2 {
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                    continue;
                }
                Some("answered") => {}
                _ => return Settled::Declined,
            }
            if record["answered_choice_id"].as_str()
                != Some(crate::consent_statement::APPROVE_OPTION)
            {
                return Settled::Declined;
            }
            let Err(check) = self.check_answer(&record, card).await else {
                return Settled::Approved;
            };
            tracing::warn!(target: "consent", check = check.name(),
                "refused a phone approval: the {} check failed", check.name());
            let Some(answer_seq) = record["answer_seq"].as_u64() else {
                return Settled::Declined;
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
            if let Err(error) = reported {
                // The card can't be reopened (most likely it has expired), so
                // the person cannot try again: this request ends declined.
                tracing::warn!(target: "consent",
                    code = error.code.as_deref().unwrap_or("none"),
                    "could not reopen the approval card after a refused approval");
                return Settled::Declined;
            }
        }
    }

    /// Run the statement checks on an answered record, off the async workers.
    async fn check_answer(&self, record: &Value, card: &CardBinding) -> Result<(), Check> {
        let statement = record["statement"]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .ok_or(Check::Parse)?;
        let signature = record["signature_b64url"]
            .as_str()
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok());
        let chosen = record["answered_choice_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let directory = Arc::clone(&self.directory);
        let computer = self.computer_hex.clone();
        let card = card.clone();
        crate::blocking::run_blocking("consent statement check", move || {
            verify(
                &statement,
                signature.as_deref(),
                &chosen,
                &computer,
                &card,
                directory.as_ref(),
            )
        })
        .await
        .unwrap_or(Err(Check::Signature))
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
/// `config_plan` filing, with typed change rows taken from the plan.
pub fn filing_params(request: &ConsentRequest, correlation: &str, expires_in_ms: u64) -> Value {
    let base_revision = request.base_revision.to_string();
    let changeset = &request.plan.changeset;
    let changes: Vec<Value> = changeset.fields.iter().map(change_row).collect();
    let mut other_sections = Map::new();
    if !changeset.affected_projects.is_empty() {
        other_sections.insert(
            "affected_projects".into(),
            json!(changeset.affected_projects),
        );
    }
    if !changeset.policy_changes.is_empty() {
        other_sections.insert("policy_changes".into(), json!(changeset.policy_changes));
    }
    if !changeset.launch_manifests.is_empty() {
        other_sections.insert("launch_manifests".into(), json!(changeset.launch_manifests));
    }
    if !changeset.apply_plan.is_null() {
        other_sections.insert("apply_plan".into(), changeset.apply_plan.clone());
    }
    let mut plan = json!({
        "plan_digest": request.plan_digest.as_str(),
        "base_revision": base_revision,
        "changes": changes,
    });
    if !other_sections.is_empty() {
        plan["other_sections"] = Value::Object(other_sections);
    }
    json!({
        "kind": "config_plan",
        "expires_in_ms": expires_in_ms,
        "binding": {
            "correlation": correlation,
            "plan_digest": request.plan_digest.as_str(),
            "base_revision": base_revision,
            "input_vector": request.input_vector,
        },
        "config_plan": plan,
    })
}

/// One plan field change as a card row. A recorded value shows as the value
/// itself; a redacted one keeps its redaction record, so the phone shows that
/// a value changed without seeing it.
fn change_row<T: serde::Serialize>(field: &T) -> Value {
    let field = serde_json::to_value(field).unwrap_or(Value::Null);
    let recorded = |value: &Value| match value {
        Value::Object(object) if object.get("kind") == Some(&json!("value")) => {
            object.get("value").cloned().unwrap_or(Value::Null)
        }
        other => other.clone(),
    };
    let mut row = json!({
        "module_id": field["module_id"],
        "path": field["path"],
        "old": recorded(&field["old"]),
        "new": recorded(&field["new"]),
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

    /// The peer's current pairing id, when it is a verified, untombstoned
    /// phone on the roster.
    fn current_pairing(&self, peer: PublicKey) -> Option<String> {
        let state = match self.store.paired_device_snapshot(peer) {
            Ok(state) => state?,
            Err(error) => {
                tracing::warn!(target: "consent", "pairing read failed: {error}");
                return None;
            }
        };
        (state.entry.effective_verified()
            && !state.tombstoned
            && state.entry.device_class == Some(DeviceClass::Phone))
        .then(|| crate::store::pairing_id(self.store.incarnation(), state.ceremony_counter))
    }
}

impl PhoneDirectory for StoreDirectory {
    fn current_phone(&self, device_fingerprint: &str) -> Option<CurrentPhone> {
        let entries = match self.store.roster_entries() {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(target: "consent", "roster read failed: {error}");
                return None;
            }
        };
        let peer = entries
            .into_iter()
            .map(|(peer, _)| peer)
            .find(|peer| peer.fingerprint() == device_fingerprint)?;
        let pairing_id = self.current_pairing(peer)?;
        Some(CurrentPhone { peer, pairing_id })
    }

    fn consent_key(&self, peer: PublicKey, pairing_id: &str) -> Option<[u8; 65]> {
        match self.store.consent_key(peer, pairing_id) {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!(target: "consent", "consent key read failed: {error}");
                None
            }
        }
    }

    fn any_current_key(&self) -> bool {
        match self.store.consent_key_owners() {
            Ok(owners) => owners
                .into_iter()
                .any(|(peer, pairing)| self.current_pairing(peer).as_deref() == Some(&pairing)),
            Err(error) => {
                tracing::warn!(target: "consent", "consent key read failed: {error}");
                false
            }
        }
    }
}

#[cfg(test)]
#[path = "config_consent_tests.rs"]
mod tests;
