//! Direct-only review and consent for cloud device approvals. Secrets stay in callosum.

use crate::{trust_confirmation::Question, watch_snapshot::Reply};
use cortexkit_causes::Value as Word;
use fed_core::{identity::DeviceKeypair, pairing::display_safe, rdv::approval_wire::*};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{future::Future, sync::Arc};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use subc_protocol::Principal;

pub const READ: &str = "callosum.device_approvals_read";
pub const WATCH: &str = "callosum.device_approvals_watch";
pub const ANSWER: &str = "callosum.device_approval_answer";

fn error(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}
/// What a person reads when a signed decision went out and nothing says whether it
/// counts. "Try again" would be the wrong advice.
pub const UNCONFIRMED: &str =
    "The CortexKit service didn't confirm this. It may have counted; look at the list again.";

/// What a person reads who answers a request that the service listed in a form that this version
/// doesn't know. Nothing is signed that isn't fully understood.
pub(crate) const UNREADABLE: &str =
    "This computer can't read that request. Update CortexKit here, or answer it on your phone.";

/// The answer to a caller whose decision may have counted.
pub(crate) fn unconfirmed(code: &str) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: code.into(),
        message: UNCONFIRMED.into(),
        detail: json!({"reason": "unconfirmed"}),
    }
}
/// A refusal of an answer that a correct app can still receive. Apps decide on
/// `detail.reason`, because the code is the same as for a malformed request.
fn answer_refused(reason: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: "fed_bad_request".into(),
        message: message.into(),
        detail: json!({ "reason": reason }),
    }
}
fn response(value: Value) -> HandlerOutcome {
    HandlerOutcome::Response(serde_json::to_vec(&value).expect("approval reply"))
}
pub fn authorize(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Direct)) {
        Ok(())
    } else {
        Err(error(
            "fed_not_authorized",
            "device approvals require a direct caller",
        ))
    }
}

#[derive(Clone)]
pub(crate) enum Pending {
    Join(EnrollmentView),
    Removal(RemovalView),
}
impl Pending {
    fn kind(&self) -> &str {
        match self {
            Self::Join(_) => "join",
            Self::Removal(_) => "removal",
        }
    }
    fn id(&self) -> &str {
        match self {
            Self::Join(v) => &v.enrollment_id,
            Self::Removal(v) => &v.removal_id,
        }
    }
    fn revision(&self) -> &str {
        match self {
            Self::Join(v) => &v.state_version,
            Self::Removal(v) => &v.state_version,
        }
    }
    fn expected_code(&self) -> Result<String, HandlerOutcome> {
        // The answer comparison uses this separately computed code, never a
        // card field: join cards omit the code so no UI can display it.
        let code = match self {
            Self::Join(v) => v.validate(),
            Self::Removal(v) => v.validate(),
        }
        .map_err(|_| {
            error(
                "fed_target_unavailable",
                "invalid cloud approval keys or fingerprint",
            )
        })?;
        Ok(code.replace('-', ""))
    }
    fn card(&self) -> Result<Value, HandlerOutcome> {
        // Join cards omit the code: the approver must compare against the
        // code shown on the joining device itself, and displaying it here
        // would let the approver copy it without comparing. They omit the
        // approval fingerprint too, because the code is derived from it, so
        // any local program reading this card could compute the code and
        // answer without a person comparing. Removal cards keep both: a lost
        // device has no screen to compare against. Keys and fingerprint are
        // still validated for both kinds, so a corrupt view refuses rather
        // than rendering a card.
        let expected = self.expected_code()?;
        let (name, platform, fingerprint, created, due, hold) = match self {
            Self::Join(v) => (
                &v.device_name,
                &v.platform,
                &v.fingerprint,
                &v.created_at_ms,
                &v.activate_after_ms,
                &v.automatic_hold,
            ),
            Self::Removal(v) => (
                &v.device_name,
                &v.platform,
                &v.target_approval_fingerprint,
                &v.created_at_ms,
                &v.execute_after_ms,
                &v.automatic_hold,
            ),
        };
        let mut card = json!({"kind":self.kind(), "id":self.id(), "revision":self.revision(), "device_name":display_safe(name), "platform":display_safe(platform), "created_at_ms":created, "automatic_hold":hold});
        if matches!(self, Self::Removal(_)) {
            card["fingerprint"] = json!(fingerprint);
            card["code"] = json!(expected);
        }
        let due_field = if matches!(self, Self::Join(_)) {
            "activate_after_ms"
        } else {
            "execute_after_ms"
        };
        card[due_field] = json!(due);
        if let Self::Join(v) = self {
            card["predecessor"] = json!(v.predecessor);
            // A computer pair adds a whole computer (its account sign-in and its
            // Connected Devices) under one code. The member is present only on
            // those cards, so a reader that predates it never sees a changed join.
            if v.is_computer_pair() {
                card["computer_pair"] = json!(true);
            }
        }
        Ok(card)
    }
}

pub(crate) trait Backend {
    async fn renew(&self, rejected: &str) -> Result<(), HandlerOutcome>;
    async fn pending(&self) -> Result<PendingList, RequestFailure>;
    fn validate_answer(&self, _pending: &Pending, _approve: bool) -> Result<(), HandlerOutcome> {
        Ok(())
    }
    async fn submit(&self, pending: Pending, approve: bool) -> Result<Pending, HandlerOutcome>;
}

#[derive(Default)]
pub(crate) struct PendingList {
    pub(crate) account: Option<String>,
    pub(crate) rows: Vec<Pending>,
    /// The requests that wait, too, but that this version can't read. They are counted, so that
    /// the person knows of them, and they don't hide the others.
    pub(crate) unreadable: Vec<UnreadableRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnreadableRow {
    pub(crate) kind: &'static str,
    /// The id of the request, if the entry had one.
    pub(crate) id: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ApprovalSnapshot {
    pub(crate) account: Option<String>,
    pub(crate) body: Reply,
}

pub(crate) struct RequestFailure {
    outcome: HandlerOutcome,
    rejected: Option<String>,
}

impl RequestFailure {
    pub(crate) fn for_bearer(outcome: HandlerOutcome, bearer: &str) -> Self {
        let expired = matches!(&outcome, HandlerOutcome::ErrorWithDetail { code, detail, .. }
            if code == "fed_device_approval_refused"
                && detail["http_status"] == 401
                && detail["cloud_code"] == "device_token_expired");
        Self {
            outcome,
            rejected: expired.then(|| bearer.to_owned()),
        }
    }
}

impl From<HandlerOutcome> for RequestFailure {
    fn from(outcome: HandlerOutcome) -> Self {
        Self {
            outcome,
            rejected: None,
        }
    }
}

async fn pending_with_renewal<B: Backend>(backend: &B) -> Result<PendingList, HandlerOutcome> {
    match backend.pending().await {
        Err(RequestFailure {
            rejected: Some(rejected),
            ..
        }) => {
            backend.renew(&rejected).await?;
            backend.pending().await.map_err(|error| error.outcome)
        }
        result => result.map_err(|error| error.outcome),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerParams {
    kind: String,
    id: String,
    decision: Decision,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    revision: Option<String>,
}
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Approve,
    Cancel,
}
fn params<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, HandlerOutcome> {
    serde_json::from_value(value["params"].clone())
        .map_err(|_| error("fed_bad_request", "invalid device approval params"))
}

pub async fn read(
    cloud: Option<&Cloud>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    read_with(cloud, caller, value).await
}
async fn read_with<B: Backend>(
    backend: Option<&B>,
    caller: Option<&Principal>,
    value: &Value,
) -> HandlerOutcome {
    if let Err(e) = authorize(caller) {
        return e;
    }
    if let Err(e) = params::<Empty>(value) {
        return e;
    }
    let Some(backend) = backend else {
        return error(
            "fed_not_ready",
            "device approval credential is not configured",
        );
    };
    match snapshot(backend).await {
        Ok(snapshot) => response(snapshot),
        Err(e) => e,
    }
}

pub(crate) async fn snapshot<B: Backend>(backend: &B) -> Result<Value, HandlerOutcome> {
    Ok(build_snapshot(backend).await?.1)
}

pub(crate) async fn tagged_snapshot<B: Backend>(
    backend: &B,
) -> Result<ApprovalSnapshot, HandlerOutcome> {
    let (account, body) = build_snapshot(backend).await?;
    Ok(ApprovalSnapshot {
        account,
        body: Reply::new(&body),
    })
}

async fn build_snapshot<B: Backend>(
    backend: &B,
) -> Result<(Option<String>, Value), HandlerOutcome> {
    let PendingList {
        account,
        rows,
        unreadable,
    } = pending_with_renewal(backend).await?;
    let cards: Vec<_> = rows.iter().filter_map(|row| row.card().ok()).collect();
    let unreadable = unreadable.len() + rows.len() - cards.len();
    let mut body = json!({"approvals":cards});
    if unreadable > 0 {
        body["unreadable"] = json!(unreadable);
    }
    Ok((account, body))
}

pub async fn answer<F, Fut>(
    cloud: Option<&Cloud>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    answer_with(cloud, caller, value, operator, cancelled).await
}

pub(crate) fn keep_removal_summary(view: &RemovalView) -> Question {
    keep_device_question(
        &display_safe(&view.device_name),
        &display_safe(&view.platform),
        view.kind == "rotate-token",
    )
}

fn keep_device_question(name: &str, platform: &str, replace_sign_in: bool) -> Question {
    let platform = crate::trust_confirmation::known_platform_name(platform).unwrap_or(platform);
    crate::trust_confirmation::fit_prompt(&[name, platform], |names| {
        let (device, platform) = (&names[0], &names[1]);
        let (kind, english) = if replace_sign_in {
            ("sign_in", format!("Leave the sign-in of \"{device}\" ({platform}) as it is? Somebody asked to replace it."))
        } else {
            (
                "membership",
                format!(
                    "Keep \"{device}\" ({platform}) in your account? Somebody asked to remove it."
                ),
            )
        };
        Question::new(
            "keep_account_device",
            english,
            [
                ("device", Word::name(device)),
                ("platform", Word::name(platform)),
                ("request", Word::choice(kind)),
            ],
        )
    })
}

#[derive(Clone, Copy)]
enum AccountChange {
    PairComputer,
    Join,
    Remove,
}

fn account_device_question(name: &str, platform: &str, change: AccountChange) -> Question {
    let platform = crate::trust_confirmation::known_platform_name(platform).unwrap_or(platform);
    crate::trust_confirmation::fit_prompt(&[name], |names| {
        let name = &names[0];
        let (code, english) = match change {
            AccountChange::PairComputer => ("join_computer_to_account", format!("Let the computer \"{name}\" ({platform}) join your account and connect to your other devices?")),
            AccountChange::Join => ("join_device_to_account", format!("Let \"{name}\" ({platform}) join your account?")),
            AccountChange::Remove => ("remove_account_device", format!("Remove \"{name}\" ({platform}) from your account?")),
        };
        Question::new(
            code,
            english,
            [
                ("device", Word::name(name)),
                ("platform", Word::name(platform)),
            ],
        )
    })
}

#[cfg(test)]
pub(crate) fn question_samples(long: &str) -> Vec<Question> {
    let mut cases = Vec::new();
    for (platform, shown) in [
        ("ios", "iOS"),
        ("android", "Android"),
        ("macos", "macOS"),
        ("windows", "Windows"),
        ("linux", "Linux"),
        ("unknown", "unknown system"),
        ("Another OS", "Another OS"),
    ] {
        let questions = [
            keep_device_question(long, platform, false),
            keep_device_question(long, platform, true),
            account_device_question(long, platform, AccountChange::PairComputer),
            account_device_question(long, platform, AccountChange::Join),
            account_device_question(long, platform, AccountChange::Remove),
        ];
        for question in questions {
            assert!(question.english().contains(&format!("({shown})")));
            cases.push(question);
        }
    }
    cases
}

/// Only the service's confirmation counts. A typed code proves which device is meant,
/// not who sits at the computer, so it never stands in, on no system.
pub(crate) async fn confirm_answer<F, Fut>(
    summary: Question,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> Result<(), HandlerOutcome>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    tokio::pin!(cancelled);
    let confirmed = tokio::select! {
        biased;
        _ = &mut cancelled => return Err(error("fed_operator_confirmation_refused", "approval request cancelled")),
        result = operator(summary) => result,
    };
    match confirmed {
        Ok(()) => Ok(()),
        Err(error) => Err(crate::trust_confirmation::refused(
            &error,
            "Nothing was sent.",
        )),
    }
}

async fn answer_with<B: Backend, F, Fut>(
    backend: Option<&B>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
    cancelled: impl Future<Output = ()>,
) -> HandlerOutcome
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(e) = authorize(caller) {
        return e;
    }
    let mut p: AnswerParams = match params(value) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Cancelling a join takes no code: the joins worth cancelling are the
    // ones the person did not start, whose screen they cannot see. Cancel
    // only refuses entry, so it is a safe default-deny. A code given on a
    // join cancel is still checked, so a mistyped code does not silently pass.
    let is_join_cancel = p.kind == "join" && matches!(p.decision, Decision::Cancel);
    let code: Option<String> = p.code.take().map(|c| c.trim().replace('-', ""));
    if !matches!(p.kind.as_str(), "join" | "removal")
        || p.id
            .parse::<fed_core::rdv::device_approval::Ulid>()
            .is_err()
    {
        return error(
            "fed_bad_request",
            "invalid approval kind, id or 12-digit code",
        );
    }
    if p.revision.as_ref().is_some_and(|revision| {
        revision
            .parse::<fed_core::rdv::device_approval::PositiveDecimal>()
            .is_err()
    }) {
        return error("fed_bad_request", "invalid approval card revision");
    }
    match &code {
        Some(c) if c.len() == 12 && c.bytes().all(|b| b.is_ascii_digit()) => {}
        None if is_join_cancel => {}
        _ => {
            return error(
                "fed_bad_request",
                "invalid approval kind, id or 12-digit code",
            );
        }
    }
    let Some(backend) = backend else {
        return error(
            "fed_not_ready",
            "device approval credential is not configured",
        );
    };
    // Only an expired-token refusal can renew during preflight. Renewal proves
    // credential possession, not consent to the answer; action signatures still
    // follow code validation and operator confirmation.
    let list = match pending_with_renewal(backend).await {
        Ok(list) => list,
        Err(e) => return e,
    };
    if list
        .unreadable
        .iter()
        .any(|row| row.kind == p.kind && row.id.as_deref() == Some(p.id.as_str()))
    {
        return answer_refused("unreadable", UNREADABLE);
    }
    let Some(row) = list
        .rows
        .into_iter()
        .find(|r| r.kind() == p.kind && r.id() == p.id)
    else {
        return answer_refused(
            "not_found",
            "pending approval not found; refresh device approvals",
        );
    };
    if p.revision
        .as_deref()
        .is_some_and(|revision| revision != row.revision())
    {
        return answer_refused(
            "card_changed",
            "approval card changed; refresh device approvals",
        );
    }
    let expected = match row.expected_code() {
        Ok(code) => code,
        Err(e) => return e,
    };
    if let Some(typed) = &code {
        if expected != *typed {
            return answer_refused("code_mismatch", "device approval code does not match");
        }
    }
    let card = match row.card() {
        Ok(card) => card,
        Err(e) => return e,
    };
    let approve = matches!(p.decision, Decision::Approve);
    if let Err(e) = backend.validate_answer(&row, approve) {
        return e;
    }
    tokio::pin!(cancelled);
    if approve || !is_join_cancel {
        let name = card["device_name"].as_str().unwrap_or("");
        let platform = card["platform"].as_str().unwrap_or("");
        let summary = match &row {
            Pending::Removal(view) if !approve => keep_removal_summary(view),
            Pending::Join(v) if v.is_computer_pair() => {
                account_device_question(name, platform, AccountChange::PairComputer)
            }
            Pending::Join(_) => account_device_question(name, platform, AccountChange::Join),
            Pending::Removal(_) => account_device_question(name, platform, AccountChange::Remove),
        };
        if let Err(refusal) = confirm_answer(summary, operator, &mut cancelled).await {
            return refusal;
        }
    }
    tokio::select! { biased; _ = &mut cancelled => return error("fed_operator_confirmation_refused", "approval request cancelled"), _ = std::future::ready(()) => {} }
    match backend.submit(row, approve).await.map(|row| row.card()) {
        Ok(Ok(card)) => response(json!({"approval":card})),
        // The service took the decision, and only its description is unusable.
        Ok(Err(_)) => unconfirmed("fed_target_unavailable"),
        Err(e) => e,
    }
}

type RemovalViewObserver = Arc<dyn Fn(&RemovalView) + Send + Sync>;

#[derive(Clone)]
pub struct Cloud {
    pub(crate) watch: Arc<crate::management_watch::ApprovalsHub>,
    pub(crate) accounts: tokio::sync::watch::Receiver<Option<String>>,
    secrets: Arc<crate::secret_source::SecretSource>,
    control: String,
    device: Arc<DeviceKeypair>,
    renewal: Arc<crate::rdv_renew::Renewal>,
    removal_view_observer: Option<RemovalViewObserver>,
}
impl Cloud {
    pub fn new(
        secrets: Arc<crate::secret_source::SecretSource>,
        control: String,
        renewal: Arc<crate::rdv_renew::Renewal>,
    ) -> Self {
        Self {
            watch: Arc::new(crate::management_watch::ApprovalsHub::default()),
            accounts: secrets.approval_account_changes(),
            device: secrets.keypair(),
            secrets,
            control,
            renewal,
            removal_view_observer: None,
        }
    }

    /// Observe validated removal views from the existing card read, including settled rows.
    pub fn with_removal_view_observer(
        mut self,
        observe: impl Fn(&RemovalView) + Send + Sync + 'static,
    ) -> Self {
        self.removal_view_observer = Some(Arc::new(observe));
        self
    }
}

#[path = "device_approvals_client.rs"]
mod client;
#[cfg(test)]
#[path = "device_approvals_tests.rs"]
mod tests;
