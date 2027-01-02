//! The receiving computer's one-use exchange. Only an authenticated decision becomes durable.

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64, Engine};
use cortexkit_add_computer::{
    AboutNewComputer, Approval, ApproverClass, AwaitDecision, AwaitStored, Decided, Membership,
    NewComputer, NotStoredReason, Platform, Proof,
};
use fed_core::{
    identity::PublicKey,
    pairing::{PairingAttestation, ProofChallenge},
    time::now_ms,
};
use fed_store::store::{
    ApprovalAcceptance, ApprovalDevice, ApprovalDeviceClass, ApprovalPhoneProof, ApprovalSource,
    ComputerApproval, FedStore, NewComputerGuess, NewComputerJoin, NewComputerJoinSaved,
    SaveApproval,
};

pub const START: &str = "callosum.join_new_start";
pub const CODE: &str = "callosum.join_new_code";
pub const MESSAGE: &str = "callosum.join_new_message";
pub const APPROVAL: &str = "callosum.join_new_approval";
pub const ACCEPT: &str = "callosum.join_new_accept";
pub const STOP: &str = "callosum.join_new_stop";

const EVER_HERE: &str = "agents.ever_here";
const EVER_HERE_TIMEOUT: Duration = Duration::from_secs(5);
const EVER_HERE_RETRY: Duration = Duration::from_millis(500);
const CODE_LIFETIME: Duration = Duration::from_secs(600);
pub(super) const CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);
/// How long one yes lasts at most, and how soon the next code has to follow.
const CONFIRMED_FOR: Duration = Duration::from_secs(3600);
const NEXT_CODE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct State {
    generation: u64,
    opening: Option<String>,
    active: Option<Exchange>,
    expiry: Option<tokio::task::AbortHandle>,
    confirmed: Option<Confirmed>,
}

/// A person said yes to showing a code. A used-up or old code is followed by another
/// one, and nobody should have to say yes to each. The yes ends soon after the last
/// code, so that it isn't left behind when the page was closed.
struct Confirmed {
    until: tokio::time::Instant,
    at_most: tokio::time::Instant,
    member: Option<Membership>,
}

impl Confirmed {
    /// Another code is shown until `deadline`.
    fn follows(&mut self, deadline: tokio::time::Instant) {
        self.until = self.at_most.min(deadline + NEXT_CODE);
    }
}

impl State {
    fn confirmed(&self, member: &Option<Membership>) -> bool {
        self.confirmed
            .as_ref()
            .is_some_and(|yes| tokio::time::Instant::now() < yes.until && &yes.member == member)
    }
}

struct Exchange {
    request: String,
    run: [u8; 32],
    expires_at_ms: u64,
    deadline: tokio::time::Instant,
    machine_key_id: String,
    about: AboutNewComputer,
    phase: Phase,
}

enum Phase {
    Code(Box<NewComputer>),
    Decision(Box<AwaitDecision>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartParams {
    request: String,
    machine_key_id: String,
    machine_public_key: String,
    name: String,
    system: Platform,
    connect_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeParams {
    request: String,
    find: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageParams {
    request: String,
    m1: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalParams {
    request: String,
    m3: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptParams {
    request: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopParams {
    request: String,
    #[serde(default)]
    ended: bool,
}

fn parameters<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, JoinError> {
    serde_json::from_value(value)
        .map_err(|_| refused(InvalidRequest, "invalid add-computer parameters"))
}

fn request_id(id: &str) -> Result<(), JoinError> {
    id.parse::<fed_core::rdv::device_approval::Ulid>()
        .map(|_| ())
        .map_err(|_| refused(InvalidRequest, "invalid add-computer request id"))
}

fn over() -> JoinError {
    refused(RefusalReason::Over, "this request has ended")
}

fn store_unavailable() -> JoinError {
    LocalStore.unavailable("could not read or save the information for adding this computer")
}

pub(crate) fn is_step(operation: &str) -> bool {
    matches!(operation, CODE | MESSAGE | APPROVAL | ACCEPT | STOP)
}

pub(crate) fn start_question() -> confirmation::Question {
    confirmation::Question::new(
        "show_add_computer_code",
        "Show the code for adding this computer to an account?",
        [],
    )
    .with_approver_place_adder()
}

pub async fn start<F, Fut>(
    context: Option<Arc<Context>>,
    caller: Option<&Principal>,
    value: &Value,
    operator: F,
) -> HandlerOutcome
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    if let Err(refusal) = crate::device_approvals::authorize(caller) {
        return refusal;
    }
    let Some(context) = context else {
        return crate::sharing::error(
            "fed_not_ready",
            "rendezvous is not configured or Connected Devices is still starting",
        );
    };
    let result = match parameters(value.get("params").cloned().unwrap_or(Value::Null)) {
        Ok(params) => start_exchange(&context, params, operator).await,
        Err(error) => Err(error),
    };
    explain(outcome(START, result))
}

async fn start_exchange<F, Fut>(
    context: &Arc<Context>,
    params: StartParams,
    operator: F,
) -> Result<Value, JoinError>
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    request_id(&params.request)?;
    if cortexkit_add_computer::clean_name(&params.name) != params.name
        || serde_json::to_value(params.system).ok() != Some(json!(platform()))
    {
        return Err(refused(
            InvalidRequest,
            "invalid name or system for this computer",
        ));
    }
    let writer = context.writer.lock().await;
    let generation = {
        let mut state = crate::lock_poison::lock(&context.new_computer_join);
        state.active = None;
        if let Some(expiry) = state.expiry.take() {
            expiry.abort();
        }
        state.opening = Some(params.request.clone());
        state.generation = state.generation.wrapping_add(1);
        state.generation
    };
    let (member, needs_confirmation) = preflight(context, params.connect_only).await?;
    if machine_key(context, &params.machine_key_id).await? != params.machine_public_key {
        return Err(refused(
            Mismatch,
            "the machine key is not this computer's account machine key",
        ));
    }
    let confirmed = crate::lock_poison::lock(&context.new_computer_join).confirmed(&member);
    let _writer = if needs_confirmation && !confirmed {
        // The confirmation can stay open for minutes. A newer start or stop
        // must be able to end this request while the question is open.
        drop(writer);
        if !matches!(
            tokio::time::timeout(CONFIRM_TIMEOUT, operator(start_question())).await,
            Ok(Ok(()))
        ) {
            return Err(refused(
                RefusalReason::NotConfirmed,
                "no code was shown because nobody confirmed on this computer",
            ));
        }
        let writer = context.writer.lock().await;
        if crate::lock_poison::lock(&context.new_computer_join).generation != generation {
            return Err(over());
        }
        if preflight(context, params.connect_only).await?.0 != member {
            return Err(over());
        }
        if machine_key(context, &params.machine_key_id).await? != params.machine_public_key {
            return Err(refused(
                Mismatch,
                "the machine key changed while asking for confirmation",
            ));
        }
        let now = tokio::time::Instant::now();
        crate::lock_poison::lock(&context.new_computer_join).confirmed = Some(Confirmed {
            until: now + NEXT_CODE,
            at_most: now + CONFIRMED_FOR,
            member: member.clone(),
        });
        writer
    } else {
        writer
    };

    let pending_seal = saved_request(context, &client(context))
        .await?
        .and_then(|pending| pending.push_seal_pubkey_hex);
    let material = stage_material(
        context,
        MaterialParams {
            machine_key_id: params.machine_key_id.clone(),
        },
        params.connect_only,
        pending_seal,
    )
    .await?;
    let keys = context.secrets.keypair();
    let store = context.secrets.store();
    let machine_id = blocking(
        LocalStore,
        "read local machine id for add-computer",
        move || {
            store
                .machine_id()
                .map_err(|_| store_unavailable())?
                .ok_or_else(store_unavailable)
        },
    )
    .await?;
    let about = AboutNewComputer {
        device_key: keys.public().to_hex(),
        ed25519: keys
            .cloud_signing_public_hex()
            .ok_or_else(|| DeviceKey.unavailable("this computer has no signing key"))?,
        machine_id: machine_id.as_str().to_owned(),
        machine_key: params.machine_public_key,
        name: params.name,
        platform: params.system,
        member,
    };
    let (code, m0) = NewComputer::start(&params.request).map_err(|_| over())?;
    let run = cortexkit_add_computer::run_of(&m0).map_err(|_| over())?;
    join_leave::clear_receipt(context).await?;
    let deadline = tokio::time::Instant::now() + CODE_LIFETIME;
    let mut state = crate::lock_poison::lock(&context.new_computer_join);
    state.opening = None;
    if let Some(yes) = &mut state.confirmed {
        yes.follows(deadline);
    }
    state.active = Some(Exchange {
        request: params.request,
        run,
        expires_at_ms: now_ms().saturating_add(600_000),
        deadline,
        machine_key_id: params.machine_key_id,
        about,
        phase: Phase::Code(Box::new(code)),
    });
    let weak = Arc::downgrade(context);
    state.expiry = Some(
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(context) = weak.upgrade() {
                let mut state = crate::lock_poison::lock(&context.new_computer_join);
                if state.generation == generation {
                    state.active = None;
                    state.expiry = None;
                }
            }
        })
        .abort_handle(),
    );
    Ok(json!({"m0": BASE64.encode(m0), "material": material}))
}

fn needs_confirmation(was_in_account: bool, has_pairing: bool, fonso: Option<bool>) -> bool {
    was_in_account || has_pairing || fonso != Some(false)
}

/// Whether a Fonso ever lived on this computer. `None` if Agents and Projects can't rule it
/// out, doesn't answer, or is itself older than 0.1.190. Then a person is asked.
async fn fonso_ever_lived(context: &Context) -> Option<bool> {
    use crate::fleet_carrier::ENTORHINAL_MODULE;
    let modules = context.modules.as_ref()?;
    let body = serde_json::to_vec(&json!({"method": EVER_HERE, "params": {}})).ok()?;
    let until = tokio::time::Instant::now() + EVER_HERE_TIMEOUT;
    loop {
        let left = until.checked_duration_since(tokio::time::Instant::now())?;
        match modules
            .call_management_with_error(ENTORHINAL_MODULE, body.clone(), left)
            .await
        {
            Ok(reply) => {
                let reply: Value = serde_json::from_slice(&reply).ok()?;
                return reply["result"]["ever"].as_bool();
            }
            Err(error) if error.code.is_some() => return None,
            // During setup, the modules of a new computer are still starting.
            Err(_) => tokio::time::sleep(EVER_HERE_RETRY).await,
        }
    }
}

async fn freshness(context: &Arc<Context>) -> Result<bool, JoinError> {
    let context_for_store = context.clone();
    let (was_in_account, has_pairing) =
        blocking(LocalStore, "check whether setup is fresh", move || {
            let context = &context_for_store;
            let store = context.secrets.store();
            let was_in_account = [
                "account_id",
                fed_store::store::REMOVED_FROM_ACCOUNT,
                fed_store::store::DELETED_ACCOUNT,
            ]
            .into_iter()
            .try_fold(false, |found, field| {
                store
                    .enrollment_field(field)
                    .map(|row| found || row.is_some_and(|value| !value.is_null()))
            })
            .map_err(|_| store_unavailable())?;
            let has_pairing = store
                .paired_devices_snapshot()
                .map_err(|_| store_unavailable())?
                .iter()
                .any(|device| device.ceremony_counter > 0);
            Ok((was_in_account, has_pairing))
        })
        .await?;
    let fonso = if was_in_account || has_pairing {
        None
    } else {
        fonso_ever_lived(context).await
    };
    Ok(needs_confirmation(was_in_account, has_pairing, fonso))
}

async fn preflight(
    context: &Arc<Context>,
    connect_only: bool,
) -> Result<(Option<Membership>, bool), JoinError> {
    let look = context.clone();
    let member = blocking(
        LocalStore,
        "read account membership for add-computer",
        move || {
            let own = look.secrets.keypair().public();
            let store = look.secrets.store();
            if store
                .new_computer_saved(None, now_ms())
                .map_err(|_| store_unavailable())?
                .is_some_and(|saved| {
                    !saved.ended
                        && (!saved.accepted
                            || saved.rows.iter().any(|row| {
                                matches!(row.state, fed_store::store::ApprovalState::Waiting(_))
                            }))
                })
            {
                return Err(refused(
                    AlreadyWaiting,
                    "an approval for this computer is still waiting",
                ));
            }
            if !credential_present(&look)? {
                return if connect_only {
                    Err(refused(
                        Mismatch,
                        "this computer is not in an account to connect from",
                    ))
                } else {
                    Ok(None)
                };
            }
            let account: String = read_field(&look, "account_id")?.ok_or_else(store_unavailable)?;
            let refuse = |reason, message: &str| {
                JoinError::Refused(
                    reason,
                    message.to_owned(),
                    Some(json!({"account_id": account})),
                )
            };
            if !connect_only {
                return Err(refuse(
                    RefusalReason::InOtherAccount,
                    "this computer is already in an account",
                ));
            }
            let computers = store
                .paired_computers(|_| true, Some(own))
                .map_err(|_| store_unavailable())?;
            if computers
                .paired
                .iter()
                .any(|peer| peer.same_account == Some(true) && !peer.ended_by_return)
            {
                return Err(refuse(
                    RefusalReason::AlreadyConnected,
                    "this computer is already connected with other computers",
                ));
            }
            let enrollment_id = computers.own_enrollment_id.ok_or_else(store_unavailable)?;
            Ok(Some(Membership {
                account,
                enrollment_id,
            }))
        },
    )
    .await?;
    let store = context.secrets.store();
    let retry = blocking(LocalStore, "read the add-computer guess limit", move || {
        store
            .new_computer_retry_after(now_ms())
            .map_err(|_| store_unavailable())
    })
    .await?;
    if retry != 0 {
        return Err(JoinError::Refused(
            RefusalReason::TooManyCodes,
            "too many codes were used up without adding this computer".into(),
            Some(json!({"retry_after_s": retry})),
        ));
    }
    Ok((member, freshness(context).await?))
}

pub(crate) async fn handle(
    context: &Arc<Context>,
    operation: &str,
    value: Value,
) -> HandlerOutcome {
    let (op, result) = match operation {
        CODE => (CODE, code(context, value)),
        MESSAGE => (MESSAGE, message(context, value).await),
        APPROVAL => (APPROVAL, approval(context, value).await),
        ACCEPT => (ACCEPT, accept(context, value).await),
        STOP => (STOP, stop(context, value).await),
        _ => unreachable!("not a new-computer step"),
    };
    explain(outcome(op, result))
}

fn explain(outcome: HandlerOutcome) -> HandlerOutcome {
    use fed_core::causes;
    crate::cause_reply::attach(outcome, |code, detail| {
        let reason = detail.and_then(|detail| detail["reason"].as_str());
        match reason {
            Some("not_confirmed") => Some(causes::add_computer_not_confirmed()),
            Some("in_other_account") => Some(causes::add_computer_in_other_account()),
            Some("already_connected") => Some(causes::add_computer_already_connected()),
            Some("too_many_codes") => Some(causes::add_computer_too_many_codes()),
            Some("already_waiting") => Some(causes::add_computer_waiting()),
            Some("over") => Some(causes::add_computer_over()),
            Some("account_key_mismatch") => Some(causes::account_key_changed()),
            _ if code == "fed_target_unavailable" => Some(causes::internal_fault()),
            _ => None,
        }
    })
}

fn code(context: &Context, value: Value) -> Result<Value, JoinError> {
    let params: CodeParams = parameters(value)?;
    request_id(&params.request)?;
    let state = crate::lock_poison::lock(&context.new_computer_join);
    let exchange = state
        .active
        .as_ref()
        .filter(|exchange| {
            exchange.request == params.request && exchange.deadline > tokio::time::Instant::now()
        })
        .ok_or_else(over)?;
    let Phase::Code(code) = &exchange.phase else {
        return Err(over());
    };
    let code = code
        .code(&params.find)
        .map_err(|_| refused(InvalidRequest, "invalid code finder"))?;
    Ok(json!({
        "digits": code.typed.as_str().replace(' ', ""),
        "qr": code.scan.as_str(),
        "expires_at_ms": exchange.expires_at_ms,
    }))
}

fn take(context: &Context, value: &Value, want_code: bool) -> Option<Exchange> {
    let request = value.get("request")?.as_str()?;
    let mut state = crate::lock_poison::lock(&context.new_computer_join);
    let exchange = state.active.as_ref()?;
    if exchange.request != request || matches!(exchange.phase, Phase::Code(_)) != want_code {
        return None;
    }
    state
        .active
        .take()
        .filter(|exchange| exchange.deadline > tokio::time::Instant::now())
}

fn decode_message(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if text.len() > (max_bytes * 4).div_ceil(3) {
        return None;
    }
    let bytes = BASE64.decode(text).ok()?;
    (!bytes.is_empty() && bytes.len() <= max_bytes).then_some(bytes)
}

async fn message(context: &Arc<Context>, value: Value) -> Result<Value, JoinError> {
    let used_up = || Ok(json!({"used_up": true}));
    let Some(mut exchange) = take(context, &value, true) else {
        return used_up();
    };
    let store = context.secrets.store();
    let counted = blocking(LocalStore, "count an add-computer guess", move || {
        store
            .new_computer_count_guess(now_ms())
            .map_err(|_| store_unavailable())
    })
    .await;
    let Ok(NewComputerGuess::Counted(guess)) = counted else {
        return used_up();
    };
    let Ok(params) = parameters::<MessageParams>(value) else {
        return used_up();
    };
    let Some(m1) = decode_message(&params.m1, 4096) else {
        return used_up();
    };
    let Phase::Code(code) = exchange.phase else {
        unreachable!()
    };
    let Ok((decision, m2)) = code.answer(&m1, &exchange.about) else {
        return used_up();
    };
    let store = context.secrets.store();
    if blocking(
        LocalStore,
        "clear a successful add-computer guess",
        move || {
            store
                .new_computer_clear_guess(guess)
                .map_err(|_| store_unavailable())
        },
    )
    .await
    .is_err()
    {
        return used_up();
    }
    if exchange.deadline <= tokio::time::Instant::now() {
        return used_up();
    }
    exchange.phase = Phase::Decision(Box::new(decision));
    debug_assert_eq!(exchange.request, params.request);
    crate::lock_poison::lock(&context.new_computer_join).active = Some(exchange);
    Ok(json!({"m2": BASE64.encode(m2)}))
}

async fn approval(context: &Arc<Context>, value: Value) -> Result<Value, JoinError> {
    let used_up = || Ok(json!({"used_up": true}));
    let Some(exchange) = take(context, &value, false) else {
        return used_up();
    };
    let Ok(params) = parameters::<ApprovalParams>(value) else {
        return used_up();
    };
    let Some(m3) = decode_message(&params.m3, 32_768) else {
        return used_up();
    };
    let Phase::Decision(decision) = exchange.phase else {
        unreachable!()
    };
    let (approval, receipt) = match decision.read(&m3) {
        Ok(Decided::No) => return Ok(json!({"declined": true})),
        Ok(Decided::Add(approval, receipt)) => (approval, receipt),
        Err(_) => return used_up(),
    };
    let material = NewComputerJoin {
        account: approval.account.id.clone(),
        pin: AccountSigningKeyPin {
            key_id: approval.account.key_id.clone(),
            ed25519_pubkey_hex: approval.account.public_key.clone(),
        },
        machine_key_id: exchange.machine_key_id,
        machine_public_key: exchange.about.machine_key,
        name: exchange.about.name,
        connect_only: exchange.about.member.is_some(),
    };
    let own_enrollment_id = exchange
        .about
        .member
        .map_or_else(|| params.request.clone(), |member| member.enrollment_id);
    let rejected =
        |receipt: AwaitStored, reason| Ok(json!({"m4": BASE64.encode(receipt.not_stored(reason))}));
    match account_allowed(context, &material).await {
        Ok(true) => {}
        Ok(false) => return rejected(receipt, NotStoredReason::AccountNotAccepted),
        Err(_) => return rejected(receipt, NotStoredReason::Storage),
    }
    let store = context.secrets.store();
    let proof = checked_proof(&store, receipt.proof_challenge(), approval.proof.as_ref()).await;
    let Some(rows) = approval_rows(&approval, &material, exchange.run, params.request, proof)
    else {
        return used_up();
    };
    let own = context.secrets.keypair().public();
    let deadline = exchange.deadline;
    let expiry_receipt = |receipt| rejected(receipt, NotStoredReason::Expired);
    if tokio::time::Instant::now() >= deadline {
        return expiry_receipt(receipt);
    }
    let works_with: Vec<_> = rows
        .devices
        .iter()
        .filter(|row| row.class == ApprovalDeviceClass::Computer)
        .map(|row| works_with_row(&row.name, row.key, false))
        .collect();
    let account = material.account.clone();
    let by = rows.approver_name.clone();
    let by_fingerprint = rows.approver.fingerprint();
    let delay = rows.effective_after_ms;
    let saved = blocking(LocalStore, "save the add-computer approval", move || {
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        store
            .new_computer_save_approval(own, &rows, &material, &own_enrollment_id, now_ms())
            .map(Some)
            .map_err(|_| store_unavailable())
    })
    .await;
    if matches!(saved, Ok(Some(SaveApproval::Stored(_)))) {
        // The yes was for getting this far. A later code needs a new one.
        crate::lock_poison::lock(&context.new_computer_join).confirmed = None;
    }
    match saved {
        Ok(Some(SaveApproval::Stored(rows))) => Ok(json!({
            "m4": BASE64.encode(receipt.stored()),
            "account": account,
            "by": by,
            "by_fingerprint": by_fingerprint,
            "works_with": works_with,
            "waits_until_ms": rows.first().filter(|_| delay != 0).map(|row| row.effective_ms),
        })),
        Ok(None) => expiry_receipt(receipt),
        _ => rejected(receipt, NotStoredReason::Storage),
    }
}

/// Two computers can have the same name, so the fingerprint goes along.
fn works_with_row(name: &str, device: PublicKey, connected: bool) -> Value {
    json!({"name": name, "fingerprint": device.fingerprint(), "connected": connected})
}

async fn account_allowed(
    context: &Arc<Context>,
    material: &NewComputerJoin,
) -> Result<bool, JoinError> {
    if material.pin.verifying_key().is_err() {
        return Ok(false);
    }
    let context = context.clone();
    let material = material.clone();
    blocking(LocalStore, "check the approved account key", move || {
        if credential_present(&context)? {
            let credential = context
                .secrets
                .optional_authentication_credential()
                .map_err(|_| store_unavailable())?
                .ok_or_else(store_unavailable)?;
            let account =
                cortexkit_fed_client::enrollment::enrollment_account(&credential.device_token)
                    .map_err(|_| store_unavailable())?;
            return Ok(material.connect_only
                && account == material.account
                && credential.account_signing_key == material.pin);
        }
        if material.connect_only {
            return Ok(false);
        }
        let kept = context
            .secrets
            .kept_account_key()
            .map_err(|_| store_unavailable())?;
        Ok(kept.is_none_or(|(account, pin)| account != material.account || pin == material.pin))
    })
    .await
}

async fn checked_proof(
    store: &Arc<FedStore>,
    challenge: [u8; 32],
    proof: Option<&Proof>,
) -> Option<ApprovalPhoneProof> {
    let challenge = ProofChallenge::add_computer(challenge);
    match proof? {
        Proof::AppAttest {
            key_id,
            attestation,
        } => {
            let frame = PairingAttestation {
                key_id: BASE64.decode(key_id).ok()?.try_into().ok()?,
                attestation: BASE64.decode(attestation).ok()?,
            };
            blocking(
                LocalStore,
                "check release build for add-computer",
                move || {
                    Ok(
                        crate::qr_pairing::verify_add_computer_attestation(challenge, &frame)
                            .ok()
                            .flatten(),
                    )
                },
            )
            .await
            .ok()
            .flatten()
            .map(ApprovalPhoneProof::AppAttest)
        }
        Proof::AndroidKeyAttestation { chain } => {
            let chain = chain
                .iter()
                .map(|cert| BASE64.decode(cert))
                .collect::<Result<_, _>>()
                .ok()?;
            Some(ApprovalPhoneProof::Android(
                crate::android_proof::check(store, challenge, chain, "add-computer").await,
            ))
        }
    }
}

fn approval_rows(
    approval: &Approval,
    material: &NewComputerJoin,
    run: [u8; 32],
    request: String,
    proof: Option<ApprovalPhoneProof>,
) -> Option<ComputerApproval> {
    let approver = PublicKey::from_hex(&approval.approver.device_key).ok()?;
    let approver_class = match approval.approver.class {
        ApproverClass::Computer => ApprovalDeviceClass::Computer,
        ApproverClass::Phone => ApprovalDeviceClass::Phone,
    };
    let ed25519 = hex::decode(&approval.approver.ed25519)
        .ok()?
        .try_into()
        .ok()?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&ed25519).ok()?;
    if key.is_weak() {
        return None;
    }
    let mut devices = vec![ApprovalDevice {
        key: approver,
        class: approver_class,
        ed25519: Some(ed25519),
        machine_key: None,
        machine_id: approval
            .approver
            .machine_id
            .as_deref()
            .map(subc_protocol::MachineId::parse)
            .transpose()
            .ok()?,
        name: approval.approver.name.clone(),
        enrollment_id: None,
        replaces: None,
        phone_proof: proof,
    }];
    for peer in &approval.computers {
        devices.push(ApprovalDevice {
            key: PublicKey::from_hex(&peer.device_key).ok()?,
            class: ApprovalDeviceClass::Computer,
            ed25519: None,
            machine_key: None,
            machine_id: Some(subc_protocol::MachineId::parse(&peer.machine_id).ok()?),
            name: peer.name.clone(),
            enrollment_id: None,
            replaces: None,
            phone_proof: None,
        });
    }
    Some(ComputerApproval {
        id: hex::decode(&approval.approval_id).ok()?.try_into().ok()?,
        run,
        account_binding: cortexkit_fed_client::control::account_binding_for_pin(
            &material.account,
            &material.pin,
        ),
        request: Some(request),
        approver,
        approver_name: approval.approver.name.clone(),
        approver_class,
        source: ApprovalSource::ExchangeNew,
        effective_after_ms: approval.effective_after_ms,
        devices,
    })
}

async fn accept(context: &Arc<Context>, value: Value) -> Result<Value, JoinError> {
    let params: AcceptParams = parameters(value)?;
    request_id(&params.request)?;
    let store = context.secrets.store();
    let approvers = context.approvers.clone();
    blocking(LocalStore, "accept the add-computer approval", move || {
        accept_saved(&store, &params.request, approvers)
    })
    .await
}

fn accept_saved(
    store: &FedStore,
    request: &str,
    approvers: Option<Arc<crate::approvers::Approvers>>,
) -> Result<Value, JoinError> {
    let Some(saved) = store
        .new_computer_saved(Some(request), now_ms())
        .map_err(|_| store_unavailable())?
        .filter(|saved| !saved.ended)
    else {
        return Err(over());
    };
    let adder = &saved.rows[0]; // The saved approval sorts the adder before the introduced peers.
    let placement = approvers.as_ref().and_then(|approvers| {
        (!saved.accepted).then(|| approvers.prepare_place_adder(adder.device))
    });
    match store
        .computer_approval_accept(adder.id, now_ms)
        .map_err(|_| store_unavailable())?
    {
        ApprovalAcceptance::Accepted => {
            if let (Some(approvers), Some(placement)) = (approvers, placement) {
                tokio::spawn(approvers.place_adder(placement, saved.phone != Some(adder.device)));
            }
        }
        ApprovalAcceptance::AlreadyAccepted => {}
        ApprovalAcceptance::Over => return Err(over()),
    }
    tracing::info!(target: "add-computer", request = %request, "the person accepted here that this computer was added to an account");
    Ok(json!({"accepted": true}))
}

#[cfg(test)]
pub(crate) fn accept_saved_for_test(
    store: &FedStore,
    request: &str,
    approvers: Arc<crate::approvers::Approvers>,
) -> HandlerOutcome {
    explain(outcome(
        ACCEPT,
        accept_saved(store, request, Some(approvers)),
    ))
}

async fn stop(context: &Arc<Context>, value: Value) -> Result<Value, JoinError> {
    let params: StopParams = parameters(value)?;
    request_id(&params.request)?;
    stop_exchange(context, Some(&params.request));
    if params.ended {
        let store = context.secrets.store();
        blocking(LocalStore, "end the add-computer approval", move || {
            store
                .new_computer_join_end(&params.request)
                .map_err(|_| store_unavailable())
        })
        .await?;
    }
    Ok(json!({}))
}

pub(super) fn stop_exchange(context: &Context, request: Option<&str>) {
    let mut state = crate::lock_poison::lock(&context.new_computer_join);
    if request.is_none() {
        state.confirmed = None;
    }
    if request.is_none_or(|request| {
        state.opening.as_deref() == Some(request)
            || state
                .active
                .as_ref()
                .is_some_and(|active| active.request == request)
    }) {
        state.generation = state.generation.wrapping_add(1);
        state.opening = None;
        state.active = None;
        if let Some(expiry) = state.expiry.take() {
            expiry.abort();
        }
    }
}

pub(super) async fn saved(
    context: &Context,
    request: Option<String>,
) -> Result<Option<NewComputerJoinSaved>, JoinError> {
    let store = context.secrets.store();
    blocking(LocalStore, "read the add-computer approval", move || {
        store
            .new_computer_saved(request.as_deref(), now_ms())
            .map_err(|_| store_unavailable())
    })
    .await
}

pub(super) async fn status(context: &Arc<Context>, mut plain: Value) -> Result<Value, JoinError> {
    let needs_confirmation = freshness(context).await?;
    let confirmed = crate::lock_poison::lock(&context.new_computer_join)
        .confirmed
        .as_ref()
        .is_some_and(|yes| tokio::time::Instant::now() < yes.until);
    plain["new_needs_confirm"] = json!(needs_confirmation && !confirmed);
    if let Some(saved) = saved(context, None).await? {
        plain["waits_until_ms"] = json!(saved.waits.then_some(saved.effective_ms));
        plain["accepted"] = json!(saved.accepted);
        plain["works_with"] = json!(saved
            .rows
            .iter()
            .filter(|row| saved.phone != Some(row.device))
            .map(|row| {
                let connected = saved.accepted
                    && row.state == fed_store::store::ApprovalState::Granted
                    && context
                        .new_computer_connection
                        .as_ref()
                        .is_some_and(|connected| connected(row.device));
                works_with_row(&row.name, row.device, connected)
            })
            .collect::<Vec<_>>());
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_question_before_showing_the_code_names_the_adders_place() {
        super::confirmation::test_support::assert_enrollment_matches(
            &super::start_question(),
            subc_client_rs::OperatorQuestion::place_adder,
        );
    }

    #[tokio::test]
    async fn the_code_question_only_sends_placement_metadata_to_a_capable_service() {
        use crate::subc::scripted_daemon::{register_module, reply};
        use serde_json::{json, Value};
        use std::{
            sync::{Arc, OnceLock},
            time::Duration,
        };
        use subc_client_rs::{
            BindDecision, HandlerOutcome, ModuleHandle, ModuleHandler, RequestCtx, RouteBindRequest,
        };
        use subc_protocol::{
            approver::LIST_PLACE_ADDER_V1, session::OPERATOR_CONFIRM_WORDS_CAPABILITY, FrameType,
            Principal,
        };
        use subc_transport::{read_frame, write_frame};
        use tokio::time::timeout;

        #[derive(Default, Clone)]
        struct Handler(Arc<OnceLock<ModuleHandle>>);
        #[async_trait::async_trait]
        impl ModuleHandler for Handler {
            async fn on_bind(&self, _: &RouteBindRequest) -> BindDecision {
                BindDecision::accept()
            }
            async fn handle(&self, ctx: RequestCtx, _: Vec<u8>) -> HandlerOutcome {
                self.0
                    .get()
                    .unwrap()
                    .ask_operator(super::start_question().enrollment(), &ctx.route_handle())
                    .await
                    .unwrap();
                HandlerOutcome::Response(b"{}".to_vec())
            }
        }

        let dir = std::env::temp_dir().join(format!("adder-question-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        for supported in [false, true] {
            let handler = Handler::default();
            let mut capabilities = vec![OPERATOR_CONFIRM_WORDS_CAPABILITY];
            if supported {
                capabilities.push(LIST_PLACE_ADDER_V1);
            }
            let (handle, serve, mut stream) =
                register_module(&dir, handler.clone(), &["operator.confirm"], &capabilities).await;
            assert_eq!(handle.supports_approver_list_place_adder(), supported);
            assert!(handler.0.set(handle).is_ok());
            let task = tokio::spawn(serve);
            timeout(Duration::from_secs(30), async {
                let bind = json!({
                    "op": "route.bind", "route_channel": 4, "epoch": 2,
                    "target": {"kind": "management_surface", "module_id": "callosum"},
                    "identity": subc_client_rs::test_support::BindIdentity::new("test", "test"),
                    "principal": Principal::Direct,
                });
                write_frame(&mut stream, &reply(FrameType::Request, 0, 0, 1, serde_json::to_vec(&bind).unwrap())).await.unwrap();
                assert_eq!(read_frame(&mut stream).await.unwrap().unwrap().header.ty, FrameType::Response);
                write_frame(&mut stream, &reply(FrameType::Request, 4, 2, 2, b"{}".to_vec())).await.unwrap();
                let question = read_frame(&mut stream).await.unwrap().unwrap();
                assert_eq!((question.header.ty, question.header.channel), (FrameType::Request, 0));
                let mut expected = json!({
                    "op": "operator.confirm", "kind": "enrollment", "route_channel": 4, "route_epoch": 2,
                    "summary": "Show the code for adding this computer to an account?",
                    "words": super::start_question().words().unwrap(),
                });
                if supported {
                    expected["approver_list"] = json!("place_adder");
                }
                assert_eq!(serde_json::from_slice::<Value>(&question.body).unwrap(), expected);
                let yes = json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer", "interactive":true});
                write_frame(&mut stream, &reply(FrameType::Response, 0, 0, question.header.corr, serde_json::to_vec(&yes).unwrap())).await.unwrap();
                assert_eq!(read_frame(&mut stream).await.unwrap().unwrap().header.ty, FrameType::Response);
            }).await.unwrap();
            task.abort();
            let _ = task.await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_yes_lasts_from_code_to_code_but_never_longer_than_an_hour() {
        use super::*;

        let start = tokio::time::Instant::now();
        let mut yes = Confirmed {
            until: start + NEXT_CODE,
            at_most: start + CONFIRMED_FOR,
            member: None,
        };
        yes.follows(start + CODE_LIFETIME);
        let state = State {
            confirmed: Some(yes),
            ..State::default()
        };
        let other = Some(Membership {
            account: "01J00000000000000000000001".into(),
            enrollment_id: "01J00000000000000000000002".into(),
        });
        assert!(state.confirmed(&None));
        assert!(!state.confirmed(&other));
        tokio::time::advance(CODE_LIFETIME + NEXT_CODE - Duration::from_secs(1)).await;
        assert!(state.confirmed(&None));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!state.confirmed(&None));

        let mut yes = state.confirmed.unwrap();
        yes.follows(start + CONFIRMED_FOR);
        assert_eq!(yes.until, start + CONFIRMED_FOR);
    }

    #[test]
    fn new_computer_join_requires_confirmation_unless_known_fresh() {
        use super::needs_confirmation;

        assert!(!needs_confirmation(false, false, Some(false)));
        assert!(needs_confirmation(true, false, Some(false)));
        assert!(needs_confirmation(false, true, Some(false)));
        assert!(needs_confirmation(false, false, Some(true)));
        assert!(needs_confirmation(false, false, None));
    }
}
