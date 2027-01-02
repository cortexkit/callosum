//! Resumable, locally confirmed removal of this computer from its account.

use super::*;
use crate::cli::{device_approval as removal, unpair};
use cortexkit_fed_client::{control::account_binding_for_pin, renewal::CheckedCredential};
use fed_base::pair_join::{LEAVE_FIELD, LEAVE_SIGN_IN_FIELD};
use fed_core::time::now_ms;
use fed_store::store::{removal_other::RemovalOtherSignIn, NewComputerJoinSaved};

pub const LEAVE: &str = "callosum.join_leave";

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub const RETRY: &str = "Run the same command again to continue.";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct Leave {
    device: String,
    sign_in: Option<String>,
    credential_id: Option<RemovalOtherSignIn>,
    account: String,
    binding: String,
    request: Option<String>,
    phase: Phase,
    confirmed: Option<Confirmation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Waiting,
    Member,
    Removed,
    Left,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct Confirmation {
    at_ms: u64,
    last_approver: bool,
}

struct Member {
    credential: CheckedCredential,
    credential_id: RemovalOtherSignIn,
    target: removal::ConfirmedTarget,
    binding: String,
}

struct Local {
    record: Option<Leave>,
    device: String,
    sign_in: Option<String>,
    member: Option<Member>,
    approval: Option<NewComputerJoinSaved>,
    result: Option<PairJoinResult>,
}

pub(crate) fn question(name: &str, main: bool, last_approver: bool) -> confirmation::Question {
    use cortexkit_causes::Value as Word;
    let name = fed_core::pairing::display_safe(name);
    let name = if name.is_empty() {
        "This computer"
    } else {
        &name
    };
    confirmation::fit_prompt(&[name], |names| {
        let main_text = if main {
            " It's the main computer of your others."
        } else {
            ""
        };
        let last_text = if last_approver {
            " Afterwards, no device can approve a new one."
        } else {
            ""
        };
        confirmation::Question::new(
            "leave_account_keeps_keys",
            format!("Take \"{}\" out of your account? Its pairings and shared sign-ins end. Saved keys stay on it.{main_text}{last_text}", names[0]),
            [
                ("target", Word::name(&names[0])),
                ("main", Word::choice(if main { "yes" } else { "no" })),
                ("last_approver", Word::choice(if last_approver { "yes" } else { "no" })),
            ],
        )
    })
}

pub async fn leave<F, Fut>(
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
    let result = match decode::<NoParams>(value.get("params").cloned().unwrap_or(Value::Null)) {
        Ok(_) => match context {
            Some(context) => run(&context, operator).await,
            None => Err(JoinStep::Leave.unavailable("Connected Devices is not ready")),
        },
        Err(error) => Err(error),
    };
    outcome(
        LEAVE,
        result.map_err(|error| match error {
            JoinError::Unavailable(step, message) => {
                JoinError::Unavailable(step, format!("{message} {RETRY}"))
            }
            JoinError::Service(step, message, detail) if detail["http_status"] != 429 => {
                JoinError::Service(step, format!("{message} {RETRY}"), detail)
            }
            other => other,
        }),
    )
}

async fn load(context: &Arc<Context>) -> Result<Local, JoinError> {
    let context = context.clone();
    blocking(LocalStore, "read account leave state", move || {
        let store = context.secrets.store();
        let member = if read_field::<String>(&context, "account_id")?.is_some() {
            let token = context
                .secrets
                .token()
                .map_err(|error| FormerAccount.unavailable(error))?;
            let (account_id, target) = removal::own_removal_target(&context, &token)
                .map_err(|error| FormerAccount.unavailable(error))?;
            let credential_id = crate::rdv_renew::decode_token_claims::<RemovalOtherSignIn>(&token)
                .map_err(|_| {
                    FormerAccount.unavailable("this computer's enrollment cannot be identified")
                })?;
            let pin = read_field::<AccountSigningKeyPin>(&context, "account_signing_key")?
                .ok_or_else(|| {
                    FormerAccount.unavailable("the account signing key is not available")
                })?;
            Some(Member {
                binding: account_binding_for_pin(&account_id, &pin),
                credential: CheckedCredential {
                    account_id,
                    device_token: token,
                    replaced_by: None,
                },
                credential_id,
                target,
            })
        } else {
            None
        };
        Ok(Local {
            record: read_field(&context, LEAVE_FIELD)?,
            device: context.secrets.keypair().public().to_hex(),
            sign_in: read_field(&context, LEAVE_SIGN_IN_FIELD)?,
            member,
            approval: store
                .new_computer_saved(None, now_ms())
                .map_err(|error| LocalStore.unavailable(error))?
                .filter(|approval| !approval.ended),
            result: context
                .secrets
                .read_pair_join_result()
                .map_err(|error| LocalStore.unavailable(error))?,
        })
    })
    .await
}

impl Local {
    fn select(&self, pending: Option<&PendingEnrollment>) -> Result<Leave, JoinError> {
        let approval = self.approval.as_ref();
        let active = self.member.as_ref();
        if let Some(record) = self.record.as_ref().filter(|r| r.device == self.device) {
            let same_member = active.is_some_and(|m| m.matches(record));
            let mut record = record.clone();
            // Collection of this particular pending enrollment installs a new sign-in.
            // The saved result of this join, not just the account, lets the person's yes
            // carry over.
            if let Some(member) = active.filter(|m| {
                record.phase == Phase::Waiting
                    && m.credential.account_id == record.account
                    && m.binding == record.binding
                    && self.result.as_ref().is_some_and(|r| {
                        r.state == PairJoinState::Active
                            && r.account == record.account
                            && Some(r.enrollment_id.as_str()) == record.request.as_deref()
                    })
            }) {
                record.sign_in = self.sign_in.clone();
                record.credential_id = Some(member.credential_id.clone());
                record.phase = Phase::Member;
                return Ok(record);
            }
            let no_later_join = active.is_none()
                && pending.is_none_or(|p| record.matches_pending(p))
                && approval.is_none_or(|a| record.request.as_deref() == Some(a.request.as_str()));
            if record.sign_in == self.sign_in && (same_member || no_later_join) {
                return Ok(record);
            }
        }

        let (account, binding, request, phase) = if let Some(member) = active {
            let account = &member.credential.account_id;
            let request = approval
                .filter(|a| account == &a.material.account && member.binding == approval_binding(a))
                .map(|a| a.request.clone());
            (
                account.clone(),
                member.binding.clone(),
                request,
                Phase::Member,
            )
        } else if let Some(approval) = approval.filter(|a| !a.material.connect_only) {
            let binding = approval_binding(approval);
            let request = Some(approval.request.clone());
            (
                approval.material.account.clone(),
                binding,
                request,
                Phase::Waiting,
            )
        } else {
            return Err(not_in_account());
        };
        let record = Leave {
            device: self.device.clone(),
            sign_in: self.sign_in.clone(),
            credential_id: active.map(|member| member.credential_id.clone()),
            account,
            binding,
            request,
            phase,
            confirmed: None,
        };
        if record.phase == Phase::Waiting && pending.is_some_and(|p| !record.matches_pending(p)) {
            return Err(not_in_account());
        }
        Ok(record)
    }
}

impl Member {
    fn matches(&self, record: &Leave) -> bool {
        self.credential.account_id == record.account
            && self.binding == record.binding
            && record.credential_id.as_ref() == Some(&self.credential_id)
    }
}

impl Leave {
    fn matches_pending(&self, pending: &PendingEnrollment) -> bool {
        self.request.as_deref() == Some(pending.enrollment.enrollment_id.as_str())
            && self.account == pending.enrollment.account
            && pending
                .add_computer_pin
                .as_ref()
                .is_some_and(|pin| self.binding == account_binding_for_pin(&self.account, pin))
    }
}

fn approval_binding(approval: &NewComputerJoinSaved) -> String {
    account_binding_for_pin(&approval.material.account, &approval.material.pin)
}

fn not_in_account() -> JoinError {
    refused(
        RefusalReason::NotInAccount,
        "This computer isn't in an account and has no approval to undo.",
    )
}

async fn save(context: &Arc<Context>, record: &Leave) -> Result<(), JoinError> {
    let (context, record) = (context.clone(), record.clone());
    blocking(LocalStore, "save account leave state", move || {
        write_field(&context, LEAVE_FIELD, Some(&record))
    })
    .await
}

/// A new join attempt supersedes the completed answer, even before it enrolls.
/// An unfinished leave still needs its checkpoint if nothing joins after it.
pub(super) async fn clear_receipt(context: &Arc<Context>) -> Result<(), JoinError> {
    let context = context.clone();
    blocking(LocalStore, "clear completed account leave", move || {
        if read_field::<Leave>(&context, LEAVE_FIELD)?.is_some_and(|r| r.phase == Phase::Left) {
            write_field::<Leave>(&context, LEAVE_FIELD, None)?;
        }
        Ok(())
    })
    .await
}

pub(super) async fn holds_pending(
    context: &Arc<Context>,
    pending: &PendingEnrollment,
) -> Result<bool, JoinError> {
    let (context, pending) = (context.clone(), pending.clone());
    blocking(
        LocalStore,
        "check whether leave owns the pending enrollment",
        move || {
            let Some(record) = read_field::<Leave>(&context, LEAVE_FIELD)? else {
                return Ok(false);
            };
            Ok(record.phase == Phase::Waiting
                && record.matches_pending(&pending)
                && record.device == context.secrets.keypair().public().to_hex()
                && record.sign_in == read_field(&context, LEAVE_SIGN_IN_FIELD)?)
        },
    )
    .await
}

async fn run<F, Fut>(context: &Arc<Context>, operator: F) -> Result<Value, JoinError>
where
    F: FnOnce(confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), OperatorConfirmError>>,
{
    let writer = context.writer.clone().lock_owned().await;
    let client = client(context);
    let pending = saved_request(context, &client).await?;
    let local = load(context).await?;
    let mut record = local.select(pending.as_ref())?;
    if record.phase == Phase::Left {
        return Ok(json!({"left": record.account}));
    }
    let writer = if record.confirmed.as_ref().is_some_and(|yes| {
        now_ms()
            .checked_sub(yes.at_ms)
            .is_some_and(|age| age < DAY_MS)
    }) {
        writer
    } else {
        let last_approver = preview(context, local.member.as_ref(), &record).await?;
        let main = main_computer(context).await?;
        let name = match local
            .approval
            .filter(|a| record.request.as_deref() == Some(&a.request))
        {
            Some(approval) if record.phase == Phase::Waiting => approval.material.name,
            _ => match name_in_account(context).await? {
                Some(name) => name,
                None => crate::cli::enrollment::enrollment_name(context, None)
                    .await
                    .map_err(|error| HostName.unavailable(error))?,
            },
        };
        // Do not block unrelated local work while the verification window is open.
        drop(writer);
        if !matches!(
            tokio::time::timeout(
                new_computer_join::CONFIRM_TIMEOUT,
                operator(question(&name, main, last_approver))
            )
            .await,
            Ok(Ok(()))
        ) {
            return Err(refused(
                RefusalReason::NotConfirmed,
                "Nobody confirmed taking this computer out of its account.",
            ));
        }
        let writer = context.writer.clone().lock_owned().await;
        let pending = saved_request(context, &client).await?;
        if load(context).await?.select(pending.as_ref())? != record
            || (!main && main_computer(context).await?)
        {
            return Err(refused(RefusalReason::NotConfirmed,
                "This computer's account or main-computer role changed. Run the command again to review it."));
        }
        record.confirmed = Some(Confirmation {
            at_ms: now_ms(),
            last_approver,
        });
        writer
    };
    // A caller can disconnect while a signed request is in flight. Keep the writer held
    // until the work it started stops, so another join can't replace the sign-in underneath it.
    let context = context.clone();
    tokio::spawn(async move {
        let _writer = writer;
        continue_leave(&context, record).await
    })
    .await
    .map_err(|_| JoinStep::Leave.unavailable("Account leave was interrupted."))?
}

async fn continue_leave(context: &Arc<Context>, mut record: Leave) -> Result<Value, JoinError> {
    save(context, &record).await?;
    if record.phase == Phase::Waiting {
        let client = client(context);
        end_exchange(context, &record).await?;
        if let Some(pending) = saved_request(context, &client).await? {
            if !record.matches_pending(&pending) {
                return Err(not_in_account());
            }
            settle_pending(context, &client, &pending).await?;
            record = load(context).await?.select(None)?;
        }
        if record.phase == Phase::Waiting {
            return finish(context, record).await;
        }
        // Store the new sign-in before asking the service to remove it.
        save(context, &record).await?;
    }
    if record.phase == Phase::Member {
        remove_member(context, &mut record).await?;
        record.phase = Phase::Removed;
        save(context, &record).await?;
    }
    end_exchange(context, &record).await?;
    sign_out(context, &record).await?;
    unpair_account(context, &record.binding).await?;
    finish(context, record).await
}

async fn finish(context: &Arc<Context>, mut record: Leave) -> Result<Value, JoinError> {
    record.phase = Phase::Left;
    record.confirmed = None;
    save(context, &record).await?;
    Ok(json!({"left": record.account}))
}

async fn end_exchange(context: &Arc<Context>, record: &Leave) -> Result<(), JoinError> {
    new_computer_join::stop_exchange(context, None);
    if let Some(request) = record.request.clone() {
        let store = context.secrets.store();
        blocking(LocalStore, "end approval for account leave", move || {
            store
                .new_computer_join_end(&request)
                .map(drop)
                .map_err(|error| LocalStore.unavailable(error))
        })
        .await?;
    }
    Ok(())
}

async fn settle_pending(
    context: &Arc<Context>,
    client: &EnrollmentClient,
    pending: &PendingEnrollment,
) -> Result<(), JoinError> {
    let id = &pending.enrollment.enrollment_id;
    match cancel(context, Some(id)).await {
        Ok(_) => return Ok(()),
        Err(JoinError::Refused(AlreadyActive, ..)) => {}
        Err(error) => return Err(error),
    }
    // The approval is already ended. Only this path may now collect it, and only so that
    // we can remove the account entry that could not be withdrawn.
    match client.poll(None, 0).await {
        Ok(Some(EnrollmentOutcome::Active { .. })) => Ok(()),
        Err(EnrollmentError::AccountKeyMismatch { .. }) => client
            .discard_ended_add(id)
            .await
            .map_err(|error| Enrollment.unavailable(error)),
        Err(EnrollmentError::Terminal { .. }) => Ok(()),
        Err(error) => Err(Enrollment.unavailable(error)),
        _ => Err(Enrollment.unavailable("The active enrollment could not be collected.")),
    }
}

/// The service's own answer, so that the log names it and `ck account` can say how long to wait.
fn not_left(error: removal::Failure) -> JoinError {
    let removal::Failure::Refusal {
        code,
        status,
        retry,
    } = &error
    else {
        return JoinStep::Leave.unavailable(error);
    };
    let retry_after_s = (*retry > 0).then_some(*retry);
    let message = match (status, retry_after_s) {
        (429, Some(seconds)) => format!(
            "There were too many tries. Try again in {} minutes.",
            seconds.div_ceil(60).max(2)
        ),
        _ => error.to_string(),
    };
    let detail = json!({
        "cloud_code": code, "http_status": status, "retry_after_s": retry_after_s,
    });
    JoinError::Service(JoinStep::Leave, message, detail)
}

/// The name that the person's other devices show. The host name can be another one.
async fn name_in_account(context: &Arc<Context>) -> Result<Option<String>, JoinError> {
    let context = context.clone();
    blocking(LocalStore, "read this computer's name", move || {
        let own = context.secrets.keypair().public();
        let name = context.secrets.store().rdv_own_account_display_name(own);
        let name = name.map_err(|error| LocalStore.unavailable(error))?;
        Ok(name.filter(|name| !name.is_empty()))
    })
    .await
}

async fn main_computer(context: &Arc<Context>) -> Result<bool, JoinError> {
    let path = context.store_path.clone();
    let own = context.secrets.keypair().public().fingerprint();
    blocking(
        LocalStore,
        "check this computer's main-computer role",
        move || {
            let hub = crate::store::hub_cli_chosen_fingerprint(&path)
                .map_err(|error| LocalStore.unavailable(error))?;
            Ok(hub.as_deref() == Some(own.as_str())
                && crate::store::hub_cli_has_paired_computer(&path)
                    .map_err(|error| LocalStore.unavailable(error))?)
        },
    )
    .await
}

async fn preview(
    context: &Arc<Context>,
    member: Option<&Member>,
    record: &Leave,
) -> Result<bool, JoinError> {
    let Some(member) = member.filter(|m| m.matches(record) && record.phase == Phase::Member) else {
        return Ok(false);
    };
    let (url, account, target) = (
        context.control_url.clone(),
        record.account.clone(),
        member.target.clone(),
    );
    blocking(JoinStep::Leave, "preview account leave", move || {
        let http = removal::Http::new(&url).map_err(|error| JoinStep::Leave.unavailable(error))?;
        match removal::check_self_challenge(&http, &account, &target) {
            Ok((_, _, warning)) => Ok(warning),
            Err(removal::Failure::SelfRemovalNotFound) => Ok(false),
            Err(error) => Err(not_left(error)),
        }
    })
    .await
}

async fn remove_member(context: &Arc<Context>, record: &mut Leave) -> Result<(), JoinError> {
    let Some(member) = load(context).await?.member else {
        // Renewal may already have signed us out after a lost removal reply.
        return Ok(());
    };
    if !member.matches(record) {
        return Err(not_in_account());
    }
    let (url, device, account) = (
        context.control_url.clone(),
        context.secrets.keypair(),
        record.account.clone(),
    );
    let last_approver = record
        .confirmed
        .as_ref()
        .is_some_and(|yes| yes.last_approver);
    let secrets = Arc::clone(&context.secrets);
    let result = blocking(
        JoinStep::Leave,
        "remove this computer for account leave",
        move || {
            let http =
                removal::Http::new(&url).map_err(|error| JoinStep::Leave.unavailable(error))?;
            Ok(removal::self_revoke(
                &http,
                &device,
                &account,
                &member.target,
                last_approver,
                || {
                    let bearer = &member.credential.device_token;
                    secrets
                        .note_own_removal(&account, bearer)
                        .map_err(|error| removal::Failure::Invalid(error.to_string()))
                },
            ))
        },
    )
    .await?;
    match result {
        Ok(Some(view))
            if removal::removed_this_computer(&view, &record.account, &record.device) =>
        {
            Ok(())
        }
        Err(removal::Failure::SelfRemovalNotFound) => Ok(()),
        Err(removal::Failure::ReviewRequired) => {
            record.confirmed = None;
            save(context, record).await?;
            Err(refused(RefusalReason::NotConfirmed,
                "This is the last device that can approve a new one. Run the command again to review that warning."))
        }
        Ok(_) => match context.credential_standing().await {
            CredentialStanding::Removed(credential)
                if credential.account_id == record.account && credential.replaced_by.is_none() =>
            {
                Ok(())
            }
            _ => Err(JoinStep::Leave.unavailable("The service has not confirmed the removal yet.")),
        },
        Err(error) => Err(not_left(error)),
    }
}

async fn sign_out(context: &Arc<Context>, record: &Leave) -> Result<(), JoinError> {
    if let Some(member) = load(context).await?.member {
        if !member.matches(record) {
            return Err(not_in_account());
        }
        context
            .sign_out(member.credential, SignedOut::DeviceRemoved)
            .await
            .map_err(|error| LocalStore.unavailable(error))?;
        if load(context).await?.member.is_some() {
            return Err(LocalStore.unavailable("This computer could not finish signing out."));
        }
    }
    Ok(())
}

async fn unpair_account(context: &Arc<Context>, binding: &str) -> Result<(), JoinError> {
    let store = context.secrets.store();
    let binding = binding.to_owned();
    let keys = blocking(LocalStore, "read account pairings to end", move || {
        store
            .account_roster_keys(&binding)
            .map_err(|error| LocalStore.unavailable(error))
    })
    .await?;
    for key in keys {
        let path = context.store_path.clone();
        let store = context.secrets.store();
        blocking(LocalStore, "unpair a device for account leave", move || {
            unpair::unpair_key_in(&path, Some(&store), key).map_err(|error| match error {
                unpair::UnpairError::Storage(message) => LocalStore.unavailable(message),
                unpair::UnpairError::UnknownPeer => {
                    LocalStore.unavailable("the account pairing changed")
                }
            })
        })
        .await?;
    }
    Ok(())
}
