//! Background proof that this computer's vault key and its device entry belong together.

use std::{future::Future, sync::Arc, time::Duration};

use cortexkit_fed_client::approvals::removal_other::{
    computer_link::{Challenge, Roster},
    Failure, RemovalClient,
};
use fed_core::rdv::device_approval::Ulid;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

use crate::{
    blocking::run_blocking, runtime::Shared, secret_source::SecretSource, subc::LocalManagementCall,
};

pub const AUDIENCE: &str = "cortexkit-computer-link";
const DOMAIN: &str = "ck-computer-link-v1";
const HOUR: Duration = Duration::from_secs(3_600);
const DAY: Duration = Duration::from_secs(86_400);
const MIN_RETRY: Duration = Duration::from_secs(5);
const VAULT_DEADLINE: Duration = Duration::from_secs(30);

pub fn spawn(
    shared: Arc<Shared>,
    secrets: Arc<SecretSource>,
    client: RemovalClient,
) -> JoinHandle<()> {
    // Take the subscriptions before spawning so a join at startup is not lost.
    let joins = secrets.approval_account_changes();
    let control = secrets.computer_link_control();
    tokio::spawn(run(shared, secrets, client, joins, control))
}

async fn run(
    shared: Arc<Shared>,
    secrets: Arc<SecretSource>,
    client: RemovalClient,
    mut joins: watch::Receiver<Option<String>>,
    mut control: watch::Receiver<Option<bool>>,
) {
    let device = secrets.keypair();
    let Ok(signer) = device.require_cloud_signing_key() else {
        return;
    };
    let device_id = device.public().to_hex();
    let shutdown = &shared.shutdown;
    let mut enrollments = secrets.enrollment_changes();
    let mut pairing = shared.store.management_signals.subscribe_pairing();

    // A saved credential alone does not confirm sign-in at startup. A new join
    // just collected a credential, so it need not wait for the control snapshot.
    tokio::select! {
        biased;
        () = shutdown.cancelled() => return,
        _ = joins.changed() => {},
        _ = control.wait_for(Option::is_some) => {},
    }

    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let look = || async {
            if shared.roster.held_for_copy() {
                return Err("held_for_copy");
            }
            let secrets = Arc::clone(&secrets);
            match run_blocking("computer link account", move || {
                secrets.computer_link_account()
            })
            .await
            {
                Ok(Ok(Some(account))) => Ok(account),
                Ok(Ok(None)) => Err("not_signed_in"),
                Ok(Err(_)) | Err(_) => Err("sign_in_unreadable"),
            }
        };
        let (account, lifetime) = tokio::select! {
            () = shutdown.cancelled() => return,
            account = signed_in(look, &mut enrollments, &mut pairing) => account,
        };
        let current = || {
            !shutdown.is_cancelled()
                && !shared.roster.held_for_copy()
                && Arc::ptr_eq(&shared.keypair, &device)
                && secrets.computer_link_account_is_current(&account)
                && !lifetime.is_cancelled()
        };
        let pass = Pass {
            account: &account,
            device_id: &device_id,
            current,
            sign: |line: &str| hex::encode(signer.sign(line.as_bytes())),
        };
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            () = lifetime.cancelled() => {},
            () = run_session(
                || pass.attempt(&*shared.dispatch, &client),
                || Duration::from_secs(rand::random_range(0..=HOUR.as_secs())),
                &mut control,
            ) => {
                // A concurrent credential write can make the account check fail
                // without publishing an enrollment change.
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = lifetime.cancelled() => {},
                    _ = enrollments.changed() => {},
                    () = tokio::time::sleep(MIN_RETRY) => {},
                }
            },
        }
    }
}

/// Wait until this computer can speak for its account.
///
/// Looks again after a while even if nothing changed: a finished join deletes its saved
/// request only after it announced the new sign-in, and a failed read announces nothing.
async fn signed_in<T, E, P, F: Future<Output = Result<T, &'static str>>>(
    look: impl Fn() -> F,
    enrollments: &mut watch::Receiver<E>,
    pairing: &mut watch::Receiver<P>,
) -> T {
    let mut delay = MIN_RETRY;
    let mut last = None;
    loop {
        enrollments.borrow_and_update();
        pairing.borrow_and_update();
        let reason = match look().await {
            Ok(account) => return account,
            Err(reason) => reason,
        };
        if last.replace(reason) != Some(reason) {
            tracing::info!(target: "computer-link", reason, "waiting to link this computer's two entries in the account");
        }
        tokio::select! {
            _ = enrollments.changed() => delay = MIN_RETRY,
            _ = pairing.changed() => delay = MIN_RETRY,
            () = tokio::time::sleep(delay) => delay = (delay * 2).min(HOUR),
        }
    }
}

struct Pass<'a, C, S> {
    account: &'a str,
    device_id: &'a str,
    current: C,
    sign: S,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Fenced,
    AlreadyLinked,
    Linked,
    Mismatch,
    InvalidReply,
    VaultNotFound,
    Terminal,
    Offline,
    FormerHalfInUse,
    RemovalPending,
    DevicePending,
    ChallengeExpired,
    Unavailable(Duration),
}

impl Outcome {
    /// One word for the log, which a problem report publishes.
    fn name(&self) -> &'static str {
        match self {
            Self::Fenced => "fenced",
            Self::AlreadyLinked => "already_linked",
            Self::Linked => "linked",
            Self::Mismatch => "mismatch",
            Self::InvalidReply => "invalid_reply",
            Self::VaultNotFound => "vault_not_found",
            Self::Terminal => "refused",
            Self::Offline => "offline",
            Self::FormerHalfInUse => "former_half_in_use",
            Self::RemovalPending => "removal_pending",
            Self::DevicePending => "device_pending",
            Self::ChallengeExpired => "challenge_expired",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

#[derive(Deserialize)]
struct Token {
    jwt: String,
    account: String,
    audience: String,
}

async fn token(vault: &dyn LocalManagementCall, account: &str) -> Result<String, Outcome> {
    let request = json!({"method":"credential.account_token", "params":{"audience":AUDIENCE}});
    let bytes = vault
        .call_management_on_new_route(
            "claustrum",
            request.to_string().into_bytes(),
            VAULT_DEADLINE,
        )
        .await
        .map_err(|error| vault_refusal(error.code.as_deref()))?;
    let result: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Outcome::InvalidReply)?;
    let result = result.get("result").ok_or(Outcome::InvalidReply)?;
    if let Some(error) = result.get("error") {
        return Err(vault_refusal(
            error.get("code").and_then(serde_json::Value::as_str),
        ));
    }
    let token: Token = serde_json::from_value(result.clone()).map_err(|_| Outcome::InvalidReply)?;
    if token.account != account {
        return Err(Outcome::Mismatch);
    }
    if token.audience != AUDIENCE || token.jwt.is_empty() {
        return Err(Outcome::InvalidReply);
    }
    Ok(token.jwt)
}

fn vault_refusal(code: Option<&str>) -> Outcome {
    match code {
        Some("not_found" | "unknown_method") => Outcome::VaultNotFound,
        Some(
            "machine_revoked" | "machine_not_found" | "account_not_active" | "account_deleted"
            | "invalid_request" | "signature_invalid",
        ) => Outcome::Terminal,
        _ => Outcome::Offline,
    }
}

fn checked_line(
    account: &str,
    device_id: &str,
    reply: &Challenge,
) -> Result<Option<String>, Outcome> {
    if reply.account_id != account || reply.device_id != device_id {
        return Err(Outcome::Mismatch);
    }
    if reply.linked {
        return Ok(None);
    }
    if account.parse::<Ulid>().is_err()
        || reply.key_id.parse::<Ulid>().is_err()
        || !(1..=1_024).contains(&reply.challenge.len())
        || !reply.challenge.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(Outcome::InvalidReply);
    }
    let digest = hex::encode(Sha256::digest(reply.challenge.as_bytes()));
    Ok(Some(format!(
        "{DOMAIN}|{account}|{}|{device_id}|{digest}",
        reply.key_id
    )))
}

impl<C: Fn() -> bool, S: Fn(&str) -> String> Pass<'_, C, S> {
    async fn attempt(
        &self,
        vault: &dyn LocalManagementCall,
        client: &RemovalClient,
    ) -> Result<Outcome, Outcome> {
        self.fence()?;
        let token = token(vault, self.account).await?;
        self.fence()?;
        let challenge = client
            .computer_link_challenge(&token, self.device_id)
            .await
            .map_err(service_refusal)?;
        let Some(line) = checked_line(self.account, self.device_id, &challenge)? else {
            return Ok(Outcome::AlreadyLinked);
        };
        self.fence()?;
        let signature = (self.sign)(&line);
        self.fence()?;
        let receipt = client
            .computer_link(&token, &challenge.challenge, &signature)
            .await
            .map_err(service_refusal)?;
        if receipt.linked.device_id != self.device_id {
            return Err(Outcome::Mismatch);
        }
        if receipt.linked.roster != Roster::Rendezvous || receipt.separated.len() > 2 {
            return Err(Outcome::InvalidReply);
        }
        Ok(Outcome::Linked)
    }

    fn fence(&self) -> Result<(), Outcome> {
        if (self.current)() {
            Ok(())
        } else {
            Err(Outcome::Fenced)
        }
    }
}

fn service_refusal(failure: Failure) -> Outcome {
    match failure {
        Failure::Refused(refusal) => match refusal.code {
            "former_half_in_use" => Outcome::FormerHalfInUse,
            "removal_pending" => Outcome::RemovalPending,
            "device_pending" => Outcome::DevicePending,
            "challenge_expired" => Outcome::ChallengeExpired,
            "account_check_unavailable" | "rate_limited" => Outcome::Unavailable(
                Duration::from_secs(refusal.retry_after_s.unwrap_or_default())
                    .clamp(MIN_RETRY, HOUR),
            ),
            "link_target_not_found"
            | "machine_revoked"
            | "account_not_active"
            | "account_deleted"
            | "signature_invalid"
            | "invalid_request"
            | "auth_failed" => Outcome::Terminal,
            _ => Outcome::InvalidReply,
        },
        Failure::Transport | Failure::NotSent => Outcome::Offline,
        Failure::UpdateRequired | Failure::AccountDeleted => Outcome::Terminal,
        _ => Outcome::InvalidReply,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Schedule {
    After(Duration),
    Approval,
    End,
}

#[derive(Default)]
struct Retry {
    offline: u32,
    retried_challenge: bool,
}

impl Retry {
    fn schedule(&mut self, outcome: Outcome, spread: impl FnOnce() -> Duration) -> Schedule {
        use Schedule::{After, Approval, End};
        if outcome == Outcome::ChallengeExpired && !self.retried_challenge {
            self.retried_challenge = true;
            return After(Duration::ZERO);
        }
        self.retried_challenge = false;
        if matches!(
            outcome,
            // The vault answers this, too, for a moment after its start, before the
            // service vouches for our declared right.
            Outcome::VaultNotFound
                | Outcome::Offline
                | Outcome::ChallengeExpired
                | Outcome::InvalidReply
        ) {
            let delay = MIN_RETRY.saturating_mul(1 << self.offline).min(HOUR);
            self.offline = (self.offline + 1).min(10);
            return After(delay);
        }
        self.offline = 0;
        match outcome {
            // A new account key doesn't restart this task, so a refusal is asked about again the next day, too.
            Outcome::AlreadyLinked
            | Outcome::Linked
            | Outcome::FormerHalfInUse
            | Outcome::Terminal
            | Outcome::Mismatch => After(DAY + spread()),
            Outcome::RemovalPending => After(HOUR),
            Outcome::DevicePending => Approval,
            Outcome::Unavailable(delay) => After(delay),
            Outcome::Fenced => End,
            Outcome::VaultNotFound
            | Outcome::Offline
            | Outcome::ChallengeExpired
            | Outcome::InvalidReply => unreachable!(),
        }
    }
}

/// Returns when the account or this computer's part in it has changed.
async fn run_session<F: Future<Output = Result<Outcome, Outcome>>>(
    attempt: impl Fn() -> F,
    spread: impl Fn() -> Duration,
    control: &mut watch::Receiver<Option<bool>>,
) {
    let mut retry = Retry::default();
    let mut last = None;
    loop {
        // An approval delivered during the request also counts, but a snapshot
        // that already listed this device must not shorten every retry.
        control.borrow_and_update();
        let outcome = match attempt().await {
            Ok(outcome) | Err(outcome) => outcome,
        };
        match outcome {
            Outcome::Linked => {
                tracing::info!(target: "computer-link", "this computer's two entries in the account now belong together")
            }
            Outcome::Mismatch => {
                tracing::warn!(target: "computer-link", "computer link reply named a different account or device")
            }
            Outcome::Fenced => {}
            // Only a new outcome, so that a computer that stays offline doesn't fill the log.
            _ if last != Some(outcome.name()) => {
                tracing::info!(target: "computer-link", outcome = outcome.name(), "checked whether this computer's two entries in the account belong together")
            }
            _ => {}
        }
        last = Some(outcome.name());
        let schedule = retry.schedule(outcome, &spread);
        if schedule == Schedule::End {
            return;
        }
        wait(schedule, control).await;
    }
}

async fn wait(schedule: Schedule, control: &mut watch::Receiver<Option<bool>>) {
    match schedule {
        Schedule::After(delay) if !delay.is_zero() => tokio::time::sleep(delay).await,
        Schedule::Approval => {
            let now = Instant::now();
            tokio::select! {
                () = tokio::time::sleep_until(now + HOUR) => {},
                () = async {
                    while control.changed().await.is_ok() {
                        if *control.borrow_and_update() == Some(true) {
                            tokio::time::sleep_until(now + MIN_RETRY).await;
                            return;
                        }
                    }
                    std::future::pending::<()>().await;
                } => {},
            }
        }
        Schedule::End | Schedule::After(_) => {}
    }
}

#[cfg(test)]
#[path = "computer_link_tests.rs"]
mod tests;
