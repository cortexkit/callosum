//! A phone can review and directly remove a computer selected from its account registry.

use std::{fmt, sync::Arc, time::Duration};

use fed_core::{
    rdv::{
        approval_wire::fingerprint_code,
        device_approval::{self as wire, DeviceId, RemovalAction, RemovalKind},
        message::RegistryRow,
    },
    time::SleepClock,
};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    http::{Route, SignedFailure},
    removal::{is_stored, single_header, ReviewedChallenge},
    sign_with_approval_key, ApprovalClient, ApprovalError, ApprovalKey, LastApproverWarning,
    PhoneRegistration, Proof, RemovalChallenge, RemovalView, Transcript,
};

const CHALLENGE_PATH: &str = "/v1/device/removals/other/challenge";
const MAX_RENDEZVOUS_ENTRIES: usize = 50;
const RETRY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// A selected computer's Connected Devices entry, bound to the account that listed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherRemovalTarget {
    account: String,
    device_id: String,
    ed25519_pubkey_hex: String,
    platform: String,
    fingerprint: String,
}

impl OtherRemovalTarget {
    /// Use the account and row from the app's current account registry. The server still
    /// decides whether the phone may remove this entry.
    pub fn from_registry(account: &str, row: &RegistryRow) -> Result<Self, ApprovalError> {
        account
            .parse::<wire::Ulid>()
            .map_err(|_| ApprovalError::InvalidRemovalTarget)?;
        if matches!(row.platform.as_str(), "ios" | "android") {
            return Err(ApprovalError::UnsupportedRemovalTarget);
        }
        let (fingerprint, _) = fingerprint_code(
            "rendezvous",
            &row.x25519_pubkey_hex,
            &row.ed25519_pubkey_hex,
            Some(&row.x25519_pubkey_hex),
        )
        .map_err(|_| ApprovalError::InvalidRemovalTarget)?;
        Ok(Self {
            account: account.into(),
            device_id: row.x25519_pubkey_hex.clone(),
            ed25519_pubkey_hex: row.ed25519_pubkey_hex.clone(),
            platform: row.platform.clone(),
            fingerprint,
        })
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    /// The entry's X25519 public key, in canonical lowercase hex.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn ed25519_pubkey_hex(&self) -> &str {
        &self.ed25519_pubkey_hex
    }

    pub fn platform(&self) -> &str {
        &self.platform
    }
}

/// How much of the selected computer this action takes off the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalScope {
    /// The selected rendezvous entry and any linked rendezvous entries, without a machine entry.
    Entry,
    /// The selected rendezvous entry, its machine entry, and any linked rendezvous entries.
    /// This does not describe backup access or other credentials.
    Account,
}

/// Which roster issued an entry's device identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalRoster {
    Rendezvous,
    Machine,
}

/// An entry included in the decision, in one of the two device rosters.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalEntry {
    roster: RemovalRoster,
    device_id: String,
}

impl RemovalEntry {
    pub fn roster(&self) -> RemovalRoster {
        self.roster
    }

    /// The X25519 public key for a Connected Devices entry, or a machine key ULID.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
}

/// The service's preview for one removal. Review it before consuming it with
/// [`ApprovalClient::confirm_other_removal`]. It cannot be reused or constructed by the app.
#[must_use]
pub struct PreparedOtherRemoval {
    checked: ReviewedChallenge,
    token_binding: [u8; 32],
    registration: PhoneRegistration,
    target: OtherRemovalTarget,
    scope: RemovalScope,
    entries: Vec<RemovalEntry>,
}

impl PreparedOtherRemoval {
    pub fn target(&self) -> &OtherRemovalTarget {
        &self.target
    }

    pub fn scope(&self) -> RemovalScope {
        self.scope
    }

    /// The selected Connected Devices entry comes first, followed by the machine entry for
    /// account scope, then any additional rendezvous entries in device ID order.
    pub fn entries(&self) -> &[RemovalEntry] {
        &self.entries
    }

    pub fn last_approver_warning(&self) -> LastApproverWarning {
        self.checked.warning
    }

    /// The time on the service's clock, in Unix milliseconds.
    pub fn expires_at_ms(&self) -> u64 {
        self.checked.expires_at_ms
    }
}

/// The confirmed result. `retiring` is a final decision, even while cleanup continues.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherRemovalResult {
    pub removal: RemovalView,
    pub scope: RemovalScope,
    pub entries: Vec<RemovalEntry>,
}

/// How the signed removal ended.
#[must_use]
#[derive(Debug)]
pub enum OtherRemoval {
    Removed(Box<OtherRemovalResult>),
    /// No reply settled whether the signed request counted. Refresh the device list before
    /// deciding what to do next; one missing entry does not prove all reviewed entries are gone.
    Unconfirmed {
        cause: ApprovalError,
        /// When present, the app may explicitly retry the same decision without signing again.
        retry: Option<OtherRemovalRetry>,
    },
}

/// An in-memory signed decision for [`ApprovalClient::retry_other_removal`]. Only the original
/// client can use it. It expires no later than 24 hours after signing and must not be persisted.
#[must_use]
pub struct OtherRemovalRetry(Box<RetryDecision>);

impl fmt::Debug for OtherRemovalRetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtherRemovalRetry(..)")
    }
}

struct RetryDecision {
    client: Arc<()>,
    clock: Arc<dyn SleepClock>,
    registration: PhoneRegistration,
    signing_started: Duration,
    body: Vec<u8>,
    challenge: RemovalChallenge,
    platform: String,
    scope: RemovalScope,
    entries: Vec<RemovalEntry>,
}

impl OtherRemovalRetry {
    fn within_window(&self) -> bool {
        self.0
            .clock
            .now()
            .checked_sub(self.0.signing_started)
            .is_some_and(|age| age < RETRY_WINDOW)
    }

    fn unconfirmed(self, cause: ApprovalError) -> OtherRemoval {
        OtherRemoval::Unconfirmed {
            cause,
            retry: self.within_window().then_some(self),
        }
    }
}

impl RetryDecision {
    fn read(&self, result: OtherRemovalResult) -> Result<OtherRemoval, ApprovalError> {
        if is_stored(&result.removal, &self.challenge)
            && result.removal.platform == self.platform
            && result.scope == self.scope
            && result.entries == self.entries
        {
            Ok(OtherRemoval::Removed(Box::new(result)))
        } else {
            Err(ApprovalError::InvalidReply)
        }
    }
}

impl ApprovalClient {
    /// Fetch the exact target set and warning to review. This creates no removal and does not
    /// ask the signer. `device_token` and `registration` belong to this phone and the target's
    /// account.
    pub async fn prepare_other_removal(
        &self,
        device_token: &str,
        registration: &PhoneRegistration,
        target: OtherRemovalTarget,
    ) -> Result<PreparedOtherRemoval, ApprovalError> {
        let account = self.account(device_token)?;
        let own_device = self.device.to_hex();
        if target.account != account
            || registration.account != account
            || registration.device_id != own_device
        {
            return Err(ApprovalError::AccountMismatch);
        }
        if target.device_id == own_device {
            return Err(ApprovalError::RemovalIsSelf);
        }
        registration
            .validate()
            .map_err(|_| ApprovalError::InvalidRegistration)?;
        #[derive(Serialize)]
        struct Start<'a> {
            target_device_id: &'a str,
        }
        let reply = self
            .http
            .post(
                Route::OtherRemovalChallenge,
                device_token,
                CHALLENGE_PATH,
                &Start {
                    target_device_id: &target.device_id,
                },
            )
            .await?;
        let line = check_other_challenge(&reply.value, registration, &target)?;
        let (scope, entries) = entries_from_headers(&reply.removal_headers, &target, &own_device)?;
        let warning = LastApproverWarning::read(&reply.removal_headers)?;
        let checked = ReviewedChallenge::new(self, reply.value, line, warning, reply.date_ms)?;
        Ok(PreparedOtherRemoval {
            checked,
            token_binding: token_binding(device_token),
            registration: registration.clone(),
            target,
            scope,
            entries,
        })
    }

    /// Sign a reviewed removal once, with the same client, token and registration as prepare.
    /// A refusal `removal_changed` means the target set or last-approver status changed. Prepare
    /// a new challenge and show it to the person again before asking for another signature.
    /// If this future is dropped after signing, the removal may have counted.
    pub async fn confirm_other_removal(
        &self,
        device_token: &str,
        approval: ApprovalKey<'_>,
        prepared: PreparedOtherRemoval,
    ) -> Result<OtherRemoval, ApprovalError> {
        prepared.checked.check_client(self)?;
        if prepared.token_binding != token_binding(device_token) {
            return Err(ApprovalError::WrongCredential);
        }
        if approval.registration != &prepared.registration {
            return Err(ApprovalError::PreparedRemovalMismatch);
        }
        let public_key = approval
            .registration
            .validate()
            .map_err(|_| ApprovalError::InvalidRegistration)?;
        let checked = prepared.checked;
        // The hardware may sign before its hook returns. Start the sleep-counting clock
        // before asking so the replay window cannot outlast the signature's maximum age.
        let signing_started = self.clock.now();
        let signature = checked
            .patience
            .ask(sign_with_approval_key(
                approval.signer,
                &public_key,
                &checked.line,
            ))
            .await
            .ok_or(ApprovalError::TooLate)??;
        let body = serde_json::to_vec(&Proof {
            challenge_id: &checked.challenge.challenge_id,
            signature,
        })
        .map_err(|_| ApprovalError::Transport)?;
        let retry = OtherRemovalRetry(Box::new(RetryDecision {
            client: Arc::clone(&self.removal_client),
            clock: Arc::clone(&self.clock),
            registration: prepared.registration,
            signing_started,
            body,
            challenge: checked.challenge,
            platform: prepared.target.platform,
            scope: prepared.scope,
            entries: prepared.entries,
        }));
        match self
            .http
            .post_other_removal(
                device_token,
                &retry.0.body,
                || retry.within_window(),
                |result| retry.0.read(result),
            )
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(SignedFailure::NotCounted(error)) => Err(error),
            Err(SignedFailure::MayHaveCounted(cause)) => Ok(retry.unconfirmed(cause)),
        }
    }

    /// On explicit app request, send the original signed decision once, without starting a
    /// challenge or asking a signer. A renewed token for the same account and phone can be used.
    /// A refusal or unusable reply cannot prove that the original decision didn't count.
    /// If this future is dropped, the handle is lost and the removal may still have counted.
    pub async fn retry_other_removal(
        &self,
        device_token: &str,
        registration: &PhoneRegistration,
        retry: OtherRemovalRetry,
    ) -> OtherRemoval {
        if !Arc::ptr_eq(&retry.0.client, &self.removal_client)
            || registration != &retry.0.registration
        {
            return retry.unconfirmed(ApprovalError::OtherRemovalRetryMismatch);
        }
        // Token claims are only a local identity check. The service authenticates the
        // bearer and checks the approval generation bound to the signed challenge.
        match self.account(device_token) {
            Ok(account) if account == registration.account => {}
            Ok(_) => return retry.unconfirmed(ApprovalError::AccountMismatch),
            Err(cause) => return retry.unconfirmed(cause),
        }
        if !retry.within_window() {
            return OtherRemoval::Unconfirmed {
                cause: ApprovalError::OtherRemovalRetryExpired,
                retry: None,
            };
        }
        match self
            .http
            .retry_other_removal(device_token, &retry.0.body)
            .await
            .and_then(|result| retry.0.read(result))
        {
            Ok(outcome) => outcome,
            Err(cause) => retry.unconfirmed(cause),
        }
    }
}

fn token_binding(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn check_other_challenge(
    challenge: &RemovalChallenge,
    registration: &PhoneRegistration,
    target: &OtherRemovalTarget,
) -> Result<Transcript, ApprovalError> {
    if challenge.account != target.account
        || challenge.action != "authorize"
        || challenge.kind != "revoke"
        || challenge.removal_version != "1"
        || challenge.target_roster != "rendezvous"
        || challenge.target_device_id != target.device_id
        || challenge.x25519_pubkey_hex.as_deref() != Some(&target.device_id)
        || challenge.ed25519_pubkey_hex != target.ed25519_pubkey_hex
        || challenge.target_approval_fingerprint != target.fingerprint
        || challenge.actor_roster != "rendezvous"
        || challenge.actor_device_id != registration.device_id
        || challenge.actor_approval_generation != registration.approval_generation
        || challenge.actor_key_id != registration.phone_key_id
        || challenge.lifecycle_generation != registration.lifecycle_generation
    {
        return Err(ApprovalError::ChallengeMismatch);
    }

    // The challenge allocates the removal ID. There is no existing card to build from.
    let build = || -> Result<_, wire::Error> {
        wire::Removal {
            account: challenge.account.parse()?,
            lifecycle_generation: challenge.lifecycle_generation.parse()?,
            removal_id: challenge.removal_id.parse()?,
            removal_version: challenge.removal_version.parse()?,
            kind: RemovalKind::Revoke,
            target: DeviceId::Rendezvous(challenge.target_device_id.parse()?),
            target_approval_generation: challenge.target_approval_generation.parse()?,
            target_approval_fingerprint: challenge.target_approval_fingerprint.parse()?,
            actor: challenge.actor_device_id.parse()?,
            actor_approval_generation: challenge.actor_approval_generation.parse()?,
            actor_key_id: challenge.actor_key_id.parse()?,
            challenge: wire::Challenge {
                id: challenge.challenge_id.parse()?,
                nonce: challenge.nonce.parse()?,
                expires_at_ms: challenge.expires_at_ms.parse()?,
            },
        }
        .build(RemovalAction::Authorize)
    };
    let line = build().map_err(|_| ApprovalError::ChallengeMismatch)?;
    if line.as_str() != challenge.transcript {
        return Err(ApprovalError::ChallengeMismatch);
    }
    Ok(line)
}

fn entries_from_headers(
    headers: &HeaderMap,
    target: &OtherRemovalTarget,
    actor_device_id: &str,
) -> Result<(RemovalScope, Vec<RemovalEntry>), ApprovalError> {
    let invalid = ApprovalError::InvalidReply;
    let scope = match single_header(headers, "ck-removal-scope")? {
        Some("entry") => RemovalScope::Entry,
        Some("account") => RemovalScope::Account,
        _ => return Err(invalid),
    };
    let mut listed = single_header(headers, "ck-removal-entries")?
        .ok_or(ApprovalError::InvalidReply)?
        .split(',')
        .map(|entry| entry.trim_matches([' ', '\t']));
    let Some(("rendezvous", id)) = listed.next().and_then(|entry| entry.split_once(':')) else {
        return Err(invalid);
    };
    if id != target.device_id {
        return Err(invalid);
    }
    let mut entries = vec![RemovalEntry {
        roster: RemovalRoster::Rendezvous,
        device_id: id.into(),
    }];
    if scope == RemovalScope::Account {
        let Some(("machine", id)) = listed.next().and_then(|entry| entry.split_once(':')) else {
            return Err(invalid);
        };
        id.parse::<wire::Ulid>()
            .map_err(|_| ApprovalError::InvalidReply)?;
        entries.push(RemovalEntry {
            roster: RemovalRoster::Machine,
            device_id: id.into(),
        });
    }
    // The target stays first even if a linked entry's ID sorts before it. Only the linked
    // entries are sorted, so check separately that none repeats the target or names the actor.
    let mut previous = None;
    for (index, entry) in listed.enumerate() {
        let Some(("rendezvous", id)) = entry.split_once(':') else {
            return Err(invalid);
        };
        if index >= MAX_RENDEZVOUS_ENTRIES - 1
            || id == target.device_id
            || id == actor_device_id
            || previous.is_some_and(|earlier| id <= earlier)
        {
            return Err(invalid);
        }
        id.parse::<wire::X25519PublicKey>()
            .map_err(|_| ApprovalError::InvalidReply)?;
        entries.push(RemovalEntry {
            roster: RemovalRoster::Rendezvous,
            device_id: id.into(),
        });
        previous = Some(id);
    }
    Ok((scope, entries))
}
