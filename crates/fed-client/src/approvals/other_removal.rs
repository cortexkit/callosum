//! A phone can review and directly remove a computer selected from its account registry.

use std::{fmt, sync::Arc, time::Duration};

use fed_core::{
    rdv::{approval_wire::fingerprint_code, device_approval as wire, message::RegistryRow},
    time::SleepClock,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub use super::removal::{OtherRemovalResult, RemovalEntry, RemovalRoster, RemovalScope};
use super::{
    http::{Route, SignedFailure},
    removal::{entries_from_headers, ReviewedChallenge},
    sign_with_approval_key, ApprovalClient, ApprovalError, ApprovalKey, LastApproverWarning,
    PhoneRegistration, Proof, RemovalChallenge, Transcript,
};

pub(super) const CHALLENGE_PATH: &str = "/v1/device/removals/other/challenge";
const RETRY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// A selected computer's Connected Devices entry, bound to the account that listed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherRemovalTarget {
    account: String,
    device_id: String,
    ed25519_pubkey_hex: String,
    platform: String,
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
        fingerprint_code(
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
        if result.removal.platform == self.platform
            && result.matches_review(
                &self.challenge,
                self.scope,
                self.entries
                    .iter()
                    .map(|entry| (entry.roster(), entry.device_id())),
            )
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
        let (scope, entries) = entries_from_headers(
            &reply.removal_headers,
            &target.device_id,
            &own_device,
            false,
        )?;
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
    if challenge.actor_approval_generation != registration.approval_generation
        || challenge.lifecycle_generation != registration.lifecycle_generation
    {
        return Err(ApprovalError::ChallengeMismatch);
    }

    challenge
        .build_other(
            &target.account,
            &target.device_id,
            &target.ed25519_pubkey_hex,
            &registration.device_id,
            &registration.phone_key_id,
        )
        .map_err(|_| ApprovalError::ChallengeMismatch)
}
