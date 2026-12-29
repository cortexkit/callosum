//! A device takes itself off the account. Neither request carries a device token: the signature
//! alone proves that the device itself asks.

use std::time::Duration;

use serde::Serialize;

use super::{
    http::SignedFailure,
    removal::{is_stored, ReviewedChallenge},
    sign_with_approval_key, sign_with_device_key, ApprovalClient, ApprovalError, ApprovalSigner,
    CloudSigner, LastApproverWarning, PhoneRegistration, Proof, Refusal,
};

/// How long to ask whether the device is still in the account, when no answer settled its signed
/// removal. It is short because the person has already waited for that request and its repeat.
const STILL_THERE_LIMIT: Duration = Duration::from_secs(10);

/// The approval key that this phone has registered, together with the app's signer.
#[derive(Clone, Copy)]
pub struct ApprovalKey<'a> {
    /// What [`ApprovalClient::register_key`] returned.
    pub registration: &'a PhoneRegistration,
    pub signer: &'a dyn ApprovalSigner,
}

/// How a device's removal of itself ended.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnRemoval {
    /// The account has the removal. The device's token is worthless from now on.
    Removed,
    /// The signed request was sent twice, and no answer settles it. It may have counted.
    /// `cause` is what the repeat ended with.
    ///
    /// The app may prepare and review a new challenge. Or it signs out anyway
    /// and tells the person that this device may still be in the list on their other devices.
    Unconfirmed { cause: ApprovalError },
}

/// A preview of taking this device off the account. Review it before consuming it with
/// [`ApprovalClient::confirm_own_removal`]. Self-removal does not remove a computer's other half.
#[must_use]
pub struct PreparedOwnRemoval {
    checked: ReviewedChallenge,
    registration: Option<PhoneRegistration>,
}

impl PreparedOwnRemoval {
    pub fn account(&self) -> &str {
        &self.checked.challenge.account
    }

    pub fn device_id(&self) -> &str {
        &self.checked.challenge.target_device_id
    }

    pub fn last_approver_warning(&self) -> LastApproverWarning {
        self.checked.warning
    }

    /// The time on the service's clock, in Unix milliseconds.
    pub fn expires_at_ms(&self) -> u64 {
        self.checked.expires_at_ms
    }
}

#[derive(Serialize)]
struct Start<'a> {
    account: &'a str,
    target_roster: &'static str,
    target_device_id: &'a str,
    actor_key_id: &'a str,
    kind: &'static str,
}

impl<'a> Start<'a> {
    fn new(account: &'a str, device_id: &'a str, actor_key_id: &'a str) -> Self {
        Self {
            account,
            target_roster: "rendezvous",
            target_device_id: device_id,
            actor_key_id,
            kind: "revoke",
        }
    }
}

impl ApprovalClient {
    /// Take this device off its account. This works with an expired device token too, because
    /// none is sent. The app's saved sign-in is not touched; sign out after
    /// [`OwnRemoval::Removed`].
    ///
    /// `account` comes from the app's saved sign-in. `approval` is `Some` if this device has
    /// registered an approval key, and `None` otherwise; the service accepts no other choice.
    /// With an approval key the person is asked once, and never a second time. Without one,
    /// `device_signer` signs and nobody is asked.
    ///
    /// If the service warns about removing the last approver, this returns
    /// [`ApprovalError::RemovalReviewRequired`] without signing that challenge. Use
    /// [`Self::prepare_own_removal`] and [`Self::confirm_own_removal`] to show the warning first.
    ///
    /// An `Err` always means that nothing has changed. The refusal `removal_not_found` has two
    /// causes that the service doesn't tell apart: this device is no longer in the account, or
    /// `approval` is `None` although it has registered a key, or the other way round. On a later
    /// try it usually means that an earlier one counted.
    ///
    /// Don't run [`Self::register_key`] at the same time. A key that is registered in between
    /// can make a device that is still in the account look as if it were gone.
    ///
    /// If no answer settles the signed request, the service is asked for up to 10 more seconds
    /// whether it still knows this device. That needs no signature and no prompt.
    ///
    /// If the returned future is dropped after the signature was made, the removal may have
    /// counted. Before that, dropping it changes nothing.
    pub async fn remove_this_device(
        &self,
        account: &str,
        device_signer: &dyn CloudSigner,
        approval: Option<ApprovalKey<'_>>,
    ) -> Result<OwnRemoval, ApprovalError> {
        // Only the device key may sign again, because it asks nobody.
        let mut may_sign_again = approval.is_none();
        loop {
            let prepared = self
                .prepare_own_removal(account, device_signer, approval.map(|key| key.registration))
                .await?;
            if prepared.last_approver_warning() == LastApproverWarning::Warned {
                return Err(ApprovalError::RemovalReviewRequired);
            }
            match self
                .confirm_own_removal(device_signer, approval, prepared)
                .await
            {
                // This can only be the answer to the first request: the same refusal of the
                // repeat arrives as `MayHaveCounted`.
                Err(ApprovalError::Refused(Refusal {
                    code: "challenge_expired" | "challenge_spent",
                    ..
                })) if may_sign_again => {
                    may_sign_again = false;
                }
                result => return result,
            }
        }
    }

    /// Ask whether the service warns about removing the last approver before taking this
    /// device off the account. No token or signature is sent. Pass the saved registration
    /// if this device has one; otherwise confirmation uses the device key.
    pub async fn prepare_own_removal(
        &self,
        account: &str,
        device_signer: &dyn CloudSigner,
        registration: Option<&PhoneRegistration>,
    ) -> Result<PreparedOwnRemoval, ApprovalError> {
        let device_id = self.device.to_hex();
        if let Some(registration) = registration {
            registration
                .validate()
                .map_err(|_| ApprovalError::InvalidRegistration)?;
            if registration.account != account || registration.device_id != device_id {
                return Err(ApprovalError::AccountMismatch);
            }
        }
        let ed25519 = hex::encode(
            device_signer
                .public_key()
                .map_err(|_| ApprovalError::DeviceKey)?,
        );
        let start = Start::new(
            account,
            &device_id,
            registration.map_or("-", |key| &key.phone_key_id),
        );
        let reply = self.http.post_own_removal_challenge(&start).await?;
        let challenge = reply.value;
        let line = match registration {
            None => challenge.build_self(account, &device_id, &ed25519),
            Some(key) => challenge.build_self_for_phone(&ed25519, key),
        }
        .map_err(|_| ApprovalError::ChallengeMismatch)?;
        let warning = LastApproverWarning::read(&reply.removal_headers)?;
        Ok(PreparedOwnRemoval {
            checked: ReviewedChallenge::new(self, challenge, line, warning, reply.date_ms)?,
            registration: registration.cloned(),
        })
    }

    /// Take this device off the account using a reviewed challenge and the same key choice.
    /// A refusal `removal_changed` requires a new preview and review. If the future is dropped
    /// after signing, the removal may have counted. Don't register a key while this is running:
    /// the change could make a device that is still in the account look as if it were gone.
    pub async fn confirm_own_removal(
        &self,
        device_signer: &dyn CloudSigner,
        approval: Option<ApprovalKey<'_>>,
        prepared: PreparedOwnRemoval,
    ) -> Result<OwnRemoval, ApprovalError> {
        let checked = &prepared.checked;
        checked.check_client(self)?;
        if approval.map(|key| key.registration) != prepared.registration.as_ref() {
            return Err(ApprovalError::PreparedRemovalMismatch);
        }
        checked.patience.require_time()?;
        let challenge = &checked.challenge;
        let ed25519 = device_signer
            .public_key()
            .map_err(|_| ApprovalError::DeviceKey)?;
        if hex::encode(ed25519) != challenge.ed25519_pubkey_hex {
            return Err(ApprovalError::PreparedRemovalMismatch);
        }
        let signature = match approval {
            None => sign_with_device_key(device_signer, &ed25519, &checked.line)?,
            Some(approval) => {
                let public_key = approval
                    .registration
                    .validate()
                    .map_err(|_| ApprovalError::InvalidRegistration)?;
                checked
                    .patience
                    .ask(sign_with_approval_key(
                        approval.signer,
                        &public_key,
                        &checked.line,
                    ))
                    .await
                    .ok_or(ApprovalError::TooLate)??
            }
        };
        checked.patience.require_time()?;
        let proof = Proof {
            challenge_id: &challenge.challenge_id,
            signature,
        };
        match self
            .http
            .post_own_removal(&proof, |view| is_stored(view, challenge))
            .await
        {
            Ok(()) => Ok(OwnRemoval::Removed),
            Err(SignedFailure::MayHaveCounted(cause)) => {
                let start = Start::new(
                    &challenge.account,
                    &challenge.target_device_id,
                    &challenge.actor_key_id,
                );
                if self.is_gone(&start, &cause).await {
                    Ok(OwnRemoval::Removed)
                } else {
                    Ok(OwnRemoval::Unconfirmed { cause })
                }
            }
            Err(SignedFailure::NotCounted(error)) => Err(error),
        }
    }

    /// Whether the device has left the account, asked after the repeat ended with `cause`.
    ///
    /// `start` is the request that got a challenge a moment ago. If it now finds no device, the
    /// removal counted. A new challenge proves nothing, and it is never signed.
    async fn is_gone(&self, start: &Start<'_>, cause: &ApprovalError) -> bool {
        // An approval key was registered in between. The same request then names the wrong key,
        // and the service gives the same answer to that as for a device that is gone.
        if matches!(cause, ApprovalError::Refused(refusal) if refusal.code == "approver_changed") {
            return false;
        }
        let question = self.http.post_own_removal_challenge(start);
        matches!(
            tokio::time::timeout(STILL_THERE_LIMIT, question).await,
            Ok(Err(ApprovalError::Refused(refusal))) if refusal.code == "removal_not_found"
        )
    }
}
