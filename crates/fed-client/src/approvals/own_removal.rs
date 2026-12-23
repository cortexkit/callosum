//! A device takes itself off the account. Neither request carries a device token: the signature
//! alone proves that the device itself asks.

use std::time::Duration;

use serde::Serialize;

use super::{
    http::SignedFailure, sign_with_approval_key, sign_with_device, ApprovalClient, ApprovalError,
    ApprovalSigner, CloudSigner, Patience, PhoneRegistration, Proof, Refusal, RemovalChallenge,
    RemovalView,
};

/// How long to ask whether the device is still in the account, when no answer settled its signed
/// removal. It is short because the person has already waited for that request and its repeat.
const STILL_THERE_LIMIT: Duration = Duration::from_secs(10);

/// The approval key that this phone has registered, for [`ApprovalClient::remove_this_device`].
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
    /// The app may call [`ApprovalClient::remove_this_device`] again. Or it signs out anyway
    /// and tells the person that this device may still be in the list on their other devices.
    Unconfirmed { cause: ApprovalError },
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
        #[derive(Serialize)]
        struct Start<'a> {
            account: &'a str,
            target_roster: &'a str,
            target_device_id: &'a str,
            actor_key_id: &'a str,
            kind: &'a str,
        }
        let device_id = self.device.to_hex();
        let approval = match approval {
            None => None,
            Some(ApprovalKey {
                registration,
                signer,
            }) => {
                let public_key = registration
                    .validate()
                    .map_err(|_| ApprovalError::InvalidRegistration)?;
                if registration.account != account || registration.device_id != device_id {
                    return Err(ApprovalError::AccountMismatch);
                }
                Some((registration, public_key, signer))
            }
        };
        let ed25519 = hex::encode(
            device_signer
                .public_key()
                .map_err(|_| ApprovalError::DeviceKey)?,
        );
        let start = Start {
            account,
            target_roster: "rendezvous",
            target_device_id: &device_id,
            actor_key_id: approval
                .as_ref()
                .map_or("-", |(registration, ..)| &registration.phone_key_id),
            kind: "revoke",
        };
        // Only the device key may sign again, because it asks nobody.
        let mut may_sign_again = approval.is_none();
        loop {
            let reply = self.http.post_own_removal_challenge(&start).await?;
            let challenge = reply.value;
            let signature = match &approval {
                None => {
                    let line = challenge
                        .build_self(account, &device_id, &ed25519)
                        .map_err(|_| ApprovalError::ChallengeMismatch)?;
                    sign_with_device(device_signer, &line)?
                }
                Some((registration, public_key, signer)) => {
                    let line = challenge
                        .build_self_for_phone(&ed25519, registration)
                        .map_err(|_| ApprovalError::ChallengeMismatch)?;
                    Patience::new(&self.clock, &challenge.expires_at_ms, reply.date_ms)
                        .ask(sign_with_approval_key(*signer, public_key, &line))
                        .await
                        .ok_or(ApprovalError::TooLate)??
                }
            };
            let proof = Proof {
                challenge_id: &challenge.challenge_id,
                signature,
            };
            let sent = self
                .http
                .post_own_removal(&proof, |view| is_stored(view, &challenge))
                .await;
            return match sent {
                Ok(()) => Ok(OwnRemoval::Removed),
                Err(SignedFailure::MayHaveCounted(cause)) => {
                    if self.is_gone(&start, &cause).await {
                        Ok(OwnRemoval::Removed)
                    } else {
                        Ok(OwnRemoval::Unconfirmed { cause })
                    }
                }
                // This can only be the answer to the first request: the same refusal of the
                // repeat arrives as `MayHaveCounted`.
                Err(SignedFailure::NotCounted(ApprovalError::Refused(Refusal {
                    code: "challenge_expired" | "challenge_spent",
                    ..
                }))) if may_sign_again => {
                    may_sign_again = false;
                    continue;
                }
                Err(SignedFailure::NotCounted(error)) => Err(error),
            };
        }
    }

    /// Whether the device has left the account, asked after the repeat ended with `cause`.
    ///
    /// `start` is the request that got a challenge a moment ago. If it now finds no device, the
    /// removal counted. A new challenge proves nothing, and it is never signed.
    async fn is_gone(&self, start: &impl Serialize, cause: &ApprovalError) -> bool {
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

/// Whether the view is the removal of this challenge, and the service has decided it. The
/// challenge was compared with this device and this account before it was signed.
fn is_stored(view: &RemovalView, challenge: &RemovalChallenge) -> bool {
    view.validate().is_ok()
        && matches!(view.state.as_str(), "retiring" | "removed")
        && view.removal_id == challenge.removal_id
        && view.account == challenge.account
        && view.kind == challenge.kind
        && view.target_roster == challenge.target_roster
        && view.target_device_id == challenge.target_device_id
        && view.target_approval_generation == challenge.target_approval_generation
        && view.target_approval_fingerprint == challenge.target_approval_fingerprint
        && view.ed25519_pubkey_hex == challenge.ed25519_pubkey_hex
        && view.x25519_pubkey_hex == challenge.x25519_pubkey_hex
}
