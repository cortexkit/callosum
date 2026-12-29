//! Order desktop removal steps against sign-in and actor changes without
//! making another copy of the host's bearer.

use cortexkit_store::StoreError;

use crate::store::removal_other::{
    RemovalOtherChange, RemovalOtherClaim, RemovalOtherDeviceList, RemovalOtherKeys,
    RemovalOtherOperation, RemovalOtherRequest, RemovalOtherSchedule, RemovalOtherSendTime,
    RemovalOtherSignIn, RemovalOtherStartReply, RemovalOtherTime, RemovalOtherWrite,
    RemovalOtherWriteResult,
};

use super::{enrollment_account, SecretSource, TokenState};

#[derive(Debug)]
pub enum RemovalOtherCredentialError {
    SignedOut,
    Unavailable,
    Changed,
    ActorUnavailable,
    Store(StoreError),
}

/// Keep the same snapshot from id reservation through target claim and acceptance.
/// A sign-out and return to the same token changes the number, unlike a renewal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalOtherCredentialSnapshot {
    sign_in: RemovalOtherSignIn,
    number: u64,
}

impl RemovalOtherCredentialSnapshot {
    pub fn sign_in(&self) -> &RemovalOtherSignIn {
        &self.sign_in
    }
}

enum KnownSignIn {
    Complete(RemovalOtherSignIn),
    AccountOnly(String),
}

impl KnownSignIn {
    fn account(&self) -> &str {
        match self {
            Self::Complete(sign_in) => &sign_in.account_id,
            Self::AccountOnly(account) => account,
        }
    }
}

#[derive(Default)]
pub(super) struct SignInHistory {
    number: u64,
    last_known: Option<KnownSignIn>,
}

impl SignInHistory {
    pub(super) fn fence(&mut self) {
        self.number += 1;
    }

    pub(super) fn published(
        &mut self,
        account: Option<&str>,
        identity: Option<RemovalOtherSignIn>,
    ) -> bool {
        let next = if let Some(identity) = identity {
            if matches!(&self.last_known, Some(KnownSignIn::Complete(last)) if *last == identity) {
                return false;
            }
            KnownSignIn::Complete(identity)
        } else if let Some(account) = account.filter(|account| !account.is_empty()) {
            if self.last_known.as_ref().map(KnownSignIn::account) == Some(account) {
                return false;
            }
            KnownSignIn::AccountOnly(account.to_owned())
        } else {
            return false;
        };
        self.fence();
        self.last_known = Some(next);
        true
    }
}

pub(super) fn sign_in(token: &str) -> Option<RemovalOtherSignIn> {
    let sign_in = crate::rdv_renew::decode_token_claims::<RemovalOtherSignIn>(token).ok()?;
    (!sign_in.account_id.is_empty()
        && !sign_in.token_id.is_empty()
        && !sign_in.token_version.is_empty())
    .then_some(sign_in)
}

impl TokenState {
    pub(super) fn remember_loaded_removal_sign_in(&mut self) {
        if let Ok(Some(token)) = &self.token {
            self.removal_sign_in
                .published(enrollment_account(token).ok().as_deref(), sign_in(token));
        }
    }
}

impl SecretSource {
    /// Read the account and sign-in number together. If the host stopped the
    /// session but could not record the sign-out, the credential is unreadable.
    pub fn removal_other_credential_snapshot(
        &self,
    ) -> Result<RemovalOtherCredentialSnapshot, RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        self.removal_other_snapshot_locked(&state)
    }

    /// Order an in-memory claim or a local store operation against sign-in.
    /// The callback cannot access the vault, sign, wait, or use the network.
    pub(crate) fn with_removal_other_credential<T>(
        &self,
        work: impl FnOnce(RemovalOtherCredentialSnapshot) -> T,
    ) -> Result<T, RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let result = work(self.removal_other_snapshot_locked(&state)?);
        drop(state);
        Ok(result)
    }

    /// Borrow the host credential under its lock, then take only the bearer
    /// needed for this request. The claim itself never holds a token.
    pub(crate) fn removal_other_request_bearer(
        &self,
        expected: &RemovalOtherCredentialSnapshot,
    ) -> Result<String, RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if self.removal_other_snapshot_locked(&state)? != *expected {
            return Err(RemovalOtherCredentialError::Changed);
        }
        match &state.token {
            Ok(Some(token)) => Ok(token.clone()),
            _ => Err(RemovalOtherCredentialError::Unavailable),
        }
    }

    pub(crate) fn removal_other_sign_out_deleted(
        &self,
        expected: &RemovalOtherCredentialSnapshot,
    ) -> Result<bool, RemovalOtherCredentialError> {
        let mut state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if self.removal_other_snapshot_locked(&state)? != *expected {
            return Err(RemovalOtherCredentialError::Changed);
        }
        Ok(self.sign_out_deleted_account_locked(&mut state, &expected.sign_in.account_id))
    }

    fn removal_other_snapshot_locked(
        &self,
        state: &TokenState,
    ) -> Result<RemovalOtherCredentialSnapshot, RemovalOtherCredentialError> {
        use RemovalOtherCredentialError::{SignedOut, Unavailable};
        let credential = self
            .authentication_bearer_locked(state)
            .map_err(|_| Unavailable)?;
        let recorded_account = self.stored_account().map_err(|_| Unavailable)?;
        let Some((bearer, _)) = credential else {
            return Err(if recorded_account.is_some() {
                Unavailable
            } else {
                SignedOut
            });
        };
        let sign_in = sign_in(bearer).ok_or(Unavailable)?;
        if recorded_account.as_deref() != Some(sign_in.account_id.as_str()) {
            return Err(Unavailable);
        }
        Ok(RemovalOtherCredentialSnapshot {
            sign_in,
            number: state.removal_sign_in.number,
        })
    }

    /// The public keys are fixed for the life of this source. An unavailable
    /// companion key is not evidence that the actor changed.
    pub fn removal_other_actor(&self) -> Result<RemovalOtherKeys, RemovalOtherCredentialError> {
        Ok(RemovalOtherKeys {
            x25519_pubkey_hex: self.keypair.public().to_hex(),
            ed25519_pubkey_hex: self
                .keypair
                .cloud_signing_public_hex()
                .ok_or(RemovalOtherCredentialError::ActorUnavailable)?,
        })
    }

    /// Run before restoring unfinished operations. A credential outage leaves
    /// every operation untouched; a recorded departure survives a later return.
    pub fn removal_other_reconcile_startup(
        &self,
        now_ms: u64,
    ) -> Result<(), RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let snapshot = match self.removal_other_snapshot_locked(&state) {
            Ok(snapshot) => snapshot,
            Err(RemovalOtherCredentialError::SignedOut) => return Ok(()),
            Err(error) => return Err(error),
        };
        let actor = self.removal_other_actor()?;
        let result =
            self.store
                .removal_other_reconcile_identity(snapshot.sign_in(), &actor, now_ms);
        drop(state);
        result.map_err(RemovalOtherCredentialError::Store)
    }

    /// Accept a claim only under the sign-in that reserved its id. The caller
    /// holds any operation lock before entering, and the marker guard is taken
    /// inside SQLite only after checking the target.
    pub fn removal_other_accept<G>(
        &self,
        expected: &RemovalOtherCredentialSnapshot,
        claim: RemovalOtherClaim,
        reply: RemovalOtherStartReply,
        time: RemovalOtherTime,
        binding: &str,
        lock_current: impl FnOnce() -> Option<G>,
    ) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
        self.removal_other_accept_checked(expected, claim, binding, lock_current, |_| {
            Some((reply, time))
        })
    }

    pub(crate) fn removal_other_accept_checked<G>(
        &self,
        expected: &RemovalOtherCredentialSnapshot,
        claim: RemovalOtherClaim,
        binding: &str,
        lock_current: impl FnOnce() -> Option<G>,
        checked_reply: impl FnOnce(
            &RemovalOtherDeviceList,
        ) -> Option<(RemovalOtherStartReply, RemovalOtherTime)>,
    ) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let snapshot = self.removal_other_snapshot_locked(&state)?;
        if snapshot != *expected || self.removal_other_actor()? != claim.actor {
            return Err(RemovalOtherCredentialError::Changed);
        }
        let result = self.store.removal_other_accept_checked(
            claim,
            snapshot.sign_in,
            binding,
            lock_current,
            checked_reply,
        );
        drop(state);
        result.map_err(RemovalOtherCredentialError::Store)
    }

    /// Install a challenge, reserve a review, or open the first attempt under
    /// the operation's original sign-in. The write callback sees the account
    /// list only while the same connection and its stored snapshot are held
    /// current through the commit. No list means unavailable, not that the
    /// target changed. Neither callback may ask for credentials, call the
    /// store again, access the vault, sign, wait for work, or use the network.
    pub fn removal_other_write_with_snapshot<G>(
        &self,
        observed: &RemovalOtherOperation,
        binding: &str,
        now_ms: u64,
        lock_current: impl FnOnce() -> Option<G>,
        write: impl FnOnce(&RemovalOtherOperation, Option<&RemovalOtherDeviceList>) -> RemovalOtherWrite,
    ) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
        self.with_removal_other_operation(
            observed,
            |snapshot| snapshot.sign_in == observed.sign_in,
            |_| {
                self.store.removal_other_write_with_snapshot(
                    observed,
                    binding,
                    now_ms,
                    lock_current,
                    write,
                )
            },
        )
    }

    /// A later attempt needs the original account and actor, not the original
    /// sign-in or a usable target list. Store the current sign-in with the open
    /// attempt, retaining the record that the old sign-in left.
    pub fn removal_other_open_later_attempt(
        &self,
        observed: &RemovalOtherOperation,
        now_ms: u64,
        time: RemovalOtherTime,
        send_time: RemovalOtherSendTime,
        schedule: RemovalOtherSchedule,
    ) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
        self.with_removal_other_operation(
            observed,
            |snapshot| {
                snapshot.sign_in.account_id == observed.sign_in.account_id
                    && (observed.account_left || snapshot.sign_in == observed.sign_in)
            },
            |sign_in| {
                self.store
                    .removal_other_write(observed, now_ms, |_| RemovalOtherWrite {
                        change: RemovalOtherChange::OpenLaterAttempt {
                            sign_in,
                            time: send_time,
                        },
                        time: Some(time),
                        schedule: Some((RemovalOtherRequest::FinalPost, schedule)),
                    })
            },
        )
    }

    fn with_removal_other_operation(
        &self,
        observed: &RemovalOtherOperation,
        matches_sign_in: impl FnOnce(&RemovalOtherCredentialSnapshot) -> bool,
        commit: impl FnOnce(RemovalOtherSignIn) -> Result<RemovalOtherWriteResult, StoreError>,
    ) -> Result<RemovalOtherWriteResult, RemovalOtherCredentialError> {
        let state = self.token.lock().unwrap_or_else(|p| p.into_inner());
        let snapshot = self.removal_other_snapshot_locked(&state)?;
        if !matches_sign_in(&snapshot) || self.removal_other_actor()? != observed.claim.actor {
            return Err(RemovalOtherCredentialError::Changed);
        }
        let result = commit(snapshot.sign_in);
        drop(state);
        result.map_err(RemovalOtherCredentialError::Store)
    }
}
