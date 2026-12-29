//! Checks shared by reviewed device removals.

use std::sync::Arc;

use reqwest::header::HeaderMap;

use super::{ApprovalClient, ApprovalError, Patience, RemovalChallenge, RemovalView, Transcript};

/// What the service said about removing the last remaining approver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastApproverWarning {
    /// The service warned that the removal would leave no approver on an enforced account.
    Warned,
    /// No warning was sent. This is not assurance that another approver will remain.
    NothingSaid,
}

impl LastApproverWarning {
    pub(super) fn read(headers: &HeaderMap) -> Result<Self, ApprovalError> {
        match single_header(headers, "ck-last-approver")? {
            Some("true") => Ok(Self::Warned),
            None => Ok(Self::NothingSaid),
            _ => Err(ApprovalError::InvalidReply),
        }
    }
}

pub(super) fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, ApprovalError> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(ApprovalError::InvalidReply);
    }
    first
        .map(|value| value.to_str().map_err(|_| ApprovalError::InvalidReply))
        .transpose()
}

pub(super) struct ReviewedChallenge {
    client: Arc<()>,
    pub(super) challenge: RemovalChallenge,
    pub(super) line: Transcript,
    pub(super) expires_at_ms: u64,
    pub(super) warning: LastApproverWarning,
    pub(super) patience: Patience,
}

impl ReviewedChallenge {
    pub(super) fn new(
        client: &ApprovalClient,
        challenge: RemovalChallenge,
        line: Transcript,
        warning: LastApproverWarning,
        date_ms: Option<u64>,
    ) -> Result<Self, ApprovalError> {
        let expires_at_ms = challenge
            .expires_at_ms
            .parse()
            .map_err(|_| ApprovalError::ChallengeMismatch)?;
        let patience = Patience::for_removal(&client.clock, expires_at_ms, date_ms);
        patience.require_time()?;
        Ok(Self {
            client: Arc::clone(&client.removal_client),
            challenge,
            line,
            expires_at_ms,
            warning,
            patience,
        })
    }

    pub(super) fn check_client(&self, client: &ApprovalClient) -> Result<(), ApprovalError> {
        if Arc::ptr_eq(&self.client, &client.removal_client) {
            Ok(())
        } else {
            Err(ApprovalError::PreparedRemovalMismatch)
        }
    }
}

/// A decided removal names the same exact target generation that the challenge did.
pub(super) fn is_stored(view: &RemovalView, challenge: &RemovalChallenge) -> bool {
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
