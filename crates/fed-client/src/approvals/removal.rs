//! Checks shared by reviewed device removals.

use std::sync::Arc;

use fed_core::rdv::device_approval as wire;
use reqwest::header::HeaderMap;
use serde::Deserialize;

use super::{ApprovalClient, ApprovalError, Patience, RemovalChallenge, RemovalView, Transcript};

const MAX_RENDEZVOUS_ENTRIES: usize = 50;

/// How much of the selected device this action takes off the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalScope {
    /// The selected rendezvous entry and any linked rendezvous entries, without a machine entry.
    Entry,
    /// A phone or a paired computer, along with any linked rendezvous entries.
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

/// The confirmed result. `retiring` is a final decision, even while cleanup continues.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtherRemovalResult {
    pub removal: RemovalView,
    pub scope: RemovalScope,
    pub entries: Vec<RemovalEntry>,
}

impl OtherRemovalResult {
    pub(super) fn matches_review<'a>(
        &self,
        challenge: &RemovalChallenge,
        scope: RemovalScope,
        entries: impl IntoIterator<Item = (RemovalRoster, &'a str)>,
    ) -> bool {
        let mut reviewed = entries.into_iter();
        is_stored(&self.removal, challenge)
            && self.scope == scope
            && self.entries.iter().all(|entry| {
                reviewed
                    .next()
                    .is_some_and(|(roster, id)| entry.roster() == roster && entry.device_id() == id)
            })
            && reviewed.next().is_none()
    }
}

pub(super) fn entries_from_headers(
    headers: &HeaderMap,
    target: &str,
    actor: &str,
    target_is_phone: bool,
) -> Result<(RemovalScope, Vec<RemovalEntry>), ApprovalError> {
    let invalid = ApprovalError::InvalidReply;
    let scope = match single_header(headers, "ck-removal-scope")? {
        Some("entry") if !target_is_phone => RemovalScope::Entry,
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
    if id != target || id == actor || id.parse::<wire::X25519PublicKey>().is_err() {
        return Err(invalid);
    }
    let mut entries = vec![RemovalEntry {
        roster: RemovalRoster::Rendezvous,
        device_id: id.into(),
    }];
    if scope == RemovalScope::Account && !target_is_phone {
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
            || id == target
            || id == actor
            || previous.is_some_and(|earlier| id <= earlier)
            || id.parse::<wire::X25519PublicKey>().is_err()
        {
            return Err(invalid);
        }
        entries.push(RemovalEntry {
            roster: RemovalRoster::Rendezvous,
            device_id: id.into(),
        });
        previous = Some(id);
    }
    Ok((scope, entries))
}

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
