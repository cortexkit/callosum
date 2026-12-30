use serde::Serialize;

use super::{fingerprint, RemovalOtherClaim, RemovalOtherOperation};
use crate::store::removal_other::{
    RemovalOtherBrowser as Browser, RemovalOtherDecision as Decision, RemovalOtherEntry,
    RemovalOtherFinished as Finished, RemovalOtherKind, RemovalOtherRefusal, RemovalOtherScope,
    RemovalOtherSet, RemovalOtherStep as Step,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Starting,
    Cancelled,
    Expired,
    Browser,
    Review,
    Confirming,
    Removing,
    Retiring,
    Removed,
    Unconfirmed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StateReply {
    pub id: String,
    pub target_fingerprint: String,
    pub kind: RemovalOtherKind,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison_phrase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_received: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<RemovalOtherScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<RemovalOtherEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_approver_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_absent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<RemovalOtherRefusal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) approval_url: Option<ApprovalUrl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_required: Option<bool>,
    #[serde(skip)]
    pub(super) url_attempt: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(super) struct ApprovalUrl(pub(super) String);

impl std::fmt::Debug for ApprovalUrl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted approval URL>")
    }
}

impl StateReply {
    pub(super) fn starting(claim: &RemovalOtherClaim) -> Self {
        Self {
            id: claim.id.clone(),
            target_fingerprint: fingerprint(&claim.target.keys.x25519_pubkey_hex)
                .expect("a claim binds a verified device key"),
            kind: claim.target.kind,
            state: State::Starting,
            expires_at_ms: None,
            comparison_phrase: None,
            callback_received: None,
            scope: None,
            entries: None,
            last_approver_warning: None,
            review: None,
            removal_id: None,
            target_absent: None,
            reason: None,
            retry_after_ms: None,
            approval_url: None,
            update_required: None,
            url_attempt: None,
        }
    }

    pub(crate) fn from_operation(operation: &RemovalOtherOperation, service_now_ms: u64) -> Self {
        let mut reply = Self::starting(&operation.claim);
        let mut set = None;
        let mut show_warning = true;
        reply.state = match &operation.step {
            Step::Browser {
                phase,
                expires_at_ms,
                set: current,
            } => {
                reply.expires_at_ms = Some(*expires_at_ms);
                match phase {
                    Browser::Waiting { comparison_phrase } => {
                        reply.comparison_phrase = Some(comparison_phrase.clone());
                    }
                    _ => reply.callback_received = Some(true),
                }
                set = Some(current);
                State::Browser
            }
            Step::Review {
                proof_expires_at_ms,
                current,
            } => {
                if let Some(current) = current {
                    reply.expires_at_ms = Some(current.expires_at_ms);
                    reply.review = Some(current.value.clone());
                    set = Some(&current.set);
                } else {
                    reply.expires_at_ms = Some(*proof_expires_at_ms);
                }
                State::Review
            }
            Step::Confirming { review, .. } => {
                reply.expires_at_ms = Some(review.expires_at_ms);
                set = Some(&review.set);
                State::Confirming
            }
            Step::Removing { review, .. } => {
                set = Some(&review.set);
                State::Removing
            }
            Step::Finished(Finished::Cancelled) => State::Cancelled,
            Step::Finished(Finished::Expired) => State::Expired,
            Step::Finished(Finished::Decided {
                decision,
                removal_id,
                set: decided,
                ..
            }) => {
                set = Some(decided);
                show_warning = false;
                reply.removal_id = Some(removal_id.clone());
                match decision {
                    Decision::Retiring => State::Retiring,
                    Decision::Removed => State::Removed,
                }
            }
            Step::Finished(Finished::Unconfirmed { set: reviewed }) => {
                set = Some(reviewed);
                State::Unconfirmed
            }
            Step::Finished(Finished::Refused {
                reason,
                retry_at_ms,
            }) => {
                reply.reason = Some(*reason);
                if *reason == RemovalOtherRefusal::RateLimited {
                    reply.retry_after_ms =
                        retry_at_ms.map(|until| until.saturating_sub(service_now_ms));
                }
                State::Refused
            }
        };
        if let Some(RemovalOtherSet { scope, entries }) = set {
            reply.scope = Some(*scope);
            reply.entries = Some(entries.clone());
            reply.last_approver_warning =
                (show_warning && operation.last_approver_warning).then_some(true);
        }
        reply
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartReason {
    NotEnrolled,
    IdConflict,
    Unavailable,
    UnsupportedMethod,
    AccountListUnavailable,
    TargetIsSelf,
    NotInAccount,
    TargetUncertain,
    RemovalInProgress,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StartError {
    pub reason: StartReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

impl From<StartReason> for StartError {
    fn from(reason: StartReason) -> Self {
        Self {
            reason,
            id: None,
            update_required: None,
            retry_after_ms: None,
        }
    }
}

impl StartError {
    pub(super) fn update_required() -> Self {
        Self {
            update_required: Some(true),
            ..StartReason::Unavailable.into()
        }
    }

    pub(super) fn in_progress(id: String) -> Self {
        Self {
            id: Some(id),
            ..StartReason::RemovalInProgress.into()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateError {
    Unavailable,
    NotFound,
    ReviewChanged,
}
