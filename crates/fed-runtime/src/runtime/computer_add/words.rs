use cortexkit_causes::Value as Word;
use fed_core::causes::{self, Causes};

use super::*;

pub(super) type Result<T> = std::result::Result<T, Refused>;

pub(super) enum Refused {
    Add { reason: String, detail: Value },
    Other(HandlerOutcome),
}

impl Refused {
    pub fn reason(&self) -> &str {
        match self {
            Self::Add { reason, .. } => reason,
            Self::Other(_) => "interrupted",
        }
    }

    pub fn outcome(self) -> HandlerOutcome {
        match self {
            Self::Other(outcome) => outcome,
            Self::Add { reason, mut detail } => {
                detail["reason"] = json!(reason);
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_computer_add_refused".into(),
                    message: sentence(&reason).into(),
                    detail: causes(&reason).add_to_detail(Some(detail)),
                }
            }
        }
    }

    pub fn retry(mut self, seconds: u64) -> Self {
        if let Self::Add { detail, .. } = &mut self {
            detail["retry_after_s"] = json!(seconds);
        }
        self
    }

    pub fn changed(row: &Row) -> Self {
        Self::Add {
            reason: "changed".into(),
            detail: json!({"add": row}),
        }
    }

    pub fn bad_request() -> Self {
        Self::Other(HandlerOutcome::Error {
            code: "fed_bad_request".into(),
            message: "invalid add-computer parameters".into(),
        })
    }
}

pub(super) fn refused(reason: impl Into<String>) -> Refused {
    Refused::Add {
        reason: reason.into(),
        detail: json!({}),
    }
}

pub(super) fn failure() -> Refused {
    Refused::Other(HandlerOutcome::Error {
        code: "fed_target_unavailable".into(),
        message: "add-computer state is unavailable".into(),
    })
}

pub(super) fn sentence(reason: &str) -> &'static str {
    match reason {
        "code_unreadable" => "Enter the twelve digits or scan the code on the new computer.",
        "wrong_code" => "The code didn't match. Use the new code on the other computer.",
        "too_many_codes" => "Too many codes didn't work. Wait before trying again.",
        "no_answer" => "The new computer didn't answer in time.",
        "update_here" => "Update Connected Devices on this computer and try again.",
        "update_there" => "Update Connected Devices on the new computer and try again.",
        "in_other_account" => "The new computer already belongs to another account.",
        "this_computer" => "That code belongs to this computer.",
        "not_enrolled" => "This computer isn't in an account.",
        "not_offered" => "This account can't add computers by code yet.",
        "not_connected" => "This computer couldn't reach the account service.",
        "busy" => "Another addition is in progress.",
        "changed" => "The details changed. Review them before confirming again.",
        "over" => "This step is over. Read the latest state of the addition.",
        "already_joined" => "The computer already joined. Remove it from the account instead.",
        "declined" => "The addition was declined on this computer.",
        "not_stored" => "The new computer didn't save the approval. Try again with a new code.",
        "interrupted" => "This computer restarted before the other one saved the approval.",
        "ended" => "The approval ended before the new computer joined.",
        "add_not_found" => "There is no open request for that code.",
        "enroll_limit" | "key_limit" => "This account is full. Remove a device and try again.",
        "account_deletion_pending" => "Stop the account deletion before adding a computer.",
        "approval_unavailable" => "The account service isn't taking approvals now.",
        "add_limit" | "rate_limited" | "challenge_limit" => {
            "The account service asks you to wait before trying again."
        }
        "enrolled_elsewhere" => "The account service knows the new computer in another account.",
        "enroll_conflict" => "The account service already knows this computer in this account.",
        "key_retired" => "The new computer needs a new account key.",
        _ => "The account service couldn't complete this addition.",
    }
}

pub(super) fn causes(reason: &str) -> Causes {
    Causes::from(causes::computer_add_unfinished(match reason {
        "code_unreadable"
        | "wrong_code"
        | "too_many_codes"
        | "no_answer"
        | "update_here"
        | "update_there"
        | "in_other_account"
        | "this_computer"
        | "not_enrolled"
        | "not_offered"
        | "not_connected"
        | "busy"
        | "changed"
        | "over"
        | "already_joined"
        | "declined"
        | "not_stored"
        | "interrupted"
        | "ended"
        | "add_not_found"
        | "enroll_limit"
        | "key_limit"
        | "account_deletion_pending"
        | "approval_unavailable"
        | "add_limit"
        | "rate_limited"
        | "challenge_limit"
        | "enrolled_elsewhere"
        | "enroll_conflict"
        | "key_retired" => reason,
        _ => "service_refused",
    }))
}

pub(super) fn exchange_error(error: exchange::Error) -> Refused {
    match error {
        exchange::Error::Version => refused("update_here"),
        _ => refused("wrong_code"),
    }
}

pub(super) fn opening_error(error: exchange::Error, m0: &[u8]) -> Refused {
    if error == exchange::Error::Version
        && serde_json::from_slice::<Value>(m0)
            .ok()
            .and_then(|value| value["v"].as_u64())
            .is_some_and(|version| version < 1)
    {
        return refused("update_there");
    }
    exchange_error(error)
}

pub(super) fn cloud_error(error: cloud::Failure) -> Refused {
    match error {
        cloud::Failure::Refused(rejection) => {
            let mut answer = refused(service_code(rejection.kind));
            if let Some(after) = rejection.retry_after {
                answer = answer.retry(after.as_secs());
            }
            answer
        }
        cloud::Failure::UpdateRequired => refused("update_here"),
        cloud::Failure::NotSent | cloud::Failure::Transport | cloud::Failure::InvalidReply => {
            refused("not_connected")
        }
        cloud::Failure::DeviceKey => failure(),
        cloud::Failure::ChallengeExpired => refused("challenge_expired"),
    }
}

fn service_code(code: cloud::RefusalKind) -> String {
    use cloud::RefusalKind as C;
    match code {
        C::NotOffered => "not_offered",
        C::AddNotFound => "add_not_found",
        C::BadRequest => "bad_request",
        C::InvalidRequest => "invalid_request",
        C::AuthFailed => "auth_failed",
        C::DeviceTokenExpired => "device_token_expired",
        C::Revoked => "revoked",
        C::ApproverRemoved => "approver_removed",
        C::AccountDeleted => "account_deleted",
        C::AccountNotActive => "account_not_active",
        C::DeviceApprovalRequired => "device_approval_required",
        C::AddConflict => "add_conflict",
        C::EnrollLimit => "enroll_limit",
        C::KeyLimit => "key_limit",
        C::AccountDeletionPending => "account_deletion_pending",
        C::NetworkDiffers => "network_differs",
        C::EnrolledElsewhere => "enrolled_elsewhere",
        C::EnrollConflict => "enroll_conflict",
        C::KeyRetired => "key_retired",
        C::RateLimited => "rate_limited",
        C::AddLimit => "add_limit",
        C::ChallengeLimit => "challenge_limit",
        C::ApprovalUnavailable => "approval_unavailable",
        C::AddBusy => "add_busy",
        C::PayloadTooLarge => "payload_too_large",
        C::SignatureInvalid => "signature_invalid",
        C::ChallengeExpired => "challenge_expired",
        C::ChallengeSpent => "challenge_spent",
        C::ApproverChanged => "approver_changed",
        C::SequenceExhausted => "sequence_exhausted",
        C::ActivationPending => "activation_pending",
        C::EnrollmentNotFound => "enrollment_not_found",
        C::EnrollmentCancelled => "enrollment_cancelled",
        C::EnrollmentAlreadyActive => "enrollment_already_active",
        C::EnrollmentConflict => "enrollment_conflict",
        C::Unknown(code) => return code,
        _ => "service_refused",
    }
    .into()
}

pub(super) fn question(review: &Review) -> Question {
    let replaced = review.replaces.as_ref().map(|old| old.paired.name.as_str());
    let mut names = vec![review.about.name.as_str()];
    names.extend(replaced);
    crate::trust_confirmation::fit_prompt(&names, |names| {
        let other = review.network.kind == NetworkKind::Other;
        let number = review.computers.len();
        let new = &names[0];
        let mut english = format!(
            "Add \"{new}\"? It can use your sign-ins and keys, and works with this computer"
        );
        match number {
            0 => {}
            1 => english.push_str(" and one other"),
            n => english.push_str(&format!(" and {n} others")),
        }
        english.push('.');
        if other {
            english.push_str(" It isn't on your network, so it starts in ten minutes.");
        }
        let mut values = vec![
            ("name", Word::name(new)),
            (
                "scope",
                Word::choice(if number == 0 { "this_only" } else { "more" }),
            ),
            (
                "network",
                Word::choice(if other { "other" } else { "same" }),
            ),
            (
                "replacement",
                Word::choice(if replaced.is_some() { "yes" } else { "no" }),
            ),
        ];
        if number != 0 {
            values.push(("others", Word::count(number as u64)));
        }
        if let Some(old) = names.get(1) {
            english.push_str(&format!(" It replaces \"{old}\"."));
            values.push(("replaces", Word::name(old)));
        }
        Question::new("add_computer_to_account", english, values)
    })
}
