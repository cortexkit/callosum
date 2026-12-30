use super::*;

use RemovalOtherBrowser as Browser;
use RemovalOtherChange as Change;
use RemovalOtherFinished as Finished;
use RemovalOtherOutcome as Outcome;
use RemovalOtherStep as Step;
use RemovalOtherWriteResult::{InvalidTransition, ReviewChanged};

type Transition = Result<(), RemovalOtherWriteResult>;

pub(super) fn apply(
    operation: &mut RemovalOtherOperation,
    write: RemovalOtherWrite,
    now_ms: u64,
) -> Transition {
    let RemovalOtherWrite {
        change,
        time,
        schedule,
    } = write;
    if matches!(operation.step, Step::Finished(_)) && !matches!(change, Change::PromoteRemoved(_)) {
        return Err(InvalidTransition);
    }
    if matches!(
        change,
        Change::OpenFirstAttempt { .. } | Change::OpenLaterAttempt { .. }
    ) && !matches!(schedule, Some((RemovalOtherRequest::FinalPost, _)))
    {
        return Err(InvalidTransition);
    }
    if let Some(time) = time {
        operation.time = RemovalOtherTime {
            service_time_ms: operation.time.service_time_ms.max(time.service_time_ms),
            correction_ms: time.correction_ms,
        };
    }
    if matches!(change, Change::OpenLaterAttempt { .. })
        && operation
            .schedules
            .get(&RemovalOtherRequest::FinalPost)
            .is_some_and(|prior| prior.next_at_ms > operation.time.service_time_ms)
    {
        return Err(InvalidTransition);
    }
    if let Some((request, next)) = schedule {
        if operation
            .schedules
            .get(&request)
            .is_some_and(|current| next.step < current.step || next.next_at_ms < current.next_at_ms)
        {
            return Err(InvalidTransition);
        }
        operation.schedules.insert(request, next);
    }
    let service_now = operation.time.service_time_ms;
    match change {
        Change::Record => Ok(()),
        Change::SaveCallback { expires_at_ms } => browser(operation, |phase, deadline| {
            if !matches!(phase, Browser::Waiting { .. })
                || service_now >= *deadline
                || expires_at_ms > *deadline
            {
                return Err(InvalidTransition);
            }
            *phase = Browser::CodeSaved;
            *deadline = expires_at_ms;
            Ok(())
        }),
        Change::ShortenCompletion { expires_at_ms } => browser(operation, |phase, deadline| {
            if !matches!(phase, Browser::CodeSaved) || expires_at_ms > *deadline {
                return Err(InvalidTransition);
            }
            *deadline = expires_at_ms;
            Ok(())
        }),
        Change::MarkCompletion => browser(operation, |phase, deadline| {
            if !matches!(phase, Browser::CodeSaved) || service_now >= *deadline {
                return Err(InvalidTransition);
            }
            *phase = Browser::CompletionMayHaveBeenSent;
            Ok(())
        }),
        Change::CompletionNotSent => browser(operation, |phase, _| {
            if !matches!(phase, Browser::CompletionMayHaveBeenSent) {
                return Err(InvalidTransition);
            }
            *phase = Browser::CodeSaved;
            Ok(())
        }),
        Change::SaveProof { expires_at_ms } => browser(operation, |phase, deadline| {
            if !matches!(phase, Browser::CompletionMayHaveBeenSent)
                || service_now >= *deadline
                || service_now >= expires_at_ms
            {
                return Err(InvalidTransition);
            }
            *phase = Browser::ProofSaved;
            *deadline = expires_at_ms;
            Ok(())
        }),
        Change::RememberChallenge {
            approval_generation,
            last_approver_warning,
        } => {
            challenge_window(&operation.step).ok_or(InvalidTransition)?;
            freeze_generation(operation, approval_generation, last_approver_warning)
        }
        Change::InstallChallenge {
            review,
            last_approver_warning,
        } => {
            let proof_expires_at_ms = challenge_window(&operation.step).ok_or(InvalidTransition)?;
            let challenge_deadline: u64 = review
                .challenge
                .expires_at_ms
                .parse()
                .map_err(|_| InvalidTransition)?;
            if service_now >= review.expires_at_ms
                || review.expires_at_ms != proof_expires_at_ms.min(challenge_deadline)
            {
                return Err(InvalidTransition);
            }
            freeze_generation(
                operation,
                review.challenge.target_approval_generation.clone(),
                last_approver_warning,
            )?;
            operation.step = Step::Review {
                proof_expires_at_ms,
                current: Some(review),
            };
            Ok(())
        }
        Change::Reserve {
            challenge_id,
            review,
        } => {
            let Step::Review {
                proof_expires_at_ms,
                current,
            } = &operation.step
            else {
                return Err(InvalidTransition);
            };
            let current = current.as_ref().ok_or(ReviewChanged)?;
            if challenge_id != current.challenge.challenge_id || review != current.value {
                return Err(ReviewChanged);
            }
            if service_now >= current.expires_at_ms {
                return Err(InvalidTransition);
            }
            operation.step = Step::Confirming {
                proof_expires_at_ms: *proof_expires_at_ms,
                review: current.clone(),
            };
            Ok(())
        }
        Change::OpenFirstAttempt { body_sha256, time } => {
            let Step::Confirming {
                proof_expires_at_ms,
                review,
            } = &operation.step
            else {
                return Err(InvalidTransition);
            };
            if service_now >= review.expires_at_ms || time.elapsed_ms != 0 {
                return Err(InvalidTransition);
            }
            operation.step = Step::Removing {
                proof_expires_at_ms: *proof_expires_at_ms,
                review: review.clone(),
                send: RemovalOtherSend {
                    body_sha256,
                    time,
                    attempt: 1,
                    open: true,
                    outcome: Outcome::NotDecided,
                },
            };
            Ok(())
        }
        Change::OpenLaterAttempt { sign_in, time } => {
            let Step::Removing { review, send, .. } = &mut operation.step else {
                return Err(InvalidTransition);
            };
            if send.open
                || sign_in.account_id != operation.sign_in.account_id
                || (send.outcome == Outcome::NotDecided && service_now >= review.expires_at_ms)
                || time.elapsed_ms >= 24 * 60 * 60 * 1000
            {
                return Err(InvalidTransition);
            }
            update_send_time(send, time)?;
            send.attempt = send.attempt.checked_add(1).ok_or(InvalidTransition)?;
            send.open = true;
            operation.sign_in = sign_in;
            Ok(())
        }
        Change::RecordSendTime(time) => {
            let Step::Removing { send, .. } = &mut operation.step else {
                return Err(InvalidTransition);
            };
            update_send_time(send, time)
        }
        Change::CloseAttempt(outcome) => {
            let Step::Removing { send, .. } = &mut operation.step else {
                return Err(InvalidTransition);
            };
            close_attempt(send, outcome)
        }
        Change::CloseAttemptWithTime { outcome, time } => {
            let Step::Removing { send, .. } = &mut operation.step else {
                return Err(InvalidTransition);
            };
            update_send_time(send, time)?;
            close_attempt(send, outcome)
        }
        Change::RemovalChanged => removal_changed(operation, now_ms),
        Change::AccountOrActorLeft => {
            leave(operation, now_ms);
            Ok(())
        }
        Change::Cancel if matches!(operation.step, Step::Browser { .. } | Step::Review { .. }) => {
            finish(operation, Finished::Cancelled, now_ms);
            Ok(())
        }
        Change::Expire if !matches!(&operation.step, Step::Removing { send, .. } if send.open || send.outcome == Outcome::Unknown) =>
        {
            finish(operation, Finished::Expired, now_ms);
            Ok(())
        }
        Change::ExpiredAnswer if matches!(&operation.step, Step::Removing { send, .. } if send.open && send.outcome == Outcome::NotDecided) =>
        {
            finish(operation, Finished::Expired, now_ms);
            Ok(())
        }
        Change::VerifiedResendExpired(time) => {
            let Step::Removing { send, .. } = &mut operation.step else {
                return Err(InvalidTransition);
            };
            if !send.open
                || send.outcome != Outcome::Unknown
                || send.attempt <= 1
                || time.first_service_ms.is_none()
            {
                return Err(InvalidTransition);
            }
            update_send_time(send, time)?;
            finish(operation, Finished::Expired, now_ms);
            Ok(())
        }
        Change::Refuse {
            reason,
            retry_at_ms,
        } if !matches!(&operation.step, Step::Removing { send, .. } if send.outcome == Outcome::Unknown) =>
        {
            if retry_at_ms.is_some() && reason != RemovalOtherRefusal::RateLimited {
                return Err(InvalidTransition);
            }
            finish(
                operation,
                Finished::Refused {
                    reason,
                    retry_at_ms,
                },
                now_ms,
            );
            Ok(())
        }
        Change::Unconfirmed => {
            let Step::Removing { review, send, .. } = &operation.step else {
                return Err(InvalidTransition);
            };
            if send.open || send.outcome != Outcome::Unknown {
                return Err(InvalidTransition);
            }
            finish(
                operation,
                Finished::Unconfirmed {
                    set: review.set.clone(),
                },
                now_ms,
            );
            Ok(())
        }
        Change::Decide(decision) => {
            let Step::Removing { review, send, .. } = &operation.step else {
                return Err(InvalidTransition);
            };
            if !send.open {
                return Err(InvalidTransition);
            }
            finish(
                operation,
                Finished::Decided {
                    decision,
                    removal_id: review.challenge.removal_id.clone(),
                    approval_generation: review.challenge.target_approval_generation.clone(),
                    set: review.set.clone(),
                },
                now_ms,
            );
            Ok(())
        }
        Change::PromoteRemoved(view) => promote(operation, &view),
        _ => Err(InvalidTransition),
    }
}

fn browser(
    operation: &mut RemovalOtherOperation,
    change: impl FnOnce(&mut Browser, &mut u64) -> Transition,
) -> Transition {
    let Step::Browser {
        phase,
        expires_at_ms,
        ..
    } = &mut operation.step
    else {
        return Err(InvalidTransition);
    };
    change(phase, expires_at_ms)
}

fn challenge_window(step: &Step) -> Option<u64> {
    match step {
        Step::Browser {
            phase: Browser::ProofSaved,
            expires_at_ms,
            ..
        } => Some(*expires_at_ms),
        Step::Review {
            proof_expires_at_ms,
            current: None,
        } => Some(*proof_expires_at_ms),
        _ => None,
    }
}

fn freeze_generation(
    operation: &mut RemovalOtherOperation,
    generation: String,
    warning: bool,
) -> Transition {
    if operation
        .approval_generation
        .as_ref()
        .is_some_and(|frozen| *frozen != generation)
    {
        return Err(RemovalOtherWriteResult::TargetChanged);
    }
    operation.approval_generation = Some(generation);
    operation.last_approver_warning |= warning;
    Ok(())
}

fn update_send_time(send: &mut RemovalOtherSend, time: RemovalOtherSendTime) -> Transition {
    if time.first_local_ms != send.time.first_local_ms
        || time.elapsed_ms < send.time.elapsed_ms
        || (send.time.first_service_ms.is_some()
            && time.first_service_ms != send.time.first_service_ms)
    {
        return Err(InvalidTransition);
    }
    send.time = time;
    Ok(())
}

fn close_attempt(send: &mut RemovalOtherSend, outcome: Outcome) -> Transition {
    if !send.open || (send.outcome == Outcome::Unknown && outcome != Outcome::Unknown) {
        return Err(InvalidTransition);
    }
    send.open = false;
    send.outcome = outcome;
    Ok(())
}

fn removal_changed(operation: &mut RemovalOtherOperation, now_ms: u64) -> Transition {
    let Step::Removing {
        proof_expires_at_ms,
        send,
        ..
    } = &operation.step
    else {
        return Err(InvalidTransition);
    };
    if !send.open || send.outcome != Outcome::NotDecided {
        return Err(InvalidTransition);
    }
    if operation.account_left {
        finish(
            operation,
            Finished::Refused {
                reason: RemovalOtherRefusal::AccountChanged,
                retry_at_ms: None,
            },
            now_ms,
        );
    } else if operation.time.service_time_ms >= *proof_expires_at_ms {
        finish(operation, Finished::Expired, now_ms);
    } else {
        // The entire challenge and its reservation and send fact leave together.
        operation.step = Step::Review {
            proof_expires_at_ms: *proof_expires_at_ms,
            current: None,
        };
        operation.schedules.remove(&RemovalOtherRequest::FinalPost);
        operation.schedules.remove(&RemovalOtherRequest::TimeCheck);
    }
    Ok(())
}

pub(super) fn leave(operation: &mut RemovalOtherOperation, now_ms: u64) {
    operation.account_left = true;
    if !matches!(operation.step, Step::Removing { .. }) {
        finish(
            operation,
            Finished::Refused {
                reason: RemovalOtherRefusal::AccountChanged,
                retry_at_ms: None,
            },
            now_ms,
        );
    }
}

fn finish(operation: &mut RemovalOtherOperation, finished: Finished, now_ms: u64) {
    operation.step = Step::Finished(finished);
    operation.finished_at_ms = Some(now_ms);
}

pub(super) fn promote(operation: &mut RemovalOtherOperation, view: &RemovalView) -> Transition {
    let Step::Finished(Finished::Decided {
        decision,
        removal_id,
        approval_generation,
        ..
    }) = &mut operation.step
    else {
        return Err(InvalidTransition);
    };
    let target = &operation.claim.target.keys;
    if *decision != RemovalOtherDecision::Retiring
        || view.state != "removed"
        || view.kind != "revoke"
        || view.account != operation.sign_in.account_id
        || view.removal_id != *removal_id
        || view.target_roster != "rendezvous"
        || view.target_device_id != target.x25519_pubkey_hex
        || view.x25519_pubkey_hex.as_ref() != Some(&target.x25519_pubkey_hex)
        || view.ed25519_pubkey_hex != target.ed25519_pubkey_hex
        || view.target_approval_generation != *approval_generation
        || view.validate().is_err()
    {
        return Err(InvalidTransition);
    }
    // Keep the original finish time: the service already decided at retiring.
    *decision = RemovalOtherDecision::Removed;
    Ok(())
}
