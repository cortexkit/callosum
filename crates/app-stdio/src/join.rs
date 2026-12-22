//! Joining an account: the enrollment exchange, up to the approval by a person.

use std::{sync::Arc, time::Duration};

use cortexkit_fed_client::enrollment::{
    EnrollmentClient, EnrollmentError, EnrollmentOutcome, StartEnrollment, TerminalReason,
};
use fed_core::identity::DeviceKeypair;
use serde_json::json;

use crate::{
    memory::MemoryStore,
    protocol::{Fault, Join, Replies},
};

/// Longest run of token characters let through in a message of the library.
const LONGEST_PLAIN_RUN: usize = 23;

pub(crate) fn client(
    store: &Arc<MemoryStore>,
    identity: &Arc<DeviceKeypair>,
    allow_plain_http: bool,
) -> EnrollmentClient {
    EnrollmentClient::new(
        store.clone(),
        store.clone(),
        identity.clone(),
        identity.clone(),
        None,
    )
    .with_insecure_http(allow_plain_http)
}

/// Enroll and wait, for as long as it takes, until the device is active.
pub(crate) async fn enroll(
    client: &EnrollmentClient,
    request: &Join,
    replies: &Replies,
) -> Result<(), Fault> {
    let fault = |error| join_fault(error, request);
    let mut outcome = client
        .start(StartEnrollment {
            control_url: request.control_url.clone(),
            account_id: request.account_id.clone(),
            account_token: request.account_token.clone(),
            device_name: request.device_name.clone(),
            platform: std::env::consts::OS.into(),
            // An app that only dials others claims no capability.
            capabilities: vec![],
            signin_context: request.signin_context.clone(),
            dev_operator_secret: None,
        })
        .await
        .map_err(fault)?;
    let mut announced = false;
    loop {
        let (retry_after_s, poll_errors) = match outcome {
            EnrollmentOutcome::Active { .. } => return Ok(()),
            EnrollmentOutcome::Pending {
                enrollment,
                code,
                retry_after_s,
                poll_errors,
            } => {
                if !announced {
                    announced = true;
                    replies
                        .event(json!({
                            "state": "pending",
                            "code": code,
                            "enrollment_id": enrollment.enrollment_id,
                        }))
                        .await;
                }
                (retry_after_s, poll_errors)
            }
        };
        tokio::time::sleep(Duration::from_secs(retry_after_s)).await;
        outcome = client
            .poll(Some(&request.control_url), poll_errors)
            .await
            .map_err(fault)?
            .ok_or_else(|| Fault::new("join_failed", "the pending request is gone"))?;
    }
}

fn join_fault(error: EnrollmentError, request: &Join) -> Fault {
    let secrets: Vec<&str> = [
        Some(&request.account_token),
        request.signin_context.as_ref(),
    ]
    .into_iter()
    .flatten()
    .map(String::as_str)
    .collect();
    // The service's own text can repeat what was sent to it, so only its
    // error code is passed on, and only if it looks like one.
    let refusal = |status: u16, code: Option<&str>| {
        let code = code
            .filter(|code| is_service_code(code, &secrets))
            .unwrap_or("no readable error code");
        Fault::new(
            "join_refused",
            format!("the account service refused: {code} (HTTP {status})"),
        )
    };
    match error {
        EnrollmentError::StartRefusal { status, detail, .. } => {
            refusal(status, start_refusal_code(&detail))
        }
        EnrollmentError::Refusal { code, status, .. } => refusal(status, Some(&code)),
        EnrollmentError::Terminal { reason, .. } => {
            let why = match reason {
                TerminalReason::Cancelled | TerminalReason::AlreadyCancelled => {
                    "the request was denied or withdrawn"
                }
                TerminalReason::Refused => "the service couldn't make this device active",
                TerminalReason::AccountNotActive => "the account isn't active",
                TerminalReason::AccountDeleted => "the account was deleted",
                TerminalReason::AccountDeletionPending => "the account is waiting to be deleted",
                TerminalReason::NotFound => "the service no longer knows the request",
                _ => "the request ended",
            };
            Fault::new("join_ended", why)
        }
        EnrollmentError::Transport => Fault::new(
            "account_service_unreachable",
            "the account service couldn't be reached",
        ),
        other => Fault::new("join_failed", scrub(&other.to_string(), &secrets)),
    }
}

/// The code in a start refusal, whose detail is the reply's text cut to a
/// fixed length, so it may no longer parse as JSON.
fn start_refusal_code(detail: &str) -> Option<&str> {
    let rest = detail.strip_prefix("{\"error\":\"")?;
    Some(rest.split_once('"')?.0)
}

fn is_service_code(code: &str, secrets: &[&str]) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !secrets.iter().any(|secret| secret.contains(code))
}

/// Remove the request's secrets from a message, and every long run of the
/// characters tokens are made of, which can be a token of the service.
fn scrub(text: &str, secrets: &[&str]) -> String {
    const REMOVED: &str = "[removed]";
    let mut text = text.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        text = text.replace(secret, REMOVED);
    }
    let is_token = |c: char| c.is_ascii_alphanumeric() || "-_.+=~".contains(c);
    let mut clean = String::new();
    let mut rest = text.as_str();
    while let Some(first) = rest.chars().next() {
        let end = rest
            .find(|c| is_token(c) != is_token(first))
            .unwrap_or(rest.len());
        let (run, after) = rest.split_at(end);
        clean.push_str(if is_token(first) && run.len() > LONGEST_PLAIN_RUN {
            REMOVED
        } else {
            run
        });
        rest = after;
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join() -> Join {
        Join {
            control_url: "https://service.example".into(),
            account_id: "example".into(),
            account_token: "short_token".into(),
            device_name: "Example desk".into(),
            signin_context: Some("short_context".into()),
        }
    }

    #[test]
    fn a_refusal_passes_on_the_service_code_but_never_a_secret() {
        for (detail, expected) in [
            (
                r#"{"error":"auth_failed","message":"no short_token"}"#,
                "auth_failed",
            ),
            (r#"{"error":"short_token","message":"x"}"#, "no readable"),
            (r#"{"error":"short_conte","message":"x"}"#, "no readable"),
            ("short_token", "no readable"),
        ] {
            let fault = join_fault(
                EnrollmentError::StartRefusal {
                    stage: "enrollment",
                    status: 401,
                    detail: detail.into(),
                },
                &join(),
            );
            let text = format!("{fault:?}");
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains("short_"), "{text}");
        }
    }

    #[test]
    fn library_messages_lose_secrets_and_token_like_runs() {
        let device_token = "eyJhbGciOiJub25lIn0.eyJleGFtcGxlIjp0cnVlfQ";
        let text = format!("bad `short_context` and {device_token}, sorry");
        assert_eq!(
            scrub(&text, &["short_token", "short_context"]),
            "bad `[removed]` and [removed], sorry"
        );
    }
}
