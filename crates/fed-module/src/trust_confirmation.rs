use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use serde_json::json;
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};

use crate::{cpair_runtime::presence_unavailable_is_platform_absence, sharing::error};

pub(crate) const TYPED_REQUIRED: &str = "fed_operator_typed_confirmation_required";
pub(crate) const STALE: &str = "fed_operator_confirmation_stale";
const MAX_PENDING: usize = 128;

pub(crate) struct Ticket {
    binding: String,
    expires: Instant,
}

impl Ticket {
    pub(crate) fn matches(&self, binding: &str) -> bool {
        Instant::now() < self.expires && self.binding == binding
    }
}

static TICKETS: LazyLock<Mutex<HashMap<String, Ticket>>> = LazyLock::new(Mutex::default);

pub(crate) fn stale() -> HandlerOutcome {
    error(
        STALE,
        "confirmation expired or the requested change no longer matches; start over",
    )
}

pub(crate) fn claim(token: &str) -> Result<Ticket, HandlerOutcome> {
    let ticket = TICKETS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(token);
    match ticket {
        Some(ticket) if Instant::now() < ticket.expires => Ok(ticket),
        _ => Err(stale()),
    }
}

pub(crate) fn authorize(
    result: Result<(), OperatorConfirmError>,
    summary: &str,
    binding: String,
    typed: Option<&Ticket>,
) -> Result<(), HandlerOutcome> {
    if typed.is_some_and(|ticket| !ticket.matches(&binding)) {
        return Err(stale());
    }
    match result {
        Ok(()) => Ok(()),
        Err(refusal) if presence_unavailable_is_platform_absence(&refusal) => {
            if typed.is_some() {
                return Ok(());
            }
            let mut tickets = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            tickets.retain(|_, ticket| ticket.expires > now);
            if tickets.len() >= MAX_PENDING {
                return Err(error(
                    "fed_operator_confirmation_backoff",
                    "too many pending confirmations",
                ));
            }
            let token = format!("{:032x}", rand::random::<u128>());
            tickets.insert(
                token.clone(),
                Ticket {
                    binding,
                    expires: now + Duration::from_secs(120),
                },
            );
            Err(HandlerOutcome::ErrorWithDetail {
                code: TYPED_REQUIRED.into(),
                message: "this platform requires typed operator confirmation".into(),
                detail: json!({"summary": summary, "confirm": token}),
            })
        }
        Err(OperatorConfirmError::Backoff {
            retry_after_ms: Some(ms),
        }) => Err(HandlerOutcome::ErrorWithDetail {
            code: "fed_operator_confirmation_backoff".into(),
            message: "operator confirmation is backed off; no change made".into(),
            detail: json!({"retry_after_ms": ms}),
        }),
        Err(OperatorConfirmError::Backoff {
            retry_after_ms: None,
        }) => Err(error(
            "fed_operator_confirmation_backoff",
            "operator confirmation is backed off; no change made",
        )),
        Err(_) => Err(error(
            "fed_operator_confirmation_refused",
            "operator confirmation declined or unavailable; no change made",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_confirmation_expires_after_two_minutes() {
        let before = Instant::now();
        let Err(HandlerOutcome::ErrorWithDetail { detail, .. }) = authorize(
            Err(OperatorConfirmError::PresenceUnsupportedPlatform),
            "Authorize?",
            "binding".into(),
            None,
        ) else {
            panic!("expected a typed confirmation")
        };
        let token = detail["confirm"].as_str().unwrap();
        {
            let mut tickets = TICKETS.lock().unwrap();
            let ticket = tickets.get_mut(token).unwrap();
            assert!(ticket.expires >= before + Duration::from_secs(120));
            assert!(ticket.expires <= Instant::now() + Duration::from_secs(120));
            ticket.expires = before;
        }
        assert!(matches!(claim(token), Err(HandlerOutcome::Error { code, .. }) if code == STALE));
        assert!(!TICKETS.lock().unwrap().contains_key(token));
    }
}
