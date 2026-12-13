use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use serde_json::json;
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use tokio_util::sync::CancellationToken;

use crate::{cpair_runtime::presence_unavailable_is_platform_absence, sharing::error};

pub(crate) const TYPED_REQUIRED: &str = "fed_operator_typed_confirmation_required";
pub(crate) const STALE: &str = "fed_operator_confirmation_stale";
const MAX_PENDING: usize = 128;
/// The daemon refuses an operator prompt longer than this, in Unicode
/// scalars.
pub(crate) const MAX_PROMPT_CHARS: usize = 200;

/// A daemon-stamped desktop route is trusted only until that route ends.
pub(crate) fn trusted_desktop_route(
    app_route: Option<CancellationToken>,
) -> Result<CancellationToken, HandlerOutcome> {
    app_route
        .filter(|route| !route.is_cancelled())
        .ok_or_else(crate::sharing::app_only)
}

/// A prompt that names things the operator chose or the account supplied,
/// made to fit [`MAX_PROMPT_CHARS`]. `render` builds the text from the names,
/// in the order given. While the text is too long, the name shown longest
/// (the first of equals) loses its last character behind an ellipsis, one
/// at a time. Only names shrink: the code, keys and the access described
/// stay whole. A text that can't fit even with every name cut to one
/// character is returned at that shortest.
pub(crate) fn fit_prompt(names: &[&str], render: impl Fn(&[String]) -> String) -> String {
    let names: Vec<Vec<char>> = names.iter().map(|name| name.chars().collect()).collect();
    let mut kept: Vec<usize> = names.iter().map(Vec::len).collect();
    let shown = |kept: &[usize]| -> Vec<String> {
        names
            .iter()
            .zip(kept)
            .map(|(name, &kept)| {
                let mut shown: String = name[..kept].iter().collect();
                if kept < name.len() {
                    shown.push('…');
                }
                shown
            })
            .collect()
    };
    loop {
        let text = render(&shown(&kept));
        if text.chars().count() <= MAX_PROMPT_CHARS {
            return text;
        }
        let longest = kept
            .iter()
            .enumerate()
            .filter(|(_, &kept)| kept > 1)
            .map(|(index, &kept)| (kept + usize::from(kept < names[index].len()), index))
            .max_by_key(|&(length, index)| (length, std::cmp::Reverse(index)));
        let Some((_, index)) = longest else {
            return text;
        };
        kept[index] -= 1;
    }
}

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
        Err(OperatorConfirmError::PresenceAppOnly) => Err(crate::sharing::app_only()),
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
    fn fit_prompt_shortens_the_longest_name_first_and_keeps_the_rest() {
        let render = |names: &[String]| {
            format!(
                "Pair \"{}\" with \"{}\"? Code 123 456. {}",
                names[0],
                names[1],
                "x".repeat(150)
            )
        };
        let text = fit_prompt(&["Phone", "A computer with a long name"], render);
        assert_eq!(text.chars().count(), MAX_PROMPT_CHARS);
        assert!(
            text.starts_with("Pair \"Phone\" with \"A computer"),
            "{text}"
        );
        assert!(text.contains("…\"? Code 123 456."), "{text}");
        // A text that already fits is left as it is.
        assert_eq!(
            fit_prompt(&["Phone"], |names| format!("Pair {}?", names[0])),
            "Pair Phone?"
        );
    }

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

    /// At the Locked safety level the daemon refuses without prompting; the
    /// trust edit reports where to approve instead of a generic refusal. Any
    /// other prompt failure keeps its code.
    #[test]
    fn app_only_refusal_reports_the_app_sentence() {
        match authorize(
            Err(OperatorConfirmError::PresenceAppOnly),
            "Authorize?",
            "binding".into(),
            None,
        ) {
            Err(HandlerOutcome::Error { code, message }) => {
                assert_eq!(code, "fed_operator_app_only");
                assert_eq!(
                    message,
                    "This computer's safety level allows this change only from the Alfonso app."
                );
            }
            other => panic!("unexpected refusal: {other:?}"),
        }
        assert!(
            matches!(
                authorize(
                    Err(OperatorConfirmError::Declined),
                    "Authorize?",
                    "binding".into(),
                    None,
                ),
                Err(HandlerOutcome::Error { code, .. })
                    if code == "fed_operator_confirmation_refused"
            ),
            "declines keep their code"
        );
    }
}
