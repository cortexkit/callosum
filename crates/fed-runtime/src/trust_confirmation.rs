use std::{
    collections::HashMap,
    fmt,
    sync::{LazyLock, Mutex},
    time::Duration,
};

use cortexkit_causes::{CauseList, Phrase, Text, Value};
use fed_core::identity::PublicKey;
use serde_json::json;
use subc_client_rs::{HandlerOutcome, OperatorConfirmError, OperatorQuestion};
use subc_protocol::approver::ApproverPairing;
use tokio_util::sync::CancellationToken;

use crate::{
    approval_public_key::ApprovalKey, cpair_runtime::presence_unavailable_is_platform_absence,
    runtime::wake::Deadline, sharing::error,
};

pub const TYPED_REQUIRED: &str = "fed_operator_typed_confirmation_required";
pub const STALE: &str = "fed_operator_confirmation_stale";
const MAX_PENDING: usize = 128;

/// A question keeps its complete English even when a value cannot be translated.
#[derive(Clone)]
pub struct Question {
    english: String,
    words: Option<Text>,
    approver: Option<EnrollmentApprover>,
}

#[derive(Clone)]
enum EnrollmentApprover {
    Pairing(ApproverPairing),
    LocalKey(String),
    PlaceAdder,
}

impl Question {
    pub(crate) fn new(
        code: &str,
        english: impl Into<String>,
        values: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> Self {
        static CATALOG: LazyLock<CauseList> = LazyLock::new(|| {
            fed_core::causes::CAUSES.to_list_with_phrases(fed_core::phrases::PHRASES)
        });
        let phrase = values
            .into_iter()
            .fold(Phrase::new(code), |phrase, (name, value)| {
                phrase.with_value(name, value)
            });
        let text = Text::Phrase(phrase);
        Self {
            english: english.into(),
            words: CATALOG.allows_text(&text).is_ok().then_some(text),
            approver: None,
        }
    }

    pub(crate) fn with_approver_pairing(mut self, device: PublicKey, may_add: Vec<String>) -> Self {
        self.approver = Some(EnrollmentApprover::Pairing(ApproverPairing::new(
            device.to_hex(),
            may_add,
        )));
        self
    }

    pub(crate) fn with_approver_key(mut self, key: &ApprovalKey) -> Self {
        self.approver = Some(EnrollmentApprover::LocalKey(key.fingerprint()));
        self
    }

    pub(crate) fn with_approver_place_adder(mut self) -> Self {
        self.approver = Some(EnrollmentApprover::PlaceAdder);
        self
    }

    pub fn english(&self) -> &str {
        &self.english
    }

    pub fn words(&self) -> Option<&Text> {
        self.words.as_ref()
    }

    pub(crate) fn words_value(&self) -> Option<serde_json::Value> {
        self.words
            .as_ref()
            .and_then(|words| serde_json::to_value(words).ok())
    }

    /// The question for the service about pairing or a device's access, with its phrase for
    /// the person's language.
    pub fn enrollment(&self) -> OperatorQuestion {
        let question = self.asked().enrollment();
        // The SDK omits enrollment metadata for a service that doesn't support it.
        match &self.approver {
            Some(EnrollmentApprover::Pairing(pairing)) => {
                question.approver_pairing(pairing.clone())
            }
            Some(EnrollmentApprover::LocalKey(fingerprint)) => {
                question.approver_key(fingerprint.clone())
            }
            Some(EnrollmentApprover::PlaceAdder) => question.place_adder(),
            None => question,
        }
    }

    /// The question for the service about one named management operation.
    pub fn operation(&self, operation: &str) -> OperatorQuestion {
        self.asked().operation(operation)
    }

    fn asked(&self) -> OperatorQuestion {
        let question = OperatorQuestion::new(self.english());
        match self.words_value() {
            Some(words) => question.words(words),
            None => question,
        }
    }
}

pub fn start_anew_question() -> Question {
    Question::new(
        "start_as_new_computer",
        "Give this computer a new identity in Connected Devices? Every pairing on it ends.",
        [],
    )
}

impl AsRef<str> for Question {
    fn as_ref(&self) -> &str {
        self.english()
    }
}

impl fmt::Debug for Question {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A typed retry compares the pending edit's debug form with the one
        // already shown, so keep only the original English in that comparison.
        self.english.fmt(out)
    }
}
/// A device class as a question names it.
pub(crate) fn a_device(class: &str) -> &str {
    match class {
        "phone" => "a phone",
        "sim" => "a simulated phone",
        "app" => "an app",
        "computer" => "a computer",
        other => other,
    }
}

/// The daemon refuses an operator prompt longer than this, in Unicode
/// scalars.
pub(crate) const MAX_PROMPT_CHARS: usize = 200;

pub const REFUSED: &str = "fed_operator_confirmation_refused";
pub const BACKOFF: &str = "fed_operator_confirmation_backoff";

/// What stays true after most refusals.
pub(crate) const NO_CHANGE: &str = "No change was made.";

/// `passwd` alone would ask for the old password, which such an account can't
/// answer. A server that allows logins with a password accepts the new one, too.
const NO_PASSWORD: &str = if cfg!(target_os = "linux") {
    "Your account on this computer has no password, so nobody can confirm that it's you. Set a long one with sudo passwd $USER, then try again."
} else {
    "Your account on this computer has no password, so nobody can confirm that it's you. Set one in the system's settings, then try again."
};

/// Why the person didn't confirm: the `detail.reason` that apps match on, and
/// the sentence a person reads. The reasons are a closed list that
/// `docs/push-wire.md` publishes. Every sentence lives here and nowhere else.
fn reason_and_sentence(refusal: &OperatorConfirmError) -> (&'static str, String) {
    use OperatorConfirmError as E;
    let (reason, sentence) = match refusal {
        E::Declined => ("declined", "You declined."),
        // The daemon holds new questions back for a short time after a
        // person's decline, so the decline is still the reason.
        E::Backoff { retry_after_ms } => {
            let wait = match retry_after_ms.map(|ms| ms.div_ceil(1000).max(1)) {
                Some(1) => "in 1 second".to_owned(),
                Some(seconds) => format!("in {seconds} seconds"),
                None => "in a moment".to_owned(),
            };
            return (
                "declined",
                format!("You declined a moment ago, so this computer didn't ask again. Try again {wait}."),
            );
        }
        E::PresenceSetupRequired => (
            "setup_required",
            "This computer can't ask whether it's you yet. Run ck setup operator-prompt, then try again.",
        ),
        E::PresenceAccountWithoutPassword => ("account_without_password", NO_PASSWORD),
        E::PresenceTimedOut => (
            "timed_out",
            "Nobody answered the question on this computer in time.",
        ),
        E::PresenceBusy => (
            "busy",
            "Another question is open on this computer. Answer that one first, then try again.",
        ),
        E::ConnectionLost => (
            "connection_lost",
            "The CortexKit service on this computer didn't answer.",
        ),
        // Everything else, including variants the SDK adds later. Why the
        // question couldn't be asked isn't known, so nothing is guessed.
        _ => (
            "unavailable",
            "This computer couldn't ask whether it's you.",
        ),
    };
    (reason, sentence.to_owned())
}

/// The answer to a caller whose change the person didn't confirm. `after` is
/// the sentence that says what stays true now. Never call this for an answer
/// that may still be confirmed by typing (see [`authorize`]).
pub fn refused(refusal: &OperatorConfirmError, after: &str) -> HandlerOutcome {
    let OperatorConfirmError::Backoff { retry_after_ms } = refusal else {
        return refused_attempt(refusal, after);
    };
    let (reason, sentence) = reason_and_sentence(refusal);
    let mut detail = json!({"reason": reason});
    if let Some(ms) = retry_after_ms {
        detail["retry_after_ms"] = json!(ms);
    }
    HandlerOutcome::ErrorWithDetail {
        code: BACKOFF.into(),
        message: format!("{sentence} {after}"),
        detail,
    }
}

/// Like [`refused`], for a pairing attempt that the missing confirmation
/// ended. Waiting can't reopen it, so a backoff has the refused code too.
/// Where only the app may approve, the answer has its own code instead.
pub(crate) fn refused_attempt(refusal: &OperatorConfirmError, after: &str) -> HandlerOutcome {
    if matches!(refusal, OperatorConfirmError::PresenceAppOnly) {
        return crate::sharing::app_only();
    }
    let (reason, sentence) = reason_and_sentence(refusal);
    HandlerOutcome::ErrorWithDetail {
        code: REFUSED.into(),
        message: format!("{sentence} {after}"),
        detail: json!({"reason": reason}),
    }
}

/// Starting over predates the shared confirmation codes. Keep its wire codes
/// while explaining why the question was refused or couldn't be asked.
pub fn start_anew_refused(refusal: &OperatorConfirmError) -> HandlerOutcome {
    if matches!(refusal, OperatorConfirmError::PresenceAppOnly) {
        return crate::sharing::app_only();
    }
    let (reason, sentence) = reason_and_sentence(refusal);
    let code = if reason == "declined" {
        "approval_declined"
    } else {
        "approval_unavailable"
    };
    error(code, &format!("{sentence} {NO_CHANGE}"))
}

/// The Locked safety level refused to ask a terminal about pairing a computer.
/// A computer without a screen can have nothing that may answer instead, and
/// then only another level leads on. `can_approve` says whether a paired device
/// could answer; `None` means that this couldn't be read, so nothing is claimed.
pub(crate) fn pairing_app_only(can_approve: Option<bool>) -> HandlerOutcome {
    let mut message =
        "At the safety level Locked, this can be confirmed only in the Alfonso app or on a phone"
            .to_owned();
    message.push_str(if can_approve == Some(false) {
        ", and none is paired with this computer yet. Choose another level first with ck safety, pair, then go back to Locked."
    } else {
        "."
    });
    error(crate::sharing::APP_ONLY, &message)
}

/// Whether the message of a refusal with this code is written for the person
/// who ran the command, so that a terminal shows it without the code.
pub fn speaks_to_person(code: &str) -> bool {
    matches!(
        code,
        REFUSED
            | BACKOFF
            | STALE
            | crate::sharing::APP_ONLY
            | "fed_app_only"
            | "fed_prompt_too_long"
    )
}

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
/// character and its ellipsis is returned at that shortest.
pub(crate) fn fit_prompt<T: AsRef<str>>(names: &[&str], render: impl Fn(&[String]) -> T) -> T {
    fit_prompt_names(names, 2, names.len(), render)
}

/// Fit names without cutting below `minimum` displayed characters. Cut the
/// first `first` names before touching the rest.
pub(crate) fn fit_prompt_names<T: AsRef<str>>(
    names: &[&str],
    minimum: usize,
    first: usize,
    render: impl Fn(&[String]) -> T,
) -> T {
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
        if text.as_ref().chars().count() <= MAX_PROMPT_CHARS {
            return text;
        }
        let longest = kept
            .iter()
            .enumerate()
            .map(|(index, &kept)| (kept + usize::from(kept < names[index].len()), index))
            .filter(|&(length, _)| length > minimum)
            .max_by_key(|&(length, index)| (index < first, length, std::cmp::Reverse(index)));
        let Some((_, index)) = longest else {
            return text;
        };
        kept[index] -= 1;
    }
}

pub(crate) fn known_platform_name(platform: &str) -> Option<&'static str> {
    Some(match platform {
        "ios" => "iOS",
        "android" => "Android",
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        "unknown" => "unknown system",
        _ => return None,
    })
}

pub(crate) struct Ticket {
    binding: String,
    expires: Deadline,
}

impl Ticket {
    pub(crate) fn matches(&self, binding: &str) -> bool {
        !self.expires.passed() && self.binding == binding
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
        Some(ticket) if !ticket.expires.passed() => Ok(ticket),
        _ => Err(stale()),
    }
}

pub(crate) fn authorize(
    result: Result<(), OperatorConfirmError>,
    summary: &Question,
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
            tickets.retain(|_, ticket| !ticket.expires.passed());
            if tickets.len() >= MAX_PENDING {
                return Err(error(BACKOFF, "too many pending confirmations"));
            }
            let token = format!("{:032x}", rand::random::<u128>());
            tickets.insert(
                token.clone(),
                Ticket {
                    binding,
                    expires: Deadline::after(Duration::from_secs(120)),
                },
            );
            Err(HandlerOutcome::ErrorWithDetail {
                code: TYPED_REQUIRED.into(),
                message: "this platform requires typed operator confirmation".into(),
                detail: json!({"summary": summary.english(), "confirm": token}),
            })
        }
        Err(refusal) => Err(refused(&refusal, NO_CHANGE)),
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;

    #[track_caller]
    pub(crate) fn assert_enrollment_matches(
        summary: &Question,
        decorate: impl FnOnce(OperatorQuestion) -> OperatorQuestion,
    ) {
        // The SDK exposes the finished question's fields through Debug, not getters.
        let expected = decorate(summary.asked().enrollment());
        assert_eq!(
            format!("{:?}", summary.enrollment()),
            format!("{expected:?}")
        );
        assert_eq!(format!("{summary:?}"), format!("{:?}", summary.english()));
    }

    #[track_caller]
    pub(crate) fn assert_pairing_enrollment(
        summary: &Question,
        device: PublicKey,
        may_add: &[&str],
    ) {
        assert_enrollment_matches(summary, |question| {
            question.approver_pairing(ApproverPairing::new(
                device.to_hex(),
                may_add.iter().map(|kind| (*kind).to_owned()).collect(),
            ))
        });
    }

    /// The code of a refusal, with or without detail.
    pub(crate) fn refusal_code(outcome: &HandlerOutcome) -> &str {
        match outcome {
            HandlerOutcome::Error { code, .. } | HandlerOutcome::ErrorWithDetail { code, .. } => {
                code
            }
            other => panic!("expected a refusal: {other:?}"),
        }
    }

    /// The caller learns that this computer isn't set up to ask, and what
    /// stays true (`after`).
    #[track_caller]
    pub(crate) fn assert_setup_required(outcome: &HandlerOutcome, after: &str) {
        let HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } = outcome
        else {
            panic!("expected a refusal with detail: {outcome:?}")
        };
        assert_eq!(code, "fed_operator_confirmation_refused");
        assert_eq!(*detail, json!({"reason": "setup_required"}));
        assert_eq!(
            *message,
            format!("This computer can't ask whether it's you yet. Run ck setup operator-prompt, then try again. {after}")
        );
    }
}

#[cfg(test)]
#[path = "question_translation_tests.rs"]
mod translation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn example_question() -> Question {
        Question {
            english: "Authorize?".into(),
            words: None,
            approver: None,
        }
    }

    /// Every variant of the SDK's error. It is non-exhaustive, so the
    /// compiler can't name one that a later SDK adds.
    const EVERY_REFUSAL: [OperatorConfirmError; 18] = {
        use OperatorConfirmError as E;
        [
            E::Declined,
            E::Backoff {
                retry_after_ms: Some(29_001),
            },
            E::Backoff {
                retry_after_ms: None,
            },
            E::PresenceUnavailable,
            E::PresenceUnsupportedPlatform,
            E::SummaryInvalid,
            E::OperationInvalid,
            E::NotPermitted,
            E::Unsupported,
            E::PresenceTimedOut,
            E::PresenceSetupRequired,
            E::PresenceAccountWithoutPassword,
            E::PresenceBusy,
            E::ConnectionLost,
            E::PresenceAppOnly,
            E::PresenceNoKey,
            E::PresenceNotConnected,
            E::PresenceWithdrawn,
        ]
    };

    #[test]
    fn every_refusal_has_its_code_reason_and_sentence() {
        use OperatorConfirmError as E;
        const NOT_ASKED: &str = "This computer couldn't ask whether it's you.";
        for refusal in EVERY_REFUSAL {
            let (reason, sentence) = match refusal {
                E::PresenceAppOnly => {
                    for outcome in [
                        refused(&refusal, NO_CHANGE),
                        refused_attempt(&refusal, NO_CHANGE),
                        start_anew_refused(&refusal),
                    ] {
                        assert!(matches!(
                            outcome,
                            HandlerOutcome::Error { code, message }
                                if code == "fed_operator_app_only"
                                    && message == "This computer's safety level allows this change only from the Alfonso app."
                        ));
                    }
                    continue;
                }
                E::Declined => ("declined", "You declined."),
                E::Backoff { retry_after_ms: Some(_) } => (
                    "declined",
                    "You declined a moment ago, so this computer didn't ask again. Try again in 30 seconds.",
                ),
                E::Backoff { retry_after_ms: None } => (
                    "declined",
                    "You declined a moment ago, so this computer didn't ask again. Try again in a moment.",
                ),
                E::PresenceSetupRequired => (
                    "setup_required",
                    "This computer can't ask whether it's you yet. Run ck setup operator-prompt, then try again.",
                ),
                E::PresenceAccountWithoutPassword => ("account_without_password", NO_PASSWORD),
                E::PresenceTimedOut => (
                    "timed_out",
                    "Nobody answered the question on this computer in time.",
                ),
                E::PresenceBusy => (
                    "busy",
                    "Another question is open on this computer. Answer that one first, then try again.",
                ),
                E::ConnectionLost => (
                    "connection_lost",
                    "The CortexKit service on this computer didn't answer.",
                ),
                _ => ("unavailable", NOT_ASKED),
            };
            let expected = |code: &str, detail| {
                (
                    code.to_owned(),
                    format!("{sentence} Nothing was sent."),
                    detail,
                )
            };
            let parts = |outcome| match outcome {
                HandlerOutcome::ErrorWithDetail {
                    code,
                    message,
                    detail,
                } => (code, message, detail),
                other => panic!("{refusal:?}: {other:?}"),
            };
            let detail = json!({ "reason": reason });
            let start_anew_code = if reason == "declined" {
                "approval_declined"
            } else {
                "approval_unavailable"
            };
            assert!(matches!(
                start_anew_refused(&refusal),
                HandlerOutcome::Error { code, message }
                    if code == start_anew_code && message == format!("{sentence} No change was made.")
            ));
            assert_eq!(
                parts(refused_attempt(&refusal, "Nothing was sent.")),
                expected("fed_operator_confirmation_refused", detail.clone()),
                "{refusal:?}"
            );
            let (code, detail) = match refusal {
                E::Backoff {
                    retry_after_ms: Some(ms),
                } => (
                    "fed_operator_confirmation_backoff",
                    json!({"reason": reason, "retry_after_ms": ms}),
                ),
                E::Backoff { .. } => ("fed_operator_confirmation_backoff", detail),
                _ => ("fed_operator_confirmation_refused", detail),
            };
            assert_eq!(
                parts(refused(&refusal, "Nothing was sent.")),
                expected(code, detail),
                "{refusal:?}"
            );
        }
    }

    /// A typed "yes" may replace the daemon's question only where the daemon
    /// says that the system has none. A missing setup, a server nobody sits
    /// at, a lost daemon and every other failure must never open that way,
    /// not even with a valid ticket.
    #[test]
    fn a_typed_yes_counts_only_where_the_system_has_no_prompt() {
        for refusal in EVERY_REFUSAL {
            let no_prompt = matches!(refusal, OperatorConfirmError::PresenceUnsupportedPlatform);
            assert_eq!(
                presence_unavailable_is_platform_absence(&refusal),
                no_prompt,
                "{refusal:?}"
            );
            assert_eq!(
                crate::sharing::direct_confirmation(Err(refusal)).is_ok(),
                no_prompt,
                "{refusal:?}"
            );
            let offer =
                authorize(Err(refusal), &example_question(), "binding".into(), None).unwrap_err();
            assert_eq!(
                test_support::refusal_code(&offer) == TYPED_REQUIRED,
                no_prompt,
                "{refusal:?}"
            );
            let ticket = Ticket {
                binding: "binding".into(),
                expires: Deadline::after(Duration::from_secs(120)),
            };
            assert_eq!(
                authorize(
                    Err(refusal),
                    &example_question(),
                    "binding".into(),
                    Some(&ticket)
                )
                .is_ok(),
                no_prompt,
                "{refusal:?}"
            );
        }
    }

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

    /// The two minutes include the time that the computer sleeps, both before
    /// the ticket comes back and until its yes is used.
    #[test]
    fn a_typed_confirmation_expires_after_two_minutes() {
        use OperatorConfirmError::PresenceUnsupportedPlatform as NoPrompt;
        let clock = crate::runtime::wake::TurnedClock::new();
        let issue = || {
            let offer = authorize(Err(NoPrompt), &example_question(), "binding".into(), None);
            let Err(HandlerOutcome::ErrorWithDetail { detail, .. }) = offer else {
                panic!("expected a typed confirmation")
            };
            detail["confirm"].as_str().unwrap().to_owned()
        };
        let yes = |ticket: &Ticket| {
            authorize(
                Err(NoPrompt),
                &example_question(),
                "binding".into(),
                Some(ticket),
            )
        };

        let token = issue();
        let timer = TICKETS.lock().unwrap()[&token].expires.timer;
        assert!(timer <= tokio::time::Instant::now() + Duration::from_secs(120));
        clock.sleep(119);
        let ticket = claim(&token).ok().unwrap();
        assert!(yes(&ticket).is_ok());
        clock.sleep(1);
        assert_eq!(
            test_support::refusal_code(&yes(&ticket).unwrap_err()),
            STALE
        );

        let token = issue();
        clock.sleep(120);
        assert!(matches!(claim(&token), Err(HandlerOutcome::Error { code, .. }) if code == STALE));
        assert!(!TICKETS.lock().unwrap().contains_key(&token));
    }

    /// At the Locked safety level the daemon refuses without prompting; the
    /// trust edit reports where to approve instead of a generic refusal. Any
    /// other prompt failure keeps its code.
    #[test]
    fn app_only_refusal_reports_the_app_sentence() {
        match authorize(
            Err(OperatorConfirmError::PresenceAppOnly),
            &example_question(),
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
                    &example_question(),
                    "binding".into(),
                    None,
                ),
                Err(HandlerOutcome::ErrorWithDetail { code, .. })
                    if code == "fed_operator_confirmation_refused"
            ),
            "declines keep their code"
        );
    }
}
