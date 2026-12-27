//! Classification of authenticated live mutation terminals.

use fed_core::{
    causes::{self, CallSource, Cause},
    frame::{CallFrameKind, EffectRef},
};
use serde::Deserialize;

/// A terminal as delivered to the caller, without interpreting its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terminal {
    /// The wire terminal kind.
    pub kind: CallFrameKind,
    /// The wire binary declaration, or the opaque-response flag in recovery.
    pub binary: bool,
    /// The exact body bytes.
    pub body: Vec<u8>,
}

impl Terminal {
    /// Explains a federation-layer unary terminal without changing its body.
    /// `part` is the module the caller addressed. Use the module's own error
    /// detail for a terminal that originated in that module instead.
    /// Set `may_have_effects` for changes or calls with a cost.
    pub fn cause(
        &self,
        target: Option<&crate::PairedComputer>,
        part: Option<&str>,
        may_have_effects: bool,
    ) -> Option<Cause> {
        if self.kind != CallFrameKind::Error || self.binary {
            return None;
        }
        let error = serde_json::from_slice::<WireError>(&self.body).ok()?;
        causes::for_wire_code(
            &error.code,
            error.detail.as_ref(),
            if may_have_effects {
                CallSource::ChangeTerminal
            } else {
                CallSource::UnaryTerminal
            },
            target.map(crate::PairedComputer::cause_target),
            part,
            None,
        )
    }
}

/// What a settled mutation terminal proves about dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationVerdict {
    /// The mutation has a recorded outcome, such as success or a module refusal.
    Ran,
    /// The request was never dispatched. The same change may be retried.
    DidNotRun,
    /// Dispatch is ambiguous. Do not retry the same change on this evidence.
    Unknown,
}

/// Durable disposition of a live terminal; recovery answers use different proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgeredTerminalDisposition {
    /// The terminal carries a recorded outcome.
    Recorded,
    /// The terminal proves zero dispatch without consulting the peer epoch.
    NotSent,
    /// The terminal does not prove whether dispatch took place.
    Ambiguous,
}

#[derive(Deserialize)]
struct WireError {
    code: String,
    message: String,
    detail: Option<serde_json::Value>,
}

/// Return the code and message of a live interruption that requires recovery
/// instead of settlement. Both session teardown and runtime shutdown can leave
/// a mutation unsettled; neither error tells the caller what ran.
pub fn nonsettling_terminal(
    kind: CallFrameKind,
    body: &[u8],
    body_omitted: bool,
) -> Option<(String, String)> {
    if body_omitted {
        return Some((
            "fed_dispatch_ambiguous".to_owned(),
            "peer replay omitted the terminal body".to_owned(),
        ));
    }
    if kind != CallFrameKind::Error {
        return None;
    }
    let error = serde_json::from_slice::<WireError>(body).ok()?;
    matches!(
        error.code.as_str(),
        "fed_deadline"
            | "fed_cancelled"
            | "fed_session_closed"
            | "fed_shutdown"
            | "fed_dispatch_ambiguous"
            | fed_core::rdv::FED_SUSPENDED_TERMINAL
    )
    .then(|| (error.code, error.message))
}

/// Whether a non-settling terminal can be settled on the session that carried
/// the mutation, without ending that session. `fed_deadline`, `fed_cancelled`
/// and `fed_dispatch_ambiguous` leave the session up, so the origin asks the
/// peer for the effect's outcome there (`recovery::reconcile_live_effect`).
/// Terminals that end the session anyway (`fed_session_closed`, `fed_shutdown`,
/// `fed_suspended`) keep the reconnect path, and so does a replay whose body
/// was omitted: the peer's status answer would omit the same body.
pub fn settles_on_live_session(kind: CallFrameKind, body: &[u8], body_omitted: bool) -> bool {
    if body_omitted || kind != CallFrameKind::Error {
        return false;
    }
    serde_json::from_slice::<WireError>(body).is_ok_and(|error| {
        matches!(
            error.code.as_str(),
            "fed_deadline" | "fed_cancelled" | "fed_dispatch_ambiguous"
        )
    })
}

/// Classify an authenticated live terminal for which `nonsettling_terminal`
/// returned `None`. A non-settling interruption is never a zero-dispatch proof.
pub fn ledgered_terminal_disposition(
    effect: &EffectRef,
    kind: CallFrameKind,
    body: &[u8],
) -> LedgeredTerminalDisposition {
    use LedgeredTerminalDisposition::{Ambiguous, NotSent, Recorded};

    if kind != CallFrameKind::Error {
        return Recorded;
    }
    let error = match serde_json::from_slice::<WireError>(body) {
        Ok(error) => error,
        Err(error) => {
            tracing::warn!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, %error, "peer returned an undecodable error terminal for a ledgered effect; settling ambiguous");
            return Ambiguous;
        }
    };
    match error.code.as_str() {
        "fed_body_too_large" => Recorded,
        code if causes::ledgered_refusal_proves_never_ran(code) => NotSent,
        code if !code.starts_with("fed_") => Recorded,
        code => {
            tracing::warn!(target: "recovery", code = code, incarnation = %effect.incarnation, seq = effect.seq, "a peer terminal code cannot prove the outcome of a ledgered effect; settling ambiguous");
            Ambiguous
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_wire_non_dispatch_refusals_settle_not_sent() {
        use LedgeredTerminalDisposition::{Ambiguous, NotSent};
        let effect = EffectRef {
            incarnation: "origin".into(),
            seq: 1,
        };
        for (code, expected) in [
            ("fed_internal", Ambiguous),
            ("fed_peer_away", Ambiguous),
            ("fed_payload_not_accepted", NotSent),
            ("fed_bad_call", NotSent),
            ("fed_not_deferrable", Ambiguous),
            ("fed_deferred_quota_full", Ambiguous),
            ("fed_payload_too_large", NotSent),
            ("fed_target_unavailable", NotSent),
        ] {
            let body = serde_json::json!({"code": code, "message": "refused"}).to_string();
            assert_eq!(
                ledgered_terminal_disposition(&effect, CallFrameKind::Error, body.as_bytes()),
                expected,
                "{code}"
            );
        }
    }
}
