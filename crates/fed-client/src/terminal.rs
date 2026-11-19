//! Classification of authenticated live mutation terminals.

use fed_core::frame::{CallFrameKind, EffectRef};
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
    #[serde(rename = "detail")]
    _detail: Option<serde_json::Value>,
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
            tracing::warn!(target: "recovery",
                "peer returned an undecodable error terminal for ledgered effect {}:{}; settling ambiguous: {error}",
                effect.incarnation, effect.seq
            );
            return Ambiguous;
        }
    };
    match error.code.as_str() {
        "fed_body_too_large" => Recorded,
        // fed-wire §8.8 lists the non-dispatch proofs. A ledgered
        // fed_target_unavailable requires a durable non-dispatch proof (§8.5);
        // a generic fed_internal from an older peer does not establish one.
        "fed_not_exposed"
        | "fed_unknown_module"
        | "fed_bad_call"
        | "fed_claim_unsupported"
        | "fed_not_deferrable"
        | "fed_deferred_quota_full"
        | "fed_payload_not_accepted"
        | "fed_payload_too_large"
        | "fed_busy"
        | "fed_duplicate_effect"
        | "fed_ledger_full"
        | "fed_not_ready"
        | "fed_target_unavailable" => NotSent,
        "fed_internal"
        | "fed_seq_fenced"
        | "fed_outcome_expired"
        | "fed_claim_mismatch"
        | fed_core::rdv::FED_SUSPENDED_TERMINAL => Ambiguous,
        code if !code.starts_with("fed_") => Recorded,
        code => {
            tracing::warn!(target: "recovery",
                "peer returned unrecognized federation error terminal {code} for ledgered effect {}:{}; settling ambiguous",
                effect.incarnation, effect.seq
            );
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
