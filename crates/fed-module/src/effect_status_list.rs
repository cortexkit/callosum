//! Serving-side list reply packing with a per-frame body materialisation budget.

use cortexkit_store::StoreError;
use fed_core::{
    frame::{CallFrameKind, EffectRef, EffectStatusKind, EffectStatusListItem},
    session::{effect_status_list_result_frame, OutboundFrame},
};

use crate::store::{CappedLedgerAnswer, CappedLedgerBody};

/// One line per effect the serving side answers, so an unsettled call's
/// reconciliation is visible without dumping the ledger. The line carries only
/// the peer's fingerprint, the effect id and the answer word: never the
/// outcome body. A change that still runs is `running`.
///
/// A recorded outcome is the routine answer and logs at DEBUG. Any other answer
/// is rare and says that a call may never have arrived, so it logs at INFO.
pub(crate) fn log_effect_status_answer(
    peer_fp: &str,
    effect: &EffectRef,
    status: EffectStatusKind,
    running: bool,
) {
    let state = if running { "running" } else { status.as_str() };
    if status == EffectStatusKind::Recorded {
        tracing::debug!(target: "runtime", peer_id = peer_fp, effect_id = %effect, state,
            "answered a peer's question about the outcome of a call");
    } else {
        tracing::info!(target: "runtime", peer_id = peer_fp, effect_id = %effect, state,
            "answered a peer that a call has no recorded outcome here");
    }
}

/// Look a change up in the ledger, and say whether it has no outcome yet only
/// because this process still runs it.
///
/// A dispatch leaves the list of running ones after its outcome is saved. So a
/// change that ends during this is either read with its outcome or was running
/// before the read, and is never taken for one that a crash left behind. One
/// that starts meanwhile is found by the second look.
pub(crate) fn lookup_running<E>(
    is_running: impl Fn() -> bool,
    lookup: impl FnOnce() -> Result<CappedLedgerAnswer, E>,
) -> Result<(CappedLedgerAnswer, bool), E> {
    let was_running = is_running();
    let answer = lookup()?;
    let running = matches!(
        answer,
        CappedLedgerAnswer::NotFound {
            ledger_complete: false
        }
    ) && (was_running || is_running());
    Ok((answer, running))
}

/// Pack answers in request order without reading more than one frame's worth of
/// outcome bodies. The caller supplies the ledger lookup so the same budget is
/// enforced by the store's capped SQL projection and by in-memory fixtures.
/// A lookup error (including a corrupt recorded kind) aborts the whole reply;
/// the handler must send a whole-reply busy result instead of partial answers.
///
/// `is_running` says whether this process runs a change right now. It is asked
/// before and after the ledger, see [`lookup_running`].
#[allow(clippy::too_many_arguments)]
pub fn pack_effect_status_list(
    query_id: u64,
    ledger_epoch: &str,
    effects: &[EffectRef],
    negotiated_cap: u64,
    peer_fp: &str,
    is_running: impl Fn(&EffectRef) -> bool,
    mut lookup: impl FnMut(&EffectRef, u64) -> Result<CappedLedgerAnswer, StoreError>,
) -> Result<OutboundFrame, StoreError> {
    let mut entries = Vec::with_capacity(effects.len());
    let mut answered = Vec::with_capacity(effects.len());
    let mut remaining = negotiated_cap;
    for effect in effects {
        let (answer, running) =
            lookup_running(|| is_running(effect), || lookup(effect, remaining))?;
        let answer = match answer {
            CappedLedgerAnswer::NotDispatched => CappedLedgerAnswer::NotFound {
                ledger_complete: true,
            },
            answer => answer,
        };
        let (item, bytes) = match answer {
            CappedLedgerAnswer::NotDispatched => unreachable!("proof collapsed at status boundary"),
            CappedLedgerAnswer::Recorded { kind, body } => {
                let k = match kind.as_str() {
                    "response" => CallFrameKind::Response,
                    "error" => CallFrameKind::Error,
                    _ => {
                        return Err(StoreError::Backend(format!(
                            "invalid recorded kind: {kind}"
                        )))
                    }
                };
                let (bytes, body_omitted, body_deferred) = match body {
                    CappedLedgerBody::Present(bytes) => {
                        let len = bytes.len() as u64;
                        if len > remaining {
                            return Err(StoreError::Backend(
                                "capped ledger lookup returned a body above its cap".into(),
                            ));
                        }
                        remaining -= len;
                        (bytes, false, false)
                    }
                    CappedLedgerBody::Omitted { body_len } => (
                        Vec::new(),
                        body_len > negotiated_cap,
                        body_len <= negotiated_cap,
                    ),
                };
                (
                    EffectStatusListItem {
                        effect: effect.clone(),
                        status: EffectStatusKind::Recorded,
                        ledger_complete: true,
                        running,
                        k: Some(k),
                        body_omitted,
                        body_deferred,
                        body_len: bytes.len() as u64,
                    },
                    bytes,
                )
            }
            CappedLedgerAnswer::NotFound { ledger_complete } => (
                EffectStatusListItem {
                    effect: effect.clone(),
                    status: EffectStatusKind::NotFound,
                    ledger_complete,
                    running,
                    k: None,
                    body_omitted: false,
                    body_deferred: false,
                    body_len: 0,
                },
                Vec::new(),
            ),
            CappedLedgerAnswer::Confirmed => (
                EffectStatusListItem {
                    effect: effect.clone(),
                    status: EffectStatusKind::Confirmed,
                    ledger_complete: true,
                    running,
                    k: None,
                    body_omitted: false,
                    body_deferred: false,
                    body_len: 0,
                },
                Vec::new(),
            ),
            CappedLedgerAnswer::Expired => (
                EffectStatusListItem {
                    effect: effect.clone(),
                    status: EffectStatusKind::Expired,
                    ledger_complete: true,
                    running,
                    k: None,
                    body_omitted: false,
                    body_deferred: false,
                    body_len: 0,
                },
                Vec::new(),
            ),
        };
        answered.push((effect, item.status, item.running));
        entries.push((item, bytes));
    }
    // Log only after every effect packed: a lookup error aborts the whole
    // reply into one busy result, and per-effect lines for answers that were
    // never sent would rewrite that history.
    for (effect, status, running) in answered {
        log_effect_status_answer(peer_fp, effect, status, running);
    }
    Ok(effect_status_list_result_frame(
        query_id,
        ledger_epoch,
        Some(&entries),
        negotiated_cap,
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const OPEN: CappedLedgerAnswer = CappedLedgerAnswer::NotFound {
        ledger_complete: false,
    };

    /// What `lookup_running` says when the change runs until just before or
    /// just after the ledger is read, or from then on.
    fn looked_up(before: bool, after: bool, answer: CappedLedgerAnswer) -> bool {
        let runs = Cell::new(before);
        let (_, running) = lookup_running(
            || runs.get(),
            || {
                runs.set(after);
                Ok::<_, StoreError>(answer)
            },
        )
        .unwrap();
        running
    }

    #[test]
    fn a_change_that_starts_or_ends_during_the_lookup_is_not_taken_for_a_lost_one() {
        assert!(looked_up(true, true, OPEN));
        assert!(looked_up(true, false, OPEN));
        assert!(looked_up(false, true, OPEN));
        assert!(!looked_up(false, false, OPEN));
    }

    #[test]
    fn only_an_open_row_can_still_run() {
        for answer in [
            CappedLedgerAnswer::NotFound {
                ledger_complete: true,
            },
            CappedLedgerAnswer::NotDispatched,
            CappedLedgerAnswer::Confirmed,
            CappedLedgerAnswer::Expired,
            CappedLedgerAnswer::Recorded {
                kind: "response".into(),
                body: CappedLedgerBody::Present(Vec::new()),
            },
        ] {
            assert!(!looked_up(true, true, answer));
        }
    }
}
