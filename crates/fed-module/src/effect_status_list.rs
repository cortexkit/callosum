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
/// outcome body.
///
/// A recorded outcome is the routine answer and logs at DEBUG. Any other answer
/// is rare and says that a call may never have arrived, so it logs at INFO.
pub(crate) fn log_effect_status_answer(
    peer_fp: &str,
    effect: &EffectRef,
    status: EffectStatusKind,
) {
    let state = status.as_str();
    if status == EffectStatusKind::Recorded {
        tracing::debug!(target: "runtime", peer_id = peer_fp, effect_id = %effect, state,
            "answered a peer's question about the outcome of a call");
    } else {
        tracing::info!(target: "runtime", peer_id = peer_fp, effect_id = %effect, state,
            "answered a peer that a call has no recorded outcome here");
    }
}

/// Pack answers in request order without reading more than one frame's worth of
/// outcome bodies. The caller supplies the ledger lookup so the same budget is
/// enforced by the store's capped SQL projection and by in-memory fixtures.
/// A lookup error (including a corrupt recorded kind) aborts the whole reply;
/// the handler must send a whole-reply busy result instead of partial answers.
pub fn pack_effect_status_list(
    query_id: u64,
    ledger_epoch: &str,
    effects: &[EffectRef],
    negotiated_cap: u64,
    peer_fp: &str,
    mut lookup: impl FnMut(&EffectRef, u64) -> Result<CappedLedgerAnswer, StoreError>,
) -> Result<OutboundFrame, StoreError> {
    let mut entries = Vec::with_capacity(effects.len());
    let mut answered = Vec::with_capacity(effects.len());
    let mut remaining = negotiated_cap;
    for effect in effects {
        let answer = match lookup(effect, remaining)? {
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
                    k: None,
                    body_omitted: false,
                    body_deferred: false,
                    body_len: 0,
                },
                Vec::new(),
            ),
        };
        let status = item.status;
        entries.push((item, bytes));
        answered.push((effect, status));
    }
    // Log only after every effect packed: a lookup error aborts the whole
    // reply into one busy result, and per-effect lines for answers that were
    // never sent would rewrite that history.
    for (effect, status) in answered {
        log_effect_status_answer(peer_fp, effect, status);
    }
    Ok(effect_status_list_result_frame(
        query_id,
        ledger_epoch,
        Some(&entries),
        negotiated_cap,
    ))
}
