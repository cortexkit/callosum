//! The single post-dispatch state machine. The store supplies a transaction-local
//! snapshot and applies the decision, counters, link release and outbox together.

use super::*;
use crate::store::{DeferredDecision, DeferredObservation, DeferredReductionInput};
use deferred_activation::{classify_observation, ObservationClass};

fn error_code(body: Option<&[u8]>) -> Option<String> {
    body.and_then(|body| serde_json::from_slice::<subc_protocol::ErrorBody>(body).ok())
        .map(|error| error.code)
}

fn capacity(code: &str) -> bool {
    matches!(
        code,
        "fed_busy" | "fed_ledger_full" | "fed_deferred_quota_full" | "fed_not_deferrable"
    )
}

fn observed(input: &DeferredReductionInput) -> Option<ObservationClass> {
    let kind = match input.observation_kind.as_deref()? {
        "transport_lost" => return Some(ObservationClass::TransportLost),
        "pure_post_dispatch_error" => return Some(ObservationClass::PurePostDispatchError),
        "received_advisory" | "received_omitted" => return Some(ObservationClass::Advisory),
        "received_response" => CallFrameKind::Response,
        "received_error" => CallFrameKind::Error,
        "received_stream_end" => CallFrameKind::StreamEnd,
        _ => return None,
    };
    // A capped-away error body still has its received code. Reconstruct only the
    // classification input; never replace the original result bytes with it.
    let body = input.body.clone().unwrap_or_else(|| {
        input
            .observation_code
            .as_ref()
            .map(|code| {
                serde_json::to_vec(&serde_json::json!({"code": code, "message": ""})).unwrap()
            })
            .unwrap_or_default()
    });
    Some(classify_observation(
        &input.attempt.effect,
        &DeferredObservation::Received {
            kind,
            body,
            omitted: false,
            binary: input.binary,
        },
    ))
}

pub(crate) fn decide(input: &DeferredReductionInput) -> DeferredDecision {
    let (event, body, size, code, unavailable) = if input.mutating {
        // No observation, local error or retirement may authorize a retry. Only
        // the send-log winner can prove that a mutation was never dispatched.
        match input.winner.as_ref() {
            Some(winner) if winner.state == "recorded" => {
                let code = if winner.outcome_kind.as_deref() == Some("error") {
                    winner
                        .outcome_code
                        .clone()
                        .or_else(|| error_code(winner.outcome_body.as_deref()))
                } else {
                    winner.outcome_code.clone()
                };
                (
                    ObservationClass::Recorded,
                    winner.outcome_body.clone(),
                    winner
                        .outcome_body
                        .as_ref()
                        .map(|b| b.len() as u64)
                        .or(input.size),
                    code,
                    winner.body_compacted,
                )
            }
            Some(winner) if winner.state == "not_sent" => {
                let event = match winner.outcome_code.as_deref() {
                    Some(code) if capacity(code) => {
                        ObservationClass::CapacityRefused(code.to_owned())
                    }
                    _ => ObservationClass::NotSent,
                };
                (event, None, Some(0), winner.outcome_code.clone(), false)
            }
            Some(winner) if winner.state == "ambiguous" => (
                ObservationClass::Ambiguous,
                None,
                None,
                winner.outcome_code.clone(),
                false,
            ),
            Some(_) => {
                return if input.recovering || input.observation_kind.is_some() {
                    DeferredDecision::Pending
                } else {
                    DeferredDecision::Keep
                }
            }
            None => (ObservationClass::Ambiguous, None, None, None, false),
        }
    } else {
        let event = observed(input).or_else(|| {
            (input.recovering || input.retired).then_some(ObservationClass::TransportLost)
        });
        let Some(event) = event else {
            return DeferredDecision::Keep;
        };
        (
            event,
            input.body.clone(),
            input.size,
            input.observation_code.clone(),
            false,
        )
    };
    let terminal = |state, kind, code, body, size| DeferredDecision::Terminal {
        state,
        kind,
        code,
        body,
        size,
        binary: if input.mutating {
            input
                .winner
                .as_ref()
                .is_some_and(|winner| winner.outcome_binary)
        } else {
            input.binary
        },
    };
    match event {
        ObservationClass::Recorded => terminal(
            "settled",
            if unavailable {
                "result_unavailable"
            } else {
                "recorded"
            },
            code,
            body,
            size,
        ),
        ObservationClass::NotSent | ObservationClass::CapacityRefused(_) => {
            let is_capacity = matches!(event, ObservationClass::CapacityRefused(_));
            let code = match event {
                ObservationClass::CapacityRefused(code) => Some(code),
                _ => code,
            };
            let kind = if is_capacity {
                "capacity_refused"
            } else {
                "not_sent"
            };
            if let Some(reason) = input.stop_reason.as_deref() {
                let state = match reason {
                    "source_gone" => "source_gone",
                    "target_gone" => "target_gone",
                    _ => "cancelled",
                };
                return terminal(state, kind, code, None, Some(0));
            }
            if code.as_deref() == Some("fed_not_deferrable") {
                return terminal("refused_before_send", kind, code, None, Some(0));
            }
            if input.now >= input.deadline_ms.saturating_sub(60_000) {
                return terminal("expired", kind, code, None, Some(0));
            }
            if is_capacity {
                let count = input.capacity_refusals.saturating_add(1);
                DeferredDecision::Retry {
                    charged_attempts: input.charged_attempts,
                    capacity_refusals: count,
                    delay_ms: (60_000_u64 << count.saturating_sub(1).min(4)).min(600_000),
                    code,
                }
            } else if input.charged_attempts < 3 {
                let count = input.charged_attempts + 1;
                DeferredDecision::Retry {
                    charged_attempts: count,
                    capacity_refusals: 0,
                    delay_ms: 30_000_u64 << count,
                    code,
                }
            } else {
                terminal("never_ran", kind, code, None, Some(0))
            }
        }
        ObservationClass::Advisory
        | ObservationClass::TransportLost
        | ObservationClass::PurePostDispatchError
            if input.mutating =>
        {
            DeferredDecision::Pending
        }
        ObservationClass::Advisory
        | ObservationClass::TransportLost
        | ObservationClass::PurePostDispatchError
        | ObservationClass::Ambiguous => terminal("outcome_unknown", "ambiguous", code, None, None),
    }
}

/// Startup is the only scan that treats a pure attempt with no observation as
/// lost. Ordinary wakes must not turn an in-flight pure attempt into unknown.
pub(super) async fn run(store: Arc<FedStore>, recovering: bool) -> Option<Vec<EffectRef>> {
    match run_blocking("deferred outcome reduction", move || {
        store.deferred_reduce(recovering, unix_now_ms(), decide)
    })
    .await
    {
        Ok(Ok(finished)) => return Some(finished),
        Ok(Err(error)) => {
            tracing::error!(target: "runtime", "deferred outcome reduction failed: {error}")
        }
        Err(error) => {
            tracing::error!(target: "runtime", "deferred outcome reduction task failed: {error}")
        }
    }
    None
}
