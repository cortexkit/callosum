//! Add a structured explanation without changing an existing refusal or state.

use fed_core::causes::{Cause, Causes};
use serde::Serialize;
use serde_json::Value;
use subc_client_rs::HandlerOutcome;

pub(crate) fn attach(
    outcome: HandlerOutcome,
    cause: impl FnOnce(&str, Option<&Value>) -> Option<Cause>,
) -> HandlerOutcome {
    match outcome {
        HandlerOutcome::Error { code, message } => match cause(&code, None) {
            Some(cause) => HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail: Causes::from(cause).add_to_detail(None),
            },
            None => HandlerOutcome::Error { code, message },
        },
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            mut detail,
        } => {
            // Some details belong to a relayed error or are not objects. Do
            // not interpret or replace anything in those details.
            if detail.is_object() && detail.get("causes").is_none() {
                if let Some(cause) = cause(&code, Some(&detail)) {
                    detail = Causes::from(cause).add_to_detail(Some(detail));
                }
            }
            HandlerOutcome::ErrorWithDetail {
                code,
                message,
                detail,
            }
        }
        other => other,
    }
}

pub(crate) fn refused(code: &str, message: &str, cause: Cause) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: code.into(),
        message: message.into(),
        detail: Causes::from(cause).add_to_detail(None),
    }
}

/// Keep the ID of the pairing that a question was about, even if it is gone
/// by the time the person answers.
pub(crate) fn paired_target(
    store: &crate::store::FedStore,
    peer: fed_core::identity::PublicKey,
    name: Option<&str>,
) -> fed_core::causes::Value {
    let id = store
        .paired_device_snapshot(peer)
        .ok()
        .flatten()
        .filter(|row| row.entry.effective_verified() && !row.tombstoned)
        .and_then(|row| row.machine_id)
        .unwrap_or_else(|| peer.fingerprint());
    fed_core::causes::target(&id, name)
}

pub(crate) fn state_bytes(state: &impl Serialize, cause: Option<Cause>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Explained<'a, T> {
        #[serde(flatten)]
        state: &'a T,
        causes: Causes,
    }
    match cause {
        Some(cause) => serde_json::to_vec(&Explained {
            state,
            causes: Causes::from(cause),
        }),
        None => serde_json::to_vec(state),
    }
    .expect("watch state serializes")
}
