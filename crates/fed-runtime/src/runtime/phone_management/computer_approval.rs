use super::{mutations::mutation_params, PhoneManagement, DELIVER, READY};
use crate::{blocking::run_blocking, forwarder::DispatchOutcome, runtime::computer_approval};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    statements: String,
}

impl PhoneManagement {
    pub(super) async fn computer_approval_ready(&self, body: &[u8]) -> DispatchOutcome {
        if !self.admitted().await {
            return DispatchOutcome::NotExposed;
        }
        if !mutation_params(READY, body)
            .is_ok_and(|params| super::super::declared_operations::empty_params(&params))
        {
            return bad_request();
        }
        let phone = self.clone();
        match run_blocking("check computer approval readiness", move || {
            computer_approval::ready(&phone.shared, phone.caller, phone.pairing_counter)
        })
        .await
        {
            Ok(Ok(reply)) if !self.session_fence.is_cancelled() => response(reply),
            _ => unavailable(),
        }
    }

    pub(super) async fn computer_approval_deliver(&self, body: &[u8]) -> DispatchOutcome {
        let Ok(params) = mutation_params(DELIVER, body).and_then(|params| {
            serde_json::from_value::<Params>(params)
                .map_err(|_| super::mutations::MutationRefusal::BadRequest("expected statements"))
        }) else {
            return bad_request();
        };
        let phone = self.clone();
        match run_blocking("take computer approval", move || {
            computer_approval::receive(
                &phone.shared,
                params.statements.as_bytes(),
                Some((phone.caller, phone.pairing_counter)),
            )
        })
        .await
        {
            Ok(Ok(computer_approval::Delivery::NotForHere)) => bad_request(),
            Ok(Ok(delivery)) => delivery.reply().map_or_else(unavailable, response),
            _ => unavailable(),
        }
    }
}

fn response(reply: serde_json::Value) -> DispatchOutcome {
    DispatchOutcome::Response {
        body: serde_json::to_vec(&reply).expect("JSON value"),
        binary: false,
    }
}

fn bad_request() -> DispatchOutcome {
    DispatchOutcome::BuiltinError {
        code: "fed_bad_request",
        message: "invalid computer approval request".into(),
    }
}

fn unavailable() -> DispatchOutcome {
    DispatchOutcome::BuiltinError {
        code: "fed_target_unavailable",
        message: "computer approval is unavailable".into(),
    }
}
