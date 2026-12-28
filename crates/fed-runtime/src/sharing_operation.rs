//! The operation that turns a named sharing switch on or off, and what the
//! switches expose. The switches themselves are in `fed_base::sharing`.
use serde::Deserialize;
use std::collections::BTreeSet;

pub use fed_base::sharing::{
    automatic_share, operation_digest, Approval, AutomaticOperations, AutomaticShare,
    AutomaticShareDisplay, Declarations, Share, ALFONSO_COORDINATION_SHARE,
    ALFONSO_COORDINATION_SHARING_SCHEMA, AUTOMATIC_SHARES, BACKUP_JOIN_SHARE,
    BACKUP_JOIN_SHARING_SCHEMA, HUB_MOVE_SHARE, HUB_MOVE_SHARING_SCHEMA, OPERATION, ROLE,
    SPENDING_FIGURES_SHARE, SPENDING_FIGURES_SHARING_SCHEMA,
};

/// Apply the same absolute ceilings to declarations, catalogs and dispatch.
pub fn operation_allowed(module: &str, op: &str, class: &str) -> bool {
    if crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&op) {
        return false;
    }
    if fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&op) {
        return class == "phone";
    }
    !fed_core::profile::CONSUMED_SERVICES.contains(&module) || class == "computer"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub module: String,
    pub operations: BTreeSet<String>,
    pub peer_classes: BTreeSet<String>,
}

pub(crate) fn exposure(
    grants: &[Grant],
    class: Option<crate::roster::DeviceClass>,
) -> Vec<fed_core::profile::ExposeEntry> {
    let Some(class) = class.map(|class| class.as_str()) else {
        return Vec::new();
    };
    grants
        .iter()
        .filter(|grant| grant.peer_classes.contains(class))
        .flat_map(|grant| {
            grant
                .operations
                .iter()
                .filter(|op| operation_allowed(&grant.module, op, class))
                .map(|op| fed_core::profile::ExposeEntry::Operation {
                    module: grant.module.clone(),
                    operation: op.clone(),
                })
        })
        .collect()
}

pub(crate) fn error(code: &str, message: &str) -> subc_client_rs::HandlerOutcome {
    subc_client_rs::HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

pub(crate) const APP_ONLY: &str = "fed_operator_app_only";

/// This computer's Locked safety level lets only the Alfonso app approve the
/// change, so the daemon showed no prompt to a terminal caller. Every
/// enrollment-kind confirmation path reports it with this code so the caller
/// learns where to approve instead of a generic refusal.
pub(crate) fn app_only() -> subc_client_rs::HandlerOutcome {
    error(
        APP_ONLY,
        "This computer's safety level allows this change only from the Alfonso app.",
    )
}

/// On platforms without a daemon prompt, the trusted direct app's own
/// confirmation is the operator act. All other prompt failures stay closed.
pub(crate) fn direct_confirmation(
    answer: Result<(), subc_client_rs::OperatorConfirmError>,
) -> Result<(), subc_client_rs::OperatorConfirmError> {
    match answer {
        Err(error) if crate::cpair_runtime::presence_unavailable_is_platform_absence(&error) => {
            tracing::info!(target: "runtime", "operator act confirmed by the direct caller: this platform has no operator prompt");
            Ok(())
        }
        other => other,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    fingerprint: String,
    module: String,
    share: String,
    enabled: bool,
}

pub async fn handle(
    runtime: Option<std::sync::Arc<crate::runtime::RendezvousRuntime>>,
    caller: Option<&subc_protocol::Principal>,
    value: &serde_json::Value,
    allow_widening: bool,
    handle: &subc_client_rs::ModuleHandle,
    ctx: &subc_client_rs::RequestCtx,
) -> subc_client_rs::HandlerOutcome {
    let route = ctx.route_handle();
    set_with(
        runtime,
        caller,
        value,
        allow_widening,
        |summary| async move {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => Err(subc_client_rs::OperatorConfirmError::OperationInvalid),
                // Turning a switch on grants a paired computer authority here, so
                // it asks with kind enrollment: the prompt a daemon never skips,
                // the same one pairing uses.
                answer = handle.ask_operator(summary.enrollment(), &route) => answer.map(drop),
            }
        },
    )
    .await
}

pub(crate) async fn set_with<F, Fut>(
    runtime: Option<std::sync::Arc<crate::runtime::RendezvousRuntime>>,
    caller: Option<&subc_protocol::Principal>,
    value: &serde_json::Value,
    allow_widening: bool,
    confirm: F,
) -> subc_client_rs::HandlerOutcome
where
    F: FnOnce(crate::trust_confirmation::Question) -> Fut,
    Fut: std::future::Future<Output = Result<(), subc_client_rs::OperatorConfirmError>>,
{
    if !matches!(caller, Some(subc_protocol::Principal::Direct)) {
        return crate::cause_reply::refused(
            "fed_not_authorized",
            "sharing switches require a direct caller",
            fed_core::causes::not_from_this_program(),
        );
    }
    let Ok(params) = serde_json::from_value::<Params>(value["params"].clone()) else {
        return error("fed_bad_request", "invalid sharing switch params");
    };
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "sharing switches are not ready");
    };
    let enabled = params.enabled;
    if enabled && !allow_widening {
        return crate::settings::app_only_refusal();
    }
    // Capture the durable pairing before prompting, off the async worker.
    let lookup = std::sync::Arc::clone(&runtime);
    let target = match crate::blocking::run_blocking("sharing target lookup", move || {
        lookup.sharing_target(&params.fingerprint, &params.module, &params.share, enabled)
    })
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(refusal)) => return refusal,
        Err(_) => {
            return crate::cause_reply::refused(
                "fed_target_unavailable",
                "could not read sharing switch",
                fed_core::causes::internal_fault(),
            )
        }
    };
    if enabled && runtime.access_settings().confirm_sharing_on {
        let name = fed_core::pairing::display_safe(&target.name);
        let label = fed_core::pairing::display_safe(&target.share.label);
        let fingerprint = target.peer.fingerprint();
        let count = target.share.operations.len();
        let summary = sharing_question(&name, &label, &fingerprint, count);
        // Only on a platform the daemon says has no operator prompt,
        // the direct caller's own "on" counts as the operator act, as for
        // computer pairing. Every other refusal fails closed.
        let answer = direct_confirmation(confirm(summary).await);
        if let Err(refusal) = answer {
            return crate::trust_confirmation::refused(&refusal, "Sharing is unchanged.");
        }
    }
    match runtime.sharing_commit_async(target, enabled).await {
        Ok(Ok(())) => subc_client_rs::HandlerOutcome::Response(b"{}".to_vec()),
        Ok(Err(refusal)) => refusal,
        Err(_) => crate::cause_reply::refused(
            "fed_target_unavailable",
            "could not save sharing switch",
            fed_core::causes::internal_fault(),
        ),
    }
}

pub(crate) fn sharing_question(
    name: &str,
    label: &str,
    fingerprint: &str,
    count: usize,
) -> crate::trust_confirmation::Question {
    use cortexkit_causes::Value as Word;
    let operations = if count == 1 {
        "operation"
    } else {
        "operations"
    };
    crate::trust_confirmation::fit_prompt(&[name, label], |names| {
        let (computer, label) = (&names[0], &names[1]);
        crate::trust_confirmation::Question::new("allow_sharing_switch",
            format!("Allow \"{computer}\" (key {fingerprint}) on this computer: {label} ({count} {operations})?"), [
                ("target", Word::name(computer)), ("key", Word::name(fingerprint)),
                ("switch", Word::name(label)), ("count", Word::count(count as u64)),
            ])
    })
}

#[cfg(test)]
#[path = "sharing_tests.rs"]
pub(crate) mod tests;
