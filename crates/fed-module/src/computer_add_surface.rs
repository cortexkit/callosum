use fed_module::runtime::computer_add;
use serde_json::Value;
use subc_client_rs::{HandlerOutcome, ModuleHandle, RequestCtx};
use subc_protocol::{
    manifest::{ManagementOperation, ManagementOperationKind},
    Principal,
};

pub(super) fn operations() -> impl Iterator<Item = ManagementOperation> {
    [
        (
            computer_add::OPEN,
            "Read a code from a new computer and prepare the question.",
            true,
        ),
        (
            computer_add::CONFIRM,
            "Ask the person to approve adding this computer.",
            true,
        ),
        (
            computer_add::DECLINE,
            "Decline a code from a new computer.",
            true,
        ),
        (
            computer_add::READ,
            "Read recent and unfinished computer additions.",
            false,
        ),
        (
            computer_add::WATCH,
            "Watch recent and unfinished computer additions.",
            false,
        ),
        (
            computer_add::TAKE_BACK,
            "Take back approval for a computer that hasn't joined yet.",
            true,
        ),
    ]
    .into_iter()
    .map(|(name, description, mutate)| ManagementOperation {
        name: name.into(),
        description: Some(description.into()),
        kind: if mutate {
            ManagementOperationKind::Mutate
        } else {
            ManagementOperationKind::Query
        },
    })
}

pub(super) fn authorize(caller: Option<&Principal>) -> Result<(), HandlerOutcome> {
    if matches!(caller, Some(Principal::Direct)) {
        return Ok(());
    }
    Err(HandlerOutcome::Error {
        code: "fed_not_authorized".into(),
        message: "adding a computer requires a direct caller".into(),
    })
}

pub(super) fn not_ready() -> HandlerOutcome {
    HandlerOutcome::Error {
        code: "fed_not_ready".into(),
        message: "computer additions are not ready".into(),
    }
}

pub(super) async fn handle_value(
    hub: Option<&std::sync::Arc<computer_add::Hub>>,
    handle: Option<&ModuleHandle>,
    operation: &str,
    params: &Value,
    ctx: &RequestCtx,
) -> HandlerOutcome {
    let Some(hub) = hub else { return not_ready() };
    if operation == computer_add::CONFIRM && handle.is_none() {
        return not_ready();
    }
    hub.handle(operation, params, ctx, |summary| async move {
        let route = ctx.route_handle();
        handle
            .expect("confirmation needs the service handle")
            .ask_operator(summary.enrollment(), &route)
            .await
            .map(drop)
    })
    .await
}
