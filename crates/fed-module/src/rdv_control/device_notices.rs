use super::*;
use fed_core::time::card_time_utc;

#[cfg(test)]
pub(super) async fn handle<W>(
    ws: &mut W,
    shared: &Arc<Shared>,
    state: &mut SessionState,
    payload: SignedPayload,
) -> Result<(), ControlError>
where
    W: Sink<Message> + Unpin,
    W::Error: fmt::Display,
{
    let binding = state.qr_binding.clone();
    cortexkit_fed_client::control::probes::write_notice_ack(
        ws,
        state,
        payload,
        |payload| async move {
            record_and_log(shared, binding.as_deref(), &payload).await?;
            Ok(true)
        },
    )
    .await
}

pub(super) async fn record_and_log(
    shared: &Arc<Shared>,
    binding: Option<&str>,
    payload: &SignedPayload,
) -> Result<(), ControlError> {
    let binding = binding.map(str::to_owned).ok_or_else(|| {
        ControlError::Protocol("device notice before authenticated account binding".into())
    })?;
    let store = Arc::clone(&shared.store);
    let owned = payload.clone();
    let line = notice_line(payload)?;
    blocking_control_unit(move || {
        store.rdv_record_device_notice_with(
            &binding,
            owned.notice_context().expect("typed device notice"),
            unix_now_ms(),
            || tracing::info!(target: "rdv-control", "{line}"),
        )
    })
    .await?
    .map_err(|e| ControlError::Protocol(format!("persist device notice: {e}")))?;
    Ok(())
}

fn notice_line(payload: &SignedPayload) -> Result<String, ControlError> {
    Ok(match payload {
        SignedPayload::DeviceApprovalPending(n) => {
            let code = n.enrollment.validate().map_err(ControlError::Protocol)?;
            let name = escaped_name(&n.enrollment.device_name);
            format!(
                "A new device is waiting for approval: {name}, code {code}. Review it with `ck callosum devices list`."
            )
        }
        SignedPayload::DeviceRemovalPending(n) => {
            let code = n.removal.validate().map_err(ControlError::Protocol)?;
            let name = escaped_name(&n.removal.device_name);
            let time = card_time_utc(&n.removal.execute_after_ms);
            format!(
                "A device is scheduled for removal: {name}, code {code}, at {time}. Cancel it with `ck callosum devices removal-cancel` if you didn't ask for this."
            )
        }
        SignedPayload::DeviceMergePending(n) => {
            let time = card_time_utc(&n.merge.execute_after_ms);
            format!(
                "An account merge is waiting: {}, at {time}.",
                n.merge.merge_id
            )
        }
        SignedPayload::DeviceApprovalResolved(n) => {
            outcome_line("approval", &n.enrollment_id, &n.state)
        }
        SignedPayload::DeviceRemovalResolved(n) => outcome_line("removal", &n.removal_id, &n.state),
        SignedPayload::DeviceMergeResolved(n) => outcome_line("merge", &n.merge_id, &n.state),
        _ => unreachable!("typed device notice"),
    })
}

/// Device names come from the account registry and are untrusted: strip control,
/// format and bidi characters so a name can neither forge a log line nor
/// disguise itself, while keeping ordinary punctuation and accents readable.
fn escaped_name(name: &str) -> String {
    fed_core::pairing::display_safe(name)
}

fn outcome_line(family: &str, operation_id: &str, state: &str) -> String {
    format!("Device {family} {operation_id} resolved: {state}.")
}
