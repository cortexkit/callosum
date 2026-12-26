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
            line,
        )
    })
    .await?
    .map_err(|e| ControlError::Protocol(format!("persist device notice: {e}")))?;
    Ok(())
}

/// Check a notice and prepare its log line, to be written once the notice is stored.
fn notice_line(payload: &SignedPayload) -> Result<Box<dyn FnOnce() + Send>, ControlError> {
    Ok(match payload {
        SignedPayload::DeviceApprovalPending(n) => {
            // The code itself is never logged: the person reads it on the new device,
            // and a program that found it here could approve in their place.
            n.enrollment.validate().map_err(ControlError::Protocol)?;
            let name = escaped_name(&n.enrollment.device_name);
            Box::new(move || {
                tracing::info!(target: "rdv-control", %name,
                    "a new device is waiting for approval; review it with `ck callosum devices list`");
            })
        }
        SignedPayload::DeviceRemovalPending(n) => {
            // The code belongs on the approval card, not in diagnostic logs.
            n.removal.validate().map_err(ControlError::Protocol)?;
            let name = escaped_name(&n.removal.device_name);
            let time = card_time_utc(&n.removal.execute_after_ms);
            Box::new(move || {
                tracing::info!(target: "rdv-control", %name, %time,
                    "a device is scheduled for removal; review it with `ck callosum devices list`");
            })
        }
        SignedPayload::DeviceMergePending(n) => {
            let merge_id = n.merge.merge_id.clone();
            let time = card_time_utc(&n.merge.execute_after_ms);
            Box::new(move || {
                tracing::info!(target: "rdv-control", %merge_id, %time, "an account merge is waiting");
            })
        }
        SignedPayload::DeviceApprovalResolved(n) => {
            let (enrollment_id, state) = (n.enrollment_id.clone(), n.state.clone());
            Box::new(move || {
                tracing::info!(target: "rdv-control", %enrollment_id, detail = %state,
                    "the approval of a device was resolved");
            })
        }
        SignedPayload::DeviceRemovalResolved(n) => {
            let (removal_id, state) = (n.removal_id.clone(), n.state.clone());
            Box::new(move || {
                tracing::info!(target: "rdv-control", %removal_id, detail = %state,
                    "the removal of a device was resolved");
            })
        }
        SignedPayload::DeviceMergeResolved(n) => {
            let (merge_id, state) = (n.merge_id.clone(), n.state.clone());
            Box::new(move || {
                tracing::info!(target: "rdv-control", %merge_id, detail = %state,
                    "an account merge was resolved");
            })
        }
        _ => unreachable!("typed device notice"),
    })
}

/// Device names come from the account registry and are untrusted: strip control,
/// format and bidi characters so a name can neither forge a log line nor
/// disguise itself, while keeping ordinary punctuation and accents readable.
fn escaped_name(name: &str) -> String {
    fed_core::pairing::display_safe(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_removal_log_points_to_the_card_without_printing_its_code() {
        let payload =
            include_str!("../../../../test-vectors/rdv-wire/device-approval-notices.jsonl")
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .find_map(|row| {
                    let payload = &row["frame"]["payload"];
                    (payload["type"] == "device_removal_pending").then(|| payload.clone())
                })
                .unwrap();
        let payload = serde_json::from_value(payload).unwrap();
        let SignedPayload::DeviceRemovalPending(notice) = &payload else {
            unreachable!()
        };
        let code = notice.removal.validate().unwrap();
        let log = crate::rdv_control::test_log::CapturedLog::up_to(tracing::Level::INFO);
        log.during(notice_line(&payload).unwrap());
        let text = log.text();
        assert!(
            text.contains(
                "a device is scheduled for removal; review it with `ck callosum devices list`"
            ),
            "{text}"
        );
        assert!(!text.contains(&code));
        assert!(!text.contains(&code.replace('-', "")));
    }
}
