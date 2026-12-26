// `callosum.devices_read` answers a failed inventory lookup with one generic
// `fed_target_unavailable` refusal, whether the store failed or the lookup
// task panicked. The warning logged first is the only record of which one
// happened and why.

use super::*;
use crate::rdv_control::test_log::CapturedLog;

/// Run `f` with a subscriber that records every event, and return the log.
fn captured_log(f: impl FnOnce()) -> String {
    let log = CapturedLog::up_to(tracing::Level::DEBUG);
    log.during(f);
    log.text()
}

#[test]
fn store_failure_is_logged_with_its_error_before_the_refusal() {
    let mut result = Some(serde_json::json!({}));
    let log = captured_log(|| {
        result = inventory_or_log(Ok(Err(cortexkit_store::StoreError::Backend(
            "disk image is malformed".into(),
        ))));
    });
    assert_eq!(result, None);
    assert!(log.contains("WARN"), "{log}");
    assert!(
        log.contains("could not read the paired devices from the store"),
        "{log}"
    );
    assert!(log.contains("disk image is malformed"), "{log}");
}

#[tokio::test]
async fn panicked_lookup_is_logged_before_the_refusal() {
    let join_error = crate::blocking::run_blocking::<(), _>("inventory lookup", || {
        panic!("inventory lookup exploded")
    })
    .await
    .unwrap_err();
    let mut result = Some(serde_json::json!({}));
    let log = captured_log(|| result = inventory_or_log(Err(join_error)));
    assert_eq!(result, None);
    assert!(log.contains("WARN"), "{log}");
    assert!(
        log.contains("the task that reads the paired devices failed"),
        "{log}"
    );
    assert!(log.contains("panicked"), "{log}");
}

#[test]
fn successful_lookup_passes_the_inventory_through_without_logging() {
    let inventory = serde_json::json!({"devices": [], "self": {}});
    let mut result = None;
    let log = captured_log(|| result = inventory_or_log(Ok(Ok(inventory.clone()))));
    assert_eq!(result, Some(inventory));
    assert!(log.is_empty(), "{log}");
}
