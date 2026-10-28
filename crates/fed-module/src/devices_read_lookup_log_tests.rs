// `callosum.devices_read` answers a failed inventory lookup with one generic
// `fed_target_unavailable` refusal, whether the store failed or the lookup
// task panicked. The warning logged first is the only record of which one
// happened and why.

use super::*;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `f` with a subscriber that records every event, and return the log.
fn captured_log(f: impl FnOnce()) -> String {
    let output = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let writer = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = output.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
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
        log.contains("callosum.devices_read store lookup failed"),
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
        log.contains("callosum.devices_read lookup task failed"),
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
