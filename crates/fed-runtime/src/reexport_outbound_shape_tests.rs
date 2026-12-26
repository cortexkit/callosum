// The outbound cap check reads a JSON snapshot. One without a `modules` array
// cannot be counted, so it must come back as a cap violation (which makes the
// sender suppress its catalog) rather than panic the peer's session task.

use super::*;
use serde_json::json;

#[test]
fn snapshot_without_a_modules_array_is_a_cap_violation_not_a_panic() {
    for snapshot in [
        json!({}),
        json!({"modules": null}),
        json!({"modules": {"quota": {}}}),
        json!([]),
    ] {
        let violation = std::panic::catch_unwind(|| validate_outbound_class_a(&snapshot))
            .unwrap_or_else(|_| panic!("validating {snapshot} panicked"))
            .expect_err("a snapshot without a modules array cannot pass the cap check");
        assert_eq!(violation.dimension, "modules_array_missing", "{snapshot}");
    }
}

#[test]
fn empty_modules_array_still_passes() {
    assert_eq!(validate_outbound_class_a(&json!({"modules": []})), Ok(()));
}
