//! A push target key must name a key a device could hold: exactly 32 bytes of
//! lowercase hex, and not a small-order X25519 point.

use super::*;

const ORDER_EIGHT_POINT_HEX: &str =
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

fn push_device_read_body(target: &str) -> Value {
    serde_json::json!({
        "method": PUSH_DEVICE_READ_OPERATION,
        "params": { "target_x25519_pubkey_hex": target },
    })
}

#[test]
fn a_small_order_push_target_key_is_refused() {
    let one = format!("01{}", "00".repeat(31));
    for small_order in ["00".repeat(32), one, ORDER_EIGHT_POINT_HEX.to_string()] {
        let error = validate_target_x25519_pubkey_hex(&small_order)
            .expect_err("a small-order target key must be refused");
        assert!(error.contains("small-order"), "{error}");
        assert!(
            parse_local_push_device_read_value(&push_device_read_body(&small_order)).is_err(),
            "push_device_read accepted small-order target {small_order}"
        );
    }
}

#[test]
fn an_ordinary_push_target_key_is_still_accepted() {
    let target = fed_core::identity::PushSealKeypair::generate()
        .public()
        .to_hex();
    assert_eq!(validate_target_x25519_pubkey_hex(&target), Ok(()));
    assert_eq!(
        parse_local_push_device_read_value(&push_device_read_body(&target)),
        Ok(target.clone())
    );
    // The lowercase-only rule is unchanged.
    assert!(validate_target_x25519_pubkey_hex(&target.to_ascii_uppercase()).is_err());
}
