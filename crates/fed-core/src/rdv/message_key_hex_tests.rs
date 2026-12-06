// Signed registry rows and tombstones name a peer by its X25519 key. These
// tests pin the accepted shape exactly: 64 lowercase hex characters that
// decode to a usable (not small-order) key. Anything else refuses the whole
// signed payload at parse time.

use super::*;

/// A real key whose hex spelling contains letters, so its uppercase form is a
/// different string for the same 32 bytes.
const LOWERCASE_KEY: &str = "abababababababababababababababababababababababababababababababab";

/// The order-8 X25519 point, spelled in exactly the accepted shape: 64
/// lowercase hex characters. Only the small-order check can refuse it.
const SMALL_ORDER_KEY: &str = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

const SHAPE_MESSAGE: &str = "must be exactly 64 lowercase hex characters";
const SMALL_ORDER_MESSAGE: &str = "is not a usable X25519 key";

/// Each case is a key spelling and the refusal it must produce, or `None`
/// when the key is accepted.
fn key_cases() -> Vec<(&'static str, String, Option<&'static str>)> {
    vec![
        ("64-lowercase", LOWERCASE_KEY.to_string(), None),
        (
            "63-chars",
            LOWERCASE_KEY[..63].to_string(),
            Some(SHAPE_MESSAGE),
        ),
        ("65-chars", format!("{LOWERCASE_KEY}a"), Some(SHAPE_MESSAGE)),
        (
            "62-chars-whole-bytes",
            LOWERCASE_KEY[..62].to_string(),
            Some(SHAPE_MESSAGE),
        ),
        (
            "66-chars-whole-bytes",
            format!("{LOWERCASE_KEY}ab"),
            Some(SHAPE_MESSAGE),
        ),
        ("empty", String::new(), Some(SHAPE_MESSAGE)),
        (
            "uppercase",
            LOWERCASE_KEY.to_ascii_uppercase(),
            Some(SHAPE_MESSAGE),
        ),
        (
            "one-uppercase-char",
            format!("A{}", &LOWERCASE_KEY[1..]),
            Some(SHAPE_MESSAGE),
        ),
        (
            "non-hex",
            format!("g{}", &LOWERCASE_KEY[1..]),
            Some(SHAPE_MESSAGE),
        ),
        (
            "small-order",
            SMALL_ORDER_KEY.to_string(),
            Some(SMALL_ORDER_MESSAGE),
        ),
        ("all-zero", "00".repeat(32), Some(SMALL_ORDER_MESSAGE)),
    ]
}

fn assert_key_case(
    shape: &str,
    case: &str,
    result: Result<SignedPayload, MessageError>,
    expected: Option<&str>,
) {
    match (expected, result) {
        (None, Ok(_)) => {}
        (None, Err(error)) => panic!("{shape} {case}: a well-formed key was refused: {error}"),
        (Some(message), Ok(_)) => {
            panic!(
                "{shape} {case}: the key was accepted; expected a refusal containing {message:?}"
            )
        }
        (Some(message), Err(MessageError::Validation(text))) => assert!(
            text.contains(message),
            "{shape} {case}: refusal {text:?} must contain {message:?}"
        ),
        (Some(_), Err(error)) => {
            panic!("{shape} {case}: expected a validation refusal, got {error:?}")
        }
    }
}

fn tombstone_with_key(key: &str) -> SignedPayload {
    SignedPayload::Tombstone(Tombstone {
        server_seq: DecimalString::from(7),
        x25519_pubkey_hex: key.to_string(),
        enrollment_id: "enrollment".to_string(),
        generation: DecimalString::from(3),
        supersession_generation: Some(DecimalString::from(3)),
        issued_at_ms: DecimalString::from(1_700_000_000_000),
    })
}

#[test]
fn tombstone_key_must_be_64_lowercase_hex_and_not_small_order() {
    for (case, key, expected) in key_cases() {
        let value = serde_json::to_value(tombstone_with_key(&key)).unwrap();
        assert_key_case(
            "tombstone",
            case,
            parse_signed_payload_value(value),
            expected,
        );
    }
}

#[test]
fn registry_row_key_must_be_64_lowercase_hex_and_not_small_order() {
    for (case, key, expected) in key_cases() {
        let mut device = registry_row(Vec::new());
        device.x25519_pubkey_hex = key;
        let payload = SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(7),
            device,
            issued_at_ms: DecimalString::from(1_700_000_000_000),
            join_event_id: "01J4K9P5M7Q8R2S3T4V6W1X0YZ".into(),
        });
        let value = serde_json::to_value(payload).unwrap();
        assert_key_case(
            "registry row",
            case,
            parse_signed_payload_value(value),
            expected,
        );
    }
}

/// The order-1 Ed25519 point (the identity), spelled as 64 lowercase hex
/// characters. The row check is on spelling only, so it is accepted here; a
/// signature check with it fails wherever the key is used.
const WEAK_ED25519_KEY: &str = "0100000000000000000000000000000000000000000000000000000000000000";

const ED25519_MESSAGE: &str = "registry row ed25519_pubkey_hex";

/// A registry row's Ed25519 key must be spelled as exactly 64 lowercase hex
/// characters, the form the account service always sends. A row that breaks
/// it refuses the whole signed payload, as a bad X25519 key does. Whether the
/// key is a usable curve point is not checked, because the service does not
/// check it either.
#[test]
fn registry_row_ed25519_key_must_be_64_lowercase_hex() {
    let real = AccountSigningKeyPair::from_seed("row-key", [7; 32])
        .pin()
        .ed25519_pubkey_hex;
    assert!(real.bytes().any(|b| b.is_ascii_lowercase()));
    let cases: Vec<(&str, String, Option<&str>)> = vec![
        ("real-key", real.clone(), None),
        (
            "uppercase",
            real.to_ascii_uppercase(),
            Some(ED25519_MESSAGE),
        ),
        ("62-chars", real[..62].to_string(), Some(ED25519_MESSAGE)),
        ("65-chars", format!("{real}a"), Some(ED25519_MESSAGE)),
        ("non-hex", format!("g{}", &real[1..]), Some(ED25519_MESSAGE)),
        ("empty", String::new(), Some(ED25519_MESSAGE)),
        ("weak-point", WEAK_ED25519_KEY.to_string(), None),
    ];
    for (case, key, expected) in cases {
        let mut device = registry_row(Vec::new());
        device.ed25519_pubkey_hex = key;
        let joined = SignedPayload::DeviceJoined(DeviceJoined {
            server_seq: DecimalString::from(7),
            device: device.clone(),
            issued_at_ms: DecimalString::from(1_700_000_000_000),
            join_event_id: "01J4K9P5M7Q8R2S3T4V6W1X0YZ".into(),
        });
        assert_key_case(
            "joined row",
            case,
            parse_signed_payload_value(serde_json::to_value(joined).unwrap()),
            expected,
        );
        // The snapshot parser that tolerates oversized rows still refuses a
        // malformed key: only the candidate count is tolerated.
        let snapshot = serde_json::to_value(SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(7),
            devices: vec![device],
        }))
        .unwrap();
        assert_key_case(
            "tolerant snapshot row",
            case,
            parse_signed_payload_value_tolerating_oversized_snapshot_rows(snapshot)
                .map(|(payload, _)| payload),
            expected,
        );
    }
}
