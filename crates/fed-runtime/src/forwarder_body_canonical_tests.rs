// What the serving side does to a call body before forwarding it
// (fed-wire §8.3): the executed body is the canonical re-serialization of the
// parsed one, a number whose value that would change is refused, and the
// peer-reserved fields are refused on both surfaces. Included into
// `forwarder::tests`, so the parent's helpers are in scope through `super`.

use super::*;

fn tool_body_refusal(body: &str) -> Option<String> {
    canonicalize_call_body(body.as_bytes()).err()
}

fn forwarded_tool_body(body: &str) -> serde_json::Value {
    let canonical = canonicalize_call_body(body.as_bytes())
        .unwrap_or_else(|error| panic!("{body} must be forwarded: {error}"));
    serde_json::from_slice(&canonical.bytes).expect("canonical bytes are one JSON document")
}

#[test]
fn numbers_that_change_value_on_re_serialization_are_refused() {
    for number in [
        // Beyond 64 bits: it would reach the module as 1.2345678901234568e+22.
        "12345678901234567890123",
        // More digits than a double holds: it would reach the module as 0.1.
        "0.10000000000000000555",
        // One below i64::MIN: it would become a rounded double.
        "-9223372036854775809",
        // Underflows to zero.
        "1e-400",
    ] {
        let body = format!(r#"{{"name":"t","arguments":{{"n":{number}}}}}"#);
        let refused = tool_body_refusal(&body)
            .unwrap_or_else(|| panic!("{number} changes value and must be refused"));
        assert!(
            refused.contains("cannot be forwarded exactly"),
            "{number}: {refused}"
        );
    }
}

#[test]
fn an_inexact_number_is_refused_wherever_it_sits() {
    for body in [
        r#"{"name":"t","arguments":{"deep":[{"x":[12345678901234567890123]}]}}"#,
        r#"{"name":"t","arguments":{},"future_field":12345678901234567890123}"#,
        r#"{"name":"t","arguments":{},"progress_token":12345678901234567890123}"#,
    ] {
        assert!(tool_body_refusal(body).is_some(), "{body} must be refused");
    }
}

#[test]
fn numbers_whose_value_survives_are_forwarded_with_that_value() {
    // The spelling may change (1E2 goes out as 100.0); the value may not.
    let doc = forwarded_tool_body(
        r#"{"name":"t","arguments":{
            "exp":1E2,"neg_zero":-0,"tenth":0.1,"trailing":1.50,
            "u64_max":18446744073709551615,"i64_min":-9223372036854775808,
            "above_safe":9007199254740993,"exact_big_double":10000000000000000000000,
            "tiny":5e-324,"plain":42,"negative":-17.25
        }}"#,
    );
    let arguments = &doc["arguments"];
    assert_eq!(arguments["exp"].as_f64(), Some(100.0));
    assert_eq!(arguments["tenth"].as_f64(), Some(0.1));
    assert_eq!(arguments["trailing"].as_f64(), Some(1.5));
    assert_eq!(arguments["u64_max"].as_u64(), Some(u64::MAX));
    assert_eq!(arguments["i64_min"].as_i64(), Some(i64::MIN));
    assert_eq!(
        arguments["above_safe"].as_u64(),
        Some(9_007_199_254_740_993)
    );
    assert_eq!(arguments["exact_big_double"].as_f64(), Some(1e22));
    assert_eq!(arguments["plain"].as_u64(), Some(42));
    assert_eq!(arguments["negative"].as_f64(), Some(-17.25));
}

#[test]
fn digits_inside_strings_are_not_numbers() {
    // Only number tokens are checked. A long digit string, one after an
    // escaped quote, and a key made of digits all stay as they are.
    let doc = forwarded_tool_body(
        r#"{"name":"t","arguments":{
            "id":"12345678901234567890123",
            "quoted":"a \"12345678901234567890123\" b \\",
            "12345678901234567890123":true
        }}"#,
    );
    assert_eq!(doc["arguments"]["id"], "12345678901234567890123");
    assert_eq!(
        doc["arguments"]["quoted"],
        "a \"12345678901234567890123\" b \\"
    );
    assert_eq!(doc["arguments"]["12345678901234567890123"], true);
}

#[test]
fn management_bodies_get_the_same_number_check() {
    let refused = canonicalize_management_body(
        br#"{"method":"usage.get","params":{"since":12345678901234567890123}}"#,
    )
    .err()
    .expect("an inexact number in a management body must be refused");
    assert!(refused.contains("cannot be forwarded exactly"), "{refused}");
    // Positive control: an exact number goes through.
    assert!(
        canonicalize_management_body(br#"{"method":"usage.get","params":{"since":1E2}}"#).is_ok()
    );
}

#[test]
fn a_peer_supplied_preset_is_refused_on_the_management_surface_too() {
    let refused =
        canonicalize_management_body(br#"{"method":"usage.get","params":{},"preset":"head"}"#)
            .err()
            .expect("a peer-supplied preset must be refused on management calls");
    assert!(refused.contains("preset"), "{refused}");
    // A `preset` inside params belongs to the operation.
    assert!(
        canonicalize_management_body(br#"{"method":"usage.get","params":{"preset":"x"}}"#).is_ok()
    );
}

#[test]
fn exact_decimal_compares_values_not_spellings() {
    const SAME: &str = "a spelling that keeps the value must be forwarded:";
    let value = |text: &str| ExactDecimal::parse(text).expect(text);
    assert_eq!(value("1E2"), value("100.0"), "{SAME} 1E2");
    assert_eq!(value("100"), value("1e+2"), "{SAME} 100");
    assert_eq!(value("-0"), value("0.0"), "{SAME} -0");
    assert_eq!(
        value("0e999999999999999999999"),
        value("0"),
        "{SAME} 0e999999999999999999999"
    );
    assert_eq!(value("0.0010"), value("1e-3"), "{SAME} 0.0010");
    assert_ne!(value("0.1"), value("0.10000000000000000555"));
    assert_ne!(value("1"), value("-1"));
    // An exponent beyond i64 saturates instead of overflowing. Such a number
    // is never finite and non-zero, so it still differs from any forwarded one.
    assert_ne!(value("1e999999999999999999999"), value("0"));
    assert!(number_round_trips("0e999999999999999999999"));
}

#[tokio::test]
async fn an_inexact_number_is_refused_bad_call_before_dispatch() {
    let profile = test_peer();
    let peer = &profile.peers[0];
    let dispatch = Arc::new(FakeDispatch::quick(DispatchOutcome::Response { body: b"ok".to_vec(), binary: false }));
    let (store, dir) = temp_store("inexact-number");
    let (fwd, mut rx) = forwarder(Arc::clone(&dispatch), Arc::clone(&store), 4);

    let mut inexact = call(1, "stub", "stub_echo");
    inexact.body = br#"{"name":"stub_echo","arguments":{"n":12345678901234567890123}}"#.to_vec();
    fwd.on_call(peer, inexact).await;
    let frame = rx.recv().await.unwrap();
    assert_eq!(
        frame.kind, "error",
        "an inexact number must be refused before dispatch: {frame:?}"
    );
    assert_eq!(error_code(&frame), "fed_bad_call");
    assert!(
        error_message(&frame).contains("12345678901234567890123"),
        "the refusal names the number: {}",
        error_message(&frame)
    );
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);

    // Positive control: the same call with an exact number is dispatched.
    let mut exact = call(2, "stub", "stub_echo");
    exact.body = br#"{"name":"stub_echo","arguments":{"n":1E2}}"#.to_vec();
    fwd.on_call(peer, exact).await;
    let frame = rx.recv().await.unwrap();
    assert_eq!(frame.kind, "response");
    assert_eq!(dispatch.calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(&dir).ok();
}
