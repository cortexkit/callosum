//! Strict JSON parsing (fed-wire §5.0).
//!
//! Everything the fed layer parses — frame headers, catalog bodies, the §8.3
//! call-body parse — goes through [`parse`], which rejects what stock
//! serde_json silently tolerates: **duplicate member names at any object
//! level** (serde_json is last-wins by default, the exact parser-divergence
//! smuggling vector §5.0 exists to kill). Depth is capped at 128 (enforced by
//! our own counter, not just serde_json's recursion limit) and the top level
//! must be an object. Non-finite numbers cannot appear in valid JSON text, so
//! rejecting them requires no extra work here.

use std::{error::Error, fmt};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// fed-wire §5.0 nesting bound.
pub const MAX_DEPTH: usize = 128;

/// Largest integer a fed field may carry (safe-integer range, §5.0).
pub const MAX_SAFE_INT: u64 = (1 << 53) - 1;

/// Parse a strict-JSON document: top-level object, no duplicate keys at any
/// level, depth ≤ [`MAX_DEPTH`].
pub fn parse(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    // The visitor's inclusive container bound must be authoritative: serde's
    // stock recursion limit rejects otherwise legal depth-128 documents.
    deserializer.disable_recursion_limit();
    let mut failure = None;
    let value = StrictValue {
        depth: 0,
        failure: &mut failure,
    }
    .deserialize(&mut deserializer)
    .map_err(|e| classify(e, failure))?;
    deserializer.end().map_err(|e| classify(e, None))?;
    if !value.is_object() {
        return Err(StrictJsonError::TopLevelNotObject);
    }
    Ok(value)
}

// Preserve visitor failures separately because serde's custom error erases
// their type, and diagnostic text (including user-supplied keys) is not a tag.
fn classify(e: serde_json::Error, failure: Option<StrictJsonError>) -> StrictJsonError {
    failure.unwrap_or_else(|| StrictJsonError::Syntax(e.to_string()))
}

const DUPLICATE_KEY_MARKER: &str = "strict-json duplicate key:";
const DEPTH_MARKER: &str = "strict-json depth cap exceeded";

/// Recursive `Value` builder that fails on duplicate keys and depth overrun.
struct StrictValue<'a> {
    depth: usize,
    failure: &'a mut Option<StrictJsonError>,
}

impl<'de> DeserializeSeed<'de> for StrictValue<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor {
            depth: self.depth,
            failure: self.failure,
        })
    }
}

struct StrictVisitor<'a> {
    depth: usize,
    failure: &'a mut Option<StrictJsonError>,
}

impl<'de> Visitor<'de> for StrictVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E>
    where
        E: de::Error,
    {
        // Valid JSON text cannot encode NaN/Infinity; this is a backstop
        // against a deserializer feature ever changing underneath us.
        if !v.is_finite() {
            return Err(de::Error::custom("non-finite number"));
        }
        Ok(Value::from(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_DEPTH {
            *self.failure = Some(StrictJsonError::TooDeep);
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictValue {
            depth: self.depth + 1,
            failure: &mut *self.failure,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut access: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_DEPTH {
            *self.failure = Some(StrictJsonError::TooDeep);
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        let mut map = serde_json::Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                *self.failure = Some(StrictJsonError::DuplicateKey { key: key.clone() });
                return Err(de::Error::custom(format!("{DUPLICATE_KEY_MARKER} {key}")));
            }
            let value = access.next_value_seed(StrictValue {
                depth: self.depth + 1,
                failure: &mut *self.failure,
            })?;
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonError {
    Syntax(String),
    DuplicateKey { key: String },
    TooDeep,
    TopLevelNotObject,
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(e) => write!(f, "json syntax: {e}"),
            Self::DuplicateKey { key } => write!(f, "duplicate object key '{key}'"),
            Self::TooDeep => write!(f, "nesting exceeds depth cap {MAX_DEPTH}"),
            Self::TopLevelNotObject => write!(f, "top level is not an object"),
        }
    }
}

impl Error for StrictJsonError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_failure_classification_is_structural() {
        let key = " strict-json depth cap exceeded at line 99 ";
        let bytes = format!("{{{0}:1,{0}:2}}", serde_json::to_string(key).unwrap());
        assert_eq!(
            parse(bytes.as_bytes()),
            Err(StrictJsonError::DuplicateKey { key: key.into() })
        );
        let error = <serde_json::Error as de::Error>::custom(DUPLICATE_KEY_MARKER);
        assert!(matches!(classify(error, None), StrictJsonError::Syntax(_)));
        let error = <serde_json::Error as de::Error>::custom("changed depth diagnostic");
        assert_eq!(
            classify(error, Some(StrictJsonError::TooDeep)),
            StrictJsonError::TooDeep
        );
    }

    #[test]
    fn strict_json_accepts_128_containers_and_rejects_129() {
        for (open, close) in [(r#"{"a":"#, "}"), ("[", "]")] {
            let at_cap = format!("{}null{}", open.repeat(127), close.repeat(127));
            let over_cap = format!("{}null{}", open.repeat(128), close.repeat(128));
            assert!(
                parse(format!(r#"{{"value":{at_cap}}}"#).as_bytes()).is_ok(),
                "128 containers must be accepted"
            );
            assert_eq!(
                parse(format!(r#"{{"value":{over_cap}}}"#).as_bytes()),
                Err(StrictJsonError::TooDeep)
            );
        }
    }

    #[test]
    fn strict_entry_points_refuse_deep_descent_on_small_stack() {
        if let Ok(entry) = std::env::var("FED_JSON_DEPTH_CHILD") {
            // Use the default 2 MiB Tokio worker stack, including the larger
            // Profile::parse caller frame in debug builds. A subprocess turns
            // stack overflow into a named failure instead of aborting the suite.
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    for (open, close) in [("[", "]"), (r#"{"a":"#, "}")] {
                        let legal = format!("{}null{}", open.repeat(127), close.repeat(127));
                        let legal_bytes = format!(r#"{{"type":"relay_ready","value":{legal}}}"#).into_bytes();
                        match entry.as_str() {
                            "call" => assert!(parse(&legal_bytes).is_ok()),
                            "header" => assert!(crate::frame::parse_header(format!(r#"{{"type":"keepalive","value":{legal}}}"#).as_bytes()).is_ok()),
                            "catalog" => assert!(crate::catalog::translate_snapshot(format!(r#"{{"modules":[],"value":{legal}}}"#).as_bytes(), crate::catalog::CatalogNegotiation::default()).is_ok()),
                            "profile" => assert!(crate::profile::Profile::parse(&format!(r#"{{"device_key_path":"/tmp/fed.key","peers":[],"value":{legal}}}"#), crate::identity::PublicKey::from_bytes_unchecked([0; 32])).is_ok()),
                            "rdv" => assert!(crate::rdv::json::parse(&legal_bytes).is_ok()),
                            "rdv_message" => assert!(crate::rdv::message::parse_server_message(&legal_bytes).is_ok()),
                            // Rendezvous enrollment and client-message envelopes
                            // have different required fields. Their schema errors
                            // must follow acceptance of legal-depth rendezvous JSON.
                            _ => assert!(!matches!(rdv_entry(&entry, &legal_bytes), Err(crate::rdv::message::MessageError::Json(_)))),
                        }
                        let nested =
                            format!("{}null{}", open.repeat(100_000), close.repeat(100_000));
                        let bytes = format!(r#"{{"value":{nested}}}"#).into_bytes();
                        match entry.as_str() {
                            "call" => assert_eq!(parse(&bytes), Err(StrictJsonError::TooDeep)),
                            "header" => assert!(matches!(
                                crate::frame::parse_header(&bytes),
                                Err(crate::frame::HeaderError::Json(StrictJsonError::TooDeep))
                            )),
                            "catalog" => assert!(matches!(
                                crate::catalog::translate_snapshot(&bytes, crate::catalog::CatalogNegotiation::default()),
                                Err(crate::catalog::CatalogError::Json(StrictJsonError::TooDeep))
                            )),
                            "profile" => assert!(crate::profile::Profile::parse(
                                std::str::from_utf8(&bytes).unwrap(),
                                crate::identity::PublicKey::from_bytes_unchecked([0; 32])
                            )
                            .unwrap_err()
                            .to_string()
                            .contains("nesting exceeds depth cap")),
                            "rdv" => assert!(matches!(
                                crate::rdv::json::parse(&bytes),
                                Err(crate::rdv::json::JsonError::NestingDepthExceeded { max: 128 })
                            )),
                            "rdv_message" => assert!(matches!(
                                crate::rdv::message::parse_server_message(&bytes),
                                Err(crate::rdv::message::MessageError::Json(
                                    crate::rdv::json::JsonError::NestingDepthExceeded { max: 128 }
                                ))
                            )),
                            _ => assert!(matches!(rdv_entry(&entry, &bytes), Err(crate::rdv::message::MessageError::Json(crate::rdv::json::JsonError::NestingDepthExceeded { max: 128 })))),
                        }
                    }
                    if entry == "rdv_message" {
                        // Signed epoch-push claim payloads use serde_json, not
                        // either strict parser. Replay all shared claim-shape
                        // fixtures on the same stack without changing the files.
                        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
                        let mut count = 0;
                        for line in include_str!("../../../test-vectors/rdv-wire/epoch-push-claims.jsonl").lines().filter(|line| !line.is_empty()) {
                            let vector: Value = serde_json::from_str(line).unwrap();
                            let payload = serde_json::to_vec(&vector["jws_payload"]).unwrap();
                            let jws = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(payload));
                            let result = crate::rdv::parse_epoch_push_jws(&jws);
                            assert_eq!(result.is_ok(), vector["expected"] == "ok");
                            count += 1;
                        }
                        assert_eq!(count, 15);
                    }
                })
                .unwrap()
                .join()
                .unwrap();
            return;
        }
        // A missing guard aborts the small-stack thread's process. Isolate it
        // so the parent reports a named regression instead of losing the suite.
        for entry in [
            "call",
            "header",
            "catalog",
            "profile",
            "rdv",
            "rdv_message",
            "rdv_client",
            "rdv_challenge_request",
            "rdv_challenge",
            "rdv_enroll",
            "rdv_enrollment",
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "strict_json::tests::strict_entry_points_refuse_deep_descent_on_small_stack",
                    "--nocapture",
                ])
                .env("FED_JSON_DEPTH_CHILD", entry)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "depth guard failed on a 2 MiB stack for {entry}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fn rdv_entry(entry: &str, bytes: &[u8]) -> Result<(), crate::rdv::message::MessageError> {
        use crate::rdv::message::*;
        match entry {
            "rdv_client" => parse_client_message(bytes).map(|_| ()),
            "rdv_challenge_request" => parse_enroll_challenge_request(bytes).map(|_| ()),
            "rdv_challenge" => parse_challenge_body(bytes).map(|_| ()),
            "rdv_enroll" => parse_enroll_request(bytes).map(|_| ()),
            "rdv_enrollment" => parse_enrollment_response(bytes).map(|_| ()),
            _ => panic!("unknown entry point: {entry}"),
        }
    }

    #[test]
    fn accepts_well_formed_objects() {
        let v = parse(br#"{"type":"call","effect":{"incarnation":"u","seq":1},"n":1.5}"#)
            .expect("valid strict json");
        assert_eq!(v["type"], "call");
        assert_eq!(v["effect"]["seq"], 1);
    }

    /// NON-VACUITY (broker-demanded): stock serde_json ACCEPTS this payload
    /// (last-wins), so a test that only checked our parser's rejection could
    /// pass even if we delegated to the stock behavior. Prove the divergence.
    #[test]
    fn rejects_duplicate_keys_that_stock_serde_json_accepts() {
        let payload = br#"{"name":"read","name":"bash","arguments":{}}"#;

        // Stock parser: last-wins, silently.
        let stock: Value = serde_json::from_slice(payload).expect("stock serde_json accepts");
        assert_eq!(stock["name"], "bash", "stock behavior is last-wins");

        // Ours: rejected with the key named.
        assert_eq!(
            parse(payload),
            Err(StrictJsonError::DuplicateKey {
                key: "name".to_string()
            })
        );
    }

    #[test]
    fn rejects_nested_duplicate_keys() {
        let payload = br#"{"arguments":{"a":{"x":1,"x":2}}}"#;
        // Stock accepts nested duplicates too.
        assert!(serde_json::from_slice::<Value>(payload).is_ok());
        assert_eq!(
            parse(payload),
            Err(StrictJsonError::DuplicateKey {
                key: "x".to_string()
            })
        );
    }

    #[test]
    fn rejects_duplicate_keys_inside_arrays_of_objects() {
        let payload = br#"{"modules":[{"module_id":"a","module_id":"b"}]}"#;
        assert!(matches!(
            parse(payload),
            Err(StrictJsonError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn rejects_non_object_top_level() {
        for payload in [&b"[1,2,3]"[..], b"42", b"\"str\"", b"null", b"true"] {
            assert_eq!(parse(payload), Err(StrictJsonError::TopLevelNotObject));
        }
    }

    #[test]
    fn rejects_deep_nesting() {
        // 200 levels of {"a": {"a": ... }} — past the 128 cap.
        let mut payload = String::new();
        for _ in 0..200 {
            payload.push_str(r#"{"a":"#);
        }
        payload.push('1');
        for _ in 0..200 {
            payload.push('}');
        }
        assert_eq!(parse(payload.as_bytes()), Err(StrictJsonError::TooDeep));
    }

    #[test]
    fn accepts_nesting_at_the_cap_boundary() {
        // 127 nested objects stays under the cap.
        let mut payload = String::new();
        for _ in 0..127 {
            payload.push_str(r#"{"a":"#);
        }
        payload.push('1');
        for _ in 0..127 {
            payload.push('}');
        }
        parse(payload.as_bytes()).expect("127-deep is within the cap");
    }

    #[test]
    fn rejects_trailing_garbage_and_syntax_errors() {
        assert!(matches!(
            parse(br#"{"a":1} extra"#),
            Err(StrictJsonError::Syntax(_))
        ));
        assert!(matches!(
            parse(br#"{"a":"#),
            Err(StrictJsonError::Syntax(_))
        ));
        assert!(matches!(
            parse(b"\xff\xfe"),
            Err(StrictJsonError::Syntax(_))
        ));
        // NaN/Infinity are not valid JSON text.
        assert!(matches!(
            parse(br#"{"a":NaN}"#),
            Err(StrictJsonError::Syntax(_))
        ));
    }
}
