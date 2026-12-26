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
//!
//! [`validate`] and [`validate_top_level_strings`] apply exactly the same
//! rules without building the document, for callers that only need to know
//! the bytes are valid.

use std::{error::Error, fmt};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use zeroize::Zeroize as _;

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
    let mut value = StrictValue {
        depth: 0,
        failure: &mut failure,
    }
    .deserialize(&mut deserializer)
    .map_err(|e| classify(e, failure))?;
    if let Err(error) = deserializer.end() {
        wipe(&mut value);
        return Err(classify(error, None));
    }
    if !value.is_object() {
        return Err(StrictJsonError::TopLevelNotObject);
    }
    Ok(value)
}

/// Overwrite every string value in `value` before its memory is freed.
pub(crate) fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(members) => members.values_mut().for_each(wipe),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// An object under construction. If its document turns out to be malformed,
/// the strings read so far are wiped: a hello can carry a secret (fed-wire
/// §3.11), and a refused one must not leave it in freed memory.
#[derive(Default)]
struct PartialObject(serde_json::Map<String, Value>);

impl PartialObject {
    fn finish(mut self) -> Value {
        Value::Object(std::mem::take(&mut self.0))
    }
}

impl Drop for PartialObject {
    fn drop(&mut self) {
        self.0.values_mut().for_each(wipe);
    }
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
        let mut map = PartialObject::default();
        while let Some(key) = access.next_key::<String>()? {
            if map.0.contains_key(&key) {
                *self.failure = Some(StrictJsonError::DuplicateKey { key: key.clone() });
                return Err(de::Error::custom(format!("{DUPLICATE_KEY_MARKER} {key}")));
            }
            let value = access.next_value_seed(StrictValue {
                depth: self.depth + 1,
                failure: &mut *self.failure,
            })?;
            map.0.insert(key, value);
        }
        Ok(map.finish())
    }
}

/// What a top-level member asked for by [`validate_top_level_strings`] held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopLevelMember {
    /// The document has no such member.
    Absent,
    /// The member is a string, decoded.
    String(String),
    /// The member is present with a value of any other JSON type.
    Other,
}

/// Check a strict-JSON document against every rule [`parse`] enforces
/// without building it.
///
/// The result is exactly `parse(bytes).map(drop)`. Memory is the keys of one
/// object at a time, not the document, so use this when only validity
/// matters: a JSON tree of many small values costs many times its bytes.
pub fn validate(bytes: &[u8]) -> Result<(), StrictJsonError> {
    validate_top_level_strings(bytes, []).map(|[]| ())
}

/// [`validate`], also returning the top-level members named in `fields`.
/// A member that is a string is decoded; any other value is reported only as
/// [`TopLevelMember::Other`], so nothing else in the document is kept.
pub fn validate_top_level_strings<const N: usize>(
    bytes: &[u8],
    fields: [&str; N],
) -> Result<[TopLevelMember; N], StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    // As in `parse`: the visitor's depth bound is the authoritative one.
    deserializer.disable_recursion_limit();
    let mut failure = None;
    let mut members = std::array::from_fn(|_| TopLevelMember::Absent);
    let shape = Checked {
        depth: 0,
        failure: &mut failure,
        capture: Capture::Root {
            fields: &fields,
            members: &mut members,
        },
    }
    .deserialize(&mut deserializer)
    .map_err(|e| classify(e, failure))?;
    deserializer.end().map_err(|e| classify(e, None))?;
    if !matches!(shape, Shape::Object) {
        return Err(StrictJsonError::TopLevelNotObject);
    }
    Ok(members)
}

/// The kind of value a [`Checked`] pass saw, with a string kept only where it
/// was asked for.
enum Shape {
    Object,
    String(String),
    Other,
}

/// Which strings a [`Checked`] pass keeps.
enum Capture<'a, 'f> {
    /// The document root: keep the string values of the top-level members
    /// named in `fields`, in the matching slot of `members`.
    Root {
        fields: &'f [&'f str],
        members: &'a mut [TopLevelMember],
    },
    /// A requested top-level member: keep its value if it is a string.
    Member,
    /// Anything else: keep nothing.
    Nothing,
}

/// The non-building twin of [`StrictValue`]: the same depth bound, duplicate
/// key rule and number rule, applied while discarding every value.
struct Checked<'a, 'f> {
    depth: usize,
    failure: &'a mut Option<StrictJsonError>,
    capture: Capture<'a, 'f>,
}

impl<'de> DeserializeSeed<'de> for Checked<'_, '_> {
    type Value = Shape;

    fn deserialize<D>(self, deserializer: D) -> Result<Shape, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Checked<'_, '_> {
    type Value = Shape;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Shape, E> {
        Ok(Shape::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Shape, E> {
        Ok(Shape::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Shape, E> {
        Ok(Shape::Other)
    }

    fn visit_f64<E>(self, v: f64) -> Result<Shape, E>
    where
        E: de::Error,
    {
        // The same backstop as `StrictVisitor::visit_f64`.
        if !v.is_finite() {
            return Err(de::Error::custom("non-finite number"));
        }
        Ok(Shape::Other)
    }

    fn visit_str<E>(self, v: &str) -> Result<Shape, E> {
        Ok(match self.capture {
            Capture::Member => Shape::String(v.to_owned()),
            _ => Shape::Other,
        })
    }

    fn visit_string<E>(self, v: String) -> Result<Shape, E> {
        Ok(match self.capture {
            Capture::Member => Shape::String(v),
            _ => Shape::Other,
        })
    }

    fn visit_unit<E>(self) -> Result<Shape, E> {
        Ok(Shape::Other)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Shape, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_DEPTH {
            *self.failure = Some(StrictJsonError::TooDeep);
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        while seq
            .next_element_seed(Checked {
                depth: self.depth + 1,
                failure: &mut *self.failure,
                capture: Capture::Nothing,
            })?
            .is_some()
        {}
        Ok(Shape::Other)
    }

    fn visit_map<A>(self, mut access: A) -> Result<Shape, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_DEPTH {
            *self.failure = Some(StrictJsonError::TooDeep);
            return Err(de::Error::custom(DEPTH_MARKER));
        }
        let (fields, mut members): (&[&str], _) = match self.capture {
            Capture::Root { fields, members } => (fields, Some(members)),
            _ => (&[], None),
        };
        let mut keys = std::collections::HashSet::new();
        while let Some(key) = access.next_key::<String>()? {
            if keys.contains(&key) {
                *self.failure = Some(StrictJsonError::DuplicateKey { key: key.clone() });
                return Err(de::Error::custom(format!("{DUPLICATE_KEY_MARKER} {key}")));
            }
            let slot = fields.iter().position(|field| *field == key);
            let shape = access.next_value_seed(Checked {
                depth: self.depth + 1,
                failure: &mut *self.failure,
                capture: if slot.is_some() {
                    Capture::Member
                } else {
                    Capture::Nothing
                },
            })?;
            if let (Some(slot), Some(members)) = (slot, members.as_deref_mut()) {
                members[slot] = match shape {
                    Shape::String(value) => TopLevelMember::String(value),
                    Shape::Object | Shape::Other => TopLevelMember::Other,
                };
            }
            keys.insert(key);
        }
        Ok(Shape::Object)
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

    /// Every JSON document in the shared corpora, plus each JSON object or
    /// array inside them and each string member that is itself JSON text.
    fn corpus_inputs() -> Vec<Vec<u8>> {
        fn embedded(value: &Value, out: &mut Vec<Vec<u8>>) {
            match value {
                Value::String(text) if text.starts_with(['{', '[']) => {
                    out.push(text.as_bytes().to_vec());
                }
                Value::Array(items) => {
                    out.push(serde_json::to_vec(value).unwrap());
                    items.iter().for_each(|item| embedded(item, out));
                }
                Value::Object(members) => {
                    out.push(serde_json::to_vec(value).unwrap());
                    members.values().for_each(|member| embedded(member, out));
                }
                _ => {}
            }
        }
        let mut inputs = Vec::new();
        for corpus in [
            include_str!("../../../test-vectors/rdv-wire/parse-reject.jsonl"),
            include_str!("../../../test-vectors/rdv-wire/canonical-valid.jsonl"),
            include_str!("../../../test-vectors/rdv-wire/epoch-push-claims.jsonl"),
            include_str!("../../../test-vectors/fed-wire/headers.jsonl"),
            include_str!("../../../test-vectors/hello-identity-v3/hello-identity.jsonl"),
            include_str!("../../../test-vectors/fed-wire/effects-v2.jsonl"),
            include_str!("../../../test-vectors/fed-wire/host-refusal-hint.jsonl"),
            include_str!("../../../test-vectors/fed-wire/module-error-relay.jsonl"),
            include_str!("../../../test-vectors/fed-wire/verification-code.jsonl"),
        ] {
            for line in corpus.lines() {
                inputs.push(line.as_bytes().to_vec());
                if let Ok(value) = serde_json::from_str::<Value>(line) {
                    embedded(&value, &mut inputs);
                }
            }
        }
        for line in include_str!("../../../test-vectors/rdv-wire/nesting-depth.jsonl").lines() {
            let depth = serde_json::from_str::<Value>(line).unwrap()["array_depth"]
                .as_u64()
                .unwrap() as usize;
            inputs.push(
                format!(
                    r#"{{"nested":{}"leaf"{}}}"#,
                    "[".repeat(depth),
                    "]".repeat(depth)
                )
                .into_bytes(),
            );
        }
        for (open, close) in [(r#"{"a":"#, "}"), ("[", "]")] {
            for depth in [126, 127, 128, 129] {
                inputs.push(
                    format!(
                        r#"{{"v":{}null{}}}"#,
                        open.repeat(depth),
                        close.repeat(depth)
                    )
                    .into_bytes(),
                );
            }
        }
        for edge in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"a":1,"\u0061":2}"#,
            br#"{"o":{"x":[{"k":1,"k":1}]}}"#,
            br#"{"a":NaN}"#,
            br#"{"a":1e400}"#,
            br#"{"a":-0,"b":1.5e-400,"c":18446744073709551616}"#,
            br#"{"a":"\ud800"}"#,
            br#"{"a":1} x"#,
            br#"{"a":1}{"b":2}"#,
            b"\xef\xbb\xbf{}",
            b"{\"a\":\"\xff\"}",
            b"",
            b"[]",
            b"42",
            b"\"s\"",
            b"null",
            br#"{"code":"x","message":null,"detail":{"code":5}}"#,
            br#"{"code":{"nested":"x"},"message":["m"]}"#,
        ] {
            inputs.push(edge.to_vec());
        }
        inputs
    }

    /// `validate` must accept and refuse exactly what `parse` does, with the
    /// same error, and `validate_top_level_strings` must report the same
    /// top-level strings the parsed document holds.
    #[test]
    fn validate_agrees_with_parse_on_the_shared_corpora() {
        let (mut accepted, mut refused) = (0, 0);
        for input in corpus_inputs() {
            let shown = String::from_utf8_lossy(&input).into_owned();
            let parsed = parse(&input);
            assert_eq!(
                validate(&input),
                parsed.as_ref().map(drop).map_err(Clone::clone),
                "{shown}"
            );
            let fields = ["type", "code", "message", "name"];
            let members = validate_top_level_strings(&input, fields);
            match parsed {
                Ok(document) => {
                    accepted += 1;
                    let expected = fields.map(|field| match document.get(field) {
                        None => TopLevelMember::Absent,
                        Some(Value::String(text)) => TopLevelMember::String(text.clone()),
                        Some(_) => TopLevelMember::Other,
                    });
                    assert_eq!(members, Ok(expected), "{shown}");
                }
                Err(error) => {
                    refused += 1;
                    assert_eq!(members, Err(error), "{shown}");
                }
            }
        }
        // The corpora must exercise both outcomes, or agreement proves little.
        assert!(accepted >= 50 && refused >= 20, "{accepted} / {refused}");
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
