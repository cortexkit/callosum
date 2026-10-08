//! rdv-wire strict JSON and canonicalization (docs/rdv-wire.md §1.2).
//!
//! The rendezvous wire contract rejects more than stock `serde_json`: duplicate
//! keys anywhere, any JSON number literal, non-NFC strings, and non-minimal
//! escapes. Canonicalization then sorts object keys byte-lexicographically,
//! emits decimal-like quantities only as strings supplied by the caller, and
//! uses the minimal escape set required by the spec.

use std::{error::Error, fmt};

use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

pub(crate) const MAX_NESTING_DEPTH: usize = 128;

/// Parse one rdv-wire JSON document. All rdv-wire documents are JSON objects at
/// the top level, so arrays and scalars are rejected even if the JSON syntax is
/// otherwise valid.
pub fn parse(bytes: &[u8]) -> Result<Value, JsonError> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(JsonError::Syntax("UTF-8 BOM is not allowed".into()));
    }
    check_nesting_depth(bytes)?;
    let mut parser = Parser { bytes, pos: 0 };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::Syntax(
            "trailing bytes after JSON document".into(),
        ));
    }
    if !value.is_object() {
        return Err(JsonError::TopLevelNotObject);
    }
    Ok(value)
}

// Reject excessive container nesting before recursive parsing can exhaust a
// small stack. Quoted brackets are data; escapes consume the next string byte,
// so an escaped backslash cannot accidentally hide the following closing quote.
fn check_nesting_depth(bytes: &[u8]) -> Result<(), JsonError> {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_NESTING_DEPTH {
                        return Err(JsonError::NestingDepthExceeded {
                            max: MAX_NESTING_DEPTH,
                        });
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Canonicalize one semantic JSON value to the rdv-wire signing form.
pub fn canonical_string(value: &Value) -> Result<String, JsonError> {
    String::from_utf8(canonical_bytes(value)?).map_err(|e| JsonError::Syntax(e.to_string()))
}

/// Canonicalize one semantic JSON value to UTF-8 bytes.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, JsonError> {
    let mut out = Vec::new();
    emit_value(value, &mut out)?;
    Ok(out)
}

fn emit_value(value: &Value, out: &mut Vec<u8>) -> Result<(), JsonError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(_) => return Err(JsonError::NumberLiteral { float: false }),
        Value::String(s) => emit_string(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                emit_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(obj) => {
            out.push(b'{');
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                emit_string(key, out)?;
                out.push(b':');
                emit_value(&obj[*key], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn emit_string(s: &str, out: &mut Vec<u8>) -> Result<(), JsonError> {
    if !is_nfc(s) {
        return Err(JsonError::NonNfcString);
    }
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br#"\\"#),
            '\u{0000}'..='\u{001f}' => {
                out.extend_from_slice(format!("\\u{:04x}", ch as u32).as_bytes());
            }
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
    Ok(())
}

fn is_nfc(s: &str) -> bool {
    s.nfc().eq(s.chars())
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse_value(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.skip_ws();
        let Some(byte) = self.peek() else {
            return Err(JsonError::Syntax("unexpected end of input".into()));
        };
        if depth >= MAX_NESTING_DEPTH && matches!(byte, b'{' | b'[') {
            return Err(JsonError::NestingDepthExceeded {
                max: MAX_NESTING_DEPTH,
            });
        }
        match byte {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(Value::String(self.parse_string()?)),
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => Err(JsonError::NumberLiteral {
                float: self.number_literal_is_float(),
            }),
            _ => Err(JsonError::Syntax(format!(
                "unexpected byte 0x{byte:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, JsonError> {
        // Cannot fail today: the only caller, `parse_value`, dispatches here
        // only after `peek()` returned '{'. Kept so this function stays
        // correct on its own if another caller is added.
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = Map::new();
        if self.consume_if(b'}') {
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(JsonError::DuplicateKey { key, depth });
            }
            self.skip_ws();
            self.expect_byte(b':')?;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            if self.consume_if(b'}') {
                break;
            }
            self.expect_byte(b',')?;
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, JsonError> {
        // Cannot fail today: the only caller, `parse_value`, dispatches here
        // only after `peek()` returned '['. Kept so this function stays
        // correct on its own if another caller is added.
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.consume_if(b']') {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.consume_if(b']') {
                break;
            }
            self.expect_byte(b',')?;
        }
        Ok(Value::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(JsonError::Syntax("unterminated string".into()));
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    if !is_nfc(&out) {
                        return Err(JsonError::NonNfcString);
                    }
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(escaped) = self.next() else {
                        return Err(JsonError::Syntax("unterminated escape".into()));
                    };
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => return Err(JsonError::NonMinimalEscape("solidus must be literal")),
                        b'u' => {
                            // When the input ends inside the escape, every
                            // read after the first missing byte also hits the
                            // end, so the fourth read refuses any truncation
                            // the first three would, with the same error. The
                            // first three refusals are kept because each read
                            // must yield a byte to go on.
                            let a = self
                                .next()
                                .ok_or_else(|| JsonError::Syntax("short unicode escape".into()))?;
                            let b = self
                                .next()
                                .ok_or_else(|| JsonError::Syntax("short unicode escape".into()))?;
                            let c = self
                                .next()
                                .ok_or_else(|| JsonError::Syntax("short unicode escape".into()))?;
                            let d = self
                                .next()
                                .ok_or_else(|| JsonError::Syntax("short unicode escape".into()))?;
                            if a != b'0' || b != b'0' {
                                return Err(JsonError::NonMinimalEscape(
                                    "printable character must be literal, not \\u escaped",
                                ));
                            }
                            let hi = lower_hex(c).ok_or_else(|| {
                                if is_hex(c) {
                                    JsonError::NonMinimalEscape(
                                        "control escape hex must be lowercase",
                                    )
                                } else {
                                    JsonError::Syntax("invalid unicode escape".into())
                                }
                            })?;
                            let lo = lower_hex(d).ok_or_else(|| {
                                if is_hex(d) {
                                    JsonError::NonMinimalEscape(
                                        "control escape hex must be lowercase",
                                    )
                                } else {
                                    JsonError::Syntax("invalid unicode escape".into())
                                }
                            })?;
                            let value = (hi << 4) | lo;
                            if value > 0x1f {
                                return Err(JsonError::NonMinimalEscape(
                                    "printable character must be literal, not \\u escaped",
                                ));
                            }
                            out.push(char::from(value));
                        }
                        _ => return Err(JsonError::NonMinimalEscape(
                            "only \\\" , \\\\ , and lowercase control \\u00xx escapes are allowed",
                        )),
                    }
                }
                0x00..=0x1f => {
                    return Err(JsonError::Syntax(
                        "control characters must be escaped".into(),
                    ))
                }
                _ => {
                    let width = utf8_width(byte)
                        .ok_or_else(|| JsonError::Syntax("invalid UTF-8 leading byte".into()))?;
                    let end = self.pos + width;
                    if end > self.bytes.len() {
                        return Err(JsonError::Syntax("truncated UTF-8 sequence".into()));
                    }
                    let chunk = std::str::from_utf8(&self.bytes[self.pos..end])
                        .map_err(|e| JsonError::Syntax(e.to_string()))?;
                    out.push_str(chunk);
                    self.pos = end;
                }
            }
        }
    }

    fn number_literal_is_float(&self) -> bool {
        let mut pos = self.pos;
        while let Some(byte) = self.bytes.get(pos).copied() {
            if matches!(byte, b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t') {
                break;
            }
            if matches!(byte, b'.' | b'e' | b'E') {
                return true;
            }
            pos += 1;
        }
        false
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn consume_if(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), JsonError> {
        let Some(actual) = self.next() else {
            return Err(JsonError::Syntax(format!(
                "expected '{}' but hit end of input",
                expected as char
            )));
        };
        if actual == expected {
            Ok(())
        } else {
            Err(JsonError::Syntax(format!(
                "expected '{}' at offset {}, got '{}'",
                expected as char,
                self.pos - 1,
                actual as char
            )))
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(JsonError::Syntax(format!(
                "expected token '{}' at offset {}",
                String::from_utf8_lossy(expected),
                self.pos
            )))
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }
}

fn utf8_width(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn lower_hex(byte: u8) -> Option<u8> {
    Some(match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    Syntax(String),
    DuplicateKey { key: String, depth: usize },
    NumberLiteral { float: bool },
    NonNfcString,
    NonMinimalEscape(&'static str),
    NestingDepthExceeded { max: usize },
    TopLevelNotObject,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(msg) => write!(f, "json syntax: {msg}"),
            Self::DuplicateKey { key, depth } => {
                if *depth <= 1 {
                    write!(f, "duplicate object key '{key}'")
                } else {
                    write!(f, "duplicate object key at depth {depth}: '{key}'")
                }
            }
            Self::NumberLiteral { float } => {
                if *float {
                    write!(f, "JSON number literal (float)")
                } else {
                    write!(
                        f,
                        "JSON number literal; signed payloads use decimal strings"
                    )
                }
            }
            Self::NonNfcString => write!(f, "string is not NFC-normalized"),
            Self::NonMinimalEscape(reason) => write!(f, "non-minimal escape: {reason}"),
            Self::NestingDepthExceeded { max } => {
                write!(f, "JSON nesting exceeds the maximum depth of {max}")
            }
            Self::TopLevelNotObject => write!(f, "top level is not an object"),
        }
    }
}

impl Error for JsonError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalization_sorts_keys_at_every_depth() {
        let value = parse(br#"{"b":"2","a":{"z":"1","a":"0"}}"#).unwrap();
        assert_eq!(
            canonical_string(&value).unwrap(),
            r#"{"a":{"a":"0","z":"1"},"b":"2"}"#
        );
    }

    #[test]
    fn parser_rejects_number_literals_and_duplicate_keys() {
        assert_eq!(
            parse(br#"{"seq":42}"#),
            Err(JsonError::NumberLiteral { float: false })
        );
        assert!(matches!(
            parse(br#"{"a":"1","a":"2"}"#),
            Err(JsonError::DuplicateKey { key, .. }) if key == "a"
        ));
    }

    /// The parser must refuse non-whitespace bytes after the first document.
    ///
    /// Without that refusal it returns the first document and silently
    /// discards the rest of the buffer, so two concatenated documents parse as
    /// the first one alone. The decoder then disagrees with the framer about
    /// how much of the buffer was a message: the second document is dropped
    /// with no error, and a signature covering the first still verifies.
    ///
    /// The inputs use no bare numbers. This parser refuses JSON number
    /// literals outright (rdv-wire carries numbers as decimal strings), so a
    /// number anywhere in the input would be refused for that reason and the
    /// test would no longer exercise the trailing-bytes refusal.
    #[test]
    fn parse_consumes_exactly_one_document_and_refuses_trailing_bytes() {
        // Positive control: a lone document with surrounding whitespace is
        // accepted, so the assertions below cannot pass against a parser that
        // refuses everything.
        assert!(parse(b"  {\"a\":\"b\"}  ").is_ok());

        assert!(
            matches!(parse(br#"{"a":"b"} junk"#), Err(JsonError::Syntax(_))),
            "trailing bytes after a complete document must be refused"
        );
        assert!(
            matches!(parse(br#"{"a":"b"}{"c":"d"}"#), Err(JsonError::Syntax(_))),
            "a second concatenated document must be refused, not silently dropped"
        );
    }

    /// Every rdv-wire document must be a top-level JSON object.
    ///
    /// This refusal admits nothing on its own: an array or a bare string that
    /// got past it would be handed to `serde_json::from_value`, which rejects
    /// it one step later. It is kept, and tested, for the error it produces --
    /// `TopLevelNotObject` names the wire rule, where the deserializer reports
    /// a Rust type mismatch. The test exists so that error cannot be replaced
    /// by the vaguer one without something failing.
    #[test]
    fn parse_refuses_a_non_object_document_by_name() {
        assert!(parse(b"{\"a\":\"b\"}").is_ok());

        assert_eq!(parse(br#"["a","b"]"#), Err(JsonError::TopLevelNotObject));
        assert_eq!(parse(br#""hello""#), Err(JsonError::TopLevelNotObject));
    }

    #[test]
    fn parser_matches_shared_nesting_depth_vectors() {
        #[derive(serde::Deserialize)]
        struct NestingDepthVector {
            name: String,
            array_depth: usize,
            valid: bool,
        }

        let vectors = include_str!("../../../../test-vectors/rdv-wire/nesting-depth.jsonl");
        for line in vectors.lines().filter(|line| !line.is_empty()) {
            let vector: NestingDepthVector = serde_json::from_str(line).unwrap();
            let raw = format!(
                "{{\"nested\":{}\"leaf\"{}}}",
                "[".repeat(vector.array_depth),
                "]".repeat(vector.array_depth)
            );
            assert_eq!(
                parse(raw.as_bytes()).is_ok(),
                vector.valid,
                "shared nesting-depth vector {} drifted",
                vector.name
            );
        }
    }

    #[test]
    fn parser_rejects_non_minimal_escapes_and_non_nfc_strings() {
        assert!(matches!(
            parse(br#"{"s":"a\/b"}"#),
            Err(JsonError::NonMinimalEscape("solidus must be literal"))
        ));
        assert!(matches!(
            parse("{\"name\":\"e\u{0301}\"}".as_bytes()),
            Err(JsonError::NonNfcString)
        ));
    }

    /// Assert that `raw` is refused with a `Syntax` error whose message
    /// contains `needle`. The strict parser reports most structural failures as
    /// `Syntax`, so matching only the variant would let one refusal stand in
    /// for another; the message names which rule fired.
    #[track_caller]
    fn assert_syntax_refusal(raw: &[u8], needle: &str) {
        match parse(raw) {
            Err(JsonError::Syntax(message)) => assert!(
                message.contains(needle),
                "expected a syntax refusal naming {needle:?}, got {message:?}"
            ),
            other => panic!("expected a syntax refusal naming {needle:?}, got {other:?}"),
        }
    }

    /// A value must be a string, object, array, or one of the three literals
    /// (rdv-wire §1.2). Any other leading byte is refused by name; without
    /// that refusal a stray byte in value position would be skipped over and
    /// read as a value.
    #[test]
    fn parse_refuses_a_value_that_starts_with_an_unknown_byte() {
        assert_eq!(parse(br#"{"a":"x"}"#).unwrap()["a"], "x");

        assert_syntax_refusal(br#"{"a":x}"#, "unexpected byte 0x78");
    }

    /// `true`, `false`, and `null` must be spelled out in full (rdv-wire §1.2).
    /// A value that merely starts with the right letter is refused, rather
    /// than having as many bytes as the literal is long consumed unchecked.
    #[test]
    fn parse_refuses_misspelled_literals() {
        let valid = parse(br#"{"t":true,"f":false,"n":null}"#).unwrap();
        assert_eq!(valid["t"], Value::Bool(true));
        assert_eq!(valid["f"], Value::Bool(false));
        assert_eq!(valid["n"], Value::Null);

        // Each misspelling is exactly as long as the literal it imitates, so
        // skipping that many bytes would land on the closing brace and accept.
        assert_syntax_refusal(br#"{"t":txyz}"#, "expected token 'true'");
        assert_syntax_refusal(br#"{"f":fwxyz}"#, "expected token 'false'");
        assert_syntax_refusal(br#"{"n":nxyz}"#, "expected token 'null'");
    }

    /// Object members need a `:` between key and value and a `,` between
    /// members; array items need a `,` between them. Without these refusals
    /// `{"a""b"}` would parse as `{"a":"b"}` and two adjacent items would
    /// parse as a list.
    #[test]
    fn parse_refuses_missing_separators() {
        let valid = parse(br#"{"a":"b","c":["d","e"]}"#).unwrap();
        assert_eq!(valid["c"], serde_json::json!(["d", "e"]));

        assert_syntax_refusal(br#"{"a""b"}"#, "expected ':'");
        assert_syntax_refusal(br#"{"a":"b" "c":"d"}"#, "expected ','");
        assert_syntax_refusal(br#"{"a":["b" "c"]}"#, "expected ','");
    }

    /// Object keys must be quoted strings. Without the opening-quote check a
    /// bare key would be read up to the next quote and accepted.
    #[test]
    fn parse_refuses_an_unquoted_key() {
        assert!(parse(br#"{"a":"b"}"#).is_ok());

        assert_syntax_refusal(br#"{a":"b"}"#, "expected '\"'");
    }

    /// A truncated document is refused by the check nearest to where the
    /// input ran out, so the error says what was cut short. Each of these
    /// inputs is also refused later on (an object must end with `}`), so these
    /// assertions pin the error each truncation reports rather than acceptance.
    #[test]
    fn parse_names_the_construct_a_truncated_document_cut_short() {
        assert!(parse(br#"{"a":"b\"\u001f"}"#).is_ok());

        assert_syntax_refusal(b"", "unexpected end of input");
        assert_syntax_refusal(br#"{"a":"#, "unexpected end of input");
        assert_syntax_refusal(br#"{"a":"b"#, "unterminated string");
        assert_syntax_refusal(br#"{"a":"b\"#, "unterminated escape");
        for cut in [
            &br#"{"a":"\u"#[..],
            br#"{"a":"\u0"#,
            br#"{"a":"\u00"#,
            br#"{"a":"\u001"#,
        ] {
            assert_syntax_refusal(cut, "short unicode escape");
        }
    }

    /// A UTF-8 byte-order mark is refused by name (rdv-wire §1.2: "UTF-8, no
    /// BOM"). The BOM's first byte would also be refused as an unexpected
    /// byte, so this pins the error that names the rule.
    #[test]
    fn parse_refuses_a_byte_order_mark_by_name() {
        assert!(parse(br#"{"a":"b"}"#).is_ok());

        assert_syntax_refusal(b"\xef\xbb\xbf{\"a\":\"b\"}", "UTF-8 BOM is not allowed");
    }

    /// The only escapes rdv-wire allows are `\"`, `\\`, and `\u00XX` with
    /// lowercase hex for U+0000..U+001F (rdv-wire §1.2). Each refusal below
    /// guards a different part of that rule; without it the escape would be
    /// decoded and the string accepted.
    #[test]
    fn parse_refuses_every_escape_outside_the_minimal_set() {
        let valid = parse(br#"{"a":"\u000a\u001f\"\\"}"#).unwrap();
        assert_eq!(valid["a"], "\n\u{1f}\"\\");

        // A short escape such as `\n` must be written as `\u000a`.
        assert_eq!(
            parse(br#"{"a":"x\ny"}"#),
            Err(JsonError::NonMinimalEscape(
                "only \\\" , \\\\ , and lowercase control \\u00xx escapes are allowed"
            ))
        );
        // The first two hex digits must be `00`. `\u0100` would otherwise be
        // read from its last two digits as U+0000.
        assert_eq!(
            parse(br#"{"a":"\u0100"}"#),
            Err(JsonError::NonMinimalEscape(
                "printable character must be literal, not \\u escaped"
            ))
        );
        // The third hex digit must be lowercase hex.
        assert_eq!(
            parse(br#"{"a":"\u00Ab"}"#),
            Err(JsonError::NonMinimalEscape(
                "control escape hex must be lowercase"
            ))
        );
        assert_syntax_refusal(br#"{"a":"\u00g1"}"#, "invalid unicode escape");
    }

    /// Control characters inside a string must be escaped (rdv-wire §1.2);
    /// a raw newline in a string is refused rather than copied through.
    #[test]
    fn parse_refuses_a_raw_control_character_in_a_string() {
        assert!(parse(b"{\"a\":\"x\\u000ay\"}").is_ok());

        assert_syntax_refusal(b"{\"a\":\"x\ny\"}", "control characters must be escaped");
    }

    /// Strings must be valid UTF-8 (rdv-wire §1.2). Each refusal below covers
    /// a different malformation: a byte that cannot start a sequence, a
    /// sequence cut off by the end of input, and a sequence whose continuation
    /// bytes are wrong.
    #[test]
    fn parse_refuses_malformed_utf8_in_a_string() {
        assert_eq!(
            parse("{\"a\":\"\u{e9}\u{20ac}\"}".as_bytes()).unwrap()["a"],
            "\u{e9}\u{20ac}"
        );

        assert_syntax_refusal(b"{\"a\":\"\x80\"}", "invalid UTF-8 leading byte");
        // The input ends inside a three-byte sequence. Reading the sequence
        // without this check would slice past the end of the buffer.
        assert_syntax_refusal(b"{\"a\":\"\xe2\x82", "truncated UTF-8 sequence");
        assert_syntax_refusal(b"{\"a\":\"\xe2\x28\xa1\"}", "invalid utf-8");
    }
}
