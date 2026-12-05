//! Call-body canonicalization (fed-wire §8.3): the strict parse, surface
//! checks and exact re-serialization every inbound call body passes before
//! the forwarder checks exposure. Split out of `forwarder.rs` to keep that
//! file within the source-size limit; the forwarder re-exports these names.

use fed_core::profile::valid_operation_name;

/// The §8.3 canonicalization: strict-parse the body, extract the checked
/// surface name, re-serialize. The returned bytes are what ship to the
/// loopback route — checked object and executed object are the same value by
/// construction.
pub struct CanonicalCall {
    pub name: String,
    pub bytes: Vec<u8>,
    /// For a framed call, the raw payload's length; `bytes` is then the framed
    /// body (re-serialized head plus the payload unchanged). `None` for JSON.
    pub payload_len: Option<usize>,
}

/// Top-level body fields a peer may never set, on either call surface.
///
/// `preset` (subc-protocol `ToolCallRequest.preset`) is chosen by the
/// session's owner and forwarded by its carrier, and a remote peer is
/// neither. Stripping it instead would fail open, because the forwarded call
/// is unscoped and a multi-preset provider gives such a call its local
/// default. A management body has no preset today; it is refused there too so
/// that a later protocol version adding one cannot open the same hole on the
/// other surface.
const PEER_RESERVED_BODY_FIELDS: &[&str] = &["preset"];

fn refuse_peer_reserved_fields(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    match PEER_RESERVED_BODY_FIELDS
        .iter()
        .find(|field| obj.contains_key(**field))
    {
        Some(field) => Err(format!("body '{field}' is never accepted from a peer")),
        None => Ok(()),
    }
}

/// Re-serialize a strict-parsed body, refusing it when any number in it would
/// change value on the way.
///
/// The forwarded body is the re-serialization of the parsed document, and
/// the parser keeps numbers as 64-bit integers or doubles. Member order and
/// number spelling may change (`1E2` goes out as `100.0`), but a number's
/// value must not: an integer beyond 64 bits or a decimal with more digits
/// than a double holds would otherwise reach the module as a different
/// number than the peer sent (fed-wire §8.3).
fn reserialize_exactly(body: &[u8], doc: &serde_json::Value) -> Result<Vec<u8>, String> {
    if let Some(lexeme) = first_inexact_number(body) {
        const SHOWN: usize = 40;
        let shown = if lexeme.len() > SHOWN {
            // Number text is ASCII, so any byte index is a char boundary.
            format!("{}...", &lexeme[..SHOWN])
        } else {
            lexeme.to_string()
        };
        return Err(format!(
            "body number {shown} cannot be forwarded exactly; send it as a string"
        ));
    }
    Ok(serde_json::to_vec(doc).expect("re-serialization of parsed JSON cannot fail"))
}

/// The first number in `body` whose value changes when it is parsed and
/// written back out, as its text in `body`. `body` must already have passed
/// the strict parse, so it is valid JSON: every byte that starts a number
/// outside a string is a number's first byte.
fn first_inexact_number(body: &[u8]) -> Option<&str> {
    let mut index = 0;
    while index < body.len() {
        match body[index] {
            b'"' => {
                // Skip the string. UTF-8 continuation bytes are never `"` or
                // `\`, so a byte scan finds the closing quote.
                index += 1;
                while index < body.len() {
                    match body[index] {
                        b'\\' => index += 2,
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = index;
                while index < body.len()
                    && matches!(body[index], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    index += 1;
                }
                let lexeme =
                    std::str::from_utf8(&body[start..index]).expect("number text is ASCII");
                if !number_round_trips(lexeme) {
                    return Some(lexeme);
                }
            }
            _ => index += 1,
        }
    }
    None
}

/// Whether the number `lexeme` keeps its exact decimal value when parsed and
/// serialized the way a forwarded body is.
pub(super) fn number_round_trips(lexeme: &str) -> bool {
    let Ok(number) = serde_json::from_str::<serde_json::Number>(lexeme) else {
        return false;
    };
    let Ok(written) = serde_json::to_string(&number) else {
        return false;
    };
    match (ExactDecimal::parse(lexeme), ExactDecimal::parse(&written)) {
        (Some(sent), Some(forwarded)) => sent == forwarded,
        _ => false,
    }
}

/// The exact value of a JSON number's text: its significant digits, with no
/// leading or trailing zeros, times ten to `exponent`. Zero has no digits and
/// no sign, so `-0` and `0.0` compare equal.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExactDecimal {
    negative: bool,
    digits: Vec<u8>,
    exponent: i64,
}

impl ExactDecimal {
    pub(super) fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let (negative, rest) = match bytes.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, bytes),
        };
        let mantissa_end = rest
            .iter()
            .position(|byte| matches!(byte, b'e' | b'E'))
            .unwrap_or(rest.len());
        let (mantissa, exponent_text) = rest.split_at(mantissa_end);
        // An exponent too large for i64 saturates. Such a number never
        // parses to a finite non-zero value, so the comparison still fails
        // unless both sides are zero.
        let mut exponent: i64 = 0;
        if let Some((_, exponent_text)) = exponent_text.split_first() {
            let (exponent_negative, exponent_digits) = match exponent_text.split_first() {
                Some((b'-', digits)) => (true, digits),
                Some((b'+', digits)) => (false, digits),
                _ => (false, exponent_text),
            };
            if exponent_digits.is_empty() {
                return None;
            }
            for byte in exponent_digits {
                if !byte.is_ascii_digit() {
                    return None;
                }
                exponent = exponent
                    .saturating_mul(10)
                    .saturating_add(i64::from(byte - b'0'));
            }
            if exponent_negative {
                exponent = -exponent;
            }
        }
        let (integer, fraction) = match mantissa.iter().position(|byte| *byte == b'.') {
            Some(dot) => (&mantissa[..dot], &mantissa[dot + 1..]),
            None => (mantissa, &mantissa[mantissa.len()..]),
        };
        if integer.is_empty() {
            return None;
        }
        let mut digits = Vec::with_capacity(integer.len() + fraction.len());
        for byte in integer.iter().chain(fraction) {
            if !byte.is_ascii_digit() {
                return None;
            }
            digits.push(*byte);
        }
        exponent = exponent.saturating_sub(i64::try_from(fraction.len()).unwrap_or(i64::MAX));
        let leading = digits.iter().take_while(|digit| **digit == b'0').count();
        digits.drain(..leading);
        if digits.is_empty() {
            return Some(Self {
                negative: false,
                digits,
                exponent: 0,
            });
        }
        while digits.last() == Some(&b'0') {
            digits.pop();
            exponent = exponent.saturating_add(1);
        }
        Some(Self {
            negative,
            digits,
            exponent,
        })
    }
}

pub fn canonicalize_call_body(body: &[u8]) -> Result<CanonicalCall, String> {
    let doc = fed_core::strict_json::parse(body).map_err(|e| format!("body: {e}"))?;
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
        return Err("body must carry a string 'name'".to_string());
    };
    if name.is_empty() {
        return Err("body 'name' must be non-empty".to_string());
    }
    match obj.get("arguments") {
        Some(v) if v.is_object() => {}
        Some(_) => return Err("body 'arguments' must be an object".to_string()),
        None => return Err("body must carry an 'arguments' object".to_string()),
    }
    // Unknown fields pass through (fed-wire §8.3); the reserved ones never do.
    refuse_peer_reserved_fields(obj)?;

    let bytes = reserialize_exactly(body, &doc)?;
    Ok(CanonicalCall {
        name: name.to_string(),
        bytes,
        payload_len: None,
    })
}

pub(crate) fn canonicalize_management_body(body: &[u8]) -> Result<CanonicalCall, String> {
    let (method, _, bytes) = checked_management_document(body)?;
    Ok(CanonicalCall {
        name: method,
        bytes,
        payload_len: None,
    })
}

/// The management-contract checks shared by JSON and framed calls: strict
/// parse, `method` and `params`, the reserved fields and exact numbers.
/// Returns the method, the parsed document and its re-serialization.
fn checked_management_document(
    body: &[u8],
) -> Result<(String, serde_json::Value, Vec<u8>), String> {
    let doc = fed_core::strict_json::parse(body).map_err(|e| format!("body: {e}"))?;
    let obj = doc.as_object().expect("strict parse guarantees an object");

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Err("body must carry a string 'method'".to_string());
    };
    if !valid_operation_name(method) {
        return Err("body 'method' must be a valid operation name".to_string());
    }
    match obj.get("params") {
        Some(v) if v.is_object() => {}
        Some(_) => return Err("body 'params' must be an object".to_string()),
        None => return Err("body must carry a 'params' object".to_string()),
    }
    refuse_peer_reserved_fields(obj)?;

    let bytes = reserialize_exactly(body, &doc)?;
    let method = method.to_string();
    Ok((method, doc, bytes))
}

/// The framed form of the management canonicalization (fed-wire §8.3): split
/// the body with subc-protocol's `framed_body` codec, give the JSON head every
/// check a JSON management body gets, and rebuild the body from the
/// re-serialized head and the payload, byte for byte as received.
///
/// The codec's own JSON parse accepts duplicate keys, so the head's raw bytes
/// are parsed again under the strict rules rather than trusting its value.
pub(crate) fn canonicalize_framed_management_body(body: &[u8]) -> Result<CanonicalCall, String> {
    use subc_protocol::framed_body;

    let (_, payload) = framed_body::decode(body).map_err(|e| format!("framed body: {e}"))?;
    // A decoded body is exactly the 4-byte length, the head and the payload.
    let head = &body[4..body.len() - payload.len()];
    let (method, doc, _) = checked_management_document(head)?;
    let bytes = framed_body::encode(&doc, payload).map_err(|e| format!("framed head: {e}"))?;
    Ok(CanonicalCall {
        name: method,
        bytes,
        payload_len: Some(payload.len()),
    })
}
