//! Approval-key control frames for ordinary sessions between computers.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::pairing::decode_lower_hex;

pub const FEATURE: &str = "approval-key-v1";
pub const RSA_FEATURE: &str = "approval-key-rsa-v1";
pub const VOUCH: &str = "approval_key_vouch";
pub const RESULT: &str = "approval_key_result";
pub const OWN_APP_FEATURE: &str = "own-app-key-v1";
pub const OWN_APP_KEY: &str = "own_app_key";
pub const OWN_APP_RESULT: &str = "own_app_key_result";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnAppRefusal {
    NotAllowed,
    BadKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAppOutcome {
    Kept,
    None,
    Refused(OwnAppRefusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnAppFrame {
    Key(Option<String>),
    Result(OwnAppOutcome),
}

impl OwnAppFrame {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Key(_) => OWN_APP_KEY,
            Self::Result(_) => OWN_APP_RESULT,
        }
    }

    pub fn header(&self) -> Value {
        match self {
            Self::Key(Some(key)) => json!({"type": OWN_APP_KEY, "approval_key": key}),
            Self::Key(None) => json!({"type": OWN_APP_KEY}),
            Self::Result(OwnAppOutcome::Kept) => {
                json!({"type": OWN_APP_RESULT, "outcome": "kept"})
            }
            Self::Result(OwnAppOutcome::None) => {
                json!({"type": OWN_APP_RESULT, "outcome": "none"})
            }
            Self::Result(OwnAppOutcome::Refused(reason)) => {
                json!({"type": OWN_APP_RESULT, "outcome": "refused", "reason": reason})
            }
        }
    }

    pub(crate) fn parse(kind: &str, obj: &Map<String, Value>) -> Option<Self> {
        match kind {
            OWN_APP_KEY if obj.len() == 1 => Some(Self::Key(None)),
            OWN_APP_KEY if obj.len() == 2 => Some(Self::Key(Some(
                obj.get("approval_key")?.as_str()?.to_owned(),
            ))),
            OWN_APP_RESULT => Some(Self::Result(match obj.get("outcome")?.as_str()? {
                "kept" if obj.len() == 2 => OwnAppOutcome::Kept,
                "none" if obj.len() == 2 => OwnAppOutcome::None,
                "refused" if obj.len() == 3 => {
                    OwnAppOutcome::Refused(serde_json::from_value(obj.get("reason")?.clone()).ok()?)
                }
                _ => return None,
            })),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Registered,
    AlreadyRegistered,
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    NotAllowed,
    NotPaired,
    BadKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Stored {
        state: State,
        fingerprint: [u8; 32],
        pairing_id: String,
    },
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Vouch {
        request_id: [u8; 16],
        device_key: [u8; 32],
        approval_key: String,
    },
    Result {
        request_id: [u8; 16],
        outcome: Outcome,
    },
}

impl Frame {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Vouch { .. } => VOUCH,
            Self::Result { .. } => RESULT,
        }
    }

    pub fn header(&self) -> Value {
        match self {
            Self::Vouch {
                request_id,
                device_key,
                approval_key,
            } => json!({
                "type": VOUCH, "request_id": hex::encode(request_id),
                "device_key": hex::encode(device_key), "approval_key": approval_key,
            }),
            Self::Result {
                request_id,
                outcome: Outcome::Refused(reason),
            } => json!({
                "type": RESULT, "request_id": hex::encode(request_id),
                "outcome": "refused", "reason": reason,
            }),
            Self::Result {
                request_id,
                outcome:
                    Outcome::Stored {
                        state,
                        fingerprint,
                        pairing_id,
                    },
            } => json!({
                "type": RESULT, "request_id": hex::encode(request_id), "outcome": state,
                "fingerprint": hex::encode(fingerprint), "pairing_id": pairing_id,
            }),
        }
    }

    pub(crate) fn parse(kind: &str, obj: &Map<String, Value>) -> Option<Self> {
        let text = |name| obj.get(name)?.as_str();
        let request_id = decode_lower_hex(text("request_id")?)?;
        match kind {
            // The receiver checks the key itself so it can return bad_key.
            VOUCH if obj.len() == 4 => Some(Self::Vouch {
                request_id,
                device_key: decode_lower_hex(text("device_key")?)?,
                approval_key: text("approval_key")?.to_owned(),
            }),
            RESULT => {
                let outcome = match text("outcome")? {
                    "refused" if obj.len() == 4 => {
                        Outcome::Refused(serde_json::from_value(obj.get("reason")?.clone()).ok()?)
                    }
                    _ if obj.len() == 5 => Outcome::Stored {
                        state: serde_json::from_value(obj.get("outcome")?.clone()).ok()?,
                        fingerprint: decode_lower_hex(text("fingerprint")?)?,
                        pairing_id: text("pairing_id")
                            .filter(|id| {
                                (1..=128).contains(&id.len())
                                    && id.bytes().all(|b| matches!(b, b' '..=b'~'))
                            })?
                            .to_owned(),
                    },
                    _ => return None,
                };
                Some(Self::Result {
                    request_id,
                    outcome,
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{parse_header, FedHeader};

    #[test]
    fn own_app_key_frames_use_closed_shapes() {
        use OwnAppOutcome::{Kept, Refused};
        for frame in [
            OwnAppFrame::Key(Some("base64-checked-by-receiver".into())),
            OwnAppFrame::Key(None),
            OwnAppFrame::Result(Kept),
            OwnAppFrame::Result(OwnAppOutcome::None),
            OwnAppFrame::Result(Refused(OwnAppRefusal::NotAllowed)),
            OwnAppFrame::Result(Refused(OwnAppRefusal::BadKey)),
        ] {
            let mut value = frame.header();
            assert_eq!(
                parse_header(value.to_string().as_bytes()).unwrap(),
                FedHeader::OwnAppKey(frame)
            );
            value["request_id"] = json!("0".repeat(32));
            assert!(parse_header(value.to_string().as_bytes()).is_err());
        }
        for malformed in [
            json!({"type": OWN_APP_KEY, "approval_key": null}),
            json!({"type": OWN_APP_RESULT, "outcome": "refused"}),
            json!({"type": OWN_APP_RESULT, "outcome": "refused", "reason": "not_paired"}),
        ] {
            assert!(parse_header(malformed.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn approval_key_result_uses_closed_members_and_outcomes() {
        let parse = |value: &Value| parse_header(value.to_string().as_bytes());
        let refused = Frame::Result {
            request_id: [1; 16],
            outcome: Outcome::Refused(Refusal::BadKey),
        };
        let header = refused.header();
        assert_eq!(parse(&header).unwrap(), FedHeader::ApprovalKey(refused));
        let mut bad = header.clone();
        bad["reason"] = json!("internal");
        assert!(parse(&bad).is_err());
        let mut bad = header.clone();
        bad["fingerprint"] = json!("11".repeat(32));
        assert!(parse(&bad).is_err());
        let stored = Frame::Result {
            request_id: [1; 16],
            outcome: Outcome::Stored {
                state: State::Replaced,
                fingerprint: [2; 32],
                pairing_id: "incarnation:1".into(),
            },
        };
        let header = stored.header();
        assert_eq!(parse(&header).unwrap(), FedHeader::ApprovalKey(stored));
        let mut bad = header.clone();
        bad["reason"] = json!("not_allowed");
        assert!(parse(&bad).is_err());
        let mut bad = header.clone();
        bad["request_id"] = json!("broken");
        assert!(parse(&bad).is_err());
        let mut bad = header;
        bad["pairing_id"] = json!("");
        assert!(parse(&bad).is_err());
    }
}
