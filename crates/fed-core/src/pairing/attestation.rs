use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

use super::MAX_PROOF_HEADER as MAX_ATTESTATION_HEADER;

#[derive(Clone)]
pub struct PairingAttestation {
    pub key_id: [u8; 32],
    pub attestation: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    #[serde(rename = "type")]
    kind: String,
    key_id: String,
    attestation: String,
}

impl PairingAttestation {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let header: Header = serde_json::from_slice(bytes).ok()?;
        if header.kind != "pairing_attestation" {
            return None;
        }
        Some(Self {
            key_id: URL_SAFE_NO_PAD
                .decode(header.key_id)
                .ok()?
                .try_into()
                .ok()?,
            attestation: URL_SAFE_NO_PAD.decode(header.attestation).ok()?,
        })
    }
}

#[derive(Default)]
enum Phase {
    #[default]
    HeaderLength,
    Header(u32),
    BodyLength,
    Body(u32),
}

/// Pending pairing has no operation dispatch. Keep only a bounded header and
/// drain every body, surfacing at most one well-formed attestation to the caller.
#[derive(Default)]
pub struct PendingFrames {
    phase: Phase,
    length: Vec<u8>,
    header: Vec<u8>,
    keep_header: bool,
    accepted: bool,
}

impl PendingFrames {
    pub fn feed(&mut self, mut bytes: &[u8]) -> Option<PairingAttestation> {
        if self.accepted {
            return None;
        }
        while !bytes.is_empty() {
            match self.phase {
                Phase::HeaderLength | Phase::BodyLength => {
                    let n = (4 - self.length.len()).min(bytes.len());
                    self.length.extend_from_slice(&bytes[..n]);
                    bytes = &bytes[n..];
                    if self.length.len() != 4 {
                        continue;
                    }
                    let len = u32::from_le_bytes(self.length[..].try_into().unwrap());
                    self.length.clear();
                    match self.phase {
                        Phase::HeaderLength => {
                            self.header.clear();
                            self.keep_header = len as usize <= MAX_ATTESTATION_HEADER;
                            self.phase = if len == 0 {
                                Phase::BodyLength
                            } else {
                                Phase::Header(len)
                            };
                        }
                        Phase::BodyLength => {
                            if len == 0 {
                                self.phase = Phase::HeaderLength;
                                if self.keep_header {
                                    if let Some(frame) = PairingAttestation::parse(&self.header) {
                                        self.accepted = true;
                                        return Some(frame);
                                    }
                                }
                            } else {
                                self.phase = Phase::Body(len);
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                Phase::Header(remaining) => {
                    let n = (remaining as usize).min(bytes.len());
                    if self.keep_header {
                        self.header.extend_from_slice(&bytes[..n]);
                    }
                    bytes = &bytes[n..];
                    self.phase = if n == remaining as usize {
                        Phase::BodyLength
                    } else {
                        Phase::Header(remaining - n as u32)
                    };
                }
                Phase::Body(remaining) => {
                    let n = (remaining as usize).min(bytes.len());
                    bytes = &bytes[n..];
                    self.phase = if n == remaining as usize {
                        Phase::HeaderLength
                    } else {
                        Phase::Body(remaining - n as u32)
                    };
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::encode_frame;
    use serde_json::json;

    fn header() -> serde_json::Value {
        json!({"type":"pairing_attestation", "key_id": URL_SAFE_NO_PAD.encode([7;32]), "attestation": URL_SAFE_NO_PAD.encode([8;40])})
    }

    fn wire(header: &serde_json::Value, body: &[u8]) -> Vec<u8> {
        encode_frame(&serde_json::to_vec(header).unwrap(), body).unwrap()
    }

    #[test]
    fn pending_attestation_is_surfaced_once_across_chunks() {
        let mut pending = PendingFrames::default();
        let wire = wire(&header(), &[]);
        for byte in &wire[..wire.len() - 1] {
            assert!(pending.feed(&[*byte]).is_none());
        }
        let accepted = pending.feed(&wire[wire.len() - 1..]).unwrap();
        assert_eq!(accepted.key_id, [7; 32]);
        assert_eq!(accepted.attestation, [8; 40]);
        assert!(pending.feed(&wire).is_none());
    }

    #[test]
    fn pending_drops_malformed_oversized_and_other_frames_without_ending() {
        let valid = header();
        let mut bad_headers = vec![json!({"type":"call"}), json!({"type":"keepalive"})];
        for (field, value) in [
            ("extra", json!(true)),
            ("key_id", json!(URL_SAFE_NO_PAD.encode([0; 31]))),
            (
                "key_id",
                json!(format!("{}=", valid["key_id"].as_str().unwrap())),
            ),
            ("attestation", json!("AB")),
            ("attestation", json!("+/==")),
            ("attestation", json!("x".repeat(MAX_ATTESTATION_HEADER))),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            bad_headers.push(bad);
        }
        for bad in bad_headers {
            let mut pending = PendingFrames::default();
            assert!(pending.feed(&wire(&bad, &[])).is_none());
            assert!(pending.feed(&wire(&valid, &[])).is_some());
        }
        for bytes in [wire(&valid, b"body"), encode_frame(b"not json", &[]).unwrap(),
            encode_frame(format!(r#"{{"type":"pairing_attestation","type":"pairing_attestation","key_id":"{}","attestation":""}}"#, valid["key_id"].as_str().unwrap()).as_bytes(), &[]).unwrap()] {
            let mut pending = PendingFrames::default();
            assert!(pending.feed(&bytes).is_none());
            assert!(pending.feed(&wire(&valid, &[])).is_some());
        }
    }
}
