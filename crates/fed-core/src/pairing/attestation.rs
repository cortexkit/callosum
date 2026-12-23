use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

use super::{
    proof::{decode_android_chain, ANDROID_PROOF_FORMAT},
    MAX_PROOF_HEADER as MAX_ATTESTATION_HEADER,
};

/// A well-formed `pairing_attestation` frame of either kind. Only its encoding
/// is checked here.
#[derive(Clone)]
pub enum ReceivedProof {
    AppAttest(PairingAttestation),
    /// DER certificates, the key's own first and the root last.
    AndroidKey {
        chain: Vec<Vec<u8>>,
    },
}

impl ReceivedProof {
    fn parse(bytes: &[u8]) -> Option<Self> {
        PairingAttestation::parse(bytes)
            .map(Self::AppAttest)
            .or_else(|| AndroidHeader::parse(bytes).map(|chain| Self::AndroidKey { chain }))
    }
}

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

/// Closed like [`Header`], so a frame with the members of both kinds is neither.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AndroidHeader {
    #[serde(rename = "type")]
    kind: String,
    format: String,
    chain: Vec<String>,
}

impl AndroidHeader {
    fn parse(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        let header: Self = serde_json::from_slice(bytes).ok()?;
        if header.kind != "pairing_attestation" || header.format != ANDROID_PROOF_FORMAT {
            return None;
        }
        decode_android_chain(header.chain.iter().map(String::as_str))
    }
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
/// drain every body, surfacing at most one well-formed proof to the caller.
#[derive(Default)]
pub struct PendingFrames {
    phase: Phase,
    length: Vec<u8>,
    header: Vec<u8>,
    keep_header: bool,
    accepted: bool,
}

impl PendingFrames {
    pub fn feed_proof(&mut self, mut bytes: &[u8]) -> Option<ReceivedProof> {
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
                                    if let Some(frame) = ReceivedProof::parse(&self.header) {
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

    impl PendingFrames {
        /// [`Self::feed_proof`] for the tests that send only App Attest.
        pub(crate) fn feed(&mut self, bytes: &[u8]) -> Option<PairingAttestation> {
            self.feed_proof(bytes).map(|proof| match proof {
                ReceivedProof::AppAttest(proof) => proof,
                ReceivedProof::AndroidKey { .. } => panic!("an Android proof"),
            })
        }
    }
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

    fn android_header() -> serde_json::Value {
        json!({"type":"pairing_attestation", "format":"android-key-attestation",
            "chain": [URL_SAFE_NO_PAD.encode([1;40]), URL_SAFE_NO_PAD.encode([2;50])]})
    }

    fn is_android(proof: Option<ReceivedProof>, certificates: &[Vec<u8>]) -> bool {
        matches!(proof, Some(ReceivedProof::AndroidKey { chain }) if chain == certificates)
    }

    #[test]
    fn pending_android_proof_is_surfaced_once_and_spends_the_slot_of_both_kinds() {
        let mut pending = PendingFrames::default();
        let wire_bytes = wire(&android_header(), &[]);
        for byte in &wire_bytes[..wire_bytes.len() - 1] {
            assert!(pending.feed_proof(&[*byte]).is_none());
        }
        assert!(is_android(
            pending.feed_proof(&wire_bytes[wire_bytes.len() - 1..]),
            &[vec![1; 40], vec![2; 50]]
        ));
        assert!(pending.feed_proof(&wire(&header(), &[])).is_none());

        let mut pending = PendingFrames::default();
        assert!(pending.feed(&wire(&header(), &[])).is_some());
        assert!(pending.feed_proof(&wire_bytes).is_none());
    }

    #[test]
    fn pending_android_decoder_is_closed() {
        let certificate = URL_SAFE_NO_PAD.encode([1; 40]);
        let mut bad = Vec::new();
        for (field, value) in [
            ("format", json!("android-key-attestation-2")),
            ("format", json!(null)),
            ("extra", json!(true)),
            ("key_id", json!(URL_SAFE_NO_PAD.encode([7; 32]))),
            ("chain", json!([])),
            ("chain", json!(certificate)),
            ("chain", json!([certificate, 5])),
            ("chain", json!([certificate, ""])),
            ("chain", json!([format!("{certificate}=="), certificate])),
            ("chain", json!(["+/+/"])),
            ("chain", json!(vec![certificate.clone(); 11])),
            ("chain", json!(["x".repeat(MAX_ATTESTATION_HEADER)])),
        ] {
            let mut header = android_header();
            header[field] = value;
            bad.push(header);
        }
        // The members of both kinds at once, with and without the format.
        let mut both = header();
        both["chain"] = json!([certificate]);
        bad.push(both.clone());
        both["format"] = json!("android-key-attestation");
        bad.push(both);
        let mut unnamed = android_header();
        unnamed.as_object_mut().unwrap().remove("format");
        bad.push(unnamed);
        for bad in bad {
            let mut pending = PendingFrames::default();
            assert!(pending.feed_proof(&wire(&bad, &[])).is_none(), "{bad}");
            assert!(pending.feed_proof(&wire(&android_header(), &[])).is_some());
        }
        let mut pending = PendingFrames::default();
        assert!(pending
            .feed_proof(&wire(&android_header(), b"body"))
            .is_none());
        let mut ten = android_header();
        ten["chain"] = json!(vec![certificate; 10]);
        assert!(is_android(
            pending.feed_proof(&wire(&ten, &[])),
            &vec![vec![1; 40]; 10]
        ));
    }
}
