use super::*;
use crate::{
    frame::{parse_header, FedHeader},
    pairing::{PendingFrames, ReceivedProof},
    remote_pair::{Class, Decoder, Frame, ReceivedFrame},
};
use serde_json::Value;

/// Apple's real App Attest objects, captured from a release build.
fn recorded() -> ([u8; 32], Vec<u8>, Vec<Vec<u8>>) {
    let raw: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/app-attest-v1/sample-323.json"
    ))
    .unwrap();
    let decode = |s: &Value| URL_SAFE_NO_PAD.decode(s.as_str().unwrap()).unwrap();
    (
        decode(&raw["key_id"]).try_into().unwrap(),
        decode(&raw["attestation"]),
        raw["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(decode)
            .collect(),
    )
}

/// The header of a bodyless frame.
fn header(frame: &[u8]) -> &[u8] {
    let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(&frame[4 + len..], &[0; 4], "a proof has no body");
    &frame[4..4 + len]
}

#[test]
fn app_attest_frames_are_what_the_existing_readers_accept() {
    let (key_id, attestation, assertions) = recorded();
    let frame = PairingProof::AppAttest {
        key_id,
        attestation: attestation.clone(),
    }
    .frame()
    .unwrap();
    let read = PendingFrames::default().feed(&frame).expect("QR reader");
    assert_eq!(
        (read.key_id, read.attestation),
        (key_id, attestation.clone())
    );

    let mut decoder = Decoder::new();
    decoder.open_attestation_slot(Class::Phone).unwrap();
    let (used, Some(ReceivedFrame::Frame(Frame::Attestation(read)))) =
        decoder.feed(&frame).unwrap()
    else {
        panic!("remote pairing reader");
    };
    assert_eq!(used, frame.len());
    assert_eq!((read.key_id(), read.proof()), (&key_id, &attestation[..]));

    for assertion in assertions {
        let frame = SessionProof::AppAttest {
            assertion: assertion.clone(),
        }
        .frame()
        .unwrap();
        assert_eq!(
            parse_header(header(&frame)).unwrap(),
            FedHeader::SessionAssertion {
                assertion: Some(assertion)
            }
        );
    }
}

#[test]
fn app_attest_pairing_frame_equals_the_recorded_bytes() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/remote-pairing-v1/cases.json"
    ))
    .unwrap();
    let recorded = &cases["frames"]["attestation"];
    let members: Value = serde_json::from_str(recorded["header"].as_str().unwrap()).unwrap();
    let decode = |name: &str| {
        URL_SAFE_NO_PAD
            .decode(members[name].as_str().unwrap())
            .unwrap()
    };
    let frame = PairingProof::AppAttest {
        key_id: decode("key_id").try_into().unwrap(),
        attestation: decode("attestation"),
    }
    .frame()
    .unwrap();
    assert_eq!(hex::encode(frame), recorded["frame_hex"].as_str().unwrap());
}

#[test]
fn android_frames_are_what_the_readers_accept() {
    let chain = vec![vec![0xfb; 900], vec![0xff; 700]];
    let frame = PairingProof::AndroidKey {
        chain: chain.clone(),
    }
    .frame()
    .unwrap();
    let members: Value = serde_json::from_slice(header(&frame)).unwrap();
    assert_eq!(
        members,
        serde_json::json!({
            "type": "pairing_attestation",
            "format": "android-key-attestation",
            "chain": [
                URL_SAFE_NO_PAD.encode([0xfb; 900]),
                URL_SAFE_NO_PAD.encode([0xff; 700]),
            ],
        })
    );
    assert!(matches!(
        PendingFrames::default().feed_proof(&frame),
        Some(ReceivedProof::AndroidKey { chain: read }) if read == chain
    ));
    let mut decoder = Decoder::new();
    decoder.open_attestation_slot(Class::Phone).unwrap();
    assert_eq!(
        decoder.feed(&frame),
        Ok((frame.len(), Some(ReceivedFrame::AndroidProof { chain })))
    );

    let frame = SessionProof::AndroidKey {
        signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    }
    .frame()
    .unwrap();
    assert_eq!(
        header(&frame),
        br#"{"type":"session_assertion","format":"android-key-attestation","signature":"MAYCAQECAQE"}"#
    );
    assert_eq!(
        parse_header(header(&frame)).unwrap(),
        FedHeader::AndroidSessionSignature {
            signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
        }
    );
}

#[test]
fn a_frame_may_fill_the_header_limit_but_not_exceed_it() {
    let certificate = |len| PairingProof::AndroidKey {
        chain: vec![vec![7; len]],
    };
    let empty = r#"{"type":"pairing_attestation","format":"android-key-attestation","chain":[""]}"#;
    let largest = (MAX_PROOF_HEADER - empty.len()) * 3 / 4;
    let frame = certificate(largest).frame().unwrap();
    assert!((MAX_PROOF_HEADER - 1..=MAX_PROOF_HEADER).contains(&header(&frame).len()));
    assert_eq!(
        certificate(largest + 1).frame(),
        Err(ProofFrameError::TooLong)
    );
    assert_eq!(
        SessionProof::AppAttest {
            assertion: vec![7; MAX_PROOF_HEADER]
        }
        .frame(),
        Err(ProofFrameError::TooLong)
    );

    let certificates = |count| PairingProof::AndroidKey {
        chain: vec![vec![7; 10]; count],
    };
    assert!(certificates(MAX_ANDROID_CHAIN).frame().is_ok());
    assert_eq!(
        certificates(MAX_ANDROID_CHAIN + 1).frame(),
        Err(ProofFrameError::TooLong)
    );

    for empty in [
        PairingProof::AndroidKey { chain: vec![] },
        PairingProof::AndroidKey {
            chain: vec![vec![1], vec![]],
        },
        PairingProof::AppAttest {
            key_id: [1; 32],
            attestation: vec![],
        },
    ] {
        assert_eq!(empty.frame(), Err(ProofFrameError::Empty));
    }
    for empty in [
        SessionProof::AndroidKey { signature: vec![] },
        SessionProof::AppAttest { assertion: vec![] },
    ] {
        assert_eq!(empty.frame(), Err(ProofFrameError::Empty));
    }
}

#[test]
fn a_chain_is_decoded_up_to_what_the_pairing_frame_holds() {
    let decode = |chain: &[Vec<u8>]| {
        let text: Vec<_> = chain
            .iter()
            .map(|der| URL_SAFE_NO_PAD.encode(der))
            .collect();
        decode_android_chain(text.iter().map(String::as_str))
    };
    let empty =
        r#"{"type":"pairing_attestation","format":"android-key-attestation","chain":["",""]}"#;
    // The first certificate's text has no rest, so every further byte counts.
    let largest = (MAX_PROOF_HEADER - empty.len() - 400) * 3 / 4;
    for (length, fits) in [(largest, true), (largest + 1, false)] {
        let chain = vec![vec![7; 300], vec![7; length]];
        assert_eq!(decode(&chain), fits.then(|| chain.clone()), "{length}");
        assert_eq!(PairingProof::AndroidKey { chain }.frame().is_ok(), fits);
    }
    assert!(decode(&vec![vec![7]; MAX_ANDROID_CHAIN]).is_some());
    assert!(decode(&vec![vec![7]; MAX_ANDROID_CHAIN + 1]).is_none());
    assert!(decode(&[]).is_none());
    assert!(decode(&[vec![7], vec![]]).is_none());
    assert!(decode_android_chain(["Bw=="].into_iter()).is_none());
}

/// The expected values were computed with Python's hashlib, for `h` = 32 bytes
/// of 0x11.
#[test]
fn challenges_use_one_hash_for_android_and_two_for_app_attest() {
    let h = [0x11; 32];
    for (challenge, once, twice) in [
        (
            ProofChallenge::qr_pairing(&h),
            "0f03a5ab87d06fb169fae6434d5540141698a82791353bf40d0e3a319bb8ff61",
            "0e8877f48ff9be2166f71f1d3898e0d5196fd987e27edbbaba4f6cb3c10aef16",
        ),
        (
            ProofChallenge::remote_pairing(&h),
            "48372f30d1c71ec4a1aa224be670c99b37d4ad3b15afe0e54d759120801fdb1b",
            "738ea333b046b5f2f2f338c1b8574994431eaf27be40fc46f3c94112a7965375",
        ),
        (
            ProofChallenge::session(&h),
            "ed329cd3164385ffa65cdbffafd1eebedc6f4ba3964bfe8d7f36771008013a3a",
            "ce539485f6836e5d7b7347ee482da1b75e94738aea1c195679eb2d2e1a7fa0c2",
        ),
        (
            ProofChallenge::approval_key(&crate::identity::PublicKey::try_from_bytes(h).unwrap()),
            "92208599cfb6d6f8905a7dcc93d0d4a75b56dec1e5d329a304a4f177d0c314dd",
            "d86975a262a2510e6365039165061ad0cc1ee45325217db62a9c30b017c5d314",
        ),
        (
            ProofChallenge::tap_key(&crate::identity::PublicKey::try_from_bytes(h).unwrap()),
            "f3f7bdd2d98603a0c0e992f75f6190a162a09a340f8c81d22e655ea3b534d5e1",
            "96882f6c31089e255e0648fad1fc85f5c3baf2c8161d6b04a5a05ad6359d00d0",
        ),
    ] {
        assert_eq!(hex::encode(challenge.as_bytes()), once);
        assert_eq!(hex::encode(challenge.client_data_hash()), twice);
    }
}
