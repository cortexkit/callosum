use std::{fs, path::PathBuf};

use serde_json::{json, Value};

use super::*;

fn bytes<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|index| start + index as u8)
}

fn binding(class: Class) -> Binding {
    Binding {
        window: Window {
            id: bytes(0x70),
            generation: NonZeroU64::new(9_007_199_254_740_993).unwrap(),
        },
        class,
        confirmer_key: bytes(0x90),
        confirmer_name: ConfirmerName::new("Example \"C\" \\ café".into()).unwrap(),
    }
}

fn derivation(leg: Leg, device_key: Key, target_key: Key, class: Class) -> (Attempt, Code, Value) {
    let binding = binding(class);
    let mode = mode(leg, &device_key, &target_key).unwrap();
    let exchange = Exchange {
        binding: &binding,
        device_key: &device_key,
        target_key: &target_key,
        mode,
        handshake_hash: &bytes(0xc0),
    };
    let (nonce_i, nonce_r) = if mode.device_initiates() {
        (bytes(0x30), bytes(0x50))
    } else {
        (bytes(0x50), bytes(0x30))
    };
    let commit = exchange.commitment(&nonce_i);
    assert!(exchange.verify_reveal(&commit, &nonce_r, &nonce_i));
    let transcript_hash = exchange.transcript_hash(&commit, &nonce_r, &nonce_i);
    let code = code(&transcript_hash);
    let fixture = json!({
        "leg": match leg { Leg::Direct => "direct", Leg::Relay => "relay" },
        "mode": mode as u8,
        "initiator": if mode.device_initiates() { "D" } else { "T" },
        "device_key": hex::encode(device_key),
        "target_key": hex::encode(target_key),
        "window_id": hex::encode(binding.window.id),
        "generation": binding.window.generation.to_string(),
        "class": binding.class.as_str(),
        "confirmer_key": hex::encode(binding.confirmer_key),
        "confirmer_name": binding.confirmer_name.as_str(),
        "handshake_hash": hex::encode(exchange.handshake_hash),
        "nonce_i": hex::encode(nonce_i),
        "nonce_r": hex::encode(nonce_r),
        "pair_prologue": hex::encode(prologue(Purpose::Pair, mode).unwrap()),
        "status_prologue": prologue(Purpose::Status, mode).ok().map(hex::encode),
        "context": hex::encode(exchange.context()),
        "commit": hex::encode(commit),
        "transcript_hash": hex::encode(transcript_hash),
        "code_digest": hex::encode(code_digest(&transcript_hash)),
        "code": code.digits(),
        "printed_code": code.render(),
        "attestation_client_data_hash": hex::encode(attestation_client_data_hash(exchange.handshake_hash)),
    });
    (
        Attempt {
            window: binding.window,
            transcript_hash,
        },
        code,
        fixture,
    )
}

const REFUSALS: [(RefusalCode, &str); 8] = [
    (RefusalCode::Declined, "fed_pairing_declined"),
    (RefusalCode::Expired, "fed_pairing_expired"),
    (RefusalCode::Busy, "fed_pairing_busy"),
    (RefusalCode::TargetUnavailable, "fed_target_unavailable"),
    (RefusalCode::NotPaired, "fed_not_paired"),
    (RefusalCode::NotAllowed, "fed_not_allowed"),
    (RefusalCode::NotAccountDevice, "fed_not_account_device"),
    (RefusalCode::ClassNotAllowed, "fed_class_not_allowed"),
];

const BYES: [(ByeCode, &str); 4] = [
    (ByeCode::Failed, "fed_pairing_failed"),
    (ByeCode::Declined, "fed_pairing_declined"),
    (ByeCode::Expired, "fed_pairing_expired"),
    (ByeCode::ClassNotAllowed, "fed_class_not_allowed"),
];

fn samples(attempt: Attempt, code: Code, commit: Hash) -> Vec<(String, Frame)> {
    let window = attempt.window;
    let frames = [
        (
            "open_phone",
            Frame::Open {
                device_key: bytes(0x10),
                class: Class::Phone,
            },
        ),
        (
            "open_app",
            Frame::Open {
                device_key: bytes(0x10),
                class: Class::App,
            },
        ),
        ("opened", Frame::Opened(window)),
        ("code", Frame::Code { attempt, code }),
        (
            "confirm",
            Frame::Confirm {
                attempt,
                decision: Decision::Confirm,
            },
        ),
        (
            "decline",
            Frame::Confirm {
                attempt,
                decision: Decision::Decline,
            },
        ),
        (
            "retry",
            Frame::OpenRefused(OpenRefusal::HourlyLimit(RetryAfter::new(3600).unwrap())),
        ),
        ("cancel", Frame::Cancel(window)),
        (
            "done_granted",
            Frame::Done {
                window,
                outcome: DoneOutcome::Granted,
            },
        ),
        (
            "done_not_granted",
            Frame::Done {
                window,
                outcome: DoneOutcome::NotGranted,
            },
        ),
        ("window_phone", Frame::Window(binding(Class::Phone))),
        ("window_app", Frame::Window(binding(Class::App))),
        ("commit", Frame::Commit(commit)),
        ("nonce", Frame::Nonce(bytes(0x50))),
        ("reveal", Frame::Reveal(bytes(0x30))),
        (
            "attestation",
            Frame::Attestation(
                Attestation::new(
                    bytes(0xa0),
                    vec![0xa1, 0x63, 0x66, 0x6d, 0x74, 0x63, 0x62, 0x61, 0x64],
                )
                .unwrap(),
            ),
        ),
        ("match", Frame::Match(true)),
        ("no_match", Frame::Match(false)),
        ("status", Frame::Status(attempt)),
        (
            "status_new_generation",
            Frame::Status(Attempt {
                window: Window {
                    generation: attempt.window.generation.checked_add(1).unwrap(),
                    ..attempt.window
                },
                transcript_hash: bytes(0xd0),
            }),
        ),
        (
            "status_wrong_hash",
            Frame::Status(Attempt {
                transcript_hash: bytes(0xe0),
                ..attempt
            }),
        ),
        (
            "granted",
            Frame::Result(Outcome::Granted {
                target_key: bytes(0x80),
                machine_id: None,
            }),
        ),
        (
            "granted_wrong_key",
            Frame::Result(Outcome::Granted {
                target_key: bytes(0x20),
                machine_id: None,
            }),
        ),
        ("not_granted", Frame::Result(Outcome::NotGranted)),
    ];
    frames
        .into_iter()
        .map(|(name, frame)| (name.into(), frame))
        .chain(REFUSALS.into_iter().flat_map(|(code, wire)| {
            [
                (
                    format!("open_{wire}"),
                    Frame::OpenRefused(OpenRefusal::Plain(code)),
                ),
                (
                    format!("window_{wire}"),
                    Frame::WindowRefused { window, code },
                ),
            ]
        }))
        .chain(
            BYES.into_iter()
                .map(|(code, wire)| (format!("bye_{wire}"), Frame::Bye(code))),
        )
        .collect()
}

fn malformed(frames: &[(String, Frame)]) -> Vec<(&'static str, Vec<u8>, FrameError)> {
    let get = |name| frames.iter().find(|(n, _)| n == name).unwrap().1.header();
    let opened = get("opened");
    let open = get("open_phone");
    let binding = get("window_phone");
    let bye = get("bye_fed_class_not_allowed");
    let to_wire = |header: &str| crate::frame::encode_frame(header.as_bytes(), &[]).unwrap();
    let headers = [
        (
            "duplicate_type",
            open.replace(r#"{"type"#, r#"{"type":"remote_pair_open","type"#),
            FrameError::StrictJson,
        ),
        ("non_object", "[]".into(), FrameError::StrictJson),
        (
            "unknown_type",
            r#"{"type":"pair_confirm","match":true}"#.into(),
            FrameError::UnknownType,
        ),
        (
            "wrong_class",
            open.replace("phone", "computer"),
            FrameError::BadField,
        ),
        ("upper_hex", open.replace("1a", "1A"), FrameError::BadField),
        (
            "short_key",
            open.replace(&hex::encode(bytes::<32>(0x10)), "12"),
            FrameError::BadField,
        ),
        (
            "numeric_generation",
            opened.replace(r#""9007199254740993""#, "42"),
            FrameError::BadField,
        ),
        (
            "leading_zero_generation",
            opened.replace("9007199254740993", "010"),
            FrameError::BadField,
        ),
        (
            "overflow_generation",
            opened.replace("9007199254740993", "18446744073709551616"),
            FrameError::BadField,
        ),
        (
            "missing_generation",
            opened.replace(r#","generation":"9007199254740993""#, ""),
            FrameError::Members,
        ),
        (
            "hidden_name",
            binding.replace("Example", "Ex\u{200b}ample"),
            FrameError::BadField,
        ),
        (
            "long_name",
            binding.replace("Example", &"a".repeat(81)),
            FrameError::BadField,
        ),
        (
            "machine_id",
            get("nonce").replace('}', r#","machine_id":"00000000000000000000000000000000"}"#),
            FrameError::Members,
        ),
        (
            "code_number",
            get("code").replace(
                &format!(
                    r#""{}"}}"#,
                    serde_json::from_str::<Value>(&get("code")).unwrap()["code"]
                        .as_str()
                        .unwrap()
                ),
                "123456}",
            ),
            FrameError::BadField,
        ),
        (
            "unsupported_decision",
            get("confirm").replace(r#""confirm""#, "true"),
            FrameError::BadField,
        ),
        (
            "unsupported_match",
            r#"{"type":"remote_pair_match","match":1}"#.into(),
            FrameError::BadField,
        ),
        (
            "unknown_bye",
            bye.replace("fed_class_not_allowed", "fed_goodbye"),
            FrameError::BadField,
        ),
        (
            "message_on_bye",
            bye.replace('}', r#","message":"no"}"#),
            FrameError::Members,
        ),
        (
            "unknown_refusal",
            get("open_fed_pairing_busy").replace("fed_pairing_busy", "fed_busy"),
            FrameError::BadField,
        ),
        (
            "retry_on_wrong_code",
            get("retry").replace("fed_pairing_busy", "fed_not_paired"),
            FrameError::BadField,
        ),
        (
            "retry_out_of_range",
            get("retry").replace("3600", "3601"),
            FrameError::BadField,
        ),
        (
            "retry_on_window",
            get("window_fed_pairing_busy").replace('}', r#","retry_after_s":1}"#),
            FrameError::Members,
        ),
        (
            "key_on_non_grant",
            get("granted").replace(r#""granted""#, r#""not_granted""#),
            FrameError::Members,
        ),
        (
            "attestation_outside_slot",
            get("attestation"),
            FrameError::UnexpectedAttestation,
        ),
        (
            "long_header",
            format!("{bye}{}", " ".repeat(1024)),
            FrameError::HeaderTooLong,
        ),
    ];
    headers
        .into_iter()
        .map(|(name, header, error)| (name, to_wire(&header), error))
        .chain([
            ("truncated", vec![12, 0, 0, 0, b'{'], FrameError::Truncated),
            (
                "very_long_header",
                vec![1, 64, 0, 0],
                FrameError::HeaderTooLong,
            ),
            (
                "trailing",
                [to_wire(&bye), vec![0]].concat(),
                FrameError::TrailingBytes,
            ),
            (
                "body",
                crate::frame::encode_frame(bye.as_bytes(), &[0]).unwrap(),
                FrameError::Body,
            ),
        ])
        .collect()
}

fn vector_inputs() -> (Vec<Value>, Vec<(String, Frame)>) {
    let (attempt, code, direct) = derivation(Leg::Direct, bytes(0x10), bytes(0x80), Class::Phone);
    let (_, _, device_relay) = derivation(Leg::Relay, bytes(0x10), bytes(0x80), Class::Phone);
    let (_, _, target_relay) = derivation(Leg::Relay, bytes(0x80), bytes(0x10), Class::App);
    let commit = hex::decode(direct["commit"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    (
        vec![direct, device_relay, target_relay],
        samples(attempt, code, commit),
    )
}

type AttestationCase = (&'static str, bool, Vec<Vec<u8>>, &'static str);

fn attestation_cases(frames: &[(String, Frame)]) -> Vec<AttestationCase> {
    let get = |name| &frames.iter().find(|(n, _)| n == name).unwrap().1;
    let frame = get("attestation");
    let attest = frame.encode();
    let header = frame.header();
    let wire = |header: &str| crate::frame::encode_frame(header.as_bytes(), &[]).unwrap();
    let bad = wire(&header.replace("oWNmbXRjYmFk", "AA=="));
    let padded = wire(&format!("{header}{}", " ".repeat(HEADER_MAX)));
    vec![
        (
            "one_proof",
            true,
            vec![padded.clone(), get("match").encode()],
            "Attestation,Match",
        ),
        (
            "bad_base64",
            true,
            vec![bad.clone(), get("match").encode()],
            "InvalidAttestation,Match",
        ),
        (
            "repeated_even_if_first_bad",
            true,
            vec![bad, attest.clone()],
            "InvalidAttestation,UnexpectedAttestation",
        ),
        (
            "no_proof",
            true,
            vec![get("match").encode(), attest.clone()],
            "Match,UnexpectedAttestation",
        ),
        ("outside_slot", false, vec![padded], "HeaderTooLong"),
        (
            "oversized",
            true,
            vec![((ATTESTATION_HEADER_MAX + 1) as u32).to_le_bytes().to_vec()],
            "HeaderTooLong",
        ),
        (
            "bad_json",
            true,
            vec![wire(r#"{"type":"pairing_attestation""#)],
            "StrictJson",
        ),
        (
            "unknown_type",
            true,
            vec![wire(r#"{"type":"nonsense"}"#)],
            "UnknownType",
        ),
        (
            "extra_member",
            true,
            vec![wire(&header.replace('}', r#","extra":1}"#))],
            "Members",
        ),
        (
            "bad_match",
            true,
            vec![wire(r#"{"type":"remote_pair_match","match":1}"#)],
            "BadField",
        ),
        (
            "body",
            true,
            vec![crate::frame::encode_frame(header.as_bytes(), &[1]).unwrap()],
            "Body",
        ),
    ]
}

#[test]
fn vectors_match_builders() {
    let (derivations, frames) = vector_inputs();
    let rejected = malformed(&frames).into_iter().map(|(name, frame, error)| {
        json!({"name":name,"frame_hex":hex::encode(frame),"error":format!("{error:?}")})
    }).collect::<Vec<_>>();
    let attestations = attestation_cases(&frames).into_iter().map(|(name, slot, frames, expected)| {
        json!({"name":name,"slot":slot,"frames_hex":frames.into_iter().map(hex::encode).collect::<Vec<_>>(),"expected":expected})
    }).collect::<Vec<_>>();
    let frames = frames
        .into_iter()
        .map(|(name, frame)| {
            (
                name,
                json!({"header":frame.header(),"frame_hex":hex::encode(frame.encode())}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let document = json!({"version":"remote-pairing-v1","derivations":derivations,"frames":frames,"rejected":rejected,"attestation_cases":attestations});
    let generated = format!("{}\n", serde_json::to_string_pretty(&document).unwrap());
    if let Some(path) = std::env::var_os("REMOTE_PAIR_VECTORS_OUT") {
        fs::write(path, &generated).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/remote-pairing-v1/cases.json");
        assert!(
            fs::read_to_string(&path).is_ok_and(|checked_in| checked_in == generated),
            "{} differs from the production builders; see the vector README",
            path.display()
        );
    }
}

#[test]
fn grant_machine_id_vectors_match_codec() {
    let grant = |machine_id| {
        Frame::Result(Outcome::Granted {
            target_key: bytes(0x80),
            machine_id,
        })
    };
    let mut frames = serde_json::Map::new();
    for (name, frame) in [
        ("granted", grant(None)),
        ("granted_with_machine_id", grant(Some(bytes(0xa0)))),
    ] {
        let encoded = frame.encode();
        assert_eq!(Frame::decode(&encoded), Ok(frame.clone()), "{name}");
        frames.insert(
            name.into(),
            json!({"header":frame.header(),"frame_hex":hex::encode(encoded)}),
        );
    }
    let mut rejected = Vec::new();
    for (name, suffix, error) in [
        (
            "uppercase_machine_id",
            r#", "machine_id":"A0a1a2a3a4a5a6a7a8a9aaabacadaeaf""#,
            FrameError::BadField,
        ),
        (
            "short_machine_id",
            r#", "machine_id":"a0""#,
            FrameError::BadField,
        ),
        (
            "null_machine_id",
            r#", "machine_id":null"#,
            FrameError::BadField,
        ),
        (
            "extra_grant_member",
            r#", "machine_id":"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf","extra":false"#,
            FrameError::Members,
        ),
    ] {
        let header = grant(None).header().replace('}', &format!("{suffix}}}"));
        let frame = crate::frame::encode_frame(header.as_bytes(), &[]).unwrap();
        assert_eq!(Frame::decode(&frame), Err(error), "{name}");
        rejected
            .push(json!({"name":name,"frame_hex":hex::encode(frame),"error":format!("{error:?}")}));
    }
    let header = r#"{"type":"remote_pair_result","outcome":"not_granted","machine_id":"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"}"#;
    let frame = crate::frame::encode_frame(header.as_bytes(), &[]).unwrap();
    assert_eq!(Frame::decode(&frame), Err(FrameError::Members));
    rejected.push(
        json!({"name":"machine_id_on_non_grant","frame_hex":hex::encode(frame),"error":"Members"}),
    );

    let document = json!({"version":"remote-pairing-v2","frames":frames,"rejected":rejected});
    let generated = format!("{}\n", serde_json::to_string_pretty(&document).unwrap());
    if let Some(path) = std::env::var_os("REMOTE_PAIR_GRANT_VECTORS_OUT") {
        fs::write(path, &generated).unwrap();
    } else {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/remote-pairing-v2/cases.json");
        assert_eq!(fs::read_to_string(&path).unwrap(), generated);
    }
}

#[test]
fn decodes_each_frame_and_refusal() {
    let (_, frames) = vector_inputs();
    for (name, frame) in frames {
        if matches!(frame, Frame::Attestation(_)) {
            continue; // The streaming test decodes it in its slot.
        }
        assert_eq!(Frame::decode(&frame.encode()), Ok(frame.clone()), "{name}");
        if name == "window_phone" {
            let canonical = frame.header();
            assert!(canonical.contains(r#"Example \"C\" \\ café"#));
            let escaped = canonical.replace('é', r"\u00e9");
            assert_eq!(Frame::decode_header(escaped.as_bytes()), Ok(frame.clone()));
        }
        let members: Map<String, Value> = serde_json::from_str(&frame.header()).unwrap();
        if let Some(code) = name
            .strip_prefix("open_fed_")
            .or_else(|| name.strip_prefix("window_fed_"))
            .or_else(|| name.strip_prefix("bye_fed_"))
        {
            assert_eq!(members["code"], format!("fed_{code}"), "{name}");
        }
        let reordered = serde_json::to_string_pretty(&members).unwrap();
        assert_eq!(
            Frame::decode_header(reordered.as_bytes()),
            Ok(frame),
            "{name}"
        );
    }
}

/// Feed `frames` in small chunks to a decoder whose proof slot is open, and
/// name each decoded frame, up to and including the first error.
fn decode_in_open_slot(frames: &[Vec<u8>]) -> String {
    let mut decoder = Decoder::new();
    decoder.open_attestation_slot(Class::Phone).unwrap();
    let mut seen = Vec::new();
    for frame in frames {
        for chunk in frame.chunks(19) {
            match decoder.feed(chunk) {
                Ok((_, None)) => {}
                Ok((_, Some(ReceivedFrame::InvalidAttestation))) => seen.push("NoMark".to_owned()),
                Ok((_, Some(ReceivedFrame::AndroidProof { chain }))) => {
                    seen.push(format!("Android{}", chain.len()))
                }
                Ok((_, Some(ReceivedFrame::Frame(Frame::Match(true))))) => {
                    seen.push("Match".to_owned())
                }
                Ok((_, other)) => panic!("{other:?}"),
                Err(error) => {
                    seen.push(format!("{error:?}"));
                    return seen.join(",");
                }
            }
        }
    }
    seen.join(",")
}

#[test]
fn android_proof_is_decoded_in_the_slot_and_every_other_shape_is_a_violation() {
    let wire = |header: &str| crate::frame::encode_frame(header.as_bytes(), &[]).unwrap();
    let matched = Frame::Match(true).encode();
    let android = |chain: &str| {
        format!(
            r#"{{"type":"pairing_attestation","format":"android-key-attestation","chain":{chain}}}"#
        )
    };
    let certificate = "A".repeat(4000);
    let long_chain = format!(r#"["{certificate}","{certificate}","{certificate}"]"#);
    let eleven = format!("[{}]", vec![r#""AAAA""#; 11].join(","));
    let ten = format!("[{}]", vec![r#""AAAA""#; 10].join(","));
    // An empty chain, too many certificates and bad base64 are bad proofs, not
    // malformed frames: the pairing goes on without the mark.
    for (chain, expected) in [
        (r#"["AAAA","AQ"]"#, "Android2,Match"),
        (&long_chain, "Android3,Match"),
        (&ten, "Android10,Match"),
        (&eleven, "NoMark,Match"),
        ("[]", "NoMark,Match"),
        (r#"["AAAA",""]"#, "NoMark,Match"),
        (r#"["not base64!"]"#, "NoMark,Match"),
        (r#"["AAA="]"#, "NoMark,Match"),
    ] {
        assert_eq!(
            decode_in_open_slot(&[wire(&android(chain)), matched.clone()]),
            expected,
            "{chain:.40}"
        );
    }

    let good = android(r#"["AAAA"]"#);
    assert_eq!(
        decode_in_open_slot(&[wire(&good), wire(&good)]),
        "Android1,UnexpectedAttestation"
    );
    assert_eq!(
        Frame::decode(&wire(&good)),
        Err(FrameError::UnexpectedAttestation)
    );
    let oversized = android(&format!(r#"["{}"]"#, "A".repeat(ATTESTATION_HEADER_MAX)));
    for (header, error) in [
        (good.replace("android-key-attestation", "other"), "BadField"),
        (
            good.replace(r#""android-key-attestation""#, "null"),
            "BadField",
        ),
        (android(r#""AAAA""#), "BadField"),
        (android(r#"["AAAA",1]"#), "BadField"),
        (good.replace(r#","chain":["AAAA"]"#, ""), "Members"),
        (good.replace('}', r#","extra":1}"#), "Members"),
        (good.replace('}', r#","key_id":"AA"}"#), "Members"),
        (
            good.replace(r#""format":"android-key-attestation","#, ""),
            "Members",
        ),
        (oversized, "HeaderTooLong"),
    ] {
        assert_eq!(
            decode_in_open_slot(&[wire(&header)]),
            error,
            "{header:.120}"
        );
    }
    let with_body = crate::frame::encode_frame(good.as_bytes(), &[1]).unwrap();
    assert_eq!(decode_in_open_slot(&[with_body]), "Body");
}

#[test]
fn streams_exactly_one_optional_attestation_and_rejects_malformed_frames() {
    let (_, frames) = vector_inputs();
    for (name, slot, frames, expected) in attestation_cases(&frames) {
        let mut decoder = Decoder::new();
        assert_eq!(
            decoder.open_attestation_slot(Class::App),
            Err(FrameError::InvalidSlotTransition)
        );
        if slot {
            decoder.open_attestation_slot(Class::Phone).unwrap();
        }
        let mut actual = Vec::new();
        'frames: for frame in frames {
            for chunk in frame.chunks(19) {
                match decoder.feed(chunk) {
                    Ok((used, value)) => {
                        assert_eq!(used, chunk.len(), "{name}");
                        match value {
                            None => {}
                            Some(ReceivedFrame::InvalidAttestation) => {
                                actual.push("InvalidAttestation".into())
                            }
                            Some(ReceivedFrame::Frame(Frame::Attestation(proof))) => {
                                assert_eq!(proof.key_id(), &bytes(0xa0));
                                actual.push("Attestation".into());
                            }
                            Some(ReceivedFrame::Frame(Frame::Match(true))) => {
                                actual.push("Match".into())
                            }
                            other => panic!("{name}: {other:?}"),
                        }
                    }
                    Err(error) => {
                        actual.push(format!("{error:?}"));
                        break 'frames;
                    }
                }
            }
        }
        assert_eq!(actual.join(","), expected, "{name}");
    }
}

#[test]
fn ordinary_headers_use_closed_schemas_and_never_admit_pairing_only_types() {
    use crate::frame::{self, FedHeader, FrameAssembler};
    let (_, frames) = vector_inputs();
    for (name, sample) in frames {
        if sample.allowed_from(Session::Computer, Participant::Target)
            || sample.allowed_from(Session::Computer, Participant::Confirmer)
        {
            let mut assembler = FrameAssembler::new(1024);
            let [parsed] = assembler
                .feed(&sample.encode())
                .unwrap()
                .try_into()
                .unwrap();
            let parsed: frame::FedFrame = parsed;
            assert!(parsed.header.is_remote_pair_control(), "{name}");
            assert!(!parsed.header.allows_nonempty_body(), "{name}");
            assert!(
                FrameAssembler::new(1024)
                    .feed(&frame::encode_frame(sample.header().as_bytes(), b"x").unwrap())
                    .is_err(),
                "{name}"
            );
            let extra = sample.header().replace('}', r#","extra":1}"#);
            assert!(frame::parse_header(extra.as_bytes()).is_err(), "{name}");
            if name == "cancel" {
                assert!(matches!(parsed.header, FedHeader::RemotePairCancel(_)));
            }
        } else if !matches!(sample, Frame::Bye(_)) {
            for share_v2 in [false, true] {
                assert!(
                    matches!(
                        frame::parse_header_for_session(sample.header().as_bytes(), share_v2),
                        Err(frame::HeaderError::FieldRange {
                            field: "pairing-only type"
                        })
                    ),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn refuses_malformed_frames() {
    let (_, frames) = vector_inputs();
    for (name, frame, error) in malformed(&frames) {
        assert_eq!(Frame::decode(&frame), Err(error), "{name}");
    }
}

#[test]
fn enforces_roles_and_static_frame_directions() {
    use Participant::{Confirmer, Device, Target};
    let lo = bytes(0x20);
    let hi = bytes(0x80);
    assert_eq!(mode(Leg::Direct, &hi, &lo), Ok(Mode::Direct));
    assert_eq!(mode(Leg::Relay, &lo, &hi), Ok(Mode::DeviceRelay));
    assert_eq!(mode(Leg::Relay, &hi, &lo), Ok(Mode::TargetRelay));
    for leg in [Leg::Direct, Leg::Relay] {
        assert_eq!(mode(leg, &lo, &lo), Err(ModeError::OwnKey));
    }
    assert_eq!(
        prologue(Purpose::Status, Mode::TargetRelay),
        Err(ModeError::StatusRequiresDeviceInitiator)
    );

    let (_, frames) = vector_inputs();
    let get = |name| &frames.iter().find(|(n, _)| n == name).unwrap().1;
    assert!(get("confirm").allowed_from(Session::Computer, Confirmer));
    assert!(!get("confirm").allowed_from(Session::Computer, Target));
    assert!(get("retry").allowed_from(Session::Computer, Target));
    assert!(get("window_phone").allowed_from(Session::Ceremony(Mode::TargetRelay), Target));
    assert!(!get("window_phone").allowed_from(Session::Status, Target));
    assert!(get("commit").allowed_from(Session::Ceremony(Mode::Direct), Device));
    assert!(!get("commit").allowed_from(Session::Ceremony(Mode::TargetRelay), Device));
    assert!(get("nonce").allowed_from(Session::Ceremony(Mode::TargetRelay), Device));
    assert!(!get("nonce").allowed_from(Session::Ceremony(Mode::Direct), Device));
    assert!(get("status").allowed_from(Session::Status, Device));
    assert!(!get("status").allowed_from(Session::Ceremony(Mode::Direct), Device));
    assert!(get("granted").allowed_from(Session::Status, Target));
    assert!(!get("bye_fed_pairing_failed").allowed_from(Session::Status, Target));
    assert!(get("bye_fed_class_not_allowed").allowed_from(Session::Ceremony(Mode::Direct), Device));
    assert!(!get("bye_fed_class_not_allowed").allowed_from(Session::Ceremony(Mode::Direct), Target));
}

#[test]
fn rejects_bad_reveal_equal_nonce_and_changed_binding() {
    let mut binding = binding(Class::Phone);
    let exchange = Exchange {
        binding: &binding,
        device_key: &bytes(0x10),
        target_key: &bytes(0x80),
        mode: Mode::Direct,
        handshake_hash: &bytes(0xc0),
    };
    let ni = bytes(0x30);
    let nr = bytes(0x50);
    let commit = exchange.commitment(&ni);
    assert!(exchange.verify_reveal(&commit, &nr, &ni));
    assert!(!exchange.verify_reveal(&commit, &ni, &ni));
    assert!(!exchange.verify_reveal(&commit, &nr, &bytes(0x31)));
    let mut changed = binding.clone();
    changed.confirmer_name = ConfirmerName::new("Different confirmer".into()).unwrap();
    assert!(!Exchange {
        binding: &changed,
        ..exchange
    }
    .verify_reveal(&commit, &nr, &ni));

    // The bounded name may use four UTF-8 bytes per scalar and still fits.
    binding.confirmer_name = ConfirmerName::new("🦊".repeat(80)).unwrap();
    let frame = Frame::Window(binding);
    assert_eq!(Frame::decode(&frame.encode()), Ok(frame));
}
