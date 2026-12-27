use super::counting::{CountingResolver, Counts, Op};
use super::handshake::{builder, read_first, trial_with};
use super::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState};

#[path = "relay_vectors_tests.rs"]
mod relay_vectors;

const QR: &str = include_str!("../../../../test-vectors/fed-pairing-v1/qr.json");
const HANDSHAKES: &str = include_str!("../../../../test-vectors/fed-pairing-v1/handshakes.json");
const RESPONDER: &str = include_str!("../../../../test-vectors/fed-pairing-v1/responder.json");
const WORDS: &str = include_str!("../../../../test-vectors/fed-pairing-v1/words.json");
fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}
fn key(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}
fn public(value: &Value) -> PublicKey {
    PublicKey::from_bytes_unchecked(key(value))
}

#[test]
fn canonical_wordlist_digest_and_shape() {
    let digest = hex::encode(Sha256::digest(WORDLIST_BYTES));
    assert_eq!(
        digest,
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    );
    assert!(digest.starts_with("2f5eed53") && digest.ends_with("dbda"));
    assert_eq!(WORDLIST.len(), 2048);
    assert!(WORDLIST.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn qr_vectors_every_accept_and_typed_refusal() {
    let vectors = parse(QR);
    let now = vectors["now_unix"].as_u64().unwrap();
    assert_eq!(vectors["cases"].as_array().unwrap().len(), 38);
    for case in vectors["cases"].as_array().unwrap() {
        let result = if case["entry"] == "decoded_payload" {
            QrPayload::decode(&bytes(&case["decoded_hex"]), now)
        } else {
            QrPayload::parse(case["qr"].as_str().unwrap(), now)
        };
        if case["expected"]["outcome"] == "accept" {
            let payload = result.unwrap_or_else(|err| panic!("{}: {err}", case["id"]));
            let fields = &case["expected"]["fields"];
            assert_eq!(
                payload.computer_key,
                public(&fields["computer_static_public"])
            );
            assert_eq!(payload.secret, key(&fields["secret"]));
            assert_eq!(
                u64::from(payload.expiry_unix),
                fields["expiry_unix"].as_u64().unwrap()
            );
            assert_eq!(payload.name, fields["raw_name"]);
            assert_eq!(payload.display_name(), fields["display_name"]);
            let hints: Vec<_> = payload
                .hints
                .iter()
                .map(|hint| json!({"ipv4": hint.ip().to_string(), "port": hint.port()}))
                .collect();
            assert_eq!(json!(hints), fields["hints"]);
            let encoded = payload.encode().unwrap();
            assert_eq!(encoded, case["qr"].as_str().unwrap(), "{}", case["id"]);
            assert_eq!(
                URL_SAFE_NO_PAD.decode(&encoded[QR_PREFIX.len()..]).unwrap(),
                bytes(&case["decoded_hex"])
            );
        } else {
            let error = result
                .err()
                .unwrap_or_else(|| panic!("{} unexpectedly accepted", case["id"]));
            assert_eq!(error.as_str(), case["expected"]["reason"], "{}", case["id"]);
        }
    }
}
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

#[test]
fn qr_empty_name_and_uncovered_bounds() {
    let mut payload = QrPayload {
        computer_key: PublicKey::from_bytes_unchecked([7; 32]),
        secret: [8; 32],
        expiry_unix: u32::MAX,
        name: String::new(),
        hints: vec![],
    };
    let scan = payload.encode().unwrap();
    let decoded = URL_SAFE_NO_PAD.decode(&scan[QR_PREFIX.len()..]).unwrap();
    assert_eq!(decoded.len(), 71);
    assert_eq!(&decoded[69..], &[0, 0]);
    assert!(QrPayload::parse(&scan, 0).unwrap() == payload);
    assert_eq!(
        QrPayload::decode(&[], 0).err(),
        Some(QrError::TruncatedVersion)
    );
    assert_eq!(
        QrPayload::parse("ckpair:1/", 0).err(),
        Some(QrError::BadBase64url)
    );
    assert_eq!(
        QrPayload::parse(&"!".repeat(222), 0).err(),
        Some(QrError::ScanTooLong)
    );
    payload.name = "é".repeat(33);
    assert_eq!(payload.encode(), Err(QrError::NameTooLong));
    payload.name.clear();
    payload.hints = vec!["192.0.2.1:1".parse().unwrap(); 5];
    assert_eq!(payload.encode(), Err(QrError::TooManyHints));
    for (ip, error) in [
        ("127.1.2.3", QrError::LoopbackAddress),
        ("255.255.255.255", QrError::BroadcastAddress),
        ("239.1.2.3", QrError::MulticastAddress),
        ("0.0.0.0", QrError::UnspecifiedAddress),
    ] {
        payload.hints = vec![format!("{ip}:1").parse().unwrap()];
        assert_eq!(payload.encode(), Err(error));
    }
    payload.hints = vec!["192.0.2.1:0".parse().unwrap()];
    assert_eq!(payload.encode(), Err(QrError::PortZero));
    payload.name = "A\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}\u{85}B".into();
    assert_eq!(payload.display_name(), "AB");
}

#[test]
fn display_safe_strips_invisible_format_and_separator_characters() {
    // Each of these renders as nothing (or a line break) and could make one
    // name pass for another in a pairing prompt.
    let disguised = "i\u{200b}P\u{200c}h\u{200d}o\u{2060}n\u{feff}e\u{00ad}\u{2028}\u{2029}\u{180e}\u{fff9}\u{e0041}\u{e007f}\u{1b}[31m";
    assert_eq!(super::qr::display_safe(disguised), "iPhone[31m");
    // Ordinary non-ASCII letters, spaces and emoji stay.
    assert_eq!(
        super::qr::display_safe("Alex's computer é 😀"),
        "Alex's computer é 😀"
    );
}

#[test]
fn display_escaped_shows_hidden_characters_and_keeps_different_texts_apart() {
    use super::qr::display_escaped;
    assert_eq!(
        display_escaped("rm\u{202e}x\u{200b}\ny"),
        "rm\\u{202e}x\\u{200b}\\u{a}y"
    );
    // A text that only looks escaped doesn't pass for the hidden character.
    assert_eq!(display_escaped("rm\\u{202e}x"), "rm\\u{5c}u{202e}x");
    for plain in ["C:\\users\\new", "Alex's computer é 😀", "{\"a\": 1}"] {
        assert_eq!(display_escaped(plain), plain);
    }
}

#[test]
fn psk_and_three_output_hkdf_vectors() {
    for case in parse(HANDSHAKES)["positive_cases"].as_array().unwrap() {
        let derivation = &case["psk_derivation"];
        assert_eq!(
            derive_psk(
                public(&case["responder_static"]["public"]),
                &key(&case["secret"])
            ),
            key(&derivation["psk"])
        );
        let mut hash = blake2s();
        let mut extract = [0; 32];
        hash.hmac(
            &bytes(&derivation["salt"]),
            &bytes(&derivation["ikm"]),
            &mut extract,
        );
        assert_eq!(extract, key(&derivation["extract"]));
        for hkdf in case["mix_key_and_hash"].as_array().unwrap() {
            let ck = bytes(&hkdf["chaining_key_before"]);
            let psk = bytes(&hkdf["psk"]);
            hash.hmac(&ck, &psk, &mut extract);
            assert_eq!(extract, key(&hkdf["extract"]));
            let (mut a, mut b, mut c) = ([0; 32], [0; 32], [0; 32]);
            hash.hkdf(&ck, &psk, 3, &mut a, &mut b, &mut c);
            assert_eq!(a, key(&hkdf["output1_ck"]));
            assert_eq!(b, key(&hkdf["output2_temp_h"]));
            assert_eq!(c, key(&hkdf["output3_temp_k"]));
        }
    }
}

fn fixed_initiator<'a>(
    private: &'a [u8; 32],
    ephemeral: &'a [u8; 32],
    remote: &'a [u8; 32],
    psk: Option<&'a [u8; 32]>,
) -> HandshakeState {
    let mut b = builder(psk.is_some())
        .local_private_key(private)
        .unwrap()
        .remote_public_key(remote)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(ephemeral);
    if let Some(psk) = psk {
        b = b.psk(1, psk).unwrap();
    }
    b.build_initiator().unwrap()
}

#[test]
fn handshake_vectors_plain_ik_and_pairing_round_trip() {
    let vectors = parse(HANDSHAKES);
    for case in vectors["positive_cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(std::iter::once(&vectors["plain_ik_control"]))
    {
        let pairing = !case["secret"].is_null();
        let si = key(&case["initiator_static"]["private"]);
        let sr = key(&case["responder_static"]["private"]);
        let ei = key(&case["initiator_ephemeral"]["private"]);
        let er = key(&case["responder_ephemeral"]["private"]);
        let remote = key(&case["responder_static"]["public"]);
        let psk = pairing.then(|| {
            derive_psk(
                PublicKey::from_bytes_unchecked(remote),
                &key(&case["secret"]),
            )
        });
        let mut initiator = fixed_initiator(&si, &ei, &remote, psk.as_ref());
        let mut message1 = [0; 96];
        assert_eq!(initiator.write_message(&[], &mut message1).unwrap(), 96);
        assert_eq!(hex::encode(message1), case["message1"], "{}", case["id"]);
        let outcome = trial_with(
            &message1,
            &sr,
            &[public(&case["initiator_static"]["public"])],
            psk.as_ref(),
            |pair| builder(pair).fixed_ephemeral_key_for_testing_only(&er),
        )
        .unwrap();
        let hs = match outcome {
            TrialOutcome::PairingCandidate(hs) if pairing => hs,
            TrialOutcome::PlainIk(hs) if !pairing => hs,
            _ => panic!("{}: wrong trial outcome", case["id"]),
        };
        assert_eq!(
            hs.initiator_static,
            public(&case["initiator_static"]["public"])
        );
        let mut completed = hs.finish().unwrap();
        assert_eq!(hex::encode(completed.message2), case["message2"]);
        assert_eq!(completed.handshake_hash, key(&case["handshake_hash"]));
        assert_eq!(
            initiator
                .read_message(&completed.message2, &mut [])
                .unwrap(),
            0
        );
        assert_eq!(initiator.get_handshake_hash(), completed.handshake_hash);
        if pairing {
            let words = confirmation_words(&completed.handshake_hash);
            assert_eq!(json!(words), case["confirmation"]["words"]);
            assert_eq!(
                words,
                confirmation_words(&initiator.get_handshake_hash().try_into().unwrap())
            );
        }
        // Check the pinned split keys against actual transport AEAD keys in both
        // directions, not merely two peers sharing the same implementation.
        let mut sender = initiator.into_transport_mode().unwrap();
        let mut ciphertext = [0; 32];
        let mut expected = [0; 32];
        for (transport, direction) in [
            (&mut sender, "initiator_to_responder"),
            (&mut completed.transport, "responder_to_initiator"),
        ] {
            let n = transport
                .write_message(b"split key", &mut ciphertext)
                .unwrap();
            let mut cipher = DefaultResolver
                .resolve_cipher(&snow::params::CipherChoice::ChaChaPoly)
                .unwrap();
            cipher.set(&key(&case["split"][direction]));
            let m = cipher.encrypt(0, &[], b"split key", &mut expected);
            assert_eq!(&ciphertext[..n], &expected[..m]);
        }
    }
}

#[test]
fn words_vectors_and_single_bit_hash_change() {
    let vectors = parse(WORDS);
    for case in vectors["positive_cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(std::iter::once(&vectors["hand_built_handshake_hash"]))
    {
        let hash = key(&case["handshake_hash"]);
        let digest = labeled_hash(WORDS_LABEL, &hash);
        assert_eq!(digest, key(&case["digest"]));
        assert_eq!(json!(word_indices(digest)), case["indices"]);
        assert_eq!(json!(confirmation_words(&hash)), case["words"]);
        let mut flipped = hash;
        flipped[0] ^= 1;
        assert_ne!(confirmation_words(&hash), confirmation_words(&flipped));
    }
    let extraction = &vectors["extraction_only"];
    let indices = word_indices(key(&extraction["digest"]));
    assert_eq!(json!(indices), extraction["indices"]);
    assert_eq!(json!(indices.map(|i| WORDLIST[i])), extraction["words"]);
    let a = u64::from_str_radix(
        vectors["positive_cases"][0]["first_44_bits_hex"]
            .as_str()
            .unwrap(),
        16,
    )
    .unwrap();
    let b = u64::from_str_radix(
        vectors["positive_cases"][1]["first_44_bits_hex"]
            .as_str()
            .unwrap(),
        16,
    )
    .unwrap();
    assert_eq!((a ^ b).count_ones(), 1);
    assert_ne!(
        confirmation_words(&key(&vectors["positive_cases"][0]["handshake_hash"])),
        confirmation_words(&key(&vectors["positive_cases"][1]["handshake_hash"]))
    );
}

#[test]
fn audit_hash_normalizes_without_retaining_words() {
    assert_eq!(
        typed_words_audit_hash(" \tJUNGLE   Office\nPen SECOND\r"),
        typed_words_audit_hash("jungle office pen second")
    );
    assert_ne!(
        typed_words_audit_hash("jungle office pen second"),
        typed_words_audit_hash("jungle office pen sponsor")
    );
    assert_ne!(
        typed_words_audit_hash("jungle office pen second"),
        labeled_hash(WORDS_LABEL, b"jungle office pen second")
    );
}

fn counted_builder<'a>(pairing: bool, counts: Counts) -> Builder<'a> {
    Builder::with_resolver(
        if pairing {
            PAIRING_PATTERN
        } else {
            PLAIN_PATTERN
        }
        .parse()
        .unwrap(),
        Box::new(CountingResolver(counts)),
    )
    .prologue(PROLOGUE)
    .unwrap()
}

fn expected_ops(operations: &Value) -> Vec<Op> {
    operations
        .as_array()
        .unwrap()
        .iter()
        .map(|value| {
            let op = value.as_str().unwrap().split('/').next_back().unwrap();
            match op {
                "DH:es" | "DH:ss" => Op::Dh,
                "HKDF2:e" | "HKDF2:es" | "HKDF2:ss" => Op::Hkdf(2),
                "HKDF3:psk" => Op::Hkdf(3),
                "AEAD_DECRYPT:s" => Op::Decrypt(48),
                "AEAD_DECRYPT:payload1" => Op::Decrypt(16),
                _ => panic!("unexpected reference operation {op}"),
            }
        })
        .collect()
}

#[test]
fn responder_vectors_pure_trials_and_per_path_operations() {
    let vectors = parse(RESPONDER);
    assert_eq!(key(&vectors["dummy_psk"]), DUMMY_PSK);
    for case in vectors["cases"].as_array().unwrap() {
        let state = &case["responder_state"];
        let sr = key(&state["static"]["private"]);
        let psk = key(&state["trial_psk"]);
        let message1 = bytes(&case["message1"]);
        // Exercise each primitive trial independently, including rejection of a
        // plain IK message by the pairing trial. Store/account outcomes are not modeled.
        for (pairing, field) in [(false, "plain_ik_trial"), (true, "pairing_trial")] {
            let counts = Counts::default();
            let mut b = counted_builder(pairing, counts.clone())
                .local_private_key(&sr)
                .unwrap();
            if pairing {
                b = b.psk(1, &psk).unwrap();
            }
            let state = crate::transport::provider::ProviderHandshake::from_test_state(
                b.build_responder().unwrap(),
            );
            let result = read_first(state, &message1).unwrap();
            assert_eq!(
                result.is_none(),
                !case[field]["error"].is_null(),
                "{}:{field}",
                case["id"]
            );
            assert_eq!(
                counts.primitives(),
                expected_ops(&case[field]["operations"]),
                "{}:{field}",
                case["id"]
            );
            if pairing {
                if let Some(hs) = result {
                    assert_eq!(
                        hs.initiator_static,
                        public(&case[field]["authenticated_static"])
                    );
                }
            }
        }
        let window = (state["window"]["status"] == "open").then_some(&psk);
        let outcome = trial_with(&message1, &sr, &[], window, builder).unwrap();
        let failure_expected = !case["pairing_trial"]["error"].is_null();
        if failure_expected || case["entry"] == "pairing_trial_only" {
            assert!(
                matches!(outcome, TrialOutcome::Refused),
                "{} must send no bytes",
                case["id"]
            );
        } else {
            assert!(
                matches!(outcome, TrialOutcome::PairingCandidate(_)),
                "{} must await account admission",
                case["id"]
            );
        }
    }
}

#[test]
fn equal_work_matches_reference_primitive_trace_without_response_bytes() {
    let vectors = parse(RESPONDER);
    let mut traces = vec![];
    let mut hash_counts = vec![];
    for case in vectors["equal_work"].as_array().unwrap() {
        let state = &case["responder_state"];
        let sr = key(&state["static"]["private"]);
        let psk = key(&state["trial_psk"]);
        let counts = Counts::default();
        let outcome = trial_with(
            &bytes(&case["message1"]),
            &sr,
            &[],
            (state["window"]["status"] == "open").then_some(&psk),
            |pair| counted_builder(pair, counts.clone()),
        )
        .unwrap();
        match outcome {
            TrialOutcome::PairingCandidate(hs) => {
                assert_eq!(case["id"], "window_open");
                assert_eq!(
                    hs.initiator_static,
                    public(&case["pairing_trial"]["authenticated_static"])
                );
                // A candidate holds no response bytes. Account admission belongs
                // to the caller, so this foreign-key candidate is dropped here.
                drop(hs);
            }
            TrialOutcome::Refused => assert_ne!(case["id"], "window_open"),
            TrialOutcome::PlainIk(_) => panic!("pairing message accepted as IK"),
        }
        let trace = counts.primitives();
        assert_eq!(trace, expected_ops(&case["ordered_primitive_operations"]));
        assert!(!trace.iter().any(|op| matches!(op, Op::Encrypt(_))));
        hash_counts.push(counts.all().iter().filter(|op| **op == Op::Hash).count());
        traces.push(trace);
    }
    assert_eq!(traces.len(), 3);
    assert!(traces.windows(2).all(|pair| pair[0] == pair[1]));
    // The vector trace counts DH, HKDF and AEAD, not transcript-only hashing.
    // Snow mixes ciphertext into the transcript only after a tag verifies: the
    // successful foreign-key candidate has one extra MixHash. That success is
    // already known to a dialer holding the secret; it reveals no window state
    // to wrong-secret dials, whose work equals the absent-window path exactly.
    assert_eq!(hash_counts[0], hash_counts[1] + 1);
    assert_eq!(hash_counts[1], hash_counts[2]);
}

#[test]
fn pairing_payload_tag_is_required_before_candidate() {
    let case = &parse(HANDSHAKES)["positive_cases"][0];
    let sr = key(&case["responder_static"]["private"]);
    let psk = key(&case["psk_derivation"]["psk"]);
    let valid = bytes(&case["message1"]);
    assert!(matches!(
        trial_with(&valid, &sr, &[], Some(&psk), builder).unwrap(),
        TrialOutcome::PairingCandidate(_)
    ));
    // Preserve the authenticated static-key field; corrupt only the empty
    // payload tag that authenticates the PSK at the end of message 1.
    let mut bad = valid.clone();
    bad[95] ^= 1;
    assert!(
        matches!(
            trial_with(&bad, &sr, &[], Some(&psk), builder).unwrap(),
            TrialOutcome::Refused
        ),
        "a pairing message without a verified PSK tag must be refused"
    );
}

#[test]
fn dummy_psk_success_and_unknown_plain_ik_are_refused() {
    let vectors = parse(HANDSHAKES);
    let case = &vectors["positive_cases"][0];
    let sr = key(&case["responder_static"]["private"]);
    let si = key(&case["initiator_static"]["private"]);
    let ei = key(&case["initiator_ephemeral"]["private"]);
    let remote = key(&case["responder_static"]["public"]);
    let mut initiator = fixed_initiator(&si, &ei, &remote, Some(&DUMMY_PSK));
    let mut message1 = [0; 96];
    initiator.write_message(&[], &mut message1).unwrap();
    assert!(matches!(
        trial_with(&message1, &sr, &[], Some(&DUMMY_PSK), builder).unwrap(),
        TrialOutcome::PairingCandidate(_)
    ));
    assert!(matches!(
        trial_with(&message1, &sr, &[], None, builder).unwrap(),
        TrialOutcome::Refused
    ));
    let plain = bytes(&vectors["plain_ik_control"]["message1"]);
    assert!(matches!(
        trial_with(&plain, &sr, &[], Some(&DUMMY_PSK), builder).unwrap(),
        TrialOutcome::Refused
    ));
    for len in [0, 95, 97] {
        assert!(matches!(
            trial_with(&vec![0; len], &sr, &[], None, builder).unwrap(),
            TrialOutcome::Refused
        ));
    }
}

#[test]
fn public_trial_with_device_keypair_stays_wire_free() {
    let local = crate::identity::DeviceKeypair::generate().unwrap();
    let phone = crate::identity::DeviceKeypair::generate().unwrap();
    let secret = [0x8f; 32];
    let psk = derive_psk(local.public(), &secret);
    let mut initiator = builder(true)
        .local_private_key(phone.private_bytes())
        .unwrap()
        .remote_public_key(local.public().as_bytes())
        .unwrap()
        .psk(1, &psk)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg1 = [0; 96];
    assert_eq!(initiator.write_message(&[], &mut msg1).unwrap(), 96);
    let TrialOutcome::PairingCandidate(hs) =
        responder_trial(&msg1, std::sync::Arc::new(local.clone()), &[], Some(&psk)).unwrap()
    else {
        panic!("expected candidate");
    };
    let completed = hs.finish().unwrap();
    initiator
        .read_message(&completed.message2, &mut [])
        .unwrap();
    assert_eq!(
        confirmation_words(&completed.handshake_hash),
        confirmation_words(&initiator.get_handshake_hash().try_into().unwrap())
    );
}

#[tokio::test]
async fn computer_result_frame_vectors_match_plaintext_and_records() {
    let frames: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/frames.json"
    ))
    .unwrap();
    let handshakes = parse(HANDSHAKES);
    for (id, build) in [
        ("granted", granted_frame as fn() -> Vec<u8>),
        ("declined", declined_frame),
        ("expired", expired_frame),
    ] {
        let case = frames["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap();
        let record = &case["records"][0];
        let handshake = handshakes["positive_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|hs| hs["id"] == case["handshake_id"])
            .unwrap();
        let sr = key(&handshake["responder_static"]["private"]);
        let er = key(&handshake["responder_ephemeral"]["private"]);
        let psk = key(&handshake["psk_derivation"]["psk"]);
        let TrialOutcome::PairingCandidate(candidate) = trial_with(
            &bytes(&handshake["message1"]),
            &sr,
            &[],
            Some(&psk),
            |pair| builder(pair).fixed_ephemeral_key_for_testing_only(&er),
        )
        .unwrap() else {
            panic!("expected verified candidate");
        };
        let mut completed = candidate.finish().unwrap();
        let plaintext = build();
        assert_eq!(plaintext, bytes(&record["plaintext_frame_hex"]), "{id}");
        let mut ciphertext = vec![0; plaintext.len() + 16];
        let n = completed
            .transport
            .write_message(&plaintext, &mut ciphertext)
            .unwrap();
        ciphertext.truncate(n);
        assert_eq!(ciphertext, bytes(&record["ciphertext_hex"]), "{id}");
        let mut cipher = DefaultResolver
            .resolve_cipher(&snow::params::CipherChoice::ChaChaPoly)
            .unwrap();
        cipher.set(&key(
            &handshake["split"][record["split_key"].as_str().unwrap()]
        ));
        let mut direct = vec![0; ciphertext.len()];
        cipher.encrypt(
            record["nonce"].as_u64().unwrap(),
            &[],
            &plaintext,
            &mut direct,
        );
        assert_eq!(direct, ciphertext, "{id}: pinned split key");
        let mut wire = Vec::new();
        crate::transport::write_outer_record(&mut wire, &ciphertext)
            .await
            .unwrap();
        assert_eq!(wire, bytes(&record["transport_record_hex"]), "{id}");
    }
}

/// Every recorded pairing session, read by the phone in one piece and byte by
/// byte.
#[test]
fn phone_reads_every_recorded_verdict_and_refuses_everything_else() {
    let frames: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/fed-pairing-v1/frames.json"
    ))
    .unwrap();
    let mut seen = 0;
    for case in frames["cases"].as_array().unwrap() {
        if case["session"] != "pairing" {
            continue;
        }
        seen += 1;
        let expected = match case["expected"]["phone_outcome"].as_str().unwrap() {
            "granted" => Ok(PairingVerdict::Granted),
            "declined" => Ok(PairingVerdict::Declined),
            "expired" => Ok(PairingVerdict::Expired),
            "protocol_violation" => Err(VerdictViolation),
            other => panic!("unknown outcome {other}"),
        };
        let frame = case["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["direction"] == "computer_to_phone")
            .map(|record| bytes(&record["plaintext_frame_hex"]))
            .unwrap();
        for chunk in [frame.len(), 1] {
            let mut reader = VerdictReader::default();
            let read = frame
                .chunks(chunk)
                .find_map(|chunk| reader.feed(chunk).transpose())
                .expect("a complete frame decides");
            assert_eq!(read, expected, "{} in chunks of {chunk}", case["id"]);
        }
    }
    assert_eq!(seen, 11);
}

#[test]
fn a_verdict_with_trailing_bytes_or_a_long_header_is_refused() {
    let mut two = granted_frame();
    two.extend(granted_frame());
    assert_eq!(VerdictReader::default().feed(&two), Err(VerdictViolation));
    assert_eq!(
        VerdictReader::default().feed(&1025u32.to_le_bytes()),
        Err(VerdictViolation)
    );
    for partial in 0..granted_frame().len() {
        assert_eq!(
            VerdictReader::default().feed(&granted_frame()[..partial]),
            Ok(None)
        );
    }
}

/// The phone's initiator against the computer's own responder.
#[tokio::test]
async fn qr_initiator_completes_only_with_the_secret_of_the_window() {
    use crate::{
        identity::DeviceKeypair,
        transport::{initiate_qr_pairing, read_handshake_record, TransportError},
    };
    let phone = std::sync::Arc::new(DeviceKeypair::generate().unwrap());
    let computer = std::sync::Arc::new(DeviceKeypair::generate().unwrap());
    let psk = derive_psk(computer.public(), &[5; 32]);
    for (secret, admitted) in [([5; 32], true), ([6; 32], false)] {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let responder = async {
            let msg1 = read_handshake_record::<96>(&mut server).await.unwrap();
            let candidate = pairing_trial(&msg1, computer.clone(), Some(&psk)).unwrap();
            let noise = match candidate {
                Some(handshake) => {
                    assert_eq!(handshake.initiator_static, phone.public());
                    let completed = handshake.finish().unwrap();
                    Some(completed.send_message2(&mut server).await.unwrap())
                }
                None => None,
            };
            drop(server);
            noise
        };
        let (initiated, responded) = tokio::join!(
            initiate_qr_pairing(&mut client, phone.clone(), computer.public(), &secret),
            responder,
        );
        assert_eq!(responded.is_some(), admitted);
        if admitted {
            let (phone, computer) = (initiated.unwrap(), responded.unwrap());
            assert_eq!(
                confirmation_words(&phone.handshake_hash()),
                confirmation_words(&computer.handshake_hash())
            );
        } else {
            assert!(matches!(initiated, Err(TransportError::Io(_))));
        }
    }
}

/// The crate ships its own copy of the word list so it builds from crates.io;
/// it must stay identical to the published test vectors.
#[test]
fn packaged_word_list_matches_the_published_vectors() {
    assert_eq!(
        WORDLIST_BYTES,
        include_str!("../../../../test-vectors/fed-pairing-v1/bip39-english.txt")
    );
}
