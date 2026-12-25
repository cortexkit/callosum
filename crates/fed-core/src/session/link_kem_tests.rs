use std::path::PathBuf;

use serde_json::json;

use super::*;
use crate::{
    frame::{encode_frame, parse_header, FedHeader, HelloAnnouncement},
    identity::DeviceKeypair,
    session::{call_header, encode_hello, hello_exchange::hello_frame, HelloParams},
    transport::{FixedHandshake, NoiseSession, NOISE_PATTERN, PROLOGUE},
};

/// Set this to a folder to write the samples there instead of comparing them.
const VECTOR_OUTPUT: &str = "LINK_KEM_VECTOR_OUTPUT";

/// The parts of the samples that can't be made again: a key pair and what one
/// encapsulation returned.
struct Recorded {
    private_key: Vec<u8>,
    encapsulation_key: Vec<u8>,
    ciphertext: Vec<u8>,
    shared_secret: Vec<u8>,
}

impl Recorded {
    fn fresh() -> Self {
        let private_key = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let encapsulation_key = private_key.encapsulation_key().unwrap();
        let (ciphertext, shared_secret) = encapsulation_key.encapsulate().unwrap();
        Self {
            private_key: private_key.key_bytes().unwrap().as_ref().to_vec(),
            encapsulation_key: encapsulation_key.key_bytes().unwrap().as_ref().to_vec(),
            ciphertext: ciphertext.as_ref().to_vec(),
            shared_secret: shared_secret.as_ref().to_vec(),
        }
    }

    fn read(sample: &Value) -> Self {
        let bytes =
            |path: &str| hex::decode(sample.pointer(path).unwrap().as_str().unwrap()).unwrap();
        Self {
            private_key: bytes("/acceptor_ml_kem/private_key_expanded_hex"),
            encapsulation_key: bytes("/acceptor_ml_kem/ek_hex"),
            ciphertext: bytes("/dialer_ml_kem/ct_hex"),
            shared_secret: bytes("/dialer_ml_kem/ss_hex"),
        }
    }
}

fn keypair(private: u8) -> DeviceKeypair {
    let mut bytes = vec![1];
    bytes.extend_from_slice(&[private; 32]);
    bytes.extend_from_slice(&[private; 32]);
    DeviceKeypair::from_secret_bytes(&bytes).unwrap()
}

fn sample_hello(name: &str, incarnation: &str) -> Vec<u8> {
    encode_hello(
        &HelloParams {
            max_body_bytes: 16_777_216,
            max_in_flight: 64,
            max_subscriptions: 16,
            keepalive_interval_ms: 15_000,
            incarnation: incarnation.into(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.into(),
            features: vec!["mgmt-v1".into(), "effects-v1".into()],
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        },
        &HelloAnnouncement::default(),
    )
}

const DIALER_INCARNATION: &str = "00000000-0000-4000-8000-00000000000d";
const ACCEPTOR_INCARNATION: &str = "00000000-0000-4000-8000-00000000000a";

/// Encrypts one side's plaintexts and notes each Noise message as the samples
/// show it.
struct Side<'a> {
    noise: &'a mut NoiseSession,
    direction: &'static str,
    next_nonce: u64,
    key: String,
}

impl Side<'_> {
    fn message(&mut self, carries: &str, plaintext: &[u8]) -> (Value, Vec<u8>) {
        let mut record = Vec::new();
        self.noise
            .encrypt_outer_record_into(plaintext, &mut record)
            .unwrap();
        let shown = json!({
            "direction": self.direction,
            "carries": carries,
            "key": self.key,
            "nonce": self.next_nonce,
            "plaintext_hex": hex::encode(plaintext),
            "record_hex": hex::encode(&record),
        });
        self.next_nonce += 1;
        (shown, record[4..].to_vec())
    }
}

fn exchange_sample(recorded: &Recorded) -> Value {
    let (dialer, acceptor) = (keypair(0x11), keypair(0x22));
    let (dialer_ephemeral, acceptor_ephemeral) = ([0x33; 32], [0x44; 32]);
    let acceptor_random: [u8; 32] = std::array::from_fn(|i| 0xa0 + i as u8);
    let dialer_random: [u8; 32] = std::array::from_fn(|i| 0xd0 ^ i as u8);
    let handshake =
        || FixedHandshake::run(&dialer, &dialer_ephemeral, &acceptor, &acceptor_ephemeral);
    let h = handshake().dialer.handshake_hash();
    assert_eq!(h, handshake().acceptor.handshake_hash());

    // The accepting side, as production runs it, from its private key.
    let offer = Offer {
        private_key: DecapsulationKey::new(&ML_KEM_768, &recorded.private_key).unwrap(),
        encapsulation_key: recorded.encapsulation_key.clone(),
        random: Zeroizing::new(acceptor_random),
    };
    let acceptor_header = sample_hello("sample acceptor", ACCEPTOR_INCARNATION);
    let acceptor_hello = hello_frame(&acceptor_header, Some(&offer.member())).unwrap();

    // The dialing side, with the recorded result of encapsulating.
    let (answer, dialed) = answer_from(&Inputs {
        handshake_hash: &h,
        shared_secret: &recorded.shared_secret,
        acceptor_random: &acceptor_random,
        dialer_random: &dialer_random,
        encapsulation_key: &recorded.encapsulation_key,
        ciphertext: &recorded.ciphertext,
    });
    let dialer_header = sample_hello("sample dialer", DIALER_INCARNATION);
    let dialer_hello = hello_frame(&dialer_header, Some(&answer)).unwrap();

    // What the accepting side gets from the dialer's hello alone.
    let header_of = |frame: &[u8]| {
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        String::from_utf8(frame[4..4 + len].to_vec()).unwrap()
    };
    let Ok(FedHeader::Hello(received)) = parse_header(header_of(&dialer_hello).as_bytes()) else {
        panic!("the sample hello parses");
    };
    let accepted = offer.schedule(&received.link_kem.unwrap(), &h).unwrap();
    assert_eq!(accepted.prk, dialed.prk);
    assert_eq!(accepted.transcript, dialed.transcript);
    assert_eq!(
        accepted.keys.dialer_to_acceptor,
        dialed.keys.dialer_to_acceptor
    );
    assert_eq!(
        accepted.keys.acceptor_to_dialer,
        dialed.keys.acceptor_to_dialer
    );

    let calls = [
        encode_frame(
            &call_header(
                DIALER_INCARNATION,
                1,
                "sample",
                None,
                Some(false),
                None,
                30_000,
            ),
            br#"{"name":"echo","arguments":{"text":"from the dialer"}}"#,
        )
        .unwrap(),
        encode_frame(
            &call_header(
                ACCEPTOR_INCARNATION,
                1,
                "sample",
                None,
                Some(false),
                None,
                30_000,
            ),
            br#"{"name":"echo","arguments":{"text":"from the acceptor"}}"#,
        )
        .unwrap(),
    ];
    let transport = |cuts: usize| {
        let FixedHandshake {
            dialer: mut dialing,
            acceptor: mut accepting,
            ..
        } = handshake();
        let FixedHandshake {
            dialer: mut read_by_dialer,
            acceptor: mut read_by_acceptor,
            ..
        } = handshake();
        let mut messages = Vec::new();
        let mut from_acceptor = Side {
            noise: &mut accepting,
            direction: "acceptor to dialer",
            next_nonce: 0,
            key: "noise".into(),
        };
        let mut from_dialer = Side {
            noise: &mut dialing,
            direction: "dialer to acceptor",
            next_nonce: 0,
            key: "noise".into(),
        };
        for (side, reader, hello) in [
            (&mut from_acceptor, &mut read_by_dialer, &acceptor_hello),
            (&mut from_dialer, &mut read_by_acceptor, &dialer_hello),
        ] {
            for cut in hello.chunks(hello.len().div_ceil(cuts)) {
                let (shown, ciphertext) = side.message("hello", cut);
                assert_eq!(reader.decrypt_message(&ciphertext).unwrap(), cut);
                messages.push(shown);
            }
        }
        for noise in [
            &mut *from_acceptor.noise,
            &mut *from_dialer.noise,
            &mut read_by_dialer,
            &mut read_by_acceptor,
        ] {
            noise.use_link_keys(&dialed.keys);
        }
        from_acceptor.key = "K_AD".into();
        from_dialer.key = "K_DA".into();
        for (side, reader, call) in [
            (&mut from_dialer, &mut read_by_acceptor, &calls[0]),
            (&mut from_acceptor, &mut read_by_dialer, &calls[1]),
        ] {
            let (shown, ciphertext) = side.message("call", call);
            assert_eq!(&reader.decrypt_message(&ciphertext).unwrap(), call);
            messages.push(shown);
        }
        messages
    };

    let private = |byte: u8| hex::encode([byte; 32]);
    let messages = handshake();
    json!({
        "test_values_only": true,
        "version": "link-kem-v1",
        "noise_handshake": {
            "pattern": NOISE_PATTERN,
            "prologue": String::from_utf8(PROLOGUE.to_vec()).unwrap(),
            "dialer_static_private_hex": private(0x11),
            "dialer_static_public_hex": dialer.public().to_hex(),
            "dialer_ephemeral_private_hex": hex::encode(dialer_ephemeral),
            "acceptor_static_private_hex": private(0x22),
            "acceptor_static_public_hex": acceptor.public().to_hex(),
            "acceptor_ephemeral_private_hex": hex::encode(acceptor_ephemeral),
            "message_1_hex": hex::encode(&messages.message1),
            "message_2_hex": hex::encode(&messages.message2),
            "h_hex": hex::encode(h),
        },
        "acceptor_ml_kem": {
            "private_key_expanded_hex": hex::encode(&recorded.private_key),
            "ek_hex": hex::encode(&recorded.encapsulation_key),
            "r_A_hex": hex::encode(acceptor_random),
        },
        "dialer_ml_kem": {
            "ct_hex": hex::encode(&recorded.ciphertext),
            "ss_hex": hex::encode(&recorded.shared_secret),
            "r_D_hex": hex::encode(dialer_random),
        },
        "keys": {
            "PRK_hex": hex::encode(*dialed.prk),
            "t_hex": hex::encode(dialed.transcript),
            "label_K_DA": String::from_utf8(DIALER_TO_ACCEPTOR.to_vec()).unwrap(),
            "label_K_AD": String::from_utf8(ACCEPTOR_TO_DIALER.to_vec()).unwrap(),
            "K_DA_hex": hex::encode(*dialed.keys.dialer_to_acceptor),
            "K_AD_hex": hex::encode(*dialed.keys.acceptor_to_dialer),
        },
        "acceptor_hello": header_of(&acceptor_hello),
        "dialer_hello": header_of(&dialer_hello),
        "one_noise_message_for_each_hello": transport(1),
        "each_hello_in_three_noise_messages": transport(3),
    })
}

/// Shapes of `link_kem` and what a receiver does with them, checked by the
/// production readers of both roles.
fn member_sample(recorded: &Recorded) -> Value {
    let public = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let ek = public(&recorded.encapsulation_key);
    let ct = public(&recorded.ciphertext);
    let r = public(&[0xa0; 32]);
    // The last character of each text has two unused bits; one of them is set.
    let uncanonical = |text: &str| {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let at = alphabet.find(text.chars().last().unwrap()).unwrap() + 1;
        format!("{}{}", &text[..text.len() - 1], &alphabet[at..=at])
    };
    let mut key_not_reduced = recorded.encapsulation_key.clone();
    key_not_reduced[..3].fill(0xff);
    let mut cases = Vec::new();
    for (from, name, value, len) in [("acceptor", "ek", &ek, 1184), ("dialer", "ct", &ct, 1088)] {
        let other = if name == "ek" { "ct" } else { "ek" };
        let short = public(&vec![7; len - 1]);
        let long = public(&vec![7; len + 1]);
        let shapes = [
            ("well formed", json!({name: value, "r": r})),
            (
                "a member nobody knows is ignored",
                json!({name: value, "r": r, "later": {"n": 1}}),
            ),
            ("null", json!(null)),
            ("a string", json!(value)),
            ("an array", json!([value, r])),
            ("no members", json!({})),
            ("no public value", json!({"r": r})),
            ("no random value", json!({name: value})),
            ("public value is null", json!({name: null, "r": r})),
            ("random value is a number", json!({name: value, "r": 1})),
            ("public value one byte short", json!({name: short, "r": r})),
            ("public value one byte long", json!({name: long, "r": r})),
            (
                "random value one byte short",
                json!({name: value, "r": public(&[7; 31])}),
            ),
            (
                "random value one byte long",
                json!({name: value, "r": public(&[7; 33])}),
            ),
            ("padded", json!({name: value, "r": format!("{r}=")})),
            (
                "public value not canonical",
                json!({name: uncanonical(value), "r": r}),
            ),
            (
                "random value not canonical",
                json!({name: value, "r": uncanonical(&r)}),
            ),
            (
                "base64 with the other alphabet",
                json!({name: value, "r": format!("+/{}", &r[2..])}),
            ),
            ("what the other role sends", json!({other: value, "r": r})),
            ("both roles' values", json!({"ek": ek, "ct": ct, "r": r})),
        ];
        for (case, member) in shapes {
            cases.push((from, case, member));
        }
    }
    cases.push((
        "acceptor",
        "right length but not a key: a coefficient is not reduced",
        json!({"ek": public(&key_not_reduced), "r": r}),
    ));
    let cases: Vec<Value> = cases
        .into_iter()
        .map(|(from, case, member)| {
            let mut hello: Value =
                serde_json::from_slice(&sample_hello("sample", DIALER_INCARNATION)).unwrap();
            hello["link_kem"] = member.clone();
            let Ok(FedHeader::Hello(hello)) = parse_header(&serde_json::to_vec(&hello).unwrap())
            else {
                panic!("{case}: only the member is wrong, so the hello parses");
            };
            let received = hello.link_kem.unwrap();
            let result = if from == "acceptor" {
                answer(&received, &[9; 32]).map(drop)
            } else {
                let offer = Offer {
                    private_key: DecapsulationKey::new(&ML_KEM_768, &recorded.private_key).unwrap(),
                    encapsulation_key: recorded.encapsulation_key.clone(),
                    random: Zeroizing::new([0xa0; 32]),
                };
                offer.accept(&received, &[9; 32]).map(drop)
            };
            let verdict = match result {
                Ok(()) => "accepted",
                Err(LinkKemError::Malformed) if from == "acceptor" => {
                    "bye fed_limits_unsupported instead of the hello"
                }
                Err(LinkKemError::Malformed) => "closes without a bye",
                Err(LinkKemError::Unavailable) => panic!("{case}: {from}"),
            };
            json!({"from": from, "case": case, "link_kem": member, "receiver": verdict})
        })
        .collect();
    json!({"test_values_only": true, "version": "link-kem-v1", "cases": cases})
}

#[test]
fn link_kem_v1_vectors() {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/link-kem-v1");
    let output = std::env::var_os(VECTOR_OUTPUT).map(PathBuf::from);
    let recorded = match &output {
        Some(_) => Recorded::fresh(),
        None => Recorded::read(
            &serde_json::from_slice(&std::fs::read(folder.join("exchange.json")).unwrap()).unwrap(),
        ),
    };
    for (name, sample) in [
        ("exchange.json", exchange_sample(&recorded)),
        ("members.json", member_sample(&recorded)),
    ] {
        let mut text = serde_json::to_string_pretty(&sample).unwrap();
        text.push('\n');
        match &output {
            Some(output) => {
                std::fs::create_dir_all(output).unwrap();
                std::fs::write(output.join(name), text).unwrap();
            }
            None => assert_eq!(
                std::fs::read_to_string(folder.join(name)).unwrap(),
                text,
                "{name} differs from production code; a change needs a new version of the \
                 folder, which {VECTOR_OUTPUT}=<dir> writes"
            ),
        }
    }
}

/// RFC 5869's rules by another library, so that the samples don't only agree
/// with the code that made them.
#[test]
fn the_derivation_is_hkdf_sha256() {
    struct Bytes(usize);
    impl aws_lc_rs::hkdf::KeyType for Bytes {
        fn len(&self) -> usize {
            self.0
        }
    }
    let (h, ss, r_a, r_d) = ([1; 32], [2; 32], [3; 32], [4; 32]);
    let (ek, ct) = (vec![5; ENCAPSULATION_KEY_LEN], vec![6; CIPHERTEXT_LEN]);
    let schedule = derive(&Inputs {
        handshake_hash: &h,
        shared_secret: &ss,
        acceptor_random: &r_a,
        dialer_random: &r_d,
        encapsulation_key: &ek,
        ciphertext: &ct,
    });
    let secret = [&ss[..], &r_a, &r_d].concat();
    let prk = aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, &h).extract(&secret);
    let t = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[ek.as_slice(), &ct].concat());
    for (label, key) in [
        (
            &b"ck-link-pq-v1 dialer to acceptor"[..],
            &schedule.keys.dialer_to_acceptor,
        ),
        (
            b"ck-link-pq-v1 acceptor to dialer",
            &schedule.keys.acceptor_to_dialer,
        ),
    ] {
        let mut expected = [0; 32];
        prk.expand(&[label, t.as_ref()], Bytes(32))
            .unwrap()
            .fill(&mut expected)
            .unwrap();
        assert_eq!(**key, expected);
    }
}
