use super::*;
use crate::{
    Account, ApproverClass, ApprovingDevice, Membership, PairedComputer, Platform, Proof,
    Recipient, Statement, StatementEntry,
};
use serde_json::{json, Value};

const REQUEST: &str = "01J00000000000000000000001";
const OTHER_REQUEST: &str = "01J00000000000000000000002";
const ACCOUNT: &str = "01J00000000000000000000003";
const ENROLLMENT: &str = "01J00000000000000000000004";
const FINDER: &str = "4711";

struct Fixed {
    draws: Vec<u8>,
    at: usize,
}
impl Fixed {
    fn new(draws: Vec<u8>) -> Self {
        Self { draws, at: 0 }
    }
}
impl RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.draws[self.at..self.at + out.len()]);
        self.at += out.len();
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}
impl CryptoRng for Fixed {}

fn new_rng(seed: u8) -> Fixed {
    let mut draws = (83_025_519_u32 + u32::from(seed)).to_le_bytes().to_vec();
    for mut bytes in [
        [0x90 + seed; 32],
        [0xb0 + seed; 32],
        [3 + seed; 32],
        [6 + seed; 32],
    ] {
        bytes[31] &= 0x0f;
        draws.extend(bytes);
    }
    Fixed::new(draws)
}

fn peer_rng(seed: u8) -> Fixed {
    Fixed::new(vec![9 + seed; 32])
}

fn about(member: bool) -> AboutNewComputer {
    AboutNewComputer {
        device_key: "11".repeat(32),
        ed25519: "22".repeat(32),
        machine_id: "33".repeat(16),
        machine_key: "44".repeat(32),
        name: if member {
            "Test Mac \"Café\""
        } else {
            "Test Mac"
        }
        .into(),
        platform: Platform::Macos,
        member: member.then(|| Membership {
            account: ACCOUNT.into(),
            enrollment_id: ENROLLMENT.into(),
        }),
    }
}

fn approval(case: usize) -> Approval {
    let computer = case == 4;
    let proof = match case {
        0 => Some(Proof::AppAttest {
            key_id: b64(&[0x5d; 32]),
            attestation: b64(b"synthetic-app-attestation"),
        }),
        1 => Some(Proof::AndroidKeyAttestation {
            chain: vec![b64(b"synthetic-leaf"), b64(b"synthetic-root")],
        }),
        _ => None,
    };
    Approval {
        approval_id: "12".repeat(16),
        account: Account {
            id: ACCOUNT.into(),
            key_id: "account-key-1".into(),
            public_key: "55".repeat(32),
        },
        approver: ApprovingDevice {
            device_key: "66".repeat(32),
            ed25519: "77".repeat(32),
            name: "Test Approver".into(),
            class: if computer {
                ApproverClass::Computer
            } else {
                ApproverClass::Phone
            },
            machine_id: computer.then(|| "78".repeat(16)),
        },
        computers: vec![
            PairedComputer {
                device_key: "88".repeat(32),
                machine_id: "89".repeat(16),
                name: "mac-studio".into(),
            },
            PairedComputer {
                device_key: "99".repeat(32),
                machine_id: "90".repeat(16),
                name: "Test Linux".into(),
            },
        ],
        replaces: (case == 1).then(|| "a0".repeat(32)),
        effective_after_ms: if case == 1 { 0 } else { 600_000 },
        proof,
    }
}

fn recipient(n: usize) -> Recipient {
    Recipient {
        device_key: ["88", "99"][n].repeat(32),
        pairing_id: format!("pair:synthetic-{n}"),
    }
}

fn enter(code: &Code, kind: CodeKind) -> Entered {
    match kind {
        CodeKind::Digits => Entered::typed(code.typed.as_str()).unwrap(),
        CodeKind::Qr => Entered::scanned(code.scan.as_str()).unwrap(),
    }
}

fn open_case(seed: u8, request: &str, kind: CodeKind) -> (NewComputer, Approver, Vec<u8>, Vec<u8>) {
    let (n, m0) = NewComputer::start_with_rng(request, &mut new_rng(seed)).unwrap();
    let entered = enter(&n.code(FINDER).unwrap(), kind);
    let (p, m1) = Approver::begin_with_rng(entered, request, &m0, &mut peer_rng(seed)).unwrap();
    (n, p, m0, m1)
}

fn plaintext_trace(exchange: &Exchange, name: &[u8], sealed: &str) -> Value {
    json!({"key_hex":hex::encode(*exchange.key(name)),
        "transcript_hash_hex":hex::encode(exchange.transcript.clone().finalize()),
        "plaintext":std::str::from_utf8(&exchange.open(name, sealed).unwrap()).unwrap()})
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn ceremony(case: usize) -> (Value, Option<StoredApproval>) {
    let seed = case as u8;
    let request = REQUEST;
    let kind = if case == 1 {
        CodeKind::Qr
    } else {
        CodeKind::Digits
    };
    let (n, p, m0, m1) = open_case(seed, request, kind);
    let screen = n.code(FINDER).unwrap();
    let entered = enter(&screen, kind);
    let m1_wire: M1 = parse(&m1, SHORT).unwrap();
    let m0_wire: M0 = parse(&m0, SHORT).unwrap();
    assert_eq!(run_of(&m0).unwrap(), p.run);
    let own = match kind {
        CodeKind::Digits => &n.digits_share,
        CodeKind::Qr => &n.qr_share,
    };
    let n_isk = own
        .initiator(&n.sid, &fixed(&m1_wire.share).unwrap())
        .unwrap();
    assert_eq!(*n_isk, *p.exchange.isk);
    let id = [
        "typed-app-attest",
        "scanned-android-member",
        "declined",
        "not-stored",
        "computer-approver",
    ][case];
    let mut row = json!({
        "id":id,
        "kind":kind,"request":request,"finder":FINDER,"run_hex":hex::encode(p.run),"m0":text(&m0),"m1":text(&m1),
        "typed":screen.typed.as_str(),"scan":screen.scan.as_str(),
        "new":{"digits_secret":text(&n.digits[..]),"qr_secret_hex":hex::encode(*n.qr),
            "digits_scalar_le_hex":hex::encode(n.digits_share.scalar_bytes()),"qr_scalar_le_hex":hex::encode(n.qr_share.scalar_bytes()),
            "sid_hex":hex::encode(n.sid),"isk_hex":hex::encode(*n_isk),"mac_key_hex":hex::encode(*cpace::mac_key(&n.sid,&n_isk[..]))},
        "approver":{"prs_hex":hex::encode(entered.secret.bytes()),"scalar_le_hex":hex::encode(peer_rng(seed).draws),
            "sid_hex":hex::encode(p.exchange.sid),"isk_hex":hex::encode(*p.exchange.isk),"mac_key_hex":hex::encode(*cpace::mac_key(&p.exchange.sid,&p.exchange.isk[..]))},
        "ya":if kind == CodeKind::Digits { m0_wire.digits } else { m0_wire.qr },"yb":m1_wire.share,"tb":m1_wire.tag,
    });
    let info = about(case == 1);
    let (n, m2) = n.answer(&m1, &info).unwrap();
    let m2_wire: M2 = parse(&m2, SHORT).unwrap();
    row["m2"] = json!(text(&m2));
    row["m2_sealing"] = plaintext_trace(&p.exchange, b"m2", &m2_wire.sealed);
    row["ta"] = json!(m2_wire.tag);
    let (p, shown) = p.read(&m2).unwrap();
    assert_eq!(shown, info);

    let challenge = p.proof_challenge();
    row["proof_challenge_hex"] = json!(hex::encode(challenge));
    row["app_attest_client_data_hash_hex"] = json!(hex::encode(Sha256::digest(challenge)));
    let (p, m3) = if case == 2 {
        (None, p.decline())
    } else {
        let (p, m3) = p.approve(&approval(case)).unwrap();
        (Some(p), m3)
    };
    row["m3"] = json!(text(&m3));
    row["m3_sealing"] = plaintext_trace(
        &n.exchange,
        b"m3",
        &parse::<Envelope>(&m3, DECISION_LIMIT).unwrap().sealed,
    );
    let decision = n.read(&m3).unwrap();
    if let Some(p) = p {
        let Decided::Add(approved, n) = decision else {
            panic!("expected approval")
        };
        assert_eq!(approved, approval(case));
        assert_eq!(n.proof_challenge(), challenge);
        let m4 = if case == 3 {
            n.not_stored(NotStoredReason::Storage)
        } else {
            n.stored()
        };
        row["m4"] = json!(text(&m4));
        row["m4_sealing"] = plaintext_trace(
            &p.exchange,
            b"m4",
            &parse::<Envelope>(&m4, SHORT).unwrap().sealed,
        );
        match p.read(&m4).unwrap() {
            Receipt::Stored(stored) if case != 3 => (row, Some(stored)),
            Receipt::NotStored(NotStoredReason::Storage) if case == 3 => (row, None),
            other => panic!("unexpected receipt: {other:?}"),
        }
    } else {
        assert!(matches!(decision, Decided::No));
        (row, None)
    }
}

fn at_two(seed: u8, request: &str) -> (AwaitDecision, Approver, Vec<u8>) {
    at_two_about(seed, request, &about(false))
}

fn at_two_about(
    seed: u8,
    request: &str,
    about: &AboutNewComputer,
) -> (AwaitDecision, Approver, Vec<u8>) {
    let (n, p, _, m1) = open_case(seed, request, CodeKind::Digits);
    let (n, m2) = n.answer(&m1, about).unwrap();
    (n, p, m2)
}

fn at_three(seed: u8, request: &str) -> (AwaitDecision, AwaitReceipt, Vec<u8>) {
    let (n, p, m2) = at_two(seed, request);
    let (p, _) = p.read(&m2).unwrap();
    let (p, m3) = p.approve(&approval(0)).unwrap();
    (n, p, m3)
}

fn at_four(seed: u8, request: &str) -> (AwaitReceipt, Vec<u8>) {
    let (n, p, m3) = at_three(seed, request);
    let Decided::Add(_, n) = n.read(&m3).unwrap() else {
        panic!("expected approval")
    };
    (p, n.stored())
}

fn replace_member(bytes: &[u8], key: &str, value: Value) -> Vec<u8> {
    let mut object: Value = serde_json::from_slice(bytes).unwrap();
    object[key] = value;
    encode(&object)
}

fn flip_member_byte(bytes: &[u8], field: &str) -> Vec<u8> {
    let needle = format!("\"{field}\":\"");
    let index = text(bytes).find(&needle).unwrap() + needle.len();
    let mut bytes = bytes.to_vec();
    bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
    bytes
}

fn code_cases() -> Vec<Value> {
    let (n, _) = NewComputer::start_with_rng(REQUEST, &mut new_rng(0)).unwrap();
    let screen = n.code(FINDER).unwrap();
    let mut cases = Vec::new();
    for (input, valid) in [
        ("4711 8302 5519", true),
        ("  4711 -8302-55 19-", true),
        ("471183025519", true),
        ("4711-8302-551", false),
        ("4711-8302-55190", false),
        ("4711\t8302 5519", false),
        ("４711 8302 5519", false),
        ("٤711 8302 5519", false),
    ] {
        let result = Entered::typed(input);
        if valid {
            let entered = result.unwrap();
            assert_eq!(entered.finder(), FINDER);
            assert_eq!(entered.secret.bytes(), b"83025519");
        } else {
            assert_eq!(result.err(), Some(Error::NotAllowed));
        }
        cases.push(json!({"kind":"typed","input":input,"accepted":valid}));
    }
    let exact = screen.scan.as_str();
    for (input, valid) in [
        (exact.to_owned(), true),
        (exact.replacen("https", "http", 1), false),
        (
            exact.replacen("cortexkit.io", "cortexkit.io.example", 1),
            false,
        ),
        (exact.replacen("/add#", "/add?#", 1), false),
        (exact.replacen("#4711.", "#4711%2E", 1), false),
        (exact.replacen("#4711.", "#47111.", 1), false),
        (format!("{exact}="), false),
        (format!("{exact}/"), false),
        (exact[..exact.len() - 1].to_owned(), false),
    ] {
        let result = Entered::scanned(&input);
        if valid {
            let entered = result.unwrap();
            assert_eq!(entered.finder(), FINDER);
            assert_eq!(entered.secret.bytes(), &n.qr[..]);
        } else {
            assert_eq!(result.err(), Some(Error::NotAllowed));
        }
        cases.push(json!({"kind":"scanned","input":input,"accepted":valid}));
    }
    cases
}

fn outer_refusal(stage: usize, input: &[u8]) -> Result<(), Error> {
    match stage {
        0 => {
            let (n, _) = NewComputer::start_with_rng(REQUEST, &mut new_rng(0)).unwrap();
            let code = n.code(FINDER).unwrap();
            Approver::begin_with_rng(
                enter(&code, CodeKind::Digits),
                REQUEST,
                input,
                &mut peer_rng(0),
            )
            .map(|_| ())
        }
        1 => open_case(0, REQUEST, CodeKind::Digits)
            .0
            .answer(input, &about(false))
            .map(|_| ()),
        2 => at_two(0, REQUEST).1.read(input).map(|_| ()),
        3 => at_three(0, REQUEST).0.read(input).map(|_| ()),
        4 => at_four(0, REQUEST).0.read(input).map(|_| ()),
        _ => unreachable!(),
    }
}

fn message_refusals() -> Vec<Value> {
    let (n, p, m0, m1) = open_case(0, REQUEST, CodeKind::Digits);
    let (n, m2) = n.answer(&m1, &about(false)).unwrap();
    let (p, _) = p.read(&m2).unwrap();
    let (p, m3) = p.approve(&approval(0)).unwrap();
    let Decided::Add(_, n) = n.read(&m3).unwrap() else {
        panic!("expected approval")
    };
    let m4 = n.stored();
    assert!(matches!(p.read(&m4).unwrap(), Receipt::Stored(_)));
    let messages = [&m0, &m1, &m2, &m3, &m4];
    let mut cases = Vec::new();
    let mut refusal = |label: &str, stage: usize, input: Vec<u8>, error: Error| {
        assert_eq!(
            outer_refusal(stage, &input),
            Err(error),
            "{label} at m{stage}"
        );
        cases.push(json!({"id":label,"stage":format!("m{stage}"),"input":text(&input),"error":format!("{error:?}")}));
    };

    for (stage, original) in messages.into_iter().enumerate() {
        assert_eq!(
            outer_refusal(stage, original),
            Ok(()),
            "control at m{stage}"
        );
        let duplicate = match stage {
            0 | 1 => "\"v\":1",
            2 => "\"tag\":\"extra\"",
            _ => "\"sealed\":\"extra\"",
        };
        let root = text(original).strip_suffix('}').unwrap();
        refusal(
            "unknown-member",
            stage,
            format!("{root},\"unknown\":0}}").into_bytes(),
            Error::Malformed,
        );
        refusal(
            "doubled-member",
            stage,
            format!("{root},{duplicate}}}").into_bytes(),
            Error::Malformed,
        );
        let mut too_long = original.to_vec();
        let limit = if stage == 3 { DECISION_LIMIT } else { SHORT };
        too_long.resize(limit + 1, b' ');
        refusal("too-long", stage, too_long, Error::Malformed);
        if stage == 0 || stage == 1 {
            refusal(
                "other-version",
                stage,
                replace_member(original, "v", json!(2)),
                Error::Version,
            );
        }
        if stage != 0 {
            refusal(
                "one-byte-changed",
                stage,
                flip_member_byte(original, if stage <= 2 { "tag" } else { "sealed" }),
                if stage <= 2 {
                    Error::WrongCode
                } else {
                    Error::Malformed
                },
            );
        }
    }

    let zero = b64(&[0; 32]);
    let bad = b64(&[0xff; 32]);
    let a: M0 = parse(&m0, SHORT).unwrap();
    let b: M1 = parse(&m1, SHORT).unwrap();
    refusal(
        "equal-shares",
        0,
        replace_member(&m0, "qr", json!(&a.digits)),
        Error::NotAllowed,
    );
    for (stage, original, field, own) in [(0, &m0, "qr", &b.share), (1, &m1, "share", &a.qr)] {
        refusal(
            "neutral",
            stage,
            replace_member(original, field, json!(&zero)),
            Error::NotAllowed,
        );
        refusal(
            "invalid-encoding",
            stage,
            replace_member(original, field, json!(&bad)),
            Error::NotAllowed,
        );
        refusal(
            "own-share-returned",
            stage,
            replace_member(original, field, json!(own)),
            Error::NotAllowed,
        );
    }

    for (label, altered, request, digits) in [
        (
            "one-byte-changed",
            flip_member_byte(&m0, "run"),
            REQUEST,
            "4711 8302 5519",
        ),
        (
            "shares-exchanged",
            encode(&M0 {
                v: 1,
                run: a.run,
                digits: a.qr,
                qr: a.digits,
            }),
            REQUEST,
            "4711 8302 5519",
        ),
        ("wrong-request", m0.clone(), OTHER_REQUEST, "4711 8302 5519"),
        ("wrong-digits", m0.clone(), REQUEST, "4711 8302 5518"),
    ] {
        let (n, _) = NewComputer::start_with_rng(REQUEST, &mut new_rng(0)).unwrap();
        let (_, reply) = Approver::begin_with_rng(
            Entered::typed(digits).unwrap(),
            request,
            &altered,
            &mut peer_rng(0),
        )
        .unwrap();
        assert_eq!(
            n.answer(&reply, &about(false)).err(),
            Some(Error::WrongCode),
            "{label}"
        );
        cases.push(json!({"id":label,"stage":"m1","input":text(&reply),"approver_m0":text(&altered),"approver_request":request,"typed":digits,"error":"WrongCode"}));
    }
    cases
}

fn signed(text: &[u8], key: &p256::ecdsa::SigningKey) -> String {
    use p256::ecdsa::{signature::Signer, Signature};
    let sig: Signature = key.sign(text);
    let sig = sig.normalize_s().unwrap_or(sig);
    b64(sig.to_der().as_bytes())
}

fn statement_cases(
    joining: &StoredApproval,
    existing: &StoredApproval,
    computer: &StoredApproval,
) -> Value {
    use p256::ecdsa::{Signature, SigningKey};
    const ISSUE: u64 = 1_798_740_799_000;
    const EXPIRY: u64 = ISSUE + 604_800_000;
    let alice = SigningKey::from_slice(&[0x41; 32]).unwrap();
    let bob = SigningKey::from_slice(&[0x42; 32]).unwrap();
    let alice_key = alice.verifying_key().to_encoded_point(true);
    let bob_key = bob.verifying_key().to_encoded_point(false);
    let left = recipient(0);
    let right = recipient(1);
    let both = Statement::new(joining, vec![right.clone(), left.clone()], ISSUE, EXPIRY).unwrap();
    let first = Statement::new(joining, vec![left.clone()], ISSUE, EXPIRY).unwrap();
    let second = Statement::new(joining, vec![right.clone()], ISSUE, EXPIRY).unwrap();
    let replaced = Statement::new(existing, vec![left.clone()], ISSUE, EXPIRY).unwrap();
    assert_eq!(both.claims().request, REQUEST);
    assert_eq!(both.claims().enrollment_id, REQUEST);
    assert_eq!(both.claims().recipients, [left.clone(), right.clone()]);
    assert_eq!(replaced.claims().request, REQUEST);
    assert_eq!(replaced.claims().enrollment_id, ENROLLMENT);
    assert_eq!(replaced.claims().computer.name, about(true).name);
    assert_eq!(both.claims().replaces, None);
    assert_eq!(replaced.claims().replaces, approval(1).replaces);
    let sig_first = signed(first.text(), &alice);
    let sig_second = signed(second.text(), &bob);
    let sig_replaced = signed(replaced.text(), &alice);
    let sig_both = signed(both.text(), &alice);
    let first_entry = StatementEntry {
        statement: &first,
        signature: &sig_first,
        approval_sha256: None,
    };
    let second_entry = StatementEntry {
        statement: &second,
        signature: &sig_second,
        approval_sha256: None,
    };
    let bundle = crate::write_statements(&[second_entry, first_entry]).unwrap();
    assert_eq!(
        crate::verify_recipient(&bundle, &left, alice_key.as_bytes())
            .unwrap()
            .text(),
        first.text()
    );
    assert_eq!(
        crate::verify_recipient(&bundle, &right, bob_key.as_bytes())
            .unwrap()
            .text(),
        second.text()
    );
    let left_wrong_pair = Recipient {
        pairing_id: "pair:wrong".into(),
        ..left.clone()
    };
    assert_eq!(
        crate::verify_recipient(&bundle, &left_wrong_pair, alice_key.as_bytes()).err(),
        Some(Error::NotAllowed)
    );
    assert_eq!(
        crate::verify_recipient(&bundle, &right, alice_key.as_bytes()).err(),
        Some(Error::NotAllowed)
    );
    assert_eq!(crate::write_statements(&[]).err(), Some(Error::NotAllowed));
    let duplicate = crate::write_statements(&[first_entry, first_entry]).unwrap();
    assert_eq!(
        crate::verify_recipient(&duplicate, &left, alice_key.as_bytes()).err(),
        Some(Error::NotAllowed)
    );
    let too_many = encode(&vec![
        json!({"statement":text(first.text()),"signature":sig_first});
        5
    ]);
    assert_eq!(
        crate::verify_recipient(&too_many, &left, alice_key.as_bytes()).err(),
        Some(Error::NotAllowed)
    );
    assert_eq!(
        crate::verify_recipient(b"[]", &left, alice_key.as_bytes()).err(),
        Some(Error::NotAllowed)
    );

    let good = |statement: &Statement, sig: &str| {
        assert_eq!(
            Statement::verify(statement.text(), sig, alice_key.as_bytes(), None)
                .unwrap()
                .claims(),
            statement.claims()
        );
        json!({"text":text(statement.text()),"signature":sig})
    };
    let mut refusals = Vec::new();
    let mut bad = |id: &str, bytes: Vec<u8>, signature: Option<String>, error: Error| {
        let signature = signature.unwrap_or_else(|| signed(&bytes, &alice));
        assert_eq!(
            Statement::verify(&bytes, &signature, alice_key.as_bytes(), None).err(),
            Some(error),
            "{id}"
        );
        refusals.push(
            json!({"id":id,"text":text(&bytes),"signature":signature,"error":format!("{error:?}")}),
        );
    };
    let changes = [
        (
            "account-form",
            "account",
            json!("account"),
            Error::NotAllowed,
        ),
        (
            "approval-id-form",
            "approval_id",
            json!("12"),
            Error::NotAllowed,
        ),
        (
            "approver-form",
            "approver",
            json!("AA".repeat(32)),
            Error::NotAllowed,
        ),
        (
            "effective-after",
            "effective_after_ms",
            json!(1),
            Error::NotAllowed,
        ),
        (
            "enrollment-id-form",
            "enrollment_id",
            json!("wrong"),
            Error::NotAllowed,
        ),
        (
            "same-expiry",
            "expires_at_ms",
            json!(ISSUE),
            Error::NotAllowed,
        ),
        (
            "expiry-before-issue",
            "expires_at_ms",
            json!(ISSUE - 1),
            Error::NotAllowed,
        ),
        (
            "expiry-too-late",
            "expires_at_ms",
            json!(EXPIRY + 1),
            Error::NotAllowed,
        ),
        (
            "unsafe-time",
            "expires_at_ms",
            json!(1_u64 << 53),
            Error::NotAllowed,
        ),
        ("negative-time", "issued_at_ms", json!(-1), Error::Malformed),
        ("empty-recipients", "for", json!([]), Error::NotAllowed),
        (
            "too-many-recipients",
            "for",
            json!((0..51)
                .map(|i| Recipient {
                    device_key: format!("{i:064x}"),
                    pairing_id: "pair:synthetic".into()
                })
                .collect::<Vec<_>>()),
            Error::NotAllowed,
        ),
        (
            "unsorted-recipients",
            "for",
            json!([right.clone(), left.clone()]),
            Error::NotAllowed,
        ),
        (
            "duplicate-recipient",
            "for",
            json!([left.clone(), left_wrong_pair.clone()]),
            Error::NotAllowed,
        ),
        (
            "recipient-id-form",
            "for",
            json!([{ "device_key": left.device_key, "pairing_id":"bad pair" }]),
            Error::NotAllowed,
        ),
        (
            "recipient-key-form",
            "for",
            json!([{ "device_key": "bad", "pairing_id":left.pairing_id }]),
            Error::NotAllowed,
        ),
        (
            "recipient-is-approver",
            "for",
            json!([{ "device_key":both.claims().approver, "pairing_id":left.pairing_id }]),
            Error::NotAllowed,
        ),
        (
            "replaces-form",
            "replaces",
            json!("wrong"),
            Error::NotAllowed,
        ),
        ("replaces-null", "replaces", Value::Null, Error::Malformed),
        ("request-form", "request", json!("wrong"), Error::NotAllowed),
        ("run-form", "run", json!("wrong"), Error::NotAllowed),
        ("version", "v", json!("ck-add-computer/v1"), Error::Version),
        ("unknown-member", "unknown", json!(true), Error::Malformed),
    ];
    for (id, field, value, error) in changes {
        bad(id, replace_member(both.text(), field, value), None, error);
    }
    for (field, invalid) in [
        ("device_key", "wrong".into()),
        ("ed25519", "wrong".into()),
        ("machine_id", "wrong".into()),
        ("machine_key", "wrong".into()),
        ("name", "Cafe\u{301}".into()),
        ("name", "Test|Mac".into()),
        ("name", "a\n".into()),
        ("name", "é".repeat(33)),
        ("name", String::new()),
    ] {
        let mut row = serde_json::to_value(&both.claims().computer).unwrap();
        row[field] = json!(invalid);
        bad(
            &format!("computer-{field}-form"),
            replace_member(both.text(), "computer", row),
            None,
            Error::NotAllowed,
        );
    }
    let mut missing: Value = serde_json::from_slice(both.text()).unwrap();
    missing.as_object_mut().unwrap().remove("request");
    bad("missing-member", encode(&missing), None, Error::Malformed);
    bad(
        "duplicate-nested-member",
        text(both.text())
            .replacen("\"name\":", "\"name\":\"Test Other\",\"n\\u0061me\":", 1)
            .into_bytes(),
        None,
        Error::Malformed,
    );
    bad(
        "noncanonical-escaping",
        text(both.text())
            .replacen("Test Mac", "Test \\u004dac", 1)
            .into_bytes(),
        None,
        Error::NotAllowed,
    );
    bad(
        "noncanonical-whitespace",
        [b" ", both.text()].concat(),
        None,
        Error::NotAllowed,
    );
    bad(
        "signature-before-parse",
        b"not JSON".to_vec(),
        Some(sig_both.clone()),
        Error::Signature,
    );
    bad(
        "wrong-key",
        both.text().to_vec(),
        Some(signed(both.text(), &bob)),
        Error::Signature,
    );
    bad(
        "padded-signature",
        both.text().to_vec(),
        Some(format!("{sig_both}=")),
        Error::Signature,
    );
    assert_eq!(
        Statement::verify(both.text(), &sig_both, &[0; 33], None).err(),
        Some(Error::Signature)
    );
    let der = decode(&sig_both).unwrap();
    let mut trailing = der.clone();
    trailing.push(0);
    bad(
        "trailing-der",
        both.text().to_vec(),
        Some(b64(&trailing)),
        Error::Signature,
    );
    let mut nonminimal = der.clone();
    nonminimal[1] += 1;
    nonminimal[3] += 1;
    nonminimal.insert(4, 0);
    bad(
        "nonminimal-der",
        both.text().to_vec(),
        Some(b64(&nonminimal)),
        Error::Signature,
    );
    let sig = Signature::from_der(&der).unwrap();
    let high_s =
        Signature::from_scalars(sig.r().to_bytes(), (-sig.s().as_ref()).to_bytes()).unwrap();
    bad(
        "high-s",
        both.text().to_vec(),
        Some(b64(high_s.to_der().as_bytes())),
        Error::Signature,
    );
    assert_eq!(
        crate::write_statements(&[StatementEntry {
            statement: &both,
            signature: &b64(high_s.to_der().as_bytes()),
            approval_sha256: None,
        }])
        .err(),
        Some(Error::Signature)
    );

    let mut local = Vec::new();
    for (id, source, recipients, issued, expiry) in [
        ("non-phone", computer, vec![left.clone()], ISSUE, EXPIRY),
        (
            "not-approved",
            joining,
            vec![Recipient {
                device_key: "ab".repeat(32),
                pairing_id: left.pairing_id.clone(),
            }],
            ISSUE,
            EXPIRY,
        ),
        ("empty-recipients", joining, vec![], ISSUE, EXPIRY),
        (
            "duplicate-recipients",
            joining,
            vec![left.clone(), left.clone()],
            ISSUE,
            EXPIRY,
        ),
        ("bad-time-range", joining, vec![left.clone()], ISSUE, ISSUE),
    ] {
        assert_eq!(
            Statement::new(source, recipients.clone(), issued, expiry).err(),
            Some(Error::NotAllowed),
            "{id}"
        );
        local.push(json!({"id":id,"recipients":recipients,"issued_at_ms":issued,"expires_at_ms":expiry,"error":"NotAllowed"}));
    }

    let clock = [
        (ISSUE - 300_001, false),
        (ISSUE - 300_000, true),
        (EXPIRY - 1, true),
        (EXPIRY, false),
    ];
    for (now, ok) in clock {
        assert_eq!(both.check_first_acceptance(now).is_ok(), ok);
    }
    json!({"test_signing_key_hex":hex::encode(alice.to_bytes()), "other_signing_key_hex":hex::encode(bob.to_bytes()),
        "public_key_sec1_hex":hex::encode(alice_key.as_bytes()), "other_public_key_sec1_hex":hex::encode(bob_key.as_bytes()),
        "without_replaces":good(&both, &sig_both),"with_replaces":good(&replaced, &sig_replaced),"bundle":text(&bundle),
        "combined":combined_statement_cases(first_entry, second_entry, &alice, bob_key.as_bytes()),
        "bundle_refusals":[{"id":"ambiguous-recipient","bundle":text(&duplicate)}, {"id":"too-many","bundle":text(&too_many)}, {"id":"empty","bundle":"[]"}],
        "verification_refusals":refusals,"builder_refusals":local,
        "clock":clock.map(|(now,ok)| json!({"now_ms":now,"accepted":ok}))})
}

// The account service recorded this synthetic transcript for a different exchange.
fn account_approval_transcript() -> &'static str {
    concat!(
        "ck-phone-device-add-v1|account.cortexkit.io|01R0TM1Z40N4AJ14CY7P2E4WWH|1|",
        "01R0TM1Z40N4AJ14CY7P2E4WWX|ce7cdc9424adbe7433c171fa8e2976c385b3de0338b4f56c4509c2ae6e57061f|",
        "a15a1745c0fd613787a5050242e214a044195753a7fed891d5e0788249b82965|",
        "a518ff46802f1a7d8ce27c1a2ae9e5a847c438e691db0c22dad101f261c79c7f|other|600000|",
        "256bd24d99b57f13cc5f6db0fa917e4aa76b5d7d89c8943a627e097d1f537431|1|",
        "01R0TM1Z40F2TQDBQAM84G2ADV|01R0TM1Z40A3A5SXHA6F0R84N8|",
        "d79Mp8H87JPo6emHFWpX8mdH63esCz2Xo6Pzr5SpNUw|1925039100000"
    )
}

fn combined_statement_cases(
    first: StatementEntry<'_>,
    second: StatementEntry<'_>,
    first_key: &p256::ecdsa::SigningKey,
    second_key: &[u8],
) -> Value {
    let transcript = account_approval_transcript();
    let approval_sha256: [u8; 32] = Sha256::digest(transcript.as_bytes()).into();
    let statement = first.statement;
    let first_text = statement.text();
    let statement_sha256 = statement.statement_sha256();
    assert_eq!(
        statement_sha256,
        <[u8; 32]>::from(Sha256::digest(first_text))
    );
    let line = statement.combined_text(&approval_sha256);
    assert_eq!(
        line,
        format!(
            "ck-phone-device-add-both-v1|{:x}|{:x}",
            Sha256::digest(transcript.as_bytes()),
            Sha256::digest(first_text)
        )
    );
    let signature = signed(line.as_bytes(), first_key);
    let public = first_key.verifying_key().to_encoded_point(true);
    let public = public.as_bytes();
    let recipient = &statement.claims().recipients[0];
    assert_eq!(
        Statement::verify(first_text, &signature, public, Some(&approval_sha256))
            .unwrap()
            .text(),
        first_text
    );
    let combined_entry = StatementEntry {
        statement,
        signature: &signature,
        approval_sha256: Some(&approval_sha256),
    };
    let bundle = crate::write_statements(&[combined_entry]).unwrap();
    let mixed = crate::write_statements(&[second, combined_entry]).unwrap();
    for array in [&bundle, &mixed] {
        assert_eq!(
            crate::verify_recipient(array, recipient, public)
                .unwrap()
                .text(),
            first_text
        );
    }
    assert_eq!(
        crate::verify_recipient(&mixed, &second.statement.claims().recipients[0], second_key)
            .unwrap()
            .text(),
        second.statement.text()
    );

    let changed = text(first_text).replacen("Test Mac", "Other Mac", 1);
    assert_ne!(changed.as_bytes(), first_text);
    let mut other_a = approval_sha256;
    other_a[0] ^= 1;
    let mut refusals = Vec::new();
    let mut refuse = |id, wire: Vec<u8>, error| {
        assert_eq!(
            crate::verify_recipient(&wire, recipient, public).err(),
            Some(error),
            "{id}"
        );
        refusals.push(json!({"id":id,"bundle":text(&wire),"error":format!("{error:?}")}));
    };
    for (id, input, sig, approval) in [
        (
            "text-signature-with-approval",
            first_text,
            first.signature,
            Some(&approval_sha256),
        ),
        (
            "combined-signature-without-approval",
            first_text,
            signature.as_str(),
            None,
        ),
        (
            "other-approval-hash",
            first_text,
            signature.as_str(),
            Some(&other_a),
        ),
        (
            "other-statement-text",
            changed.as_bytes(),
            signature.as_str(),
            Some(&approval_sha256),
        ),
    ] {
        assert_eq!(
            Statement::verify(input, sig, public, approval).err(),
            Some(Error::Signature),
            "{id}"
        );
        let mut entry = json!({"statement":text(input),"signature":sig});
        if let Some(approval) = approval {
            entry["approval_sha256"] = json!(hex::encode(approval));
        }
        refuse(id, encode(&[entry]), Error::NotAllowed);
    }
    let valid_entry: [Value; 1] = serde_json::from_slice(&bundle).unwrap();
    for (id, field, value) in [
        (
            "malformed-approval-hash",
            "approval_sha256",
            json!(hex::encode_upper(approval_sha256)),
        ),
        ("null-approval-hash", "approval_sha256", Value::Null),
        ("unknown-entry-member", "unknown", json!(true)),
    ] {
        let mut entry = valid_entry.clone();
        entry[0][field] = value;
        refuse(id, encode(&entry), Error::Malformed);
    }
    json!({
        "approval_transcript": transcript,
        "approval_sha256": hex::encode(approval_sha256),
        "statement_sha256": hex::encode(statement_sha256),
        "combined_text": line,
        "bundle": text(&bundle),
        "mixed_bundle": text(&mixed),
        "refusals": refusals,
    })
}

#[test]
fn exchanges_refuse_messages_from_other_runs() {
    // Same request and kind still produce independent runs. m0 itself is public:
    // a wrong m0 can start a response, but cannot yield a valid m1 for the run.
    let (a, _, _, _) = open_case(0, REQUEST, CodeKind::Digits);
    let (b, _, b0, _) = open_case(1, REQUEST, CodeKind::Digits);
    let code = a.code(FINDER).unwrap();
    let (_, reply) = Approver::begin_with_rng(
        enter(&code, CodeKind::Digits),
        REQUEST,
        &b0,
        &mut peer_rng(0),
    )
    .unwrap();
    assert_eq!(
        a.answer(&reply, &about(false)).err(),
        Some(Error::WrongCode)
    );
    assert_eq!(
        b.answer(&reply, &about(false)).err(),
        Some(Error::WrongCode)
    );

    let (a, _, _, a1) = open_case(0, REQUEST, CodeKind::Digits);
    let (b, _, _, b1) = open_case(1, REQUEST, CodeKind::Digits);
    assert_eq!(a.answer(&b1, &about(false)).err(), Some(Error::WrongCode));
    assert_eq!(b.answer(&a1, &about(false)).err(), Some(Error::WrongCode));

    let (_, a, a2) = at_two(0, REQUEST);
    let (_, b, b2) = at_two(1, REQUEST);
    assert_eq!(a.read(&b2).err(), Some(Error::WrongCode));
    assert_eq!(b.read(&a2).err(), Some(Error::WrongCode));

    let (a, _, a3) = at_three(0, REQUEST);
    let (b, _, b3) = at_three(1, REQUEST);
    assert_eq!(a.read(&b3).err(), Some(Error::Malformed));
    assert_eq!(b.read(&a3).err(), Some(Error::Malformed));

    let (a, a4) = at_four(0, REQUEST);
    let (b, b4) = at_four(1, REQUEST);
    assert_eq!(a.read(&b4).err(), Some(Error::Malformed));
    assert_eq!(b.read(&a4).err(), Some(Error::Malformed));
}

#[test]
fn prepared_statement_requires_matching_stored_approval() {
    let base_approval = approval(0);
    let base_about = about(false);
    let prepare = |phone: &AwaitPerson| {
        phone
            .prepare_statement(&base_approval, vec![recipient(0)], 5, 10)
            .unwrap()
    };
    let store = |new: AwaitDecision, phone: AwaitPerson, approval: &Approval| {
        let (phone, m3) = phone.approve(approval).unwrap();
        let Decided::Add(_, new) = new.read(&m3).unwrap() else {
            panic!("expected approval");
        };
        let Receipt::Stored(stored) = phone.read(&new.stored()).unwrap() else {
            panic!("expected stored approval");
        };
        stored
    };
    let (new, phone, m2) = at_two(0, REQUEST);
    let (phone, _) = phone.read(&m2).unwrap();
    let prepared = prepare(&phone);
    let prepared_text = prepared.text().to_vec();
    let account_hash = Sha256::digest(account_approval_transcript()).into();
    let prepared_line = prepared.combined_text(&account_hash);
    let prepared_hash = prepared.statement_sha256();
    let stored = store(new, phone, &base_approval);
    let promoted = prepared.into_statement(&stored).unwrap();
    let later = Statement::new(&stored, vec![recipient(0)], 5, 10).unwrap();
    assert_eq!(promoted.text(), prepared_text);
    assert_eq!(later.text(), prepared_text);
    assert_eq!(later.statement_sha256(), prepared_hash);
    assert_eq!(later.combined_text(&account_hash), prepared_line);

    // The account key ID and computer platform are absent from the statement text.
    // The receipt must still match them.
    let mut other_approval = base_approval.clone();
    other_approval.account.key_id = "other-key".into();
    let mut other_about = base_about.clone();
    other_about.platform = Platform::Linux;
    for (name, seed, request, about, approval) in [
        ("request", 0, OTHER_REQUEST, &base_about, &base_approval),
        ("run", 1, REQUEST, &base_about, &base_approval),
        ("approval", 0, REQUEST, &base_about, &other_approval),
        ("computer", 0, REQUEST, &other_about, &base_approval),
    ] {
        let (_, phone, m2) = at_two(0, REQUEST);
        let prepared = prepare(&phone.read(&m2).unwrap().0);
        let (new, phone, m2) = at_two_about(seed, request, about);
        let (phone, _) = phone.read(&m2).unwrap();
        assert_eq!(
            prepared.into_statement(&store(new, phone, approval)).err(),
            Some(Error::NotAllowed),
            "{name}"
        );
    }
}

#[test]
fn transcript_checks_exact_bytes_and_no_is_not_a_receipt() {
    let (n, p, _, m1) = open_case(0, REQUEST, CodeKind::Digits);
    let mut second_view = m1;
    second_view.push(b' ');
    // Appending legal JSON whitespace keeps the approver's tag valid, but the peers must use
    // different sealing keys because their transcript bytes differ.
    let (_, m2) = n.answer(&second_view, &about(false)).unwrap();
    assert_eq!(p.read(&m2).err(), Some(Error::Malformed));

    let (n, p, m2) = at_two(0, REQUEST);
    let (p, _) = p.read(&m2).unwrap();
    assert!(matches!(n.read(&p.decline()).unwrap(), Decided::No));
}

#[test]
fn existing_membership_cannot_be_approved_into_another_account() {
    let (n, p, _, m1) = open_case(0, REQUEST, CodeKind::Digits);
    let (n, m2) = n.answer(&m1, &about(true)).unwrap();
    let (p, _) = p.read(&m2).unwrap();
    let mut approval = approval(0);
    approval.account.id = OTHER_REQUEST.into();
    // Model an approver that seals the decision without checking existing membership.
    let sealed = p
        .exchange
        .seal(b"m3", Zeroizing::new(encode(&DecisionOut::Add(&approval))));
    let message = encode(&Envelope { sealed });
    assert_eq!(p.approve(&approval).err(), Some(Error::NotAllowed));
    assert_eq!(n.read(&message).err(), Some(Error::NotAllowed));
    approval.account.id = ACCOUNT.into();
    let (n, p, _, m1) = open_case(0, REQUEST, CodeKind::Digits);
    let (n, m2) = n.answer(&m1, &about(true)).unwrap();
    let (p, _) = p.read(&m2).unwrap();
    assert!(matches!(
        n.read(&p.approve(&approval).unwrap().1).unwrap(),
        Decided::Add(..)
    ));
}

/// An approver that is still paired with the new computer could name that entry as the
/// one to replace, and so end the pairing it is making.
#[test]
fn an_approval_cannot_name_the_new_computers_own_key() {
    type Change = fn(&mut Approval);
    let changes: [Change; 3] = [
        |approval| approval.replaces = Some("11".repeat(32)),
        |approval| approval.computers[0].device_key = "11".repeat(32),
        |approval| approval.approver.device_key = "11".repeat(32),
    ];
    for change in changes {
        let (n, p, m2) = at_two(0, REQUEST);
        let (p, _) = p.read(&m2).unwrap();
        let mut named = approval(0);
        change(&mut named);
        // Model an approver that seals the decision without this check.
        let sealed = p
            .exchange
            .seal(b"m3", Zeroizing::new(encode(&DecisionOut::Add(&named))));
        let message = encode(&Envelope { sealed });
        assert_eq!(p.approve(&named).err(), Some(Error::NotAllowed));
        assert_eq!(n.read(&message).err(), Some(Error::NotAllowed));
    }
    let stored = ceremony(0).1.unwrap();
    let itself = Recipient {
        device_key: "11".repeat(32),
        pairing_id: "pair:synthetic".into(),
    };
    assert!(Statement::new(&stored, vec![itself], 1, 2).is_err());
    assert!(Statement::new(&stored, vec![recipient(0)], 1, 2).is_ok());
}

#[test]
fn plaintext_accepts_extensions_but_not_null_optionals_or_nested_duplicates() {
    let proof = |json: &[u8]| {
        let (_, p, m2) = at_two(0, REQUEST);
        let tag = parse::<M2>(&m2, SHORT).unwrap().tag;
        let sealed = p.exchange.seal(b"m2", Zeroizing::new(json.to_vec()));
        p.read(&encode(&M2 { tag, sealed })).map(|(_, shown)| shown)
    };
    let original = encode(&about(false));
    let yes = replace_member(&original, "future", json!({"a": [true, null, 1.5]}));
    assert_eq!(proof(&yes), Ok(about(false)));
    assert_eq!(
        proof(&replace_member(&original, "member", Value::Null)),
        Err(Error::Malformed)
    );
    let root = text(&original).strip_suffix('}').unwrap();
    assert_eq!(
        proof(format!("{root},\"future\":{{\"a\":0,\"\\u0061\":1}}}}").as_bytes()),
        Err(Error::Malformed)
    );
    let nested = |n: usize| format!("{root},\"future\":{}0{}}}", "[".repeat(n), "]".repeat(n));
    assert_eq!(proof(nested(127).as_bytes()), Ok(about(false)));
    assert_eq!(proof(nested(128).as_bytes()), Err(Error::Malformed));
    assert_eq!(
        proof(format!("{root},\"future\":1e9999}}").as_bytes()),
        Err(Error::Malformed)
    );
    assert_eq!(crate::clean_name("\tCafe\u{301}|"), "Café");
    assert_eq!(
        crate::clean_name(&format!("{}é", "x".repeat(63))),
        "x".repeat(63)
    );
    assert_eq!(crate::clean_name("\t|"), "Computer");
}

#[test]
fn add_computer_vectors_production_matches_pretag_samples() {
    let (typed, joining) = ceremony(0);
    let (scanned, existing) = ceremony(1);
    let (declined, _) = ceremony(2);
    let (failed, _) = ceremony(3);
    let (computer, computer_approval) = ceremony(4);
    let statements = statement_cases(
        &joining.unwrap(),
        &existing.unwrap(),
        &computer_approval.unwrap(),
    );
    let cases = json!({"version":"add-computer-v1-pretag","exchanges":[typed, scanned, declined, failed, computer],
        "code_cases":code_cases(),"message_refusals":message_refusals(),"statements":statements});
    let mut generated = serde_json::to_vec_pretty(&cases).unwrap();
    generated.push(b'\n');
    if let Some(output) = std::env::var_os("ADD_COMPUTER_VECTOR_OUTPUT") {
        std::fs::write(output, generated).unwrap();
        return;
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/add-computer-v1-pretag/cases.json");
    let published = std::fs::read(path).unwrap();
    assert_eq!(published.len(), generated.len(), "sample byte count");
    assert!(
        published == generated,
        "the samples differ from a full deterministic replay"
    );
}
