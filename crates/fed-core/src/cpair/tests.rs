use std::path::Path;

use serde_json::{json, Value};

use super::*;

const VECTORS: &str = "../../test-vectors/computer-pairing-v1";
const REGENERATE: &str = "UPDATE_CPAIR_VECTORS=1 cargo test --locked -p fed-core --lib \
     cpair::tests::vectors_match_builders -- --exact --nocapture";

fn seq<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start + i as u8)
}

/// The base inputs most cases start from: 0x00..0x7f split across the five
/// fields, so a byte's position in the input is visible in its value.
struct Inputs {
    h: HandshakeHash,
    n_i: Nonce,
    n_r: Nonce,
    mid_i: MachineId,
    mid_r: MachineId,
}

fn sequential() -> Inputs {
    Inputs {
        h: seq(0x00),
        n_i: seq(0x20),
        n_r: seq(0x40),
        mid_i: seq(0x60),
        mid_r: seq(0x70),
    }
}

/// `sequential()` with the last four bytes of `N_R` replaced by a big-endian
/// counter. The counters below were found by searching for codes with the
/// property each case names; the search is not part of the vectors.
fn with_counter(counter: u32) -> Inputs {
    let mut inputs = sequential();
    inputs.n_r[28..].copy_from_slice(&counter.to_be_bytes());
    inputs
}

fn derivation_case(name: &str, i: &Inputs) -> Value {
    let digest = code_digest(&i.h, &i.n_i, &i.n_r, &i.mid_i, &i.mid_r);
    let code = code(&i.h, &i.n_i, &i.n_r, &i.mid_i, &i.mid_r);
    json!({
        "name": name,
        "h": hex::encode(i.h),
        "n_i": hex::encode(i.n_i),
        "n_r": hex::encode(i.n_r),
        "mid_i": hex::encode(i.mid_i),
        "mid_r": hex::encode(i.mid_r),
        "commit_input": hex::encode(commit_input(&i.h, &i.n_i, &i.mid_i)),
        "commit": hex::encode(commitment(&i.h, &i.n_i, &i.mid_i)),
        "code_input": hex::encode(code_input(&i.h, &i.n_i, &i.n_r, &i.mid_i, &i.mid_r)),
        "code_digest": hex::encode(digest),
        "code_prefix_u64": u64::from_be_bytes(digest[..8].try_into().unwrap()).to_string(),
        "code": code.value(),
        "rendered": code.render(),
    })
}

fn derivations() -> Vec<Value> {
    let all_zero = Inputs {
        h: [0; 32],
        n_i: [0; 32],
        n_r: [0; 32],
        mid_i: [0; 16],
        mid_r: [0; 16],
    };
    let all_ff = Inputs {
        h: [0xff; 32],
        n_i: [0xff; 32],
        n_r: [0xff; 32],
        mid_i: [0xff; 16],
        mid_r: [0xff; 16],
    };
    let base = sequential();
    let mids_swapped = Inputs {
        mid_i: base.mid_r,
        mid_r: base.mid_i,
        ..sequential()
    };
    let nonces_swapped = Inputs {
        n_i: base.n_r,
        n_r: base.n_i,
        ..sequential()
    };
    vec![
        derivation_case("sequential", &base),
        derivation_case("all_zero", &all_zero),
        derivation_case("all_ff", &all_ff),
        derivation_case("mids_swapped", &mids_swapped),
        derivation_case("nonces_swapped", &nonces_swapped),
        derivation_case("leading_zeros", &with_counter(970)),
        derivation_case("mod_boundary_zero", &with_counter(340_447)),
        derivation_case("mod_boundary_top", &with_counter(1_225_075)),
    ]
}

fn reductions() -> Vec<Value> {
    // 2^64 = 18446744073709551616 ≡ 551616 (mod 10^6), so the last full block
    // of a million below 2^64 starts at 2^64 − 551616.
    let prefixes: [(&str, u64); 7] = [
        ("zero", 0),
        ("below_modulus", 999_999),
        ("modulus", 1_000_000),
        ("design_example", 1_000_082_917),
        ("last_full_block_start", 18_446_744_073_709_000_000),
        ("before_last_full_block", 18_446_744_073_708_999_999),
        ("u64_max", u64::MAX),
    ];
    prefixes
        .iter()
        .map(|(name, prefix)| {
            // The tail is nonzero to show that only the first 8 bytes count.
            let mut digest = [0xa5; 32];
            digest[..8].copy_from_slice(&prefix.to_be_bytes());
            let code = PairingCode::from_digest(&digest);
            json!({
                "name": name,
                "digest": hex::encode(digest),
                "prefix_u64": prefix.to_string(),
                "code": code.value(),
                "rendered": code.render(),
            })
        })
        .collect()
}

/// One reveal checked against a commitment.
struct CommitCase {
    name: &'static str,
    commit: Commitment,
    h: HandshakeHash,
    n_i: Nonce,
    mid_i: MachineId,
}

fn flipped<const N: usize>(mut bytes: [u8; N], at: usize, mask: u8) -> [u8; N] {
    bytes[at] ^= mask;
    bytes
}

fn commit_checks() -> Vec<Value> {
    let base = sequential();
    let honest = CommitCase {
        name: "reveal_matches",
        commit: commitment(&base.h, &base.n_i, &base.mid_i),
        h: base.h,
        n_i: base.n_i,
        mid_i: base.mid_i,
    };
    let cases = [
        CommitCase {
            name: "nonce_bit_flipped",
            n_i: flipped(base.n_i, 0, 1),
            ..honest
        },
        CommitCase {
            name: "machine_id_changed",
            mid_i: flipped(base.mid_i, 15, 1),
            ..honest
        },
        CommitCase {
            name: "other_session_hash",
            h: flipped(base.h, 31, 1),
            ..honest
        },
        CommitCase {
            name: "commit_bit_flipped",
            commit: flipped(honest.commit, 31, 0x80),
            ..honest
        },
        CommitCase {
            name: "acceptor_nonce_revealed",
            n_i: base.n_r,
            ..honest
        },
    ];
    std::iter::once(&honest)
        .chain(cases.iter())
        .map(|case| {
            json!({
                "name": case.name,
                "commit": hex::encode(case.commit),
                "h": hex::encode(case.h),
                "n_i": hex::encode(case.n_i),
                "mid_i": hex::encode(case.mid_i),
                "matches": commit_matches(&case.commit, &case.h, &case.n_i, &case.mid_i),
            })
        })
        .collect()
}

fn role_name(result: Result<Role, OwnKeyError>) -> &'static str {
    result.map(Role::as_str).unwrap_or("refused")
}

fn roles() -> Vec<Value> {
    let key = |head: &[u8], fill: u8, tail: &[u8]| -> [u8; 32] {
        let mut out = [fill; 32];
        out[..head.len()].copy_from_slice(head);
        out[32 - tail.len()..].copy_from_slice(tail);
        out
    };
    let cases: [(&str, [u8; 32], [u8; 32]); 6] = [
        (
            "first_byte_lower",
            key(&[0x01], 0, &[]),
            key(&[0x02], 0, &[]),
        ),
        (
            "last_byte_differs",
            key(&[], 0x55, &[0x00]),
            key(&[], 0x55, &[0x01]),
        ),
        // Unsigned bytes: 0x7f sorts before 0x80.
        (
            "unsigned_bytes",
            key(&[0x7f], 0xff, &[]),
            key(&[0x80], 0x00, &[]),
        ),
        // From the first byte, not as a little-endian integer.
        (
            "first_byte_most_significant",
            key(&[0x01], 0, &[0x02]),
            key(&[0x02], 0, &[0x01]),
        ),
        ("first_key_higher", [0xff; 32], [0x00; 32]),
        ("equal_keys", seq(0x10), seq(0x10)),
    ];
    cases
        .iter()
        .map(|(name, a, b)| {
            json!({
                "name": name,
                "key_a": hex::encode(a),
                "key_b": hex::encode(b),
                "role_a": role_name(role(a, b)),
                "role_b": role_name(role(b, a)),
            })
        })
        .collect()
}

fn raw_frame(header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = (header.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(header);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn decoded_json(frame: &CpairFrame) -> Value {
    serde_json::from_str(&frame.header()).unwrap()
}

fn accept_case(name: &str, bytes: Vec<u8>) -> Value {
    let frame = CpairFrame::decode(&bytes)
        .unwrap_or_else(|error| panic!("accept case {name} refused: {error}"));
    json!({
        "name": name,
        "frame": hex::encode(&bytes),
        "decoded": decoded_json(&frame),
        "canonical": frame.encode() == bytes,
    })
}

fn refuse_case(name: &str, bytes: Vec<u8>) -> Value {
    let error = CpairFrame::decode(&bytes).expect_err(&format!("refuse case {name} was accepted"));
    json!({
        "name": name,
        "frame": hex::encode(&bytes),
        "reason": error.as_str(),
    })
}

fn frames() -> Value {
    let base = sequential();
    let commit = commitment(&base.h, &base.n_i, &base.mid_i);
    let canonical = [
        ("pair_commit", CpairFrame::Commit { commit }),
        (
            "pair_nonce",
            CpairFrame::Nonce {
                nonce: base.n_r,
                machine_id: base.mid_r,
            },
        ),
        (
            "pair_reveal",
            CpairFrame::Reveal {
                nonce: base.n_i,
                machine_id: base.mid_i,
            },
        ),
        ("pair_confirm_match", CpairFrame::Confirm { matched: true }),
        (
            "pair_confirm_no_match",
            CpairFrame::Confirm { matched: false },
        ),
        ("pairing_result_granted", CpairFrame::Granted),
        ("bye_failed", CpairFrame::Bye(ByeCode::Failed)),
        ("bye_declined", CpairFrame::Bye(ByeCode::Declined)),
        ("bye_expired", CpairFrame::Bye(ByeCode::Expired)),
    ];
    let mut accept: Vec<Value> = canonical
        .iter()
        .map(|(name, frame)| accept_case(name, frame.encode()))
        .collect();

    let commit_hex = hex::encode(commit);
    let n_i = hex::encode(base.n_i);
    let mid_i = hex::encode(base.mid_i);
    let commit_header = CpairFrame::Commit { commit }.header();
    let padded = |len: usize| format!("{commit_header:<len$}");
    accept.push(accept_case(
        "reveal_members_reordered",
        raw_frame(
            format!(r#"{{"machine_id":"{mid_i}","nonce":"{n_i}","type":"pair_reveal"}}"#)
                .as_bytes(),
            &[],
        ),
    ));
    accept.push(accept_case(
        "confirm_with_whitespace",
        raw_frame(br#"{ "type" : "pair_confirm" , "match" : true }"#, &[]),
    ));
    accept.push(accept_case(
        "header_at_cap",
        raw_frame(padded(CPAIR_HEADER_MAX).as_bytes(), &[]),
    ));

    let header = |text: String| raw_frame(text.as_bytes(), &[]);
    let short = &commit_hex[..62];
    let confirm = CpairFrame::Confirm { matched: true }.encode();
    let mut trailing = confirm.clone();
    trailing.push(0);
    let refuse = vec![
        refuse_case("unknown_type", header(r#"{"type":"pair_hello"}"#.into())),
        refuse_case(
            "ordinary_hello",
            header(r#"{"type":"hello","version":1}"#.into()),
        ),
        refuse_case("keepalive", header(r#"{"type":"keepalive"}"#.into())),
        refuse_case(
            "qr_pairing_attestation",
            header(r#"{"type":"pairing_attestation","key_id":"AA","attestation":"AA"}"#.into()),
        ),
        refuse_case(
            "type_missing",
            header(format!(r#"{{"commit":"{commit_hex}"}}"#)),
        ),
        refuse_case("type_not_string", header(r#"{"type":1}"#.into())),
        refuse_case("empty_object", header("{}".into())),
        refuse_case("commit_missing", header(r#"{"type":"pair_commit"}"#.into())),
        refuse_case(
            "commit_extra_member",
            header(format!(
                r#"{{"type":"pair_commit","commit":"{commit_hex}","message":"x"}}"#
            )),
        ),
        refuse_case(
            "commit_short_hex",
            header(format!(r#"{{"type":"pair_commit","commit":"{short}"}}"#)),
        ),
        refuse_case(
            "commit_long_hex",
            header(format!(
                r#"{{"type":"pair_commit","commit":"{commit_hex}00"}}"#
            )),
        ),
        refuse_case(
            "commit_uppercase_hex",
            header(format!(
                r#"{{"type":"pair_commit","commit":"{}"}}"#,
                commit_hex.to_uppercase()
            )),
        ),
        refuse_case(
            "commit_not_string",
            header(r#"{"type":"pair_commit","commit":7}"#.into()),
        ),
        refuse_case(
            "nonce_short_hex",
            header(format!(
                r#"{{"type":"pair_nonce","nonce":"{}","machine_id":"{mid_i}"}}"#,
                &n_i[..62]
            )),
        ),
        refuse_case(
            "machine_id_short_hex",
            header(format!(
                r#"{{"type":"pair_nonce","nonce":"{n_i}","machine_id":"{}"}}"#,
                &mid_i[..30]
            )),
        ),
        refuse_case(
            "machine_id_uppercase_hex",
            header(format!(
                r#"{{"type":"pair_reveal","nonce":"{n_i}","machine_id":"{}"}}"#,
                mid_i.to_uppercase()
            )),
        ),
        refuse_case(
            "machine_id_not_hex",
            header(format!(
                r#"{{"type":"pair_reveal","nonce":"{n_i}","machine_id":"{}g"}}"#,
                &mid_i[..31]
            )),
        ),
        refuse_case(
            "reveal_machine_id_missing",
            header(format!(r#"{{"type":"pair_reveal","nonce":"{n_i}"}}"#)),
        ),
        refuse_case(
            "confirm_match_number",
            header(r#"{"type":"pair_confirm","match":1}"#.into()),
        ),
        refuse_case(
            "confirm_match_string",
            header(r#"{"type":"pair_confirm","match":"true"}"#.into()),
        ),
        refuse_case(
            "confirm_match_null",
            header(r#"{"type":"pair_confirm","match":null}"#.into()),
        ),
        refuse_case(
            "pairing_result_declined",
            header(r#"{"type":"pairing_result","outcome":"declined"}"#.into()),
        ),
        refuse_case(
            "pairing_result_extra_member",
            header(r#"{"type":"pairing_result","outcome":"granted","name":"B"}"#.into()),
        ),
        refuse_case(
            "bye_goodbye",
            header(r#"{"type":"bye","code":"fed_goodbye"}"#.into()),
        ),
        refuse_case(
            "bye_protocol_violation",
            header(r#"{"type":"bye","code":"fed_protocol_violation"}"#.into()),
        ),
        refuse_case(
            "bye_with_message",
            header(r#"{"type":"bye","code":"fed_pairing_failed","message":"x"}"#.into()),
        ),
        refuse_case(
            "duplicate_member",
            header(r#"{"type":"pair_confirm","match":true,"match":false}"#.into()),
        ),
        refuse_case("header_array", header("[]".into())),
        refuse_case("header_not_json", header(r#"{"type":"#.into())),
        refuse_case(
            "header_invalid_utf8",
            raw_frame(b"{\"type\":\"pair_confirm\xff\"}", &[]),
        ),
        refuse_case("body_on_commit", raw_frame(commit_header.as_bytes(), b"x")),
        refuse_case(
            "header_over_cap",
            raw_frame(padded(CPAIR_HEADER_MAX + 1).as_bytes(), &[]),
        ),
        refuse_case("trailing_bytes", trailing),
        refuse_case("truncated_body_len", confirm[..confirm.len() - 2].to_vec()),
        refuse_case("header_len_past_end", {
            let mut bytes = 30u32.to_le_bytes().to_vec();
            bytes.extend_from_slice(br#"{"type":"#);
            bytes
        }),
        refuse_case("empty", Vec::new()),
    ];
    json!({"accept": accept, "refuse": refuse})
}

fn generate() -> String {
    let document = json!({
        "version": 1,
        "constants": {
            "pattern": CPAIR_PATTERN,
            "prologue": String::from_utf8(CPAIR_PROLOGUE.to_vec()).unwrap(),
            "prologue_hex": hex::encode(CPAIR_PROLOGUE),
            "message_1_len": MESSAGE_1_LEN,
            "message_2_len": MESSAGE_2_LEN,
            "commit_label": String::from_utf8(COMMIT_LABEL.to_vec()).unwrap(),
            "code_label": String::from_utf8(CODE_LABEL.to_vec()).unwrap(),
            "commit_input_len": COMMIT_INPUT_LEN,
            "code_input_len": CODE_INPUT_LEN,
            "code_modulus": CODE_MODULUS,
            "header_max": CPAIR_HEADER_MAX,
        },
        "derivations": derivations(),
        "reductions": reductions(),
        "commit_checks": commit_checks(),
        "roles": roles(),
        "frames": frames(),
    });
    format!("{}\n", serde_json::to_string_pretty(&document).unwrap())
}

#[test]
fn vectors_match_builders() {
    let generated = generate();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(VECTORS)
        .join("cases.json");
    if std::env::var_os("UPDATE_CPAIR_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
        println!("{generated}");
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "cases.json differs from the builders; regenerate with {REGENERATE}"
    );
}

#[test]
fn derivation_inputs_have_the_specified_lengths() {
    let i = sequential();
    assert_eq!(commit_input(&i.h, &i.n_i, &i.mid_i).len(), 98);
    assert_eq!(
        code_input(&i.h, &i.n_i, &i.n_r, &i.mid_i, &i.mid_r).len(),
        144
    );
    assert_eq!(CPAIR_PROLOGUE.len(), 24);
}

#[test]
fn searched_counters_still_hit_their_codes() {
    let code_of = |counter| {
        let i = with_counter(counter);
        code(&i.h, &i.n_i, &i.n_r, &i.mid_i, &i.mid_r).render()
    };
    assert!(code_of(970).starts_with("000 "));
    assert_eq!(code_of(340_447), "000 000");
    assert_eq!(code_of(1_225_075), "999 999");
}

#[test]
fn rendering_pads_both_groups() {
    assert_eq!(PairingCode(82_917).render(), "082 917");
    assert_eq!(PairingCode(7).render(), "000 007");
    assert_eq!(PairingCode(100_000).render(), "100 000");
}

#[test]
fn every_canonical_frame_round_trips() {
    let frames = [
        CpairFrame::Commit { commit: [0xab; 32] },
        CpairFrame::Nonce {
            nonce: [1; 32],
            machine_id: [2; 16],
        },
        CpairFrame::Reveal {
            nonce: [3; 32],
            machine_id: [4; 16],
        },
        CpairFrame::Confirm { matched: false },
        CpairFrame::Granted,
        CpairFrame::Bye(ByeCode::Expired),
    ];
    for frame in frames {
        assert_eq!(CpairFrame::decode(&frame.encode()), Ok(frame));
        assert!(frame.header().len() <= CPAIR_HEADER_MAX / 2);
    }
}

/// The prologue separates the two handshakes in both directions: a computer
/// pairing message 1 never passes an ordinary responder, an ordinary message 1
/// never passes the computer pairing trial, and the pairing initiator and
/// responder agree on `h`.
#[tokio::test]
async fn computer_pairing_prologue_separates_handshakes() {
    use crate::identity::DeviceKeypair;
    use crate::pairing::{computer_pairing_trial, plain_ik_trial, PlainIkTrial};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dialer = DeviceKeypair::generate().unwrap();
    let acceptor = DeviceKeypair::generate().unwrap();

    async fn capture_message_1(
        acceptor: crate::identity::PublicKey,
        dialer: &DeviceKeypair,
        pairing: bool,
    ) -> Vec<u8> {
        let (mut ours, mut theirs) = tokio::io::duplex(4096);
        let dial = async {
            let _ = if pairing {
                crate::transport::initiate_computer_pairing(
                    &mut ours,
                    std::sync::Arc::new(dialer.clone()),
                    acceptor,
                )
                .await
            } else {
                crate::transport::initiate(&mut ours, std::sync::Arc::new(dialer.clone()), acceptor)
                    .await
            };
        };
        let read = async {
            let len = theirs.read_u32_le().await.unwrap() as usize;
            let mut message = vec![0; len];
            theirs.read_exact(&mut message).await.unwrap();
            drop(theirs);
            message
        };
        let ((), message) = tokio::join!(dial, read);
        message
    }

    let pairing = capture_message_1(acceptor.public(), &dialer, true).await;
    let ordinary = capture_message_1(acceptor.public(), &dialer, false).await;
    assert_eq!(pairing.len(), MESSAGE_1_LEN);
    assert!(matches!(
        plain_ik_trial(
            &pairing,
            std::sync::Arc::new(acceptor.clone()),
            &[dialer.public()]
        )
        .unwrap(),
        PlainIkTrial::Failed
    ));
    assert!(
        computer_pairing_trial(&ordinary, std::sync::Arc::new(acceptor.clone()))
            .unwrap()
            .is_none()
    );
    let accepted = computer_pairing_trial(&pairing, std::sync::Arc::new(acceptor.clone()))
        .unwrap()
        .expect("a pairing message 1 passes the pairing trial");
    assert_eq!(accepted.initiator_static, dialer.public());

    // A full exchange agrees on h.
    let (mut ours, mut theirs) = tokio::io::duplex(4096);
    let responder = async {
        let len = theirs.read_u32_le().await.unwrap() as usize;
        let mut message = vec![0; len];
        theirs.read_exact(&mut message).await.unwrap();
        let completed = computer_pairing_trial(&message, std::sync::Arc::new(acceptor.clone()))
            .unwrap()
            .unwrap()
            .finish()
            .unwrap();
        let hash = completed.handshake_hash;
        let mut record = (completed.message2.len() as u32).to_le_bytes().to_vec();
        record.extend_from_slice(&completed.message2);
        theirs.write_all(&record).await.unwrap();
        hash
    };
    let (session, hash) = tokio::join!(
        crate::transport::initiate_computer_pairing(
            &mut ours,
            std::sync::Arc::new(dialer.clone()),
            acceptor.public()
        ),
        responder
    );
    assert_eq!(session.unwrap().handshake_hash(), hash);
}
