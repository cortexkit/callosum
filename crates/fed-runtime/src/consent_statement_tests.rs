use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_approval_statement::settings::Statement;
use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// A fixed, publicly known test key. Never a real phone's key.
const TEST_SCALAR: [u8; 32] = [0x5a; 32];
const COMPUTER_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const PHONE_HEX: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const PAIRING: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:3";
const ELICITATION_ID: &str = "el_config_approval_1";
const PLAN_DIGEST: &str = "sha256:3c117d4ce718c334a2f68b776f4c2c1368c79fc1bc71e7e527a26fa7eeecb748";
const FILED_AT_MS: u64 = 1_763_100_000_000;
const LIFETIME_MS: u64 = 300_000;

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&TEST_SCALAR).expect("fixed scalar is a valid key")
}

fn public_key(key: &SigningKey) -> [u8; 65] {
    VerifyingKey::from(key)
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .expect("uncompressed point is 65 bytes")
}

fn phone() -> PublicKey {
    PublicKey::from_hex(PHONE_HEX).unwrap()
}

fn card() -> CardBinding {
    CardBinding {
        decline_only: false,
        elicitation_id: ELICITATION_ID.into(),
        round: 0,
        plan_digest: PLAN_DIGEST.into(),
        base_revision: "7".into(),
        filed_at_ms: FILED_AT_MS,
        expires_at_ms: FILED_AT_MS + LIFETIME_MS,
    }
}

fn statement() -> Statement {
    Statement {
        computer: COMPUTER_HEX.into(),
        signer: settings::Signer::Paired {
            device_fingerprint: phone().fingerprint(),
            pairing_id: PAIRING.into(),
        },
        elicitation_id: ELICITATION_ID.into(),
        round: 0,
        plan_digest: PLAN_DIGEST.into(),
        base_revision: "7".into(),
        approved: true,
        issued_at_ms: FILED_AT_MS + 4_000,
    }
}

fn sign(key: &SigningKey, bytes: &[u8]) -> Vec<u8> {
    let signature: p256::ecdsa::Signature = key.sign(bytes);
    signature.to_der().as_bytes().to_vec()
}

/// The pairing facts one case runs against: the phone is paired under
/// [`PAIRING`] and has `key` registered for it, unless a case says otherwise.
#[derive(Clone)]
struct Directory {
    phone_paired: bool,
    current_pairing: String,
    key: Option<[u8; 65]>,
}

impl Directory {
    fn new() -> Self {
        Self {
            phone_paired: true,
            current_pairing: PAIRING.into(),
            key: Some(public_key(&signing_key())),
        }
    }
}

impl PhoneDirectory for Directory {
    fn current_phone(
        &self,
        device_fingerprint: &str,
    ) -> Result<Option<CurrentPhone>, cortexkit_store::StoreError> {
        Ok(
            (self.phone_paired && device_fingerprint == phone().fingerprint()).then(|| {
                CurrentPhone {
                    peer: phone(),
                    pairing_id: self.current_pairing.clone(),
                }
            }),
        )
    }

    fn approval_key(
        &self,
        peer: PublicKey,
        pairing_id: &str,
    ) -> Result<Option<ApprovalKey>, cortexkit_store::StoreError> {
        Ok((peer == phone() && pairing_id == self.current_pairing)
            .then_some(self.key)
            .flatten()
            .map(|key| ApprovalKey::parse(&key).unwrap()))
    }

    fn any_current_key(&self, _: bool) -> Result<bool, cortexkit_store::StoreError> {
        Ok(self.phone_paired && self.key.is_some())
    }
}

/// One answer as the phone would send it through the card.
struct Case {
    name: &'static str,
    note: &'static str,
    bytes: Vec<u8>,
    signature: Option<Vec<u8>>,
    chosen: &'static str,
    directory: Directory,
    round: u64,
}

impl Case {
    /// A statement built from the valid one with `change` applied, canonical
    /// and signed by the registered key.
    fn signed(name: &'static str, note: &'static str, change: impl FnOnce(&mut Statement)) -> Self {
        let mut statement = statement();
        change(&mut statement);
        Self::raw(name, note, statement.to_bytes())
    }

    /// Exact bytes, signed by the registered key.
    fn raw(name: &'static str, note: &'static str, bytes: Vec<u8>) -> Self {
        Self {
            name,
            note,
            signature: Some(sign(&signing_key(), &bytes)),
            bytes,
            chosen: APPROVE_OPTION,
            directory: Directory::new(),
            round: 0,
        }
    }

    fn verdict(&self) -> Result<(), Check> {
        verify(
            &self.bytes,
            self.signature.as_deref(),
            self.chosen,
            Some(AnsweringSurface::Paired(phone().fingerprint())),
            COMPUTER_HEX,
            &CardBinding {
                decline_only: false,
                round: self.round,
                ..card()
            },
            &self.directory,
        )
    }

    fn proof(&self, directory: &dyn PhoneDirectory) -> Result<VerifiedProof, Check> {
        verify_with_proof(
            &self.bytes,
            self.signature.as_deref(),
            self.chosen,
            Some(AnsweringSurface::Paired(phone().fingerprint())),
            COMPUTER_HEX,
            &CardBinding {
                round: self.round,
                ..card()
            },
            directory,
        )
    }
}

fn with_member(name: &str, value: Value) -> Vec<u8> {
    let mut members: BTreeMap<String, Value> =
        serde_json::from_slice(&statement().to_bytes()).unwrap();
    members.insert(name.into(), value);
    serde_jcs::to_vec(&members).unwrap()
}

fn valid() -> Case {
    Case::signed("valid_approval", "A valid approval; accepted.", |_| {})
}

/// Every refusal, each changing exactly one fact of the valid approval, with
/// the check it must fail.
fn refusals() -> Vec<(Case, Check)> {
    let valid_bytes = statement().to_bytes();
    let members: BTreeMap<String, Value> = serde_json::from_slice(&valid_bytes).unwrap();
    // Keep the member order of `parse_not_canonical` in config-consent-v3.
    let pretty_fields = [
        "v",
        "computer",
        "device_fingerprint",
        "pairing_id",
        "elicitation_id",
        "round",
        "plan_digest",
        "base_revision",
        "decision",
        "issued_at_ms",
    ]
    .map(|name| format!("  {name:?}: {}", members[name]));
    let pretty = format!("{{\n{}\n}}\n", pretty_fields.join(",\n")).into_bytes();
    let mut extra: BTreeMap<String, Value> = serde_json::from_slice(&valid_bytes).unwrap();
    extra.insert("note".into(), json!("extra"));
    let mut number: BTreeMap<String, Value> = serde_json::from_slice(&valid_bytes).unwrap();
    number.insert("issued_at_ms".into(), json!(FILED_AT_MS + 4_000));
    let mut missing: BTreeMap<String, Value> = serde_json::from_slice(&valid_bytes).unwrap();
    missing.remove("pairing_id");
    let mut v1: BTreeMap<String, Value> = serde_json::from_slice(&valid_bytes).unwrap();
    v1.remove("elicitation_id");
    v1.insert(
        "correlation".into(),
        json!("5f2c7a19e4d84b03a6c1d9e07b3f8a52"),
    );
    v1.insert("v".into(), json!("ck-config-consent/v1"));
    let duplicate = {
        // The same members with `decision` repeated: the parsed value is
        // canonical, but the bytes are not its canonical form.
        let text = String::from_utf8(valid_bytes.clone()).unwrap();
        text.replacen("{", "{\"decision\":\"declined\",", 1)
            .into_bytes()
    };
    let other_key = SigningKey::from_slice(&[0x33; 32]).unwrap();
    let mut wrong_signer = valid();
    wrong_signer.name = "signature_wrong_key";
    wrong_signer.note = "Signed by a key other than the registered one.";
    wrong_signer.signature = Some(sign(&other_key, &wrong_signer.bytes));
    let mut unsigned = valid();
    unsigned.name = "signature_missing";
    unsigned.note = "No signature with the approval.";
    unsigned.signature = None;
    let mut not_der = valid();
    not_der.name = "signature_not_der";
    not_der.note = "A raw r||s signature instead of DER.";
    let raw: p256::ecdsa::Signature = signing_key().sign(&not_der.bytes);
    not_der.signature = Some(raw.to_bytes().to_vec());
    let mut unpaired = valid();
    unpaired.name = "device_not_paired";
    unpaired.note = "The named phone is not a currently paired, verified phone.";
    unpaired.directory.phone_paired = false;
    let mut repaired = valid();
    repaired.name = "device_stale_pairing";
    repaired.note =
        "The phone was re-paired since it signed: pairing_id is not its current pairing.";
    repaired.directory.current_pairing = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:4".into();
    let mut no_key = valid();
    no_key.name = "key_not_registered";
    no_key.note = "The phone registered no approval key for its current pairing.";
    no_key.directory.key = None;
    let mut wrong_option = valid();
    wrong_option.name = "decision_option_mismatch";
    wrong_option.note = "The statement approves but the person chose the decline option.";
    wrong_option.chosen = "decline";
    vec![
        (
            Case::raw(
                "parse_not_canonical",
                "Pretty-printed instead of JCS bytes.",
                pretty,
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_extra_member",
                "An extra member.",
                serde_jcs::to_vec(&extra).unwrap(),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_missing_member",
                "pairing_id is missing.",
                serde_jcs::to_vec(&missing).unwrap(),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_number_value",
                "issued_at_ms is a JSON number, not a decimal string.",
                serde_jcs::to_vec(&number).unwrap(),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_duplicate_member",
                "A member appears twice.",
                duplicate,
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_wrong_version",
                "v is not ck-config-consent/v3.",
                with_member("v", json!("ck-config-consent/v1")),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_v1_statement",
                "A v1 statement with correlation instead of elicitation_id.",
                serde_jcs::to_vec(&v1).unwrap(),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_time_not_decimal",
                "issued_at_ms has a leading zero.",
                with_member(
                    "issued_at_ms",
                    json!(format!("0{}", statement().issued_at_ms)),
                ),
            ),
            Check::Parse,
        ),
        (
            Case::signed("computer_other", "Signed for another computer.", |s| {
                s.computer = "03".repeat(32)
            }),
            Check::Computer,
        ),
        (
            Case::signed(
                "binding_wrong_plan",
                "plan_digest names another plan.",
                |s| {
                    s.plan_digest =
                        "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                            .into()
                },
            ),
            Check::Binding,
        ),
        (
            Case::signed(
                "binding_wrong_elicitation_id",
                "elicitation_id names another card.",
                |s| s.elicitation_id = "el_config_approval_2".into(),
            ),
            Check::Binding,
        ),
        (
            Case::signed(
                "binding_wrong_revision",
                "base_revision is not the plan's.",
                |s| s.base_revision = "8".into(),
            ),
            Check::Binding,
        ),
        (unpaired, Check::Device),
        (repaired, Check::Device),
        (no_key, Check::Key),
        (wrong_signer, Check::Signature),
        (unsigned, Check::Signature),
        (not_der, Check::Signature),
        (
            Case::signed(
                "time_stale",
                "Issued more than 30 s before the card was filed.",
                |s| s.issued_at_ms = FILED_AT_MS - CLOCK_SKEW_MS - 1,
            ),
            Check::Time,
        ),
        (
            Case::signed(
                "time_future",
                "Issued more than 30 s after the card expired.",
                |s| s.issued_at_ms = FILED_AT_MS + LIFETIME_MS + CLOCK_SKEW_MS + 1,
            ),
            Check::Time,
        ),
        (
            Case::signed(
                "decision_declined",
                "The statement declines although the person chose approve.",
                |s| s.approved = false,
            ),
            Check::Decision,
        ),
        (wrong_option, Check::Decision),
        (
            Case::signed(
                "round_mismatch",
                "The statement names another card round.",
                |s| s.round = 1,
            ),
            Check::Round,
        ),
        (
            Case::raw(
                "parse_v2_statement",
                "A v2 statement cannot bind the card round.",
                with_member("v", json!("ck-config-consent/v2")),
            ),
            Check::Parse,
        ),
        (
            Case::raw(
                "parse_round_not_decimal",
                "round has a leading zero.",
                with_member("round", json!("00")),
            ),
            Check::Parse,
        ),
    ]
}

#[test]
fn a_valid_approval_passes_every_check() {
    assert_eq!(valid().verdict(), Ok(()));
}

#[test]
fn issued_at_may_sit_exactly_on_either_skew_bound() {
    for issued in [
        FILED_AT_MS - CLOCK_SKEW_MS,
        FILED_AT_MS + LIFETIME_MS + CLOCK_SKEW_MS,
    ] {
        let case = Case::signed("bound", "", |s| s.issued_at_ms = issued);
        assert_eq!(case.verdict(), Ok(()), "issued_at_ms {issued}");
    }
}

/// One test per check, so disabling a check turns exactly its own test red.
fn assert_refusals(check: Check) {
    let cases: Vec<_> = refusals()
        .into_iter()
        .filter(|(_, expected)| *expected == check)
        .collect();
    assert!(!cases.is_empty());
    for (case, expected) in cases {
        assert_eq!(case.verdict(), Err(expected), "{}", case.name);
    }
}

#[test]
fn refuses_a_statement_that_fails_the_strict_parse() {
    assert_refusals(Check::Parse);
    let unknown = Case::raw(
        "parse_unknown_decision",
        "",
        with_member("decision", json!("other")),
    );
    assert_eq!(valid().verdict(), Ok(()));
    assert_eq!(unknown.verdict(), Err(Check::Parse));
}

#[test]
fn refuses_a_statement_for_another_computer() {
    assert_refusals(Check::Computer);
}

#[test]
fn refuses_a_statement_bound_to_another_card() {
    assert_refusals(Check::Binding);
}

#[test]
fn refuses_a_statement_bound_to_another_round() {
    assert_refusals(Check::Round);
}

#[test]
fn a_round_two_approval_passes() {
    assert_eq!(round_two().verdict(), Ok(()));
}

fn round_two() -> Case {
    let mut case = Case::signed(
        "round_two_approval",
        "An approval after two reopenings; accepted.",
        |s| s.round = 2,
    );
    case.round = 2;
    case
}

#[test]
fn refuses_a_phone_that_is_not_currently_paired() {
    assert_refusals(Check::Device);
}

#[test]
fn refuses_a_phone_without_a_registered_key() {
    assert_refusals(Check::Key);
}

#[test]
fn refuses_a_signature_that_does_not_verify() {
    assert_refusals(Check::Signature);
}

#[test]
fn refuses_a_statement_issued_outside_the_card_lifetime() {
    assert_refusals(Check::Time);
}

#[test]
fn refuses_a_decision_that_is_not_the_chosen_approval() {
    assert_refusals(Check::Decision);
}

#[test]
fn each_check_reports_one_of_cingulates_codes() {
    let allowed = ["time", "plan", "decision", "signature", "key"];
    for (check, code) in [
        (Check::Parse, "signature"),
        (Check::Computer, "plan"),
        (Check::Binding, "plan"),
        (Check::Round, "plan"),
        (Check::Device, "key"),
        (Check::Key, "key"),
        (Check::Signature, "signature"),
        (Check::Time, "time"),
        (Check::Decision, "decision"),
    ] {
        assert_eq!(check.report_code(), Some(code), "{}", check.name());
        assert!(allowed.contains(&code));
    }
}

#[test]
fn registration_accepts_only_uncompressed_p256_keys() {
    let key = public_key(&signing_key());
    assert_eq!(uncompressed_p256_key(&key), Some(key));
    let compressed = VerifyingKey::from(&signing_key()).to_encoded_point(true);
    assert_eq!(uncompressed_p256_key(compressed.as_bytes()), None);
    let mut off_curve = key;
    off_curve[64] ^= 1;
    assert_eq!(uncompressed_p256_key(&off_curve), None);
    assert_eq!(uncompressed_p256_key(&key[..64]), None);
}

const VECTOR_DIR: &str = "../../test-vectors/config-consent-v3";

/// The published statement vectors, generated by these checks. Regenerate
/// with `UPDATE_CONFIG_CONSENT_VECTORS=1 cargo test -p fed-runtime --lib
/// consent_statement::tests::vectors_match_production`.
#[test]
fn vectors_match_production() {
    let key = signing_key();
    let mut cases = Vec::new();
    let mut push = |case: &Case, verdict: Result<(), Check>| {
        match (verdict, case.proof(&case.directory)) {
            (Ok(()), Ok(proof)) => {
                assert_eq!(proof.statement, case.bytes);
                assert_eq!(Some(&proof.signature), case.signature.as_ref());
                assert_eq!(
                    hex::encode(proof.key_sha256),
                    key_fingerprint(&public_key(&key))
                );
            }
            (Err(expected), Err(actual)) => assert_eq!(actual, expected, "{}", case.name),
            (verdict, proof) => panic!("{}: reply {verdict:?}, proof {proof:?}", case.name),
        }
        let mut value = json!({
            "name": case.name,
            "note": case.note,
            "chosen_option": case.chosen,
            "statement_b64url": URL_SAFE_NO_PAD.encode(&case.bytes),
            "signature_b64url": case.signature.as_ref().map(|bytes| URL_SAFE_NO_PAD.encode(bytes)),
            "phone_paired": case.directory.phone_paired,
            "current_pairing_id": case.directory.current_pairing,
            "key_registered": case.directory.key.is_some(),
            "card_round": case.round.to_string(),
        });
        match verdict {
            Ok(()) => value["verdict"] = json!("accepted"),
            Err(check) => {
                value["verdict"] = json!("refused");
                value["check"] = json!(check.name());
                value["reason_code"] = json!(check.report_code());
            }
        }
        cases.push(value);
    };
    let valid = valid();
    assert_eq!(valid.verdict(), Ok(()));
    push(&valid, valid.verdict());
    let round_two = round_two();
    assert_eq!(round_two.verdict(), Ok(()));
    push(&round_two, round_two.verdict());
    for (case, expected) in refusals() {
        let verdict = case.verdict();
        assert_eq!(verdict, Err(expected), "{}", case.name);
        push(&case, verdict);
    }
    let card = card();
    let document = json!({
        "version": 3,
        "statement_version": STATEMENT_VERSION,
        "test_key": {
            "warning": "a fixed, publicly known test key; never a real phone's key",
            "private_scalar_hex": hex::encode(TEST_SCALAR),
            "public_key_sec1_b64url": URL_SAFE_NO_PAD.encode(public_key(&key)),
            "fingerprint": key_fingerprint(&public_key(&key)),
        },
        "computer": COMPUTER_HEX,
        "phone": {
            "static_key_hex": PHONE_HEX,
            "device_fingerprint": phone().fingerprint(),
            "pairing_id": PAIRING,
        },
        "card": {
            "elicitation_id": card.elicitation_id,
            "round": card.round.to_string(),
            "plan_digest": card.plan_digest,
            "base_revision": card.base_revision,
            "filed_at_ms": card.filed_at_ms.to_string(),
            "expires_at_ms": card.expires_at_ms.to_string(),
            "clock_skew_ms": CLOCK_SKEW_MS.to_string(),
        },
        "cases": cases,
    });
    let generated = format!("{}\n", serde_json::to_string_pretty(&document).unwrap());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR_DIR);
    use sha2::Digest;
    let mut expected_sums = String::new();
    let updating = std::env::var_os("UPDATE_CONFIG_CONSENT_VECTORS").is_some();
    let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.clone());
    for name in [
        "README.md",
        "statements.json",
        "key-operations.json",
        "filings.json",
    ] {
        let bytes = match name {
            "statements.json" => generated.as_bytes().to_vec(),
            "key-operations.json" | "filings.json" if updating => {
                std::fs::read(output.join(name)).unwrap()
            }
            _ => std::fs::read(dir.join(name)).unwrap(),
        };
        expected_sums.push_str(&format!(
            "{}  {name}\n",
            hex::encode(sha2::Sha256::digest(bytes))
        ));
    }
    if updating {
        // Build checkouts keep tracked files read-only; return generated
        // vectors from an untracked output directory instead.
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("statements.json"), &generated).unwrap();
        std::fs::write(output.join("SHA256SUMS"), &expected_sums).unwrap();
        return;
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("statements.json")).unwrap(),
        generated,
        "regenerate with UPDATE_CONFIG_CONSENT_VECTORS=1"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        expected_sums
    );
}

#[test]
fn verified_proof_uses_the_one_key_lookup_and_redacts_debug() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct OneLookup(Directory, AtomicUsize);

    impl PhoneDirectory for OneLookup {
        fn current_phone(
            &self,
            fingerprint: &str,
        ) -> Result<Option<CurrentPhone>, cortexkit_store::StoreError> {
            self.0.current_phone(fingerprint)
        }

        fn approval_key(
            &self,
            peer: PublicKey,
            pairing_id: &str,
        ) -> Result<Option<ApprovalKey>, cortexkit_store::StoreError> {
            if self.1.fetch_add(1, Ordering::SeqCst) != 0 {
                return Ok(Some(
                    ApprovalKey::parse(&public_key(&SigningKey::from_slice(&[0x5b; 32]).unwrap()))
                        .unwrap(),
                ));
            }
            self.0.approval_key(peer, pairing_id)
        }

        fn any_current_key(&self, _: bool) -> Result<bool, cortexkit_store::StoreError> {
            panic!("the answer check must not use a filing availability check")
        }
    }

    let case = valid();
    let directory = OneLookup(case.directory.clone(), AtomicUsize::new(0));
    let proof = case.proof(&directory).unwrap();
    assert_eq!(directory.1.load(Ordering::SeqCst), 1);
    assert_eq!(
        hex::encode(proof.key_sha256),
        key_fingerprint(&public_key(&signing_key()))
    );
    assert_eq!(format!("{proof:?}"), "VerifiedProof { .. }");
    assert_eq!(format!("{proof:#?}"), "VerifiedProof { .. }");
}
