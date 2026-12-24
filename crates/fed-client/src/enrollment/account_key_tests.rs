use std::sync::Mutex;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_trust::{verify, TrustRoot, VerifyingKey};
use ed25519_dalek::{Signer, SigningKey};
use fed_core::rdv::{approval_wire::parse_certified_enrollment, DecimalString, RawSignedEnvelope};
use serde_json::json;

use super::*;

const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[test]
fn every_sample_of_the_account_service_gets_its_verdict() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/account-key-v1/cases.json"
    ))
    .unwrap();
    let root = TrustRoot {
        key_id: samples["trust"]["key_id"].as_str().unwrap().into(),
        public_key: VerifyingKey::from_bytes(
            &lower_hex(samples["trust"]["public_key"].as_str().unwrap()).unwrap(),
        )
        .unwrap(),
    };
    let list = verify(samples["list"].as_str().unwrap().as_bytes(), &root).unwrap();
    let mut seen = Vec::new();
    for case in samples["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert_eq!(case["reply"]["status"], 200, "{name}");
        let reply =
            parse_certified_enrollment(case["reply"]["body"].as_str().unwrap().as_bytes()).unwrap();
        let EnrollmentSuccess::Active(active) = &reply.reply else {
            panic!("{name}: the reply isn't active");
        };
        let verdict = check(
            active,
            reply.certificate.as_ref(),
            case["account_id"].as_str().unwrap(),
            Some(&list),
        );
        let expected = match case["expected"].as_str().unwrap() {
            "accept" => Ok(()),
            "account_key_unproven" => Err(match case["reason"].as_str().unwrap() {
                "the certificate is missing" => UnprovenReason::Missing,
                "the certificate has a member that does not belong there" => {
                    UnprovenReason::Malformed
                }
                "the list has no key with this id that may certify account keys"
                | "the certifying key is retired" => UnprovenReason::NoActiveKey,
                "the signature does not match the document" => UnprovenReason::BadSignature,
                "the document has a member that does not belong there"
                | "the document has a member twice"
                | "the document is not in canonical form" => UnprovenReason::BadDocument,
                "the document names another account"
                | "the document names another key id than the reply"
                | "the document names another public key than the reply" => {
                    UnprovenReason::Mismatch
                }
                other => panic!("{name}: unknown reason {other}"),
            }),
            other => panic!("{name}: unknown verdict {other}"),
        };
        assert_eq!(verdict, expected, "{name}");
        seen.push(expected.is_ok());
    }
    assert_eq!(seen.len(), 15);
    assert_eq!(seen.iter().filter(|accepted| **accepted).count(), 2);
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn signed(format: &str, document: &str, key: &SigningKey) -> String {
    let mut bytes = format.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(&Sha256::digest(document.as_bytes()));
    hex::encode(key.sign(&bytes).to_bytes())
}

/// A list whose only key is the certifying one, in this state.
fn list(seq: u64, state: &str) -> VerifiedKeyList {
    let root = key(1);
    let document = json!({
        "format": cortexkit_trust::FORMAT, "seq": seq, "issued_at": "2026-12-01T00:00:00Z",
        "keys": [{
            "purpose": "account-key", "key_id": "certifier", "state": state,
            "public_key": hex::encode(key(2).verifying_key().as_bytes()),
        }],
    })
    .to_string();
    let signature = signed(cortexkit_trust::FORMAT, &document, &root);
    let envelope = json!({"document": document, "key_id": "root", "signature": signature});
    let root = TrustRoot {
        key_id: "root".into(),
        public_key: root.verifying_key(),
    };
    verify(envelope.to_string().as_bytes(), &root).unwrap()
}

fn active(token_account: &str) -> ActiveEnrollment {
    let claims = json!({ "account_id": token_account }).to_string();
    ActiveEnrollment {
        enrollment_id: ACCOUNT.into(),
        device_token: format!("{}.seal", URL_SAFE_NO_PAD.encode(claims)),
        token_expires_at_ms: DecimalString::from(2_000_000_000_000),
        account_signing_key: AccountSigningKeyPin {
            key_id: "account".into(),
            ed25519_pubkey_hex: hex::encode(key(3).verifying_key().as_bytes()),
        },
        registry_snapshot: RawSignedEnvelope {
            key_id: "account".into(),
            payload: Value::Null,
            sig_hex: String::new(),
        },
    }
}

fn certificate(reply: &ActiveEnrollment, certifier: &SigningKey) -> Value {
    let document = serde_json::to_string(&Document {
        account_id: ACCOUNT.into(),
        format: FORMAT.into(),
        key_id: reply.account_signing_key.key_id.clone(),
        public_key: reply.account_signing_key.ed25519_pubkey_hex.clone(),
    })
    .unwrap();
    let signature = signed(FORMAT, &document, certifier);
    json!({"document": document, "key_id": "certifier", "signature": signature})
}

#[test]
fn the_device_token_must_be_for_the_account_of_the_sign_in() {
    let list = list(1, "active");
    for (account, expected) in [
        (ACCOUNT, Ok(())),
        ("01ARZ3NDEKTSV4RRFFQ69G5FB0", Err(UnprovenReason::Mismatch)),
    ] {
        let reply = active(account);
        let certificate = certificate(&reply, &key(2));
        assert_eq!(
            check(&reply, Some(&certificate), ACCOUNT, Some(&list)),
            expected
        );
    }
}

struct Lists {
    stored: Option<VerifiedKeyList>,
    refreshed: Option<VerifiedKeyList>,
    asked: Mutex<Vec<&'static str>>,
}

#[async_trait]
impl SigningKeyList for Lists {
    async fn stored(&self) -> Option<VerifiedKeyList> {
        self.asked.lock().unwrap().push("stored");
        self.stored.clone()
    }
    async fn refreshed(&self) -> Option<VerifiedKeyList> {
        self.asked.lock().unwrap().push("refreshed");
        self.refreshed.clone()
    }
}

/// The states of the certifying key in the stored and the newest list, each with
/// the list's sequence.
#[tokio::test]
async fn the_newest_list_is_asked_for_once_and_an_older_one_never_counts() {
    use UnprovenReason::{BadSignature, NoActiveKey};
    type State = Option<(u64, &'static str)>;
    type Case = (State, State, u8, Result<(), UnprovenReason>, bool);
    let cases: [Case; 9] = [
        (Some((2, "active")), None, 2, Ok(()), false),
        (Some((2, "active")), None, 9, Err(BadSignature), false),
        (None, Some((1, "active")), 2, Ok(()), true),
        (None, None, 2, Err(NoActiveKey), true),
        (Some((2, "retired")), None, 2, Err(NoActiveKey), true),
        (
            Some((2, "retired")),
            Some((2, "retired")),
            2,
            Err(NoActiveKey),
            true,
        ),
        (
            Some((2, "retired")),
            Some((1, "active")),
            2,
            Err(NoActiveKey),
            true,
        ),
        (
            Some((2, "compromised")),
            Some((3, "active")),
            2,
            Err(NoActiveKey),
            true,
        ),
        (None, Some((1, "active")), 9, Err(BadSignature), true),
    ];
    for (stored, refreshed, signer, expected, asks) in cases {
        let make = |state: State| state.map(|(seq, state)| list(seq, state));
        let lists = Lists {
            stored: make(stored),
            refreshed: make(refreshed),
            asked: Mutex::default(),
        };
        let reply = active(ACCOUNT);
        let certificate = certificate(&reply, &key(signer));
        let context = format!("stored {stored:?}, newest {refreshed:?}");
        assert_eq!(
            prove(&lists, &reply, Some(&certificate), ACCOUNT).await,
            expected,
            "{context}"
        );
        let asked: &[_] = if asks {
            &["stored", "refreshed"]
        } else {
            &["stored"]
        };
        assert_eq!(*lists.asked.lock().unwrap(), asked, "{context}");
    }
}
