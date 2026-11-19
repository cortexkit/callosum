use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::signature::Signer;
use serde_json::{json, Value as Json};
use x509_cert::der::asn1::BitString;

struct Sample {
    app_id: String,
    key_id: [u8; 32],
    attestation: Vec<u8>,
    assertions: Vec<Vec<u8>>,
    pairing_hash: [u8; 32],
    session_hash: [u8; 32],
}

fn sample() -> Sample {
    let raw: Json = serde_json::from_str(include_str!(
        "../../../../test-vectors/app-attest-v1/sample-323.json"
    ))
    .unwrap();
    let decode = |s: &Json| URL_SAFE_NO_PAD.decode(s.as_str().unwrap()).unwrap();
    let h = Sha256::digest(b"ck-attest-vector-h-v1");
    Sample {
        app_id: raw["app_id"].as_str().unwrap().to_owned(),
        key_id: decode(&raw["key_id"]).try_into().unwrap(),
        attestation: decode(&raw["attestation"]),
        assertions: raw["assertions"]
            .as_array()
            .unwrap()
            .iter()
            .map(decode)
            .collect(),
        pairing_hash: pairing_client_data_hash(&h),
        session_hash: session_client_data_hash(&h),
    }
}

fn attest(s: &Sample) -> AttestedKey {
    verify_attestation(
        &s.attestation,
        &s.key_id,
        &s.pairing_hash,
        &s.app_id,
        &RootCa::apple().unwrap(),
    )
    .unwrap()
}

#[test]
fn pinned_root_and_client_data_derivations() {
    assert_eq!(
        hex::encode(Sha256::digest(APPLE_ROOT_CA_DER)),
        "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"
    );
    let s = sample();
    assert_eq!(
        hex::encode(s.pairing_hash),
        "04adea2ece801561117ef55d7d76d3725d7a69c100e06d38261a07978fdfcf03"
    );
    assert_eq!(
        hex::encode(s.session_hash),
        "e10061ef96a1d3aad81184caec1180ee74cbfd611218170a291355bed89f98e3"
    );
}

#[test]
fn production_sample_attestation_and_assertions_with_extensions() {
    let s = sample();
    let key = attest(&s);
    assert_eq!(key.environment, Environment::Production);
    assert_eq!(key.counter, 0);
    assert_eq!(Sha256::digest(key.public_key).as_slice(), s.key_id);
    let attestation = decode_cbor(&s.attestation).unwrap();
    let auth_data = bytes(field(&attestation, "authData").unwrap()).unwrap();
    assert_eq!(auth_data.len(), 228);
    assert_ne!(auth_data[32] & 0x80, 0);
    for (index, assertion) in s.assertions.iter().enumerate() {
        let decoded = decode_cbor(assertion).unwrap();
        let auth = bytes(field(&decoded, "authenticatorData").unwrap()).unwrap();
        assert_eq!(auth.len(), 101);
        assert_ne!(auth[32] & 0x80, 0);
        assert_eq!(
            verify_assertion(
                assertion,
                &key.public_key,
                index as u32,
                &s.session_hash,
                &s.app_id
            ),
            Ok(index as u32 + 1)
        );
        // A prehashed verification skips Apple's second hash and must fail.
        let nonce = Sha256::new()
            .chain_update(auth)
            .chain_update(s.session_hash)
            .finalize();
        let sig =
            p256::ecdsa::Signature::from_der(bytes(field(&decoded, "signature").unwrap()).unwrap())
                .unwrap();
        assert!(p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
            .unwrap()
            .verify_prehash(&nonce, &sig)
            .is_err());
    }
}

fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

fn replace(value: &mut Value, name: &str, new: Value) {
    let pair = value
        .as_map_mut()
        .unwrap()
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some(name))
        .unwrap();
    pair.1 = new;
}

fn changed_auth(input: &[u8], name: &str, offset: usize) -> Vec<u8> {
    let mut value = decode_cbor(input).unwrap();
    let mut auth = bytes(field(&value, name).unwrap()).unwrap().to_vec();
    auth[offset] ^= 1;
    replace(&mut value, name, Value::Bytes(auth));
    encode(&value)
}

fn changed_certificate(input: &[u8], index: usize) -> Vec<u8> {
    let mut value = decode_cbor(input).unwrap();
    let mut statement = field(&value, "attStmt").unwrap().clone();
    let mut chain = field(&statement, "x5c")
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    let mut cert = Certificate::from_der(bytes(&chain[index]).unwrap()).unwrap();
    let mut signature = cert.signature.as_bytes().unwrap().to_vec();
    *signature.last_mut().unwrap() ^= 1;
    cert.signature = BitString::from_bytes(&signature).unwrap();
    chain[index] = Value::Bytes(cert.to_der().unwrap());
    replace(&mut statement, "x5c", Value::Array(chain));
    replace(&mut value, "attStmt", statement);
    encode(&value)
}

fn synthetic_assertion() -> ([u8; 65], Vec<u8>) {
    let key = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let mut auth = Sha256::digest(b"synthetic.app").to_vec();
    auth.push(0); // No ED flag and no extension tail.
    auth.extend_from_slice(&1u32.to_be_bytes());
    let nonce = Sha256::new()
        .chain_update(&auth)
        .chain_update([7; 32])
        .finalize();
    let signature: p256::ecdsa::Signature = key.sign(&nonce);
    let assertion = Value::Map(vec![
        (
            Value::Text("signature".into()),
            Value::Bytes(signature.to_der().as_bytes().to_vec()),
        ),
        (Value::Text("authenticatorData".into()), Value::Bytes(auth)),
    ]);
    (
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap(),
        encode(&assertion),
    )
}

fn different_root() -> RootCa {
    let key = p384::ecdsa::SigningKey::random(&mut p384::elliptic_curve::rand_core::OsRng);
    let mut root = Certificate::from_der(APPLE_ROOT_CA_DER).unwrap();
    root.tbs_certificate
        .subject_public_key_info
        .subject_public_key =
        BitString::from_bytes(key.verifying_key().to_encoded_point(false).as_bytes()).unwrap();
    let signature: p384::ecdsa::Signature = key.sign(&root.tbs_certificate.to_der().unwrap());
    root.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    RootCa::from_der(&root.to_der().unwrap()).unwrap()
}

fn cases() -> Vec<Json> {
    let s = sample();
    let root = RootCa::apple().unwrap();
    let key = attest(&s);
    let mut cases = Vec::new();
    let mut record = |name: &str,
                      inputs: Json,
                      result: Result<(), AttestError>,
                      expected: Result<(), AttestError>| {
        assert_eq!(result, expected, "{name}");
        let outcome = result.map_or_else(|error| error.to_string(), |_| "ok".into());
        cases.push(json!({"name": name, "inputs": inputs, "expected": outcome}));
    };
    let verify_att = |input: &[u8], id: &[u8; 32], hash: &[u8; 32], app: &str, ca: &RootCa| {
        verify_attestation(input, id, hash, app, ca).map(|_| ())
    };
    record(
        "production_attestation",
        json!({"attestation":"sample-323.json#/attestation"}),
        verify_att(&s.attestation, &s.key_id, &s.pairing_hash, &s.app_id, &root),
        Ok(()),
    );
    for (name, index, previous, expected) in [
        ("assertion_1", 0, 0, Ok(())),
        ("assertion_2", 1, 1, Ok(())),
        ("assertion_2_replay", 1, 2, Err(AttestError::Counter)),
        ("assertion_1_rollback", 0, 2, Err(AttestError::Counter)),
    ] {
        record(
            name,
            json!({"assertion":format!("sample-323.json#/assertions/{index}"), "prev_counter":previous}),
            verify_assertion(
                &s.assertions[index],
                &key.public_key,
                previous,
                &s.session_hash,
                &s.app_id,
            )
            .map(|_| ()),
            expected,
        );
    }
    for (name, hash) in [
        ("assertion_pairing_hash", s.pairing_hash),
        (
            "assertion_other_session",
            session_client_data_hash(&[0; 32]),
        ),
    ] {
        record(
            name,
            json!({"assertion":"sample-323.json#/assertions/0", "client_data_hash":hex::encode(hash)}),
            verify_assertion(&s.assertions[0], &key.public_key, 0, &hash, &s.app_id).map(|_| ()),
            Err(AttestError::Signature),
        );
    }
    record(
        "attestation_other_pairing",
        json!({"attestation":"sample-323.json#/attestation", "handshake_hash":"zero32"}),
        verify_att(
            &s.attestation,
            &s.key_id,
            &pairing_client_data_hash(&[0; 32]),
            &s.app_id,
            &root,
        ),
        Err(AttestError::Nonce),
    );
    record(
        "attestation_wrong_app",
        json!({"attestation":"sample-323.json#/attestation", "app_id":"wrong.app"}),
        verify_att(
            &s.attestation,
            &s.key_id,
            &s.pairing_hash,
            "wrong.app",
            &root,
        ),
        Err(AttestError::RpIdHash),
    );
    record(
        "assertion_wrong_app",
        json!({"assertion":"sample-323.json#/assertions/0", "app_id":"wrong.app"}),
        verify_assertion(
            &s.assertions[0],
            &key.public_key,
            0,
            &s.session_hash,
            "wrong.app",
        )
        .map(|_| ()),
        Err(AttestError::RpIdHash),
    );
    record(
        "attestation_wrong_key_id",
        json!({"attestation":"sample-323.json#/attestation", "key_id":"zero32"}),
        verify_att(&s.attestation, &[0; 32], &s.pairing_hash, &s.app_id, &root),
        Err(AttestError::KeyId),
    );
    let flipped = changed_auth(&s.attestation, "authData", 0);
    record(
        "attestation_flipped_auth",
        json!({"attestation":"sample-323.json#/attestation", "flip":"authData[0] ^= 1"}),
        verify_att(&flipped, &s.key_id, &s.pairing_hash, &s.app_id, &root),
        Err(AttestError::Nonce),
    );
    let flipped = changed_auth(&s.assertions[0], "authenticatorData", 0);
    record(
        "assertion_flipped_auth",
        json!({"assertion":"sample-323.json#/assertions/0", "flip":"authenticatorData[0] ^= 1"}),
        verify_assertion(&flipped, &key.public_key, 0, &s.session_hash, &s.app_id).map(|_| ()),
        Err(AttestError::Signature),
    );
    let mut wrong_fmt = decode_cbor(&s.attestation).unwrap();
    replace(&mut wrong_fmt, "fmt", Value::Text("other".into()));
    record(
        "wrong_format",
        json!({"attestation":"sample-323.json#/attestation", "fmt":"other"}),
        verify_att(
            &encode(&wrong_fmt),
            &s.key_id,
            &s.pairing_hash,
            &s.app_id,
            &root,
        ),
        Err(AttestError::Format),
    );
    for (name, input) in [
        ("truncated", &s.attestation[..10]),
        ("garbage", &[0xff, 0xff][..]),
    ] {
        record(
            &format!("attestation_{name}"),
            json!({"source":name}),
            verify_att(input, &s.key_id, &s.pairing_hash, &s.app_id, &root),
            Err(AttestError::Cbor),
        );
        record(
            &format!("assertion_{name}"),
            json!({"source":name}),
            verify_assertion(input, &key.public_key, 0, &s.session_hash, &s.app_id).map(|_| ()),
            Err(AttestError::Cbor),
        );
    }
    record(
        "different_root",
        json!({"attestation":"sample-323.json#/attestation", "root":"generated-self-signed-P384-CA"}),
        verify_att(
            &s.attestation,
            &s.key_id,
            &s.pairing_hash,
            &s.app_id,
            &different_root(),
        ),
        Err(AttestError::CertificateChain),
    );
    for (name, index) in [("leaf_signature", 0), ("intermediate_signature", 1)] {
        record(
            name,
            json!({"attestation":"sample-323.json#/attestation", "flip":format!("x5c[{index}].signature[last] ^= 1")}),
            verify_att(
                &changed_certificate(&s.attestation, index),
                &s.key_id,
                &s.pairing_hash,
                &s.app_id,
                &root,
            ),
            Err(AttestError::CertificateChain),
        );
    }
    let att = decode_cbor(&s.attestation).unwrap();
    let auth = AuthData::parse(bytes(field(&att, "authData").unwrap()).unwrap()).unwrap();
    let (production, _) = auth.attested_fields().unwrap();
    record(
        "production_aaguid",
        json!({"aaguid":"sample-323.json#/attestation/authData[37..53]"}),
        classify_aaguid(production).map(|env| assert_eq!(env, Environment::Production)),
        Ok(()),
    );
    let mut development = auth.data.to_vec();
    development[37..53].copy_from_slice(b"appattestdevelop");
    let parsed = AuthData::parse(&development).unwrap();
    let (aaguid, _) = parsed.attested_fields().unwrap();
    record(
        "development_aaguid",
        json!({"aaguid":"appattestdevelop"}),
        classify_aaguid(aaguid).map(|env| assert_eq!(env, Environment::Development)),
        Ok(()),
    );
    record(
        "unknown_aaguid",
        json!({"aaguid":"zero16"}),
        classify_aaguid(&[0; 16]).map(|_| ()),
        Err(AttestError::Aaguid),
    );
    let (public, assertion) = synthetic_assertion();
    let decoded = decode_cbor(&assertion).unwrap();
    assert_eq!(
        bytes(field(&decoded, "authenticatorData").unwrap())
            .unwrap()
            .len(),
        37
    );
    record(
        "assertion_without_ed",
        json!({"assertion":"generated-P256-signed-37-byte-authData", "client_data_hash":"07*32", "app_id":"synthetic.app"}),
        verify_assertion(&assertion, &public, 0, &[7; 32], "synthetic.app")
            .map(|counter| assert_eq!(counter, 1)),
        Ok(()),
    );
    cases
}

#[test]
fn app_attest_generated_vectors_match() {
    let generated = serde_json::to_string_pretty(&cases()).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/app-attest-v1/cases.json");
    if std::env::var_os("UPDATE_APP_ATTEST_VECTORS").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
}

#[test]
fn malformed_authenticator_fields_and_cbor_are_typed() {
    assert!(matches!(
        AuthData::parse(&[0; 36]),
        Err(AttestError::AuthenticatorData)
    ));
    assert!(matches!(
        AuthData::parse(&[0; 37]).unwrap().attested_fields(),
        Err(AttestError::AuthenticatorData)
    ));
    let mut short = [0; 55];
    short[32] = 0x40;
    short[54] = 32;
    assert!(matches!(
        AuthData::parse(&short).unwrap().attested_fields(),
        Err(AttestError::AuthenticatorData)
    ));
    assert_eq!(decode_cbor(&[0xa0, 0xa0]), Err(AttestError::Cbor));
    let duplicate = Value::Map(vec![
        (
            Value::Text("fmt".into()),
            Value::Text("apple-appattest".into())
        );
        2
    ]);
    assert_eq!(field(&duplicate, "fmt"), Err(AttestError::Cbor));
}

/// The crate ships its own copy of Apple's root so it builds from crates.io;
/// it must stay identical to the published test vectors.
#[test]
fn packaged_apple_root_matches_the_published_vectors() {
    assert_eq!(
        APPLE_ROOT_CA_DER,
        include_bytes!("../../../../test-vectors/app-attest-v1/apple-app-attestation-root-ca.der")
    );
}
