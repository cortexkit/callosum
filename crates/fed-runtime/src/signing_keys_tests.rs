use std::sync::Mutex;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;
use cortexkit_fed_client::cortexkit_trust::Purpose;

fn samples() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/account-key-v1/cases.json"
    ))
    .unwrap()
}

fn sample_root(samples: &Value) -> TrustRoot {
    let member = |name: &str| samples["trust"][name].as_str().unwrap();
    root((member("key_id"), member("public_key")))
}

/// The key list of the account service's samples, signed by the test root.
pub(crate) struct SampleKeys;

#[async_trait]
impl SigningKeyList for SampleKeys {
    async fn stored(&self) -> Option<VerifiedKeyList> {
        let samples = samples();
        let list = samples["list"].as_str().unwrap();
        Some(verify(list.as_bytes(), &sample_root(&samples)).unwrap())
    }
    async fn refreshed(&self) -> Option<VerifiedKeyList> {
        self.stored().await
    }
}

/// Add the certificate that [`SampleKeys`] accepts to an active enrollment reply.
pub(crate) fn certify(reply: &mut Value, account: &str) {
    let key = &reply["account_signing_key"];
    let document = format!(
        r#"{{"account_id":"{account}","format":"ck-account-key/v1","key_id":{},"public_key":{}}}"#,
        key["key_id"], key["ed25519_pubkey_hex"],
    );
    // test-vectors/account-key-v1/README.md says how the test keys are made.
    let seed = Sha256::digest("CortexKit example only: account-key/account-key-test-1");
    let mut signed = b"ck-account-key/v1\0".to_vec();
    signed.extend_from_slice(&Sha256::digest(&document));
    let signature = SigningKey::from_bytes(&seed.into()).sign(&signed);
    reply["account_key_certificate"] = json!({
        "document": document, "key_id": "account-key-test-1",
        "signature": hex::encode(signature.to_bytes()),
    });
}

/// The first list, as cortexkit.io served it on 25 December 2026.
#[test]
fn the_built_in_root_signed_cortexkits_list_and_is_not_the_test_root() {
    let built_in = root(CORTEXKIT_ROOT);
    let list = verify(include_bytes!("signing_keys_first_list.json"), &built_in).unwrap();
    assert!(list.for_new(&Purpose::AccountKey, "account-key-1").is_ok());
    let test = sample_root(&samples());
    assert_ne!(built_in.public_key, test.public_key);
    assert!(verify(include_bytes!("signing_keys_first_list.json"), &test).is_err());
}

#[test]
fn only_cortexkits_own_service_has_to_prove_the_accounts_key() {
    for url in [
        crate::settings::SERVICE_URL,
        "wss://RDV.cortexkit.io:443/v1/ws",
        "wss://rdv.cortexkit.io./v1/ws",
        // Without TLS it needs the proof even more.
        "ws://rdv.cortexkit.io/v1/ws",
    ] {
        assert!(is_cortexkit(url), "{url}");
    }
    for url in [
        "ws://127.0.0.1:8080/v1/ws",
        "wss://rdv.example/v1/ws",
        "wss://rdv.cortexkit.io.example/v1/ws",
    ] {
        assert!(!is_cortexkit(url), "{url}");
    }
}

struct Service {
    replies: Mutex<Vec<Result<TrustKeysReply, TrustKeysError>>>,
    asked: Mutex<Vec<bool>>,
}

#[async_trait]
impl KeyListService for Service {
    async fn keys(&self, refresh: bool) -> Result<TrustKeysReply, TrustKeysError> {
        self.asked.lock().unwrap().push(refresh);
        self.replies.lock().unwrap().remove(0)
    }
}

#[tokio::test]
async fn only_a_list_of_the_built_in_root_is_taken_from_the_service() {
    let samples = samples();
    let list = samples["list"].as_str().unwrap().to_owned();
    let refreshed = |envelope: Option<String>, refresh| {
        Ok(TrustKeysReply::new(
            envelope,
            TrustKeysResult::Refreshed { refresh },
        ))
    };
    let replies = vec![
        refreshed(Some(list.clone()), TrustKeysRefresh::Advanced),
        // The service returns what it has, although it found nothing newer.
        refreshed(Some(list.clone()), TrustKeysRefresh::Failed),
        refreshed(None, TrustKeysRefresh::Failed),
        refreshed(Some(list.replace("seq", "sep")), TrustKeysRefresh::Advanced),
        Err(TrustKeysError::Unsupported),
        Err(TrustKeysError::Timeout),
    ];
    let count = replies.len();
    let keys = ServiceKeyList {
        service: Service {
            replies: Mutex::new(replies),
            asked: Mutex::default(),
        },
        root: sample_root(&samples),
    };
    for expected in [true, true, false, false, false, false] {
        assert_eq!(keys.refreshed().await.is_some(), expected);
    }
    assert_eq!(*keys.service.asked.lock().unwrap(), vec![true; count]);

    let mut other = sample_root(&samples);
    other.public_key = SigningKey::from_bytes(&[5; 32]).verifying_key();
    let keys = ServiceKeyList {
        service: Service {
            replies: Mutex::new(vec![refreshed(Some(list), TrustKeysRefresh::Unchanged)]),
            asked: Mutex::default(),
        },
        root: other,
    };
    assert!(keys.stored().await.is_none());
    assert_eq!(*keys.service.asked.lock().unwrap(), [false]);
}
