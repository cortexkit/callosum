use super::*;
use crate::config_consent::ServiceError;
use crate::roster::{LocalTrust, RosterEntry};
use p256::ecdsa::{SigningKey, VerifyingKey};
use std::sync::Mutex;

struct Fixture {
    root: std::path::PathBuf,
    store: Arc<FedStore>,
    keys: ConsentKeys,
    phone: PublicKey,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "consent-key-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let store = Arc::new(
            FedStore::open(&cortexkit_store::StorageDescriptor {
                module_id: "callosum".into(),
                storage_namespace: "default".into(),
                isolation: cortexkit_store::Isolation::Module,
                backend: cortexkit_store::StorageBackend::Sqlite {
                    path: root.join("store.db").to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
        );
        let phone = PublicKey::from_hex(&"42".repeat(32)).unwrap();
        store
            .roster_commit(phone, RosterEntry::local(LocalTrust::Verified, 0))
            .unwrap();
        Self {
            keys: ConsentKeys::new(Arc::clone(&store)),
            root,
            store,
            phone,
        }
    }

    async fn call(&self, body: Value, notices: &Notices) -> (bool, Value) {
        let outcome = self
            .keys
            .serve(
                self.phone,
                "Test iPhone",
                &serde_json::to_vec(&body).unwrap(),
                notices,
            )
            .await;
        match outcome {
            DispatchOutcome::Response { body, .. } => {
                (true, serde_json::from_slice(&body).unwrap())
            }
            DispatchOutcome::ModuleError(body) => (false, serde_json::from_slice(&body).unwrap()),
            other => panic!("unexpected outcome {other:?}"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Core's notice route, recording what was posted.
#[derive(Default)]
struct Notices {
    posted: Mutex<Vec<(String, Value)>>,
    fail: bool,
}

#[async_trait::async_trait]
impl ModuleService for Notices {
    async fn call(
        &self,
        method: &str,
        params: Value,
        _timeout: Duration,
    ) -> Result<Value, ServiceError> {
        self.posted
            .lock()
            .unwrap()
            .push((method.to_string(), params));
        if self.fail {
            Err(ServiceError {
                code: Some("notice.module_principal_refused".into()),
                message: "refused".into(),
            })
        } else {
            Ok(json!({"id": 1, "outcome": "created"}))
        }
    }
}

fn public_key(seed: u8) -> [u8; 65] {
    VerifyingKey::from(&SigningKey::from_slice(&[seed; 32]).unwrap())
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap()
}

fn register(key: &[u8]) -> Value {
    json!({"method": REGISTER_OPERATION, "params": {"public_key": URL_SAFE_NO_PAD.encode(key)}})
}

fn status() -> Value {
    json!({"method": STATUS_OPERATION, "params": {}})
}

#[tokio::test]
async fn register_then_status_reports_the_fingerprint() {
    let fixture = Fixture::new("register");
    let notices = Notices::default();
    assert_eq!(
        fixture.call(status(), &notices).await,
        (true, json!({"state": "none"}))
    );
    let key = public_key(1);
    let fingerprint = key_fingerprint(&key);
    assert_eq!(
        fixture.call(register(&key), &notices).await,
        (
            true,
            json!({"state": "registered", "fingerprint": fingerprint})
        )
    );
    assert_eq!(
        fixture.call(register(&key), &notices).await,
        (
            true,
            json!({"state": "already_registered", "fingerprint": fingerprint})
        )
    );
    assert_eq!(
        fixture.call(status(), &notices).await,
        (
            true,
            json!({"state": "registered", "fingerprint": fingerprint})
        )
    );
    assert!(
        notices.posted.lock().unwrap().is_empty(),
        "a first registration or a repeat posts no notice"
    );
}

#[tokio::test]
async fn a_replacement_is_kept_and_announced() {
    let fixture = Fixture::new("replace");
    let notices = Notices::default();
    fixture.call(register(&public_key(1)), &notices).await;
    let replacement = public_key(2);
    assert_eq!(
        fixture.call(register(&replacement), &notices).await,
        (
            true,
            json!({"state": "replaced", "fingerprint": key_fingerprint(&replacement)})
        )
    );
    let posted = notices.posted.lock().unwrap().clone();
    assert_eq!(
        posted,
        [(
            "notice.post".to_string(),
            json!({
                "title": "Test iPhone registered a new approval key",
                "severity": "attention",
                "key": format!("consent-key:{}", fixture.phone.fingerprint()),
            })
        )]
    );
}

#[tokio::test]
async fn a_failed_notice_never_undoes_the_replacement() {
    let fixture = Fixture::new("notice-fails");
    let notices = Notices {
        fail: true,
        ..Notices::default()
    };
    fixture.call(register(&public_key(1)), &notices).await;
    let replacement = public_key(2);
    assert!(fixture.call(register(&replacement), &notices).await.0);
    assert_eq!(notices.posted.lock().unwrap().len(), 1);
    assert_eq!(
        fixture.call(status(), &notices).await,
        (
            true,
            json!({"state": "registered", "fingerprint": key_fingerprint(&replacement)})
        )
    );
}

#[tokio::test]
async fn malformed_keys_and_params_are_refused_and_change_nothing() {
    let fixture = Fixture::new("invalid");
    let notices = Notices::default();
    let key = public_key(1);
    let compressed =
        VerifyingKey::from(&SigningKey::from_slice(&[1; 32]).unwrap()).to_encoded_point(true);
    for body in [
        register(compressed.as_bytes()),
        register(&key[..64]),
        register(&[0x04; 65]),
        json!({"method": REGISTER_OPERATION, "params": {"public_key": base64::engine::general_purpose::STANDARD.encode(key)}}),
        json!({"method": REGISTER_OPERATION, "params": {"public_key": URL_SAFE_NO_PAD.encode(key), "extra": 1}}),
        json!({"method": REGISTER_OPERATION, "params": {}}),
        json!({"method": STATUS_OPERATION, "params": {"extra": 1}}),
    ] {
        let (ok, reply) = fixture.call(body.clone(), &notices).await;
        assert!(!ok, "{body}");
        assert_eq!(reply["code"], json!("consent_key_invalid"), "{body}");
    }
    assert!(fixture.store.consent_key_owners().unwrap().is_empty());
}

#[test]
fn only_the_two_operations_on_callosum_management_are_the_carve_out() {
    assert!(is_phone_consent_key_call(
        "callosum",
        CallSurfaceKind::Management,
        REGISTER_OPERATION
    ));
    assert!(is_phone_consent_key_call(
        "callosum",
        CallSurfaceKind::Management,
        STATUS_OPERATION
    ));
    assert!(!is_phone_consent_key_call(
        "callosum",
        CallSurfaceKind::Tool,
        REGISTER_OPERATION
    ));
    assert!(!is_phone_consent_key_call(
        "claustrum",
        CallSurfaceKind::Management,
        REGISTER_OPERATION
    ));
    assert!(!is_phone_consent_key_call(
        "callosum",
        CallSurfaceKind::Management,
        "callosum.health"
    ));
    assert!(!crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS
        .iter()
        .any(|name| PHONE_CONSENT_KEY_OPERATIONS.contains(name)));
}

#[test]
fn the_caller_rule_needs_a_phone_harness_and_a_verified_release_build() {
    let identity = |harness: &str, build_class: Option<&str>| {
        let mut identity = subc_protocol::BindIdentity::new(harness, "session");
        identity.build_class = build_class.map(str::to_owned);
        identity
    };
    let production = Some(subc_protocol::BUILD_CLASS_PRODUCTION);
    assert!(identity_admits(&identity("fed-phone:ab", production)));
    for (harness, build_class) in [
        ("fed-phone:ab", None),
        ("fed-phone:ab", Some("development")),
        ("fed-sim:ab", production),
        ("fed-computer:ab", production),
        ("fed-unknown:ab", production),
        ("callosum-self", production),
    ] {
        assert!(
            !identity_admits(&identity(harness, build_class)),
            "{harness} {build_class:?}"
        );
    }
}

/// The forwarder is the one place a peer call can skip the exposure check,
/// and only for this fixed list: every exposure-bypassing branch in it names
/// `consent_key_call`, which only `is_phone_consent_key_call` sets.
#[test]
fn only_the_fixed_list_skips_exposure_in_the_forwarder() {
    let source = include_str!("forwarder.rs");
    let production = source.split("\n#[cfg(test)]\nmod tests").next().unwrap();
    assert_eq!(
        production
            .matches("let consent_key_call = crate::consent_key::is_phone_consent_key_call(")
            .count(),
        1
    );
    for guarded in [
        "!consent_key_call\n            && !peer.configured_module(",
        "!consent_key_call\n            && !surface.exposed(",
    ] {
        assert_eq!(production.matches(guarded).count(), 1, "{guarded}");
    }
    assert_eq!(production.matches("peer.configured_module(").count(), 1);
    assert_eq!(production.matches("surface.exposed(").count(), 1);
    // The flag's own uses (set once, the class gate, the two guards, the
    // ledger rule) plus the two calls of the list check: the default
    // dispatch refusal and the flag itself.
    assert_eq!(production.matches("is_phone_consent_key_call(").count(), 2);
    assert_eq!(production.matches("consent_key_call").count(), 7);
}
