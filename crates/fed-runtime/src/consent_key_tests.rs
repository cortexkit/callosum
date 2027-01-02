use super::*;
use crate::config_consent::ServiceError;
use crate::consent_statement::{verify, AnsweringSurface, CardBinding, Check};
use crate::store::{
    rdv_cli_begin_pairing_ceremony_for_machine, rdv_cli_confirm_pairing_ceremony_for_device,
    RdvPairingConfirmationOutcome,
};
use cortexkit_approval_statement::settings::{Signer as StatementSigner, Statement};
use p256::ecdsa::{signature::Signer, SigningKey, VerifyingKey};
use std::{sync::Mutex, time::Duration};

#[path = "consent_key_android_tests.rs"]
mod android;
#[path = "tap_key_tests.rs"]
mod tap;

const COMPUTER_HEX: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const INCARNATION: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

#[derive(Default)]
pub(crate) struct RecordingOffers(
    Mutex<Vec<(ApproverKey, Option<PublicKey>)>>,
    /// What the service says about every key.
    pub(crate) Mutex<Option<&'static str>>,
    /// The last key that a standing query asked about, and its device.
    pub(crate) Mutex<Option<(String, Option<String>)>>,
);

impl RecordingOffers {
    pub(crate) fn take(&self) -> Vec<ApproverKey> {
        self.take_with_adder()
            .into_iter()
            .map(|(offer, adder)| {
                assert_eq!(adder, None);
                offer
            })
            .collect()
    }

    pub(crate) fn take_with_adder(&self) -> Vec<(ApproverKey, Option<PublicKey>)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

#[async_trait::async_trait]
impl LiveApproverOffers for RecordingOffers {
    async fn before_registration(&self) -> bool {
        true
    }
    async fn offer_live(
        &self,
        device: ApproverKey,
        added_by: Option<PublicKey>,
        live: &(dyn Fn() -> bool + Send + Sync),
    ) {
        assert!(live(), "a closed route cannot offer a key");
        self.0.lock().unwrap().push((device, added_by));
    }
    async fn standing(&self, key: &str, device: Option<&str>) -> Option<&'static str> {
        *self.2.lock().unwrap() = Some((key.into(), device.map(Into::into)));
        *self.1.lock().unwrap()
    }
}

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
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: "callosum".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        drop(FedStore::open(&descriptor).unwrap());
        let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
        conn.execute(
            "UPDATE fed_identity SET incarnation = ?1 WHERE id = 0",
            [INCARNATION],
        )
        .unwrap();
        drop(conn);
        let store = Arc::new(FedStore::open(&descriptor).unwrap());
        let phone = PublicKey::from_hex(&"02".repeat(32)).unwrap();
        let fixture = Self {
            keys: ConsentKeys::new(
                Arc::clone(&store),
                PublicKey::from_hex(COMPUTER_HEX).unwrap(),
            ),
            root,
            store,
            phone,
        };
        fixture.pair();
        fixture
    }

    fn pair(&self) {
        let path = self.root.join("store.db");
        rdv_cli_begin_pairing_ceremony_for_machine(&path, self.phone, i64::MAX as u64, None)
            .unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&path, self.phone, None, "phone").unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }

    fn reply(&self, mut value: Value) -> Value {
        value["computer"] = json!(COMPUTER_HEX);
        value["device_fingerprint"] = json!(self.phone.fingerprint());
        value["pairing_id"] = json!(format!("{INCARNATION}:1"));
        value
    }

    async fn call(&self, body: Value, notices: &Arc<Notices>) -> (bool, Value) {
        let outcome = self
            .keys
            .serve(
                self.phone,
                self.store
                    .roster_ceremony_counter(self.phone)
                    .unwrap()
                    .and_then(|counter| counter.try_into().ok()),
                "Test iPhone",
                &serde_json::to_vec(&body).unwrap(),
                Arc::clone(notices) as Arc<dyn ModuleService>,
                None,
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
                code: Some("store_error".into()),
                message: "not saved".into(),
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

#[tokio::test]
async fn paired_approval_key_standing_vectors_match_production() {
    let recorded = standing_samples();
    let mut fixture = Fixture::new("standing");
    let offers = Arc::new(RecordingOffers::default());
    fixture.keys = ConsentKeys::new(
        Arc::clone(&fixture.store),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
    )
    .with_approvers(Arc::clone(&offers) as Arc<dyn LiveApproverOffers>);
    let notices = Arc::new(Notices::default());
    let query = || json!({"method": STANDING_OPERATION, "params": {}});

    *offers.1.lock().unwrap() = Some("not_listed");
    let (ok, reply) = fixture.call(query(), &notices).await;
    assert!(ok);
    assert_eq!(reply, recorded["paired"]["no_key"]);
    assert_eq!(*offers.2.lock().unwrap(), None, "nothing to ask about");

    let invalid = |method| json!({"method": method, "params": {"extra": true}});
    let refused = fixture.call(invalid(STANDING_OPERATION), &notices).await;
    assert!(!refused.0);
    assert_eq!(refused.1["code"], "tap_key_invalid");
    assert_eq!(
        refused,
        fixture
            .call(invalid(crate::tap_key::STATUS), &notices)
            .await
    );

    assert!(fixture.call(register(&public_key(1)), &notices).await.0);
    for (name, standing) in [
        ("counts", Some("counts")),
        ("waits", Some("waits")),
        ("not_listed", Some("not_listed")),
        ("not_known", None),
    ] {
        *offers.1.lock().unwrap() = standing;
        let (ok, reply) = fixture.call(query(), &notices).await;
        assert!(ok);
        assert_eq!(reply, recorded["paired"][name], "{name}");
        let asked = offers.2.lock().unwrap().take();
        let mine = key_fingerprint(&public_key(1));
        assert_eq!(asked, Some((mine, Some("02".repeat(32)))));
    }
    fixture.keys = ConsentKeys::new(Arc::clone(&fixture.store), fixture.keys.computer);
    assert_eq!(
        fixture.call(query(), &notices).await,
        (true, recorded["paired"]["not_known"].clone()),
        "no approver handle"
    );
}

pub(crate) fn standing_samples() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/approval-key-standing-v1/cases.json"
    ))
    .unwrap()
}

fn register(key: &[u8]) -> Value {
    json!({"method": REGISTER_OPERATION, "params": {"public_key": URL_SAFE_NO_PAD.encode(key)}})
}

fn status() -> Value {
    json!({"method": STATUS_OPERATION, "params": {}})
}

#[tokio::test]
async fn status_reply_builds_a_statement_the_verifier_accepts() {
    let fixture = Fixture::new("round-trip");
    let notices = Arc::<Notices>::default();
    let key = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    assert!(fixture.call(register(&public_key(0x5a)), &notices).await.0);
    let (ok, reply) = fixture.call(status(), &notices).await;
    assert!(ok);
    let card = CardBinding {
        decline_only: false,
        elicitation_id: "el_round_trip".into(),
        round: 0,
        plan_digest: format!("sha256:{}", "ab".repeat(32)),
        base_revision: "7".into(),
        filed_at_ms: 1_763_100_000_000,
        expires_at_ms: 1_763_100_300_000,
    };
    let device_fingerprint = reply["device_fingerprint"].as_str().unwrap();
    let mut statement = Statement {
        computer: reply["computer"].as_str().unwrap().into(),
        signer: StatementSigner::Paired {
            device_fingerprint: device_fingerprint.into(),
            pairing_id: reply["pairing_id"].as_str().unwrap().into(),
        },
        elicitation_id: card.elicitation_id.clone(),
        round: card.round,
        plan_digest: card.plan_digest.clone(),
        base_revision: card.base_revision.clone(),
        approved: true,
        issued_at_ms: card.filed_at_ms + 2_000,
    };
    let directory = crate::config_consent::StoreDirectory::new(Arc::clone(&fixture.store));
    let verdict = |statement: &Statement| {
        let bytes = statement.to_bytes();
        let signature: p256::ecdsa::Signature = key.sign(&bytes);
        verify(
            &bytes,
            Some(signature.to_der().as_bytes()),
            "approve",
            Some(AnsweringSurface::Paired(device_fingerprint.into())),
            COMPUTER_HEX,
            &card,
            &directory,
        )
    };
    assert_eq!(verdict(&statement), Ok(()));
    // Restoring paired-device trust mints a new store incarnation, but
    // ceremony counters can repeat. The counter alone cannot name a pairing.
    statement.signer = StatementSigner::Paired {
        device_fingerprint: device_fingerprint.into(),
        pairing_id: "1".into(),
    };
    assert_eq!(verdict(&statement), Err(Check::Device));
}

#[tokio::test]
async fn vectors_match_production() {
    let fixture = Fixture::new("vectors");
    let notices = Arc::<Notices>::default();
    let mut cases = Vec::new();
    for (name, request) in [
        ("status_none", status()),
        ("register", register(&public_key(0x5a))),
        ("register_same_key", register(&public_key(0x5a))),
        ("status_registered", status()),
        ("register_replacement", register(&public_key(0x33))),
    ] {
        let (ok, mut reply) = fixture.call(request.clone(), &notices).await;
        assert!(ok, "{name}: {reply}");
        assert_eq!(reply["pairing_id"], json!(format!("{INCARNATION}:1")));
        if name == "status_registered" {
            normalize_fleet_time(&mut reply, 100);
        }
        cases.push(json!({"name": name, "request": request, "reply": reply}));
    }
    fixture.pair();
    for (name, request, state) in [
        ("status_after_repair", status(), "none"),
        (
            "register_after_repair",
            register(&public_key(0x5a)),
            "registered",
        ),
        ("status_reregistered", status(), "registered"),
    ] {
        let (ok, mut reply) = fixture.call(request.clone(), &notices).await;
        assert!(ok, "{name}: {reply}");
        assert_eq!(reply["state"], json!(state));
        assert_eq!(reply["pairing_id"], json!(format!("{INCARNATION}:2")));
        assert_eq!(reply.get("fingerprint").is_none(), state == "none");
        if name == "status_reregistered" {
            normalize_fleet_time(&mut reply, 200);
        }
        cases.push(json!({"name": name, "request": request, "reply": reply}));
    }
    let mut legacy_cases = cases.clone();
    for case in &mut legacy_cases {
        strip_fleet_for_legacy_vector(&mut case["reply"]);
    }
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "version": 3,
            "computer": COMPUTER_HEX,
            "phone_static_key_hex": fixture.phone.to_hex(),
            "cases": legacy_cases,
        }))
        .unwrap()
    );
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/config-consent-v3");
    if std::env::var_os("UPDATE_CONFIG_CONSENT_VECTORS").is_some() {
        let output = std::env::var_os("CONFIG_CONSENT_VECTOR_OUTPUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| dir.clone());
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("key-operations.json"), &generated).unwrap();
        return;
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("key-operations.json")).unwrap(),
        generated
    );

    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "version": 6,
            "computer": COMPUTER_HEX,
            "phone_static_key_hex": fixture.phone.to_hex(),
            "cases": cases,
        }))
        .unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/config-consent-v6/key-operations.json");
    if let Some(output) = std::env::var_os("WRITE_CONSENT_KEY_V6_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

fn normalize_fleet_time(reply: &mut Value, synthetic_ms: u64) {
    assert_eq!(reply["fleet_records"], true);
    assert!(reply["fleet_since_ms"].is_u64());
    reply["fleet_since_ms"] = json!(synthetic_ms);
}

#[tokio::test]
async fn register_then_status_reports_the_fingerprint() {
    let fixture = Fixture::new("register");
    let notices = Arc::<Notices>::default();
    assert_eq!(
        fixture.call(status(), &notices).await,
        (true, fixture.reply(json!({"state": "none"})))
    );
    let key = public_key(1);
    let fingerprint = key_fingerprint(&key);
    assert_eq!(
        fixture.call(register(&key), &notices).await,
        (
            true,
            fixture.reply(json!({"state": "registered", "fingerprint": fingerprint}))
        )
    );
    assert_eq!(
        fixture.call(register(&key), &notices).await,
        (
            true,
            fixture.reply(json!({"state": "already_registered", "fingerprint": fingerprint}))
        )
    );
    let (ok, mut registered) = fixture.call(status(), &notices).await;
    normalize_fleet_time(&mut registered, 100);
    assert_eq!(
        (ok, registered),
        (
            true,
            fixture.reply(json!({"state": "registered", "fingerprint": fingerprint,
                "fleet_records": true, "fleet_since_ms": 100}))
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
    let notices = Arc::<Notices>::default();
    fixture.call(register(&public_key(1)), &notices).await;
    let replacement = public_key(2);
    assert_eq!(
        fixture.call(register(&replacement), &notices).await,
        (
            true,
            fixture
                .reply(json!({"state": "replaced", "fingerprint": key_fingerprint(&replacement)}))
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
                "client_id": posted[0].1["client_id"],
            })
        )]
    );
}

#[tokio::test]
async fn a_failed_notice_never_undoes_the_replacement() {
    let fixture = Fixture::new("notice-fails");
    let notices = Arc::new(Notices {
        fail: true,
        ..Notices::default()
    });
    fixture.call(register(&public_key(1)), &notices).await;
    let replacement = public_key(2);
    assert!(fixture.call(register(&replacement), &notices).await.0);
    let posted = notices.posted.lock().unwrap()[0].1.clone();
    assert_eq!(
        fixture.store.waiting_notices().unwrap(),
        [posted],
        "the person still has to hear of it"
    );
    let (ok, mut reply) = fixture.call(status(), &notices).await;
    normalize_fleet_time(&mut reply, 100);
    assert_eq!(
        (ok, reply),
        (
            true,
            fixture.reply(
                json!({"state": "registered", "fingerprint": key_fingerprint(&replacement),
                    "fleet_records":true,"fleet_since_ms":100})
            )
        )
    );
}

#[tokio::test]
async fn malformed_keys_and_params_are_refused_and_change_nothing() {
    let fixture = Fixture::new("invalid");
    let notices = Arc::<Notices>::default();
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

#[tokio::test]
async fn a_phone_without_a_pairing_has_no_success_reply() {
    let fixture = Fixture::new("unpaired");
    let notices = Arc::<Notices>::default();
    fixture.store.roster_delete(fixture.phone).unwrap();
    for request in [status(), register(&public_key(1))] {
        let (ok, reply) = fixture.call(request, &notices).await;
        assert!(!ok);
        assert_eq!(reply["code"], json!("consent_key_unavailable"));
    }
}

#[test]
fn only_the_key_operations_on_callosum_management_are_the_carve_out() {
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
    assert!(is_phone_consent_key_call(
        "callosum",
        CallSurfaceKind::Management,
        REMOVE_OPERATION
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

/// The forwarder is the one place a peer call can skip the exposure check.
/// Only the fixed consent-key, presence, phone-management, own-declared-operation
/// and batch-offer lists, and a module's declaration grant, may stand in for exposure.
#[test]
fn only_the_fixed_list_skips_exposure_in_the_forwarder() {
    let source = include_str!("forwarder.rs");
    let production = source.split("\n#[cfg(test)]\nmod tests").next().unwrap();
    let approval_condition = concat!(
        "fn is_approval_operation(module: &str, surface: CallSurfaceKind, name: &str) -> bool {\n",
        "    is_phone_consent_key_call(module, surface, name)\n",
        "        || crate::runtime::phone_management::operation(module, surface, name).is_some()\n",
        "        || (module == MODULE\n",
        "            && surface == CallSurfaceKind::Management\n",
        "            && matches!(\n",
        "                name,\n",
        "                crate::presence::ANSWER | crate::presence::WATCH | crate::presence::REQUEST_STATUS\n",
        "            ))\n",
        "}\n",
    );
    assert_eq!(
        include_str!("consent_key.rs")
            .matches(approval_condition)
            .count(),
        1
    );
    assert_eq!(
        production
            .matches("let approval_call =\n            crate::consent_key::is_approval_operation(")
            .count(),
        1
    );
    assert_eq!(
        production
            .matches(
                "let own_declared_operation_call = phone_switches::is_own_declared_operation_call("
            )
            .count(),
        1
    );
    assert_eq!(
        production
            .matches("let batch_offer = crate::remote_pairing_batch::offer_operation(")
            .count(),
        1
    );
    for guarded in [
        "if !approval_call\n            && !own_declared_operation_call\n            && !batch_offer\n            && !declared\n            && !peer.configured_module(",
        "if !approval_call\n            && !own_declared_operation_call\n            && !batch_offer\n            && !declared\n            && !profile_exposed()\n        {",
        "if call.authority_snapshot.device_access_pending\n            && call.authority_snapshot.effective_verified\n            && !approval_call\n            && !own_declared_operation_call\n            && !batch_offer",
        "if !approval_call\n            && !own_declared_operation_call\n            && !batch_offer\n            && !call\n                .authority_snapshot\n                .device_selects(",
    ] {
        assert_eq!(production.matches(guarded).count(), 1, "{guarded}");
    }
    assert_eq!(
        production
            .matches("let declared = call\n            .authority_snapshot\n            .declaration_fence(")
            .count(),
        1
    );
    // The profile-exposure check runs in one place, through `profile_exposed`.
    assert_eq!(
        production
            .matches("let profile_exposed = || {\n            surface.exposed(")
            .count(),
        1
    );
    // The third use guards the retryable answer for an unread declaration.
    assert_eq!(production.matches("!declared").count(), 3);
    assert_eq!(production.matches("peer.configured_module(").count(), 1);
    assert_eq!(production.matches("surface.exposed(").count(), 1);
    // The device-access readiness and selection gates also exempt each
    // fixed list. Its predicate is called by the default dispatch
    // refusal as well as by the binding.
    assert_eq!(production.matches("is_approval_operation(").count(), 2);
    // Includes the unread-declaration guard, which exempts the fixed list too,
    // and the guard that refuses a declared-pure call whose mutability no
    // local catalog can confirm: the consent-key, presence,
    // own-declared-operation and batch-offer lists answer mutability themselves.
    // This module answers these operations itself, so they never open a
    // route to another module the daemon runs.
    assert_eq!(
        production.matches("let relay_target = if approval_call || own_declared_operation_call || batch_offer {\n            None\n        } else {").count(),
        1
    );
    assert_eq!(production.matches("approval_call").count(), 11);
    assert_eq!(
        production
            .matches("is_own_declared_operation_call(")
            .count(),
        2
    );
    assert_eq!(
        production.matches("own_declared_operation_call").count(),
        12
    );
    assert_eq!(production.matches("batch_offer").count(), 14);
}
#[tokio::test]
async fn desktop_app_status_vectors_match_production() {
    let mut fixture = Fixture::new("desktop-vectors");
    let offers = Arc::new(RecordingOffers::default());
    *offers.1.lock().unwrap() = Some("counts");
    fixture.keys =
        ConsentKeys::new(Arc::clone(&fixture.store), fixture.keys.computer).with_approvers(offers);
    let notices = Arc::<Notices>::default();
    let mut cases = Vec::new();
    for (name, request) in [
        ("status_none", status()),
        ("register", register(&public_key(0x5a))),
        ("register_same_key", register(&public_key(0x5a))),
        ("status_registered", status()),
        ("register_replacement", register(&public_key(0x33))),
    ] {
        let (ok, mut reply) = fixture.call(request.clone(), &notices).await;
        assert!(ok, "{name}: {reply}");
        assert_eq!(reply["pairing_id"], json!(format!("{INCARNATION}:1")));
        if name == "status_registered" {
            normalize_fleet_time(&mut reply, 100);
        }
        cases.push(json!({"name": name, "request": request, "reply": reply}));
    }
    fixture.pair();
    for (name, request, state) in [
        ("status_after_repair", status(), "none"),
        (
            "register_after_repair",
            register(&public_key(0x5a)),
            "registered",
        ),
        ("status_reregistered", status(), "registered"),
    ] {
        let (ok, mut reply) = fixture.call(request.clone(), &notices).await;
        assert!(ok, "{name}: {reply}");
        assert_eq!(reply["state"], json!(state));
        assert_eq!(reply["pairing_id"], json!(format!("{INCARNATION}:2")));
        assert_eq!(reply.get("fingerprint").is_none(), state == "none");
        if name == "status_reregistered" {
            normalize_fleet_time(&mut reply, 200);
        }
        cases.push(json!({"name": name, "request": request, "reply": reply}));
    }
    let app = PublicKey::from_hex(&"03".repeat(32)).unwrap();
    let voucher_first = PublicKey::from_hex(&"04".repeat(32)).unwrap();
    let voucher_second = PublicKey::from_hex(&"05".repeat(32)).unwrap();
    let db_path = fixture.root.join("store.db");
    for (peer, class) in [
        (app, "app"),
        (voucher_first, "computer"),
        (voucher_second, "computer"),
    ] {
        rdv_cli_begin_pairing_ceremony_for_machine(&db_path, peer, i64::MAX as u64, None).unwrap();
        assert_eq!(
            rdv_cli_confirm_pairing_ceremony_for_device(&db_path, peer, None, class).unwrap(),
            RdvPairingConfirmationOutcome::Granted
        );
    }
    for voucher in [voucher_first, voucher_second] {
        let (generation, expected) = fixture
            .store
            .remote_pair_permission(voucher)
            .unwrap()
            .unwrap();
        assert!(fixture
            .store
            .remote_pair_permission_set(
                voucher,
                generation,
                expected,
                crate::store::RemotePairPermission {
                    phone: false,
                    app: true,
                    computer: false,
                    one_app: false,
                },
            )
            .unwrap());
    }
    let approval_bytes = public_key(0x77);
    let approval_key = crate::approval_public_key::ApprovalKey::parse(&approval_bytes).unwrap();
    let fingerprint = key_fingerprint(&approval_bytes);
    let app_counter_value: u64 = fixture
        .store
        .roster_ceremony_counter(app)
        .unwrap()
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(app_counter_value, 3, "app pairs after the phone repair");
    let app_pairing = format!("{INCARNATION}:3");
    let mut desktop = Vec::new();
    let (ok, reply) = fixture.app_call(app, &notices).await;
    assert!(ok, "desktop_status_none: {reply}");
    assert_eq!(reply["state"], json!("none"));
    assert_eq!(reply["pairing_id"], json!(app_pairing));
    assert_eq!(reply["device_fingerprint"], json!(app.fingerprint()));
    assert!(reply.get("source").is_none());
    desktop.push(json!({"name": "desktop_status_none", "request": status(), "reply": reply}));
    let (generation, _) = fixture
        .store
        .remote_pair_permission(voucher_first)
        .unwrap()
        .unwrap();
    assert!(fixture
        .store
        .approval_key_vouch(
            voucher_first,
            generation,
            [1; 16],
            *app.as_bytes(),
            Some(&approval_key),
            || true,
        )
        .unwrap()
        .is_some());
    let (ok, mut reply) = fixture.app_call(app, &notices).await;
    assert!(ok, "desktop_status_vouched: {reply}");
    assert_eq!(reply["state"], json!("registered"));
    assert_eq!(reply["fingerprint"], json!(fingerprint));
    assert!(reply.get("source").is_none());
    normalize_fleet_time(&mut reply, 300);
    assert_eq!(reply["pairing_id"], json!(app_pairing));
    desktop.push(json!({"name": "desktop_status_vouched", "request": status(), "reply": reply}));
    let (generation, expected) = fixture
        .store
        .remote_pair_permission(voucher_first)
        .unwrap()
        .unwrap();
    assert!(fixture
        .store
        .remote_pair_permission_set(
            voucher_first,
            generation,
            expected,
            crate::store::RemotePairPermission {
                phone: false,
                app: false,
                computer: false,
                one_app: false,
            },
        )
        .unwrap());
    let removed = fixture
        .store
        .approval_key_removed_after(&fingerprint)
        .unwrap()
        .unwrap();
    let (ok, reply) = fixture.app_call(app, &notices).await;
    assert!(ok, "desktop_status_unvouched: {reply}");
    assert_eq!(reply["state"], json!("registered"));
    assert_eq!(reply["fingerprint"], json!(fingerprint));
    assert_eq!(reply["fleet_records"], json!(false));
    assert_eq!(reply["fleet_since_ms"], Value::Null);
    assert!(reply.get("source").is_none());
    desktop.push(json!({"name": "desktop_status_unvouched", "request": status(), "reply": reply}));
    // Only the computer that added the app may vouch for it now that it has a key.
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute(
            "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
             VALUES (?1, 3, ?2, 0)",
            [app.to_hex(), voucher_second.to_hex()],
        )
        .unwrap();
    let (generation, _) = fixture
        .store
        .remote_pair_permission(voucher_second)
        .unwrap()
        .unwrap();
    assert!(fixture
        .store
        .approval_key_vouch(
            voucher_second,
            generation,
            [2; 16],
            *app.as_bytes(),
            Some(&approval_key),
            || true,
        )
        .unwrap()
        .is_some());
    let (ok, mut reply) = fixture.app_call(app, &notices).await;
    assert!(ok, "desktop_status_revouched: {reply}");
    assert_eq!(reply["state"], json!("registered"));
    assert_eq!(reply["fingerprint"], json!(fingerprint));
    assert_eq!(reply["fleet_records"], json!(true));
    let restarted = reply["fleet_since_ms"].as_u64().unwrap();
    assert!(
        restarted > removed,
        "revouch restarts after the recorded removal"
    );
    reply["fleet_since_ms"] = json!(400);
    assert!(reply.get("source").is_none());
    desktop.push(json!({"name": "desktop_status_revouched", "request": status(), "reply": reply}));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE consent_keys SET vouched_by = NULL WHERE peer_pubkey_hex = ?1",
            [app.to_hex()],
        )
        .unwrap();
    }
    let (ok, reply) = fixture.app_call(app, &notices).await;
    assert!(ok, "desktop_status_no_voucher: {reply}");
    assert_eq!(reply["state"], json!("registered"));
    assert_eq!(reply["fingerprint"], json!(fingerprint));
    assert_eq!(reply["fleet_records"], json!(false));
    assert_eq!(reply["fleet_since_ms"], Value::Null);
    assert!(reply.get("source").is_none());
    desktop.push(json!({"name": "desktop_status_no_voucher", "request": status(), "reply": reply}));
    cases.extend(desktop);
    let generated = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "version": 6.1,
            "computer": COMPUTER_HEX,
            "phone_static_key_hex": fixture.phone.to_hex(),
            "cases": cases,
        }))
        .unwrap()
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/config-consent-v6.1/key-operations.json");
    if let Some(output) = std::env::var_os("WRITE_CONSENT_KEY_V61_VECTORS") {
        std::fs::write(output, generated).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), generated.as_bytes());
    }
}

impl Fixture {
    async fn app_call(&self, app: PublicKey, notices: &Arc<Notices>) -> (bool, Value) {
        let outcome = self
            .keys
            .serve(
                app,
                self.store
                    .roster_ceremony_counter(app)
                    .unwrap()
                    .and_then(|counter| counter.try_into().ok()),
                "Alfonso Desktop",
                &serde_json::to_vec(&status()).unwrap(),
                Arc::clone(notices) as Arc<dyn ModuleService>,
                None,
            )
            .await;
        match outcome {
            DispatchOutcome::Response { body, .. } => {
                (true, serde_json::from_slice(&body).unwrap())
            }
            DispatchOutcome::ModuleError(body) => (false, serde_json::from_slice(&body).unwrap()),
            other => panic!("unexpected app status outcome {other:?}"),
        }
    }
}

/// Core's notice route while Core is not answering.
struct StuckNotices(tokio::sync::mpsc::UnboundedSender<Value>);

#[async_trait::async_trait]
impl ModuleService for StuckNotices {
    async fn call(&self, _: &str, params: Value, _: Duration) -> Result<Value, ServiceError> {
        self.0.send(params).unwrap();
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_replacement_is_answered_before_its_notice_posts() {
    let fixture = Fixture::new("notice-hangs");
    let presence = PresenceRegistry::new(
        Arc::clone(&fixture.store),
        PublicKey::from_hex(COMPUTER_HEX).unwrap(),
        None,
        crate::forwarder::ServingDrain::new(),
        |_| true,
    );
    let (posted, mut notices) = tokio::sync::mpsc::unbounded_channel();
    let stuck = Arc::new(StuckNotices(posted));
    for (seed, state) in [(1, "registered"), (2, "replaced")] {
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            fixture.keys.serve(
                fixture.phone,
                Some(1),
                "Test iPhone",
                &serde_json::to_vec(&register(&public_key(seed))).unwrap(),
                stuck.clone(),
                Some(&presence),
            ),
        )
        .await
        .expect("the reply waited for the notice");
        let DispatchOutcome::Response { body, .. } = outcome else {
            panic!("unexpected outcome {outcome:?}");
        };
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["state"], state);
    }
    let notice = tokio::time::timeout(Duration::from_secs(30), notices.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        notice["key"],
        format!("consent-key:{}", fixture.phone.fingerprint())
    );
}
