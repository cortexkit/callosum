// Android proofs over real connections: this computer's listener, its peer
// runtime and store, and a phone that signs with the key of a made-up chain.
use super::*;
use crate::{
    android_attest::Refusal,
    android_proof::fixture::{
        approval_chain_with, install_list_source, keep_scripted_list, list_json, passed, passed_as,
        refused, session_signature, trust_test_chains, ScriptedList, APPROVAL_SEED, OTHER_SERIAL,
        SERIAL,
    },
    forwarder::DispatchOutcome,
    runtime::qr_pairing_tests::Fixture,
    store::{PairedDevice, PermissionGroup},
    subc::{ModulePhoneDeclaration, PhoneAudience, PhoneOperation, PhoneOperationSurface},
};
use fed_core::{
    pairing::SessionProof,
    session::{exchange_hello, SessionDriver},
    transport::initiate,
};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};

const WAIT: Duration = Duration::from_secs(30);

struct Computer {
    fixture: Fixture,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    address: std::net::SocketAddr,
    phone: Arc<DeviceKeypair>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Computer {
    /// A computer with one paired device of `class`, serving on a local port.
    async fn with(class: DeviceClass) -> Self {
        Self::with_device(class, DeviceKeypair::generate().unwrap()).await
    }

    async fn with_device(class: DeviceClass, phone: DeviceKeypair) -> Self {
        let fixture = Fixture::new();
        trust_test_chains(&fixture.store);
        let phone = Arc::new(phone);
        let (store, own) = (Arc::clone(&fixture.store), fixture.local.clone());
        crate::store::rdv_cli_begin_pairing_ceremony_for_machine(
            &fixture.path,
            phone.public(),
            unix_now_ms() + 60_000,
            None,
        )
        .unwrap();
        crate::store::rdv_cli_confirm_pairing_ceremony_for_device(
            &fixture.path,
            phone.public(),
            None,
            class.as_str(),
        )
        .unwrap();
        let shared = Arc::new(Shared::for_test(
            own.clone(),
            Profile::parse("{}", own.public()).unwrap(),
            Arc::clone(&store),
            &fixture.dir,
        ));
        shared
            .dispatch
            .install_consent_keys(Arc::new(crate::consent_key::ConsentKeys::new(
                Arc::clone(&store),
                own.public(),
            )));
        shared
            .dispatch
            .set_scripted_outcome(DispatchOutcome::Response {
                body: br#"{"reached":true}"#.to_vec(),
                binary: false,
            });
        shared.dispatch.enable_scripted_target_pins();
        let (_, router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        let router = Arc::new(router);
        let revision = store.device_configuration_revision().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tasks = vec![
            runtime.spawn_device_configuration_changes(revision),
            tokio::spawn(run_listener(
                listener,
                own,
                Vec::new(),
                Arc::clone(&router),
                Default::default(),
                shared.shutdown.clone(),
                Arc::clone(&shared.health),
            )),
        ];
        let key = phone.public();
        store
            .edit_device_configuration(|state| {
                state
                    .groups
                    .insert("phone".into(), PermissionGroup::default());
                state.devices.push(PairedDevice {
                    public_key: key,
                    name: "Example phone".into(),
                    address: None,
                    bind_session: "example".into(),
                    permission_group: Some("phone".into()),
                });
                Ok(())
            })
            .unwrap();
        timeout(WAIT, async {
            while !router.pinned_keys().contains(&key) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the listener knows the phone");
        super::super::catalog::publish_catalog_if_changed(&shared, notes_catalog())
            .await
            .unwrap();
        Self {
            fixture,
            shared,
            runtime,
            address,
            phone,
            tasks,
        }
    }

    fn key(&self) -> PublicKey {
        self.phone.public()
    }

    fn store(&self) -> &Arc<FedStore> {
        &self.fixture.store
    }

    /// Give the phone the proof of [`crate::android_proof::fixture::chain`] in the
    /// state that `list` and then `later` make of it.
    fn prove(&self, list: &[&str], later: Option<&[&str]>) {
        let now = unix_now_ms();
        if !list.is_empty() {
            self.store().android_put_list_for_test(now, list);
        }
        self.store()
            .android_record_for_test(self.key(), &passed(now));
        if let Some(later) = later {
            self.store()
                .android_install_list_for_test(&list_json(later), now)
                .unwrap();
        }
    }

    async fn dial(&self, proof: Option<MakeProof>) -> PhoneSession {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        let mut noise = initiate(&mut stream, self.phone.clone(), self.fixture.local.public())
            .await
            .unwrap();
        let hash = noise.handshake_hash();
        let hello = params(
            "Example phone",
            &uuid::Uuid::new_v4().to_string(),
            &[
                FEATURE_MGMT_V1,
                FEATURE_EFFECTS_V1,
                fed_core::session::FEATURE_SUBSCRIBE_V1,
            ],
            60_000,
        );
        let negotiated = exchange_hello(&mut stream, &mut noise, &hello)
            .await
            .unwrap();
        let incarnation = hello.incarnation.clone();
        let (driver, handle, events) = SessionDriver::new(stream, noise, negotiated, hello);
        let driver = tokio::spawn(driver.run());
        let session = PhoneSession {
            handle,
            events,
            driver,
            incarnation,
            seq: 0,
            catalog: None,
        };
        for frame in proof.map(|make| make(&hash)).unwrap_or_default() {
            let header = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            session
                .send(frame[4..4 + header].to_vec(), Vec::new())
                .await;
        }
        session
    }

    /// The phone's session that signs as a genuine phone does.
    async fn signed(&self) -> PhoneSession {
        self.dial(Some(|hash| vec![session_signature(hash).frame().unwrap()]))
            .await
    }

    fn device(&self) -> Value {
        let read = self.runtime.devices_read().unwrap();
        let fingerprint = self.key().fingerprint();
        read["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|device| device["fingerprint"] == fingerprint.as_str())
            .unwrap()
            .clone()
    }

    /// Keep Google's list from now on. The stored copy is old enough to be
    /// replaced, by one that names the phone's proof.
    fn withdraw_with_the_next_list(&self) -> tokio::task::JoinHandle<()> {
        let old = unix_now_ms() - 25 * 60 * 60 * 1000;
        self.store().android_put_list_for_test(old, &[OTHER_SERIAL]);
        install_list_source(
            self.store(),
            ScriptedList::new([Some(Ok(list_json(&[SERIAL])))]),
        );
        tokio::spawn(keep_scripted_list(
            Arc::clone(self.store()),
            self.shared.shutdown.clone(),
        ))
    }

    async fn close(self) {
        self.shared.shutdown.cancel();
        for task in self.tasks {
            timeout(WAIT, task).await.unwrap().unwrap();
        }
    }
}

/// The first frames of a session, made from its handshake hash.
type MakeProof = fn(&[u8; 32]) -> Vec<Vec<u8>>;

struct PhoneSession {
    handle: SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    driver: tokio::task::JoinHandle<()>,
    incarnation: String,
    seq: u64,
    catalog: Option<Value>,
}

impl PhoneSession {
    async fn send(&self, header_json: Vec<u8>, body: Vec<u8>) {
        self.handle
            .send(OutboundFrame { header_json, body })
            .await
            .unwrap();
    }

    /// The next event, remembering the catalogs on the way.
    async fn next(&mut self) -> SessionEvent {
        let event = timeout(WAIT, self.events.recv())
            .await
            .expect("the session goes on")
            .expect("a closed session says so first");
        if let SessionEvent::CatalogFrame { frame, .. } = &event {
            self.catalog = Some(serde_json::from_slice(&frame.body).unwrap());
        }
        event
    }

    async fn call(&mut self, module: &str, surface: &str, name: &str) -> (CallFrameKind, Value) {
        self.call_with(module, surface, name, json!({})).await
    }

    async fn call_with(
        &mut self,
        module: &str,
        surface: &str,
        name: &str,
        params: Value,
    ) -> (CallFrameKind, Value) {
        self.seq += 1;
        let seq = self.seq;
        let body = if surface == "management" {
            json!({"method": name, "params": params})
        } else {
            json!({"name": name, "arguments": params})
        };
        let header = json!({"type": "call", "module": module, "surface": surface,
            "effect": {"incarnation": self.incarnation, "seq": seq},
            "mutating": name == crate::consent_key::REGISTER_OPERATION, "deadline_ms": 30_000});
        self.send(
            serde_json::to_vec(&header).unwrap(),
            serde_json::to_vec(&body).unwrap(),
        )
        .await;
        loop {
            let SessionEvent::Frame(frame) = self.next().await else {
                continue;
            };
            if let FedHeader::CallFrame { effect, kind, .. } = frame.header {
                if effect.seq == seq && kind.is_terminal() {
                    return (kind, serde_json::from_slice(&frame.body).unwrap());
                }
            }
        }
    }

    /// Wait until the catalog satisfies `done`, and return it.
    async fn catalog(&mut self, done: impl Fn(&Offers) -> bool) -> Offers {
        loop {
            if let Some(offers) = self.catalog.as_ref().map(Offers::of) {
                if done(&offers) {
                    return offers;
                }
            }
            self.next().await;
        }
    }

    async fn closed(mut self) -> CloseReason {
        loop {
            if let SessionEvent::Closed(reason) = self.next().await {
                let _ = self.driver.await;
                return reason;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Offers {
    /// The declared tool of the example module.
    declared: bool,
    /// Registering an approval key, which only a session with the mark may.
    registers_key: bool,
    own_proof: bool,
}

impl Offers {
    fn of(catalog: &Value) -> Self {
        let names = |module: &str, list: fn(&Value) -> &Value| {
            catalog["modules"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["module_id"] == module)
                .flat_map(|entry| list(entry).as_array().cloned().unwrap_or_default())
                .map(|entry| entry["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let tools = names("notes", |entry| &entry["tools"]);
        let operations = names("callosum", |entry| &entry["management"]["operations"]);
        let has = |name: &str| operations.iter().any(|operation| operation == name);
        Self {
            declared: tools == ["search"],
            registers_key: has(crate::consent_key::REGISTER_OPERATION),
            own_proof: has(own_proof::READ),
        }
    }
}

fn notes_catalog() -> LocalCatalog {
    let mut catalog = sender_local_catalog(
        1,
        vec![sender_local_module(
            "notes".into(),
            vec!["search".into()],
            vec![],
        )],
    );
    catalog.phone_declarations = Arc::new(BTreeMap::from([(
        "notes".into(),
        ModulePhoneDeclaration {
            management_descriptions: Default::default(),
            unread: false,
            module_name: "Notes".into(),
            incarnation: Some("daemon".into()),
            spawn: Some(7),
            effective_digest: Some("b".repeat(64)),
            operations: BTreeMap::from([(
                (PhoneOperationSurface::Tool, "search".into()),
                PhoneOperation {
                    audiences: crate::subc::PhoneAudiences::from([PhoneAudience::Phone]),
                    ..PhoneOperation::default()
                },
            )]),
        }
        .into(),
    )]));
    catalog
}

/// Each row of the table: what a valid signature by the phone's key gives.
#[tokio::test]
async fn a_signed_session_gets_what_the_state_of_its_proof_allows() {
    enum Row {
        Accepted,
        Withdrawn,
        Waiting,
        Refused,
        None,
    }
    for (row, offered, marked, own) in [
        (Row::Accepted, true, true, json!({"state": "accepted"})),
        (
            Row::Withdrawn,
            false,
            false,
            json!({"state": "withdrawn", "reason": "revoked"}),
        ),
        (
            Row::Waiting,
            false,
            false,
            json!({"state": "waiting", "reason": "list_too_old"}),
        ),
        (
            Row::Refused,
            false,
            false,
            json!({"state": "refused", "reason": "unlocked"}),
        ),
        (Row::None, false, false, json!({"state": "none"})),
    ] {
        let computer = Computer::with(DeviceClass::Phone).await;
        match row {
            Row::Accepted => computer.prove(&[OTHER_SERIAL], None),
            Row::Withdrawn => computer.prove(&[OTHER_SERIAL], Some(&[SERIAL])),
            Row::Waiting => computer.prove(&[], None),
            Row::Refused => {
                let proof = refused(Refusal::Unlocked, unix_now_ms());
                computer
                    .store()
                    .android_record_for_test(computer.key(), &proof);
            }
            Row::None => {}
        }
        let mut phone = computer.signed().await;
        // The answer comes after the signature was judged, because the session
        // handles its frames in order.
        let mut answer = own.clone();
        answer["session_proven"] = json!(marked);
        assert_eq!(
            phone.call("callosum", "management", own_proof::READ).await,
            (CallFrameKind::Response, answer)
        );
        let expected = Offers {
            declared: offered,
            registers_key: marked,
            own_proof: true,
        };
        assert_eq!(
            phone.catalog(|offers| *offers == expected).await,
            expected,
            "{own}"
        );

        let (kind, answer) = phone.call("notes", "tool", "search").await;
        if offered {
            assert_eq!(
                (kind, answer),
                (CallFrameKind::Response, json!({"reached": true}))
            );
        } else {
            assert_eq!(
                (kind, &answer["code"]),
                (CallFrameKind::Error, &json!("fed_unknown_module")),
                "{own}: {answer}"
            );
        }
        let (_, answer) = phone
            .call(
                "callosum",
                "management",
                crate::consent_key::STATUS_OPERATION,
            )
            .await;
        assert_eq!(
            answer["code"] != "fed_not_exposed",
            marked,
            "{own}: {answer}"
        );

        let device = computer.device();
        assert_eq!(device["release_build"], json!(marked), "{own}");
        assert_eq!(
            device.get("pairing_release_build").is_some(),
            marked,
            "{own}"
        );
        assert_eq!(
            device.get("proof"),
            (own != json!({"state": "none"})).then_some(&own)
        );
        computer.close().await;
    }
}

/// The phone registers its approval key over its own session. When Google
/// withdraws the phone's proof, the key goes with it: the phone's next session
/// can't even ask about it, and nothing is left for anybody to accept.
#[tokio::test]
async fn an_android_phones_approval_key_lives_as_long_as_its_accepted_proof() {
    use crate::android_attest::fixture;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let computer = Computer::with(DeviceClass::Phone).await;
    computer.prove(&[OTHER_SERIAL], None);
    let mut phone = computer.signed().await;
    phone.catalog(|offers| offers.registers_key).await;
    let key = URL_SAFE_NO_PAD.encode(fixture::public_key(APPROVAL_SEED));
    let chain: Vec<_> = approval_chain_with(computer.key(), APPROVAL_SEED, |_| {})
        .iter()
        .map(|certificate| URL_SAFE_NO_PAD.encode(certificate))
        .collect();
    let register = async |phone: &mut PhoneSession, params: Value| {
        let name = crate::consent_key::REGISTER_OPERATION;
        phone
            .call_with("callosum", "management", name, params)
            .await
    };
    let status = crate::consent_key::STATUS_OPERATION;
    let (kind, answer) = register(&mut phone, json!({"public_key": key})).await;
    assert_eq!(
        (kind, &answer["code"]),
        (CallFrameKind::Error, &json!("attestation_required"))
    );
    let params = json!({"public_key": key, "chain": chain});
    let (kind, answer) = register(&mut phone, params).await;
    assert_eq!(
        (kind, &answer["state"]),
        (CallFrameKind::Response, &json!("registered"))
    );
    let (_, answer) = phone.call("callosum", "management", status).await;
    assert_eq!(answer["state"], "registered");
    let directory = crate::config_consent::StoreDirectory::new(Arc::clone(computer.store()));
    let any_key = || {
        use crate::consent_statement::PhoneDirectory;
        directory.any_current_key(false).unwrap()
    };
    assert!(any_key());

    let upkeep = computer.withdraw_with_the_next_list();
    phone.closed().await;
    assert!(!any_key(), "no settings approval can use the key");
    assert!(computer.store().consent_key_owners().unwrap().is_empty());
    let mut phone = computer.signed().await;
    let (kind, answer) = phone.call("callosum", "management", status).await;
    assert_eq!(
        (kind, &answer["code"]),
        (CallFrameKind::Error, &json!("fed_not_exposed"))
    );
    computer.close().await;
    timeout(WAIT, upkeep).await.unwrap().unwrap();
}

/// A signature by another key, for another session, or of the other kind gives
/// nothing, and neither does the second of two proofs.
#[tokio::test]
async fn only_the_rows_own_kind_and_key_in_the_first_frame_count() {
    let app_attest = |_: &[u8; 32]| {
        vec![SessionProof::AppAttest {
            assertion: b"not an assertion".to_vec(),
        }
        .frame()
        .unwrap()]
    };
    let other_session = |_: &[u8; 32]| vec![session_signature(&[7; 32]).frame().unwrap()];
    let app_attest_first = |hash: &[u8; 32]| {
        vec![
            SessionProof::AppAttest {
                assertion: b"not an assertion".to_vec(),
            }
            .frame()
            .unwrap(),
            session_signature(hash).frame().unwrap(),
        ]
    };
    let android_first = |hash: &[u8; 32]| {
        let mut frames = vec![session_signature(hash).frame().unwrap()];
        frames.push(
            SessionProof::AppAttest {
                assertion: b"not an assertion".to_vec(),
            }
            .frame()
            .unwrap(),
        );
        frames
    };
    type Frames = fn(&[u8; 32]) -> Vec<Vec<u8>>;
    let cases: [(&str, Frames, bool); 4] = [
        ("an App Attest frame", app_attest, false),
        ("a signature for another session", other_session, false),
        ("App Attest, then Android", app_attest_first, false),
        ("Android, then App Attest", android_first, true),
    ];
    let computer = Computer::with(DeviceClass::Phone).await;
    computer.prove(&[OTHER_SERIAL], None);
    for (name, frames, marked) in cases {
        let mut phone = computer.dial(Some(frames)).await;
        let (_, own) = phone.call("callosum", "management", own_proof::READ).await;
        assert_eq!(
            own,
            json!({"state": "accepted", "session_proven": marked}),
            "{name}"
        );
        let expected = Offers {
            declared: marked,
            registers_key: marked,
            own_proof: true,
        };
        assert_eq!(
            phone.catalog(|offers| *offers == expected).await,
            expected,
            "{name}"
        );
        assert_eq!(computer.device()["release_build"], json!(marked), "{name}");
        phone.handle.fence();
        let _ = phone.driver.await;
    }

    // An App Attest row refuses the Android form, even with the same key.
    let key = fed_core::app_attest::AttestedKey {
        public_key: crate::android_attest::fixture::leaf_public_key(),
        counter: 0,
        environment: fed_core::app_attest::Environment::Production,
    };
    assert!(computer
        .store()
        .roster_set_attestation(computer.key(), Some(&key))
        .unwrap());
    let mut phone = computer.signed().await;
    let (_, own) = phone.call("callosum", "management", own_proof::READ).await;
    assert_eq!(
        own,
        json!({"state": "accepted", "session_proven": false}),
        "an iPhone's key counts, but this session is signed in the Android form"
    );
    let offers = phone.catalog(|_| true).await;
    assert!(!offers.declared && !offers.registers_key, "{offers:?}");
    assert_eq!(computer.device()["release_build"], json!(false));
    assert_eq!(computer.device().get("proof"), None);
    computer.close().await;
}

/// Withdrawal closes the marked session. The next one can read the proof state
/// but cannot see or use declared actions.
#[tokio::test]
async fn withdrawing_a_proof_closes_the_session_and_the_next_one_has_no_mark() {
    let computer = Computer::with(DeviceClass::Phone).await;
    computer.prove(&[OTHER_SERIAL], None);
    let mut phone = computer.signed().await;
    phone.catalog(|offers| offers.registers_key).await;
    assert_eq!(computer.device()["release_build"], json!(true));
    assert_eq!(
        phone.call("notes", "tool", "search").await.0,
        CallFrameKind::Response
    );

    let upkeep = computer.withdraw_with_the_next_list();
    let reason = phone.closed().await;
    assert!(
        matches!(&reason, CloseReason::PeerBye { code } if code == "fed_rekey_needed"),
        "{reason:?}"
    );
    assert_eq!(computer.device()["release_build"], json!(false));

    let mut phone = computer.signed().await;
    assert_eq!(
        phone
            .call("callosum", "management", own_proof::READ)
            .await
            .1,
        json!({"state": "withdrawn", "reason": "revoked", "session_proven": false})
    );
    let expected = Offers {
        declared: false,
        registers_key: false,
        own_proof: true,
    };
    assert_eq!(phone.catalog(|offers| offers.own_proof).await, expected);
    let (kind, answer) = phone.call("notes", "tool", "search").await;
    assert_eq!(
        (kind, &answer["code"]),
        (CallFrameKind::Error, &json!("fed_unknown_module"))
    );
    assert_eq!(computer.device()["release_build"], json!(false));
    computer.close().await;
    timeout(WAIT, upkeep).await.unwrap().unwrap();
}

/// The process may end between the commit and the closing. No session outlives
/// it, so the next one reads the committed state.
#[tokio::test]
async fn a_crash_between_commit_and_closing_leaves_no_marked_session() {
    let computer = Computer::with(DeviceClass::Phone).await;
    computer.prove(&[OTHER_SERIAL], None);
    let mut phone = computer.signed().await;
    phone.catalog(|offers| offers.registers_key).await;
    // Only the store's part of a new copy, as if the process ended here.
    let changes = computer
        .store()
        .android_install_list_for_test(&list_json(&[SERIAL]), unix_now_ms())
        .unwrap();
    assert_eq!(changes.len(), 1);
    phone.handle.fence();
    let _ = phone.driver.await;
    let mut phone = computer.signed().await;
    let offers = phone.catalog(|offers| offers.own_proof).await;
    assert!(!offers.declared && !offers.registers_key, "{offers:?}");
    computer.close().await;
}

/// The first good copy of the list closes the phone's session, and the next one
/// has everything. The person does nothing.
#[tokio::test]
async fn a_waiting_phone_gets_the_mark_with_its_next_session() {
    let computer = Computer::with(DeviceClass::Phone).await;
    computer.prove(&[], None);
    let mut phone = computer.signed().await;
    assert_eq!(
        phone
            .call("callosum", "management", own_proof::READ)
            .await
            .1["state"],
        "waiting"
    );
    let source = ScriptedList::new([Some(Ok(list_json(&[OTHER_SERIAL])))]);
    install_list_source(computer.store(), source);
    let upkeep = tokio::spawn(keep_scripted_list(
        Arc::clone(computer.store()),
        computer.shared.shutdown.clone(),
    ));
    let reason = phone.closed().await;
    assert!(matches!(reason, CloseReason::PeerBye { .. }), "{reason:?}");
    let mut phone = computer.signed().await;
    phone
        .catalog(|offers| offers.registers_key && offers.declared)
        .await;
    computer.close().await;
    timeout(WAIT, upkeep).await.unwrap().unwrap();
}

#[tokio::test]
async fn only_a_phone_reads_its_proof() {
    for class in [DeviceClass::Sim, DeviceClass::App, DeviceClass::Computer] {
        let computer = Computer::with(class).await;
        let mut peer = computer.signed().await;
        let (kind, answer) = peer.call("callosum", "management", own_proof::READ).await;
        assert_eq!(
            (kind, &answer["code"]),
            (CallFrameKind::Error, &json!("fed_not_exposed")),
            "{class:?}"
        );
        assert!(!peer.catalog(|_| true).await.own_proof, "{class:?}");
        computer.close().await;
    }
    let computer = Computer::with(DeviceClass::Phone).await;
    let mut phone = computer.dial(None).await;
    let (kind, answer) = phone
        .call_with(
            "callosum",
            "management",
            own_proof::READ,
            json!({"fingerprint": "00"}),
        )
        .await;
    assert_eq!(
        (kind, &answer["code"]),
        (CallFrameKind::Error, &json!("fed_bad_request"))
    );
    computer.close().await;
}

/// Compare generated samples with `test-vectors/<version>`, or write
/// them to the folder that `ANDROID_PROOF_VECTOR_OUTPUT` names.
fn check_vector(version: &str, file: &str, value: &Value) {
    let text = serde_json::to_string_pretty(value).unwrap() + "\n";
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(version);
    if let Some(directory) = std::env::var_os("ANDROID_PROOF_VECTOR_OUTPUT") {
        let directory = PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(file), text).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(directory.join(file)).unwrap(),
            text,
            "{file}"
        );
    }
}

/// The two frames, over a handshake hash that is 32 times 0x11, with a chain
/// below a root made for the tests.
#[test]
fn android_frame_vectors_match_production() {
    use crate::android_proof::fixture::chain;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use fed_core::pairing::{PairingProof, ProofChallenge};

    let hash = [0x11; 32];
    let sample = |challenge: ProofChallenge, frame: Vec<u8>| {
        let length = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        json!({
            "handshake_hash": hex::encode(hash),
            "challenge": hex::encode(challenge.as_bytes()),
            "header": std::str::from_utf8(&frame[4..4 + length]).unwrap(),
            "frame_hex": hex::encode(&frame),
        })
    };
    let pairing = |challenge| {
        let proof = PairingProof::AndroidKey {
            chain: chain(challenge),
        };
        sample(challenge, proof.frame().unwrap())
    };
    let key = crate::android_attest::fixture::leaf_public_key();
    check_vector(
        "android-proof-v1",
        "frames.json",
        &json!({
            "pairing_attestation_qr": pairing(ProofChallenge::qr_pairing(&hash)),
            "pairing_attestation_remote": pairing(ProofChallenge::remote_pairing(&hash)),
            "session_assertion": sample(
                ProofChallenge::session(&hash),
                session_signature(&hash).frame().unwrap(),
            ),
            "attested_public_key": URL_SAFE_NO_PAD.encode(key),
        }),
    );
}

/// What a phone reads about its proof in each state, over a real session.
#[tokio::test]
async fn own_proof_read_vectors_match_production() {
    let request = json!({"method": own_proof::READ, "params": {}});
    let computer = Computer::with(DeviceClass::Phone).await;
    let mut cases = Vec::new();
    // A new session each time, because a changed proof ends the running one.
    let mut read_in = async |mut phone: PhoneSession, id: &str| {
        let (kind, reply) = phone.call("callosum", "management", own_proof::READ).await;
        assert_eq!(kind, CallFrameKind::Response, "{id}");
        cases.push(json!({"id": id, "request": request, "reply": reply}));
        phone.handle.fence();
        let _ = phone.driver.await;
    };
    let mut read = async |id: &str| read_in(computer.signed().await, id).await;
    read("no_proof").await;
    computer.prove(&[], None);
    read("waiting").await;
    computer.prove(&[OTHER_SERIAL], None);
    read("accepted").await;
    let unsigned = computer.dial(None).await;
    read_in(unsigned, "accepted_session_without_proof").await;
    let mut read = async |id: &str| read_in(computer.signed().await, id).await;
    computer.prove(&[OTHER_SERIAL], Some(&[SERIAL]));
    read("withdrawn").await;
    for refusal in [
        Refusal::Unlocked,
        Refusal::NotHardware,
        Refusal::Revoked,
        Refusal::OtherApp,
        Refusal::Invalid,
    ] {
        let proof = refused(refusal, unix_now_ms());
        computer
            .store()
            .android_record_for_test(computer.key(), &proof);
        read(&format!("refused_{}", refusal.as_str())).await;
    }
    let waited = passed_as(crate::android_proof::ProofState::WaitedTooLong, 0);
    computer
        .store()
        .android_record_for_test(computer.key(), &waited);
    read("refused_list_too_old").await;
    let iphone = fed_core::app_attest::AttestedKey {
        public_key: [4; 65],
        counter: 0,
        environment: fed_core::app_attest::Environment::Production,
    };
    computer
        .store()
        .roster_set_attestation(computer.key(), Some(&iphone))
        .unwrap();
    read("iphone").await;
    computer.close().await;

    // Added on another computer, and nobody here has allowed the vault yet. This is a second
    // computer, because the first one takes no more new connections for a while.
    let computer = Computer::with(DeviceClass::Phone).await;
    computer
        .store()
        .roster_set_attestation(computer.key(), Some(&iphone))
        .unwrap();
    rusqlite::Connection::open(computer.store().data_dir().join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO remote_pair_grants SELECT peer_pubkey_hex, ceremony_counter, ?2, 1
             FROM roster WHERE peer_pubkey_hex = ?1",
            rusqlite::params![computer.key().to_hex(), "ab".repeat(32)],
        )
        .unwrap();
    read_in(computer.signed().await, "iphone_vault_held").await;
    check_vector(
        "android-proof-v1.2",
        "own-proof-read.json",
        &json!({ "cases": cases }),
    );
    computer.close().await;
}

/// The phone's row in `callosum.devices_read` and `callosum.devices_watch`, for
/// a paired phone that isn't connected.
#[tokio::test]
async fn devices_row_vectors_match_production() {
    let mut secret = [0x42; 65];
    secret[0] = 1;
    let computer = Computer::with_device(
        DeviceClass::Phone,
        DeviceKeypair::from_secret_bytes(&secret).unwrap(),
    )
    .await;
    let mut rows = serde_json::Map::new();
    let mut row = |id: &str| {
        let mut device = computer.device();
        assert_eq!(device["proof"]["state"], id);
        // The runtime's own clock and dialing aren't part of the sample.
        device["since_unix_ms"] = json!(0);
        device["tunnel"] = json!("dialing");
        rows.insert(id.into(), device);
    };
    computer.prove(&[OTHER_SERIAL], None);
    row("accepted");
    computer.prove(&[OTHER_SERIAL], Some(&[SERIAL]));
    row("withdrawn");
    let proof = refused(Refusal::Unlocked, unix_now_ms());
    computer
        .store()
        .android_record_for_test(computer.key(), &proof);
    row("refused");
    computer
        .store()
        .android_put_list_for_test(0, &[OTHER_SERIAL]);
    computer
        .store()
        .android_record_for_test(computer.key(), &passed(unix_now_ms()));
    row("waiting");
    check_vector(
        "android-proof-v1",
        "devices-rows.json",
        &Value::Object(rows),
    );
    computer.close().await;
}
