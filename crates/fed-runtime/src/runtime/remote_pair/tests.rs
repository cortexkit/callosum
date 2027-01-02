// The comments in these tests use the fed-wire §3.10 roles: D is the phone or
// desktop app being paired, C is the computer that confirms it, and T is the
// computer D is being paired with.
use super::*;

#[path = "approval_key_tests.rs"]
pub(crate) mod approval_key_tests;
#[path = "desktop_approver_revouch_tests.rs"]
pub(crate) mod desktop_approver_revouch_tests;
#[path = "own_app_key_tests.rs"]
pub(super) mod own_app_key_tests;
use crate::runtime::qr_pairing_tests::Fixture;
use fed_core::{
    frame::FedHeader,
    identity::DeviceKeypair,
    session::{exchange_hello, HelloParams, SessionDriver, SessionEvent},
    transport::{initiate, initiate_remote_pairing, read_handshake_record, respond, NoiseSession},
};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinHandle, time::timeout};

#[path = "batch_tests.rs"]
mod batch_tests;
#[path = "kept_yes_tests.rs"]
mod kept_yes_tests;

const WAIT: Duration = Duration::from_secs(30);

struct TestWatch(tokio::sync::watch::Receiver<Option<Arc<confirmer::PairingSnapshot>>>);

impl TestWatch {
    fn body(snapshot: &Option<Arc<confirmer::PairingSnapshot>>) -> serde_json::Value {
        snapshot
            .as_ref()
            .map_or(serde_json::Value::Null, |snapshot| snapshot.body.value())
    }

    fn borrow(&self) -> serde_json::Value {
        Self::body(&self.0.borrow())
    }

    async fn wait_for(
        &mut self,
        mut matches: impl FnMut(&serde_json::Value) -> bool,
    ) -> Result<serde_json::Value, tokio::sync::watch::error::RecvError> {
        self.0
            .wait_for(|snapshot| matches(&Self::body(snapshot)))
            .await
            .map(|snapshot| Self::body(&snapshot))
    }
}

fn assign_group(store: &FedStore, class: &str, name: &str) {
    store
        .edit_device_configuration(|state| {
            state
                .groups
                .insert(name.into(), crate::store::PermissionGroup::default());
            state.remote_pair_groups.insert(class.into(), name.into());
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn signed_registry_rename_supplies_the_confirmer_name_on_an_existing_session() {
    use crate::{devices_read::fixture::InventoryFixture, store::PairedDevice};

    let rig = Rig::new();
    let confirmer = rig.confirmer.public();
    rig.fixture
        .store
        .edit_device_configuration(|config| {
            config.devices.push(PairedDevice {
                public_key: confirmer,
                name: "confirmer".into(),
                address: None,
                bind_session: "confirmer-session".into(),
                permission_group: None,
            });
            Ok(())
        })
        .unwrap();
    let inventory = InventoryFixture::with_named_peer(
        "remote-pair-confirmer-rename",
        confirmer,
        "confirmer",
        rig.fixture.store.clone(),
        rig.fixture.local.clone(),
    );
    let mut link = rig.control().await;
    crate::rdv_control::deliver_paired_rename_delta(&inventory, confirmer, "Studio Mac").await;

    let window = rig.open_window(&mut link).await;
    let mut device = rig.direct_leg(wire::Purpose::Pair).await;
    let Frame::Window(binding) = device.next().await else {
        panic!("expected a remote pairing binding");
    };
    assert_eq!(binding.window, window);
    assert_eq!(binding.confirmer_name.as_str(), "Studio Mac");
}

pub(crate) struct Rig {
    fixture: Fixture,
    hub: Arc<RemotePairHub>,
    confirmer: DeviceKeypair,
    device: DeviceKeypair,
    generation: u64,
    shutdown: CancellationToken,
    class: Class,
}

impl Rig {
    fn new() -> Self {
        Self::with_keys(
            DeviceKeypair::generate().unwrap(),
            DeviceKeypair::generate().unwrap(),
        )
    }

    fn with_keys(confirmer: DeviceKeypair, device: DeviceKeypair) -> Self {
        let mut fixture = Fixture::new();
        fixture.local = crate::runtime::stand_in_relay::signing(&fixture.local);
        fixture.seed(&[device.public(), confirmer.public()]);
        let store = &fixture.store;
        store
            .migrate_profile_verified(&[(confirmer.public(), true)])
            .unwrap();
        let version = store
            .roster_entry(confirmer.public())
            .unwrap()
            .unwrap()
            .roster_version;
        crate::store::roster_cli_set_class(
            &fixture.path,
            confirmer.public(),
            version,
            None,
            "computer",
        )
        .unwrap();
        let generation = store
            .remote_pair_computer_generation(confirmer.public())
            .unwrap()
            .unwrap();
        store
            .remote_pair_permission_set(
                confirmer.public(),
                generation,
                Default::default(),
                crate::store::RemotePairPermission {
                    phone: true,
                    app: false,
                    computer: false,
                    one_app: false,
                },
            )
            .unwrap();
        let conn = rusqlite::Connection::open(&fixture.path).unwrap();
        conn.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name, updated_ms,
           enrollment_id, supersession_generation, capabilities) VALUES (?1, 'ios', 'A phone', 0, 'test', '0', '[]')",
            [device.public().to_hex()]).unwrap();
        assign_group(store, "phone", "phone");
        let shutdown = CancellationToken::new();
        let hub = RemotePairHub::new(Arc::clone(store));
        let rig = Self {
            fixture,
            hub,
            confirmer,
            device,
            generation,
            shutdown,
            class: Class::Phone,
        };
        rig.hub.configure(rig.config());
        rig
    }

    fn config(&self) -> CpairConfig {
        CpairConfig {
            keypair: Arc::clone(&self.fixture.local),
            relay_control: None,
            shutdown: self.shutdown.clone(),
        }
    }

    async fn control(&self) -> Link {
        self.control_for(&self.confirmer, self.generation, "confirmer", None)
            .await
    }

    async fn control_for(
        &self,
        keypair: &DeviceKeypair,
        generation: u64,
        name: &str,
        batch_device: Option<(Class, bool)>,
    ) -> Link {
        self.control_with_approval_key(keypair, generation, name, batch_device, &[])
            .await
    }

    async fn control_with_approval_key(
        &self,
        keypair: &DeviceKeypair,
        generation: u64,
        name: &str,
        batch_device: Option<(Class, bool)>,
        approval_features: &[&str],
    ) -> Link {
        let (mut target, mut confirmer) = tokio::io::duplex(4096);
        let pinned = [keypair.public()];
        let (ta, ca) = tokio::join!(
            respond(
                &mut target,
                std::sync::Arc::new(self.fixture.local.clone()),
                &pinned
            ),
            initiate(
                &mut confirmer,
                std::sync::Arc::new(keypair.clone()),
                self.fixture.local.public()
            ),
        );
        let (mut ta, mut ca) = (ta.unwrap(), ca.unwrap());
        let session = ta.handshake_hash();
        let hello = |name: &str| HelloParams {
            features: [
                Some(wire::FEATURE),
                batch_device
                    .is_some_and(|(_, subs)| subs)
                    .then_some("subscribe-v1"),
            ]
            .into_iter()
            .flatten()
            .chain(approval_features.iter().copied())
            .map(str::to_owned)
            .collect(),
            max_subscriptions: 16,
            max_body_bytes: 16_384,
            max_in_flight: 16,
            keepalive_interval_ms: 60_000,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: name.into(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        };
        let (tp, cp) = (hello("target"), hello("confirmer"));
        let (tn, cn) = tokio::join!(
            exchange_hello(&mut target, &mut ta, &tp),
            exchange_hello(&mut confirmer, &mut ca, &cp)
        );
        let negotiated = tn.unwrap();
        let approval_key = negotiated.peer_supports_approval_key();
        let rsa_approval_key = negotiated.peer_supports_rsa_approval_key();
        let own_app_key = negotiated.peer_supports_own_app_key();
        let (mut target_driver, handle, target_events) =
            SessionDriver::new(target, ta, negotiated, tp);
        let (confirmer_driver, c_handle, events) =
            SessionDriver::new(confirmer, ca, cn.unwrap(), cp);
        let control = Control {
            key: keypair.public(),
            name: name.into(),
            generation,
            session,
            handle,
            ended: CancellationToken::new(),
            unanswered_open: Arc::default(),
            ambiguous_open: Arc::default(),
            last_opened: Arc::default(),
            batch_device,
            remote_pair: batch_device.is_none(),
            approval_key,
            rsa_approval_key,
            own_app_key,
            our_app: None,
            own_app_heard: Arc::default(),
            introduce: false,
            introduce_added: false,
            rotate: Some(target_driver.rekey_trigger()),
        };
        control.observe_driver(&mut target_driver);
        Link {
            control,
            events,
            _target_events: target_events,
            _c_handle: c_handle,
            tasks: [
                tokio::spawn(target_driver.run()),
                tokio::spawn(confirmer_driver.run()),
            ],
        }
    }

    async fn open_window(&self, link: &mut Link) -> wire::Window {
        if !self
            .hub
            .controls
            .lock()
            .unwrap()
            .contains_key(&link.control.key)
        {
            assert!(self.hub.register(link.control.clone()));
        }
        self.hub
            .control_frame(
                &link.control,
                Frame::Open {
                    device_key: *self.device.public().as_bytes(),
                    class: self.class,
                },
            )
            .await;
        let FedHeader::RemotePairOpened(window) = link.next().await else {
            panic!("open must succeed");
        };
        window
    }

    async fn opened(&self, link: &mut Link) -> DeviceLeg {
        let window = self.open_window(link).await;
        let mut device = self.direct_leg(wire::Purpose::Pair).await;
        let Frame::Window(binding) = device.next().await else {
            panic!("binding first");
        };
        assert_eq!(binding.window, window);
        device
            .commit(&binding, self.device.public(), self.fixture.local.public())
            .await;
        device
    }

    async fn direct_leg(&self, purpose: wire::Purpose) -> DeviceLeg {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let hub = Arc::clone(&self.hub);
        let own = Arc::clone(&self.fixture.local);
        let worker = Arc::clone(&hub);
        assert!(hub.spawn_tracked(async move {
            let msg1 = read_handshake_record::<96>(&mut server).await.unwrap();
            let (noise, slot) = worker
                .try_remote_accept(
                    &mut server,
                    &msg1,
                    &own,
                    wire::Mode::Direct,
                    Instant::now(),
                    None,
                )
                .await
                .unwrap();
            worker.run_accepted(server, noise, slot).await;
        }));
        let noise = initiate_remote_pairing(
            &mut client,
            Arc::new(self.device.clone()),
            self.fixture.local.public(),
            purpose,
            wire::Mode::Direct,
        )
        .await
        .unwrap();
        DeviceLeg { client, noise }
    }

    async fn confirm(&self, link: &mut Link, device: &mut DeviceLeg) -> wire::Attempt {
        device.send(Frame::Reveal([8; 32])).await;
        let FedHeader::RemotePairCode { attempt, .. } = link.next().await else {
            panic!("code missing");
        };
        self.hub
            .control_frame(
                &link.control,
                Frame::Confirm {
                    attempt,
                    decision: Decision::Confirm,
                },
            )
            .await;
        attempt
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.fixture.path).unwrap()
    }
}

mod ops_vectors {
    use super::*;
    use crate::{
        DEVICES_READ_OPERATION, REMOTE_PAIRING_CANCEL_OPERATION,
        REMOTE_PAIRING_CANDIDATES_READ_OPERATION, REMOTE_PAIRING_CONFIRM_OPERATION,
        REMOTE_PAIRING_OPEN_OPERATION, REMOTE_PAIRING_PERMISSION_SET_OPERATION,
        REMOTE_PAIRING_WATCH_OPERATION, VAULT_HOLD_CLEAR_OPERATION,
    };
    use serde_json::{json, Value};
    use std::future::{pending, ready};
    use subc_protocol::Principal;

    const SAMPLE_EPOCH_MS: u64 = 1_800_000_000_000;

    fn synthetic_key(seed: u8) -> DeviceKeypair {
        let mut bytes = [seed; 65];
        bytes[0] = 1;
        DeviceKeypair::from_secret_bytes(&bytes).unwrap()
    }

    fn request(method: &str, params: Value) -> Value {
        json!({"method": method, "params": params})
    }

    fn reply(outcome: HandlerOutcome) -> Value {
        let HandlerOutcome::Response(body) = outcome else {
            panic!("expected successful operation, got {outcome:?}");
        };
        serde_json::from_slice(&body).unwrap()
    }

    async fn direct(hub: &Arc<RemotePairHub>, request: &Value, approve: bool) -> Value {
        let mut prompted = false;
        let outcome = crate::remote_pairing::serve(
            Some(hub),
            Some(&Principal::Direct),
            request,
            true,
            |_| {
                prompted = true;
                ready(Ok(()))
            },
            |_| async { panic!("unary operation sent a watch notice") },
            pending(),
        )
        .await;
        assert_eq!(
            prompted, approve,
            "unexpected prompt behavior for {request}"
        );
        reply(outcome)
    }

    fn reply_case(id: &str, request: Value, reply: Value) -> Value {
        json!({"id": id, "caller": "direct", "request": request, "outcome": {"reply": reply}})
    }

    async fn watch_case(
        hub: &Arc<RemotePairHub>,
        id: &str,
        state: &str,
        attempt_id: &str,
        ordinal: u8,
    ) -> Value {
        let request = request(REMOTE_PAIRING_WATCH_OPERATION, json!({}));
        let mut notices = Vec::<Value>::new();
        let outcome = crate::remote_pairing::serve(
            Some(hub),
            Some(&Principal::Direct),
            &request,
            true,
            |_| async { panic!("a watch never prompts") },
            |body| {
                notices.push(serde_json::from_slice(&body).unwrap());
                ready(false)
            },
            pending(),
        )
        .await;
        assert!(matches!(outcome, HandlerOutcome::Streamed));
        let [notice] = notices.as_mut_slice() else {
            panic!("expected one watch notice");
        };
        assert_eq!(notice["state"], state);
        assert_eq!(notice["attempt_id"], attempt_id);
        // Each case retains the real attempt's identity across requests and notices,
        // without publishing a new random ID on every regeneration.
        notice["attempt_id"] = json!(sample_id(ordinal));
        json!({"id": id, "caller": "direct", "request": request, "notices": notices})
    }

    fn sample_id(ordinal: u8) -> String {
        hex::encode([0xa0 + ordinal; 16])
    }

    async fn confirmer_cases(rig: &Rig, cases: &mut Vec<Value>) {
        let mut link = rig.control().await;
        assert!(rig.hub.register(link.control.clone()));
        let target = rig.confirmer.public().fingerprint();
        let open = request(
            REMOTE_PAIRING_OPEN_OPERATION,
            json!({"target": target, "device": rig.device.public().fingerprint(), "class": "phone"}),
        );
        for ordinal in 1..=5 {
            let opened_after_ms = fed_core::time::now_ms();
            let opened = direct(&rig.hub, &open, false).await;
            let attempt_id = opened["attempt_id"].as_str().unwrap();
            assert_eq!(attempt_id.len(), 32);
            assert_eq!(hex::encode(hex::decode(attempt_id).unwrap()), attempt_id);
            assert!(
                matches!(link.next().await, FedHeader::RemotePairOpen { device_key, class: Class::Phone }
                if device_key == *rig.device.public().as_bytes())
            );
            let control = link.control.clone();
            let frame = |frame| rig.hub.control_frame(&control, frame);
            let watch = |id, state| watch_case(&rig.hub, id, state, attempt_id, ordinal);
            if ordinal >= 4 {
                let refusal = if ordinal == 4 {
                    wire::OpenRefusal::Plain(RefusalCode::NotAllowed)
                } else {
                    wire::OpenRefusal::HourlyLimit(wire::RetryAfter::new(1800).unwrap())
                };
                frame(Frame::OpenRefused(refusal)).await;
                let id = if ordinal == 4 {
                    "watch-failed"
                } else {
                    "watch-open-hourly-limit"
                };
                cases.push(watch(id, "failed").await);
                continue;
            }
            if ordinal == 1 {
                cases.push(watch("watch-open", "open").await);
            }
            let window = wire::Window {
                id: [ordinal; 16],
                generation: std::num::NonZeroU64::new(ordinal.into()).unwrap(),
            };
            frame(Frame::Opened(window)).await;
            match ordinal {
                1 => {
                    cases.push(watch("watch-connecting", "connecting").await);
                    let attempt = wire::Attempt {
                        window,
                        transcript_hash: [4; 32],
                    };
                    frame(Frame::Code {
                        attempt,
                        code: wire::code(&attempt.transcript_hash),
                    })
                    .await;
                    let mut case = watch("watch-code", "code").await;
                    let deadline = &mut case["notices"][0]["confirm_by_ms"];
                    let ms = deadline.as_u64().unwrap();
                    let lifetime_ms = wire::WINDOW_LIFETIME_S * 1000;
                    assert!(ms > fed_core::time::now_ms());
                    assert!((opened_after_ms + lifetime_ms - 10
                        ..=fed_core::time::now_ms() + lifetime_ms)
                        .contains(&ms));
                    // Only the wall-clock origin varies; use a fixed example epoch.
                    *deadline = json!(SAMPLE_EPOCH_MS + lifetime_ms);
                    cases.push(case);

                    let mut confirm = request(
                        REMOTE_PAIRING_CONFIRM_OPERATION,
                        json!({"attempt_id": attempt_id, "decision": "confirm"}),
                    );
                    let ack = direct(&rig.hub, &confirm, true).await;
                    confirm["params"]["attempt_id"] = json!(sample_id(ordinal));
                    cases.push(reply_case("confirm-ack", confirm, ack));
                    assert!(
                        matches!(link.next().await, FedHeader::RemotePairConfirm { attempt: proof, decision: Decision::Confirm } if proof == attempt)
                    );
                    frame(Frame::Done {
                        window,
                        outcome: wire::DoneOutcome::Granted,
                    })
                    .await;
                    cases.push(watch("watch-granted", "granted").await);
                }
                2 => {
                    let mut cancel = request(
                        REMOTE_PAIRING_CANCEL_OPERATION,
                        json!({"attempt_id": attempt_id}),
                    );
                    let ack = direct(&rig.hub, &cancel, false).await;
                    cancel["params"]["attempt_id"] = json!(sample_id(ordinal));
                    cases.push(reply_case("cancel-ack", cancel, ack));
                    cases.push(watch("watch-cancelling", "cancelling").await);
                    assert!(
                        matches!(link.next().await, FedHeader::RemotePairCancel(w) if w == window)
                    );
                    frame(Frame::WindowRefused {
                        window,
                        code: RefusalCode::Expired,
                    })
                    .await;
                    frame(Frame::Done {
                        window,
                        outcome: wire::DoneOutcome::NotGranted,
                    })
                    .await;
                    cases.push(watch("watch-expired", "expired").await);
                }
                3 => {
                    frame(Frame::WindowRefused {
                        window,
                        code: RefusalCode::Declined,
                    })
                    .await;
                    frame(Frame::Done {
                        window,
                        outcome: wire::DoneOutcome::NotGranted,
                    })
                    .await;
                    cases.push(watch("watch-declined", "declined").await);
                }
                _ => unreachable!(),
            }
        }
    }

    fn seed_attested_phone_grant(rig: &Rig) {
        use crate::store::{RemotePairGrant, RemotePairProfile};
        use fed_core::app_attest::{AttestedKey, Environment};

        let store = &rig.fixture.store;
        let phone = rig.device.public();
        let row = store
            .remote_pair_open(RemotePairOpen {
                own: rig.fixture.local.public(),
                confirmer: rig.confirmer.public(),
                confirmer_generation: rig.generation,
                session_id: "example-session",
                device: phone,
                class: Class::Phone,
                profile: Some(RemotePairProfile {
                    name: "mobile".into(),
                    digest: [1; 32],
                }),
                id: [8; 16],
            })
            .unwrap()
            .unwrap();
        let attempt = wire::Attempt {
            window: row.wire,
            transcript_hash: [3; 32],
        };
        let owner = "example-phone";
        assert!(store.remote_pair_claim(row.wire, owner).unwrap());
        assert!(store.remote_pair_consume(row.wire, owner).unwrap());
        assert!(store.remote_pair_record_transcript(attempt, owner).unwrap());
        let active = CancellationToken::new();
        // Seed already-verified pairing evidence; the inventory reads the
        // production grant and roster fields, not a current session's assertion.
        store
            .remote_pair_grant(RemotePairGrant {
                window: &row,
                owner,
                authenticated_key: phone,
                profile: row.profile.as_ref(),
                transcript: &attempt.transcript_hash,
                android_proof: None,
                attestation: Some(&AttestedKey {
                    public_key: [4; 65],
                    counter: 0,
                    environment: Environment::Production,
                }),
                cancelled: &active,
                control_ended: &active,
                session_id: &row.session_id,
                stored_device: None,
            })
            .unwrap()
            .unwrap();
    }

    async fn inventory_cases(rig: &Rig, cases: &mut Vec<Value>) {
        let computer = rig.confirmer.public();
        let phone = rig.device.public();
        let permission = request(
            REMOTE_PAIRING_PERMISSION_SET_OPERATION,
            json!({"fingerprint": computer.fingerprint(), "phone": true, "app": true}),
        );
        let ack = direct(&rig.hub, &permission, true).await;
        cases.push(reply_case("permission-set-ack", permission, ack));

        seed_attested_phone_grant(rig);
        let store = &rig.fixture.store;
        let inventory_started_ms = fed_core::time::now_ms();
        let fixture = crate::devices_read::fixture::InventoryFixture::with_store(
            "remote-pairing-ops",
            phone,
            Arc::clone(store),
            Arc::clone(&rig.fixture.local),
        );
        for key in [computer, phone] {
            fixture
                .runtime
                .publish_roster_entry_startup(key, store.roster_entry(key).unwrap().unwrap());
        }
        let read = request(DEVICES_READ_OPERATION, json!({}));
        let mut result = reply(
            crate::devices_read::handle_value(
                Some(&fixture.runtime),
                Some(&Principal::Direct),
                &read,
                None,
                Some(vec![]),
            )
            .await,
        );
        let devices = result["devices"].as_array_mut().unwrap();
        assert_eq!(devices.len(), 2);
        let computer_row = devices
            .iter()
            .find(|row| row["fingerprint"] == computer.fingerprint())
            .unwrap();
        assert_eq!(
            computer_row["remote_pairing"]["confirm_classes"],
            json!(["phone", "app"])
        );
        assert_eq!(
            computer_row["remote_pairing"]["confirmed_devices"],
            json!([phone.fingerprint()])
        );
        let phone_row = devices
            .iter_mut()
            .find(|row| row["fingerprint"] == phone.fingerprint())
            .unwrap();
        assert_eq!(phone_row["vault_held"], true);
        assert_eq!(phone_row["pairing_release_build"], true);
        let since_ms = phone_row["since_unix_ms"].as_u64().unwrap();
        assert!((inventory_started_ms..=fed_core::time::now_ms()).contains(&since_ms));
        phone_row["since_unix_ms"] = json!(SAMPLE_EPOCH_MS);
        cases.push(reply_case(
            "devices-read-computer-and-held-phone",
            read,
            result,
        ));

        let clear = request(
            VAULT_HOLD_CLEAR_OPERATION,
            json!({"fingerprint": phone.fingerprint(), "clear": true}),
        );
        let ack = direct(&rig.hub, &clear, true).await;
        assert_eq!(store.remote_pair_vault_hold(phone).unwrap(), None);
        cases.push(reply_case("vault-hold-clear-ack", clear, ack));
    }

    pub(crate) async fn append_remote_pairing_ops_cases(cases: &mut Vec<Value>) {
        let rig = Rig::with_keys(synthetic_key(0x20), synthetic_key(0x40));
        let app = synthetic_key(0x60).public();
        let phone = rig.device.public();
        let computer = rig.confirmer.public();
        let store = &rig.fixture.store;
        let binding = store.qr_account_binding().unwrap().unwrap();
        store
            .rdv_apply_authoritative_registry_snapshot_bound(
                &[
                    (phone, &[][..], None, None, false),
                    (app, &[][..], None, None, false),
                    (computer, &[][..], None, None, false),
                ],
                2,
                &[],
                &[
                    (phone, "Example Phone"),
                    (app, "Example Desktop"),
                    (computer, "Example Computer"),
                ],
                Some(&binding),
                &[],
            )
            .unwrap();
        let db = rig.db();
        for (key, platform, name, capabilities) in [
            (phone, "ios", "Example Phone", "[]"),
            (app, "macos", "Example Desktop", "[]"),
            (computer, "linux", "Example Computer", r#"["fed-serve"]"#),
        ] {
            db.execute("INSERT OR REPLACE INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name, updated_ms,
                enrollment_id, supersession_generation, capabilities) VALUES (?1, ?2, ?3, 0, ?1, '0', ?4)",
                rusqlite::params![key.to_hex(), platform, name, capabilities]).unwrap();
        }
        let candidates = request(REMOTE_PAIRING_CANDIDATES_READ_OPERATION, json!({}));
        let result = direct(&rig.hub, &candidates, false).await;
        let devices = result["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2, "{result}");
        for (key, class) in [(phone, "phone"), (app, "app")] {
            let fingerprint = key.fingerprint();
            let device = devices
                .iter()
                .find(|row| row["fingerprint"] == fingerprint)
                .unwrap();
            assert_eq!(device["class"], class);
            assert_eq!(device["short_fingerprint"], fingerprint[..8]);
        }
        cases.push(reply_case("candidates-phone-and-app", candidates, result));
        confirmer_cases(&rig, cases).await;
        inventory_cases(&rig, cases).await;
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

pub(crate) use ops_vectors::append_remote_pairing_ops_cases;

#[tokio::test]
async fn remote_pair_rotation_while_grant_waits_for_the_sqlite_writer_cannot_commit() {
    ended_session_cannot_grant(false).await;
}

#[tokio::test]
async fn remote_pair_driver_eof_while_grant_waits_for_the_sqlite_writer_cannot_commit() {
    ended_session_cannot_grant(true).await;
}

async fn ended_session_cannot_grant(eof: bool) {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    let attempt = rig.confirm(&mut link, &mut device).await;
    let writer = rig.db();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (busy, waiting) = tokio::sync::oneshot::channel();
    *rig.fixture.store.remote_pair_grant_busy.lock().unwrap() = Some(busy);
    let (invalidating, before_invalidate) = tokio::sync::oneshot::channel();
    let (release_invalidation, parked_invalidation) = tokio::sync::oneshot::channel();
    *rig.hub.before_invalidate.lock().unwrap() = Some((invalidating, parked_invalidation));
    let (settling, before_settle) = tokio::sync::oneshot::channel();
    let (release_settle, parked_settle) = std::sync::mpsc::channel();
    *rig.hub.before_grant_result.lock().unwrap() = Some((settling, parked_settle));
    device.send(Frame::Match(true)).await;
    timeout(WAIT, waiting)
        .await
        .unwrap()
        .expect("grant must contend for the SQLite writer");

    let _successor = if eof {
        // Drop the actual transport without a bye. Observe the closing event
        // without running owner cleanup, which could itself wait on SQLite.
        link.tasks[1].abort();
        assert!((&mut link.tasks[1]).await.unwrap_err().is_cancelled());
        timeout(WAIT, async {
            while !matches!(
                link._target_events.recv().await.unwrap(),
                SessionEvent::Closed(_)
            ) {}
        })
        .await
        .unwrap();
        None
    } else {
        let successor = rig.control().await;
        assert!(rig.hub.register(successor.control.clone()));
        Some(successor)
    };
    if link.control.ended.is_cancelled() {
        timeout(WAIT, before_invalidate).await.unwrap().unwrap();
    }
    writer.execute_batch("ROLLBACK").unwrap();
    timeout(WAIT, before_settle).await.unwrap().unwrap();
    let granted_before_invalidation = rig
        .fixture
        .store
        .roster_entry(rig.device.public())
        .unwrap()
        .is_some();
    release_settle.send(()).unwrap();
    release_invalidation.send(()).unwrap();
    assert!(
        !granted_before_invalidation,
        "the exact session fence must stop a grant even before the cleanup writer runs"
    );
    assert_eq!(
        device.next().await,
        Frame::Result(wire::Outcome::NotGranted)
    );
    assert!(rig
        .fixture
        .store
        .roster_entry(rig.device.public())
        .unwrap()
        .is_none());
    let receipts: i64 = rig
        .db()
        .query_row(
            "SELECT COUNT(*) FROM remote_pair_receipts WHERE window_id = ?1",
            [attempt.window.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 0);
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_poisoned_registration_does_not_admit_a_control() {
    let rig = Rig::new();
    let link = rig.control().await;
    let hub = Arc::clone(&rig.hub);
    assert!(std::thread::spawn(move || {
        let _registry = hub.controls.lock().unwrap();
        panic!("poison the control registry");
    })
    .join()
    .is_err());
    assert!(!rig.hub.register(link.control.clone()));
    rig.hub
        .control_frame(
            &link.control,
            Frame::Open {
                device_key: *rig.device.public().as_bytes(),
                class: Class::Phone,
            },
        )
        .await;
    let windows: i64 = rig
        .db()
        .query_row("SELECT COUNT(*) FROM remote_pair_windows", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(windows, 0);
}

#[tokio::test]
async fn remote_pair_confirmer_expires_opened_windows_and_quarantines_unanswered_open() {
    for opened in [true, false] {
        let rig = Rig::new();
        let mut link = rig.control().await;
        assert!(rig.hub.register(link.control.clone()));
        let peer = rig.confirmer.public().fingerprint();
        let device = rig.device.public().fingerprint();
        let id = rig
            .hub
            .open_confirmer(&peer, &device, Class::Phone)
            .await
            .unwrap();
        assert!(matches!(
            link.next().await,
            FedHeader::RemotePairOpen { .. }
        ));
        let window = wire::Window {
            id: [9; 16],
            generation: std::num::NonZeroU64::MIN,
        };
        if opened {
            rig.hub
                .control_frame(&link.control, Frame::Opened(window))
                .await;
        }
        let mut watch = TestWatch(rig.hub.confirmer.subscribe());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(wire::WINDOW_LIFETIME_S)).await;
        // An opened window only starts cancelling at the deadline; the
        // target's `done` decides the terminal state.
        let state = if opened { "cancelling" } else { "expired" };
        let notice = timeout(WAIT, watch.wait_for(|value| value["state"] == state))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(notice["attempt_id"], id);
        tokio::time::resume();
        if opened {
            assert!(
                matches!(link.next().await, FedHeader::RemotePairCancel(received) if received == window)
            );
            rig.hub
                .control_frame(
                    &link.control,
                    Frame::WindowRefused {
                        window,
                        code: RefusalCode::Expired,
                    },
                )
                .await;
            rig.hub
                .control_frame(
                    &link.control,
                    Frame::Done {
                        window,
                        outcome: wire::DoneOutcome::NotGranted,
                    },
                )
                .await;
            assert_eq!(watch.borrow()["state"], "expired");
            assert_eq!(watch.borrow()["attempt_id"], id);
        } else {
            rig.hub
                .control_frame(&link.control, Frame::Opened(window))
                .await;
            assert_eq!(
                watch.borrow(),
                notice,
                "late open response never revives the expired attempt"
            );
            // The quarantined session retires for a rotation, and no open
            // goes out on it in the meantime.
            timeout(WAIT, link.control.ended.cancelled()).await.unwrap();
            assert_eq!(
                rig.hub.open_confirmer(&peer, &device, Class::Phone).await,
                Err("fed_target_unavailable")
            );
        }
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

/// The target can commit a grant just before the confirmer's local deadline
/// and send `done` after it. After `opened`, only the target's `done` or the
/// loss of the control session settles the attempt, so the confirmer reports
/// the target's grant instead of its own expiry.
#[tokio::test]
async fn remote_pair_confirmer_deadline_after_open_waits_for_the_targets_done() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    assert!(rig.hub.register(link.control.clone()));
    let peer = rig.confirmer.public().fingerprint();
    let device = rig.device.public().fingerprint();
    let id = rig
        .hub
        .open_confirmer(&peer, &device, Class::Phone)
        .await
        .unwrap();
    assert!(matches!(
        link.next().await,
        FedHeader::RemotePairOpen { .. }
    ));
    let window = wire::Window {
        id: [9; 16],
        generation: std::num::NonZeroU64::MIN,
    };
    let attempt = wire::Attempt {
        window,
        transcript_hash: [4; 32],
    };
    rig.hub
        .control_frame(&link.control, Frame::Opened(window))
        .await;
    rig.hub
        .control_frame(
            &link.control,
            Frame::Code {
                attempt,
                code: wire::code(&attempt.transcript_hash),
            },
        )
        .await;
    let mut watch = TestWatch(rig.hub.confirmer.subscribe());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(wire::WINDOW_LIFETIME_S)).await;
    let notice = timeout(
        WAIT,
        watch.wait_for(|value| value["state"] == "cancelling" || value["state"] == "expired"),
    )
    .await
    .unwrap()
    .unwrap()
    .clone();
    tokio::time::resume();
    assert_eq!(
        notice["state"], "cancelling",
        "after `opened`, C's own deadline must not decide the outcome"
    );
    assert!(
        matches!(link.next().await, FedHeader::RemotePairCancel(received) if received == window)
    );
    assert!(
        rig.hub.confirmer.take_answer(&id).is_err(),
        "the deadline still ends the local prompt"
    );
    rig.hub
        .control_frame(
            &link.control,
            Frame::Done {
                window,
                outcome: wire::DoneOutcome::Granted,
            },
        )
        .await;
    assert_eq!(watch.borrow()["state"], "granted");
    assert_eq!(watch.borrow()["attempt_id"], id);
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// A cancelled attempt waits for the target's `done` only so long. Past that
/// the outcome is unknown here: the watch says so, never "failed", and the
/// attempt's leases are free for a new attempt.
#[tokio::test]
async fn remote_pair_confirmer_cancel_without_done_ends_result_unknown() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    assert!(rig.hub.register(link.control.clone()));
    let peer = rig.confirmer.public().fingerprint();
    let device = rig.device.public().fingerprint();
    let id = rig
        .hub
        .open_confirmer(&peer, &device, Class::Phone)
        .await
        .unwrap();
    assert!(matches!(
        link.next().await,
        FedHeader::RemotePairOpen { .. }
    ));
    let window = wire::Window {
        id: [9; 16],
        generation: std::num::NonZeroU64::MIN,
    };
    rig.hub
        .control_frame(&link.control, Frame::Opened(window))
        .await;
    let mut watch = TestWatch(rig.hub.confirmer.subscribe());
    rig.hub.confirmer.cancel(&id).await.unwrap();
    assert_eq!(watch.borrow()["state"], "cancelling");
    assert!(
        matches!(link.next().await, FedHeader::RemotePairCancel(received) if received == window)
    );
    tokio::time::pause();
    tokio::time::advance(confirmer::CANCEL_RESULT_WAIT + Duration::from_secs(1)).await;
    let notice = timeout(WAIT, watch.wait_for(|value| value["state"] != "cancelling"))
        .await
        .expect("a cancelled attempt must not wait for the target's done forever")
        .unwrap()
        .clone();
    tokio::time::resume();
    assert_eq!(notice["state"], "result_unknown");
    assert_eq!(notice["attempt_id"], id);
    // A late `done` cannot reopen the ended attempt.
    rig.hub
        .control_frame(
            &link.control,
            Frame::Done {
                window,
                outcome: wire::DoneOutcome::Granted,
            },
        )
        .await;
    assert_eq!(watch.borrow()["state"], "result_unknown");
    let next = rig
        .hub
        .open_confirmer(&peer, &device, Class::Phone)
        .await
        .expect("the unknown result releases the attempt's leases");
    assert_ne!(next, id);
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// A watch that names its attempt gets that attempt's own terminal state,
/// even when a newer attempt replaced it on the shared watch first: while
/// the watch's delivery was held up, or before the watch subscribed.
#[tokio::test]
async fn remote_pair_watch_for_an_attempt_keeps_its_terminal_after_a_retry() {
    use subc_protocol::Principal;
    for subscribe_late in [false, true] {
        let rig = Rig::new();
        let mut link = rig.control().await;
        assert!(rig.hub.register(link.control.clone()));
        let peer = rig.confirmer.public().fingerprint();
        let device = rig.device.public().fingerprint();
        let first = rig
            .hub
            .open_confirmer(&peer, &device, Class::Phone)
            .await
            .unwrap();
        assert!(matches!(
            link.next().await,
            FedHeader::RemotePairOpen { .. }
        ));
        let window = wire::Window {
            id: [9; 16],
            generation: std::num::NonZeroU64::MIN,
        };
        rig.hub
            .control_frame(&link.control, Frame::Opened(window))
            .await;
        let request = serde_json::json!({
            "method": crate::REMOTE_PAIRING_WATCH_OPERATION,
            "params": {"attempt_id": first},
        });
        let (sender, mut notices) = mpsc::unbounded_channel::<serde_json::Value>();
        let (release, parked) = tokio::sync::oneshot::channel::<()>();
        let start = |parked: Option<tokio::sync::oneshot::Receiver<()>>| {
            let hub = Arc::clone(&rig.hub);
            let request = request.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut parked = parked;
                crate::remote_pairing::serve(
                    Some(&hub),
                    Some(&Principal::Direct),
                    &request,
                    true,
                    |_| async { Ok(()) },
                    |body| {
                        let parked = parked.take();
                        let sender = sender.clone();
                        async move {
                            let _ = sender.send(serde_json::from_slice(&body).unwrap());
                            // Hold delivery after the first notice.
                            if let Some(parked) = parked {
                                let _ = parked.await;
                            }
                            true
                        }
                    },
                    std::future::pending(),
                )
                .await
            })
        };
        let mut watcher = None;
        if !subscribe_late {
            watcher = Some(start(Some(parked)));
            let notice = timeout(WAIT, notices.recv()).await.unwrap().unwrap();
            assert_eq!(notice["attempt_id"], first);
            assert_eq!(notice["state"], "connecting");
        }
        // The first attempt ends with the target's grant, and a retry starts.
        rig.hub
            .control_frame(
                &link.control,
                Frame::Done {
                    window,
                    outcome: wire::DoneOutcome::Granted,
                },
            )
            .await;
        let second = rig
            .hub
            .open_confirmer(&peer, &device, Class::Phone)
            .await
            .unwrap();
        assert_ne!(second, first);
        assert!(matches!(
            link.next().await,
            FedHeader::RemotePairOpen { .. }
        ));
        let watcher = match watcher {
            Some(watcher) => {
                release.send(()).unwrap();
                watcher
            }
            None => start(None),
        };
        let outcome = timeout(WAIT, watcher)
            .await
            .expect("the named attempt's watch must end with its own terminal state")
            .unwrap();
        assert!(matches!(outcome, HandlerOutcome::Streamed));
        drop(sender);
        let mut last = None;
        while let Some(notice) = notices.recv().await {
            assert_eq!(
                notice["attempt_id"], first,
                "subscribe_late={subscribe_late}: the retry's events reached the first attempt's watch: {notice}"
            );
            last = Some(notice);
        }
        assert_eq!(
            last.unwrap()["state"],
            "granted",
            "subscribe_late={subscribe_late}"
        );
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

/// Hold every slot of the target's control queue. The reservations bypass
/// Tokio's cooperative budget, which would otherwise stop the loop early with
/// slots still free.
fn hold_queue(handle: &SessionHandle) -> Vec<fed_core::session::SessionSendPermit<'_>> {
    use futures_util::FutureExt;
    std::iter::from_fn(|| {
        tokio::task::unconstrained(handle.reserve_send())
            .now_or_never()
            .map(Result::unwrap)
    })
    .collect()
}

/// The target's `done` is the confirmer's only final answer after `opened`.
/// A queue that stays full past one enqueue deadline, then drains while the
/// session lives on, still delivers it.
#[tokio::test]
async fn remote_pair_target_retries_its_terminal_until_queued() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let live = rig.open_window(&mut link).await;
    let window = rig.hub.target(rig.device.public()).unwrap();
    let handle = link.control.handle.clone();
    let held = hold_queue(&handle);
    assert!(!held.is_empty());
    let hub = Arc::clone(&rig.hub);
    let end = tokio::spawn(async move {
        hub.end_target(&window, RefusalCode::Expired.into()).await;
    });
    // `end_target` forgets the in-memory target and, in the same poll, starts
    // queueing the terminal frames; wait for that before moving the clock.
    timeout(WAIT, async {
        while rig.hub.target(rig.device.public()).is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::pause();
    // Past both frames' three-second enqueue deadlines.
    tokio::time::sleep(Duration::from_secs(7)).await;
    drop(held);
    tokio::time::resume();
    assert!(
        matches!(link.next().await, FedHeader::RemotePairRefused(wire::ControlRefusal::Window { window, code: RefusalCode::Expired }) if window == live)
    );
    assert!(
        matches!(link.next().await, FedHeader::RemotePairDone { window, outcome: wire::DoneOutcome::NotGranted } if window == live)
    );
    timeout(WAIT, end).await.unwrap().unwrap();
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// A target whose store refuses to fence the window still answers the
/// confirmer, from what the store says about a grant.
#[tokio::test]
async fn remote_pair_target_sends_its_terminal_when_invalidation_fails() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let live = rig.open_window(&mut link).await;
    let window = rig.hub.target(rig.device.public()).unwrap();
    rig.db()
        .execute_batch(
            "CREATE TRIGGER refuse_mark_dead BEFORE UPDATE OF dead ON remote_pair_windows
             BEGIN SELECT RAISE(ABORT, 'invalidation injected failure'); END",
        )
        .unwrap();
    rig.hub
        .end_target(&window, RefusalCode::Expired.into())
        .await;
    assert!(
        matches!(link.next().await, FedHeader::RemotePairRefused(wire::ControlRefusal::Window { window, code: RefusalCode::Expired }) if window == live)
    );
    assert!(
        matches!(link.next().await, FedHeader::RemotePairDone { window, outcome: wire::DoneOutcome::NotGranted } if window == live)
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_op_confirm_uses_typed_decision_only_on_unsupported_platform() {
    use std::future::{pending, ready};
    let rig = Rig::new();
    let mut link = rig.control().await;
    assert!(rig.hub.register(link.control.clone()));
    let peer = rig.confirmer.public().fingerprint();
    let device = rig.device.public().fingerprint();
    for (index, (error, code)) in [
        (
            OperatorConfirmError::Declined,
            Some("fed_operator_confirmation_refused"),
        ),
        (
            OperatorConfirmError::Backoff {
                retry_after_ms: Some(12),
            },
            // The attempt is declined below, so a backoff is a refusal with
            // no retry hint: retrying cannot reopen it.
            Some("fed_operator_confirmation_refused"),
        ),
        (
            OperatorConfirmError::PresenceUnavailable,
            Some("fed_operator_confirmation_refused"),
        ),
        (
            OperatorConfirmError::OperationInvalid,
            Some("fed_operator_confirmation_refused"),
        ),
        (
            OperatorConfirmError::PresenceSetupRequired,
            Some("fed_operator_confirmation_refused"),
        ),
        (OperatorConfirmError::PresenceUnsupportedPlatform, None),
    ]
    .into_iter()
    .enumerate()
    {
        let id = rig
            .hub
            .open_confirmer(&peer, &device, Class::Phone)
            .await
            .unwrap();
        assert!(matches!(
            link.next().await,
            FedHeader::RemotePairOpen { .. }
        ));
        let window = wire::Window {
            id: [9; 16],
            generation: std::num::NonZeroU64::new(index as u64 + 1).unwrap(),
        };
        let attempt = wire::Attempt {
            window,
            transcript_hash: [4; 32],
        };
        rig.hub
            .control_frame(&link.control, Frame::Opened(window))
            .await;
        rig.hub
            .control_frame(
                &link.control,
                Frame::Code {
                    attempt,
                    code: wire::code(&attempt.transcript_hash),
                },
            )
            .await;
        let request = serde_json::json!({"method":"callosum.remote_pairing_confirm","params":{"attempt_id":id,"decision":"confirm"}});
        let result = crate::remote_pairing::serve(
            Some(&rig.hub),
            Some(&subc_protocol::Principal::Direct),
            &request,
            false,
            |_| ready(Err(error)),
            |_| ready(true),
            pending(),
        )
        .await;
        match code {
            Some(expected) => assert!(
                matches!(result, HandlerOutcome::ErrorWithDetail { ref code, ref detail, .. } if code == expected && detail.get("retry_after_ms").is_none()),
                "{result:?}"
            ),
            None => assert!(matches!(result, HandlerOutcome::Response(_))),
        }
        if error == OperatorConfirmError::PresenceSetupRequired {
            crate::trust_confirmation::test_support::assert_setup_required(
                &result,
                "This pairing attempt ended.",
            );
        }
        assert!(
            matches!(link.next().await, FedHeader::RemotePairConfirm { decision, .. } if decision == if code.is_none() { Decision::Confirm } else { Decision::Decline })
        );
        rig.hub
            .control_frame(
                &link.control,
                Frame::Done {
                    window,
                    outcome: wire::DoneOutcome::NotGranted,
                },
            )
            .await;
    }
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_post_claim_failures_only_send_done_and_audit_the_cause() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    for (fault, audit) in [
        ("reveal", "invalid_nonce_reveal"),
        ("bye", "device_bye_failed"),
        ("store", "grant_store_failed"),
    ] {
        let mut device = rig.opened(&mut link).await;
        match fault {
            "reveal" => device.send(Frame::Reveal([9; 32])).await,
            "bye" => device.send(Frame::Bye(wire::ByeCode::Failed)).await,
            _ => {
                rig.confirm(&mut link, &mut device).await;
                rig.db().execute_batch("CREATE TRIGGER refuse_pair_grant BEFORE INSERT ON remote_pair_grants BEGIN SELECT RAISE(ABORT, 'grant injected failure'); END").unwrap();
                device.send(Frame::Match(true)).await;
            }
        }
        assert!(
            matches!(
                link.next().await,
                FedHeader::RemotePairDone {
                    outcome: wire::DoneOutcome::NotGranted,
                    ..
                }
            ),
            "no typed refused frame for {fault}"
        );
        assert_eq!(
            device.next().await,
            Frame::Result(wire::Outcome::NotGranted)
        );
        let decision: String = rig.db().query_row("SELECT decision FROM fed_audit WHERE tool = 'remote_pair' ORDER BY rowid DESC LIMIT 1", [], |row| row.get(0)).unwrap();
        assert_eq!(decision, audit);
    }
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

struct Link {
    control: Control,
    events: mpsc::Receiver<SessionEvent>,
    _target_events: mpsc::Receiver<SessionEvent>,
    _c_handle: SessionHandle,
    tasks: [JoinHandle<()>; 2],
}

impl Link {
    async fn next(&mut self) -> FedHeader {
        timeout(WAIT, async {
            loop {
                if let Some(SessionEvent::Frame(frame)) = self.events.recv().await {
                    return frame.header;
                }
                assert!(!self.events.is_closed(), "control session closed");
            }
        })
        .await
        .unwrap()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.control.ended.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct DeviceLeg {
    client: DuplexStream,
    noise: NoiseSession,
}

#[tokio::test]
async fn remote_pair_reap_racing_terminal_cleanup_sends_done() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let live = rig.open_window(&mut link).await;
    let window = rig.hub.target(rig.device.public()).unwrap();
    let (entered, entered_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    *rig.hub.before_invalidate.lock().unwrap() = Some((entered, release_rx));
    let hub = Arc::clone(&rig.hub);
    let end = tokio::spawn(async move {
        hub.end_target(&window, RefusalCode::Expired.into()).await;
    });
    timeout(WAIT, entered_rx).await.unwrap().unwrap();
    rig.db()
        .execute(
            "UPDATE remote_pair_windows SET deadline_ms = 0 WHERE window_id = ?1",
            [live.id],
        )
        .unwrap();
    // The startup sweep uses the same reaper as the opener.
    rig.fixture.store.remote_pair_recover().unwrap();
    release.send(()).unwrap();
    end.await.unwrap();
    assert!(
        matches!(link.next().await, FedHeader::RemotePairRefused(wire::ControlRefusal::Window { window, code: RefusalCode::Expired }) if window == live)
    );
    assert!(
        matches!(link.next().await, FedHeader::RemotePairDone { window, outcome: wire::DoneOutcome::NotGranted } if window == live)
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_warns_once_when_the_new_device_has_a_higher_key() {
    let own = Fixture::new().local.public();
    let high = loop {
        let key = DeviceKeypair::generate().unwrap();
        if key.public() > own {
            break key;
        }
    };
    let low = DeviceKeypair::generate_for_app().unwrap();
    for (device, warnings) in [(high, 1), (low, 0)] {
        let fingerprint = device.public().fingerprint();
        let rig = Rig::with_keys(DeviceKeypair::generate().unwrap(), device);
        assert_eq!(rig.fixture.local.public(), own);
        let mark = crate::rdv_control::install_test_logger();
        let mut link = rig.control().await;
        let mut device = rig.opened(&mut link).await;
        rig.confirm(&mut link, &mut device).await;
        device.send(Frame::Match(true)).await;
        assert!(matches!(
            device.next().await,
            Frame::Result(wire::Outcome::Granted { .. })
        ));
        let logged = crate::rdv_control::test_records_since(mark)
            .into_iter()
            .filter(|record| {
                record.level == tracing::Level::WARN
                    && record.message.contains(&fingerprint[..8])
                    && record.message.contains("higher than this computer's")
            })
            .count();
        assert_eq!(logged, warnings);
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

#[tokio::test]
async fn remote_pair_committed_grant_wins_while_its_result_is_paused() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    let attempt = rig.confirm(&mut link, &mut device).await;
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, parked) = std::sync::mpsc::channel();
    *rig.hub.before_grant_result.lock().unwrap() = Some((entered, parked));
    device.send(Frame::Match(true)).await;
    timeout(WAIT, waiting).await.unwrap().unwrap();
    assert!(rig
        .fixture
        .store
        .remote_pair_was_granted(attempt.window)
        .unwrap());
    rig.hub
        .control_frame(&link.control, Frame::Cancel(attempt.window))
        .await;
    tokio::time::pause();
    let terminal = timeout(WAIT, link.next()).await;
    tokio::time::resume();
    release.send(()).unwrap();
    assert!(
        matches!(terminal, Ok(FedHeader::RemotePairDone { window, outcome: wire::DoneOutcome::Granted }) if window == attempt.window)
    );
    assert!(matches!(
        device.next().await,
        Frame::Result(wire::Outcome::Granted { .. })
    ));
    assert!(
        timeout(Duration::from_millis(100), link.next())
            .await
            .is_err(),
        "must not send another terminal"
    );
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

struct ParkedNotice {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl crate::config_consent::ModuleService for ParkedNotice {
    async fn call(
        &self,
        method: &str,
        _: serde_json::Value,
        _: Duration,
    ) -> Result<serde_json::Value, crate::config_consent::ServiceError> {
        assert_eq!(method, "notice.post");
        self.entered
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(())
            .unwrap();
        self.release.notified().await;
        Ok(serde_json::Value::Null)
    }
}

#[tokio::test]
async fn remote_pair_shutdown_drains_post_grant_notice() {
    let rig = Rig::new();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let notice = Arc::new(ParkedNotice {
        entered: Mutex::new(Some(entered)),
        release: tokio::sync::Notify::new(),
    });
    assert!(rig.hub.notices.set(notice.clone()).is_ok());
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    rig.confirm(&mut link, &mut device).await;
    device.send(Frame::Match(true)).await;
    timeout(WAIT, waiting).await.unwrap().unwrap();
    assert!(matches!(
        device.next().await,
        Frame::Result(wire::Outcome::Granted { .. })
    ));
    assert!(matches!(
        link.next().await,
        FedHeader::RemotePairDone {
            outcome: wire::DoneOutcome::Granted,
            ..
        }
    ));
    rig.shutdown.cancel();
    assert!(
        timeout(Duration::from_millis(100), rig.hub.drain(WAIT))
            .await
            .is_err(),
        "only the notice should still hold drain open"
    );
    notice.release.notify_one();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_typed_device_byes_refuse_after_code_on_direct() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    for code in [wire::ByeCode::Declined, wire::ByeCode::ClassNotAllowed] {
        let mut device = rig.opened(&mut link).await;
        device.send(Frame::Reveal([8; 32])).await;
        let FedHeader::RemotePairCode { attempt, .. } = link.next().await else {
            panic!("code missing");
        };
        device.send(Frame::Bye(code)).await;
        expect_typed_done(&mut link, attempt.window, code).await;
    }
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_typed_device_bye_refuses_before_nonce_on_target_relay() {
    use fed_core::pairing::remote_pairing_trial;
    let rig = Rig::new();
    let mut link = rig.control().await;
    let window = rig.open_window(&mut link).await;
    let target = rig.hub.target(rig.device.public()).unwrap();
    let leg = rig
        .hub
        .admit_leg(&target, wire::Mode::TargetRelay)
        .await
        .unwrap();
    let (mut server, mut client) = tokio::io::duplex(4096);
    let responder = async {
        let msg = read_handshake_record::<96>(&mut client).await.unwrap();
        remote_pairing_trial(
            &msg,
            Arc::new(rig.device.clone()),
            wire::Purpose::Pair,
            wire::Mode::TargetRelay,
        )
        .unwrap()
        .unwrap()
        .finish()
        .unwrap()
        .send_message2(&mut client)
        .await
        .unwrap()
    };
    let (server_noise, client_noise) = tokio::join!(
        initiate_remote_pairing(
            &mut server,
            Arc::new(rig.fixture.local.clone()),
            rig.device.public(),
            wire::Purpose::Pair,
            wire::Mode::TargetRelay
        ),
        responder
    );
    let hub = Arc::clone(&rig.hub);
    let ceremony = tokio::spawn(async move {
        hub.run_ceremony(
            server,
            server_noise.unwrap(),
            leg,
            wire::Mode::TargetRelay,
            target.deadline,
        )
        .await;
    });
    let mut device = DeviceLeg {
        client,
        noise: client_noise,
    };
    assert!(matches!(device.next().await, Frame::Window(_)));
    device
        .send(Frame::Bye(wire::ByeCode::ClassNotAllowed))
        .await;
    expect_typed_done(&mut link, window, wire::ByeCode::ClassNotAllowed).await;
    timeout(WAIT, ceremony).await.unwrap().unwrap();
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

async fn expect_typed_done(link: &mut Link, expected: wire::Window, bye: wire::ByeCode) {
    assert!(
        matches!(link.next().await, FedHeader::RemotePairRefused(wire::ControlRefusal::Window { window, code }) if window == expected && code.as_str() == bye.as_str())
    );
    assert!(
        matches!(link.next().await, FedHeader::RemotePairDone { window, outcome: wire::DoneOutcome::NotGranted } if window == expected)
    );
}

/// The computer shows a QR code while another computer adds the same phone.
/// The phone's first message says which of the two it means.
#[tokio::test]
async fn a_relay_pipe_serves_the_pairing_that_its_first_message_names() {
    use crate::runtime::stand_in_relay::{relay_ticket, stand_in_relay};
    use fed_core::rdv::PipeSide;
    let rig = Rig::with_keys(
        DeviceKeypair::generate().unwrap(),
        DeviceKeypair::generate_for_app().unwrap(),
    );
    let (device, own) = (Arc::new(rig.device.clone()), rig.fixture.local.public());
    let mut link = rig.control().await;
    let window = rig.open_window(&mut link).await;
    let qr = rig.fixture.open();
    let pipe = || async {
        let (relay, _relay) = stand_in_relay().await;
        rig.hub.accept_relay(
            relay_ticket(relay, PipeSide::B, device.public()),
            device.public(),
        );
        let ticket = relay_ticket(relay, PipeSide::A, own);
        let opened =
            cortexkit_fed_client::open_relay_pipe(&*device, &*device, own, &ticket, |_| {});
        timeout(WAIT, opened).await.unwrap().unwrap()
    };

    let mut remote = pipe().await;
    let mode = wire::Mode::DeviceRelay;
    let mut noise =
        initiate_remote_pairing(&mut remote, device.clone(), own, wire::Purpose::Pair, mode)
            .await
            .expect("the ceremony of the other computer");
    let mut bytes = Vec::new();
    timeout(WAIT, noise.recv_chunk(&mut remote, &mut bytes))
        .await
        .unwrap()
        .unwrap();
    let (_, frame) = wire::Decoder::new().feed(&bytes).unwrap();
    assert!(
        matches!(frame, Some(wire::ReceivedFrame::Frame(Frame::Window(binding))) if binding.window == window)
    );
    assert_eq!(rig.fixture.row(qr).state, "open");
    assert_eq!(rig.hub.qr_trials.window_trials_for_test(qr), None);

    let mut scanned = pipe().await;
    fed_core::transport::initiate_qr_pairing(
        &mut scanned,
        device.clone(),
        own,
        &rig.fixture.secret,
    )
    .await
    .expect("the QR pairing");
    let row = rig.fixture.row(qr);
    assert_eq!(
        (row.state.as_str(), row.peer),
        ("pending", Some(device.public()))
    );
    assert!(rig.hub.live_target(device.public()));
    rig.shutdown.cancel();
    drop((remote, scanned));
    assert!(rig.hub.drain(WAIT).await);
}

#[tokio::test]
async fn remote_pair_shutdown_interrupts_inbound_relay_establishment() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use fed_core::rdv::{DecimalString, PipeSide, RelayGrant};
    let rig = Rig::new();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let pipe = "01JTESTREAYZPJPE0000000000";
    let ticket = crate::rdv_relay::relay_ticket_for_test(
        "test-account".into(),
        origin.clone(),
        true,
        RelayGrant {
            of_seq: None,
            server_seq: DecimalString::from(1),
            pipe_id: pipe.into(),
            relay_url: format!("{origin}/v1/pipe/{pipe}"),
            pipe_token: URL_SAFE_NO_PAD.encode(b"pipe token"),
            side: PipeSide::B,
            peer: rig.device.public().to_hex(),
            issued_at_ms: DecimalString::from(fed_core::time::now_ms()),
            expires_at_ms: DecimalString::from(fed_core::time::now_ms() + 60_000),
        },
    );
    rig.hub.accept_relay(ticket, rig.device.public());
    let (stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let _silent_relay = timeout(WAIT, tokio_tungstenite::accept_async(stream))
        .await
        .unwrap()
        .unwrap();
    assert!(rig
        .hub
        .relay_openers
        .lock()
        .unwrap()
        .contains_key(&rig.device.public()));
    rig.shutdown.cancel();
    assert!(
        rig.hub.drain(Duration::from_secs(1)).await,
        "relay handshake must not wait for its ten-second hold"
    );
    assert!(rig.hub.relay_openers.lock().unwrap().is_empty());
}

impl DeviceLeg {
    async fn send(&mut self, frame: Frame) {
        timeout(WAIT, self.noise.send_all(&mut self.client, &frame.encode()))
            .await
            .unwrap()
            .unwrap();
    }
    async fn next(&mut self) -> Frame {
        let mut bytes = Vec::new();
        timeout(WAIT, self.noise.recv_chunk(&mut self.client, &mut bytes))
            .await
            .unwrap()
            .unwrap();
        let (len, Some(wire::ReceivedFrame::Frame(frame))) =
            wire::Decoder::new().feed(&bytes).unwrap()
        else {
            panic!("expected one frame");
        };
        assert_eq!(len, bytes.len());
        frame
    }
    async fn commit(&mut self, binding: &wire::Binding, device: PublicKey, target: PublicKey) {
        let exchange = wire::Exchange {
            binding,
            device_key: device.as_bytes(),
            target_key: target.as_bytes(),
            mode: wire::Mode::Direct,
            handshake_hash: &self.noise.handshake_hash(),
        };
        let commit = exchange.commitment(&[8; 32]);
        self.send(Frame::Commit(commit)).await;
        assert!(matches!(self.next().await, Frame::Nonce(_)));
    }
}

#[tokio::test]
async fn remote_pair_live_and_status_grants_include_stored_machine_id() {
    const ID: &str = "0123456789abcdef0123456789abcdef";
    const ID_BYTES: fed_core::cpair::MachineId = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    for (class, recorded, expected) in [
        (Class::Phone, Some(ID), Some(ID_BYTES)),
        (Class::App, Some(ID), Some(ID_BYTES)),
        (Class::Phone, None, None),
        (Class::App, None, None),
    ] {
        let mut rig = Rig::new();
        if class == Class::App {
            rig.class = class;
            rig.db().execute("UPDATE rdv_registry_platform SET platform='linux', registry_name='An app' WHERE peer_pubkey_hex=?1", [rig.device.public().to_hex()]).unwrap();
            rig.fixture
                .store
                .remote_pair_permission_set(
                    rig.confirmer.public(),
                    rig.generation,
                    crate::store::RemotePairPermission {
                        phone: true,
                        app: false,
                        computer: false,
                        one_app: false,
                    },
                    crate::store::RemotePairPermission {
                        phone: false,
                        app: true,
                        computer: false,
                        one_app: false,
                    },
                )
                .unwrap();
            assign_group(&rig.fixture.store, "app", "desktop");
        }
        if let Some(recorded) = recorded {
            assert!(rig
                .fixture
                .store
                .record_machine_id(&subc_protocol::MachineId::parse(recorded).unwrap())
                .unwrap());
        }

        timeout(WAIT, async {
            let mut link = rig.control().await;
            let mut device = rig.opened(&mut link).await;
            let attempt = rig.confirm(&mut link, &mut device).await;
            device.send(Frame::Match(true)).await;
            let grant = Frame::Result(wire::Outcome::Granted {
                target_key: *rig.fixture.local.public().as_bytes(),
                machine_id: expected,
            });
            assert_eq!(
                device.next().await,
                grant,
                "ceremony: class={class:?} {recorded:?}"
            );

            let mut status = rig.direct_leg(wire::Purpose::Status).await;
            status.send(Frame::Status(attempt)).await;
            assert_eq!(
                status.next().await,
                grant,
                "status: class={class:?} {recorded:?}"
            );
        })
        .await
        .unwrap();
    }
}

/// From the phone's frame to its roster row. A phone is paired whatever its
/// proof is worth; only a genuine chain earns the mark.
#[tokio::test]
async fn remote_pair_android_proof_reaches_the_roster_and_only_a_genuine_one_earns_the_mark() {
    use crate::{
        android_attest::Refusal,
        android_proof::{
            fixture::{chain, chain_with, trust_test_chains, unlocked, OTHER_SERIAL},
            ProofState,
        },
    };
    use fed_core::pairing::{PairingProof, ProofChallenge};
    type MakeFrame = fn(ProofChallenge) -> Vec<u8>;
    let cases: [(MakeFrame, Option<ProofState>); 4] = [
        (
            |challenge| {
                PairingProof::AndroidKey {
                    chain: chain(challenge),
                }
                .frame()
                .unwrap()
            },
            Some(ProofState::Accepted),
        ),
        (
            |challenge| {
                PairingProof::AndroidKey {
                    chain: chain_with(challenge, unlocked),
                }
                .frame()
                .unwrap()
            },
            Some(ProofState::Refused(Refusal::Unlocked)),
        ),
        (
            |_| {
                PairingProof::AndroidKey {
                    chain: vec![vec![0x30, 0x82], vec![0x30]],
                }
                .frame()
                .unwrap()
            },
            Some(ProofState::Refused(Refusal::Invalid)),
        ),
        // Not even certificates: the slot is spent, and nothing is recorded.
        (
            |_| {
                fed_core::frame::encode_frame(
                    br#"{"type":"pairing_attestation","format":"android-key-attestation","chain":["not base64!"]}"#,
                    &[],
                )
                .unwrap()
            },
            None,
        ),
    ];
    for (frame, state) in cases {
        let rig = Rig::new();
        trust_test_chains(&rig.fixture.store);
        rig.fixture
            .store
            .android_put_list_for_test(fed_core::time::now_ms(), &[OTHER_SERIAL]);
        timeout(WAIT, async {
            let mut link = rig.control().await;
            let mut device = rig.opened(&mut link).await;
            rig.confirm(&mut link, &mut device).await;
            let challenge = ProofChallenge::remote_pairing(&device.noise.handshake_hash());
            device
                .noise
                .send_all(&mut device.client, &frame(challenge))
                .await
                .unwrap();
            device.send(Frame::Match(true)).await;
            assert!(matches!(
                device.next().await,
                Frame::Result(wire::Outcome::Granted { .. })
            ));
        })
        .await
        .unwrap();
        let stored = rig
            .fixture
            .store
            .android_proof(rig.device.public())
            .unwrap();
        assert_eq!(stored.map(|proof| proof.state), state);
        let accepted = state == Some(ProofState::Accepted);
        let marks: (bool, bool) = rig
            .db()
            .query_row(
                "SELECT attest_public_key IS NOT NULL, build_class IS NOT NULL
                 FROM roster WHERE peer_pubkey_hex = ?1",
                [rig.device.public().to_hex()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(marks, (accepted, accepted), "{state:?}");
    }
}

async fn ordinary_dial_after_app_grant(recover_status: bool) {
    use crate::runtime::{build_runtimes_with_control, run_listener, Shared};
    use fed_core::profile::Profile;
    use tokio::net::{TcpListener, TcpStream};

    let mut rig = Rig::new();
    rig.class = Class::App;
    rig.db().execute("UPDATE rdv_registry_platform SET platform='linux', registry_name='An app' WHERE peer_pubkey_hex=?1", [rig.device.public().to_hex()]).unwrap();
    rig.fixture
        .store
        .remote_pair_permission_set(
            rig.confirmer.public(),
            rig.generation,
            crate::store::RemotePairPermission {
                phone: true,
                app: false,
                computer: false,
                one_app: false,
            },
            crate::store::RemotePairPermission {
                phone: false,
                app: true,
                computer: false,
                one_app: false,
            },
        )
        .unwrap();
    rig.fixture
        .store
        .edit_device_configuration(|state| {
            state
                .groups
                .insert("desktop".into(), crate::store::PermissionGroup::default());
            state
                .remote_pair_groups
                .insert("app".into(), "desktop".into());
            Ok(())
        })
        .unwrap();
    let boot_revision = rig.fixture.store.device_configuration_revision().unwrap();
    let own = rig.fixture.local.clone();
    let shared = Arc::new(Shared::for_test(
        own.clone(),
        Profile::parse("{}", own.public()).unwrap(),
        rig.fixture.store.clone(),
        &rig.fixture.dir,
    ));
    let (_, router, runtime) = build_runtimes_with_control(shared.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Arc::new(router);
    let serving = router.remote_pairing();
    let config = || rig.config();
    serving.configure(config());
    let listener = tokio::spawn(run_listener(
        listener,
        own.clone(),
        Vec::new(),
        router.clone(),
        Default::default(),
        shared.shutdown.clone(),
        Arc::clone(&shared.health),
    ));

    // The status variant seeds a settled receipt through a store-backed hub
    // with no live runtime, so the status responder alone must publish it.
    let mut policy_watch = if recover_status {
        let detached = RemotePairHub::new(Arc::clone(&rig.fixture.store));
        detached.configure(config());
        rig.hub = detached;
        None
    } else {
        rig.hub = serving;
        Some(runtime.spawn_device_configuration_changes(boot_revision))
    };
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    let attempt = rig.confirm(&mut link, &mut device).await;
    device.send(Frame::Match(true)).await;
    let granted = Frame::Result(wire::Outcome::Granted {
        target_key: *own.public().as_bytes(),
        machine_id: None,
    });
    assert_eq!(device.next().await, granted);
    if recover_status {
        assert!(!router.pinned_keys().contains(&rig.device.public()));
        policy_watch = Some(runtime.spawn_device_configuration_changes(boot_revision));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut noise = initiate_remote_pairing(
            &mut stream,
            Arc::new(rig.device.clone()),
            own.public(),
            wire::Purpose::Status,
            wire::Mode::Direct,
        )
        .await
        .unwrap();
        noise
            .send_all(&mut stream, &Frame::Status(attempt).encode())
            .await
            .unwrap();
        let mut decoder = wire::Decoder::new();
        let result = loop {
            let mut bytes = Vec::new();
            noise.recv_chunk(&mut stream, &mut bytes).await.unwrap();
            let (used, frame) = decoder.feed(&bytes).unwrap();
            assert_eq!(used, bytes.len());
            if let Some(frame) = frame {
                break frame;
            }
        };
        assert_eq!(result, wire::ReceivedFrame::Frame(granted));
    }

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut noise = initiate(&mut stream, Arc::new(rig.device.clone()), own.public())
        .await
        .expect("the listener must admit the app's first ordinary dial immediately after Granted");
    let hello = HelloParams {
        max_subscriptions: 0,
        max_body_bytes: 16_384,
        max_in_flight: 16,
        keepalive_interval_ms: 60_000,
        incarnation: uuid::Uuid::new_v4().to_string(),
        ledger_epoch: uuid::Uuid::new_v4().to_string(),
        device_name: "app".into(),
        features: Vec::new(),
        connection_attempt_id: None,
        quantum_safe_link: true,
        app_version: None,
    };
    exchange_hello(&mut stream, &mut noise, &hello)
        .await
        .expect("accepted app must finish ordinary hello");
    shared.shutdown.cancel();
    policy_watch.unwrap().await.unwrap();
    listener.await.unwrap();
}

#[tokio::test]
async fn remote_pair_granted_admits_first_ordinary_app_dial() {
    timeout(WAIT, ordinary_dial_after_app_grant(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn remote_pair_status_granted_admits_first_ordinary_app_dial() {
    timeout(WAIT, ordinary_dial_after_app_grant(true))
        .await
        .unwrap();
}

/// Register the control, open an attempt on C and deliver T's `opened` and
/// code for it.
async fn open_with_code(rig: &Rig, link: &mut Link) -> (String, wire::Attempt) {
    assert!(rig.hub.register(link.control.clone()));
    let id = rig
        .hub
        .open_confirmer(
            &rig.confirmer.public().fingerprint(),
            &rig.device.public().fingerprint(),
            Class::Phone,
        )
        .await
        .unwrap();
    assert!(matches!(
        link.next().await,
        FedHeader::RemotePairOpen { .. }
    ));
    let attempt = wire::Attempt {
        window: wire::Window {
            id: [9; 16],
            generation: std::num::NonZeroU64::MIN,
        },
        transcript_hash: [4; 32],
    };
    rig.hub
        .control_frame(&link.control, Frame::Opened(attempt.window))
        .await;
    rig.hub
        .control_frame(
            &link.control,
            Frame::Code {
                attempt,
                code: wire::code(&attempt.transcript_hash),
            },
        )
        .await;
    (id, attempt)
}

/// The target grants only after the confirming computer's `confirm`. If the
/// control session is lost after a confirm went out (a cancel may follow
/// it), the target may already have granted and the confirmer does not know
/// the outcome, so it must not say "declined". Without a confirm, cancelled
/// or not, opened window or not, the target cannot have granted: the attempt
/// ends `declined` with `fed_target_unavailable`.
#[tokio::test]
async fn remote_pair_confirmer_session_loss_is_result_unknown_only_after_a_confirm() {
    for case in [
        "confirmed",
        "confirmed_then_cancelled",
        "cancelling",
        "cancelled_before_open",
        "unanswered",
    ] {
        let rig = Rig::new();
        let mut link = rig.control().await;
        let id = if case == "cancelled_before_open" {
            assert!(rig.hub.register(link.control.clone()));
            let id = rig
                .hub
                .open_confirmer(
                    &rig.confirmer.public().fingerprint(),
                    &rig.device.public().fingerprint(),
                    Class::Phone,
                )
                .await
                .unwrap();
            assert!(matches!(
                link.next().await,
                FedHeader::RemotePairOpen { .. }
            ));
            rig.hub.confirmer.cancel(&id).await.unwrap();
            id
        } else {
            let (id, attempt) = open_with_code(&rig, &mut link).await;
            if case.starts_with("confirmed") {
                rig.hub
                    .confirmer
                    .send_answer(&rig.hub, &id, Decision::Confirm)
                    .await
                    .unwrap();
                assert!(
                    matches!(link.next().await, FedHeader::RemotePairConfirm { attempt: sent, decision: Decision::Confirm } if sent == attempt)
                );
            }
            if case.ends_with("cancelled") || case == "cancelling" {
                rig.hub.confirmer.cancel(&id).await.unwrap();
                assert!(
                    matches!(link.next().await, FedHeader::RemotePairCancel(window) if window == attempt.window)
                );
            }
            id
        };
        let mut watch = TestWatch(rig.hub.confirmer.subscribe());
        link.control.ended.cancel();
        let terminal = timeout(
            WAIT,
            watch.wait_for(|value| {
                !matches!(
                    value["state"].as_str(),
                    Some("open" | "code" | "cancelling")
                )
            }),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        assert_eq!(terminal["attempt_id"], id);
        if case.starts_with("confirmed") {
            assert_eq!(terminal["state"], "result_unknown", "{case}: {terminal}");
            assert!(terminal.get("reason").is_none(), "{case}: {terminal}");
        } else {
            assert_eq!(terminal["state"], "declined", "{case}: {terminal}");
            assert_eq!(
                terminal["reason"], "fed_target_unavailable",
                "{case}: {terminal}"
            );
        }
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

/// When C finds that T is no longer its current verified computer, the
/// attempt ends with `fed_not_paired`. At the code, C also cancels the opened
/// window, so T and the device stop waiting for an answer that cannot come;
/// an answer the operator gave is sent to T as a decline instead.
#[tokio::test]
async fn remote_pair_confirmer_stale_pairing_reports_not_paired_and_ends_the_window() {
    for at_code in [true, false] {
        let rig = Rig::new();
        let mut link = rig.control().await;
        assert!(rig.hub.register(link.control.clone()));
        let id = rig
            .hub
            .open_confirmer(
                &rig.confirmer.public().fingerprint(),
                &rig.device.public().fingerprint(),
                Class::Phone,
            )
            .await
            .unwrap();
        assert!(matches!(
            link.next().await,
            FedHeader::RemotePairOpen { .. }
        ));
        let attempt = wire::Attempt {
            window: wire::Window {
                id: [9; 16],
                generation: std::num::NonZeroU64::MIN,
            },
            transcript_hash: [4; 32],
        };
        let code = Frame::Code {
            attempt,
            code: wire::code(&attempt.transcript_hash),
        };
        rig.hub
            .control_frame(&link.control, Frame::Opened(attempt.window))
            .await;
        if !at_code {
            rig.hub.control_frame(&link.control, code.clone()).await;
        }
        // C paired with T again: the computer pairing generation moved on.
        rig.db()
            .execute(
                "UPDATE roster SET ceremony_counter = ceremony_counter + 1 WHERE peer_pubkey_hex = ?1",
                [rig.confirmer.public().to_hex()],
            )
            .unwrap();
        let watch = TestWatch(rig.hub.confirmer.subscribe());
        if at_code {
            rig.hub.control_frame(&link.control, code).await;
            assert!(
                matches!(link.next().await, FedHeader::RemotePairCancel(window) if window == attempt.window)
            );
        } else {
            assert_eq!(
                rig.hub
                    .confirmer
                    .send_answer(&rig.hub, &id, Decision::Confirm)
                    .await,
                Err("fed_not_paired")
            );
            assert!(
                matches!(link.next().await, FedHeader::RemotePairConfirm { attempt: sent, decision: Decision::Decline } if sent == attempt)
            );
        }
        let terminal = watch.borrow();
        assert_eq!(terminal["attempt_id"], id);
        assert_eq!(terminal["state"], "declined", "{terminal}");
        assert_eq!(terminal["reason"], "fed_not_paired", "{terminal}");
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
}

/// `remote_pair_opened` is the open's only answer. A control queue that
/// stays full past one send deadline, then drains while the session lives
/// on, still delivers it.
#[tokio::test]
async fn remote_pair_target_retries_opened_until_queued() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    assert!(rig.hub.register(link.control.clone()));
    let held = hold_queue(&link.control.handle);
    assert!(!held.is_empty());
    let hub = Arc::clone(&rig.hub);
    let control = link.control.clone();
    let device = rig.device.public();
    let open = tokio::spawn(async move {
        hub.control_frame(
            &control,
            Frame::Open {
                device_key: *device.as_bytes(),
                class: Class::Phone,
            },
        )
        .await;
    });
    // Longer than one three-second send deadline.
    tokio::time::sleep(Duration::from_secs(4)).await;
    drop(held);
    assert!(
        matches!(link.next().await, FedHeader::RemotePairOpened(_)),
        "the open must be answered once the queue drains"
    );
    timeout(WAIT, open).await.unwrap().unwrap();
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}

/// An open left unanswered quarantines its control session. The confirmer
/// asks that session to rotate, so the quarantine lasts until the next
/// session instead of for as long as this one stays up.
#[tokio::test]
async fn remote_pair_confirmer_quarantine_requests_a_session_rotation() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    assert!(rig.hub.register(link.control.clone()));
    let id = rig
        .hub
        .open_confirmer(
            &rig.confirmer.public().fingerprint(),
            &rig.device.public().fingerprint(),
            Class::Phone,
        )
        .await
        .unwrap();
    assert!(matches!(
        link.next().await,
        FedHeader::RemotePairOpen { .. }
    ));
    let mut watch = TestWatch(rig.hub.confirmer.subscribe());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(wire::WINDOW_LIFETIME_S)).await;
    let notice = timeout(WAIT, watch.wait_for(|value| value["state"] == "expired"))
        .await
        .unwrap()
        .unwrap()
        .clone();
    tokio::time::resume();
    assert_eq!(notice["attempt_id"], id);
    timeout(WAIT, link.control.ended.cancelled())
        .await
        .expect("the quarantined session must retire for rotation");
    rig.shutdown.cancel();
    assert!(rig.hub.drain(WAIT).await);
}
