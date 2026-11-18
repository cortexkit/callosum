use super::*;
use crate::{cpair_runtime::CpairProfile, runtime::qr_pairing_tests::Fixture};
use fed_core::{
    frame::FedHeader,
    identity::DeviceKeypair,
    session::{exchange_hello, HelloParams, SessionDriver, SessionEvent},
    transport::{initiate, initiate_remote_pairing, read_handshake_record, respond, NoiseSession},
};
use subc_client_rs::{HandlerOutcome, OperatorConfirmError};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinHandle, time::timeout};

const WAIT: Duration = Duration::from_secs(30);

struct Rig {
    fixture: Fixture,
    hub: Arc<RemotePairHub>,
    confirmer: DeviceKeypair,
    device: DeviceKeypair,
    generation: u64,
    profile: std::path::PathBuf,
    shutdown: CancellationToken,
}

impl Rig {
    fn new() -> Self {
        let fixture = Fixture::new();
        let confirmer = DeviceKeypair::generate().unwrap();
        let device = DeviceKeypair::generate().unwrap();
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
                },
            )
            .unwrap();
        let conn = rusqlite::Connection::open(&fixture.path).unwrap();
        conn.execute("INSERT INTO rdv_registry_platform (peer_pubkey_hex, platform, registry_name, updated_ms,
           enrollment_id, supersession_generation, capabilities) VALUES (?1, 'ios', 'A phone', 0, 'test', '0', '[]')",
            [device.public().to_hex()]).unwrap();
        let profile = fixture.dir.join("profile.json");
        std::fs::write(&profile, serde_json::json!({"device_key_path":"test.key", "peers":[],
            "remote_pairing":{"profiles":{"phone":"phone"}}, "expose_profiles":{"phone":{"expose":[{"module":"claustrum","operation":"secret.home"}]}}}).to_string()).unwrap();
        let shutdown = CancellationToken::new();
        let hub = RemotePairHub::new(Arc::clone(store));
        hub.configure(CpairConfig {
            keypair: Arc::clone(&fixture.local),
            relay_control: None,
            profile: Some(CpairProfile {
                path: profile.clone(),
                store_path: fixture.path.clone(),
                lock: Arc::default(),
            }),
            shutdown: shutdown.clone(),
        });
        Self {
            fixture,
            hub,
            confirmer,
            device,
            generation,
            profile,
            shutdown,
        }
    }

    async fn control(&self) -> Link {
        let (mut target, mut confirmer) = tokio::io::duplex(4096);
        let pinned = [self.confirmer.public()];
        let (ta, ca) = tokio::join!(
            respond(&mut target, &self.fixture.local, &pinned),
            initiate(&mut confirmer, &self.confirmer, self.fixture.local.public()),
        );
        let (mut ta, mut ca) = (ta.unwrap(), ca.unwrap());
        let session = ta.handshake_hash();
        let hello = |name: &str| HelloParams {
            features: vec![wire::FEATURE.into()],
            max_subscriptions: 16,
            max_body_bytes: 16_384,
            max_in_flight: 16,
            keepalive_interval_ms: 60_000,
            incarnation: uuid::Uuid::new_v4().to_string(),
            ledger_epoch: uuid::Uuid::new_v4().to_string(),
            device_name: name.into(),
            connection_attempt_id: None,
        };
        let (tp, cp) = (hello("target"), hello("confirmer"));
        let (tn, cn) = tokio::join!(
            exchange_hello(&mut target, &mut ta, &tp),
            exchange_hello(&mut confirmer, &mut ca, &cp)
        );
        let (target_driver, handle, target_events) =
            SessionDriver::new(target, ta, tn.unwrap(), tp);
        let (confirmer_driver, c_handle, events) =
            SessionDriver::new(confirmer, ca, cn.unwrap(), cp);
        let control = Control {
            key: self.confirmer.public(),
            name: "confirmer".into(),
            generation: self.generation,
            session,
            handle,
            ended: CancellationToken::new(),
            unanswered_open: Arc::default(),
            ambiguous_open: Arc::default(),
            last_opened: Arc::default(),
        };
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

    async fn opened(&self, link: &mut Link) -> DeviceLeg {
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
                    class: Class::Phone,
                },
            )
            .await;
        let FedHeader::RemotePairOpened(window) = link.next().await else {
            panic!("open must succeed");
        };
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
            &self.device,
            self.fixture.local.public(),
            wire::Purpose::Pair,
            wire::Mode::Direct,
        )
        .await
        .unwrap();
        let mut device = DeviceLeg { client, noise };
        let Frame::Window(binding) = device.next().await else {
            panic!("binding first");
        };
        assert_eq!(binding.window, window);
        device
            .commit(&binding, self.device.public(), self.fixture.local.public())
            .await;
        device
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

#[tokio::test]
async fn remote_pair_rotation_while_grant_waits_for_the_sqlite_writer_cannot_commit() {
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
    *rig.hub.before_profile_settle.lock().unwrap() = Some((settling, parked_settle));
    device.send(Frame::Match(true)).await;
    timeout(WAIT, waiting)
        .await
        .unwrap()
        .expect("grant must contend for the SQLite writer");

    let successor = rig.control().await;
    assert!(rig.hub.register(successor.control.clone()));
    assert!(link.control.ended.is_cancelled());
    timeout(WAIT, before_invalidate).await.unwrap().unwrap();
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
    let receipts: u64 = rig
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
    let windows: u64 = rig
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
        let mut watch = rig.hub.confirmer.subscribe();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(wire::WINDOW_LIFETIME_S)).await;
        let notice = timeout(WAIT, watch.wait_for(|value| value["state"] == "expired"))
            .await
            .unwrap()
            .unwrap()
            .clone();
        assert_eq!(notice["attempt_id"], id);
        tokio::time::resume();
        if opened {
            assert!(
                matches!(link.next().await, FedHeader::RemotePairCancel(received) if received == window)
            );
        } else {
            rig.hub
                .control_frame(&link.control, Frame::Opened(window))
                .await;
            assert_eq!(
                rig.hub.open_confirmer(&peer, &device, Class::Phone).await,
                Err("fed_pairing_busy")
            );
            assert_eq!(
                *watch.borrow(),
                notice,
                "late open response never revives the expired attempt"
            );
        }
        rig.shutdown.cancel();
        assert!(rig.hub.drain(WAIT).await);
    }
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
            Some("fed_operator_confirmation_backoff"),
        ),
        (
            OperatorConfirmError::PresenceUnavailable,
            Some("fed_operator_confirmation_refused"),
        ),
        (
            OperatorConfirmError::OperationInvalid,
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
            |_| ready(Err(error)),
            |_| ready(true),
            pending(),
        )
        .await;
        match code {
            Some(expected) => assert!(
                matches!(result, HandlerOutcome::Error { ref code, .. } | HandlerOutcome::ErrorWithDetail { ref code, .. } if code == expected)
            ),
            None => assert!(matches!(result, HandlerOutcome::Response(_))),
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
async fn remote_pair_drain_waits_for_a_committed_grant_to_settle() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    let _attempt = rig.confirm(&mut link, &mut device).await;
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, parked) = std::sync::mpsc::channel();
    *rig.hub.before_profile_settle.lock().unwrap() = Some((entered, parked));
    device.send(Frame::Match(true)).await;
    timeout(WAIT, waiting).await.unwrap().unwrap();
    assert!(rig
        .fixture
        .store
        .roster_entry(rig.device.public())
        .unwrap()
        .unwrap()
        .effective_verified());
    assert!(
        !rig.fixture
            .store
            .remote_pair_has_receipt(rig.device.public())
            .unwrap(),
        "status cannot disclose an unsettled grant"
    );
    let pending = std::fs::read_to_string(&rig.profile).unwrap();
    assert!(pending.contains("remote_pairing_pending"));
    rig.shutdown.cancel();
    let drain = rig.hub.drain(WAIT);
    tokio::pin!(drain);
    assert!(
        futures_util::poll!(&mut drain).is_pending(),
        "a committed unsettled grant keeps shutdown open"
    );
    release.send(()).unwrap();
    assert!(drain.await);
    assert!(rig
        .fixture
        .store
        .remote_pair_has_receipt(rig.device.public())
        .unwrap());
    let settled: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rig.profile).unwrap()).unwrap();
    assert_eq!(settled["peers"][0]["expose_profile"], "phone");
    assert!(settled["peers"][0].get("remote_pairing_pending").is_none());
}

#[tokio::test]
async fn remote_pair_retries_settlement_without_returning_an_unsettled_grant() {
    let rig = Rig::new();
    let mut link = rig.control().await;
    let mut device = rig.opened(&mut link).await;
    let _attempt = rig.confirm(&mut link, &mut device).await;
    let writer = rig.db();
    writer.execute_batch("CREATE TRIGGER reject_profile_ack BEFORE DELETE ON remote_pair_profile_commits WHEN OLD.device IS NOT NULL
        BEGIN SELECT RAISE(ABORT, 'profile acknowledgement unavailable'); END").unwrap();
    device.send(Frame::Match(true)).await;
    timeout(WAIT, async {
        loop {
            let document: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&rig.profile).unwrap()).unwrap();
            if document["peers"][0]["expose_profile"] == "phone" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!rig
        .fixture
        .store
        .remote_pair_has_receipt(rig.device.public())
        .unwrap());
    let mut bytes = Vec::new();
    let mut records = fed_core::transport::RecordReader::new();
    assert!(
        timeout(
            Duration::from_millis(150),
            records.recv_chunk(&mut device.noise, &mut device.client, &mut bytes)
        )
        .await
        .is_err(),
        "no result may be sent before settlement succeeds"
    );
    writer
        .execute_batch("DROP TRIGGER reject_profile_ack")
        .unwrap();
    assert_eq!(
        device.next().await,
        Frame::Result(wire::Outcome::Granted {
            target_key: *rig.fixture.local.public().as_bytes()
        })
    );
    assert!(rig
        .fixture
        .store
        .remote_pair_has_receipt(rig.device.public())
        .unwrap());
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
