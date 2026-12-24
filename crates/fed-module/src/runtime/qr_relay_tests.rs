// QR pairing over the account's relay (fed-wire §3.6): a computer's real
// runtime and store, a stand-in relay, and a scripted phone that opens the
// pipes, because its key is the lower one.
use super::*;
use crate::{
    pairing_qr::PairingQr,
    qr_pairing::attestation_tests::production_key,
    runtime::{
        qr_pairing_tests::Fixture,
        stand_in_relay::{relay_ticket, signing, stand_in_relay},
    },
    store::{PermissionGroup, QrWindow},
};
use fed_core::{
    identity::DeviceKeypair,
    pairing::{confirmation_words, granted_frame, QrPayload},
    rdv::PipeSide,
    session::{exchange_hello, SessionDriver},
    transport::{initiate, initiate_qr_pairing, NoiseSession, RecordReader, TransportError},
};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(30);

struct Computer {
    fixture: Fixture,
    shared: Arc<Shared>,
    runtime: Arc<RendezvousRuntime>,
    router: AcceptRouter,
    pairing: Arc<PairingQr>,
    configuration: tokio::task::JoinHandle<()>,
}

/// A pairing connection of the phone after message 2.
struct Attempt {
    pipe: crate::rdv_relay::RelayCarrier,
    noise: NoiseSession,
}

impl Attempt {
    fn words(&self) -> String {
        confirmation_words(&self.noise.handshake_hash()).join(" ")
    }

    /// The one frame that the computer sends, and then the end of the pipe.
    async fn result(mut self) -> Vec<u8> {
        timeout(WAIT, async {
            let mut reader = RecordReader::new();
            let mut frame = Vec::new();
            reader
                .recv_chunk(&mut self.noise, &mut self.pipe, &mut frame)
                .await
                .expect("the result comes before the pipe ends");
            let mut more = Vec::new();
            assert!(reader
                .recv_chunk(&mut self.noise, &mut self.pipe, &mut more)
                .await
                .is_err());
            assert!(more.is_empty());
            frame
        })
        .await
        .expect("the computer answers and ends the pipe")
    }
}

fn phone() -> Arc<DeviceKeypair> {
    Arc::new(DeviceKeypair::generate_for_app().unwrap())
}

impl Computer {
    /// A computer without a listener, connected to the account service, with
    /// `phones` in its account's device list and none of them paired.
    async fn with(phones: &[&Arc<DeviceKeypair>]) -> Self {
        let fixture = Fixture::new();
        let keys: Vec<_> = phones.iter().map(|phone| phone.public()).collect();
        fixture.seed(&keys);
        let own = signing(&fixture.local);
        let store = Arc::clone(&fixture.store);
        let shared = Arc::new(Shared::for_test(
            own.clone(),
            Profile::parse("{}", own.public()).unwrap(),
            Arc::clone(&store),
            &fixture.dir,
        ));
        shared.health.set_rendezvous(RendezvousHealth::Connected);
        shared.dispatch.enable_scripted_target_pins();
        let (_, router, runtime) = build_runtimes_with_control(Arc::clone(&shared));
        router
            .remote_pairing()
            .configure(crate::cpair_runtime::CpairConfig {
                keypair: own.clone(),
                relay_control: None,
                shutdown: shared.shutdown.clone(),
            });
        store
            .edit_device_configuration(|state| {
                state
                    .groups
                    .insert("mobile".into(), PermissionGroup::default());
                Ok(())
            })
            .unwrap();
        let configuration = runtime
            .spawn_device_configuration_changes(store.device_configuration_revision().unwrap());
        super::super::catalog::publish_catalog_if_changed(
            &shared,
            sender_local_catalog(1, Vec::new()),
        )
        .await
        .unwrap();
        let pairing = PairingQr::from_store(
            fixture.path.clone(),
            store,
            None,
            Arc::clone(&shared.health),
        );
        Self {
            fixture,
            shared,
            runtime,
            router,
            pairing,
            configuration,
        }
    }

    fn hub(&self) -> Arc<crate::remote_pair_runtime::RemotePairHub> {
        self.router.remote_pairing()
    }

    /// What `ck callosum pair --qr` does: the window and the code.
    async fn show_code(&self, params: Value) -> (i64, QrPayload) {
        let request = json!({ "params": params });
        let opened = self
            .pairing
            .open(Some(&subc_protocol::Principal::Direct), &request)
            .await;
        let subc_client_rs::HandlerOutcome::Response(body) = opened else {
            panic!("no code: {opened:?}");
        };
        let opened: Value = serde_json::from_slice(&body).unwrap();
        let code = QrPayload::parse(opened["qr_payload"].as_str().unwrap(), 0).unwrap();
        assert!(code.hints.is_empty(), "this computer has no address");
        (opened["window_id"].as_i64().unwrap(), code)
    }

    async fn new_phone_code(&self) -> (i64, QrPayload) {
        self.show_code(json!({"class": "phone", "expose_profile": "mobile"}))
            .await
    }

    /// `opener` opens a relay pipe, and the computer gets the grant for it.
    async fn pipe(&self, opener: &DeviceKeypair) -> crate::rdv_relay::RelayCarrier {
        let own = self.fixture.local.public();
        let (relay, _relay) = stand_in_relay().await;
        self.runtime
            .apply_relay_grant(relay_ticket(relay, PipeSide::B, opener.public()))
            .await;
        timeout(
            WAIT,
            cortexkit_fed_client::open_relay_pipe(
                opener,
                opener,
                own,
                &relay_ticket(relay, PipeSide::A, own),
                |_| {},
            ),
        )
        .await
        .expect("the computer takes its end of the pipe")
        .unwrap()
    }

    /// Pair with `secret` as `initiator` on a pipe that `opener` opened.
    async fn attempt(
        &self,
        opener: &DeviceKeypair,
        initiator: &Arc<DeviceKeypair>,
        secret: &[u8; 32],
    ) -> Result<Attempt, TransportError> {
        let pipe = self.pipe(opener).await;
        self.handshake(pipe, initiator, secret).await
    }

    async fn handshake(
        &self,
        mut pipe: crate::rdv_relay::RelayCarrier,
        initiator: &Arc<DeviceKeypair>,
        secret: &[u8; 32],
    ) -> Result<Attempt, TransportError> {
        let own = self.fixture.local.public();
        let noise = timeout(
            WAIT,
            initiate_qr_pairing(&mut pipe, initiator.clone(), own, secret),
        )
        .await
        .expect("message 2 or the end of the pipe")?;
        Ok(Attempt { pipe, noise })
    }

    /// Wait until `done` accepts the window.
    async fn window(&self, id: i64, done: impl Fn(&QrWindow) -> bool) -> QrWindow {
        timeout(WAIT, async {
            loop {
                let row = self.fixture.row(id);
                if done(&row) {
                    return row;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the window stays {}", self.fixture.row(id).state))
    }

    /// The person types the phone's words, and the computer accepts them.
    async fn confirm(&self, id: i64, words: &str) {
        self.window(id, |row| row.state == "pending").await;
        let (row, approval) = crate::store::qr_pending_approval(&self.fixture.path, id)
            .unwrap()
            .unwrap();
        assert_eq!(
            crate::pairing_qr::confirm_managed(&self.fixture.path, &row, words, &approval).unwrap(),
            Some(true)
        );
        self.fixture.store.management_signals.qr_changed();
    }

    async fn pair(&self, phone: &Arc<DeviceKeypair>) {
        let (id, code) = self.new_phone_code().await;
        let attempt = self.attempt(phone, phone, &code.secret).await.unwrap();
        self.confirm(id, &attempt.words()).await;
        assert_eq!(attempt.result().await, granted_frame());
    }

    /// Open an ordinary session over a new pipe and make a call in it.
    async fn call(&self, phone: &Arc<DeviceKeypair>) -> Value {
        let mut pipe = self.pipe(phone).await;
        let own = self.fixture.local.public();
        let hello = params(
            "Example phone",
            &uuid::Uuid::new_v4().to_string(),
            &[FEATURE_MGMT_V1, FEATURE_EFFECTS_V1],
            60_000,
        );
        let incarnation = hello.incarnation.clone();
        timeout(WAIT, async {
            let mut noise = initiate(&mut pipe, phone.clone(), own).await.unwrap();
            let negotiated = exchange_hello(&mut pipe, &mut noise, &hello).await.unwrap();
            let (driver, handle, mut events) = SessionDriver::new(pipe, noise, negotiated, hello);
            tokio::spawn(driver.run());
            let header = json!({"type": "call", "module": "callosum", "surface": "management",
                "effect": {"incarnation": incarnation, "seq": 1}, "mutating": false,
                "deadline_ms": 30_000});
            let body = json!({"method": own_proof::READ, "params": {}});
            handle
                .send(OutboundFrame {
                    header_json: serde_json::to_vec(&header).unwrap(),
                    body: serde_json::to_vec(&body).unwrap(),
                })
                .await
                .unwrap();
            loop {
                let event = events.recv().await.expect("the session goes on");
                let SessionEvent::Frame(frame) = event else {
                    assert!(!matches!(event, SessionEvent::Closed(_)), "{event:?}");
                    continue;
                };
                if let FedHeader::CallFrame { kind, .. } = frame.header {
                    if kind.is_terminal() {
                        assert_eq!(kind, CallFrameKind::Response);
                        return serde_json::from_slice(&frame.body).unwrap();
                    }
                }
            }
        })
        .await
        .expect("an ordinary call over the relay")
    }

    async fn close(self) {
        self.shared.shutdown.cancel();
        timeout(WAIT, self.configuration).await.unwrap().unwrap();
    }
}

/// The whole way of a person with only a rented server: the code has no
/// address, the phone isn't paired, and everything runs through the account.
/// The second round has a connection manager for the phone already, because the
/// computer's device list named it.
#[tokio::test]
async fn a_phone_pairs_over_the_relay_and_then_calls_over_a_new_pipe() {
    for listed in [false, true] {
        let log_mark = crate::rdv_control::install_test_logger();
        let phone = phone();
        let computer = Computer::with(&[&phone]).await;
        let store = &computer.fixture.store;
        if listed {
            let row = snapshot_registry_row(phone.public());
            assert!(
                computer
                    .runtime
                    .apply_registry_snapshot(std::slice::from_ref(&row), 1)
                    .await
            );
            computer.runtime.notify_registry_row(&row).await;
            computer.fixture.seed(&[phone.public()]);
            assert_eq!(
                computer.runtime.effective_verified(phone.public()),
                Some(false)
            );
        }
        let (id, code) = computer.new_phone_code().await;
        assert_eq!(code.computer_key, computer.fixture.local.public());
        let attempt = computer
            .attempt(&phone, &phone, &code.secret)
            .await
            .unwrap();
        let words = attempt.words();
        assert_eq!(words.split(' ').count(), 4);
        let pending = computer.window(id, |row| row.state == "pending").await;
        assert_eq!(pending.peer, Some(phone.public()));
        assert_eq!(pending.source.as_deref(), Some("relay"));
        assert!(store.roster_entry(phone.public()).unwrap().is_none());
        computer.confirm(id, &words).await;
        assert_eq!(attempt.result().await, granted_frame());

        assert_eq!(computer.call(&phone).await["state"], "none");

        let entry = store.roster_entry(phone.public()).unwrap().unwrap();
        assert!(entry.effective_verified());
        assert_eq!(entry.device_class, Some(DeviceClass::Phone));
        let detail: String = rusqlite::Connection::open(&computer.fixture.path)
            .unwrap()
            .query_row(
                "SELECT detail FROM fed_audit WHERE tool = 'pair_qr' AND decision = 'granted'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let detail: Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(detail["source"], "relay");
        let claimed = format!("peer_id={}", phone.public().fingerprint());
        assert!(crate::rdv_control::test_records_since(log_mark)
            .iter()
            .any(|record| record
                .message
                .starts_with("a device claimed a QR pairing window; ")
                && record.message.contains(&claimed)
                && record.message.contains("address=relay")));
        computer.close().await;
    }
}

/// The client library's `pair_by_qr` and this computer's real runtime, with
/// nothing but the account's relay between them.
#[tokio::test]
async fn the_library_pairs_with_this_computer_over_the_relay() {
    use crate::runtime::qr_pairing_tests::client::PhoneStore;
    use cortexkit_fed_client::{
        control::relay_control_channel,
        qr_pairing::{
            pair_by_qr, PairedComputer, QrPairing, QrPairingProgress, QrPairingResult,
            RELAY_ADDRESS,
        },
        ClientStore,
    };
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    let own = computer.fixture.local.public();
    let (id, code) = computer.new_phone_code().await;
    let store = Arc::new(PhoneStore::new(vec![phone.public(), own]));
    let (control, mut requests) = relay_control_channel();
    let request = QrPairing {
        scan: code.encode().unwrap(),
        identity: phone.clone(),
        store: store.clone(),
        account_binding: "account-a".into(),
        addresses: vec![],
        relay: Some((control, phone.clone())),
        proof: None,
    };
    let (shown, words) = tokio::sync::oneshot::channel();
    let shown = std::sync::Mutex::new(Some(shown));
    let pairing = pair_by_qr(
        request,
        |step| {
            if let QrPairingProgress::Words(words) = step {
                let shown = shown.lock().unwrap().take().expect("one set of words");
                shown.send(words.join(" ")).unwrap();
            }
        },
        |_| async { fed_core::remote_pair::Decision::Confirm },
    );
    // The account service, and then the person at the computer.
    let others = async {
        let (relay, _relay) = stand_in_relay().await;
        let asked = requests.recv().await.expect("the phone asks for a relay");
        assert_eq!(asked.peer, own);
        let granted = asked
            .response
            .send(Ok(relay_ticket(relay, PipeSide::A, own)));
        assert!(granted.is_ok());
        computer
            .runtime
            .apply_relay_grant(relay_ticket(relay, PipeSide::B, phone.public()))
            .await;
        computer.confirm(id, &words.await.unwrap()).await;
    };
    let (result, ()) = timeout(WAIT, async { tokio::join!(pairing, others) })
        .await
        .expect("the pairing ends");
    assert_eq!(
        result,
        QrPairingResult::Paired(PairedComputer {
            key: own,
            name: "Example Computer".into(),
            address: RELAY_ADDRESS.into(),
        })
    );
    assert!(store.is_pinned(own).unwrap());
    let entry = computer.fixture.store.roster_entry(phone.public());
    assert!(entry.unwrap().unwrap().effective_verified());
    assert_eq!(computer.call(&phone).await["state"], "none");
    computer.close().await;
}

#[tokio::test]
async fn only_an_open_window_lets_an_unpaired_phones_grant_in() {
    let (phone, other) = (phone(), phone());
    let computer = Computer::with(&[&phone, &other]).await;
    computer.pair(&other).await;
    let hub = computer.hub();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = listener.local_addr().unwrap();
    let ticket = |side, key: &DeviceKeypair| relay_ticket(relay, side, key.public());
    let taken = |ticket| {
        let (hub, listener) = (&hub, &listener);
        let (runtime, key) = (&computer.runtime, phone.public());
        async move {
            let redeemed = hub.redeem(&ticket, key).await;
            runtime.apply_relay_grant(ticket).await;
            // An absence needs only a short look: a grant is refused before
            // `apply_relay_grant` returns.
            let limit = if redeemed {
                WAIT
            } else {
                Duration::from_millis(200)
            };
            let opened = timeout(limit, listener.accept()).await.is_ok();
            assert_eq!(opened, redeemed);
            opened
        }
    };
    assert!(!taken(ticket(PipeSide::B, &phone)).await, "no window");

    let fingerprint = other.public().fingerprint();
    computer.show_code(json!({ "attest": fingerprint })).await;
    assert!(
        !taken(ticket(PipeSide::B, &phone)).await,
        "the window names another phone"
    );

    let (id, _) = computer.new_phone_code().await;
    assert!(
        !taken(ticket(PipeSide::A, &phone)).await,
        "the phone opens the pipe, never the computer"
    );
    // One pipe per device, whatever it is for.
    let slot = hub.relay_slot(phone.public()).expect("no pipe yet");
    assert!(hub.relay_slot(phone.public()).is_none());
    assert!(hub.relay_slot(other.public()).is_some());
    drop(slot);
    assert!(taken(ticket(PipeSide::B, &phone)).await, "an open window");

    let store = &computer.fixture.store;
    assert!(store
        .qr_claim(id, phone.public(), "relay", unix_now_ms())
        .unwrap());
    assert!(
        !taken(ticket(PipeSide::B, &phone)).await,
        "a claimed window takes nobody else"
    );
    computer.close().await;
}

/// Somebody who has the code and may open pipes could otherwise spend the
/// window under another device's key. Both devices are in the account, so only
/// the comparison with the grant can refuse this.
#[tokio::test]
async fn a_key_other_than_the_pipes_opener_leaves_the_window_open() {
    let (opener, other) = (phone(), phone());
    let computer = Computer::with(&[&opener, &other]).await;
    let (id, code) = computer.new_phone_code().await;
    assert!(computer
        .attempt(&opener, &other, &code.secret)
        .await
        .is_err());
    let row = computer.window(id, |row| row.failed_trials > 0).await;
    assert_eq!((row.state.as_str(), row.failed_trials), ("open", 1));
    assert!(row.peer.is_none());

    // The window still works for its phone.
    let attempt = computer
        .attempt(&other, &other, &code.secret)
        .await
        .unwrap();
    computer.confirm(id, &attempt.words()).await;
    assert_eq!(attempt.result().await, granted_frame());
    computer.close().await;
}

/// Six failures use up what one device may try in a minute, and only its own.
#[tokio::test]
async fn failed_trials_over_the_relay_count_against_the_device_and_the_window() {
    let (guesser, honest) = (phone(), phone());
    let computer = Computer::with(&[&guesser, &honest]).await;
    let (id, code) = computer.new_phone_code().await;
    // An unpaired phone that asks for an ordinary session guesses nothing.
    for _ in 0..7 {
        let mut pipe = computer.pipe(&honest).await;
        let own = computer.fixture.local.public();
        assert!(timeout(WAIT, initiate(&mut pipe, honest.clone(), own))
            .await
            .unwrap()
            .is_err());
    }
    assert_eq!(computer.fixture.row(id).failed_trials, 0);

    for _ in 0..6 {
        assert!(computer
            .attempt(&guesser, &guesser, &[7; 32])
            .await
            .is_err());
    }
    let row = computer.window(id, |row| row.failed_trials >= 6).await;
    assert_eq!((row.state.as_str(), row.failed_trials), ("open", 6));
    let trials = &computer.hub().qr_trials;
    assert_eq!(trials.window_trials_for_test(id), Some(6));
    assert!(
        computer
            .attempt(&guesser, &guesser, &code.secret)
            .await
            .is_err(),
        "the seventh try of one device in a minute is refused even with the secret"
    );
    assert_eq!(
        trials.window_trials_for_test(id),
        Some(6),
        "a refused device spends nothing of the window"
    );

    let attempt = computer
        .attempt(&honest, &honest, &code.secret)
        .await
        .unwrap();
    computer.confirm(id, &attempt.words()).await;
    assert_eq!(attempt.result().await, granted_frame());
    computer.close().await;
}

/// The window is for a phone that this computer already trusts, so its grants
/// go to the ordinary path.
#[tokio::test]
async fn an_attest_only_window_over_the_relay_records_only_the_proof() {
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    let store = Arc::clone(&computer.fixture.store);
    computer.pair(&phone).await;
    let trusted = || {
        let entry = store.roster_entry(phone.public()).unwrap().unwrap();
        let group: Option<String> = rusqlite::Connection::open(&computer.fixture.path)
            .unwrap()
            .query_row(
                "SELECT permission_group FROM paired_devices WHERE public_key_hex = ?1",
                [phone.public().to_hex()],
                |row| row.get(0),
            )
            .unwrap();
        (entry.effective_verified(), entry.device_class, group)
    };
    let before = trusted();
    assert_eq!(
        before,
        (true, Some(DeviceClass::Phone), Some("mobile".into()))
    );

    // A window for a new phone isn't one for a paired phone, which would only
    // use it up.
    let (id, code) = computer.new_phone_code().await;
    assert!(computer
        .attempt(&phone, &phone, &code.secret)
        .await
        .is_err());
    assert_eq!(computer.fixture.row(id).state, "open");

    let fingerprint = phone.public().fingerprint();
    let (id, code) = computer.show_code(json!({ "attest": fingerprint })).await;
    assert_eq!(computer.call(&phone).await["state"], "none");
    let row = computer.fixture.row(id);
    assert_eq!((row.state.as_str(), row.failed_trials), ("open", 0));

    let attempt = computer
        .attempt(&phone, &phone, &code.secret)
        .await
        .unwrap();
    computer.window(id, |row| row.state == "pending").await;
    assert!(store
        .qr_record_attestation(id, Some(&production_key()), unix_now_ms())
        .unwrap());
    computer.confirm(id, &attempt.words()).await;
    assert_eq!(attempt.result().await, granted_frame());
    let proof = store.roster_attestation(phone.public()).unwrap().unwrap();
    assert_eq!(proof.public_key, Some(production_key().public_key));
    assert_eq!(trusted(), before);
    computer.call(&phone).await;
    computer.close().await;
}

#[tokio::test]
async fn a_lost_relay_pipe_ends_the_pending_attempt() {
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    let (id, code) = computer.new_phone_code().await;
    let attempt = computer
        .attempt(&phone, &phone, &code.secret)
        .await
        .unwrap();
    computer.window(id, |row| row.state == "pending").await;
    drop(attempt);
    let row = computer.window(id, |row| row.state != "pending").await;
    assert_eq!(row.state, "expired");
    computer.close().await;
}

/// The phone does one handshake at a time, so its pipe can be ready while a
/// direct address takes 10 s to not answer. Both ways that a computer takes a
/// pipe must bear that: for a new phone and for one that proves its build.
#[tokio::test]
async fn a_first_message_after_eleven_seconds_still_pairs() {
    let late = |paired: bool| async move {
        let phone = phone();
        let computer = Computer::with(&[&phone]).await;
        let hub = computer.hub();
        let ordinary = tokio::time::Instant::now() + Duration::from_secs(10);
        let first_by = || hub.first_message_deadline(phone.public(), paired, ordinary);
        assert_eq!(first_by().await, ordinary, "no code is shown");
        let (id, code) = if paired {
            computer.pair(&phone).await;
            let fingerprint = phone.public().fingerprint();
            computer.show_code(json!({ "attest": fingerprint })).await
        } else {
            computer.new_phone_code().await
        };
        assert!(first_by().await > ordinary);
        let pipe = computer.pipe(&phone).await;
        tokio::time::sleep(Duration::from_secs(11)).await;
        let _attempt = computer
            .handshake(pipe, &phone, &code.secret)
            .await
            .expect("message 2 after a late message 1");
        let row = computer.window(id, |row| row.state == "pending").await;
        assert_eq!(row.peer, Some(phone.public()));
        computer.close().await;
    };
    tokio::join!(late(false), late(true));
}

/// This computer was removed from its account and joined it again. Its phones
/// saw the removal and forgot it, so each one has to be paired again, although
/// its row here still says that it is trusted. A direct connection allows that,
/// and the relay must allow it too: it is the only way to a rented server.
#[tokio::test]
async fn audit_a_phone_pairs_again_over_the_relay_after_this_computer_rejoined() {
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    computer.pair(&phone).await;
    let fixture = &computer.fixture;
    let bearer = fixture.secrets.token().unwrap();
    assert!(fixture.secrets.sign_out_removed_computer(&bearer));
    fixture.change_account("account-a", "11");
    fixture
        .store
        .qr_select_credential(Some(&fixture.credential), unix_now_ms())
        .unwrap();
    fixture.seed(&[phone.public()]);

    let (id, code) = computer.new_phone_code().await;
    let (mut near, mut far) = tokio::io::duplex(4096);
    let limits = crate::qr_pairing::TrialLimits::default();
    let pins = [phone.public()];
    let (direct, _phone) = tokio::join!(
        crate::qr_pairing::accept(
            &mut near,
            &fixture.local,
            &pins,
            Arc::clone(&fixture.store),
            "192.0.2.7:1".parse().unwrap(),
            &limits,
        ),
        initiate_qr_pairing(
            &mut far,
            phone.clone(),
            fixture.local.public(),
            &code.secret
        ),
    );
    assert!(direct.is_ok_and(|accepted| accepted.pending.is_some()));
    assert_eq!(fixture.row(id).state, "pending");

    let (id, code) = computer.new_phone_code().await;
    let attempt = computer.attempt(&phone, &phone, &code.secret).await;
    let state = fixture.row(id).state;
    let attempt = attempt
        .unwrap_or_else(|error| panic!("refused over the relay ({error}); the window is {state}"));
    computer.confirm(id, &attempt.words()).await;
    assert_eq!(attempt.result().await, granted_frame());
    computer.close().await;
}

/// A phone was removed from the account, joined it again and was then unpaired
/// here. The next device list of the account must not bring it back into the
/// list of this computer's devices.
#[tokio::test]
async fn audit_an_unpaired_phone_that_once_rejoined_stays_out_of_the_device_list() {
    use fed_core::rdv::{DecimalString, LocalTombstoneRecord};
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    computer.pair(&phone).await;
    let runtime = &computer.runtime;
    assert!(
        runtime
            .apply_tombstone(&LocalTombstoneRecord {
                x25519_pubkey_hex: phone.public().to_hex(),
                enrollment_id: "enrollment-old".into(),
                generation: DecimalString::from(1),
                supersession_generation: Some(DecimalString::from(3)),
                issued_at_ms: DecimalString::from(1),
            })
            .await
    );
    let mut row = snapshot_registry_row(phone.public());
    row.reenrolled_after_tombstone = true;
    row.enrollment_id = "enrollment-new".into();
    row.supersession_generation = Some(DecimalString::from(5));
    let listed = || {
        let devices = runtime.devices_read().unwrap()["devices"].clone();
        let fingerprint = phone.public().fingerprint();
        let devices = devices.as_array().unwrap().iter();
        devices
            .filter(|device| device["fingerprint"] == fingerprint.as_str())
            .map(|device| (device["device_class"].clone(), device["trust"].clone()))
            .collect::<Vec<_>>()
    };
    assert!(
        runtime
            .apply_registry_snapshot(std::slice::from_ref(&row), 2)
            .await
    );
    assert_eq!(listed(), [(json!("phone"), json!("suspended"))]);

    crate::cli::unpair::unpair(&computer.fixture.path, &phone.public().fingerprint()).unwrap();
    runtime.refresh_roster_from_store().await;
    assert_eq!(listed(), []);
    assert!(
        runtime
            .apply_registry_snapshot(std::slice::from_ref(&row), 3)
            .await
    );
    runtime.refresh_roster_from_store().await;
    assert_eq!(listed(), []);
    computer.close().await;
}

/// The computer has granted, but the phone never heard of it: its screen was
/// locked while the person typed the words, or the person said no on the phone.
/// So only the computer has the pairing. The library's documentation says that
/// pairing again repairs that.
#[tokio::test]
async fn audit_a_phone_that_missed_the_result_can_pair_again() {
    let mut paired_again = Vec::new();
    for over_relay in [false, true] {
        let phone = phone();
        let computer = Computer::with(&[&phone]).await;
        let fixture = &computer.fixture;
        let (id, code) = computer.new_phone_code().await;
        let attempt = computer
            .attempt(&phone, &phone, &code.secret)
            .await
            .unwrap();
        computer.confirm(id, &attempt.words()).await;
        drop(attempt);

        let (id, code) = computer.new_phone_code().await;
        let words = if over_relay {
            let again = computer.attempt(&phone, &phone, &code.secret).await;
            again.ok().map(|again| again.words())
        } else {
            let (mut near, mut far) = tokio::io::duplex(4096);
            let limits = crate::qr_pairing::TrialLimits::default();
            let pins = [phone.public()];
            let (accepted, noise) = tokio::join!(
                crate::qr_pairing::accept(
                    &mut near,
                    &fixture.local,
                    &pins,
                    Arc::clone(&fixture.store),
                    "192.0.2.7:1".parse().unwrap(),
                    &limits,
                ),
                initiate_qr_pairing(
                    &mut far,
                    phone.clone(),
                    fixture.local.public(),
                    &code.secret
                ),
            );
            assert!(accepted.is_ok());
            Some(confirmation_words(&noise.unwrap().handshake_hash()).join(" "))
        };
        // What the person at the computer gets for typing the right words.
        let granted = words.map(|words| {
            let (row, approval) = crate::store::qr_pending_approval(&fixture.path, id)
                .unwrap()
                .unwrap();
            crate::pairing_qr::confirm_managed(&fixture.path, &row, &words, &approval).unwrap()
        });
        let way = if over_relay { "relay" } else { "direct" };
        paired_again.push((way, granted, fixture.row(id).state));
        computer.close().await;
    }
    assert_eq!(
        paired_again,
        [
            ("direct", Some(Some(true)), "granted".to_owned()),
            ("relay", Some(Some(true)), "granted".to_owned()),
        ]
    );
}

/// The account once removed the phone and took it in again, before this
/// computer joined. So the computer has never stored a removal, but the phone's
/// entry in the account's device list says each time it arrives that the phone
/// was removed before (`reenrolled_after_tombstone`). After an unpair the phone
/// is paired again before that entry arrives the next time. The entry is no news
/// then and must not end the new pairing.
#[tokio::test]
async fn audit_a_second_pairing_survives_the_next_account_row_of_a_phone_that_once_rejoined() {
    let phone = phone();
    let computer = Computer::with(&[&phone]).await;
    let runtime = &computer.runtime;
    let mut row = snapshot_registry_row(phone.public());
    row.reenrolled_after_tombstone = true;
    row.enrollment_id = "enrollment-new".into();
    row.supersession_generation = Some(fed_core::rdv::DecimalString::from(5));
    let trust = || {
        let devices = runtime.devices_read().unwrap()["devices"].clone();
        let fingerprint = phone.public().fingerprint();
        let devices = devices.as_array().unwrap().iter();
        devices
            .filter(|device| device["fingerprint"] == fingerprint.as_str())
            .map(|device| device["trust"].clone())
            .collect::<Vec<_>>()
    };
    let mut after_a_row = Vec::new();
    for sequence in [2, 4] {
        if sequence == 2 {
            assert!(
                runtime
                    .apply_registry_snapshot(std::slice::from_ref(&row), 1)
                    .await
            );
        }
        computer.pair(&phone).await;
        let paired = trust();
        assert!(
            runtime
                .apply_registry_snapshot(std::slice::from_ref(&row), sequence)
                .await
        );
        after_a_row.push((paired, trust()));
        crate::cli::unpair::unpair(&computer.fixture.path, &phone.public().fingerprint()).unwrap();
        runtime.refresh_roster_from_store().await;
    }
    let first = after_a_row[0].0.clone();
    assert_eq!(
        after_a_row,
        [(first.clone(), first.clone()), (first.clone(), first)]
    );
    computer.close().await;
}
