use super::{MemoryStore, StoreError, ABSENCE, GUARD};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fed_client::control::{
    account_binding_for_pin, relay_control_channel, ControlClient, ControlCredential,
    ControlCredentials, ControlError, ControlHooks, RegistryMirror, RegistryStore, RegistryUpdate,
    RegistryUpdateView, RelayControlError,
};
use cortexkit_fed_client::{
    renewal::{
        CheckOutcome, HttpReply, RenewRequest, Renewal, RenewalClock, RenewalHttp, TransportFailure,
    },
    CredentialStore,
};
use fed_core::{
    identity::{DeviceKeypair, PublicKey},
    profile::RendezvousConfig,
    rdv::{
        canonical_json, AccountSigningKeyPair, AccountSigningKeyPin, ClientMessage, DecimalString,
        HelloChallenge, RegistryChange, RegistryDelta, RegistryRow, RegistrySnapshot,
        ServerMessage, SignedEnvelope, SignedPayload, Tombstone,
    },
};
use futures_util::{FutureExt, SinkExt, StreamExt};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{Request, Response},
        http::header::SEC_WEBSOCKET_PROTOCOL,
        Message,
    },
    WebSocketStream,
};
use tokio_util::sync::CancellationToken;

mod lifecycle {
    include!("lifecycle_tests.rs");
}

#[path = "check_tests.rs"]
mod check;

#[path = "account_deletion_capabilities_tests.rs"]
mod account_deletion_capabilities;

#[path = "device_approval_notices_tests.rs"]
mod device_approval_notices;

const ACCOUNT: &str = "scripted-account";

impl RegistryStore for MemoryStore {
    fn apply_registry(
        &self,
        binding: &str,
        _: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), StoreError> {
        // Entering the Tokio handle would panic if the engine ran this inline.
        self.runtime.block_on(async {
            let mut state = self.state.lock().unwrap();
            state.registry_commits += 1;
            match update.into_view() {
                RegistryUpdateView::Snapshot { rows, retained, .. } => {
                    state
                        .registry
                        .retain(|(account, peer), _| account != binding || retained.contains(peer));
                    for row in rows {
                        state.write_row(binding, row);
                    }
                }
                RegistryUpdateView::Delta { change, row, .. } => {
                    if matches!(change, RegistryChange::Removed) {
                        let peer = PublicKey::from_hex(&row.x25519_pubkey_hex).unwrap();
                        state.registry.remove(&(binding.to_owned(), peer));
                    } else {
                        state.write_row(binding, row);
                    }
                }
                RegistryUpdateView::Tombstone(record) => {
                    let peer = PublicKey::from_hex(&record.x25519_pubkey_hex).unwrap();
                    let removal = (peer, record.generation.parse_u64().unwrap());
                    if state.tombstones.contains_key(&removal) {
                        return Ok(());
                    }
                    let lineage = record.supersession_generation.as_ref();
                    state
                        .tombstones
                        .insert(removal, lineage.map(|n| n.parse_u64().unwrap()));
                    // The pairing ends for good, but the record of changes stays.
                    state.pins.remove(&peer);
                    state.machine_ids.remove(&peer);
                    state.pairing.remove(&peer);
                    if state.is_removed(peer) {
                        state.registry.remove(&(binding.to_owned(), peer));
                    }
                }
            }
            Ok(())
        })
    }

    fn registry_row(
        &self,
        binding: &str,
        peer: PublicKey,
    ) -> Result<Option<RegistryRow>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .registry
            .get(&(binding.to_owned(), peer))
            .cloned())
    }
}

impl super::State {
    fn write_row(&mut self, binding: &str, row: RegistryRow) {
        let peer = PublicKey::from_hex(&row.x25519_pubkey_hex).unwrap();
        if let (true, Some(lineage)) =
            (row.reenrolled_after_tombstone, &row.supersession_generation)
        {
            let lineage = lineage.parse_u64().unwrap();
            let highest = self.reenrolled.entry(peer).or_insert(lineage);
            *highest = lineage.max(*highest);
        }
        if !self.is_removed(peer) {
            self.registry.insert((binding.to_owned(), peer), row);
        }
    }
}

struct Credentials(String, AccountSigningKeyPin);

impl ControlCredentials for Credentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        Ok(ControlCredential {
            device_token: self.0.clone(),
            account_signing_key: self.1.clone(),
        })
    }
}

struct RenewalReadPause {
    entered: tokio::sync::oneshot::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

struct RenewingCredentials(
    Mutex<String>,
    AccountSigningKeyPin,
    Mutex<Option<RenewalReadPause>>,
    Mutex<Option<RenewalReadPause>>,
    Mutex<Option<RenewalReadPause>>,
);

fn pause_credential_call(gate: &Mutex<Option<RenewalReadPause>>) {
    let pause = gate.lock().unwrap().take();
    if let Some(pause) = pause {
        let _ = pause.entered.send(());
        let _ = pause.resume.recv();
    }
}

impl ControlCredentials for RenewingCredentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        Ok(ControlCredential {
            device_token: self.0.lock().unwrap().clone(),
            account_signing_key: self.1.clone(),
        })
    }

    fn current_token(&self) -> Result<String, ControlError> {
        pause_credential_call(&self.3);
        Ok(self.0.lock().unwrap().clone())
    }
}

impl CredentialStore for RenewingCredentials {
    fn renewal_token(&self) -> Result<String, StoreError> {
        pause_credential_call(&self.2);
        Ok(self.0.lock().unwrap().clone())
    }
    fn account_pin(&self) -> Result<Option<(String, AccountSigningKeyPin)>, StoreError> {
        Ok(Some((RENEW_ACCOUNT.into(), self.1.clone())))
    }
    fn publish_sign_in(&self, _: String, _: AccountSigningKeyPin) -> Result<(), StoreError> {
        unreachable!()
    }
    fn renew(&self, expected: &str, replacement: String) -> Result<bool, StoreError> {
        pause_credential_call(&self.4);
        let mut token = self.0.lock().unwrap();
        if *token != expected {
            return Ok(false);
        }
        *token = replacement;
        Ok(true)
    }
    fn persist_renewal(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

const RENEW_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const RENEW_NOW: u64 = 1_800_000_000_000;
const LONG_EXPIRY: u64 = RENEW_NOW + 60 * 86_400_000;
struct FixedRenewalClock;
impl RenewalClock for FixedRenewalClock {
    fn now_ms(&self) -> u64 {
        RENEW_NOW
    }
}

struct TwoRenewalExchanges([(String, String, u64); 2]);

#[async_trait::async_trait]
impl RenewalHttp for TwoRenewalExchanges {
    async fn post(
        &self,
        _: &str,
        bearer: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure> {
        let (_, replacement, expiry) = self
            .0
            .iter()
            .find(|(expected, _, _)| expected == bearer)
            .expect("unexpected renewal bearer");
        let body = if body.is_some() {
            serde_json::json!({"device_token": replacement, "token_expires_at_ms": expiry.to_string()})
        } else {
            serde_json::json!({"challenge_id":"01J4K9M3T2D0RZ1P1A9P7D6V5Q", "nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "expires_at_ms":(RENEW_NOW + 300_000).to_string()})
        };
        Ok(HttpReply {
            status: 200,
            retry_after_s: None,
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

#[tokio::test]
#[allow(clippy::result_large_err)] // The handshake callback uses tungstenite's HTTP error type.
async fn control_renews_the_same_bearer_again_if_the_service_rejects_it() {
    timeout(GUARD, async {
        let cloud = CloudScript::new().await;
        let bearer = |seal: &str, expiry: u64| format!("{}.{seal}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({
            "account_id": RENEW_ACCOUNT, "x25519_pubkey_hex": cloud.identity.public().to_hex(),
            "token_id":"01J4K9M3T2D0RZ1P1A9P7D6V5Q", "token_version":"1", "expires_at_ms":expiry.to_string(),
        })).unwrap()));
        let (t0, t1, t2) = (bearer("first", RENEW_NOW), bearer("second", LONG_EXPIRY), bearer("third", LONG_EXPIRY + 1));
        let credentials = Arc::new(RenewingCredentials(Mutex::new(t0.clone()), cloud.account_key.pin(), Mutex::default(), Mutex::default(), Mutex::default()));
        let renewal = Renewal::new(credentials.clone(), Arc::new(cloud.identity.clone()), Arc::new(cloud.identity.clone()),
            &cloud.config.control_url, Arc::new(TwoRenewalExchanges([(t0, t1.clone(), LONG_EXPIRY), (t1.clone(), t2.clone(), LONG_EXPIRY + 1)])), Arc::new(FixedRenewalClock));
        assert_eq!(renewal.check(false).await, CheckOutcome::Usable);
        assert_eq!(credentials.renewal_token().unwrap(), t1);

        let stop = CancellationToken::new();
        let mirror = RegistryMirror::new(MemoryStore::new());
        let client = ControlClient::new(&cloud.config, &cloud.identity, &cloud.identity, credentials, &mirror, &stop);
        let (_relay, mut requests) = relay_control_channel();
        let server = async {
            for expected in [t1, t2] {
                let (socket, _) = cloud.listener.accept().await.unwrap();
                let (sent, observed) = tokio::sync::oneshot::channel();
                let _ = accept_hdr_async(socket, |request: &Request, _: Response| {
                    let _ = sent.send(request.headers()["authorization"].to_str().unwrap().to_owned());
                    Err(tokio_tungstenite::tungstenite::http::Response::builder().status(401).body(Some(r#"{"error":"device_token_expired"}"#.into())).unwrap())
                }).await;
                let matches = observed.await.unwrap() == format!("Bearer {expected}");
                assert!(matches, "service-rejected bearer was dialed again");
            }
            stop.cancel();
        };
        tokio::join!(client.run(&renewal, &mut requests, None), server);
    }).await.unwrap();
}

#[tokio::test]
async fn control_shutdown_joins_a_started_scheduled_renewal_read() {
    let mut cloud = CloudScript::new().await;
    // Refuse the control attempt locally so the credential read is the only
    // operation that could delay shutdown.
    cloud.config.control_url = "not a URL".into();
    let body = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "account_id": RENEW_ACCOUNT, "x25519_pubkey_hex": cloud.identity.public().to_hex(),
            "token_id": "01J4K9M3T2D0RZ1P1A9P7D6V5Q", "token_version": "1",
            "expires_at_ms": LONG_EXPIRY.to_string(),
        }))
        .unwrap(),
    );
    let (entered, reading) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let credentials = Arc::new(RenewingCredentials(
        Mutex::new(format!("{body}.signature")),
        cloud.account_key.pin(),
        Mutex::new(Some(RenewalReadPause {
            entered,
            resume: paused,
        })),
        Mutex::default(),
        Mutex::default(),
    ));
    let renewal = Renewal::new(
        credentials,
        Arc::new(cloud.identity.clone()),
        Arc::new(cloud.identity.clone()),
        &cloud.config.control_url,
        Arc::new(TwoRenewalExchanges(Default::default())),
        Arc::new(FixedRenewalClock),
    );
    let stop = CancellationToken::new();
    let mirror = RegistryMirror::new(MemoryStore::new());
    let client = cloud.client(&mirror, &stop);
    let (_relay, mut requests) = relay_control_channel();
    let control = client.run(&renewal, &mut requests, None);
    tokio::pin!(control);
    tokio::select! {
        () = &mut control => panic!("control exited before the scheduled read"),
        started = timeout(GUARD, reading) => started.unwrap().unwrap(),
    }
    stop.cancel();
    assert!(
        control.as_mut().now_or_never().is_none(),
        "control ended with scheduled credential work still holding the store"
    );
    resume.send(()).unwrap();
    timeout(GUARD, control).await.unwrap();

    assert_eq!(renewal.check(false).await, CheckOutcome::Usable);
}

#[tokio::test]
async fn control_shutdown_joins_the_rejection_token_lookup() {
    assert_rejection_shutdown_drains(false).await;
}

#[tokio::test]
async fn control_shutdown_joins_the_rejected_token_persist() {
    assert_rejection_shutdown_drains(true).await;
}

#[allow(clippy::result_large_err)] // The handshake callback uses tungstenite's HTTP error type.
async fn assert_rejection_shutdown_drains(pause_write: bool) {
    let cloud = CloudScript::new().await;
    let token = |seal: &str, expiry: u64| {
        let claims = serde_json::json!({
            "account_id": RENEW_ACCOUNT, "x25519_pubkey_hex": cloud.identity.public().to_hex(),
            "token_id": "01J4K9M3T2D0RZ1P1A9P7D6V5Q", "token_version": "1",
            "expires_at_ms": expiry.to_string(),
        });
        format!(
            "{}.{seal}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        )
    };
    let old = token("first", LONG_EXPIRY);
    let replacement = token("second", LONG_EXPIRY + 1);
    let (scheduled, scheduled_started) = tokio::sync::oneshot::channel();
    let (release_schedule, scheduled_resume) = std::sync::mpsc::channel();
    let (entered, observed) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let mut gate = Some(RenewalReadPause {
        entered,
        resume: paused,
    });
    let credentials = Arc::new(RenewingCredentials(
        Mutex::new(old.clone()),
        cloud.account_key.pin(),
        Mutex::new(Some(RenewalReadPause {
            entered: scheduled,
            resume: scheduled_resume,
        })),
        Mutex::new(if pause_write { None } else { gate.take() }),
        Mutex::new(gate),
    ));
    let renewal = Renewal::new(
        credentials.clone(),
        Arc::new(cloud.identity.clone()),
        Arc::new(cloud.identity.clone()),
        &cloud.config.control_url,
        Arc::new(TwoRenewalExchanges([
            (old, replacement.clone(), LONG_EXPIRY + 1),
            Default::default(),
        ])),
        Arc::new(FixedRenewalClock),
    );
    let stop = CancellationToken::new();
    let mirror = RegistryMirror::new(MemoryStore::new());
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        credentials.clone(),
        &mirror,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let control = client.run(&renewal, &mut requests, None);
    tokio::pin!(control);
    let reject = async {
        scheduled_started.await.unwrap();
        release_schedule.send(()).unwrap();
        assert_eq!(renewal.check(false).await, CheckOutcome::Usable);
        let (socket, _) = cloud.listener.accept().await.unwrap();
        let rejected = accept_hdr_async(socket, |_: &Request, _: Response| {
            Err(tokio_tungstenite::tungstenite::http::Response::builder()
                .status(401)
                .body(Some(r#"{"error":"device_token_expired"}"#.into()))
                .unwrap())
        })
        .await;
        assert!(rejected.is_err());
        observed.await.unwrap();
    };
    tokio::select! {
        () = &mut control => panic!("control exited before rejection work started"),
        ready = timeout(GUARD, reject) => ready.unwrap(),
    }
    stop.cancel();
    let completed_early = control.as_mut().now_or_never().is_some();
    resume.send(()).unwrap();
    assert!(
        !completed_early,
        "control returned with rejected-token credential work still running"
    );
    timeout(GUARD, control).await.unwrap();
    if pause_write {
        assert_eq!(credentials.renewal_token().unwrap(), replacement);
    }
    assert_eq!(renewal.check(false).await, CheckOutcome::Usable);
}

pub(super) struct CloudScript {
    listener: TcpListener,
    account_key: AccountSigningKeyPair,
    pub(super) identity: DeviceKeypair,
    pub(super) peer: DeviceKeypair,
    pub(super) config: RendezvousConfig,
}

impl CloudScript {
    pub(super) async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        Self {
            listener,
            account_key: AccountSigningKeyPair::from_seed("cloud-key", [24; 32]),
            identity: DeviceKeypair::generate().unwrap(),
            peer: DeviceKeypair::generate().unwrap(),
            config: RendezvousConfig {
                control_url: format!("ws://{address}/v1/ws"),
                relay_base_url: format!("ws://{address}"),
                allow_insecure_relay: false,
                allow_insecure_enrollment: false,
            },
        }
    }

    pub(super) fn client<'a, H: ControlHooks>(
        &'a self,
        hooks: &'a H,
        stop: &'a CancellationToken,
    ) -> ControlClient<'a, H> {
        let body = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "account_id": ACCOUNT, "x25519_pubkey_hex": self.identity.public().to_hex(),
                "token_id": "script", "token_version": "1", "expires_at_ms": "1",
            }))
            .unwrap(),
        );
        ControlClient::new(
            &self.config,
            &self.identity,
            &self.identity,
            Arc::new(Credentials(
                format!("{body}.signature"),
                self.account_key.pin(),
            )),
            hooks,
            stop,
        )
    }

    /// Refuse the next connection as a service that speaks only newer versions.
    #[allow(clippy::result_large_err)] // The handshake callback uses tungstenite's HTTP error type.
    pub(super) async fn refuse_version(&self) {
        let (tcp, _) = self.listener.accept().await.unwrap();
        let body = r#"{"error":"upgrade_required","supported_versions":["rdv-v2"]}"#;
        accept_hdr_async(tcp, |_: &Request, _: Response| {
            Err(tokio_tungstenite::tungstenite::http::Response::builder()
                .status(426)
                .body(Some(body.into()))
                .unwrap())
        })
        .await
        .unwrap_err();
    }

    // The handshake callback must use tungstenite's HTTP error type.
    #[allow(clippy::result_large_err)]
    pub(super) async fn accept_hello(&self) -> WebSocketStream<TcpStream> {
        let (tcp, _) = self.listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(tcp, |request: &Request, mut response: Response| {
            assert_eq!(request.headers()[SEC_WEBSOCKET_PROTOCOL], "rdv-v1");
            response
                .headers_mut()
                .insert(SEC_WEBSOCKET_PROTOCOL, "rdv-v1".parse().unwrap());
            Ok(response)
        })
        .await
        .unwrap();
        send_server(
            &mut ws,
            ServerMessage::HelloChallenge(HelloChallenge {
                challenge_id: "01J4K9M3T2D0RZ1P1A9P7D6V5Q".into(),
                nonce: "0a".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(1_u64),
            }),
        )
        .await;
        let hello = ws.next().await.unwrap().unwrap();
        assert!(
            matches!(serde_json::from_str::<ClientMessage>(hello.to_text().unwrap()).unwrap(), ClientMessage::Hello(hello) if hello.seq.as_str() == "1")
        );
        ws
    }

    pub(super) fn row(&self) -> RegistryRow {
        RegistryRow {
            x25519_pubkey_hex: self.peer.public().to_hex(),
            ed25519_pubkey_hex: "a3".repeat(32),
            name: "Scripted peer".into(),
            platform: "linux".into(),
            capabilities: Vec::new(),
            candidates: Vec::new(),
            last_seen_ms: DecimalString::from(1_u64),
            online: true,
            reenrolled_after_tombstone: false,
            enrollment_id: "peer-enrollment".into(),
            supersession_generation: Some(DecimalString::from(0_u64)),
        }
    }

    pub(super) fn snapshot(&self) -> SignedPayload {
        SignedPayload::RegistrySnapshot(RegistrySnapshot {
            server_seq: DecimalString::from(1_u64),
            devices: vec![self.row()],
        })
    }

    pub(super) fn signed(&self, payload: SignedPayload) -> ServerMessage {
        ServerMessage::Signed(
            SignedEnvelope::sign(payload, &self.account_key)
                .unwrap()
                .to_raw()
                .unwrap(),
        )
    }
}

pub(super) async fn send_server(ws: &mut WebSocketStream<TcpStream>, message: ServerMessage) {
    ws.send(Message::Text(canonical_json(&message).unwrap().into()))
        .await
        .unwrap();
}

async fn assert_no_additional_client_frame(ws: &mut WebSocketStream<TcpStream>) {
    if let Ok(Some(Ok(frame))) = timeout(ABSENCE, ws.next()).await {
        panic!("refused control input produced a frame: {frame:?}");
    }
}

#[tokio::test]
async fn control_bad_signature_cannot_commit_a_snapshot_or_write() {
    let cloud = CloudScript::new().await;
    let store = MemoryStore::new();
    let mirror = RegistryMirror::new(Arc::clone(&store));
    let stop = CancellationToken::new();
    let (_relay, mut requests) = relay_control_channel();
    let client = cloud.client(&mirror, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        let ServerMessage::Signed(mut bad) = cloud.signed(cloud.snapshot()) else {
            unreachable!()
        };
        bad.sig_hex = "00".repeat(64);
        send_server(&mut ws, ServerMessage::Signed(bad)).await;
        assert_no_additional_client_frame(&mut ws).await;
    };
    let (result, ()) = timeout(GUARD, async {
        tokio::join!(client.run_once(&mut requests, None), server)
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(ControlError::BadSignature(_))),
        "{result:?}"
    );
    assert_eq!(store.state.lock().unwrap().registry_commits, 0);
}

#[tokio::test]
async fn control_sequence_gap_cannot_commit_or_ack_a_tombstone() {
    let cloud = CloudScript::new().await;
    let store = MemoryStore::new();
    let mirror = RegistryMirror::new(Arc::clone(&store));
    let stop = CancellationToken::new();
    let (_relay, mut requests) = relay_control_channel();
    let client = cloud.client(&mirror, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        let tombstone = SignedPayload::Tombstone(Tombstone {
            server_seq: DecimalString::from(3_u64),
            x25519_pubkey_hex: cloud.peer.public().to_hex(),
            enrollment_id: "peer-enrollment".into(),
            generation: DecimalString::from(1_u64),
            supersession_generation: Some(DecimalString::from(1_u64)),
            issued_at_ms: DecimalString::from(1_u64),
        });
        send_server(&mut ws, cloud.signed(tombstone)).await;
        assert_no_additional_client_frame(&mut ws).await;
    };
    let (result, ()) = timeout(GUARD, async {
        tokio::join!(client.run_once(&mut requests, None), server)
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(ControlError::SequenceViolation)),
        "{result:?}"
    );
    assert_eq!(
        store.state.lock().unwrap().registry_commits,
        1,
        "only the verified barrier committed"
    );
    let reopened = RegistryMirror::new(Arc::clone(&store));
    assert_eq!(
        reopened
            .row(
                account_binding_for_pin(ACCOUNT, &cloud.account_key.pin()),
                cloud.peer.public()
            )
            .await
            .unwrap(),
        Some(cloud.row())
    );
}

#[tokio::test]
async fn control_tombstone_lookup_error_prevents_a_relay_open_write() {
    let mut cloud = CloudScript::new().await;
    if !fed_core::rdv::lower_pubkey_initiates(cloud.identity.public(), cloud.peer.public()) {
        std::mem::swap(&mut cloud.identity, &mut cloud.peer);
    }
    let store = MemoryStore::new();
    store.state.lock().unwrap().tombstone_lookup_failed = true;
    let mirror = RegistryMirror::new(Arc::clone(&store));
    let stop = CancellationToken::new();
    let (relay, mut requests) = relay_control_channel();
    let client = cloud.client(&mirror, &stop);
    let server = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        let result = relay.request_grant(cloud.peer.public()).await;
        assert!(
            matches!(result, Err(RelayControlError::AdmissionRefused)),
            "{result:?}"
        );
        assert_no_additional_client_frame(&mut ws).await;
        stop.cancel();
        // Hold the socket until the client has seen the cancel: dropping it
        // here races the client into reading a reset instead of stopping.
        ws
    };
    let (result, _ws) = timeout(GUARD, async {
        tokio::join!(client.run_once(&mut requests, None), server)
    })
    .await
    .unwrap();
    assert!(
        result.is_ok(),
        "refusing a relay open need not disconnect: {result:?}"
    );
    assert_eq!(store.state.lock().unwrap().registry_commits, 1);
    let error = mirror
        .row(
            account_binding_for_pin(ACCOUNT, &cloud.account_key.pin()),
            cloud.peer.public(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ControlError::Store(StoreError::Unsupported)
    ));
}

#[tokio::test]
async fn leaf_dial_revoked_between_relay_request_and_grant_does_not_redeem() {
    use cortexkit_fed_client::{ClientCoordinator, LeafDialConfig, LeafSessionError};
    use fed_core::rdv::{lower_pubkey_initiates, PipeSide, RelayGrant};

    let mut cloud = CloudScript::new().await;
    if !lower_pubkey_initiates(cloud.identity.public(), cloud.peer.public()) {
        std::mem::swap(&mut cloud.identity, &mut cloud.peer);
    }
    let pipe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cloud.config.relay_base_url = format!("ws://{}", pipe.local_addr().unwrap());
    cloud.config.allow_insecure_relay = true;
    let store = MemoryStore::new();
    store.state.lock().unwrap().pins.insert(cloud.peer.public());
    let mirror = RegistryMirror::new(Arc::clone(&store));
    let stop = CancellationToken::new();
    let (relay, mut requests) = relay_control_channel();
    let client = cloud.client(&mirror, &stop);
    let coordinator = ClientCoordinator::new(Arc::clone(&store));
    let mut config = LeafDialConfig::new(
        Arc::new(cloud.identity.clone()),
        "leaf".into(),
        cloud.peer.public(),
    );
    config.relay = Some((relay, Arc::new(cloud.identity.clone())));
    let (ready, start_dial) = tokio::sync::oneshot::channel();
    let server = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        ready.send(()).unwrap();
        let open = ws.next().await.unwrap().unwrap();
        let ClientMessage::RelayOpen(open) = serde_json::from_str(open.to_text().unwrap()).unwrap()
        else {
            panic!("expected relay_open");
        };
        store
            .state
            .lock()
            .unwrap()
            .remove_for_good(cloud.peer.public());
        const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";
        send_server(
            &mut ws,
            ServerMessage::RelayGrant(RelayGrant {
                server_seq: DecimalString::from(2_u64),
                of_seq: Some(open.seq.to_string()),
                pipe_id: PIPE_ID.into(),
                relay_url: format!("{}/v1/pipe/{PIPE_ID}", cloud.config.relay_base_url),
                pipe_token: "dGVzdC10b2tlbg".into(),
                side: PipeSide::A,
                peer: cloud.peer.public().to_hex(),
                issued_at_ms: DecimalString::from(1_u64),
                expires_at_ms: DecimalString::from(60_001_u64),
            }),
        )
        .await;
        assert!(
            timeout(ABSENCE, pipe.accept()).await.is_err(),
            "revoked grant reached its relay pipe"
        );
    };
    let dial = async {
        start_dial.await.unwrap();
        let result = coordinator.dial_leaf(&config).await;
        stop.cancel();
        assert!(matches!(result, Err(LeafSessionError::NotAdmitted)));
    };
    let (control, (), ()) = timeout(GUARD, async {
        tokio::join!(client.run_once(&mut requests, None), server, dial)
    })
    .await
    .unwrap();
    assert!(control.is_ok(), "{control:?}");
}
