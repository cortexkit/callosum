use super::*;
use cortexkit_fed_client::control::{ControlHooks, ControlStatus};
use cortexkit_fed_client::renewal::TerminalReason;
use cortexkit_fed_client::OlderSide;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

struct ChangingCredentials {
    current: Mutex<Credentials>,
    pending: AtomicBool,
    changed: watch::Sender<()>,
}

impl ControlCredentials for ChangingCredentials {
    fn credential(&self) -> Result<ControlCredential, ControlError> {
        self.current.lock().unwrap().credential()
    }

    fn enrollment_changes(&self) -> Option<watch::Receiver<()>> {
        Some(self.changed.subscribe())
    }

    fn waiting_for_approval(&self) -> Result<bool, ControlError> {
        Ok(self.pending.load(Ordering::Acquire))
    }
}

impl CloudScript {
    fn bearer(&self, account: &str) -> String {
        let body = serde_json::json!({
            "account_id": account, "x25519_pubkey_hex": self.identity.public().to_hex(),
            "token_id": "01J4K9M3T2D0RZ1P1A9P7D6V5Q", "token_version": "1",
            "expires_at_ms": LONG_EXPIRY.to_string(),
        });
        format!(
            "{}.seal",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap())
        )
    }

    fn changing_credentials(&self, pending: bool) -> Arc<ChangingCredentials> {
        Arc::new(ChangingCredentials {
            current: Mutex::new(Credentials(
                self.bearer(RENEW_ACCOUNT),
                self.account_key.pin(),
            )),
            pending: AtomicBool::new(pending),
            changed: watch::channel(()).0,
        })
    }

    pub(super) fn renewal(&self) -> Renewal {
        let store = Arc::new(RenewingCredentials(
            Mutex::new(self.bearer(RENEW_ACCOUNT)),
            self.account_key.pin(),
            Mutex::default(),
            Mutex::default(),
            Mutex::default(),
        ));
        Renewal::new(
            store,
            Arc::new(self.identity.clone()),
            Arc::new(self.identity.clone()),
            &self.config.control_url,
            Arc::new(TwoRenewalExchanges(Default::default())),
            Arc::new(FixedRenewalClock),
        )
    }
}

#[derive(Default)]
pub(super) struct HookSignals {
    registry: Option<mpsc::UnboundedSender<String>>,
    statuses: Option<mpsc::UnboundedSender<ControlStatus>>,
    outbox: Option<mpsc::UnboundedSender<()>>,
    outbox_updates: Option<watch::Receiver<u64>>,
    superseded: Option<mpsc::UnboundedSender<()>>,
}

impl HookSignals {
    pub(super) fn reporting_registry(registry: mpsc::UnboundedSender<String>) -> Self {
        Self {
            registry: Some(registry),
            ..Self::default()
        }
    }
}

#[async_trait::async_trait]
impl ControlHooks for HookSignals {
    type Candidates = ();

    async fn apply_registry(
        &self,
        binding: Option<&str>,
        _: PublicKey,
        _: RegistryUpdate,
    ) -> Result<(), ControlError> {
        if let Some(tx) = &self.registry {
            let _ = tx.send(binding.unwrap().to_owned());
        }
        Ok(())
    }

    fn status(&self, status: ControlStatus) {
        if let Some(tx) = &self.statuses {
            let _ = tx.send(status);
        }
    }

    fn superseded(&self) {
        if let Some(tx) = &self.superseded {
            let _ = tx.send(());
        }
    }

    async fn ack_outbox(&self) -> Result<Vec<String>, ControlError> {
        if let Some(tx) = &self.outbox {
            let _ = tx.send(());
        }
        Ok(Vec::new())
    }

    fn ack_outbox_changes(&self) -> Option<watch::Receiver<u64>> {
        self.outbox_updates.clone()
    }

    async fn before_relay_open(&self, _: PublicKey) -> Result<(), RelayControlError> {
        Ok(())
    }
}

#[tokio::test]
#[allow(clippy::result_large_err)] // The handshake callback uses tungstenite's HTTP error type.
async fn control_retires_old_session_after_account_change() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let source = cloud.changing_credentials(false);
    let renewal = cloud.renewal();
    let (registry, mut commits) = mpsc::unbounded_channel();
    let host = HookSignals {
        registry: Some(registry),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        source.clone(),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        let binding_a = account_binding_for_pin(RENEW_ACCOUNT, &cloud.account_key.pin());
        assert_eq!(commits.recv().await.as_deref(), Some(binding_a.as_str()));
        let replacement = cloud.bearer("01ARZ3NDEKTSV4RRFFQ69G5FAW");
        let key_b = AccountSigningKeyPair::from_seed("cloud-b", [25; 32]);
        *source.current.lock().unwrap() = Credentials(replacement.clone(), key_b.pin());
        source.changed.send_replace(());

        let SignedPayload::RegistrySnapshot(mut old) = cloud.snapshot() else {
            unreachable!()
        };
        old.server_seq = 2_u64.into();
        let _ = ws
            .send(Message::Text(
                canonical_json(&cloud.signed(SignedPayload::RegistrySnapshot(old)))
                    .unwrap()
                    .into(),
            ))
            .await;
        tokio::select! {
            old = commits.recv() => panic!("retired account still published a registry update: {old:?}"),
            second = cloud.listener.accept() => {
                let expected = format!("Bearer {replacement}");
                let (checked, check) = tokio::sync::oneshot::channel();
                let _ = accept_hdr_async(second.unwrap().0, |request: &Request, _: Response| {
                    checked.send(request.headers()["authorization"].to_str().unwrap() == expected).unwrap();
                    Err(tokio_tungstenite::tungstenite::http::Response::builder().status(503).body(None).unwrap())
                }).await;
                assert!(check.await.unwrap(), "new upgrade reused retired account credentials");
            },
        }
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script);
    })
    .await
    .unwrap();
}

/// A person has to hear that two devices share one key, so the host learns of
/// each connection that a newer one with this key has replaced, and of no other
/// end.
#[tokio::test]
async fn control_tells_the_host_when_another_connection_has_the_same_key() {
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};
    for (code, told) in [(4002, 1), (4008, 0)] {
        let cloud = CloudScript::new().await;
        let stop = CancellationToken::new();
        let (superseded, mut reports) = mpsc::unbounded_channel();
        let host = HookSignals {
            superseded: Some(superseded),
            ..HookSignals::default()
        };
        let client = cloud.client(&host, &stop);
        let (_relay, mut requests) = relay_control_channel();
        let service = async {
            let mut ws = cloud.accept_hello().await;
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: "".into(),
            })))
            .await
            .unwrap();
            ws
        };
        let (result, _ws) = timeout(GUARD, async {
            tokio::join!(client.run_once(&mut requests, None), service)
        })
        .await
        .unwrap();
        assert!(result.is_err(), "close {code}: {result:?}");
        let mut heard = 0;
        while reports.try_recv().is_ok() {
            heard += 1;
        }
        assert_eq!(heard, told, "close {code}");
    }
}

#[tokio::test]
async fn control_requires_the_registry_barrier_after_hello() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let (statuses, mut reports) = mpsc::unbounded_channel();
    let host = HookSignals {
        statuses: Some(statuses),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        cloud.changing_credentials(false),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let service = async {
        let _ws = cloud.accept_hello().await;
        assert_eq!(reports.recv().await, Some(ControlStatus::Connected));
        tokio::time::pause();
        // The socket remains open, but the service never launches its dispatcher.
        tokio::time::sleep(Duration::from_secs(8)).await;
    };
    timeout(GUARD, async {
        tokio::select! {
            result = client.run_once(&mut requests, None) => assert!(
                matches!(result, Err(ControlError::Protocol(ref reason)) if reason.contains("registry snapshot timeout")),
                "{result:?}"
            ),
            () = service => panic!("a transport without a registry snapshot never timed out"),
        }
    }).await.unwrap();
}

#[tokio::test]
async fn control_pending_gate_is_signal_driven_with_a_slow_fallback() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let renewal = cloud.renewal();
    let source = cloud.changing_credentials(true);
    let (statuses, mut reports) = mpsc::unbounded_channel();
    let host = HookSignals {
        statuses: Some(statuses),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        source.clone(),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        assert_eq!(
            reports.recv().await,
            Some(ControlStatus::WaitingForApproval)
        );
        tokio::time::pause();
        assert!(
            timeout(Duration::from_secs(20), reports.recv())
                .await
                .is_err(),
            "pending state ran a fast periodic poll"
        );
        source.pending.store(false, Ordering::Release);
        source.changed.send_replace(());
        tokio::time::resume();
        let _ws = cloud.accept_hello().await;
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script);
    })
    .await
    .unwrap();
}

/// Going out directly would pass by a proxy that the network insists on, and
/// "unreachable" would send the person looking for a fault in the network.
#[tokio::test]
async fn control_waits_until_the_app_names_the_networks_proxy() {
    static KNOWN: AtomicBool = AtomicBool::new(false);
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let renewal = cloud.renewal();
    let (statuses, mut reports) = mpsc::unbounded_channel();
    let host = HookSignals {
        statuses: Some(statuses),
        ..HookSignals::default()
    };
    let mut client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        cloud.changing_credentials(false),
        &host,
        &stop,
    );
    client.proxy_setting_known = || KNOWN.load(Ordering::Acquire);
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        assert_eq!(reports.recv().await, Some(ControlStatus::ProxyNotProvided));
        tokio::time::pause();
        assert!(
            timeout(Duration::from_secs(20), reports.recv())
                .await
                .is_err(),
            "it went on without knowing the proxy"
        );
        tokio::time::resume();
        KNOWN.store(true, Ordering::Release);
        cortexkit_fed_client::provide_proxy(cortexkit_fed_client::ProvidedProxy::None).unwrap();
        let _ws = cloud.accept_hello().await;
        assert_eq!(reports.recv().await, Some(ControlStatus::Connected));
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script);
    })
    .await
    .unwrap();
}

/// The person signs in again after the service showed another key than the
/// saved one. Nothing connects before that, and no restart is needed after it.
#[tokio::test]
async fn control_connects_again_after_a_new_sign_in_ends_a_key_mismatch() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let renewal = cloud.renewal();
    let source = cloud.changing_credentials(false);
    let former = AccountSigningKeyPair::from_seed("former-key", [25; 32]);
    source.current.lock().unwrap().1 = former.pin();
    let (statuses, mut reports) = mpsc::unbounded_channel();
    let (registry, mut commits) = mpsc::unbounded_channel();
    let host = HookSignals {
        registry: Some(registry),
        statuses: Some(statuses),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        source.clone(),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        let mut refused = cloud.accept_hello().await;
        assert_eq!(reports.recv().await, Some(ControlStatus::Connected));
        send_server(&mut refused, cloud.signed(cloud.snapshot())).await;
        // The end of the session, then the reason.
        assert_eq!(reports.recv().await, Some(ControlStatus::Unreachable));
        assert_eq!(
            reports.recv().await,
            Some(ControlStatus::AccountKeyMismatch)
        );
        assert!(
            timeout(ABSENCE, cloud.listener.accept()).await.is_err(),
            "it connected again although nobody signed in"
        );

        source.current.lock().unwrap().1 = cloud.account_key.pin();
        source.changed.send_replace(());
        let mut ws = cloud.accept_hello().await;
        assert_eq!(reports.recv().await, Some(ControlStatus::Connected));
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        let binding = account_binding_for_pin(RENEW_ACCOUNT, &cloud.account_key.pin());
        assert_eq!(
            commits.recv().await.as_deref(),
            Some(binding.as_str()),
            "the list signed with the refused key must never be applied"
        );
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script);
    })
    .await
    .unwrap();
}

/// The app hears it at the first refusal, and the loop goes on, because the
/// service may speak an older version again.
#[tokio::test]
async fn control_names_a_missing_common_version_at_once_and_goes_on() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let renewal = cloud.renewal();
    let (statuses, mut reports) = mpsc::unbounded_channel();
    let host = HookSignals {
        statuses: Some(statuses),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        cloud.changing_credentials(false),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        cloud.refuse_version().await;
        assert_eq!(
            reports.recv().await,
            Some(ControlStatus::NoCommonVersion(OlderSide::Us))
        );
        let _ws = cloud.accept_hello().await;
        assert_eq!(reports.recv().await, Some(ControlStatus::Connected));
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), script);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn control_outbox_uses_a_slow_idle_poll() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let (outbox, mut reads) = mpsc::unbounded_channel();
    let (inserted, updates) = watch::channel(0);
    let host = HookSignals {
        outbox: Some(outbox),
        outbox_updates: Some(updates),
        ..HookSignals::default()
    };
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        cloud.changing_credentials(false),
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let script = async {
        let mut ws = cloud.accept_hello().await;
        send_server(&mut ws, cloud.signed(cloud.snapshot())).await;
        assert_eq!(reads.recv().await, Some(()));
        tokio::time::pause();
        assert!(
            timeout(Duration::from_secs(32), reads.recv())
                .await
                .is_err(),
            "control polled the empty outbox before its fallback interval"
        );
        inserted.send_replace(1);
        assert_eq!(
            timeout(Duration::from_secs(2), reads.recv()).await.unwrap(),
            Some(())
        );
        stop.cancel();
        ws
    };
    let (result, _socket) = timeout(Duration::from_secs(40), async {
        tokio::join!(client.run_once(&mut requests, None), script)
    })
    .await
    .unwrap();
    assert!(result.is_ok(), "{result:?}");
}

/// Answers every challenge as the service does for a removed device.
struct RemovedDevice(mpsc::UnboundedSender<bool>);

#[async_trait::async_trait]
impl RenewalHttp for RemovedDevice {
    async fn post(
        &self,
        _: &str,
        _: &str,
        body: Option<RenewRequest>,
    ) -> Result<HttpReply, TransportFailure> {
        self.0.send(body.is_some()).unwrap();
        Ok(HttpReply {
            status: 401,
            retry_after_s: None,
            body: br#"{"error":"device_removed"}"#.to_vec(),
        })
    }
}

#[derive(Default)]
struct IgnoresRemoval(Mutex<Vec<(String, TerminalReason)>>);

#[async_trait::async_trait]
impl ControlHooks for IgnoresRemoval {
    type Candidates = ();

    async fn apply_registry(
        &self,
        _: Option<&str>,
        _: PublicKey,
        _: RegistryUpdate,
    ) -> Result<(), ControlError> {
        Ok(())
    }

    async fn terminal(&self, account: &str, reason: TerminalReason) -> bool {
        self.0.lock().unwrap().push((account.to_owned(), reason));
        false
    }

    async fn before_relay_open(&self, _: PublicKey) -> Result<(), RelayControlError> {
        Ok(())
    }
}

/// A host that doesn't sign out keeps dialing, as it did before removals were
/// reported, and hears about the removal only once.
#[tokio::test]
#[allow(clippy::result_large_err)] // The handshake callback uses tungstenite's HTTP error type.
async fn a_host_that_ignores_a_removal_hears_of_it_once_and_keeps_dialing() {
    let cloud = CloudScript::new().await;
    let stop = CancellationToken::new();
    let store = Arc::new(RenewingCredentials(
        Mutex::new(cloud.bearer(RENEW_ACCOUNT)),
        cloud.account_key.pin(),
        Mutex::default(),
        Mutex::default(),
        Mutex::default(),
    ));
    let (asked, mut checks) = mpsc::unbounded_channel();
    let renewal = Renewal::new(
        store.clone(),
        Arc::new(cloud.identity.clone()),
        Arc::new(cloud.identity.clone()),
        &cloud.config.control_url,
        Arc::new(RemovedDevice(asked)),
        Arc::new(FixedRenewalClock),
    );
    let host = IgnoresRemoval::default();
    let client = ControlClient::new(
        &cloud.config,
        &cloud.identity,
        &cloud.identity,
        store,
        &host,
        &stop,
    );
    let (_relay, mut requests) = relay_control_channel();
    let server = async {
        for _ in 0..3 {
            let (socket, _) = cloud.listener.accept().await.unwrap();
            let _ = accept_hdr_async(socket, |_: &Request, _: Response| {
                Err(tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(401)
                    .body(Some(r#"{"error":"revoked"}"#.into()))
                    .unwrap())
            })
            .await;
        }
        stop.cancel();
    };
    timeout(GUARD, async {
        tokio::join!(client.run(&renewal, &mut requests, None), server);
    })
    .await
    .unwrap();
    assert_eq!(
        *host.0.lock().unwrap(),
        [(RENEW_ACCOUNT.to_owned(), TerminalReason::DeviceRemoved)]
    );
    assert_eq!(
        checks.try_recv(),
        Ok(false),
        "the check asks for a challenge and sends no proof"
    );
    assert!(
        checks.try_recv().is_err(),
        "a known removal isn't checked again"
    );
}
