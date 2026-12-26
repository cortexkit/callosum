//! Callosum diagnostics and serving-side Noise trials on relay pipes.

#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

use crate::{
    remote_pair_runtime::RelayPurpose,
    store::{FedStore, RelayAttemptOutcome, RelayAttemptStage},
};
pub(crate) use cortexkit_fed_client::RelayCarrier;
pub use cortexkit_fed_client::RelayDialError;
use cortexkit_fed_client::{
    initiate_relay_noise, map_relay_noise_error as map_noise_error, open_relay_pipe, RelayPipeStage,
};
use fed_core::{
    identity::{DeviceKeypair, IdentityProvider, PublicKey},
    pairing::{plain_ik_trial, PlainIkTrial, ResponderHandshake},
    rdv::PipeSide,
    transport::{respond, NoiseSession},
};
#[cfg(test)]
use {
    base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _},
    cortexkit_fed_client::test_probes::{
        connect_relay_carrier_with_ready_deadline, known_close_reason, relay_pipe_url,
        relay_pop_deadline, relay_setup_deadline, relay_websocket_config, setup_stage_deadline,
        RELAY_CONNECT_TIMEOUT, RELAY_POP_TIMEOUT,
    },
    fed_core::{
        identity::ProviderError,
        rdv::{
            canonical_json, ClientMessage, RelayChallenge, RelayGrant, RelayReady, ServerMessage,
        },
        transport::{initiate, WsCarrier, MAX_NOISE_MESSAGE},
    },
    futures_util::{SinkExt, StreamExt},
    tokio::{sync::oneshot, time::Instant},
    tokio_tungstenite::tungstenite::Message,
};

#[cfg(test)]
pub(crate) use cortexkit_fed_client::control::probes::{
    edit_relay_ticket_for_test, relay_ticket_for_test,
};
pub use cortexkit_fed_client::control::{
    relay_control_channel, RelayControlError, RelayControlHandle, RelayControlReceiver,
    RelayGrantReceipt, RelayGrantTicket,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayNoiseRole {
    Initiator,
    Responder,
}

impl RelayNoiseRole {
    pub fn for_side(side: PipeSide) -> Self {
        match side {
            PipeSide::A => Self::Initiator,
            PipeSide::B => Self::Responder,
        }
    }
}

#[cfg(test)]
async fn connect_relay_noise(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
) -> Result<(RelayCarrier, NoiseSession), RelayDialError> {
    connect_relay_noise_with_store(keypair, peer_key, ticket, role, None).await
}

#[cfg(test)]
pub(crate) async fn connect_relay_noise_with_store(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
    store: Option<&Arc<FedStore>>,
) -> Result<(RelayCarrier, NoiseSession), RelayDialError> {
    let mut diagnostics = RelayDiagnostics::new(store, ticket, CancellationToken::new());
    let result = connect_relay_granted(
        &Arc::new(keypair.clone()),
        peer_key,
        ticket,
        role,
        &diagnostics,
        None,
    )
    .await;
    diagnostics.finish(None);
    diagnostics.join().await;
    result?.ok_or_else(|| RelayDialError::Noise("unexpected standalone session".into()))
}

pub(crate) async fn connect_relay_granted(
    keypair: &Arc<DeviceKeypair>,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    role: RelayNoiseRole,
    diagnostics: &RelayDiagnostics,
    remote_pairing: Option<&Arc<crate::remote_pair_runtime::RemotePairHub>>,
) -> Result<Option<(RelayCarrier, NoiseSession)>, RelayDialError> {
    async {
        let mut carrier = open_relay_pipe(
            keypair.as_ref(),
            keypair.as_ref(),
            peer_key,
            ticket,
            |stage| diagnostics.observe(stage),
        )
        .await?;
        let noise = match role {
            RelayNoiseRole::Initiator => {
                initiate_relay_noise(&mut carrier, keypair.clone(), peer_key).await?
            }
            RelayNoiseRole::Responder => {
                if let Some(hub) = remote_pairing.filter(|hub| hub.ready()) {
                    use fed_core::transport::{read_handshake_record, HANDSHAKE_TIMEOUT};
                    let accepted = tokio::time::Instant::now();
                    let timed_out = |_| RelayDialError::Noise("handshake timed out".into());
                    let ordinary = accepted + HANDSHAKE_TIMEOUT;
                    let first_by = hub.first_message_deadline(peer_key, ordinary).await;
                    let read = read_handshake_record::<96>(&mut carrier);
                    let msg1 = tokio::time::timeout_at(first_by, read)
                        .await
                        .map_err(timed_out)?
                        .map_err(map_noise_error)?;
                    let answer_by = if first_by > ordinary {
                        tokio::time::Instant::now() + HANDSHAKE_TIMEOUT
                    } else {
                        ordinary
                    };
                    let verified = tokio::time::timeout_at(answer_by, async {
                        let trial =
                            relay_responder_trial(&msg1, keypair.clone(), peer_key, async {
                                let remote = hub
                                    .try_remote_accept(
                                        &mut carrier,
                                        &msg1,
                                        keypair,
                                        fed_core::remote_pair::Mode::DeviceRelay,
                                        accepted,
                                        Some(peer_key),
                                    )
                                    .await;
                                if let Some((noise, slot)) = remote {
                                    return Some((noise, RelayPurpose::Remote(slot)));
                                }
                                // A paired phone's pipe comes here. Its person
                                // can pair it again, or record its release build.
                                let _slot = hub.relay_slot(peer_key)?;
                                let (noise, pending) = hub
                                    .try_qr_accept(&mut carrier, &msg1, keypair, peer_key, true)
                                    .await?;
                                Some((noise, RelayPurpose::Qr(pending)))
                            })
                            .await?;
                        match trial {
                            RelayTrial::Plain(handshake) => {
                                let complete = handshake.finish().map_err(map_noise_error)?;
                                Ok((
                                    complete
                                        .send_message2(&mut carrier)
                                        .await
                                        .map_err(map_noise_error)?,
                                    None,
                                ))
                            }
                            RelayTrial::Other((noise, purpose)) => Ok((noise, Some(purpose))),
                        }
                    })
                    .await
                    .map_err(timed_out)??;
                    match verified.1 {
                        Some(RelayPurpose::Remote(slot)) => {
                            let worker = Arc::clone(hub);
                            hub.spawn_tracked(async move {
                                worker.run_accepted(carrier, verified.0, slot).await;
                            });
                            return Ok(None);
                        }
                        Some(RelayPurpose::Qr(pending)) => {
                            hub.spawn_qr_quarantine(carrier, verified.0, pending);
                            return Ok(None);
                        }
                        None => verified.0,
                    }
                } else {
                    respond(&mut carrier, keypair.clone(), &[peer_key])
                        .await
                        .map_err(map_noise_error)?
                }
            }
        };
        Ok(Some((carrier, noise)))
    }
    .await
}

/// Open a granted relay pipe up to `relay_ready`, without a Noise handshake,
/// for a computer pairing session (fed-wire §3.8). The caller runs that
/// session's own handshake over the carrier: the dialer initiates under the
/// computer pairing prologue, and the acceptor follows the §3.8 responder
/// order. The grant must name `peer_key`, as for an ordinary relay dial.
pub(crate) async fn connect_relay_carrier_for_pairing(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    store: Option<&Arc<FedStore>>,
) -> Result<RelayCarrier, RelayDialError> {
    let opened = AtomicBool::new(false);
    connect_relay_carrier_noting_open(keypair, peer_key, ticket, store, &opened).await
}

/// [`connect_relay_carrier_for_pairing`] that sets `opened` once the relay is
/// reached. A caller that gives up can then tell an unreachable relay from a
/// peer that hasn't come.
pub(crate) async fn connect_relay_carrier_noting_open(
    keypair: &DeviceKeypair,
    peer_key: PublicKey,
    ticket: &RelayGrantTicket,
    store: Option<&Arc<FedStore>>,
    opened: &AtomicBool,
) -> Result<RelayCarrier, RelayDialError> {
    let mut diagnostics = RelayDiagnostics::new(store, ticket, CancellationToken::new());
    let result = open_relay_pipe(keypair, keypair, peer_key, ticket, |stage| {
        opened.store(true, Ordering::SeqCst);
        diagnostics.observe(stage);
    })
    .await;
    diagnostics.finish(None);
    diagnostics.join().await;
    result
}

#[cfg(test)]
async fn connect_relay_carrier(
    keypair: &DeviceKeypair,
    ticket: &RelayGrantTicket,
    store: Option<&Arc<FedStore>>,
) -> Result<RelayCarrier, RelayDialError> {
    let peer = PublicKey::from_hex(&ticket.grant().peer).unwrap();
    let mut diagnostics = RelayDiagnostics::new(store, ticket, CancellationToken::new());
    let result = open_relay_pipe(keypair, keypair, peer, ticket, |stage| {
        diagnostics.observe(stage)
    })
    .await;
    diagnostics.finish(None);
    diagnostics.join().await;
    result
}

#[cfg(test)]
async fn connect_relay_carrier_with_ready_timeout(
    keypair: &DeviceKeypair,
    ticket: &RelayGrantTicket,
    ready_timeout: Duration,
) -> Result<RelayCarrier, RelayDialError> {
    connect_relay_carrier_with_ready_deadline(
        keypair,
        keypair,
        ticket,
        Instant::now() + ready_timeout,
        |_| {},
    )
    .await
}

enum RelayDiagnostic {
    DialStarted(u64, u64),
    Stage(RelayAttemptStage, u64),
    Finish(Option<RelayAttemptOutcome>),
}

pub(crate) const RELAY_DIAGNOSTIC_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// A pipe does not wait on its diagnostic store. One ordered writer owns the
/// timestamps and outcome, so a slow early write cannot put a later stage or
/// the terminal outcome ahead of an already observed stage.
#[derive(Default)]
pub(crate) struct RelayDiagnostics {
    sender: Option<tokio::sync::mpsc::Sender<RelayDiagnostic>>,
    worker: Option<tokio::task::JoinHandle<()>>,
    done: Option<CancellationToken>,
}

impl RelayDiagnostics {
    pub(crate) fn new(
        store: Option<&Arc<FedStore>>,
        ticket: &RelayGrantTicket,
        shutdown: CancellationToken,
    ) -> Self {
        let Some((store, row_id)) = store.zip(ticket.receipt().relay_attempt_row_id()) else {
            return Self::default();
        };
        let store = Arc::clone(store);
        let pipe_id = ticket.grant().pipe_id.clone();
        // A dial emits at most start, pipe-open, ready and terminal events.
        let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
        let done = CancellationToken::new();
        let done_on_exit = done.clone().drop_guard();
        let worker = tokio::spawn(async move {
            let _done_on_exit = done_on_exit;
            let shutdown_deadline = async {
                shutdown.cancelled().await;
                tokio::time::sleep(RELAY_DIAGNOSTIC_SHUTDOWN_GRACE).await;
            };
            tokio::pin!(shutdown_deadline);
            loop {
                let event = tokio::select! {
                    biased;
                    () = &mut shutdown_deadline => return,
                    event = receiver.recv() => event,
                };
                let Some(event) = event else {
                    return;
                };
                if matches!(event, RelayDiagnostic::Finish(None)) {
                    return;
                }
                let terminal = matches!(event, RelayDiagnostic::Finish(_));
                let store = Arc::clone(&store);
                let write =
                    crate::blocking::start_blocking(
                        "relay diagnostic write",
                        move || match event {
                            RelayDiagnostic::DialStarted(at_ms, receipt_ms) => {
                                store.rdv_mark_relay_attempt_dial_started(row_id, at_ms, receipt_ms)
                            }
                            RelayDiagnostic::Stage(stage, at_ms) => {
                                store.rdv_mark_relay_attempt_stage(row_id, stage, at_ms)
                            }
                            RelayDiagnostic::Finish(Some(outcome)) => {
                                store.rdv_finish_relay_attempt(row_id, outcome)
                            }
                            RelayDiagnostic::Finish(None) => Ok(()),
                        },
                    );
                // A started blocking store call cannot be aborted, but the
                // writer must stop at the shutdown deadline or timeout, not start a later
                // write that could overtake the still-running call.
                let result = tokio::select! {
                    biased;
                    () = &mut shutdown_deadline => return,
                    result = tokio::time::timeout(Duration::from_secs(8), write) => result,
                };
                match result {
                    Ok(Ok(Ok(()))) => {}
                    Ok(error) => {
                        tracing::warn!(target: "rdv-relay", %pipe_id, error = ?error,
                            "relay diagnostic write failed")
                    }
                    Err(_) => {
                        tracing::warn!(target: "rdv-relay", %pipe_id, "relay diagnostic write timed out");
                        return;
                    }
                }
                if terminal {
                    return;
                }
            }
        });
        Self {
            sender: Some(sender),
            worker: Some(worker),
            done: Some(done),
        }
    }

    pub(crate) fn completion(&self) -> Option<CancellationToken> {
        self.done.clone()
    }

    fn send(&self, event: RelayDiagnostic) {
        if let Some(sender) = &self.sender {
            let _ = sender.try_send(event);
        }
    }

    pub(crate) fn started(&self, ticket: &RelayGrantTicket, now: tokio::time::Instant) {
        let receipt_ms = ticket.receipt().receipt_to_dial_monotonic_ms(now);
        self.send(RelayDiagnostic::DialStarted(
            fed_core::time::now_ms(),
            receipt_ms,
        ));
    }

    fn observe(&self, stage: RelayPipeStage) {
        let stage = match stage {
            RelayPipeStage::PipeOpen => RelayAttemptStage::PipeOpen,
            RelayPipeStage::Ready => RelayAttemptStage::RelayReady,
        };
        self.send(RelayDiagnostic::Stage(stage, fed_core::time::now_ms()));
    }

    pub(crate) fn finish(&mut self, outcome: Option<RelayAttemptOutcome>) {
        self.send(RelayDiagnostic::Finish(outcome));
        self.sender = None;
    }

    pub(crate) async fn join(mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.await;
        }
    }
}

impl Drop for RelayDiagnostics {
    fn drop(&mut self) {
        if self.sender.is_none() {
            return;
        }
        self.finish(Some(RelayAttemptOutcome::Failure {
            class: "cancelled".into(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: None,
        }));
    }
}

#[allow(clippy::large_enum_variant)]
enum RelayTrial<T> {
    Plain(ResponderHandshake),
    Other(T),
}

async fn relay_responder_trial<T>(
    msg1: &[u8; 96],
    identity: Arc<dyn IdentityProvider>,
    peer: PublicKey,
    other: impl Future<Output = Option<T>>,
) -> Result<RelayTrial<T>, RelayDialError> {
    // Only a peer's failed authentication may try another prologue. An
    // unknown pin or a local provider failure cannot enter a pairing.
    match plain_ik_trial(msg1, identity, &[peer]).map_err(map_noise_error)? {
        PlainIkTrial::Pinned(handshake) => Ok(RelayTrial::Plain(handshake)),
        PlainIkTrial::Failed => other
            .await
            .map(RelayTrial::Other)
            .ok_or_else(refused_first_message),
        PlainIkTrial::Unknown(_) => Err(refused_first_message()),
    }
}

fn refused_first_message() -> RelayDialError {
    RelayDialError::Noise("first message refused".into())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn relay_responder_provider_error_skips_remote_pairing_trial() {
        use fed_core::{identity::SharedSecret, transport::read_handshake_record};

        struct FailingDh(PublicKey);
        impl IdentityProvider for FailingDh {
            fn public_key(&self) -> PublicKey {
                self.0
            }

            fn dh(&self, _: PublicKey) -> Result<SharedSecret, ProviderError> {
                Err(ProviderError::DhFailed)
            }
        }

        let local = Arc::new(DeviceKeypair::generate().unwrap());
        let peer = Arc::new(DeviceKeypair::generate().unwrap());
        let (mut a, mut b) = tokio::io::duplex(256);
        let (_, msg1) = tokio::join!(initiate(&mut a, peer.clone(), local.public()), async move {
            read_handshake_record::<96>(&mut b).await.unwrap()
        },);

        let fallback_called = std::cell::Cell::new(false);
        let fallback = || async {
            fallback_called.set(true);
            Some(())
        };
        let result = relay_responder_trial(
            &msg1,
            Arc::new(FailingDh(local.public())),
            peer.public(),
            fallback(),
        )
        .await;
        assert!(matches!(
            result,
            Err(RelayDialError::NoiseProvider(ProviderError::DhFailed))
        ));
        assert!(!fallback_called.get());

        let mut invalid = msg1;
        invalid[95] ^= 1;
        let result = relay_responder_trial(&invalid, local, peer.public(), fallback()).await;
        assert!(matches!(result, Ok(RelayTrial::Other(()))));
        assert!(fallback_called.get());
    }

    #[test]
    fn relay_ticket_debug_redacts_pipe_token() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("wss://relay.example/v1/pipe/{PIPE_ID}"),
        );
        edit_relay_ticket_for_test(&mut ticket, |_, _, grant| {
            grant.pipe_token = "recognizable-dummy-bearer-secret".into();
        });
        for diagnostic in [format!("{:?}", ticket.grant()), format!("{ticket:?}")] {
            assert!(
                !diagnostic.contains(&ticket.grant().pipe_token),
                "relay Debug must redact pipe_token"
            );
            assert!(
                diagnostic.contains(PIPE_ID),
                "relay Debug must retain pipe id"
            );
        }
    }
    use super::*;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        profile::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT},
        rdv::{parse_client_message, DecimalString},
        session::{exchange_hello, HelloParams, SUPPORTED_FEATURES},
    };
    use tokio::{
        net::TcpListener,
        time::{sleep, timeout},
    };
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    const PIPE_ID: &str = "01JTESTREAYZPJPE0000000000";
    const CLIENT_INCARNATION: &str = "1777d7c4-4245-476a-b5b0-658f375c8df6";
    const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    fn attempt_store() -> (std::path::PathBuf, Arc<FedStore>) {
        let dir = std::env::temp_dir().join(format!("relay-stamps-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = FedStore::open(&StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        (dir, Arc::new(store))
    }

    fn track_ticket(store: &FedStore, ticket: &mut RelayGrantTicket) {
        let row_id = store
            .rdv_begin_relay_attempt(
                &ticket.grant().pipe_id,
                ticket.grant().issued_at_ms.as_str(),
                ticket.receipt().local_received_at_ms,
            )
            .unwrap();
        ticket.set_relay_attempt_row_id(row_id);
        store
            .rdv_mark_relay_attempt_dial_started(row_id, ticket.receipt().local_received_at_ms, 0)
            .unwrap();
    }

    // In-crate INTEGRATION proof of the relay dial sequence (grant → WS →
    // relay_challenge → dual-PoP relay_hello → relay_ready → Noise → hello) and
    // the typed refusal/timeout paths. This is NOT the live-workerd floor: the
    // local server is a spec-derived stand-in, so it can only prove the client
    // drives the sequence correctly, not that real workerd accepts it. The
    // Rust↔TS relay-PoP contract is closed transitively (RelayPopContext is
    // KAT-pinned to exact bytes in fed-core
    // dual_pop_known_answer_vectors_match_expected_bytes, and the workerd
    // RelayDO is asserted to accept/reject exactly those constructions in the
    // TS suite; canonical JSON is golden both ways). What this test cannot
    // show is the Rust dialer completing this sequence against a deployed
    // relay over a real network.
    //
    // The stand-in server's framing is SPEC-DERIVED: it emits RelayChallenge and
    // relay_ready and parses relay_hello through fed-core's own
    // ServerMessage/ClientMessage canonical_json, so it cannot silently drift
    // from rdv-wire §7.2. Any §7.2 upgrade/challenge/ready/hello framing change
    // MUST be reflected through those types (and will break this test if it is
    // not) — keep it that way.
    #[test]
    fn case_equivalent_relay_origin_is_accepted() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("wss://example.com:443/v1/pipe/{PIPE_ID}"),
        );
        edit_relay_ticket_for_test(&mut ticket, |base, insecure, _| {
            *base = "WSS://EXAMPLE.COM".to_string();
            *insecure = false;
        });

        assert_eq!(
            relay_pipe_url(&ticket).unwrap(),
            format!("wss://EXAMPLE.COM/v1/pipe/{PIPE_ID}")
        );
    }

    #[test]
    fn equivalent_ipv6_relay_hosts_are_compared_as_ip_literals() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("wss://[::1]:443/v1/pipe/{PIPE_ID}"));
        edit_relay_ticket_for_test(&mut ticket, |base, insecure, _| {
            *base = "wss://[0:0:0:0:0:0:0:1]".to_string();
            *insecure = false;
        });

        assert_eq!(
            relay_pipe_url(&ticket).unwrap(),
            format!("wss://[0:0:0:0:0:0:0:1]/v1/pipe/{PIPE_ID}")
        );
    }

    #[tokio::test]
    async fn mismatched_relay_origin_is_rejected_before_connect() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        edit_relay_ticket_for_test(&mut ticket, |base, _, _| {
            *base = "ws://127.0.0.1:1".to_string();
        });

        let error = match connect_relay_carrier(&client, &ticket, None).await {
            Ok(_) => panic!("mismatched relay origin unexpectedly connected"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            RelayDialError::BadGrant(message)
                if message == "relay_url origin does not match the pinned relay origin"
        ));
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "a mismatched grant origin must be rejected before any connection reaches it"
        );
    }

    #[tokio::test]
    async fn relay_grant_connects_redeems_pop_and_carries_noise() {
        relay_roundtrip(false, None, false).await;
    }

    #[tokio::test]
    async fn successful_relay_dial_records_pipe_open_and_ready() {
        let (dir, store) = attempt_store();
        relay_roundtrip(false, Some(&store), false).await;
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        let open = row
            .local_pipe_open_at_ms
            .expect("successful relay dial must record pipe-open timestamp");
        let ready = row
            .local_relay_ready_at_ms
            .expect("successful relay dial must record relay-ready timestamp");
        assert!(open >= row.local_dial_started_at_ms.unwrap());
        assert!(open <= ready, "pipe must open no later than relay-ready");
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn relay_setup_stamp_write_failures_do_not_fail_dial() {
        let (dir, store) = attempt_store();
        relay_roundtrip(false, Some(&store), true).await;
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert_eq!(row.local_pipe_open_at_ms, None);
        assert_eq!(row.local_relay_ready_at_ms, None);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Long enough for every setup stage before the one a test is about to
    /// finish on a loaded runner.
    const SETUP_STAGE_TEST_DEADLINE: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn relay_setup_tolerates_ping_and_pong_before_challenge_and_ready() {
        relay_roundtrip(true, None, false).await;
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let ticket = ticket_for(
            &client,
            &peer,
            format!("ws://{}/v1/pipe/{PIPE_ID}", listener.local_addr().unwrap()),
        );
        let (done_tx, done_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            ws.send(Message::Ping(vec![1].into())).await.unwrap();
            ws.send(Message::Pong(vec![2].into())).await.unwrap();
            let _ = done_rx.await;
        });
        // The connect stage shares this deadline, so it must leave a loaded
        // runner time to finish the loopback WebSocket handshake. The server
        // holds the socket open until the client gives up, so a longer
        // deadline still ends at the challenge stage.
        let result =
            connect_relay_carrier_with_ready_timeout(&client, &ticket, SETUP_STAGE_TEST_DEADLINE)
                .await;
        assert!(
            matches!(result, Err(RelayDialError::Protocol(ref message)) if message == "relay challenge timeout"),
            "control-only setup must respect its absolute deadline"
        );
        let _ = done_tx.send(());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_pipe_token_is_rejected_before_any_network_connect() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut ticket = ticket_for(
            &client,
            &peer,
            format!("ws://{}/v1/pipe/{PIPE_ID}", listener.local_addr().unwrap()),
        );
        edit_relay_ticket_for_test(&mut ticket, |_, _, grant| grant.pipe_token = "%%%".into());
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_accepted = accepted.clone();
        let server = tokio::spawn(async move {
            if let Ok(Ok((stream, _))) =
                timeout(Duration::from_millis(500), listener.accept()).await
            {
                server_accepted.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut ws = accept_async(stream).await.unwrap();
                let challenge = RelayChallenge {
                    challenge_id: "01JCHALLENGE000000000000000".into(),
                    nonce: "55".repeat(32),
                    server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                    expires_at_ms: DecimalString::from(4102444800000_u64),
                };
                ws.send(Message::Text(
                    canonical_json(&ServerMessage::RelayChallenge(challenge))
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
            }
        });
        let result = connect_relay_carrier(&client, &ticket, None).await;
        assert!(
            matches!(result, Err(RelayDialError::BadGrant(ref message)) if message.contains("base64url"))
        );
        server.await.unwrap();
        assert!(
            !accepted.load(std::sync::atomic::Ordering::SeqCst),
            "malformed token must be rejected before any network connection"
        );
    }

    async fn relay_roundtrip(
        with_controls: bool,
        store: Option<&Arc<FedStore>>,
        fail_stage_writes: bool,
    ) {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        if let Some(store) = store {
            track_ticket(store, &mut ticket);
            if fail_stage_writes {
                store
                    .fault_hooks()
                    .arm_times(crate::store::FaultPoint::RdvRelayAttemptWrite, 2);
            }
        }
        let server_ticket = ticket.clone();
        let peer_pub = peer.public();
        let client_pub = client.public();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            if with_controls {
                ws.send(Message::Ping(vec![1].into())).await.unwrap();
                ws.send(Message::Pong(vec![2].into())).await.unwrap();
            }
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".to_string(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge.clone()))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = loop {
                let message = ws.next().await.unwrap().unwrap();
                if matches!(message, Message::Pong(_)) {
                    continue;
                }
                break message;
            };
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello text, got {other:?}"),
            };
            match parse_client_message(&bytes).unwrap() {
                ClientMessage::RelayHello(hello) => {
                    assert_eq!(hello.challenge_id, challenge.challenge_id);
                    assert_eq!(hello.ed25519_sig_hex.len(), 128);
                    assert_eq!(hello.x25519_proof_hex.len(), 64);
                }
                other => panic!("expected relay_hello, got {other:?}"),
            }
            assert!(
                timeout(Duration::from_millis(100), ws.next())
                    .await
                    .is_err(),
                "dialer sent Noise before relay_ready"
            );
            if with_controls {
                ws.send(Message::Ping(vec![3].into())).await.unwrap();
                ws.send(Message::Pong(vec![4].into())).await.unwrap();
            }
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayReady(RelayReady {
                    server_seq: Some(DecimalString::from(2)),
                }))
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
            let mut carrier = WsCarrier::new(ws);
            let pinned = [client_pub];
            let mut noise = respond(&mut carrier, Arc::new(peer.clone()), &pinned)
                .await
                .unwrap();
            let ours = hello_params("peer");
            let negotiated = exchange_hello(&mut carrier, &mut noise, &ours)
                .await
                .unwrap();
            assert_eq!(negotiated.peer_incarnation, CLIENT_INCARNATION);
            assert!(negotiated.quantum_safe, "accepted over a relay pipe");
            (server_ticket, carrier, noise)
        });

        let (mut carrier, mut noise) = connect_relay_noise_with_store(
            &client,
            peer_pub,
            &ticket,
            RelayNoiseRole::Initiator,
            store,
        )
        .await
        .unwrap();
        let ours = hello_params("client");
        let negotiated = exchange_hello(&mut carrier, &mut noise, &ours)
            .await
            .unwrap();
        assert_eq!(negotiated.peer_incarnation, PEER_INCARNATION);
        assert!(negotiated.quantum_safe, "dialed over a relay pipe");

        let (server_ticket, _, _) = timeout(Duration::from_secs(30), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(server_ticket.grant().pipe_id, PIPE_ID);
    }

    #[tokio::test]
    async fn relay_ready_wait_uses_the_absolute_grant_deadline() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let expires_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 1_200;
        edit_relay_ticket_for_test(&mut ticket, |_, _, grant| {
            grant.issued_at_ms = DecimalString::new((expires_at_ms - 1_200).to_string()).unwrap();
            grant.expires_at_ms = DecimalString::new(expires_at_ms.to_string()).unwrap();
        });

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            sleep(Duration::from_millis(900)).await;
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000005".to_string(),
                nonce: "99".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello, got {other:?}"),
            };
            assert!(matches!(
                parse_client_message(&bytes).unwrap(),
                ClientMessage::RelayHello(_)
            ));
            let _ = ws.next().await;
        });

        let started = Instant::now();
        let error = match connect_relay_carrier(&client, &ticket, None).await {
            Ok(_) => panic!("relay dial unexpectedly succeeded without relay_ready"),
            Err(error) => error,
        };
        let elapsed = started.elapsed();
        assert_eq!(error, RelayDialError::ReadyTimeout);
        assert!(
            elapsed >= Duration::from_millis(800),
            "relay deadline fired before the delayed challenge: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_700),
            "relay_ready used a stale relative timeout: {elapsed:?}"
        );
        timeout(Duration::from_secs(30), server)
            .await
            .expect("relay server did not observe the timed-out client")
            .unwrap();
    }

    #[tokio::test]
    async fn relay_ready_after_pop_timeout_still_uses_remaining_grant_ttl() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let expires_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + 7_000;
        edit_relay_ticket_for_test(&mut ticket, |_, _, grant| {
            grant.issued_at_ms = DecimalString::new((expires_at_ms - 7_000).to_string()).unwrap();
            grant.expires_at_ms = DecimalString::new(expires_at_ms.to_string()).unwrap();
        });

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000004".to_string(),
                nonce: "88".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            let bytes = match hello {
                Message::Text(text) => text.to_string().into_bytes(),
                other => panic!("expected relay_hello, got {other:?}"),
            };
            assert!(matches!(
                parse_client_message(&bytes).unwrap(),
                ClientMessage::RelayHello(_)
            ));
            sleep(Duration::from_millis(5_200)).await;
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayReady(RelayReady {
                    server_seq: Some(DecimalString::from(2)),
                }))
                .unwrap()
                .into(),
            ))
            .await
            .unwrap();
        });

        let carrier = connect_relay_carrier(&client, &ticket, None)
            .await
            .expect("relay_ready within the remaining grant TTL must be accepted");
        drop(carrier);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn missing_relay_ready_times_out_with_typed_error() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        // The server must keep the socket open until the client has given up.
        // A fixed server-side sleep races the client's ready timeout on a
        // loaded machine: if the client's timer fires late, the server has
        // already hung up and the dial fails as a closed relay, not the
        // ReadyTimeout this test is about.
        let (client_done_tx, client_done_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000001".to_string(),
                nonce: "66".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let _ = client_done_rx.await;
            drop(ws);
        });

        // As above: a 20 ms deadline let the WebSocket connect itself time
        // out on a loaded CI runner, which is a different error.
        let error = match connect_relay_carrier_with_ready_timeout(
            &client,
            &ticket,
            SETUP_STAGE_TEST_DEADLINE,
        )
        .await
        {
            Ok(_) => panic!("relay dial unexpectedly succeeded"),
            Err(error) => error,
        };
        let _ = client_done_tx.send(());
        assert_eq!(error, RelayDialError::ReadyTimeout);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn relay_close_while_waiting_for_ready_is_typed() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        let (dir, store) = attempt_store();
        track_ticket(&store, &mut ticket);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000002".to_string(),
                nonce: "77".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            };
            ws.send(Message::Text(
                canonical_json(&ServerMessage::RelayChallenge(challenge))
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
            let _hello = ws.next().await.unwrap().unwrap();
            ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(
                    4003,
                ),
                reason: "auth_failed".into(),
            }))
            .await
            .unwrap();
        });

        let error = match connect_relay_noise_with_store(
            &client,
            peer.public(),
            &ticket,
            RelayNoiseRole::Initiator,
            Some(&store),
        )
        .await
        {
            Ok(_) => panic!("relay dial unexpectedly succeeded"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            RelayDialError::RelayClosed {
                code: Some(4003),
                reason: Some("auth_failed".to_string()),
                stage: "ready"
            }
        );
        server.await.unwrap();
        let row = store.rdv_relay_attempts().unwrap().pop().unwrap();
        assert!(row.local_pipe_open_at_ms.is_some());
        assert_eq!(
            row.local_relay_ready_at_ms, None,
            "dial closed before relay-ready must leave its timestamp NULL"
        );
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn relay_close_before_challenge_is_typed() {
        let client = DeviceKeypair::generate().unwrap();
        let peer = DeviceKeypair::generate().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ticket = ticket_for(&client, &peer, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(
                    4003,
                ),
                reason: "auth_failed".into(),
            }))
            .await
            .unwrap();
        });

        let error =
            match connect_relay_noise(&client, peer.public(), &ticket, RelayNoiseRole::Initiator)
                .await
            {
                Ok(_) => panic!("relay dial unexpectedly succeeded"),
                Err(error) => error,
            };
        assert_eq!(
            error,
            RelayDialError::RelayClosed {
                code: Some(4003),
                reason: Some("auth_failed".to_string()),
                stage: "challenge"
            }
        );
        server.await.unwrap();
    }

    fn ticket_for(
        _client: &DeviceKeypair,
        peer: &DeviceKeypair,
        relay_url: String,
    ) -> RelayGrantTicket {
        let token = URL_SAFE_NO_PAD.encode(b"pipe-token");
        let relay_base_url = relay_url
            .split("/v1/pipe/")
            .next()
            .expect("test relay URL has a base origin")
            .to_string();
        relay_ticket_for_test(
            "acct-test".to_string(),
            relay_base_url,
            true,
            RelayGrant {
                of_seq: None,
                server_seq: DecimalString::new("1").unwrap(),
                pipe_id: PIPE_ID.to_string(),
                relay_url,
                pipe_token: token,
                side: PipeSide::A,
                peer: peer.public().to_hex(),
                issued_at_ms: DecimalString::new("1700000000000").unwrap(),
                expires_at_ms: DecimalString::new("4102444800000").unwrap(),
            },
        )
    }

    fn hello_params(name: &str) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            keepalive_interval_ms: 1_000,
            incarnation: match name {
                "client" => CLIENT_INCARNATION,
                "peer" => PEER_INCARNATION,
                _ => "d048fd71-7a35-4569-9b42-7743da6fe1c5",
            }
            .to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: SUPPORTED_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
            connection_attempt_id: None,
            quantum_safe_link: true,
            app_version: None,
        }
    }

    #[tokio::test]
    async fn remote_pair_receipt_does_not_steal_an_ordinary_relay_reconnect() {
        let (dir, store) = attempt_store();
        let mut keys = [
            DeviceKeypair::generate().unwrap(),
            DeviceKeypair::generate().unwrap(),
        ];
        keys.sort_by_key(DeviceKeypair::public);
        let [device, target] = keys;
        let device_key = device.public();
        let target_key = target.public();
        store
            .migrate_profile_verified(&[(device_key, true)])
            .unwrap();
        let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
        db.execute(
            "INSERT INTO remote_pair_receipts VALUES(?1, zeroblob(16), 1, zeroblob(32), NULL, ?2)",
            rusqlite::params![
                device_key.to_hex(),
                i64::try_from(fed_core::time::now_ms() + 60_000).unwrap()
            ],
        )
        .unwrap();
        let hub = crate::remote_pair_runtime::RemotePairHub::new(Arc::clone(&store));
        let target = Arc::new(target);
        hub.configure(crate::cpair_runtime::CpairConfig {
            keypair: Arc::clone(&target),
            relay_control: None,
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ticket = ticket_for(&target, &device, format!("ws://{addr}/v1/pipe/{PIPE_ID}"));
        edit_relay_ticket_for_test(&mut ticket, |_, _, grant| grant.side = PipeSide::B);
        assert!(
            hub.redeem(&ticket, device_key).await,
            "the stored receipt also admits a status trial"
        );
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = ServerMessage::RelayChallenge(RelayChallenge {
                challenge_id: "01JCHALLENGE000000000000000".into(),
                nonce: "55".repeat(32),
                server_eph_x25519_pubkey: DeviceKeypair::generate().unwrap().public().to_hex(),
                expires_at_ms: DecimalString::from(4_102_444_800_000),
            });
            ws.send(Message::Text(canonical_json(&challenge).unwrap().into()))
                .await
                .unwrap();
            let hello = ws.next().await.unwrap().unwrap();
            assert!(matches!(
                parse_client_message(hello.to_text().unwrap().as_bytes()),
                Ok(ClientMessage::RelayHello(_))
            ));
            let ready = ServerMessage::RelayReady(RelayReady {
                server_seq: Some(DecimalString::from(2)),
            });
            ws.send(Message::Text(canonical_json(&ready).unwrap().into()))
                .await
                .unwrap();
            let mut carrier = WsCarrier::new(ws);
            let mut noise = initiate(&mut carrier, Arc::new(device.clone()), target_key)
                .await
                .unwrap();
            let hello = exchange_hello(&mut carrier, &mut noise, &hello_params("peer"))
                .await
                .unwrap();
            assert_eq!(hello.peer_incarnation, CLIENT_INCARNATION);
        });
        timeout(Duration::from_secs(30), async {
            let mut diagnostics =
                RelayDiagnostics::new(Some(&store), &ticket, CancellationToken::new());
            let (mut carrier, mut noise) = connect_relay_granted(
                &target,
                device_key,
                &ticket,
                RelayNoiseRole::Responder,
                &diagnostics,
                Some(&hub),
            )
            .await
            .unwrap()
            .expect("ordinary Noise carrier");
            diagnostics.finish(None);
            let hello = exchange_hello(&mut carrier, &mut noise, &hello_params("client"))
                .await
                .unwrap();
            assert_eq!(hello.peer_incarnation, PEER_INCARNATION);
            server.await.unwrap();
        })
        .await
        .unwrap();
        drop((db, hub, store));
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Setup-stage stamps are written beside the dial, not in its way. Kept in
    // its own file.
    mod stage_stamps {
        include!("rdv_relay_stage_stamp_tests.rs");
    }
}

#[cfg(test)]
#[path = "rdv_relay_w1_09_tests.rs"]
mod w1_09_tests;

// Close reasons and unexpected messages from the relay are reduced to fixed
// names before they reach logs or the store.
#[cfg(test)]
#[path = "rdv_relay_hygiene_tests.rs"]
mod hygiene_tests;
