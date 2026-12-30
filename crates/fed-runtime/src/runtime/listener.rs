use super::*;
use crate::store::HubHelloAttempts;

type ListenerSession<S> = (
    PrefixedStream<S>,
    crate::qr_pairing::Accepted,
    Option<HubHelloAttempts>,
);

pub(super) struct ListenerHandoff {
    shutdown: CancellationToken,
    stopped: StdMutex<bool>,
}

impl ListenerHandoff {
    fn new(shutdown: CancellationToken) -> Self {
        Self {
            shutdown,
            stopped: StdMutex::new(false),
        }
    }

    pub(super) fn if_open<T>(&self, handoff: impl FnOnce() -> T) -> Option<T> {
        let stopped = self.stopped.lock().ok()?;
        // A handoff that passes the final check just before the shared token
        // is cancelled is treated like one completed before shutdown. The
        // downstream session teardown already handles those connections.
        if *stopped || self.shutdown.is_cancelled() {
            return None;
        }
        Some(handoff())
    }

    fn close(&self) {
        *self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }
}

pub(crate) async fn inspect_listener_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    keypair: &Arc<DeviceKeypair>,
    pins: &[PublicKey],
    probe_watch: &ProbeWatch,
    source_slot: &SourceSlot,
    pairing: Option<ListenerPairing<'_>>,
) -> Result<Option<ListenerSession<S>>, ListenerHandshakeError> {
    // A connection that has not delivered its first record within
    // `LISTENER_PREFACE_TIMEOUT` is closed, releasing its half-open slots long
    // before the 10 s handshake timeout would.
    let mut preface = [0u8; PROBE_PREFACE_BYTES];
    tokio::time::timeout(LISTENER_PREFACE_TIMEOUT, stream.read_exact(&mut preface))
        .await
        .map_err(|_| ListenerHandshakeError::Preface(std::io::ErrorKind::TimedOut.into()))?
        .map_err(ListenerHandshakeError::Preface)?;
    // A matching single-use nonce proves this is our requested probe, not a
    // Noise attempt. Accept-time caps still bound the socket and preface read.
    if probe_watch.match_preface(&preface) {
        return Ok(None);
    }
    // A nonmatching first record has arrived: charge it to the source's
    // fed-wire §3.4 msg1 rate here,
    // not at accept, so a connection that sends nothing costs nothing, and
    // before any Noise work is spent on an over-rate source.
    if !source_slot.charge_msg1(tokio::time::Instant::now()) {
        return Err(ListenerHandshakeError::RateLimited);
    }
    let mut stream = PrefixedStream::new(preface, stream);
    let mut hub_attempts = None;
    let session = if let Some(ListenerPairing {
        store,
        limits,
        source,
        cpair,
        remote_pairing,
        router,
    }) = pairing
    {
        // The peer is still unknown. Sample the computer pairings only after
        // the probe/rate checks, but before processing the first Noise record.
        let snapshot_store = Arc::clone(&store);
        hub_attempts = Some(
            run_blocking("hub roles before accepted Noise", move || {
                snapshot_store.hub_hello_attempts()
            })
            .await
            .map_err(|error| ListenerHandshakeError::HubSnapshot(error.to_string()))?
            .map_err(|error| ListenerHandshakeError::HubSnapshot(error.to_string()))?,
        );
        let unpaired = router.inner.store.unpaired_device_candidates();
        match crate::qr_pairing::accept_direct(
            &mut stream,
            keypair,
            pins,
            store.clone(),
            source,
            limits,
            cpair,
            remote_pairing,
            Some(&unpaired),
        )
        .await
        {
            Ok(crate::qr_pairing::DirectAccepted::Session(session)) => session,
            Ok(crate::qr_pairing::DirectAccepted::Unpaired(handshake)) => {
                match say_unpaired(&mut stream, *handshake, router).await {
                    // Paired again since the list was read, so this is an
                    // ordinary connection.
                    Some(handshake) if pins.contains(&handshake.initiator_static) => {
                        let noise = handshake
                            .finish()
                            .map_err(ListenerHandshakeError::Transport)?
                            .send_message2(&mut stream)
                            .await
                            .map_err(ListenerHandshakeError::Transport)?;
                        crate::qr_pairing::Accepted {
                            noise,
                            pending: None,
                            cpair: None,
                            remote_pairing: None,
                        }
                    }
                    _ => return Err(ListenerHandshakeError::Unpaired),
                }
            }
            Err(crate::qr_pairing::AcceptError::Refused { counter }) => {
                // Closing the socket precedes even scheduling the durable
                // counter, so a slow write cannot reveal an open window.
                drop(stream);
                crate::qr_pairing::record_failed_trial(store, counter);
                return Err(ListenerHandshakeError::Pairing(
                    "first message refused".into(),
                ));
            }
            Err(crate::qr_pairing::AcceptError::Unknown(key)) => {
                return Err(ListenerHandshakeError::Transport(
                    fed_core::transport::TransportError::UnknownInitiator { key },
                ))
            }
            Err(crate::qr_pairing::AcceptError::Other(error)) => {
                return Err(ListenerHandshakeError::Pairing(error))
            }
        }
    } else {
        let noise = respond(&mut stream, keypair.clone(), pins)
            .await
            .map_err(ListenerHandshakeError::Transport)?;
        crate::qr_pairing::Accepted {
            noise,
            pending: None,
            cpair: None,
            remote_pairing: None,
        }
    };
    Ok(Some((stream, session, hub_attempts)))
}

/// Tell a remembered device that its pairing ended. Gives the handshake back,
/// with nothing written, if the store says that the device must not hear that.
async fn say_unpaired<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    handshake: fed_core::pairing::ResponderHandshake,
    router: &AcceptRouter,
) -> Option<fed_core::pairing::ResponderHandshake> {
    let peer = handshake.initiator_static;
    let store = router.inner.store.clone();
    let eligible = crate::blocking::run_blocking("unpaired device goodbye", move || {
        store.may_send_unpaired_goodbye(peer, unix_now_ms())
    })
    .await;
    if !matches!(eligible, Ok(Ok(true))) || router.transiently_tombstoned(peer) {
        return Some(handshake);
    }
    let mut noise = handshake.finish().ok()?.send_message2(stream).await.ok()?;
    if send_bye_bounded(stream, &mut noise, RECIPIENT_TOMBSTONED_BYE, "")
        .await
        .is_ok()
        && router.should_log_unpaired_goodbye(peer)
    {
        tracing::info!(target: "runtime", peer_id = %peer.fingerprint(),
            "told a disconnected device that its pairing ended");
    }
    None
}

impl AcceptRouter {
    fn should_log_unpaired_goodbye(&self, peer: PublicKey) -> bool {
        const INTERVAL: Duration = Duration::from_secs(60 * 60);
        const MAX_KEYS: usize = 256;
        let now = tokio::time::Instant::now();
        let mut logged = crate::lock_poison::lock(&self.inner.unpaired_goodbye_logs);
        logged.retain(|_, at| now.duration_since(*at) < INTERVAL);
        // A full log cache suppresses new lines rather than letting an
        // evicted key log twice within the hour.
        if logged.contains_key(&peer) || logged.len() >= MAX_KEYS {
            return false;
        }
        logged.insert(peer, now);
        true
    }
}

/// What the listener needs for the pairing trials that follow a failed
/// ordinary handshake: QR pairing (fed-wire §3.6) and computer pairing
/// (§3.8).
pub(crate) struct ListenerPairing<'a> {
    pub(crate) router: &'a AcceptRouter,
    pub(crate) store: Arc<FedStore>,
    pub(crate) limits: &'a crate::qr_pairing::TrialLimits,
    pub(crate) source: SocketAddr,
    /// The computer pairing hub and the instant the connection was accepted.
    pub(crate) cpair: Option<(&'a crate::cpair_runtime::CpairHub, tokio::time::Instant)>,
    pub(crate) remote_pairing: Option<(
        &'a Arc<crate::remote_pair_runtime::RemotePairHub>,
        tokio::time::Instant,
    )>,
}

pub(super) async fn accept_with_backoff<T, F, Fut>(
    mut accept: F,
    shutdown: &CancellationToken,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let mut delay = Duration::from_millis(100);
    let mut last_log = None;
    loop {
        match tokio::select! { biased; () = shutdown.cancelled() => return None, result = accept() => result }
        {
            Ok(accepted) => return Some(accepted),
            Err(error) => {
                let now = tokio::time::Instant::now();
                if last_log
                    .is_none_or(|previous| now.duration_since(previous) >= Duration::from_secs(30))
                {
                    tracing::warn!(target: "runtime", %error,
                        "listener accept failed; retrying with backoff");
                    last_log = Some(now);
                }
                tokio::select! {
                    () = tokio::time::sleep(delay) => {},
                    () = shutdown.cancelled() => return None,
                }
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }
    }
}

pub(super) fn by_handshake_deadline<F: std::future::Future>(
    accepted_at: tokio::time::Instant,
    handshake: F,
) -> tokio::time::Timeout<F> {
    tokio::time::timeout_at(accepted_at + HANDSHAKE_TIMEOUT, handshake)
}

/// The WAN listener: accept → probe attribution → handshake → route to a
/// pinned peer, or say goodbye to a remembered ordinary device.
///
/// Handshake failures and attributed probes close without sending a wire
/// response, as required by the transport protocol. Each accept runs in its own
/// task so a slow-loris preface or handshake cannot block the accept loop. A
/// connection that has not sent its first record within
/// `LISTENER_PREFACE_TIMEOUT` is closed; the whole handshake is bounded by
/// `HANDSHAKE_TIMEOUT`, and both by the global half-open cap. Before the global cap, each source is held to its own
/// half-open cap so a few sources cannot occupy every slot, and each first
/// record is charged to the fed-wire §3.4 msg1 rate.
pub async fn run_listener(
    listener: TcpListener,
    keypair: Arc<DeviceKeypair>,
    pinned: Vec<PublicKey>,
    router: Arc<AcceptRouter>,
    probe_watch: ProbeWatch,
    shutdown: CancellationToken,
    health: Arc<HealthState>,
) {
    // Relay pipes count their failed trials here, too, so nobody gets a second
    // budget by changing the carrier.
    let pairing_limits = Arc::clone(&router.remote_pairing().qr_trials);
    run_listener_with_pairing_limits(
        listener,
        keypair,
        pinned,
        router,
        probe_watch,
        shutdown,
        pairing_limits,
        health,
    )
    .await;
}

/// Listen with the managed router's live pins, including the peers installed
/// at startup. Keeping a second startup list would outlive their withdrawal.
pub async fn run_managed_listener(
    listener: TcpListener,
    keypair: Arc<DeviceKeypair>,
    router: Arc<AcceptRouter>,
    probe_watch: ProbeWatch,
    shutdown: CancellationToken,
    health: Arc<HealthState>,
) {
    let store = router.inner.store.clone();
    if !matches!(
        crate::blocking::run_blocking("load unpaired device list", move || store
            .refresh_unpaired_devices(unix_now_ms()))
        .await,
        Ok(Ok(()))
    ) {
        tracing::warn!(target: "runtime", "could not load the unpaired device list; maintenance will retry");
    }
    run_listener(
        listener,
        keypair,
        Vec::new(),
        router,
        probe_watch,
        shutdown,
        health,
    )
    .await;
}

#[allow(clippy::too_many_arguments)] // The accept loop's socket, keys, router, watches and limits stay explicit parameters.
pub(super) async fn run_listener_with_pairing_limits(
    listener: TcpListener,
    keypair: Arc<DeviceKeypair>,
    pinned: Vec<PublicKey>,
    router: Arc<AcceptRouter>,
    probe_watch: ProbeWatch,
    shutdown: CancellationToken,
    pairing_limits: Arc<crate::qr_pairing::TrialLimits>,
    health: Arc<HealthState>,
) {
    let half_open = Arc::new(tokio::sync::Semaphore::new(LISTENER_HALF_OPEN_CAP));
    let source_limits = SourceLimits::new(
        LISTENER_SOURCE_HALF_OPEN_CAP,
        MSG1_RATE_PER_MINUTE,
        MSG1_RATE_BURST,
        MSG1_SOURCE_TABLE_CAP,
    );
    // Lifetime refused-handshake totals for the health snapshot. The
    // listener keeps counting under its own lock; health only reads.
    health.set_inbound_source_limits(source_limits.clone());
    let handoff = Arc::new(ListenerHandoff::new(shutdown.clone()));
    let mut handshakes = tokio::task::JoinSet::new();
    loop {
        while handshakes.try_join_next().is_some() {}
        let Some((stream, addr)) = accept_with_backoff(|| listener.accept(), &shutdown).await
        else {
            break;
        };
        let accepted_at = tokio::time::Instant::now();
        // Over the source's or the process-wide half-open cap: the stream is
        // dropped unread and unanswered (fed-wire §3.4).
        let Some((stream, source_slot, permit)) =
            admit_inbound(stream, addr.ip(), &source_limits, &half_open, accepted_at)
        else {
            continue;
        };
        // Interactive data plane: never trade latency for coalescing.
        let _ = stream.set_nodelay(true);
        let keypair = Arc::clone(&keypair);
        let static_pins = pinned.clone();
        let router = Arc::clone(&router);
        let probe_watch = probe_watch.clone();
        let pairing_limits = pairing_limits.clone();
        let handoff = Arc::clone(&handoff);
        handshakes.spawn(async move {
            // The process-wide permit and `source_slot` are both released when
            // this task ends: routed, failed, timed out or closed.
            let _permit = permit;
            let cpair = router.cpair();
            let remote_pairing = router.remote_pairing();
            let mut all_pins = static_pins;
            for key in router.pinned_keys() {
                if !all_pins.contains(&key) {
                    all_pins.push(key);
                }
            }
            let result = by_handshake_deadline(
                accepted_at,
                super::inspect_listener_stream(
                    stream,
                    &keypair,
                    &all_pins,
                    &probe_watch,
                    &source_slot,
                    Some(ListenerPairing {
                        router: &router,
                        store: router.inner.store.clone(),
                        limits: &pairing_limits,
                        source: addr,
                        cpair: Some((&cpair, accepted_at)),
                        remote_pairing: Some((&remote_pairing, accepted_at)),
                    }),
                ),
            )
            .await;
            // PIN-layer refusals and attributed probes intentionally send no wire
            // response, but may still be logged locally. Recognized authorization
            // failures are conspicuous; malformed traffic remains debug-only.
            match result {
                Ok(Ok(Some((stream, session, hub_attempts)))) => {
                    // Held for as long as the connection, so the router's port
                    // mapping isn't replaced under a device that uses it.
                    let outside = probe_watch.outside_sessions().enter(addr);
                    let _ = handoff.if_open(|| if let Some(accepted) = session.remote_pairing {
                        drop(_permit);
                        drop(source_slot);
                        let hub = Arc::clone(&remote_pairing);
                        remote_pairing.spawn_tracked(async move {
                            let _outside = outside;
                            hub.run_accepted(stream, session.noise, accepted).await;
                        });
                    } else if let Some(accepted) = session.cpair {
                        // Tracked by the hub, so shutdown drains it; the
                        // session itself watches its window's cancellation.
                        let hub = Arc::clone(&cpair);
                        cpair.spawn_tracked(async move {
                            let _outside = outside;
                            crate::cpair_runtime::run_accepted(hub, stream, session.noise, accepted)
                                .await;
                        });
                    } else if let Some(pending) = session.pending {
                        let store = router.inner.store.clone();
                        let publisher = Arc::clone(&router.inner.grant_publisher);
                        tokio::spawn(async move {
                            let _outside = outside;
                            crate::qr_pairing::quarantine(
                                stream,
                                session.noise,
                                pending,
                                store,
                                publisher,
                            )
                            .await;
                        });
                    } else if let Some(hub_attempts) = hub_attempts {
                        let attempt = hub_attempts.for_peer(session.noise.peer_static());
                        router.route_from_listener(stream.into_inner(), session.noise, attempt, outside, Arc::clone(&handoff));
                    });
                }
                Ok(Ok(None)) => {
                    tracing::debug!(target: "runtime", address = %addr,
                        "accepted attributed WAN reachability probe");
                }
                Ok(Err(ListenerHandshakeError::Transport(
                    fed_core::transport::TransportError::UnknownInitiator { key },
                ))) => {
                    tracing::warn!(target: "runtime", peer_id = %key.fingerprint(), address = %addr,
                        "refused inbound connection from unrostered device; if this device is yours, roster it: ck callosum pair");
                }
                Ok(Err(ListenerHandshakeError::Transport(error))) => {
                    tracing::debug!(target: "runtime", address = %addr, %error,
                        "inbound handshake failed");
                }
                Ok(Err(ListenerHandshakeError::Preface(error))) => {
                    tracing::debug!(target: "runtime", address = %addr, %error,
                        "inbound handshake failed");
                }
                Ok(Err(ListenerHandshakeError::Pairing(error))) => {
                    tracing::debug!(target: "runtime", address = %addr, %error,
                        "inbound handshake failed in the pairing listener");
                }
                Ok(Err(ListenerHandshakeError::HubSnapshot(error))) => {
                    tracing::warn!(target: "runtime", address = %addr, %error,
                        "could not capture the hub role before accepting a peer");
                }
                // Silent like the half-open caps: a line per refusal would let
                // a flooding source write to the log at its own rate.
                Ok(Err(ListenerHandshakeError::RateLimited | ListenerHandshakeError::Unpaired)) => {}
                Err(_) => {
                    tracing::debug!(target: "runtime", address = %addr,
                        "inbound handshake timed out");
                }
            }
        });
    }
    handoff.close();
    handshakes.shutdown().await;
}
