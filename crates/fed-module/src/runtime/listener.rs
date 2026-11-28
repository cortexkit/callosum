use super::*;

pub(crate) async fn inspect_listener_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    keypair: &Arc<DeviceKeypair>,
    pins: &[PublicKey],
    probe_watch: &ProbeWatch,
    source_slot: &SourceSlot,
    pairing: Option<ListenerPairing<'_>>,
) -> Result<Option<(PrefixedStream<S>, crate::qr_pairing::Accepted)>, ListenerHandshakeError> {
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
    let session = if let Some(ListenerPairing {
        store,
        limits,
        source,
        cpair,
        remote_pairing,
    }) = pairing
    {
        match crate::qr_pairing::accept_with_computer_pairing(
            &mut stream,
            keypair,
            pins,
            store.clone(),
            source,
            limits,
            cpair,
            remote_pairing,
        )
        .await
        {
            Ok(session) => session,
            Err(crate::qr_pairing::AcceptError::Refused { counter }) => {
                // Closing the socket precedes even scheduling the durable
                // counter, so a slow write cannot reveal an open window.
                drop(stream);
                if let Some((id, failed_trials)) = counter {
                    drop(crate::blocking::start_blocking(
                        "QR failed trial counter",
                        move || {
                            if let Err(error) = store.qr_failed_trial(id, failed_trials) {
                                tracing::debug!(target: "runtime", "QR refusal counter write failed: {error}");
                            }
                        },
                    ));
                }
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
    Ok(Some((stream, session)))
}

/// What the listener needs for the pairing trials that follow a failed
/// ordinary handshake: QR pairing (fed-wire §3.6) and computer pairing
/// (§3.8).
pub(crate) struct ListenerPairing<'a> {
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
        match tokio::select! { result = accept() => result, () = shutdown.cancelled() => return None }
        {
            Ok(accepted) => return Some(accepted),
            Err(error) => {
                let now = tokio::time::Instant::now();
                if last_log
                    .is_none_or(|previous| now.duration_since(previous) >= Duration::from_secs(30))
                {
                    tracing::warn!(target: "runtime", "listener accept failed; retrying with backoff: {error}");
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

/// The WAN listener: accept → probe attribution → handshake (pinned keys) → route to peer.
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
    run_listener_with_pairing_limits(
        listener,
        keypair,
        pinned,
        router,
        probe_watch,
        shutdown,
        Arc::new(crate::qr_pairing::TrialLimits::default()),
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
    loop {
        let Some((stream, addr)) = accept_with_backoff(|| listener.accept(), &shutdown).await
        else {
            return;
        };
        // Over the source's or the process-wide half-open cap: the stream is
        // dropped unread and unanswered (fed-wire §3.4).
        let Some((stream, source_slot, permit)) = admit_inbound(
            stream,
            addr.ip(),
            &source_limits,
            &half_open,
            tokio::time::Instant::now(),
        ) else {
            continue;
        };
        // Interactive data plane: never trade latency for coalescing.
        let _ = stream.set_nodelay(true);
        let keypair = Arc::clone(&keypair);
        let static_pins = pinned.clone();
        let router = Arc::clone(&router);
        let probe_watch = probe_watch.clone();
        let pairing_limits = pairing_limits.clone();
        let accepted_at = tokio::time::Instant::now();
        tokio::spawn(async move {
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
            let result = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                super::inspect_listener_stream(
                    stream,
                    &keypair,
                    &all_pins,
                    &probe_watch,
                    &source_slot,
                    Some(ListenerPairing {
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
                Ok(Ok(Some((stream, session)))) => {
                    if let Some(accepted) = session.remote_pairing {
                        drop(_permit);
                        drop(source_slot);
                        let hub = Arc::clone(&remote_pairing);
                        remote_pairing.spawn_tracked(async move {
                            hub.run_accepted(stream, session.noise, accepted).await;
                        });
                    } else if let Some(accepted) = session.cpair {
                        // Tracked by the hub, so shutdown drains it; the
                        // session itself watches its window's cancellation.
                        let hub = Arc::clone(&cpair);
                        cpair.spawn_tracked(crate::cpair_runtime::run_accepted(
                            hub,
                            stream,
                            session.noise,
                            accepted,
                        ));
                    } else if let Some(pending) = session.pending {
                        let store = router.inner.store.clone();
                        tokio::spawn(crate::qr_pairing::quarantine(
                            stream,
                            session.noise,
                            pending,
                            store,
                            Arc::clone(&router.inner.grant_publisher),
                        ));
                    } else {
                        router.route(stream.into_inner(), session.noise);
                    }
                }
                Ok(Ok(None)) => {
                    tracing::debug!(target: "runtime", "accepted attributed WAN reachability probe from {addr}");
                }
                Ok(Err(ListenerHandshakeError::Transport(
                    fed_core::transport::TransportError::UnknownInitiator { key },
                ))) => {
                    tracing::warn!(target: "runtime",
                        "refused inbound connection from unrostered device (fp {}, {}); if this device is yours, roster it: ck callosum pair",
                        key.fingerprint(),
                        addr
                    );
                }
                Ok(Err(ListenerHandshakeError::Transport(error))) => {
                    tracing::debug!(target: "runtime", "inbound handshake failed from {addr}: {error}");
                }
                Ok(Err(ListenerHandshakeError::Preface(error))) => {
                    tracing::debug!(target: "runtime", "inbound handshake failed from {addr}: {error}");
                }
                Ok(Err(ListenerHandshakeError::Pairing(error))) => {
                    tracing::debug!(target: "runtime", "inbound handshake failed from {addr}: pairing: {error}");
                }
                // Silent like the half-open caps: a line per refusal would let
                // a flooding source write to the log at its own rate.
                Ok(Err(ListenerHandshakeError::RateLimited)) => {}
                Err(_) => {
                    tracing::debug!(target: "runtime", "inbound handshake timed out from {addr}");
                }
            }
        });
    }
}
