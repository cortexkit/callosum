use super::*;
use crate::rdv_relay::{connect_relay_carrier_for_pairing, RelayGrantTicket, RelayNoiseRole};
use fed_core::{
    app_attest::{verify_attestation, AttestedKey, Environment, RootCa},
    identity::DeviceKeypair,
    pairing::remote_pairing_trial,
    transport::{initiate_remote_pairing, read_handshake_record, NoiseSession, RecordReader},
};
use tokio::io::{AsyncRead, AsyncWrite};

pub(crate) enum Accepted {
    Pair(LegGuard, wire::Mode, Instant),
    Status(StatusGuard),
}

pub(crate) struct LegGuard {
    pub(super) window: Arc<TargetWindow>,
    pub(super) id: String,
    pub(super) cancelled: CancellationToken,
}

impl Drop for LegGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.window.state.lock() {
            if !state.claimed && state.leg.as_ref().is_some_and(|leg| leg.id == self.id) {
                state.leg = None;
            }
        }
    }
}

pub(crate) struct StatusGuard {
    hub: Arc<RemotePairHub>,
    device: PublicKey,
}

impl Drop for StatusGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.hub.status_active.lock() {
            active.remove(&self.device);
        }
    }
}

impl RemotePairHub {
    pub(crate) async fn try_remote_accept<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut S,
        message1: &[u8; 96],
        local: &DeviceKeypair,
        mode: wire::Mode,
        accepted: Instant,
        expected: Option<PublicKey>,
    ) -> Option<(NoiseSession, Accepted)> {
        // Relay grants already identify the allowed opener. There is no
        // authenticated opener hint on direct TCP until message 1 verifies.
        for purpose in [wire::Purpose::Pair, wire::Purpose::Status] {
            if let Some(device) = expected {
                let eligible = match purpose {
                    wire::Purpose::Pair => self.live_target(device),
                    wire::Purpose::Status => self.status_candidate(device).await,
                };
                if !eligible {
                    continue;
                }
            } else {
                let eligible = match purpose {
                    wire::Purpose::Pair => self.targets.lock().is_ok_and(|targets| {
                        targets.values().any(|window| {
                            !window.cancel.is_cancelled()
                                && !window.control.ended.is_cancelled()
                                && Instant::now() < window.deadline
                        })
                    }),
                    wire::Purpose::Status => {
                        let store = Arc::clone(&self.store);
                        matches!(
                            run_blocking("remote pairing direct status admission", move || store
                                .remote_pair_any_receipt())
                            .await,
                            Ok(Ok(true))
                        )
                    }
                };
                if !eligible {
                    continue;
                }
            }
            let Some(handshake) = remote_pairing_trial(message1, local, purpose, mode).ok()? else {
                continue;
            };
            let device = handshake.initiator_static;
            let carrier = if mode == wire::Mode::Direct {
                wire::Leg::Direct
            } else {
                wire::Leg::Relay
            };
            if expected.is_some_and(|expected| expected != device)
                || wire::mode(carrier, device.as_bytes(), local.public().as_bytes()) != Ok(mode)
            {
                return None;
            }
            let slot = match purpose {
                wire::Purpose::Pair => Accepted::Pair(
                    self.target(device)?.admit_leg(mode)?,
                    mode,
                    accepted + Duration::from_secs(wire::HOLD_S),
                ),
                wire::Purpose::Status => {
                    if !self.status_candidate(device).await {
                        return None;
                    }
                    if !self.status_active.lock().ok()?.insert(device) {
                        return None;
                    }
                    Accepted::Status(StatusGuard {
                        hub: Arc::clone(self),
                        device,
                    })
                }
            };
            let complete = handshake.finish().ok()?;
            return match slot {
                Accepted::Pair(ref guard, ..) => tokio::select! {
                    biased;
                    () = guard.cancelled.cancelled() => None,
                    noise = complete.send_message2(stream) => Some((noise.ok()?, slot)),
                },
                Accepted::Status(_) => Some((complete.send_message2(stream).await.ok()?, slot)),
            };
        }
        None
    }

    pub(crate) async fn run_accepted<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: S,
        noise: NoiseSession,
        accepted: Accepted,
    ) {
        match accepted {
            Accepted::Pair(leg, mode, hold) => {
                self.run_ceremony(stream, noise, leg, mode, hold).await
            }
            Accepted::Status(guard) => self.run_status(stream, noise, guard).await,
        }
    }

    pub(crate) fn live_target(&self, device: PublicKey) -> bool {
        self.target(device).is_some_and(|target| {
            !target.cancel.is_cancelled()
                && !target.control.ended.is_cancelled()
                && Instant::now() < target.deadline
        })
    }

    pub(crate) async fn status_candidate(&self, device: PublicKey) -> bool {
        let store = Arc::clone(&self.store);
        matches!(
            run_blocking("remote pairing receipt admission", move || store
                .remote_pair_has_receipt(device))
            .await,
            Ok(Ok(true))
        )
    }

    pub(crate) async fn redeem(&self, ticket: &RelayGrantTicket, device: PublicKey) -> bool {
        self.config.get().is_some_and(|config| {
            RelayNoiseRole::for_side(ticket.grant.side) == RelayNoiseRole::Responder
                && wire::mode(
                    wire::Leg::Relay,
                    device.as_bytes(),
                    config.keypair.public().as_bytes(),
                ) == Ok(wire::Mode::DeviceRelay)
        }) && (self.live_target(device) || self.status_candidate(device).await)
    }

    pub(crate) fn accept_relay(self: &Arc<Self>, ticket: RelayGrantTicket, device: PublicKey) {
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(permit) = hub.relay_half_open.try_acquire() else {
                return;
            };
            if !hub
                .relay_openers
                .lock()
                .is_ok_and(|mut openers| openers.insert(device))
            {
                return;
            }
            let opener = RelayOpener { hub: &hub, device };
            let Some(config) = hub.config.get() else {
                return;
            };
            let establishment = async {
                let mut stream = connect_relay_carrier_for_pairing(
                    &config.keypair,
                    device,
                    &ticket,
                    Some(&hub.store),
                )
                .await
                .ok()?;
                let accepted = Instant::now();
                let msg1 = read_handshake_record::<96>(&mut stream).await.ok()?;
                let (noise, slot) = hub
                    .try_remote_accept(
                        &mut stream,
                        &msg1,
                        &config.keypair,
                        wire::Mode::DeviceRelay,
                        accepted,
                        Some(device),
                    )
                    .await?;
                Some((stream, noise, slot))
            };
            let admitted =
                tokio::time::timeout(Duration::from_secs(wire::HOLD_S), establishment).await;
            drop((opener, permit));
            if let Ok(Some((stream, noise, slot))) = admitted {
                hub.run_accepted(stream, noise, slot).await;
            }
        });
    }

    pub(super) async fn open_relay(self: &Arc<Self>, window: Arc<TargetWindow>) {
        let Some(config) = self.config.get() else {
            return;
        };
        let Some(relay) = config.relay_control.as_ref() else {
            return;
        };
        let device = window.row.device.key;
        let relay_due = window.deadline
            - Duration::from_secs(wire::WINDOW_LIFETIME_S - wire::TARGET_RELAY_DELAY_S);
        let connect = async {
            tokio::time::sleep_until(relay_due).await;
            if window.state.lock().ok()?.direct_seen {
                return None;
            }
            let ticket = relay.request_grant(device).await.ok()?;
            if RelayNoiseRole::for_side(ticket.grant.side) != RelayNoiseRole::Initiator {
                return None;
            }
            let mut stream = connect_relay_carrier_for_pairing(
                &config.keypair,
                device,
                &ticket,
                Some(&self.store),
            )
            .await
            .ok()?;
            let mode = wire::Mode::TargetRelay;
            let noise = initiate_remote_pairing(
                &mut stream,
                &config.keypair,
                device,
                wire::Purpose::Pair,
                mode,
            )
            .await
            .ok()?;
            let leg = window.admit_leg(mode)?;
            Some((stream, noise, leg))
        };
        let connected = tokio::select! {
            biased;
            () = window.cancel.cancelled() => None,
            () = window.control.ended.cancelled() => None,
            () = tokio::time::sleep_until(window.deadline) => None,
            result = connect => result,
        };
        if let Some((stream, noise, leg)) = connected {
            self.run_ceremony(stream, noise, leg, wire::Mode::TargetRelay, window.deadline)
                .await;
        }
    }

    async fn run_status<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        noise: NoiseSession,
        guard: StatusGuard,
    ) {
        let Some(config) = self.config.get() else {
            return;
        };
        let work = async {
            let mut transport = Transport::new(noise, stream);
            let wire::ReceivedFrame::Frame(Frame::Status(attempt)) = transport.next().await? else {
                return None;
            };
            if transport.pending() {
                return None;
            }
            let now = Instant::now();
            let device = guard.device;
            {
                let mut status = self.status.lock().ok()?;
                status.retain(|_, at| {
                    now.saturating_duration_since(*at)
                        < Duration::from_secs(wire::STATUS_INTERVAL_S)
                });
                if status.contains_key(&device) {
                    return None;
                }
                status.insert(device, now);
            }
            let store = Arc::clone(&self.store);
            let own = config.keypair.public();
            let result = run_blocking("remote pairing status", move || {
                store.remote_pair_status(device, attempt, own)
            })
            .await
            .ok()?
            .ok()?;
            transport.send(Frame::Result(result)).await
        };
        let _ = tokio::time::timeout(Duration::from_secs(wire::STATUS_FIRST_REQUEST_S), work).await;
    }

    async fn run_ceremony<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: S,
        noise: NoiseSession,
        leg: LegGuard,
        mode: wire::Mode,
        hold: Instant,
    ) {
        let Some(config) = self.config.get() else {
            return;
        };
        let window = Arc::clone(&leg.window);
        let mut session = Ceremony {
            transport: Transport::new(noise, stream),
            hub: self,
            leg,
            mode,
            hold,
            claimed: false,
            binding_sent: false,
        };
        let result = tokio::select! {
            biased;
            () = window.cancel.cancelled() => Some(Err(RefusalCode::Expired)),
            () = window.control.ended.cancelled() => return,
            () = tokio::time::sleep_until(window.deadline) => return,
            result = session.exchange(config.keypair.public()) => result,
        };
        let Some(Ok((attempt, attested))) = result else {
            if session.claimed || matches!(result, Some(Err(_))) {
                let code = match result {
                    Some(Err(code)) => code,
                    _ => RefusalCode::TargetUnavailable,
                };
                self.end_target(&window, code).await;
                if session.binding_sent {
                    session.send_result(wire::Outcome::NotGranted).await;
                }
            }
            return;
        };
        match session.grant(config, attempt, attested).await {
            Ok(()) => {
                window.cancel.cancel();
                self.remove_target(&window);
                let name = safe_name(
                    window.row.device.name.as_deref().unwrap_or_default(),
                    window.row.device.key,
                );
                let title = format!(
                    "{name} was paired with this computer, confirmed on {}",
                    window.binding.confirmer_name.as_str()
                );
                tracing::info!(target: "runtime", "{title}");
                if let Some(notices) = self.notices.get().cloned() {
                    let key = format!("remote-pair:{}", window.row.device.key.fingerprint());
                    tokio::spawn(async move {
                        let params = serde_json::json!({"title": title, "severity": "attention", "key": key});
                        if let Err(error) = notices
                            .call("notice.post", params, Duration::from_secs(5))
                            .await
                        {
                            tracing::warn!(target: "runtime", code = error.code.as_deref().unwrap_or("none"), "could not post remote pairing notice");
                        }
                    });
                }
                session
                    .send_result(wire::Outcome::Granted {
                        target_key: *config.keypair.public().as_bytes(),
                    })
                    .await;
                window
                    .control
                    .send(Frame::Done {
                        window: window.row.wire,
                        outcome: wire::DoneOutcome::Granted,
                    })
                    .await;
            }
            Err(code) => {
                self.end_target(&window, code).await;
                session.send_result(wire::Outcome::NotGranted).await;
            }
        }
    }
}

struct Transport<S> {
    noise: NoiseSession,
    stream: S,
    records: RecordReader,
    decoder: wire::Decoder,
    rest: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Transport<S> {
    fn new(noise: NoiseSession, stream: S) -> Self {
        Self {
            noise,
            stream,
            records: RecordReader::new(),
            decoder: wire::Decoder::new(),
            rest: Vec::new(),
        }
    }
    async fn send(&mut self, frame: Frame) -> Option<()> {
        self.noise
            .send_all(&mut self.stream, &frame.encode())
            .await
            .ok()
    }
    async fn next(&mut self) -> Option<wire::ReceivedFrame> {
        loop {
            if !self.rest.is_empty() {
                let (read, frame) = self.decoder.feed(&self.rest).ok()?;
                self.rest.drain(..read);
                if frame.is_some() {
                    return frame;
                }
            }
            self.records
                .recv_chunk(&mut self.noise, &mut self.stream, &mut self.rest)
                .await
                .ok()?;
        }
    }
    fn pending(&self) -> bool {
        !self.rest.is_empty()
    }
}

struct Ceremony<'a, S> {
    transport: Transport<S>,
    hub: &'a RemotePairHub,
    leg: LegGuard,
    mode: wire::Mode,
    hold: Instant,
    claimed: bool,
    binding_sent: bool,
}

type ExchangeResult = Result<(wire::Attempt, Option<AttestedKey>), RefusalCode>;

impl<S: AsyncRead + AsyncWrite + Unpin> Ceremony<'_, S> {
    async fn claim(&mut self) -> Option<()> {
        let window = self.leg.window.row.wire;
        {
            let mut state = self.leg.window.state.lock().ok()?;
            if self.leg.cancelled.is_cancelled()
                || Instant::now() >= self.hold
                || state.claimed
                || state.leg.as_ref()?.id != self.leg.id
            {
                return None;
            }
            state.claimed = true;
        }
        self.claimed = true;
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        run_blocking("remote pairing claim", move || {
            store.remote_pair_claim(window, &owner)
        })
        .await
        .ok()?
        .ok()?
        .then_some(())
    }

    async fn consume(&mut self) -> Option<()> {
        let window = self.leg.window.row.wire;
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        run_blocking("remote pairing consume", move || {
            store.remote_pair_consume(window, &owner)
        })
        .await
        .ok()?
        .ok()?
        .then_some(())
    }

    async fn exchange(&mut self, own: PublicKey) -> Option<ExchangeResult> {
        let window = Arc::clone(&self.leg.window);
        let handshake_hash = self.transport.noise.handshake_hash();
        let device = self.transport.noise.peer_static();
        let exchange = wire::Exchange {
            binding: &window.binding,
            device_key: device.as_bytes(),
            target_key: own.as_bytes(),
            mode: self.mode,
            handshake_hash: &handshake_hash,
        };
        let before_claim = async {
            window.opened.cancelled().await;
            self.transport
                .send(Frame::Window(window.binding.clone()))
                .await?;
            self.binding_sent = true;
            if self.mode == wire::Mode::TargetRelay {
                return Some(Ok(None));
            }
            match self.transport.next().await? {
                wire::ReceivedFrame::Frame(Frame::Commit(commit)) if !self.transport.pending() => {
                    Some(Ok(Some(commit)))
                }
                wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::ClassNotAllowed)) => {
                    Some(Err(RefusalCode::ClassNotAllowed))
                }
                wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::Declined)) => {
                    Some(Err(RefusalCode::Declined))
                }
                _ => None,
            }
        };
        let cancel = self.leg.cancelled.clone();
        let incoming_commit = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            result = tokio::time::timeout_at(self.hold, before_claim) => result.ok()??,
        };
        let incoming_commit = match incoming_commit {
            Ok(commit) => commit,
            Err(code) => return Some(Err(code)),
        };
        self.claim().await?;
        let mut nonce = [0; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut nonce).ok()?;
        let (commit, nonce_r, nonce_i) = if let Some(commit) = incoming_commit {
            self.consume().await?;
            self.transport.send(Frame::Nonce(nonce)).await?;
            let wire::ReceivedFrame::Frame(Frame::Reveal(nonce_i)) = self.transport.next().await?
            else {
                return None;
            };
            if !exchange.verify_reveal(&commit, &nonce, &nonce_i) {
                return None;
            }
            (commit, nonce, nonce_i)
        } else {
            let commit = exchange.commitment(&nonce);
            self.transport.send(Frame::Commit(commit)).await?;
            let wire::ReceivedFrame::Frame(Frame::Nonce(nonce_r)) = self.transport.next().await?
            else {
                return None;
            };
            if nonce == nonce_r || self.transport.pending() {
                return None;
            }
            self.consume().await?;
            self.transport.send(Frame::Reveal(nonce)).await?;
            (commit, nonce_r, nonce)
        };
        let transcript_hash = exchange.transcript_hash(&commit, &nonce_r, &nonce_i);
        let attempt = wire::Attempt {
            window: window.row.wire,
            transcript_hash,
        };
        window.state.lock().ok()?.transcript = Some(attempt);
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        if !matches!(
            run_blocking("remote pairing transcript", move || store
                .remote_pair_record_transcript(attempt, &owner))
            .await,
            Ok(Ok(true))
        ) {
            return None;
        }
        if !window.publish_code(attempt).await {
            return None;
        }
        if window.row.class == Class::Phone {
            self.transport
                .decoder
                .open_attestation_slot(Class::Phone)
                .ok()?;
        }
        let mut matched = false;
        let mut attestation = None;
        loop {
            let decision = window.state.lock().ok()?.decision;
            match decision {
                Some(Decision::Decline) => return Some(Err(RefusalCode::Declined)),
                Some(Decision::Confirm) if matched => return Some(Ok((attempt, attestation))),
                _ => {}
            }
            tokio::select! {
                biased;
                frame = self.transport.next() => match frame? {
                    wire::ReceivedFrame::Frame(Frame::Match(answer)) if !matched && !self.transport.pending() => {
                        if !answer { return Some(Err(RefusalCode::Declined)); }
                        matched = true;
                    }
                    wire::ReceivedFrame::Frame(Frame::Attestation(proof)) if !matched => {
                        let hash = wire::attestation_client_data_hash(&handshake_hash);
                        attestation = run_blocking("remote pairing App Attest", move || {
                            let root = RootCa::apple().ok()?;
                            let key = verify_attestation(proof.proof(), proof.key_id(), &hash, crate::qr_pairing::ALFONSO_APP_ID, &root).ok()?;
                            (key.environment == Environment::Production).then_some(key)
                        }).await.ok().flatten();
                    }
                    wire::ReceivedFrame::InvalidAttestation if !matched => {}
                    wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::Declined)) => return Some(Err(RefusalCode::Declined)),
                    wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::ClassNotAllowed)) => return Some(Err(RefusalCode::ClassNotAllowed)),
                    _ => return None,
                },
                () = window.decision.notified() => {},
            }
        }
    }

    async fn send_result(&mut self, outcome: wire::Outcome) {
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.transport.send(Frame::Result(outcome)),
        )
        .await;
    }

    async fn grant(
        &mut self,
        config: &CpairConfig,
        attempt: wire::Attempt,
        attestation: Option<AttestedKey>,
    ) -> Result<(), RefusalCode> {
        let paths = config
            .profile
            .as_ref()
            .ok_or(RefusalCode::ClassNotAllowed)?;
        let window = Arc::clone(&self.leg.window);
        let guard = tokio::select! {
            biased;
            () = window.cancel.cancelled() => return Err(RefusalCode::Expired),
            () = window.control.ended.cancelled() => return Err(RefusalCode::Expired),
            () = tokio::time::sleep_until(window.deadline) => return Err(RefusalCode::Expired),
            guard = Arc::clone(&paths.lock).lock_owned() => guard,
        };
        let (path, db) = (paths.path.clone(), paths.store_path.clone());
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        let authenticated_key = self.transport.noise.peer_static();
        run_blocking("remote pairing profile grant", move || {
            let _guard = guard;
            let row = &window.row;
            let pending = crate::cli::remote_pair::stage_peer(&path, &db, authenticated_key,
                &safe_name(row.device.name.as_deref().unwrap_or_default(), authenticated_key), row.class, &row.profile)
                .map_err(|_| RefusalCode::ClassNotAllowed)?;
            let result = if window.control.ended.is_cancelled() { Err(RefusalCode::Expired) } else {
                store.remote_pair_grant(crate::store::RemotePairGrant { window: row, owner: &owner, authenticated_key,
                    profile: Some(&row.profile), transcript: &attempt.transcript_hash, attestation: attestation.as_ref(),
                    cancelled: &window.cancel }).unwrap_or(Err(RefusalCode::TargetUnavailable))
            };
            if let Err(error) = pending.settle(&path, &db, result.is_ok()) {
                tracing::warn!(target: "runtime", "could not settle remote pairing profile entry: {error}");
            }
            result
        }).await.unwrap_or(Err(RefusalCode::TargetUnavailable))
    }
}

struct RelayOpener<'a> {
    hub: &'a RemotePairHub,
    device: PublicKey,
}

impl Drop for RelayOpener<'_> {
    fn drop(&mut self) {
        if let Ok(mut openers) = self.hub.relay_openers.lock() {
            openers.remove(&self.device);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    async fn connect_status(
        hub: &Arc<RemotePairHub>,
        local: &DeviceKeypair,
        device: &DeviceKeypair,
    ) -> (
        Option<(DuplexStream, NoiseSession, Accepted)>,
        Option<Transport<DuplexStream>>,
    ) {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let listen = async {
            let msg1 = read_handshake_record::<96>(&mut server).await.unwrap();
            let (session, accepted) = hub
                .try_remote_accept(
                    &mut server,
                    &msg1,
                    local,
                    wire::Mode::Direct,
                    Instant::now(),
                    None,
                )
                .await?;
            Some((server, session, accepted))
        };
        let initiate = async {
            let session = initiate_remote_pairing(
                &mut client,
                device,
                local.public(),
                wire::Purpose::Status,
                wire::Mode::Direct,
            )
            .await
            .ok()?;
            Some(Transport::new(session, client))
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(listen, initiate)
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn remote_pair_status_charges_only_authenticated_requests_and_allows_one_session() {
        let fixture = crate::runtime::qr_pairing_tests::Fixture::new();
        let d = DeviceKeypair::generate().unwrap();
        let own = Arc::clone(&fixture.local);
        let hub = RemotePairHub::new(Arc::clone(&fixture.store));
        hub.configure(CpairConfig {
            keypair: Arc::clone(&own),
            relay_control: None,
            profile: None,
            shutdown: CancellationToken::new(),
        });
        let db = rusqlite::Connection::open(&fixture.path).unwrap();
        let attempt = wire::Attempt {
            window: wire::Window {
                id: [1; 16],
                generation: std::num::NonZeroU64::MIN,
            },
            transcript_hash: [7; 32],
        };
        let (none, client) = connect_status(&hub, &own, &d).await;
        assert!(none.is_none() && client.is_none());
        db.execute(
            "INSERT INTO remote_pair_receipts VALUES(?1, ?2, 1, ?3, NULL, ?4)",
            rusqlite::params![
                d.public().to_hex(),
                attempt.window.id,
                attempt.transcript_hash,
                fed_core::time::now_ms() + 60_000
            ],
        )
        .unwrap();

        let (first, first_client) = connect_status(&hub, &own, &d).await;
        assert!(first.is_some() && first_client.is_some());
        let (replay, replay_client) = connect_status(&hub, &own, &d).await;
        assert!(replay.is_none() && replay_client.is_none());
        drop((first, first_client));

        for rate_limited in [false, true] {
            let (accepted, client) = connect_status(&hub, &own, &d).await;
            let (server, noise, slot) = accepted.expect("message 1 is not rate charged");
            let mut client = client.unwrap();
            let run = async { hub.run_accepted(server, noise, slot).await };
            let query = async {
                let miss = wire::Attempt {
                    transcript_hash: [8; 32],
                    ..attempt
                };
                client.send(Frame::Status(miss)).await.unwrap();
                client.next().await
            };
            let (_, reply) =
                tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(run, query) })
                    .await
                    .unwrap();
            assert_eq!(
                reply,
                (!rate_limited).then_some(wire::ReceivedFrame::Frame(Frame::Result(
                    wire::Outcome::NotGranted
                )))
            );
        }
    }
}
