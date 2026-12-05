use super::*;
use crate::rdv_relay::{connect_relay_carrier_for_pairing, RelayGrantTicket, RelayNoiseRole};
use fed_core::{
    app_attest::{verify_attestation, AttestedKey, Environment, RootCa},
    cpair::MachineId,
    identity::DeviceKeypair,
    pairing::remote_pairing_trial,
    session::send_standalone_frame_bounded,
    transport::{
        initiate_remote_pairing, read_handshake_record, NoiseSession, RecordReader,
        HANDSHAKE_TIMEOUT,
    },
};
use tokio::io::{AsyncRead, AsyncWrite};

pub(crate) enum Accepted {
    Pair(LegGuard, wire::Mode, Instant),
    Status(StatusGuard, Instant),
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
    async fn grant_machine_id(&self) -> Option<MachineId> {
        let store = Arc::clone(&self.store);
        let id = match run_blocking("remote pairing target machine id", move || {
            store.machine_id()
        })
        .await
        {
            Ok(Ok(id)) => id?,
            Ok(Err(error)) => {
                tracing::warn!(target: "runtime", %error,
                    "could not read this machine's id; the remote pairing grant omits it");
                return None;
            }
            Err(_) => return None,
        };
        let mut bytes = MachineId::default();
        hex::decode_to_slice(id.as_str(), &mut bytes).ok()?;
        Some(bytes)
    }

    pub(crate) async fn try_remote_accept<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: &mut S,
        message1: &[u8; 96],
        local: &Arc<DeviceKeypair>,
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
            let Some(handshake) =
                remote_pairing_trial(message1, local.clone(), purpose, mode).ok()?
            else {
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
            let handshake_deadline = accepted + HANDSHAKE_TIMEOUT;
            return match purpose {
                wire::Purpose::Pair => {
                    let guard = self.admit_leg(&self.target(device)?, mode).await?;
                    let hold = accepted + Duration::from_secs(wire::HOLD_S);
                    let deadline = handshake_deadline.min(hold).min(guard.window.deadline);
                    if Instant::now() >= deadline {
                        return None;
                    }
                    let complete = handshake.finish().ok()?;
                    let noise = tokio::select! {
                        biased;
                        () = guard.cancelled.cancelled() => return None,
                        () = guard.window.control.ended.cancelled() => return None,
                        noise = tokio::time::timeout_at(deadline, complete.send_message2(stream)) => noise.ok()?.ok()?,
                    };
                    Some((noise, Accepted::Pair(guard, mode, hold)))
                }
                wire::Purpose::Status => {
                    if !self.status_candidate(device).await {
                        return None;
                    }
                    if !self.status_active.lock().ok()?.insert(device) {
                        return None;
                    }
                    let guard = StatusGuard {
                        hub: Arc::clone(self),
                        device,
                    };
                    if Instant::now() >= handshake_deadline {
                        return None;
                    }
                    let complete = handshake.finish().ok()?;
                    let noise =
                        tokio::time::timeout_at(handshake_deadline, complete.send_message2(stream))
                            .await
                            .ok()?
                            .ok()?;
                    let deadline =
                        Instant::now() + Duration::from_secs(wire::STATUS_FIRST_REQUEST_S);
                    Some((noise, Accepted::Status(guard, deadline)))
                }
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
            Accepted::Status(guard, deadline) => {
                self.run_status(stream, noise, guard, deadline).await
            }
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
            RelayNoiseRole::for_side(ticket.grant().side) == RelayNoiseRole::Responder
                && wire::mode(
                    wire::Leg::Relay,
                    device.as_bytes(),
                    config.keypair.public().as_bytes(),
                ) == Ok(wire::Mode::DeviceRelay)
        }) && (self.live_target(device) || self.status_candidate(device).await)
    }

    pub(crate) fn accept_relay(self: &Arc<Self>, ticket: RelayGrantTicket, device: PublicKey) {
        let hub = Arc::clone(self);
        self.spawn_tracked(async move {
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
            let admitted = tokio::select! {
                biased;
                () = config.shutdown.cancelled() => return,
                result = tokio::time::timeout(Duration::from_secs(wire::HOLD_S), establishment) => result,
            };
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
            if RelayNoiseRole::for_side(ticket.grant().side) != RelayNoiseRole::Initiator {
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
                config.keypair.clone(),
                device,
                wire::Purpose::Pair,
                mode,
            )
            .await
            .ok()?;
            let leg = self.admit_leg(&window, mode).await?;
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
        deadline: Instant,
    ) {
        let Some(config) = self.config.get() else {
            return;
        };
        let work = async {
            let mut transport = Transport::new(noise, stream);
            let wire::ReceivedFrame::Frame(Frame::Status(attempt)) =
                tokio::time::timeout_at(deadline, transport.next())
                    .await
                    .ok()??
            else {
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
            let own = config.keypair.public();
            let lookup = || {
                let store = Arc::clone(&self.store);
                run_blocking("remote pairing status", move || {
                    store.remote_pair_status(device, attempt, own)
                })
            };
            let mut result = tokio::time::timeout_at(deadline, lookup())
                .await
                .ok()?
                .ok()?
                .ok()?;
            if matches!(result, wire::Outcome::Granted { .. }) {
                let machine_id = tokio::time::timeout_at(deadline, self.grant_machine_id())
                    .await
                    .unwrap_or_default();
                result = if self
                    .grant_publisher
                    .publish_granted_peer(&self.store, device)
                    .await
                    == crate::runtime::GrantPublication::Withdrawn
                {
                    wire::Outcome::NotGranted
                } else {
                    // An unpair followed by a new grant can make the key
                    // verified again, but that doesn't make this attempt's
                    // saved result current, so look the result up again.
                    lookup().await.ok()?.ok()?
                };
                if let wire::Outcome::Granted { machine_id: id, .. } = &mut result {
                    *id = machine_id;
                }
            }
            transport
                .send(
                    Frame::Result(result),
                    Instant::now() + fed_core::session::BYE_WRITE_TIMEOUT,
                )
                .await
        };
        tokio::select! {
            biased;
            () = config.shutdown.cancelled() => {},
            _ = work => {},
        }
    }

    pub(super) async fn run_ceremony<S: AsyncRead + AsyncWrite + Unpin>(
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
            () = window.control.ended.cancelled() => Some(Err(EndFailure::SESSION_LOST)),
            () = window.cancel.cancelled() => Some(Err(RefusalCode::Expired.into())),
            () = tokio::time::sleep_until(window.deadline) => Some(Err(RefusalCode::Expired.into())),
            result = session.exchange(config.keypair.public()) => result,
        };
        let Some(Ok((attempt, attested))) = result else {
            if session.claimed || matches!(result, Some(Err(_))) {
                let failure = match result {
                    Some(Err(failure)) => failure,
                    _ => EndFailure::untyped(session.transport.failure),
                };
                self.end_target(&window, failure).await;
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
                let machine_id = self.grant_machine_id().await;
                if self
                    .grant_publisher
                    .publish_granted_peer(&self.store, window.row.device.key)
                    .await
                    == crate::runtime::GrantPublication::Withdrawn
                {
                    session.send_settled_result(wire::Outcome::NotGranted).await;
                    window
                        .send_terminal(wire::DoneOutcome::NotGranted, None)
                        .await;
                    return;
                }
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
                    if !self.spawn_tracked(async move {
                        let params = serde_json::json!({"title": title, "severity": "attention", "key": key});
                        if let Err(error) = notices
                            .call("notice.post", params, Duration::from_secs(5))
                            .await
                        {
                            tracing::warn!(target: "runtime", code = error.code.as_deref().unwrap_or("none"), "could not post remote pairing notice");
                        }
                    }) {
                        tracing::info!(target: "runtime", "remote pairing notice skipped during shutdown");
                    }
                }
                session
                    .send_settled_result(wire::Outcome::Granted {
                        target_key: *config.keypair.public().as_bytes(),
                        machine_id,
                    })
                    .await;
                window.send_terminal(wire::DoneOutcome::Granted, None).await;
            }
            Err(GrantFailure::Refused(failure)) => {
                self.end_target(&window, failure).await;
                session.send_result(wire::Outcome::NotGranted).await;
            }
            #[cfg(test)]
            Err(GrantFailure::Unsettled) => {
                window.cancel.cancel();
                self.remove_target(&window);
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
    failure: &'static str,
    write_failed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Transport<S> {
    fn new(noise: NoiseSession, stream: S) -> Self {
        Self {
            noise,
            stream,
            records: RecordReader::new(),
            decoder: wire::Decoder::new(),
            rest: Vec::new(),
            failure: "invalid_ceremony_frame",
            write_failed: false,
        }
    }
    async fn send(&mut self, frame: Frame, deadline: Instant) -> Option<()> {
        if self.write_failed {
            return None;
        }
        // A cancelled write can have emitted part of a record. In that case
        // do not try to write a terminal frame on the same stream.
        self.write_failed = true;
        if send_standalone_frame_bounded(
            &mut self.stream,
            &mut self.noise,
            &frame.encode(),
            deadline,
        )
        .await
        .is_err()
        {
            self.failure = "device_transport_write_failed";
            return None;
        }
        self.write_failed = false;
        Some(())
    }
    async fn next(&mut self) -> Option<wire::ReceivedFrame> {
        loop {
            if !self.rest.is_empty() {
                let (read, frame) = self.decoder.feed(&self.rest).ok()?;
                self.rest.drain(..read);
                if let Some(wire::ReceivedFrame::Frame(Frame::Bye(code))) = &frame {
                    self.failure = match code {
                        wire::ByeCode::Failed => "device_bye_failed",
                        wire::ByeCode::Declined => "device_bye_declined",
                        wire::ByeCode::Expired => "device_bye_expired",
                        wire::ByeCode::ClassNotAllowed => "device_bye_class_not_allowed",
                    };
                }
                if frame.is_some() {
                    return frame;
                }
            }
            if let Err(error) = self
                .records
                .recv_chunk(&mut self.noise, &mut self.stream, &mut self.rest)
                .await
            {
                self.failure = match error {
                    fed_core::transport::TransportError::Io(_) => "device_disconnected",
                    _ => "invalid_ceremony_record",
                };
                return None;
            }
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

type ExchangeResult = Result<(wire::Attempt, Option<AttestedKey>), EndFailure>;

fn typed_refusal(frame: &wire::ReceivedFrame) -> Option<EndFailure> {
    match frame {
        wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::Declined)) => {
            Some(RefusalCode::Declined.into())
        }
        wire::ReceivedFrame::Frame(Frame::Bye(wire::ByeCode::ClassNotAllowed)) => {
            Some(RefusalCode::ClassNotAllowed.into())
        }
        _ => None,
    }
}

enum GrantFailure {
    Refused(EndFailure),
    #[cfg(test)]
    Unsettled,
}

impl From<RefusalCode> for GrantFailure {
    fn from(code: RefusalCode) -> Self {
        Self::Refused(code.into())
    }
}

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
                .send(
                    Frame::Window(window.binding.clone()),
                    self.hold.min(window.deadline),
                )
                .await?;
            self.binding_sent = true;
            if self.mode == wire::Mode::TargetRelay {
                return Some(Ok(None));
            }
            let frame = self.transport.next().await?;
            if let Some(refusal) = typed_refusal(&frame) {
                return Some(Err(refusal));
            }
            match frame {
                wire::ReceivedFrame::Frame(Frame::Commit(commit)) if !self.transport.pending() => {
                    Some(Ok(Some(commit)))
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
            self.transport
                .send(Frame::Nonce(nonce), window.deadline)
                .await?;
            let frame = self.transport.next().await?;
            if let Some(refusal) = typed_refusal(&frame) {
                return Some(Err(refusal));
            }
            let wire::ReceivedFrame::Frame(Frame::Reveal(nonce_i)) = frame else {
                return None;
            };
            if !exchange.verify_reveal(&commit, &nonce, &nonce_i) {
                self.transport.failure = "invalid_nonce_reveal";
                return None;
            }
            (commit, nonce, nonce_i)
        } else {
            let commit = exchange.commitment(&nonce);
            self.transport
                .send(Frame::Commit(commit), window.deadline)
                .await?;
            let frame = self.transport.next().await?;
            if let Some(refusal) = typed_refusal(&frame) {
                return Some(Err(refusal));
            }
            let wire::ReceivedFrame::Frame(Frame::Nonce(nonce_r)) = frame else {
                return None;
            };
            if nonce == nonce_r || self.transport.pending() {
                self.transport.failure = "invalid_responder_nonce";
                return None;
            }
            self.consume().await?;
            self.transport
                .send(Frame::Reveal(nonce), window.deadline)
                .await?;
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
            self.transport.failure = "transcript_store_failed";
            return None;
        }
        if !window.publish_code(attempt).await {
            self.transport.failure = "control_code_not_sent";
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
                Some(Decision::Decline) => return Some(Err(RefusalCode::Declined.into())),
                Some(Decision::Confirm) if matched => return Some(Ok((attempt, attestation))),
                _ => {}
            }
            tokio::select! {
                biased;
                frame = self.transport.next() => {
                    let frame = frame?;
                    if let Some(refusal) = typed_refusal(&frame) { return Some(Err(refusal)); }
                    match frame {
                    wire::ReceivedFrame::Frame(Frame::Match(answer)) if !matched && !self.transport.pending() => {
                        if !answer { return Some(Err(RefusalCode::Declined.into())); }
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
                    _ => return None,
                    }
                },
                () = window.decision.notified() => {},
            }
        }
    }

    async fn send_result(&mut self, outcome: wire::Outcome) {
        let _ = self
            .transport
            .send(Frame::Result(outcome), self.leg.window.deadline)
            .await;
    }

    async fn send_settled_result(&mut self, outcome: wire::Outcome) {
        // The ceremony deadline guards the grant transaction, not publication
        // of a grant that has already committed.
        let _ = self
            .transport
            .send(
                Frame::Result(outcome),
                Instant::now() + fed_core::session::BYE_WRITE_TIMEOUT,
            )
            .await;
    }

    async fn grant(
        &mut self,
        config: &CpairConfig,
        attempt: wire::Attempt,
        attestation: Option<AttestedKey>,
    ) -> Result<(), GrantFailure> {
        #[cfg(test)]
        if config
            .profile
            .as_ref()
            .is_some_and(|paths| paths.path.is_file())
        {
            return self.grant_file_fixture(config, attempt, attestation).await;
        }
        let window = Arc::clone(&self.leg.window);
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        let key = self.transport.noise.peer_static();
        let own = config.keypair.public();
        run_blocking("commit remote pairing", move || {
            let row = &window.row;
            let name = safe_name(row.device.name.as_deref().unwrap_or_default(), key);
            let result = store.remote_pair_grant(crate::store::RemotePairGrant {
                window: row, owner: &owner, authenticated_key: key,
                profile: None, transcript: &attempt.transcript_hash, attestation: attestation.as_ref(),
                cancelled: &window.cancel, control_ended: &window.control.ended,
                session_id: &hex::encode(window.control.session), profile_pending: false,
                stored_device: Some((own, &name)),
            });
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) if window.control.ended.is_cancelled() => Err(GrantFailure::Refused(EndFailure::SESSION_LOST)),
                Ok(Err(code)) => Err(code.into()),
                Err(error) => {
                    tracing::warn!(target: "runtime", "remote pairing grant transaction failed: {error}");
                    Err(GrantFailure::Refused(EndFailure::untyped("grant_store_failed")))
                }
            }
        }).await.unwrap_or(Err(GrantFailure::Refused(EndFailure::untyped("grant_worker_failed"))))
    }

    #[cfg(test)]
    async fn grant_file_fixture(
        &mut self,
        config: &CpairConfig,
        attempt: wire::Attempt,
        attestation: Option<AttestedKey>,
    ) -> Result<(), GrantFailure> {
        let paths = config
            .profile
            .as_ref()
            .ok_or(RefusalCode::ClassNotAllowed)?;
        let window = Arc::clone(&self.leg.window);
        let guard = tokio::select! {
            biased;
            () = window.control.ended.cancelled() => return Err(GrantFailure::Refused(EndFailure::SESSION_LOST)),
            () = window.cancel.cancelled() => return Err(RefusalCode::Expired.into()),
            () = tokio::time::sleep_until(window.deadline) => return Err(RefusalCode::Expired.into()),
            guard = Arc::clone(&paths.lock).lock_owned() => guard,
        };
        let (path, db) = (paths.path.clone(), paths.store_path.clone());
        let store = Arc::clone(&self.hub.store);
        let owner = self.leg.id.clone();
        let authenticated_key = self.transport.noise.peer_static();
        let own = config.keypair.public();
        #[cfg(test)]
        let before_profile_settle = self.hub.before_profile_settle.lock().unwrap().take();
        let settle_path = (path.clone(), db.clone());
        let settle_store = Arc::clone(&store);
        let result = run_blocking("remote pairing profile grant", move || {
            let _guard = guard;
            let row = &window.row;
            let recover = || crate::cli::remote_pair::recover_profile(&path, &db, &store);
            recover().map_err(|_| GrantFailure::Refused(EndFailure::untyped("profile_recovery_failed")))?;
            let name = safe_name(row.device.name.as_deref().unwrap_or_default(), authenticated_key);
            let current = crate::cli::remote_pair::remote_profile(&path, &db, row.class)
                .map_err(|_| GrantFailure::Refused(EndFailure::untyped("profile_read_failed")))?;
            if current != row.profile {
                return Err(RefusalCode::ClassNotAllowed.into());
            }
            if let Some(profile) = &row.profile {
                crate::cli::remote_pair::stage_peer(&path, &db, crate::cli::remote_pair::ProfilePeer {
                    key: authenticated_key, name: &name, class: row.class, profile, window: row.wire,
                }).map_err(|_| GrantFailure::Refused(EndFailure::untyped("profile_stage_failed")))?;
            }
            let result = store.remote_pair_grant(crate::store::RemotePairGrant {
                window: row, owner: &owner, authenticated_key,
                profile: current.as_ref(), transcript: &attempt.transcript_hash, attestation: attestation.as_ref(),
                cancelled: &window.cancel, control_ended: &window.control.ended, session_id: &hex::encode(window.control.session),
                profile_pending: row.profile.is_some(),
                stored_device: row.profile.is_none().then_some((own, name.as_str())),
            });
            #[cfg(test)]
            if let Some((entered, release)) = before_profile_settle {
                let _ = entered.send(());
                release.recv_timeout(Duration::from_secs(30)).unwrap();
            }
            for retry in 0..3 {
                match recover() {
                    Ok(_) => break,
                    Err(error) if retry == 2 => {
                        tracing::warn!(target: "runtime", "remote pairing profile recovery could not settle: {error}");
                        if matches!(result, Ok(Ok(()))) { return Err(GrantFailure::Unsettled); }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(25)),
                }
            }
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) if window.control.ended.is_cancelled() => Err(GrantFailure::Refused(EndFailure::SESSION_LOST)),
                Ok(Err(code)) => Err(code.into()),
                Err(error) => {
                    tracing::warn!(target: "runtime", "remote pairing grant transaction failed: {error}");
                    Err(GrantFailure::Refused(EndFailure::untyped("grant_store_failed")))
                }
            }
        }).await.unwrap_or(Err(GrantFailure::Refused(EndFailure::untyped("grant_worker_failed"))));
        if !matches!(result, Err(GrantFailure::Unsettled)) {
            return result;
        }
        // The committed journal stays authoritative while the file is not
        // writable. Keep retrying without telling the joining device it was granted.
        let mut backoff = Duration::from_millis(100);
        loop {
            let guard = tokio::select! {
                biased;
                () = config.shutdown.cancelled() => return Err(GrantFailure::Unsettled),
                guard = Arc::clone(&paths.lock).lock_owned() => guard,
            };
            let (path, db) = settle_path.clone();
            let store = Arc::clone(&settle_store);
            let settled = run_blocking("retry remote pairing profile settlement", move || {
                let _guard = guard;
                crate::cli::remote_pair::recover_profile(&path, &db, &store)
            })
            .await;
            if matches!(settled, Ok(Ok(_))) {
                let store = Arc::clone(&settle_store);
                let own = config.keypair.public();
                return if matches!(
                    run_blocking("recheck settled remote pairing", move || store
                        .remote_pair_status(authenticated_key, attempt, own))
                    .await,
                    Ok(Ok(wire::Outcome::Granted { .. }))
                ) {
                    Ok(())
                } else {
                    Err(GrantFailure::Unsettled)
                };
            }
            tokio::select! {
                biased;
                () = config.shutdown.cancelled() => return Err(GrantFailure::Unsettled),
                () = tokio::time::sleep(backoff) => {},
            }
            backoff = (backoff * 2).min(Duration::from_secs(3));
        }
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
                    &Arc::new(local.clone()),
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
                Arc::new(device.clone()),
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
                i64::try_from(fed_core::time::now_ms() + 60_000).unwrap()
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
                client
                    .send(
                        Frame::Status(miss),
                        Instant::now() + Duration::from_secs(30),
                    )
                    .await
                    .unwrap();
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
