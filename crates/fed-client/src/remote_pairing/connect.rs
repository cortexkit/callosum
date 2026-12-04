use std::{future::pending, sync::atomic::Ordering};

use fed_core::{
    identity::PublicKey,
    rdv::{lower_pubkey_initiates, PipeSide},
    remote_pair::{
        Binding, Frame, Hash, Mode, Outcome, Purpose, Session, HOLD_S, STATUS_FIRST_REQUEST_S,
    },
    transport::{initiate_remote_pairing, NoiseSession, TransportError, HANDSHAKE_TIMEOUT},
};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout, timeout_at},
};

use crate::{
    dial::{connect_direct_socket, next_dial_delay, DIAL_BACKOFF_INITIAL, DIRECT_CANDIDATE_BUDGET},
    relay_pipe::open_relay_pipe,
    RelayCarrier, RelayDialError,
};

use super::{wire::Wire, *};

const GRANT_WAIT: Duration = Duration::from_secs(5);
const PAIRING_BACKOFF_CAP: Duration = Duration::from_secs(8);

enum RelayLegFailure {
    Pairing(PairingFailure),
    RetryAfter(Duration),
}

impl From<PairingFailure> for RelayLegFailure {
    fn from(error: PairingFailure) -> Self {
        Self::Pairing(error)
    }
}

pub(super) struct Leg {
    pub(super) wire: Wire,
    pub(super) binding: Binding,
    pub(super) commit: Option<Hash>,
}

pub(super) type LegResult = Result<Leg, PairingFailure>;

#[derive(Clone)]
enum Admission {
    Start(Arc<Active>),
    Status(PairingReceipt),
}

impl Admission {
    fn target(&self) -> PublicKey {
        match self {
            Self::Start(active) => active.start.target,
            Self::Status(receipt) => receipt.start.target,
        }
    }

    fn current(&self) -> bool {
        match self {
            Self::Start(active) => active.pending(),
            Self::Status(receipt) => receipt.is_unexpired(),
        }
    }

    fn record(&self) -> PairingRecord {
        match self {
            Self::Start(active) => PairingRecord::Pending(active.start),
            Self::Status(receipt) => PairingRecord::Matched(*receipt),
        }
    }

    fn purpose(&self) -> Purpose {
        match self {
            Self::Start(_) => Purpose::Pair,
            Self::Status(_) => Purpose::Status,
        }
    }

    fn scope(&self, mode: Mode) -> Session {
        match self {
            Self::Start(_) => Session::Ceremony(mode),
            Self::Status(_) => Session::Status,
        }
    }
}

impl Active {
    fn pending(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && !self.cancel.is_cancelled()
            && !self.relay_end.is_cancelled()
            && Instant::now() < self.deadline
    }
}

impl<S: RemotePairingStore> Context<S> {
    async fn admit(&self, admission: &Admission) -> Result<(), PairingFailure> {
        if !admission.current() || self.work.is_stopped() {
            return Err(PairingFailure::NotAdmitted);
        }
        self.check(admission.record(), admission.target()).await?;
        if !admission.current() || self.work.is_stopped() {
            return Err(PairingFailure::NotAdmitted);
        }
        Ok(())
    }

    async fn direct(
        &self,
        target: &PairingTarget,
        admission: &Admission,
    ) -> Result<Wire, PairingFailure> {
        let peer = admission.target();
        for address in &target.direct {
            self.admit(admission).await?;
            let Ok(mut socket) = connect_direct_socket(address, std::future::ready(true)).await
            else {
                continue;
            };
            match timeout(
                DIRECT_CANDIDATE_BUDGET,
                initiate_remote_pairing(
                    &mut socket,
                    Arc::clone(&self.identity),
                    peer,
                    admission.purpose(),
                    Mode::Direct,
                ),
            )
            .await
            {
                Ok(Ok(noise)) => {
                    return Ok(Wire::new(socket, noise, admission.scope(Mode::Direct)))
                }
                Ok(Err(TransportError::Provider(error))) => {
                    return Err(PairingFailure::Provider(error));
                }
                _ => {}
            }
        }
        Err(PairingFailure::Transport)
    }

    async fn relay(
        self: &Arc<Self>,
        control: &crate::control::RelayControlHandle,
        signer: &dyn CloudSigner,
        admission: &Admission,
    ) -> Result<Wire, RelayLegFailure> {
        self.admit(admission).await?;
        let peer = admission.target();
        let queued_context = Arc::clone(self);
        let queued_admission = admission.clone();
        let ticket = timeout(
            GRANT_WAIT,
            control.request_checked_grant(peer, async move {
                queued_context.admit(&queued_admission).await.is_ok()
            }),
        )
        .await
        .map_err(|_| PairingFailure::Transport)?;
        let ticket = match ticket {
            Ok(ticket) if ticket.grant().side == PipeSide::A => ticket,
            Err(crate::control::RelayControlError::AdmissionRefused) => {
                return Err(PairingFailure::NotAdmitted.into())
            }
            Err(crate::control::RelayControlError::Refused {
                retry_after_ms: Some(delay),
                ..
            }) => {
                return Err(RelayLegFailure::RetryAfter(
                    Duration::from_millis(delay).min(Duration::from_secs(WINDOW_LIFETIME_S)),
                ));
            }
            _ => return Err(PairingFailure::Transport.into()),
        };
        self.admit(admission).await?;
        let mut carrier = open_relay_pipe(self.identity.as_ref(), signer, peer, &ticket, |_| {})
            .await
            .map_err(|error| match error {
                RelayDialError::PopProvider(error) | RelayDialError::NoiseProvider(error) => {
                    PairingFailure::Provider(error)
                }
                _ => PairingFailure::Transport,
            })?;
        let noise = timeout(
            HANDSHAKE_TIMEOUT,
            initiate_remote_pairing(
                &mut carrier,
                Arc::clone(&self.identity),
                peer,
                admission.purpose(),
                Mode::DeviceRelay,
            ),
        )
        .await
        .map_err(|_| PairingFailure::Transport)?
        .map_err(|error| match error {
            TransportError::Provider(error) => PairingFailure::Provider(error),
            _ => PairingFailure::Transport,
        })?;
        Ok(Wire::new(
            carrier,
            noise,
            admission.scope(Mode::DeviceRelay),
        ))
    }

    fn opener(
        &self,
        target: &PairingTarget,
    ) -> Option<&(crate::control::RelayControlHandle, Arc<dyn CloudSigner>)> {
        self.relay.as_ref().filter(|_| {
            target.relay && lower_pubkey_initiates(self.identity.public_key(), target.key)
        })
    }

    pub(super) async fn choose(
        self: &Arc<Self>,
        active: &Arc<Active>,
        target: &PairingTarget,
        mut incoming: mpsc::Receiver<LegResult>,
    ) -> LegResult {
        let admission = Admission::Start(Arc::clone(active));
        self.admit(&admission).await?;
        let direct = async {
            if target.direct.is_empty() {
                return pending().await;
            }
            let mut backoff = DIAL_BACKOFF_INITIAL;
            loop {
                match self.direct(target, &admission).await {
                    Err(PairingFailure::Transport) => {
                        sleep(next_dial_delay(&mut backoff, PAIRING_BACKOFF_CAP)).await
                    }
                    result => return result,
                }
            }
        };
        let relay = async {
            let Some((control, signer)) = self.opener(target) else {
                return pending().await;
            };
            let mut backoff = DIAL_BACKOFF_INITIAL;
            loop {
                match self.relay(control, signer.as_ref(), &admission).await {
                    Ok(wire) => break read_binding(wire).await,
                    Err(RelayLegFailure::RetryAfter(server_delay)) => {
                        sleep(next_dial_delay(&mut backoff, PAIRING_BACKOFF_CAP).max(server_delay))
                            .await;
                    }
                    Err(RelayLegFailure::Pairing(PairingFailure::Transport)) => {
                        sleep(next_dial_delay(&mut backoff, PAIRING_BACKOFF_CAP)).await;
                    }
                    Err(RelayLegFailure::Pairing(error)) => break Err(error),
                }
            }
        };
        enum Chosen {
            Direct(Result<Wire, PairingFailure>),
            Ready(LegResult),
        }
        let chosen = tokio::select! {
            biased;
            wire = direct => Chosen::Direct(wire),
            ready = relay => Chosen::Ready(ready),
            ready = incoming.recv() => Chosen::Ready(ready.unwrap_or(Err(PairingFailure::NotAdmitted))),
        };
        // An authenticated direct leg wins even before its window frame; the
        // losing relay can no longer start a responder handshake or own a claim.
        active.relay_end.cancel();
        drop(incoming);
        match chosen {
            Chosen::Direct(wire) => read_binding(wire?).await,
            Chosen::Ready(leg) => leg,
        }
    }

    pub(super) async fn lookup(
        self: &Arc<Self>,
        target: &PairingTarget,
        attempt: PairingStart,
    ) -> PairingStatus {
        if attempt.target != target.key || target.key == self.identity.public_key() {
            return PairingStatus::Unknown;
        }
        let Ok(Some(PairingRecord::Matched(receipt))) = self
            .call(move |store| store.pairing_record(attempt.target))
            .await
        else {
            return PairingStatus::Unknown;
        };
        if receipt.start != attempt {
            return PairingStatus::Unknown;
        }
        let outcome = tokio::select! {
            biased;
            () = self.work.stopping() => return PairingStatus::Unknown,
            outcome = self.query_status(target, receipt) => outcome,
        };
        match outcome {
            Ok(Outcome::Granted {
                target_key,
                machine_id,
            }) if target_key == *receipt.start.target.as_bytes() => {
                if self.commit(receipt, machine_id, None).await.is_ok() {
                    PairingStatus::Granted
                } else {
                    PairingStatus::Unknown
                }
            }
            Ok(Outcome::NotGranted) => {
                if self
                    .replace(PairingRecord::Matched(receipt), None)
                    .await
                    .is_ok()
                {
                    PairingStatus::NotGranted
                } else {
                    PairingStatus::Unknown
                }
            }
            _ => PairingStatus::Unknown,
        }
    }

    async fn query_status(
        self: &Arc<Self>,
        target: &PairingTarget,
        receipt: PairingReceipt,
    ) -> Result<Outcome, PairingFailure> {
        let admission = Admission::Status(receipt);
        let mut wire = match self.direct(target, &admission).await {
            Ok(wire) => wire,
            Err(PairingFailure::Transport) => {
                let (control, signer) = self.opener(target).ok_or(PairingFailure::Transport)?;
                self.relay(control, signer.as_ref(), &admission)
                    .await
                    .map_err(|error| match error {
                        RelayLegFailure::Pairing(error) => error,
                        RelayLegFailure::RetryAfter(_) => PairingFailure::Transport,
                    })?
            }
            Err(error) => return Err(error),
        };
        let deadline = Instant::now() + Duration::from_secs(STATUS_FIRST_REQUEST_S);
        timeout_at(deadline, async {
            self.admit(&admission).await?;
            wire.send(Frame::Status(receipt.attempt), deadline).await?;
            let Some(Frame::Result(outcome)) = wire.receive().await? else {
                return Err(PairingFailure::Protocol);
            };
            // Status is exactly one question and one answer. An extra frame is
            // a violation even if the first answer looked like a valid grant.
            if wire.has_buffered_frame_bytes() || wire.receive().await?.is_some() {
                return Err(PairingFailure::Protocol);
            }
            Ok(outcome)
        })
        .await
        .map_err(|_| PairingFailure::Expired)?
    }
}

async fn read_binding(mut wire: Wire) -> LegResult {
    let Some(Frame::Window(binding)) = wire.receive().await? else {
        return Err(PairingFailure::Protocol);
    };
    Ok(Leg {
        wire,
        binding,
        commit: None,
    })
}

impl<S: RemotePairingStore> Context<S> {
    fn pending_side_b(&self, peer: PublicKey) -> Option<Arc<Active>> {
        if self.work.is_stopped() {
            return None;
        }
        self.active
            .slots
            .lock()
            .ok()?
            .targets
            .get(&peer)
            .filter(|active| active.relay_allowed && active.pending())
            .cloned()
    }
}

#[async_trait]
impl<S: RemotePairingStore> TargetRelayPairing for Context<S> {
    fn current_attempt(&self, peer: PublicKey) -> Option<u64> {
        self.pending_side_b(peer).map(|active| active.generation)
    }

    async fn admit_attempt(&self, peer: PublicKey, attempt: u64) -> bool {
        let Some(active) = self
            .pending_side_b(peer)
            .filter(|active| active.generation == attempt)
        else {
            return false;
        };
        self.admit(&Admission::Start(active)).await.is_ok()
    }

    async fn accept(&self, attempt: u64, carrier: RelayCarrier, noise: NoiseSession) {
        let Some(active) = self
            .pending_side_b(noise.peer_static())
            .filter(|active| active.generation == attempt)
        else {
            return;
        };
        let wire = Wire::new(carrier, noise, Session::Ceremony(Mode::TargetRelay));
        let ready = async {
            let Ok(mut leg) = read_binding(wire).await else {
                return;
            };
            if leg.binding.class == active.start.class {
                let Ok(Some(Frame::Commit(commit))) = leg.wire.receive().await else {
                    return;
                };
                leg.commit = Some(commit);
            }
            if active.incoming.send(Ok(leg)).await.is_ok() {
                // Keep the provisional responder hold until the coordinator
                // picks this leg or drops it in favor of authenticated direct.
                active.relay_end.cancelled().await;
            }
        };
        tokio::select! {
            biased;
            () = active.cancel.cancelled() => {},
            () = active.relay_end.cancelled() => {},
            _ = timeout_at(active.deadline.min(Instant::now() + Duration::from_secs(HOLD_S)), ready) => {},
        }
    }
}
