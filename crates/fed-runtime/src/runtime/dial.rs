use super::*;
use cortexkit_fed_client::control::RelayControlError;
use cortexkit_fed_client::dial::{
    connect_direct_candidate, request_admitted_relay_grant, DialError,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::{future::Future, pin::Pin};

pub(super) const DIRECT_DIAL_STAGGER: Duration = Duration::from_millis(300);
const MAX_IN_FLIGHT_DIRECT_DIALS: usize = 3;
pub(super) const DIRECT_DIAL_HEAD_START: Duration = Duration::from_secs(2);

#[derive(Default)]
struct DialSweep {
    winner: Option<RawConnection>,
    attempted: Vec<usize>,
    /// The service refused the relay for now, and when it may be asked again.
    relay_retry_after: Option<Duration>,
}

struct DialLegs {
    keypair: Arc<DeviceKeypair>,
    store: Arc<FedStore>,
    peer_key: PublicKey,
    peer_name: String,
    admission: Arc<PeerAdmission>,
    shutdown: CancellationToken,
}

impl DialLegs {
    async fn direct(
        &self,
        index: usize,
        candidate: &DirectCandidate,
    ) -> (usize, Result<Option<RawConnection>, DialError>) {
        let addr = candidate
            .addr
            .as_deref()
            .expect("direct candidate has an address");
        let attempt_id = mint_connection_attempt_id();
        let Some(hub_attempt) = hub_sessions::capture_hub_attempt(&self.store, self.peer_key).await
        else {
            return (index, Ok(None));
        };
        let connected = connect_direct_candidate(
            self.keypair.clone(),
            self.peer_key,
            addr,
            ConnectionManager::dial_admitted_async(&self.store, self.peer_key, &self.admission),
        )
        .await;
        let peer_name = &self.peer_name;
        let kind = candidate.kind;
        let result = match connected {
            Ok((stream, noise)) => {
                tracing::info!(target: "runtime", peer_id = %self.peer_key.fingerprint(),
                    name = %peer_name, candidate = ?kind, address = %addr,
                    "connected to a peer directly");
                let remote_endpoint = stream
                    .peer_addr()
                    .map(RemoteEndpoint::Outbound)
                    .unwrap_or(RemoteEndpoint::Unknown);
                Ok(Some(RawConnection {
                    stream: Box::new(stream),
                    noise,
                    local_attempt_id: Some(attempt_id),
                    source: candidate.source,
                    carrier: CarrierKind::Tcp,
                    remote_endpoint,
                    hub_attempt,
                }))
            }
            Err(DialError::NotAdmitted) => Err(DialError::NotAdmitted),
            Err(error) => {
                tracing::debug!(target: "runtime", peer_id = %self.peer_key.fingerprint(),
                    name = %peer_name, candidate = ?kind, address = %addr, %error,
                    "direct dial to a peer failed");
                Ok(None)
            }
        };
        (index, result)
    }

    /// The second value is the time that the service names when this computer
    /// has asked for relays too often.
    async fn relay(
        &self,
        control: &RelayControlHandle,
        source: CandidateSource,
    ) -> (Result<Option<RawConnection>, DialError>, Option<Duration>) {
        let attempt_id = mint_connection_attempt_id();
        let peer_name = &self.peer_name;
        let ticket = match request_admitted_relay_grant(control, self.peer_key, || {
            ConnectionManager::dial_admitted_async(&self.store, self.peer_key, &self.admission)
        })
        .await
        {
            Ok(ticket) => ticket,
            Err(DialError::NotAdmitted) => return (Err(DialError::NotAdmitted), None),
            Err(DialError::Grant(RelayControlError::Refused {
                code,
                retry_after_ms: Some(retry_after_ms),
                ..
            })) if code == "rate_limited" => {
                return (Ok(None), Some(Duration::from_millis(retry_after_ms)));
            }
            Err(error) if self.admission.unpaired_there() => {
                tracing::debug!(target: "runtime", peer_id = %self.peer_key.fingerprint(),
                    name = %peer_name, %error, "could not get a relay grant for a peer");
                return (Ok(None), None);
            }
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %self.peer_key.fingerprint(),
                    name = %peer_name, %error,
                    "could not get a relay grant for a peer");
                return (Ok(None), None);
            }
        };
        let pipe_id = ticket.grant().pipe_id.clone();
        let mut diagnostics = crate::rdv_relay::RelayDiagnostics::new(
            Some(&self.store),
            &ticket,
            self.shutdown.clone(),
        );
        let raw = ConnectionManager::relay_ticket_to_raw_checked(
            &self.keypair,
            &self.store,
            self.peer_key,
            ticket,
            (Some(attempt_id), source),
            None,
            &self.admission,
            &mut diagnostics,
        )
        .await;
        if raw.is_some() {
            tracing::info!(target: "runtime", peer_id = %self.peer_key.fingerprint(),
                name = %peer_name, %pipe_id,
                "connected to a peer through the relay");
        }
        (Ok(raw), None)
    }
}

impl CandidateSet {
    async fn refresh_async(shared: &Arc<Shared>, peer: &Peer, live_offers: &[LiveOffer]) -> Self {
        let shared = Arc::clone(shared);
        let peer = peer.clone();
        let live_offers = live_offers.to_vec();
        run_blocking("candidate refresh", move || {
            Self::refresh(&shared, &peer, &live_offers)
        })
        .await
        .unwrap_or_default()
    }
    fn refresh(shared: &Shared, peer: &Peer, live_offers: &[LiveOffer]) -> Self {
        Self::refresh_at(shared, peer, live_offers, unix_now_ms())
    }

    fn refresh_at(shared: &Shared, peer: &Peer, live_offers: &[LiveOffer], now_ms: u64) -> Self {
        Self::refresh_with_clocks(
            shared,
            peer,
            live_offers,
            now_ms,
            tokio::time::Instant::now(),
        )
    }

    pub(super) fn refresh_with_clocks(
        shared: &Shared,
        peer: &Peer,
        live_offers: &[LiveOffer],
        now_ms: u64,
        now: tokio::time::Instant,
    ) -> Self {
        let mut set = Self::default();
        if let Some(address) = &peer.address {
            set.direct.push(DirectCandidate {
                source: CandidateSource::StaticProfile,
                kind: DirectCandidateKind::StaticProfile,
                provenance: None,
                addr: Some(address.clone()),
            });
        }

        // Freshness is judged one candidate at a time, each against its own
        // receipt anchor. Planning then sees every fresh candidate together, so
        // an address known both from the store and from a live offer is dialled
        // once. Stored candidates go first, keeping the order they had when
        // each source was planned on its own.
        //
        // Age is measured on this machine's clock only. A stored candidate is
        // aged from the wall-clock time it was received; a live offer from 0,
        // with its monotonic elapsed time as "now". Either way the age is
        // compared with the lifetime the server granted (`expires_at -
        // observed_at`), so a constant offset between the server's clock and
        // ours cannot make a candidate look fresh or stale.
        let mut fresh = Vec::new();
        let mut sources = Vec::new();
        match shared.store.rdv_candidates_with_timing(peer.public_key) {
            Ok(candidates) => {
                for (candidate, received_at_ms) in candidates {
                    if candidate_is_fresh(&candidate, received_at_ms, now_ms) {
                        fresh.push(candidate);
                        sources.push(CandidateSource::PersistedDiscovery);
                    }
                }
            }
            Err(e) => tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                name = %peer.name, error = %e,
                "could not load the persisted rendezvous candidates of a peer"),
        }

        for offer in live_offers {
            let age_ms = now
                .saturating_duration_since(offer.received_at)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            if candidate_is_fresh(&offer.candidate, 0, age_ms) {
                fresh.push(offer.candidate.clone());
                sources.push(CandidateSource::LiveOffer);
            }
        }

        let verified = shared.roster.effective_verified(peer.public_key);
        let planned = plan_rendezvous_candidates(&fresh, &sources, verified);
        #[cfg(feature = "fault-hooks")]
        let planned = append_test_loopback_candidates(planned, &fresh, &sources, verified);
        set.direct.extend(planned);
        set
    }
}

/// How long the older of two sessions with a peer has to answer an echo request
/// before the new one takes its place. The new one waits meanwhile, and a peer
/// allows at least 10 seconds for its first answer there.
const OLDER_ECHO_WAIT: Duration = Duration::from_secs(2);

/// An older session without `echo-v1` counts as answering if a frame came from
/// the peer within this time. A peer sends one every 15 seconds.
const HEARD_LATELY: Duration = Duration::from_secs(20);

/// How long the goodbye of a replaced session may hold up the new one.
const REPLACED_GOODBYE_WAIT: Duration = Duration::from_secs(2);

/// A new session's clock: the peer's hello has just arrived.
pub(super) fn just_heard() -> Arc<LastHeard> {
    Arc::new(LastHeard::new(sleep_clock()))
}

/// How the wait for the recovery on a session ended.
enum RecoveryWait {
    Ended(ReconcileResult),
    /// The peer's other connection takes the session's place. The recovery was
    /// cut off, so it says nothing about the changes that it asked about.
    Replaced(Box<PreparedSession>),
}

/// Do `work` while `recovery` goes on, and note in `ended` if it ends meanwhile.
async fn alongside<T>(
    mut recovery: Pin<&mut impl Future<Output = ReconcileResult>>,
    ended: &mut Option<ReconcileResult>,
    work: impl Future<Output = T>,
) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = recovery.as_mut(), if ended.is_none() => *ended = Some(result),
            done = &mut work => return done,
        }
    }
}

/// Which of two sessions with one peer stays: the older `session` is the first.
fn session_winner(session: &ActivePeerSession, prepared: &PreparedSession) -> SessionWinner {
    choose_session_winner(&session.candidate, &prepared.candidate).unwrap_or(SessionWinner::First)
}

fn session_end(ended: Result<CloseReason, tokio::task::JoinError>) -> CloseReason {
    ended.unwrap_or_else(|error| CloseReason::Transport {
        what: format!("session task failed: {error}"),
    })
}

/// Reachability-scoped dial permission (design v2.1 §5.4). A device may dial a
/// peer's discovered PUBLIC or LAN candidate regardless of pubkey order; only
/// relay establishment is reserved for the lower-pubkey (preferred) initiator,
/// because a relay pipe is a paid resource with exactly one opener. Static
/// profile addresses stay always-dialable (phase-2 behavior). The no-eviction
/// safety property on a simultaneous double-win is owned entirely by the
/// handshake-time single-session arbitration (`choose_session_winner`), so
/// dial-time self-restraint is unnecessary for correctness — the earlier
/// sole-initiator gate only forced NAT'd-lower + public-higher pairs onto the
/// relay path when a direct path was physically available.
pub(super) fn dial_permitted(kind: DirectCandidateKind, may_initiate_relay: bool) -> bool {
    match kind {
        DirectCandidateKind::StaticProfile => true,
        DirectCandidateKind::Rendezvous(CandidateKind::Public | CandidateKind::Lan) => true,
        DirectCandidateKind::Rendezvous(CandidateKind::Relay) => may_initiate_relay,
    }
}

pub(super) fn filter_dialable_candidates(
    set: &CandidateSet,
    may_initiate_relay: bool,
    winning_transport: Option<CandidateSource>,
) -> Vec<DirectCandidate> {
    let mut candidates = set
        .direct
        .iter()
        .filter(|candidate| dial_permitted(candidate.kind, may_initiate_relay))
        .cloned()
        .collect::<Vec<_>>();
    candidates.sort_by_key(|candidate| {
        let class_rank = match candidate.kind {
            DirectCandidateKind::StaticProfile => 0,
            DirectCandidateKind::Rendezvous(CandidateKind::Lan) => 1,
            DirectCandidateKind::Rendezvous(CandidateKind::Public) => 2,
            DirectCandidateKind::Rendezvous(CandidateKind::Relay) => 3,
        };
        let provenance_rank = match candidate.provenance {
            Some(CandidateProvenance::Observed) | None => 0,
            Some(CandidateProvenance::SelfReported) => 1,
        };
        let winner_rank =
            winning_transport.map_or(0, |preferred| u8::from(candidate.source != preferred));
        (class_rank, provenance_rank, winner_rank)
    });
    candidates
}

pub(super) fn candidate_is_fresh(candidate: &Candidate, received_at_ms: u64, now_ms: u64) -> bool {
    let Ok(observed_at_ms) = candidate.observed_at_ms.as_str().parse::<u64>() else {
        return false;
    };
    let Ok(expires_at_ms) = candidate.expires_at_ms.as_str().parse::<u64>() else {
        return false;
    };
    let lifetime_ms = expires_at_ms.saturating_sub(observed_at_ms);
    // A receipt time later than `now_ms` is refused, which catches a clock that jumped
    // forward and then back. A clock that moved backwards across a restart without
    // leaving a future receipt time makes a stored candidate look younger than it is,
    // and nothing here can tell.
    now_ms
        .checked_sub(received_at_ms)
        .is_some_and(|age| age < lifetime_ms)
}

/// Plan dial attempts over every fresh rendezvous candidate at once.
/// `sources[i]` says where `fresh[i]` came from.
///
/// `DialPlan` drops a candidate whose kind and address an earlier attempt
/// already covers, so planning both sources together dials such an address
/// once. The attempt it keeps is the first in input order among the
/// candidates with its kind, provenance and address, and it takes that
/// candidate's source.
pub(super) fn plan_rendezvous_candidates(
    fresh: &[Candidate],
    sources: &[CandidateSource],
    peer_verified: bool,
) -> Vec<DirectCandidate> {
    debug_assert_eq!(fresh.len(), sources.len());
    #[cfg(test)]
    count_dial_plan_build();
    let plan = DialPlan::new(
        fresh,
        peer_verified,
        &crate::rdv_control::own_private_subnets().borrow(),
        DIRECT_CANDIDATE_BUDGET.as_millis() as u64,
    );
    plan.attempts()
        .iter()
        .map(|attempt| {
            let source = planned_attempt_source(attempt, fresh, sources);
            debug_assert!(
                source.is_some(),
                "every planned attempt comes from a fresh candidate"
            );
            DirectCandidate {
                source: source.unwrap_or(CandidateSource::PersistedDiscovery),
                kind: DirectCandidateKind::Rendezvous(attempt.kind),
                provenance: Some(attempt.provenance),
                addr: attempt.addr.map(|addr| addr.to_string()),
            }
        })
        .collect()
}

/// In the isolated three-computer rig, each computer has a loopback home.
/// A newly paired computer can dial that home from a signed device list
/// without waiting for a new offer after it accepts the pairing.
#[cfg(feature = "fault-hooks")]
fn append_test_loopback_candidates(
    mut attempts: Vec<DirectCandidate>,
    fresh: &[Candidate],
    sources: &[CandidateSource],
    peer_verified: bool,
) -> Vec<DirectCandidate> {
    if !peer_verified
        || !std::env::var("CK_CALLOSUM_TEST_LOOPBACK_CANDIDATES").is_ok_and(|value| value == "1")
    {
        return attempts;
    }
    for (candidate, source) in fresh.iter().zip(sources) {
        if !matches!(
            source,
            CandidateSource::LiveOffer | CandidateSource::PersistedDiscovery
        ) || candidate.kind != CandidateKind::Public
            || candidate.provenance != CandidateProvenance::Observed
        {
            continue;
        }
        let Some(address) = candidate
            .addr
            .as_deref()
            .and_then(|address| address.parse::<std::net::SocketAddrV4>().ok())
            .filter(|address| {
                *address.ip() == std::net::Ipv4Addr::LOCALHOST && address.port() != 0
            })
        else {
            continue;
        };
        let address = address.to_string();
        if !attempts
            .iter()
            .any(|attempt| attempt.addr.as_deref() == Some(&address))
        {
            attempts.push(DirectCandidate {
                source: *source,
                kind: DirectCandidateKind::Rendezvous(candidate.kind),
                provenance: Some(candidate.provenance),
                addr: Some(address),
            });
        }
    }
    attempts
}

/// The source of the first fresh candidate that matches a planned attempt.
fn planned_attempt_source(
    attempt: &fed_core::rdv::DialAttempt,
    fresh: &[Candidate],
    sources: &[CandidateSource],
) -> Option<CandidateSource> {
    fresh
        .iter()
        .zip(sources)
        .find(|(candidate, _)| {
            let addr = candidate
                .addr
                .as_deref()
                .map(|addr| addr.parse::<std::net::SocketAddr>().ok());
            candidate.kind == attempt.kind
                && candidate.provenance == attempt.provenance
                && addr == attempt.addr.map(Some)
        })
        .map(|(_, source)| *source)
}

#[cfg(test)]
fn count_dial_plan_build() {
    DIAL_PLAN_BUILDS.with(|builds| builds.set(builds.get() + 1));
}

#[cfg(test)]
pub(super) fn dial_plan_builds() -> usize {
    DIAL_PLAN_BUILDS.with(std::cell::Cell::get)
}

/// Plan the fresh members of one source's candidates, as a candidate refresh
/// does. Tests use it to check freshness and planning without a store.
#[cfg(test)]
pub(super) fn rendezvous_direct_candidates(
    candidates: &[Candidate],
    peer_verified: bool,
    source: CandidateSource,
    received_at_ms: u64,
    now_ms: u64,
) -> Vec<DirectCandidate> {
    let fresh = candidates
        .iter()
        .filter(|candidate| candidate_is_fresh(candidate, received_at_ms, now_ms))
        .cloned()
        .collect::<Vec<_>>();
    let sources = vec![source; fresh.len()];
    plan_rendezvous_candidates(&fresh, &sources, peer_verified)
}

impl RawConnection {
    pub(super) fn accepted_tcp(
        stream: BoxedSessionStream,
        noise: NoiseSession,
        remote_endpoint: RemoteEndpoint,
        hub_attempt: HubHelloAttempt,
    ) -> Self {
        Self {
            stream,
            noise,
            local_attempt_id: None,
            source: CandidateSource::StaticProfile,
            carrier: CarrierKind::Tcp,
            remote_endpoint,
            hub_attempt,
        }
    }
}

#[cfg(test)]
fn count_manager_blocking_hop() {
    MANAGER_BLOCKING_HOPS.with(|hops| hops.set(hops.get() + 1));
}

#[cfg(test)]
pub(super) fn manager_blocking_hops() -> usize {
    MANAGER_BLOCKING_HOPS.with(std::cell::Cell::get)
}

pub(super) fn classify_dial_control(command: PeerControl) -> DialControlAction {
    match command {
        PeerControl::RelayGrant(ticket) => DialControlAction::ConnectRelay(ticket),
        command => DialControlAction::Retry(command),
    }
}

fn relay_attempt_failure(error: &RelayDialError) -> RelayAttemptOutcome {
    match error {
        RelayDialError::BadGrant(_) => RelayAttemptOutcome::Failure {
            class: "bad_grant".to_string(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: None,
        },
        RelayDialError::WebSocket(_) => RelayAttemptOutcome::Failure {
            class: "websocket".to_string(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: None,
        },
        RelayDialError::Protocol(_) => RelayAttemptOutcome::Failure {
            class: "protocol".to_string(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: None,
        },
        RelayDialError::Terminal(reason) => RelayAttemptOutcome::Failure {
            class: "relay_closed".into(),
            relay_close_code: (*reason
                == cortexkit_fed_client::renewal::TerminalReason::AccountDeleted)
                .then_some(4011),
            relay_refusal_site: None,
            relay_close_stage: None,
        },
        RelayDialError::RelayClosed {
            code,
            reason,
            stage,
        } => RelayAttemptOutcome::Failure {
            class: "relay_closed".to_string(),
            relay_close_code: *code,
            relay_refusal_site: reason.clone(),
            relay_close_stage: Some((*stage).to_string()),
        },
        RelayDialError::ReadyTimeout => RelayAttemptOutcome::Failure {
            class: "ready_timeout".to_string(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: Some("ready".to_string()),
        },
        RelayDialError::Pop(_) | RelayDialError::PopProvider(_) => RelayAttemptOutcome::Failure {
            class: "pop".to_string(),
            relay_close_code: None,
            relay_refusal_site: None,
            relay_close_stage: None,
        },
        RelayDialError::Noise(_) | RelayDialError::NoiseProvider(_) => {
            RelayAttemptOutcome::Failure {
                class: "noise".to_string(),
                relay_close_code: None,
                // `TransportError::WsClosed` retains only the close code after the
                // relay is ready, so there is no site to fabricate for this stage.
                relay_refusal_site: None,
                relay_close_stage: Some("noise".to_string()),
            }
        }
    }
}

pub(super) fn link_has_live_session_without_manager_owner(
    active: &Option<ActivePeerSession>,
    link: &PeerLinkHandle,
) -> bool {
    active.is_none() && link.current().is_some()
}

fn log_interrupted_drain(peer: &Peer) {
    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(), name = %peer.name,
        "roster drain of a peer interrupted by shutdown; fencing without cancelling ledgered work");
}

fn local_bye_reason(mut reason: CloseReason, wire_code: &str, local_code: &str) -> CloseReason {
    // The device learns that its pairing ended; local health still sees the
    // reason for the authority change, not the device's recovery instruction.
    if let CloseReason::LocalBye { code } | CloseReason::LocalClose { code } = &mut reason {
        if wire_code != local_code && code == wire_code {
            *code = local_code.to_owned();
        }
    }
    reason
}

impl ConnectionManager {
    pub(super) fn preparation_context(&self) -> SessionPreparation {
        SessionPreparation {
            shared: Arc::clone(&self.runtime.shared),
            peer: Arc::clone(&self.runtime.peer),
            admission: Arc::clone(&self.runtime.admission),
            execution_budget: Arc::clone(&self.link.execution_budget),
            share_slot: Arc::clone(&self.link.share_slot),
            #[cfg(test)]
            before_hello: Arc::clone(&self.before_hello),
        }
    }

    pub(super) fn start_preparation(&mut self, raw: RawConnection) {
        if self.preparations.len() >= MAX_PENDING_PREPARATIONS {
            tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                name = %self.peer().name, carrier = ?raw.carrier,
                "refusing connection: per-peer pending hello limit reached");
            return;
        }
        let context = self.preparation_context();
        let shutdown = context.shared.shutdown.clone();
        let membership = context.admission.membership_token();
        let tombstone = context.admission.tombstone_token();
        let is_outbound = raw.noise.is_initiator();
        let task = self.preparations.spawn(async move {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => None,
                () = membership.cancelled() => None,
                () = tombstone.cancelled() => None,
                prepared = context.prepare_session(raw) => prepared,
            }
        });
        if is_outbound {
            self.outbound_preparations.insert(task.id());
        }
        #[cfg(test)]
        self.test_preparation_count
            .store(self.preparations.len(), Ordering::SeqCst);
    }

    pub(super) fn finish_preparation(
        &mut self,
        joined: PreparationResult,
    ) -> Option<PreparedSession> {
        #[cfg(test)]
        self.test_preparation_count
            .store(self.preparations.len(), Ordering::SeqCst);
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        self.outbound_preparations.remove(&id);
        match joined {
            Ok((_, prepared))
                if !self.runtime.shared.shutdown.is_cancelled() && !self.withdrawn =>
            {
                if prepared.is_some() {
                    self.attempted_dial_endpoints.clear();
                }
                prepared
            }
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, %error,
                    "hello preparation task failed");
                None
            }
        }
    }

    pub(super) async fn cancel_preparations(&mut self) {
        // Abort and drain also discard completed results. A removed or
        // partitioned peer must not inherit a hello from its previous lifetime.
        #[cfg(not(test))]
        self.preparations.shutdown().await;
        #[cfg(test)]
        {
            self.preparations.abort_all();
            while self.preparations.join_next().await.is_some() {
                self.test_preparation_count
                    .store(self.preparations.len(), Ordering::SeqCst);
            }
        }
        self.outbound_preparations.clear();
        self.attempted_dial_endpoints.clear();
    }

    #[cfg(test)]
    pub(super) async fn prepare_session(&self, raw: RawConnection) -> Option<PreparedSession> {
        self.preparation_context().prepare_session(raw).await
    }

    pub(super) async fn start_relay_dial(&mut self, ticket: RelayGrantTicket) {
        let pipe = ticket.grant().pipe_id.clone();
        let refusal = if self.relay_pipes.values().any(|pending| pending == &pipe) {
            Some("pipe already has an in-flight redemption")
        } else if self.relay_pipes.len() >= MAX_PENDING_RELAY_DIALS {
            Some("per-peer pending relay dial limit reached")
        } else {
            None
        };
        if let Some(reason) = refusal {
            tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                name = %self.peer().name, pipe_id = %pipe, detail = reason,
                "refusing relay grant");
            Self::record_relay_cancelled(&self.runtime.shared.store, &ticket, reason).await;
            return;
        }
        if !Self::dial_admitted_async(
            &self.runtime.shared.store,
            self.peer().public_key,
            &self.runtime.admission,
        )
        .await
        {
            if let Some(hub) = self.runtime.shared.remote_pairing.get() {
                let key = self.peer().public_key;
                if hub.redeem(&ticket, key).await {
                    hub.accept_relay(ticket, key);
                    return;
                }
            }
            // An account device this computer doesn't trust (unpaired, revoked
            // or tombstoned) still gets relay grants from the rendezvous when
            // it asks for a pipe. Record the refusal so the attempt row doesn't
            // read as abandoned mid-dial, and say so once per peer: the device
            // keeps asking every minute or two until it drops this computer.
            if !self.relay_refusal_logged {
                self.relay_refusal_logged = true;
                tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, pipe_id = %pipe,
                    "refusing relay grant: this device isn't paired here, or is revoked; later grants from it are refused quietly");
            } else {
                tracing::debug!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, pipe_id = %pipe,
                    "refusing relay grant: device not admitted");
            }
            Self::record_relay_cancelled(&self.runtime.shared.store, &ticket, "not_admitted").await;
            return;
        }
        // A grant describes the other side's need to connect, not proof that
        // our existing session is dead. Redemption must not hold up accepts,
        // controls or activation; completed transports arbitrate in the manager.
        let (dial, diagnostics_done) =
            self.relay_grant_to_raw(ticket, None, CandidateSource::LiveOffer);
        let shutdown = self.runtime.shared.shutdown.clone();
        let membership = self.runtime.admission.membership_token();
        let tombstone = self.runtime.admission.tombstone_token();
        let cancel = self.relay_cancel.clone();
        let task = self.relay_dials.spawn(async move {
            tokio::select! {
                biased;
                () = async {
                    tokio::select! {
                        () = shutdown.cancelled() => {},
                        () = membership.cancelled() => {},
                        () = tombstone.cancelled() => {},
                        () = cancel.cancelled() => {},
                    }
                } => {
                    // Dropping the dial queued cancellation. Bound the join
                    // here, never on a successful connection's handoff.
                    if let Some(done) = diagnostics_done {
                        let _ = tokio::time::timeout(
                            crate::rdv_relay::RELAY_DIAGNOSTIC_SHUTDOWN_GRACE,
                            done.cancelled(),
                        ).await;
                    }
                    None
                },
                raw = dial => raw,
            }
        });
        self.relay_pipes.insert(task.id(), pipe);
    }

    pub(super) async fn record_relay_cancelled(
        store: &Arc<FedStore>,
        ticket: &RelayGrantTicket,
        reason: &str,
    ) {
        if let Some(row_id) = ticket.receipt().relay_attempt_row_id() {
            let store = Arc::clone(store);
            let class = reason.to_string();
            let result = run_blocking("relay refusal stamp", move || {
                store.rdv_finish_relay_attempt(
                    row_id,
                    RelayAttemptOutcome::Failure {
                        class,
                        relay_close_code: None,
                        relay_refusal_site: None,
                        relay_close_stage: None,
                    },
                )
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                tracing::warn!(target: "runtime", pipe_id = %ticket.grant().pipe_id,
                    error = ?result,
                    "could not record cancelled or refused relay attempt");
            }
        }
    }

    fn finish_relay_dial(&mut self, joined: RelayDialResult) -> Option<RawConnection> {
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        self.relay_pipes.remove(&id);
        match joined {
            Ok((_, raw)) => {
                if self.runtime.shared.shutdown.is_cancelled()
                    || self.withdrawn
                    || !self.runtime.admission.new_session_allowed()
                {
                    None
                } else {
                    raw
                }
            }
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, %error,
                    "relay dial task failed");
                None
            }
        }
    }

    pub(super) async fn cancel_pending_connections(&mut self) {
        self.cancel_preparations().await;
        self.relay_cancel.cancel();
        while let Some(joined) = self.relay_dials.join_next_with_id().await {
            self.finish_relay_dial(joined);
        }
        self.relay_cancel = CancellationToken::new();
    }

    pub(super) fn new(runtime: PeerRuntime) -> Self {
        let link = PeerLink::new(&runtime);
        Self {
            runtime,
            link,
            backoff: DIAL_BACKOFF_INITIAL,
            live_offers: Vec::new(),
            winning_transport: None,
            has_connected_before: false,
            withdrawn: false,
            refused_for_now: AtomicBool::new(false),
            refused_backoff: StdMutex::new(DIAL_BACKOFF_INITIAL),
            lost_in_activation: AtomicBool::new(false),
            restore_hold_logged: false,
            relay_dials: tokio::task::JoinSet::new(),
            relay_pipes: HashMap::new(),
            relay_cancel: CancellationToken::new(),
            relay_refusal_logged: false,
            preparations: tokio::task::JoinSet::new(),
            outbound_preparations: HashSet::new(),
            attempted_dial_endpoints: Vec::new(),
            came_online: false,
            relay_retry_after: None,
            relay_limit_logged: false,
            local_subnets: crate::rdv_control::own_private_subnets().subscribe(),
            #[cfg(test)]
            test_preparation_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            before_hello: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_recovery: StdMutex::new(None),
            #[cfg(test)]
            before_final_activation_scan: StdMutex::new(None),
            #[cfg(test)]
            activation_buffered: None,
            #[cfg(test)]
            activation_session_closed: None,
            #[cfg(test)]
            relay_grant_attempt: StdMutex::new(None),
            #[cfg(test)]
            enter_dormant_count: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            dormant_dial_attempts: StdMutex::new(None),
            #[cfg(test)]
            test_handshake_hash: None,
            #[cfg(test)]
            dormant_deadline_elapses_after_activation: false,
        }
    }

    #[cfg(test)]
    pub(super) fn set_before_hello_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_hello
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    pub(super) fn set_before_recovery_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    pub(super) fn set_relay_grant_attempt(
        &self,
        entered: oneshot::Sender<()>,
        result: oneshot::Receiver<Option<RawConnection>>,
    ) {
        *self
            .relay_grant_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestRelayGrantAttempt { entered, result });
    }

    /// Replace every dormant-loop dial with a fake: each attempt hands the test
    /// a result sender and waits on it, so the test decides when (and whether)
    /// the attempt completes and can count how many attempts were started.
    #[cfg(test)]
    pub(super) fn set_dormant_dial_attempts(&self, attempts: TestDormantDialAttempts) {
        *self
            .dormant_dial_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(attempts);
    }

    #[cfg(test)]
    fn test_dormant_dial_attempts(&self) -> Option<TestDormantDialAttempts> {
        self.dormant_dial_attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    #[cfg(test)]
    fn take_test_relay_grant_attempt(&self) -> Option<TestRelayGrantAttempt> {
        self.relay_grant_attempt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(super) async fn run(mut self) {
        let mut active: Option<ActivePeerSession> = None;
        let mut dormant: Option<DormantPeerState> = None;
        let mut away_restore = match self.link.restore_away_catalog().await {
            Ok(away::AwayRestore::Settled) => None,
            Ok(away::AwayRestore::RetryLater) => Some(away::AwayRestoreRetry::new()),
            Err(error) => {
                tracing::error!(target: "runtime", %error, "cannot restore peer catalog");
                self.runtime.shared.shutdown.cancel();
                return;
            }
        };
        let mut drain_deadline = None;
        loop {
            if active.is_some() || dormant.is_some() {
                // A live session brings its own catalog, which supersedes the
                // stored one.
                away_restore = None;
            }
            self.drain_control(&mut active, &mut dormant).await;
            if self.runtime.shared.shutdown.is_cancelled() {
                self.close_active_for_shutdown(active, dormant).await;
                return;
            }
            if self.withdrawn {
                return;
            }

            let peer = self.peer();
            let peer_name = peer.name.clone();
            let mut unreadable = false;
            let membership_status = match self.turn_gate_async().await {
                TurnGate::Tombstoned => {
                    self.cancel_pending_connections().await;
                    self.close_active_for_tombstone(&mut active, &mut dormant)
                        .await;
                    self.runtime.shared.health.set_for_peer(
                        self.peer().public_key,
                        &peer_name,
                        health::TUNNEL_TOMBSTONED,
                    );
                    tokio::select! {
                        () = sleep(TOMBSTONED_BACKOFF) => {},
                        Some(command) = self.runtime.control_rx.recv() => {
                            self.apply_control(command, &mut active, &mut dormant).await;
                        }
                        () = self.runtime.shared.shutdown.cancelled() => {
                            self.close_active_for_shutdown(active, dormant).await;
                            return;
                        }
                    }
                    continue;
                }
                TurnGate::RestoreUnconfirmed => {
                    // The hold for a copy concerns every device and is logged once, at the start.
                    let restored = !self.runtime.shared.roster.held_for_copy();
                    if restored && !std::mem::replace(&mut self.restore_hold_logged, true) {
                        tracing::warn!(target: "runtime",
                            peer_id = %self.peer().public_key.fingerprint(),
                            "a peer came back with a trust backup or an older copy of the store and stays refused until the account's registry lists it or it is paired again");
                    }
                    self.cancel_pending_connections().await;
                    self.close_active_for_roster(&mut active, &mut dormant)
                        .await;
                    self.runtime.shared.health.set_for_peer(
                        self.peer().public_key,
                        &peer_name,
                        health::TUNNEL_RESTORE_UNCONFIRMED,
                    );
                    tokio::select! {
                        () = sleep(TOMBSTONED_BACKOFF) => {},
                        Some(command) = self.runtime.control_rx.recv() => {
                            self.apply_control(command, &mut active, &mut dormant).await;
                        }
                        () = self.runtime.shared.shutdown.cancelled() => {
                            self.close_active_for_shutdown(active, dormant).await;
                            return;
                        }
                    }
                    continue;
                }
                TurnGate::Unreadable if active.is_none() => {
                    self.wait_for_readable_store(&mut active, &mut dormant)
                        .await;
                    continue;
                }
                // The session was let in by an answer that did come. Every new
                // connection asks the store once more before it is let in.
                TurnGate::Unreadable => {
                    unreadable = true;
                    PeerMembershipStatus::Allowed
                }
                TurnGate::Membership(status) => status,
            };
            if !(membership_status == PeerMembershipStatus::Allowed
                || (membership_status == PeerMembershipStatus::Leaving && active.is_some()))
            {
                self.cancel_pending_connections().await;
                self.close_active_for_roster(&mut active, &mut dormant)
                    .await;
                let tunnel = match membership_status {
                    PeerMembershipStatus::Allowed => unreachable!("allowed status handled above"),
                    PeerMembershipStatus::Unpaired => "unpaired",
                    PeerMembershipStatus::Removed => health::TUNNEL_TOMBSTONED,
                    PeerMembershipStatus::Leaving
                    | PeerMembershipStatus::Refused
                    | PeerMembershipStatus::Unreadable => FED_SUSPENDED_BYE,
                };
                self.runtime
                    .shared
                    .health
                    .set_for_peer(self.peer().public_key, &peer_name, tunnel);
                tokio::select! {
                    () = sleep(TOMBSTONED_BACKOFF) => {}
                    Some(command) = self.runtime.control_rx.recv() => {
                        self.apply_control(command, &mut active, &mut dormant).await;
                    }
                    () = self.runtime.shared.shutdown.cancelled() => {
                        self.close_active_for_shutdown(active, dormant).await;
                        return;
                    }
                }
                continue;
            }

            if let Some(state) = dormant.take() {
                match self.run_dormant_turn(state).await {
                    DormantTransition::Remain(state) => dormant = Some(state),
                    DormantTransition::Promoted(session) => {
                        self.install_active_session(&mut active, session)
                    }
                    DormantTransition::Cleared => {}
                    DormantTransition::Shutdown => {
                        self.cancel_pending_connections().await;
                        return;
                    }
                }
                continue;
            }

            if active.is_none() {
                if away_restore
                    .as_ref()
                    .is_some_and(away::AwayRestoreRetry::due)
                {
                    match self.link.restore_away_catalog().await {
                        Ok(away::AwayRestore::Settled) => away_restore = None,
                        Ok(away::AwayRestore::RetryLater) => {
                            if let Some(retry) = away_restore.as_mut() {
                                retry.back_off();
                            }
                        }
                        Err(error) => {
                            tracing::error!(target: "runtime", %error,
                                "cannot restore peer catalog");
                            self.runtime.shared.shutdown.cancel();
                            return;
                        }
                    }
                }
                // If `active` is still `None` here, the earlier code did not
                // reuse a dormant session. When the retry/backoff logic below
                // later grants relay access, this path will create a fresh
                // active session instead of reactivating the old one.
                debug_assert!(
                    dormant.is_none(),
                    "dormant state must be handled before active acquisition"
                );
                // After activation, the manager must either continue holding
                // the active session or explicitly move it into the dormant slot
                // before proceeding. If `PeerLink` still has a live session
                // handle while the manager has no owner, the old session was not
                // released correctly, which can lead to opening the same relay
                // path twice.
                if link_has_live_session_without_manager_owner(&active, &self.link.session) {
                    tracing::error!(target: "runtime", name = %peer_name,
                        "a peer has no active connection but still holds a live session handle; this inconsistency can cause duplicate relay dials");
                }
                // Observe the watch before reading the plan. A move during the
                // off-thread refresh must still wake the wait that follows it.
                drop(self.local_subnets.borrow_and_update());
                let candidates = CandidateSet::refresh_async(
                    &self.runtime.shared,
                    &self.runtime.peer,
                    &self.live_offers,
                )
                .await;
                let attempt = if self.takes_activation_pause().is_some() {
                    self.sleep_after_failed_dial().await
                } else {
                    self.next_connection(&candidates).await
                };
                let raw = match attempt {
                    DialAttempt::Prepared(prepared) => {
                        self.admit_prepared(&mut active, &mut dormant, *prepared)
                            .await;
                        continue;
                    }
                    DialAttempt::Connected(raw) => *raw,
                    DialAttempt::Retry | DialAttempt::Shutdown => continue,
                    DialAttempt::Backoff => match self.sleep_after_failed_dial().await {
                        DialAttempt::Connected(raw) => *raw,
                        DialAttempt::Prepared(prepared) => {
                            self.admit_prepared(&mut active, &mut dormant, *prepared)
                                .await;
                            continue;
                        }
                        _ => continue,
                    },
                };
                self.start_preparation(raw);
                continue;
            }

            let current = active.as_mut().expect("active checked above");
            let current_carrier = current.carrier;
            let current_negotiated = current.negotiated.clone();
            let event = tokio::select! {
                joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                    ActiveEvent::Prepared(Box::new(joined.expect("preparation task set was nonempty")))
                }
                joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                    ActiveEvent::RelayDialFinished(joined.expect("relay task set was nonempty"))
                }
                event = wait_active_event(
                current,
                &mut self.runtime.accepted_rx,
                &mut self.runtime.control_rx,
                &self.runtime.shared.shutdown,
                drain_deadline,
                &self.link.admission,
                ) => event,
                () = sleep(TOMBSTONED_BACKOFF), if unreadable => continue,
            };
            match event {
                ActiveEvent::Prepared(joined) => {
                    if let Some(prepared) = self.finish_preparation(*joined) {
                        self.admit_prepared(&mut active, &mut dormant, prepared)
                            .await;
                        if !self.link.session.is_draining() {
                            drain_deadline = None;
                        }
                    }
                }
                ActiveEvent::RelayDialFinished(joined) => {
                    if let Some(raw) = self.finish_relay_dial(joined) {
                        self.start_preparation(raw);
                    }
                }
                ActiveEvent::RekeyDue(at) => {
                    self.link.admission.set_rotating(
                        &self.link.session,
                        usize::try_from(current_negotiated.peer_max_in_flight)
                            .unwrap_or(usize::MAX)
                            .max(1),
                    );
                    drain_deadline = Some(
                        at + Duration::from_millis(self.peer().ledger_dispatch_max_ms)
                            + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS),
                    );
                }
                ActiveEvent::DrainReady => {
                    drain_deadline = None;
                    let code = if current.candidate.initiator_pubkey
                        == self.runtime.shared.keypair.public()
                    {
                        FED_REKEY_BYE
                    } else {
                        FED_REKEY_NEEDED_BYE
                    };
                    let _ = current.handle.bye(code).await;
                }
                ActiveEvent::SessionClosed(reason) => {
                    drain_deadline = None;
                    tracing::info!(target: "runtime",
                        peer_id = %self.peer().public_key.fingerprint(), name = %self.peer().name,
                        carrier = ?current_carrier, reason = close_kind(&reason), detail = ?reason,
                        "session with a peer closed");
                    self.take_active_session(&mut active);
                    self.judge_bridges_beside(&reason, &current_negotiated);
                    let class = self.after_session_close(&reason, current_carrier).await;
                    if matches!(
                        class,
                        SessionCloseClass::Dormant | SessionCloseClass::Rotation
                    ) {
                        if class == SessionCloseClass::Rotation {
                            self.backoff = DIAL_BACKOFF_INITIAL;
                        }
                        dormant = Some(self.enter_dormant(current_negotiated));
                    }
                }
                ActiveEvent::Accepted(raw) => {
                    self.start_preparation(raw);
                }
                ActiveEvent::AcceptedClosed => {
                    const REASON: &str = "accepted connection channel closed";
                    self.cancel_preparations().await;
                    if let Some(active_session) = self.take_active_session(&mut active) {
                        let carrier = active_session.carrier;
                        let reason = self
                            .close_gracefully(active_session, SHUTDOWN_BYE, REASON)
                            .await;
                        self.after_session_close(&reason, carrier).await;
                    } else {
                        self.link.admission.close(REASON);
                    }
                }
                ActiveEvent::Control(command) => {
                    self.apply_control(command, &mut active, &mut dormant).await;
                }
                ActiveEvent::ControlClosed | ActiveEvent::NoticesClosed => {}
                ActiveEvent::Shutdown => {
                    self.close_active_for_shutdown(active, dormant).await;
                    return;
                }
            }
        }
    }

    pub(super) fn peer(&self) -> &Peer {
        &self.runtime.peer
    }

    /// Whether the peer was removed. `None` if the store can't say.
    fn read_tombstone(store: &FedStore, peer: &Peer, admission: &PeerAdmission) -> Option<bool> {
        if admission.is_tombstoned() {
            return Some(true);
        }
        match store.rdv_is_tombstoned(peer.public_key) {
            Ok(tombstoned) => Some(tombstoned),
            Err(e) => {
                tracing::error!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, error = %e,
                    "tombstone lookup for a peer failed");
                None
            }
        }
    }

    pub(super) fn is_tombstoned(store: &FedStore, peer: &Peer, admission: &PeerAdmission) -> bool {
        // Fail closed: a lookup error must never admit a possibly-revoked peer.
        Self::read_tombstone(store, peer, admission).unwrap_or(true)
    }

    pub(super) async fn is_tombstoned_async(
        store: &Arc<FedStore>,
        peer: &Peer,
        admission: &Arc<PeerAdmission>,
    ) -> bool {
        let store = Arc::clone(store);
        let peer = peer.clone();
        let admission = Arc::clone(admission);
        #[cfg(test)]
        count_manager_blocking_hop();
        // A failed lookup refuses, exactly as a store error does inside it.
        run_blocking("manager tombstone lookup", move || {
            Self::is_tombstoned(&store, &peer, &admission)
        })
        .await
        .unwrap_or(true)
    }

    /// The tombstone and membership checks that open every `run` turn, read in
    /// one blocking-pool hop instead of one hop each. A tombstoned peer skips
    /// the membership read, as it did when the two were separate.
    pub(super) async fn turn_gate_async(&self) -> TurnGate {
        let store = Arc::clone(&self.runtime.shared.store);
        let peer = self.peer().clone();
        let admission = Arc::clone(&self.runtime.admission);
        let origin = self.runtime.origin;
        let roster = Arc::clone(&self.runtime.shared.roster);
        #[cfg(test)]
        count_manager_blocking_hop();
        // What memory knows counts first. A failed lookup is no answer, neither
        // a store error inside it nor a panic of its task.
        run_blocking("manager turn gate lookup", move || {
            let tombstoned = Self::read_tombstone(&store, &peer, &admission);
            if tombstoned == Some(true) {
                return TurnGate::Tombstoned;
            }
            if roster.restore_unconfirmed(peer.public_key) {
                return TurnGate::RestoreUnconfirmed;
            }
            if tombstoned.is_none() {
                return TurnGate::Unreadable;
            }
            match PeerAdmission::membership_status_with_store(&store, &peer, &admission, origin) {
                PeerMembershipStatus::Unreadable => TurnGate::Unreadable,
                status => TurnGate::Membership(status),
            }
        })
        .await
        .unwrap_or(TurnGate::Unreadable)
    }

    /// The store couldn't say whether the peer may connect, and there is no
    /// session. Wait before it is asked again. A connection that comes meanwhile
    /// is closed, but the store is asked at once then, so that the peer's next
    /// one doesn't wait for this pause.
    async fn wait_for_readable_store(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        let left = dormant
            .as_ref()
            .map(|state| state.deadline.saturating_duration_since(Instant::now()));
        if left == Some(Duration::ZERO) {
            let _ = dormant.take();
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return;
        }
        let pause = left.map_or(TOMBSTONED_BACKOFF, |left| left.min(TOMBSTONED_BACKOFF));
        tokio::select! {
            () = sleep(pause) => {}
            Some(connection) = self.runtime.accepted_rx.recv() => drop(connection),
            Some(command) = self.runtime.control_rx.recv() => {
                self.apply_control(command, active, dormant).await;
            }
            // The next turn sees the shutdown first.
            () = self.runtime.shared.shutdown.cancelled() => {}
        }
    }

    pub(super) async fn dial_admitted_async(
        store: &Arc<FedStore>,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
    ) -> bool {
        let store = Arc::clone(store);
        let admission = Arc::clone(admission);
        #[cfg(test)]
        count_manager_blocking_hop();
        // A failed lookup refuses the dial, as a store error inside it does.
        run_blocking("dial admission lookup", move || {
            Self::dial_admitted(&store, peer, &admission)
        })
        .await
        .unwrap_or(false)
    }

    fn dial_admitted(store: &FedStore, peer: PublicKey, admission: &PeerAdmission) -> bool {
        if !admission.new_session_allowed() || admission.is_tombstoned() {
            return false;
        }
        match store.rdv_is_tombstoned(peer) {
            Ok(false) => {}
            Ok(true) => return false,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "tombstone lookup before a dial failed");
                return false;
            }
        }
        // The in-memory admission authority is the roster effective_verified
        // check used by every peer-loop boundary. The durable read above adds
        // the second, independent tombstone axis without holding a lock across
        // the subsequent network await.
        true
    }

    pub(super) fn enter_dormant(&self, negotiated: NegotiatedSession) -> DormantPeerState {
        #[cfg(test)]
        self.enter_dormant_count.fetch_add(1, Ordering::SeqCst);
        let now = Instant::now();
        let grace = self
            .link
            .session
            .limits()
            .map_or(self.peer().reconnect_grace_ms, |limits| {
                limits.reconnect_grace_ms
            });
        let deadline = now + Duration::from_millis(grace);
        let queue_capacity = usize::try_from(negotiated.peer_max_in_flight)
            .unwrap_or(usize::MAX)
            .max(1);
        let demand_gate = self.link.enter_dormant(deadline, queue_capacity);
        self.runtime.shared.health.set_dormant_for_peer(
            self.peer().public_key,
            &self.peer().name,
            deadline,
        );
        DormantPeerState {
            since: now,
            deadline,
            negotiated,
            demand_gate,
        }
    }

    pub(super) async fn run_dormant_turn(
        &mut self,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        // Cleared, not Remain: `partition_dormant` has already torn the link
        // down, so remaining dormant would re-enter a state whose link is gone.
        //
        // It is also the only disposition here that reaches a wait.
        // `new_session_allowed` is strictly stronger than the caller loop's
        // `membership_status_with_store` -- it additionally requires assertion
        // freshness and determinate exposure -- so a peer refused here can pass
        // that outer check. Returning Remain handed the same state back to a
        // loop that would call this again with nothing to wait on, and this
        // refusal sits above the deadline check below, so the state could not
        // age out of the loop either. Clearing drops to the dial path, which
        // parks on `accepted_rx` or backs off.
        if !self.runtime.admission.new_session_allowed() {
            self.partition_dormant("membership or assertion freshness refused promotion")
                .await;
            return DormantTransition::Cleared;
        }
        tracing::trace!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
            name = %self.peer().name, dormant_ms = dormant.since.elapsed().as_millis(),
            peer_incarnation = %dormant.negotiated.peer_incarnation,
            "a peer is dormant");
        self.runtime.shared.health.set_dormant_for_peer(
            self.peer().public_key,
            &self.peer().name,
            dormant.deadline,
        );
        if Instant::now() >= dormant.deadline {
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return DormantTransition::Cleared;
        }

        drop(self.local_subnets.borrow_and_update());
        if let Some(pause) = self.takes_activation_pause() {
            let demand_ends_it = pause == ActivationPause::ConnectionLost;
            return self.sleep_dormant(dormant, demand_ends_it).await;
        }
        let candidates =
            CandidateSet::refresh_async(&self.runtime.shared, self.peer(), &self.live_offers).await;
        let mut dialable = self.dialable_candidates(&candidates);
        if dialable.is_empty() {
            if self.outbound_preparations.is_empty() && !self.attempted_dial_endpoints.is_empty() {
                return self.sleep_dormant_after_failed_dial(dormant).await;
            }
            return self.wait_dormant_without_candidates(dormant).await;
        }
        self.skip_relay_when_signed_out(&mut dialable);
        self.begin_dial_sweep();

        let peer = self.peer();
        let peer_name = peer.name.clone();
        let peer_key = peer.public_key;
        let keypair = Arc::clone(&self.runtime.shared.keypair);
        let relay = (
            self.runtime.shared.relay_control.clone(),
            self.runtime.shared.shutdown.clone(),
        );
        let store = Arc::clone(&self.runtime.shared.store);
        let admission = Arc::clone(&self.runtime.admission);
        let dialable = &dialable;
        #[cfg(test)]
        let test_dial = self.test_dormant_dial_attempts();
        let dial = async move {
            #[cfg(test)]
            if let Some(attempts) = test_dial {
                let (result_tx, result_rx) = oneshot::channel();
                if attempts.send(result_tx).is_err() {
                    return DialSweep::default();
                }
                return DialSweep {
                    winner: result_rx.await.unwrap_or(None),
                    ..DialSweep::default()
                };
            }
            Self::dial_sweep(
                keypair, store, peer_key, peer_name, dialable, relay, admission,
            )
            .await
        };
        enum DialWait {
            Prepared(Box<PreparedSession>),
            RelayConnected(RawConnection),
            Dialed(DialSweep),
            Accepted(AcceptedConnection),
            Control(PeerControl),
            LocalSubnetsChanged,
            GraceElapsed,
            Shutdown,
        }
        // The dial is created once and polled across loop iterations so that
        // demand cannot abandon it. A parked call notifies demand, and parked
        // calls re-notify on every link-state wake; over a slow path, where one
        // dial takes seconds, restarting on each notification would keep the
        // reconnect from ever completing. A dial already in flight is the
        // answer to that demand, so the demand arm only resets the backoff
        // (shortening the wait if this dial fails) and keeps waiting. A relay
        // grant starts a separate leg and a failed parallel leg has nothing to
        // promote; neither should drop the dial already in progress.
        let outcome = {
            tokio::pin!(dial);
            loop {
                tokio::select! {
                    joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                        if let Some(prepared) = self.finish_preparation(joined.expect("preparation task set was nonempty")) {
                            break DialWait::Prepared(Box::new(prepared));
                        }
                    }
                    joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                        if let Some(raw) = self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                            break DialWait::RelayConnected(raw);
                        }
                    }
                    dialed = &mut dial => break DialWait::Dialed(dialed),
                    accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                        if let Some(accepted) = accepted {
                            break DialWait::Accepted(accepted);
                        }
                    }
                    command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                        match command {
                            Some(PeerControl::RelayGrant(ticket)) if Instant::now() < dormant.deadline => {
                                self.start_relay_dial(*ticket).await;
                            }
                            None | Some(PeerControl::RegistryLifetimesRefreshed) => {},
                            Some(PeerControl::CameOnline | PeerControl::Woke) => self.note_came_online(),
                            Some(command) => break DialWait::Control(command),
                        }
                    }
                    Ok(()) = self.local_subnets.changed() => break DialWait::LocalSubnetsChanged,
                    () = dormant.demand_gate.notified() => {
                        self.backoff = DIAL_BACKOFF_INITIAL;
                    }
                    () = sleep(dormant.deadline.saturating_duration_since(Instant::now())) => {
                        break DialWait::GraceElapsed;
                    }
                    () = self.runtime.shared.shutdown.cancelled() => break DialWait::Shutdown,
                }
            }
        };
        let raw = match outcome {
            DialWait::Prepared(prepared) => return self.promote_dormant(dormant, *prepared).await,
            DialWait::RelayConnected(raw) => raw,
            DialWait::Dialed(sweep) => match self.finish_dial_sweep(sweep, dialable) {
                Some(raw) => raw,
                None => return self.sleep_dormant_after_failed_dial(dormant).await,
            },
            DialWait::Accepted(raw) => raw,
            DialWait::Control(command) => {
                return self.apply_control_to_dormant(command, dormant).await
            }
            DialWait::LocalSubnetsChanged => {
                self.reset_for_local_network_change();
                return DormantTransition::Remain(dormant);
            }
            DialWait::GraceElapsed => {
                self.partition_dormant("dormant reconnect grace elapsed")
                    .await;
                return DormantTransition::Cleared;
            }
            DialWait::Shutdown => {
                self.link.teardown_reachable_close().await;
                return DormantTransition::Shutdown;
            }
        };

        self.start_dormant_preparation(dormant, raw).await
    }

    pub(super) async fn wait_dormant_without_candidates(
        &mut self,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        let look_again = tokio::time::Instant::now() + DIAL_BACKOFF_CAP;
        loop {
            return tokio::select! {
                joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                    self.finish_dormant_preparation(dormant, joined.expect("preparation task set was nonempty")).await
                }
                joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                    match self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                        Some(raw) => self.start_dormant_preparation(dormant, raw).await,
                        None => DormantTransition::Remain(dormant),
                    }
                }
                accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                    match accepted {
                        Some(raw) => {
                            self.start_dormant_preparation(dormant, raw).await
                        }
                        None => DormantTransition::Remain(dormant),
                    }
                }
                command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                    match command {
                        Some(PeerControl::RegistryLifetimesRefreshed) => {
                            if !self.registry_refresh_makes_dialable().await { continue; }
                            DormantTransition::Remain(dormant)
                        }
                        Some(command) => self.apply_control_to_dormant(command, dormant).await,
                        None => DormantTransition::Remain(dormant),
                    }
                }
                () = dormant.demand_gate.notified() => {
                    self.backoff = DIAL_BACKOFF_INITIAL;
                    DormantTransition::Remain(dormant)
                }
                Ok(()) = self.local_subnets.changed() => {
                    self.reset_for_local_network_change();
                    DormantTransition::Remain(dormant)
                }
                () = sleep(dormant.deadline.saturating_duration_since(Instant::now())) => {
                    self.partition_dormant("dormant reconnect grace elapsed").await;
                    DormantTransition::Cleared
                }
                () = tokio::time::sleep_until(look_again) => DormantTransition::Remain(dormant),
                () = self.runtime.shared.shutdown.cancelled() => {
                    self.link.teardown_reachable_close().await;
                    DormantTransition::Shutdown
                }
            };
        }
    }

    async fn sleep_dormant_after_failed_dial(
        &mut self,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        self.sleep_dormant(dormant, true).await
    }

    /// Wait out the backoff of a dormant peer. `demand_ends_it` says whether a
    /// waiting call ends the pause. Not after a session that one of the two sides
    /// ended because it came to nothing: that wakes every waiting call, and each
    /// asks for the peer again, so there would be no pause at all.
    async fn sleep_dormant(
        &mut self,
        dormant: DormantPeerState,
        demand_ends_it: bool,
    ) -> DormantTransition {
        if self.came_online_during_sweep() {
            return DormantTransition::Remain(dormant);
        }
        let wait = self.next_failed_dial_wait();
        let wait = wait.min(dormant.deadline.saturating_duration_since(Instant::now()));
        let until = tokio::time::Instant::now() + wait;
        loop {
            return tokio::select! {
                joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                    let Some(prepared) = self.finish_preparation(joined.expect("preparation task set was nonempty")) else { continue; };
                    self.promote_dormant(dormant, prepared).await
                }
                joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                    match self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                        Some(raw) => self.start_dormant_preparation(dormant, raw).await,
                        None => continue,
                    }
                }
                () = tokio::time::sleep_until(until) => DormantTransition::Remain(dormant),
                accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                    match accepted {
                        Some(raw) => {
                            self.start_dormant_preparation(dormant, raw).await
                        }
                        None => DormantTransition::Remain(dormant),
                    }
                }
                command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                    match command {
                        Some(PeerControl::RelayGrant(ticket)) if Instant::now() < dormant.deadline => {
                            self.start_relay_dial(*ticket).await;
                            continue;
                        }
                        Some(PeerControl::RegistryLifetimesRefreshed) | None => continue,
                        Some(command) => self.apply_control_to_dormant(command, dormant).await,
                    }
                }
                () = dormant.demand_gate.notified(), if demand_ends_it => {
                    self.backoff = DIAL_BACKOFF_INITIAL;
                    DormantTransition::Remain(dormant)
                }
                Ok(()) = self.local_subnets.changed() => {
                    self.reset_for_local_network_change();
                    DormantTransition::Remain(dormant)
                }
                () = self.runtime.shared.shutdown.cancelled() => {
                    self.link.teardown_reachable_close().await;
                    DormantTransition::Shutdown
                }
            };
        }
    }

    pub(super) async fn start_dormant_preparation(
        &mut self,
        dormant: DormantPeerState,
        raw: RawConnection,
    ) -> DormantTransition {
        // A refusal partitions the retained link; returning Remain would hand
        // the manager a dormant state whose link has already been torn down.
        if !self.runtime.admission.new_session_allowed() {
            self.partition_dormant("membership or assertion freshness refused promotion")
                .await;
            return DormantTransition::Cleared;
        }
        if Instant::now() >= dormant.deadline {
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return DormantTransition::Cleared;
        }
        self.start_preparation(raw);
        DormantTransition::Remain(dormant)
    }

    async fn finish_dormant_preparation(
        &mut self,
        dormant: DormantPeerState,
        joined: PreparationResult,
    ) -> DormantTransition {
        match self.finish_preparation(joined) {
            Some(prepared) => self.promote_dormant(dormant, prepared).await,
            None => DormantTransition::Remain(dormant),
        }
    }

    pub(super) async fn promote_dormant(
        &mut self,
        dormant: DormantPeerState,
        mut prepared: PreparedSession,
    ) -> DormantTransition {
        if Instant::now() >= dormant.deadline {
            self.partition_dormant("dormant reconnect grace elapsed")
                .await;
            return DormantTransition::Cleared;
        }
        if !self.prepared_admitted(&mut prepared).await {
            self.partition_dormant("session admission refused promotion")
                .await;
            return DormantTransition::Cleared;
        }

        match dormant_reconnect_recovery_mode(
            &dormant.negotiated.peer_ledger_epoch,
            &prepared.negotiated,
        ) {
            ActivationRecovery::SynchronousDormant => {
                let active = self
                    .activate_prepared_with_recovery(
                        prepared,
                        ActivationRecovery::SynchronousDormant,
                        Some(dormant.deadline),
                    )
                    .await;
                if self.dormant_deadline_passed_after_activation(dormant.deadline) {
                    if let Some(active) = active {
                        // The session is already installed and serving. Close
                        // it as a failed activation is closed, so the peer is
                        // told why and the session's own teardown stops its
                        // driver; aborting the task would skip both.
                        self.finish_failed_activation(
                            active.task,
                            &active.handle,
                            RECOVERY_INCOMPLETE_BYE,
                            "dormant reconnect grace elapsed",
                        )
                        .await;
                    }
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    DormantTransition::Cleared
                } else {
                    match active {
                        Some(active) => DormantTransition::Promoted(active),
                        None => DormantTransition::Remain(dormant),
                    }
                }
            }
            ActivationRecovery::SynchronousReconnect => {
                // Every serving start mints a fresh ledger epoch, so this is the
                // ordinary path after the peer restarts within the grace window.
                tracing::info!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name,
                    "a peer restarted during dormant reconnect; settling old rows before activation");
                self.link
                    .teardown_reachable_close_inner(false, ProviderStopMode::FlushReplies)
                    .await;
                let active = self
                    .activate_prepared_with_recovery(
                        prepared,
                        ActivationRecovery::SynchronousReconnect,
                        Some(dormant.deadline),
                    )
                    .await;
                if self.dormant_deadline_passed_after_activation(dormant.deadline) {
                    if let Some(active) = active {
                        // The session is already installed and serving. Close
                        // it as a failed activation is closed, so the peer is
                        // told why and the session's own teardown stops its
                        // driver; aborting the task would skip both.
                        self.finish_failed_activation(
                            active.task,
                            &active.handle,
                            RECOVERY_INCOMPLETE_BYE,
                            "dormant reconnect grace elapsed",
                        )
                        .await;
                    }
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    DormantTransition::Cleared
                } else {
                    match active {
                        Some(active) => DormantTransition::Promoted(active),
                        None => DormantTransition::Cleared,
                    }
                }
            }
            ActivationRecovery::Background => {
                unreachable!("dormant reconnects always use synchronous recovery")
            }
        }
    }

    /// Whether the grace deadline passed while the successor was activated.
    fn dormant_deadline_passed_after_activation(&mut self, deadline: Instant) -> bool {
        #[cfg(test)]
        if std::mem::take(&mut self.dormant_deadline_elapses_after_activation) {
            return true;
        }
        Instant::now() >= deadline
    }

    pub(super) async fn apply_control_to_dormant(
        &mut self,
        command: PeerControl,
        dormant: DormantPeerState,
    ) -> DormantTransition {
        let mut active = None;
        let mut dormant = Some(dormant);
        self.apply_control(command, &mut active, &mut dormant).await;
        if let Some(active) = active {
            DormantTransition::Promoted(active)
        } else if let Some(dormant) = dormant {
            DormantTransition::Remain(dormant)
        } else {
            DormantTransition::Cleared
        }
    }

    pub(super) async fn partition_dormant(&mut self, detail: &str) {
        self.cancel_pending_connections().await;
        tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
            name = %self.peer().name, detail,
            "a peer left dormant");
        let computer = self.link.admission.is_computer();
        if computer {
            self.link.mark_catalog_away(self.peer().public_key).await;
        }
        self.link
            .teardown_reachable_close_inner(computer, ProviderStopMode::Abort)
            .await;
        self.runtime.shared.health.set_for_peer(
            self.peer().public_key,
            &self.peer().name,
            health::TUNNEL_GRACE_ELAPSED,
        );
    }

    /// True when this device is the lower-pubkey (preferred) initiator, which is
    /// the only side allowed to OPEN a relay pipe (design v2.1 §5.4). Direct
    /// public/LAN dialing is not gated by this — see `dial_permitted`.
    fn may_initiate_relay(&self, peer: &Peer) -> bool {
        lower_pubkey_initiates(self.runtime.shared.keypair.public(), peer.public_key)
    }

    pub(super) fn dialable_candidates(&self, set: &CandidateSet) -> Vec<DirectCandidate> {
        // An outbound hello answers the dial demand until the manager consumes
        // its result, even if the task has already finished. Inbound hellos must
        // not suppress outgoing attempts while a slot remains, since a stalled
        // inbound leg cannot prove reachability.
        if self.preparations.len() >= MAX_PENDING_PREPARATIONS
            || !self.outbound_preparations.is_empty()
        {
            return Vec::new();
        }
        // Every request for a relay counts against what the service allows this
        // computer for all devices together, also one for a device that it has
        // named as offline. `CameOnline` wakes the dialer when that changes.
        let offline = self
            .runtime
            .admission
            .offline_at_service
            .load(Ordering::SeqCst);
        let mut candidates = filter_dialable_candidates(
            set,
            self.may_initiate_relay(self.peer())
                && !offline
                && self.relay_pipes.len() < MAX_PENDING_RELAY_DIALS,
            self.winning_transport,
        );
        candidates.retain(|candidate| {
            !self
                .attempted_dial_endpoints
                .iter()
                .any(|(kind, addr)| *kind == candidate.kind && *addr == candidate.addr)
        });
        candidates
    }

    /// Leave out the relay while this computer is signed out: nobody would
    /// answer the request for a pipe, and each sweep would wait for it. A
    /// stored relay address outlives the sign-in. A service that only can't be
    /// reached right now still counts, because the request then goes out as
    /// soon as it is back. This happens at each dial, not when the addresses
    /// are read, so the peer keeps trying and uses the relay after a sign-in.
    fn skip_relay_when_signed_out(&self, candidates: &mut Vec<DirectCandidate>) {
        let shared = &self.runtime.shared;
        if shared.relay_control.is_some() && !shared.health.signed_in() {
            candidates.retain(|candidate| {
                candidate.kind != DirectCandidateKind::Rendezvous(CandidateKind::Relay)
            });
        }
    }

    fn reset_for_local_network_change(&mut self) {
        self.backoff = DIAL_BACKOFF_INITIAL;
        self.attempted_dial_endpoints.clear();
    }

    fn note_came_online(&mut self) {
        self.backoff = DIAL_BACKOFF_INITIAL;
        self.came_online = true;
    }

    /// Call before a dial starts. Only the first one of a sweep forgets that the
    /// peer came online: the addresses tried earlier in the same sweep may have
    /// failed before that.
    fn begin_dial_sweep(&mut self) {
        if self.attempted_dial_endpoints.is_empty() {
            self.came_online = false;
        }
    }

    /// Whether the sweep that just failed is to be repeated without a pause,
    /// because the peer came online while it ran. True once for each time.
    fn came_online_during_sweep(&mut self) -> bool {
        let came_online = std::mem::take(&mut self.came_online);
        if came_online {
            self.attempted_dial_endpoints.clear();
        }
        came_online
    }

    async fn registry_refresh_makes_dialable(&self) -> bool {
        if !self.outbound_preparations.is_empty()
            || self.preparations.len() >= MAX_PENDING_PREPARATIONS
        {
            return false;
        }
        let current =
            CandidateSet::refresh_async(&self.runtime.shared, self.peer(), &self.live_offers).await;
        !self.dialable_candidates(&current).is_empty()
    }

    pub(super) async fn next_connection(&mut self, set: &CandidateSet) -> DialAttempt {
        let mut candidates = self.dialable_candidates(set);
        let peer = self.peer();
        let peer_name = peer.name.clone();
        let peer_key = peer.public_key;
        if candidates.is_empty() {
            if self.outbound_preparations.is_empty() && !self.attempted_dial_endpoints.is_empty() {
                return DialAttempt::Backoff;
            }
            self.runtime.shared.health.set_for_peer(
                self.peer().public_key,
                &peer_name,
                "awaiting_dial",
            );
            // The addresses are read again after a while, whatever happens. That
            // read can have failed, or an address can have counted as unusable
            // because this computer's clock was wrong, and nothing here hears
            // when that is over.
            let look_again = tokio::time::Instant::now() + DIAL_BACKOFF_CAP;
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(look_again) => return DialAttempt::Retry,
                    joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                        let joined = joined.expect("preparation task set was nonempty");
                        let outbound = self.outbound_preparations.contains(&match &joined {
                            Ok((id, _)) => *id,
                            Err(error) => error.id(),
                        });
                        if let Some(prepared) = self.finish_preparation(joined) {
                            return DialAttempt::Prepared(Box::new(prepared));
                        }
                        // Failed outbound hellos exhaust their endpoint, not the
                        // entire sweep. Back off only when no candidate remains.
                        return if outbound && (self.runtime.admission.unpaired_there()
                            || self.dialable_candidates(set).is_empty()) {
                            DialAttempt::Backoff
                        } else {
                            DialAttempt::Retry
                        };
                    }
                    joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                        if let Some(raw) = self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                            return DialAttempt::Connected(Box::new(raw));
                        }
                    }
                    accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                        let Some(raw) = accepted else {
                            continue;
                        };
                        return DialAttempt::Connected(Box::new(raw));
                    }
                    command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                        let Some(command) = command else {
                            continue;
                        };
                        if matches!(command, PeerControl::RegistryLifetimesRefreshed) {
                            if self.registry_refresh_makes_dialable().await {
                                return DialAttempt::Retry;
                            }
                            continue;
                        }
                        // A relay grant only starts a task in `relay_dials`, which
                        // this loop already polls, so it is handled in place. Every
                        // other command can change what may be dialled (new live
                        // offers, refreshed stored candidates, a cleared tombstone)
                        // or whether dialling is allowed at all, and `candidates`
                        // above was computed before it arrived. Return to `run` so
                        // it re-checks tombstone and membership and re-reads the
                        // candidates; staying here would leave a peer that started
                        // with no dialable address parked forever.
                        let wakes_dial_plan = !matches!(command, PeerControl::RelayGrant(_));
                        match self.handle_dial_control(command).await {
                            DialAttempt::Retry => {
                                if self.withdrawn || wakes_dial_plan {
                                    return DialAttempt::Retry;
                                }
                                continue;
                            }
                            outcome => return outcome,
                        }
                    }
                    () = self.runtime.shared.shutdown.cancelled() => {
                        return DialAttempt::Shutdown;
                    }
                    Ok(()) = self.local_subnets.changed() => {
                        self.reset_for_local_network_change();
                        return DialAttempt::Retry;
                    }
                }
            }
        }

        self.skip_relay_when_signed_out(&mut candidates);
        self.begin_dial_sweep();
        self.runtime
            .shared
            .health
            .set_for_peer(self.peer().public_key, &peer_name, "dialing");
        let keypair = Arc::clone(&self.runtime.shared.keypair);
        let relay = (
            self.runtime.shared.relay_control.clone(),
            self.runtime.shared.shutdown.clone(),
        );
        let dial = Self::dial_sweep(
            keypair,
            Arc::clone(&self.runtime.shared.store),
            peer_key,
            peer_name.clone(),
            &candidates,
            relay,
            Arc::clone(&self.runtime.admission),
        );
        // The dial is created once and polled across loop iterations, as in
        // the dormant turn. A dial can be seconds into a TCP connect, a Noise
        // handshake or a relay redemption whose pipe the rendezvous has already
        // granted; dropping it abandons that work and the next turn starts
        // again from the first candidate. Events that produce nothing to act
        // on (an inbound hello that failed, a relay dial that yielded no
        // connection, a closed channel, a relay grant, which only adds a task
        // to `relay_dials`) therefore keep the dial running. An event that
        // yields a connection, or a command that may change what is dialled or
        // whether dialling is allowed, leaves the loop and drops the dial.
        tokio::pin!(dial);
        loop {
            tokio::select! {
                joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                    if let Some(prepared) = self.finish_preparation(joined.expect("preparation task set was nonempty")) {
                        return DialAttempt::Prepared(Box::new(prepared));
                    }
                }
                joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                    if let Some(raw) = self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                        return DialAttempt::Connected(Box::new(raw));
                    }
                }
                sweep = &mut dial => {
                    return match self.finish_dial_sweep(sweep, &candidates) {
                        Some(raw) => DialAttempt::Connected(Box::new(raw)),
                        None => DialAttempt::Backoff,
                    };
                }
                accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                    if let Some(raw) = accepted {
                        return DialAttempt::Connected(Box::new(raw));
                    }
                }
                command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                    let Some(command) = command else {
                        continue;
                    };
                    if matches!(command, PeerControl::RegistryLifetimesRefreshed) {
                        continue;
                    }
                    if matches!(command, PeerControl::CameOnline | PeerControl::Woke) {
                        self.note_came_online();
                        continue;
                    }
                    let relay_grant = matches!(command, PeerControl::RelayGrant(_));
                    let outcome = self.handle_dial_control(command).await;
                    if !relay_grant || self.withdrawn || !matches!(outcome, DialAttempt::Retry) {
                        return outcome;
                    }
                }
                () = self.runtime.shared.shutdown.cancelled() => return DialAttempt::Shutdown,
            }
        }
    }

    async fn handle_dial_control(&mut self, command: PeerControl) -> DialAttempt {
        let command = match classify_dial_control(command) {
            DialControlAction::ConnectRelay(ticket) => PeerControl::RelayGrant(ticket),
            DialControlAction::Retry(command) => command,
        };
        let mut active = None;
        let mut dormant = None;
        self.apply_control(command, &mut active, &mut dormant).await;
        DialAttempt::Retry
    }

    pub(super) async fn dial_candidates_with(
        keypair: Arc<DeviceKeypair>,
        store: Arc<FedStore>,
        peer_key: PublicKey,
        peer_name: String,
        candidates: &[DirectCandidate],
        relay: (Option<RelayControlHandle>, CancellationToken),
        admission: Arc<PeerAdmission>,
    ) -> Option<RawConnection> {
        Self::dial_sweep(
            keypair, store, peer_key, peer_name, candidates, relay, admission,
        )
        .await
        .winner
    }

    fn finish_dial_sweep(
        &mut self,
        sweep: DialSweep,
        candidates: &[DirectCandidate],
    ) -> Option<RawConnection> {
        self.attempted_dial_endpoints
            .extend(sweep.attempted.into_iter().map(|index| {
                let candidate = &candidates[index];
                (candidate.kind, candidate.addr.clone())
            }));
        self.relay_retry_after = sweep.relay_retry_after;
        let logged = std::mem::replace(
            &mut self.relay_limit_logged,
            sweep.relay_retry_after.is_some(),
        );
        if let Some(retry_after) = sweep
            .relay_retry_after
            .filter(|_| !logged && !self.runtime.admission.unpaired_there())
        {
            tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                name = %self.peer().name, retry_after_ms = retry_after.as_millis(),
                "the rendezvous allows no more relays for now; the dialer waits as long as it says");
        }
        sweep.winner
    }

    async fn dial_sweep(
        keypair: Arc<DeviceKeypair>,
        store: Arc<FedStore>,
        peer_key: PublicKey,
        peer_name: String,
        candidates: &[DirectCandidate],
        (relay_control, shutdown): (Option<RelayControlHandle>, CancellationToken),
        admission: Arc<PeerAdmission>,
    ) -> DialSweep {
        let legs = DialLegs {
            keypair,
            store,
            peer_key,
            peer_name,
            admission,
            shutdown,
        };
        let mut next_direct = std::collections::VecDeque::new();
        let mut relay_candidate = None;
        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.kind == DirectCandidateKind::Rendezvous(CandidateKind::Relay) {
                relay_candidate = relay_candidate.or(Some((index, candidate.source)));
            } else if candidate.addr.is_some() {
                next_direct.push_back(index);
            }
        }
        let mut next_launch = tokio::time::Instant::now();
        let relay_at = if next_direct.is_empty() {
            next_launch
        } else {
            next_launch + DIRECT_DIAL_HEAD_START
        };
        let relay_target = relay_candidate.zip(relay_control.as_ref());
        let mut relay_pending = relay_target.is_some();
        let no_direct_left = tokio::sync::Notify::new();
        let relay = async {
            let ((index, source), control) = relay_target.expect("relay leg is enabled");
            tokio::select! {
                () = tokio::time::sleep_until(relay_at) => {}
                () = no_direct_left.notified() => {}
            }
            let (result, retry_after) = legs.relay(control, source).await;
            (index, result, retry_after)
        };
        tokio::pin!(relay);

        let mut direct = FuturesUnordered::new();
        if let Some(first) = next_direct.pop_front() {
            direct.push(legs.direct(first, &candidates[first]));
            next_launch += DIRECT_DIAL_STAGGER;
        }
        let mut sweep = DialSweep::default();
        loop {
            let have_more_direct = !next_direct.is_empty();
            if direct.is_empty() && !have_more_direct && !relay_pending {
                if relay_candidate.is_some()
                    && relay_target.is_none()
                    && !legs.admission.unpaired_there()
                {
                    tracing::warn!(target: "runtime", peer_id = %legs.peer_key.fingerprint(),
                        name = %legs.peer_name,
                        "relay candidate of a peer cannot dial without rendezvous control");
                }
                return sweep;
            }
            // These futures own their socket, rather than spawning tasks. When
            // any one wins Noise, returning drops the other legs at once.
            let (index, result) = tokio::select! {
                biased;
                Some(result) = direct.next(), if !direct.is_empty() => result,
                (index, result, retry_after) = &mut relay, if relay_pending => {
                    relay_pending = false;
                    sweep.relay_retry_after = retry_after;
                    (index, result)
                }
                () = tokio::time::sleep_until(next_launch),
                    if have_more_direct && direct.len() < MAX_IN_FLIGHT_DIRECT_DIALS => {
                    let index = next_direct.pop_front().expect("direct candidate is ready");
                    direct.push(legs.direct(index, &candidates[index]));
                    next_launch = tokio::time::Instant::now() + DIRECT_DIAL_STAGGER;
                    continue;
                }
            };
            sweep.attempted.push(index);
            match result {
                Ok(None) => {
                    // The stagger and the relay's delay are a head start for a
                    // direct attempt that is under way. With none running there
                    // is nothing to wait for.
                    if direct.is_empty() {
                        next_launch = tokio::time::Instant::now();
                        if next_direct.is_empty() {
                            no_direct_left.notify_one();
                        }
                    }
                    continue;
                }
                Ok(Some(winner)) => sweep.winner = Some(winner),
                Err(_) => {}
            }
            return sweep;
        }
    }

    fn relay_grant_to_raw(
        &self,
        ticket: RelayGrantTicket,
        local_attempt_id: Option<String>,
        source: CandidateSource,
    ) -> (
        impl std::future::Future<Output = Option<RawConnection>> + Send + 'static,
        Option<CancellationToken>,
    ) {
        // Owning the future owns its half-open transport. Cancelling its task
        // closes the socket before it can become a candidate session.
        let keypair = Arc::clone(&self.runtime.shared.keypair);
        let peer_key = self.peer().public_key;
        let store = Arc::clone(&self.runtime.shared.store);
        let remote_pairing = self.runtime.shared.remote_pairing.get().cloned();
        let admission = Arc::clone(&self.runtime.admission);
        // The writer is owned by the redemption future even before its first
        // poll; dropping that future queues a terminal cancellation in order.
        let mut diagnostics = crate::rdv_relay::RelayDiagnostics::new(
            Some(&store),
            &ticket,
            self.runtime.shared.shutdown.clone(),
        );
        let diagnostics_done = diagnostics.completion();
        #[cfg(test)]
        let test_attempt = self.take_test_relay_grant_attempt();
        let dial = async move {
            #[cfg(test)]
            if let Some(attempt) = test_attempt {
                let _ = attempt.entered.send(());
                return attempt.result.await.unwrap_or(None);
            }
            Self::relay_ticket_to_raw_checked(
                &keypair,
                &store,
                peer_key,
                ticket,
                (local_attempt_id, source),
                remote_pairing.as_ref(),
                &admission,
                &mut diagnostics,
            )
            .await
        };
        (dial, diagnostics_done)
    }

    #[cfg(test)]
    pub(super) async fn relay_ticket_to_raw(
        keypair: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        peer_key: PublicKey,
        ticket: RelayGrantTicket,
        local_attempt_id: Option<String>,
        source: CandidateSource,
        remote_pairing: Option<&Arc<crate::remote_pair_runtime::RemotePairHub>>,
    ) -> Option<RawConnection> {
        let mut diagnostics =
            crate::rdv_relay::RelayDiagnostics::new(Some(store), &ticket, CancellationToken::new());
        let result = Self::relay_ticket_to_raw_inner(
            keypair,
            store,
            peer_key,
            ticket,
            (local_attempt_id, source),
            remote_pairing,
            None,
            &mut diagnostics,
        )
        .await;
        diagnostics.join().await;
        result
    }

    #[allow(clippy::too_many_arguments)] // The attempt writer is separate from network admission.
    async fn relay_ticket_to_raw_checked(
        keypair: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        peer_key: PublicKey,
        ticket: RelayGrantTicket,
        metadata: (Option<String>, CandidateSource),
        remote_pairing: Option<&Arc<crate::remote_pair_runtime::RemotePairHub>>,
        admission: &Arc<PeerAdmission>,
        diagnostics: &mut crate::rdv_relay::RelayDiagnostics,
    ) -> Option<RawConnection> {
        Self::relay_ticket_to_raw_inner(
            keypair,
            store,
            peer_key,
            ticket,
            metadata,
            remote_pairing,
            Some(admission),
            diagnostics,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // Tests also dial without an admission fixture.
    async fn relay_ticket_to_raw_inner(
        keypair: &Arc<DeviceKeypair>,
        store: &Arc<FedStore>,
        peer_key: PublicKey,
        ticket: RelayGrantTicket,
        (local_attempt_id, source): (Option<String>, CandidateSource),
        remote_pairing: Option<&Arc<crate::remote_pair_runtime::RemotePairHub>>,
        admission: Option<&Arc<PeerAdmission>>,
        diagnostics: &mut crate::rdv_relay::RelayDiagnostics,
    ) -> Option<RawConnection> {
        let hub_attempt = hub_sessions::capture_hub_attempt(store, peer_key).await?;
        diagnostics.started(&ticket, tokio::time::Instant::now());
        if let Some(admission) = admission {
            if !Self::dial_admitted_async(store, peer_key, admission).await {
                diagnostics.finish(Some(RelayAttemptOutcome::Failure {
                    class: "not_admitted".into(),
                    relay_close_code: None,
                    relay_refusal_site: None,
                    relay_close_stage: None,
                }));
                return None;
            }
        }
        let role = RelayNoiseRole::for_side(ticket.grant().side);
        match crate::rdv_relay::connect_relay_granted(
            keypair,
            peer_key,
            &ticket,
            role,
            diagnostics,
            remote_pairing,
        )
        .await
        {
            Ok(Some((stream, noise))) => {
                diagnostics.finish(Some(RelayAttemptOutcome::Success));
                Some(RawConnection {
                    stream: Box::new(stream),
                    noise,
                    local_attempt_id,
                    source,
                    carrier: CarrierKind::RelayWs,
                    remote_endpoint: RemoteEndpoint::Relay,
                    hub_attempt,
                })
            }
            Ok(None) => {
                diagnostics.finish(None);
                None
            }
            Err(error) => {
                diagnostics.finish(Some(relay_attempt_failure(&error)));
                if admission.is_some_and(|admission| admission.unpaired_there()) {
                    tracing::debug!(target: "runtime", peer_id = %peer_key.fingerprint(),
                        pipe_id = %ticket.grant().pipe_id, %error,
                        "relay websocket dial to a peer failed");
                } else {
                    tracing::warn!(target: "runtime", peer_id = %peer_key.fingerprint(),
                        pipe_id = %ticket.grant().pipe_id, %error,
                        "relay websocket dial to a peer failed");
                }
                None
            }
        }
    }
}

impl ConnectionManager {
    /// Install the manager's authoritative active slot and update hub cadence in
    /// the same non-awaiting operation. Every activation path funnels through here.
    pub(super) fn install_active_session(
        &self,
        active: &mut Option<ActivePeerSession>,
        session: ActivePeerSession,
    ) {
        assert!(
            active.is_none(),
            "active session slot must be empty before install"
        );
        let refused = self.runtime.shared.health.hub_sessions.install(
            self.peer().public_key,
            active,
            session,
            || self.runtime.admission.pairing_removal_bye().is_none(),
        );
        if let Some(refused) = refused {
            refused.handle.fence();
            refused.task.abort();
            return;
        }
        if let Some(session) = active {
            self.runtime.shared.leaf_bridges.note_ordinary_session(
                self.peer().public_key,
                Some((&session.handle, &session.negotiated, session.carrier)),
            );
        }
        self.runtime.shared.register_active_peer(self.peer());
    }

    /// Remove the manager's authoritative active slot and active-set entry
    /// together. Every close, dormancy, shutdown, and replacement path uses this.
    pub(super) fn take_active_session(
        &self,
        active: &mut Option<ActivePeerSession>,
    ) -> Option<ActivePeerSession> {
        let session = self
            .runtime
            .shared
            .health
            .hub_sessions
            .take(self.peer().public_key, active);
        if session.is_some() {
            self.runtime.shared.unregister_active_peer(self.peer());
            self.runtime
                .shared
                .leaf_bridges
                .note_ordinary_session(self.peer().public_key, None);
        }
        session
    }

    /// When a session has ended because its peer fell silent, whatever cut it
    /// off has probably cut off the leaf bridges beside it, too. Their own
    /// link would notice that only minutes later.
    fn judge_bridges_beside(&self, reason: &CloseReason, session: &NegotiatedSession) {
        if matches!(reason, CloseReason::Stale) {
            self.runtime.shared.leaf_bridges.ordinary_session_stale(
                self.peer().public_key,
                super::wake::silence_limit(session),
            );
        }
    }

    async fn prepared_admitted(&self, prepared: &mut PreparedSession) -> bool {
        // Hello runs outside the manager, so durable and live authority can
        // change while it is in flight. Re-read both before arbitration, even
        // when the candidate would only receive a duplicate-session bye.
        if self.runtime.shared.shutdown.is_cancelled() || self.withdrawn {
            return false;
        }
        let refusal = if Self::is_tombstoned_async(
            &self.runtime.shared.store,
            self.peer(),
            &self.runtime.admission,
        )
        .await
        {
            Some((RECIPIENT_TOMBSTONED_BYE, "recipient is tombstoned"))
        } else if let Some(code) = self.runtime.admission.pairing_removal_bye() {
            Some((code, "recipient is tombstoned"))
        } else if !self.runtime.admission.new_session_allowed() {
            Some((
                FED_SUSPENDED_BYE,
                "membership or assertion freshness refused session",
            ))
        } else {
            None
        };
        if let Some((code, reason)) = refusal {
            log_undelivered_bye(
                &self.peer().name,
                send_bye_bounded(&mut prepared.stream, &mut prepared.noise, code, reason).await,
            );
            return false;
        }
        true
    }

    pub(super) async fn admit_prepared(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
        mut prepared: PreparedSession,
    ) {
        if !self.prepared_admitted(&mut prepared).await {
            return;
        }
        let retire = match active.as_ref() {
            Some(session) => self.cut_if_silent(session).await,
            None => false,
        };
        // The slot is cleared only when this loop observes the session task's
        // end, but the peer sees the close earlier: the driver has already
        // written its bye or dropped the socket. A peer that redials the moment
        // it sees that close can therefore arrive while the dead session still
        // occupies the slot. A session whose driver has stopped can never carry
        // another frame, so it does not take part in arbitration: retire it
        // through the ordinary close path and admit the new session.
        let mut retired_retained = None;
        if retire
            || active
                .as_ref()
                .is_some_and(|session| session.handle.is_closed())
        {
            let closed = self
                .take_active_session(active)
                .expect("the session to retire was checked above");
            let carrier = closed.carrier;
            let reason = closed
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            tracing::info!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                name = %self.peer().name, ?carrier, reason = close_kind(&reason), detail = ?reason,
                "session with a peer closed before a new session was admitted");
            self.judge_bridges_beside(&reason, &closed.negotiated);
            let class = self.after_session_close(&reason, carrier).await;
            if matches!(
                class,
                SessionCloseClass::Rotation | SessionCloseClass::Dormant
            ) {
                retired_retained = Some((class, closed.negotiated));
            }
        }
        let Some(active_session) = active.as_ref() else {
            if let Some((SessionCloseClass::Dormant, negotiated)) = retired_retained {
                // The incumbent's close made the peer dormant. Enter dormancy
                // before activating the successor so its grace deadline bounds
                // the promotion, exactly as when the close is observed first;
                // activating it as an ordinary session would let recovery run
                // past the deadline and start a fresh grace window on failure.
                self.backoff = DIAL_BACKOFF_INITIAL;
                let state = self.enter_dormant(negotiated);
                match self.promote_dormant(state, prepared).await {
                    DormantTransition::Promoted(session) => {
                        self.install_active_session(active, session);
                    }
                    DormantTransition::Remain(state) => *dormant = Some(state),
                    DormantTransition::Cleared | DormantTransition::Shutdown => {}
                }
                return;
            }
            if let Some(session) = self.activate_prepared(prepared).await {
                self.install_active_session(active, session);
            } else if let Some((class, negotiated)) = retired_retained {
                if class == SessionCloseClass::Rotation {
                    self.link.admission.set_rotating(
                        &self.link.session,
                        usize::try_from(negotiated.peer_max_in_flight)
                            .unwrap_or(usize::MAX)
                            .max(1),
                    );
                }
                self.backoff = DIAL_BACKOFF_INITIAL;
                *dormant = Some(self.enter_dormant(negotiated));
            }
            return;
        };

        match session_winner(active_session, &prepared) {
            SessionWinner::First => self.refuse_duplicate(&mut prepared).await,
            SessionWinner::Second => {
                let active_session = self
                    .take_active_session(active)
                    .expect("replacement winner requires an active session");
                const REASON: &str = "active session lost duplicate arbitration";
                let carrier = active_session.carrier;
                let reason = self
                    .close_replaced(active_session, DUPLICATE_SESSION_BYE, REASON)
                    .await;
                self.after_session_close(&reason, carrier).await;
                if let Some(session) = self.activate_prepared(prepared).await {
                    self.install_active_session(active, session);
                }
            }
        }
    }

    /// Cut `session` off if its peer no longer answers there, and say whether
    /// that was so. A session whose peer is gone takes no part in the choice
    /// between two sessions (fed-wire §2.1): a phone that left its Wi-Fi comes
    /// back on a new connection long before the old one runs into its silence
    /// limit.
    async fn cut_if_silent(&self, session: &ActivePeerSession) -> bool {
        if session.handle.is_closed() || self.still_answers(session).await {
            return false;
        }
        tracing::info!(target: "runtime",
            peer_id = %self.peer().public_key.fingerprint(), name = %self.peer().name,
            carrier = ?session.carrier,
            "the older session with a peer no longer answers; the new one takes its place");
        session.handle.close_stale();
        true
    }

    /// Tell the peer that its older session stays and `prepared` doesn't.
    async fn refuse_duplicate(&self, prepared: &mut PreparedSession) {
        let (code, message) = self.link.admission.pairing_removal_bye().map_or(
            (
                DUPLICATE_SESSION_BYE,
                "duplicate session lost deterministic arbitration",
            ),
            |code| (code, "recipient is tombstoned"),
        );
        log_undelivered_bye(
            &self.peer().name,
            send_bye_bounded(&mut prepared.stream, &mut prepared.noise, code, message).await,
        );
    }

    /// Wait for `recovery`, which asks the peer about open changes on `session`,
    /// and choose meanwhile between `session` and the peer's other connections.
    ///
    /// Two computers that dial each other at the same moment can each be here
    /// with the connection that it dialed itself. A connection answers only once
    /// its computer has taken it, so without a choice each would wait for an
    /// answer until its time is up.
    async fn recover_or_replace(
        &mut self,
        session: &ActivePeerSession,
        recovery: impl Future<Output = ReconcileResult>,
    ) -> RecoveryWait {
        tokio::pin!(recovery);
        loop {
            let joined = tokio::select! {
                biased;
                result = &mut recovery => return RecoveryWait::Ended(result),
                Some(joined) = self.preparations.join_next_with_id() => joined,
            };
            let Some(mut prepared) = self.finish_preparation(joined) else {
                continue;
            };
            let mut ended = None;
            let admitted = self.prepared_admitted(&mut prepared);
            if alongside(recovery.as_mut(), &mut ended, admitted).await {
                let silent = self.cut_if_silent(session);
                let silent = alongside(recovery.as_mut(), &mut ended, silent).await;
                if let Some(result) = ended {
                    // Nothing waits any more, so the choice is made as usual,
                    // with the session that comes of this recovery or without.
                    self.keep_for_next_turn(prepared);
                    return RecoveryWait::Ended(result);
                }
                if silent
                    || session.handle.is_closed()
                    || session_winner(session, &prepared) == SessionWinner::Second
                {
                    return RecoveryWait::Replaced(Box::new(prepared));
                }
                let refusal = self.refuse_duplicate(&mut prepared);
                alongside(recovery.as_mut(), &mut ended, refusal).await;
            }
            if let Some(result) = ended {
                return RecoveryWait::Ended(result);
            }
        }
    }

    /// Put a finished hello back where the manager's loop takes it. Before that
    /// the loop handles waiting commands and checks that the peer may still
    /// connect, and whatever cancels pending hellos cancels this one, too.
    fn keep_for_next_turn(&mut self, prepared: PreparedSession) {
        self.preparations.spawn(async move { Some(prepared) });
        #[cfg(test)]
        self.test_preparation_count
            .store(self.preparations.len(), Ordering::SeqCst);
    }

    async fn activate_prepared(&mut self, prepared: PreparedSession) -> Option<ActivePeerSession> {
        let peer_fp = self.peer().public_key.fingerprint();
        let durable_unsettled = match self.has_unsettled_for_peer(&peer_fp).await {
            Ok(has_rows) => has_rows,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                    "send-log activation scan failed");
                true
            }
        };
        let sentinel_present = self
            .recorded_sentinel_present_for_activation_async(
                &peer_fp,
                &prepared.negotiated.peer_ledger_epoch,
            )
            .await;
        let recovery = activation_recovery_for_state(
            self.has_connected_before,
            durable_unsettled,
            sentinel_present,
            self.link.admission.obligations_clear(),
        );
        self.activate_prepared_with_recovery(prepared, recovery, None)
            .await
    }

    pub(super) async fn has_unsettled_for_peer(&self, peer_fp: &str) -> Result<bool, StoreError> {
        let store = Arc::clone(&self.runtime.shared.store);
        let peer_fp = peer_fp.to_owned();
        // A failed read counts as unsettled, which is what activation
        // substitutes for a store error; `run_blocking` has logged it.
        run_blocking("unsettled send-log read", move || {
            store.send_log_has_unsettled_for_peer(&peer_fp)
        })
        .await
        .unwrap_or(Ok(true))
    }

    pub(super) async fn recorded_sentinel_present_for_activation_async(
        &self,
        peer_fp: &str,
        peer_ledger_epoch: &str,
    ) -> bool {
        if self.has_connected_before {
            return false;
        }
        let store = Arc::clone(&self.runtime.shared.store);
        let peer_fp = peer_fp.to_owned();
        let epoch = peer_ledger_epoch.to_owned();
        // A failed read assumes the sentinel is present, as a store error does.
        run_blocking("sentinel send-log read", move || {
            match store.send_log_has_recorded_for_epoch(&peer_fp, &epoch) {
                Ok(present) => present,
                Err(error) => {
                    tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                    "send-log sentinel activation scan failed");
                    true
                }
            }
        })
        .await
        .unwrap_or(true)
    }

    /// Open `prepared` as the session with the peer, after the recovery that it
    /// needs. `None` also means that another connection of the peer won during
    /// the recovery; it then waits among the preparations.
    pub(super) async fn activate_prepared_with_recovery(
        &mut self,
        mut prepared: PreparedSession,
        recovery: ActivationRecovery,
        activation_deadline: Option<Instant>,
    ) -> Option<ActivePeerSession> {
        let peer = Arc::clone(&self.runtime.peer);
        let peer_fp = peer.public_key.fingerprint();
        let negotiated = prepared.negotiated.clone();
        let local_max_in_flight = prepared.ours.max_in_flight as usize;
        let offered_features = prepared.ours.features.clone();
        let limits = prepared.limits;
        let session_peer = limits.map_or_else(
            || Arc::clone(&self.runtime.peer),
            |limits| {
                let mut session_peer = Peer::clone(&peer);
                limits.update_peer(&mut session_peer);
                Arc::new(session_peer)
            },
        );
        let carrier = prepared.carrier;
        let candidate = prepared.candidate.clone();
        let source = prepared.source;
        if let Some(code) = self.link.admission.pairing_removal_bye() {
            log_undelivered_bye(
                &peer.name,
                send_bye_bounded(&mut prepared.stream, &mut prepared.noise, code, code).await,
            );
            return None;
        }
        if !self.link.admission.transport_gate_ready() {
            self.pause_before_next_dial();
            tracing::warn!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                name = %peer.name,
                "refusing the transport session of an org member before session-driver creation");
            return None;
        }
        let handshake_hash = prepared.noise.handshake_hash();
        #[cfg(test)]
        let handshake_hash = self.test_handshake_hash.unwrap_or(handshake_hash);
        let (mut driver, handle, events) = SessionDriver::new_with_catalog_credit_pool(
            prepared.stream,
            prepared.noise,
            negotiated.clone(),
            prepared.ours,
            self.runtime.shared.catalog_credit_pool.clone(),
        );
        let pairing_counter = prepared.remote_pairing_generation;
        let last_seen = self
            .runtime
            .shared
            .health
            .last_seen_for_pairing(peer.public_key, pairing_counter);
        driver.observe_last_seen(Arc::clone(&last_seen));
        let last_heard = just_heard();
        driver.observe_last_heard(Arc::clone(&last_heard));
        let rotate = driver.rekey_trigger();
        let poisoned = self
            .runtime
            .shared
            .store
            .is_peer_epoch_poisoned(&peer_fp, &negotiated.peer_ledger_epoch);
        self.runtime.shared.health.set_poisoned_epoch_for_peer(
            peer.public_key,
            &peer.name,
            poisoned.then(|| negotiated.peer_ledger_epoch.clone()),
        );
        let Some((admission_generation, authority_generation, session_fence)) = self
            .link
            .admission
            .bind_session(handle.clone(), &negotiated, poisoned)
        else {
            if let Some(code) = self.link.admission.pairing_removal_bye() {
                let _ = handle.bye(code).await;
                let _ =
                    tokio::time::timeout(fed_core::session::BYE_WRITE_TIMEOUT, driver.run()).await;
            }
            self.pause_before_next_dial();
            return None;
        };
        drop(prepared.settled_hello_log);
        let class = self
            .link
            .admission
            .roster_entry()
            .and_then(|entry| entry.device_class);
        let batch_device = match class {
            Some(DeviceClass::Phone) => Some(fed_core::remote_pair::Class::Phone),
            Some(DeviceClass::App) => Some(fed_core::remote_pair::Class::App),
            _ => None,
        }
        .map(|class| (class, negotiated.peer_supports_subscriptions()));
        let computer = class == Some(DeviceClass::Computer);
        let remote_pair = computer && negotiated.peer_supports_remote_pairing();
        let approval_key = computer && negotiated.peer_supports_approval_key();
        let own_app_key = computer && negotiated.peer_supports_own_app_key();
        let our_app = pairing_counter.filter(|_| own_app_key).map(|generation| {
            self.runtime
                .shared
                .health
                .own_app_for_pairing(peer.public_key, generation)
        });
        let introduce = computer && negotiated.peer_supports_introductions();
        if let Some(hub) = self
            .runtime
            .shared
            .remote_pairing
            .get()
            .filter(|_| computer)
        {
            // Asked of the other computer's own offer: what both support is also
            // empty while this computer isn't ready yet.
            let older = !negotiated
                .peer_offered_features
                .iter()
                .any(|feature| feature == fed_core::remote_pair::FEATURE);
            hub.computer_connected(peer.public_key, older.then(|| session_fence.child_token()));
        }
        let remote_pairing = prepared
            .remote_pairing_generation
            .filter(|generation| {
                (batch_device.is_some() && *generation > 0)
                    || remote_pair
                    || approval_key
                    || own_app_key
                    || introduce
            })
            .map(|generation| {
                let control = crate::remote_pair_runtime::Control {
                    key: peer.public_key,
                    name: peer.name.clone(),
                    generation,
                    session: handshake_hash,
                    handle: handle.clone(),
                    ended: session_fence.child_token(),
                    unanswered_open: Arc::new(AtomicBool::new(false)),
                    ambiguous_open: Arc::new(AtomicBool::new(false)),
                    last_opened: Arc::new(AtomicU64::new(0)),
                    batch_device,
                    remote_pair,
                    approval_key,
                    rsa_approval_key: approval_key && negotiated.peer_supports_rsa_approval_key(),
                    own_app_key,
                    our_app: our_app.clone(),
                    own_app_heard: Arc::default(),
                    introduce,
                    introduce_added: introduce && negotiated.peer_supports_introduction_added(),
                    rotate: Some(rotate.clone()),
                };
                control.observe_driver(&mut driver);
                self.link
                    .admission
                    .track_remote_pairing_end(admission_generation, &control.ended);
                control
            });
        let driver_task = tokio::spawn(driver.run());
        let local_membership_generation = self.runtime.shared.local_membership.generation();

        let pending_status = Arc::clone(&self.link.pending_status);
        let (barrier_tx, startup_barrier) = activation_startup_barrier(pending_status);

        let driver_abort = driver_task.abort_handle();
        // A new session starts unverified and replaces the previous session's
        // mark at once, so a release build is never shown for a session that
        // has not proved it.
        let release_build = self
            .link
            .admission
            .session_release_build(admission_generation);
        self.runtime
            .shared
            .health
            .track_release_build(peer.public_key, &release_build);
        self.runtime
            .shared
            .store
            .management_signals
            .android_proofs()
            .track_session(peer.public_key, &release_build, rotate.clone());
        let omitted_hub = prepared.own_record_hello.omitted_hub;
        self.runtime.shared.health.own_record_sessions().track(
            peer.public_key,
            &self.link.admission,
            rotate,
            prepared.own_record_hello,
            &self.runtime.shared.health,
        );
        if omitted_hub.is_some() || (computer && pairing_counter.is_some()) {
            // Track first so a change can either find this session or commit
            // before the following read, which then finds the changed facts.
            let shared = Arc::clone(&self.runtime.shared);
            let peer = peer.public_key;
            let _ = run_blocking("tracked hello facts", move || {
                if let Some(attempt) = omitted_hub {
                    super::session_preparation::check_tracked_hub_alignment(&shared, peer, attempt);
                }
                if let Ok(Some((generation, permission))) =
                    shared.store.remote_pair_permission(peer)
                {
                    shared
                        .health
                        .own_record_sessions()
                        .pairing_permission_changed(peer, generation, permission);
                }
            })
            .await;
        }
        let session = PeerSession {
            shared: Arc::clone(&self.runtime.shared),
            peer: Arc::clone(&session_peer),
            negotiated: negotiated.clone(),
            handle: handle.clone(),
            link: Arc::clone(&self.link),
            startup_barrier: Some(startup_barrier),
            admission_generation,
            authority_generation,
            local_membership_generation,
            session_fence: session_fence.clone(),
            remote_pairing,
            pairing_ended: None,
            pairing_counter: prepared.remote_pairing_generation,
            vault_hold: StdMutex::default(),
            tombstone_token: self.link.admission.tombstone_token(),
            membership_token: self.link.admission.membership_token(),
            effect_status_limiter: Arc::new(Mutex::new(EffectStatusLimiter::new())),
            pending_list_ids: Arc::new(Mutex::new(HashSet::new())),
            status_holds: Default::default(),
            startup_buffer_policy: StartupBufferPolicy::default(),
            subscriptions: session_subscription_relay(
                &self.runtime.shared,
                &session_peer,
                &negotiated,
                &handle,
                &self.link.admission,
                admission_generation,
                &release_build,
                prepared.remote_pairing_generation,
                &offered_features,
            ),
            handshake_hash,
            release_build,
            session_assertion_handled: AtomicBool::new(false),
            status_reconcile_logged: AtomicBool::new(false),
            #[cfg(test)]
            before_attest_counter_cas: StdMutex::new(None),
            #[cfg(test)]
            test_effect_status_lookup_panics: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            before_confirmation_store: StdMutex::new(None),
            #[cfg(test)]
            before_snapshot_mint: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            startup_buffered: self.activation_buffered.clone(),
            #[cfg(test)]
            snapshot_send_failures: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            snapshot_send_attempts: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            snapshot_build_attempts: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            snapshot_passes_completed: Arc::new(watch::channel(0).0),
            #[cfg(test)]
            session_loop_task_id: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            forwarder_output_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            inline_forwarder_output_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            rotation_refusal_wait: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            inline_forwarder_output_prefill: Arc::new(StdMutex::new(Vec::new())),
            #[cfg(test)]
            forwarder_output_attempt_order: Arc::new(StdMutex::new(Vec::new())),
            #[cfg(test)]
            terminal_delivery_task_id: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            session_close_task_id: Arc::new(StdMutex::new(None)),
        };
        let (notice_tx, notices) = mpsc::channel(1);
        let leave_session = pairing_counter.map(|counter| {
            self.runtime.shared.roster.leave_teardown.register(
                peer.public_key,
                counter,
                handle.clone(),
            )
        });
        #[cfg(test)]
        let activation_session_closed = self.activation_session_closed.clone();
        let task = tokio::spawn(async move {
            let _leave_session = leave_session;
            let reason = session.run_with_notice(events, notice_tx).await;
            driver_task.abort();
            #[cfg(test)]
            if let Some(closed) = activation_session_closed {
                closed.notify_waiters();
            }
            reason
        });

        let opened = ActivePeerSession {
            candidate,
            handle: handle.clone(),
            last_heard,
            task,
            notices,
            carrier,
            negotiated: negotiated.clone(),
            hub_pairing: prepared.hub_pairing,
        };

        let recovery_owner = self.link.recovery_owner();
        let reconciliation = match recovery {
            ActivationRecovery::SynchronousDormant | ActivationRecovery::SynchronousReconnect => {
                let recovery =
                    self.recovery(&negotiated, Some(handle.clone()), recovery_owner.clone());
                let recovery = self.recover_or_replace(&opened, recovery);
                let waited = match activation_deadline {
                    Some(deadline) => tokio::time::timeout_at(deadline.into(), recovery).await,
                    None => Ok(recovery.await),
                };
                match waited {
                    Ok(RecoveryWait::Ended(result)) => result,
                    Ok(RecoveryWait::Replaced(winner)) => {
                        // As for an established session, the winner may answer
                        // the peer only after this session's task has ended.
                        self.close_replaced(
                            opened,
                            DUPLICATE_SESSION_BYE,
                            "recovering session lost duplicate arbitration",
                        )
                        .await;
                        driver_abort.abort();
                        self.keep_for_next_turn(*winner);
                        return None;
                    }
                    Err(_) => {
                        self.finish_failed_activation(
                            opened.task,
                            &handle,
                            RECOVERY_INCOMPLETE_BYE,
                            "session recovery deadline elapsed",
                        )
                        .await;
                        driver_abort.abort();
                        return None;
                    }
                }
            }
            // Background is selected only for a fresh authority with no durable
            // unsettled rows, recorded sentinel, or generation obligations. This
            // final scan preserves that clean-start invariant; wire reconciliation
            // and owner delivery must remain synchronous and finish before admission opens.
            ActivationRecovery::Background => {
                self.recovery(&negotiated, None, recovery_owner.clone())
                    .await
            }
        };
        if reconciliation != ReconcileResult::Complete {
            let poisoned = self
                .runtime
                .shared
                .store
                .is_peer_epoch_poisoned(&peer_fp, &negotiated.peer_ledger_epoch);
            self.runtime.shared.health.set_poisoned_epoch_for_peer(
                peer.public_key,
                &peer.name,
                poisoned.then(|| negotiated.peer_ledger_epoch.clone()),
            );
            self.finish_failed_activation(
                opened.task,
                &handle,
                RECOVERY_INCOMPLETE_BYE,
                "session recovery incomplete",
            )
            .await;
            driver_abort.abort();
            return None;
        }
        if negotiated.peer_supports_effects() {
            let store = Arc::clone(&self.runtime.shared.store);
            let watermark_peer = peer_fp.clone();
            let watermark_epoch = negotiated.peer_ledger_epoch.clone();
            // A keepalive can let the destination prune its ledger. Do not seed
            // the writer before recovery has checked for a same-epoch contradiction.
            match run_blocking("session watermark read", move || {
                let prior = store.send_log_prior_watermarks(&watermark_peer, &watermark_epoch)?;
                let current = store.send_log_settled_watermark(&watermark_peer)?;
                if store.is_peer_epoch_poisoned(&watermark_peer, &watermark_epoch) {
                    return Ok((None, Vec::new()));
                }
                Ok::<_, cortexkit_store::StoreError>((current, prior))
            })
            .await
            {
                Ok(Ok((current, prior))) => {
                    if let Some(watermark) = current {
                        let _ = handle.set_watermark(watermark).await;
                    }
                    if !prior.is_empty() {
                        let _ = handle.set_prior_watermarks(prior).await;
                    }
                }
                Err(_) => {}
                Ok(Err(e)) => {
                    tracing::error!(target: "runtime", error = %e,
                        "send-log session watermark load failed")
                }
            }
            let store = Arc::clone(&self.runtime.shared.store);
            let attested_peer = peer.public_key;
            let attested_fp = peer_fp.clone();
            let incarnation = negotiated.peer_incarnation.clone();
            // A failed task leaves the incarnation unmapped too; `run_blocking`
            // has logged it.
            if let Ok(Err(error)) = run_blocking("serving attestation", move || {
                store.ledger_note_attested_incarnation(&attested_fp, attested_peer, &incarnation)
            })
            .await
            {
                // A failed attestation read leaves this incarnation unmapped, so
                // quota remains fail-closed while the otherwise healthy session runs.
                tracing::error!(target: "runtime", peer_id = %peer_fp,
                    peer_incarnation = %negotiated.peer_incarnation, %error,
                    "could not record that a peer's new incarnation replaces its old serving quota");
            }
        }
        if activation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            self.finish_failed_activation(
                opened.task,
                &handle,
                RECOVERY_INCOMPLETE_BYE,
                "session activation deadline elapsed",
            )
            .await;
            driver_abort.abort();
            return None;
        }
        if !self
            .link
            .activate_session(admission_generation, local_max_in_flight)
            .await
        {
            self.finish_failed_activation(
                opened.task,
                &handle,
                "fed_admission_fenced",
                "session activation was fenced",
            )
            .await;
            driver_abort.abort();
            return None;
        }
        self.link.session.set_limits(limits);
        let _ = barrier_tx.send(());
        self.link.follow_up_kept_open(
            recovery_owner,
            handle.clone(),
            negotiated.peer_ledger_epoch.clone(),
            admission_generation,
            session_fence,
        );
        self.runtime.shared.health.set_established_for_pairing(
            peer.public_key,
            &peer.name,
            carrier,
            negotiated.quantum_safe,
            (
                pairing_counter,
                last_seen,
                negotiated.peer_announcement.lets_you_add,
                our_app,
            ),
        );

        self.backoff = DIAL_BACKOFF_INITIAL;
        self.refused_for_now.store(false, Ordering::Relaxed);
        self.lost_in_activation.store(false, Ordering::Relaxed);
        self.winning_transport = Some(source);
        self.has_connected_before = true;
        Some(opened)
    }

    pub(super) async fn finish_failed_activation(
        &self,
        task: tokio::task::JoinHandle<CloseReason>,
        handle: &SessionHandle,
        code: &str,
        reason: &str,
    ) {
        // Serving admission stays closed behind the startup barrier. The BYE
        // tells the peer why activation failed. Wait for the driver's close
        // event before fencing the transport, or the queued BYE could be lost
        // and buffered callers would see EOF without an explicit refusal.
        let wire_code = self.link.admission.pairing_removal_bye().unwrap_or(code);
        let _ = handle.bye(wire_code).await;
        let ended = task
            .await
            .map(|ended| local_bye_reason(ended, wire_code, code));
        if ended.as_ref().is_ok_and(connection_lost) {
            // Neither side turned the session down, so the next one can work as
            // soon as there is a connection.
            self.lost_in_activation.store(true, Ordering::Relaxed);
        } else {
            self.pause_before_next_dial();
        }
        let mut gate_reason = reason;
        if let Ok(ended) = &ended {
            self.runtime
                .shared
                .health
                .note_session_end_for_peer(self.peer().public_key, ended);
            // The gate keeps this reason until the next session. A peer that
            // went away in the middle of activation is only absent, and must
            // not look like one whose recovery failed.
            if connection_lost(ended)
                || matches!(ended, CloseReason::PeerBye { code } if code == SHUTDOWN_BYE)
            {
                gate_reason = "peer session closed";
            }
        }
        self.link.admission.close(gate_reason);
    }

    /// The recovery on a new session, before it opens. It doesn't borrow the
    /// manager, which takes other connections meanwhile. Without `handle` it
    /// asks the peer nothing.
    fn recovery(
        &self,
        negotiated: &NegotiatedSession,
        handle: Option<SessionHandle>,
        owner: RecoveryOwner,
    ) -> impl Future<Output = ReconcileResult> + Send + 'static {
        #[cfg(test)]
        let wait = match handle {
            Some(_) => self
                .before_recovery
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take(),
            None => None,
        };
        #[cfg(test)]
        let before_scan = self.before_final_activation_scan.lock().unwrap().take();
        let link = Arc::clone(&self.link);
        let peer_fp = self.peer().public_key.fingerprint();
        let negotiated = negotiated.clone();
        async move {
            #[cfg(test)]
            if let Some(wait) = wait {
                let _ = wait.entered.send(());
                let _ = wait.release.await;
            }
            let permit = RecoveryPermit::acquire_with_poison(
                Arc::clone(&link.recovery_lock),
                Arc::clone(&link.recovery_poison),
            )
            .await;
            let result = if negotiated.peer_supports_effects() {
                match handle {
                    Some(handle) => {
                        reconcile_peer(
                            Arc::clone(&link.shared.store),
                            peer_fp.clone(),
                            negotiated.peer_ledger_epoch.clone(),
                            handle,
                            Arc::clone(&link.pending_status),
                            RecoveryContext {
                                owner: Some(owner.clone()),
                                admission: Arc::clone(&link.admission),
                            },
                            &permit,
                        )
                        .await
                    }
                    None => ReconcileResult::Complete,
                }
            } else {
                ReconcileResult::Complete
            };
            match result {
                ReconcileResult::Complete => {}
                // Between computers, a poisoned epoch keeps the session closed until
                // the other computer presents a new one.
                ReconcileResult::CompletePoisoned => return ReconcileResult::Incomplete,
                ReconcileResult::Incomplete | ReconcileResult::SessionClosed => return result,
            }
            // The final scan is protected by the recovery lock, so activation cannot
            // observe Complete while a durable row or generation obligation remains.
            // Two kinds of rows may stay. The outcome of the one is longer than this
            // session allows, and a connection without that one answer is better
            // than none. The peer still runs the other, and its caller waits; it is
            // asked about again once the session is open.
            let left_out = permit.left_out();
            let kept_open = owner.kept_open_effects();
            let store = Arc::clone(&link.shared.store);
            let admission = Arc::clone(&link.admission);
            let scan_peer_fp = peer_fp.clone();
            let scan = run_blocking("recovery activation scan", move || {
                #[cfg(test)]
                if let Some(hook) = before_scan {
                    hook();
                }
                let _permit = permit;
                store
                    .send_log_unsettled_for_peer(&scan_peer_fp)
                    .map(|rows| {
                        let settled = rows.iter().all(|row| {
                            let effect = EffectRef {
                                incarnation: row.incarnation.clone(),
                                seq: row.seq,
                            };
                            left_out.contains(&effect) || kept_open.contains(&effect)
                        });
                        settled && admission.obligations_clear_except(&kept_open)
                    })
            })
            .await;
            match scan {
                Ok(Ok(true)) => ReconcileResult::Complete,
                // A failed scan task (logged by `run_blocking`) proves nothing, so
                // activation stays refused.
                Ok(Ok(false)) | Err(_) => ReconcileResult::Incomplete,
                Ok(Err(error)) => {
                    // Activation reports only `fed_recovery_incomplete` to the
                    // peer, so the store error is logged here or nowhere. It is
                    // logged on the calling task, not the blocking thread, so it
                    // keeps the caller's tracing context.
                    tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                        "final unsettled send-log scan before activation failed");
                    ReconcileResult::Incomplete
                }
            }
        }
    }

    pub(super) async fn after_session_close(
        &self,
        reason: &CloseReason,
        carrier: CarrierKind,
    ) -> SessionCloseClass {
        self.after_session_close_with_mode(reason, carrier, ProviderStopMode::FlushReplies)
            .await
    }

    async fn after_session_close_with_mode(
        &self,
        reason: &CloseReason,
        carrier: CarrierKind,
        mode: ProviderStopMode,
    ) -> SessionCloseClass {
        self.note_end_of_open_session(reason);
        self.runtime
            .shared
            .health
            .note_session_end_for_peer(self.peer().public_key, reason);
        let protocol_fault = matches!(reason, CloseReason::Violation { .. })
            || matches!(reason, CloseReason::LocalBye { code } | CloseReason::LocalClose { code }
                | CloseReason::PeerBye { code } if code == "fed_protocol_violation");
        let computer = self.link.admission.is_computer();
        // Decoder violations, including catalog byte caps, do not identify the
        // offending frame. Retain the last verified computer catalog as away;
        // only a typed Class-A module/tool count-cap rejection revokes it.
        let retain_catalog = computer
            && protocol_fault
            && !self
                .link
                .admission
                .lock_state()
                .session
                .as_ref()
                .is_some_and(|session| session.catalog_rejected);
        let class = if computer
            && !protocol_fault
            && (matches!(
                reason,
                CloseReason::Transport { .. }
                    | CloseReason::TransportClosed { .. }
                    | CloseReason::Stale
            ) || matches!(reason, CloseReason::PeerBye { code } if code == SHUTDOWN_BYE))
        {
            self.runtime
                .shared
                .health
                .set_away_for_peer(self.peer().public_key, &self.peer().name);
            SessionCloseClass::Dormant
        } else {
            classify_close(reason, carrier)
        };
        match class {
            SessionCloseClass::Partition | SessionCloseClass::Graceful => {
                if retain_catalog {
                    self.link.mark_catalog_away(self.peer().public_key).await;
                }
                self.link
                    .teardown_reachable_close_inner(retain_catalog, mode)
                    .await;
            }
            SessionCloseClass::Dormant => self.link.settle_lost_pure_calls().await,
            SessionCloseClass::Rotation => {
                if self.link.admission.is_computer() {
                    self.runtime
                        .shared
                        .health
                        .set_away_for_peer(self.peer().public_key, &self.peer().name);
                }
                let capacity = self.link.admission.lock_state().demand_limit;
                self.link
                    .admission
                    .set_rotating(&self.link.session, capacity);
                self.link.complete_rotation().await;
            }
        }
        class
    }

    async fn drain_control(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        while !self.withdrawn {
            let Ok(command) = self.runtime.control_rx.try_recv() else {
                break;
            };
            self.apply_control(command, active, dormant).await;
        }
    }

    pub(super) async fn apply_control(
        &mut self,
        command: PeerControl,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        match command {
            PeerControl::LiveCandidates(candidates) => {
                self.live_offers = candidates
                    .into_iter()
                    .map(|candidate| LiveOffer {
                        candidate,
                        received_at: tokio::time::Instant::now(),
                    })
                    .collect();
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
            PeerControl::CandidatesRefreshed => {
                // Persisted candidates changed; reset backoff so the next loop
                // turn re-reads them and dials without waiting out the backoff.
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
            PeerControl::RegistryLifetimesRefreshed => {}
            PeerControl::CameOnline => {
                // An open session has no pause to end.
                if active.is_none() {
                    self.note_came_online();
                }
            }
            PeerControl::PairingGranted => {
                self.attempted_dial_endpoints.clear();
                self.backoff = DIAL_BACKOFF_INITIAL;
                self.refused_for_now.store(false, Ordering::Relaxed);
                self.lost_in_activation.store(false, Ordering::Relaxed);
                self.relay_retry_after = None;
            }
            PeerControl::Woke => match active {
                Some(session) => session.close_if_silent(),
                None => self.note_came_online(),
            },
            PeerControl::SnapshotWithdrawn => {
                if self.runtime.origin == PeerOrigin::RendezvousDiscovered {
                    self.link.share_slot.close(SNAPSHOT_ABSENT_BYE);
                    self.runtime
                        .shared
                        .leaf_bridges
                        .close_peer(self.peer().public_key);
                }
                self.cancel_pending_connections().await;
                self.live_offers.clear();
                self.close_active_for_snapshot_withdrawal(active, dormant)
                    .await;
                if self.runtime.origin == PeerOrigin::RendezvousDiscovered {
                    self.withdrawn = true;
                }
            }
            PeerControl::ProfileWithdrawn(done) => {
                self.link.forget_catalog().await;
                self.link.share_slot.close(SNAPSHOT_ABSENT_BYE);
                self.runtime
                    .shared
                    .leaf_bridges
                    .close_peer(self.peer().public_key);
                self.cancel_preparations().await;
                self.cancel_pending_connections().await;
                self.close_active_for_snapshot_withdrawal(active, dormant)
                    .await;
                self.link.teardown_reachable_close().await;
                self.withdrawn = true;
                let _ = done.send(());
            }
            PeerControl::RosterChanged(entry) => {
                if !entry.effective_verified() {
                    if entry.gone_from_account
                        || matches!(entry.provenance, Provenance::Local(LocalTrust::Revoked))
                    {
                        self.link.machine_notice("unpaired");
                    }
                    self.cancel_pending_connections().await;
                    if entry.gone_from_account {
                        // The account removed the device, so its session ends at
                        // once and doesn't wait for running calls. No tombstone is
                        // latched: the account may list the device again.
                        self.link.share_slot.close(SNAPSHOT_ABSENT_BYE);
                        self.runtime
                            .shared
                            .leaf_bridges
                            .close_peer(self.peer().public_key);
                        self.close_active_for_snapshot_withdrawal(active, dormant)
                            .await;
                    } else if self.link.admission.hard_fenced() {
                        self.close_active_for_tombstone(active, dormant).await;
                    } else {
                        self.close_active_for_roster(active, dormant).await;
                    }
                    // Providers are withdrawn only after the session drain has
                    // completed, so no provider task can cancel a ledgered effect.
                    self.link.invalidate_roster(entry).await;
                } else {
                    self.link.invalidate_roster(entry).await;
                }
            }
            PeerControl::LocalMembershipChanged { hard_fence } => {
                self.cancel_pending_connections().await;
                if hard_fence {
                    self.close_active_for_local_hard_fence(active, dormant)
                        .await;
                } else {
                    self.close_active_for_roster(active, dormant).await;
                }
                self.link.teardown_providers().await;
            }
            PeerControl::RelayGrant(ticket) => {
                if dormant
                    .as_ref()
                    .is_some_and(|state| Instant::now() >= state.deadline)
                {
                    let _ = dormant.take();
                    self.partition_dormant("dormant reconnect grace elapsed")
                        .await;
                    return;
                }
                self.start_relay_dial(*ticket).await;
            }
            PeerControl::Tombstone => {
                self.link.machine_notice("unpaired");
                self.cancel_pending_connections().await;
                self.close_active_for_tombstone(active, dormant).await;
                let name = self.peer().name.clone();
                self.runtime.shared.health.set_for_peer(
                    self.peer().public_key,
                    &name,
                    health::TUNNEL_TOMBSTONED,
                );
            }
            PeerControl::TombstoneCleared => {
                self.link.admission.clear_tombstone();
                self.backoff = DIAL_BACKOFF_INITIAL;
            }
        }
    }

    pub(super) async fn close_active_for_snapshot_withdrawal(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        self.link
            .admission
            .close_session_admission(SNAPSHOT_ABSENT_BYE);
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let reason = self
                .end_active_after_withdrawal(active, SNAPSHOT_ABSENT_BYE)
                .await;
            self.after_session_close_with_mode(&reason, carrier, ProviderStopMode::Abort)
                .await;
        }
    }

    pub(super) async fn close_active_for_roster(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        self.link.share_slot.close(FED_SUSPENDED_BYE);
        self.runtime
            .shared
            .leaf_bridges
            .close_peer(self.peer().public_key);
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        // Origin-side armed/handed-off MutationGuards are waited through the
        // authority obligation count. Serving-side admitted-unsettled dispatches
        // remain live and settle under ledger_dispatch_max; no provider
        // force-cancel is permitted on either ownership path.
        let drain_budget = Duration::from_millis(self.peer().ledger_dispatch_max_ms)
            + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS);
        // The budget is ten minutes plus one second by default, and the manager
        // processes no peer-control message while it waits. Shutdown must not
        // wait that long, so it ends the wait: fence the session as the
        // expired-deadline path does (ledgered work is still not cancelled) and
        // leave `active` in place, so the run loop's next shutdown check closes
        // it with `close_active_for_shutdown`. An unpairing also ends it: its
        // command waits behind this one, and the policy reload waits for the
        // answer. The same unpairing cuts the running calls off anyway if its
        // command comes first.
        let expired = tokio::select! {
            settled = self
                .link
                .admission
                .wait_for_drain(tokio::time::Instant::now() + drain_budget) => !settled,
            () = self.link.admission.runtime_withdrawn.cancelled() => false,
            () = self.runtime.shared.shutdown.cancelled() => {
                log_interrupted_drain(self.peer());
                self.link.admission.fence_session(FED_SUSPENDED_BYE);
                return;
            }
        };
        if expired {
            tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                name = %self.peer().name,
                "drain deadline of a peer expired; fencing without cancelling ledgered work");
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            // Put the terminal bye on the wire before fencing the session task;
            // the fence is the authority safeguard, not the user-visible code.
            let reason = self
                .end_active_after_withdrawal(active, FED_SUSPENDED_BYE)
                .await;
            self.link.admission.fence_session(FED_SUSPENDED_BYE);
            self.after_session_close_with_mode(&reason, carrier, ProviderStopMode::Abort)
                .await;
        } else {
            self.link.admission.fence_session(FED_SUSPENDED_BYE);
        }
    }

    async fn end_active_after_withdrawal(
        &self,
        active: ActivePeerSession,
        code: &'static str,
    ) -> CloseReason {
        let wire_code = self.link.admission.pairing_removal_bye().unwrap_or(code);
        let _ = active.handle.bye(wire_code).await;
        active.task.await.map_or_else(
            |e| CloseReason::Transport {
                what: format!("session task failed: {e}"),
            },
            |reason| local_bye_reason(reason, wire_code, code),
        )
    }

    pub(super) async fn close_active_for_tombstone(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        self.link.machine_notice("unpaired");
        self.link.forget_catalog().await;
        self.link.share_slot.close(RECIPIENT_TOMBSTONED_BYE);
        self.runtime
            .shared
            .leaf_bridges
            .close_peer(self.peer().public_key);
        self.link
            .admission
            .close_session_admission(RECIPIENT_TOMBSTONED_BYE);
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let _ = active.handle.bye(RECIPIENT_TOMBSTONED_BYE).await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            // The session task observes the driver's Closed event only after
            // send_bye has finished writing, so token cancellation cannot abort
            // a queued terminal once this await completes.
            self.link.admission.publish_tombstone();
            self.after_session_close_with_mode(&reason, carrier, ProviderStopMode::Abort)
                .await;
        } else {
            self.link.admission.publish_tombstone();
        }
    }

    async fn close_active_for_local_hard_fence(
        &mut self,
        active: &mut Option<ActivePeerSession>,
        dormant: &mut Option<DormantPeerState>,
    ) {
        self.link.share_slot.close(SENDER_MEMBERSHIP_FENCED_BYE);
        self.link
            .admission
            .close_session_admission(SENDER_MEMBERSHIP_FENCED_BYE);
        if dormant.take().is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(active) {
            let carrier = active.carrier;
            let _ = active.handle.bye(SENDER_MEMBERSHIP_FENCED_BYE).await;
            let reason = active
                .task
                .await
                .unwrap_or_else(|e| CloseReason::Transport {
                    what: format!("session task failed: {e}"),
                });
            self.link
                .admission
                .fence_session(SENDER_MEMBERSHIP_FENCED_BYE);
            self.after_session_close_with_mode(&reason, carrier, ProviderStopMode::Abort)
                .await;
        } else {
            self.link
                .admission
                .fence_session(SENDER_MEMBERSHIP_FENCED_BYE);
        }
    }

    pub(super) async fn close_active_for_shutdown(
        mut self,
        mut active: Option<ActivePeerSession>,
        dormant: Option<DormantPeerState>,
    ) {
        const REASON: &str = "peer runtime shutting down";
        self.link.share_slot.close(SHUTDOWN_BYE);
        self.cancel_pending_connections().await;
        if active.is_none() {
            self.link.admission.close(REASON);
        } else {
            self.link.admission.close_session_admission(REASON);
        }
        if dormant.is_some() {
            self.link.teardown_reachable_close().await;
        }
        if let Some(active) = self.take_active_session(&mut active) {
            let carrier = active.carrier;
            let reason = self.close_gracefully(active, SHUTDOWN_BYE, REASON).await;
            self.after_session_close_with_mode(&reason, carrier, ProviderStopMode::Abort)
                .await;
        }
    }

    /// Close `active` with the bye `code` and return how its session ended.
    ///
    /// New change requests this computer sends to the peer, and calls the
    /// peer sends here, stop at once, but the
    /// session handle stays writable until the session task has ended: the
    /// driver writes the bye within its own write bound and only then closes.
    /// Fencing first would stop the driver before it writes anything, and the
    /// peer would see a bare transport close instead of the reason. Once the
    /// task has ended the admission is closed in full, which fences whatever
    /// is left. Revocations do not come through here: they fence at once.
    pub(super) async fn close_gracefully(
        &self,
        active: ActivePeerSession,
        code: &str,
        reason: &str,
    ) -> CloseReason {
        self.link.admission.close_session_admission(reason);
        say_goodbye(&active.handle, code, &self.runtime.shared.health).await;
        let closed = session_end(active.task.await);
        self.link.admission.close(reason);
        closed
    }

    /// As [`Self::close_gracefully`], for a session that a waiting one replaces:
    /// the goodbye gets [`REPLACED_GOODBYE_WAIT`]. It goes behind the frame
    /// that is being written, which can take as long as the peer may be silent.
    pub(super) async fn close_replaced(
        &self,
        mut active: ActivePeerSession,
        code: &str,
        reason: &str,
    ) -> CloseReason {
        self.link.admission.close_session_admission(reason);
        let goodbye = async {
            say_goodbye(&active.handle, code, &self.runtime.shared.health).await;
            (&mut active.task).await
        };
        let ended = match tokio::time::timeout(REPLACED_GOODBYE_WAIT, goodbye).await {
            Ok(ended) => ended,
            Err(_) => {
                active.handle.fence();
                active.task.await
            }
        };
        self.link.admission.close(reason);
        session_end(ended)
    }

    /// Whether the peer still answers on `session`, the older of two
    /// established ones.
    pub(super) async fn still_answers(&self, session: &ActivePeerSession) -> bool {
        let heard_lately = session.last_heard.age() <= HEARD_LATELY;
        // Two computers that dial each other at the same moment both have to
        // choose. Until the other one has chosen `session`, nothing reads or
        // answers there. Each would take its own older session for dead and keep
        // the newer one, and those are two different ones. A computer that was
        // paired before there were classes has none.
        let entry = self.link.admission.roster_entry();
        let may_be_a_computer = match entry.and_then(|entry| entry.device_class) {
            Some(DeviceClass::Phone | DeviceClass::Sim | DeviceClass::App) => false,
            Some(DeviceClass::Computer) | None => true,
        };
        if may_be_a_computer && !session.last_heard.was_heard() && heard_lately {
            return true;
        }
        match session.handle.echo(OLDER_ECHO_WAIT, OLDER_ECHO_WAIT).await {
            Ok(()) => true,
            Err(EchoError::Unsupported | EchoError::Replaced) => heard_lately,
            Err(EchoError::Unanswered | EchoError::Closed) => false,
        }
    }

    /// A session that was open here has ended. The peer may have refused it. If
    /// not, it worked, and the next refusal starts with the shortest pause again.
    fn note_end_of_open_session(&self, ended: &CloseReason) {
        if matches!(ended, CloseReason::PeerBye { code }
            if code == MACHINE_UNPROVEN_BYE || code == RECOVERY_INCOMPLETE_BYE
                || (code == RECIPIENT_TOMBSTONED_BYE && self.link.admission.is_computer()))
        {
            self.pause_before_next_dial();
        } else {
            *crate::lock_poison::lock(&self.refused_backoff) = DIAL_BACKOFF_INITIAL;
        }
    }

    pub(super) fn pause_before_next_dial(&self) {
        self.refused_for_now.store(true, Ordering::Relaxed);
    }

    /// Whether the next dial has to wait, because the last session came to
    /// nothing after its hello. After a refusal this sets the wait, which is
    /// longer each time; otherwise it is the one of any failed dial.
    fn takes_activation_pause(&mut self) -> Option<ActivationPause> {
        let lost = self.lost_in_activation.swap(false, Ordering::Relaxed);
        if !self.refused_for_now.swap(false, Ordering::Relaxed) {
            return lost.then_some(ActivationPause::ConnectionLost);
        }
        let mut refused_backoff = crate::lock_poison::lock(&self.refused_backoff);
        self.backoff = *refused_backoff;
        *refused_backoff = (*refused_backoff * 2).min(DIAL_BACKOFF_CAP);
        Some(ActivationPause::Refused)
    }

    /// Wait out the backoff after a failed dial. Ends early with a connection
    /// to prepare, a hello that finished meanwhile, or a command that may
    /// change what is dialled; otherwise returns `Retry` at the deadline.
    pub(super) async fn sleep_after_failed_dial(&mut self) -> DialAttempt {
        if self.came_online_during_sweep() {
            return DialAttempt::Retry;
        }
        let wait = self.next_failed_dial_wait();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => return DialAttempt::Retry,
                // An inbound hello started before the dial failed can finish
                // during the backoff. The peer already treats that session as
                // established, so activate it now: the backoff can last longer
                // than the peer waits before it drops a silent session as
                // stale. A hello that failed leaves nothing to act on, so the
                // wait goes on.
                joined = self.preparations.join_next_with_id(), if !self.preparations.is_empty() => {
                    if let Some(prepared) = self.finish_preparation(joined.expect("preparation task set was nonempty")) {
                        return DialAttempt::Prepared(Box::new(prepared));
                    }
                }
                joined = self.relay_dials.join_next_with_id(), if !self.relay_dials.is_empty() => {
                    if let Some(raw) = self.finish_relay_dial(joined.expect("relay task set was nonempty")) {
                        return DialAttempt::Connected(Box::new(raw));
                    }
                }
                accepted = self.runtime.accepted_rx.recv(), if !self.runtime.accepted_rx.is_closed() => {
                    if let Some(raw) = accepted {
                        return DialAttempt::Connected(Box::new(raw));
                    }
                }
                command = self.runtime.control_rx.recv(), if !self.runtime.control_rx.is_closed() => {
                    if let Some(command) = command {
                        if matches!(command, PeerControl::RegistryLifetimesRefreshed) {
                            continue;
                        }
                        // A relay grant only starts a task in `relay_dials`, which
                        // this loop already polls, so the wait goes on. Any other
                        // command ends the wait: candidate updates reset `backoff`,
                        // but `deadline` above was fixed before they arrived, so
                        // only a return to `run` lets fresh addresses (including a
                        // live offer with a short lifetime) be dialled now rather
                        // than after the previous backoff deadline.
                        let wakes_dial_plan = !matches!(command, PeerControl::RelayGrant(_));
                        let mut active = None;
                        let mut dormant = None;
                        self.apply_control(command, &mut active, &mut dormant).await;
                        if self.withdrawn || wakes_dial_plan { return DialAttempt::Retry; }
                    }
                }
                () = self.runtime.shared.shutdown.cancelled() => return DialAttempt::Shutdown,
                Ok(()) = self.local_subnets.changed() => {
                    self.reset_for_local_network_change();
                    return DialAttempt::Retry;
                }
            }
        }
    }

    fn next_failed_dial_wait(&mut self) -> Duration {
        let static_endpoint = self
            .attempted_dial_endpoints
            .iter()
            .any(|(kind, _)| *kind == DirectCandidateKind::StaticProfile);
        self.attempted_dial_endpoints.clear();
        if self.runtime.admission.unpaired_there() {
            return self
                .relay_retry_after
                .take()
                .map_or(TOMBSTONED_BACKOFF, |wait| {
                    wait.clamp(TOMBSTONED_BACKOFF, RELAY_RETRY_AFTER_CAP)
                });
        }
        if let Some(retry_after) = self.relay_retry_after.take() {
            // The refusal says nothing about the peer, so its own pause doesn't
            // grow.
            return retry_after.clamp(DIAL_BACKOFF_INITIAL, RELAY_RETRY_AFTER_CAP);
        }
        if static_endpoint {
            let cap = Duration::from_secs(300);
            cortexkit_fed_client::dial::next_dial_delay(&mut self.backoff, cap).min(cap)
        } else {
            self.backoff = self.backoff.min(DIAL_BACKOFF_CAP);
            cortexkit_fed_client::dial::next_dial_delay(&mut self.backoff, DIAL_BACKOFF_CAP)
        }
    }
}
