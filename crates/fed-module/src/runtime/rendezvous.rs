use super::account_change::is_former_removal;
use super::*;
use cortexkit_fed_client::control::{ControlError, RegistryMirror};

/// Persist grant receipt before routing it to the dial worker.
///
/// A diagnostic write is deliberately fail-open: the daemon still redeems the
/// grant when storage is unavailable, while the missing row truthfully reports
/// that this store captured no evidence for that attempt.
pub(crate) fn capture_relay_attempt_receipt(store: &FedStore, ticket: &mut RelayGrantTicket) {
    match store.rdv_begin_relay_attempt(
        &ticket.grant().pipe_id,
        ticket.grant().issued_at_ms.as_str(),
        ticket.receipt().local_received_at_ms,
    ) {
        Ok(row_id) => ticket.set_relay_attempt_row_id(row_id),
        Err(error) => tracing::warn!(target: "runtime", pipe_id = %ticket.grant().pipe_id, %error,
            "dropping the receipt stamp of a relay attempt"),
    }
}

pub(super) fn select_push_targets(
    entries: Vec<(PublicKey, RosterEntry)>,
    profile: &Profile,
    tombstoned: impl Fn(PublicKey) -> bool,
) -> Vec<PushTarget> {
    let mut targets: Vec<_> = entries
        .into_iter()
        .filter(|(_, entry)| entry.device_class == Some(crate::roster::DeviceClass::Phone))
        .filter(|(_, entry)| entry.effective_verified())
        .filter(|(key, _)| !tombstoned(*key))
        .map(|(public_key, _)| PushTarget {
            name: profile
                .peer_by_key(&public_key)
                .map(|peer| peer.name.clone())
                .unwrap_or_else(|| public_key.fingerprint()),
            public_key,
        })
        .collect();
    targets.sort_by_key(|target| target.public_key.fingerprint());
    targets
}

/// The one accessor for a peer's name and key record (N1 design §4.2).
///
/// The durable facts are read FIRST and the in-memory gate is evaluated
/// SECOND. The admission lock is never held across I/O, so evaluating the
/// gate first would leave a window in which a downgrade lands after the gate
/// passed and stale facts are served once. Returns `None` unless the durable
/// row is verified and not tombstoned and the peer passes the gate, and when
/// there is nothing to serve. The name is served only from the id bound at
/// pairing, and only while the peer has not contradicted it.
pub(super) fn serve_peer_keys(
    store: &FedStore,
    peer: PublicKey,
    admission: &PeerAdmission,
) -> Option<PeerKeys> {
    serve_peer_keys_with(store, peer, admission, || store.rdv_registry_platform(peer))
}

/// [`serve_peer_keys`] with the registry-platform read passed in, so tests
/// can count and interleave it.
///
/// The platform hint is read only after the facts and the gate have already
/// admitted the peer: a peer that will be refused anyway costs one store
/// read, not two. The gate is evaluated again after the platform read, so
/// every durable read still precedes the gate decision that is acted on.
pub(super) fn serve_peer_keys_with(
    store: &FedStore,
    peer: PublicKey,
    admission: &PeerAdmission,
    read_registry_platform: impl FnOnce() -> Result<Option<String>, StoreError>,
) -> Option<PeerKeys> {
    let facts = match store.learned_facts_read(peer) {
        Ok(Some(facts)) => facts,
        Ok(None) => return None,
        Err(error) => {
            tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                "reading the learned facts of a peer failed; serving none");
            return None;
        }
    };
    if !facts.row_verified || facts.row_tombstoned || !admission.serves_learned_facts() {
        return None;
    }
    let registry_platform = match read_registry_platform() {
        Ok(platform) => platform.filter(|value| !value.is_empty()),
        Err(error) => {
            let now = std::time::Instant::now();
            let should_log = REGISTRY_PLATFORM_WARNING
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .decide(now);
            if let Some(suppressed) = should_log {
                tracing::warn!(target: "runtime", suppressed_count = suppressed, %error,
                    "reading cloud-reported registry platform failed; omitting hint");
            }
            None
        }
    };
    if !admission.serves_learned_facts() {
        return None;
    }
    project_peer_keys(peer, facts, registry_platform)
}

fn log_unfinished_withdrawal(peer: PublicKey, waited: Duration) {
    tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), elapsed_ms = waited.as_millis(),
        "peer still withdrawing; applying its registry row without waiting for retirement");
}

fn project_peer_keys(
    peer: PublicKey,
    facts: crate::store::LearnedFacts,
    registry_platform: Option<String>,
) -> Option<PeerKeys> {
    let machine_id = facts.bound_machine_id.filter(|_| !facts.name_withheld);
    if machine_id.is_none() && facts.key_record.is_none() && registry_platform.is_none() {
        return None;
    }
    Some(PeerKeys {
        public_key: peer,
        device_class: facts.device_class,
        pairing_id: facts.pairing_id,
        machine_id,
        key_record: facts.key_record,
        registry_platform,
    })
}

impl WarningRateLimit {
    /// Returns the number of unlogged occurrences since the previous warning
    /// when this one should be logged, or `None` when it is only counted. The
    /// caller passes the time so tests can use exact instants.
    pub(super) fn decide(&mut self, now: std::time::Instant) -> Option<usize> {
        if let Some(last) = self.last_logged_at {
            if now.saturating_duration_since(last) < REGISTRY_PLATFORM_WARN_INTERVAL {
                self.suppressed += 1;
                return None;
            }
        }
        self.last_logged_at = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

impl PeerControlHandle {
    pub(super) async fn send(&self, command: PeerControl) {
        let _ = self.tx.send(command).await;
    }

    pub(super) fn try_send(&self, command: PeerControl) {
        // Downgrades need manager teardown even though admission is already
        // closed. Keep them reliable at this shared entry point so soft local
        // revocations and assertion-grace refusals cannot use a lossy wake.
        if matches!(&command, PeerControl::RosterChanged(entry) if !entry.effective_verified())
            || matches!(&command, PeerControl::LocalMembershipChanged { .. })
        {
            self.send_terminal(command);
            return;
        }
        // Every other command is a wake whose effect the manager re-reads on
        // its next turn, and a full queue already guarantees that turn, so a
        // dropped one costs nothing and is not worth a warning.
        if let Err(error) = self.tx.try_send(command) {
            tracing::debug!(target: "runtime", %error, "peer control wake not queued");
        }
    }

    /// Terminal controls cannot be dropped after their synchronous admission
    /// barrier, because the manager must write the peer-visible reason before
    /// publishing the authority fence that stops the session driver.
    fn send_terminal(&self, command: PeerControl) {
        match self.tx.try_send(command) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!(target: "runtime", "peer control receiver closed before terminal notification");
            }
            Err(mpsc::error::TrySendError::Full(command)) => {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    if tx.send(command).await.is_err() {
                        tracing::warn!(target: "runtime", "peer control receiver closed before terminal notification");
                    }
                });
            }
        }
    }
}

pub(super) fn is_unpaired_discovered_peer(
    origin: PeerOrigin,
    stored_entry: Option<&RosterEntry>,
    admission_entry: Option<&RosterEntry>,
) -> bool {
    fn is_pending_or_absent(entry: Option<&RosterEntry>) -> bool {
        entry.is_none_or(|entry| matches!(entry.provenance, Provenance::Local(LocalTrust::Pending)))
    }

    // Only a registry-discovered device with no local pairing authority is an
    // expected offline account sibling. Revoked peers and org-suspended peers
    // retain distinct roster states and must continue to count as down.
    origin == PeerOrigin::RendezvousDiscovered
        && is_pending_or_absent(stored_entry)
        && is_pending_or_absent(admission_entry)
}

/// Decides whether a dropped accept from `peer` is logged at `now`. Returns the
/// number of drops not logged since the previous line when this one should be
/// logged, or `None` when it falls inside the interval and is only counted.
/// The caller passes the time, so tests can use exact instants.
pub(super) fn accept_drop_log_decision(
    states: &mut InboundAcceptDropLogs,
    peer: PublicKey,
    now: tokio::time::Instant,
) -> Option<usize> {
    states.sequence = states.sequence.wrapping_add(1);
    let last_used = states.sequence;
    match states.entries.get_mut(&peer) {
        Some(state) if now.duration_since(state.last_logged_at) < ACCEPT_DROP_LOG_INTERVAL => {
            state.last_used = last_used;
            state.suppressed = state.suppressed.saturating_add(1);
            None
        }
        Some(state) => {
            state.last_logged_at = now;
            state.last_used = last_used;
            Some(std::mem::take(&mut state.suppressed))
        }
        None => {
            if states.entries.len() == ACCEPT_DROP_LOG_LIMIT {
                let oldest = states
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| *key)
                    .expect("full log cache");
                states.entries.remove(&oldest);
                states.overflow = states.overflow.saturating_add(1);
            }
            states.entries.insert(
                peer,
                InboundAcceptDropLogState {
                    last_logged_at: now,
                    suppressed: 0,
                    last_used,
                },
            );
            Some(0)
        }
    }
}

impl AcceptRouter {
    fn accept_drop_log_overflow(&self) -> u64 {
        crate::lock_poison::lock(&self.inner.inbound_accept_drop_logs).overflow
    }
    #[cfg(test)]
    fn mark_retry_pass(&self) {
        self.inner.retry_passes.fetch_add(1, Ordering::SeqCst);
        self.inner.retry_pass_finished.notify_waiters();
    }

    pub fn new(store: Arc<FedStore>) -> Self {
        Self::new_with_roster(store, RosterAuthority::new(), None)
    }

    pub(super) fn new_with_roster(
        store: Arc<FedStore>,
        roster: Arc<RosterAuthority>,
        local_membership: Option<Arc<LocalMembershipAuthority>>,
    ) -> Self {
        let grant_publisher = Arc::new(GrantPublisher::default());
        Self {
            inner: Arc::new(AcceptRouterInner {
                cpair: crate::cpair_runtime::CpairHub::with_grant_publisher(
                    Arc::clone(&store),
                    Arc::clone(&grant_publisher),
                ),
                remote_pairing: crate::remote_pair_runtime::RemotePairHub::with_grant_publisher(
                    Arc::clone(&store),
                    Arc::clone(&grant_publisher),
                ),
                grant_publisher,
                senders: StdMutex::new(HashMap::new()),
                inbound_accept_drop_logs: StdMutex::default(),
                transient_tombstones: StdMutex::new(HashMap::new()),
                tombstone_gates: StdMutex::new(HashMap::new()),
                transient_roster_refusals: StdMutex::new(HashSet::new()),
                tombstone_retries: StdMutex::new(HashMap::new()),
                roster_retries: StdMutex::new(HashMap::new()),
                grace_retries: StdMutex::new(HashMap::new()),
                routing_permits: Arc::new(tokio::sync::Semaphore::new(ACCEPT_ROUTING_LIMIT)),
                #[cfg(test)]
                grace_retry_spawns: AtomicU64::new(0),
                #[cfg(test)]
                grace_retry_finished: Notify::new(),
                #[cfg(test)]
                retry_passes: AtomicU64::new(0),
                #[cfg(test)]
                retry_pass_finished: Notify::new(),
                store,
                roster,
                local_membership,
                #[cfg(test)]
                before_route_store: StdMutex::new(None),
            }),
        }
    }

    /// This computer's computer pairing hub.
    pub fn cpair(&self) -> Arc<crate::cpair_runtime::CpairHub> {
        Arc::clone(&self.inner.cpair)
    }

    pub fn remote_pairing(&self) -> Arc<crate::remote_pair_runtime::RemotePairHub> {
        Arc::clone(&self.inner.remote_pairing)
    }

    pub(super) fn register(&self, pubkey: PublicKey, tx: mpsc::Sender<AcceptedConnection>) {
        self.inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(pubkey, tx);
    }

    pub(super) fn publish_roster_refusal(&self, pubkey: PublicKey) {
        self.inner
            .transient_roster_refusals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(pubkey);
    }

    pub(super) fn confirm_roster_grant(&self, pubkey: PublicKey) {
        self.inner
            .transient_roster_refusals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    fn tombstone_gate(&self, pubkey: PublicKey) -> Arc<StdMutex<()>> {
        self.inner
            .tombstone_gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(pubkey)
            .or_insert_with(|| Arc::new(StdMutex::new(())))
            .clone()
    }

    pub(super) fn publish_tombstone(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.publish_tombstone_locked(pubkey, supersession_generation, enrollment_id);
    }

    pub(super) fn publish_tombstone_locked(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let changed = {
            let mut tombstones = self
                .inner
                .transient_tombstones
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let state = tombstones.entry(pubkey).or_default();
            match supersession_generation {
                Some(generation) => state
                    .generations
                    .entry(generation)
                    .or_default()
                    .insert(enrollment_id.to_string()),
                // A tombstone without a supersession generation (missing or
                // malformed in the removal) is a permanent local refusal. It
                // must not be treated as generation zero.
                None => !std::mem::replace(&mut state.legacy, true),
            }
        };
        // The paired-device and remote-provider watches hide transiently
        // tombstoned devices and re-read on the pairing signal. The durable
        // write that follows raises it only when it succeeds, so raise it here
        // too: a failed or refused write leaves this in-memory refusal as the
        // only record, and the watches must not wait for their backstop.
        if changed {
            self.inner.store.management_signals.pairing_changed();
        }
    }

    fn publish_tombstone_and_close_admission(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
        admission: &PeerAdmission,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.publish_tombstone_locked(pubkey, supersession_generation, enrollment_id);
        admission.close_tombstone_admission();
    }

    pub(super) fn confirm_tombstone_durable(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
    ) {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tombstones = self
            .inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(state) = tombstones.get_mut(&pubkey) else {
            return;
        };
        match supersession_generation {
            Some(generation) => {
                if let Some(enrollments) = state.generations.get_mut(&generation) {
                    enrollments.remove(enrollment_id);
                    if enrollments.is_empty() {
                        state.generations.remove(&generation);
                    }
                }
            }
            None => state.legacy = false,
        }
        if !state.legacy && state.generations.is_empty() {
            tombstones.remove(&pubkey);
        }
    }

    pub(super) fn transiently_tombstoned(&self, pubkey: PublicKey) -> bool {
        self.inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .is_some_and(|state| state.legacy || !state.generations.is_empty())
    }

    pub(super) fn reconcile_tombstone_and_admission(
        &self,
        pubkey: PublicKey,
        watermark: Option<u64>,
        admission: &PeerAdmission,
    ) -> bool {
        let gate = self.tombstone_gate(pubkey);
        let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tombstones = self
            .inner
            .transient_tombstones
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let safe = tombstones.get_mut(&pubkey).is_none_or(|state| {
            if state.legacy
                || state
                    .generations
                    .keys()
                    .next_back()
                    .is_some_and(|generation| {
                        watermark.is_none_or(|watermark| *generation > watermark)
                    })
            {
                return false;
            }
            if let Some(watermark) = watermark {
                state
                    .generations
                    .retain(|generation, _| *generation > watermark);
            }
            !state.legacy && state.generations.is_empty()
        });
        if safe {
            tombstones.remove(&pubkey);
            admission.clear_tombstone();
        }
        safe
    }

    pub(super) fn enqueue_roster_retry(
        &self,
        pubkey: PublicKey,
        request: RosterRetryRequest,
    ) -> bool {
        let mut retries = self
            .inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let queue = entry.get_mut();
                // A request that observed the same durable predecessor as the
                // one queued just before it replaces that one: both were
                // computed against the same row, so only the later intent can
                // matter once the store recovers, and applying the earlier one
                // first would only add an intermediate row. Without this, a
                // long write outage queues one request per transition, without
                // bound. Only the newest queued request is compared, so the
                // order of requests with different predecessors is unchanged.
                match queue.back_mut() {
                    Some(last) if last.expected_predecessor == request.expected_predecessor => {
                        // A freshness mark the replaced request would have set
                        // stays in effect after the later one applied, so keep
                        // it when the later request carries none.
                        let freshness_generation =
                            request.freshness_generation.or(last.freshness_generation);
                        *last = RosterRetryRequest {
                            freshness_generation,
                            ..request
                        };
                    }
                    _ => queue.push_back(request),
                }
                false
            }
        }
    }

    fn next_roster_retry(&self, pubkey: PublicKey) -> Option<RosterRetryRequest> {
        let mut retries = self
            .inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(VecDeque::pop_front);
        if next.is_none() {
            retries.remove(&pubkey);
        }
        next
    }

    pub(super) fn finish_roster_retries(&self, pubkey: PublicKey) {
        self.inner
            .roster_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    fn enqueue_grace_retry(&self, pubkey: PublicKey, request: GraceRetryRequest) -> bool {
        let mut retries = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(GraceRetryState {
                    active: request,
                    queued: None,
                });
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let already_tracked = state.active.expected_predecessor
                    == request.expected_predecessor
                    || state.queued.as_ref().is_some_and(|queued| {
                        queued.expected_predecessor == request.expected_predecessor
                    });
                let latest_version = state
                    .queued
                    .as_ref()
                    .unwrap_or(&state.active)
                    .expected_predecessor
                    .roster_version;
                if !already_tracked && request.expected_predecessor.roster_version > latest_version
                {
                    state.queued = Some(request);
                }
                false
            }
        }
    }

    fn next_grace_retry(
        &self,
        pubkey: PublicKey,
        completed: &GraceRetryRequest,
    ) -> Option<GraceRetryRequest> {
        let mut retries = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(|state| {
            if state.active != *completed {
                return None;
            }
            let next = state.queued.take()?;
            state.active = next.clone();
            Some(next)
        });
        if next.is_none()
            && retries
                .get(&pubkey)
                .is_some_and(|state| state.active == *completed)
        {
            retries.remove(&pubkey);
        }
        #[cfg(test)]
        {
            self.inner.grace_retry_finished.notify_waiters();
            self.mark_retry_pass();
        }
        next
    }

    fn finish_grace_retry(&self, pubkey: PublicKey) {
        self.inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    #[cfg(test)]
    pub(super) fn grace_retry_counts(&self) -> (usize, u64) {
        let owners = self
            .inner
            .grace_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let spawns = self.inner.grace_retry_spawns.load(Ordering::SeqCst);
        (owners, spawns)
    }

    pub(super) fn enqueue_tombstone_retry(
        &self,
        pubkey: PublicKey,
        removal: QueuedRemoval,
    ) -> bool {
        let mut retries = self
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match retries.entry(pubkey) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if !entry.get().contains(&removal) {
                    entry.get_mut().push_back(removal);
                }
                false
            }
        }
    }

    pub(super) fn next_tombstone_retry(
        &self,
        pubkey: PublicKey,
        completed: &QueuedRemoval,
    ) -> Option<QueuedRemoval> {
        let mut retries = self
            .inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let next = retries.get_mut(&pubkey).and_then(|queue| {
            queue.retain(|removal| removal != completed);
            queue.pop_front()
        });
        if next.is_none() {
            retries.remove(&pubkey);
        }
        next
    }

    fn finish_tombstone_retry(&self, pubkey: PublicKey) {
        self.inner
            .tombstone_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pubkey);
    }

    pub fn pinned_keys(&self) -> Vec<PublicKey> {
        self.inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn route(&self, stream: TcpStream, session: NoiseSession) {
        drop(self.route_task(stream, session));
    }

    pub(super) fn route_from_listener(
        &self,
        stream: TcpStream,
        session: NoiseSession,
        outside: Option<OutsideSession>,
        handoff: Arc<super::listener::ListenerHandoff>,
    ) {
        drop(self.route_task_with_handoff(stream, session, outside, Some(handoff)));
    }

    pub(super) fn route_task(
        &self,
        stream: TcpStream,
        session: NoiseSession,
    ) -> crate::blocking::BlockingTask<()> {
        self.route_task_with_handoff(stream, session, None, None)
    }

    fn route_task_with_handoff(
        &self,
        stream: TcpStream,
        session: NoiseSession,
        outside: Option<OutsideSession>,
        handoff: Option<Arc<super::listener::ListenerHandoff>>,
    ) -> crate::blocking::BlockingTask<()> {
        // Each routing job holds the socket until its durable checks finish. If
        // those stall, sockets that keep authenticating would each start one
        // more job and stay open, so the jobs in flight are bounded and a
        // socket past the bound is closed here without starting any work. The
        // permit moves into the job and is released only when the job ends.
        let Ok(permit) = Arc::clone(&self.inner.routing_permits).try_acquire_owned() else {
            self.log_accept_drop(
                session.peer_static(),
                "accepted-connection routing is saturated",
            );
            drop(stream);
            return Box::pin(std::future::ready(Ok(())));
        };
        // Keep the fence, durable checks and queue publication together. Moving
        // only the reads would let membership closure overtake a checked accept.
        let router = self.clone();
        crate::blocking::start_blocking("accepted socket routing", move || {
            let _permit = permit;
            router.route_checked_with_handoff(stream, session, outside, handoff.as_deref());
        })
    }

    /// Log a closed authenticated connection, at most once per peer per
    /// interval; the drops in between are counted on the next line.
    fn log_accept_drop(&self, peer_static: PublicKey, reason: &str) {
        let decision = {
            let mut states = self
                .inner
                .inbound_accept_drop_logs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            accept_drop_log_decision(&mut states, peer_static, tokio::time::Instant::now())
        };
        if let Some(suppressed) = decision {
            tracing::warn!(target: "runtime", peer_id = %peer_static.fingerprint(), detail = reason,
                suppressed_count = suppressed,
                "closed an authenticated connection from a peer");
        }
    }

    #[cfg(test)]
    pub(super) fn route_checked(&self, stream: TcpStream, session: NoiseSession) {
        self.route_checked_with_handoff(stream, session, None, None);
    }

    fn route_checked_with_handoff(
        &self,
        stream: TcpStream,
        session: NoiseSession,
        outside: Option<OutsideSession>,
        handoff: Option<&super::listener::ListenerHandoff>,
    ) {
        let remote_endpoint = stream
            .peer_addr()
            .map(RemoteEndpoint::Inbound)
            .unwrap_or(RemoteEndpoint::Unknown);
        let peer_static = session.peer_static();
        let _local_barrier = self
            .inner
            .local_membership
            .as_ref()
            .map(|authority| authority.admission_barrier());
        if self
            .inner
            .local_membership
            .as_ref()
            .is_some_and(|authority| !authority.gate().allows_new)
        {
            return;
        }
        if self.transiently_tombstoned(peer_static)
            || self
                .inner
                .transient_roster_refusals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(&peer_static)
        {
            return;
        }
        #[cfg(test)]
        if let Some(hook) = self.inner.before_route_store.lock().unwrap().take() {
            hook();
        }
        match self.inner.store.rdv_is_tombstoned(peer_static) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                tracing::error!(target: "runtime", peer_id = %peer_static.fingerprint(), error = %e,
                    "tombstone lookup for an accepted peer failed");
                // Fail closed: a lookup error must never admit a possibly-revoked peer.
                return;
            }
        }
        match self.inner.store.roster_entry(peer_static) {
            Ok(Some(entry))
                if !entry.effective_verified()
                    || !self.inner.roster.org_session_admission_fresh(
                        peer_static,
                        &entry,
                        unix_now_ms(),
                    ) =>
            {
                return;
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                tracing::warn!(target: "runtime", peer_id = %peer_static.fingerprint(),
                    "accepted peer has no roster authority; refusing connection");
                return;
            }
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer_static.fingerprint(), %error,
                    "roster lookup for an accepted peer failed");
                return;
            }
        }
        let sender = self
            .inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer_static)
            .cloned();
        if let Some(tx) = sender {
            // Keep this handoff bounded so a stalled peer runtime cannot build
            // an unbounded backlog of authenticated sockets. The dropped socket
            // is logged because it had already completed Noise authentication.
            let send = || {
                let stream = Box::new(CountedStream::new(stream, outside));
                tx.try_send((stream, session, remote_endpoint))
                    .err()
                    .map(|error| match error {
                        mpsc::error::TrySendError::Full(_) => "its accept queue was full",
                        mpsc::error::TrySendError::Closed(_) => "its peer runtime is gone",
                    })
            };
            // Routing can outlive the listener while it waits on SQLite. The
            // last check is here, immediately before the peer queue handoff.
            let refusal = match handoff {
                Some(handoff) => handoff.if_open(send).flatten(),
                None => send(),
            };
            if let Some(reason) = refusal {
                self.log_accept_drop(peer_static, reason);
            }
        }
    }
}

impl RendezvousRuntime {
    /// Apply stored device policy without partially updating peer exposure sets.
    pub(super) fn apply(&self, profile: &Profile) -> Result<(), (Vec<String>, bool)> {
        if self.profile_peers_changed(profile) {
            // The store watcher calls this on the blocking pool. Wait for old
            // session teardown before a replacement admits the same key.
            let Some(executor) = &self.executor else {
                return Err((vec!["peer lifecycle executor unavailable".into()], false));
            };
            executor.block_on(self.reconcile_profile_peers(profile))?;
        }
        // Copy admission handles before locking any admission; concurrent peer-map
        // updates must never wait for admission's authority locks.
        let peers = {
            let map = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            profile
                .peers
                .iter()
                .map(|peer| {
                    (
                        peer.name.clone(),
                        peer.expose.clone(),
                        peer.share_operations.clone(),
                        map.get(&peer.public_key)
                            .map(|entry| Arc::clone(&entry.admission)),
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut blocked = Vec::new();
        let mut locks = Vec::new();
        for (name, target, share, admission) in &peers {
            if let Some(admission) = admission {
                let state = admission.lock_state();
                let unchanged = exposure_entries_equal(&state.static_expose, target)
                    && exposure_entries_equal(&state.share_operations, share);
                drop(state);
                if unchanged {
                    continue;
                }
                match admission.reconcile_lock.try_lock() {
                    Ok(guard) => locks.push(guard),
                    Err(_) => blocked.push(name.clone()),
                }
            } else {
                blocked.push(name.clone());
            }
        }
        if !blocked.is_empty() {
            return Err((blocked, false));
        }
        let mut states = peers
            .iter()
            .map(|(_, _, _, admission)| admission.as_ref().unwrap().lock_state())
            .collect::<Vec<_>>();
        let mut fatal = false;
        let mut exhausted = Vec::new();
        for ((name, target, share, _), state) in peers.iter().zip(states.iter_mut()) {
            if !exposure_entries_equal(&state.share_operations, share)
                && state.share_generation == u64::MAX
            {
                blocked.push(name.clone());
                fatal = true;
            }
            if !exposure_entries_equal(&state.static_expose, target)
                && state.pending_exposure_retry.is_some()
            {
                blocked.push(name.clone());
            } else if !exposure_entries_equal(&state.static_expose, target)
                && state.org_grant_exposure.is_none()
                && (state.capability_generation == u64::MAX
                    || state.offer_capability_generation == u64::MAX)
            {
                blocked.push(name.clone());
                exhausted.push(name.clone());
                fatal = true;
                PeerAdmission::close_locked(state, "capability generation exhausted");
            }
        }
        if !blocked.is_empty() {
            drop(states);
            for (name, _, _, admission) in &peers {
                if exhausted.contains(name) {
                    let admission = admission.as_ref().unwrap();
                    let gate = admission.lock_state().gate.clone();
                    admission.mirror_gate(&gate);
                    admission.changed.notify_waiters();
                }
            }
            return Err((blocked, fatal));
        }
        let mut notify = Vec::new();
        for ((name, target, share, admission), state) in peers.iter().zip(states.iter_mut()) {
            if !exposure_entries_equal(&state.share_operations, share) {
                state.share_operations = share.clone().into();
                state.share_generation += 1;
                notify.push(Arc::clone(admission.as_ref().unwrap()));
            }
            if exposure_entries_equal(&state.static_expose, target) {
                continue;
            }
            let old_count = state.static_expose.len();
            let bumped = state.org_grant_exposure.is_none();
            let before = PeerAdmission::grants_before_change_locked(state);
            state.static_expose = target.clone().into();
            if bumped {
                state.capability_generation += 1; // Exhaustion was checked for every peer above.
                state.offer_capability_generation += 1;
                PeerAdmission::record_grant_change_locked(state, before);
            }
            notify.push(Arc::clone(admission.as_ref().unwrap()));
            tracing::info!(target: "runtime", %name, old_count, new_count = target.len(), bumped,
                "applied peer exposure");
        }
        drop(states);
        for admission in notify {
            admission.publish_authority_change();
        }
        drop(locks);
        if self.shared.dispatch.federated_scopes.get().is_some() {
            let Some(executor) = &self.executor else {
                return Err((vec!["federated scope executor unavailable".into()], false));
            };
            executor
                .block_on(self.refresh_federated_scopes(Some(profile)))
                .map_err(|error| (vec![error], true))?;
        }
        self.shared.sharing.publish_access_profiles(profile);
        let next_names = pairing_names(profile);
        let names_changed = {
            let mut names = self.paired_names.write().unwrap_or_else(|p| p.into_inner());
            if *names == next_names {
                false
            } else {
                *names = next_names;
                true
            }
        };
        if names_changed {
            self.shared.store.management_signals.pairing_changed();
        }
        Ok(())
    }
}

fn pairing_names(profile: &Profile) -> HashMap<PublicKey, String> {
    profile
        .peers
        .iter()
        .map(|peer| (peer.public_key, peer.name.clone()))
        .collect()
}

/// The parts of a registry row that federated scope reconciliation depends
/// on, directly or through what applying the row stores: everything except
/// the liveness and routing hints (candidates, last seen, online,
/// capabilities), which change often and change no scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RegistryScopeFacts {
    name: String,
    ed25519_pubkey_hex: String,
    platform: String,
    enrollment_id: String,
    supersession_generation: Option<DecimalString>,
    reenrolled_after_tombstone: bool,
}

impl RegistryScopeFacts {
    fn of(row: &RegistryRow) -> Self {
        Self {
            name: row.name.clone(),
            ed25519_pubkey_hex: row.ed25519_pubkey_hex.clone(),
            platform: row.platform.clone(),
            enrollment_id: row.enrollment_id.clone(),
            supersession_generation: row.supersession_generation.clone(),
            reenrolled_after_tombstone: row.reenrolled_after_tombstone,
        }
    }
}

impl RendezvousRuntime {
    pub(crate) fn access_settings(&self) -> crate::settings::AccessSettings {
        self.shared
            .live_settings()
            .map_or_else(crate::settings::AccessSettings::default, |live| live.access)
    }

    pub fn remote_pairing(&self) -> Arc<crate::remote_pair_runtime::RemotePairHub> {
        self.router.remote_pairing()
    }

    pub fn management_signals(&self) -> &crate::management_watch::Signals {
        &self.shared.store.management_signals
    }

    pub(crate) fn external_store_revision(
        &self,
        cadence: Duration,
    ) -> Arc<crate::management_watch::ExternalRevision> {
        self.shared.store.external_revision(cadence)
    }

    /// The inventory reader every open `callosum.devices_watch` shares.
    pub(crate) fn devices_feed(&self) -> &crate::devices_watch::InventoryFeed {
        &self.devices_feed
    }

    pub(super) fn new(shared: Arc<Shared>, router: AcceptRouter) -> Self {
        let runtime = Self {
            paired_names: Arc::new(StdRwLock::new(pairing_names(&shared.profile))),
            shared,
            router,
            peers: Arc::default(),
            peer_lifecycle: Arc::new(Mutex::new(())),
            peer_tasks: Arc::new(StdMutex::new(Some(tokio::task::JoinSet::new()))),
            executor: tokio::runtime::Handle::try_current().ok(),
            registry_rows: Arc::new(StdMutex::new(HashMap::new())),
            devices_feed: Arc::default(),
            peer_keys_feed: Arc::default(),
            device_access_feeds: Arc::default(),
            roster_failure_log: Arc::default(),
            grace_failure_log: Arc::default(),
            #[cfg(test)]
            before_peer_insert: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            after_roster_commit: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_candidate_refresh: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            after_roster_downgrade: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_grace_cas: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            live_candidate_applications: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            inventory_reads: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            before_peer_retire: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            before_peer_run: Arc::new(StdMutex::new(None)),
        };
        runtime.install_presence();
        runtime
    }

    fn profile_peers_changed(&self, profile: &Profile) -> bool {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        profile.peers.iter().any(|peer| {
            peers
                .get(&peer.public_key)
                .is_none_or(|entry| entry.origin != PeerOrigin::StaticProfile)
        }) || peers.iter().any(|(key, entry)| {
            entry.origin == PeerOrigin::StaticProfile
                && !profile.peers.iter().any(|p| p.public_key == *key)
        })
    }

    pub(super) async fn reconcile_profile_peers(
        &self,
        profile: &Profile,
    ) -> Result<(), (Vec<String>, bool)> {
        // Serialize topology changes with discovery and snapshot withdrawal, but
        // release the peer-map and admission locks before waiting for teardown.
        let _lifecycle = self.peer_lifecycle.lock().await;
        let retire = {
            let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            peers
                .iter()
                .filter_map(|(key, entry)| {
                    let configured = profile.peers.iter().any(|p| p.public_key == *key);
                    let promote = entry.origin == PeerOrigin::RendezvousDiscovered && configured;
                    let remove = entry.origin == PeerOrigin::StaticProfile && !configured;
                    if !promote && !remove {
                        return None;
                    }
                    Some((
                        *key,
                        Arc::clone(&entry.admission),
                        entry.control.clone(),
                        remove,
                    ))
                })
                .collect::<Vec<_>>()
        };
        for (key, admission, control, removed) in retire {
            if removed {
                admission.notice_machine(
                    Arc::clone(&self.shared.dispatch) as Arc<dyn crate::subc::LocalManagementCall>,
                    &key.fingerprint(),
                    "unpaired",
                );
            }
            {
                let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
                let Some(entry) = peers
                    .get_mut(&key)
                    .filter(|entry| Arc::ptr_eq(&entry.admission, &admission))
                else {
                    continue;
                };
                // A failed withdrawal must not strand peers we have not reached.
                entry.withdrawing = true;
            }
            admission.close_session_admission(SNAPSHOT_ABSENT_BYE);
            // Keep the accept channel alive until the retirement command wins;
            // closing it first would race the clean BYE with transport teardown.
            let accepted = self
                .router
                .inner
                .senders
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
            let (done, finished) = oneshot::channel();
            // This runs under the peer-lifecycle lock, which registry snapshots
            // also take, so a peer task that never acknowledges must not stall
            // discovery. On timeout the reload fails and the next one retries.
            let acknowledged = tokio::time::timeout(PROFILE_WITHDRAW_ACK_TIMEOUT, async {
                control
                    .tx
                    .send(PeerControl::ProfileWithdrawn(done))
                    .await
                    .is_ok()
                    && finished.await.is_ok()
            })
            .await
            .unwrap_or(false);
            if !acknowledged {
                // A queued withdrawal may still finish after a timeout, so keep
                // the peer marked as withdrawing. Restore its accept channel for
                // a retry only if the manager has not already retired the peer.
                let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
                if peers
                    .get(&key)
                    .is_some_and(|entry| Arc::ptr_eq(&entry.admission, &admission))
                {
                    if let Some(accepted) = accepted {
                        self.router.register(key, accepted);
                    }
                }
                return Err((vec![key.fingerprint()], false));
            }
            self.retire_peer_runtime(key, &admission);
            drop(accepted);
            if !profile.peers.iter().any(|p| p.public_key == key) {
                let row = self
                    .registry_rows
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&key)
                    .cloned();
                if let Some(row) = row {
                    let registry = self.clone();
                    let _ =
                        run_supervised_blocking(&self.shared, "discovered fallback", move || {
                            registry.start_discovered_peer(key, &row)
                        })
                        .await;
                }
            }
        }
        for peer in &profile.peers {
            if self
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&peer.public_key)
            {
                continue;
            }
            let registry = self.clone();
            let peer = clone_profile_peer(peer);
            let _ = run_supervised_blocking(&self.shared, "configured peer creation", move || {
                registry.start_peer(peer, PeerOrigin::StaticProfile)
            })
            .await;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_before_peer_insert_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_peer_insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_peer_insert_hook(&self) {
        let hook = self
            .before_peer_insert
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_before_candidate_refresh_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_candidate_refresh
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_before_candidate_refresh_hook(&self) {
        let hook = self
            .before_candidate_refresh
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_after_roster_downgrade_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_roster_downgrade
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_after_roster_downgrade_hook(&self) {
        let hook = self
            .after_roster_downgrade
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(super) fn set_before_grace_cas_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_grace_cas
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    pub(super) async fn wait_before_grace_cas(&self) {
        let wait = self
            .before_grace_cas
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    pub(super) fn add_peer_runtime(&self, peer: Peer, origin: PeerOrigin) -> PeerRuntime {
        let peer = Arc::new(peer);
        // Seed the health row when the peer is DECLARED, not when it first
        // reports. Every other insertion happens inside the dial loop, so a peer
        // that has not reached it yet -- or whose task died before it did -- was
        // absent from the map entirely, and `status()` then computed over the
        // peers that happened to report rather than the peers that were
        // configured. An aggregate derived from survivors reads healthy for the
        // wrong reason: it is a claim about everything present, when everything
        // present is not everything expected. `awaiting_dial` is the honest
        // initial state and is classified NEUTRAL, so seeding it cannot fabricate
        // a Failing verdict for a peer that has simply not started yet.
        self.shared
            .health
            .set_for_peer(peer.public_key, &peer.name, "awaiting_dial");
        let (accepted_tx, accepted_rx) = mpsc::channel(4);
        let (control_tx, control_rx) = mpsc::channel(16);
        let admission = PeerAdmission::new_for_peer_with_reconnect_authority_and_local(
            Arc::clone(&self.shared.store),
            peer.public_key,
            Arc::clone(&self.shared.health),
            peer.name.clone(),
            peer.max_body_bytes,
            Arc::clone(&self.shared.roster),
            self.shared.shutdown.clone(),
            Arc::clone(&self.shared.local_membership),
            Arc::clone(&self.shared.authority_domains),
        );
        admission.lock_state().static_expose = peer.expose.clone().into();
        admission.lock_state().share_operations = peer.share_operations.clone().into();
        let roster_entry = match self.shared.store.roster_entry(peer.public_key) {
            // Without a stored row the device isn't trusted. Memory may still
            // hold the row of a device that another process has just unpaired.
            Ok(entry) => entry,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer.public_key.fingerprint(), %error,
                    "roster lookup during peer creation failed; refusing peer");
                None
            }
        };
        if let Some(entry) = roster_entry {
            self.shared.roster.publish(peer.public_key, entry.clone());
            let verified = entry.effective_verified();
            if verified {
                admission.publish_roster_entry(entry.clone());
            } else {
                admission.publish_roster_downgrade(entry.clone());
            }
            // This authority is not registered or reachable yet. Reconstruct a
            // roster-derived pending transition now so restart cannot publish a
            // stale broader durable exposure before the retry worker starts.
            admission.prime_exposure_retry_from_roster(&entry, &peer.expose);
            if verified {
                self.router.confirm_roster_grant(peer.public_key);
            } else {
                self.router.publish_roster_refusal(peer.public_key);
            }
        }
        if self.router.transiently_tombstoned(peer.public_key) {
            admission.publish_tombstone();
        }
        if let Err(error) =
            self.shared
                .sharing
                .register(&self.shared.store, peer.public_key, &admission)
        {
            tracing::error!(target: "runtime", %error, "sharing approvals could not be loaded");
        }
        self.router.register(peer.public_key, accepted_tx);
        #[cfg(test)]
        self.run_before_peer_insert_hook();
        self.peers.lock().unwrap_or_else(|p| p.into_inner()).insert(
            peer.public_key,
            RendezvousPeerEntry {
                hub_live_candidates: Vec::new(),
                last_notified_candidates: None,
                last_scope_registry_facts: None,
                admission: Arc::clone(&admission),
                control: PeerControlHandle { tx: control_tx },
                origin,
                withdrawing: false,
                retired: CancellationToken::new(),
            },
        );
        // Close both creation windows without nesting the peer-map and gate
        // locks: transient publication covers a failed append; durable lookup
        // covers a successful append whose transient gate was already cleared.
        let tombstoned = self.router.transiently_tombstoned(peer.public_key)
            || match self.shared.store.rdv_is_tombstoned(peer.public_key) {
                Ok(tombstoned) => tombstoned,
                Err(error) => {
                    tracing::error!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                        %error,
                        "tombstone lookup after peer insertion failed; refusing peer");
                    true
                }
            };
        if tombstoned {
            admission.publish_tombstone();
        }
        let runtime = PeerRuntime {
            shared: Arc::clone(&self.shared),
            peer,
            origin,
            admission,
            mutating_lane: Arc::new(Mutex::new(())),
            accepted_rx,
            control_rx,
        };
        reconcile_tombstone_inner(
            &self.shared.store,
            &self.peers,
            &self.router,
            runtime.peer.public_key,
        );
        self.shared.store.management_signals.pairing_changed();
        runtime
    }

    pub fn peer_count(&self) -> usize {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|entry| !entry.withdrawing)
            .count()
    }

    /// Publish a row during the replay-before-bind barrier. No durable write is
    /// performed here because the row was loaded from the durable store.
    pub fn publish_roster_entry_startup(&self, pubkey: PublicKey, entry: RosterEntry) {
        self.shared.roster.publish(pubkey, entry.clone());
        if pubkey == self.shared.keypair.public() {
            let hard_fence = matches!(
                entry.provenance,
                Provenance::OrgGrant(OrgMembership::Tombstoned)
            );
            let _ = self.shared.local_membership.publish_entry(entry);
            if !self.shared.local_membership.allows_new() {
                self.publish_local_membership_to_peers(hard_fence);
            }
            return;
        }
        if let Some(peer) = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
        {
            if entry.effective_verified() {
                peer.admission.publish_roster_entry(entry);
                self.router.confirm_roster_grant(pubkey);
            } else {
                peer.admission.publish_roster_downgrade(entry);
                self.router.publish_roster_refusal(pubkey);
            }
        }
        self.shared.sharing.notify_device_access_change_for(pubkey);
    }

    fn publish_local_membership_to_peers(&self, hard_fence: bool) {
        let peers = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()))
            .collect::<Vec<_>>();
        for (admission, _) in &peers {
            admission.publish_local_membership_downgrade(hard_fence);
        }
        for (_, control) in peers {
            if hard_fence {
                control.send_terminal(PeerControl::LocalMembershipChanged { hard_fence });
            } else {
                control.try_send(PeerControl::LocalMembershipChanged { hard_fence });
            }
        }
    }

    fn latch_local_membership(&self, entry: RosterEntry, hard_fence: bool) -> bool {
        let Some(_) = self
            .shared
            .local_membership
            .latch_downgrade(entry.clone(), hard_fence)
        else {
            return false;
        };
        self.shared
            .roster
            .publish(self.shared.keypair.public(), entry);
        self.publish_local_membership_to_peers(hard_fence);
        true
    }

    pub fn publish_local_tombstone_startup(&self, record: &LocalTombstoneRecord) {
        if PublicKey::from_hex(&record.x25519_pubkey_hex).ok() == Some(self.shared.keypair.public())
        {
            let entry = self
                .shared
                .local_membership
                .snapshot()
                .entry
                .unwrap_or_else(|| RosterEntry::local(LocalTrust::Pending, 0));
            let _ = self.shared.local_membership.latch_downgrade(entry, true);
            self.publish_local_membership_to_peers(true);
            // Announce on EVERY boot, not just the one where the tombstone
            // arrived. An operator restarting a daemon that mysteriously serves
            // nothing is the likeliest moment for this to be discovered, and it
            // is exactly the moment the old behaviour said nothing at all.
            tracing::error!(target: "runtime",
                device_id = %self.shared.keypair.public().fingerprint(),
                enrollment_id = %record.enrollment_id,
                "This computer was removed from its account, so it refuses every other device. Run ck account login to add it again.");
        }
    }

    /// Every peer the one accessor serves right now, in fingerprint order.
    pub fn peer_keys_read(&self) -> Vec<PeerKeys> {
        #[cfg(test)]
        self.count_inventory_read();
        let mut admissions: Vec<(PublicKey, Arc<PeerAdmission>)> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(pubkey, entry)| (*pubkey, Arc::clone(&entry.admission)))
            .collect();
        admissions.sort_by_key(|(pubkey, _)| pubkey.fingerprint());
        let mut facts = match self
            .shared
            .store
            .learned_facts_many(admissions.iter().map(|(key, _)| *key))
        {
            Ok(facts) => facts,
            Err(error) => {
                tracing::warn!(target: "runtime", %error,
                    "reading the peer key inventory failed; serving none");
                return Vec::new();
            }
        };
        admissions
            .into_iter()
            .filter_map(|(pubkey, admission)| {
                let (facts, platform) = facts.remove(&pubkey)?;
                if !admission.serves_learned_facts() {
                    return None;
                }
                project_peer_keys(pubkey, facts, platform)
            })
            .collect()
    }

    /// Read durable operator changes on every discovery request, not the poller's snapshot.
    pub fn push_targets_read(&self) -> Result<Vec<PushTarget>, StoreError> {
        let entries = self.shared.store.roster_entries()?;
        // Only verified phones reach `select_push_targets`' tombstone check,
        // so only they are looked up, all in one store checkout. A key left
        // out here by mistake still fails closed below.
        let candidates: Vec<PublicKey> = entries
            .iter()
            .filter(|(key, entry)| {
                entry.device_class == Some(crate::roster::DeviceClass::Phone)
                    && entry.effective_verified()
                    && !self.router.transiently_tombstoned(*key)
                    && !self.shared.roster.restore_unconfirmed(*key)
            })
            .map(|(key, _)| *key)
            .collect();
        let durable = self.durable_tombstones_failing_closed(&candidates);
        // A device restored from a backup and not yet confirmed by the
        // account gets no pushes, as it gets no sessions.
        Ok(select_push_targets(entries, &self.shared.profile, |key| {
            self.router.transiently_tombstoned(key)
                || self.shared.roster.restore_unconfirmed(key)
                || durable.get(&key).copied().unwrap_or(true)
        }))
    }

    /// Durable tombstone state for `keys`, read in one store checkout. A key
    /// whose state cannot be read counts as tombstoned, so a push or similar
    /// best-effort read never reaches a device it could not clear; each such
    /// failure is logged, because an excluded device is otherwise
    /// indistinguishable from a retired one.
    fn durable_tombstones_failing_closed(&self, keys: &[PublicKey]) -> HashMap<PublicKey, bool> {
        match self.shared.store.rdv_tombstoned_many(keys) {
            Ok(results) => results
                .into_iter()
                .map(|(key, result)| {
                    let tombstoned = result.unwrap_or_else(|error| {
                        tracing::warn!(target: "runtime", peer_id = %key.fingerprint(), %error,
                            "reading the tombstone state of a device failed; treating it as tombstoned");
                        true
                    });
                    (key, tombstoned)
                })
                .collect(),
            Err(error) => {
                tracing::warn!(target: "runtime", count = keys.len(), %error,
                    "reading the tombstone state of several devices failed; treating them all as tombstoned");
                keys.iter().map(|key| (*key, true)).collect()
            }
        }
    }

    /// The signals raised when `paired_devices_read` can change: roster,
    /// tombstone and registry writes, sharing switch writes, and catalog
    /// changes, which carry each module's sharing declarations.
    pub(crate) fn paired_devices_change_signals(&self) -> crate::devices_watch::ChangeSignals {
        let signals = &self.shared.store.management_signals;
        crate::devices_watch::ChangeSignals::default()
            .with(signals.subscribe_pairing())
            .with(signals.device_configuration_changes())
            .with(self.shared.catalog_tx.subscribe())
    }

    /// The signals raised when `remote_providers_read` can change: roster,
    /// tombstone, registry and peer-runtime changes, and a paired computer's
    /// re-exported providers or away state changing.
    pub(crate) fn remote_providers_change_signals(&self) -> crate::devices_watch::ChangeSignals {
        crate::devices_watch::ChangeSignals::default()
            .with(self.shared.store.management_signals.subscribe_pairing())
            .with(self.shared.health.subscribe_remote_providers())
    }

    /// Fresh durable eligibility and pairing identities for the vault's local identity checks.
    pub(crate) fn paired_devices_read(
        &self,
        module_id: &str,
    ) -> Result<Option<crate::paired_devices_read::PairedDevices>, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        crate::paired_devices_read::read_devices(
            &self.shared.store,
            &self.shared.sharing,
            module_id,
            |key| self.router.transiently_tombstoned(key),
        )
    }

    /// Build from the live roster so pending and unverified peers remain visible;
    /// connection and subscription state come from the existing health entries.
    pub fn devices_read(&self) -> Result<serde_json::Value, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        let hub = self.shared.store.hub_inventory()?;
        let paired_names = self
            .paired_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let names: HashMap<_, _> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(key, peer)| {
                peer.admission
                    .health
                    .as_ref()
                    .map(|(_, _, name)| (*key, name.clone()))
            })
            .collect();
        let mut entries = self.shared.roster.entries();
        entries.sort_by_key(|(key, _)| key.fingerprint());
        let own_key = self.shared.keypair.public();
        let mut shares = self.shared.sharing.inventory_switches(
            &self.shared.store,
            entries
                .iter()
                .filter(|(key, _)| *key != own_key)
                .filter_map(|(key, entry)| Some((*key, entry.device_class?))),
        )?;
        // Every listed device that is not already transiently tombstoned needs
        // its durable tombstone state; read them all in one store checkout. A
        // failed lookup still fails the whole read, as a single lookup did.
        let durable_keys: Vec<PublicKey> = entries
            .iter()
            .map(|(key, _)| *key)
            .filter(|key| {
                *key != self.shared.keypair.public() && !self.router.transiently_tombstoned(*key)
            })
            .collect();
        let mut durable_tombstones = HashMap::with_capacity(durable_keys.len());
        for (key, result) in self.shared.store.rdv_tombstoned_many(&durable_keys)? {
            durable_tombstones.insert(key, result?);
        }
        let listed_keys: Vec<_> = entries.iter().map(|(key, _)| *key).collect();
        let metadata: HashMap<_, _> = self
            .shared
            .store
            .devices_metadata_many(&listed_keys)?
            .into_iter()
            .map(|row| (row.key, row))
            .collect();
        let mut devices = Vec::new();
        for (key, entry) in entries {
            if key == self.shared.keypair.public() {
                continue;
            }
            // A device that the account once removed and took in again gets such
            // a row although it was never paired here, or was unpaired since.
            if entry.provenance == Provenance::Local(LocalTrust::Pending)
                && entry.device_class.is_none()
                && !paired_names.contains_key(&key)
            {
                continue;
            }
            let fingerprint = key.fingerprint();
            let name = paired_names
                .get(&key)
                .or_else(|| names.get(&key))
                .cloned()
                .unwrap_or_else(|| fingerprint.clone());
            let tombstoned = self.router.transiently_tombstoned(key)
                || durable_tombstones.get(&key).copied().unwrap_or(true)
                || entry.gone_from_account
                || matches!(
                    entry.provenance,
                    Provenance::OrgGrant(OrgMembership::Tombstoned)
                );
            let trust = if tombstoned {
                "tombstoned"
            } else if entry.effective_verified() {
                "verified"
            } else {
                "suspended"
            };
            let live = self.shared.health.peer_snapshot(key);
            let tunnel = live["tunnel"].as_str().unwrap_or("closed:not_running");
            // Health also uses membership refusal labels. The inventory's
            // tunnel vocabulary represents those as closed reasons.
            let tunnel = match tunnel {
                "established" | "dormant" | "dialing" | "awaiting_dial" | "away" => {
                    tunnel.to_owned()
                }
                value if value.starts_with("closed:") => value.to_owned(),
                reason => format!("closed:{reason}"),
            };
            let mut device = serde_json::json!({
                "name": name,
                "fingerprint": fingerprint,
                "device_class": entry.device_class.map(DeviceClass::as_str).unwrap_or("unknown"),
                "trust": trust,
                "tunnel": tunnel,
                "since_unix_ms": live["since_unix_ms"].as_u64().unwrap_or(0),
                "last_seen_unix_ms": live["last_seen_unix_ms"],
                "away_since_ms": live["away_since_ms"],
                "subscriptions_live": live["subscriptions_live"].as_u64().unwrap_or(0),
                // True only while this device's current session proved a
                // release build (fed-wire §3.6.1), and that proof still allows approvals.
                "release_build": entry.device_class == Some(DeviceClass::Phone)
                    && self.shared.health.proof_level(key).carries_mark(),
                "shares": shares.remove(&key).unwrap_or_default(),
            });
            if let Some(carrier) = live["carrier"].as_str() {
                device["carrier"] = serde_json::json!(carrier);
            }
            if let Some(fingerprint) = hub.conflicts.get(&key.to_hex()).filter(|_| {
                !tombstoned
                    && entry.effective_verified()
                    && entry.device_class == Some(DeviceClass::Computer)
            }) {
                device["hub_conflict"] = serde_json::json!({"their_hub_fingerprint": fingerprint});
            }
            if let Some(metadata) = metadata.get(&key) {
                if let Some(platform) = &metadata.platform {
                    device["platform"] =
                        serde_json::json!(fed_core::pairing::display_safe(platform));
                }
                if let Some(pairing) = metadata.pairing {
                    device["pairing"] = serde_json::json!(pairing);
                }
                if entry.device_class == Some(DeviceClass::Computer)
                    && (!metadata.confirm_classes.is_empty()
                        || !metadata.confirmed_devices.is_empty())
                {
                    device["remote_pairing"] = serde_json::json!({
                        "confirm_classes": metadata.confirm_classes,
                        "confirmed_devices": metadata.confirmed_devices,
                    });
                }
                if metadata.vault_held {
                    device["vault_held"] = serde_json::json!(true);
                }
                if !tombstoned && metadata.pairing_release_build {
                    device["pairing_release_build"] = serde_json::json!(true);
                }
                if let Some(proof) = metadata.android_proof.filter(|_| !tombstoned) {
                    device["proof"] = proof.to_json();
                }
            }
            devices.push(device);
        }
        // Name the conflicting hub the way the top-level unpaired hub is
        // named: the paired computer's devices[] name when their hub is a
        // verified computer in this reply, otherwise the account device list
        // name. Omit the member when neither names it; the fingerprint is
        // never a name.
        let paired_names: HashMap<String, String> = devices
            .iter()
            .filter(|device| {
                device.get("trust").and_then(|trust| trust.as_str()) == Some("verified")
                    && device.get("device_class").and_then(|class| class.as_str())
                        == Some("computer")
            })
            .filter_map(|device| {
                Some((
                    device.get("fingerprint")?.as_str()?.to_owned(),
                    device.get("name")?.as_str()?.to_owned(),
                ))
            })
            .collect();
        for device in devices.iter_mut() {
            let Some(their) = device["hub_conflict"]["their_hub_fingerprint"]
                .as_str()
                .map(str::to_owned)
            else {
                continue;
            };
            let paired = paired_names
                .get(&their)
                .filter(|name| *name != &their)
                .map(|name| fed_core::pairing::display_safe(name));
            let name = if paired.is_some() {
                paired
            } else {
                self.hub_account_display_name(&their)?
            };
            if let Some(name) = name {
                device["hub_conflict"]["their_hub_name"] = serde_json::json!(name);
            }
        }
        let own = self.own_computer_entry()?;
        let mut reply = self.hub_projection(hub.hub.as_ref(), true)?;
        reply["devices"] = serde_json::json!(devices);
        reply["self"] = own;
        Ok(reply)
    }

    /// Cancelled when the process starts shutting down, so a long-held local
    /// request such as `callosum.devices_watch` can end itself cleanly.
    pub fn shutdown_signal(&self) -> CancellationToken {
        self.shared.shutdown.clone()
    }

    /// The latch set by the daemon's drain notice (`module.draining`), which
    /// the daemon sends to this module while it tells subscribers their
    /// routes are closing.
    pub fn serving_drain(&self) -> Arc<crate::forwarder::ServingDrain> {
        Arc::clone(self.shared.health.serving_drain())
    }

    /// One peer through the one accessor.
    pub fn peer_keys(&self, pubkey: PublicKey) -> Option<PeerKeys> {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| Arc::clone(&entry.admission))?;
        serve_peer_keys(&self.shared.store, pubkey, &admission)
    }

    pub fn effective_verified(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.effective_verified())
    }

    #[cfg(test)]
    pub(crate) fn new_session_allowed_for_test(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.new_session_allowed())
    }

    #[cfg(test)]
    pub(crate) fn tombstoned_for_test(&self, pubkey: PublicKey) -> Option<bool> {
        self.peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .map(|entry| entry.admission.is_tombstoned())
    }

    /// Arm the final-install gate with the result of the pure transport
    /// predicate. The caller must invoke this after Noise exposes the live
    /// static and before the matching session generation is installed.
    pub fn hold_org_transport_admission(
        &self,
        pubkey: PublicKey,
        generation: u64,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) -> bool {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| Arc::clone(&entry.admission));
        let Some(admission) = admission else {
            return false;
        };
        admission.hold_org_transport_result(generation, result);
        true
    }

    /// Publish the in-memory half of a supersession decision computed in the
    /// authoritative registry transaction. The durable Pending trust reset has
    /// already completed before that transaction can return a clearable result.
    ///
    /// Returns whether it changed the peer's standing (tombstoned it, kept
    /// its refusal, or cleared a tombstone), which its federated scopes must
    /// follow.
    fn apply_supersession_reconciliation(
        &self,
        reconciliation: RdvSupersessionReconciliation,
    ) -> bool {
        let pubkey = reconciliation.pubkey;
        match reconciliation.disposition {
            RdvSupersessionDisposition::Clearable {
                superseded_through_generation,
            } => {
                let target = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
                let Some((admission, control)) = target else {
                    return false;
                };
                let was_tombstoned = admission.is_tombstoned();
                let cleared = self.router.reconcile_tombstone_and_admission(
                    pubkey,
                    Some(superseded_through_generation),
                    &admission,
                );
                if cleared {
                    control.try_send(PeerControl::TombstoneCleared);
                }
                // `cleared` also holds when there was no tombstone to clear.
                cleared && was_tombstoned
            }
            RdvSupersessionDisposition::Tombstoned {
                supersession_generation,
                enrollment_id,
            } => {
                let target = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
                if let Some((admission, control)) = target {
                    self.router.publish_tombstone_and_close_admission(
                        pubkey,
                        supersession_generation,
                        &enrollment_id,
                        &admission,
                    );
                    control.send_terminal(PeerControl::Tombstone);
                } else {
                    self.router
                        .publish_tombstone(pubkey, supersession_generation, &enrollment_id);
                }
                true
            }
            RdvSupersessionDisposition::ValidationFailed { reason } => {
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    detail = %reason,
                    "tombstone history validation failed; refusal remains active");
                let target = self
                    .peers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&pubkey)
                    .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
                if let Some((admission, control)) = target {
                    self.router
                        .publish_tombstone_and_close_admission(pubkey, None, "", &admission);
                    control.send_terminal(PeerControl::Tombstone);
                } else {
                    self.router.publish_tombstone(pubkey, None, "");
                }
                true
            }
        }
    }

    /// Close the roster trust axis before the supersession watermark can open
    /// the durable tombstone axis. `apply_roster_change` is deliberately used
    /// rather than publishing the roster directly so every consumer and the
    /// peer control loop observe the downgrade before the commit returns.
    pub(super) async fn reset_reenrolled_peer(
        &self,
        pubkey: PublicKey,
        enrollment_id: &str,
    ) -> bool {
        let store = Arc::clone(&self.shared.store);
        let current = run_blocking("re-enrollment roster read", move || {
            store.roster_entry(pubkey)
        })
        .await
        .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
        let current = match current {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "re-enrollment roster read failed; falling back to the in-memory roster");
                None
            }
        }
        .or_else(|| self.shared.roster.entry(pubkey));
        let mut pending = RosterEntry::local(
            LocalTrust::Pending,
            current.as_ref().map_or(0, |entry| entry.roster_version),
        );
        pending.reenrollment_enrollment_id = Some(enrollment_id.to_string());
        let committed = self.apply_roster_change(pubkey, pending).await;
        #[cfg(test)]
        if committed {
            self.run_after_roster_downgrade_hook();
        }
        committed
    }

    /// Adds `add` to, then returns, this thread's count of blocking-pool
    /// passes taken to evaluate re-enrollment reset requirements. Tests use it
    /// to pin how many passes a registry snapshot costs. Tokio's default test
    /// runtime runs every async step on the test's own thread, so the count
    /// belongs to one test even when tests run in parallel.
    #[cfg(test)]
    pub(super) fn reenrollment_preflight_passes(add: usize) -> usize {
        thread_local!(static PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
        PASSES.with(|passes| {
            passes.set(passes.get() + add);
            passes.get()
        })
    }

    /// Adds `add` to, then returns, this thread's count of blocking-pool
    /// passes taken by the durable roster refresh paths. Same thread-local
    /// scheme as `reenrollment_preflight_passes`.
    #[cfg(test)]
    pub(super) fn roster_refresh_passes(add: usize) -> usize {
        thread_local!(static PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
        PASSES.with(|passes| {
            passes.set(passes.get() + add);
            passes.get()
        })
    }

    async fn prepare_reenrollment_reset(
        &self,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
        reenrolled_after_tombstone: bool,
        binding: Option<&str>,
    ) -> Result<bool, StoreError> {
        let (_, _, requirement) = self
            .reenrollment_reset_requirements(
                vec![(
                    pubkey,
                    supersession_generation,
                    enrollment_id.to_owned(),
                    reenrolled_after_tombstone,
                )],
                binding,
            )
            .await
            .pop()
            .expect("one re-enrollment requirement per row");
        self.complete_reenrollment_reset(pubkey, enrollment_id, requirement)
            .await
    }

    /// Decide for each `(pubkey, supersession generation, enrollment_id,
    /// reenrolled_after_tombstone)` row whether the device's trust must be
    /// reset before its supersession watermark may advance. Every store read
    /// happens in one blocking pass, so a registry snapshot with many
    /// re-enrolled devices costs one hop to the blocking pool, not one per
    /// row. Results come back in row order, each with its key and enrollment.
    async fn reenrollment_reset_requirements(
        &self,
        rows: Vec<(PublicKey, Option<u64>, String, bool)>,
        binding: Option<&str>,
    ) -> Vec<(
        PublicKey,
        String,
        Result<RdvReenrollmentResetRequirement, StoreError>,
    )> {
        let store = Arc::clone(&self.shared.store);
        let binding = binding.map(str::to_owned);
        let evaluate = move |rows: Vec<(PublicKey, Option<u64>, String, bool)>| {
            rows.into_iter()
                .map(|(pubkey, generation, enrollment_id, sticky)| {
                    let requirement = Self::reenrollment_reset_requirement_blocking(
                        &store,
                        pubkey,
                        generation,
                        &enrollment_id,
                        sticky,
                        binding.as_deref(),
                    );
                    (pubkey, enrollment_id, requirement)
                })
                .collect::<Vec<_>>()
        };
        // Rows without supersession data are decided without reading the
        // store, so a snapshot made only of them never leaves this thread.
        if rows
            .iter()
            .all(|(_, generation, _, _)| generation.is_none())
        {
            return evaluate(rows);
        }
        #[cfg(test)]
        Self::reenrollment_preflight_passes(1);
        let failed_rows = rows
            .iter()
            .map(|(pubkey, _, enrollment_id, _)| (*pubkey, enrollment_id.clone()))
            .collect::<Vec<_>>();
        run_blocking("re-enrollment preflight", move || evaluate(rows))
            .await
            .unwrap_or_else(|error| {
                failed_rows
                    .into_iter()
                    .map(|(pubkey, enrollment_id)| {
                        (
                            pubkey,
                            enrollment_id,
                            Err(StoreError::Backend(error.to_string())),
                        )
                    })
                    .collect()
            })
    }

    /// The store-reading half of the re-enrollment preflight for one row.
    /// Reads the store when the row carries a supersession generation and
    /// passes validation; otherwise it answers without a read.
    fn reenrollment_reset_requirement_blocking(
        store: &FedStore,
        pubkey: PublicKey,
        supersession_generation: Option<u64>,
        enrollment_id: &str,
        reenrolled_after_tombstone: bool,
        binding: Option<&str>,
    ) -> Result<RdvReenrollmentResetRequirement, StoreError> {
        if reenrolled_after_tombstone
            && (supersession_generation.is_none() || enrollment_id.is_empty())
        {
            return Err(StoreError::Backend(
                "sticky re-enrollment row requires enrollment_id and supersession generation"
                    .into(),
            ));
        }
        let Some(generation) = supersession_generation else {
            return Ok(RdvReenrollmentResetRequirement::NotRequired);
        };
        store.rdv_reenrollment_reset_requirement_bound(
            pubkey,
            generation,
            enrollment_id,
            reenrolled_after_tombstone,
            binding,
        )
    }

    /// Act on one row's preflight result: reset the device's trust when the
    /// row requires it. Returns whether the row may now be applied.
    async fn complete_reenrollment_reset(
        &self,
        pubkey: PublicKey,
        enrollment_id: &str,
        requirement: Result<RdvReenrollmentResetRequirement, StoreError>,
    ) -> Result<bool, StoreError> {
        match requirement? {
            RdvReenrollmentResetRequirement::NotRequired => Ok(true),
            RdvReenrollmentResetRequirement::OtherAccount { ends_ban } => {
                if ends_ban {
                    self.refuse_until_reset(pubkey);
                }
                Ok(true)
            }
            RdvReenrollmentResetRequirement::ValidationFailed { reason } => {
                // The authoritative transaction retains this peer's refusal and
                // returns a peer-local failure, so valid peers can still commit.
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    detail = %reason,
                    "tombstone history preflight failed; retaining refusal");
                Ok(true)
            }
            RdvReenrollmentResetRequirement::Required => {
                if enrollment_id.is_empty() {
                    return Err(StoreError::Backend(
                        "authoritative supersession row has no enrollment_id".into(),
                    ));
                }
                Ok(self.reset_reenrolled_peer(pubkey, enrollment_id).await)
            }
        }
    }

    pub async fn apply_registry_row(
        &self,
        row: &RegistryRow,
        authoritative_server_seq: u64,
    ) -> Result<(), StoreError> {
        self.apply_registry_row_bound(row, authoritative_server_seq, None, false)
            .await
    }

    pub(crate) async fn apply_registry_row_bound(
        &self,
        row: &RegistryRow,
        authoritative_server_seq: u64,
        binding: Option<String>,
        follow_name: bool,
    ) -> Result<(), StoreError> {
        let Ok(pubkey) = PublicKey::from_hex(&row.x25519_pubkey_hex) else {
            tracing::warn!(target: "runtime", detail = %row.x25519_pubkey_hex,
                "rendezvous registry row with invalid X25519 key ignored");
            return Ok(());
        };
        if pubkey == self.shared.keypair.public() {
            let name = row.name.clone();
            return self
                .run_registry_publication(
                    Some(pubkey),
                    "own registry name publication",
                    move |store| {
                        store.rdv_apply_own_registry_name_bound(pubkey, &name, binding.as_deref())
                    },
                )
                .await
                .map_err(|error| StoreError::Backend(error.to_string()))?;
        }
        let supersession_generation = row
            .supersession_generation
            .as_ref()
            .map(DecimalString::parse_u64)
            .transpose();
        let supersession_generation = match supersession_generation {
            Ok(generation) => generation,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "could not validate an authoritative registry row");
                if row.reenrolled_after_tombstone {
                    return Err(StoreError::Backend(format!(
                        "sticky re-enrollment row has invalid supersession generation: {error}"
                    )));
                }
                return Ok(());
            }
        };
        let reset_ready = self
            .prepare_reenrollment_reset(
                pubkey,
                supersession_generation,
                &row.enrollment_id,
                row.reenrolled_after_tombstone,
                binding.as_deref(),
            )
            .await?;
        if !reset_ready {
            return Err(StoreError::Backend(format!(
                "authoritative re-enrollment reset for {} was not durable",
                pubkey.fingerprint()
            )));
        }
        let runtime = self.clone();
        let persisted_row = row.clone();
        let (standing_changed, reset) = self
            .run_registry_publication(Some(pubkey), "registry row publication", move |store| {
                let row = &persisted_row;
                let applied = store.rdv_apply_authoritative_registry_row_with_rename(
                    (
                        pubkey,
                        &row.candidates,
                        supersession_generation,
                        supersession_generation.map(|_| row.enrollment_id.as_str()),
                        row.reenrolled_after_tombstone,
                    ),
                    authoritative_server_seq,
                    Some(&row.platform),
                    Some(&row.name),
                    binding.as_deref(),
                    Some(&row.ed25519_pubkey_hex),
                    Some(row),
                    follow_name,
                )?;
                if let Some(entry) = &applied.reset {
                    runtime.publish_account_change_reset(pubkey, entry);
                }
                if let Some(entry) = &applied.standing {
                    runtime.publish_standing(&[(pubkey, entry.clone())]);
                }
                runtime.publish_paired_names(applied.renamed.map(|name| (pubkey, name)));
                let standing_changed = applied.reconciliation.is_some_and(|reconciliation| {
                    runtime.apply_supersession_reconciliation(reconciliation)
                });
                Ok::<_, StoreError>((standing_changed, applied.standing.or(applied.reset)))
            })
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))??;
        if let Some(entry) = &reset {
            self.reconcile_exposure_for_roster(pubkey, entry).await;
        }
        self.notify_registry_row_with_pubkey(row, pubkey, standing_changed)
            .await;
        Ok(())
    }

    pub(crate) async fn notify_registry_row(&self, row: &RegistryRow) {
        let Ok(pubkey) = PublicKey::from_hex(&row.x25519_pubkey_hex) else {
            tracing::warn!(target: "runtime", detail = %row.x25519_pubkey_hex,
                "rendezvous registry row with invalid X25519 key ignored");
            return;
        };
        if pubkey == self.shared.keypair.public() {
            return;
        }
        self.notify_registry_row_with_pubkey(row, pubkey, false)
            .await;
    }

    /// `standing_changed` says applying the row just changed the peer's
    /// standing (see `apply_supersession_reconciliation`); scopes are then
    /// reconciled whatever else the row changed.
    pub(super) async fn notify_registry_row_with_pubkey(
        &self,
        row: &RegistryRow,
        pubkey: PublicKey,
        standing_changed: bool,
    ) {
        let _lifecycle = loop {
            let lifecycle = Arc::clone(&self.peer_lifecycle).lock_owned().await;
            let retiring = self
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&pubkey)
                .filter(|entry| entry.withdrawing)
                .map(|entry| entry.retired.clone());
            let Some(retiring) = retiring else {
                break lifecycle;
            };
            drop(lifecycle);
            // The rendezvous control handler awaits this inline, so a runtime
            // that never finishes retiring must not stall every later row for
            // every other peer. A healthy retirement ends within the profile
            // reload's own teardown timeout, so reaching it means something is
            // stuck. Apply the row to the still-withdrawing entry instead: it is
            // recorded and the old runtime is woken, but no replacement starts.
            // A later registry event, or the reload's discovered-peer fallback,
            // starts one once the old runtime is gone.
            let waited = tokio::time::Instant::now();
            tokio::select! {
                () = retiring.cancelled() => {}
                () = tokio::time::sleep(PROFILE_WITHDRAW_ACK_TIMEOUT) => {
                    log_unfinished_withdrawal(pubkey, waited.elapsed());
                    break Arc::clone(&self.peer_lifecycle).lock_owned().await;
                }
                () = self.shared.shutdown.cancelled() => return,
            }
        };
        let existing_control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&pubkey)
            .map(|entry| {
                let facts = RegistryScopeFacts::of(row);
                let scope_facts_changed = entry.last_scope_registry_facts.as_ref() != Some(&facts);
                if scope_facts_changed {
                    entry.last_scope_registry_facts = Some(facts);
                }
                (
                    entry.control.clone(),
                    entry
                        .last_notified_candidates
                        .replace(row.candidates.clone()),
                    scope_facts_changed || standing_changed,
                )
            });
        self.registry_rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(pubkey, row.clone());
        if let Some((control, previous, rescan)) = existing_control {
            // Never wait for queue room: one busy peer must not hold up the
            // rendezvous handler or any topology change behind it.
            drop(_lifecycle);
            if let Some(command) =
                self.registry_candidate_wake(pubkey, previous.as_deref(), &row.candidates)
            {
                #[cfg(test)]
                self.run_before_candidate_refresh_hook();
                control.try_send(command);
            }
            // Liveness and routing hints alone change no scope.
            if rescan {
                let _ = self.refresh_federated_scopes(None).await;
            }
            return;
        }
        let registry = self.clone();
        let row = row.clone();
        let _ = run_supervised_blocking(&self.shared, "discovered peer creation", move || {
            let _lifecycle = _lifecycle;
            registry.start_discovered_peer(pubkey, &row);
        })
        .await;
        let _ = self.refresh_federated_scopes(None).await;
    }

    fn registry_candidate_wake(
        &self,
        peer: PublicKey,
        previous: Option<&[Candidate]>,
        current: &[Candidate],
    ) -> Option<PeerControl> {
        use fed_core::rdv::policy::{classify_candidate, CandidateDisposition};

        let Some(previous) = previous else {
            return Some(PeerControl::CandidatesRefreshed);
        };
        let verified = self.shared.roster.effective_verified(peer);
        let may_open_relay = lower_pubkey_initiates(self.shared.keypair.public(), peer);
        let subnets = crate::rdv_control::own_private_subnets().borrow();
        let endpoints = |candidates: &[Candidate]| {
            let mut keys = candidates
                .iter()
                .filter_map(|candidate| {
                    let CandidateDisposition::Accepted(candidate) =
                        classify_candidate(candidate, verified, &subnets)
                    else {
                        return None;
                    };
                    let kind = match candidate.kind {
                        CandidateKind::Lan => 0,
                        CandidateKind::Public => 1,
                        CandidateKind::Relay if may_open_relay => 2,
                        CandidateKind::Relay => return None,
                    };
                    Some((kind, candidate.addr))
                })
                .collect::<Vec<_>>();
            keys.sort_unstable();
            keys.dedup();
            keys
        };
        let current = endpoints(current);
        if endpoints(previous) != current {
            Some(PeerControl::CandidatesRefreshed)
        } else if !current.is_empty() {
            Some(PeerControl::RegistryLifetimesRefreshed)
        } else {
            None
        }
    }

    pub(super) fn start_discovered_peer(&self, pubkey: PublicKey, row: &RegistryRow) {
        let peer = synthetic_peer_from_registry(&self.shared, pubkey, row);
        let runtime = self.add_peer_runtime(peer, PeerOrigin::RendezvousDiscovered);
        if let Some(entry) = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&pubkey)
        {
            entry.last_notified_candidates = Some(row.candidates.clone());
            entry.last_scope_registry_facts = Some(RegistryScopeFacts::of(row));
        }
        self.spawn_peer_runtime(runtime);
    }

    fn start_peer(&self, peer: Peer, origin: PeerOrigin) {
        let runtime = self.add_peer_runtime(peer, origin);
        self.spawn_peer_runtime(runtime);
    }

    /// Own both startup and subsequently discovered peers until teardown.
    pub fn spawn_peer_runtime(&self, runtime: PeerRuntime) {
        use futures_util::FutureExt;

        let pubkey = runtime.peer.public_key;
        let registry = self.clone();
        let admission = Arc::clone(&runtime.admission);
        let peer = Arc::clone(&runtime.peer);
        let mut tasks = self.peer_tasks.lock().unwrap_or_else(|p| p.into_inner());
        let Some(tasks) = tasks.as_mut() else {
            self.retire_failed_peer(pubkey, &admission);
            return;
        };
        // Reap completed owners so profile churn cannot grow the task set.
        while tasks.try_join_next().is_some() {}
        #[cfg(test)]
        let before_run = self.before_peer_run.lock().unwrap().take();
        tasks.spawn(async move {
            let run = async move {
                #[cfg(test)]
                if let Some(hook) = before_run {
                    hook();
                }
                runtime.run().await;
            };
            let outcome = std::panic::AssertUnwindSafe(run).catch_unwind().await;
            if let Err(panic) = outcome {
                let detail = panic
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("non-string panic");
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), error = detail,
                    "peer runtime panicked");
                registry.shared.unregister_active_peer(&peer);
                registry.retire_failed_peer(pubkey, &admission);
                return;
            }
            #[cfg(test)]
            {
                let wait = registry.before_peer_retire.lock().unwrap().take();
                if let Some(wait) = wait {
                    let _ = wait.entered.send(());
                    let _ = wait.release.await;
                }
            }
            registry.retire_peer_runtime(pubkey, &admission);
        });
    }

    /// Stop accepting new task owners and give every peer one shared bye window.
    pub async fn await_peer_shutdown(&self, bound: Duration) {
        let tasks = self
            .peer_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let Some(mut tasks) = tasks else {
            return;
        };
        if tokio::time::timeout(bound, async {
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    tracing::error!(target: "runtime", %error, "peer supervisor failed");
                }
            }
        })
        .await
        .is_err()
        {
            tracing::warn!(target: "runtime", "peer shutdown timed out; aborting remaining runtimes");
            tasks.abort_all();
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
        }
    }

    pub(super) fn retire_peer_runtime(&self, pubkey: PublicKey, owner: &Arc<PeerAdmission>) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let retiring = peers
            .get(&pubkey)
            .is_some_and(|entry| entry.withdrawing && Arc::ptr_eq(&entry.admission, owner));
        if !retiring {
            return;
        }
        owner.exposure_retry_shutdown.cancel();
        let entry = peers.remove(&pubkey).unwrap();
        self.router
            .inner
            .senders
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&pubkey);
        if let Some((health, peer_key, _name)) = owner.health.as_ref() {
            health
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(peer_key);
            health.remove_peer_identity_alerts(&peer_key.fingerprint());
        }
        entry.retired.cancel();
        drop(peers);
        self.shared.store.management_signals.pairing_changed();
    }

    pub fn accept_drop_log_overflow(&self) -> u64 {
        self.router.accept_drop_log_overflow()
    }

    pub(super) fn retire_failed_peer(&self, pubkey: PublicKey, owner: &Arc<PeerAdmission>) {
        owner.close("peer runtime panicked or stopped");
        {
            let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = peers.get_mut(&pubkey) {
                if Arc::ptr_eq(&entry.admission, owner) {
                    entry.withdrawing = true;
                }
            }
        }
        self.retire_peer_runtime(pubkey, owner);
    }

    /// Reconcile a verified registry snapshot as authoritative account state.
    /// Candidate rows are session-state overlays, so absence withdraws them even
    /// when the corresponding static profile peer remains configured locally.
    pub async fn apply_registry_snapshot(
        &self,
        rows: &[RegistryRow],
        authoritative_server_seq: u64,
    ) -> bool {
        self.apply_registry_snapshot_bound(rows, authoritative_server_seq, None)
            .await
    }

    pub(crate) async fn apply_registry_snapshot_bound(
        &self,
        rows: &[RegistryRow],
        authoritative_server_seq: u64,
        binding: Option<String>,
    ) -> bool {
        self.apply_registry_snapshot_retaining(
            rows,
            authoritative_server_seq,
            binding,
            &HashSet::new(),
        )
        .await
    }

    /// `retained` names devices the rendezvous still lists but whose rows the
    /// client could not accept (a candidate list over this build's caps). The
    /// service enforces the same caps today (16 lan, 16 public and 1 relay
    /// candidate per device) and caps are raised in clients before the service,
    /// so such a row means this daemon is older than the service's caps or the
    /// service misbehaved. Either way the device is not absent from the account,
    /// so it keeps its peer runtime and its last accepted registry row instead
    /// of being withdrawn. Its stored candidates are still replaced by the
    /// snapshot, which carries none for it.
    pub(crate) async fn apply_registry_snapshot_retaining(
        &self,
        rows: &[RegistryRow],
        authoritative_server_seq: u64,
        binding: Option<String>,
        retained: &HashSet<PublicKey>,
    ) -> bool {
        let lifecycle = Arc::clone(&self.peer_lifecycle).lock_owned().await;
        let parsed = rows
            .iter()
            .filter_map(|row| {
                PublicKey::from_hex(&row.x25519_pubkey_hex)
                    .ok()
                    .map(|pubkey| (pubkey, row))
            })
            .collect::<Vec<_>>();
        let mut present = parsed
            .iter()
            .map(|(pubkey, _)| *pubkey)
            .collect::<HashSet<_>>();
        present.extend(retained.iter().copied());
        let parsed_generations = parsed
            .iter()
            .map(|(pubkey, row)| {
                let generation = match row
                    .supersession_generation
                    .as_ref()
                    .map(DecimalString::parse_u64)
                    .transpose()
                {
                    Ok(generation) => generation,
                    // A sticky re-enrollment row cannot be applied without its
                    // generation, so it still fails the whole snapshot.
                    Err(error) if row.reenrolled_after_tombstone => {
                        return Err(StoreError::Backend(format!(
                            "registry supersession generation is invalid: {error}"
                        )));
                    }
                    // Any other row stays in the snapshot without supersession
                    // data. Failing the whole snapshot instead would leave every
                    // peer unreconciled, and the server replays the same snapshot
                    // on each reconnect, so the control session would never settle.
                    Err(error) => {
                        tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                            "ignoring invalid supersession generation in a registry snapshot row");
                        None
                    }
                };
                Ok((*pubkey, *row, generation))
            })
            .collect::<Result<Vec<_>, StoreError>>();

        let mut reset_ready = true;
        let authoritative_rows = match parsed_generations {
            Ok(parsed_generations) => {
                // Read every row's reset requirement first, in one blocking
                // pass, then reset the rows that need it. Each requirement
                // depends only on its own device's stored rows, and a reset
                // writes only that device's roster row (the service never
                // lists a device twice), so deciding them all before any reset
                // gives the same answers as deciding each just before its own
                // reset. The snapshot commit re-checks every reset-requiring
                // row in its own transaction in any case.
                let checks = parsed_generations
                    .iter()
                    .filter(|(pubkey, _, _)| *pubkey != self.shared.keypair.public())
                    .map(|(pubkey, row, generation)| {
                        (
                            *pubkey,
                            *generation,
                            row.enrollment_id.clone(),
                            row.reenrolled_after_tombstone,
                        )
                    })
                    .collect::<Vec<_>>();
                for (pubkey, enrollment_id, requirement) in self
                    .reenrollment_reset_requirements(checks, binding.as_deref())
                    .await
                {
                    match self
                        .complete_reenrollment_reset(pubkey, &enrollment_id, requirement)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            reset_ready = false;
                            tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                                "authoritative re-enrollment reset was not durable");
                        }
                        Err(error) => {
                            reset_ready = false;
                            tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                                %error,
                                "could not prepare authoritative re-enrollment");
                        }
                    }
                }
                if !reset_ready {
                    None
                } else {
                    Some(
                        parsed_generations
                            .iter()
                            .map(|(pubkey, row, generation)| {
                                let candidates = if *pubkey == self.shared.keypair.public() {
                                    &[][..]
                                } else {
                                    row.candidates.as_slice()
                                };
                                (
                                    *pubkey,
                                    candidates.to_vec(),
                                    *generation,
                                    generation.map(|_| row.enrollment_id.clone()),
                                    row.reenrolled_after_tombstone
                                        && *pubkey != self.shared.keypair.public(),
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                }
            }
            Err(error) => {
                tracing::warn!(target: "runtime", %error,
                    "could not validate rendezvous registry snapshot");
                None
            }
        };
        let platforms = parsed
            .iter()
            .filter(|(pubkey, _)| *pubkey != self.shared.keypair.public())
            .map(|(pubkey, row)| (*pubkey, row.platform.clone()))
            .collect::<Vec<_>>();
        let names = parsed
            .iter()
            .map(|(pubkey, row)| (*pubkey, row.name.clone()))
            .collect::<Vec<_>>();
        let ed25519_keys = parsed
            .iter()
            .map(|(pubkey, row)| (*pubkey, row.ed25519_pubkey_hex.clone()))
            .collect::<Vec<_>>();
        let mut registry_rows = parsed
            .iter()
            .filter(|(key, _)| *key != self.shared.keypair.public())
            .map(|(key, row)| (*key, (*row).clone()))
            .collect::<HashMap<_, _>>();
        let retained = retained.clone();
        let runtime = self.clone();
        // A signed snapshot releases every restored device it lists, retained
        // rows included, whether or not the rest of it can be stored.
        self.release_restored_devices(binding.clone(), present.iter().copied().collect())
            .await;
        let publication = self
            .run_registry_publication(None, "registry snapshot publication", move |store| {
                let _lifecycle = lifecycle;
                let mut standing_changed = false;
                let mut reset = Vec::new();
                let persisted = match authoritative_rows {
                    Some(authoritative_rows) => {
                        let authoritative_rows = authoritative_rows
                            .iter()
                            .map(|(key, candidates, generation, enrollment, sticky)| {
                                (
                                    *key,
                                    candidates.as_slice(),
                                    *generation,
                                    enrollment.as_deref(),
                                    *sticky,
                                )
                            })
                            .collect::<Vec<_>>();
                        let platforms = platforms
                            .iter()
                            .map(|(key, platform)| (*key, platform.as_str()))
                            .collect::<Vec<_>>();
                        let names = names
                            .iter()
                            .map(|(key, name)| (*key, name.as_str()))
                            .collect::<Vec<_>>();
                        let ed25519_keys = ed25519_keys
                            .iter()
                            .map(|(key, ed)| (*key, ed.as_str()))
                            .collect::<Vec<_>>();
                        match store.rdv_apply_authoritative_registry_snapshot_retaining(
                            &authoritative_rows,
                            authoritative_server_seq,
                            &platforms,
                            &names,
                            binding.as_deref(),
                            &ed25519_keys,
                            Some(runtime.shared.keypair.public()),
                            Some(&registry_rows),
                            &retained,
                        ) {
                            Ok(applied) => {
                                for (key, entry) in &applied.reset {
                                    runtime.publish_account_change_reset(*key, entry);
                                }
                                runtime.publish_standing(&applied.standing);
                                reset = applied.reset;
                                reset.extend(applied.standing);
                                for reconciliation in applied.reconciliations {
                                    if reconciliation.pubkey != runtime.shared.keypair.public() {
                                        standing_changed |= runtime
                                            .apply_supersession_reconciliation(reconciliation);
                                    }
                                }
                                runtime.publish_paired_names(applied.renamed);
                                true
                            }
                            Err(error) => {
                                tracing::warn!(target: "runtime", %error,
                            "could not persist rendezvous registry snapshot");
                                false
                            }
                        }
                    }
                    None => false,
                };

                let withdrawals = {
                    if !persisted {
                        return (false, Vec::new(), _lifecycle, standing_changed, reset);
                    }
                    {
                        let mut previous = runtime
                            .registry_rows
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        for key in &retained {
                            if let Some(row) = previous.remove(key) {
                                registry_rows.entry(*key).or_insert(row);
                            }
                        }
                        *previous = registry_rows;
                    }
                    let mut peers = runtime.peers.lock().unwrap_or_else(|p| p.into_inner());
                    peers
                        .iter_mut()
                        .filter(|(pubkey, entry)| !present.contains(pubkey) && !entry.withdrawing)
                        .map(|(pubkey, entry)| {
                            entry.hub_live_candidates.clear();
                            entry.last_notified_candidates = None;
                            entry.last_scope_registry_facts = None;
                            if entry.origin == PeerOrigin::RendezvousDiscovered {
                                entry.withdrawing = true;
                            }
                            (*pubkey, entry.control.clone())
                        })
                        .collect::<Vec<_>>()
                };
                (persisted, withdrawals, _lifecycle, standing_changed, reset)
            })
            .await;
        let Ok((persisted, withdrawals, lifecycle, standing_changed, reset)) = publication else {
            return false;
        };
        // Deliver withdrawals after releasing the lifecycle lock, and never wait
        // for room in a peer's control queue: the rendezvous control session
        // awaits this inline, so one busy peer would stall control traffic for
        // every peer. A full queue gets the withdrawal from a spawned send, so
        // the peer still sees it. Withdrawn discovered entries are already
        // marked `withdrawing`, so a re-added row for the same key still waits
        // for the old runtime to retire.
        drop(lifecycle);
        for (pubkey, entry) in &reset {
            self.reconcile_exposure_for_roster(*pubkey, entry).await;
        }
        for (pubkey, control) in withdrawals {
            tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
                "withdrawing the rendezvous state of a peer absent from authoritative snapshot");
            control.send_terminal(PeerControl::SnapshotWithdrawn);
        }
        // A row that tombstoned or cleared a known peer may keep its name,
        // so its own notification would not reconcile scopes.
        if standing_changed {
            let _ = self.refresh_federated_scopes(None).await;
        }
        persisted
    }

    pub async fn apply_live_candidates(&self, pubkey: PublicKey, candidates: Vec<Candidate>) {
        let control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&pubkey)
            .map(|entry| {
                entry.hub_live_candidates = candidates
                    .iter()
                    .cloned()
                    .map(|candidate| LiveOffer {
                        candidate,
                        received_at: tokio::time::Instant::now(),
                    })
                    .collect();
                entry.control.clone()
            });
        if let Some(control) = control {
            #[cfg(test)]
            self.live_candidate_applications
                .fetch_add(1, Ordering::SeqCst);
            control.send(PeerControl::LiveCandidates(candidates)).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn live_candidate_application_count(&self) -> u64 {
        self.live_candidate_applications.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn count_inventory_read(&self) {
        self.inventory_reads.fetch_add(1, Ordering::SeqCst);
    }

    /// How many reads of the inventories that local watches follow (hub,
    /// paired devices, remote providers, peer keys, device access) ran so far.
    #[cfg(test)]
    pub(crate) fn inventory_read_count(&self) -> u64 {
        self.inventory_reads.load(Ordering::SeqCst)
    }

    /// Whether `apply_live_candidates` for this peer would finish without
    /// waiting: the peer has no runtime (the call is a no-op), its control
    /// channel is closed, or the channel has a free slot. Only a hint for
    /// skipping work while a channel stays full; the slot can be taken again
    /// before the send, and it never stands in for an authority check.
    pub(crate) fn live_candidates_send_ready(&self, pubkey: PublicKey) -> bool {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .is_none_or(|entry| entry.control.tx.is_closed() || entry.control.tx.capacity() > 0)
    }

    pub async fn apply_relay_grant(&self, mut ticket: RelayGrantTicket) {
        let pubkey = match PublicKey::from_hex(&ticket.grant().peer) {
            Ok(pubkey) => pubkey,
            Err(e) => {
                tracing::warn!(target: "runtime", error = %e,
                    "the peer of a relay grant is not a public key");
                return;
            }
        };
        // While a computer pairing window in the acceptor role names this
        // key, its relay grant is admitted for that window (fed-wire §3.8),
        // ahead of any peer runtime, which would refuse an unpaired device.
        let cpair = self.router.cpair();
        if cpair.admits_relay_grant(pubkey) {
            cpair.accept_relay_grant(ticket, pubkey);
            return;
        }
        let control = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| entry.control.clone());
        if let Some(control) = control {
            let store = Arc::clone(&self.shared.store);
            let fallback = ticket.clone();
            ticket = run_blocking("relay receipt", move || {
                capture_relay_attempt_receipt(&store, &mut ticket);
                ticket
            })
            .await
            .unwrap_or(fallback);
            // Never wait for queue room: the rendezvous control session awaits
            // this inline, so a peer whose manager is busy would stall control
            // traffic for every peer. The
            // grant is dropped and its attempt recorded as failed; the remote
            // side asks for a new grant if it still needs the pipe.
            match control
                .tx
                .try_send(PeerControl::RelayGrant(Box::new(ticket)))
            {
                Ok(()) => {}
                Err(error) => {
                    let (command, reason) = match error {
                        mpsc::error::TrySendError::Closed(command) => {
                            (command, "peer control queue closed")
                        }
                        mpsc::error::TrySendError::Full(command) => {
                            (command, "peer control queue full")
                        }
                    };
                    tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                        detail = reason,
                        "dropped a relay grant");
                    if let PeerControl::RelayGrant(ticket) = command {
                        ConnectionManager::record_relay_cancelled(
                            &self.shared.store,
                            &ticket,
                            reason,
                        )
                        .await;
                    }
                }
            }
        } else {
            let hub = self.router.remote_pairing();
            if hub.redeem(&ticket, pubkey).await {
                hub.accept_relay(ticket, pubkey);
                return;
            }
            tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                "relay grant for an unknown peer");
        }
    }

    /// Reconcile one durable roster projection. Downgrades publish the
    /// fail-closed in-memory authority before committing; grants commit first.
    pub async fn apply_roster_change(&self, pubkey: PublicKey, new_entry: RosterEntry) -> bool {
        self.apply_roster_change_with_freshness(pubkey, new_entry, None)
            .await
    }

    pub(crate) async fn run_registry_publication<T: Send + 'static>(
        &self,
        peer: Option<PublicKey>,
        label: &'static str,
        work: impl FnOnce(Arc<FedStore>) -> T + Send + 'static,
    ) -> Result<T, ControlError> {
        let mirror = RegistryMirror::new(Arc::clone(&self.shared.store));
        let peers = Arc::clone(&self.peers);
        let shutdown = self.shared.shutdown.clone();
        let remote = peer.filter(|key| *key != self.shared.keypair.public());
        let result = mirror
            .commit_prepared(work, move || match remote {
                Some(key) => fence_peer_publication(&peers, &shutdown, key),
                // An incomplete local or account-wide publication has no single
                // peer gate to close. Stop the supervisor instead.
                None => shutdown.cancel(),
            })
            .await;
        if let Err(error) = &result {
            tracing::error!(target: "runtime", operation = label, %error,
                "a change to the stored device registry failed");
        }
        result
    }

    pub(crate) async fn run_peer_publication<T, F>(
        &self,
        pubkey: PublicKey,
        label: &'static str,
        work: F,
    ) -> Result<T, crate::blocking::BlockingTaskFailed>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        if pubkey == self.shared.keypair.public() {
            return run_supervised_blocking(&self.shared, label, work).await;
        }
        let runtime = self.clone();
        crate::blocking::run_blocking_guarded(label, work, move || {
            fence_peer_publication(&runtime.peers, &runtime.shared.shutdown, pubkey);
        })
        .await
    }

    async fn apply_roster_change_with_freshness(
        &self,
        pubkey: PublicKey,
        new_entry: RosterEntry,
        freshness_generation: Option<u64>,
    ) -> bool {
        let runtime = self.clone();
        let committed = self
            .run_peer_publication(pubkey, "roster publication", move || {
                runtime.commit_roster_change_with_freshness(pubkey, new_entry, freshness_generation)
            })
            .await
            .ok()
            .flatten();
        let Some(entry) = committed else {
            return false;
        };
        self.reconcile_exposure_for_roster(pubkey, &entry).await;
        let runtime = self.clone();
        let reconciled = self
            .run_peer_publication(pubkey, "roster tombstone reconciliation", move || {
                reconcile_tombstone_inner(
                    &runtime.shared.store,
                    &runtime.peers,
                    &runtime.router,
                    pubkey,
                );
            })
            .await;
        reconciled.is_ok()
    }

    fn commit_roster_change_with_freshness(
        &self,
        pubkey: PublicKey,
        mut new_entry: RosterEntry,
        freshness_generation: Option<u64>,
    ) -> Option<RosterEntry> {
        // A retry may write only if this exact durable predecessor is still
        // current. Keep the full row identity, not only membership_epoch, because
        // entries can share an epoch while differing in provenance, and a
        // re-enrollment may legitimately reset trust to Local(Pending).
        let durable_predecessor = self.shared.store.roster_entry(pubkey);
        let current = durable_predecessor
            .as_ref()
            .ok()
            .and_then(Clone::clone)
            .or_else(|| self.shared.roster.entry(pubkey));
        if let Some(current) = current {
            // The store keeps this whatever the transition says.
            new_entry.gone_from_account = current.gone_from_account;
            if new_entry.roster_version <= current.roster_version {
                // SQLite stores roster_version as INTEGER, so the durable roster can never
                // reach u64::MAX; only a row published straight into the in-memory roster
                // can. Refuse such a row (keep the current version) rather than panic on
                // overflow and take the daemon down.
                let Some(next) = current.roster_version.checked_add(1) else {
                    new_entry.roster_version = current.roster_version;
                    if !new_entry.effective_verified() {
                        if pubkey == self.shared.keypair.public() {
                            let hard_fence = matches!(
                                new_entry.provenance,
                                Provenance::OrgGrant(OrgMembership::Tombstoned)
                            );
                            self.latch_local_membership(new_entry.clone(), hard_fence);
                        } else {
                            self.publish_grace_refusal_latch(pubkey, &new_entry);
                        }
                    }
                    tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                        "roster version exhausted; refusing transition");
                    return None;
                };
                new_entry.roster_version = next;
            }
        }
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|entry| (Arc::clone(&entry.admission), entry.control.clone()));
        let local = pubkey == self.shared.keypair.public();
        let downgrade = !new_entry.effective_verified();
        if downgrade {
            if local {
                let hard_fence = matches!(
                    new_entry.provenance,
                    Provenance::OrgGrant(OrgMembership::Tombstoned)
                );
                if !self.latch_local_membership(new_entry.clone(), hard_fence) {
                    return None;
                }
            } else {
                self.shared.roster.publish(pubkey, new_entry.clone());
                self.router.publish_roster_refusal(pubkey);
                if let Some((admission, control)) = target.as_ref() {
                    admission.publish_roster_downgrade(new_entry.clone());
                    control.try_send(PeerControl::RosterChanged(new_entry.clone()));
                }
            }
        }

        let committed = match self
            .shared
            .store
            .roster_commit_with_exposure(pubkey, new_entry.clone())
        {
            Ok((entry, _carried_exposure)) => {
                #[cfg(test)]
                {
                    let hook = self.after_roster_commit.lock().unwrap().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                self.shared.roster.publish(pubkey, entry.clone());
                if local {
                    let _ = self.shared.local_membership.publish_entry(entry.clone());
                }
                if let Some((admission, control)) = target {
                    if downgrade {
                        admission.publish_roster_downgrade(entry.clone());
                    } else {
                        admission.publish_roster_entry(entry.clone());
                        self.router.confirm_roster_grant(pubkey);
                    }
                    control.try_send(PeerControl::RosterChanged(entry));
                } else if !downgrade && !local {
                    self.router.confirm_roster_grant(pubkey);
                }
                true
            }
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "could not persist roster change; refusal remains active");
                match durable_predecessor {
                    Ok(expected_predecessor) => self.spawn_roster_retry(
                        pubkey,
                        new_entry.clone(),
                        expected_predecessor,
                        freshness_generation,
                    ),
                    Err(predecessor_error) => {
                        tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                        error = %predecessor_error,
                        "could not capture a safe roster retry predecessor")
                    }
                }
                false
            }
        };
        if committed {
            if let Some(generation) = freshness_generation {
                self.shared.roster.mark_fresh(pubkey, generation);
            }
            self.shared.store.management_signals.pairing_changed();
        }
        committed.then_some(new_entry)
    }

    /// Deliver the authority-asserted exposure claim from the peer-join
    /// handshake to the peer authority. The claim source is not present in the
    /// current epoch-push wire path, so that path uses the explicit
    /// AbsentMember schema-violation view rather than guessing a withdrawal or
    /// static fallback.
    pub async fn reconcile_exposure(
        &self,
        pubkey: PublicKey,
        claims: MemberExposureClaims,
    ) -> bool {
        let admission = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|peer| Arc::clone(&peer.admission));
        let Some(admission) = admission else {
            return false;
        };
        admission.reconcile_exposure(claims).await
    }

    /// Reconcile the precompiled claim from a decoded org-grant A2.
    ///
    /// Bundle and single-subject refresh consumers should call this method after
    /// authenticating the A2 and computing `has_org_membership`. A malformed or
    /// structurally unsupported exposure field is an indeterminate delivery, so
    /// it is converted to `AbsentMember` and the durable reconcile remains a
    /// no-change. It must never become `AbsentNoMember`, which would widen to a
    /// static profile while authority delivery is failing.
    pub async fn reconcile_exposure_from_a2_claim(
        &self,
        pubkey: PublicKey,
        a2: &serde_json::Value,
        has_org_membership: bool,
    ) -> bool {
        let claims = match parse_a2_member_exposure_claims(a2, has_org_membership) {
            Ok(claims) => claims,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "malformed exposure claim; retaining durable authority");
                // Parse failure is no-change regardless of the membership fact:
                // failed authority delivery must not synthesize static fallback.
                MemberExposureClaims::from_claim(None, true)
            }
        };
        self.reconcile_exposure(pubkey, claims).await
    }

    async fn reconcile_exposure_for_roster(&self, pubkey: PublicKey, entry: &RosterEntry) {
        let has_membership = matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        );
        // This roster-only path has no A2 claim source in the current repository:
        // the rendezvous epoch-push and assertion-refresh messages carry
        // membership lifecycle data, not the signed federation_exposure claim.
        // Keep AbsentMember here until a bundle/refresh caller supplies the
        // decoded A2 through reconcile_exposure_from_a2_claim; treating omission
        // as AbsentNoMember would widen an active member to static exposure.
        let claims = MemberExposureClaims::from_claim(None, has_membership);
        let _ = self.reconcile_exposure(pubkey, claims).await;
        let _ = self.refresh_federated_scopes(None).await;
    }

    fn spawn_roster_retry(
        &self,
        pubkey: PublicKey,
        entry: RosterEntry,
        expected_predecessor: Option<RosterEntry>,
        freshness_generation: Option<u64>,
    ) {
        let initial = RosterRetryRequest {
            desired: entry,
            expected_predecessor,
            freshness_generation,
        };
        if !self.router.enqueue_roster_retry(pubkey, initial.clone()) {
            return;
        }
        let runtime = self.clone();
        tokio::spawn(async move {
            let outage_predecessor = initial.expected_predecessor.clone();
            let mut request = initial;
            let mut request_is_outage_chain = true;
            let mut chain_tip = None;
            loop {
                let mut backoff = TOMBSTONE_RETRY_INITIAL;
                let outcome = loop {
                    tokio::select! {
                        () = sleep(backoff) => {}
                        () = runtime.shared.shutdown.cancelled() => {
                            runtime.router.finish_roster_retries(pubkey);
                            return;
                        }
                    }
                    let publisher = runtime.clone();
                    let pending = request.clone();
                    let result = runtime
                        .run_peer_publication(pubkey, "roster retry publication", move || {
                            let outcome =
                                publisher.shared.store.roster_commit_retry_with_exposure(
                                    pubkey,
                                    pending.desired,
                                    pending.expected_predecessor.as_ref(),
                                )?;
                            let applied = match outcome {
                                RosterRetryCommit::Applied { entry, .. } => {
                                    publisher.publish_durable_roster_entry_blocking(
                                        pubkey,
                                        entry.clone(),
                                    );
                                    if let Some(generation) = pending.freshness_generation {
                                        if publisher.shared.roster.mark_fresh(pubkey, generation) {
                                            publisher
                                                .shared
                                                .store
                                                .management_signals
                                                .pairing_changed();
                                        }
                                    }
                                    Some(entry)
                                }
                                RosterRetryCommit::Superseded => None,
                            };
                            Ok::<_, StoreError>(applied)
                        })
                        .await
                        .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
                    match result {
                        Ok(outcome) => break outcome,
                        Err(error) => {
                            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                                %error,
                                "roster retry failed");
                            #[cfg(test)]
                            runtime.router.mark_retry_pass();
                            backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                        }
                    }
                };

                let applied = outcome;
                if let Some(entry) = applied.as_ref() {
                    runtime.reconcile_exposure_for_roster(pubkey, entry).await;
                    runtime.reconcile_tombstone_after_roster(pubkey).await;
                }

                if request_is_outage_chain {
                    // Retain an applied row as the next predecessor. A superseded
                    // outcome stores None, so later requests cannot inherit an
                    // authority row that this retry did not commit.
                    chain_tip = applied;
                }

                let next = runtime.router.next_roster_retry(pubkey);
                #[cfg(test)]
                runtime.router.mark_retry_pass();
                let Some(mut next) = next else {
                    return;
                };
                // Every transition queued during one write outage observed the
                // same original durable row. Chain all of those requests through
                // the latest applied row. A request that observed another durable
                // predecessor remains untouched so its exact CAS can reject an
                // unrelated intervening commit.
                request_is_outage_chain =
                    next.expected_predecessor == outage_predecessor && chain_tip.is_some();
                if request_is_outage_chain {
                    next.expected_predecessor = chain_tip.clone();
                }
                request = next;
            }
        });
    }

    async fn current_roster_entry(
        &self,
        pubkey: PublicKey,
    ) -> Result<Option<RosterEntry>, StoreError> {
        if let Some(entry) = self.shared.roster.entry(pubkey) {
            return Ok(Some(entry));
        }
        let store = Arc::clone(&self.shared.store);
        run_blocking("roster fallback read", move || store.roster_entry(pubkey))
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    async fn clear_resync_and_publish(
        &self,
        pubkey: PublicKey,
        epoch: u64,
        freshness: u64,
        fallback: Option<RosterEntry>,
    ) -> bool {
        let runtime = self.clone();
        let published = self
            .run_peer_publication(pubkey, "roster resync publication", move || {
                let entry = match runtime
                    .shared
                    .store
                    .roster_clear_resync_required(pubkey, epoch)
                {
                    Ok(Some(entry)) => entry,
                    Ok(None) => fallback?,
                    Err(error) => {
                        tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                        "could not durably clear roster resync mark");
                        fallback?
                    }
                };
                let reconcile =
                    runtime.reconcile_refreshed_roster_entry_blocking(pubkey, entry.clone());
                runtime.shared.roster.mark_fresh(pubkey, freshness);
                Some((entry, reconcile))
            })
            .await
            .ok()
            .flatten();
        let Some((entry, reconcile)) = published else {
            return false;
        };
        if reconcile {
            self.reconcile_exposure_for_roster(pubkey, &entry).await;
        }
        true
    }

    /// Apply the verified inner epoch-push payload for the device represented by
    /// this runtime. The rendezvous envelope has already authenticated the
    /// worker; this method deliberately does not verify the inner JWS again.
    pub async fn apply_epoch_push(
        &self,
        pubkey: PublicKey,
        claims: EpochPushClaims,
    ) -> EpochPushDisposition {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let current = match self.current_roster_entry(pubkey).await {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "refusing epoch push because the roster fallback read failed");
                return EpochPushDisposition::Refused;
            }
        };

        // An epoch push revokes ORGANIZATION membership. A locally-trusted peer
        // has no org membership to revoke, so the push — and the severity maximum
        // below — must leave local trust untouched rather than converting it into
        // an org downgrade. Acknowledge without effect so the control session is
        // undisturbed.
        if matches!(
            current.as_ref().map(|entry| &entry.provenance),
            Some(Provenance::Local(_))
        ) {
            return EpochPushDisposition::Idempotent;
        }

        // The pushed reason maps to a remediation. Severity is a monotone
        // high-water mark (OrgMembership::severity_rank): a later, weaker push may
        // advance the epoch but must never undo a stronger earlier remediation.
        let pushed_membership = match claims.reason {
            EpochPushReason::Revoked => OrgMembership::Suspended,
            EpochPushReason::Compromised => OrgMembership::Tombstoned,
            EpochPushReason::OrgDissolved => OrgMembership::Dissolved,
        };

        if let Some(current) = &current {
            if let Some(recorded) = current.membership_epoch {
                if claims.new_epoch < recorded {
                    tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                        epoch = claims.new_epoch, recorded_epoch = recorded,
                        "refusing epoch push rollback");
                    return EpochPushDisposition::Refused;
                }
                if claims.new_epoch == recorded {
                    // Equal epoch: freshness is unchanged, but the reason may
                    // differ. A differing reason at the same epoch is
                    // producer/conflict evidence. Keep the stronger remediation,
                    // never downgrade, and never surface an error that could
                    // poison-loop the control session. A strictly stronger pushed
                    // severity falls through to the write path so the upgrade is
                    // durably applied; a weaker or equal push is an acknowledged
                    // no-op.
                    let recorded_membership = match current.provenance {
                        Provenance::OrgGrant(membership) => Some(membership),
                        Provenance::Local(_) => None,
                    };
                    // Conflict detection applies only once a DOWNGRADE is recorded
                    // at this epoch. A Member baseline is a grant, not a
                    // revocation, so it carries no push reason to conflict with:
                    // an equal-epoch push against a grant is the ordinary
                    // idempotent resync-clear (a downgrade needs a newer epoch to
                    // take effect). Two equal-epoch pushes with differing reasons,
                    // however, are producer/conflict evidence and keep the stronger
                    // remediation.
                    let recorded_downgrade =
                        recorded_membership.filter(|membership| membership.severity_rank() > 0);
                    let upgrade = recorded_downgrade.is_some_and(|recorded| {
                        pushed_membership.severity_rank() > recorded.severity_rank()
                    });
                    if !upgrade {
                        if let Some(recorded) = recorded_downgrade {
                            if recorded != pushed_membership {
                                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                                    pushed = ?pushed_membership, ?recorded,
                                    "an equal-epoch push carries another remediation, but the recorded one is at least as strong; keeping the stronger remediation");
                            }
                        }
                        let local = pubkey == self.shared.keypair.public();
                        return if self
                            .clear_resync_and_publish(
                                pubkey,
                                claims.new_epoch,
                                freshness_generation,
                                local.then(|| current.clone()),
                            )
                            .await
                        {
                            EpochPushDisposition::Idempotent
                        } else {
                            EpochPushDisposition::Refused
                        };
                    }
                    tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(),
                        pushed = ?pushed_membership, recorded = ?recorded_downgrade,
                        "an equal-epoch push carries a stronger remediation than the recorded one; applying the stronger severity");
                    // Fall through to the write path so the stronger remediation is
                    // durably applied at the unchanged epoch. No reason mints a
                    // device tombstone here; remediation lands on the membership.
                }
            }
        }

        // Severity is the maximum of the pushed remediation and the current durable
        // org membership: epoch governs freshness only, while remediation strength
        // only ever ratchets upward. Only an org-grant entry carries a membership to
        // preserve; a Local entry returned above and is never fed into this maximum.
        let membership = match current.as_ref().and_then(|entry| match entry.provenance {
            Provenance::OrgGrant(membership) => Some(membership),
            Provenance::Local(_) => None,
        }) {
            Some(recorded) if recorded.severity_rank() > pushed_membership.severity_rank() => {
                recorded
            }
            _ => pushed_membership,
        };
        let entry = RosterEntry {
            provenance: Provenance::OrgGrant(membership),
            roster_version: current.as_ref().map_or(0, |entry| entry.roster_version),
            device_epoch: current.as_ref().map_or(0, |entry| entry.device_epoch),
            org: Some(claims.org.clone()),
            account: Some(claims.account.clone()),
            membership_epoch: Some(claims.new_epoch),
            grant_ref: Some(format!("epoch-push:{}", claims.new_epoch)),
            session_assertion_anchor_ms: current
                .as_ref()
                .and_then(|entry| entry.session_assertion_anchor_ms),
            reenrollment_enrollment_id: current
                .as_ref()
                .and_then(|entry| entry.reenrollment_enrollment_id.clone()),
            resync_required: false,
            device_class: current.as_ref().and_then(|entry| entry.device_class),
            gone_from_account: false,
        };
        if !self
            .apply_roster_change_with_freshness(pubkey, entry, Some(freshness_generation))
            .await
        {
            return EpochPushDisposition::Refused;
        }

        // NO EPOCH PUSH REASON MINTS A DEVICE-GLOBAL TOMBSTONE. The remediation
        // is the hard fence latched above, and nothing here reaches the device
        // key.
        //
        // HONEST SCOPE, because the obvious reading of "org-scoped" is not true
        // yet: `latch_local_membership` feeds the SINGLE monotone
        // `LocalMembershipAuthority::hard_fenced` flag, which is process-global
        // and published to every peer. `RosterEntry` carries `org`, but the
        // admission gate does not read it. So one org's `compromised` still
        // fences this node's sessions with EVERY peer, including peers belonging
        // to other orgs and to the owning account -- and because the flag is
        // monotone with no clear path, THAT FENCE IS NOT RECOVERABLE TODAY.
        //
        // This is therefore an INTERIM state: the permanent device-global brick
        // is gone, the cross-org membership fence remains. Per-org fencing and an
        // explicit recovery path are still to come. Do not describe this as
        // recoverable until they land.
        //
        // This previously minted a permanent, unsupersedable device tombstone
        // here -- a device-global effect from an ORG-authored reason. The account
        // service's compromise endpoint (`handleOrgCompromise` in
        // cortexkit-account, workers/account/src/org-api.ts) gates only on the
        // caller being an admin of the ORG named in the path, and takes the
        // target account from the request body, with no target-side authority or
        // consent. So any active admin of an org could mint `compromised` for an
        // arbitrary member, and mapping that to a permanent device tombstone made
        // an org role sufficient to brick a member's daemon for every OTHER org
        // and for its own owner. The stale comment at that producer site still
        // claims FED hard-fences member devices; the ratified boundary says
        // otherwise, and this is the consumer half of that correction.
        //
        // DEVICE-GLOBAL REVOCATION IS NOT WEAKENED, because it never lived here.
        // It belongs to the owning account's device lifecycle -- `/v1/device/
        // revoke` -> a worker-signed tombstone -> `rdv_control.rs`'s mint site,
        // which propagates the worker's supersession generation verbatim and is
        // untouched by this change. That path remains the only route to a device
        // tombstone, and it is authorized by the account that owns the device.
        EpochPushDisposition::Applied
    }

    /// Admit a fresh organization-grant membership projection. Dissolution is retained
    /// as a fence: an equal or older epoch can never resurrect Member.
    ///
    /// THE AUTHORITY DOMAIN IS CHECKED BEFORE ANY EPOCH COMPARISON, and the order
    /// is the point. Previously the same-`{org, account}` constraint lived only on
    /// the equal-epoch branch, while the STRICTLY-NEWER branch -- the only one that
    /// can promote to `Member`, and so the only one that can clear a fence -- fell
    /// through with no org or account comparison at all. A peer fenced by org A at
    /// epoch 5 was therefore restored by a grant from org B at epoch 6: one org
    /// clearing another org's fence.
    ///
    /// It read as guarded because the branch immediately above it DOES check org
    /// and account, so the unguarded branch looked covered by the same block. And
    /// nothing could fail on it: this function has no production caller, so the
    /// hole was unreachable and invisible at once.
    ///
    /// Nothing signed can promote a peer back to `Member` today: no inbound
    /// message carries a positive membership assertion, only downgrades. The
    /// guard is in place ahead of that message existing, so that connecting it
    /// cannot open a window where one org clears another org's fence.
    pub async fn ingest_org_grant(
        &self,
        pubkey: PublicKey,
        org: String,
        account: String,
        membership_epoch: u64,
        grant_ref: String,
        anchor_ms: u64,
    ) -> EpochPushDisposition {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let current = match self.current_roster_entry(pubkey).await {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "refusing org grant because the roster fallback read failed");
                return EpochPushDisposition::Refused;
            }
        };
        if let Some(current) = &current {
            // An org grant may never overwrite LOCAL trust, at any epoch, present
            // or absent. The two provenances are different authorities rather than
            // different strengths, and an epoch comparison between them is
            // meaningless -- a local entry carries no membership epoch at all, so
            // the old code skipped every branch below and fell into the
            // unconditional Member mint.
            //
            // MEASURED SHADOWING: neutering this arm alone does NOT turn the test
            // red, because a local entry also has `org: None` / `account: None`
            // and is refused by the domain check immediately below. Both are kept
            // -- this one states the authority rule directly rather than relying
            // on local entries happening to carry no org, which is a property of
            // today's construction rather than of the rule.
            if matches!(current.provenance, Provenance::Local(_)) {
                return EpochPushDisposition::Refused;
            }
            // Within OrgGrant, the recorded authority domain must match EXACTLY
            // before any epoch is considered. Absent recorded org/account fails
            // closed: an entry that cannot name its authority cannot have that
            // authority matched against.
            if current.org.as_deref() != Some(org.as_str())
                || current.account.as_deref() != Some(account.as_str())
            {
                return EpochPushDisposition::Refused;
            }
            if let Some(recorded) = current.membership_epoch {
                if membership_epoch < recorded {
                    return EpochPushDisposition::Refused;
                }
                if membership_epoch == recorded {
                    // org/account are already matched above for every branch. At
                    // an unchanged epoch the grant_ref must ALSO be identical:
                    // equal-epoch is a refresh of the same grant, not a
                    // supersession, so a differing ref at the same epoch is a
                    // producer conflict rather than newer authority.
                    if !matches!(
                        current.provenance,
                        Provenance::OrgGrant(OrgMembership::Member)
                    ) || current.grant_ref.as_deref() != Some(grant_ref.as_str())
                    {
                        return EpochPushDisposition::Refused;
                    }
                    return if self
                        .clear_resync_and_publish(
                            pubkey,
                            membership_epoch,
                            freshness_generation,
                            None,
                        )
                        .await
                    {
                        EpochPushDisposition::Idempotent
                    } else {
                        EpochPushDisposition::Refused
                    };
                }
            }
        }
        let entry = RosterEntry {
            provenance: Provenance::OrgGrant(OrgMembership::Member),
            roster_version: current.as_ref().map_or(0, |entry| entry.roster_version),
            device_epoch: current.as_ref().map_or(0, |entry| entry.device_epoch),
            org: Some(org),
            account: Some(account),
            membership_epoch: Some(membership_epoch),
            grant_ref: Some(grant_ref),
            session_assertion_anchor_ms: Some(anchor_ms),
            reenrollment_enrollment_id: current
                .as_ref()
                .and_then(|entry| entry.reenrollment_enrollment_id.clone()),
            resync_required: false,
            device_class: current.as_ref().and_then(|entry| entry.device_class),
            gone_from_account: false,
        };
        if self
            .apply_roster_change_with_freshness(pubkey, entry, Some(freshness_generation))
            .await
        {
            EpochPushDisposition::Applied
        } else {
            EpochPushDisposition::Refused
        }
    }

    /// Persist and publish an org assertion refresh. Deliberately unwired in
    /// production until org grants have an authenticated refresh path.
    pub async fn record_assertion_refresh(&self, pubkey: PublicKey, anchor_ms: u64) -> bool {
        let runtime = self.clone();
        self.run_peer_publication(pubkey, "assertion refresh publication", move || {
            runtime.record_assertion_refresh_blocking(pubkey, anchor_ms)
        })
        .await
        .unwrap_or(false)
    }

    fn record_assertion_refresh_blocking(&self, pubkey: PublicKey, anchor_ms: u64) -> bool {
        let freshness_generation = self.shared.roster.reconnect_generation();
        let Ok(Some(entry)) = self
            .shared
            .store
            .roster_record_assertion_refresh(pubkey, anchor_ms)
        else {
            return false;
        };
        self.shared.roster.publish(pubkey, entry.clone());
        self.shared.roster.mark_fresh(pubkey, freshness_generation);
        if let Some(peer) = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
        {
            peer.admission.publish_roster_entry(entry);
            self.router.confirm_roster_grant(pubkey);
        }
        true
    }

    /// Install the account-wide new-session backstop before a control reconnect
    /// performs any network handshaking.
    pub(crate) fn begin_control_reconnect(&self) -> u64 {
        self.shared.roster.begin_reconnect()
    }

    /// Durably mark every org authority closed for one reconnect generation.
    /// The generation overlay remains closed after success until verified freshness.
    pub async fn mark_org_resync_required(&self, generation: u64) -> Result<(), StoreError> {
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync mark belongs to a superseded reconnect".to_string(),
            ));
        }
        let runtime = self.clone();
        let entries = run_supervised_blocking(&self.shared, "roster batch resync", move || {
            let entries = runtime.shared.store.roster_mark_resync_required()?;
            if runtime.shared.roster.reconnect_generation() != generation {
                return Err(StoreError::Backend(
                    "org resync mark completed for a superseded reconnect".into(),
                ));
            }
            let mut reconciles = Vec::new();
            for (pubkey, entry) in entries {
                if runtime.reconcile_refreshed_roster_entry_blocking(pubkey, entry.clone()) {
                    reconciles.push((pubkey, entry));
                }
            }
            Ok(reconciles)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))??;
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync mark completed for a superseded reconnect".to_string(),
            ));
        }
        for (pubkey, entry) in entries {
            self.reconcile_exposure_for_roster(pubkey, &entry).await;
        }
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "org resync publication belongs to a superseded reconnect".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn confirm_bundle_freshness(&self, generation: u64) -> Result<(), StoreError> {
        let runtime = self.clone();
        let entries =
            run_supervised_blocking(&self.shared, "bundle freshness publication", move || {
                let entries = runtime.shared.store.roster_confirm_bundle_freshness()?;
                if runtime.shared.roster.reconnect_generation() != generation {
                    return Err(StoreError::Backend(
                        "bundle freshness belongs to a superseded reconnect".into(),
                    ));
                }
                let mut reconciles = Vec::new();
                for (pubkey, entry) in entries {
                    if runtime.reconcile_refreshed_roster_entry_blocking(pubkey, entry.clone()) {
                        reconciles.push((pubkey, entry));
                    }
                    runtime.shared.roster.mark_fresh(pubkey, generation);
                }
                Ok(reconciles)
            })
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))??;
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "bundle freshness belongs to a superseded reconnect".to_string(),
            ));
        }
        for (pubkey, entry) in entries {
            self.reconcile_exposure_for_roster(pubkey, &entry).await;
        }
        if self.shared.roster.reconnect_generation() != generation {
            return Err(StoreError::Backend(
                "bundle freshness publication belongs to a superseded reconnect".to_string(),
            ));
        }
        Ok(())
    }

    fn publish_grace_refusal_latch(&self, pubkey: PublicKey, entry: &RosterEntry) {
        self.shared.roster.publish(pubkey, entry.clone());
        self.router.publish_roster_refusal(pubkey);
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&pubkey)
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
        if let Some((admission, control)) = target {
            admission.publish_roster_downgrade(entry.clone());
            control.try_send(PeerControl::RosterChanged(entry.clone()));
        }
    }

    async fn reconcile_tombstone_after_roster(&self, pubkey: PublicKey) {
        let runtime = self.clone();
        let _ = self
            .run_peer_publication(pubkey, "roster tombstone reconciliation", move || {
                reconcile_tombstone_inner(
                    &runtime.shared.store,
                    &runtime.peers,
                    &runtime.router,
                    pubkey,
                )
            })
            .await;
    }

    fn reconcile_grace_cas_outcome_blocking(
        &self,
        pubkey: PublicKey,
        outcome: RosterCasCommit,
    ) -> (bool, Option<(RosterEntry, bool)>) {
        let (applied, entry, reconcile) = match outcome {
            RosterCasCommit::Applied { entry, .. } => {
                let reconcile = self.publish_durable_roster_entry_blocking(pubkey, entry.clone());
                (true, entry, reconcile)
            }
            RosterCasCommit::Superseded {
                current: Some(winner),
            } => {
                let reconcile =
                    self.reconcile_refreshed_roster_entry_blocking(pubkey, winner.clone());
                (false, winner, reconcile)
            }
            RosterCasCommit::Superseded { current: None } => {
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                    "assertion grace could not be stored because its roster row was deleted; refusal remains latched");
                return (false, None);
            }
        };
        (applied, Some((entry, reconcile)))
    }

    fn spawn_grace_cas_retry(
        &self,
        pubkey: PublicKey,
        suspended: RosterEntry,
        expected_predecessor: RosterEntry,
    ) {
        let initial = GraceRetryRequest {
            suspended,
            expected_predecessor,
        };
        if !self.router.enqueue_grace_retry(pubkey, initial.clone()) {
            return;
        }
        #[cfg(test)]
        self.router
            .inner
            .grace_retry_spawns
            .fetch_add(1, Ordering::SeqCst);
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut request = initial;
            loop {
                let mut backoff = TOMBSTONE_RETRY_INITIAL;
                let outcome = loop {
                    tokio::select! {
                        () = sleep(backoff) => {}
                        () = runtime.shared.shutdown.cancelled() => {
                            runtime.router.finish_grace_retry(pubkey);
                            return;
                        }
                    }
                    let publisher = runtime.clone();
                    let pending = request.clone();
                    let result = runtime
                        .run_peer_publication(pubkey, "grace retry publication", move || {
                            let outcome = publisher
                                .shared
                                .store
                                .roster_commit_if_current_with_exposure(
                                    pubkey,
                                    pending.suspended,
                                    Some(&pending.expected_predecessor),
                                )?;
                            Ok::<_, StoreError>(
                                publisher.reconcile_grace_cas_outcome_blocking(pubkey, outcome),
                            )
                        })
                        .await
                        .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
                    match result {
                        Ok(outcome) => break outcome,
                        Err(error) => {
                            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                                %error,
                                "the retry to store an assertion grace failed");
                            backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                        }
                    }
                };
                if let Some((entry, reconcile)) = outcome.1 {
                    if reconcile {
                        runtime.reconcile_exposure_for_roster(pubkey, &entry).await;
                    }
                    runtime.reconcile_tombstone_after_roster(pubkey).await;
                }
                let Some(next) = runtime.router.next_grace_retry(pubkey, &request) else {
                    return;
                };
                request = next;
            }
        });
    }

    pub(super) async fn apply_grace_suspension(
        &self,
        pubkey: PublicKey,
        predecessor: RosterEntry,
    ) -> bool {
        let runtime = self.clone();
        let (applied, entry) = self
            .run_peer_publication(pubkey, "grace suspension publication", move || {
                runtime.apply_grace_suspension_blocking(pubkey, predecessor)
            })
            .await
            .unwrap_or((false, None));
        if let Some((entry, reconcile)) = entry {
            if reconcile {
                self.reconcile_exposure_for_roster(pubkey, &entry).await;
            }
            self.reconcile_tombstone_after_roster(pubkey).await;
        }
        let _ = self.refresh_federated_scopes(None).await;
        applied
    }

    fn apply_grace_suspension_blocking(
        &self,
        pubkey: PublicKey,
        predecessor: RosterEntry,
    ) -> (bool, Option<(RosterEntry, bool)>) {
        let mut suspended = predecessor.clone();
        suspended.provenance = Provenance::OrgGrant(OrgMembership::Suspended);
        let Some(next_version) = predecessor.roster_version.checked_add(1) else {
            self.publish_grace_refusal_latch(pubkey, &suspended);
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                "assertion grace suspension exhausted the roster version; refusal remains latched");
            return (false, None);
        };
        suspended.roster_version = next_version;

        // The expiry downgrade closes every in-memory admission surface before
        // durable I/O. A failed write or lost CAS therefore cannot leave an
        // expired member authorized while the result is reconciled.
        self.publish_grace_refusal_latch(pubkey, &suspended);
        match self.shared.store.roster_commit_if_current_with_exposure(
            pubkey,
            suspended.clone(),
            Some(&predecessor),
        ) {
            Ok(outcome) => self.reconcile_grace_cas_outcome_blocking(pubkey, outcome),
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "assertion grace could not be stored; refusal remains latched");
                self.spawn_grace_cas_retry(pubkey, suspended, predecessor);
                (false, None)
            }
        }
    }

    async fn retry_indeterminate_exposures(&self) -> usize {
        let targets = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|(_, peer)| peer.admission.exposure_indeterminate())
            .map(|(pubkey, peer)| (*pubkey, Arc::clone(&peer.admission)))
            .collect::<Vec<_>>();
        let mut unresolved = 0;
        for (pubkey, admission) in targets {
            if let Err(error) = admission.recover_indeterminate_exposure().await {
                unresolved += 1;
                tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "the durable exposure of a peer remains unreadable; federation exposure stays denied");
            } else if admission.exposure_indeterminate() {
                unresolved += 1;
            }
        }
        unresolved
    }

    pub fn spawn_exposure_recovery(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
            loop {
                if runtime.shared.shutdown.is_cancelled() {
                    return;
                }
                let unresolved = runtime.retry_indeterminate_exposures().await;
                let retry = if unresolved == 0 {
                    backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
                    None
                } else {
                    let delay = crate::backoff::EXPOSURE_RECOVERY.delay(backoff);
                    backoff = (backoff * 2).min(EXPOSURE_RECOVERY_RETRY_CAP);
                    Some(delay)
                };
                tokio::select! {
                    () = runtime.shared.shutdown.cancelled() => return,
                    () = runtime.shared.store.management_signals.exposure_recovery_requested() => {},
                    () = sleep(retry.unwrap_or_default()), if retry.is_some() => {}
                }
            }
        })
    }

    fn publish_durable_roster_entry_blocking(&self, pubkey: PublicKey, entry: RosterEntry) -> bool {
        self.shared.roster.publish(pubkey, entry.clone());
        if pubkey == self.shared.keypair.public() {
            let was_denied = !self.shared.local_membership.allows_new();
            let _ = self.shared.local_membership.publish_entry(entry);
            if !was_denied && !self.shared.local_membership.allows_new() {
                self.publish_local_membership_to_peers(
                    self.shared.local_membership.gate().hard_fenced,
                );
            }
            self.shared.store.management_signals.pairing_changed();
            return false;
        }
        let target = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pubkey)
            .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
        if let Some((admission, _)) = target.as_ref() {
            // Pairing replaces switches in the roster transaction. Refresh the
            // live projection before publishing the new pairing's trust.
            if let Err(error) = self
                .shared
                .sharing
                .register(&self.shared.store, pubkey, admission)
            {
                tracing::error!(target: "runtime", %error,
                    "sharing approvals could not be refreshed");
            }
        }
        if entry.effective_verified() {
            self.router.confirm_roster_grant(pubkey);
            if let Some((admission, control)) = target {
                admission.publish_roster_entry(entry.clone());
                control.try_send(PeerControl::RosterChanged(entry.clone()));
            }
        } else {
            self.router.publish_roster_refusal(pubkey);
            if let Some((admission, control)) = target {
                admission.publish_roster_downgrade(entry.clone());
                control.try_send(PeerControl::RosterChanged(entry.clone()));
            }
        }
        // A ceremony can commit through another SQLite connection. Wake local
        // readers after publishing admission so a newly admitted peer is visible.
        self.shared.store.management_signals.pairing_changed();
        true
    }

    pub(super) fn reconcile_refreshed_roster_entry_blocking(
        &self,
        pubkey: PublicKey,
        entry: RosterEntry,
    ) -> bool {
        if pubkey == self.shared.keypair.public() {
            let current = self.shared.local_membership.snapshot().entry;
            if current.as_ref().is_some_and(|current| {
                current.roster_version > entry.roster_version || current == &entry
            }) {
                return false;
            }
            // The stored row may not yet be installed in LocalMembershipAuthority
            // for this machine, even if the shared peer roster has that version.
            return self.publish_durable_roster_entry_blocking(pubkey, entry);
        }
        let current = self.shared.roster.entry(pubkey);
        if current.as_ref().is_some_and(|current| {
            current.roster_version > entry.roster_version || current == &entry
        }) {
            return false;
        }
        // If the compare-and-swap that expires an assertion's grace period
        // fails, an in-memory Suspended entry can remain. The committed roster
        // row takes precedence even at the same version.
        self.publish_durable_roster_entry_blocking(pubkey, entry)
    }

    async fn withdraw_missing_roster_entry(&self, pubkey: PublicKey, current: RosterEntry) {
        if !self.shared.roster.withdraw_if(pubkey, &current) {
            return;
        }
        if !current.effective_verified() {
            self.shared.store.management_signals.pairing_changed();
            return;
        }

        // Keep a complete copy of the removed roster entry, with its trust or
        // membership status downgraded, because provider invalidation and manager
        // notifications use it after removal from the shared roster.
        let mut withdrawal = current;
        withdrawal.provenance = match withdrawal.provenance {
            Provenance::Local(_) => Provenance::Local(LocalTrust::Revoked),
            Provenance::OrgGrant(_) => Provenance::OrgGrant(OrgMembership::Suspended),
        };
        if pubkey == self.shared.keypair.public() {
            if self
                .shared
                .local_membership
                .latch_downgrade(withdrawal.clone(), false)
                .is_some()
            {
                self.publish_local_membership_to_peers(false);
            }
        } else {
            self.router.publish_roster_refusal(pubkey);
            let target = self
                .peers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&pubkey)
                .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
            if let Some((admission, control)) = target {
                admission.notice_machine(
                    Arc::clone(&self.shared.dispatch) as Arc<dyn crate::subc::LocalManagementCall>,
                    &pubkey.fingerprint(),
                    "unpaired",
                );
                admission.publish_roster_downgrade(withdrawal.clone());
                control.try_send(PeerControl::RosterChanged(withdrawal.clone()));
            }
        }
        self.shared.store.management_signals.pairing_changed();
        self.reconcile_exposure_for_roster(pubkey, &withdrawal)
            .await;
    }

    /// Re-read one CLI-written roster row before deciding a sender's offer.
    /// The read and the publication share one blocking pass.
    pub(crate) async fn refresh_roster_entry_from_store(&self, pubkey: PublicKey) {
        let runtime = self.clone();
        #[cfg(test)]
        Self::roster_refresh_passes(1);
        // Yields the published row when its exposure must be reconciled, and
        // the in-memory row when the durable one has gone and must be withdrawn.
        let refreshed = self
            .run_peer_publication(pubkey, "roster point refresh", move || {
                let loaded = runtime.shared.roster.entry(pubkey);
                Ok::<_, StoreError>(match runtime.shared.store.roster_entry(pubkey)? {
                    Some(entry) => {
                        let reconcile = runtime
                            .reconcile_refreshed_roster_entry_blocking(pubkey, entry.clone());
                        (reconcile.then_some(entry), None)
                    }
                    None => (None, loaded),
                })
            })
            .await
            .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
        match refreshed {
            Ok((changed, missing)) => {
                if let Some(entry) = changed {
                    self.reconcile_exposure_for_roster(pubkey, &entry).await;
                }
                if let Some(current) = missing {
                    self.withdraw_missing_roster_entry(pubkey, current).await;
                }
            }
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                    "roster refresh failed for a peer; retaining current fail-closed authority");
            }
        }
    }

    /// Re-read all CLI-written roster rows for the periodic quiet-WAN fallback.
    ///
    /// The read, the comparison with the installed rows and the publication of
    /// every changed row share one blocking pass, so a quiet poll costs one
    /// hop to the blocking pool however many peers there are. Exposure
    /// reconciliation and withdrawals are async and follow it, for the changed
    /// and the vanished rows only.
    pub async fn refresh_roster_from_store(&self) {
        self.refresh_roster_pass().await;
    }

    pub(super) async fn refresh_roster_pass(&self) -> bool {
        let runtime = self.clone();
        #[cfg(test)]
        Self::roster_refresh_passes(1);
        let refreshed = run_supervised_blocking(&self.shared, "roster batch refresh", move || {
            let loaded = runtime.shared.roster.entries();
            let entries = runtime.shared.store.roster_entries()?;
            let durable_pubkeys = entries
                .iter()
                .map(|(pubkey, _)| *pubkey)
                .collect::<HashSet<_>>();
            let changed = entries
                .into_iter()
                .filter(|(pubkey, entry)| {
                    runtime.reconcile_refreshed_roster_entry_blocking(*pubkey, entry.clone())
                })
                .collect::<Vec<_>>();
            let missing = loaded
                .into_iter()
                .filter(|(pubkey, _)| !durable_pubkeys.contains(pubkey))
                .collect::<Vec<_>>();
            Ok::<_, StoreError>((changed, missing))
        })
        .await
        .unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
        let Ok((changed, missing)) = refreshed else {
            if let Some(repeated_failures) = crate::lock_poison::lock(&self.roster_failure_log)
                .failed(tokio::time::Instant::now())
            {
                tracing::warn!(target: "runtime", repeated_failures, "roster refresh failed; retaining current fail-closed authority");
            }
            return false;
        };
        if let Some(unreported_failures) =
            crate::lock_poison::lock(&self.roster_failure_log).recovered()
        {
            tracing::info!(target: "runtime", unreported_failures, "roster refresh recovered");
        }
        for (pubkey, entry) in changed {
            self.reconcile_exposure_for_roster(pubkey, &entry).await;
        }
        for (pubkey, current) in missing {
            self.withdraw_missing_roster_entry(pubkey, current).await;
        }
        let _ = self.refresh_federated_scopes(None).await;
        // A pairing made by another process releases a restored device.
        self.reload_restore_holds().await;
        true
    }

    /// Release the restored devices a signed snapshot bound to `binding`
    /// lists (see `FedStore::trust_restore_release_listed`).
    async fn release_restored_devices(&self, binding: Option<String>, listed: Vec<PublicKey>) {
        let store = Arc::clone(&self.shared.store);
        match run_blocking("restored device release", move || {
            store.trust_restore_release_listed(binding.as_deref(), &listed)
        })
        .await
        {
            Ok(Ok(released)) if released.is_empty() => {}
            Ok(Ok(_)) => self.reload_restore_holds().await,
            Ok(Err(error)) => {
                tracing::warn!(target: "runtime", %error, "could not release restored devices")
            }
            Err(error) => {
                tracing::warn!(target: "runtime", %error, "restored device release task failed")
            }
        }
    }

    /// Reload the restored-device hold from the store and wake the dialer of
    /// every device it no longer holds. On a read error the hold stays, which
    /// only refuses longer.
    pub(crate) async fn reload_restore_holds(&self) {
        let store = Arc::clone(&self.shared.store);
        let Ok(Ok(held)) = run_blocking("restored device hold", move || {
            store.trust_restore_unconfirmed_keys()
        })
        .await
        else {
            return;
        };
        let released = self.shared.roster.set_restore_unconfirmed(held);
        let controls = {
            let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            released
                .iter()
                .filter_map(|key| peers.get(key).map(|entry| entry.control.clone()))
                .collect::<Vec<_>>()
        };
        for control in controls {
            control.send_terminal(PeerControl::CandidatesRefreshed);
        }
    }

    /// Enforce a rendezvous tombstone and try to store it durably.
    ///
    /// Returns true once the record is settled, so the control session may
    /// acknowledge it: either it is stored, or the store refused it
    /// permanently (a malformed record, or a different tombstone already
    /// stored for the same public key and generation, which is kept). After a
    /// permanent refusal the in-memory refusal stays in force and no retry
    /// runs, because retrying cannot succeed and an unacknowledged record is
    /// redelivered on every reconnect. Returns false after a storage failure
    /// that a retry may fix: the refusal stays in force, a durable retry is
    /// armed, and the record must not be acknowledged. False is also returned,
    /// without a retry, when the key does not parse or the local downgrade
    /// cannot be latched.
    pub async fn apply_tombstone(&self, record: &LocalTombstoneRecord) -> bool {
        self.apply_tombstone_bound(record, None).await
    }

    /// [`Self::apply_tombstone`] for a removal that was verified for the account of `binding`.
    pub(crate) async fn apply_tombstone_bound(
        &self,
        record: &LocalTombstoneRecord,
        binding: Option<String>,
    ) -> bool {
        let Ok(pubkey) = PublicKey::from_hex(&record.x25519_pubkey_hex) else {
            return false;
        };
        if pubkey != self.shared.keypair.public() {
            let settled = apply_tombstone_inner(
                &self.shared.store,
                &self.peers,
                &self.router,
                &self.shared.shutdown,
                record,
                binding,
            )
            .await;
            let _ = self.refresh_federated_scopes(None).await;
            return settled;
        }

        let runtime = self.clone();
        let record = record.clone();
        self.run_registry_publication(None, "local tombstone publication", move |store| {
            runtime.apply_local_tombstone(&store, pubkey, &record, binding)
        })
        .await
        .unwrap_or(false)
    }

    fn apply_local_tombstone(
        &self,
        store: &Arc<FedStore>,
        pubkey: PublicKey,
        record: &LocalTombstoneRecord,
        binding: Option<String>,
    ) -> bool {
        if is_former_removal(store, pubkey, binding.as_deref()) {
            return true;
        }
        let entry = self
            .shared
            .local_membership
            .snapshot()
            .entry
            .unwrap_or_else(|| RosterEntry::local(LocalTrust::Pending, 0));
        if self
            .shared
            .local_membership
            .latch_downgrade(entry, true)
            .is_none()
        {
            return false;
        }
        self.publish_local_membership_to_peers(true);
        match store.rdv_append_tombstone_bound(record, binding.as_deref()) {
            Ok(crate::store::TombstoneAppend::Refused(refusal)) => {
                // Retrying cannot change a permanent refusal, so no retry runs
                // and the caller may acknowledge the record. The hard fence
                // latched above stays in force for this process.
                tracing::error!(target: "runtime", device_id = %pubkey.fingerprint(),
                    generation = record.generation.as_str(), detail = %refusal,
                    "store permanently refused the local rendezvous tombstone; the in-memory refusal stays in force and the record is not retried");
                true
            }
            Ok(crate::store::TombstoneAppend::Stored) => {
                // The loudest event this daemon can experience, and until now the
                // only silent one on this path: the failure arm below logs, while
                // SUCCESS said nothing. A self-tombstone hard-fences local
                // membership monotonically (`hard_fenced |= ...`), is durable, and
                // is replayed on every boot, so the node stops admitting sessions
                // permanently. The account service doesn't send a computer its
                // own removal; a removed computer is signed out instead, and
                // signing in again is all it needs. If the record arrives all
                // the same, no code path clears it, and only a fresh device key
                // helps. No command makes one, so the line doesn't say that. An
                // operator can't guess the removal from silence: peers simply
                // stop connecting, which reads as a network fault from both ends.
                tracing::error!(target: "runtime", device_id = %pubkey.fingerprint(),
                    enrollment_id = %record.enrollment_id,
                    "This computer was removed from its account, so it refuses every other device from now on. Run ck account login to add it again.");
                true
            }
            Err(error) => {
                tracing::error!(target: "runtime", device_id = %pubkey.fingerprint(), %error,
                    "could not persist local rendezvous tombstone; refusal remains active");
                // The shared local authority remains hard-fenced while the
                // existing durable retry worker retries the append. No remote
                // PeerAdmission or remote transport tombstone is published.
                spawn_tombstone_retry(
                    Arc::clone(store),
                    Arc::clone(&self.peers),
                    self.router.clone(),
                    self.shared.shutdown.clone(),
                    pubkey,
                    record.clone(),
                    binding,
                );
                false
            }
        }
    }
}

/// Reconcile the synchronous tombstone latch against durable lineage without
/// holding the authority lock over store I/O. A latch is cleared only after the
/// durable predicate is false and every pending publication is at or below the
/// durable supersession watermark.
fn reconcile_tombstone_inner(
    store: &FedStore,
    peers: &Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: &AcceptRouter,
    pubkey: PublicKey,
) {
    let durable_tombstoned = match store.rdv_is_tombstoned(pubkey) {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                "tombstone reconciliation lookup failed; refusal remains active");
            if let Some((admission, control)) = peers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&pubkey)
                .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()))
            {
                admission.close_tombstone_admission();
                control.send_terminal(PeerControl::Tombstone);
            }
            return;
        }
    };
    if durable_tombstoned {
        return;
    }
    let watermark = match store.rdv_supersession_for(pubkey) {
        Ok(state) => state.map(|state| state.superseded_through_generation),
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                "tombstone reconciliation watermark lookup failed; refusal remains active");
            return;
        }
    };
    let target = peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pubkey)
        .map(|peer| (Arc::clone(&peer.admission), peer.control.clone()));
    let Some((admission, control)) = target else {
        return;
    };
    let roster = match store.roster_entry(pubkey) {
        Ok(roster) => roster,
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                "tombstone reconciliation roster lookup failed; refusal remains active");
            return;
        }
    };
    if let Some(entry) = roster {
        if entry.effective_verified() {
            // An untombstone must never resurrect a durable Verified row. The
            // authoritative re-enrollment path must downgrade it first.
            return;
        }
        if admission.effective_verified() {
            admission.publish_roster_downgrade(entry.clone());
            router.publish_roster_refusal(pubkey);
        }
    } else if admission.effective_verified() {
        // Missing roster authority is fail-closed even if a test-only or stale
        // in-memory projection says Verified.
        return;
    }
    if !router.reconcile_tombstone_and_admission(pubkey, watermark, &admission) {
        return;
    }
    control.try_send(PeerControl::TombstoneCleared);
}

pub(super) async fn apply_tombstone_inner(
    store: &Arc<FedStore>,
    peers: &Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: &AcceptRouter,
    shutdown: &CancellationToken,
    record: &LocalTombstoneRecord,
    binding: Option<String>,
) -> bool {
    let mirror = RegistryMirror::new(Arc::clone(store));
    let peers = Arc::clone(peers);
    let router = router.clone();
    let shutdown = shutdown.clone();
    let record = record.clone();
    let failed_peers = Arc::clone(&peers);
    let failed_shutdown = shutdown.clone();
    let pubkey = PublicKey::from_hex(&record.x25519_pubkey_hex).ok();
    mirror
        .commit_prepared(
            move |store| {
                apply_tombstone_blocking(&store, &peers, &router, &shutdown, &record, binding)
            },
            move || {
                if let Some(pubkey) = pubkey {
                    fence_peer_publication(&failed_peers, &failed_shutdown, pubkey);
                } else {
                    failed_shutdown.cancel();
                }
            },
        )
        .await
        .unwrap_or_else(|error| {
            tracing::error!(target: "runtime", %error, "peer tombstone publication failed");
            false
        })
}

fn fence_peer_publication(
    peers: &StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>,
    shutdown: &CancellationToken,
    pubkey: PublicKey,
) {
    let admission = peers
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&pubkey)
        .map(|entry| Arc::clone(&entry.admission));
    if let Some(admission) = admission {
        admission.fail_publication();
    } else {
        // No peer object exists to hold a persistent refusal. Stop the
        // supervisor before a new runtime relies on outdated in-memory peer state.
        shutdown.cancel();
    }
}

fn apply_tombstone_blocking(
    store: &Arc<FedStore>,
    peers: &Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: &AcceptRouter,
    shutdown: &CancellationToken,
    record: &LocalTombstoneRecord,
    binding: Option<String>,
) -> bool {
    let Ok(pubkey) = PublicKey::from_hex(&record.x25519_pubkey_hex) else {
        tracing::warn!(target: "runtime", detail = %record.x25519_pubkey_hex,
            "rendezvous tombstone with invalid X25519 key ignored");
        return false;
    };
    if is_former_removal(store, pubkey, binding.as_deref()) {
        return true;
    }
    // Refusal is published synchronously before storage I/O. A failed append
    // therefore leaves both accepted and future peer authorities fail-closed.
    let supersession_generation = tombstone_supersession_generation(pubkey, record);
    let target = peers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&pubkey)
        .map(|entry| (Arc::clone(&entry.admission), entry.control.clone()));
    if let Some((admission, _)) = target.as_ref() {
        // Publish refusal directly so startup-buffered calls cannot execute
        // while the terminal control waits for channel capacity. The per-peer
        // lock prevents reconciliation from clearing the refusal until matching
        // pending tombstones are durably accounted for.
        router.publish_tombstone_and_close_admission(
            pubkey,
            supersession_generation,
            &record.enrollment_id,
            admission,
        );
    } else {
        router.publish_tombstone(pubkey, supersession_generation, &record.enrollment_id);
    }

    let settled = match store.rdv_append_tombstone_bound(record, binding.as_deref()) {
        Ok(crate::store::TombstoneAppend::Stored) => {
            router.confirm_tombstone_durable(
                pubkey,
                supersession_generation,
                &record.enrollment_id,
            );
            reconcile_tombstone_inner(store, peers, router, pubkey);
            true
        }
        Ok(crate::store::TombstoneAppend::Refused(refusal)) => {
            // Retrying cannot change a permanent refusal, so no retry is
            // armed and the caller may acknowledge the record. The refusal
            // published above is never confirmed durable, so it stays in
            // force for this process; on a conflict the first stored record
            // also keeps the key refused after restart.
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                generation = record.generation.as_str(), detail = %refusal,
                "store permanently refused a rendezvous tombstone; refusal remains active and the record is not retried");
            true
        }
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                "could not persist a rendezvous tombstone; refusal remains active and durable retry is armed");
            spawn_tombstone_retry(
                Arc::clone(store),
                Arc::clone(peers),
                router.clone(),
                shutdown.clone(),
                pubkey,
                record.clone(),
                binding,
            );
            false
        }
    };

    if let Some((_, control)) = target {
        // Admission is already closed, but the terminal control must eventually
        // reach the manager so the peer receives its reason before the fence.
        control.send_terminal(PeerControl::Tombstone);
    }
    settled
}

/// The record's supersession generation as a number. A value that does not
/// fit a u64 is logged and treated as absent, which enforces the tombstone as
/// a permanent legacy one: the stricter reading, never a weaker one.
fn tombstone_supersession_generation(
    pubkey: PublicKey,
    record: &LocalTombstoneRecord,
) -> Option<u64> {
    let raw = record.supersession_generation.as_ref()?;
    match raw.parse_u64() {
        Ok(generation) => Some(generation),
        Err(error) => {
            tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                generation = raw.as_str(), %error,
                "a rendezvous tombstone carries an unusable supersession generation; enforcing it as a permanent tombstone");
            None
        }
    }
}

pub(super) fn spawn_tombstone_retry(
    store: Arc<FedStore>,
    peers: Arc<StdMutex<HashMap<PublicKey, RendezvousPeerEntry>>>,
    router: AcceptRouter,
    shutdown: CancellationToken,
    pubkey: PublicKey,
    record: LocalTombstoneRecord,
    binding: Option<String>,
) {
    let removal = (record, binding);
    if !router.enqueue_tombstone_retry(pubkey, removal.clone()) {
        return;
    }
    tokio::spawn(async move {
        let mut current = removal;
        let mut backoff = TOMBSTONE_RETRY_INITIAL;
        loop {
            tokio::select! {
                () = sleep(backoff) => {}
                () = shutdown.cancelled() => {
                    router.finish_tombstone_retry(pubkey);
                    return;
                }
            }
            let store = Arc::clone(&store);
            let peers = Arc::clone(&peers);
            let publisher = router.clone();
            let removal = current.clone();
            let failed_peers = Arc::clone(&peers);
            let failed_shutdown = shutdown.clone();
            let result = crate::blocking::run_blocking_guarded("tombstone retry publication", move || {
                let (pending, binding) = &removal;
                match store.rdv_append_tombstone_bound(pending, binding.as_deref())? {
                    crate::store::TombstoneAppend::Stored => {
                        let generation = tombstone_supersession_generation(pubkey, pending);
                        publisher.confirm_tombstone_durable(pubkey, generation, &pending.enrollment_id);
                        reconcile_tombstone_inner(&store, &peers, &publisher, pubkey);
                        if let Some(peer) = peers.lock().unwrap_or_else(|p| p.into_inner()).get(&pubkey) {
                            peer.control.send_terminal(PeerControl::Tombstone);
                        }
                        tracing::info!(target: "runtime", peer_id = %pubkey.fingerprint(),
                            generation = pending.generation.as_str(),
                            "rendezvous tombstone retry persisted the tombstone");
                    }
                    // A record the store refuses permanently (for example
                    // because a different tombstone for the same generation
                    // was stored while this one waited) can never succeed.
                    // Drop it and move on to the next queued record; its
                    // in-memory refusal stays in force.
                    crate::store::TombstoneAppend::Refused(refusal) => {
                        tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(),
                            generation = pending.generation.as_str(), detail = %refusal,
                            "rendezvous tombstone retry stopped because the store permanently refused the tombstone; refusal remains active");
                    }
                }
                Ok::<_, StoreError>(publisher.next_tombstone_retry(pubkey, &removal))
            }, move || fence_peer_publication(&failed_peers, &failed_shutdown, pubkey))
            .await.unwrap_or_else(|error| Err(StoreError::Backend(error.to_string())));
            #[cfg(test)]
            router.mark_retry_pass();
            match result {
                Ok(Some(next)) => {
                    current = next;
                    backoff = TOMBSTONE_RETRY_INITIAL;
                }
                Ok(None) => return,
                Err(error) => {
                    tracing::error!(target: "runtime", peer_id = %pubkey.fingerprint(), %error,
                        retry_ms = backoff.as_millis(),
                        "rendezvous tombstone retry failed; will retry");
                    backoff = (backoff * 2).min(TOMBSTONE_RETRY_CAP);
                }
            }
        }
    });
}

pub fn build_runtimes_with_control(
    shared: Arc<Shared>,
) -> (Vec<PeerRuntime>, AcceptRouter, Arc<RendezvousRuntime>) {
    let router = AcceptRouter::new_with_roster(
        Arc::clone(&shared.store),
        Arc::clone(&shared.roster),
        Some(Arc::clone(&shared.local_membership)),
    );
    let _ = shared.remote_pairing.set(router.remote_pairing());
    let control = Arc::new(RendezvousRuntime::new(Arc::clone(&shared), router.clone()));
    router.inner.grant_publisher.attach(&control);
    let mut runtimes = Vec::new();
    for peer in &shared.profile.peers {
        runtimes
            .push(control.add_peer_runtime(clone_profile_peer(peer), PeerOrigin::StaticProfile));
    }
    (runtimes, router, control)
}

pub(super) fn clone_profile_peer(peer: &Peer) -> Peer {
    Peer {
        name: peer.name.clone(),
        public_key: peer.public_key,
        address: peer.address.clone(),
        expose: peer.expose.clone(),
        share_operations: peer.share_operations.clone(),
        expose_profile: peer.expose_profile.clone(),
        bind_identity: peer.bind_identity.clone(),
        max_body_bytes: peer.max_body_bytes,
        max_in_flight: peer.max_in_flight,
        max_subscriptions: peer.max_subscriptions,
        keepalive_interval_ms: peer.keepalive_interval_ms,
        default_deadline_ms: peer.default_deadline_ms,
        ledger_retention_grace_ms: peer.ledger_retention_grace_ms,
        max_ledger_rows_per_peer: peer.max_ledger_rows_per_peer,
        max_ledger_bytes_per_peer: peer.max_ledger_bytes_per_peer,
        ledger_dispatch_max_ms: peer.ledger_dispatch_max_ms,
        reconnect_grace_ms: peer.reconnect_grace_ms,
    }
}

pub(super) fn synthetic_peer_from_registry(
    shared: &Shared,
    pubkey: PublicKey,
    row: &RegistryRow,
) -> Peer {
    let bind_identity = shared
        .profile
        .peers
        .first()
        .map(|peer| peer.bind_identity.clone())
        .unwrap_or_else(default_synthetic_bind_identity);
    Peer {
        name: if row.name.is_empty() {
            format!("rdv-{}", pubkey.fingerprint())
        } else {
            format!("rdv-{}", row.name)
        },
        public_key: pubkey,
        address: None,
        expose: Vec::<ExposeEntry>::new(),
        share_operations: Vec::new(),
        expose_profile: None,
        bind_identity,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
        keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
        default_deadline_ms: DEFAULT_DEADLINE_MS,
        ledger_retention_grace_ms: DEFAULT_LEDGER_RETENTION_GRACE_MS,
        max_ledger_rows_per_peer: DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
        max_ledger_bytes_per_peer: DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
        ledger_dispatch_max_ms: DEFAULT_DEADLINE_MS.saturating_mul(2).min(7_200_000),
        reconnect_grace_ms: DEFAULT_RECONNECT_GRACE_MS,
    }
}

fn default_synthetic_bind_identity() -> BindIdentityConfig {
    BindIdentityConfig {
        session: "fed-rendezvous-synthetic".to_string(),
    }
}
