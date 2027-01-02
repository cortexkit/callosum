use super::*;

#[cfg(test)]
impl ActivationRecovery {
    pub(super) fn is_synchronous(self) -> bool {
        matches!(
            self,
            ActivationRecovery::SynchronousDormant | ActivationRecovery::SynchronousReconnect
        )
    }
}

pub(super) async fn wait_active_event(
    active: &mut ActivePeerSession,
    accepted_rx: &mut mpsc::Receiver<AcceptedConnection>,
    control_rx: &mut mpsc::Receiver<PeerControl>,
    shutdown: &CancellationToken,
    drain_deadline: Option<tokio::time::Instant>,
    admission: &PeerAdmission,
) -> ActiveEvent {
    tokio::select! {
        _ = admission.wait_for_drain(drain_deadline.unwrap_or_else(tokio::time::Instant::now)), if drain_deadline.is_some() => ActiveEvent::DrainReady,
        notice = active.notices.recv(), if drain_deadline.is_none() && !active.notices.is_closed() => match notice {
            Some(SessionNotice::RekeyDue(at)) => ActiveEvent::RekeyDue(at),
            None => ActiveEvent::NoticesClosed,
        },
        joined = &mut active.task => {
            ActiveEvent::SessionClosed(joined.unwrap_or_else(|e| CloseReason::Transport {
                what: format!("session task failed: {e}"),
            }))
        }
        accepted = accepted_rx.recv(), if !accepted_rx.is_closed() => {
            match accepted {
                Some(accepted) => ActiveEvent::Accepted(accepted),
                None => ActiveEvent::AcceptedClosed,
            }
        }
        command = control_rx.recv(), if !control_rx.is_closed() => {
            match command {
                Some(command) => ActiveEvent::Control(command),
                None => ActiveEvent::ControlClosed,
            }
        }
        () = shutdown.cancelled() => ActiveEvent::Shutdown,
    }
}

impl CarrierKind {
    pub(super) fn health_label(self) -> &'static str {
        match self {
            Self::Tcp => "direct",
            Self::RelayWs => "relay",
        }
    }
}

impl DormantDemandGate {
    fn new(deadline: Option<Instant>, capacity: usize) -> Self {
        Self {
            deadline: StdMutex::new(deadline),
            permits: Arc::new(Semaphore::new(capacity)),
            demand: Notify::new(),
            #[cfg(test)]
            capacity,
        }
    }

    pub(super) async fn notified(&self) {
        self.demand.notified().await;
    }

    #[cfg(test)]
    pub(super) fn parked_len(&self) -> usize {
        self.capacity
            .saturating_sub(self.permits.available_permits())
    }
}

impl From<SessionSendError> for PeerLinkSendError {
    fn from(error: SessionSendError) -> Self {
        match error {
            SessionSendError::Closed => Self::Closed,
            SessionSendError::WireLength(fed_core::frame::FrameEncodeError::BodyTooLarge {
                actual,
                limit,
            }) => Self::BodyTooLarge {
                actual,
                limit: u64::from(limit),
            },
            SessionSendError::WireLength(fed_core::frame::FrameEncodeError::HeaderTooLarge {
                actual,
                limit,
            }) => Self::HeaderTooLarge { actual, limit },
            SessionSendError::BodyTooLarge { actual, limit } => {
                Self::BodyTooLarge { actual, limit }
            }
            SessionSendError::HeaderTooLarge { actual, limit } => {
                Self::HeaderTooLarge { actual, limit }
            }
        }
    }
}

impl PeerLinkHandle {
    pub(super) fn new() -> Self {
        Self {
            limits: Arc::default(),
            watches: Arc::default(),
            state: Arc::new(StdMutex::new(PeerLinkState::Down)),
            changed: Arc::new(Notify::new()),
            #[cfg(test)]
            after_snapshot: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            install_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub(super) fn limits(&self) -> Option<crate::settings::LinkLimits> {
        *crate::lock_poison::lock(&self.limits)
    }

    pub(super) fn set_limits(&self, limits: Option<crate::settings::LinkLimits>) {
        *crate::lock_poison::lock(&self.limits) = limits;
    }

    #[cfg(test)]
    pub(super) fn with_session(handle: SessionHandle) -> Self {
        let link = Self::new();
        link.install(handle);
        link
    }

    #[cfg(test)]
    pub(super) fn set_after_snapshot_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_after_snapshot_hook(&self) {
        let hook = self
            .after_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(super) fn install_count(&self) -> usize {
        self.install_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn install(&self, handle: SessionHandle) {
        self.install_with_generation(handle, 0);
    }

    pub(super) fn install_with_generation(&self, handle: SessionHandle, generation: u64) {
        #[cfg(test)]
        self.install_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *crate::lock_poison::lock(&self.state) = PeerLinkState::Active { handle, generation };
        self.changed.notify_waiters();
    }

    pub(super) fn clear(&self) {
        *crate::lock_poison::lock(&self.state) = PeerLinkState::Down;
        self.changed.notify_waiters();
    }

    pub(super) fn enter_dormant(
        &self,
        deadline: Instant,
        queue_capacity: usize,
    ) -> Arc<DormantDemandGate> {
        let mut state = crate::lock_poison::lock(&self.state);
        let gate = match &*state {
            PeerLinkState::Draining { gate, .. } => {
                *crate::lock_poison::lock(&gate.deadline) = Some(deadline);
                Arc::clone(gate)
            }
            _ => Arc::new(DormantDemandGate::new(
                Some(deadline),
                queue_capacity.max(1),
            )),
        };
        *state = PeerLinkState::Dormant(Arc::clone(&gate));
        drop(state);
        self.changed.notify_waiters();
        gate
    }

    pub(super) fn enter_draining(&self, capacity: usize) {
        let mut state = crate::lock_poison::lock(&self.state);
        if let PeerLinkState::Active { handle, generation } = &*state {
            *state = PeerLinkState::Draining {
                handle: handle.clone(),
                generation: *generation,
                gate: Arc::new(DormantDemandGate::new(None, capacity)),
            };
            self.changed.notify_waiters();
        }
    }

    pub(super) fn is_draining(&self) -> bool {
        matches!(
            &*crate::lock_poison::lock(&self.state),
            PeerLinkState::Draining { .. }
        )
    }

    /// Return the current session generation while it is active or draining.
    /// Rotation keeps the same generation so outstanding work can be matched
    /// to the session that carried it.
    fn draining_generation(&self) -> Option<u64> {
        match &*crate::lock_poison::lock(&self.state) {
            PeerLinkState::Draining { generation, .. }
            | PeerLinkState::Active { generation, .. } => Some(*generation),
            _ => None,
        }
    }

    pub(super) fn current(&self) -> Option<SessionHandle> {
        match &*crate::lock_poison::lock(&self.state) {
            PeerLinkState::Active { handle, .. } | PeerLinkState::Draining { handle, .. } => {
                Some(handle.clone())
            }
            PeerLinkState::Down | PeerLinkState::Dormant(_) => None,
        }
    }

    pub(super) fn notify_demand(&self) {
        if let PeerLinkState::Dormant(gate) = &*crate::lock_poison::lock(&self.state) {
            gate.demand.notify_one();
        }
    }

    pub(super) async fn send(&self, frame: OutboundFrame) -> Result<(), SessionClosed> {
        self.send_with_deadline(frame, Duration::ZERO)
            .await
            .map_err(|_| SessionClosed)
    }

    pub(super) async fn send_with_deadline(
        &self,
        frame: OutboundFrame,
        wait_budget: Duration,
    ) -> Result<(), PeerLinkSendError> {
        self.send_frame(frame, None, wait_budget, None, LinkFrameKind::Other)
            .await
    }

    /// Let a non-mutating call wait for a successor through rotation.
    /// Replace its legacy header with `origin_header` only if the session
    /// that takes the call negotiated `call-origin-v1`.
    pub(super) async fn send_stamped(
        &self,
        frame: OutboundFrame,
        origin_header: Option<Vec<u8>>,
        wait_budget: Duration,
        written_on: Option<&std::sync::OnceLock<u64>>,
    ) -> Result<(), PeerLinkSendError> {
        // Only origin calls use the enqueue stamp. Control frames may still use
        // a draining session, while calls must wait for its replacement.
        self.send_frame(
            frame,
            origin_header,
            wait_budget,
            written_on,
            LinkFrameKind::Call,
        )
        .await
    }

    async fn send_frame(
        &self,
        frame: OutboundFrame,
        mut alternate_header: Option<Vec<u8>>,
        wait_budget: Duration,
        written_on: Option<&std::sync::OnceLock<u64>>,
        kind: LinkFrameKind,
    ) -> Result<(), PeerLinkSendError> {
        let origin_call = kind == LinkFrameKind::Call;
        let wait_deadline = Instant::now() + wait_budget;
        let mut parked_permit = None;
        // The frame stays here until a session's queue has a slot for it. A
        // A wait abandoned during rotation drops only the slot reservation.
        // The body never moves until enqueue, but the header can change if the
        // successor negotiates different origin support.
        let mut unsent = Some(frame);
        let mut header_has_origin = false;
        loop {
            // Register before observing state: notify_waiters does not retain a
            // permit for a waiter created after the state transition.
            let changed = Arc::clone(&self.changed);
            let notified = changed.notified();
            let snapshot = {
                let state = crate::lock_poison::lock(&self.state);
                match &*state {
                    PeerLinkState::Down => PeerLinkSnapshot::Down,
                    PeerLinkState::Active { handle, generation }
                    | PeerLinkState::Draining {
                        handle, generation, ..
                    } if !origin_call => {
                        if handle.is_closed() {
                            PeerLinkSnapshot::ClosedHandle
                        } else {
                            PeerLinkSnapshot::Active(handle.clone(), *generation)
                        }
                    }
                    PeerLinkState::Active { handle, generation } => {
                        if handle.is_closed() {
                            PeerLinkSnapshot::ClosedHandle
                        } else {
                            PeerLinkSnapshot::Active(handle.clone(), *generation)
                        }
                    }
                    PeerLinkState::Draining { gate, .. } | PeerLinkState::Dormant(gate) => {
                        PeerLinkSnapshot::Dormant(Arc::clone(gate))
                    }
                }
            };
            #[cfg(test)]
            self.run_after_snapshot_hook();

            match snapshot {
                PeerLinkSnapshot::Active(handle, generation) => {
                    let frame = unsent.as_mut().expect("frame remains until enqueue");
                    if let Some(alternate) = alternate_header.as_mut() {
                        let use_origin = handle.peer_supports_call_origin();
                        if use_origin != header_has_origin {
                            std::mem::swap(&mut frame.header_json, alternate);
                            header_has_origin = use_origin;
                        }
                    }
                    // Size refusals come before any wait for a queue slot.
                    handle.check_frame(frame).map_err(PeerLinkSendError::from)?;
                    let reserve = handle.reserve_send();
                    tokio::pin!(reserve);
                    // The written_on stamp records the session generation whose
                    // command queue accepted this call, not a completed socket write.
                    // Poll for a queue slot, queue the frame and set that stamp
                    // while holding PeerLinkHandle::state, the mutex also used to
                    // enter Draining. Draining retires the current session for
                    // rotation; new origin calls wait for its successor rather than
                    // enter the old queue. A pending reservation waits for a
                    // command-queue slot and releases the mutex. Dropping it on a
                    // link-state wake leaves the call unqueued, so this pass wrote
                    // nothing. If the link is draining, the loop parks the call
                    // until a successor is ready or the call's wait budget expires.
                    let enqueue = std::future::poll_fn(|cx| {
                        let state = crate::lock_poison::lock(&self.state);
                        let current = match &*state {
                            PeerLinkState::Active {
                                generation: active, ..
                            } => *active == generation,
                            PeerLinkState::Draining {
                                generation: active, ..
                            } => !origin_call && *active == generation,
                            _ => false,
                        };
                        if !current {
                            return std::task::Poll::Ready(None);
                        }
                        match std::future::Future::poll(reserve.as_mut(), cx) {
                            std::task::Poll::Ready(Ok(slot)) => {
                                let frame =
                                    unsent.take().expect("the frame is held until it is queued");
                                let result = slot.send(frame);
                                if result.is_ok() {
                                    if let Some(stamp) = written_on {
                                        let _ = stamp.set(generation);
                                    }
                                }
                                std::task::Poll::Ready(Some(result))
                            }
                            std::task::Poll::Ready(Err(SessionClosed)) => {
                                std::task::Poll::Ready(Some(Err(SessionSendError::Closed)))
                            }
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    });
                    // An origin call carries a deadline its caller is waiting
                    // on, so a session that is up but back-pressured must not
                    // hold it past that deadline; it answers Busy, as the
                    // parked arms below do. Other frames (cancels, catalogs,
                    // control) are sent with a zero budget that means "do not
                    // park on a missing session", not "give up on a full
                    // queue": dropping them there would lose a cancel, so they
                    // still wait for a slot. `biased` polls the enqueue first so
                    // a reservation that is ready wins over an expired deadline.
                    tokio::select! {
                        biased;
                        result = enqueue => {
                            if let Some(result) = result { return result.map_err(PeerLinkSendError::from); }
                        }
                        () = notified => {},
                        () = sleep(wait_deadline.saturating_duration_since(Instant::now())), if origin_call => {
                            return Err(PeerLinkSendError::Busy);
                        }
                    }
                }
                PeerLinkSnapshot::ClosedHandle => {
                    if Instant::now() >= wait_deadline {
                        return Err(PeerLinkSendError::Busy);
                    }
                    tokio::select! { () = notified => {}, () = sleep(wait_deadline.saturating_duration_since(Instant::now())) => return Err(PeerLinkSendError::Busy) }
                }
                PeerLinkSnapshot::Down => return Err(PeerLinkSendError::Closed),
                PeerLinkSnapshot::Dormant(gate) => {
                    if parked_permit.is_none() {
                        parked_permit = Some(
                            Arc::clone(&gate.permits)
                                .try_acquire_owned()
                                .map_err(|_| PeerLinkSendError::Busy)?,
                        );
                    }
                    gate.demand.notify_one();
                    let gate_deadline = *crate::lock_poison::lock(&gate.deadline);
                    let effective_deadline = gate_deadline.map_or(wait_deadline, |deadline| {
                        std::cmp::min(wait_deadline, deadline)
                    });
                    let now = Instant::now();
                    if now >= effective_deadline {
                        return if gate_deadline.is_some_and(|deadline| deadline <= wait_deadline) {
                            Err(PeerLinkSendError::Closed)
                        } else {
                            Err(PeerLinkSendError::Busy)
                        };
                    }
                    tokio::select! {
                        () = notified => {},
                        () = sleep(effective_deadline.saturating_duration_since(now)) => {
                            return if gate_deadline.is_some_and(|deadline| deadline <= wait_deadline) {
                                Err(PeerLinkSendError::Closed)
                            } else {
                                Err(PeerLinkSendError::Busy)
                            };
                        }
                    }
                }
            }
        }
    }
}

impl PeerLink {
    pub(super) fn new(runtime: &PeerRuntime) -> Arc<Self> {
        Arc::new_cyclic(|link| Self::with_termination_observer(runtime, link.clone()))
    }

    fn with_termination_observer(runtime: &PeerRuntime, owner: std::sync::Weak<Self>) -> Self {
        let peer_fp = runtime.peer.public_key.fingerprint();
        let session = PeerLinkHandle::new();
        let admission = Arc::clone(&runtime.admission);
        let execution_budget = ExecutionBudget::new(runtime.peer.max_in_flight as usize);
        let effect_registry = EffectRegistry::new();
        let outbound = Arc::new(Mutex::new(HashMap::new()));
        let live_recovery = LiveRecovery::new();
        let providers = ProviderSet::new(
            Arc::clone(&runtime.shared),
            runtime.peer.public_key.fingerprint(),
            session.clone(),
            Arc::clone(&admission),
            Arc::clone(&outbound),
            Arc::clone(&runtime.mutating_lane),
            live_recovery.clone(),
            runtime.peer.as_ref(),
            owner,
        );
        Self {
            shared: Arc::clone(&runtime.shared),
            catalog_observation: Arc::new(Mutex::new(None)),
            peer_fp,
            session,
            admission,
            execution_budget,
            share_slot: Arc::new(share_serving::ShareSlot::default()),
            effect_registry,
            outbound,
            pending_status: Arc::clone(&live_recovery.pending_status),
            providers: StdMutex::new(Some(providers)),
            catalog_processing: Arc::new(Mutex::new(())),
            catalog_parse_permits: Arc::clone(&runtime.shared.catalog_parse_permits),
            provider_reconcile_retry: StdMutex::new(ProviderReconcileRetryState::default()),
            provider_reconcile_wake: Notify::new(),
            #[cfg(test)]
            provider_retry_dependency: StdMutex::new(None),
            #[cfg(test)]
            provider_retry_task: StdMutex::new(None),
            #[cfg(test)]
            before_provider_reconcile: StdMutex::new(None),
            #[cfg(test)]
            after_provider_commit_revalidated: StdMutex::new(None),
            #[cfg(test)]
            provider_reconcile_retry_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            provider_reconcile_retry_sleeps: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            provider_reconcile_completed_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            provider_reconcile_revalidations: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            provider_reconcile_commit_attempts: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            provider_reconcile_commit_refusals: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fail_next_activation: AtomicBool::new(false),
            recovery_lock: Arc::clone(&live_recovery.recovery_lock),
            recovery_poison: Arc::clone(&live_recovery.recovery_poison),
        }
    }

    pub(super) fn recovery_owner(&self) -> RecoveryOwner {
        RecoveryOwner {
            peer_fp: self.peer_fp.clone(),
            admission: Arc::clone(&self.admission),
            outbound: Arc::clone(&self.outbound),
            kept_open: Arc::default(),
        }
    }

    /// The link's live-recovery context, as its providers' handlers hold it.
    #[cfg(test)]
    pub(super) fn live_recovery(&self) -> LiveRecovery {
        LiveRecovery {
            pending_status: Arc::clone(&self.pending_status),
            recovery_lock: Arc::clone(&self.recovery_lock),
            recovery_poison: Arc::clone(&self.recovery_poison),
        }
    }

    pub(super) async fn activate_session(&self, generation: u64, max_in_flight: usize) -> bool {
        #[cfg(test)]
        if self.fail_next_activation.swap(false, Ordering::SeqCst) {
            return false;
        }
        let installed = self.admission.final_install(
            generation,
            &self.session,
            &self.execution_budget,
            max_in_flight,
        );
        if installed {
            let mut state = self.admission.lock_state();
            let was_away = state.away_since_ms.is_some();
            state.away_since_ms = None;
            for provider in state.providers.values_mut() {
                if provider.lifecycle == ProviderLifecycle::Away {
                    provider.lifecycle = ProviderLifecycle::Active;
                }
            }
            drop(state);
            if was_away {
                self.machine_notice("back");
                self.shared.health.remote_providers_changed();
            }
        }
        installed
    }

    pub(super) fn enter_dormant(
        &self,
        deadline: Instant,
        queue_capacity: usize,
    ) -> Arc<DormantDemandGate> {
        self.admission.close("peer entered dormant state");
        self.session.enter_dormant(deadline, queue_capacity)
    }

    #[cfg(test)]
    pub(super) fn with_provider_set(&self, apply: impl FnOnce(&ProviderSet)) {
        let providers = self.providers.lock().expect("provider set lock poisoned");
        apply(
            providers
                .as_ref()
                .expect("provider set missing before test configuration"),
        );
    }

    #[cfg(test)]
    pub(super) fn set_provider_attachment_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        self.with_provider_set(|providers| {
            *providers
                .after_provider_attached
                .lock()
                .expect("provider attachment hook lock poisoned") =
                Some(TestStageWait { entered, release });
        });
    }

    #[cfg(test)]
    pub(super) fn set_provider_drain_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        self.with_provider_set(|providers| {
            *providers
                .after_provider_drain_started
                .lock()
                .expect("provider drain hook lock poisoned") =
                Some(TestStageWait { entered, release });
        });
    }

    #[cfg(test)]
    pub(super) fn enable_fake_provider_spawn(&self) {
        self.with_provider_set(|providers| {
            providers
                .fake_provider_spawn
                .store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[cfg(test)]
    pub(super) fn disable_fake_provider_spawn(&self) {
        self.with_provider_set(|providers| {
            providers
                .fake_provider_spawn
                .store(false, std::sync::atomic::Ordering::Relaxed);
        });
    }

    #[cfg(test)]
    pub(super) fn provider_registration_attempts(&self) -> usize {
        let mut attempts = 0;
        self.with_provider_set(|providers| {
            attempts = providers
                .registration_attempts
                .load(std::sync::atomic::Ordering::Relaxed);
        });
        attempts
    }

    #[cfg(test)]
    pub(super) fn provider_retry_attempts(&self) -> usize {
        self.provider_reconcile_retry_attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn provider_retry_sleeps(&self) -> usize {
        self.provider_reconcile_retry_sleeps
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn has_pending_provider_retry(&self) -> bool {
        crate::lock_poison::lock(&self.provider_reconcile_retry)
            .pending
            .as_ref()
            .is_some_and(|pending| pending.retry_at.is_some())
    }

    #[cfg(test)]
    pub(super) fn set_provider_reconcile_wait(
        &self,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self
            .before_provider_reconcile
            .lock()
            .expect("provider reconcile hook lock poisoned") =
            Some(TestStageWait { entered, release });
    }

    #[cfg(test)]
    pub(super) fn set_provider_commit_pause(
        &self,
        entered: oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .after_provider_commit_revalidated
            .lock()
            .expect("provider commit hook lock poisoned") =
            Some(TestCompactionPause { entered, release });
    }

    #[cfg(test)]
    async fn wait_before_provider_reconcile(&self) {
        let wait = self
            .before_provider_reconcile
            .lock()
            .expect("provider reconcile hook lock poisoned")
            .take();
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
    }

    #[cfg(test)]
    fn wait_after_provider_commit_revalidated(&self) {
        let pause = self
            .after_provider_commit_revalidated
            .lock()
            .expect("provider commit hook lock poisoned")
            .take();
        if let Some(pause) = pause {
            let _ = pause.entered.send(());
            let _ = pause.release.recv();
        }
    }

    #[cfg(test)]
    pub(super) fn provider_reconcile_completed_attempts(&self) -> usize {
        self.provider_reconcile_completed_attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn provider_revalidation_count(&self) -> usize {
        self.provider_reconcile_revalidations
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn provider_commit_attempts(&self) -> usize {
        self.provider_reconcile_commit_attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn provider_commit_refusals(&self) -> usize {
        self.provider_reconcile_commit_refusals
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn last_applied_generation(&self) -> Option<u64> {
        let mut generation = None;
        self.with_provider_set(|providers| generation = providers.last_applied_generation);
        generation
    }

    #[cfg(test)]
    pub(super) fn provider_snapshot(&self) -> Vec<(String, u64)> {
        let mut snapshot = Vec::new();
        self.with_provider_set(|providers| {
            snapshot.extend(
                providers
                    .providers
                    .iter()
                    .map(|(id, entry)| (id.clone(), entry.authority_generation)),
            );
        });
        snapshot.sort_unstable();
        snapshot
    }

    #[cfg(test)]
    pub(super) fn provider_reconcile_generations(&self) -> Vec<u64> {
        let mut generations = Vec::new();
        self.with_provider_set(|providers| {
            generations = providers
                .reconcile_generations
                .lock()
                .expect("provider reconcile generation lock poisoned")
                .clone();
        });
        generations
    }

    // Test waits below are bounded by wall time, not a yield count: the
    // reconcile worker's store work runs on the blocking pool, which a fixed
    // number of yields does not cover on a loaded machine. 30 s is only a
    // hang guard.
    #[cfg(test)]
    pub(super) async fn wait_for_provider_reconcile_quiescence(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            let quiescent = {
                let state = self
                    .provider_reconcile_retry
                    .lock()
                    .expect("provider reconcile retry lock poisoned");
                state.pending.is_none() && !state.worker_active
            };
            if quiescent {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("provider reconcile worker did not become quiescent");
    }

    #[cfg(test)]
    pub(super) async fn wait_for_provider_reconcile_attempts(&self, expected: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if self.provider_reconcile_completed_attempts() >= expected {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("provider reconcile worker did not complete {expected} attempts");
    }

    pub(super) async fn translate_catalog(
        &self,
        body: &[u8],
        source: CatalogSource,
    ) -> Result<Vec<RemoteModule>, CatalogRejection> {
        // The caller holds the body credit until this returns. Parse
        // concurrency is a separate bound on transient DOMs, and provider
        // drains stay outside the session loop.
        let parse_permit = Arc::clone(&self.catalog_parse_permits)
            .acquire_owned()
            .await
            .map_err(|_| CatalogRejection::Unusable("catalog parse limiter closed".into()))?;
        // A catalog body can be 1 MiB, and parsing it inline would stall every
        // other task on this async worker. The parse permit moves into the
        // blocking task, so a parse whose caller was dropped keeps counting
        // against the parse bound until it finishes.
        let body = body.to_vec();
        run_blocking("catalog translation", move || {
            let _parse_permit = parse_permit;
            match source {
                CatalogSource::Session(negotiation) => {
                    translate_and_validate_catalog(&body, negotiation)
                }
                CatalogSource::Stored => translate_and_validate_stored_catalog(&body),
            }
        })
        .await
        .map_err(|error| {
            CatalogRejection::Unusable(format!("catalog translation task failed: {error}"))
        })?
    }

    #[cfg(test)]
    pub(super) async fn process_catalog(
        self: &Arc<Self>,
        session_generation: u64,
        generation: u64,
        body: &[u8],
    ) -> Result<(), String> {
        self.accept_catalog(session_generation, generation, body)
            .await
    }

    /// Take a snapshot that the peer sent. The session ends on an error, as on
    /// any break of the protocol, so a list that only couldn't be stored here
    /// isn't one.
    pub(super) async fn process_catalog_with_credit(
        self: &Arc<Self>,
        session_generation: u64,
        generation: u64,
        body: &[u8],
        credit: CatalogCredit,
    ) -> Result<(), String> {
        if !credit.is_held() {
            return Err("catalog body credit missing before translation".to_string());
        }
        let result = self
            .accept_catalog(session_generation, generation, body)
            .await;
        drop(credit);
        result
    }

    async fn accept_catalog(
        self: &Arc<Self>,
        session_generation: u64,
        generation: u64,
        body: &[u8],
    ) -> Result<(), String> {
        let mut latest = Arc::clone(&self.catalog_observation).lock_owned().await;
        let version = self.admission.roster_version();
        let subscriptions = self
            .session
            .origin_session(session_generation)
            .is_some_and(|session| session.supported());
        let translated = self
            .translate_catalog(
                body,
                CatalogSource::Session(CatalogNegotiation { subscriptions }),
            )
            .await;
        let modules = match translated {
            Ok(modules) => modules,
            Err(error) => {
                if matches!(error, CatalogRejection::ClassA(_))
                    && self.admission.reject_computer_catalog(session_generation)
                {
                    *latest = None;
                    self.clear_pending_provider_reconcile();
                    let link = Arc::clone(self);
                    tokio::spawn(async move {
                        // Keep later accepted snapshots behind the deletion, but
                        // never make the rejected session's BYE wait for a drain.
                        let _observation = latest;
                        link.forget_catalog().await;
                        link.teardown_providers().await;
                    });
                }
                return Err(error.to_string());
            }
        };
        if self.admission.catalog_session_current(session_generation) {
            let peer_incarnation = self
                .admission
                .lock_state()
                .session
                .as_ref()
                .filter(|session| session.generation == session_generation)
                .map(|session| session.facts.peer_incarnation.clone());
            // Generations are ordered per peer incarnation, not per session: a
            // warm reconnect from the same incarnation that sends an older
            // generation is stale and must not replace the stored snapshot. A
            // different incarnation starts a new baseline.
            if latest.as_ref().is_some_and(|accepted| {
                accepted.generation >= generation
                    && (accepted.session_generation == session_generation
                        || (peer_incarnation.is_some()
                            && accepted.peer_incarnation == peer_incarnation))
            }) {
                return Ok(());
            }
            let accepted = AcceptedPeerCatalog {
                session_generation,
                peer_incarnation,
                generation,
                body: Arc::from(body),
            };
            if self.admission.is_computer() {
                if let Err(error) = self.persist_catalog(&accepted, version).await {
                    // The peer sends its list again only when it changes. So the
                    // list is used now, and only the stored copy for the time
                    // when that computer is away stays the old one.
                    tracing::error!(target: "runtime", peer_id = %self.peer_fp, %error,
                        "could not store the modules of a computer; using them without a stored copy");
                }
            }
            // Classification can arrive after the catalog. Retain one accepted
            // body so that promotion to computer can persist it without a replay.
            *latest = Some(accepted);
        }
        self.enqueue_provider_reconcile(session_generation, generation, modules);
        Ok(())
    }

    async fn persist_catalog(
        &self,
        accepted: &AcceptedPeerCatalog,
        mut version: u64,
    ) -> Result<(), String> {
        let Some((peer, store)) = self.admission.exposure_context.as_ref() else {
            return Ok(());
        };
        let peer = *peer;
        let store = Arc::clone(store);
        let body = Arc::clone(&accepted.body);
        run_blocking("persist peer catalog", move || {
            for _ in 0..3 {
                if store.save_peer_catalog(peer, version, &body, unix_now_ms())? {
                    return Ok(());
                }
                // A rename or pairing update can supersede the sampled version.
                // Keep the store's verification, class and tombstone checks on
                // every attempt; a demoted peer no longer needs a saved catalog.
                let Some(entry) = store.roster_entry(peer)? else {
                    return Ok(());
                };
                if !entry.effective_verified() || entry.device_class != Some(DeviceClass::Computer)
                {
                    return Ok(());
                }
                version = entry.roster_version;
            }
            Err(StoreError::Backend(
                "peer roster kept changing while persisting catalog".into(),
            ))
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    pub(super) fn enqueue_provider_reconcile(
        self: &Arc<Self>,
        session_generation: u64,
        generation: u64,
        modules: Vec<RemoteModule>,
    ) {
        let start_worker = {
            let mut state = self
                .provider_reconcile_retry
                .lock()
                .expect("provider reconcile retry lock poisoned");
            // Wire generations are ordered only within one session epoch. Retain the
            // newest queued generation for that epoch, but always let a replacement
            // session displace stale work even if its resent generation is lower.
            if state.pending.as_ref().is_some_and(|pending| {
                pending.session_generation == session_generation && pending.generation > generation
            }) {
                return;
            }
            state.next_token = state.next_token.wrapping_add(1);
            let token = state.next_token;
            state.pending = Some(PendingProviderReconcile {
                token,
                session_generation,
                generation,
                modules: modules.into_iter().map(Arc::new).collect(),
                attempts: 0,
                retry_at: None,
                replacements: Vec::new(),
                #[cfg(test)]
                retry_sleep_counted: false,
            });
            if state.worker_active {
                None
            } else {
                state.worker_active = true;
                let owner = Arc::new(());
                state.worker_owner = Some(Arc::clone(&owner));
                Some(owner)
            }
        };
        self.provider_reconcile_wake.notify_one();
        if let Some(token) = start_worker {
            let owner = ProviderRetryOwner {
                link: Arc::clone(self),
                token,
            };
            let task = tokio::spawn(Arc::clone(self).run_provider_reconcile_worker(owner));
            #[cfg(test)]
            {
                *self.provider_retry_task.lock().unwrap() = Some(task);
            }
            #[cfg(not(test))]
            {
                drop(task);
            }
        }
    }

    fn clear_pending_provider_reconcile(&self) {
        crate::lock_poison::lock(&self.provider_reconcile_retry).pending = None;
        self.provider_reconcile_wake.notify_one();
    }

    /// Forget the queued list unless a newer one has taken its place.
    fn drop_pending_provider_reconcile(&self, token: u64) {
        let mut state = crate::lock_poison::lock(&self.provider_reconcile_retry);
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.token == token)
        {
            state.pending = None;
        }
    }

    async fn run_provider_reconcile_worker(self: Arc<Self>, _owner: ProviderRetryOwner) {
        loop {
            let (token, session_generation, retry_at, replacements) = {
                let mut state = self
                    .provider_reconcile_retry
                    .lock()
                    .expect("provider reconcile retry lock poisoned");
                let Some(pending) = state.pending.as_mut() else {
                    state.worker_active = false;
                    return;
                };
                #[cfg(test)]
                if !pending.retry_sleep_counted
                    && pending
                        .retry_at
                        .is_some_and(|retry_at| retry_at > tokio::time::Instant::now())
                {
                    pending.retry_sleep_counted = true;
                    self.provider_reconcile_retry_sleeps
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                (
                    pending.token,
                    pending.session_generation,
                    pending.retry_at,
                    pending.replacements.clone(),
                )
            };

            // A list waits for the end of a pause after a failed registration,
            // or for a registration that it replaces to have no running call.
            // Nothing is held meanwhile, so a newer list takes its place at once.
            let until = replacements
                .iter()
                .map(|(_, by)| *by)
                .chain(retry_at)
                .min()
                .filter(|until| *until > tokio::time::Instant::now());
            let replaced: Vec<u64> = replacements
                .iter()
                .map(|(generation, _)| *generation)
                .collect();
            if let Some(until) = until.filter(|_| !self.admission.any_provider_idle(&replaced)) {
                tokio::select! {
                    () = tokio::time::sleep_until(until) => {}
                    () = self.provider_reconcile_wake.notified() => {}
                    () = self.admission.wait_any_provider_idle(&replaced) => {}
                    () = self.admission.wait_catalog_session_over(session_generation) => {
                        // The next session sends its own list.
                        self.drop_pending_provider_reconcile(token);
                    }
                }
                continue;
            }

            #[cfg(test)]
            self.wait_before_provider_reconcile().await;

            #[cfg(test)]
            {
                let hook = self.provider_retry_dependency.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
            }

            let _peer_reconcile = self.catalog_processing.lock().await;
            let pending = {
                let mut state = self
                    .provider_reconcile_retry
                    .lock()
                    .expect("provider reconcile retry lock poisoned");
                let Some(pending) = state.pending.as_mut() else {
                    continue;
                };
                if pending.token != token {
                    continue;
                }
                if pending.retry_at.take().is_some() {
                    pending.attempts += 1;
                    #[cfg(test)]
                    self.provider_reconcile_retry_attempts
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                pending.clone()
            };

            let result = self
                .reconcile_providers_serialized(
                    pending.session_generation,
                    pending.generation,
                    &pending.modules,
                )
                .await;
            #[cfg(test)]
            self.provider_reconcile_completed_attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let replacements = crate::lock_poison::lock(&self.providers)
                .as_ref()
                .map(ProviderSet::waiting_replacements)
                .unwrap_or_default();

            let mut state = self
                .provider_reconcile_retry
                .lock()
                .expect("provider reconcile retry lock poisoned");
            let Some(current) = state.pending.as_mut() else {
                continue;
            };
            if current.token != token {
                continue;
            }
            current.replacements = replacements;
            if result.retry_registration() {
                if current.attempts == PROVIDER_RECONCILE_QUIET_RETRIES {
                    tracing::error!(target: "runtime", peer_id = %self.peer_fp,
                        attempt_count = current.attempts,
                        "modules of a computer still can't be registered; trying again with longer pauses");
                }
                current.retry_at = Some(
                    tokio::time::Instant::now() + provider_reconcile_retry_delay(current.attempts),
                );
                #[cfg(test)]
                {
                    current.retry_sleep_counted = false;
                }
            } else if result == ProviderReconcileResult::ReplacementWaits {
                current.attempts = 0;
            } else {
                state.pending = None;
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn reconcile_providers(&self, generation: u64, modules: Vec<RemoteModule>) {
        let session_generation = self
            .admission
            .session_generation()
            .expect("test provider reconcile requires a live session");
        let _peer_reconcile = self.catalog_processing.lock().await;
        let modules: Vec<_> = modules.into_iter().map(Arc::new).collect();
        let _ = self
            .reconcile_providers_serialized(session_generation, generation, &modules)
            .await;
    }

    pub(super) async fn reconcile_providers_serialized(
        &self,
        session_generation: u64,
        generation: u64,
        modules: &[Arc<RemoteModule>],
    ) -> ProviderReconcileResult {
        #[cfg(test)]
        self.provider_reconcile_revalidations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if !self.admission.catalog_session_current(session_generation) {
            return ProviderReconcileResult::SessionReplaced;
        }

        let mut providers = ProviderSetLease::take(&self.providers);
        let stage = providers
            .providers_mut()
            .stage_reconcile(generation, modules)
            .await;
        self.commit_provider_reconcile(session_generation, providers, stage)
    }

    fn commit_provider_reconcile(
        &self,
        session_generation: u64,
        mut providers: ProviderSetLease<'_>,
        stage: ProviderReconcileStage,
    ) -> ProviderReconcileResult {
        let ProviderReconcileStage::Prepared(staged) = stage else {
            providers.release();
            return ProviderReconcileResult::Ignored;
        };

        let _local_barrier = self.admission.local_membership.admission_barrier();
        let local = self.admission.local_membership.gate();
        let mut state = self.admission.lock_state();
        #[cfg(test)]
        self.provider_reconcile_commit_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if !PeerAdmission::catalog_session_current_locked(&state, session_generation) {
            // The shared local-membership barrier and admission-state lock are
            // acquired in the same order as `bind_session`, so epoch refusal and
            // provider-set publication are one linearized decision. Drains and
            // in-place updates are intentionally kept; the replacement session's
            // catalog replay reconstructs the full set.
            providers.release();
            drop(state);
            #[cfg(test)]
            self.provider_reconcile_commit_refusals
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            staged.abandon_without_fencing_session();
            return ProviderReconcileResult::SessionReplaced;
        }
        #[cfg(test)]
        self.wait_after_provider_commit_revalidated();

        let generations: Vec<_> = staged.authority_generations().collect();
        let activation_allowed = generations.iter().all(|generation| {
            PeerAdmission::provider_activation_valid_locked(&state, local.allows_new, *generation)
        });
        if !activation_allowed {
            let ended = generations.iter().any(|generation| {
                state
                    .providers
                    .get(generation)
                    .is_some_and(|provider| provider.serve_terminated)
            });
            providers.release();
            drop(state);
            if ended {
                // A failed daemon registration is retryable on this same
                // session; it does not invalidate the remote peer's catalog.
                staged.abandon_without_fencing_session();
            } else {
                drop(staged);
            }
            self.admission.set_module_list(away::ModuleList::Unknown);
            return ProviderReconcileResult::RegistrationFailed;
        }

        for generation in generations {
            assert!(PeerAdmission::activate_provider_locked(
                &mut state,
                local.allows_new,
                generation,
            ));
        }
        let result = providers.providers_mut().commit_staged_reconcile(staged);
        // `_local_barrier` is the load-bearing exclusion against `bind_session`,
        // which acquires the same barrier before the admission-state lock. Keep it
        // through provider-set publication. Publishing before dropping `state` is
        // defense in depth: if either path ever stops sharing the barrier, the state
        // lock ordering must still prevent a new epoch from preceding this commit.
        providers.release();
        drop(state);
        self.admission
            .set_module_list(if result == ProviderReconcileResult::RegistrationFailed {
                away::ModuleList::Unknown
            } else {
                away::ModuleList::Known
            });
        self.admission.changed.notify_waiters();
        self.shared.health.remote_providers_changed();
        result
    }

    pub(super) async fn teardown_providers(&self) {
        self.teardown_providers_with_mode(ProviderStopMode::Abort)
            .await;
    }

    async fn teardown_providers_with_mode(&self, mode: ProviderStopMode) {
        let _peer_reconcile = self.catalog_processing.lock().await;
        self.clear_pending_provider_reconcile();
        let mut providers = ProviderSetLease::take(&self.providers);
        providers.providers_mut().teardown_all(mode).await;
        providers.release();
        self.admission.set_module_list(away::ModuleList::Unknown);
    }

    pub(super) async fn invalidate_roster(self: &Arc<Self>, entry: RosterEntry) {
        let mut latest = self.catalog_observation.lock().await;
        let eligible =
            entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer);
        if !eligible {
            if !entry.effective_verified() {
                *latest = None;
            }
            self.forget_catalog().await;
        } else if let Some(accepted) = latest.as_ref().filter(|accepted| {
            self.admission
                .catalog_session_current(accepted.session_generation)
        }) {
            if let Err(error) = self.persist_catalog(accepted, entry.roster_version).await {
                // The modules in use stay as they are, and only the stored copy
                // for the time when this computer is away is missing. The next
                // list that it sends is stored again, so a full or busy disk is
                // no reason to end the connections of all other devices.
                tracing::error!(target: "runtime", peer_id = %self.peer_fp, %error,
                    "could not store the modules of a computer after its pairing changed");
            }
        }
        drop(latest);
        let promoted = {
            let _peer_reconcile = self.catalog_processing.lock().await;
            let mut providers = ProviderSetLease::take(&self.providers);
            let promoted = eligible && !providers.providers_mut().roster.1;
            providers.providers_mut().invalidate_roster(entry).await;
            providers.release();
            promoted
        };
        if promoted {
            // Read the latest body after withdrawal, without holding the
            // observation lock while a provider drains.
            let latest = self.catalog_observation.lock().await;
            if let Some(accepted) = latest.as_ref() {
                self.replay_accepted_catalog(accepted).await;
            }
        }
    }

    async fn replay_accepted_catalog(self: &Arc<Self>, accepted: &AcceptedPeerCatalog) {
        if !self
            .admission
            .catalog_session_current(accepted.session_generation)
        {
            return;
        }
        let subscriptions = self
            .session
            .origin_session(accepted.session_generation)
            .is_some_and(|session| session.supported());
        match self
            .translate_catalog(
                &accepted.body,
                CatalogSource::Session(CatalogNegotiation { subscriptions }),
            )
            .await
        {
            Ok(modules) => self.enqueue_provider_reconcile(
                accepted.session_generation,
                accepted.generation,
                modules,
            ),
            Err(error) => {
                tracing::error!(target: "runtime", %error,
                    "could not replay accepted provider catalog")
            }
        }
    }

    pub(super) async fn repair_terminated_provider(
        self: Arc<Self>,
        remote_id: String,
        generation: u64,
    ) {
        let invalidated = {
            let _peer_reconcile = self.catalog_processing.lock().await;
            let mut providers = ProviderSetLease::take(&self.providers);
            let invalidated = providers
                .providers_mut()
                .invalidate_terminated_registration(&remote_id, generation);
            providers.release();
            invalidated
        };
        if !invalidated {
            return;
        }
        self.admission.set_module_list(away::ModuleList::Unknown);
        tokio::select! {
            () = self.shared.shutdown.cancelled() => return,
            () = self.admission.wait_provider_fully_quiescent(generation) => {}
        }
        self.admission.retire_provider(generation);
        let latest = self.catalog_observation.lock().await;
        if let Some(accepted) = latest.as_ref().filter(|accepted| {
            self.admission
                .catalog_session_current(accepted.session_generation)
        }) {
            self.replay_accepted_catalog(accepted).await;
            return;
        }
        drop(latest);
        let has_session = self.admission.lock_state().session.is_some();
        if !has_session && self.admission.computer_away_since_ms(None).is_some() {
            self.repair_away_catalog().await;
        }
    }

    pub(super) async fn complete_rotation(&self) {
        self.settle_lost_pure_calls().await;
        self.pending_status.lock().await.clear();
    }

    /// Answer every pure call already queued on the current session as sent
    /// and lost. A pure call is not recovered from the ledger, so only the
    /// session that carried it can deliver its terminal; once that session is
    /// gone the caller must hear now, with the call's effect named, instead of
    /// waiting out its deadline. Calls never queued on this session and
    /// mutating calls, which recovery settles, stay for the successor.
    pub(super) async fn settle_lost_pure_calls(&self) {
        let generation = self.session.draining_generation();
        let mut pending = self.outbound.lock().await;
        let retiring: Vec<_> = pending
            .iter()
            .filter(|(_, entry)| {
                !entry.mutating
                    && matches!((entry.written_on.get(), generation), (Some(w), Some(g)) if *w == g)
            })
            .map(|(effect, _)| effect.clone())
            .collect();
        for effect in retiring {
            if let Some(entry) = pending.remove(&effect) {
                let _ =
                    entry
                        .reply
                        .send(OutboundReply::SentCallLost(subc_protocol::ErrorBody::new(
                            "fed_partition".to_string(),
                            "session to origin peer lost before terminal".to_string(),
                        )));
            }
        }
    }

    pub(super) async fn teardown_reachable_close(&self) {
        self.teardown_reachable_close_inner(false, ProviderStopMode::Abort)
            .await;
    }

    pub(super) async fn teardown_reachable_close_inner(
        &self,
        retain_providers: bool,
        mode: ProviderStopMode,
    ) {
        self.admission.clear_rotating();
        self.admission.down("peer session closed");
        self.session.clear();
        let mut pending = self.outbound.lock().await;
        let effects = std::mem::take(&mut *pending);
        for (effect_ref, effect) in effects {
            if effect.mutating {
                pending.insert(effect_ref, effect);
            } else {
                let error = subc_protocol::ErrorBody::new(
                    "fed_partition".to_string(),
                    "session to origin peer lost before terminal".to_string(),
                );
                let reply = if effect.written_on.get().is_some() {
                    OutboundReply::SentCallLost(error)
                } else {
                    OutboundReply::LocalError(error)
                };
                let _ = effect.reply.send(reply);
            }
        }
        drop(pending);
        self.pending_status.lock().await.clear();
        if !retain_providers {
            self.teardown_providers_with_mode(mode).await;
        }
    }
}
