//! Bounded activation passes. Store transactions own the possibly-sent boundary;
//! source checks and lane acquisition never keep a database transaction open.

use super::*;
use crate::store::{DeferredAttempt, DeferredQueued};
use serde::{Deserialize, Serialize};
use subc_protocol::{
    scope::{
        RouteAuthorizeExpected, RouteAuthorizeOutcome, RouteAuthorizeResponse, RouteAuthorizeScope,
    },
    Principal,
};

/// Source identity and expected claim inputs persisted with an admitted request,
/// so an attempt can reauthorize the original source without a live caller.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Source {
    pub principal: Principal,
    pub scope: RouteAuthorizeScope,
    pub expected: RouteAuthorizeExpected,
    pub claim: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<serde_json::Value>,
    pub target: String,
}

#[async_trait::async_trait]
pub(crate) trait Authorizer: Send + Sync {
    async fn authorize(&self, source: &Source) -> Result<RouteAuthorizeResponse, String>;
}

#[async_trait::async_trait]
impl Authorizer for ModuleHandle {
    async fn authorize(&self, source: &Source) -> Result<RouteAuthorizeResponse, String> {
        self.route_authorize(
            source.principal.clone(),
            source.scope.clone(),
            source.target.clone(),
            source.expected.clone(),
        )
        .await
        .map_err(|error| error.to_string())
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum SourceAnswer {
    Authorized(Option<String>),
    Gone,
    Hold,
    Timeout,
}

pub(crate) async fn source_check(
    authorizer: &dyn Authorizer,
    source: &Source,
    bound: Duration,
) -> SourceAnswer {
    match tokio::time::timeout(bound, authorizer.authorize(source)).await {
        Ok(Ok(answer)) => match answer.outcome {
            RouteAuthorizeOutcome::Authorized => SourceAnswer::Authorized(answer.content_version),
            RouteAuthorizeOutcome::NotAuthorized
            | RouteAuthorizeOutcome::ClaimChanged
            | RouteAuthorizeOutcome::ScopeEnded
            | RouteAuthorizeOutcome::EpochChanged
            | RouteAuthorizeOutcome::ProofRequired => SourceAnswer::Gone,
            _ => SourceAnswer::Hold,
        },
        Ok(Err(error)) => {
            // A control error describes our connection or registration, not a
            // daemon judgment that the stored source has lost authority.
            tracing::error!(target: "runtime", "deferred route authorization failed: {error}");
            SourceAnswer::Hold
        }
        Err(_) => SourceAnswer::Timeout,
    }
}

pub(crate) struct Dispatch {
    pub row: DeferredQueued,
    pub source: Source,
    pub version: Option<String>,
    pub authorizer: Arc<dyn Authorizer>,
    pub operation: Option<(bool, bool)>,
    pub schedule: Arc<StdMutex<PeerSchedule>>,
    pub pass_deadline: tokio::time::Instant,
    pub _pure_slot: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Dispatch {
    pub async fn recheck(&self) -> bool {
        let answer = source_check(
            self.authorizer.as_ref(),
            &self.source,
            Duration::from_secs(1),
        )
        .await;
        self.schedule
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .answer(&answer);
        matches!(answer, SourceAnswer::Authorized(Some(version)) if self.version.as_ref() == Some(&version))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ObservationClass {
    Advisory,
    CapacityRefused(String),
    NotSent,
    Ambiguous,
    Recorded,
    TransportLost,
    PurePostDispatchError,
}

pub(crate) fn classify_observation(
    effect: &EffectRef,
    observation: &crate::store::DeferredObservation,
) -> ObservationClass {
    match observation {
        crate::store::DeferredObservation::Received {
            binary,
            kind,
            body,
            omitted,
        } => {
            let terminal = OutboundTerminal {
                binary: *binary,
                kind: *kind,
                body: body.clone(),
                body_omitted: *omitted,
            };
            if cortexkit_fed_client::nonsettling_terminal(
                terminal.kind,
                &terminal.body,
                terminal.body_omitted,
            )
            .is_some()
            {
                return ObservationClass::Advisory;
            }
            if *kind == CallFrameKind::Error {
                if let Ok(error) = serde_json::from_slice::<subc_protocol::ErrorBody>(body) {
                    if matches!(
                        error.code.as_str(),
                        "fed_busy"
                            | "fed_ledger_full"
                            | "fed_deferred_quota_full"
                            | "fed_not_deferrable"
                    ) {
                        return ObservationClass::CapacityRefused(error.code);
                    }
                }
            }
            match cortexkit_fed_client::ledgered_terminal_disposition(
                effect,
                terminal.kind,
                &terminal.body,
            ) {
                LedgeredTerminalDisposition::Recorded => ObservationClass::Recorded,
                LedgeredTerminalDisposition::NotSent => ObservationClass::NotSent,
                LedgeredTerminalDisposition::Ambiguous => ObservationClass::Ambiguous,
            }
        }
        crate::store::DeferredObservation::TransportLost => ObservationClass::TransportLost,
        crate::store::DeferredObservation::PurePostDispatchError => {
            ObservationClass::PurePostDispatchError
        }
    }
}

struct Endpoint {
    handler: Arc<ReexportHandler>,
}

#[derive(Default)]
pub(crate) struct Activation {
    endpoints: StdMutex<HashMap<(String, String), std::sync::Weak<Endpoint>>>,
    pub(super) remote_providers_revision: StdMutex<crate::remote_providers::Revision>,
    catalogs: StdMutex<HashMap<String, Vec<RemoteModule>>>,
    wire: StdMutex<HashMap<EffectRef, (DeferredAttempt, ExactSession)>>,
    pure_slots: StdMutex<HashMap<String, Arc<Semaphore>>>,
    attempts: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
    pub(crate) wake: Notify,
    /// Counts reads of the due queue, so tests can bound them per turn.
    #[cfg(test)]
    pub(super) queue_scans: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
pub(crate) struct PeerSchedule {
    consecutive_timeouts: u32,
    authorization_delay: u64,
    authorization_until: u64,
    pub(crate) mutation_until: u64,
    mutation_delay: u64,
}

impl PeerSchedule {
    fn answer(&mut self, answer: &SourceAnswer) {
        if *answer == SourceAnswer::Timeout {
            self.consecutive_timeouts += 1;
            if self.consecutive_timeouts >= 2 {
                self.authorization_delay = (self.authorization_delay * 2).clamp(30_000, 300_000);
                self.authorization_until = unix_now_ms().saturating_add(self.authorization_delay);
            }
        } else {
            self.consecutive_timeouts = 0;
            self.authorization_delay = 0;
            self.authorization_until = 0;
        }
    }

    pub(crate) fn capacity(&mut self, code: &str) {
        if matches!(code, "fed_ledger_full" | "fed_deferred_quota_full") {
            self.mutation_delay = (self.mutation_delay * 2).clamp(60_000, 600_000);
            self.mutation_until = unix_now_ms().saturating_add(self.mutation_delay);
        }
    }

    pub(crate) fn succeeded(&mut self) {
        self.mutation_delay = 0;
        self.mutation_until = 0;
    }
}

impl Activation {
    pub(super) fn registered_modules(&self) -> HashMap<String, Vec<String>> {
        let mut peers: HashMap<String, Vec<String>> = HashMap::new();
        let endpoints: Vec<_> = crate::lock_poison::lock(&self.endpoints)
            .iter()
            .filter_map(|(key, endpoint)| {
                endpoint.upgrade().map(|endpoint| (key.clone(), endpoint))
            })
            .collect();
        for ((peer, module), endpoint) in endpoints {
            // Dead registrations remain as weak entries until replaced or
            // pruned by the next activation turn. They no longer provide a
            // route, even if the desired catalog still lists them.
            if endpoint
                .handler
                .admission
                .lock_state()
                .providers
                .get(&endpoint.handler.provider_generation)
                .is_some_and(|provider| {
                    matches!(
                        provider.lifecycle,
                        ProviderLifecycle::Active | ProviderLifecycle::Away
                    )
                })
            {
                peers.entry(peer).or_default().push(module);
            }
        }
        peers
    }

    pub(super) fn operation(&self, row: &DeferredQueued) -> Option<Option<(bool, bool)>> {
        let catalogs = match crate::lock_poison::lock_or_refuse(&self.catalogs) {
            Ok(catalogs) => catalogs,
            Err(_) => return Some(None),
        };
        let modules = catalogs.get(&row.target_fingerprint)?;
        Some(
            modules
                .iter()
                .find(|module| module.module_id == row.module)
                .and_then(|module| {
                    if row.surface == "tool" {
                        module
                            .tools
                            .iter()
                            .find(|tool| tool.name == row.name)
                            .map(|tool| {
                                (
                                    tool.deferrable,
                                    tool.execution_mode != WireExecutionMode::Pure,
                                )
                            })
                    } else {
                        module
                            .management
                            .as_ref()
                            .and_then(|management| {
                                management
                                    .operations
                                    .iter()
                                    .find(|operation| operation.name == row.name)
                            })
                            .map(|operation| {
                                (operation.deferrable, operation.kind == WireOpKind::Mutate)
                            })
                    }
                }),
        )
    }

    pub(super) fn catalog(&self, peer: &str, modules: Vec<RemoteModule>) {
        if let Ok(mut catalogs) = crate::lock_poison::lock_or_refuse(&self.catalogs) {
            catalogs.insert(peer.to_owned(), modules);
        }
    }
    pub(super) fn remember(&self, attempt: DeferredAttempt, session: ExactSession) {
        if let Ok(mut wire) = crate::lock_poison::lock_or_refuse(&self.wire) {
            wire.insert(attempt.effect.clone(), (attempt, session));
        }
        self.wake.notify_one();
    }

    pub(super) async fn cancel_pending(&self, store: Arc<FedStore>) {
        let entries = crate::lock_poison::lock_or_refuse(&self.wire)
            .map(|wire| wire.values().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        let cancelled = join_all(entries.into_iter().map(|(attempt, session)| {
            let store = Arc::clone(&store);
            async move {
                let check = attempt.clone();
                if matches!(
                    run_blocking("deferred cancel lookup", move || store
                        .deferred_stop_requested(&check))
                    .await,
                    Ok(Ok(true))
                ) {
                    let cancel = OutboundFrame {
                        header_json: call_cancel_header(
                            &attempt.effect.incarnation,
                            attempt.effect.seq,
                        ),
                        body: Vec::new(),
                    };
                    let _ =
                        tokio::time::timeout(Duration::from_secs(1), session.send(cancel)).await;
                    Some(attempt.effect)
                } else {
                    None
                }
            }
        }))
        .await;
        if let Ok(mut wire) = crate::lock_poison::lock_or_refuse(&self.wire) {
            for effect in cancelled.into_iter().flatten() {
                wire.remove(&effect);
            }
        }
    }

    pub(super) fn forget(&self, effect: &EffectRef) {
        if let Ok(mut wire) = crate::lock_poison::lock_or_refuse(&self.wire) {
            wire.remove(effect);
        }
    }

    pub(super) fn register(self: &Arc<Self>, handler: Arc<ReexportHandler>) -> impl Send + 'static {
        let endpoint = Arc::new(Endpoint { handler });
        crate::lock_poison::lock_or_refuse(&self.endpoints)
            .expect("activation registry poisoned")
            .insert(
                (
                    endpoint.handler.peer_fp.clone(),
                    endpoint.handler.remote_module.clone(),
                ),
                Arc::downgrade(&endpoint),
            );
        self.wake.notify_one();
        endpoint
    }

    async fn pass(
        &self,
        store: Arc<FedStore>,
        peer: String,
        rows: Vec<DeferredQueued>,
        authorizer: Arc<dyn Authorizer>,
        schedule: Arc<StdMutex<PeerSchedule>>,
    ) {
        let started = tokio::time::Instant::now();
        let mut swept = false;
        for row in rows {
            if unix_now_ms() >= row.deadline_ms.saturating_sub(60_000) {
                // One sweep ends every row past its cutoff, so a pass needs
                // at most one.
                if !swept {
                    swept = true;
                    let end = Arc::clone(&store);
                    let _ = run_blocking("deferred cutoff", move || {
                        end.deferred_expiry_sweep(unix_now_ms())
                    })
                    .await;
                }
                continue;
            }
            if started.elapsed() >= Duration::from_secs(60) {
                break;
            }
            {
                let state = schedule.lock().unwrap_or_else(|p| p.into_inner());
                if state.authorization_until > unix_now_ms() {
                    break;
                }
                if row.mutating && state.mutation_until > unix_now_ms() {
                    continue;
                }
            }
            let endpoint = crate::lock_poison::lock_or_refuse(&self.endpoints)
                .ok()
                .and_then(|entries| {
                    entries
                        .get(&(peer.clone(), row.module.clone()))
                        .and_then(std::sync::Weak::upgrade)
                });
            let Some(endpoint) = endpoint else { continue };
            let handler = &endpoint.handler;
            let Some(facts) = handler.admission.pure_facts() else {
                continue;
            };
            if !facts.peer_deferred_v1 {
                continue;
            }
            let scan = Arc::clone(&store);
            let fp = peer.clone();
            let Ok(Ok(unsettled)) = run_blocking("deferred recovery barrier", move || {
                scan.send_log_unsettled_for_peer(&fp)
            })
            .await
            else {
                continue;
            };
            if unsettled
                .iter()
                .any(|row| row.deferred_request_id.is_none())
            {
                continue;
            }
            let source: Source = match serde_json::from_str(&row.admission_context) {
                Ok(source) => source,
                Err(error) => {
                    end_unusable_source(
                        Arc::clone(&store),
                        row.request_id,
                        &format!("its stored source does not parse: {error}"),
                    )
                    .await;
                    continue;
                }
            };
            if Duration::from_secs(60).saturating_sub(started.elapsed()) < Duration::from_secs(5) {
                break;
            }
            let answer = source_check(authorizer.as_ref(), &source, Duration::from_secs(5)).await;
            schedule
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .answer(&answer);
            let version = match answer {
                SourceAnswer::Authorized(version) => version,
                SourceAnswer::Gone => {
                    let end = Arc::clone(&store);
                    let id = row.request_id;
                    let _ = run_blocking("deferred source ended", move || {
                        end.deferred_end_queued(&id, "source_gone", "source_gone", unix_now_ms())
                    })
                    .await;
                    continue;
                }
                SourceAnswer::Hold | SourceAnswer::Timeout => {
                    note_transient(
                        Arc::clone(&store),
                        row.request_id,
                        "authorization_unavailable",
                    )
                    .await;
                    continue;
                }
            };
            let operation = self.operation(&row).flatten();
            let dispatch = Dispatch {
                row,
                source,
                version,
                authorizer: Arc::clone(&authorizer),
                operation,
                schedule: Arc::clone(&schedule),
                pass_deadline: started + Duration::from_secs(60),
                _pure_slot: None,
            };
            let mut dispatch = dispatch;
            if !dispatch.row.mutating {
                let slot = crate::lock_poison::lock_or_refuse(&self.pure_slots)
                    .ok()
                    .map(|mut slots| {
                        Arc::clone(
                            slots
                                .entry(peer.clone())
                                .or_insert_with(|| Arc::new(Semaphore::new(1))),
                        )
                    });
                let Some(slot) = slot.and_then(|slot| slot.try_acquire_owned().ok()) else {
                    note_transient(
                        Arc::clone(&store),
                        dispatch.row.request_id,
                        "pure_slot_busy",
                    )
                    .await;
                    continue;
                };
                dispatch._pure_slot = Some(slot);
            }
            let handler = Arc::clone(handler);
            let (done, completed) = oneshot::channel();
            let task = tokio::spawn(async move {
                handler.handle_deferred(dispatch).await;
                let _ = done.send(());
            });
            if let Ok(mut attempts) = crate::lock_poison::lock_or_refuse(&self.attempts) {
                attempts.retain(|task| !task.is_finished());
                attempts.push(task);
            } else {
                task.abort();
                break;
            }
            // A pass owns activation work for at most a minute. An attempt
            // already on the wire keeps its lane and outcome collector until
            // its ordinary wire deadline, even after the pass has ended.
            if tokio::time::timeout_at(started + Duration::from_secs(60), completed)
                .await
                .is_err()
            {
                break;
            }
        }
    }

    pub(crate) async fn run(
        self: Arc<Self>,
        store: Arc<FedStore>,
        authorizer: Arc<dyn Authorizer>,
        shutdown: CancellationToken,
    ) {
        let mut passes = Passes::default();
        let mut sweep = tokio::time::interval(Duration::from_secs(60));
        let mut recovering = true;
        loop {
            let now = unix_now_ms();
            let scan = Arc::clone(&store);
            let next = run_blocking("deferred next activation", move || {
                scan.deferred_next_activation(now)
            })
            .await;
            let mut next = match next {
                Ok(Ok(Some(next))) => next,
                _ => now.saturating_add(60_000),
            };
            for schedule in passes.schedules.values() {
                let state = schedule.lock().unwrap_or_else(|p| p.into_inner());
                for until in [state.authorization_until, state.mutation_until] {
                    if until > now {
                        next = next.min(until);
                    }
                }
            }
            let due = tokio::time::sleep(Duration::from_millis(next.saturating_sub(now)));
            let mut sweep_due = false;
            let triggered = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                _ = sweep.tick() => {
                    sweep_due = true;
                    true
                }
                () = self.wake.notified() => true,
                _ = due => true,
                Some(result) = passes.tasks.join_next(), if !passes.tasks.is_empty() => {
                    if let Ok(peer) = result {
                        passes.running.remove(&peer);
                    }
                    false
                }
            };
            self.cancel_pending(Arc::clone(&store)).await;
            let Some(finished) = deferred_reducer::run(Arc::clone(&store), recovering).await else {
                continue;
            };
            recovering = false;
            for effect in finished {
                self.forget(&effect);
            }
            if sweep_due {
                let store = Arc::clone(&store);
                let _ = run_blocking("deferred expiry sweep", move || {
                    store.deferred_expiry_sweep(unix_now_ms())
                })
                .await;
            }
            self.start_passes(&store, &authorizer, triggered, &mut passes)
                .await;
        }
        passes.tasks.abort_all();
        while passes.tasks.join_next().await.is_some() {}
        let attempts = crate::lock_poison::lock_or_refuse(&self.attempts)
            .map(|mut attempts| std::mem::take(&mut *attempts))
            .unwrap_or_default();
        for task in &attempts {
            task.abort();
        }
        let _ = join_all(attempts).await;
    }

    /// Starts one activation pass for each peer that needs one on this turn.
    /// The due queue, request bodies included, is read once per turn and
    /// shared out by target, rather than once by every peer's pass.
    pub(super) async fn start_passes(
        self: &Arc<Self>,
        store: &Arc<FedStore>,
        authorizer: &Arc<dyn Authorizer>,
        triggered: bool,
        passes: &mut Passes,
    ) {
        let mut starting = Vec::new();
        for peer in self.live_peers() {
            if passes.running.contains(&peer) {
                if triggered {
                    passes.dirty.insert(peer);
                }
                continue;
            }
            let repeat = passes.dirty.remove(&peer);
            if !triggered && !repeat {
                continue;
            }
            let schedule = Arc::clone(passes.schedules.entry(peer.clone()).or_default());
            if schedule
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .authorization_until
                > unix_now_ms()
            {
                continue;
            }
            starting.push((peer, schedule));
        }
        if starting.is_empty() {
            return;
        }
        #[cfg(test)]
        self.queue_scans
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let scan = Arc::clone(store);
        let Ok(Ok(rows)) = run_blocking("deferred activation scan", move || {
            scan.deferred_queued(unix_now_ms())
        })
        .await
        else {
            return;
        };
        let mut due = HashMap::<String, Vec<DeferredQueued>>::new();
        for row in rows {
            if let Some(peer) = starting
                .iter()
                .find(|(peer, _)| *peer == row.target_fingerprint)
            {
                due.entry(peer.0.clone()).or_default().push(row);
            }
        }
        for (peer, schedule) in starting {
            let Some(rows) = due.remove(&peer) else {
                continue;
            };
            passes.running.insert(peer.clone());
            let activation = Arc::clone(self);
            let store = Arc::clone(store);
            let authorizer = Arc::clone(authorizer);
            passes.tasks.spawn(async move {
                activation
                    .pass(store, peer.clone(), rows, authorizer, schedule)
                    .await;
                peer
            });
        }
    }

    /// Peers with at least one live provider registration. Registrations whose
    /// provider has gone are dropped here, so a removed peer stops costing a
    /// pass on every wake.
    fn live_peers(&self) -> HashSet<String> {
        let Ok(mut entries) = crate::lock_poison::lock_or_refuse(&self.endpoints) else {
            return HashSet::new();
        };
        entries.retain(|_, endpoint| endpoint.strong_count() > 0);
        entries.keys().map(|(peer, _)| peer.clone()).collect()
    }
}

/// Activation passes in flight and the per-peer state the run loop keeps
/// between turns.
#[derive(Default)]
pub(super) struct Passes {
    schedules: HashMap<String, Arc<StdMutex<PeerSchedule>>>,
    running: HashSet<String>,
    dirty: HashSet<String>,
    tasks: tokio::task::JoinSet<String>,
}

#[cfg(test)]
impl Passes {
    pub(super) async fn join_all(&mut self) {
        while let Some(peer) = self.tasks.join_next().await {
            self.running
                .remove(&peer.expect("activation pass panicked"));
        }
    }
}

#[cfg(test)]
impl Activation {
    pub(super) fn registered_keys(&self) -> HashSet<(String, String)> {
        crate::lock_poison::lock(&self.endpoints)
            .keys()
            .cloned()
            .collect()
    }
}

/// Records why a queued request could not start on this pass. It does not
/// delay the request: the row stays due, and the next activation wake (an
/// attempt finishing, a provider registering, the sweep) tries it again. When
/// the daemon's route authorization keeps answering `Hold` (not yet decided),
/// each such row is therefore reauthorized once per wake.
pub(crate) async fn note_transient(store: Arc<FedStore>, id: String, reason: &'static str) {
    let _ = run_blocking("deferred transient reason", move || {
        store.deferred_hold(&id, reason, unix_now_ms())
    })
    .await;
}

/// Ends a queued request whose stored source can no longer be used, so it is
/// not reauthorized and dropped again on every pass until its deadline. The
/// request never reached the peer.
pub(crate) async fn end_unusable_source(store: Arc<FedStore>, id: String, why: &str) {
    tracing::warn!(target: "runtime", request_id = %id,
        "ending a deferred request that cannot be dispatched: {why}");
    let _ = run_blocking("deferred source unusable", move || {
        store.deferred_end_queued(&id, "source_gone", "source_gone", unix_now_ms())
    })
    .await;
}

impl RendezvousRuntime {
    pub fn spawn_deferred_activation(&self, handle: ModuleHandle) -> tokio::task::JoinHandle<()> {
        let activation = Arc::clone(&self.shared.dispatch.deferred_activation);
        let store = Arc::clone(&self.shared.store);
        let shutdown = self.shared.shutdown.clone();
        tokio::spawn(activation.run(store, Arc::new(handle), shutdown))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;
    use subc_protocol::scope::{ScopeAttributes, ScopeKind};

    pub(crate) fn source(target: String) -> Source {
        let mut attributes = ScopeAttributes::default();
        attributes.agent_id = Some("sage".into());
        attributes.delegates = true;
        Source {
            principal: Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            scope: RouteAuthorizeScope::new(
                Principal::Reserved {
                    module_id: "prefrontal".into(),
                },
                "head",
                7,
            ),
            expected: RouteAuthorizeExpected::new(ScopeKind::Head, &attributes),
            claim: json!({"kind":"agent", "agent_id":"sage"}),
            origin: None,
            target,
        }
    }

    pub(crate) struct Fake(pub StdMutex<VecDeque<Result<RouteAuthorizeResponse, String>>>);

    impl Fake {
        pub(crate) fn answer(outcome: RouteAuthorizeOutcome, version: Option<&str>) -> Self {
            Self(StdMutex::new(VecDeque::from([Ok(serde_json::from_value(json!({
                "op":"route.authorize", "outcome":outcome, "content_version":version, "message":"fake"
            })).unwrap())])))
        }
    }

    #[async_trait::async_trait]
    impl Authorizer for Fake {
        async fn authorize(&self, source: &Source) -> Result<RouteAuthorizeResponse, String> {
            assert_eq!(source.expected.agent_id.as_deref(), Some("sage"));
            assert_eq!(source.scope.scope_ref, "head");
            assert_eq!(source.scope.epoch, 7);
            assert!(source.target.starts_with("fed:"));
            let answer = self.0.lock().unwrap().pop_front();
            match answer {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test]
    async fn deferred_source_first_answer_maps_every_judgment_and_own_fault() {
        for outcome in [
            RouteAuthorizeOutcome::Authorized,
            RouteAuthorizeOutcome::NotAuthorized,
            RouteAuthorizeOutcome::ClaimChanged,
            RouteAuthorizeOutcome::ScopeEnded,
            RouteAuthorizeOutcome::EpochChanged,
            RouteAuthorizeOutcome::ProofRequired,
            RouteAuthorizeOutcome::TargetAbsent,
            RouteAuthorizeOutcome::Indeterminate,
        ] {
            let fake = Fake::answer(outcome, Some("0012"));
            let answer = source_check(
                &fake,
                &source("fed:peer:module".into()),
                Duration::from_secs(5),
            )
            .await;
            let expected = match outcome {
                RouteAuthorizeOutcome::Authorized => SourceAnswer::Authorized(Some("0012".into())),
                RouteAuthorizeOutcome::TargetAbsent | RouteAuthorizeOutcome::Indeterminate => {
                    SourceAnswer::Hold
                }
                _ => SourceAnswer::Gone,
            };
            assert_eq!(answer, expected);
        }
        let fault = Fake(StdMutex::new(VecDeque::from([Err(
            "route_authorize_not_permitted".into(),
        )])));
        assert_eq!(
            source_check(
                &fault,
                &source("fed:peer:module".into()),
                Duration::from_secs(5)
            )
            .await,
            SourceAnswer::Hold
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_source_timeout_bounds_and_consecutive_pass_backoff() {
        let fake = Fake(StdMutex::new(VecDeque::new()));
        let mut schedule = PeerSchedule::default();
        for seconds in [5, 1] {
            let start = tokio::time::Instant::now();
            let answer = source_check(
                &fake,
                &source("fed:peer:module".into()),
                Duration::from_secs(seconds),
            )
            .await;
            assert_eq!(answer, SourceAnswer::Timeout);
            assert_eq!(start.elapsed(), Duration::from_secs(seconds));
            schedule.answer(&answer);
        }
        assert_eq!(schedule.authorization_delay, 30_000);
        for _ in 0..5 {
            schedule.answer(&SourceAnswer::Timeout);
        }
        assert_eq!(schedule.authorization_delay, 300_000);
        schedule.answer(&SourceAnswer::Hold);
        assert_eq!(schedule.authorization_delay, 0);
        assert_eq!(schedule.consecutive_timeouts, 0);
    }

    #[tokio::test]
    async fn deferred_source_second_answer_requires_identical_opaque_version() {
        for (outcome, version, accepted) in [
            (RouteAuthorizeOutcome::Authorized, Some("0012"), true),
            (RouteAuthorizeOutcome::Authorized, Some("12"), false),
            (RouteAuthorizeOutcome::Authorized, None, false),
            (RouteAuthorizeOutcome::ScopeEnded, Some("0012"), false),
            (RouteAuthorizeOutcome::TargetAbsent, Some("0012"), false),
        ] {
            let mut dispatch = Dispatch {
                row: crate::store::DeferredQueued {
                    request_id: "request".into(),
                    admission_context: "{}".into(),
                    target_fingerprint: "peer".into(),
                    pairing_id: "pair".into(),
                    surface: "tool".into(),
                    module: "module".into(),
                    name: "op".into(),
                    mutating: true,
                    body: vec![],
                    deadline_ms: u64::MAX,
                },
                source: source("fed:peer:module".into()),
                version: Some("0012".into()),
                authorizer: Arc::new(Fake::answer(outcome, version)),
                operation: Some((true, true)),
                schedule: Default::default(),
                pass_deadline: tokio::time::Instant::now() + Duration::from_secs(60),
                _pure_slot: None,
            };
            assert_eq!(dispatch.recheck().await, accepted);
            dispatch.version = None;
            dispatch.authorizer = Arc::new(Fake::answer(RouteAuthorizeOutcome::Authorized, None));
            assert!(
                !dispatch.recheck().await,
                "missing versions cannot prove an unchanged source"
            );
        }
    }

    fn received(code: &str) -> crate::store::DeferredObservation {
        crate::store::DeferredObservation::Received {
            binary: false,
            kind: CallFrameKind::Error,
            body: serde_json::to_vec(&json!({"code":code, "message":"test"})).unwrap(),
            omitted: false,
        }
    }

    #[test]
    fn deferred_capacity_received_refusals_are_not_local_transport_losses() {
        let effect = EffectRef {
            incarnation: "origin".into(),
            seq: 1,
        };
        for code in ["fed_busy", "fed_ledger_full", "fed_deferred_quota_full"] {
            assert_eq!(
                classify_observation(&effect, &received(code)),
                ObservationClass::CapacityRefused(code.into())
            );
        }
        assert_eq!(
            classify_observation(&effect, &received("fed_target_unavailable")),
            ObservationClass::NotSent
        );
        assert_eq!(
            classify_observation(&effect, &crate::store::DeferredObservation::TransportLost),
            ObservationClass::TransportLost
        );
        assert_eq!(
            classify_observation(&effect, &received("fed_deadline")),
            ObservationClass::Advisory
        );
        let mut omitted = received("fed_busy");
        if let crate::store::DeferredObservation::Received { omitted, .. } = &mut omitted {
            *omitted = true;
        }
        assert_eq!(
            classify_observation(&effect, &omitted),
            ObservationClass::Advisory
        );
    }

    #[test]
    fn deferred_final_hop_not_deferrable_is_capacity_proof_not_claim_retry() {
        let effect = EffectRef {
            incarnation: "origin".into(),
            seq: 1,
        };
        assert_eq!(
            classify_observation(&effect, &received("fed_not_deferrable")),
            ObservationClass::CapacityRefused("fed_not_deferrable".into())
        );
        assert_eq!(
            classify_observation(&effect, &received("fed_claim_unsupported")),
            ObservationClass::NotSent
        );
    }

    #[test]
    fn deferred_activation_mutating_budget_backoff_does_not_close_pure_slots() {
        let mut schedule = PeerSchedule::default();
        schedule.capacity("fed_busy");
        assert_eq!(schedule.mutation_until, 0);
        for expected in [60_000, 120_000, 240_000, 480_000, 600_000] {
            schedule.capacity("fed_deferred_quota_full");
            assert_eq!(schedule.mutation_delay, expected);
        }
        assert_eq!(schedule.authorization_until, 0);
        schedule.succeeded();
        assert_eq!(schedule.mutation_until, 0);
    }
}
