use super::*;
use crate::android_proof::ProofState;
use crate::forwarder::AuditJob;
use crate::store::SessionProofRow;
use cortexkit_fed_client::{route_status_reply, Watch, WatchError, WatchSession};
use std::future::Future;
use subc_client_rs::HandlerOutcome;

pub(super) struct WatchRegistration {
    link: PeerLinkHandle,
    generation: u64,
    session: Arc<WatchSession>,
}

impl WatchRegistration {
    pub(super) fn new(
        link: &PeerLinkHandle,
        generation: u64,
        handle: SessionHandle,
        negotiated: &NegotiatedSession,
    ) -> Self {
        let session = WatchSession::new(handle, negotiated);
        if let Ok(mut watches) = link.watches.lock() {
            watches.insert(generation, Arc::clone(&session));
        } else {
            session.close();
        }
        Self {
            link: link.clone(),
            generation,
            session,
        }
    }
}

impl Drop for WatchRegistration {
    fn drop(&mut self) {
        self.session.close();
        if let Ok(mut watches) = self.link.watches.lock() {
            watches.remove(&self.generation);
        }
    }
}

impl PeerLinkHandle {
    pub(super) fn origin_session(&self, generation: u64) -> Option<Arc<WatchSession>> {
        self.watches.lock().ok()?.get(&generation).cloned()
    }
}

fn refusal(code: &str, message: &str) -> HandlerOutcome {
    HandlerOutcome::Error {
        code: code.into(),
        message: message.into(),
    }
}

pub(super) fn end_outcome(reason: &str, body: &[u8]) -> HandlerOutcome {
    match reason {
        "completed" | "unsubscribed" => HandlerOutcome::Streamed,
        "module_error" => {
            let error: serde_json::Value =
                serde_json::from_slice(body).expect("fed-core validates module_error bodies");
            HandlerOutcome::ErrorWithDetail {
                code: error["code"].as_str().expect("validated error code").into(),
                message: error["message"].as_str().unwrap_or_default().into(),
                detail: error
                    .get("detail")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            }
        }
        // Unknown wire reasons are kept, but their opaque bodies are not local errors.
        _ => HandlerOutcome::ErrorWithDetail {
            code: "fed_subscription_ended".into(),
            message: "remote subscription ended".into(),
            detail: serde_json::json!({"reason":reason}),
        },
    }
}

fn watch_error_outcome(error: WatchError) -> HandlerOutcome {
    match error {
        WatchError::Unsupported => refusal(
            "fed_subscription_unsupported",
            "peer cannot serve subscriptions on this session",
        ),
        WatchError::MissingServingLimit => refusal(
            "fed_limits_unsupported",
            "peer omitted its serving subscription cap",
        ),
        WatchError::Limit => refusal("fed_subscription_limit", "peer subscription cap reached"),
        WatchError::IdExhausted => refusal(
            "fed_subscription_limit",
            "session subscription ids exhausted",
        ),
        WatchError::Refused { code } => refusal(&code, "peer refused subscription"),
        WatchError::Ended { reason, body } => end_outcome(&reason, &body),
        WatchError::SessionClosed
        | WatchError::StateUnavailable
        | WatchError::WriteTimedOut
        | WatchError::Send(_) => end_outcome("session_closed", &[]),
    }
}

impl ReexportHandler {
    pub(super) async fn handle_origin_watch<E, EF>(
        &self,
        cancellation: CancellationToken,
        body: Vec<u8>,
        claim: Option<crate::claims::Claim>,
        mut emit: E,
        offer: &ModuleOffer,
    ) -> HandlerOutcome
    where
        E: FnMut(Vec<u8>) -> EF,
        EF: Future<Output = bool>,
    {
        if claim.is_some() {
            return refusal("fed_claim_unsupported", "watches don't carry claims yet");
        }
        if let Some(error) = self
            .admission
            .away_error(self.provider_generation, &self.peer_name)
        {
            return error;
        }
        let Some(permit) = self.admission.watch_permit(self.provider_generation) else {
            return refusal(
                "fed_partition",
                "re-export provider generation is not active",
            );
        };
        let Some(session) = self.session.origin_session(permit.facts.session_generation) else {
            return end_outcome("session_closed", &[]);
        };
        if let Err(error @ WatchError::MissingServingLimit) = session.serving_limit() {
            return watch_error_outcome(error);
        }
        let request: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return refusal("fed_bad_call", "watch request must be a management request"),
        };
        let Some(op) = request
            .get("method")
            .and_then(serde_json::Value::as_str)
            .filter(|op| offer.watch_ops.contains(*op))
        else {
            return refusal("fed_not_exposed", "operation is not an exposed watch");
        };
        let params =
            serde_json::to_vec(request.get("params").unwrap_or(&serde_json::json!({}))).unwrap();
        if params.len() as u64 > permit.facts.peer_max_body {
            return Self::body_too_large(params.len(), permit.facts.peer_max_body);
        }
        let mut watch = match session.open(&self.remote_module, op, params).await {
            Ok(watch) => watch,
            Err(error) => return watch_error_outcome(error),
        };
        let mut cancelled = false;
        loop {
            tokio::select! {
                biased;
                // Checked first so a watch that keeps receiving notices still
                // stops at once when its provider generation starts draining.
                () = permit.drain_started.cancelled() => return drained_watch_outcome(watch),
                () = permit.force_cancel.cancelled() => return drained_watch_outcome(watch),
                notice = watch.next() => match notice {
                    Some(Ok(body)) if !cancelled => {
                        if !emit(body).await {
                            cancelled = true;
                            watch.unsubscribe().await;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return watch_error_outcome(error),
                    None => return HandlerOutcome::Streamed,
                },
                () = cancellation.cancelled(), if !cancelled => {
                    cancelled = true;
                    watch.unsubscribe().await;
                }
            }
        }
    }
}

/// The outcome of an origin watch whose provider generation started draining
/// (the remote module was replaced, removed or withdrawn) or was
/// force-cancelled. The watch stops now instead of holding the drain open,
/// and dropping it sends the peer its `unsubscribe`. A terminal the peer has
/// already sent still decides the outcome, so a watch the remote module
/// completed ends cleanly. Otherwise the local viewer is told the module
/// restarted, the terminal it treats as "reopen", never a clean end.
fn drained_watch_outcome(mut watch: Watch) -> HandlerOutcome {
    use futures_util::FutureExt;
    loop {
        match watch.next().now_or_never() {
            Some(Some(Ok(_))) => {}
            Some(Some(Err(error))) => return watch_error_outcome(error),
            Some(None) => return HandlerOutcome::Streamed,
            None => return end_outcome(crate::subscription::END_MODULE_RESTARTED, &[]),
        }
    }
}

impl PeerRuntime {
    #[cfg(test)]
    pub(crate) fn drain_live_candidates_for_test(&mut self) -> Vec<Vec<Candidate>> {
        let mut candidates = Vec::new();
        while let Ok(command) = self.control_rx.try_recv() {
            if let PeerControl::LiveCandidates(update) = command {
                candidates.push(update);
            }
        }
        candidates
    }

    /// Run this peer's connection lifecycle until shutdown.
    pub async fn run(self) {
        self.admission.ensure_exposure_retry_worker();
        if self.admission.exposure_indeterminate() {
            self.shared
                .store
                .management_signals
                .request_exposure_recovery();
        }
        let peer_fp = self.peer.public_key.fingerprint();
        let admission = Arc::clone(&self.admission);
        let store = Arc::clone(&self.shared.store);
        let capacity_peer = peer_fp.clone();
        // `false` is what a store failure inside reconstruction returns too:
        // the capacity waiter is not woken and the manager starts anyway.
        let trigger_capacity = run_blocking("origin capacity reconstruction", move || {
            admission.reconstruct_origin_send_log_capacity(&store, &capacity_peer)
        })
        .await
        .unwrap_or(false);
        let mut compaction_task =
            tokio_util::task::AbortOnDropHandle::new(tokio::spawn(run_origin_compaction_task(
                Arc::clone(&self.shared.store),
                peer_fp,
                Arc::clone(&self.admission),
                self.shared.shutdown.clone(),
                ORIGIN_COMPACTION_POLL_INTERVAL,
            )));
        #[cfg(test)]
        {
            let hook = self.admission.after_compaction_spawn.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        if trigger_capacity {
            self.admission.compaction_capacity.notify_one();
        }
        ConnectionManager::new(self).run().await;
        compaction_task.abort();
        let _ = (&mut compaction_task).await;
    }
}

pub(super) fn mint_connection_attempt_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// End an ordinary session with the bye `code`. A shutdown for a restart also
/// tells the peer that this computer will be back soon. The session and its
/// manager both see the shutdown, and either can be first to say goodbye.
pub(super) async fn say_goodbye(handle: &SessionHandle, code: &str, health: &HealthState) {
    let _ = if code == SHUTDOWN_BYE && health.serving_drain().is_restarting() {
        handle.bye_restarting().await
    } else {
        handle.bye(code).await
    };
}

/// Whether the connection failed under the session. A goodbye from the peer or
/// any close this side decided is not a loss: the peer knows, or is still there.
pub(super) fn connection_lost(reason: &CloseReason) -> bool {
    match reason {
        CloseReason::Stale
        | CloseReason::Transport { .. }
        | CloseReason::TransportClosed { .. } => true,
        CloseReason::PeerBye { .. }
        | CloseReason::LocalOverload { .. }
        | CloseReason::Violation { .. }
        | CloseReason::LocalBye { .. }
        | CloseReason::LocalClose { .. } => false,
    }
}

pub(super) fn classify_close(reason: &CloseReason, carrier: CarrierKind) -> SessionCloseClass {
    match reason {
        CloseReason::LocalOverload { queue } => {
            tracing::warn!(target: "runtime", queue,
                "federation session closed due to local receiver overload");
            SessionCloseClass::Partition
        }
        // A local close is classified by the bye we meant to send, whether or
        // not it reached the peer: the class describes why we ended it.
        CloseReason::LocalBye { code }
        | CloseReason::LocalClose { code }
        | CloseReason::PeerBye { code }
            if code == SHUTDOWN_BYE =>
        {
            SessionCloseClass::Graceful
        }
        CloseReason::TransportClosed { code: Some(4000) } => match carrier {
            CarrierKind::RelayWs => SessionCloseClass::Dormant,
            CarrierKind::Tcp => {
                unreachable!("TCP sessions cannot carry WebSocket dormant close code 4000")
            }
        },
        CloseReason::TransportClosed { code: Some(code) }
            if carrier == CarrierKind::RelayWs
                && cortexkit_fed_client::renewal::TerminalReason::from_close_code(*code)
                    .is_some() =>
        {
            SessionCloseClass::Dormant
        }
        CloseReason::LocalBye { code }
        | CloseReason::LocalClose { code }
        | CloseReason::PeerBye { code }
            if code == FED_REKEY_BYE || code == FED_REKEY_NEEDED_BYE =>
        {
            SessionCloseClass::Rotation
        }
        _ => SessionCloseClass::Partition,
    }
}

pub(super) fn activation_recovery_for_next_session(
    has_connected_before: bool,
) -> ActivationRecovery {
    if has_connected_before {
        ActivationRecovery::SynchronousReconnect
    } else {
        ActivationRecovery::Background
    }
}

pub(super) fn activation_recovery_for_state(
    has_connected_before: bool,
    durable_unsettled: bool,
    sentinel_present: bool,
    obligations_clear: bool,
) -> ActivationRecovery {
    if durable_unsettled || sentinel_present || !obligations_clear {
        ActivationRecovery::SynchronousReconnect
    } else {
        activation_recovery_for_next_session(has_connected_before)
    }
}

pub(super) fn dormant_reconnect_recovery_mode(
    previous_ledger_epoch: &str,
    negotiated: &NegotiatedSession,
) -> ActivationRecovery {
    if negotiated.peer_ledger_epoch == previous_ledger_epoch {
        ActivationRecovery::SynchronousDormant
    } else {
        // A new epoch must classify old rows ambiguous before fresh traffic starts.
        ActivationRecovery::SynchronousReconnect
    }
}

/// The features a session runs with, derived exactly as the runtime decides
/// them. effects-v2 is listed only when effects-v1 is too, because the
/// runtime treats v2 without v1 as not negotiated (fed-wire §6).
pub(super) fn settled_features(negotiated: &NegotiatedSession) -> Vec<&'static str> {
    let mut features = Vec::new();
    if negotiated.peer_supports_mgmt() {
        features.push(FEATURE_MGMT_V1);
    }
    if negotiated.peer_supports_effects() {
        features.push(FEATURE_EFFECTS_V1);
    }
    if negotiated.peer_supports_effects_v2() {
        features.push(FEATURE_EFFECTS_V2);
    }
    if negotiated.peer_supports_subscriptions() {
        features.push(fed_core::session::FEATURE_SUBSCRIBE_V1);
    }
    if negotiated.peer_supports_framed_calls() {
        features.push(fed_core::session::FEATURE_FRAMED_CALLS_V1);
    }
    if negotiated.peer_supports_echo() {
        features.push(fed_core::session::FEATURE_ECHO_V1);
    }
    if negotiated.peer_supports_on_behalf() {
        features.push(fed_core::session::FEATURE_ON_BEHALF_V1);
    }
    if negotiated.peer_supports_call_origin() {
        features.push(fed_core::session::FEATURE_CALL_ORIGIN_V1);
    }
    if negotiated.peer_supports_leaf_bridge() {
        features.push(fed_core::session::FEATURE_LEAF_BRIDGE_V1);
    }
    if negotiated.peer_supports_remote_pairing() {
        features.push(fed_core::remote_pair::FEATURE);
    }
    if negotiated.peer_supports_approval_key() {
        features.push(fed_core::approval_key::FEATURE);
    }
    if negotiated.peer_supports_rsa_approval_key() {
        features.push(fed_core::approval_key::RSA_FEATURE);
    }
    if negotiated.peer_supports_own_app_key() {
        features.push(fed_core::approval_key::OWN_APP_FEATURE);
    }
    if negotiated.peer_supports_introductions() {
        features.push(fed_core::introduce::FEATURE);
    }
    if negotiated.peer_supports_introduction_added() {
        features.push(fed_core::introduce::ADDED_FEATURE);
    }
    features
}

/// Keep the offers alongside the outcome so a missing feature can be traced
/// to the side that omitted it, even when negotiation filters the peer's list.
/// `hello_ms` counts from when the authenticated connection reached the peer's
/// manager, so it has no part of the dial or the handshake.
pub(super) fn log_settled_hello(
    peer: &Peer,
    negotiated: &NegotiatedSession,
    ours: &HelloParams,
    remote_endpoint: &RemoteEndpoint,
    hello_ms: u64,
) {
    let display_features = |features: &[String]| -> Vec<String> {
        features
            .iter()
            .map(|feature| fed_core::pairing::display_safe(feature))
            .collect()
    };
    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
        name = %fed_core::pairing::display_safe(&peer.name),
        features = %settled_features(negotiated).join(", "), address = %remote_endpoint,
        attempt_id = ours.connection_attempt_id.as_deref(),
        peer_attempt_id = negotiated.peer_connection_attempt_id.as_deref(),
        is_quantum_safe = negotiated.quantum_safe, hello_ms,
        app_version = negotiated.peer_app_version.as_ref().map(|named| named.version()),
        app_build_version = negotiated.peer_app_version.as_ref().map(|named| named.build()),
        offered_features = ?display_features(&ours.features),
        peer_offered_features = ?display_features(&negotiated.peer_offered_features),
        "the hello with a peer settled the features of the session");
}

fn log_early_close(peer: &Peer, reason: &CloseReason) {
    tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(), name = %peer.name,
        reason = close_kind(reason), detail = ?reason,
        "session with a peer closed before startup barrier completed");
}

/// Why a session closed, in one word for a public problem report. The full
/// reason can hold text that the peer sent, so it stays in the local log.
pub(super) fn close_kind(reason: &CloseReason) -> &'static str {
    match reason {
        CloseReason::PeerBye { .. } => "peer_bye",
        CloseReason::Stale => "stale",
        CloseReason::LocalOverload { .. } => "local_overload",
        CloseReason::Violation { .. } => "violation",
        CloseReason::TransportClosed { .. } => "transport_closed",
        CloseReason::Transport { .. } => "transport_failed",
        CloseReason::LocalBye { .. } => "local_bye",
        CloseReason::LocalClose { .. } => "local_close",
    }
}

/// Record a closing `bye` that did not reach the peer. The session is closing
/// regardless, so the failure changes nothing but the log.
pub(super) fn log_undelivered_bye(peer_name: &str, sent: Result<(), ByeSendError>) {
    if let Err(error) = sent {
        tracing::debug!(target: "runtime", name = peer_name, %error, "bye to a peer not delivered");
    }
}

impl StartupBufferBudget {
    pub(super) fn new(byte_limit: u64) -> Self {
        Self {
            retained_body_bytes: AtomicU64::new(0),
            byte_limit,
        }
    }

    pub(super) fn try_reserve(&self, body_bytes: u64) -> bool {
        self.retained_body_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(body_bytes)
                    .filter(|total| *total <= self.byte_limit)
            })
            .is_ok()
    }

    /// Saturates at zero instead of panicking: this runs from
    /// `StartupEventQueue::drop`, where a panic during an unwind would abort
    /// the process. An underflow means the accounting has a bug, so it is
    /// logged; the budget then errs towards admitting more startup bytes,
    /// which is bounded by the per-session limits.
    pub(super) fn release(&self, body_bytes: u64) {
        if body_bytes == 0 {
            return;
        }
        let previous = self
            .retained_body_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(body_bytes))
            })
            .unwrap_or_else(|current| current);
        if previous < body_bytes {
            tracing::error!(target: "runtime", released_bytes = body_bytes,
                retained_bytes = previous,
                "startup buffer aggregate accounting underflow: more bytes released than retained");
        }
    }

    #[cfg(test)]
    pub(super) fn retained_body_bytes(&self) -> u64 {
        self.retained_body_bytes.load(Ordering::Acquire)
    }
}

impl Default for StartupBufferPolicy {
    fn default() -> Self {
        Self {
            event_limit: STARTUP_BUFFER_EVENT_LIMIT,
            session_byte_limit: STARTUP_BUFFER_SESSION_BYTE_LIMIT,
        }
    }
}

impl StartupEventQueue {
    pub(super) fn with_policy(
        policy: StartupBufferPolicy,
        aggregate: Arc<StartupBufferBudget>,
    ) -> Self {
        Self {
            events: VecDeque::new(),
            retained_body_bytes: 0,
            policy,
            aggregate,
        }
    }

    fn event_body_bytes(event: &SessionEvent) -> u64 {
        match event {
            SessionEvent::Frame(frame)
            | SessionEvent::CatalogFrame { frame, .. }
            | SessionEvent::ShareFrame { frame, .. } => {
                u64::try_from(frame.body.len()).unwrap_or(u64::MAX)
            }
            SessionEvent::Keepalive { .. }
            | SessionEvent::Closed(_)
            | SessionEvent::RekeyDue { .. } => 0,
            SessionEvent::SessionAssertion { assertion } => {
                u64::try_from(assertion.len()).unwrap_or(u64::MAX)
            }
            SessionEvent::AndroidSessionSignature { signature } => {
                u64::try_from(signature.len()).unwrap_or(u64::MAX)
            }
        }
    }

    pub(super) fn try_push(&mut self, event: SessionEvent) -> Result<(), StartupBufferOverflow> {
        // Every error occurs before queue ownership. The rejected event is dropped
        // with its catalog credit, and the caller closes the session fail-closed.
        if self.events.len() >= self.policy.event_limit {
            return Err(StartupBufferOverflow::EventCount);
        }
        let body_bytes = Self::event_body_bytes(&event);
        let retained_body_bytes = self
            .retained_body_bytes
            .checked_add(body_bytes)
            .filter(|total| *total <= self.policy.session_byte_limit)
            .ok_or(StartupBufferOverflow::SessionBytes)?;
        if !self.aggregate.try_reserve(body_bytes) {
            return Err(StartupBufferOverflow::ProcessBytes);
        }
        self.events.push_back(event);
        self.retained_body_bytes = retained_body_bytes;
        // The startup budgets now own the body bytes. Only after both charges
        // succeed may the transport credit be released to unblock the duplex pump.
        if let Some(SessionEvent::CatalogFrame { credit, .. }) = self.events.back_mut() {
            credit.release_for_startup_buffer();
        }
        Ok(())
    }

    fn front_catalog_reacquirer(&self) -> Option<(usize, CatalogCreditReacquirer)> {
        let SessionEvent::CatalogFrame { frame, credit } = self.events.front()? else {
            return None;
        };
        credit
            .reacquirer_if_released()
            .map(|reacquirer| (frame.body.len(), reacquirer))
    }

    fn install_front_catalog_credit(&mut self, credit: CatalogCredit) {
        let Some(SessionEvent::CatalogFrame {
            credit: front_credit,
            ..
        }) = self.events.front_mut()
        else {
            panic!("catalog credit restored without a buffered catalog");
        };
        debug_assert!(!front_credit.is_held());
        *front_credit = credit;
    }

    pub(super) fn pop_front(&mut self) -> Option<SessionEvent> {
        let event = self.events.pop_front()?;
        debug_assert!(
            !matches!(&event, SessionEvent::CatalogFrame { credit, .. } if !credit.is_held()),
            "buffered catalog left startup accounting without reacquiring its credit"
        );
        let body_bytes = Self::event_body_bytes(&event);
        self.retained_body_bytes = self.retained_body_bytes.saturating_sub(body_bytes);
        self.aggregate.release(body_bytes);
        Some(event)
    }

    fn clear(&mut self) {
        self.events.clear();
        let retained_body_bytes = std::mem::take(&mut self.retained_body_bytes);
        self.aggregate.release(retained_body_bytes);
    }
}

impl Drop for StartupEventQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

// Even a clean first connection awaits store bookkeeping before serving
// admission opens, so every activation gets a barrier, whatever its recovery
// mode. Buffer ordinary frames until that work and activation finish; hello
// completion alone must not allow calls to hit the still-closed gate.
pub(super) fn activation_startup_barrier(
    pending_status: PendingStatusQueries,
) -> (oneshot::Sender<()>, StartupBarrier) {
    let (tx, rx) = oneshot::channel();
    (
        tx,
        StartupBarrier {
            done: rx,
            pending_status,
        },
    )
}

impl EffectStatusLimiter {
    pub(super) fn new() -> Self {
        Self {
            outstanding: 0,
            tokens: EFFECT_STATUS_RATE_BURST,
            last_refill: Instant::now(),
            rate_limited_once: false,
        }
    }

    pub(super) fn admit(&mut self, n: usize) -> EffectStatusAdmission {
        self.admit_at(n, Instant::now())
    }

    pub(super) fn admit_at(&mut self, n: usize, now: Instant) -> EffectStatusAdmission {
        self.refill_at(now);
        // Only a query the bucket can pay for re-arms the busy reply. A list
        // is charged one token per effect, so re-arming on any refill would
        // answer an underfunded list `busy` on every attempt and never reach
        // the drop that follows the first over-rate reply.
        let affordable = self.tokens >= n as f64;
        if affordable {
            self.rate_limited_once = false;
        }
        if self.outstanding >= EFFECT_STATUS_CONCURRENT_LIMIT {
            return EffectStatusAdmission::Busy;
        }
        if affordable {
            self.tokens -= n as f64;
            self.outstanding += 1;
            return EffectStatusAdmission::Admit;
        }
        if self.rate_limited_once {
            EffectStatusAdmission::Drop
        } else {
            self.rate_limited_once = true;
            EffectStatusAdmission::Busy
        }
    }

    pub(super) fn finish(&mut self) {
        self.outstanding = self.outstanding.saturating_sub(1);
    }

    fn refill_at(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens =
            (self.tokens + elapsed * EFFECT_STATUS_RATE_PER_SECOND).min(EFFECT_STATUS_RATE_BURST);
    }
}

impl Drop for OutboundRegistration {
    fn drop(&mut self) {
        // The local caller is gone, so nobody will read this entry's reply channel:
        // remove it. A mutating call's durable send_log row is not affected; its
        // MutationGuard hands that row to recovery, which settles it from the peer's
        // ledger and never replies through this channel.
        if let Ok(mut outbound) = self.outbound.try_lock() {
            outbound.remove(&self.effect);
        } else {
            let outbound = Arc::clone(&self.outbound);
            let effect = self.effect.clone();
            tokio::spawn(async move {
                outbound.lock().await.remove(&effect);
            });
        }
    }
}

impl RecoveryOwner {
    pub(crate) fn matches_peer(&self, peer_fp: &str) -> bool {
        self.peer_fp == peer_fp
    }

    pub(crate) fn effects(&self) -> Vec<EffectRef> {
        self.admission.recovery_effects()
    }

    pub(crate) fn resolve_vacuous(&self, effect: &EffectRef) {
        if self.admission.owns_recovery(effect) {
            self.admission.resolve_recovery(effect);
        }
    }

    pub(crate) fn poison_epoch(&self, epoch: &str) {
        self.admission.poison_epoch(epoch);
    }

    pub(crate) async fn deliver(&self, effect: &EffectRef, settlement: RecoverySettlement) {
        if !self.admission.owns_recovery(effect) {
            return;
        }
        let waiter = {
            let mut outbound = self.outbound.lock().await;
            match outbound.remove(effect) {
                Some(waiter) if waiter.peer_fp == self.peer_fp => Some(waiter),
                Some(waiter) => {
                    outbound.insert(effect.clone(), waiter);
                    return;
                }
                None => None,
            }
        };
        // Recovery owns and disarms the obligation before making completion observable.
        self.admission.resolve_recovery(effect);
        if let Some(waiter) = waiter {
            let _ = waiter.reply.send(OutboundReply::Recovery(settlement));
        }
    }
}

pub(crate) fn stamped_peer_harness(peer: &Peer, entry: Option<&RosterEntry>) -> String {
    device_class_harness(entry.and_then(|entry| entry.device_class), &peer.public_key)
}

/// The harness a peer's calls carry on their local route: `fed-<class>:` and the
/// peer's fed-wire fingerprint. Local modules gate user authority on the exact
/// `fed-phone:` prefix, and their tests pin these bytes through
/// `test-vectors/device-class-harness/`, so changing this format breaks them.
pub(super) fn device_class_harness(class: Option<DeviceClass>, key: &PublicKey) -> String {
    let (class, fingerprint) = device_class_identity(class, key);
    format!("fed-{class}:{fingerprint}")
}

/// Keep local approval identities byte-identical to the peer route stamp.
pub(crate) fn device_class_identity(
    class: Option<DeviceClass>,
    key: &PublicKey,
) -> (&'static str, String) {
    (
        class.map_or("unknown", DeviceClass::as_str),
        key.fingerprint(),
    )
}

/// The deduplication key of the last catalog snapshot a session sent; see
/// `PeerSession::sent_catalog_key`.
pub(super) type SentCatalogKey = ((u64, u64, u64), bool, bool, bool, bool, bool);

pub(super) struct SentCatalog {
    key: SentCatalogKey,
    authority_generation: u64,
    projection: [u8; 32],
    suppressed: bool,
    offer: SentOffer,
}

pub(super) fn peer_bind_identity(
    peer: &Peer,
    admission: Arc<PeerAdmission>,
    release_build: Arc<ReleaseProof>,
) -> Arc<dyn Fn() -> subc_protocol::BindIdentity + Send + Sync> {
    let peer = peer.clone();
    Arc::new(move || {
        // The roster poller publishes ceremony and backfill changes into this
        // admission cache. Calls never open SQLite to choose their identity.
        let identity = subc_protocol::BindIdentity::new(
            super::stamped_peer_harness(&peer, admission.roster_entry().as_ref()),
            peer.bind_identity.session.clone(),
        );
        with_release_build_claim(identity, &release_build)
    })
}

/// The opener's release claim (fed-wire §3.6.1, subc-protocol
/// `BindIdentity::build_class`): only a phone peer's stamped harness on a
/// session whose own release-build proof (App Attest or Android Key
/// Attestation) verified stamps it. The proof belongs to that session alone (a new session starts unverified), and the class comes
/// from the live roster entry through the stamped harness, so a
/// reclassification away from phone stops stamping at once. Kept outside
/// `peer_bind_identity`, which must never touch a harness field itself.
fn with_release_build_claim(
    mut identity: subc_protocol::BindIdentity,
    release_build: &ReleaseProof,
) -> subc_protocol::BindIdentity {
    if identity.harness.starts_with("fed-phone:") && release_build.level().carries_mark() {
        identity.build_class = Some(subc_protocol::BUILD_CLASS_PRODUCTION.to_string());
    }
    identity
}

/// The bind identity of a share session's route: the same harness stamp as
/// the app session's calls with a distinct session value, so a share call
/// never travels on the app session's cached route. Without the suffix the
/// two would share one SDK managed-route key, and the build-class rebind
/// would close the app's verified route on every share call (and the app's
/// next call would close the share's right back). A share session never
/// stamps a release claim: fed-wire §3.6.1 gives `build_class` only to an
/// ordinary session's first-frame assertion, and an assertion on a share
/// session is ignored — so the proof below stays empty and the bind is
/// class-free on every class of peer.
pub(super) fn share_bind_identity(
    peer: &Peer,
    admission: Arc<PeerAdmission>,
) -> Arc<dyn Fn() -> subc_protocol::BindIdentity + Send + Sync> {
    let calls = peer_bind_identity(peer, admission, Arc::default());
    Arc::new(move || {
        let mut identity = calls();
        identity
            .session
            .push_str(crate::subscription::SHARE_ROUTE_SESSION_SUFFIX);
        identity
    })
}

/// The bind identity of a peer's watch route: the same harness stamp as its
/// forwarded calls (see [`peer_bind_identity`]) with a distinct session value,
/// so held subscriptions get their own route and never take the call route's
/// flow-control credits.
pub(super) fn watch_bind_identity(
    peer: &Peer,
    admission: Arc<PeerAdmission>,
    release_build: Arc<ReleaseProof>,
) -> Arc<dyn Fn() -> subc_protocol::BindIdentity + Send + Sync> {
    let calls = peer_bind_identity(peer, admission, release_build);
    Arc::new(move || {
        let mut identity = calls();
        identity
            .session
            .push_str(crate::subscription::WATCH_ROUTE_SESSION_SUFFIX);
        identity
    })
}

impl PeerSession {
    pub(super) fn peer(&self) -> &Peer {
        &self.peer
    }

    pub(super) fn serving_admission(
        &self,
        reachability: Arc<LedgerReachability>,
    ) -> Arc<dyn EffectAdmission> {
        let peer = self.peer();
        if self.negotiated.peer_supports_effects() {
            self.shared.health.set_ledger_capacity_for_peer(
                peer.public_key,
                &peer.name,
                self.shared.live_settings().map_or(
                    (
                        peer.max_ledger_rows_per_peer,
                        peer.max_ledger_bytes_per_peer,
                    ),
                    |live| {
                        (
                            live.max_ledger_rows_per_peer,
                            live.max_ledger_bytes_per_peer,
                        )
                    },
                ),
                self.negotiated.peer_max_body_bytes,
                peer.max_in_flight,
            );
            Arc::new(
                LedgerAdmission::with_reachability(
                    Arc::clone(&self.shared.store),
                    peer.public_key,
                    peer.max_ledger_rows_per_peer,
                    peer.max_ledger_bytes_per_peer,
                    reachability,
                    Arc::clone(&self.link.effect_registry),
                )
                .with_settings(self.shared.settings.clone())
                .with_quota_observer(
                    self.shared
                        .health
                        .ledger_quota_observer(peer.public_key, &peer.name),
                ),
            )
        } else {
            Arc::new(RingAdmission::with_ledger(
                Arc::clone(&self.shared.store),
                Arc::clone(&self.link.effect_registry),
            ))
        }
    }

    #[cfg(test)]
    pub(super) async fn run(self, events: mpsc::Receiver<SessionEvent>) -> CloseReason {
        let (tx, _rx) = mpsc::channel(1);
        self.run_with_notice(events, tx).await
    }

    pub(super) async fn run_with_notice(
        mut self,
        mut events: mpsc::Receiver<SessionEvent>,
        notice_tx: mpsc::Sender<SessionNotice>,
    ) -> CloseReason {
        self.pairing_ended = self
            .remote_pairing
            .as_ref()
            .map(|control| control.ended.clone());
        let _remote_pairing = self.remote_pairing.as_ref().and_then(|control| {
            let hub = self.shared.remote_pairing.get()?;
            hub.register(control.clone())
                .then(|| control.ended.clone().drop_guard())
        });
        if _remote_pairing.is_none() {
            self.remote_pairing = None;
        }
        let _watches = WatchRegistration::new(
            &self.link.session,
            self.admission_generation,
            self.handle.clone(),
            &self.negotiated,
        );
        #[cfg(test)]
        {
            *self
                .session_loop_task_id
                .lock()
                .expect("session task-id lock poisoned") = Some(tokio::task::id());
        }
        let startup_barrier = self.startup_barrier.take();
        let mut catalog_rx = self.shared.catalog_tx.subscribe();
        let mut remote_pairing_rx = self
            .shared
            .store
            .management_signals
            .subscribe_remote_pairing();
        let mut durable_roster_rx = self
            .shared
            .store
            .management_signals
            .subscribe_durable_roster();
        let peer = self.peer();
        let fingerprint = peer.public_key.fingerprint();
        let batch_offers = || {
            self.shared.remote_pairing.get().map(|hub| {
                crate::remote_pairing_batch::PeerOffers::new(
                    hub.clone(),
                    peer.public_key,
                    self.handshake_hash,
                )
            })
        };
        if let Some(offers) = batch_offers() {
            self.subscriptions.set_batch_offers(offers);
        }
        let phone_management = phone_management::PhoneManagement::for_session(&self);
        if self.negotiated.peer_supports_subscriptions() {
            if let Some(service) = phone_management.clone() {
                self.subscriptions.set_phone_management(service);
            }
        }
        let mut close_reason: CloseReason;

        // Serving side: the forwarder for this peer's inbound calls.
        let (fwd_out_tx, mut fwd_out_rx) = forwarder_output_channel();
        let approver_offer_session = CancellationToken::new();
        let _offer_session_guard = approver_offer_session.clone().drop_guard();
        let dispatch = Arc::new(
            PeerDispatch::with_identity_provider(
                Arc::clone(&self.shared.dispatch),
                peer_bind_identity(
                    peer,
                    Arc::clone(&self.link.admission),
                    Arc::clone(&self.release_build),
                ),
            )
            .with_federated_peer(peer.public_key)
            .with_release_proof(&self.release_build)
            .with_pairing_counter(self.pairing_counter)
            .with_phone_management(phone_management)
            .with_approver_offer_session(approver_offer_session.clone())
            .with_batch_offers(batch_offers())
            .with_own_declared_operations(declared_operations::OwnDeclaredOperations::new(
                &self.shared,
                peer.public_key,
                &self.link.admission,
                self.admission_generation,
                &self.release_build,
            ))
            .with_peer_name(&peer.name),
        );
        let reachability = Arc::new(LedgerReachability::new(
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
        ));
        let retention = Arc::new(
            LedgerRetention::with_reachability(
                Arc::clone(&self.shared.store),
                fingerprint.clone(),
                peer.ledger_retention_grace_ms,
                Arc::clone(&reachability),
            )
            .with_settings(self.shared.settings.clone()),
        );
        let admission = self.serving_admission(Arc::clone(&reachability));
        let forwarder = Forwarder::with_execution_budget_and_authority(
            dispatch,
            admission,
            Arc::clone(&self.shared.store),
            fingerprint.clone(),
            Arc::clone(&self.link.execution_budget),
            Duration::from_millis(peer.ledger_dispatch_max_ms),
            self.negotiated.peer_supports_effects(),
            self.negotiated.peer_max_body_bytes,
            Some(Arc::clone(&self.link.admission)),
            catalog_rx.clone(),
            fwd_out_tx,
        )
        .with_serving_drain(Arc::clone(self.shared.health.serving_drain()))
        .with_quantum_safe_link(self.negotiated.quantum_safe);
        #[cfg(test)]
        let forwarder =
            forwarder.with_output_attempt_order(Arc::clone(&self.forwarder_output_attempt_order));
        let forwarder = Arc::new(forwarder);
        #[cfg(test)]
        if let Some(wait) = self
            .inline_forwarder_output_wait
            .lock()
            .expect("inline forwarder output wait lock poisoned")
            .take()
        {
            forwarder.install_inline_output_wait(wait);
        }

        let mut state = PeerSessionState::Active;
        let mut buffered_events = StartupEventQueue::with_policy(
            self.startup_buffer_policy,
            Arc::clone(&self.shared.startup_buffer_budget),
        );
        if let Some(barrier) = startup_barrier {
            if let Some(reason) = self
                .wait_for_startup_barrier(&mut events, &mut buffered_events, barrier, &catalog_rx)
                .await
            {
                self.retire_remote_pairing();
                retention.close_reachable_time_async().await;
                forwarder.shutdown();
                return reason;
            }
        }

        // A newly established peer reads the retained value explicitly because
        // watch::Receiver::changed does not report values published before subscribe.
        let mut last_sent_catalog: Option<SentCatalog> = None;
        let initial_catalog = catalog_rx.borrow_and_update().clone();
        if let Some(reason) = self
            .handle_catalog_value(initial_catalog, &mut last_sent_catalog)
            .await
        {
            Self::await_driver_closed(&mut events).await;
            self.retire_remote_pairing();
            retention.close_reachable_time_async().await;
            forwarder.shutdown();
            return reason;
        }

        let mut catalog_open = true;
        // Polled beside the frames, not awaited between them: it waits for the
        // store's writer.
        let retention_upkeep = Arc::clone(&retention).maintain();
        tokio::pin!(retention_upkeep);
        let mut prune_tick =
            tokio::time::interval(Duration::from_millis(peer.keepalive_interval_ms));
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Authority changes are published with `notify_waiters`, which wakes only
        // a future that is already registered. This loop awaits snapshot builds
        // and store work between selects, so a fresh `notified()` per iteration
        // would miss a change published during that work until the next prune
        // tick. Keep one enabled future across iterations and re-arm it before
        // acting on each wake.
        let authority_changed = self.link.admission.catalog_authority_changed.notified();
        tokio::pin!(authority_changed);
        authority_changed.as_mut().enable();

        loop {
            if state == PeerSessionState::Closing {
                approver_offer_session.cancel();
                buffered_events.clear();
            }
            // During startup, replay processes one buffered event per loop. Drain
            // queued forwarder outputs first; otherwise an immediate refusal could
            // fill the bounded output channel, which only this task consumes.
            while let Ok(out) = fwd_out_rx.try_recv() {
                self.send_forwarder_output(out).await;
            }
            match self
                .pop_buffered_event(&mut events, &mut buffered_events, &catalog_rx)
                .await
            {
                Ok(Some(event)) => {
                    if let Some(reason) = self
                        .handle_session_event(
                            Some(event),
                            &forwarder,
                            &retention,
                            &mut fwd_out_rx,
                            &mut state,
                            Some(&notice_tx),
                        )
                        .await
                    {
                        close_reason = reason;
                        break;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(reason) => {
                    close_reason = reason;
                    break;
                }
            }
            tokio::select! {
                event = events.recv() => {
                    if matches!(event, None | Some(SessionEvent::Closed(_))) {
                        approver_offer_session.cancel();
                    }
                    if let Some(reason) = self
                        .handle_session_event(
                            event,
                            &forwarder,
                            &retention,
                            &mut fwd_out_rx,
                            &mut state,
                            Some(&notice_tx),
                        )
                        .await
                    {
                        close_reason = reason;
                        break;
                    }
                }
                // Serving side → wire: forwarder terminals.
                Some(out) = fwd_out_rx.recv() => {
                    self.send_forwarder_output(out).await;
                }
                changed = catalog_rx.changed(), if catalog_open => {
                    let catalog = match changed {
                        Ok(()) => catalog_rx.borrow_and_update().clone(),
                        Err(_) => {
                            // Sender closure is benign. Consume the final retained
                            // value once, then leave catalog updates disabled while
                            // the session continues until its own shutdown signal.
                            catalog_open = false;
                            catalog_rx.borrow().clone()
                        }
                    };
                    if let Some(reason) = self
                        .handle_catalog_value(catalog, &mut last_sent_catalog)
                        .await
                    {
                        approver_offer_session.cancel();
                        Self::await_driver_closed(&mut events).await;
                        close_reason = reason;
                        break;
                    }
                }
                Ok(()) = remote_pairing_rx.changed() => {
                    self.link.admission.catalog_authority_changed.notify_waiters();
                }
                Ok(()) = durable_roster_rx.changed() => {
                    self.link.admission.catalog_authority_changed.notify_waiters();
                }
                () = &mut authority_changed => {
                    authority_changed.set(self.link.admission.catalog_authority_changed.notified());
                    authority_changed.as_mut().enable();
                    let catalog = { catalog_rx.borrow().clone() };
                    if let Some(Ok(catalog)) = catalog {
                        self.send_snapshot(&catalog, &mut last_sent_catalog).await;
                    }
                }
                _ = prune_tick.tick() => {
                    let catalog = { catalog_rx.borrow().clone() };
                    if let Some(Ok(catalog)) = catalog {
                        self.send_snapshot(&catalog, &mut last_sent_catalog).await;
                    }
                }
                () = &mut retention_upkeep => {}
                () = self.session_fence.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: "fed_admission_fenced".to_string(),
                    };
                    break;
                }
                () = self.tombstone_token.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: RECIPIENT_TOMBSTONED_BYE.to_string(),
                    };
                    break;
                }
                () = self.membership_token.cancelled() => {
                    close_reason = CloseReason::LocalBye {
                        code: FED_SUSPENDED_BYE.to_string()
                    };
                    break;
                }
                () = self.shared.shutdown.cancelled() => {
                    approver_offer_session.cancel();
                    close_reason = self.shutdown_close_reason(&catalog_rx).await;
                    Self::await_driver_closed(&mut events).await;
                    break;
                }
            }
        }

        // Calls recorded for replay may finish after the session closes, but can no longer offer keys.
        approver_offer_session.cancel();
        self.retire_remote_pairing();
        // Refusals and replays the loop already answered wait on the audit
        // queue for their rows; write those and send their frames before the
        // session winds down.
        self.flush_audited_forwarder_outputs(&forwarder, &mut fwd_out_rx)
            .await;
        // A soft membership close keeps admitted serving dispatches alive and
        // consumes their bounded output queue until each terminal reaches the
        // session command channel. Hard fences retain the immediate shutdown path.
        let membership_drain = self.link.admission.soft_membership_refused();
        if membership_drain {
            self.status_holds.answer_now();
        } else {
            self.status_holds.end();
        }
        if membership_drain {
            // Tokio's clock, the same one `sleep(remaining)` inside the drain
            // waits on. Mixing a std deadline with a tokio sleep is equivalent
            // in production but lets the two clocks disagree under a paused
            // test clock, which made the drain's deadline test measure wall
            // time and fail under load.
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(peer.ledger_dispatch_max_ms)
                + Duration::from_millis(fed_core::rdv::DRAIN_SETTLE_BUDGET_MS);
            let drain_close_reason = self
                .drain_forwarder_outputs_until(&forwarder, &mut fwd_out_rx, &mut events, deadline)
                .await;

            // ConnectionManager queues the suspension BYE after its matching
            // drain. Keep the event owner alive until the driver has written it;
            // otherwise the session wrapper could abort the driver after handoff.
            if let Some(reason) = drain_close_reason {
                close_reason = reason;
            } else {
                while let Some(event) = events.recv().await {
                    if let SessionEvent::Closed(reason) = event {
                        close_reason = reason;
                        break;
                    }
                }
            }
        } else if !matches!(&close_reason, CloseReason::LocalBye { code } | CloseReason::LocalClose { code } | CloseReason::PeerBye { code } if code == FED_REKEY_BYE || code == FED_REKEY_NEEDED_BYE)
        {
            forwarder.shutdown();
        }
        // Reachability and provider teardown remain per-session; peer-link origin
        // state is torn down by ConnectionManager after it classifies the close.
        retention.close_reachable_time_async().await;
        // The session can carry no more frames: release every subscription's
        // module side and record its end as `session_closed`.
        self.subscriptions
            .close_session(connection_lost(&close_reason))
            .await;
        self.log_missing_session_assertion().await;
        #[cfg(test)]
        {
            *self
                .session_close_task_id
                .lock()
                .expect("session close task-id lock poisoned") = Some(tokio::task::id());
        }
        close_reason
    }

    async fn enqueue_inline_forwarder_output(
        &self,
        forwarder: &Forwarder<PeerDispatch>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
        output: OutboundCallFrame,
    ) {
        let output_sender = forwarder.output_sender();
        #[cfg(test)]
        for queued in std::mem::take(
            &mut *self
                .inline_forwarder_output_prefill
                .lock()
                .expect("inline forwarder output prefill lock poisoned"),
        ) {
            output_sender
                .try_send(queued)
                .expect("inline output test prefill must fit the bounded queue");
        }
        if output.needs_audit() {
            self.queue_audited_forwarder_output(forwarder, outputs, output)
                .await;
            return;
        }
        self.reserve_while_draining(output_sender, outputs)
            .await
            .expect("forwarder output receiver is owned by the active session")
            .send(output);
    }

    /// Queue a terminal whose audit row must be written first on the
    /// forwarder's audit queue. The queue writes the row, then hands the frame
    /// back through `outputs`, so the frame loop never waits for the store.
    async fn queue_audited_forwarder_output(
        &self,
        forwarder: &Forwarder<PeerDispatch>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
        output: OutboundCallFrame,
    ) {
        self.reserve_while_draining(forwarder.audited_output_sender(), outputs)
            .await
            .expect("the audit queue runs while the forwarder holds its sender")
            .send(AuditJob::Terminal(output));
    }

    /// Wait for room on a bounded queue whose consumer may itself be waiting
    /// for this task to drain `outputs`, sending queued outputs meanwhile.
    async fn reserve_while_draining<T>(
        &self,
        sender: mpsc::Sender<T>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    ) -> Result<mpsc::OwnedPermit<T>, mpsc::error::SendError<()>> {
        let reservation = sender.reserve_owned();
        tokio::pin!(reservation);
        loop {
            tokio::select! {
                biased;
                permit = &mut reservation => return permit,
                Some(queued) = outputs.recv() => self.send_forwarder_output(queued).await,
            }
        }
    }

    /// Wait until every audited terminal queued so far has its row written
    /// and its frame sent. The session runs this as it closes, so rows queued
    /// by its last calls are written and their frames go out before the close.
    pub(super) async fn flush_audited_forwarder_outputs(
        &self,
        forwarder: &Forwarder<PeerDispatch>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    ) {
        let Some(queue) = forwarder.started_audit_queue() else {
            return;
        };
        let (done, flushed) = tokio::sync::oneshot::channel();
        if let Ok(permit) = self.reserve_while_draining(queue, outputs).await {
            permit.send(AuditJob::Flush(done));
            tokio::pin!(flushed);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut flushed => break,
                    Some(queued) = outputs.recv() => self.send_forwarder_output(queued).await,
                }
            }
        }
        while let Ok(queued) = outputs.try_recv() {
            self.send_forwarder_output(queued).await;
        }
    }

    pub(super) async fn send_forwarder_output(&self, out: OutboundCallFrame) {
        #[cfg(test)]
        {
            let wait = self
                .forwarder_output_wait
                .lock()
                .expect("forwarder output wait lock poisoned")
                .take();
            if let Some(wait) = wait {
                let _ = wait.entered.send(());
                let _ = wait.release.await;
            }
        }

        let OutboundCallFrame {
            effect,
            kind,
            body,
            binary,
            body_omitted,
            wire_handoff,
            pending_audit,
        } = out;
        if let Some(event) = pending_audit {
            // Every audited terminal should come through the forwarder's audit
            // queue, which has written its row by now. A frame that reaches
            // here still carrying one gets its row written first, so no path
            // can send a terminal ahead of its audit row.
            let store = Arc::clone(&self.shared.store);
            match crate::blocking::run_blocking("forwarder audit append", move || {
                store.append_audit(&event)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::error!(target: "runtime", %error, "audit append failed")
                }
                Err(error) => {
                    tracing::error!(target: "runtime", %error, "audit append task failed")
                }
            }
        }
        if body.len() as u64 > self.negotiated.peer_max_body_bytes {
            tracing::error!(target: "runtime", body_bytes = body.len(),
                body_cap_bytes = self.negotiated.peer_max_body_bytes, effect_id = %effect,
                "the answer to a call is above the body cap of the peer");
        }
        let header = call_frame_header(
            &effect.incarnation,
            effect.seq,
            kind,
            binary,
            true,
            body_omitted,
        );
        let frame = OutboundFrame {
            header_json: header,
            body,
        };
        if wire_handoff
            .as_ref()
            .is_some_and(|guard| guard.waits_for_write())
        {
            let handle = self.handle.clone();
            tokio::spawn(async move {
                // A stuck writer must not delay teardown for independent causes.
                // This handle is tied to the departing transport, not its replacement.
                if let Ok(written) = handle.send_tracked(frame).await {
                    let _ = written.await;
                }
                drop(wire_handoff);
            });
        } else {
            let _ = self.handle.send(frame).await;
            // Releasing this guard is the membership drain's wire-handoff signal.
            drop(wire_handoff);
        }
    }

    pub(super) async fn drain_forwarder_outputs_until(
        &self,
        forwarder: &Forwarder<PeerDispatch>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
        events: &mut mpsc::Receiver<SessionEvent>,
        deadline: tokio::time::Instant,
    ) -> Option<CloseReason> {
        loop {
            let changed = self.link.admission.changed.notified();
            while let Ok(output) = outputs.try_recv() {
                self.send_forwarder_output(output).await;
            }

            if forwarder.in_flight() == 0 && self.link.admission.inbound_dispatches() == 0 {
                // The queue send happens before a dispatch count can reach zero.
                // Recheck after observing zero so that transition cannot strand
                // a ready terminal.
                while let Ok(output) = outputs.try_recv() {
                    self.send_forwarder_output(output).await;
                }
                return None;
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                while let Ok(output) = outputs.try_recv() {
                    self.send_forwarder_output(output).await;
                }
                return None;
            }

            tokio::select! {
                biased;
                Some(output) = outputs.recv() => self.send_forwarder_output(output).await,
                event = events.recv() => match event {
                    Some(SessionEvent::ShareFrame { .. }) => return Some(CloseReason::Violation { what: "share frame on ordinary session".into() }),
                    Some(SessionEvent::Closed(reason)) => return Some(reason),
                    Some(_) => {}
                    None => return None,
                },
                () = changed => {}
                () = sleep(remaining) => {
                    while let Ok(output) = outputs.try_recv() {
                        self.send_forwarder_output(output).await;
                    }
                    return None;
                }
            }
        }
    }

    pub(super) async fn wait_for_startup_barrier(
        &self,
        events: &mut mpsc::Receiver<SessionEvent>,
        buffered_events: &mut StartupEventQueue,
        mut barrier: StartupBarrier,
        catalog_rx: &watch::Receiver<CatalogWatchValue>,
    ) -> Option<CloseReason> {
        loop {
            tokio::select! {
                done = &mut barrier.done => match done {
                    Ok(()) => return None,
                    // Activation sends on the barrier only after serving admission
                    // opened. A dropped sender means activation failed, was
                    // cancelled or unwound before that, so this session must close
                    // instead of starting to serve.
                    Err(_) => return Some(self.startup_barrier_abandoned(events, &barrier.pending_status).await),
                },
                event = events.recv() => match event {
                    Some(SessionEvent::ShareFrame { .. }) => return Some(CloseReason::Violation { what: "share frame on ordinary session".into() }),
                    Some(SessionEvent::Frame(frame)) => {
                        if let Some(frame) = self.route_startup_frame(frame, &barrier.pending_status).await {
                            if let Err(overflow) = buffered_events.try_push(SessionEvent::Frame(frame)) {
                                return Some(self.startup_buffer_overflow(
                                    events,
                                    buffered_events,
                                    &barrier.pending_status,
                                    overflow,
                                ).await);
                            }
                            #[cfg(test)]
                            if let Some(buffered) = self.startup_buffered.as_ref() {
                                buffered.notify_waiters();
                            }
                        }
                    }
                    Some(event @ SessionEvent::CatalogFrame { .. }) => {
                        if let Err(overflow) = buffered_events.try_push(event) {
                            return Some(self.startup_buffer_overflow(
                                events,
                                buffered_events,
                                &barrier.pending_status,
                                overflow,
                            ).await);
                        }
                        #[cfg(test)]
                        if let Some(buffered) = self.startup_buffered.as_ref() {
                            buffered.notify_waiters();
                        }
                    }
                    Some(event @ SessionEvent::RekeyDue { .. })
                    | Some(event @ SessionEvent::SessionAssertion { .. })
                    | Some(event @ SessionEvent::AndroidSessionSignature { .. }) => {
                        if let Err(overflow) = buffered_events.try_push(event) {
                            return Some(self.startup_buffer_overflow(events, buffered_events, &barrier.pending_status, overflow).await);
                        }
                    }
                    Some(event @ SessionEvent::Keepalive { .. }) => {
                        if let Err(overflow) = buffered_events.try_push(event) {
                            return Some(self.startup_buffer_overflow(
                                events,
                                buffered_events,
                                &barrier.pending_status,
                                overflow,
                            ).await);
                        }
                    }
                    Some(SessionEvent::Closed(reason)) => {
                        barrier.pending_status.lock().await.clear();
                        log_early_close(self.peer(), &reason);
                        self.shared
                            .health
                            .set_session_ended_for_peer(
                                self.peer().public_key,
                                &self.peer().name,
                                &reason,
                            );
                        return Some(reason);
                    }
                    None => {
                        barrier.pending_status.lock().await.clear();
                        return Some(Self::session_events_closed());
                    }
                },
                () = self.shared.shutdown.cancelled() => {
                    let reason = self.shutdown_close_reason(catalog_rx).await;
                    Self::await_driver_closed(events).await;
                    return Some(reason);
                }
            }
        }
    }

    /// Close a session whose activation ended without opening the startup
    /// barrier. Serving admission never opened for it, so it must not go on to
    /// serve buffered or later calls.
    async fn startup_barrier_abandoned(
        &self,
        events: &mut mpsc::Receiver<SessionEvent>,
        pending_status: &PendingStatusQueries,
    ) -> CloseReason {
        pending_status.lock().await.clear();
        tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
            name = %self.peer().name,
            "session activation for a peer ended without opening the startup barrier; closing fail-closed");
        // A BYE so the peer can learn why the session ended. The handle is not
        // fenced, because a fence stops the driver at once and would drop the
        // queued BYE.
        self.close_with_bye("fed_admission_fenced").await;
        Self::await_driver_closed(events).await;
        CloseReason::LocalBye {
            code: "fed_admission_fenced".to_string(),
        }
    }

    /// Wait until the driver reports `Closed`, or its event channel ends,
    /// after this session has queued a bye. The session task aborts the
    /// driver as soon as the run loop returns, so returning right after
    /// queueing the bye could drop it unwritten. The driver's writes and its
    /// closing linger are bounded, so this wait ends.
    async fn await_driver_closed(events: &mut mpsc::Receiver<SessionEvent>) {
        while let Some(event) = events.recv().await {
            if matches!(event, SessionEvent::Closed(_)) {
                break;
            }
        }
    }

    /// The close reason when the session's event channel ends without a
    /// `Closed` event. No BYE was sent, so this is a transport loss, not a
    /// local shutdown.
    fn session_events_closed() -> CloseReason {
        CloseReason::Transport {
            what: "session event channel closed".to_string(),
        }
    }

    async fn pop_buffered_event(
        &self,
        events: &mut mpsc::Receiver<SessionEvent>,
        buffered_events: &mut StartupEventQueue,
        catalog_rx: &watch::Receiver<CatalogWatchValue>,
    ) -> Result<Option<SessionEvent>, CloseReason> {
        let mut events_open = true;
        loop {
            let Some((body_len, reacquirer)) = buffered_events.front_catalog_reacquirer() else {
                return Ok(buffered_events.pop_front());
            };

            tokio::select! {
                biased;
                () = self.session_fence.cancelled() => {
                    return Err(CloseReason::LocalBye {
                        code: "fed_admission_fenced".to_string(),
                    });
                }
                () = self.tombstone_token.cancelled() => {
                    return Err(CloseReason::LocalBye {
                        code: RECIPIENT_TOMBSTONED_BYE.to_string(),
                    });
                }
                () = self.membership_token.cancelled() => {
                    return Err(CloseReason::LocalBye {
                        code: FED_SUSPENDED_BYE.to_string(),
                    });
                }
                () = self.shared.shutdown.cancelled() => {
                    let reason = self.shutdown_close_reason(catalog_rx).await;
                    Self::await_driver_closed(events).await;
                    return Err(reason);
                }
                credit = reacquirer.acquire(body_len) => {
                    // Acquire before pop_front releases the startup budget so the
                    // hand-off never leaves the body outside both accounting regimes.
                    buffered_events.install_front_catalog_credit(credit);
                }
                event = events.recv(), if events_open => match event {
                    Some(event) => {
                        // A newer catalog can own the shared per-peer slot. Keep
                        // consuming in wire order and hand it to the bounded queue;
                        // releasing that slot lets the older front event reacquire.
                        if let Err(overflow) = buffered_events.try_push(event) {
                            return Err(self.startup_buffer_overflow(
                                events,
                                buffered_events,
                                &self.link.pending_status,
                                overflow,
                            ).await);
                        }
                    }
                    None => events_open = false,
                }
            }
        }
    }

    async fn startup_buffer_overflow(
        &self,
        events: &mut mpsc::Receiver<SessionEvent>,
        buffered_events: &mut StartupEventQueue,
        pending_status: &PendingStatusQueries,
        overflow: StartupBufferOverflow,
    ) -> CloseReason {
        buffered_events.clear();
        pending_status.lock().await.clear();
        tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
            name = %self.peer().name, detail = ?overflow,
            "startup recovery buffer overflow for a peer; closing fail-closed");
        self.close_with_bye(STARTUP_BUFFER_OVERFLOW_BYE).await;
        // Keep the owner alive until the driver reports Closed, allowing the
        // active frame and bye to finish if writes succeed within their existing
        // deadlines. Fencing now, or returning so the owner aborts the driver,
        // would discard the bye. Drop intervening events rather than dispatching
        // them while the session is closing.
        let reason = loop {
            match events.recv().await {
                Some(SessionEvent::Closed(reason)) => break reason,
                None => break Self::session_events_closed(),
                Some(_) => {}
            }
        };
        // A recovery query can begin after the first clear. Once the driver has
        // closed, fence and clear again; later queries have their sends refused
        // and remove their own pending entries.
        self.handle.fence();
        pending_status.lock().await.clear();
        reason
    }

    pub(super) async fn route_startup_frame(
        &self,
        frame: FedFrame,
        pending_status: &PendingStatusQueries,
    ) -> Option<FedFrame> {
        match frame {
            frame @ FedFrame {
                header: FedHeader::EffectStatusResult { .. },
                ..
            } => match route_status_reply(frame, &self.negotiated, pending_status).await {
                Ok(unrouted) => unrouted,
                Err(violation) => Some(*violation),
            },
            FedFrame {
                header: FedHeader::EffectStatus { effect },
                ..
            } => {
                self.on_effect_status(effect).await;
                None
            }
            frame => Some(frame),
        }
    }

    async fn clear_pending_on_session_end(
        event: &Option<SessionEvent>,
        pending_status: &PendingStatusQueries,
    ) {
        if matches!(event, Some(SessionEvent::Closed(_)) | None) {
            pending_status.lock().await.clear();
        }
    }

    pub(super) async fn handle_session_event(
        &self,
        event: Option<SessionEvent>,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
        state: &mut PeerSessionState,
        notice_tx: Option<&mpsc::Sender<SessionNotice>>,
    ) -> Option<CloseReason> {
        if matches!(
            event,
            None | Some(SessionEvent::Closed(_) | SessionEvent::RekeyDue { .. })
        ) {
            self.retire_remote_pairing();
        }
        Self::clear_pending_on_session_end(&event, &self.link.pending_status).await;
        match event {
            Some(SessionEvent::ShareFrame { .. }) => Some(CloseReason::Violation {
                what: "share frame on ordinary session".into(),
            }),
            Some(SessionEvent::Frame(_)) if *state == PeerSessionState::Closing => None,
            Some(SessionEvent::Frame(frame)) => {
                *state = self.on_frame(frame, forwarder, retention, outputs).await;
                None
            }
            Some(SessionEvent::CatalogFrame { .. }) if *state == PeerSessionState::Closing => None,
            Some(SessionEvent::CatalogFrame { frame, credit }) => {
                *state = self
                    .on_frame_with_catalog_credit(frame, credit, forwarder, retention, outputs)
                    .await;
                None
            }
            Some(SessionEvent::RekeyDue { .. }) if *state == PeerSessionState::Closing => None,
            Some(SessionEvent::RekeyDue { triggered_at }) => {
                self.status_holds.answer_now();
                // Subscriptions never finish on their own, so the rotation
                // drain would wait for them forever. End them all `rotating`
                // before the rotation starts; the phone resubscribes on the
                // successor session.
                self.subscriptions
                    .end_all(crate::subscription::END_ROTATING)
                    .await;
                if let Some(tx) = notice_tx {
                    let _ = tx.send(SessionNotice::RekeyDue(triggered_at)).await;
                }
                None
            }
            Some(SessionEvent::SessionAssertion { .. }) if *state == PeerSessionState::Closing => {
                None
            }
            Some(SessionEvent::SessionAssertion { assertion }) => {
                if self.on_session_assertion(assertion).await {
                    None
                } else {
                    Some(self.proof_retry_close().await)
                }
            }
            Some(SessionEvent::AndroidSessionSignature { .. })
                if *state == PeerSessionState::Closing =>
            {
                None
            }
            Some(SessionEvent::AndroidSessionSignature { signature }) => {
                if self.on_android_signature(signature).await {
                    None
                } else {
                    Some(self.proof_retry_close().await)
                }
            }
            Some(SessionEvent::Keepalive { .. }) if *state == PeerSessionState::Closing => None,
            Some(SessionEvent::Keepalive {
                confirmed_watermark,
                confirmed_effects,
            }) => {
                // The field's presence, empty or not, is the violation (fed-wire §6):
                // a peer that did not negotiate effects-v2 must not send it at all.
                if confirmed_effects.is_some() && !self.negotiated.peer_supports_effects_v2() {
                    *state = self.begin_protocol_close().await;
                    return None;
                }
                let admitted = self
                    .link
                    .admission
                    .inbound_permit_with_local_generation(
                        self.admission_generation,
                        self.authority_generation,
                        self.local_membership_generation,
                    )
                    .and_then(|permit| permit.admit_dispatch());
                let Some(_admission_guard) = admitted else {
                    // A soft membership refusal closes serving admission while
                    // admitted dispatches finish. Leave the loop without a bye:
                    // the drain after it writes their terminals first, and the
                    // connection manager then sends the suspension bye.
                    if self.link.admission.soft_membership_refused() {
                        return Some(CloseReason::LocalBye {
                            code: "fed_admission_fenced".to_string(),
                        });
                    }
                    // The connection manager owns the goodbye for a profile
                    // withdrawal. A keepalive may observe its serving fence
                    // before the manager gets the withdrawal command.
                    if self.link.admission.pairing_removal_bye().is_some() {
                        return None;
                    }
                    // Otherwise a trust change fenced this session, or a close
                    // already under way has queued its own bye. Leave these
                    // confirmations unapplied, queue a bye, and keep the loop
                    // running until the driver reports Closed, so that bye is
                    // written; ending the loop at once would make the session
                    // task abort the driver first. A bye already queued goes
                    // first.
                    self.close_with_bye("fed_admission_fenced").await;
                    *state = PeerSessionState::Closing;
                    return None;
                };
                if confirmed_effects.as_ref().is_none_or(Vec::is_empty)
                    && confirmed_watermark
                        .as_ref()
                        .is_none_or(|watermark| retention.watermark_already_applied(watermark))
                {
                    return None;
                }
                let store = Arc::clone(&self.shared.store);
                let peer_fp = self.peer().public_key.fingerprint();
                let retention = Arc::clone(retention);
                #[cfg(test)]
                let before_store = self.before_confirmation_store.lock().unwrap().take();
                // A panicked apply is logged by `run_blocking` and skipped, the
                // same as a failed store apply inside it: both are redone by the
                // next confirmation.
                let _ = run_blocking("keepalive confirmation", move || {
                    #[cfg(test)]
                    if let Some(hook) = before_store {
                        hook();
                    }
                    let _admission_guard = _admission_guard;
                    if let Some(ranges) = confirmed_effects.filter(|ranges| !ranges.is_empty()) {
                        if let Err(error) = store.ledger_apply_confirmed_ranges(&peer_fp, &ranges) {
                            tracing::error!(target: "runtime", %error, "confirmation apply failed");
                        } else {
                            retention.note_retention_input_changed();
                        }
                    }
                    if let Some(watermark) = confirmed_watermark {
                        retention.note_watermark(&watermark);
                    }
                })
                .await;
                None
            }
            Some(SessionEvent::Closed(reason)) => {
                tracing::info!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, reason = close_kind(&reason), detail = ?reason,
                    "session with a peer closed");
                self.shared.health.set_session_ended_for_peer(
                    self.peer().public_key,
                    &self.peer().name,
                    &reason,
                );
                Some(reason)
            }
            None => Some(Self::session_events_closed()),
        }
    }

    async fn handle_catalog_value(
        &self,
        catalog: CatalogWatchValue,
        last_sent_catalog: &mut Option<SentCatalog>,
    ) -> Option<CloseReason> {
        match catalog {
            Some(Ok(local)) => {
                self.send_snapshot(&local, last_sent_catalog).await;
                None
            }
            Some(Err(terminal)) => {
                tracing::error!(target: "runtime", error = %terminal.message,
                    "the daemon's catalog has an incompatible wire version; refusing to retry");
                self.close_with_bye(INCOMPATIBLE_DAEMON_BYE).await;
                Some(CloseReason::LocalBye {
                    code: INCOMPATIBLE_DAEMON_BYE.to_string(),
                })
            }
            None => None,
        }
    }

    async fn shutdown_close_reason(
        &self,
        catalog_rx: &watch::Receiver<CatalogWatchValue>,
    ) -> CloseReason {
        let incompatible = matches!(&*catalog_rx.borrow(), Some(Err(_)));
        let code = if incompatible {
            INCOMPATIBLE_DAEMON_BYE
        } else {
            SHUTDOWN_BYE
        };
        self.close_with_bye(code).await;
        CloseReason::LocalBye {
            code: code.to_string(),
        }
    }

    /// Build and send a peer-filtered catalog snapshot. The wire generation is
    /// the per-peer counter carried in the snapshot frame, minted independently
    /// by `next_catalog_generation()`. The hub's projection revision changes
    /// only when the projected local modules change, not for every daemon event.
    /// A failed send does not advance the remembered revision in
    /// `last_sent_catalog`, so the periodic tick retries it. A snapshot over a
    /// Class-A cap, including the catalog body-byte cap, is never sent: the
    /// empty snapshot goes in its place, and the sent key then stops rebuilds
    /// until the local catalog or the peer's exposure authority changes.
    pub(super) async fn send_snapshot(
        &self,
        local: &LocalCatalog,
        last_sent_catalog: &mut Option<SentCatalog>,
    ) {
        while self.send_snapshot_once(local, last_sent_catalog).await {}
        // The store work inside a pass runs on the blocking pool, so a test
        // cannot tell from its own polls when a pass has finished. Counting
        // finished passes gives it an explicit point to wait for.
        #[cfg(test)]
        self.snapshot_passes_completed
            .send_modify(|passes| *passes += 1);
    }

    async fn send_snapshot_once(
        &self,
        local: &LocalCatalog,
        last_sent_catalog: &mut Option<SentCatalog>,
    ) -> bool {
        let authority = self.link.admission.offer_snapshot();
        let revision = local
            .outbound_projection_revision
            .unwrap_or(local.generation);
        let catalog_key = self.sent_catalog_key(&authority, revision).await;
        if last_sent_catalog
            .as_ref()
            .is_some_and(|sent| sent.key == catalog_key)
        {
            return false;
        }
        #[cfg(test)]
        self.snapshot_build_attempts.fetch_add(1, Ordering::Relaxed);
        let (_, offer_consent_key, hold_vault, _, offer_own_declared, offer_phone_management) =
            catalog_key;
        let class = authority.device_class;
        let mut static_expose: Vec<_> = authority
            .static_expose
            .iter()
            .filter(|entry| match entry {
                ExposeEntry::Tool { module, .. } => {
                    !fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str())
                }
                ExposeEntry::Operation { module, operation } => {
                    if crate::remote_pairing_batch::offer_operation(
                        module,
                        CallSurfaceKind::Management,
                        operation,
                    ) {
                        return false;
                    }
                    if fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&operation.as_str()) {
                        class.is_some_and(|class| class.may_call_vault_operation(operation))
                            && !hold_vault
                    } else {
                        !fed_core::profile::CONSUMED_SERVICES.contains(&module.as_str())
                            || class == Some(DeviceClass::Computer)
                    }
                }
            })
            .cloned()
            .collect();
        let declared = authority.declaration_entries().filter(|entry| {
            !matches!(entry, ExposeEntry::Operation { module, operation } if crate::remote_pairing_batch::offer_operation(module, CallSurfaceKind::Management, operation))
        });
        let mut org_grant = authority.org_grant_exposure.as_deref().map(<[_]>::to_vec);
        if let Some(org_grant) = &mut org_grant {
            org_grant.retain(|entry| !matches!(entry, ExposeEntry::Operation { module, operation } if crate::remote_pairing_batch::offer_operation(module, CallSurfaceKind::Management, operation)));
        }
        if let Some(enabled) = &authority.device_enabled {
            static_expose = device_access::filtered_profile(&static_expose, enabled);
            if let Some(org_grant) = &mut org_grant {
                *org_grant = device_access::filtered_profile(org_grant, enabled);
                // Pending pairing approval can hold back vault access even
                // when the operator's saved choices allow it.
                if hold_vault {
                    org_grant.retain(|entry| {
                        !matches!(entry, ExposeEntry::Operation { operation, .. }
                        if fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&operation.as_str()))
                    });
                }
            }
        }
        if let Some(org_grant) = &mut org_grant {
            org_grant.extend(declared);
        } else {
            static_expose.extend(declared);
        }
        let body_value = build_snapshot_with_exposure(
            &local.modules,
            self.peer(),
            authority.effective_verified && !authority.exposure_indeterminate,
            &static_expose,
            org_grant.as_deref(),
            self.negotiated.peer_supports_mgmt(),
            self.negotiated.peer_supports_subscriptions(),
            self.negotiated.peer_supports_framed_calls(),
            class == Some(DeviceClass::Computer),
            peer_receives_provides(class),
        );
        let mut body_value = body_value;
        if authority.effective_verified
            && self.negotiated.peer_supports_mgmt()
            && self
                .remote_pairing
                .as_ref()
                .is_some_and(|control| control.batch_device.is_some())
            && crate::remote_pairing_batch::class_admits(class)
        {
            let mut rows = vec![
                serde_json::json!({"name": crate::remote_pairing_batch::OFFER_ACCEPT, "kind": "mutate"}),
                serde_json::json!({"name": crate::remote_pairing_batch::OFFER_REPORT, "kind": "mutate"}),
            ];
            if self.negotiated.peer_supports_subscriptions() {
                rows.push(serde_json::json!({"name": crate::remote_pairing_batch::OFFER_WATCH, "kind": "query", "delivery": "watch"}));
            }
            let version = local
                .modules
                .iter()
                .find(|module| module.module_id == "callosum")
                .map_or(env!("CARGO_PKG_VERSION"), |module| {
                    module.module_version.as_str()
                });
            crate::consent_key::add_management_operations(&mut body_value, version, rows);
        }
        {
            let version = local
                .modules
                .iter()
                .find(|module| module.module_id == crate::consent_key::MODULE)
                .map_or(env!("CARGO_PKG_VERSION"), |module| {
                    module.module_version.as_str()
                });
            if offer_consent_key {
                if class == Some(DeviceClass::App) {
                    crate::consent_key::add_app_operations_to_snapshot(&mut body_value, version);
                } else {
                    crate::consent_key::add_to_snapshot(&mut body_value, version);
                }
                if self.shared.dispatch.presence().is_some() {
                    crate::presence::add_to_snapshot(
                        &mut body_value,
                        version,
                        self.negotiated.peer_supports_subscriptions(),
                    );
                }
            }
            if offer_own_declared {
                declared_operations::add_to_snapshot(
                    &mut body_value,
                    version,
                    class,
                    self.negotiated.peer_supports_subscriptions(),
                );
            }
            phone_management::project_catalog(
                &mut body_value,
                version,
                offer_phone_management,
                self.negotiated.peer_supports_subscriptions(),
            );
        }
        let full_body =
            serde_json::to_vec(&body_value).expect("snapshot serialization cannot fail");
        // The receiver bounds a catalog body by the smaller of its announced
        // body cap and the fixed 1 MiB catalog cap (fed-wire §7.2), and closes
        // the session on anything larger. Both are Class-A caps: an over-cap
        // body is suppressed exactly like a cardinality violation, so the peer
        // gets the empty snapshot instead of a session-closing frame or a
        // stale catalog.
        let catalog_body_cap = self
            .negotiated
            .peer_max_body_bytes
            .min(u64::from(MAX_CATALOG_BODY_BYTES));
        let violation = crate::reexport::validate_outbound_class_a(&body_value)
            .err()
            .or_else(|| {
                (full_body.len() as u64 > catalog_body_cap).then(|| CatalogCapViolation {
                    dimension: "catalog_body_bytes",
                    observed: full_body.len(),
                    limit: usize::try_from(catalog_body_cap).unwrap_or(usize::MAX),
                })
            });
        let suppressed = violation.is_some();
        if let Some(violation) = violation {
            let reason = format!("catalog_sender_suppression:{violation}");
            if self
                .shared
                .health
                .enter_catalog_sender_suppression_for_peer(self.peer().public_key, reason.clone())
            {
                #[cfg(test)]
                self.shared.health.note_sender_catalog_suppression_log();
                tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, detail = %reason,
                    "entering sender catalog suppression for a peer");
            }
        } else {
            if self
                .shared
                .health
                .leave_catalog_sender_suppression_for_peer(self.peer().public_key)
            {
                #[cfg(test)]
                self.shared.health.note_sender_catalog_suppression_log();
                tracing::info!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name,
                    "leaving sender catalog suppression for a peer");
            }
        }
        let body = if suppressed {
            serde_json::to_vec(&serde_json::json!({"modules": []}))
                .expect("empty snapshot serialization cannot fail")
        } else {
            full_body
        };
        use sha2::{Digest, Sha256};
        let projection: [u8; 32] = Sha256::digest(&body).into();
        // A projected module can change without altering this peer's exposed
        // subset. Remember the new input key without minting a wire generation.
        // An independent roster or trust change still publishes its snapshot.
        if let Some(last) = last_sent_catalog.as_mut().filter(|last| {
            last.authority_generation == authority.authority_generation
                && last.projection == projection
                && last.suppressed == suppressed
        }) {
            if self
                .sent_catalog_key(&self.link.admission.offer_snapshot(), revision)
                .await
                != catalog_key
            {
                return true;
            }
            last.key = catalog_key;
            return false;
        }
        let store = Arc::clone(&self.shared.store);
        #[cfg(test)]
        let before_mint = self.before_snapshot_mint.lock().unwrap().take();
        let generation = match run_blocking("catalog generation", move || {
            #[cfg(test)]
            if let Some(hook) = before_mint {
                hook();
            }
            store.next_catalog_generation()
        })
        .await
        {
            Ok(Ok(g)) => g,
            Ok(Err(e)) => {
                tracing::error!(target: "runtime", error = %e, "catalog generation mint failed");
                return false;
            }
            // Logged by `run_blocking`; no snapshot is sent, as for a store error.
            Err(_) => return false,
        };
        // The durable counter can wait behind another store transaction while
        // exposure changes. Rebuild before publishing a body captured under the
        // older authority; its notification may arrive while this task is busy.
        if self
            .sent_catalog_key(&self.link.admission.offer_snapshot(), revision)
            .await
            != catalog_key
        {
            return true;
        }
        if self
            .send_catalog_frame(OutboundFrame {
                header_json: catalog_header(generation),
                body,
            })
            .await
        {
            let offer = if suppressed {
                SentOffer::default()
            } else {
                SentOffer::of(&body_value)
            };
            let peer = self.peer();
            tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                name = %fed_core::pairing::display_safe(&peer.name),
                detail = %offer.describe(generation, suppressed, last_sent_catalog.as_ref().map(|last| &last.offer)),
                "sent the catalog to a peer");
            *last_sent_catalog = Some(SentCatalog {
                key: catalog_key,
                authority_generation: authority.authority_generation,
                projection,
                suppressed,
                offer,
            });
        }
        self.sent_catalog_key(&self.link.admission.offer_snapshot(), revision)
            .await
            != catalog_key
    }

    /// A verified App Attest assertion can add consent-key registration and
    /// status to a live catalog. The own-declared read and watch do not depend
    /// on that assertion, so their offer is tracked separately.
    async fn sent_catalog_key(
        &self,
        authority: &DispatchAuthoritySnapshot,
        local_generation: u64,
    ) -> SentCatalogKey {
        let held = if authority
            .device_class
            .is_some_and(DeviceClass::is_vault_approver)
        {
            let revision = self.shared.store.management_signals.vault_hold_revision();
            let cached = *crate::lock_poison::lock(&self.vault_hold);
            if let Some(cached) = cached.filter(|cached| cached.revision == revision) {
                cached.held
            } else {
                let store = Arc::clone(&self.shared.store);
                let key = self.peer().public_key;
                match run_blocking("approver vault catalog hold", move || {
                    store.remote_pair_vault_hold(key)
                })
                .await
                {
                    Ok(Ok(row)) => {
                        let held = row.is_some();
                        *crate::lock_poison::lock(&self.vault_hold) =
                            Some(VaultHold { revision, held });
                        held
                    }
                    // A failed read denies vault publication but is not cached.
                    _ => true,
                }
            }
        } else {
            false
        };
        let verified_management =
            authority.effective_verified && self.negotiated.peer_supports_mgmt();
        let offer_phone_management = if verified_management
            && !authority.exposure_indeterminate
            && authority.device_class == Some(DeviceClass::Phone)
            && self.release_build.level().carries_mark()
        {
            match phone_management::PhoneManagement::for_session(self) {
                Some(service) => service.admitted().await,
                None => false,
            }
        } else {
            false
        };
        (
            authority.catalog_key(local_generation),
            verified_management
                && (authority.device_class == Some(DeviceClass::App)
                    || (authority.device_class == Some(DeviceClass::Phone)
                        && self.release_build.level().carries_mark())),
            held,
            authority.declared_grants.is_some(),
            verified_management
                && declared_operations::class_admits_own_call(
                    authority.device_class,
                    declared_operations::OWN_READ,
                ),
            offer_phone_management,
        )
    }

    async fn send_catalog_frame(&self, frame: OutboundFrame) -> bool {
        #[cfg(test)]
        {
            self.snapshot_send_attempts.fetch_add(1, Ordering::Relaxed);
            if self
                .snapshot_send_failures
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                    remaining.checked_sub(1)
                })
                .is_ok()
            {
                return false;
            }
        }
        self.handle.send(frame).await.is_ok()
    }

    async fn refuse_inbound_call(&self, call: &InboundCall, code: &str, message: &str) {
        let effect = &call.effect;
        let peer = self.peer();
        tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
            name = %fed_core::pairing::display_safe(&peer.name), module_name = %call.module,
            operation = %call.operation_for_refusal_log().unwrap_or_default(), code,
            "refused a call from a peer");
        #[cfg(test)]
        let wait = self
            .rotation_refusal_wait
            .lock()
            .expect("refusal wait poisoned")
            .take();
        #[cfg(test)]
        if let Some(wait) = wait {
            let _ = wait.entered.send(());
            let _ = wait.release.await;
        }
        let body = serde_json::to_vec(&subc_protocol::ErrorBody::new(
            code.to_string(),
            message.to_string(),
        ))
        .expect("federation refusal body is serializable");
        let header =
            call_frame_header(&effect.incarnation, effect.seq, "error", false, true, false);
        let _ = self
            .handle
            .send(OutboundFrame {
                header_json: header,
                body,
            })
            .await;
    }

    /// A pairing message that this session can't take. Once a session is being
    /// replaced, its part for pairing has ended while the other computer, which
    /// doesn't know yet, still sends such messages. They are dropped: both sides
    /// say everything again on the session that follows.
    async fn refuse_pairing_frame(&self) -> PeerSessionState {
        if self
            .pairing_ended
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return PeerSessionState::Active;
        }
        self.begin_protocol_close().await
    }

    async fn begin_protocol_close(&self) -> PeerSessionState {
        // Keep the composition loop alive until the driver consumes this command;
        // returning or fencing here would abort the driver before the BYE is written.
        self.close_with_bye("fed_protocol_violation").await;
        PeerSessionState::Closing
    }

    async fn close_with_bye(&self, code: &str) {
        self.retire_remote_pairing();
        say_goodbye(&self.handle, code, &self.shared.health).await;
    }

    fn retire_remote_pairing(&self) {
        if let Some(control) = &self.remote_pairing {
            control.ended.cancel();
        }
    }

    async fn handle_replay_only_call(
        &self,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
        call: &InboundCall,
        guard: InboundDispatchGuard,
        already_authorized: bool,
        fresh_refusal: (&str, &str),
    ) {
        use crate::forwarder::AdmissionDecision;
        let decision = forwarder.classify_existing_call(call).await;
        if matches!(decision, AdmissionDecision::Admit) {
            self.refuse_inbound_call(call, fresh_refusal.0, fresh_refusal.1)
                .await;
            return;
        }
        let mismatch = matches!(
            &decision,
            AdmissionDecision::Refuse {
                code: "fed_claim_mismatch",
                ..
            }
        );
        let authority_guard = if already_authorized || mismatch {
            None
        } else {
            let permit = self.link.admission.inbound_permit_with_local_generation(
                self.admission_generation,
                self.authority_generation,
                self.local_membership_generation,
            );
            let Some(authority_guard) = permit.and_then(|permit| permit.admit_dispatch()) else {
                self.refuse_inbound_call(
                    call,
                    "fed_dispatch_ambiguous",
                    "effect replay is unavailable under current authority",
                )
                .await;
                return;
            };
            Some(authority_guard)
        };
        if let Some(output) = forwarder
            .existing_call_frame(self.peer(), call, decision)
            .await
        {
            let output = output.with_wire_handoff(Some(authority_guard.unwrap_or(guard)));
            if output.needs_audit() {
                self.queue_audited_forwarder_output(forwarder, outputs, output)
                    .await;
            } else {
                self.send_forwarder_output(output).await;
            }
        }
    }

    pub(super) async fn on_frame(
        &self,
        frame: FedFrame,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    ) -> PeerSessionState {
        self.on_frame_inner(None, frame, forwarder, retention, outputs)
            .await
    }

    async fn on_frame_with_catalog_credit(
        &self,
        frame: FedFrame,
        credit: CatalogCredit,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    ) -> PeerSessionState {
        self.on_frame_inner(Some(credit), frame, forwarder, retention, outputs)
            .await
    }

    async fn on_frame_inner(
        &self,
        catalog_credit: Option<CatalogCredit>,
        frame: FedFrame,
        forwarder: &Arc<Forwarder<PeerDispatch>>,
        retention: &Arc<LedgerRetention>,
        outputs: &mut mpsc::Receiver<OutboundCallFrame>,
    ) -> PeerSessionState {
        match frame.header {
            FedHeader::Subscribe { id, module, op } => {
                self.subscriptions
                    .on_subscribe(id, module, op, frame.body)
                    .await;
            }
            FedHeader::Unsubscribe { id } => {
                self.subscriptions.on_unsubscribe(id).await;
            }
            header @ (FedHeader::Open { .. }
            | FedHeader::SubscriptionRefused { .. }
            | FedHeader::Notice { .. }
            | FedHeader::End { .. }) => {
                if let Some(origin) = self.link.session.origin_session(self.admission_generation) {
                    if !origin.deliver(FedFrame {
                        header,
                        body: frame.body,
                    }) {
                        return self.begin_protocol_close().await;
                    }
                } else {
                    return self.begin_protocol_close().await;
                }
            }
            FedHeader::Call {
                effect,
                on_behalf_of,
                origin,
                deferred,
                module,
                surface,
                mutating,
                confirmed_watermark,
                confirmed_effects,
                deadline_ms,
                framed,
            } => {
                // The call's deadline runs from here, before the confirmation
                // and watermark work below, not from when the forwarder starts.
                let received_at = tokio::time::Instant::now();
                if confirmed_effects.is_some() && !self.negotiated.peer_supports_effects_v2() {
                    return self.begin_protocol_close().await;
                }
                // A framed call is legal only where both hellos negotiated
                // framed-calls-v1 (fed-wire §6); elsewhere it is a §12 violation,
                // closed before any admission state or dispatch exists.
                if framed && !self.negotiated.peer_supports_framed_calls() {
                    tracing::warn!(target: "runtime",
                        peer_id = %self.peer().public_key.fingerprint(), name = %self.peer().name,
                        "a peer sent a framed call without framed-calls-v1");
                    return self.begin_protocol_close().await;
                }
                debug_assert!(catalog_credit.is_none());
                drop(catalog_credit);
                let mut call = InboundCall {
                    effect: effect.clone(),
                    on_behalf_of,
                    origin,
                    peer_call_origin_v1: self.negotiated.peer_supports_call_origin(),
                    module,
                    surface,
                    mutating,
                    confirmed_watermark: confirmed_watermark.clone(),
                    peer_mgmt_v1: self.negotiated.peer_supports_mgmt(),
                    authority_snapshot: self.link.admission.authority_snapshot(),
                    deadline_ms,
                    framed,
                    body: frame.body,
                };
                // A marked call may read an existing outcome but never admits
                // new work. Only a fresh effect can get proof it did not run.
                let retired_marker = deferred.is_some();
                let fresh_refusal = if retired_marker {
                    ("fed_bad_call", "deferred calls are retired")
                } else {
                    ("fed_busy", "session is rotating")
                };
                if let Some(hold) = self.link.admission.hold_rotating_inbound_dispatch() {
                    self.handle_replay_only_call(
                        forwarder,
                        outputs,
                        &call,
                        hold,
                        false,
                        fresh_refusal,
                    )
                    .await;
                    return PeerSessionState::Active;
                }
                if self.negotiated.peer_supports_effects() && mutating.is_none() {
                    tracing::warn!(target: "runtime",
                        peer_id = %self.peer().public_key.fingerprint(), name = %self.peer().name,
                        "a peer did not say whether an effects-v1 call mutates");
                    return self.begin_protocol_close().await;
                }
                let Some(permit) = self.link.admission.inbound_permit_with_local_generation(
                    self.admission_generation,
                    self.authority_generation,
                    self.local_membership_generation,
                ) else {
                    if self.link.admission.membership_refused() {
                        self.refuse_inbound_call(
                            &call,
                            FED_SUSPENDED_BYE,
                            "peer membership is suspended",
                        )
                        .await;
                    } else if self.link.admission.pairing_removal_bye().is_none() {
                        self.close_with_bye("fed_admission_fenced").await;
                        return PeerSessionState::Closing;
                    }
                    return PeerSessionState::Active;
                };
                // Linearize publication versus watermark use and dispatch under the authority.
                let Some(dispatch_guard) = permit.admit_dispatch() else {
                    if self.link.admission.membership_refused() {
                        self.refuse_inbound_call(
                            &call,
                            FED_SUSPENDED_BYE,
                            "peer membership is suspended",
                        )
                        .await;
                    } else if self.link.admission.pairing_removal_bye().is_none() {
                        self.close_with_bye("fed_admission_fenced").await;
                        return PeerSessionState::Closing;
                    }
                    return PeerSessionState::Active;
                };
                if self.link.admission.phone_leave_fenced() {
                    self.refuse_inbound_call(
                        &call,
                        "fed_admission_fenced",
                        "serving session no longer admits calls",
                    )
                    .await;
                    return PeerSessionState::Active;
                }
                #[cfg(test)]
                self.shared
                    .store
                    .fault_hooks()
                    .check(FaultPoint::AfterInboundDispatchPermit);
                if retired_marker || self.link.admission.is_rotating() {
                    self.handle_replay_only_call(
                        forwarder,
                        outputs,
                        &call,
                        dispatch_guard,
                        true,
                        fresh_refusal,
                    )
                    .await;
                    return PeerSessionState::Active;
                }
                let dispatch_guard =
                    if let Some(ranges) = confirmed_effects {
                        let store = Arc::clone(&self.shared.store);
                        let retention = Arc::clone(retention);
                        let peer_fp = self.peer().public_key.fingerprint();
                        #[cfg(test)]
                        let before_store = self.before_confirmation_store.lock().unwrap().take();
                        let applied = run_blocking("call confirmation", move || {
                        #[cfg(test)]
                        if let Some(hook) = before_store { hook(); }
                        if let Err(error) = store.ledger_apply_confirmed_ranges(&peer_fp, &ranges) {
                            tracing::error!(target: "runtime", %error, "confirmation apply failed");
                        } else {
                            retention.note_retention_input_changed();
                        }
                        dispatch_guard
                    }).await;
                        match applied {
                            Ok(dispatch_guard) => dispatch_guard,
                            // The dispatch guard was dropped with the panicked unit,
                            // and what that unit left in the ledger is unknown. End
                            // the session, as when no dispatch guard can be had; the
                            // peer reconnects and resynchronises.
                            Err(_) => {
                                self.close_with_bye("fed_admission_fenced").await;
                                return PeerSessionState::Closing;
                            }
                        }
                    } else {
                        dispatch_guard
                    };
                let ledgered =
                    self.negotiated.peer_supports_effects() && matches!(mutating, Some(true));
                let fallback_watermark = confirmed_watermark.clone();
                if !ledgered {
                    if let Some(watermark) = confirmed_watermark.as_ref() {
                        retention.note_watermark_async(watermark.clone()).await;
                    }
                }
                let authority_snapshot = permit.snapshot.clone();
                call.authority_snapshot = authority_snapshot;
                let inline_output = forwarder
                    .on_session_call_at(self.peer(), call, received_at)
                    .await;
                if ledgered {
                    // Admission normally folds the watermark into its durable row. A
                    // refusal or replay writes no admitted row, so the read-first fallback
                    // preserves that watermark without adding a common-path fsync.
                    if let Some(watermark) = fallback_watermark.as_ref() {
                        retention
                            .note_watermark_if_unconfirmed_async(watermark.clone())
                            .await;
                    }
                }
                // The bounded enqueue may drain older terminals while it waits for
                // FIFO capacity. Release the admission permit before that wait, but
                // keep wire-handoff accounting with an inline terminal so a soft
                // membership BYE cannot overtake it.
                drop(permit);
                if let Some(output) = inline_output {
                    let output = output.with_wire_handoff(Some(dispatch_guard));
                    #[cfg(test)]
                    forwarder.wait_before_inline_output().await;
                    #[cfg(test)]
                    crate::lock_poison::lock(&self.forwarder_output_attempt_order)
                        .push(output.effect.seq);
                    self.enqueue_inline_forwarder_output(forwarder, outputs, output)
                        .await;
                } else {
                    drop(dispatch_guard);
                }
            }
            FedHeader::CallCancel { effect } => {
                forwarder.on_cancel(&effect);
            }
            FedHeader::CallFrame {
                effect,
                kind,
                body_omitted,
                binary,
                ..
            } => {
                // Phase 1: unary only — push/stream frames before the
                // terminal are relayed as-is? No consumer path exists for
                // them (the local unary caller sees only the terminal), so
                // non-terminal frames are dropped here; §8.5 keeps them
                // legal on the wire for phase-2 streaming.
                if !kind.is_terminal() {
                    return PeerSessionState::Active;
                }
                let mut pending = self.link.outbound.lock().await;
                let Some(entry) = pending.remove(&effect) else {
                    // The caller already settled, so this late frame cannot change its outcome.
                    return PeerSessionState::Active;
                };
                drop(pending);
                #[cfg(test)]
                {
                    *self
                        .terminal_delivery_task_id
                        .lock()
                        .expect("terminal task-id lock poisoned") = Some(tokio::task::id());
                }
                let terminal = OutboundTerminal {
                    kind,
                    body: frame.body,
                    body_omitted,
                    binary,
                };
                // Only newly minted calls install a waiter for a call frame.
                // A reply from a different session may still settle the call,
                // but it is not evidence that the first send hit a used number.
                let reply = if entry.mutating
                    && entry.written_on.get() == Some(&self.admission_generation)
                    && effect_rollback::refusal(&terminal)
                {
                    OutboundReply::ReuseRefusal(terminal, Arc::clone(&self.shared.effect_rollback))
                } else {
                    OutboundReply::Terminal(terminal)
                };
                let _ = entry.reply.send(reply);
            }
            FedHeader::Catalog { generation } => {
                let Some(credit) = catalog_credit else {
                    tracing::error!(target: "runtime", "session driver delivered a catalog without scheduling credit");
                    return self.begin_protocol_close().await;
                };
                if let Err(error) = self
                    .link
                    .process_catalog_with_credit(
                        self.admission_generation,
                        generation,
                        &frame.body,
                        credit,
                    )
                    .await
                {
                    tracing::warn!(target: "runtime", %error, "peer snapshot rejected");
                    return self.begin_protocol_close().await;
                }
            }
            FedHeader::EffectStatus { effect } => {
                self.on_effect_status(effect).await;
            }
            header @ (FedHeader::EffectStatusResult { .. }
            | FedHeader::EffectStatusListResult { .. }) => {
                if route_status_reply(
                    FedFrame {
                        header,
                        body: frame.body,
                    },
                    &self.negotiated,
                    &self.link.pending_status,
                )
                .await
                .is_err()
                {
                    return self.begin_protocol_close().await;
                }
            }
            FedHeader::Hello(_) | FedHeader::Keepalive { .. } | FedHeader::Bye { .. } => {
                unreachable!("session driver consumes control frames")
            }
            FedHeader::EffectStatusList { query_id, effects } => {
                if !self.negotiated.peer_supports_effects_v2() {
                    return self.begin_protocol_close().await;
                }
                let mut pending = self.pending_list_ids.lock().await;
                if !pending.insert(query_id) {
                    return self.begin_protocol_close().await;
                }
                drop(pending);
                self.on_effect_status_list(query_id, effects).await;
            }
            // Unknown types are ignored (§5). The session driver delivers a
            // valid first-frame assertion as its own event, never as a frame,
            // and drops every other `session_assertion` (fed-wire §3.6.1).
            FedHeader::Unknown { .. }
            | FedHeader::SessionAssertion { .. }
            | FedHeader::AndroidSessionSignature { .. } => {}
            // The session driver already closes an ordinary session that
            // receives a share frame (fed-wire §3.7, §12). Should one ever get
            // here, it is still a protocol violation, never an ignored frame.
            FedHeader::ShareReady | FedHeader::ShareCall { .. } | FedHeader::ShareResult { .. } => {
                return self.begin_protocol_close().await;
            }
            header @ (FedHeader::RemotePairOpen { .. }
            | FedHeader::RemotePairOpened(_)
            | FedHeader::RemotePairCode { .. }
            | FedHeader::RemotePairConfirm { .. }
            | FedHeader::RemotePairCancel(_)
            | FedHeader::RemotePairDone { .. }
            | FedHeader::RemotePairRefused(_)) => {
                use fed_core::remote_pair::{ControlRefusal, Frame};
                let (Some(hub), Some(control)) =
                    (self.shared.remote_pairing.get(), &self.remote_pairing)
                else {
                    return self.refuse_pairing_frame().await;
                };
                if !control.remote_pair {
                    return self.refuse_pairing_frame().await;
                }
                let frame = match header {
                    FedHeader::RemotePairOpen { device_key, class } => {
                        Frame::Open { device_key, class }
                    }
                    FedHeader::RemotePairOpened(window) => Frame::Opened(window),
                    FedHeader::RemotePairCode { attempt, code } => Frame::Code { attempt, code },
                    FedHeader::RemotePairConfirm { attempt, decision } => {
                        Frame::Confirm { attempt, decision }
                    }
                    FedHeader::RemotePairCancel(window) => Frame::Cancel(window),
                    FedHeader::RemotePairDone { window, outcome } => {
                        Frame::Done { window, outcome }
                    }
                    FedHeader::RemotePairRefused(ControlRefusal::Open(refusal)) => {
                        Frame::OpenRefused(refusal)
                    }
                    FedHeader::RemotePairRefused(ControlRefusal::Window { window, code }) => {
                        Frame::WindowRefused { window, code }
                    }
                    _ => unreachable!("only remote pairing control frames"),
                };
                hub.control_frame(control, frame).await;
            }
            FedHeader::ApprovalKey(frame) => {
                let (Some(hub), Some(control)) =
                    (self.shared.remote_pairing.get(), &self.remote_pairing)
                else {
                    return self.refuse_pairing_frame().await;
                };
                if !hub.approval_key_frame(control, frame).await {
                    return self.refuse_pairing_frame().await;
                }
            }
            FedHeader::OwnAppKey(frame) => {
                let (Some(hub), Some(control)) =
                    (self.shared.remote_pairing.get(), &self.remote_pairing)
                else {
                    return self.refuse_pairing_frame().await;
                };
                if !hub.own_app_key_frame(control, frame).await {
                    return self.refuse_pairing_frame().await;
                }
            }
            FedHeader::Introduce(frame) => {
                let (Some(hub), Some(control)) =
                    (self.shared.remote_pairing.get(), &self.remote_pairing)
                else {
                    return self.refuse_pairing_frame().await;
                };
                if !hub.introduction_frame(control, frame).await {
                    return self.refuse_pairing_frame().await;
                }
            }
            // The session driver closes an ordinary session that receives
            // `bridge_ready`, which belongs only to a leaf bridge (fed-wire
            // §3.9); should one get here, it is still a violation.
            FedHeader::BridgeReady => return self.begin_protocol_close().await,
            // The driver delivers these two only when the hellos negotiated
            // leaf-bridge-v1.
            FedHeader::BridgeRequest { bridge_id } => {
                let peer = self.peer();
                leaf_bridge::on_request(
                    Arc::clone(&self.shared),
                    Arc::clone(&self.link.admission),
                    leaf_bridge::BridgePeer {
                        public_key: peer.public_key,
                        name: peer.name.clone(),
                    },
                    bridge_id,
                    self.handle.clone(),
                )
                .await;
            }
            FedHeader::BridgeRefused { bridge_id, code } => {
                self.shared
                    .leaf_bridges
                    .refuse_request(&bridge_id, self.peer().public_key, code);
            }
        }
        PeerSessionState::Active
    }

    /// Start waiting for the changes a status query names that are still
    /// running. The answers are sent from their own tasks, so the session
    /// serves other frames meanwhile.
    fn hold_running_changes(
        &self,
        peer_fp: &str,
        effects: &[EffectRef],
    ) -> crate::effect_status_hold::OutcomeHold {
        self.status_holds.register(
            self.shared.health.serving_drain(),
            &self.shared.shutdown,
            peer_fp,
            effects,
        )
    }

    pub(super) async fn on_effect_status_list(&self, query_id: u64, effects: Vec<EffectRef>) {
        self.log_status_reconcile_once(&effects);
        let epoch = self.shared.store.ledger_epoch().to_string();
        let admission = self.effect_status_limiter.lock().await.admit(effects.len());
        match admission {
            EffectStatusAdmission::Admit => {
                let store = Arc::clone(&self.shared.store);
                let drain = Arc::clone(self.shared.health.serving_drain());
                let peer_fp = self.peer().public_key.fingerprint();
                let cap = self.negotiated.peer_max_body_bytes;
                let hold = self.hold_running_changes(&peer_fp, &effects);
                let handle = self.handle.clone();
                let limiter = Arc::clone(&self.effect_status_limiter);
                let pending = Arc::clone(&self.pending_list_ids);
                #[cfg(test)]
                let lookup_panics = Arc::clone(&self.test_effect_status_lookup_panics);
                tokio::spawn(async move {
                    if !hold.wait().await {
                        limiter.lock().await.finish();
                        pending.lock().await.remove(&query_id);
                        return;
                    }
                    let lookup_epoch = epoch.clone();
                    let answer = run_blocking("effect status list", move || {
                        #[cfg(test)]
                        if lookup_panics.load(Ordering::SeqCst) {
                            panic!("forced effect-status list lookup failure");
                        }
                        crate::effect_status_list::pack_effect_status_list(
                            query_id,
                            &lookup_epoch,
                            &effects,
                            cap,
                            &peer_fp,
                            |effect| drain.running_dispatches().contains(&peer_fp, effect),
                            |effect, remaining| {
                                store.ledger_lookup_capped(&peer_fp, effect, remaining)
                            },
                        )
                    })
                    .await;
                    let frame = match answer {
                        Ok(Ok(frame)) => frame,
                        Ok(Err(error)) => {
                            tracing::error!(target: "runtime", %error,
                                "effect-status list lookup failed");
                            fed_core::session::effect_status_list_result_frame(
                                query_id, &epoch, None, cap,
                            )
                        }
                        Err(error) => {
                            tracing::error!(target: "runtime", %error,
                                "effect-status list task failed");
                            fed_core::session::effect_status_list_result_frame(
                                query_id, &epoch, None, cap,
                            )
                        }
                    };
                    let _ = handle.send(frame).await;
                    limiter.lock().await.finish();
                    pending.lock().await.remove(&query_id);
                });
            }
            EffectStatusAdmission::Busy => {
                // The whole reply is busy, so every effect in the query is
                // answered busy.
                let peer_fp = self.peer().public_key.fingerprint();
                for effect in &effects {
                    crate::effect_status_list::log_effect_status_answer(
                        &peer_fp,
                        effect,
                        EffectStatusKind::Busy,
                        false,
                    );
                }
                let frame = fed_core::session::effect_status_list_result_frame(
                    query_id,
                    &epoch,
                    None,
                    self.negotiated.peer_max_body_bytes,
                );
                let _ = self.handle.send(frame).await;
                self.pending_list_ids.lock().await.remove(&query_id);
            }
            EffectStatusAdmission::Drop => {
                self.pending_list_ids.lock().await.remove(&query_id);
            }
        }
    }

    pub(super) async fn on_effect_status(&self, effect: EffectRef) {
        self.log_status_reconcile_once(std::slice::from_ref(&effect));
        match self.effect_status_limiter.lock().await.admit(1) {
            EffectStatusAdmission::Admit => {
                let store = Arc::clone(&self.shared.store);
                let drain = Arc::clone(self.shared.health.serving_drain());
                let peer_fp = self.peer().public_key.fingerprint();
                let peer_max_body = self.negotiated.peer_max_body_bytes;
                let hold = self.hold_running_changes(&peer_fp, std::slice::from_ref(&effect));
                let handle = self.handle.clone();
                let limiter = Arc::clone(&self.effect_status_limiter);
                let fallback_effect = effect.clone();
                let fallback_peer_fp = peer_fp.clone();
                let fallback_ledger_epoch = store.ledger_epoch().to_string();
                let v2 = self.negotiated.peer_supports_effects_v2();
                #[cfg(test)]
                let lookup_panics = Arc::clone(&self.test_effect_status_lookup_panics);
                tokio::spawn(async move {
                    if !hold.wait().await {
                        limiter.lock().await.finish();
                        return;
                    }
                    let answer = run_blocking("effect status lookup", move || {
                        #[cfg(test)]
                        if lookup_panics.load(Ordering::SeqCst) {
                            panic!("forced effect-status lookup failure");
                        }
                        effect_status_answer_for_session(
                            &store,
                            &peer_fp,
                            &effect,
                            peer_max_body,
                            v2,
                            || drain.running_dispatches().contains(&peer_fp, &effect),
                        )
                    })
                    .await;
                    let (header, body) = match answer {
                        Ok(answer) => answer,
                        Err(error) => {
                            tracing::error!(target: "runtime", effect_id = %fallback_effect,
                                peer_id = %fallback_peer_fp, %error,
                                "effect-status lookup task failed");
                            crate::effect_status_list::log_effect_status_answer(
                                &fallback_peer_fp,
                                &fallback_effect,
                                EffectStatusKind::Busy,
                                false,
                            );
                            busy_effect_status(&fallback_effect, &fallback_ledger_epoch)
                        }
                    };
                    let _ = handle
                        .send(OutboundFrame {
                            header_json: header,
                            body,
                        })
                        .await;
                    limiter.lock().await.finish();
                });
            }
            EffectStatusAdmission::Busy => {
                crate::effect_status_list::log_effect_status_answer(
                    &self.peer().public_key.fingerprint(),
                    &effect,
                    EffectStatusKind::Busy,
                    false,
                );
                let (header, body) = busy_effect_status(&effect, self.shared.store.ledger_epoch());
                let _ = self
                    .handle
                    .send(OutboundFrame {
                        header_json: header,
                        body,
                    })
                    .await;
            }
            EffectStatusAdmission::Drop => {
                tracing::warn!(target: "runtime", peer_id = %self.peer().public_key.fingerprint(),
                    name = %self.peer().name, effect_id = %effect,
                    "dropping an effect-status query because the peer sends them too fast");
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn effect_status_answer(
    store: &FedStore,
    peer_fp: &str,
    effect: &EffectRef,
    peer_max_body: u64,
) -> (Vec<u8>, Vec<u8>) {
    effect_status_answer_for_session(store, peer_fp, effect, peer_max_body, false, || false)
}

pub(super) fn effect_status_answer_for_session(
    store: &FedStore,
    peer_fp: &str,
    effect: &EffectRef,
    peer_max_body: u64,
    v2: bool,
    is_running: impl Fn() -> bool,
) -> (Vec<u8>, Vec<u8>) {
    let (answer, running) = match crate::effect_status_list::lookup_running(is_running, || {
        store.ledger_lookup_capped(peer_fp, effect, peer_max_body)
    }) {
        Ok((answer, running)) => (Ok(answer), running),
        Err(error) => (Err(error), false),
    };
    // The answer word is computed with the frame so the log line below can
    // never name a different answer than the one sent.
    let (header, body, status) = match answer {
        Ok(CappedLedgerAnswer::NotFound { .. }) if running => (
            effect_status_running_header(&effect.incarnation, effect.seq, store.ledger_epoch()),
            Vec::new(),
            EffectStatusKind::NotFound,
        ),
        Ok(CappedLedgerAnswer::Recorded { kind, body }) => match terminal_kind_from_store(&kind) {
            Some(kind) => {
                let (body_omitted, body) = match body {
                    CappedLedgerBody::Present(body) => (false, body),
                    CappedLedgerBody::Omitted { .. } => (true, Vec::new()),
                };
                let header = effect_status_result_header(
                    &effect.incarnation,
                    effect.seq,
                    store.ledger_epoch(),
                    EffectStatusKind::Recorded,
                    Some(kind),
                    body_omitted,
                    true,
                );
                (header, body, EffectStatusKind::Recorded)
            }
            None => {
                tracing::error!(target: "runtime", effect_id = %effect, detail = %kind,
                    "a ledger row has an invalid recorded kind");
                let (header, body) = busy_effect_status(effect, store.ledger_epoch());
                (header, body, EffectStatusKind::Busy)
            }
        },
        Ok(CappedLedgerAnswer::NotFound { ledger_complete }) => {
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::NotFound,
                None,
                false,
                ledger_complete,
            );
            (header, Vec::new(), EffectStatusKind::NotFound)
        }
        Ok(CappedLedgerAnswer::NotDispatched) => {
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::NotFound,
                None,
                false,
                true,
            );
            (header, Vec::new(), EffectStatusKind::NotFound)
        }
        Ok(CappedLedgerAnswer::Confirmed) if v2 => {
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::Confirmed,
                None,
                false,
                true,
            );
            (header, Vec::new(), EffectStatusKind::Confirmed)
        }
        Ok(CappedLedgerAnswer::Confirmed) | Ok(CappedLedgerAnswer::Expired) => {
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                store.ledger_epoch(),
                EffectStatusKind::Expired,
                None,
                false,
                true,
            );
            (header, Vec::new(), EffectStatusKind::Expired)
        }
        Err(e) => {
            tracing::error!(target: "runtime", effect_id = %effect, peer_id = %peer_fp, error = %e,
                "ledger lookup failed");
            let (header, body) = busy_effect_status(effect, store.ledger_epoch());
            (header, body, EffectStatusKind::Busy)
        }
    };
    crate::effect_status_list::log_effect_status_answer(peer_fp, effect, status, running);
    (header, body)
}

/// The `busy` answer to an `effect_status` query this daemon cannot answer
/// now: the query limiter throttled it, the ledger lookup or its task failed,
/// or the ledger row has a kind it cannot report.
fn busy_effect_status(effect: &EffectRef, ledger_epoch: &str) -> (Vec<u8>, Vec<u8>) {
    // `ledger_complete` is schema-required but meaningless for busy; true
    // avoids implying an incomplete ledger for a throttled query.
    (
        effect_status_result_header(
            &effect.incarnation,
            effect.seq,
            ledger_epoch,
            EffectStatusKind::Busy,
            None,
            false,
            true,
        ),
        Vec::new(),
    )
}

fn terminal_kind_from_store(kind: &str) -> Option<CallFrameKind> {
    match kind {
        "response" => Some(CallFrameKind::Response),
        "error" => Some(CallFrameKind::Error),
        _ => None,
    }
}

/// What one session assertion proved (fed-wire §3.6.1).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SessionAssertionOutcome {
    Unreadable(String),
    /// The roster row has no attested key, so there is nothing to check.
    NoAttestedKey,
    /// The assertion verified and the stored counter advanced to this value.
    Verified(u32),
    /// The session stays unverified. The reason names a check, never bytes
    /// from the assertion.
    NotVerified(String),
}

/// Verify `assertion` against the peer's stored attested key and counter,
/// then advance the stored counter. Blocking: it reads and writes the store
/// and checks an ECDSA signature. The counter update is a compare-and-swap on
/// both the key and the previous counter, so a replayed assertion, a racing
/// session or a re-enrollment that replaced the key all lose.
pub(super) fn check_session_assertion(
    store: &FedStore,
    peer: PublicKey,
    handshake_hash: &[u8; 32],
    assertion: &[u8],
    before_counter_cas: impl FnOnce(),
) -> SessionAssertionOutcome {
    use SessionAssertionOutcome::{NoAttestedKey, NotVerified, Verified};
    let (public_key, previous) = match store.session_proof_row(peer) {
        Ok(SessionProofRow::Absent) => return NoAttestedKey,
        Ok(SessionProofRow::AppAttest(_, None)) => {
            return NotVerified("no recorded counter".into())
        }
        Ok(SessionProofRow::AppAttest(key, Some(counter))) => (key, counter),
        Ok(SessionProofRow::Android(..)) => {
            return NotVerified("the recorded proof is of the other kind".into())
        }
        Err(error) => {
            return SessionAssertionOutcome::Unreadable(format!("roster read failed: {error}"))
        }
    };
    let next = match fed_core::app_attest::verify_assertion(
        assertion,
        &public_key,
        previous,
        &fed_core::app_attest::session_client_data_hash(handshake_hash),
        crate::qr_pairing::ALFONSO_APP_ID,
    ) {
        Ok(next) => next,
        Err(error) => return NotVerified(format!("{error} check failed")),
    };
    before_counter_cas();
    match store.roster_advance_attest_counter(peer, &public_key, previous, next) {
        Ok(true) => Verified(next),
        Ok(false) => NotVerified("attested key or counter changed before the update".into()),
        Err(error) => {
            SessionAssertionOutcome::Unreadable(format!("counter update failed: {error}"))
        }
    }
}

/// What one session's Android signature proved (fed-wire §3.6.1).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AndroidSignatureOutcome {
    Unreadable(String),
    /// The roster row has no attested key, so there is nothing to check.
    NoAttestedKey,
    /// Signed by the row's key, whose proof has this state.
    Verified(ProofState),
    /// The session stays unverified. The reason names a check, never bytes.
    NotVerified(String),
}

/// Verify `signature` against the peer's stored Android key. Blocking. There is
/// no counter: the signed handshake hash is unique to the session, and the key
/// can't leave the phone's hardware.
pub(super) fn check_android_signature(
    store: &FedStore,
    peer: PublicKey,
    handshake_hash: &[u8; 32],
    signature: &[u8],
) -> AndroidSignatureOutcome {
    use AndroidSignatureOutcome::{NoAttestedKey, NotVerified, Verified};
    let (public_key, state) = match store.session_proof_row(peer) {
        Ok(SessionProofRow::Absent) => return NoAttestedKey,
        Ok(SessionProofRow::Android(key, state)) => (key, state),
        Ok(SessionProofRow::AppAttest(..)) => {
            return NotVerified("the recorded proof is of the other kind".into())
        }
        Err(error) => {
            return AndroidSignatureOutcome::Unreadable(format!("roster read failed: {error}"))
        }
    };
    match crate::android_attest::verify_session_signature(
        &public_key,
        fed_core::pairing::ProofChallenge::session(handshake_hash).as_bytes(),
        signature,
    ) {
        Ok(()) => Verified(state),
        Err(error) => NotVerified(format!("{error} check failed")),
    }
}

impl PeerSession {
    /// Whether this peer's roster row is of class `phone`, the only class a
    /// session assertion can mark.
    fn is_phone(&self) -> bool {
        self.link
            .admission
            .roster_entry()
            .and_then(|entry| entry.device_class)
            == Some(DeviceClass::Phone)
    }

    fn log_release_build(&self, outcome: &str) {
        let peer = self.peer();
        tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
            name = %peer.name, detail = outcome,
            "checked the release build of the peer of a session");
    }

    const LOGGED_NUMBERS: usize = 8;

    /// One INFO line per session, the first time the peer sends any status
    /// query (a single `effect_status` or an effects-v2 list), so a peer
    /// checking call outcomes is visible without debug logging. On most
    /// reconnects this is the peer's routine check of its newest recorded
    /// call, which confirms this side's ledger still holds it, not a call left
    /// unsettled. The count and the call numbers (the first
    /// [`LOGGED_NUMBERS`](Self::LOGGED_NUMBERS)) are the first query's alone.
    /// Later queries on the same session leave only the line of each answer.
    fn log_status_reconcile_once(&self, effects: &[EffectRef]) {
        if self
            .status_reconcile_logged
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let peer = self.peer();
            let seqs: Vec<u64> = effects
                .iter()
                .map(|effect| effect.seq)
                .take(Self::LOGGED_NUMBERS)
                .collect();
            tracing::info!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                name = %peer.name, count = effects.len(), ?seqs,
                "a peer is checking call outcomes in this session");
        }
    }

    /// Handle the session's first-frame assertion (fed-wire §3.6.1). The
    /// session is marked only after verification and the durable counter
    /// update both succeed. An unavailable store calls for a new session,
    /// not an unverified session that keeps using an unread result.
    pub(super) async fn on_session_assertion(&self, assertion: Vec<u8>) -> bool {
        if !self.is_phone() {
            return true;
        }
        self.session_assertion_handled
            .store(true, Ordering::Release);
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer().public_key;
        let handshake_hash = self.handshake_hash;
        #[cfg(test)]
        let hook = self
            .before_attest_counter_cas
            .lock()
            .expect("attest hook lock poisoned")
            .take();
        #[cfg(not(test))]
        let hook: Option<Box<dyn FnOnce() + Send>> = None;
        // The signature check and the store work stay off the async workers.
        let outcome = run_blocking("session assertion", move || {
            check_session_assertion(&store, peer, &handshake_hash, &assertion, || {
                if let Some(hook) = hook {
                    hook();
                }
            })
        })
        .await
        .unwrap_or_else(|_| SessionAssertionOutcome::Unreadable("verification task failed".into()));
        match outcome {
            SessionAssertionOutcome::NoAttestedKey => {}
            SessionAssertionOutcome::Verified(_) => {
                self.release_build.raise(ProofLevel::Full);
                self.log_release_build("release build verified");
                // A verified session can now see consent-key and declared
                // operations. Wake the session loop to publish them.
                self.link
                    .admission
                    .catalog_authority_changed
                    .notify_waiters();
            }
            SessionAssertionOutcome::NotVerified(reason) => {
                self.log_release_build(&format!("release build not verified: {reason}"));
            }
            SessionAssertionOutcome::Unreadable(reason) => {
                self.log_release_build(&format!("release build couldn't be checked: {reason}"));
                return false;
            }
        }
        true
    }

    /// Handle the Android form of the session's first frame. As for App Attest,
    /// a failed read asks for a fresh session; an invalid proof does not.
    pub(super) async fn on_android_signature(&self, signature: Vec<u8>) -> bool {
        if !self.is_phone() {
            return true;
        }
        self.session_assertion_handled
            .store(true, Ordering::Release);
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer().public_key;
        let handshake_hash = self.handshake_hash;
        let outcome = run_blocking("Android session signature", move || {
            check_android_signature(&store, peer, &handshake_hash, &signature)
        })
        .await
        .unwrap_or_else(|_| AndroidSignatureOutcome::Unreadable("verification task failed".into()));
        match outcome {
            AndroidSignatureOutcome::Verified(ProofState::Accepted) => {}
            // The key stays recorded so the phone can learn why it no longer counts.
            AndroidSignatureOutcome::Verified(ProofState::Withdrawn) => {
                self.log_release_build("release build not verified: its proof was withdrawn");
                return true;
            }
            AndroidSignatureOutcome::NoAttestedKey
            | AndroidSignatureOutcome::Verified(
                ProofState::Waiting | ProofState::Refused(_) | ProofState::WaitedTooLong,
            ) => return true,
            AndroidSignatureOutcome::NotVerified(reason) => {
                self.log_release_build(&format!("release build not verified: {reason}"));
                return true;
            }
            AndroidSignatureOutcome::Unreadable(reason) => {
                self.log_release_build(&format!("release build couldn't be checked: {reason}"));
                return false;
            }
        }
        if !self.release_build.raise(ProofLevel::Full) {
            // The stored proof changed after the check read it, and the
            // session is already closing for that.
            self.log_release_build("release build not verified: the recorded proof changed");
            return true;
        }
        self.log_release_build("release build verified");
        self.link
            .admission
            .catalog_authority_changed
            .notify_waiters();
        true
    }

    async fn proof_retry_close(&self) -> CloseReason {
        self.close_with_bye(FED_REKEY_NEEDED_BYE).await;
        CloseReason::LocalBye {
            code: FED_REKEY_NEEDED_BYE.into(),
        }
    }

    /// A phone whose session never sent a usable first frame assertion still
    /// gets its one line per session, at close.
    async fn log_missing_session_assertion(&self) {
        if self.session_assertion_handled.load(Ordering::Acquire) || !self.is_phone() {
            return;
        }
        let store = Arc::clone(&self.shared.store);
        let peer = self.peer().public_key;
        let attested = run_blocking("session assertion key read", move || {
            store
                .roster_attestation(peer)
                .map(|row| row.is_some_and(|row| row.public_key.is_some()))
        })
        .await;
        match attested {
            Ok(Ok(true)) => self.log_release_build(
                "release build not verified: no session assertion as the first frame",
            ),
            // Otherwise only the refusals of its calls show, as for a module
            // that isn't there.
            Ok(Ok(false)) => self.log_release_build(
                "release build not verified: this computer has no accepted proof of the phone, \
                 so it was offered only what its permission group lists",
            ),
            _ => {}
        }
    }
}
