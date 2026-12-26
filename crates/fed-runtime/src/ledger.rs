use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

#[cfg(test)]
use crate::runtime::DispatchAuthoritySnapshot;
use fed_core::identity::PublicKey;

use crate::{
    forwarder::{
        AdmissionDecision, CallMeta, EffectAdmission, EffectRegistry, TypedAdmissionResult,
    },
    store::{AuditEvent, FedStore, LedgerAdmitDecision, LedgerRetentionResult},
};

#[cfg(test)]
use crate::forwarder::RingAdmission;

/// Per-peer accumulator for time when a serving ledger is reachable.
///
/// The clock advances only while its owning session is active. Ledger writes can
/// accrue the elapsed time in their own transaction so each row is stamped at the
/// reachable-time value that was current when it was admitted or recorded. Time
/// stays in memory until real ledger work can fold it into a commit; a crash can
/// therefore only lose pending time and retain outcomes longer, never prune early.
///
/// A ledger write claims the pending time before its transaction starts and
/// gives back whatever its commit did not spend. The lock is held only for that
/// bookkeeping, never across the transaction and its fsync. Claiming is what
/// keeps two concurrent writes from both spending the same milliseconds: a
/// second write that starts while the first is in flight finds the pending
/// time already taken, so it can fold in only time sampled after that claim.
pub struct LedgerReachability {
    store: Arc<FedStore>,
    peer_fp: String,
    state: StdMutex<ReachabilityState>,
    maintenance: tokio::sync::Notify,
}

struct ReachabilityState {
    active: bool,
    last_sampled: Instant,
    pending_ms: u64,
}

impl ReachabilityState {
    fn sample(&mut self, now: Instant) {
        if !self.active {
            return;
        }
        let elapsed_ms =
            u64::try_from(now.duration_since(self.last_sampled).as_millis()).unwrap_or(u64::MAX);
        self.pending_ms = self.pending_ms.saturating_add(elapsed_ms);
        self.last_sampled = now;
    }

    /// Sample, then hand all pending time to one ledger write.
    fn claim(&mut self, now: Instant) -> u64 {
        self.sample(now);
        std::mem::take(&mut self.pending_ms)
    }
}

impl LedgerReachability {
    pub fn new(store: Arc<FedStore>, peer_fp: String) -> Self {
        Self {
            store,
            peer_fp,
            state: StdMutex::new(ReachabilityState {
                active: true,
                last_sampled: Instant::now(),
                pending_ms: 0,
            }),
            maintenance: tokio::sync::Notify::new(),
        }
    }

    fn lock_state(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ReachabilityState>, cortexkit_store::StoreError> {
        self.state.lock().map_err(|_| {
            cortexkit_store::StoreError::Backend(
                "serving ledger reachability clock is poisoned".into(),
            )
        })
    }

    fn claim_pending(&self) -> Result<u64, cortexkit_store::StoreError> {
        Ok(self.lock_state()?.claim(Instant::now()))
    }

    /// Return time a write claimed but did not persist, so a later write can.
    fn give_back(&self, unspent_ms: u64) {
        if unspent_ms > 0 {
            if let Ok(mut state) = self.lock_state() {
                state.pending_ms = state.pending_ms.saturating_add(unspent_ms);
            }
        }
    }

    pub fn accrue_within_committed<T, E: From<cortexkit_store::StoreError>>(
        &self,
        f: impl FnOnce(u64) -> Result<T, E>,
        committed: impl FnOnce(&T) -> bool,
    ) -> Result<T, E> {
        let claimed_ms = self.claim_pending()?;
        let result = f(claimed_ms);
        if !result.as_ref().is_ok_and(committed) {
            self.give_back(claimed_ms);
        } else {
            self.maintenance.notify_one();
        }
        result
    }

    /// False if the pass failed.
    fn prune_due(&self, retention_grace_ms: u64) -> bool {
        // Retain evidence rather than prune using an untrustworthy clock.
        let Ok(claimed_ms) = self.claim_pending() else {
            return false;
        };
        match self
            .store
            .ledger_prune_due(&self.peer_fp, claimed_ms, retention_grace_ms)
        {
            Ok(LedgerRetentionResult::Committed { accrued_ms, .. }) => {
                self.give_back(claimed_ms.saturating_sub(accrued_ms));
                true
            }
            Ok(LedgerRetentionResult::Noop) => {
                self.give_back(claimed_ms);
                true
            }
            Err(error) => {
                self.give_back(claimed_ms);
                tracing::error!(target: "ledger", peer_id = %self.peer_fp, %error,
                    "a retention pass over the call ledger failed");
                false
            }
        }
    }

    pub fn close(&self) {
        // Stop the clock in the same step that claims the pending time:
        // disconnected time must never accrue, and that includes the time the
        // flush below spends in its fsync.
        let claimed_ms = {
            let Ok(mut state) = self.lock_state() else {
                return;
            };
            let claimed_ms = state.claim(Instant::now());
            state.active = false;
            claimed_ms
        };
        match self
            .store
            .ledger_flush_reachable_time(&self.peer_fp, claimed_ms)
        {
            Ok(LedgerRetentionResult::Committed { accrued_ms, .. }) => {
                self.give_back(claimed_ms.saturating_sub(accrued_ms));
            }
            Ok(LedgerRetentionResult::Noop) => self.give_back(claimed_ms),
            Err(error) => {
                self.give_back(claimed_ms);
                tracing::error!(target: "ledger", peer_id = %self.peer_fp, %error,
                    "could not flush the call ledger while a session closed");
            }
        }
        // A failed flush leaves the time in memory only, where a restart loses
        // it. That delays pruning, which is conservative.
    }
}

/// Serving-side retention helper for one authenticated peer.
///
/// A watermark waits in memory for the next write of the ledger. Pruning runs
/// when [`LedgerRetention::maintain`] finds it due.
pub struct LedgerRetention {
    store: Arc<FedStore>,
    peer_fp: String,
    retention_grace_ms: u64,
    settings: Option<tokio::sync::watch::Receiver<Option<crate::settings::Settings>>>,
    reachability: Arc<LedgerReachability>,
    confirmed_watermarks: StdMutex<HashMap<String, u64>>,
    /// Stored-metadata reads made by the unconfirmed-watermark fallback.
    #[cfg(test)]
    meta_reads: std::sync::atomic::AtomicUsize,
}

impl LedgerRetention {
    /// Production builds retention through `with_reachability` so it shares the
    /// peer's reachable-time clock with admission; this standalone form exists
    /// only for tests.
    #[cfg(test)]
    pub fn new(store: Arc<FedStore>, peer_fp: String, retention_grace_ms: u64) -> Self {
        let reachability = Arc::new(LedgerReachability::new(Arc::clone(&store), peer_fp.clone()));
        Self::with_reachability(store, peer_fp, retention_grace_ms, reachability)
    }

    pub(crate) fn with_reachability(
        store: Arc<FedStore>,
        peer_fp: String,
        retention_grace_ms: u64,
        reachability: Arc<LedgerReachability>,
    ) -> Self {
        Self {
            store,
            peer_fp,
            retention_grace_ms,
            settings: None,
            reachability,
            confirmed_watermarks: StdMutex::new(HashMap::new()),
            #[cfg(test)]
            meta_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn with_settings(
        mut self,
        settings: Option<tokio::sync::watch::Receiver<Option<crate::settings::Settings>>>,
    ) -> Self {
        self.settings = settings;
        self
    }

    pub fn close_reachable_time(&self) {
        self.reachability.close();
    }

    // The async wrappers below are best-effort maintenance, like the store
    // errors their closures already log and swallow: a panicked task is logged
    // by `run_blocking` and skipped, and the peer runtime carries on.
    pub(crate) async fn close_reachable_time_async(self: &Arc<Self>) {
        let retention = Arc::clone(self);
        let _ = crate::blocking::run_blocking("reachable-time close", move || {
            retention.close_reachable_time()
        })
        .await;
    }

    /// False if the pass failed.
    pub(crate) async fn prune_due_async(self: &Arc<Self>) -> bool {
        let retention = Arc::clone(self);
        crate::blocking::run_blocking("ledger retention", move || retention.prune_due())
            .await
            .unwrap_or(false)
    }

    pub(crate) fn note_retention_input_changed(&self) {
        self.reachability.maintenance.notify_one();
    }

    /// Prune when it's due, for as long as the session lasts. Never returns.
    ///
    /// Planning and pruning wait for the store's writer, behind the disk flushes
    /// of everybody else. This runs beside the session's frame loop, so that no
    /// frame waits for that.
    pub(crate) async fn maintain(self: Arc<Self>) {
        const RECOVERY_POLL: Duration = Duration::from_secs(300);
        // A pass that can't write, for example because the disk is full, is due
        // again at once. It waits instead, whatever else asks for a pass, so that
        // it doesn't fill the log until there is room.
        const FAILED_PASS_WAIT: Duration = Duration::from_secs(30);
        let mut settings = self.settings.clone();
        let mut recovery =
            tokio::time::interval_at(tokio::time::Instant::now() + RECOVERY_POLL, RECOVERY_POLL);
        recovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failed_until = tokio::time::Instant::now();
        let mut due = self.next_prune().await;
        loop {
            let mut earliest = failed_until;
            tokio::select! {
                () = self.reachability.maintenance.notified() => {}
                () = crate::settings::changed(&mut settings) => {}
                _ = recovery.tick() => {}
                () = tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)), if due.is_some() => {
                    let pruned = self.prune_due_async().await;
                    let now = tokio::time::Instant::now();
                    earliest = now + Duration::from_secs(1);
                    if !pruned {
                        failed_until = now + FAILED_PASS_WAIT;
                        earliest = failed_until;
                    }
                }
            }
            due = self.next_prune().await.map(|at| at.max(earliest));
        }
    }

    pub(crate) async fn next_prune(self: &Arc<Self>) -> Option<tokio::time::Instant> {
        let retention = Arc::clone(self);
        let delay = crate::blocking::run_blocking("ledger retention deadline", move || {
            let pending = {
                let mut state = retention.reachability.lock_state()?;
                state.sample(Instant::now());
                state.pending_ms
            };
            retention.store.ledger_retention_delay_ms(
                &retention.peer_fp,
                pending,
                retention.grace_ms(),
            )
        })
        .await;
        match delay {
            Ok(Ok(delay)) => delay
                .and_then(|ms| tokio::time::Instant::now().checked_add(Duration::from_millis(ms))),
            _ => Some(tokio::time::Instant::now() + Duration::from_secs(30)),
        }
    }

    pub(crate) async fn note_watermark_async(
        self: &Arc<Self>,
        watermark: fed_core::frame::EffectRef,
    ) {
        let retention = Arc::clone(self);
        let _ = crate::blocking::run_blocking("ledger watermark", move || {
            retention.note_watermark(&watermark)
        })
        .await;
    }

    pub(crate) async fn note_watermark_if_unconfirmed_async(
        self: &Arc<Self>,
        watermark: fed_core::frame::EffectRef,
    ) {
        let retention = Arc::clone(self);
        let _ = crate::blocking::run_blocking("ledger watermark fallback", move || {
            retention.note_watermark_if_unconfirmed(&watermark)
        })
        .await;
    }

    pub fn note_watermark(&self, watermark: &fed_core::frame::EffectRef) {
        // A refused read (tier 2, poisoned queue) is treated as "queued": the
        // write below is idempotent, and skipping it could lose a release.
        // A release frees room for the peer's next change, so it isn't left to
        // wait the way a watermark alone is.
        let has_queued_orphans = self
            .store
            .has_queued_orphan_releases(&self.peer_fp)
            .unwrap_or(true);
        let cached = self
            .confirmed_watermarks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&watermark.incarnation)
            .copied();
        if !has_queued_orphans && cached.is_some_and(|seq| watermark.seq <= seq) {
            return;
        }

        let noted = if has_queued_orphans {
            self.store
                .ledger_note_confirmed_watermark(&self.peer_fp, watermark)
        } else {
            self.store
                .ledger_defer_confirmed_watermark(&self.peer_fp, watermark)
        };
        match noted {
            Ok(Some(confirmed_seq)) => {
                self.confirmed_watermarks
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(watermark.incarnation.clone(), confirmed_seq);
                self.note_retention_input_changed();
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(target: "ledger", peer_id = %self.peer_fp, seq = watermark.seq,
                    %error,
                    "could not update the confirmed position in the call ledger");
            }
        }
    }

    /// Only a watermark that the store has taken in can skip the store job.
    /// Pending orphan releases still need the ledger write path.
    pub(crate) fn watermark_already_applied(&self, watermark: &fed_core::frame::EffectRef) -> bool {
        self.confirmed_watermarks.try_lock().is_ok_and(|cache| {
            cache
                .get(&watermark.incarnation)
                .is_some_and(|seq| watermark.seq <= *seq)
        }) && matches!(
            self.store.has_queued_orphan_releases(&self.peer_fp),
            Ok(false)
        )
    }

    /// Take in a call-carried watermark only when admission did not already fold
    /// it into the admitted-row transaction, as after a refusal or a replay.
    ///
    /// The confirmed-watermark cache answers first, so a watermark this helper
    /// already knows is confirmed costs no store access at all. Otherwise the
    /// stored metadata decides, and a confirmation it reports is cached for the
    /// next call. A failed metadata read is logged and treated as unconfirmed:
    /// noting a watermark twice changes nothing.
    pub fn note_watermark_if_unconfirmed(&self, watermark: &fed_core::frame::EffectRef) {
        if self
            .cached_confirmed_seq(&watermark.incarnation)
            .is_some_and(|seq| seq >= watermark.seq)
        {
            return;
        }
        #[cfg(test)]
        self.meta_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let stored = match self
            .store
            .ledger_meta_get(&self.peer_fp, &watermark.incarnation)
        {
            Ok(meta) => meta.and_then(|meta| meta.confirmed_watermark_seq),
            Err(error) => {
                tracing::warn!(target: "ledger", peer_id = %self.peer_fp, seq = watermark.seq,
                    %error,
                    "could not read the confirmed position in the call ledger; noting it again");
                None
            }
        };
        match stored {
            Some(seq) if seq >= watermark.seq => {
                self.cache_confirmed_seq(&watermark.incarnation, seq)
            }
            _ => self.note_watermark(watermark),
        }
    }

    fn cached_confirmed_seq(&self, incarnation: &str) -> Option<u64> {
        self.confirmed_watermarks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(incarnation)
            .copied()
    }

    /// Raise the cached confirmation for `incarnation`; never lowers it.
    fn cache_confirmed_seq(&self, incarnation: &str, seq: u64) {
        let mut cache = self
            .confirmed_watermarks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = cache.entry(incarnation.to_string()).or_insert(seq);
        *entry = (*entry).max(seq);
    }

    fn grace_ms(&self) -> u64 {
        let retention = self.settings.as_ref().and_then(|settings| {
            settings
                .borrow()
                .as_ref()
                .map(|settings| settings.live.ledger_retention_grace_ms)
        });
        retention.unwrap_or(self.retention_grace_ms)
    }

    /// False if the pass failed.
    pub fn prune_due(&self) -> bool {
        self.reachability.prune_due(self.grace_ms())
    }
}

/// Told when a ledgered admission is refused with `fed_ledger_full`, and when
/// the next change of the same peer is admitted again.
pub trait LedgerQuotaObserver: Send + Sync + 'static {
    /// The peer's byte quota would be exceeded (reserved plus settled bytes
    /// plus the call's own reservation), rather than only its row cap. The
    /// runtime uses it to flag a quota too small to sustain the local execution
    /// target.
    fn observe_reservation_driven_full(&self);
    /// Every further change is refused until the peer confirms earlier ones or
    /// the limits are raised: waiting for the changes under way doesn't help.
    fn observe_lasting_full(&self);
    fn observe_admitted(&self);
}

/// Effects-v1 serving admission: durable dedup for mutating calls, the legacy
/// in-memory ring for pure calls, and one shared namespace so a ledgered effect
/// id cannot be replayed later as `mutating:false`.
pub struct LedgerAdmission {
    store: Arc<FedStore>,
    /// The device this admission serves. Admission and settlement check it
    /// against the store's removal facts on every ledgered call.
    peer: PublicKey,
    effect_registry: Arc<EffectRegistry>,
    max_rows_per_peer: u64,
    max_bytes_per_peer: u64,
    reachability: Arc<LedgerReachability>,
    quota_observer: Option<Arc<dyn LedgerQuotaObserver>>,
    settings: Option<tokio::sync::watch::Receiver<Option<crate::settings::Settings>>>,
}

impl LedgerAdmission {
    /// Admission with an inactive clock so tests never accrue reachable time.
    /// Production always uses `with_reachability` with its session's clock.
    #[cfg(test)]
    pub fn new(
        store: Arc<FedStore>,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        effect_registry: Arc<EffectRegistry>,
    ) -> Self {
        let reachability = Arc::new(LedgerReachability::new(Arc::clone(&store), String::new()));
        reachability.lock_state().unwrap().active = false;
        let peer = store
            .ledger_test_peer_key("ledger-admission")
            .expect("seed the test peer's roster row");
        Self {
            store,
            peer,
            effect_registry,
            max_rows_per_peer,
            max_bytes_per_peer,
            reachability,
            quota_observer: None,
            settings: None,
        }
    }

    pub fn with_reachability(
        store: Arc<FedStore>,
        peer: PublicKey,
        max_rows_per_peer: u64,
        max_bytes_per_peer: u64,
        reachability: Arc<LedgerReachability>,
        effect_registry: Arc<EffectRegistry>,
    ) -> Self {
        Self {
            store,
            peer,
            effect_registry,
            max_rows_per_peer,
            max_bytes_per_peer,
            reachability,
            quota_observer: None,
            settings: None,
        }
    }

    pub fn with_quota_observer(mut self, observer: Arc<dyn LedgerQuotaObserver>) -> Self {
        self.quota_observer = Some(observer);
        self
    }

    pub(crate) fn with_settings(
        mut self,
        settings: Option<tokio::sync::watch::Receiver<Option<crate::settings::Settings>>>,
    ) -> Self {
        self.settings = settings;
        self
    }

    fn admit_pure(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
        self.lookup(peer_fp, call, false)
    }

    fn admit_ledgered_call(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        reservation_bytes: u64,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<TypedAdmissionResult, String> {
        let limits = self.settings.as_ref().and_then(|settings| {
            settings.borrow().as_ref().map(|settings| {
                (
                    settings.live.max_ledger_rows_per_peer,
                    settings.live.max_ledger_bytes_per_peer,
                )
            })
        });
        let (max_rows, max_bytes) =
            limits.unwrap_or((self.max_rows_per_peer, self.max_bytes_per_peer));
        let admit = |delta| {
            self.store.ledger_admit_claim(
                self.peer,
                peer_fp,
                &call.effect,
                reservation_bytes,
                max_rows,
                max_bytes,
                delta,
                call.confirmed_watermark.as_ref(),
                try_acquire,
                call.on_behalf_of.as_ref(),
            )
        };
        let result = self
            .reachability
            .accrue_within_committed(admit, |result| result.committed)
            .map_err(|error| {
                format!(
                    "serving ledger admission transaction failed for {}:{}: {error}",
                    call.effect.incarnation, call.effect.seq
                )
            })?;

        if let Some(observer) = &self.quota_observer {
            match result.decision {
                LedgerAdmitDecision::Admit => observer.observe_admitted(),
                LedgerAdmitDecision::LedgerFull {
                    reservation_driven,
                    lasting,
                } => {
                    if reservation_driven {
                        observer.observe_reservation_driven_full();
                    }
                    if lasting {
                        observer.observe_lasting_full();
                    }
                }
                _ => {}
            }
        }
        let decision = match result.decision {
            LedgerAdmitDecision::LedgerFull { .. } => AdmissionDecision::Refuse {
                code: "fed_ledger_full",
                message: "serving ledger quota is exhausted for this peer".to_string(),
            },
            LedgerAdmitDecision::Busy => AdmissionDecision::Refuse {
                code: "fed_busy",
                message: "max_in_flight reached".to_string(),
            },
            decision => admission_decision(decision),
        };
        Ok(TypedAdmissionResult {
            decision,
            committed: result.committed,
        })
    }
}

impl EffectAdmission for LedgerAdmission {
    fn lookup(&self, peer_fp: &str, call: &CallMeta, ledgered: bool) -> AdmissionDecision {
        let result = self.store.ledger_classify_claim(
            peer_fp,
            &call.effect,
            call.on_behalf_of.as_ref(),
            ledgered,
        );
        match result {
            Ok(LedgerAdmitDecision::Admit) => {
                let decision = self.effect_registry.classify(call, ledgered);
                if matches!(decision, AdmissionDecision::Admit)
                    && self.reachability.state.is_poisoned()
                {
                    return AdmissionDecision::Refuse {
                        code: "fed_dispatch_ambiguous",
                        message: "serving ledger reachability is unavailable".into(),
                    };
                }
                decision
            }
            Ok(decision) => match self.effect_registry.classify(call, ledgered) {
                refusal @ AdmissionDecision::Refuse {
                    code: "fed_claim_mismatch" | "fed_dispatch_ambiguous",
                    ..
                } => refusal,
                _ => admission_decision(decision),
            },
            Err(error) => {
                tracing::error!(target:"ledger",%error,"ledger effect classification failed");
                AdmissionDecision::Refuse {
                    code: "fed_dispatch_ambiguous",
                    message: crate::forwarder::INTERNAL_WIRE_MESSAGE.into(),
                }
            }
        }
    }
    fn not_dispatched_audited(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        audit: &[AuditEvent],
    ) -> Result<(), String> {
        let record = |delta| {
            self.store.ledger_record_not_dispatched_audited(
                self.peer,
                peer_fp,
                &call.effect,
                delta,
                audit,
            )
        };
        self.reachability
            .accrue_within_committed(record, |result| result.committed())
            .map(|_| ())
            .map_err(|error| format!("serving ledger non-dispatch write failed: {error}"))
    }
    fn effect_registry(&self) -> Arc<EffectRegistry> {
        Arc::clone(&self.effect_registry)
    }

    fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
        self.admit_pure(peer_fp, call)
    }

    fn admit_ledgered(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        reservation_bytes: u64,
        try_acquire: &mut dyn FnMut() -> bool,
    ) -> Result<TypedAdmissionResult, String> {
        self.admit_ledgered_call(peer_fp, call, reservation_bytes, try_acquire)
    }

    /// Queue the orphan, and say whether the queue took it. A poisoned queue
    /// is tier 2 in `lock_poison`, so the store refuses and this reports it;
    /// the durable admitted row stays and recovery releases it later.
    fn abandon_admitted(&self, peer_fp: &str, effect: &fed_core::frame::EffectRef) -> bool {
        match self.store.abandon_admitted(peer_fp, effect) {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(target: "ledger", effect_id = %effect, %error,
                    "the call ledger refused to release a call");
                false
            }
        }
    }

    fn settle(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
    ) -> Result<(), String> {
        if !matches!(call.mutating, Some(true)) {
            return self
                .effect_registry
                .settle_without_reservation(&call.effect, call.on_behalf_of.clone());
        }
        self.settle_audited(peer_fp, call, outcome_kind, body, binary, &[])
            .map(|_| ())
    }

    fn settle_audited(
        &self,
        peer_fp: &str,
        call: &CallMeta,
        outcome_kind: &str,
        body: &[u8],
        binary: bool,
        audit: &[AuditEvent],
    ) -> Result<bool, String> {
        // The forwarder uses audited settlement after ledger admission,
        // including for declared reads whose route could not be tied to the
        // module process that supplied the catalog entry.
        let record = |delta| {
            self.store.ledger_record_audited(
                self.peer,
                peer_fp,
                &call.effect,
                outcome_kind,
                body,
                binary,
                delta,
                audit,
            )
        };
        let result = self
            .reachability
            .accrue_within_committed(record, |result| result.committed());
        result.map(|_| true).map_err(|error| {
            format!(
                "serving ledger outcome write failed for {}:{}: {error}",
                call.effect.incarnation, call.effect.seq
            )
        })
    }
}

fn admission_decision(decision: LedgerAdmitDecision) -> AdmissionDecision {
    match decision {
        LedgerAdmitDecision::Admit => AdmissionDecision::Admit,
        LedgerAdmitDecision::ClaimMismatch => AdmissionDecision::Refuse {
            code: "fed_claim_mismatch",
            message: "effect claim differs from the original call".into(),
        },
        LedgerAdmitDecision::ReplayRecorded { kind, body, binary } => match recorded_kind(&kind) {
            Some(kind) => AdmissionDecision::ReplayRecorded { kind, body, binary },
            None => AdmissionDecision::Refuse {
                code: "fed_dispatch_ambiguous",
                message: "unknown recorded outcome".into(),
            },
        },
        LedgerAdmitDecision::Expired => AdmissionDecision::Refuse {
            code: "fed_outcome_expired",
            message: "outcome expired from the serving ledger".into(),
        },
        LedgerAdmitDecision::Fenced => AdmissionDecision::Refuse {
            code: "fed_seq_fenced",
            message: "effect sequence is fenced by the serving ledger".into(),
        },
        // Never ran: the serving side refused before admitting anything.
        LedgerAdmitDecision::PeerRemoved => AdmissionDecision::Refuse {
            code: "fed_tombstoned",
            message: "this device was removed".into(),
        },
        LedgerAdmitDecision::LedgerFull { .. } | LedgerAdmitDecision::Busy => {
            AdmissionDecision::Refuse {
                code: "fed_internal",
                message: "read-only classification returned a quota decision".into(),
            }
        }
    }
}

fn recorded_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "response" => Some("response"),
        "error" => Some("error"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::LedgerAnswer;

    #[test]
    fn unreadable_recorded_outcome_is_uncertain() {
        let decision = admission_decision(LedgerAdmitDecision::ReplayRecorded {
            kind: "unrecognized".into(),
            body: Vec::new(),
            binary: false,
        });
        assert!(matches!(
            decision,
            AdmissionDecision::Refuse {
                code: "fed_dispatch_ambiguous",
                ..
            }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn retention_store_wait_keeps_async_peer_tasks_running() {
        use crate::store::FaultPoint;
        let (store, dir) = temp_store("retention-async-progress");
        let peer = "peer-progress";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer, &effect);
        store
            .ledger_note_confirmed_watermark(peer, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer, 100);
        let retention = Arc::new(make_retention(Arc::clone(&store), peer, 100, reachability));
        let (park, progress) = crate::runtime::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, park);
        let (work_retention, final_retention) = (Arc::clone(&retention), retention);
        let work = tokio::spawn(async move { work_retention.prune_due_async().await });
        let progressed = progress.await.unwrap();
        work.await.unwrap();
        assert!(
            progressed,
            "retention blocked the async heartbeat until the store was released"
        );
        assert_eq!(
            store.ledger_lookup(peer, &effect).unwrap(),
            LedgerAnswer::Recorded {
                binary: false,
                kind: "response".into(),
                body: b"ok".to_vec()
            }
        );
        final_retention.prune_due_async().await;
        assert_eq!(
            store.ledger_lookup(peer, &effect).unwrap(),
            LedgerAnswer::Expired
        );
        std::fs::remove_dir_all(dir).ok();
    }

    /// A full disk fails every pass. The next one comes after a while, not every
    /// second, also if a change of the ledger asks for one meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_failed_pass_is_tried_again_after_a_while() {
        use crate::store::FaultPoint;
        let (store, dir) = temp_store("retention-failed-pass");
        let peer = "peer-full-disk";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer, &effect);
        store
            .ledger_note_confirmed_watermark(peer, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer, 100);
        let retention = Arc::new(make_retention(Arc::clone(&store), peer, 100, reachability));
        store.fault_hooks().arm(FaultPoint::BeforeLedgerCommit);
        let started = tokio::time::Instant::now();
        let upkeep = tokio::spawn(Arc::clone(&retention).maintain());
        let pruned = || store.ledger_lookup(peer, &effect).unwrap() == LedgerAnswer::Expired;
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            retention.note_retention_input_changed();
            assert!(!pruned(), "tried again after {:?}", started.elapsed());
        }
        tokio::time::timeout(Duration::from_secs(120), async {
            while !pruned() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("the pass was never tried again");
        upkeep.abort();
        let _ = upkeep.await;
        drop((retention, store));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn close_store_wait_keeps_async_peer_tasks_running() {
        use crate::store::FaultPoint;
        let (store, dir) = temp_store("close-async-progress");
        let peer = "peer-progress";
        seed_recorded(&store, peer, &effect(INCARNATION, 1));
        let reachability = frozen_reachability(Arc::clone(&store), peer, 100);
        let retention = Arc::new(make_retention(
            Arc::clone(&store),
            peer,
            100,
            Arc::clone(&reachability),
        ));
        let (park, progress) = crate::runtime::async_progress_probe::probe();
        store
            .fault_hooks()
            .arm_callback(FaultPoint::BeforeLedgerCommit, park);
        let work_retention = Arc::clone(&retention);
        let work = tokio::spawn(async move { work_retention.close_reachable_time_async().await });
        let progressed = progress.await.unwrap();
        work.await.unwrap();
        assert!(
            progressed,
            "close blocked the async heartbeat until the store was released"
        );
        {
            let state = reachability.state.lock().unwrap();
            assert!(!state.active);
            assert_eq!(
                state.pending_ms, 100,
                "failed commit must retain the sampled reachable time"
            );
        }
        retention.close_reachable_time_async().await;
        assert_eq!(reachability.state.lock().unwrap().pending_ms, 0);
        std::fs::remove_dir_all(dir).ok();
    }
    use crate::forwarder::{
        CallSurfaceKind, DispatchOutcome, Forwarder, InboundCall, LocalDispatch,
    };
    use cortexkit_store::{StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{CallSurface, EffectRef},
        profile::Profile,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    const INCARNATION: &str = "1c56cf6c-6d3d-4a9e-9d3a-2f6e9a1d4b42";

    mod reachability_claims {
        include!("ledger_claim_tests.rs");
    }

    struct CountingDispatch {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LocalDispatch for CountingDispatch {
        async fn call(
            &self,
            _effect: &fed_core::frame::EffectRef,
            _module: &str,
            _surface: CallSurfaceKind,
            _body: Vec<u8>,
            _framed: bool,
        ) -> DispatchOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            DispatchOutcome::Response {
                body: b"dispatched".to_vec(),
                binary: false,
            }
        }

        async fn cancel(&self, _effect: &fed_core::frame::EffectRef) {}
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "callosum".to_string(),
            storage_namespace: "default".to_string(),
            isolation: cortexkit_store::Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    pub(super) fn temp_store(tag: &str) -> (Arc<FedStore>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "fed-ledger-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        (Arc::new(FedStore::open(&descriptor(&dir)).unwrap()), dir)
    }

    fn pure_call(effect: EffectRef) -> InboundCall {
        InboundCall {
            on_behalf_of: None,
            origin: None,
            peer_call_origin_v1: false,
            effect,
            module: "stub".to_string(),
            surface: CallSurface::Tool,
            mutating: Some(false),
            confirmed_watermark: None,
            peer_mgmt_v1: false,
            authority_snapshot: DispatchAuthoritySnapshot {
                device_class: None,
                effective_verified: true,
                org_grant_exposure: None,
                static_expose: Arc::from([fed_core::profile::ExposeEntry::Tool {
                    module: "stub".into(),
                    tool: "stub_echo".into(),
                }]),
                exposure_indeterminate: false,
                session_generation: 1,
                authority_generation: 0,
                capability_generation: 0,
                local_membership_generation: 0,
                exposure_provenance: crate::store::ExposureProvenance::Local,
                exposure_generation: 0,
                unavailable_modules: Default::default(),
                restart_offers: None,
                declared_grants: None,
                device_access_pending: false,
                device_enabled: None,
                grant_lease: None,
            },
            deadline_ms: 5_000,
            framed: false,
            body: br#"{"name":"stub_echo","arguments":{}}"#.to_vec(),
        }
    }

    pub(super) fn effect(incarnation: &str, seq: u64) -> EffectRef {
        EffectRef {
            incarnation: incarnation.to_string(),
            seq,
        }
    }

    /// Give `peer_fp` serving-ledger state under [`INCARNATION`]. A confirmed
    /// watermark is recorded only for an incarnation the server already holds
    /// state for, so tests that watch a watermark land start from this.
    pub(super) fn hold_ledger_state(store: &FedStore, peer_fp: &str) {
        store
            .ledger_meta_set(peer_fp, INCARNATION, &crate::store::LedgerMeta::default())
            .unwrap();
    }

    fn seed_recorded(store: &FedStore, peer_fp: &str, effect: &EffectRef) {
        store
            .ledger_admit_typed(
                peer_fp,
                effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store
            .ledger_record(peer_fp, effect, "response", b"ok", false, 0)
            .unwrap();
    }

    fn frozen_reachability(
        store: Arc<FedStore>,
        peer_fp: &str,
        pending_ms: u64,
    ) -> Arc<LedgerReachability> {
        let reachability = Arc::new(LedgerReachability::new(store, peer_fp.to_string()));
        {
            let mut state = reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.active = false;
            state.last_sampled = Instant::now();
            state.pending_ms = pending_ms;
        }
        reachability
    }

    fn make_retention(
        store: Arc<FedStore>,
        peer_fp: &str,
        grace_ms: u64,
        reachability: Arc<LedgerReachability>,
    ) -> LedgerRetention {
        LedgerRetention::with_reachability(store, peer_fp.to_string(), grace_ms, reachability)
    }

    #[test]
    fn quota_refusal_does_not_consume_reachable_time_or_take_a_permit() {
        let (store, dir) = temp_store("quota-refusals");
        let peer = "peer";
        let clock = frozen_reachability(Arc::clone(&store), peer, 100);
        let admission = LedgerAdmission::with_reachability(
            Arc::clone(&store),
            store.ledger_test_peer_key("ledger-admission").unwrap(),
            4,
            1024 * 1024 + 7,
            Arc::clone(&clock),
            EffectRegistry::new(),
        );
        let mut call = CallMeta {
            effect: effect(INCARNATION, 1),
            on_behalf_of: None,
            mutating: Some(true),
            confirmed_watermark: None,
        };
        let first = admission
            .admit_ledgered(peer, &call, 1024 * 1024, &mut || true)
            .unwrap();
        assert!(matches!(first.decision, AdmissionDecision::Admit));
        assert!(first.committed);
        assert_eq!(clock.state.lock().unwrap().pending_ms, 0);
        assert_eq!(
            store.ledger_usage(peer).unwrap().reserved_bytes,
            1024 * 1024
        );
        clock.state.lock().unwrap().pending_ms = 250;
        call.effect.seq = 2;
        let refused = admission
            .admit_ledgered(peer, &call, 1024 * 1024, &mut || {
                panic!("quota refusal must precede permit acquisition")
            })
            .unwrap();
        assert!(matches!(
            refused.decision,
            AdmissionDecision::Refuse {
                code: "fed_ledger_full",
                ..
            }
        ));
        assert!(!refused.committed);
        assert_eq!(clock.state.lock().unwrap().pending_ms, 250);
        let ordinary = admission
            .admit_ledgered(peer, &call, 7, &mut || true)
            .unwrap();
        assert!(matches!(ordinary.decision, AdmissionDecision::Admit));
        assert_eq!(
            store.ledger_usage(peer).unwrap().reserved_bytes,
            1024 * 1024 + 7
        );
        assert_eq!(clock.state.lock().unwrap().pending_ms, 0);
        std::fs::remove_dir_all(dir).ok();
    }

    /// What the last admission told health: whether later changes are refused.
    #[derive(Default)]
    struct Observed(StdMutex<Option<bool>>);

    impl LedgerQuotaObserver for Observed {
        fn observe_reservation_driven_full(&self) {}

        fn observe_lasting_full(&self) {
            *self.0.lock().unwrap() = Some(true);
        }

        fn observe_admitted(&self) {
            *self.0.lock().unwrap() = Some(false);
        }
    }

    #[test]
    fn health_learns_of_a_full_row_limit_and_of_the_next_admitted_change() {
        let (store, dir) = temp_store("row-limit-observed");
        let peer = "peer";
        let observed = Arc::new(Observed::default());
        let admission =
            LedgerAdmission::new(Arc::clone(&store), 2, u64::MAX, EffectRegistry::new())
                .with_quota_observer(observed.clone());
        let admit = |seq, confirmed: Option<u64>| {
            let call = CallMeta {
                effect: effect(INCARNATION, seq),
                on_behalf_of: None,
                mutating: Some(true),
                confirmed_watermark: confirmed.map(|seq| effect(INCARNATION, seq)),
            };
            admission
                .admit_ledgered(peer, &call, 10, &mut || true)
                .unwrap();
            *observed.0.lock().unwrap()
        };
        for seq in 1..=2 {
            assert_eq!(admit(seq, None), Some(false));
            store
                .ledger_record(peer, &effect(INCARNATION, seq), "response", b"", false, 0)
                .unwrap();
        }
        assert_eq!(admit(3, None), Some(true));
        assert_eq!(admit(3, Some(1)), Some(false));
        std::fs::remove_dir_all(dir).ok();
    }

    fn exposed_profile() -> Profile {
        let own = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public();
        let peer = fed_core::identity::DeviceKeypair::generate()
            .unwrap()
            .public()
            .to_hex();
        Profile::parse(
            &format!(
                r#"{{
                    "device_key_path": "/tmp/fed.key",
                    "expose_profiles": {{"test": {{"expose": [{{"module":"stub","tool":"stub_echo"}}]}}}},
                    "peers": [{{
                        "name": "peer",
                        "public_key_hex": "{peer}",
                        "expose_profile": "test",
                        "bind_identity": {{"project_root":"/a","session":"s"}}
                    }}]
                }}"#
            ),
            own,
        )
        .unwrap()
    }

    /// The async wrappers are best-effort maintenance on the peer runtime's
    /// task. A panic inside the blocking closure must come back as a logged,
    /// skipped step: the awaiting task keeps running, writes nothing for the
    /// panicked call, and the next call persists normally.
    #[tokio::test]
    async fn panicked_watermark_task_is_skipped_without_panicking_the_caller() {
        let (store, dir) = temp_store("watermark-join-error");
        let peer_fp = "peer-watermark-join-error";
        let retention = Arc::new(LedgerRetention::new(
            Arc::clone(&store),
            peer_fp.to_string(),
            1_000,
        ));
        hold_ledger_state(&store, peer_fp);

        crate::blocking::fault::arm_panic("ledger watermark");
        retention.note_watermark_async(effect(INCARNATION, 5)).await;
        assert_eq!(crate::blocking::fault::pending("ledger watermark"), 0);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, INCARNATION)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            None
        );

        retention.note_watermark_async(effect(INCARNATION, 5)).await;
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, INCARNATION)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(5)
        );

        drop(retention);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A confirmation that comes alone waits in memory, costs no commit, and is
    /// known at once. The pass that the retention plan asks for writes it.
    #[test]
    fn lone_watermarks_share_one_later_commit() {
        let (store, dir) = temp_store("watermark-repeat-cache");
        let peer_fp = "peer-watermark-repeat";
        let retention = LedgerRetention::new(Arc::clone(&store), peer_fp.to_string(), 1_000);
        let watermark = effect(INCARNATION, 5);
        hold_ledger_state(&store, peer_fp);
        let commits_before = store.durable_transaction_commit_count();

        assert_eq!(
            store.ledger_retention_delay_ms(peer_fp, 0, 1_000).unwrap(),
            None
        );
        for _ in 0..4 {
            retention.note_watermark(&watermark);
        }
        retention.note_watermark(&effect(INCARNATION, 7));

        assert_eq!(store.durable_transaction_commit_count(), commits_before);
        let confirmed = |store: &FedStore| {
            store
                .ledger_meta_get(peer_fp, INCARNATION)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq
        };
        assert_eq!(confirmed(&store), Some(7));
        let due = store
            .ledger_retention_delay_ms(peer_fp, 0, 1_000)
            .unwrap()
            .expect("a waiting confirmation plans its own write");
        assert!(due <= 30_000, "the confirmation would wait {due} ms");

        retention.prune_due();
        assert_eq!(store.durable_transaction_commit_count(), commits_before + 1);
        assert_eq!(
            store.ledger_retention_delay_ms(peer_fp, 0, 1_000).unwrap(),
            None
        );
        // Now it's in the file, not only in memory.
        drop(retention);
        drop(store);
        let store = FedStore::open(&descriptor(&dir)).unwrap();
        assert_eq!(confirmed(&store), Some(7));
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    /// A crash that loses a waiting confirmation only makes the row stay longer,
    /// and a prune uses the confirmation although nothing had written it.
    #[test]
    fn a_waiting_watermark_reaches_the_prune_and_its_loss_deletes_nothing() {
        for crashes in [true, false] {
            let (store, dir) = temp_store(&format!("watermark-waits-{crashes}"));
            let peer_fp = "peer-watermark-waits";
            let effect = effect(INCARNATION, 1);
            seed_recorded(&store, peer_fp, &effect);
            LedgerRetention::new(Arc::clone(&store), peer_fp.to_string(), 100)
                .note_watermark(&effect);
            let store = if crashes {
                drop(store);
                Arc::new(FedStore::open(&descriptor(&dir)).unwrap())
            } else {
                // Not old enough yet: the pass writes the confirmation and
                // deletes nothing.
                let young = frozen_reachability(Arc::clone(&store), peer_fp, 99);
                make_retention(Arc::clone(&store), peer_fp, 100, young).prune_due();
                assert!(matches!(
                    store.ledger_lookup(peer_fp, &effect).unwrap(),
                    LedgerAnswer::Recorded { .. }
                ));
                store
            };
            let old = frozen_reachability(Arc::clone(&store), peer_fp, 100);
            make_retention(Arc::clone(&store), peer_fp, 100, old).prune_due();
            let answer = store.ledger_lookup(peer_fp, &effect).unwrap();
            if crashes {
                assert!(
                    matches!(answer, LedgerAnswer::Recorded { .. }),
                    "{answer:?}"
                );
            } else {
                assert_eq!(answer, LedgerAnswer::Expired);
            }
            drop(store);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    /// The next write of the peer's ledger carries a waiting confirmation along,
    /// and so does the end of the session.
    #[test]
    fn a_waiting_watermark_goes_with_the_next_ledger_write_or_the_close() {
        for closes in [true, false] {
            let (store, dir) = temp_store(&format!("watermark-rides-{closes}"));
            let peer_fp = "peer-watermark-rides";
            hold_ledger_state(&store, peer_fp);
            let retention = LedgerRetention::new(Arc::clone(&store), peer_fp.to_string(), 1_000);
            retention.note_watermark(&effect(INCARNATION, 5));
            let commits = store.durable_transaction_commit_count();
            if closes {
                retention.close_reachable_time();
            } else {
                store
                    .ledger_admit_typed(
                        peer_fp,
                        &effect(INCARNATION, 6),
                        9,
                        fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                        fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                        0,
                        None,
                        &mut || true,
                    )
                    .unwrap();
            }
            assert_eq!(store.durable_transaction_commit_count(), commits + 1);
            drop(retention);
            drop(store);
            let store = FedStore::open(&descriptor(&dir)).unwrap();
            assert_eq!(
                store
                    .ledger_meta_get(peer_fp, INCARNATION)
                    .unwrap()
                    .unwrap()
                    .confirmed_watermark_seq,
                Some(5)
            );
            drop(store);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn regressed_cache_miss_uses_the_authoritative_durable_watermark() {
        let (store, dir) = temp_store("watermark-cache-regression");
        let peer_fp = "peer-watermark-regression";
        hold_ledger_state(&store, peer_fp);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect(INCARNATION, 7))
            .unwrap();
        let retention = LedgerRetention::new(Arc::clone(&store), peer_fp.to_string(), 1_000);
        let commits_before = store.durable_transaction_commit_count();

        retention.note_watermark(&effect(INCARNATION, 5));
        retention.note_watermark(&effect(INCARNATION, 6));

        assert_eq!(store.durable_transaction_commit_count(), commits_before);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, INCARNATION)
                .unwrap()
                .unwrap()
                .confirmed_watermark_seq,
            Some(7)
        );

        drop(retention);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn equal_watermark_still_drains_a_queued_orphan_release() {
        let (store, dir) = temp_store("watermark-cache-orphan-drain");
        let peer_fp = "peer-watermark-orphan";
        let retention = LedgerRetention::new(Arc::clone(&store), peer_fp.to_string(), 1_000);
        let watermark = effect(INCARNATION, 5);
        retention.note_watermark(&watermark);

        let orphan = effect(INCARNATION, 6);
        store
            .ledger_admit_typed(
                peer_fp,
                &orphan,
                9,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store.abandon_admitted(peer_fp, &orphan).unwrap();
        assert!(store.has_queued_orphan_releases(peer_fp).unwrap());
        assert_eq!(store.queued_orphan_releases(peer_fp), 1);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 9);
        let commits_before = store.durable_transaction_commit_count();

        retention.note_watermark(&watermark);

        assert_eq!(store.durable_transaction_commit_count() - commits_before, 1);
        assert!(!store.has_queued_orphan_releases(peer_fp).unwrap());
        assert_eq!(store.queued_orphan_releases(peer_fp), 0);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 0);

        drop(retention);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reachability_poison_refuses_ledger_write_and_prune() {
        let (store, dir) = temp_store("reachability-poison");
        let peer = "peer-poison";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer, &effect);
        store
            .ledger_note_confirmed_watermark(peer, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer, 100);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = reachability.state.lock().unwrap();
            panic!("poison reachability clock");
        }))
        .is_err());
        let mut wrote = false;
        let result = reachability.accrue_within_committed(
            |_| {
                wrote = true;
                Ok::<_, cortexkit_store::StoreError>(())
            },
            |_| true,
        );
        assert!(
            !wrote,
            "uncertain reachability must not be used in a ledger write"
        );
        assert!(result.is_err());
        reachability.prune_due(1);
        reachability.close();
        assert!(matches!(
            store.ledger_lookup(peer, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reachability_clock_advances_only_for_committed_typed_results() {
        let (store, dir) = temp_store("reachability-committed-bit");
        let reachability = LedgerReachability::new(store, "peer-fp".to_string());
        let before = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending_ms;
        std::thread::sleep(std::time::Duration::from_millis(2));
        let refused: Result<crate::store::LedgerAdmitResult, cortexkit_store::StoreError> =
            reachability.accrue_within_committed(
                |_| {
                    Ok(crate::store::LedgerAdmitResult {
                        decision: LedgerAdmitDecision::LedgerFull {
                            reservation_driven: true,
                            lasting: true,
                        },
                        committed: false,
                    })
                },
                |result| result.committed,
            );
        assert!(refused.is_ok());
        let after_refusal = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending_ms;
        assert!(after_refusal > before);

        std::thread::sleep(std::time::Duration::from_millis(2));
        let admitted: Result<crate::store::LedgerAdmitResult, cortexkit_store::StoreError> =
            reachability.accrue_within_committed(
                |_| {
                    Ok(crate::store::LedgerAdmitResult {
                        decision: LedgerAdmitDecision::Admit,
                        committed: true,
                    })
                },
                |result| result.committed,
            );
        assert!(admitted.is_ok());
        let after_commit = reachability
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending_ms;
        assert_eq!(after_commit, 0);
        drop(reachability);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn idle_retention_with_only_expired_floors_never_writes() {
        let (store, dir) = temp_store("retention-idle-no-write");
        let peer_fp = "peer-idle";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer_fp, &effect);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        store
            .ledger_prune(peer_fp, &effect.incarnation, effect.seq, 0)
            .unwrap();
        let durable_time = store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap()
            .reachable_time_ms;
        let commits = store.durable_transaction_commit_count();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 500);
        let retention = make_retention(
            Arc::clone(&store),
            peer_fp,
            1_000,
            Arc::clone(&reachability),
        );

        retention.prune_due();
        retention.prune_due();

        assert_eq!(store.durable_transaction_commit_count(), commits);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            durable_time
        );
        assert_eq!(
            reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pending_ms,
            500
        );
        drop(retention);
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn non_actionable_retention_candidates_never_write() {
        for (tag, seq, watermark, pending_ms, grace_ms) in [
            ("no-watermark", 1, None, 1_000, 100),
            ("above-watermark", 2, Some(1), 1_000, 100),
            ("below-grace", 1, Some(1), 99, 100),
        ] {
            let (store, dir) = temp_store(&format!("retention-{tag}"));
            let peer_fp = format!("peer-{tag}");
            let effect = effect(INCARNATION, seq);
            seed_recorded(&store, &peer_fp, &effect);
            if let Some(watermark) = watermark {
                store
                    .ledger_note_confirmed_watermark(
                        &peer_fp,
                        &EffectRef {
                            incarnation: INCARNATION.to_string(),
                            seq: watermark,
                        },
                    )
                    .unwrap();
            }
            let commits = store.durable_transaction_commit_count();
            let reachability = frozen_reachability(Arc::clone(&store), &peer_fp, pending_ms);
            let retention = make_retention(
                Arc::clone(&store),
                &peer_fp,
                grace_ms,
                Arc::clone(&reachability),
            );

            retention.prune_due();

            assert_eq!(
                store.durable_transaction_commit_count(),
                commits,
                "{tag} must remain a read-only retention pass"
            );
            assert!(matches!(
                store.ledger_lookup(&peer_fp, &effect).unwrap(),
                LedgerAnswer::Recorded { .. }
            ));
            drop(retention);
            drop(reachability);
            drop(store);
            std::fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn folded_admission_and_record_consume_pending_time_once() {
        let (store, dir) = temp_store("retention-no-double-accrual");
        let peer_fp = "peer-fold-once";
        let effect = effect(INCARNATION, 1);
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &crate::store::LedgerMeta {
                    reachable_time_ms: 10,
                    ..crate::store::LedgerMeta::default()
                },
            )
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 7);
        let admission = LedgerAdmission::with_reachability(
            Arc::clone(&store),
            store.ledger_test_peer_key("ledger-admission").unwrap(),
            64,
            u64::MAX,
            Arc::clone(&reachability),
            EffectRegistry::new(),
        );
        let call = CallMeta {
            on_behalf_of: None,
            effect: effect.clone(),
            mutating: Some(true),
            confirmed_watermark: None,
        };
        let mut acquire = || true;
        let admitted = admission
            .admit_ledgered(peer_fp, &call, 4_096, &mut acquire)
            .unwrap();
        assert!(admitted.committed);
        assert_eq!(
            store.ledger_row_reachable_stamps(peer_fp, &effect).unwrap(),
            (17, None),
            "ledger admission must accrue its clock's pending time"
        );

        reachability
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending_ms = 5;
        admission
            .settle(peer_fp, &call, "response", b"ok", false)
            .unwrap();
        assert_eq!(
            store.ledger_row_reachable_stamps(peer_fp, &effect).unwrap(),
            (17, Some(22))
        );
        let commits = store.durable_transaction_commit_count();
        let retention = make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability));
        retention.prune_due();
        reachability.close();

        assert_eq!(store.durable_transaction_commit_count(), commits);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            22
        );
        drop(retention);
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn failed_fold_retains_pending_time_for_retry() {
        let (store, dir) = temp_store("retention-failed-fold");
        let peer_fp = "peer-failed-fold";
        let effect = effect(INCARNATION, 1);
        store
            .ledger_meta_set(
                peer_fp,
                &effect.incarnation,
                &crate::store::LedgerMeta {
                    reachable_time_ms: 10,
                    ..crate::store::LedgerMeta::default()
                },
            )
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 7);
        store
            .fault_hooks()
            .arm(crate::store::FaultPoint::BeforeLedgerCommit);
        let mut acquire = || true;
        let failed = reachability.accrue_within_committed(
            |pending_ms| {
                store.ledger_admit_typed(
                    peer_fp,
                    &effect,
                    4_096,
                    64,
                    u64::MAX,
                    pending_ms,
                    None,
                    &mut acquire,
                )
            },
            |result| result.committed,
        );
        assert!(failed.is_err());
        assert_eq!(
            reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pending_ms,
            7
        );
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            10
        );

        let mut acquire = || true;
        reachability
            .accrue_within_committed(
                |pending_ms| {
                    store.ledger_admit_typed(
                        peer_fp,
                        &effect,
                        4_096,
                        64,
                        u64::MAX,
                        pending_ms,
                        None,
                        &mut acquire,
                    )
                },
                |result| result.committed,
            )
            .unwrap();
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            17
        );
        assert_eq!(
            reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pending_ms,
            0
        );
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn crash_drops_only_pending_time_and_cannot_prune_early() {
        let (store, dir) = temp_store("retention-crash-under-account");
        let peer_fp = "peer-crash";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer_fp, &effect);
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 500);
        let retention = make_retention(Arc::clone(&store), peer_fp, 500, Arc::clone(&reachability));
        retention.prune_due();
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            0
        );
        drop(retention);
        drop(reachability);
        drop(store);

        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            0
        );
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 0);
        make_retention(Arc::clone(&store), peer_fp, 500, Arc::clone(&reachability)).prune_due();
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn close_flush_survives_reconnect_without_counting_disconnected_time() {
        let (store, dir) = temp_store("retention-close-reconnect");
        let peer_fp = "peer-close";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer_fp, &effect);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 60);
        reachability.close();
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            60
        );
        drop(reachability);
        drop(store);
        std::thread::sleep(std::time::Duration::from_millis(2));

        let store = Arc::new(FedStore::open(&descriptor(&dir)).unwrap());
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            60,
            "disconnected wall time must not advance reachable time"
        );
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 40);
        make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability)).prune_due();
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Expired
        );
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn in_memory_due_boundary_accrues_and_prunes_atomically() {
        let (store, dir) = temp_store("retention-due-boundary");
        let peer_fp = "peer-boundary";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer_fp, &effect);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 99);
        let retention = make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability));
        let commits = store.durable_transaction_commit_count();

        retention.prune_due();
        assert_eq!(store.durable_transaction_commit_count(), commits);
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        reachability
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending_ms = 100;
        retention.prune_due();

        assert_eq!(store.durable_transaction_commit_count(), commits + 1);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().row_count, 0);
        let meta = store
            .ledger_meta_get(peer_fp, &effect.incarnation)
            .unwrap()
            .unwrap();
        assert_eq!(
            meta.reachable_time_ms, 0,
            "no row still needs time to accrue"
        );
        assert_eq!(meta.expired_floor_seq, Some(effect.seq));
        assert_eq!(
            reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pending_ms,
            0
        );
        drop(retention);
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn due_prune_is_incarnation_scoped_but_accrual_is_peer_wide() {
        let (store, dir) = temp_store("retention-incarnation-isolation");
        let peer_fp = "peer-incarnation-isolation";
        let effect_a = effect("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1);
        let effect_b = effect("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 1);
        seed_recorded(&store, peer_fp, &effect_a);
        seed_recorded(&store, peer_fp, &effect_b);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect_a)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 100);
        make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability)).prune_due();

        assert_eq!(
            store.ledger_lookup(peer_fp, &effect_a).unwrap(),
            LedgerAnswer::Expired
        );
        assert!(matches!(
            store.ledger_lookup(peer_fp, &effect_b).unwrap(),
            LedgerAnswer::Recorded { .. }
        ));
        assert_eq!(store.ledger_usage(peer_fp).unwrap().row_count, 1);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect_a.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            0,
            "the pruned incarnation no longer has a row that needs ageing"
        );
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect_b.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            100
        );
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn real_due_prune_uses_one_durable_commit() {
        let (store, dir) = temp_store("retention-one-commit");
        let peer_fp = "peer-one-commit";
        let effect = effect(INCARNATION, 1);
        seed_recorded(&store, peer_fp, &effect);
        store
            .ledger_note_confirmed_watermark(peer_fp, &effect)
            .unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 100);
        let retention = make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability));
        let commits = store.durable_transaction_commit_count();

        retention.prune_due();

        assert_eq!(store.durable_transaction_commit_count(), commits + 1);
        assert_eq!(
            store.ledger_lookup(peer_fp, &effect).unwrap(),
            LedgerAnswer::Expired
        );
        drop(retention);
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn queued_orphan_release_triggers_one_maintenance_commit() {
        let (store, dir) = temp_store("retention-orphan-maintenance");
        let peer_fp = "peer-orphan-maintenance";
        let effect = effect(INCARNATION, 1);
        store
            .ledger_admit_typed(
                peer_fp,
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();
        store.abandon_admitted(peer_fp, &effect).unwrap();
        let reachability = frozen_reachability(Arc::clone(&store), peer_fp, 10);
        let retention = make_retention(Arc::clone(&store), peer_fp, 100, Arc::clone(&reachability));
        let commits = store.durable_transaction_commit_count();

        retention.prune_due();

        assert_eq!(store.durable_transaction_commit_count(), commits + 1);
        assert_eq!(store.ledger_usage(peer_fp).unwrap().reserved_bytes, 0);
        assert_eq!(
            store
                .ledger_meta_get(peer_fp, &effect.incarnation)
                .unwrap()
                .unwrap()
                .reachable_time_ms,
            10
        );
        assert_eq!(
            reachability
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pending_ms,
            0
        );
        drop(retention);
        drop(reachability);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn live_admitted_effect_is_fenced_when_replayed_as_pure_without_dispatch() {
        let (store, dir) = temp_store("live-admitted-pure");
        let effect = EffectRef {
            incarnation: INCARNATION.to_string(),
            seq: 7,
        };
        store
            .ledger_admit_typed(
                "peer-fp",
                &effect,
                4096,
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                fed_core::profile::DEFAULT_MAX_LEDGER_BYTES_PER_PEER,
                0,
                None,
                &mut || true,
            )
            .map(|result| assert_eq!(result.decision, crate::store::LedgerAdmitDecision::Admit))
            .unwrap();

        let dispatch = Arc::new(CountingDispatch {
            calls: AtomicUsize::new(0),
        });
        let (out, mut incoming) = tokio::sync::mpsc::channel(1);
        let forwarder = Forwarder::new(
            Arc::clone(&dispatch),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                64,
                u64::MAX,
                EffectRegistry::new(),
            )),
            Arc::clone(&store),
            "peer-fp".to_string(),
            4,
            std::time::Duration::from_secs(1),
            true,
            u64::MAX,
            out,
        );
        let profile = exposed_profile();
        forwarder
            .on_call(&profile.peers[0], pure_call(effect))
            .await;

        let refusal = incoming.recv().await.unwrap();
        assert_eq!(refusal.kind, "error");
        let body: serde_json::Value = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(body["code"], "fed_seq_fenced");
        assert_eq!(dispatch.calls.load(Ordering::SeqCst), 0);
        drop(forwarder);
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod claims_tests {
    use super::tests::{effect, temp_store};
    use super::*;
    use fed_core::frame::EffectRef;
    use serde_json::json;

    #[test]
    fn claims_ledger_replays_compare_before_schema_floor_and_fence_and_never_rewrite_rows() {
        let (store, root) = temp_store("claims-ledger");
        let peer = "claims-peer";
        let incarnation = "00112233-4455-6677-8899-aabbccddeeff";
        let claim = json!({"kind":"agent","agent_id":"sage"});
        let changed = json!({"kind":"agent","agent_id":"other"});
        for seq in 1..=3 {
            let effect = effect(incarnation, seq);
            let admitted = store
                .ledger_admit_claim(
                    store.ledger_test_peer_key(peer).unwrap(),
                    peer,
                    &effect,
                    1024,
                    100,
                    100_000,
                    0,
                    None,
                    &mut || true,
                    Some(&claim),
                )
                .unwrap();
            assert!(admitted.committed);
            if seq == 1 {
                store
                    .ledger_record(peer, &effect, "response", b"executed", false, 0)
                    .unwrap();
            }
            if seq == 3 {
                store
                    .ledger_record_not_dispatched_audited(
                        store.ledger_test_peer_key(peer).unwrap(),
                        peer,
                        &effect,
                        0,
                        &[],
                    )
                    .unwrap();
            }
            for incoming in [Some(&changed), None] {
                assert_eq!(
                    store
                        .ledger_classify_claim(peer, &effect, incoming, true)
                        .unwrap(),
                    LedgerAdmitDecision::ClaimMismatch
                );
                let replay = store
                    .ledger_admit_claim(
                        store.ledger_test_peer_key(peer).unwrap(),
                        peer,
                        &effect,
                        1024,
                        100,
                        100_000,
                        0,
                        None,
                        &mut || panic!("replay acquired execution"),
                        incoming,
                    )
                    .unwrap();
                assert_eq!(replay.decision, LedgerAdmitDecision::ClaimMismatch);
                assert!(!replay.committed);
            }
            let unchanged = store
                .ledger_classify_claim(peer, &effect, Some(&claim), true)
                .unwrap();
            if seq == 1 {
                assert!(
                    matches!(unchanged,LedgerAdmitDecision::ReplayRecorded {body,..} if body==b"executed")
                );
            } else {
                assert_eq!(unchanged, LedgerAdmitDecision::Fenced);
            }
        }
        let mut meta = store.ledger_meta_get(peer, incarnation).unwrap().unwrap();
        meta.high_water_seq = Some(6);
        meta.expired_floor_seq = Some(4);
        store.ledger_meta_set(peer, incarnation, &meta).unwrap();
        assert_eq!(
            store
                .ledger_classify_claim(peer, &effect(incarnation, 4), None, true)
                .unwrap(),
            LedgerAdmitDecision::Expired
        );
        assert_eq!(
            store
                .ledger_classify_claim(peer, &effect(incarnation, 5), Some(&claim), false)
                .unwrap(),
            LedgerAdmitDecision::Admit
        );
        assert_eq!(
            store
                .ledger_classify_claim(peer, &effect(incarnation, 5), Some(&claim), true)
                .unwrap(),
            LedgerAdmitDecision::Fenced
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn claims_pure_inflight_ring_and_mutating_collision_compare_claims() {
        let tracker = EffectRegistry::new();
        let effect = EffectRef {
            incarnation: "00112233-4455-6677-8899-aabbccddeeff".into(),
            seq: 1,
        };
        let original = CallMeta {
            effect: effect.clone(),
            mutating: Some(false),
            confirmed_watermark: None,
            on_behalf_of: Some(json!({"kind":"agent","agent_id":"sage"})),
        };
        let reservation = tracker
            .reserve_claim(
                &effect,
                tracker.new_owner(),
                tokio_util::sync::CancellationToken::new(),
                original.on_behalf_of.clone(),
            )
            .unwrap();
        let ring = RingAdmission::with_tracker(Arc::clone(&tracker));
        for settled in [false, true] {
            if settled {
                assert!(tracker.settle_and_release(&reservation));
            }
            for mutating in [Some(false), Some(true)] {
                for incoming in [None, Some(json!({"kind":"agent","agent_id":"other"}))] {
                    let call = CallMeta {
                        on_behalf_of: incoming,
                        mutating,
                        ..original.clone()
                    };
                    assert!(matches!(
                        ring.admit("peer", &call),
                        AdmissionDecision::Refuse {
                            code: "fed_claim_mismatch",
                            ..
                        }
                    ));
                }
            }
            assert!(matches!(
                ring.admit("peer", &original),
                AdmissionDecision::Refuse {
                    code: "fed_duplicate_effect",
                    ..
                }
            ));
        }
        let (store, root) = temp_store("claims-pure-fence");
        let meta = crate::store::LedgerMeta {
            high_water_seq: Some(2),
            ..Default::default()
        };
        store
            .ledger_meta_set("peer", &effect.incarnation, &meta)
            .unwrap();
        let admission = LedgerAdmission::new(Arc::clone(&store), 100, 100_000, tracker);
        let changed = CallMeta {
            on_behalf_of: None,
            mutating: Some(true),
            ..original
        };
        assert!(matches!(
            admission.lookup("peer", &changed, true),
            AdmissionDecision::Refuse {
                code: "fed_claim_mismatch",
                ..
            }
        ));
        drop(admission);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod canonical_claim_metadata_tests {
    use super::tests::{effect, temp_store};
    use super::*;
    use serde_json::json;

    #[test]
    fn federated_claim_regression_canonical_metadata_ignores_names_at_store_boundary() {
        let (store, root) = temp_store("canonical-claim-metadata");
        let incarnation = "00112233-4455-6677-8899-aabbccddeeff";
        for (index,mut claim) in [json!({"kind":"agent","agent_id":"sage","agent_name":"Sage"}),
            json!({"kind":"worker","owner_module_id":"prefrontal","worker_ref":"a".repeat(64),"on_behalf_of":"sage","agent_name":"Sage"}),
            json!({"kind":"flow","flow_id":"digest","flow_version":1,"flow_install_id":"install","flow_code_hash":"a".repeat(64),"flow_name":"Digest"})].into_iter().enumerate() {
            let effect=effect(incarnation,index as u64+1);
            assert!(store.ledger_admit_claim(store.ledger_test_peer_key("peer").unwrap(), "peer",&effect,1024,100,100_000,0,None,&mut ||true,Some(&claim)).unwrap().committed);
            store.ledger_record("peer",&effect,"response",b"executed",false,0).unwrap();
            let field=if claim["kind"]=="flow" {"flow_name"} else {"agent_name"};
            claim[field]=json!("Renamed");
            assert!(matches!(store.ledger_classify_claim("peer",&effect,Some(&claim),true).unwrap(),
                LedgerAdmitDecision::ReplayRecorded {body,..} if body==b"executed"));
            claim.as_object_mut().unwrap().remove(field);
            assert!(matches!(store.ledger_classify_claim("peer",&effect,Some(&claim),true).unwrap(),
                LedgerAdmitDecision::ReplayRecorded {body,..} if body==b"executed"));
        }
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod pure_claim_settlement_regression_tests {
    use super::tests::{effect, temp_store};
    use super::*;
    use serde_json::json;

    #[test]
    fn federated_claim_regression_pure_settlement_keeps_the_real_claim() {
        let (store, root) = temp_store("pure-claim-settle");
        let policies: Vec<Arc<dyn EffectAdmission>> = vec![
            Arc::new(RingAdmission::with_tracker(EffectRegistry::new())),
            Arc::new(LedgerAdmission::new(
                Arc::clone(&store),
                100,
                100_000,
                EffectRegistry::new(),
            )),
        ];
        for policy in policies {
            let original = CallMeta {
                effect: effect("00112233-4455-6677-8899-aabbccddeeff", 1),
                mutating: Some(false),
                confirmed_watermark: None,
                on_behalf_of: Some(json!({"kind":"agent","agent_id":"sage"})),
            };
            policy
                .settle("peer", &original, "response", b"ok", false)
                .unwrap();
            let code = match policy.admit("peer", &original) {
                AdmissionDecision::Refuse { code, .. } => code,
                _ => "admitted",
            };
            assert_eq!(
                code, "fed_duplicate_effect",
                "settling without a reservation must retain the original claim"
            );
            for claim in [None, Some(json!({"kind":"agent","agent_id":"other"}))] {
                let replay = CallMeta {
                    on_behalf_of: claim,
                    ..original.clone()
                };
                assert!(matches!(
                    policy.admit("peer", &replay),
                    AdmissionDecision::Refuse {
                        code: "fed_claim_mismatch",
                        ..
                    }
                ));
            }
        }
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
