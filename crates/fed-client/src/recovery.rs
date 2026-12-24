//! Reconnect recovery for calls this machine sent to a peer (fed-wire §8.8).
//!
//! Before a mutating call goes out, this side records it in its send log as
//! an `intent` row (then `sent`). If the session dropped before the result came
//! back, the row stays unsettled: the call may or may not have run on the
//! peer. The peer keeps its own record of executed mutations (its serving
//! ledger), and recovery asks it about each unsettled row.
//!
//! Each row settles when its answer is there, whatever became of the others:
//! the settled prefix that the peer may forget comes from the send log. Rows
//! with no answer remain unsettled and are never replayed as calls. If the peer
//! says that it still works on a call, a host can leave the row open and ask
//! again later ([`RecoveryWaiters::keep_open`]). A row whose outcome is longer
//! than this session allows stays open, too, until a session allows it
//! ([`RecoverySettlement::LeftOut`]).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};

use fed_core::{
    frame::{CallFrameKind, EffectRef, EffectStatusKind, FedFrame, FedHeader},
    session::{
        effect_status_header, AnswerDeadline, NegotiatedSession, OutboundFrame, SessionHandle,
    },
};
use tokio::{
    sync::{oneshot, Mutex},
    time::{sleep, sleep_until, timeout, Instant},
};

use crate::{
    store::{ClientStore, SendLogRow, SendLogState, SettlementTransition, UnrecordedSettlement},
    work::Work,
};

/// Maximum outstanding ledger status queries per recovery session.
pub const EFFECT_STATUS_CONCURRENT_LIMIT: usize = 16;
/// Ledger status queries per second to one peer.
pub const EFFECT_STATUS_RATE_PER_SECOND: f64 = 32.0;
/// The time to queue a status query, and then again the time to wait for its
/// answer. The second begins when the query has been written, and it leaves out
/// the time in which long frames arrive.
const EFFECT_STATUS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const EFFECT_STATUS_BUSY_RETRIES: usize = 3;
const EFFECT_STATUS_BUSY_BACKOFF: Duration = Duration::from_millis(100);

/// Status-result routing table for one peer's recovering session.
pub type PendingStatusQueries = Arc<Mutex<HashMap<EffectRef, oneshot::Sender<StatusQueryAnswer>>>>;

/// Create an empty status-result routing table.
pub fn pending_status_queries() -> PendingStatusQueries {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Route an authenticated recovery reply, even before session installation.
/// Returns the untouched frame for other headers (`Ok(Some(_))`) or a reply
/// that violates the negotiated feature set (`Err(_)`). Unsolicited valid
/// replies are ignored; the origin currently sends only single-effect queries.
pub async fn route_status_reply(
    frame: FedFrame,
    negotiated: &NegotiatedSession,
    pending: &PendingStatusQueries,
) -> Result<Option<FedFrame>, Box<FedFrame>> {
    if matches!(
        frame.header,
        FedHeader::EffectStatusResult {
            status: EffectStatusKind::Confirmed,
            ..
        } | FedHeader::EffectStatusListResult { .. }
    ) && !negotiated.peer_supports_effects_v2()
    {
        return Err(Box::new(frame));
    }
    match frame.header {
        FedHeader::EffectStatusResult {
            effect,
            status,
            k,
            body_omitted,
            ledger_complete,
            running,
            ledger_epoch,
        } => {
            if let Some(answer) = StatusQueryAnswer::from_wire(
                status,
                k,
                body_omitted,
                ledger_complete,
                running,
                ledger_epoch,
                frame.body,
            ) {
                if let Some(reply) = pending.lock().await.remove(&effect) {
                    let _ = reply.send(answer);
                }
            }
            Ok(None)
        }
        FedHeader::EffectStatusListResult { .. } => Ok(None),
        _ => Ok(Some(frame)),
    }
}

#[derive(Debug)]
/// A decoded status result from the peer's authenticated ledger.
pub enum StatusQueryAnswer {
    /// The destination has recorded an outcome.
    Recorded {
        /// The answering store's epoch.
        ledger_epoch: String,
        /// The recorded terminal kind.
        kind: CallFrameKind,
        /// The exact recorded bytes, or empty when omitted.
        body: Vec<u8>,
        /// The response exceeded this session's body limit.
        body_omitted: bool,
    },
    /// The destination found no matching ledger row.
    NotFound {
        /// The answering store's epoch.
        ledger_epoch: String,
        /// The serving ledger vouches for this miss within its epoch.
        ledger_complete: bool,
    },
    /// The destination has no outcome yet, because it is still working on the
    /// effect.
    Running {
        /// The answering store's epoch.
        ledger_epoch: String,
    },
    /// The effect is below the destination's retention floor.
    Expired {
        /// The answering store's epoch.
        ledger_epoch: String,
    },
    /// The destination has already received an origin confirmation.
    Confirmed {
        /// The answering store's epoch.
        ledger_epoch: String,
    },
    /// The status query was rate-limited before lookup.
    Busy {
        /// The answering store's epoch.
        ledger_epoch: String,
    },
}

impl StatusQueryAnswer {
    fn ledger_epoch(&self) -> &str {
        match self {
            Self::Recorded { ledger_epoch, .. }
            | Self::NotFound { ledger_epoch, .. }
            | Self::Running { ledger_epoch }
            | Self::Expired { ledger_epoch }
            | Self::Confirmed { ledger_epoch }
            | Self::Busy { ledger_epoch } => ledger_epoch,
        }
    }

    /// Decode the fields of an effect-status result without interpreting its body.
    pub fn from_wire(
        status: EffectStatusKind,
        k: Option<CallFrameKind>,
        body_omitted: bool,
        ledger_complete: bool,
        running: bool,
        ledger_epoch: String,
        body: Vec<u8>,
    ) -> Option<Self> {
        Some(match status {
            EffectStatusKind::Recorded => Self::Recorded {
                ledger_epoch,
                kind: k?,
                body,
                body_omitted,
            },
            EffectStatusKind::NotFound if running => Self::Running { ledger_epoch },
            EffectStatusKind::NotFound => Self::NotFound {
                ledger_epoch,
                ledger_complete,
            },
            EffectStatusKind::Expired => Self::Expired { ledger_epoch },
            EffectStatusKind::Confirmed => Self::Confirmed { ledger_epoch },
            EffectStatusKind::Busy => Self::Busy { ledger_epoch },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Whether recovery established enough durable state to admit mutations.
pub enum ReconcileResult {
    /// All obligations are settled, or the host keeps them open
    /// ([`RecoveryWaiters::keep_open`]), or their outcomes are longer than the
    /// session allows ([`RecoveryPermit::left_out`]). The epoch is not poisoned.
    Complete,
    /// As [`Self::Complete`], but the epoch is poisoned: the peer's ledger
    /// contradicts a recorded outcome. The host decides whether to open a
    /// session there. Later misses at this epoch stay ambiguous.
    CompletePoisoned,
    /// A log, reply, or epoch did not permit reconciliation.
    Incomplete,
    /// The session stopped before recovery finished.
    SessionClosed,
}

#[derive(Debug)]
/// The answer delivered to an origin waiter during recovery. It is durable,
/// except for [`Self::LeftOut`].
pub enum RecoverySettlement {
    /// A terminal is available from the send log or the destination's ledger.
    Recorded {
        /// The original terminal kind.
        kind: CallFrameKind,
        /// The exact terminal bytes.
        body: Vec<u8>,
        /// Whether the body must be handled as opaque bytes.
        binary: bool,
    },
    /// A durable proof rules out dispatch.
    NotSent,
    /// The outcome cannot be safely determined.
    Ambiguous,
    /// The effect ran, and the destination has its outcome, but the outcome is
    /// longer than this session allows. The row stays unsettled. The next
    /// session asks again, and one that allows the length settles it.
    LeftOut {
        /// The kind of the recorded terminal.
        kind: CallFrameKind,
    },
    /// The effect ran, and its row is settled, but the store doesn't keep the
    /// outcome's body any more or never kept it.
    AnswerGone {
        /// The kind of the recorded terminal, if the store still has it.
        kind: Option<CallFrameKind>,
    },
}

#[derive(Debug)]
enum StatusQueryError {
    NoResponse,
    WriteFailed,
    SessionClosed,
}

enum RecoveryStop {
    Incomplete,
    SessionClosed,
    CarrierFailure,
}

impl RecoveryStop {
    fn result(&self) -> ReconcileResult {
        match self {
            Self::Incomplete | Self::CarrierFailure => ReconcileResult::Incomplete,
            Self::SessionClosed => ReconcileResult::SessionClosed,
        }
    }
}

/// Times the effect-status query stream.
pub struct EffectStatusQueryPacer {
    /// The earliest time of the next query.
    next: Mutex<Option<Instant>>,
}

impl EffectStatusQueryPacer {
    /// Start a new query budget.
    pub fn new() -> Self {
        Self {
            next: Mutex::new(None),
        }
    }

    /// Wait for the next query slot. Those who wait get theirs one after the
    /// other.
    pub async fn wait(&self) {
        let mut next = self.next.lock().await;
        let now = Instant::now();
        let slot = next.filter(|slot| *slot > now).unwrap_or(now);
        sleep_until(slot).await;
        *next = Some(slot + Duration::from_secs_f64(1.0 / EFFECT_STATUS_RATE_PER_SECOND));
    }
}

impl Default for EffectStatusQueryPacer {
    fn default() -> Self {
        Self::new()
    }
}

/// Process-local poison alarms whose durable writes still need to succeed.
/// Keep one latch across recovery passes for the lifetime of the host's store.
#[derive(Default)]
pub struct RecoveryPoisonLatch {
    pending: StdMutex<HashMap<(String, String), String>>,
}

/// Whatever keeps other settlements of the same rows out while it exists.
pub(crate) type PeerHold = Arc<dyn Send + Sync>;

/// Exclusive ownership of this peer's reconciliation pass.
pub struct RecoveryPermit {
    /// Shared so a store unit on the blocking pool can keep the peer's
    /// recovery lock held after the recovery future itself is dropped (see
    /// [`store_unit`]). Only its drop matters.
    guard: PeerHold,
    work: Arc<Work>,
    pacer: Arc<EffectStatusQueryPacer>,
    carrier_failed: AtomicBool,
    left_out: StdMutex<HashSet<EffectRef>>,
    #[cfg(feature = "test-probes")]
    /// Optional instrumentation for tests of bounded recovery.
    pub probe: Option<Arc<TestRecoveryProbe>>,
}

#[cfg(feature = "test-probes")]
#[doc(hidden)]
pub struct TestRecoveryProbe {
    /// Completed query count and the count of queries begun.
    pub progress: tokio::sync::watch::Sender<(usize, usize)>,
    /// Watermark publications attempted.
    pub watermarks: std::sync::atomic::AtomicUsize,
    /// Settlement units that started on the blocking pool.
    pub settle_units: std::sync::atomic::AtomicUsize,
    /// The most outcome bytes that waited together for their settlement.
    pub held_bytes: std::sync::atomic::AtomicUsize,
}

/// Admission-accounting notifications. These do not decide whether an effect
/// settles, or when.
pub trait RecoveryAccounting: Send + Sync + 'static {
    /// Count newly retained outcome bytes after a durable recorded settlement.
    fn record_origin_terminal(&self, _effect: &EffectRef, _bytes: u64) {}
    /// Free the reservation for an effect whose settlement is already durable.
    fn release_origin_reservation(&self, _effect: &EffectRef) {}
}

impl RecoveryAccounting for () {}

/// Runtime-owned waiters, each of which gets its outcome as soon as it is durable.
pub trait RecoveryWaiters: Send + Sync {
    /// Check that these waiters belong to the peer being reconciled.
    fn matches_peer(&self, peer: &str) -> bool;
    /// List the effects still owed to callers, in effect order.
    fn effects(&self) -> Vec<EffectRef>;
    /// Resolve an obligation that has no durable intent.
    fn resolve_vacuous(&self, effect: &EffectRef);
    /// Immediately fence this epoch in the admission gate, even if the durable write fails.
    fn poison_epoch(&self, epoch: &str);
    /// Whether this host opens sessions at a poisoned epoch and reports the
    /// contradiction itself. Recovery then doesn't log it, and doesn't check a
    /// poisoned epoch again: the poison stays whatever the peer answers, and an
    /// answer that is missing or unclear must not refuse the session.
    fn opens_poisoned_epochs(&self) -> bool {
        false
    }
    /// The peer says that it is still working on this effect. `true` leaves the
    /// row unsettled without failing the recovery; the host then has to ask
    /// about it again after the recovery. `false` settles the row as ambiguous,
    /// as if the peer had lost the effect. Not asked at a poisoned epoch where
    /// this host opens no session, because it couldn't ask again there.
    fn keep_open(&self, _effect: &EffectRef) -> impl std::future::Future<Output = bool> + Send {
        std::future::ready(false)
    }
    /// Deliver a durably acknowledged settlement to its waiter, if still owned.
    fn deliver(
        &self,
        effect: &EffectRef,
        settlement: RecoverySettlement,
    ) -> impl std::future::Future<Output = ()> + Send;
}

impl RecoveryWaiters for () {
    fn matches_peer(&self, _: &str) -> bool {
        true
    }
    fn effects(&self) -> Vec<EffectRef> {
        Vec::new()
    }
    fn resolve_vacuous(&self, _: &EffectRef) {}
    fn poison_epoch(&self, _: &str) {}
    async fn deliver(&self, _: &EffectRef, _: RecoverySettlement) {}
}

/// Effects already owned by a caller and callbacks for local accounting.
pub struct RecoveryContext<A = (), O = ()> {
    /// Optional existing waiters. A newly opened engine has none.
    pub owner: Option<O>,
    /// The host's capacity accounting, or `()` if no accounting is needed.
    pub admission: Arc<A>,
}

impl RecoveryPermit {
    /// Acquire a peer lock for a standalone pass. Hosts that recover across
    /// successive transports should use [`Self::acquire_with_poison`].
    pub async fn acquire(lock: Arc<Mutex<()>>) -> Self {
        Self::acquire_with_poison(lock, Arc::default()).await
    }

    /// Acquire the host's peer lock while retaining poison across transports.
    pub async fn acquire_with_poison(
        lock: Arc<Mutex<()>>,
        recovery_poison: Arc<RecoveryPoisonLatch>,
    ) -> Self {
        Self::with_hold(
            Arc::new(lock.lock_owned().await),
            Arc::new(Work::with_recovery_poison(recovery_poison)),
            Arc::default(),
        )
    }

    /// A permit over a hold on the peer that the caller already has and may
    /// share, such as a change's place in the peer's lane.
    pub(crate) fn with_hold(
        guard: PeerHold,
        work: Arc<Work>,
        pacer: Arc<EffectStatusQueryPacer>,
    ) -> Self {
        Self {
            guard,
            work,
            pacer,
            carrier_failed: AtomicBool::new(false),
            left_out: StdMutex::default(),
            #[cfg(feature = "test-probes")]
            probe: None,
        }
    }

    /// The rows that [`reconcile_peer`] left unsettled under this permit,
    /// because their outcomes are longer than the session allows. They don't
    /// keep the session from opening, so a host that looks for unsettled rows
    /// itself has to pass over them.
    pub fn left_out(&self) -> HashSet<EffectRef> {
        self.left_out
            .lock()
            .map_or_else(|_| HashSet::new(), |left_out| left_out.clone())
    }

    pub(crate) fn carrier_failed(&self) -> bool {
        self.carrier_failed.load(Ordering::Relaxed)
    }

    fn stopped(&self, stop: RecoveryStop) -> ReconcileResult {
        // A later query's timeout must not mask an earlier store failure.
        if matches!(stop, RecoveryStop::CarrierFailure) {
            self.carrier_failed.store(true, Ordering::Relaxed);
        }
        stop.result()
    }
}

/// Reconcile a session against the durable origin log without resending a call.
/// Hosts with their own session loop must hold the peer's mutation gate closed,
/// pass its recovery permit, and route status results while this future runs.
pub async fn reconcile_peer<S: ClientStore, A: RecoveryAccounting, O: RecoveryWaiters>(
    store: Arc<S>,
    peer_fp: String,
    peer_ledger_epoch: String,
    handle: SessionHandle,
    pending: PendingStatusQueries,
    context: RecoveryContext<A, O>,
    permit: &RecoveryPermit,
) -> ReconcileResult {
    let owner = context.owner.as_ref();
    if owner.is_some_and(|owner| !owner.matches_peer(&peer_fp)) {
        tracing::error!(target: "recovery", peer_id = %peer_fp, "recovery owner peer does not match reconciliation target");
        return ReconcileResult::Incomplete;
    }
    let epoch_key = (peer_fp.clone(), peer_ledger_epoch.clone());
    // A later plausible sentinel reply cannot disprove an earlier contradiction.
    // Retry any failed poison write before trusting the next transport.
    if !persist_pending_poison(&store, permit, owner, &epoch_key).await {
        handle.fence();
        return ReconcileResult::Incomplete;
    }
    if let Some(owner) = owner {
        // Every owned effect's row is read in one blocking unit, then the
        // answers are delivered in the owner's effect order.
        let effects = owner.effects();
        let Some(lookups) = store_unit(&store, permit, move |store| {
            let mut lookups = Vec::with_capacity(effects.len());
            for effect in effects {
                let row = store.effect(&effect);
                let failed = row.is_err();
                lookups.push((effect, row));
                if failed {
                    break;
                }
            }
            lookups
        })
        .await
        else {
            return ReconcileResult::Incomplete;
        };
        for (effect, row) in lookups {
            match row {
                Ok(row) => match owned_row_action(&effect, row) {
                    OwnedRowAction::Vacuous => owner.resolve_vacuous(&effect),
                    OwnedRowAction::Deliver(settlement) => owner.deliver(&effect, settlement).await,
                    OwnedRowAction::LeaveForWire => {}
                    OwnedRowAction::Stop => return ReconcileResult::Incomplete,
                },
                Err(error) => {
                    tracing::error!(target: "recovery", %error, "send-log recovery registry probe failed");
                    return ReconcileResult::Incomplete;
                }
            }
        }
    }

    let opens_poisoned = owner.is_some_and(RecoveryWaiters::opens_poisoned_epochs);
    // The highest recorded row is a same-epoch tripwire against false complete misses.
    // Its outcome is already durable locally, so an omitted response body still
    // proves that the peer has the row; recovery never consumes the answer body.
    let sentinel = {
        let (peer_fp, peer_ledger_epoch) = (peer_fp.clone(), peer_ledger_epoch.clone());
        store_unit(&store, permit, move |store| {
            Ok::<_, crate::StoreError>((
                store.is_epoch_poisoned(&peer_fp, &peer_ledger_epoch)?,
                store.recorded_sentinel(&peer_fp, &peer_ledger_epoch)?,
            ))
        })
        .await
    };
    let (mut poisoned, sentinel) = match sentinel {
        Some(Ok(sentinel)) => sentinel,
        Some(Err(error)) => {
            tracing::error!(target: "recovery", peer_id = %peer_fp, %error, "send-log sentinel scan failed");
            return ReconcileResult::Incomplete;
        }
        None => return ReconcileResult::Incomplete,
    };
    if let Some(effect) = sentinel.filter(|_| !(poisoned && opens_poisoned)) {
        let answer = match query_with_retries(
            &handle,
            &pending,
            permit,
            &effect,
            &peer_ledger_epoch,
        )
        .await
        {
            Ok(answer) => answer,
            Err(stop) => return permit.stopped(stop),
        };
        if answer.ledger_epoch() != peer_ledger_epoch {
            return ReconcileResult::Incomplete;
        }
        match answer {
            StatusQueryAnswer::Recorded { .. }
            | StatusQueryAnswer::Expired { .. }
            | StatusQueryAnswer::Confirmed { .. } => {}
            StatusQueryAnswer::NotFound {
                ledger_complete: false,
                ..
            }
            | StatusQueryAnswer::Running { .. }
            | StatusQueryAnswer::Busy { .. } => return ReconcileResult::Incomplete,
            StatusQueryAnswer::NotFound {
                ledger_complete: true,
                ..
            } => {
                let reason = format!(
                    "same-epoch complete miss for recorded sentinel {}:{}",
                    effect.incarnation, effect.seq
                );
                if !opens_poisoned {
                    tracing::error!(target: "recovery", peer_id = %peer_fp, epoch = %peer_ledger_epoch, detail = reason.as_str(), "FED_LEDGER_EPOCH_POISON: the peer's ledger no longer has a change that this device recorded");
                }
                let latched = permit
                    .work
                    .recovery_poison
                    .pending
                    .lock()
                    .map(|mut pending| {
                        pending.insert(epoch_key.clone(), reason);
                    })
                    .is_ok();
                if !latched || !persist_pending_poison(&store, permit, owner, &epoch_key).await {
                    handle.fence();
                    return ReconcileResult::Incomplete;
                }
                poisoned = true;
            }
        }
    }

    let rows = {
        let peer_fp = peer_fp.clone();
        store_unit(&store, permit, move |store| store.unsettled(&peer_fp)).await
    };
    let rows = match rows {
        Some(Ok(rows)) => rows,
        Some(Err(error)) => {
            tracing::error!(target: "recovery", peer_id = %peer_fp, %error, "send-log recovery scan failed");
            return ReconcileResult::Incomplete;
        }
        None => return ReconcileResult::Incomplete,
    };
    let mut rows = rows.into_iter();
    let mut queries = FuturesUnordered::new();
    #[cfg(feature = "test-probes")]
    let (mut completions, mut begun) = (0, 0);
    let mut settled_rows = 0;
    let mut kept_open = HashSet::new();
    let mut failure = None;
    let mut unreachable = false;

    // Every row gets its question and settles when its answer is there, also if
    // another row stays without one. Only a peer that has stopped answering is
    // asked nothing new; the questions that are out may still be answered.
    loop {
        // Answers wait only until the next settlement, so this window also
        // bounds the bodies in memory.
        while !unreachable && queries.len() < EFFECT_STATUS_CONCURRENT_LIMIT {
            let Some(row) = rows.next() else {
                break;
            };
            queries.push(query_recovery_row(
                &handle,
                &pending,
                permit,
                row,
                &peer_ledger_epoch,
            ));
            #[cfg(feature = "test-probes")]
            {
                begun += 1;
            }
        }
        let Some(answered) = queries.next().await else {
            break;
        };
        // Answers that came together settle together in one blocking unit.
        let mut batch = vec![answered];
        while let Some(Some(answered)) = queries.next().now_or_never() {
            batch.push(answered);
        }
        #[cfg(feature = "test-probes")]
        if let Some(probe) = permit.probe.as_ref() {
            completions += batch.len();
            probe.progress.send_replace((completions, begun));
            let held = batch
                .iter()
                .map(|(_, _, answer)| match answer {
                    Ok(StatusQueryAnswer::Recorded { body, .. }) => body.len(),
                    _ => 0,
                })
                .sum();
            probe
                .held_bytes
                .fetch_max(held, std::sync::atomic::Ordering::Relaxed);
        }
        let mut left_out = Vec::new();
        let mut settling = Vec::with_capacity(batch.len());
        for (row, effect, answer) in batch {
            let (mut keep, mut running) = (false, false);
            match &answer {
                Ok(answer) if answer.ledger_epoch() != peer_ledger_epoch => {}
                Ok(StatusQueryAnswer::Running { .. }) => running = true,
                Ok(StatusQueryAnswer::Recorded {
                    kind,
                    body_omitted: true,
                    ..
                }) => {
                    left_out.push((effect.clone(), *kind));
                    keep = true;
                }
                _ => {}
            }
            if running && (!poisoned || opens_poisoned) {
                if let Some(owner) = context.owner.as_ref() {
                    keep = owner.keep_open(&effect).await;
                }
            }
            if keep {
                kept_open.insert(effect);
            } else {
                settling.push((row, effect, answer));
            }
        }
        // These aren't asked about again on this session: the answer would be
        // the same.
        for (effect, kind) in left_out {
            if let Ok(mut left_out) = permit.left_out.lock() {
                left_out.insert(effect.clone());
            }
            if let Some(owner) = context.owner.as_ref() {
                owner
                    .deliver(&effect, RecoverySettlement::LeftOut { kind })
                    .await;
            }
        }
        if settling.is_empty() {
            continue;
        }
        let settlements = {
            let admission = Arc::clone(&context.admission);
            let (peer_fp, peer_ledger_epoch) = (peer_fp.clone(), peer_ledger_epoch.clone());
            #[cfg(feature = "test-probes")]
            let probe = permit.probe.clone();
            store_unit(&store, permit, move |store| {
                #[cfg(feature = "test-probes")]
                if let Some(probe) = probe {
                    probe
                        .settle_units
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                settle_answers(store, &admission, &peer_fp, &peer_ledger_epoch, settling)
            })
            .await
        };
        let Some(settlements) = settlements else {
            failure.get_or_insert(RecoveryStop::Incomplete);
            continue;
        };
        for (effect, settlement) in settlements {
            match settlement {
                Ok(settlement) => {
                    settled_rows += 1;
                    if let Some(owner) = context.owner.as_ref() {
                        owner.deliver(&effect, settlement).await;
                    }
                }
                Err(stop) => {
                    unreachable |= !matches!(stop, RecoveryStop::Incomplete);
                    failure.get_or_insert(stop);
                }
            }
        }
    }

    // The permit still serializes recovery. Publish the durable settled prefix
    // once, then use one existence probe instead of materializing the rows again.
    if !poisoned && settled_rows != 0 {
        #[cfg(feature = "test-probes")]
        if let Some(probe) = permit.probe.as_ref() {
            probe
                .watermarks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        advance_watermark(&store, &peer_fp, &peer_ledger_epoch, &handle, permit).await;
    }
    if let Some(result) = failure {
        return permit.stopped(result);
    }
    let owes_nothing_else = context
        .owner
        .as_ref()
        .is_none_or(|owner| owner.effects().iter().all(|e| kept_open.contains(e)));
    let has_unsettled = {
        let peer_fp = peer_fp.clone();
        store_unit(&store, permit, move |store| {
            if kept_open.is_empty() {
                return store.has_unsettled(&peer_fp);
            }
            let rows = store.unsettled(&peer_fp)?;
            Ok(rows.iter().any(|row| !kept_open.contains(&effect_of(row))))
        })
        .await
    };
    match has_unsettled {
        Some(Ok(false)) if owes_nothing_else => {
            if poisoned {
                ReconcileResult::CompletePoisoned
            } else {
                ReconcileResult::Complete
            }
        }
        Some(_) | None => ReconcileResult::Incomplete,
    }
}

/// The unit holds a share of the recovery permit until the work returns. The
/// session's activation deadline can drop the recovery future while a unit is
/// still settling rows; the unit then finishes on its own, and the peer's next
/// recovery cannot take the lock and scan the send log until it has.
async fn persist_pending_poison<S: ClientStore, O: RecoveryWaiters>(
    store: &Arc<S>,
    permit: &RecoveryPermit,
    owner: Option<&O>,
    key: &(String, String),
) -> bool {
    let alarm = Arc::clone(&permit.work.recovery_poison);
    let Ok(reason) = alarm
        .pending
        .lock()
        .map(|pending| pending.get(key).cloned())
    else {
        return false;
    };
    let Some(reason) = reason else {
        return true;
    };
    if let Some(owner) = owner {
        owner.poison_epoch(&key.1);
    }
    let key = key.clone();
    match store_unit(store, permit, move |store| {
        store.poison_epoch(&key.0, &key.1, &reason)?;
        // Only a durable write can discharge the alarm, even if the async
        // recovery pass is cancelled while the blocking job still runs.
        alarm
            .pending
            .lock()
            .map_err(|_| {
                crate::StoreError::Backend("pending epoch poison latch unavailable".into())
            })?
            .remove(&key);
        Ok::<_, crate::StoreError>(())
    })
    .await
    {
        Some(Ok(())) => true,
        Some(Err(error)) => {
            tracing::error!(target: "recovery", %error, "failed to persist pending epoch poison");
            false
        }
        None => false,
    }
}

async fn store_unit<S: ClientStore, T: Send + 'static>(
    store: &Arc<S>,
    permit: &RecoveryPermit,
    work: impl FnOnce(&Arc<S>) -> T + Send + 'static,
) -> Option<T> {
    let store = Arc::clone(store);
    let held = Arc::clone(&permit.guard);
    match permit
        .work
        .blocking(move || {
            let _held = held;
            work(&store)
        })
        .await
    {
        Ok(result) => Some(result),
        Err(error) => {
            tracing::error!(target: "recovery", %error, "send-log recovery store work did not finish");
            None
        }
    }
}

/// What recovery does with an effect the runtime still owes a caller, given
/// the effect's send-log row as it stands before any wire query.
pub enum OwnedRowAction {
    /// No row exists, so there is nothing to settle or deliver.
    Vacuous,
    /// The row is already terminal; its outcome goes straight to the caller.
    Deliver(RecoverySettlement),
    /// The row is still unsettled and is settled by the wire queries below.
    LeaveForWire,
    /// The row is terminal but cannot be delivered; recovery stays incomplete.
    Stop,
}

/// Decide how to restore an effect that still has an origin waiter.
pub fn owned_row_action(effect: &EffectRef, row: Option<SendLogRow>) -> OwnedRowAction {
    let Some(row) = row else {
        return OwnedRowAction::Vacuous;
    };
    match row.state {
        SendLogState::Recorded { kind, body, binary } => {
            let kind = match kind.as_deref() {
                Some("response") => Some(CallFrameKind::Response),
                Some("error") => Some(CallFrameKind::Error),
                None => None,
                Some(other) => {
                    tracing::warn!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, detail = other, "send-log recovery cannot deliver an effect: recorded outcome kind is not response or error");
                    return OwnedRowAction::Stop;
                }
            };
            // A store may drop both. The change ran all the same, so the caller
            // hears that, and the connection doesn't have to wait for the caller
            // to give up.
            OwnedRowAction::Deliver(match (kind, body) {
                (Some(kind), Some(body)) => RecoverySettlement::Recorded { kind, body, binary },
                (kind, _) => RecoverySettlement::AnswerGone { kind },
            })
        }
        SendLogState::NotSent => OwnedRowAction::Deliver(RecoverySettlement::NotSent),
        SendLogState::Ambiguous => OwnedRowAction::Deliver(RecoverySettlement::Ambiguous),
        SendLogState::Unsettled => OwnedRowAction::LeaveForWire,
    }
}

type AnsweredRow = (
    SendLogRow,
    EffectRef,
    Result<StatusQueryAnswer, RecoveryStop>,
);

/// Settle each row that has an answer. A row that can't be settled doesn't keep
/// the others from it.
fn settle_answers<S: ClientStore, A: RecoveryAccounting>(
    store: &Arc<S>,
    admission: &Arc<A>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    answered: Vec<AnsweredRow>,
) -> Vec<(EffectRef, Result<RecoverySettlement, RecoveryStop>)> {
    answered
        .into_iter()
        .map(|(row, effect, answer)| {
            let settlement = answer.and_then(|answer| {
                apply_recovery_answer(
                    store,
                    admission,
                    peer_fp,
                    peer_ledger_epoch,
                    &row,
                    &effect,
                    answer,
                )
            });
            (effect, settlement)
        })
        .collect()
}

fn effect_of(row: &SendLogRow) -> EffectRef {
    EffectRef {
        incarnation: row.incarnation.clone(),
        seq: row.seq,
    }
}

async fn query_recovery_row(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    permit: &RecoveryPermit,
    row: SendLogRow,
    expected_ledger_epoch: &str,
) -> AnsweredRow {
    let effect = effect_of(&row);
    let answer = query_with_retries(handle, pending, permit, &effect, expected_ledger_epoch).await;
    (row, effect, answer)
}

fn apply_recovery_answer<S: ClientStore, A: RecoveryAccounting>(
    store: &Arc<S>,
    admission: &Arc<A>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    row: &SendLogRow,
    effect: &EffectRef,
    answer: StatusQueryAnswer,
) -> Result<RecoverySettlement, RecoveryStop> {
    use UnrecordedSettlement::{Ambiguous, NotSent};

    let answer_epoch_matches = answer.ledger_epoch() == peer_ledger_epoch;
    let (settled, settlement) = if !answer_epoch_matches {
        (
            settle_state(store, admission, effect, Ambiguous),
            RecoverySettlement::Ambiguous,
        )
    } else {
        match answer {
            StatusQueryAnswer::Recorded {
                kind,
                body,
                body_omitted: false,
                ..
            } => (
                settle_recorded(store, admission, effect, kind, &body),
                RecoverySettlement::Recorded {
                    kind,
                    body,
                    binary: kind == CallFrameKind::Response,
                },
            ),
            // An omitted body leaves the row open, which both callers do before
            // they get here.
            StatusQueryAnswer::Recorded {
                body_omitted: true, ..
            }
            | StatusQueryAnswer::Busy { .. } => return Err(RecoveryStop::Incomplete),
            StatusQueryAnswer::Expired { .. }
            | StatusQueryAnswer::Confirmed { .. }
            | StatusQueryAnswer::Running { .. } => (
                settle_state(store, admission, effect, Ambiguous),
                RecoverySettlement::Ambiguous,
            ),
            StatusQueryAnswer::NotFound {
                ledger_complete, ..
            } => {
                if !ledger_complete
                    || row.peer_ledger_epoch.as_deref() != Some(peer_ledger_epoch)
                    || !matches!(
                        store.is_epoch_poisoned(peer_fp, peer_ledger_epoch),
                        Ok(false)
                    )
                {
                    (
                        settle_state(store, admission, effect, Ambiguous),
                        RecoverySettlement::Ambiguous,
                    )
                } else {
                    (
                        settle_state(store, admission, effect, NotSent),
                        RecoverySettlement::NotSent,
                    )
                }
            }
        }
    };
    if settled {
        Ok(settlement)
    } else {
        Err(RecoveryStop::Incomplete)
    }
}

/// What came of settling one uncertain mutation on its live session.
#[derive(Debug)]
pub enum LiveReconcile {
    /// The effect's row is settled, by this pass or already before it. The
    /// settlement is what reconnect recovery would deliver for it.
    Settled(RecoverySettlement),
    /// The effect ran, but its outcome is longer than this session allows; see
    /// [`RecoverySettlement::LeftOut`]. The session stays, and this row must not
    /// be asked about on it again.
    LeftOut {
        /// The kind of the recorded terminal.
        kind: CallFrameKind,
    },
    /// The live session could not settle the row, which is still unsettled:
    /// the host falls back to ending the session, and reconnect recovery
    /// settles the row.
    Fallback(ReconcileResult),
}

/// Settle one mutation whose terminal left its outcome uncertain (see
/// [`crate::settles_on_live_session`]) on the session that carried it,
/// without ending that session. It sends the `effect_status` request that
/// reconnect recovery sends, with the same response bound and busy retries,
/// and settles the row from the answer with the same rules
/// (`apply_recovery_answer`), so the row ends as it would after a reconnect:
/// recorded, not sent or ambiguous. The settled watermark is then published on
/// the session.
///
/// The host passes a permit that keeps the peer's reconnect recovery out, so
/// that this pass and that recovery never settle the same row at once. The
/// session's reader must route status results to `pending`. The recovery pass
/// that opened this session already checked that the peer's ledger still holds
/// the newest recorded call, so that check is not repeated here.
///
/// A row found settled after any failure (a concurrent settlement, or an
/// answer applied before a later step failed) is reported settled and never
/// settled again; only a row that is still unsettled falls back.
#[allow(clippy::too_many_arguments)]
pub async fn reconcile_live_effect<S: ClientStore, A: RecoveryAccounting>(
    store: Arc<S>,
    peer_fp: String,
    peer_ledger_epoch: String,
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    admission: Arc<A>,
    effect: EffectRef,
    permit: &RecoveryPermit,
) -> LiveReconcile {
    let outcome = settle_live_effect(
        &store,
        &peer_fp,
        &peer_ledger_epoch,
        handle,
        pending,
        admission,
        effect,
        permit,
        std::future::ready(false),
    )
    .await
    .unwrap_or(LiveReconcile::Fallback(ReconcileResult::Incomplete));
    if matches!(outcome, LiveReconcile::Settled(_)) {
        advance_watermark(&store, &peer_fp, &peer_ledger_epoch, handle, permit).await;
    }
    outcome
}

/// [`reconcile_live_effect`] without the publication of the watermark, for a
/// host that lets go of its permit before that.
///
/// `keep_open` is asked only if the peer is still working on the effect. If it
/// says `true`, the row stays unsettled, and the result is `None`: ask again
/// later. Otherwise such a row settles as ambiguous.
#[allow(clippy::too_many_arguments)]
async fn settle_live_effect<S: ClientStore, A: RecoveryAccounting>(
    store: &Arc<S>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    admission: Arc<A>,
    effect: EffectRef,
    permit: &RecoveryPermit,
    keep_open: impl std::future::Future<Output = bool>,
) -> Option<LiveReconcile> {
    let mut left_out = None;
    let answer = query_with_retries(handle, pending, permit, &effect, peer_ledger_epoch).await;
    let running = matches!(&answer, Ok(StatusQueryAnswer::Running { ledger_epoch })
        if ledger_epoch == peer_ledger_epoch);
    if running && keep_open.await {
        return None;
    }
    let failure = match answer {
        Ok(StatusQueryAnswer::Recorded {
            ledger_epoch,
            kind,
            body_omitted: true,
            ..
        }) if ledger_epoch == peer_ledger_epoch => {
            left_out = Some(kind);
            ReconcileResult::Incomplete
        }
        Ok(answer) => {
            let (row_peer, row_epoch, row_effect) = (
                peer_fp.to_owned(),
                peer_ledger_epoch.to_owned(),
                effect.clone(),
            );
            let applied = store_unit(store, permit, move |store| {
                let Some(row) = store.effect(&row_effect)? else {
                    return Ok(None);
                };
                if !matches!(row.state, SendLogState::Unsettled) {
                    return Ok(None);
                }
                let settlement = apply_recovery_answer(
                    store,
                    &admission,
                    &row_peer,
                    &row_epoch,
                    &row,
                    &row_effect,
                    answer,
                );
                Ok::<_, crate::StoreError>(settlement.ok())
            })
            .await;
            match applied {
                Some(Ok(Some(settlement))) => return Some(LiveReconcile::Settled(settlement)),
                Some(Ok(None)) | None => ReconcileResult::Incomplete,
                Some(Err(error)) => {
                    tracing::error!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, %error, "live settlement could not read its send-log row");
                    ReconcileResult::Incomplete
                }
            }
        }
        Err(stop) => stop.result(),
    };
    let read = effect.clone();
    Some(
        match store_unit(store, permit, move |store| store.effect(&read)).await {
            Some(Ok(row @ Some(_))) => match owned_row_action(&effect, row) {
                OwnedRowAction::Deliver(settlement) => LiveReconcile::Settled(settlement),
                // Settled, but its stored outcome cannot be handed back. The row
                // is left as it is; the caller learns only that the outcome is
                // not available here.
                OwnedRowAction::Stop => LiveReconcile::Settled(RecoverySettlement::Ambiguous),
                OwnedRowAction::Vacuous | OwnedRowAction::LeaveForWire => left_out
                    .map_or(LiveReconcile::Fallback(failure), |kind| {
                        LiveReconcile::LeftOut { kind }
                    }),
            },
            Some(Ok(None)) | Some(Err(_)) | None => LiveReconcile::Fallback(failure),
        },
    )
}

/// Whether the peer was already asked about an effect on this session.
pub enum Asked<C = ()> {
    /// Not yet. The value is whatever counts the call as in flight on its
    /// session. It is dropped when the peer says that the effect is still
    /// running, because a session that rotates waits for all calls in flight.
    NotYet(#[allow(dead_code)] C),
    /// Yes, and the effect was still running.
    JustNow,
}

/// What a host decides while [`follow_live_effect`] asks about an effect.
pub trait LiveFollowUp: Send + Sync {
    /// The peer is still working on the effect. `false` settles its row as
    /// ambiguous, as [`RecoveryWaiters::keep_open`] does.
    fn keep_open(&self) -> impl std::future::Future<Output = bool> + Send;
    /// Wait before the next question. `false` leaves the row to the recovery of
    /// the next session.
    fn may_ask_again(&mut self) -> impl std::future::Future<Output = bool> + Send;
}

/// Ask on a live session about an effect, again and again as long as the peer
/// is still working on it and the host keeps its row open. The answers are
/// applied as in [`reconcile_live_effect`], under the same permit rules. The
/// settled watermark is left to the caller; see [`advance_watermark`].
#[allow(clippy::too_many_arguments)]
pub async fn follow_live_effect<S: ClientStore, A: RecoveryAccounting, C: Send>(
    store: &Arc<S>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    admission: &Arc<A>,
    effect: &EffectRef,
    permit: &RecoveryPermit,
    mut asked: Asked<C>,
    host: &mut impl LiveFollowUp,
) -> LiveReconcile {
    loop {
        if matches!(asked, Asked::JustNow) && !host.may_ask_again().await {
            return LiveReconcile::Fallback(ReconcileResult::SessionClosed);
        }
        let outcome = settle_live_effect(
            store,
            peer_fp,
            peer_ledger_epoch,
            handle,
            pending,
            Arc::clone(admission),
            effect.clone(),
            permit,
            host.keep_open(),
        )
        .await;
        match outcome {
            Some(outcome) => return outcome,
            None => asked = Asked::JustNow,
        }
    }
}

async fn query_with_retries(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    permit: &RecoveryPermit,
    effect: &EffectRef,
    expected_ledger_epoch: &str,
) -> Result<StatusQueryAnswer, RecoveryStop> {
    for attempt in 1..=EFFECT_STATUS_BUSY_RETRIES {
        permit.pacer.wait().await;
        match query_effect_status(handle, pending, permit, effect).await {
            Ok(answer) if answer.ledger_epoch() != expected_ledger_epoch => return Ok(answer),
            Ok(StatusQueryAnswer::Busy { .. }) if attempt < EFFECT_STATUS_BUSY_RETRIES => {
                sleep(EFFECT_STATUS_BUSY_BACKOFF * attempt as u32).await;
            }
            Ok(StatusQueryAnswer::Busy { .. }) => {
                tracing::warn!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, retry_count = EFFECT_STATUS_BUSY_RETRIES, "effect_status stayed busy after all retries");
                return Err(RecoveryStop::Incomplete);
            }
            Ok(answer) => return Ok(answer),
            Err(StatusQueryError::NoResponse | StatusQueryError::WriteFailed) => {
                return Err(RecoveryStop::CarrierFailure);
            }
            Err(StatusQueryError::SessionClosed) => return Err(RecoveryStop::SessionClosed),
        }
    }
    Err(RecoveryStop::Incomplete)
}

async fn query_effect_status(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    permit: &RecoveryPermit,
    effect: &EffectRef,
) -> Result<StatusQueryAnswer, StatusQueryError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    pending.lock().await.insert(effect.clone(), reply_tx);

    let header = effect_status_header(&effect.incarnation, effect.seq);
    // Enqueue from the paced recovery task so executor scheduling cannot
    // reorder writes that already passed their pacing slot.
    let queued = permit
        .work
        .run_ordered(timeout(
            EFFECT_STATUS_RESPONSE_TIMEOUT,
            handle.send_tracked(OutboundFrame {
                header_json: header,
                body: Vec::new(),
            }),
        ))
        .await;
    let Ok(Ok(Ok(written))) = queued else {
        pending.lock().await.remove(effect);
        return Err(StatusQueryError::WriteFailed);
    };
    // The query can stand behind a long frame on its way out. The time until it
    // is written says nothing about the peer, and the driver ends a session
    // whose writes don't move on.
    if written.await.is_err() {
        pending.lock().await.remove(effect);
        return Err(StatusQueryError::SessionClosed);
    }

    // The answer can be behind a long frame, such as the computer's list of
    // operations, which arrives while the session starts.
    let mut answer_by = AnswerDeadline::new(
        Instant::now() + EFFECT_STATUS_RESPONSE_TIMEOUT,
        handle.receive_clock(),
    );
    match answer_by.limit(reply_rx).await {
        Some(Ok(answer)) => Ok(answer),
        Some(Err(_)) => Err(StatusQueryError::SessionClosed),
        None => {
            pending.lock().await.remove(effect);
            Err(StatusQueryError::NoResponse)
        }
    }
}

/// Seed a recorded outcome through the same durability and accounting path
/// as recovery. Exposed only to the SQLite-backed recovery tests.
pub fn settle_recorded<S: ClientStore, A: RecoveryAccounting>(
    store: &Arc<S>,
    admission: &Arc<A>,
    effect: &EffectRef,
    kind: CallFrameKind,
    body: &[u8],
) -> bool {
    // Effect-status replies carry no binary declaration. Response bytes without
    // that proof must remain opaque; errors are defined as JSON by the wire.
    match store.settle_recorded(effect, kind, body, kind == CallFrameKind::Response) {
        Ok(SettlementTransition::Applied) => {
            admission.record_origin_terminal(effect, body.len() as u64);
            true
        }
        Ok(SettlementTransition::AlreadyTerminal) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            tracing::error!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, "send-log recovery recorded settlement conflicted");
            false
        }
        Err(e) => {
            tracing::error!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, error = %e, "send-log recovery recorded settlement failed");
            false
        }
    }
}

/// Publish and account for a recovery settlement without an outcome body.
pub fn settle_state<S: ClientStore, A: RecoveryAccounting>(
    store: &Arc<S>,
    admission: &Arc<A>,
    effect: &EffectRef,
    state: UnrecordedSettlement,
) -> bool {
    match store.settle_without_outcome(effect, state) {
        Ok(SettlementTransition::Applied | SettlementTransition::AlreadyTerminal) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            tracing::error!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, detail = ?state, "send-log recovery unrecorded settlement conflicted");
            false
        }
        Err(e) => {
            tracing::error!(target: "recovery", incarnation = %effect.incarnation, seq = effect.seq, error = %e, detail = ?state, "send-log recovery unrecorded settlement failed");
            false
        }
    }
}

/// Publish the durable settled prefix unless recovery marked the peer's ledger epoch unsafe to confirm.
pub async fn advance_watermark<S: ClientStore>(
    store: &Arc<S>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    handle: &SessionHandle,
    permit: &RecoveryPermit,
) {
    let watermark = {
        let (peer_fp, peer_ledger_epoch) = (peer_fp.to_owned(), peer_ledger_epoch.to_owned());
        store_unit(store, permit, move |store| {
            crate::read_epoch_watermark(store.as_ref(), &peer_fp, &peer_ledger_epoch)
        })
        .await
    };
    match watermark {
        Some(Ok(Some(watermark))) => {
            if let Err(error) = permit
                .work
                .run_ordered(timeout(
                    EFFECT_STATUS_RESPONSE_TIMEOUT,
                    handle.set_watermark(watermark),
                ))
                .await
                .and_then(|r| {
                    r.map_err(|_| crate::CoordinatorError::WriteTimedOut)?
                        .map_err(|_| {
                            crate::CoordinatorError::Send(
                                fed_core::session::SessionSendError::Closed,
                            )
                        })
                })
            {
                // The session closed before the watermark could ride a
                // keepalive. Nothing is lost: the next session derives its
                // watermark again from the durable send log.
                tracing::debug!(target: "recovery", peer_id = %peer_fp, error = ?error, "send-log recovery watermark not published");
            }
        }
        Some(Ok(None)) | None => {}
        Some(Err(e)) => {
            tracing::error!(target: "recovery", peer_id = %peer_fp, error = %e, "send-log recovery watermark advance failed")
        }
    }
}
