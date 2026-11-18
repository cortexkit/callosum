//! Reconnect recovery for calls this machine sent to a peer (fed-wire §8.8).
//!
//! Before a mutating call goes out, this side records it in its send log as
//! an `intent` row (then `sent`). If the session dropped before the result came
//! back, the row stays unsettled: the call may or may not have run on the
//! peer. The peer keeps its own record of executed mutations (its serving
//! ledger), and recovery asks it about each unsettled row.
//!
//! The runtime holds a new session behind its synchronous activation barrier
//! until recovery and its startup bookkeeping finish. Ordinary session frames
//! stay buffered so calls cannot enter the forwarder against a partially
//! reconciled send log.
//! This pass asks the peer's serving ledger what happened to old `intent`/`sent`
//! rows. Each durable answer settles exactly one send-log row; rows with no
//! answer stay unsettled for the next reconnect.
//!
//! Recovery's SQLite reads and settlement writes run on tokio's blocking pool,
//! one unit at a time, and the async side awaits each unit before it moves on.
//! Rows therefore still settle in row order, and the whole pass still finishes
//! before the runtime opens the session to catalog or call traffic.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures_util::{stream::FuturesUnordered, StreamExt};

use fed_core::{
    frame::{CallFrameKind, EffectRef, EffectStatusKind},
    session::{effect_status_header, OutboundFrame, SessionHandle},
};
use tokio::{
    sync::{oneshot, Mutex, OwnedMutexGuard},
    time::{sleep, timeout, Interval, MissedTickBehavior},
};

use crate::{
    runtime::{
        PeerAdmission, RecoveryOwner, EFFECT_STATUS_CONCURRENT_LIMIT, EFFECT_STATUS_RATE_PER_SECOND,
    },
    store::{FedStore, SendLogRow, SettlementTransition},
};

const EFFECT_STATUS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const EFFECT_STATUS_BUSY_RETRIES: usize = 3;
const EFFECT_STATUS_BUSY_BACKOFF: Duration = Duration::from_millis(100);

pub(crate) type PendingStatusQueries =
    Arc<Mutex<HashMap<EffectRef, oneshot::Sender<StatusQueryAnswer>>>>;

pub(crate) fn pending_status_queries() -> PendingStatusQueries {
    Arc::new(Mutex::new(HashMap::new()))
}

#[derive(Debug)]
pub(crate) enum StatusQueryAnswer {
    Recorded {
        ledger_epoch: String,
        kind: CallFrameKind,
        body: Vec<u8>,
        body_omitted: bool,
    },
    NotFound {
        ledger_epoch: String,
        ledger_complete: bool,
    },
    Expired {
        ledger_epoch: String,
    },
    Confirmed {
        ledger_epoch: String,
    },
    Busy {
        ledger_epoch: String,
    },
}

impl StatusQueryAnswer {
    fn ledger_epoch(&self) -> &str {
        match self {
            Self::Recorded { ledger_epoch, .. }
            | Self::NotFound { ledger_epoch, .. }
            | Self::Expired { ledger_epoch }
            | Self::Confirmed { ledger_epoch }
            | Self::Busy { ledger_epoch } => ledger_epoch,
        }
    }

    pub(crate) fn from_wire(
        status: EffectStatusKind,
        k: Option<CallFrameKind>,
        body_omitted: bool,
        ledger_complete: bool,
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
pub(crate) enum ReconcileResult {
    Complete,
    Incomplete,
    SessionClosed,
}

#[derive(Debug)]
pub(crate) enum RecoverySettlement {
    Recorded {
        kind: CallFrameKind,
        body: Vec<u8>,
        binary: bool,
    },
    NotSent,
    Ambiguous,
}

#[derive(Debug)]
enum StatusQueryError {
    NoResponse,
    WriteFailed,
    SessionClosed,
}

struct EffectStatusQueryPacer {
    interval: Mutex<Interval>,
}

impl EffectStatusQueryPacer {
    fn new() -> Self {
        let mut interval =
            tokio::time::interval(Duration::from_secs_f64(1.0 / EFFECT_STATUS_RATE_PER_SECOND));
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            interval: Mutex::new(interval),
        }
    }

    async fn wait(&self) {
        self.interval.lock().await.tick().await;
    }
}

pub(crate) struct RecoveryPermit {
    /// Shared so a store unit on the blocking pool can keep the peer's
    /// recovery lock held after the recovery future itself is dropped (see
    /// [`store_unit`]).
    guard: Arc<OwnedMutexGuard<()>>,
    #[cfg(test)]
    probe: Option<Arc<TestRecoveryProbe>>,
}

#[cfg(test)]
struct TestRecoveryProbe {
    progress: tokio::sync::watch::Sender<(usize, usize)>,
    watermarks: std::sync::atomic::AtomicUsize,
    /// Settlement units that have started on the blocking pool.
    settle_units: std::sync::atomic::AtomicUsize,
}

pub(crate) struct RecoveryContext {
    pub owner: Option<RecoveryOwner>,
    pub admission: Arc<PeerAdmission>,
}

impl RecoveryPermit {
    pub(crate) async fn acquire(lock: Arc<Mutex<()>>) -> Self {
        Self {
            guard: Arc::new(lock.lock_owned().await),
            #[cfg(test)]
            probe: None,
        }
    }
}

pub(crate) async fn reconcile_peer(
    store: Arc<FedStore>,
    peer_fp: String,
    peer_ledger_epoch: String,
    handle: SessionHandle,
    pending: PendingStatusQueries,
    context: RecoveryContext,
    permit: &RecoveryPermit,
) -> ReconcileResult {
    if let Some(owner) = context.owner.as_ref() {
        if !owner.matches_peer(&peer_fp) {
            tracing::error!(target: "recovery", "recovery owner peer does not match reconciliation target {peer_fp}");
            return ReconcileResult::Incomplete;
        }
        // Every owned effect's row is read in one blocking unit, then the
        // answers are delivered in the owner's effect order.
        let effects = owner.effects();
        let Some(lookups) = store_unit(&store, permit, move |store| {
            let mut lookups = Vec::with_capacity(effects.len());
            for effect in effects {
                let row = store.send_log_get(&effect);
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
                    tracing::error!(target: "recovery", "send-log recovery registry probe failed: {error}");
                    return ReconcileResult::Incomplete;
                }
            }
        }
    }

    let query_pacer = EffectStatusQueryPacer::new();
    let mut poisoned = store.is_peer_epoch_poisoned(&peer_fp, &peer_ledger_epoch);

    // The highest recorded row is a same-epoch tripwire against false complete misses.
    // Its outcome is already durable locally, so an omitted response body still
    // proves that the peer has the row; recovery never consumes the answer body.
    let sentinel = {
        let (peer_fp, peer_ledger_epoch) = (peer_fp.clone(), peer_ledger_epoch.clone());
        store_unit(&store, permit, move |store| {
            store.send_log_recorded_sentinel_meta(&peer_fp, &peer_ledger_epoch)
        })
        .await
    };
    let sentinel = match sentinel {
        Some(Ok(sentinel)) => sentinel,
        Some(Err(error)) => {
            tracing::error!(target: "recovery", "send-log sentinel scan failed for peer {peer_fp}: {error}");
            return ReconcileResult::Incomplete;
        }
        None => return ReconcileResult::Incomplete,
    };
    if let Some((incarnation, seq)) = sentinel {
        let effect = EffectRef { incarnation, seq };
        let answer =
            match query_with_retries(&handle, &pending, &query_pacer, &effect, &peer_ledger_epoch)
                .await
            {
                Ok(answer) => answer,
                Err(result) => return result,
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
            | StatusQueryAnswer::Busy { .. } => return ReconcileResult::Incomplete,
            StatusQueryAnswer::NotFound {
                ledger_complete: true,
                ..
            } => {
                let reason = format!(
                    "same-epoch complete miss for recorded sentinel {}:{}",
                    effect.incarnation, effect.seq
                );
                let persisted = {
                    let (peer_fp, peer_ledger_epoch, reason) =
                        (peer_fp.clone(), peer_ledger_epoch.clone(), reason.clone());
                    store_unit(&store, permit, move |store| {
                        store.poison_peer_epoch(&peer_fp, &peer_ledger_epoch, &reason)
                    })
                    .await
                };
                match persisted {
                    Some(Ok(())) => {
                        if let Some(owner) = context.owner.as_ref() {
                            owner.poison_epoch(&peer_ledger_epoch);
                        }
                    }
                    Some(Err(error)) => {
                        tracing::error!(target: "recovery", "failed to persist epoch poison for peer {peer_fp}: {error}");
                        return ReconcileResult::Incomplete;
                    }
                    None => return ReconcileResult::Incomplete,
                }
                tracing::error!(target: "recovery",
                    "FED_LEDGER_EPOCH_POISON peer={peer_fp} epoch={peer_ledger_epoch}: {reason}"
                );
                poisoned = true;
            }
        }
    }

    let rows = {
        let peer_fp = peer_fp.clone();
        store_unit(&store, permit, move |store| {
            store.send_log_unsettled_for_peer(&peer_fp)
        })
        .await
    };
    let rows = match rows {
        Some(Ok(rows)) => rows,
        Some(Err(error)) => {
            tracing::error!(target: "recovery", "send-log recovery scan failed for peer {peer_fp}: {error}");
            return ReconcileResult::Incomplete;
        }
        None => return ReconcileResult::Incomplete,
    };
    let effects = rows
        .iter()
        .map(|row| EffectRef {
            incarnation: row.incarnation.clone(),
            seq: row.seq,
        })
        .collect::<Vec<_>>();
    let mut unsettled = rows
        .into_iter()
        .zip(effects.iter().cloned())
        .collect::<VecDeque<_>>();
    let query_concurrent_limit = EFFECT_STATUS_CONCURRENT_LIMIT;
    let mut queries = FuturesUnordered::new();
    let mut next_query = 0;
    while next_query < effects.len() && queries.len() < query_concurrent_limit {
        queries.push(query_recovery_effect(
            &handle,
            &pending,
            &query_pacer,
            effects[next_query].clone(),
            &peer_ledger_epoch,
        ));
        next_query += 1;
    }
    let mut answers = HashMap::with_capacity(query_concurrent_limit);
    #[cfg(test)]
    let mut completions = 0;
    let mut settled_rows = 0;
    let mut failure = None;

    // Active queries and buffered answers share one window. Replenish it only
    // after ordered settlement so a slow first row cannot retain every body.
    // Query completions may arrive in any order, but settlement and delivery cannot.
    while let Some((_, head)) = unsettled.front() {
        let mut queries_exhausted = false;
        while !answers.contains_key(head) {
            let Some((completed_effect, answer)) = queries.next().await else {
                queries_exhausted = true;
                break;
            };
            answers.insert(completed_effect, answer);
            #[cfg(test)]
            if let Some(probe) = permit.probe.as_ref() {
                completions += 1;
                probe.progress.send_replace((completions, next_query));
            }
        }
        if queries_exhausted {
            drop(queries);
            cancel_pending_status_queries(&pending, &effects).await;
            failure = Some(ReconcileResult::Incomplete);
            break;
        }

        // The oldest unsettled row has its answer. It and every following row
        // whose answer has also arrived settle together in one blocking unit,
        // in row order.
        let mut batch = Vec::new();
        while let Some((_, effect)) = unsettled.front() {
            let Some(answer) = answers.remove(effect) else {
                break;
            };
            let (row, effect) = unsettled
                .pop_front()
                .expect("the front row was just observed");
            batch.push((row, effect, answer));
        }
        let (settlements, stopped) = {
            let admission = Arc::clone(&context.admission);
            let (peer_fp, peer_ledger_epoch) = (peer_fp.clone(), peer_ledger_epoch.clone());
            #[cfg(test)]
            let probe = permit.probe.clone();
            store_unit(&store, permit, move |store| {
                #[cfg(test)]
                if let Some(probe) = probe {
                    probe
                        .settle_units
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                settle_in_row_order(store, &admission, &peer_fp, &peer_ledger_epoch, batch)
            })
            .await
            .unwrap_or((Vec::new(), Some(ReconcileResult::Incomplete)))
        };

        for (effect, settlement) in settlements {
            if next_query < effects.len() {
                queries.push(query_recovery_effect(
                    &handle,
                    &pending,
                    &query_pacer,
                    effects[next_query].clone(),
                    &peer_ledger_epoch,
                ));
                next_query += 1;
            }
            if let Some(owner) = context.owner.as_ref() {
                owner.deliver(&effect, settlement).await;
            }
            settled_rows += 1;
        }
        if let Some(result) = stopped {
            drop(queries);
            cancel_pending_status_queries(&pending, &effects).await;
            failure = Some(result);
            break;
        }
    }

    // The permit still serializes recovery. Publish the durable settled prefix
    // once, then use one existence probe instead of materializing the rows again.
    if !poisoned && settled_rows != 0 {
        #[cfg(test)]
        if let Some(probe) = permit.probe.as_ref() {
            probe
                .watermarks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        advance_watermark(&store, &peer_fp, &peer_ledger_epoch, &handle, permit).await;
    }
    if let Some(result) = failure {
        return result;
    }
    let has_unsettled = {
        let peer_fp = peer_fp.clone();
        store_unit(&store, permit, move |store| {
            store.send_log_has_unsettled_for_peer(&peer_fp)
        })
        .await
    };
    match has_unsettled {
        Some(Ok(false))
            if !poisoned
                && context
                    .owner
                    .as_ref()
                    .is_none_or(|owner| owner.effects().is_empty()) =>
        {
            ReconcileResult::Complete
        }
        Some(_) | None => ReconcileResult::Incomplete,
    }
}

/// Runs one piece of recovery's synchronous SQLite work on tokio's blocking
/// pool and returns its result, or `None` if the work panicked.
///
/// Recovery runs on an async worker that also drives other sessions, and a
/// store call can wait on SQLite's write lock (up to the store's busy timeout)
/// or on an fsync. Run inline, that wait would stall every task on the worker.
///
/// The unit holds a share of the recovery permit until the work returns. The
/// session's activation deadline can drop the recovery future while a unit is
/// still settling rows; the unit then finishes on its own, and the peer's next
/// recovery cannot take the lock and scan the send log until it has.
async fn store_unit<T: Send + 'static>(
    store: &Arc<FedStore>,
    permit: &RecoveryPermit,
    work: impl FnOnce(&FedStore) -> T + Send + 'static,
) -> Option<T> {
    let store = Arc::clone(store);
    let held = Arc::clone(&permit.guard);
    match crate::blocking::run_blocking("recovery store work", move || {
        let _held = held;
        work(&store)
    })
    .await
    {
        Ok(result) => Some(result),
        Err(error) => {
            tracing::error!(target: "recovery", "send-log recovery store work did not finish: {error}");
            None
        }
    }
}

/// What recovery does with an effect the runtime still owes a caller, given
/// the effect's send-log row as it stands before any wire query.
enum OwnedRowAction {
    /// No row exists, so there is nothing to settle or deliver.
    Vacuous,
    /// The row is already terminal; its outcome goes straight to the caller.
    Deliver(RecoverySettlement),
    /// The row is still unsettled and is settled by the wire queries below.
    LeaveForWire,
    /// The row is terminal but cannot be delivered; recovery stays incomplete.
    Stop,
}

fn owned_row_action(effect: &EffectRef, row: Option<SendLogRow>) -> OwnedRowAction {
    let Some(row) = row else {
        return OwnedRowAction::Vacuous;
    };
    match row.state.as_str() {
        "recorded" => {
            let kind = match row.outcome_kind.as_deref() {
                Some("response") => CallFrameKind::Response,
                Some("error") => CallFrameKind::Error,
                other => {
                    tracing::warn!(target: "recovery",
                        "send-log recovery cannot deliver {}:{}: its recorded row has outcome kind {other:?}, not response or error",
                        effect.incarnation,
                        effect.seq
                    );
                    return OwnedRowAction::Stop;
                }
            };
            let Some(body) = row.outcome_body else {
                tracing::warn!(target: "recovery",
                    "send-log recovery cannot deliver {}:{}: its recorded row has no outcome body",
                    effect.incarnation,
                    effect.seq
                );
                return OwnedRowAction::Stop;
            };
            OwnedRowAction::Deliver(RecoverySettlement::Recorded {
                kind,
                body,
                binary: row.outcome_binary,
            })
        }
        "not_sent" => OwnedRowAction::Deliver(RecoverySettlement::NotSent),
        "ambiguous" => OwnedRowAction::Deliver(RecoverySettlement::Ambiguous),
        _ => OwnedRowAction::LeaveForWire,
    }
}

/// Settles answered rows strictly in row order, and stops at the first row
/// that cannot settle, so no row ever settles past an earlier unsettled one.
/// Returns the settlements made, plus the result that stopped the batch.
fn settle_in_row_order(
    store: &FedStore,
    admission: &PeerAdmission,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    batch: Vec<(
        SendLogRow,
        EffectRef,
        Result<StatusQueryAnswer, ReconcileResult>,
    )>,
) -> (
    Vec<(EffectRef, RecoverySettlement)>,
    Option<ReconcileResult>,
) {
    let mut settlements = Vec::with_capacity(batch.len());
    for (row, effect, answer) in batch {
        match answer.and_then(|answer| {
            apply_recovery_answer(
                store,
                admission,
                peer_fp,
                peer_ledger_epoch,
                &row,
                &effect,
                answer,
            )
        }) {
            Ok(settlement) => settlements.push((effect, settlement)),
            Err(result) => return (settlements, Some(result)),
        }
    }
    (settlements, None)
}

async fn query_recovery_effect(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    pacer: &EffectStatusQueryPacer,
    effect: EffectRef,
    expected_ledger_epoch: &str,
) -> (EffectRef, Result<StatusQueryAnswer, ReconcileResult>) {
    let answer = query_with_retries(handle, pending, pacer, &effect, expected_ledger_epoch).await;
    (effect, answer)
}

async fn cancel_pending_status_queries(pending: &PendingStatusQueries, effects: &[EffectRef]) {
    let mut pending = pending.lock().await;
    for effect in effects {
        pending.remove(effect);
    }
}

fn apply_recovery_answer(
    store: &FedStore,
    admission: &PeerAdmission,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    row: &SendLogRow,
    effect: &EffectRef,
    answer: StatusQueryAnswer,
) -> Result<RecoverySettlement, ReconcileResult> {
    let answer_epoch_matches = answer.ledger_epoch() == peer_ledger_epoch;
    let (settled, settlement) = if !answer_epoch_matches {
        (
            settle_state(store, admission, effect, "ambiguous"),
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
            StatusQueryAnswer::Recorded {
                body_omitted: true, ..
            }
            | StatusQueryAnswer::Busy { .. } => return Err(ReconcileResult::Incomplete),
            StatusQueryAnswer::Expired { .. } | StatusQueryAnswer::Confirmed { .. } => (
                settle_state(store, admission, effect, "ambiguous"),
                RecoverySettlement::Ambiguous,
            ),
            StatusQueryAnswer::NotFound {
                ledger_complete, ..
            } => {
                if store.is_peer_epoch_poisoned(peer_fp, peer_ledger_epoch) {
                    (
                        settle_state(store, admission, effect, "ambiguous"),
                        RecoverySettlement::Ambiguous,
                    )
                } else if ledger_complete
                    && row.peer_ledger_epoch.as_deref() == Some(peer_ledger_epoch)
                {
                    (
                        settle_state(store, admission, effect, "not_sent"),
                        RecoverySettlement::NotSent,
                    )
                } else {
                    (
                        settle_state(store, admission, effect, "ambiguous"),
                        RecoverySettlement::Ambiguous,
                    )
                }
            }
        }
    };
    if settled {
        Ok(settlement)
    } else {
        Err(ReconcileResult::Incomplete)
    }
}

async fn query_with_retries(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    pacer: &EffectStatusQueryPacer,
    effect: &EffectRef,
    expected_ledger_epoch: &str,
) -> Result<StatusQueryAnswer, ReconcileResult> {
    for attempt in 1..=EFFECT_STATUS_BUSY_RETRIES {
        pacer.wait().await;
        match query_effect_status(handle, pending, effect).await {
            Ok(answer) if answer.ledger_epoch() != expected_ledger_epoch => return Ok(answer),
            Ok(StatusQueryAnswer::Busy { .. }) if attempt < EFFECT_STATUS_BUSY_RETRIES => {
                sleep(EFFECT_STATUS_BUSY_BACKOFF * attempt as u32).await;
            }
            Ok(StatusQueryAnswer::Busy { .. }) => {
                tracing::warn!(target: "recovery",
                    "effect_status stayed busy for {}:{} after {EFFECT_STATUS_BUSY_RETRIES} tries",
                    effect.incarnation,
                    effect.seq
                );
                return Err(ReconcileResult::Incomplete);
            }
            Ok(answer) => return Ok(answer),
            Err(StatusQueryError::NoResponse | StatusQueryError::WriteFailed) => {
                return Err(ReconcileResult::Incomplete);
            }
            Err(StatusQueryError::SessionClosed) => return Err(ReconcileResult::SessionClosed),
        }
    }
    Err(ReconcileResult::Incomplete)
}

async fn query_effect_status(
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    effect: &EffectRef,
) -> Result<StatusQueryAnswer, StatusQueryError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    pending.lock().await.insert(effect.clone(), reply_tx);

    let header = effect_status_header(&effect.incarnation, effect.seq);
    if handle
        .send(OutboundFrame {
            header_json: header,
            body: Vec::new(),
        })
        .await
        .is_err()
    {
        pending.lock().await.remove(effect);
        return Err(StatusQueryError::WriteFailed);
    }

    match timeout(EFFECT_STATUS_RESPONSE_TIMEOUT, reply_rx).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(_)) => Err(StatusQueryError::SessionClosed),
        Err(_) => {
            pending.lock().await.remove(effect);
            Err(StatusQueryError::NoResponse)
        }
    }
}

fn settle_recorded(
    store: &FedStore,
    admission: &PeerAdmission,
    effect: &EffectRef,
    kind: CallFrameKind,
    body: &[u8],
) -> bool {
    // Effect-status replies carry no binary declaration. Response bytes without
    // that proof must remain opaque; errors are defined as JSON by the wire.
    match store.send_log_settle_with_binary(
        effect,
        kind.as_str(),
        body,
        kind == CallFrameKind::Response,
    ) {
        Ok(SettlementTransition::Applied) => {
            admission.record_origin_terminal(effect, body.len() as u64);
            true
        }
        Ok(SettlementTransition::AlreadyTerminal(_)) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            tracing::error!(target: "recovery",
                "send-log recovery recorded settlement conflicted for {}:{}",
                effect.incarnation,
                effect.seq
            );
            false
        }
        Err(e) => {
            tracing::error!(target: "recovery",
                "send-log recovery recorded settlement failed for {}:{}: {e}",
                effect.incarnation,
                effect.seq
            );
            false
        }
    }
}

fn settle_state(
    store: &FedStore,
    admission: &PeerAdmission,
    effect: &EffectRef,
    state: &str,
) -> bool {
    match store.send_log_settle_state(effect, state) {
        Ok(SettlementTransition::Applied | SettlementTransition::AlreadyTerminal(_)) => {
            admission.release_origin_reservation(effect);
            true
        }
        Ok(SettlementTransition::Conflict) => {
            tracing::error!(target: "recovery",
                "send-log recovery {state} settlement conflicted for {}:{}",
                effect.incarnation,
                effect.seq
            );
            false
        }
        Err(e) => {
            tracing::error!(target: "recovery",
                "send-log recovery {state} settlement failed for {}:{}: {e}",
                effect.incarnation,
                effect.seq
            );
            false
        }
    }
}

async fn advance_watermark(
    store: &Arc<FedStore>,
    peer_fp: &str,
    peer_ledger_epoch: &str,
    handle: &SessionHandle,
    permit: &RecoveryPermit,
) {
    let watermark = {
        let (peer_fp, peer_ledger_epoch) = (peer_fp.to_owned(), peer_ledger_epoch.to_owned());
        store_unit(store, permit, move |store| {
            store.read_epoch_watermark(&peer_fp, &peer_ledger_epoch)
        })
        .await
    };
    match watermark {
        Some(Ok(Some(watermark))) => {
            if let Err(error) = handle.set_watermark(watermark).await {
                // The session closed before the watermark could ride a
                // keepalive. Nothing is lost: the next session derives its
                // watermark again from the durable send log.
                tracing::debug!(target: "recovery", "send-log recovery watermark not published for {peer_fp}: {error:?}");
            }
        }
        Some(Ok(None)) | None => {}
        Some(Err(e)) => {
            tracing::error!(target: "recovery", "send-log recovery watermark advance failed for {peer_fp}: {e}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn poisoned_reconnect_classifies_unsettled_misses_without_crossing_the_sentinel() {
        for complete in [false, true] {
            let mut harness = Harness::new_with_peer_features_and_keepalive(
                vec![FEATURE_EFFECTS_V1.to_string()],
                1_000,
            )
            .await;
            let sentinel = harness.insert_unsettled(5);
            assert!(settle_recorded(
                &harness.store,
                &harness.admission,
                &sentinel,
                CallFrameKind::Response,
                b"recorded"
            ));
            let recovery = harness.spawn_recovery();
            assert_eq!(harness.next_status_query().await, sentinel);
            harness
                .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
            assert!(harness
                .store
                .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
            let unsettled = harness.insert_unsettled(6);
            let reconnect = harness.spawn_recovery();
            assert_eq!(harness.next_status_query().await, sentinel);
            harness
                .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            assert_eq!(
                timeout(Duration::from_secs(30), harness.next_status_query())
                    .await
                    .expect("poisoned reconnect must query unsettled rows"),
                unsettled
            );
            harness
                .send_status(
                    &unsettled,
                    EffectStatusKind::NotFound,
                    None,
                    complete,
                    vec![],
                )
                .await;
            assert_eq!(
                reconnect.await.unwrap(),
                ReconcileResult::Incomplete,
                "poison must keep transport admission closed"
            );
            assert_eq!(
                harness
                    .store
                    .send_log_get(&unsettled)
                    .unwrap()
                    .unwrap()
                    .state,
                "ambiguous"
            );
            match harness
                .next_peer_frame(Duration::from_secs(30))
                .await
                .header
            {
                FedHeader::Keepalive {
                    confirmed_watermark,
                    ..
                } => assert!(
                    confirmed_watermark.is_none(),
                    "poisoned reconciliation must not publish a watermark past the sentinel"
                ),
                other => panic!("expected keepalive, got {other:?}"),
            }
            harness.cleanup();
        }
    }
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use fed_core::{
        frame::{encode_frame, FedFrame, FedHeader, FrameAssembler},
        identity::DeviceKeypair,
        session::{
            effect_status_result_header, exchange_hello, HelloParams, SessionDriver, SessionEvent,
            FEATURE_EFFECTS_V1,
        },
        transport::{initiate, respond, NoiseSession, RecordReader},
    };
    use std::collections::VecDeque;

    use tokio::{
        io::DuplexStream,
        time::{timeout, Instant},
    };

    const PEER_INCARNATION: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e";

    struct Harness {
        root: std::path::PathBuf,
        store: Arc<FedStore>,
        peer_fp: String,
        peer_ledger_epoch: String,
        handle: SessionHandle,
        pending: PendingStatusQueries,
        recovery_lock: Arc<Mutex<()>>,
        admission: Arc<PeerAdmission>,
        peer_stream: DuplexStream,
        peer_noise: NoiseSession,
        /// `respond_after_synthetic_rtt` times out peer receives and carries
        /// on, so a partly read record must outlive the receive that timed out.
        peer_records: RecordReader,
        peer_assembler: FrameAssembler,
        pump_task: tokio::task::JoinHandle<()>,
        driver_task: tokio::task::JoinHandle<()>,
    }

    impl Harness {
        async fn new() -> Self {
            Self::new_with_peer_features(vec![FEATURE_EFFECTS_V1.to_string()]).await
        }

        async fn new_with_peer_features(peer_features: Vec<String>) -> Self {
            Self::new_with_peer_features_and_keepalive(
                peer_features,
                fed_core::profile::MAX_KEEPALIVE_MS,
            )
            .await
        }

        async fn new_with_peer_features_and_keepalive(
            peer_features: Vec<String>,
            keepalive_ms: u64,
        ) -> Self {
            let root = temp_dir("recovery");
            let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
            let alice = DeviceKeypair::generate().unwrap();
            let bob = DeviceKeypair::generate().unwrap();
            let peer_fp = bob.public().fingerprint();
            let (mut origin_stream, mut peer_stream) = tokio::io::duplex(1 << 20);
            let bob_pub = bob.public();
            let pinned = [alice.public()];
            let (origin_noise, peer_noise) = tokio::join!(
                initiate(&mut origin_stream, &alice, bob_pub),
                respond(&mut peer_stream, &bob, &pinned),
            );
            let (mut origin_noise, mut peer_noise) = (origin_noise.unwrap(), peer_noise.unwrap());
            let mut origin_params = params("origin", store.incarnation());
            let mut peer_params = params("peer", PEER_INCARNATION);
            origin_params.keepalive_interval_ms = keepalive_ms;
            peer_params.keepalive_interval_ms = keepalive_ms;
            peer_params.features = peer_features;
            let (origin_negotiated, peer_negotiated) = tokio::join!(
                exchange_hello(&mut origin_stream, &mut origin_noise, &origin_params),
                exchange_hello(&mut peer_stream, &mut peer_noise, &peer_params),
            );
            let origin_negotiated = origin_negotiated.unwrap();
            let peer_ledger_epoch = origin_negotiated.peer_ledger_epoch.clone();
            let (driver, handle, events) = SessionDriver::new(
                origin_stream,
                origin_noise,
                origin_negotiated,
                origin_params,
            );
            let driver_task = tokio::spawn(driver.run());
            let peer_negotiated = peer_negotiated.unwrap();
            let pending = pending_status_queries();
            let pump_task = spawn_status_pump(events, Arc::clone(&pending));
            let admission = PeerAdmission::new();
            Self {
                root,
                store,
                peer_fp,
                peer_ledger_epoch,
                handle,
                pending,
                recovery_lock: Arc::new(Mutex::new(())),
                admission,
                peer_stream,
                peer_noise,
                peer_records: RecordReader::new(),
                peer_assembler: FrameAssembler::new(peer_negotiated.peer_max_body_bytes as usize),
                pump_task,
                driver_task,
            }
        }

        fn insert_unsettled(&self, seq: u64) -> EffectRef {
            self.insert_unsettled_state(seq, "intent")
        }

        fn insert_unsettled_state(&self, seq: u64, state: &str) -> EffectRef {
            assert!(matches!(state, "intent" | "sent"));
            let effect = EffectRef {
                incarnation: self.store.incarnation().to_string(),
                seq,
            };
            self.store
                .send_log_intent(
                    &self.peer_fp,
                    PEER_INCARNATION,
                    "peer-ledger-epoch",
                    &effect,
                    "remote",
                    "mutate",
                )
                .unwrap();
            if state == "sent" {
                self.store.seed_legacy_sent(&effect).unwrap();
            }
            effect
        }

        fn spawn_recovery(&self) -> tokio::task::JoinHandle<ReconcileResult> {
            self.spawn_recovery_with_probe(None)
        }

        fn spawn_recovery_with_probe(
            &self,
            probe: Option<Arc<TestRecoveryProbe>>,
        ) -> tokio::task::JoinHandle<ReconcileResult> {
            let store = Arc::clone(&self.store);
            let peer_fp = self.peer_fp.clone();
            let handle = self.handle.clone();
            let pending = Arc::clone(&self.pending);
            let lock = Arc::clone(&self.recovery_lock);
            let admission = Arc::clone(&self.admission);
            tokio::spawn(async move {
                let mut permit = RecoveryPermit::acquire(lock).await;
                permit.probe = probe;
                reconcile_peer(
                    store,
                    peer_fp,
                    "peer-ledger-epoch".to_string(),
                    handle,
                    pending,
                    RecoveryContext {
                        owner: None,
                        admission,
                    },
                    &permit,
                )
                .await
            })
        }

        async fn next_status_query(&mut self) -> EffectRef {
            // An anti-hang bound only: the query's arrival time is not under
            // test, and a whole-suite mutation run on a 2-vCPU CI runner can
            // delay it well past a second.
            let frame = self.next_peer_frame(Duration::from_secs(30)).await;
            match frame.header {
                FedHeader::EffectStatus { effect } => {
                    assert!(frame.body.is_empty());
                    effect
                }
                other => panic!("expected effect_status, got {other:?}"),
            }
        }

        /// Answers each query `synthetic_rtt` after it arrives, and returns the
        /// most queries that were ever outstanding at once.
        async fn respond_after_synthetic_rtt(
            &mut self,
            query_count: usize,
            synthetic_rtt: Duration,
        ) -> usize {
            let mut waiting = VecDeque::new();
            let mut received = 0;
            let mut answered = 0;
            let mut peak_outstanding = 0;
            while answered < query_count {
                peak_outstanding = peak_outstanding.max(waiting.len());
                let Some((due, _)) = waiting.front() else {
                    let effect = self.next_status_query().await;
                    waiting.push_back((Instant::now() + synthetic_rtt, effect));
                    received += 1;
                    continue;
                };
                let wait = due.saturating_duration_since(Instant::now());
                if received < query_count && !wait.is_zero() {
                    if let Ok(effect) = timeout(wait, self.next_status_query()).await {
                        waiting.push_back((Instant::now() + synthetic_rtt, effect));
                        received += 1;
                        continue;
                    }
                } else if received == query_count && !wait.is_zero() {
                    sleep(wait).await;
                }

                let (_, effect) = waiting.pop_front().unwrap();
                self.send_status(&effect, EffectStatusKind::NotFound, None, true, vec![])
                    .await;
                answered += 1;
            }
            peak_outstanding
        }

        async fn wait_until_answer_consumed(&self, effect: &EffectRef) {
            timeout(Duration::from_secs(30), async {
                while self.pending.lock().await.contains_key(effect) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("status answer should reach the recovery query");
            sleep(Duration::from_millis(10)).await;
        }

        async fn next_peer_frame(&mut self, within: Duration) -> FedFrame {
            let mut plaintext = Vec::new();
            timeout(
                within,
                self.peer_records.recv_chunk(
                    &mut self.peer_noise,
                    &mut self.peer_stream,
                    &mut plaintext,
                ),
            )
            .await
            .expect("peer frame timed out")
            .unwrap();
            let mut frames = self.peer_assembler.feed(&plaintext).unwrap();
            assert_eq!(frames.len(), 1);
            frames.pop().unwrap()
        }

        async fn send_status(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, false, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_with_body_omitted(
            &mut self,
            effect: &EffectRef,
            status: EffectStatusKind,
            k: Option<CallFrameKind>,
            body_omitted: bool,
            ledger_complete: bool,
            body: Vec<u8>,
        ) {
            self.send_status_at_epoch(
                effect,
                "peer-ledger-epoch",
                (status, k, body_omitted, ledger_complete),
                body,
            )
            .await;
        }

        async fn send_status_at_epoch(
            &mut self,
            effect: &EffectRef,
            ledger_epoch: &str,
            status: (EffectStatusKind, Option<CallFrameKind>, bool, bool),
            body: Vec<u8>,
        ) {
            let (status, k, body_omitted, ledger_complete) = status;
            let header = effect_status_result_header(
                &effect.incarnation,
                effect.seq,
                ledger_epoch,
                status,
                k,
                body_omitted,
                ledger_complete,
            );
            let frame = encode_frame(&header, &body).unwrap();
            self.peer_noise
                .send_all(&mut self.peer_stream, &frame)
                .await
                .unwrap();
        }

        fn cleanup(self) {
            self.pump_task.abort();
            self.driver_task.abort();
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    fn spawn_status_pump(
        mut events: tokio::sync::mpsc::Receiver<SessionEvent>,
        pending: PendingStatusQueries,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Frame(frame) => {
                        if let FedHeader::EffectStatusResult {
                            effect,
                            status,
                            k,
                            body_omitted,
                            ledger_complete,
                            ledger_epoch,
                        } = frame.header
                        {
                            if let Some(answer) = StatusQueryAnswer::from_wire(
                                status,
                                k,
                                body_omitted,
                                ledger_complete,
                                ledger_epoch,
                                frame.body,
                            ) {
                                if let Some(reply) = pending.lock().await.remove(&effect) {
                                    let _ = reply.send(answer);
                                }
                            }
                        }
                    }
                    SessionEvent::CatalogFrame { .. }
                    | SessionEvent::ShareFrame { .. }
                    | SessionEvent::Keepalive { .. }
                    | SessionEvent::RekeyDue { .. }
                    | SessionEvent::SessionAssertion { .. } => {}
                    SessionEvent::Closed(_) => {
                        pending.lock().await.clear();
                        break;
                    }
                }
            }
        })
    }

    fn params(name: &str, incarnation: &str) -> HelloParams {
        HelloParams {
            max_subscriptions: fed_core::profile::DEFAULT_MAX_SUBSCRIPTIONS,
            max_body_bytes: 16 * 1024 * 1024,
            max_in_flight: 64,
            // The longest interval hello allows. The harness's scripted peer
            // only reads status queries and never sends a keepalive, so with a
            // short interval the origin driver's keepalive (sent every
            // interval) or its staleness reap (three intervals) cut into any
            // test slowed down by a loaded host: the peer reads a keepalive
            // where it expects a query, or sees EOF. At 60 s neither fires in
            // a test's lifetime; none of these tests is about keepalive.
            keepalive_interval_ms: fed_core::profile::MAX_KEEPALIVE_MS,
            incarnation: incarnation.to_string(),
            ledger_epoch: format!("ledger-{name}"),
            device_name: name.to_string(),
            features: vec![FEATURE_EFFECTS_V1.to_string()],
            connection_attempt_id: None,
        }
    }

    fn descriptor(dir: &std::path::Path) -> StorageDescriptor {
        StorageDescriptor {
            module_id: "subc-federation-recovery-test".to_string(),
            storage_namespace: "default".to_string(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fed-recovery-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn concurrent_reconciliations_require_one_serial_barrier_per_peer() {
        let lock = Arc::new(Mutex::new(()));
        let first = RecoveryPermit::acquire(Arc::clone(&lock)).await;
        let (entered_tx, mut entered_rx) = oneshot::channel();
        let second = tokio::spawn(async move {
            let _permit = RecoveryPermit::acquire(lock).await;
            let _ = entered_tx.send(());
        });

        // A second reconciliation cannot begin its scan while the first owns the barrier.
        assert!(timeout(Duration::from_millis(50), &mut entered_rx)
            .await
            .is_err());
        drop(first);
        timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("second reconciliation did not acquire the released barrier")
            .unwrap();
        second.await.unwrap();
    }

    #[test]
    fn status_answer_decodes_wire_variants() {
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                false,
                true,
                "peer-ledger-epoch".to_string(),
                b"ok".to_vec(),
            ),
            Some(StatusQueryAnswer::Recorded { body, .. }) if body == b"ok"
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::NotFound,
                None,
                false,
                false,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::NotFound {
                ledger_complete: false,
                ..
            })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Expired,
                None,
                false,
                true,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Expired { .. })
        ));
        assert!(matches!(
            StatusQueryAnswer::from_wire(
                EffectStatusKind::Busy,
                None,
                false,
                true,
                "peer-ledger-epoch".to_string(),
                vec![],
            ),
            Some(StatusQueryAnswer::Busy { .. })
        ));
        assert!(StatusQueryAnswer::from_wire(
            EffectStatusKind::Recorded,
            None,
            false,
            true,
            "peer-ledger-epoch".to_string(),
            vec![]
        )
        .is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn effect_status_query_pacer_issues_no_more_than_thirty_two_per_second() {
        let pacer = EffectStatusQueryPacer::new();
        let started = Instant::now();

        for _ in 0..=32 {
            pacer.wait().await;
        }

        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn recorded_sentinel_gates_the_unsettled_query_pipeline() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(1);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"sentinel"
        ));
        let unsettled = harness.insert_unsettled(2);
        let recovery = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, sentinel);
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err(),
            "unsettled queries must wait for the sentinel result"
        );
        harness
            .send_status_with_body_omitted(
                &sentinel,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::NotFound, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "not_sent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_settles_in_row_order_after_scrambled_replies() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let mut queried = Vec::new();
        for _ in &effects {
            queried.push(harness.next_status_query().await);
        }
        queried.sort_by_key(|effect| effect.seq);
        assert_eq!(queried, effects);

        harness
            .send_status(
                &effects[2],
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"third".to_vec(),
            )
            .await;
        harness.wait_until_answer_consumed(&effects[2]).await;
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .state,
            "intent",
            "the third row must not settle before the first two"
        );

        harness
            .send_status(&effects[1], EffectStatusKind::Expired, None, true, vec![])
            .await;
        harness.wait_until_answer_consumed(&effects[1]).await;
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[1])
                .unwrap()
                .unwrap()
                .state,
            "intent",
            "the second row must not settle before the first"
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .state,
            "intent"
        );

        harness
            .send_status(&effects[0], EffectStatusKind::NotFound, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);

        assert_eq!(
            harness
                .store
                .send_log_get(&effects[0])
                .unwrap()
                .unwrap()
                .state,
            "not_sent"
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[1])
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
        let recorded = harness.store.send_log_get(&effects[2]).unwrap().unwrap();
        assert_eq!(recorded.state, "recorded");
        assert_eq!(recorded.outcome_body.as_deref(), Some(&b"third"[..]));
        harness.cleanup();
    }

    fn recovery_probe() -> (
        Arc<TestRecoveryProbe>,
        tokio::sync::watch::Receiver<(usize, usize)>,
    ) {
        let (progress, receiver) = tokio::sync::watch::channel((0, 0));
        (
            Arc::new(TestRecoveryProbe {
                progress,
                watermarks: std::sync::atomic::AtomicUsize::new(0),
                settle_units: std::sync::atomic::AtomicUsize::new(0),
            }),
            receiver,
        )
    }

    #[tokio::test]
    async fn slow_first_recovery_answer_keeps_completed_answer_window_bounded() {
        let mut harness = Harness::new().await;
        let limit = EFFECT_STATUS_CONCURRENT_LIMIT;
        let effects = (1..=(2 * limit) as u64)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let (probe, mut progress) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(probe));
        for effect in effects.iter().take(limit) {
            assert_eq!(harness.next_status_query().await, *effect);
        }
        for effect in effects.iter().take(limit).skip(1) {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        timeout(Duration::from_secs(30), async {
            while progress.borrow().0 < limit - 1 {
                progress.changed().await.unwrap();
            }
        })
        .await
        .expect("recovery answers must be consumed");
        assert_eq!(
            progress.borrow().1,
            limit,
            "a blocked first answer must stop issuance at the answer-window bound"
        );
        for effect in &effects {
            assert_eq!(
                harness.store.send_log_get(effect).unwrap().unwrap().state,
                "intent",
                "out-of-order answers must not settle past the first row"
            );
        }
        harness
            .send_status(&effects[0], EffectStatusKind::NotFound, None, true, vec![])
            .await;
        for effect in effects.iter().skip(limit) {
            assert_eq!(harness.next_status_query().await, *effect);
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Complete
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recovery_publishes_one_final_watermark() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let (probe, _) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
        for effect in &effects {
            assert_eq!(harness.next_status_query().await, *effect);
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Complete
        );
        assert_eq!(
            probe.watermarks.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "recovery must publish one watermark for the settled batch"
        );
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effects[2].clone())
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn incomplete_recovery_batch_publishes_only_the_settled_prefix() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let (probe, _) = recovery_probe();
        let recovery = harness.spawn_recovery_with_probe(Some(Arc::clone(&probe)));
        for effect in &effects {
            assert_eq!(harness.next_status_query().await, *effect);
        }
        for effect in &effects[..2] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        harness
            .send_status_with_body_omitted(
                &effects[2],
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;
        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .unwrap()
                .unwrap(),
            ReconcileResult::Incomplete
        );
        assert_eq!(
            probe.watermarks.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effects[1].clone())
        );
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[2])
                .unwrap()
                .unwrap()
                .state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_stops_at_body_omission() {
        let mut harness = Harness::new().await;
        let effects = (1..=4)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();
        for _ in &effects {
            harness.next_status_query().await;
        }

        for effect in effects[2..].iter().rev() {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
            harness.wait_until_answer_consumed(effect).await;
        }
        harness
            .send_status_with_body_omitted(
                &effects[1],
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;
        harness.wait_until_answer_consumed(&effects[1]).await;
        harness
            .send_status(&effects[0], EffectStatusKind::NotFound, None, true, vec![])
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
        assert_eq!(
            harness
                .store
                .send_log_get(&effects[0])
                .unwrap()
                .unwrap()
                .state,
            "not_sent",
            "rows before the omitted body still settle"
        );
        for effect in &effects[1..] {
            assert_eq!(
                harness.store.send_log_get(effect).unwrap().unwrap().state,
                "intent",
                "the omitted body and every later row must remain unsettled"
            );
        }
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_has_multiple_queries_in_flight() {
        let mut harness = Harness::new().await;
        let effects = (1..=3)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let first = harness.next_status_query().await;
        let second = harness.next_status_query().await;
        assert_ne!(
            first, second,
            "a second query must issue before the first reply"
        );
        let third = harness.next_status_query().await;
        for effect in [&first, &second, &third] {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_bounds_queries_at_responder_limit() {
        let mut harness = Harness::new().await;
        let effects = (1..=20)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let recovery = harness.spawn_recovery();

        let mut first_wave = Vec::new();
        for _ in 0..EFFECT_STATUS_CONCURRENT_LIMIT {
            first_wave.push(harness.next_status_query().await);
        }
        first_wave.sort_by_key(|effect| effect.seq);
        assert_eq!(first_wave, effects[..EFFECT_STATUS_CONCURRENT_LIMIT]);
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err(),
            "no seventeenth query may issue while sixteen replies are outstanding"
        );

        for effect in &first_wave {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }
        let mut second_wave = Vec::new();
        for _ in EFFECT_STATUS_CONCURRENT_LIMIT..effects.len() {
            second_wave.push(harness.next_status_query().await);
        }
        for effect in &second_wave {
            harness
                .send_status(effect, EffectStatusKind::NotFound, None, true, vec![])
                .await;
        }

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn pipelined_reconciliation_settles_normal_batch_with_synthetic_rtt() {
        const ROWS: usize = 8;
        const SYNTHETIC_RTT: Duration = Duration::from_millis(100);

        let mut harness = Harness::new().await;
        let effects = (1..=ROWS as u64)
            .map(|seq| harness.insert_unsettled(seq))
            .collect::<Vec<_>>();
        let started = Instant::now();
        let recovery = harness.spawn_recovery();
        let peak_outstanding = harness
            .respond_after_synthetic_rtt(ROWS, SYNTHETIC_RTT)
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        eprintln!(
            "synthetic reconcile: rows={ROWS} rtt_ms={} elapsed_ms={} peak_outstanding={peak_outstanding}",
            SYNTHETIC_RTT.as_millis(),
            started.elapsed().as_millis(),
        );

        // Assert overlap, not elapsed time: a loaded CI runner can take longer
        // than the serial floor even when queries overlap. Serial reconciliation
        // never has more than one query outstanding, because it sends the next
        // query only after the previous reply.
        assert!(
            peak_outstanding >= 2,
            "round trips must overlap: at most {peak_outstanding} query was ever outstanding"
        );
        assert!(effects.iter().all(|effect| {
            harness.store.send_log_get(effect).unwrap().unwrap().state == "not_sent"
        }));
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_records_recorded_answers_and_advances_watermark() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                b"ok".to_vec(),
            )
            .await;
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        let row = harness.store.send_log_get(&effect).unwrap().unwrap();
        assert_eq!(row.state, "recorded");
        assert_eq!(row.outcome_kind.as_deref(), Some("response"));
        assert_eq!(row.outcome_body.as_deref(), Some(&b"ok"[..]));
        assert_eq!(
            harness
                .store
                .send_log_settled_watermark(&harness.peer_fp)
                .unwrap(),
            Some(effect)
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_maps_complete_misses_to_not_sent() {
        for (seq, state) in [(1, "intent"), (2, "sent")] {
            let mut harness = Harness::new().await;
            let effect = harness.insert_unsettled_state(seq, state);
            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                state
            );
            let task = harness.spawn_recovery();

            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::NotFound, None, true, Vec::new())
                .await;
            timeout(Duration::from_secs(30), task)
                .await
                .expect("recovery should finish")
                .unwrap();

            assert_eq!(
                harness.store.send_log_get(&effect).unwrap().unwrap().state,
                "not_sent",
                "{state} recovery must use the same complete-miss settlement"
            );
            harness.cleanup();
        }
    }

    #[tokio::test]
    async fn non_dispatch_recovery_requires_agreement_of_intent_hello_and_answer_epochs() {
        for persisted in ["peer-ledger-epoch", "previous-ledger-epoch"] {
            for answer_epoch in [
                "peer-ledger-epoch",
                "other-answer-epoch",
                "previous-ledger-epoch",
            ] {
                let mut harness = Harness::new().await;
                let effect = EffectRef {
                    incarnation: harness.store.incarnation().into(),
                    seq: 1,
                };
                harness
                    .store
                    .send_log_intent(
                        &harness.peer_fp,
                        PEER_INCARNATION,
                        persisted,
                        &effect,
                        "remote",
                        "mutate",
                    )
                    .unwrap();
                let task = harness.spawn_recovery();
                assert_eq!(harness.next_status_query().await, effect);
                // A non-dispatch proof has no special wire word: recovery sees
                // exactly the complete miss supported by effects-v1 origins.
                harness
                    .send_status_at_epoch(
                        &effect,
                        answer_epoch,
                        (EffectStatusKind::NotFound, None, false, true),
                        vec![],
                    )
                    .await;
                assert_eq!(
                    timeout(Duration::from_secs(30), task)
                        .await
                        .unwrap()
                        .unwrap(),
                    ReconcileResult::Complete
                );
                assert_eq!(
                    harness.store.send_log_get(&effect).unwrap().unwrap().state,
                    if persisted == "peer-ledger-epoch" && answer_epoch == "peer-ledger-epoch" {
                        "not_sent"
                    } else {
                        "ambiguous"
                    },
                    "intent={persisted}, hello=peer-ledger-epoch, answer={answer_epoch}"
                );
                harness.cleanup();
            }
        }
    }

    #[tokio::test]
    async fn reconciliation_maps_incomplete_misses_to_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status(&effect, EffectStatusKind::NotFound, None, false, Vec::new())
            .await;
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recorded_sentinel_accepts_an_omitted_body_as_existence_proof() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(4);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        let sentinel_reads_before = harness.store.send_log_sentinel_read_counts();
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status_with_body_omitted(
                &sentinel,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_sentinel_read_counts(),
            (sentinel_reads_before.0, sentinel_reads_before.1 + 1),
            "recovery must re-read the metadata sentinel inside the recovery permit"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn recorded_body_omission_is_incomplete_and_never_settles_empty_bytes() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(4);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_with_body_omitted(
                &effect,
                EffectStatusKind::Recorded,
                Some(CallFrameKind::Response),
                true,
                true,
                vec![],
            )
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
        // An omitted replay body cannot be corrupted into a recorded empty response.
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn confirmed_unsettled_answer_settles_ambiguous() {
        let mut harness = Harness::new_with_peer_features(vec![
            FEATURE_EFFECTS_V1.to_string(),
            "effects-v2".to_string(),
        ])
        .await;
        let unsettled = harness.insert_unsettled(5);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn confirmed_sentinel_and_unsettled_answer_do_not_poison_or_prove_not_sent() {
        let mut harness = Harness::new_with_peer_features(vec![
            FEATURE_EFFECTS_V1.to_string(),
            "effects-v2".to_string(),
        ])
        .await;
        let sentinel = harness.insert_unsettled(4);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        let unsettled = harness.insert_unsettled(5);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status(&sentinel, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(harness.next_status_query().await, unsettled);
        harness
            .send_status(&unsettled, EffectStatusKind::Confirmed, None, true, vec![])
            .await;
        assert_eq!(recovery.await.unwrap(), ReconcileResult::Complete);
        assert!(!harness
            .store
            .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
        assert_eq!(
            harness
                .store
                .send_log_get(&unsettled)
                .unwrap()
                .unwrap()
                .state,
            "ambiguous"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn same_epoch_complete_sentinel_miss_durably_poisons_the_epoch() {
        let mut harness = Harness::new().await;
        let sentinel = harness.insert_unsettled(5);
        assert!(settle_recorded(
            &harness.store,
            &harness.admission,
            &sentinel,
            CallFrameKind::Response,
            b"recorded"
        ));
        harness
            .store
            .age_send_log_settlement_for_test(&sentinel, crate::store::BODY_RETENTION_FLOOR_MS + 1)
            .unwrap();
        assert_eq!(
            harness
                .store
                .send_log_compact(&harness.peer_fp, "peer-ledger-epoch", 1)
                .unwrap()
                .rows,
            1
        );
        assert!(
            harness
                .store
                .send_log_get(&sentinel)
                .unwrap()
                .unwrap()
                .body_compacted,
            "the highest same-epoch sentinel may lose its body without losing identity"
        );
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, sentinel);
        harness
            .send_status(&sentinel, EffectStatusKind::NotFound, None, true, vec![])
            .await;

        assert_eq!(recovery.await.unwrap(), ReconcileResult::Incomplete);
        // Only recorded rows are sentinel-eligible, and a complete miss poisons durably.
        assert!(harness
            .store
            .is_peer_epoch_poisoned(&harness.peer_fp, "peer-ledger-epoch"));
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_reports_session_closed_without_settling() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(6);
        let recovery = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness.handle.bye("test_session_close").await.unwrap();

        assert_eq!(
            timeout(Duration::from_secs(30), recovery)
                .await
                .expect("recovery should observe close")
                .unwrap(),
            ReconcileResult::SessionClosed
        );
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn mismatched_epoch_busy_is_classified_after_one_response() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(45);
        let task = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_at_epoch(
                &effect,
                "different-ledger-epoch",
                (EffectStatusKind::Busy, None, false, false),
                vec![],
            )
            .await;

        // Epoch mismatch outranks Busy, so no retry is allowed after this one response.
        assert_eq!(task.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous"
        );
        assert!(
            timeout(Duration::from_millis(100), harness.next_status_query())
                .await
                .is_err()
        );
        harness.cleanup();
    }

    /// A ledger epoch names one lifetime of the peer's serving ledger; it
    /// changes when the peer's store is recreated. A complete miss ("no such
    /// call") proves non-execution only for the epoch the call was sent under.
    /// Answered under a different epoch, it comes from a fresh ledger that never
    /// saw the call, while the ledger that may have admitted and run it is gone.
    /// Settling `not_sent` there would license a retry of a mutation that may
    /// already have run, so the outcome must settle `ambiguous`.
    #[tokio::test]
    async fn complete_miss_under_a_foreign_ledger_epoch_settles_ambiguous() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(46);
        let task = harness.spawn_recovery();
        assert_eq!(harness.next_status_query().await, effect);
        harness
            .send_status_at_epoch(
                &effect,
                "different-ledger-epoch",
                (EffectStatusKind::NotFound, None, false, true),
                vec![],
            )
            .await;

        assert_eq!(task.await.unwrap(), ReconcileResult::Complete);
        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "ambiguous",
            "a complete miss from another ledger epoch must not prove non-execution"
        );
        harness.cleanup();
    }

    #[tokio::test]
    async fn reconciliation_leaves_busy_rows_unsettled_after_three_tries() {
        let mut harness = Harness::new().await;
        let effect = harness.insert_unsettled(1);
        let task = harness.spawn_recovery();

        for _ in 0..3 {
            assert_eq!(harness.next_status_query().await, effect);
            harness
                .send_status(&effect, EffectStatusKind::Busy, None, true, Vec::new())
                .await;
        }
        timeout(Duration::from_secs(30), task)
            .await
            .expect("recovery should finish")
            .unwrap();

        assert_eq!(
            harness.store.send_log_get(&effect).unwrap().unwrap().state,
            "intent"
        );
        harness.cleanup();
    }

    mod blocking_pool {
        include!("recovery_blocking_pool_tests.rs");
    }
}
