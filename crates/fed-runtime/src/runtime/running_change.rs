//! A change that the peer still runs when the connection is back.
//!
//! The connection to the peer broke while it ran a change, and the local caller
//! still waits for the answer. The recovery of the next session asks for the
//! outcome. If the peer says that the change still runs, the row in the send
//! log stays open, the session opens, and this module goes on asking on it. The
//! caller waits as if the connection had never broken, and it keeps the peer's
//! lane for changes meanwhile.

use super::*;

/// The pause before the next question about a change that still runs. The peer
/// holds each answer for up to 3 seconds by itself. A peer that answers at once
/// must not be asked in a tight loop.
const ASK_AGAIN_PAUSE: Duration = Duration::from_millis(250);

/// The peer's one place for changes. The next change starts when the last
/// holder is gone.
pub(super) type LaneHold = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// The local caller of a change, while it waits for the answer.
pub(super) struct WaitingCaller {
    /// The caller doesn't want the answer any more.
    pub(super) cancelled: CancellationToken,
    /// The caller's hold on the lane. It is gone when the caller has its answer.
    pub(super) lane: std::sync::Weak<tokio::sync::OwnedMutexGuard<()>>,
}

/// A row that a recovery left open for a waiting caller.
pub(super) struct KeptOpen {
    effect: EffectRef,
    /// Keeps the next change out until this row is settled, also if the caller
    /// goes away earlier.
    _lane: LaneHold,
}

impl RecoveryOwner {
    /// The lane of a change whose local caller still waits for the answer.
    async fn waiting_callers_lane(&self, effect: &EffectRef) -> Option<LaneHold> {
        let outbound = self.outbound.lock().await;
        let waiter = outbound
            .get(effect)
            .filter(|waiter| waiter.mutating && waiter.peer_fp == self.peer_fp)?;
        let caller = waiter.caller.as_ref()?;
        if caller.cancelled.is_cancelled() {
            return None;
        }
        caller.lane.upgrade()
    }

    /// Leave the row of a change that still runs open if a local caller waits
    /// for it. Without one, nobody would ask about the row again, so it must be
    /// settled now.
    pub(super) async fn keep_open(&self, effect: &EffectRef) -> bool {
        let Some(lane) = self.waiting_callers_lane(effect).await else {
            return false;
        };
        crate::lock_poison::lock(&self.kept_open).push(KeptOpen {
            effect: effect.clone(),
            _lane: lane,
        });
        true
    }

    /// The effects whose rows the recovery with this owner left open.
    pub(super) fn kept_open_effects(&self) -> HashSet<EffectRef> {
        crate::lock_poison::lock(&self.kept_open)
            .iter()
            .map(|kept| kept.effect.clone())
            .collect()
    }
}

/// The follow-up of one change on the session that is open now.
struct CallerFollowUp<'a> {
    owner: &'a RecoveryOwner,
    effect: &'a EffectRef,
}

impl cortexkit_fed_client::LiveFollowUp for CallerFollowUp<'_> {
    async fn keep_open(&self) -> bool {
        self.owner.waiting_callers_lane(self.effect).await.is_some()
    }

    async fn may_ask_again(&mut self) -> bool {
        sleep(ASK_AGAIN_PAUSE).await;
        true
    }
}

impl PeerLink {
    /// Go on asking, on the session that just opened, about the changes that
    /// its recovery left open. Each question ends with an outcome, or with the
    /// change settled as ambiguous once its caller has stopped waiting, or with
    /// the session. In the last case nothing is settled, and the recovery of the
    /// next session asks again.
    ///
    /// The task holds the recovery lock all the time, so that no other recovery
    /// settles the same rows. It lets go as soon as `session_ended` says so.
    pub(super) fn follow_up_kept_open(
        &self,
        owner: RecoveryOwner,
        handle: SessionHandle,
        peer_ledger_epoch: String,
        generation: u64,
        session_ended: CancellationToken,
    ) {
        let kept = std::mem::take(&mut *crate::lock_poison::lock(&owner.kept_open));
        if kept.is_empty() {
            return;
        }
        let store = Arc::clone(&self.shared.store);
        let pending = Arc::clone(&self.pending_status);
        let lock = Arc::clone(&self.recovery_lock);
        let poison = Arc::clone(&self.recovery_poison);
        tokio::spawn(async move {
            let ended = session_ended.clone();
            let follow_up = async {
                let permit = RecoveryPermit::acquire_with_poison(lock, poison).await;
                let changes = kept.iter().map(|change| {
                    follow_up_change(
                        &owner,
                        &store,
                        &handle,
                        &pending,
                        &peer_ledger_epoch,
                        &permit,
                        &change.effect,
                    )
                });
                futures_util::future::join_all(changes)
                    .await
                    .into_iter()
                    .all(|settled| settled)
            };
            let settled = tokio::select! {
                biased;
                () = ended.cancelled() => true,
                settled = follow_up => settled,
            };
            // The row must not stay open on a session where nobody asks about
            // it any more. If the driver has ended by itself, the connection
            // manager is about to open the next session anyway.
            if !settled && !handle.is_closed() {
                tracing::warn!(target: "runtime", peer_id = %owner.peer_fp,
                    "a peer didn't say what became of a change that it was running; ending the session for reconnect recovery");
                owner.admission.fence_generation(
                    generation,
                    "the outcome of a running change requires recovery",
                );
            }
        });
    }
}

/// `false` if this session couldn't settle the change.
async fn follow_up_change(
    owner: &RecoveryOwner,
    store: &Arc<FedStore>,
    handle: &SessionHandle,
    pending: &PendingStatusQueries,
    peer_ledger_epoch: &str,
    permit: &RecoveryPermit,
    effect: &EffectRef,
) -> bool {
    let settlement = match cortexkit_fed_client::follow_live_effect(
        store,
        &owner.peer_fp,
        peer_ledger_epoch,
        handle,
        pending,
        &owner.admission,
        effect,
        permit,
        cortexkit_fed_client::Asked::<()>::JustNow,
        &mut CallerFollowUp { owner, effect },
    )
    .await
    {
        LiveReconcile::Settled(settlement) => settlement,
        LiveReconcile::LeftOut { kind } => RecoverySettlement::LeftOut { kind },
        LiveReconcile::Fallback(_) => return false,
    };
    owner.deliver(effect, settlement).await;
    cortexkit_fed_client::advance_watermark(
        store,
        &owner.peer_fp,
        peer_ledger_epoch,
        handle,
        permit,
    )
    .await;
    true
}
