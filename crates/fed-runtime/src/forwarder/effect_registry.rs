//! The peer-wide registry of effect ids: which calls own an effect right now,
//! and the ring of recently settled pure effects (fed-wire §8.2).
//!
//! Every session of one peer shares one registry, so a copy of an effect
//! received on a replacement session sees the copy the earlier session is
//! still admitting or running. Ledgered calls hold their effect here from
//! just before their durable admission until their ledger row records what
//! happened; pure calls hold it until their terminal.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex as StdMutex},
};

use fed_core::frame::EffectRef;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::{AdmissionDecision, CallMeta, EffectAdmission};
use crate::store::{FedStore, LedgerAdmitDecision};

/// Settled-effect memory per peer (fed-wire §8.2): bounded ring, not a ledger.
pub(super) const SETTLED_RING: usize = 4096;

/// A capability identifying one pure-effect reservation.
///
/// The token prevents cleanup from an older session from releasing a newer
/// reservation for the same effect.
#[derive(Debug, Clone)]
pub(crate) struct PureReservation {
    effect: EffectRef,
    token: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionOwner(u64);

/// Owns one pure reservation until its terminal settles or releases it.
///
/// Dropping it unsettled releases the reservation as ambiguous, the same
/// thing an explicit `release` does. That covers a panic between admission
/// and the terminal: without it the effect would stay reserved in the
/// peer-wide tracker, counted in flight and refused as a duplicate, for the
/// life of the peer's runtime.
pub(super) struct PureReservationGuard {
    tracker: Arc<EffectRegistry>,
    reservation: Option<PureReservation>,
}

impl PureReservationGuard {
    pub(super) fn new(tracker: Arc<EffectRegistry>, reservation: PureReservation) -> Self {
        Self {
            tracker,
            reservation: Some(reservation),
        }
    }

    /// Move the effect from in flight to the settled ring.
    pub(super) fn settle(mut self) {
        if let Some(reservation) = self.reservation.take() {
            self.tracker.settle_and_release(&reservation);
        }
    }

    /// Give the effect up without settling it, so the origin may retry it.
    pub(super) fn release(mut self) {
        if let Some(reservation) = self.reservation.take() {
            self.tracker.release_ambiguous(&reservation);
        }
    }
}

impl Drop for PureReservationGuard {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            self.tracker.release_ambiguous(&reservation);
        }
    }
}

struct PureInFlight {
    token: u64,
    claim: Option<Value>,
    owner: SessionOwner,
    cancel: CancellationToken,
}

/// One ledgered call's claim on its effect, from just before its durable
/// admission until its row is recorded, released or left outcome-unknown.
struct LedgeredEntry {
    token: u64,
    owner: SessionOwner,
    cancel: CancellationToken,
    claim: Option<Value>,
    /// Set once the admitted row was handed to its dispatch task.
    dispatching: bool,
}

/// How often the owners of one effect changed while some classification of
/// that effect was reading the ledger.
struct EffectWatchCount {
    watchers: usize,
    changes: u64,
}

pub(super) struct RegistryState {
    next_token: u64,
    next_owner: u64,
    in_flight: HashMap<EffectRef, PureInFlight>,
    ledgered: HashMap<EffectRef, Vec<LedgeredEntry>>,
    watched: HashMap<EffectRef, EffectWatchCount>,
    pub(super) settled: VecDeque<EffectRef>,
    pub(super) settled_members: HashMap<EffectRef, Option<Value>>,
}

impl RegistryState {
    /// Count a change of who owns `effect` for anyone watching it.
    fn touch(&mut self, effect: &EffectRef) {
        if let Some(watch) = self.watched.get_mut(effect) {
            watch.changes = watch.changes.wrapping_add(1);
        }
    }

    fn next_token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token = self
            .next_token
            .checked_add(1)
            .expect("effect registry token overflow");
        token
    }
}

/// Why a watched pure reservation was not made.
pub(super) enum ReserveError {
    Refused(AdmissionDecision),
    /// Another copy of the effect took it or gave it up after the caller
    /// started classifying, so the ledger read the caller relies on may be
    /// stale. The caller classifies again.
    OwnershipChanged,
}

/// What [`EffectRegistry::other_copy`] found.
pub(super) enum OtherCopy {
    /// Another copy owns the effect; answer the call with this instead.
    Found(AdmissionDecision),
    /// Some copy took or released the effect since the watch began.
    Changed,
    /// No other copy, and nothing changed since the watch began.
    None,
}

/// What [`EffectRegistry::promote_ledgered`] found.
pub(super) enum Promotion<T> {
    Promoted(T),
    /// Another call already dispatches this effect, or a pure call owns it.
    Occupied,
    /// The admission gave up first (or its entry is gone); nothing promoted.
    NotPromoted,
}

/// Peer-scoped authority for which calls own an effect id, and for the ring
/// of settled pure effects.
///
/// This registry lives on `PeerLink`, so session replacement, rekey,
/// reconnect, and dormancy preserve live reservations, ledgered admissions
/// and the settled ring. Process restart or full peer-runtime withdrawal
/// creates a new registry.
pub struct EffectRegistry {
    pub(super) state: StdMutex<RegistryState>,
}

/// A ledgered call's entry in the registry. The entry ends when
/// [`LedgeredHold::end`] runs or the last clone drops: the admission thread
/// keeps a clone until its transaction has committed or rolled back, and a
/// detached never-dispatched write keeps one until it is durable, so a copy
/// on another session never finds the effect free while this call's row may
/// still appear.
pub(super) struct LedgeredHold {
    registry: Arc<EffectRegistry>,
    effect: EffectRef,
    token: u64,
}

impl LedgeredHold {
    /// Stop tracking the call. False when it was no longer tracked.
    pub(super) fn end(&self) -> bool {
        self.registry.end_ledgered(&self.effect, self.token)
    }
}

impl Drop for LedgeredHold {
    fn drop(&mut self) {
        self.end();
    }
}

/// Marks one classification of an effect in progress. Created before the
/// ledger read, it lets the reservation that follows tell whether any copy
/// of the effect was admitted or left the registry in between.
pub(super) struct EffectWatch {
    registry: Arc<EffectRegistry>,
    effect: EffectRef,
    seen: u64,
}

impl Drop for EffectWatch {
    fn drop(&mut self) {
        let mut state = self
            .registry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(watch) = state.watched.get_mut(&self.effect) {
            watch.watchers -= 1;
            if watch.watchers == 0 {
                state.watched.remove(&self.effect);
            }
        }
    }
}

impl EffectRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(RegistryState {
                next_token: 0,
                next_owner: 0,
                in_flight: HashMap::new(),
                ledgered: HashMap::new(),
                watched: HashMap::new(),
                settled: VecDeque::with_capacity(SETTLED_RING),
                settled_members: HashMap::with_capacity(SETTLED_RING),
            }),
        })
    }

    pub(crate) fn new_owner(&self) -> SessionOwner {
        let Ok(mut state) = self.state.lock() else {
            // This sentinel is never allocated and cannot own a reservation.
            return SessionOwner(u64::MAX);
        };
        let owner = SessionOwner(state.next_owner);
        state.next_owner = state
            .next_owner
            .checked_add(1)
            .expect("pure dedup owner id overflow");
        owner
    }

    #[cfg(test)]
    pub(crate) fn reserve(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
        cancel: CancellationToken,
    ) -> Option<PureReservation> {
        self.reserve_claim(effect, owner, cancel, None).ok()
    }

    #[cfg(test)]
    pub(crate) fn reserve_claim(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
        cancel: CancellationToken,
        claim: Option<Value>,
    ) -> Result<PureReservation, AdmissionDecision> {
        self.reserve_watched(effect, owner, cancel, claim, None)
            .map_err(|error| match error {
                ReserveError::Refused(refusal) => refusal,
                ReserveError::OwnershipChanged => Self::unavailable(),
            })
    }

    /// Reserve `effect` for a pure call, unless some call owns it, it sits
    /// in the settled ring, or, with `watch`, its owners changed since the
    /// watch began.
    pub(super) fn reserve_watched(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
        cancel: CancellationToken,
        claim: Option<Value>,
        watch: Option<&EffectWatch>,
    ) -> Result<PureReservation, ReserveError> {
        let claim = crate::claims::identity(&claim);
        let mut state = self
            .state
            .lock()
            .map_err(|_| ReserveError::Refused(Self::unavailable()))?;
        if let Some(refusal) = Self::refusal(&state, effect, &claim, false) {
            return Err(ReserveError::Refused(refusal));
        }
        if watch.is_some_and(|watch| {
            state
                .watched
                .get(effect)
                .is_none_or(|count| count.changes != watch.seen)
        }) {
            return Err(ReserveError::OwnershipChanged);
        }
        let token = state.next_token();
        state.in_flight.insert(
            effect.clone(),
            PureInFlight {
                token,
                claim,
                owner,
                cancel,
            },
        );
        state.touch(effect);
        Ok(PureReservation {
            effect: effect.clone(),
            token,
        })
    }

    /// Look for another copy of `call`'s effect before the call is refused
    /// with an answer that says it never ran. A ledgered call that finds a
    /// ledgered copy still admitting or running is told the outcome is
    /// unknown, since that copy may run; the peer then learns the outcome
    /// through reconciliation (fed-wire §8.8).
    pub(super) fn other_copy(
        &self,
        call: &CallMeta,
        ledgered: bool,
        watch: &EffectWatch,
    ) -> OtherCopy {
        let incoming = crate::claims::identity(&call.on_behalf_of);
        let Ok(state) = self.state.lock() else {
            return OtherCopy::Found(Self::unavailable());
        };
        if let Some(refusal) = Self::refusal(&state, &call.effect, &incoming, ledgered) {
            return OtherCopy::Found(refusal);
        }
        if ledgered && state.ledgered.contains_key(&call.effect) {
            return OtherCopy::Found(AdmissionDecision::Refuse {
                code: "fed_dispatch_ambiguous",
                message: "another copy of this effect is in progress".into(),
            });
        }
        if state
            .watched
            .get(&call.effect)
            .is_none_or(|count| count.changes != watch.seen)
        {
            return OtherCopy::Changed;
        }
        OtherCopy::None
    }

    /// Start watching `effect`; see [`EffectWatch`].
    pub(super) fn watch(self: &Arc<Self>, effect: &EffectRef) -> EffectWatch {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = state
            .watched
            .entry(effect.clone())
            .or_insert(EffectWatchCount {
                watchers: 0,
                changes: 0,
            });
        count.watchers += 1;
        EffectWatch {
            registry: Arc::clone(self),
            effect: effect.clone(),
            seen: count.changes,
        }
    }

    /// Register a ledgered call for `effect` before its durable admission.
    /// Refused when a pure call owns the effect, or when any owner has a
    /// different claim; another ledgered copy is left to the ledger, which
    /// serializes the two admissions.
    pub(super) fn begin_ledgered(
        self: &Arc<Self>,
        effect: &EffectRef,
        owner: SessionOwner,
        cancel: CancellationToken,
        claim: Option<Value>,
    ) -> Result<LedgeredHold, AdmissionDecision> {
        let claim = crate::claims::identity(&claim);
        let mut state = self.state.lock().map_err(|_| Self::unavailable())?;
        if let Some(refusal) = Self::refusal(&state, effect, &claim, true) {
            return Err(refusal);
        }
        let token = state.next_token();
        state
            .ledgered
            .entry(effect.clone())
            .or_default()
            .push(LedgeredEntry {
                token,
                owner,
                cancel,
                claim,
                dispatching: false,
            });
        state.touch(effect);
        Ok(LedgeredHold {
            registry: Arc::clone(self),
            effect: effect.clone(),
            token,
        })
    }

    /// Hand an admitted ledgered call to its dispatch task. `transfer` runs
    /// under the registry lock and returns what the dispatch task takes, or
    /// `None` when the admission was released first.
    pub(super) fn promote_ledgered<T>(
        &self,
        hold: &LedgeredHold,
        transfer: impl FnOnce() -> Option<T>,
    ) -> Promotion<T> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = &mut *state;
        let pure_owned = state.in_flight.contains_key(&hold.effect)
            || state.settled_members.contains_key(&hold.effect);
        let Some(entries) = state.ledgered.get_mut(&hold.effect) else {
            return Promotion::NotPromoted;
        };
        if !entries.iter().any(|entry| entry.token == hold.token) {
            return Promotion::NotPromoted;
        }
        if pure_owned || entries.iter().any(|entry| entry.dispatching) {
            return Promotion::Occupied;
        }
        let Some(taken) = transfer() else {
            return Promotion::NotPromoted;
        };
        if let Some(entry) = entries.iter_mut().find(|entry| entry.token == hold.token) {
            entry.dispatching = true;
        }
        Promotion::Promoted(taken)
    }

    fn end_ledgered(&self, effect: &EffectRef, token: u64) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entries) = state.ledgered.get_mut(effect) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|entry| entry.token != token);
        let removed = entries.len() != before;
        if entries.is_empty() {
            state.ledgered.remove(effect);
        }
        if removed {
            state.touch(effect);
        }
        removed
    }

    /// The cancellation tokens of every call `owner` holds for `effect`.
    pub(crate) fn cancellations(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
    ) -> Vec<CancellationToken> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        state
            .ledgered
            .get(effect)
            .into_iter()
            .flatten()
            .filter(|entry| entry.owner == owner)
            .map(|entry| entry.cancel.clone())
            .chain(
                state
                    .in_flight
                    .get(effect)
                    .filter(|entry| entry.owner == owner)
                    .map(|entry| entry.cancel.clone()),
            )
            .collect()
    }

    // A poisoned tracker cannot establish either a free ID or a duplicate.
    // Neither dispatching the call nor answering that it never ran is safe then.
    fn unavailable() -> AdmissionDecision {
        AdmissionDecision::Refuse {
            code: "fed_dispatch_ambiguous",
            message: "effect replay state is unavailable".into(),
        }
    }

    /// Classify a call against every current owner of its effect.
    /// `ledgered` says whether the call itself would be ledgered: another
    /// ledgered copy is then no refusal, because the ledger transaction
    /// serializes the two and answers the later one from the earlier one's
    /// row (fed-wire §8.8 steps 1-3).
    pub(crate) fn classify(&self, call: &CallMeta, ledgered: bool) -> AdmissionDecision {
        let incoming = crate::claims::identity(&call.on_behalf_of);
        self.state.lock().map_or_else(
            |_| Self::unavailable(),
            |state| {
                Self::refusal(&state, &call.effect, &incoming, ledgered)
                    .unwrap_or(AdmissionDecision::Admit)
            },
        )
    }

    fn refusal(
        state: &RegistryState,
        effect: &EffectRef,
        incoming: &Option<Value>,
        ledgered: bool,
    ) -> Option<AdmissionDecision> {
        let ledgered_entries = state.ledgered.get(effect).map_or(&[][..], Vec::as_slice);
        if ledgered_entries
            .iter()
            .any(|entry| entry.claim != *incoming)
        {
            return Some(AdmissionDecision::Refuse {
                code: "fed_claim_mismatch",
                message: "effect claim differs from the original call".into(),
            });
        }
        let Some(claim) = state
            .in_flight
            .get(effect)
            .map(|entry| &entry.claim)
            .or_else(|| state.settled_members.get(effect))
        else {
            return (!ledgered && !ledgered_entries.is_empty()).then(|| {
                AdmissionDecision::Refuse {
                    code: "fed_duplicate_effect",
                    message: "effect id already used".into(),
                }
            });
        };
        Some(if claim != incoming {
            AdmissionDecision::Refuse {
                code: "fed_claim_mismatch",
                message: "effect claim differs from the original call".into(),
            }
        } else {
            AdmissionDecision::Refuse {
                code: "fed_duplicate_effect",
                message: "effect id already used".into(),
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, effect: &EffectRef) -> bool {
        let state = self.state.lock().unwrap();
        state.in_flight.contains_key(effect) || state.settled_members.contains_key(effect)
    }

    /// Drop every ledgered entry for `effect`, as if its calls had ended, so
    /// a test can reach the paths that find a call no longer tracked.
    #[cfg(test)]
    pub(crate) fn forget_ledgered(&self, effect: &EffectRef) {
        self.state.lock().unwrap().ledgered.remove(effect);
    }

    /// For each ledgered call registered for `effect`, whether it has been
    /// handed to its dispatch task.
    #[cfg(test)]
    pub(crate) fn ledgered_dispatching(&self, effect: &EffectRef) -> Vec<bool> {
        self.state
            .lock()
            .unwrap()
            .ledgered
            .get(effect)
            .into_iter()
            .flatten()
            .map(|entry| entry.dispatching)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn is_settled(&self, effect: &EffectRef) -> bool {
        self.state
            .lock()
            .unwrap()
            .settled_members
            .contains_key(effect)
    }

    #[cfg(test)]
    pub(crate) fn cancellation(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
    ) -> Option<CancellationToken> {
        self.state
            .lock()
            .ok()?
            .in_flight
            .get(effect)
            .filter(|entry| entry.owner == owner)
            .map(|entry| entry.cancel.clone())
    }

    pub(crate) fn settle_and_release(&self, reservation: &PureReservation) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let claim = state
            .in_flight
            .get(&reservation.effect)
            .and_then(|entry| entry.claim.clone());
        if !Self::remove_matching(&mut state, reservation) {
            return false;
        }
        Self::remember_settled(&mut state, &reservation.effect, claim);
        state.touch(&reservation.effect);
        true
    }

    pub(crate) fn release_ambiguous(&self, reservation: &PureReservation) -> bool {
        self.state
            .lock()
            .is_ok_and(|mut state| Self::remove_matching(&mut state, reservation))
    }

    /// Calls `owner` is running: pure reservations and ledgered calls
    /// handed to their dispatch task.
    pub(crate) fn in_flight_for(&self, owner: SessionOwner) -> usize {
        // A drain must not infer idleness from an unreadable registry.
        self.state.lock().map_or(1, |state| {
            let pure = state
                .in_flight
                .values()
                .filter(|entry| entry.owner == owner)
                .count();
            let ledgered = state
                .ledgered
                .values()
                .flatten()
                .filter(|entry| entry.owner == owner && entry.dispatching)
                .count();
            pure + ledgered
        })
    }

    fn remove_matching(state: &mut RegistryState, reservation: &PureReservation) -> bool {
        if !state
            .in_flight
            .get(&reservation.effect)
            .is_some_and(|entry| entry.token == reservation.token)
        {
            return false;
        }
        let removed = state.in_flight.remove(&reservation.effect).is_some();
        state.touch(&reservation.effect);
        removed
    }

    pub(crate) fn settle_without_reservation(
        &self,
        effect: &EffectRef,
        claim: Option<Value>,
    ) -> Result<(), String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "effect replay state is unavailable".to_string())?;
        Self::remember_settled(&mut state, effect, claim);
        state.touch(effect);
        Ok(())
    }

    fn remember_settled(state: &mut RegistryState, effect: &EffectRef, claim: Option<Value>) {
        let claim = crate::claims::identity(&claim);
        if state.settled_members.contains_key(effect) {
            return;
        }
        if state.settled.len() == SETTLED_RING {
            let evicted = state
                .settled
                .pop_front()
                .expect("full settled-effect ring must have an oldest entry");
            let removed = state.settled_members.remove(&evicted);
            debug_assert!(
                removed.is_some(),
                "settled-effect membership must track FIFO eviction"
            );
        }
        state.settled.push_back(effect.clone());
        state.settled_members.insert(effect.clone(), claim);
        debug_assert_eq!(state.settled_members.len(), state.settled.len());
    }
}

/// Admission for sessions without effects-v1, which carry pure calls only,
/// deduplicated by the peer-wide registry. Such a session can still carry an
/// effect id the serving ledger already knows, from a peer that reconnects
/// without effects-v1 or resends an id, so the ledger is read too: a known id
/// is refused and never run, and the ledger keeps the only answer for it.
pub struct RingAdmission {
    pub(super) effect_registry: Arc<EffectRegistry>,
    /// Absent only in tests that build a session without a store.
    ledger: Option<Arc<FedStore>>,
}

impl RingAdmission {
    /// A ring with its own registry and no ledger. Sessions share their
    /// peer's registry through [`RingAdmission::with_ledger`]; only tests
    /// want a fresh one.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_tracker(EffectRegistry::new())
    }

    /// A ring sharing `effect_registry` but reading no ledger, for tests.
    #[cfg(test)]
    pub(crate) fn with_tracker(effect_registry: Arc<EffectRegistry>) -> Self {
        Self {
            effect_registry,
            ledger: None,
        }
    }

    pub(crate) fn with_ledger(store: Arc<FedStore>, effect_registry: Arc<EffectRegistry>) -> Self {
        Self {
            effect_registry,
            ledger: Some(store),
        }
    }

    /// The refusal for an effect id the serving ledger knows, if it does.
    fn ledger_refusal(&self, peer_fp: &str, call: &CallMeta) -> Option<AdmissionDecision> {
        let store = self.ledger.as_ref()?;
        match store.ledger_classify_claim(peer_fp, &call.effect, call.on_behalf_of.as_ref(), false)
        {
            Ok(LedgerAdmitDecision::Admit) => None,
            Ok(LedgerAdmitDecision::ClaimMismatch) => Some(AdmissionDecision::Refuse {
                code: "fed_claim_mismatch",
                message: "effect claim differs from the original call".into(),
            }),
            Ok(_) => Some(AdmissionDecision::Refuse {
                code: "fed_duplicate_effect",
                message: "effect id already used".into(),
            }),
            Err(error) => {
                tracing::error!(target: "forwarder", %error, "legacy effect classification failed");
                Some(Self::unreadable_ledger())
            }
        }
    }

    // Without the ledger's answer the id may belong to a call that ran.
    fn unreadable_ledger() -> AdmissionDecision {
        AdmissionDecision::Refuse {
            code: "fed_dispatch_ambiguous",
            message: crate::forwarder::INTERNAL_WIRE_MESSAGE.into(),
        }
    }

    /// Whether `effect` is in the settled ring. No I/O.
    #[cfg(test)]
    pub(crate) fn pure_is_settled(&self, effect: &EffectRef) -> bool {
        self.effect_registry.is_settled(effect)
    }

    /// Record `effect` in the settled ring. No I/O.
    #[cfg(test)]
    pub(crate) fn settle_pure(&self, effect: &EffectRef) {
        self.effect_registry
            .settle_without_reservation(effect, None)
            .unwrap();
    }
}

impl EffectAdmission for RingAdmission {
    fn effect_registry(&self) -> Arc<EffectRegistry> {
        Arc::clone(&self.effect_registry)
    }

    fn lookup(&self, peer_fp: &str, call: &CallMeta, _ledgered: bool) -> AdmissionDecision {
        self.ledger_refusal(peer_fp, call)
            .unwrap_or(AdmissionDecision::Admit)
    }

    fn admit(&self, peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
        match self.effect_registry.classify(call, false) {
            AdmissionDecision::Admit => self
                .ledger_refusal(peer_fp, call)
                .unwrap_or(AdmissionDecision::Admit),
            refusal => refusal,
        }
    }

    fn settle(
        &self,
        _peer_fp: &str,
        call: &CallMeta,
        _outcome_kind: &str,
        _body: &[u8],
        _binary: bool,
    ) -> Result<(), String> {
        self.effect_registry
            .settle_without_reservation(&call.effect, call.on_behalf_of.clone())
    }
}
