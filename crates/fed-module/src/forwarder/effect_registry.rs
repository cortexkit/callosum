//! The peer-wide registry of effect ids: which calls own an effect right now,
//! and the ring of recently settled pure effects (fed-wire §8.2).

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex as StdMutex},
};

use fed_core::frame::EffectRef;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::{AdmissionDecision, CallMeta, EffectAdmission};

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

pub(super) struct RegistryState {
    next_token: u64,
    next_owner: u64,
    in_flight: HashMap<EffectRef, PureInFlight>,
    pub(super) settled: VecDeque<EffectRef>,
    pub(super) settled_members: HashMap<EffectRef, Option<Value>>,
}

/// Peer-scoped authority for pure-effect reservations and settled effects.
///
/// This tracker lives on `PeerLink`, so session replacement, rekey, reconnect,
/// and dormancy preserve both live reservations and the settled ring. Process
/// restart or full peer-runtime withdrawal creates a new tracker.
pub struct EffectRegistry {
    pub(super) state: StdMutex<RegistryState>,
}

impl EffectRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(RegistryState {
                next_token: 0,
                next_owner: 0,
                in_flight: HashMap::new(),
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

    pub(crate) fn reserve_claim(
        &self,
        effect: &EffectRef,
        owner: SessionOwner,
        cancel: CancellationToken,
        claim: Option<Value>,
    ) -> Result<PureReservation, AdmissionDecision> {
        let claim = crate::claims::identity(&claim);
        let mut state = self.state.lock().map_err(|_| Self::unavailable())?;
        if let Some(refusal) = Self::refusal(&state, effect, &claim) {
            return Err(refusal);
        }
        let token = state.next_token;
        state.next_token = state
            .next_token
            .checked_add(1)
            .expect("pure dedup reservation token overflow");
        state.in_flight.insert(
            effect.clone(),
            PureInFlight {
                token,
                claim,
                owner,
                cancel,
            },
        );
        Ok(PureReservation {
            effect: effect.clone(),
            token,
        })
    }

    // A poisoned tracker cannot establish either a free ID or a duplicate.
    // Neither dispatching the call nor answering that it never ran is safe then.
    fn unavailable() -> AdmissionDecision {
        AdmissionDecision::Refuse {
            code: "fed_dispatch_ambiguous",
            message: "effect replay state is unavailable".into(),
        }
    }

    pub(crate) fn classify(&self, call: &CallMeta) -> AdmissionDecision {
        let incoming = crate::claims::identity(&call.on_behalf_of);
        self.state.lock().map_or_else(
            |_| Self::unavailable(),
            |state| {
                Self::refusal(&state, &call.effect, &incoming).unwrap_or(AdmissionDecision::Admit)
            },
        )
    }

    fn refusal(
        state: &RegistryState,
        effect: &EffectRef,
        incoming: &Option<Value>,
    ) -> Option<AdmissionDecision> {
        let claim = state
            .in_flight
            .get(effect)
            .map(|entry| &entry.claim)
            .or_else(|| state.settled_members.get(effect))?;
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

    #[cfg(test)]
    pub(crate) fn is_settled(&self, effect: &EffectRef) -> bool {
        self.state
            .lock()
            .unwrap()
            .settled_members
            .contains_key(effect)
    }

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
        true
    }

    pub(crate) fn release_ambiguous(&self, reservation: &PureReservation) -> bool {
        self.state
            .lock()
            .is_ok_and(|mut state| Self::remove_matching(&mut state, reservation))
    }

    pub(crate) fn in_flight_for(&self, owner: SessionOwner) -> usize {
        // A drain must not infer idleness from an unreadable tracker.
        self.state.lock().map_or(1, |state| {
            state
                .in_flight
                .values()
                .filter(|entry| entry.owner == owner)
                .count()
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
        state.in_flight.remove(&reservation.effect).is_some()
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

/// Admission backed by the peer-scoped pure-effect tracker.
pub struct RingAdmission {
    pub(super) effect_registry: Arc<EffectRegistry>,
}

impl RingAdmission {
    /// A ring with its own tracker. Sessions share their peer's tracker
    /// through [`RingAdmission::with_tracker`]; only tests want a fresh one.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_tracker(EffectRegistry::new())
    }

    pub(crate) fn with_tracker(effect_registry: Arc<EffectRegistry>) -> Self {
        Self { effect_registry }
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

    fn admit(&self, _peer_fp: &str, call: &CallMeta) -> AdmissionDecision {
        self.effect_registry.classify(call)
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
