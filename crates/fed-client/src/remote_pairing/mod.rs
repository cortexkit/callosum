//! Standalone remote pairing and recovery for a phone or desktop device (D).

mod batch;
mod batch_channel;
mod ceremony;
mod connect;
mod store;
mod wire;

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use fed_core::{
    identity::{CloudSigner, IdentityProvider, ProviderError, PublicKey},
    remote_pair::{Class, Code, Decision, Hash, RetryAfter, RECEIPT_LIFETIME_S, WINDOW_LIFETIME_S},
};
use rand::{rngs::OsRng, TryRngCore};
use tokio::{
    sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    control::{RelayControlHandle, RelayGrantTicket},
    proof::AppProof,
    work::Work,
    ClientCoordinator, CoordinatorError, LeafSessionError, StoreError, TargetRelayPairing,
};

pub(crate) use batch::registry_target;
pub use batch::{
    BatchAlert, BatchConsentTarget, BatchDecision, BatchEnd, BatchHandle, BatchHooks,
    BatchProgress, BatchTarget, BatchTargetState,
};
pub use batch_channel::{BatchChannel, BatchChannelError, BatchWatch};
pub use store::{PairingClaim, PairingReceipt, PairingRecord, PairingStart, RemotePairingStore};

impl PairingStart {
    fn fresh(target: PublicKey, class: Class) -> Result<Self, PairingStartError> {
        let mut id = [0; 32];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| PairingStartError::Entropy)?;
        Ok(Self { id, target, class })
    }
}

/// The selected target and its current signed registry coordinates. Its key is
/// authenticated by Noise; the display name and addresses are not credentials.
#[derive(Clone, Debug)]
pub struct PairingTarget {
    /// Expected static key of the target computer.
    pub key: PublicKey,
    /// Name shown in the target picker.
    pub name: String,
    /// Direct TCP addresses from the target's signed registry row, in preference order.
    pub direct: Vec<String>,
    /// Whether the target advertises a relay candidate for a device-opened pipe.
    pub relay: bool,
}

/// What the device shows when asking its operator to compare both screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingDetails {
    /// The selected target's display name.
    pub target_name: String,
    /// The authenticated target key's short fingerprint.
    pub target_fingerprint: String,
    /// The confirmer's display name, bound to the transcript by the target.
    pub confirmer_name: String,
    /// The class appearing on both screens.
    pub class: Class,
    /// The code computed locally. Use [`Code::render`] for display.
    pub code: Code,
}

/// The device's user interaction. The proof of a genuine phone app comes from
/// [`ClientCoordinator::with_proof`].
#[async_trait]
pub trait PairingHooks: Send + Sync {
    /// Ask the user to compare this code with the one on the genuine confirmer.
    /// Return `Decline` for an error, dismissed prompt or missing consent. The
    /// client may drop the future when the target closes or the attempt ends.
    async fn confirm(&self, details: PairingDetails) -> Decision;
}

/// Why a start could not be installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingStartError {
    /// This engine already owns an attempt, including one awaiting a result.
    Busy,
    /// A device cannot pair with its own key.
    OwnKey,
    /// The operating system did not provide randomness.
    Entropy,
    /// The engine is stopped or the task could not run.
    Stopped,
    /// The durable start could not be saved or local state is unavailable.
    Store,
    /// The batch has no eligible authenticated channel to the confirmer.
    NotAdmitted,
}

impl std::fmt::Display for PairingStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "remote pairing start: {self:?}")
    }
}

impl PairingStartError {
    /// Explains a refusal before the pairing attempt could be installed.
    pub fn cause(
        &self,
        _target: Option<&crate::PairedComputer>,
    ) -> Option<fed_core::causes::Cause> {
        use fed_core::causes;
        Some(match self {
            Self::Busy => causes::pairing_busy(None),
            Self::NotAdmitted => causes::no_way_to_computer(),
            Self::OwnKey | Self::Entropy | Self::Stopped | Self::Store => causes::pairing_failed(),
        })
    }
}

impl std::error::Error for PairingStartError {}

/// A terminal local or peer refusal; no peer pin was published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingFailure {
    /// The target announced a different device class.
    ClassNotAllowed,
    /// The device or its confirming computer declined.
    Declined,
    /// The local deadline or target window expired.
    Expired,
    /// The target sent a terminal refusal without a more specific reason.
    PeerRefused,
    /// The start was superseded or target authority was revoked.
    NotAdmitted,
    /// A durable read, claim, consume, receipt or pin operation failed.
    Store,
    /// The connection ended or failed before a valid final result.
    Transport,
    /// The local identity or signer could not authenticate a leg.
    Provider(ProviderError),
    /// The target sent an invalid or out-of-order frame.
    Protocol,
    /// A grant did not name the selected, authenticated target key.
    WrongTarget,
    /// The operating system did not provide a fresh nonce.
    Entropy,
}

impl PairingFailure {
    /// Explains a failure using only the facts known to this end of the pairing.
    pub fn cause(&self, target: Option<&crate::PairedComputer>) -> Option<fed_core::causes::Cause> {
        use fed_core::causes;
        Some(match self {
            Self::ClassNotAllowed => causes::wrong_kind_of_device(),
            Self::Declined => causes::pairing_declined("unknown"),
            Self::Expired => causes::pairing_expired(),
            Self::PeerRefused => causes::pairing_failed_there(target?.cause_target()),
            Self::NotAdmitted => causes::device_changed(),
            Self::Transport => causes::pairing_interrupted(),
            Self::Provider(_) => causes::device_key_unusable(),
            Self::Store | Self::Protocol | Self::WrongTarget | Self::Entropy => {
                causes::pairing_failed()
            }
        })
    }
}

/// Observable state of one ceremony. Only `Granted` means a pin is durable.
///
/// The terminal states are `Granted`, `NotGranted`, `ResultNotReceived` and
/// `Cancelled`; the others are progress. Which terminal state applies turns
/// on the device's own match: before the device recorded its match for this
/// attempt the target cannot have granted it, so a failure is `NotGranted`
/// and a stop is `Cancelled`. After the match was recorded, an explicit
/// refusal from the target (`not_granted` or a `bye`) is still `NotGranted`
/// and deletes the receipt, and so is a grant the device itself refused to
/// pin (see `NotGranted`). Any other ending (a lost connection, the
/// deadline, an unusable result, a pin that could not be written, or a
/// cancel or engine stop) is `ResultNotReceived`: the receipt is kept and
/// [`RemotePairing::status`] can ask the target what happened.
///
/// New states may be added in later versions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairingState {
    /// Waiting for the target to open a window and authenticate a carrier.
    Connecting,
    /// The target answered, and the phone app is making its proof. The code
    /// follows in 15 s at most.
    MakingProof,
    /// The local code is ready and the operator has not yet answered.
    AwaitingConfirmation(PairingDetails),
    /// The operator matched the codes and the target's decision is outstanding.
    AwaitingGrant,
    /// The matched grant was durably committed.
    Granted,
    /// The ceremony ended without a pin and with nothing left to check: the
    /// device had not recorded its match (so the target cannot have granted
    /// it), or the target refused it explicitly. Also used when the device
    /// itself refused to pin a grant (`NotAdmitted`: the target was removed
    /// or a newer start replaced this one).
    NotGranted {
        /// The reason known to the device.
        reason: PairingFailure,
        /// A retry hint, when available. The device-to-target protocol does not carry the
        /// hourly-limit hint sent separately to the confirmer.
        retry_after: Option<RetryAfter>,
    },
    /// The device recorded its match, but did not receive and pin a grant.
    /// The target may have granted. The receipt is kept, so offer Check
    /// status ([`RemotePairing::status`] with this handle's
    /// [`PairingHandle::attempt_ref`]) rather than showing "not paired".
    ResultNotReceived {
        /// Why the result was not received. `None` means the caller
        /// cancelled, dropped the handle or stopped the engine after the
        /// match.
        reason: Option<PairingFailure>,
    },
    /// The caller cancelled, dropped the handle or stopped the engine before
    /// the device recorded its match.
    Cancelled,
}

/// A single user-started attempt. Dropping it cancels it, not the entire engine.
pub struct PairingHandle {
    start: PairingStart,
    state: watch::Receiver<PairingState>,
    cancel: CancellationToken,
}

impl PairingHandle {
    /// The local reference needed to check status if the result is lost.
    pub fn attempt_ref(&self) -> PairingStart {
        self.start
    }

    /// Subscribe to the state of this attempt. Observers do not keep it alive.
    pub fn states(&self) -> watch::Receiver<PairingState> {
        self.state.clone()
    }

    /// Request cancellation. A pin transaction that already began can still win;
    /// observe the terminal state before deciding what happened.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl Drop for PairingHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Result of the separate, non-resuming status query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingStatus {
    /// The target authenticated this grant and the matching receipt was committed.
    Granted,
    /// The authenticated target explicitly refused the saved receipt.
    NotGranted,
    /// No current receipt, permitted route, or trustworthy affirmative result.
    Unknown,
}

/// Device-side pairing for one coordinator and identity. Retain the coordinator
/// until handover and await its shutdown before replacing it. Only receipts,
/// never pending or consumed starts, can be used by the replacement.
pub struct RemotePairing<S> {
    engine: Arc<ClientCoordinator<S>>,
    context: Arc<Context<S>>,
}

impl<S> Clone for RemotePairing<S> {
    fn clone(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            context: Arc::clone(&self.context),
        }
    }
}

impl<S: RemotePairingStore> RemotePairing<S> {
    /// Configure the local Noise identity and optional control/signer for relay.
    /// The identity must be the same one used by the coordinator's other clients.
    pub fn new(
        engine: Arc<ClientCoordinator<S>>,
        identity: Arc<dyn IdentityProvider>,
        relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
        hooks: Arc<dyn PairingHooks>,
    ) -> Self {
        let context = Arc::new(Context {
            work: Arc::clone(&engine.work),
            store: Arc::clone(&engine.store),
            active: Arc::clone(&engine.pairing),
            identity,
            relay,
            hooks,
            proof: engine.proof.clone(),
        });
        Self { engine, context }
    }

    /// Save a fresh start, superseding any older receipt for its target, and drive eligible
    /// outbound legs while waiting for the target. Busy starts never supersede.
    /// The actual confirmer name always comes from the authenticated window.
    pub async fn start(
        &self,
        target: PairingTarget,
        class: Class,
    ) -> Result<PairingHandle, PairingStartError> {
        let context = &self.context;
        if target.key == context.identity.public_key() {
            return Err(PairingStartError::OwnKey);
        }
        let start = PairingStart::fresh(target.key, class)?;
        let (states, state) = watch::channel(PairingState::Connecting);
        let (incoming, received) = mpsc::channel(1);
        let guard = context.active.reserve(start, states, incoming, None)?;
        let handle = PairingHandle {
            start,
            state,
            cancel: guard.active.cancel.clone(),
        };
        let (started, begin) = oneshot::channel();
        let task = Arc::clone(context);
        context
            .work
            .spawn(async move {
                let active = Arc::clone(&guard.active);
                let result = task.call(move |store| store.begin_pairing(start)).await;
                if let Err(error) = result {
                    drop(guard);
                    let _ = started.send(Err(error));
                    return;
                }
                active.ready.store(true, Ordering::Release);
                let _ = started.send(Ok(()));
                let state = task.drive(&active, target, received, None).await;
                drop(guard);
                active.states.send_replace(state);
            })
            .map_err(|_| PairingStartError::Stopped)?;
        begin
            .await
            .map_err(|_| PairingStartError::Stopped)?
            .map_err(|error| match error {
                CoordinatorError::Stopped => PairingStartError::Stopped,
                _ => PairingStartError::Store,
            })?;
        Ok(handle)
    }

    /// Forward the rendezvous control hook's unsolicited grant. The task returns
    /// false without opening a pipe unless the pending start names its opener.
    pub fn route_relay(
        &self,
        ticket: RelayGrantTicket,
    ) -> Result<tokio::task::JoinHandle<Result<bool, LeafSessionError>>, CoordinatorError> {
        let Some((_, signer)) = &self.context.relay else {
            return self.context.work.spawn(async { Ok(false) });
        };
        self.engine.route_leaf_relay(
            Arc::clone(&self.context.identity),
            Arc::clone(signer),
            ticket,
            Some(self.context.clone()),
        )
    }

    /// Read the current, unexpired lookup receipt (including after a restart).
    /// This never reads a previous pending start into the live engine.
    pub async fn receipt(
        &self,
        target: PublicKey,
    ) -> Result<Option<PairingReceipt>, CoordinatorError> {
        self.context
            .call(move |s| {
                Ok(match s.pairing_record(target)? {
                    Some(PairingRecord::Matched(receipt)) if receipt.is_unexpired() => {
                        Some(receipt)
                    }
                    _ => None,
                })
            })
            .await
    }

    /// Ask the saved target about one exact previous attempt. This authenticates
    /// against the receipt, not a replacement key supplied with new coordinates.
    pub async fn status(&self, target: &PairingTarget, attempt_ref: PairingStart) -> PairingStatus {
        let context = &self.context;
        context
            .work
            .run_ordered(context.lookup(target, attempt_ref))
            .await
            .unwrap_or(PairingStatus::Unknown)
    }
}

pub(crate) struct ActivePairing {
    slots: Mutex<ActiveSlots>,
    generation: AtomicU64,
    side_b_hold: Arc<Semaphore>,
}

#[derive(Default)]
struct ActiveSlots {
    batch: bool,
    batch_routes: HashSet<batch::BatchRouteKey>,
    targets: HashMap<PublicKey, Arc<Active>>,
}

impl Default for ActivePairing {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            generation: AtomicU64::default(),
            side_b_hold: Arc::new(Semaphore::new(1)),
        }
    }
}

impl ActivePairing {
    fn reserve_batch(self: &Arc<Self>) -> Result<BatchGuard, PairingStartError> {
        let mut slots = self.slots.lock().map_err(|_| PairingStartError::Store)?;
        if slots.batch || !slots.targets.is_empty() {
            return Err(PairingStartError::Busy);
        }
        slots.batch = true;
        Ok(BatchGuard(Arc::clone(self)))
    }

    pub(crate) fn try_side_b_hold(
        &self,
        peer: PublicKey,
        attempt: u64,
    ) -> Option<OwnedSemaphorePermit> {
        let slots = self.slots.lock().ok()?;
        let hold = match slots.targets.get(&peer) {
            Some(active) if active.generation == attempt => &active.side_b_hold,
            Some(_) => return None,
            None => &self.side_b_hold,
        };
        Arc::clone(hold).try_acquire_owned().ok()
    }

    fn reserve(
        self: &Arc<Self>,
        start: PairingStart,
        states: watch::Sender<PairingState>,
        incoming: mpsc::Sender<connect::LegResult>,
        batch: Option<(bool, CancellationToken)>,
    ) -> Result<ActiveGuard, PairingStartError> {
        let mut slots = self.slots.lock().map_err(|_| PairingStartError::Store)?;
        if slots.batch != batch.is_some()
            || (batch.is_none() && !slots.targets.is_empty())
            || slots.targets.contains_key(&start.target)
        {
            return Err(PairingStartError::Busy);
        }
        let generation = self
            .generation
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| PairingStartError::Stopped)?;
        let (relay_allowed, cancel) = batch.unwrap_or_else(|| (true, CancellationToken::new()));
        let active = Arc::new(Active {
            start,
            generation,
            states,
            incoming,
            ready: std::sync::atomic::AtomicBool::new(false),
            cancel,
            relay_end: CancellationToken::new(),
            relay_allowed,
            side_b_hold: Arc::new(Semaphore::new(1)),
            deadline: Instant::now() + Duration::from_secs(WINDOW_LIFETIME_S),
        });
        slots.targets.insert(start.target, Arc::clone(&active));
        Ok(ActiveGuard {
            slot: Arc::clone(self),
            active,
        })
    }
}

struct BatchGuard(Arc<ActivePairing>);

impl Drop for BatchGuard {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.0.slots.lock() {
            slots.batch = false;
        }
    }
}

struct ActiveGuard {
    slot: Arc<ActivePairing>,
    active: Arc<Active>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.active.relay_end.cancel();
        if let Ok(mut slots) = self.slot.slots.lock() {
            slots.targets.remove(&self.active.start.target);
        }
    }
}

struct Active {
    start: PairingStart,
    generation: u64,
    ready: std::sync::atomic::AtomicBool,
    cancel: CancellationToken,
    relay_end: CancellationToken,
    relay_allowed: bool,
    side_b_hold: Arc<Semaphore>,
    states: watch::Sender<PairingState>,
    incoming: mpsc::Sender<connect::LegResult>,
    deadline: Instant,
}

struct Context<S> {
    store: Arc<S>,
    work: Arc<Work>,
    active: Arc<ActivePairing>,
    identity: Arc<dyn IdentityProvider>,
    relay: Option<(RelayControlHandle, Arc<dyn CloudSigner>)>,
    hooks: Arc<dyn PairingHooks>,
    proof: Option<Arc<dyn AppProof>>,
}

impl<S: RemotePairingStore> Context<S> {
    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&S) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, CoordinatorError> {
        let store = Arc::clone(&self.store);
        Ok(self.work.blocking(move || f(&store)).await??)
    }

    async fn check(&self, expected: PairingRecord, peer: PublicKey) -> Result<(), PairingFailure> {
        let admitted = self
            .call(move |store| {
                let current = store.pairing_record(peer)?;
                Ok(!store.is_tombstoned(peer)? && current.as_ref() == Some(&expected))
            })
            .await
            .map_err(|_| PairingFailure::Store)?;
        admitted.then_some(()).ok_or(PairingFailure::NotAdmitted)
    }

    async fn replace(
        &self,
        expected: PairingRecord,
        next: Option<PairingRecord>,
    ) -> Result<(), PairingFailure> {
        let replaced = self
            .call(move |store| store.replace_pairing(&expected, next))
            .await
            .map_err(|_| PairingFailure::Store)?;
        replaced.then_some(()).ok_or(PairingFailure::NotAdmitted)
    }
}

impl PairingReceipt {
    /// Whether wall-clock time is within the receipt's permitted lookup life.
    /// A clock before the recorded match does not establish freshness.
    pub fn is_unexpired(&self) -> bool {
        SystemTime::now()
            .duration_since(self.matched_at)
            .is_ok_and(|age| age < Duration::from_secs(RECEIPT_LIFETIME_S))
    }
}
