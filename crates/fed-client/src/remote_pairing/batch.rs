use std::collections::HashSet;

use fed_core::{
    rdv::{CandidateKind, RegistryRow, FED_SERVE_CAPABILITY},
    remote_pair::Attempt,
    remote_pair_batch::{
        self as wire, BatchId, BatchOutcome, BatchState, Capability, DeviceTarget, ExcludedTarget,
        ExclusionReason, LocalAppOpenReply, LowerHex, OfferAcceptParams, OfferReportParams,
        OfferWatchParams, OfferWatchReply, TargetCode, TargetState,
    },
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use sha2::{Digest, Sha256};

use super::{batch_channel::PairedChannel, *};
use crate::{control::RegistryStore, OriginSession};

const FINAL_NOTICE_WAIT: Duration = Duration::from_secs(30);

/// A computer on the batch consent card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchConsentTarget {
    /// The offered key, including for excluded targets.
    pub target_key: wire::Key,
    /// The name from the local signed registry, absent on a key disagreement.
    pub name: Option<String>,
    /// The confirming computer's name claim, only on `key_disagrees`. Never verified.
    /// If shown, present it as that computer's claim alongside the local short fingerprint.
    pub offered_name: Option<String>,
    /// The first eight characters of the fingerprint derived from the key.
    pub short_fingerprint: String,
    /// Why the target won't get a new ceremony, if excluded before consent.
    pub excluded: Option<ExclusionReason>,
}

/// Security alert about one target, not a reason to stop the other children.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchAlert {
    /// The offered static key does not identify a live computer in the device's registry.
    KeyDisagrees,
    /// The confirmer compared unequal transcript hashes for this target.
    Mismatch,
}

/// Consent for the targets the device has not already excluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchDecision {
    /// Proceed with all eligible computers.
    AcceptAll,
    /// Proceed with only these eligible keys. Other eligible keys are declined.
    Selected(Vec<wire::Key>),
    /// Do not pair with any computer now.
    Decline,
}

/// Batch interaction on the local device. No six-digit code is shown.
#[async_trait]
pub trait BatchHooks: Send + Sync {
    /// Obtain consent for the eligible targets or decline. The local app must only
    /// confirm a reply bound to the request ID for its own user's press.
    /// A target that becomes paired before allocation is safely left out.
    async fn accept(&self, targets: Vec<BatchConsentTarget>) -> BatchDecision;

    /// Notify the user about a possible interception. Return promptly.
    fn alert(&self, target: &BatchConsentTarget, kind: BatchAlert);
}

/// Local state for one target. Only `Granted` means a pin is durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchTargetState {
    /// Waiting for consent and allocation.
    Waiting,
    /// Excluded because the local registry did not agree.
    KeyDisagrees,
    /// Excluded because the device already has a pin or a receipt for Check status.
    AlreadyPaired,
    /// The device operator did not select this computer for pairing.
    Declined,
    /// Accepted and waiting for the exchange or the confirmer's verdict.
    Pairing,
    /// The device recorded and sent its match, awaiting the target's result.
    AwaitingGrant,
    /// The device received a valid grant from the target and committed its pin.
    Granted,
    /// The confirmer could not open this child.
    Skipped(TargetCode),
    /// The confirmer cancelled an unconfirmed window or its deadline elapsed.
    Expired,
    /// The confirmer observed unequal transcript hashes for this target.
    Mismatch,
    /// This child failed without a local pin.
    NotGranted(PairingFailure),
    /// The device stopped or lost the grant result after recording its match.
    /// Check status can use the receipt even if the confirmer saw a grant.
    ResultNotReceived,
    /// The caller stopped the run or did not consent.
    Cancelled,
}

/// The device's result and the confirmer's separate observation for one computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchTarget {
    /// The computer shown in the device's local UI.
    pub computer: BatchConsentTarget,
    /// The local result, independent of the confirmer's summary.
    pub state: BatchTargetState,
    /// The last state on the confirmer's offer watch.
    pub confirmer_state: TargetState,
    /// The confirmer's refusal code, when that state carries one.
    pub confirmer_code: Option<TargetCode>,
    /// The local reference for Check status if this ceremony loses its result.
    pub attempt_ref: Option<PairingStart>,
}

/// Why the run has stopped watching and no more children can make progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchEnd {
    /// The confirmer's watch ended with this outcome.
    Finished(BatchOutcome),
    /// Local work ended, but the confirmer's final notice never arrived.
    FinalStateUnknown,
    /// The caller cancelled or the pairing engine stopped.
    Cancelled,
    /// Local allocation or preparation failed.
    CouldNotStart(PairingStartError),
    /// The confirmer channel ended before the run received its terminal notice.
    Channel(BatchChannelError),
}

/// Latest local snapshot, including the last observed confirmer states.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchProgress {
    /// Absent until the expected offer arrives.
    pub batch_id: Option<BatchId>,
    /// In offered order. Verified names and fingerprints come from the device.
    pub targets: Vec<BatchTarget>,
    /// Absent while children or the watch are still live.
    pub end: Option<BatchEnd>,
}

/// One run on one confirmer channel. Dropping it requests cancellation.
pub struct BatchHandle {
    states: watch::Receiver<BatchProgress>,
    cancel: CancellationToken,
}

impl BatchHandle {
    /// Observe the latest snapshot without keeping the run alive.
    pub fn states(&self) -> watch::Receiver<BatchProgress> {
        self.states.clone()
    }

    /// Stop the run. A pin transaction already in progress may still succeed.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl Drop for BatchHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct Route {
    channel: Arc<dyn BatchChannel>,
    confirmer: PublicKey,
    class: Class,
    local: Option<LocalAppOpenReply>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum BatchRouteKey {
    Paired(PublicKey, u64),
    Local(PublicKey, BatchId),
}

struct RouteReservation {
    pairing: Arc<ActivePairing>,
    key: BatchRouteKey,
}

impl ActivePairing {
    fn reserve_batch_route(
        self: &Arc<Self>,
        key: BatchRouteKey,
    ) -> Result<RouteReservation, PairingStartError> {
        let mut slots = self.slots.lock().map_err(|_| PairingStartError::Store)?;
        if !slots.batch_routes.insert(key) {
            return Err(PairingStartError::Busy);
        }
        Ok(RouteReservation {
            pairing: Arc::clone(self),
            key,
        })
    }
}

impl Drop for RouteReservation {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.pairing.slots.lock() {
            slots.batch_routes.remove(&self.key);
        }
    }
}

impl Route {
    fn capability(&self) -> Option<Capability> {
        self.local.as_ref().map(|reply| reply.capability.clone())
    }

    fn expects(&self, batch: BatchId) -> bool {
        self.local
            .as_ref()
            .is_none_or(|reply| reply.batch_id == batch)
    }
}

impl<S: RemotePairingStore + RegistryStore> RemotePairing<S> {
    /// Listen for one offer on this coordinator's authenticated, pinned ordinary
    /// leaf session. Do not retry on a new session. `account_binding` selects the
    /// device's signed registry mirror; `class` is the configured device class.
    pub fn run_batch(
        &self,
        session: OriginSession,
        account_binding: String,
        class: Class,
        hooks: Arc<dyn BatchHooks>,
    ) -> Result<BatchHandle, PairingStartError> {
        self.engine
            .check_session_owner(&session)
            .map_err(|_| PairingStartError::NotAdmitted)?;
        let confirmer = session.leaf_peer.ok_or(PairingStartError::NotAdmitted)?;
        let key = BatchRouteKey::Paired(confirmer, session.installation_generation());
        let channel = Arc::new(PairedChannel {
            engine: Arc::clone(&self.engine),
            session,
        });
        self.start_batch(
            key,
            Route {
                channel,
                confirmer,
                class,
                local: None,
            },
            account_binding,
            hooks,
        )
    }

    /// Run the batch named by the app's local `batch_open` reply.
    /// Supply a channel on that same authenticated local route. The app must
    /// check the echoed request ID against the fresh one-use ID for its press.
    pub fn run_local_batch(
        &self,
        channel: Arc<dyn BatchChannel>,
        reply: LocalAppOpenReply,
        account_binding: String,
        hooks: Arc<dyn BatchHooks>,
    ) -> Result<BatchHandle, PairingStartError> {
        let confirmer = PublicKey::try_from_bytes(reply.confirmer_key.0)
            .map_err(|_| PairingStartError::NotAdmitted)?;
        if reply.device.class != wire::Class::App
            || serde_json::to_vec(&reply).is_err()
            || hex::encode(reply.device.fingerprint.0)
                != self.context.identity.public_key().fingerprint()
        {
            return Err(PairingStartError::NotAdmitted);
        }
        self.start_batch(
            BatchRouteKey::Local(confirmer, reply.batch_id),
            Route {
                channel,
                confirmer,
                class: Class::App,
                local: Some(reply),
            },
            account_binding,
            hooks,
        )
    }

    fn start_batch(
        &self,
        key: BatchRouteKey,
        route: Route,
        account_binding: String,
        hooks: Arc<dyn BatchHooks>,
    ) -> Result<BatchHandle, PairingStartError> {
        // An idle watch reserves only its route. The ceremony reservation starts
        // when an offer arrives, so waiting for an offer doesn't block pairing.
        let reservation = self.context.active.reserve_batch_route(key)?;
        let (progress, states) = watch::channel(BatchProgress::default());
        let cancel = CancellationToken::new();
        let run = Run {
            context: Arc::clone(&self.context),
            route: Arc::new(route),
            account_binding,
            hooks,
            progress,
            cancel: cancel.clone(),
        };
        self.context
            .work
            .spawn(async move {
                let end = run.run(reservation).await;
                run.progress.send_modify(|progress| {
                    for target in &mut progress.targets {
                        if matches!(
                            target.state,
                            BatchTargetState::Waiting | BatchTargetState::Pairing
                        ) {
                            target.state = BatchTargetState::Cancelled;
                        }
                    }
                    progress.end = Some(end);
                });
            })
            .map_err(|_| PairingStartError::Stopped)?;
        Ok(BatchHandle { states, cancel })
    }
}

struct Run<S> {
    context: Arc<Context<S>>,
    route: Arc<Route>,
    account_binding: String,
    hooks: Arc<dyn BatchHooks>,
    progress: watch::Sender<BatchProgress>,
    cancel: CancellationToken,
}

struct Child {
    target: PairingTarget,
    guard: ActiveGuard,
    incoming: mpsc::Receiver<connect::LegResult>,
}

impl<S: RemotePairingStore + RegistryStore> Run<S> {
    async fn stopped(&self) {
        tokio::select! {
            () = self.cancel.cancelled() => {},
            () = self.context.work.stopping() => {},
        }
    }

    async fn run(&self, route_reservation: RouteReservation) -> BatchEnd {
        let (offer, stream) = tokio::select! {
            biased;
            () = self.stopped() => return BatchEnd::Cancelled,
            next = self.offer() => match next {
                Ok(offer) => offer,
                Err(error) => return BatchEnd::Channel(error),
            },
        };
        let _reservation = match self.context.active.reserve_batch() {
            Ok(guard) => guard,
            Err(error) => return BatchEnd::CouldNotStart(error),
        };
        self.progress
            .send_modify(|progress| progress.batch_id = Some(offer.batch_id));

        let (send, receive) = watch::channel(offer.clone());
        let pump = self.pump(stream, send, &offer);
        let local = self.pair(&offer, receive);
        tokio::pin!(pump, local);
        tokio::select! {
            biased;
            end = &mut pump => {
                drop(route_reservation);
                local.await.err().unwrap_or(end)
            },
            res = &mut local => match res {
                Ok(()) => tokio::select! {
                    biased;
                    () = self.stopped() => BatchEnd::Cancelled,
                    end = &mut pump => end,
                    () = tokio::time::sleep(FINAL_NOTICE_WAIT) => BatchEnd::FinalStateUnknown,
                },
                Err(end) => end,
            },
        }
    }

    async fn offer(&self) -> Result<(OfferWatchReply, BatchWatch), BatchChannelError> {
        let mut stream = self
            .route
            .channel
            .watch(OfferWatchParams {
                capability: self.route.capability(),
            })
            .await?;
        while let Some(notice) = stream.next().await {
            let notice = notice?;
            if !self.route.expects(notice.batch_id) {
                continue;
            }
            if notice.state != BatchState::Offered || !self.valid_device(&notice) {
                return Err(BatchChannelError::Protocol);
            }
            let keys = notice
                .targets
                .iter()
                .map(|t| t.target_key)
                .collect::<HashSet<_>>();
            if keys.len() != notice.targets.len()
                || keys.len() > wire::MAX_TARGETS
                || notice
                    .targets
                    .iter()
                    .any(|t| t.state != TargetState::Waiting)
                || self.route.local.as_ref().is_some_and(|reply| {
                    keys.len() != reply.targets.len()
                        || reply
                            .targets
                            .iter()
                            .any(|target| !keys.contains(&target.target_key))
                })
            {
                return Err(BatchChannelError::Protocol);
            }
            return Ok((notice, stream));
        }
        Err(BatchChannelError::Closed)
    }

    fn valid_device(&self, notice: &OfferWatchReply) -> bool {
        let class = match self.route.class {
            Class::Phone => wire::Class::Phone,
            Class::App => wire::Class::App,
        };
        notice.device.class == class
            && hex::encode(notice.device.fingerprint.0)
                == self.context.identity.public_key().fingerprint()
    }

    async fn pump(
        &self,
        mut stream: BatchWatch,
        send: watch::Sender<OfferWatchReply>,
        offer: &OfferWatchReply,
    ) -> BatchEnd {
        let keys = offer
            .targets
            .iter()
            .map(|t| t.target_key)
            .collect::<HashSet<_>>();
        let mut alerted = HashSet::new();
        loop {
            let notice = tokio::select! {
                biased;
                () = self.stopped() => return BatchEnd::Cancelled,
                item = stream.next() => match item {
                    Some(Ok(notice)) => notice,
                    Some(Err(error)) => return BatchEnd::Channel(error),
                    None => return BatchEnd::Channel(BatchChannelError::Closed),
                },
            };
            if notice.batch_id != offer.batch_id {
                continue;
            }
            if !self.valid_device(&notice)
                || notice
                    .targets
                    .iter()
                    .map(|t| t.target_key)
                    .collect::<HashSet<_>>()
                    != keys
                || serde_json::to_vec(&notice).is_err()
            {
                return BatchEnd::Channel(BatchChannelError::Protocol);
            }
            let mut alerts = Vec::new();
            self.progress.send_modify(|progress| {
                for observed in &notice.targets {
                    if let Some(target) = progress
                        .targets
                        .iter_mut()
                        .find(|t| t.computer.target_key == observed.target_key)
                    {
                        target.confirmer_state = observed.state;
                        target.confirmer_code = observed.code;
                        if target.attempt_ref.is_some()
                            && observed.state == TargetState::Mismatch
                            && alerted.insert(observed.target_key)
                        {
                            alerts.push(target.computer.clone());
                            if !matches!(
                                target.state,
                                BatchTargetState::Granted | BatchTargetState::ResultNotReceived
                            ) {
                                target.state = BatchTargetState::Mismatch;
                            }
                        }
                    }
                }
            });
            for target in alerts {
                self.hooks.alert(&target, BatchAlert::Mismatch);
            }
            let outcome = notice.outcome;
            send.send_replace(notice);
            if let Some(outcome) = outcome {
                return BatchEnd::Finished(outcome);
            }
        }
    }

    async fn pair(
        &self,
        offer: &OfferWatchReply,
        updates: watch::Receiver<OfferWatchReply>,
    ) -> Result<(), BatchEnd> {
        let prepared = tokio::select! {
            biased;
            () = self.stopped() => return Err(BatchEnd::Cancelled),
            () = offer_ended(updates.clone()) => return Ok(()),
            result = self.prepare(offer) => result?,
        };
        let (accept, children) = prepared;
        // A target whose key sorts before the device's can open a relay before the accept reply.
        // Publish all durable starts to the relay router before calling the confirmer.
        for child in &children {
            child.guard.active.ready.store(true, Ordering::Release);
        }
        tokio::select! {
            biased;
            () = self.stopped() => return Err(BatchEnd::Cancelled),
            () = channel_lost(updates.clone()) => return Ok(()),
            result = self.route.channel.accept(accept) => result.map_err(BatchEnd::Channel)?,
        }

        let mut pending = FuturesUnordered::new();
        for child in children {
            pending.push(self.drive_child(child, updates.clone()));
        }
        while pending.next().await.is_some() {}
        if self.cancel.is_cancelled() || self.context.work.is_stopped() {
            return Err(BatchEnd::Cancelled);
        }
        Ok(())
    }

    async fn prepare(
        &self,
        offer: &OfferWatchReply,
    ) -> Result<(OfferAcceptParams, Vec<Child>), BatchEnd> {
        let mut targets = Vec::with_capacity(offer.targets.len());
        for offered in &offer.targets {
            let key = offered.target_key;
            let (registry, already_paired) = self.registry(key).await?;
            let name = registry.map(|target| target.name);
            let excluded = if name.is_none() {
                Some(ExclusionReason::KeyDisagrees)
            } else if already_paired {
                Some(ExclusionReason::AlreadyPaired)
            } else {
                None
            };
            let target = BatchConsentTarget {
                target_key: key,
                name,
                offered_name: if excluded == Some(ExclusionReason::KeyDisagrees) {
                    displayable_offer_name(&offered.name)
                } else {
                    None
                },
                short_fingerprint: hex::encode(&Sha256::digest(key.0)[..4]),
                excluded,
            };
            if excluded == Some(ExclusionReason::KeyDisagrees) {
                self.hooks.alert(&target, BatchAlert::KeyDisagrees);
            }
            targets.push(target);
        }
        self.progress.send_modify(|progress| {
            progress.targets = targets
                .iter()
                .cloned()
                .map(|computer| BatchTarget {
                    state: exclusion_state(computer.excluded).unwrap_or(BatchTargetState::Waiting),
                    computer,
                    confirmer_state: TargetState::Waiting,
                    confirmer_code: None,
                    attempt_ref: None,
                })
                .collect();
        });
        let decision = self.hooks.accept(targets.clone()).await;

        let mut params = OfferAcceptParams {
            batch_id: offer.batch_id,
            targets: Vec::new(),
            excluded: Vec::new(),
            capability: self.route.capability(),
        };
        let mut children = Vec::new();
        for (mut computer, offered) in targets.into_iter().zip(&offer.targets) {
            let target_key = computer.target_key;
            if computer.excluded.is_none() {
                let accepted = match &decision {
                    BatchDecision::AcceptAll => true,
                    BatchDecision::Selected(selected) => selected.contains(&target_key),
                    BatchDecision::Decline => false,
                };
                if !accepted {
                    computer.excluded = Some(ExclusionReason::Declined);
                }
            }
            if computer.excluded.is_none() {
                if let Some(child) = self.allocate(&mut computer, &offered.name).await? {
                    params.targets.push(target_key);
                    update_target(&self.progress, target_key, |target| {
                        target.attempt_ref = Some(child.guard.active.start);
                        target.state = BatchTargetState::Pairing;
                    });
                    children.push(child);
                }
            }
            if let Some(reason) = computer.excluded {
                update_target(&self.progress, target_key, |target| {
                    target.state = exclusion_state(Some(reason)).expect("known exclusion");
                    target.computer = computer;
                });
                params.excluded.push(ExcludedTarget { target_key, reason });
            }
        }
        Ok((params, children))
    }

    async fn allocate(
        &self,
        computer: &mut BatchConsentTarget,
        offered_name: &str,
    ) -> Result<Option<Child>, BatchEnd> {
        // A registry removal during the consent card cannot add or substitute
        // a key. Re-read candidates for the same key before installing it.
        let (target, _) = self.registry(computer.target_key).await?;
        let Some(target) = target else {
            computer.name = None;
            computer.offered_name = displayable_offer_name(offered_name);
            computer.excluded = Some(ExclusionReason::KeyDisagrees);
            self.hooks.alert(computer, BatchAlert::KeyDisagrees);
            return Ok(None);
        };
        let start =
            PairingStart::fresh(target.key, self.route.class).map_err(BatchEnd::CouldNotStart)?;
        let (incoming, received) = mpsc::channel(1);
        let (states, _) = watch::channel(PairingState::Connecting);
        let guard = self
            .context
            .active
            .reserve(
                start,
                states,
                incoming,
                Some((target.relay, self.cancel.clone())),
            )
            .map_err(BatchEnd::CouldNotStart)?;
        let ready = self
            .context
            .call(move |store| {
                // Nobody can ask for the result of an expired receipt any more,
                // so it must not keep the computer out of a new pairing.
                if let Some(old @ PairingRecord::Matched(receipt)) =
                    store.pairing_record(start.target)?
                {
                    if !receipt.is_unexpired() {
                        store.replace_pairing(&old, None)?;
                    }
                }
                store.begin_batch_pairing(start)
            })
            .await
            .map_err(store_end)?;
        if !ready {
            computer.excluded = Some(ExclusionReason::AlreadyPaired);
            return Ok(None);
        }
        Ok(Some(Child {
            target,
            guard,
            incoming: received,
        }))
    }

    async fn registry(&self, key: wire::Key) -> Result<(Option<PairingTarget>, bool), BatchEnd> {
        let Ok(peer) = PublicKey::try_from_bytes(key.0) else {
            return Ok((None, false));
        };
        if peer == self.context.identity.public_key() {
            return Ok((None, false));
        }
        let binding = self.account_binding.clone();
        self.context
            .call(move |store| {
                let target = if store.is_tombstoned(peer)? {
                    None
                } else {
                    store
                        .registry_row(&binding, peer)?
                        .and_then(|row| registry_target(peer, row))
                };
                let already_paired = target.is_some()
                    && (store.is_pinned(peer)?
                        || matches!(store.pairing_record(peer)?,
                            Some(PairingRecord::Matched(receipt)) if receipt.is_unexpired()));
                Ok((target, already_paired))
            })
            .await
            .map_err(store_end)
    }

    async fn drive_child(&self, child: Child, updates: watch::Receiver<OfferWatchReply>) {
        let batch = BatchChild {
            route: Arc::clone(&self.route),
            target: LowerHex(*child.target.key.as_bytes()),
            updates,
            progress: self.progress.clone(),
        };
        let state = self
            .context
            .drive(
                &child.guard.active,
                child.target,
                child.incoming,
                Some(&batch),
            )
            .await;
        drop(child.guard);
        let local = match state {
            PairingState::ResultNotReceived { .. } => BatchTargetState::ResultNotReceived,
            PairingState::Granted => BatchTargetState::Granted,
            PairingState::NotGranted {
                reason: PairingFailure::Expired,
                ..
            } => BatchTargetState::Expired,
            PairingState::NotGranted { reason, .. } => BatchTargetState::NotGranted(reason),
            PairingState::Cancelled => BatchTargetState::Cancelled,
            _ => unreachable!("drive returns only terminal states"),
        };
        update_target(&self.progress, batch.target, |target| {
            target.state = if matches!(
                local,
                BatchTargetState::Granted | BatchTargetState::ResultNotReceived
            ) {
                local
            } else {
                observed_failure(batch.observed()).unwrap_or(local)
            };
        });
    }
}

fn displayable_offer_name(name: &str) -> Option<String> {
    (!name.contains('"') && fed_core::pairing::display_safe(name) == name).then(|| name.to_owned())
}

fn store_end(error: CoordinatorError) -> BatchEnd {
    if matches!(error, CoordinatorError::Stopped) {
        BatchEnd::Cancelled
    } else {
        BatchEnd::CouldNotStart(PairingStartError::Store)
    }
}

/// The computer that this row of the account's signed device list describes, or
/// `None` if the row isn't a computer that a phone or app can pair with.
pub(crate) fn registry_target(peer: PublicKey, row: RegistryRow) -> Option<PairingTarget> {
    // A row still in the live mirror can be offline according to the cloud.
    // Only desktop computers that advertise federation serving are targets.
    if !matches!(row.platform.as_str(), "macos" | "linux" | "windows")
        || !row
            .capabilities
            .iter()
            .any(|cap| cap == FED_SERVE_CAPABILITY)
        || PublicKey::from_hex(&row.x25519_pubkey_hex).ok() != Some(peer)
    {
        return None;
    }
    Some(PairingTarget {
        key: peer,
        name: row.name,
        relay: row
            .candidates
            .iter()
            .any(|candidate| candidate.kind == CandidateKind::Relay),
        direct: row
            .candidates
            .into_iter()
            .filter_map(|candidate| candidate.addr)
            .collect(),
    })
}

fn exclusion_state(reason: Option<ExclusionReason>) -> Option<BatchTargetState> {
    Some(match reason? {
        ExclusionReason::KeyDisagrees => BatchTargetState::KeyDisagrees,
        ExclusionReason::AlreadyPaired => BatchTargetState::AlreadyPaired,
        ExclusionReason::Declined => BatchTargetState::Declined,
    })
}

fn observed_failure(observed: Option<DeviceTarget>) -> Option<BatchTargetState> {
    let observed = observed?;
    match observed.state {
        TargetState::Mismatch => Some(BatchTargetState::Mismatch),
        TargetState::Expired => Some(BatchTargetState::Expired),
        TargetState::Skipped => Some(BatchTargetState::Skipped(observed.code?)),
        _ => None,
    }
}

fn update_target(
    progress: &watch::Sender<BatchProgress>,
    key: wire::Key,
    update: impl FnOnce(&mut BatchTarget),
) {
    progress.send_modify(|progress| {
        if let Some(target) = progress
            .targets
            .iter_mut()
            .find(|t| t.computer.target_key == key)
        {
            update(target);
        }
    });
}

async fn offer_ended(mut updates: watch::Receiver<OfferWatchReply>) {
    let _ = updates
        .wait_for(|notice| notice.state == BatchState::Ended)
        .await;
}

async fn channel_lost(mut updates: watch::Receiver<OfferWatchReply>) {
    while updates.changed().await.is_ok() {}
    if updates.borrow().state == BatchState::Ended {
        // A terminal notice can arrive before the acknowledgment of an accept
        // that left nothing for the confirmer to open.
        std::future::pending::<()>().await;
    }
}

pub(super) struct BatchChild {
    route: Arc<Route>,
    target: wire::Key,
    updates: watch::Receiver<OfferWatchReply>,
    progress: watch::Sender<BatchProgress>,
}

impl BatchChild {
    pub(super) fn confirmer(&self) -> PublicKey {
        self.route.confirmer
    }

    pub(super) fn awaiting_grant(&self) {
        update_target(&self.progress, self.target, |target| {
            target.state = BatchTargetState::AwaitingGrant
        });
    }

    fn observed(&self) -> Option<DeviceTarget> {
        self.updates
            .borrow()
            .targets
            .iter()
            .find(|t| t.target_key == self.target)
            .cloned()
    }

    pub(super) async fn stop_before_report(&self) -> PairingFailure {
        let mut updates = self.updates.clone();
        loop {
            if let Some(reason) = stop_reason(self.observed().as_ref()) {
                return reason;
            }
            if updates.changed().await.is_err() {
                return PairingFailure::Expired;
            }
        }
    }

    pub(super) async fn approve(&self, attempt: Attempt) -> Result<(), PairingFailure> {
        let mut updates = self.updates.clone();
        let batch_id = updates.borrow().batch_id;
        let window_id = LowerHex(attempt.window.id);
        let generation = wire::Generation(attempt.window.generation);
        let transcript_hash = LowerHex(attempt.transcript_hash);
        // The device can finish the exchange before the target's code reaches
        // the confirmer. Wait for that exact opened window before sending the
        // only report; the confirmer ignores reports that beat the target's code.
        loop {
            let observed = self.observed();
            if let Some(reason) = stop_reason(observed.as_ref()) {
                return Err(reason);
            }
            if updates.has_changed().is_err() {
                return Err(PairingFailure::Expired);
            }
            if observed.is_some_and(|t| {
                t.state == TargetState::Opened
                    && t.window_id == Some(window_id)
                    && t.generation == Some(generation)
            }) {
                break;
            }
            updates
                .changed()
                .await
                .map_err(|_| PairingFailure::Expired)?;
        }

        let report = self.route.channel.report(OfferReportParams {
            batch_id,
            target_key: self.target,
            window_id,
            generation,
            transcript_hash,
            capability: self.route.capability(),
        });
        let exact = |target: &DeviceTarget| {
            target.window_id == Some(window_id)
                && target.generation == Some(generation)
                && target.verdict.as_ref().is_some_and(|verdict| {
                    verdict.window_id == window_id
                        && verdict.generation == generation
                        && verdict.transcript_hash == transcript_hash
                })
        };
        let verdict = async {
            loop {
                let observed = self.observed();
                if observed.as_ref().is_some_and(exact) {
                    return Ok(());
                }
                if let Some(reason) = stop_reason(observed.as_ref()) {
                    return Err(reason);
                }
                updates
                    .changed()
                    .await
                    .map_err(|_| PairingFailure::Expired)?;
            }
        };
        tokio::pin!(verdict);
        // Poll the one report first. The exact watch verdict is also evidence
        // that the confirmer accepted it if the report acknowledgment is lost.
        tokio::select! {
            biased;
            result = report => match result {
                Ok(()) => verdict.await,
                Err(BatchChannelError::Closed) if self.observed().as_ref().is_some_and(exact) => Ok(()),
                Err(_) => Err(PairingFailure::Transport),
            },
            result = &mut verdict => result,
        }
    }
}

fn stop_reason(target: Option<&DeviceTarget>) -> Option<PairingFailure> {
    match target?.state {
        TargetState::Expired => Some(PairingFailure::Expired),
        TargetState::Skipped | TargetState::Mismatch | TargetState::NotGranted => {
            Some(PairingFailure::PeerRefused)
        }
        _ => None,
    }
}
