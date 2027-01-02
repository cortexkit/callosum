use super::*;
use crate::hub::UnconfirmedSelfChoice;
use crate::store::{EffectiveHubChoice, EffectiveHubRole, PendingHubLeave};
use fed_core::frame::HubPin;
use serde_json::{json, Value};
use subc_control::RouteTargetPin;

const HUB_PIN_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// After ck-bus registers again, or the choice of this computer as the hub is
/// new, ck-bus may not have set up its hub yet and answer that it has none or
/// isn't ready. A read that fails or leaves the pin missing then is retried
/// after each of these delays in turn, and only then every
/// [`HUB_PIN_RETRY_INTERVAL`], so the pin is right within seconds of ck-bus
/// being ready.
pub(super) const HUB_PIN_FAST_RETRIES: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(32),
];

pub(crate) struct HubTarget {
    pub fingerprint: Option<String>,
    pub name: String,
    peer: Option<HubPeer>,
}

struct HubPeer {
    key: PublicKey,
    entry: RosterEntry,
    cause_target: fed_core::causes::Value,
}

impl HubTarget {
    /// The key of the wanted computer, or `None` for this one.
    pub(super) fn peer_key(&self) -> Option<PublicKey> {
        self.peer.as_ref().map(|peer| peer.key)
    }

    /// How a refusal names the wanted computer, or `None` for this one.
    pub(super) fn cause_target(&self) -> Option<fed_core::causes::Value> {
        self.peer.as_ref().map(|peer| peer.cause_target.clone())
    }
}

pub(super) fn pairing_changed(target: fed_core::causes::Value) -> subc_client_rs::HandlerOutcome {
    crate::cause_reply::refused(
        "fed_not_paired",
        "pairing changed during confirmation",
        fed_core::causes::pairing_changed_meanwhile(target),
    )
}

/// What a write of the hub choice did.
pub(super) enum Committed {
    Changed,
    Unchanged,
    Refused(subc_client_rs::HandlerOutcome),
}

const HUB_IDENTITY_REQUEST: &[u8] = br#"{"method":"ckbus.hub_identity_read","params":{}}"#;
const HUB_IDENTITY_TIMEOUT: Duration = Duration::from_secs(10);

fn decode_hub_identity(body: &[u8]) -> Result<Option<HubPin>, String> {
    let value =
        super::hub_provider::bus_result(body).ok_or("ckbus hub identity reply is not JSON")?;
    if value == json!({"hub": null}) {
        return Ok(None);
    }
    HubPin::from_wire(&value)
        .map(Some)
        .ok_or_else(|| "ckbus hub identity reply is not {spki_sha256, leaf_port}".into())
}

#[cfg(test)]
pub(crate) async fn read_hub_identity(
    client: &dyn crate::subc::LocalManagementCall,
) -> Result<Option<HubPin>, String> {
    let body = client
        .call_management("ckbus", HUB_IDENTITY_REQUEST.to_vec(), HUB_IDENTITY_TIMEOUT)
        .await?;
    decode_hub_identity(&body)
}

pub(super) struct HubPinRead {
    role: EffectiveHubRole,
    registration: Option<subc_control::RouteTargetPin>,
}

impl HubPinRead {
    fn new(shared: &Shared, role: EffectiveHubRole) -> Self {
        Self {
            role,
            registration: ckbus_target_pin(&shared.catalog_tx.borrow()),
        }
    }

    pub(super) async fn capture(shared: &Shared) -> Result<Self, String> {
        read_pin_role(shared)
            .await
            .map(|role| Self::new(shared, role))
    }

    pub(super) async fn read(
        &self,
        shared: &Shared,
        _test_client: Option<&dyn crate::subc::LocalManagementCall>,
    ) -> Result<Option<HubPin>, String> {
        #[cfg(test)]
        if let Some(client) = _test_client {
            return read_hub_identity(client).await;
        }
        let registration = self
            .registration
            .clone()
            .ok_or("ckbus registration is not ready")?;
        let body = shared
            .dispatch
            .call_management_pinned(
                "ckbus",
                registration,
                HUB_IDENTITY_REQUEST.to_vec(),
                HUB_IDENTITY_TIMEOUT,
            )
            .await
            .map_err(|error| error.to_string())?;
        decode_hub_identity(&body)
    }

    /// Failed reads never replace a known pin, but an explicit null withdraws it.
    pub(super) async fn publish(self, shared: &Shared, pin: Option<HubPin>) -> Result<(), String> {
        let is_shared = matches!(&self.role.choice, EffectiveHubChoice::Shared(_));
        let store = Arc::clone(&shared.store);
        let own = shared.keypair.public().fingerprint();
        let catalog = shared.catalog_tx.clone();
        let changed = crate::blocking::run_blocking("local hub pin publication", move || {
            store.hub_publish_local_pin(&own, &self.role, pin, || {
                let live = catalog.borrow();
                (ckbus_target_pin(&live) == self.registration).then_some(live)
            })
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        if changed && is_shared {
            shared.health.own_record_sessions().record_changed();
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn refresh_hub_identity(
    shared: &Shared,
    client: &dyn crate::subc::LocalManagementCall,
) -> Result<(), String> {
    let read = HubPinRead::capture(shared).await?;
    let pin = read.read(shared, Some(client)).await?;
    read.publish(shared, pin).await
}

async fn read_pin_role(shared: &Shared) -> Result<EffectiveHubRole, String> {
    let store = Arc::clone(&shared.store);
    let own = shared.keypair.public().fingerprint();
    crate::blocking::run_blocking("local hub pin state", move || {
        store.hub_effective_role(&own)
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

/// Store commits wake the refresh when a local choice or a peer's hello changes
/// the hub. Retry if a read fails or a self-hub pin is missing.
pub fn spawn_hub_pin_refresh(shared: Arc<Shared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_hub_pin_refresh_loop(shared, None, || {}))
}

/// The idle observer lets tests wait until the initial store read has finished
/// before committing a choice, rather than racing startup against that commit.
#[cfg(test)]
pub(crate) async fn run_hub_pin_refresh_with_idle(
    shared: Arc<Shared>,
    client: Arc<dyn crate::subc::LocalManagementCall>,
    before_wait: impl FnMut(),
) {
    run_hub_pin_refresh_loop(shared, Some(client), before_wait).await;
}

async fn run_hub_pin_refresh_loop(
    shared: Arc<Shared>,
    test_client: Option<Arc<dyn crate::subc::LocalManagementCall>>,
    mut before_wait: impl FnMut(),
) {
    let mut catalog = shared.catalog_tx.subscribe();
    let mut ckbus = ckbus_registration(&catalog.borrow_and_update());
    let mut hub_updates = shared.store.management_signals.subscribe_hub();
    let own = shared.keypair.public().fingerprint();
    let mut previous_choice = None;
    // Whether `previous_choice` came from a successful read. Startup is not a
    // change of hub, so the first read does not start the fast retries.
    let mut choice_known = false;
    let mut next_read = tokio::time::Instant::now();
    let mut last_error: Option<String> = None;
    let mut catalog_changed = true;
    // ck-bus registered again since the last successful state read.
    let mut ckbus_reregistered = false;
    // The last read failed, so the stored pin may be the one of an earlier hub:
    // a computer that becomes the hub again gets a new one.
    let mut unconfirmed = false;
    // The next delay in `HUB_PIN_FAST_RETRIES`, while that schedule runs.
    let mut fast_retry: Option<usize> = None;
    loop {
        // Mark revisions seen before reading: a commit racing the read must
        // remain an unseen wake and cannot leave the task asleep on stale state.
        hub_updates.borrow_and_update();
        let (role, state_retry_at) = match read_pin_role(&shared).await {
            Ok(role) => (Some(role), None),
            Err(_) => (
                None,
                Some(tokio::time::Instant::now() + HUB_PIN_RETRY_INTERVAL),
            ),
        };
        let is_self = role.as_ref().and_then(EffectiveHubRole::fingerprint) == Some(own.as_str());
        let missing = role.as_ref().and_then(EffectiveHubRole::pin).is_none();
        let choice_changed = match (&role, &previous_choice) {
            (Some(current), Some(previous)) => !current.same_choice(previous),
            _ => true,
        };
        let chosen_anew = choice_known && choice_changed;
        if is_self && (ckbus_reregistered || chosen_anew) {
            fast_retry = Some(0);
        } else if !missing && !unconfirmed {
            // The pin is back: nothing is left to retry quickly.
            fast_retry = None;
        }
        if is_self
            && (catalog_changed
                || choice_changed
                || ((missing || unconfirmed) && tokio::time::Instant::now() >= next_read))
        {
            let request = HubPinRead::new(&shared, role.as_ref().expect("self role").clone());
            let read = tokio::select! {
                () = shared.shutdown.cancelled() => return,
                read = async {
                    let pin = request.read(&shared, test_client.as_deref()).await?;
                    request.publish(&shared, pin).await
                } => read,
            };
            unconfirmed = read.is_err();
            // Log each new failure reason once, and the recovery, so a reply the
            // reader can't decode is visible rather than a silent retry.
            match read {
                Err(error) if last_error.as_ref() != Some(&error) => {
                    tracing::info!(target: "runtime", %error, "ckbus hub identity is unavailable; keeping the last known pin, if any");
                    last_error = Some(error);
                }
                Ok(()) if last_error.take().is_some() => {
                    tracing::info!(target: "runtime", "ckbus hub identity read succeeded");
                }
                _ => {}
            }
            // Each read moves one step along the fast schedule, if it runs;
            // a read that finds the pin ends the schedule on the next pass.
            let delay = match fast_retry {
                Some(step) if step < HUB_PIN_FAST_RETRIES.len() => {
                    fast_retry = Some(step + 1);
                    HUB_PIN_FAST_RETRIES[step]
                }
                _ => {
                    fast_retry = None;
                    HUB_PIN_RETRY_INTERVAL
                }
            };
            next_read = tokio::time::Instant::now() + delay;
        }
        // A failed state read cannot consume a pending catalog or choice change.
        if state_retry_at.is_none() {
            previous_choice = role;
            choice_known = true;
            catalog_changed = false;
            ckbus_reregistered = false;
        }
        before_wait();
        tokio::select! {
            () = shared.shutdown.cancelled() => return,
            changed = async {
                catalog.wait_for(|value| ckbus_registration(value) != ckbus).await.is_ok()
            } => {
                if !changed { return; }
                ckbus = ckbus_registration(&catalog.borrow());
                catalog_changed = true;
                ckbus_reregistered = true;
            }
            changed = hub_updates.changed() => {
                if changed.is_err() { return; }
            }
            () = tokio::time::sleep_until(state_retry_at.unwrap_or(next_read)),
                if state_retry_at.is_some() || (is_self && (missing || unconfirmed)) => {}
        }
    }
}

pub(super) fn ckbus_target_pin(
    catalog: &CatalogWatchValue,
) -> Option<subc_control::RouteTargetPin> {
    catalog.as_ref()?.as_ref().ok()?.target_pin("ckbus")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReadyBus {
    registration: RouteTargetPin,
    role_revision: u64,
    leave: PendingHubLeave,
}

#[derive(Default)]
pub(super) struct BusReadiness(watch::Sender<Option<ReadyBus>>);

impl BusReadiness {
    pub(super) fn registration_changed(
        &self,
        previous: Option<&RouteTargetPin>,
        next: Option<&RouteTargetPin>,
    ) {
        if previous == next {
            return;
        }
        // A pinned proof may already have arrived from the next registration
        // by the time the catalog watch catches up with it.
        self.0.send_modify(|ready| {
            if ready
                .as_ref()
                .is_some_and(|proof| Some(&proof.registration) == previous)
            {
                *ready = None;
            }
        });
    }

    pub(super) fn record(
        shared: &Shared,
        registration: Option<&RouteTargetPin>,
        role_revision: u64,
        leave: &PendingHubLeave,
        own_hub_id: Option<&str>,
    ) {
        let Some(registration) = registration else {
            return;
        };
        let catalog = shared.catalog_tx.borrow();
        let current_registration = ckbus_target_pin(&catalog);
        shared.health.hub_bus_readiness.0.send_if_modified(|ready| {
            if own_hub_id != Some(leave.own_hub_id.as_str()) {
                if ready.as_ref().is_some_and(|proof| {
                    proof.role_revision == role_revision
                        && proof.leave == *leave
                        && &proof.registration == registration
                }) {
                    *ready = None;
                    return true;
                }
                return false;
            }
            let proof = ReadyBus {
                registration: registration.clone(),
                role_revision,
                leave: leave.clone(),
            };
            if ready.as_ref().is_some_and(|current| {
                current.role_revision > role_revision
                    || current == &proof
                    || (current.role_revision == role_revision
                        && current.leave == *leave
                        && Some(&current.registration) == current_registration.as_ref())
            }) {
                return false;
            }
            *ready = Some(proof);
            true
        });
    }
}

pub(crate) struct BusHubRead {
    pub(crate) role_revision: u64,
    pub(crate) body: Option<Value>,
}

fn ckbus_registration(
    catalog: &CatalogWatchValue,
) -> Option<Arc<crate::subc::ModulePhoneDeclaration>> {
    // The observation includes registration identity for every module, even
    // modules that declare no phone operations, so restarts wake the read too.
    catalog
        .as_ref()
        .and_then(|value| value.as_ref().ok())
        .and_then(|catalog| catalog.phone_declarations.get("ckbus"))
        .cloned()
}

impl RendezvousRuntime {
    pub(crate) fn own_fingerprint(&self) -> String {
        self.shared.keypair.public().fingerprint()
    }
    pub fn hub_read(&self) -> Result<Value, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        self.hub_projection(&self.hub_role()?, false)
    }

    pub(crate) fn hub_role(&self) -> Result<EffectiveHubRole, StoreError> {
        self.shared
            .store
            .hub_effective_role(&self.own_fingerprint())
    }

    pub(crate) fn hub_bus_read(&self, resume: bool) -> Result<BusHubRead, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        let role = self.hub_role()?;
        let row = |body| {
            Ok(BusHubRead {
                role_revision: role.role_revision,
                body,
            })
        };
        if let EffectiveHubChoice::Detached(hub) = &role.choice {
            if let Some(leave) = &hub.pending_leave {
                let catalog = self.shared.catalog_tx.borrow();
                let ready = self.shared.health.hub_bus_readiness.0.borrow();
                if !resume
                    || !ready.as_ref().is_some_and(|proof| {
                        proof.role_revision == role.role_revision
                            && &proof.leave == leave
                            && ckbus_target_pin(&catalog).as_ref() == Some(&proof.registration)
                    })
                {
                    return row(None);
                }
                // The bus must be able to return to its own hub even if this
                // computer is no longer in the account.
                let mut body = self.hub_projection(&role, false)?;
                body["hub"]["resume_hub_id"] = json!(leave.own_hub_id);
                return row(Some(body));
            }
            if !self.can_project_own_hub()? {
                return row(Some(json!({"hub": null})));
            }
        }
        row(Some(self.hub_projection(&role, false)?))
    }

    pub(crate) fn bus_ready_changes(&self) -> watch::Receiver<impl Clone + Send + Sync> {
        self.shared.health.hub_bus_readiness.0.subscribe()
    }

    pub(crate) async fn bus_registration_lost(&self) {
        let mut catalog = self.shared.catalog_tx.subscribe();
        let registration = catalog
            .wait_for(|value| ckbus_target_pin(value).is_some())
            .await
            .ok()
            .and_then(|value| ckbus_target_pin(&value));
        if let Some(registration) = registration {
            let _ = catalog
                .wait_for(|value| ckbus_target_pin(value).as_ref() != Some(&registration))
                .await;
        }
    }

    fn can_project_own_hub(&self) -> Result<bool, StoreError> {
        let own = self.shared.keypair.public();
        Ok(
            !self.router.transiently_tombstoned(own)
                && !self.shared.store.rdv_is_tombstoned(own)?,
        )
    }

    pub(crate) fn hub_account_display_name(
        &self,
        fingerprint: &str,
    ) -> Result<Option<String>, StoreError> {
        // The account device list name for a hub fingerprint, sanitized for
        // display. Returns None when the list does not name it, so callers
        // that must not fall back to the fingerprint can omit their member.
        Ok(self
            .shared
            .store
            .hub_registry_name(fingerprint)?
            .map(|name| fed_core::pairing::display_safe(&name)))
    }

    pub(super) fn hub_projection(
        &self,
        role: &EffectiveHubRole,
        include_unpaired: bool,
    ) -> Result<Value, StoreError> {
        let hub = match &role.choice {
            EffectiveHubChoice::Detached(hub) => {
                return Ok(crate::hub::role_body(
                    &hub.fingerprint,
                    &hub.generation,
                    hub.pin.as_ref(),
                    true,
                ));
            }
            EffectiveHubChoice::Shared(Some(hub)) => hub,
            EffectiveHubChoice::Shared(None) => return Ok(json!({"hub": null})),
        };
        let Some(fingerprint) = hub.choice.fingerprint.as_deref() else {
            return Ok(json!({"hub": null}));
        };
        let is_self = fingerprint == self.own_fingerprint();
        if is_self {
            if self.can_project_own_hub()? {
                return Ok(crate::hub::read_body(hub, true));
            }
            return Ok(json!({"hub": null}));
        }
        if hub.pin.is_none() && !include_unpaired {
            return Ok(json!({"hub": null}));
        }
        if !self.is_paired_computer(fingerprint)? {
            if include_unpaired {
                let name = self
                    .hub_account_display_name(fingerprint)?
                    .unwrap_or_else(|| fingerprint.to_owned());
                let reason = self.shared.store.hub_unpaired_reason(fingerprint)?;
                return Ok(json!({
                    "hub": null,
                    "unpaired_hub": {"fingerprint": fingerprint, "name": name, "reason": reason},
                }));
            }
            return Ok(json!({"hub": null}));
        }
        Ok(crate::hub::read_body(hub, false))
    }

    fn is_paired_computer(&self, fingerprint: &str) -> Result<bool, StoreError> {
        let verified_computer = |entry: &RosterEntry| {
            entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
        };
        let Some((key, _)) = self
            .shared
            .roster
            .entries()
            .into_iter()
            .find(|(key, entry)| key.fingerprint() == fingerprint && verified_computer(entry))
        else {
            return Ok(false);
        };
        Ok(!self.router.transiently_tombstoned(key)
            && !self.shared.store.rdv_is_tombstoned(key)?
            && self
                .shared
                .store
                .roster_entry(key)?
                .as_ref()
                .is_some_and(verified_computer))
    }

    /// The peer's dialable candidates for the leaf bridge's direct dial, best
    /// first: its profile address, then fresh stored and live rendezvous
    /// candidates.
    pub(super) fn peer_direct_candidates(
        &self,
        key: PublicKey,
    ) -> Result<Vec<DirectCandidate>, StoreError> {
        let mut fresh: Vec<_> = self
            .shared
            .store
            .rdv_candidates_with_timing(key)?
            .into_iter()
            .filter(|(candidate, received)| {
                dial::candidate_is_fresh(candidate, *received, unix_now_ms())
            })
            .map(|(candidate, _)| candidate)
            .collect();
        let mut sources = vec![CandidateSource::PersistedDiscovery; fresh.len()];
        if let Some(entry) = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            let now = tokio::time::Instant::now();
            for offer in &entry.hub_live_candidates {
                let age_ms = now
                    .saturating_duration_since(offer.received_at)
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64;
                if dial::candidate_is_fresh(&offer.candidate, 0, age_ms) {
                    fresh.push(offer.candidate.clone());
                    sources.push(CandidateSource::LiveOffer);
                }
            }
        }
        let mut direct = dial::plan_rendezvous_candidates(&fresh, &sources, true);
        if let Some(peer) = self.configured_peer(key) {
            direct.insert(
                0,
                DirectCandidate {
                    addr: peer.address,
                    kind: DirectCandidateKind::StaticProfile,
                    provenance: None,
                    source: CandidateSource::StaticProfile,
                },
            );
        }
        Ok(dial::filter_dialable_candidates(
            &CandidateSet { direct },
            true,
            None,
        ))
    }

    pub(crate) fn hub_can_set_self_unconfirmed(&self) -> Result<bool, StoreError> {
        self.shared
            .store
            .hub_can_set_self_unconfirmed(&self.own_fingerprint())
    }

    pub(crate) async fn hub_set_self_unconfirmed(
        &self,
        targeted: bool,
    ) -> subc_client_rs::HandlerOutcome {
        let runtime = self.clone();
        match crate::blocking::run_blocking("self hub choice publication", move || {
            let store = &runtime.shared.store;
            let outcome = if targeted {
                store.hub_set_self_unconfirmed_in_account(runtime.shared.keypair.public())?
            } else {
                Some(store.hub_set_self_unconfirmed(&runtime.own_fingerprint())?)
            };
            if outcome == Some(UnconfirmedSelfChoice::FirstChoice) {
                runtime.shared.health.own_record_sessions().record_changed();
            }
            Ok::<_, StoreError>(outcome)
        })
        .await
        {
            Ok(Ok(Some(
                UnconfirmedSelfChoice::AlreadySelected | UnconfirmedSelfChoice::FirstChoice,
            ))) => subc_client_rs::HandlerOutcome::Response(b"{}".to_vec()),
            Ok(Ok(None)) => super::hub_move::outside_account(),
            Ok(Ok(Some(UnconfirmedSelfChoice::ConfirmationRequired))) => crate::sharing::error(
                "fed_hub_confirmation_required",
                "A computer was paired. Confirm which one should be the main computer.",
            ),
            _ => crate::sharing::error(
                "fed_target_unavailable",
                "Couldn't save the main computer. Check it before you try again.",
            ),
        }
    }

    /// Choose the hub right after a pairing without asking again, if the store
    /// finds that the person's yes to the pairing covers it.
    ///
    /// At the safety level Locked nothing here goes without a question, because
    /// only the Alfonso app may change the hub then, and the question is what
    /// checks that.
    pub(crate) async fn hub_set_after_pairing(
        &self,
        fingerprint: String,
        holds: &Arc<dyn super::hub_move::MoveHolds>,
    ) -> subc_client_rs::HandlerOutcome {
        use super::hub_move::{not_covered, reader_turn};
        if self.shared.store.kept_yeses.locked().await {
            return not_covered();
        }
        let lookup = self.clone();
        let target = match crate::blocking::run_blocking("hub target lookup", move || {
            lookup.hub_target(Some(fingerprint))
        })
        .await
        {
            Ok(Ok(target)) => target,
            Ok(Err(refusal)) => return refusal,
            Err(_) => {
                return crate::sharing::error(
                    "fed_target_unavailable",
                    "Couldn't read the main computer. Try again.",
                )
            }
        };
        let _turn = match reader_turn(self, holds, false, target.fingerprint.as_deref()).await {
            Ok(turn) => turn,
            Err(answer) => return answer,
        };
        self.commit_target(target, true, move |store, own, peer| {
            use crate::hub::AfterPairingChoice;
            match store.hub_set_after_pairing(own, peer, unix_now_ms())? {
                AfterPairingChoice::AlreadySelected => Ok(Committed::Unchanged),
                AfterPairingChoice::Chosen => Ok(Committed::Changed),
                AfterPairingChoice::ConfirmationRequired => Ok(Committed::Refused(not_covered())),
            }
        })
        .await
    }

    pub(crate) fn hub_target(
        &self,
        fingerprint: Option<String>,
    ) -> Result<HubTarget, subc_client_rs::HandlerOutcome> {
        let own = self.shared.keypair.public();
        let Some(fingerprint) = fingerprint else {
            return Ok(HubTarget {
                fingerprint: None,
                name: String::new(),
                peer: None,
            });
        };
        if fingerprint == own.fingerprint() {
            let name = self
                .shared
                .store
                .rdv_own_registry_name(own)
                .ok()
                .flatten()
                .unwrap_or_else(session_preparation::hostname);
            return Ok(HubTarget {
                fingerprint: Some(fingerprint),
                name,
                peer: None,
            });
        }
        let (key, entry) = self
            .shared
            .roster
            .entries()
            .into_iter()
            .find(|(key, entry)| {
                key.fingerprint() == fingerprint
                    && entry.effective_verified()
                    && entry.device_class == Some(DeviceClass::Computer)
            })
            .ok_or_else(|| {
                crate::cause_reply::refused(
                    "fed_not_paired",
                    "The main computer must be a paired computer.",
                    fed_core::causes::not_paired(fed_core::causes::target(&fingerprint, None)),
                )
            })?;
        if self.router.transiently_tombstoned(key)
            || self.shared.store.rdv_is_tombstoned(key).map_err(|_| {
                crate::sharing::error(
                    "fed_target_unavailable",
                    "Couldn't check the list of removed devices. Try again.",
                )
            })?
        {
            return Err(crate::cause_reply::refused(
                "fed_not_paired",
                "The main computer must be a paired computer.",
                fed_core::causes::not_paired(fed_core::causes::target(&fingerprint, None)),
            ));
        }
        let started_with = || {
            let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            let (_, _, name) = peers.get(&key)?.admission.health.as_ref()?;
            Some(name.clone())
        };
        let name = self
            .paired_name(key)
            .or_else(started_with)
            .unwrap_or_else(|| fingerprint.clone());
        let cause_target = crate::cause_reply::paired_target(
            &self.shared.store,
            key,
            (name != fingerprint).then_some(name.as_str()),
        );
        Ok(HubTarget {
            fingerprint: Some(fingerprint),
            name,
            peer: Some(HubPeer {
                key,
                entry,
                cause_target,
            }),
        })
    }

    pub(crate) async fn hub_commit(
        &self,
        target: HubTarget,
        confirmed: bool,
    ) -> subc_client_rs::HandlerOutcome {
        let fingerprint = target.fingerprint.clone();
        self.commit_target(target, true, move |store, own, peer| {
            Ok(
                if store.write_hub_set(fingerprint.as_deref(), own, peer, confirmed)? {
                    Committed::Changed
                } else {
                    Committed::Refused(crate::sharing::error(
                        "fed_not_paired",
                        "hub is no longer paired",
                    ))
                },
            )
        })
        .await
    }

    /// Run `write` in step with the target computer's other publications.
    /// The legacy writer relies on the roster snapshot; an admission plan checks
    /// the choice and the specific pairing in its transaction instead.
    pub(super) async fn commit_target(
        &self,
        target: HubTarget,
        check_roster: bool,
        write: impl FnOnce(&FedStore, &str, Option<PublicKey>) -> Result<Committed, StoreError>
            + Send
            + 'static,
    ) -> subc_client_rs::HandlerOutcome {
        let runtime = self.clone();
        let peer = target.peer.as_ref().map(|peer| peer.key);
        let work = move || {
            if check_roster {
                if let Some(changed) = target.peer.filter(|peer| {
                    runtime.shared.roster.entry(peer.key).as_ref() != Some(&peer.entry)
                }) {
                    return pairing_changed(changed.cause_target);
                }
            }
            match write(&runtime.shared.store, &runtime.own_fingerprint(), peer) {
                Ok(committed) => {
                    if matches!(committed, Committed::Changed) {
                        runtime.shared.health.own_record_sessions().record_changed();
                    }
                    match committed {
                        Committed::Refused(refusal) => refusal,
                        Committed::Changed | Committed::Unchanged => {
                            subc_client_rs::HandlerOutcome::Response(b"{}".to_vec())
                        }
                    }
                }
                Err(_) => crate::sharing::error(
                    "fed_target_unavailable",
                    "Couldn't save the main computer. Check it before you try again.",
                ),
            }
        };
        let outcome = if let Some(peer) = peer {
            self.run_peer_publication(peer, "hub choice publication", work)
                .await
        } else {
            crate::blocking::run_blocking("hub choice publication", work).await
        };
        outcome.unwrap_or_else(|_| {
            crate::sharing::error(
                "fed_target_unavailable",
                "Couldn't save the main computer. Check it before you try again.",
            )
        })
    }
}
