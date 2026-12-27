use super::device_access::{self, AccessCatalog, AccessInput};
use super::*;
use crate::device_access::{self as model, Choice};
use crate::sharing::{Approval, Declarations, Grant, Share};
use crate::store::{DeviceAccessEdit, DeviceAccessWrite};

type Approvals = BTreeMap<(String, String), Approval>;
type AccessProfiles = HashMap<PublicKey, (String, Option<String>)>;

struct NamedShareInput {
    live: Vec<Grant>,
    unavailable: BTreeSet<String>,
    offered: Vec<Grant>,
    draining: Arc<BTreeSet<String>>,
}

struct AccessViews {
    live: Arc<AccessCatalog>,
    offered: Option<Arc<AccessCatalog>>,
}

impl AccessViews {
    fn new(local: &LocalCatalog, facts: model::Catalog) -> Self {
        let live = Arc::new(AccessCatalog {
            facts: Arc::new(facts),
            declarations: Arc::clone(&local.phone_declarations),
        });
        let declarations = local.offered_phone_declarations();
        let offered = (declarations != &live.declarations).then(|| {
            Arc::new(AccessCatalog {
                facts: Arc::new(device_access::offered_catalog_facts(local)),
                declarations: Arc::clone(declarations),
            })
        });
        Self { live, offered }
    }
}

#[derive(Default)]
struct RegistryState {
    declarations: BTreeMap<(String, String), Share>,
    offered_sharing: Option<Declarations>,
    draining_offer_modules: Arc<BTreeSet<String>>,
    peers: HashMap<PublicKey, (Weak<PeerAdmission>, Approvals)>,
    access_catalog: Arc<AccessCatalog>,
    offered_access_catalog: Option<Arc<AccessCatalog>>,
    device_choices: HashMap<PublicKey, Vec<Choice>>,
    /// Devices whose choices could not be read.
    access_retries: BTreeSet<PublicKey>,
    /// Devices whose switches could not be read. Until that works, none of them
    /// counts, and a computer hears "not ready" from every module that a switch can
    /// share: after "not shared" it could throw away what a switch let it keep.
    approval_retries: BTreeSet<PublicKey>,
    access_profiles: Option<AccessProfiles>,
    /// Modules in the installed catalog; `None` before the first install. Until
    /// a module appears here its switches are unknown, not off.
    catalog_modules: Option<BTreeSet<String>>,
    /// Modules with a valid `peer-sharing/v1` role. A declaration is
    /// authoritative even when it lists fewer shares or operations than before;
    /// a listed module without one has not told us its switches yet.
    declared_modules: BTreeSet<String>,
    #[cfg(test)]
    work_hooks: BTreeMap<&'static str, Box<dyn FnOnce() + Send>>,
}

/// Serializes declaration publication and switch writes. Admission locks never
/// perform store I/O; only their in-memory grant projections are replaced here.
#[derive(Clone)]
pub struct SharingRegistry(Arc<StdMutex<RegistryState>>, Arc<AccessSignals>);

struct AccessSignals {
    changed: watch::Sender<()>,
    retry_requested: Notify,
    by_device: StdMutex<HashMap<PublicKey, watch::Sender<()>>>,
}

impl Default for SharingRegistry {
    fn default() -> Self {
        Self(
            Arc::default(),
            Arc::new(AccessSignals {
                changed: watch::channel(()).0,
                retry_requested: Notify::new(),
                by_device: StdMutex::default(),
            }),
        )
    }
}

fn grants(declarations: &BTreeMap<(String, String), Share>, approvals: &Approvals) -> Vec<Grant> {
    declarations
        .iter()
        .filter_map(|((module, id), share)| {
            let approved = approvals.get(&(module.clone(), id.clone()))?;
            Some(Grant {
                module: module.clone(),
                peer_classes: share.effective_peer_classes(module),
                operations: approved.effective_operations(share),
            })
        })
        .collect()
}

/// One peer's share of the registry: the grants its approvals produce, and
/// the modules it has an approval for that cannot be judged yet because the
/// installed catalog does not list them or they have published no usable
/// declaration. Right after a restart a module may simply not have registered
/// again; answering its approved peers as if the switch were off would make
/// them discard what the switch let them keep. An `Off` approval is a definite
/// answer and never makes a module unavailable.
fn projection(state: &RegistryState, approvals: &Approvals) -> (Vec<Grant>, BTreeSet<String>) {
    let unavailable = approvals
        .iter()
        .filter(|(_, approval)| approval.enabled())
        .filter(|((module, share), _)| {
            let is_listed = state
                .catalog_modules
                .as_ref()
                .is_some_and(|modules| modules.contains(module));
            // An older version of these modules is listed without the automatic
            // share, for good. That is an answer, unlike a module that isn't
            // there at all.
            let may_lack_it = matches!(
                (module.as_str(), share.as_str()),
                crate::sharing::HUB_MOVE_SHARE
                    | crate::sharing::ALFONSO_COORDINATION_SHARE
                    | crate::sharing::SPENDING_FIGURES_SHARE
                    | crate::sharing::BACKUP_JOIN_SHARE
            );
            !is_listed || (!may_lack_it && !state.declared_modules.contains(module))
        })
        .map(|((module, _), _)| module.clone())
        .collect();
    (grants(&state.declarations, approvals), unavailable)
}

impl SharingRegistry {
    pub(super) fn subscribe_declared_operations(&self) -> watch::Receiver<()> {
        self.1.changed.subscribe()
    }

    pub(super) fn notify_device_access_change(&self) {
        self.1.changed.send_replace(());
    }

    pub(super) fn subscribe_device_access(&self, peer: PublicKey) -> watch::Receiver<()> {
        // Watch registration must not wait on the registry lock used during
        // store operations. Keep only the keys with live receivers here.
        let mut senders = self.1.by_device.lock().unwrap_or_else(|p| p.into_inner());
        senders.retain(|_, sender| sender.receiver_count() != 0);
        senders
            .entry(peer)
            .or_insert_with(|| watch::channel(()).0)
            .subscribe()
    }

    pub(super) fn notify_device_access_change_for(&self, peer: PublicKey) {
        if let Some(sender) = self
            .1
            .by_device
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
        {
            sender.send_replace(());
        }
    }

    #[cfg(test)]
    pub(super) fn install_access_catalog(&self, local: &LocalCatalog) {
        self.install_access_catalog_with_facts(local, device_access::catalog_facts(local));
    }

    #[cfg(test)]
    pub(super) fn install_access_catalog_with_facts(
        &self,
        local: &LocalCatalog,
        facts: model::Catalog,
    ) {
        self.publish_catalog_inputs(None, Some(AccessViews::new(local, facts)));
    }

    pub(super) fn access_catalog(&self) -> Arc<AccessCatalog> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            state
                .offered_access_catalog
                .as_ref()
                .unwrap_or(&state.access_catalog),
        )
    }

    /// Show the names and permission groups of this policy. A device in `held_up`
    /// still has the permissions of its previous group, so that group stays shown.
    pub(super) fn publish_access_profiles(
        &self,
        profile: &Profile,
        startup: &Profile,
        held_up: &[&Peer],
    ) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let shown = profile
            .peers
            .iter()
            .map(|peer| {
                let key = peer.public_key;
                let group = if held_up.iter().any(|held_up| held_up.public_key == key) {
                    state
                        .access_profile(key, startup)
                        .and_then(|(_, group)| group)
                } else {
                    peer.expose_profile.clone()
                };
                (key, (peer.name.clone(), group))
            })
            .collect();
        state.access_profiles = Some(shown);
        drop(state);
        self.notify_device_access_change();
    }

    pub(super) fn access_profile(
        &self,
        peer: PublicKey,
        startup: &Profile,
    ) -> Option<(String, Option<String>)> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .access_profile(peer, startup)
    }

    pub(super) fn device_access_modules(
        &self,
        store: &FedStore,
        peer: PublicKey,
        class: DeviceClass,
        level: ProofLevel,
        profile: &[ExposeEntry],
    ) -> Result<Vec<model::ModuleRow>, StoreError> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let Some(choices) = store.device_access_choices(peer)? else {
            return Ok(Vec::new());
        };
        let universe = state.offered_access().universe(class, level, profile);
        Ok(model::evaluate(&universe, &choices.choices).modules())
    }

    pub(super) fn edit_device_access(
        &self,
        store: &FedStore,
        peer: PublicKey,
        choices: &crate::store::DeviceAccessChoices,
        request_id: &str,
        prepare: impl FnOnce(&AccessCatalog, &[Choice]) -> Option<(DeviceAccessEdit, Vec<u8>)>,
    ) -> Result<DeviceAccessWrite, StoreError> {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let result = store.device_access_edit(
            peer,
            &choices.pairing_id,
            choices.revision,
            request_id,
            unix_now_ms(),
            |previous| prepare(&state.access_catalog, previous),
        )?;
        if let DeviceAccessWrite::Saved {
            choices: updated, ..
        } = &result
        {
            let changed = state.device_choices.get(&peer) != Some(&updated.choices)
                || updated.revision != choices.revision;
            state.device_choices.insert(peer, updated.choices.clone());
            let recovered = state.access_retries.remove(&peer);
            if let Some(admission) = state
                .peers
                .get(&peer)
                .and_then(|(admission, _)| admission.upgrade())
            {
                admission.set_access_input(state.access_input(peer));
            }
            if changed || recovered {
                self.notify_device_access_change_for(peer);
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn catalog(&self, store: &FedStore, declarations: &Declarations) {
        self.catalog_with_offers(store, declarations, None);
    }

    #[cfg(test)]
    pub(crate) fn catalog_with_offers(
        &self,
        store: &FedStore,
        declarations: &Declarations,
        offers: Option<&crate::subc::CatalogDrainOffers>,
    ) {
        self.publish_catalog_inputs(Some((store, declarations, offers)), None);
    }

    pub(super) fn install_catalog(
        &self,
        store: &FedStore,
        local: &LocalCatalog,
        sharing_changed: bool,
    ) {
        self.publish_catalog_inputs(
            sharing_changed.then_some((store, &local.sharing, local.drain_offers.as_ref())),
            Some(AccessViews::new(local, device_access::catalog_facts(local))),
        );
        self.record_group_members(store);
    }

    /// Note which operations the groups have now that a person switched off, for every
    /// device. A later catalog can have moved them.
    fn record_group_members(&self, store: &FedStore) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let devices: Vec<_> = state.device_choices.keys().copied().collect();
        for key in devices {
            if let Err(error) = state.record_group_members(store, key) {
                tracing::warn!(target: "runtime", %error,
                    "could not save which operations belong to a group that is switched off for a device; trying again soon");
                if state.access_retries.insert(key) {
                    self.1.retry_requested.notify_one();
                }
            }
        }
    }

    fn publish_catalog_inputs(
        &self,
        sharing: Option<(
            &FedStore,
            &Declarations,
            Option<&crate::subc::CatalogDrainOffers>,
        )>,
        access: Option<AccessViews>,
    ) {
        #[cfg(test)]
        if sharing.is_some() {
            self.run_work_hook("catalog");
        }
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, declarations, offers)) = sharing {
            state.declarations = declarations.shares.clone();
            state.catalog_modules = Some(declarations.modules.clone());
            state.declared_modules = declarations.declared.clone();
            state.offered_sharing = offers.map(|offers| offers.sharing.clone());
            state.draining_offer_modules =
                offers.map_or_else(Arc::default, |offers| Arc::clone(&offers.modules));
        }
        let mut access_changed = false;
        let mut display_changed = false;
        if let Some(AccessViews { live, offered }) = access {
            access_changed =
                state.access_catalog != live || state.offered_access_catalog != offered;
            display_changed = state.offered_access() != offered.as_deref().unwrap_or(&live);
            if access_changed {
                state.access_catalog = live;
                state.offered_access_catalog = offered;
            }
        }
        if sharing.is_some() || access_changed {
            for (key, (admission, approvals)) in &state.peers {
                if let Some(admission) = admission.upgrade() {
                    // A reevaluation must not observe the raw declaration being
                    // withdrawn before it can recognize that the module is draining.
                    admission.set_catalog_inputs(
                        sharing
                            .is_some()
                            .then(|| state.named_share_input(*key, &admission, approvals)),
                        access_changed.then(|| state.access_input(*key)),
                    );
                }
            }
        }
        if let Some((store, declarations, offers)) = sharing {
            store.management_signals.set_automatic_shares(
                offers
                    .map_or(declarations, |offers| &offers.sharing)
                    .automatic_share_display(),
            );
        }
        if display_changed {
            self.notify_device_access_change();
        }
    }

    pub(super) fn register(
        &self,
        store: &FedStore,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
    ) -> Result<(), StoreError> {
        #[cfg(test)]
        self.run_work_hook("register");
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let approvals = store.sharing_approvals(peer);
        let choices = store.device_access_choices(peer);
        // A re-pair may have replaced every switch. A failed reload must not
        // retain authority from the previous pairing while trust is published.
        let loaded = approvals.as_ref().cloned().unwrap_or_default();
        if approvals.is_ok() {
            state.approval_retries.remove(&peer);
        } else if state.approval_retries.insert(peer) {
            self.1.retry_requested.notify_one();
        }
        match choices.as_ref() {
            Ok(Some(choices)) => {
                state.device_choices.insert(peer, choices.choices.clone());
                state.access_retries.remove(&peer);
                if state.record_group_members(store, peer).is_err()
                    && state.access_retries.insert(peer)
                {
                    self.1.retry_requested.notify_one();
                }
            }
            _ => {
                state.device_choices.remove(&peer);
                if choices.is_err()
                    || device_access::layered(
                        admission
                            .roster_entry()
                            .and_then(|entry| entry.device_class),
                    )
                {
                    if state.access_retries.insert(peer) {
                        self.1.retry_requested.notify_one();
                    }
                } else {
                    state.access_retries.remove(&peer);
                }
            }
        }
        admission.set_catalog_inputs(
            Some(state.named_share_input(peer, admission, &loaded)),
            Some(state.access_input(peer)),
        );
        state
            .peers
            .insert(peer, (Arc::downgrade(admission), loaded));
        self.notify_device_access_change_for(peer);
        approvals.and(choices).map(|_| ())
    }

    pub(super) fn needs_access_retry(&self) -> bool {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        !state.access_retries.is_empty() || !state.approval_retries.is_empty()
    }

    pub(super) async fn access_retry_requested(&self) {
        self.1.retry_requested.notified().await;
    }

    pub(super) fn retry_pending_access(&self, store: &FedStore) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        self.retry_approvals(&mut state, store);
        let pending: Vec<_> = state.access_retries.iter().copied().collect();
        for key in pending {
            let Some(admission) = state
                .peers
                .get(&key)
                .and_then(|(admission, _)| admission.upgrade())
            else {
                state.access_retries.remove(&key);
                continue;
            };
            // Read the roster after the choices so a newer pairing cannot
            // supply switches to the session still using the previous roster.
            let current = store
                .device_access_choices(key)
                .and_then(|choices| Ok((choices, store.roster_entry(key)?)));
            match current {
                Ok((Some(choices), roster)) if roster == admission.roster_entry() => {
                    state.device_choices.insert(key, choices.choices);
                    match state.record_group_members(store, key) {
                        Ok(()) => {
                            state.access_retries.remove(&key);
                        }
                        Err(error) => {
                            tracing::warn!(target: "runtime", %error, "could not retry saving which operations belong to a group that is switched off for a device")
                        }
                    }
                    admission.set_access_input(state.access_input(key));
                    self.notify_device_access_change_for(key);
                }
                Ok(_) => {
                    if !device_access::layered(
                        admission
                            .roster_entry()
                            .and_then(|entry| entry.device_class),
                    ) {
                        state.access_retries.remove(&key);
                    }
                }
                Err(error) => {
                    tracing::warn!(target: "runtime", %error, "could not retry loading device access choices")
                }
            }
        }
    }

    fn retry_approvals(&self, state: &mut RegistryState, store: &FedStore) {
        let pending: Vec<_> = state.approval_retries.iter().copied().collect();
        for key in pending {
            let Some(admission) = state
                .peers
                .get(&key)
                .and_then(|(admission, _)| admission.upgrade())
            else {
                state.approval_retries.remove(&key);
                continue;
            };
            // Read the roster after the switches, so that those of a newer pairing
            // don't count for a session that still uses the previous one.
            let current = store
                .sharing_approvals(key)
                .and_then(|approvals| Ok((approvals, store.roster_entry(key)?)));
            match current {
                Ok((approvals, roster)) if roster == admission.roster_entry() => {
                    state.approval_retries.remove(&key);
                    let shares = state.named_share_input(key, &admission, &approvals);
                    admission.set_catalog_inputs(Some(shares), None);
                    state
                        .peers
                        .insert(key, (Arc::downgrade(&admission), approvals));
                    self.notify_device_access_change_for(key);
                }
                // It isn't paired any more. A new pairing reads them again.
                Ok((_, None)) => {
                    state.approval_retries.remove(&key);
                }
                // The newer pairing is about to be published.
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(target: "runtime", %error, "could not retry loading sharing approvals")
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn set_work_hook(&self, label: &'static str, hook: impl FnOnce() + Send + 'static) {
        self.0
            .lock()
            .unwrap()
            .work_hooks
            .insert(label, Box::new(hook));
    }

    #[cfg(test)]
    fn run_work_hook(&self, label: &'static str) {
        let hook = self.0.lock().unwrap().work_hooks.remove(label);
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(super) fn inventory_switches(
        &self,
        store: &FedStore,
        peers: impl Iterator<Item = (PublicKey, DeviceClass)>,
    ) -> Result<HashMap<PublicKey, Vec<serde_json::Value>>, StoreError> {
        // The inventory is a display snapshot, not an authority check. Copy
        // the declarations once so the SQL read cannot delay their publication.
        let declarations = self
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .offered_shares()
            .clone();
        let eligible: Vec<_> = peers
            .filter(|(_, class)| {
                declarations
                    .iter()
                    .any(|((module, _), share)| share.allows_class(module, class.as_str()))
            })
            .collect();
        let keys: Vec<_> = eligible.iter().map(|(key, _)| *key).collect();
        let approvals = store.sharing_approvals_many(&keys)?;
        let empty = BTreeMap::new();
        Ok(eligible.into_iter().map(|(peer, class)| {
            let switches = Self::project(&declarations, approvals.get(&peer).unwrap_or(&empty), Some(class), |module, id, share, approved| {
                Some(serde_json::json!({"module": module, "share": id, "label": share.label,
                    "enabled": approved.is_some_and(Approval::enabled), "needs_review": approved.is_some_and(|approval| approval.needs_review(share))}))
            });
            (peer, switches)
        }).collect())
    }

    /// The caller module's switches for one peer, or `None` while the installed
    /// catalog does not list that module. Right after a restart the first
    /// catalog may not be installed, or may predate the module's registration;
    /// answering an empty list then would read as "every switch is off" and
    /// the vault would revoke the grants it built from them.
    pub(crate) fn module_switches(
        &self,
        approvals: &crate::store::SharingApprovals,
        class: Option<DeviceClass>,
        caller_module: &str,
    ) -> Option<Vec<crate::paired_devices_read::PairedShare>> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let offered_modules = state
            .offered_sharing
            .as_ref()
            .map(|offers| &offers.modules)
            .or(state.catalog_modules.as_ref());
        if !offered_modules.is_some_and(|modules| modules.contains(caller_module)) {
            return None;
        }
        Some(Self::project(
            state.offered_shares(),
            approvals,
            class,
            |module, id, share, approved| {
                (module == caller_module).then(|| crate::paired_devices_read::PairedShare {
                    share: id.to_string(),
                    // The vault reconciles authority, not the operator's approval
                    // indicator: use the same effective operations as dispatch grants.
                    enabled: approved
                        .is_some_and(|approval| !approval.effective_operations(share).is_empty()),
                })
            },
        ))
    }

    fn project<T>(
        declarations: &BTreeMap<(String, String), Share>,
        approvals: &crate::store::SharingApprovals,
        class: Option<DeviceClass>,
        mut project: impl FnMut(&str, &str, &Share, Option<&Approval>) -> Option<T>,
    ) -> Vec<T> {
        declarations
            .iter()
            .filter(|((module, _), share)| {
                class.is_some_and(|class| share.allows_class(module, class.as_str()))
            })
            .filter_map(|((module, id), share)| {
                let approved = approvals.get(&(module.clone(), id.clone()));
                project(module, id, share, approved)
            })
            .collect()
    }
}

impl RegistryState {
    fn access_profile(
        &self,
        peer: PublicKey,
        startup: &Profile,
    ) -> Option<(String, Option<String>)> {
        match &self.access_profiles {
            Some(profiles) => profiles.get(&peer).cloned(),
            None => startup
                .peer_by_key(&peer)
                .map(|peer| (peer.name.clone(), peer.expose_profile.clone())),
        }
    }

    /// Add what the groups that a device's choices switched have in this catalog to those
    /// choices, as far as they still need it.
    /// That changes nothing for the device now, so its revision stays.
    fn record_group_members(&mut self, store: &FedStore, key: PublicKey) -> Result<(), StoreError> {
        let Some(before) = self.device_choices.get(&key) else {
            return Ok(());
        };
        let mut after = before.clone();
        if model::record_group_members(&self.access_catalog.facts, &mut after)
            && store.device_access_record_members(key, before, &after)?
        {
            let admission = self.peers.get(&key);
            if let Some(admission) = admission.and_then(|(admission, _)| admission.upgrade()) {
                admission.record_group_members(before, &after);
            }
            self.device_choices.insert(key, after);
        }
        Ok(())
    }

    fn offered_access(&self) -> &AccessCatalog {
        self.offered_access_catalog
            .as_deref()
            .unwrap_or(&self.access_catalog)
    }

    fn offered_shares(&self) -> &BTreeMap<(String, String), Share> {
        self.offered_sharing
            .as_ref()
            .map_or(&self.declarations, |offers| &offers.shares)
    }

    fn named_share_input(
        &self,
        peer: PublicKey,
        admission: &PeerAdmission,
        approvals: &Approvals,
    ) -> NamedShareInput {
        let (live, mut unavailable) = projection(self, approvals);
        let class = admission
            .roster_entry()
            .and_then(|entry| entry.device_class);
        // Switches don't share anything with a phone or an app.
        if self.approval_retries.contains(&peer) && !device_access::layered(class) {
            let automatic = crate::sharing::AUTOMATIC_SHARES.iter();
            unavailable.extend(automatic.map(|share| share.module.to_owned()));
            unavailable.extend(self.declarations.keys().map(|(module, _)| module.clone()));
        }
        let offered = self
            .offered_sharing
            .as_ref()
            .map_or_else(|| live.clone(), |offers| grants(&offers.shares, approvals));
        NamedShareInput {
            live,
            unavailable,
            offered,
            draining: Arc::clone(&self.draining_offer_modules),
        }
    }

    fn access_input(&self, key: PublicKey) -> Option<AccessInput> {
        Some(AccessInput {
            catalog: Arc::clone(&self.access_catalog),
            offered_catalog: self.offered_access_catalog.clone(),
            choices: self.device_choices.get(&key)?.clone(),
        })
    }
}

impl PeerAdmission {
    /// Take longer lists of what a group had when it was switched. They change nothing
    /// for the catalog that this device has now, so its calls and offers stay as they are.
    fn record_group_members(&self, before: &[Choice], after: &[Choice]) {
        let mut state = self.lock_state();
        if let Some(input) = &mut state.device_access {
            if input.choices == before {
                input.choices = after.to_vec();
            }
        }
    }

    fn set_access_input(&self, input: Option<AccessInput>) {
        self.set_catalog_inputs(None, Some(input));
    }

    fn replace_access_input_locked(
        state: &mut PeerAdmissionState,
        input: Option<AccessInput>,
    ) -> (bool, bool) {
        if state.device_access == input {
            return (false, false);
        }
        let offers_changed = match (&state.device_access, &input) {
            (Some(old), Some(next)) if old.choices == next.choices => {
                Self::access_catalog_changed_locked(
                    state,
                    old.offered(),
                    next.offered(),
                    &next.choices,
                    Self::proof_level_locked(state),
                )
            }
            _ => true,
        };
        (
            Self::refresh_access_input_locked(state, input),
            offers_changed,
        )
    }

    fn advance_catalog_authority_locked(
        state: &mut PeerAdmissionState,
        live_changed: bool,
        offers: bool,
        before: grants::GrantsBefore,
    ) {
        let live = if live_changed {
            state.capability_generation.checked_add(1)
        } else {
            Some(state.capability_generation)
        };
        let offers = if offers {
            state.offer_capability_generation.checked_add(1)
        } else {
            Some(state.offer_capability_generation)
        };
        if let (Some(live), Some(offers)) = (live, offers) {
            state.capability_generation = live;
            state.offer_capability_generation = offers;
            if live_changed {
                Self::record_grant_change_locked(state, before);
            }
        } else {
            Self::close_locked(state, "capability generation exhausted");
        }
    }

    fn set_catalog_inputs(
        &self,
        shares: Option<NamedShareInput>,
        access: Option<Option<AccessInput>>,
    ) {
        let mut state = self.lock_state();
        let before = Self::grants_before_change_locked(&mut state);
        let (mut live_changed, mut offers_changed) = access.map_or((false, false), |input| {
            Self::replace_access_input_locked(&mut state, input)
        });
        let mut drain_changed = false;
        if let Some(NamedShareInput {
            live,
            unavailable,
            offered,
            draining,
        }) = shares
        {
            live_changed |= state.named_shares != live || *state.unavailable_modules != unavailable;
            offers_changed |= state.offered_named_shares != offered;
            drain_changed = state.draining_offer_modules != draining;
            state.named_shares = live;
            state.unavailable_modules = Arc::new(unavailable);
            state.offered_named_shares = offered;
            state.draining_offer_modules = draining;
        }
        if live_changed || offers_changed || drain_changed {
            Self::advance_catalog_authority_locked(
                &mut state,
                live_changed,
                offers_changed,
                before,
            );
            drop(state);
            self.publish_authority_change();
        }
    }

    pub(super) fn sharing_exposure_locked(
        state: &PeerAdmissionState,
    ) -> (Arc<[ExposeEntry]>, Option<Arc<[ExposeEntry]>>) {
        Self::sharing_exposure_for(state, &state.named_shares)
    }

    pub(super) fn offered_sharing_exposure_locked(
        state: &PeerAdmissionState,
    ) -> (Arc<[ExposeEntry]>, Option<Arc<[ExposeEntry]>>) {
        Self::sharing_exposure_for(state, &state.offered_named_shares)
    }

    fn sharing_exposure_for(
        state: &PeerAdmissionState,
        shares: &[Grant],
    ) -> (Arc<[ExposeEntry]>, Option<Arc<[ExposeEntry]>>) {
        let class = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class);
        let added = if device_access::layered(class) {
            Vec::new()
        } else {
            crate::sharing::exposure(shares, class)
        };
        if added.is_empty() {
            return (
                state.static_expose.clone(),
                state.org_grant_exposure.clone(),
            );
        }
        // Keep the existing org-grant/static fallback rule. Named switches add
        // authority independently; they do not replace either source's contents.
        let mut effective = state
            .org_grant_exposure
            .as_deref()
            .unwrap_or(&state.static_expose)
            .to_vec();
        effective.extend(added);
        if state.org_grant_exposure.is_some() {
            (state.static_expose.clone(), Some(effective.into()))
        } else {
            (effective.into(), None)
        }
    }
}

#[derive(Clone)]
pub(crate) struct SharingTarget {
    pub peer: PublicKey,
    pub name: String,
    pub module: String,
    pub share: Share,
    roster: RosterEntry,
    ceremony_counter: i64,
    cause_target: fed_core::causes::Value,
}

fn pairing_changed(target: fed_core::causes::Value) -> subc_client_rs::HandlerOutcome {
    crate::cause_reply::refused(
        "fed_not_paired",
        "pairing changed during confirmation",
        fed_core::causes::pairing_changed_meanwhile(target),
    )
}

impl RendezvousRuntime {
    /// The switch a request names, with the pairing it applies to. Turning a
    /// share on needs a running module that declares it for this device's
    /// class. Turning one off only takes access away, so it also works for a
    /// share still shown while its module restarts, or saved for this device
    /// earlier.
    pub(crate) fn sharing_target(
        &self,
        fingerprint: &str,
        module: &str,
        id: &str,
        enabled: bool,
    ) -> Result<SharingTarget, subc_client_rs::HandlerOutcome> {
        #[cfg(test)]
        self.shared.sharing.run_work_hook("target");
        let (peer, roster) = self
            .shared
            .roster
            .entries()
            .into_iter()
            .find(|(key, _)| key.fingerprint() == fingerprint)
            .filter(|(key, _)| *key != self.shared.keypair.public())
            .ok_or_else(|| {
                if fed_core::frame::valid_machine_id(fingerprint) {
                    crate::cause_reply::refused(
                        "fed_not_paired",
                        "device is not paired",
                        fed_core::causes::not_paired(fed_core::causes::target(fingerprint, None)),
                    )
                } else {
                    crate::sharing::error("fed_not_paired", "device is not paired")
                }
            })?;
        let (_, ceremony_counter) = self
            .shared
            .store
            .sharing_pairing_coordinates(peer)
            .map_err(|_| {
                crate::sharing::error("fed_target_unavailable", "could not read sharing switch")
            })?
            .filter(|(version, _)| *version == roster.roster_version)
            .ok_or_else(|| {
                pairing_changed(crate::cause_reply::paired_target(
                    &self.shared.store,
                    peer,
                    self.paired_name(peer).as_deref(),
                ))
            })?;
        let key = (module.to_owned(), id.to_owned());
        let saved = !enabled
            && self
                .shared
                .store
                .sharing_approvals(peer)
                .map_err(|_| {
                    crate::sharing::error("fed_target_unavailable", "could not read sharing switch")
                })?
                .contains_key(&key);
        let state = self
            .shared
            .sharing
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let share = if enabled {
            state
                .declarations
                .get(&key)
                .filter(|share| {
                    roster
                        .device_class
                        .is_some_and(|class| share.allows_class(module, class.as_str()))
                })
                .cloned()
        } else {
            let shown = state
                .offered_shares()
                .get(&key)
                .or_else(|| state.declarations.get(&key));
            // A saved share may have no declaration left to describe it. Its
            // name is all that turning it off needs.
            shown.cloned().or_else(|| {
                saved.then(|| Share {
                    id: id.into(),
                    label: id.into(),
                    description: None,
                    operations: BTreeSet::new(),
                    peer_classes: BTreeSet::new(),
                })
            })
        }
        .ok_or_else(|| {
            crate::cause_reply::refused(
                "fed_bad_request",
                "share is not available for this device",
                fed_core::causes::sharing_switch_gone(),
            )
        })?;
        drop(state);
        let started_with = || {
            let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
            let (_, _, name) = peers.get(&peer)?.admission.health.as_ref()?;
            Some(name.clone())
        };
        let name = self
            .paired_name(peer)
            .or_else(started_with)
            .unwrap_or_else(|| fingerprint.into());
        let cause_target = crate::cause_reply::paired_target(
            &self.shared.store,
            peer,
            (name != fingerprint).then_some(name.as_str()),
        );
        Ok(SharingTarget {
            peer,
            name,
            module: module.into(),
            share,
            roster,
            ceremony_counter,
            cause_target,
        })
    }

    pub(crate) async fn sharing_commit_async(
        &self,
        target: SharingTarget,
        enabled: bool,
    ) -> Result<Result<(), subc_client_rs::HandlerOutcome>, crate::blocking::BlockingTaskFailed>
    {
        let peer = target.peer;
        let runtime = self.clone();
        self.run_peer_publication(peer, "sharing approval publication", move || {
            runtime.sharing_commit(target, enabled)
        })
        .await
    }

    pub(crate) fn sharing_commit(
        &self,
        target: SharingTarget,
        enabled: bool,
    ) -> Result<(), subc_client_rs::HandlerOutcome> {
        let mut state = self
            .shared
            .sharing
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self.shared.roster.entry(target.peer).as_ref() != Some(&target.roster) {
            return Err(pairing_changed(target.cause_target));
        }
        if enabled
            && state
                .declarations
                .get(&(target.module.clone(), target.share.id.clone()))
                != Some(&target.share)
        {
            return Err(crate::cause_reply::refused(
                "fed_bad_request",
                "share changed during confirmation; approve it again",
                fed_core::causes::sharing_switch_gone(),
            ));
        }
        let saved = self
            .shared
            .store
            .sharing_set_if_current(
                target.peer,
                (target.roster.roster_version, target.ceremony_counter),
                &target.module,
                &target.share.id,
                enabled.then_some(&target.share.operations),
            )
            .map_err(|_| {
                crate::sharing::error("fed_target_unavailable", "could not save sharing switch")
            })?;
        match saved {
            crate::store::SharingWrite::Saved => {}
            crate::store::SharingWrite::PairingChanged => {
                return Err(pairing_changed(target.cause_target))
            }
            crate::store::SharingWrite::NoPeer => {
                return Err(crate::cause_reply::refused(
                    "fed_not_paired",
                    "device is no longer paired",
                    fed_core::causes::not_paired(fed_core::causes::target(
                        &target.peer.fingerprint(),
                        None,
                    )),
                ))
            }
        }
        // Mutate cached approval only after the durable write succeeds.
        if let Some((admission, approvals)) = state.peers.get_mut(&target.peer) {
            let key = (target.module, target.share.id.clone());
            if enabled {
                let approval = Approval::on(&key.0, &target.share);
                approvals.insert(key, approval);
            } else {
                approvals.insert(key, Approval::Off);
            }
            let admission = admission.upgrade();
            let approvals = approvals.clone();
            if let Some(admission) = admission {
                let shares = state.named_share_input(target.peer, &admission, &approvals);
                admission.set_catalog_inputs(Some(shares), None);
            }
        }
        Ok(())
    }
}
