use super::device_access::{self, AccessCatalog, AccessInput};
use super::*;
use crate::device_access::{self as model, Choice};
use crate::sharing::{Approval, Declarations, Grant, Share};
use crate::store::{DeviceAccessEdit, DeviceAccessWrite};

type Approvals = BTreeMap<(String, String), Approval>;
type AccessProfiles = HashMap<PublicKey, (String, Option<String>)>;

#[derive(Default)]
struct RegistryState {
    declarations: BTreeMap<(String, String), Share>,
    peers: HashMap<PublicKey, (Weak<PeerAdmission>, Approvals)>,
    access_catalog: Arc<AccessCatalog>,
    device_choices: HashMap<PublicKey, Vec<Choice>>,
    access_retries: BTreeSet<PublicKey>,
    access_profiles: Option<AccessProfiles>,
    builtin_retired: Option<bool>,
    builtin_retirement_seen: bool,
    /// Modules listed by the last successfully installed catalog; `None`
    /// before the first install or after a failed one. Until a module appears
    /// here its switches are unknown, not off.
    catalog_modules: Option<BTreeSet<String>>,
    /// Modules in that catalog with a usable sharing declaration: a valid
    /// `peer-sharing/v1` role, or the vault's built-in declaration while it is
    /// still live and grants something. A declaration is authoritative even
    /// when it lists fewer shares or operations than before; a listed module
    /// without one has not told us its switches yet.
    declared_modules: BTreeSet<String>,
    /// The last install failed and left the fail-closed projection. The next
    /// catalog poll installs again even when the daemon generation is the same.
    install_failed: bool,
    #[cfg(test)]
    work_hooks: BTreeMap<&'static str, Box<dyn FnOnce() + Send>>,
}

/// Serializes declaration publication and switch writes. Admission locks never
/// perform store I/O; only their in-memory grant projections are replaced here.
#[derive(Clone)]
pub struct SharingRegistry(Arc<StdMutex<RegistryState>>, Arc<watch::Sender<()>>);

impl Default for SharingRegistry {
    fn default() -> Self {
        Self(Arc::default(), Arc::new(watch::channel(()).0))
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
        // The hub move status read is inert on older Entorhinal catalogs; its
        // automatic approval must not make the whole module report "not ready".
        .filter(|((module, share), _)| {
            (module.as_str(), share.as_str()) != crate::sharing::HUB_MOVE_SHARE
        })
        .map(|((module, _), _)| module)
        .filter(|module| {
            !state
                .catalog_modules
                .as_ref()
                .is_some_and(|modules| modules.contains(*module))
                || !state.declared_modules.contains(*module)
        })
        .cloned()
        .collect();
    (grants(&state.declarations, approvals), unavailable)
}

impl SharingRegistry {
    pub(super) fn subscribe_declared_operations(&self) -> watch::Receiver<()> {
        self.1.subscribe()
    }

    pub(super) fn notify_device_access_change(&self) {
        self.1.send_replace(());
    }

    pub(super) fn install_access_catalog(&self, local: &LocalCatalog) {
        self.install_access_catalog_with_facts(local, device_access::catalog_facts(local));
    }

    pub(super) fn install_access_catalog_with_facts(
        &self,
        local: &LocalCatalog,
        facts: model::Catalog,
    ) {
        let next = AccessCatalog {
            facts: Arc::new(facts),
            declarations: Arc::clone(&local.phone_declarations),
        };
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if *state.access_catalog == next {
            return;
        }
        state.access_catalog = Arc::new(next);
        for (key, (admission, _)) in &state.peers {
            if let Some(admission) = admission.upgrade() {
                admission.set_access_input(state.access_input(*key));
            }
        }
        self.notify_device_access_change();
    }

    pub(super) fn access_catalog(&self) -> Arc<AccessCatalog> {
        Arc::clone(
            &self
                .0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .access_catalog,
        )
    }

    pub(super) fn publish_access_profiles(&self, profile: &Profile) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .access_profiles = Some(
            profile
                .peers
                .iter()
                .map(|peer| {
                    (
                        peer.public_key,
                        (peer.name.clone(), peer.expose_profile.clone()),
                    )
                })
                .collect(),
        );
        self.notify_device_access_change();
    }

    pub(super) fn access_profile(
        &self,
        peer: PublicKey,
        startup: &Profile,
    ) -> Option<(String, Option<String>)> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        match &state.access_profiles {
            Some(profiles) => profiles.get(&peer).cloned(),
            None => startup
                .peer_by_key(&peer)
                .map(|peer| (peer.name.clone(), peer.expose_profile.clone())),
        }
    }

    pub(super) fn device_access_modules(
        &self,
        store: &FedStore,
        peer: PublicKey,
        class: DeviceClass,
        release_phone: bool,
        profile: &[ExposeEntry],
    ) -> Result<Vec<model::ModuleRow>, StoreError> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let Some(choices) = store.device_access_choices(peer)? else {
            return Ok(Vec::new());
        };
        let universe = state.access_catalog.universe(class, release_phone, profile);
        Ok(model::evaluate(&universe, &choices.choices).modules())
    }

    pub(super) fn edit_device_access(
        &self,
        store: &FedStore,
        peer: PublicKey,
        choices: &crate::store::DeviceAccessChoices,
        request_id: &str,
        prepare: impl FnOnce(&AccessCatalog, &[Choice]) -> (DeviceAccessEdit, Vec<u8>),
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
            state.device_choices.insert(peer, updated.choices.clone());
            state.access_retries.remove(&peer);
            if let Some(admission) = state
                .peers
                .get(&peer)
                .and_then(|(admission, _)| admission.upgrade())
            {
                admission.set_access_input(state.access_input(peer));
            }
            self.notify_device_access_change();
        }
        Ok(result)
    }

    pub(crate) fn catalog(
        &self,
        store: &FedStore,
        declarations: &Declarations,
    ) -> Result<(), StoreError> {
        #[cfg(test)]
        self.run_work_hook("catalog");
        self.catalog_blocking_unit(
            declarations,
            || store.sharing_builtin_retired(),
            || store.sharing_retire_builtin(),
        )
    }

    pub(super) fn catalog_blocking_unit(
        &self,
        declarations: &Declarations,
        read_marker: impl FnOnce() -> Result<bool, StoreError>,
        retire_marker: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        state.builtin_retirement_seen |= declarations.claustrum_declared;
        let update = (|| {
            // Startup installs the first catalog before peers are created.
            // Callosum is the marker's only writer while the daemon is running.
            // Restoring a trust backup requires stopping the daemon to release
            // its exclusive store lease. No restore can change this cached
            // value during the registry's lifetime; retirement below updates it.
            let retired = match state.builtin_retired {
                Some(retired) => retired,
                None => {
                    let retired = read_marker()?;
                    state.builtin_retired = Some(retired);
                    retired
                }
            };
            if state.builtin_retirement_seen && !retired {
                retire_marker()?;
                state.builtin_retired = Some(true);
            }
            Ok::<_, StoreError>(
                declarations
                    .live(state.builtin_retired.unwrap_or(true) || state.builtin_retirement_seen),
            )
        })();
        if update.is_err() {
            // Retry unknown marker state on the next install, never cache a
            // failed read/write as permission to use the built-in declaration.
            state.builtin_retired = None;
        }
        // A failed retirement write must not keep the built-in granting access.
        let next = update.as_ref().cloned().unwrap_or_default();
        let mut declared = declarations.declared.clone();
        // Without an explicit role, a vault share in the live set can only be
        // the built-in one; it counts as a declaration while it grants anything.
        if !declarations.claustrum_declared
            && next
                .get(&("claustrum".to_string(), "vault".to_string()))
                .is_some_and(|share| !share.operations.is_empty())
        {
            declared.insert("claustrum".into());
        }
        state.declarations = next;
        state.install_failed = update.is_err();
        state.catalog_modules = update.is_ok().then(|| declarations.modules.clone());
        state.declared_modules = if update.is_ok() {
            declared
        } else {
            BTreeSet::new()
        };
        let state = &*state;
        for (admission, approvals) in state.peers.values() {
            if let Some(admission) = admission.upgrade() {
                let (grants, unavailable) = projection(state, approvals);
                admission.set_named_shares(grants, unavailable);
            }
        }
        update.map(|_| ())
    }

    /// Whether the last declaration install failed, so the installed
    /// projection is the fail-closed one and needs another attempt.
    pub(super) fn needs_reinstall(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .install_failed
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
        let (grants, unavailable) = projection(&state, &loaded);
        admission.set_named_shares(grants, unavailable);
        match choices.as_ref() {
            Ok(Some(choices)) => {
                state.device_choices.insert(peer, choices.choices.clone());
                state.access_retries.remove(&peer);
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
                    state.access_retries.insert(peer);
                } else {
                    state.access_retries.remove(&peer);
                }
            }
        }
        admission.set_access_input(state.access_input(peer));
        state
            .peers
            .insert(peer, (Arc::downgrade(admission), loaded));
        self.notify_device_access_change();
        approvals.and(choices).map(|_| ())
    }

    pub(super) fn needs_access_retry(&self) -> bool {
        !self
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .access_retries
            .is_empty()
    }

    pub(super) fn retry_pending_access(&self, store: &FedStore) {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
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
                    state.access_retries.remove(&key);
                    state.device_choices.insert(key, choices.choices);
                    admission.set_access_input(state.access_input(key));
                    self.notify_device_access_change();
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

    pub(super) fn available(
        &self,
        store: &FedStore,
        peer: PublicKey,
        class: Option<DeviceClass>,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        self.available_with(store, peer, class, |module, id, share, approved| {
            Some(serde_json::json!({"module": module, "share": id, "label": share.label,
                "enabled": approved.is_some_and(Approval::enabled), "needs_review": approved.is_some_and(|approval| approval.needs_review(share))}))
        })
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
        if !state
            .catalog_modules
            .as_ref()
            .is_some_and(|modules| modules.contains(caller_module))
        {
            return None;
        }
        Some(Self::project(
            &state,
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

    fn available_with<T>(
        &self,
        store: &FedStore,
        peer: PublicKey,
        class: Option<DeviceClass>,
        project: impl FnMut(&str, &str, &Share, Option<&Approval>) -> Option<T>,
    ) -> Result<Vec<T>, StoreError> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let approvals = store.sharing_approvals(peer)?;
        Ok(Self::project(&state, &approvals, class, project))
    }

    fn project<T>(
        state: &RegistryState,
        approvals: &crate::store::SharingApprovals,
        class: Option<DeviceClass>,
        mut project: impl FnMut(&str, &str, &Share, Option<&Approval>) -> Option<T>,
    ) -> Vec<T> {
        state
            .declarations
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
    fn access_input(&self, key: PublicKey) -> Option<AccessInput> {
        Some(AccessInput {
            catalog: Arc::clone(&self.access_catalog),
            choices: self.device_choices.get(&key)?.clone(),
        })
    }
}

impl PeerAdmission {
    fn set_access_input(&self, input: Option<AccessInput>) {
        let mut state = self.lock_state();
        if state.device_access == input {
            return;
        }
        state.device_access = input;
        if let Some(next) =
            Self::checked_generation_increment(state.capability_generation, "capability_generation")
        {
            state.capability_generation = next;
        } else {
            Self::close_locked(&mut state, "capability generation exhausted");
        }
        drop(state);
        self.publish_authority_change();
    }

    /// Publish a peer's grants together with its unavailable modules, under
    /// one capability generation, so every check that reads one reads the
    /// other from the same publication.
    fn set_named_shares(&self, grants: Vec<Grant>, unavailable: BTreeSet<String>) {
        let mut state = self.lock_state();
        if state.named_shares == grants && *state.unavailable_modules == unavailable {
            return;
        }
        state.named_shares = grants;
        state.unavailable_modules = Arc::new(unavailable);
        if let Some(next) =
            Self::checked_generation_increment(state.capability_generation, "capability_generation")
        {
            state.capability_generation = next;
        } else {
            Self::close_locked(&mut state, "capability generation exhausted");
        }
        drop(state);
        self.publish_authority_change();
    }

    pub(super) fn sharing_exposure_locked(
        state: &PeerAdmissionState,
    ) -> (Arc<[ExposeEntry]>, Option<Arc<[ExposeEntry]>>) {
        let class = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class);
        let added = if device_access::layered(class) {
            Vec::new()
        } else {
            crate::sharing::exposure(&state.named_shares, class)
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
}

fn pairing_changed() -> subc_client_rs::HandlerOutcome {
    crate::sharing::error("fed_not_paired", "pairing changed during confirmation")
}

impl RendezvousRuntime {
    pub(crate) fn sharing_target(
        &self,
        fingerprint: &str,
        module: &str,
        id: &str,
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
            .ok_or_else(|| crate::sharing::error("fed_not_paired", "device is not paired"))?;
        let (_, ceremony_counter) = self
            .shared
            .store
            .sharing_pairing_coordinates(peer)
            .map_err(|_| {
                crate::sharing::error("fed_target_unavailable", "could not read sharing switch")
            })?
            .filter(|(version, _)| *version == roster.roster_version)
            .ok_or_else(pairing_changed)?;
        let state = self
            .shared
            .sharing
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let share = state
            .declarations
            .get(&(module.into(), id.into()))
            .filter(|share| {
                roster
                    .device_class
                    .is_some_and(|class| share.allows_class(module, class.as_str()))
            })
            .cloned()
            .ok_or_else(|| {
                crate::sharing::error("fed_bad_request", "share is not available for this device")
            })?;
        let name = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .and_then(|entry| {
                entry
                    .admission
                    .health
                    .as_ref()
                    .map(|(_, _, name)| name.clone())
            })
            .or_else(|| {
                self.shared
                    .profile
                    .peer_by_key(&peer)
                    .map(|peer| peer.name.clone())
            })
            .unwrap_or_else(|| fingerprint.into());
        Ok(SharingTarget {
            peer,
            name,
            module: module.into(),
            share,
            roster,
            ceremony_counter,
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
            return Err(pairing_changed());
        }
        if state
            .declarations
            .get(&(target.module.clone(), target.share.id.clone()))
            != Some(&target.share)
        {
            return Err(crate::sharing::error(
                "fed_bad_request",
                "share changed during confirmation; approve it again",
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
            crate::store::SharingWrite::PairingChanged => return Err(pairing_changed()),
            crate::store::SharingWrite::NoPeer => {
                return Err(crate::sharing::error(
                    "fed_not_paired",
                    "device is no longer paired",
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
                let (grants, unavailable) = projection(&state, &approvals);
                admission.set_named_shares(grants, unavailable);
            }
        }
        Ok(())
    }
}
