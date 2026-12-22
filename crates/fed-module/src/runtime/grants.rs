//! What a device may call now, and when each operation's grant last changed.
//!
//! A call is checked when it arrives and again just before it is handed to its
//! module. `capability_generation` rises whenever any grant of the device
//! changes, so a module that restarts raises it for calls to every other
//! module too. The history here tells those calls apart from a call whose own
//! grant changed. Comparing only the grants at the two checks would not do: a
//! permission removed and given back in between must still stop the call.

use super::*;
use crate::device_access::{Catalog, Kind, Operation};

/// Changed operations remembered for one device. A device over the limit
/// loses the record, and every call checked before that moment is refused.
const MAX_RECORDED_CHANGES: usize = 1024;

/// The grants of one device as the last check before a dispatch reads them.
/// The history compares these same values, so it sees every input of that
/// check that `capability_generation` stands for.
pub(super) struct GrantProjection {
    pub(super) static_expose: Arc<[ExposeEntry]>,
    pub(super) org_exposure: Option<Arc<[ExposeEntry]>>,
    pub(super) unavailable_modules: Arc<BTreeSet<String>>,
    /// `None` for a device class without choices or declarations.
    pub(super) access: Option<ProjectedAccess>,
    pub(super) builtin_vault: bool,
}

pub(super) struct ProjectedAccess {
    pub(super) enabled: Arc<BTreeSet<Operation>>,
    pub(super) declared: Option<Arc<DeclarationGrants>>,
    pub(super) facts: Arc<Catalog>,
}

/// Everything about one granted operation that must stay the same between the
/// two checks of a call.
#[derive(PartialEq, Eq)]
pub(super) struct Grant {
    /// The permission list, an organization grant or a sharing switch has it.
    pub(super) listed: bool,
    /// The module process whose own declaration grants it.
    pub(super) declaration: Option<DeclarationFence>,
    pub(super) kind: Option<Kind>,
}

impl GrantProjection {
    /// The current grants, or `None` while they cannot be judged.
    pub(super) fn current(state: &mut PeerAdmissionState, release_phone: bool) -> Option<Self> {
        if Self::has_choices(state) {
            PeerAdmission::access_projection_locked(state, release_phone)?;
        }
        Self::held(state, release_phone)
    }

    /// The grants of the last projection made for `release_phone`, without
    /// making a new one. `None` if there is none for the current inputs.
    fn held(state: &PeerAdmissionState, release_phone: bool) -> Option<Self> {
        if state.exposure_indeterminate {
            return None;
        }
        let class = Self::class(state);
        let access = if Self::has_choices(state) {
            let exposure = state
                .org_grant_exposure
                .as_ref()
                .unwrap_or(&state.static_expose);
            let projection = state.access_projections[usize::from(release_phone)]
                .as_ref()
                .filter(|projection| projection.matches_context(class, exposure))?;
            Some(ProjectedAccess {
                enabled: Arc::clone(&projection.enabled),
                declared: projection.declared_grants.clone(),
                facts: Arc::clone(&state.device_access.as_ref()?.catalog.facts),
            })
        } else {
            None
        };
        let (static_expose, org_exposure) = PeerAdmission::sharing_exposure_locked(state);
        Some(Self {
            builtin_vault: org_exposure.is_none()
                && (release_phone || class == Some(DeviceClass::App)),
            static_expose,
            org_exposure,
            unavailable_modules: Arc::clone(&state.unavailable_modules),
            access,
        })
    }

    fn class(state: &PeerAdmissionState) -> Option<DeviceClass> {
        state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class)
    }

    fn has_choices(state: &PeerAdmissionState) -> bool {
        device_access::layered(Self::class(state))
    }

    fn enabled(&self) -> Option<&BTreeSet<Operation>> {
        self.access.as_ref().map(|access| access.enabled.as_ref())
    }

    /// The permission list, with the vault operations every approving device
    /// has unless an organization decides its access.
    fn static_expose_with_vault(&self) -> Arc<[ExposeEntry]> {
        let mut exposure = Arc::clone(&self.static_expose);
        if self.builtin_vault {
            PeerAdmission::add_builtin_vault(&mut exposure, self.enabled());
        }
        exposure
    }

    /// Whether a list, an organization grant or a sharing switch allows the
    /// operation and the device has it switched on.
    pub(super) fn lists(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> bool {
        if self
            .enabled()
            .is_some_and(|enabled| !enabled.contains(&Operation::for_call(surface, module, name)))
        {
            return false;
        }
        let org = self.org_exposure.as_deref();
        match surface {
            CallSurfaceKind::Tool => {
                peer.exposes_tool(module, name, true, &self.static_expose, org)
            }
            CallSurfaceKind::Management if module == "claustrum" => {
                peer.exposes_operation(module, name, true, &self.static_expose_with_vault(), org)
            }
            CallSurfaceKind::Management => {
                peer.exposes_operation(module, name, true, &self.static_expose, org)
            }
        }
    }

    /// The process whose declaration grants the operation, if one does.
    pub(super) fn declaration(
        &self,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
    ) -> Option<&DeclarationFence> {
        self.access
            .as_ref()?
            .declared
            .as_ref()?
            .fence_for(surface, module, name)
    }

    pub(super) fn grants(&self) -> BTreeMap<Operation, Grant> {
        let static_expose = self.static_expose_with_vault();
        let listed =
            fed_core::profile::effective_expose(self.org_exposure.as_deref(), &static_expose)
                .iter()
                .map(Operation::for_exposure)
                .filter(|operation| {
                    self.enabled()
                        .is_none_or(|enabled| enabled.contains(operation))
                })
                .map(|operation| (operation, None));
        let declared = self
            .access
            .iter()
            .filter_map(|access| access.declared.as_ref())
            .flat_map(|declared| declared.fences())
            .map(|(operation, fence)| (operation, Some(fence)));
        let mut grants = BTreeMap::new();
        for (operation, declaration) in listed.chain(declared) {
            if operation.surface == crate::device_access::Surface::Management
                && self.unavailable_modules.contains(&operation.module)
            {
                continue;
            }
            let kind = self.kind(&operation);
            let grant = grants.entry(operation).or_insert(Grant {
                listed: false,
                declaration: None,
                kind,
            });
            match declaration {
                Some(fence) => grant.declaration = Some(fence.clone()),
                None => grant.listed = true,
            }
        }
        grants
    }

    fn kind(&self, operation: &Operation) -> Option<Kind> {
        self.access
            .as_ref()?
            .facts
            .get(&operation.module)?
            .operations
            .get(&(operation.surface, operation.name.clone()))?
            .kind
    }

    /// The operations granted differently by `self` and `other`.
    fn changes(&self, other: &Self) -> BTreeSet<Operation> {
        let mut before = self.grants();
        let mut changed = BTreeSet::new();
        for (operation, grant) in other.grants() {
            if before.remove(&operation).as_ref() != Some(&grant) {
                changed.insert(operation);
            }
        }
        changed.extend(before.into_keys());
        changed
    }
}

/// Marks a snapshot as one whose grants the history follows. A snapshot
/// without a lease never outlives a rise of `capability_generation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantLease {
    generation: Arc<u64>,
}

/// When the grants of one device last changed, for as long as a call checked
/// before that change may still be waiting for its second check.
#[derive(Default)]
pub(super) struct GrantHistory {
    changed_at: BTreeMap<Operation, u64>,
    /// Calls checked before this generation have no complete record.
    complete_from: u64,
    /// The last generation the record covers. A raise that skipped the record
    /// leaves this behind, and then no older call passes.
    recorded_to: u64,
    /// The snapshots still held, by whether they were taken for a phone with
    /// a proven release build, then by generation.
    leases: [BTreeMap<u64, Weak<u64>>; 2],
}

impl GrantHistory {
    pub(super) fn lease(&mut self, generation: u64, release_phone: bool) -> GrantLease {
        let slot = usize::from(release_phone);
        if let Some(generation) = self.leases[slot].get(&generation).and_then(Weak::upgrade) {
            return GrantLease { generation };
        }
        self.forget_unneeded();
        let held = Arc::new(generation);
        self.leases[slot].insert(generation, Arc::downgrade(&held));
        GrantLease { generation: held }
    }

    /// Drop the changes that every waiting call was checked after.
    fn forget_unneeded(&mut self) {
        for leases in &mut self.leases {
            leases.retain(|_, lease| lease.strong_count() > 0);
        }
        let oldest = self
            .leases
            .iter()
            .filter_map(|leases| leases.keys().next())
            .min()
            .copied();
        match oldest {
            Some(oldest) => self.changed_at.retain(|_, at| *at > oldest),
            None => {
                self.changed_at.clear();
                self.complete_from = self.recorded_to;
            }
        }
    }

    /// Record the change that raised the counter to `generation`. `None`
    /// means the grants before and after could not be compared.
    fn record(&mut self, generation: u64, changes: Option<BTreeSet<Operation>>) {
        let missed_a_raise = self.recorded_to.checked_add(1) != Some(generation);
        self.recorded_to = generation;
        self.forget_unneeded();
        let complete = changes.filter(|_| !missed_a_raise).is_some_and(|changes| {
            self.changed_at
                .extend(changes.into_iter().map(|operation| (operation, generation)));
            self.changed_at.len() <= MAX_RECORDED_CHANGES
        });
        if !complete {
            self.changed_at.clear();
            self.complete_from = generation;
        }
    }

    #[cfg(test)]
    pub(super) fn remembered(&self) -> usize {
        self.changed_at.len()
    }

    fn unchanged_since(&self, lease: &GrantLease, now: u64, operation: &Operation) -> bool {
        let checked_at = *lease.generation;
        self.recorded_to == now
            && checked_at >= self.complete_from
            && self
                .changed_at
                .get(operation)
                .is_none_or(|changed_at| *changed_at <= checked_at)
    }
}

/// The grants before a change, for each kind of session that has a call
/// waiting. The inner `None` means they were not known.
#[derive(Default)]
pub(super) struct GrantsBefore([Option<Option<GrantProjection>>; 2]);

impl PeerAdmission {
    /// Call before changing anything the grants are made from, and pass the
    /// result to [`Self::record_grant_change_locked`] after raising
    /// `capability_generation`.
    pub(super) fn grants_before_change_locked(state: &mut PeerAdmissionState) -> GrantsBefore {
        state.grant_history.forget_unneeded();
        GrantsBefore([false, true].map(|release_phone| {
            (!state.grant_history.leases[usize::from(release_phone)].is_empty())
                .then(|| GrantProjection::held(state, release_phone))
        }))
    }

    pub(super) fn record_grant_change_locked(state: &mut PeerAdmissionState, before: GrantsBefore) {
        let mut changes = Some(BTreeSet::new());
        for (release_phone, before) in [false, true].into_iter().zip(before.0) {
            let Some(before) = before else {
                continue;
            };
            let after = GrantProjection::current(state, release_phone);
            changes = match (changes, before, after) {
                (Some(mut changes), Some(before), Some(after)) => {
                    changes.extend(before.changes(&after));
                    Some(changes)
                }
                _ => None,
            };
        }
        state
            .grant_history
            .record(state.capability_generation, changes);
    }

    /// Whether the grant of `operation` is still the one `snapshot` was
    /// checked against, never having changed in between.
    pub(super) fn grant_unchanged_locked(
        state: &PeerAdmissionState,
        snapshot: &DispatchAuthoritySnapshot,
        operation: &Operation,
    ) -> bool {
        let now = state.capability_generation;
        snapshot.capability_generation == now
            || snapshot.grant_lease.as_ref().is_some_and(|lease| {
                *lease.generation == snapshot.capability_generation
                    && state.grant_history.unchanged_since(lease, now, operation)
            })
    }
}
