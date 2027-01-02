use super::*;
use crate::runtime::device_access::OperationNames as _;

impl AccessProjection {
    pub(super) fn matches_context(
        &self,
        class: Option<DeviceClass>,
        exposure: &Arc<[ExposeEntry]>,
    ) -> bool {
        class == Some(self.class)
            && (Arc::ptr_eq(&self.exposure, exposure)
                || self.exposure.as_ref() == exposure.as_ref())
    }
}

impl GateCloseReason {
    pub(super) fn poisoned_epoch() -> Self {
        Self::PoisonedEpoch("peer ledger epoch is poisoned".into())
    }
}

impl From<String> for GateCloseReason {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

impl From<&str> for GateCloseReason {
    fn from(reason: &str) -> Self {
        Self::Other(reason.into())
    }
}

impl std::fmt::Display for GateCloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PoisonedEpoch(text) | Self::Other(text) => f.write_str(text),
        }
    }
}

impl OriginSendLogCapacity {
    fn new(reservation_bytes: u64, ready: bool) -> Self {
        Self {
            recorded_body_bytes: 0,
            restarted_reservations: RestartedReservations::default(),
            drained: false,
            ready,
            reservation_bytes,
            hard_cap_bytes: ORIGIN_SEND_LOG_HARD_CAP_BYTES,
            recovery_bytes: ORIGIN_SEND_LOG_RECOVERY_BYTES,
        }
    }
}

impl RestartedReservations {
    pub(super) fn new(by_effect: HashMap<EffectRef, u64>) -> Self {
        let total_bytes = by_effect.values().copied().map(u128::from).sum();
        Self {
            by_effect,
            total_bytes,
        }
    }

    fn remove(&mut self, effect: &EffectRef) -> Option<u64> {
        let bytes = self.by_effect.remove(effect)?;
        self.total_bytes -= u128::from(bytes);
        #[cfg(test)]
        assert_eq!(
            self.total_bytes,
            self.by_effect
                .values()
                .copied()
                .map(u128::from)
                .sum::<u128>(),
            "running restarted reservation total drifted from a full recount"
        );
        Some(bytes)
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, effect: &EffectRef) -> bool {
        self.by_effect.contains_key(effect)
    }

    fn total_bytes(&self) -> u128 {
        self.total_bytes
    }
}

impl DispatchAuthoritySnapshot {
    pub(super) fn catalog_key(&self, local_generation: u64) -> (u64, u64, u64) {
        (
            local_generation,
            self.authority_generation,
            self.capability_generation,
        )
    }
}

pub(super) fn exposure_entries_equal(left: &[ExposeEntry], right: &[ExposeEntry]) -> bool {
    exposure_distinct_set(left) == exposure_distinct_set(right)
}

fn exposure_entry_key(entry: &ExposeEntry) -> (&str, u8, &str) {
    match entry {
        ExposeEntry::Tool { module, tool } => (module, 0, tool),
        ExposeEntry::Operation { module, operation } => (module, 1, operation),
    }
}

fn exposure_distinct_set(entries: &[ExposeEntry]) -> std::collections::BTreeSet<(&str, u8, &str)> {
    entries.iter().map(exposure_entry_key).collect()
}

pub(super) fn exposure_intersection(
    left: &[ExposeEntry],
    right: &[ExposeEntry],
) -> Vec<ExposeEntry> {
    let right = exposure_distinct_set(right);
    let mut seen = std::collections::BTreeSet::new();
    left.iter()
        .filter(|entry| {
            let key = exposure_entry_key(entry);
            right.contains(&key) && seen.insert(key)
        })
        .cloned()
        .collect()
}

impl Drop for ExposureRetryOwner {
    fn drop(&mut self) {
        let mut state = self.authority.lock_state();
        if state
            .exposure_retry_owner
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, &self.token))
        {
            state.exposure_retry_worker_active = false;
            state.exposure_retry_owner = None;
        }
        #[cfg(test)]
        {
            drop(state);
            self.authority.changed.notify_waiters();
        }
    }
}

pub(super) fn install_exposure_record_locked(
    state: &mut PeerAdmissionState,
    record: DurableExposureRecord,
) -> bool {
    let changed = state.org_grant_exposure.as_deref() != record.org_grant_exposure.as_deref()
        || state.exposure_provenance != record.exposure_provenance;
    let base = state.authority_generation.max(record.authority_generation);
    let generation = if changed && base == state.authority_generation {
        let Some(next) = PeerAdmission::checked_generation_increment(base, "authority_generation")
        else {
            PeerAdmission::close_locked(state, "authority generation exhausted");
            return false;
        };
        next
    } else {
        base
    };
    state.org_grant_exposure = record.org_grant_exposure.map(Arc::from);
    state.exposure_provenance = record.exposure_provenance;
    state.exposure_generation = record.exposure_generation;
    state.authority_generation = generation;
    state.exposure_indeterminate = false;
    true
}

fn mark_exposure_indeterminate_locked(state: &mut PeerAdmissionState) -> bool {
    if state.exposure_indeterminate {
        return true;
    }
    state.exposure_indeterminate = true;
    state.latch_owner = None;
    state.pending_exposure_retry = None;
    let Some(next_authority) = state.authority_generation.checked_add(1) else {
        return false;
    };
    state.authority_generation = next_authority;
    true
}

fn install_recovered_exposure_record_locked(
    state: &mut PeerAdmissionState,
    record: DurableExposureRecord,
) -> bool {
    let Some(next_authority) = state
        .authority_generation
        .max(record.authority_generation)
        .checked_add(1)
    else {
        return false;
    };
    state.org_grant_exposure = record.org_grant_exposure.map(Arc::from);
    state.exposure_provenance = record.exposure_provenance;
    state.exposure_generation = record.exposure_generation;
    state.authority_generation = next_authority;
    state.exposure_indeterminate = false;
    state.latch_owner = None;
    state.pending_exposure_retry = None;
    true
}

impl PeerAdmission {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            machine_scopes: StdMutex::default(),
            module_list: StdMutex::default(),
            offline_at_service: AtomicBool::new(false),
            state: StdMutex::new(PeerAdmissionState {
                away_since_ms: None,
                scope_rename_pending: false,
                scope_dispatches: 0,
                tombstoned: false,
                tombstone_token: CancellationToken::new(),
                membership_latched: true,
                membership_token: CancellationToken::new(),
                roster_entry: None,
                roster_pairing_removed: false,
                profile_pairing_removed: false,
                org_transport_gate: OrgTransportGate::new(),
                gate: MutationGateState::Closed("no active session".into()),
                gate_generation: 0,
                session: None,
                rotating: false,
                session_generation: 0,
                org_grant_exposure: None,
                static_expose: Arc::from([]),
                named_shares: Vec::new(),
                offered_named_shares: Vec::new(),
                draining_offer_modules: Arc::default(),
                device_access: None,
                access_projections: Default::default(),
                unavailable_modules: Arc::default(),
                share_operations: Arc::from([]),
                share_generation: 0,
                exposure_indeterminate: false,
                exposure_provenance: ExposureProvenance::Local,
                authority_generation: 0,
                capability_generation: 0,
                grant_history: Default::default(),
                offer_capability_generation: 0,
                exposure_generation: 0,
                latch_owner: None,
                pending_exposure_retry: None,
                exposure_retry_worker_active: false,
                exposure_retry_owner: None,
                #[cfg(test)]
                exposure_retry_workers_spawned: 0,
                demand_generation: 0,
                demand_capacity: Arc::new(Semaphore::new(1)),
                demand_limit: 1,
                generations: BTreeMap::from([(0, GenerationObligations::default())]),
                next_provider_generation: 1,
                providers: BTreeMap::new(),
                next_guard_id: 1,
                guards: GuardTable::default(),
                compaction_active: HashSet::new(),
                #[cfg(test)]
                compaction_epochs: HashSet::new(),
                #[cfg(test)]
                origin_usage_scans: AtomicU64::new(0),
                origin_send_log: OriginSendLogCapacity::new(DEFAULT_MAX_BODY_BYTES, true),
                inbound_dispatches: 0,
                #[cfg(test)]
                test_force_mint_busy: false,
            }),
            settled_hellos_for_logging: Default::default(),
            poison_published: std::sync::atomic::AtomicBool::new(false),
            publication_failed: AtomicBool::new(false),
            reconcile_lock: Arc::new(Mutex::new(())),
            reconcile_sequence: AtomicU64::new(1),
            #[cfg(test)]
            after_exposure_phase1: StdMutex::new(None),
            #[cfg(test)]
            before_final_start: StdMutex::new(None),
            #[cfg(test)]
            before_inbound_dispatch: StdMutex::new(None),
            exposure_context: None,
            exposure_retry_shutdown: CancellationToken::new(),
            runtime_withdrawn: CancellationToken::new(),
            #[cfg(test)]
            exposure_retry_dependency: StdMutex::new(None),
            #[cfg(test)]
            exposure_retry_task: StdMutex::new(None),
            #[cfg(test)]
            exposure_cas_attempts: AtomicU64::new(0),
            reconnect_authority: None,
            local_membership: LocalMembershipAuthority::new(),
            authority_domains: Arc::new(AuthorityDomains::default()),
            peer_static: None,
            changed: Notify::new(),
            #[cfg(test)]
            authority_snapshot_attempts: AtomicU64::new(0),
            catalog_authority_changed: Notify::new(),
            #[cfg(test)]
            drain_wait_entered: Notify::new(),
            compaction_quiescent: Notify::new(),
            compaction_capacity: Notify::new(),
            #[cfg(test)]
            after_compaction_store: StdMutex::new(None),
            #[cfg(test)]
            after_compaction_spawn: StdMutex::new(None),
            health: None,
        })
    }

    pub(super) fn new_for_peer(
        peer_key: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
    ) -> Arc<Self> {
        let mut authority = Self::new();
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.health = Some((health, peer_key, peer_name));
        authority_mut
            .state
            .get_mut()
            .expect("new authority lock is not poisoned")
            .origin_send_log = OriginSendLogCapacity::new(reservation_bytes, true);
        authority
    }

    #[cfg(test)]
    pub(super) fn seed_verified_fixture(authority: Arc<Self>) -> Arc<Self> {
        let mut entry = RosterEntry::local(LocalTrust::Verified, 1);
        entry.device_class = Some(DeviceClass::Computer);
        authority.publish_roster_entry(entry);
        authority
    }

    fn new_for_peer_with_exposure(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
    ) -> Arc<Self> {
        let authority = Self::new_for_peer(peer, health, peer_name, reservation_bytes);
        Self::with_peer_exposure(authority, store, peer)
    }

    #[cfg(test)]
    pub(super) fn new_for_peer_with_exposure_seeding_verified(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
    ) -> Arc<Self> {
        let authority = Self::seed_verified_fixture(Self::new_for_peer(
            peer,
            health,
            peer_name,
            reservation_bytes,
        ));
        Self::with_peer_exposure(authority, store, peer)
    }

    fn with_peer_exposure(
        mut authority: Arc<Self>,
        store: Arc<FedStore>,
        peer: PublicKey,
    ) -> Arc<Self> {
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.exposure_context = Some((peer, Arc::clone(&store)));
        authority_mut.peer_static = Some(peer.to_hex());

        // Restart reload (spec §6): reconstruct the in-memory exposure
        // authority from the durable fed_exposure record BEFORE admission
        // opens, so a restarted peer never serves from a stale or widened
        // in-memory state. The durable record supplies the effective set,
        // provenance, and the durable generation counters; a missing row leaves the
        // initial state (None / Local / 0 / 0) so the first reconcile uses the
        // static fallback as D0 (spec §5.5). This read happens before the
        // authority is live, so the authority lock is never held over store
        // I/O (F3).
        match store.exposure_record(peer) {
            Ok(Some(record)) => {
                let state = authority_mut
                    .state
                    .get_mut()
                    .expect("new authority lock is not poisoned");
                if install_exposure_record_locked(state, record) {
                    state.latch_owner = None;
                }
            }
            Ok(None) => {
                // No durable record: the initial state (already set by `new`)
                // is correct. The first reconcile uses the static fallback as
                // D0 with exposure_generation = 0 as the CAS base.
            }
            Err(error) => {
                let state = authority_mut
                    .state
                    .get_mut()
                    .expect("new authority lock is not poisoned");
                if !mark_exposure_indeterminate_locked(state) {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                        "exposure authority generation exhausted while latching a restart failure");
                }
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "restart reload of durable exposure failed; exposure remains indeterminate and denied until recovery");
            }
        }
        authority
    }

    #[cfg(test)]
    pub(super) fn new_for_peer_with_reconnect_authority(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
        roster: Arc<RosterAuthority>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Self::new_for_peer_with_reconnect_authority_and_local(
            store,
            peer,
            health,
            peer_name,
            reservation_bytes,
            roster,
            shutdown,
            LocalMembershipAuthority::new(),
            Arc::new(AuthorityDomains::default()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_for_peer_with_reconnect_authority_and_local(
        store: Arc<FedStore>,
        peer: PublicKey,
        health: Arc<HealthState>,
        peer_name: String,
        reservation_bytes: u64,
        roster: Arc<RosterAuthority>,
        shutdown: CancellationToken,
        local_membership: Arc<LocalMembershipAuthority>,
        authority_domains: Arc<AuthorityDomains>,
    ) -> Arc<Self> {
        let mut authority =
            Self::new_for_peer_with_exposure(store, peer, health, peer_name, reservation_bytes);
        let authority_mut = Arc::get_mut(&mut authority).expect("new authority has one owner");
        authority_mut.reconnect_authority = Some((peer, roster));
        authority_mut.exposure_retry_shutdown = shutdown.child_token();
        authority_mut.local_membership = local_membership;
        authority_mut.authority_domains = authority_domains;
        authority
    }

    pub(super) fn checked_generation_increment(value: u64, counter: &'static str) -> Option<u64> {
        value.checked_add(1).or_else(|| {
            tracing::error!(target: "runtime", counter,
                "an authority counter is exhausted; refusing the authority transition");
            None
        })
    }

    /// Reconstruct the current roster-derived target before this authority is
    /// reachable. Active org members require their A2 claim and therefore keep
    /// the durable projection; every non-member target is the static profile.
    pub(super) fn prime_exposure_retry_from_roster(
        &self,
        entry: &RosterEntry,
        static_expose: &[ExposeEntry],
    ) -> bool {
        if matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Member)
        ) {
            return false;
        }
        let mut state = self.lock_state();
        if state.exposure_indeterminate {
            return false;
        }
        let durable_effective = state.org_grant_exposure.as_deref().unwrap_or(static_expose);
        if state.exposure_provenance == ExposureProvenance::Local
            && exposure_entries_equal(durable_effective, static_expose)
        {
            return false;
        }
        let Some(next_authority) =
            Self::checked_generation_increment(state.authority_generation, "authority_generation")
        else {
            Self::close_locked(&mut state, "authority generation exhausted");
            self.publish_gate_state(state);
            return false;
        };
        let Some(next_exposure) = state.exposure_generation.checked_add(1) else {
            Self::close_locked(&mut state, "exposure generation exhausted");
            self.publish_gate_state(state);
            return false;
        };
        let token = self.reconcile_sequence.fetch_add(1, Ordering::Relaxed);
        let intersection = exposure_intersection(durable_effective, static_expose);
        let request = ExposureRetryRequest {
            token,
            cas_base: state.exposure_generation,
            phase2_authority: next_authority,
            target: None,
            record: DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: next_exposure,
                authority_generation: next_authority,
            },
        };
        state.org_grant_exposure = Some(intersection.into());
        state.exposure_provenance = ExposureProvenance::Local;
        state.authority_generation = next_authority;
        state.latch_owner = Some(token);
        state.pending_exposure_retry = Some(request);
        drop(state);
        self.publish_authority_change();
        true
    }

    pub(super) fn effective_verified_locked(state: &PeerAdmissionState) -> bool {
        !state.membership_latched
            && state
                .roster_entry
                .as_ref()
                .is_some_and(RosterEntry::effective_verified)
    }

    pub(super) fn exposure_indeterminate(&self) -> bool {
        self.lock_state().exposure_indeterminate
    }

    #[cfg(test)]
    pub(crate) fn mark_exposure_indeterminate(&self) -> bool {
        let mut state = self.lock_state();
        let changed = !state.exposure_indeterminate;
        let advanced = mark_exposure_indeterminate_locked(&mut state);
        drop(state);
        if changed {
            self.publish_authority_change();
            if let Some((_, store)) = self.exposure_context.as_ref() {
                store.management_signals.request_exposure_recovery();
            }
        }
        advanced
    }

    pub(crate) fn authority_snapshot(&self) -> DispatchAuthoritySnapshot {
        self.snapshot_with_builtin_vault(true, false)
    }

    /// An offer is not authority to start a route; admission uses the live snapshot.
    pub(super) fn offer_snapshot(&self) -> DispatchAuthoritySnapshot {
        self.snapshot_with_builtin_vault(true, true)
    }

    pub(super) fn authority_snapshot_for_device_access(&self) -> DispatchAuthoritySnapshot {
        // The device-access screen lists the built-in vault operations as
        // declared. Giving it dispatch exposure would also list them as part
        // of the permission group, even when there is no group.
        self.snapshot_with_builtin_vault(false, false)
    }

    fn snapshot_with_builtin_vault(
        &self,
        include_builtin: bool,
        offers: bool,
    ) -> DispatchAuthoritySnapshot {
        #[cfg(test)]
        self.authority_snapshot_attempts
            .fetch_add(1, Ordering::Relaxed);
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        let (mut static_expose, org_grant_exposure) = if offers {
            Self::offered_sharing_exposure_locked(&state)
        } else {
            Self::sharing_exposure_locked(&state)
        };
        let device_class = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class);
        let level = Self::proof_level_locked(&state);
        let offer_projection = offers
            .then(|| Self::draining_access_projection(&state, level))
            .flatten();
        let (device_enabled, declared_grants) = offer_projection
            .as_ref()
            .or_else(|| Self::access_projection_locked(&mut state, level))
            .map_or_else(
                || {
                    (
                        device_access::layered(device_class).then(Arc::default),
                        None,
                    )
                },
                |projection| {
                    (
                        Some(Arc::clone(&projection.enabled)),
                        projection.declared_grants.clone(),
                    )
                },
            );
        if include_builtin
            && (level.carries_mark() || device_class == Some(DeviceClass::App))
            && org_grant_exposure.is_none()
        {
            Self::add_builtin_vault(&mut static_expose, device_enabled.as_deref());
        }
        let generation = state.capability_generation;
        let grant_lease =
            (include_builtin && !offers).then(|| state.grant_history.lease(generation, level));
        DispatchAuthoritySnapshot {
            effective_verified: Self::effective_verified_locked(&state),
            device_class,
            org_grant_exposure,
            static_expose,
            exposure_indeterminate: state.exposure_indeterminate,
            session_generation: state
                .session
                .as_ref()
                .map_or(state.session_generation, |session| session.generation),
            authority_generation: state.authority_generation,
            capability_generation: if offers {
                state.offer_capability_generation
            } else {
                state.capability_generation
            },
            local_membership_generation: local.generation,
            exposure_provenance: state.exposure_provenance,
            exposure_generation: state.exposure_generation,
            unavailable_modules: Arc::clone(&state.unavailable_modules),
            restart_offers: (!offers)
                .then(|| Self::restart_offers_locked(&state, level))
                .flatten(),
            declared_grants,
            device_access_pending: Self::device_access_pending_locked(&state),
            device_enabled,
            grant_lease,
        }
    }

    pub(super) fn restart_offers_locked(
        state: &PeerAdmissionState,
        level: ProofLevel,
    ) -> Option<declared_operations::RestartOffers> {
        if state.draining_offer_modules.is_empty()
            || state.exposure_indeterminate
            || !Self::effective_verified_locked(state)
        {
            return None;
        }
        let (static_expose, org_exposure) = Self::offered_sharing_exposure_locked(state);
        let class = state.roster_entry.as_ref()?.device_class;
        let (enabled, declarations) =
            if let Some(class) = class.filter(|class| device_access::layered(Some(*class))) {
                let input = state.device_access.as_ref()?;
                let projection = Self::project_access(
                    input.offered(),
                    &input.choices,
                    class,
                    level,
                    state
                        .org_grant_exposure
                        .as_ref()
                        .unwrap_or(&state.static_expose),
                );
                (Some(projection.enabled), projection.declared_grants)
            } else {
                (None, None)
            };
        Some(declared_operations::RestartOffers {
            draining_modules: Arc::clone(&state.draining_offer_modules),
            static_expose,
            org_exposure,
            enabled,
            declarations,
        })
    }

    pub(super) fn add_builtin_vault(
        static_expose: &mut Arc<[ExposeEntry]>,
        enabled: Option<&BTreeSet<crate::device_access::Operation>>,
    ) {
        let Some(enabled) = enabled else {
            return;
        };
        // Use the static route to keep vault restrictions, including the block
        // until someone confirms vault access on the remote pairing target.
        // These operations are never added to an org grant.
        let mut added = device_access::builtin_approver_vault_operations()
            .filter(|operation| enabled.contains(operation))
            .map(|operation| ExposeEntry::Operation {
                module: operation.module,
                operation: operation.name,
            })
            .filter(|entry| !static_expose.contains(entry))
            .peekable();
        if added.peek().is_some() {
            *static_expose = static_expose.iter().cloned().chain(added).collect();
        }
    }

    pub(super) fn device_access_pending_locked(state: &PeerAdmissionState) -> bool {
        state.device_access.is_none()
            && device_access::layered(
                state
                    .roster_entry
                    .as_ref()
                    .and_then(|entry| entry.device_class),
            )
    }

    pub(super) fn device_enabled_locked(
        state: &mut PeerAdmissionState,
        level: ProofLevel,
    ) -> Option<Arc<BTreeSet<crate::device_access::Operation>>> {
        let layered = device_access::layered(
            state
                .roster_entry
                .as_ref()
                .and_then(|entry| entry.device_class),
        );
        Self::access_projection_locked(state, level)
            .map(|projection| Arc::clone(&projection.enabled))
            .or_else(|| layered.then(Arc::default))
    }

    pub(super) fn access_projection_locked(
        state: &mut PeerAdmissionState,
        level: ProofLevel,
    ) -> Option<&AccessProjection> {
        let class = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class)
            .filter(|class| device_access::layered(Some(*class)))?;
        let input = state
            .device_access
            .as_ref()
            .filter(|_| !state.exposure_indeterminate)?;
        let exposure = state
            .org_grant_exposure
            .as_ref()
            .unwrap_or(&state.static_expose);
        // Each proof level has its own projection: a share connection beside a
        // proven phone session has none.
        let cached = &mut state.access_projections[level.index()];
        if !cached
            .as_ref()
            .is_some_and(|projection| projection.matches_context(Some(class), exposure))
        {
            *cached = Some(Self::project_access(
                &input.catalog,
                &input.choices,
                class,
                level,
                exposure,
            ));
        }
        cached.as_ref()
    }

    fn draining_access_projection(
        state: &PeerAdmissionState,
        level: ProofLevel,
    ) -> Option<AccessProjection> {
        let class = state.roster_entry.as_ref()?.device_class?;
        let input = state.device_access.as_ref()?;
        let offered = input.offered_catalog.as_ref()?;
        if state.exposure_indeterminate || !device_access::layered(Some(class)) {
            return None;
        }
        let exposure = state
            .org_grant_exposure
            .as_ref()
            .unwrap_or(&state.static_expose);
        Some(Self::project_access(
            offered,
            &input.choices,
            class,
            level,
            exposure,
        ))
    }

    fn project_access(
        catalog: &device_access::AccessCatalog,
        choices: &[crate::device_access::Choice],
        class: DeviceClass,
        level: ProofLevel,
        exposure: &Arc<[ExposeEntry]>,
    ) -> AccessProjection {
        let universe = catalog.universe(class, level, exposure);
        let enabled = Arc::new(crate::device_access::evaluate(&universe, choices).enabled);
        let declared_grants =
            declared_operations::eligible_audience(Some(class), level).map(|audience| {
                Arc::new(declared_operations::project_grants(
                    &catalog.declarations,
                    audience,
                    &enabled,
                ))
            });
        AccessProjection {
            class,
            exposure: Arc::clone(exposure),
            enabled,
            declared_grants,
        }
    }

    pub(super) fn refresh_access_input_locked(
        state: &mut PeerAdmissionState,
        input: Option<device_access::AccessInput>,
    ) -> bool {
        if state.device_access == input {
            return false;
        }
        let (changed, discard) = match (&state.device_access, &input) {
            (Some(old), Some(next)) if old.choices == next.choices => {
                let release = Self::proof_level_locked(state);
                let changed = Self::access_catalog_changed_locked(
                    state,
                    &old.catalog,
                    &next.catalog,
                    &next.choices,
                    release,
                );
                let unread_changed = !old
                    .catalog
                    .declarations
                    .iter()
                    .filter(|(_, declaration)| declaration.unread)
                    .map(|(module, _)| module)
                    .eq(next
                        .catalog
                        .declarations
                        .iter()
                        .filter(|(_, declaration)| declaration.unread)
                        .map(|(module, _)| module));
                let mut discard =
                    [unread_changed || state.exposure_indeterminate; ProofLevel::COUNT];
                let class = state
                    .roster_entry
                    .as_ref()
                    .and_then(|entry| entry.device_class);
                let exposure = state
                    .org_grant_exposure
                    .as_ref()
                    .unwrap_or(&state.static_expose);
                for (projection, discard) in state.access_projections.iter().zip(&mut discard) {
                    *discard |= projection
                        .as_ref()
                        .is_some_and(|projection| !projection.matches_context(class, exposure));
                }
                discard[release.index()] |= changed;
                for other in ProofLevel::ALL {
                    let index = other.index();
                    if other != release
                        && state.access_projections[index].is_some()
                        && !discard[index]
                    {
                        discard[index] = Self::access_catalog_changed_locked(
                            state,
                            &old.catalog,
                            &next.catalog,
                            &next.choices,
                            other,
                        );
                    }
                }
                (changed, discard)
            }
            _ => (true, [true; ProofLevel::COUNT]),
        };
        for (projection, discard) in state.access_projections.iter_mut().zip(discard) {
            if discard {
                *projection = None;
            }
        }
        // A later profile or proof change may use entries that did not affect
        // this device when the catalog was installed.
        state.device_access = input;
        changed
    }

    pub(super) fn access_catalog_changed_locked(
        state: &PeerAdmissionState,
        old: &device_access::AccessCatalog,
        next: &device_access::AccessCatalog,
        choices: &[crate::device_access::Choice],
        level: ProofLevel,
    ) -> bool {
        let Some(class) = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class)
            .filter(|class| device_access::layered(Some(*class)))
        else {
            return false;
        };
        let profile = fed_core::profile::effective_expose(
            state.org_grant_exposure.as_deref(),
            &state.static_expose,
        );
        let universe = old.universe(class, level, profile);
        if !universe.same_facts(&next.universe(class, level, profile)) {
            return true;
        }
        if state.exposure_indeterminate
            || declared_operations::eligible_audience(Some(class), level).is_none()
        {
            return false;
        }

        // Equal device facts and choices produce the same enabled operations.
        // Check the route targets only if a declaration in that universe changed.
        let target_changed = |operation: &crate::device_access::Operation| {
            universe.members[operation].source != crate::device_access::Source::Profile
                && old
                    .declarations
                    .get(&operation.module)
                    .and_then(|declaration| declared_operations::fence(declaration))
                    != next
                        .declarations
                        .get(&operation.module)
                        .and_then(|declaration| declared_operations::fence(declaration))
        };
        universe.members.keys().any(target_changed)
            && crate::device_access::evaluate(&universe, choices)
                .enabled
                .iter()
                .any(target_changed)
    }

    /// What the current session's proof gives it. Only a phone can have any.
    pub(super) fn proof_level_locked(state: &PeerAdmissionState) -> ProofLevel {
        let phone = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class)
            == Some(DeviceClass::Phone);
        state
            .session
            .as_ref()
            .filter(|session| phone && !session.fence.is_cancelled())
            .and_then(|session| session.release_build.upgrade())
            .map_or(ProofLevel::None, |proof| proof.level())
    }

    pub(super) fn session_release_build(&self, generation: u64) -> Arc<ReleaseProof> {
        let mut state = self.lock_state();
        let Some(session) = state
            .session
            .as_mut()
            .filter(|session| session.generation == generation)
        else {
            return Arc::default();
        };
        session.release_build.upgrade().unwrap_or_else(|| {
            let release = Arc::default();
            session.release_build = Arc::downgrade(&release);
            release
        })
    }

    #[cfg(test)]
    pub(crate) async fn wait_before_final_start(&self) {
        let hook = self.before_final_start.lock().unwrap().take();
        if let Some((entered, release)) = hook {
            let _ = entered.send(());
            release.await.unwrap();
        }
    }

    fn session_authority_snapshot(
        &self,
        state: &PeerAdmissionState,
        session_generation: u64,
    ) -> AuthoritySnapshot {
        let mut domains = HashMap::new();
        if let (Some(peer_static), Some(entry)) = (&self.peer_static, state.roster_entry.as_ref()) {
            if let (Some(org), Some(account)) = (entry.org.as_deref(), entry.account.as_deref()) {
                if let Some(snapshot) = self.authority_domains.snapshot(org, account, peer_static) {
                    domains.insert(snapshot.org.clone(), snapshot);
                }
            }
        }
        AuthoritySnapshot {
            session_generation,
            domains,
        }
    }

    /// This setter only publishes the new capability authority. It updates the
    /// authority atomically under the state lock and fails closed; reconciliation
    /// and its serialized caller are implemented separately.
    #[cfg(test)]
    pub(crate) fn set_org_grant_exposure(
        &self,
        exposure: Option<Vec<ExposeEntry>>,
        provenance: ExposureProvenance,
    ) -> bool {
        let exposure = exposure.map(Arc::from);
        let mut state = self.lock_state();
        let changed =
            state.org_grant_exposure != exposure || state.exposure_provenance != provenance;
        if !changed {
            return true;
        }
        let Some(next_generation) =
            Self::checked_generation_increment(state.authority_generation, "authority_generation")
        else {
            Self::close_locked(&mut state, "authority generation exhausted");
            self.publish_gate_state(state);
            return false;
        };
        state.org_grant_exposure = exposure;
        state.exposure_provenance = provenance;
        state.authority_generation = next_generation;
        drop(state);
        self.publish_authority_change();
        true
    }

    fn recover_indeterminate_exposure_locked(
        &self,
        peer: PublicKey,
        store: &FedStore,
    ) -> Result<bool, StoreError> {
        if !self.exposure_indeterminate() {
            return Ok(false);
        }
        let record = store
            .exposure_record(peer)?
            .unwrap_or(DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            });
        let mut state = self.lock_state();
        if !state.exposure_indeterminate {
            return Ok(false);
        }
        if !install_recovered_exposure_record_locked(&mut state, record) {
            return Err(StoreError::Backend(
                "authority_generation exhausted while resolving exposure".to_string(),
            ));
        }
        drop(state);
        self.publish_authority_change();
        Ok(true)
    }

    pub(super) async fn recover_indeterminate_exposure(
        self: &Arc<Self>,
    ) -> Result<bool, StoreError> {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            return Ok(false);
        };
        let guard = Arc::clone(&self.reconcile_lock).lock_owned().await;
        let admission = Arc::clone(self);
        self.run_authority_blocking("exposure recovery", move || {
            let _guard = guard;
            admission.recover_indeterminate_exposure_locked(peer, &store)
        })
        .await
        .map_err(|error| StoreError::Backend(error.to_string()))?
    }

    fn exposure_retry_is_current_locked(
        state: &PeerAdmissionState,
        request: &ExposureRetryRequest,
    ) -> bool {
        state.latch_owner == Some(request.token)
            && state.authority_generation == request.phase2_authority
            && state
                .pending_exposure_retry
                .as_ref()
                .is_some_and(|pending| pending.token == request.token)
    }

    pub(super) fn enqueue_exposure_retry(self: &Arc<Self>, request: ExposureRetryRequest) {
        let spawn = {
            let mut state = self.lock_state();
            if state.latch_owner != Some(request.token)
                || state.authority_generation != request.phase2_authority
            {
                return;
            }
            state.pending_exposure_retry = Some(request);
            if state.exposure_retry_worker_active {
                None
            } else {
                state.exposure_retry_worker_active = true;
                #[cfg(test)]
                {
                    state.exposure_retry_workers_spawned += 1;
                }
                let owner = Arc::new(());
                state.exposure_retry_owner = Some(Arc::clone(&owner));
                Some(owner)
            }
        };
        if let Some(token) = spawn {
            let authority = Arc::clone(self);
            let owner = ExposureRetryOwner {
                authority: Arc::clone(self),
                token,
            };
            let task =
                tokio::spawn(async move { authority.run_exposure_retry_worker(owner).await });
            #[cfg(test)]
            {
                *self.exposure_retry_task.lock().unwrap() = Some(task);
            }
            #[cfg(not(test))]
            {
                drop(task);
            }
        }
    }

    pub(super) fn ensure_exposure_retry_worker(self: &Arc<Self>) {
        let spawn = {
            let mut state = self.lock_state();
            if state.pending_exposure_retry.is_none() || state.exposure_retry_worker_active {
                None
            } else {
                state.exposure_retry_worker_active = true;
                #[cfg(test)]
                {
                    state.exposure_retry_workers_spawned += 1;
                }
                let owner = Arc::new(());
                state.exposure_retry_owner = Some(Arc::clone(&owner));
                Some(owner)
            }
        };
        if let Some(token) = spawn {
            let authority = Arc::clone(self);
            let owner = ExposureRetryOwner {
                authority: Arc::clone(self),
                token,
            };
            let task =
                tokio::spawn(async move { authority.run_exposure_retry_worker(owner).await });
            #[cfg(test)]
            {
                *self.exposure_retry_task.lock().unwrap() = Some(task);
            }
            #[cfg(not(test))]
            {
                drop(task);
            }
        }
    }

    fn finish_exposure_retry_worker(&self) {
        self.lock_state().exposure_retry_worker_active = false;
    }

    fn mark_exposure_retry_indeterminate(&self, request: &ExposureRetryRequest) -> bool {
        let changed = {
            let mut state = self.lock_state();
            if !Self::exposure_retry_is_current_locked(&state, request) {
                false
            } else {
                let was_indeterminate = state.exposure_indeterminate;
                let _ = mark_exposure_indeterminate_locked(&mut state);
                !was_indeterminate
            }
        };
        if changed {
            self.publish_authority_change();
            if let Some((_, store)) = self.exposure_context.as_ref() {
                store.management_signals.request_exposure_recovery();
            }
        }
        changed
    }

    pub(super) fn install_exposure_cas_winner(
        &self,
        peer: PublicKey,
        store: &FedStore,
        request: &ExposureRetryRequest,
    ) -> bool {
        let winning = match store.exposure_record(peer) {
            Ok(Some(record)) => record,
            Ok(None) => DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            },
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "could not read the exposure that won a concurrent change; authority is indeterminate");
                let _ = self.mark_exposure_retry_indeterminate(request);
                return false;
            }
        };
        let (installed, gate) = {
            let mut state = self.lock_state();
            let installed = if !Self::exposure_retry_is_current_locked(&state, request) {
                false
            } else {
                if install_exposure_record_locked(&mut state, winning) {
                    state.latch_owner = None;
                    state.pending_exposure_retry = None;
                    true
                } else {
                    false
                }
            };
            (installed, state.gate.clone())
        };
        self.mirror_gate(&gate);
        if installed || matches!(gate, MutationGateState::Closed(_)) {
            self.publish_authority_change();
        }
        installed
    }

    fn publish_exposure_retry_commit(
        &self,
        request: &ExposureRetryRequest,
        committed: DurableExposureRecord,
    ) -> bool {
        let published = {
            let mut state = self.lock_state();
            let committed_target = committed.org_grant_exposure
                == request.record.org_grant_exposure
                && committed.exposure_provenance == request.record.exposure_provenance
                && committed.exposure_generation == request.record.exposure_generation
                && committed.authority_generation == request.record.authority_generation;
            if Self::exposure_retry_is_current_locked(&state, request) && committed_target {
                let changed = state.org_grant_exposure != request.target
                    || state.exposure_provenance != committed.exposure_provenance;
                let base = state
                    .authority_generation
                    .max(committed.authority_generation);
                let generation = if changed && base == state.authority_generation {
                    let Some(next) =
                        Self::checked_generation_increment(base, "authority_generation")
                    else {
                        drop(state);
                        self.close("authority generation exhausted");
                        return false;
                    };
                    next
                } else {
                    base
                };
                state.org_grant_exposure = request.target.clone();
                state.exposure_provenance = committed.exposure_provenance;
                state.exposure_generation = committed.exposure_generation;
                state.authority_generation = generation;
                state.latch_owner = None;
                state.pending_exposure_retry = None;
                true
            } else {
                false
            }
        };
        if published {
            self.publish_authority_change();
        }
        published
    }

    async fn run_exposure_retry_worker(self: Arc<Self>, _owner: ExposureRetryOwner) {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            self.finish_exposure_retry_worker();
            return;
        };
        let mut backoff = EXPOSURE_RECOVERY_RETRY_INITIAL;
        loop {
            tokio::select! {
                () = self.exposure_retry_shutdown.cancelled() => {
                    self.finish_exposure_retry_worker();
                    return;
                }
                () = sleep(backoff) => {}
            }
            let guard = tokio::select! {
                () = self.exposure_retry_shutdown.cancelled() => {
                    self.finish_exposure_retry_worker();
                    return;
                }
                guard = Arc::clone(&self.reconcile_lock).lock_owned() => guard,
            };
            let admission = Arc::clone(&self);
            let store = Arc::clone(&store);
            let result = self
                .run_authority_blocking("exposure retry", move || {
                    let _guard = guard;
                    admission.exposure_retry_step(peer, &store)
                })
                .await;
            let Ok(result) = result else {
                self.finish_exposure_retry_worker();
                return;
            };
            match result {
                Ok(true) => return,
                Ok(false) => backoff = EXPOSURE_RECOVERY_RETRY_INITIAL,
                Err(()) => backoff = (backoff * 2).min(EXPOSURE_RECOVERY_RETRY_CAP),
            }
        }
    }

    fn exposure_retry_step(&self, peer: PublicKey, store: &FedStore) -> Result<bool, ()> {
        let request = {
            let mut state = self.lock_state();
            match state.pending_exposure_retry.clone() {
                Some(request) if Self::exposure_retry_is_current_locked(&state, &request) => {
                    request
                }
                _ => {
                    state.pending_exposure_retry = None;
                    state.exposure_retry_worker_active = false;
                    return Ok(true);
                }
            }
        };
        #[cfg(test)]
        {
            let hook = self.exposure_retry_dependency.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(test)]
        self.exposure_cas_attempts.fetch_add(1, Ordering::Relaxed);
        match store.exposure_compare_and_swap(peer, request.cas_base, &request.record) {
            Ok(true) => match store.exposure_record(peer) {
                Ok(Some(committed)) => {
                    let _ = self.publish_exposure_retry_commit(&request, committed);
                }
                Ok(None) => {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                        "exposure retry committed but the durable row is absent; authority is indeterminate");
                    let _ = self.mark_exposure_retry_indeterminate(&request);
                }
                Err(error) => {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                        "could not read the exposure back after a retry; authority is indeterminate");
                    let _ = self.mark_exposure_retry_indeterminate(&request);
                }
            },
            Ok(false) => {
                let _ = self.install_exposure_cas_winner(peer, store, &request);
            }
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(),
                    generation = request.cas_base, %error,
                    "exposure retry failed");
                return Err(());
            }
        }
        let mut state = self.lock_state();
        if state
            .pending_exposure_retry
            .as_ref()
            .is_some_and(|pending| pending.token == request.token)
        {
            state.pending_exposure_retry = None;
        }
        if state.pending_exposure_retry.is_none() {
            state.exposure_retry_worker_active = false;
            return Ok(true);
        }
        Ok(false)
    }

    #[cfg(test)]
    pub(super) fn exposure_retry_state(&self) -> (bool, Option<u64>, u64) {
        let state = self.lock_state();
        (
            state.exposure_retry_worker_active,
            state
                .pending_exposure_retry
                .as_ref()
                .map(|request| request.token),
            state.exposure_retry_workers_spawned,
        )
    }

    #[cfg(test)]
    pub(super) fn cancel_exposure_retry_for_test(&self) {
        self.exposure_retry_shutdown.cancel();
    }

    /// Reconcile the precompiled per-member exposure claim in four short-lock
    /// sections: read the durable row, publish the intersection, CAS the durable
    /// record, and publish the committed result. The async `reconcile_lock` is
    /// distinct from `state` and spans the durable CAS without holding the
    /// authority lock over store I/O.
    pub(crate) async fn reconcile_exposure(self: &Arc<Self>, claims: MemberExposureClaims) -> bool {
        let guard = Arc::clone(&self.reconcile_lock).lock_owned().await;
        let admission = Arc::clone(self);
        self.run_authority_blocking("exposure reconciliation", move || {
            // Keep per-peer serialization through the durable compare-and-swap
            // and publication of the committed exposure record in memory, even
            // if the async caller is cancelled.
            let _guard = guard;
            admission.reconcile_exposure_blocking(claims)
        })
        .await
        .unwrap_or(false)
    }

    fn reconcile_exposure_blocking(self: &Arc<Self>, claims: MemberExposureClaims) -> bool {
        let Some((peer, store)) = self.exposure_context.as_ref().cloned() else {
            // Unit-only authorities have no durable peer identity and therefore
            // cannot accept an exposure authority transition.
            return false;
        };
        // AbsentMember remains a no-change claim. When the baseline is
        // indeterminate, however, the same delivery is an opportunity to reload
        // the existing durable authority without synthesizing any target.
        if claims.presence == ExposureClaimPresence::AbsentMember {
            return match self.recover_indeterminate_exposure_locked(peer, &store) {
                Ok(_) => true,
                Err(error) => {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                        "exposure recovery read failed; retaining indeterminate denial");
                    false
                }
            };
        }
        if self.exposure_indeterminate() {
            if let Err(error) = self.recover_indeterminate_exposure_locked(peer, &store) {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "exposure recovery before reconcile failed; retaining indeterminate denial");
                return false;
            }
        }
        // Classify the authoritative-absent discriminant before the transition
        // read. Absence with no membership is the valid static fallback.
        let target = match claims.presence {
            ExposureClaimPresence::AbsentMember => unreachable!("handled above"),
            ExposureClaimPresence::AbsentNoMember => (None, ExposureProvenance::Local),
            ExposureClaimPresence::PresentEmpty => (
                Some(Arc::<[ExposeEntry]>::from(Vec::new())),
                ExposureProvenance::OrgGrant,
            ),
            ExposureClaimPresence::PresentNonEmpty => {
                let Some(exposure) = claims.federation_exposure else {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                        "an exposure claim that should have entries was missing its payload");
                    return false;
                };
                if exposure.is_empty() {
                    tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                        "an exposure claim that should have entries was empty; refusing transition");
                    return false;
                }
                (Some(exposure.into()), ExposureProvenance::OrgGrant)
            }
        };
        let durable = match store.exposure_record(peer) {
            Ok(record) => record,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "exposure reconcile read failed; retaining fail-closed state");
                return false;
            }
        };

        // Read the durable row while the reconcile lock is held, but never while
        // the synchronous authority lock is held. A missing row uses the static
        // profile expose set as its initial durable baseline.
        let (durable_exposure, cas_base, durable_authority, current_provenance, live_latch) = {
            let mut state = self.lock_state();
            let static_expose = Arc::clone(&state.static_expose);
            let live_latch = state
                .pending_exposure_retry
                .as_ref()
                .is_some_and(|request| Self::exposure_retry_is_current_locked(&state, request));
            let durable_present = durable.is_some();
            let record = durable.unwrap_or(DurableExposureRecord {
                org_grant_exposure: None,
                exposure_provenance: ExposureProvenance::Local,
                exposure_generation: 0,
                authority_generation: 0,
            });
            if !live_latch {
                state.pending_exposure_retry = None;
            }
            if durable_present
                && !live_latch
                && (state.exposure_generation != record.exposure_generation
                    || state.org_grant_exposure.as_deref() != record.org_grant_exposure.as_deref()
                    || state.exposure_provenance != record.exposure_provenance
                    || state.authority_generation != record.authority_generation)
            {
                // A durable row may predate this process, but it must never
                // overwrite a retained same-generation D∩T retry latch.
                if !install_exposure_record_locked(&mut state, record.clone()) {
                    self.publish_gate_state(state);
                    return false;
                }
                state.latch_owner = None;
                self.catalog_authority_changed.notify_waiters();
            }
            let durable_authority = if durable_present {
                record.authority_generation
            } else {
                state.authority_generation
            };
            let durable_exposure: Option<Arc<[ExposeEntry]>> =
                record.org_grant_exposure.map(Arc::from);
            if !live_latch
                && exposure_entries_equal(
                    durable_exposure.as_deref().unwrap_or(&static_expose),
                    target.0.as_deref().unwrap_or(&static_expose),
                )
                && record.exposure_provenance == target.1
            {
                return true;
            }
            (
                durable_exposure,
                record.exposure_generation,
                durable_authority,
                record.exposure_provenance,
                live_latch,
            )
        };
        #[cfg(test)]
        {
            let pause = self.after_exposure_phase1.lock().unwrap().take();
            if let Some((entered, release)) = pause {
                let _ = entered.send(());
                let _ = release.blocking_recv();
            }
        }
        let token = self.reconcile_sequence.fetch_add(1, Ordering::Relaxed);
        let (phase2_authority, provisional) = {
            let mut state = self.lock_state();
            let durable_effective = durable_exposure.as_deref().unwrap_or(&state.static_expose);
            let target_effective = target.0.as_deref().unwrap_or(&state.static_expose);
            let intersection = exposure_intersection(durable_effective, target_effective);
            let narrows = !exposure_entries_equal(&intersection, durable_effective);
            let provisional = narrows || current_provenance != target.1 || live_latch;
            let next_authority = if provisional {
                let authority_base = state.authority_generation.max(durable_authority);
                let Some(next) =
                    Self::checked_generation_increment(authority_base, "authority_generation")
                else {
                    Self::close_locked(&mut state, "authority generation exhausted");
                    self.publish_gate_state(state);
                    return false;
                };
                state.authority_generation = state.authority_generation.max(next);
                next
            } else {
                // A pure widening remains at D until the durable record wins.
                state.authority_generation = state.authority_generation.max(durable_authority);
                state.authority_generation
            };
            // A newer serialized reconcile invalidates any queued request before
            // publishing its own intersection and latch-owner token.
            state.pending_exposure_retry = None;
            state.org_grant_exposure = Some(intersection.into());
            state.exposure_provenance = target.1;
            state.exposure_generation = cas_base;
            state.latch_owner = Some(token);
            (next_authority, provisional)
        };
        self.publish_authority_change();
        // Test-only observation point after the fail-closed intersection is installed and before durable storage is touched.
        #[cfg(any(test, feature = "fault-hooks"))]
        store.fault_hooks().check(FaultPoint::ExposureAfterLatch);

        let next_exposure_generation = match cas_base.checked_add(1) {
            Some(next) => next,
            None => {
                tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                    "exposure generation exhausted; fencing the peer");
                self.close("exposure generation exhausted");
                return false;
            }
        };
        let persisted_authority = if provisional {
            phase2_authority
        } else {
            match Self::checked_generation_increment(
                phase2_authority.max(durable_authority),
                "authority_generation",
            ) {
                Some(next) => next,
                None => {
                    self.close("authority generation exhausted");
                    return false;
                }
            }
        };
        let record = DurableExposureRecord {
            org_grant_exposure: target.0.as_deref().map(<[ExposeEntry]>::to_vec),
            exposure_provenance: target.1,
            exposure_generation: next_exposure_generation,
            authority_generation: persisted_authority,
        };
        let request = ExposureRetryRequest {
            token,
            cas_base,
            phase2_authority,
            target: target.0.clone(),
            record,
        };
        {
            let mut state = self.lock_state();
            if state.latch_owner != Some(token) || state.authority_generation != phase2_authority {
                return false;
            }
            state.pending_exposure_retry = Some(request.clone());
        }

        // The timed retry owner handles durable errors after this attempt.
        // Keeping the accepted intersection latched prevents failed writes
        // from re-enabling a withdrawn capability.
        #[cfg(test)]
        self.exposure_cas_attempts.fetch_add(1, Ordering::Relaxed);
        let cas_outcome = match store.exposure_compare_and_swap(peer, cas_base, &request.record) {
            Ok(true) => ExposureCasOutcome::Won,
            Ok(false) => ExposureCasOutcome::Lost,
            Err(error) => {
                tracing::warn!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                    "could not store a changed exposure");
                ExposureCasOutcome::Exhausted
            }
        };
        match cas_outcome {
            ExposureCasOutcome::Exhausted => {
                // Keep D∩T and hand the same generation/target to one serialized
                // backoff worker. The worker validates this latch-owner token
                // before every later CAS.
                self.enqueue_exposure_retry(request);
                false
            }
            ExposureCasOutcome::Lost => {
                // Only a genuine CAS miss may install the complete durable winner.
                let _ = self.install_exposure_cas_winner(peer, &store, &request);
                false
            }
            ExposureCasOutcome::Won => {
                #[cfg(any(test, feature = "fault-hooks"))]
                store
                    .fault_hooks()
                    .check(FaultPoint::ExposureAfterCommitBeforePublish);

                let committed = match store.exposure_record(peer) {
                    Ok(Some(record)) => record,
                    Ok(None) => {
                        tracing::error!(target: "runtime", peer_id = %peer.fingerprint(),
                            "stored a changed exposure but the durable row is absent");
                        self.enqueue_exposure_retry(request);
                        return false;
                    }
                    Err(error) => {
                        tracing::error!(target: "runtime", peer_id = %peer.fingerprint(), %error,
                            "could not read the exposure back to publish it; retaining latch for retry");
                        self.enqueue_exposure_retry(request);
                        return false;
                    }
                };
                self.publish_exposure_retry_commit(&request, committed)
            }
        }
    }

    pub(super) fn mirror_gate(&self, gate: &MutationGateState) {
        let Some((health, peer_key, peer_name)) = self.health.as_ref() else {
            return;
        };
        match gate {
            MutationGateState::Open => health.set_gate_open_for_peer(*peer_key, peer_name),
            MutationGateState::Closed(reason) => {
                health.set_gate_closed_for_peer(*peer_key, peer_name, reason.clone())
            }
        }
    }

    pub(super) fn publish_authority_change(&self) {
        self.catalog_authority_changed.notify_waiters();
        self.changed.notify_waiters();
    }

    fn publish_gate_state(&self, state: std::sync::MutexGuard<'_, PeerAdmissionState>) {
        let gate = state.gate.clone();
        drop(state);
        // Publish health and the wake together so a closed gate cannot leave
        // drain waiters asleep or health advertising admission as open.
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    pub(super) fn bind_session(
        &self,
        handle: SessionHandle,
        negotiated: &NegotiatedSession,
        poisoned: bool,
    ) -> Option<(u64, u64, CancellationToken)> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        if state.tombstoned
            || !local.allows_new
            || !self.new_session_allowed_locked(&state, unix_now_ms())
        {
            return None;
        }
        let Some(next_session_generation) =
            Self::checked_generation_increment(state.session_generation, "session_generation")
        else {
            Self::close_locked(&mut state, "session generation exhausted");
            self.publish_gate_state(state);
            return None;
        };
        if let Some(previous) = state.session.take() {
            previous.handle.fence();
            previous.fence.cancel();
        }
        state.rotating = false;
        state.session_generation = next_session_generation;
        let generation = state.session_generation;
        state.org_transport_gate.start_generation(generation);
        state.gate_generation = state.gate_generation.wrapping_add(1);
        state.demand_generation = state.demand_generation.wrapping_add(1);
        state.demand_limit = usize::try_from(negotiated.peer_max_in_flight)
            .unwrap_or(usize::MAX)
            .max(1);
        state.demand_capacity = Arc::new(Semaphore::new(state.demand_limit));
        state.generations.entry(generation).or_default().minting = !poisoned;
        let fence = CancellationToken::new();
        let authority = self.session_authority_snapshot(&state, generation);
        state.session = Some(AdmissionSession {
            release_build: Weak::new(),
            remote_pairing_ended: None,
            handle,
            generation,
            authority,
            facts: SessionFacts {
                session_generation: generation,
                peer_incarnation: negotiated.peer_incarnation.clone(),
                peer_ledger_epoch: negotiated.peer_ledger_epoch.clone(),
                peer_effects_v1: negotiated.peer_supports_effects(),
                peer_on_behalf_v1: negotiated.peer_supports_on_behalf(),
                peer_call_origin_v1: negotiated.peer_supports_call_origin(),
                peer_max_body: negotiated.peer_max_body_bytes,
            },
            serving_admission_open: false,
            catalog_rejected: false,
            fence: fence.clone(),
        });
        debug_assert!(state.session.as_ref().is_some_and(|session| {
            session.authority.session_generation == generation
                && session
                    .authority
                    .domains
                    .iter()
                    .all(|(org, snapshot)| org == &snapshot.org)
        }));
        state.gate = MutationGateState::Closed(if poisoned {
            GateCloseReason::poisoned_epoch()
        } else {
            "session recovery has not completed".into()
        });
        let gate = state.gate.clone();
        let authority_generation = state.authority_generation;
        drop(state);
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
        Some((generation, authority_generation, fence))
    }

    pub(super) fn has_other_connection_for_hello_log(&self) -> bool {
        // This is only a diagnostic snapshot; do not clear poison or run
        // admission's poison recovery. Read the count under the same lock so
        // binding cannot transfer a connection between the two observations.
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .session
            .as_ref()
            .is_some_and(|session| !session.fence.is_cancelled() && !session.handle.is_closed())
            || self.settled_hellos_for_logging.load(Ordering::Relaxed) != 0
    }

    pub(super) fn final_install(
        &self,
        generation: u64,
        slot: &PeerLinkHandle,
        execution_budget: &ExecutionBudget,
        max_in_flight: usize,
    ) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        let valid = local.allows_new
            && !state.tombstoned
            && self.new_session_allowed_locked(&state, unix_now_ms())
            // This is the same generation-scoped authority lock as the
            // mutation gate: no final install can bypass an armed transport
            // refusal or accidentally consume another generation's result.
            && state.org_transport_gate.is_admitted(generation)
            && state.session.as_ref().is_some_and(|session| {
                session.generation == generation
                    && !session.fence.is_cancelled()
                    && !session.handle.is_closed()
            })
            && !matches!(
                state.gate,
                MutationGateState::Closed(GateCloseReason::PoisonedEpoch(_))
            );
        if !valid {
            return false;
        }
        let session = state
            .session
            .as_ref()
            .expect("validated session disappeared");
        tracing::trace!(target: "runtime", generation,
            peer_incarnation = %session.facts.peer_incarnation,
            epoch = %session.facts.peer_ledger_epoch,
            has_effects_v1 = session.facts.peer_effects_v1,
            body_cap_bytes = session.facts.peer_max_body,
            "opening the admission of a peer");
        let exact_handle = session.handle.clone();
        // Resize while the authority lock still keeps this session closed to
        // inbound dispatch, so the new primary and its capacity linearize once.
        execution_budget.resize(max_in_flight);
        state.gate = MutationGateState::Open;
        state
            .session
            .as_mut()
            .expect("validated session disappeared")
            .serving_admission_open = true;
        state.generations.entry(generation).or_default().minting = true;
        slot.install_with_generation(exact_handle, generation);
        self.publish_gate_state(state);
        true
    }

    /// Hold the pure predicate result until `final_install` performs the
    /// generation and membership checks under the authority lock.
    #[cfg(test)]
    pub(super) fn hold_org_transport_result(
        &self,
        generation: u64,
        result: Result<OrgTransportAdmission, OrgBindingRefusal>,
    ) {
        let mut state = self.lock_state();
        state.org_transport_gate.hold(generation, result);
        drop(state);
        self.changed.notify_waiters();
    }

    pub(super) fn transport_gate_ready(&self) -> bool {
        self.lock_state().org_transport_gate.ready_for_session()
    }

    pub(super) fn down(&self, reason: &str) {
        let mut state = self.lock_state();
        Self::close_locked(&mut state, reason);
        state.session = None;
        self.publish_gate_state(state);
    }

    pub(super) fn close(&self, reason: &str) {
        let mut state = self.lock_state();
        Self::close_locked(&mut state, reason);
        self.publish_gate_state(state);
    }

    /// Close new origin mutations and serving dispatches without fencing the
    /// session handle. Already-started dispatches keep their guards and settle;
    /// the caller can still enqueue a terminal BYE on the writable transport.
    pub(super) fn close_session_admission(&self, reason: &str) {
        let mut state = self.lock_state();
        Self::close_session_admission_locked(&mut state, reason);
        self.publish_gate_state(state);
    }

    pub(super) fn withdraw_profile(&self, removed: bool) {
        let mut state = self.lock_state();
        // This runtime is being retired, even if a new pairing has
        // already started replacing it. The next runtime starts fresh.
        state.profile_pairing_removed |= removed;
        Self::close_session_admission_locked(&mut state, SNAPSHOT_ABSENT_BYE);
        self.publish_gate_state(state);
    }

    fn bump_authority_generation_or_close(state: &mut PeerAdmissionState) -> bool {
        let Some(next) =
            Self::checked_generation_increment(state.authority_generation, "authority_generation")
        else {
            Self::close_locked(state, "authority generation exhausted");
            return false;
        };
        state.authority_generation = next;
        true
    }

    pub(super) fn publish_roster_entry(&self, entry: RosterEntry) -> bool {
        debug_assert!(entry.effective_verified());
        if let Some((health, peer, name)) = &self.health {
            health.set_computer_for_peer(
                *peer,
                name,
                entry.device_class == Some(DeviceClass::Computer),
            );
        }
        let mut state = self.lock_state();
        if state.roster_entry.as_ref() != Some(&entry)
            && !Self::bump_authority_generation_or_close(&mut state)
        {
            let gate = state.gate.clone();
            drop(state);
            self.mirror_gate(&gate);
            self.publish_authority_change();
            return false;
        }
        state.roster_entry = Some(entry.clone());
        state.roster_pairing_removed = false;
        state
            .org_transport_gate
            .set_required(matches!(entry.provenance, Provenance::OrgGrant(_)));
        state.membership_latched = !entry.effective_verified();
        if !state.membership_latched {
            state.membership_token = CancellationToken::new();
        }
        drop(state);
        self.publish_authority_change();
        true
    }

    /// Publish a downgrade before its durable write. The lock, gate, provider
    /// authority, and close signal all move together so no reader can admit a
    /// mutation after the downgrade becomes observable.
    pub(super) fn publish_roster_downgrade(&self, entry: RosterEntry) -> bool {
        self.publish_roster_refusal(entry, false)
    }

    pub(super) fn withdraw_roster_entry(&self, entry: RosterEntry) -> bool {
        self.publish_roster_refusal(entry, true)
    }

    fn publish_roster_refusal(&self, entry: RosterEntry, row_withdrawn: bool) -> bool {
        if let Some((health, peer, name)) = &self.health {
            health.set_computer_for_peer(*peer, name, false);
        }
        let mut state = self.lock_state();
        if state.roster_entry.as_ref() != Some(&entry)
            && !Self::bump_authority_generation_or_close(&mut state)
        {
            let gate = state.gate.clone();
            drop(state);
            self.mirror_gate(&gate);
            self.publish_authority_change();
            return false;
        }
        let hard_fence = matches!(
            entry.provenance,
            Provenance::OrgGrant(OrgMembership::Tombstoned)
        );
        state
            .org_transport_gate
            .set_required(matches!(entry.provenance, Provenance::OrgGrant(_)));
        state.roster_pairing_removed = row_withdrawn || entry.gone_from_account;
        state.roster_entry = Some(entry);
        state.membership_latched = true;
        for provider in state.providers.values_mut() {
            // DRAIN retires admission but deliberately does not cancel a
            // provider future: serving-side ledgered work owns its own terminal
            // deadline and must not be turned into a manufactured ambiguity.
            // Only re-exported watches stop at the drain's start.
            provider.begin_draining();
        }
        if hard_fence {
            state.membership_token.cancel();
            Self::close_locked(&mut state, RECIPIENT_TOMBSTONED_BYE);
        } else {
            Self::close_gate_locked(&mut state, FED_SUSPENDED_BYE);
        }
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.publish_authority_change();
        self.publish_remote_providers_change();
        true
    }

    /// Latch the local membership axis in this peer's synchronous state. The
    /// shared authority is the source of truth; this local state only closes
    /// the mutation/provider gates and drives the existing drain machinery.
    pub(super) fn publish_local_membership_downgrade(&self, hard_fence: bool) {
        let _local_barrier = self.local_membership.admission_barrier();
        let mut state = self.lock_state();
        for provider in state.providers.values_mut() {
            provider.begin_draining();
        }
        if hard_fence {
            Self::close_session_admission_locked(&mut state, SENDER_MEMBERSHIP_FENCED_BYE);
        } else {
            Self::close_gate_locked(&mut state, FED_SUSPENDED_BYE);
        }
        self.publish_gate_state(state);
        self.publish_remote_providers_change();
    }

    pub(super) fn effective_verified(&self) -> bool {
        let state = self.lock_state();
        Self::effective_verified_locked(&state)
    }

    /// Bookkeeping and confirmations use transport authority, not a pinned
    /// capability set. Permission edits must not disconnect an otherwise valid
    /// session; final_start rechecks capabilities and verification before execution.
    fn session_admission_open_locked(
        state: &PeerAdmissionState,
        local: &crate::roster::LocalMembershipGate,
        expected: &DispatchAuthoritySnapshot,
    ) -> bool {
        !state.tombstoned
            && !state.membership_latched
            && !state.exposure_indeterminate
            && !state.tombstone_token.is_cancelled()
            && state.session.as_ref().is_some_and(|session| {
                session.generation == expected.session_generation
                    && session.serving_admission_open
                    && !session.fence.is_cancelled()
            })
            && state.authority_generation == expected.authority_generation
            && local.allows_new
            && local.generation == expected.local_membership_generation
    }

    /// Why no call of this session may start, or `None` if its calls may.
    ///
    /// Nothing was sent for the refused call, but neither code may say "never
    /// ran". An answer names its effect, not the attempt. The calling machine
    /// may already have resent the same effect on a new connection, where it
    /// can be running. "Never ran" from the old connection would then invite a
    /// second run under a new effect id. `refuse_unless_other_copy` finds only
    /// a copy that has already arrived here.
    ///
    /// `fed_session_closed` leaves the outcome open until the calling machine
    /// has reconnected and asked the ledger, which gives the proven answer. It
    /// waits for the old session to end, so the code is only for a session
    /// that is sure to end:
    /// - a replaced or closed session has its fence cancelled, which ends its
    ///   loop;
    /// - `serving_admission_open` never opens again for a session. Whoever
    ///   closes it also has the `bye` sent, directly or through a control for
    ///   the connection manager. A profile reload whose control does not get
    ///   through fails and is retried;
    /// - a removed or suspended device, and this computer's own suspension,
    ///   queue a control that is never dropped, and the connection manager
    ///   then closes the session.
    ///
    /// A changed trust epoch closes the session only when its next call or
    /// confirmation arrives, and an idle session may stay open for long. That
    /// refusal keeps `fed_admission_fenced`, which is settled at once as
    /// "outcome unknown".
    fn session_refusal_locked(
        state: &PeerAdmissionState,
        local: &crate::roster::LocalMembershipGate,
        expected: &DispatchAuthoritySnapshot,
    ) -> Option<&'static str> {
        let serving = state.session.as_ref().is_some_and(|session| {
            session.generation == expected.session_generation
                && session.serving_admission_open
                && !session.fence.is_cancelled()
        });
        if !serving
            || state.tombstoned
            || state.tombstone_token.is_cancelled()
            || state.membership_latched
            || !local.allows_new
        {
            Some("fed_session_closed")
        } else if !Self::session_admission_open_locked(state, local, expected)
            || !Self::effective_verified_locked(state)
        {
            Some("fed_admission_fenced")
        } else {
            None
        }
    }

    pub(crate) fn session_refusal(
        &self,
        expected: &DispatchAuthoritySnapshot,
    ) -> Option<&'static str> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        Self::session_refusal_locked(&self.lock_state(), &local, expected)
            .or_else(|| self.phone_leave_fenced().then_some("fed_admission_fenced"))
    }

    /// Recheck every authorization predicate at the dispatch linearization
    /// point. The lock is held while the current trust and capability state are
    /// read and while the call is marked running, so a concurrent withdrawal
    /// cannot slip between validation and execution.
    ///
    /// Nothing has been sent for a call refused here. If its session goes on,
    /// the code says so to the calling machine: `fed_not_exposed` when the
    /// device may not make the call now, and `fed_not_ready` when it may, but
    /// the grant changed since the call was checked or the module is not
    /// available yet. [`Self::session_refusal_locked`] has the other codes.
    #[cfg(test)]
    pub(crate) fn final_start(
        self: &Arc<Self>,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Option<InboundDispatchGuard> {
        self.final_start_checked(peer, surface, module, name, snapshot)
            .ok()
    }

    pub(crate) fn final_start_checked(
        self: &Arc<Self>,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<InboundDispatchGuard, &'static str> {
        self.start_exposed(peer, surface, module, name, snapshot, true)
    }

    #[cfg(test)]
    pub(crate) fn subscription_still_exposed(
        self: &Arc<Self>,
        peer: &Peer,
        module: &str,
        op: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> bool {
        self.subscription_recheck(peer, module, op, snapshot)
            .is_ok()
    }

    /// [`Self::subscription_still_exposed`] with its refusal: `fed_not_ready`
    /// while the module's sharing is unavailable or its grant just changed,
    /// otherwise a code that says the watch is refused.
    pub(crate) fn subscription_recheck(
        self: &Arc<Self>,
        peer: &Peer,
        module: &str,
        op: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<(), &'static str> {
        // A rename pauses new calls, not the authority of an existing watch.
        // The daemon ends the watch when the owner publishes its new epoch.
        self.start_exposed(
            peer,
            CallSurfaceKind::Management,
            module,
            op,
            snapshot,
            false,
        )
        .map(drop)
    }

    fn start_exposed(
        self: &Arc<Self>,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &DispatchAuthoritySnapshot,
        check_rename: bool,
    ) -> Result<InboundDispatchGuard, &'static str> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        // Recheck absolute management ceilings here as well as at the route
        // boundary; a named switch cannot override class or local-only rules.
        let batch_offer = crate::remote_pairing_batch::offer_operation(module, surface, name);
        if (matches!(surface, CallSurfaceKind::Management)
            && crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS.contains(&name))
            || (matches!(surface, CallSurfaceKind::Management)
                && fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name)
                && !state
                    .roster_entry
                    .as_ref()
                    .and_then(|entry| entry.device_class)
                    .is_some_and(|class| class.may_call_vault_operation(name)))
            || (fed_core::profile::CONSUMED_SERVICES.contains(&module)
                && !fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name)
                && state
                    .roster_entry
                    .as_ref()
                    .and_then(|entry| entry.device_class)
                    != Some(DeviceClass::Computer))
        {
            return Err("fed_not_exposed");
        }
        if let Some(code) = Self::session_refusal_locked(&state, &local, snapshot) {
            return Err(code);
        }
        if self.phone_leave_fenced() {
            return Err("fed_admission_fenced");
        }
        let phone_management = super::phone_management::operation(module, surface, name).is_some();
        // Checked against the current publication, after every gate above:
        // a module whose switches are not known yet is never dispatched, and
        // the caller hears that it is not ready rather than not shared, even
        // when the verdict appeared after the call's snapshot was taken.
        if matches!(surface, CallSurfaceKind::Management)
            && state.unavailable_modules.contains(module)
            && !batch_offer
            && !phone_management
        {
            return Err("fed_not_ready");
        }
        if Self::device_access_pending_locked(&state)
            && !crate::consent_key::is_approval_operation(module, surface, name)
            && !declared_operations::is_own_declared_operation_call(module, surface, name)
            && !batch_offer
        {
            return Err("fed_not_ready");
        }
        let class = state
            .roster_entry
            .as_ref()
            .and_then(|entry| entry.device_class);
        let level = Self::proof_level_locked(&state);
        let declaration = (!batch_offer && !phone_management)
            .then(|| snapshot.declaration_only_fence(peer, module, surface, name))
            .flatten()
            .filter(|fence| fence.permits_peer(class, level));
        if declaration.is_some()
            && state.device_access.as_ref().is_some_and(|input| {
                input
                    .catalog
                    .declarations
                    .get(module)
                    .is_some_and(|declaration| declaration.unread)
            })
        {
            return Err(crate::forwarder::FED_NOT_READY);
        }
        // These built-ins use the live roster class instead of an exposure
        // entry. Unary dispatch checks the bind identity, and watches require
        // phones to have proved their release build before opening.
        let builtin = if batch_offer {
            Some(crate::remote_pairing_batch::class_admits(class))
        } else if phone_management {
            Some(class == Some(DeviceClass::Phone) && level.carries_mark())
        } else if crate::consent_key::is_approval_operation(module, surface, name) {
            Some(
                crate::consent_key::approval_class_admits(class, name)
                    && (name != crate::presence::WATCH
                        || class == Some(DeviceClass::App)
                        || level.carries_mark()),
            )
        } else if declared_operations::is_own_declared_operation_call(module, surface, name) {
            Some(declared_operations::class_admits_own_call(class, name))
        } else {
            None
        };
        // `allowed_now` reads only the current grants. `allowed` also asks that
        // the snapshot has the same permission, because the call was placed on
        // the grant found there.
        let (allowed_now, allowed) = match builtin {
            Some(admitted) => (admitted, admitted),
            None => {
                let current = grants::GrantProjection::current(&mut state, level);
                let listed = current
                    .as_ref()
                    .is_some_and(|grants| grants.lists(peer, surface, module, name));
                let declared = current
                    .as_ref()
                    .and_then(|grants| grants.declaration(surface, module, name));
                (
                    listed || declared.is_some(),
                    (listed && snapshot.device_selects(surface, module, name))
                        || (declaration.is_some() && declaration == declared),
                )
            }
        };
        let operation = crate::device_access::Operation::for_call(surface, module, name);
        if !allowed
            || (!batch_offer && snapshot.exposure_indeterminate)
            || (!phone_management && !Self::grant_unchanged_locked(&state, snapshot, &operation))
        {
            let restarting = !batch_offer
                && Self::restart_offers_locked(&state, level)
                    .is_some_and(|offers| offers.contains(peer, surface, module, name));
            return Err(if allowed_now || restarting {
                crate::forwarder::FED_NOT_READY
            } else {
                "fed_not_exposed"
            });
        }
        if check_rename && state.scope_rename_pending {
            return Err("fed_busy");
        }
        let scope_dispatches = if check_rename {
            state
                .scope_dispatches
                .checked_add(1)
                .ok_or("fed_admission_fenced")?
        } else {
            state.scope_dispatches
        };
        state.inbound_dispatches = state
            .inbound_dispatches
            .checked_add(1)
            .ok_or("fed_admission_fenced")?;
        // The final start's guard is held through dispatch, under the scope
        // the call was placed on, so a rename waits for it.
        state.scope_dispatches = scope_dispatches;
        Ok(InboundDispatchGuard {
            authority: Arc::downgrade(self),
            scope: check_rename,
        })
    }

    pub(super) fn roster_entry(&self) -> Option<RosterEntry> {
        self.lock_state().roster_entry.clone()
    }

    pub(super) fn unpaired_there(&self) -> bool {
        self.health
            .as_ref()
            .is_some_and(|(health, peer, _)| health.unpaired_there(*peer))
    }

    /// The goodbye for a device whose pairing ended for good, or `None`. Local
    /// callers keep getting the code of the closed gate. The removal has flags
    /// of its own, because a deleted row of an organization's device is
    /// published as `Suspended` and would look like a pause.
    pub(super) fn pairing_removal_bye(&self) -> Option<&'static str> {
        let state = self.lock_state();
        ((state.profile_pairing_removed || state.roster_pairing_removed)
            && state
                .roster_entry
                .as_ref()
                .is_some_and(|entry| entry.device_class.is_some()))
        .then_some(RECIPIENT_TOMBSTONED_BYE)
    }

    fn note_roster_pairing_removed(&self, observed: Option<&RosterEntry>) {
        let mut state = self.lock_state();
        if observed.is_some() && state.roster_entry.as_ref() == observed {
            state.roster_pairing_removed = true;
        }
    }

    pub(super) fn roster_version(&self) -> u64 {
        self.lock_state()
            .roster_entry
            .as_ref()
            .map_or(0, |entry| entry.roster_version)
    }

    pub(super) fn membership_refused(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local_refused = !self.local_membership.gate().allows_new;
        self.lock_state().membership_latched || local_refused
    }

    pub(super) fn soft_membership_refused(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        (state.membership_latched || !local.allows_new) && !state.tombstoned && !local.hard_fenced
    }

    pub(super) fn inbound_dispatches(&self) -> usize {
        self.lock_state().inbound_dispatches
    }

    pub(super) fn membership_status_with_store(
        store: &FedStore,
        peer: &Peer,
        admission: &PeerAdmission,
        origin: PeerOrigin,
    ) -> PeerMembershipStatus {
        let admission_refused = admission.membership_refused();
        let admission_entry = admission.roster_entry();
        match store.roster_entry(peer.public_key) {
            Ok(Some(entry)) => {
                if !admission_refused && entry.effective_verified() {
                    PeerMembershipStatus::Allowed
                } else if is_unpaired_discovered_peer(
                    origin,
                    Some(&entry),
                    admission_entry.as_ref(),
                ) {
                    PeerMembershipStatus::Unpaired
                } else if entry.gone_from_account {
                    // This turn may close the session before the roster refresh
                    // publishes the same removal to the connection manager.
                    admission.note_roster_pairing_removed(admission_entry.as_ref());
                    PeerMembershipStatus::Removed
                } else {
                    PeerMembershipStatus::Refused
                }
            }
            Ok(None) => {
                if !admission_refused
                    && admission
                        .reconnect_authority
                        .as_ref()
                        .is_some_and(|(key, roster)| roster.leave_teardown.defers_missing_row(*key))
                {
                    return PeerMembershipStatus::Leaving;
                }
                if admission_entry
                    .as_ref()
                    .is_some_and(RosterEntry::effective_verified)
                {
                    admission.note_roster_pairing_removed(admission_entry.as_ref());
                }
                if is_unpaired_discovered_peer(origin, None, admission_entry.as_ref()) {
                    PeerMembershipStatus::Unpaired
                } else {
                    PeerMembershipStatus::Refused
                }
            }
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer.public_key.fingerprint(),
                    name = %peer.name, %error,
                    "membership lookup failed; refusing new connections");
                if admission_refused {
                    PeerMembershipStatus::Refused
                } else {
                    PeerMembershipStatus::Unreadable
                }
            }
        }
    }

    /// The in-memory half of the one accessor's gate (N1 design §4.2): the
    /// conjunction `new_session_allowed` uses, plus the peer being effectively
    /// verified and not tombstoned. A peer that could not open a new session
    /// right now is not named and not sealed to either.
    pub(super) fn serves_learned_facts(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        local.allows_new
            && self.new_session_allowed_locked(&state, unix_now_ms())
            && Self::effective_verified_locked(&state)
            && !state.tombstoned
    }

    pub(super) fn new_session_allowed(&self) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        local.allows_new && self.new_session_allowed_locked(&state, unix_now_ms())
    }

    pub(super) fn new_session_allowed_locked(
        &self,
        state: &PeerAdmissionState,
        now_ms: u64,
    ) -> bool {
        if state.tombstoned
            || state.membership_latched
            || state.exposure_indeterminate
            || self.phone_leave_fenced()
        {
            return false;
        }
        let Some(entry) = state.roster_entry.as_ref() else {
            return false;
        };
        match self.reconnect_authority.as_ref() {
            Some((peer, roster)) => roster.org_session_admission_fresh(*peer, entry, now_ms),
            None => org_session_admission_fresh(entry, now_ms),
        }
    }

    pub(crate) fn phone_leave_fenced(&self) -> bool {
        self.reconnect_authority
            .as_ref()
            .is_some_and(|(key, roster)| roster.leave_teardown.fenced(*key))
    }

    pub(super) fn membership_token(&self) -> CancellationToken {
        self.lock_state().membership_token.clone()
    }

    /// Refuse new work immediately while leaving the established transport able
    /// to carry its terminal. The full tombstone is published after that write.
    pub(super) fn close_tombstone_admission(&self) {
        let mut state = self.lock_state();
        state.tombstoned = true;
        Self::close_session_admission_locked(&mut state, RECIPIENT_TOMBSTONED_BYE);
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.publish_authority_change();
    }

    pub(super) fn publish_tombstone(&self) {
        let mut state = self.lock_state();
        state.tombstoned = true;
        state.tombstone_token.cancel();
        Self::close_locked(&mut state, RECIPIENT_TOMBSTONED_BYE);
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.publish_authority_change();
    }

    /// Clear only the tombstone axis. The roster latch remains authoritative,
    /// so a superseded peer cannot become admissible without a fresh pairing.
    /// Returns whether there was a tombstone to clear.
    pub(super) fn clear_tombstone(&self) -> bool {
        let mut state = self.lock_state();
        if !state.tombstoned {
            return false;
        }
        state.tombstoned = false;
        // Never uncancel the old token: guards and stale tasks retain the
        // cancellation observed when the tombstone was published.
        state.tombstone_token = CancellationToken::new();
        drop(state);
        self.publish_authority_change();
        true
    }

    pub(super) fn poison_epoch(&self, epoch: &str) {
        let mut state = self.lock_state();
        if state
            .session
            .as_ref()
            .is_some_and(|session| session.facts.peer_ledger_epoch == epoch)
        {
            Self::close_locked(&mut state, GateCloseReason::poisoned_epoch());
        }
        let gate = state.gate.clone();
        drop(state);
        if let Some((health, peer_key, peer_name)) = self.health.as_ref() {
            health.set_poisoned_epoch_for_peer(*peer_key, peer_name, Some(epoch.to_string()));
        }
        self.mirror_gate(&gate);
        self.changed.notify_waiters();
    }

    pub(super) fn is_tombstoned(&self) -> bool {
        self.lock_state().tombstoned
    }

    pub(super) fn tombstone_token(&self) -> CancellationToken {
        self.lock_state().tombstone_token.clone()
    }

    fn try_register_provider_locked(
        state: &mut PeerAdmissionState,
        local_allows_new: bool,
    ) -> Option<u64> {
        if !local_allows_new || !Self::permits_reexport_locked(state) {
            return None;
        }
        let generation = state.next_provider_generation;
        state.next_provider_generation = state.next_provider_generation.wrapping_add(1);
        state.providers.insert(
            generation,
            ProviderGeneration {
                lifecycle: ProviderLifecycle::Registering,
                accepted_futures: 0,
                open_watches: 0,
                serve_terminated: false,
                force_cancel: CancellationToken::new(),
                drain_started: CancellationToken::new(),
            },
        );
        Some(generation)
    }

    pub(super) fn try_register_provider(&self) -> Option<u64> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        Self::try_register_provider_locked(&mut state, local.allows_new)
    }

    #[cfg(test)]
    pub(super) fn register_provider(&self) -> u64 {
        self.try_register_provider()
            .expect("provider registration requires an admitted local membership")
    }

    pub(super) fn provider_activation_valid_locked(
        state: &PeerAdmissionState,
        local_allows_new: bool,
        generation: u64,
    ) -> bool {
        let old_generations_clear = state.providers.iter().all(|(old_generation, provider)| {
            *old_generation == generation
                || provider.lifecycle != ProviderLifecycle::Draining
                || (provider.serve_terminated
                    && Self::provider_quiescent_locked(state, *old_generation))
        });
        local_allows_new
            && Self::permits_reexport_locked(state)
            && old_generations_clear
            && state
                .session
                .as_ref()
                .is_some_and(|session| !session.fence.is_cancelled())
            && state.providers.get(&generation).is_some_and(|provider| {
                provider.lifecycle == ProviderLifecycle::Registering && !provider.serve_terminated
            })
    }

    pub(super) fn activate_provider_locked(
        state: &mut PeerAdmissionState,
        local_allows_new: bool,
        generation: u64,
    ) -> bool {
        if !Self::provider_activation_valid_locked(state, local_allows_new, generation) {
            return false;
        }
        state
            .providers
            .get_mut(&generation)
            .expect("validated provider registration must still exist")
            .lifecycle = ProviderLifecycle::Active;
        true
    }

    #[cfg(test)]
    pub(super) fn activate_provider(&self, generation: u64) -> bool {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        let activated = Self::activate_provider_locked(&mut state, local.allows_new, generation);
        drop(state);
        if activated {
            self.changed.notify_waiters();
        }
        activated
    }

    pub(super) fn abandon_provider(&self, generation: u64) {
        let mut state = self.lock_state();
        if state
            .providers
            .get(&generation)
            .is_some_and(|provider| provider.accepted_futures == 0)
        {
            state.providers.remove(&generation);
        }
        drop(state);
        self.changed.notify_waiters();
    }

    pub(super) fn freeze_provider(&self, generation: u64) {
        let mut state = self.lock_state();
        if let Some(provider) = state.providers.get_mut(&generation) {
            provider.begin_draining();
        }
        drop(state);
        self.forget_machine_provider(generation);
        self.changed.notify_waiters();
        self.publish_remote_providers_change();
    }

    /// Freeze this generation if no call runs on it, and say whether it is
    /// frozen. Both happen under one lock, so no call can come in between.
    pub(super) fn freeze_idle_provider(&self, generation: u64) -> bool {
        let mut state = self.lock_state();
        if !Self::provider_idle_locked(&state, generation) {
            return false;
        }
        if let Some(provider) = state.providers.get_mut(&generation) {
            provider.begin_draining();
        }
        drop(state);
        self.forget_machine_provider(generation);
        self.changed.notify_waiters();
        self.publish_remote_providers_change();
        true
    }

    /// Wake `callosum.remote_providers_watch`: this peer's re-exported
    /// providers or its away state changed.
    pub(super) fn publish_remote_providers_change(&self) {
        if let Some((health, _, _)) = &self.health {
            health.remote_providers_changed();
        }
    }

    pub(super) fn provider_task_terminated(&self, generation: u64) -> bool {
        let mut state = self.lock_state();
        let unexpected = state
            .providers
            .get_mut(&generation)
            .is_some_and(|provider| {
                let unexpected =
                    !provider.serve_terminated && provider.lifecycle != ProviderLifecycle::Draining;
                provider.serve_terminated = true;
                unexpected
            });
        drop(state);
        self.changed.notify_waiters();
        if unexpected {
            self.publish_remote_providers_change();
        }
        unexpected
    }

    pub(super) fn provider_serve_terminated(&self, generation: u64) -> bool {
        self.lock_state()
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.serve_terminated)
    }

    #[cfg(test)]
    pub(super) fn provider_lifecycle_count(&self, lifecycle: ProviderLifecycle) -> usize {
        self.lock_state()
            .providers
            .values()
            .filter(|provider| provider.lifecycle == lifecycle)
            .count()
    }

    #[cfg(test)]
    pub(super) fn provider_count(&self) -> usize {
        self.lock_state().providers.len()
    }

    #[cfg(test)]
    pub(super) fn next_provider_generation(&self) -> u64 {
        self.lock_state().next_provider_generation
    }

    #[cfg(test)]
    pub(super) fn latest_provider_generation(&self) -> Option<u64> {
        self.lock_state().providers.keys().next_back().copied()
    }

    pub(super) fn force_cancel_provider(&self, generation: u64) {
        let token = self
            .lock_state()
            .providers
            .get(&generation)
            .map(|provider| provider.force_cancel.clone());
        if let Some(token) = token {
            token.cancel();
        }
    }

    fn provider_quiescent_locked(state: &PeerAdmissionState, generation: u64) -> bool {
        state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.accepted_futures == 0)
            && Self::provider_guards_clear_locked(state, generation)
    }

    /// Whether no call runs on this generation. An open watch is no call.
    fn provider_idle_locked(state: &PeerAdmissionState, generation: u64) -> bool {
        state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.accepted_futures == provider.open_watches)
            && Self::provider_guards_clear_locked(state, generation)
    }

    fn provider_guards_clear_locked(state: &PeerAdmissionState, generation: u64) -> bool {
        state.guards.values().all(|guard| {
            guard.provider_generation != Some(generation)
                || guard.state == MutationGuardState::Disarmed
        })
    }

    pub(super) fn any_provider_idle(&self, generations: &[u64]) -> bool {
        let state = self.lock_state();
        generations
            .iter()
            .any(|generation| Self::provider_idle_locked(&state, *generation))
    }

    /// Return as soon as no call runs on one of these generations. Without any
    /// generation there is nothing to wait for, and this never returns.
    pub(super) async fn wait_any_provider_idle(&self, generations: &[u64]) {
        loop {
            let notified = self.changed.notified();
            if self.any_provider_idle(generations) {
                return;
            }
            notified.await;
        }
    }

    pub(super) async fn wait_provider_work_quiescent(&self, generation: u64) {
        loop {
            let notified = self.changed.notified();
            if Self::provider_quiescent_locked(&self.lock_state(), generation) {
                return;
            }
            notified.await;
        }
    }

    fn provider_fully_quiescent(&self, generation: u64) -> bool {
        let state = self.lock_state();
        state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.serve_terminated)
            && Self::provider_quiescent_locked(&state, generation)
    }

    pub(super) async fn wait_provider_fully_quiescent(&self, generation: u64) {
        loop {
            let notified = self.changed.notified();
            if self.provider_fully_quiescent(generation) {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn retire_provider(&self, generation: u64) -> bool {
        let mut state = self.lock_state();
        let fully_quiescent = state
            .providers
            .get(&generation)
            .is_none_or(|provider| provider.serve_terminated)
            && Self::provider_quiescent_locked(&state, generation);
        if !fully_quiescent {
            return false;
        }
        state.providers.remove(&generation);
        true
    }

    /// Take a call in through this generation.
    pub(super) fn handler_permit(self: &Arc<Self>, generation: u64) -> Option<HandlerPermit> {
        self.provider_permit(generation, false)
    }

    /// Take a watch in through this generation.
    pub(super) fn watch_permit(self: &Arc<Self>, generation: u64) -> Option<HandlerPermit> {
        self.provider_permit(generation, true)
    }

    fn provider_permit(self: &Arc<Self>, generation: u64, watch: bool) -> Option<HandlerPermit> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let mut state = self.lock_state();
        if !local.allows_new || !Self::permits_reexport_locked(&state) {
            return None;
        }
        // A rotation close fences the retiring session before the successor is
        // bound, but re-export providers are retained across the rotation. A
        // call accepted in that window parks: a mutating call waits in
        // `begin_mutation` and mints with the successor's facts, and a pure
        // call waits at the link's demand gate and is written on the successor
        // with the retiring session's facts, which describe the same peer.
        let facts = state.session.as_ref().and_then(|session| {
            (!session.fence.is_cancelled() || state.rotating).then(|| session.facts.clone())
        })?;
        let provider = state.providers.get_mut(&generation)?;
        if provider.lifecycle != ProviderLifecycle::Active {
            return None;
        }
        provider.accepted_futures += 1;
        provider.open_watches += usize::from(watch);
        Some(HandlerPermit {
            authority: Arc::clone(self),
            provider_generation: generation,
            watch,
            force_cancel: provider.force_cancel.clone(),
            drain_started: provider.drain_started.clone(),
            facts,
        })
    }

    fn permits_reexport_locked(state: &PeerAdmissionState) -> bool {
        !state.tombstoned
            && Self::effective_verified_locked(state)
            && state
                .roster_entry
                .as_ref()
                .and_then(|entry| entry.device_class)
                == Some(DeviceClass::Computer)
    }

    /// Retained, restarted and live reservation bytes for one peer. Both
    /// reservation totals are kept current as they change, so this is constant
    /// time however many guards are open.
    pub(super) fn origin_send_log_usage_locked(state: &PeerAdmissionState) -> u64 {
        #[cfg(test)]
        state.origin_usage_scans.fetch_add(1, Ordering::Relaxed);
        let total = u128::from(state.origin_send_log.recorded_body_bytes)
            + state.origin_send_log.restarted_reservations.total_bytes()
            + state.guards.live_reservation_bytes();
        u64::try_from(total).unwrap_or(u64::MAX)
    }

    fn origin_send_log_near_hard_cap_locked(state: &PeerAdmissionState, usage: u64) -> bool {
        let trigger = if state.origin_send_log.hard_cap_bytes == ORIGIN_SEND_LOG_HARD_CAP_BYTES {
            ORIGIN_SEND_LOG_COMPACTION_TRIGGER_BYTES
        } else {
            state.origin_send_log.hard_cap_bytes.saturating_mul(7) / 8
        };
        usage >= trigger
    }

    fn release_origin_reservation_locked(state: &mut PeerAdmissionState, effect: &EffectRef) {
        if let Some(id) = state.guards.reserved_guard_for_effect(effect) {
            state.guards.get_mut(&id).unwrap().origin_reservation_bytes = 0;
        } else {
            state.origin_send_log.restarted_reservations.remove(effect);
        }
    }

    /// Rebuild origin capacity before this peer opens mutation admission. The
    /// store query completes before taking the authority lock.
    pub(super) fn reconstruct_origin_send_log_capacity(
        &self,
        store: &FedStore,
        peer_fp: &str,
    ) -> bool {
        let snapshot = match store.send_log_capacity_snapshot(peer_fp) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                    "send-log capacity reconstruction failed");
                let mut state = self.lock_state();
                state.origin_send_log.ready = false;
                state.origin_send_log.drained = true;
                return false;
            }
        };
        let mut state = self.lock_state();
        state.origin_send_log.recorded_body_bytes = snapshot.recorded_body_bytes;
        state.origin_send_log.restarted_reservations = RestartedReservations::new(
            snapshot
                .unsettled_effects
                .into_iter()
                .map(|effect| (effect, state.origin_send_log.reservation_bytes))
                .collect(),
        );
        state.origin_send_log.ready = true;
        let usage = Self::origin_send_log_usage_locked(&state);
        state.origin_send_log.drained = usage >= state.origin_send_log.hard_cap_bytes;
        let near_hard_cap = Self::origin_send_log_near_hard_cap_locked(&state, usage);
        drop(state);
        near_hard_cap
    }

    /// Read the retained bytes again when the count is what holds calls back.
    ///
    /// Removing a computer drops its bodies in the store, often from another
    /// process, and nobody tells this count. If the same computer is paired
    /// again while this runtime lives, the count would stay too high. The count
    /// is only ever too high, so there is no need to look before it matters.
    ///
    /// A settlement commits its body first and counts it afterwards. The new
    /// total is used only if none can have been between the two: no call was
    /// open before and after the read, none began in between, and every
    /// reservation from before the restart still belongs to an unsettled row.
    pub(super) fn recount_origin_bodies(&self, store: &FedStore, peer_fp: &str) {
        let quiet = |state: &PeerAdmissionState| {
            state
                .guards
                .values()
                .all(|guard| guard.state == MutationGuardState::Disarmed)
        };
        let (next_guard_id, restarted) = {
            let state = self.lock_state();
            let usage = Self::origin_send_log_usage_locked(&state);
            let holds_back = state.origin_send_log.drained
                || Self::origin_send_log_near_hard_cap_locked(&state, usage);
            if !state.origin_send_log.ready || !holds_back || !quiet(&state) {
                return;
            }
            (
                state.next_guard_id,
                state.origin_send_log.restarted_reservations.by_effect.len(),
            )
        };
        let snapshot = match store.send_log_capacity_snapshot(peer_fp) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::error!(target: "runtime", peer_id = %peer_fp, %error,
                    "send-log capacity recount failed");
                return;
            }
        };
        let unsettled: HashSet<_> = snapshot.unsettled_effects.into_iter().collect();
        let mut state = self.lock_state();
        let reserved = &state.origin_send_log.restarted_reservations.by_effect;
        if state.next_guard_id == next_guard_id
            && quiet(&state)
            && reserved.len() == restarted
            && reserved.keys().all(|effect| unsettled.contains(effect))
        {
            state.origin_send_log.recorded_body_bytes = snapshot.recorded_body_bytes;
        }
    }

    /// Convert a live or reconstructed reservation into the body that a newly
    /// recorded terminal durably retained.
    pub(crate) fn record_origin_terminal(&self, effect: &EffectRef, body_bytes: u64) {
        let mut state = self.lock_state();
        Self::release_origin_reservation_locked(&mut state, effect);
        state.origin_send_log.recorded_body_bytes = state
            .origin_send_log
            .recorded_body_bytes
            .saturating_add(body_bytes);
        let usage = Self::origin_send_log_usage_locked(&state);
        let near_hard_cap = Self::origin_send_log_near_hard_cap_locked(&state, usage);
        if usage >= state.origin_send_log.hard_cap_bytes {
            state.origin_send_log.drained = true;
        }
        drop(state);
        if near_hard_cap {
            self.compaction_capacity.notify_one();
        }
    }

    /// A terminal already existed, or was recorded without a body; remove only
    /// the reservation because its durable bytes were already mirrored.
    pub(crate) fn release_origin_reservation(&self, effect: &EffectRef) {
        let mut state = self.lock_state();
        Self::release_origin_reservation_locked(&mut state, effect);
    }

    /// Apply the logical release from a successful body-compaction transaction.
    pub(super) fn release_compacted_origin_bodies(&self, released_body_bytes: u64) {
        let mut state = self.lock_state();
        let Some(remaining) = state
            .origin_send_log
            .recorded_body_bytes
            .checked_sub(released_body_bytes)
        else {
            // A stale or incomplete mirror must fail closed rather than make a
            // later admission underestimate retained bytes.
            state.origin_send_log.recorded_body_bytes = u64::MAX;
            state.origin_send_log.drained = true;
            return;
        };
        state.origin_send_log.recorded_body_bytes = remaining;
    }

    /// A completed capacity pass, including a zero-row pass, may clear the
    /// hysteresis latch once its in-memory usage is below the lower bound.
    pub(super) fn finish_origin_capacity_compaction_pass(&self) {
        let mut state = self.lock_state();
        if state.origin_send_log.drained
            && Self::origin_send_log_usage_locked(&state) < state.origin_send_log.recovery_bytes
        {
            state.origin_send_log.drained = false;
            drop(state);
            self.changed.notify_waiters();
        }
    }

    #[cfg(test)]
    pub(super) fn configure_origin_send_log_capacity_for_test(
        &self,
        hard_cap_bytes: u64,
        recovery_bytes: u64,
        reservation_bytes: u64,
    ) {
        assert!(recovery_bytes < hard_cap_bytes);
        let mut state = self.lock_state();
        state.origin_send_log = OriginSendLogCapacity {
            recorded_body_bytes: 0,
            restarted_reservations: RestartedReservations::default(),
            drained: false,
            ready: true,
            reservation_bytes,
            hard_cap_bytes,
            recovery_bytes,
        };
    }

    /// Central mint path for mutation guards. Every issuance path passes the
    /// compaction fence so body reclamation can safely reject new obligations.
    pub(super) fn mint_guard_locked(
        state: &mut PeerAdmissionState,
        generation: u64,
        provider_generation: Option<u64>,
        peer_ledger_epoch: Option<String>,
    ) -> Result<u64, MutationAdmissionError> {
        if !state.origin_send_log.ready {
            return Err(MutationAdmissionError::Busy);
        }
        let usage = Self::origin_send_log_usage_locked(state);
        if state.origin_send_log.drained || usage >= state.origin_send_log.hard_cap_bytes {
            state.origin_send_log.drained = true;
            return Err(MutationAdmissionError::Busy);
        }
        let proposed = state.origin_send_log.reservation_bytes;
        if usage
            .checked_add(proposed)
            .is_none_or(|total| total > state.origin_send_log.hard_cap_bytes)
        {
            return Err(MutationAdmissionError::Busy);
        }
        if state
            .compaction_active
            .iter()
            .any(|active_epoch| guard_matches_epoch(peer_ledger_epoch.as_deref(), active_epoch))
        {
            return Err(MutationAdmissionError::Busy);
        }
        #[cfg(test)]
        if state.test_force_mint_busy {
            return Err(MutationAdmissionError::Busy);
        }
        #[cfg(test)]
        if let Some(epoch) = peer_ledger_epoch.as_deref() {
            state.compaction_epochs.insert(epoch.to_string());
        }
        let id = state.next_guard_id;
        state.next_guard_id = state.next_guard_id.wrapping_add(1);
        state.generations.entry(generation).or_default().committing += 1;
        state.guards.insert(
            id,
            GuardEntry {
                generation,
                provider_generation,
                effect: None,
                state: MutationGuardState::Committing,
                local_live: true,
                peer_ledger_epoch,
                origin_reservation_bytes: proposed,
            },
        );
        Ok(id)
    }

    /// Test-only mint with deliberate `None` epoch stamp.
    ///
    /// Production issuance always stamps SessionFacts via `begin_mutation`.
    /// A NULL epoch matches every quiescence scan (fail closed); tests that
    /// call this path rely on that behavior.
    #[cfg(test)]
    pub(super) fn mint_guard(self: &Arc<Self>, generation: u64) -> MutationGuard {
        let mut state = self.lock_state();
        let id = Self::mint_guard_locked(&mut state, generation, None, None)
            .expect("test mint_guard must not hit compaction busy");
        MutationGuard {
            authority: Arc::clone(self),
            id,
        }
    }

    /// Whether guards matching one remote ledger epoch have no unsafe owner.
    ///
    /// This deliberately scans GuardEntry states rather than generation totals:
    /// a connection generation and a remote ledger epoch are independent axes.
    fn epoch_fully_quiescent_locked(state: &PeerAdmissionState, epoch: &str) -> bool {
        !state.guards.values().any(|entry| {
            guard_matches_epoch(entry.peer_ledger_epoch.as_deref(), epoch)
                && matches!(
                    entry.state,
                    MutationGuardState::Committing
                        | MutationGuardState::Armed
                        | MutationGuardState::HandedOff
                )
        })
    }

    /// Record an epoch seen in durable work so NULL-stamped test guards can
    /// trigger a recheck of every epoch they might have blocked.
    #[cfg(test)]
    pub(super) fn observe_compaction_epoch(&self, epoch: &str) {
        let mut state = self.lock_state();
        state.compaction_epochs.insert(epoch.to_string());
    }

    #[cfg(test)]
    pub(super) fn pause_after_compaction_store(
        &self,
        entered: oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .after_compaction_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(TestCompactionPause { entered, release });
    }

    #[cfg(test)]
    pub(super) fn wait_after_compaction_store(&self) {
        let pause = self
            .after_compaction_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(pause) = pause {
            let _ = pause.entered.send(());
            pause
                .release
                .recv()
                .expect("compaction test release channel dropped");
        }
    }

    /// Atomically prove an epoch quiescent and prevent a matching new guard from
    /// being minted until the returned RAII fence is dropped.
    pub(super) fn try_begin_compaction(self: &Arc<Self>, epoch: &str) -> Option<CompactionFence> {
        let mut state = self.lock_state();
        #[cfg(test)]
        state.compaction_epochs.insert(epoch.to_string());
        if state.compaction_active.contains(epoch)
            || !Self::epoch_fully_quiescent_locked(&state, epoch)
        {
            return None;
        }
        state.compaction_active.insert(epoch.to_string());
        Some(CompactionFence {
            authority: Arc::clone(self),
            epoch: epoch.to_string(),
        })
    }

    /// Recheck only epochs affected by a completed obligation before waking the
    /// compactor. Notify coalesces repeated transitions while a batch is running.
    fn notify_compaction_if_quiescent_locked(
        state: &PeerAdmissionState,
        guard_epoch: Option<&str>,
    ) -> bool {
        match guard_epoch {
            Some(epoch) => Self::epoch_fully_quiescent_locked(state, epoch),
            #[cfg(test)]
            None => state
                .compaction_epochs
                .iter()
                .any(|epoch| Self::epoch_fully_quiescent_locked(state, epoch)),
            // Production mints always stamp the session's ledger epoch, so an
            // unstamped completion means the guard's entry was already gone.
            // Wake the compactor anyway: it proves quiescence again under this
            // lock before compacting, so a spare wake costs one discovery pass.
            #[cfg(not(test))]
            None => true,
        }
    }

    pub(super) async fn begin_mutation(
        self: &Arc<Self>,
        lane: Arc<Mutex<()>>,
        provider_generation: Option<u64>,
        deadline_ms: u64,
    ) -> Result<MutationAdmission, MutationAdmissionError> {
        let deadline = Instant::now() + Duration::from_millis(deadline_ms);
        loop {
            let (demand_generation, capacity) = {
                let _local_barrier = self.local_membership.admission_barrier();
                let local = self.local_membership.gate();
                let state = self.lock_state();
                if !local.allows_new {
                    return Err(MutationAdmissionError::Suspended);
                }
                if state.tombstoned {
                    return Err(MutationAdmissionError::Tombstoned);
                }
                if state.membership_latched {
                    return Err(MutationAdmissionError::Suspended);
                }
                (state.demand_generation, Arc::clone(&state.demand_capacity))
            };
            let permit = capacity
                .try_acquire_owned()
                .map_err(|_| MutationAdmissionError::Busy)?;
            loop {
                let notified = self.changed.notified();
                let ready = {
                    let _local_barrier = self.local_membership.admission_barrier();
                    let local = self.local_membership.gate();
                    let state = self.lock_state();
                    if !local.allows_new {
                        return Err(MutationAdmissionError::Suspended);
                    }
                    if state.tombstoned {
                        return Err(MutationAdmissionError::Tombstoned);
                    }
                    if state.membership_latched {
                        return Err(MutationAdmissionError::Suspended);
                    }
                    if state.demand_generation != demand_generation {
                        None
                    } else if state.session.is_none() {
                        return Err(MutationAdmissionError::Closed);
                    } else if state.rotating
                        || state
                            .session
                            .as_ref()
                            .is_some_and(|session| session.handle.is_closed())
                    {
                        Some(false)
                    } else if matches!(state.gate, MutationGateState::Open) {
                        Some(true)
                    } else {
                        Some(false)
                    }
                };
                match ready {
                    None => break,
                    Some(false) => {
                        if tokio::time::timeout_at(deadline.into(), notified)
                            .await
                            .is_err()
                        {
                            return Err(MutationAdmissionError::Busy);
                        }
                    }
                    Some(true) => {
                        let lane_guard = tokio::time::timeout_at(
                            deadline.into(),
                            Arc::clone(&lane).lock_owned(),
                        )
                        .await
                        .map_err(|_| MutationAdmissionError::Busy)?;
                        let _local_barrier = self.local_membership.admission_barrier();
                        let local = self.local_membership.gate();
                        let mut state = self.lock_state();
                        let Some(session) = state.session.as_ref() else {
                            drop(state);
                            drop(lane_guard);
                            break;
                        };
                        if !local.allows_new
                            || state.tombstoned
                            || state.membership_latched
                            || state.demand_generation != demand_generation
                            || !matches!(state.gate, MutationGateState::Open)
                            || session.fence.is_cancelled()
                            || state.rotating
                            || session.handle.is_closed()
                        {
                            drop(state);
                            drop(lane_guard);
                            break;
                        }
                        let generation = session.generation;
                        let facts = session.facts.clone();
                        let guard_id = match Self::mint_guard_locked(
                            &mut state,
                            generation,
                            provider_generation,
                            Some(facts.peer_ledger_epoch.clone()),
                        ) {
                            Ok(id) => id,
                            Err(error) => {
                                drop(state);
                                drop(lane_guard);
                                self.compaction_capacity.notify_one();
                                return Err(error);
                            }
                        };
                        let usage = Self::origin_send_log_usage_locked(&state);
                        let trigger_capacity =
                            Self::origin_send_log_near_hard_cap_locked(&state, usage);
                        let guard = MutationGuard {
                            authority: Arc::clone(self),
                            id: guard_id,
                        };
                        drop(state);
                        if trigger_capacity {
                            self.compaction_capacity.notify_one();
                        }
                        return Ok(MutationAdmission {
                            facts,
                            guard,
                            _capacity: permit,
                            lane: Arc::new(lane_guard),
                        });
                    }
                }
            }
            drop(permit);
        }
    }

    pub(super) fn fence_generation(&self, generation: u64, reason: &str) {
        let mut state = self.lock_state();
        if state
            .session
            .as_ref()
            .is_some_and(|session| session.generation == generation)
        {
            Self::close_locked(&mut state, reason);
            self.publish_gate_state(state);
        }
    }

    #[cfg(test)]
    pub(super) fn inbound_permit(
        self: &Arc<Self>,
        generation: u64,
        authority_generation: u64,
    ) -> Option<InboundAdmissionPermit> {
        self.inbound_permit_with_local_generation(
            generation,
            authority_generation,
            self.local_membership.generation(),
        )
    }

    pub(super) fn inbound_permit_with_local_generation(
        self: &Arc<Self>,
        generation: u64,
        authority_generation: u64,
        local_membership_generation: u64,
    ) -> Option<InboundAdmissionPermit> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        let (static_expose, org_grant_exposure) = Self::sharing_exposure_locked(&state);
        let snapshot = DispatchAuthoritySnapshot {
            device_class: state
                .roster_entry
                .as_ref()
                .and_then(|entry| entry.device_class),
            effective_verified: Self::effective_verified_locked(&state),
            org_grant_exposure,
            static_expose,
            exposure_indeterminate: state.exposure_indeterminate,
            session_generation: generation,
            authority_generation,
            capability_generation: state.capability_generation,
            local_membership_generation,
            exposure_provenance: state.exposure_provenance,
            exposure_generation: state.exposure_generation,
            unavailable_modules: Arc::clone(&state.unavailable_modules),
            restart_offers: None,
            declared_grants: None,
            device_access_pending: false,
            device_enabled: None,
            grant_lease: None,
        };
        Self::session_admission_open_locked(&state, &local, &snapshot).then(|| {
            InboundAdmissionPermit {
                authority: Arc::downgrade(self),
                snapshot,
            }
        })
    }

    pub(super) fn catalog_session_current_locked(
        state: &PeerAdmissionState,
        generation: u64,
    ) -> bool {
        state.session.as_ref().is_some_and(|session| {
            session.generation == generation
                && !session.catalog_rejected
                && !session.fence.is_cancelled()
        })
    }

    pub(super) fn reject_computer_catalog(&self, generation: u64) -> bool {
        let mut state = self.lock_state();
        if !Self::catalog_session_current_locked(&state, generation)
            || !state.roster_entry.as_ref().is_some_and(|entry| {
                entry.effective_verified() && entry.device_class == Some(DeviceClass::Computer)
            })
        {
            return false;
        }
        // Refuse new calls through existing providers and prevent an in-flight
        // reconciliation from publishing, without fencing the BYE transport.
        state
            .session
            .as_mut()
            .expect("current session")
            .catalog_rejected = true;
        state.away_since_ms = None;
        for provider in state.providers.values_mut() {
            provider.begin_draining();
        }
        drop(state);
        self.changed.notify_waiters();
        self.publish_remote_providers_change();
        true
    }

    pub(super) fn catalog_session_current(&self, generation: u64) -> bool {
        let state = self.lock_state();
        Self::catalog_session_current_locked(&state, generation)
    }

    /// Return as soon as the lists of this session no longer count, because the
    /// session ended, was replaced or sent a list that was refused.
    pub(super) async fn wait_catalog_session_over(&self, generation: u64) {
        loop {
            let notified = self.changed.notified();
            if !self.catalog_session_current(generation) {
                return;
            }
            notified.await;
        }
    }

    /// The session that is bound now, also while it isn't open yet or any more.
    pub(super) fn session_generation(&self) -> Option<u64> {
        self.lock_state()
            .session
            .as_ref()
            .map(|session| session.generation)
    }

    pub(super) fn current_exact_session(&self, generation: u64) -> Option<ExactSession> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        let session = state.session.as_ref()?;
        (local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && matches!(state.gate, MutationGateState::Open)
            && session.generation == generation
            && !session.fence.is_cancelled())
        .then(|| ExactSession {
            handle: session.handle.clone(),
            generation,
        })
    }

    pub(super) fn current_pure_session(&self, generation: u64) -> Option<ExactSession> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        let session = state.session.as_ref()?;
        (local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && session.generation == generation
            && (!session.fence.is_cancelled() || state.rotating))
            .then(|| ExactSession {
                handle: session.handle.clone(),
                generation,
            })
    }

    pub(super) fn pure_facts(&self) -> Option<SessionFacts> {
        let _local_barrier = self.local_membership.admission_barrier();
        let local = self.local_membership.gate();
        let state = self.lock_state();
        let session = state.session.as_ref()?;
        (local.allows_new
            && !state.tombstoned
            && !state.membership_latched
            && !session.fence.is_cancelled())
        .then(|| session.facts.clone())
    }

    pub(super) fn owns_recovery(&self, effect: &EffectRef) -> bool {
        self.lock_state().guards.values().any(|entry| {
            entry.state == MutationGuardState::HandedOff && entry.effect.as_ref() == Some(effect)
        })
    }

    pub(super) fn recovery_effects(&self) -> Vec<EffectRef> {
        self.lock_state()
            .guards
            .values()
            .filter(|entry| entry.state == MutationGuardState::HandedOff)
            .filter_map(|entry| entry.effect.clone())
            .collect()
    }

    pub(super) fn resolve_recovery(&self, effect: &EffectRef) {
        let mut state = self.lock_state();
        let Some(id) = state.guards.iter().find_map(|(id, entry)| {
            (entry.state == MutationGuardState::HandedOff && entry.effect.as_ref() == Some(effect))
                .then_some(*id)
        }) else {
            return;
        };
        let generation = state.guards[&id].generation;
        let guard_epoch = state.guards[&id].peer_ledger_epoch.clone();
        let local_live = {
            let mut entry = state.guards.get_mut(&id).unwrap();
            entry.state = MutationGuardState::Disarmed;
            entry.origin_reservation_bytes = 0;
            entry.local_live
        };
        let valid = Self::transition_obligation_locked(
            &mut state,
            generation,
            MutationGuardState::HandedOff,
            MutationGuardState::Disarmed,
        );
        if !local_live {
            state.guards.remove(&id);
        }
        Self::retire_generations(&mut state);
        let notify_compaction =
            Self::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        self.publish_obligation_change(state, valid);
        if notify_compaction {
            self.compaction_quiescent.notify_one();
        }
    }

    pub(super) fn obligations_clear(&self) -> bool {
        self.obligations_clear_except(&HashSet::new())
    }

    /// Whether nothing is owed but the changes in `kept_open`, which a recovery
    /// left open because the peer still runs them.
    pub(super) fn obligations_clear_except(&self, kept_open: &HashSet<EffectRef>) -> bool {
        let state = self.lock_state();
        let kept = state
            .guards
            .values()
            .filter(|entry| {
                entry.state == MutationGuardState::HandedOff
                    && entry
                        .effect
                        .as_ref()
                        .is_some_and(|effect| kept_open.contains(effect))
            })
            .count();
        state
            .generations
            .values()
            .all(|generation| generation.committing == 0 && generation.armed == 0)
            && state
                .generations
                .values()
                .fold(0_usize, |owned, generation| {
                    owned.saturating_add(generation.recovery_owned)
                })
                == kept
    }

    pub(super) fn set_rotating(&self, link: &PeerLinkHandle, capacity: usize) {
        let mut state = self.lock_state();
        Self::retire_remote_pairing_locked(&state);
        link.enter_draining(capacity);
        state.rotating = true;
    }

    pub(super) fn clear_rotating(&self) {
        let mut state = self.lock_state();
        state.rotating = false;
        self.changed.notify_waiters();
    }

    pub(super) fn is_rotating(&self) -> bool {
        self.lock_state().rotating
    }

    pub(super) fn hold_rotating_inbound_dispatch(self: &Arc<Self>) -> Option<InboundDispatchGuard> {
        let mut state = self.lock_state();
        if !state.rotating {
            return None;
        }
        if !Self::checked_obligation_change(&mut state.inbound_dispatches, true) {
            Self::fence_obligation_error_locked(&mut state);
            self.publish_gate_state(state);
            return None;
        }
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(self),
            scope: false,
        })
    }

    pub(super) fn drain_quiescent(&self) -> bool {
        let state = self.lock_state();
        let origin_clear = state.generations.values().all(|generation| {
            generation.committing == 0 && generation.armed == 0 && generation.recovery_owned == 0
        });
        // Serving-side admitted-unsettled dispatches are not origin guards. They
        // run to their recorded terminal under ledger_dispatch_max; this count
        // only observes their completion and never cancels them.
        origin_clear && state.inbound_dispatches == 0
    }

    fn lock_for_drop(&self) -> (std::sync::MutexGuard<'_, PeerAdmissionState>, bool) {
        let mut state = match self.state.lock() {
            Ok(state) if !self.publication_failed.load(Ordering::Acquire) => return (state, false),
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        // A poisoned lock or failed publication makes authority uncertain.
        // Fence directly without walking obligation transitions that assume
        // intact counters.
        state.tombstoned = true;
        state.membership_latched = true;
        state.exposure_indeterminate = true;
        state.origin_send_log.ready = false;
        state.tombstone_token.cancel();
        state.membership_token.cancel();
        state.gate =
            MutationGateState::Closed(if self.publication_failed.load(Ordering::Acquire) {
                "peer authority publication failed".into()
            } else {
                "peer admission state poisoned".into()
            });
        for generation in state.generations.values_mut() {
            generation.minting = false;
        }
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
        }
        (state, true)
    }

    pub(crate) fn fail_publication(&self) {
        self.publication_failed.store(true, Ordering::Release);
        drop(self.lock_state());
    }

    pub(super) async fn run_authority_blocking<T, F>(
        self: &Arc<Self>,
        label: &'static str,
        work: F,
    ) -> Result<T, crate::blocking::BlockingTaskFailed>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let admission = Arc::clone(self);
        crate::blocking::run_blocking_guarded(label, work, move || admission.fail_publication())
            .await
    }

    pub(super) fn lock_state(&self) -> std::sync::MutexGuard<'_, PeerAdmissionState> {
        let (state, poisoned) = self.lock_for_drop();
        if !poisoned || self.poison_published.swap(true, Ordering::AcqRel) {
            return state;
        }
        let gate = state.gate.clone();
        drop(state);
        self.mirror_gate(&gate);
        self.publish_authority_change();
        // Never clear poison: later acquisitions still repeat the fence, but
        // publishing on every read would wake a quiescence waiter from its own
        // predicate check and keep its loop from yielding to the scheduler.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) async fn wait_for_drain(&self, deadline: tokio::time::Instant) -> bool {
        #[cfg(test)]
        self.drain_wait_entered.notify_one();
        loop {
            let notified = self.changed.notified();
            if self.drain_quiescent() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep_until(deadline) => return false,
            }
        }
    }

    /// Whether this peer has a tombstone that blocks admission. The separate
    /// process-wide local-membership fence is checked at the admission boundary.
    pub(super) fn hard_fenced(&self) -> bool {
        self.lock_state().tombstoned
    }

    /// Fence the current session only after the bounded drain wait. This is the
    /// deadline path's final authority action; it never force-cancels a ledger.
    pub(super) fn fence_session(&self, reason: &str) {
        let state = self.lock_state();
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
        }
        self.publish_gate_state(state);
        tracing::debug!(target: "runtime", detail = reason, "peer admission session fenced");
    }

    fn close_session_admission_locked(state: &mut PeerAdmissionState, reason: &str) {
        Self::close_gate_locked(state, reason);
        if let Some(session) = state.session.as_mut() {
            session.serving_admission_open = false;
        }
    }

    fn checked_obligation_change(counter: &mut usize, increment: bool) -> bool {
        let next = if increment {
            counter.checked_add(1)
        } else {
            counter.checked_sub(1)
        };
        if let Some(next) = next {
            *counter = next;
            true
        } else {
            // Unknown accounting must not look quiescent or wrap to zero.
            *counter = usize::MAX;
            false
        }
    }

    fn fence_obligation_error_locked(state: &mut PeerAdmissionState) {
        // Do not use close_locked here: it moves armed obligations and could
        // recursively fail on the same corrupt counters.
        state.gate = MutationGateState::Closed("peer admission obligation count invalid".into());
        state.tombstoned = true;
        state.tombstone_token.cancel();
        state.exposure_indeterminate = true;
        state.origin_send_log.ready = false;
        for generation in state.generations.values_mut() {
            generation.minting = false;
        }
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
        }
    }

    pub(super) fn transition_obligation_locked(
        state: &mut PeerAdmissionState,
        generation: u64,
        from: MutationGuardState,
        to: MutationGuardState,
    ) -> bool {
        // A guard still owning a counter prevents its generation's retirement.
        // Only disarmed local guards may outlive that entry; their later calls
        // return or skip counter accounting before reaching this helper.
        let valid = state
            .generations
            .get_mut(&generation)
            .is_some_and(|counts| {
                let mut valid = true;
                for (kind, increment) in [(from, false), (to, true)] {
                    let counter = match kind {
                        MutationGuardState::Committing => &mut counts.committing,
                        MutationGuardState::Armed => &mut counts.armed,
                        MutationGuardState::HandedOff => &mut counts.recovery_owned,
                        MutationGuardState::Disarmed => continue,
                    };
                    valid &= Self::checked_obligation_change(counter, increment);
                }
                valid
            });
        if !valid {
            Self::fence_obligation_error_locked(state);
        }
        valid
    }

    fn publish_obligation_change(
        &self,
        state: std::sync::MutexGuard<'_, PeerAdmissionState>,
        valid: bool,
    ) {
        if valid {
            drop(state);
            self.changed.notify_waiters();
        } else {
            self.publish_gate_state(state);
            self.catalog_authority_changed.notify_waiters();
        }
    }

    /// Close only the mutation gate. The session remains alive so admitted
    /// serving dispatches can settle to terminals during the bounded drain.
    fn close_gate_locked(state: &mut PeerAdmissionState, reason: impl Into<GateCloseReason>) {
        Self::retire_remote_pairing_locked(state);
        state.gate = MutationGateState::Closed(reason.into());
        let armed: Vec<(u64, u64)> = state
            .guards
            .iter()
            .filter_map(|(id, entry)| {
                (entry.state == MutationGuardState::Armed).then_some((*id, entry.generation))
            })
            .collect();
        for (id, generation_id) in armed {
            state.guards.get_mut(&id).unwrap().state = MutationGuardState::HandedOff;
            Self::transition_obligation_locked(
                state,
                generation_id,
                MutationGuardState::Armed,
                MutationGuardState::HandedOff,
            );
        }
        state.gate_generation = state.gate_generation.wrapping_add(1);
        state.demand_generation = state.demand_generation.wrapping_add(1);
    }

    fn retire_remote_pairing_locked(state: &PeerAdmissionState) {
        if let Some(token) = state
            .session
            .as_ref()
            .and_then(|session| session.remote_pairing_ended.as_ref())
        {
            token.cancel();
        }
    }

    pub(super) fn track_remote_pairing_end(&self, generation: u64, ended: &CancellationToken) {
        let _barrier = self.local_membership.admission_barrier();
        let local_refused = !self.local_membership.gate().allows_new;
        let mut state = self.lock_state();
        if local_refused || state.membership_latched || state.rotating {
            ended.cancel();
        } else if let Some(session) = state
            .session
            .as_mut()
            .filter(|session| session.generation == generation)
        {
            session.remote_pairing_ended = Some(ended.clone());
        } else {
            ended.cancel();
        }
    }

    pub(super) fn close_locked(state: &mut PeerAdmissionState, reason: impl Into<GateCloseReason>) {
        Self::close_gate_locked(state, reason);
        if let Some(session) = state.session.as_ref() {
            session.handle.fence();
            session.fence.cancel();
            if let Some(generation) = state.generations.get_mut(&session.generation) {
                generation.minting = false;
            }
        }
    }

    fn retire_generations(state: &mut PeerAdmissionState) {
        let current = state.session_generation;
        state.generations.retain(|generation, obligations| {
            *generation == current
                || obligations.minting
                || obligations.committing != 0
                || obligations.armed != 0
                || obligations.recovery_owned != 0
        });
    }
}

impl Drop for CompactionFence {
    fn drop(&mut self) {
        let mut state = self.authority.lock_state();
        state.compaction_active.remove(&self.epoch);
        drop(state);
        self.authority.changed.notify_waiters();
    }
}

/// Bytes an entry counts against origin send-log capacity: a disarmed guard
/// no longer holds a reservation, whatever its stored byte count says.
fn counted_reservation_bytes(entry: &GuardEntry) -> u64 {
    if entry.state == MutationGuardState::Disarmed {
        0
    } else {
        entry.origin_reservation_bytes
    }
}

impl GuardTable {
    pub(super) fn get(&self, id: &u64) -> Option<&GuardEntry> {
        self.entries.get(id)
    }

    pub(super) fn get_mut(&mut self, id: &u64) -> Option<GuardEntryMut<'_>> {
        let entry = self.entries.get(id)?;
        Some(GuardEntryMut {
            id: *id,
            before_reservation: counted_reservation_bytes(entry),
            before_had_effect: entry.effect.is_some(),
            table: self,
        })
    }

    fn insert(&mut self, id: u64, entry: GuardEntry) {
        self.remove(&id);
        self.live_reservation_bytes += u128::from(counted_reservation_bytes(&entry));
        if let Some(effect) = &entry.effect {
            Self::index_effect(&mut self.ids_by_effect, effect, id);
        }
        self.entries.insert(id, entry);
        self.check_derived_views();
    }

    fn remove(&mut self, id: &u64) -> Option<GuardEntry> {
        let entry = self.entries.remove(id)?;
        self.live_reservation_bytes -= u128::from(counted_reservation_bytes(&entry));
        if let Some(effect) = &entry.effect {
            if let Some(ids) = self.ids_by_effect.get_mut(effect) {
                ids.remove(id);
                if ids.is_empty() {
                    self.ids_by_effect.remove(effect);
                }
            }
        }
        self.check_derived_views();
        Some(entry)
    }

    fn iter(&self) -> std::collections::btree_map::Iter<'_, u64, GuardEntry> {
        #[cfg(test)]
        self.full_scans.fetch_add(1, Ordering::Relaxed);
        self.entries.iter()
    }

    fn values(&self) -> std::collections::btree_map::Values<'_, u64, GuardEntry> {
        #[cfg(test)]
        self.full_scans.fetch_add(1, Ordering::Relaxed);
        self.entries.values()
    }

    fn live_reservation_bytes(&self) -> u128 {
        self.live_reservation_bytes
    }

    /// The lowest-id guard carrying `effect` whose stored reservation bytes are
    /// non-zero, whatever its state. Lowest id first matches the order of the
    /// id-keyed map.
    fn reserved_guard_for_effect(&self, effect: &EffectRef) -> Option<u64> {
        self.ids_by_effect
            .get(effect)?
            .iter()
            .copied()
            .find(|id| self.entries[id].origin_reservation_bytes != 0)
    }

    fn index_effect(
        ids_by_effect: &mut HashMap<EffectRef, BTreeSet<u64>>,
        effect: &EffectRef,
        id: u64,
    ) {
        match ids_by_effect.get_mut(effect) {
            Some(ids) => {
                ids.insert(id);
            }
            None => {
                ids_by_effect.insert(effect.clone(), BTreeSet::from([id]));
            }
        }
    }

    /// Recount both derived views from the entries and fail the test if the
    /// running values drifted. Production builds compile this to nothing.
    fn check_derived_views(&self) {
        #[cfg(test)]
        if !self.skip_recount && !std::thread::panicking() {
            let live: u128 = self
                .entries
                .values()
                .map(|entry| u128::from(counted_reservation_bytes(entry)))
                .sum();
            assert_eq!(
                self.live_reservation_bytes, live,
                "running guard reservation total drifted from a full recount"
            );
            let mut ids_by_effect: HashMap<&EffectRef, BTreeSet<u64>> = HashMap::new();
            for (id, entry) in &self.entries {
                if let Some(effect) = &entry.effect {
                    ids_by_effect.entry(effect).or_default().insert(*id);
                }
            }
            assert!(
                ids_by_effect.len() == self.ids_by_effect.len()
                    && ids_by_effect
                        .iter()
                        .all(|(effect, ids)| self.ids_by_effect.get(*effect) == Some(ids)),
                "guard effect index drifted from a full recount"
            );
        }
    }
}

impl std::ops::Index<&u64> for GuardTable {
    type Output = GuardEntry;

    fn index(&self, id: &u64) -> &GuardEntry {
        &self.entries[id]
    }
}

impl std::ops::Deref for GuardEntryMut<'_> {
    type Target = GuardEntry;

    fn deref(&self) -> &GuardEntry {
        &self.table.entries[&self.id]
    }
}

impl std::ops::DerefMut for GuardEntryMut<'_> {
    fn deref_mut(&mut self) -> &mut GuardEntry {
        self.table
            .entries
            .get_mut(&self.id)
            .expect("guard entry handle outlived its entry")
    }
}

impl Drop for GuardEntryMut<'_> {
    fn drop(&mut self) {
        let id = self.id;
        let GuardTable {
            entries,
            live_reservation_bytes,
            ids_by_effect,
            ..
        } = &mut *self.table;
        let Some(entry) = entries.get(&id) else {
            return;
        };
        *live_reservation_bytes = *live_reservation_bytes
            + u128::from(counted_reservation_bytes(entry))
            - u128::from(self.before_reservation);
        // Production code sets an effect once, on an entry that had none, and
        // never replaces it. That path and the unchanged path need no scan.
        let unchanged = match &entry.effect {
            Some(effect) => ids_by_effect
                .get(effect)
                .is_some_and(|ids| ids.contains(&id)),
            None => !self.before_had_effect,
        };
        if !unchanged {
            if self.before_had_effect {
                ids_by_effect.retain(|_, ids| {
                    ids.remove(&id);
                    !ids.is_empty()
                });
            }
            if let Some(effect) = &entry.effect {
                GuardTable::index_effect(ids_by_effect, effect, id);
            }
        }
        self.table.check_derived_views();
    }
}

/// Whether a guard's stamped epoch participates in a scan for `target_epoch`.
///
/// An unstamped (`None`) guard matches every epoch so quiescence cannot
/// overlook an obligation whose epoch was never recorded.
pub(super) fn guard_matches_epoch(guard_epoch: Option<&str>, target_epoch: &str) -> bool {
    match guard_epoch {
        None => true,
        Some(epoch) => epoch == target_epoch,
    }
}

impl Drop for HandlerPermit {
    fn drop(&mut self) {
        let (mut state, poisoned) = self.authority.lock_for_drop();
        let valid = state
            .providers
            .get_mut(&self.provider_generation)
            .is_none_or(|provider| {
                if self.watch {
                    provider.open_watches = provider.open_watches.saturating_sub(1);
                }
                PeerAdmission::checked_obligation_change(&mut provider.accepted_futures, false)
            });
        if !valid {
            PeerAdmission::fence_obligation_error_locked(&mut state);
        }
        let gate = (poisoned || !valid).then(|| state.gate.clone());
        drop(state);
        if let Some(gate) = gate {
            self.authority.mirror_gate(&gate);
        }
        self.authority.changed.notify_waiters();
        if !valid {
            self.authority.catalog_authority_changed.notify_waiters();
        }
    }
}

impl InboundAdmissionPermit {
    pub(super) fn admit_dispatch(&self) -> Option<InboundDispatchGuard> {
        let authority = self.authority.upgrade()?;
        #[cfg(test)]
        {
            let hook = authority.before_inbound_dispatch.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let _local_barrier = authority.local_membership.admission_barrier();
        let local = authority.local_membership.gate();
        let mut state = authority.lock_state();
        let admitted = PeerAdmission::session_admission_open_locked(&state, &local, &self.snapshot);
        if !admitted {
            return None;
        }
        if !PeerAdmission::checked_obligation_change(&mut state.inbound_dispatches, true) {
            PeerAdmission::fence_obligation_error_locked(&mut state);
            authority.publish_obligation_change(state, false);
            return None;
        }
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(&authority),
            scope: false,
        })
    }
}

impl InboundDispatchGuard {
    /// Stop holding up a scope rename. The guard still counts as an inbound
    /// dispatch, so a membership drain keeps waiting for the call's answer.
    pub(crate) fn release_scope(&mut self) {
        if std::mem::take(&mut self.scope) {
            self.release(false, true);
        }
    }

    fn release(&self, inbound: bool, scope: bool) {
        let Some(authority) = self.authority.upgrade() else {
            return;
        };
        let (mut state, poisoned) = authority.lock_for_drop();
        let mut valid = !inbound
            || PeerAdmission::checked_obligation_change(&mut state.inbound_dispatches, false);
        if scope {
            valid &= PeerAdmission::checked_obligation_change(&mut state.scope_dispatches, false);
        }
        if !valid {
            PeerAdmission::fence_obligation_error_locked(&mut state);
        }
        let gate = (poisoned || !valid).then(|| state.gate.clone());
        drop(state);
        if let Some(gate) = gate {
            authority.mirror_gate(&gate);
        }
        authority.changed.notify_waiters();
        if !valid {
            authority.catalog_authority_changed.notify_waiters();
        }
    }
}

impl Drop for InboundDispatchGuard {
    fn drop(&mut self) {
        self.release(true, self.scope);
    }
}

impl ExactSession {
    /// The session's handle, for a request whose reply is routed by effect
    /// rather than awaited on the send, such as an `effect_status` query.
    pub(super) fn handle(&self) -> &SessionHandle {
        &self.handle
    }

    pub(super) async fn send(&self, frame: OutboundFrame) -> Result<(), SessionSendError> {
        tracing::trace!(target: "runtime", generation = self.generation,
            "sending follow-up through a peer session");
        self.handle.send(frame).await
    }

    pub(super) async fn set_watermark(self, watermark: EffectRef) -> Result<(), SessionClosed> {
        self.handle.set_watermark(watermark).await
    }
}

impl TransmitToken {
    /// A full session queue that does not free a slot before `deadline` is
    /// `Busy`, as for every other origin send: the session is still up, so it
    /// is not reported as closed.
    pub(super) async fn send(
        self,
        frame: OutboundFrame,
        deadline: Duration,
    ) -> Result<ExactSession, PeerLinkSendError> {
        tracing::trace!(target: "runtime", generation = self.generation,
            "transmitting through a peer session");
        tokio::time::timeout(deadline, self.handle.send(frame))
            .await
            .map_err(|_| PeerLinkSendError::Busy)??;
        Ok(ExactSession {
            handle: self.handle,
            generation: self.generation,
        })
    }
}

impl TransmitTokenError {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::GuardNotArmed => "mutation guard is not armed for transmission",
            Self::Tombstoned => "peer admission was revoked before transmission",
            Self::SessionUnavailable => "session disappeared before transmission",
            Self::StaleGeneration => "session changed before transmission",
            Self::GateClosed => "mutation gate closed before transmission",
            Self::FenceCancelled => "session was fenced before transmission",
        }
    }
}

impl MutationGuard {
    pub(super) fn transmit_token(&self) -> Result<TransmitToken, TransmitTokenError> {
        let _local_barrier = self.authority.local_membership.admission_barrier();
        let local = self.authority.local_membership.gate();
        let state = self.authority.lock_state();
        let entry = state
            .guards
            .get(&self.id)
            .ok_or(TransmitTokenError::GuardNotArmed)?;
        if entry.state != MutationGuardState::Armed {
            return Err(TransmitTokenError::GuardNotArmed);
        }
        if !local.allows_new {
            return Err(TransmitTokenError::GateClosed);
        }
        if state.tombstoned {
            return Err(TransmitTokenError::Tombstoned);
        }
        let session = state
            .session
            .as_ref()
            .ok_or(TransmitTokenError::SessionUnavailable)?;
        if session.generation != entry.generation {
            return Err(TransmitTokenError::StaleGeneration);
        }
        if !matches!(state.gate, MutationGateState::Open) {
            return Err(TransmitTokenError::GateClosed);
        }
        if session.fence.is_cancelled() {
            return Err(TransmitTokenError::FenceCancelled);
        }
        // The authority lock is the transmit linearization point. Minting only
        // clones the exact handle and copies its generation stamp.
        Ok(TransmitToken {
            handle: session.handle.clone(),
            generation: entry.generation,
        })
    }

    pub(super) fn generation(&self) -> u64 {
        self.authority
            .lock_state()
            .guards
            .get(&self.id)
            .expect("guard entry must remain authority-owned")
            .generation
    }

    pub(super) fn set_effect(&mut self, effect: EffectRef) {
        let mut state = self.authority.lock_state();
        let mut entry = state
            .guards
            .get_mut(&self.id)
            .expect("guard entry must remain authority-owned");
        debug_assert_eq!(entry.state, MutationGuardState::Committing);
        debug_assert!(entry.effect.is_none());
        entry.effect = Some(effect);
    }

    pub(super) fn commit_succeeded(&mut self) -> bool {
        let mut state = self.authority.lock_state();
        let (generation, effect, guard_state) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (entry.generation, entry.effect.clone(), entry.state)
        };
        debug_assert_eq!(guard_state, MutationGuardState::Committing);
        debug_assert!(
            effect.is_some(),
            "intent completion requires an effect identity"
        );
        let current = state.session.as_ref().is_some_and(|session| {
            session.generation == generation && !session.fence.is_cancelled()
        }) && matches!(state.gate, MutationGateState::Open);
        let next = if current {
            MutationGuardState::Armed
        } else {
            MutationGuardState::HandedOff
        };
        let valid = PeerAdmission::transition_obligation_locked(
            &mut state,
            generation,
            MutationGuardState::Committing,
            next,
        );
        if current && valid {
            state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::Armed;
            true
        } else {
            state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::HandedOff;
            if valid {
                PeerAdmission::close_locked(&mut state, "intent committed on a stale session");
                self.authority.publish_gate_state(state);
            } else {
                self.authority.publish_obligation_change(state, false);
            }
            false
        }
    }

    pub(super) fn commit_failed(&mut self) {
        let mut state = self.authority.lock_state();
        let (generation, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        if guard_state != MutationGuardState::Committing {
            return;
        }
        let valid = PeerAdmission::transition_obligation_locked(
            &mut state,
            generation,
            MutationGuardState::Committing,
            MutationGuardState::Disarmed,
        );
        {
            let mut entry = state.guards.get_mut(&self.id).unwrap();
            entry.state = MutationGuardState::Disarmed;
            entry.origin_reservation_bytes = 0;
        }
        PeerAdmission::retire_generations(&mut state);
        let notify_compaction =
            PeerAdmission::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        self.authority.publish_obligation_change(state, valid);
        if notify_compaction {
            self.authority.compaction_quiescent.notify_one();
        }
    }

    pub(super) fn handoff(&mut self, reason: &str) {
        let mut state = self.authority.lock_state();
        let (generation, effect, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.effect.clone(),
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        match guard_state {
            MutationGuardState::Committing if effect.is_none() => {
                let valid = PeerAdmission::transition_obligation_locked(
                    &mut state,
                    generation,
                    MutationGuardState::Committing,
                    MutationGuardState::Disarmed,
                );
                {
                    let mut entry = state.guards.get_mut(&self.id).unwrap();
                    entry.state = MutationGuardState::Disarmed;
                    entry.origin_reservation_bytes = 0;
                }
                PeerAdmission::retire_generations(&mut state);
                let notify_compaction = PeerAdmission::notify_compaction_if_quiescent_locked(
                    &state,
                    guard_epoch.as_deref(),
                );
                self.authority.publish_obligation_change(state, valid);
                if notify_compaction {
                    self.authority.compaction_quiescent.notify_one();
                }
                return;
            }
            MutationGuardState::Committing => {
                PeerAdmission::transition_obligation_locked(
                    &mut state,
                    generation,
                    MutationGuardState::Committing,
                    MutationGuardState::HandedOff,
                );
            }
            MutationGuardState::Armed => {
                PeerAdmission::transition_obligation_locked(
                    &mut state,
                    generation,
                    MutationGuardState::Armed,
                    MutationGuardState::HandedOff,
                );
            }
            MutationGuardState::HandedOff | MutationGuardState::Disarmed => return,
        }
        state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::HandedOff;
        PeerAdmission::close_locked(&mut state, reason);
        self.authority.publish_gate_state(state);
    }

    pub(super) fn accept_recovery_settlement(&mut self) {
        #[cfg(debug_assertions)]
        {
            let state = self.authority.lock_state();
            debug_assert_eq!(
                state
                    .guards
                    .get(&self.id)
                    .expect("guard entry must remain authority-owned")
                    .state,
                MutationGuardState::Disarmed,
                "recovery must disarm authority ownership before delivery"
            );
        }
    }

    pub(super) fn disarm(&mut self) {
        let mut state = self.authority.lock_state();
        let (generation, guard_state, guard_epoch) = {
            let entry = state
                .guards
                .get(&self.id)
                .expect("guard entry must remain authority-owned");
            (
                entry.generation,
                entry.state,
                entry.peer_ledger_epoch.clone(),
            )
        };
        match guard_state {
            MutationGuardState::Armed | MutationGuardState::HandedOff => {}
            MutationGuardState::Disarmed => return,
            MutationGuardState::Committing => {
                panic!("cannot disarm a guard before intent completion")
            }
        }
        let valid = PeerAdmission::transition_obligation_locked(
            &mut state,
            generation,
            guard_state,
            MutationGuardState::Disarmed,
        );
        state.guards.get_mut(&self.id).unwrap().state = MutationGuardState::Disarmed;
        PeerAdmission::retire_generations(&mut state);
        let notify_compaction =
            PeerAdmission::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        self.authority.publish_obligation_change(state, valid);
        if notify_compaction {
            self.authority.compaction_quiescent.notify_one();
        }
    }
}

impl Drop for MutationGuard {
    fn drop(&mut self) {
        let (mut state, poisoned) = self.authority.lock_for_drop();
        let mut close_reason = None;
        let mut valid = true;
        let mut guard_epoch = None;
        if let Some(mut entry) = state.guards.remove(&self.id) {
            guard_epoch = entry.peer_ledger_epoch.clone();
            let retain_recovery =
                entry.effect.is_some() && entry.state != MutationGuardState::Disarmed;
            if state.generations.contains_key(&entry.generation) {
                match entry.state {
                    MutationGuardState::Committing => {
                        close_reason =
                            retain_recovery.then_some("mutation task ended during intent commit");
                    }
                    MutationGuardState::Armed => {
                        close_reason = retain_recovery
                            .then_some("mutation task ended before durable settlement");
                    }
                    MutationGuardState::HandedOff | MutationGuardState::Disarmed => {}
                }
                if entry.state != MutationGuardState::HandedOff || !retain_recovery {
                    valid = PeerAdmission::transition_obligation_locked(
                        &mut state,
                        entry.generation,
                        entry.state,
                        if retain_recovery {
                            MutationGuardState::HandedOff
                        } else {
                            MutationGuardState::Disarmed
                        },
                    );
                }
            }
            if retain_recovery {
                entry.local_live = false;
                entry.state = MutationGuardState::HandedOff;
                state.guards.insert(self.id, entry);
            }
        }
        if let Some(reason) = close_reason.filter(|_| !poisoned && valid) {
            PeerAdmission::close_locked(&mut state, reason);
        }
        PeerAdmission::retire_generations(&mut state);
        let notify_compaction =
            PeerAdmission::notify_compaction_if_quiescent_locked(&state, guard_epoch.as_deref());
        let gate = state.gate.clone();
        drop(state);
        if close_reason.is_some() || poisoned || !valid {
            self.authority.mirror_gate(&gate);
        }
        if notify_compaction {
            self.authority.compaction_quiescent.notify_one();
        }
        self.authority.changed.notify_waiters();
        if !valid {
            self.authority.catalog_authority_changed.notify_waiters();
        }
    }
}

impl<'a> ProviderSetLease<'a> {
    pub(super) fn take(slot: &'a StdMutex<Option<ProviderSet>>) -> Self {
        let providers = slot
            .lock()
            .expect("provider set lock poisoned")
            .take()
            .expect("provider set missing during serialized operation");
        Self {
            slot,
            providers: Some(providers),
        }
    }

    pub(super) fn providers_mut(&mut self) -> &mut ProviderSet {
        self.providers
            .as_mut()
            .expect("provider set lease already released")
    }

    pub(super) fn release(mut self) {
        self.restore();
    }

    fn restore(&mut self) {
        let Some(providers) = self.providers.take() else {
            return;
        };
        *self.slot.lock().expect("provider set lock poisoned") = Some(providers);
    }
}

impl Drop for ProviderSetLease<'_> {
    fn drop(&mut self) {
        self.restore();
    }
}

impl Drop for ProviderRetryOwner {
    fn drop(&mut self) {
        let mut state = self
            .link
            .provider_reconcile_retry
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if state
            .worker_owner
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, &self.token))
        {
            state.worker_active = false;
            state.worker_owner = None;
        }
    }
}

pub(super) fn provider_reconcile_retry_delay(attempt: usize) -> Duration {
    let doublings = u32::try_from(attempt).unwrap_or(u32::MAX);
    PROVIDER_RECONCILE_RETRY_INITIAL
        .saturating_mul(2_u32.saturating_pow(doublings))
        .min(PROVIDER_RECONCILE_RETRY_CAP)
}

/// Translate a peer catalog body and apply the Class-A checks. CPU-bound on up
/// to a 1 MiB body, so callers run it on the blocking pool.
pub(super) fn translate_and_validate_catalog(
    body: &[u8],
    negotiation: CatalogNegotiation,
) -> Result<Vec<RemoteModule>, CatalogRejection> {
    #[cfg(test)]
    CATALOG_TRANSLATIONS_ON_THREAD.with(|count| count.set(count.get() + 1));
    let mut modules = fed_core::catalog::translate_snapshot(body, negotiation)
        .map_err(|error| CatalogRejection::Unusable(error.to_string()))?;
    for module in &mut modules {
        if let Some(management) = module.management.as_mut() {
            management.operations.retain(|operation| {
                !crate::forwarder::NEVER_FEDERATE_MANAGEMENT_OPERATIONS
                    .contains(&operation.name.as_str())
            });
            module
                .operation_delivery
                .retain(|name, _| management.operations.iter().any(|op| op.name == *name));
            if management.operations.is_empty() {
                module.management = None;
            }
        }
    }
    modules.retain(|module| !module.tools.is_empty() || module.management.is_some());
    validate_class_a(&modules).map_err(CatalogRejection::ClassA)?;
    Ok(modules)
}

pub(super) enum CatalogSource {
    Session(CatalogNegotiation),
    Stored,
}

pub(super) fn translate_and_validate_stored_catalog(
    body: &[u8],
) -> Result<Vec<RemoteModule>, CatalogRejection> {
    // Without a live session, watch operations must wait for republishing.
    translate_and_validate_catalog(
        body,
        CatalogNegotiation {
            subscriptions: false,
        },
    )
}

#[derive(Debug)]
pub(super) enum CatalogRejection {
    Unusable(String),
    ClassA(CatalogCapViolation),
}

impl std::fmt::Display for CatalogRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unusable(error) => error.fmt(formatter),
            Self::ClassA(error) => error.fmt(formatter),
        }
    }
}
