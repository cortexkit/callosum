use super::*;
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ScopeAttributes, ScopeCarrier, ScopeEnd,
        ScopeKind, ScopeRecord, ScopeRecordOutcome, ScopeRecordResult, ScopeSelector,
    },
    Principal,
};

pub(crate) struct FederatedScopes {
    handle: subc_client_rs::ModuleHandle,
    store: Arc<FedStore>,
    roster: Arc<RosterAuthority>,
    owner: Principal,
    providers: Arc<StdRwLock<HashMap<String, Option<Principal>>>>,
    state: Mutex<ScopeState>,
}

#[derive(Default)]
struct ScopeState {
    bases: HashMap<PublicKey, BaseScope>,
    names: HashMap<PublicKey, String>,
    renames: HashMap<PublicKey, RenamePause>,
    failures: HashMap<PublicKey, String>,
}

impl ScopeState {
    fn refuse_peer(&mut self, peer: PublicKey, reason: String) {
        if self.failures.get(&peer) != Some(&reason) {
            tracing::warn!(target: "runtime", peer = %peer.fingerprint(), %reason,
                "federated base scope unavailable for peer");
            self.failures.insert(peer, reason);
        }
    }
}

fn safe_peer_name(name: Option<&String>, peer: PublicKey) -> String {
    name.map(|name| {
        fed_core::pairing::display_safe(name)
            .chars()
            .take(80)
            .collect::<String>()
    })
    .filter(|name| !name.is_empty())
    .unwrap_or_else(|| peer.fingerprint())
}

fn peer_attributes_valid(
    state: &mut ScopeState,
    peer: PublicKey,
    attributes: &FederatedAttributes,
) -> bool {
    if let Err(error) = attributes.validate() {
        state.refuse_peer(peer, format!("invalid attributes: {error}"));
        false
    } else {
        true
    }
}

#[derive(Clone)]
struct BaseScope {
    record: ScopeRecord,
    /// The peer's `effective_verified()` when this epoch was applied; a
    /// change re-epochs the scope.
    trusted: bool,
}

struct ScopePeer {
    key: PublicKey,
    attributes: FederatedAttributes,
    /// The peer's `effective_verified()` from the roster snapshot.
    trusted: bool,
    admission: Option<Arc<PeerAdmission>>,
}

/// Pauses new dispatch at the same lock that marks an inbound call running.
/// Existing mutations finish with their old name before a rename retires routes.
struct RenamePause(Arc<PeerAdmission>);

impl RenamePause {
    fn start(admission: Arc<PeerAdmission>) -> Self {
        admission.lock_state().scope_rename_pending = true;
        Self(admission)
    }

    fn quiescent(&self) -> bool {
        self.0.lock_state().inbound_dispatches == 0
    }
}

impl Drop for RenamePause {
    fn drop(&mut self) {
        self.0.lock_state().scope_rename_pending = false;
        self.0.changed.notify_waiters();
    }
}

impl PeerAdmission {
    pub(super) fn begin_scope_dispatch(self: &Arc<Self>) -> Option<InboundDispatchGuard> {
        let mut state = self.lock_state();
        if state.scope_rename_pending {
            return None;
        }
        state.inbound_dispatches = state.inbound_dispatches.checked_add(1)?;
        Some(InboundDispatchGuard {
            authority: Arc::downgrade(self),
        })
    }
}

fn base_record(attributes: FederatedAttributes, epoch: u64) -> ScopeRecord {
    ScopeRecord::new(
        format!(
            "fed-base:{}:{}",
            attributes.peer_fingerprint, attributes.pairing_id
        ),
        epoch,
        ScopeKind::Federated,
    )
    .with_attributes(ScopeAttributes::new().with_federated(Some(attributes)))
}

fn check_results(results: &[ScopeRecordResult], count: usize) -> Result<(), String> {
    if results.len() != count {
        return Err("scope reply did not account for every federated record".into());
    }
    Ok(())
}

fn isolate_refused_records(
    state: &mut ScopeState,
    bases: &mut HashMap<PublicKey, BaseScope>,
    upsert: &[ScopeRecord],
    results: &[ScopeRecordResult],
) -> Result<Vec<ScopeEnd>, String> {
    check_results(results, upsert.len())?;
    let mut end = Vec::new();
    for (record, result) in upsert.iter().zip(results) {
        if result.scope_ref != record.scope_ref || result.scope_epoch != record.scope_epoch {
            return Err("scope reply did not match the federated record".into());
        }
        let key = bases
            .iter()
            .find_map(|(key, base)| (base.record.scope_ref == record.scope_ref).then_some(*key))
            .ok_or("federated scope reply had no peer")?;
        if result.outcome == ScopeRecordOutcome::Refused {
            bases.remove(&key);
            state.refuse_peer(
                key,
                format!(
                    "daemon refused scope: {:?}: {:?}",
                    result.code, result.message
                ),
            );
            // A refused replacement leaves the old epoch live. End it as well
            // as the attempted epoch before allowing any more dispatches.
            end.push(ScopeEnd::new(&record.scope_ref, record.scope_epoch));
            if let Some(previous) = state
                .bases
                .get(&key)
                .filter(|base| base.record.scope_epoch != record.scope_epoch)
            {
                end.push(ScopeEnd::new(
                    &previous.record.scope_ref,
                    previous.record.scope_epoch,
                ));
            }
        } else {
            state.failures.remove(&key);
        }
    }
    Ok(end)
}

impl RendezvousRuntime {
    /// Discover support before registering any scope, preserving old daemons'
    /// unscoped binds and the existing callosum-self routes.
    pub async fn initialize_federated_scopes(
        &self,
        handle: subc_client_rs::ModuleHandle,
    ) -> Result<(), String> {
        if !self
            .shared
            .catalog
            .supports_federated_scopes()
            .await
            .map_err(|error| error.to_string())?
        {
            return Ok(());
        }
        let scopes = Arc::new(FederatedScopes {
            handle,
            store: Arc::clone(&self.shared.store),
            roster: Arc::clone(&self.shared.roster),
            owner: Principal::Reserved {
                module_id: self.shared.own_module_id.clone(),
            },
            providers: Arc::clone(&self.shared.catalog.federated_providers),
            state: Mutex::new(ScopeState {
                names: self
                    .shared
                    .profile
                    .peers
                    .iter()
                    .map(|peer| (peer.public_key, peer.name.clone()))
                    .collect(),
                ..Default::default()
            }),
        });
        scopes.reconcile(self, None, true).await?;
        self.shared
            .dispatch
            .federated_scopes
            .set(scopes)
            .map_err(|_| "federated scopes already initialized".to_string())
    }

    pub(super) async fn refresh_federated_scopes(
        &self,
        profile: Option<&Profile>,
    ) -> Result<(), String> {
        let Some(scopes) = self.shared.dispatch.federated_scopes.get() else {
            return Ok(());
        };
        let result = scopes.reconcile(self, profile, false).await;
        if let Err(error) = &result {
            // Keeping a stale epoch after an authority change would preserve
            // routes that should have closed. A fresh process will sync in full.
            tracing::error!(target: "runtime", "federated scope reconciliation failed; stopping: {error}");
            self.shared.shutdown.cancel();
        }
        result
    }
}

impl FederatedScopes {
    async fn generation(&self) -> Result<u64, String> {
        let store = Arc::clone(&self.store);
        crate::blocking::run_blocking("federated scope generation", move || {
            store.next_catalog_generation()
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    }

    async fn reconcile(
        &self,
        runtime: &RendezvousRuntime,
        profile: Option<&Profile>,
        full: bool,
    ) -> Result<(), String> {
        let mut state = self.state.lock().await;
        if let Some(profile) = profile {
            state.names = profile
                .peers
                .iter()
                .map(|peer| (peer.public_key, peer.name.clone()))
                .collect();
        }
        let names = state.names.clone();
        let reader = runtime.clone();
        let peers = crate::blocking::run_blocking("federated scope roster", move || {
            let known: HashSet<_> = reader
                .shared
                .store
                .federated_scope_known_peers()?
                .into_iter()
                .collect();
            let admissions: HashMap<_, _> = reader
                .peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .map(|(key, peer)| (*key, Arc::clone(&peer.admission)))
                .collect();
            let registry_names: HashMap<_, _> = reader
                .registry_rows
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .map(|(key, row)| (*key, row.name.clone()))
                .collect();
            let mut peers = Vec::new();
            for peer in reader.shared.store.paired_devices_snapshot()? {
                if peer.key == reader.shared.keypair.public()
                    || peer.tombstoned
                    || reader.router.transiently_tombstoned(peer.key)
                    || matches!(
                        peer.entry.provenance,
                        Provenance::OrgGrant(OrgMembership::Tombstoned)
                    )
                    || (peer.ceremony_counter == 0
                        && !peer.entry.effective_verified()
                        && !known.contains(&peer.key))
                {
                    continue;
                }
                let peer_name = safe_peer_name(
                    names
                        .get(&peer.key)
                        .or_else(|| registry_names.get(&peer.key)),
                    peer.key,
                );
                let class = federated_class(peer.entry.device_class);
                peers.push(ScopePeer {
                    key: peer.key,
                    attributes: FederatedAttributes::new(
                        class,
                        peer.key.fingerprint(),
                        format!(
                            "{}:{}",
                            reader.shared.store.incarnation(),
                            peer.ceremony_counter
                        ),
                        peer_name,
                    ),
                    trusted: peer.entry.effective_verified(),
                    admission: admissions.get(&peer.key).cloned(),
                });
            }
            Ok::<_, StoreError>(peers)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
        let mut bases = HashMap::new();
        let mut waiting = HashSet::new();
        let present: HashSet<_> = peers.iter().map(|peer| peer.key).collect();
        state.failures.retain(|key, _| present.contains(key));
        for mut peer in peers {
            if !peer_attributes_valid(&mut state, peer.key, &peer.attributes) {
                continue;
            }
            let old_name = state
                .bases
                .get(&peer.key)
                .and_then(|base| base.record.attributes.federated.as_ref())
                .map(|facts| facts.peer_name.clone());
            if let (Some(old_name), Some(admission)) = (old_name, peer.admission) {
                if old_name != peer.attributes.peer_name {
                    let first_pause = !state.renames.contains_key(&peer.key);
                    let pause = state
                        .renames
                        .entry(peer.key)
                        .or_insert_with(|| RenamePause::start(admission));
                    if !pause.quiescent() {
                        if first_pause {
                            tracing::info!(target: "runtime", peer = %peer.key.fingerprint(),
                                old_name = %old_name, new_name = %peer.attributes.peer_name,
                                "deferring federated scope rename until admitted calls drain");
                        }
                        // The roster poll retries this peer after its admitted
                        // work drains. Other peers' revocations must not wait.
                        waiting.insert(peer.key);
                        peer.attributes.peer_name = old_name;
                    }
                }
            }
            if let Some(previous) = state.bases.get(&peer.key) {
                let old = previous
                    .record
                    .attributes
                    .federated
                    .as_ref()
                    .expect("base attributes");
                if old == &peer.attributes && previous.trusted == peer.trusted {
                    bases.insert(peer.key, previous.clone());
                    continue;
                }
            }
            let store = Arc::clone(&self.store);
            let facts = serde_json::to_string(&(&peer.attributes, peer.trusted))
                .map_err(|error| error.to_string())?;
            let key = peer.key;
            let epoch = crate::blocking::run_blocking("federated scope epoch", move || {
                store.federated_scope_epoch(key, &facts)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
            let mut record = base_record(peer.attributes, epoch);
            if let Some(previous) = state
                .bases
                .get(&key)
                .filter(|old| old.record.scope_ref == record.scope_ref)
            {
                record.carriers = previous.record.carriers.clone();
            }
            bases.insert(
                key,
                BaseScope {
                    record,
                    trusted: peer.trusted,
                },
            );
        }
        let upsert: Vec<_> = bases
            .iter()
            .filter(|(key, base)| {
                full || state
                    .bases
                    .get(key)
                    .is_none_or(|previous| previous.record != base.record)
            })
            .map(|(_, base)| base.record.clone())
            .collect();
        let end: Vec<_> = state
            .bases
            .iter()
            .filter(|(key, base)| {
                bases
                    .get(key)
                    .is_none_or(|next| next.record.scope_ref != base.record.scope_ref)
            })
            .map(|(_, base)| ScopeEnd::new(&base.record.scope_ref, base.record.scope_epoch))
            .collect();
        let results = if full {
            let reply = self
                .handle
                .scope_sync(self.generation().await?, upsert.clone())
                .await
                .map_err(|error| error.to_string())?;
            reply.results
        } else if !upsert.is_empty() || !end.is_empty() {
            let reply = self
                .handle
                .scope_apply(self.generation().await?, upsert.clone(), end.clone())
                .await
                .map_err(|error| error.to_string())?;
            if reply.end_results.len() != end.len() {
                return Err("scope reply did not account for every federated end".into());
            }
            reply.results
        } else {
            vec![]
        };
        let refused_ends = isolate_refused_records(&mut state, &mut bases, &upsert, &results)?;
        if !refused_ends.is_empty() {
            let reply = self
                .handle
                .scope_apply(self.generation().await?, vec![], refused_ends.clone())
                .await
                .map_err(|error| error.to_string())?;
            check_results(&reply.results, 0)?;
            if reply.end_results.len() != refused_ends.len() {
                return Err("scope reply did not account for every refused-peer end".into());
            }
        }
        for record in upsert.iter().filter(|record| {
            bases
                .values()
                .any(|base| base.record.scope_ref == record.scope_ref)
        }) {
            let facts = record
                .attributes
                .federated
                .as_ref()
                .expect("base attributes");
            tracing::info!(target: "runtime", peer = %facts.peer_fingerprint,
                scope_ref = %record.scope_ref, epoch = record.scope_epoch,
                peer_class = ?facts.peer_class, peer_name = %facts.peer_name,
                "applied federated base scope");
        }
        waiting.retain(|key| bases.contains_key(key));
        state.bases = bases;
        state.renames.retain(|key, _| waiting.contains(key));
        Ok(())
    }

    /// Give the provider permission to open onward scoped routes only to Cingulate
    /// before dispatch. The daemon adds this authority without closing existing routes.
    pub(crate) async fn selector_for_provider(
        &self,
        peer: PublicKey,
        module: &str,
    ) -> Result<Option<ScopeSelector>, String> {
        let principal = self
            .providers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(module)
            .cloned();
        let Some(principal) = principal else {
            return Ok(None);
        };
        let principal = principal.ok_or("federated provider has no daemon-verified principal")?;
        let store = Arc::clone(&self.store);
        let durable = crate::blocking::run_blocking("federated dispatch pairing", move || {
            store.paired_device_snapshot(peer)
        })
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?
        .ok_or("peer pairing was removed before federated dispatch")?;
        let mut state = self.state.lock().await;
        let base = state
            .bases
            .get(&peer)
            .cloned()
            .ok_or("paired peer has no federated base scope")?;
        let current = self
            .roster
            .entry(peer)
            .ok_or("peer has no current roster entry")?;
        let facts = base
            .record
            .attributes
            .federated
            .as_ref()
            .expect("base attributes");
        if !base.trusted
            || !current.effective_verified()
            || !durable.entry.effective_verified()
            || durable.tombstoned
        {
            return Err("peer verification is unavailable for federated dispatch".into());
        }
        if facts.peer_class != federated_class(current.device_class)
            || facts.peer_class != federated_class(durable.entry.device_class)
            || facts.pairing_id
                != format!("{}:{}", self.store.incarnation(), durable.ceremony_counter)
        {
            return Err("peer pairing is awaiting federated scope reconciliation".into());
        }
        if !base
            .record
            .carriers
            .iter()
            .any(|carrier| carrier.principal == principal)
        {
            let mut record = base.record.clone();
            record
                .carriers
                .push(ScopeCarrier::new(principal).with_targets(Some(vec!["cingulate".into()])));
            let reply = self
                .handle
                .scope_apply(self.generation().await?, vec![record.clone()], vec![])
                .await
                .map_err(|error| error.to_string())?;
            check_results(&reply.results, 1)?;
            if reply.results[0].outcome == ScopeRecordOutcome::Refused {
                let reason = format!(
                    "daemon refused carrier: {:?}: {:?}",
                    reply.results[0].code, reply.results[0].message
                );
                state.bases.remove(&peer);
                state.refuse_peer(peer, reason.clone());
                let ended = self
                    .handle
                    .scope_apply(
                        self.generation().await?,
                        vec![],
                        vec![ScopeEnd::new(
                            &base.record.scope_ref,
                            base.record.scope_epoch,
                        )],
                    )
                    .await
                    .map_err(|error| error.to_string())?;
                check_results(&ended.results, 0)?;
                if ended.end_results.len() != 1 {
                    return Err("scope reply did not account for refused carrier end".into());
                }
                return Err(reason);
            }
            state
                .bases
                .get_mut(&peer)
                .expect("base retained under state lock")
                .record = record;
        }
        Ok(Some(ScopeSelector::new(
            self.owner.clone(),
            &base.record.scope_ref,
            Some(base.record.scope_epoch),
        )))
    }
}

fn federated_class(class: Option<DeviceClass>) -> FederatedPeerClass {
    match class {
        Some(DeviceClass::Computer) => FederatedPeerClass::Computer,
        Some(DeviceClass::Phone) => FederatedPeerClass::Phone,
        Some(DeviceClass::Sim) => FederatedPeerClass::Sim,
        None => FederatedPeerClass::Unknown,
    }
}

#[cfg(test)]
#[path = "federated_tests.rs"]
mod tests;
