use super::*;

/// How long after the start the inventory waits for the stored module lists. After that a
/// computer whose list wasn't looked for yet has no known modules, and the others are told.
const FIRST_LOOKS: Duration = Duration::from_secs(30);

pub(crate) struct Registrations {
    endpoints: StdMutex<HashMap<(String, String), std::sync::Weak<Registration>>>,
    revision: StdMutex<crate::remote_providers::Revision>,
    /// The stored module list of every computer that was paired at the start has been
    /// looked for.
    all_tried: std::sync::atomic::AtomicBool,
    created: tokio::time::Instant,
}

impl Default for Registrations {
    fn default() -> Self {
        Self {
            endpoints: StdMutex::default(),
            revision: StdMutex::default(),
            all_tried: false.into(),
            created: tokio::time::Instant::now(),
        }
    }
}

struct Registration(Arc<ReexportHandler>);

impl Registrations {
    pub(super) fn register(&self, handler: Arc<ReexportHandler>) -> impl Send + 'static {
        let registration = Arc::new(Registration(handler));
        let mut endpoints = crate::lock_poison::lock(&self.endpoints);
        endpoints.retain(|_, endpoint| endpoint.strong_count() != 0);
        endpoints.insert(
            (
                registration.0.peer_fp.clone(),
                registration.0.remote_module.clone(),
            ),
            Arc::downgrade(&registration),
        );
        registration
    }

    fn registered_modules(&self) -> HashMap<String, Vec<String>> {
        let mut peers: HashMap<String, Vec<String>> = HashMap::new();
        let live: Vec<_> = crate::lock_poison::lock(&self.endpoints)
            .values()
            .filter_map(std::sync::Weak::upgrade)
            .collect();
        for registration in live {
            let handler = &registration.0;
            // A catalog entry alone does not make a route. Only a serving or
            // away registration is visible in the operator's inventory.
            if handler
                .admission
                .lock_state()
                .providers
                .get(&handler.provider_generation)
                .is_some_and(|provider| {
                    matches!(
                        provider.lifecycle,
                        ProviderLifecycle::Active | ProviderLifecycle::Away
                    )
                })
            {
                peers
                    .entry(handler.peer_fp.clone())
                    .or_default()
                    .push(handler.remote_module.clone());
            }
        }
        peers
    }
}

impl RendezvousRuntime {
    pub(crate) fn health(&self) -> &Arc<HealthState> {
        &self.shared.health
    }

    /// Whether `peer` has a session now, and when we last heard from it.
    pub fn peer_connection(&self, peer: PublicKey) -> crate::computers_read::Connection {
        let connected = self
            .shared
            .active_peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&peer.fingerprint());
        crate::computers_read::Connection {
            connected,
            refuses_this_computer: self.shared.health.unpaired_there(peer),
            last_seen_ms: self.shared.health.peer_last_seen_ms(peer),
        }
    }

    /// Whether the inventory can be told. After a start it can't until the task of each
    /// paired computer has looked for its stored module list: until then every computer
    /// would seem to offer nothing. A computer that is paired later only has no known
    /// modules for a moment, and the watches that are open go on.
    pub(crate) fn remote_providers_ready(&self) -> bool {
        let registrations = &self.shared.dispatch.remote_provider_registrations;
        let all_tried = &registrations.all_tried;
        if all_tried.load(Ordering::Acquire) || registrations.created.elapsed() >= FIRST_LOOKS {
            return true;
        }
        let admissions: Vec<_> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .map(|peer| Arc::clone(&peer.admission))
            .collect();
        let ready = admissions.iter().all(|admission| {
            !admission.is_computer() || admission.module_list() != away::ModuleList::NotTried
        });
        if ready {
            all_tried.store(true, Ordering::Release);
        }
        ready
    }

    #[cfg(test)]
    pub(crate) fn remote_providers_read(&self) -> Result<serde_json::Value, StoreError> {
        self.remote_providers_snapshot()
            .map(|snapshot| snapshot.body.value())
    }

    pub(crate) fn remote_providers_snapshot(
        &self,
    ) -> Result<crate::watch_snapshot::Snapshot, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        let registrations = &self.shared.dispatch.remote_provider_registrations;
        // Serialize complete reads so concurrent read/watch requests cannot
        // publish an older sampled inventory under a newer revision.
        let mut revision = crate::lock_poison::lock(&registrations.revision);
        let names = self
            .paired_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let modules = registrations.registered_modules();
        let admissions: HashMap<_, _> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(key, peer)| (*key, Arc::clone(&peer.admission)))
            .collect();
        let candidates = self
            .shared
            .roster
            .entries()
            .into_iter()
            .filter_map(|(key, entry)| {
                (key != self.shared.keypair.public()
                    && entry.effective_verified()
                    && entry.device_class == Some(DeviceClass::Computer)
                    && !self.router.transiently_tombstoned(key))
                .then_some(key)
            })
            .collect::<Vec<_>>();
        let mut computers = Vec::new();
        for (key, box_id) in self.shared.store.remote_provider_computers(&candidates)? {
            let fingerprint = key.fingerprint();
            let admission = admissions.get(&key);
            let name = names
                .get(&key)
                .cloned()
                .or_else(|| {
                    admission.and_then(|admission| {
                        admission.health.as_ref().map(|(_, _, name)| name.clone())
                    })
                })
                .unwrap_or_else(|| fingerprint.clone());
            let reachable = self
                .shared
                .active_peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&fingerprint);
            let away_since_ms = admission
                .and_then(|admission| admission.computer_away_since_ms(None))
                .map(|since| since.to_string());
            let modules = modules.get(&fingerprint).cloned().unwrap_or_default();
            let modules_known = admission.map_or(!modules.is_empty(), |admission| {
                admission.module_list() == away::ModuleList::Known
            });
            computers.push(crate::remote_providers::Computer {
                modules,
                modules_known: (!modules_known).then_some(false),
                fingerprint,
                box_id,
                name,
                reachable,
                away_since_ms,
            });
        }
        Ok(revision.snapshot_reply(computers))
    }
}
