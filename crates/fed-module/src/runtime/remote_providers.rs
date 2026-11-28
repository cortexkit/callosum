use super::*;

impl RendezvousRuntime {
    pub(crate) fn remote_providers_read(&self) -> Result<serde_json::Value, StoreError> {
        let activation = &self.shared.dispatch.deferred_activation;
        // Serialize complete reads so concurrent read/watch requests cannot
        // publish an older sampled inventory under a newer revision.
        let mut revision = crate::lock_poison::lock(&activation.remote_providers_revision);
        let modules = activation.registered_modules();
        let admissions: HashMap<_, _> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(key, peer)| (*key, Arc::clone(&peer.admission)))
            .collect();
        let mut computers = Vec::new();
        for (key, entry) in self.shared.roster.entries() {
            if key == self.shared.keypair.public()
                || !entry.effective_verified()
                || entry.device_class != Some(DeviceClass::Computer)
                || self.router.transiently_tombstoned(key)
            {
                continue;
            }
            let Some(facts) = self.shared.store.learned_facts_read(key)? else {
                continue;
            };
            if !facts.row_verified
                || facts.row_tombstoned
                || facts.device_class != Some(DeviceClass::Computer)
            {
                continue;
            }
            let fingerprint = key.fingerprint();
            let admission = admissions.get(&key);
            let name = admission
                .and_then(|admission| admission.health.as_ref().map(|(_, _, name)| name.clone()))
                .or_else(|| {
                    self.shared
                        .profile
                        .peer_by_key(&key)
                        .map(|peer| peer.name.clone())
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
            computers.push(crate::remote_providers::Computer {
                modules: modules.get(&fingerprint).cloned().unwrap_or_default(),
                fingerprint,
                box_id: facts.bound_machine_id,
                name,
                reachable,
                away_since_ms,
            });
        }
        Ok(revision.snapshot(computers))
    }
}
