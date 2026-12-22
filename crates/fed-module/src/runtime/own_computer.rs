//! The object about this computer (`self`) in the device inventory.

use super::*;

impl RendezvousRuntime {
    /// What `callosum.devices_read` and `callosum.devices_watch` say about this
    /// computer itself. The caller adds the listener's addresses, which the
    /// runtime does not hold.
    pub(super) fn own_computer_entry(&self) -> Result<serde_json::Value, StoreError> {
        let own_key = self.shared.keypair.public();
        let (rendezvous, wan_port_mapping, wan_reachability) =
            self.shared.health.connectivity_snapshot();
        // The registry name is a store read like the tombstone checks in
        // `devices_read`, and fails the whole read the same way.
        let account_name = self.shared.store.rdv_own_account_display_name(own_key)?;
        let mut own = serde_json::json!({
            // The same keypair the WAN listener serves with.
            "fingerprint": own_key.fingerprint(),
            "account_name": account_name,
            "rendezvous": rendezvous,
            "wan_reachability": wan_reachability,
            "wan_port_mapping": wan_port_mapping,
        });
        // Left out unless macOS certainly refuses. Windows and Linux have no
        // such state that could be read, so it is always left out there.
        if self.shared.health.local_network_refused() {
            own["local_network"] = serde_json::json!("refused");
        }
        let expose_profiles = self
            .shared
            .health
            .expose_profiles()
            // Before the watcher starts, report the boot policy.
            .unwrap_or_else(|| {
                super::device_configuration::expose_profile_summaries(&self.shared.profile)
            });
        own["expose_profiles"] = serde_json::json!(expose_profiles
            .into_iter()
            .map(|(name, operation_count, peers_using)| {
                serde_json::json!({
                    "name": name,
                    "operation_count": operation_count,
                    "peers_using": peers_using,
                })
            })
            .collect::<Vec<_>>());
        if let Some(Ok(catalog)) = self.shared.catalog_tx.borrow().as_ref() {
            let count: usize = catalog
                .modules
                .iter()
                .map(|module| {
                    module
                        .operation_delivery
                        .keys()
                        .filter(|op| module.is_watch_operation(op))
                        .count()
                })
                .sum();
            own["watch_ops_offered"] = serde_json::json!(count);
        }
        Ok(own)
    }
}
