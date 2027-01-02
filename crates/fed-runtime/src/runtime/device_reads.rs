//! The local reads of all peers at once: whose keys this computer serves, where alerts can go, and
//! the lists of paired devices for this computer's apps and modules.

use super::{rendezvous::project_peer_keys, *};

impl RendezvousRuntime {
    /// Every peer the one accessor serves right now, in fingerprint order. A store
    /// that can't be read is an error, never an empty list: a reader would take
    /// that for the news that nobody is paired any more.
    pub fn peer_keys_read(&self) -> Result<Vec<PeerKeys>, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        let mut admissions: Vec<(PublicKey, Arc<PeerAdmission>)> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(pubkey, entry)| (*pubkey, Arc::clone(&entry.admission)))
            .collect();
        admissions.sort_by_key(|(pubkey, _)| pubkey.fingerprint());
        let mut facts = self
            .shared
            .store
            .learned_facts_many(admissions.iter().map(|(key, _)| *key))
            .inspect_err(|error| {
                tracing::warn!(target: "runtime", %error,
                    "reading the peer key inventory failed");
            })?;
        Ok(admissions
            .into_iter()
            .filter_map(|(pubkey, admission)| {
                let (facts, platform) = facts.remove(&pubkey)?;
                if !admission.serves_learned_facts() {
                    return None;
                }
                project_peer_keys(pubkey, facts, platform)
            })
            .collect())
    }

    /// Read durable operator changes on every discovery request, not the poller's snapshot.
    pub fn push_targets_read(&self) -> Result<PushTargetRoster, StoreError> {
        let entries = self.shared.store.roster_entries()?;
        // Only verified phones reach `select_push_targets`' tombstone check,
        // so only they are looked up, all in one store checkout. A key left
        // out here by mistake still fails closed below.
        let candidates: Vec<PublicKey> = entries
            .iter()
            .filter(|(key, entry)| {
                entry.device_class == Some(crate::roster::DeviceClass::Phone)
                    && entry.effective_verified()
                    && !self.router.transiently_tombstoned(*key)
                    && !self.shared.roster.restore_unconfirmed(*key)
            })
            .map(|(key, _)| *key)
            .collect();
        let durable = self.durable_tombstones_failing_closed(&candidates);
        let mut complete = true;
        let names = self
            .paired_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let targets = select_push_targets(entries, &names, |key| {
            if self.router.transiently_tombstoned(key) {
                return true;
            }
            // A device restored from a backup and not yet confirmed by the
            // account gets no pushes, as it gets no sessions. It isn't gone,
            // though, so the list must not say that nobody is missing.
            if self.shared.roster.restore_unconfirmed(key) {
                complete = false;
                return true;
            }
            match durable.get(&key) {
                Some(&tombstoned) => tombstoned,
                None => {
                    complete = false;
                    true
                }
            }
        });
        Ok(PushTargetRoster { targets, complete })
    }

    /// Read durable tombstones in one store checkout. Missing answers fail
    /// closed: the roster withholds the phone and reports that it is incomplete.
    fn durable_tombstones_failing_closed(&self, keys: &[PublicKey]) -> HashMap<PublicKey, bool> {
        match self.shared.store.rdv_tombstoned_many(keys) {
            Ok(results) => results
                .into_iter()
                .filter_map(|(key, result)| match result {
                    Ok(tombstoned) => Some((key, tombstoned)),
                    Err(error) => {
                        tracing::warn!(target: "runtime", peer_id = %key.fingerprint(), %error,
                            "reading the tombstone state of a device failed; treating it as tombstoned");
                        None
                    }
                })
                .collect(),
            Err(error) => {
                tracing::warn!(target: "runtime", count = keys.len(), %error,
                    "reading the tombstone state of several devices failed; treating them all as tombstoned");
                HashMap::new()
            }
        }
    }

    /// The signals raised when `paired_devices_read` can change: roster,
    /// tombstone and registry writes, sharing switch writes, this computer's
    /// removal from its account and its return, and catalog changes, which
    /// carry each module's sharing declarations.
    pub(crate) fn paired_devices_change_signals(&self) -> crate::devices_watch::ChangeSignals {
        let signals = &self.shared.store.management_signals;
        crate::devices_watch::ChangeSignals::default()
            .with(signals.subscribe_pairing())
            .with(signals.device_configuration_changes())
            .with(signals.subscribe_shared_permissions())
            .with(self.shared.catalog_tx.subscribe())
    }

    /// The signals raised when `remote_providers_read` can change: roster,
    /// tombstone, registry and peer-runtime changes, and a paired computer's
    /// re-exported providers or away state changing.
    pub(crate) fn remote_providers_change_signals(&self) -> crate::devices_watch::ChangeSignals {
        crate::devices_watch::ChangeSignals::default()
            .with(self.shared.store.management_signals.subscribe_pairing())
            .with(self.shared.health.subscribe_remote_providers())
    }

    /// Fresh durable eligibility and pairing identities for the vault's local identity checks.
    pub(crate) fn paired_devices_read(
        &self,
        module_id: &str,
    ) -> Result<Option<crate::paired_devices_read::PairedDevices>, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        crate::paired_devices_read::read_devices(
            &self.shared.store,
            &self.shared.sharing,
            module_id,
            |key| self.router.transiently_tombstoned(key),
        )
    }

    /// Build from the live roster so pending and unverified peers remain visible;
    /// connection and subscription state come from the existing health entries.
    pub fn devices_read(&self) -> Result<serde_json::Value, StoreError> {
        #[cfg(test)]
        self.count_inventory_read();
        let hub = self.shared.store.hub_inventory(&self.own_fingerprint())?;
        let paired_names = self
            .paired_names
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let names: HashMap<_, _> = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(key, peer)| {
                peer.admission
                    .health
                    .as_ref()
                    .map(|(_, _, name)| (*key, name.clone()))
            })
            .collect();
        let mut entries = self.shared.roster.entries();
        entries.sort_by_key(|(key, _)| key.fingerprint());
        let own_key = self.shared.keypair.public();
        let mut shares = self.shared.sharing.inventory_switches(
            &self.shared.store,
            entries
                .iter()
                .filter(|(key, _)| *key != own_key)
                .filter_map(|(key, entry)| Some((*key, entry.device_class?))),
        )?;
        // Every listed device that is not already transiently tombstoned needs
        // its durable tombstone state; read them all in one store checkout. A
        // failed lookup still fails the whole read, as a single lookup did.
        let durable_keys: Vec<PublicKey> = entries
            .iter()
            .map(|(key, _)| *key)
            .filter(|key| {
                *key != self.shared.keypair.public() && !self.router.transiently_tombstoned(*key)
            })
            .collect();
        let mut durable_tombstones = HashMap::with_capacity(durable_keys.len());
        for (key, result) in self.shared.store.rdv_tombstoned_many(&durable_keys)? {
            durable_tombstones.insert(key, result?);
        }
        let listed_keys: Vec<_> = entries.iter().map(|(key, _)| *key).collect();
        let metadata_batch = self
            .shared
            .store
            .devices_metadata_many(&listed_keys, own_key)?;
        let own_account_joined_ms = metadata_batch.own_account_joined_ms;
        let metadata: HashMap<_, _> = metadata_batch
            .devices
            .into_iter()
            .map(|row| (row.key, row))
            .collect();
        let mut introduced = self.shared.store.introduced_computers()?;
        let mut own_apps: HashMap<_, _> = self
            .shared
            .store
            .own_app_keys()?
            .into_iter()
            .map(|row| (row.computer, row))
            .collect();
        let batch_left_out = match self.shared.remote_pairing.get() {
            Some(hub) => hub.batch_left_out()?,
            None => HashMap::new(),
        };
        let mut devices = Vec::new();
        for (key, entry) in entries {
            if key == self.shared.keypair.public() {
                continue;
            }
            // A device that the account once removed and took in again gets such
            // a row although it was never paired here, or was unpaired since.
            if entry.provenance == Provenance::Local(LocalTrust::Pending)
                && entry.device_class.is_none()
                && !paired_names.contains_key(&key)
            {
                continue;
            }
            let fingerprint = key.fingerprint();
            let name = paired_names
                .get(&key)
                .or_else(|| names.get(&key))
                .cloned()
                .unwrap_or_else(|| fingerprint.clone());
            let tombstoned = self.router.transiently_tombstoned(key)
                || durable_tombstones.get(&key).copied().unwrap_or(true)
                || entry.gone_from_account
                || matches!(
                    entry.provenance,
                    Provenance::OrgGrant(OrgMembership::Tombstoned)
                );
            let live = self.shared.health.peer_entry(key);
            let live = live.as_ref();
            let tunnel = live.map_or("closed:not_running", |live| live.tunnel.as_label());
            // The other computer refuses a session once the pairing has ended for it, so a session
            // that is up shows that the pairing still holds.
            let needs_pairing_again = tunnel != "established"
                && metadata
                    .get(&key)
                    .is_some_and(|row| row.needs_pairing_again);
            let trust = if tombstoned {
                "tombstoned"
            } else if entry.effective_verified() && !needs_pairing_again {
                "verified"
            } else {
                "suspended"
            };
            // Health also uses membership refusal labels. The inventory's
            // tunnel vocabulary represents those as closed reasons.
            let tunnel = match tunnel {
                "established" | "dormant" | "dialing" | "awaiting_dial" | "away" => {
                    tunnel.to_owned()
                }
                value if value.starts_with("closed:") => value.to_owned(),
                reason => format!("closed:{reason}"),
            };
            let mut device = serde_json::json!({
                "name": name,
                "fingerprint": fingerprint,
                "device_class": entry.device_class.map(DeviceClass::as_str).unwrap_or("unknown"),
                "trust": trust,
                "tunnel": tunnel,
                "since_unix_ms": live.map_or(0, |live| live.since_unix_ms),
                "last_seen_unix_ms": live.and_then(PeerHealthEntry::last_seen_ms),
                "away_since_ms": live.and_then(|live| live.away_since_ms),
                "subscriptions_live": live.map_or(0, |live| live.subscriptions_live),
                // True only while this device's current session proved a
                // release build (fed-wire §3.6.1), and that proof still allows approvals.
                "release_build": entry.device_class == Some(DeviceClass::Phone)
                    && self.shared.health.proof_level(key).carries_mark(),
                "shares": shares.remove(&key).unwrap_or_default(),
            });
            if let Some(carrier) = live.and_then(|live| live.carrier) {
                device["carrier"] = serde_json::json!(carrier);
            }
            if let Some(quantum_safe) = live.and_then(|live| live.quantum_safe) {
                device["quantum_safe"] = serde_json::json!(quantum_safe);
            }
            if let Some(fingerprint) = hub.conflicts.get(&key.to_hex()).filter(|_| {
                trust == "verified" && entry.device_class == Some(DeviceClass::Computer)
            }) {
                device["hub_conflict"] = serde_json::json!({"their_hub_fingerprint": fingerprint});
            }
            if let Some(left_out) = batch_left_out.get(&key).filter(|_| trust == "verified") {
                device["batch_left_out"] = serde_json::json!(left_out.as_str());
            }
            if trust == "verified" && entry.device_class == Some(DeviceClass::Computer) {
                if let Some(live) = live.filter(|live| {
                    live.pairing_counter.is_some()
                        && metadata
                            .get(&key)
                            .and_then(|row| row.computer_pairing_generation)
                            == live.pairing_counter
                }) {
                    if let Some(classes) = live.lets_us_add {
                        device["lets_us_add"] = serde_json::json!(classes.classes());
                    }
                    if let Some(status) = live.our_app.as_ref().and_then(|report| report.snapshot())
                    {
                        device["our_app"] = serde_json::json!(status);
                    }
                }
                if let Some(row) = own_apps.remove(&key) {
                    device["own_app"] = serde_json::json!({
                        "approval_key_fingerprint": row.key.fingerprint(),
                        "since_ms": row.fleet_since_ms,
                    });
                }
            }
            if let Some(introduced_by) = introduced.remove(key.as_bytes()) {
                device["introduced_by"] = serde_json::json!(introduced_by);
                if introduced_by.kind != crate::store::IntroducerKind::Computer {
                    device["introduced_by"]["kind"] =
                        serde_json::json!(introduced_by.kind.as_str());
                }
                if trust == "verified" && tunnel != "established" && introduced_by.waiting_there {
                    device["waiting_there"] = serde_json::json!(true);
                }
            }
            if let Some(metadata) = metadata.get(&key) {
                if entry.device_class == Some(DeviceClass::Computer) {
                    if let Some(account_joined_ms) = metadata.account_joined_ms {
                        device["account_joined_ms"] = serde_json::json!(account_joined_ms);
                    }
                }
                if let Some(platform) = &metadata.platform {
                    device["platform"] =
                        serde_json::json!(fed_core::pairing::display_safe(platform));
                }
                if let Some(pairing) = metadata.pairing {
                    device["pairing"] = serde_json::json!(pairing);
                }
                if entry.device_class == Some(DeviceClass::Computer)
                    && (!metadata.confirm_classes.is_empty()
                        || !metadata.confirmed_devices.is_empty())
                {
                    device["remote_pairing"] = serde_json::json!({
                        "confirm_classes": metadata.confirm_classes,
                        "confirmed_devices": metadata.confirmed_devices,
                    });
                    if metadata.one_app {
                        device["remote_pairing"]["one_app"] = serde_json::json!(true);
                    }
                }
                if metadata.vault_held {
                    device["vault_held"] = serde_json::json!(true);
                }
                if !tombstoned && metadata.pairing_release_build {
                    device["pairing_release_build"] = serde_json::json!(true);
                }
                if let Some(proof) = metadata.android_proof.filter(|_| !tombstoned) {
                    device["proof"] = proof.to_json();
                }
                if let Some(app_version) = &metadata.app_version {
                    device["app_version"] = serde_json::json!(app_version);
                }
            }
            devices.push(device);
        }
        // Name the conflicting hub the way the top-level unpaired hub is
        // named: the paired computer's devices[] name when their hub is a
        // verified computer in this reply, otherwise the account device list
        // name. Omit the member when neither names it; the fingerprint is
        // never a name.
        let paired_names: HashMap<String, String> = devices
            .iter()
            .filter(|device| {
                device.get("trust").and_then(|trust| trust.as_str()) == Some("verified")
                    && device.get("device_class").and_then(|class| class.as_str())
                        == Some("computer")
            })
            .filter_map(|device| {
                Some((
                    device.get("fingerprint")?.as_str()?.to_owned(),
                    device.get("name")?.as_str()?.to_owned(),
                ))
            })
            .collect();
        for device in devices.iter_mut() {
            let Some(their) = device["hub_conflict"]["their_hub_fingerprint"]
                .as_str()
                .map(str::to_owned)
            else {
                continue;
            };
            let paired = paired_names
                .get(&their)
                .filter(|name| *name != &their)
                .map(|name| fed_core::pairing::display_safe(name));
            let name = if paired.is_some() {
                paired
            } else {
                self.hub_account_display_name(&their)?
            };
            if let Some(name) = name {
                device["hub_conflict"]["their_hub_name"] = serde_json::json!(name);
            }
        }
        let mut own = self.own_computer_entry()?;
        if let Some(account_joined_ms) = own_account_joined_ms {
            own["account_joined_ms"] = serde_json::json!(account_joined_ms);
        }
        // So that Alfonso asks for its own way in only where it can get one: it has to open
        // its keys for that, and a locked keyring then asks the person for a password.
        if let Some(accepted) = self
            .shared
            .store
            .companion_offer(self.shared.keypair.public())?
        {
            own["own_app"] = serde_json::json!(if accepted { "ready" } else { "continue" });
        }
        if let Some(wait) = self.shared.store.return_wait()? {
            own["catching_up"] = catching_up(&wait, &devices);
        }
        let mut reply = self.hub_projection(&hub.role, true)?;
        reply["devices"] = serde_json::json!(devices);
        let adding = super::computer_approval::adding(&self.shared.store)?;
        if !adding.is_empty() {
            reply["adding"] = serde_json::json!(adding);
        }
        if let Some(hub) = self.shared.remote_pairing.get() {
            let missing = hub.missing_links(|key| self.shared.health.peer_established(key))?;
            if !missing.is_empty() {
                reply["missing_links"] = serde_json::json!(missing);
            }
        }
        reply["self"] = own;
        Ok(reply)
    }
}

/// For whom a returned computer waits, and why it hasn't heard from them yet, by the rows of
/// the same reply.
fn catching_up(
    wait: &crate::store::ReturnWait,
    devices: &[serde_json::Value],
) -> serde_json::Value {
    let mut asked = 0;
    let mut connected = 0;
    let waits_for: Vec<_> = wait
        .computers
        .iter()
        .map(|(key, name)| {
            let fingerprint = key.fingerprint();
            if let Some(row) = devices
                .iter()
                .find(|row| row["fingerprint"] == fingerprint.as_str())
                .filter(|row| row["tunnel"] == "established")
            {
                connected += 1;
                // The question and the answer travel over the main computer that both use.
                asked += usize::from(row.get("hub_conflict").is_none());
            }
            let mut computer = serde_json::json!({"fingerprint": fingerprint});
            if let Some(name) = name
                .as_deref()
                .map(fed_core::pairing::display_safe)
                .filter(|name| !name.trim().is_empty())
            {
                computer["name"] = name.into();
            }
            computer
        })
        .collect();
    let enough = if wait.one_is_enough {
        1
    } else {
        waits_for.len().max(1)
    };
    let because = if asked >= enough {
        "asking"
    } else if connected >= enough {
        "not_joined"
    } else {
        "off"
    };
    serde_json::json!({
        "began": "returned",
        "since_ms": wait.since_ms,
        "one_is_enough": wait.one_is_enough,
        "waits_for": waits_for,
        "because": because,
    })
}

#[cfg(test)]
#[path = "device_reads_tests.rs"]
mod tests;
