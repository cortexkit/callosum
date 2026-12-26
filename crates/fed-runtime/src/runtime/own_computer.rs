//! The object about this computer (`self`) in the device inventory.

use std::path::Path;

use super::*;

/// The app that this process runs in. The program can be started through a link
/// that leads into the app.
pub(super) fn own_app_name() -> Option<String> {
    let program = std::env::current_exe().and_then(|path| path.canonicalize());
    app_name(&program.ok()?)
}

/// The name of the macOS app that `program` lies in, such as `Name` for
/// `/x/Name.app/Contents/MacOS/program`, or `None` for a plain program.
fn app_name(program: &Path) -> Option<String> {
    let folder = program.parent()?;
    if !folder.ends_with("Contents/MacOS") {
        return None;
    }
    let app = folder.parent()?.parent()?;
    if app.extension()? != "app" {
        return None;
    }
    Some(app.file_stem()?.to_str()?.to_owned())
}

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
            if let Some(name) = self.shared.health.app_name() {
                own["local_network_name"] = serde_json::json!(name);
            }
        }
        if self.shared.health.identity_in_use_elsewhere() {
            own["identity_in_use_elsewhere"] = serde_json::json!(true);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_program_inside_an_app_has_an_app_name() {
        for (program, name) in [
            (
                "/x/bin/Connected Devices.app/Contents/MacOS/ck-callosum",
                Some("Connected Devices"),
            ),
            (
                "/x/Two.Words.app/Contents/MacOS/ck-callosum",
                Some("Two.Words"),
            ),
            ("/x/bin/ck-callosum", None),
            // Neither of these is what macOS takes for an app.
            ("/x/Name.app/ck-callosum", None),
            ("/x/Name/Contents/MacOS/ck-callosum", None),
            ("/x/.app/Contents/MacOS/ck-callosum", None),
            ("/Contents/MacOS/ck-callosum", None),
            ("ck-callosum", None),
        ] {
            assert_eq!(app_name(Path::new(program)).as_deref(), name, "{program}");
        }
    }
}
