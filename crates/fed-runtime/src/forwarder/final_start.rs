//! The last authority check before the forwarder admits a call.

use super::*;

impl<D: LocalDispatch> Forwarder<D> {
    pub(super) async fn final_start(
        &self,
        peer: &Peer,
        surface: CallSurfaceKind,
        module: &str,
        name: &str,
        snapshot: &DispatchAuthoritySnapshot,
    ) -> Result<Option<InboundDispatchGuard>, FinalStartRefusal> {
        #[cfg(test)]
        {
            let wait = self
                .final_start_wait
                .lock()
                .expect("final start wait lock poisoned")
                .take();
            if let Some(wait) = wait {
                let _ = wait.entered.send(());
                let _ = wait.release.await;
            }
        }
        if surface == CallSurfaceKind::Management
            && name == fed_core::profile::QUANTUM_SAFE_VAULT_OPERATION
            && !self.quantum_safe
        {
            return Err(FinalStartRefusal::link_not_quantum_safe());
        }
        if surface == CallSurfaceKind::Management
            && fed_core::profile::PHONE_VAULT_OPERATIONS.contains(&name)
        {
            let Some(authority) = self.authority.as_ref().cloned() else {
                return Ok(None);
            };
            let store = Arc::clone(&self.store);
            let peer = peer.clone();
            let module = module.to_owned();
            let name = name.to_owned();
            let snapshot = snapshot.clone();
            return crate::blocking::run_blocking("approver vault dispatch fence", move || {
                let _fence = store
                    .remote_vault_fence
                    .lock()
                    .map_err(|_| FinalStartRefusal::plain("fed_not_exposed"))?;
                match store.remote_pair_vault_hold(peer.public_key) {
                    Ok(None) => {}
                    Ok(Some(_)) => return Err(FinalStartRefusal::vault_hold()),
                    Err(_) => return Err(FinalStartRefusal::plain("fed_not_exposed")),
                }
                authority
                    .final_start_checked(&peer, surface, &module, &name, &snapshot)
                    .map(Some)
                    .map_err(FinalStartRefusal::plain)
            })
            .await
            .unwrap_or_else(|_| Err(FinalStartRefusal::plain("fed_not_exposed")));
        }
        let phone_operation = phone_management::operation(module, surface, name).is_some();
        let phone_admitted = !phone_operation || self.dispatch.admits_phone_management().await;
        // Check the in-memory session fence after the durable phone check as
        // well: a replacement while the store was busy keeps its session code.
        let started = match &self.authority {
            Some(authority) => authority
                .final_start_checked(peer, surface, module, name, snapshot)
                .map(Some)
                .map_err(FinalStartRefusal::plain),
            None if phone_operation => Err(FinalStartRefusal::plain("fed_not_exposed")),
            // The legacy constructor remains available for profile-only unit
            // tests. Runtime-created forwarders always install an authority and
            // therefore cannot take this compatibility path.
            None => Ok(None),
        }?;
        if !phone_admitted {
            return Err(FinalStartRefusal::plain("fed_not_exposed"));
        }
        Ok(started)
    }
}
