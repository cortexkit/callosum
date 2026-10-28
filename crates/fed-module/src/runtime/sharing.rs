use super::*;
use crate::sharing::{Declarations, Grant, Share};

type Approvals = BTreeMap<(String, String), BTreeSet<String>>;

#[derive(Default)]
struct RegistryState {
    declarations: BTreeMap<(String, String), Share>,
    peers: HashMap<PublicKey, (Weak<PeerAdmission>, Approvals)>,
}

/// Serializes declaration publication and switch writes. Admission locks never
/// perform store I/O; only their in-memory grant projections are replaced here.
#[derive(Default)]
pub struct SharingRegistry(StdMutex<RegistryState>);

fn grants(declarations: &BTreeMap<(String, String), Share>, approvals: &Approvals) -> Vec<Grant> {
    declarations
        .iter()
        .filter_map(|((module, id), share)| {
            let approved = approvals.get(&(module.clone(), id.clone()))?;
            Some(Grant {
                module: module.clone(),
                peer_classes: share.peer_classes.clone(),
                operations: share.operations.intersection(approved).cloned().collect(),
            })
        })
        .collect()
}

impl SharingRegistry {
    pub(crate) fn catalog(
        &self,
        store: &FedStore,
        declarations: &Declarations,
    ) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let update = (|| {
            if declarations.claustrum_declared {
                store.sharing_retire_builtin()?;
            }
            Ok::<_, StoreError>(declarations.live(store.sharing_builtin_retired()?))
        })();
        // A failed retirement write must not keep the built-in granting access.
        let next = update.as_ref().cloned().unwrap_or_default();
        state.declarations = next;
        let declarations = &state.declarations;
        for (admission, approvals) in state.peers.values() {
            if let Some(admission) = admission.upgrade() {
                admission.set_named_shares(grants(declarations, approvals));
            }
        }
        update.map(|_| ())
    }

    pub(super) fn register(
        &self,
        store: &FedStore,
        peer: PublicKey,
        admission: &Arc<PeerAdmission>,
    ) -> Result<(), StoreError> {
        let mut state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let approvals = store.sharing_approvals(peer)?;
        admission.set_named_shares(grants(&state.declarations, &approvals));
        state
            .peers
            .insert(peer, (Arc::downgrade(admission), approvals));
        Ok(())
    }

    pub(super) fn available(
        &self,
        store: &FedStore,
        peer: PublicKey,
        class: Option<DeviceClass>,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        let state = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let approvals = store.sharing_approvals(peer)?;
        Ok(state.declarations.iter().filter(|(_, share)| class.is_some_and(|class| share.peer_classes.contains(class.as_str())))
            .map(|((module, id), share)| {
                let approved = approvals.get(&(module.clone(), id.clone()));
                serde_json::json!({"module": module, "share": id, "label": share.label,
                    "enabled": approved.is_some(), "needs_review": approved.is_some_and(|ops| !share.operations.is_subset(ops))})
            }).collect())
    }
}

impl PeerAdmission {
    fn set_named_shares(&self, grants: Vec<Grant>) {
        let mut state = self.lock_state();
        if state.named_shares == grants {
            return;
        }
        state.named_shares = grants;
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
        let added = crate::sharing::exposure(&state.named_shares, class);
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
}

impl RendezvousRuntime {
    pub(crate) fn sharing_target(
        &self,
        fingerprint: &str,
        module: &str,
        id: &str,
    ) -> Result<SharingTarget, subc_client_rs::HandlerOutcome> {
        let (peer, roster) = self
            .shared
            .roster
            .entries()
            .into_iter()
            .find(|(key, _)| key.fingerprint() == fingerprint)
            .filter(|(key, _)| *key != self.shared.keypair.public())
            .ok_or_else(|| crate::sharing::error("fed_not_paired", "device is not paired"))?;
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
                    .is_some_and(|class| share.peer_classes.contains(class.as_str()))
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
        })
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
            return Err(crate::sharing::error(
                "fed_not_paired",
                "pairing changed during confirmation",
            ));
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
            .sharing_set(
                target.peer,
                &target.module,
                &target.share.id,
                enabled.then_some(&target.share.operations),
            )
            .map_err(|_| {
                crate::sharing::error("fed_target_unavailable", "could not save sharing switch")
            })?;
        if !saved {
            return Err(crate::sharing::error(
                "fed_not_paired",
                "device is no longer paired",
            ));
        }
        // Mutate the cached approved set only after the durable write succeeds.
        let declarations = state.declarations.clone();
        if let Some((admission, approvals)) = state.peers.get_mut(&target.peer) {
            let key = (target.module, target.share.id);
            if enabled {
                approvals.insert(key, target.share.operations);
            } else {
                approvals.remove(&key);
            }
            if let Some(admission) = admission.upgrade() {
                admission.set_named_shares(grants(&declarations, approvals));
            }
        }
        Ok(())
    }
}
