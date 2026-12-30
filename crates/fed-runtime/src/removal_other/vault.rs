use std::collections::HashSet;

use cortexkit_claustrum_client::Secret;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    browser::BrowserError,
    items::{item_name, parse_item_name, ItemKind, UrlItem},
    reply::ApprovalUrl,
    *,
};
use crate::{secret_source::vault::VaultError, store::removal_other::RemovalOtherBrowser as Phase};

impl RemovalOther {
    pub(super) fn item_lock(&self, id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.item_locks.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() != 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id.to_owned(), Arc::downgrade(&lock));
        lock
    }

    pub(super) fn get_item<T: DeserializeOwned>(
        &self,
        operation: &RemovalOtherOperation,
        kind: ItemKind,
    ) -> Result<Option<T>, BrowserError> {
        let name = item_name(&operation.claim.id, &operation.claim.attempt_id, kind);
        match self.vault.get(&name) {
            Ok(item) => {
                let bytes = Secret::new(item.bytes);
                Ok(serde_json::from_slice(bytes.expose()).ok())
            }
            Err(VaultError::Absent) => Ok(None),
            Err(_) => Err(BrowserError::Vault),
        }
    }

    pub(super) fn put_browser_item(
        &self,
        operation: &RemovalOtherOperation,
        kind: ItemKind,
        value: &impl Serialize,
        change: RemovalOtherChange,
    ) -> Result<bool, BrowserError> {
        let lock = self.item_lock(&operation.claim.id);
        let _held = lock.lock().unwrap_or_else(|p| p.into_inner());
        if !self.browser_current(operation)?
            || !self.browser_identity(operation)?
            || self.browser_expired(operation)
        {
            return Ok(false);
        }
        let name = item_name(&operation.claim.id, &operation.claim.attempt_id, kind);
        let bytes = Secret::new(serde_json::to_vec(value).map_err(|_| BrowserError::Vault)?);
        let version = self.put_identical_item(&name, bytes.expose())?;
        let result = self.browser_commit(operation, change, None);
        if matches!(result, Ok(None)) || (result.is_err() && kind == ItemKind::Code) {
            // The callback was not committed, or the operation stopped needing the proof.
            // A proof whose step couldn't be written is still needed for recovery.
            let _ = self.vault.delete(&name, version);
            self.sweep_wake.notify_one();
        }
        result.map(|operation| operation.is_some())
    }

    /// Read first because a failed write may have saved the same bytes already.
    pub(super) fn put_identical_item(&self, name: &str, bytes: &[u8]) -> Result<u64, BrowserError> {
        let current = match self.vault.get(name) {
            Ok(item) => Some((item.version, Secret::new(item.bytes))),
            Err(VaultError::Absent) => None,
            Err(_) => return Err(BrowserError::Vault),
        };
        match current {
            Some((version, current)) if current.expose() == bytes => Ok(version),
            current => self
                .vault
                .put(name, bytes, current.map(|(version, _)| version), false)
                .map_err(|_| {
                    self.sweep_wake.notify_one();
                    BrowserError::Vault
                }),
        }
    }

    pub(super) fn sweep_browser_vault(&self) -> Result<(), BrowserError> {
        let listed = self.vault.list().map_err(|_| BrowserError::Vault)?;
        let claims: HashSet<_> = self
            .live_claims()
            .map_err(|_| BrowserError::Registry)?
            .into_iter()
            .collect();
        let mut failed = false;
        for name in listed {
            let Some((id, attempt, kind)) = parse_item_name(&name) else {
                continue;
            };
            if claims.contains(&(id.to_owned(), attempt.to_owned())) {
                continue;
            }
            let lock = self.item_lock(id);
            let _held = lock.lock().unwrap_or_else(|p| p.into_inner());
            failed |= !self.erase_if_unneeded(&name, id, attempt, kind)?;
        }
        if failed {
            Err(BrowserError::Vault)
        } else {
            Ok(())
        }
    }

    fn erase_if_unneeded(
        &self,
        name: &str,
        id: &str,
        attempt: &str,
        kind: ItemKind,
    ) -> Result<bool, BrowserError> {
        // After a conflict, read both the operation and the item's version again.
        // A persistent conflict goes back to the sweep's retry schedule.
        for _ in 0..3 {
            let current = self
                .shared
                .store
                .removal_other_get(id)
                .map_err(|_| BrowserError::Store)?
                .filter(|op| op.claim.attempt_id == attempt);
            if let Some(op) = &current {
                if self.defer_sweep(op)? || (kind != ItemKind::Body && kept(&op.step, kind)) {
                    return Ok(true);
                }
            }
            let item = match self.vault.get(name) {
                Ok(item) => item,
                Err(VaultError::Absent) => return Ok(true),
                Err(_) => return Ok(false),
            };
            let bytes = Secret::new(item.bytes);
            if kind == ItemKind::Body
                && current.is_some_and(|op| body_belongs_to(&op.step, bytes.expose()))
            {
                return Ok(true);
            }
            match self.vault.delete(name, item.version) {
                Ok(()) | Err(VaultError::Absent) => return Ok(true),
                Err(VaultError::Conflict) => {}
                Err(_) => return Ok(false),
            }
        }
        Ok(false)
    }

    fn defer_sweep(&self, op: &RemovalOtherOperation) -> Result<bool, BrowserError> {
        // Startup recovery gets to inspect the material of an unfinished browser
        // operation before the sweep removes items from its namespace.
        if !self.enabled
            || !matches!(
                op.step,
                RemovalOtherStep::Browser { .. } | RemovalOtherStep::Review { .. }
            )
        {
            return Ok(false);
        }
        self.browser_recovered(op).map(|recovered| !recovered)
    }

    pub(super) fn project(
        &self,
        run: &Run,
        operation: &RemovalOtherOperation,
        service_now: u64,
    ) -> StateReply {
        let mut reply = StateReply::from_operation(operation, service_now);
        if let RemovalOtherStep::Browser {
            phase,
            expires_at_ms,
            ..
        } = &operation.step
        {
            let blocked = match phase {
                Phase::Waiting { .. } => false,
                Phase::CodeSaved => {
                    self.route_closed(RemovalRoute::CompletionChallenge)
                        || self.route_closed(RemovalRoute::Complete)
                }
                Phase::CompletionMayHaveBeenSent => self.route_closed(RemovalRoute::Complete),
                Phase::ProofSaved => self.route_closed(RemovalRoute::RemovalChallenge),
            };
            reply.update_required = blocked.then_some(true);
            if self.enabled
                && service_now < *expires_at_ms
                && matches!(phase, Phase::Waiting { .. })
                && run.accepted.get(&operation.claim.id).is_some_and(|slot| {
                    slot.attempt == operation.claim.attempt_id && slot.listener_bound
                })
            {
                reply.url_attempt = Some(operation.claim.attempt_id.clone());
            }
        } else if matches!(
            operation.step,
            RemovalOtherStep::Review { current: None, .. }
        ) && self.route_closed(RemovalRoute::RemovalChallenge)
            || matches!(operation.step, RemovalOtherStep::Confirming { .. })
                && self.route_closed(RemovalRoute::FinalPost)
        {
            reply.update_required = Some(true);
        }
        if let RemovalOtherStep::Removing { send, .. } = &operation.step {
            let time_check_blocked = self.route_closed(RemovalRoute::TimeCheck)
                && send.time.first_service_ms.is_some()
                && run.accepted.get(&operation.claim.id).is_some_and(|slot| {
                    slot.attempt == operation.claim.attempt_id
                        && slot.send_run.is_some_and(|clock| clock.needs_time_check())
                });
            reply.update_required =
                (self.route_closed(RemovalRoute::FinalPost) || time_check_blocked).then_some(true);
        }
        if matches!(reply.state, State::Retiring | State::Unconfirmed)
            && self
                .shared
                .removal_other_account_list(&operation.sign_in.account_id)
                .is_ok_and(|list| {
                    list.is_some_and(|(_, list)| {
                        !list.rows.iter().any(|row| {
                            row.x25519_pubkey_hex == operation.claim.target.keys.x25519_pubkey_hex
                        })
                    })
                })
        {
            reply.target_absent = Some(true);
        }
        reply
    }

    async fn url_candidate(self: &Arc<Self>, id: String, attempt: String) -> Option<ApprovalUrl> {
        if let Some(material) = self.cached_waiting(&id, &attempt) {
            return Some(ApprovalUrl(material.url.approval_url.clone()));
        }
        let this = Arc::clone(self);
        run_blocking("device removal browser URL", move || {
            let name = item_name(&id, &attempt, ItemKind::Url);
            let bytes = Secret::new(this.vault.get(&name).ok()?.bytes);
            let url: UrlItem = serde_json::from_slice(bytes.expose()).ok()?;
            this.client
                .valid_approval_url(&url.approval_url, &url.flow_id)
                .then_some(ApprovalUrl(url.approval_url))
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn with_state_url(
        self: &Arc<Self>,
        app: &str,
        id: &str,
        reply: StateReply,
    ) -> Result<StateReply, StateError> {
        let Some(attempt) = reply.url_attempt else {
            return Ok(reply);
        };
        let url = self.url_candidate(id.to_owned(), attempt.clone()).await;
        let (this, app, id) = (Arc::clone(self), app.to_owned(), id.to_owned());
        let mut fresh = run_blocking("device removal status after URL", move || {
            this.read_or_cancel_sync(&app, &id, false)
        })
        .await
        .map_err(|_| StateError::Unavailable)??;
        if fresh.url_attempt.as_ref() == Some(&attempt) {
            fresh.approval_url = url;
        }
        Ok(fresh)
    }

    pub(super) async fn with_start_url(
        self: &Arc<Self>,
        app: &str,
        input: StartInput,
        reply: StateReply,
    ) -> Result<StateReply, StartError> {
        let Some(attempt) = reply.url_attempt else {
            return Ok(reply);
        };
        let url = self.url_candidate(input.id.clone(), attempt.clone()).await;
        let (this, app) = (Arc::clone(self), app.to_owned());
        let mut fresh = run_blocking("device removal start after URL", move || {
            this.current_start(&app, &input)
        })
        .await
        .map_err(|_| StartReason::Unavailable)??;
        if fresh.url_attempt.as_ref() == Some(&attempt) {
            fresh.approval_url = url;
        }
        Ok(fresh)
    }
}

fn kept(step: &RemovalOtherStep, kind: ItemKind) -> bool {
    match step {
        RemovalOtherStep::Browser { phase, .. } => match phase {
            Phase::Waiting { .. } => matches!(kind, ItemKind::Hand | ItemKind::Url),
            Phase::CodeSaved => matches!(kind, ItemKind::Hand | ItemKind::Code),
            Phase::CompletionMayHaveBeenSent => {
                matches!(kind, ItemKind::Hand | ItemKind::Code | ItemKind::Proof)
            }
            Phase::ProofSaved => kind == ItemKind::Proof,
        },
        RemovalOtherStep::Review { .. } => kind == ItemKind::Proof,
        RemovalOtherStep::Confirming { .. } | RemovalOtherStep::Removing { .. } => {
            kind == ItemKind::Proof
        }
        RemovalOtherStep::Finished(_) => false,
    }
}

fn body_belongs_to(step: &RemovalOtherStep, bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Body {
        challenge_id: String,
    }
    let challenge = match step {
        RemovalOtherStep::Confirming { review, .. } | RemovalOtherStep::Removing { review, .. } => {
            &review.challenge.challenge_id
        }
        _ => return false,
    };
    serde_json::from_slice::<Body>(bytes).is_ok_and(|body| &body.challenge_id == challenge)
}
