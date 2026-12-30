use cortexkit_claustrum_client::Secret;
use cortexkit_fed_client::approvals::{
    removal_other::{CheckedChallenge, Failure, Target, TargetKind},
    LastApproverWarning,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::store::removal_other::RemovalOtherReview;

#[cfg(test)]
#[path = "review_tests.rs"]
mod tests;

impl RemovalOther {
    pub(super) async fn request_review(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<()> {
        if self.route_closed(RemovalRoute::RemovalChallenge) {
            self.browser_pause(op).await;
            return Ok(());
        }
        let Some(proof) = self.usable_proof(op).await? else {
            return Ok(());
        };
        let (this, observed) = (Arc::clone(self), op.clone());
        if !blocking("device removal challenge target", move || {
            this.challenge_target(&observed)
        })
        .await?
        {
            self.browser_pause(op).await;
            return Ok(());
        }
        let Some(op) = self.schedule_request(op, Request::RemovalChallenge).await? else {
            return Ok(());
        };
        let (this, observed) = (Arc::clone(self), op.clone());
        let Some((credential, bearer)) =
            blocking("device removal challenge credential", move || {
                if !this.browser_current(&observed)? || !this.challenge_target(&observed)? {
                    return Ok(None);
                }
                let credential = this
                    .secrets
                    .removal_other_credential_snapshot()
                    .map_err(|_| BrowserError::Credential)?;
                if credential.sign_in() != &observed.sign_in
                    || this
                        .secrets
                        .removal_other_actor()
                        .map_err(|_| BrowserError::Credential)?
                        != observed.claim.actor
                {
                    return Ok(None);
                }
                let bearer = this
                    .secrets
                    .removal_other_request_bearer(&credential)
                    .map_err(|_| BrowserError::Credential)?;
                Ok(Some((credential, Secret::new(bearer))))
            })
            .await?
        else {
            return Ok(());
        };
        if self.browser_expired(&op) || self.route_closed(RemovalRoute::RemovalChallenge) {
            return Ok(());
        }
        let target = &op.claim.target;
        let sent = self.clock.now();
        let reply = self
            .client
            .removal_challenge(
                bearer.expose(),
                &proof.attestation,
                &Target {
                    account: &op.sign_in.account_id,
                    x25519_pubkey_hex: &target.keys.x25519_pubkey_hex,
                    ed25519_pubkey_hex: &target.keys.ed25519_pubkey_hex,
                    kind: match target.kind {
                        RemovalOtherKind::Computer => TargetKind::Computer,
                        RemovalOtherKind::Phone => TargetKind::Phone,
                    },
                },
                &op.claim.actor.x25519_pubkey_hex,
            )
            .await;
        let received = self.clock.now();
        self.note_browser_date(&op, RemovalRoute::RemovalChallenge, &reply, sent, received);
        let wait = self.named_wait(&reply, &op, received);
        match reply.result {
            Ok(challenge) => self.store_review(op, challenge).await,
            Err(Failure::AccountDeleted) => {
                self.persist_answer(op, Request::RemovalChallenge, None)
                    .await?;
                let this = Arc::clone(self);
                blocking("device removal challenge account deleted", move || {
                    if this
                        .secrets
                        .removal_other_sign_out_deleted(&credential)
                        .map_err(|_| BrowserError::Credential)?
                    {
                        this.renewal.host_signed_out();
                    }
                    Ok(())
                })
                .await
            }
            Err(Failure::RefusedToken(_)) => {
                self.persist_answer(op.clone(), Request::RemovalChallenge, None)
                    .await?;
                let (this, id) = (Arc::clone(self), op.claim.id.clone());
                let Some(current) = blocking("device removal challenge renewal state", move || {
                    this.browser_read(&id)
                })
                .await?
                else {
                    return Ok(());
                };
                if current.claim.attempt_id == op.claim.attempt_id
                    && browser_deadline(&current).is_some()
                    && self
                        .browser_can_send(&current, RemovalRoute::RemovalChallenge)
                        .await?
                {
                    let _ = self
                        .renewal
                        .check_for_approval_after_rejection(bearer.expose())
                        .await;
                }
                Ok(())
            }
            Err(Failure::Refused(_)) if reply.status == Some(429) => {
                let at = self
                    .answer_schedule(&op, Request::RemovalChallenge, wait)
                    .map_or(0, |schedule| schedule.next_at_ms);
                if at >= browser_deadline(&op).unwrap_or(0) {
                    self.finish_browser(
                        op,
                        RemovalOtherChange::Refuse {
                            reason: Refusal::RateLimited,
                            retry_at_ms: wait,
                        },
                    )
                    .await
                } else {
                    self.persist_answer(op, Request::RemovalChallenge, wait)
                        .await
                }
            }
            Err(Failure::Refused(error)) if !matches!(reply.status, Some(500..=599)) => {
                let change = match error.code {
                    "attestation_expired" => RemovalOtherChange::Expire,
                    "attestation_spent" | "step_up_required" => refuse(Refusal::RestartRequired),
                    "target_not_found" | "removal_self" => refuse(Refusal::TargetChanged),
                    _ => refuse(Refusal::ServiceRefused),
                };
                self.finish_browser(op, change).await
            }
            Err(Failure::InvalidReply) if reply.status == Some(200) => {
                self.finish_browser(op, refuse(Refusal::ServiceRefused))
                    .await
            }
            Err(_) => {
                self.persist_answer(op, Request::RemovalChallenge, wait)
                    .await
            }
        }
    }

    pub(super) async fn check_review_proof(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<()> {
        if !self.browser_recovered(op)? {
            let _ = self.usable_proof(op).await?;
        }
        let (this, observed) = (Arc::clone(self), op.clone());
        blocking("device removal reviewed target", move || {
            this.challenge_target(&observed)
        })
        .await?;
        self.browser_pause(op).await;
        Ok(())
    }

    async fn usable_proof(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<ProofItem>> {
        let change = match self.read_proof(op).await {
            Ok(Some(proof)) => match self.proof_expiry(op, &proof) {
                Ok(_) => {
                    self.note_browser_recovered(op);
                    return Ok(Some(proof));
                }
                Err(change) => change,
            },
            Ok(None) => refuse(Refusal::RestartRequired),
            Err(BrowserError::Vault) => {
                self.browser_pause(op).await;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        self.finish_browser(op.clone(), change).await?;
        Ok(None)
    }

    pub(super) fn challenge_target(&self, op: &RemovalOtherOperation) -> BrowserResult<bool> {
        let roster = &self.shared.roster;
        let Ok(Some((snapshot, list))) = self
            .shared
            .removal_other_account_list(&op.sign_in.account_id)
        else {
            return Ok(false);
        };
        if list.check(&op.claim.target).is_ok() {
            return Ok(true);
        }
        let time = self.browser_time(op);
        self.secrets
            .removal_other_write_with_snapshot(
                op,
                snapshot.binding(),
                now_ms(),
                || roster.lock_removal_other_snapshot(&snapshot),
                |current, list| RemovalOtherWrite {
                    change: if list.is_some_and(|list| list.check(&current.claim.target).is_err()) {
                        refuse(Refusal::TargetChanged)
                    } else {
                        RemovalOtherChange::Record
                    },
                    time: Some(time.sample(now_ms(), self.clock.now())),
                    schedule: None,
                },
            )
            .map_err(|_| BrowserError::Store)?;
        Ok(false)
    }

    async fn store_review(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
        checked: CheckedChallenge,
    ) -> BrowserResult<()> {
        let this = Arc::clone(self);
        blocking("device removal challenge review", move || {
            this.install_review(&op, checked)
        })
        .await
    }

    fn install_review(
        &self,
        op: &RemovalOtherOperation,
        checked: CheckedChallenge,
    ) -> BrowserResult<()> {
        let expires_at_ms = browser_deadline(op).unwrap_or(0).min(checked.expires_at_ms);
        let generation = checked.challenge.target_approval_generation.clone();
        let warning = checked.set.warning == LastApproverWarning::Warned;
        if op
            .approval_generation
            .as_ref()
            .is_some_and(|prior| prior != &generation)
        {
            self.browser_commit(op, refuse(Refusal::TargetChanged), None)?;
            return Ok(());
        }
        let remember = || RemovalOtherChange::RememberChallenge {
            approval_generation: generation.clone(),
            last_approver_warning: warning,
        };
        let time = self.browser_time(op);
        let roster = &self.shared.roster;
        let Some(snapshot) = roster.removal_other_snapshot() else {
            let change = if self.browser_expired(op) {
                RemovalOtherChange::Expire
            } else {
                remember()
            };
            self.browser_commit(op, change, None)?;
            return Ok(());
        };
        let result = self
            .secrets
            .removal_other_write_with_snapshot(
                op,
                snapshot.binding(),
                now_ms(),
                || roster.lock_removal_other_snapshot(&snapshot),
                |current, list| {
                    let sampled = time.sample(now_ms(), self.clock.now());
                    let change =
                        if sampled.service_time_ms >= browser_deadline(current).unwrap_or(0) {
                            RemovalOtherChange::Expire
                        } else if let Some(list) = list {
                            if list.check(&current.claim.target).is_err() {
                                refuse(Refusal::TargetChanged)
                            } else if sampled.service_time_ms >= expires_at_ms {
                                RemovalOtherChange::Expire
                            } else {
                                let target = &current.claim.target;
                                let set = super::super::start::display_set(
                                    checked.set,
                                    &target.keys,
                                    target.kind,
                                    list,
                                );
                                let value = review_value(
                                    current,
                                    &checked.challenge.challenge_id,
                                    expires_at_ms,
                                    &set,
                                    warning || current.last_approver_warning,
                                );
                                RemovalOtherChange::InstallChallenge {
                                    review: Box::new(RemovalOtherReview {
                                        challenge: checked.challenge,
                                        value,
                                        expires_at_ms,
                                        set,
                                    }),
                                    last_approver_warning: warning,
                                }
                            }
                        } else {
                            remember()
                        };
                    RemovalOtherWrite {
                        change,
                        time: Some(sampled),
                        schedule: None,
                    }
                },
            )
            .map_err(|_| BrowserError::Store)?;
        match result {
            RemovalOtherWriteResult::Applied(_) | RemovalOtherWriteResult::Stale => Ok(()),
            _ => Err(BrowserError::Store),
        }
    }
}

fn review_value(
    op: &RemovalOtherOperation,
    challenge_id: &str,
    expires_at_ms: u64,
    set: &crate::store::removal_other::RemovalOtherSet,
    warning: bool,
) -> String {
    hex::encode(Sha256::digest(review_bytes(
        op,
        challenge_id,
        expires_at_ms,
        set,
        warning,
    )))
}

fn review_bytes(
    op: &RemovalOtherOperation,
    challenge_id: &str,
    expires_at_ms: u64,
    set: &crate::store::removal_other::RemovalOtherSet,
    warning: bool,
) -> Vec<u8> {
    let target = &op.claim.target;
    let mut value = json!({
        "operation_id": op.claim.id, "account": op.sign_in.account_id, "challenge_id": challenge_id,
        "actor": op.claim.actor,
        "target": {"x25519_pubkey_hex": target.keys.x25519_pubkey_hex, "ed25519_pubkey_hex": target.keys.ed25519_pubkey_hex, "enrollment_id": target.enrollment_id, "kind": target.kind},
        "expires_at_ms": expires_at_ms, "scope": set.scope, "entries": set.entries,
    });
    if warning {
        value["last_approver_warning"] = json!(true);
    }
    serde_jcs::to_vec(&value).expect("review contains only JSON values")
}
