use cortexkit_claustrum_client::Secret;
use fed_core::{identity::CloudSigner, rdv::device_approval::Transcript};
use serde::{Deserialize, Serialize};

use super::*;
use crate::removal_other::items::{item_name, valid_hex};
use crate::{secret_source::vault::VaultError, store::removal_other::RemovalOtherReview};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationStop {
    /// The observed reservation no longer owns the body; read the actual row.
    Stale,
    /// Nothing was sent, so the reservation can end as expired.
    Expired,
    /// The store, credential or vault could not be read; wait without sending.
    Unavailable,
    /// The account or actor left before any send attempt was recorded as open.
    AccountChanged,
    /// The reservation cannot be used; refuse without signing again.
    RestartRequired,
}

enum Candidate {
    Reply(Box<StateReply>),
    Review(Box<RemovalOtherOperation>),
}

struct SigningOwner(Arc<RemovalOther>, String, String);

impl Drop for SigningOwner {
    fn drop(&mut self) {
        if let Ok(mut run) = self.0.run() {
            if let Some(slot) = run
                .accepted
                .get_mut(&self.1)
                .filter(|s| s.attempt == self.2)
            {
                slot.live_confirmation = false;
            }
        }
        self.0.maintenance_wake.notify_one();
        self.0.sweep_wake.notify_one();
    }
}

impl RemovalOther {
    pub async fn confirm(
        self: &Arc<Self>,
        app: &str,
        id: &str,
        review: &str,
    ) -> Result<StateReply, StateError> {
        self.require_reconciled_identity()?;
        let (this, owned_app, owned_id, review) = (
            Arc::clone(self),
            app.to_owned(),
            id.to_owned(),
            review.to_owned(),
        );
        let reply = run_blocking("device removal confirmation", move || {
            this.confirm_sync(&owned_app, &owned_id, &review)
        })
        .await
        .map_err(|_| StateError::Unavailable)??;
        self.with_state_url(app, id, reply).await
    }

    fn confirm_sync(
        self: &Arc<Self>,
        app: &str,
        id: &str,
        value: &str,
    ) -> Result<StateReply, StateError> {
        let first = match self.confirm_candidate(app, id, value)? {
            Candidate::Reply(reply) => return Ok(*reply),
            Candidate::Review(op) => op,
        };
        // A slow vault read must not hold up state, cancel, or another sign-in.
        let vault_ready = matches!(
            self.get_item::<ProofItem>(&first, ItemKind::Proof),
            Ok(Some(_))
        );
        for _ in 0..3 {
            let observed = match self.confirm_candidate(app, id, value)? {
                Candidate::Reply(reply) => return Ok(*reply),
                Candidate::Review(op) => op,
            };
            if !vault_ready || observed.claim.attempt_id != first.claim.attempt_id {
                return Err(StateError::Unavailable);
            }
            let time = self.browser_time(&observed);
            // Recovery cannot judge a missing body between the reservation and
            // publication of the sole live signing owner.
            let mut run = self.run()?;
            match self.reserve_review(&observed, time)? {
                RemovalOtherWriteResult::Applied(op) => {
                    let mut reply = StateReply::from_operation(&op, op.time.service_time_ms);
                    if matches!(op.step, RemovalOtherStep::Confirming { .. }) {
                        reply.update_required =
                            self.route_closed(RemovalRoute::FinalPost).then_some(true);
                        // Spawn inside the blocking job that committed the reservation;
                        // dropping the RPC future can't interrupt this handover.
                        let this = Arc::clone(self);
                        let slot = run.accepted.entry(op.claim.id.clone()).or_insert_with(|| {
                            Accepted::from_stored(&op, now_ms(), self.clock.now())
                        });
                        slot.live_confirmation = true;
                        let owner = SigningOwner(
                            this.clone(),
                            op.claim.id.clone(),
                            op.claim.attempt_id.clone(),
                        );
                        tokio::spawn(async move {
                            let _owner = owner;
                            this.drive_confirmation(*op).await;
                        });
                    } else {
                        self.sweep_wake.notify_one();
                    }
                    return Ok(reply);
                }
                RemovalOtherWriteResult::Stale | RemovalOtherWriteResult::InvalidTransition => {}
                RemovalOtherWriteResult::ReviewChanged => return Err(StateError::ReviewChanged),
                _ => return Err(StateError::Unavailable),
            }
        }
        Err(StateError::Unavailable)
    }

    fn confirm_candidate(&self, app: &str, id: &str, value: &str) -> Result<Candidate, StateError> {
        let run = self.run()?;
        self.secrets
            .with_removal_other_credential(|credential| {
                let account = &credential.sign_in().account_id;
                let op = if let Some(pending) = run.pending.get(id) {
                    let claim = pending
                        .claim
                        .as_ref()
                        .filter(|claim| {
                            claim.app == app
                                && pending.ticket.credential.sign_in().account_id == *account
                        })
                        .ok_or(StateError::NotFound)?;
                    if !self.enabled {
                        return Err(StateError::Unavailable);
                    }
                    return Ok(Candidate::Reply(Box::new(StateReply::starting(claim))));
                } else {
                    self.shared
                        .store
                        .removal_other_for_owner(id, account, app)
                        .map_err(|_| StateError::Unavailable)?
                        .ok_or(StateError::NotFound)?
                };
                if !self.enabled {
                    return Err(StateError::Unavailable);
                }
                match &op.step {
                    RemovalOtherStep::Review {
                        current: Some(review),
                        ..
                    } if review.value == value => Ok(Candidate::Review(Box::new(op))),
                    RemovalOtherStep::Review { .. } => Err(StateError::ReviewChanged),
                    _ => Ok(Candidate::Reply(Box::new(self.project(
                        &run,
                        &op,
                        self.service_now(&run, &op),
                    )))),
                }
            })
            .map_err(state_credential_error)?
    }

    fn reserve_review(
        &self,
        op: &RemovalOtherOperation,
        time: ServiceTime,
    ) -> Result<RemovalOtherWriteResult, StateError> {
        let RemovalOtherStep::Review {
            current: Some(review),
            ..
        } = &op.step
        else {
            return Ok(RemovalOtherWriteResult::Stale);
        };
        let roster = &self.shared.roster;
        for _ in 0..2 {
            let Some(snapshot) = roster.removal_other_snapshot() else {
                return Ok(RemovalOtherWriteResult::ListUnavailable);
            };
            let result = self.secrets.removal_other_write_with_snapshot(
                op,
                snapshot.binding(),
                now_ms(),
                || roster.lock_removal_other_snapshot(&snapshot),
                |current, list| {
                    let sampled = time.sample(now_ms(), self.clock.now());
                    let change = if sampled.service_time_ms >= review.expires_at_ms {
                        RemovalOtherChange::Expire
                    } else if list.is_some_and(|list| list.check(&current.claim.target).is_err()) {
                        refuse(Refusal::TargetChanged)
                    } else {
                        RemovalOtherChange::Reserve {
                            challenge_id: review.challenge.challenge_id.clone(),
                            review: review.value.clone(),
                        }
                    };
                    RemovalOtherWrite {
                        change,
                        time: Some(sampled),
                        schedule: None,
                    }
                },
            );
            match result {
                Ok(RemovalOtherWriteResult::ListUnavailable) => continue,
                Ok(result) => return Ok(result),
                Err(CredentialError::Changed | CredentialError::SignedOut) => {
                    // Sign-out and sign-in update the row under the credential lock.
                    return Ok(RemovalOtherWriteResult::Stale);
                }
                Err(_) => return Err(StateError::Unavailable),
            }
        }
        Ok(RemovalOtherWriteResult::ListUnavailable)
    }

    async fn drive_confirmation(self: Arc<Self>, mut op: RemovalOtherOperation) {
        enum Work {
            Sign,
            Save(Arc<Secret<Vec<u8>>>),
        }
        let mut work = Work::Sign;
        let mut failed_write = 0;
        let mut retry_at = Duration::ZERO;
        loop {
            let this = Arc::clone(&self);
            let observed = op.clone();
            let status = run_blocking("device removal reserved review", move || {
                this.check_confirmation(&observed)
            })
            .await
            .unwrap_or(Err(ConfirmationStop::Unavailable));
            let result = match (status, &work) {
                (Err(stop), _) => Err(stop),
                (Ok(current), Work::Sign) => {
                    op = current;
                    let (this, observed) = (Arc::clone(&self), op.clone());
                    // If the job itself fails, we can't know that it didn't sign.
                    match run_blocking("device removal signature", move || {
                        this.sign_review(&observed)
                    })
                    .await
                    .unwrap_or(Err(ConfirmationStop::RestartRequired))
                    {
                        Ok(body) => {
                            work = Work::Save(Arc::new(body));
                            continue;
                        }
                        Err(stop) => Err(stop),
                    }
                }
                (Ok(current), Work::Save(body)) if self.clock.now() >= retry_at => {
                    op = current;
                    let (this, observed, body) = (Arc::clone(&self), op.clone(), Arc::clone(body));
                    match run_blocking("device removal signed body", move || {
                        this.save_signed_body(&observed, body.expose())
                    })
                    .await
                    .unwrap_or(Err(ConfirmationStop::Unavailable))
                    {
                        Ok(_) => break,
                        Err(ConfirmationStop::Unavailable) => {
                            retry_at = self.clock.now().saturating_add(retry_delay(failed_write));
                            failed_write = failed_write.saturating_add(1);
                            Err(ConfirmationStop::Unavailable)
                        }
                        Err(stop) => Err(stop),
                    }
                }
                (Ok(current), _) => {
                    op = current;
                    Ok(())
                }
            };
            let finish = match result {
                Err(ConfirmationStop::Expired) => Some(None),
                Err(ConfirmationStop::RestartRequired) => Some(Some(Refusal::RestartRequired)),
                Err(ConfirmationStop::AccountChanged) => Some(Some(Refusal::AccountChanged)),
                Err(ConfirmationStop::Stale) => break,
                Ok(()) | Err(ConfirmationStop::Unavailable) => None,
            };
            if let Some(reason) = finish {
                let this = Arc::clone(&self);
                retry_store("device removal confirmation outcome", move || {
                    if let Some(current) = this.confirming_row(&op)? {
                        this.browser_write(
                            &current,
                            reason.map_or(RemovalOtherChange::Expire, refuse),
                            None,
                        )?;
                    }
                    Ok(())
                })
                .await;
                break;
            }
            let remaining = confirming_review(&op).map_or(Duration::ZERO, |review| {
                Duration::from_millis(
                    review
                        .expires_at_ms
                        .saturating_sub(self.browser_time(&op).now(self.clock.now())),
                )
            });
            sleep(if remaining.is_zero() {
                CHECK_INTERVAL
            } else {
                remaining.min(CHECK_INTERVAL)
            })
            .await;
        }
        self.maintenance_wake.notify_one();
        self.sweep_wake.notify_one();
    }

    fn confirming_row(
        &self,
        observed: &RemovalOtherOperation,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let Some(review) = confirming_review(observed) else {
            return Ok(None);
        };
        Ok(self.browser_read(&observed.claim.id)?.filter(|op| {
            op.claim.attempt_id == observed.claim.attempt_id
                && op.sign_in == observed.sign_in
                && confirming_review(op).is_some_and(|current| {
                    current.value == review.value
                        && current.challenge.challenge_id == review.challenge.challenge_id
                })
        }))
    }

    fn confirmation_row(
        &self,
        observed: &RemovalOtherOperation,
    ) -> Result<RemovalOtherOperation, ConfirmationStop> {
        let current = self
            .confirming_row(observed)
            .map_err(|_| ConfirmationStop::Unavailable)?
            .ok_or(ConfirmationStop::Stale)?;
        self.confirmation_deadline(&current)?;
        Ok(current)
    }

    fn confirmation_deadline(&self, op: &RemovalOtherOperation) -> Result<(), ConfirmationStop> {
        self.confirmation_deadline_at(op, self.browser_time(op))
    }

    fn confirmation_deadline_at(
        &self,
        op: &RemovalOtherOperation,
        time: ServiceTime,
    ) -> Result<(), ConfirmationStop> {
        let review = confirming_review(op).ok_or(ConfirmationStop::Stale)?;
        if time.now(self.clock.now()).max(op.time.service_time_ms) >= review.expires_at_ms {
            return Err(ConfirmationStop::Expired);
        }
        if !self.enabled {
            return Err(ConfirmationStop::RestartRequired);
        }
        Ok(())
    }

    fn confirmation_identity(&self, op: &RemovalOtherOperation) -> Result<(), ConfirmationStop> {
        let credential = self
            .secrets
            .removal_other_credential_snapshot()
            .map_err(confirmation_credential)?;
        let actor = self
            .secrets
            .removal_other_actor()
            .map_err(confirmation_credential)?;
        if credential.sign_in() != &op.sign_in || actor != op.claim.actor || op.account_left {
            return Err(ConfirmationStop::AccountChanged);
        }
        Ok(())
    }

    fn check_confirmation(
        &self,
        observed: &RemovalOtherOperation,
    ) -> Result<RemovalOtherOperation, ConfirmationStop> {
        let op = self.confirmation_row(observed)?;
        self.confirmation_identity(&op)?;
        // A proven change is refused in a transaction; an unusable list only waits.
        if !self
            .challenge_target(&op)
            .map_err(|_| ConfirmationStop::Unavailable)?
        {
            return Err(ConfirmationStop::Unavailable);
        }
        Ok(op)
    }

    fn sign_review(&self, op: &RemovalOtherOperation) -> Result<Secret<Vec<u8>>, ConfirmationStop> {
        let review = confirming_review(op).ok_or(ConfirmationStop::Stale)?;
        let line = review_transcript(op, review).ok_or(ConfirmationStop::RestartRequired)?;
        let signer: &dyn CloudSigner = self.secrets.as_ref();
        #[cfg(test)]
        let signer = self
            .confirm_signer
            .get()
            .map_or(signer, |signer| signer.as_ref());
        let key = signer
            .public_key()
            .map_err(|_| ConfirmationStop::RestartRequired)?;
        if hex::encode(key) != op.claim.actor.ed25519_pubkey_hex {
            return Err(ConfirmationStop::AccountChanged);
        }
        let current = self.check_confirmation(op)?;
        self.confirmation_identity(&current)?;
        self.confirmation_deadline(&current)?;
        let signature = signer
            .sign(line.as_bytes())
            .map_err(|_| ConfirmationStop::RestartRequired)?;
        Ok(Secret::new(
            SignedBody {
                challenge_id: &review.challenge.challenge_id,
                signature: &hex::encode(signature),
            }
            .bytes(),
        ))
    }

    fn save_signed_body(
        &self,
        observed: &RemovalOtherOperation,
        body: &[u8],
    ) -> Result<RemovalOtherOperation, ConfirmationStop> {
        let lock = self.item_lock(&observed.claim.id);
        let _held = lock.lock().unwrap_or_else(|p| p.into_inner());
        let op = self.confirmation_row(observed)?;
        self.confirmation_identity(&op)?;
        let name = item_name(&op.claim.id, &op.claim.attempt_id, ItemKind::Body);
        let version = self
            .put_identical_item(&name, body)
            .map_err(|_| ConfirmationStop::Unavailable)?;
        let result = self.record_signed_body(&op);
        if result
            .as_ref()
            .is_err_and(|stop| *stop != ConfirmationStop::Unavailable)
        {
            // A late write belongs to the old reservation. Never delete a replacement version.
            let _ = self.vault.delete(&name, version);
            self.sweep_wake.notify_one();
        }
        result
    }

    fn record_signed_body(
        &self,
        op: &RemovalOtherOperation,
    ) -> Result<RemovalOtherOperation, ConfirmationStop> {
        let review = confirming_review(op).ok_or(ConfirmationStop::Stale)?;
        let time = self.browser_time(op);
        self.secrets
            .with_removal_other_credential(|credential| {
                if credential.sign_in() != &op.sign_in
                    || self
                        .secrets
                        .removal_other_actor()
                        .map_err(confirmation_credential)?
                        != op.claim.actor
                {
                    return Err(ConfirmationStop::AccountChanged);
                }
                let result = self
                    .shared
                    .store
                    .removal_other_write(op, now_ms(), |_| {
                        let sampled = time.sample(now_ms(), self.clock.now());
                        let change = if sampled.service_time_ms.max(op.time.service_time_ms)
                            >= review.expires_at_ms
                        {
                            RemovalOtherChange::Expire
                        } else {
                            RemovalOtherChange::Record
                        };
                        RemovalOtherWrite {
                            change,
                            time: Some(sampled),
                            schedule: None,
                        }
                    })
                    .map_err(|_| ConfirmationStop::Unavailable)?;
                match result {
                    RemovalOtherWriteResult::Applied(op) if confirming_review(&op).is_some() => {
                        Ok(*op)
                    }
                    RemovalOtherWriteResult::Applied(_) | RemovalOtherWriteResult::Stale => {
                        Err(ConfirmationStop::Stale)
                    }
                    _ => Err(ConfirmationStop::Unavailable),
                }
            })
            .map_err(confirmation_credential)?
    }

    /// Read a live worker's saved body, or recover the body of an unsent
    /// reservation after an interruption. Recheck the observed revision and
    /// target in the transaction opening the first attempt.
    pub fn read_confirmation_body(
        &self,
        observed: &RemovalOtherOperation,
    ) -> Result<Secret<Vec<u8>>, ConfirmationStop> {
        let lock = self.item_lock(&observed.claim.id);
        let _held = lock.lock().unwrap_or_else(|p| p.into_inner());
        let time = self.browser_time(observed);
        let current = self.check_body_context(observed, time)?;
        let name = item_name(
            &observed.claim.id,
            &observed.claim.attempt_id,
            ItemKind::Body,
        );
        let body = match self.vault.get(&name) {
            Ok(item) => {
                let bytes = Secret::new(item.bytes);
                if valid_body(&current, bytes.expose()) {
                    Ok(bytes)
                } else {
                    Err(ConfirmationStop::RestartRequired)
                }
            }
            Err(VaultError::Absent) => Err(ConfirmationStop::RestartRequired),
            Err(_) => Err(ConfirmationStop::Unavailable),
        };
        self.check_body_context(observed, time)?;
        body
    }

    fn check_body_context(
        &self,
        observed: &RemovalOtherOperation,
        time: ServiceTime,
    ) -> Result<RemovalOtherOperation, ConfirmationStop> {
        self.secrets
            .with_removal_other_credential(|credential| {
                let current = self
                    .confirming_row(observed)
                    .map_err(|_| ConfirmationStop::Unavailable)?
                    .filter(|op| op.revision == observed.revision)
                    .ok_or(ConfirmationStop::Stale)?;
                self.confirmation_deadline_at(&current, time)?;
                if credential.sign_in() != &current.sign_in
                    || self
                        .secrets
                        .removal_other_actor()
                        .map_err(confirmation_credential)?
                        != current.claim.actor
                    || current.account_left
                {
                    return Err(ConfirmationStop::AccountChanged);
                }
                Ok(current)
            })
            .map_err(confirmation_credential)?
    }
}

#[derive(Serialize, Deserialize)]
struct SignedBody<'a> {
    challenge_id: &'a str,
    signature: &'a str,
}

impl SignedBody<'_> {
    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("body contains only strings")
    }
}

fn confirming_review(op: &RemovalOtherOperation) -> Option<&RemovalOtherReview> {
    match &op.step {
        RemovalOtherStep::Confirming { review, .. } => Some(review),
        _ => None,
    }
}

fn confirmation_credential(error: CredentialError) -> ConfirmationStop {
    match error {
        CredentialError::ActorUnavailable => ConfirmationStop::RestartRequired,
        CredentialError::SignedOut | CredentialError::Changed => ConfirmationStop::AccountChanged,
        _ => ConfirmationStop::Unavailable,
    }
}

fn review_transcript(
    op: &RemovalOtherOperation,
    review: &RemovalOtherReview,
) -> Option<Transcript> {
    review
        .challenge
        .build_other(
            &op.sign_in.account_id,
            &op.claim.target.keys.x25519_pubkey_hex,
            &op.claim.target.keys.ed25519_pubkey_hex,
            &op.claim.actor.x25519_pubkey_hex,
            "-",
        )
        .ok()
}

fn valid_body(op: &RemovalOtherOperation, bytes: &[u8]) -> bool {
    let Some(review) = confirming_review(op) else {
        return false;
    };
    let Ok(body) = serde_json::from_slice::<SignedBody>(bytes) else {
        return false;
    };
    if body.challenge_id != review.challenge.challenge_id
        || body.bytes() != bytes
        || !valid_hex(body.signature, 128)
    {
        return false;
    }
    let (mut signature, mut key) = ([0; 64], [0; 32]);
    hex::decode_to_slice(body.signature, &mut signature).is_ok()
        && hex::decode_to_slice(&op.claim.actor.ed25519_pubkey_hex, &mut key).is_ok()
        && review_transcript(op, review)
            .is_some_and(|line| line.verify_ed25519(&key, &signature).is_ok())
}
