use cortexkit_fed_client::approvals::removal_other::{validate_proof, Failure, ProofError, Reply};
use ed25519_dalek::{Signer, SigningKey};

use super::*;

impl RemovalOther {
    pub(super) async fn complete_browser(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<()> {
        if self.route_closed(RemovalRoute::CompletionChallenge)
            || self.route_closed(RemovalRoute::Complete)
        {
            self.browser_pause(op).await;
            return Ok(());
        }
        let (this, observed) = (Arc::clone(self), op.clone());
        let material = blocking("device removal completion material", move || {
            let lock = this.item_lock(&observed.claim.id);
            let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            let hand: Option<HandItem> = this.get_item(&observed, ItemKind::Hand)?;
            let code: Option<CodeItem> = this.get_item(&observed, ItemKind::Code)?;
            Ok(hand
                .zip(code)
                .filter(|(_, code)| loopback::valid_token(&code.code)))
        })
        .await;
        let (hand, code) = match material {
            Ok(Some(material)) => material,
            Ok(None) => {
                return self
                    .finish_browser(op.clone(), refuse(Refusal::RestartRequired))
                    .await
            }
            Err(BrowserError::Vault) => {
                self.browser_pause(op).await;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        self.note_browser_recovered(op);
        let Some(op) = self
            .schedule_request(op, Request::CompletionChallenge)
            .await?
        else {
            return Ok(());
        };
        if !self
            .browser_can_send(&op, RemovalRoute::CompletionChallenge)
            .await?
        {
            return Ok(());
        }
        let sent = self.clock.now();
        let reply = self
            .client
            .completion_challenge(&code.flow_id, &code.code)
            .await;
        let received = self.clock.now();
        self.note_browser_date(
            &op,
            RemovalRoute::CompletionChallenge,
            &reply,
            sent,
            received,
        );
        let wait = self.named_wait(&reply, &op, received);
        let key = SigningKey::from_bytes(&hand.ed25519_seed);
        let challenge = match reply.result {
            Ok(challenge) => match challenge.check(
                &op.sign_in.account_id,
                &code.flow_id,
                &key.verifying_key().to_bytes(),
                &code.code,
            ) {
                Ok(challenge) => challenge,
                Err(_) => {
                    return self
                        .finish_browser(op, refuse(Refusal::RestartRequired))
                        .await
                }
            },
            Err(Failure::Refused(error))
                if matches!(error.code, "completion_expired" | "attestation_expired") =>
            {
                return self.finish_browser(op, RemovalOtherChange::Expire).await;
            }
            Err(Failure::Refused(_)) if !matches!(reply.status, Some(429 | 500..=599)) => {
                return self
                    .finish_browser(op, refuse(Refusal::RestartRequired))
                    .await;
            }
            Err(_) => {
                self.persist_answer(op, Request::CompletionChallenge, wait)
                    .await?;
                return Ok(());
            }
        };
        let deadline = browser_deadline(&op)
            .unwrap_or(0)
            .min(challenge.expires_at_ms);
        let (this, observed) = (Arc::clone(self), op.clone());
        let Some(op) = retry_store("device removal shortened completion deadline", move || {
            this.browser_write(
                &observed,
                RemovalOtherChange::ShortenCompletion {
                    expires_at_ms: deadline,
                },
                None,
            )
        })
        .await
        else {
            return Ok(());
        };
        if !self.browser_can_send(&op, RemovalRoute::Complete).await? {
            return Ok(());
        }
        let sig_hex = hex::encode(key.sign(challenge.signing_bytes()).to_bytes());
        let (this, observed) = (Arc::clone(self), op.clone());
        let Some(marked) = blocking("device removal completion mark", move || {
            if this.route_closed(RemovalRoute::Complete) {
                return Ok(None);
            }
            this.browser_commit(&observed, RemovalOtherChange::MarkCompletion, None)
        })
        .await?
        else {
            return Ok(());
        };
        if !matches!(
            marked.step,
            RemovalOtherStep::Browser {
                phase: Phase::CompletionMayHaveBeenSent,
                ..
            }
        ) {
            return Ok(());
        }
        if !matches!(
            self.browser_can_send(&marked, RemovalRoute::Complete).await,
            Ok(true)
        ) {
            self.rollback_completion(marked).await;
            return Ok(());
        }
        let sent = self.clock.now();
        let reply = self
            .client
            .complete(&code.flow_id, &code.code, &challenge, &sig_hex)
            .await;
        let received = self.clock.now();
        self.note_browser_date(&marked, RemovalRoute::Complete, &reply, sent, received);
        match reply.result {
            Ok(proof) => {
                self.save_completion_proof(
                    marked,
                    ProofItem {
                        v: 1,
                        attestation: proof.attestation,
                    },
                )
                .await
            }
            Err(Failure::Refused(error))
                if matches!(error.code, "completion_expired" | "attestation_expired") =>
            {
                self.finish_browser(marked, RemovalOtherChange::Expire)
                    .await
            }
            Err(_) => {
                self.finish_browser(marked, refuse(Refusal::RestartRequired))
                    .await
            }
        }
    }

    async fn rollback_completion(self: &Arc<Self>, op: RemovalOtherOperation) {
        let this = Arc::clone(self);
        retry_store("device removal completion not sent", move || {
            this.browser_write(&op, RemovalOtherChange::CompletionNotSent, None)
        })
        .await;
    }

    pub(super) async fn recover_proof(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<()> {
        match self.read_proof(op).await {
            Ok(Some(proof)) => self.save_completion_proof(op.clone(), proof).await,
            Ok(None) => {
                self.finish_browser(op.clone(), refuse(Refusal::RestartRequired))
                    .await
            }
            Err(BrowserError::Vault) => {
                self.browser_pause(op).await;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn save_completion_proof(
        self: &Arc<Self>,
        mut op: RemovalOtherOperation,
        proof: ProofItem,
    ) -> BrowserResult<()> {
        // The reply cannot be obtained a second time. Retain the checked bytes
        // across both failed vault calls and failed commits of the proof step.
        let expires_at_ms = match self.proof_expiry(&op, &proof) {
            Ok(expires_at_ms) => expires_at_ms,
            Err(change) => return self.finish_browser(op, change).await,
        };
        let proof = Arc::new(proof);
        let mut delay = INITIAL_WAIT;
        loop {
            if self.browser_expired(&op) {
                return self.finish_browser(op, RemovalOtherChange::Expire).await;
            }
            let (this, observed, proof) = (Arc::clone(self), op.clone(), Arc::clone(&proof));
            match blocking("device removal proof storage", move || {
                this.put_browser_item(
                    &observed,
                    ItemKind::Proof,
                    proof.as_ref(),
                    RemovalOtherChange::SaveProof { expires_at_ms },
                )
            })
            .await
            {
                Ok(true) => {
                    self.note_browser_recovered(&op);
                    self.maintenance_wake.notify_one();
                    return Ok(());
                }
                Ok(false) => {
                    let (this, id) = (Arc::clone(self), op.claim.id.clone());
                    let Some(current) =
                        blocking("device removal proof owner", move || this.browser_read(&id))
                            .await?
                    else {
                        return Ok(());
                    };
                    if current.claim.attempt_id != op.claim.attempt_id
                        || !matches!(
                            current.step,
                            RemovalOtherStep::Browser {
                                phase: Phase::CompletionMayHaveBeenSent,
                                ..
                            }
                        )
                    {
                        return Ok(());
                    }
                    op = current;
                }
                Err(_) => {}
            }
            let remaining = browser_deadline(&op)
                .unwrap_or(0)
                .min(expires_at_ms)
                .saturating_sub(self.browser_time(&op).now(self.clock.now()));
            if remaining == 0 {
                return self.finish_browser(op, RemovalOtherChange::Expire).await;
            }
            sleep(delay.min(Duration::from_millis(remaining))).await;
            delay = delay.saturating_mul(2).min(MAX_WAIT);
        }
    }

    pub(super) async fn read_proof(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<ProofItem>> {
        let (this, observed) = (Arc::clone(self), op.clone());
        blocking("device removal proof read", move || {
            let lock = this.item_lock(&observed.claim.id);
            let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            this.get_item(&observed, ItemKind::Proof)
        })
        .await
    }

    pub(super) fn proof_expiry(
        &self,
        op: &RemovalOtherOperation,
        proof: &ProofItem,
    ) -> Result<u64, RemovalOtherChange> {
        validate_proof(
            &proof.attestation,
            &op.sign_in.account_id,
            &op.claim.target.keys.x25519_pubkey_hex,
            self.browser_time(op).now(self.clock.now()),
        )
        .map_err(|error| match error {
            ProofError::Expired => RemovalOtherChange::Expire,
            ProofError::Invalid => refuse(Refusal::RestartRequired),
        })
    }

    pub(super) async fn browser_can_send(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
        route: RemovalRoute,
    ) -> BrowserResult<bool> {
        let (this, observed) = (Arc::clone(self), op.clone());
        let current = blocking("device removal browser request fence", move || {
            Ok(this.browser_current(&observed)? && this.browser_identity(&observed)?)
        })
        .await?;
        Ok(current && !self.browser_expired(op) && !self.route_closed(route))
    }

    pub(super) async fn schedule_request(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
        request: Request,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let at = self.browser_time(op).now(self.clock.now());
        if !due(op, request, at) {
            self.browser_pause(op).await;
            return Ok(None);
        }
        let (this, observed, schedule) = (
            Arc::clone(self),
            op.clone(),
            next_schedule(op, request, at, None),
        );
        blocking("device removal request schedule", move || {
            this.browser_commit(
                &observed,
                RemovalOtherChange::Record,
                Some((request, schedule)),
            )
        })
        .await
    }

    pub(super) fn named_wait<T>(
        &self,
        reply: &Reply<T>,
        op: &RemovalOtherOperation,
        received: Duration,
    ) -> Option<u64> {
        let Err(Failure::Refused(error)) = &reply.result else {
            return None;
        };
        let base = self.browser_time(op).now(received);
        error
            .retry_after_s
            .map(|seconds| base.saturating_add(seconds.saturating_mul(1000)))
    }

    pub(super) async fn persist_answer(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
        request: Request,
        retry_at_ms: Option<u64>,
    ) -> BrowserResult<()> {
        let schedule = self
            .answer_schedule(&op, request, retry_at_ms)
            .map(|schedule| (request, schedule));
        let this = Arc::clone(self);
        retry_store("device removal request answer time", move || {
            this.browser_write(&op, RemovalOtherChange::Record, schedule)
        })
        .await;
        Ok(())
    }

    pub(super) fn answer_schedule(
        &self,
        op: &RemovalOtherOperation,
        request: Request,
        retry_at_ms: Option<u64>,
    ) -> Option<Schedule> {
        let mut schedule = *op.schedules.get(&request)?;
        let at = self.browser_time(op).now(self.clock.now());
        let after_answer = at.saturating_add(time::milliseconds(retry_delay(
            schedule.step.saturating_sub(1),
        )));
        schedule.next_at_ms = schedule
            .next_at_ms
            .max(after_answer)
            .max(retry_at_ms.unwrap_or(0));
        Some(schedule)
    }
}
