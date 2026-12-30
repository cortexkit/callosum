use cortexkit_claustrum_client::Secret;
use cortexkit_fed_client::approvals::{
    removal_other::Failure, OtherRemovalResult, RemovalRoster, RemovalScope,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::store::removal_other::{
    RemovalOtherDecision as Decision, RemovalOtherOutcome as Outcome, RemovalOtherReview,
    RemovalOtherRoster, RemovalOtherScope, RemovalOtherSend, RemovalOtherSendTime as SendTime,
};

const CUTOFF_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Copy)]
pub(in crate::removal_other) struct SendRun {
    first_tick: Option<Duration>,
    loaded_at: Duration,
    elapsed_at_load: u64,
    time_checked: bool,
    time_check_stopped: bool,
}

impl SendRun {
    pub(in crate::removal_other) fn from_stored(
        op: &RemovalOtherOperation,
        local: u64,
        tick: Duration,
    ) -> Option<Self> {
        let (_, send) = marked(op)?;
        Some(Self {
            first_tick: None,
            loaded_at: tick,
            elapsed_at_load: if local < send.time.last_local_ms {
                CUTOFF_MS
            } else {
                send.time.elapsed_ms
            },
            time_checked: false,
            time_check_stopped: false,
        })
    }

    fn at_mark(tick: Duration) -> Self {
        Self {
            first_tick: Some(tick),
            loaded_at: tick,
            elapsed_at_load: 0,
            time_checked: false,
            time_check_stopped: false,
        }
    }

    fn sample(self, stored: SendTime, time: ServiceTime, local: u64, tick: Duration) -> SendTime {
        let first_service_ms = stored
            .first_service_ms
            .or_else(|| self.first_tick.and_then(|first| time.mark_at(first)));
        let service_elapsed = first_service_ms
            .zip(time.dated_now(tick))
            .map_or(0, |(first, now)| now.saturating_sub(first));
        SendTime {
            first_service_ms,
            last_local_ms: local,
            elapsed_ms: stored
                .elapsed_ms
                .max(
                    self.elapsed_at_load
                        .saturating_add(time::milliseconds(tick.saturating_sub(self.loaded_at))),
                )
                .max(local.saturating_sub(stored.first_local_ms))
                .max(service_elapsed),
            ..stored
        }
    }

    fn can_send(self) -> bool {
        self.first_tick.is_some() || self.time_checked
    }

    pub(in crate::removal_other) fn needs_time_check(self) -> bool {
        !self.can_send() && !self.time_check_stopped
    }
}

impl RemovalOther {
    pub(super) async fn recover_confirmation(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
    ) -> BrowserResult<()> {
        let phase = self
            .run()
            .map_err(|_| BrowserError::Registry)?
            .accepted
            .get(&op.claim.id)
            .filter(|slot| slot.attempt == op.claim.attempt_id)
            .map(|slot| (slot.live_confirmation, slot.time));
        let Some((live, time)) = phase else {
            return Err(BrowserError::Registry);
        };
        if live {
            sleep(CHECK_INTERVAL).await;
            return Ok(());
        }
        let RemovalOtherStep::Confirming { review, .. } = &op.step else {
            return Ok(());
        };
        if !self.enabled {
            return self
                .finish_browser(op, refuse(Refusal::RestartRequired))
                .await;
        }
        if time.now(self.clock.now()).max(op.time.service_time_ms) >= review.expires_at_ms {
            return self.finish_browser(op, RemovalOtherChange::Expire).await;
        }
        let (this, observed) = (self.clone(), op.clone());
        let body = run_blocking("device removal recover signature", move || {
            this.read_confirmation_body(&observed)
        })
        .await
        .map_err(|_| BrowserError::Worker)?;
        match body {
            Ok(body) => {
                let (this, observed) = (self.clone(), op.clone());
                let hash = body_hash(body.expose());
                if let Some(open) = blocking("device removal first send mark", move || {
                    this.open_first_attempt(&observed, hash)
                })
                .await?
                {
                    return self.send_open(open, body).await;
                }
            }
            Err(ConfirmationStop::RestartRequired) => {
                return self
                    .finish_browser(op, refuse(Refusal::RestartRequired))
                    .await;
            }
            Err(ConfirmationStop::Expired) => {
                return self.finish_browser(op, RemovalOtherChange::Expire).await;
            }
            Err(ConfirmationStop::AccountChanged) => {
                return self
                    .finish_browser(op, refuse(Refusal::AccountChanged))
                    .await;
            }
            Err(ConfirmationStop::Stale) => return Ok(()),
            Err(ConfirmationStop::Unavailable) => {}
        }
        sleep(CHECK_INTERVAL).await;
        Ok(())
    }

    fn open_first_attempt(
        &self,
        op: &RemovalOtherOperation,
        body_sha256: [u8; 32],
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let RemovalOtherStep::Confirming { review, .. } = &op.step else {
            return Ok(None);
        };
        let time = self.browser_time(op);
        let roster = &self.shared.roster;
        for _ in 0..2 {
            if self.route_closed(RemovalRoute::FinalPost) {
                return Ok(None);
            }
            let Some(snapshot) = roster.removal_other_snapshot() else {
                return Ok(None);
            };
            let mut first_tick = None;
            let result = self.secrets.removal_other_write_with_snapshot(
                op,
                snapshot.binding(),
                now_ms(),
                || roster.lock_removal_other_snapshot(&snapshot),
                |current, list| {
                    let (local, tick) = (now_ms(), self.clock.now());
                    let sampled = time.sample(local, tick);
                    let service_now = sampled.service_time_ms.max(current.time.service_time_ms);
                    if service_now >= review.expires_at_ms {
                        return send_write(RemovalOtherChange::Expire, sampled, None);
                    }
                    if list.is_some_and(|list| list.check(&current.claim.target).is_err()) {
                        return send_write(refuse(Refusal::TargetChanged), sampled, None);
                    }
                    if self.route_closed(RemovalRoute::FinalPost) {
                        return send_write(RemovalOtherChange::Record, sampled, None);
                    }
                    first_tick = Some(tick);
                    send_write(
                        RemovalOtherChange::OpenFirstAttempt {
                            body_sha256,
                            time: SendTime {
                                first_local_ms: local,
                                last_local_ms: local,
                                first_service_ms: time.mark_at(tick),
                                elapsed_ms: 0,
                            },
                        },
                        sampled,
                        Some((
                            Request::FinalPost,
                            next_schedule(current, Request::FinalPost, service_now, None),
                        )),
                    )
                },
            );
            match result {
                Ok(RemovalOtherWriteResult::Applied(updated)) if marked(&updated).is_some() => {
                    let tick = first_tick.ok_or(BrowserError::Store)?;
                    self.update_send_run(op, |slot| *slot = Some(SendRun::at_mark(tick)))?;
                    return Ok(Some(*updated));
                }
                Ok(RemovalOtherWriteResult::Applied(_)) => {
                    self.sweep_wake.notify_one();
                    return Ok(None);
                }
                Ok(RemovalOtherWriteResult::ListUnavailable) => continue,
                Ok(RemovalOtherWriteResult::Stale)
                | Err(
                    CredentialError::Changed
                    | CredentialError::SignedOut
                    | CredentialError::Unavailable,
                ) => return Ok(None),
                _ => return Err(BrowserError::Store),
            }
        }
        Ok(None)
    }

    fn update_send_run(
        &self,
        op: &RemovalOtherOperation,
        update: impl FnOnce(&mut Option<SendRun>),
    ) -> BrowserResult<()> {
        let mut run = self.run().map_err(|_| BrowserError::Registry)?;
        let slot = run
            .accepted
            .get_mut(&op.claim.id)
            .filter(|slot| slot.attempt == op.claim.attempt_id)
            .ok_or(BrowserError::Registry)?;
        update(&mut slot.send_run);
        Ok(())
    }

    fn send_time(
        &self,
        op: &RemovalOtherOperation,
        send: &RemovalOtherSend,
    ) -> BrowserResult<SendSample> {
        let (local, tick) = (now_ms(), self.clock.now());
        let run = self.run().map_err(|_| BrowserError::Registry)?;
        let slot = run
            .accepted
            .get(&op.claim.id)
            .filter(|slot| slot.attempt == op.claim.attempt_id)
            .ok_or(BrowserError::Registry)?;
        let clock = slot.send_run.ok_or(BrowserError::Registry)?;
        let mut service = slot.time.sample(local, tick);
        service.service_time_ms = service.service_time_ms.max(op.time.service_time_ms);
        Ok(SendSample {
            clock,
            service,
            time: clock.sample(send.time, slot.time, local, tick),
        })
    }

    pub(super) async fn drive_send(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
    ) -> BrowserResult<()> {
        let Some((review, send)) = marked(&op) else {
            return Ok(());
        };
        let sampled = self.send_time(&op, send)?;
        if send.open {
            // Only a worker handling this request has its reply. A worker that
            // finds an open attempt during recovery must assume it was sent.
            return self
                .store_send_result(op, SendResult::Interrupted, None)
                .await;
        }
        if send.outcome == Outcome::NotDecided
            && sampled.service.service_time_ms >= review.expires_at_ms
        {
            return self.finish_browser(op, RemovalOtherChange::Expire).await;
        }
        let restarted_undated =
            sampled.clock.first_tick.is_none() && send.time.first_service_ms.is_none();
        if send.outcome == Outcome::Unknown
            && (sampled.time.elapsed_ms >= CUTOFF_MS || restarted_undated)
        {
            return self.finish_unknown(op).await;
        }
        if sampled.time.elapsed_ms >= CUTOFF_MS && send.time.elapsed_ms < CUTOFF_MS {
            let this = self.clone();
            return blocking("device removal send cutoff", move || {
                this.write_send(
                    &op,
                    send_write(
                        RemovalOtherChange::RecordSendTime(sampled.time),
                        sampled.service,
                        None,
                    ),
                )?;
                Ok(())
            })
            .await;
        }
        if restarted_undated
            || sampled.time.elapsed_ms >= CUTOFF_MS
            || (!self.enabled && send.outcome == Outcome::NotDecided)
            || self.route_closed(RemovalRoute::FinalPost)
        {
            sleep(CHECK_INTERVAL).await;
            return Ok(());
        }
        let (this, observed) = (self.clone(), op.clone());
        let material = blocking("device removal resend material", move || {
            this.resend_material(&observed)
        })
        .await?;
        let body = match material {
            Material::Body(body) => body,
            Material::Missing if send.outcome == Outcome::Unknown => {
                return self.finish_unknown(op).await
            }
            Material::Missing => {
                return self
                    .finish_browser(op, refuse(Refusal::RestartRequired))
                    .await
            }
            Material::Wait => {
                sleep(CHECK_INTERVAL).await;
                return Ok(());
            }
        };
        if !sampled.clock.can_send() {
            return self.check_resend_time(op).await;
        }
        if !due(&op, Request::FinalPost, sampled.service.service_time_ms) {
            sleep(CHECK_INTERVAL).await;
            return Ok(());
        }
        let (this, observed) = (self.clone(), op.clone());
        if let Some(opened) = blocking("device removal open resend", move || {
            this.open_resend(&observed)
        })
        .await?
        {
            self.send_open(opened, body).await?;
        }
        Ok(())
    }

    fn resend_material(&self, op: &RemovalOtherOperation) -> BrowserResult<Material> {
        let lock = self.item_lock(&op.claim.id);
        let _held = lock.lock().unwrap_or_else(|p| p.into_inner());
        let Some((_, send)) = marked(op) else {
            return Ok(Material::Wait);
        };
        if !self.browser_current(op)? || self.send_identity(op).is_none() {
            return Ok(Material::Wait);
        }
        let name =
            super::super::items::item_name(&op.claim.id, &op.claim.attempt_id, ItemKind::Body);
        match self.vault.get(&name) {
            Ok(item) => {
                let body = Secret::new(item.bytes);
                if body_hash(body.expose()) == send.body_sha256 {
                    Ok(Material::Body(body))
                } else {
                    Ok(Material::Missing)
                }
            }
            Err(crate::secret_source::vault::VaultError::Absent) => Ok(Material::Missing),
            Err(_) => Ok(Material::Wait),
        }
    }

    fn send_identity(&self, op: &RemovalOtherOperation) -> Option<RemovalOtherCredentialSnapshot> {
        let credential = self.secrets.removal_other_credential_snapshot().ok()?;
        (self.matches_send_identity(op, &credential)).then_some(credential)
    }

    fn matches_send_identity(
        &self,
        op: &RemovalOtherOperation,
        credential: &RemovalOtherCredentialSnapshot,
    ) -> bool {
        credential.sign_in().account_id == op.sign_in.account_id
            && (op.account_left || credential.sign_in() == &op.sign_in)
            && self
                .secrets
                .removal_other_actor()
                .is_ok_and(|actor| actor == op.claim.actor)
    }

    fn open_resend(
        &self,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let Some((review, send)) = marked(op) else {
            return Ok(None);
        };
        let sampled = self.send_time(op, send)?;
        if !sampled.can_post(review, send, self.enabled)
            || self.route_closed(RemovalRoute::FinalPost)
            || !due(op, Request::FinalPost, sampled.service.service_time_ms)
        {
            return Ok(None);
        }
        let schedule = next_schedule(
            op,
            Request::FinalPost,
            sampled.service.service_time_ms,
            None,
        );
        match self.secrets.removal_other_open_later_attempt(
            op,
            now_ms(),
            sampled.service,
            sampled.time,
            schedule,
        ) {
            Ok(result) => self.send_applied(result),
            Err(CredentialError::Store(_)) => Err(BrowserError::Store),
            Err(_) => Ok(None),
        }
    }

    async fn send_open(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
        body: Secret<Vec<u8>>,
    ) -> BrowserResult<()> {
        let Some((review, send)) = marked(&op) else {
            return Ok(());
        };
        let (this, observed) = (self.clone(), op.clone());
        let credential = blocking("device removal final credential", move || {
            this.send_bearer(&observed)
        })
        .await;
        let Ok(Some((snapshot, bearer))) = credential else {
            return self.store_send_result(op, SendResult::NotSent, None).await;
        };
        if !self
            .send_time(&op, send)
            .is_ok_and(|sampled| sampled.can_post(review, send, self.enabled))
            || self.route_closed(RemovalRoute::FinalPost)
        {
            return self.store_send_result(op, SendResult::NotSent, None).await;
        }
        let scope = match review.set.scope {
            RemovalOtherScope::Account => RemovalScope::Account,
            RemovalOtherScope::Entry => RemovalScope::Entry,
        };
        let entries = review.set.entries.iter().map(|entry| {
            let roster = match entry.roster {
                RemovalOtherRoster::Machine => RemovalRoster::Machine,
                RemovalOtherRoster::Rendezvous => RemovalRoster::Rendezvous,
            };
            (roster, entry.device_id.as_str())
        });
        let sent = self.clock.now();
        let reply = self
            .client
            .decide(
                bearer.expose(),
                body.expose(),
                &review.challenge,
                scope,
                entries,
            )
            .await;
        let received = self.clock.now();
        self.note_browser_date(&op, RemovalRoute::FinalPost, &reply, sent, received);
        let wait = self.named_wait(&reply, &op, received);
        if matches!(reply.result, Err(Failure::AccountDeleted)) {
            self.send_account_deleted(&snapshot).await;
        }
        let answer = FinalAnswer::from_result(&reply.result);
        self.store_send_result(
            op.clone(),
            SendResult::Answer(answer, reply.date_ms()),
            wait,
        )
        .await?;
        if matches!(reply.result, Err(Failure::RefusedToken(_))) {
            self.renew_send_token(&op, &snapshot, &bearer, RemovalRoute::FinalPost)
                .await?;
        }
        Ok(())
    }

    fn send_bearer(
        &self,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<(RemovalOtherCredentialSnapshot, Secret<String>)>> {
        let Some(credential) = self
            .secrets
            .with_removal_other_credential(|credential| {
                if self.matches_send_identity(op, &credential) && self.browser_current(op)? {
                    Ok(Some(credential))
                } else {
                    Ok(None)
                }
            })
            .unwrap_or(Ok(None))?
        else {
            return Ok(None);
        };
        Ok(self
            .secrets
            .removal_other_request_bearer(&credential)
            .ok()
            .map(|token| (credential, Secret::new(token))))
    }

    async fn send_account_deleted(self: &Arc<Self>, credential: &RemovalOtherCredentialSnapshot) {
        let (this, credential) = (self.clone(), credential.clone());
        let _ = blocking("device removal send account deleted", move || {
            if this
                .secrets
                .removal_other_sign_out_deleted(&credential)
                .unwrap_or(false)
            {
                this.renewal.host_signed_out();
            }
            Ok(())
        })
        .await;
    }

    async fn renew_send_token(
        self: &Arc<Self>,
        op: &RemovalOtherOperation,
        snapshot: &RemovalOtherCredentialSnapshot,
        bearer: &Secret<String>,
        route: RemovalRoute,
    ) -> BrowserResult<()> {
        let (this, prior, expected) = (self.clone(), op.clone(), snapshot.clone());
        let current = blocking("device removal resend renewal fence", move || {
            let current = this.browser_read(&prior.claim.id)?.filter(|current| {
                same_challenge(&prior, current)
                    && this.send_identity(current).as_ref() == Some(&expected)
            });
            Ok(current)
        })
        .await?;
        if let Some(current) = current {
            if let Some((review, send)) = marked(&current) {
                let sampled = self.send_time(&current, send)?;
                if sampled.within_limits(review, send, self.enabled)
                    && !self.route_closed(route)
                    && !self.route_closed(RemovalRoute::FinalPost)
                {
                    let _ = self
                        .renewal
                        .check_for_approval_after_rejection(bearer.expose())
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn check_resend_time(self: &Arc<Self>, op: RemovalOtherOperation) -> BrowserResult<()> {
        let Some((review, send)) = marked(&op) else {
            return Ok(());
        };
        let sampled = self.send_time(&op, send)?;
        if sampled.clock.time_check_stopped
            || self.route_closed(RemovalRoute::TimeCheck)
            || !self.time_check_due(&op, review, send, &sampled)
        {
            sleep(CHECK_INTERVAL).await;
            return Ok(());
        }
        let (this, observed) = (self.clone(), op.clone());
        let Some(scheduled) = blocking("device removal schedule time check", move || {
            this.schedule_time_check(&observed)
        })
        .await?
        else {
            return Ok(());
        };
        let (this, observed) = (self.clone(), scheduled.clone());
        let Some((credential, bearer)) =
            blocking("device removal time check credential", move || {
                this.send_bearer(&observed)
            })
            .await?
        else {
            return Ok(());
        };
        let Some((review, send)) = marked(&scheduled) else {
            return Ok(());
        };
        if !self
            .send_time(&scheduled, send)?
            .within_limits(review, send, self.enabled)
            || self.route_closed(RemovalRoute::TimeCheck)
            || self.route_closed(RemovalRoute::FinalPost)
        {
            return Ok(());
        }
        let sent = self.clock.now();
        let reply = self
            .client
            .time_check(bearer.expose(), &scheduled.sign_in.account_id)
            .await;
        let received = self.clock.now();
        self.note_browser_date(&scheduled, RemovalRoute::TimeCheck, &reply, sent, received);
        let wait = self.named_wait(&reply, &scheduled, received);
        if matches!(reply.result, Err(Failure::AccountDeleted)) {
            self.update_send_run(&scheduled, |slot| {
                if let Some(clock) = slot {
                    clock.time_check_stopped = true;
                }
            })?;
            self.send_account_deleted(&credential).await;
        }
        self.store_send_result(scheduled.clone(), SendResult::TimeCheck, wait)
            .await?;
        if reply.result.is_ok() && reply.date_ms().is_some() {
            self.update_send_run(&scheduled, |slot| {
                if let Some(clock) = slot {
                    clock.time_checked = true;
                }
            })?;
        } else if matches!(reply.result, Err(Failure::RefusedToken(_))) {
            self.renew_send_token(&scheduled, &credential, &bearer, RemovalRoute::TimeCheck)
                .await?;
        }
        Ok(())
    }

    fn time_check_due(
        &self,
        op: &RemovalOtherOperation,
        review: &RemovalOtherReview,
        send: &RemovalOtherSend,
        sampled: &SendSample,
    ) -> bool {
        send.time.first_service_ms.is_some()
            && sampled.within_limits(review, send, self.enabled)
            && due(op, Request::FinalPost, sampled.service.service_time_ms)
            && due(op, Request::TimeCheck, sampled.service.service_time_ms)
    }

    fn schedule_time_check(
        &self,
        op: &RemovalOtherOperation,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let Some((review, send)) = marked(op) else {
            return Ok(None);
        };
        let sampled = self.send_time(op, send)?;
        if self.route_closed(RemovalRoute::TimeCheck)
            || self.route_closed(RemovalRoute::FinalPost)
            || !self.time_check_due(op, review, send, &sampled)
        {
            return Ok(None);
        }
        self.secrets
            .with_removal_other_credential(|credential| {
                if !self.matches_send_identity(op, &credential) {
                    return Ok(None);
                }
                let schedule = next_schedule(
                    op,
                    Request::TimeCheck,
                    sampled.service.service_time_ms,
                    None,
                );
                self.write_send(
                    op,
                    send_write(
                        RemovalOtherChange::RecordSendTime(sampled.time),
                        sampled.service,
                        Some((Request::TimeCheck, schedule)),
                    ),
                )
            })
            .unwrap_or(Ok(None))
    }

    async fn store_send_result(
        self: &Arc<Self>,
        op: RemovalOtherOperation,
        result: SendResult,
        wait: Option<u64>,
    ) -> BrowserResult<()> {
        let this = self.clone();
        retry_store("device removal send result", move || {
            let Some(current) = this
                .browser_read(&op.claim.id)?
                .filter(|current| same_challenge(&op, current))
            else {
                return Ok(());
            };
            let Some((review, send)) = marked(&current) else {
                return Ok(());
            };
            if send.open == matches!(result, SendResult::TimeCheck) {
                return Ok(());
            }
            let sampled = this.send_time(&current, send)?;
            let change = result.change(review.expires_at_ms, send, &sampled);
            let request = match result {
                SendResult::TimeCheck => Some(Request::TimeCheck),
                SendResult::Answer(..) => Some(Request::FinalPost),
                SendResult::NotSent | SendResult::Interrupted => None,
            };
            let schedule = request.and_then(|request| {
                this.answer_schedule(&current, request, wait)
                    .map(|schedule| (request, schedule))
            });
            let updated = this
                .write_send(&current, send_write(change, sampled.service, schedule))?
                .ok_or(BrowserError::Store)?;
            if marked(&updated).is_none() {
                this.update_send_run(&current, |slot| *slot = None)?;
                this.sweep_wake.notify_one();
            }
            Ok(())
        })
        .await;
        Ok(())
    }

    async fn finish_unknown(self: &Arc<Self>, op: RemovalOtherOperation) -> BrowserResult<()> {
        let this = self.clone();
        retry_store("device removal unconfirmed outcome", move || {
            let Some(current) = this
                .browser_read(&op.claim.id)?
                .filter(|current| same_challenge(&op, current))
            else {
                return Ok(());
            };
            let sample = this
                .browser_time(&current)
                .sample(now_ms(), this.clock.now());
            this.write_send(
                &current,
                send_write(RemovalOtherChange::Unconfirmed, sample, None),
            )?
            .ok_or(BrowserError::Store)?;
            this.sweep_wake.notify_one();
            Ok(())
        })
        .await;
        Ok(())
    }

    fn write_send(
        &self,
        op: &RemovalOtherOperation,
        write: RemovalOtherWrite,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        let result = self
            .shared
            .store
            .removal_other_write(op, now_ms(), |_| write)
            .map_err(|_| BrowserError::Store)?;
        self.send_applied(result)
    }

    fn send_applied(
        &self,
        result: RemovalOtherWriteResult,
    ) -> BrowserResult<Option<RemovalOtherOperation>> {
        match result {
            RemovalOtherWriteResult::Applied(updated) => Ok(Some(*updated)),
            RemovalOtherWriteResult::Stale => Ok(None),
            _ => Err(BrowserError::Store),
        }
    }
}

enum Material {
    Body(Secret<Vec<u8>>),
    Missing,
    Wait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinalAnswer {
    Decided(Decision),
    Changed,
    ChallengeExpired,
    AttestationExpired,
    Refused(Refusal),
    NotDecided,
    Unknown,
}

impl FinalAnswer {
    fn from_result(reply: &Result<OtherRemovalResult, Failure>) -> Self {
        match reply {
            Ok(result) => match result.removal.state.as_str() {
                "removed" => Self::Decided(Decision::Removed),
                "retiring" => Self::Decided(Decision::Retiring),
                _ => Self::Unknown,
            },
            Err(Failure::RefusedToken(_) | Failure::NotSent) => Self::NotDecided,
            Err(Failure::Refused(error)) => match (error.status, error.code) {
                (409, "removal_changed") => Self::Changed,
                (409, "challenge_expired") => Self::ChallengeExpired,
                (409, "attestation_expired") => Self::AttestationExpired,
                (409, "attestation_spent") | (403, "step_up_required") => {
                    Self::Refused(Refusal::RestartRequired)
                }
                (404, "target_not_found") | (409, "removal_self") => {
                    Self::Refused(Refusal::TargetChanged)
                }
                (401, "signature_invalid") | (404, "removal_not_found") => {
                    Self::Refused(Refusal::ServiceRefused)
                }
                (429, "rate_limited") => Self::NotDecided,
                _ => Self::Unknown,
            },
            Err(_) => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy)]
enum SendResult {
    Interrupted,
    NotSent,
    Answer(FinalAnswer, Option<u64>),
    TimeCheck,
}

impl SendResult {
    fn change(
        self,
        deadline: u64,
        send: &RemovalOtherSend,
        sampled: &SendSample,
    ) -> RemovalOtherChange {
        let close = |outcome| RemovalOtherChange::CloseAttemptWithTime {
            outcome,
            time: sampled.time,
        };
        match self {
            Self::Interrupted => close(Outcome::Unknown),
            Self::NotSent => close(send.outcome),
            Self::TimeCheck => RemovalOtherChange::RecordSendTime(sampled.time),
            Self::Answer(FinalAnswer::Decided(decision), _) => RemovalOtherChange::Decide(decision),
            Self::Answer(answer, date) if send.outcome == Outcome::Unknown => {
                if matches!(answer, FinalAnswer::ChallengeExpired)
                    && send.attempt > 1
                    && sampled
                        .time
                        .first_service_ms
                        .zip(date)
                        .is_some_and(|(first, date)| {
                            date.saturating_add(1000) < first.saturating_add(CUTOFF_MS)
                        })
                {
                    RemovalOtherChange::VerifiedResendExpired(sampled.time)
                } else {
                    close(Outcome::Unknown)
                }
            }
            Self::Answer(FinalAnswer::Unknown, _) => close(Outcome::Unknown),
            Self::Answer(FinalAnswer::Changed, _) => RemovalOtherChange::RemovalChanged,
            Self::Answer(FinalAnswer::ChallengeExpired | FinalAnswer::AttestationExpired, _) => {
                RemovalOtherChange::ExpiredAnswer
            }
            Self::Answer(FinalAnswer::Refused(reason), _) => refuse(reason),
            Self::Answer(FinalAnswer::NotDecided, _)
                if sampled.service.service_time_ms >= deadline =>
            {
                RemovalOtherChange::ExpiredAnswer
            }
            Self::Answer(FinalAnswer::NotDecided, _) => close(Outcome::NotDecided),
        }
    }
}

struct SendSample {
    clock: SendRun,
    service: RemovalOtherTime,
    time: SendTime,
}

impl SendSample {
    fn within_limits(
        &self,
        review: &RemovalOtherReview,
        send: &RemovalOtherSend,
        enabled: bool,
    ) -> bool {
        self.time.elapsed_ms < CUTOFF_MS
            && (send.outcome == Outcome::Unknown
                || (enabled && self.service.service_time_ms < review.expires_at_ms))
    }

    fn can_post(
        &self,
        review: &RemovalOtherReview,
        send: &RemovalOtherSend,
        enabled: bool,
    ) -> bool {
        self.clock.can_send() && self.within_limits(review, send, enabled)
    }
}

fn same_challenge(prior: &RemovalOtherOperation, current: &RemovalOtherOperation) -> bool {
    prior.claim.attempt_id == current.claim.attempt_id
        && marked(prior)
            .zip(marked(current))
            .is_some_and(|((old, a), (new, b))| {
                old.challenge.challenge_id == new.challenge.challenge_id && a.attempt == b.attempt
            })
}

fn marked(op: &RemovalOtherOperation) -> Option<(&RemovalOtherReview, &RemovalOtherSend)> {
    match &op.step {
        RemovalOtherStep::Removing { review, send, .. } => Some((review, send)),
        _ => None,
    }
}

fn body_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn send_write(
    change: RemovalOtherChange,
    time: RemovalOtherTime,
    schedule: Option<(Request, Schedule)>,
) -> RemovalOtherWrite {
    RemovalOtherWrite {
        change,
        time: Some(time),
        schedule,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_other_final_answers_close_only_the_outcomes_the_service_proves() {
        use cortexkit_fed_client::approvals::Refusal as ServiceRefusal;
        let cases = [
            (409, "removal_changed", FinalAnswer::Changed),
            (409, "challenge_expired", FinalAnswer::ChallengeExpired),
            (409, "attestation_expired", FinalAnswer::AttestationExpired),
            (
                409,
                "attestation_spent",
                FinalAnswer::Refused(Refusal::RestartRequired),
            ),
            (
                403,
                "step_up_required",
                FinalAnswer::Refused(Refusal::RestartRequired),
            ),
            (
                404,
                "target_not_found",
                FinalAnswer::Refused(Refusal::TargetChanged),
            ),
            (
                409,
                "removal_self",
                FinalAnswer::Refused(Refusal::TargetChanged),
            ),
            (
                401,
                "signature_invalid",
                FinalAnswer::Refused(Refusal::ServiceRefused),
            ),
            (
                404,
                "removal_not_found",
                FinalAnswer::Refused(Refusal::ServiceRefused),
            ),
            (429, "rate_limited", FinalAnswer::NotDecided),
            (429, "challenge_limit", FinalAnswer::Unknown),
            (409, "challenge_spent", FinalAnswer::Unknown),
            (401, "approver_removed", FinalAnswer::Unknown),
            (503, "approval_unavailable", FinalAnswer::Unknown),
        ];
        for (status, code, expected) in cases {
            let reply = Err(Failure::Refused(ServiceRefusal {
                status,
                code,
                retry_after_s: None,
            }));
            assert_eq!(
                FinalAnswer::from_result(&reply),
                expected,
                "{status} {code}"
            );
        }
        let token = ServiceRefusal {
            status: 401,
            code: "revoked",
            retry_after_s: None,
        };
        for (failure, expected) in [
            (Failure::RefusedToken(token), FinalAnswer::NotDecided),
            (Failure::NotSent, FinalAnswer::NotDecided),
            (Failure::Transport, FinalAnswer::Unknown),
            (Failure::AccountDeleted, FinalAnswer::Unknown),
            (Failure::UpdateRequired, FinalAnswer::Unknown),
            (Failure::InvalidReply, FinalAnswer::Unknown),
        ] {
            assert_eq!(FinalAnswer::from_result(&Err(failure)), expected);
        }
    }

    #[test]
    fn removal_other_late_answers_prefer_final_facts_and_require_date_strictly_inside_cutoff() {
        let mark = 20_000;
        let time = SendTime {
            first_local_ms: 10,
            last_local_ms: 10,
            first_service_ms: Some(mark),
            elapsed_ms: CUTOFF_MS,
        };
        let mut send = RemovalOtherSend {
            body_sha256: [0; 32],
            time,
            attempt: 2,
            open: true,
            outcome: Outcome::Unknown,
        };
        let mut sampled = SendSample {
            clock: SendRun::at_mark(Duration::ZERO),
            service: RemovalOtherTime {
                service_time_ms: 20_100,
                correction_ms: 0,
            },
            time,
        };
        let last = mark + CUTOFF_MS - 1000;
        for (date, qualifies) in [(None, false), (Some(last), false), (Some(last - 1), true)] {
            assert_eq!(
                matches!(
                    SendResult::Answer(FinalAnswer::ChallengeExpired, date)
                        .change(20_000, &send, &sampled),
                    RemovalOtherChange::VerifiedResendExpired(_)
                ),
                qualifies
            );
        }
        sampled.time.first_service_ms = None;
        let expires = SendResult::Answer(FinalAnswer::ChallengeExpired, Some(last - 1));
        assert!(matches!(
            expires.change(20_000, &send, &sampled),
            RemovalOtherChange::CloseAttemptWithTime {
                outcome: Outcome::Unknown,
                ..
            }
        ));

        for outcome in [Outcome::Unknown, Outcome::NotDecided] {
            send.outcome = outcome;
            assert!(
                matches!(SendResult::NotSent.change(20_000, &send, &sampled), RemovalOtherChange::CloseAttemptWithTime { outcome: prior, .. } if prior == outcome)
            );
            assert!(matches!(
                SendResult::Answer(FinalAnswer::Decided(Decision::Removed), None)
                    .change(20_000, &send, &sampled),
                RemovalOtherChange::Decide(Decision::Removed)
            ));
        }
        assert!(matches!(
            SendResult::Answer(FinalAnswer::Changed, None).change(20_000, &send, &sampled),
            RemovalOtherChange::RemovalChanged
        ));
        assert!(matches!(
            SendResult::Answer(FinalAnswer::Unknown, None).change(20_000, &send, &sampled),
            RemovalOtherChange::CloseAttemptWithTime {
                outcome: Outcome::Unknown,
                ..
            }
        ));
        assert!(matches!(
            SendResult::Answer(FinalAnswer::NotDecided, None).change(20_000, &send, &sampled),
            RemovalOtherChange::ExpiredAnswer
        ));
    }
}
