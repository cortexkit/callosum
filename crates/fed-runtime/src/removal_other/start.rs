use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_claustrum_client::Secret;
use cortexkit_fed_client::approvals::{
    removal_other::{Failure, RemovalSet, Reply, StartParams, StartReply, Target, TargetKind},
    LastApproverWarning, RemovalRoster, RemovalScope,
};
use ed25519_dalek::SigningKey;
use fed_core::pairing::display_safe;
use serde::Serialize;

use super::{
    items::{item_name, HandItem, ItemKind, UrlItem},
    *,
};

#[cfg(test)]
#[path = "start_tests.rs"]
mod tests;
use crate::{
    secret_source::vault::VaultError,
    store::removal_other::{
        RemovalOtherDeviceList, RemovalOtherEntry, RemovalOtherEntryKind, RemovalOtherKeys,
        RemovalOtherRoster, RemovalOtherScope, RemovalOtherSet, RemovalOtherStartReply,
    },
};

type StartResult = Result<StateReply, StartError>;

enum Begin {
    Current(StateReply),
    Wait(Arc<Ticket>, watch::Receiver<Option<StartCompletion>>),
    Reserved(StartGuard, watch::Receiver<Option<StartCompletion>>),
}

struct StartGuard {
    removal: Arc<RemovalOther>,
    ticket: Arc<Ticket>,
}

impl Drop for StartGuard {
    fn drop(&mut self) {
        self.removal
            .fail_start(&self.ticket, StartReason::Unavailable.into());
    }
}

impl RemovalOther {
    /// Dropping the calling route detaches only its wait, not the work that
    /// reserved the id. A second waiter can therefore use the same result.
    pub async fn start(self: &Arc<Self>, app: &str, input: StartInput) -> StartResult {
        self.require_reconciled_identity()
            .map_err(|_| StartReason::Unavailable)?;
        let (this, caller, pending_input) = (Arc::clone(self), app.to_owned(), input.clone());
        let reply = tokio::spawn(async move { this.start_owned(caller, pending_input).await })
            .await
            .map_err(|_| StartReason::Unavailable)??;
        self.with_start_url(app, input, reply).await
    }

    async fn start_owned(self: Arc<Self>, app: String, input: StartInput) -> StartResult {
        let this = Arc::clone(&self);
        let (ticket, mut result) =
            match blocking_start("device removal id reservation", move || {
                this.begin(app, input)
            })
            .await?
            {
                Begin::Current(reply) => return Ok(reply),
                Begin::Wait(ticket, result) => (ticket, result),
                Begin::Reserved(guard, result) => {
                    let ticket = Arc::clone(&guard.ticket);
                    self.spawn_start(guard);
                    (ticket, result)
                }
            };
        let completed = {
            let latest = result
                .wait_for(Option::is_some)
                .await
                .map_err(|_| StartReason::Unavailable)?;
            latest
                .as_ref()
                .expect("wait predicate requires a result")
                .clone()
        };
        match completed.at(self.clock.now()) {
            Ok(_) => {
                // The account may have changed while this call was waiting.
                let this = Arc::clone(&self);
                blocking_start("device removal start reply", move || {
                    this.current_after_wait(&ticket)
                })
                .await
            }
            Err(error) => Err(error),
        }
    }

    fn begin(self: &Arc<Self>, app: String, input: StartInput) -> Result<Begin, StartError> {
        let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
        self.secrets
            .with_removal_other_credential(|credential| {
                let account = &credential.sign_in().account_id;
                if let Some(pending) = run.pending.get(&input.id) {
                    if pending.ticket.credential.sign_in().account_id != *account
                        || pending.ticket.app != app
                        || pending.ticket.input != input
                    {
                        return Err(StartReason::IdConflict.into());
                    }
                    return Ok(if let Some(claim) = &pending.claim {
                        Begin::Current(StateReply::starting(claim))
                    } else {
                        Begin::Wait(Arc::clone(&pending.ticket), pending.result.subscribe())
                    });
                }
                if let Some(operation) = self
                    .shared
                    .store
                    .removal_other_get(&input.id)
                    .map_err(|_| StartReason::Unavailable)?
                {
                    if operation.sign_in.account_id != *account
                        || !input.matches(&app, &operation.claim)
                    {
                        return Err(StartReason::IdConflict.into());
                    }
                    return Ok(Begin::Current(self.project(
                        &run,
                        &operation,
                        self.service_now(&run, &operation),
                    )));
                }
                let (send, receive) = watch::channel(None);
                let ticket = Arc::new(Ticket {
                    app,
                    credential,
                    input,
                });
                run.pending.insert(
                    ticket.input.id.clone(),
                    Pending {
                        ticket: Arc::clone(&ticket),
                        claim: None,
                        listener: None,
                        time: None,
                        result: send,
                    },
                );
                Ok(Begin::Reserved(
                    StartGuard {
                        removal: Arc::clone(self),
                        ticket,
                    },
                    receive,
                ))
            })
            .map_err(start_credential_error)?
    }

    fn current_after_wait(&self, ticket: &Ticket) -> StartResult {
        self.current_start(&ticket.app, &ticket.input)
    }

    pub(super) fn current_start(&self, app: &str, input: &StartInput) -> StartResult {
        let run = self.run().map_err(|_| StartReason::Unavailable)?;
        self.secrets
            .with_removal_other_credential(|credential| {
                let operation = self
                    .shared
                    .store
                    .removal_other_get(&input.id)
                    .map_err(|_| StartReason::Unavailable)?
                    .ok_or(StartReason::Unavailable)?;
                if operation.sign_in.account_id != credential.sign_in().account_id
                    || !input.matches(app, &operation.claim)
                {
                    return Err(StartReason::IdConflict.into());
                }
                Ok(self.project(&run, &operation, self.service_now(&run, &operation)))
            })
            .map_err(start_credential_error)?
    }

    fn spawn_start(self: &Arc<Self>, guard: StartGuard) -> tokio::task::JoinHandle<()> {
        tokio::spawn(Arc::clone(self).drive_start(guard))
    }

    fn fail_start(&self, ticket: &Arc<Ticket>, failure: StartFailure) {
        let finished = self.run().ok().and_then(|mut run| {
            matching(&mut run, ticket).ok()?;
            run.pending.remove(&ticket.input.id)
        });
        if let Some(pending) = finished {
            drop(pending.listener);
            pending.result.send_replace(Some(StartCompletion {
                result: Err(failure.error),
                retry_until: failure.retry_until,
            }));
            self.sweep_wake.notify_one();
        }
    }

    async fn drive_start(self: Arc<Self>, guard: StartGuard) {
        let ticket = &guard.ticket;
        let mut items = StartItems::default();
        if let Err(failure) = self.perform_start(ticket, &mut items).await {
            self.fail_start(ticket, failure);
            let vault = Arc::clone(&self.vault);
            let lock = self.item_lock(&ticket.input.id);
            let _ = run_blocking("device removal start cleanup", move || {
                let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                items.erase(vault.as_ref())
            })
            .await;
            self.sweep_wake.notify_one();
        }
    }

    async fn perform_start(
        self: &Arc<Self>,
        ticket: &Arc<Ticket>,
        items: &mut StartItems,
    ) -> Result<(), StartFailure> {
        let (this, reserved) = (Arc::clone(self), Arc::clone(ticket));
        let claim =
            blocking_start("device removal target claim", move || this.claim(&reserved)).await?;
        let mut time = ServiceTime::new(now_ms(), self.clock.now());
        let StartAnswer::Supported(true) = self
            .request(ticket, &mut time, StartRequest::FeatureCheck)
            .await?
        else {
            return Err(StartReason::Unavailable.into());
        };

        self.check_ticket(ticket).await?;
        // A loopback-only socket with no reuse options remains bound while the
        // service creates the flow. It cannot be reopened by a late reply.
        let listener = super::loopback::bind_listener(0).map_err(|_| StartReason::Unavailable)?;
        let port = listener
            .local_addr()
            .map_err(|_| StartReason::Unavailable)?
            .port();
        {
            let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
            matching(&mut run, ticket)?.listener = Some(listener);
        }
        let seed = Secret::new(rand::random::<[u8; 32]>());
        let signing_key = SigningKey::from_bytes(seed.expose());
        let hand = HandItem {
            v: 1,
            port,
            handoff_secret: URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()),
            ed25519_seed: signing_key.to_bytes(),
        };
        let write = self
            .put(&mut items.hand, &claim, ItemKind::Hand, &hand)
            .await;
        self.check_ticket(ticket).await?;
        write?;
        let public = hex::encode(signing_key.verifying_key().to_bytes());
        let params = StartParams {
            method: &claim.method,
            ed25519_pubkey_hex: &public,
            loopback_port: port,
            handoff_secret: &hand.handoff_secret,
        };
        let answer = self
            .request(ticket, &mut time, StartRequest::Start(&claim, params))
            .await?;
        let StartAnswer::Started(reply) = answer else {
            return Err(StartReason::Unavailable.into());
        };
        if time.now(self.clock.now()) >= reply.expires_at_ms {
            return Err(StartReason::Unavailable.into());
        }
        let write = self
            .put(
                &mut items.url,
                &claim,
                ItemKind::Url,
                &UrlItem {
                    v: 1,
                    flow_id: reply.flow_id,
                    approval_url: reply.approval_url,
                },
            )
            .await;
        self.check_ticket(ticket).await?;
        write?;

        let (this, ticket) = (Arc::clone(self), Arc::clone(ticket));
        let browser = BrowserAcceptance {
            set: reply.set,
            comparison_phrase: reply.comparison_phrase,
            expires_at_ms: reply.expires_at_ms,
        };
        blocking_start("device removal acceptance", move || {
            this.accept(&ticket, claim, browser, time)
        })
        .await?;
        Ok(())
    }

    fn claim(&self, ticket: &Arc<Ticket>) -> Result<RemovalOtherClaim, StartError> {
        self.check_ticket_sync(ticket)?;
        if !self.enabled {
            return Err(StartReason::Unavailable.into());
        }
        if self.start_blocked() {
            return Err(StartError::update_required());
        }
        let input = &ticket.input;
        if !matches!(
            input.method.as_str(),
            "github" | "passkey" | "apple" | "email" | "google"
        ) {
            return Err(StartReason::UnsupportedMethod.into());
        }
        let account = &ticket.credential.sign_in().account_id;
        let list = self.shared.removal_other_account_list(account);
        self.check_ticket_sync(ticket)?;
        let (_, list) = list
            .map_err(|_| StartReason::AccountListUnavailable)?
            .ok_or(StartReason::AccountListUnavailable)?;
        let actor = self.secrets.keypair().public();
        let target = find_target(input, &list, actor)?;
        let actor = self
            .secrets
            .removal_other_actor()
            .map_err(start_credential_error)?;
        let claim = RemovalOtherClaim {
            id: input.id.clone(),
            app: ticket.app.clone(),
            method: input.method.clone(),
            attempt_id: hex::encode(rand::random::<[u8; 8]>()),
            actor,
            target,
        };
        let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
        self.secrets
            .with_removal_other_credential(|current| {
                if ticket.credential != current {
                    return Err(StartReason::Unavailable.into());
                }
                if self.start_blocked() {
                    return Err(StartError::update_required());
                }
                let key = &claim.target.keys.x25519_pubkey_hex;
                if let Some(other) = run.pending.values().find_map(|other| {
                    other.claim.as_ref().filter(|held| {
                        other.ticket.credential.sign_in().account_id == *account
                            && held.target.keys.x25519_pubkey_hex == *key
                    })
                }) {
                    return Err(StartError::in_progress(other.id.clone()));
                }
                if let Some(id) = self
                    .shared
                    .store
                    .removal_other_unfinished_target(account, key)
                    .map_err(|_| StartReason::Unavailable)?
                {
                    return Err(StartError::in_progress(id));
                }
                let pending = matching(&mut run, ticket)?;
                pending.claim = Some(claim.clone());
                pending.time = Some(ServiceTime::new(now_ms(), self.clock.now()));
                Ok(claim)
            })
            .map_err(start_credential_error)?
    }

    fn check_ticket_sync(&self, ticket: &Arc<Ticket>) -> Result<(), StartError> {
        let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
        matching(&mut run, ticket)?;
        let current = self
            .secrets
            .removal_other_credential_snapshot()
            .map_err(start_credential_error)?;
        if ticket.credential != current {
            return Err(StartReason::Unavailable.into());
        }
        Ok(())
    }

    async fn check_ticket(self: &Arc<Self>, ticket: &Arc<Ticket>) -> Result<(), StartError> {
        let (this, ticket) = (Arc::clone(self), Arc::clone(ticket));
        blocking_start("device removal sign-in check", move || {
            this.check_ticket_sync(&ticket)
        })
        .await
    }

    fn accept(
        &self,
        ticket: &Arc<Ticket>,
        claim: RemovalOtherClaim,
        browser: BrowserAcceptance,
        time: ServiceTime,
    ) -> Result<(), StartError> {
        let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
        if matching(&mut run, ticket)?.listener.is_none() {
            return Err(StartReason::Unavailable.into());
        }
        let roster = &self.shared.roster;
        let snapshot = roster
            .removal_other_snapshot()
            .ok_or(StartReason::AccountListUnavailable);
        // Even when the list is no longer usable, sign-out or an unreadable
        // credential has priority over returning the list error.
        let current = self
            .secrets
            .removal_other_credential_snapshot()
            .map_err(start_credential_error)?;
        if current != ticket.credential {
            return Err(StartReason::Unavailable.into());
        }
        let snapshot = snapshot?;
        let target = claim.target.clone();
        let result = self
            .secrets
            .removal_other_accept_checked(
                &ticket.credential,
                claim,
                snapshot.binding(),
                || roster.lock_removal_other_snapshot(&snapshot),
                |rows| {
                    let at = time.sample(now_ms(), self.clock.now());
                    if at.service_time_ms >= browser.expires_at_ms {
                        return None;
                    }
                    let warning = browser.set.warning == LastApproverWarning::Warned;
                    Some((
                        RemovalOtherStartReply {
                            expires_at_ms: browser.expires_at_ms,
                            comparison_phrase: browser.comparison_phrase,
                            set: display_set(browser.set, &target.keys, target.kind, rows),
                            last_approver_warning: warning,
                        },
                        at,
                    ))
                },
            )
            .map_err(start_credential_error)?;
        let operation = match result {
            RemovalOtherWriteResult::Applied(operation) => operation,
            RemovalOtherWriteResult::ListUnavailable => {
                return Err(StartReason::AccountListUnavailable.into())
            }
            RemovalOtherWriteResult::TargetMissing => return Err(StartReason::NotInAccount.into()),
            RemovalOtherWriteResult::TargetChanged => {
                return Err(StartReason::TargetUncertain.into())
            }
            RemovalOtherWriteResult::TargetInProgress(id) => {
                return Err(StartError::in_progress(id))
            }
            RemovalOtherWriteResult::IdAlreadyStored => return Err(StartReason::IdConflict.into()),
            _ => return Err(StartReason::Unavailable.into()),
        };
        if let Some(pending) = run.pending.remove(&ticket.input.id) {
            let reply = StateReply::from_operation(&operation, time.now(self.clock.now()));
            run.accepted.insert(
                ticket.input.id.clone(),
                Accepted {
                    attempt: operation.claim.attempt_id.clone(),
                    listener: pending.listener,
                    waiting: None,
                    browser_unfinished: true,
                    time,
                    listener_bound: true,
                    running: false,
                    retry_tick: Duration::ZERO,
                    recovered: true,
                    live_confirmation: false,
                    send_run: None,
                },
            );
            pending.result.send_replace(Some(Ok(reply).into()));
            self.maintenance_wake.notify_one();
        }
        Ok(())
    }

    async fn request(
        self: &Arc<Self>,
        ticket: &Arc<Ticket>,
        time: &mut ServiceTime,
        request: StartRequest<'_>,
    ) -> Result<StartAnswer, StartFailure> {
        let route = request.route();
        for renewed in [false, true] {
            let (this, current) = (Arc::clone(self), Arc::clone(ticket));
            let bearer = blocking_start("device removal bearer check", move || {
                let mut run = this.run().map_err(|_| StartReason::Unavailable)?;
                matching(&mut run, &current)?;
                this.secrets
                    .removal_other_request_bearer(&current.credential)
                    .map(Secret::new)
                    .map_err(start_credential_error)
            })
            .await?;
            if self.start_blocked() {
                return Err(StartError::update_required().into());
            }
            let sent = self.clock.now();
            let reply = request
                .send(
                    &self.client,
                    bearer.expose(),
                    &ticket.credential.sign_in().account_id,
                )
                .await;
            let received = self.clock.now();
            self.check_ticket(ticket).await?;
            {
                let mut run = self.run().map_err(|_| StartReason::Unavailable)?;
                let pending = matching(&mut run, ticket)?;
                self.observe_status(route, reply.status);
                time.observe_date(reply.date_ms(), sent, received);
                pending.time = Some(*time);
            }
            match reply.result {
                Ok(answer) => return Ok(answer),
                Err(Failure::UpdateRequired) => return Err(StartError::update_required().into()),
                Err(Failure::AccountDeleted) => {
                    let (this, ticket) = (Arc::clone(self), Arc::clone(ticket));
                    return blocking_start("device removal deleted account sign-out", move || {
                        this.check_ticket_sync(&ticket)?;
                        let signed_out = this
                            .secrets
                            .removal_other_sign_out_deleted(&ticket.credential)
                            .map_err(start_credential_error)?;
                        if signed_out {
                            this.renewal.host_signed_out();
                        }
                        match this.secrets.removal_other_credential_snapshot() {
                            Err(error) => Err(start_credential_error(error)),
                            Ok(_) => Err(StartReason::Unavailable.into()),
                        }
                    })
                    .await
                    .map_err(StartFailure::from);
                }
                Err(Failure::RefusedToken(_)) if !renewed => {
                    self.check_ticket(ticket).await?;
                    if self.start_blocked() {
                        return Err(StartError::update_required().into());
                    }
                    let renewal = self
                        .renewal
                        .check_for_approval_after_rejection(bearer.expose())
                        .await;
                    self.check_ticket(ticket).await?;
                    // Control records the withdrawal for the rejected bearer.
                    // Its task may not have processed that notification yet.
                    renewal.map_err(|error| match (error.status, error.code) {
                        (Some(401), "device_removed") => StartReason::NotEnrolled,
                        _ => StartReason::Unavailable,
                    })?;
                }
                Err(Failure::Refused(refused)) => {
                    let reason = match (route, refused.code) {
                        (RemovalRoute::Start, "enrollment_method_unsupported") => {
                            StartReason::UnsupportedMethod
                        }
                        (RemovalRoute::Start, "target_not_found") => StartReason::NotInAccount,
                        (RemovalRoute::Start, "removal_self") => StartReason::TargetIsSelf,
                        _ => StartReason::Unavailable,
                    };
                    return Err(StartFailure {
                        error: reason.into(),
                        retry_until: (reason == StartReason::Unavailable)
                            .then_some(refused.retry_after_s)
                            .flatten()
                            .map(|seconds| received.saturating_add(Duration::from_secs(seconds))),
                    });
                }
                Err(_) => return Err(StartReason::Unavailable.into()),
            }
        }
        Err(StartReason::Unavailable.into())
    }

    async fn put(
        self: &Arc<Self>,
        slot: &mut Option<WrittenItem>,
        claim: &RemovalOtherClaim,
        kind: ItemKind,
        value: &impl Serialize,
    ) -> Result<(), StartError> {
        let name = item_name(&claim.id, &claim.attempt_id, kind);
        let bytes = Secret::new(serde_json::to_vec(value).map_err(|_| StartReason::Unavailable)?);
        *slot = Some(WrittenItem {
            name: name.clone(),
            version: None,
        });
        let this = Arc::clone(self);
        let (id, attempt) = (claim.id.clone(), claim.attempt_id.clone());
        let version = run_blocking("device removal start vault write", move || {
            let result = this.vault.put(&name, bytes.expose(), None, false);
            // This blocking call can finish after the start task was aborted
            // and its claim released. Wake the sweep again if the item is orphaned.
            let claimed = this.run().is_ok_and(|run| {
                run.pending
                    .get(&id)
                    .and_then(|pending| pending.claim.as_ref())
                    .is_some_and(|claim| claim.attempt_id == attempt)
            });
            if result.is_err() || !claimed {
                this.sweep_wake.notify_one();
            }
            result
        })
        .await
        .map_err(|_| StartReason::Unavailable)?
        .map_err(|_| StartReason::Unavailable)?;
        if let Some(item) = slot {
            item.version = Some(version);
        }
        Ok(())
    }
}

struct BrowserAcceptance {
    set: RemovalSet,
    comparison_phrase: String,
    expires_at_ms: u64,
}

struct StartFailure {
    error: StartError,
    retry_until: Option<Duration>,
}

impl From<StartError> for StartFailure {
    fn from(error: StartError) -> Self {
        Self {
            error,
            retry_until: None,
        }
    }
}

impl From<StartReason> for StartFailure {
    fn from(reason: StartReason) -> Self {
        StartError::from(reason).into()
    }
}

enum StartRequest<'a> {
    FeatureCheck,
    Start(&'a RemovalOtherClaim, StartParams<'a>),
}

enum StartAnswer {
    Supported(bool),
    Started(StartReply),
}

impl StartRequest<'_> {
    fn route(&self) -> RemovalRoute {
        match self {
            Self::FeatureCheck => RemovalRoute::FeatureCheck,
            Self::Start(..) => RemovalRoute::Start,
        }
    }

    async fn send(
        &self,
        client: &RemovalClient,
        bearer: &str,
        account: &str,
    ) -> Reply<StartAnswer> {
        fn map<T>(reply: Reply<T>, answer: impl FnOnce(T) -> StartAnswer) -> Reply<StartAnswer> {
            Reply {
                result: reply.result.map(answer),
                status: reply.status,
                headers: reply.headers,
            }
        }
        match self {
            Self::FeatureCheck => map(client.service_support(bearer).await, StartAnswer::Supported),
            Self::Start(claim, params) => {
                let target = Target {
                    account,
                    x25519_pubkey_hex: &claim.target.keys.x25519_pubkey_hex,
                    ed25519_pubkey_hex: &claim.target.keys.ed25519_pubkey_hex,
                    kind: match claim.target.kind {
                        RemovalOtherKind::Computer => TargetKind::Computer,
                        RemovalOtherKind::Phone => TargetKind::Phone,
                    },
                };
                map(
                    client
                        .start(
                            bearer,
                            &target,
                            &claim.actor.x25519_pubkey_hex,
                            StartParams { ..*params },
                        )
                        .await,
                    StartAnswer::Started,
                )
            }
        }
    }
}

#[derive(Default)]
struct StartItems {
    hand: Option<WrittenItem>,
    url: Option<WrittenItem>,
}

#[derive(Clone)]
struct WrittenItem {
    name: String,
    // An error may have been returned after the item was written.
    version: Option<u64>,
}

impl StartItems {
    fn erase(self, vault: &dyn Vault) {
        for item in [self.hand, self.url].into_iter().flatten() {
            let result = item.version.map_or(Err(VaultError::Conflict), |version| {
                vault.delete(&item.name, version)
            });
            if result == Err(VaultError::Conflict) {
                // This attempt has ended and the name cannot belong to a newer
                // start. Read and judge the new version before trying to erase it.
                if let Ok(current) = vault.get(&item.name) {
                    let _ = vault.delete(&item.name, current.version);
                }
            }
        }
    }
}

fn find_target(
    input: &StartInput,
    list: &RemovalOtherDeviceList,
    actor: PublicKey,
) -> Result<crate::store::removal_other::RemovalOtherTarget, StartError> {
    if actor.fingerprint() == input.target_fingerprint {
        return Err(StartReason::TargetIsSelf.into());
    }
    let mut matching = list.rows.iter().filter(|row| {
        fingerprint(&row.x25519_pubkey_hex).as_ref() == Some(&input.target_fingerprint)
    });
    let first = matching.next().ok_or(StartReason::NotInAccount)?;
    if matching.next().is_some() {
        return Err(StartReason::TargetUncertain.into());
    }
    first
        .target()
        .filter(|target| target.kind == input.kind)
        .ok_or_else(|| StartReason::TargetUncertain.into())
}

pub(crate) fn display_set(
    set: RemovalSet,
    target: &RemovalOtherKeys,
    kind: RemovalOtherKind,
    list: &RemovalOtherDeviceList,
) -> RemovalOtherSet {
    let display_kind = |kind| match kind {
        RemovalOtherKind::Computer => RemovalOtherEntryKind::Computer,
        RemovalOtherKind::Phone => RemovalOtherEntryKind::Phone,
    };
    RemovalOtherSet {
        scope: match set.scope {
            RemovalScope::Account => RemovalOtherScope::Account,
            RemovalScope::Entry => RemovalOtherScope::Entry,
        },
        entries: set
            .entries
            .into_iter()
            .map(|entry| {
                let id = entry.device_id();
                let (roster, kind, name) = match entry.roster() {
                    RemovalRoster::Machine => (
                        RemovalOtherRoster::Machine,
                        RemovalOtherEntryKind::Computer,
                        None,
                    ),
                    RemovalRoster::Rendezvous => {
                        let row = list
                            .rows
                            .iter()
                            .find(|row| row.x25519_pubkey_hex == id && !row.superseded);
                        let name = row.and_then(|row| row.name.as_deref()).map(display_safe);
                        let kind = if id == target.x25519_pubkey_hex {
                            display_kind(kind)
                        } else {
                            row.and_then(|row| row.platform.as_deref())
                                .and_then(RemovalOtherKind::from_platform)
                                .map_or(RemovalOtherEntryKind::Connection, display_kind)
                        };
                        (RemovalOtherRoster::Rendezvous, kind, name)
                    }
                };
                RemovalOtherEntry {
                    roster,
                    device_id: id.to_owned(),
                    kind,
                    name,
                }
            })
            .collect(),
    }
}

fn matching<'a>(run: &'a mut Run, ticket: &Arc<Ticket>) -> Result<&'a mut Pending, StartError> {
    run.pending
        .get_mut(&ticket.input.id)
        .filter(|pending| Arc::ptr_eq(&pending.ticket, ticket))
        .ok_or_else(|| StartReason::Unavailable.into())
}

async fn blocking_start<T: Send + 'static>(
    label: &'static str,
    work: impl FnOnce() -> Result<T, StartError> + Send + 'static,
) -> Result<T, StartError> {
    run_blocking(label, work)
        .await
        .map_err(|_| StartReason::Unavailable)?
}
